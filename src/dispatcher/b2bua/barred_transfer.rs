//! A transfer whose surviving party bars session modification (see
//! `session_modification_bar`): the survivor is never re-INVITEd, so its media
//! cannot be moved to a fresh engine call the way a transfer otherwise moves it.
//!
//! The target takes the replaced party's place on the call's own engine call
//! instead. It is offered the ports the engine already gives the replaced party
//! (the survivor's session re-offered in place, which keeps every port), and its
//! answer is given to the engine under the replaced party's tag, which points
//! that side's media at the target. The survivor's ports never change, and the
//! engine maps the target's formats onto the ones the survivor agreed. Nothing
//! is sent to the survivor.

use crate::dispatcher::*;

/// What a target replacing the peer of the surviving party is offered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SurvivorOffer {
    /// The survivor may be re-INVITEd: the target is offered as ever.
    Renegotiated,
    /// The survivor bars session modification: the engine's offer facing the
    /// replaced party, on the call's own engine call.
    InPlace(Vec<u8>),
    /// The survivor bars session modification and its media cannot follow a
    /// target without a re-INVITE: why. Nothing is dialled.
    Unmovable(String),
}

/// How the target of a replacement is offered the media of `survivor`, the
/// party on the A-leg (`survivor_on_a_leg`) or the B-leg of `call_id`.
pub(crate) fn survivor_offer(
    state: &DispatcherState,
    call_id: &str,
    survivor_on_a_leg: bool,
    survivor: &Leg,
) -> SurvivorOffer {
    if !bars_session_modification(state, survivor) {
        return SurvivorOffer::Renegotiated;
    }
    let Some(sdp) = survivor.last_sdp.as_deref() else {
        return SurvivorOffer::Unmovable(
            "the surviving party's session description is not known".to_string(),
        );
    };
    let Some(anchor_key) = state
        .call_actors
        .get_call(call_id)
        .map(|call| call.a_leg.dialog.call_id.clone())
    else {
        return SurvivorOffer::Unmovable("the call is gone".to_string());
    };
    match reoffer_in_place_through_media_engine(
        state,
        &anchor_key,
        survivor_on_a_leg,
        survivor.transport.remote_addr.ip(),
        &survivor.dialog.call_id,
        sdp,
    ) {
        ReofferOutcome::Rewritten(offer) => SurvivorOffer::InPlace(offer),
        ReofferOutcome::NotAnchored => SurvivorOffer::Unmovable(
            "the call's media is not anchored on the media engine, so the surviving party's \
             media can follow a new peer only by a re-INVITE"
                .to_string(),
        ),
        ReofferOutcome::NoOfferTag => SurvivorOffer::Unmovable(
            "the media engine session has no tag for the surviving party".to_string(),
        ),
        ReofferOutcome::Failed(error) => SurvivorOffer::Unmovable(format!(
            "the media engine refused the surviving party's session in place: {error}"
        )),
    }
}

/// Why a transfer siphon dials, replacing the peer of the party on the A-leg
/// (`survivor_on_a_leg`) or the B-leg of `call_id`, is refused when it is asked
/// for: that party bars session modification and its media cannot follow a new
/// peer without a re-INVITE to it, because the call's media is not anchored on
/// the media engine or the party's session is not known ([`survivor_offer`]
/// would find it `Unmovable`). Asked before anything is answered or dialled, so
/// no transfer fails partway. `None` lets the transfer go ahead.
pub(crate) fn unmovable_survivor(
    state: &DispatcherState,
    call_id: &str,
    survivor_on_a_leg: bool,
) -> Option<String> {
    let survivor = state.call_actors.clone_leg(call_id, survivor_on_a_leg)?;
    if !bars_session_modification(state, &survivor) {
        return None;
    }
    if survivor.last_sdp.is_none() {
        return Some("the surviving party's session description is not known".to_string());
    }
    let anchor_key = state
        .call_actors
        .get_call(call_id)
        .map(|call| call.a_leg.dialog.call_id.clone())?;
    let anchored = state.rtpengine_set.is_some()
        && state.rtpengine_profiles.is_some()
        && state
            .rtpengine_sessions
            .as_ref()
            .is_some_and(|sessions| sessions.get(&anchor_key).is_some());
    (!anchored).then(|| {
        "the call's media is not anchored on the media engine, so the surviving party's media \
         can follow a new peer only by a re-INVITE to it"
            .to_string()
    })
}

/// [`unmovable_survivor`] for the REFER held on `call_id` (a script's
/// `on_refer` running, or a controller deciding), accepted in `mode`: only a
/// transfer siphon dials (`terminate`) replaces the survivor's peer.
pub(crate) fn held_refer_refusal(
    state: &DispatcherState,
    call_id: &str,
    mode: crate::script::api::call::ReferMode,
) -> Option<String> {
    if mode != crate::script::api::call::ReferMode::Terminate {
        return None;
    }
    let referrer_on_a_leg = state
        .pending_inbound_refer
        .entries
        .get(call_id)
        .and_then(|held| {
            let call = state.call_actors.get_call(call_id)?;
            held.referrer_on_a_leg(&call)
        })?;
    unmovable_survivor(state, call_id, !referrer_on_a_leg)
}

/// [`held_refer_refusal`] for a script's `call.accept_refer()` on the running
/// dispatcher, before it accepts: `mode` as the script named it.
pub(crate) fn b2bua_accept_refer_refusal(
    call_id: &str,
    mode: Option<crate::script::api::call::ReferMode>,
) -> Option<String> {
    let control = B2BUA_CONTROL.get()?;
    let mode = super::refer_outbound::effective_refer_mode(&control.state, mode);
    held_refer_refusal(&control.state, call_id, mode)
}

/// Refuse a REFER accepted for a siphon-terminated transfer from the party on
/// the A-leg (`from_a_leg`) or the B-leg when [`unmovable_survivor`] refuses
/// it: `603 Decline`, nothing dialled. `true` means it was refused.
pub(crate) fn refuse_unmovable_refer(
    inbound: &InboundMessage,
    message: &SipMessage,
    call_id: &str,
    from_a_leg: bool,
    state: &DispatcherState,
) -> bool {
    let Some(reason) = unmovable_survivor(state, call_id, !from_a_leg) else {
        return false;
    };
    error!(
        call_id = %call_id,
        reason = crate::b2bua::session_modification::SESSION_MODIFICATION_BARRED,
        "B2BUA REFER (terminate): refused, nothing dialled: {reason}"
    );
    b2bua_refer_send_final(inbound, message, 603, "Decline", state);
    true
}

/// An INVITE with `Replaces` taking over the dialog of the peer of `survivor`,
/// a party that bars session modification: the newcomer takes the replaced
/// party's place on the call's own engine call, and `survivor` is sent nothing.
///
/// The newcomer's offer is given to the engine in place under the replaced
/// party's tag, which points that side's media at the newcomer and keeps every
/// port the survivor was signalled; the engine's answer to it, from the
/// survivor's session, is the newcomer's 200. The engine call lives on under
/// the newcomer's Call-ID, which holds the A-leg slot once it is adopted, its
/// sides named by party as they were.
///
/// `anchors` are the call's media session before the takeover, with the key it
/// is stored under, and whether the script anchored the taking-over INVITE on
/// an engine call of its own. Only the call's own session can take the
/// newcomer in place: an unanchored call, or a newcomer already on another
/// engine call, could join the survivor only by a re-INVITE to it, and is
/// refused `488`.
pub(crate) fn take_over_in_place(
    inbound: &InboundMessage,
    invite: &SipMessage,
    new_call_id: &str,
    pending: &crate::b2bua::actor::PendingReplaces,
    survivor: &Leg,
    (old_anchor, own_anchored): (
        Option<&(String, crate::rtpengine::session::MediaSession)>,
        bool,
    ),
    state: &DispatcherState,
) {
    let replaced_on_a_leg = pending.replaced_on_a_leg;
    let refuse = |why: &str| {
        error!(call_id = %new_call_id, replaced_call = %pending.replaced_call_id, "{}: {why}", pending.source.label());
        super::refuse_takeover(
            inbound,
            invite,
            new_call_id,
            &pending.replaced_call_id,
            pending.source.label(),
            (488, "Not Acceptable Here", why),
            state,
        );
    };
    let Some((old_key, session)) = old_anchor.filter(|_| !own_anchored) else {
        refuse(
            "the surviving party bars session modification, and only the call's own engine call \
             can take a newcomer without a re-INVITE to it",
        );
        return;
    };
    let (Some(survivor_tag), Some(replaced_tag), Some(survivor_sdp), Some(replaced)) = (
        session.offer_tag(!replaced_on_a_leg),
        session.offer_tag(replaced_on_a_leg),
        survivor.last_sdp.as_deref(),
        state
            .call_actors
            .clone_leg(&pending.replaced_call_id, replaced_on_a_leg),
    ) else {
        refuse("the media engine session names no tag, or no session, for one of the parties");
        return;
    };
    let moved = reoffer_in_place_through_media_engine(
        state,
        old_key,
        replaced_on_a_leg,
        inbound.remote_addr.ip(),
        &replaced.dialog.call_id,
        &invite.body,
    );
    if !matches!(moved, ReofferOutcome::Rewritten(_)) {
        refuse("the media engine did not take the newcomer's offer in place");
        return;
    }
    let Some(answer) = b2bua_transfer_rtpengine_answer(
        state,
        session.rtpengine_id(),
        replaced_tag,
        survivor_tag,
        survivor_sdp,
        &survivor.dialog.call_id,
        &session.party_shape(replaced_on_a_leg),
        Some(&PartyIngress {
            source: survivor.transport.remote_addr.ip(),
            policy: session.party_ingress(!replaced_on_a_leg),
        }),
        Vec::new(),
    ) else {
        refuse("the media engine did not answer the newcomer from the surviving party's session");
        return;
    };
    if !super::adopt_and_answer(inbound, invite, new_call_id, pending, answer, state) {
        return;
    }
    let new_key = state
        .call_actors
        .get_call(&pending.replaced_call_id)
        .map(|call| call.a_leg.dialog.call_id.clone());
    if let (Some(store), Some(new_key)) = (state.rtpengine_sessions.as_ref(), new_key) {
        // The newcomer holds the A-leg slot now, so its side is the session's
        // `from_tag`; each side keeps the shape and policy it had.
        let sides = crate::rtpengine::session::BridgeSides {
            anchor: session.party_shape(replaced_on_a_leg),
            peer: session.party_shape(!replaced_on_a_leg),
            anchor_ingress: session.party_ingress(replaced_on_a_leg),
            peer_ingress: session.party_ingress(!replaced_on_a_leg),
        };
        store.remove_followed(old_key, &new_key);
        store.insert(crate::rtpengine::session::MediaSession {
            call_id: new_key.clone(),
            rtpengine_call_id: session.rtpengine_id().to_string(),
            from_tag: replaced_tag.to_string(),
            to_tag: Some(survivor_tag.to_string()),
            bridge_sides: Some(sides),
            ..session.clone()
        });
    }
    info!(
        call_id = %pending.replaced_call_id,
        "{}: the newcomer took the replaced party's place on the engine call; the surviving \
         party, which bars session modification, keeps its media unchanged",
        pending.source.label()
    );
}

/// [`complete_in_place`] when the surviving party, on the A-leg
/// (`survivor_on_a_leg`) or the B-leg, bars session modification: whether it
/// did, and the target's 2xx was taken here rather than by a re-INVITE.
pub(crate) fn completed_in_place(
    state: &DispatcherState,
    call_id: &str,
    response: &SipMessage,
    (survivor_on_a_leg, response_source, old_anchor): (
        bool,
        std::net::SocketAddr,
        Option<&(String, crate::rtpengine::session::MediaSession)>,
    ),
) -> bool {
    let barred = state
        .call_actors
        .clone_leg(call_id, survivor_on_a_leg)
        .is_some_and(|leg| bars_session_modification(state, &leg));
    if barred {
        complete_in_place(
            state,
            call_id,
            survivor_on_a_leg,
            response,
            response_source,
            old_anchor,
        );
    }
    barred
}

/// The 2xx of a replacement target whose surviving party bars session
/// modification: give the target's answer to the call's own engine call under
/// the replaced party's tag, and keep the session under the A-leg Call-ID the
/// promotion left, which moved when the target replaced the caller.
///
/// `old_anchor` is the call's media session as it was before the promotion,
/// with the key it was stored under. Returns whether the engine took the
/// answer; on `false` the target is in the call with its media not pointed at
/// it, which is logged as the error it is.
pub(crate) fn complete_in_place(
    state: &DispatcherState,
    call_id: &str,
    survivor_on_a_leg: bool,
    response: &SipMessage,
    response_source: std::net::SocketAddr,
    old_anchor: Option<&(String, crate::rtpengine::session::MediaSession)>,
) -> bool {
    let Some((old_key, session)) = old_anchor else {
        error!(
            call_id = %call_id,
            "B2BUA transfer: the surviving party bars session modification and the call has no \
             media session to re-point at the target"
        );
        return false;
    };
    let (Some(survivor_tag), Some(replaced_tag)) = (
        session.offer_tag(survivor_on_a_leg),
        session.offer_tag(!survivor_on_a_leg),
    ) else {
        error!(call_id = %call_id, "B2BUA transfer: the media session names no tag for one of the parties, so the target's answer cannot be given to the engine");
        return false;
    };
    let answered = b2bua_transfer_rtpengine_answer(
        state,
        session.rtpengine_id(),
        survivor_tag,
        replaced_tag,
        &response.body,
        response.headers.call_id().map_or("", String::as_str),
        &crate::rtpengine::session::SideFlags {
            profile: session.profile.clone(),
            half: crate::rtpengine::session::ProfileHalf::Answer,
        },
        Some(&PartyIngress {
            source: response_source.ip(),
            policy: session.party_ingress(!survivor_on_a_leg),
        }),
        survivor_agreed_formats(state, call_id, survivor_on_a_leg),
    );
    if answered.is_none() {
        error!(
            call_id = %call_id,
            "B2BUA transfer: the media engine refused the target's answer in place of the \
             replaced party; the surviving party bars session modification, so its media \
             cannot be moved and the target hears nothing"
        );
        return false;
    }
    if let Some(store) = state.rtpengine_sessions.as_ref() {
        let new_key = state
            .call_actors
            .get_call(call_id)
            .map(|call| call.a_leg.dialog.call_id.clone());
        if let Some(new_key) = new_key.filter(|new_key| new_key != old_key) {
            // Removed first, which releases the engine call's parties (renamed
            // to the new key), and stored again, which keeps them: the engine
            // call lives on under the new key. Its id is named, as the old key
            // may have been it.
            store.remove_followed(old_key, &new_key);
            store.insert(crate::rtpengine::session::MediaSession {
                call_id: new_key.clone(),
                rtpengine_call_id: session.rtpengine_id().to_string(),
                ..session.clone()
            });
        }
    }
    info!(
        call_id = %call_id,
        rtpengine_call_id = %session.rtpengine_id(),
        "B2BUA transfer: the target took the replaced party's place on the engine call; the \
         surviving party, which bars session modification, keeps its media unchanged"
    );
    true
}
