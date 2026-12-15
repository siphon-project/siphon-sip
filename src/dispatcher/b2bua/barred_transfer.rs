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

/// Why a dialog takeover (an INVITE with `Replaces` adopted onto the call) is
/// refused: the surviving party bars session modification, and a takeover moves
/// its media only by re-INVITEing it. `None` when it does not bar it.
///
/// A transfer siphon dials itself moves the target onto the survivor's engine
/// call in place instead ([`survivor_offer`]); a takeover answers the newcomer
/// from a fresh engine call before the survivor is touched, which has no such
/// path yet.
pub(crate) fn takeover_refusal(state: &DispatcherState, survivor: &Leg) -> Option<&'static str> {
    bars_session_modification(state, survivor).then_some(
        "the surviving party bars session modification, and taking its peer's dialog over \
         would need a re-INVITE to it",
    )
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
