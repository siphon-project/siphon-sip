//! An offer the other party sends toward a barred leg (a hold, a resume, a new
//! address, by re-INVITE or UPDATE), answered by siphon and never relayed: the
//! barred party fails the call on any session modification
//! (see `session_modification_bar`).
//!
//! The offering party's new media is given to the media engine in place, on
//! the session that already anchors the call, so the barred party keeps the
//! address and ports it was signalled and the engine re-points only the
//! offering side. The offer is then answered from the session in force toward
//! the offering party, with the directions an answer owes it (RFC 3264 §6.1: a
//! `sendonly` hold is answered `recvonly`), the same answer
//! `@b2bua.on_reoffer`'s `offer.answer()` gives on a bridged call.

use crate::b2bua::reoffer::{AnswerExtras, ReofferDecision};
use crate::dispatcher::*;

/// Answer `message`, an offer from the A-leg (`offerer.from_a_leg`) or the
/// winning B-leg, here, because the other party's leg is barred. `early` is an
/// UPDATE on the early dialog; `in_force` is the description the offering party
/// had given before it. `what` names the request in the log.
#[allow(clippy::too_many_arguments)]
pub fn answer_offer_toward_barred_leg(
    inbound: &InboundMessage,
    message: &SipMessage,
    call_id: &str,
    offerer: Offerer<'_>,
    early: bool,
    in_force: Option<Vec<u8>>,
    what: &str,
    state: &DispatcherState,
) {
    debug!(call_id = %call_id, from_a_leg = offerer.from_a_leg, what, "B2BUA: answering an offer toward a barred leg here");
    // `@b2bua.on_reoffer` still decides: a refusal, or an answer of the
    // script's own, stands. A relay is not possible, so it becomes siphon's
    // own answer, as does `offer.answer()` without an SDP.
    let hook = run_reoffer_hook(
        call_id,
        inbound,
        message,
        offerer,
        early,
        in_force.as_deref(),
        state,
    );
    let decision = match hook.decision {
        ReofferDecision::Relay => ReofferDecision::TakeOver {
            sdp: None,
            extras: AnswerExtras::default(),
        },
        decision => decision,
    };
    let answers_from_session = matches!(decision, ReofferDecision::TakeOver { sdp: None, .. });
    if answers_from_session && !move_offerer_in_place(inbound, message, call_id, offerer, state) {
        let response = build_response(
            message,
            488,
            "Not Acceptable Here",
            state.identity.load().server.as_deref(),
            &[],
        );
        send_message_from(
            response,
            inbound.transport,
            inbound.remote_addr,
            inbound.connection_id,
            Some(inbound.local_addr),
            state,
        );
        restore_offerer_sdp(call_id, offerer, in_force, state);
        notify_reoffer_refused_here(call_id, hook.facts, 488, state);
        return;
    }
    // The held exchange is marked once the 200 waits for its ACK and before it
    // goes out, so the ACK it draws finds both.
    let response = decide_reoffer_here_then(
        inbound,
        message,
        call_id,
        offerer,
        early,
        in_force.as_deref(),
        &decision,
        state,
        |response| expect_answer_in_ack(message, response, call_id, offerer.from_a_leg, state),
    );
    if response.status_code().is_some_and(|code| code >= 300) {
        restore_offerer_sdp(call_id, offerer, in_force, state);
    }
    notify_reoffer_response(call_id, hook.facts, &response, true, state);
}

/// Give the media engine the offering party's new description in place, on the
/// session anchoring the call, so the barred party's ports stay as signalled.
/// `true` when the offer can be answered from the session in force: the engine
/// took it, the request carries no offer, or the call's media is not anchored
/// (the parties then send to each other as before). `false` when the engine
/// refused it or cannot name the offering party.
fn move_offerer_in_place(
    inbound: &InboundMessage,
    message: &SipMessage,
    call_id: &str,
    offerer: Offerer<'_>,
    state: &DispatcherState,
) -> bool {
    let Some(offer) = description_given(message) else {
        return true;
    };
    let Some((engine_call_id, offerer_sip_call_id)) =
        state.call_actors.get_call(call_id).map(|call| {
            let offerer_dialog = if offerer.from_a_leg {
                call.a_leg.dialog.call_id.clone()
            } else {
                call.winner
                    .and_then(|index| call.b_legs.get(index))
                    .map(|leg| leg.dialog.call_id.clone())
                    .unwrap_or_default()
            };
            (call.a_leg.dialog.call_id.clone(), offerer_dialog)
        })
    else {
        return false;
    };
    match reoffer_in_place_through_media_engine(
        state,
        &engine_call_id,
        offerer.from_a_leg,
        inbound.remote_addr.ip(),
        &offerer_sip_call_id,
        &offer,
    ) {
        ReofferOutcome::Rewritten(_) | ReofferOutcome::NotAnchored => true,
        ReofferOutcome::NoOfferTag => {
            warn!(call_id = %call_id, "B2BUA: an offer toward a barred leg from a party the media engine has no tag for: 488");
            false
        }
        ReofferOutcome::Failed(error) => {
            warn!(call_id = %call_id, %error, "B2BUA: the media engine cannot take an offer toward a barred leg in place: 488");
            false
        }
    }
}

/// An offerless re-INVITE siphon answered `200` with the session in force has
/// made that session an offer (RFC 3261 §14.1), and the offerer's ACK carries
/// the answer (RFC 3264 §4): the exchange is held until it comes, and the ACK
/// takes it to the media engine in place, under the offerer's tag
/// ([`super::refresh_answer::complete_refresh_answer`]). The barred party is
/// never asked.
fn expect_answer_in_ack(
    message: &SipMessage,
    response: &SipMessage,
    call_id: &str,
    from_a_leg: bool,
    state: &DispatcherState,
) {
    let offered_here = message.method() == Some(&Method::Invite)
        && description_given(message).is_none()
        && response.status_code() == Some(200)
        && !response.body.is_empty();
    if !offered_here {
        return;
    }
    let Some(cseq) = super::refresh_answer::cseq_number(message) else {
        return;
    };
    state.call_actors.expect_refresh_answer(
        call_id,
        crate::b2bua::actor::PendingRefreshAnswer::new(
            cseq,
            super::refresh_answer::top_via_branch(message).unwrap_or_default(),
            response.clone(),
        )
        .on_leg(from_a_leg),
    );
}
