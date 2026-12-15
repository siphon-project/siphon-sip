//! The offerless re-INVITE of a call the engine anchors, answered from the
//! session in force: the `200` repeats it, which makes it an offer (RFC 3261
//! §14.1), and the caller's ACK carries the answer (RFC 3264 §4).
//!
//! The `200` is put under the retransmission and 64*T1 machinery the initial
//! 2xx uses ([`register_unacked_answer`]), so a lost one is repeated and a
//! caller that never ACKs has its call ended (§13.3.1.4).

use super::ack::{MEDIA_ANCHOR_FAILED_REASON, NO_ANSWER_IN_ACK_REASON};
use crate::dispatcher::*;

/// Answer an offerless re-INVITE with the session in force toward the caller
/// and wait for the ACK that answers it. 488 when no session is in force.
pub(super) fn answer_offerless_refresh(
    inbound: &InboundMessage,
    message: &SipMessage,
    call_id: &str,
    state: &DispatcherState,
) {
    let in_force = state
        .call_actors
        .get_call(call_id)
        .and_then(|call| call.a_leg.dialog.last_sent_sdp.clone());
    let Some(sdp) = in_force else {
        warn!(%call_id, "B2BUA: an offerless re-INVITE on a leg with no session in force: 488");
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
        return;
    };
    let response = super::reinvite_in::build_one_legged_ok(
        inbound,
        message,
        call_id,
        sdp,
        &crate::b2bua::reoffer::AnswerExtras::default(),
        state,
    );
    // The 200's entry for its ACK comes first, then the marker that lets the
    // exchange be replayed and answered, then the send. Anything that can act
    // on the marker (a retransmitted INVITE on another worker replaying the
    // 200, and the ACK it draws) therefore finds the entry the ACK has to
    // remove. The other way round, that ACK completes the exchange while there
    // is no entry yet, and the entry registered after it is one nobody will ever
    // acknowledge: the sweep would end a healthy call at 64*T1. Registered
    // before anything is sent, a BYE for the dialog also waits for the ACK.
    let unacked = register_unacked_answer(call_id, &response, state);
    if let Some(cseq) = cseq_number(message) {
        state.call_actors.expect_refresh_answer(
            call_id,
            crate::b2bua::actor::PendingRefreshAnswer::new(
                cseq,
                top_via_branch(message).unwrap_or_default(),
                response.clone(),
            ),
        );
    }
    #[cfg(test)]
    after_marker_published(call_id, state);
    send_message_from(
        response.clone(),
        inbound.transport,
        inbound.remote_addr,
        inbound.connection_id,
        Some(inbound.local_addr),
        state,
    );
    start_2xx_retransmits(
        unacked,
        response,
        inbound.transport,
        inbound.remote_addr,
        inbound.connection_id,
        Some(inbound.local_addr),
        state,
    );
}

/// A re-INVITE from the caller while the offer its refresh's `200` made is
/// still outstanding (RFC 3261 §14.1, §14.2): answered here and never taken for
/// an exchange of its own. A copy of the refresh itself (same branch and CSeq)
/// gets its stored `200` again, an older CSeq `500`, anything else `491
/// Request Pending`. `true` when it was
/// answered. A re-INVITE from the callee meets the same exchange on the
/// pending re-INVITE guard the ordinary path takes ([`expect_refresh_answer`]
/// holds the caller's leg on it).
pub(super) fn answer_outstanding_refresh(
    inbound: &InboundMessage,
    message: &SipMessage,
    call_id: &str,
    state: &DispatcherState,
) -> bool {
    let Some(pending) = state.call_actors.refresh_in_progress(call_id) else {
        return false;
    };
    let cseq = cseq_number(message);
    let response = if cseq == Some(pending.cseq)
        && top_via_branch(message).as_deref() == Some(pending.branch.as_str())
    {
        // A copy of the INVITE the offer answers: the 200 again (RFC 3261
        // §17.2.1), and nothing armed twice.
        debug!(%call_id, "B2BUA: retransmitted re-INVITE during an offerless refresh: its 200 again");
        pending.response
    } else if cseq.is_some_and(|cseq| cseq < pending.cseq) {
        // An older request never replaces the newer exchange (RFC 3261 §12.2.2).
        debug!(%call_id, "B2BUA: out-of-order re-INVITE during an offerless refresh: 500");
        build_response(
            message,
            500,
            "Server Internal Error",
            state.identity.load().server.as_deref(),
            &[],
        )
    } else {
        debug!(%call_id, "B2BUA: re-INVITE during an offerless refresh's offer: 491");
        build_response(
            message,
            491,
            "Request Pending",
            state.identity.load().server.as_deref(),
            &[],
        )
    };
    send_message_from(
        response,
        inbound.transport,
        inbound.remote_addr,
        inbound.connection_id,
        Some(inbound.local_addr),
        state,
    );
    true
}

/// The topmost Via branch of `message`, the transaction it belongs to.
pub(super) fn top_via_branch(message: &SipMessage) -> Option<String> {
    message
        .headers
        .get("Via")
        .and_then(|raw| Via::parse_multi(raw).ok())
        .and_then(|vias| vias.into_iter().next())
        .and_then(|via| via.branch)
}

/// The number in a request's `CSeq`.
pub(super) fn cseq_number(message: &SipMessage) -> Option<u32> {
    message
        .headers
        .cseq()?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

/// The caller's ACK to the `200` of an offerless re-INVITE, which repeated the
/// session in force (RFC 3261 §14.1: an offer in a 2xx is answered in the ACK,
/// RFC 3264 §4). The answer is the caller's media as it now stands, so the
/// engine is told it the way a re-INVITE carrying it would be, and nothing is
/// relayed to the other party. A no-op unless this ACK answers such an offer.
///
/// An ACK with no answer, or an engine that refuses it, ends the call with a
/// BYE, as on the initial delayed offer.
///
/// `on_a_leg` names the dialog the ACK came in on: the caller's, or the winning
/// callee's for a refresh siphon answered beside a caller that bars session
/// modification.
pub(super) fn complete_refresh_answer(
    call_id: &str,
    ack: &SipMessage,
    on_a_leg: bool,
    state: &DispatcherState,
) {
    let Some(cseq) = cseq_number(ack) else {
        return;
    };
    if !state
        .call_actors
        .claim_refresh_answer(call_id, cseq, on_a_leg)
    {
        return;
    }
    let Some(answer) = sdp_in_body(message_content_type(ack), &ack.body) else {
        warn!(call_id = %call_id, "B2BUA: the caller ACKed the session refresh's offer without an answer (RFC 3264 §4); ending the call");
        b2bua_terminate_call_inner(call_id, Some(NO_ANSWER_IN_ACK_REASON), "b2bua", state);
        return;
    };
    let Some(a_leg_call_id) = state
        .call_actors
        .get_call(call_id)
        .map(|call| call.a_leg.dialog.call_id.clone())
    else {
        return;
    };
    let Some(answerer) = state.call_actors.clone_leg(call_id, on_a_leg) else {
        return;
    };
    match super::reinvite_in::reoffer_in_place_through_media_engine(
        state,
        &a_leg_call_id,
        on_a_leg,
        answerer.transport.remote_addr.ip(),
        &answerer.dialog.call_id,
        &answer,
    ) {
        ReofferOutcome::Rewritten(_) | ReofferOutcome::NotAnchored => {
            state
                .call_actors
                .set_leg_last_sdp(call_id, on_a_leg, &answer);
            state.call_actors.finish_refresh_answer(call_id);
        }
        ReofferOutcome::NoOfferTag => {
            warn!(call_id = %call_id, "B2BUA: the session has no tag for the caller to name to the media engine; ending the call");
            b2bua_terminate_call_inner(call_id, Some(MEDIA_ANCHOR_FAILED_REASON), "b2bua", state);
        }
        ReofferOutcome::Failed(error) => {
            // The engine took the answer neither in place nor at all (a changed
            // codec needs a replacement call, on ports the caller was never
            // told): the session cannot be kept as advertised.
            warn!(call_id = %call_id, %error, "B2BUA: the media engine cannot take the caller's answer to the session refresh's offer on the session it advertised; ending the call");
            b2bua_terminate_call_inner(call_id, Some(MEDIA_ANCHOR_FAILED_REASON), "b2bua", state);
        }
    }
}

/// What a test runs on the thread that has just published a refresh's marker,
/// before it goes any further: the point another worker's retransmitted INVITE
/// or the ACK could arrive at.
#[cfg(test)]
type MarkerHook = Box<dyn Fn(&DispatcherState) + Send + Sync>;

#[cfg(test)]
static MARKER_HOOKS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<String, MarkerHook>>,
> = std::sync::LazyLock::new(Default::default);

/// Run the hook a test set for `call_id`, once.
#[cfg(test)]
fn after_marker_published(call_id: &str, state: &DispatcherState) {
    let hook = MARKER_HOOKS
        .lock()
        .ok()
        .and_then(|mut hooks| hooks.remove(call_id));
    if let Some(hook) = hook {
        hook(state);
    }
}

/// Set the hook [`after_marker_published`] runs for `call_id`.
#[cfg(test)]
pub(crate) fn on_marker_published(call_id: &str, hook: MarkerHook) {
    if let Ok(mut hooks) = MARKER_HOOKS.lock() {
        hooks.insert(call_id.to_string(), hook);
    }
}
