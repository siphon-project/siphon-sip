//! Per-site proof that the engine command whose SDP goes to an established
//! party carries the numbers that party agreed (RFC 3264 §8.3.2), and that the
//! SDP it gets on the wire keeps them.
//!
//! The test engine's own SDP always says `telephone-event` 101, so a party on
//! another number is only sent its own when the command names it. Every test
//! has two runs: the party's agreement in place, and the same flow with the
//! agreement cleared, where the command names nothing and the engine's own
//! number comes through. That second run is what shows the first one's number
//! came from the stamp.

use super::dial_bridge_test_harness::{
    answered_caller_on_event, bridging_dispatcher, controller_owning, dial, in_dialog_response,
    invite_to, reinvites_to, sent_until, Caller, CALLER,
};
use super::originate_test_harness::{drain, phone_offer, phone_response, phone_sends, socket};
use super::*;
use crate::rtpengine::test_native_engine::{NativeCommand, NativeTestEngine};

/// The caller's own number for `telephone-event`.
const OWN_EVENT: u8 = 96;
/// The engine's own.
const ENGINE_EVENT: u8 = 101;

/// The numbers `body` gives `telephone-event` at 8000.
pub(super) fn event_numbers(body: &[u8]) -> Vec<u8> {
    crate::media::sdp::agreed_formats(body, body)
        .into_iter()
        .filter(|format| format.encoding == "telephone-event" && format.clock_rate == 8000)
        .map(|format| format.payload_type)
        .collect()
}

/// The numbers a command's stamped formats give `telephone-event`.
pub(super) fn stamped_events(command: &NativeCommand) -> Vec<u8> {
    command
        .receiver_formats
        .iter()
        .filter(|format| format.encoding == "telephone-event")
        .map(|format| format.payload_type)
        .collect()
}

/// Forget what was sent the caller, so it has agreed nothing yet.
pub(super) fn clear_agreement(state: &DispatcherState, caller: &Caller) {
    state
        .call_actors
        .get_call_mut(&caller.internal_call_id)
        .expect("the caller's call")
        .a_leg
        .dialog
        .last_sent_sdp = None;
}

/// The two runs of one site: with the agreement and without. `with` is what
/// the site produced with it, `without` what it produced with it cleared.
pub(super) struct Runs<T> {
    pub(super) with: T,
    pub(super) without: T,
}

impl Runs<(NativeCommand, Vec<u8>)> {
    /// Assert the site stamped `OWN_EVENT` on its command and sent it on the
    /// wire, and that without the agreement it stamped nothing and the
    /// engine's own number went out.
    pub(super) fn assert_keeps_the_agreed_number(&self, site: &str) {
        assert_eq!(
            stamped_events(&self.with.0),
            vec![OWN_EVENT],
            "{site}: command"
        );
        assert_eq!(event_numbers(&self.with.1), vec![OWN_EVENT], "{site}: wire");
        assert!(
            stamped_events(&self.without.0).is_empty(),
            "{site}: no agreement, nothing stamped"
        );
        assert_eq!(
            event_numbers(&self.without.1),
            vec![ENGINE_EVENT],
            "{site}: no agreement, the engine's own number"
        );
    }
}

const DESK: &str = "198.51.100.171:5060";

/// `dial {on_answer: bridge, offer: early}` to a desk phone that answers in its
/// 2xx. The bridge's answer from the engine, given the phone's answer, is what
/// the caller is re-INVITEd with. Returns that `answer` command and the
/// caller's re-INVITE body.
async fn early_offer_bridge(keep_agreement: bool) -> (NativeCommand, Vec<u8>) {
    let engine = NativeTestEngine::start().await;
    let dispatcher = bridging_dispatcher(&engine);
    let caller = answered_caller_on_event(
        &dispatcher,
        "site-offered@192.0.2.10",
        CALLER,
        "rtp_passthrough",
        OWN_EVENT,
    );
    if !keep_agreement {
        clear_agreement(&dispatcher.state, &caller);
    }
    let controller = controller_owning(
        "site-offered",
        dispatcher,
        &caller,
        "site-offered",
        "hangup",
    );
    let (reply, _) = dial(
        &controller,
        "site-offered",
        serde_json::json!({
            "on_answer": "bridge",
            "offer": "early",
            "targets": [format!("sip:300@{DESK}")],
        }),
    )
    .await;
    assert_eq!(reply["status"], "ok", "{reply}");
    let state = &controller.dispatcher.state;
    let udp = &controller.dispatcher.udp;
    let desk = invite_to(&drain(udp), DESK);
    phone_sends(
        state,
        socket(DESK),
        &phone_response(
            &desk,
            200,
            "OK",
            "desk-tag",
            &format!("sip:300@{DESK}"),
            Some(&phone_offer("198.51.100.171")),
        ),
    );
    let sent = sent_until(udp, |sent| !reinvites_to(sent, CALLER).is_empty()).await;
    let to_caller = reinvites_to(&sent, CALLER).remove(0);
    let answer = engine
        .commands("answer")
        .pop()
        .expect("the engine was given the phone's answer");
    phone_sends(
        state,
        socket(CALLER),
        &in_dialog_response(
            &to_caller,
            200,
            "OK",
            "sip:15550100001@192.0.2.10:5060",
            Some(&phone_offer("192.0.2.10")),
        ),
    );
    (answer, to_caller.body)
}

/// bridge_offered: the engine's answer to the early-offered phone's 2xx goes to
/// the caller, the anchor, as its re-INVITE. The plan's own negotiating step is
/// not run there (the phone's INVITE already carried it out), so the anchor's
/// answer is the one command that names a receiver.
#[tokio::test(flavor = "multi_thread")]
async fn bridge_offered_answers_the_anchor_on_its_agreed_numbers() {
    Runs {
        with: early_offer_bridge(true).await,
        without: early_offer_bridge(false).await,
    }
    .assert_keeps_the_agreed_number("bridge_offered anchor answer");
}

// ---------------------------------------------------------------------------
// A re-INVITE or UPDATE relayed through the engine: the offer to the other
// party (reinvite_in) and the answer to the offerer (response/reinvite for an
// INVITE, update_media for an UPDATE).
// ---------------------------------------------------------------------------

use super::dialog_state_events_tests::{inbound, wire};
use super::dialog_state_transfer_tests::response_to_phone;
use super::reoffer_ingress_tests::{accepts, acks, callee_of, caller_of, relayed_to, request_from};
use super::transfer_ingress_tests::{anchored, OPEN};

/// An SDP with `telephone-event` on `event`.
fn sdp_on(event: u8) -> String {
    format!(
        concat!(
            "v=0\r\no=- 1 1 IN IP4 192.0.2.50\r\ns=-\r\nc=IN IP4 192.0.2.50\r\nt=0 0\r\n",
            "m=audio 40000 RTP/AVP 0 {event}\r\n",
            "a=rtpmap:0 PCMU/8000\r\na=rtpmap:{event} telephone-event/8000\r\n",
        ),
        event = event
    )
}

/// The caller re-offers with `method`, on its own number. Returns the
/// `reoffer` and `answer` commands, the request relayed to the callee, and the
/// 200 the caller is sent. `caller_agrees` and `callee_agrees` are the numbers
/// the parties have agreed, `None` for a party that has agreed nothing.
async fn relayed_reoffer(
    method: &str,
    caller_agrees: Option<u8>,
    callee_agrees: Option<u8>,
) -> (NativeCommand, NativeCommand, SipMessage, SipMessage) {
    let engine = NativeTestEngine::start().await;
    let call = anchored(48000, &engine, OPEN).await;
    let (caller, callee) = (caller_of(&call), callee_of(&call));
    acks(&call.dispatcher.state, &caller);
    let state = &call.dispatcher.state;
    for (on_a_leg, agreed) in [(true, caller_agrees), (false, callee_agrees)] {
        match agreed {
            Some(event) => {
                state.call_actors.set_leg_last_sdp(
                    &call.call_id(),
                    on_a_leg,
                    sdp_on(event).as_bytes(),
                );
                state.call_actors.set_leg_sent_sdp(
                    &call.call_id(),
                    on_a_leg,
                    sdp_on(event).into_bytes(),
                );
            }
            None => {
                let mut held = state
                    .call_actors
                    .get_call_mut(&call.call_id())
                    .expect("the call");
                let winner = held.winner;
                let leg = if on_a_leg {
                    Some(&mut held.a_leg)
                } else {
                    winner.and_then(|index| held.b_legs.get_mut(index))
                };
                leg.expect("the leg").dialog.last_sent_sdp = None;
            }
        }
    }
    let _ = wire(&call.dispatcher);
    // The caller's own offer carries its number, so the agreement the answer
    // is read against is still there when the callee answers.
    let body = sdp_on(caller_agrees.unwrap_or(OWN_EVENT));
    let (raw, message) = request_from(&caller, method, 2, Some(&body));
    let arrived = inbound(&caller.address, &raw);
    tokio::task::block_in_place(|| match method {
        "INVITE" => handle_b2bua_reinvite(arrived, message, state),
        _ => handle_b2bua_update(arrived, message, state),
    });
    let relayed = relayed_to(&wire(&call.dispatcher), &callee.address, method);
    accepts(&call, &call.call_id(), &callee.address, &relayed);
    let to_caller = response_to_phone(&wire(&call.dispatcher), &caller.address, 200);
    let reoffer = engine.commands("reoffer").pop().expect("a re-offer");
    let answer = engine.commands("answer").pop().expect("an answer");
    (reoffer, answer, relayed, to_caller)
}

/// reinvite_in (the offer relayed to the callee) and, per method, the answer
/// the caller is sent: response/reinvite for an INVITE, update_media for an
/// UPDATE.
#[tokio::test(flavor = "multi_thread")]
async fn a_relayed_reoffer_and_its_answer_keep_each_partys_agreed_numbers() {
    for method in ["INVITE", "UPDATE"] {
        let (reoffer, answer, relayed, to_caller) =
            relayed_reoffer(method, Some(OWN_EVENT), Some(97)).await;
        assert_eq!(
            stamped_events(&reoffer),
            vec![97],
            "{method}: offer command"
        );
        assert_eq!(
            event_numbers(&relayed.body),
            vec![97],
            "{method}: offer wire"
        );
        assert_eq!(
            stamped_events(&answer),
            vec![OWN_EVENT],
            "{method}: answer command"
        );
        assert_eq!(
            event_numbers(&to_caller.body),
            vec![OWN_EVENT],
            "{method}: answer wire"
        );

        // Control: neither party has agreed anything, so nothing is stamped and
        // the engine's own number comes through on both.
        let (reoffer, answer, relayed, to_caller) = relayed_reoffer(method, None, None).await;
        assert!(
            stamped_events(&reoffer).is_empty(),
            "{method}: no agreement"
        );
        assert_eq!(event_numbers(&relayed.body), vec![ENGINE_EVENT], "{method}");
        assert!(stamped_events(&answer).is_empty(), "{method}: no agreement");
        assert_eq!(
            event_numbers(&to_caller.body),
            vec![ENGINE_EVENT],
            "{method}"
        );
    }
}
