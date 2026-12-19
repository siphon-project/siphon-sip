//! A bridge re-INVITE answered `491 Request Pending` is sent again after the
//! RFC 3261 §14.1 wait instead of failing the bridge, and a re-INVITE whose
//! only obstacle is an ACK not yet through is held for it instead of being
//! answered `491`.
//!
//! The bridge half is driven the way the other bridge tests are (control
//! frames in, the wire read off the egress channel); the hold half on an
//! offerless dial whose caller has not ACKed yet. Time is the sweep's `now`,
//! moved past each deadline, so no test sleeps through a §14.1 wait.

use std::time::{Duration, Instant};

use super::control_bridge_media_tests::{
    accepts, bridge_offer_to, caller_accepts, last, second_leg,
};
use super::control_dial_delayed_offer_tests::{
    relayed_200, to_caller, to_phone, DelayedDial, Sent, CALLER_ANSWER, PHONE,
};
use super::dial_bridge_test_harness::{
    answered_caller, bridging_dispatcher, caller_sends, command, controller_owning, eventually,
    in_dialog_response, reinvites_to, CALLER,
};
use super::originate_test_harness::{drain, phone_sends, socket};
use super::*;
use crate::rtpengine::test_native_engine::NativeTestEngine;

/// No `BridgeFailed` on either leg.
const NO_FAILURES: [Vec<serde_json::Value>; 2] = [Vec::new(), Vec::new()];

/// Past every §14.1 wait (at most 4 s).
const PAST_THE_WAIT: Duration = Duration::from_secs(5);

/// The stages of the `BridgeFailed` published for `sip_call_id` since the last
/// look.
fn bridge_failures(sip_call_id: &str) -> Vec<serde_json::Value> {
    crate::control::channel_event_capture::take(sip_call_id)
        .into_iter()
        .filter(|(event, _)| event == "BridgeFailed")
        .map(|(_, payload)| payload["stage"].clone())
        .collect()
}

/// The party at `address` answers the bridge's re-INVITE `offer` 491.
fn glares(state: &DispatcherState, address: &str, offer: &SipMessage, contact: &str) {
    phone_sends(
        state,
        socket(address),
        &in_dialog_response(offer, 491, "Request Pending", contact, None),
    );
}

fn cseq_number(message: &SipMessage) -> u32 {
    message
        .headers
        .get("CSeq")
        .and_then(|cseq| cseq.split_whitespace().next())
        .and_then(|number| number.parse().ok())
        .expect("a CSeq number")
}

/// An SDP body without its `o=` line, whose version each new offer bumps.
fn session_body(message: &SipMessage) -> Vec<String> {
    String::from_utf8_lossy(&message.body)
        .lines()
        .filter(|line| !line.starts_with("o="))
        .map(str::to_string)
        .collect()
}

/// A caller and a peer a controller owns, and the bridge between them asked
/// for, its offer to the peer already on the wire.
struct Bridging {
    engine: NativeTestEngine,
    controller: super::control_originate_tests::Controller,
    caller: super::dial_bridge_test_harness::Caller,
    peer: super::dial_bridge_test_harness::Caller,
    peer_address: &'static str,
    offer: SipMessage,
}

impl Bridging {
    async fn start(name: &str, peer_address: &'static str) -> Bridging {
        let engine = NativeTestEngine::start().await;
        let dispatcher = bridging_dispatcher(&engine);
        let caller = answered_caller(&dispatcher, &format!("{name}@192.0.2.10"));
        let controller = controller_owning(name, dispatcher, &caller, "anchor", "hangup");
        let peer = second_leg(
            &controller,
            &format!("{name}-peer@198.51.100.170"),
            peer_address,
            "peer",
        );
        crate::control::channel_event_capture::watch(&caller.call_id);
        crate::control::channel_event_capture::watch(&peer.call_id);
        drain(&controller.dispatcher.udp);
        let (reply, _) = command(
            &controller,
            "bridge",
            "anchor",
            serde_json::json!({ "with": "peer" }),
        )
        .await;
        assert_eq!(reply["status"], "ok", "{reply}");
        let offer = bridge_offer_to(&controller.dispatcher.udp, peer_address).await;
        Bridging {
            engine,
            controller,
            caller,
            peer,
            peer_address,
            offer,
        }
    }

    fn state(&self) -> &DispatcherState {
        &self.controller.dispatcher.state
    }

    fn udp(&self) -> &flume::Receiver<OutboundMessage> {
        &self.controller.dispatcher.udp
    }

    fn peer_contact(&self) -> String {
        format!("sip:15550100001@{}", self.peer_address)
    }

    /// The peer answers the outstanding offer 491 and the sweep runs past the
    /// wait: the re-INVITE it sends again, if any.
    async fn peer_glares_and_waits(&mut self) -> Option<SipMessage> {
        glares(
            self.state(),
            self.peer_address,
            &self.offer,
            &self.peer_contact(),
        );
        self.sweep_past_the_wait();
        let again = reinvites_to(&drain(self.udp()), self.peer_address)
            .into_iter()
            .next();
        if let Some(again) = &again {
            self.offer = again.clone();
        }
        again
    }

    fn sweep_past_the_wait(&self) {
        sweep_bridge_glare_at(self.state(), Instant::now() + PAST_THE_WAIT);
    }

    fn both_failures(&self) -> [Vec<serde_json::Value>; 2] {
        [
            bridge_failures(&self.caller.call_id),
            bridge_failures(&self.peer.call_id),
        ]
    }
}

/// A peer that answers the bridge's offer 491 is offered again after the
/// §14.1 wait, on a new transaction (higher CSeq), and accepting that forms the
/// bridge. Nothing is failed meanwhile and nothing is left pending after.
#[tokio::test(flavor = "multi_thread")]
async fn a_bridge_offer_answered_491_is_retried_and_the_bridge_forms() {
    let bridging = Bridging::start("glare-offer", "198.51.100.171:5060").await;
    let pair = last(&bridging.engine, "offer").call_id;
    let first = bridging.offer.clone();
    glares(
        bridging.state(),
        bridging.peer_address,
        &first,
        &bridging.peer_contact(),
    );
    assert_eq!(bridging.both_failures(), NO_FAILURES, "not failed");
    assert_eq!(pending_bridge_glare(bridging.state()), (1, 0));
    // Nothing goes before the wait is up.
    sweep_bridge_glare_at(bridging.state(), Instant::now());
    assert!(reinvites_to(&drain(bridging.udp()), bridging.peer_address).is_empty());

    bridging.sweep_past_the_wait();
    let again = reinvites_to(&drain(bridging.udp()), bridging.peer_address)
        .into_iter()
        .next()
        .expect("the offer is sent again");
    assert!(cseq_number(&again) > cseq_number(&first));
    assert_ne!(
        again.headers.get("Via"),
        first.headers.get("Via"),
        "a new transaction"
    );
    assert_eq!(
        session_body(&again),
        session_body(&first),
        "the same offer, at the next o= version (RFC 3264 §8)"
    );

    accepts(
        bridging.state(),
        bridging.peer_address,
        &again,
        &bridging.peer_contact(),
    );
    caller_accepts(bridging.state(), bridging.udp(), &bridging.caller).await;
    assert!(
        eventually(|| bridging.engine.held_count() == 1 && bridging.engine.holds(&pair)).await,
        "the bridge formed on the fresh session"
    );
    assert_eq!(bridging.both_failures(), NO_FAILURES);
    bridging.sweep_past_the_wait();
    assert_eq!(pending_bridge_glare(bridging.state()), (0, 0));
}

/// A 491 on every try fails the bridge after [`GLARE_RETRIES`] retries, at
/// the stage it was in, and leaves nothing pending.
#[tokio::test(flavor = "multi_thread")]
async fn a_bridge_offer_answered_491_past_the_retry_cap_fails_the_bridge() {
    let mut bridging = Bridging::start("glare-spent", "198.51.100.172:5060").await;
    for attempt in 1..=GLARE_RETRIES {
        assert!(
            bridging.peer_glares_and_waits().await.is_some(),
            "retry {attempt} is sent"
        );
        assert_eq!(bridging.both_failures(), NO_FAILURES, "retry {attempt}");
    }
    assert!(
        bridging.peer_glares_and_waits().await.is_none(),
        "no retry past the cap"
    );
    assert_eq!(
        bridging.both_failures(),
        [
            vec![serde_json::json!("offering_peer")],
            vec![serde_json::json!("offering_peer")]
        ]
    );
    assert_eq!(pending_bridge_glare(bridging.state()), (0, 0));
}

/// The anchor answering its half 491 is retried the same way, and accepting
/// the retry forms the bridge.
#[tokio::test(flavor = "multi_thread")]
async fn a_bridge_answer_answered_491_is_retried_and_the_bridge_forms() {
    let bridging = Bridging::start("glare-answer", "198.51.100.173:5060").await;
    let pair = last(&bridging.engine, "offer").call_id;
    accepts(
        bridging.state(),
        bridging.peer_address,
        &bridging.offer,
        &bridging.peer_contact(),
    );
    let to_anchor = bridge_offer_to(bridging.udp(), CALLER).await;
    let anchor_contact = format!("sip:15550100001@{CALLER}");
    glares(bridging.state(), CALLER, &to_anchor, &anchor_contact);
    assert_eq!(bridging.both_failures(), NO_FAILURES, "not failed");
    assert_eq!(pending_bridge_glare(bridging.state()), (1, 0));

    bridging.sweep_past_the_wait();
    let again = reinvites_to(&drain(bridging.udp()), CALLER)
        .into_iter()
        .next()
        .expect("the anchor's half is sent again");
    assert!(cseq_number(&again) > cseq_number(&to_anchor));
    assert_eq!(session_body(&again), session_body(&to_anchor));
    accepts(bridging.state(), CALLER, &again, &anchor_contact);
    assert!(eventually(|| bridging.engine.held_count() == 1 && bridging.engine.holds(&pair)).await);
    assert_eq!(bridging.both_failures(), NO_FAILURES);
    assert_eq!(pending_bridge_glare(bridging.state()), (0, 0));
}

/// A hangup during the wait cancels the retry: nothing is sent once the wait
/// is up and nothing is left pending.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_that_ends_during_the_wait_leaves_no_retry_pending() {
    let bridging = Bridging::start("glare-hangup", "198.51.100.174:5060").await;
    glares(
        bridging.state(),
        bridging.peer_address,
        &bridging.offer,
        &bridging.peer_contact(),
    );
    assert_eq!(pending_bridge_glare(bridging.state()), (1, 0));
    caller_sends(bridging.state(), &bridging.caller, "BYE", "2 BYE");
    assert!(eventually(|| bridging.engine.held_count() == 0).await);
    drain(bridging.udp());

    bridging.sweep_past_the_wait();
    assert!(
        reinvites_to(&drain(bridging.udp()), bridging.peer_address).is_empty(),
        "no re-INVITE after the hangup"
    );
    assert_eq!(pending_bridge_glare(bridging.state()), (0, 0));
}

/// The phone's re-INVITE on the dialog `invite` formed, with `sdp`, and the
/// inbound frame it arrives in.
fn phone_reinvite(invite: &SipMessage, cseq: u32, branch: &str) -> (InboundMessage, SipMessage) {
    let header = |name: &str| invite.headers.get(name).cloned().expect("a header");
    let sdp = concat!(
        "v=0\r\n",
        "o=phone 7 8 IN IP4 198.51.100.7\r\n",
        "s=-\r\n",
        "c=IN IP4 198.51.100.7\r\n",
        "t=0 0\r\n",
        "m=audio 30002 RTP/AVP 0\r\n",
        "a=rtpmap:0 PCMU/8000\r\n",
    );
    let raw = format!(
        concat!(
            "INVITE sip:server@192.0.2.1:5060 SIP/2.0\r\n",
            "Via: SIP/2.0/UDP {phone};branch=z9hG4bK-phone-{branch}\r\n",
            "Max-Forwards: 70\r\n",
            "From: {to};tag=phone-tag\r\n",
            "To: {from}\r\n",
            "Call-ID: {call_id}\r\n",
            "CSeq: {cseq} INVITE\r\n",
            "Contact: <sip:201@{phone}>\r\n",
            "Content-Type: application/sdp\r\n",
            "Content-Length: {length}\r\n",
            "\r\n",
            "{sdp}",
        ),
        phone = PHONE,
        branch = branch,
        to = header("To"),
        from = header("From"),
        call_id = header("Call-ID"),
        cseq = cseq,
        length = sdp.len(),
        sdp = sdp,
    );
    let message = parse_sip_message_bytes(raw.as_bytes()).expect("the re-INVITE parses");
    let inbound = InboundMessage {
        client_transport: None,
        connection_id: ConnectionId::default(),
        transport: Transport::Udp,
        local_addr: "192.0.2.1:5060".parse().expect("an address"),
        remote_addr: PHONE.parse().expect("an address"),
        data: Bytes::from(raw),
    };
    (inbound, message)
}

fn statuses(sent: &[&Sent]) -> Vec<u16> {
    sent.iter()
        .filter_map(|sent| sent.message.status_code())
        .collect()
}

/// An offerless dial the phone has answered and the caller has not yet ACKed:
/// the caller's dialog is not confirmed, so a re-INVITE from the phone finds
/// its target leg unACKed.
async fn answered_not_acked() -> (DelayedDial, SipMessage, SipMessage) {
    let dial = DelayedDial::dial(&[PHONE], "rtp_to_srtp").await;
    let invite = dial.phone_answers_with_an_offer();
    let caller_200 = relayed_200(&dial.wire());
    (dial, invite, caller_200)
}

/// A re-INVITE that arrives before the ACK of its target leg's 2xx is held:
/// a 100 stops its retransmissions, it is neither refused nor forwarded, a
/// retransmission of it is absorbed, and once the ACK is through it is handled
/// as if it had just arrived.
#[tokio::test(flavor = "multi_thread")]
async fn a_reinvite_before_the_ack_is_held_and_handled_after_it() {
    let (dial, invite, caller_200) = answered_not_acked().await;
    let (inbound, reinvite) = phone_reinvite(&invite, 2, "held");
    handle_b2bua_reinvite(inbound.clone(), reinvite.clone(), &dial.state);
    let sent = dial.wire();
    assert_eq!(statuses(&to_phone(&sent)), vec![100], "held, not 491");
    assert!(to_caller(&sent).is_empty(), "not forwarded yet");
    assert_eq!(pending_bridge_glare(&dial.state), (0, 1));

    // Its retransmission is absorbed into the hold.
    handle_b2bua_reinvite(inbound, reinvite, &dial.state);
    assert!(statuses(&to_phone(&dial.wire())).is_empty());
    // Still unACKed: a sweep before the deadline leaves it held.
    sweep_bridge_glare_at(&dial.state, Instant::now());
    assert!(dial.wire().is_empty());

    dial.caller_acks(&caller_200, Some(CALLER_ANSWER));
    dial.wire();
    sweep_bridge_glare_at(&dial.state, Instant::now());
    let sent = dial.wire();
    assert!(
        to_caller(&sent).iter().any(|sent| sent.is(Method::Invite)),
        "handed on once the ACK is through: {:?}",
        sent.iter()
            .map(|sent| (sent.destination, sent.message.method().cloned()))
            .collect::<Vec<_>>()
    );
    assert!(!statuses(&to_phone(&sent)).contains(&491));
    assert_eq!(pending_bridge_glare(&dial.state), (0, 0));
}

/// No ACK within the hold's bound: the held re-INVITE is answered 491 after
/// all, and nothing is left pending.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_reinvite_with_no_ack_in_time_is_answered_491() {
    let (dial, invite, _caller_200) = answered_not_acked().await;
    let (inbound, reinvite) = phone_reinvite(&invite, 2, "timeout");
    handle_b2bua_reinvite(inbound, reinvite, &dial.state);
    assert_eq!(statuses(&to_phone(&dial.wire())), vec![100]);

    sweep_bridge_glare_at(&dial.state, Instant::now() + HELD_REINVITE_TIMEOUT);
    let sent = dial.wire();
    assert_eq!(statuses(&to_phone(&sent)), vec![491]);
    assert!(to_caller(&sent).is_empty());
    assert_eq!(pending_bridge_glare(&dial.state), (0, 0));
}

/// A second, different re-INVITE while one is held is genuine glare and is
/// answered 491 at once; the held one is still handled.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_reinvite_while_one_is_held_is_answered_491() {
    let (dial, invite, _caller_200) = answered_not_acked().await;
    let (inbound, reinvite) = phone_reinvite(&invite, 2, "first");
    handle_b2bua_reinvite(inbound, reinvite, &dial.state);
    dial.wire();
    let (inbound, reinvite) = phone_reinvite(&invite, 3, "second");
    handle_b2bua_reinvite(inbound, reinvite, &dial.state);
    assert_eq!(statuses(&to_phone(&dial.wire())), vec![491]);
    assert_eq!(pending_bridge_glare(&dial.state), (0, 1));
    sweep_bridge_glare_at(&dial.state, Instant::now() + HELD_REINVITE_TIMEOUT);
    assert_eq!(pending_bridge_glare(&dial.state), (0, 0));
}

/// Many holds and retries, every one acted on or abandoned: both tables drain
/// back to zero.
#[tokio::test(flavor = "multi_thread")]
async fn held_reinvites_drain_to_zero() {
    for round in 0..20u32 {
        let (dial, invite, caller_200) = answered_not_acked().await;
        let (inbound, reinvite) = phone_reinvite(&invite, 2, &format!("leak-{round}"));
        handle_b2bua_reinvite(inbound, reinvite, &dial.state);
        assert_eq!(pending_bridge_glare(&dial.state), (0, 1));
        if round % 2 == 0 {
            dial.caller_acks(&caller_200, Some(CALLER_ANSWER));
            sweep_bridge_glare_at(&dial.state, Instant::now());
        } else {
            sweep_bridge_glare_at(&dial.state, Instant::now() + HELD_REINVITE_TIMEOUT);
        }
        assert_eq!(pending_bridge_glare(&dial.state), (0, 0), "round {round}");
    }
}
