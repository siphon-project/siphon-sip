//! The survivor's answer to the re-INVITE that re-points its media after a
//! siphon-terminated transfer, on an anchored call.
//!
//! The re-INVITE carries what the media engine gave for the survivor when the
//! target answered: the engine's offer/answer for the pair is already complete
//! when it goes out. The survivor's `200` therefore answers an offer the engine
//! never has open, and is no `answer` to send it. When that `200` repeats the
//! survivor's description (same `o=` version, RFC 3264 §8) there is nothing for
//! the engine to learn. When it changes it (a new address, port, codec or key)
//! the engine takes it in place under the survivor's tag, so media reaches the
//! survivor where it now says it is, and the ports it was signalled stay.

use super::dialog_state_events_tests::{header, wire};
use super::dialog_state_transfer_tests::{
    host_of, in_dialog, respond, sent_invite_to, Established,
};
use super::transfer_ingress_tests::{anchored, refers, sdp_naming, target_answers, OPEN};
use super::*;
use crate::rtpengine::test_native_engine::{NativeCommand, NativeTestEngine};

/// Where the survivor's changed description says its media now is.
const MOVED_TO: &str = "198.51.100.88";

/// The commands of kind `name` the engine was sent on `engine_call_id`.
fn sent_on(engine: &NativeTestEngine, name: &str, engine_call_id: &str) -> Vec<NativeCommand> {
    engine
        .commands(name)
        .into_iter()
        .filter(|command| command.call_id == engine_call_id)
        .collect()
}

/// The survivor at `address` answers `reinvite` 200 with `body`.
fn survivor_200(reinvite: &SipMessage, address: &str, body: &str) -> SipMessage {
    let mut raw = String::from("SIP/2.0 200 OK\r\n");
    for via in reinvite.headers.get_all("Via").cloned().unwrap_or_default() {
        raw.push_str(&format!("Via: {via}\r\n"));
    }
    raw.push_str(&format!("From: {}\r\n", header(reinvite, "From")));
    raw.push_str(&format!("To: {}\r\n", header(reinvite, "To")));
    raw.push_str(&format!("Call-ID: {}\r\n", header(reinvite, "Call-ID")));
    raw.push_str(&format!("CSeq: {}\r\n", header(reinvite, "CSeq")));
    raw.push_str(&format!("Contact: <sip:phone@{address}>\r\n"));
    raw.push_str("Content-Type: application/sdp\r\n");
    raw.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    parse_sip_message_bytes(raw.as_bytes()).expect("the 200 parses")
}

/// The callee of an anchored call refers the caller to `target`, which answers.
/// Returns the call, the fresh engine call the pair is on, and the re-INVITE
/// siphon sent the caller to re-point its media.
async fn transferred(
    prefix: u32,
    engine: &NativeTestEngine,
    target: &str,
) -> (Established, String, SipMessage) {
    let call = anchored(prefix, engine, OPEN).await;
    // The caller ACKs siphon's 200 to its INVITE.
    let (ack_raw, _) = in_dialog(
        "ACK",
        call.a.1,
        &header(&call.answer_to_a, "From"),
        &header(&call.answer_to_a, "To"),
        &call.a_call_id,
        1,
        "",
    );
    let ack = parse_sip_message_bytes(ack_raw.as_bytes()).expect("the ACK parses");
    assert!(absorb_b2bua_ack(
        &call.a_call_id,
        &ack,
        &call.dispatcher.state
    ));
    refers(&call, false, target);
    let fresh = target_answers(&call, target);
    let reinvite = sent_invite_to(&wire(&call.dispatcher), call.a.1);
    (call, fresh, reinvite)
}

/// The caller's engine tag on the pair's session.
fn caller_tag(call: &Established) -> String {
    call.dispatcher
        .state
        .rtpengine_sessions
        .as_ref()
        .and_then(|sessions| sessions.get(&call.a_call_id))
        .map(|session| session.from_tag.clone())
        .expect("the pair's media session, keyed by the caller's Call-ID")
}

/// The survivor's 200 moves its media to a new address: the engine takes the
/// new description in place under the survivor's tag, and is sent no `answer`
/// for it, there being no offer of the engine's open for it to answer.
#[tokio::test(flavor = "multi_thread")]
async fn a_survivor_that_moves_its_media_in_its_200_is_followed_by_the_engine() {
    let target = "203.0.113.231:5060";
    let engine = NativeTestEngine::start().await;
    let (call, fresh, reinvite) = transferred(47000, &engine, target).await;
    assert_eq!(
        sent_on(&engine, "answer", &fresh).len(),
        1,
        "the target's answer completed the pair's offer/answer"
    );

    // RFC 3264 §8: a changed description carries the next o= version.
    let moved = sdp_naming(MOVED_TO).replace(
        &format!("o=- 1 1 IN IP4 {MOVED_TO}"),
        &format!("o=- 1 2 IN IP4 {}", host_of(call.a.1)),
    );
    respond(
        &call.dispatcher,
        &call.call_id(),
        call.a.1,
        &reinvite,
        survivor_200(&reinvite, call.a.1, &moved),
    );

    assert_eq!(
        sent_on(&engine, "answer", &fresh).len(),
        1,
        "no answer for an offer the engine never had open"
    );
    let reoffers = sent_on(&engine, "reoffer", &fresh);
    assert_eq!(
        reoffers.len(),
        1,
        "the survivor's new description: {reoffers:?}"
    );
    let reoffer = &reoffers[0];
    assert_eq!(
        reoffer.from_tag,
        caller_tag(&call),
        "under the survivor's tag"
    );
    assert!(!reoffer.refused);
    assert!(
        reoffer
            .sdp
            .as_deref()
            .is_some_and(|sdp| sdp.contains(&format!("c=IN IP4 {MOVED_TO}"))),
        "the engine learns where the survivor's media now is: {reoffer:?}"
    );
    assert!(engine.holds(&fresh), "the pair's engine call goes on");
    assert_eq!(
        call.dispatcher.state.call_actors.count(),
        1,
        "the call goes on"
    );
    assert!(
        wire(&call.dispatcher)
            .iter()
            .any(|sent| sent.destination == call.a.1 && sent.message.method() == Some(&Method::Ack)),
        "the survivor's 200 is ACKed"
    );
}

/// The usual case: the survivor's 200 repeats its description. The engine has
/// nothing to learn and is sent nothing for it.
#[tokio::test(flavor = "multi_thread")]
async fn a_survivor_that_repeats_its_description_sends_the_engine_nothing() {
    let target = "203.0.113.232:5060";
    let engine = NativeTestEngine::start().await;
    let (call, fresh, reinvite) = transferred(47100, &engine, target).await;
    let commands_before: usize = ["offer", "answer", "reoffer"]
        .iter()
        .map(|name| sent_on(&engine, name, &fresh).len())
        .sum();

    respond(
        &call.dispatcher,
        &call.call_id(),
        call.a.1,
        &reinvite,
        survivor_200(&reinvite, call.a.1, &sdp_naming(host_of(call.a.1))),
    );

    let commands_after: usize = ["offer", "answer", "reoffer"]
        .iter()
        .map(|name| sent_on(&engine, name, &fresh).len())
        .sum();
    assert_eq!(
        commands_after, commands_before,
        "nothing new for the engine"
    );
    assert_eq!(
        call.dispatcher.state.call_actors.count(),
        1,
        "the call goes on"
    );
}

/// The engine refuses the survivor's changed description: the survivor's media
/// would go nowhere, so its 200 is ACKed and then the call ends, both parties
/// sent a BYE with Q.850 cause 47, as an answer in an ACK the engine refuses
/// ends it.
#[tokio::test(flavor = "multi_thread")]
async fn a_moved_survivor_the_engine_cannot_follow_ends_the_call_after_its_ack() {
    let target = "203.0.113.233:5060";
    let engine = NativeTestEngine::start().await;
    let (call, fresh, reinvite) = transferred(47200, &engine, target).await;
    engine.refuse_next("reoffer");

    let moved = sdp_naming(MOVED_TO).replace(
        &format!("o=- 1 1 IN IP4 {MOVED_TO}"),
        &format!("o=- 1 2 IN IP4 {}", host_of(call.a.1)),
    );
    respond(
        &call.dispatcher,
        &call.call_id(),
        call.a.1,
        &reinvite,
        survivor_200(&reinvite, call.a.1, &moved),
    );

    assert_eq!(sent_on(&engine, "answer", &fresh).len(), 1);
    let sent = wire(&call.dispatcher);
    let to_survivor: Vec<&SipMessage> = sent
        .iter()
        .filter(|sent| sent.destination == call.a.1)
        .map(|sent| &sent.message)
        .collect();
    let ack = to_survivor
        .iter()
        .position(|message| message.method() == Some(&Method::Ack))
        .expect("the survivor's 200 is ACKed");
    let bye = to_survivor
        .iter()
        .position(|message| message.method() == Some(&Method::Bye))
        .expect("the survivor is sent a BYE");
    assert!(ack < bye, "the BYE follows the ACK (RFC 3261 §15)");
    assert!(
        header(to_survivor[bye], "Reason").contains("cause=47"),
        "Q.850 cause 47: {}",
        header(to_survivor[bye], "Reason")
    );
    assert!(
        sent.iter()
            .any(|sent| sent.destination == target && sent.message.method() == Some(&Method::Bye)),
        "the target is sent a BYE"
    );
    assert_eq!(
        call.dispatcher.state.call_actors.count(),
        0,
        "the call is gone"
    );
}

/// A survivor that steps its `o=` version on every answer, though nothing else
/// changed, as many do: the description is the one the engine has, so the
/// engine is sent nothing and cannot refuse anything, and the call goes on.
#[tokio::test(flavor = "multi_thread")]
async fn a_survivor_that_only_steps_its_version_sends_the_engine_nothing() {
    let target = "203.0.113.234:5060";
    let engine = NativeTestEngine::start().await;
    let (call, fresh, reinvite) = transferred(47300, &engine, target).await;
    let commands_before: usize = ["offer", "answer", "reoffer"]
        .iter()
        .map(|name| sent_on(&engine, name, &fresh).len())
        .sum();
    // Refused if it were sent: it must not be.
    engine.refuse_next("reoffer");

    let stepped = sdp_naming(host_of(call.a.1)).replace(
        &format!("o=- 1 1 IN IP4 {}", host_of(call.a.1)),
        &format!("o=- 1 2 IN IP4 {}", host_of(call.a.1)),
    );
    respond(
        &call.dispatcher,
        &call.call_id(),
        call.a.1,
        &reinvite,
        survivor_200(&reinvite, call.a.1, &stepped),
    );

    let commands_after: usize = ["offer", "answer", "reoffer"]
        .iter()
        .map(|name| sent_on(&engine, name, &fresh).len())
        .sum();
    assert_eq!(
        commands_after, commands_before,
        "nothing new for the engine"
    );
    assert!(engine.holds(&fresh));
    assert_eq!(
        call.dispatcher.state.call_actors.count(),
        1,
        "the call goes on"
    );
    let sent = wire(&call.dispatcher);
    assert!(sent
        .iter()
        .any(|sent| sent.destination == call.a.1 && sent.message.method() == Some(&Method::Ack)));
    assert!(
        !sent
            .iter()
            .any(|sent| sent.message.method() == Some(&Method::Bye)),
        "nobody is sent a BYE"
    );
}

/// No description is known for the survivor's leg, so whether its 200 changed
/// anything cannot be told: the engine is given it in place, takes it, and the
/// call goes on with media still sent where the survivor's SDP says.
#[tokio::test(flavor = "multi_thread")]
async fn a_survivor_with_no_known_description_is_given_to_the_engine_in_place() {
    let target = "203.0.113.235:5060";
    let engine = NativeTestEngine::start().await;
    let (call, fresh, reinvite) = transferred(47400, &engine, target).await;
    if let Some(mut actor) = call
        .dispatcher
        .state
        .call_actors
        .get_call_mut(&call.call_id())
    {
        actor.a_leg.last_sdp = None;
    }

    respond(
        &call.dispatcher,
        &call.call_id(),
        call.a.1,
        &reinvite,
        survivor_200(&reinvite, call.a.1, &sdp_naming(host_of(call.a.1))),
    );

    assert_eq!(
        sent_on(&engine, "answer", &fresh).len(),
        1,
        "no stray answer"
    );
    let reoffers = sent_on(&engine, "reoffer", &fresh);
    assert_eq!(reoffers.len(), 1, "{reoffers:?}");
    assert_eq!(reoffers[0].from_tag, caller_tag(&call));
    assert!(reoffers[0]
        .sdp
        .as_deref()
        .is_some_and(|sdp| sdp.contains(&format!("c=IN IP4 {}", host_of(call.a.1)))));
    assert!(engine.holds(&fresh));
    assert_eq!(
        call.dispatcher.state.call_actors.count(),
        1,
        "the call goes on"
    );
    assert!(
        !wire(&call.dispatcher)
            .iter()
            .any(|sent| sent.message.method() == Some(&Method::Bye)),
        "nobody is sent a BYE"
    );
}
