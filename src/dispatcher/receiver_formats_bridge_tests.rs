//! A party keeps the payload-type numbers it agreed (RFC 3264 §8.3.2) when it
//! is bridged to another party that agreed others.
//!
//! The caller here is answered on `telephone-event` 96 and bridged to a phone
//! on 101, the number the test engine's own SDP carries. Without the caller's
//! agreed formats the engine's SDP to it carries 101, so every SDP the caller
//! is sent is read for its number: the bridge's re-INVITE, then the 200 to its
//! own hold and to its resume. The engine commands are read as well, since the
//! wire number is only the engine's answer to what it was told.

use super::control_bridge_media_tests::{
    bridge_offer_to, host, last, phone_answers, profiles, CARRIER, SRTP_PHONE,
};
use super::control_bridge_relay_tests::{deliver, finals_to, request, text, wait_for, Pair};
use super::dial_bridge_test_harness::{
    answered_caller_on_event, bridging_dispatcher, controller_owning, dial, eventually,
    in_dialog_response, invite_to, reinvites_to, CALLER,
};
use super::originate_test_harness::{drain, phone_sends, socket};
use super::*;
use crate::rtpengine::test_native_engine::NativeTestEngine;

/// The caller's own number for `telephone-event`.
const CALLER_EVENT: u8 = 96;
/// The phone's, and the one the test engine's SDP carries unless told others.
const PHONE_EVENT: u8 = 101;

/// The numbers `body` gives `telephone-event` at 8000.
fn event_numbers(body: &[u8]) -> Vec<u8> {
    crate::media::sdp::agreed_formats(body, body)
        .into_iter()
        .filter(|format| format.encoding == "telephone-event" && format.clock_rate == 8000)
        .map(|format| format.payload_type)
        .collect()
}

/// The numbers a command's stamped formats give `telephone-event`.
fn stamped_events(formats: &[siphon_rtp_proto::AgreedFormat]) -> Vec<u8> {
    formats
        .iter()
        .filter(|format| format.encoding == "telephone-event")
        .map(|format| format.payload_type)
        .collect()
}

/// An SDP from `address` stating `direction` and `event` for `telephone-event`.
fn sdp_with_event(address: &str, direction: &str, event: u8) -> String {
    format!(
        concat!(
            "v=0\r\n",
            "o=party 4001 4001 IN IP4 {host}\r\n",
            "s=party\r\n",
            "c=IN IP4 {host}\r\n",
            "t=0 0\r\n",
            "m=audio 42000 RTP/AVP 0 {event}\r\n",
            "a=rtpmap:0 PCMU/8000\r\n",
            "a=rtpmap:{event} telephone-event/8000\r\n",
            "a={direction}\r\n",
        ),
        host = host(address),
        event = event,
        direction = direction,
    )
}

/// A caller answered on `caller_event`, bridged by a dial to a phone on 101.
async fn pair_with_caller_event(
    app: &str,
    phone: &'static str,
    caller_event: u8,
) -> (Pair, SipMessage, SipMessage) {
    let contact = format!("sip:formats@{phone}");
    let engine = NativeTestEngine::start().await;
    let mut dispatcher = bridging_dispatcher(&engine);
    dispatcher.state.rtpengine_profiles = Some(profiles());
    let caller = answered_caller_on_event(
        &dispatcher,
        &format!("{app}@192.0.2.10"),
        CALLER,
        CARRIER,
        caller_event,
    );
    // The control: what the caller was first answered with is its own number.
    assert_eq!(event_numbers(&caller.answer.body), vec![caller_event]);
    let controller = controller_owning(app, dispatcher, &caller, app, "hangup");
    let (reply, _) = dial(
        &controller,
        app,
        serde_json::json!({
            "targets": [contact.clone()],
            "on_answer": "bridge",
            "profile": SRTP_PHONE,
        }),
    )
    .await;
    assert_eq!(reply["status"], "ok", "{reply}");
    let state = &controller.dispatcher.state;
    let udp = &controller.dispatcher.udp;
    let invite = invite_to(&drain(udp), phone);
    phone_answers(state, phone, &invite, &contact);
    let to_phone = bridge_offer_to(udp, phone).await;
    let pair_call_id = last(&engine, "offer").call_id;
    // The phone accepts on its own number.
    phone_sends(
        state,
        socket(phone),
        &in_dialog_response(
            &to_phone,
            200,
            "OK",
            &contact,
            Some(&sdp_with_event(phone, "sendrecv", PHONE_EVENT)),
        ),
    );
    let to_caller = bridge_offer_to(udp, &caller.address).await;
    phone_sends(
        state,
        socket(&caller.address),
        &in_dialog_response(
            &to_caller,
            200,
            "OK",
            &format!("sip:15550100001@{}", caller.address),
            Some(&sdp_with_event(&caller.address, "sendrecv", caller_event)),
        ),
    );
    assert!(eventually(|| state.dial_bridges.ringing_count() == 0).await);
    assert!(
        eventually(|| engine.held_count() == 1).await,
        "the bridge formed"
    );
    drain(udp);
    // The bridge's re-INVITEs to the phone and to the caller come back beside
    // the pair, for the tests that read them.
    let pair = Pair {
        controller,
        engine,
        caller,
        phone,
        contact,
        phone_dialog: to_phone.clone(),
        pair_call_id,
        carrier_cseq: std::cell::Cell::new(10),
        phone_cseq: std::cell::Cell::new(10),
    };
    (pair, to_phone, to_caller)
}

#[tokio::test(flavor = "multi_thread")]
async fn the_bridge_re_invites_each_party_on_the_numbers_it_agreed() {
    const PHONE: &str = "198.51.100.191:5060";
    let (pair, to_phone, to_caller) =
        pair_with_caller_event("formats-bridge", PHONE, CALLER_EVENT).await;

    // The caller keeps 96 where the engine's own SDP says 101, and the command
    // that produced it said so.
    assert_eq!(event_numbers(&to_caller.body), vec![CALLER_EVENT]);
    let answer = last(&pair.engine, "answer");
    assert_eq!(stamped_events(&answer.receiver_formats), vec![CALLER_EVENT]);
    assert_eq!(
        answer
            .profile
            .as_ref()
            .map(|profile| profile.receiver_formats.clone()),
        Some(answer.receiver_formats.clone()),
        "the stamped list is what reached the profile on the wire"
    );
    // The phone, offered with 101 and answering 101, is offered 101.
    assert_eq!(event_numbers(&to_phone.body), vec![PHONE_EVENT]);
    let offer = last(&pair.engine, "offer");
    assert_eq!(stamped_events(&offer.receiver_formats), vec![PHONE_EVENT]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hold_and_a_resume_keep_the_callers_numbers_on_every_sdp() {
    const PHONE: &str = "198.51.100.192:5060";
    let (pair, _, to_caller) = pair_with_caller_event("formats-hold", PHONE, CALLER_EVENT).await;
    let mut sent_to_caller = vec![("the bridge's re-INVITE", to_caller.body)];

    for (step, direction, answered) in [
        ("hold", "sendonly", "recvonly"),
        ("resume", "sendrecv", "sendrecv"),
    ] {
        let reoffers = pair.engine.commands("reoffer").len();
        deliver(
            &pair,
            CALLER,
            request(
                &pair,
                true,
                "INVITE",
                Some(&sdp_with_event(CALLER, direction, CALLER_EVENT)),
            ),
        );
        let sent = wait_for(&pair, |sent| !reinvites_to(sent, PHONE).is_empty()).await;
        let to_phone = reinvites_to(&sent, PHONE)
            .into_iter()
            .next()
            .unwrap_or_else(|| panic!("the {step} reaches the phone"));
        // The phone is offered its own number, and the engine was told it.
        assert_eq!(event_numbers(&to_phone.body), vec![PHONE_EVENT], "{step}");
        let reoffer = &pair.engine.commands("reoffer")[reoffers..];
        assert_eq!(reoffer.len(), 1, "{step}: one re-offer");
        assert_eq!(
            stamped_events(&reoffer[0].receiver_formats),
            vec![PHONE_EVENT],
            "{step}: the re-offer carries the phone's agreed formats"
        );

        phone_sends(
            pair.state(),
            socket(PHONE),
            &in_dialog_response(
                &to_phone,
                200,
                "OK",
                &pair.contact,
                Some(&sdp_with_event(PHONE, answered, PHONE_EVENT)),
            ),
        );
        let sent = wait_for(&pair, |sent| !finals_to(sent, CALLER).is_empty()).await;
        let finals = finals_to(&sent, CALLER);
        sent_to_caller.push((step, finals[0].body.clone()));
        assert!(text(&finals[0]).contains("m=audio"), "{step}");
        let answer = last(&pair.engine, "answer");
        assert_eq!(
            stamped_events(&answer.receiver_formats),
            vec![CALLER_EVENT],
            "{step}: the answer carries the caller's agreed formats"
        );
    }

    for (what, body) in &sent_to_caller {
        assert_eq!(
            event_numbers(body),
            vec![CALLER_EVENT],
            "{what} keeps the caller's number: {}",
            String::from_utf8_lossy(body)
        );
    }
}

/// The control for the two above: a caller whose number is the engine's own
/// reads 101 everywhere, so the 96 above is the stamped list's doing and not a
/// property of the harness.
#[tokio::test(flavor = "multi_thread")]
async fn a_caller_on_the_engines_own_number_is_sent_that_number() {
    const PHONE: &str = "198.51.100.193:5060";
    let (pair, _, to_caller) = pair_with_caller_event("formats-control", PHONE, PHONE_EVENT).await;
    assert_eq!(event_numbers(&to_caller.body), vec![PHONE_EVENT]);
    assert_eq!(
        stamped_events(&last(&pair.engine, "answer").receiver_formats),
        vec![PHONE_EVENT]
    );
}

/// A leg nobody has answered or been answered by has agreed nothing, and the
/// command says nothing about numbers.
#[tokio::test(flavor = "multi_thread")]
async fn a_party_with_no_agreement_stamps_nothing() {
    let engine = NativeTestEngine::start().await;
    let dispatcher = bridging_dispatcher(&engine);
    let invite = super::dial_bridge_test_harness::caller_invite("fresh@192.0.2.10", CALLER);
    let leg = Leg::new_a_leg(
        "fresh@192.0.2.10".to_string(),
        "caller-tag".to_string(),
        "z9hG4bK-fresh".to_string(),
        LegTransport {
            remote_addr: socket(CALLER),
            connection_id: ConnectionId::default(),
            transport: Transport::Udp,
            local_addr: None,
        },
    );
    assert!(
        leg.agreed_formats().is_empty(),
        "nothing sent, nothing received"
    );
    let mut leg = leg;
    leg.last_sdp = Some(invite.body.clone());
    assert!(
        leg.agreed_formats().is_empty(),
        "nothing was sent to it yet"
    );
    leg.dialog.last_sent_sdp = Some(invite.body.clone());
    assert_eq!(
        stamped_events(&leg.agreed_formats()),
        vec![PHONE_EVENT],
        "positive control: the same leg with both sides known agrees its formats"
    );
    drop(dispatcher);
}

/// The helper the re-INVITE, UPDATE and re-INVITE-answer paths share reads the
/// party on the named slot of the call keyed by the caller's Call-ID.
#[tokio::test(flavor = "multi_thread")]
async fn the_shared_stamp_reads_the_named_slots_party_and_nothing_else() {
    let engine = NativeTestEngine::start().await;
    let mut dispatcher = bridging_dispatcher(&engine);
    dispatcher.state.rtpengine_profiles = Some(profiles());
    let caller = answered_caller_on_event(
        &dispatcher,
        "shared@192.0.2.10",
        CALLER,
        CARRIER,
        CALLER_EVENT,
    );
    let state = &dispatcher.state;
    let stamped = |call_id: &str, on_a_leg: bool| {
        let mut flags = crate::rtpengine::NgFlags::default();
        super::b2bua::stamp_agreed_formats_of_leg(state, call_id, on_a_leg, &mut flags);
        stamped_events(&flags.receiver_formats)
    };
    assert_eq!(stamped(&caller.call_id, true), vec![CALLER_EVENT]);
    // No callee has answered, and no such call exists: nothing is stamped.
    assert!(stamped(&caller.call_id, false).is_empty());
    assert!(stamped("unknown@192.0.2.10", true).is_empty());
}
