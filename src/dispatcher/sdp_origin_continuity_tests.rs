//! Every SDP siphon sends one dialog's peer is one session (RFC 3264 §8): the
//! `o=` username and session id of the first, at a version that moves on by
//! one with each SDP that changes the session.
//!
//! The sequence here is a caller answered from the media engine, which holds
//! and resumes before anyone is bridged to it (the engine answers both
//! re-offers itself), and is then bridged to a phone a dial rang. The engine's
//! own answers used to go out under the engine's `o=` while the dialog's
//! counter stayed where the first answer left it, so the bridge's re-INVITE
//! went out under siphon's username at a version the caller had already seen.

use super::control_bridge_media_tests::{
    bridge_offer_to, host, phone_answers, profiles, CARRIER, SRTP_PHONE,
};
use super::dial_bridge_test_harness::{
    answered_caller_from, bridging_dispatcher, caller_sends, controller_owning, dial, eventually,
    invite_to, Caller, CALLER,
};
use super::originate_test_harness::{drain, phone_offer, socket};
use super::test_dispatcher::TestDispatcher;
use super::*;
use crate::rtpengine::test_native_engine::NativeTestEngine;

/// The `o=` line of an SDP body, split into its six fields.
fn origin_fields(body: &[u8]) -> Vec<String> {
    let text = std::str::from_utf8(body).expect("a text body");
    let line = text
        .lines()
        .find_map(|line| line.strip_prefix("o="))
        .unwrap_or_else(|| panic!("no o= line in {text}"));
    line.split(' ').map(str::to_string).collect()
}

/// The caller's in-dialog re-INVITE carrying `sdp`, with CSeq `cseq`.
fn caller_reinvite(caller: &Caller, cseq: u32, sdp: &str) -> SipMessage {
    let raw = format!(
        concat!(
            "INVITE sip:192.0.2.1:5060;transport=udp SIP/2.0\r\n",
            "Via: SIP/2.0/UDP {address};branch=z9hG4bK-origin-{cseq}\r\n",
            "Max-Forwards: 70\r\n",
            "From: {from}\r\n",
            "To: {to}\r\n",
            "Call-ID: {call_id}\r\n",
            "CSeq: {cseq} INVITE\r\n",
            "Contact: <sip:15550100001@{address}>\r\n",
            "Content-Type: application/sdp\r\n",
            "Content-Length: {length}\r\n",
            "\r\n",
            "{sdp}",
        ),
        address = caller.address,
        from = caller.answer.headers.from().expect("a From"),
        to = caller.answer.headers.to().expect("a To"),
        call_id = caller.call_id,
        cseq = cseq,
        length = sdp.len(),
        sdp = sdp,
    );
    parse_sip_message_bytes(raw.as_bytes()).expect("the re-INVITE parses")
}

/// The caller re-offers `sdp` on a call nobody else is on: siphon answers it
/// from the media engine. Returns the 200's SDP.
fn caller_reoffers(dispatcher: &TestDispatcher, caller: &Caller, cseq: u32, sdp: &str) -> Vec<u8> {
    let message = caller_reinvite(caller, cseq, sdp);
    let inbound = InboundMessage {
        client_transport: None,
        connection_id: ConnectionId::default(),
        transport: Transport::Udp,
        local_addr: socket("192.0.2.1:5060"),
        remote_addr: socket(&caller.address),
        data: Bytes::from(message.to_bytes()),
    };
    tokio::task::block_in_place(|| handle_b2bua_reinvite(inbound, message, &dispatcher.state));
    let answer = drain(&dispatcher.udp)
        .into_iter()
        .find(|sent| {
            sent.destination == socket(&caller.address) && sent.message.status_code() == Some(200)
        })
        .expect("siphon answered the re-offer")
        .message;
    caller_sends(&dispatcher.state, caller, "ACK", &format!("{cseq} ACK"));
    answer.body
}

/// The caller's own SDP, at `direction`.
fn caller_sdp(direction: &str) -> String {
    phone_offer(host(CALLER)).replace("a=sendrecv", &format!("a={direction}"))
}

#[tokio::test(flavor = "multi_thread")]
async fn every_sdp_to_an_engine_answered_caller_continues_its_first_origin() {
    const PHONE: &str = "198.51.100.181:5060";
    let contact = format!("sip:origin@{PHONE}");
    let engine = NativeTestEngine::start().await;
    let mut dispatcher = bridging_dispatcher(&engine);
    dispatcher.state.rtpengine_profiles = Some(profiles());
    let caller = answered_caller_from(&dispatcher, "origin@192.0.2.10", CALLER, CARRIER);
    let mut sent_to_caller = vec![("the answer", caller.answer.body.clone())];

    // The caller holds and resumes with nobody bridged to it yet.
    sent_to_caller.push((
        "the 200 to the hold",
        caller_reoffers(&dispatcher, &caller, 2, &caller_sdp("sendonly")),
    ));
    sent_to_caller.push((
        "the 200 to the resume",
        caller_reoffers(&dispatcher, &caller, 3, &caller_sdp("sendrecv")),
    ));

    // A dial bridges a phone to it.
    let controller = controller_owning("origin", dispatcher, &caller, "origin", "hangup");
    let (reply, _) = dial(
        &controller,
        "origin",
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
    let invite = invite_to(&drain(udp), PHONE);
    phone_answers(state, PHONE, &invite, &contact);
    let to_phone = bridge_offer_to(udp, PHONE).await;
    super::control_bridge_media_tests::accepts(state, PHONE, &to_phone, &contact);
    let to_caller = bridge_offer_to(udp, CALLER).await;
    sent_to_caller.push(("the bridge's re-INVITE", to_caller.body.clone()));
    caller_accepts_offer(state, &caller, &to_caller);
    assert!(eventually(|| state.dial_bridges.ringing_count() == 0).await);

    let first = origin_fields(&sent_to_caller[0].1);
    let first_version: u64 = first[2].parse().expect("a numeric version");
    for (step, (what, body)) in sent_to_caller.iter().enumerate() {
        let origin = origin_fields(body);
        assert_eq!(
            (&origin[0], &origin[1]),
            (&first[0], &first[1]),
            "{what} keeps the username and session id of the first SDP: {origin:?} after {first:?}"
        );
        assert_eq!(
            origin[2].parse::<u64>().expect("a numeric version"),
            first_version + step as u64,
            "{what} is the next version of the caller's session: {origin:?}"
        );
    }
}

/// The caller accepts the bridge's re-INVITE `offer`.
fn caller_accepts_offer(state: &DispatcherState, caller: &Caller, offer: &SipMessage) {
    super::control_bridge_media_tests::accepts(
        state,
        &caller.address,
        offer,
        &format!("sip:15550100001@{}", caller.address),
    );
}
