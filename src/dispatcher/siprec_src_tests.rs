//! siphon as a SIPREC client (SRC, RFC 7866): the SRS's responses to the
//! recording INVITE, through the dispatcher's own response path.

use super::test_dispatcher::test_dispatcher;
use super::*;
use crate::rtpengine::test_native_engine::NativeTestEngine;

const SRS: &str = "192.0.2.50:5060";

fn parse(raw: &str) -> SipMessage {
    parse_sip_message_bytes(raw.as_bytes()).expect("a SIP message")
}

/// The SRS's 200 OK to `invite`, the way it would retransmit it.
fn srs_ok(invite: &SipMessage) -> String {
    let header = |name: &str| invite.headers.get(name).cloned().expect(name);
    let sdp = concat!(
        "v=0\r\no=srs 1 1 IN IP4 192.0.2.50\r\ns=-\r\nc=IN IP4 192.0.2.50\r\nt=0 0\r\n",
        "m=audio 30000 RTP/AVP 0\r\na=label:0\r\na=recvonly\r\n",
    );
    format!(
        "SIP/2.0 200 OK\r\nVia: {}\r\nFrom: {}\r\nTo: {};tag=srs-tag\r\nCall-ID: {}\r\nCSeq: {}\r\n\
         Contact: <sip:srs@{SRS}>\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{sdp}",
        header("Via"),
        header("From"),
        header("To"),
        header("Call-ID"),
        header("CSeq"),
        sdp.len(),
    )
}

/// RFC 3261 §13.2.2.4: every 2xx retransmission is ACKed again, but the media
/// fork is completed once. Answering the subscription again on each
/// retransmission is refused by the engine and says nothing new.
#[tokio::test(flavor = "multi_thread")]
async fn a_retransmitted_2xx_is_acked_again_and_the_fork_answered_once() {
    let engine = NativeTestEngine::start().await;
    let mut dispatcher = test_dispatcher();
    dispatcher.state.rtpengine_set = Some(engine.backend());
    let udp = dispatcher.udp.clone();
    let state = Arc::new(dispatcher.state);

    let target = crate::siprec::SrsTarget::parse(&format!("sip:srs@{SRS}"), Transport::Udp)
        .expect("an SRS URI");
    let (_, invite) = state
        .recording_manager
        .start_recording(
            "src-call",
            &target,
            SRS.parse().expect("an address"),
            "sip:alice@example.com",
            "sip:bob@example.com",
            b"v=0\r\n",
            state.local_addr,
            None,
            None,
            Some("orig-call@example.com"),
            Some(("", "sub-tag")),
            None,
        )
        .expect("a recording INVITE");
    let ok = srs_ok(&invite.message);

    for _ in 0..3 {
        let inbound = super::dialog_state_events_tests::inbound(SRS, &ok);
        super::response::handle_response(inbound, parse(&ok), 200, &state);
    }

    let acks = udp
        .try_iter()
        .filter(|outbound| outbound.data.starts_with(b"ACK "))
        .count();
    assert_eq!(acks, 3, "each 2xx is ACKed");
    assert_eq!(
        engine.commands("subscribe_answer").len(),
        1,
        "the fork is answered once"
    );
}
