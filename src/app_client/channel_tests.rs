use serde_json::{json, Value};

use super::*;

/// The app's RING: a re-offer on the data-only association that adds audio.
const RING_SDP: &str = concat!(
    "v=0\r\n",
    "o=- 1000000000000000001 3 IN IP4 127.0.0.1\r\n",
    "s=-\r\n",
    "t=0 0\r\n",
    "a=group:BUNDLE 0 1\r\n",
    "m=application 54081 UDP/DTLS/SCTP webrtc-datachannel\r\n",
    "c=IN IP4 203.0.113.10\r\n",
    "a=mid:0\r\n",
    "a=sctp-port:5000\r\n",
    "m=audio 9 UDP/TLS/RTP/SAVPF 111 0 8 126\r\n",
    "c=IN IP4 0.0.0.0\r\n",
    "a=mid:1\r\n",
    "a=sendrecv\r\n",
    "a=rtcp-mux\r\n",
    "a=rtpmap:111 opus/48000/2\r\n",
    "a=rtpmap:0 PCMU/8000\r\n",
    "a=rtpmap:8 PCMA/8000\r\n",
    "a=rtpmap:126 telephone-event/8000\r\n",
);

/// The app's hang-up re-offer: the same session with the audio set inactive.
const INACTIVE_SDP: &str = concat!(
    "v=0\r\n",
    "o=- 1000000000000000001 4 IN IP4 127.0.0.1\r\n",
    "s=-\r\n",
    "t=0 0\r\n",
    "a=group:BUNDLE 0 1\r\n",
    "m=application 54081 UDP/DTLS/SCTP webrtc-datachannel\r\n",
    "a=mid:0\r\n",
    "m=audio 9 UDP/TLS/RTP/SAVPF 0\r\n",
    "a=mid:1\r\n",
    "a=inactive\r\n",
    "a=rtpmap:0 PCMU/8000\r\n",
);

const DATA_ONLY_SDP: &str = concat!(
    "v=0\r\n",
    "o=- 1 2 IN IP4 127.0.0.1\r\n",
    "s=-\r\n",
    "t=0 0\r\n",
    "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n",
    "a=mid:0\r\n",
);

fn read(message: Value) -> Inbound {
    parse(message.to_string().as_bytes()).expect("a JSON object")
}

fn sent(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).expect("siphon sends JSON")
}

#[test]
fn a_signaling_offer_with_active_audio_is_a_ring_carrying_the_apps_call_id() {
    let ring = read(json!({
        "msgType": "signaling",
        "action": "offer",
        "payload": {"type": "offer", "sdp": RING_SDP, "callId": 4_000_000_001_u64},
    }));
    assert_eq!(
        ring,
        Inbound::Ring {
            sdp: RING_SDP.to_owned(),
            call_id: Some(json!(4_000_000_001_u64)),
        }
    );
}

#[test]
fn a_ring_takes_a_top_level_call_id_when_the_payload_has_none() {
    let ring = read(json!({
        "msgType": "signaling",
        "callId": "a-string-id",
        "payload": {"type": "offer", "sdp": RING_SDP},
    }));
    assert_eq!(
        ring,
        Inbound::Ring {
            sdp: RING_SDP.to_owned(),
            call_id: Some(json!("a-string-id")),
        }
    );
}

#[test]
fn a_signaling_offer_without_active_audio_is_a_hang_up_to_answer() {
    for sdp in [INACTIVE_SDP, DATA_ONLY_SDP] {
        let offer = read(json!({"msgType": "signaling", "payload": {"type": "offer", "sdp": sdp}}));
        assert_eq!(
            offer,
            Inbound::EndOffer {
                sdp: sdp.to_owned(),
                reason: "hangup".to_owned(),
            }
        );
    }
}

#[test]
fn an_audio_line_on_port_zero_is_not_active() {
    let rejected = RING_SDP.replace("m=audio 9 ", "m=audio 0 ");
    assert!(!has_active_audio(&rejected));
    assert!(has_active_audio(RING_SDP));
}

#[test]
fn both_end_dialects_are_read() {
    assert_eq!(
        read(json!({"msgType": "call", "action": "end", "reason": "busy"})),
        Inbound::End {
            reason: "busy".to_owned()
        }
    );
    assert_eq!(
        read(json!({"msgType": "call", "action": "hangup"})),
        Inbound::End {
            reason: "hangup".to_owned()
        }
    );
    assert_eq!(
        read(json!({"msgType": "signaling", "action": "end-call"})),
        Inbound::End {
            reason: "hangup".to_owned()
        }
    );
    assert_eq!(
        read(json!({
            "msgType": "signaling",
            "action": "end-call",
            "reason": "hangup",
            "payload": {"type": "offer", "sdp": INACTIVE_SDP},
        })),
        Inbound::EndOffer {
            sdp: INACTIVE_SDP.to_owned(),
            reason: "hangup".to_owned(),
        }
    );
}

#[test]
fn an_end_call_carrying_an_answer_answers_siphons_hang_up_offer() {
    assert_eq!(
        read(json!({
            "msgType": "signaling",
            "action": "end-call",
            "payload": {"type": "answer", "sdp": INACTIVE_SDP},
        })),
        Inbound::EndAnswer {
            sdp: INACTIVE_SDP.to_owned()
        }
    );
}

#[test]
fn a_signaling_answer_with_active_audio_is_an_answer() {
    assert_eq!(
        read(json!({"msgType": "signaling", "payload": {"type": "answer", "sdp": RING_SDP}})),
        Inbound::Answer {
            sdp: RING_SDP.to_owned()
        }
    );
}

#[test]
fn acks_digits_and_transfers_are_read_from_either_place() {
    assert_eq!(
        read(json!({"msgType": "call", "action": "ack", "ackFor": "answer"})),
        Inbound::Ack {
            ack_for: Some("answer".to_owned())
        }
    );
    assert_eq!(
        read(json!({"msgType": "dtmf", "digit": "5"})),
        Inbound::Dtmf {
            digit: "5".to_owned()
        }
    );
    assert_eq!(
        read(json!({"msgType": "call", "action": "digit", "payload": {"digit": 7}})),
        Inbound::Dtmf {
            digit: "7".to_owned()
        }
    );
    assert_eq!(
        read(json!({"msgType": "call", "action": "transfer", "payload": {"targetId": "h:cccc"}})),
        Inbound::Transfer {
            target: "h:cccc".to_owned()
        }
    );
    assert_eq!(
        read(json!({"type": "call", "action": "redirect", "targetId": "h:dddd"})),
        Inbound::Transfer {
            target: "h:dddd".to_owned()
        }
    );
}

#[test]
fn anything_else_is_named_not_guessed() {
    assert_eq!(
        read(json!({"msgType": "chat", "action": "typing"})),
        Inbound::Other {
            kind: "chat".to_owned(),
            action: "typing".to_owned(),
        }
    );
    assert_eq!(
        read(json!({"msgType": "dtmf"})),
        Inbound::Other {
            kind: "dtmf".to_owned(),
            action: String::new(),
        }
    );
    assert_eq!(
        read(json!({"msgType": "signaling", "payload": {"type": "offer"}})),
        Inbound::Other {
            kind: "signaling".to_owned(),
            action: "offer".to_owned(),
        }
    );
}

#[test]
fn bytes_that_are_not_a_json_object_are_refused() {
    assert_eq!(parse(b"not json"), Err(ChannelError::NotJson));
    assert_eq!(parse(b"[1,2]"), Err(ChannelError::NotAnObject));
}

fn parties(call_id: Option<&Value>) -> Parties<'_> {
    Parties {
        from: "h:bbbb",
        to: "h:aaaa",
        session_id: "h:aaaa|h:bbbb",
        call_id,
    }
}

#[test]
fn the_ring_ack_echoes_the_apps_call_id() {
    let id = json!(4_000_000_001_u64);
    assert_eq!(
        sent(&ack(AckFor::Ring, Some(&id))),
        json!({"msgType": "call", "action": "ack", "ackFor": "ring", "callId": 4_000_000_001_u64})
    );
    assert_eq!(
        sent(&ack(AckFor::Answer, None)),
        json!({"msgType": "call", "action": "ack", "ackFor": "answer"})
    );
}

#[test]
fn the_answer_is_a_signaling_answer_between_the_parties() {
    let id = json!("abc");
    assert_eq!(
        sent(&answer(&parties(Some(&id)), "v=0\r\n")),
        json!({
            "msgType": "signaling",
            "callId": "abc",
            "payload": {
                "type": "answer",
                "from": "h:bbbb",
                "to": "h:aaaa",
                "sessionId": "h:aaaa|h:bbbb",
                "sdp": "v=0\r\n",
                "callId": "abc",
            },
        })
    );
}

#[test]
fn the_end_call_answer_rides_signaling_end_call() {
    let message = sent(&end_answer(&parties(None), "v=0\r\n"));
    assert_eq!(message["msgType"], "signaling");
    assert_eq!(message["action"], "end-call");
    assert_eq!(message["payload"]["type"], "answer");
    assert_eq!(message["payload"]["sdp"], "v=0\r\n");
    assert!(message.get("callId").is_none());
}

#[test]
fn a_hang_up_goes_out_in_both_dialects_renegotiation_first() {
    let id = json!(42);
    let [renegotiate, end] = end(&parties(Some(&id)), INACTIVE_SDP, "hangup");
    let renegotiate = sent(&renegotiate);
    assert_eq!(renegotiate["msgType"], "signaling");
    assert_eq!(renegotiate["action"], "end-call");
    assert_eq!(renegotiate["reason"], "hangup");
    assert_eq!(renegotiate["callId"], 42);
    assert_eq!(renegotiate["payload"]["type"], "offer");
    assert_eq!(renegotiate["payload"]["sdp"], INACTIVE_SDP);
    assert_eq!(
        sent(&end),
        json!({"msgType": "call", "action": "end", "reason": "hangup", "callId": 42})
    );
}

#[test]
fn what_siphon_sends_reads_back_as_what_it_means() {
    // The app's own reader is the edge's; this checks our builders against our
    // parser only for the shapes both sides share, so a builder that drifts
    // from the parser's idea of a hang-up is caught.
    let [renegotiate, end] = end(&parties(None), INACTIVE_SDP, "hangup");
    assert!(matches!(parse(&renegotiate), Ok(Inbound::EndOffer { .. })));
    assert!(matches!(parse(&end), Ok(Inbound::End { .. })));
}

#[test]
fn a_bare_hang_up_is_call_end_then_end_call_with_no_offer() {
    let id = json!(7);
    let [end, bare] = hang_up_now(Some(&id), "not-allowed");
    assert_eq!(
        sent(&end),
        json!({"msgType": "call", "action": "end", "reason": "not-allowed", "callId": 7})
    );
    assert_eq!(
        sent(&bare),
        json!({"msgType": "signaling", "action": "end-call", "reason": "not-allowed", "callId": 7})
    );
    assert!(matches!(parse(&bare), Ok(Inbound::End { .. })));
}

#[test]
fn a_bare_hang_up_without_the_apps_id_names_none() {
    let [end, bare] = hang_up_now(None, "hangup");
    assert!(sent(&end).get("callId").is_none());
    assert!(sent(&bare).get("callId").is_none());
}

#[test]
fn siphons_ring_to_the_app_is_the_shape_the_apps_own_ring_takes() {
    let token = json!("0f8e2c1a7b3d4e5f9a6b1c2d3e4f5a6b");
    let ringing = sent(&ring(&parties(Some(&token)), RING_SDP));
    assert_eq!(
        ringing,
        json!({
            "msgType": "signaling",
            "action": "offer",
            "callId": "0f8e2c1a7b3d4e5f9a6b1c2d3e4f5a6b",
            "payload": {
                "type": "offer",
                "from": "h:bbbb",
                "to": "h:aaaa",
                "sessionId": "h:aaaa|h:bbbb",
                "sdp": RING_SDP,
                "callId": "0f8e2c1a7b3d4e5f9a6b1c2d3e4f5a6b",
            },
        })
    );
    // Read back as the app's own ring is: the same frame both ways.
    assert_eq!(
        read(ringing),
        Inbound::Ring {
            sdp: RING_SDP.to_owned(),
            call_id: Some(token),
        }
    );
}
