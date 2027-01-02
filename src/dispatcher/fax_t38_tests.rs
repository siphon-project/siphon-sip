//! The switch to T.38 on a call the engine answered itself, against the test
//! engine's documented fax refusals (siphon-rtp 1.17.0).
//!
//! siphon's own switch: arming with `t38: "prefer"` re-INVITEs the caller
//! with the engine's T.38 offer; the 2xx's answer goes back to the engine
//! (`fax_t38_answer`), a refusal withdraws the offer (`fax_t38_cancel`) and
//! keeps the audio, a `491` is tried again after the §14.1 wait, and a 2xx
//! that accepts no image stream gets the audio offered back, the caller's
//! answer to it handed to the engine (`answer`). An answer refused
//! `fax-audio-refused` (the audio still at port 0), or the re-offer refused,
//! failed or unanswered, ends the call with a BYE; any other refusal of the
//! answer ends the fax with the call kept up. The caller's
//! switch: an image-only re-INVITE is answered with the engine's T.38 answer
//! on an armed call, `488` on an unarmed one, and `491` while the engine's
//! own switch is in progress. And the fax bookkeeping drains to nothing
//! whichever way a fax ends.

use std::sync::Arc;

use super::control_bridge_media_tests::{bridge_offer_to, stored};
use super::dial_bridge_test_harness::{
    answered_caller, bridging_dispatcher, caller_sends, eventually, in_dialog_response,
    reinvites_to, sent_until, Caller, CALLER,
};
use super::originate_test_harness::{drain, phone_sends, requests_to, socket, Sent};
use super::test_dispatcher::TestDispatcher;
use super::*;
use crate::rtpengine::events::RtpEngineEvent;
use crate::rtpengine::fax::{FaxDirection, FaxEvent, FaxEventKind, FaxRequest, T38Policy};
use crate::rtpengine::test_native_engine::NativeTestEngine;

/// The caller's answer to siphon's T.38 offer: its own image endpoint.
const CALLER_T38_ANSWER: &str = concat!(
    "v=0\r\n",
    "o=caller 5 6 IN IP4 192.0.2.10\r\n",
    "s=-\r\n",
    "c=IN IP4 192.0.2.10\r\n",
    "t=0 0\r\n",
    "m=audio 0 RTP/AVP 0\r\n",
    "m=image 30000 udptl t38\r\n",
    "a=T38FaxVersion:0\r\n",
    "a=T38FaxUdpEC:t38UDPRedundancy\r\n",
);

/// A 2xx that accepts neither stream.
const CALLER_NO_IMAGE: &str = concat!(
    "v=0\r\n",
    "o=caller 5 6 IN IP4 192.0.2.10\r\n",
    "s=-\r\n",
    "c=IN IP4 192.0.2.10\r\n",
    "t=0 0\r\n",
    "m=audio 0 RTP/AVP 0\r\n",
    "m=image 0 udptl t38\r\n",
);

/// The caller's own switch: an image stream, the audio declined.
const CALLER_T38_OFFER: &str = concat!(
    "v=0\r\n",
    "o=caller 5 7 IN IP4 192.0.2.10\r\n",
    "s=-\r\n",
    "c=IN IP4 192.0.2.10\r\n",
    "t=0 0\r\n",
    "m=audio 0 RTP/AVP 0\r\n",
    "m=image 30000 udptl t38\r\n",
    "a=T38FaxVersion:0\r\n",
    "a=T38FaxUdpEC:t38UDPRedundancy\r\n",
);

/// The caller's answer to the audio siphon offers back.
const CALLER_AUDIO_ANSWER: &str = concat!(
    "v=0\r\n",
    "o=caller 5 8 IN IP4 192.0.2.10\r\n",
    "s=-\r\n",
    "c=IN IP4 192.0.2.10\r\n",
    "t=0 0\r\n",
    "m=audio 20000 RTP/AVP 0 101\r\n",
    "a=rtpmap:0 PCMU/8000\r\n",
    "a=rtpmap:101 telephone-event/8000\r\n",
    "a=sendrecv\r\n",
);

struct FaxCall {
    engine: NativeTestEngine,
    dispatcher: Arc<TestDispatcher>,
    caller: Caller,
    engine_call_id: String,
}

impl FaxCall {
    fn state(&self) -> &DispatcherState {
        &self.dispatcher.state
    }

    /// Arm a receiver under `t38`.
    async fn arm(&self, t38: T38Policy) -> String {
        let request = FaxRequest::build(
            FaxDirection::Receive,
            "/var/spool/fax/in.tif",
            None,
            None,
            None,
        )
        .expect("a good request");
        arm_fax_on(
            Arc::clone(&self.dispatcher) as Arc<dyn DispatcherHandle>,
            &self.caller.call_id,
            request,
            t38,
        )
        .await
        .expect("the fax is armed")
    }

    /// The caller answers siphon's re-INVITE `offer` with `status`.
    fn caller_answers(&self, offer: &SipMessage, status: u16, reason: &str, body: Option<&str>) {
        phone_sends(
            self.state(),
            socket(CALLER),
            &in_dialog_response(offer, status, reason, "sip:fax@192.0.2.10:5060", body),
        );
    }

    /// The caller re-INVITEs with `sdp`; the final response siphon sent it.
    async fn caller_reinvites(&self, cseq: u32, sdp: &str) -> SipMessage {
        let raw = format!(
            concat!(
                "INVITE sip:192.0.2.1:5060;transport=udp SIP/2.0\r\n",
                "Via: SIP/2.0/UDP {address};branch=z9hG4bK-fax-{cseq}\r\n",
                "Max-Forwards: 70\r\n",
                "From: {from}\r\n",
                "To: {to}\r\n",
                "Call-ID: {call_id}\r\n",
                "CSeq: {cseq} INVITE\r\n",
                "Contact: <sip:fax@{address}>\r\n",
                "Content-Type: application/sdp\r\n",
                "Content-Length: {length}\r\n",
                "\r\n",
                "{body}",
            ),
            address = CALLER,
            cseq = cseq,
            from = self.caller.answer.headers.from().expect("a From"),
            to = self.caller.answer.headers.to().expect("a To"),
            call_id = self.caller.call_id,
            length = sdp.len(),
            body = sdp,
        );
        let message = parse_sip_message_bytes(raw.as_bytes()).expect("the re-INVITE parses");
        let inbound = InboundMessage {
            client_transport: None,
            connection_id: ConnectionId::default(),
            transport: Transport::Udp,
            local_addr: socket("192.0.2.1:5060"),
            remote_addr: socket(CALLER),
            data: Bytes::from(raw),
        };
        let state = self.state();
        tokio::task::block_in_place(|| handle_b2bua_reinvite(inbound, message, state));
        let sent = sent_until(&self.dispatcher.udp, |sent| final_to_caller(sent).is_some()).await;
        final_to_caller(&sent).expect("siphon answered the re-INVITE")
    }
}

fn final_to_caller(sent: &[Sent]) -> Option<SipMessage> {
    sent.iter()
        .filter(|frame| frame.destination == socket(CALLER))
        .map(|frame| frame.message.clone())
        .find(|message| message.status_code().is_some_and(|code| code >= 200))
}

/// An answered caller on an engine that lists `fax_t38` and `fax_audio`.
async fn fax_call(call_id: &str) -> FaxCall {
    let engine =
        NativeTestEngine::start_with_features(&["relay", "scope", "fax_t38", "fax_audio"]).await;
    let dispatcher = bridging_dispatcher(&engine);
    let caller = answered_caller(&dispatcher, call_id);
    let engine_call_id = stored(&dispatcher.state, call_id)
        .expect("the caller's media session")
        .rtpengine_id()
        .to_string();
    drain(&dispatcher.udp);
    FaxCall {
        engine,
        dispatcher: Arc::new(dispatcher),
        caller,
        engine_call_id,
    }
}

fn body(message: &SipMessage) -> String {
    String::from_utf8_lossy(&message.body).into_owned()
}

/// `prefer`: the caller is re-INVITEd with the engine's T.38 offer, and its
/// 2xx's answer is handed back, pinned to where the 2xx came from.
#[tokio::test(flavor = "multi_thread")]
async fn armed_prefer_reinvites_to_t38_and_hands_the_answer_to_the_engine() {
    let call = fax_call("fax-t38-accepted@192.0.2.10").await;
    let fax_id = call.arm(T38Policy::Prefer).await;
    let offer = bridge_offer_to(&call.dispatcher.udp, CALLER).await;
    assert!(
        body(&offer).contains("m=image 54000 udptl t38"),
        "{}",
        body(&offer)
    );
    assert!(
        body(&offer).contains("m=audio 0 "),
        "the audio kept at port 0"
    );

    call.caller_answers(&offer, 200, "OK", Some(CALLER_T38_ANSWER));

    assert!(
        eventually(|| call.engine.fax_switched(&call.engine_call_id)).await,
        "the engine took the answer"
    );
    let answer = call
        .engine
        .commands("fax_t38_answer")
        .pop()
        .expect("fax_t38_answer");
    assert_eq!(answer.detail.as_deref(), Some(CALLER_T38_ANSWER));
    assert!(call.engine.commands("fax_t38_cancel").is_empty());
    assert_eq!(call.engine.armed_fax(&call.engine_call_id), Some(fax_id));
    assert!(eventually(|| fax_reinvites_in_flight() == 0).await);
}

/// A 488 withdraws the offer and keeps the audio: no second re-INVITE.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_reinvite_withdraws_the_offer_and_keeps_the_audio() {
    let call = fax_call("fax-t38-refused@192.0.2.10").await;
    call.arm(T38Policy::Prefer).await;
    let offer = bridge_offer_to(&call.dispatcher.udp, CALLER).await;
    call.caller_answers(&offer, 488, "Not Acceptable Here", None);

    assert!(
        eventually(|| !call.engine.commands("fax_t38_cancel").is_empty()).await,
        "the offer is withdrawn"
    );
    assert!(!call.engine.fax_switched(&call.engine_call_id));
    assert!(call.engine.commands("fax_t38_answer").is_empty());
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(
        reinvites_to(&drain(&call.dispatcher.udp), CALLER).is_empty(),
        "the dialog kept its session, nothing to offer back"
    );
    assert!(
        call.engine.armed_fax(&call.engine_call_id).is_some(),
        "still armed"
    );
}

/// The engine's offer withdrawn and nothing offered back: `fax_t38_cancel`
/// once, its audio discarded (the dialog never left the session it had), no
/// `fax_t38_answer`, no second re-INVITE, and the fax still armed.
async fn assert_cancelled_only(call: &FaxCall) {
    assert!(
        eventually(|| !call.engine.commands("fax_t38_cancel").is_empty()).await,
        "the offer is withdrawn"
    );
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(call.engine.commands("fax_t38_cancel").len(), 1);
    assert!(call.engine.commands("fax_t38_answer").is_empty());
    assert!(!call.engine.fax_switched(&call.engine_call_id));
    assert!(
        reinvites_to(&drain(&call.dispatcher.udp), CALLER).is_empty(),
        "nothing is offered back"
    );
    assert!(
        call.engine.armed_fax(&call.engine_call_id).is_some(),
        "still armed"
    );
    assert!(eventually(|| fax_reinvites_in_flight() == 0).await);
}

/// A 606 is a refusal like a 488: cancel only.
#[tokio::test(flavor = "multi_thread")]
async fn a_606_withdraws_the_offer_and_offers_nothing_back() {
    let call = fax_call("fax-t38-606@192.0.2.10").await;
    call.arm(T38Policy::Prefer).await;
    let offer = bridge_offer_to(&call.dispatcher.udp, CALLER).await;
    call.caller_answers(&offer, 606, "Not Acceptable", None);
    assert_cancelled_only(&call).await;
}

/// A re-INVITE that fails in the transaction (a 408 stands in for Timer B):
/// cancel only.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_reinvite_withdraws_the_offer_and_offers_nothing_back() {
    let call = fax_call("fax-t38-408@192.0.2.10").await;
    call.arm(T38Policy::Prefer).await;
    let offer = bridge_offer_to(&call.dispatcher.udp, CALLER).await;
    call.caller_answers(&offer, 408, "Request Timeout", None);
    assert_cancelled_only(&call).await;
}

/// A re-INVITE the caller never answers in time: cancel only, and the
/// late answer changes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn an_unanswered_reinvite_withdraws_the_offer_and_offers_nothing_back() {
    let call_id = "fax-t38-timeout@192.0.2.10";
    test_reinvite_waits().insert(call_id.to_string(), std::time::Duration::from_millis(300));
    let call = fax_call(call_id).await;
    call.arm(T38Policy::Prefer).await;
    let offer = bridge_offer_to(&call.dispatcher.udp, CALLER).await;
    assert_cancelled_only(&call).await;
    call.caller_answers(&offer, 200, "OK", Some(CALLER_T38_ANSWER));
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(call.engine.commands("fax_t38_answer").is_empty());
    assert!(!call.engine.fax_switched(&call.engine_call_id));
    test_reinvite_waits().remove(call_id);
}

/// A 2xx that accepts no image stream: the engine refuses the answer
/// (`fax-t38-no-image`), the offer is withdrawn and the audio offered back.
#[tokio::test(flavor = "multi_thread")]
async fn an_imageless_2xx_gets_the_audio_offered_back() {
    let call = fax_call("fax-t38-no-image@192.0.2.10").await;
    call.arm(T38Policy::Prefer).await;
    let offer = bridge_offer_to(&call.dispatcher.udp, CALLER).await;
    call.caller_answers(&offer, 200, "OK", Some(CALLER_NO_IMAGE));

    let audio = bridge_offer_to(&call.dispatcher.udp, CALLER).await;
    assert!(
        body(&audio).contains("m=audio 51000 RTP/AVP 0 101"),
        "the engine's audio, restated: {}",
        body(&audio)
    );
    assert!(!body(&audio).contains("m=image"));
    assert!(
        call.engine.commands("fax_t38_answer").is_empty(),
        "an answer with no image stream is never offered as a T.38 answer"
    );
    assert_eq!(call.engine.commands("fax_t38_cancel").len(), 1);
    call.caller_answers(&audio, 200, "OK", Some(CALLER_AUDIO_ANSWER));
    assert!(
        eventually(|| call.engine.fax_audio_answer(&call.engine_call_id).is_some()).await,
        "the caller's answer to the audio goes to the engine"
    );
    assert!(call
        .engine
        .fax_audio_answer(&call.engine_call_id)
        .is_some_and(|answer| answer.contains("m=audio 20000 RTP/AVP 0 101")));
    assert!(!call.engine.fax_switched(&call.engine_call_id));
    assert!(
        call.engine.armed_fax(&call.engine_call_id).is_some(),
        "still armed"
    );
    assert!(call.engine.commands("fax_stop").is_empty());
    assert!(eventually(|| fax_reinvites_in_flight() == 0).await);
}

/// The caller's answer to the audio siphon offers back, declining it.
const CALLER_AUDIO_DECLINED: &str = concat!(
    "v=0\r\n",
    "o=caller 5 8 IN IP4 192.0.2.10\r\n",
    "s=-\r\n",
    "c=IN IP4 192.0.2.10\r\n",
    "t=0 0\r\n",
    "m=audio 0 RTP/AVP 0\r\n",
);

/// The same, in a codec the engine did not offer.
const CALLER_AUDIO_OTHER_CODEC: &str = concat!(
    "v=0\r\n",
    "o=caller 5 8 IN IP4 192.0.2.10\r\n",
    "s=-\r\n",
    "c=IN IP4 192.0.2.10\r\n",
    "t=0 0\r\n",
    "m=audio 20000 RTP/AVP 8\r\n",
    "a=rtpmap:8 PCMA/8000\r\n",
);

/// The same, over SRTP.
const CALLER_AUDIO_SECURE: &str = concat!(
    "v=0\r\n",
    "o=caller 5 8 IN IP4 192.0.2.10\r\n",
    "s=-\r\n",
    "c=IN IP4 192.0.2.10\r\n",
    "t=0 0\r\n",
    "m=audio 20000 RTP/SAVP 0\r\n",
    "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz\r\n",
);

/// The same, with ICE.
const CALLER_AUDIO_ICE: &str = concat!(
    "v=0\r\n",
    "o=caller 5 8 IN IP4 192.0.2.10\r\n",
    "s=-\r\n",
    "c=IN IP4 192.0.2.10\r\n",
    "t=0 0\r\n",
    "m=audio 20000 RTP/AVP 0\r\n",
    "a=ice-ufrag:abcd\r\n",
    "a=ice-pwd:abcdefghijklmnopqrstuv\r\n",
);

/// A caller that keeps the audio at port 0 in its answer to the audio
/// offered back is refused `fax-audio-refused`: the call has no media left,
/// so siphon ends it with a BYE to every leg, not just the fax.
#[tokio::test(flavor = "multi_thread")]
async fn an_audio_answer_refused_for_port_0_ends_the_call() {
    let call = fax_call("fax-audio-port-0@192.0.2.10").await;
    call.arm(T38Policy::Prefer).await;
    let offer = bridge_offer_to(&call.dispatcher.udp, CALLER).await;
    call.caller_answers(&offer, 200, "OK", Some(CALLER_NO_IMAGE));
    let audio = bridge_offer_to(&call.dispatcher.udp, CALLER).await;
    call.caller_answers(&audio, 200, "OK", Some(CALLER_AUDIO_DECLINED));

    assert_call_ended(&call).await;
}

/// The call is ended with one BYE to the caller, its engine call deleted and
/// its fax record gone: with no media left there is nothing to keep it for.
async fn assert_call_ended(call: &FaxCall) {
    let bye = sent_until(&call.dispatcher.udp, |sent| {
        !requests_to(sent, socket(CALLER), Method::Bye).is_empty()
    })
    .await;
    assert_eq!(
        requests_to(&bye, socket(CALLER), Method::Bye).len(),
        1,
        "one BYE to the caller"
    );
    assert!(
        eventually(|| stored(call.state(), &call.caller.call_id).is_none()).await,
        "the call is torn down"
    );
    assert!(call.engine.fax_audio_answer(&call.engine_call_id).is_none());
    assert!(
        call.engine.commands("fax_stop").is_empty(),
        "the teardown ends the fax, not a fax_stop"
    );
    assert!(
        eventually(|| !call.engine.commands("delete").is_empty()).await,
        "the teardown deletes the engine call"
    );
    sweep_ended_faxes(call.state());
    assert!(
        crate::rtpengine::fax::armed_on(&call.caller.call_id).is_none(),
        "the fax record is gone"
    );
    assert!(eventually(|| fax_reinvites_in_flight() == 0).await);
}

/// Every other refusal of the caller's answer to the audio (`fax-audio-*`)
/// ends the fax (`fax_stop`, whose `FaxFailed` follows) and keeps the call
/// up: no BYE.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_audio_answer_ends_the_fax_and_keeps_the_call() {
    for (round, (answer, forced)) in [
        (CALLER_AUDIO_OTHER_CODEC, None),
        (CALLER_AUDIO_SECURE, None),
        (CALLER_AUDIO_ICE, None),
        (CALLER_AUDIO_ANSWER, Some("audio-undelivered")),
    ]
    .into_iter()
    .enumerate()
    {
        let call = fax_call(&format!("fax-audio-refused-{round}@192.0.2.10")).await;
        if let Some(token) = forced {
            call.engine
                .refuse_fax_audio_answer(&call.engine_call_id, token);
        }
        call.arm(T38Policy::Prefer).await;
        let offer = bridge_offer_to(&call.dispatcher.udp, CALLER).await;
        call.caller_answers(&offer, 200, "OK", Some(CALLER_NO_IMAGE));
        let audio = bridge_offer_to(&call.dispatcher.udp, CALLER).await;
        call.caller_answers(&audio, 200, "OK", Some(answer));

        assert!(
            eventually(|| !call.engine.commands("fax_stop").is_empty()).await,
            "round {round}: the fax is ended"
        );
        assert!(call.engine.armed_fax(&call.engine_call_id).is_none());
        assert!(call.engine.fax_audio_answer(&call.engine_call_id).is_none());
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(
            requests_to(&drain(&call.dispatcher.udp), socket(CALLER), Method::Bye).is_empty(),
            "round {round}: the call stays up"
        );
        assert!(stored(call.state(), &call.caller.call_id).is_some());
        assert!(eventually(|| fax_reinvites_in_flight() == 0).await);
    }
}

/// A caller that refuses the audio offered back (any final non-2xx), or a
/// re-offer that fails or is never answered, leaves the audio at port 0
/// after the image-less 2xx: the call has no media and is ended with a BYE.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_or_unanswered_audio_reoffer_ends_the_call() {
    for (round, status) in [Some(488), Some(500), Some(408), None]
        .into_iter()
        .enumerate()
    {
        let call_id = format!("fax-audio-reoffer-{round}@192.0.2.10");
        if status.is_none() {
            test_reinvite_waits().insert(call_id.clone(), std::time::Duration::from_millis(300));
        }
        let call = fax_call(&call_id).await;
        call.arm(T38Policy::Prefer).await;
        let offer = bridge_offer_to(&call.dispatcher.udp, CALLER).await;
        call.caller_answers(&offer, 200, "OK", Some(CALLER_NO_IMAGE));
        let audio = bridge_offer_to(&call.dispatcher.udp, CALLER).await;
        if let Some(status) = status {
            call.caller_answers(&audio, status, "Refused", None);
        }

        assert_call_ended(&call).await;
        assert!(
            call.engine.commands("answer").is_empty(),
            "round {round}: nothing to hand the engine"
        );
        test_reinvite_waits().remove(&call_id);
    }
}

/// A 491 withdraws the offer, and the switch is made again after the wait.
#[tokio::test(flavor = "multi_thread")]
async fn a_491_is_tried_again_after_the_wait() {
    let call = fax_call("fax-t38-glare@192.0.2.10").await;
    call.arm(T38Policy::Prefer).await;
    let first = bridge_offer_to(&call.dispatcher.udp, CALLER).await;
    call.caller_answers(&first, 491, "Request Pending", None);

    let second = bridge_offer_to(&call.dispatcher.udp, CALLER).await;
    assert!(body(&second).contains("m=image"));
    assert_ne!(
        second.headers.get("CSeq"),
        first.headers.get("CSeq"),
        "a new re-INVITE"
    );
    assert_eq!(call.engine.commands("fax_t38_cancel").len(), 1);
    assert_eq!(call.engine.commands("fax_t38_offer").len(), 2);
    call.caller_answers(&second, 200, "OK", Some(CALLER_T38_ANSWER));
    assert!(eventually(|| call.engine.fax_switched(&call.engine_call_id)).await);
}

/// The caller's own switch on an armed call is answered with the engine's
/// T.38 parameters, and siphon sends nothing under `never`.
#[tokio::test(flavor = "multi_thread")]
async fn the_callers_switch_on_an_armed_call_is_answered_with_t38() {
    let call = fax_call("fax-peer-armed@192.0.2.10").await;
    call.arm(T38Policy::Never).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(
        reinvites_to(&drain(&call.dispatcher.udp), CALLER).is_empty(),
        "never: siphon does not switch"
    );

    let answered = call.caller_reinvites(2, CALLER_T38_OFFER).await;
    assert_eq!(answered.status_code(), Some(200));
    assert!(
        body(&answered).contains("m=image 54000 udptl t38"),
        "{}",
        body(&answered)
    );
    assert!(call.engine.fax_switched(&call.engine_call_id));
}

/// With no fax armed the engine refuses the switch (`fax-not-armed`): 488,
/// and the call keeps its audio.
#[tokio::test(flavor = "multi_thread")]
async fn the_callers_switch_on_an_unarmed_call_is_refused_488() {
    let call = fax_call("fax-peer-unarmed@192.0.2.10").await;
    let answered = call.caller_reinvites(2, CALLER_T38_OFFER).await;
    assert_eq!(answered.status_code(), Some(488));
    assert!(!call.engine.fax_switched(&call.engine_call_id));
}

/// While the engine is making its own switch it refuses the caller's
/// (`fax-t38-busy`): glare, answered 491 (RFC 3261 §14.2).
#[tokio::test(flavor = "multi_thread")]
async fn the_callers_switch_crossing_the_engines_is_refused_491() {
    let call = fax_call("fax-peer-busy@192.0.2.10").await;
    call.arm(T38Policy::Never).await;
    call.engine.hold_fax_switch(&call.engine_call_id, true);
    let answered = call.caller_reinvites(2, CALLER_T38_OFFER).await;
    assert_eq!(answered.status_code(), Some(491));
    call.engine.hold_fax_switch(&call.engine_call_id, false);
    // The dialog takes the next re-INVITE.
    let answered = call.caller_reinvites(3, CALLER_T38_OFFER).await;
    assert_eq!(answered.status_code(), Some(200));
}

/// `never` needs an engine that lists `fax_audio`: refused before anything
/// is armed on one that does not.
#[tokio::test(flavor = "multi_thread")]
async fn never_is_refused_on_an_engine_without_an_audio_modem() {
    let engine = NativeTestEngine::start_with_features(&["relay", "scope", "fax_t38"]).await;
    let dispatcher = Arc::new(bridging_dispatcher(&engine));
    let caller = answered_caller(&dispatcher, "fax-never@192.0.2.10");
    let request = FaxRequest::build(
        FaxDirection::Receive,
        "/var/spool/fax/in.tif",
        None,
        None,
        None,
    )
    .expect("a good request");
    let refused = arm_fax_on(
        Arc::clone(&dispatcher) as Arc<dyn DispatcherHandle>,
        &caller.call_id,
        request,
        T38Policy::Never,
    )
    .await
    .expect_err("refused");
    assert!(
        matches!(
            refused,
            FaxFailure::Engine(crate::rtpengine::error::RtpEngineError::Unsupported { .. })
        ),
        "{refused}"
    );
    assert!(engine.commands("fax_receive").is_empty());
}

fn ended(kind: FaxEventKind, call: &FaxCall, fax_id: &str, reason: &str) -> FaxEvent {
    FaxEvent {
        call_id: call.engine_call_id.clone(),
        from_tag: "caller-tag".to_string(),
        kind,
        fax_id: Some(fax_id.to_string()),
        sip_call_id: Some(call.caller.call_id.clone()),
        details: serde_json::json!({"reason": reason}),
    }
}

/// The fax record and the switch's answer table drain back to empty after a
/// completed, a failed, a stopped and a hung-up fax.
#[tokio::test(flavor = "multi_thread")]
async fn the_fax_bookkeeping_drains_after_every_ending() {
    let armed_before = crate::rtpengine::fax::fax_registry()
        .iter()
        .filter(|record| record.sip_call_id.starts_with("fax-leak-"))
        .count();
    assert_eq!(armed_before, 0);

    for (round, ending) in ["completed", "failed", "stopped", "hung-up"]
        .iter()
        .enumerate()
    {
        let call = fax_call(&format!("fax-leak-{round}@192.0.2.10")).await;
        let state = Arc::new(super::test_dispatcher::test_dispatcher().state);
        let (events, receiver) = tokio::sync::mpsc::channel(8);
        spawn_rtpengine_events(&state, receiver);
        let fax_id = call.arm(T38Policy::Prefer).await;
        let offer = bridge_offer_to(&call.dispatcher.udp, CALLER).await;
        call.caller_answers(&offer, 200, "OK", Some(CALLER_T38_ANSWER));
        assert!(eventually(|| call.engine.fax_switched(&call.engine_call_id)).await);
        assert!(crate::rtpengine::fax::armed_on(&call.caller.call_id).is_some());

        match *ending {
            "completed" => events
                .send(RtpEngineEvent::Fax(ended(
                    FaxEventKind::Completed,
                    &call,
                    &fax_id,
                    "",
                )))
                .await
                .expect("the event loop"),
            "failed" => events
                .send(RtpEngineEvent::Fax(ended(
                    FaxEventKind::Failed,
                    &call,
                    &fax_id,
                    "timeout",
                )))
                .await
                .expect("the event loop"),
            "stopped" => {
                stop_fax_on(call.state(), &call.caller.call_id, None)
                    .await
                    .expect("stopped");
                assert!(call.engine.armed_fax(&call.engine_call_id).is_none());
                events
                    .send(RtpEngineEvent::Fax(ended(
                        FaxEventKind::Failed,
                        &call,
                        &fax_id,
                        "stopped",
                    )))
                    .await
                    .expect("the event loop");
            }
            _ => {
                caller_sends(call.state(), &call.caller, "BYE", "2 BYE");
                assert!(eventually(|| stored(call.state(), &call.caller.call_id).is_none()).await);
                sweep_ended_faxes(call.state());
            }
        }
        assert!(
            eventually(|| crate::rtpengine::fax::armed_on(&call.caller.call_id).is_none()).await,
            "{ending}: the fax record is gone"
        );
    }
    assert!(eventually(|| fax_reinvites_in_flight() == 0).await);
}
