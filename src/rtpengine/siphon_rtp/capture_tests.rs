//! The per-call capture verbs: the bytes on the wire, what an engine that
//! predates them is spared, what the other backends say, and that an offer
//! carries the capture.

use std::sync::Arc;

use siphon_rtp_proto::{
    CaptureCoverage, CapturePayload, CapturePayloadPolicy, CaptureRequest, CaptureStart,
    CaptureStop, Command, Event,
};

use crate::rtpengine::error::RtpEngineError;
use crate::rtpengine::events::RtpEngineEvent;
use crate::rtpengine::test_native_engine::NativeTestEngine;
use crate::rtpengine::{MediaBackend, NgFlags};

fn request(name: &str, audio: CapturePayload) -> CaptureRequest {
    CaptureRequest {
        name: name.to_string(),
        payload: CapturePayloadPolicy {
            audio,
            dtmf: CapturePayload::Full,
            text: CapturePayload::HeaderOnly,
        },
        coverage: Default::default(),
    }
}

async fn live_call(engine: &NativeTestEngine) -> Arc<MediaBackend> {
    let backend = engine.backend();
    backend
        .offer("c1", "t1", b"v=0\r\n", &NgFlags::default())
        .await
        .expect("offered");
    backend
}

#[test]
fn the_start_and_stop_are_the_engines_wire_vectors() {
    let start = Command::StartCapture(CaptureStart {
        call_id: "c1".to_string(),
        from_tag: "t1".to_string(),
        capture: request("a84b4c76e66710", CapturePayload::Full),
    });
    assert_eq!(
        serde_json::to_string(&start).expect("serialises"),
        concat!(
            r#"{"command":"start_capture","call_id":"c1","from_tag":"t1","name":"a84b4c76e66710","#,
            r#""payload":{"audio":"full","dtmf":"full","text":"header_only"}}"#
        )
    );
    let stop = Command::StopCapture(CaptureStop {
        call_id: "c1".to_string(),
        from_tag: "t1".to_string(),
        coverage: Default::default(),
    });
    assert_eq!(
        serde_json::to_string(&stop).expect("serialises"),
        r#"{"command":"stop_capture","call_id":"c1","from_tag":"t1"}"#
    );
}

#[tokio::test]
async fn a_start_and_a_stop_reach_the_engine_with_the_call_and_the_policy() {
    let engine = NativeTestEngine::start_with_pcap_capture_audio_full().await;
    let backend = live_call(&engine).await;
    backend
        .start_capture("c1", "t1", &request("a84b4c76e66710", CapturePayload::Full))
        .await
        .expect("started");
    backend
        .stop_capture("c1", "t1", CaptureCoverage::Leg)
        .await
        .expect("stopped");

    let started = engine.commands("start_capture");
    assert_eq!(started.len(), 1, "{started:?}");
    assert_eq!(
        (started[0].call_id.as_str(), started[0].from_tag.as_str()),
        ("c1", "t1")
    );
    assert_eq!(
        started[0].detail.as_deref(),
        Some("a84b4c76e66710 audio=full dtmf=full text=header_only coverage=leg")
    );
    let stopped = engine.commands("stop_capture");
    assert_eq!(stopped.len(), 1, "{stopped:?}");
    assert_eq!(stopped[0].call_id, "c1");
}

#[tokio::test]
async fn a_capture_on_a_call_the_engine_does_not_hold_is_refused_with_its_reason() {
    let engine = NativeTestEngine::start_with_pcap_capture().await;
    let backend = engine.backend();
    let error = backend
        .start_capture("gone", "t1", &request("x", CapturePayload::HeaderOnly))
        .await
        .expect_err("no such call");
    assert!(error.to_string().contains("unknown call"), "{error}");
}

#[tokio::test]
async fn an_engine_that_does_not_list_pcap_capture_is_sent_nothing() {
    // An engine from before the verbs closes the whole control connection on
    // an unknown command, dropping every call on it.
    let engine = NativeTestEngine::start().await;
    let backend = live_call(&engine).await;
    for error in [
        backend
            .start_capture("c1", "t1", &request("x", CapturePayload::HeaderOnly))
            .await
            .expect_err("refused before the wire"),
        backend
            .stop_capture("c1", "t1", CaptureCoverage::Leg)
            .await
            .expect_err("refused before the wire"),
    ] {
        assert!(
            matches!(error, RtpEngineError::Unsupported { .. }),
            "{error:?}"
        );
    }
    assert!(engine.commands("start_capture").is_empty());
    assert!(engine.commands("stop_capture").is_empty());
}

#[tokio::test]
async fn the_other_backends_say_unsupported_rather_than_succeed() {
    let set =
        crate::rtpengine::RtpEngineSet::new(vec![("127.0.0.1:9".parse().expect("addr"), 200, 1)])
            .await
            .expect("a set");
    let backend = MediaBackend::RtpEngine(Arc::new(set));
    let error = backend
        .start_capture("c1", "t1", &request("x", CapturePayload::HeaderOnly))
        .await
        .expect_err("rtpengine cannot capture to the spool");
    assert!(matches!(
        error,
        RtpEngineError::Unsupported {
            operation: "capture_start",
            backend: "rtpengine"
        }
    ));
    let error = backend
        .stop_capture("c1", "t1", CaptureCoverage::Leg)
        .await
        .expect_err("nor stop");
    assert!(matches!(
        error,
        RtpEngineError::Unsupported {
            operation: "capture_stop",
            ..
        }
    ));
}

#[tokio::test]
async fn an_offer_carries_the_capture_in_its_profile_and_an_offer_without_one_does_not() {
    let engine = NativeTestEngine::start_with_pcap_capture_audio_full().await;
    let backend = engine.backend();
    let flags = NgFlags {
        capture: Some(request("a84b4c76e66710", CapturePayload::Full)),
        ..NgFlags::default()
    };
    backend
        .offer("c1", "t1", b"v=0\r\n", &flags)
        .await
        .expect("offered");
    backend
        .offer("c2", "t2", b"v=0\r\n", &NgFlags::default())
        .await
        .expect("offered");
    let offers = engine.commands("offer");
    let with = offers
        .iter()
        .find(|offer| offer.call_id == "c1")
        .expect("c1");
    let capture = with
        .profile
        .as_ref()
        .and_then(|profile| profile.capture.clone())
        .expect("the profile carries the capture");
    assert_eq!(capture, request("a84b4c76e66710", CapturePayload::Full));
    let without = offers
        .iter()
        .find(|offer| offer.call_id == "c2")
        .expect("c2");
    assert!(without
        .profile
        .as_ref()
        .is_some_and(|profile| profile.capture.is_none()));
}

#[test]
fn the_engines_pcap_finalized_becomes_siphons_with_its_reason() {
    for (wire_reason, name) in [
        ("stopped", "stopped"),
        ("call_deleted", "call_deleted"),
        ("write_error", "write_error"),
    ] {
        let wire = format!(
            concat!(
                r#"{{"event":"pcap_finalized","call_id":"c1","from_tag":"t1","name":"a84b4c76e66710","#,
                r#""path":"/spool/a84b4c76e66710.node-one.media.pcap","packets":42,"dropped":1,"#,
                r#""reason":"{}"}}"#
            ),
            wire_reason
        );
        let event: Event = serde_json::from_str(&wire).expect("the engine's event");
        let RtpEngineEvent::PcapFinalized(finalized) =
            crate::rtpengine::siphon_rtp::events::convert_event(event)
        else {
            panic!("not converted");
        };
        assert_eq!(finalized.call_id, "c1");
        assert_eq!(finalized.name, "a84b4c76e66710");
        assert_eq!(finalized.path, "/spool/a84b4c76e66710.node-one.media.pcap");
        assert_eq!((finalized.packets, finalized.dropped), (42, 1));
        assert_eq!(finalized.reason, name);
    }
}

// -- A call is never failed for its capture --------------------------------

use crate::pcap_spool::{test_support::install_global, CaptureMode, PayloadOverride};

/// A captured call whose offer's flags carry the capture, as the stamping
/// does.
fn flags_of_a_captured_call(
    id: &str,
    payload: PayloadOverride,
) -> (std::sync::Arc<crate::pcap_spool::CallPcap>, NgFlags) {
    let spool = install_global();
    let call = spool.begin(CaptureMode::B2bua, id, None).expect("begins");
    spool.start_media(&call, payload);
    let mut flags = NgFlags::default();
    flags.stamp_sip_call_id(id);
    assert!(flags.capture.is_some(), "the stamping carries the request");
    assert!(call.media_requested());
    (call, flags)
}

fn audio_full() -> PayloadOverride {
    PayloadOverride {
        audio: Some(CapturePayload::Full),
        ..PayloadOverride::default()
    }
}

#[tokio::test]
async fn an_engine_without_pcap_capture_is_offered_no_capture_and_the_call_goes_on() {
    let engine = NativeTestEngine::start().await;
    let backend = engine.backend();
    let id = "gate-no-feature@example.test";
    let (call, flags) = flags_of_a_captured_call(id, PayloadOverride::default());
    backend
        .offer("c1", "t1", b"v=0\r\n", &flags)
        .await
        .expect("the offer succeeds without the capture");
    let offers = engine.commands("offer");
    assert_eq!(offers.len(), 1);
    assert!(offers[0]
        .profile
        .as_ref()
        .is_some_and(|profile| profile.capture.is_none()));
    assert!(
        !call.media_requested(),
        "the SIP file is not held for media"
    );
    assert!(call.media_request().is_none(), "later commands carry none");
    install_global().end(id);
}

#[tokio::test]
async fn audio_full_needs_the_engine_to_list_it_header_only_does_not() {
    let id_full = "gate-full-refused@example.test";
    let id_header = "gate-header-taken@example.test";

    let engine = NativeTestEngine::start_with_pcap_capture().await;
    let backend = engine.backend();
    let (call, flags) = flags_of_a_captured_call(id_full, audio_full());
    backend
        .offer("c1", "t1", b"v=0\r\n", &flags)
        .await
        .expect("goes on");
    let offered = engine.commands("offer");
    assert!(offered[0]
        .profile
        .as_ref()
        .is_some_and(|profile| profile.capture.is_none()));
    assert!(!call.media_requested());

    let (call, flags) = flags_of_a_captured_call(id_header, PayloadOverride::default());
    backend
        .offer("c2", "t2", b"v=0\r\n", &flags)
        .await
        .expect("goes on");
    let offered = engine.commands("offer");
    let carried = offered
        .iter()
        .find(|offer| offer.call_id == "c2")
        .expect("c2");
    assert!(carried
        .profile
        .as_ref()
        .is_some_and(|profile| profile.capture.is_some()));
    assert!(call.media_requested());

    let id_ceiling = "gate-full-taken@example.test";
    let engine = NativeTestEngine::start_with_pcap_capture_audio_full().await;
    let backend = engine.backend();
    let (call, flags) = flags_of_a_captured_call(id_ceiling, audio_full());
    backend
        .offer("c3", "t3", b"v=0\r\n", &flags)
        .await
        .expect("goes on");
    assert!(engine.commands("offer")[0]
        .profile
        .as_ref()
        .is_some_and(|profile| profile.capture.is_some()));
    assert!(call.media_requested());
    for id in [id_full, id_header, id_ceiling] {
        install_global().end(id);
    }
}

#[tokio::test]
async fn an_engine_that_refuses_a_capture_it_listed_is_offered_the_call_again_without_it() {
    let engine = NativeTestEngine::start_with_pcap_capture().await;
    let backend = engine.backend();
    engine.refuse_next("capture");
    let id = "gate-race@example.test";
    let (call, flags) = flags_of_a_captured_call(id, PayloadOverride::default());
    backend
        .offer("c1", "t1", b"v=0\r\n", &flags)
        .await
        .expect("the call is not failed for its capture");
    let offers = engine.commands("offer");
    assert_eq!(offers.len(), 2, "one attempt and one retry: {offers:?}");
    let has_capture = |offer: &crate::rtpengine::test_native_engine::NativeCommand| {
        offer
            .profile
            .as_ref()
            .is_some_and(|profile| profile.capture.is_some())
    };
    assert!(has_capture(&offers[0]));
    assert!(!has_capture(&offers[1]));
    assert!(!call.media_requested(), "the capture is SIP only now");
    install_global().end(id);
}

#[tokio::test]
async fn a_refusal_that_is_not_about_the_capture_is_not_retried() {
    let engine = NativeTestEngine::start_with_pcap_capture().await;
    let backend = live_call(&engine).await;
    let id = "gate-other-refusal@example.test";
    let (call, flags) = flags_of_a_captured_call(id, PayloadOverride::default());
    engine.refuse_next("reoffer");
    backend
        .reoffer("c1", "t1", b"v=0\r\n", &flags)
        .await
        .expect_err("the engine's refusal is the caller's");
    assert_eq!(engine.commands("reoffer").len(), 1, "no second attempt");
    assert!(call.media_requested(), "the capture is untouched");
    install_global().end(id);
}

#[tokio::test]
async fn a_mid_call_audio_full_start_needs_pcap_capture_audio_full() {
    let engine = NativeTestEngine::start_with_pcap_capture().await;
    let backend = live_call(&engine).await;
    let error = backend
        .start_capture("c1", "t1", &request("x", CapturePayload::Full))
        .await
        .expect_err("the ceiling is not listed");
    assert!(
        matches!(error, RtpEngineError::Unsupported { .. }),
        "{error:?}"
    );
    assert!(engine.commands("start_capture").is_empty());
    backend
        .start_capture("c1", "t1", &request("x", CapturePayload::HeaderOnly))
        .await
        .expect("header only is within any spool");

    let engine = NativeTestEngine::start_with_pcap_capture_audio_full().await;
    let backend = live_call(&engine).await;
    backend
        .start_capture("c1", "t1", &request("x", CapturePayload::Full))
        .await
        .expect("listed");
}
