//! A source taken off a running recording reaches the recording's channel as
//! `RecordingSourceRemoved`, named by the channel id siphon labelled it with,
//! and a source siphon retired for a bridge is reported released, not ended.

use std::sync::Arc;

use super::*;
use crate::rtpengine::events::{RecordingSourceRemoved, RtpEngineEvent};

fn removed(
    call_id: &str,
    recording_id: &str,
    source: &str,
    reason: &'static str,
) -> RtpEngineEvent {
    RtpEngineEvent::RecordingSourceRemoved(RecordingSourceRemoved {
        call_id: call_id.to_string(),
        from_tag: "tag-a".to_string(),
        recording_id: recording_id.to_string(),
        source_call_id: source.to_string(),
        label: Some("consult-channel".to_string()),
        reason,
    })
}

/// What was published for `call_id`, once `count` events are in.
async fn published(call_id: &str, count: usize) -> crate::control::channel_event_capture::Captured {
    let mut seen = Vec::new();
    for _ in 0..200 {
        seen.extend(crate::control::channel_event_capture::take(call_id));
        if seen.len() >= count {
            return seen;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("only {seen:?} was published");
}

#[test]
fn only_an_ended_source_siphon_retired_reads_as_released() {
    assert_eq!(
        source_removed_reason("source_ended", true),
        "source_released"
    );
    assert_eq!(source_removed_reason("source_ended", false), "source_ended");
    for reason in ["requested", "source_released", "unknown"] {
        assert_eq!(source_removed_reason(reason, true), reason);
        assert_eq!(source_removed_reason(reason, false), reason);
    }
}

#[tokio::test]
async fn the_engines_removals_reach_the_recordings_channel() {
    let state = Arc::new(super::test_dispatcher::test_dispatcher().state);
    let (events, receiver) = tokio::sync::mpsc::channel(8);
    spawn_rtpengine_events(&state, receiver);
    let call_id = "recorded-caller@example.com";
    crate::control::channel_event_capture::watch(call_id);

    // Two sources on one recording: one the app took off, one whose call
    // siphon retired to bridge it, which the engine can only see as ended.
    let recording = "rec-source-removed-relay";
    crate::rtpengine::MediaBackend::recording_started(
        recording,
        call_id,
        std::time::Instant::now(),
    );
    let source =
        crate::rtpengine::test_native_engine::NativeTestEngine::start_with_live_sources().await;
    let backend = source.backend();
    for (engine_call, tag) in [
        (call_id, "tag-a"),
        ("consult-1", "tag-c"),
        ("consult-2", "tag-d"),
    ] {
        backend
            .offer(
                engine_call,
                tag,
                b"v=0\r\n",
                &crate::rtpengine::NgFlags::default(),
            )
            .await
            .expect("offered");
    }
    for (engine_call, tag) in [("consult-1", "tag-c"), ("consult-2", "tag-d")] {
        backend
            .add_recording_source(
                call_id,
                "tag-a",
                &crate::rtpengine::siphon_rtp::AddSourceRequest {
                    recording_id: recording.to_string(),
                    source_call_id: engine_call.to_string(),
                    source_from_tag: tag.to_string(),
                    ingress: crate::rtpengine::siphon_rtp::SourceChannel::Left,
                    egress: crate::rtpengine::siphon_rtp::SourceChannel::None,
                    mute_owner_egress: false,
                    label: Some("consult-channel".to_string()),
                },
            )
            .await
            .expect("added");
    }
    crate::rtpengine::MediaBackend::session_retired_for_bridge("consult-2");

    for event in [
        removed(call_id, recording, "consult-1", "requested"),
        removed(call_id, recording, "consult-2", "source_ended"),
    ] {
        events.send(event).await.expect("the event loop is running");
    }
    let seen = published(call_id, 2).await;
    let expected = |reason: &str| {
        (
            "RecordingSourceRemoved".to_string(),
            serde_json::json!({
                "recording_id": recording,
                "source_channel": "consult-channel",
                "reason": reason,
            }),
        )
    };
    assert_eq!(
        seen,
        vec![expected("requested"), expected("source_released")]
    );
    assert_eq!(
        crate::rtpengine::MediaBackend::recording_sources_awaited(recording),
        0,
        "each source's record went with its report"
    );
    // The recording itself goes on: nothing finished it.
    assert!(!seen.iter().any(|(name, _)| name == "RecordingFinished"));
    crate::rtpengine::MediaBackend::recording_finished(recording);
}
