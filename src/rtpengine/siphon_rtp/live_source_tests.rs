//! Adding a source to a running recording and taking it off: what goes on the
//! wire, what an engine that predates it answers, and that both calls must sit
//! on the one engine that sums them.

use super::*;
use crate::rtpengine::test_native_engine::NativeTestEngine;
use crate::rtpengine::{MediaBackend, NgFlags};

fn consult(ingress: SourceChannel, egress: SourceChannel, mute: bool) -> AddSourceRequest {
    AddSourceRequest {
        recording_id: "rec-4".to_string(),
        source_call_id: "c2".to_string(),
        source_from_tag: "t2".to_string(),
        ingress,
        egress,
        mute_owner_egress: mute,
        label: Some("consult".to_string()),
    }
}

#[test]
fn the_add_is_the_engines_wire_vector() {
    // The same bytes siphon-rtp-proto pins for the command.
    let wire = concat!(
        r#"{"command":"add_recording_source","call_id":"c1","from_tag":"t1","recording_id":"rec-4","#,
        r#""source":{"call_id":"c2","from_tag":"t2"},"ingress":"right","egress":"left","label":"consult"}"#
    );
    let command = add_command(
        "c1",
        "t1",
        &consult(SourceChannel::Right, SourceChannel::Left, false),
    );
    assert_eq!(serde_json::to_string(&command).expect("serialize"), wire);

    let muted = concat!(
        r#"{"command":"add_recording_source","call_id":"c1","from_tag":"t1","recording_id":"rec-4","#,
        r#""source":{"call_id":"c2","from_tag":"t2"},"ingress":"right","egress":"right","#,
        r#""owner_egress":"mute"}"#
    );
    let mut request = consult(SourceChannel::Right, SourceChannel::Right, true);
    request.label = None;
    let command = add_command("c1", "t1", &request);
    assert_eq!(serde_json::to_string(&command).expect("serialize"), muted);
}

#[test]
fn the_remove_is_the_engines_wire_vector() {
    let wire = concat!(
        r#"{"command":"remove_recording_source","call_id":"c1","from_tag":"t1","recording_id":"rec-4","#,
        r#""source":{"call_id":"c2","from_tag":"t2"}}"#
    );
    let command = remove_command("c1", "t1", "rec-4", "c2", "t2");
    assert_eq!(serde_json::to_string(&command).expect("serialize"), wire);
}

#[test]
fn a_direction_is_read_from_the_control_wire_and_nothing_else() {
    assert_eq!(SourceChannel::parse("left"), Ok(SourceChannel::Left));
    assert_eq!(SourceChannel::parse("right"), Ok(SourceChannel::Right));
    assert_eq!(SourceChannel::parse("none"), Ok(SourceChannel::None));
    for refused in ["", "Left", "both", "centre"] {
        assert!(SourceChannel::parse(refused).is_err(), "{refused}");
    }
}

#[test]
fn the_engines_removal_event_becomes_siphons() {
    let wire = concat!(
        r#"{"event":"recording_source_removed","call_id":"c1","from_tag":"t1","recording_id":"rec-4","#,
        r#""source":{"call_id":"c2","from_tag":"t2"},"label":"consult","reason":"source_ended"}"#
    );
    let event: Event = serde_json::from_str(wire).expect("the engine's event");
    let std::ops::ControlFlow::Break(RtpEngineEvent::RecordingSourceRemoved(removed)) =
        convert(event)
    else {
        panic!("not converted");
    };
    assert_eq!(
        removed,
        RecordingSourceRemoved {
            call_id: "c1".to_string(),
            from_tag: "t1".to_string(),
            recording_id: "rec-4".to_string(),
            source_call_id: "c2".to_string(),
            label: Some("consult".to_string()),
            reason: "source_ended",
        }
    );
    // Any other event is handed back untouched for the next conversion.
    let other: Event = serde_json::from_str(
        r#"{"event":"recording_finished","call_id":"c1","from_tag":"t1","recording_id":"rec-4","reason":"stopped","duration_ms":10}"#,
    )
    .expect("another event");
    let std::ops::ControlFlow::Continue(handed_back) = convert(other.clone()) else {
        panic!("another event was converted");
    };
    assert_eq!(handed_back, other);
}

#[test]
fn every_removal_reason_keeps_its_wire_name() {
    for (reason, name) in [
        (RecordingSourceRemovedReason::Requested, "requested"),
        (RecordingSourceRemovedReason::SourceEnded, "source_ended"),
        (
            RecordingSourceRemovedReason::SourceReleased,
            "source_released",
        ),
        (RecordingSourceRemovedReason::Unknown, "unknown"),
    ] {
        assert_eq!(removed_reason(reason), name);
    }
}

/// A backend on `engine` holding the recorded call `c1` and the source `c2`.
async fn two_calls(engine: &NativeTestEngine) -> std::sync::Arc<MediaBackend> {
    let backend = engine.backend();
    for (call_id, tag) in [("c1", "t1"), ("c2", "t2")] {
        backend
            .offer(call_id, tag, b"v=0\r\n", &NgFlags::default())
            .await
            .expect("offered");
    }
    backend
}

#[tokio::test]
async fn an_engine_that_predates_live_sources_is_unsupported_and_sent_nothing() {
    let engine = NativeTestEngine::start().await;
    let backend = two_calls(&engine).await;
    let request = consult(SourceChannel::Left, SourceChannel::None, false);
    let error = backend
        .add_recording_source("c1", "t1", &request)
        .await
        .expect_err("refused before the wire");
    assert!(
        matches!(
            error,
            RtpEngineError::Unsupported {
                operation: "record_add_source",
                ..
            }
        ),
        "{error:?}"
    );
    let error = backend
        .remove_recording_source("c1", "t1", "rec-4", "c2", "t2")
        .await
        .expect_err("refused before the wire");
    assert!(
        matches!(
            error,
            RtpEngineError::Unsupported {
                operation: "record_remove_source",
                ..
            }
        ),
        "{error:?}"
    );
    assert!(engine.commands("add_recording_source").is_empty());
    assert!(engine.commands("remove_recording_source").is_empty());
}

#[tokio::test]
async fn an_add_and_a_remove_reach_the_engine_naming_the_source_and_its_label() {
    let engine = NativeTestEngine::start_with_live_sources().await;
    let backend = two_calls(&engine).await;
    backend
        .add_recording_source(
            "c1",
            "t1",
            &consult(SourceChannel::Right, SourceChannel::Left, true),
        )
        .await
        .expect("added");
    backend
        .remove_recording_source("c1", "t1", "rec-4", "c2", "t2")
        .await
        .expect("removed");

    let added = engine.commands("add_recording_source");
    assert_eq!(added.len(), 1, "{added:?}");
    assert_eq!(
        (added[0].call_id.as_str(), added[0].from_tag.as_str()),
        ("c1", "t1")
    );
    assert_eq!(added[0].detail.as_deref(), Some("rec-4"));
    assert_eq!(added[0].sources, ["c2/t2"]);
    assert_eq!(added[0].channels.as_deref(), Some("right/left/mute"));
    assert_eq!(added[0].label.as_deref(), Some("consult"));
    let removed = engine.commands("remove_recording_source");
    assert_eq!(removed.len(), 1, "{removed:?}");
    assert_eq!(removed[0].detail.as_deref(), Some("rec-4"));
    assert_eq!(removed[0].sources, ["c2/t2"]);
}

#[tokio::test]
async fn an_accepted_add_is_tracked_on_its_recording_until_the_engine_takes_it_off() {
    let engine = NativeTestEngine::start_with_live_sources().await;
    let backend = two_calls(&engine).await;
    let recording = "rec-live-source-tracked";
    MediaBackend::recording_started(recording, "c1", std::time::Instant::now());
    let mut request = consult(SourceChannel::Left, SourceChannel::None, false);
    request.recording_id = recording.to_string();
    backend
        .add_recording_source("c1", "t1", &request)
        .await
        .expect("added");
    assert_eq!(MediaBackend::recording_sources_awaited(recording), 1);

    // The source's session retired for a bridge: its end is a release.
    MediaBackend::session_retired_for_bridge("c2");
    assert!(MediaBackend::recording_source_removed(recording, "c2"));
    assert_eq!(MediaBackend::recording_sources_awaited(recording), 0);
    // Reported again, or for a source never added: nothing was retired.
    assert!(!MediaBackend::recording_source_removed(recording, "c2"));
    assert!(!MediaBackend::recording_source_removed("rec-nobody", "c2"));
    MediaBackend::recording_finished(recording);
}

#[tokio::test]
async fn a_source_is_tracked_while_its_add_is_awaited_and_dropped_when_refused() {
    // The engine holds its answer to the add while the source is bridged:
    // the retirement must find the source, or its later end reads as a hang-up.
    let engine = NativeTestEngine::start_with_live_sources().await;
    let backend = two_calls(&engine).await;
    let recording = "rec-live-source-awaited";
    MediaBackend::recording_started(recording, "c1", std::time::Instant::now());
    let mut request = consult(SourceChannel::Left, SourceChannel::None, false);
    request.recording_id = recording.to_string();
    engine.hold_answers();
    let adding = {
        let backend = std::sync::Arc::clone(&backend);
        let request = request.clone();
        tokio::spawn(async move { backend.add_recording_source("c1", "t1", &request).await })
    };
    for _ in 0..200 {
        if !engine.commands("add_recording_source").is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert_eq!(MediaBackend::recording_sources_awaited(recording), 1);
    MediaBackend::session_retired_for_bridge("c2");
    engine.release_answers();
    adding.await.expect("joined").expect("added");
    assert!(MediaBackend::recording_source_removed(recording, "c2"));

    // A refused add leaves nothing behind: the source was never on it.
    request.source_call_id = "never-offered".to_string();
    backend
        .add_recording_source("c1", "t1", &request)
        .await
        .expect_err("the engine holds no such call");
    assert_eq!(MediaBackend::recording_sources_awaited(recording), 0);
    MediaBackend::recording_finished(recording);
}

#[tokio::test]
async fn a_source_on_another_instance_or_on_none_is_refused_before_the_wire() {
    let first = NativeTestEngine::start_with_live_sources().await;
    let second = NativeTestEngine::start_with_live_sources().await;
    let (event_tx, _event_rx) = tokio::sync::mpsc::channel(16);
    let set = SiphonRtpClientSet::new(
        vec![(first.address(), 2000, 1), (second.address(), 2000, 1)],
        None,
        5_000,
        event_tx,
    )
    .expect("a set of two");
    for (call_id, tag) in [("c1", "t1"), ("c2", "t2")] {
        set.offer(call_id, tag, b"v=0\r\n", &NgFlags::default())
            .await
            .expect("offered");
    }
    assert_ne!(
        first.holds("c1"),
        first.holds("c2"),
        "the set spread the two calls over both instances"
    );

    let request = consult(SourceChannel::Left, SourceChannel::None, false);
    let error = set
        .add_recording_source("c1", "t1", &request)
        .await
        .expect_err("two instances");
    assert!(
        error.to_string().contains("different siphon-rtp"),
        "{error}"
    );

    let mut unplaced = request.clone();
    unplaced.source_call_id = "never-offered".to_string();
    let error = set
        .add_recording_source("c1", "t1", &unplaced)
        .await
        .expect_err("no instance");
    assert!(
        error.to_string().contains("no siphon-rtp instance"),
        "{error}"
    );
    let error = set
        .remove_recording_source("c1", "t1", "rec-4", "c2", "t2")
        .await
        .expect_err("two instances");
    assert!(
        error.to_string().contains("different siphon-rtp"),
        "{error}"
    );

    for engine in [&first, &second] {
        assert!(engine.commands("add_recording_source").is_empty());
        assert!(engine.commands("remove_recording_source").is_empty());
    }
}
