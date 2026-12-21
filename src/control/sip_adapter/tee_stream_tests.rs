//! `stream_start` / `stream_stop` with `mode: "tee"` and a `stream_id`: what
//! is refused before the call is touched, what reaches the engine when it is
//! not, and how the engine's tee refusals come back.

use serde_json::json;

use super::media::{stream_start, stream_stop, StreamMode};
use super::tee_stream::{attach_tee, detach_tee, parse_stream_id, tee_error, TeeRequest};
use crate::control::protocol::{ControlErrorCode, ControlResult};
use crate::control::registry::ChannelRef;
use crate::control::ControlAdapter;
use crate::rtpengine::profile::WsTeeDirection;
use crate::rtpengine::test_native_engine::NativeTestEngine;
use crate::rtpengine::RtpEngineError;

fn channel() -> ChannelRef {
    ChannelRef {
        channel_id: "ch-tee".to_string(),
        call_actor_id: "call-uuid".to_string(),
        sip_call_id: "tee-cid@host".to_string(),
        app: "assist-app".to_string(),
    }
}

fn refusal(result: &ControlResult) -> (ControlErrorCode, String, serde_json::Value) {
    match result {
        ControlResult::Error {
            code,
            message,
            details,
        } => (
            *code,
            message.clone(),
            details.clone().unwrap_or(serde_json::Value::Null),
        ),
        other => panic!("expected an error, got {other:?}"),
    }
}

fn request(stream_id: Option<&str>) -> TeeRequest {
    TeeRequest {
        ws_uri: "wss://assist.example.net/t".to_string(),
        direction: WsTeeDirection::Both,
        channels: None,
        sample_rate: None,
        stream_id: stream_id.map(str::to_string),
    }
}

#[test]
fn an_absent_or_null_stream_id_is_the_default_tee() {
    assert_eq!(
        parse_stream_id(&json!({}), "stream_start", StreamMode::Tee),
        Ok(None)
    );
    assert_eq!(
        parse_stream_id(&json!({"stream_id": null}), "stream_start", StreamMode::Tee),
        Ok(None)
    );
    assert_eq!(
        parse_stream_id(
            &json!({"stream_id": "agent-assist:1.v2_x"}),
            "stream_start",
            StreamMode::Tee
        ),
        Ok(Some("agent-assist:1.v2_x".to_string()))
    );
}

/// The engine's own rule (1 to 64 bytes of `[A-Za-z0-9._:-]`), refused here
/// naming the field, before the call is looked up.
#[tokio::test]
async fn a_stream_id_the_engine_would_refuse_is_refused_up_front() {
    let too_long = "a".repeat(65);
    for (verb, bad) in [
        ("stream_start", json!("")),
        ("stream_start", json!(too_long)),
        ("stream_start", json!("has space")),
        ("stream_start", json!("slash/inside")),
        ("stream_start", json!(7)),
        ("stream_stop", json!("")),
        ("stream_stop", json!(["transcript"])),
    ] {
        let mut args = json!({"ws_uri": "wss://assist.example.net/t", "mode": "tee"});
        args["stream_id"] = bad.clone();
        let result = if verb == "stream_start" {
            stream_start(&channel(), &args).await
        } else {
            stream_stop(&channel(), &args).await
        };
        let (code, message, _) = refusal(&result);
        assert_eq!(
            code,
            ControlErrorCode::BadRequest,
            "{verb} {bad}: {message}"
        );
        assert!(
            message.contains("args.stream_id"),
            "{verb} {bad}: {message}"
        );
    }
}

#[test]
fn a_stream_id_of_the_maximum_length_is_taken() {
    let longest = "a".repeat(64);
    assert_eq!(
        parse_stream_id(
            &json!({"stream_id": longest}),
            "stream_start",
            StreamMode::Tee
        ),
        Ok(Some(longest))
    );
}

/// A takeover bridge and a split have no second instance to name: refused,
/// never silently ignored.
#[tokio::test]
async fn a_stream_id_on_a_bridge_or_a_split_is_refused() {
    for verb in ["stream_start", "stream_stop"] {
        for mode in ["bridge", "split"] {
            let args = json!({"ws_uri": "wss://assist.example.net/t", "mode": mode,
                              "stream_id": "transcript"});
            let result = if verb == "stream_start" {
                stream_start(&channel(), &args).await
            } else {
                stream_stop(&channel(), &args).await
            };
            let (code, message, _) = refusal(&result);
            assert_eq!(
                code,
                ControlErrorCode::BadRequest,
                "{verb} {mode}: {message}"
            );
            assert!(
                message.contains("mode=tee only"),
                "{verb} {mode}: {message}"
            );
        }
    }
}

/// Well-formed arguments get as far as the call's media, of which a unit test
/// has none.
#[tokio::test]
async fn a_well_formed_named_tee_looks_for_the_calls_media() {
    let result = stream_start(
        &channel(),
        &json!({"ws_uri": "wss://assist.example.net/t", "mode": "tee",
                "stream_id": "transcript"}),
    )
    .await;
    assert_eq!(refusal(&result).0, ControlErrorCode::NotFound);
    let result = stream_stop(
        &channel(),
        &json!({"mode": "tee", "stream_id": "transcript"}),
    )
    .await;
    assert_eq!(refusal(&result).0, ControlErrorCode::NotFound);
}

/// Two named tees and the default one each reach the engine under their own
/// name, and a stop names only the tee it ends.
#[tokio::test]
async fn named_tees_reach_the_engine_by_their_stream_id() {
    let engine = NativeTestEngine::start_with_ws_tee_streams().await;
    engine.admit("tee-cid@host");
    let backend = engine.backend();

    for stream_id in [None, Some("transcript"), Some("agent-assist")] {
        let attached = attach_tee(
            &backend,
            "tee-cid@host",
            "tag-a",
            &channel(),
            &request(stream_id),
        )
        .await;
        let mut expected = json!({"channel": "ch-tee", "state": "streaming"});
        if let Some(stream_id) = stream_id {
            expected["stream_id"] = json!(stream_id);
        }
        assert_eq!(attached, ControlResult::Ok(expected));
    }
    let sent: Vec<Option<String>> = engine
        .commands("attach_ws_tee")
        .into_iter()
        .map(|command| command.stream_id)
        .collect();
    assert_eq!(
        sent,
        vec![
            None,
            Some("transcript".to_string()),
            Some("agent-assist".to_string())
        ]
    );

    let detached = detach_tee(
        &backend,
        "tee-cid@host",
        "tag-a",
        &channel(),
        Some("transcript"),
    )
    .await;
    assert_eq!(
        detached,
        ControlResult::Ok(json!({"channel": "ch-tee", "state": "detached",
                                 "stream_id": "transcript"}))
    );
    let default = detach_tee(&backend, "tee-cid@host", "tag-a", &channel(), None).await;
    assert_eq!(
        default,
        ControlResult::Ok(json!({"channel": "ch-tee", "state": "detached"}))
    );
    let stopped: Vec<Option<String>> = engine
        .commands("detach_ws_tee")
        .into_iter()
        .map(|command| command.stream_id)
        .collect();
    assert_eq!(stopped, vec![Some("transcript".to_string()), None]);
}

/// An engine that does not list `ws_tee_streams` is `unsupported_verb` for a
/// named tee and is sent nothing: a name is never folded into the default
/// tee. The default tee still works there exactly as before.
#[tokio::test]
async fn an_engine_without_named_tees_refuses_a_stream_id_and_sends_nothing() {
    let engine = NativeTestEngine::start().await;
    engine.admit("tee-cid@host");
    let backend = engine.backend();

    let attached = attach_tee(
        &backend,
        "tee-cid@host",
        "tag-a",
        &channel(),
        &request(Some("transcript")),
    )
    .await;
    assert_eq!(refusal(&attached).0, ControlErrorCode::UnsupportedVerb);
    let detached = detach_tee(
        &backend,
        "tee-cid@host",
        "tag-a",
        &channel(),
        Some("transcript"),
    )
    .await;
    assert_eq!(refusal(&detached).0, ControlErrorCode::UnsupportedVerb);
    assert!(engine.commands("attach_ws_tee").is_empty());
    assert!(engine.commands("detach_ws_tee").is_empty());

    let default = attach_tee(
        &backend,
        "tee-cid@host",
        "tag-a",
        &channel(),
        &request(None),
    )
    .await;
    assert_eq!(
        default,
        ControlResult::Ok(json!({"channel": "ch-tee", "state": "streaming"}))
    );
    assert_eq!(engine.commands("attach_ws_tee").len(), 1);
}

/// The engine's tee refusals come back with their token as typed details and
/// the text whole: a bad name is the controller's, a full call is a state.
#[test]
fn an_engine_tee_refusal_keeps_its_token() {
    let (code, message, details) = refusal(&tee_error(
        "stream_start",
        RtpEngineError::EngineError(
            "attach_ws_tee: ws-tee-stream-id: must be 1-64 bytes of [A-Za-z0-9._:-]".to_string(),
        ),
    ));
    assert_eq!(code, ControlErrorCode::BadRequest);
    assert!(message.contains("ws-tee-stream-id"), "{message}");
    assert_eq!(details["token"], "ws-tee-stream-id");
    assert_eq!(details["verb"], "stream_start");

    let (code, message, details) = refusal(&tee_error(
        "stream_start",
        RtpEngineError::EngineError(
            "attach_ws_tee: ws-tee-limit: the call already carries 4 tees".to_string(),
        ),
    ));
    assert_eq!(code, ControlErrorCode::InvalidState);
    assert!(message.contains("4 tees"), "{message}");
    assert_eq!(details["token"], "ws-tee-limit");

    // Not a tee token: mapped as every media verb's failure is.
    let (code, _, _) = refusal(&tee_error(
        "stream_stop",
        RtpEngineError::EngineError("unknown call: tee-cid@host".to_string()),
    ));
    assert_eq!(code, ControlErrorCode::NotFound);
    let (code, _, _) = refusal(&tee_error(
        "stream_start",
        RtpEngineError::Unsupported {
            operation: "attach_ws_tee",
            backend: "rtpengine",
        },
    ));
    assert_eq!(code, ControlErrorCode::UnsupportedVerb);
}

#[test]
fn a_split_token_is_not_read_as_a_tee_refusal() {
    let (code, _, details) = refusal(&tee_error(
        "stream_start",
        RtpEngineError::EngineError(
            "attach_ws_split: ws-split-already-bridged: the call is split".to_string(),
        ),
    ));
    assert_eq!(code, ControlErrorCode::Unavailable);
    assert!(details.get("token").is_none(), "{details}");
}

/// A recording session streams as one tee: a `stream_id` is refused there,
/// before its media is looked up, rather than quietly dropped.
#[tokio::test]
async fn a_recording_session_refuses_a_stream_id() {
    let started = super::recording_stream_start_on(
        &channel(),
        "recording-1",
        &json!({"ws_uri": "wss://assist.example.net/t", "stream_id": "transcript"}),
        Err("no such recording session"),
    )
    .await;
    let (code, message, _) = refusal(&started);
    assert_eq!(code, ControlErrorCode::BadRequest, "{message}");
    assert!(message.contains("args.stream_id"), "{message}");

    let stopped = super::recording_stream_stop_on(
        &channel(),
        &json!({"stream_id": "transcript"}),
        Err("no such recording session"),
    )
    .await;
    let (code, message, _) = refusal(&stopped);
    assert_eq!(code, ControlErrorCode::BadRequest, "{message}");
    assert!(message.contains("args.stream_id"), "{message}");
}

#[test]
fn describe_names_the_stream_id_on_both_tee_verbs() {
    let schema = super::SipControlAdapter::new().describe();
    for name in ["stream_start", "stream_stop"] {
        let verb = schema
            .verbs
            .iter()
            .find(|verb| verb.verb == name)
            .unwrap_or_else(|| panic!("{name} is described"));
        assert!(
            verb.summary.contains("stream_id"),
            "{name}: {}",
            verb.summary
        );
    }
}
