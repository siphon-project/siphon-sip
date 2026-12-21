//! `stream_start` `metadata`: the takeover's per-attach JSON object handed to
//! the bot in its `start` frame. What is refused before the call is touched,
//! and that a refusal names the field, never the value.

use serde_json::json;

use super::media::stream_start;
use crate::control::protocol::{ControlErrorCode, ControlResult};
use crate::control::registry::ChannelRef;

fn channel() -> ChannelRef {
    ChannelRef {
        channel_id: "ch-meta".to_string(),
        call_actor_id: "call-uuid".to_string(),
        sip_call_id: "meta-cid@host".to_string(),
        app: "ivr-app".to_string(),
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

/// A tee and a split have no `start` frame of a takeover to carry it in:
/// refused rather than dropped.
#[tokio::test]
async fn metadata_applies_to_a_takeover_bridge_only() {
    for mode in ["tee", "split"] {
        let result = stream_start(
            &channel(),
            &json!({"ws_uri": "wss://bot.invalid/s", "mode": mode, "metadata": {"reason": "x"}}),
        )
        .await;
        let (code, message, _) = refusal(&result);
        assert_eq!(code, ControlErrorCode::BadRequest, "{mode}: {message}");
        assert!(message.contains("args.metadata"), "{mode}: {message}");
        assert!(message.contains("mode=bridge only"), "{mode}: {message}");
    }
}

/// Not an object: refused with the engine's token, before the call is looked
/// up, and the value is not repeated back.
#[tokio::test]
async fn a_bridge_refuses_metadata_that_is_not_an_object() {
    for value in [
        json!(["breakout-secret"]),
        json!("breakout-secret"),
        json!(7),
        json!(true),
    ] {
        let result = stream_start(
            &channel(),
            &json!({"ws_uri": "wss://bot.invalid/s", "mode": "bridge", "metadata": value}),
        )
        .await;
        let (code, message, details) = refusal(&result);
        assert_eq!(code, ControlErrorCode::BadRequest, "{message}");
        assert!(message.contains("args.metadata"), "{message}");
        assert_eq!(details["token"], "ws-metadata-not-an-object", "{details}");
        assert!(!message.contains("breakout-secret"), "{message}");
        assert!(
            !details.to_string().contains("breakout-secret"),
            "{details}"
        );
    }
}

/// Past 4096 serialized bytes: refused with the size, never the content.
#[tokio::test]
async fn a_bridge_refuses_metadata_over_the_bound() {
    let big = "s".repeat(5000);
    let result = stream_start(
        &channel(),
        &json!({"ws_uri": "wss://bot.invalid/s", "mode": "bridge", "metadata": {"blob": big}}),
    )
    .await;
    let (code, message, details) = refusal(&result);
    assert_eq!(code, ControlErrorCode::BadRequest, "{message}");
    assert_eq!(details["token"], "ws-metadata-too-large", "{details}");
    assert!(message.contains("4096"), "{message}");
    assert!(!message.contains("sssssssss"), "the content is not echoed");
    assert!(!details.to_string().contains("sssssssss"));
}

/// `null` is "not given", and a valid object passes validation: either way the
/// verb goes on to the call's media, which a unit test has none of.
#[tokio::test]
async fn null_or_a_valid_object_goes_on_to_the_call() {
    for value in [
        serde_json::Value::Null,
        json!({"reason": "breakout", "queue": "sales"}),
    ] {
        let result = stream_start(
            &channel(),
            &json!({"ws_uri": "wss://bot.invalid/s", "mode": "bridge", "metadata": value}),
        )
        .await;
        let (code, message, _) = refusal(&result);
        assert_eq!(code, ControlErrorCode::NotFound, "{message}");
    }
}
