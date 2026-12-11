//! `record_add_source` / `record_remove_source`: what is refused before the
//! engine is asked, and that a well-formed add never answers `ok` without an
//! engine that took it.

use std::collections::HashMap;
use std::sync::Arc;

use super::*;
use crate::control::protocol::ControlErrorCode;
use crate::control::registry::ControlBus;
use crate::control::{CommandOrigin, ResolvedTarget};

fn recorded_channel() -> ChannelRef {
    ChannelRef {
        channel_id: "caller".to_string(),
        call_actor_id: "call-uuid".to_string(),
        sip_call_id: "caller@example.com".to_string(),
        app: "pbx-app".to_string(),
    }
}

/// A bus where the commanding connection owns `caller` and `consult`, and a
/// second app owns `elsewhere`.
fn bus() -> (Arc<ControlBus>, u64) {
    use crate::config::ControlAppConfig;
    let app = |name: &str| ControlAppConfig {
        name: name.to_string(),
        token: "tok".to_string(),
        per_call_connect: false,
        connect_url: None,
        on_lost: Some("hangup".to_string()),
        ca_file: None,
        events: Vec::new(),
    };
    let (command_tx, _receiver) = flume::unbounded();
    let bus = ControlBus::new(
        command_tx,
        vec![app("pbx-app"), app("other-app")],
        64,
        crate::control::SlowConsumerPolicy::DropOldest,
        10,
        3000,
    );
    let mine = bus.register_connection("pbx-app");
    let theirs = bus.register_connection("other-app");
    for (id, connection, actor, sip) in [
        ("caller", &mine, "call-uuid", "caller@example.com"),
        ("consult", &mine, "consult-uuid", "consult@example.com"),
        ("elsewhere", &theirs, "other-uuid", "other@example.com"),
    ] {
        bus.register_channel(id, connection, actor, sip, "hangup", HashMap::new());
    }
    let id = mine.id;
    (bus, id)
}

fn command(verb: &str, args: serde_json::Value, conn_id: u64) -> AdapterCommand {
    AdapterCommand {
        verb: verb.to_string(),
        args,
        target: ResolvedTarget::Channel(recorded_channel()),
        origin: CommandOrigin {
            app: "pbx-app".to_string(),
            conn_id,
        },
    }
}

fn refusal(result: &ControlResult) -> (ControlErrorCode, String) {
    match result {
        ControlResult::Error { code, message, .. } => (*code, message.clone()),
        ControlResult::Ok(value) => panic!("expected a refusal, got ok {value}"),
    }
}

fn parsed(args: serde_json::Value) -> Result<AddArgs, (ControlErrorCode, String)> {
    parse_add(&recorded_channel(), &args).map_err(|result| refusal(&result))
}

#[test]
fn an_add_reads_both_directions_and_the_owner_egress() {
    assert_eq!(
        parsed(serde_json::json!({
            "recording_id": "rec-1",
            "source_channel": "consult",
            "ingress": "left",
            "egress": "right",
            "owner_egress": "mute",
        })),
        Ok(AddArgs {
            recording_id: "rec-1".to_string(),
            source_channel: "consult".to_string(),
            ingress: SourceChannel::Left,
            egress: SourceChannel::Right,
            mute_owner_egress: true,
        })
    );
    // An absent direction is not recorded; an absent owner_egress records it.
    assert_eq!(
        parsed(serde_json::json!({
            "recording_id": "rec-1",
            "source_channel": "consult",
            "egress": "left",
            "owner_egress": null,
        })),
        Ok(AddArgs {
            recording_id: "rec-1".to_string(),
            source_channel: "consult".to_string(),
            ingress: SourceChannel::None,
            egress: SourceChannel::Left,
            mute_owner_egress: false,
        })
    );
}

#[test]
fn an_add_without_its_recording_or_source_is_a_bad_request() {
    for (args, names) in [
        (
            serde_json::json!({ "source_channel": "consult", "ingress": "left" }),
            "recording_id",
        ),
        (
            serde_json::json!({ "recording_id": "rec-1", "ingress": "left" }),
            "source_channel",
        ),
        (
            serde_json::json!({ "recording_id": " ", "source_channel": "consult", "ingress": "left" }),
            "recording_id",
        ),
    ] {
        let (code, message) = parsed(args).expect_err("refused");
        assert_eq!(code, ControlErrorCode::BadRequest);
        assert!(message.contains(names), "{message}");
    }
}

#[test]
fn the_recording_cannot_be_its_own_source() {
    let (code, message) = parsed(serde_json::json!({
        "recording_id": "rec-1",
        "source_channel": "caller",
        "ingress": "left",
    }))
    .expect_err("refused");
    assert_eq!(code, ControlErrorCode::BadRequest);
    assert!(message.contains("own channel"), "{message}");
}

#[test]
fn a_source_that_records_nothing_is_refused() {
    for args in [
        serde_json::json!({ "recording_id": "rec-1", "source_channel": "consult" }),
        serde_json::json!({
            "recording_id": "rec-1",
            "source_channel": "consult",
            "ingress": "none",
            "egress": null,
        }),
    ] {
        let (code, message) = parsed(args).expect_err("refused");
        assert_eq!(code, ControlErrorCode::BadRequest);
        assert!(message.contains("ingress or args.egress"), "{message}");
    }
}

#[test]
fn an_unknown_direction_or_owner_egress_is_refused_never_defaulted() {
    for (args, names) in [
        (
            serde_json::json!({ "recording_id": "r", "source_channel": "consult", "ingress": "both" }),
            "args.ingress",
        ),
        (
            serde_json::json!({ "recording_id": "r", "source_channel": "consult", "egress": 1 }),
            "args.egress",
        ),
        (
            serde_json::json!({
                "recording_id": "r",
                "source_channel": "consult",
                "ingress": "left",
                "owner_egress": "drop",
            }),
            "owner_egress",
        ),
    ] {
        let (code, message) = parsed(args).expect_err("refused");
        assert_eq!(code, ControlErrorCode::BadRequest);
        assert!(message.contains(names), "{message}");
    }
}

#[tokio::test]
async fn a_source_this_app_does_not_own_is_forbidden_and_an_unknown_one_not_found() {
    let (bus, conn_id) = bus();
    for (verb, source, expected) in [
        (
            "record_add_source",
            "elsewhere",
            ControlErrorCode::Forbidden,
        ),
        ("record_add_source", "nobody", ControlErrorCode::NotFound),
        (
            "record_remove_source",
            "elsewhere",
            ControlErrorCode::Forbidden,
        ),
        ("record_remove_source", "nobody", ControlErrorCode::NotFound),
    ] {
        let command = command(
            verb,
            serde_json::json!({
                "recording_id": "rec-1",
                "source_channel": source,
                "ingress": "left",
            }),
            conn_id,
        );
        let result = if verb == "record_add_source" {
            record_add_source_with_bus(&bus, &recorded_channel(), &command).await
        } else {
            record_remove_source_with_bus(&bus, &recorded_channel(), &command).await
        };
        assert_eq!(refusal(&result).0, expected, "{verb} {source}");
    }
}

#[tokio::test]
async fn a_remove_without_its_recording_or_source_is_a_bad_request() {
    let (bus, conn_id) = bus();
    for args in [
        serde_json::json!({ "source_channel": "consult" }),
        serde_json::json!({ "recording_id": "rec-1" }),
    ] {
        let command = command("record_remove_source", args, conn_id);
        let result = record_remove_source_with_bus(&bus, &recorded_channel(), &command).await;
        assert_eq!(refusal(&result).0, ControlErrorCode::BadRequest);
    }
}

#[tokio::test]
async fn well_formed_verbs_never_answer_ok_without_a_media_session() {
    // Both channels resolve and are owned, so each verb gets past every
    // argument gate. With no dispatcher in a unit-test binary neither call
    // has a media session: a typed refusal, never a hollow ok.
    let (bus, conn_id) = bus();
    let args = serde_json::json!({
        "recording_id": "rec-1",
        "source_channel": "consult",
        "ingress": "left",
    });
    let add = command("record_add_source", args.clone(), conn_id);
    let result = record_add_source_with_bus(&bus, &recorded_channel(), &add).await;
    assert_eq!(refusal(&result).0, ControlErrorCode::NotFound);
    let remove = command("record_remove_source", args, conn_id);
    let result = record_remove_source_with_bus(&bus, &recorded_channel(), &remove).await;
    assert_eq!(refusal(&result).0, ControlErrorCode::NotFound);
}
