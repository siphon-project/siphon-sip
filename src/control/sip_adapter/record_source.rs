//! `record_add_source` / `record_remove_source`: another channel of the same
//! app summed into a recording already running on this one, and taken off it
//! again.
//!
//! The case they exist for is a warm transfer. The caller is recorded, a bot
//! puts the caller on hold and dials a consult, and the consult belongs in the
//! caller's recording, on the caller's timeline, inside the hold. The engine
//! sums it in; the recording never ends because of it. A source comes off by
//! `record_remove_source`, by its call ending, or by its media moving where the
//! recording cannot follow, and each time `RecordingSourceRemoved` names it on
//! the recording's channel.
//!
//! The source is named by its channel id, which siphon also hands the engine as
//! the source's label: the removal event names the channel without a map of
//! its own.

use crate::control::protocol::{ControlErrorCode, ControlResult};
use crate::control::registry::{ChannelRef, ControlBus};
use crate::control::{AdapterCommand, Ownership};
use crate::rtpengine::siphon_rtp::{AddSourceRequest, SourceChannel};

use super::media::{media_error, media_target};

/// `record_add_source` with the control bus the source channel is checked
/// against.
pub(super) async fn record_add_source(
    channel: &ChannelRef,
    command: &AdapterCommand,
) -> ControlResult {
    let Some((bus, _)) = super::dial_bridge::rail(&command.origin.app) else {
        return ControlResult::error(
            ControlErrorCode::Unavailable,
            "control plane is not installed",
        );
    };
    record_add_source_with_bus(&bus, channel, command).await
}

/// `record_remove_source` with the control bus the source channel is checked
/// against.
pub(super) async fn record_remove_source(
    channel: &ChannelRef,
    command: &AdapterCommand,
) -> ControlResult {
    let Some((bus, _)) = super::dial_bridge::rail(&command.origin.app) else {
        return ControlResult::error(
            ControlErrorCode::Unavailable,
            "control plane is not installed",
        );
    };
    record_remove_source_with_bus(&bus, channel, command).await
}

/// What an add asks for, read from its args before anything is resolved.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct AddArgs {
    pub(super) recording_id: String,
    pub(super) source_channel: String,
    pub(super) ingress: SourceChannel,
    pub(super) egress: SourceChannel,
    pub(super) mute_owner_egress: bool,
}

fn required_string(
    args: &serde_json::Value,
    key: &str,
    verb: &str,
) -> Result<String, ControlResult> {
    match args.get(key).and_then(|value| value.as_str()) {
        Some(value) if !value.trim().is_empty() => Ok(value.to_string()),
        Some(_) => Err(ControlResult::error(
            ControlErrorCode::BadRequest,
            format!("{verb} args.{key} must not be empty"),
        )),
        None => Err(ControlResult::error(
            ControlErrorCode::BadRequest,
            format!("{verb} requires args.{key}"),
        )),
    }
}

fn direction(args: &serde_json::Value, key: &str) -> Result<SourceChannel, ControlResult> {
    match args.get(key) {
        None => Ok(SourceChannel::None),
        Some(value) if value.is_null() => Ok(SourceChannel::None),
        Some(value) => value
            .as_str()
            .ok_or_else(|| format!("{value} is not a string"))
            .and_then(SourceChannel::parse)
            .map_err(|reason| {
                ControlResult::error(
                    ControlErrorCode::BadRequest,
                    format!("record_add_source args.{key}: {reason}"),
                )
            }),
    }
}

/// Read and check an add's args against the channel it targets.
pub(super) fn parse_add(
    channel: &ChannelRef,
    args: &serde_json::Value,
) -> Result<AddArgs, ControlResult> {
    let recording_id = required_string(args, "recording_id", "record_add_source")?;
    let source_channel = required_string(args, "source_channel", "record_add_source")?;
    if source_channel == channel.channel_id {
        return Err(ControlResult::error(
            ControlErrorCode::BadRequest,
            format!(
                "channel '{source_channel}' is the recording's own channel; name another channel \
                 as the source"
            ),
        ));
    }
    let ingress = direction(args, "ingress")?;
    let egress = direction(args, "egress")?;
    if ingress == SourceChannel::None && egress == SourceChannel::None {
        return Err(ControlResult::error(
            ControlErrorCode::BadRequest,
            "record_add_source needs args.ingress or args.egress (or both) as left or right",
        ));
    }
    let mute_owner_egress = match args.get("owner_egress") {
        None => false,
        Some(value) if value.is_null() => false,
        Some(value) => match value.as_str() {
            Some("record") => false,
            Some("mute") => true,
            _ => {
                return Err(ControlResult::error(
                    ControlErrorCode::BadRequest,
                    format!("record_add_source args.owner_egress {value} is record or mute"),
                ))
            }
        },
    };
    Ok(AddArgs {
        recording_id,
        source_channel,
        ingress,
        egress,
        mute_owner_egress,
    })
}

/// The source channel, if this connection's app owns it.
fn owned_source(
    bus: &ControlBus,
    command: &AdapterCommand,
    source_channel: &str,
    verb: &str,
) -> Result<ChannelRef, ControlResult> {
    match bus.owns(source_channel, &command.origin.app, command.origin.conn_id) {
        Ownership::Owned(reference) => Ok(reference),
        Ownership::Forbidden => Err(ControlResult::error(
            ControlErrorCode::Forbidden,
            format!("channel '{source_channel}' is not yours to {verb}"),
        )),
        Ownership::Unknown => Err(ControlResult::error(
            ControlErrorCode::NotFound,
            format!("no such channel '{source_channel}'"),
        )),
    }
}

pub(super) async fn record_add_source_with_bus(
    bus: &ControlBus,
    channel: &ChannelRef,
    command: &AdapterCommand,
) -> ControlResult {
    let args = match parse_add(channel, &command.args) {
        Ok(args) => args,
        Err(refusal) => return refusal,
    };
    let source = match owned_source(bus, command, &args.source_channel, "record") {
        Ok(source) => source,
        Err(refusal) => return refusal,
    };
    let (backend, call_id, from_tag) = match media_target(channel) {
        Ok(target) => target,
        Err(result) => return result,
    };
    let (_, source_call_id, source_from_tag) = match media_target(&source) {
        Ok(target) => target,
        Err(_) => {
            return ControlResult::error(
                ControlErrorCode::NotFound,
                format!(
                    "channel '{}' has no anchored media session",
                    args.source_channel
                ),
            )
        }
    };
    let request = AddSourceRequest {
        recording_id: args.recording_id.clone(),
        source_call_id,
        source_from_tag,
        ingress: args.ingress,
        egress: args.egress,
        mute_owner_egress: args.mute_owner_egress,
        label: Some(args.source_channel.clone()),
    };
    match backend
        .add_recording_source(&call_id, &from_tag, &request)
        .await
    {
        Ok(()) => ControlResult::Ok(serde_json::json!({
            "channel": channel.channel_id,
            "recording_id": args.recording_id,
            "source_channel": args.source_channel,
            "state": "added",
        })),
        Err(error) => media_error(error),
    }
}

pub(super) async fn record_remove_source_with_bus(
    bus: &ControlBus,
    channel: &ChannelRef,
    command: &AdapterCommand,
) -> ControlResult {
    let args = &command.args;
    let recording_id = match required_string(args, "recording_id", "record_remove_source") {
        Ok(value) => value,
        Err(refusal) => return refusal,
    };
    let source_channel = match required_string(args, "source_channel", "record_remove_source") {
        Ok(value) => value,
        Err(refusal) => return refusal,
    };
    let source = match owned_source(bus, command, &source_channel, "remove from a recording") {
        Ok(source) => source,
        Err(refusal) => return refusal,
    };
    let (backend, call_id, from_tag) = match media_target(channel) {
        Ok(target) => target,
        Err(result) => return result,
    };
    let (_, source_call_id, source_from_tag) = match media_target(&source) {
        Ok(target) => target,
        Err(_) => {
            return ControlResult::error(
                ControlErrorCode::NotFound,
                format!("channel '{source_channel}' has no anchored media session"),
            )
        }
    };
    match backend
        .remove_recording_source(
            &call_id,
            &from_tag,
            &recording_id,
            &source_call_id,
            &source_from_tag,
        )
        .await
    {
        // The accept, not the event: `RecordingSourceRemoved` follows.
        Ok(()) => ControlResult::Ok(serde_json::json!({
            "channel": channel.channel_id,
            "recording_id": recording_id,
            "source_channel": source_channel,
            "state": "removing",
        })),
        Err(error) => media_error(error),
    }
}

#[cfg(test)]
#[path = "record_source_tests.rs"]
mod tests;
