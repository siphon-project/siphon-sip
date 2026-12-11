//! What the test engine does with sources added to a running recording, as
//! siphon-rtp 1.4.0 does it: an engine that lists `record_live_sources`
//! records each `add_recording_source` / `remove_recording_source`, and
//! refuses a source call it does not hold, as the real engine refuses it.

use siphon_rtp_proto::Command;

use super::{LiveCalls, Recorded};

/// What a siphon-rtp 1.4.0 lists: it adds and removes sources on a running
/// recording.
pub(crate) const NATIVE_ENGINE_RECORD_LIVE_SOURCES: &str = "record_live_sources";

/// How `value` is spelled on the wire: `left`, `mute`.
fn wire_name(value: &impl serde::Serialize) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|value| value.as_str().map(str::to_string))
        .unwrap_or_default()
}

/// What the engine records for a source command: `detail` is the recording,
/// `sources` the source's call and tag and, on an add, `channels` where each
/// of its directions goes and what happens to the owner's own egress.
/// `None` for any other command.
pub(super) fn recorded(command: &Command) -> Option<Recorded> {
    match command {
        Command::AddRecordingSource {
            call_id,
            from_tag,
            recording_id,
            source,
            ingress,
            egress,
            owner_egress,
            label,
        } => Some(Recorded {
            detail: Some(recording_id.clone()),
            sources: vec![format!("{}/{}", source.call_id, source.from_tag)],
            channels: Some(format!(
                "{}/{}/{}",
                wire_name(ingress),
                wire_name(egress),
                wire_name(owner_egress)
            )),
            label: label.clone(),
            ..Recorded::new("add_recording_source", call_id, from_tag)
        }),
        Command::RemoveRecordingSource {
            call_id,
            from_tag,
            recording_id,
            source,
        } => Some(Recorded {
            detail: Some(recording_id.clone()),
            sources: vec![format!("{}/{}", source.call_id, source.from_tag)],
            ..Recorded::new("remove_recording_source", call_id, from_tag)
        }),
        _ => None,
    }
}

/// The engine's refusal of an `add_recording_source` naming a source call it
/// does not hold.
pub(super) fn refusal(
    command: &Command,
    scope: &Option<String>,
    live: &LiveCalls,
) -> Option<String> {
    let Command::AddRecordingSource { source, .. } = command else {
        return None;
    };
    let held = live
        .lock()
        .map(|live| live.contains(&(scope.clone(), source.call_id.clone())))
        .unwrap_or(false);
    (!held).then(|| format!("unknown call: {}", source.call_id))
}
