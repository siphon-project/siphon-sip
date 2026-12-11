//! Sources added to a running recording: `add_recording_source`,
//! `remove_recording_source`, and the `recording_source_removed` event.
//!
//! A warm transfer's consult is a second call. The caller's recording is
//! already running, and the consult belongs in it, on the caller's timeline,
//! inside the hold. The engine sums the added call into the running file and
//! takes it off again; the recording itself never ends because of it.
//!
//! An engine from before the verbs closes the whole control connection on a
//! command it cannot parse, so the verbs are sent only once `node_info` lists
//! `record_live_sources`. And the engine only sums calls it holds for the same
//! controller, so both calls must sit on one engine instance: siphon checks
//! that before it sends anything, rather than letting the engine answer
//! "unknown call" about a call it was never told of.

use siphon_rtp_proto::{
    Command, Event, RecordingInput, RecordingOwnerEgress, RecordingSource,
    RecordingSourceRemovedReason,
};

use super::super::error::RtpEngineError;
use super::super::events::{RecordingSourceRemoved, RtpEngineEvent};
use super::node_features::require_feature;
use super::{expect_ok, per_call, SiphonRtpClient, SiphonRtpClientSet};

/// What an engine that adds and removes sources on a running recording lists
/// in `node_info.features`.
pub(super) const RECORD_LIVE_SOURCES_FEATURE: &str = "record_live_sources";

/// One direction of an added source: which channel of the file it goes to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SourceChannel {
    /// Not recorded.
    #[default]
    None,
    /// The left channel (the only channel of a mono recording).
    Left,
    /// The right channel (the only channel of a mono recording).
    Right,
}

impl SourceChannel {
    /// Read the control wire's `left` / `right` / `none`.
    pub fn parse(name: &str) -> Result<Self, String> {
        match name {
            "none" => Ok(Self::None),
            "left" => Ok(Self::Left),
            "right" => Ok(Self::Right),
            other => Err(format!("{other:?} is left, right or none")),
        }
    }

    fn to_proto(self) -> RecordingInput {
        match self {
            Self::None => RecordingInput::None,
            Self::Left => RecordingInput::Left,
            Self::Right => RecordingInput::Right,
        }
    }
}

/// What `record_add_source` asks of the engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddSourceRequest {
    pub recording_id: String,
    /// The source's engine call and its tag.
    pub source_call_id: String,
    pub source_from_tag: String,
    /// What the source's party said.
    pub ingress: SourceChannel,
    /// What the source's party was sent.
    pub egress: SourceChannel,
    /// Record silence in place of what the recording's own call is sent while
    /// the source is on (a hold prompt under the consult).
    pub mute_owner_egress: bool,
    /// Echoed on the removal event: siphon puts the source's channel id here.
    pub label: Option<String>,
}

pub(super) fn add_command(call_id: &str, from_tag: &str, request: &AddSourceRequest) -> Command {
    Command::AddRecordingSource {
        call_id: call_id.to_string(),
        from_tag: from_tag.to_string(),
        recording_id: request.recording_id.clone(),
        source: RecordingSource {
            call_id: request.source_call_id.clone(),
            from_tag: request.source_from_tag.clone(),
        },
        ingress: request.ingress.to_proto(),
        egress: request.egress.to_proto(),
        owner_egress: if request.mute_owner_egress {
            RecordingOwnerEgress::Mute
        } else {
            RecordingOwnerEgress::Record
        },
        label: request.label.clone(),
    }
}

pub(super) fn remove_command(
    call_id: &str,
    from_tag: &str,
    recording_id: &str,
    source_call_id: &str,
    source_from_tag: &str,
) -> Command {
    Command::RemoveRecordingSource {
        call_id: call_id.to_string(),
        from_tag: from_tag.to_string(),
        recording_id: recording_id.to_string(),
        source: RecordingSource {
            call_id: source_call_id.to_string(),
            from_tag: source_from_tag.to_string(),
        },
    }
}

/// The wire name of a removal reason; `unknown` for one this build predates.
pub(super) fn removed_reason(reason: RecordingSourceRemovedReason) -> &'static str {
    match reason {
        RecordingSourceRemovedReason::Requested => "requested",
        RecordingSourceRemovedReason::SourceEnded => "source_ended",
        RecordingSourceRemovedReason::SourceReleased => "source_released",
        _ => "unknown",
    }
}

/// `recording_source_removed` as siphon's own event; any other event is
/// handed back to continue converting.
pub(super) fn convert(event: Event) -> std::ops::ControlFlow<RtpEngineEvent, Event> {
    match event {
        Event::RecordingSourceRemoved {
            call_id,
            from_tag,
            recording_id,
            source,
            label,
            reason,
        } => std::ops::ControlFlow::Break(RtpEngineEvent::RecordingSourceRemoved(
            RecordingSourceRemoved {
                call_id,
                from_tag,
                recording_id,
                source_call_id: source.call_id,
                label,
                reason: removed_reason(reason),
            },
        )),
        other => std::ops::ControlFlow::Continue(other),
    }
}

impl SiphonRtpClient {
    async fn require_live_sources(&self, operation: &'static str) -> Result<(), RtpEngineError> {
        require_feature(
            self.request_in(None, Command::NodeInfo).await?,
            RECORD_LIVE_SOURCES_FEATURE,
            operation,
            "siphon-rtp before 1.4.0",
        )
    }

    pub(super) async fn add_recording_source(
        &self,
        call_id: &str,
        from_tag: &str,
        request: &AddSourceRequest,
    ) -> Result<(), RtpEngineError> {
        self.require_live_sources("record_add_source").await?;
        expect_ok(
            self.request(add_command(call_id, from_tag, request))
                .await?,
        )
    }

    pub(super) async fn remove_recording_source(
        &self,
        command: Command,
    ) -> Result<(), RtpEngineError> {
        self.require_live_sources("record_remove_source").await?;
        expect_ok(self.request(command).await?)
    }
}

impl SiphonRtpClientSet {
    /// The instance `call_id` is bound to, without binding it: `None` for a
    /// call no command has placed yet.
    fn bound_instance(&self, call_id: &str) -> Option<usize> {
        if self.clients.len() == 1 {
            return Some(0);
        }
        let key = per_call::scoped_key(call_id, per_call::frame_scope().as_ref());
        self.affinity.get(key.as_ref()).map(|index| *index)
    }

    /// The one instance that holds both the recording's call and the source,
    /// or why there is none.
    fn shared_instance(
        &self,
        call_id: &str,
        source_call_id: &str,
    ) -> Result<&std::sync::Arc<SiphonRtpClient>, RtpEngineError> {
        match (
            self.bound_instance(call_id),
            self.bound_instance(source_call_id),
        ) {
            (Some(owner), Some(source)) if owner == source => Ok(&self.clients[owner]),
            (Some(_), Some(_)) => Err(RtpEngineError::Protocol(
                "the recording's call and the source call are on different siphon-rtp \
                 instances; an engine only sums calls it holds itself"
                    .to_string(),
            )),
            _ => Err(RtpEngineError::Protocol(
                "the recording's call or the source call has no siphon-rtp instance yet"
                    .to_string(),
            )),
        }
    }

    /// Sum `request`'s source call into the running recording on `call_id`.
    pub async fn add_recording_source(
        &self,
        call_id: &str,
        from_tag: &str,
        request: &AddSourceRequest,
    ) -> Result<(), RtpEngineError> {
        self.shared_instance(call_id, &request.source_call_id)?
            .add_recording_source(call_id, from_tag, request)
            .await
    }

    /// Take a source off the running recording on `call_id`.
    pub async fn remove_recording_source(
        &self,
        call_id: &str,
        from_tag: &str,
        recording_id: &str,
        source_call_id: &str,
        source_from_tag: &str,
    ) -> Result<(), RtpEngineError> {
        self.shared_instance(call_id, source_call_id)?
            .remove_recording_source(remove_command(
                call_id,
                from_tag,
                recording_id,
                source_call_id,
                source_from_tag,
            ))
            .await
    }
}

#[cfg(test)]
#[path = "live_source_tests.rs"]
mod tests;
