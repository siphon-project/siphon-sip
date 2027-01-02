//! The engine's events, as siphon's own [`RtpEngineEvent`].
//!
//! Every proto event the engine pushes is mapped here onto the generic event
//! enum the dispatcher consumes, so that enum stays free of the proto types.

use siphon_rtp_proto::{
    Event, LegSide, LegSummary as ProtoLegSummary, PlayEndReason,
    WsBridgeEndReason as ProtoWsBridgeEndReason, WsTeeEndReason as ProtoWsTeeEndReason,
    X3EndReason,
};
use std::ops::ControlFlow;

use tracing::{debug, warn};

use super::super::events::{
    ActiveSpeakerEvent, BeepDetectedEvent, CallLegSummary, CallSummary, DtmfEvent, JoinEndedEvent,
    MediaLeg, MediaStartedEvent, PcapFinalized, PlayEndReason as SiphonPlayEndReason,
    PlayFinishedEvent, RecordingFinished, RtpEngineEvent, TextEvent, TextStreamStats,
    WsBridgeEndReason, WsBridgeEnded, WsBridgeStarted, WsSplitEnded, WsSplitStarted,
    WsTeeEndReason, WsTeeEnded, WsTeeStarted, X3EndedEvent, X3LossEvent, X3StartedEvent,
};
use super::ws_tee_direction_from_proto;
use crate::rtpengine::data_channel::{DataChannelEvent, DataChannelEventKind};

fn data_channel(
    call_id: String,
    from_tag: String,
    label: String,
    stream_id: u16,
    kind: DataChannelEventKind,
) -> RtpEngineEvent {
    RtpEngineEvent::DataChannel(DataChannelEvent {
        call_id,
        from_tag,
        label,
        stream_id,
        kind,
    })
}

/// The key an event is delivered under: the call it names, or the room when it
/// names no call. A seated call leg carries both and stays the call's.
fn call_or_room(call_id: String, conference_id: Option<String>) -> String {
    match conference_id {
        Some(room) if call_id.is_empty() => room,
        _ => call_id,
    }
}

/// Convert a proto [`Event`] to siphon's [`RtpEngineEvent`].
///
/// `Event::Dtmf` is a field-for-field twin of [`DtmfEvent`]; `MediaTimeout`
/// maps to the dedicated variant. A conference room's events are keyed by the
/// room: its DTMF already arrives with the room id as the call-id, and a room
/// playback's end is given the same shape. A call whose leg `conference_seat`
/// moved into a room (`b2bua.adopt_replaced`) is still a call, and the engine
/// names it by its own `call_id` beside the room's `conference_id`: those
/// events stay keyed by the call, so they reach the call's own handlers and
/// its teardown. A seat that has no call (an empty `call_id`, which only a
/// `media_timeout` for a joined seat carries) is keyed by the room. `CallQuality` is not modelled by a
/// typed handler yet, so it surfaces through `Unknown` (logged, not dropped)
/// carrying its stream identifier — a typed Python handler is a follow-up.
pub(super) fn convert_event(event: Event) -> RtpEngineEvent {
    let event = match convert_data_channel(event) {
        ControlFlow::Break(converted) => return converted,
        ControlFlow::Continue(other) => other,
    };
    let event = match super::live_source::convert(event) {
        ControlFlow::Break(converted) => return converted,
        ControlFlow::Continue(other) => other,
    };
    let event = match convert_ws_bridge(event) {
        ControlFlow::Break(converted) => return converted,
        ControlFlow::Continue(other) => other,
    };
    match event {
        Event::Dtmf {
            call_id,
            from_tag,
            to_tag,
            conference_id,
            digit,
            duration_ms,
            volume,
            source,
        } => RtpEngineEvent::Dtmf(DtmfEvent {
            call_id: call_or_room(call_id, conference_id),
            from_tag,
            to_tag,
            digit,
            duration_ms,
            volume,
            source,
        }),
        Event::RecordingFinished {
            call_id,
            from_tag,
            recording_id,
            path,
            reason,
            duration_ms,
            // Room recording names a conference instead of a call; siphon-sip
            // has no conference concept to map it onto yet.
            ..
        } => RtpEngineEvent::RecordingFinished(RecordingFinished {
            call_id,
            from_tag,
            recording_id,
            path,
            reason: recording_end_reason_from_proto(reason),
            duration_ms,
        }),
        Event::MediaTimeout {
            call_id,
            from_tag,
            conference_id,
            reason,
        } => RtpEngineEvent::MediaTimeout {
            call_id: call_or_room(call_id, conference_id),
            from_tag,
            reason: match reason {
                siphon_rtp_proto::MediaTimeoutReason::NoMedia => "no_media",
                siphon_rtp_proto::MediaTimeoutReason::HeldTooLong => "held_too_long",
                siphon_rtp_proto::MediaTimeoutReason::Unknown => "unknown",
                // The reason set can grow; an unrecognised one is still a
                // timeout, and naming it that is better than refusing to build.
                _ => "unknown",
            },
        },
        Event::CallSummary {
            call_id,
            reason,
            duration_ms,
            // The wall-clock bounds feed an RFC 6035 report, which siphon does
            // not send; named rather than `..` so the next field is a decision.
            started_at_unix_ms: _,
            ended_at_unix_ms: _,
            legs,
        } => RtpEngineEvent::CallSummary(CallSummary {
            call_id,
            reason,
            duration_ms,
            legs: legs.into_iter().map(convert_leg_summary).collect(),
        }),
        Event::Text {
            call_id,
            from_tag,
            to_tag,
            text,
            direction,
        } => RtpEngineEvent::Text(TextEvent {
            call_id,
            from_tag,
            to_tag,
            text,
            direction,
        }),
        Event::ActiveSpeaker {
            conference_id,
            from_tag,
        } => RtpEngineEvent::ActiveSpeaker(ActiveSpeakerEvent {
            conference_id,
            from_tag,
        }),
        Event::CallQuality {
            conference_id,
            call_id,
            from_tag,
            ..
        } => RtpEngineEvent::Unknown {
            event: "call_quality".to_string(),
            call_id: call_id.or(conference_id),
            from_tag: Some(from_tag),
        },
        Event::PlayFinished {
            call_id,
            conference_id,
            from_tag,
            to_tag,
            play_id,
            reason,
            played_ms,
        } => RtpEngineEvent::PlayFinished(PlayFinishedEvent {
            // A room playback names its room and leaves the call-id empty.
            // Keyed by the room, as the room's DTMF already is, so one
            // `@rtpengine.on_play_finished(call_id=room)` filter serves both.
            call_id: conference_id.unwrap_or(call_id),
            from_tag,
            to_tag,
            play_id,
            reason: play_end_reason_from_proto(reason),
            played_ms,
        }),
        Event::WsTeeStarted {
            call_id,
            from_tag,
            stream_id,
            ws_uri,
            direction,
            channels,
            sample_rate,
        } => RtpEngineEvent::WsTeeStarted(WsTeeStarted {
            call_id,
            from_tag,
            stream_id,
            ws_uri,
            direction: ws_tee_direction_from_proto(direction),
            channels,
            sample_rate,
        }),
        Event::WsTeeEnded {
            call_id,
            from_tag,
            stream_id,
            reason,
            frames_sent,
            frames_dropped,
        } => RtpEngineEvent::WsTeeEnded(WsTeeEnded {
            call_id,
            from_tag,
            stream_id,
            reason: ws_tee_end_reason_from_proto(reason),
            frames_sent,
            frames_dropped,
        }),
        Event::WsSplitStarted(started) => RtpEngineEvent::WsSplitStarted(WsSplitStarted {
            call_id: started.call_id,
            from_tag: started.from_tag,
            stream_id: started.stream_id,
            ws_uri: started.ws_uri,
            sample_rate: started.sample_rate,
        }),
        Event::WsSplitEnded(ended) => RtpEngineEvent::WsSplitEnded(WsSplitEnded {
            call_id: ended.call_id,
            from_tag: ended.from_tag,
            stream_id: ended.stream_id,
            reason: ws_split_end_reason_name(ended.reason),
        }),
        Event::BeepDetected {
            call_id,
            from_tag,
            to_tag,
            frequency_hz,
            duration_ms,
            offset_ms,
        } => RtpEngineEvent::BeepDetected(BeepDetectedEvent {
            call_id,
            from_tag,
            to_tag,
            frequency_hz,
            duration_ms,
            offset_ms,
        }),
        Event::X3Started {
            call_id,
            from_tag,
            delivery,
            xid,
            correlation_id,
            // The target leg is what siphon told the engine, so it carries no
            // information back; the compliance record already has it.
            target_leg: _,
        } => RtpEngineEvent::X3Started(X3StartedEvent {
            call_id,
            from_tag,
            delivery,
            xid: *xid.as_bytes(),
            correlation_id,
        }),
        Event::X3Loss {
            call_id,
            from_tag,
            xid,
            delivery,
            correlation_id,
            dropped,
            delivered,
            dropped_since_ms,
        } => RtpEngineEvent::X3Loss(X3LossEvent {
            call_id,
            from_tag,
            delivery: x3_delivery(xid, delivery, correlation_id),
            dropped,
            delivered,
            dropped_since_ms,
        }),
        Event::X3Ended {
            call_id,
            from_tag,
            xid,
            delivery,
            correlation_id,
            reason,
            delivered,
            dropped,
        } => RtpEngineEvent::X3Ended(X3EndedEvent {
            call_id,
            from_tag,
            delivery: x3_delivery(xid, delivery, correlation_id),
            // `X3EndReason` is `#[non_exhaustive]`, so it is rendered rather
            // than mirrored: a reason this build has not heard of still means
            // delivery stopped, and the counts are what the record needs.
            reason: x3_end_reason_name(reason),
            // A controller-driven detach is an orderly end, and so is a
            // warrant whose target was the leg a `join_leg` released: the
            // engine ends it once, with its counts, because the target left
            // the call (the call goes on with a leg that is not the target),
            // which is not a delivery fault. A reason this build does not
            // recognise is treated as *not* orderly, because assuming
            // otherwise would silently downgrade a new failure mode into a
            // clean shutdown and skip the report the agency is owed.
            orderly: matches!(reason, X3EndReason::Detached | X3EndReason::TargetLeft),
            delivered,
            dropped,
        }),
        Event::JoinEnded {
            call_id,
            from_tag,
            peer_call_id,
            reason,
        } => RtpEngineEvent::JoinEnded(JoinEndedEvent {
            call_id,
            from_tag,
            peer_call_id,
            reason: join_end_reason_name(reason),
        }),
        Event::PcapFinalized(finalized) => RtpEngineEvent::PcapFinalized(PcapFinalized {
            call_id: finalized.call_id,
            from_tag: finalized.from_tag,
            name: finalized.name,
            path: finalized.path,
            packets: finalized.packets,
            dropped: finalized.dropped,
            reason: capture_end_reason_name(finalized.reason),
        }),
        Event::MediaStarted {
            call_id,
            from_tag,
            to_tag,
            leg,
            conference_id,
            source,
            signalled,
        } => RtpEngineEvent::MediaStarted(MediaStartedEvent {
            call_id: call_or_room(call_id, conference_id),
            from_tag,
            to_tag,
            // Not `#[non_exhaustive]` upstream: a call has exactly two engine
            // legs, so this match stays exhaustive and a third breaks the build.
            leg: match leg {
                LegSide::Near => MediaLeg::Near,
                LegSide::Far => MediaLeg::Far,
            },
            source,
            signalled,
        }),
        event @ (Event::FaxDetected { .. }
        | Event::FaxTransportChanged { .. }
        | Event::FaxPage { .. }
        | Event::FaxCompleted { .. }
        | Event::FaxFailed { .. }) => super::fax::convert_fax_event(event),
        Event::Unknown => RtpEngineEvent::Unknown {
            event: "unknown".to_string(),
            call_id: None,
            from_tag: None,
        },
        // `Event` is `#[non_exhaustive]` upstream, so a build newer than this one
        // can push a variant this one has no arm for. Surfaced through `Unknown`
        // (which the dispatcher logs) rather than dropped — the correlation ids
        // are unreachable behind the wildcard, but the fact that an unmodelled
        // event arrived is exactly what tells an operator siphon is behind the
        // engine. A serde-level `Event::Unknown` (an event tag the *proto* did
        // not recognise) is the arm above; this is a tag it did.
        other => {
            debug!(?other, "siphon-rtp event not modelled by this build");
            RtpEngineEvent::Unknown {
                event: "unmodelled".to_string(),
                call_id: None,
                from_tag: None,
            }
        }
    }
}

/// Why a capture ended, as a stable string. `CaptureEndReason` is
/// `#[non_exhaustive]`: a reason a newer engine adds reads `unknown`, and the
/// file is finished all the same.
fn capture_end_reason_name(reason: siphon_rtp_proto::CaptureEndReason) -> &'static str {
    use siphon_rtp_proto::CaptureEndReason;
    match reason {
        CaptureEndReason::Stopped => "stopped",
        CaptureEndReason::CallDeleted => "call_deleted",
        CaptureEndReason::WriteError => "write_error",
        _ => "unknown",
    }
}

/// Why a join ended, as a stable string. `JoinEndReason` is
/// `#[non_exhaustive]`: a reason a newer engine adds reads `unknown`, and the
/// join has ended all the same.
fn join_end_reason_name(reason: siphon_rtp_proto::JoinEndReason) -> &'static str {
    use siphon_rtp_proto::JoinEndReason;
    match reason {
        JoinEndReason::Unjoined => "unjoined",
        JoinEndReason::PeerDeleted => "peer_deleted",
        JoinEndReason::PeerMediaTimeout => "peer_media_timeout",
        JoinEndReason::Error => "error",
        _ => "unknown",
    }
}

/// An X3 end reason as a string for scripts and controllers: the variant
/// name, with a reason the proto crate could not name rendered `unknown`.
fn x3_end_reason_name(reason: X3EndReason) -> String {
    match reason {
        X3EndReason::Unknown => "unknown".to_string(),
        other => format!("{other:?}"),
    }
}

/// Map the proto tee end-reason onto siphon's own enum.
///
/// `WsTeeEndReason` is `#[non_exhaustive]` upstream. The wildcard maps to
/// [`WsTeeEndReason::TransportError`] rather than a silent
/// [`WsTeeEndReason::Detached`]: `Detached` and `CallEnded` are the only
/// orderly ends, and the dispatcher keys its WARN-when-unexpected logging on
/// that distinction, so
/// treating an unknown reason as orderly would hide a dead stream on a live
/// call — the exact failure this event exists to surface.
pub(super) fn ws_tee_end_reason_from_proto(reason: ProtoWsTeeEndReason) -> WsTeeEndReason {
    match reason {
        ProtoWsTeeEndReason::Detached => WsTeeEndReason::Detached,
        ProtoWsTeeEndReason::ServerClosed => WsTeeEndReason::ServerClosed,
        ProtoWsTeeEndReason::ServerStopped => WsTeeEndReason::ServerStopped,
        ProtoWsTeeEndReason::CallEnded => WsTeeEndReason::CallEnded,
        ProtoWsTeeEndReason::TransportError => WsTeeEndReason::TransportError,
        // A reason the proto crate itself could not name: still handed to the
        // script, as "unknown", and still counted unexpected.
        ProtoWsTeeEndReason::Unknown => WsTeeEndReason::Other("unknown"),
        _ => WsTeeEndReason::TransportError,
    }
}

/// Map the proto play end-reason onto siphon's own enum.
///
/// `PlayEndReason` is `#[non_exhaustive]` upstream. The wildcard maps to
/// [`SiphonPlayEndReason::Error`] rather than [`SiphonPlayEndReason::Completed`], for the
/// same reason the two stream mappings never guess "orderly": `Completed` is
/// the only reason that means the prompt was actually heard in full, and an app
/// that queues its next step on that would take an unknown ending as a
/// successful one.
/// Why a recording ended, as a stable string for the scripting and control
/// surfaces.
///
/// `RecordingEndReason` is `#[non_exhaustive]`, so a reason the engine adds
/// later reads as `unknown` rather than failing the build — the recording still
/// finished and its file is still there.
pub(super) fn recording_end_reason_from_proto(
    reason: siphon_rtp_proto::RecordingEndReason,
) -> &'static str {
    use siphon_rtp_proto::RecordingEndReason;
    match reason {
        RecordingEndReason::Stopped => "stopped",
        RecordingEndReason::MaxDuration => "max_duration",
        RecordingEndReason::Silence => "silence",
        RecordingEndReason::CallEnded => "call_ended",
        RecordingEndReason::Error => "error",
        RecordingEndReason::Unknown => "unknown",
        _ => "unknown",
    }
}

pub(super) fn play_end_reason_from_proto(reason: PlayEndReason) -> SiphonPlayEndReason {
    match reason {
        PlayEndReason::Completed => SiphonPlayEndReason::Completed,
        PlayEndReason::Stopped => SiphonPlayEndReason::Stopped,
        PlayEndReason::Superseded => SiphonPlayEndReason::Superseded,
        PlayEndReason::Error => SiphonPlayEndReason::Error,
        // Not `Completed`: an unnamed ending was not heard in full.
        PlayEndReason::Unknown => SiphonPlayEndReason::Other("unknown"),
        _ => SiphonPlayEndReason::Error,
    }
}

/// Map the proto bridge end-reason onto siphon's own enum.
///
/// `WsBridgeEndReason` is `#[non_exhaustive]` upstream. The wildcard maps to
/// [`WsBridgeEndReason::TransportError`] rather than a silent
/// [`WsBridgeEndReason::Detached`], for the same reason
/// [`ws_tee_end_reason_from_proto`] does and with more at stake: `Detached` and
/// `CallEnded` are the only orderly ends, and a bridge is the call's *whole*
/// media path, so
/// reading an unknown reason as orderly hides a live call whose far side has
/// gone away.
/// A takeover bridge's two events, with the party, mode and whisper target
/// siphon-rtp 1.11/1.12 stamp on them; anything else continues.
fn convert_ws_bridge(event: Event) -> ControlFlow<RtpEngineEvent, Event> {
    match event {
        Event::WsBridgeStarted {
            call_id,
            from_tag,
            stream_id,
            ws_uri,
            sample_rate,
            party,
            mode,
            whisper_to,
            ..
        } => ControlFlow::Break(RtpEngineEvent::WsBridgeStarted(WsBridgeStarted {
            call_id,
            from_tag,
            stream_id,
            ws_uri,
            sample_rate,
            party,
            mode,
            whisper_to,
        })),
        Event::WsBridgeEnded {
            call_id,
            from_tag,
            stream_id,
            reason,
            party,
            mode,
            whisper_to,
            ..
        } => ControlFlow::Break(RtpEngineEvent::WsBridgeEnded(WsBridgeEnded {
            call_id,
            from_tag,
            stream_id,
            reason: ws_bridge_end_reason_from_proto(reason),
            party,
            mode,
            whisper_to,
        })),
        other => ControlFlow::Continue(other),
    }
}

pub(super) fn ws_bridge_end_reason_from_proto(reason: ProtoWsBridgeEndReason) -> WsBridgeEndReason {
    match reason {
        ProtoWsBridgeEndReason::Detached => WsBridgeEndReason::Detached,
        ProtoWsBridgeEndReason::ServerClosed => WsBridgeEndReason::ServerClosed,
        ProtoWsBridgeEndReason::ServerStopped => WsBridgeEndReason::ServerStopped,
        ProtoWsBridgeEndReason::CallEnded => WsBridgeEndReason::CallEnded,
        ProtoWsBridgeEndReason::TransportError => WsBridgeEndReason::TransportError,
        ProtoWsBridgeEndReason::Restored => WsBridgeEndReason::Restored,
        ProtoWsBridgeEndReason::Unknown => WsBridgeEndReason::Other("unknown"),
        // A reason added upstream after this build: the bridge still ended,
        // and nothing about it is known to be orderly.
        _ => WsBridgeEndReason::Other("unknown"),
    }
}

/// A split's end reason as the engine spells it on the wire.
///
/// The name is read off the type's wire form rather than from a `match`
/// whose wildcard would have to invent one; the wire form is what a script and
/// a controller are told. `WsSplitEndReason` is `#[non_exhaustive]` upstream,
/// and since 0.30 an unrecognised reason decodes to `Unknown`, which serialises as
/// `unknown`.
pub(crate) fn ws_split_end_reason_name(reason: siphon_rtp_proto::WsSplitEndReason) -> String {
    match serde_json::to_value(reason) {
        Ok(serde_json::Value::String(name)) => name,
        _ => "unknown".to_string(),
    }
}

/// Convert a proto [`ProtoLegSummary`] into siphon's [`CallLegSummary`] — a
/// field-for-field copy that keeps the generic event enum free of the proto type.
pub(super) fn convert_leg_summary(leg: ProtoLegSummary) -> CallLegSummary {
    CallLegSummary {
        tag: leg.tag,
        codec: leg.codec,
        packets_in: leg.packets_in,
        bytes_in: leg.bytes_in,
        packets_out: leg.packets_out,
        bytes_out: leg.bytes_out,
        packets_dropped: leg.packets_dropped,
        ssrc: leg.ssrc,
        packets_lost: leg.packets_lost,
        loss_percent: leg.loss_percent,
        jitter_ms: leg.jitter_ms,
        rtt_ms: leg.rtt_ms,
        mos_average: leg.mos_average,
        mos_min: leg.mos_min,
        mos_max: leg.mos_max,
        mos_basis: leg.mos_basis,
        text: leg.text.map(|stats| TextStreamStats {
            packets: stats.packets,
            characters: stats.characters,
            missing_markers: stats.missing_markers,
            recovered_from_redundancy: stats.recovered_from_redundancy,
        }),
        local_address: leg.local_address,
        remote_address: leg.remote_address,
        egress_ssrc: leg.egress_ssrc,
        payload_type: leg.payload_type,
        media_started_at_unix_ms: leg.media_started_at_unix_ms,
    }
}

/// The delivery an `x3_loss` or an `x3_ended` names. An engine that carries
/// several deliveries on a call fills all three values; one from before it
/// could sends none, and an event with only some names no delivery.
fn x3_delivery(
    xid: Option<siphon_rtp_proto::Xid>,
    delivery: Option<String>,
    correlation_id: Option<u64>,
) -> Option<crate::rtpengine::events::X3Delivery> {
    Some(crate::rtpengine::events::X3Delivery {
        xid: *xid?.as_bytes(),
        address: delivery?,
        correlation_id: correlation_id?,
    })
}

/// A data-channel event as siphon's, or the event back when it is another.
fn convert_data_channel(event: Event) -> ControlFlow<RtpEngineEvent, Event> {
    ControlFlow::Break(match event {
        Event::DataChannelOpen {
            call_id,
            from_tag,
            label,
            stream_id,
            protocol,
        } => data_channel(
            call_id,
            from_tag,
            label,
            stream_id,
            DataChannelEventKind::Open { protocol },
        ),
        Event::DataChannelMessage {
            call_id,
            from_tag,
            label,
            stream_id,
            binary,
            payload,
        } => match siphon_rtp_proto::decode_data_channel_payload(binary, &payload) {
            Ok(payload) => data_channel(
                call_id,
                from_tag,
                label,
                stream_id,
                DataChannelEventKind::Message { binary, payload },
            ),
            Err(error) => {
                // The engine encodes binary payloads itself; one it cannot have
                // written is surfaced, not passed on as garbage.
                warn!(%call_id, %label, %error, "siphon-rtp data channel message is not base64");
                RtpEngineEvent::Unknown {
                    event: "data_channel_message".to_string(),
                    call_id: Some(call_id),
                    from_tag: Some(from_tag),
                }
            }
        },
        Event::DataChannelClosed {
            call_id,
            from_tag,
            label,
            stream_id,
            reason,
        } => data_channel(
            call_id,
            from_tag,
            label,
            stream_id,
            DataChannelEventKind::Closed { reason },
        ),
        other => return ControlFlow::Continue(other),
    })
}

#[cfg(test)]
#[path = "events_tests.rs"]
mod tests;
