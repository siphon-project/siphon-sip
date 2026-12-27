//! The media engine's per-party events on the control rail, and which channel
//! each one is for.
//!
//! The engine names a call by the engine call-id siphon offered it. That is the
//! SIP Call-ID a channel is keyed on, except for a bridged pair, which relays
//! through one engine call on an id of its own and carries both legs, and a
//! re-anchored session. A per-party event (a digit, a playback, a recording, a
//! stream) also names the party by its engine tag, which is how it is mapped to
//! the one leg it belongs to.

use super::*;

/// The SIP Call-ID of the channel a per-party engine event belongs to: the one
/// party of engine call `engine_call_id` whose media is on engine tag `tag`.
/// `None` when the tag names no party of a pair, or both: the event is dropped
/// rather than handed to the party it is not about.
pub(super) fn engine_event_channel(
    state: &DispatcherState,
    engine_call_id: &str,
    tag: &str,
) -> Option<String> {
    // A recording session's stream calls report on the session's channel.
    if let Some(recording_call_id) = state
        .srs_manager
        .as_ref()
        .and_then(|srs_manager| srs_manager.session_for_engine_call(engine_call_id))
    {
        return Some(recording_call_id);
    }
    match state.rtpengine_sessions.as_ref() {
        Some(store) => store.event_party(engine_call_id, tag),
        None => Some(engine_call_id.to_string()),
    }
}

/// Forward a digit the media engine detected to the control plane as
/// `ChannelDtmfReceived`, on the channel of the party that sent it.
pub fn control_forward_dtmf(state: &DispatcherState, dtmf: &crate::rtpengine::events::DtmfEvent) {
    match engine_event_channel(state, &dtmf.call_id, &dtmf.from_tag) {
        Some(sip_call_id) => forward_dtmf_to(&sip_call_id, dtmf),
        None => tracing::debug!(
            engine_call_id = %dtmf.call_id,
            from_tag = %dtmf.from_tag,
            "control plane: a digit on an engine call whose tag names no single party, dropped"
        ),
    }
}

/// Forward a digit carried in SIP (an INFO) to the control plane. Its Call-ID
/// is already the channel's SIP Call-ID, and its tag siphon's own, so there is
/// nothing to resolve.
pub fn control_forward_signalled_dtmf(dtmf: &crate::rtpengine::events::DtmfEvent) {
    forward_dtmf_to(&dtmf.call_id, dtmf);
}

fn forward_dtmf_to(sip_call_id: &str, dtmf: &crate::rtpengine::events::DtmfEvent) {
    // The library tests install no process bus; they read the forward here.
    #[cfg(test)]
    crate::control::channel_event_capture::record(
        sip_call_id,
        "ChannelDtmfReceived",
        &serde_json::json!({ "digit": dtmf.digit, "from_tag": dtmf.from_tag }),
    );
    if let Some(bus) = crate::control::ControlBus::global() {
        bus.forward_dtmf(
            sip_call_id,
            &dtmf.digit,
            dtmf.duration_ms,
            dtmf.volume,
            &dtmf.from_tag,
        );
    }
}

/// Publish a per-party engine event `event` to the channel of the party it
/// names; dropped, with a debug line, when it names none.
pub(super) fn publish_engine_event(
    state: &DispatcherState,
    engine_call_id: &str,
    tag: &str,
    event: &str,
    payload: serde_json::Value,
) {
    match engine_event_channel(state, engine_call_id, tag) {
        Some(sip_call_id) => crate::control::notify_channel_event(&sip_call_id, event, payload),
        None => tracing::debug!(
            %engine_call_id,
            %tag,
            event,
            "control plane: an engine event whose tag names no single party, dropped"
        ),
    }
}

/// A recording's file is closed: `RecordingFinished` to the channel that owns
/// the call, the only thing that knows what the recording was for.
pub(super) fn publish_recording_finished(
    state: &DispatcherState,
    recording: &crate::rtpengine::events::RecordingFinished,
) {
    publish_engine_event(
        state,
        &recording.call_id,
        &recording.from_tag,
        "RecordingFinished",
        serde_json::json!({
            "recording_id": recording.recording_id,
            "path": recording.path,
            "reason": recording.reason,
            "duration_ms": recording.duration_ms,
        }),
    );
}

/// The reason a source is reported off its recording with, given the engine's
/// and whether siphon retired the source's session itself.
///
/// The engine says `source_ended` whenever the source's session goes. A bridge
/// retires sessions on calls that stay up, and the consult a transfer bridges
/// is exactly such a call: reporting it as ended tells the app the consult hung
/// up when it is being connected. `source_released` says the media moved where
/// the recording cannot follow, which is what happened.
pub(super) fn source_removed_reason(
    engine: &'static str,
    retired_for_bridge: bool,
) -> &'static str {
    if retired_for_bridge && engine == "source_ended" {
        "source_released"
    } else {
        engine
    }
}

/// A source added with `record_add_source` came off its recording, which goes
/// on: `RecordingSourceRemoved` to the recording's channel, naming the source
/// by the channel id siphon labelled it with.
pub(super) fn publish_recording_source_removed(
    state: &DispatcherState,
    mut removed: crate::rtpengine::events::RecordingSourceRemoved,
) {
    removed.reason = source_removed_reason(
        removed.reason,
        crate::rtpengine::MediaBackend::recording_source_removed(
            &removed.recording_id,
            &removed.source_call_id,
        ),
    );
    tracing::info!(
        call_id = %removed.call_id,
        recording_id = %removed.recording_id,
        source = %removed.source_call_id,
        reason = removed.reason,
        "media engine took a source off a running recording"
    );
    publish_engine_event(
        state,
        &removed.call_id,
        &removed.from_tag,
        "RecordingSourceRemoved",
        serde_json::json!({
            "recording_id": removed.recording_id,
            "source_channel": removed.label,
            "reason": removed.reason,
        }),
    );
}

/// A WebSocket tee started. Same rail as the takeover bridge's lifecycle: a
/// controller that started this stream has no other way to learn its shape.
pub(super) fn publish_ws_tee_started(
    state: &DispatcherState,
    tee: &crate::rtpengine::events::WsTeeStarted,
) {
    publish_engine_event(
        state,
        &tee.call_id,
        &tee.from_tag,
        "WsTeeStarted",
        serde_json::json!({
            "from_tag": tee.from_tag,
            "stream_id": tee.stream_id,
            "ws_uri": tee.ws_uri,
            "direction": tee.direction.as_str(),
            "channels": tee.channels,
            "sample_rate": tee.sample_rate,
        }),
    );
}

/// A WebSocket tee ended, or died while the call carried on.
pub(super) fn publish_ws_tee_ended(
    state: &DispatcherState,
    tee: &crate::rtpengine::events::WsTeeEnded,
) {
    publish_engine_event(
        state,
        &tee.call_id,
        &tee.from_tag,
        "WsTeeEnded",
        serde_json::json!({
            "from_tag": tee.from_tag,
            "stream_id": tee.stream_id,
            "reason": tee.reason.as_str(),
            // `detached` and `call_ended` are the orderly ends; anything else
            // means audio stopped reaching the consumer while the call carried
            // on.
            "unexpected": tee.reason.is_unexpected(),
            // Non-zero means the consumer could not keep up. The call was never
            // affected — this is the one number that tells a controller its own
            // side is the bottleneck.
            "frames_sent": tee.frames_sent,
            "frames_dropped": tee.frames_dropped,
        }),
    );
}

/// A WebSocket takeover bridge started.
pub(super) fn publish_ws_bridge_started(
    state: &DispatcherState,
    bridge: &crate::rtpengine::events::WsBridgeStarted,
) {
    publish_engine_event(
        state,
        &bridge.call_id,
        &bridge.from_tag,
        "WsBridgeStarted",
        with_bridge_shape(
            serde_json::json!({
                "from_tag": bridge.from_tag,
                "stream_id": bridge.stream_id,
                "ws_uri": bridge.ws_uri,
                "sample_rate": bridge.sample_rate,
            }),
            bridge.party,
            bridge.mode,
            bridge.whisper_to,
        ),
    );
}

/// `party`, `mode` and `whisper_to` of a bridge event added to `payload`,
/// each only when it has a value: `party` on a takeover, the other two on a
/// bot that joined.
fn with_bridge_shape(
    mut payload: serde_json::Value,
    party: Option<crate::rtpengine::ws_bridge_shape::TakeoverParty>,
    mode: Option<crate::rtpengine::ws_bridge_shape::WsBridgeMode>,
    whisper_to: Option<crate::rtpengine::ws_bridge_shape::TakeoverParty>,
) -> serde_json::Value {
    use crate::rtpengine::ws_bridge_shape::{mode_name, party_name, reported_party};
    for (name, value) in [
        ("party", reported_party(party, mode).map(party_name)),
        ("mode", mode.map(mode_name)),
        ("whisper_to", whisper_to.map(party_name)),
    ] {
        if let Some(value) = value {
            payload[name] = serde_json::json!(value);
        }
    }
    payload
}

/// A WebSocket takeover bridge ended.
pub(super) fn publish_ws_bridge_ended(
    state: &DispatcherState,
    bridge: &crate::rtpengine::events::WsBridgeEnded,
) {
    publish_engine_event(
        state,
        &bridge.call_id,
        &bridge.from_tag,
        "WsBridgeEnded",
        with_bridge_shape(
            serde_json::json!({
                "from_tag": bridge.from_tag,
                "stream_id": bridge.stream_id,
                "reason": bridge.reason.as_str(),
                // Only `detached` and `call_ended` are orderly. A controller
                // that branches on nothing else still has to see that this one
                // needs acting on: a takeover gone, a party with no far side.
                // A bot that joined leaves the call relaying however it ends.
                "unexpected": bridge.strands_call(),
            }),
            bridge.party,
            bridge.mode,
            bridge.whisper_to,
        ),
    );
}

/// A split bridge started, on the channel of the offerer's dialog (channel 0).
///
/// `channels` names which SIP party each channel of the stream carries, since
/// the engine only knows "offerer" and "answerer" and which leg siphon made
/// the offerer is not something a controller can see: channel 0 is the
/// offerer, the party whose engine tag is `from_tag`; channel 1 the answerer.
/// A bridged pair is named from the parties recorded on its engine call, any
/// other call from its two dialogs (see [`split_channels_from_call`]). The
/// answerer's `sip_call_id` is `null` when siphon holds no second dialog.
pub(super) fn publish_ws_split_started(
    state: &DispatcherState,
    started: &crate::rtpengine::events::WsSplitStarted,
) {
    let (offerer, answerer) = match state.rtpengine_sessions.as_ref() {
        Some(store) => match store.split_channels(&started.call_id, &started.from_tag) {
            named @ (_, Some(_)) => named,
            unnamed => split_channels_from_call(state, &started.call_id, &started.from_tag)
                .map(|(offerer, answerer)| (offerer, Some(answerer)))
                .unwrap_or(unnamed),
        },
        None => (started.call_id.clone(), None),
    };
    publish_engine_event(
        state,
        &started.call_id,
        &started.from_tag,
        "WsSplitStarted",
        serde_json::json!({
            "from_tag": started.from_tag,
            "stream_id": started.stream_id,
            "ws_uri": started.ws_uri,
            "sample_rate": started.sample_rate,
            "channels": [
                {"channel": 0, "party": "offerer", "sip_call_id": offerer},
                {"channel": 1, "party": "answerer", "sip_call_id": answerer},
            ],
        }),
    );
}

/// The `(offerer, answerer)` SIP Call-IDs of a split on a call whose two
/// dialogs siphon hosts as one B2BUA call: a dial a branch answered, and the
/// same call after a transfer, `replace_peer` or `adopt_peer` put a new party
/// in a slot. Read from the call as it stands, so a replacement is followed
/// without anything recorded for it.
///
/// The call's media session names the A-leg's party on `from_tag` and the
/// winning B-leg's on `to_tag`; the engine names the offerer by one of the
/// two, which after a transfer from the caller is the surviving callee.
/// `None` for a bridged call (its parties are recorded on the engine call), a
/// call with no answered B-leg, and a tag that is neither party's.
///
/// Also `None` when the legs' own tags are not the session's: a transfer
/// promotes its target before the media is re-anchored, and when that
/// re-anchor fails the session keeps describing the replaced pair. Naming the
/// new winner there would label the replaced party's audio with the target.
/// Likewise while an `adopt_peer` holds the call, and when the stored session
/// is no longer on the event's engine call.
fn split_channels_from_call(
    state: &DispatcherState,
    engine_call_id: &str,
    from_tag: &str,
) -> Option<(String, String)> {
    let store = state.rtpengine_sessions.as_ref()?;
    let caller = store.session_key_for_engine_call(engine_call_id)?;
    // Read again, so a replacement stored between the two reads is not taken
    // for the session this event's engine call carries.
    let session = store
        .get(&caller)
        .filter(|session| session.rtpengine_id() == engine_call_id)?;
    let actor_id = state.call_actors.find_by_sip_call_id(&caller)?;
    let callee = {
        let call = state.call_actors.get_call(&actor_id)?;
        // An adoption in flight has put the colleague's audio on the
        // referrer's engine tag before it moves the dialogs.
        if call.bridge.is_some()
            || call.peer_adoption.is_some()
            || call.a_leg.dialog.call_id != caller
        {
            return None;
        }
        let winner = call.winning_b_leg()?;
        let same_pair = call.a_leg.dialog.remote_tag.as_deref() == Some(session.from_tag.as_str())
            && winner.dialog.remote_tag.is_some()
            && winner.dialog.remote_tag == session.to_tag;
        if !same_pair {
            return None;
        }
        winner.dialog.call_id.clone()
    };
    if from_tag == session.from_tag {
        Some((caller, callee))
    } else if session.to_tag.as_deref() == Some(from_tag) {
        Some((callee, caller))
    } else {
        None
    }
}

/// A split bridge ended, with the engine's reason verbatim. `isolated` says
/// whether the parties are still cut off from each other: true after every
/// end but `detached` and `call_deleted`, which a controller acts on with a
/// `stream_stop {mode: "split"}`.
pub(super) fn publish_ws_split_ended(
    state: &DispatcherState,
    ended: &crate::rtpengine::events::WsSplitEnded,
) {
    publish_engine_event(
        state,
        &ended.call_id,
        &ended.from_tag,
        "WsSplitEnded",
        serde_json::json!({
            "from_tag": ended.from_tag,
            "stream_id": ended.stream_id,
            "reason": ended.reason,
            "isolated": !ended.restores_direct_audio(),
        }),
    );
}

/// The control plane's `MediaStarted` payload: which engine leg media started
/// on, the engine call's tags, where the first packet came from and where the
/// SDP said it would. `nat_rewritten` is present only when the engine reported
/// both addresses, and says whether they differ; an address the engine did not
/// report is absent rather than null.
pub(super) fn media_started_payload(
    started: &crate::rtpengine::events::MediaStartedEvent,
) -> serde_json::Value {
    let mut payload = serde_json::json!({
        "leg": started.leg.as_str(),
        "from_tag": started.from_tag,
    });
    if let Some(fields) = payload.as_object_mut() {
        if let Some(to_tag) = &started.to_tag {
            fields.insert("to_tag".into(), to_tag.as_str().into());
        }
        if let Some(source) = started.source {
            fields.insert("source".into(), source.to_string().into());
        }
        if let Some(signalled) = started.signalled {
            fields.insert("signalled".into(), signalled.to_string().into());
        }
        if let Some(nat_rewritten) = started.nat_rewritten() {
            fields.insert("nat_rewritten".into(), nat_rewritten.into());
        }
    }
    payload
}

/// Media started on one engine leg: `MediaStarted` to the channel of the party
/// that leg faces. The event names the engine call's tags and the leg; the
/// leg's own tag (the offerer's on the near leg, the answerer's on the far one)
/// picks the party on a bridged pair. A call nobody controls publishes nothing.
pub(super) fn publish_media_started(
    state: &DispatcherState,
    started: &crate::rtpengine::events::MediaStartedEvent,
) {
    publish_engine_event(
        state,
        &started.call_id,
        started.leg_tag().unwrap_or_default(),
        "MediaStarted",
        media_started_payload(started),
    );
}
