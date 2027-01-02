//! The media backend's asynchronous event stream.

use super::*;
use crate::li::EndedDelivery;
use crate::rtpengine::CallScope;

/// Drain the media backend's asynchronous event stream — DTMF, the
/// WebSocket tee's lifecycle, a call the engine tore down on its own — and
/// dispatch each to the script handlers and the control plane.
pub fn spawn_rtpengine_events(
    state: &Arc<DispatcherState>,
    rtpengine_events_rx: tokio::sync::mpsc::Receiver<crate::rtpengine::events::RtpEngineEvent>,
) {
    // Spawn background task: rtpengine async events (DTMF, etc.)
    {
        let mut events_rx = rtpengine_events_rx;
        let state_for_events = Arc::clone(state);
        tokio::spawn(async move {
            while let Some(mut event) = events_rx.recv().await {
                // Every backend reports a leg a script anchored under a
                // per-call scope under its engine call-id; the handlers see
                // the SIP Call-ID, and the scope as a keyword of its own.
                let scope = crate::rtpengine::backend::split_event_scope(&mut event);
                match event {
                    crate::rtpengine::events::RtpEngineEvent::Dtmf(dtmf) => {
                        on_dtmf(&state_for_events, dtmf, scope).await;
                    }
                    crate::rtpengine::events::RtpEngineEvent::RecordingFinished(recording) => {
                        on_recording_finished(&state_for_events, recording, scope).await;
                    }
                    crate::rtpengine::events::RtpEngineEvent::PcapFinalized(finalized) => {
                        on_pcap_finalized(finalized);
                    }
                    crate::rtpengine::events::RtpEngineEvent::RecordingSourceRemoved(removed) => {
                        publish_recording_source_removed(&state_for_events, removed);
                    }
                    crate::rtpengine::events::RtpEngineEvent::MediaTimeout {
                        call_id,
                        from_tag,
                        reason,
                    } => {
                        on_media_timeout(&state_for_events, call_id, from_tag, reason, scope).await;
                    }
                    crate::rtpengine::events::RtpEngineEvent::CallSummary(summary) => {
                        on_call_summary(&state_for_events, summary).await;
                    }
                    crate::rtpengine::events::RtpEngineEvent::Text(text_event) => {
                        on_text(&state_for_events, text_event, scope).await;
                    }
                    crate::rtpengine::events::RtpEngineEvent::WsTeeStarted(tee) => {
                        on_ws_tee_started(&state_for_events, tee, scope).await;
                    }
                    crate::rtpengine::events::RtpEngineEvent::PlayFinished(play) => {
                        on_play_finished(&state_for_events, play, scope).await;
                    }
                    crate::rtpengine::events::RtpEngineEvent::WsBridgeStarted(bridge) => {
                        on_ws_bridge_started(&state_for_events, bridge, scope).await;
                    }
                    crate::rtpengine::events::RtpEngineEvent::WsBridgeEnded(bridge) => {
                        on_ws_bridge_ended(&state_for_events, bridge, scope).await;
                    }
                    crate::rtpengine::events::RtpEngineEvent::WsSplitStarted(started) => {
                        on_ws_split_started(&state_for_events, started, scope).await;
                    }
                    crate::rtpengine::events::RtpEngineEvent::WsSplitEnded(ended) => {
                        on_ws_split_ended(&state_for_events, ended, scope).await;
                    }
                    crate::rtpengine::events::RtpEngineEvent::WsTeeEnded(tee) => {
                        on_ws_tee_ended(&state_for_events, tee, scope).await;
                    }
                    crate::rtpengine::events::RtpEngineEvent::BeepDetected(beep) => {
                        on_beep_detected(&state_for_events, beep, scope).await;
                    }
                    crate::rtpengine::events::RtpEngineEvent::X3Started(started) => {
                        on_x3_started(&state_for_events, started).await;
                    }
                    crate::rtpengine::events::RtpEngineEvent::X3Loss(loss) => {
                        on_x3_loss(&state_for_events, loss, scope).await;
                    }
                    crate::rtpengine::events::RtpEngineEvent::X3Ended(ended) => {
                        on_x3_ended(&state_for_events, ended, scope).await;
                    }
                    crate::rtpengine::events::RtpEngineEvent::MediaStarted(started) => {
                        on_media_started(&state_for_events, started, scope).await;
                    }
                    crate::rtpengine::events::RtpEngineEvent::ActiveSpeaker(speaker) => {
                        on_active_speaker(&state_for_events, speaker).await;
                    }
                    crate::rtpengine::events::RtpEngineEvent::JoinEnded(ended) => {
                        on_join_ended(&state_for_events, &ended);
                    }
                    crate::rtpengine::events::RtpEngineEvent::DataChannel(event) => {
                        let (call_id, label) = (event.call_id.clone(), event.label.clone());
                        if !crate::app_client::channels::channels().deliver(event) {
                            tracing::debug!(
                                %call_id,
                                %label,
                                "data channel event for a call no app session owns"
                            );
                        }
                    }
                    crate::rtpengine::events::RtpEngineEvent::Fax(event) => {
                        fax_events::on_fax(&state_for_events, event, scope).await;
                    }
                    crate::rtpengine::events::RtpEngineEvent::Unknown {
                        event, call_id, ..
                    } => {
                        tracing::debug!(
                            %event,
                            ?call_id,
                            "unhandled rtpengine event"
                        );
                    }
                }
            }
        });
    }
}

/// A call's media capture file is closed at the engine: hand it to the pcap
/// spool, which publishes the call's capture (merged when it can read the file).
/// Cheap and non-blocking: a queue push; the merge runs on its own thread.
pub(crate) fn on_pcap_finalized(finalized: crate::rtpengine::events::PcapFinalized) {
    tracing::debug!(
        call_id = %finalized.call_id,
        name = %finalized.name,
        reason = finalized.reason,
        packets = finalized.packets,
        dropped = finalized.dropped,
        "media engine finished a call's pcap capture"
    );
    crate::pcap_spool::media_finalized(crate::pcap_spool::MediaFinalized {
        name: finalized.name,
        path: std::path::PathBuf::from(finalized.path),
        packets: finalized.packets,
        dropped: finalized.dropped,
        reason: finalized.reason,
    });
}

/// Fan one DTMF digit out to the control plane and the script handlers.
///
/// Shared with the SIP INFO path (RFC 6086 `application/dtmf-relay`), so a
/// digit reaches a handler the same way whichever wire carried it — a script
/// reading `@rtpengine.on_dtmf` should not have to know.
pub async fn dispatch_dtmf_event(
    state: Arc<DispatcherState>,
    dtmf: crate::rtpengine::events::DtmfEvent,
) {
    control_forward_signalled_dtmf(&dtmf);
    // A digit signalled in SIP names the dialog, never a media leg's scope.
    run_dtmf_handlers(&state, dtmf, None).await
}

async fn on_dtmf(
    state: &Arc<DispatcherState>,
    dtmf: crate::rtpengine::events::DtmfEvent,
    scope: Option<CallScope>,
) {
    // Additive control-plane forward: a controlled channel
    // gets the digit as a ChannelDtmfReceived event too, so an
    // external IVR / AI app collects digits from the event
    // stream. Runs before the Python-handler short-circuit so
    // it fires whether or not @rtpengine.on_dtmf is registered.
    control_forward_dtmf(state, &dtmf);
    run_dtmf_handlers(state, dtmf, scope).await
}

/// The `@rtpengine.on_dtmf` handlers for one digit, keyed on the call-id and
/// tag the digit carries.
async fn run_dtmf_handlers(
    state: &Arc<DispatcherState>,
    dtmf: crate::rtpengine::events::DtmfEvent,
    scope: Option<CallScope>,
) {
    let engine_state = state.engine.state();
    let handlers = engine_state.dtmf_handlers(&dtmf.call_id, &dtmf.from_tag);
    if handlers.is_empty() {
        return;
    }
    let state_ref = Arc::clone(state);
    let dtmf_clone = dtmf.clone();
    run_event_handler("rtpengine.on_dtmf", move || {
        let engine_state = state_ref.engine.state();
        let handlers = engine_state.dtmf_handlers(&dtmf_clone.call_id, &dtmf_clone.from_tag);
        pyo3::Python::attach(|python| {
            for handler in handlers {
                let callable = handler.callable.bind(python);
                let result = crate::script::handler_keyword::call_with_optional_keyword(
                    python,
                    callable,
                    (
                        dtmf_clone.call_id.as_str(),
                        dtmf_clone.from_tag.as_str(),
                        dtmf_clone.digit.as_str(),
                        dtmf_clone.duration_ms,
                        dtmf_clone.volume,
                    ),
                    5,
                    "scope",
                    scope.as_ref().map(CallScope::as_str),
                );
                match result {
                    Ok(ret) => {
                        if handler.is_async {
                            if let Err(error) = run_coroutine(python, &ret) {
                                tracing::error!(
                                    error = %crate::script::error_report::describe(python, &error),
                                    "async rtpengine.on_dtmf handler error"
                                );
                            }
                        }
                    }
                    Err(error) => {
                        tracing::error!(
                            error = %crate::script::error_report::describe(python, &error),
                            "rtpengine.on_dtmf handler failed"
                        );
                    }
                }
            }
        });
    })
    .await;
}

/// The `@rtpengine.on_active_speaker` handlers for a room whose floor changed,
/// handed the room and the seat now speaking (`None` when the floor went
/// silent).
async fn on_active_speaker(
    state: &Arc<DispatcherState>,
    speaker: crate::rtpengine::events::ActiveSpeakerEvent,
) {
    tracing::debug!(
        conference_id = %speaker.conference_id,
        from_tag = speaker.from_tag.as_deref().unwrap_or("-"),
        "media engine reported a conference's active speaker"
    );
    let engine_state = state.engine.state();
    let handlers = engine_state.active_speaker_handlers(&speaker.conference_id);
    if handlers.is_empty() {
        return;
    }
    let state_ref = Arc::clone(state);
    run_event_handler("rtpengine.on_active_speaker", move || {
        let engine_state = state_ref.engine.state();
        let handlers = engine_state.active_speaker_handlers(&speaker.conference_id);
        pyo3::Python::attach(|python| {
            for handler in handlers {
                let callable = handler.callable.bind(python);
                let result =
                    callable.call1((speaker.conference_id.as_str(), speaker.from_tag.as_deref()));
                match result {
                    Ok(ret) => {
                        if handler.is_async {
                            if let Err(error) = run_coroutine(python, &ret) {
                                tracing::error!(
                                    error = %crate::script::error_report::describe(python, &error),
                                    conference_id = %speaker.conference_id,
                                    "async rtpengine.on_active_speaker handler error"
                                );
                            }
                        }
                    }
                    Err(error) => {
                        tracing::error!(
                            error = %crate::script::error_report::describe(python, &error),
                            conference_id = %speaker.conference_id,
                            "rtpengine.on_active_speaker handler failed"
                        );
                    }
                }
            }
        });
    })
    .await;
}

async fn on_media_timeout(
    state: &Arc<DispatcherState>,
    call_id: String,
    from_tag: String,
    reason: &'static str,
    scope: Option<CallScope>,
) {
    // A call merged into a room (`b2bua.adopt_replaced`) is the one call the
    // engine keeps allocated past its timeout: it is ended here through its
    // normal path, whose delete frees the seat. Its session stays for that.
    let adopted = scope.is_none() && end_adopted_call_on_media_timeout(state, &call_id);
    // Otherwise the media engine owns the call and reaped it on timeout
    // (the reaper removes the call *before* emitting this
    // event), so drop our own per-call media bookkeeping now.
    // The teardown that any @rtpengine.on_media_timeout handler
    // drives (e.g. b2bua.terminate) then finds no record and
    // issues no safety-net delete against a call the engine
    // already dropped — no wasted round-trip, no "unknown call".
    match &scope {
        // A scoped leg's session sits in its scope's store.
        Some(scope) => {
            if let Some(store) = state
                .rtpengine_sessions
                .as_ref()
                .and_then(|sessions| sessions.scoped_existing(scope))
            {
                store.remove(&call_id);
            }
        }
        None if adopted => {}
        None => {
            clear_media_session_on_timeout(state.rtpengine_sessions.as_ref(), &call_id);
        }
    }
    // The media engine tore down a dead-path call. Log it for
    // visibility regardless of whether a script handles it,
    // then invoke any @rtpengine.on_media_timeout handlers so
    // the script can release the per-call state no BYE will
    // now clear (Rx/N5 QoS, charging, dialog).
    tracing::warn!(
        %call_id,
        %from_tag,
        reason,
        // `no_media` is a dead path — the media never arrived or stopped.
        // `held_too_long` is a call everybody left on hold, which is not a
        // fault: separating them is the difference between "the network broke"
        // and "nobody came back", and only the first is worth alerting on.
        "media engine reported media timeout (engine tore down call)"
    );
    let engine_state = state.engine.state();
    let handlers = engine_state.media_timeout_handlers(&call_id, &from_tag);
    if handlers.is_empty() {
        return;
    }
    let state_ref = Arc::clone(state);
    let call_id_clone = call_id.clone();
    let from_tag_clone = from_tag.clone();
    run_event_handler("rtpengine.on_media_timeout", move || {
        let engine_state = state_ref.engine.state();
        let handlers = engine_state.media_timeout_handlers(&call_id_clone, &from_tag_clone);
        pyo3::Python::attach(|python| {
            for handler in handlers {
                let callable = handler.callable.bind(python);
                let result = crate::script::handler_keyword::call_with_optional_keyword(
                    python,
                    callable,
                    (call_id_clone.as_str(), from_tag_clone.as_str()),
                    2,
                    "scope",
                    scope.as_ref().map(CallScope::as_str),
                );
                match result {
                    Ok(ret) => {
                        if handler.is_async {
                            if let Err(error) = run_coroutine(python, &ret) {
                                tracing::error!(
                                    error = %crate::script::error_report::describe(python, &error),
                                    "async rtpengine.on_media_timeout handler error"
                                );
                            }
                        }
                    }
                    Err(error) => {
                        tracing::error!(
                            error = %crate::script::error_report::describe(python, &error),
                            "rtpengine.on_media_timeout handler failed"
                        );
                    }
                }
            }
        });
    })
    .await;
}

async fn on_call_summary(
    state: &Arc<DispatcherState>,
    summary: crate::rtpengine::events::CallSummary,
) {
    // The media engine reports the end-of-call byte/packet
    // counters and (when a userspace actor measured them) the
    // RFC 3550 loss/jitter + ITU-T G.107 MOS shape.
    tracing::debug!(
        call_id = %summary.call_id,
        reason = %summary.reason,
        legs = summary.legs.len(),
        "media engine reported end-of-call summary"
    );
    publish_media_summary(state, &summary);
}

/// The SIP Call-IDs the summary for engine call `engine_call_id` belongs to:
/// both legs of a bridged pair, the call a re-anchored session serves, and
/// otherwise the engine call-id itself, which is then the SIP Call-ID.
pub(super) fn media_summary_parties(state: &DispatcherState, engine_call_id: &str) -> Vec<String> {
    match state.rtpengine_sessions.as_ref() {
        Some(store) => store.summary_parties(engine_call_id),
        None => vec![engine_call_id.to_string()],
    }
}

/// The control plane's `MediaSummary` payload for an engine summary: why the
/// media ended, how long it lived, and each leg's counters and measured
/// quality, a figure the engine did not measure omitted rather than zeroed.
pub(super) fn media_summary_payload(
    summary: &crate::rtpengine::events::CallSummary,
) -> serde_json::Value {
    serde_json::json!({
        "reason": summary.reason,
        "duration_ms": summary.duration_ms,
        "legs": summary.legs,
    })
}

/// Publish an engine summary as `MediaSummary` to whoever owns each SIP
/// Call-ID its engine call carried media for.
///
/// The summary names the engine call, which is the SIP Call-ID except for a
/// bridged pair (one engine call on an id of its own, carrying both legs) and
/// a re-anchored session; the media store resolves it
/// ([`crate::rtpengine::MediaSessionStore::summary_parties`]), so a pair's
/// summary reaches both legs, each once.
///
/// An ordinary hang-up emits `StasisEnd` and drops the channel synchronously,
/// while the media session is deleted on a spawned task and the engine reports
/// the summary only once that delete has run, so the summary usually arrives
/// after the channel is gone. The control bus keeps the owner reachable for it
/// for [`crate::control::CHANNEL_TOMBSTONE_GRACE`]; see
/// [`crate::control::notify_media_summary`].
pub(super) fn publish_media_summary(
    state: &DispatcherState,
    summary: &crate::rtpengine::events::CallSummary,
) {
    deliver_media_summary(state, summary, crate::control::notify_media_summary);
}

/// [`publish_media_summary`] handing each SIP Call-ID's payload to `deliver`.
///
/// Also writes the media CDR, one per SIP Call-ID the engine call carried, so
/// each leg's SIP-side CDR joins it on `call_id` — the structured twin of the
/// engine's `siphon_rtp::cdr` log, no log scraping. Gated on auto-emit, same as
/// the proxy/b2bua lifecycle CDRs.
pub(super) fn deliver_media_summary(
    state: &DispatcherState,
    summary: &crate::rtpengine::events::CallSummary,
    deliver: impl Fn(&str, serde_json::Value),
) {
    // Resolved once: an engine call reports one summary.
    let parties = media_summary_parties(state, &summary.call_id);
    if crate::cdr::auto_emit_enabled() {
        for cdr in media_summary_to_cdrs(summary, &parties) {
            crate::cdr::write(cdr);
        }
    }
    let payload = media_summary_payload(summary);
    for sip_call_id in &parties {
        deliver(sip_call_id, payload.clone());
    }
}

async fn on_text(
    state: &Arc<DispatcherState>,
    text_event: crate::rtpengine::events::TextEvent,
    scope: Option<CallScope>,
) {
    tracing::debug!(
        call_id = %text_event.call_id,
        from_tag = %text_event.from_tag,
        direction = text_event.direction.as_deref().unwrap_or("-"),
        characters = text_event.text.chars().count(),
        "media engine recovered a real-time text increment"
    );
    let engine_state = state.engine.state();
    let handlers = engine_state.text_handlers(&text_event.call_id, &text_event.from_tag);
    if handlers.is_empty() {
        return;
    }
    let state_ref = Arc::clone(state);
    let text_clone = text_event.clone();
    run_event_handler("rtpengine.on_text", move || {
        let engine_state = state_ref.engine.state();
        let handlers = engine_state.text_handlers(&text_clone.call_id, &text_clone.from_tag);
        pyo3::Python::attach(|python| {
            for handler in handlers {
                let callable = handler.callable.bind(python);
                let result = crate::script::handler_keyword::call_with_optional_keyword(
                    python,
                    callable,
                    (
                        text_clone.call_id.as_str(),
                        text_clone.from_tag.as_str(),
                        text_clone.to_tag.as_deref(),
                        text_clone.text.as_str(),
                        text_clone.direction.as_deref(),
                    ),
                    5,
                    "scope",
                    scope.as_ref().map(CallScope::as_str),
                );
                match result {
                    Ok(ret) => {
                        if handler.is_async {
                            if let Err(error) = run_coroutine(python, &ret) {
                                tracing::error!(
                                    error = %crate::script::error_report::describe(python, &error),
                                    "async rtpengine.on_text handler error"
                                );
                            }
                        }
                    }
                    Err(error) => {
                        tracing::error!(
                            error = %crate::script::error_report::describe(python, &error),
                            "rtpengine.on_text handler failed"
                        );
                    }
                }
            }
        });
    })
    .await;
}

async fn on_ws_tee_started(
    state: &Arc<DispatcherState>,
    tee: crate::rtpengine::events::WsTeeStarted,
    scope: Option<CallScope>,
) {
    tracing::debug!(
        call_id = %tee.call_id,
        from_tag = %tee.from_tag,
        stream_id = %tee.stream_id,
        ws_uri = %tee.ws_uri,
        direction = %tee.direction.as_str(),
        channels = tee.channels,
        sample_rate = tee.sample_rate,
        "media engine started a websocket tee"
    );
    publish_ws_tee_started(state, &tee);
    let engine_state = state.engine.state();
    let handlers = engine_state.ws_tee_started_handlers(&tee.call_id, &tee.from_tag);
    if handlers.is_empty() {
        return;
    }
    let state_ref = Arc::clone(state);
    let tee_clone = tee.clone();
    run_event_handler("rtpengine.on_ws_tee_started", move || {
        let engine_state = state_ref.engine.state();
        let handlers =
            engine_state.ws_tee_started_handlers(&tee_clone.call_id, &tee_clone.from_tag);
        pyo3::Python::attach(|python| {
            for handler in handlers {
                let callable = handler.callable.bind(python);
                let result = crate::script::handler_keyword::call_with_optional_keyword(
                    python,
                    callable,
                    (
                        tee_clone.call_id.as_str(),
                        tee_clone.from_tag.as_str(),
                        tee_clone.stream_id.as_str(),
                        tee_clone.ws_uri.as_str(),
                        tee_clone.direction.as_str(),
                        tee_clone.channels,
                        tee_clone.sample_rate,
                    ),
                    7,
                    "scope",
                    scope.as_ref().map(CallScope::as_str),
                );
                match result {
                    Ok(ret) => {
                        if handler.is_async {
                            if let Err(error) = run_coroutine(python, &ret) {
                                tracing::error!(
                                    error = %crate::script::error_report::describe(python, &error),
                                    "async rtpengine.on_ws_tee_started handler error"
                                );
                            }
                        }
                    }
                    Err(error) => {
                        tracing::error!(
                            error = %crate::script::error_report::describe(python, &error),
                            "rtpengine.on_ws_tee_started handler failed"
                        );
                    }
                }
            }
        });
    })
    .await;
}

/// The engine's end of a playback, as siphon records and reports it: the leg
/// stops counting as playing, the controller gets `PlayFinished` (with
/// `origin: "ringback"` when it was a bridge dial's ringback), and a ringback
/// waiting for this prompt to end may start.
pub(super) fn publish_play_finished(
    state: &DispatcherState,
    play: &crate::rtpengine::events::PlayFinishedEvent,
) {
    crate::rtpengine::MediaBackend::playback_finished(&play.call_id, &play.from_tag, play.play_id);
    let ringback =
        dial_bridge_ringback_finished(state, &play.call_id, &play.from_tag, play.play_id);
    let mut payload = serde_json::json!({
        "from_tag": play.from_tag,
        "to_tag": play.to_tag,
        // Correlates with the play_id the accept and the
        // PlayStarted event both carry.
        "play_id": play.play_id,
        "reason": play.reason.as_str(),
        // Only `completed` means the prompt was heard in
        // full — a stop, a supersede and an error all end
        // a playback without that being true, and an app
        // queueing its next step needs the difference.
        "completed": play.reason.is_completed(),
        "played_ms": play.played_ms,
    });
    if let (true, Some(fields)) = (ringback, payload.as_object_mut()) {
        fields.insert("origin".into(), DIAL_RINGBACK_ORIGIN.into());
    }
    publish_engine_event(
        state,
        &play.call_id,
        &play.from_tag,
        "PlayFinished",
        payload,
    );
    // After the event, so a controller sees its prompt end before the ringback
    // that follows it starts.
    dial_bridge_prompt_finished(state, &play.call_id, &play.from_tag);
}

async fn on_play_finished(
    state: &Arc<DispatcherState>,
    play: crate::rtpengine::events::PlayFinishedEvent,
    scope: Option<CallScope>,
) {
    tracing::debug!(
        call_id = %play.call_id,
        from_tag = %play.from_tag,
        play_id = play.play_id,
        reason = %play.reason.as_str(),
        played_ms = ?play.played_ms,
        "media engine finished a playback"
    );
    if let Some(scope) = &scope {
        // A scoped leg's playback was recorded under the leg's engine call-id.
        crate::rtpengine::MediaBackend::playback_finished(
            &crate::rtpengine::backend::engine_call_id(&play.call_id, Some(scope)),
            &play.from_tag,
            play.play_id,
        );
    }
    publish_play_finished(state, &play);
    let engine_state = state.engine.state();
    let handlers = engine_state.play_finished_handlers(&play.call_id, &play.from_tag);
    if handlers.is_empty() {
        return;
    }
    let state_ref = Arc::clone(state);
    let play_clone = play.clone();
    run_event_handler("rtpengine.on_play_finished", move || {
        let engine_state = state_ref.engine.state();
        let handlers =
            engine_state.play_finished_handlers(&play_clone.call_id, &play_clone.from_tag);
        pyo3::Python::attach(|python| {
            for handler in handlers {
                let callable = handler.callable.bind(python);
                let result = crate::script::handler_keyword::call_with_optional_keyword(
                    python,
                    callable,
                    (
                        play_clone.call_id.as_str(),
                        play_clone.from_tag.as_str(),
                        play_clone.play_id,
                        play_clone.reason.as_str(),
                        play_clone.played_ms,
                    ),
                    5,
                    "scope",
                    scope.as_ref().map(CallScope::as_str),
                );
                match result {
                    Ok(ret) => {
                        if handler.is_async {
                            if let Err(error) = run_coroutine(python, &ret) {
                                tracing::error!(
                                    error = %crate::script::error_report::describe(python, &error),
                                    "async rtpengine.on_play_finished handler error"
                                );
                            }
                        }
                    }
                    Err(error) => {
                        tracing::error!(
                            error = %crate::script::error_report::describe(python, &error),
                            "rtpengine.on_play_finished handler failed"
                        );
                    }
                }
            }
        });
    })
    .await;
}

/// The keywords a bridge handler gets when it takes them: the leg's `scope`,
/// and what the bridge was (`party` for a takeover, the offerer when the
/// engine named none; `mode` and `whisper_to` for a bot that joined).
fn bridge_keywords(
    scope: Option<&CallScope>,
    party: Option<crate::rtpengine::ws_bridge_shape::TakeoverParty>,
    mode: Option<crate::rtpengine::ws_bridge_shape::WsBridgeMode>,
    whisper_to: Option<crate::rtpengine::ws_bridge_shape::TakeoverParty>,
) -> [(&'static str, Option<&str>); 4] {
    use crate::rtpengine::ws_bridge_shape::{mode_name, party_name, reported_party};
    [
        ("scope", scope.map(CallScope::as_str)),
        ("party", reported_party(party, mode).map(party_name)),
        ("mode", mode.map(mode_name)),
        ("whisper_to", whisper_to.map(party_name)),
    ]
}

async fn on_ws_bridge_started(
    state: &Arc<DispatcherState>,
    bridge: crate::rtpengine::events::WsBridgeStarted,
    scope: Option<CallScope>,
) {
    tracing::debug!(
        call_id = %bridge.call_id,
        from_tag = %bridge.from_tag,
        stream_id = %bridge.stream_id,
        ws_uri = %bridge.ws_uri,
        sample_rate = bridge.sample_rate,
        "media engine started a websocket takeover bridge"
    );
    publish_ws_bridge_started(state, &bridge);
    let engine_state = state.engine.state();
    let handlers = engine_state.ws_bridge_started_handlers(&bridge.call_id, &bridge.from_tag);
    if handlers.is_empty() {
        return;
    }
    let state_ref = Arc::clone(state);
    let bridge_clone = bridge.clone();
    run_event_handler("rtpengine.on_ws_bridge_started", move || {
        let engine_state = state_ref.engine.state();
        let handlers =
            engine_state.ws_bridge_started_handlers(&bridge_clone.call_id, &bridge_clone.from_tag);
        pyo3::Python::attach(|python| {
            for handler in handlers {
                let callable = handler.callable.bind(python);
                let result = crate::script::handler_keyword::call_with_optional_keywords(
                    python,
                    callable,
                    (
                        bridge_clone.call_id.as_str(),
                        bridge_clone.from_tag.as_str(),
                        bridge_clone.stream_id.as_str(),
                        bridge_clone.ws_uri.as_str(),
                        bridge_clone.sample_rate,
                    ),
                    5,
                    &bridge_keywords(
                        scope.as_ref(),
                        bridge_clone.party,
                        bridge_clone.mode,
                        bridge_clone.whisper_to,
                    ),
                );
                match result {
                    Ok(ret) => {
                        if handler.is_async {
                            if let Err(error) = run_coroutine(python, &ret) {
                                tracing::error!(
                                    error = %crate::script::error_report::describe(python, &error),
                                    "async rtpengine.on_ws_bridge_started handler error"
                                );
                            }
                        }
                    }
                    Err(error) => {
                        tracing::error!(
                            error = %crate::script::error_report::describe(python, &error),
                            "rtpengine.on_ws_bridge_started handler failed"
                        );
                    }
                }
            }
        });
    })
    .await;
}

async fn on_ws_bridge_ended(
    state: &Arc<DispatcherState>,
    bridge: crate::rtpengine::events::WsBridgeEnded,
    scope: Option<CallScope>,
) {
    // A bridge that ends for anything other than an explicit
    // detach, a re-point or its call ending leaves a *live call
    // with no far side* — worse than the tee case, where the call itself
    // was never in the streaming path.  WARN even with no
    // handler registered, so it is visible rather than
    // inferred from both parties going silent.
    if bridge.strands_call() {
        tracing::warn!(
            call_id = %bridge.call_id,
            from_tag = %bridge.from_tag,
            stream_id = %bridge.stream_id,
            reason = %bridge.reason.as_str(),
            "websocket takeover bridge ended unexpectedly (call still up, no media far side)"
        );
    } else {
        tracing::debug!(
            call_id = %bridge.call_id,
            from_tag = %bridge.from_tag,
            stream_id = %bridge.stream_id,
            reason = %bridge.reason.as_str(),
            "websocket takeover bridge ended"
        );
    }
    publish_ws_bridge_ended(state, &bridge);
    let engine_state = state.engine.state();
    let handlers = engine_state.ws_bridge_ended_handlers(&bridge.call_id, &bridge.from_tag);
    if handlers.is_empty() {
        return;
    }
    let state_ref = Arc::clone(state);
    let bridge_clone = bridge.clone();
    run_event_handler("rtpengine.on_ws_bridge_ended", move || {
        let engine_state = state_ref.engine.state();
        let handlers =
            engine_state.ws_bridge_ended_handlers(&bridge_clone.call_id, &bridge_clone.from_tag);
        pyo3::Python::attach(|python| {
            for handler in handlers {
                let callable = handler.callable.bind(python);
                let result = crate::script::handler_keyword::call_with_optional_keywords(
                    python,
                    callable,
                    (
                        bridge_clone.call_id.as_str(),
                        bridge_clone.from_tag.as_str(),
                        bridge_clone.stream_id.as_str(),
                        bridge_clone.reason.as_str(),
                    ),
                    4,
                    &bridge_keywords(
                        scope.as_ref(),
                        bridge_clone.party,
                        bridge_clone.mode,
                        bridge_clone.whisper_to,
                    ),
                );
                match result {
                    Ok(ret) => {
                        if handler.is_async {
                            if let Err(error) = run_coroutine(python, &ret) {
                                tracing::error!(
                                    error = %crate::script::error_report::describe(python, &error),
                                    "async rtpengine.on_ws_bridge_ended handler error"
                                );
                            }
                        }
                    }
                    Err(error) => {
                        tracing::error!(
                            error = %crate::script::error_report::describe(python, &error),
                            "rtpengine.on_ws_bridge_ended handler failed"
                        );
                    }
                }
            }
        });
    })
    .await;
}

async fn on_ws_tee_ended(
    state: &Arc<DispatcherState>,
    tee: crate::rtpengine::events::WsTeeEnded,
    scope: Option<CallScope>,
) {
    // A tee that ends for anything other than an explicit
    // detach or its call ending means audio stopped reaching
    // the consumer while the call is still up — the AI backend went away and the
    // caller is now talking to nothing.  Log that at WARN even
    // when no handler is registered, so it is visible rather
    // than inferred from missing audio.
    if tee.reason.is_unexpected() {
        tracing::warn!(
            call_id = %tee.call_id,
            from_tag = %tee.from_tag,
            stream_id = %tee.stream_id,
            reason = %tee.reason.as_str(),
            frames_sent = ?tee.frames_sent,
            frames_dropped = ?tee.frames_dropped,
            "websocket tee ended unexpectedly (call still up, audio no longer streaming)"
        );
    } else {
        tracing::debug!(
            call_id = %tee.call_id,
            from_tag = %tee.from_tag,
            stream_id = %tee.stream_id,
            reason = %tee.reason.as_str(),
            frames_sent = ?tee.frames_sent,
            frames_dropped = ?tee.frames_dropped,
            "websocket tee ended"
        );
    }
    publish_ws_tee_ended(state, &tee);
    let engine_state = state.engine.state();
    let handlers = engine_state.ws_tee_ended_handlers(&tee.call_id, &tee.from_tag);
    if handlers.is_empty() {
        return;
    }
    let state_ref = Arc::clone(state);
    let tee_clone = tee.clone();
    run_event_handler("rtpengine.on_ws_tee_ended", move || {
        let engine_state = state_ref.engine.state();
        let handlers = engine_state.ws_tee_ended_handlers(&tee_clone.call_id, &tee_clone.from_tag);
        pyo3::Python::attach(|python| {
            for handler in handlers {
                let callable = handler.callable.bind(python);
                let result = crate::script::handler_keyword::call_with_optional_keyword(
                    python,
                    callable,
                    (
                        tee_clone.call_id.as_str(),
                        tee_clone.from_tag.as_str(),
                        tee_clone.stream_id.as_str(),
                        tee_clone.reason.as_str(),
                        tee_clone.frames_sent,
                        tee_clone.frames_dropped,
                    ),
                    6,
                    "scope",
                    scope.as_ref().map(CallScope::as_str),
                );
                match result {
                    Ok(ret) => {
                        if handler.is_async {
                            if let Err(error) = run_coroutine(python, &ret) {
                                tracing::error!(
                                    error = %crate::script::error_report::describe(python, &error),
                                    "async rtpengine.on_ws_tee_ended handler error"
                                );
                            }
                        }
                    }
                    Err(error) => {
                        tracing::error!(
                            error = %crate::script::error_report::describe(python, &error),
                            "rtpengine.on_ws_tee_ended handler failed"
                        );
                    }
                }
            }
        });
    })
    .await;
}

async fn on_beep_detected(
    state: &Arc<DispatcherState>,
    beep: crate::rtpengine::events::BeepDetectedEvent,
    scope: Option<CallScope>,
) {
    tracing::debug!(
        call_id = %beep.call_id,
        from_tag = %beep.from_tag,
        frequency_hz = beep.frequency_hz,
        duration_ms = beep.duration_ms,
        offset_ms = beep.offset_ms,
        "media engine detected a record tone"
    );
    let engine_state = state.engine.state();
    let handlers = engine_state.beep_handlers(&beep.call_id, &beep.from_tag);
    if handlers.is_empty() {
        return;
    }
    let state_ref = Arc::clone(state);
    let beep_clone = beep.clone();
    run_event_handler("rtpengine.on_beep", move || {
        let engine_state = state_ref.engine.state();
        let handlers = engine_state.beep_handlers(&beep_clone.call_id, &beep_clone.from_tag);
        pyo3::Python::attach(|python| {
            for handler in handlers {
                let callable = handler.callable.bind(python);
                let result = crate::script::handler_keyword::call_with_optional_keyword(
                    python,
                    callable,
                    (
                        beep_clone.call_id.as_str(),
                        beep_clone.from_tag.as_str(),
                        beep_clone.to_tag.as_deref(),
                        beep_clone.frequency_hz,
                        beep_clone.duration_ms,
                        beep_clone.offset_ms,
                    ),
                    6,
                    "scope",
                    scope.as_ref().map(CallScope::as_str),
                );
                match result {
                    Ok(ret) => {
                        if handler.is_async {
                            if let Err(error) = run_coroutine(python, &ret) {
                                tracing::error!(
                                    error = %crate::script::error_report::describe(python, &error),
                                    "async rtpengine.on_beep handler error"
                                );
                            }
                        }
                    }
                    Err(error) => {
                        tracing::error!(
                            error = %crate::script::error_report::describe(python, &error),
                            "rtpengine.on_beep handler failed"
                        );
                    }
                }
            }
        });
    })
    .await;
}

/// Media started flowing on one engine leg: `MediaStarted` to the channel of
/// the party the leg faces, then the `@rtpengine.on_media_started` handlers.
async fn on_media_started(
    state: &Arc<DispatcherState>,
    started: crate::rtpengine::events::MediaStartedEvent,
    scope: Option<CallScope>,
) {
    tracing::debug!(
        call_id = %started.call_id,
        from_tag = %started.from_tag,
        leg = started.leg.as_str(),
        source = ?started.source,
        signalled = ?started.signalled,
        "media engine saw media start on a leg"
    );
    publish_media_started(state, &started);
    let engine_state = state.engine.state();
    let handlers = engine_state.media_started_handlers(&started.call_id, &started.from_tag);
    if handlers.is_empty() {
        return;
    }
    let state_ref = Arc::clone(state);
    run_event_handler("rtpengine.on_media_started", move || {
        let engine_state = state_ref.engine.state();
        let handlers = engine_state.media_started_handlers(&started.call_id, &started.from_tag);
        let source = started.source.map(|address| address.to_string());
        let signalled = started.signalled.map(|address| address.to_string());
        pyo3::Python::attach(|python| {
            for handler in handlers {
                let callable = handler.callable.bind(python);
                let result = crate::script::handler_keyword::call_with_optional_keyword(
                    python,
                    callable,
                    (
                        started.call_id.as_str(),
                        started.from_tag.as_str(),
                        started.to_tag.as_deref(),
                        started.leg.as_str(),
                        source.as_deref(),
                        signalled.as_deref(),
                    ),
                    6,
                    "scope",
                    scope.as_ref().map(CallScope::as_str),
                );
                match result {
                    Ok(ret) => {
                        if handler.is_async {
                            if let Err(error) = run_coroutine(python, &ret) {
                                tracing::error!(
                                    error = %crate::script::error_report::describe(python, &error),
                                    "async rtpengine.on_media_started handler error"
                                );
                            }
                        }
                    }
                    Err(error) => {
                        tracing::error!(
                            error = %crate::script::error_report::describe(python, &error),
                            "rtpengine.on_media_started handler failed"
                        );
                    }
                }
            }
        });
    })
    .await;
}

async fn on_x3_started(
    _state: &Arc<DispatcherState>,
    started: crate::rtpengine::events::X3StartedEvent,
) {
    info!(
        call_id = %started.call_id,
        delivery = %started.delivery,
        correlation_id = started.correlation_id,
        "X3 content delivery started"
    );
}

/// ` on leg <scope>` in an ADMF report for a leg anchored under a per-call
/// scope, nothing for the call's own media.
fn leg_suffix(scope: Option<&CallScope>) -> String {
    scope.map_or_else(String::new, |scope| format!(" on leg {scope}"))
}

/// A delivery loss on one leg of an intercepted call: the leg the engine
/// reported it on, `scope` for a leg anchored under a per-call scope.
async fn on_x3_loss(
    state: &Arc<DispatcherState>,
    loss: crate::rtpengine::events::X3LossEvent,
    scope: Option<CallScope>,
) {
    // Warranted content did not reach the agency. This is a
    // reportable compliance failure, not a degraded
    // recording, so it goes to the ADMF as a
    // destination-level report and not only to the log.
    error!(
        call_id = %loss.call_id,
        dropped = loss.dropped,
        delivered = loss.delivered,
        dropped_since_ms = loss.dropped_since_ms,
        "X3 content was DROPPED rather than delivered — warranted \
         content did not reach the agency"
    );
    if let Some(li) = state.li_manager.as_ref() {
        // A joined conference seat's delivery is recorded under the seat.
        let record = li.x3_record_of_event(&loss.call_id, &loss.from_tag);
        // The one delivery the engine names, or, from an engine that holds
        // one per call and names none, the leg's.
        let losing = li.x3_attachments_losing(&record, scope.as_ref(), loss.delivery.as_ref());
        for attachment in losing {
            let li = li.clone();
            let detail = format!(
                "X3 delivery loss on task {}{}: {} packet(s) dropped, {} \
             delivered, gap began {} ms into the interception",
                attachment.x_id,
                leg_suffix(attachment.scope.as_ref()),
                loss.dropped,
                loss.delivered,
                loss.dropped_since_ms
            );
            let d_id = attachment.d_id;
            tokio::spawn(async move {
                report_destination_fault(
                    &li,
                    d_id,
                    crate::li::x1::types::TaskReportType::NonTerminatingFault,
                    detail,
                )
                .await;
            });
        }
    }
}

/// The reason the engine gives an interception that ended because its call
/// was torn down, as [`crate::rtpengine::events::X3EndedEvent::reason`]
/// renders it.
pub(super) const X3_ENDED_WITH_THE_CALL: &str = "CallEnded";

/// Whether the end of a delivery is nothing the ADMF needs to hear of.
///
/// An orderly end is siphon's own detach. The engine ending a delivery with
/// its call is as orderly when siphon ended that engine call
/// (`ended_by_siphon`): it issued the `delete`, or the `offer` that replaced
/// the call. Every way a call's media is released goes through siphon, so
/// that one fact covers a caller hanging up, a call refused or rung out with
/// or without early media, a script rejecting or terminating, and a failed
/// attempt released before the call is routed again.
///
/// Anything else is delivery stopping for a reason the ADMF should hear: the
/// engine ending a call siphon did not delete (it timed the call out, or lost
/// it), the mediation function closing, the delivery connection failing. And
/// any drop at all means content was lost.
pub(super) fn x3_end_is_clean(
    ended: &crate::rtpengine::events::X3EndedEvent,
    ended_by_siphon: bool,
) -> bool {
    ended.dropped == 0
        && (ended.orderly || (ended_by_siphon && ended.reason == X3_ENDED_WITH_THE_CALL))
}

/// The end of one leg's delivery. Only that leg's record goes: on a call
/// whose scoped legs are each tapped, the other legs are still delivering.
async fn on_x3_ended(
    state: &Arc<DispatcherState>,
    ended: crate::rtpengine::events::X3EndedEvent,
    scope: Option<CallScope>,
) {
    let Some(li) = state.li_manager.as_ref() else {
        return x3_delivery_ended(None, &ended, EndedDelivery::unknown());
    };
    // A joined conference seat's delivery is recorded under the seat, which
    // its end names by the room and the seat's tag.
    let record = li.x3_record_of_event(&ended.call_id, &ended.from_tag);
    debug!(
        call_id = %ended.call_id, %record, reason = %ended.reason, orderly = ended.orderly,
        delivered = ended.delivered, dropped = ended.dropped,
        delivery = ?ended.delivery, scope = scope.as_ref().map(CallScope::as_str),
        "LI: the engine reported an X3 delivery ended"
    );
    // The delivery this end belongs to, dropped from the record so the map
    // does not grow across calls: that of an engine call siphon ended, oldest
    // first, else the one in progress. `None` while siphon has asked the
    // engine to end that engine call and the engine has not answered: whether
    // this end is the one siphon asked for is what the answer says, so it is
    // judged when the answer comes ([`x3_end_answered`]).
    match li.x3_delivery_end_reported(&record, scope.as_ref(), &ended) {
        Some(delivery) => x3_delivery_ended(Some(li), &ended, delivery),
        None => debug!(
            call_id = %ended.call_id,
            %record,
            reason = %ended.reason,
            "X3 delivery ended before the engine answered siphon's request to end it; \
             judged on that answer"
        ),
    }
}

/// The engine answered an end siphon asked for: judge the end reports that
/// waited for it.
pub(super) fn x3_end_answered(li: &crate::li::LiManager, held: Vec<crate::li::HeldEnd>) {
    for crate::li::HeldEnd { ended, delivery } in held {
        x3_delivery_ended(Some(li), &ended, delivery);
    }
}

/// How many unanswered end reports one sweep hands to the ADMF. The rest stay
/// queued for the next, so a burst is spread and not spawned at once.
const UNANSWERED_X3_ENDS_PER_SWEEP: usize = 64;

/// Report the X3 ends that were still waiting for the answer to an end siphon
/// asked for when their record was released: nothing answered, so nothing
/// says siphon ended those deliveries. And, for each destination, how many
/// more there was no room to keep.
pub(super) fn report_unanswered_x3_ends(li: &crate::li::LiManager) {
    x3_end_answered(li, li.take_unanswered_x3_ends(UNANSWERED_X3_ENDS_PER_SWEEP));
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return;
    };
    for (d_id, count) in li.take_overflowed_x3_ends() {
        let li = li.clone();
        let detail = format!(
            "{count} X3 delivery end report(s) for this destination were not accounted \
             for and could not be reported one by one: too many were waiting"
        );
        error!(%d_id, count, "X3 delivery ends went unaccounted for and unreported singly");
        runtime.spawn(async move {
            let fault = crate::li::x1::types::TaskReportType::TerminatingFault;
            report_destination_fault(&li, d_id, fault, detail).await;
        });
    }
}

/// Judge the end of `delivery` the engine reported as `ended`, and report it
/// to the ADMF unless it is clean. Spawns the reports; waits on nothing.
fn x3_delivery_ended(
    li: Option<&crate::li::LiManager>,
    ended: &crate::rtpengine::events::X3EndedEvent,
    delivery: EndedDelivery,
) {
    if x3_end_is_clean(ended, delivery.by_siphon) {
        info!(
            call_id = %ended.call_id,
            reason = %ended.reason,
            delivered = ended.delivered,
            "X3 content delivery ended cleanly"
        );
        return;
    }
    error!(
        call_id = %ended.call_id,
        reason = %ended.reason,
        delivered = ended.delivered,
        dropped = ended.dropped,
        "X3 content delivery ended without a clean detach or with \
         dropped content"
    );
    let Some(li) = li else {
        return;
    };
    // An end can be judged as a command future is dropped, which a shutdown
    // does outside the runtime: the error above is then all there is.
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return;
    };
    for attachment in delivery.attachments {
        let li = li.clone();
        let detail = format!(
            "X3 delivery ended for task {}{} ({}): {} delivered, {} dropped",
            attachment.x_id,
            leg_suffix(attachment.scope.as_ref()),
            ended.reason,
            ended.delivered,
            ended.dropped
        );
        let d_id = attachment.d_id;
        runtime.spawn(async move {
            report_destination_fault(
                &li,
                d_id,
                crate::li::x1::types::TaskReportType::TerminatingFault,
                detail,
            )
            .await;
        });
    }
}

/// The reason a recording is reported finished with, given the engine's and
/// whether siphon retired the recording's session itself to form a bridge.
///
/// The engine says `call_ended` whenever a session goes. A bridge retires
/// sessions on calls that stay up, and reporting that as the call ending tells
/// an application its caller hung up when the caller is in fact being
/// connected. `bridged` says what happened: the recording stopped because the
/// leg's media moved onto the bridge, and one is to be started there if the
/// conversation is to be recorded.
pub(super) fn recording_end_reason(engine: &'static str, retired_for_bridge: bool) -> &'static str {
    if retired_for_bridge && engine == "call_ended" {
        "bridged"
    } else {
        engine
    }
}

/// A recording's file is closed. Tell the controller that owns the call, and
/// the script's `@rtpengine.on_recording_finished` handlers.
///
/// The event exists because the *closed* file is what a controller or a script
/// can act on: attaching the audio to an email on the `record_stop` reply, or
/// uploading it when the call ends, would race a half-written one. The handlers
/// see the SIP Call-ID of the party the recording was on, which is the key the
/// call's records carry; the engine's own call-id is that only on an ordinary
/// call.
pub(super) async fn on_recording_finished(
    state: &DispatcherState,
    mut recording: crate::rtpengine::events::RecordingFinished,
    scope: Option<CallScope>,
) {
    recording.reason = recording_end_reason(
        recording.reason,
        crate::rtpengine::MediaBackend::recording_finished(&recording.recording_id),
    );
    tracing::info!(
        call_id = %recording.call_id,
        recording_id = %recording.recording_id,
        reason = recording.reason,
        path = recording.path.as_deref().unwrap_or("<none>"),
        "media engine finished a recording"
    );
    // A recording of a SIPREC session reports to the session's channel, with
    // the streams and participants it holds.
    if !srs_recording_finished(state, &recording) {
        publish_recording_finished(state, &recording);
    }
    // A tag that names no single party still leaves a closed file somebody has
    // to deal with, so the handlers get the engine's call-id rather than nothing.
    let call_id = engine_event_channel(state, &recording.call_id, &recording.from_tag)
        .unwrap_or_else(|| recording.call_id.clone());
    let engine = Arc::clone(&state.engine);
    if engine
        .state()
        .recording_finished_handlers(&call_id, &recording.from_tag)
        .is_empty()
    {
        return;
    }
    run_event_handler("rtpengine.on_recording_finished", move || {
        let engine_state = engine.state();
        let handlers = engine_state.recording_finished_handlers(&call_id, &recording.from_tag);
        pyo3::Python::attach(|python| {
            for handler in handlers {
                let callable = handler.callable.bind(python);
                let result = crate::script::handler_keyword::call_with_optional_keyword(
                    python,
                    callable,
                    (
                        call_id.as_str(),
                        recording.from_tag.as_str(),
                        recording.recording_id.as_str(),
                        recording.path.as_deref(),
                        recording.reason,
                        recording.duration_ms,
                    ),
                    6,
                    "scope",
                    scope.as_ref().map(CallScope::as_str),
                );
                match result {
                    Ok(ret) => {
                        if handler.is_async {
                            if let Err(error) = run_coroutine(python, &ret) {
                                tracing::error!(
                                    error = %crate::script::error_report::describe(python, &error),
                                    "async rtpengine.on_recording_finished handler error"
                                );
                            }
                        }
                    }
                    Err(error) => {
                        tracing::error!(
                            error = %crate::script::error_report::describe(python, &error),
                            "rtpengine.on_recording_finished handler failed"
                        );
                    }
                }
            }
        });
    })
    .await;
}
