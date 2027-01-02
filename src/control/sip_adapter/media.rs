//! Media verbs — `play`, `stop`, `dtmf`, `hold` / `unhold`, `stream_start` /
//! `stream_stop`, `record_start` / `record_stop` and `record_add_source` /
//! `record_remove_source` (in `record_source.rs`) — dispatched asynchronously
//! against the configured media backend.

use crate::control::protocol::{ControlErrorCode, ControlResult};
use crate::control::registry::ChannelRef;
use crate::control::AdapterCommand;

use super::controlled_channel;

/// Dispatch one media verb asynchronously against the configured MediaBackend.
///
/// The `(media_call_id, from_tag)` tuple is resolved from the channel's SIP
/// Call-ID via [`crate::dispatcher::b2bua_media_target`] (the stateless
/// media-session accessor). A call with no anchored media session returns a typed
/// `not_found` — never a hang, never a fabricated call-id. The verb `.await`s
/// only the backend's *accept* of the command, not the far-end media outcome
/// (playback completion, tee liveness), which arrives later as events.
pub(super) async fn apply_media_verb(command: AdapterCommand) -> ControlResult {
    let channel = match controlled_channel(&command) {
        Ok(channel) => channel,
        Err(result) => return result,
    };

    // A recording session's media is what the SRC sends: it can be streamed
    // out, and nothing else applies to it.
    if let Some(recording_call_id) = channel
        .call_actor_id
        .strip_prefix(crate::dispatcher::srs::SRS_ACTOR_PREFIX)
    {
        return match command.verb.as_str() {
            "stream_start" => recording_stream_start(&channel, recording_call_id, &command.args).await,
            "stream_stop" => recording_stream_stop(&channel, recording_call_id, &command.args).await,
            other => ControlResult::error(
                ControlErrorCode::InvalidState,
                format!("'{other}' does not apply to a recording session: it can only be streamed (stream_start / stream_stop, mode tee)"),
            ),
        };
    }

    match command.verb.as_str() {
        "play" => play(&channel, &command.args).await,
        "stop" => stop(&channel, &command.args).await,
        "record_start" => record_start(&channel, &command.args).await,
        "record_stop" => record_stop(&channel, &command.args).await,
        "record_add_source" => super::record_source::record_add_source(&channel, &command).await,
        "record_remove_source" => {
            super::record_source::record_remove_source(&channel, &command).await
        }
        "dtmf" => dtmf(&channel, &command.args).await,
        "fax_receive" => {
            super::fax::fax_arm(
                &channel,
                crate::rtpengine::fax::FaxDirection::Receive,
                &command.args,
            )
            .await
        }
        "fax_send" => {
            super::fax::fax_arm(
                &channel,
                crate::rtpengine::fax::FaxDirection::Send,
                &command.args,
            )
            .await
        }
        "fax_stop" => super::fax::fax_stop(&channel, &command.args).await,
        "hold" => hold(&channel, true).await,
        "unhold" => hold(&channel, false).await,
        "stream_start" => stream_start(&channel, &command.args).await,
        "stream_stop" => stream_stop(&channel, &command.args).await,
        other => ControlResult::error(
            ControlErrorCode::UnsupportedVerb,
            format!("sip adapter does not implement verb '{other}' in this build"),
        ),
    }
}

/// Resolve the MediaBackend + media `(call_id, from_tag)` for a controlled call,
/// or the typed `not_found` result to return when no media session is anchored.
pub(super) fn media_target(
    channel: &ChannelRef,
) -> Result<
    (
        std::sync::Arc<crate::rtpengine::MediaBackend>,
        String,
        String,
    ),
    ControlResult,
> {
    crate::dispatcher::b2bua_media_target(&channel.sip_call_id).ok_or_else(|| {
        ControlResult::error(
            ControlErrorCode::NotFound,
            "call has no anchored media session",
        )
    })
}

/// Resolve `stream_start` `args.profile` for a bridge: absent or `null` is no
/// profile, a string must name a media profile this deployment has.
fn stream_bridge_profile(
    value: Option<&serde_json::Value>,
) -> Result<Option<crate::rtpengine::NgFlags>, ControlResult> {
    let name = match value {
        None => return Ok(None),
        Some(value) if value.is_null() => return Ok(None),
        Some(value) => match value.as_str() {
            Some(name) => name,
            None => {
                return Err(ControlResult::error(
                    ControlErrorCode::BadRequest,
                    "stream_start args.profile must be a string naming a media profile",
                ))
            }
        },
    };
    crate::dispatcher::b2bua_media_profile(name)
        .map(Some)
        .map_err(|known| {
            let known = if known.is_empty() {
                "none configured".to_string()
            } else {
                known.join(", ")
            };
            ControlResult::error_with_details(
                ControlErrorCode::BadRequest,
                format!(
                    "stream_start args.profile names no media profile this deployment has: \
                     '{name}' (known: {known})"
                ),
                serde_json::json!({
                    "verb": "stream_start",
                    "argument": "profile",
                    "reason": "unknown_profile",
                    "profile": name,
                }),
            )
        })
}

/// The flags a `stream_start` bridge attaches with: the profile's bridge
/// settings, with the call's `media_flags` merged over them.
///
/// `media_flags` need a `profile` to merge over. A fresh bridge with no profile
/// runs every uplink stage off, and a re-pointed one keeps whatever the bridge
/// it replaces had, so "merged over what" has no single answer there and the
/// pair is refused rather than guessed at. Absent `media_flags` hand the
/// profile through untouched, so the frame is the one sent before they existed.
pub(super) fn bridge_flags(
    profile: Option<crate::rtpengine::NgFlags>,
    media_flags: Option<&crate::rtpengine::media_flags::MediaFlags>,
) -> Result<Option<crate::rtpengine::NgFlags>, ControlResult> {
    let Some(media_flags) = media_flags else {
        return Ok(profile);
    };
    let Some(profile) = profile else {
        return Err(super::media_flags::out_of_place(
            "stream_start",
            "needs_profile",
            "stream_start args.media_flags needs args.profile: they are merged over a \
             profile's bridge settings, and a bridge without one has none to merge over"
                .to_string(),
        ));
    };
    super::media_flags::merged("stream_start", media_flags, &profile).map(Some)
}

/// Map a [`crate::rtpengine::error::RtpEngineError`] to a typed control result —
/// every media command answers, even on error, never a hang.
///   - the engine has no such call → `not_found` (the media session is gone),
///   - the backend can't do it (rtpproxy media / non-siphon-rtp ws_tee) →
///     `unsupported_verb`,
///   - anything else (transport, timeout, engine error) → `unavailable`.
pub(in crate::control) fn media_error(
    error: crate::rtpengine::error::RtpEngineError,
) -> ControlResult {
    use crate::rtpengine::error::RtpEngineError;
    if error.is_call_not_found() {
        ControlResult::error(ControlErrorCode::NotFound, "media session is gone")
    } else if matches!(error, RtpEngineError::Unsupported { .. }) {
        ControlResult::error(ControlErrorCode::UnsupportedVerb, error.to_string())
    } else {
        ControlResult::error(ControlErrorCode::Unavailable, error.to_string())
    }
}

/// Parse the `play` source args into a [`crate::rtpengine::client::PlayMediaSource`]:
/// exactly one of `file` (path string), `db_id` (integer), or `blob` (base64
/// string). Mirrors the script API's `resolve_play_media_source` (file/blob/db_id
/// are mutually exclusive), with `blob` carried as base64 since the control wire
/// is JSON text.
pub(super) fn parse_play_source(
    args: &serde_json::Value,
) -> Result<crate::rtpengine::client::PlayMediaSource, String> {
    use crate::rtpengine::client::PlayMediaSource;
    let file = args.get("file").and_then(|value| value.as_str());
    let db_id = args.get("db_id").and_then(|value| value.as_u64());
    let blob = args.get("blob").and_then(|value| value.as_str());
    let tone = args.get("tone").and_then(|value| value.as_str());
    let url = args.get("url").and_then(|value| value.as_str());
    let count = [
        file.is_some(),
        db_id.is_some(),
        blob.is_some(),
        tone.is_some(),
        url.is_some(),
    ]
    .iter()
    .filter(|present| **present)
    .count();
    if count != 1 {
        return Err(
            "play requires exactly one of args.file (path), args.db_id (int), args.blob \
             (base64), args.tone (preset or cadence spec), or args.url (http/https)"
                .to_string(),
        );
    }
    if let Some(path) = file {
        return Ok(PlayMediaSource::File(path.to_string()));
    }
    if let Some(id) = db_id {
        return Ok(PlayMediaSource::DbId(id));
    }
    if let Some(spec) = tone {
        if spec.trim().is_empty() {
            return Err("play args.tone must be a preset name or a cadence spec".to_string());
        }
        return Ok(PlayMediaSource::Tone(spec.to_string()));
    }
    if let Some(location) = url {
        let lowered = location.trim().to_ascii_lowercase();
        if !(lowered.starts_with("http://") || lowered.starts_with("https://")) {
            return Err("play args.url must be an http:// or https:// URL".to_string());
        }
        return Ok(PlayMediaSource::Http(location.to_string()));
    }
    if let Some(encoded) = blob {
        use base64::Engine as _;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|error| format!("play args.blob is not valid base64: {error}"))?;
        return Ok(PlayMediaSource::Blob(bytes));
    }
    // Unreachable given count == 1, but return a typed error rather than panic.
    Err("play requires a media source".to_string())
}

/// Refuse a `play` whose inline `blob` cannot fit a media control frame, as a
/// `bad_request` that names the verb, the offending argument and the bound —
/// with the same three carried as machine-readable `details` so a controller can
/// branch on them without parsing the prose. `None` when the source fits.
///
/// Runs **before** the media session is resolved and before any frame is
/// encoded. Without it the frame encoder refuses instead, as a transport
/// `Protocol` error that reaches the controller as `unavailable` (the code for
/// "the engine is not there") carrying a JSON frame length the controller never
/// constructed — so an oversized prompt read as a dead engine, and the two want
/// opposite responses: never retry this prompt versus retry later.
pub(in crate::control) fn play_blob_refusal(
    source: &crate::rtpengine::client::PlayMediaSource,
) -> Option<ControlResult> {
    use crate::rtpengine::client::MAX_PLAY_BLOB_BYTES;
    let bytes = source.oversized_blob_len()?;
    Some(ControlResult::error_with_details(
        ControlErrorCode::BadRequest,
        format!(
            "play args.blob is {bytes} bytes of audio, over the {MAX_PLAY_BLOB_BYTES}-byte limit \
             for an inline blob — play a longer prompt from args.file or args.url instead"
        ),
        serde_json::json!({
            "verb": "play",
            "argument": "blob",
            "bytes": bytes,
            "limit_bytes": MAX_PLAY_BLOB_BYTES,
        }),
    ))
}

/// Which kind of WebSocket stream a `stream_start` / `stream_stop` addresses.
///
/// The two are not variations on one thing: a **tee** is additive (the call
/// relays on and a copy is streamed out), a **bridge** is a takeover (the
/// server becomes the leg's far side and A↔B is unwired). Defaulting to `Tee`
/// keeps every existing controller working unchanged — and is the safe default
/// of the two, since a caller who meant `tee` and got `bridge` would have the
/// call's audio path silently replaced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StreamMode {
    Tee,
    Bridge,
    /// Both legs of an answered call to one duplex stereo WebSocket, the two
    /// parties isolated from each other ([`super::split`]).
    Split,
    /// A bot joins an answered two-party call as a third participant: both
    /// parties keep hearing each other and hear the bot, or with `whisper_to`
    /// only that party hears it ([`super::bridge_party`]). Detached like a
    /// takeover bridge.
    Join,
}

/// Parse the optional `mode` arg. Absent means `tee`.
pub(super) fn parse_stream_mode(
    value: Option<&serde_json::Value>,
    verb: &str,
) -> Result<StreamMode, ControlResult> {
    match value {
        None => Ok(StreamMode::Tee),
        Some(value) if value.is_null() => Ok(StreamMode::Tee),
        Some(serde_json::Value::String(mode)) => match mode.as_str() {
            "tee" => Ok(StreamMode::Tee),
            "bridge" => Ok(StreamMode::Bridge),
            "split" => Ok(StreamMode::Split),
            "join" => Ok(StreamMode::Join),
            other => Err(ControlResult::error(
                ControlErrorCode::BadRequest,
                format!("{verb} args.mode must be one of tee/bridge/split/join, got '{other}'"),
            )),
        },
        Some(_) => Err(ControlResult::error(
            ControlErrorCode::BadRequest,
            format!("{verb} args.mode must be a string, one of tee/bridge/split/join"),
        )),
    }
}

/// Parse an optional `channels` arg for `stream_start` (1 = mixed mono, 2 =
/// caller/callee stereo). Absent → engine default (`None`).
pub(super) fn parse_stream_channels(
    value: Option<&serde_json::Value>,
) -> Result<Option<u8>, String> {
    match value {
        None => Ok(None),
        Some(value) if value.is_null() => Ok(None),
        Some(value) => match value.as_u64() {
            Some(1) => Ok(Some(1)),
            Some(2) => Ok(Some(2)),
            _ => Err("stream_start args.channels must be 1 (mono) or 2 (stereo)".to_string()),
        },
    }
}

/// The short token naming which source a `play` was started from, carried on the
/// `PlayStarted` event so an application can tell a prompt apart from a tone or
/// a fetched URL without keeping its own table of outstanding plays.
pub(super) fn play_source_kind(source: &crate::rtpengine::client::PlayMediaSource) -> &'static str {
    use crate::rtpengine::client::PlayMediaSource;
    match source {
        PlayMediaSource::File(_) => "file",
        PlayMediaSource::Blob(_) => "blob",
        PlayMediaSource::DbId(_) => "db_id",
        PlayMediaSource::Tone(_) => "tone",
        PlayMediaSource::Http(_) => "url",
    }
}

/// Turn a `play_media` result into the command reply and, when the playback
/// really started, the `PlayStarted` payload to publish.
///
/// Split out from [`play`] so both halves are directly testable, including the
/// one that matters most: a play the backend **refused** yields `None` — no
/// start event is ever published for a playback that never began, which is what
/// lets a controller read "no `PlayStarted` yet" as "not started", full stop.
///
/// The media contract answers `play_media` **accept-on-start** — the accept
/// carries the `play_id` and means the engine armed the playback — so the accept
/// is the start, and there is no separate engine-side start signal to wait for.
/// It is deliberately *not* a claim that audio has reached the wire: a fetched
/// source (`url`) accepts before its body has arrived, which is why
/// `duration_ms` can be absent here and why a fetch that never completes shows
/// up later as a playback that ends without ever producing audio.
pub(super) fn play_accept(
    channel_id: &str,
    source: &crate::rtpengine::client::PlayMediaSource,
    result: Result<
        crate::rtpengine::siphon_rtp::PlayMediaOutcome,
        crate::rtpengine::RtpEngineError,
    >,
) -> (ControlResult, Option<serde_json::Value>) {
    let outcome = match result {
        Ok(outcome) => outcome,
        Err(error) => return (media_error(error), None),
    };
    let kind = play_source_kind(source);
    let mut reply = serde_json::json!({ "channel": channel_id, "state": "playing" });
    let mut started = serde_json::json!({ "source": kind });
    // `play_id` is the engine's handle on this one playback — what `stop`
    // targets, what a gain change addresses, and what a completion correlates
    // against. Absent on backends that assign none (rtpengine / rtpproxy), and
    // then omitted rather than faked, so a controller can tell "this engine has
    // no handles" from "handle 0".
    if let (Some(object), Some(play_id)) = (reply.as_object_mut(), outcome.play_id) {
        object.insert("play_id".to_string(), serde_json::json!(play_id));
    }
    if let (Some(object), Some(duration_ms)) = (reply.as_object_mut(), outcome.duration_ms) {
        object.insert("duration_ms".to_string(), serde_json::json!(duration_ms));
    }
    if let (Some(object), Some(play_id)) = (started.as_object_mut(), outcome.play_id) {
        object.insert("play_id".to_string(), serde_json::json!(play_id));
    }
    if let (Some(object), Some(duration_ms)) = (started.as_object_mut(), outcome.duration_ms) {
        object.insert("duration_ms".to_string(), serde_json::json!(duration_ms));
    }
    (ControlResult::Ok(reply), Some(started))
}

/// Everything a `play` names besides its source.
#[derive(Debug, Clone, Default)]
pub(super) struct PlayOptions {
    pub(super) repeat: Option<siphon_rtp_proto::PlayRepeat>,
    pub(super) start_ms: Option<u64>,
    pub(super) duration_ms: Option<u64>,
    pub(super) to_tag: Option<String>,
    pub(super) gain_decibels: Option<i32>,
}

/// Start `source` on a leg the way the `play` verb does: a supersede, never an
/// overlay, and fire-and-forget, returning on the engine's accept. Shared with
/// the ringback a bridge dial plays, so the two reach the engine identically.
pub(super) async fn start_playback(
    backend: &crate::rtpengine::MediaBackend,
    call_id: &str,
    from_tag: &str,
    source: &crate::rtpengine::client::PlayMediaSource,
    options: &PlayOptions,
) -> Result<crate::rtpengine::siphon_rtp::PlayMediaOutcome, crate::rtpengine::RtpEngineError> {
    backend
        .play_media(
            call_id,
            from_tag,
            source,
            options.repeat,
            options.start_ms,
            options.duration_ms,
            options.to_tag.as_deref(),
            // The control plane's `play` is a supersede, matching its documented
            // "start an announcement" shape; overlays are a scripting-API verb.
            false,
            options.gain_decibels,
            false,
        )
        .await
}

/// Parse everything a `play` names besides its source.
///
/// An argument that is present and unusable is refused, never dropped: a
/// `repeat` read as absent plays the prompt once and answers `ok`, which a
/// caller on hold hears as music followed by silence.
pub(super) fn parse_play_options(args: &serde_json::Value) -> Result<PlayOptions, ControlResult> {
    let refusal = |argument: &str, message: &str| {
        ControlResult::error_with_details(
            ControlErrorCode::BadRequest,
            format!("play args.{argument} {message}"),
            serde_json::json!({ "verb": "play", "argument": argument, "reason": "invalid_value" }),
        )
    };
    let present = |name: &str| args.get(name).filter(|value| !value.is_null());
    let count = |name: &str| match present(name) {
        None => Ok(None),
        Some(value) => value
            .as_u64()
            .map(Some)
            .ok_or_else(|| refusal(name, "must be a non-negative integer")),
    };
    let repeat = match present("repeat") {
        None => None,
        Some(value) => Some(
            serde_json::from_value::<siphon_rtp_proto::PlayRepeat>(value.clone()).map_err(
                |_| {
                    refusal(
                        "repeat",
                        "must be a total play count (a non-negative integer) or \"inf\" to play until stopped",
                    )
                },
            )?,
        ),
    };
    let gain_decibels = match present("gain_decibels") {
        None => None,
        Some(value) => Some(
            value
                .as_i64()
                .and_then(|gain| i32::try_from(gain).ok())
                .ok_or_else(|| refusal("gain_decibels", "must be a whole number of decibels"))?,
        ),
    };
    let to_tag = match present("to_tag") {
        None => None,
        Some(value) => Some(
            value
                .as_str()
                .map(str::to_string)
                .ok_or_else(|| refusal("to_tag", "must be a string"))?,
        ),
    };
    Ok(PlayOptions {
        repeat,
        start_ms: count("start_ms")?,
        duration_ms: count("duration_ms")?,
        to_tag,
        gain_decibels,
    })
}

/// `play` — start an announcement on the A-leg's media. Fire-and-forget: `wait`
/// is false, so this returns on the backend's *accept*, never blocking on
/// playback completion (the far-end result is not the command reply).
///
/// The accept is also published as a `PlayStarted` event, so a controller that
/// runs its playback logic off the event stream — a watchdog on a source that
/// may never produce audio, a gain ramp on a prompt — has one ordered place to
/// hang it rather than having to join a command reply against later events.
/// The event and the command reply travel on different paths and either may
/// land first; both carry the same `play_id`, which is what correlates them.
pub(super) async fn play(channel: &ChannelRef, args: &serde_json::Value) -> ControlResult {
    let source = match parse_play_source(args) {
        Ok(source) => source,
        Err(message) => return ControlResult::error(ControlErrorCode::BadRequest, message),
    };
    // Before the media session is looked up and before a frame is built: an
    // argument out of range is the caller's, not the engine's.
    if let Some(refusal) = play_blob_refusal(&source) {
        return refusal;
    }
    let options = match parse_play_options(args) {
        Ok(options) => options,
        Err(refusal) => return refusal,
    };

    // `party` names who hears it: a prompt to the parked party of a takeover.
    let (backend, call_id, from_tag) =
        match super::bridge_party::party_target(channel, args, "play") {
            Ok(target) => target,
            Err(result) => return result,
        };
    let result = match start_playback(&backend, &call_id, &from_tag, &source, &options).await {
        Err(error) => return super::bridge_party::prompt_error(error, "play"),
        accepted => accepted,
    };
    let (reply, started) = play_accept(&channel.channel_id, &source, result);
    if let Some(payload) = started {
        crate::control::notify_channel_event(&channel.sip_call_id, "PlayStarted", payload);
    }
    reply
}

/// `stop` — stop any prompt currently playing on the A-leg's media, or toward
/// the party `party` names.
async fn stop(channel: &ChannelRef, args: &serde_json::Value) -> ControlResult {
    let (backend, call_id, from_tag) =
        match super::bridge_party::party_target(channel, args, "stop") {
            Ok(target) => target,
            Err(result) => return result,
        };
    match backend.stop_media(&call_id, &from_tag, None).await {
        Ok(()) => ControlResult::Ok(
            serde_json::json!({ "channel": channel.channel_id, "state": "stopped" }),
        ),
        Err(error) => super::bridge_party::prompt_error(error, "stop"),
    }
}

/// `record_start` — record the call's decoded audio to a file: wav unless
/// `format` asks for `ogg_opus`.
///
/// Not the same thing as `li.record()`, which is SIPREC: that hands a recording
/// *server* its own leg. This writes a file, which is what a voicemail box is,
/// and it works on a single-leg engine-terminated call.
pub(super) async fn record_start(channel: &ChannelRef, args: &serde_json::Value) -> ControlResult {
    use crate::rtpengine::events::{
        check_recording_bitrate, RecordingChannels, RecordingDirection, RecordingFormat,
        RecordingRequest,
    };

    let format = match args.get("format").and_then(|value| value.as_str()) {
        None => RecordingFormat::Wav,
        Some(name) => match RecordingFormat::parse(name) {
            Ok(format) => format,
            Err(reason) => return ControlResult::error(ControlErrorCode::BadRequest, reason),
        },
    };
    let bitrate_bps = match args.get("bitrate_bps") {
        None | Some(serde_json::Value::Null) => None,
        Some(value) => match value
            .as_u64()
            .and_then(|bitrate| u32::try_from(bitrate).ok())
        {
            Some(bitrate) => Some(bitrate),
            None => {
                return ControlResult::error(
                    ControlErrorCode::BadRequest,
                    format!("bitrate_bps {value} is a whole number of bits per second"),
                )
            }
        },
    };
    if let Err(reason) = check_recording_bitrate(format, bitrate_bps) {
        return ControlResult::error(ControlErrorCode::BadRequest, reason);
    }

    let direction = match args.get("direction").and_then(|value| value.as_str()) {
        None | Some("ingress") => RecordingDirection::Ingress,
        Some("egress") => RecordingDirection::Egress,
        Some("both") => RecordingDirection::Both,
        Some(other) => {
            return ControlResult::error(
                ControlErrorCode::BadRequest,
                format!("direction {other:?} is ingress, egress or both"),
            )
        }
    };
    let channels = match args.get("channels").and_then(|value| value.as_str()) {
        None | Some("mono") => RecordingChannels::Mono,
        Some("stereo") => RecordingChannels::Stereo,
        Some(other) => {
            return ControlResult::error(
                ControlErrorCode::BadRequest,
                format!("channels {other:?} is mono or stereo"),
            )
        }
    };
    let path = args
        .get("path")
        .and_then(|value| value.as_str())
        .map(str::to_string);
    let request = RecordingRequest {
        format,
        bitrate_bps,
        direction,
        channels,
        max_duration_ms: args.get("max_duration_ms").and_then(|v| v.as_u64()),
        silence_ms: args.get("silence_ms").and_then(|v| v.as_u64()),
        path: path.as_deref(),
        additional_sources: &[],
    };

    let (backend, call_id, from_tag) = match media_target(channel) {
        Ok(target) => target,
        Err(result) => return result,
    };
    match backend.start_recording(&call_id, &from_tag, &request).await {
        Ok(recording_id) => ControlResult::Ok(serde_json::json!({
            "channel": channel.channel_id,
            "state": "recording",
            "recording_id": recording_id,
        })),
        Err(error) => media_error(error),
    }
}

/// `record_stop` — finish a recording, or every recording on the call.
async fn record_stop(channel: &ChannelRef, args: &serde_json::Value) -> ControlResult {
    let recording_id = args
        .get("recording_id")
        .and_then(|value| value.as_str())
        .map(str::to_string);
    let (backend, call_id, from_tag) = match media_target(channel) {
        Ok(target) => target,
        Err(result) => return result,
    };
    match backend
        .stop_recording(&call_id, &from_tag, recording_id.as_deref())
        .await
    {
        // "stopped" is the accept, not the file: `RecordingFinished` is what
        // says the write is done and names the path.
        Ok(()) => ControlResult::Ok(serde_json::json!({
            "channel": channel.channel_id,
            "state": "stopping",
            "recording_id": recording_id,
        })),
        Err(error) => media_error(error),
    }
}

/// `dtmf` — inject DTMF digits toward the A-leg (fire-and-forget).
pub(super) async fn dtmf(channel: &ChannelRef, args: &serde_json::Value) -> ControlResult {
    let digits = match args
        .get("digits")
        .or_else(|| args.get("code"))
        .and_then(|value| value.as_str())
    {
        Some(digits) if !digits.is_empty() => digits.to_string(),
        Some(_) => {
            return ControlResult::error(
                ControlErrorCode::BadRequest,
                "dtmf args.digits must be a non-empty string",
            );
        }
        None => {
            return ControlResult::error(ControlErrorCode::BadRequest, "dtmf requires args.digits");
        }
    };
    let duration_ms = args.get("duration_ms").and_then(|value| value.as_u64());
    let volume_dbm0 = args.get("volume_dbm0").and_then(|value| value.as_i64());
    let pause_ms = args.get("pause_ms").and_then(|value| value.as_u64());
    let to_tag = args
        .get("to_tag")
        .and_then(|value| value.as_str())
        .map(|value| value.to_string());

    let (backend, call_id, from_tag) =
        match super::bridge_party::party_target(channel, args, "dtmf") {
            Ok(target) => target,
            Err(result) => return result,
        };
    match backend
        .play_dtmf(
            &call_id,
            &from_tag,
            &digits,
            duration_ms,
            volume_dbm0,
            pause_ms,
            to_tag.as_deref(),
        )
        .await
    {
        Ok(()) => ControlResult::Ok(
            serde_json::json!({ "channel": channel.channel_id, "state": "playing", "digits": digits }),
        ),
        Err(error) => super::bridge_party::prompt_error(error, "dtmf"),
    }
}

/// `hold` / `unhold` — silence the call's media, and restore it. `hold` →
/// `silence_media`, `unhold` → `unsilence_media` (drop/undrop of packets,
/// `block_media`, is a separate future gate verb — deliberately not exposed
/// here).
///
/// A media gate, not a SIP hold: the engine replaces the call's audio with
/// silence in **both** directions, and nothing is sent on either dialog, so no
/// party's phone shows a held call. Holding one party of a bridge, with the
/// RFC 3264 §8.4 `sendonly` re-offer a phone displays, is `unbridge`.
async fn hold(channel: &ChannelRef, engage: bool) -> ControlResult {
    let (backend, call_id, from_tag) = match media_target(channel) {
        Ok(target) => target,
        Err(result) => return result,
    };
    let outcome = if engage {
        backend.silence_media(&call_id, &from_tag).await
    } else {
        backend.unsilence_media(&call_id, &from_tag).await
    };
    hold_result(channel, engage, outcome)
}

/// The reply to a `hold` / `unhold`, given what the engine said.
///
/// A call the engine only relays is refused `invalid_state`, not `unavailable`:
/// the engine is fine and a retry would fail the same way, because it is the
/// call that is in no state to be silenced.
pub(super) fn hold_result(
    channel: &ChannelRef,
    engage: bool,
    outcome: Result<(), crate::rtpengine::RtpEngineError>,
) -> ControlResult {
    let verb = if engage { "hold" } else { "unhold" };
    match outcome {
        Ok(()) => {
            let state = if engage { "held" } else { "unheld" };
            ControlResult::Ok(serde_json::json!({ "channel": channel.channel_id, "state": state }))
        }
        Err(error) if error.is_not_media_processing() => ControlResult::error_with_details(
            ControlErrorCode::InvalidState,
            format!(
                "{verb} silences decoded audio, and this call's media is relayed without being \
                 decoded — it applies to a call the engine transcodes, records or streams. To \
                 hold one party of a bridge, unbridge it"
            ),
            serde_json::json!({ "verb": verb, "reason": "media_not_processed" }),
        ),
        Err(error) => media_error(error),
    }
}

/// `stream_start` — attach a WebSocket audio tee streaming a copy of the call's
/// decoded audio to `ws_uri` while the call keeps relaying. siphon-rtp backend
/// only: rtpengine / rtpproxy return `unsupported_verb` (a hollow success would
/// read as "the tee is attached" while nothing reaches the consumer).
pub(super) async fn stream_start(channel: &ChannelRef, args: &serde_json::Value) -> ControlResult {
    let Some(ws_uri) = args.get("ws_uri").and_then(|value| value.as_str()) else {
        return ControlResult::error(
            ControlErrorCode::BadRequest,
            "stream_start requires args.ws_uri",
        );
    };
    let ws_uri = ws_uri.to_string();
    let mode = match parse_stream_mode(args.get("mode"), "stream_start") {
        Ok(mode) => mode,
        Err(result) => return result,
    };
    // A tee's name, refused on the other modes before anything else is read.
    let stream_id = match super::tee_stream::parse_stream_id(args, "stream_start", mode) {
        Ok(stream_id) => stream_id,
        Err(result) => return result,
    };
    // The party a takeover takes, or how a bot joins; refused on a tee and a
    // split, where it would go unread.
    let shape = match super::bridge_party::parse_shape(args, mode) {
        Ok(shape) => shape,
        Err(result) => return result,
    };
    let bridges = matches!(mode, StreamMode::Bridge | StreamMode::Join);
    // A bot's `start` frame is the only place `metadata` goes.
    if !bridges {
        if let Some(refused) = super::stream_metadata::out_of_place(args) {
            return refused;
        }
    }

    if mode == StreamMode::Split {
        let request = match super::split::parse_split_request(&ws_uri, args) {
            Ok(request) => request,
            Err(result) => return result,
        };
        let (backend, call_id, from_tag) = match media_target(channel) {
            Ok(target) => target,
            Err(result) => return result,
        };
        let ws_uri = match channel_stream_uri(channel, &request.ws_uri, &from_tag) {
            Ok(ws_uri) => ws_uri,
            Err(result) => return result,
        };
        let request = super::split::SplitRequest { ws_uri, ..request };
        return super::split::attach_split(&backend, &call_id, &from_tag, channel, &request).await;
    }
    // A split's party profiles name parties a tee and a takeover do not have.
    for party in ["offerer_profile", "answerer_profile"] {
        if args.get(party).is_some_and(|value| !value.is_null()) {
            return ControlResult::error(
                ControlErrorCode::BadRequest,
                format!("stream_start args.{party} applies to mode=split only"),
            );
        }
    }
    if bridges {
        // `direction`, `channels` and `sample_rate` shape a *tee's* wire; a
        // takeover bridge has one leg and negotiates its own rate with the
        // server. Refused rather than ignored, because silently dropping a
        // `channels: 2` would hand the controller a mono takeover it believed
        // was stereo, and it would not find out from the reply.
        for unsupported in ["direction", "channels", "sample_rate"] {
            if args.get(unsupported).is_some_and(|value| !value.is_null()) {
                return ControlResult::error(
                    ControlErrorCode::BadRequest,
                    format!(
                        "stream_start args.{unsupported} applies to mode=tee only; \
                         a takeover bridge negotiates its own wire shape"
                    ),
                );
            }
        }
        // `profile` names the media profile whose bridge settings (wire rate,
        // noise suppression, echo cancellation, VAD, barge-in) this bridge
        // runs with, read as `answer` with `ws_uri` reads them. Without one the
        // engine keeps the leg's rate with uplink processing off, or what a
        // re-pointed bridge already had.
        let profile = match stream_bridge_profile(args.get("profile")) {
            Ok(profile) => profile,
            Err(result) => return result,
        };
        let media_flags = match super::media_flags::parse("stream_start", args) {
            Ok(media_flags) => media_flags,
            Err(result) => return result,
        };
        let profile = match bridge_flags(profile, media_flags.as_ref()) {
            Ok(profile) => profile,
            Err(result) => return result,
        };
        // Handed to the bot in its `start` frame; checked before the call is.
        let metadata = match super::stream_metadata::parse(args) {
            Ok(metadata) => metadata,
            Err(result) => return result,
        };
        let (backend, call_id, from_tag) = match media_target(channel) {
            Ok(target) => target,
            Err(result) => return result,
        };
        // What this engine can honour is only known once the call's backend
        // is; still before anything is sent.
        if let (Some(flags), Some(merged)) = (&media_flags, &profile) {
            if let Err(refusal) = flags.check_backend(&backend, merged) {
                return super::media_flags::refused("stream_start", &refusal);
            }
        }
        let ws_uri = match channel_stream_uri(channel, &ws_uri, &from_tag) {
            Ok(ws_uri) => ws_uri,
            Err(result) => return result,
        };
        let request = super::bridge_party::BridgeRequest {
            ws_uri,
            profile,
            metadata,
            shape,
        };
        return super::bridge_party::attach_bridge(
            &backend, &call_id, &from_tag, channel, &request,
        )
        .await;
    }
    // A tee's processing is shaped by `direction` / `channels` / `sample_rate`;
    // a profile would be silently ignored, so it is refused, as the tee-only
    // arguments are on a bridge. So are `media_flags`, which a tee has no
    // uplink processing to apply to.
    if args.get("profile").is_some_and(|value| !value.is_null()) {
        return ControlResult::error(
            ControlErrorCode::BadRequest,
            "stream_start args.profile applies to mode=join and mode=bridge only; a tee \
             takes direction, channels and sample_rate",
        );
    }
    if args
        .get("media_flags")
        .is_some_and(|value| !value.is_null())
    {
        return super::media_flags::out_of_place(
            "stream_start",
            "tee",
            "stream_start args.media_flags applies to mode=bridge only; a tee copies the \
             call's audio and runs no uplink processing"
                .to_string(),
        );
    }
    let direction = match args.get("direction").and_then(|value| value.as_str()) {
        None => crate::rtpengine::profile::WsTeeDirection::Both,
        Some(value) => match crate::rtpengine::profile::WsTeeDirection::parse(value) {
            Some(direction) => direction,
            None => {
                return ControlResult::error(
                    ControlErrorCode::BadRequest,
                    format!("stream_start args.direction must be one of both/caller/callee, got '{value}'"),
                );
            }
        },
    };
    let channels = match parse_stream_channels(args.get("channels")) {
        Ok(channels) => channels,
        Err(message) => return ControlResult::error(ControlErrorCode::BadRequest, message),
    };
    // Rejected here rather than at the engine, which fails the attach on a bad
    // rate rather than clamping — the controller gets the rule, not a generic
    // engine refusal.
    let sample_rate = match args.get("sample_rate") {
        None => None,
        Some(value) if value.is_null() => None,
        Some(value) => {
            let Some(rate) = value.as_u64().and_then(|rate| u32::try_from(rate).ok()) else {
                return ControlResult::error(
                    ControlErrorCode::BadRequest,
                    "stream_start args.sample_rate must be an integer".to_string(),
                );
            };
            if let Err(reason) = crate::rtpengine::profile::validate_ws_sample_rate(rate) {
                return ControlResult::error(
                    ControlErrorCode::BadRequest,
                    format!("stream_start args.sample_rate {reason}"),
                );
            }
            Some(rate)
        }
    };

    let (backend, call_id, from_tag) = match media_target(channel) {
        Ok(target) => target,
        Err(result) => return result,
    };
    let ws_uri = match channel_stream_uri(channel, &ws_uri, &from_tag) {
        Ok(ws_uri) => ws_uri,
        Err(result) => return result,
    };
    let request = super::tee_stream::TeeRequest {
        ws_uri,
        direction,
        channels,
        sample_rate,
        stream_id,
    };
    super::tee_stream::attach_tee(&backend, &call_id, &from_tag, channel, &request).await
}

/// `stream_start` on a recording session (#891): a tee of every live stream,
/// one channel each, the first participant's first. Two streams are one stereo
/// stream by default. Mode `tee` only, and the audio is what the SRC sends, so
/// `direction` is `caller` or `both`.
async fn recording_stream_start(
    channel: &ChannelRef,
    recording_call_id: &str,
    args: &serde_json::Value,
) -> ControlResult {
    let target = crate::dispatcher::srs::srs_media_target(recording_call_id);
    recording_stream_start_on(channel, recording_call_id, args, target).await
}

/// [`recording_stream_start`] on a target already resolved.
pub(crate) async fn recording_stream_start_on(
    channel: &ChannelRef,
    recording_call_id: &str,
    args: &serde_json::Value,
    target: Result<crate::dispatcher::srs::SrsMediaTarget, &'static str>,
) -> ControlResult {
    let bad =
        |message: &str| ControlResult::error(ControlErrorCode::BadRequest, message.to_string());
    let Some(template) = args.get("ws_uri").and_then(|value| value.as_str()) else {
        return bad("stream_start requires args.ws_uri");
    };
    if !matches!(
        args.get("mode").and_then(|value| value.as_str()),
        None | Some("tee")
    ) {
        return bad("a recording session can only be streamed as a tee (mode tee)");
    }
    if args.get("stream_id").is_some_and(|value| !value.is_null()) {
        return bad("a recording session carries one tee: args.stream_id does not apply");
    }
    let direction = match args.get("direction").and_then(|value| value.as_str()) {
        None | Some("both") => crate::rtpengine::profile::WsTeeDirection::Both,
        Some("caller") => crate::rtpengine::profile::WsTeeDirection::Caller,
        Some(other) => {
            return bad(&format!(
                "a recording session's audio is what the SRC sends: direction caller or both, not '{other}'"
            ))
        }
    };
    let channels = match parse_stream_channels(args.get("channels")) {
        Ok(channels) => channels,
        Err(message) => return bad(&message),
    };
    let sample_rate = match args.get("sample_rate").and_then(|value| value.as_u64()) {
        None => None,
        Some(rate) => match u32::try_from(rate)
            .map_err(|_| "out of range".to_string())
            .and_then(|rate| {
                crate::rtpengine::profile::validate_ws_sample_rate(rate).map(|()| rate)
            }) {
            Ok(rate) => Some(rate),
            Err(reason) => return bad(&format!("stream_start args.sample_rate {reason}")),
        },
    };
    let (backend, sources) = match target {
        Ok(target) => target,
        Err(reason) => return ControlResult::error(ControlErrorCode::NotFound, reason),
    };
    let from_tag = sources
        .first()
        .map(|source| source.from_tag.clone())
        .unwrap_or_default();
    let ws_uri = match stream_uri(template, recording_call_id, &from_tag, (None, None)) {
        Ok(ws_uri) => ws_uri,
        Err(result) => return result,
    };
    let attached = match sources.as_slice() {
        [only] => {
            backend
                .attach_ws_tee(
                    &only.call_id,
                    &only.from_tag,
                    &ws_uri,
                    direction,
                    channels,
                    sample_rate,
                )
                .await
        }
        several => {
            backend
                .attach_ws_tee_sources(several, &ws_uri, direction, channels, sample_rate)
                .await
        }
    };
    match attached {
        Ok(()) => ControlResult::Ok(
            serde_json::json!({ "channel": channel.channel_id, "state": "streaming", "sources": sources.len() }),
        ),
        Err(error) => media_error(error),
    }
}

/// `stream_stop` on a recording session: detach its tee. Idempotent, as a
/// call's is.
async fn recording_stream_stop(
    channel: &ChannelRef,
    recording_call_id: &str,
    args: &serde_json::Value,
) -> ControlResult {
    recording_stream_stop_on(
        channel,
        args,
        crate::dispatcher::srs::srs_media_target(recording_call_id),
    )
    .await
}

/// [`recording_stream_stop`] on a target already resolved.
pub(crate) async fn recording_stream_stop_on(
    channel: &ChannelRef,
    args: &serde_json::Value,
    target: Result<crate::dispatcher::srs::SrsMediaTarget, &'static str>,
) -> ControlResult {
    if !matches!(
        args.get("mode").and_then(|value| value.as_str()),
        None | Some("tee")
    ) {
        return ControlResult::error(
            ControlErrorCode::BadRequest,
            "a recording session is only ever streamed as a tee (mode tee)",
        );
    }
    if args.get("stream_id").is_some_and(|value| !value.is_null()) {
        return ControlResult::error(
            ControlErrorCode::BadRequest,
            "a recording session carries one tee: args.stream_id does not apply",
        );
    }
    let (backend, sources) = match target {
        Ok(target) => target,
        Err(reason) => return ControlResult::error(ControlErrorCode::NotFound, reason),
    };
    // The tee is attached to the first source; detaching the others is a no-op.
    for source in &sources {
        if let Err(error) = backend
            .detach_ws_tee(&source.call_id, &source.from_tag)
            .await
        {
            return media_error(error);
        }
    }
    ControlResult::Ok(serde_json::json!({ "channel": channel.channel_id, "state": "detached" }))
}

/// `stream_start`'s `ws_uri` with its placeholders expanded for the channel's
/// call, the same way a profile's `ws_uri` / `ws_tee` and a script's
/// `attach_ws_tee` are: `{call_id}` is the channel's SIP Call-ID, `{from_tag}`
/// the tag the engine keyed the leg on, `{from_user}` / `{to_user}` the user
/// parts of the call's stored INVITE. A template that cannot be expanded is
/// `bad_request`, never handed to the engine with a placeholder still in it.
pub(super) fn stream_uri(
    template: &str,
    sip_call_id: &str,
    from_tag: &str,
    users: (Option<String>, Option<String>),
) -> Result<String, ControlResult> {
    let (from_user, to_user) = users;
    crate::rtpengine::ws_uri::expand_ws_uri(
        template,
        &crate::rtpengine::ws_uri::WsUriContext {
            call_id: sip_call_id,
            from_tag,
            from_user: from_user.as_deref(),
            to_user: to_user.as_deref(),
        },
    )
    .map_err(|error| {
        ControlResult::error(
            ControlErrorCode::BadRequest,
            format!("stream_start {error}"),
        )
    })
}

/// [`stream_uri`] for `channel`'s call, the dialog's user parts read off the
/// INVITE its call actor stored.
fn channel_stream_uri(
    channel: &ChannelRef,
    template: &str,
    from_tag: &str,
) -> Result<String, ControlResult> {
    let users = super::call::stored_invite(&channel.call_actor_id)
        .and_then(|invite| {
            invite
                .lock()
                .ok()
                .map(|invite| crate::rtpengine::ws_uri::dialog_users(&invite))
        })
        .unwrap_or((None, None));
    stream_uri(template, &channel.sip_call_id, from_tag, users)
}

/// `stream_stop` — detach the WebSocket audio tee (idempotent on siphon-rtp;
/// `unsupported_verb` on the other backends, same reason as `stream_start`).
pub(super) async fn stream_stop(channel: &ChannelRef, args: &serde_json::Value) -> ControlResult {
    let mode = match parse_stream_mode(args.get("mode"), "stream_stop") {
        Ok(mode) => mode,
        Err(result) => return result,
    };
    let stream_id = match super::tee_stream::parse_stream_id(args, "stream_stop", mode) {
        Ok(stream_id) => stream_id,
        Err(result) => return result,
    };
    let (backend, call_id, from_tag) = match media_target(channel) {
        Ok(target) => target,
        Err(result) => return result,
    };
    // A tee detach is idempotent; a bridge detach is not, and the engine
    // refuses one where there is no relay to return the call to (a
    // `ws_uri`-negotiated bridge, or a single-leg takeover). That refusal is
    // surfaced rather than smoothed into an ok, because the alternative is a
    // live call with no audio path at all.
    let outcome = match mode {
        // The named tee, or the default one; every other tee keeps running.
        StreamMode::Tee => {
            return super::tee_stream::detach_tee(
                &backend,
                &call_id,
                &from_tag,
                channel,
                stream_id.as_deref(),
            )
            .await
        }
        // A joined bot is ended the way a takeover is: the parties go back
        // to talking only to each other.
        StreamMode::Bridge | StreamMode::Join => {
            backend.detach_ws_bridge(&call_id, &from_tag).await
        }
        // Idempotent like a tee's, and its own reply: the engine's refusal
        // carries a token a controller branches on.
        StreamMode::Split => {
            return super::split::detach_split(&backend, &call_id, &from_tag, channel).await
        }
    };
    match outcome {
        Ok(()) => {
            match mode {
                StreamMode::Bridge | StreamMode::Join => {
                    crate::dispatcher::b2bua_media_set_ws_bridge_attached(
                        &channel.sip_call_id,
                        false,
                    )
                }
                // Answered above, each with its own reply.
                StreamMode::Tee | StreamMode::Split => {}
            }
            ControlResult::Ok(
                serde_json::json!({ "channel": channel.channel_id, "state": "detached" }),
            )
        }
        Err(error) => media_error(error),
    }
}
