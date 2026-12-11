//! Media-control backend abstraction.
//!
//! siphon can drive one of three media engines, all behind the same media-control
//! verbs:
//! - the legacy rtpengine NG/bencode-over-UDP engine ([`RtpEngineSet`]),
//! - the native `siphon-rtp` JSON-over-TCP engine ([`SiphonRtpClientSet`]),
//! - the classic `rtpproxy` text-over-UDP relay ([`RtpProxyClientSet`]) — for
//!   migrating an existing OpenSIPS/Kamailio/Sippy deployment to siphon while
//!   keeping its in-place rtpproxy.
//!
//! This enum is a thin dispatcher so the dispatcher and the Python `rtpengine`
//! namespace call one type regardless of which is configured (`media.backend`).
//!
//! Enum dispatch (rather than `Arc<dyn Trait>`) keeps the methods as plain
//! `async fn` with no `async-trait` dependency.  Every method mirrors
//! [`RtpEngineSet`]'s signature verbatim so all existing call sites compile
//! unchanged when the field type is swapped.  rtpproxy only allocates relay
//! ports, so the rtpengine-only verbs (prompts, DTMF, gating, SIPREC/MPTY)
//! return a clear [`RtpEngineError::EngineError`] on that backend.

use std::net::SocketAddr;
use std::sync::Arc;

use tracing::{debug, info, warn};

use super::client::{PlayMediaSource, RtpEngineSet};
use super::error::RtpEngineError;
use super::events::RecordingRequest;
use super::profile::{NgFlags, WsTeeDirection};
use super::rtpproxy::RtpProxyClientSet;
use super::siphon_rtp::{PlayMediaOutcome, SiphonRtpClientSet};
// The X3 target-leg selector is the engine contract's own type; re-deriving a
// local twin would only add a conversion that could be wrong.
pub use siphon_rtp_proto::X3TargetLeg;

mod app_client;
mod conference;
mod release;
pub use conference::{
    dtmf_label, role_label, AdoptedSeat, BridgeDirection, ConferenceDtmf, ConferenceRole,
    ConferenceSeat,
};
mod scoped;
pub use scoped::{engine_call_id, split_engine_call_id, split_event_scope, ScopedLeg};

/// The configured media-control backend.
pub enum MediaBackend {
    /// rtpengine NG protocol (bencode over UDP) — the default.
    RtpEngine(Arc<RtpEngineSet>),
    /// Native `siphon-rtp` control protocol (JSON over TCP), one or more instances.
    SiphonRtp(Arc<SiphonRtpClientSet>),
    /// Classic `rtpproxy` control protocol (text over UDP), one or more instances.
    RtpProxy(Arc<RtpProxyClientSet>),
}

/// Legs with a playback siphon started and has not seen end, keyed
/// `(engine call-id, leg tag)`, each with the `play_id` of every playback on it
/// (`None` for an engine that assigns none). Read through
/// [`MediaBackend::playback_started`]; written only by `play_media` /
/// `stop_media` / `delete` below and by [`MediaBackend::playback_finished`], so
/// every path that ends a session also drops its entry and the map cannot
/// outgrow the calls it describes.
static ACTIVE_PLAYBACKS: std::sync::LazyLock<PlaybackRecords> =
    std::sync::LazyLock::new(dashmap::DashMap::new);

/// `(engine call-id, leg tag)` → the `play_id` of each playback on that leg.
type PlaybackRecords = dashmap::DashMap<(String, String), Vec<Option<u64>>>;

/// Recordings siphon started and has not seen finish, by `recording_id`.
///
/// Kept for one question the engine cannot answer: *why* a recording's session
/// ended. The engine reports `call_ended` whenever a session goes, and a bridge
/// retires sessions on calls that are very much alive — so siphon notes, here,
/// the sessions it retired itself. An entry leaves when the engine reports the
/// recording finished; one whose session was deleted and whose report never
/// came (an engine that went away) is dropped by the next `record_start` once
/// [`RECORDING_REPORT_GRACE`] has passed, so the map cannot outgrow its calls.
static ACTIVE_RECORDINGS: std::sync::LazyLock<dashmap::DashMap<String, RecordingTrack>> =
    std::sync::LazyLock::new(dashmap::DashMap::new);

/// How long a recording's finish report is waited for after its session went.
const RECORDING_REPORT_GRACE: std::time::Duration = std::time::Duration::from_secs(60);

/// What siphon knows about a recording it started.
struct RecordingTrack {
    /// The engine call-id the recording is on.
    call_id: String,
    /// siphon retired that session itself, to form a bridge.
    retired_for_bridge: bool,
    /// When the session was deleted, from which the finish report is awaited.
    session_ended: Option<std::time::Instant>,
    /// Calls added to the recording (`record_add_source`) and still on it:
    /// each source's engine call-id, and whether siphon retired that call's
    /// session itself to form a bridge. Dropped with the recording.
    sources: Vec<(String, bool)>,
}

impl MediaBackend {
    /// Whether siphon started a playback on this leg and has not seen it end.
    ///
    /// For a caller that only needs the *guarantee* that nothing is playing —
    /// the bridge, before it re-points a leg's media — so it can skip a stop
    /// that would otherwise be the engine answering "this call has no active
    /// media playback". The engine counts that answer in
    /// `control_errors_total`, a counter operators alert on; a verb that bumps
    /// it every time it runs on an idle leg trains them to ignore it. And for a
    /// bridge dial's ringback, which must not talk over a prompt.
    ///
    /// Conservative in one direction only. The entry is written before the
    /// caller sees its `play_media` return, so this never says "nothing is
    /// playing" while something is. It can say the opposite: a playback on an
    /// engine that reports no end (rtpengine, rtpproxy) keeps its entry until a
    /// stop or the session's delete, and so does one whose end event raced its
    /// own accept. The cost is one redundant stop — the safe direction.
    pub fn playback_started(call_id: &str, from_tag: &str) -> bool {
        ACTIVE_PLAYBACKS.contains_key(&(call_id.to_string(), from_tag.to_string()))
    }

    /// The engine reported that playback `play_id` on this leg ended — played
    /// out, stopped, superseded or failed. The leg stops counting as playing
    /// once nothing else siphon started on it is left.
    pub fn playback_finished(call_id: &str, from_tag: &str, play_id: u64) {
        let key = (call_id.to_string(), from_tag.to_string());
        if let Some(mut plays) = ACTIVE_PLAYBACKS.get_mut(&key) {
            plays.retain(|play| *play != Some(play_id));
        }
        ACTIVE_PLAYBACKS.remove_if(&key, |_, plays| plays.is_empty());
    }

    /// The engine session `call_id` is about to be deleted because a bridge
    /// replaced it, on a call that goes on: any recording on it ends for that
    /// reason, not because its call ended.
    pub fn session_retired_for_bridge(call_id: &str) {
        for mut recording in ACTIVE_RECORDINGS.iter_mut() {
            if recording.call_id == call_id {
                recording.retired_for_bridge = true;
            }
            for (source, retired) in &mut recording.sources {
                if source == call_id {
                    *retired = true;
                }
            }
        }
    }

    /// The engine took source `source_call_id` off recording `recording_id`.
    /// Returns whether siphon had retired that source's session itself to form
    /// a bridge, which the engine can only report as the source ending.
    pub fn recording_source_removed(recording_id: &str, source_call_id: &str) -> bool {
        let Some(mut recording) = ACTIVE_RECORDINGS.get_mut(recording_id) else {
            return false;
        };
        let position = recording
            .sources
            .iter()
            .position(|(source, _)| source == source_call_id);
        position.is_some_and(|position| recording.sources.remove(position).1)
    }

    /// Sources siphon added to `recording_id` and has not seen come off.
    #[cfg(test)]
    pub(crate) fn recording_sources_awaited(recording_id: &str) -> usize {
        ACTIVE_RECORDINGS
            .get(recording_id)
            .map_or(0, |recording| recording.sources.len())
    }

    /// The engine reported recording `recording_id` finished. Returns whether
    /// it was on a session siphon retired to form a bridge.
    pub fn recording_finished(recording_id: &str) -> bool {
        ACTIVE_RECORDINGS
            .remove(recording_id)
            .is_some_and(|(_, recording)| recording.retired_for_bridge)
    }

    /// Recordings siphon started on `call_id` whose finish has not been seen.
    #[cfg(test)]
    pub(crate) fn recordings_awaited_on(call_id: &str) -> usize {
        ACTIVE_RECORDINGS
            .iter()
            .filter(|recording| recording.call_id == call_id)
            .count()
    }

    /// Note a recording the engine accepted, and drop any whose session went
    /// longer ago than [`RECORDING_REPORT_GRACE`] with no finish reported.
    pub(crate) fn recording_started(recording_id: &str, call_id: &str, now: std::time::Instant) {
        ACTIVE_RECORDINGS.retain(|_, recording| {
            !recording
                .session_ended
                .is_some_and(|ended| now.duration_since(ended) >= RECORDING_REPORT_GRACE)
        });
        ACTIVE_RECORDINGS.insert(
            recording_id.to_string(),
            RecordingTrack {
                call_id: call_id.to_string(),
                retired_for_bridge: false,
                session_ended: None,
                sources: Vec::new(),
            },
        );
    }

    /// The session `call_id` is being deleted: its recordings' finish reports
    /// are awaited from now.
    fn recordings_session_ended(call_id: &str, now: std::time::Instant) {
        if ACTIVE_RECORDINGS.is_empty() {
            return;
        }
        for mut recording in ACTIVE_RECORDINGS.iter_mut() {
            if recording.call_id == call_id && recording.session_ended.is_none() {
                recording.session_ended = Some(now);
            }
        }
    }

    /// Which engine this is, as the `media.backend` config spells it.
    pub fn kind(&self) -> crate::config::MediaBackendKind {
        use crate::config::MediaBackendKind;
        match self {
            Self::RtpEngine(_) => MediaBackendKind::Rtpengine,
            Self::SiphonRtp(_) => MediaBackendKind::SiphonRtp,
            Self::RtpProxy(_) => MediaBackendKind::Rtpproxy,
        }
    }

    /// Which of `flags`' set fields this engine has no way to express.
    ///
    /// The same capability table [`crate::config::Config`] enforces at load
    /// time, applied to the *resolved* [`NgFlags`] of a call.  Config validation
    /// only sees operator-declared `media.profiles`; a built-in profile is
    /// registered whatever the backend, so a script naming one this engine
    /// cannot honour has to be caught here instead.
    pub fn unsupported_flags(&self, flags: &NgFlags) -> Vec<&'static str> {
        let mut unsupported = Vec::new();

        if !matches!(self, Self::SiphonRtp(_)) {
            if flags.ws_uri.is_some() {
                unsupported.push("ws_uri");
            }
            if flags.ws_vad {
                unsupported.push("ws_vad");
            }
            if flags.ws_barge_in {
                unsupported.push("ws_barge_in");
            }
            if flags.ws_vad_threshold.is_some() {
                unsupported.push("ws_vad_threshold");
            }
            if flags.ws_vad_hangover_ms.is_some() {
                unsupported.push("ws_vad_hangover_ms");
            }
            if flags.noise_suppression {
                unsupported.push("noise_suppression");
            }
            if flags.echo_cancellation {
                unsupported.push("echo_cancellation");
            }
        }

        if matches!(self, Self::RtpProxy(_)) {
            if flags.carry_received_from || flags.received_from.is_some() {
                unsupported.push("received_from");
            }
            if !flags.rtcp_mux.is_empty() {
                unsupported.push("rtcp_mux");
            }
        }

        unsupported
    }

    /// Send an `offer`, returning the rewritten SDP.
    pub async fn offer(
        &self,
        call_id: &str,
        from_tag: &str,
        sdp: &[u8],
        flags: &NgFlags,
    ) -> Result<Vec<u8>, RtpEngineError> {
        match self {
            Self::RtpEngine(set) => set.offer(call_id, from_tag, sdp, flags).await,
            Self::SiphonRtp(client) => client.offer(call_id, from_tag, sdp, flags).await,
            Self::RtpProxy(client) => client.offer(call_id, from_tag, sdp, flags).await,
        }
    }

    /// Send an `answer`, returning the rewritten SDP.
    pub async fn answer(
        &self,
        call_id: &str,
        from_tag: &str,
        to_tag: &str,
        sdp: &[u8],
        flags: &NgFlags,
    ) -> Result<Vec<u8>, RtpEngineError> {
        match self {
            Self::RtpEngine(set) => set.answer(call_id, from_tag, to_tag, sdp, flags).await,
            Self::SiphonRtp(client) => client.answer(call_id, from_tag, to_tag, sdp, flags).await,
            Self::RtpProxy(client) => client.answer(call_id, from_tag, to_tag, sdp, flags).await,
        }
    }

    /// Tear down a media session.
    pub async fn delete(&self, call_id: &str, from_tag: &str) -> Result<(), RtpEngineError> {
        // Unconditional, and before the engine round trip: the session is going
        // away either way, and a playback record that outlived its call would
        // be the one way `ACTIVE_PLAYBACKS` could grow without bound.
        ACTIVE_PLAYBACKS.remove(&(call_id.to_string(), from_tag.to_string()));
        Self::recordings_session_ended(call_id, std::time::Instant::now());
        // A call whose leg sits in a room is still the engine's call: its
        // delete below takes the seat out with it.
        self.seated_call_deleted(call_id);
        // A seated call's media is its seat, which no engine call holds.
        if let Some((left, holds_call)) = self.leave_seat_of(call_id).await {
            if !holds_call {
                return left;
            }
            if let Err(error) = left {
                warn!(%call_id, %error, "conference seat not freed; deleting the call's own media session");
            }
        }
        match self {
            Self::RtpEngine(set) => set.delete(call_id, from_tag).await,
            Self::SiphonRtp(client) => client.delete(call_id, from_tag).await,
            Self::RtpProxy(client) => client.delete(call_id, from_tag).await,
        }
    }

    /// Tear down a whole call by id, for one recovered from [`Self::list`]
    /// whose tags are no longer known.
    pub async fn delete_call(&self, call_id: &str) -> Result<(), RtpEngineError> {
        self.seated_call_deleted(call_id);
        match self {
            Self::RtpEngine(set) => set.delete_call(call_id).await,
            Self::SiphonRtp(client) => client.delete_call(call_id).await,
            Self::RtpProxy(_) => Err(RtpEngineError::Protocol(
                "the rtpproxy control protocol cannot delete a call without its tags".to_string(),
            )),
        }
    }

    /// Every live call-id the backend reports, for the startup orphan reap.
    ///
    /// **Scoping differs by backend, and it decides how dangerous the answer
    /// is.** The native siphon-rtp path is owner-scoped: the engine returns
    /// only the calls this control identity created, so acting on the result
    /// cannot touch another node's call. rtpengine's `list` has no such notion
    /// and answers with every call on the engine, another node's included —
    /// which is why anything that deletes from this result is opt-in
    /// (`media.reap_orphans_at_startup`) and documented at that knob.
    ///
    /// rtpproxy has no enumeration command at all, so it reports that rather
    /// than an empty list: "nothing is live" and "I cannot tell you" are
    /// different answers, and a reap must not read the second as the first and
    /// conclude there is nothing to keep.
    pub async fn list(&self, limit: Option<usize>) -> Result<Vec<String>, RtpEngineError> {
        match self {
            Self::RtpEngine(set) => set.list(limit).await,
            Self::SiphonRtp(client) => client.list().await,
            Self::RtpProxy(_) => Err(RtpEngineError::Protocol(
                "the rtpproxy control protocol has no way to enumerate live calls".to_string(),
            )),
        }
    }

    /// Inject an audio prompt; returns the engine-reported duration in ms.
    ///
    /// `wait` (native siphon-rtp backend only) blocks until the prompt finishes
    /// (`Event::PlayFinished`), so a script can sequence a following action after
    /// it. The rtpengine / rtpproxy backends have no completion event, so they
    /// ignore `wait` and return on accept (fire-and-forget) as before.
    #[allow(clippy::too_many_arguments)]
    pub async fn play_media(
        &self,
        call_id: &str,
        from_tag: &str,
        source: &PlayMediaSource,
        repeat_times: Option<siphon_rtp_proto::PlayRepeat>,
        start_pos_ms: Option<u64>,
        duration_ms: Option<u64>,
        to_tag: Option<&str>,
        overlay: bool,
        gain_decibels: Option<i32>,
        wait: bool,
    ) -> Result<PlayMediaOutcome, RtpEngineError> {
        let outcome = self
            .play_media_inner(
                call_id,
                from_tag,
                source,
                repeat_times,
                start_pos_ms,
                duration_ms,
                to_tag,
                overlay,
                gain_decibels,
                wait,
            )
            .await;
        if let Ok(accepted) = &outcome {
            let mut plays = ACTIVE_PLAYBACKS
                .entry((scoped::leg_key(call_id).into_owned(), from_tag.to_string()))
                .or_default();
            // A playback that is not an overlay supersedes whatever the leg was
            // playing, so it is the only one left.
            if !overlay {
                plays.clear();
            }
            plays.push(accepted.play_id);
        }
        outcome
    }

    /// Start recording the call's decoded audio, returning the engine's
    /// `recording_id`.
    ///
    /// Native backend only. rtpengine's `start recording` writes a pcap of the
    /// wire and has no id to stop or correlate by, and rtpproxy has no
    /// recording at all — so both refuse rather than produce an artefact that
    /// is not the one asked for. `li.record()` remains the SIPREC path, which
    /// is a different thing: a recording *server* gets its own leg.
    pub async fn start_recording(
        &self,
        call_id: &str,
        from_tag: &str,
        request: &RecordingRequest<'_>,
    ) -> Result<String, RtpEngineError> {
        match self {
            Self::SiphonRtp(set) => {
                let recording_id = set.start_recording(call_id, from_tag, request).await?;
                Self::recording_started(
                    &recording_id,
                    &scoped::leg_key(call_id),
                    std::time::Instant::now(),
                );
                Ok(recording_id)
            }
            Self::RtpEngine(_) => Err(RtpEngineError::Unsupported {
                operation: "record_start",
                backend: "rtpengine",
            }),
            Self::RtpProxy(_) => Err(RtpEngineError::Unsupported {
                operation: "record_start",
                backend: "rtpproxy",
            }),
        }
    }

    /// Sum another call into a running recording (`record_add_source`).
    /// siphon-rtp only: the other engines have no running recording to add to.
    pub async fn add_recording_source(
        &self,
        call_id: &str,
        from_tag: &str,
        request: &super::siphon_rtp::AddSourceRequest,
    ) -> Result<(), RtpEngineError> {
        match self {
            Self::SiphonRtp(set) => {
                // Tracked before the command goes out: the engine's events are
                // dispatched apart from its replies, so a bridge retiring the
                // source, or the source's removal, can be seen while the add is
                // still awaited, and must find the source to act on.
                if let Some(mut recording) = ACTIVE_RECORDINGS.get_mut(&request.recording_id) {
                    recording
                        .sources
                        .push((request.source_call_id.clone(), false));
                }
                let result = set.add_recording_source(call_id, from_tag, request).await;
                if result.is_err() {
                    Self::recording_source_removed(&request.recording_id, &request.source_call_id);
                }
                result
            }
            Self::RtpEngine(_) => Err(RtpEngineError::Unsupported {
                operation: "record_add_source",
                backend: "rtpengine",
            }),
            Self::RtpProxy(_) => Err(RtpEngineError::Unsupported {
                operation: "record_add_source",
                backend: "rtpproxy",
            }),
        }
    }

    /// Take a source off a running recording (`record_remove_source`); the
    /// recording goes on.
    pub async fn remove_recording_source(
        &self,
        call_id: &str,
        from_tag: &str,
        recording_id: &str,
        source_call_id: &str,
        source_from_tag: &str,
    ) -> Result<(), RtpEngineError> {
        match self {
            Self::SiphonRtp(set) => {
                set.remove_recording_source(
                    call_id,
                    from_tag,
                    recording_id,
                    source_call_id,
                    source_from_tag,
                )
                .await
            }
            Self::RtpEngine(_) => Err(RtpEngineError::Unsupported {
                operation: "record_remove_source",
                backend: "rtpengine",
            }),
            Self::RtpProxy(_) => Err(RtpEngineError::Unsupported {
                operation: "record_remove_source",
                backend: "rtpproxy",
            }),
        }
    }

    /// Stop one recording, or every recording on the call when `recording_id`
    /// is `None`.
    pub async fn stop_recording(
        &self,
        call_id: &str,
        from_tag: &str,
        recording_id: Option<&str>,
    ) -> Result<(), RtpEngineError> {
        match self {
            Self::SiphonRtp(set) => set.stop_recording(call_id, from_tag, recording_id).await,
            Self::RtpEngine(_) => Err(RtpEngineError::Unsupported {
                operation: "record_stop",
                backend: "rtpengine",
            }),
            Self::RtpProxy(_) => Err(RtpEngineError::Unsupported {
                operation: "record_stop",
                backend: "rtpproxy",
            }),
        }
    }

    /// The total play count for a backend whose protocol has no endless form.
    ///
    /// An endless play is refused rather than played once: a caller that asked
    /// for music until stopped and got one pass would hear silence afterwards
    /// with nothing to say why.
    fn finite_repeat(
        repeat_times: Option<siphon_rtp_proto::PlayRepeat>,
        backend: &'static str,
    ) -> Result<Option<u64>, RtpEngineError> {
        match repeat_times {
            None => Ok(None),
            Some(siphon_rtp_proto::PlayRepeat::Times(times)) => Ok(Some(times)),
            Some(siphon_rtp_proto::PlayRepeat::Forever) => Err(RtpEngineError::Unsupported {
                operation: "play_media(repeat=\"inf\")",
                backend,
            }),
        }
    }

    /// Wait until a recording [`Self::start_recording`] started has ended and
    /// its file is closed, at most `deadline`. `Ok(None)` when it had not.
    pub async fn wait_recording(
        &self,
        call_id: &str,
        recording_id: &str,
        deadline: std::time::Duration,
    ) -> Result<Option<crate::rtpengine::events::RecordingFinished>, RtpEngineError> {
        match self {
            Self::SiphonRtp(set) => Ok(set.wait_recording(call_id, recording_id, deadline).await),
            Self::RtpEngine(_) => Err(RtpEngineError::Unsupported {
                operation: "record_wait",
                backend: "rtpengine",
            }),
            Self::RtpProxy(_) => Err(RtpEngineError::Unsupported {
                operation: "record_wait",
                backend: "rtpproxy",
            }),
        }
    }

    /// Collect the digits keyed on a call until `limits` end the read. The
    /// digits taken are not also `@rtpengine.on_dtmf` events.
    pub async fn read_digits(
        &self,
        call_id: &str,
        limits: &crate::rtpengine::siphon_rtp::DigitReadLimits,
    ) -> Result<crate::rtpengine::siphon_rtp::DigitRead, RtpEngineError> {
        match self {
            Self::SiphonRtp(set) => Ok(set.read_digits(call_id, limits).await),
            Self::RtpEngine(_) => Err(RtpEngineError::Unsupported {
                operation: "read_digits",
                backend: "rtpengine",
            }),
            Self::RtpProxy(_) => Err(RtpEngineError::Unsupported {
                operation: "read_digits",
                backend: "rtpproxy",
            }),
        }
    }

    /// The backend dispatch behind [`Self::play_media`], split out so the
    /// playback bookkeeping wraps every arm rather than being repeated in each.
    #[allow(clippy::too_many_arguments)]
    async fn play_media_inner(
        &self,
        call_id: &str,
        from_tag: &str,
        source: &PlayMediaSource,
        repeat_times: Option<siphon_rtp_proto::PlayRepeat>,
        start_pos_ms: Option<u64>,
        duration_ms: Option<u64>,
        to_tag: Option<&str>,
        overlay: bool,
        gain_decibels: Option<i32>,
        wait: bool,
    ) -> Result<PlayMediaOutcome, RtpEngineError> {
        match self {
            Self::RtpEngine(set) => {
                if wait {
                    debug!(call_id, "play_media(wait=True) ignored on rtpengine backend (no completion event); returning on accept");
                }
                // Overlay mixing and per-play gain are native siphon-rtp
                // features with no NG equivalent. Refused rather than dropped:
                // an overlay silently downgraded to a supersede would cut the
                // party's live audio, and a dropped gain would play a music bed
                // at full level under a prompt.
                if overlay {
                    return Err(RtpEngineError::Unsupported {
                        operation: "play_media(overlay=True)",
                        backend: "rtpengine",
                    });
                }
                if gain_decibels.is_some() {
                    return Err(RtpEngineError::Unsupported {
                        operation: "play_media(gain_decibels=...)",
                        backend: "rtpengine",
                    });
                }
                let duration_ms = set
                    .play_media(
                        call_id,
                        from_tag,
                        source,
                        Self::finite_repeat(repeat_times, "rtpengine")?,
                        start_pos_ms,
                        duration_ms,
                        to_tag,
                    )
                    .await?;
                // No play_id: the NG protocol has no handle on a playback, which
                // is why set_play_gain and a targeted stop are siphon-rtp only.
                Ok(PlayMediaOutcome {
                    play_id: None,
                    duration_ms,
                })
            }
            Self::SiphonRtp(client) => {
                client
                    .play_media(
                        call_id,
                        from_tag,
                        source,
                        repeat_times,
                        start_pos_ms,
                        duration_ms,
                        to_tag,
                        overlay,
                        gain_decibels,
                        wait,
                    )
                    .await
            }
            Self::RtpProxy(client) => {
                if wait {
                    debug!(call_id, "play_media(wait=True) ignored on rtpproxy backend (no completion event); returning on accept");
                }
                let duration_ms = client
                    .play_media(
                        call_id,
                        from_tag,
                        source,
                        Self::finite_repeat(repeat_times, "rtpproxy")?,
                        start_pos_ms,
                        duration_ms,
                        to_tag,
                    )
                    .await?;
                Ok(PlayMediaOutcome {
                    play_id: None,
                    duration_ms,
                })
            }
        }
    }

    /// Stop prompt playback on the monologue selected by `from_tag`.
    ///
    /// `play_id` targets one playback (an individual overlay slot); `None` stops
    /// everything on the leg.  Only the native backend can address a single
    /// playback — the others have no handle, so a `play_id` there is refused
    /// rather than widened into "stop everything", which would silently kill
    /// playbacks the script meant to keep running.
    pub async fn stop_media(
        &self,
        call_id: &str,
        from_tag: &str,
        play_id: Option<u64>,
    ) -> Result<(), RtpEngineError> {
        let outcome = match self {
            Self::RtpEngine(set) => {
                if play_id.is_some() {
                    return Err(RtpEngineError::Unsupported {
                        operation: "stop_media(play_id=...)",
                        backend: "rtpengine",
                    });
                }
                set.stop_media(call_id, from_tag).await
            }
            Self::SiphonRtp(client) => client.stop_media(call_id, from_tag, play_id).await,
            Self::RtpProxy(client) => {
                if play_id.is_some() {
                    return Err(RtpEngineError::Unsupported {
                        operation: "stop_media(play_id=...)",
                        backend: "rtpproxy",
                    });
                }
                client.stop_media(call_id, from_tag).await
            }
        };
        // A blanket stop ends everything on the leg, so the leg is no longer
        // playing. A targeted one (`play_id`) ends that playback alone and
        // leaves whatever else is running on the record.
        if outcome.is_ok() {
            match play_id {
                None => {
                    ACTIVE_PLAYBACKS
                        .remove(&(scoped::leg_key(call_id).into_owned(), from_tag.to_string()));
                }
                Some(play_id) => {
                    Self::playback_finished(&scoped::leg_key(call_id), from_tag, play_id)
                }
            }
        }
        outcome
    }

    /// Retune a running playback's gain — how a controller ducks a music bed
    /// under a prompt and lifts it again afterwards.
    ///
    /// Native `siphon-rtp` only: the NG and rtpproxy protocols have no handle on
    /// an individual playback, so there is nothing to address.
    pub async fn set_play_gain(
        &self,
        call_id: &str,
        from_tag: &str,
        play_id: u64,
        gain_decibels: i32,
        to_tag: Option<&str>,
    ) -> Result<(), RtpEngineError> {
        match self {
            Self::SiphonRtp(client) => {
                client
                    .set_play_gain(call_id, from_tag, play_id, gain_decibels, to_tag)
                    .await
            }
            Self::RtpEngine(_) => Err(RtpEngineError::Unsupported {
                operation: "set_play_gain",
                backend: "rtpengine",
            }),
            Self::RtpProxy(_) => Err(RtpEngineError::Unsupported {
                operation: "set_play_gain",
                backend: "rtpproxy",
            }),
        }
    }

    /// Inject DTMF (RFC 4733) toward a leg.
    #[allow(clippy::too_many_arguments)]
    pub async fn play_dtmf(
        &self,
        call_id: &str,
        from_tag: &str,
        code: &str,
        duration_ms: Option<u64>,
        volume_dbm0: Option<i64>,
        pause_ms: Option<u64>,
        to_tag: Option<&str>,
    ) -> Result<(), RtpEngineError> {
        match self {
            Self::RtpEngine(set) => {
                set.play_dtmf(
                    call_id,
                    from_tag,
                    code,
                    duration_ms,
                    volume_dbm0,
                    pause_ms,
                    to_tag,
                )
                .await
            }
            Self::SiphonRtp(client) => {
                client
                    .play_dtmf(
                        call_id,
                        from_tag,
                        code,
                        duration_ms,
                        volume_dbm0,
                        pause_ms,
                        to_tag,
                    )
                    .await
            }
            Self::RtpProxy(client) => {
                client
                    .play_dtmf(
                        call_id,
                        from_tag,
                        code,
                        duration_ms,
                        volume_dbm0,
                        pause_ms,
                        to_tag,
                    )
                    .await
            }
        }
    }

    /// Replace the selected monologue's outgoing audio with silence.
    pub async fn silence_media(&self, call_id: &str, from_tag: &str) -> Result<(), RtpEngineError> {
        match self {
            Self::RtpEngine(set) => set.silence_media(call_id, from_tag).await,
            Self::SiphonRtp(client) => client.silence_media(call_id, from_tag).await,
            Self::RtpProxy(client) => client.silence_media(call_id, from_tag).await,
        }
    }

    /// Resume forwarding audio after a `silence_media`.
    pub async fn unsilence_media(
        &self,
        call_id: &str,
        from_tag: &str,
    ) -> Result<(), RtpEngineError> {
        match self {
            Self::RtpEngine(set) => set.unsilence_media(call_id, from_tag).await,
            Self::SiphonRtp(client) => client.unsilence_media(call_id, from_tag).await,
            Self::RtpProxy(client) => client.unsilence_media(call_id, from_tag).await,
        }
    }

    /// Echo-test mode — reflect a leg's ingress audio back to itself (single-leg
    /// IVR echo). Native `siphon-rtp` backend only: rtpengine and rtpproxy have
    /// no echo verb, so those backends reject rather than silently no-op.
    pub async fn echo(
        &self,
        call_id: &str,
        from_tag: &str,
        enabled: bool,
    ) -> Result<(), RtpEngineError> {
        match self {
            Self::SiphonRtp(client) => client.echo(call_id, from_tag, enabled).await,
            Self::RtpEngine(_) | Self::RtpProxy(_) => Err(RtpEngineError::Protocol(
                "echo is only supported by the native siphon-rtp backend".to_string(),
            )),
        }
    }

    /// Single-leg UAS answer — synthesise an RFC 3264 answer for the offerer's
    /// SDP with the media engine as the far side (IVR / echo / announcement).
    /// Returns the answer SDP.  Native `siphon-rtp` backend only: rtpengine and
    /// rtpproxy have no answer-local verb, so those backends reject rather than
    /// silently no-op.
    pub async fn answer_local(
        &self,
        call_id: &str,
        from_tag: &str,
        offer_sdp: &str,
        flags: &NgFlags,
    ) -> Result<String, RtpEngineError> {
        match self {
            Self::SiphonRtp(client) => {
                client
                    .answer_local(call_id, from_tag, offer_sdp, flags)
                    .await
            }
            Self::RtpEngine(_) | Self::RtpProxy(_) => Err(RtpEngineError::Protocol(
                "answer_local is only supported by the native siphon-rtp backend".to_string(),
            )),
        }
    }

    /// Single-leg UAS **offer**: the engine's own SDP offer for a call whose
    /// INVITE carried no SDP (RFC 3261 §13.2.1), to go in the 2xx. The caller's
    /// answer, from its ACK, completes it through
    /// [`Self::complete_offer_local`]. Native `siphon-rtp` backend only, and
    /// only an engine that lists `offer_local` in its `node_info` features.
    pub async fn offer_local(
        &self,
        call_id: &str,
        from_tag: &str,
        flags: &NgFlags,
    ) -> Result<String, RtpEngineError> {
        match self {
            Self::SiphonRtp(client) => client.offer_local(call_id, from_tag, flags).await,
            Self::RtpEngine(_) | Self::RtpProxy(_) => Err(RtpEngineError::Protocol(
                "offer_local is only supported by the native siphon-rtp backend".to_string(),
            )),
        }
    }

    /// Complete an [`Self::offer_local`] with the caller's answer: `from_tag`
    /// is the caller's tag and `to_tag` the one the 2xx carried. A refused
    /// answer leaves the engine call pending, so the caller of this deletes it.
    pub async fn complete_offer_local(
        &self,
        call_id: &str,
        from_tag: &str,
        to_tag: &str,
        sdp: &[u8],
        flags: &NgFlags,
    ) -> Result<(), RtpEngineError> {
        match self {
            Self::SiphonRtp(client) => {
                client
                    .complete_offer_local(call_id, from_tag, to_tag, sdp, flags)
                    .await
            }
            Self::RtpEngine(_) | Self::RtpProxy(_) => Err(RtpEngineError::Protocol(
                "offer_local is only supported by the native siphon-rtp backend".to_string(),
            )),
        }
    }

    /// Grow a call the engine answered itself (`answer_local`) into a relay
    /// toward a far party: the engine binds a far leg behind the caller's
    /// answer and returns the SDP offer for it. The callee's SDP then completes
    /// it through [`Self::answer`], which returns the caller's original answer.
    /// Native `siphon-rtp` backend only, like `answer_local`.
    pub async fn offer_far(
        &self,
        call_id: &str,
        from_tag: &str,
        flags: &NgFlags,
    ) -> Result<Vec<u8>, RtpEngineError> {
        match self {
            Self::SiphonRtp(client) => client.offer_far(call_id, from_tag, flags).await,
            Self::RtpEngine(_) | Self::RtpProxy(_) => Err(RtpEngineError::Protocol(
                "offer_far is only supported by the native siphon-rtp backend".to_string(),
            )),
        }
    }

    /// Drop the far leg [`Self::offer_far`] grew, keeping the call on the
    /// engine's own pipeline for another prompt or another dial.
    pub async fn delete_far_leg(
        &self,
        call_id: &str,
        from_tag: &str,
        to_tag: &str,
    ) -> Result<(), RtpEngineError> {
        match self {
            Self::SiphonRtp(client) => client.delete_far_leg(call_id, from_tag, to_tag).await,
            Self::RtpEngine(_) | Self::RtpProxy(_) => Err(RtpEngineError::Protocol(
                "offer_far is only supported by the native siphon-rtp backend".to_string(),
            )),
        }
    }

    /// Drop the selected monologue's outgoing packets entirely.
    pub async fn block_media(&self, call_id: &str, from_tag: &str) -> Result<(), RtpEngineError> {
        match self {
            Self::RtpEngine(set) => set.block_media(call_id, from_tag).await,
            Self::SiphonRtp(client) => client.block_media(call_id, from_tag).await,
            Self::RtpProxy(client) => client.block_media(call_id, from_tag).await,
        }
    }

    /// Resume forwarding after a `block_media`.
    pub async fn unblock_media(&self, call_id: &str, from_tag: &str) -> Result<(), RtpEngineError> {
        match self {
            Self::RtpEngine(set) => set.unblock_media(call_id, from_tag).await,
            Self::SiphonRtp(client) => client.unblock_media(call_id, from_tag).await,
            Self::RtpProxy(client) => client.unblock_media(call_id, from_tag).await,
        }
    }

    /// Create a media subscription, returning the subscriber SDP.
    pub async fn subscribe_request(
        &self,
        call_id: &str,
        from_tag: &str,
        to_tag: &str,
        sdp: Option<&[u8]>,
        flags: &NgFlags,
    ) -> Result<Vec<u8>, RtpEngineError> {
        match self {
            Self::RtpEngine(set) => {
                set.subscribe_request(call_id, from_tag, to_tag, sdp, flags)
                    .await
            }
            Self::SiphonRtp(client) => {
                client
                    .subscribe_request(call_id, from_tag, to_tag, sdp, flags)
                    .await
            }
            Self::RtpProxy(client) => {
                client
                    .subscribe_request(call_id, from_tag, to_tag, sdp, flags)
                    .await
            }
        }
    }

    /// SIPREC-mode subscription over both call directions; returns `(sdp, to_tag)`.
    pub async fn subscribe_request_siprec(
        &self,
        call_id: &str,
        from_tags: &[&str],
        profile_flags: Option<&NgFlags>,
    ) -> Result<(Vec<u8>, String), RtpEngineError> {
        match self {
            Self::RtpEngine(set) => {
                set.subscribe_request_siprec(call_id, from_tags, profile_flags)
                    .await
            }
            Self::SiphonRtp(client) => {
                client
                    .subscribe_request_siprec(call_id, from_tags, profile_flags)
                    .await
            }
            Self::RtpProxy(client) => {
                client
                    .subscribe_request_siprec(call_id, from_tags, profile_flags)
                    .await
            }
        }
    }

    /// Renegotiate a **live** call on the ports it already holds — what a SIP
    /// re-INVITE or UPDATE maps to.
    ///
    /// The backends differ in what a repeated offer means, which is the whole
    /// reason this verb exists:
    ///
    /// * **rtpengine / rtpproxy** — a repeat `offer` on a live call-id *is* a
    ///   re-offer.  That is how `rtpengine_manage()` has always done hold and
    ///   codec renegotiation, so these delegate to [`Self::offer`] and the wire
    ///   is byte-identical to before.  Not a degraded path: it is the native
    ///   semantics.
    /// * **siphon-rtp** — a repeat `offer` is a *replacement*: the engine frees
    ///   the old call and allocates fresh ports, which drops the WebSocket
    ///   bridge, any tee and any SIPREC subscription riding on it, and answers
    ///   with an address the peer was never told to expect.  So it gets the
    ///   dedicated `reoffer` command.
    pub async fn reoffer(
        &self,
        call_id: &str,
        from_tag: &str,
        sdp: &[u8],
        flags: &NgFlags,
    ) -> Result<Vec<u8>, RtpEngineError> {
        match self {
            Self::RtpEngine(set) => set.offer(call_id, from_tag, sdp, flags).await,
            Self::SiphonRtp(client) => client.reoffer(call_id, from_tag, sdp, flags).await,
            Self::RtpProxy(client) => client.offer(call_id, from_tag, sdp, flags).await,
        }
    }

    /// [`Self::reoffer`] for a party that was already told its ports and cannot
    /// be given others: the native engine's replacement of a call whose codec
    /// changed (new ports, attachments dropped) is refused as an error instead.
    /// The other backends re-offer as they always do.
    pub async fn reoffer_in_place(
        &self,
        call_id: &str,
        from_tag: &str,
        sdp: &[u8],
        flags: &NgFlags,
    ) -> Result<Vec<u8>, RtpEngineError> {
        match self {
            Self::SiphonRtp(client) => client.reoffer_in_place(call_id, from_tag, sdp, flags).await,
            _ => self.reoffer(call_id, from_tag, sdp, flags).await,
        }
    }

    /// Complete a subscription's SDP negotiation.
    pub async fn subscribe_answer(
        &self,
        call_id: &str,
        from_tag: &str,
        to_tag: &str,
        sdp: &[u8],
        flags: &NgFlags,
    ) -> Result<Vec<u8>, RtpEngineError> {
        match self {
            Self::RtpEngine(set) => {
                set.subscribe_answer(call_id, from_tag, to_tag, sdp, flags)
                    .await
            }
            Self::SiphonRtp(client) => {
                client
                    .subscribe_answer(call_id, from_tag, to_tag, sdp, flags)
                    .await
            }
            Self::RtpProxy(client) => {
                client
                    .subscribe_answer(call_id, from_tag, to_tag, sdp, flags)
                    .await
            }
        }
    }

    /// Tear down a subscription.
    pub async fn unsubscribe(
        &self,
        call_id: &str,
        from_tag: &str,
        to_tag: &str,
    ) -> Result<(), RtpEngineError> {
        match self {
            Self::RtpEngine(set) => set.unsubscribe(call_id, from_tag, to_tag).await,
            Self::SiphonRtp(client) => client.unsubscribe(call_id, from_tag, to_tag).await,
            Self::RtpProxy(client) => client.unsubscribe(call_id, from_tag, to_tag).await,
        }
    }

    /// Attach a WebSocket tee to a live call — stream a copy of its decoded
    /// audio to `ws_uri` while the call keeps relaying.
    ///
    /// A native `siphon-rtp` extension.  The rtpengine and rtpproxy backends
    /// return [`RtpEngineError::Unsupported`] rather than `Ok(())`: a hollow
    /// success would read as "the tee is attached" while nothing ever reaches
    /// the consumer.  The declarative twin (`ws_tee` on a media profile) is
    /// rejected at config load for the same reason.
    pub async fn attach_ws_tee(
        &self,
        call_id: &str,
        from_tag: &str,
        ws_uri: &str,
        direction: WsTeeDirection,
        channels: Option<u8>,
        sample_rate: Option<u32>,
    ) -> Result<(), RtpEngineError> {
        match self {
            Self::SiphonRtp(client) => {
                client
                    .attach_ws_tee(call_id, from_tag, ws_uri, direction, channels, sample_rate)
                    .await
            }
            Self::RtpEngine(_) => Err(RtpEngineError::Unsupported {
                operation: "attach_ws_tee",
                backend: "rtpengine",
            }),
            Self::RtpProxy(_) => Err(RtpEngineError::Unsupported {
                operation: "attach_ws_tee",
                backend: "rtpproxy",
            }),
        }
    }

    /// One WebSocket tee fed by several calls, one channel each in order
    /// (`sources[0]` the call it is attached to). `siphon-rtp` only.
    pub async fn attach_ws_tee_sources(
        &self,
        sources: &[crate::rtpengine::events::MediaSource],
        ws_uri: &str,
        direction: WsTeeDirection,
        channels: Option<u8>,
        sample_rate: Option<u32>,
    ) -> Result<(), RtpEngineError> {
        match self {
            Self::SiphonRtp(client) => {
                client
                    .attach_ws_tee_sources(sources, ws_uri, direction, channels, sample_rate)
                    .await
            }
            Self::RtpEngine(_) => Err(RtpEngineError::Unsupported {
                operation: "attach_ws_tee",
                backend: "rtpengine",
            }),
            Self::RtpProxy(_) => Err(RtpEngineError::Unsupported {
                operation: "attach_ws_tee",
                backend: "rtpproxy",
            }),
        }
    }

    /// Detach a call's WebSocket tee.  Idempotent on `siphon-rtp`; unsupported
    /// on the other backends for the same reason as [`Self::attach_ws_tee`].
    pub async fn detach_ws_tee(&self, call_id: &str, from_tag: &str) -> Result<(), RtpEngineError> {
        match self {
            Self::SiphonRtp(client) => client.detach_ws_tee(call_id, from_tag).await,
            Self::RtpEngine(_) => Err(RtpEngineError::Unsupported {
                operation: "detach_ws_tee",
                backend: "rtpengine",
            }),
            Self::RtpProxy(_) => Err(RtpEngineError::Unsupported {
                operation: "detach_ws_tee",
                backend: "rtpproxy",
            }),
        }
    }

    /// Attach a WebSocket **takeover** bridge to a live call, or re-point an
    /// existing one at a different server.
    ///
    /// A native `siphon-rtp` extension, refused rather than hollow-successful
    /// on the others for the same reason as [`Self::attach_ws_tee`], and with
    /// more riding on it: a bridge *replaces* the call's media path, so an
    /// `Ok(())` from a backend that cannot do it would read as "both parties
    /// are now talking to the media server" while they are in fact still
    /// relaying to each other.
    pub async fn attach_ws_bridge(
        &self,
        call_id: &str,
        from_tag: &str,
        ws_uri: &str,
        profile: Option<&NgFlags>,
    ) -> Result<(), RtpEngineError> {
        match self {
            Self::SiphonRtp(client) => {
                client
                    .attach_ws_bridge(call_id, from_tag, ws_uri, profile)
                    .await
            }
            Self::RtpEngine(_) => Err(RtpEngineError::Unsupported {
                operation: "attach_ws_bridge",
                backend: "rtpengine",
            }),
            Self::RtpProxy(_) => Err(RtpEngineError::Unsupported {
                operation: "attach_ws_bridge",
                backend: "rtpproxy",
            }),
        }
    }

    /// Detach a call's WebSocket takeover bridge, returning its media path to
    /// relaying.
    ///
    /// Not idempotent, unlike [`Self::detach_ws_tee`]: the engine refuses a
    /// detach where there is no relay to go back to (a `ws_uri`-negotiated
    /// bridge, or a single-leg takeover), because silently answering `Ok` would
    /// leave a live call with no audio path at all.  Unsupported on the other
    /// backends for the same reason as [`Self::attach_ws_bridge`].
    pub async fn detach_ws_bridge(
        &self,
        call_id: &str,
        from_tag: &str,
    ) -> Result<(), RtpEngineError> {
        match self {
            Self::SiphonRtp(client) => client.detach_ws_bridge(call_id, from_tag).await,
            Self::RtpEngine(_) => Err(RtpEngineError::Unsupported {
                operation: "detach_ws_bridge",
                backend: "rtpengine",
            }),
            Self::RtpProxy(_) => Err(RtpEngineError::Unsupported {
                operation: "detach_ws_bridge",
                backend: "rtpproxy",
            }),
        }
    }

    /// Stream both legs of an answered two-party call to one duplex stereo
    /// WebSocket and isolate the parties from each other.
    ///
    /// A native `siphon-rtp` extension, refused rather than hollow-successful
    /// on the others: a split *replaces* the call's direct path between the
    /// parties, so an `Ok(())` from a backend that cannot do it would read as
    /// "both parties are on the bot" while they still hear each other.
    pub async fn attach_ws_split(
        &self,
        call_id: &str,
        from_tag: &str,
        ws_uri: &str,
        sample_rate: Option<u32>,
        offerer_profile: Option<&NgFlags>,
        answerer_profile: Option<&NgFlags>,
    ) -> Result<(), RtpEngineError> {
        match self {
            Self::SiphonRtp(client) => {
                client
                    .attach_ws_split(
                        call_id,
                        from_tag,
                        ws_uri,
                        sample_rate,
                        offerer_profile,
                        answerer_profile,
                    )
                    .await
            }
            Self::RtpEngine(_) => Err(RtpEngineError::Unsupported {
                operation: "attach_ws_split",
                backend: "rtpengine",
            }),
            Self::RtpProxy(_) => Err(RtpEngineError::Unsupported {
                operation: "attach_ws_split",
                backend: "rtpproxy",
            }),
        }
    }

    /// End a call's split and put the direct path back, without a re-INVITE.
    /// Idempotent on siphon-rtp; unsupported on the other backends for the
    /// same reason as [`Self::attach_ws_split`].
    pub async fn detach_ws_split(
        &self,
        call_id: &str,
        from_tag: &str,
    ) -> Result<(), RtpEngineError> {
        match self {
            Self::SiphonRtp(client) => client.detach_ws_split(call_id, from_tag).await,
            Self::RtpEngine(_) => Err(RtpEngineError::Unsupported {
                operation: "detach_ws_split",
                backend: "rtpengine",
            }),
            Self::RtpProxy(_) => Err(RtpEngineError::Unsupported {
                operation: "detach_ws_split",
                backend: "rtpproxy",
            }),
        }
    }

    /// Begin ETSI TS 103 221-2 X3 content delivery for a call.
    ///
    /// Native `siphon-rtp` only, and refused rather than hollow-successful on
    /// the others. Content framing lives in the media engine, so rtpengine and
    /// rtpproxy cannot deliver X3 at all — an `Ok(())` here would read as "the
    /// warrant is being serviced" while no product ever reaches the agency,
    /// which is the worst available outcome for an intercept. The same refusal
    /// is applied earlier, at config load and at `ActivateTask`, so this is the
    /// last of three rather than the only one.
    pub async fn attach_x3(
        &self,
        call_id: &str,
        from_tag: &str,
        delivery: &str,
        xid: [u8; 16],
        correlation_id: u64,
        target_leg: X3TargetLeg,
    ) -> Result<(), RtpEngineError> {
        match self {
            Self::SiphonRtp(client) => {
                client
                    .attach_x3(call_id, from_tag, delivery, xid, correlation_id, target_leg)
                    .await
            }
            Self::RtpEngine(_) => Err(RtpEngineError::Unsupported {
                operation: "attach_x3",
                backend: "rtpengine",
            }),
            Self::RtpProxy(_) => Err(RtpEngineError::Unsupported {
                operation: "attach_x3",
                backend: "rtpproxy",
            }),
        }
    }

    /// Stop X3 content delivery. Idempotent on `siphon-rtp`; unsupported on the
    /// other backends for the same reason as [`Self::attach_x3`].
    pub async fn detach_x3(&self, call_id: &str, from_tag: &str) -> Result<(), RtpEngineError> {
        match self {
            Self::SiphonRtp(client) => client.detach_x3(call_id, from_tag).await,
            Self::RtpEngine(_) => Err(RtpEngineError::Unsupported {
                operation: "detach_x3",
                backend: "rtpengine",
            }),
            Self::RtpProxy(_) => Err(RtpEngineError::Unsupported {
                operation: "detach_x3",
                backend: "rtpproxy",
            }),
        }
    }

    /// Stop one content delivery of a call and leave its others: the one
    /// attached with this warrant, delivery address and Correlation ID. For
    /// a `siphon-rtp` that lists `x3_multi_delivery`.
    pub async fn detach_x3_delivery(
        &self,
        call_id: &str,
        from_tag: &str,
        delivery: &super::events::X3Delivery,
    ) -> Result<(), RtpEngineError> {
        match self {
            Self::SiphonRtp(client) => client.detach_x3_delivery(call_id, from_tag, delivery).await,
            Self::RtpEngine(_) => Err(RtpEngineError::Unsupported {
                operation: "detach_x3",
                backend: "rtpengine",
            }),
            Self::RtpProxy(_) => Err(RtpEngineError::Unsupported {
                operation: "detach_x3",
                backend: "rtpproxy",
            }),
        }
    }

    /// Liveness check.
    pub async fn ping(&self) -> Result<(), RtpEngineError> {
        match self {
            Self::RtpEngine(set) => set.ping().await,
            Self::SiphonRtp(client) => client.ping().await,
            Self::RtpProxy(client) => client.ping().await,
        }
    }

    /// Per-instance health probe: `(address, healthy)` tuples.
    pub async fn health_check(&self) -> Vec<(SocketAddr, bool)> {
        match self {
            Self::RtpEngine(set) => set.health_check().await,
            Self::SiphonRtp(client) => client.health_check().await,
            Self::RtpProxy(client) => client.health_check().await,
        }
    }

    /// Number of active media sessions tracked by the backend.
    pub fn active_sessions(&self) -> usize {
        match self {
            Self::RtpEngine(set) => set.active_sessions(),
            Self::SiphonRtp(client) => client.active_sessions(),
            Self::RtpProxy(client) => client.active_sessions(),
        }
    }

    /// Number of configured engine instances.
    pub fn instance_count(&self) -> usize {
        match self {
            Self::RtpEngine(set) => set.instance_count(),
            Self::SiphonRtp(client) => client.instance_count(),
            Self::RtpProxy(client) => client.instance_count(),
        }
    }

    /// Addresses of every configured instance, in registration order.
    pub fn instance_addresses(&self) -> Vec<SocketAddr> {
        match self {
            Self::RtpEngine(set) => set.instance_addresses(),
            Self::SiphonRtp(client) => client.instance_addresses(),
            Self::RtpProxy(client) => client.instance_addresses(),
        }
    }
}

/// Delete the media sessions an engine still holds for calls this node no
/// longer has. Returns how many were reaped.
///
/// A restart loses siphon's session state while the engine keeps relaying, so
/// those calls are dead but still hold their ports. Nothing else removes them:
/// the engine's own media timeout only fires for a call that stopped receiving,
/// and a call bridged between two still-talking endpoints never does.
///
/// Anything the store still knows about is kept, so this is safe to run with
/// sessions already restored — it deletes what siphon cannot account for, not
/// what it has not got round to yet. Comparison is on the *engine's* call-id,
/// which is not always the SIP one: a media re-anchor gives a call an engine id
/// of its own, and comparing the SIP id would read every re-anchored call as an
/// orphan and delete a live call.
///
/// Bounded by `limit`, and one failed delete does not stop the rest: a call the
/// engine refuses is logged and the reap moves on, since the remaining orphans
/// are no less worth freeing.
pub async fn reap_orphaned_sessions(
    backend: &MediaBackend,
    sessions: &crate::rtpengine::session::MediaSessionStore,
    limit: usize,
) -> Result<usize, RtpEngineError> {
    let live = sessions.live_engine_call_ids();
    let engine_calls = backend.list(Some(limit)).await?;

    let orphans: Vec<&String> = engine_calls
        .iter()
        .filter(|call_id| !live.contains(*call_id))
        .collect();
    if orphans.is_empty() {
        info!(
            engine_calls = engine_calls.len(),
            live = live.len(),
            "media orphan reap: nothing the engine holds is unaccounted for"
        );
        return Ok(0);
    }

    let mut reaped = 0usize;
    for call_id in &orphans {
        match backend.delete_call(call_id).await {
            Ok(()) => reaped += 1,
            Err(error) => {
                warn!(%call_id, %error, "media orphan reap: could not delete; leaving it")
            }
        }
    }
    info!(
        reaped,
        considered = orphans.len(),
        engine_calls = engine_calls.len(),
        live = live.len(),
        "media orphan reap: released sessions this node no longer has calls for"
    );
    Ok(reaped)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rtpengine::events::RtpEngineEvent;
    use tokio::sync::mpsc;

    // -----------------------------------------------------------------------
    // Recording bookkeeping (`ACTIVE_RECORDINGS`)
    // -----------------------------------------------------------------------

    /// THE leak gate for the recording map: every recording leaves on its
    /// finish report, and one whose report never comes leaves once its
    /// session has been gone longer than the grace — so under complete calls
    /// the map returns to where it started, whichever way each ended.
    #[test]
    fn recording_records_drain_to_baseline() {
        let prefix = "recording-drain-";
        let awaited = || {
            ACTIVE_RECORDINGS
                .iter()
                .filter(|recording| recording.call_id.starts_with(prefix))
                .count()
        };
        assert_eq!(awaited(), 0);
        let start = std::time::Instant::now();
        for cycle in 0..64 {
            let call_id = format!("{prefix}{cycle}@192.0.2.10");
            let reported = format!("{prefix}reported-{cycle}");
            let lost = format!("{prefix}lost-{cycle}");
            MediaBackend::recording_started(&reported, &call_id, start);
            MediaBackend::recording_started(&lost, &call_id, start);
            assert_eq!(MediaBackend::recordings_awaited_on(&call_id), 2);

            // The session goes; one recording's finish is reported, the
            // other's never is.
            MediaBackend::recordings_session_ended(&call_id, start);
            assert!(!MediaBackend::recording_finished(&reported));
            assert_eq!(MediaBackend::recordings_awaited_on(&call_id), 1);
        }
        assert_eq!(awaited(), 64, "the unreported ones are still awaited");

        // A recording started inside the grace drops nothing.
        let inside = start + RECORDING_REPORT_GRACE - std::time::Duration::from_secs(1);
        MediaBackend::recording_started(&format!("{prefix}inside"), "other@192.0.2.11", inside);
        assert_eq!(awaited(), 64);
        // One started after it drops every recording whose report never came.
        let after = start + RECORDING_REPORT_GRACE + std::time::Duration::from_secs(1);
        MediaBackend::recording_started(&format!("{prefix}after"), "other@192.0.2.11", after);
        assert_eq!(awaited(), 0, "drained");
        assert!(!MediaBackend::recording_finished(&format!(
            "{prefix}inside"
        )));
        assert!(!MediaBackend::recording_finished(&format!("{prefix}after")));
    }

    /// A session siphon retired for a bridge marks the recordings on it, and
    /// only those; the mark is read once, when the finish is reported.
    #[test]
    fn a_recording_on_a_session_retired_for_a_bridge_says_so() {
        let now = std::time::Instant::now();
        let retired = "recording-bridged-anchor@192.0.2.10";
        let untouched = "recording-bridged-other@192.0.2.10";
        MediaBackend::recording_started("recording-bridged-1", retired, now);
        MediaBackend::recording_started("recording-bridged-2", untouched, now);
        MediaBackend::session_retired_for_bridge(retired);
        assert!(MediaBackend::recording_finished("recording-bridged-1"));
        assert!(
            !MediaBackend::recording_finished("recording-bridged-1"),
            "reported once"
        );
        assert!(!MediaBackend::recording_finished("recording-bridged-2"));
        assert!(!MediaBackend::recording_finished("never-started"));
        assert_eq!(MediaBackend::recordings_awaited_on(retired), 0);
        assert_eq!(MediaBackend::recordings_awaited_on(untouched), 0);
    }

    /// A backend whose protocol carries only a play count refuses an endless
    /// play, and passes a count or none through as it was.
    #[test]
    fn a_finite_only_backend_refuses_an_endless_play() {
        use siphon_rtp_proto::PlayRepeat;
        assert_eq!(
            MediaBackend::finite_repeat(None, "rtpengine").ok(),
            Some(None)
        );
        assert_eq!(
            MediaBackend::finite_repeat(Some(PlayRepeat::Times(4)), "rtpengine").ok(),
            Some(Some(4))
        );
        match MediaBackend::finite_repeat(Some(PlayRepeat::Forever), "rtpproxy") {
            Err(RtpEngineError::Unsupported { operation, backend }) => {
                assert_eq!(backend, "rtpproxy");
                assert!(operation.contains("inf"), "{operation}");
            }
            other => panic!("an endless play was not refused: {other:?}"),
        }
    }

    /// A valid-but-unused loopback address; nothing listens on it. The native
    /// client dispatches the command and times out; the other backends reject
    /// `echo` synchronously before any I/O.
    fn dead_address() -> SocketAddr {
        "127.0.0.1:1".parse().unwrap()
    }

    // -----------------------------------------------------------------------
    // Playback bookkeeping (`ACTIVE_PLAYBACKS`)
    // -----------------------------------------------------------------------
    //
    // The set is process-global, so these use call-ids of their own and assert
    // against the *starting* length rather than zero — a parallel test binary
    // has other entries in flight.

    /// How many records this test's own call-ids hold. The set is
    /// process-global and the test binary is parallel, so a bare `len()` is
    /// other tests' noise; counting one prefix is exact.
    fn playback_records_for(prefix: &str) -> usize {
        ACTIVE_PLAYBACKS
            .iter()
            .filter(|entry| entry.key().0.starts_with(prefix))
            .count()
    }

    /// A backend pointed at nothing: `play_media` and `stop_media` reach the
    /// client and time out, which is enough to prove the bookkeeping is keyed
    /// on the outcome and not on the attempt.
    fn dead_native_backend() -> MediaBackend {
        let (event_tx, _event_rx) = mpsc::channel::<RtpEngineEvent>(16);
        let set =
            SiphonRtpClientSet::new(vec![(dead_address(), 200, 1)], None, 200, event_tx).unwrap();
        MediaBackend::SiphonRtp(set)
    }

    #[tokio::test]
    async fn a_playback_that_never_started_is_not_recorded() {
        // The engine never answered, so nothing is playing and a later bridge
        // must not send a stop that the engine would reject.
        let backend = dead_native_backend();
        let outcome = backend
            .play_media(
                "leak-never-started",
                "tag-a",
                &PlayMediaSource::File("/prompts/x.wav".to_string()),
                None,
                None,
                None,
                None,
                false,
                None,
                false,
            )
            .await;
        assert!(outcome.is_err(), "the dead address must not answer");
        assert!(!MediaBackend::playback_started(
            "leak-never-started",
            "tag-a"
        ));
        assert_eq!(playback_records_for("leak-never-started"), 0);
    }

    #[tokio::test]
    async fn a_deleted_call_leaves_no_playback_record_behind() {
        // The leak gate: `delete` is the one path every session ends through,
        // so an entry that survived it would grow the set for the life of the
        // process. Driven over a batch, so a single stale entry shows up as a
        // length that did not return to where it started.
        let backend = dead_native_backend();
        for index in 0..64 {
            let call_id = format!("leak-delete-{index}");
            ACTIVE_PLAYBACKS.insert((call_id.clone(), "tag-a".to_string()), vec![Some(7)]);
            assert!(MediaBackend::playback_started(&call_id, "tag-a"));
            // The engine is unreachable — the record still has to go, because
            // the call is over either way.
            let _ = backend.delete(&call_id, "tag-a").await;
            assert!(!MediaBackend::playback_started(&call_id, "tag-a"));
        }
        assert_eq!(
            playback_records_for("leak-delete-"),
            0,
            "a playback record outlived its call"
        );
    }

    #[test]
    fn a_leg_plays_until_every_playback_on_it_has_ended() {
        // One playback of several ending (a targeted stop, or the engine's end
        // event) leaves the leg playing, so a bridge still has something to
        // stop and a ringback still has something not to talk over. The last
        // one ending clears the record — asserted through the same helper both
        // read.
        let key = ("leak-targeted".to_string(), "tag-a".to_string());
        ACTIVE_PLAYBACKS.insert(key.clone(), vec![Some(1), Some(2)]);
        assert!(MediaBackend::playback_started("leak-targeted", "tag-a"));
        MediaBackend::playback_finished("leak-targeted", "tag-a", 1);
        assert!(MediaBackend::playback_started("leak-targeted", "tag-a"));
        assert_eq!(playback_records_for("leak-targeted"), 1);
        // An end for a playback the record never held changes nothing.
        MediaBackend::playback_finished("leak-targeted", "tag-a", 9);
        assert!(MediaBackend::playback_started("leak-targeted", "tag-a"));
        MediaBackend::playback_finished("leak-targeted", "tag-a", 2);
        assert!(!MediaBackend::playback_started("leak-targeted", "tag-a"));
        assert_eq!(playback_records_for("leak-targeted"), 0);
    }

    #[test]
    fn a_playback_with_no_id_is_ended_only_by_a_stop_or_a_delete() {
        // rtpengine and rtpproxy assign no play_id and report no end, so no end
        // event can match their record: it stands until the leg is stopped or
        // deleted — never read as "nothing is playing" while it may be.
        let key = ("leak-anonymous".to_string(), "tag-a".to_string());
        ACTIVE_PLAYBACKS.insert(key.clone(), vec![None]);
        MediaBackend::playback_finished("leak-anonymous", "tag-a", 0);
        assert!(MediaBackend::playback_started("leak-anonymous", "tag-a"));
        ACTIVE_PLAYBACKS.remove(&key);
        assert_eq!(playback_records_for("leak-anonymous"), 0);
    }

    #[tokio::test]
    async fn echo_routes_to_siphon_rtp_backend() {
        // Reaching the native client is proven by a Timeout (the command was
        // framed and sent, then no response arrived) — the reject arms below
        // return synchronously and never time out.
        let (event_tx, _event_rx) = mpsc::channel::<RtpEngineEvent>(16);
        let set =
            SiphonRtpClientSet::new(vec![(dead_address(), 200, 1)], None, 5_000, event_tx).unwrap();
        let backend = MediaBackend::SiphonRtp(set);

        let error = backend.echo("call-1", "tag-a", true).await.unwrap_err();
        assert!(
            matches!(error, RtpEngineError::Timeout { .. }),
            "expected the native client path (Timeout), got {error:?}"
        );
    }

    #[tokio::test]
    async fn echo_rejected_on_rtpproxy_backend() {
        let set = RtpProxyClientSet::new(vec![(dead_address(), 200, 1)], 0)
            .await
            .unwrap();
        let backend = MediaBackend::RtpProxy(set);

        let error = backend.echo("call-1", "tag-a", true).await.unwrap_err();
        assert!(matches!(error, RtpEngineError::Protocol(_)));
        assert!(error.to_string().contains("siphon-rtp"));
    }

    #[tokio::test]
    async fn echo_rejected_on_rtpengine_backend() {
        let set = RtpEngineSet::new(vec![(dead_address(), 200, 1)])
            .await
            .unwrap();
        let backend = MediaBackend::RtpEngine(Arc::new(set));

        let error = backend.echo("call-1", "tag-a", true).await.unwrap_err();
        assert!(matches!(error, RtpEngineError::Protocol(_)));
        assert!(error.to_string().contains("siphon-rtp"));
    }

    /// rtpengine and rtpproxy must NOT reject a re-offer: a repeat offer is
    /// their native re-offer, so the verb has to delegate rather than surface
    /// an `Unsupported` the way the siphon-rtp-only verbs do.  Proven by
    /// reaching the wire (a timeout against a dead address) instead of a
    /// synchronous rejection.
    #[tokio::test]
    async fn reoffer_delegates_to_offer_on_rtpengine_and_rtpproxy() {
        let rtpengine = MediaBackend::RtpEngine(Arc::new(
            RtpEngineSet::new(vec![(dead_address(), 200, 1)])
                .await
                .unwrap(),
        ));
        let error = rtpengine
            .reoffer("call-1", "tag-a", b"v=0\r\n", &NgFlags::default())
            .await
            .unwrap_err();
        assert!(
            matches!(error, RtpEngineError::Timeout { .. }),
            "rtpengine must send a re-offer as a plain offer, got {error:?}"
        );

        let rtpproxy = MediaBackend::RtpProxy(
            RtpProxyClientSet::new(vec![(dead_address(), 200, 1)], 0)
                .await
                .unwrap(),
        );
        // rtpproxy's transport is UDP and it rewrites the SDP itself, so the
        // delegated offer succeeds rather than timing out — success here is the
        // same proof: the verb reached the offer path instead of being rejected.
        assert!(
            rtpproxy
                .reoffer("call-1", "tag-a", b"v=0\r\n", &NgFlags::default())
                .await
                .is_ok(),
            "rtpproxy must send a re-offer as a plain offer"
        );
    }

    /// A takeover bridge *replaces* the call's media path, so a backend that
    /// cannot do it must refuse rather than answer `Ok(())` — a hollow success
    /// would read as "both parties are on the media server" while they are in
    /// fact still relaying to each other.
    /// A split isolates the two parties, so a backend that cannot do it must
    /// refuse rather than answer `Ok(())`.
    #[tokio::test]
    async fn ws_split_verbs_are_refused_on_rtpengine_and_rtpproxy() {
        let rtpengine = MediaBackend::RtpEngine(Arc::new(
            RtpEngineSet::new(vec![(dead_address(), 200, 1)])
                .await
                .unwrap(),
        ));
        let rtpproxy = MediaBackend::RtpProxy(
            RtpProxyClientSet::new(vec![(dead_address(), 200, 1)], 0)
                .await
                .unwrap(),
        );

        for (backend, name) in [(&rtpengine, "rtpengine"), (&rtpproxy, "rtpproxy")] {
            let error = backend
                .attach_ws_split(
                    "call-1",
                    "tag-a",
                    "wss://bot.example.net/s",
                    None,
                    None,
                    None,
                )
                .await
                .unwrap_err();
            assert!(
                matches!(
                    error,
                    RtpEngineError::Unsupported { operation: "attach_ws_split", backend: b } if b == name
                ),
                "{name} must refuse attach_ws_split, got {error:?}"
            );
            let error = backend
                .detach_ws_split("call-1", "tag-a")
                .await
                .unwrap_err();
            assert!(
                matches!(
                    error,
                    RtpEngineError::Unsupported { operation: "detach_ws_split", backend: b } if b == name
                ),
                "{name} must refuse detach_ws_split, got {error:?}"
            );
        }
    }

    #[tokio::test]
    async fn ws_bridge_verbs_are_refused_on_rtpengine_and_rtpproxy() {
        let rtpengine = MediaBackend::RtpEngine(Arc::new(
            RtpEngineSet::new(vec![(dead_address(), 200, 1)])
                .await
                .unwrap(),
        ));
        let rtpproxy = MediaBackend::RtpProxy(
            RtpProxyClientSet::new(vec![(dead_address(), 200, 1)], 0)
                .await
                .unwrap(),
        );

        for (backend, name) in [(&rtpengine, "rtpengine"), (&rtpproxy, "rtpproxy")] {
            let error = backend
                .attach_ws_bridge("call-1", "tag-a", "wss://ai.invalid/one", None)
                .await
                .unwrap_err();
            assert!(
                matches!(
                    error,
                    RtpEngineError::Unsupported { operation: "attach_ws_bridge", backend: b } if b == name
                ),
                "{name} must refuse attach_ws_bridge, got {error:?}"
            );

            let error = backend
                .detach_ws_bridge("call-1", "tag-a")
                .await
                .unwrap_err();
            assert!(
                matches!(
                    error,
                    RtpEngineError::Unsupported { operation: "detach_ws_bridge", backend: b } if b == name
                ),
                "{name} must refuse detach_ws_bridge, got {error:?}"
            );
        }
    }

    #[tokio::test]
    async fn reoffer_routes_to_the_native_client_on_siphon_rtp() {
        let (event_tx, _event_rx) = mpsc::channel::<RtpEngineEvent>(16);
        let set =
            SiphonRtpClientSet::new(vec![(dead_address(), 200, 1)], None, 5_000, event_tx).unwrap();
        let backend = MediaBackend::SiphonRtp(set);

        let error = backend
            .reoffer("call-1", "tag-a", b"v=0\r\n", &NgFlags::default())
            .await
            .unwrap_err();
        assert!(
            matches!(error, RtpEngineError::Timeout { .. }),
            "expected the native client path (Timeout), got {error:?}"
        );
    }

    #[tokio::test]
    async fn answer_local_routes_to_siphon_rtp_backend() {
        // Reaching the native client is proven by a Timeout (the command was
        // framed and sent, then no response arrived) — the reject arms below
        // return synchronously and never time out.
        let (event_tx, _event_rx) = mpsc::channel::<RtpEngineEvent>(16);
        let set =
            SiphonRtpClientSet::new(vec![(dead_address(), 200, 1)], None, 5_000, event_tx).unwrap();
        let backend = MediaBackend::SiphonRtp(set);

        let error = backend
            .answer_local("call-1", "tag-a", "v=0\r\n", &NgFlags::default())
            .await
            .unwrap_err();
        assert!(
            matches!(error, RtpEngineError::Timeout { .. }),
            "expected the native client path (Timeout), got {error:?}"
        );
    }

    #[tokio::test]
    async fn answer_local_rejected_on_rtpproxy_backend() {
        let set = RtpProxyClientSet::new(vec![(dead_address(), 200, 1)], 0)
            .await
            .unwrap();
        let backend = MediaBackend::RtpProxy(set);

        let error = backend
            .answer_local("call-1", "tag-a", "v=0\r\n", &NgFlags::default())
            .await
            .unwrap_err();
        assert!(matches!(error, RtpEngineError::Protocol(_)));
        assert!(error.to_string().contains("siphon-rtp"));
    }

    #[tokio::test]
    async fn answer_local_rejected_on_rtpengine_backend() {
        let set = RtpEngineSet::new(vec![(dead_address(), 200, 1)])
            .await
            .unwrap();
        let backend = MediaBackend::RtpEngine(Arc::new(set));

        let error = backend
            .answer_local("call-1", "tag-a", "v=0\r\n", &NgFlags::default())
            .await
            .unwrap_err();
        assert!(matches!(error, RtpEngineError::Protocol(_)));
        assert!(error.to_string().contains("siphon-rtp"));
    }

    // -- backend capability reporting -----------------------------------------

    #[tokio::test]
    async fn only_the_native_engine_binds_an_app_call() {
        let association = || crate::rtpengine::siphon_rtp::AppAssociation {
            data_call_id: "data-1".to_owned(),
            data_from_tag: "data-tag".to_owned(),
            app_tag: "app-tag".to_owned(),
        };
        for backend in [rtpengine_backend().await, rtpproxy_backend().await] {
            let refused = backend
                .bind_app_call("phone-1", association(), None)
                .expect_err("an engine that cannot bundle refuses");
            assert!(refused.to_string().contains("siphon-rtp"), "{refused}");
            assert!(!backend.unbind_app_call("phone-1"));
        }
        let native = siphon_rtp_backend();
        native
            .bind_app_call("phone-1", association(), None)
            .expect("the native engine binds");
        assert!(native.unbind_app_call("phone-1"));
        assert!(!native.unbind_app_call("phone-1"));
    }

    async fn rtpengine_backend() -> MediaBackend {
        let set = RtpEngineSet::new(vec![(dead_address(), 200, 1)])
            .await
            .unwrap();
        MediaBackend::RtpEngine(Arc::new(set))
    }

    async fn rtpproxy_backend() -> MediaBackend {
        let set = RtpProxyClientSet::new(vec![(dead_address(), 200, 1)], 0)
            .await
            .unwrap();
        MediaBackend::RtpProxy(set)
    }

    fn siphon_rtp_backend() -> MediaBackend {
        let (event_tx, _event_rx) = mpsc::channel::<RtpEngineEvent>(16);
        let set =
            SiphonRtpClientSet::new(vec![(dead_address(), 200, 1)], None, 5_000, event_tx).unwrap();
        MediaBackend::SiphonRtp(set)
    }

    fn ws_and_dsp_flags() -> NgFlags {
        NgFlags {
            ws_uri: Some("wss://ai.invalid/stream".into()),
            ws_vad: true,
            ws_barge_in: true,
            ws_vad_threshold: Some(2_000_000),
            ws_vad_hangover_ms: Some(300),
            noise_suppression: true,
            echo_cancellation: true,
            ..NgFlags::default()
        }
    }

    #[tokio::test]
    async fn kind_reports_the_configured_backend() {
        use crate::config::MediaBackendKind;
        assert_eq!(
            rtpengine_backend().await.kind(),
            MediaBackendKind::Rtpengine
        );
        assert_eq!(rtpproxy_backend().await.kind(), MediaBackendKind::Rtpproxy);
        assert_eq!(siphon_rtp_backend().kind(), MediaBackendKind::SiphonRtp);
    }

    /// A plain profile must be honourable everywhere, or every existing
    /// deployment would start failing calls.
    #[tokio::test]
    async fn plain_flags_are_supported_on_every_backend() {
        let plain = NgFlags {
            replace: vec!["origin".into()],
            flags: vec!["trust-address".into()],
            ..NgFlags::default()
        };
        assert!(rtpengine_backend()
            .await
            .unsupported_flags(&plain)
            .is_empty());
        assert!(rtpproxy_backend()
            .await
            .unsupported_flags(&plain)
            .is_empty());
        assert!(siphon_rtp_backend().unsupported_flags(&plain).is_empty());
    }

    // `SiphonRtpClient::new` spawns its connection manager, so these need a
    // runtime even though the capability check itself does no I/O.
    #[tokio::test]
    async fn siphon_rtp_supports_every_websocket_and_dsp_flag() {
        assert!(siphon_rtp_backend()
            .unsupported_flags(&ws_and_dsp_flags())
            .is_empty());
    }

    #[tokio::test]
    async fn rtpengine_reports_every_websocket_and_dsp_flag_unsupported() {
        let unsupported = rtpengine_backend()
            .await
            .unsupported_flags(&ws_and_dsp_flags());
        assert_eq!(
            unsupported,
            vec![
                "ws_uri",
                "ws_vad",
                "ws_barge_in",
                "ws_vad_threshold",
                "ws_vad_hangover_ms",
                "noise_suppression",
                "echo_cancellation",
            ]
        );
    }

    /// `received_from` / `rtcp_mux` are real NG keys, so rtpengine honours them
    /// and only rtpproxy does not.
    #[tokio::test]
    async fn received_from_and_rtcp_mux_split_rtpengine_from_rtpproxy() {
        let flags = NgFlags {
            carry_received_from: true,
            rtcp_mux: vec!["require".into()],
            ..NgFlags::default()
        };
        assert!(rtpengine_backend()
            .await
            .unsupported_flags(&flags)
            .is_empty());
        assert!(siphon_rtp_backend().unsupported_flags(&flags).is_empty());
        assert_eq!(
            rtpproxy_backend().await.unsupported_flags(&flags),
            vec!["received_from", "rtcp_mux"]
        );
    }

    /// An injected address counts as asking for the gate even if the policy bit
    /// was cleared along the way.
    #[tokio::test]
    async fn rtpproxy_reports_injected_received_from_unsupported() {
        let flags = NgFlags {
            received_from: Some("198.51.100.7".parse().unwrap()),
            ..NgFlags::default()
        };
        assert_eq!(
            rtpproxy_backend().await.unsupported_flags(&flags),
            vec!["received_from"]
        );
    }

    // -----------------------------------------------------------------------
    // Startup orphan reap
    // -----------------------------------------------------------------------

    use crate::rtpengine::bencode::{self, BencodeValue};
    use crate::rtpengine::session::{MediaSession, MediaSessionStore};
    use std::sync::Arc;
    use tokio::net::UdpSocket;

    /// A mock rtpengine that answers `list` with `calls`, records the call-ids
    /// it was asked to delete, and refuses to delete anything in `refuse`.
    struct MockEngine {
        address: SocketAddr,
        deleted: Arc<tokio::sync::Mutex<Vec<String>>>,
        /// The `limit` carried by each `list` it was sent, `None` when absent.
        list_limits: Arc<tokio::sync::Mutex<Vec<Option<i64>>>>,
    }

    async fn spawn_mock_engine(calls: Vec<&'static str>, refuse: Vec<&'static str>) -> MockEngine {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let deleted: Arc<tokio::sync::Mutex<Vec<String>>> =
            Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let list_limits: Arc<tokio::sync::Mutex<Vec<Option<i64>>>> =
            Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let recorder = Arc::clone(&deleted);
        let limit_recorder = Arc::clone(&list_limits);

        tokio::spawn(async move {
            let mut buffer = vec![0u8; 65535];
            while let Ok((size, source)) = socket.recv_from(&mut buffer).await {
                let data = &buffer[..size];
                let Some(space) = data.iter().position(|&b| b == b' ') else {
                    continue;
                };
                let cookie = String::from_utf8_lossy(&data[..space]).to_string();
                let Ok(command) = bencode::decode_full_dict(&data[space + 1..]) else {
                    continue;
                };

                let response = match command.dict_get_str("command") {
                    Some("list") => {
                        limit_recorder
                            .lock()
                            .await
                            .push(command.dict_get("limit").and_then(|v| v.as_integer()));
                        BencodeValue::dict(vec![
                            ("result", BencodeValue::string("ok")),
                            (
                                "calls",
                                BencodeValue::List(
                                    calls
                                        .iter()
                                        .map(|call| BencodeValue::string(call))
                                        .collect(),
                                ),
                            ),
                        ])
                    }
                    Some("delete") => {
                        let call_id = command.dict_get_str("call-id").unwrap_or("").to_string();
                        if refuse.contains(&call_id.as_str()) {
                            BencodeValue::dict(vec![
                                ("result", BencodeValue::string("error")),
                                ("error-reason", BencodeValue::string("Unknown call-id")),
                            ])
                        } else {
                            recorder.lock().await.push(call_id);
                            BencodeValue::dict(vec![("result", BencodeValue::string("ok"))])
                        }
                    }
                    _ => BencodeValue::dict(vec![("result", BencodeValue::string("ok"))]),
                };

                let encoded = bencode::encode(&response);
                let mut reply = Vec::new();
                reply.extend_from_slice(cookie.as_bytes());
                reply.push(b' ');
                reply.extend_from_slice(&encoded);
                let _ = socket.send_to(&reply, source).await;
            }
        });

        MockEngine {
            address,
            deleted,
            list_limits,
        }
    }

    async fn backend_for(engine: &MockEngine) -> MediaBackend {
        let set = RtpEngineSet::new(vec![(engine.address, 2000, 1)])
            .await
            .unwrap();
        MediaBackend::RtpEngine(Arc::new(set))
    }

    fn live_session(call_id: &str, engine_call_id: &str) -> MediaSession {
        MediaSession {
            call_id: call_id.to_string(),
            rtpengine_call_id: engine_call_id.to_string(),
            from_tag: "tag-a".to_string(),
            to_tag: Some("tag-b".to_string()),
            profile: "default".to_string(),
            ws_uri: None,
            ws_tee: None,
            ws_bridge_attached: false,
            ws_split_attached: false,
            bridge_sides: None,
            created_at: std::time::Instant::now(),
        }
    }

    /// The whole point: a call the engine holds that this node has no session
    /// for died with the previous run. Nothing else removes it — the engine's
    /// media timeout only fires for a stream that went quiet, and a call
    /// bridged between two still-sending endpoints never does.
    #[tokio::test]
    async fn a_call_the_store_does_not_know_is_reaped() {
        let engine = spawn_mock_engine(vec!["orphan-1", "orphan-2"], vec![]).await;
        let backend = backend_for(&engine).await;
        let sessions = MediaSessionStore::new();

        let reaped = reap_orphaned_sessions(&backend, &sessions, 1000)
            .await
            .unwrap();

        assert_eq!(reaped, 2);
        let mut deleted = engine.deleted.lock().await.clone();
        deleted.sort();
        assert_eq!(
            deleted,
            vec!["orphan-1".to_string(), "orphan-2".to_string()]
        );
    }

    /// The reap runs before any listener binds, but it must still be keyed on
    /// the store rather than on "everything the engine holds" — a live session
    /// is a call siphon is relaying, and deleting it drops the audio.
    #[tokio::test]
    async fn a_call_the_store_still_holds_is_left_alone() {
        let engine = spawn_mock_engine(vec!["orphan-1", "live-1"], vec![]).await;
        let backend = backend_for(&engine).await;
        let sessions = MediaSessionStore::new();
        sessions.insert(live_session("live-1", "live-1"));

        let reaped = reap_orphaned_sessions(&backend, &sessions, 1000)
            .await
            .unwrap();

        assert_eq!(reaped, 1);
        assert_eq!(*engine.deleted.lock().await, vec!["orphan-1".to_string()]);
    }

    /// A media re-anchor gives a live call an engine call-id of its own while
    /// the store key stays the SIP Call-ID. Comparing the SIP id would read
    /// that call as an orphan and tear down a call in progress — the one bug in
    /// here that costs audio rather than ports.
    #[tokio::test]
    async fn a_re_anchored_call_is_matched_on_its_engine_id() {
        let engine = spawn_mock_engine(vec!["reanchored-media-id"], vec![]).await;
        let backend = backend_for(&engine).await;
        let sessions = MediaSessionStore::new();
        // Post-transfer shape: keyed by the surviving SIP Call-ID, anchored on
        // a fresh engine call-id.
        sessions.insert(live_session("sip-call-id", "reanchored-media-id"));

        let reaped = reap_orphaned_sessions(&backend, &sessions, 1000)
            .await
            .unwrap();

        assert_eq!(reaped, 0);
        assert!(engine.deleted.lock().await.is_empty());
    }

    /// One call the engine refuses to delete must not strand the rest: the
    /// remaining orphans are no less worth their ports.
    #[tokio::test]
    async fn a_refused_delete_does_not_stop_the_reap() {
        let engine = spawn_mock_engine(vec!["stubborn", "orphan-2"], vec!["stubborn"]).await;
        let backend = backend_for(&engine).await;
        let sessions = MediaSessionStore::new();

        let reaped = reap_orphaned_sessions(&backend, &sessions, 1000)
            .await
            .unwrap();

        assert_eq!(reaped, 1, "the reap reports what it actually released");
        assert_eq!(*engine.deleted.lock().await, vec!["orphan-2".to_string()]);
    }

    /// The bound is on the enumeration, not on the deletes: an engine holding
    /// far more than `reap_limit` must not be asked to answer with all of it in
    /// one datagram.
    #[tokio::test]
    async fn the_limit_reaches_the_engine() {
        let engine = spawn_mock_engine(vec!["orphan-1"], vec![]).await;
        let backend = backend_for(&engine).await;
        let sessions = MediaSessionStore::new();

        reap_orphaned_sessions(&backend, &sessions, 7)
            .await
            .unwrap();

        assert_eq!(*engine.list_limits.lock().await, vec![Some(7)]);
    }

    /// An engine that cannot be enumerated is an error, not an empty engine.
    /// Swallowing it would make a failed reap indistinguishable from a clean
    /// one in the log an operator reads after a restart.
    #[tokio::test]
    async fn an_unreachable_engine_is_an_error() {
        let set = RtpEngineSet::new(vec![(dead_address(), 200, 1)])
            .await
            .unwrap();
        let backend = MediaBackend::RtpEngine(Arc::new(set));
        let sessions = MediaSessionStore::new();

        assert!(reap_orphaned_sessions(&backend, &sessions, 1000)
            .await
            .is_err());
    }

    /// rtpproxy's control protocol has no enumeration verb. Answering with an
    /// empty list would read as "the engine holds nothing" and let a reap
    /// report a clean sweep it never performed.
    #[tokio::test]
    async fn rtpproxy_cannot_enumerate_and_says_so() {
        let set = RtpProxyClientSet::new(vec![(dead_address(), 200, 1)], 0)
            .await
            .unwrap();
        let backend = MediaBackend::RtpProxy(set);

        assert!(backend.list(Some(10)).await.is_err());
        assert!(backend.delete_call("orphan-1").await.is_err());
    }
}
