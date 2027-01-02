//! PyO3 wrapper for RTPEngine — the `rtpengine` namespace in Python scripts.
//!
//! Scripts interact via:
//!   from siphon import rtpengine
//!   rtpengine.offer(request, profile="srtp_to_rtp")   # proxy script
//!   rtpengine.offer(call, profile="srtp_to_rtp")      # B2BUA script
//!   rtpengine.answer(reply, profile="srtp_to_rtp")
//!   rtpengine.delete(request)
//!   rtpengine.delete(call)
//!   rtpengine.ping()

use std::sync::{Arc, Mutex};

use pyo3::prelude::*;
use tracing::{debug, warn};

use crate::rtpengine::client::PlayMediaSource;
use crate::rtpengine::profile::{
    validate_ws_sample_rate, NgFlags, ProfileRegistry, WsTeeDirection, WsVadEngine,
};
use crate::rtpengine::session::{MediaSession, MediaSessionStore};
use crate::rtpengine::MediaBackend;
use crate::sip::message::SipMessage;

use super::call::PyCall;
use super::reply::PyReply;
use super::request::PyRequest;

mod answer;
mod answer_local;
mod capture;
mod conference;
pub(crate) use conference::parse_dtmf as parse_conference_dtmf;
mod decorators;
mod fax;
mod message;
mod offer;
mod repeat;
mod scope;
mod split;
mod ws_bridge;

use answer::{arm_auto_reject, AnswerExchange};
use answer_local::{classify_answer_local, AnswerLocalOutcome};
use decorators::event_decorator;
use message::{
    dialog_ids, extract_answer_params, extract_delete_params, extract_offer_params,
    extract_raw_sdp, extract_tag, lock_message,
};
pub(super) use message::{extract_sdp_body, replace_body};

/// Python-visible RTPEngine namespace.
///
/// Injected as `siphon.rtpengine` when media config is present.
#[pyclass(name = "RtpEngineNamespace")]
pub struct PyRtpEngine {
    client: Arc<MediaBackend>,
    sessions: Arc<MediaSessionStore>,
    registry: Arc<ProfileRegistry>,
}

impl PyRtpEngine {
    pub fn new(
        client: Arc<MediaBackend>,
        sessions: Arc<MediaSessionStore>,
        registry: Arc<ProfileRegistry>,
    ) -> Self {
        Self {
            client,
            sessions,
            registry,
        }
    }

    /// Shared body for `silence_media`/`unsilence_media`/`block_media`/`unblock_media`.
    fn simple_media_command<'py>(
        &self,
        python: Python<'py>,
        target: &Bound<'py, PyAny>,
        method: &'static str,
        scope: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let (call_id, from_tag) = resolve_call_from_tag(target)?;
        let leg = self.leg(scope, Some(target), &call_id, method)?;
        let client = Arc::clone(&self.client);

        crate::script::awaitable(python, async move {
            let engine_call_id = leg.call_id();
            let result = match method {
                "silence_media" => {
                    leg.run(client.silence_media(engine_call_id, &from_tag))
                        .await
                }
                "unsilence_media" => {
                    leg.run(client.unsilence_media(engine_call_id, &from_tag))
                        .await
                }
                "block_media" => leg.run(client.block_media(engine_call_id, &from_tag)).await,
                "unblock_media" => {
                    leg.run(client.unblock_media(engine_call_id, &from_tag))
                        .await
                }
                other => {
                    return Err(pyo3::exceptions::PyRuntimeError::new_err(format!(
                        "unknown simple media command: {other}"
                    )))
                }
            };
            result.map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "rtpengine.{method} failed: {error}"
                ))
            })?;
            debug!(call_id = %call_id, method = %method, "rtpengine simple media command");
            Ok(true)
        })
    }
}

/// Validate exactly-one of ``file``/``blob``/``db_id``/``tone``/``url`` and
/// build a [`PlayMediaSource`].
fn resolve_play_media_source(
    file: Option<String>,
    blob: Option<Vec<u8>>,
    db_id: Option<u64>,
    tone: Option<String>,
    url: Option<String>,
) -> PyResult<PlayMediaSource> {
    let count = [
        file.is_some(),
        blob.is_some(),
        db_id.is_some(),
        tone.is_some(),
        url.is_some(),
    ]
    .iter()
    .filter(|present| **present)
    .count();
    if count != 1 {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "play_media requires exactly one of file=, blob=, db_id=, tone=, or url=".to_string(),
        ));
    }
    if let Some(path) = file {
        return Ok(PlayMediaSource::File(path));
    }
    if let Some(bytes) = blob {
        return Ok(PlayMediaSource::Blob(bytes));
    }
    if let Some(id) = db_id {
        return Ok(PlayMediaSource::DbId(id));
    }
    if let Some(spec) = tone {
        return Ok(PlayMediaSource::Tone(validate_tone(spec)?));
    }
    if let Some(location) = url {
        return Ok(PlayMediaSource::Http(validate_http_url(location)?));
    }
    unreachable!("count == 1 guaranteed one branch above")
}

/// Reject an empty tone spec before it reaches the engine.
///
/// The engine tells a **preset name** from a **cadence spec** by the `/` (a
/// preset never contains one; a cadence spec is never valid without one), so
/// both forms are accepted verbatim — siphon deliberately does not keep its own
/// copy of the preset table, which would go stale against the engine's the first
/// time a preset is added.  Only the one thing that is wrong under either
/// reading is caught here.
fn validate_tone(spec: String) -> PyResult<String> {
    if spec.trim().is_empty() {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "play_media tone= must be a preset name (e.g. \"ringback_eu\") or a \
             cadence spec (e.g. \"425/1000,0/4000*inf\"), not an empty string"
                .to_string(),
        ));
    }
    Ok(spec)
}

/// Reject a URL scheme the engine will not fetch.
///
/// The **engine** performs this fetch from its own network position, bounded by
/// its own connect / first-byte / deadline / size / redirect caps and run off
/// the media path, so a URL that never answers ends the *playback* (a
/// play-finished `error`) and never stalls the leg.  siphon deliberately does
/// not fetch it here: doing so would put an unbounded third-party HTTP
/// round-trip on the call-setup path, which is the failure mode this design
/// avoids.  What is checked here is only the part the engine would reject
/// outright.
fn validate_http_url(url: String) -> PyResult<String> {
    let lowered = url.trim().to_ascii_lowercase();
    if !(lowered.starts_with("http://") || lowered.starts_with("https://")) {
        return Err(pyo3::exceptions::PyValueError::new_err(format!(
            "play_media url= must be an http:// or https:// URL, got {url:?}"
        )));
    }
    Ok(url)
}

/// Default profile name when none is specified.
const DEFAULT_PROFILE: &str = "rtp_passthrough";

/// The From/To user parts of a message, for `ws_uri` templating.
fn ws_uri_user_parts(message: &Arc<Mutex<SipMessage>>) -> (Option<String>, Option<String>) {
    match message.lock() {
        Ok(message) => crate::rtpengine::ws_uri::dialog_users(&message),
        Err(_) => (None, None),
    }
}

/// Template both stream URIs on `flags` (the takeover bridge's `ws_uri` and the
/// tee's `ws_tee`) for the leg `call_id` / `from_tag`, with the dialog's user
/// parts from `identity`. A bad template raises `ValueError` to the script.
fn expand_stream_uris(
    flags: &mut NgFlags,
    call_id: &str,
    from_tag: &str,
    identity: Option<&Arc<Mutex<SipMessage>>>,
) -> PyResult<()> {
    let (from_user, to_user) = identity.map(ws_uri_user_parts).unwrap_or((None, None));
    crate::rtpengine::ws_uri::expand_flag_uris(
        flags,
        &crate::rtpengine::ws_uri::WsUriContext {
            call_id,
            from_tag,
            from_user: from_user.as_deref(),
            to_user: to_user.as_deref(),
        },
    )
    .map_err(|error| pyo3::exceptions::PyValueError::new_err(error.to_string()))
}

/// The leg a stream verb (`attach_ws_tee` / `attach_ws_bridge`) addresses, and
/// its `ws_uri` with the placeholders expanded for that leg, exactly as a
/// profile's are at negotiation. A Request/Reply/Call target supplies the
/// dialog's user parts; a `(call_id, from_tag)` pair or a bare `call_id` has
/// none, so `{from_user}` / `{to_user}` raise on those.
fn stream_target(target: &Bound<'_, PyAny>, ws_uri: &str) -> PyResult<(String, String, String)> {
    let (call_id, from_tag) = resolve_call_from_tag(target)?;
    let identity = extract_message(target).ok();
    let (from_user, to_user) = identity
        .as_ref()
        .map(ws_uri_user_parts)
        .unwrap_or((None, None));
    let expanded = crate::rtpengine::ws_uri::expand_ws_uri(
        ws_uri,
        &crate::rtpengine::ws_uri::WsUriContext {
            call_id: &call_id,
            from_tag: &from_tag,
            from_user: from_user.as_deref(),
            to_user: to_user.as_deref(),
        },
    )
    .map_err(|error| pyo3::exceptions::PyValueError::new_err(error.to_string()))?;
    Ok((call_id, from_tag, expanded))
}

/// The source IP of the message a media verb was handed, for `received_from`.
///
/// `SipMessage` does not carry the peer address — it is held by the Python
/// wrapper the dispatcher built (`PyRequest` / `PyCall`), so it has to be read
/// off the object while it is still borrowed, before any async block.
/// A `PyReply` has no source of its own (the address that matters is the
/// offerer's), so it yields `None` and the gate is simply not set.
fn extract_source_ip(object: &Bound<'_, PyAny>) -> Option<String> {
    if let Ok(request) = object.cast::<PyRequest>() {
        return Some(request.borrow().source_ip_str().to_string());
    }
    if let Ok(call) = object.cast::<PyCall>() {
        return Some(call.borrow().cdr_source_ip());
    }
    None
}

/// What the handler running now decided about capturing the call's media
/// (`request.capture(media=True)`, `call.capture(media=True)`), read off the
/// object a media verb was handed. The call's capture does not exist until the
/// handler returns, so the offer or answer that handler makes cannot find it in
/// the spool; this is how it still carries the capture.
fn pending_capture_decision(
    object: &Bound<'_, PyAny>,
) -> Option<crate::pcap_spool::CaptureDecision> {
    if let Ok(request) = object.cast::<PyRequest>() {
        return request.try_borrow().ok()?.capture_decision();
    }
    if let Ok(call) = object.cast::<PyCall>() {
        return call.try_borrow().ok()?.capture_decision();
    }
    None
}

/// Resolve which WebSocket bridge URI a call should use, before templating.
///
/// Precedence mirrors [`resolve_answer_profile`], for the same reason: an
/// `answer` following an `offer` should keep the bridge the offer set up without
/// the script having to repeat itself.
///   1. Explicit `ws_uri=` argument from the script (override).
///   2. URI recorded by the matching `offer` (looked up by Call-ID).
///   3. The resolved profile's `ws_uri`.
fn resolve_ws_uri(
    ws_uri: Option<&str>,
    sessions: &MediaSessionStore,
    call_id: &str,
    profile_ws_uri: Option<&str>,
) -> Option<String> {
    if let Some(uri) = ws_uri {
        return Some(uri.to_string());
    }
    if let Some(recorded) = sessions.get(call_id).and_then(|session| session.ws_uri) {
        return Some(recorded);
    }
    profile_ws_uri.map(|uri| uri.to_string())
}

/// The 0.3.0 media knobs a script can override for **one call**, on top of
/// whatever its `media.profiles` entry set.
///
/// Same model as the existing per-call `ws_uri=`: `None` means "leave the
/// profile's value alone", so passing nothing emits exactly the command a
/// pre-override build did.  These are the knobs whose right value genuinely
/// varies per call rather than per deployment — arming beep detection only on
/// the leg being transferred, or matching the wire rate to the model a
/// particular AI backend expects.
#[derive(Debug, Clone, Copy, Default)]
struct MediaOverrides {
    beep_detection: Option<bool>,
    beep_cadence_guard_ms: Option<u32>,
    ws_sample_rate: Option<u32>,
    ws_tee_sample_rate: Option<u32>,
    ws_vad_min_speech_ms: Option<u32>,
    ws_vad_engine: Option<WsVadEngine>,
}

impl MediaOverrides {
    /// Parse the raw keyword values, rejecting anything the engine would refuse.
    ///
    /// The two sample rates are validated here rather than at the engine: the
    /// engine *fails the offer* on a bad rate instead of clamping, so a script
    /// that passed one would get a call that answers and never carries media.
    fn parse(
        beep_detection: Option<bool>,
        beep_cadence_guard_ms: Option<u32>,
        ws_sample_rate: Option<u32>,
        ws_tee_sample_rate: Option<u32>,
        ws_vad_min_speech_ms: Option<u32>,
        ws_vad_engine: Option<&str>,
    ) -> PyResult<Self> {
        for (field, rate) in [
            ("ws_sample_rate", ws_sample_rate),
            ("ws_tee_sample_rate", ws_tee_sample_rate),
        ] {
            if let Some(rate) = rate {
                validate_ws_sample_rate(rate).map_err(|reason| {
                    pyo3::exceptions::PyValueError::new_err(format!("{field} {reason}"))
                })?;
            }
        }

        let ws_vad_engine = match ws_vad_engine {
            None => None,
            Some(value) => Some(WsVadEngine::parse(value).ok_or_else(|| {
                pyo3::exceptions::PyValueError::new_err(format!(
                    "ws_vad_engine must be one of {}, got {value:?}",
                    WsVadEngine::VALUES.join(" / ")
                ))
            })?),
        };

        Ok(Self {
            beep_detection,
            beep_cadence_guard_ms,
            ws_sample_rate,
            ws_tee_sample_rate,
            ws_vad_min_speech_ms,
            ws_vad_engine,
        })
    }

    /// Overlay the set values onto the profile's flags.
    fn apply(self, flags: &mut NgFlags) -> PyResult<()> {
        if let Some(value) = self.beep_detection {
            flags.beep_detection = value;
        }
        if let Some(value) = self.beep_cadence_guard_ms {
            flags.beep_cadence_guard_ms = Some(value);
        }
        if let Some(value) = self.ws_sample_rate {
            flags.ws_sample_rate = Some(value);
        }
        if let Some(value) = self.ws_tee_sample_rate {
            flags.ws_tee_sample_rate = Some(value);
        }
        if let Some(value) = self.ws_vad_min_speech_ms {
            flags.ws_vad_min_speech_ms = Some(value);
        }
        if let Some(value) = self.ws_vad_engine {
            flags.ws_vad_engine = Some(value);
        }
        Ok(())
    }
}

/// Apply the per-call WebSocket URI and `received_from` address to a profile's
/// resolved flags, and reject flags the configured backend cannot honour.
///
/// This is the single place a call's [`NgFlags`] become final, so it is also the
/// only place the backend-capability check has to live. Built-in profiles are
/// registered regardless of backend (config validation only covers
/// operator-declared `media.profiles`), so without this a script naming
/// `voice_ai` on an rtpengine backend would answer the call and bridge it
/// nowhere — silence for the call's whole duration, with nothing logged.
fn finalise_flags(
    mut flags: NgFlags,
    backend: &MediaBackend,
    ws_uri: Option<String>,
    overrides: MediaOverrides,
    source_ip: Option<&str>,
    profile_name: &str,
) -> PyResult<NgFlags> {
    if let Some(uri) = ws_uri {
        flags.ws_uri = Some(uri);
    }
    overrides.apply(&mut flags)?;
    if flags.carry_received_from {
        match source_ip.and_then(|ip| ip.parse::<std::net::IpAddr>().ok()) {
            Some(address) => flags.received_from = Some(address),
            None => {
                // Opted in but we have no address to carry. Leaving the gate
                // unset is the safe direction (the engine falls back to the
                // signalled address), but it is silently weaker than asked for,
                // so say it.
                warn!(
                    profile = %profile_name,
                    "media profile sets received_from but no usable source \
                     address is available for this call — media ingress will \
                     not be gated to it"
                );
            }
        }
    }

    let unsupported = backend.unsupported_flags(&flags);
    if !unsupported.is_empty() {
        return Err(pyo3::exceptions::PyValueError::new_err(format!(
            "media profile '{profile_name}' sets {} which the {} backend cannot \
             honour — set media.backend to a backend that supports it",
            unsupported.join(", "),
            backend.kind().as_str(),
        )));
    }

    Ok(flags)
}

/// Resolve which RTP profile to use on the answer side.
///
/// Precedence:
///   1. Explicit `profile` argument from the script (override).
///   2. Profile recorded by the matching `offer` (looked up by Call-ID).
///   3. [`DEFAULT_PROFILE`].
///
/// Step 2 is what makes B2BUA `on_answer` / `on_early_media` "just work" without
/// every script having to re-pass `profile=` — once `rtpengine.offer(call,
/// profile=…)` runs, the answer side mirrors the offer profile automatically,
/// so directional flags (e.g. `direction: ["trunk", "ims"]`) don't get
/// silently dropped on the 200 OK / early-media 18x.
fn resolve_answer_profile(
    profile: Option<&str>,
    sessions: &MediaSessionStore,
    call_id: &str,
) -> String {
    if let Some(name) = profile {
        return name.to_string();
    }
    if let Some(session) = sessions.get(call_id) {
        debug!(
            call_id = %call_id,
            profile = %session.profile,
            "rtpengine.answer: using profile recorded at offer"
        );
        return session.profile;
    }
    debug!(
        call_id = %call_id,
        default = %DEFAULT_PROFILE,
        "rtpengine.answer: no offer-side profile found, falling back to default"
    );
    DEFAULT_PROFILE.to_string()
}

/// Extract `Arc<Mutex<SipMessage>>` from a Python object that is either
/// a `Request`, `Reply`, or `Call`.
pub(super) fn extract_message(object: &Bound<'_, PyAny>) -> PyResult<Arc<Mutex<SipMessage>>> {
    // Try PyRequest first.
    if let Ok(request) = object.cast::<PyRequest>() {
        return Ok(request.borrow().message());
    }
    // Try PyReply.
    if let Ok(reply) = object.cast::<PyReply>() {
        return Ok(reply.borrow().message());
    }
    // Try PyCall.
    if let Ok(call) = object.cast::<PyCall>() {
        return Ok(call.borrow().message());
    }
    Err(pyo3::exceptions::PyTypeError::new_err(
        "expected a Request, Reply, or Call object",
    ))
}

/// Resolve `(call_id, from_tag)` from a media-verb target.
///
/// Accepts three forms so the same verbs work whether the script holds a SIP
/// object or only the identifiers an event delivered:
///   * a `Request` / `Reply` / `Call` → today's `extract_message` +
///     `extract_delete_params` path (behaviour preserved exactly);
///   * a `(call_id, from_tag)` pair of strings;
///   * a bare `call_id` string → best-effort with an empty `from_tag`.
///
/// The pair / bare-string forms are what let an `@rtpengine.on_dtmf` handler —
/// which receives `call_id` / `from_tag` strings, not a SIP message — drive
/// `play_media` / `echo` / `stop_media` / DTMF / gating directly.
fn resolve_call_from_tag(target: &Bound<'_, PyAny>) -> PyResult<(String, String)> {
    // SIP object → the exact path the verbs used before (Call-ID + From-tag off
    // the message), so Request/Reply/Call callers are byte-for-byte unchanged.
    if target.cast::<PyRequest>().is_ok()
        || target.cast::<PyReply>().is_ok()
        || target.cast::<PyCall>().is_ok()
    {
        let message = extract_message(target)?;
        return extract_delete_params(&message);
    }
    // Bare `call_id` string → empty from_tag. Checked before the pair form
    // because a Python `str` is itself a 2-sequence of 1-char strings, so a
    // `(String, String)` extraction would misread a 2-char id as a pair.
    if let Ok(call_id) = target.extract::<String>() {
        return Ok((call_id, String::new()));
    }
    // `(call_id, from_tag)` pair of strings.
    if let Ok((call_id, from_tag)) = target.extract::<(String, String)>() {
        return Ok((call_id, from_tag));
    }
    Err(pyo3::exceptions::PyTypeError::new_err(
        "rtpengine media verb target must be a Request/Reply/Call, a \
         (call_id, from_tag) tuple, or a call_id string",
    ))
}

#[pymethods]
impl PyRtpEngine {
    /// Send an RTPEngine `offer` command.
    ///
    /// Two ways to hand it the offer:
    ///
    /// * **A SIP message** (the usual case): the SDP comes off the body of
    ///   `request` (a Request, or a Call's INVITE), the body is replaced with
    ///   the rewritten SDP, and the coroutine resolves to ``True``.
    /// * **Raw SDP** with ``sdp=``: for an offering party's SDP that reached the
    ///   script some other way, such as one party's new SDP on an access
    ///   transfer, which arrives in a dialog of its own. `request` then only
    ///   names the offerer: a Request, Reply or Call (its Call-ID and From-tag),
    ///   or a ``(call_id, from_tag)`` tuple. No message body is read or written;
    ///   the coroutine resolves to the rewritten SDP as ``str`` for the script
    ///   to send itself.
    ///
    /// The profile's two halves describe the two parties of the call, not the
    /// two commands: the ``offer`` half is what the callee is sent and the
    /// ``answer`` half what the caller is sent. On the call's first INVITE the
    /// rewritten offer goes to the callee, so it is shaped by the ``offer``
    /// half, and ``received_from`` (the request's source address) is applied
    /// when that half asks for it, since the SDP is the caller's.
    ///
    /// On a call this process has already anchored the command is a re-offer (a
    /// re-INVITE or an UPDATE) and follows whoever sent it. From the caller it
    /// is as above. From the callee the rewritten offer goes to the caller, so
    /// it is shaped by the ``answer`` half, and the callee is pinned to the
    /// request's source when the ``answer`` half asks for it: the half the
    /// callee was set up under. Pass the same ``profile=`` as on the first
    /// offer and each party keeps the transport, direction and
    /// ``received_from`` policy it started with, whoever re-offers.
    ///
    /// A raw re-offer names its party by tag: the tag of the party that made
    /// the first offer, or the tag its answer recorded for the other party.
    /// It is shaped by the same rule, and goes to the engine as ``reoffer``
    /// on the call-id the engine knows the call by, which differs from the
    /// SIP Call-ID after a siphon-terminated transfer re-anchored the call. The
    /// other party's answer can then be handed back raw too, with
    /// ``answer((call_id, offerer_tag), sdp=..., to_tag=answerer_tag)``. On a
    /// call siphon has not anchored, a raw offer is the call's first offer and
    /// records the session, as a message's does.
    ///
    /// Args:
    ///     request: A Request or Call object containing the INVITE with SDP.
    ///             With ``sdp=`` it only names the offerer: a Call, Request or
    ///             Reply, or a ``(call_id, from_tag)`` tuple. A bare
    ///             ``call_id`` string names no party and raises ``TypeError``.
    ///     profile: RTP profile name (default: "rtp_passthrough").
    ///     ws_uri: Bridge this leg's audio to an external WebSocket media server
    ///             (``siphon-rtp`` backend only), overriding the profile's own
    ///             ``ws_uri`` for this call. Supports ``{call_id}``,
    ///             ``{from_tag}``, ``{from_user}`` and ``{to_user}``
    ///             placeholders. The resolved URI is recorded on the media
    ///             session, so a later ``answer`` reuses it automatically.
    ///     beep_detection: Arm the record-tone ("voicemail beep") detector on this
    ///             leg for this call, overriding the profile. Arming it on the leg
    ///             toward the callee is what watches the party that might be a
    ///             machine; the tone arrives as ``@rtpengine.on_beep``, once per
    ///             leg per call. ``siphon-rtp`` backend only.
    ///     beep_cadence_guard_ms: How long the detector waits after a candidate
    ///             tone to rule out a cadenced ringback/busy tone. **Also the
    ///             detection latency** — the event trails the tone by this long.
    ///             Unset uses the engine default (4500 ms).
    ///     ws_sample_rate: L16 wire rate in Hz for the ``ws_uri`` bridge,
    ///             independent of the leg's codec rate and applied both ways.
    ///             Must be a multiple of 1000 within 8000-48000 (the engine fails
    ///             the offer rather than clamping, so it is checked here).
    ///     ws_tee_sample_rate: L16 wire rate in Hz for the ``ws_tee`` copy. Same
    ///             range rule; send-only, so it never changes what the call hears.
    ///     ws_vad_engine: Which uplink VAD to run — ``"energy"`` (cheap; any loud
    ///             sound reads as speech) or ``"neural"`` (answers "is this
    ///             speech", so it does not turn-start on noise).
    ///     ws_vad_min_speech_ms: **Leading** minimum continuous-speech run before
    ///             the speech-start edge (and barge-in) fires — distinct from the
    ///             trailing hangover. Rounded up to whole ptime frames and added
    ///             to turn-start latency, so 60-120 ms is the useful range.
    ///     sdp: The offering party's SDP (``str`` or ``bytes``). Switches to raw
    ///          mode. Blank raises ``ValueError``. No source address is carried,
    ///          so a profile's ``received_from`` does not gate the party's
    ///          media.
    ///     scope: Anchor this leg as an engine call of its own, for a proxy that
    ///          anchors both legs of one call under one Call-ID (the originating
    ///          and the terminating leg of a call between two of its users),
    ///          e.g. ``"orig"`` and ``"term"``. 1-64 ASCII letters, digits, ``-``
    ///          and ``_``. Pass the same scope to that leg's ``answer`` and
    ///          ``delete``. Omitted: the node's own scope, exactly as before.
    ///          ``ValueError`` on a B2BUA Call, whose legs have Call-IDs of
    ///          their own.
    ///
    /// Returns:
    ///     ``True``, or the rewritten SDP as ``str`` when ``sdp`` was passed.
    #[pyo3(signature = (request, profile=None, ws_uri=None, beep_detection=None, beep_cadence_guard_ms=None, ws_sample_rate=None, ws_tee_sample_rate=None, ws_vad_engine=None, ws_vad_min_speech_ms=None, sdp=None, scope=None))]
    #[allow(clippy::too_many_arguments)]
    fn offer<'py>(
        &self,
        python: Python<'py>,
        request: &Bound<'py, PyAny>,
        profile: Option<&str>,
        ws_uri: Option<&str>,
        beep_detection: Option<bool>,
        beep_cadence_guard_ms: Option<u32>,
        ws_sample_rate: Option<u32>,
        ws_tee_sample_rate: Option<u32>,
        ws_vad_engine: Option<&str>,
        ws_vad_min_speech_ms: Option<u32>,
        sdp: Option<&Bound<'py, PyAny>>,
        scope: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let scope = scope::per_call_scope(scope, &[Some(request)], &self.client, "offer")?;
        let sessions = scope::store_for(&self.sessions, scope.as_ref())?;
        let offer::OfferInput {
            call_id,
            from_tag,
            sdp: offer_sdp,
            body,
            identity,
            source_ip,
        } = offer::OfferInput::resolve(request, sdp)?;
        let anchored = sessions.get(&call_id);
        let (profile_name, entry) = offer::anchoring_entry(
            &self.registry,
            anchored.as_ref(),
            profile.unwrap_or(DEFAULT_PROFILE),
            &offer_sdp,
        )?;
        // Shaped for the party the rewritten offer is sent to: the callee of
        // the call under the `offer` half, and on a re-offer from the callee
        // the caller, under the `answer` half that has described it since the
        // call was set up. The offerer is named by its tag, so a raw re-offer
        // from either party follows the same rule.
        let mut flags = match answer::shaping_half(
            anchored.as_ref(),
            &from_tag,
            crate::rtpengine::session::ProfileHalf::Offer,
        ) {
            crate::rtpengine::session::ProfileHalf::Offer => entry.offer.clone(),
            crate::rtpengine::session::ProfileHalf::Answer => entry.answer.clone(),
        };
        // The offer is the sending party's SDP, so that party's own policy
        // decides whether it is pinned to the request's source, whichever
        // half shapes this command.
        flags.carry_received_from = answer::party_pins_ingress(
            anchored.as_ref(),
            &from_tag,
            entry,
            &self.registry,
            crate::rtpengine::session::ProfileHalf::Offer,
        );

        // Resolve + template the bridge URI, then finalise the flags. Both run
        // before the async block so a bad template or an unhonourable flag
        // raises to the script instead of failing a call already in flight.
        let resolved_ws_uri =
            resolve_ws_uri(ws_uri, &sessions, &call_id, entry.offer.ws_uri.as_deref());
        let overrides = MediaOverrides::parse(
            beep_detection,
            beep_cadence_guard_ms,
            ws_sample_rate,
            ws_tee_sample_rate,
            ws_vad_min_speech_ms,
            ws_vad_engine,
        )?;
        let mut flags = finalise_flags(
            flags,
            &self.client,
            resolved_ws_uri,
            overrides,
            source_ip.as_deref(),
            &profile_name,
        )?;
        // The message mode's offer is the message's own SDP, so its Call-ID
        // labels the captures. A raw SDP need not belong to the call's SIP
        // dialog (an access transfer hands one party's over in another), so it
        // stamps none, as a raw answer does not.
        if body.is_some() {
            // The handler's own decision to capture the call's media: the
            // call's capture opens only once the handler has returned.
            flags.stamp_sip_call_id_deciding(&call_id, pending_capture_decision(request));
        }
        expand_stream_uris(&mut flags, &call_id, &from_tag, identity.as_ref())?;
        let command = offer::OfferCommand::new(
            &sessions,
            call_id,
            from_tag,
            offer_sdp,
            profile_name.to_string(),
            flags.ws_uri.clone(),
        )
        .under(scope);

        let client = Arc::clone(&self.client);
        match body {
            // Message mode: the rewritten SDP replaces the message's body.
            Some(message) => crate::script::awaitable(python, async move {
                let rewritten_sdp = command.send(&client, &sessions, &flags).await?;
                replace_body(&message, &rewritten_sdp)?;
                Ok(true)
            }),
            // Raw mode: the script sends the rewritten SDP itself.
            None => crate::script::awaitable(python, async move {
                let rewritten_sdp = command.send(&client, &sessions, &flags).await?;
                Ok(String::from_utf8_lossy(&rewritten_sdp).into_owned())
            }),
        }
    }

    /// Send an RTPEngine `answer` command.
    ///
    /// Two ways to hand it the answer:
    ///
    /// * **A SIP reply** (the usual proxy / B2BUA case): the SDP and To-tag come
    ///   off `reply`, its body is replaced with the rewritten SDP, and the
    ///   coroutine resolves to ``True``.
    /// * **Raw SDP** with ``sdp=``: for a far side that is not a SIP agent and
    ///   hands over its answer some other way. No message body is read or
    ///   written; the coroutine resolves to the rewritten SDP as ``str`` for the
    ///   script to send itself, typically in ``call.answer(200, "OK", body=...)``.
    ///
    /// In B2BUA mode the offer was keyed by the A-leg Call-ID/From-tag, but the
    /// reply carries B-leg identifiers. The A-leg identifiers are resolved
    /// automatically when the reply carries an A-leg reference (set by the
    /// dispatcher), or via an explicit `call` parameter.
    ///
    /// The engine is addressed by the call-id the matching ``offer`` used, which
    /// differs from the SIP Call-ID after a siphon-terminated transfer re-anchored
    /// the call.
    ///
    /// Profile precedence:
    ///   1. Explicit ``profile=`` argument (script override).
    ///   2. Profile recorded by the matching ``offer`` (looked up by A-leg
    ///      Call-ID).  This is what most B2BUA scripts want — call
    ///      ``rtpengine.offer(call, profile="…")`` once and the answer side
    ///      mirrors it automatically, including for early-media 18x.
    ///   3. ``DEFAULT_PROFILE`` (``rtp_passthrough``) when no offer was ever
    ///      recorded for this Call-ID.
    ///
    /// Delayed offer (RFC 3264 §4): when the INVITE carried no SDP, the reply's
    /// SDP is the offer, not an answer. It goes to the engine as an ``offer``
    /// from the replying party's side, and siphon completes it with the caller's
    /// answer from the ACK itself, so a script calls ``answer`` the same way for
    /// both.
    ///
    /// Whose SDP, and for whom. The SDP in a reply is the replying party's, and
    /// the rewritten SDP goes to the other party:
    ///
    /// * The callee replies (the 2xx or an 18x to the INVITE, or a delayed
    ///   offer). The result goes to the caller, shaped by the profile's
    ///   ``answer`` half.
    /// * The caller replies to a re-INVITE or an UPDATE from the callee. The
    ///   result goes to the callee, shaped by the ``offer`` half, which is what
    ///   the callee has been sent since the call was set up. The tags recorded
    ///   for the two parties are not changed by it.
    ///
    /// ``received_from`` is stamped with the address the reply arrived from,
    /// never the address of the ``call=`` object, which is the other party's.
    /// Whether it is stamped is the replying party's own policy: the
    /// ``answer`` half's for the callee, the ``offer`` half's for the caller.
    ///
    /// Args:
    ///     reply: A Reply or Call object containing the 200 OK with SDP.
    ///     profile: RTP profile name. When omitted, the profile recorded by
    ///              the matching offer is used; falls back to
    ///              ``"rtp_passthrough"`` only if no prior offer exists.
    ///     call: Optional Call object — when provided, Call-ID and From-tag are
    ///           taken from this object (matching the earlier `offer`), while
    ///           To-tag and SDP body still come from `reply`.
    ///     ws_uri: WebSocket bridge URI override for this call (``siphon-rtp``
    ///             backend only). When omitted, the URI recorded by the matching
    ///             ``offer`` is reused, then the resolved profile's own —
    ///             the same precedence as ``profile``.
    ///     beep_detection: Arm the record-tone ("voicemail beep") detector on this
    ///             leg for this call, overriding the profile. Delivered as
    ///             ``@rtpengine.on_beep``, once per leg per call. ``siphon-rtp``
    ///             backend only.
    ///     beep_cadence_guard_ms: Cadence guard for the beep detector, and also
    ///             its detection latency. Unset uses the engine default (4500 ms).
    ///     ws_sample_rate: L16 wire rate in Hz for the ``ws_uri`` bridge. Must be
    ///             a multiple of 1000 within 8000-48000.
    ///     ws_tee_sample_rate: L16 wire rate in Hz for the ``ws_tee`` copy. Same
    ///             range rule; send-only.
    ///     ws_vad_engine: ``"energy"`` or ``"neural"`` uplink VAD.
    ///     ws_vad_min_speech_ms: Leading minimum continuous-speech run before the
    ///             speech-start edge fires (60-120 ms is the useful range).
    ///     sdp: The far side's answer SDP (``str`` or ``bytes``), for a far side
    ///          that is not a SIP agent. Switches to raw mode: ``reply`` then only
    ///          names the offer being answered — a Call, Request or Reply, or a
    ///          ``(call_id, from_tag)`` tuple; a bare ``call_id`` string names no
    ///          from-tag and raises ``TypeError`` — and the rewritten SDP is
    ///          returned rather than written into a body. No source address is
    ///          carried: siphon never heard from that far side, so a profile's
    ///          ``received_from`` does not gate its media.
    ///     to_tag: Tag naming the answering party to the engine. Raw mode only
    ///             (``ValueError`` without ``sdp``). When omitted: the To-tag on
    ///             ``reply`` if it carries one, else the tag an earlier answer on
    ///             this call recorded, so a re-answer reaches the same party, else
    ///             a new one.
    ///     scope: The per-call scope the leg's ``offer`` named; its recorded
    ///             profile and tags are that leg's own. Omitted: the node's own
    ///             scope. ``ValueError`` on a B2BUA reply or Call.
    ///
    /// Returns:
    ///     ``True``, or the rewritten SDP as ``str`` when ``sdp`` was passed.
    #[pyo3(signature = (reply, profile=None, call=None, ws_uri=None, beep_detection=None, beep_cadence_guard_ms=None, ws_sample_rate=None, ws_tee_sample_rate=None, ws_vad_engine=None, ws_vad_min_speech_ms=None, sdp=None, to_tag=None, scope=None))]
    #[allow(clippy::too_many_arguments)]
    fn answer<'py>(
        &self,
        python: Python<'py>,
        reply: &Bound<'py, PyAny>,
        profile: Option<&str>,
        call: Option<&Bound<'py, PyAny>>,
        ws_uri: Option<&str>,
        beep_detection: Option<bool>,
        beep_cadence_guard_ms: Option<u32>,
        ws_sample_rate: Option<u32>,
        ws_tee_sample_rate: Option<u32>,
        ws_vad_engine: Option<&str>,
        ws_vad_min_speech_ms: Option<u32>,
        sdp: Option<&Bound<'py, PyAny>>,
        to_tag: Option<&str>,
        scope: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let scope = scope::per_call_scope(scope, &[Some(reply), call], &self.client, "answer")?;
        let sessions = scope::store_for(&self.sessions, scope.as_ref())?;
        let mut exchange = AnswerExchange::resolve(reply, call, sdp, to_tag, &sessions)?;
        exchange.scope = scope;

        let profile_name =
            offer::answer_profile(&self.registry, &sessions, &exchange.call_id, profile)?;
        let entry = self.registry.get(&profile_name).ok_or_else(|| {
            pyo3::exceptions::PyValueError::new_err(format!(
                "unknown RTP profile '{profile_name}'; valid profiles: {}",
                self.registry.profile_names().join(", ")
            ))
        })?;
        // The flags of the command the engine is actually sent: a delayed offer
        // goes to it as an `offer`.
        let side = if exchange.delayed_offer {
            &entry.offer
        } else {
            &entry.answer
        };
        let flags = exchange.command_flags(
            entry,
            &self.registry,
            sessions.get(&exchange.call_id).as_ref(),
        );

        // The bridge belongs to the offerer's leg, so template against the A-leg
        // identifiers resolved above — not the reply's own tags.
        let resolved_ws_uri =
            resolve_ws_uri(ws_uri, &sessions, &exchange.call_id, side.ws_uri.as_deref());
        let overrides = MediaOverrides::parse(
            beep_detection,
            beep_cadence_guard_ms,
            ws_sample_rate,
            ws_tee_sample_rate,
            ws_vad_min_speech_ms,
            ws_vad_engine,
        )?;
        let mut flags = finalise_flags(
            flags,
            &self.client,
            resolved_ws_uri,
            overrides,
            exchange.source_ip.as_deref(),
            &profile_name,
        )?;
        if let Some(answerer_sip_call_id) = exchange.answerer_sip_call_id.as_deref() {
            flags.stamp_sip_call_id(answerer_sip_call_id);
        }
        expand_stream_uris(
            &mut flags,
            &exchange.call_id,
            &exchange.from_tag,
            exchange.identity.as_ref(),
        )?;
        let resolved_ws_uri = flags.ws_uri.clone();

        let client = Arc::clone(&self.client);
        let body = exchange.body.take();
        match body {
            // Reply mode: the rewritten SDP replaces the reply's body.
            Some(message) => crate::script::awaitable(python, async move {
                let rewritten_sdp = exchange
                    .send(&client, &sessions, &flags, &profile_name, resolved_ws_uri)
                    .await?;
                replace_body(&message, &rewritten_sdp)?;
                Ok(true)
            }),
            // Raw mode: the script sends the rewritten SDP itself.
            None => crate::script::awaitable(python, async move {
                let rewritten_sdp = exchange
                    .send(&client, &sessions, &flags, &profile_name, resolved_ws_uri)
                    .await?;
                Ok(String::from_utf8_lossy(&rewritten_sdp).into_owned())
            }),
        }
    }

    /// Single-leg UAS answer — synthesise an RFC 3264 answer for the caller's
    /// **own** offer, with the media engine as the far side (IVR / echo /
    /// announcement server).  Unlike :meth:`answer`, this takes the offer
    /// (INVITE) — not a peer's reply — because there is no far leg: the engine
    /// picks one encodable codec from the offer and returns the answer SDP for
    /// the script to put in its own 2xx.
    ///
    /// Profile precedence matches :meth:`answer`:
    ///   1. Explicit ``profile=`` argument (script override).
    ///   2. Profile recorded by a matching ``offer`` (looked up by Call-ID).
    ///   3. ``DEFAULT_PROFILE`` (``rtp_passthrough``).
    ///
    /// When the offer carries no codec this build can encode (RFC 3264 §6.1 —
    /// the answer must select from the offered formats), the engine cannot
    /// answer.  With ``auto_reject=True`` (default) and a ``Call`` target, a
    /// deferred ``488 Not Acceptable Here`` (RFC 3261 §13.3.1.2) is set on the
    /// call and the coroutine resolves to ``None``.  With ``auto_reject=False``
    /// (or a non-``Call`` target) it raises ``ValueError`` instead, leaving the
    /// response to the script.
    ///
    /// Native ``siphon-rtp`` backend only; rtpengine and rtpproxy reject.
    ///
    /// Args:
    ///     call: A ``Call`` (B2BUA) — or ``Request`` — carrying the INVITE offer
    ///           whose Call-ID / From-tag / SDP drive the single-leg answer.
    ///     profile: RTP profile name.  When omitted, the profile recorded by a
    ///              matching offer is used; falls back to ``"rtp_passthrough"``.
    ///     auto_reject: When ``True`` (default) and ``call`` is a ``Call``, a
    ///                  no-encodable-codec engine result sets a deferred
    ///                  ``488 Not Acceptable Here`` on the call and returns
    ///                  ``None``.  When ``False`` it raises ``ValueError``.
    ///     ws_uri: Bridge this leg's audio to an external WebSocket media server
    ///             instead of a far SIP leg — the shape a voice-AI answer takes,
    ///             since the WS server *is* the far side. Overrides the
    ///             profile's own ``ws_uri``; supports the same placeholders as
    ///             :meth:`offer`.
    ///
    /// Returns:
    ///     The answer SDP as ``str`` on success, or ``None`` when the offer had
    ///     no encodable codec and it was auto-rejected with a 488.
    ///     beep_detection: Arm the record-tone ("voicemail beep") detector on this
    ///             leg for this call, overriding the profile. Delivered as
    ///             ``@rtpengine.on_beep``, once per leg per call. ``siphon-rtp``
    ///             backend only.
    ///     beep_cadence_guard_ms: Cadence guard for the beep detector, and also
    ///             its detection latency. Unset uses the engine default (4500 ms).
    ///     ws_sample_rate: L16 wire rate in Hz for the ``ws_uri`` bridge. Must be
    ///             a multiple of 1000 within 8000-48000.
    ///     ws_tee_sample_rate: L16 wire rate in Hz for the ``ws_tee`` copy. Same
    ///             range rule; send-only.
    ///     ws_vad_engine: ``"energy"`` or ``"neural"`` uplink VAD.
    ///     ws_vad_min_speech_ms: Leading minimum continuous-speech run before the
    ///             speech-start edge fires (60-120 ms is the useful range).
    ///     scope: Answer this leg as an engine call of its own, as
    ///             :meth:`offer` anchors one; pass it to the leg's later verbs.
    ///             ``ValueError`` on a B2BUA Call.
    #[pyo3(signature = (call, profile=None, auto_reject=true, ws_uri=None, beep_detection=None, beep_cadence_guard_ms=None, ws_sample_rate=None, ws_tee_sample_rate=None, ws_vad_engine=None, ws_vad_min_speech_ms=None, scope=None))]
    #[allow(clippy::too_many_arguments)]
    fn answer_local<'py>(
        &self,
        python: Python<'py>,
        call: &Bound<'py, PyAny>,
        profile: Option<&str>,
        auto_reject: bool,
        ws_uri: Option<&str>,
        beep_detection: Option<bool>,
        beep_cadence_guard_ms: Option<u32>,
        ws_sample_rate: Option<u32>,
        ws_tee_sample_rate: Option<u32>,
        ws_vad_engine: Option<&str>,
        ws_vad_min_speech_ms: Option<u32>,
        scope: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let scope = scope::per_call_scope(scope, &[Some(call)], &self.client, "answer_local")?;
        let sessions = scope::store_for(&self.sessions, scope.as_ref())?;
        let message = extract_message(call)?;
        let (call_id, from_tag, offer_sdp_bytes) = extract_offer_params(&message)?;
        let offer_sdp = String::from_utf8_lossy(&offer_sdp_bytes).into_owned();

        // Resolve the answer-side flags exactly as `answer` does (explicit
        // profile → offer-recorded profile → default).
        let profile_name = offer::answer_profile(&self.registry, &sessions, &call_id, profile)?;
        let entry = self.registry.get(&profile_name).ok_or_else(|| {
            pyo3::exceptions::PyValueError::new_err(format!(
                "unknown RTP profile '{profile_name}'; valid profiles: {}",
                self.registry.profile_names().join(", ")
            ))
        })?;
        let flags = entry.answer.clone();

        let source_ip = extract_source_ip(call);
        let resolved_ws_uri =
            resolve_ws_uri(ws_uri, &sessions, &call_id, entry.answer.ws_uri.as_deref());
        let overrides = MediaOverrides::parse(
            beep_detection,
            beep_cadence_guard_ms,
            ws_sample_rate,
            ws_tee_sample_rate,
            ws_vad_min_speech_ms,
            ws_vad_engine,
        )?;
        let mut flags = finalise_flags(
            flags,
            &self.client,
            resolved_ws_uri,
            overrides,
            source_ip.as_deref(),
            &profile_name,
        )?;
        // The engine answers the message's own offer.
        flags.stamp_sip_call_id_deciding(&call_id, pending_capture_decision(call));
        expand_stream_uris(&mut flags, &call_id, &from_tag, Some(&message))?;
        let resolved_ws_uri = flags.ws_uri.clone();

        // Capture an owned handle to the Call for the auto-488 path, cloned
        // while the GIL is held (free-threaded `Py::clone` rule).  `None` when
        // auto_reject is off or the target isn't a `Call` (a bare `Request` has
        // no deferred-reject channel).  `extract_message` above already released
        // its transient borrow of the object, so borrowing this handle later in
        // the async block cannot alias.
        let reject_call: Option<Py<PyCall>> = if auto_reject {
            call.cast::<PyCall>()
                .ok()
                .map(|bound| bound.clone().unbind())
        } else {
            None
        };

        let client = Arc::clone(&self.client);
        let profile_str = profile_name.clone();
        let leg = self.client.leg(&call_id, scope.as_ref());

        crate::script::awaitable(python, async move {
            let result = leg
                .run(client.answer_local(leg.call_id(), &from_tag, &offer_sdp, &flags))
                .await;
            match classify_answer_local(result, reject_call.is_some()) {
                AnswerLocalOutcome::Answered(answer_sdp) => {
                    debug!(
                        call_id = %call_id,
                        sdp_len = answer_sdp.len(),
                        "rtpengine.answer_local: answer SDP synthesised"
                    );
                    // Record the session exactly as `offer` does, so `delete`,
                    // active-session accounting, and a later `rtpengine.answer`
                    // profile-reuse all work.
                    let takeover = resolved_ws_uri.is_some();
                    sessions.insert(MediaSession {
                        rtpengine_call_id: call_id.clone(),
                        call_id: call_id.clone(),
                        from_tag,
                        to_tag: None,
                        profile: profile_str,
                        ws_uri: resolved_ws_uri,
                        ws_tee: flags.ws_tee.clone(),
                        ws_tee_streams: Default::default(),
                        ws_bridge_attached: false,
                        ws_split_attached: false,
                        bridge_sides: None,
                        created_at: std::time::Instant::now(),
                    });
                    if !takeover {
                        sessions.record_local_answer(&call_id, &answer_sdp);
                    }
                    Ok(crate::script::Deferred::build(move |_| {
                        Ok(Some(answer_sdp))
                    }))
                }
                AnswerLocalOutcome::Reject488 => {
                    debug!(
                        call_id = %call_id,
                        "rtpengine.answer_local: no encodable codec, deferred 488 Not Acceptable Here"
                    );
                    // reject_call is Some here (can_reject implied it).
                    Ok(crate::script::Deferred::build(move |py| {
                        reject_call.map_or(Ok(()), |call| arm_auto_reject(call.bind(py)))?;
                        Ok(None::<String>)
                    }))
                }
                AnswerLocalOutcome::ValueError => Err(pyo3::exceptions::PyValueError::new_err(
                    "no encodable codec in offer",
                )),
                AnswerLocalOutcome::RuntimeError(message) => {
                    Err(pyo3::exceptions::PyRuntimeError::new_err(message))
                }
            }
        })
    }

    /// Send an RTPEngine `delete` command to tear down the media session.
    ///
    /// Without ``scope`` it also deletes every leg of the call that an
    /// ``offer(..., scope=...)`` anchored, so one teardown ends both legs a
    /// proxy anchored under one Call-ID. With ``scope`` only that leg goes.
    /// Teardown is best-effort: an engine refusal is logged, not raised.
    ///
    /// Args:
    ///     request: A Request or Call object (used to extract Call-ID/From-tag).
    ///     scope: Delete only the leg anchored under this per-call scope.
    ///            ``ValueError`` on a B2BUA Call.
    #[pyo3(signature = (request, scope=None))]
    fn delete<'py>(
        &self,
        python: Python<'py>,
        request: &Bound<'py, PyAny>,
        scope: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let scope = scope::per_call_scope(scope, &[Some(request)], &self.client, "delete")?;
        let message = extract_message(request)?;
        let (call_id, from_tag) = extract_delete_params(&message)?;

        let client = Arc::clone(&self.client);
        let sessions = Arc::clone(&self.sessions);

        crate::script::awaitable(python, async move {
            if let Some(scope) = scope {
                scope::delete_leg(&client, &sessions, &call_id, &from_tag, &scope).await;
                return Ok(true);
            }
            match client.delete(&call_id, &from_tag).await {
                Ok(()) => {
                    debug!(call_id = %call_id, "RTPEngine session deleted");
                }
                Err(error) if error.is_call_not_found() => {
                    // Not a failure: the engine had already released the
                    // session.  A script's teardown legitimately reaches this
                    // on both paths that release the media before the handler
                    // runs — the media-timeout reaper drops the call before it
                    // emits the event `@rtpengine.on_media_timeout` fires on,
                    // and the `on_answer`-failure path releases it before
                    // `@b2bua.on_failure` runs.  Warning on the ordinary race
                    // trains operators to skim teardown warnings, which buries
                    // the delete failures that do mean something (engine
                    // unreachable, a leaked session).  Same rule the dispatcher
                    // already applies at its own safety-net deletes.
                    debug!(call_id = %call_id, "RTPEngine session already released");
                }
                Err(error) => {
                    // Log but don't fail — teardown is best-effort here, but
                    // this one is worth an operator's attention.
                    warn!(call_id = %call_id, error = %error, "RTPEngine delete failed");
                }
            }

            sessions.remove(&call_id);
            scope::delete_scoped_legs(&client, &sessions, &call_id, &from_tag).await;
            Ok(true)
        })
    }

    /// Tear down a call's media by Call-ID, without a SIP message in hand.
    ///
    /// For a call that ends outside any SIP transaction: an Rx Abort-Session
    /// (`@diameter.on_request`), an N5 termination (`@sbi.on_terminate`), a
    /// periodic sweep. ``delete()`` needs a request, reply or call to read the
    /// tags from; this needs only the Call-ID.
    ///
    /// A call this process anchored is deleted with its own engine call-id and
    /// From-tag. ``from_tag`` overrides the tracked tag. With neither, the whole
    /// call is deleted by id (rtpengine; siphon-rtp limits it to calls this node
    /// created). rtpproxy cannot address a call without a tag, so there an
    /// untracked call needs ``from_tag``.
    ///
    /// Args:
    ///     call_id: The SIP Call-ID the media was anchored under.
    ///     from_tag: The From-tag to delete with, if not the tracked one.
    ///     scope: Release only the leg an ``offer(..., scope=...)`` anchored
    ///            under this scope. Omitted: the call's own media and every
    ///            leg anchored under the Call-ID, each under its own scope.
    ///
    /// Returns:
    ///     ``True`` when the engine released the call, ``False`` when it no
    ///     longer held it (already timed out, or never anchored).
    ///
    /// Raises:
    ///     ValueError: ``call_id`` is empty, or ``scope`` is invalid.
    ///     RuntimeError: the engine could not be reached or refused the delete.
    #[pyo3(signature = (call_id, from_tag=None, scope=None))]
    fn delete_call<'py>(
        &self,
        python: Python<'py>,
        call_id: String,
        from_tag: Option<String>,
        scope: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        if call_id.is_empty() {
            return Err(pyo3::exceptions::PyValueError::new_err("call_id is empty"));
        }
        let scope = scope::per_call_scope(scope, &[], &self.client, "delete_call")?;
        let client = Arc::clone(&self.client);
        let sessions = Arc::clone(&self.sessions);
        crate::script::awaitable(python, async move {
            client
                .release_call(&sessions, &call_id, from_tag.as_deref(), scope.as_ref())
                .await
                .map_err(|error| {
                    pyo3::exceptions::PyRuntimeError::new_err(format!(
                        "media delete of {call_id} failed: {error}"
                    ))
                })
        })
    }

    /// Ping the RTPEngine instance(s). Returns True if healthy.
    fn ping<'py>(&self, python: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let client = Arc::clone(&self.client);

        crate::script::awaitable(python, async move {
            match client.ping().await {
                Ok(()) => Ok(true),
                Err(error) => {
                    warn!(error = %error, "RTPEngine ping failed");
                    Ok(false)
                }
            }
        })
    }

    /// Send a `play media` command — inject an audio prompt into the call.
    ///
    /// Exactly one of ``file``, ``blob``, ``db_id``, ``tone`` or ``url`` must be
    /// supplied.
    ///
    /// The party whose tag is passed hears the prompt, in place of the other
    /// party's audio: the engine plays "toward a leg" (siphon-rtp control
    /// protocol, ``play_media``). A SIP object gives the From-tag, so
    /// ``play_media(call)`` plays to the caller and ``(call_id, callee_tag)``
    /// to the callee. ``to_tag`` scopes it to one peer of several (MPTY).
    ///
    /// Requires rtpengine built with ``--with-transcoding`` and launched with
    /// ``--audio-player=on-demand``. VoLTE prompts (AMR-NB/WB) need licensed
    /// codec plugins; G.711 and Opus prompts work without them.
    ///
    /// Args:
    ///     target: Request, Reply, or Call object — used to derive Call-ID
    ///             and From-tag.
    ///     file: Absolute path to an audio file on the rtpengine host.
    ///     blob: Raw audio bytes to play (e.g. TTS output).
    ///     db_id: Reference to a prompt stored in rtpengine's prompt DB.
    ///     tone: A synthesised call-progress tone — no audio file to provision.
    ///           Either a preset name (``"ringback_eu"``, ``"busy_na"``,
    ///           ``"dial_uk"``, …) or an explicit cadence spec in the engine's
    ///           tone grammar (``"425/1000,0/4000*inf"`` = 425 Hz one second on,
    ///           four seconds off, forever). The two are told apart by the
    ///           ``/``. Rendered at the leg's codec rate, so never resampled.
    ///           Native **siphon-rtp** backend only.
    ///     url: An ``http://`` / ``https://`` WAV the **engine** fetches from its
    ///          own network position. The fetch is bounded engine-side (connect,
    ///          first-byte, overall deadline, size cap, redirect cap) and runs
    ///          off the media path, so a URL that never answers ends the
    ///          *playback*, never the leg — it comes back as a play that
    ///          produced no audio rather than a stalled call. The accept carries
    ///          no duration (the length is unknown until the body arrives).
    ///          Native **siphon-rtp** backend only.
    ///     gain_decibels: Playout gain in whole decibels relative to the
    ///           source's own level, clamped engine-side to −60..=+12. Native
    ///           **siphon-rtp** backend only.
    ///     repeat: Total number of times to play the prompt (default: once), or
    ///           ``"inf"`` to play until stopped (native **siphon-rtp** backend
    ///           only, and only with ``wait=False``).
    ///     start_ms: Offset into the file at which to start (milliseconds).
    ///     duration_ms: Cap on playback length (milliseconds).
    ///     to_tag: Optional peer tag for MPTY scoping.
    ///     wait: When ``True`` (default), block until the prompt finishes playing
    ///           (``await`` returns only once it has drained), so a script can
    ///           sequence a following action — e.g. ``echo()`` — after it with no
    ///           overlap. The coroutine parks while it waits (no worker is held).
    ///           ``wait=False`` returns as soon as the engine accepts the prompt
    ///           (fire-and-forget — music-on-hold / background). Native
    ///           ``siphon-rtp`` backend only; the rtpengine / rtpproxy backends
    ///           have no completion signal and always return on accept.
    ///     scope: The per-call scope the leg was offered under
    ///           (``offer(..., scope=)``), for a proxy anchoring two legs of one
    ///           Call-ID. Omitted: the node's call, or the call's one scoped leg
    ///           when only one is anchored and the call has no session of its
    ///           own. ``ValueError`` when invalid, or on a B2BUA Call.
    ///
    /// Returns:
    ///     The played duration in milliseconds if the engine reports one, else
    ///     ``None`` (also ``None`` when the prompt was stopped / superseded before
    ///     it finished, or the fallback timeout elapsed).
    #[pyo3(signature = (target, file=None, blob=None, db_id=None, tone=None, url=None, repeat=None, start_ms=None, duration_ms=None, gain_decibels=None, to_tag=None, wait=true, scope=None))]
    #[allow(clippy::too_many_arguments)]
    fn play_media<'py>(
        &self,
        python: Python<'py>,
        target: &Bound<'py, PyAny>,
        file: Option<String>,
        blob: Option<Vec<u8>>,
        db_id: Option<u64>,
        tone: Option<String>,
        url: Option<String>,
        repeat: Option<Bound<'py, PyAny>>,
        start_ms: Option<u64>,
        duration_ms: Option<u64>,
        gain_decibels: Option<i32>,
        to_tag: Option<String>,
        wait: bool,
        scope: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let source = resolve_play_media_source(file, blob, db_id, tone, url)?;
        let repeat = repeat::parse_repeat(repeat.as_ref())?;
        repeat::refuse_endless_wait(repeat, wait)?;

        let (call_id, from_tag) = resolve_call_from_tag(target)?;
        let leg = self.leg(scope, Some(target), &call_id, "play_media")?;

        let client = Arc::clone(&self.client);

        crate::script::awaitable(python, async move {
            let outcome = leg
                .run(client.play_media(
                    leg.call_id(),
                    &from_tag,
                    &source,
                    repeat,
                    start_ms,
                    duration_ms,
                    to_tag.as_deref(),
                    // Superseding playback — `play_overlay` is the additive twin.
                    false,
                    gain_decibels,
                    wait,
                ))
                .await
                .map_err(|error| {
                    pyo3::exceptions::PyRuntimeError::new_err(format!(
                        "rtpengine.play_media failed: {error}"
                    ))
                })?;
            debug!(
                call_id = %call_id,
                duration_ms = ?outcome.duration_ms,
                "rtpengine play_media"
            );
            Ok(outcome.duration_ms)
        })
    }

    /// Start an **overlay** playback — mix audio *under* the party's live egress
    /// instead of replacing it, and return its ``play_id`` handle.
    ///
    /// The additive twin of :meth:`play_media`. Where ``play_media`` answers
    /// "how long did it play", this answers "which playback is it", because that
    /// is what an overlay is for: a music bed you will duck with
    /// :meth:`set_play_gain` and stop individually with
    /// ``stop_media(target, play_id=...)``.
    ///
    /// Up to **four** overlays run concurrently per direction, each with its own
    /// ``play_id`` and its own completion. Starting a fifth is rejected rather
    /// than displacing one — a script that lost a playback it believes is
    /// running has no way to notice. An overlay never supersedes anything,
    /// including another overlay.
    ///
    /// Returns immediately on the engine's accept (an overlay is background
    /// audio; there is no ``wait``). Native **siphon-rtp** backend only.
    ///
    /// ```python,ignore
    /// bed = await rtpengine.play_overlay(call, file="/prompts/hold.wav", repeat="inf")
    /// await rtpengine.play_media(call, file="/prompts/agent.wav")
    /// await rtpengine.set_play_gain(call, bed, -18)   # duck the bed
    /// await rtpengine.stop_media(call, play_id=bed)
    /// ```
    ///
    /// Args:
    ///     target: Request, Reply, or Call object.
    ///     file / blob / db_id / tone / url: exactly one, as for
    ///         :meth:`play_media`.
    ///     repeat: Total number of times to play, or ``"inf"`` until stopped.
    ///     start_ms: Offset into the source at which to start.
    ///     duration_ms: Hard playout cap — the only bound, short of a stop, on
    ///         an endless (``*inf``) tone.
    ///     gain_decibels: Playout gain relative to the source's own level,
    ///         clamped engine-side to −60..=+12.
    ///     to_tag: Optional peer tag for MPTY scoping.
    ///     scope: The leg's per-call scope, as for :meth:`play_media`.
    ///
    /// Returns:
    ///     The ``play_id`` of the started overlay, or ``None`` if the engine
    ///     assigned none.
    #[pyo3(signature = (target, file=None, blob=None, db_id=None, tone=None, url=None, repeat=None, start_ms=None, duration_ms=None, gain_decibels=None, to_tag=None, scope=None))]
    #[allow(clippy::too_many_arguments)]
    fn play_overlay<'py>(
        &self,
        python: Python<'py>,
        target: &Bound<'py, PyAny>,
        file: Option<String>,
        blob: Option<Vec<u8>>,
        db_id: Option<u64>,
        tone: Option<String>,
        url: Option<String>,
        repeat: Option<Bound<'py, PyAny>>,
        start_ms: Option<u64>,
        duration_ms: Option<u64>,
        gain_decibels: Option<i32>,
        to_tag: Option<String>,
        scope: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let source = resolve_play_media_source(file, blob, db_id, tone, url)?;
        let repeat = repeat::parse_repeat(repeat.as_ref())?;

        let (call_id, from_tag) = resolve_call_from_tag(target)?;
        let leg = self.leg(scope, Some(target), &call_id, "play_overlay")?;

        let client = Arc::clone(&self.client);

        crate::script::awaitable(python, async move {
            let outcome = leg
                .run(client.play_media(
                    leg.call_id(),
                    &from_tag,
                    &source,
                    repeat,
                    start_ms,
                    duration_ms,
                    to_tag.as_deref(),
                    true,
                    gain_decibels,
                    // An overlay is background audio: blocking until it drains
                    // would defeat the point (and an endless tone never drains).
                    false,
                ))
                .await
                .map_err(|error| {
                    pyo3::exceptions::PyRuntimeError::new_err(format!(
                        "rtpengine.play_overlay failed: {error}"
                    ))
                })?;
            debug!(
                call_id = %call_id,
                play_id = ?outcome.play_id,
                "rtpengine play_overlay"
            );
            Ok(outcome.play_id)
        })
    }

    /// Send a `stop media` command — stop prompt playback on the monologue
    /// selected by the SIP object's From-tag.
    ///
    /// ``play_id`` stops one specific playback (an individual overlay slot, from
    /// :meth:`play_overlay`); omitting it stops everything playing on the leg.
    /// A ``play_id`` is native **siphon-rtp** only — the other backends have no
    /// handle on an individual playback, and are refused rather than widened
    /// into "stop everything", which would kill playbacks the script meant to
    /// keep running. ``scope`` names the leg as for :meth:`play_media`.
    #[pyo3(signature = (target, play_id=None, scope=None))]
    fn stop_media<'py>(
        &self,
        python: Python<'py>,
        target: &Bound<'py, PyAny>,
        play_id: Option<u64>,
        scope: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let (call_id, from_tag) = resolve_call_from_tag(target)?;
        let leg = self.leg(scope, Some(target), &call_id, "stop_media")?;

        let client = Arc::clone(&self.client);

        crate::script::awaitable(python, async move {
            leg.run(client.stop_media(leg.call_id(), &from_tag, play_id))
                .await
                .map_err(|error| {
                    pyo3::exceptions::PyRuntimeError::new_err(format!(
                        "rtpengine.stop_media failed: {error}"
                    ))
                })?;
            debug!(call_id = %call_id, play_id = ?play_id, "rtpengine stop_media");
            Ok(true)
        })
    }

    /// Start recording what the caller says to a file, returning the engine's
    /// ``recording_id``. Returns on the engine's accept; the recording runs
    /// until :meth:`stop_recording`, ``max_duration_ms``, ``silence_ms`` or
    /// the end of the call. :meth:`wait_recording` waits for its end.
    ///
    /// The engine decodes the audio and writes ``format``: ``"wav"`` (16-bit
    /// PCM, the default) or ``"ogg_opus"`` (Opus in Ogg, about a seventh of the
    /// size, for a file that leaves the node; ``bitrate_bps`` sets its target,
    /// 6000 to 510000, default 16000 per channel). It works on a call the engine
    /// answered itself (``answer_local``), which is what a voicemail box is, and
    /// on a relayed call, where ``channels="stereo"`` puts each party on its own
    /// channel. ``path`` names the file (its directory must exist); without one
    /// the engine picks a name in its recording directory. ``direction`` is
    /// ``"ingress"`` (what the parties sent, the default), ``"egress"`` (what
    /// they were sent) or ``"both"``. ``scope`` names the leg as for
    /// :meth:`play_media`. Native **siphon-rtp** backend only, and ``ogg_opus``
    /// needs an engine that lists ``record_ogg_opus`` (siphon-rtp 0.15.0).
    #[pyo3(signature = (target, path=None, direction="ingress", channels="mono", max_duration_ms=None, silence_ms=None, scope=None, format="wav", bitrate_bps=None))]
    #[allow(clippy::too_many_arguments)]
    fn start_recording<'py>(
        &self,
        python: Python<'py>,
        target: &Bound<'py, PyAny>,
        path: Option<String>,
        direction: &str,
        channels: &str,
        max_duration_ms: Option<u64>,
        silence_ms: Option<u64>,
        scope: Option<&str>,
        format: &str,
        bitrate_bps: Option<u32>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let options = capture::RecordingOptions::parse(
            format,
            bitrate_bps,
            path,
            direction,
            channels,
            max_duration_ms,
            silence_ms,
        )?;
        let (call_id, from_tag) = resolve_call_from_tag(target)?;
        let leg = self.leg(scope, Some(target), &call_id, "start_recording")?;
        let client = Arc::clone(&self.client);
        crate::script::awaitable(python, async move {
            let verb = capture::start(
                &client,
                leg.call_id(),
                &from_tag,
                &options,
                "start_recording",
            );
            leg.run(verb).await
        })
    }

    /// Record what the caller says and wait until the file is closed: a dict
    /// with ``recording_id``, ``path``, ``duration_ms`` and ``reason``
    /// (``"stopped"``, ``"max_duration"``, ``"silence"``, ``"call_ended"`` or
    /// ``"error"``), or ``None`` when no end was reported within
    /// ``timeout_ms`` (default: ``max_duration_ms`` plus ten seconds, or an
    /// hour). Options as for :meth:`start_recording`. A coroutine running
    /// beside it (a :meth:`read_digits` for "press # to finish") ends it early
    /// with :meth:`stop_recording`. ``scope`` names the leg as for
    /// :meth:`play_media`.
    ///
    /// ```python,ignore
    /// message = await rtpengine.record(call, path=f"/spool/{call.call_id}.wav",
    ///                                  max_duration_ms=120000, silence_ms=5000)
    /// if message and message["duration_ms"] > 0:
    ///     keep(message["path"])
    /// ```
    #[pyo3(signature = (target, path=None, direction="ingress", channels="mono", max_duration_ms=None, silence_ms=None, timeout_ms=None, scope=None, format="wav", bitrate_bps=None))]
    #[allow(clippy::too_many_arguments)]
    fn record<'py>(
        &self,
        python: Python<'py>,
        target: &Bound<'py, PyAny>,
        path: Option<String>,
        direction: &str,
        channels: &str,
        max_duration_ms: Option<u64>,
        silence_ms: Option<u64>,
        timeout_ms: Option<u64>,
        scope: Option<&str>,
        format: &str,
        bitrate_bps: Option<u32>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let options = capture::RecordingOptions::parse(
            format,
            bitrate_bps,
            path,
            direction,
            channels,
            max_duration_ms,
            silence_ms,
        )?;
        let wait_ms = timeout_ms.unwrap_or_else(|| options.default_wait_ms());
        let (call_id, from_tag) = resolve_call_from_tag(target)?;
        let leg = self.leg(scope, Some(target), &call_id, "record")?;
        let client = Arc::clone(&self.client);
        crate::script::awaitable(python, async move {
            leg.run(async {
                let recording_id =
                    capture::start(&client, leg.call_id(), &from_tag, &options, "record").await?;
                capture::wait(&client, leg.call_id(), &recording_id, wait_ms, "record").await
            })
            .await
        })
    }

    /// Wait until a recording :meth:`start_recording` started has ended and
    /// its file is closed: the same dict as :meth:`record`, or ``None`` after
    /// ``timeout_ms``. ``scope``: the leg the recording was started on.
    #[pyo3(signature = (target, recording_id, timeout_ms=3_600_000, scope=None))]
    fn wait_recording<'py>(
        &self,
        python: Python<'py>,
        target: &Bound<'py, PyAny>,
        recording_id: String,
        timeout_ms: u64,
        scope: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let (call_id, _from_tag) = resolve_call_from_tag(target)?;
        let leg = self.leg(scope, Some(target), &call_id, "wait_recording")?;
        let client = Arc::clone(&self.client);
        crate::script::awaitable(python, async move {
            let verb = capture::wait(
                &client,
                leg.call_id(),
                &recording_id,
                timeout_ms,
                "wait_recording",
            );
            leg.run(verb).await
        })
    }

    /// Stop a recording: the one ``recording_id`` names, or every recording on
    /// the call. Returns on the engine's accept; the file is closed when
    /// :meth:`record` / :meth:`wait_recording` return. ``scope`` names the leg
    /// as for :meth:`play_media`.
    #[pyo3(signature = (target, recording_id=None, scope=None))]
    fn stop_recording<'py>(
        &self,
        python: Python<'py>,
        target: &Bound<'py, PyAny>,
        recording_id: Option<String>,
        scope: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let (call_id, from_tag) = resolve_call_from_tag(target)?;
        let leg = self.leg(scope, Some(target), &call_id, "stop_recording")?;
        let client = Arc::clone(&self.client);
        crate::script::awaitable(python, async move {
            leg.run(client.stop_recording(leg.call_id(), &from_tag, recording_id.as_deref()))
                .await
                .map_err(|error| {
                    pyo3::exceptions::PyRuntimeError::new_err(format!(
                        "rtpengine.stop_recording failed: {error}"
                    ))
                })?;
            Ok(true)
        })
    }

    /// Collect the digits the caller keys (RFC 4733 telephone-events, as the
    /// engine detects them) until the first of: a digit of ``terminators``
    /// (not included), ``max_digits`` digits, ``timeout_ms`` with nothing
    /// keyed, ``inter_digit_timeout_ms`` after the last digit. Returns
    /// ``(digits, reason)``, reason one of ``"terminator"``,
    /// ``"max_digits"``, ``"timeout"``, ``"inter_digit_timeout"``,
    /// ``"interrupted"`` (another read on the call, or the engine connection
    /// went away). While a read is active its digits are not also
    /// ``@rtpengine.on_dtmf`` events. Run it beside a ``play_media(...,
    /// wait=False)`` and stop the prompt on the first digit for barge-in.
    /// ``scope`` names the leg as for :meth:`play_media`; only that leg's
    /// digits are read.
    ///
    /// ```python,ignore
    /// pin, reason = await rtpengine.read_digits(call, terminators="#",
    ///                                           timeout_ms=10000)
    /// ```
    #[pyo3(signature = (target, terminators="#".to_string(), max_digits=None, timeout_ms=5000, inter_digit_timeout_ms=3000, scope=None))]
    fn read_digits<'py>(
        &self,
        python: Python<'py>,
        target: &Bound<'py, PyAny>,
        terminators: String,
        max_digits: Option<usize>,
        timeout_ms: u64,
        inter_digit_timeout_ms: u64,
        scope: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let limits =
            capture::digit_limits(terminators, max_digits, timeout_ms, inter_digit_timeout_ms)?;
        let (call_id, _from_tag) = resolve_call_from_tag(target)?;
        let leg = self.leg(scope, Some(target), &call_id, "read_digits")?;
        let client = Arc::clone(&self.client);
        crate::script::awaitable(python, async move {
            let verb = capture::read_digits(client, leg.call_id().to_string(), limits);
            leg.run(verb).await
        })
    }

    /// Retune the playout gain of a playback that is already running — how a
    /// script ducks a music bed under a prompt and lifts it again afterwards.
    ///
    /// A separate verb rather than a field on :meth:`play_media` because
    /// ``play_media`` is a *start*: reusing it would mean "start another
    /// playback", not "change this one".
    ///
    /// The engine answers an error when no playback on the call holds that
    /// ``play_id``, so a stale handle raises rather than silently doing nothing.
    /// Native **siphon-rtp** backend only.
    ///
    /// Args:
    ///     target: Request, Reply, or Call object.
    ///     play_id: The running playback to retune, from :meth:`play_overlay`.
    ///     gain_decibels: New gain in whole decibels, clamped engine-side to
    ///         −60..=+12.
    ///     to_tag: Optional peer tag for MPTY scoping.
    ///     scope: The leg's per-call scope, as for :meth:`play_media`.
    #[pyo3(signature = (target, play_id, gain_decibels, to_tag=None, scope=None))]
    fn set_play_gain<'py>(
        &self,
        python: Python<'py>,
        target: &Bound<'py, PyAny>,
        play_id: u64,
        gain_decibels: i32,
        to_tag: Option<String>,
        scope: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let (call_id, from_tag) = resolve_call_from_tag(target)?;
        let leg = self.leg(scope, Some(target), &call_id, "set_play_gain")?;

        let client = Arc::clone(&self.client);

        crate::script::awaitable(python, async move {
            leg.run(client.set_play_gain(
                leg.call_id(),
                &from_tag,
                play_id,
                gain_decibels,
                to_tag.as_deref(),
            ))
            .await
            .map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "rtpengine.set_play_gain failed: {error}"
                ))
            })?;
            debug!(
                call_id = %call_id,
                play_id,
                gain_decibels,
                "rtpengine set_play_gain"
            );
            Ok(true)
        })
    }

    /// Seat a call in a conference room and resolve to the answer SDP for the
    /// script's own 2xx (``siphon-rtp`` only). The engine creates the room on
    /// its first seat, answers the participant's offer with its own endpoint,
    /// and mixes it with everyone else; the seat is the call's From-tag.
    ///
    /// Args:
    ///     conference_id: The room, an id the script chooses.
    ///     call: The ``Call`` / ``Request`` carrying the participant's offer.
    ///     role: ``"talker"``, ``"listener"``, ``"muted"``, ``"whisper"`` or
    ///         ``"monitor"``; the last two need ``target=`` (a seat's
    ///         from-tag), and ``"monitor"`` may whisper to ``whisper_target=``.
    ///     profile: As for :meth:`answer_local`. A profile with a codec policy,
    ///         ``ws_uri``, ``ws_tee``, ``record_call`` or a DSP knob raises
    ///         ``ValueError``: siphon-rtp does not apply them to a seat.
    ///     dtmf: ``"events"`` (default, also ``None``): the seat's RFC 4733
    ///         digits only raise ``@rtpengine.on_dtmf``. ``"forward"``: the
    ///         room also regenerates them toward every other seat, each in that
    ///         seat's own payload type and clock. An engine that does not list
    ///         ``conference_dtmf`` refuses ``"forward"`` (``RuntimeError``)
    ///         rather than drop the digits. Anything else is a ``ValueError``.
    ///
    /// Raises ``ValueError`` when the engine cannot encode the room mix in the
    /// participant's codec, or the call is already seated.
    #[pyo3(signature = (conference_id, call, role="talker", target=None, whisper_target=None, profile=None, dtmf=None))]
    #[allow(clippy::too_many_arguments)]
    fn conference_join<'py>(
        &self,
        python: Python<'py>,
        conference_id: String,
        call: &Bound<'py, PyAny>,
        role: &str,
        target: Option<String>,
        whisper_target: Option<String>,
        profile: Option<&str>,
        dtmf: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        conference::join(
            self,
            python,
            conference_id,
            call,
            role,
            target,
            whisper_target,
            profile,
            dtmf,
        )
    }

    /// Free a call's seat; the room ends with its last seat. ``call`` is a
    /// ``Call`` / ``Request`` or a ``(call_id, from_tag)`` pair.
    /// ``rtpengine.delete(call)`` on a seated call does the same.
    #[pyo3(signature = (conference_id, call))]
    fn conference_leave<'py>(
        &self,
        python: Python<'py>,
        conference_id: String,
        call: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        conference::leave(self, python, conference_id, call)
    }

    /// Change who a seat hears and who hears it, live: ``role``, ``target``
    /// and ``whisper_target`` as for :meth:`conference_join`. ``dtmf`` switches
    /// the seat's digit forwarding (``"events"`` or ``"forward"``); ``None``
    /// keeps it. An engine that does not list ``conference_dtmf`` refuses an
    /// explicit ``dtmf``. A seat the room does not hold is an error
    /// (``RuntimeError``) on an engine from siphon-rtp 0.19.
    #[pyo3(signature = (conference_id, call, role, target=None, whisper_target=None, dtmf=None))]
    fn conference_route<'py>(
        &self,
        python: Python<'py>,
        conference_id: String,
        call: &Bound<'py, PyAny>,
        role: &str,
        target: Option<String>,
        whisper_target: Option<String>,
        dtmf: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        conference::route(
            self,
            python,
            conference_id,
            call,
            role,
            target,
            whisper_target,
            dtmf,
        )
    }

    /// Link two live rooms: ``direction`` ``"both"``, ``"a_to_b"`` (room A is
    /// heard in room B) or ``"b_to_a"``. :meth:`conference_unbridge` undoes it.
    #[pyo3(signature = (conference_a, conference_b, direction="both"))]
    fn conference_bridge<'py>(
        &self,
        python: Python<'py>,
        conference_a: String,
        conference_b: String,
        direction: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        conference::bridge(self, python, conference_a, conference_b, direction)
    }

    /// Unlink two rooms a :meth:`conference_bridge` linked, in both
    /// directions whichever way it was made. Raises ``RuntimeError`` when the
    /// rooms are not linked.
    #[pyo3(signature = (conference_a, conference_b))]
    fn conference_unbridge<'py>(
        &self,
        python: Python<'py>,
        conference_a: String,
        conference_b: String,
    ) -> PyResult<Bound<'py, PyAny>> {
        conference::unbridge(self, python, conference_a, conference_b)
    }

    /// Offer a seat for a participant the focus calls out (``siphon-rtp``
    /// only), and resolve to the offer SDP for the INVITE: RFC 4579 §5.5, a
    /// REFER to the focus naming a user, or TS 24.605 CONF. The engine
    /// allocates the seat and offers every codec the room can mix; the seat
    /// joins the room on :meth:`conference_answer`, and one that is never
    /// answered is freed by :meth:`conference_leave` or the engine's setup
    /// timeout.
    ///
    /// Args:
    ///     conference_id: The room; created on its first seat.
    ///     seat_tag: The seat's name, a token the script chooses and unique in
    ///         the room. The engine names the seat by it where it names a
    ///         joined seat by its From-tag (``@rtpengine.on_active_speaker``,
    ///         a room's ``on_dtmf``).
    ///     role, target, whisper_target: As for :meth:`conference_join`.
    ///     profile: The media profile whose offer half shapes the seat (its
    ///         interface and codec flags). ``ws_uri``, ``ws_tee``,
    ///         ``record_call`` or a DSP knob raise ``ValueError``.
    ///
    /// Example:
    ///     sdp = await rtpengine.conference_offer(room, tag)
    ///     call_id = b2bua.originate(target, sdp=sdp, ...)
    ///     # @b2bua.on_answer(call, reply):
    ///     await rtpengine.conference_answer(room, (call.call_id, tag), reply.body)
    ///
    /// ``dtmf`` is ``"events"`` (default, also ``None``) or ``"forward"``, as
    /// for :meth:`conference_join`; the seat keeps it from the answer on.
    #[pyo3(signature = (conference_id, seat_tag, role="talker", target=None, whisper_target=None, profile=None, dtmf=None))]
    #[allow(clippy::too_many_arguments)]
    fn conference_offer<'py>(
        &self,
        python: Python<'py>,
        conference_id: String,
        seat_tag: String,
        role: &str,
        target: Option<String>,
        whisper_target: Option<String>,
        profile: Option<&str>,
        dtmf: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        conference::offer(
            self,
            python,
            conference_id,
            seat_tag,
            role,
            target,
            whisper_target,
            profile,
            dtmf,
        )
    }

    /// Seat a participant the focus called out, on its answer to the offer
    /// :meth:`conference_offer` made. ``call`` names the seat: the
    /// ``(call_id, seat_tag)`` pair of the call that carried the offer (its
    /// teardown, ``rtpengine.delete(call)``, then leaves the room), or that
    /// ``Call``. ``answer_sdp`` is the participant's answer (``str`` or
    /// ``bytes``, e.g. ``reply.body`` in ``@b2bua.on_answer``). Raises
    /// ``ValueError`` when the engine refuses the answer (a codec it did not
    /// offer, a rejected stream, no offer pending); the offered seat is freed.
    /// ``received_from`` is the IP the participant's answer came from (e.g.
    /// ``reply.source_ip``), for a participant behind NAT whose ``c=`` is
    /// private: the seat takes its media from there and sends the mix there.
    /// An engine that does not list ``conference_received_from`` refuses it.
    #[pyo3(signature = (conference_id, call, answer_sdp, received_from=None))]
    fn conference_answer<'py>(
        &self,
        python: Python<'py>,
        conference_id: String,
        call: &Bound<'py, PyAny>,
        answer_sdp: &Bound<'py, PyAny>,
        received_from: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        conference::answer(self, python, conference_id, call, answer_sdp, received_from)
    }

    /// Play a ``file``, ``blob`` or ``tone`` into a room, heard by every seat,
    /// and resolve to its ``play_id``. Its end arrives as
    /// ``@rtpengine.on_play_finished`` with the room id as ``call_id``.
    #[pyo3(signature = (conference_id, file=None, blob=None, tone=None, repeat=None, start_ms=None, duration_ms=None, gain_decibels=None))]
    #[allow(clippy::too_many_arguments)]
    fn conference_play<'py>(
        &self,
        python: Python<'py>,
        conference_id: String,
        file: Option<String>,
        blob: Option<Vec<u8>>,
        tone: Option<String>,
        repeat: Option<Bound<'py, PyAny>>,
        start_ms: Option<u64>,
        duration_ms: Option<u64>,
        gain_decibels: Option<i32>,
    ) -> PyResult<Bound<'py, PyAny>> {
        conference::play(
            self,
            python,
            conference_id,
            file,
            blob,
            tone,
            repeat,
            start_ms,
            duration_ms,
            gain_decibels,
        )
    }

    /// Stop one room playback by ``play_id``, or all of them.
    #[pyo3(signature = (conference_id, play_id=None))]
    fn conference_stop_play<'py>(
        &self,
        python: Python<'py>,
        conference_id: String,
        play_id: Option<u64>,
    ) -> PyResult<Bound<'py, PyAny>> {
        conference::stop_play(self, python, conference_id, play_id)
    }

    /// Retune a running room playback's gain (−60..=+12 dB).
    #[pyo3(signature = (conference_id, play_id, gain_decibels))]
    fn conference_set_play_gain<'py>(
        &self,
        python: Python<'py>,
        conference_id: String,
        play_id: u64,
        gain_decibels: i32,
    ) -> PyResult<Bound<'py, PyAny>> {
        conference::set_play_gain(self, python, conference_id, play_id, gain_decibels)
    }

    /// Record a room's listener mix (its seats, any bridged room, any room
    /// playback) to a 16 kHz 16-bit PCM WAV, returning the engine's
    /// ``recording_id`` on its accept. ``path`` names the file (its directory
    /// must exist). It runs until :meth:`conference_stop_recording`,
    /// ``max_duration_ms``, ``silence_ms`` or the end of the room;
    /// :meth:`conference_wait_recording` waits for the closed file.
    #[pyo3(signature = (conference_id, path=None, max_duration_ms=None, silence_ms=None))]
    fn conference_start_recording<'py>(
        &self,
        python: Python<'py>,
        conference_id: String,
        path: Option<String>,
        max_duration_ms: Option<u64>,
        silence_ms: Option<u64>,
    ) -> PyResult<Bound<'py, PyAny>> {
        conference::start_recording(
            self,
            python,
            conference_id,
            path,
            max_duration_ms,
            silence_ms,
        )
    }

    /// Stop one room recording by ``recording_id``, or all of them.
    #[pyo3(signature = (conference_id, recording_id=None))]
    fn conference_stop_recording<'py>(
        &self,
        python: Python<'py>,
        conference_id: String,
        recording_id: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        conference::stop_recording(self, python, conference_id, recording_id)
    }

    /// Wait until a room recording has ended and its file is closed: the dict
    /// :meth:`wait_recording` returns, or ``None`` after ``timeout_ms``
    /// (default an hour).
    #[pyo3(signature = (conference_id, recording_id, timeout_ms=None))]
    fn conference_wait_recording<'py>(
        &self,
        python: Python<'py>,
        conference_id: String,
        recording_id: String,
        timeout_ms: Option<u64>,
    ) -> PyResult<Bound<'py, PyAny>> {
        conference::wait_recording(self, python, conference_id, recording_id, timeout_ms)
    }

    /// Send a `play DTMF` command — inject DTMF tone(s) into the call.
    ///
    /// Args:
    ///     target: Request, Reply, or Call object.
    ///     code: A single digit (``"0"``–``"9"``, ``"*"``, ``"#"``, ``"A"``–``"D"``)
    ///           or a string sequence of digits.
    ///     duration_ms: Tone duration per digit (default: 250ms per rtpengine).
    ///     volume_dbm0: Tone volume in dBm0 (typically ``-8``).
    ///     pause_ms: Inter-tone gap when ``code`` is a sequence.
    ///     to_tag: Optional peer tag for MPTY scoping.
    ///     scope: The leg's per-call scope, as for :meth:`play_media`.
    #[pyo3(signature = (target, code, duration_ms=None, volume_dbm0=None, pause_ms=None, to_tag=None, scope=None))]
    #[allow(clippy::too_many_arguments)]
    fn play_dtmf<'py>(
        &self,
        python: Python<'py>,
        target: &Bound<'py, PyAny>,
        code: String,
        duration_ms: Option<u64>,
        volume_dbm0: Option<i64>,
        pause_ms: Option<u64>,
        to_tag: Option<String>,
        scope: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let (call_id, from_tag) = resolve_call_from_tag(target)?;
        let leg = self.leg(scope, Some(target), &call_id, "play_dtmf")?;

        let client = Arc::clone(&self.client);

        crate::script::awaitable(python, async move {
            leg.run(client.play_dtmf(
                leg.call_id(),
                &from_tag,
                &code,
                duration_ms,
                volume_dbm0,
                pause_ms,
                to_tag.as_deref(),
            ))
            .await
            .map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "rtpengine.play_dtmf failed: {error}"
                ))
            })?;
            debug!(call_id = %call_id, code = %code, "rtpengine play_dtmf");
            Ok(true)
        })
    }

    /// Send a `silence media` command — replace outgoing audio on the selected
    /// monologue with silence. Pair with :meth:`unsilence_media` to restore.
    /// ``scope`` names the leg as for :meth:`play_media` (all four gating verbs).
    #[pyo3(signature = (target, scope=None))]
    fn silence_media<'py>(
        &self,
        python: Python<'py>,
        target: &Bound<'py, PyAny>,
        scope: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        self.simple_media_command(python, target, "silence_media", scope)
    }

    /// Send an `unsilence media` command — pass the original stream through
    /// again after a prior :meth:`silence_media`.
    #[pyo3(signature = (target, scope=None))]
    fn unsilence_media<'py>(
        &self,
        python: Python<'py>,
        target: &Bound<'py, PyAny>,
        scope: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        self.simple_media_command(python, target, "unsilence_media", scope)
    }

    /// Send a `block media` command — drop outgoing packets on the selected
    /// monologue (peer hears no audio at all, not even comfort silence).
    #[pyo3(signature = (target, scope=None))]
    fn block_media<'py>(
        &self,
        python: Python<'py>,
        target: &Bound<'py, PyAny>,
        scope: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        self.simple_media_command(python, target, "block_media", scope)
    }

    /// Send an `unblock media` command — resume forwarding the selected
    /// monologue's packets after a prior :meth:`block_media`.
    #[pyo3(signature = (target, scope=None))]
    fn unblock_media<'py>(
        &self,
        python: Python<'py>,
        target: &Bound<'py, PyAny>,
        scope: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        self.simple_media_command(python, target, "unblock_media", scope)
    }

    /// Enable/disable echo-test mode on a call — reflect the caller's ingress
    /// audio back to itself (single-leg IVR echo). ``enabled=False`` stops
    /// echoing. Native ``siphon-rtp`` backend only; DTMF and media-timeout
    /// events still fire while echoing.
    ///
    /// Args:
    ///     target: A Request, Reply, or Call whose Call-ID / From-tag select
    ///         the leg to echo (the same message the offer used).
    ///     enabled: True to start echoing (default), False to stop.
    ///     scope: The leg's per-call scope, as for :meth:`play_media`.
    #[pyo3(signature = (target, enabled=true, scope=None))]
    fn echo<'py>(
        &self,
        python: Python<'py>,
        target: &Bound<'py, PyAny>,
        enabled: bool,
        scope: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let (call_id, from_tag) = resolve_call_from_tag(target)?;
        let leg = self.leg(scope, Some(target), &call_id, "echo")?;
        let client = Arc::clone(&self.client);

        crate::script::awaitable(python, async move {
            leg.run(client.echo(leg.call_id(), &from_tag, enabled))
                .await
                .map_err(|error| {
                    pyo3::exceptions::PyRuntimeError::new_err(format!(
                        "rtpengine.echo failed: {error}"
                    ))
                })?;
            debug!(call_id = %call_id, enabled, "rtpengine echo");
            Ok(true)
        })
    }

    /// Send a `subscribe request` — create a new subscription to an existing
    /// call's media.
    ///
    /// Low-level primitive for building MPTY / conference topologies (MRF
    /// focus, monitoring, call recording). The caller is responsible for
    /// deciding how to compose pair-wise or N-way subscriptions.
    ///
    /// Args:
    ///     call_id: rtpengine call-id of the source session.
    ///     from_tag: source monologue tag (whose outgoing audio the new
    ///               subscription receives).
    ///     to_tag: subscriber tag to create.
    ///     sdp: Optional inbound SDP for the subscriber. Usually ``None`` —
    ///          rtpengine generates one.
    ///     profile: RTP profile name for flag composition (default
    ///              ``"rtp_passthrough"``).
    ///     scope: The source leg's per-call scope, as for :meth:`play_media`;
    ///            pass the same one to :meth:`subscribe_answer` and
    ///            :meth:`unsubscribe`.
    ///
    /// Returns:
    ///     The subscriber SDP as ``bytes``.
    #[pyo3(signature = (call_id, from_tag, to_tag, sdp=None, profile=None, scope=None))]
    #[allow(clippy::too_many_arguments)]
    fn subscribe_request<'py>(
        &self,
        python: Python<'py>,
        call_id: String,
        from_tag: String,
        to_tag: String,
        sdp: Option<Vec<u8>>,
        profile: Option<&str>,
        scope: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let leg = self.leg(scope, None, &call_id, "subscribe_request")?;
        let entry = offer::typed_entry(&self.registry, profile.unwrap_or(DEFAULT_PROFILE))?;
        let flags = entry.offer.clone();
        let client = Arc::clone(&self.client);

        crate::script::awaitable(python, async move {
            let verb =
                client.subscribe_request(leg.call_id(), &from_tag, &to_tag, sdp.as_deref(), &flags);
            let rewritten_sdp = leg.run(verb).await.map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "rtpengine.subscribe_request failed: {error}"
                ))
            })?;
            debug!(
                call_id = %call_id,
                from_tag = %from_tag,
                to_tag = %to_tag,
                sdp_len = rewritten_sdp.len(),
                "rtpengine subscribe_request"
            );
            Ok(rewritten_sdp)
        })
    }

    /// Send a `subscribe answer` — complete the SDP negotiation for a
    /// subscription created via :meth:`subscribe_request`.
    ///
    /// Args:
    ///     call_id: rtpengine call-id of the source session.
    ///     from_tag: source monologue tag (same value used in subscribe_request).
    ///     to_tag: subscriber tag (same value used in subscribe_request).
    ///     sdp: Answer SDP for the subscription.
    ///     profile: RTP profile name (default ``"rtp_passthrough"``).
    ///     scope: The scope :meth:`subscribe_request` named.
    ///
    /// Returns:
    ///     The rewritten SDP as ``bytes`` (may be empty — rtpengine does
    ///     not always echo SDP on subscribe answer).
    #[pyo3(signature = (call_id, from_tag, to_tag, sdp, profile=None, scope=None))]
    #[allow(clippy::too_many_arguments)]
    fn subscribe_answer<'py>(
        &self,
        python: Python<'py>,
        call_id: String,
        from_tag: String,
        to_tag: String,
        sdp: Vec<u8>,
        profile: Option<&str>,
        scope: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let leg = self.leg(scope, None, &call_id, "subscribe_answer")?;
        let entry = offer::typed_entry(&self.registry, profile.unwrap_or(DEFAULT_PROFILE))?;
        let flags = entry.answer.clone();
        let client = Arc::clone(&self.client);

        crate::script::awaitable(python, async move {
            let verb = client.subscribe_answer(leg.call_id(), &from_tag, &to_tag, &sdp, &flags);
            let rewritten_sdp = leg.run(verb).await.map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "rtpengine.subscribe_answer failed: {error}"
                ))
            })?;
            debug!(
                call_id = %call_id,
                from_tag = %from_tag,
                to_tag = %to_tag,
                sdp_len = rewritten_sdp.len(),
                "rtpengine subscribe_answer"
            );
            Ok(rewritten_sdp)
        })
    }

    /// Send an `unsubscribe` command — tear down a subscription created via
    /// :meth:`subscribe_request`.
    ///
    /// Args:
    ///     call_id: rtpengine call-id of the source session.
    ///     from_tag: source monologue tag.
    ///     to_tag: subscriber tag to remove.
    ///     scope: The scope :meth:`subscribe_request` named.
    #[pyo3(signature = (call_id, from_tag, to_tag, scope=None))]
    fn unsubscribe<'py>(
        &self,
        python: Python<'py>,
        call_id: String,
        from_tag: String,
        to_tag: String,
        scope: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let leg = self.leg(scope, None, &call_id, "unsubscribe")?;
        let client = Arc::clone(&self.client);

        crate::script::awaitable(python, async move {
            leg.run(client.unsubscribe(leg.call_id(), &from_tag, &to_tag))
                .await
                .map_err(|error| {
                    pyo3::exceptions::PyRuntimeError::new_err(format!(
                        "rtpengine.unsubscribe failed: {error}"
                    ))
                })?;
            debug!(
                call_id = %call_id,
                from_tag = %from_tag,
                to_tag = %to_tag,
                "rtpengine unsubscribe"
            );
            Ok(true)
        })
    }

    /// Attach a **WebSocket tee** to a live call — stream a copy of its decoded
    /// audio to a WebSocket media server while the call keeps relaying.
    ///
    /// The distinction from the ``ws_uri`` media-profile flag matters:
    ///
    /// * ``ws_uri`` is a **takeover** — the WebSocket server *becomes* leg A's
    ///   far side and the A↔B relay is not wired.  That is the voice-AI
    ///   answer-the-call shape.
    /// * A tee is **send-only and additive** — the call relays (or transcodes)
    ///   normally *and* streams a copy of its audio out.  Any SIPREC
    ///   subscription and recording on the same leg keep running untouched.
    ///
    /// Use a tee for live transcription, agent-assist, sentiment or compliance
    /// monitoring on a call that is otherwise a normal two-party call.
    ///
    /// A tee never affects the call: the engine drops frames rather than
    /// stalling the media path if the consumer cannot keep up, and a failure
    /// here raises rather than tearing anything down — catch it and carry on.
    ///
    /// Requires ``media.backend: siphon-rtp``; the rtpengine and rtpproxy
    /// backends raise rather than silently doing nothing.
    ///
    /// ```python,ignore
    /// @b2bua.on_answer
    /// async def on_answer(call, reply):
    ///     await rtpengine.answer(reply)
    ///     try:
    ///         await rtpengine.attach_ws_tee(call, f"wss://asr.internal/{call.call_id}")
    ///     except RuntimeError as error:
    ///         log.warn(f"transcription tee unavailable: {error}")
    /// ```
    ///
    /// Args:
    ///     target: Request, Reply or Call identifying the media session, a
    ///         ``(call_id, from_tag)`` pair, or a bare ``call_id``.
    ///     ws_uri: ``ws://`` or ``wss://`` URI the engine dials as a client.
    ///         ``{call_id}`` (the SIP Call-ID), ``{from_tag}``, ``{from_user}``
    ///         and ``{to_user}`` expand as they do on a profile's ``ws_uri``;
    ///         an unknown or valueless placeholder raises ``ValueError``.
    ///     direction: Which leg(s) to stream — ``"both"`` (default),
    ///         ``"caller"`` (the offerer) or ``"callee"`` (the answerer).
    ///     channels: Wire channel count — ``2`` interleaves caller/callee as
    ///         stereo, ``1`` mixes them to mono.  Only meaningful with
    ///         ``direction="both"``; a single-leg tee is always mono.  ``None``
    ///         (default) leaves the engine's choice: 2 for both legs, 1 for one.
    ///     sample_rate: L16 wire sample rate in Hz, independent of the legs'
    ///         codec rates — the engine resamples the teed copy into it. Must be
    ///         a multiple of 1000 within 8000–48000; the engine *fails* the
    ///         attach on anything else rather than clamping, so it is checked
    ///         here first. ``None`` (default) leaves the engine's choice.
    ///     scope: The leg's per-call scope, as for :meth:`play_media`. Its
    ///         tee events carry the same scope.
    #[pyo3(signature = (target, ws_uri, direction="both", channels=None, sample_rate=None, scope=None))]
    #[allow(clippy::too_many_arguments)]
    fn attach_ws_tee<'py>(
        &self,
        python: Python<'py>,
        target: &Bound<'py, PyAny>,
        ws_uri: String,
        direction: &str,
        channels: Option<u8>,
        sample_rate: Option<u32>,
        scope: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let (call_id, from_tag, ws_uri) = stream_target(target, &ws_uri)?;
        let leg = self.leg(scope, Some(target), &call_id, "attach_ws_tee")?;
        let sessions = scope::store_for(&self.sessions, leg.scope())?;

        let direction = WsTeeDirection::parse(direction).ok_or_else(|| {
            pyo3::exceptions::PyValueError::new_err(format!(
                "rtpengine.attach_ws_tee direction must be one of {}, got {direction:?}",
                WsTeeDirection::VALUES.join(" / ")
            ))
        })?;

        // Caught here rather than at the engine so the script gets a precise
        // error instead of a generic engine rejection.
        if let Some(channels) = channels {
            if channels != 1 && channels != 2 {
                return Err(pyo3::exceptions::PyValueError::new_err(format!(
                    "rtpengine.attach_ws_tee channels must be 1 or 2, got {channels}"
                )));
            }
        }

        // Same reason as `channels`: the engine fails the attach on a bad rate
        // rather than clamping, so catching it here gives the script the precise
        // rule instead of a generic engine rejection.
        if let Some(rate) = sample_rate {
            validate_ws_sample_rate(rate).map_err(|reason| {
                pyo3::exceptions::PyValueError::new_err(format!(
                    "rtpengine.attach_ws_tee sample_rate {reason}"
                ))
            })?;
        }

        let client = Arc::clone(&self.client);

        crate::script::awaitable(python, async move {
            let verb = client.attach_ws_tee(
                leg.call_id(),
                &from_tag,
                &ws_uri,
                direction,
                channels,
                sample_rate,
            );
            leg.run(verb).await.map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "rtpengine.attach_ws_tee failed: {error}"
                ))
            })?;
            // Recorded only after the engine accepted, so a failed attach never
            // leaves a bridge plan detaching a tee that was never there.
            sessions.set_ws_tee(&call_id, Some(ws_uri.clone()));
            debug!(
                call_id = %call_id,
                from_tag = %from_tag,
                ws_uri = %ws_uri,
                direction = %direction.as_str(),
                ?channels,
                ?sample_rate,
                "rtpengine attach_ws_tee"
            );
            Ok(true)
        })
    }

    /// Detach a call's **WebSocket tee**, closing its stream.
    ///
    /// Idempotent — detaching a call with no tee is not an error.  A tee is
    /// also torn down automatically when the call ends, so an explicit detach
    /// is only needed to stop streaming mid-call.
    ///
    /// Requires ``media.backend: siphon-rtp``.
    ///
    /// ```python,ignore
    /// await rtpengine.detach_ws_tee(call)
    /// ```
    ///
    /// Args:
    ///     target: Request, Reply or Call identifying the media session.
    ///     scope: The leg's per-call scope, as for :meth:`play_media`.
    #[pyo3(signature = (target, scope=None))]
    fn detach_ws_tee<'py>(
        &self,
        python: Python<'py>,
        target: &Bound<'py, PyAny>,
        scope: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let (call_id, from_tag) = resolve_call_from_tag(target)?;
        let leg = self.leg(scope, Some(target), &call_id, "detach_ws_tee")?;
        let sessions = scope::store_for(&self.sessions, leg.scope())?;
        let client = Arc::clone(&self.client);

        crate::script::awaitable(python, async move {
            leg.run(client.detach_ws_tee(leg.call_id(), &from_tag))
                .await
                .map_err(|error| {
                    pyo3::exceptions::PyRuntimeError::new_err(format!(
                        "rtpengine.detach_ws_tee failed: {error}"
                    ))
                })?;
            sessions.set_ws_tee(&call_id, None);
            debug!(
                call_id = %call_id,
                from_tag = %from_tag,
                "rtpengine detach_ws_tee"
            );
            Ok(true)
        })
    }

    /// Attach a **WebSocket takeover bridge** to a live call, or re-point an
    /// existing one at a different server.
    ///
    /// The opposite of :meth:`attach_ws_tee` in what it does to the call.  A
    /// tee is *additive* — the call keeps relaying and a copy is streamed out.
    /// A bridge is a *takeover*: the WebSocket server becomes this leg's far
    /// side and A↔B is unwired for as long as the bridge lives.
    ///
    /// Calling it on a call that already has a bridge **re-points** it rather
    /// than failing, and the media path never drops in between — which is what
    /// lets one party be moved from one media server to another without the
    /// other party hearing a gap.
    ///
    /// Requires ``media.backend: siphon-rtp``.
    ///
    /// ```python,ignore
    /// await rtpengine.attach_ws_bridge(call, "wss://ai.internal/session-1")
    /// # ... later, hand the same caller to a different model session:
    /// await rtpengine.attach_ws_bridge(call, "wss://ai.internal/session-2")
    /// ```
    ///
    /// Pass ``profile=`` to give the bridge a media profile's bridge settings:
    /// ``ws_sample_rate``, ``noise_suppression``, ``echo_cancellation``,
    /// ``ws_vad`` and ``ws_barge_in``, read as an answer with ``ws_uri`` reads
    /// them. Without it the engine runs the bridge at the leg's own rate with
    /// uplink processing off (a re-point keeps what the bridge had), so a bot
    /// attached after a greeting gets no barge-in and 8 kHz on a G.711 leg.
    ///
    /// ```python,ignore
    /// await rtpengine.attach_ws_bridge(call, "wss://ai.internal/agent",
    ///                                  profile="voice_ai")
    /// ```
    ///
    /// ``party="answerer"`` takes the callee (the to-tag leg) over instead of
    /// the caller, the caller parked and hearing what :meth:`play_media` sends
    /// it. ``mode="join"`` adds the bot to the call instead (both parties keep
    /// talking and hear it), ``mode="whisper", whisper_to="offerer"`` lets one
    /// party hear it alone. Each needs an engine that lists the feature
    /// (``ws_takeover_party``, ``ws_bridge_join``) and raises without it.
    ///
    /// ```python,ignore
    /// await rtpengine.attach_ws_bridge(call, "wss://coach.example.com/s",
    ///                                  mode="whisper", whisper_to="offerer")
    /// ```
    ///
    /// Args:
    ///     target: Request, Reply or Call identifying the media session, a
    ///         ``(call_id, from_tag)`` pair, or a bare ``call_id``.
    ///     ws_uri: ``ws://`` or ``wss://`` URI the engine dials as a client,
    ///         templated as for :meth:`attach_ws_tee`.
    ///     profile: name of a media profile (built-in or ``media.profiles``).
    ///         Raises ``ValueError`` for an unknown name.
    ///     party: ``offerer`` (the default) or ``answerer``: who a takeover
    ///         takes. ``ValueError`` for any other value or with a join.
    ///     mode: ``takeover`` (the default), ``join`` or ``whisper``.
    ///     whisper_to: ``offerer`` or ``answerer``, the party that hears a
    ///         whisper; required with ``mode="whisper"``, refused otherwise.
    ///     scope: The leg's per-call scope, as for :meth:`play_media`.
    ///
    /// Raises ``RuntimeError`` whose ``token`` attribute carries the engine's
    /// refusal (``ws-takeover-no-answerer``, ``ws-takeover-mode-mismatch``, ...).
    #[pyo3(signature = (target, ws_uri, profile=None, scope=None, party=None, mode=None, whisper_to=None))]
    #[allow(clippy::too_many_arguments)]
    fn attach_ws_bridge<'py>(
        &self,
        python: Python<'py>,
        target: &Bound<'py, PyAny>,
        ws_uri: String,
        profile: Option<String>,
        scope: Option<&str>,
        party: Option<&str>,
        mode: Option<&str>,
        whisper_to: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let shape = ws_bridge::bridge_shape(party, mode, whisper_to)?;
        let (call_id, from_tag, ws_uri) = stream_target(target, &ws_uri)?;
        let leg = self.leg(scope, Some(target), &call_id, "attach_ws_bridge")?;
        // The answer half, as for `answer` with a `ws_uri`, and resolved before
        // anything is sent so an unknown name changes nothing on the call.
        let flags = match profile.as_deref() {
            None => None,
            Some(name) => Some(
                self.registry
                    .get(name)
                    .map(|entry| entry.answer.clone())
                    .ok_or_else(|| {
                        pyo3::exceptions::PyValueError::new_err(format!(
                            "unknown RTP profile '{name}'; valid profiles: {}",
                            self.registry.profile_names().join(", ")
                        ))
                    })?,
            ),
        };
        let sessions = scope::store_for(&self.sessions, leg.scope())?;
        let client = Arc::clone(&self.client);

        crate::script::awaitable(python, async move {
            leg.run(client.attach_ws_bridge_shaped(
                leg.call_id(),
                &from_tag,
                &ws_uri,
                flags.as_ref(),
                None,
                &shape,
            ))
            .await
            .map_err(|error| split::verb_failure("attach_ws_bridge", &error))?;
            // A re-point stays attached — the flag tracks "a detachable bridge
            // is on this leg", not how many times it has been pointed.
            sessions.set_ws_bridge_attached(&call_id, true);
            debug!(
                call_id = %call_id,
                from_tag = %from_tag,
                ws_uri = %ws_uri,
                "rtpengine attach_ws_bridge"
            );
            Ok(true)
        })
    }

    /// Detach a call's **WebSocket takeover bridge**, putting its media path
    /// back the way it was.
    ///
    /// Not idempotent, unlike :meth:`detach_ws_tee`.  The engine refuses a
    /// detach when there is no relay to return the call to — a bridge
    /// negotiated through ``ws_uri`` on the media profile *is* the call's media
    /// path, and a single-leg (``answer_local``) takeover has no second party
    /// that could ever be relayed to.  Both raise rather than answering
    /// success, because the alternative is a live call with no audio path at
    /// all.  Re-point those with :meth:`attach_ws_bridge`, or end the call.
    ///
    /// Requires ``media.backend: siphon-rtp``.
    ///
    /// ```python,ignore
    /// await rtpengine.detach_ws_bridge(call)   # back to relaying A<->B
    /// ```
    ///
    /// Args:
    ///     target: Request, Reply or Call identifying the media session.
    ///     scope: The leg's per-call scope, as for :meth:`play_media`.
    #[pyo3(signature = (target, scope=None))]
    fn detach_ws_bridge<'py>(
        &self,
        python: Python<'py>,
        target: &Bound<'py, PyAny>,
        scope: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let (call_id, from_tag) = resolve_call_from_tag(target)?;
        let leg = self.leg(scope, Some(target), &call_id, "detach_ws_bridge")?;
        let sessions = scope::store_for(&self.sessions, leg.scope())?;
        let client = Arc::clone(&self.client);

        crate::script::awaitable(python, async move {
            leg.run(client.detach_ws_bridge(leg.call_id(), &from_tag))
                .await
                .map_err(|error| {
                    pyo3::exceptions::PyRuntimeError::new_err(format!(
                        "rtpengine.detach_ws_bridge failed: {error}"
                    ))
                })?;
            sessions.set_ws_bridge_attached(&call_id, false);
            debug!(
                call_id = %call_id,
                from_tag = %from_tag,
                "rtpengine detach_ws_bridge"
            );
            Ok(true)
        })
    }

    /// Attach a **split bridge** to a live, answered two-party call: both legs
    /// are streamed to one duplex stereo WebSocket and the two parties are
    /// isolated from each other for as long as it is attached.
    ///
    /// The engine dials ``ws_uri`` once for the call.  Channel 0 of the stream
    /// is the offerer (the party whose tag is the call's ``from_tag``) and
    /// channel 1 the answerer, in both directions: what the server sends on
    /// channel 0 is played to the offerer only, what it sends on channel 1 to
    /// the answerer only.  A channel the server leaves silent plays silence.
    /// This is the shape of live translation: each party hears a bot, not the
    /// other.
    ///
    /// The coroutine resolves when the engine has **accepted** the attach, which
    /// is before ``on_ws_split_started`` fires and does not mean the bot
    /// connected: a bot that drops during the handshake gives a successful
    /// attach, then ``started``, then ``on_ws_split_ended`` with ``ws_error``
    /// (and the call isolated), so always register ``on_ws_split_ended``.  The
    /// engine ignores the call's ``from_tag`` when it picks the parties: channel
    /// 0 is always the offerer and channel 1 the answerer.  It raises
    /// ``RuntimeError`` when the engine refuses, leaving the call as it was.
    /// The exception's ``token`` attribute carries the engine's refusal token
    /// (``ws-split-not-answered``, ``ws-split-answer-local``,
    /// ``ws-split-seated``, ``ws-split-already-bridged``,
    /// ``ws-split-secondary-source``, ``ws-split-renegotiation``,
    /// ``ws-split-profile``, ``ws-split-sample-rate``), so a script branches on
    /// it without parsing the text; ``token`` is ``None`` for any other
    /// failure.  An engine that does not list ``ws_split`` in its
    /// ``node_info`` features is refused before anything is sent.
    ///
    /// **After the split ends for any reason but ``detach_ws_split`` or the call
    /// going, the call stays isolated and silent in both directions** until the
    /// script detaches it; see :meth:`on_ws_split_ended`.
    ///
    /// Requires ``media.backend: siphon-rtp``.
    ///
    /// ```python,ignore
    /// try:
    ///     await rtpengine.attach_ws_split(call, "wss://translate.internal/session",
    ///                                     sample_rate=16000,
    ///                                     offerer_profile="denoise")
    /// except RuntimeError as exc:
    ///     if exc.token == "ws-split-not-answered":
    ///         ...   # try again once the call is answered
    ///     else:
    ///         raise
    /// ```
    ///
    /// Args:
    ///     target: Request, Reply or Call identifying the media session, a
    ///         ``(call_id, from_tag)`` pair, or a bare ``call_id``.
    ///     ws_uri: ``ws://`` or ``wss://`` URI the engine dials as a client,
    ///         templated as for :meth:`attach_ws_tee`.
    ///     sample_rate: L16 wire rate in Hz, both ways: 8000, 16000, 24000 or
    ///         48000.  ``None`` is the engine's default (16000).  Anything else
    ///         raises ``ValueError``.
    ///     offerer_profile: name of a media profile (built-in or
    ///         ``media.profiles``) whose ``answer`` half sets what runs on the
    ///         offerer's uplink before it is sent.  The engine applies only
    ///         ``noise_suppression`` and refuses a profile that asks for more
    ///         (echo cancellation, ``ws_vad*``, ``ws_uri``) with
    ///         ``ws-split-profile``.  Raises ``ValueError`` for an unknown name.
    ///     answerer_profile: the same for the answerer's uplink.
    ///     scope: The leg's per-call scope, as for :meth:`play_media`.
    #[pyo3(signature = (target, ws_uri, sample_rate=None, offerer_profile=None, answerer_profile=None, scope=None))]
    fn attach_ws_split<'py>(
        &self,
        python: Python<'py>,
        target: &Bound<'py, PyAny>,
        ws_uri: String,
        sample_rate: Option<u32>,
        offerer_profile: Option<String>,
        answerer_profile: Option<String>,
        scope: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let (call_id, from_tag, ws_uri) = stream_target(target, &ws_uri)?;
        let leg = self.leg(scope, Some(target), &call_id, "attach_ws_split")?;
        // Everything the engine would refuse for the arguments alone is
        // refused here, before anything is sent.
        split::check_sample_rate(sample_rate)?;
        let offerer = split::party_profile(&self.registry, "offerer", offerer_profile.as_deref())?;
        let answerer =
            split::party_profile(&self.registry, "answerer", answerer_profile.as_deref())?;
        let sessions = scope::store_for(&self.sessions, leg.scope())?;
        let moved_to = split::moved_engine_call_id(&sessions, &call_id);
        let client = Arc::clone(&self.client);

        crate::script::awaitable(python, async move {
            leg.run(client.attach_ws_split(
                moved_to.as_deref().unwrap_or_else(|| leg.call_id()),
                &from_tag,
                &ws_uri,
                sample_rate,
                offerer.as_ref(),
                answerer.as_ref(),
            ))
            .await
            .map_err(|error| split::verb_failure("attach_ws_split", &error))?;
            // The engine's `ok` comes before `ws_split_started`, and the events
            // are what keep the flag true: this is only the earlier word of the
            // two. A stale `true` costs an idempotent detach at bridge time; a
            // stale `false` would skip one it needs.
            sessions.set_ws_split_attached(&call_id, true);
            debug!(
                call_id = %call_id,
                from_tag = %from_tag,
                ws_uri = %ws_uri,
                "rtpengine attach_ws_split"
            );
            Ok(true)
        })
    }

    /// Detach a call's **split bridge**, putting the direct path back between
    /// the two parties without a re-INVITE.
    ///
    /// Idempotent: a call with no split is not an error.  This is the way out
    /// of a split that ended on its own: after any ``on_ws_split_ended`` reason
    /// but ``detached`` and ``call_deleted`` the call stays isolated and silent
    /// until this is called.  To reconnect to a different server, detach and
    /// attach again.
    ///
    /// Requires ``media.backend: siphon-rtp``; an engine that does not list
    /// ``ws_split`` raises ``RuntimeError``.
    ///
    /// ```python,ignore
    /// await rtpengine.detach_ws_split(call)   # parties hear each other again
    /// ```
    ///
    /// Args:
    ///     target: Request, Reply or Call identifying the media session, a
    ///         ``(call_id, from_tag)`` pair, or a bare ``call_id``.
    ///     scope: The leg's per-call scope, as for :meth:`play_media`.
    #[pyo3(signature = (target, scope=None))]
    fn detach_ws_split<'py>(
        &self,
        python: Python<'py>,
        target: &Bound<'py, PyAny>,
        scope: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let (call_id, from_tag) = resolve_call_from_tag(target)?;
        let leg = self.leg(scope, Some(target), &call_id, "detach_ws_split")?;
        let sessions = scope::store_for(&self.sessions, leg.scope())?;
        let moved_to = split::moved_engine_call_id(&sessions, &call_id);
        let client = Arc::clone(&self.client);

        crate::script::awaitable(python, async move {
            leg.run(client.detach_ws_split(
                moved_to.as_deref().unwrap_or_else(|| leg.call_id()),
                &from_tag,
            ))
            .await
            .map_err(|error| split::verb_failure("detach_ws_split", &error))?;
            sessions.set_ws_split_attached(&call_id, false);
            debug!(
                call_id = %call_id,
                from_tag = %from_tag,
                "rtpengine detach_ws_split"
            );
            Ok(true)
        })
    }

    /// Register a handler for inbound DTMF events from rtpengine.
    ///
    /// rtpengine must be configured with ``dtmf-log-ng-tcp-uri=tcp://<siphon>``
    /// and siphon must have ``media.events.listen_addr`` set so it accepts
    /// the inbound TCP connection.
    ///
    /// ```python,ignore
    /// @rtpengine.on_dtmf(call_id="abc", from_tag="ftag1")
    /// def handle_digit(call_id, from_tag, digit, duration_ms, volume):
    ///     ...
    ///
    /// # Catch-all - no filters
    /// @rtpengine.on_dtmf
    /// def handle_any(call_id, from_tag, digit, duration_ms, volume):
    ///     ...
    /// ```
    ///
    /// A digit on a leg anchored under a per-call scope
    /// (``offer(..., scope=)``) arrives under the SIP Call-ID, and a handler
    /// that takes a ``scope`` keyword (``def handle(..., scope=None)``) is
    /// also given the scope. Every media event decorator works this way; a
    /// handler without the keyword is called as before.
    ///
    /// Args:
    ///     func_or_none: When applied directly (``@rtpengine.on_dtmf``) this
    ///         is the function.  When called with keyword filters the return
    ///         value is a decorator.
    ///     call_id: Optional rtpengine call-id filter.
    ///     from_tag: Optional from-tag filter.
    #[pyo3(signature = (func_or_none=None, *, call_id=None, from_tag=None))]
    fn on_dtmf<'py>(
        &self,
        python: Python<'py>,
        func_or_none: Option<Py<PyAny>>,
        call_id: Option<String>,
        from_tag: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        event_decorator(python, "rtpengine.on_dtmf", func_or_none, call_id, from_tag)
    }

    /// Register a handler for media-timeout events from the media engine.
    ///
    /// The engine reaps a call whose media went dead (no packets past its
    /// inactivity window) and pushes a media-timeout event.  The handler
    /// receives ``(call_id, from_tag)`` and should release the per-call state
    /// no BYE will now clear — Rx/N5 QoS sessions, offline-charging records,
    /// dialog/session-store entries — much like `@proxy.on_cancel` /
    /// `@b2bua.on_cancel` cover the abandoned-call teardown a BYE never sends.
    ///
    /// Delivered by the native **siphon-rtp** backend, which pushes the event
    /// over its control connection.  The rtpengine backend does not emit
    /// media-timeout events (its NG event log carries only DTMF), so this hook
    /// does not fire under rtpengine today.
    ///
    /// ```python,ignore
    /// @rtpengine.on_media_timeout(call_id="abc", from_tag="ftag1")
    /// def handle_timeout(call_id, from_tag):
    ///     ...
    ///
    /// # Catch-all - no filters
    /// @rtpengine.on_media_timeout
    /// def handle_any(call_id, from_tag):
    ///     ...
    /// ```
    ///
    /// Args:
    ///     func_or_none: When applied directly (``@rtpengine.on_media_timeout``)
    ///         this is the function.  When called with keyword filters the
    ///         return value is a decorator.
    ///     call_id: Optional engine call-id filter.
    ///     from_tag: Optional from-tag filter.
    #[pyo3(signature = (func_or_none=None, *, call_id=None, from_tag=None))]
    fn on_media_timeout<'py>(
        &self,
        python: Python<'py>,
        func_or_none: Option<Py<PyAny>>,
        call_id: Option<String>,
        from_tag: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        event_decorator(
            python,
            "rtpengine.on_media_timeout",
            func_or_none,
            call_id,
            from_tag,
        )
    }

    /// Register a handler for **RFC 4103 real-time text** (T.140) increments.
    ///
    /// Fires once per increment the engine's text processor recovers on the
    /// call's ``m=text`` stream, carrying the UTF-8 text that packet newly
    /// delivered.  Only non-empty increments are reported — a duplicate, a
    /// reordered packet or an idle keepalive produces no event — so the handler
    /// firing always means new characters arrived.  A ``\ufffd`` in the text is
    /// a gap RED redundancy could not repair (RFC 4103 §5.3), left in place so a
    /// consumer sees where loss occurred rather than silently reading a shorter
    /// message.
    ///
    /// Requires the call's media profile to set ``text_events``, and a call that
    /// actually negotiated a plaintext text stream.  Delivered by the native
    /// **siphon-rtp** backend only.
    ///
    /// ```python,ignore
    /// @rtpengine.on_text
    /// def transcript(call_id, from_tag, to_tag, text, direction):
    ///     log.info(f"[{call_id}] {direction}: {text}")
    /// ```
    ///
    /// Args:
    ///     func_or_none: When applied directly (``@rtpengine.on_text``) this is
    ///         the function.  When called with keyword filters the return value
    ///         is a decorator.
    ///     call_id: Optional engine call-id filter.
    ///     from_tag: Optional from-tag filter — the leg that *sent* the text.
    #[pyo3(signature = (func_or_none=None, *, call_id=None, from_tag=None))]
    fn on_text<'py>(
        &self,
        python: Python<'py>,
        func_or_none: Option<Py<PyAny>>,
        call_id: Option<String>,
        from_tag: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        event_decorator(python, "rtpengine.on_text", func_or_none, call_id, from_tag)
    }

    /// Register a handler for **WebSocket tee started** events.
    ///
    /// Fires once the engine has dialled the tee's WebSocket server, sent its
    /// ``start`` envelope, and begun streaming.  The handler receives the
    /// negotiated wire shape, so it can decode the binary frames without
    /// guessing — ``stream_id`` is the correlator between this control event
    /// and the media stream on the socket.
    ///
    /// Delivered by the native **siphon-rtp** backend only.
    ///
    /// ```python,ignore
    /// @rtpengine.on_ws_tee_started
    /// def tee_up(call_id, from_tag, stream_id, ws_uri, direction, channels, sample_rate):
    ///     log.info(f"tee {stream_id}: {channels}ch @ {sample_rate}Hz -> {ws_uri}")
    /// ```
    ///
    /// Args:
    ///     func_or_none: When applied directly (``@rtpengine.on_ws_tee_started``)
    ///         this is the function.  When called with keyword filters the
    ///         return value is a decorator.
    ///     call_id: Optional engine call-id filter.
    ///     from_tag: Optional from-tag filter.
    #[pyo3(signature = (func_or_none=None, *, call_id=None, from_tag=None))]
    fn on_ws_tee_started<'py>(
        &self,
        python: Python<'py>,
        func_or_none: Option<Py<PyAny>>,
        call_id: Option<String>,
        from_tag: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        event_decorator(
            python,
            "rtpengine.on_ws_tee_started",
            func_or_none,
            call_id,
            from_tag,
        )
    }

    /// Register a handler for **playback finished** events.
    ///
    /// Fires when a playback the engine accepted ends — for **every** play,
    /// including a fire-and-forget one. A blocking ``play_media(wait=True)``
    /// already learns the outcome as its return value; this is for everything
    /// else, and it is what an announcement-then-act flow hangs on instead of a
    /// timer that a stop or a decode error would make wrong.
    ///
    /// ``reason`` is one of ``completed``, ``stopped``, ``superseded`` or
    /// ``error``. Only ``completed`` means the prompt was heard in full.
    /// ``play_id`` correlates with the accept and with the ``PlayStarted``
    /// event.
    ///
    /// Delivered by the native **siphon-rtp** backend only.
    ///
    /// ```python,ignore
    /// @rtpengine.on_play_finished
    /// async def prompt_done(call_id, from_tag, play_id, reason, played_ms):
    ///     if reason == "completed":
    ///         await rtpengine.play_dtmf(call_id, "1")
    /// ```
    ///
    /// Args:
    ///     func_or_none: When applied directly (``@rtpengine.on_play_finished``)
    ///         this is the function.  When called with keyword filters the
    ///         return value is a decorator.
    ///     call_id: Optional engine call-id filter.
    ///     from_tag: Optional from-tag filter.
    #[pyo3(signature = (func_or_none=None, *, call_id=None, from_tag=None))]
    fn on_play_finished<'py>(
        &self,
        python: Python<'py>,
        func_or_none: Option<Py<PyAny>>,
        call_id: Option<String>,
        from_tag: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        event_decorator(
            python,
            "rtpengine.on_play_finished",
            func_or_none,
            call_id,
            from_tag,
        )
    }

    /// Register a handler for **WebSocket takeover bridge started** events.
    ///
    /// Fires once the engine has dialled the bridge's WebSocket server and the
    /// leg's far side *is* that server — A↔B is unwired for the bridge's
    /// lifetime.  ``stream_id`` is the correlator between this control event
    /// and the media stream on the socket.
    ///
    /// A re-point (``attach_ws_bridge`` on a call that already had one) ends
    /// the old bridge and starts a new one, so it delivers an ``ended`` with
    /// reason ``detached`` followed by a fresh ``started`` carrying the new
    /// ``stream_id``.
    ///
    /// A handler that takes them (by name or ``**kwargs``) also gets
    /// ``party`` (``offerer``/``answerer``, the party a takeover took),
    /// ``mode`` (``join``/``whisper`` for a bot that joined) and
    /// ``whisper_to``; one that does not is called as it always was.
    ///
    /// Delivered by the native **siphon-rtp** backend only.
    ///
    /// ```python,ignore
    /// @rtpengine.on_ws_bridge_started
    /// def bridge_up(call_id, from_tag, stream_id, ws_uri, sample_rate, party=None):
    ///     log.info(f"bridge {stream_id} @ {sample_rate}Hz -> {ws_uri} ({party})")
    /// ```
    ///
    /// Args:
    ///     func_or_none: When applied directly (``@rtpengine.on_ws_bridge_started``) this is
    ///         the function.  When called with keyword filters the return value
    ///         is a decorator.
    ///     call_id: Optional engine call-id filter.
    ///     from_tag: Optional from-tag filter.
    #[pyo3(signature = (func_or_none=None, *, call_id=None, from_tag=None))]
    fn on_ws_bridge_started<'py>(
        &self,
        python: Python<'py>,
        func_or_none: Option<Py<PyAny>>,
        call_id: Option<String>,
        from_tag: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        event_decorator(
            python,
            "rtpengine.on_ws_bridge_started",
            func_or_none,
            call_id,
            from_tag,
        )
    }

    /// Register a handler for **WebSocket takeover bridge ended** events.
    ///
    /// Fires exactly once per started bridge, including when the *server* ends
    /// it.  ``reason`` is one of ``detached``, ``server_closed``,
    /// ``server_stopped``, ``call_ended``, ``transport_error`` or
    /// ``restored`` (a standby took the call over without the bot that had
    /// joined it).  ``party``, ``mode`` and ``whisper_to`` come as on
    /// :meth:`on_ws_bridge_started`; a bot that joined leaves the call
    /// relaying however it ends.
    ///
    /// ``detached`` and ``call_ended`` (the call was torn down, taking the
    /// bridge with it) are orderly.  Every other reason leaves a **live call
    /// with no media far side** — both parties are up and hearing nothing — so
    /// unlike the tee's equivalent this handler usually has to act: re-point
    /// with ``attach_ws_bridge``, fall back with ``detach_ws_bridge``, or tear
    /// the call down.  siphon logs an unexpected end at WARN even when no
    /// handler is registered.
    ///
    /// Delivered by the native **siphon-rtp** backend only.
    ///
    /// ```python,ignore
    /// @rtpengine.on_ws_bridge_ended
    /// async def bridge_down(call_id, from_tag, stream_id, reason):
    ///     if reason not in ("detached", "call_ended"):
    ///         log.warn(f"{call_id}: bridge died ({reason}), falling back to relay")
    /// ```
    ///
    /// Args:
    ///     func_or_none: When applied directly (``@rtpengine.on_ws_bridge_ended``) this is
    ///         the function.  When called with keyword filters the return value
    ///         is a decorator.
    ///     call_id: Optional engine call-id filter.
    ///     from_tag: Optional from-tag filter.
    #[pyo3(signature = (func_or_none=None, *, call_id=None, from_tag=None))]
    fn on_ws_bridge_ended<'py>(
        &self,
        python: Python<'py>,
        func_or_none: Option<Py<PyAny>>,
        call_id: Option<String>,
        from_tag: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        event_decorator(
            python,
            "rtpengine.on_ws_bridge_ended",
            func_or_none,
            call_id,
            from_tag,
        )
    }

    /// Register a handler for **split bridge started** events.
    ///
    /// Fires once the engine has dialled the split's WebSocket server and
    /// isolated the two parties of the call from each other.  Channel 0 of the
    /// stream is the offerer (the party whose tag is ``from_tag``), channel 1
    /// the answerer.  ``stream_id`` is the correlator between this event and
    /// the ``start`` frame on the socket.
    ///
    /// ``call_id`` is the SIP Call-ID of the offerer's dialog.
    ///
    /// Delivered by the native **siphon-rtp** backend only.
    ///
    /// ```python,ignore
    /// @rtpengine.on_ws_split_started
    /// def split_up(call_id, from_tag, stream_id, ws_uri, sample_rate):
    ///     log.info(f"split {stream_id} @ {sample_rate}Hz -> {ws_uri}")
    /// ```
    ///
    /// Args:
    ///     func_or_none: When applied directly (``@rtpengine.on_ws_split_started``) this is
    ///         the function.  When called with keyword filters the return value
    ///         is a decorator.
    ///     call_id: Optional SIP Call-ID filter.
    ///     from_tag: Optional from-tag filter.
    #[pyo3(signature = (func_or_none=None, *, call_id=None, from_tag=None))]
    fn on_ws_split_started<'py>(
        &self,
        python: Python<'py>,
        func_or_none: Option<Py<PyAny>>,
        call_id: Option<String>,
        from_tag: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        event_decorator(
            python,
            "rtpengine.on_ws_split_started",
            func_or_none,
            call_id,
            from_tag,
        )
    }

    /// Register a handler for **split bridge ended** events.
    ///
    /// Fires exactly once per started split, for any reason.  ``reason`` is
    /// one of ``detached``, ``ws_closed``, ``ws_stopped``, ``ws_error``,
    /// ``call_deleted``, ``renegotiated`` or ``restored``.  With the control
    /// protocol of siphon-rtp 0.29 an end carrying any other reason cannot be
    /// decoded and is not delivered.
    ///
    /// **After any end other than ``detached`` and ``call_deleted`` the call is
    /// still isolated and silent in both directions**, whatever the reason: the
    /// engine lifts a split's isolation on a ``detach_ws_split`` you sent and
    /// on nothing else, not the server going away, a re-offer, a failure or a
    /// failover.  The handler is where to act: ``detach_ws_split`` for direct
    /// audio, or detach and attach again for a new server.  siphon logs such an
    /// end at WARN even when no handler is registered.
    ///
    /// ``call_id`` is the SIP Call-ID of the offerer's dialog.
    ///
    /// Delivered by the native **siphon-rtp** backend only.
    ///
    /// ```python,ignore
    /// @rtpengine.on_ws_split_ended
    /// async def split_down(call_id, from_tag, stream_id, reason):
    ///     if reason not in ("detached", "call_deleted"):
    ///         # still isolated: give the parties each other back
    ///         await rtpengine.detach_ws_split((call_id, from_tag))
    /// ```
    ///
    /// Args:
    ///     func_or_none: When applied directly (``@rtpengine.on_ws_split_ended``) this is
    ///         the function.  When called with keyword filters the return value
    ///         is a decorator.
    ///     call_id: Optional SIP Call-ID filter.
    ///     from_tag: Optional from-tag filter.
    #[pyo3(signature = (func_or_none=None, *, call_id=None, from_tag=None))]
    fn on_ws_split_ended<'py>(
        &self,
        python: Python<'py>,
        func_or_none: Option<Py<PyAny>>,
        call_id: Option<String>,
        from_tag: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        event_decorator(
            python,
            "rtpengine.on_ws_split_ended",
            func_or_none,
            call_id,
            from_tag,
        )
    }

    /// Register a handler for **record-tone (voicemail beep)** events.
    ///
    /// Fires when the engine hears the short single tone an answering machine
    /// plays before it starts recording, on a leg whose media profile set
    /// ``beep_detection``.  This is the *media* half of answering-machine
    /// detection: a script can abort an attended transfer here instead of
    /// bridging the caller into a voicemail box.
    ///
    /// Arm it **per leg** — the profile used toward the callee is what watches
    /// the party that might be a machine.  It fires **once per leg per call**
    /// (the engine drops the detector after the first tone, so a handler never
    /// has to de-duplicate, and there is no mid-call re-arm).
    ///
    /// ``offset_ms`` is how much decoded audio was seen on the leg before the
    /// tone **started** — the offset of the tone itself, *not* of this event.
    /// The event trails it by roughly the profile's ``beep_cadence_guard_ms``
    /// (4500 ms by default), which is the detector's cadence guard *and* its
    /// detection latency.
    ///
    /// Delivered by the native **siphon-rtp** backend only.
    ///
    /// ```python,ignore
    /// @rtpengine.on_beep
    /// def machine(call_id, from_tag, to_tag, frequency_hz, duration_ms, offset_ms):
    ///     log.info(f"{call_id}: answering machine ({frequency_hz:.0f} Hz)")
    ///     b2bua.terminate(call_id, "Answering machine detected")
    /// ```
    ///
    /// Args:
    ///     func_or_none: When applied directly (``@rtpengine.on_beep``) this is
    ///         the function.  When called with keyword filters the return value
    ///         is a decorator.
    ///     call_id: Optional engine call-id filter.
    ///     from_tag: Optional from-tag filter.
    #[pyo3(signature = (func_or_none=None, *, call_id=None, from_tag=None))]
    fn on_beep<'py>(
        &self,
        python: Python<'py>,
        func_or_none: Option<Py<PyAny>>,
        call_id: Option<String>,
        from_tag: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        event_decorator(python, "rtpengine.on_beep", func_or_none, call_id, from_tag)
    }

    /// Register a handler for a conference room's **active speaker**: called
    /// with ``(conference_id, from_tag)`` when the loudest speaking seat
    /// changes, and ``from_tag=None`` when the floor goes silent.
    /// ``conference_id=`` filters on one room. ``siphon-rtp`` only.
    #[pyo3(signature = (func_or_none=None, *, conference_id=None))]
    fn on_active_speaker<'py>(
        &self,
        python: Python<'py>,
        func_or_none: Option<Py<PyAny>>,
        conference_id: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let kind = "rtpengine.on_active_speaker";
        event_decorator(python, kind, func_or_none, conference_id, None)
    }

    /// Register a handler for **media started** events.
    ///
    /// Fires when the first packet on one of a call's engine legs clears the
    /// engine's source gate, within about 20 ms of it arriving: media is
    /// flowing toward the engine on that leg. Once per leg, so a two-party
    /// call raises two, and not again on a re-latch or a re-offer.
    ///
    /// ``leg`` is ``"near"`` (the offerer's side, ``from_tag``) or ``"far"``
    /// (the answerer's, ``to_tag``). It names the engine leg rather than a
    /// party: before an answer the far leg carries the callee's early media on
    /// a relayed call. ``source`` is the ``"ip:port"`` the engine latched,
    /// ``signalled`` the one the SDP gave; they differ behind a NAT. Either is
    /// ``None`` when the engine did not report it.
    ///
    /// Delivered by the native **siphon-rtp** backend only.
    ///
    /// ```python,ignore
    /// @rtpengine.on_media_started
    /// def flowing(call_id, from_tag, to_tag, leg, source, signalled):
    ///     if source and signalled and source != signalled:
    ///         log.info(f"{call_id}: {leg} leg is behind a NAT ({source})")
    /// ```
    ///
    /// Args:
    ///     func_or_none: When applied directly (``@rtpengine.on_media_started``)
    ///         this is the function.  When called with keyword filters the
    ///         return value is a decorator.
    ///     call_id: Optional engine call-id filter.
    ///     from_tag: Optional from-tag filter.
    #[pyo3(signature = (func_or_none=None, *, call_id=None, from_tag=None))]
    fn on_media_started<'py>(
        &self,
        python: Python<'py>,
        func_or_none: Option<Py<PyAny>>,
        call_id: Option<String>,
        from_tag: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        event_decorator(
            python,
            "rtpengine.on_media_started",
            func_or_none,
            call_id,
            from_tag,
        )
    }

    /// Register a handler for **WebSocket tee ended** events.
    ///
    /// Fires exactly once per started tee, **including when the server ends
    /// it**.  That is the point of the hook: ``"server_closed"``,
    /// ``"server_stopped"`` and ``"transport_error"`` mean the audio stream
    /// died while the call is still up, which is otherwise invisible — the
    /// call carries on and nothing reaches the consumer.  Re-attach, fail
    /// over, or alert from here.
    ///
    /// ``reason`` is one of ``"detached"`` (the script or the call teardown
    /// asked for it), ``"call_ended"`` (the call ended under it — an ordinary
    /// hang-up), ``"server_closed"``, ``"server_stopped"`` or
    /// ``"transport_error"``.  The first two are the orderly ends.
    ///
    /// ``frames_dropped`` non-zero means the consumer could not keep up; the
    /// call itself was never affected.
    ///
    /// Delivered by the native **siphon-rtp** backend only.
    ///
    /// ```python,ignore
    /// @rtpengine.on_ws_tee_ended
    /// async def tee_down(call_id, from_tag, stream_id, reason, frames_sent, frames_dropped):
    ///     if reason not in ("detached", "call_ended"):
    ///         log.warn(f"tee {stream_id} died: {reason}")
    /// ```
    ///
    /// Args:
    ///     func_or_none: When applied directly (``@rtpengine.on_ws_tee_ended``)
    ///         this is the function.  When called with keyword filters the
    ///         return value is a decorator.
    ///     call_id: Optional engine call-id filter.
    ///     from_tag: Optional from-tag filter.
    #[pyo3(signature = (func_or_none=None, *, call_id=None, from_tag=None))]
    fn on_ws_tee_ended<'py>(
        &self,
        python: Python<'py>,
        func_or_none: Option<Py<PyAny>>,
        call_id: Option<String>,
        from_tag: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        event_decorator(
            python,
            "rtpengine.on_ws_tee_ended",
            func_or_none,
            call_id,
            from_tag,
        )
    }

    /// Register a handler for **recording finished** events: a recording's
    /// file is closed and can be read, moved or uploaded.
    ///
    /// Fires once per recording the engine accepted, whoever started it and
    /// however it ended. ``reason`` is ``"stopped"``, ``"max_duration"``,
    /// ``"silence"``, ``"call_ended"``, ``"bridged"`` or ``"error"``; ``path``
    /// is ``None`` only when the recording aborted before a file existed, and
    /// ``duration_ms`` is the audio actually written. ``call_id`` is the SIP
    /// Call-ID of the party the recording was on, the key the call's records
    /// carry. Waiting for the file here rather than in the handler that started
    /// it keeps a long recording from holding a handler open for the length of
    /// the call.
    ///
    /// Delivered by the native **siphon-rtp** backend only.
    ///
    /// ```python,ignore
    /// @rtpengine.on_recording_finished
    /// async def recording_closed(call_id, from_tag, recording_id, path, reason, duration_ms):
    ///     if path and duration_ms > 0:
    ///         await archive(call_id, path)
    /// ```
    ///
    /// Args:
    ///     func_or_none: When applied directly
    ///         (``@rtpengine.on_recording_finished``) this is the function.
    ///         When called with keyword filters the return value is a
    ///         decorator.
    ///     call_id: Optional SIP Call-ID filter.
    ///     from_tag: Optional from-tag filter.
    #[pyo3(signature = (func_or_none=None, *, call_id=None, from_tag=None))]
    fn on_recording_finished<'py>(
        &self,
        python: Python<'py>,
        func_or_none: Option<Py<PyAny>>,
        call_id: Option<String>,
        from_tag: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        event_decorator(
            python,
            "rtpengine.on_recording_finished",
            func_or_none,
            call_id,
            from_tag,
        )
    }

    /// Arm the media engine as the **fax receiver** of a call it answered
    /// itself (``answer_local``), returning the ``fax_id`` every fax event
    /// names. ``path`` is the absolute path of the TIFF Class F file to write
    /// (its directory must exist). With ``t38="prefer"`` (the default) siphon
    /// re-INVITEs the caller to T.38 right after arming and keeps the audio
    /// when the caller refuses; the caller's own switch is taken either way.
    /// ``t38="never"`` keeps the fax on audio and needs an engine that lists
    /// ``fax_audio``. ``station_id`` is the CSI (digits, ``+`` and space, at
    /// most 20), ``ecm`` offers error correction (default on) and ``max_rate``
    /// caps the rate in bit/s (at least 2400). The fax reports through
    /// ``@rtpengine.on_fax``; ``completed`` comes only once the file is
    /// closed. A refusal raises ``RuntimeError`` with the engine's token as
    /// ``token`` (``fax-not-single-leg``, ``fax-bad-path``, ...). Native
    /// **siphon-rtp** backend only, on an engine that lists ``fax_t38``.
    ///
    /// ```python,ignore
    /// fax_id = await rtpengine.fax_receive(call, "/var/spool/fax/in.tif", station_id="+1 555 0100")
    /// ```
    #[pyo3(signature = (target, path, t38="prefer", station_id=None, ecm=None, max_rate=None))]
    #[allow(clippy::too_many_arguments)]
    fn fax_receive<'py>(
        &self,
        python: Python<'py>,
        target: &Bound<'py, PyAny>,
        path: &str,
        t38: &str,
        station_id: Option<String>,
        ecm: Option<bool>,
        max_rate: Option<u32>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let direction = crate::rtpengine::fax::FaxDirection::Receive;
        fax::arm(
            python, target, direction, path, t38, station_id, ecm, max_rate,
        )
    }

    /// Arm the media engine as the **fax sender** of a call it answered or
    /// placed itself, returning the ``fax_id``. ``path`` is the absolute path
    /// of the TIFF Class F file to send. The engine calls with CNG until the
    /// call is on T.38; ``t38``, ``station_id`` (the TSI), ``ecm`` and
    /// ``max_rate`` are as for :meth:`fax_receive`.
    ///
    /// ```python,ignore
    /// fax_id = await rtpengine.fax_send(call, "/var/spool/fax/out.tif")
    /// ```
    #[pyo3(signature = (target, path, t38="prefer", station_id=None, ecm=None, max_rate=None))]
    #[allow(clippy::too_many_arguments)]
    fn fax_send<'py>(
        &self,
        python: Python<'py>,
        target: &Bound<'py, PyAny>,
        path: &str,
        t38: &str,
        station_id: Option<String>,
        ecm: Option<bool>,
        max_rate: Option<u32>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let direction = crate::rtpengine::fax::FaxDirection::Send;
        fax::arm(
            python, target, direction, path, t38, station_id, ecm, max_rate,
        )
    }

    /// Stop the armed or running fax ``fax_id`` (absent: the one armed on the
    /// call), returning the ``fax_id`` stopped. ``failed`` with reason
    /// ``stopped`` follows through ``@rtpengine.on_fax``, with the pages kept.
    #[pyo3(signature = (target, fax_id=None))]
    fn fax_stop<'py>(
        &self,
        python: Python<'py>,
        target: &Bound<'py, PyAny>,
        fax_id: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        fax::stop(python, target, fax_id)
    }

    /// Register a handler for **fax** events, called with
    /// ``(call_id, event, details)``. ``event`` is ``"detected"`` (a CNG or
    /// CED tone on a call with ``fax_detection``, before anything is armed),
    /// ``"transport_changed"`` (the call is on T.38), ``"page"``,
    /// ``"completed"`` (a received file is closed) or ``"failed"``;
    /// ``details`` is the engine's fields for it with the ``fax_id``.
    /// ``call_id`` is the SIP Call-ID of the call.
    ///
    /// Delivered by the native **siphon-rtp** backend only.
    ///
    /// ```python,ignore
    /// @rtpengine.on_fax
    /// async def fax(call_id, event, details):
    ///     if event == "detected" and details["signal"] == "cng":
    ///         await rtpengine.fax_receive(call_id, f"/var/spool/fax/{call_id}.tif")
    /// ```
    ///
    /// Args:
    ///     func_or_none: When applied directly (``@rtpengine.on_fax``) this is
    ///         the function. When called with a filter the return value is a
    ///         decorator.
    ///     call_id: Optional SIP Call-ID filter.
    #[pyo3(signature = (func_or_none=None, *, call_id=None))]
    fn on_fax<'py>(
        &self,
        python: Python<'py>,
        func_or_none: Option<Py<PyAny>>,
        call_id: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        event_decorator(python, "rtpengine.on_fax", func_or_none, call_id, None)
    }

    /// Number of active media sessions being tracked.
    #[getter]
    fn active_sessions(&self) -> usize {
        self.sessions.len() + self.sessions.scoped_len()
    }

    /// Number of configured RTPEngine instances.
    #[getter]
    fn instance_count(&self) -> usize {
        self.client.instance_count()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rtpengine::RtpEngineError;

    #[test]
    fn registry_resolves_builtins() {
        let registry = ProfileRegistry::new();
        assert!(registry.get(DEFAULT_PROFILE).is_some());
        assert!(registry.get("ws_to_rtp").is_some());
        assert!(registry.get("wss_to_rtp").is_some());
        assert!(registry.get("rtp_passthrough").is_some());
    }

    #[test]
    fn registry_rejects_unknown() {
        let registry = ProfileRegistry::new();
        assert!(registry.get("invalid").is_none());
    }

    #[test]
    fn extract_tag_from_header() {
        assert_eq!(
            extract_tag("<sip:alice@atlanta.com>;tag=abc123"),
            Some("abc123".to_string())
        );
        assert_eq!(
            extract_tag("\"Alice\" <sip:alice@atlanta.com>;tag=xyz;other=val"),
            Some("xyz".to_string())
        );
        assert_eq!(extract_tag("<sip:alice@atlanta.com>"), None,);
    }

    #[test]
    fn extract_tag_case_insensitive() {
        assert_eq!(
            extract_tag("<sip:alice@atlanta.com>;Tag=ABC"),
            Some("ABC".to_string())
        );
    }

    /// Helper to build a minimal SIP message for testing.
    fn test_message(content_type: Option<&str>, body: &[u8]) -> SipMessage {
        use crate::sip::headers::SipHeaders;
        use crate::sip::message::{Method, RequestLine, StartLine, Version};
        use crate::sip::uri::SipUri;

        let mut headers = SipHeaders::new();
        if let Some(content_type) = content_type {
            headers.set("Content-Type", content_type.to_string());
        }

        SipMessage {
            start_line: StartLine::Request(RequestLine {
                method: Method::Invite,
                request_uri: SipUri::new("10.0.0.1".to_string()),
                version: Version::sip_2_0(),
            }),
            headers,
            body: body.to_vec(),
        }
    }

    #[test]
    fn extract_sdp_body_plain() {
        let body = b"v=0\r\no=- 1 1 IN IP4 10.0.0.1\r\n";
        let message = test_message(Some("application/sdp"), body);

        let sdp = extract_sdp_body(&message).unwrap();
        assert_eq!(sdp, body);
    }

    #[test]
    fn extract_sdp_body_multipart() {
        let multipart_body = concat!(
            "--srec-abc123\r\n",
            "Content-Type: application/sdp\r\n",
            "\r\n",
            "v=0\r\n",
            "o=- 1 1 IN IP4 10.0.0.1\r\n",
            "s=-\r\n",
            "c=IN IP4 10.0.0.1\r\n",
            "t=0 0\r\n",
            "m=audio 10000 RTP/AVP 0\r\n",
            "a=recvonly\r\n",
            "\r\n",
            "--srec-abc123\r\n",
            "Content-Type: application/rs-metadata+xml\r\n",
            "\r\n",
            "<recording xmlns='urn:ietf:params:xml:ns:recording:1'/>\r\n",
            "\r\n",
            "--srec-abc123--\r\n",
        );

        let message = test_message(
            Some("multipart/mixed;boundary=srec-abc123"),
            multipart_body.as_bytes(),
        );

        let sdp = extract_sdp_body(&message).unwrap();
        let sdp_str = String::from_utf8_lossy(&sdp);

        // Should contain only the SDP, not the multipart boundaries or XML.
        assert!(sdp_str.starts_with("v=0"));
        assert!(sdp_str.contains("a=recvonly"));
        assert!(!sdp_str.contains("--srec-abc123"));
        assert!(!sdp_str.contains("recording"));
    }

    #[test]
    fn extract_sdp_body_empty() {
        let message = test_message(None, b"");
        assert!(extract_sdp_body(&message).is_err());
    }

    #[test]
    fn resolve_play_media_source_file() {
        pyo3::Python::initialize();
        let source =
            resolve_play_media_source(Some("/tmp/a.wav".to_string()), None, None, None, None)
                .unwrap();
        assert!(matches!(source, PlayMediaSource::File(ref path) if path == "/tmp/a.wav"));
    }

    #[test]
    fn resolve_play_media_source_blob() {
        pyo3::Python::initialize();
        let source =
            resolve_play_media_source(None, Some(vec![0x00, 0xff]), None, None, None).unwrap();
        assert!(matches!(source, PlayMediaSource::Blob(ref bytes) if bytes == &[0x00, 0xff]));
    }

    #[test]
    fn resolve_play_media_source_db_id() {
        pyo3::Python::initialize();
        let source = resolve_play_media_source(None, None, Some(7), None, None).unwrap();
        assert!(matches!(source, PlayMediaSource::DbId(7)));
    }

    #[test]
    fn resolve_play_media_source_tone_preset_and_cadence() {
        pyo3::Python::initialize();
        // Both forms are accepted verbatim — the engine tells them apart by the
        // `/`, and siphon deliberately keeps no copy of the preset table, which
        // would go stale the first time the engine adds a preset.
        let preset =
            resolve_play_media_source(None, None, None, Some("ringback_eu".to_string()), None)
                .unwrap();
        assert!(matches!(preset, PlayMediaSource::Tone(ref t) if t == "ringback_eu"));

        let cadence = resolve_play_media_source(
            None,
            None,
            None,
            Some("425/1000,0/4000*inf".to_string()),
            None,
        )
        .unwrap();
        assert!(matches!(cadence, PlayMediaSource::Tone(ref t) if t == "425/1000,0/4000*inf"));
    }

    #[test]
    fn resolve_play_media_source_empty_tone_rejected() {
        pyo3::Python::initialize();
        let error =
            resolve_play_media_source(None, None, None, Some("   ".to_string()), None).unwrap_err();
        Python::attach(|py| {
            assert!(error.value(py).to_string().contains("tone="));
        });
    }

    #[test]
    fn resolve_play_media_source_http_url() {
        pyo3::Python::initialize();
        for url in [
            "http://prompts.invalid/a.wav",
            "https://prompts.invalid/a.wav",
            // Scheme match is case-insensitive, but the URL is passed through
            // unchanged — the engine, not siphon, is what fetches it.
            "HTTPS://prompts.invalid/a.wav",
        ] {
            let source =
                resolve_play_media_source(None, None, None, None, Some(url.to_string())).unwrap();
            assert!(matches!(source, PlayMediaSource::Http(ref got) if got == url));
        }
    }

    #[test]
    fn resolve_play_media_source_non_http_url_rejected() {
        pyo3::Python::initialize();
        for url in ["file:///etc/passwd", "ftp://host/a.wav", "prompts/a.wav"] {
            let error = resolve_play_media_source(None, None, None, None, Some(url.to_string()))
                .unwrap_err();
            Python::attach(|py| {
                assert!(
                    error.value(py).to_string().contains("http://"),
                    "error must state the accepted schemes for {url}"
                );
            });
        }
    }

    /// The new sources join the same exactly-one rule as the old ones, so a
    /// script cannot send an ambiguous command.
    #[test]
    fn resolve_play_media_source_tone_and_url_are_mutually_exclusive() {
        pyo3::Python::initialize();
        let error = resolve_play_media_source(
            None,
            None,
            None,
            Some("ringback_eu".to_string()),
            Some("https://prompts.invalid/a.wav".to_string()),
        )
        .unwrap_err();
        Python::attach(|py| {
            assert!(error.value(py).to_string().contains("exactly one"));
        });

        let with_file = resolve_play_media_source(
            Some("/tmp/a.wav".to_string()),
            None,
            None,
            Some("ringback_eu".to_string()),
            None,
        )
        .unwrap_err();
        Python::attach(|py| {
            assert!(with_file.value(py).to_string().contains("exactly one"));
        });
    }

    /// A per-call override must reach the flags, and a bad one must raise rather
    /// than reach an engine that would fail the whole offer.
    #[test]
    fn media_overrides_apply_and_validate() {
        pyo3::Python::initialize();

        let overrides = MediaOverrides::parse(
            Some(true),
            Some(3_000),
            Some(16_000),
            Some(48_000),
            Some(80),
            Some("neural"),
        )
        .unwrap();
        let mut flags = NgFlags::default();
        overrides.apply(&mut flags).unwrap();
        assert!(flags.beep_detection);
        assert_eq!(flags.beep_cadence_guard_ms, Some(3_000));
        assert_eq!(flags.ws_sample_rate, Some(16_000));
        assert_eq!(flags.ws_tee_sample_rate, Some(48_000));
        assert_eq!(flags.ws_vad_min_speech_ms, Some(80));
        assert_eq!(flags.ws_vad_engine, Some(WsVadEngine::Neural));

        // Nothing set → the profile is left exactly as it was.
        let mut untouched = NgFlags {
            beep_detection: true,
            ws_sample_rate: Some(24_000),
            ..NgFlags::default()
        };
        MediaOverrides::default().apply(&mut untouched).unwrap();
        assert!(untouched.beep_detection);
        assert_eq!(untouched.ws_sample_rate, Some(24_000));

        // An explicit `beep_detection=False` must be able to turn OFF a profile
        // that had it on — the reason the field is `Option<bool>` and not `bool`.
        let mut disarmed = NgFlags {
            beep_detection: true,
            ..NgFlags::default()
        };
        MediaOverrides::parse(Some(false), None, None, None, None, None)
            .unwrap()
            .apply(&mut disarmed)
            .unwrap();
        assert!(!disarmed.beep_detection);
    }

    #[test]
    fn media_overrides_reject_bad_values() {
        pyo3::Python::initialize();

        let bad_rate =
            MediaOverrides::parse(None, None, Some(44_100), None, None, None).unwrap_err();
        let bad_tee_rate =
            MediaOverrides::parse(None, None, None, Some(96_000), None, None).unwrap_err();
        let bad_engine =
            MediaOverrides::parse(None, None, None, None, None, Some("telepathy")).unwrap_err();

        Python::attach(|py| {
            assert!(bad_rate.value(py).to_string().contains("ws_sample_rate"));
            assert!(bad_tee_rate
                .value(py)
                .to_string()
                .contains("ws_tee_sample_rate"));
            assert!(bad_engine.value(py).to_string().contains("ws_vad_engine"));
        });
    }

    #[test]
    fn resolve_play_media_source_none_rejected() {
        pyo3::Python::initialize();
        let error = resolve_play_media_source(None, None, None, None, None).unwrap_err();
        Python::attach(|py| {
            assert!(error.value(py).to_string().contains("exactly one"));
        });
    }

    #[test]
    fn resolve_play_media_source_multiple_rejected() {
        pyo3::Python::initialize();
        let error_file_and_blob = resolve_play_media_source(
            Some("/tmp/a.wav".to_string()),
            Some(vec![0x00]),
            None,
            None,
            None,
        )
        .unwrap_err();
        let error_file_and_db =
            resolve_play_media_source(Some("/tmp/a.wav".to_string()), None, Some(1), None, None)
                .unwrap_err();
        Python::attach(|py| {
            assert!(error_file_and_blob
                .value(py)
                .to_string()
                .contains("exactly one"));
            assert!(error_file_and_db
                .value(py)
                .to_string()
                .contains("exactly one"));
        });
    }

    #[test]
    fn replace_body_always_sets_content_type() {
        let message = test_message(Some("multipart/mixed;boundary=abc"), b"old body");
        let message_arc = Arc::new(Mutex::new(message));
        let new_body = b"v=0\r\no=- 1 1 IN IP4 10.0.0.1\r\n";

        replace_body(&message_arc, new_body).unwrap();

        let guard = message_arc.lock().unwrap();
        assert_eq!(
            guard.headers.get("Content-Type"),
            Some(&"application/sdp".to_string())
        );
        assert_eq!(
            guard.headers.get("Content-Length"),
            Some(&new_body.len().to_string())
        );
        assert_eq!(guard.body, new_body);
    }

    fn make_session(call_id: &str, profile: &str) -> MediaSession {
        MediaSession {
            call_id: call_id.to_string(),
            rtpengine_call_id: call_id.to_string(),
            from_tag: "tag-a".to_string(),
            to_tag: None,
            profile: profile.to_string(),
            ws_uri: None,
            ws_tee: None,
            ws_tee_streams: Default::default(),
            ws_bridge_attached: false,
            ws_split_attached: false,
            bridge_sides: None,
            created_at: std::time::Instant::now(),
        }
    }

    fn make_session_with_ws(call_id: &str, ws_uri: &str) -> MediaSession {
        MediaSession {
            ws_uri: Some(ws_uri.to_string()),
            ..make_session(call_id, "voice_ai")
        }
    }

    // -- ws_uri resolution precedence -----------------------------------------

    #[test]
    fn resolve_ws_uri_explicit_arg_wins() {
        let store = MediaSessionStore::new();
        store.insert(make_session_with_ws("call-1", "wss://recorded.invalid"));
        let resolved = resolve_ws_uri(
            Some("wss://explicit.invalid"),
            &store,
            "call-1",
            Some("wss://profile.invalid"),
        );
        assert_eq!(resolved.as_deref(), Some("wss://explicit.invalid"));
    }

    /// The reason this precedence exists: an `answer` after an `offer` keeps the
    /// bridge the offer established, without the script re-passing `ws_uri=`.
    #[test]
    fn resolve_ws_uri_recovers_from_offer() {
        let store = MediaSessionStore::new();
        store.insert(make_session_with_ws("call-1", "wss://recorded.invalid"));
        let resolved = resolve_ws_uri(None, &store, "call-1", Some("wss://profile.invalid"));
        assert_eq!(resolved.as_deref(), Some("wss://recorded.invalid"));
    }

    #[test]
    fn resolve_ws_uri_falls_back_to_profile() {
        let store = MediaSessionStore::new();
        let resolved = resolve_ws_uri(None, &store, "no-such-call", Some("wss://profile.invalid"));
        assert_eq!(resolved.as_deref(), Some("wss://profile.invalid"));
    }

    /// An offer recorded *without* a bridge must not inherit the profile's URI on
    /// the answer — otherwise a script that passed `ws_uri=None` deliberately
    /// gets a bridge attached behind its back at answer time.
    #[test]
    fn resolve_ws_uri_recorded_session_without_bridge_falls_through() {
        let store = MediaSessionStore::new();
        store.insert(make_session("call-1", "voice_ai"));
        let resolved = resolve_ws_uri(None, &store, "call-1", Some("wss://profile.invalid"));
        assert_eq!(resolved.as_deref(), Some("wss://profile.invalid"));
    }

    #[test]
    fn resolve_ws_uri_none_everywhere_is_none() {
        let store = MediaSessionStore::new();
        assert!(resolve_ws_uri(None, &store, "no-such-call", None).is_none());
    }

    // -- the built-in voice_ai profile ----------------------------------------

    /// The profile has to leave `ws_uri` unset (there is no sensible default
    /// endpoint) but everything else it sets must be live, or naming it would be
    /// a no-op that reads as configured.
    #[test]
    fn builtin_voice_ai_profile_sets_live_flags_but_no_endpoint() {
        let registry = ProfileRegistry::new();
        let entry = registry.get("voice_ai").expect("voice_ai profile missing");
        for flags in [&entry.offer, &entry.answer] {
            assert!(flags.ws_uri.is_none());
            assert!(flags.noise_suppression);
            assert!(flags.echo_cancellation);
            assert!(flags.ws_vad);
            assert!(flags.ws_barge_in);
            assert_eq!(flags.transport_protocol.as_deref(), Some("RTP/AVP"));
        }
    }

    #[test]
    fn resolve_answer_profile_explicit_arg_wins() {
        let store = MediaSessionStore::new();
        store.insert(make_session("call-1", "srtp_to_rtp"));
        let chosen = resolve_answer_profile(Some("ws_to_rtp"), &store, "call-1");
        assert_eq!(chosen, "ws_to_rtp");
    }

    #[test]
    fn resolve_answer_profile_recovers_from_offer() {
        let store = MediaSessionStore::new();
        store.insert(make_session("call-1", "srtp_to_rtp"));
        let chosen = resolve_answer_profile(None, &store, "call-1");
        assert_eq!(chosen, "srtp_to_rtp");
    }

    #[test]
    fn resolve_answer_profile_falls_back_when_no_offer() {
        let store = MediaSessionStore::new();
        let chosen = resolve_answer_profile(None, &store, "no-such-call");
        assert_eq!(chosen, DEFAULT_PROFILE);
    }

    #[test]
    fn resolve_answer_profile_explicit_arg_wins_when_no_offer() {
        let store = MediaSessionStore::new();
        let chosen = resolve_answer_profile(Some("rtp_passthrough"), &store, "no-such-call");
        assert_eq!(chosen, "rtp_passthrough");
    }

    // -- answer_local outcome classification ---------------------------------

    #[test]
    fn classify_answer_local_ok_answers() {
        let outcome =
            classify_answer_local(Ok("v=0\r\nm=audio 40000 RTP/AVP 8\r\n".to_string()), true);
        assert_eq!(
            outcome,
            AnswerLocalOutcome::Answered("v=0\r\nm=audio 40000 RTP/AVP 8\r\n".to_string())
        );
    }

    #[test]
    fn classify_answer_local_no_codec_with_call_rejects() {
        let outcome = classify_answer_local(
            Err(RtpEngineError::EngineError(
                "no-encodable-codec".to_string(),
            )),
            true,
        );
        assert_eq!(outcome, AnswerLocalOutcome::Reject488);
    }

    #[test]
    fn classify_answer_local_no_codec_without_call_value_error() {
        let outcome = classify_answer_local(
            Err(RtpEngineError::EngineError(
                "no-encodable-codec".to_string(),
            )),
            false,
        );
        assert_eq!(outcome, AnswerLocalOutcome::ValueError);
    }

    #[test]
    fn classify_answer_local_transport_error_is_runtime() {
        let outcome =
            classify_answer_local(Err(RtpEngineError::Timeout { timeout_ms: 2000 }), true);
        match outcome {
            AnswerLocalOutcome::RuntimeError(message) => {
                assert!(message.contains("rtpengine.answer_local failed"));
            }
            other => panic!("expected RuntimeError, got {other:?}"),
        }
    }

    #[test]
    fn classify_answer_local_other_engine_error_is_runtime_not_reject() {
        // A non-"no-encodable-codec" engine error is a runtime error even when a
        // reject target is available — the auto-488 is codec-specific.
        let outcome = classify_answer_local(
            Err(RtpEngineError::EngineError("no such call".to_string())),
            true,
        );
        assert!(matches!(outcome, AnswerLocalOutcome::RuntimeError(_)));
    }

    // -- resolve_call_from_tag: object / tuple / bare-str target forms -------

    #[test]
    fn resolve_call_from_tag_accepts_object_tuple_and_str() {
        pyo3::Python::initialize();
        Python::attach(|py| {
            // (1) SIP object: a Call wrapping an INVITE with Call-ID + From tag.
            let mut message = test_message(Some("application/sdp"), b"v=0\r\n");
            message.headers.set("Call-ID", "call-xyz".to_string());
            message
                .headers
                .set("From", "<sip:alice@atlanta.com>;tag=ftag-1".to_string());
            let call = PyCall::new(
                "id-1".to_string(),
                Arc::new(Mutex::new(message)),
                "10.0.0.1".to_string(),
                "udp".to_string(),
            );
            let py_call = Py::new(py, call).unwrap();
            let bound_call = py_call.bind(py).clone().into_any();
            let (call_id, from_tag) = resolve_call_from_tag(&bound_call).unwrap();
            assert_eq!(call_id, "call-xyz");
            assert_eq!(from_tag, "ftag-1");

            // (2) (call_id, from_tag) pair — the @rtpengine.on_dtmf shape.
            let tuple = pyo3::types::PyTuple::new(py, ["call-xyz", "ftag-1"]).unwrap();
            let (call_id, from_tag) = resolve_call_from_tag(tuple.as_any()).unwrap();
            assert_eq!(call_id, "call-xyz");
            assert_eq!(from_tag, "ftag-1");

            // (3) bare call_id str → empty from_tag (best-effort).
            let string = pyo3::types::PyString::new(py, "call-xyz");
            let (call_id, from_tag) = resolve_call_from_tag(string.as_any()).unwrap();
            assert_eq!(call_id, "call-xyz");
            assert_eq!(from_tag, "");

            // (4) unsupported type → TypeError.
            let number = 42i64.into_pyobject(py).unwrap();
            let error = resolve_call_from_tag(number.as_any()).unwrap_err();
            assert!(error.is_instance_of::<pyo3::exceptions::PyTypeError>(py));
        });
    }

    /// `attach_ws_tee` / `attach_ws_bridge` expand a URI's placeholders the
    /// way a profile's are expanded at negotiation: `{call_id}` is the SIP
    /// Call-ID of the leg the verb addresses.
    #[test]
    fn stream_target_expands_the_uri_for_the_addressed_leg() {
        pyo3::Python::initialize();
        Python::attach(|py| {
            let mut message = test_message(Some("application/sdp"), b"v=0\r\n");
            message.headers.set("Call-ID", "call-xyz".to_string());
            message
                .headers
                .set("From", "<sip:alice@example.test>;tag=ftag-1".to_string());
            message
                .headers
                .set("To", "<sip:bob@example.test>".to_string());
            let call = PyCall::new(
                "id-1".to_string(),
                Arc::new(Mutex::new(message)),
                "192.0.2.1".to_string(),
                "udp".to_string(),
            );
            let py_call = Py::new(py, call).unwrap();
            let bound_call = py_call.bind(py).clone().into_any();
            let (call_id, from_tag, uri) = stream_target(
                &bound_call,
                "wss://asr.invalid/{call_id}/{from_tag}?from={from_user}&to={to_user}",
            )
            .unwrap();
            assert_eq!(
                (call_id.as_str(), from_tag.as_str()),
                ("call-xyz", "ftag-1")
            );
            assert_eq!(uri, "wss://asr.invalid/call-xyz/ftag-1?from=alice&to=bob");

            // The `(call_id, from_tag)` form an event handler holds: its ids
            // expand, and a user part it cannot supply is refused, not blanked.
            let pair = pyo3::types::PyTuple::new(py, ["call-xyz", "ftag-1"]).unwrap();
            let (_, _, uri) = stream_target(pair.as_any(), "wss://asr.invalid/{call_id}").unwrap();
            assert_eq!(uri, "wss://asr.invalid/call-xyz");
            let error = stream_target(pair.as_any(), "wss://asr.invalid/{from_user}").unwrap_err();
            assert!(error.is_instance_of::<pyo3::exceptions::PyValueError>(py));

            // A misspelt placeholder never reaches the engine.
            let error = stream_target(&bound_call, "wss://asr.invalid/{callid}").unwrap_err();
            assert!(error.is_instance_of::<pyo3::exceptions::PyValueError>(py));
            assert!(error.to_string().contains("{callid}"), "{error}");
        });
    }

    // -- answer(sdp=...): driven through the Python method against a recording engine

    mod answer_with_sdp {
        //! `rtpengine.answer(target, sdp=...)` for a far side that is not a SIP
        //! agent, driven through the real Python method against the in-process
        //! NG engine: what reaches the engine, and what the coroutine resolves to.

        use super::*;
        use std::ffi::CString;
        use std::net::SocketAddr;

        use pyo3::types::{PyBytes, PyDict, PyString, PyTuple};
        use tokio::sync::mpsc;

        use crate::rtpengine::test_engine::{EngineCommand, TestEngine, ENGINE_SDP};

        const OFFER_SDP: &str = "v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\n\
            c=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 20000 RTP/AVP 96\r\n";
        const FAR_SDP: &str = "v=0\r\no=- 1 1 IN IP4 198.51.100.7\r\ns=-\r\n\
            c=IN IP4 198.51.100.7\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\n";

        /// The `rtpengine` namespace, with its commands going to `engine`.
        async fn namespace_on(
            engine: &TestEngine,
            sessions: &Arc<MediaSessionStore>,
        ) -> PyRtpEngine {
            PyRtpEngine::new(
                engine.backend().await,
                Arc::clone(sessions),
                Arc::new(ProfileRegistry::new()),
            )
        }

        /// The one `answer` the engine was sent.
        fn the_answer(engine: &TestEngine) -> EngineCommand {
            let answers = engine.commands("answer");
            assert_eq!(answers.len(), 1, "one answer reaches the engine");
            answers[0].clone()
        }

        /// A session as `offer` leaves it, optionally re-anchored on another
        /// engine call-id and optionally already answered.
        fn offered(call_id: &str, engine_call_id: &str, to_tag: Option<&str>) -> MediaSession {
            MediaSession {
                rtpengine_call_id: engine_call_id.to_string(),
                to_tag: to_tag.map(str::to_string),
                ..make_session(call_id, DEFAULT_PROFILE)
            }
        }

        /// An INVITE carrying `body`, or with `to_tag` the 200 OK answering with it.
        fn dialog_message(
            call_id: &str,
            to_tag: Option<&str>,
            body: &str,
        ) -> Arc<Mutex<SipMessage>> {
            use crate::sip::message::{StartLine, StatusLine, Version};

            let mut message = test_message(Some("application/sdp"), body.as_bytes());
            message.headers.set("Call-ID", call_id.to_string());
            message
                .headers
                .set("From", "<sip:alice@example.com>;tag=tag-a".to_string());
            let to = match to_tag {
                Some(tag) => {
                    // A tagged To is the far end answering: a response, which is
                    // what `PyReply` wraps.
                    message.start_line = StartLine::Response(StatusLine {
                        version: Version::sip_2_0(),
                        status_code: 200,
                        reason_phrase: "OK".to_string(),
                        generated_locally: false,
                    });
                    format!("<sip:bob@example.com>;tag={tag}")
                }
                None => "<sip:bob@example.com>".to_string(),
            };
            message.headers.set("To", to);
            Arc::new(Mutex::new(message))
        }

        /// A stand-in siphon-rtp control server: every request's JSON body goes out
        /// on the channel, offer and answer come back with `ENGINE_SDP`, ping
        /// with a pong and anything else `Ok`.
        async fn spawn_siphon_rtp_engine(
        ) -> (SocketAddr, mpsc::UnboundedReceiver<serde_json::Value>) {
            use siphon_rtp_proto::{frame, CmdResult, Command, Request, Response};
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let (sender, receiver) = mpsc::unbounded_channel();
            tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let sender = sender.clone();
                    tokio::spawn(async move {
                        let mut buffer = Vec::new();
                        let mut chunk = [0u8; 4096];
                        loop {
                            while let Ok(Some((request, consumed))) =
                                frame::decode::<Request>(&buffer)
                            {
                                let body =
                                    serde_json::from_slice(&buffer[frame::HEADER_LEN..consumed])
                                        .unwrap_or(serde_json::Value::Null);
                                buffer.drain(..consumed);
                                let _ = sender.send(body);
                                let result = match request.command {
                                    Command::Ping => CmdResult::Pong,
                                    Command::Offer { .. }
                                    | Command::Reoffer { .. }
                                    | Command::Answer { .. } => CmdResult::Ok {
                                        stream_id: None,
                                        fax_id: None,
                                        fax: None,
                                        sdp: Some(ENGINE_SDP.to_string()),
                                        duration_ms: None,
                                        to_tag: None,
                                        stats: None,
                                        streams: Vec::new(),
                                        video_declined: None,
                                        play_id: None,
                                        recording_id: None,
                                    },
                                    _ => CmdResult::Ok {
                                        stream_id: None,
                                        fax_id: None,
                                        fax: None,
                                        sdp: None,
                                        duration_ms: None,
                                        to_tag: None,
                                        stats: None,
                                        streams: Vec::new(),
                                        video_declined: None,
                                        play_id: None,
                                        recording_id: None,
                                    },
                                };
                                let Ok(bytes) = frame::encode(&Response {
                                    id: request.id,
                                    result,
                                }) else {
                                    return;
                                };
                                if stream.write_all(&bytes).await.is_err() {
                                    return;
                                }
                            }
                            match stream.read(&mut chunk).await {
                                Ok(0) | Err(_) => return,
                                Ok(read) => buffer.extend_from_slice(&chunk[..read]),
                            }
                        }
                    });
                }
            });
            (address, receiver)
        }

        /// Run `body` attached to Python on a blocking thread — where a script
        /// handler runs — with the namespace object bound for it.
        async fn with_engine<T: Send + 'static>(
            engine: PyRtpEngine,
            body: impl FnOnce(Python<'_>, &Bound<'_, PyRtpEngine>) -> T + Send + 'static,
        ) -> T {
            tokio::task::spawn_blocking(move || {
                // Scripts run on the process-wide async pool, whose drivers other
                // tests hold for seconds at a time; held here, on this blocking thread
                // and not across an await, so a handler is not starved meanwhile.
                let _serial = crate::script::async_pool::pool_test_guard();
                Python::attach(|python| {
                    let engine = Bound::new(python, engine).unwrap();
                    body(python, &engine)
                })
            })
            .await
            .unwrap()
        }

        /// `await engine.answer(target, **kwargs)` from inside a coroutine, the
        /// way a script does, so `future_into_py` finds a running loop.
        fn await_answer(
            python: Python<'_>,
            engine: &Bound<'_, PyRtpEngine>,
            target: &Bound<'_, PyAny>,
            kwargs: &Bound<'_, PyDict>,
        ) -> PyResult<Py<PyAny>> {
            let code = CString::new(
                "async def run(engine, target, kwargs):\n\
                 \x20\x20\x20\x20return await engine.answer(target, **kwargs)\n",
            )
            .unwrap();
            let globals = PyDict::new(python);
            python.run(code.as_c_str(), Some(&globals), None)?;
            let run = globals.get_item("run")?.unwrap();
            let coroutine = run.call1((engine, target, kwargs))?;
            crate::script::engine::run_coroutine_value(python, &coroutine)
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_tuple_target_sends_the_far_sdp_and_resolves_to_the_rewritten_sdp() {
            Python::initialize();
            let engine = TestEngine::start(false).await;
            let sessions = Arc::new(MediaSessionStore::new());
            sessions.insert(offered("call-1", "call-1", None));
            let namespace = namespace_on(&engine, &sessions).await;

            let answered = with_engine(namespace, |python, engine| {
                let target = PyTuple::new(python, ["call-1", "tag-a"]).unwrap();
                let kwargs = PyDict::new(python);
                kwargs.set_item("sdp", FAR_SDP).unwrap();
                kwargs.set_item("to_tag", "tag-b").unwrap();
                let value = await_answer(python, engine, target.as_any(), &kwargs).unwrap();
                value.bind(python).extract::<String>().unwrap()
            })
            .await;

            assert_eq!(answered, ENGINE_SDP);
            let command = the_answer(&engine);
            assert_eq!(command.call_id.as_deref(), Some("call-1"));
            assert_eq!(command.from_tag.as_deref(), Some("tag-a"));
            assert_eq!(command.to_tag.as_deref(), Some("tag-b"));
            assert_eq!(command.sdp.as_deref(), Some(FAR_SDP));
            assert_eq!(
                sessions.get("call-1").unwrap().to_tag.as_deref(),
                Some("tag-b")
            );
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_call_target_reuses_the_stored_to_tag_and_leaves_the_invite_body_alone() {
            Python::initialize();
            let engine = TestEngine::start(false).await;
            let sessions = Arc::new(MediaSessionStore::new());
            // Already answered once: a re-answer must address the same monologue.
            sessions.insert(offered("call-2", "call-2", Some("tag-stored")));
            let namespace = namespace_on(&engine, &sessions).await;
            let invite = dialog_message("call-2", None, OFFER_SDP);
            let call_invite = Arc::clone(&invite);

            let answered = with_engine(namespace, move |python, engine| {
                let call = PyCall::new(
                    "id-2".to_string(),
                    call_invite,
                    "192.0.2.10".to_string(),
                    "udp".to_string(),
                );
                let target = Bound::new(python, call).unwrap();
                let kwargs = PyDict::new(python);
                kwargs
                    .set_item("sdp", PyBytes::new(python, FAR_SDP.as_bytes()))
                    .unwrap();
                let value = await_answer(python, engine, target.as_any(), &kwargs).unwrap();
                value.bind(python).extract::<String>().unwrap()
            })
            .await;

            assert_eq!(answered, ENGINE_SDP);
            let command = the_answer(&engine);
            assert_eq!(command.call_id.as_deref(), Some("call-2"));
            assert_eq!(command.from_tag.as_deref(), Some("tag-a"));
            assert_eq!(command.to_tag.as_deref(), Some("tag-stored"));
            assert_eq!(command.sdp.as_deref(), Some(FAR_SDP));
            assert_eq!(invite.lock().unwrap().body, OFFER_SDP.as_bytes());
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn with_no_to_tag_anywhere_one_is_generated_and_recorded() {
            Python::initialize();
            let engine = TestEngine::start(false).await;
            let sessions = Arc::new(MediaSessionStore::new());
            sessions.insert(offered("call-4", "call-4", None));
            let namespace = namespace_on(&engine, &sessions).await;

            with_engine(namespace, |python, engine| {
                let target = PyTuple::new(python, ["call-4", "tag-a"]).unwrap();
                let kwargs = PyDict::new(python);
                kwargs.set_item("sdp", FAR_SDP).unwrap();
                await_answer(python, engine, target.as_any(), &kwargs).unwrap();
            })
            .await;

            let sent = the_answer(&engine)
                .to_tag
                .expect("the answer names its answerer");
            assert!(sent.starts_with("siphon-"), "generated tag, got {sent:?}");
            assert_eq!(sessions.get("call-4").unwrap().to_tag, Some(sent));
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn both_modes_address_the_engine_by_the_session_engine_call_id() {
            Python::initialize();
            let engine = TestEngine::start(false).await;
            let sessions = Arc::new(MediaSessionStore::new());
            // A siphon-terminated transfer re-anchors the pair on a fresh engine
            // call-id while the store key stays the SIP Call-ID.
            sessions.insert(offered("call-3", "engine-3", Some("tag-b")));
            let namespace = namespace_on(&engine, &sessions).await;
            let reply_message = dialog_message("call-3", Some("tag-b"), FAR_SDP);
            let script_reply = Arc::clone(&reply_message);

            let (replaced, raw) = with_engine(namespace, move |python, engine| {
                // Reply mode: SDP and To-tag off the reply, body rewritten in place.
                let reply = Bound::new(python, PyReply::new(script_reply)).unwrap();
                let replaced = await_answer(python, engine, reply.as_any(), &PyDict::new(python))
                    .unwrap()
                    .bind(python)
                    .extract::<bool>()
                    .unwrap();
                // Raw mode on the same call.
                let target = PyTuple::new(python, ["call-3", "tag-a"]).unwrap();
                let kwargs = PyDict::new(python);
                kwargs.set_item("sdp", FAR_SDP).unwrap();
                let raw = await_answer(python, engine, target.as_any(), &kwargs)
                    .unwrap()
                    .bind(python)
                    .extract::<String>()
                    .unwrap();
                (replaced, raw)
            })
            .await;

            assert!(replaced);
            assert_eq!(raw, ENGINE_SDP);
            assert_eq!(reply_message.lock().unwrap().body, ENGINE_SDP.as_bytes());
            let answers = engine.commands("answer");
            assert_eq!(answers.len(), 2, "one answer from each mode");
            for answer in answers {
                assert_eq!(answer.call_id.as_deref(), Some("engine-3"));
            }
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn an_engine_error_raises_runtime_error() {
            Python::initialize();
            let engine = TestEngine::start(true).await;
            let sessions = Arc::new(MediaSessionStore::new());
            sessions.insert(offered("call-5", "call-5", None));
            let namespace = namespace_on(&engine, &sessions).await;

            let is_runtime_error = with_engine(namespace, |python, engine| {
                let target = PyTuple::new(python, ["call-5", "tag-a"]).unwrap();
                let kwargs = PyDict::new(python);
                kwargs.set_item("sdp", FAR_SDP).unwrap();
                let error = await_answer(python, engine, target.as_any(), &kwargs).unwrap_err();
                error.is_instance_of::<pyo3::exceptions::PyRuntimeError>(python)
            })
            .await;

            assert!(is_runtime_error);
            assert_eq!(sessions.get("call-5").unwrap().to_tag, None);
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn bad_arguments_are_refused_before_anything_reaches_the_engine() {
            Python::initialize();
            let engine = TestEngine::start(false).await;
            let sessions = Arc::new(MediaSessionStore::new());
            sessions.insert(offered("call-6", "call-6", None));
            let namespace = namespace_on(&engine, &sessions).await;
            let reply_message = dialog_message("call-6", Some("tag-b"), FAR_SDP);

            let refusals = with_engine(namespace, move |python, engine| {
                let tuple = PyTuple::new(python, ["call-6", "tag-a"]).unwrap();
                let reply = Bound::new(python, PyReply::new(reply_message)).unwrap();
                let bare_call_id = PyString::new(python, "call-6");

                let refuse = |target: &Bound<'_, PyAny>, pairs: &[(&str, Bound<'_, PyAny>)]| {
                    let kwargs = PyDict::new(python);
                    for (key, value) in pairs {
                        kwargs.set_item(*key, value).unwrap();
                    }
                    await_answer(python, engine, target, &kwargs).unwrap_err()
                };
                let text = |value: &str| PyString::new(python, value).into_any();

                vec![
                    // A bare call_id names no from-tag, and the answer needs one.
                    refuse(bare_call_id.as_any(), &[("sdp", text(FAR_SDP))])
                        .is_instance_of::<pyo3::exceptions::PyTypeError>(python),
                    // to_tag only means something next to sdp=.
                    refuse(reply.as_any(), &[("to_tag", text("tag-x"))])
                        .is_instance_of::<pyo3::exceptions::PyValueError>(python),
                    refuse(tuple.as_any(), &[("sdp", text(""))])
                        .is_instance_of::<pyo3::exceptions::PyValueError>(python),
                    refuse(
                        tuple.as_any(),
                        &[("sdp", text(FAR_SDP)), ("to_tag", text(""))],
                    )
                    .is_instance_of::<pyo3::exceptions::PyValueError>(python),
                    refuse(
                        tuple.as_any(),
                        &[("sdp", 42i64.into_pyobject(python).unwrap().into_any())],
                    )
                    .is_instance_of::<pyo3::exceptions::PyTypeError>(python),
                ]
            })
            .await;

            assert_eq!(refusals, vec![true; 5]);
            assert!(
                engine.all_commands().is_empty(),
                "nothing may reach the engine"
            );
        }

        /// `await engine.attach_ws_bridge(target, ws_uri, **kwargs)` from inside
        /// a coroutine, as a script calls it.
        fn await_attach_ws_bridge(
            python: Python<'_>,
            engine: &Bound<'_, PyRtpEngine>,
            kwargs: &Bound<'_, PyDict>,
        ) -> PyResult<Py<PyAny>> {
            let code = CString::new(
                "async def run(engine, kwargs):\n\
                 \x20\x20\x20\x20return await engine.attach_ws_bridge(\
                 ('call-9', 'tag-a'), 'wss://ai.invalid/agent', **kwargs)\n",
            )
            .unwrap();
            let globals = PyDict::new(python);
            python.run(code.as_c_str(), Some(&globals), None)?;
            let run = globals.get_item("run")?.unwrap();
            let coroutine = run.call1((engine, kwargs))?;
            crate::script::engine::run_coroutine_value(python, &coroutine)
        }

        async fn bridge_namespace() -> (PyRtpEngine, mpsc::UnboundedReceiver<serde_json::Value>) {
            let (address, requests) = spawn_siphon_rtp_engine().await;
            let (event_sender, _events) = mpsc::channel(16);
            let set = crate::rtpengine::SiphonRtpClientSet::new(
                vec![(address, 2_000, 1)],
                None,
                5_000,
                event_sender,
            )
            .unwrap();
            let engine = PyRtpEngine::new(
                Arc::new(MediaBackend::SiphonRtp(set)),
                Arc::new(MediaSessionStore::new()),
                Arc::new(ProfileRegistry::new()),
            );
            (engine, requests)
        }

        async fn next_command(
            requests: &mut mpsc::UnboundedReceiver<serde_json::Value>,
            name: &str,
        ) -> serde_json::Value {
            loop {
                let body = requests.recv().await.unwrap();
                if body["command"] == name {
                    return body;
                }
            }
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn attach_ws_bridge_with_a_profile_sends_its_bridge_settings() {
            Python::initialize();
            let (engine, mut requests) = bridge_namespace().await;
            with_engine(engine, |python, engine| {
                let kwargs = PyDict::new(python);
                kwargs.set_item("profile", "voice_ai").unwrap();
                await_attach_ws_bridge(python, engine, &kwargs).unwrap();
            })
            .await;

            let attach = next_command(&mut requests, "attach_ws_bridge").await;
            assert_eq!(attach["call_id"], "call-9");
            assert_eq!(attach["ws_uri"], "wss://ai.invalid/agent");
            let profile = &attach["profile"];
            assert_eq!(profile["noise_suppression"], true, "{attach}");
            assert_eq!(profile["echo_cancellation"], true, "{attach}");
            assert_eq!(profile["ws_vad"], true, "{attach}");
            assert_eq!(profile["ws_barge_in"], true, "{attach}");
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn attach_ws_bridge_without_a_profile_sends_none() {
            Python::initialize();
            let (engine, mut requests) = bridge_namespace().await;
            with_engine(engine, |python, engine| {
                await_attach_ws_bridge(python, engine, &PyDict::new(python)).unwrap();
            })
            .await;

            let attach = next_command(&mut requests, "attach_ws_bridge").await;
            assert!(attach.get("profile").is_none(), "{attach}");
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn attach_ws_bridge_with_an_unknown_profile_raises_and_sends_nothing() {
            Python::initialize();
            let (engine, mut requests) = bridge_namespace().await;
            let raised = with_engine(engine, |python, engine| {
                let kwargs = PyDict::new(python);
                kwargs.set_item("profile", "no_such_profile").unwrap();
                let error = await_attach_ws_bridge(python, engine, &kwargs)
                    .expect_err("an unknown profile must raise");
                assert!(error.is_instance_of::<pyo3::exceptions::PyValueError>(python));
                error.to_string()
            })
            .await;
            assert!(raised.contains("no_such_profile"), "{raised}");
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(200), requests.recv())
                    .await
                    .is_err(),
                "nothing may reach the engine"
            );
        }

        /// A namespace over the test engine with `ws_takeover_party` and
        /// `ws_bridge_join`, holding `call-9` answered by `tag-b`.
        async fn takeover_namespace() -> (
            PyRtpEngine,
            crate::rtpengine::test_native_engine::NativeTestEngine,
        ) {
            let native =
                crate::rtpengine::test_native_engine::NativeTestEngine::start_with_ws_takeover()
                    .await;
            native.admit("call-9");
            native
                .backend()
                .answer(
                    "call-9",
                    "tag-a",
                    "tag-b",
                    b"v=0\r\nc=IN IP4 192.0.2.20\r\nm=audio 40000 RTP/AVP 0\r\n",
                    &crate::rtpengine::NgFlags::default(),
                )
                .await
                .unwrap();
            let engine = PyRtpEngine::new(
                native.backend(),
                Arc::new(MediaSessionStore::new()),
                Arc::new(ProfileRegistry::new()),
            );
            (engine, native)
        }

        fn attach_frames(
            native: &crate::rtpengine::test_native_engine::NativeTestEngine,
        ) -> Vec<serde_json::Value> {
            native
                .commands("attach_ws_bridge")
                .iter()
                .map(|command| serde_json::from_str(command.detail.as_deref().unwrap()).unwrap())
                .collect()
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn attach_ws_bridge_sends_the_party_mode_and_whisper_to_it_was_given() {
            Python::initialize();
            let (engine, native) = takeover_namespace().await;
            with_engine(engine, |python, engine| {
                let kwargs = PyDict::new(python);
                kwargs.set_item("party", "answerer").unwrap();
                await_attach_ws_bridge(python, engine, &kwargs).unwrap();
            })
            .await;
            let frames = attach_frames(&native);
            assert_eq!(frames[0]["party"], "answerer", "{frames:?}");
            assert_eq!(frames[0]["from_tag"], "tag-a");

            let (engine, native) = takeover_namespace().await;
            with_engine(engine, |python, engine| {
                let kwargs = PyDict::new(python);
                kwargs.set_item("mode", "whisper").unwrap();
                kwargs.set_item("whisper_to", "offerer").unwrap();
                await_attach_ws_bridge(python, engine, &kwargs).unwrap();
            })
            .await;
            let frames = attach_frames(&native);
            let whisper = &frames[0];
            assert!(whisper.get("party").is_none_or(|party| party.is_null()));
            assert_eq!(whisper["mode"], "whisper", "{frames:?}");
            assert_eq!(whisper["whisper_to"], "offerer", "{frames:?}");
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn attach_ws_bridge_refuses_an_unknown_party_and_sends_nothing() {
            Python::initialize();
            let (engine, native) = takeover_namespace().await;
            let raised = with_engine(engine, |python, engine| {
                let mut raised = Vec::new();
                for (name, value) in [("party", "callee"), ("mode", "barge"), ("whisper_to", "x")] {
                    let kwargs = PyDict::new(python);
                    kwargs.set_item(name, value).unwrap();
                    let error = await_attach_ws_bridge(python, engine, &kwargs)
                        .expect_err("an unknown value must raise");
                    assert!(error.is_instance_of::<pyo3::exceptions::PyValueError>(python));
                    raised.push(error.to_string());
                }
                let kwargs = PyDict::new(python);
                kwargs.set_item("mode", "join").unwrap();
                kwargs.set_item("party", "offerer").unwrap();
                let error = await_attach_ws_bridge(python, engine, &kwargs).expect_err("refused");
                raised.push(error.to_string());
                raised
            })
            .await;
            assert!(raised[0].contains("party: "), "{raised:?}");
            assert!(raised[1].contains("mode: "), "{raised:?}");
            assert!(raised[2].contains("whisper_to: "), "{raised:?}");
            assert!(raised[3].contains("ws-takeover-join-party"), "{raised:?}");
            assert!(native.commands("attach_ws_bridge").is_empty());
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn attach_ws_bridge_raises_the_engines_refusal_with_its_token() {
            Python::initialize();
            let native =
                crate::rtpengine::test_native_engine::NativeTestEngine::start_with_ws_takeover()
                    .await;
            native.admit("call-9");
            let engine = PyRtpEngine::new(
                native.backend(),
                Arc::new(MediaSessionStore::new()),
                Arc::new(ProfileRegistry::new()),
            );
            let token = with_engine(engine, |python, engine| {
                let kwargs = PyDict::new(python);
                kwargs.set_item("party", "answerer").unwrap();
                let error = await_attach_ws_bridge(python, engine, &kwargs).expect_err("refused");
                assert!(error.is_instance_of::<pyo3::exceptions::PyRuntimeError>(python));
                error
                    .value(python)
                    .getattr("token")
                    .unwrap()
                    .extract::<String>()
                    .unwrap()
            })
            .await;
            assert_eq!(token, "ws-takeover-no-answerer");
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn the_siphon_rtp_backend_gets_the_same_answer() {
            Python::initialize();
            let (address, mut requests) = spawn_siphon_rtp_engine().await;
            let (event_sender, _events) = mpsc::channel(16);
            let set = crate::rtpengine::SiphonRtpClientSet::new(
                vec![(address, 2_000, 1)],
                None,
                5_000,
                event_sender,
            )
            .unwrap();
            let sessions = Arc::new(MediaSessionStore::new());
            sessions.insert(offered("call-7", "call-7", None));
            let engine = PyRtpEngine::new(
                Arc::new(MediaBackend::SiphonRtp(set)),
                Arc::clone(&sessions),
                Arc::new(ProfileRegistry::new()),
            );

            let answered = with_engine(engine, |python, engine| {
                let target = PyTuple::new(python, ["call-7", "tag-a"]).unwrap();
                let kwargs = PyDict::new(python);
                kwargs.set_item("sdp", FAR_SDP).unwrap();
                kwargs.set_item("to_tag", "tag-b").unwrap();
                let value = await_answer(python, engine, target.as_any(), &kwargs).unwrap();
                value.bind(python).extract::<String>().unwrap()
            })
            .await;

            assert_eq!(answered, ENGINE_SDP);
            let answer = loop {
                let body = requests.recv().await.unwrap();
                if body["command"] == "answer" {
                    break body;
                }
            };
            assert_eq!(answer["call_id"], "call-7");
            assert_eq!(answer["from_tag"], "tag-a");
            assert_eq!(answer["to_tag"], "tag-b");
            assert_eq!(answer["sdp"], FAR_SDP);
            assert_eq!(
                sessions.get("call-7").unwrap().to_tag.as_deref(),
                Some("tag-b")
            );
        }

        /// Where the caller signals from, and the callee.
        const CALLER_SOURCE: &str = "192.0.2.10";
        const CALLEE_SOURCE: &str = "198.51.100.7";

        /// `pins_caller` asks for the source hint on its `offer` half alone,
        /// `pins_callee` on its `answer` half alone.
        fn pinning_profiles() -> Arc<ProfileRegistry> {
            let pair = |offer: bool, answer: bool| crate::config::MediaProfileConfig {
                offer: crate::config::NgFlagsConfig {
                    received_from: offer,
                    ..Default::default()
                },
                answer: crate::config::NgFlagsConfig {
                    received_from: answer,
                    ..Default::default()
                },
            };
            let mut custom = std::collections::HashMap::new();
            custom.insert("pins_caller".to_string(), pair(true, false));
            custom.insert("pins_callee".to_string(), pair(false, true));
            Arc::new(ProfileRegistry::from_config(&custom))
        }

        /// The namespace on a stand-in native engine, with `session` stored.
        async fn pinning_namespace(
            session: MediaSession,
        ) -> (PyRtpEngine, mpsc::UnboundedReceiver<serde_json::Value>) {
            let (address, requests) = spawn_siphon_rtp_engine().await;
            let (event_sender, _events) = mpsc::channel(16);
            let set = crate::rtpengine::SiphonRtpClientSet::new(
                vec![(address, 2_000, 1)],
                None,
                5_000,
                event_sender,
            )
            .unwrap();
            let sessions = Arc::new(MediaSessionStore::new());
            sessions.insert(session);
            let engine = PyRtpEngine::new(
                Arc::new(MediaBackend::SiphonRtp(set)),
                sessions,
                pinning_profiles(),
            );
            (engine, requests)
        }

        async fn next_named(
            requests: &mut mpsc::UnboundedReceiver<serde_json::Value>,
            name: &str,
        ) -> serde_json::Value {
            loop {
                let body = requests.recv().await.unwrap();
                if body["command"] == name {
                    return body;
                }
            }
        }

        /// The hint a command carried, as text.
        fn hint(command: &serde_json::Value) -> Option<String> {
            command["profile"]["received_from"]
                .as_str()
                .map(str::to_string)
        }

        /// `rtpengine.answer(reply, call=call)`: the SDP is the callee's, so
        /// the hint is where the reply came from, when the callee's own half
        /// asks for it. Never the address of the `call=` object, which is the
        /// caller's, and not by the caller's half.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_reply_is_pinned_to_its_own_source_by_the_replying_partys_policy() {
            Python::initialize();
            for (profile, pinned) in [("pins_callee", true), ("pins_caller", false)] {
                let (engine, mut requests) = pinning_namespace(MediaSession {
                    profile: profile.to_string(),
                    ..offered("call-11", "call-11", None)
                })
                .await;
                with_engine(engine, |python, engine| {
                    let invite = dialog_message("call-11", None, OFFER_SDP);
                    let call = PyCall::new(
                        "id-11".to_string(),
                        Arc::clone(&invite),
                        CALLER_SOURCE.to_string(),
                        "udp".to_string(),
                    );
                    let reply = PyReply::new(dialog_message("call-11", Some("tag-b"), FAR_SDP))
                        .with_a_leg(invite)
                        .with_response_source(CALLEE_SOURCE.to_string(), 5060);
                    let reply = Bound::new(python, reply).unwrap();
                    let kwargs = PyDict::new(python);
                    kwargs
                        .set_item("call", Bound::new(python, call).unwrap())
                        .unwrap();
                    await_answer(python, engine, reply.as_any(), &kwargs).unwrap();
                })
                .await;

                let answer = next_named(&mut requests, "answer").await;
                assert_eq!(
                    hint(&answer).as_deref(),
                    pinned.then_some(CALLEE_SOURCE),
                    "{profile}: {answer}"
                );
            }
        }

        /// A proxy script answers through the engine whatever 2xx carries SDP.
        /// The caller's 2xx to a re-INVITE of the callee's names the callee
        /// in its From and the caller in its To, so the replying party's tag
        /// is the caller's. The session keeps naming each party as the first
        /// exchange did: the caller's tag does not become the callee's, and a
        /// later re-offer from either side still names its own sender.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn the_callers_answer_to_a_callee_reoffer_leaves_the_sessions_tags_alone() {
            Python::initialize();
            let (address, mut requests) = spawn_siphon_rtp_engine().await;
            let (event_sender, _events) = mpsc::channel(16);
            let set = crate::rtpengine::SiphonRtpClientSet::new(
                vec![(address, 2_000, 1)],
                None,
                5_000,
                event_sender,
            )
            .unwrap();
            let sessions = Arc::new(MediaSessionStore::new());
            sessions.insert(offered("call-13", "call-13", Some("tag-b")));
            let engine = PyRtpEngine::new(
                Arc::new(MediaBackend::SiphonRtp(set)),
                Arc::clone(&sessions),
                Arc::new(ProfileRegistry::new()),
            );

            with_engine(engine, |python, engine| {
                let reply = dialog_message("call-13", Some("tag-a"), OFFER_SDP);
                reply
                    .lock()
                    .unwrap()
                    .headers
                    .set("From", "<sip:bob@example.com>;tag=tag-b".to_string());
                let reply =
                    PyReply::new(reply).with_response_source(CALLER_SOURCE.to_string(), 5060);
                let reply = Bound::new(python, reply).unwrap();
                await_answer(python, engine, reply.as_any(), &PyDict::new(python)).unwrap();
            })
            .await;

            let answer = next_named(&mut requests, "answer").await;
            assert_eq!(answer["from_tag"], "tag-b", "the callee offered");
            assert_eq!(answer["to_tag"], "tag-a", "the caller answers");
            let session = sessions.get("call-13").expect("the session");
            assert_eq!(session.from_tag, "tag-a", "the caller");
            assert_eq!(session.to_tag.as_deref(), Some("tag-b"), "the callee");
            assert_eq!(session.offer_tag(true), Some("tag-a"));
            assert_eq!(
                session.offer_tag(false),
                Some("tag-b"),
                "a re-offer from the callee is still the callee's"
            );
            assert_eq!(session.answer_tags(false), Some(("tag-b", "tag-a")));
        }

        /// `rtpengine.offer(request)` on a call already anchored is a re-offer.
        /// From the callee it carries the callee's SDP: pinned to where the
        /// request came from by the callee's own half, not by the `offer` half
        /// the command is shaped by.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_reoffer_from_the_callee_is_pinned_by_the_callees_own_policy() {
            Python::initialize();
            for (profile, pinned) in [("pins_callee", true), ("pins_caller", false)] {
                let (engine, mut requests) = pinning_namespace(MediaSession {
                    profile: profile.to_string(),
                    ..offered("call-12", "call-12", Some("tag-b"))
                })
                .await;
                with_engine(engine, move |python, engine| {
                    let reinvite = dialog_message("call-12", None, FAR_SDP);
                    reinvite
                        .lock()
                        .unwrap()
                        .headers
                        .set("From", "<sip:bob@example.com>;tag=tag-b".to_string());
                    let request = PyCall::new(
                        "id-12".to_string(),
                        reinvite,
                        CALLEE_SOURCE.to_string(),
                        "udp".to_string(),
                    );
                    let code = CString::new(format!(
                        "async def run(engine, request):\n\
                         \x20\x20\x20\x20return await engine.offer(request, profile='{profile}')\n",
                    ))
                    .unwrap();
                    let globals = PyDict::new(python);
                    python.run(code.as_c_str(), Some(&globals), None).unwrap();
                    let run = globals.get_item("run").unwrap().unwrap();
                    let coroutine = run
                        .call1((engine, Bound::new(python, request).unwrap()))
                        .unwrap();
                    crate::script::engine::run_coroutine_value(python, &coroutine).unwrap();
                })
                .await;

                let reoffer = next_named(&mut requests, "reoffer").await;
                assert_eq!(reoffer["from_tag"], "tag-b", "the callee's own offer");
                assert_eq!(
                    hint(&reoffer).as_deref(),
                    pinned.then_some(CALLEE_SOURCE),
                    "{profile}: {reoffer}"
                );
            }
        }

        // -- offer(sdp=...): the offering party's own SDP, handed over raw

        /// A party's new SDP, as an access transfer hands it over.
        const NEW_SDP: &str = "v=0\r\no=- 2 2 IN IP4 192.0.2.20\r\ns=-\r\n\
            c=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 40000 RTP/AVP 0\r\n";

        /// `await engine.offer(target, **kwargs)` from inside a coroutine.
        fn await_offer(
            python: Python<'_>,
            engine: &Bound<'_, PyRtpEngine>,
            target: &Bound<'_, PyAny>,
            kwargs: &Bound<'_, PyDict>,
        ) -> PyResult<Py<PyAny>> {
            let code = CString::new(
                "async def run(engine, target, kwargs):\n\
                 \x20\x20\x20\x20return await engine.offer(target, **kwargs)\n",
            )
            .unwrap();
            let globals = PyDict::new(python);
            python.run(code.as_c_str(), Some(&globals), None)?;
            let run = globals.get_item("run")?.unwrap();
            let coroutine = run.call1((engine, target, kwargs))?;
            crate::script::engine::run_coroutine_value(python, &coroutine)
        }

        /// The namespace on the stand-in native engine, over `sessions` and
        /// `registry`.
        async fn stand_in_namespace(
            sessions: &Arc<MediaSessionStore>,
            registry: Arc<ProfileRegistry>,
        ) -> (PyRtpEngine, mpsc::UnboundedReceiver<serde_json::Value>) {
            let (address, requests) = spawn_siphon_rtp_engine().await;
            let (event_sender, _events) = mpsc::channel(16);
            let set = crate::rtpengine::SiphonRtpClientSet::new(
                vec![(address, 2_000, 1)],
                None,
                5_000,
                event_sender,
            )
            .unwrap();
            let engine = PyRtpEngine::new(
                Arc::new(MediaBackend::SiphonRtp(set)),
                Arc::clone(sessions),
                registry,
            );
            (engine, requests)
        }

        /// A profile whose `answer` half (toward the caller) is `webrtc: auto`.
        fn auto_profiles() -> Arc<ProfileRegistry> {
            let half = |auto: bool| crate::config::NgFlagsConfig {
                transport_protocol: Some("RTP/AVP".to_string()),
                ice: Some("remove".to_string()),
                webrtc: auto.then_some(crate::config::WebrtcMode::Auto),
                ..Default::default()
            };
            let custom = std::collections::HashMap::from([(
                "extension".to_string(),
                crate::config::MediaProfileConfig {
                    offer: half(false),
                    answer: half(true),
                },
            )]);
            Arc::new(ProfileRegistry::from_config(&custom))
        }

        const BROWSER_SDP: &str = "v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\n\
            c=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n\
            a=ice-ufrag:abcd\r\na=ice-pwd:0123456789abcdef01234567\r\n\
            a=fingerprint:sha-256 AA:BB:CC:DD\r\n";

        /// Offer `sdp` as the caller's under `profile="extension"`, then answer
        /// naming the same profile; the commands the engine was sent.
        async fn offer_then_answer_extension(
            sdp: &'static str,
            call_id: &'static str,
        ) -> (Vec<serde_json::Value>, Arc<MediaSessionStore>) {
            Python::initialize();
            let sessions = Arc::new(MediaSessionStore::new());
            let (namespace, mut requests) = stand_in_namespace(&sessions, auto_profiles()).await;
            with_engine(namespace, move |python, engine| {
                let invite = dialog_message(call_id, None, sdp);
                let call = PyCall::new(
                    "id-auto".to_string(),
                    Arc::clone(&invite),
                    CALLER_SOURCE.to_string(),
                    "udp".to_string(),
                );
                let target = Bound::new(python, call).unwrap();
                let kwargs = PyDict::new(python);
                kwargs.set_item("profile", "extension").unwrap();
                await_offer(python, engine, target.as_any(), &kwargs).unwrap();

                let reply = PyReply::new(dialog_message(call_id, Some("tag-b"), FAR_SDP))
                    .with_a_leg(invite)
                    .with_response_source(CALLEE_SOURCE.to_string(), 5060);
                let reply = Bound::new(python, reply).unwrap();
                await_answer(python, engine, reply.as_any(), &kwargs).unwrap();
            })
            .await;
            (sent_commands(&mut requests), sessions)
        }

        /// A browser caller: the call is anchored with the `answer` half
        /// resolved WebRTC, the callee-facing offer half as written, and an
        /// answer that names the base profile again is shaped by the anchored
        /// one rather than the as-written half.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_webrtc_caller_anchors_with_the_answer_half_resolved() {
            let (sent, sessions) = offer_then_answer_extension(BROWSER_SDP, "call-30").await;
            let offer = sent.iter().find(|body| body["command"] == "offer").unwrap();
            let answer = sent
                .iter()
                .find(|body| body["command"] == "answer")
                .unwrap();
            assert_eq!(offer["profile"]["transport_protocol"], "RTP/AVP");
            assert_eq!(answer["profile"]["transport_protocol"], "UDP/TLS/RTP/SAVPF");
            assert_eq!(answer["profile"]["ice"], "force");
            assert_eq!(answer["profile"]["rtcp_mux"][0], "require");
            assert_eq!(
                sessions.get("call-30").unwrap().profile,
                "extension#webrtc-answer"
            );
        }

        /// An ordinary caller leaves the profile exactly as written.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_plain_caller_anchors_with_the_profile_as_written() {
            let (sent, sessions) = offer_then_answer_extension(OFFER_SDP, "call-31").await;
            let answer = sent
                .iter()
                .find(|body| body["command"] == "answer")
                .unwrap();
            assert_eq!(answer["profile"]["transport_protocol"], "RTP/AVP");
            assert_eq!(answer["profile"]["ice"], "remove");
            assert_eq!(sessions.get("call-31").unwrap().profile, "extension");
        }

        /// A generated `base#webrtc-...` name is chosen by siphon, never typed:
        /// `offer` and `answer` refuse it with a `ValueError` naming it.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_script_cannot_name_a_generated_variant() {
            Python::initialize();
            let sessions = Arc::new(MediaSessionStore::new());
            let (namespace, _requests) = stand_in_namespace(&sessions, auto_profiles()).await;
            with_engine(namespace, move |python, engine| {
                let invite = dialog_message("call-32", None, BROWSER_SDP);
                let call = PyCall::new(
                    "id-gen".to_string(),
                    Arc::clone(&invite),
                    CALLER_SOURCE.to_string(),
                    "udp".to_string(),
                );
                let target = Bound::new(python, call).unwrap();
                let kwargs = PyDict::new(python);
                kwargs
                    .set_item("profile", "extension#webrtc-answer")
                    .unwrap();
                let error = await_offer(python, engine, target.as_any(), &kwargs)
                    .expect_err("offer refuses a generated name");
                assert!(error.is_instance_of::<pyo3::exceptions::PyValueError>(python));
                assert!(error.to_string().contains("extension#webrtc-answer"));

                let reply = PyReply::new(dialog_message("call-32", Some("tag-b"), FAR_SDP))
                    .with_a_leg(invite)
                    .with_response_source(CALLEE_SOURCE.to_string(), 5060);
                let reply = Bound::new(python, reply).unwrap();
                let error = await_answer(python, engine, reply.as_any(), &kwargs)
                    .expect_err("answer refuses a generated name");
                assert!(error.is_instance_of::<pyo3::exceptions::PyValueError>(python));
                assert!(error.to_string().contains("extension#webrtc-answer"));
            })
            .await;
            assert!(sessions.get("call-32").is_none(), "nothing was anchored");
        }

        /// Every media command the stand-in has been sent so far, ping aside.
        fn sent_commands(
            requests: &mut mpsc::UnboundedReceiver<serde_json::Value>,
        ) -> Vec<serde_json::Value> {
            let mut sent = Vec::new();
            while let Ok(body) = requests.try_recv() {
                if body["command"] != "ping" {
                    sent.push(body);
                }
            }
            sent
        }

        /// `offer(call, sdp=...)` on an anchored call from the near party: a
        /// `reoffer` on the session's engine call-id carrying the SDP given,
        /// resolving to the rewritten SDP. The Call's own INVITE body is neither
        /// read nor written, and no source address goes with it even when the
        /// party's own half asks for `received_from`.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_raw_reoffer_from_the_near_tag_keeps_the_ports_and_touches_no_message() {
            Python::initialize();
            let sessions = Arc::new(MediaSessionStore::new());
            sessions.insert(MediaSession {
                profile: "pins_caller".to_string(),
                ..offered("call-20", "engine-20", Some("tag-b"))
            });
            let (namespace, mut requests) = stand_in_namespace(&sessions, pinning_profiles()).await;
            let invite = dialog_message("call-20", None, OFFER_SDP);
            let call_invite = Arc::clone(&invite);

            let offered_sdp = with_engine(namespace, move |python, engine| {
                let call = PyCall::new(
                    "id-20".to_string(),
                    call_invite,
                    CALLER_SOURCE.to_string(),
                    "udp".to_string(),
                );
                let target = Bound::new(python, call).unwrap();
                let kwargs = PyDict::new(python);
                kwargs.set_item("sdp", NEW_SDP).unwrap();
                kwargs.set_item("profile", "pins_caller").unwrap();
                let value = await_offer(python, engine, target.as_any(), &kwargs).unwrap();
                value.bind(python).extract::<String>().unwrap()
            })
            .await;

            assert_eq!(offered_sdp, ENGINE_SDP);
            let sent = sent_commands(&mut requests);
            assert_eq!(sent.len(), 1, "one command: {sent:?}");
            let reoffer = &sent[0];
            assert_eq!(reoffer["command"], "reoffer");
            assert_eq!(reoffer["call_id"], "engine-20");
            assert_eq!(reoffer["from_tag"], "tag-a");
            assert_eq!(reoffer["sdp"], NEW_SDP);
            assert_eq!(hint(reoffer), None, "no source address in raw mode");
            assert_eq!(invite.lock().unwrap().body, OFFER_SDP.as_bytes());
            let session = sessions.get("call-20").expect("the session");
            assert_eq!(session.rtpengine_id(), "engine-20");
            assert_eq!(session.from_tag, "tag-a");
            assert_eq!(session.to_tag.as_deref(), Some("tag-b"));
        }

        /// Either party may re-offer raw, named by its tag. The command is
        /// shaped for the party the rewritten offer goes to, by the rule the
        /// message mode re-offer follows: the near party's re-offer by the
        /// `offer` half, the far party's by the `answer` half.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_raw_reoffer_from_either_tag_is_shaped_for_the_other_party() {
            Python::initialize();
            let registry = Arc::new(ProfileRegistry::new());
            let entry = registry.get("srtp_to_rtp").expect("a built-in profile");
            let offer_transport = entry.offer.transport_protocol.clone();
            let answer_transport = entry.answer.transport_protocol.clone();
            assert_ne!(offer_transport, answer_transport, "halves tell apart");

            for (sender, expected) in [("tag-a", offer_transport), ("tag-b", answer_transport)] {
                let sessions = Arc::new(MediaSessionStore::new());
                sessions.insert(MediaSession {
                    profile: "srtp_to_rtp".to_string(),
                    ..offered("call-21", "engine-21", Some("tag-b"))
                });
                let (namespace, mut requests) =
                    stand_in_namespace(&sessions, Arc::clone(&registry)).await;
                let offered_sdp = with_engine(namespace, move |python, engine| {
                    let target = PyTuple::new(python, ["call-21", sender]).unwrap();
                    let kwargs = PyDict::new(python);
                    kwargs.set_item("sdp", NEW_SDP).unwrap();
                    kwargs.set_item("profile", "srtp_to_rtp").unwrap();
                    let value = await_offer(python, engine, target.as_any(), &kwargs).unwrap();
                    value.bind(python).extract::<String>().unwrap()
                })
                .await;

                assert_eq!(offered_sdp, ENGINE_SDP);
                let sent = sent_commands(&mut requests);
                assert_eq!(sent.len(), 1, "{sender}: {sent:?}");
                let reoffer = &sent[0];
                assert_eq!(reoffer["command"], "reoffer", "{sender}");
                assert_eq!(reoffer["call_id"], "engine-21", "{sender}");
                assert_eq!(reoffer["from_tag"], sender);
                assert_eq!(
                    reoffer["profile"]["transport_protocol"].as_str(),
                    expected.as_deref(),
                    "{sender}: {reoffer}"
                );
                let session = sessions.get("call-21").expect("the session");
                assert_eq!(session.from_tag, "tag-a", "{sender}");
                assert_eq!(session.to_tag.as_deref(), Some("tag-b"), "{sender}");
            }
        }

        /// On a call not in the store, a raw offer is the call's first offer
        /// and records the session as the message mode does.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_raw_offer_on_a_new_call_records_the_session() {
            Python::initialize();
            let engine = TestEngine::start(false).await;
            let sessions = Arc::new(MediaSessionStore::new());
            let namespace = namespace_on(&engine, &sessions).await;

            let offered_sdp = with_engine(namespace, |python, engine| {
                let target = PyTuple::new(python, ["call-22", "tag-a"]).unwrap();
                let kwargs = PyDict::new(python);
                kwargs
                    .set_item("sdp", PyBytes::new(python, NEW_SDP.as_bytes()))
                    .unwrap();
                let value = await_offer(python, engine, target.as_any(), &kwargs).unwrap();
                value.bind(python).extract::<String>().unwrap()
            })
            .await;

            assert_eq!(offered_sdp, ENGINE_SDP);
            let offers = engine.commands("offer");
            assert_eq!(offers.len(), 1, "one offer reaches the engine");
            assert_eq!(offers[0].call_id.as_deref(), Some("call-22"));
            assert_eq!(offers[0].from_tag.as_deref(), Some("tag-a"));
            assert_eq!(offers[0].sdp.as_deref(), Some(NEW_SDP));
            let session = sessions
                .get("call-22")
                .expect("the offer records a session");
            assert_eq!(session.rtpengine_id(), "call-22");
            assert_eq!(session.from_tag, "tag-a");
            assert_eq!(session.to_tag, None);
            assert_eq!(session.profile, DEFAULT_PROFILE);
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn bad_raw_offers_are_refused_before_anything_reaches_the_engine() {
            Python::initialize();
            let engine = TestEngine::start(false).await;
            let sessions = Arc::new(MediaSessionStore::new());
            let namespace = namespace_on(&engine, &sessions).await;

            let refusals = with_engine(namespace, |python, engine| {
                let tuple = PyTuple::new(python, ["call-25", "tag-a"]).unwrap();
                let bare_call_id = PyString::new(python, "call-25");
                let refuse = |target: &Bound<'_, PyAny>, sdp: Bound<'_, PyAny>| {
                    let kwargs = PyDict::new(python);
                    kwargs.set_item("sdp", sdp).unwrap();
                    await_offer(python, engine, target, &kwargs).unwrap_err()
                };
                let text = |value: &str| PyString::new(python, value).into_any();
                vec![
                    // A bare call_id names no from-tag, and the offer needs one.
                    refuse(bare_call_id.as_any(), text(NEW_SDP))
                        .is_instance_of::<pyo3::exceptions::PyTypeError>(python),
                    refuse(tuple.as_any(), text(""))
                        .is_instance_of::<pyo3::exceptions::PyValueError>(python),
                    refuse(tuple.as_any(), text(" \r\n"))
                        .is_instance_of::<pyo3::exceptions::PyValueError>(python),
                    refuse(
                        tuple.as_any(),
                        42i64.into_pyobject(python).unwrap().into_any(),
                    )
                    .is_instance_of::<pyo3::exceptions::PyTypeError>(python),
                ]
            })
            .await;

            assert_eq!(refusals, vec![true; 4]);
            assert!(
                engine.all_commands().is_empty(),
                "nothing may reach the engine"
            );
            assert!(sessions.get("call-25").is_none());
        }

        /// The engine refusing the re-offer (here: it holds no such call)
        /// raises `RuntimeError`, as the message mode does.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_raw_offer_the_engine_refuses_raises_runtime_error() {
            Python::initialize();
            let engine = crate::rtpengine::test_native_engine::NativeTestEngine::start().await;
            let sessions = Arc::new(MediaSessionStore::new());
            sessions.insert(offered("call-24", "call-24", Some("tag-b")));
            let namespace = PyRtpEngine::new(
                engine.backend(),
                Arc::clone(&sessions),
                Arc::new(ProfileRegistry::new()),
            );

            let is_runtime_error = with_engine(namespace, |python, engine| {
                let target = PyTuple::new(python, ["call-24", "tag-b"]).unwrap();
                let kwargs = PyDict::new(python);
                kwargs.set_item("sdp", NEW_SDP).unwrap();
                let error = await_offer(python, engine, target.as_any(), &kwargs).unwrap_err();
                error.is_instance_of::<pyo3::exceptions::PyRuntimeError>(python)
            })
            .await;

            assert!(is_runtime_error);
            let reoffers = engine.commands("reoffer");
            assert_eq!(reoffers.len(), 1);
            assert!(reoffers[0].refused);
        }

        /// The far party re-offers raw and the near party's answer comes back
        /// raw: `reoffer` from the far tag, then `answer` with the tags the
        /// other way round, both on the session's engine call-id, and the
        /// session keeps naming each party as before.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_raw_far_party_reoffer_and_its_raw_answer_drive_one_engine_call() {
            Python::initialize();
            let sessions = Arc::new(MediaSessionStore::new());
            sessions.insert(offered("call-23", "engine-23", Some("tag-b")));
            let (namespace, mut requests) =
                stand_in_namespace(&sessions, Arc::new(ProfileRegistry::new())).await;

            let (offered_sdp, answered_sdp) = with_engine(namespace, |python, engine| {
                let target = PyTuple::new(python, ["call-23", "tag-b"]).unwrap();
                let kwargs = PyDict::new(python);
                kwargs.set_item("sdp", NEW_SDP).unwrap();
                let offered_sdp = await_offer(python, engine, target.as_any(), &kwargs)
                    .unwrap()
                    .bind(python)
                    .extract::<String>()
                    .unwrap();
                let kwargs = PyDict::new(python);
                kwargs.set_item("sdp", OFFER_SDP).unwrap();
                kwargs.set_item("to_tag", "tag-a").unwrap();
                let answered_sdp = await_answer(python, engine, target.as_any(), &kwargs)
                    .unwrap()
                    .bind(python)
                    .extract::<String>()
                    .unwrap();
                (offered_sdp, answered_sdp)
            })
            .await;

            assert_eq!(offered_sdp, ENGINE_SDP);
            assert_eq!(answered_sdp, ENGINE_SDP);
            let sent = sent_commands(&mut requests);
            let names: Vec<_> = sent.iter().map(|body| body["command"].clone()).collect();
            assert_eq!(names, ["reoffer", "answer"], "{sent:?}");
            let (reoffer, answer) = (&sent[0], &sent[1]);
            assert_eq!(reoffer["call_id"], "engine-23");
            assert_eq!(reoffer["from_tag"], "tag-b");
            assert_eq!(reoffer["sdp"], NEW_SDP);
            assert_eq!(answer["call_id"], "engine-23");
            assert_eq!(answer["from_tag"], "tag-b");
            assert_eq!(answer["to_tag"], "tag-a");
            assert_eq!(answer["sdp"], OFFER_SDP);
            let session = sessions.get("call-23").expect("the session");
            assert_eq!(session.from_tag, "tag-a");
            assert_eq!(session.to_tag.as_deref(), Some("tag-b"));
        }
    }
}
