//! The **SIP facade** over the protocol-agnostic core.
//!
//! [`Call`] is a typed handle whose verbs (`answer`/`progress`/`hangup`/`refer`/
//! …) are thin wrappers that send `command("sip", …)` on the underlying core and
//! await the correlated reply. The `StasisStart`→[`Call`] dispatch and the
//! `on_call` handler live here (they are SIP/ARI concepts) on top of the core's
//! generic event stream, so a future `smpp::Session` / `ss7::Dialog` is an
//! additive sibling module over the same core.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard};

use futures_util::future::BoxFuture;
use serde_json::json;
use tokio::sync::{mpsc, Mutex as AsyncMutex};
use tracing::{debug, warn};

use siphon_control_proto::sip::{
    BridgeFailedPayload, ChannelBridgedPayload, ChannelDtmfPayload, ChannelUnbridgedPayload,
    PeerReplacedPayload, PlayFinishedPayload, PlayStartedPayload, ReplaceFailedPayload, SipEvent,
    SipVerb, TransferOutcomePayload, TransferRequestedPayload, WsBridgeEndedPayload,
    WsBridgeStartedPayload, WsTeeEndedPayload, WsTeeStartedPayload,
};
// The `bridge` verb's teardown policy is an argument of this facade, so it is
// re-exported here rather than reached for through the proto crate.
pub use siphon_control_proto::sip::{BridgeJoinMode, BridgeParty, PeerHangupPolicy, PlayRepeat};
use siphon_control_proto::verbs::MODULE_SIP;
use siphon_control_proto::{ChannelSnapshot, EventFrame};

use crate::client::{ClientConfig, ClientEvent, ControlClient};
use crate::error::ControlError;
pub use crate::originate::{
    AorRing, OriginateMedia, OriginateOptions, OriginatePrivacy, OriginatedGroup, SessionRefresher,
    SessionTimer,
};
// `dial`, the recording pair and the stream pair hang their verbs off `Call` from their own
// modules; their argument types are re-exported here so every SIP type is
// reachable under one path.
pub use crate::caller_contact::{CallerContact, ResponseOptions};
pub use crate::dial::{
    DialOffer, DialOnAnswer, DialOptions, DialStrategy, DialTarget, Dialing, Ringback,
    TargetIdentity,
};
pub use crate::recording::{
    RecordChannels, RecordDirection, RecordFormat, RecordOptions, Recording, SourceInput,
    SourceOptions,
};
pub use crate::route_target::RouteTarget;
use crate::server::{ControlServer, ServerConfig};
use crate::session::CommandTransport;
pub use crate::stream::{StreamChannels, StreamDirection, StreamMode, StreamOptions};
pub use crate::transfer::{TransferDial, TransferTarget};

mod app_event;
pub use app_event::{AppEvent, AppEventStream};

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub(crate) fn headers_to_json(headers: &[(String, String)]) -> serde_json::Value {
    let mut object = serde_json::Map::new();
    for (name, value) in headers {
        object.insert(name.clone(), json!(value));
    }
    serde_json::Value::Object(object)
}

// ---------------------------------------------------------------------------
// play() source + options
// ---------------------------------------------------------------------------

/// The audio source for [`Call::play`]: exactly one of a server-side file path,
/// an rtpengine media-DB id, an inline blob, a generated tone, or an HTTP(S)
/// URL the media engine fetches.
///
/// A `Blob` is base64-encoded on the wire (the control rail is JSON text), so the
/// caller passes raw bytes and this handle does the encoding — mirroring the
/// in-process `rtpengine.play_media(file=…|db_id=…|blob=…)` mutual exclusion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlaySource {
    /// A file path readable by the media engine.
    File(String),
    /// An id of a prompt in rtpengine's media DB.
    DbId(u64),
    /// Raw audio bytes played inline (base64-encoded on the wire).
    Blob(Vec<u8>),
    /// A tone the media engine generates: a preset name (`"ringback_eu"`) or a
    /// cadence (`"425/1000,0/4000*inf"`).
    Tone(String),
    /// An `http://` or `https://` URL the media engine fetches and plays.
    Url(String),
}

impl PlaySource {
    /// Play a server-side file by path.
    pub fn file(path: impl Into<String>) -> Self {
        Self::File(path.into())
    }

    /// Play a prompt by its rtpengine media-DB id.
    pub fn db_id(id: u64) -> Self {
        Self::DbId(id)
    }

    /// Play raw audio bytes inline (base64-encoded on the wire).
    pub fn blob(bytes: impl Into<Vec<u8>>) -> Self {
        Self::Blob(bytes.into())
    }

    /// Play a tone the media engine generates, by preset name or cadence.
    pub fn tone(tone: impl Into<String>) -> Self {
        Self::Tone(tone.into())
    }

    /// Play what an `http://` or `https://` URL serves.
    pub fn url(url: impl Into<String>) -> Self {
        Self::Url(url.into())
    }

    /// Insert the one source arg into a play args map.
    fn insert_into(&self, args: &mut serde_json::Map<String, serde_json::Value>) {
        match self {
            PlaySource::File(path) => {
                args.insert("file".to_string(), json!(path));
            }
            PlaySource::DbId(id) => {
                args.insert("db_id".to_string(), json!(id));
            }
            PlaySource::Blob(bytes) => {
                use base64::Engine as _;
                let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
                args.insert("blob".to_string(), json!(encoded));
            }
            PlaySource::Tone(tone) => {
                args.insert("tone".to_string(), json!(tone));
            }
            PlaySource::Url(url) => {
                args.insert("url".to_string(), json!(url));
            }
        }
    }
}

/// Optional shaping for [`Call::play`] (all default to the engine's behaviour).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlayOptions {
    /// How many times to play in total (`None` → once), or
    /// [`PlayRepeat::Forever`] to play until stopped — music on hold. A count
    /// converts with `.into()`.
    pub repeat: Option<PlayRepeat>,
    /// Start playback at this offset into the source, in milliseconds.
    pub start_ms: Option<u64>,
    /// Cap playback to this duration, in milliseconds.
    pub duration_ms: Option<u64>,
    /// Play louder (positive) or quieter (negative) by this many decibels.
    pub gain_decibels: Option<i32>,
    /// Scope the prompt to one peer of an MPTY bridge (its To-tag).
    pub to_tag: Option<String>,
    /// The party that hears it (the offerer when unset): the parked party of
    /// a takeover. Toward the party a bot holds it is `invalid_state`.
    pub party: Option<BridgeParty>,
}

impl PlayOptions {
    fn insert_into(&self, args: &mut serde_json::Map<String, serde_json::Value>) {
        crate::stream::insert_party(args, self.party);
        if let Some(repeat) = self.repeat {
            args.insert("repeat".to_string(), json!(repeat));
        }
        if let Some(start_ms) = self.start_ms {
            args.insert("start_ms".to_string(), json!(start_ms));
        }
        if let Some(duration_ms) = self.duration_ms {
            args.insert("duration_ms".to_string(), json!(duration_ms));
        }
        if let Some(gain_decibels) = self.gain_decibels {
            args.insert("gain_decibels".to_string(), json!(gain_decibels));
        }
        if let Some(to_tag) = &self.to_tag {
            args.insert("to_tag".to_string(), json!(to_tag));
        }
    }
}

/// Optional shaping for [`Call::dtmf`] (all default to the engine's behaviour).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DtmfOptions {
    /// Per-digit tone duration, in milliseconds.
    pub duration_ms: Option<u64>,
    /// Tone volume in dBm0 (negative).
    pub volume_dbm0: Option<i64>,
    /// Inter-digit pause, in milliseconds.
    pub pause_ms: Option<u64>,
    /// Scope the tones to one peer of an MPTY bridge (its To-tag).
    pub to_tag: Option<String>,
    /// The party that hears them, as [`PlayOptions::party`].
    pub party: Option<BridgeParty>,
}

impl DtmfOptions {
    fn insert_into(&self, args: &mut serde_json::Map<String, serde_json::Value>) {
        crate::stream::insert_party(args, self.party);
        if let Some(duration_ms) = self.duration_ms {
            args.insert("duration_ms".to_string(), json!(duration_ms));
        }
        if let Some(volume_dbm0) = self.volume_dbm0 {
            args.insert("volume_dbm0".to_string(), json!(volume_dbm0));
        }
        if let Some(pause_ms) = self.pause_ms {
            args.insert("pause_ms".to_string(), json!(pause_ms));
        }
        if let Some(to_tag) = &self.to_tag {
            args.insert("to_tag".to_string(), json!(to_tag));
        }
    }
}

// ---------------------------------------------------------------------------
// Call handle
// ---------------------------------------------------------------------------

/// One event delivered to a call's stream (`ChannelStateChange`,
/// `ChannelHangupRequest`, `StasisEnd`, …).
#[derive(Debug, Clone)]
pub struct CallEvent {
    /// The parsed event kind.
    pub kind: SipEvent,
    /// The event-specific payload.
    pub payload: serde_json::Value,
    /// The raw frame (for fields not surfaced above).
    pub frame: EventFrame,
}

impl CallEvent {
    fn from_frame(frame: EventFrame) -> Self {
        Self {
            kind: frame.sip_kind(),
            payload: frame.payload.clone(),
            frame,
        }
    }

    /// The typed [`ChannelDtmfPayload`] when this is a
    /// [`SipEvent::ChannelDtmfReceived`] event, else `None`.
    pub fn dtmf(&self) -> Option<ChannelDtmfPayload> {
        if self.kind != SipEvent::ChannelDtmfReceived {
            return None;
        }
        serde_json::from_value(self.payload.clone()).ok()
    }

    /// The typed [`PlayStartedPayload`] when this is a [`SipEvent::PlayStarted`]
    /// event, else `None`.
    ///
    /// This is where a playback's start lives on the event stream. Its `play_id`
    /// is the same handle the `play` command reply carried, so a watchdog or a
    /// gain ramp driven off events correlates the two without a side table.
    pub fn play_started(&self) -> Option<PlayStartedPayload> {
        if self.kind != SipEvent::PlayStarted {
            return None;
        }
        serde_json::from_value(self.payload.clone()).ok()
    }

    /// The typed [`TransferRequestedPayload`] when this is a
    /// [`SipEvent::TransferRequested`] event, else `None`.
    pub fn transfer_requested(&self) -> Option<TransferRequestedPayload> {
        if self.kind != SipEvent::TransferRequested {
            return None;
        }
        serde_json::from_value(self.payload.clone()).ok()
    }

    /// The typed [`TransferOutcomePayload`] when this is a verdict on a transfer
    /// this app asked for ([`SipEvent::TransferProgress`],
    /// [`SipEvent::TransferCompleted`] or [`SipEvent::TransferFailed`]), else
    /// `None`.
    ///
    /// This — not the `refer` call's return value — is where a transfer's
    /// outcome lives: [`Call::refer`] resolves as soon as siphon has sent the
    /// REFER, because RFC 3515 §2.4.4 delivers the outcome afterwards on the
    /// implicit subscription.
    pub fn transfer_outcome(&self) -> Option<TransferOutcomePayload> {
        if !matches!(
            self.kind,
            SipEvent::TransferProgress | SipEvent::TransferCompleted | SipEvent::TransferFailed
        ) {
            return None;
        }
        serde_json::from_value(self.payload.clone()).ok()
    }

    /// Whether this event ends a transfer this app asked for — exactly one such
    /// event arrives per `refer`, so this is the signal to stop waiting.
    pub fn is_transfer_final(&self) -> bool {
        matches!(
            self.kind,
            SipEvent::TransferCompleted | SipEvent::TransferFailed
        )
    }

    /// The typed [`ChannelBridgedPayload`] when this is a
    /// [`SipEvent::ChannelBridged`] event, else `None`.
    ///
    /// This — not the `bridge` call's return value — is where a bridge's outcome
    /// lives: [`Call::bridge`] resolves once the first re-INVITE is on the wire,
    /// and the audio does not meet until both have been answered.
    pub fn channel_bridged(&self) -> Option<ChannelBridgedPayload> {
        if self.kind != SipEvent::ChannelBridged {
            return None;
        }
        serde_json::from_value(self.payload.clone()).ok()
    }

    /// The typed [`BridgeFailedPayload`] when this is a
    /// [`SipEvent::BridgeFailed`] event, else `None`. Both legs are left exactly
    /// as they were — the app still owns them.
    pub fn bridge_failed(&self) -> Option<BridgeFailedPayload> {
        if self.kind != SipEvent::BridgeFailed {
            return None;
        }
        serde_json::from_value(self.payload.clone()).ok()
    }

    /// The typed [`ChannelUnbridgedPayload`] when this is a
    /// [`SipEvent::ChannelUnbridged`] event, else `None`. Both legs stay
    /// answered, owned and held.
    pub fn channel_unbridged(&self) -> Option<ChannelUnbridgedPayload> {
        if self.kind != SipEvent::ChannelUnbridged {
            return None;
        }
        serde_json::from_value(self.payload.clone()).ok()
    }

    /// Whether this event ends a bridge this app asked for — exactly one such
    /// event arrives per `bridge`, so this is the signal to stop waiting.
    pub fn is_bridge_final(&self) -> bool {
        matches!(self.kind, SipEvent::ChannelBridged | SipEvent::BridgeFailed)
    }

    /// The typed [`PeerReplacedPayload`] when this is a
    /// [`SipEvent::PeerReplaced`] event, else `None`.
    ///
    /// This — not the `replace_peer` reply — is when the call changed shape.
    pub fn peer_replaced(&self) -> Option<PeerReplacedPayload> {
        if self.kind != SipEvent::PeerReplaced {
            return None;
        }
        serde_json::from_value(self.payload.clone()).ok()
    }

    /// The typed [`ReplaceFailedPayload`] when this is a
    /// [`SipEvent::ReplaceFailed`] event, else `None`.
    ///
    /// Check `call_kept`: normally the original call is intact and still has
    /// both parties, so another target can be tried on the same channel.
    pub fn replace_failed(&self) -> Option<ReplaceFailedPayload> {
        if self.kind != SipEvent::ReplaceFailed {
            return None;
        }
        serde_json::from_value(self.payload.clone()).ok()
    }

    /// Whether this event ends a replacement this app asked for — exactly one
    /// such event arrives per `replace_peer`, so this is the signal to stop
    /// waiting.
    pub fn is_replace_final(&self) -> bool {
        matches!(self.kind, SipEvent::PeerReplaced | SipEvent::ReplaceFailed)
    }

    /// The typed [`PlayFinishedPayload`] when this is a
    /// [`SipEvent::PlayFinished`] event, else `None`.
    ///
    /// This — not the accept's estimated duration — is when the prompt is over.
    /// Check `completed`: a stop, a supersede or an error ends the playback
    /// without it having been heard in full.
    pub fn play_finished(&self) -> Option<PlayFinishedPayload> {
        if self.kind != SipEvent::PlayFinished {
            return None;
        }
        serde_json::from_value(self.payload.clone()).ok()
    }

    /// The typed [`WsTeeStartedPayload`] when this is a
    /// [`SipEvent::WsTeeStarted`] event, else `None`. Carries the negotiated
    /// wire shape, so a consumer decodes the socket's binary frames without
    /// guessing.
    pub fn ws_tee_started(&self) -> Option<WsTeeStartedPayload> {
        if self.kind != SipEvent::WsTeeStarted {
            return None;
        }
        serde_json::from_value(self.payload.clone()).ok()
    }

    /// The typed [`WsTeeEndedPayload`] when this is a [`SipEvent::WsTeeEnded`]
    /// event, else `None`. Exactly one arrives per `WsTeeStarted`, including
    /// when the *server* ends it.
    pub fn ws_tee_ended(&self) -> Option<WsTeeEndedPayload> {
        if self.kind != SipEvent::WsTeeEnded {
            return None;
        }
        serde_json::from_value(self.payload.clone()).ok()
    }

    /// The typed [`WsBridgeStartedPayload`] when this is a
    /// [`SipEvent::WsBridgeStarted`] event, else `None`. Unlike a tee, this
    /// means the WebSocket server *is* the leg's far side.
    pub fn ws_bridge_started(&self) -> Option<WsBridgeStartedPayload> {
        if self.kind != SipEvent::WsBridgeStarted {
            return None;
        }
        serde_json::from_value(self.payload.clone()).ok()
    }

    /// The typed [`WsBridgeEndedPayload`] when this is a
    /// [`SipEvent::WsBridgeEnded`] event, else `None`. A re-point arrives as an
    /// ended (reason `detached`) followed by a fresh started.
    pub fn ws_bridge_ended(&self) -> Option<WsBridgeEndedPayload> {
        if self.kind != SipEvent::WsBridgeEnded {
            return None;
        }
        serde_json::from_value(self.payload.clone()).ok()
    }

    /// Whether a WebSocket stream this app started ended for a reason it did
    /// not ask for.
    ///
    /// True for a tee whose audio stopped reaching the consumer mid-call, and
    /// for a bridge — where it is graver, because a bridge is the call's media
    /// path, so both parties are now up and hearing nothing. `detached` and
    /// `call_ended` are the only orderly ends of either. A split is the same
    /// as a bridge: `detached` and `call_deleted` are its only orderly ends,
    /// and after any other the parties stay isolated until it is detached.
    pub fn is_unexpected_stream_end(&self) -> bool {
        match self.kind {
            SipEvent::WsTeeEnded => self.ws_tee_ended().is_some_and(|end| end.unexpected),
            SipEvent::WsBridgeEnded => self.ws_bridge_ended().is_some_and(|end| end.unexpected),
            // A split that ended for any reason but a detach or the call
            // going leaves both parties up and isolated from each other.
            SipEvent::WsSplitEnded => self.ws_split_ended().is_some_and(|end| end.isolated),
            _ => false,
        }
    }
}

struct CallInner {
    commander: Arc<dyn CommandTransport>,
    channel_id: String,
    call_id: Option<String>,
    sip_call_id: Option<String>,
    app: Option<String>,
    payload: serde_json::Value,
    reattached: bool,
    events: AsyncMutex<mpsc::UnboundedReceiver<CallEvent>>,
}

/// A handed-over SIP call. Cheap to clone (shares one connection + event stream).
#[derive(Clone)]
pub struct Call {
    inner: Arc<CallInner>,
}

impl Call {
    pub(crate) fn from_event(
        commander: Arc<dyn CommandTransport>,
        frame: &EventFrame,
        events: mpsc::UnboundedReceiver<CallEvent>,
        reattached: bool,
    ) -> Self {
        Self {
            inner: Arc::new(CallInner {
                commander,
                channel_id: frame.channel.clone().unwrap_or_default(),
                call_id: frame.call_id.clone(),
                sip_call_id: frame.sip_call_id.clone(),
                app: frame.app.clone(),
                payload: frame.payload.clone(),
                reattached,
                events: AsyncMutex::new(events),
            }),
        }
    }

    fn from_snapshot(
        commander: Arc<dyn CommandTransport>,
        snapshot: ChannelSnapshot,
        events: mpsc::UnboundedReceiver<CallEvent>,
    ) -> Self {
        let payload = serde_json::to_value(&snapshot).unwrap_or(serde_json::Value::Null);
        Self {
            inner: Arc::new(CallInner {
                commander,
                channel_id: snapshot.channel,
                call_id: Some(snapshot.call_id),
                sip_call_id: Some(snapshot.sip_call_id),
                app: None,
                payload,
                reattached: true,
                events: AsyncMutex::new(events),
            }),
        }
    }

    // --- identity / context ------------------------------------------------

    /// The leg-scoped channel id — the address for every verb on this call.
    pub fn channel_id(&self) -> &str {
        &self.inner.channel_id
    }

    /// The internal `CallActor` id (the grouping key across legs), if known.
    pub fn call_id(&self) -> Option<&str> {
        self.inner.call_id.as_deref()
    }

    /// The per-leg SIP `Call-ID` — byte-identical to the CDR / HEP join key.
    pub fn sip_call_id(&self) -> Option<&str> {
        self.inner.sip_call_id.as_deref()
    }

    /// The application this call was handed to.
    pub fn app(&self) -> Option<&str> {
        self.inner.app.as_deref()
    }

    /// The `StasisStart` payload (full SIP context) — or the `resync` snapshot
    /// when [`Call::is_reattached`] is true, or the `originate` reply for a call
    /// this client placed.
    pub fn payload(&self) -> &serde_json::Value {
        &self.inner.payload
    }

    /// True when this call came from a `resync` re-attach after a reconnect.
    pub fn is_reattached(&self) -> bool {
        self.inner.reattached
    }

    fn target(&self) -> serde_json::Value {
        json!({ "channel": self.inner.channel_id })
    }

    pub(crate) async fn sip(
        &self,
        verb: SipVerb,
        args: serde_json::Value,
    ) -> Result<serde_json::Value, ControlError> {
        self.inner
            .commander
            .command(
                Some(MODULE_SIP.to_string()),
                verb.as_str().to_string(),
                self.target(),
                args,
            )
            .await
    }

    // --- SIP verbs ---------------------------------------------------------

    /// Send a UAS 2xx (default `200 OK`) to the parked A-leg.
    pub async fn answer(&self) -> Result<(), ControlError> {
        self.sip(SipVerb::Answer, json!({})).await.map(drop)
    }

    /// Send a UAS 2xx with an explicit code / reason / body.
    pub async fn answer_with(
        &self,
        code: u16,
        reason: Option<&str>,
        body: Option<&str>,
        content_type: Option<&str>,
    ) -> Result<(), ControlError> {
        self.sip(
            SipVerb::Answer,
            response_args(code, reason, body, content_type),
        )
        .await
        .map(drop)
    }

    /// Answer the parked A-leg **and** anchor its media to the media engine in
    /// one act — the verb form of the routing script's
    /// `call.handover(answer=True, profile=…, ws_uri=…)`.
    ///
    /// This is how an application that accepted an **un-answered** handover
    /// connects the call. It can already hold the call open for as long as its
    /// own policy says with [`Call::ring`]; what it could not do is connect the
    /// caller to anything, because a plain [`Call::answer`] sends a 2xx and
    /// anchors nothing. Answering first and attaching a stream afterwards is not
    /// the same thing: `received_from`, echo cancellation and the VAD engine are
    /// properties of the answer, not of a bridge attached after it.
    ///
    /// `profile` names a media profile (default `voice_ai`) and `ws_uri`
    /// overrides that profile's WebSocket bridge URI for this call, with
    /// `{call_id}` / `{from_tag}` / `{from_user}` / `{to_user}` templating.
    /// `{call_id}` is the call's SIP Call-ID (its `sip_call_id`), not the
    /// control-plane `call_id`.
    ///
    /// Synthesizing the RFC 3264 answer against the media engine is a
    /// siphon-rtp capability, so on rtpengine / rtpproxy this answers
    /// `unavailable` and says so rather than sending a 200 with nothing behind
    /// it. On any media failure the 2xx is never sent and the call stays parked
    /// — retry with another profile, or reject it.
    pub async fn answer_anchored(
        &self,
        profile: Option<&str>,
        ws_uri: Option<&str>,
    ) -> Result<(), ControlError> {
        // `anchor` explicitly, rather than inferring it from `profile` being
        // present: with neither argument this still has to mean "answer through
        // the media engine on its default profile", and an empty arg object
        // would otherwise be indistinguishable from a plain `answer`.
        let mut args = json!({ "anchor": true });
        if let Some(profile) = profile {
            args["profile"] = json!(profile);
        }
        if let Some(ws_uri) = ws_uri {
            args["ws_uri"] = json!(ws_uri);
        }
        self.sip(SipVerb::Answer, args).await.map(drop)
    }

    /// [`Call::answer_anchored`] with `media_flags` merged over the profile's
    /// answer half for this call only: the bot that needs echo cancellation
    /// off, while every other call on the profile keeps it. An unknown key or
    /// a value the engine would refuse is `bad_request` naming the field, and
    /// the call stays parked.
    pub async fn answer_anchored_with_flags(
        &self,
        profile: Option<&str>,
        ws_uri: Option<&str>,
        media_flags: &siphon_control_proto::media_flags::MediaFlags,
    ) -> Result<(), ControlError> {
        let mut args = json!({ "anchor": true, "media_flags": media_flags.to_json() });
        if let Some(profile) = profile {
            args["profile"] = json!(profile);
        }
        if let Some(ws_uri) = ws_uri {
            args["ws_uri"] = json!(ws_uri);
        }
        self.sip(SipVerb::Answer, args).await.map(drop)
    }

    /// Send `180 Ringing`: alerting only, no early media.
    ///
    /// RFC 3261 §13.2.1 makes the 180 the "callee is being alerted" signal, and
    /// RFC 3960 §3.1 puts early media on a response that carries SDP — two
    /// different acts, so two verbs. Ring for as long as your own policy says,
    /// then [`Call::answer`]; open an early-media path with [`Call::progress`].
    pub async fn ring(&self) -> Result<(), ControlError> {
        self.sip(SipVerb::Ring, json!({})).await.map(drop)
    }

    /// [`Call::ring`] with an explicit reason phrase.
    pub async fn ring_with_reason(&self, reason: &str) -> Result<(), ControlError> {
        self.sip(SipVerb::Ring, json!({ "reason": reason }))
            .await
            .map(drop)
    }

    /// Send a UAS 1xx, optionally opening an early-media path (default
    /// `183 Session Progress`). For plain alerting use [`Call::ring`].
    pub async fn progress(&self) -> Result<(), ControlError> {
        self.sip(SipVerb::Progress, json!({})).await.map(drop)
    }

    /// Send a UAS 1xx with an explicit code / reason / body.
    pub async fn progress_with(
        &self,
        code: u16,
        reason: Option<&str>,
        body: Option<&str>,
        content_type: Option<&str>,
    ) -> Result<(), ControlError> {
        self.sip(
            SipVerb::Progress,
            response_args(code, reason, body, content_type),
        )
        .await
        .map(drop)
    }

    /// Send a final non-2xx and tear the call down.
    pub async fn reject(&self, code: u16, reason: Option<&str>) -> Result<(), ControlError> {
        let mut args = json!({ "code": code });
        if let Some(reason) = reason {
            args["reason"] = json!(reason);
        }
        self.sip(SipVerb::Reject, args).await.map(drop)
    }

    /// Accept a recording session (a channel whose `StasisStart` has `kind:
    /// "siprec"`): siphon answers the recording client and records each stream
    /// as `recording` says. Refuse one with [`reject`](Self::reject).
    pub async fn accept_recording(&self, recording: &RecordingAccept) -> Result<(), ControlError> {
        let mut args = json!({});
        if let Some(profile) = &recording.profile {
            args["profile"] = json!(profile);
        }
        if let Some(format) = recording.format {
            args["format"] = json!(format.as_str());
        }
        if let Some(bitrate_bps) = recording.bitrate_bps {
            args["bitrate_bps"] = json!(bitrate_bps);
        }
        if let Some(channels) = recording.channels {
            args["channels"] = json!(channels.as_str());
        }
        if let Some(path) = &recording.path {
            args["path"] = json!(path);
        }
        self.sip(SipVerb::Accept, args).await.map(drop)
    }

    /// Hang up: BYE an answered call, or reject an unanswered one.
    pub async fn hangup(&self) -> Result<(), ControlError> {
        self.sip(SipVerb::Hangup, json!({})).await.map(drop)
    }

    /// Hang up with a `Reason` header value.
    pub async fn hangup_with_reason(&self, reason: &str) -> Result<(), ControlError> {
        self.sip(SipVerb::Hangup, json!({ "reason": reason }))
            .await
            .map(drop)
    }

    /// Send an in-dialog REFER on the A-leg (blind transfer).
    ///
    /// Resolves as soon as siphon has sent the REFER — `Ok(())` means *sent*,
    /// not *transferred*. RFC 3515 §2.4.4 delivers the outcome afterwards on the
    /// implicit subscription, so read it off the event stream: zero or more
    /// `TransferProgress`, then exactly one `TransferCompleted` /
    /// `TransferFailed`. [`CallEvent::transfer_outcome`] decodes them and
    /// [`CallEvent::is_transfer_final`] says when to stop waiting.
    pub async fn refer(&self, to: &str) -> Result<(), ControlError> {
        self.sip(SipVerb::Refer, json!({ "to": to }))
            .await
            .map(drop)
    }

    /// Blind-transfer alias for [`Call::refer`].
    pub async fn transfer(&self, to: &str) -> Result<(), ControlError> {
        self.refer(to).await
    }

    /// Attended transfer — REFER with a `Replaces` triple (RFC 3891).
    pub async fn refer_replaces(
        &self,
        to: &str,
        call_id: &str,
        from_tag: &str,
        to_tag: &str,
        early_only: bool,
    ) -> Result<(), ControlError> {
        let args = json!({
            "to": to,
            "replaces": { "call_id": call_id, "from_tag": from_tag, "to_tag": to_tag, "early_only": early_only }
        });
        self.sip(SipVerb::Refer, args).await.map(drop)
    }

    /// Accept a *pending inbound* REFER (surfaced as a
    /// [`SipEvent::TransferRequested`] event) and run the transfer.
    ///
    /// `target` overrides the Refer-To URI (default: the event's target),
    /// `next_hop` steers egress without changing the URI shape, and `mode`
    /// (`"terminate"` / `"transparent"`) overrides `b2bua.default_refer_mode`.
    /// No pending REFER (already decided, timed out, or the call is gone) →
    /// [`ControlError`] with `code == "not_found"`.
    ///
    /// `profile` names the media profile for the pairing the transfer creates,
    /// and is **required when the call is anchored with a direction-bound
    /// profile** — one whose offer and answer halves describe different sides,
    /// such as `srtp_to_rtp` at an SRTP edge. A transfer moves the party that
    /// half was written for out of the call, so inheriting the profile
    /// re-offers *that party's* transport to whoever remains: SRTP toward a
    /// plain-RTP carrier, which answers `m=audio 0`. The call connects and
    /// carries no audio in either direction. Pass the profile for the pair that
    /// remains (commonly `"rtp_passthrough"`); `None` inherits, which is correct
    /// only for a symmetric profile.
    pub async fn accept_refer(
        &self,
        target: Option<&str>,
        next_hop: Option<&str>,
        mode: Option<&str>,
        profile: Option<&str>,
    ) -> Result<(), ControlError> {
        let mut args = serde_json::Map::new();
        if let Some(target) = target {
            args.insert("target".to_string(), json!(target));
        }
        if let Some(next_hop) = next_hop {
            args.insert("next_hop".to_string(), json!(next_hop));
        }
        if let Some(mode) = mode {
            args.insert("mode".to_string(), json!(mode));
        }
        if let Some(profile) = profile {
            args.insert("profile".to_string(), json!(profile));
        }
        self.sip(SipVerb::AcceptRefer, serde_json::Value::Object(args))
            .await
            .map(drop)
    }

    /// Reject a *pending inbound* REFER with a final non-2xx (default
    /// `603 Decline`). No pending REFER → `code == "not_found"`.
    pub async fn reject_refer(&self, code: u16, reason: Option<&str>) -> Result<(), ControlError> {
        let mut args = json!({ "code": code });
        if let Some(reason) = reason {
            args["reason"] = json!(reason);
        }
        self.sip(SipVerb::RejectRefer, args).await.map(drop)
    }

    /// Join this call to another leg the app owns, so the two parties hear each
    /// other.
    ///
    /// **This call is the anchor.** It keeps its media session — its ports and
    /// everything attached to them; the `with` channel's own media session is
    /// deleted and it becomes the second party on this one's. So bridge *into*
    /// the leg whose media you want to keep (the one being recorded, teed, or
    /// carrying the prompt).
    ///
    /// Both legs must already be answered. `on_peer_hangup` says what happens to
    /// the survivor when its partner hangs up: [`PeerHangupPolicy::Hangup`] (the
    /// default when `None`) tears it down too, [`PeerHangupPolicy::Hold`] keeps
    /// it up, held and still owned so it can be bridged to somebody else.
    ///
    /// Resolves as soon as the media has been re-pointed and the first re-INVITE
    /// is on the wire — that is *offered*, not *bridged*. A bridge is two
    /// RFC 3261 §14 re-INVITEs across two dialogs, so the outcome arrives on the
    /// event stream instead: exactly one `ChannelBridged` / `BridgeFailed`, on
    /// **both** channels. [`CallEvent::channel_bridged`] /
    /// [`CallEvent::bridge_failed`] decode them.
    ///
    /// The returned value is the reply `result`
    /// (`{channel, with, call_id, peer_call_id, anchored, on_peer_hangup,
    /// state: "bridging"}`). Typed refusals, each of which a caller can act on
    /// differently: `not_found` (no such leg), `invalid_state` (a leg has not
    /// answered, is already bridged, has a re-INVITE outstanding, or carries no
    /// media description), `bad_request` (the same leg named twice, or a bad
    /// `on_peer_hangup`), `forbidden` (the `with` channel belongs to another
    /// app), `unsupported_verb` (the media backend cannot express it).
    pub async fn bridge(
        &self,
        with: &str,
        on_peer_hangup: Option<PeerHangupPolicy>,
    ) -> Result<serde_json::Value, ControlError> {
        let mut args = json!({ "with": with });
        if let Some(policy) = on_peer_hangup {
            args["on_peer_hangup"] = json!(policy.as_str());
        }
        self.sip(SipVerb::Bridge, args).await
    }

    /// Break this call's bridge.
    ///
    /// Both legs stay answered, owned and held — re-offered `a=sendonly`
    /// (RFC 3264 §8.4, which RFC 6337 §3.1 prefers to `c=0.0.0.0`). Neither is
    /// hung up: that would be indistinguishable from two hangups and would take
    /// away the calls the app still owns. A later [`Call::bridge`] re-offers
    /// `sendrecv`.
    ///
    /// `reason` is free text carried on the `ChannelUnbridged` event both
    /// channels receive (`None` → `"unbridged"`). The returned value is the
    /// reply `result` (`{channel, with, reason, state: "unbridged"}`), where
    /// `with` is the channel id of the leg that was on the other side. A call
    /// that is not bridged resolves to `invalid_state`.
    pub async fn unbridge(&self, reason: Option<&str>) -> Result<serde_json::Value, ControlError> {
        let mut args = json!({});
        if let Some(reason) = reason {
            args["reason"] = json!(reason);
        }
        self.sip(SipVerb::Unbridge, args).await
    }

    /// Replace one leg of this answered call with a freshly dialed target,
    /// with no REFER involved.
    ///
    /// The transfer siphon already runs for a REFER it terminates, reachable
    /// because *this app* decided: an IVR that has worked out where the caller
    /// should go, a controller handing a call from an AI to a human, a
    /// supervisor take-over. siphon dials `target` as a new leg on the same
    /// call, re-anchors the surviving party's media onto it, and once the
    /// target answers promotes it into the surviving pair and BYEs the leg it
    /// replaced.
    ///
    /// **The replaced leg stays up while the target rings**, so the surviving
    /// party hears ringback rather than silence, and a target that refuses or
    /// never answers leaves the call exactly as it was.
    ///
    /// `replace_a_leg` picks the direction: `None`/`false` replaces the callee
    /// and keeps the caller, `true` does the reverse. `profile` names the media
    /// profile for the pair this creates — required when the call is anchored
    /// with a direction-bound one, whose answer half describes the party that
    /// is leaving. `timeout` bounds the ring in seconds (`0` = no ring policy,
    /// only siphon's guard against a target that answers nothing).
    ///
    /// Returns as soon as the INVITE is on the wire — the reply is
    /// `{channel, replacement: "dialing", target}` and says nothing about the
    /// target. Wait for [`SipEvent::PeerReplaced`] or
    /// [`SipEvent::ReplaceFailed`] for the outcome; acting on the reply alone
    /// would tear down a call whose replacement is still ringing.
    ///
    /// Refusals are typed: `not_found` (no such call), `invalid_state` (not
    /// answered, no peer leg, or a replacement already in flight — all worth
    /// retrying later), `bad_request` (the target will not parse or route).
    pub async fn replace_peer(
        &self,
        target: &str,
        next_hop: Option<&str>,
        replace_a_leg: Option<bool>,
        profile: Option<&str>,
        timeout: Option<u32>,
    ) -> Result<serde_json::Value, ControlError> {
        let mut args = json!({ "target": target });
        if let Some(next_hop) = next_hop {
            args["next_hop"] = json!(next_hop);
        }
        if let Some(replace_a_leg) = replace_a_leg {
            args["replace_a_leg"] = json!(replace_a_leg);
        }
        if let Some(profile) = profile {
            args["profile"] = json!(profile);
        }
        if let Some(timeout) = timeout {
            args["timeout"] = json!(timeout);
        }
        self.sip(SipVerb::ReplacePeer, args).await
    }

    /// Un-park this controlled call and dial the B-leg via siphon's LCR
    /// sequential-failover engine, returning control to siphon.
    ///
    /// `targets` is a non-empty ordered list of carriers tried cheapest-first: a
    /// bare URI ([`RouteTarget::uri`] / a `&str`) or a [`RouteTarget`] carrying
    /// `next_hop` / `headers` / `timeout_secs` / `reroute_after_progress`
    /// overrides. `strategy` defaults to
    /// `"sequential"` when `None` (the server's default; v1 supports only
    /// `sequential`/`single` — anything else resolves to
    /// [`ControlError::is_unsupported_verb`]). `headers` is applied to every
    /// attempt's B-leg INVITE.
    ///
    /// On success siphon owns the call thereafter and the control app is
    /// released; the returned value is the reply `result`
    /// (`{channel, state: "routing", targets: N}`). An empty / invalid `targets`
    /// list resolves to a `bad_request` error, and a call that is already gone to
    /// `not_found`.
    pub async fn route(
        &self,
        targets: Vec<RouteTarget>,
        strategy: Option<&str>,
        headers: Vec<(String, String)>,
    ) -> Result<serde_json::Value, ControlError> {
        let args = crate::caller_contact::route_args(
            &targets,
            strategy,
            &headers,
            &crate::caller_contact::CallerContact::default(),
        );
        self.sip(SipVerb::Route, args).await
    }

    /// Set a header on the stored A-leg INVITE.
    pub async fn set_header(&self, name: &str, value: &str) -> Result<(), ControlError> {
        self.sip(SipVerb::SetHeader, json!({ "name": name, "value": value }))
            .await
            .map(drop)
    }

    /// Read a header from the stored A-leg INVITE (`None` when absent).
    pub async fn get_header(&self, name: &str) -> Result<Option<String>, ControlError> {
        let result = self
            .sip(SipVerb::GetHeader, json!({ "name": name }))
            .await?;
        Ok(string_value(&result))
    }

    /// Remove a header from the stored A-leg INVITE.
    pub async fn remove_header(&self, name: &str) -> Result<(), ControlError> {
        self.sip(SipVerb::RemoveHeader, json!({ "name": name }))
            .await
            .map(drop)
    }

    // --- per-call variables (substrate verbs, no module) -------------------

    /// Set a per-call variable (survives a reconnect via `resync`).
    pub async fn set_var(&self, key: &str, value: &str) -> Result<(), ControlError> {
        self.inner
            .commander
            .command(
                None,
                "set_var".to_string(),
                self.target(),
                json!({ "key": key, "value": value }),
            )
            .await
            .map(drop)
    }

    /// Read a per-call variable (`None` when unset).
    pub async fn get_var(&self, key: &str) -> Result<Option<String>, ControlError> {
        let result = self
            .inner
            .commander
            .command(
                None,
                "get_var".to_string(),
                self.target(),
                json!({ "key": key }),
            )
            .await?;
        Ok(string_value(&result))
    }

    // --- media -------------------------------------------------------------

    /// Play an announcement on the A-leg media (fire-and-forget).
    ///
    /// `source` is one of [`PlaySource::file`] / [`PlaySource::db_id`] /
    /// [`PlaySource::blob`] (a blob is base64-encoded on the wire) /
    /// [`PlaySource::tone`] / [`PlaySource::url`]; `options`
    /// carries the optional `repeat` / `start_ms` / `duration_ms` / `to_tag`
    /// shaping. Resolves once the media backend *accepts* the command; the far-end
    /// playback outcome is not the reply. A call with no anchored media session →
    /// [`ControlError`] with `code == "not_found"`.
    pub async fn play(&self, source: PlaySource, options: PlayOptions) -> Result<(), ControlError> {
        let mut args = serde_json::Map::new();
        source.insert_into(&mut args);
        options.insert_into(&mut args);
        self.sip(SipVerb::Play, serde_json::Value::Object(args))
            .await
            .map(drop)
    }

    /// Convenience for [`Call::play`] of a server-side file with default options.
    pub async fn play_file(&self, file: &str) -> Result<(), ControlError> {
        self.play(PlaySource::file(file), PlayOptions::default())
            .await
    }

    /// Stop the announcement currently playing on the A-leg media.
    pub async fn stop(&self) -> Result<(), ControlError> {
        self.sip(SipVerb::Stop, json!({})).await.map(drop)
    }

    /// Inject DTMF digits toward the A-leg (fire-and-forget). `options` carries
    /// the optional `duration_ms` / `volume_dbm0` / `pause_ms` / `to_tag` shaping.
    pub async fn dtmf(&self, digits: &str, options: DtmfOptions) -> Result<(), ControlError> {
        let mut args = serde_json::Map::new();
        args.insert("digits".to_string(), json!(digits));
        options.insert_into(&mut args);
        self.sip(SipVerb::Dtmf, serde_json::Value::Object(args))
            .await
            .map(drop)
    }

    /// Silence the call's media in both directions on the media engine.
    ///
    /// A media gate, not a SIP hold: nothing is sent on either dialog, so no
    /// phone shows a held call. Refused `invalid_state` on a call the engine
    /// only relays; to hold one party of a bridge, use [`Call::unbridge`].
    pub async fn hold(&self) -> Result<(), ControlError> {
        self.sip(SipVerb::Hold, json!({})).await.map(drop)
    }

    /// Restore the call's media after a [`Call::hold`].
    pub async fn unhold(&self) -> Result<(), ControlError> {
        self.sip(SipVerb::Unhold, json!({})).await.map(drop)
    }

    // --- escape hatch + events --------------------------------------------

    /// Send an arbitrary SIP-adapter verb + args and return the raw result.
    pub async fn command(
        &self,
        verb: &str,
        args: serde_json::Value,
    ) -> Result<serde_json::Value, ControlError> {
        self.inner
            .commander
            .command(
                Some(MODULE_SIP.to_string()),
                verb.to_string(),
                self.target(),
                args,
            )
            .await
    }

    /// Await the next event for this call (`ChannelStateChange`,
    /// `ChannelHangupRequest`, `ChannelDtmfReceived`, `TransferRequested`,
    /// `TransferProgress`, `TransferCompleted`, `TransferFailed`,
    /// `ChannelBridged`, `BridgeFailed`, `ChannelUnbridged`, `StasisEnd`).
    /// `None` once the stream closes. Use [`CallEvent::dtmf`] /
    /// [`CallEvent::transfer_requested`] / [`CallEvent::transfer_outcome`] /
    /// [`CallEvent::channel_bridged`] / [`CallEvent::bridge_failed`] /
    /// [`CallEvent::channel_unbridged`] to decode the payload.
    pub async fn next_event(&self) -> Option<CallEvent> {
        self.inner.events.lock().await.recv().await
    }
}

impl std::fmt::Debug for Call {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Call")
            .field("channel_id", &self.inner.channel_id)
            .field("sip_call_id", &self.inner.sip_call_id)
            .field("reattached", &self.inner.reattached)
            .finish_non_exhaustive()
    }
}

fn string_value(result: &serde_json::Value) -> Option<String> {
    result
        .get("value")
        .and_then(|value| value.as_str())
        .map(|value| value.to_string())
}

fn response_args(
    code: u16,
    reason: Option<&str>,
    body: Option<&str>,
    content_type: Option<&str>,
) -> serde_json::Value {
    let mut args = json!({ "code": code });
    if let Some(reason) = reason {
        args["reason"] = json!(reason);
    }
    if let Some(body) = body {
        args["body"] = json!(body);
    }
    if let Some(content_type) = content_type {
        args["content_type"] = json!(content_type);
    }
    args
}

// ---------------------------------------------------------------------------
// Call dispatch (handler closure or pull stream) + per-channel event routing
// ---------------------------------------------------------------------------

type CallHandler = Arc<dyn Fn(Call) -> BoxFuture<'static, Result<(), ControlError>> + Send + Sync>;

/// The SIP facade's event router: builds `Call`s from `StasisStart`/reattach,
/// routes channel-scoped events to the owning call, and dispatches new calls to
/// a handler or pull stream.
pub(crate) struct SipFacade {
    handler: Mutex<Option<CallHandler>>,
    call_tx: Mutex<Option<mpsc::UnboundedSender<Call>>>,
    channels: Mutex<HashMap<String, mpsc::UnboundedSender<CallEvent>>>,
    app_handler: Mutex<Option<app_event::AppEventHandler>>,
    reconnect_handler: Mutex<Option<app_event::ReconnectHandler>>,
}

impl SipFacade {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            handler: Mutex::new(None),
            call_tx: Mutex::new(None),
            channels: Mutex::new(HashMap::new()),
            app_handler: Mutex::new(None),
            reconnect_handler: Mutex::new(None),
        })
    }

    fn set_handler<F, Fut>(&self, handler: F)
    where
        F: Fn(Call) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), ControlError>> + Send + 'static,
    {
        let boxed: CallHandler =
            Arc::new(move |call| Box::pin(handler(call)) as BoxFuture<'static, _>);
        *lock(&self.handler) = Some(boxed);
    }

    fn set_stream(&self) -> mpsc::UnboundedReceiver<Call> {
        let (sender, receiver) = mpsc::unbounded_channel();
        *lock(&self.call_tx) = Some(sender);
        receiver
    }

    pub(crate) fn handle_client_event(
        &self,
        event: ClientEvent,
        commander: &Arc<dyn CommandTransport>,
    ) {
        match event {
            ClientEvent::Event(frame) => self.handle_event(frame, commander),
            ClientEvent::Reattach(snapshot) => self.reattach(snapshot, commander),
            ClientEvent::Reconnected { instance_epoch } => self.deliver_reconnect(instance_epoch),
        }
    }

    fn handle_event(&self, frame: EventFrame, commander: &Arc<dyn CommandTransport>) {
        match frame.sip_kind() {
            SipEvent::StasisStart => {
                let Some(channel) = frame.channel.clone() else {
                    warn!("control(sip): StasisStart without a channel — dropping");
                    return;
                };
                let (event_tx, event_rx) = mpsc::unbounded_channel();
                lock(&self.channels).insert(channel, event_tx);
                let call = Call::from_event(Arc::clone(commander), &frame, event_rx, false);
                self.dispatch(call);
            }
            SipEvent::StasisEnd => {
                if let Some(channel) = frame.channel.clone() {
                    self.route(&channel, CallEvent::from_frame(frame));
                    lock(&self.channels).remove(&channel);
                }
            }
            _ => match frame.channel.clone() {
                Some(channel) => self.route(&channel, CallEvent::from_frame(frame)),
                None => self.deliver_app_event(frame),
            },
        }
    }

    fn reattach(&self, snapshot: ChannelSnapshot, commander: &Arc<dyn CommandTransport>) {
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        lock(&self.channels).insert(snapshot.channel.clone(), event_tx);
        let call = Call::from_snapshot(Arc::clone(commander), snapshot, event_rx);
        self.dispatch(call);
    }

    /// Open a placed call's event queue before its `originate` goes out (no
    /// `StasisStart` comes for it; a 1xx can beat the reply). `None` if live.
    pub(crate) fn open_channel(&self, channel: &str) -> Option<mpsc::UnboundedReceiver<CallEvent>> {
        let mut channels = lock(&self.channels);
        if channels.contains_key(channel) {
            return None;
        }
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        channels.insert(channel.to_string(), event_tx);
        Some(event_rx)
    }

    /// Close a channel opened for an originate the server refused.
    pub(crate) fn close_channel(&self, channel: &str) {
        lock(&self.channels).remove(channel);
    }

    fn route(&self, channel: &str, event: CallEvent) {
        if let Some(sender) = lock(&self.channels).get(channel) {
            let _ = sender.send(event);
        }
    }

    fn dispatch(&self, call: Call) {
        if let Some(handler) = lock(&self.handler).clone() {
            tokio::spawn(async move {
                if let Err(error) = handler(call).await {
                    warn!(%error, "control(sip): call handler returned an error");
                }
            });
        } else if let Some(sender) = lock(&self.call_tx).as_ref() {
            if sender.send(call).is_err() {
                debug!("control(sip): call queue closed — dropping call");
            }
        } else {
            debug!(channel = %call.channel_id(), "control(sip): no handler/stream — call dropped");
        }
    }
}

/// A pull-style stream of handed-over calls (see [`SipClient::calls`]).
pub struct CallStream {
    receiver: mpsc::UnboundedReceiver<Call>,
}

impl CallStream {
    /// Await the next handed-over call. `None` once the client shuts down.
    pub async fn next(&mut self) -> Option<Call> {
        self.receiver.recv().await
    }
}

// ---------------------------------------------------------------------------
// Inbound-persistent SIP facade
// ---------------------------------------------------------------------------

/// The SIP facade over an inbound-persistent [`ControlClient`].
///
/// ```no_run
/// # use siphon_control_client::{ClientConfig, sip::SipClient};
/// # async fn demo() -> Result<(), siphon_control_client::ControlError> {
/// let client = SipClient::connect(
///     ClientConfig::new("ws://siphon:9090/control/ws", "ivr-app", "s3cr3t"),
/// )
/// .await?;
/// client
///     .on_call(|call| async move {
///         call.answer().await?;
///         call.transfer("sip:agent@pbx").await
///     })
///     .await?;
/// # Ok(())
/// # }
/// ```
pub struct SipClient {
    // Both reached by the `originate` verbs in their own module.
    pub(crate) client: Arc<ControlClient>,
    pub(crate) facade: Arc<SipFacade>,
}

impl std::fmt::Debug for SipClient {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("SipClient").finish_non_exhaustive()
    }
}

impl SipClient {
    /// Connect + `hello`, then install the SIP event router.
    pub async fn connect(config: ClientConfig) -> Result<Self, ControlError> {
        let client = Arc::new(ControlClient::connect(config).await?);
        Ok(Self::wrap(client))
    }

    /// Wrap an already-connected generic client with the SIP facade.
    pub fn wrap(client: Arc<ControlClient>) -> Self {
        let facade = SipFacade::new();
        let commander = client.commander();
        let routed = Arc::clone(&facade);
        client
            .shared()
            .install_event_callback(Arc::new(move |event| {
                routed.handle_client_event(event, &commander);
            }));
        Self { client, facade }
    }

    /// The underlying generic client (for raw `command` on any module).
    pub fn client(&self) -> &ControlClient {
        &self.client
    }

    /// Register a call handler (does not block).
    pub fn set_call_handler<F, Fut>(&self, handler: F)
    where
        F: Fn(Call) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), ControlError>> + Send + 'static,
    {
        self.facade.set_handler(handler);
    }

    /// Register a call handler **and drive the client to completion** (the
    /// supervised reconnect + resync loop).
    pub async fn on_call<F, Fut>(&self, handler: F) -> Result<(), ControlError>
    where
        F: Fn(Call) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), ControlError>> + Send + 'static,
    {
        self.set_call_handler(handler);
        self.client.run().await
    }

    /// A pull-style stream of handed-over calls (alternative to a handler).
    pub fn calls(&self) -> CallStream {
        CallStream {
            receiver: self.facade.set_stream(),
        }
    }

    /// Drive the supervised connection loop (reconnect + resync).
    pub async fn run(&self) -> Result<(), ControlError> {
        self.client.run().await
    }

    /// Fetch the registered adapters' schema (`describe`).
    pub async fn describe(&self) -> Result<serde_json::Value, ControlError> {
        self.client.describe().await
    }

    /// Send a raw command on any module (the generic escape hatch).
    pub async fn command(
        &self,
        module: Option<&str>,
        verb: &str,
        target: serde_json::Value,
        args: serde_json::Value,
    ) -> Result<serde_json::Value, ControlError> {
        self.client.command(module, verb, target, args).await
    }

    /// Stop the client.
    pub fn shutdown(&self) {
        self.client.shutdown();
    }
}

// ---------------------------------------------------------------------------
// Per-call-connect SIP facade
// ---------------------------------------------------------------------------

/// The SIP facade over a per-call-connect [`ControlServer`].
pub struct SipServer {
    server: Arc<ControlServer>,
    facade: Arc<SipFacade>,
}

impl std::fmt::Debug for SipServer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("SipServer").finish_non_exhaustive()
    }
}

impl SipServer {
    /// Bind the listener and install the SIP event router.
    pub async fn bind(config: ServerConfig) -> Result<Self, ControlError> {
        let server = Arc::new(ControlServer::bind(config).await?);
        let facade = SipFacade::new();
        let routed = Arc::clone(&facade);
        server.on_connection_event(Arc::new(move |frame, commander| {
            routed.handle_event(frame, &commander);
        }));
        Ok(Self { server, facade })
    }

    /// The actual bound address (useful when binding to port 0 in tests).
    pub fn local_addr(&self) -> Result<std::net::SocketAddr, ControlError> {
        self.server.local_addr()
    }

    /// Register a call handler (does not block).
    pub fn set_call_handler<F, Fut>(&self, handler: F)
    where
        F: Fn(Call) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), ControlError>> + Send + 'static,
    {
        self.facade.set_handler(handler);
    }

    /// A pull-style stream of dialed-in calls (alternative to a handler).
    pub fn calls(&self) -> CallStream {
        CallStream {
            receiver: self.facade.set_stream(),
        }
    }

    /// Register a call handler **and run the accept loop** to completion.
    pub async fn on_call<F, Fut>(&self, handler: F) -> Result<(), ControlError>
    where
        F: Fn(Call) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), ControlError>> + Send + 'static,
    {
        self.set_call_handler(handler);
        self.server.run().await
    }

    /// Accept siphon's per-call dials forever.
    pub async fn run(&self) -> Result<(), ControlError> {
        self.server.run().await
    }
}

// ---------------------------------------------------------------------------
// Tests — the emitted `route` frame shape (recording CommandTransport).
// ---------------------------------------------------------------------------

/// How an accepted recording session is recorded. Every field is optional:
/// unset, siphon's `srs:` configuration decides.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecordingAccept {
    /// A media profile in place of `srs.rtpengine_profile`.
    pub profile: Option<String>,
    /// The file format; unset is `wav`.
    pub format: Option<crate::recording::RecordFormat>,
    /// Opus target bitrate (`ogg_opus` only).
    pub bitrate_bps: Option<u32>,
    /// `Stereo` writes a two-stream session as one file, a participant per
    /// channel (left the first `participantstreamassoc`'s); unset or `Mono`
    /// is a file per stream.
    pub channels: Option<crate::recording::RecordChannels>,
    /// An absolute directory siphon writes the files to; it names them.
    pub path: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::originate::originate_on;
    use siphon_control_proto::sip::{BridgeRole, BridgeStage, TransferStage};
    use siphon_control_proto::ChannelSnapshot;
    use std::collections::HashMap;

    #[derive(Clone)]
    struct Recorded {
        module: Option<String>,
        verb: String,
        target: serde_json::Value,
        args: serde_json::Value,
    }

    /// A [`CommandTransport`] that records every command and returns a canned
    /// result — the Rust twin of the TypeScript `RecordingTransport`.
    struct RecordingTransport {
        calls: Mutex<Vec<Recorded>>,
        result: serde_json::Value,
    }

    impl CommandTransport for RecordingTransport {
        fn command(
            &self,
            module: Option<String>,
            verb: String,
            target: serde_json::Value,
            args: serde_json::Value,
        ) -> BoxFuture<'_, Result<serde_json::Value, ControlError>> {
            lock(&self.calls).push(Recorded {
                module,
                verb,
                target,
                args,
            });
            let result = self.result.clone();
            Box::pin(async move { Ok(result) })
        }
    }

    fn make_call(transport: Arc<dyn CommandTransport>) -> Call {
        let (_event_tx, event_rx) = mpsc::unbounded_channel();
        let snapshot = ChannelSnapshot {
            channel: "ch1".to_string(),
            call_id: "call-uuid".to_string(),
            sip_call_id: "sip@host".to_string(),
            state: "answered".to_string(),
            vars: HashMap::new(),
            fax: None,
        };
        Call::from_snapshot(transport, snapshot, event_rx)
    }

    fn recorder(result: serde_json::Value) -> Arc<RecordingTransport> {
        Arc::new(RecordingTransport {
            calls: Mutex::new(Vec::new()),
            result,
        })
    }

    fn originate_result() -> serde_json::Value {
        json!({
            "channel": "out-1",
            "call_id": "call-uuid",
            "sip_call_id": "sip@host",
            "state": "calling",
        })
    }

    #[tokio::test]
    async fn originate_is_module_level_and_carries_the_caller_supplied_channel() {
        // Module-level: `originate` creates the channel, so it must NOT carry a
        // channel target — a target would make the substrate resolve an id that
        // does not exist yet and refuse the command.
        let recorder = recorder(originate_result());
        let transport: Arc<dyn CommandTransport> = recorder.clone();
        let originated = originate_on(
            &transport,
            "out-1",
            "sip:1001@pbx.example",
            OriginateMedia::anchor(),
            OriginateOptions::default(),
        )
        .await
        .expect("originate");

        let recorded = lock(&recorder.calls)[0].clone();
        assert_eq!(recorded.module.as_deref(), Some("sip"));
        assert_eq!(recorded.verb, "originate");
        assert_eq!(recorded.target, serde_json::Value::Null);
        assert_eq!(recorded.args["channel"], "out-1");
        assert_eq!(recorded.args["to"], "sip:1001@pbx.example");

        assert_eq!(originated.channel, "out-1");
        assert_eq!(originated.sip_call_id.as_deref(), Some("sip@host"));
    }

    #[tokio::test]
    async fn an_anchored_originate_sends_media_true_and_no_offer() {
        // The server refuses an originate that names both an offer and an
        // anchor, and refuses one that names neither. The enum makes both
        // unrepresentable, so what is left to check is that each variant emits
        // exactly the one plan it stands for.
        let recorder = recorder(originate_result());
        let transport: Arc<dyn CommandTransport> = recorder.clone();
        originate_on(
            &transport,
            "out-1",
            "sip:1001@pbx.example",
            OriginateMedia::anchor_with("voice_ai"),
            OriginateOptions::default(),
        )
        .await
        .expect("originate");

        let args = lock(&recorder.calls)[0].args.clone();
        assert_eq!(args["media"], true);
        assert_eq!(args["profile"], "voice_ai");
        assert!(args.get("sdp").is_none(), "{args}");
        assert!(args.get("body").is_none(), "{args}");
    }

    #[tokio::test]
    async fn an_anchored_originate_carries_its_media_flags() {
        let recorder = recorder(originate_result());
        let transport: Arc<dyn CommandTransport> = recorder.clone();
        originate_on(
            &transport,
            "out-1",
            "sip:1001@pbx.example",
            OriginateMedia::anchor_with_flags(
                Some("voice_ai".to_string()),
                siphon_control_proto::media_flags::MediaFlags {
                    ws_vad_min_speech_ms: Some(100),
                    ..Default::default()
                },
            ),
            OriginateOptions::default(),
        )
        .await
        .expect("originate");
        let args = lock(&recorder.calls)[0].args.clone();
        assert_eq!(args["media"], true);
        assert_eq!(args["profile"], "voice_ai");
        assert_eq!(args["media_flags"], json!({ "ws_vad_min_speech_ms": 100 }));
    }

    #[tokio::test]
    async fn an_early_offer_originate_sends_offer_early_with_media_true() {
        let recorder = recorder(originate_result());
        let transport: Arc<dyn CommandTransport> = recorder.clone();
        originate_on(
            &transport,
            "out-1",
            "sip:1001@pbx.example",
            OriginateMedia::anchor_early_offer(None),
            OriginateOptions::default(),
        )
        .await
        .expect("originate");
        let args = lock(&recorder.calls)[0].args.clone();
        assert_eq!(args["media"], true);
        assert_eq!(args["offer"], "early");
        // An anchor with no offer named sends none: the server's delayed default.
        let recorder = recorder_with_no_offer().await;
        assert!(recorder.get("offer").is_none(), "{recorder:?}");
    }

    async fn recorder_with_no_offer() -> serde_json::Map<String, serde_json::Value> {
        let recorder = recorder(originate_result());
        let transport: Arc<dyn CommandTransport> = recorder.clone();
        originate_on(
            &transport,
            "out-2",
            "sip:1001@pbx.example",
            OriginateMedia::anchor(),
            OriginateOptions::default(),
        )
        .await
        .expect("originate");
        let args = lock(&recorder.calls)[0].args.clone();
        args.as_object().cloned().expect("an args object")
    }

    #[tokio::test]
    async fn an_sdp_originate_sends_the_offer_and_never_media_true() {
        let recorder = recorder(originate_result());
        let transport: Arc<dyn CommandTransport> = recorder.clone();
        originate_on(
            &transport,
            "out-1",
            "sip:1001@pbx.example",
            OriginateMedia::sdp("v=0\r\n"),
            OriginateOptions::default(),
        )
        .await
        .expect("originate");

        let args = lock(&recorder.calls)[0].args.clone();
        assert_eq!(args["sdp"], "v=0\r\n");
        assert!(args.get("media").is_none(), "{args}");
        // application/sdp by definition — the server refuses a content_type
        // alongside an sdp offer.
        assert!(args.get("content_type").is_none(), "{args}");
    }

    #[tokio::test]
    async fn a_body_originate_carries_its_own_content_type() {
        let recorder = recorder(originate_result());
        let transport: Arc<dyn CommandTransport> = recorder.clone();
        originate_on(
            &transport,
            "out-1",
            "sip:1001@pbx.example",
            OriginateMedia::Body {
                body: "hello".to_string(),
                content_type: "text/plain".to_string(),
            },
            OriginateOptions::default(),
        )
        .await
        .expect("originate");

        let args = lock(&recorder.calls)[0].args.clone();
        assert_eq!(args["body"], "hello");
        assert_eq!(args["content_type"], "text/plain");
        assert!(args.get("media").is_none(), "{args}");
    }

    #[tokio::test]
    async fn a_session_timer_goes_out_as_the_object_the_server_parses_and_only_when_set() {
        let recorder = recorder(originate_result());
        let transport: Arc<dyn CommandTransport> = recorder.clone();
        originate_on(
            &transport,
            "out-1",
            "sip:1001@pbx.example",
            OriginateMedia::anchor(),
            OriginateOptions::default().session_timer(
                SessionTimer::default()
                    .expires(90)
                    .refresher(SessionRefresher::Uac),
            ),
        )
        .await
        .expect("originate");
        originate_on(
            &transport,
            "out-2",
            "sip:1001@pbx.example",
            OriginateMedia::anchor(),
            OriginateOptions::default().session_timer(
                SessionTimer::default()
                    .expires(1800)
                    .min_se(120)
                    .refresher(SessionRefresher::B2bua),
            ),
        )
        .await
        .expect("originate");
        originate_on(
            &transport,
            "out-3",
            "sip:1001@pbx.example",
            OriginateMedia::anchor(),
            OriginateOptions::default(),
        )
        .await
        .expect("originate");

        let calls = lock(&recorder.calls).clone();
        // Only the keys set: one left out takes the server's default.
        assert_eq!(
            calls[0].args["session_timer"],
            json!({ "expires": 90, "refresher": "uac" })
        );
        assert_eq!(
            calls[1].args["session_timer"],
            json!({ "expires": 1800, "min_se": 120, "refresher": "b2bua" })
        );
        // No timer asked for: the configured one runs, so nothing is sent.
        assert!(
            calls[2].args.get("session_timer").is_none(),
            "{}",
            calls[2].args
        );
    }

    #[tokio::test]
    async fn every_option_lands_under_the_name_the_server_parses() {
        // Spelling is the whole risk here: a dropped or misspelled field still
        // places a call, just to the wrong party or without the privacy that was
        // asked for, and nothing on either side complains.
        let recorder = recorder(originate_result());
        let transport: Arc<dyn CommandTransport> = recorder.clone();
        originate_on(
            &transport,
            "out-1",
            "sip:1001@pbx.example",
            OriginateMedia::anchor(),
            OriginateOptions::default()
                .from("sip:alarm@pbx.example")
                .next_hop("sip:sbc.example:5060")
                .p_asserted_identity("sip:+15550001@pbx.example")
                .privacy(OriginatePrivacy::Restricted)
                .header("X-Reason", "wake-up")
                .timeout(20)
                .var("case", "wake"),
        )
        .await
        .expect("originate");

        let args = lock(&recorder.calls)[0].args.clone();
        assert_eq!(args["from"], "sip:alarm@pbx.example");
        assert_eq!(args["next_hop"], "sip:sbc.example:5060");
        assert_eq!(args["p_asserted_identity"], "sip:+15550001@pbx.example");
        assert_eq!(args["privacy"], "restricted");
        assert_eq!(args["headers"]["X-Reason"], "wake-up");
        assert_eq!(args["timeout"], 20);
        assert_eq!(args["vars"]["case"], "wake");
    }

    #[tokio::test]
    async fn untouched_options_are_absent_rather_than_null() {
        // A null is not the same as an absent key to a server reading
        // `args.get(..).and_then(as_str)`: it is the difference between "take
        // the default" and a typed error on some fields.
        let recorder = recorder(originate_result());
        let transport: Arc<dyn CommandTransport> = recorder.clone();
        originate_on(
            &transport,
            "out-1",
            "sip:1001@pbx.example",
            OriginateMedia::anchor(),
            OriginateOptions::default(),
        )
        .await
        .expect("originate");

        let args = lock(&recorder.calls)[0].args.clone();
        for absent in [
            "from",
            "from_display",
            "to_display",
            "next_hop",
            "p_asserted_identity",
            "privacy",
            "headers",
            "timeout",
            "on_lost",
            "vars",
            "profile",
            "ws_uri",
            "media_flags",
        ] {
            assert!(
                args.get(absent).is_none(),
                "{absent} should be absent: {args}"
            );
        }
    }

    #[tokio::test]
    async fn accept_recording_sends_only_what_is_set() {
        let recorder = Arc::new(RecordingTransport {
            calls: Mutex::new(Vec::new()),
            result: json!({ "state": "accepted" }),
        });
        let call = make_call(recorder.clone());
        call.accept_recording(&RecordingAccept::default())
            .await
            .expect("accept ok");
        call.accept_recording(&RecordingAccept {
            format: Some(crate::recording::RecordFormat::OggOpus),
            bitrate_bps: Some(24000),
            channels: Some(crate::recording::RecordChannels::Stereo),
            path: Some("/srv/tenant-a".to_string()),
            ..Default::default()
        })
        .await
        .expect("accept ok");
        let recorded = lock(&recorder.calls).clone();
        assert_eq!(recorded[0].verb, "accept");
        assert_eq!(recorded[0].args, json!({}));
        assert_eq!(
            recorded[1].args,
            json!({ "format": "ogg_opus", "bitrate_bps": 24000, "channels": "stereo", "path": "/srv/tenant-a" })
        );
    }

    #[tokio::test]
    async fn answer_anchored_always_carries_anchor() {
        // With neither argument this still has to mean "answer through the media
        // engine on its default profile" — an empty arg object would be
        // indistinguishable from a plain `answer`, which anchors nothing, and
        // the app would end up connected to silence believing otherwise.
        let recorder = Arc::new(RecordingTransport {
            calls: Mutex::new(Vec::new()),
            result: json!({ "channel": "ch1", "state": "answered", "code": 200, "media": "anchored" }),
        });
        let call = make_call(recorder.clone());

        call.answer_anchored(None, None).await.expect("answer ok");
        call.answer_anchored(Some("voice_ai"), Some("wss://ai.test/{call_id}"))
            .await
            .expect("answer ok");

        let recorded = lock(&recorder.calls).clone();
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0].verb, "answer");
        assert_eq!(recorded[0].args, json!({ "anchor": true }));
        assert_eq!(
            recorded[1].args,
            json!({
                "anchor": true,
                "profile": "voice_ai",
                "ws_uri": "wss://ai.test/{call_id}",
            })
        );
    }

    #[tokio::test]
    async fn answer_anchored_with_flags_sends_them_beside_the_profile() {
        let recorder = Arc::new(RecordingTransport {
            calls: Mutex::new(Vec::new()),
            result: json!({ "channel": "ch1", "state": "answered", "code": 200, "media": "anchored" }),
        });
        let call = make_call(recorder.clone());
        let flags = siphon_control_proto::media_flags::MediaFlags {
            echo_cancellation: Some(false),
            ws_vad_min_speech_ms: Some(100),
            ..Default::default()
        };
        call.answer_anchored_with_flags(Some("voice_ai"), None, &flags)
            .await
            .expect("answer ok");
        let recorded = lock(&recorder.calls).clone();
        assert_eq!(
            recorded[0].args,
            json!({
                "anchor": true,
                "profile": "voice_ai",
                "media_flags": { "echo_cancellation": false, "ws_vad_min_speech_ms": 100 },
            })
        );
    }

    #[tokio::test]
    async fn plain_answer_carries_no_anchor() {
        // The anchored path is opt-in: an ordinary answer must stay ordinary,
        // or every controller that already answers would start demanding a
        // siphon-rtp backend.
        let recorder = Arc::new(RecordingTransport {
            calls: Mutex::new(Vec::new()),
            result: json!({ "channel": "ch1", "state": "answered", "code": 200 }),
        });
        let call = make_call(recorder.clone());

        call.answer().await.expect("answer ok");
        call.answer_with(200, Some("OK"), None, None)
            .await
            .expect("answer ok");

        let recorded = lock(&recorder.calls).clone();
        assert_eq!(recorded[0].args, json!({}));
        assert!(recorded[1].args.get("anchor").is_none());
    }

    #[tokio::test]
    async fn route_emits_targets_strategy_and_headers() {
        let recorder = Arc::new(RecordingTransport {
            calls: Mutex::new(Vec::new()),
            result: json!({ "channel": "ch1", "state": "routing", "targets": 2 }),
        });
        let call = make_call(recorder.clone());

        let result = call
            .route(
                vec![
                    RouteTarget::from("sip:carrier1@gw1"),
                    RouteTarget {
                        uri: "sip:carrier2@gw2".to_string(),
                        next_hop: Some("sip:1.2.3.4:5060".to_string()),
                        headers: vec![("X-Foo".to_string(), "bar".to_string())],
                        timeout_secs: Some(30),
                        reroute_after_progress: false,
                        route: Vec::new(),
                        contact_host: None,
                        contact_user: None,
                        verify_server: None,
                        session_modification: None,
                    },
                ],
                Some("sequential"),
                vec![("X-Trace".to_string(), "abc".to_string())],
            )
            .await
            .expect("route ok");

        assert_eq!(result["state"], "routing");
        assert_eq!(result["targets"], 2);

        let recorded = lock(&recorder.calls).clone();
        assert_eq!(recorded.len(), 1);
        let frame = &recorded[0];
        assert_eq!(frame.module.as_deref(), Some("sip"));
        assert_eq!(frame.verb, "route");
        assert_eq!(frame.target, json!({ "channel": "ch1" }));
        assert_eq!(
            frame.args,
            json!({
                "targets": [
                    "sip:carrier1@gw1",
                    {
                        "uri": "sip:carrier2@gw2",
                        "next_hop": "sip:1.2.3.4:5060",
                        "headers": { "X-Foo": "bar" },
                        "timeout": 30
                    }
                ],
                "strategy": "sequential",
                "headers": { "X-Trace": "abc" }
            })
        );
    }

    #[tokio::test]
    async fn route_sends_reroute_after_progress_only_when_set() {
        let recorder = Arc::new(RecordingTransport {
            calls: Mutex::new(Vec::new()),
            result: json!({ "channel": "ch1", "state": "routing", "targets": 3 }),
        });
        let call = make_call(recorder.clone());

        call.route(
            vec![
                RouteTarget {
                    timeout_secs: Some(6),
                    reroute_after_progress: true,
                    ..RouteTarget::uri("sip:carrier1@gw1")
                },
                RouteTarget {
                    reroute_after_progress: true,
                    ..RouteTarget::uri("sip:carrier2@gw2")
                },
                RouteTarget {
                    timeout_secs: Some(6),
                    ..RouteTarget::uri("sip:carrier3@gw3")
                },
            ],
            None,
            Vec::new(),
        )
        .await
        .expect("route ok");

        let recorded = lock(&recorder.calls).clone();
        assert_eq!(
            recorded[0].args,
            json!({
                "targets": [
                    { "uri": "sip:carrier1@gw1", "timeout": 6, "reroute_after_progress": true },
                    // The flag alone is an override, so the target is an object.
                    { "uri": "sip:carrier2@gw2", "reroute_after_progress": true },
                    // Off is the server's default and stays off the wire.
                    { "uri": "sip:carrier3@gw3", "timeout": 6 }
                ]
            })
        );
    }

    #[tokio::test]
    async fn route_omits_strategy_and_headers_when_absent() {
        let recorder = Arc::new(RecordingTransport {
            calls: Mutex::new(Vec::new()),
            result: json!({ "channel": "ch1", "state": "routing", "targets": 1 }),
        });
        let call = make_call(recorder.clone());

        call.route(vec![RouteTarget::uri("sip:only@gw")], None, Vec::new())
            .await
            .expect("route ok");

        let recorded = lock(&recorder.calls).clone();
        assert_eq!(recorded[0].args, json!({ "targets": ["sip:only@gw"] }));
    }

    /// A tone and a URL go out under the names the server reads them by, and a
    /// gain in decibels only when one is given, negative included.
    #[tokio::test]
    async fn a_play_names_a_tone_or_a_url_and_its_gain() {
        let recorder = Arc::new(RecordingTransport {
            calls: Mutex::new(Vec::new()),
            result: json!({ "channel": "ch1", "state": "playing" }),
        });
        let call = make_call(recorder.clone());
        call.play(PlaySource::tone("ringback_eu"), PlayOptions::default())
            .await
            .expect("play tone ok");
        call.play(
            PlaySource::url("https://media.example.com/hold.wav"),
            PlayOptions {
                repeat: Some(PlayRepeat::Forever),
                gain_decibels: Some(-6),
                ..Default::default()
            },
        )
        .await
        .expect("play url ok");
        call.play(
            PlaySource::tone("425/1000,0/4000*inf"),
            PlayOptions {
                gain_decibels: Some(3),
                to_tag: Some("peer-tag".to_string()),
                ..Default::default()
            },
        )
        .await
        .expect("play cadence ok");

        let recorded = lock(&recorder.calls).clone();
        let args: Vec<&serde_json::Value> = recorded.iter().map(|call| &call.args).collect();
        assert!(recorded.iter().all(|call| call.verb == "play"));
        assert_eq!(
            args,
            [
                &json!({ "tone": "ringback_eu" }),
                &json!({
                    "url": "https://media.example.com/hold.wav",
                    "repeat": "inf",
                    "gain_decibels": -6
                }),
                &json!({ "tone": "425/1000,0/4000*inf", "gain_decibels": 3, "to_tag": "peer-tag" }),
            ]
        );
    }

    #[tokio::test]
    async fn media_verbs_emit_expected_frames() {
        let recorder = Arc::new(RecordingTransport {
            calls: Mutex::new(Vec::new()),
            result: json!({ "channel": "ch1", "state": "playing" }),
        });
        let call = make_call(recorder.clone());

        call.play(
            PlaySource::file("/prompts/welcome.wav"),
            PlayOptions::default(),
        )
        .await
        .expect("play file ok");
        call.play(
            PlaySource::blob(b"hi".to_vec()),
            PlayOptions {
                repeat: Some(2.into()),
                duration_ms: Some(10_000),
                ..Default::default()
            },
        )
        .await
        .expect("play blob ok");
        call.stop().await.expect("stop ok");
        call.dtmf(
            "123#",
            DtmfOptions {
                duration_ms: Some(100),
                volume_dbm0: Some(-8),
                ..Default::default()
            },
        )
        .await
        .expect("dtmf ok");
        call.hold().await.expect("hold ok");
        call.unhold().await.expect("unhold ok");
        call.stream_start("ws://ai:9000/stream", Some("both"), Some(2))
            .await
            .expect("stream_start ok");
        call.stream_stop().await.expect("stream_stop ok");

        let recorded = lock(&recorder.calls).clone();
        let by_verb = |verb: &str| -> serde_json::Value {
            recorded
                .iter()
                .find(|call| call.verb == verb)
                .expect("verb recorded")
                .args
                .clone()
        };
        // Every media verb rides the sip module against this channel.
        for call in &recorded {
            assert_eq!(call.module.as_deref(), Some("sip"));
            assert_eq!(call.target, json!({ "channel": "ch1" }));
        }
        assert_eq!(
            by_verb("play").get("file").and_then(|v| v.as_str()),
            Some("/prompts/welcome.wav")
        );
        // A blob is base64-encoded on the wire ("hi" → "aGk=").
        let blob_args: Vec<&serde_json::Value> = recorded
            .iter()
            .filter(|call| call.verb == "play")
            .map(|call| &call.args)
            .collect();
        assert_eq!(
            blob_args[1],
            &json!({ "blob": "aGk=", "repeat": 2, "duration_ms": 10_000 })
        );
        assert_eq!(by_verb("stop"), json!({}));
        assert_eq!(
            by_verb("dtmf"),
            json!({ "digits": "123#", "duration_ms": 100, "volume_dbm0": -8 })
        );
        assert_eq!(by_verb("hold"), json!({}));
        assert_eq!(by_verb("unhold"), json!({}));
        assert_eq!(
            by_verb("stream_start"),
            json!({
                "ws_uri": "ws://ai:9000/stream",
                "mode": "tee",
                "direction": "both",
                "channels": 2,
            })
        );
        assert_eq!(by_verb("stream_stop"), json!({ "mode": "tee" }));
    }

    #[tokio::test]
    async fn header_and_refer_verbs_emit_expected_frames() {
        let recorder = Arc::new(RecordingTransport {
            calls: Mutex::new(Vec::new()),
            result: json!({ "channel": "ch1" }),
        });
        let call = make_call(recorder.clone());

        call.remove_header("X-Foo").await.expect("remove_header ok");
        call.accept_refer(
            Some("sip:c@pbx"),
            Some("sip:sbc"),
            Some("terminate"),
            Some("rtp_passthrough"),
        )
        .await
        .expect("accept_refer ok");
        call.reject_refer(603, Some("Decline"))
            .await
            .expect("reject_refer ok");

        let recorded = lock(&recorder.calls).clone();
        assert_eq!(recorded[0].verb, "remove_header");
        assert_eq!(recorded[0].args, json!({ "name": "X-Foo" }));
        assert_eq!(recorded[1].verb, "accept_refer");
        assert_eq!(
            recorded[1].args,
            json!({
                "target": "sip:c@pbx",
                "next_hop": "sip:sbc",
                "mode": "terminate",
                // The pairing the transfer creates — omitted means "inherit",
                // which is wrong for a direction-bound profile.
                "profile": "rtp_passthrough",
            })
        );
        assert_eq!(recorded[2].verb, "reject_refer");
        assert_eq!(
            recorded[2].args,
            json!({ "code": 603, "reason": "Decline" })
        );
    }

    /// An omitted profile is absent from the frame rather than sent as null, so
    /// the server's "inherit the call's profile" default is what applies.
    #[tokio::test]
    async fn accept_refer_omits_an_unset_profile() {
        let recorder = Arc::new(RecordingTransport {
            calls: Mutex::new(Vec::new()),
            result: json!({ "channel": "ch1" }),
        });
        let call = make_call(recorder.clone());

        call.accept_refer(None, None, Some("terminate"), None)
            .await
            .expect("accept_refer ok");

        let recorded = lock(&recorder.calls).clone();
        assert_eq!(recorded[0].args, json!({ "mode": "terminate" }));
    }

    /// Ringing and early media are two verbs on the wire, not one verb with a
    /// status code the app has to know: `ring` must emit its own token and
    /// carry no body, and `progress` must stay the one that can.
    #[tokio::test]
    async fn ring_and_progress_emit_separate_verbs() {
        let recorder = Arc::new(RecordingTransport {
            calls: Mutex::new(Vec::new()),
            result: json!({ "channel": "ch1", "state": "ringing", "code": 180 }),
        });
        let call = make_call(recorder.clone());

        call.ring().await.expect("ring ok");
        call.ring_with_reason("Alerting")
            .await
            .expect("ring_with_reason ok");
        call.progress_with(
            183,
            Some("Session Progress"),
            Some("v=0\r\n"),
            Some("application/sdp"),
        )
        .await
        .expect("progress ok");

        let recorded = lock(&recorder.calls).clone();
        assert_eq!(recorded[0].verb, "ring");
        assert_eq!(recorded[0].args, json!({}));
        assert_eq!(recorded[1].verb, "ring");
        assert_eq!(recorded[1].args, json!({ "reason": "Alerting" }));
        assert_eq!(recorded[2].verb, "progress");
        assert_eq!(recorded[2].args["code"], 183);
        assert_eq!(recorded[2].args["body"], "v=0\r\n");
    }

    #[test]
    fn play_started_parses_from_a_frame() {
        let started = CallEvent::from_frame(EventFrame::new(
            "PlayStarted",
            "ch1",
            "ivr-app",
            "call-uuid",
            "sip@host",
            json!({ "source": "file", "play_id": 7, "duration_ms": 1500 }),
        ));
        assert_eq!(started.kind, SipEvent::PlayStarted);
        let payload = started.play_started().expect("PlayStarted payload");
        assert_eq!(payload.source, "file");
        assert_eq!(payload.play_id, Some(7));
        assert_eq!(payload.duration_ms, Some(1500));

        // The helper must key on the event *kind*, not on whether the payload
        // happens to deserialize: this frame's payload is a perfectly valid
        // PlayStartedPayload, and it is still not a PlayStarted event. A helper
        // gated only on the parse would hand a caller a playback that never
        // started.
        let other = CallEvent::from_frame(EventFrame::new(
            "ChannelStateChange",
            "ch1",
            "ivr-app",
            "call-uuid",
            "sip@host",
            json!({ "source": "file", "play_id": 7, "duration_ms": 1500 }),
        ));
        assert!(other.play_started().is_none());
    }

    #[tokio::test]
    async fn bridge_and_unbridge_emit_expected_frames() {
        let recorder = Arc::new(RecordingTransport {
            calls: Mutex::new(Vec::new()),
            result: json!({
                "channel": "ch1",
                "with": "ch2",
                "call_id": "call-a",
                "peer_call_id": "call-b",
                "anchored": true,
                "on_peer_hangup": "hold",
                "state": "bridging",
            }),
        });
        let call = make_call(recorder.clone());

        let result = call
            .bridge("ch2", Some(PeerHangupPolicy::Hold))
            .await
            .expect("bridge ok");
        // The reply is the local action; the audio meeting is the event.
        assert_eq!(result["state"], "bridging");
        assert_eq!(result["with"], "ch2");
        assert_eq!(result["anchored"], true);

        // An omitted policy is absent from the frame rather than sent as null,
        // so the server's "hangup" default is what applies.
        call.bridge("ch3", None).await.expect("bridge ok");
        call.unbridge(Some("supervisor took over"))
            .await
            .expect("unbridge ok");
        call.unbridge(None).await.expect("unbridge ok");

        let recorded = lock(&recorder.calls).clone();
        for frame in &recorded {
            assert_eq!(frame.module.as_deref(), Some("sip"));
            assert_eq!(frame.target, json!({ "channel": "ch1" }));
        }
        assert_eq!(recorded[0].verb, "bridge");
        assert_eq!(
            recorded[0].args,
            json!({ "with": "ch2", "on_peer_hangup": "hold" })
        );
        assert_eq!(recorded[1].args, json!({ "with": "ch3" }));
        assert_eq!(recorded[2].verb, "unbridge");
        assert_eq!(
            recorded[2].args,
            json!({ "reason": "supervisor took over" })
        );
        assert_eq!(recorded[3].args, json!({}));
    }

    #[test]
    fn bridge_verdicts_parse_from_frames() {
        let frame = |event: &str, payload: serde_json::Value| {
            CallEvent::from_frame(EventFrame::new(
                event,
                "ch1",
                "ivr-app",
                "call-uuid",
                "sip@host",
                payload,
            ))
        };

        // The anchor's copy: it keeps its media session, the peer joined it.
        let bridged = frame(
            "ChannelBridged",
            json!({
                "peer_call_id": "call-b",
                "peer_sip_call_id": "b@host",
                "role": "anchor",
                "anchored": true
            }),
        );
        assert_eq!(bridged.kind, SipEvent::ChannelBridged);
        let payload = bridged.channel_bridged().expect("bridged payload");
        assert_eq!(payload.peer_call_id, "call-b");
        assert_eq!(payload.role, BridgeRole::Anchor);
        assert!(payload.anchored);
        assert!(bridged.is_bridge_final());
        // Wrong-kind accessors stay None.
        assert!(bridged.bridge_failed().is_none());
        assert!(bridged.transfer_outcome().is_none());

        // The peer refused the anchor's media, so the anchor was never touched.
        let failed = frame(
            "BridgeFailed",
            json!({ "stage": "offering_peer", "code": 488, "peer_sip_call_id": "b@host" }),
        );
        assert_eq!(failed.kind, SipEvent::BridgeFailed);
        let payload = failed.bridge_failed().expect("failed payload");
        assert_eq!(payload.stage, BridgeStage::OfferingPeer);
        assert_eq!(payload.code, Some(488));
        assert!(failed.is_bridge_final());
        assert!(failed.channel_bridged().is_none());

        // Unbridge is not a hangup: both legs stay answered and held.
        let unbridged = frame(
            "ChannelUnbridged",
            json!({
                "peer_call_id": "call-b",
                "peer_sip_call_id": "b@host",
                "reason": "supervisor took over"
            }),
        );
        assert_eq!(unbridged.kind, SipEvent::ChannelUnbridged);
        let payload = unbridged.channel_unbridged().expect("unbridged payload");
        assert_eq!(payload.peer_sip_call_id, "b@host");
        assert_eq!(payload.reason, "supervisor took over");
        // It ends the bridge, but it is not a verdict on forming one.
        assert!(!unbridged.is_bridge_final());
        assert!(unbridged.dtmf().is_none());
    }

    #[test]
    fn dtmf_and_transfer_events_parse_from_frames() {
        let dtmf = CallEvent::from_frame(EventFrame::new(
            "ChannelDtmfReceived",
            "ch1",
            "ivr-app",
            "call-uuid",
            "sip@host",
            json!({ "digit": "5", "duration_ms": 100, "volume": -8, "from_tag": "alice-tag" }),
        ));
        assert_eq!(dtmf.kind, SipEvent::ChannelDtmfReceived);
        let payload = dtmf.dtmf().expect("dtmf payload");
        assert_eq!(payload.digit, "5");
        assert_eq!(payload.volume, -8);
        assert_eq!(payload.from_tag, "alice-tag");
        // Wrong-kind accessor returns None.
        assert!(dtmf.transfer_requested().is_none());

        let transfer = CallEvent::from_frame(EventFrame::new(
            "TransferRequested",
            "ch1",
            "ivr-app",
            "call-uuid",
            "sip@host",
            json!({
                "refer_to": "sip:carol@example.com",
                "replaces": { "call_id": "abc", "from_tag": "ft", "to_tag": "tt", "early_only": false },
                "from_tag": "referrer-tag"
            }),
        ));
        assert_eq!(transfer.kind, SipEvent::TransferRequested);
        let payload = transfer.transfer_requested().expect("transfer payload");
        assert_eq!(payload.refer_to, "sip:carol@example.com");
        assert_eq!(payload.replaces.expect("replaces").call_id, "abc");
        assert_eq!(payload.from_tag.as_deref(), Some("referrer-tag"));
        assert!(transfer.dtmf().is_none());
        // An inbound REFER is a request to decide, not a verdict on one we sent.
        assert!(transfer.transfer_outcome().is_none());
        assert!(!transfer.is_transfer_final());
    }

    #[test]
    fn outbound_transfer_verdicts_parse_from_frames() {
        let frame = |event: &str, payload: serde_json::Value| {
            CallEvent::from_frame(EventFrame::new(
                event,
                "ch1",
                "ivr-app",
                "call-uuid",
                "sip@host",
                payload,
            ))
        };

        // Progress: the referee challenged and siphon answered (attempt 1). The
        // attempt number is what separates this from a refusal on the same 407.
        let challenged = frame(
            "TransferProgress",
            json!({
                "stage": "challenged",
                "refer_to": "sip:carol@example.net",
                "code": 407,
                "reason": "Proxy Authentication Required",
                "attempt": 1
            }),
        );
        assert_eq!(challenged.kind, SipEvent::TransferProgress);
        let payload = challenged.transfer_outcome().expect("outcome payload");
        assert_eq!(payload.stage, TransferStage::Challenged);
        assert_eq!(payload.code, Some(407));
        assert_eq!(payload.attempt, Some(1));
        assert!(
            !challenged.is_transfer_final(),
            "progress must not end the wait"
        );

        // Completion, from the terminating sipfrag NOTIFY (RFC 3515 §2.4.4).
        let completed = frame(
            "TransferCompleted",
            json!({ "stage": "transferred", "code": 200, "reason": "OK" }),
        );
        assert_eq!(completed.kind, SipEvent::TransferCompleted);
        assert_eq!(
            completed.transfer_outcome().expect("outcome").stage,
            TransferStage::Transferred
        );
        assert!(completed.is_transfer_final());

        // Failure, carrying the sipfrag status the referee reported.
        let failed = frame(
            "TransferFailed",
            json!({ "stage": "refused", "code": 486, "reason": "Busy Here" }),
        );
        assert_eq!(failed.kind, SipEvent::TransferFailed);
        let payload = failed.transfer_outcome().expect("outcome");
        assert_eq!(payload.stage, TransferStage::Refused);
        assert_eq!(payload.code, Some(486));
        assert!(failed.is_transfer_final());
        // Wrong-kind accessors stay None.
        assert!(failed.dtmf().is_none());
        assert!(failed.transfer_requested().is_none());
    }

    fn dial_result() -> serde_json::Value {
        json!({
            "channel": "ch1",
            "state": "dialing",
            "targets": 3,
            "strategy": "parallel",
            "timeout": 30,
        })
    }

    #[tokio::test]
    async fn dial_addresses_the_channel_and_names_the_verb_the_server_claims() {
        // `dial` rings B-legs of a call this app already holds, so unlike the
        // module-level `originate` it must carry the channel target.
        let recorder = recorder(dial_result());
        let transport: Arc<dyn CommandTransport> = recorder.clone();
        let call = make_call(transport);
        let dialing = call
            .dial(
                vec![DialTarget::uri("sip:1001@pbx.example")],
                DialOptions::default(),
            )
            .await
            .expect("dial");

        let recorded = lock(&recorder.calls)[0].clone();
        assert_eq!(recorded.module.as_deref(), Some("sip"));
        assert_eq!(recorded.verb, "dial");
        assert_eq!(recorded.target, json!({ "channel": "ch1" }));
        // A bare URI target with no overrides is a plain string on the wire.
        assert_eq!(
            recorded.args,
            json!({ "targets": ["sip:1001@pbx.example"] })
        );
        assert_eq!(dialing.channel, "ch1");
    }

    #[tokio::test]
    async fn an_aor_target_is_an_object_and_never_a_uri_string() {
        // The distinction the type exists for: `{aor}` forks to every registered
        // contact over that contact's own captured flow, which is the only way to
        // reach a phone registered on TCP, TLS or WSS behind NAT. The same text
        // sent as a URI is DNS-resolved and reaches none of them.
        let recorder = recorder(dial_result());
        let transport: Arc<dyn CommandTransport> = recorder.clone();
        let call = make_call(transport);
        let dialing = call
            .dial(
                vec![
                    DialTarget::aor("sip:204@pbx.example"),
                    DialTarget::uri_via("sip:+15550177@trunk.example", "sip:192.0.2.9:5060")
                        .header("X-Carrier", "a"),
                ],
                DialOptions::default(),
            )
            .await
            .expect("dial");

        let args = lock(&recorder.calls)[0].args.clone();
        assert_eq!(
            args["targets"],
            json!([
                { "aor": "sip:204@pbx.example" },
                {
                    "uri": "sip:+15550177@trunk.example",
                    "next_hop": "sip:192.0.2.9:5060",
                    "headers": { "X-Carrier": "a" },
                },
            ])
        );
        // The reply counts the branches the server resolved, so an AoR that
        // expanded to three contacts reports three, not the one target asked for.
        assert_eq!(dialing.targets, Some(3));
    }

    #[tokio::test]
    async fn dial_options_use_the_names_the_server_parses_and_omit_the_rest() {
        let recorder = recorder(dial_result());
        let transport: Arc<dyn CommandTransport> = recorder.clone();
        let call = make_call(transport);
        call.dial(
            vec![DialTarget::aor("sip:204@pbx.example")],
            DialOptions::default()
                .strategy(DialStrategy::Sequential)
                .timeout(20)
                .header("X-Trace", "abc"),
        )
        .await
        .expect("dial");

        let args = lock(&recorder.calls)[0].args.clone();
        assert_eq!(args["strategy"], "sequential");
        assert_eq!(args["timeout"], 20);
        assert_eq!(args["headers"], json!({ "X-Trace": "abc" }));

        // Nothing asked for, nothing sent: the server's own parallel / 30 s
        // defaults apply rather than a copy of them pinned here.
        call.dial(
            vec![DialTarget::aor("sip:204@pbx.example")],
            DialOptions::default(),
        )
        .await
        .expect("dial");
        let args = lock(&recorder.calls)[1].args.clone();
        assert_eq!(
            args,
            json!({ "targets": [{ "aor": "sip:204@pbx.example" }] })
        );
    }

    /// The identity and media arguments go out under the names the server
    /// parses, which is the whole point of them: a `From` the controller names
    /// is the difference between a carrier accepting an outbound call and
    /// challenging it for ever, and it cannot be sent as a plain header.
    #[tokio::test]
    async fn dial_sends_the_identity_and_media_arguments_under_the_servers_names() {
        let recorder = recorder(dial_result());
        let transport: Arc<dyn CommandTransport> = recorder.clone();
        let call = make_call(transport);
        call.dial(
            vec![DialTarget::uri("sip:+15550177@trunk.example")],
            DialOptions::default()
                .profile("rtp_to_srtp")
                .from("sip:+15550100@trunk.example")
                .from_display("Example Ltd")
                .p_asserted_identity("<sip:+15550100@trunk.example>")
                .privacy(OriginatePrivacy::Restricted),
        )
        .await
        .expect("dial");

        let args = lock(&recorder.calls)[0].args.clone();
        assert_eq!(args["profile"], "rtp_to_srtp");
        assert_eq!(args["from"], "sip:+15550100@trunk.example");
        assert_eq!(args["from_display"], "Example Ltd");
        assert_eq!(args["p_asserted_identity"], "<sip:+15550100@trunk.example>");
        assert_eq!(args["privacy"], "restricted");
    }

    fn recording_result() -> serde_json::Value {
        json!({ "channel": "ch1", "state": "recording", "recording_id": "rec-1" })
    }

    #[tokio::test]
    async fn record_start_sends_the_selectors_the_server_parses() {
        let recorder = recorder(recording_result());
        let transport: Arc<dyn CommandTransport> = recorder.clone();
        let call = make_call(transport);
        let recording = call
            .record_start(
                RecordOptions::default()
                    .direction(RecordDirection::Both)
                    .channels(RecordChannels::Stereo)
                    .max_duration_ms(60_000)
                    .silence_ms(4_000)
                    .path("/var/spool/siphon/greeting.ogg")
                    .format(RecordFormat::OggOpus)
                    .bitrate_bps(24_000),
            )
            .await
            .expect("record_start");

        let recorded = lock(&recorder.calls)[0].clone();
        assert_eq!(recorded.verb, "record_start");
        assert_eq!(recorded.target, json!({ "channel": "ch1" }));
        assert_eq!(
            recorded.args,
            json!({
                "direction": "both",
                "channels": "stereo",
                "max_duration_ms": 60_000,
                "silence_ms": 4_000,
                "path": "/var/spool/siphon/greeting.ogg",
                "format": "ogg_opus",
                "bitrate_bps": 24_000,
            })
        );
        assert_eq!(recording.recording_id.as_deref(), Some("rec-1"));
    }

    #[tokio::test]
    async fn an_unshaped_record_start_leaves_every_default_to_the_server() {
        // `ingress` + `mono` are the server's defaults. Sending them anyway would
        // pin this SDK's copy of them onto every recording, so a caller that
        // asked for nothing would stop tracking the server it is talking to.
        let recorder = recorder(recording_result());
        let transport: Arc<dyn CommandTransport> = recorder.clone();
        let call = make_call(transport);
        call.record_start(RecordOptions::default())
            .await
            .expect("record_start");
        assert_eq!(lock(&recorder.calls)[0].args, json!({}));
    }

    #[tokio::test]
    async fn fax_receive_sends_what_the_server_parses() {
        let recorder = recorder(json!({ "channel": "ch1", "state": "armed", "fax_id": "fax-1" }));
        let transport: Arc<dyn CommandTransport> = recorder.clone();
        let call = make_call(transport);
        let fax = call
            .fax_receive(
                crate::FaxOptions::new("/var/spool/fax/in.tif")
                    .t38(siphon_control_proto::fax::T38Policy::Never)
                    .station_id("+1 555 0100")
                    .ecm(false)
                    .max_rate(9_600),
            )
            .await
            .expect("fax_receive");
        assert_eq!(fax.fax_id, "fax-1");
        let recorded = lock(&recorder.calls)[0].clone();
        assert_eq!(recorded.verb, "fax_receive");
        assert_eq!(recorded.target, json!({ "channel": "ch1" }));
        assert_eq!(
            recorded.args,
            json!({
                "path": "/var/spool/fax/in.tif",
                "t38": "never",
                "station_id": "+1 555 0100",
                "ecm": false,
                "max_rate": 9600,
            })
        );
    }

    #[tokio::test]
    async fn fax_send_leaves_the_defaults_to_the_server_and_fax_stop_names_the_fax() {
        let recorder = recorder(json!({ "channel": "ch1", "fax_id": "fax-2" }));
        let transport: Arc<dyn CommandTransport> = recorder.clone();
        let call = make_call(transport);
        call.fax_send(crate::FaxOptions::new("/var/spool/fax/out.tif"))
            .await
            .expect("fax_send");
        call.fax_stop(Some("fax-2")).await.expect("fax_stop");
        call.fax_stop(None).await.expect("fax_stop");
        let calls = lock(&recorder.calls).clone();
        assert_eq!(calls[0].verb, "fax_send");
        assert_eq!(calls[0].args, json!({ "path": "/var/spool/fax/out.tif" }));
        assert_eq!(calls[1].verb, "fax_stop");
        assert_eq!(calls[1].args, json!({ "fax_id": "fax-2" }));
        assert_eq!(calls[2].args, json!({}));
    }

    #[tokio::test]
    async fn record_stop_names_one_recording_or_stops_every_one() {
        let recorder = recorder(json!({ "channel": "ch1", "state": "stopping" }));
        let transport: Arc<dyn CommandTransport> = recorder.clone();
        let call = make_call(transport);
        call.record_stop(Some("rec-1")).await.expect("record_stop");
        call.record_stop(None).await.expect("record_stop");

        let calls = lock(&recorder.calls).clone();
        assert_eq!(calls[0].verb, "record_stop");
        assert_eq!(calls[0].args, json!({ "recording_id": "rec-1" }));
        // Absent, not null — which is what makes the server stop every
        // recording on the call rather than one named `null`.
        assert_eq!(calls[1].args, json!({}));
    }

    #[tokio::test]
    async fn record_add_source_names_the_source_and_only_the_directions_asked_for() {
        let recorder = recorder(json!({ "channel": "ch1", "state": "added" }));
        let transport: Arc<dyn CommandTransport> = recorder.clone();
        let call = make_call(transport);
        call.record_add_source(
            "rec-1",
            "consult",
            SourceOptions::default()
                .ingress(SourceInput::Right)
                .egress(SourceInput::Left)
                .mute_owner_egress(),
        )
        .await
        .expect("record_add_source");
        call.record_add_source(
            "rec-1",
            "consult",
            SourceOptions::default().ingress(SourceInput::Left),
        )
        .await
        .expect("record_add_source");
        call.record_remove_source("rec-1", "consult")
            .await
            .expect("record_remove_source");

        let calls = lock(&recorder.calls).clone();
        assert_eq!(calls[0].verb, "record_add_source");
        assert_eq!(calls[0].target, json!({ "channel": "ch1" }));
        assert_eq!(
            calls[0].args,
            json!({
                "recording_id": "rec-1",
                "source_channel": "consult",
                "ingress": "right",
                "egress": "left",
                "owner_egress": "mute",
            })
        );
        // An unrecorded direction and the default owner egress stay absent:
        // the server's defaults, not this SDK's copy of them.
        assert_eq!(
            calls[1].args,
            json!({ "recording_id": "rec-1", "source_channel": "consult", "ingress": "left" })
        );
        assert_eq!(calls[2].verb, "record_remove_source");
        assert_eq!(
            calls[2].args,
            json!({ "recording_id": "rec-1", "source_channel": "consult" })
        );
    }

    fn streaming_result() -> serde_json::Value {
        json!({ "channel": "ch1", "state": "streaming" })
    }

    #[tokio::test]
    async fn stream_start_with_a_tee_sends_its_mode_and_wire_shape() {
        let recorder = recorder(streaming_result());
        let transport: Arc<dyn CommandTransport> = recorder.clone();
        let call = make_call(transport);
        call.stream_start_with(
            "wss://ai.example/stream",
            StreamOptions::tee()
                .direction(StreamDirection::Caller)
                .channels(StreamChannels::Mono)
                .sample_rate(16_000),
        )
        .await
        .expect("stream_start");

        let recorded = lock(&recorder.calls)[0].clone();
        assert_eq!(recorded.module.as_deref(), Some("sip"));
        assert_eq!(recorded.verb, "stream_start");
        assert_eq!(recorded.target, json!({ "channel": "ch1" }));
        assert_eq!(
            recorded.args,
            json!({
                "ws_uri": "wss://ai.example/stream",
                "mode": "tee",
                "direction": "caller",
                "channels": 1,
                "sample_rate": 16_000,
            })
        );
    }

    /// A named tee carries its `stream_id` on start and on its own stop; the
    /// default tee's stop names none.
    #[tokio::test]
    async fn a_named_tee_sends_its_stream_id_on_start_and_stop() {
        let recorder = recorder(streaming_result());
        let transport: Arc<dyn CommandTransport> = recorder.clone();
        let call = make_call(transport);
        call.stream_start_with(
            "wss://asr.example/t",
            StreamOptions::tee().stream_id("transcript"),
        )
        .await
        .expect("stream_start");
        call.stream_stop_tee("transcript")
            .await
            .expect("stream_stop");
        call.stream_stop().await.expect("stream_stop");

        let calls = lock(&recorder.calls).clone();
        assert_eq!(
            calls[0].args,
            json!({ "ws_uri": "wss://asr.example/t", "mode": "tee", "stream_id": "transcript" })
        );
        assert_eq!(calls[1].verb, "stream_stop");
        assert_eq!(
            calls[1].args,
            json!({ "mode": "tee", "stream_id": "transcript" })
        );
        assert_eq!(calls[2].args, json!({ "mode": "tee" }));
    }

    /// A bridge's metadata goes on the wire as the object itself.
    #[tokio::test]
    async fn stream_start_with_a_bridge_carries_its_metadata() {
        let recorder = recorder(json!({ "channel": "ch1", "state": "bridged" }));
        let transport: Arc<dyn CommandTransport> = recorder.clone();
        let call = make_call(transport);
        let metadata =
            crate::StreamMetadata::try_from(json!({ "reason": "breakout", "queue": "q1" }))
                .expect("object");
        call.stream_start_with(
            "wss://ai.example/agent",
            StreamOptions::bridge().metadata(metadata),
        )
        .await
        .expect("stream_start");
        assert_eq!(
            lock(&recorder.calls)[0].args,
            json!({
                "ws_uri": "wss://ai.example/agent",
                "mode": "bridge",
                "metadata": { "reason": "breakout", "queue": "q1" },
            })
        );
    }

    #[tokio::test]
    async fn stream_start_with_a_bridge_asks_for_the_takeover() {
        let recorder = recorder(json!({ "channel": "ch1", "state": "bridged" }));
        let transport: Arc<dyn CommandTransport> = recorder.clone();
        let call = make_call(transport);
        call.stream_start_with("wss://ai.example/agent", StreamOptions::bridge())
            .await
            .expect("stream_start");
        assert_eq!(
            lock(&recorder.calls)[0].args,
            json!({ "ws_uri": "wss://ai.example/agent", "mode": "bridge" })
        );
    }

    #[tokio::test]
    async fn stream_start_names_the_party_a_bridge_takes_and_who_hears_a_whisper() {
        let recorder = recorder(json!({ "channel": "ch1", "state": "bridged" }));
        let transport: Arc<dyn CommandTransport> = recorder.clone();
        let call = make_call(transport);
        call.stream_start_with(
            "wss://bot.example.com/s",
            StreamOptions::bridge().party(BridgeParty::Answerer),
        )
        .await
        .expect("stream_start");
        call.stream_start_with("wss://bot.example.com/s", StreamOptions::join())
            .await
            .expect("join");
        call.stream_start_with(
            "wss://bot.example.com/s",
            StreamOptions::whisper(BridgeParty::Offerer),
        )
        .await
        .expect("whisper");
        call.stream_stop_with(StreamMode::Join).await.expect("stop");
        let calls = lock(&recorder.calls);
        assert_eq!(
            calls[0].args,
            json!({ "ws_uri": "wss://bot.example.com/s", "mode": "bridge", "party": "answerer" })
        );
        assert_eq!(
            calls[1].args,
            json!({ "ws_uri": "wss://bot.example.com/s", "mode": "join" })
        );
        assert_eq!(
            calls[2].args,
            json!({ "ws_uri": "wss://bot.example.com/s", "mode": "join", "whisper_to": "offerer" })
        );
        assert_eq!(calls[3].args, json!({ "mode": "join" }));
        assert_eq!(StreamMode::from_name("JOIN"), Some(StreamMode::Join));
    }

    #[tokio::test]
    async fn play_dtmf_and_stop_name_the_party_that_hears_them() {
        let recorder = recorder(json!({ "channel": "ch1" }));
        let transport: Arc<dyn CommandTransport> = recorder.clone();
        let call = make_call(transport);
        let party = Some(BridgeParty::Offerer);
        call.play(
            PlaySource::tone("ringback"),
            PlayOptions {
                party,
                ..PlayOptions::default()
            },
        )
        .await
        .expect("play");
        call.dtmf(
            "5",
            DtmfOptions {
                party,
                ..DtmfOptions::default()
            },
        )
        .await
        .expect("dtmf");
        call.stop_party(BridgeParty::Offerer).await.expect("stop");
        call.play(PlaySource::tone("ringback"), PlayOptions::default())
            .await
            .expect("play");
        let calls = lock(&recorder.calls);
        assert_eq!(calls[0].args["party"], "offerer");
        assert_eq!(calls[1].args["party"], "offerer");
        assert_eq!(calls[1].args["digits"], "5");
        assert_eq!(calls[2].args, json!({ "party": "offerer" }));
        assert!(calls[3].args.get("party").is_none());
    }

    #[test]
    fn bridge_events_carry_the_party_and_mode() {
        let event = |kind: &str, payload: serde_json::Value| {
            CallEvent::from_frame(EventFrame::new(
                kind,
                "ch1",
                "ivr-app",
                "call-uuid",
                "sip@host",
                payload,
            ))
        };
        let started = event(
            "WsBridgeStarted",
            json!({ "from_tag": "a", "stream_id": "s", "ws_uri": "wss://bot.example.com/s",
                    "sample_rate": 16000, "party": "answerer" }),
        );
        assert_eq!(
            started
                .ws_bridge_started()
                .and_then(|payload| payload.party),
            Some(BridgeParty::Answerer)
        );
        let ended = event(
            "WsBridgeEnded",
            json!({ "from_tag": "a", "stream_id": "s", "reason": "restored",
                    "unexpected": false, "mode": "whisper", "whisper_to": "offerer" }),
        );
        let payload = ended.ws_bridge_ended().expect("typed");
        assert_eq!(payload.mode, Some(BridgeJoinMode::Whisper));
        assert_eq!(payload.whisper_to, Some(BridgeParty::Offerer));
        assert!(!payload.unexpected);
    }

    #[tokio::test]
    async fn stream_start_with_a_bridge_profile_sends_it() {
        let recorder = recorder(json!({ "channel": "ch1", "state": "bridged" }));
        let transport: Arc<dyn CommandTransport> = recorder.clone();
        let call = make_call(transport);
        call.stream_start_with(
            "wss://ai.example/agent",
            StreamOptions::bridge().profile("voice_ai"),
        )
        .await
        .expect("stream_start");
        assert_eq!(
            lock(&recorder.calls)[0].args,
            json!({ "ws_uri": "wss://ai.example/agent", "mode": "bridge", "profile": "voice_ai" })
        );
    }

    #[tokio::test]
    async fn stream_start_with_bridge_media_flags_sends_them() {
        let recorder = recorder(json!({ "channel": "ch1", "state": "bridged" }));
        let transport: Arc<dyn CommandTransport> = recorder.clone();
        let call = make_call(transport);
        call.stream_start_with(
            "wss://ai.example/agent",
            StreamOptions::bridge().profile("voice_ai").media_flags(
                siphon_control_proto::media_flags::MediaFlags {
                    echo_cancellation: Some(false),
                    ..Default::default()
                },
            ),
        )
        .await
        .expect("stream_start");
        assert_eq!(
            lock(&recorder.calls)[0].args,
            json!({
                "ws_uri": "wss://ai.example/agent",
                "mode": "bridge",
                "profile": "voice_ai",
                "media_flags": { "echo_cancellation": false },
            })
        );
    }

    #[tokio::test]
    async fn an_unshaped_stream_start_still_names_the_tee() {
        // A tee and a bridge are opposites, not two shapes of one stream, so
        // the mode goes out even when the caller asked for nothing: a server
        // whose default moved must not turn a transcription into a takeover.
        // The tee's shaping (direction, channels, rate) stays the server's.
        let recorder = recorder(streaming_result());
        let transport: Arc<dyn CommandTransport> = recorder.clone();
        let call = make_call(transport);
        call.stream_start_with("wss://ai.example/stream", StreamOptions::default())
            .await
            .expect("stream_start_with");
        call.stream_start("wss://ai.example/stream", None, None)
            .await
            .expect("stream_start");
        let calls = lock(&recorder.calls).clone();
        for recorded in &calls {
            assert_eq!(
                recorded.args,
                json!({ "ws_uri": "wss://ai.example/stream", "mode": "tee" })
            );
        }
        assert_eq!(calls.len(), 2);
    }

    #[tokio::test]
    async fn stream_stop_names_the_stream_it_detaches() {
        let recorder = recorder(json!({ "channel": "ch1", "state": "detached" }));
        let transport: Arc<dyn CommandTransport> = recorder.clone();
        let call = make_call(transport);
        call.stream_stop_with(StreamMode::Bridge)
            .await
            .expect("stream_stop bridge");
        call.stream_stop_with(StreamMode::Tee)
            .await
            .expect("stream_stop tee");
        call.stream_stop().await.expect("stream_stop");
        let calls = lock(&recorder.calls).clone();
        assert_eq!(calls[0].verb, "stream_stop");
        assert_eq!(calls[0].args, json!({ "mode": "bridge" }));
        assert_eq!(calls[1].args, json!({ "mode": "tee" }));
        assert_eq!(calls[2].args, json!({ "mode": "tee" }));
    }

    #[tokio::test]
    async fn stream_start_with_a_split_sends_its_rate_and_party_profiles() {
        let recorder = recorder(json!({ "channel": "ch1", "state": "split" }));
        let transport: Arc<dyn CommandTransport> = recorder.clone();
        let call = make_call(transport);
        call.stream_start_with(
            "wss://bot.example.net/call",
            StreamOptions::split()
                .sample_rate(24_000)
                .offerer_profile("denoise")
                .answerer_profile("denoise"),
        )
        .await
        .expect("stream_start");
        assert_eq!(
            lock(&recorder.calls)[0].args,
            json!({
                "ws_uri": "wss://bot.example.net/call",
                "mode": "split",
                "sample_rate": 24_000,
                "offerer_profile": "denoise",
                "answerer_profile": "denoise",
            })
        );
    }

    #[tokio::test]
    async fn a_bare_split_names_only_its_mode() {
        let recorder = recorder(json!({ "channel": "ch1", "state": "split" }));
        let transport: Arc<dyn CommandTransport> = recorder.clone();
        let call = make_call(transport);
        call.stream_start_with("wss://bot.example.net/call", StreamOptions::split())
            .await
            .expect("stream_start");
        call.stream_stop_with(StreamMode::Split)
            .await
            .expect("stream_stop");
        let calls = lock(&recorder.calls).clone();
        assert_eq!(
            calls[0].args,
            json!({ "ws_uri": "wss://bot.example.net/call", "mode": "split" })
        );
        assert_eq!(calls[1].verb, "stream_stop");
        assert_eq!(calls[1].args, json!({ "mode": "split" }));
    }

    fn call_event(name: &str, payload: serde_json::Value) -> CallEvent {
        CallEvent::from_frame(EventFrame::new(
            name,
            "ch1",
            "ivr-app",
            "call-uuid",
            "sip@host",
            payload,
        ))
    }

    #[test]
    fn the_split_events_have_typed_accessors_and_an_isolated_end_is_unexpected() {
        let started = call_event(
            "WsSplitStarted",
            json!({
                "from_tag": "tag-a", "stream_id": "split-1",
                "ws_uri": "wss://bot.example.net/call", "sample_rate": 16000,
                "channels": [
                    {"channel": 0, "party": "offerer", "sip_call_id": "caller@example.com"},
                    {"channel": 1, "party": "answerer", "sip_call_id": "phone@example.com"},
                ],
            }),
        );
        let payload = started.ws_split_started().expect("typed");
        assert_eq!(payload.sip_call_id_of(1), Some("phone@example.com"));
        assert!(started.ws_split_ended().is_none());
        assert!(!started.is_unexpected_stream_end());

        for (reason, isolated) in [
            ("detached", false),
            ("call_deleted", false),
            ("ws_closed", true),
        ] {
            let ended = call_event(
                "WsSplitEnded",
                json!({"from_tag": "tag-a", "stream_id": "split-1", "reason": reason,
                       "isolated": isolated}),
            );
            assert_eq!(ended.ws_split_ended().expect("typed").reason, reason);
            assert_eq!(ended.is_unexpected_stream_end(), isolated, "{reason}");
        }
    }

    #[test]
    fn stream_selectors_parse_their_wire_names() {
        assert_eq!(StreamMode::default(), StreamMode::Tee);
        assert_eq!(StreamMode::from_name("BRIDGE"), Some(StreamMode::Bridge));
        assert_eq!(StreamMode::from_name("tee"), Some(StreamMode::Tee));
        assert_eq!(StreamMode::from_name("Split"), Some(StreamMode::Split));
        assert_eq!(StreamMode::Split.as_str(), "split");
        assert_eq!(StreamMode::from_name("takeover"), None);
        assert_eq!(StreamMode::Bridge.as_str(), "bridge");
        assert_eq!(
            StreamDirection::from_name("Callee"),
            Some(StreamDirection::Callee)
        );
        assert_eq!(StreamDirection::from_name("inbound"), None);
        assert_eq!(StreamDirection::Both.as_str(), "both");
        assert_eq!(StreamChannels::from_count(2), Some(StreamChannels::Stereo));
        assert_eq!(StreamChannels::from_count(3), None);
        assert_eq!(StreamChannels::Mono.count(), 1);
    }
}
