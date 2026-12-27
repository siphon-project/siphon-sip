//! The typed `stream_start` / `stream_stop` surface: a WebSocket audio stream
//! on the call's anchored media. siphon-rtp backend only.
//!
//! Split from [`sip`](crate::sip) for the reason [`recording`](crate::recording)
//! is: that file is at its size budget.

use serde_json::json;

use siphon_control_proto::sip::{
    BridgeParty, SipEvent, SipVerb, WsSplitEndedPayload, WsSplitStartedPayload,
};

use crate::error::ControlError;
use crate::sip::{Call, CallEvent};
pub use crate::stream_metadata::StreamMetadata;

/// Which kind of WebSocket stream a `stream_start` / `stream_stop` addresses.
///
/// A **tee** is additive: a copy of the call's audio streams out and the call
/// keeps relaying. A **bridge** is a takeover: the WebSocket server becomes the
/// leg's far side and the call's own media path is unwired. A **split** takes
/// both legs of an answered two-party call to one duplex stereo socket, channel
/// 0 the offerer and channel 1 the answerer, and isolates the parties from each
/// other: each hears only what the server sends for them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum StreamMode {
    /// Stream a copy; the call keeps relaying.
    #[default]
    Tee,
    /// Hand the leg's media to the server. On a leg that already has one, the
    /// server re-points it in place.
    Bridge,
    /// Stream both legs of an answered two-party call to one duplex stereo
    /// socket and isolate the parties from each other. Needs an engine that
    /// lists `ws_split` (`unsupported_verb` otherwise). After a
    /// `WsSplitEnded` that is not `detached` or `call_deleted` the call stays
    /// isolated and silent until [`StreamMode::Split`] is stopped.
    Split,
    /// Add a bot to the call: both parties keep talking and hear it, or only
    /// the [`StreamOptions::whisper_to`] party (a whisper). Needs an engine
    /// that lists `ws_bridge_join` (`unsupported_verb` otherwise). Stopping
    /// it puts the call back on its relay.
    Join,
}

impl StreamMode {
    /// The wire token the server parses.
    pub const fn as_str(self) -> &'static str {
        match self {
            StreamMode::Tee => "tee",
            StreamMode::Bridge => "bridge",
            StreamMode::Split => "split",
            StreamMode::Join => "join",
        }
    }

    /// The mode called `name`, in any case: `tee`, `bridge`, `split` or `join`.
    pub fn from_name(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "tee" => Some(StreamMode::Tee),
            "bridge" => Some(StreamMode::Bridge),
            "split" => Some(StreamMode::Split),
            "join" => Some(StreamMode::Join),
            _ => None,
        }
    }
}

/// Which leg(s) a tee streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamDirection {
    /// Both legs — the server's default.
    Both,
    /// The offerer's audio only.
    Caller,
    /// The answerer's audio only.
    Callee,
}

impl StreamDirection {
    /// The wire token the server parses.
    pub const fn as_str(self) -> &'static str {
        match self {
            StreamDirection::Both => "both",
            StreamDirection::Caller => "caller",
            StreamDirection::Callee => "callee",
        }
    }

    /// The direction called `name`, in any case: `both`, `caller` or `callee`.
    pub fn from_name(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "both" => Some(StreamDirection::Both),
            "caller" => Some(StreamDirection::Caller),
            "callee" => Some(StreamDirection::Callee),
            _ => None,
        }
    }
}

/// The channel layout of a tee's audio.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamChannels {
    /// One mixed channel.
    Mono,
    /// Caller and callee on a channel each; only meaningful with
    /// [`StreamDirection::Both`].
    Stereo,
}

impl StreamChannels {
    /// The channel count the server parses (`1` or `2`).
    pub const fn count(self) -> u8 {
        match self {
            StreamChannels::Mono => 1,
            StreamChannels::Stereo => 2,
        }
    }

    /// The layout with `count` channels: `1` or `2`.
    pub const fn from_count(count: u8) -> Option<Self> {
        match count {
            1 => Some(StreamChannels::Mono),
            2 => Some(StreamChannels::Stereo),
            _ => None,
        }
    }
}

/// What [`Call::stream_start_with`] attaches.
///
/// `mode` always goes on the wire, the tee included. The shaping fields left
/// `None` take the server's own default rather than a copy of it pinned here.
///
/// `direction`, `channels` and `sample_rate` shape a **tee**. A bridge
/// negotiates its own wire shape with the server, which refuses any of them
/// alongside `mode: bridge` with `bad_request` rather than silently dropping
/// it. `profile` is the bridge's counterpart, refused on a tee the same way.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StreamOptions {
    /// Tee (the default) or bridge.
    pub mode: StreamMode,
    /// Which leg(s) a tee streams (`both` server-side when unset).
    pub direction: Option<StreamDirection>,
    /// A tee's channel layout (the engine's default when unset: stereo for
    /// both legs, mono for one).
    pub channels: Option<StreamChannels>,
    /// A tee's L16 sample rate in Hz: a multiple of 1000 within 8000–48000
    /// (the engine's default when unset). The server refuses anything else.
    pub sample_rate: Option<u32>,
    /// A bridge's media profile: the name of a profile on the server whose
    /// bridge settings (wire rate, noise suppression, echo cancellation, VAD,
    /// barge-in) the bridge runs with, as an `answer` with `ws_uri` would.
    /// Unset, the bridge runs at the leg's own rate with uplink processing
    /// off. An unknown name is `bad_request`.
    pub profile: Option<String>,
    /// A bridge's overrides of [`StreamOptions::profile`]'s settings, for this
    /// bridge only. They need a `profile` to merge over: without one, or on a
    /// tee, the server refuses them with `bad_request`.
    pub media_flags: Option<siphon_control_proto::media_flags::MediaFlags>,
    /// A split's offerer uplink: the name of a media profile whose
    /// `noise_suppression` runs on the offerer's audio before it is sent. The
    /// engine applies only that setting and refuses a profile that asks for
    /// more (echo cancellation, `ws_vad*`). An unknown name is `bad_request`.
    pub offerer_profile: Option<String>,
    /// A split's answerer uplink, as [`StreamOptions::offerer_profile`].
    pub answerer_profile: Option<String>,
    /// A bridge's per-attach object for the bot, handed to it as `metadata`
    /// in the `start` frame its socket opens with ([`StreamMetadata`]). A
    /// re-point sends its own, and none when unset. On a tee or a split the
    /// server refuses it with `bad_request`; an engine that cannot carry it
    /// answers [`crate::ControlError::is_unsupported_verb`], never dropping it.
    pub metadata: Option<StreamMetadata>,
    /// A tee's name, so one call can carry several tees (one transcribed, one
    /// to a second listener), up to 4. 1 to 64 bytes of `[A-Za-z0-9._:-]`;
    /// the server refuses anything else with `bad_request`, and refuses it on
    /// a bridge or a split. Unset is the call's default tee, as before.
    /// Starting a name that is already running re-points only that tee. An
    /// engine that cannot keep several tees answers `unsupported_verb` rather
    /// than replacing the default tee, and a fifth tee `invalid_state` with
    /// `details.token` `ws-tee-limit`. The tee's `WsTeeStarted` / `WsTeeEnded`
    /// carry it as `stream_id`.
    pub stream_id: Option<String>,
    /// The party a bridge takes over: the offerer (the default) or the
    /// answerer, which needs an engine that lists `ws_takeover_party`
    /// (`unsupported_verb` otherwise, never the offerer taken instead). The
    /// other party is parked and hears what [`crate::sip::Call::play`] sends
    /// it with the same `party`. Refused on every other mode.
    pub party: Option<BridgeParty>,
    /// The party that hears a [`StreamMode::Join`] bot alone: a whisper.
    /// Refused on every other mode.
    pub whisper_to: Option<BridgeParty>,
}

impl StreamOptions {
    /// An additive tee: a copy streams out, the call keeps relaying.
    pub fn tee() -> Self {
        Self::default()
    }

    /// A takeover bridge: the server becomes the leg's far side.
    pub fn bridge() -> Self {
        Self {
            mode: StreamMode::Bridge,
            ..Self::default()
        }
    }

    /// A split: both legs of the call to one duplex stereo socket, the parties
    /// isolated from each other. [`StreamOptions::sample_rate`] is 8000, 16000,
    /// 24000 or 48000 Hz here (the engine's default when unset); the server
    /// refuses any other with `bad_request`.
    pub fn split() -> Self {
        Self {
            mode: StreamMode::Split,
            ..Self::default()
        }
    }

    /// A bot that joins the call: both parties hear it and keep talking.
    pub fn join() -> Self {
        Self {
            mode: StreamMode::Join,
            ..Self::default()
        }
    }

    /// A bot that joins the call heard by `party` alone.
    pub fn whisper(party: BridgeParty) -> Self {
        Self {
            whisper_to: Some(party),
            ..Self::join()
        }
    }

    /// Take this party over (a bridge only).
    pub fn party(mut self, party: BridgeParty) -> Self {
        self.party = Some(party);
        self
    }

    /// Run noise suppression on the offerer's uplink, as this profile sets it.
    pub fn offerer_profile(mut self, name: impl Into<String>) -> Self {
        self.offerer_profile = Some(name.into());
        self
    }

    /// Run noise suppression on the answerer's uplink, as this profile sets it.
    pub fn answerer_profile(mut self, name: impl Into<String>) -> Self {
        self.answerer_profile = Some(name.into());
        self
    }

    /// Tee this side of the call.
    pub fn direction(mut self, direction: StreamDirection) -> Self {
        self.direction = Some(direction);
        self
    }

    /// Name this tee, beside the call's default one and any other named tee.
    pub fn stream_id(mut self, stream_id: impl Into<String>) -> Self {
        self.stream_id = Some(stream_id.into());
        self
    }

    /// Stream the tee with this channel layout.
    pub fn channels(mut self, channels: StreamChannels) -> Self {
        self.channels = Some(channels);
        self
    }

    /// Stream the tee at this sample rate, in Hz.
    pub fn sample_rate(mut self, hertz: u32) -> Self {
        self.sample_rate = Some(hertz);
        self
    }

    /// Run the bridge with this media profile's bridge settings.
    pub fn profile(mut self, name: impl Into<String>) -> Self {
        self.profile = Some(name.into());
        self
    }

    /// Override the profile's settings for this bridge.
    pub fn media_flags(mut self, flags: siphon_control_proto::media_flags::MediaFlags) -> Self {
        self.media_flags = Some(flags);
        self
    }

    /// Hand the bot this object in its `start` frame (a bridge only).
    pub fn metadata(mut self, metadata: StreamMetadata) -> Self {
        self.metadata = Some(metadata);
        self
    }
}

/// `party` on a verb's args, when one is named.
pub(crate) fn insert_party(
    args: &mut serde_json::Map<String, serde_json::Value>,
    party: Option<BridgeParty>,
) {
    if let Some(party) = party {
        args.insert("party".to_string(), json!(party.as_str()));
    }
}

/// The `stream_start` args. The untyped [`Call::stream_start`] and the typed
/// [`Call::stream_start_with`] both build their frame here, so the two cannot
/// drift apart on what goes out.
fn stream_start_args(
    ws_uri: &str,
    mode: StreamMode,
    direction: Option<&str>,
    channels: Option<u8>,
    sample_rate: Option<u32>,
    profile: Option<&str>,
    media_flags: Option<&siphon_control_proto::media_flags::MediaFlags>,
    party_profiles: (Option<&str>, Option<&str>),
    stream_id: Option<&str>,
) -> serde_json::Value {
    let mut args = serde_json::Map::new();
    args.insert("ws_uri".to_string(), json!(ws_uri));
    args.insert("mode".to_string(), json!(mode.as_str()));
    if let Some(direction) = direction {
        args.insert("direction".to_string(), json!(direction));
    }
    if let Some(channels) = channels {
        args.insert("channels".to_string(), json!(channels));
    }
    if let Some(sample_rate) = sample_rate {
        args.insert("sample_rate".to_string(), json!(sample_rate));
    }
    if let Some(profile) = profile {
        args.insert("profile".to_string(), json!(profile));
    }
    if let Some(media_flags) = media_flags {
        args.insert("media_flags".to_string(), media_flags.to_json());
    }
    let (offerer_profile, answerer_profile) = party_profiles;
    if let Some(offerer_profile) = offerer_profile {
        args.insert("offerer_profile".to_string(), json!(offerer_profile));
    }
    if let Some(answerer_profile) = answerer_profile {
        args.insert("answerer_profile".to_string(), json!(answerer_profile));
    }
    if let Some(stream_id) = stream_id {
        args.insert("stream_id".to_string(), json!(stream_id));
    }
    serde_json::Value::Object(args)
}

impl CallEvent {
    /// The typed [`WsSplitStartedPayload`] when this is a
    /// [`SipEvent::WsSplitStarted`] event, else `None`. Names the SIP party on
    /// each channel of the stream, which the engine itself cannot.
    pub fn ws_split_started(&self) -> Option<WsSplitStartedPayload> {
        if self.kind != SipEvent::WsSplitStarted {
            return None;
        }
        serde_json::from_value(self.payload.clone()).ok()
    }

    /// The typed [`WsSplitEndedPayload`] when this is a
    /// [`SipEvent::WsSplitEnded`] event, else `None`. Exactly one arrives per
    /// `WsSplitStarted`. When its `isolated` is true the call stays isolated
    /// and silent until the app calls `stream_stop_with(StreamMode::Split)`.
    pub fn ws_split_ended(&self) -> Option<WsSplitEndedPayload> {
        if self.kind != SipEvent::WsSplitEnded {
            return None;
        }
        serde_json::from_value(self.payload.clone()).ok()
    }
}

impl Call {
    /// Attach a WebSocket audio **tee**: stream a copy of the call's decoded
    /// audio to `ws_uri` while the call keeps relaying.
    ///
    /// `direction` is one of `"both"` (default) / `"caller"` / `"callee"`;
    /// `channels` is `1` (mixed mono) or `2` (caller/callee stereo, only
    /// meaningful with `"both"`). For a bridge or a sample rate, use
    /// [`Call::stream_start_with`].
    ///
    /// This sends `mode: "tee"` explicitly. A tee and a bridge are opposites,
    /// and a caller of this method asked for a tee: relying on the server's
    /// default would turn every transcription into a takeover, with both
    /// parties hearing silence, the day that default moved.
    ///
    /// `ws_uri` may use `{call_id}` / `{from_tag}` / `{from_user}` /
    /// `{to_user}`, which siphon expands before the engine sees it: `{call_id}`
    /// expands to the call's SIP Call-ID ([`Call::sip_call_id`]), not the
    /// control-plane call id. siphon-rtp backend only: rtpengine / rtpproxy
    /// answer [`ControlError::is_unsupported_verb`].
    pub async fn stream_start(
        &self,
        ws_uri: &str,
        direction: Option<&str>,
        channels: Option<u8>,
    ) -> Result<(), ControlError> {
        let args = stream_start_args(
            ws_uri,
            StreamMode::Tee,
            direction,
            channels,
            None,
            None,
            None,
            (None, None),
            None,
        );
        self.sip(SipVerb::StreamStart, args).await.map(drop)
    }

    /// Attach a WebSocket audio stream to `ws_uri`: a tee or a takeover bridge,
    /// as [`StreamOptions::mode`] says.
    ///
    /// ```no_run
    /// # use siphon_control_client::sip::{Call, StreamDirection, StreamOptions};
    /// # async fn example(call: &Call) -> Result<(), siphon_control_client::ControlError> {
    /// // Transcribe the caller at 16 kHz; the call keeps relaying. siphon
    /// // expands `{call_id}` to the call's SIP Call-ID.
    /// call.stream_start_with(
    ///     "wss://ai.example/stream/{call_id}",
    ///     StreamOptions::tee()
    ///         .direction(StreamDirection::Caller)
    ///         .sample_rate(16_000),
    /// )
    /// .await?;
    /// // Hand the leg to a voice agent; the agent is now the far side, with
    /// // the server's `voice_ai` profile's rate, echo cancellation and barge-in.
    /// call.stream_start_with(
    ///     "wss://ai.example/agent",
    ///     StreamOptions::bridge().profile("voice_ai"),
    /// )
    /// .await?;
    /// // Live translation: both parties of the call to one duplex socket,
    /// // channel 0 the offerer and channel 1 the answerer, each hearing only
    /// // what the server sends for them. `WsSplitStarted` names the SIP party
    /// // on each channel.
    /// call.stream_start_with(
    ///     "wss://translate.example/call",
    ///     StreamOptions::split().sample_rate(16_000),
    /// )
    /// .await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// A bridge on a leg that already has one re-points it in place. `ws_uri`
    /// is templated as for [`Call::stream_start`]: `{call_id}` expands to the
    /// call's SIP Call-ID. An unknown placeholder, or one the call has no
    /// value for, resolves to `bad_request`. A call with no anchored media session
    /// resolves to `not_found`; rtpengine / rtpproxy to
    /// [`ControlError::is_unsupported_verb`].
    pub async fn stream_start_with(
        &self,
        ws_uri: &str,
        options: StreamOptions,
    ) -> Result<(), ControlError> {
        let mut args = stream_start_args(
            ws_uri,
            options.mode,
            options.direction.map(StreamDirection::as_str),
            options.channels.map(StreamChannels::count),
            options.sample_rate,
            options.profile.as_deref(),
            options.media_flags.as_ref(),
            (
                options.offerer_profile.as_deref(),
                options.answerer_profile.as_deref(),
            ),
            options.stream_id.as_deref(),
        );
        if let Some(object) = args.as_object_mut() {
            if let Some(metadata) = &options.metadata {
                object.insert("metadata".to_string(), metadata.to_json());
            }
            insert_party(object, options.party);
            if let Some(whisper_to) = options.whisper_to {
                object.insert("whisper_to".to_string(), json!(whisper_to.as_str()));
            }
        }
        self.sip(SipVerb::StreamStart, args).await.map(drop)
    }

    /// Detach the WebSocket audio **tee** (idempotent on siphon-rtp). Sends
    /// `mode: "tee"` explicitly, for the reason [`Call::stream_start`] does.
    pub async fn stream_stop(&self) -> Result<(), ControlError> {
        self.stream_stop_with(StreamMode::Tee).await
    }

    /// Detach the WebSocket stream of `mode`.
    ///
    /// A tee detach is idempotent. A bridge detach is not: the engine refuses
    /// one where there is no relay to hand the call back to (a bridge
    /// negotiated through the profile's `ws_uri`, or a single-leg takeover),
    /// and that refusal surfaces as an error rather than an `Ok` that would
    /// leave a live call with no audio path.
    pub async fn stream_stop_with(&self, mode: StreamMode) -> Result<(), ControlError> {
        self.sip(SipVerb::StreamStop, json!({ "mode": mode.as_str() }))
            .await
            .map(drop)
    }

    /// Stop the prompt playing toward `party`: the parked party of a
    /// takeover. [`Call::stop`] stops the offerer's.
    pub async fn stop_party(&self, party: BridgeParty) -> Result<(), ControlError> {
        self.sip(SipVerb::Stop, json!({ "party": party.as_str() }))
            .await
            .map(drop)
    }

    /// Detach the tee named `stream_id` ([`StreamOptions::stream_id`]),
    /// leaving the call's default tee and every other named tee running.
    /// Idempotent on siphon-rtp. [`Call::stream_stop`] detaches the default
    /// tee.
    pub async fn stream_stop_tee(&self, stream_id: &str) -> Result<(), ControlError> {
        self.sip(
            SipVerb::StreamStop,
            json!({ "mode": StreamMode::Tee.as_str(), "stream_id": stream_id }),
        )
        .await
        .map(drop)
    }
}
