//! The typed `record_start` / `record_stop` / `record_add_source` /
//! `record_remove_source` surface.
//!
//! Split from [`sip`](crate::sip) for the reason [`originate`](crate::originate)
//! is: that file is at its size budget.
//!
//! This records the call's **decoded** audio to a file, wav or Ogg Opus. It is not
//! `li.record()` / SIPREC, which hands a recording *server* its own leg; it
//! works on a single-leg engine-terminated call, which is what a voicemail box
//! is. siphon-rtp backend only.

use serde_json::json;

use siphon_control_proto::sip::SipVerb;

use crate::error::ControlError;
use crate::sip::Call;

/// Which side of the call to record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordDirection {
    /// What the parties **sent** — the server's default, and what a recorded
    /// message is.
    Ingress,
    /// What was sent **to** them.
    Egress,
    /// Both directions.
    Both,
}

impl RecordDirection {
    /// The wire token the server parses.
    pub const fn as_str(self) -> &'static str {
        match self {
            RecordDirection::Ingress => "ingress",
            RecordDirection::Egress => "egress",
            RecordDirection::Both => "both",
        }
    }

    /// The direction called `name`, in any case: `ingress`, `egress` or `both`.
    pub fn from_name(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "ingress" => Some(RecordDirection::Ingress),
            "egress" => Some(RecordDirection::Egress),
            "both" => Some(RecordDirection::Both),
            _ => None,
        }
    }
}

/// How many channels the recorded file carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordChannels {
    /// One mixed channel — the server's default.
    Mono,
    /// Two channels, one per side.
    Stereo,
}

impl RecordChannels {
    /// The wire token the server parses.
    pub const fn as_str(self) -> &'static str {
        match self {
            RecordChannels::Mono => "mono",
            RecordChannels::Stereo => "stereo",
        }
    }

    /// The layout called `name`, in any case: `mono` or `stereo`.
    pub fn from_name(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "mono" => Some(RecordChannels::Mono),
            "stereo" => Some(RecordChannels::Stereo),
            _ => None,
        }
    }
}

/// The file a recording is written as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordFormat {
    /// 16-bit linear PCM — the server's default, and what a voicemail box plays
    /// back.
    Wav,
    /// Opus in Ogg (RFC 7845): about a seventh of the size, for a recording
    /// that leaves the node. Needs an engine that writes it (siphon-rtp 0.15.0
    /// or later); the server refuses the verb on one that does not.
    OggOpus,
}

impl RecordFormat {
    /// The wire token the server parses.
    pub const fn as_str(self) -> &'static str {
        match self {
            RecordFormat::Wav => "wav",
            RecordFormat::OggOpus => "ogg_opus",
        }
    }

    /// The format called `name`, in any case: `wav` or `ogg_opus`.
    pub fn from_name(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "wav" => Some(RecordFormat::Wav),
            "ogg_opus" => Some(RecordFormat::OggOpus),
            _ => None,
        }
    }
}

/// Optional shaping for [`Call::record_start`]; every field left `None` takes
/// the server's own default rather than a copy of it pinned here.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecordOptions {
    /// Which side to record (`ingress` server-side when unset).
    pub direction: Option<RecordDirection>,
    /// The file's channel layout (`mono` server-side when unset).
    pub channels: Option<RecordChannels>,
    /// Stop after this many milliseconds of recording.
    pub max_duration_ms: Option<u64>,
    /// Stop after this many milliseconds of silence.
    pub silence_ms: Option<u64>,
    /// Where the engine writes the file.
    pub path: Option<String>,
    /// The file format (`wav` server-side when unset).
    pub format: Option<RecordFormat>,
    /// Opus target bitrate in bits per second, `ogg_opus` only. The server
    /// refuses it with `wav` and outside 6000 to 510000 (RFC 6716 §2.1.1);
    /// unset is its per-channel default.
    pub bitrate_bps: Option<u32>,
}

impl RecordOptions {
    /// Record this side of the call.
    pub fn direction(mut self, direction: RecordDirection) -> Self {
        self.direction = Some(direction);
        self
    }

    /// Write the file with this channel layout.
    pub fn channels(mut self, channels: RecordChannels) -> Self {
        self.channels = Some(channels);
        self
    }

    /// Stop after this many milliseconds — the "you have sixty seconds" bound.
    pub fn max_duration_ms(mut self, milliseconds: u64) -> Self {
        self.max_duration_ms = Some(milliseconds);
        self
    }

    /// Stop after this much silence — the "stop talking and we hang up" bound.
    pub fn silence_ms(mut self, milliseconds: u64) -> Self {
        self.silence_ms = Some(milliseconds);
        self
    }

    /// Write the file here.
    pub fn path(mut self, path: impl Into<String>) -> Self {
        self.path = Some(path.into());
        self
    }

    /// Write the file in this format.
    pub fn format(mut self, format: RecordFormat) -> Self {
        self.format = Some(format);
        self
    }

    /// Encode Opus at this many bits per second (`ogg_opus` only).
    pub fn bitrate_bps(mut self, bitrate_bps: u32) -> Self {
        self.bitrate_bps = Some(bitrate_bps);
        self
    }

    fn to_json(&self) -> serde_json::Value {
        let mut args = serde_json::Map::new();
        if let Some(direction) = self.direction {
            args.insert("direction".to_string(), json!(direction.as_str()));
        }
        if let Some(channels) = self.channels {
            args.insert("channels".to_string(), json!(channels.as_str()));
        }
        if let Some(max_duration_ms) = self.max_duration_ms {
            args.insert("max_duration_ms".to_string(), json!(max_duration_ms));
        }
        if let Some(silence_ms) = self.silence_ms {
            args.insert("silence_ms".to_string(), json!(silence_ms));
        }
        if let Some(path) = &self.path {
            args.insert("path".to_string(), json!(path));
        }
        if let Some(format) = self.format {
            args.insert("format".to_string(), json!(format.as_str()));
        }
        if let Some(bitrate_bps) = self.bitrate_bps {
            args.insert("bitrate_bps".to_string(), json!(bitrate_bps));
        }
        serde_json::Value::Object(args)
    }
}

/// What the server answers an accepted [`Call::record_start`] with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recording {
    /// The channel being recorded.
    pub channel: String,
    /// The id a later [`Call::record_stop`] and the `RecordingFinished` event
    /// carry. `None` only from a server that did not name one.
    pub recording_id: Option<String>,
}

impl Call {
    /// Record this call's decoded audio to a file: wav by default, or Ogg Opus
    /// with [`RecordOptions::format`].
    ///
    /// The reply names the `recording_id` a later [`Call::record_stop`]
    /// addresses. It is **not** the file: `RecordingFinished` fires when the
    /// file is *closed* and names its path, which is what an app that mails the
    /// audio has to wait for — acting on this reply races a half-written file.
    ///
    /// [`RecordOptions::max_duration_ms`] and [`RecordOptions::silence_ms`] are
    /// the two stop conditions a voicemail greeting announces, and the engine
    /// evaluates both where the decoded audio already is.
    ///
    /// ```no_run
    /// # use siphon_control_client::sip::{Call, RecordDirection, RecordOptions};
    /// # async fn example(call: &Call) -> Result<(), siphon_control_client::ControlError> {
    /// let recording = call
    ///     .record_start(
    ///         RecordOptions::default()
    ///             .direction(RecordDirection::Ingress)
    ///             .max_duration_ms(60_000)
    ///             .silence_ms(4_000),
    ///     )
    ///     .await?;
    /// println!("recording {:?}", recording.recording_id);
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// A call with no anchored media session resolves to `not_found`; a backend
    /// that is not siphon-rtp to [`ControlError::is_unsupported_verb`].
    pub async fn record_start(&self, options: RecordOptions) -> Result<Recording, ControlError> {
        let result = self.sip(SipVerb::RecordStart, options.to_json()).await?;
        Ok(Recording {
            channel: result
                .get("channel")
                .and_then(|value| value.as_str())
                .map(str::to_string)
                .unwrap_or_else(|| self.channel_id().to_string()),
            recording_id: result
                .get("recording_id")
                .and_then(|value| value.as_str())
                .map(str::to_string),
        })
    }

    /// Stop the recording named by `recording_id`, or **every** recording on
    /// this call when it is `None`.
    ///
    /// Resolves once the engine has accepted the stop. The file is not closed
    /// yet: `RecordingFinished` says that, and carries the path and the reason
    /// (`stopped`, `max_duration`, `silence`, `call_ended`, `error`).
    pub async fn record_stop(&self, recording_id: Option<&str>) -> Result<(), ControlError> {
        let mut args = serde_json::Map::new();
        if let Some(recording_id) = recording_id {
            args.insert("recording_id".to_string(), json!(recording_id));
        }
        self.sip(SipVerb::RecordStop, serde_json::Value::Object(args))
            .await
            .map(drop)
    }
}

/// Which channel of a running recording one direction of an added source is
/// summed into. A mono recording has one channel, and `Left` and `Right` both
/// mean it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SourceInput {
    /// Not recorded.
    #[default]
    None,
    /// The left channel.
    Left,
    /// The right channel.
    Right,
}

impl SourceInput {
    /// The wire token the server parses.
    pub const fn as_str(self) -> &'static str {
        match self {
            SourceInput::None => "none",
            SourceInput::Left => "left",
            SourceInput::Right => "right",
        }
    }

    /// The input called `name`, in any case: `none`, `left` or `right`.
    pub fn from_name(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "none" => Some(SourceInput::None),
            "left" => Some(SourceInput::Left),
            "right" => Some(SourceInput::Right),
            _ => None,
        }
    }
}

/// Where [`Call::record_add_source`] sums the source in. At least one of
/// `ingress` and `egress` must be recorded; the server refuses an add that
/// records nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SourceOptions {
    ingress: SourceInput,
    egress: SourceInput,
    mute_owner_egress: bool,
}

impl SourceOptions {
    /// Where what the source's party says goes.
    pub fn ingress(mut self, input: SourceInput) -> Self {
        self.ingress = input;
        self
    }

    /// Where what the source's party is sent goes (a bot's side of a consult).
    pub fn egress(mut self, input: SourceInput) -> Self {
        self.egress = input;
        self
    }

    /// Record silence in place of what this call is sent while the source is
    /// on: the consult replaces the hold music in the file, and the caller
    /// still hears it.
    pub fn mute_owner_egress(mut self) -> Self {
        self.mute_owner_egress = true;
        self
    }

    fn to_json(self, recording_id: &str, source_channel: &str) -> serde_json::Value {
        let mut args = serde_json::Map::new();
        args.insert("recording_id".to_string(), json!(recording_id));
        args.insert("source_channel".to_string(), json!(source_channel));
        for (key, input) in [("ingress", self.ingress), ("egress", self.egress)] {
            if input != SourceInput::None {
                args.insert(key.to_string(), json!(input.as_str()));
            }
        }
        if self.mute_owner_egress {
            args.insert("owner_egress".to_string(), json!("mute"));
        }
        serde_json::Value::Object(args)
    }
}

impl Call {
    /// Sum another channel this app owns into `recording_id`, a recording
    /// running on this call: a warm transfer's consult, on the caller's
    /// timeline, inside the hold.
    ///
    /// The recording never ends because of the source. `RecordingSourceRemoved`
    /// fires on this channel when the source comes off, with reason
    /// `requested`, `source_ended` (its call hung up) or `source_released` (its
    /// media moved where the recording cannot follow, as a bridge does).
    ///
    /// ```no_run
    /// # use siphon_control_client::sip::{Call, SourceInput, SourceOptions};
    /// # async fn example(caller: &Call, consult: &Call) -> Result<(), siphon_control_client::ControlError> {
    /// caller
    ///     .record_add_source(
    ///         "rec-1",
    ///         consult.channel_id(),
    ///         SourceOptions::default()
    ///             .ingress(SourceInput::Right)
    ///             .egress(SourceInput::Right)
    ///             .mute_owner_egress(),
    ///     )
    ///     .await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// A channel of another app is `forbidden`; a recording that is not a
    /// running single-call wav or Ogg Opus recording, a duplicate source or a
    /// source on another engine instance is refused with the reason. A backend
    /// that is not siphon-rtp 1.4.0+ resolves to
    /// [`ControlError::is_unsupported_verb`].
    pub async fn record_add_source(
        &self,
        recording_id: &str,
        source_channel: &str,
        options: SourceOptions,
    ) -> Result<(), ControlError> {
        self.sip(
            SipVerb::RecordAddSource,
            options.to_json(recording_id, source_channel),
        )
        .await
        .map(drop)
    }

    /// Take `source_channel` off `recording_id`; the recording goes on.
    /// Resolves on the accept, and `RecordingSourceRemoved` with reason
    /// `requested` follows.
    pub async fn record_remove_source(
        &self,
        recording_id: &str,
        source_channel: &str,
    ) -> Result<(), ControlError> {
        self.sip(
            SipVerb::RecordRemoveSource,
            json!({ "recording_id": recording_id, "source_channel": source_channel }),
        )
        .await
        .map(drop)
    }
}
