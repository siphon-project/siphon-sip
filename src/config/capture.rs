//! `capture:` per-call packet-capture spool.

use serde::Deserialize;
use std::path::Path;

// ---------------------------------------------------------------------------
// capture.pcap — per-call pcap files in a spool directory
// ---------------------------------------------------------------------------

/// Top-level `capture:` block.
///
/// ```yaml
/// capture:
///   pcap:
///     directory: /var/spool/siphon/pcap
///     layout: "%Y-%m-%d/%H"
///     default: sip                 # off | sip | sip_and_media
///     media_payload: { audio: header_only, dtmf: full, text: full }
///     merge: true
///     media_wait_secs: 30
///     open_call_max_secs: 14400
///     retention:
///       max_age_hours: 168
///       max_total_size_mb: 51200
///       sweep_interval_secs: 300
///     queue_messages: 65536
///     include: [diameter]
/// ```
#[derive(Debug, Deserialize, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct CaptureConfig {
    /// Per-call pcap spool. Absent: the feature is off and a script's
    /// `call.capture(True)` is refused with an error.
    pub pcap: Option<PcapCaptureConfig>,
}

impl super::Config {
    /// Whether `media.backend` is the native engine, the one that captures
    /// media. An absent `media:` block drives no engine at all.
    pub fn media_backend_is_siphon_rtp(&self) -> bool {
        self.media
            .as_ref()
            .is_some_and(|media| media.backend() == super::MediaBackendKind::SiphonRtp)
    }

    /// Refuse a `capture:` block that cannot work on this node's media backend.
    pub(super) fn validate_capture(&self) -> crate::error::Result<()> {
        self.capture
            .validate(self.media_backend_is_siphon_rtp())
            .map_err(crate::error::SiphonError::Config)
    }
}

impl CaptureConfig {
    /// Refuse what cannot work, naming the field. Touches the filesystem when
    /// `pcap` is set: see [`PcapCaptureConfig::validate`].
    pub fn validate(&self, media_backend_is_siphon_rtp: bool) -> Result<(), String> {
        match &self.pcap {
            Some(pcap) => pcap.validate(media_backend_is_siphon_rtp),
            None => Ok(()),
        }
    }
}

/// What a call is captured with by default, before a script overrides it.
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum PcapDefaultMode {
    /// No call is captured unless the script asks (`call.capture(True)`).
    #[default]
    Off,
    /// Every call's SIP signalling is captured.
    Sip,
    /// SIP and media: every call's media is captured by the media engine too
    /// (`media.backend: siphon-rtp`), which takes every call off the in-kernel
    /// fast path.
    SipAndMedia,
}

/// How much of a media kind's payload a capture keeps.
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PcapPayloadMode {
    /// The packet as received, decrypted on a secure call.
    Full,
    /// The packet up to the end of its RTP header: its length, sequence,
    /// timestamp and SSRC are in the file, its content is not.
    HeaderOnly,
}

impl PcapPayloadMode {
    pub fn to_proto(self) -> siphon_rtp_proto::CapturePayload {
        match self {
            Self::Full => siphon_rtp_proto::CapturePayload::Full,
            Self::HeaderOnly => siphon_rtp_proto::CapturePayload::HeaderOnly,
        }
    }
}

/// `capture.pcap.media_payload:` — what a media capture keeps per kind of
/// media. A kind left out keeps its default. There is no `video` key: no video
/// is captured.
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PcapMediaPayloadConfig {
    /// Voice packets, comfort noise included. Default `header_only`: the
    /// content of a call is not written unless asked for.
    #[serde(default = "default_audio_payload")]
    pub audio: PcapPayloadMode,
    /// RFC 4733 telephone events (the digits). Default `full`.
    #[serde(default = "default_full_payload")]
    pub dtmf: PcapPayloadMode,
    /// RFC 4103 real-time text. Default `full`.
    #[serde(default = "default_full_payload")]
    pub text: PcapPayloadMode,
}

impl Default for PcapMediaPayloadConfig {
    fn default() -> Self {
        Self {
            audio: default_audio_payload(),
            dtmf: default_full_payload(),
            text: default_full_payload(),
        }
    }
}

impl PcapMediaPayloadConfig {
    /// The request the media engine is sent.
    pub fn to_policy(self) -> siphon_rtp_proto::CapturePayloadPolicy {
        siphon_rtp_proto::CapturePayloadPolicy {
            audio: self.audio.to_proto(),
            dtmf: self.dtmf.to_proto(),
            text: self.text.to_proto(),
        }
    }
}

fn default_audio_payload() -> PcapPayloadMode {
    PcapPayloadMode::HeaderOnly
}

fn default_full_payload() -> PcapPayloadMode {
    PcapPayloadMode::Full
}

/// `capture.pcap:` — where per-call pcap files land and how long they stay.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct PcapCaptureConfig {
    /// Spool directory. Created when missing; must be writable (checked at
    /// load, because a capture that cannot write is a silent loss).
    pub directory: String,
    /// Sub-directory layout under `directory`, in UTC. Supported tokens:
    /// `%Y`, `%m`, `%d`, `%H`, joined by `/`, `-`, `_` or `.`.
    #[serde(default = "default_layout")]
    pub layout: String,
    /// Default for calls whose script says nothing: `off`, `sip` or
    /// `sip_and_media`.
    #[serde(default)]
    pub default: PcapDefaultMode,
    /// What a media capture keeps per kind of media. Only meaningful with
    /// `media.backend: siphon-rtp`; set with another backend it is refused at
    /// load rather than ignored.
    pub media_payload: Option<PcapMediaPayloadConfig>,
    /// Merge the media engine's file into the call's SIP file when this host
    /// can read it, so one `<name>.pcap` holds the call. Default `true`. Off,
    /// or with the engine's spool on another host, the two files stay apart,
    /// named alike. Only meaningful with `media.backend: siphon-rtp`.
    pub merge: Option<bool>,
    /// How long a finished SIP capture waits for the media engine's report of
    /// its file before it is published alone. Default 30. Only meaningful with
    /// `media.backend: siphon-rtp` and `merge: true`.
    pub media_wait_secs: Option<u64>,
    /// Permissions of every capture file, as an octal string. A capture holds
    /// credentials, identities and SDP and possibly voice, so the default is
    /// `"0600"` (owner only). Open it (`"0640"`) only for a pickup job that
    /// runs as another user in a shared group. Must keep owner read and write.
    pub file_mode: Option<String>,
    /// Permissions of the folders the layout creates, as an octal string.
    /// Default `"0700"`. Must keep owner read, write and search.
    pub directory_mode: Option<String>,
    /// Orphan guard: a capture whose call never ended is closed after this
    /// many seconds. Default 14400 (4 h).
    #[serde(default = "default_open_call_max_secs")]
    pub open_call_max_secs: u64,
    /// Retention sweep over the finished files in `directory`.
    #[serde(default)]
    pub retention: PcapRetentionConfig,
    /// Writer queue depth, in messages. A message that finds it full is
    /// dropped and counted (`siphon_pcap_spool_dropped_total`); SIP is never
    /// blocked. A new capture is refused (counted as uncaptured) once the
    /// queue is three quarters full, so the rest is for the frames of the
    /// captures already open; the same number bounds the files waiting to be
    /// written, and 16 KiB of held packets per message bounds their memory.
    /// Default 65536.
    #[serde(default = "default_queue_messages")]
    pub queue_messages: usize,
    /// Signalling besides SIP written into a captured call's file. Default
    /// `[diameter, sbi]` (the default): the Diameter sessions bound to the
    /// call (Rx, Ro, Rf, or any request a script sends with `call_id=`),
    /// secrets zeroed, and the SBI exchanges run for it (the Npcf app session
    /// of `sbi.create_session(sip_call_id=)` with its update, delete and the
    /// PCF's notifications, and `sbi.discover_pcf_binding(sip_call_id=)`),
    /// credentials redacted. `[]` keeps the file SIP and media only.
    #[serde(default = "default_include")]
    pub include: Vec<PcapSignalling>,
}

/// Signalling a capture can hold besides SIP (`capture.pcap.include`).
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PcapSignalling {
    /// Diameter messages of the sessions bound to the call.
    Diameter,
    /// SBI (HTTP/2) exchanges run for the call.
    Sbi,
}

fn default_include() -> Vec<PcapSignalling> {
    vec![PcapSignalling::Diameter, PcapSignalling::Sbi]
}

/// `capture.pcap.retention:` — the spool's bounds.
#[derive(Debug, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PcapRetentionConfig {
    /// Delete finished files older than this many hours. `0` keeps by age
    /// forever. Default 168 (7 days).
    #[serde(default = "default_max_age_hours")]
    pub max_age_hours: u64,
    /// Delete the oldest finished files while the spool is over this many
    /// MiB. `0` sets no size bound. Default 51200 (50 GiB).
    #[serde(default = "default_max_total_size_mb")]
    pub max_total_size_mb: u64,
    /// Seconds between sweeps. Must be above zero. Default 300.
    #[serde(default = "default_sweep_interval_secs")]
    pub sweep_interval_secs: u64,
}

impl Default for PcapRetentionConfig {
    fn default() -> Self {
        Self {
            max_age_hours: default_max_age_hours(),
            max_total_size_mb: default_max_total_size_mb(),
            sweep_interval_secs: default_sweep_interval_secs(),
        }
    }
}

/// How long a finished SIP capture waits for the media engine's report.
const DEFAULT_MEDIA_WAIT_SECS: u64 = 30;

fn default_layout() -> String {
    "%Y-%m-%d/%H".to_string()
}

fn default_open_call_max_secs() -> u64 {
    14_400
}

fn default_queue_messages() -> usize {
    65_536
}

fn default_max_age_hours() -> u64 {
    168
}

fn default_max_total_size_mb() -> u64 {
    51_200
}

fn default_sweep_interval_secs() -> u64 {
    300
}

/// The layout tokens a spool path may contain. Anything else is refused so a
/// typo does not land files in a directory literally named `%Z`.
const LAYOUT_TOKENS: [&str; 4] = ["%Y", "%m", "%d", "%H"];

impl PcapCaptureConfig {
    /// The per-kind policy a media capture starts from.
    pub fn media_payload_policy(&self) -> siphon_rtp_proto::CapturePayloadPolicy {
        self.media_payload.unwrap_or_default().to_policy()
    }

    /// Whether `include` names `signalling`.
    pub fn includes(&self, signalling: PcapSignalling) -> bool {
        self.include.contains(&signalling)
    }

    /// Whether the engine's file is merged into the SIP file.
    pub fn merge_enabled(&self) -> bool {
        self.merge.unwrap_or(true)
    }

    /// The mode capture files are created with: `file_mode`, else `0600`.
    pub fn file_mode_bits(&self) -> u32 {
        self.file_mode
            .as_deref()
            .and_then(|text| parse_mode(text).ok())
            .unwrap_or(0o600)
    }

    /// The mode capture folders are created with: `directory_mode`, else `0700`.
    pub fn directory_mode_bits(&self) -> u32 {
        self.directory_mode
            .as_deref()
            .and_then(|text| parse_mode(text).ok())
            .unwrap_or(0o700)
    }

    /// How long a finished SIP capture waits for the engine's report.
    pub fn media_wait(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.media_wait_secs.unwrap_or(DEFAULT_MEDIA_WAIT_SECS))
    }

    /// Refuse what cannot work, naming the field. Touches the filesystem: the
    /// directory is created when missing and must accept a file.
    ///
    /// `media_backend_is_siphon_rtp` is whether `media.backend` is the native
    /// engine, the only one that captures media.
    pub fn validate(&self, media_backend_is_siphon_rtp: bool) -> Result<(), String> {
        if !media_backend_is_siphon_rtp {
            if self.default == PcapDefaultMode::SipAndMedia {
                return Err(
                    "capture.pcap.default is sip_and_media, but media capture needs \
                     `media.backend: siphon-rtp` and this node drives another media engine. \
                     Use `default: sip`, or switch the media backend."
                        .to_string(),
                );
            }
            for (key, set) in [
                ("media_payload", self.media_payload.is_some()),
                ("merge", self.merge.is_some()),
                ("media_wait_secs", self.media_wait_secs.is_some()),
            ] {
                if set {
                    return Err(format!(
                        "capture.pcap.{key} is set, but media capture needs `media.backend: \
                         siphon-rtp` and this node drives another media engine; remove it."
                    ));
                }
            }
        }
        if self.media_wait_secs == Some(0) {
            return Err(
                "capture.pcap.media_wait_secs must be above zero: it is how long a finished \
                 SIP capture waits for the media engine's file"
                    .to_string(),
            );
        }
        for (key, text, owner) in [
            ("file_mode", &self.file_mode, 0o600),
            ("directory_mode", &self.directory_mode, 0o700),
        ] {
            let Some(text) = text else { continue };
            let mode = parse_mode(text)
                .map_err(|reason| format!("capture.pcap.{key} {text:?}: {reason}"))?;
            if mode & owner != owner {
                return Err(format!(
                    "capture.pcap.{key} {text:?} must keep the owner's access ({owner:03o}): \
                     siphon could not write or finish its own captures otherwise"
                ));
            }
        }
        if self.directory.trim().is_empty() {
            return Err("capture.pcap.directory must not be empty".to_string());
        }
        validate_layout(&self.layout)?;
        if self.open_call_max_secs == 0 {
            return Err(
                "capture.pcap.open_call_max_secs must be above zero: it is what closes a \
                 capture whose call never ended."
                    .to_string(),
            );
        }
        if self.queue_messages == 0 {
            return Err("capture.pcap.queue_messages must be above zero".to_string());
        }
        if self.retention.sweep_interval_secs == 0 {
            return Err(
                "capture.pcap.retention.sweep_interval_secs must be above zero".to_string(),
            );
        }
        ensure_writable(Path::new(&self.directory), self.directory_mode_bits())
    }
}

/// An octal permission string such as `"0640"`: digits 0 to 7 and no more than
/// `0777`, so no setuid, setgid or sticky bit can be asked for.
fn parse_mode(text: &str) -> Result<u32, String> {
    let digits = text.trim();
    if digits.is_empty() || !digits.chars().all(|digit| ('0'..='7').contains(&digit)) {
        return Err("must be an octal mode such as \"0640\"".to_string());
    }
    match u32::from_str_radix(digits, 8) {
        Ok(mode) if mode <= 0o777 => Ok(mode),
        _ => Err("must be at most 0777".to_string()),
    }
}

/// Check a layout string: tokens from [`LAYOUT_TOKENS`], separators, and
/// nothing that climbs out of the spool directory.
pub fn validate_layout(layout: &str) -> Result<(), String> {
    if layout.starts_with('/') {
        return Err(format!(
            "capture.pcap.layout {layout:?} must be relative to the spool directory"
        ));
    }
    if layout.split('/').any(|part| part == ".." || part == ".") {
        return Err(format!(
            "capture.pcap.layout {layout:?} must not contain `.` or `..` path parts"
        ));
    }
    let mut rest = layout;
    while let Some(position) = rest.find('%') {
        let token = rest.get(position..position + 2).unwrap_or("%");
        if !LAYOUT_TOKENS.contains(&token) {
            return Err(format!(
                "capture.pcap.layout {layout:?} has the unsupported token {token:?}; \
                 supported: %Y %m %d %H"
            ));
        }
        rest = &rest[position + 2..];
    }
    let literal_ok = |character: char| {
        character.is_ascii_alphanumeric() || matches!(character, '/' | '-' | '_' | '.' | '%')
    };
    if !layout.chars().all(literal_ok) {
        return Err(format!(
            "capture.pcap.layout {layout:?} may only contain letters, digits, `/ - _ .` and \
             the tokens %Y %m %d %H"
        ));
    }
    Ok(())
}

/// Create `directory` when missing and prove a file can be written in it.
fn ensure_writable(directory: &Path, directory_mode: u32) -> Result<(), String> {
    crate::pcap_spool::create_directories(directory, directory_mode).map_err(|error| {
        format!(
            "capture.pcap.directory {} cannot be created: {error}",
            directory.display()
        )
    })?;
    let probe = directory.join(format!(".siphon-write-probe-{}", std::process::id()));
    std::fs::write(&probe, b"").map_err(|error| {
        format!(
            "capture.pcap.directory {} is not writable: {error}",
            directory.display()
        )
    })?;
    // A probe left behind is clutter, not a failure.
    let _ = std::fs::remove_file(&probe);
    Ok(())
}
