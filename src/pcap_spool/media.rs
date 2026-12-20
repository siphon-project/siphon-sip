//! The media half of a captured call: what is asked of the engine, and what is
//! known of its answer.
//!
//! siphon decides which calls are captured and what each file keeps; the media
//! engine writes the RTP/RTCP into a file of its own, named after the call's
//! capture name. A capture that includes media is a request the engine carries
//! ([`CaptureRequest`]), stamped on every command that identifies the call's
//! dialog ([`crate::rtpengine::NgFlags::stamp_capture`]).

use std::path::PathBuf;
use std::time::Duration;

pub use siphon_rtp_proto::{CapturePayload, CapturePayloadPolicy, CaptureRequest};

/// How long a finished SIP capture waits for the media engine to report its
/// file before it is published alone. A call's media capture ends with the call
/// at the engine, which reports it after renaming the file, normally within a
/// second of the call being torn down.
pub const DEFAULT_MEDIA_WAIT: Duration = Duration::from_secs(30);

/// Kinds of media a script may name in `payload`.
pub const PAYLOAD_KINDS: [&str; 3] = ["audio", "dtmf", "text"];

/// What a script's `payload={...}` changes of the configured policy: a kind it
/// leaves out keeps the configured value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PayloadOverride {
    pub audio: Option<CapturePayload>,
    pub dtmf: Option<CapturePayload>,
    pub text: Option<CapturePayload>,
}

impl PayloadOverride {
    /// `base` with this override's kinds replaced.
    pub fn apply(self, base: CapturePayloadPolicy) -> CapturePayloadPolicy {
        CapturePayloadPolicy {
            audio: self.audio.unwrap_or(base.audio),
            dtmf: self.dtmf.unwrap_or(base.dtmf),
            text: self.text.unwrap_or(base.text),
        }
    }

    /// Whether the script named no kind.
    pub fn is_empty(self) -> bool {
        self.audio.is_none() && self.dtmf.is_none() && self.text.is_none()
    }
}

/// What a script decided for one call's capture (`call.capture(...)`,
/// `request.capture(...)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaptureDecision {
    /// Capture the call's SIP signalling (`false` opts the call out).
    pub enabled: bool,
    /// Also capture its media.
    pub media: bool,
    /// What the media capture keeps, over the configured policy.
    pub payload: PayloadOverride,
    /// The decision is a B2BUA call's: its engine capture is one file per leg
    /// rather than one for the call.
    pub per_leg: bool,
}

impl CaptureDecision {
    /// A decision about the signalling alone.
    pub fn sip(enabled: bool) -> Self {
        Self {
            enabled,
            media: false,
            payload: PayloadOverride::default(),
            per_leg: false,
        }
    }

    /// This decision, as a B2BUA call's.
    pub fn per_leg(mut self) -> Self {
        self.per_leg = true;
        self
    }

    /// Whether the call is captured with its media.
    pub fn wants_media(&self) -> bool {
        self.enabled && self.media
    }
}

/// The media side of the spool's configuration.
#[derive(Debug, Clone, Copy)]
pub struct MediaSettings {
    /// Whether a call whose script says nothing is captured with its media
    /// (`capture.pcap.default: sip_and_media`).
    pub default_media: bool,
    /// The configured per-kind policy.
    pub payload: CapturePayloadPolicy,
    /// Fold the engine's file into the SIP file when it can be read here.
    pub merge: bool,
    /// How long a finished SIP capture waits for the engine's report.
    pub wait: Duration,
    /// Whether this node can capture media at all: the media backend is
    /// siphon-rtp. A script's `media=True` is refused when it is not.
    pub available: bool,
}

impl Default for MediaSettings {
    fn default() -> Self {
        Self {
            default_media: false,
            payload: CapturePayloadPolicy::default(),
            merge: true,
            wait: DEFAULT_MEDIA_WAIT,
            available: false,
        }
    }
}

/// The media engine's report that a call's capture file is closed
/// (`pcap_finalized`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaFinalized {
    /// The capture name the call was started with.
    pub name: String,
    /// The finished file, as the engine's host sees it.
    pub path: PathBuf,
    pub packets: u64,
    /// Packets the engine lost to a full writer queue; the file has gaps.
    pub dropped: u64,
    /// `stopped`, `call_deleted`, `write_error` or `unknown`.
    pub reason: &'static str,
}

impl MediaFinalized {
    /// Whether the engine ended the capture the way it was asked to and lost
    /// nothing.
    pub fn is_clean(&self) -> bool {
        matches!(self.reason, "stopped" | "call_deleted") && self.dropped == 0
    }

    /// The engine node a file name `<name>.<node>.media.pcap` says wrote it:
    /// the identity a log line is rate-limited by, since the report carries no
    /// peer address.
    pub fn node(&self) -> Option<String> {
        node_of(&self.name, &self.path)
    }
}

/// The node id in `<name>.<node>.media.pcap`, when `path` has that shape for
/// capture `name`.
pub fn node_of(name: &str, path: &std::path::Path) -> Option<String> {
    let file = path.file_name()?.to_str()?;
    let rest = file.strip_prefix(name)?.strip_prefix('.')?;
    let node = rest.strip_suffix(".media.pcap")?;
    (!node.is_empty()).then(|| node.to_string())
}

/// Whether `path` is the engine's media file for capture `name`: absolute, and
/// named `<name>.<node>.media.pcap`. The merge deletes the file afterwards, so
/// a path an event names is not trusted to be anything else.
pub fn is_media_file_of(name: &str, path: &std::path::Path) -> bool {
    path.is_absolute() && node_of(name, path).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_override_replaces_only_the_kinds_it_names() {
        let base = CapturePayloadPolicy::default();
        let applied = PayloadOverride {
            audio: Some(CapturePayload::Full),
            dtmf: None,
            text: Some(CapturePayload::HeaderOnly),
        }
        .apply(base);
        assert_eq!(applied.audio, CapturePayload::Full);
        assert_eq!(applied.dtmf, base.dtmf, "an omitted kind keeps the config");
        assert_eq!(applied.text, CapturePayload::HeaderOnly);
        assert_eq!(PayloadOverride::default().apply(base), base);
        assert!(PayloadOverride::default().is_empty());
    }

    #[test]
    fn a_decision_wants_media_only_when_it_captures_at_all() {
        let mut decision = CaptureDecision::sip(true);
        assert!(!decision.wants_media());
        decision.media = true;
        assert!(decision.wants_media());
        decision.enabled = false;
        assert!(!decision.wants_media(), "an opt-out opts out of media too");
    }

    #[test]
    fn the_engine_node_is_read_from_the_file_name() {
        let path = std::path::Path::new("/spool/2026-12-18/09/call-1.node-a.media.pcap");
        assert_eq!(node_of("call-1", path).as_deref(), Some("node-a"));
        // A name that holds dots stays whole.
        let dotted = std::path::Path::new("/spool/x/a.b@c.n1.media.pcap");
        assert_eq!(node_of("a.b@c", dotted).as_deref(), Some("n1"));
        assert_eq!(node_of("other", path), None);
        assert_eq!(
            node_of("call-1", std::path::Path::new("/spool/call-1.media.pcap")),
            None
        );
    }

    #[test]
    fn only_the_engines_own_file_shape_is_trusted() {
        let good = std::path::Path::new("/spool/call-1.n1.media.pcap");
        assert!(is_media_file_of("call-1", good));
        assert!(!is_media_file_of(
            "call-1",
            "relative/call-1.n1.media.pcap".as_ref()
        ));
        assert!(!is_media_file_of("call-1", "/etc/passwd".as_ref()));
        assert!(!is_media_file_of("call-1", "/spool/call-1.pcap".as_ref()));
        assert!(!is_media_file_of("call-2", good));
    }

    #[test]
    fn a_report_is_clean_only_for_an_ordered_end_with_nothing_lost() {
        let report = |reason, dropped| MediaFinalized {
            name: "c".into(),
            path: "/s/c.n.media.pcap".into(),
            packets: 10,
            dropped,
            reason,
        };
        assert!(report("stopped", 0).is_clean());
        assert!(report("call_deleted", 0).is_clean());
        assert!(!report("call_deleted", 1).is_clean());
        assert!(!report("write_error", 0).is_clean());
        assert!(!report("unknown", 0).is_clean());
    }
}
