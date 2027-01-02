//! Fax on the control rail: the payloads of `FaxDetected`,
//! `FaxTransportChanged`, `FaxPage`, `FaxCompleted` and `FaxFailed`, and the
//! `t38` policy `fax_receive` / `fax_send` take.
//!
//! The media engine is the fax terminal of a call it answered itself. Arming
//! replies with the `fax_id` every fax event names. Under `t38: "prefer"` (the
//! default) the server re-INVITEs the caller to T.38 right after arming and
//! keeps the audio when the caller refuses; the caller's own switch is taken
//! either way. Each payload keeps fields a newer server adds in `extra`.

use serde::{Deserialize, Serialize};

/// How a fax gets onto T.38.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum T38Policy {
    /// The server re-INVITEs the caller to T.38 right after arming, and takes
    /// the caller's own switch.
    #[default]
    Prefer,
    /// The fax stays on audio (needs an engine that lists `fax_audio`).
    Never,
}

impl T38Policy {
    /// The wire token.
    pub const fn as_str(self) -> &'static str {
        match self {
            T38Policy::Prefer => "prefer",
            T38Policy::Never => "never",
        }
    }
}

/// A fax in progress, as `resync` reports it on a channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaxStatus {
    #[serde(default)]
    pub fax_id: String,
    /// `receive` or `send`.
    #[serde(default)]
    pub direction: String,
    #[serde(default)]
    pub t38: T38Policy,
    /// `t38` once switched; absent while still on audio.
    #[serde(default)]
    pub transport: Option<String>,
    /// Pages kept (receive) or confirmed (send) so far.
    #[serde(default)]
    pub pages: u32,
}

/// Payload of `FaxDetected`: a fax tone on a call with `fax_detection`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FaxDetectedPayload {
    /// `cng` (a fax calling, 1100 Hz) or `ced` (a fax answering, 2100 Hz).
    #[serde(default)]
    pub signal: String,
    /// The tone's measured frequency.
    #[serde(default)]
    pub frequency_hz: f64,
    /// Audio seen on the leg before the tone started.
    #[serde(default)]
    pub offset_ms: u64,
    /// The answerer's tag, on a call with one.
    #[serde(default)]
    pub to_tag: Option<String>,
    /// Fields a newer server adds.
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// Payload of `FaxTransportChanged`: the armed fax is on T.38.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaxTransportChangedPayload {
    #[serde(default)]
    pub fax_id: String,
    /// `t38`.
    #[serde(default)]
    pub transport: String,
    /// Fields a newer server adds.
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// One page: the payload of `FaxPage`, and each entry of
/// [`FaxCompletedPayload::pages`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaxPageReport {
    /// Absent inside [`FaxCompletedPayload::pages`].
    #[serde(default)]
    pub fax_id: Option<String>,
    /// `receive` or `send`.
    #[serde(default)]
    pub direction: Option<String>,
    /// 1-based page number.
    #[serde(default)]
    pub page: u32,
    #[serde(default)]
    pub width_px: u32,
    #[serde(default)]
    pub x_resolution: u32,
    #[serde(default)]
    pub y_resolution: u32,
    /// `mh`, `mr`, `mmr`.
    #[serde(default)]
    pub compression: String,
    #[serde(default)]
    pub lines: u32,
    #[serde(default)]
    pub bad_lines: u32,
    /// `confirmed`, `degraded` or `rejected` (sent again, not kept).
    #[serde(default)]
    pub result: String,
    /// Fields a newer server adds.
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// Payload of `FaxCompleted`. A received file is closed before it is sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaxCompletedPayload {
    #[serde(default)]
    pub fax_id: String,
    #[serde(default)]
    pub direction: String,
    /// The file written (receive) or sent.
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub pages: Vec<FaxPageReport>,
    /// The far machine's CSI or TSI.
    #[serde(default)]
    pub remote_station_id: Option<String>,
    #[serde(default)]
    pub transport: String,
    #[serde(default)]
    pub rate_bps: u32,
    #[serde(default)]
    pub ecm: bool,
    /// Fields a newer server adds.
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// Payload of `FaxFailed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaxFailedPayload {
    #[serde(default)]
    pub fax_id: String,
    #[serde(default)]
    pub direction: String,
    /// `stopped`, `call_ended`, `timeout`, `page_rejected`, `file_error`, ...
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub detail: Option<String>,
    #[serde(default)]
    pub pages_transferred: u32,
    /// Where the whole pages received before the failure were kept.
    #[serde(default)]
    pub partial_path: Option<String>,
    /// Fields a newer server adds.
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_payloads_read_what_the_server_sends() {
        let page: FaxPageReport = serde_json::from_value(json!({
            "fax_id": "fax-1", "direction": "receive", "page": 1, "width_px": 1728,
            "x_resolution": 204, "y_resolution": 98, "compression": "mr",
            "lines": 1143, "bad_lines": 0, "result": "confirmed",
        }))
        .expect("a page");
        assert_eq!(page.page, 1);
        assert_eq!(page.result, "confirmed");

        let completed: FaxCompletedPayload = serde_json::from_value(json!({
            "fax_id": "fax-1", "direction": "receive", "path": "/var/spool/fax/in.tif",
            "pages": [{"page": 1, "result": "confirmed"}], "transport": "t38",
            "rate_bps": 14400, "ecm": true, "remote_station_id": "+1 555 0100",
            "later_field": 7,
        }))
        .expect("completed");
        assert_eq!(completed.pages.len(), 1);
        assert_eq!(completed.extra["later_field"], 7);

        let failed: FaxFailedPayload = serde_json::from_value(json!({
            "fax_id": "fax-1", "direction": "send", "reason": "stopped", "pages_transferred": 2,
        }))
        .expect("failed");
        assert_eq!(failed.reason, "stopped");
        assert_eq!(failed.partial_path, None);

        let detected: FaxDetectedPayload = serde_json::from_value(json!({
            "signal": "cng", "frequency_hz": 1100.0, "offset_ms": 20,
        }))
        .expect("detected");
        assert_eq!(detected.signal, "cng");

        let changed: FaxTransportChangedPayload =
            serde_json::from_value(json!({"fax_id": "fax-1", "transport": "t38"}))
                .expect("changed");
        assert_eq!(changed.transport, "t38");
    }

    #[test]
    fn resync_reads_a_fax_in_progress_and_none() {
        let snapshot: crate::ChannelSnapshot = serde_json::from_value(json!({
            "channel": "ch1", "state": "answered",
            "fax": {"fax_id": "fax-1", "direction": "receive", "t38": "prefer",
                    "transport": "t38", "pages": 2},
        }))
        .expect("a snapshot");
        let fax = snapshot.fax.expect("a fax");
        assert_eq!(fax.fax_id, "fax-1");
        assert_eq!(fax.pages, 2);
        let snapshot: crate::ChannelSnapshot =
            serde_json::from_value(json!({"channel": "ch1", "fax": null})).expect("a snapshot");
        assert_eq!(snapshot.fax, None);
    }

    #[test]
    fn the_policy_is_its_wire_token() {
        assert_eq!(T38Policy::default(), T38Policy::Prefer);
        assert_eq!(T38Policy::Never.as_str(), "never");
        assert_eq!(
            serde_json::to_value(T38Policy::Prefer).expect("json"),
            json!("prefer")
        );
    }
}
