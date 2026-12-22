//! The JSON that sits beside each capture file.
//!
//! `<leg-name>.json` is written after `<leg-name>.pcap` has its final name, so
//! a collector that sees the JSON can rely on the pcap. It says which call the
//! file belongs to, which leg it is, which other legs the call has (the A-leg's
//! sidecar, written last, is the complete list), when it started and ended, and
//! what became of the call's media. Field names are stable.
//!
//! `legs` lists every file the call was captured into. A file the pool could
//! not write (it is created and appended to off the writer thread, after the
//! sidecar's contents are fixed) is still listed: the write error is counted in
//! `siphon_pcap_spool_write_errors_total` and logged, so a reader must check
//! that the file exists. A leg refused at admission is never listed.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde_json::json;

use super::file::create_new_file;

/// One leg of a call, as listed in every sidecar of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegSummary {
    pub leg: String,
    pub sip_call_id: String,
    pub file: String,
}

/// What is known of a capture when its SIP side closes.
#[derive(Debug, Clone)]
pub struct SidecarSeed {
    /// The call's key: the A-leg's Call-ID.
    pub call_id: String,
    pub leg: String,
    pub sip_call_id: String,
    pub file: String,
    pub legs: Vec<LegSummary>,
    pub started: SystemTime,
    pub ended: SystemTime,
    /// SIP frames in the file.
    pub packets: u64,
    /// Diameter messages of the sessions bound to the call.
    pub diameter_messages: u64,
    /// SBI requests and responses in the file.
    pub sbi_messages: u64,
    pub dropped: u64,
}

/// What became of the media of a capture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MediaState {
    /// The call's capture has no media, or the engine refused none.
    SipOnly,
    /// The engine refused the capture request.
    EngineRefused,
    /// The engine's file never arrived in time.
    Missing,
    /// The engine's file is merged into the pcap.
    Merged { node: String, packets: u64 },
    /// The engine's file is beside the pcap, not in it.
    LeftSeparate {
        node: Option<String>,
        media_file: Option<PathBuf>,
    },
}

impl SidecarSeed {
    fn document(&self, media: &MediaState) -> serde_json::Value {
        let time = |at: SystemTime| {
            let since = at
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default();
            chrono::DateTime::from_timestamp(
                i64::try_from(since.as_secs()).unwrap_or(i64::MAX),
                since.subsec_nanos(),
            )
            .map(|stamp| stamp.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
            .unwrap_or_default()
        };
        let mut document = json!({
            "call_id": self.call_id,
            "leg": self.leg,
            "sip_call_id": self.sip_call_id,
            "file": self.file,
            "legs": self.legs.iter().map(|leg| json!({
                "leg": leg.leg,
                "sip_call_id": leg.sip_call_id,
                "file": leg.file,
            })).collect::<Vec<_>>(),
            "started": time(self.started),
            "ended": time(self.ended),
            "packets": self.packets,
            "diameter_messages": self.diameter_messages,
            "sbi_messages": self.sbi_messages,
            "dropped": self.dropped,
        });
        let fields = document.as_object_mut();
        if let Some(fields) = fields {
            match media {
                MediaState::SipOnly => {
                    fields.insert("media".into(), json!("sip_only"));
                }
                MediaState::EngineRefused => {
                    fields.insert("media".into(), json!("engine_refused"));
                }
                MediaState::Missing => {
                    fields.insert("media".into(), json!("missing"));
                }
                MediaState::Merged { node, packets } => {
                    fields.insert("media".into(), json!("merged"));
                    fields.insert("engine_node".into(), json!(node));
                    fields.insert("media_packets".into(), json!(packets));
                }
                MediaState::LeftSeparate { node, media_file } => {
                    fields.insert("media".into(), json!("left_separate"));
                    if let Some(node) = node {
                        fields.insert("engine_node".into(), json!(node));
                    }
                    if let Some(path) = media_file {
                        fields.insert("media_file".into(), json!(path.display().to_string()));
                    }
                }
            }
        }
        document
    }
}

/// The sidecar's path for the capture published at `pcap`.
pub fn sidecar_path(pcap: &Path) -> PathBuf {
    pcap.with_extension("json")
}

/// Write the sidecar of the capture published at `pcap`: a `.part`, then the
/// final name, with the capture's own file mode. With `sync` the data is made
/// durable here; a batch passes `false` and syncs the file system once.
pub fn write(
    seed: &SidecarSeed,
    media: &MediaState,
    pcap: &Path,
    mode: u32,
    sync: bool,
) -> std::io::Result<()> {
    let final_path = sidecar_path(pcap);
    let part = final_path.with_extension("json.part");
    let mut file = create_new_file(&part, mode)?;
    let text = serde_json::to_vec_pretty(&seed.document(media))?;
    let written = file
        .write_all(&text)
        .and_then(|()| if sync { file.sync_all() } else { Ok(()) });
    if let Err(error) = written {
        let _ = std::fs::remove_file(&part);
        return Err(error);
    }
    std::fs::rename(&part, &final_path).inspect_err(|_| {
        let _ = std::fs::remove_file(&part);
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed() -> SidecarSeed {
        SidecarSeed {
            call_id: "a@example.test".into(),
            leg: "b".into(),
            sip_call_id: "b@example.test".into(),
            file: "b_example.test.pcap".into(),
            legs: vec![
                LegSummary {
                    leg: "a".into(),
                    sip_call_id: "a@example.test".into(),
                    file: "a_example.test.pcap".into(),
                },
                LegSummary {
                    leg: "b".into(),
                    sip_call_id: "b@example.test".into(),
                    file: "b_example.test.pcap".into(),
                },
            ],
            started: SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000),
            ended: SystemTime::UNIX_EPOCH + std::time::Duration::from_millis(1_700_000_061_500),
            packets: 7,
            diameter_messages: 3,
            sbi_messages: 4,
            dropped: 1,
        }
    }

    #[test]
    fn the_document_has_the_stable_fields() {
        let document = seed().document(&MediaState::Merged {
            node: "node-one".into(),
            packets: 40,
        });
        assert_eq!(document["call_id"], "a@example.test");
        assert_eq!(document["leg"], "b");
        assert_eq!(document["sip_call_id"], "b@example.test");
        assert_eq!(document["file"], "b_example.test.pcap");
        assert_eq!(document["legs"][0]["leg"], "a");
        assert_eq!(document["legs"][1]["file"], "b_example.test.pcap");
        assert_eq!(document["started"], "2023-11-14T22:13:20.000Z");
        assert_eq!(document["ended"], "2023-11-14T22:14:21.500Z");
        assert_eq!(document["packets"], 7);
        assert_eq!(document["diameter_messages"], 3);
        assert_eq!(document["sbi_messages"], 4);
        assert_eq!(document["dropped"], 1);
        assert_eq!(document["media"], "merged");
        assert_eq!(document["engine_node"], "node-one");
    }

    #[test]
    fn every_media_state_has_its_value_and_a_separate_file_is_named() {
        for (state, value) in [
            (MediaState::SipOnly, "sip_only"),
            (MediaState::EngineRefused, "engine_refused"),
            (MediaState::Missing, "missing"),
        ] {
            let document = seed().document(&state);
            assert_eq!(document["media"], value);
            assert!(document.get("engine_node").is_none());
        }
        let document = seed().document(&MediaState::LeftSeparate {
            node: Some("n".into()),
            media_file: Some(PathBuf::from("/spool/x.n.media.pcap")),
        });
        assert_eq!(document["media"], "left_separate");
        assert_eq!(document["media_file"], "/spool/x.n.media.pcap");
        assert_eq!(document["engine_node"], "n");
    }

    #[test]
    fn it_is_written_beside_the_pcap_with_the_capture_mode_and_no_part_left() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().expect("tempdir");
        let pcap = directory.path().join("b_example.test.pcap");
        std::fs::write(&pcap, b"x").expect("pcap");
        write(&seed(), &MediaState::SipOnly, &pcap, 0o600, true).expect("written");
        let json = directory.path().join("b_example.test.json");
        let text = std::fs::read_to_string(&json).expect("read");
        assert!(text.contains("\"sip_only\""));
        assert_eq!(
            std::fs::metadata(&json).expect("meta").permissions().mode() & 0o777,
            0o600
        );
        assert!(!directory.path().join("b_example.test.json.part").exists());
    }
}
