//! What the test engine records of the per-call capture verbs
//! (`start_capture` / `stop_capture`), as an engine that lists `pcap_capture`
//! takes them: on a call it holds.
//!
//! `detail` of a recorded `start_capture` is `<name> audio=<..> dtmf=<..>
//! text=<..> coverage=<leg|call>`, the request exactly as it reached the wire;
//! a `stop_capture`'s is `coverage=<leg|call>`.

use siphon_rtp_proto::{CaptureCoverage, CapturePayload, Command};

use super::{NativeTestEngine, Recorded, NATIVE_ENGINE_FEATURES};

/// What `node_info` lists when the engine serves the capture verbs.
pub(crate) const NATIVE_ENGINE_PCAP_CAPTURE: &str = "pcap_capture";

/// What it lists when its `pcap_audio_max` allows `audio: full`.
pub(crate) const NATIVE_ENGINE_PCAP_CAPTURE_AUDIO_FULL: &str = "pcap_capture_audio_full";

fn mode(payload: CapturePayload) -> &'static str {
    match payload {
        CapturePayload::Full => "full",
        CapturePayload::HeaderOnly => "header_only",
    }
}

fn coverage(coverage: CaptureCoverage) -> &'static str {
    match coverage {
        CaptureCoverage::Call => "call",
        _ => "leg",
    }
}

/// What the engine records of a capture command.
pub(super) fn record(command: &Command) -> Option<Recorded> {
    match command {
        Command::StartCapture(start) => Some(Recorded {
            detail: Some(format!(
                "{} audio={} dtmf={} text={} coverage={}",
                start.capture.name,
                mode(start.capture.payload.audio),
                mode(start.capture.payload.dtmf),
                mode(start.capture.payload.text),
                coverage(start.capture.coverage),
            )),
            ..Recorded::new("start_capture", &start.call_id, &start.from_tag)
        }),
        Command::StopCapture(stop) => Some(Recorded {
            detail: Some(format!("coverage={}", coverage(stop.coverage))),
            ..Recorded::new("stop_capture", &stop.call_id, &stop.from_tag)
        }),
        _ => None,
    }
}

impl NativeTestEngine {
    /// [`NativeTestEngine::start`] for a siphon-rtp that lists `pcap_capture`:
    /// it takes `start_capture` / `stop_capture` on a call it holds.
    pub(crate) async fn start_with_pcap_capture() -> NativeTestEngine {
        let mut features = NATIVE_ENGINE_FEATURES.to_vec();
        features.push(NATIVE_ENGINE_PCAP_CAPTURE);
        NativeTestEngine::start_with_features(&features).await
    }

    /// [`NativeTestEngine::start_with_pcap_capture`] whose ceiling allows
    /// `audio: full`: it lists `pcap_capture_audio_full` too.
    pub(crate) async fn start_with_pcap_capture_audio_full() -> NativeTestEngine {
        let mut features = NATIVE_ENGINE_FEATURES.to_vec();
        features.extend([
            NATIVE_ENGINE_PCAP_CAPTURE,
            NATIVE_ENGINE_PCAP_CAPTURE_AUDIO_FULL,
        ]);
        NativeTestEngine::start_with_features(&features).await
    }
}
