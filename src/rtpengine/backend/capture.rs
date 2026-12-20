//! The per-call media capture verbs on a [`MediaBackend`].

use super::{MediaBackend, RtpEngineError};

impl MediaBackend {
    /// Begin capturing a live call's media into the engine's pcap spool.
    ///
    /// A native `siphon-rtp` extension, refused rather than hollow-successful
    /// on the others: an `Ok(())` from a backend that cannot capture would read
    /// as "the media is being recorded" while nothing is.
    pub async fn start_capture(
        &self,
        call_id: &str,
        from_tag: &str,
        request: &siphon_rtp_proto::CaptureRequest,
    ) -> Result<(), RtpEngineError> {
        match self {
            Self::SiphonRtp(client) => client.start_capture(call_id, from_tag, request).await,
            Self::RtpEngine(_) => Err(RtpEngineError::Unsupported {
                operation: "capture_start",
                backend: "rtpengine",
            }),
            Self::RtpProxy(_) => Err(RtpEngineError::Unsupported {
                operation: "capture_start",
                backend: "rtpproxy",
            }),
        }
    }

    /// End a call's media capture and finalise its file. Idempotent on
    /// siphon-rtp; unsupported on the other backends for the same reason as
    /// [`Self::start_capture`].
    pub async fn stop_capture(
        &self,
        call_id: &str,
        from_tag: &str,
        coverage: siphon_rtp_proto::CaptureCoverage,
    ) -> Result<(), RtpEngineError> {
        match self {
            Self::SiphonRtp(client) => client.stop_capture(call_id, from_tag, coverage).await,
            Self::RtpEngine(_) => Err(RtpEngineError::Unsupported {
                operation: "capture_stop",
                backend: "rtpengine",
            }),
            Self::RtpProxy(_) => Err(RtpEngineError::Unsupported {
                operation: "capture_stop",
                backend: "rtpproxy",
            }),
        }
    }
}
