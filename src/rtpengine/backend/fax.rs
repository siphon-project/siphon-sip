//! Fax termination on the media backend: siphon-rtp only. rtpengine and
//! rtpproxy have no fax endpoint, so every verb is refused as unsupported
//! there, never answered as if a fax were armed.

use std::sync::Arc;

use super::MediaBackend;
use crate::rtpengine::error::RtpEngineError;
use crate::rtpengine::fax::FaxRequest;
use crate::rtpengine::profile::NgFlags;
use crate::rtpengine::siphon_rtp::SiphonRtpClientSet;

impl MediaBackend {
    /// The siphon-rtp client set, or `Unsupported` naming `operation` and
    /// the backend that cannot run it.
    fn fax_engine(
        &self,
        operation: &'static str,
    ) -> Result<&Arc<SiphonRtpClientSet>, RtpEngineError> {
        match self {
            Self::SiphonRtp(client) => Ok(client),
            Self::RtpEngine(_) => Err(RtpEngineError::Unsupported {
                operation,
                backend: "rtpengine",
            }),
            Self::RtpProxy(_) => Err(RtpEngineError::Unsupported {
                operation,
                backend: "rtpproxy",
            }),
        }
    }

    /// Whether the engine owning `call_id` lists `feature` in `node_info`
    /// (`fax_t38`, `fax_audio`). `false` on rtpengine and rtpproxy.
    pub async fn lists_feature(&self, call_id: &str, feature: &str) -> bool {
        match self {
            Self::SiphonRtp(client) => client.lists_feature(call_id, feature).await,
            Self::RtpEngine(_) | Self::RtpProxy(_) => false,
        }
    }

    /// Arm the engine as fax receiver or sender; answers the `fax_id`.
    pub async fn fax_arm(
        &self,
        call_id: &str,
        from_tag: &str,
        request: &FaxRequest,
    ) -> Result<String, RtpEngineError> {
        let operation = match request.direction {
            crate::rtpengine::fax::FaxDirection::Receive => "fax_receive",
            crate::rtpengine::fax::FaxDirection::Send => "fax_send",
        };
        self.fax_engine(operation)?
            .fax_arm(call_id, from_tag, request)
            .await
    }

    /// Stop the fax `fax_id`.
    pub async fn fax_stop(
        &self,
        call_id: &str,
        from_tag: &str,
        fax_id: &str,
    ) -> Result<(), RtpEngineError> {
        self.fax_engine("fax_stop")?
            .fax_stop(call_id, from_tag, fax_id)
            .await
    }

    /// The engine's T.38 offer for the armed call.
    pub async fn fax_t38_offer(
        &self,
        call_id: &str,
        from_tag: &str,
    ) -> Result<Vec<u8>, RtpEngineError> {
        self.fax_engine("fax_t38_offer")?
            .fax_t38_offer(call_id, from_tag)
            .await
    }

    /// The peer's answer to the engine's T.38 offer.
    pub async fn fax_t38_answer(
        &self,
        call_id: &str,
        from_tag: &str,
        sdp: &[u8],
        flags: &NgFlags,
    ) -> Result<(), RtpEngineError> {
        self.fax_engine("fax_t38_answer")?
            .fax_t38_answer(call_id, from_tag, sdp, flags)
            .await
    }

    /// The peer's answer to the audio the cancel restated.
    pub async fn fax_audio_answer(
        &self,
        call_id: &str,
        from_tag: &str,
        sdp: &[u8],
        flags: &NgFlags,
    ) -> Result<(), RtpEngineError> {
        self.fax_engine("answer")?
            .fax_audio_answer(call_id, from_tag, sdp, flags)
            .await
    }

    /// Withdraw the engine's T.38 offer; answers the audio as an offer.
    pub async fn fax_t38_cancel(
        &self,
        call_id: &str,
        from_tag: &str,
    ) -> Result<Vec<u8>, RtpEngineError> {
        self.fax_engine("fax_t38_cancel")?
            .fax_t38_cancel(call_id, from_tag)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rtpengine::client::RtpEngineSet;
    use crate::rtpengine::fax::FaxDirection;
    use crate::rtpengine::rtpproxy::RtpProxyClientSet;
    use std::net::SocketAddr;

    fn is_unsupported(error: &RtpEngineError, verb: &str, name: &str) -> bool {
        matches!(error, RtpEngineError::Unsupported { operation, backend } if *operation == verb && *backend == name)
    }

    /// rtpengine and rtpproxy have no fax endpoint: every verb is refused
    /// as unsupported, and neither lists a fax feature.
    #[tokio::test]
    async fn backends_without_fax_refuse_every_verb() {
        let dead: SocketAddr = "127.0.0.1:1".parse().expect("address");
        let rtpengine = MediaBackend::RtpEngine(Arc::new(
            RtpEngineSet::new(vec![(dead, 200, 1)]).await.expect("set"),
        ));
        let rtpproxy = MediaBackend::RtpProxy(
            RtpProxyClientSet::new(vec![(dead, 200, 1)], 0)
                .await
                .expect("set"),
        );
        let request = FaxRequest {
            direction: FaxDirection::Send,
            path: "/tmp/out.tif".to_string(),
            local_station_id: None,
            ecm: None,
            max_rate_bps: None,
            sip_call_id: None,
        };
        for (backend, name) in [(&rtpengine, "rtpengine"), (&rtpproxy, "rtpproxy")] {
            assert!(!backend.lists_feature("c", "fax_t38").await, "{name}");
            let error = backend
                .fax_arm("c", "f", &request)
                .await
                .expect_err("refused");
            assert!(is_unsupported(&error, "fax_send", name), "{error:?}");
            let error = backend.fax_stop("c", "f", "x").await.expect_err("refused");
            assert!(is_unsupported(&error, "fax_stop", name), "{error:?}");
            let error = backend.fax_t38_offer("c", "f").await.expect_err("refused");
            assert!(is_unsupported(&error, "fax_t38_offer", name), "{error:?}");
            let error = backend
                .fax_t38_answer("c", "f", b"v=0\r\n", &NgFlags::default())
                .await
                .expect_err("refused");
            assert!(is_unsupported(&error, "fax_t38_answer", name), "{error:?}");
            let error = backend.fax_t38_cancel("c", "f").await.expect_err("refused");
            assert!(is_unsupported(&error, "fax_t38_cancel", name), "{error:?}");
        }
    }
}
