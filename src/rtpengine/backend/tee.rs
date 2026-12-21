//! A call's WebSocket tees on the configured backend: `siphon-rtp` only, the
//! others refuse rather than report a tee that streams nothing.

use super::MediaBackend;
use crate::rtpengine::error::RtpEngineError;
use crate::rtpengine::profile::WsTeeDirection;

impl MediaBackend {
    /// Attach a WebSocket tee to a live call — stream a copy of its decoded
    /// audio to `ws_uri` while the call keeps relaying.
    ///
    /// A native `siphon-rtp` extension.  The rtpengine and rtpproxy backends
    /// return [`RtpEngineError::Unsupported`] rather than `Ok(())`: a hollow
    /// success would read as "the tee is attached" while nothing ever reaches
    /// the consumer.  The declarative twin (`ws_tee` on a media profile) is
    /// rejected at config load for the same reason.
    ///
    /// This is the call's default tee; [`MediaBackend::attach_ws_tee_stream`]
    /// attaches a named one.
    pub async fn attach_ws_tee(
        &self,
        call_id: &str,
        from_tag: &str,
        ws_uri: &str,
        direction: WsTeeDirection,
        channels: Option<u8>,
        sample_rate: Option<u32>,
    ) -> Result<(), RtpEngineError> {
        let shape = (direction, channels, sample_rate);
        self.attach_ws_tee_stream(call_id, from_tag, ws_uri, shape, None)
            .await
    }

    /// [`MediaBackend::attach_ws_tee`] for the tee named `stream_id`, beside
    /// the call's default tee (`None`). A name needs an engine that lists
    /// `ws_tee_streams`; any other answers [`RtpEngineError::Unsupported`] and
    /// is sent nothing. `shape` is the tee's direction, channels and rate.
    pub async fn attach_ws_tee_stream(
        &self,
        call_id: &str,
        from_tag: &str,
        ws_uri: &str,
        shape: (WsTeeDirection, Option<u8>, Option<u32>),
        stream_id: Option<&str>,
    ) -> Result<(), RtpEngineError> {
        let (direction, channels, sample_rate) = shape;
        match self {
            Self::SiphonRtp(client) => {
                client
                    .attach_ws_tee(
                        call_id,
                        from_tag,
                        ws_uri,
                        direction,
                        channels,
                        sample_rate,
                        stream_id,
                    )
                    .await
            }
            Self::RtpEngine(_) => Err(RtpEngineError::Unsupported {
                operation: "attach_ws_tee",
                backend: "rtpengine",
            }),
            Self::RtpProxy(_) => Err(RtpEngineError::Unsupported {
                operation: "attach_ws_tee",
                backend: "rtpproxy",
            }),
        }
    }

    /// One WebSocket tee fed by several calls, one channel each in order
    /// (`sources[0]` the call it is attached to). `siphon-rtp` only.
    pub async fn attach_ws_tee_sources(
        &self,
        sources: &[crate::rtpengine::events::MediaSource],
        ws_uri: &str,
        direction: WsTeeDirection,
        channels: Option<u8>,
        sample_rate: Option<u32>,
    ) -> Result<(), RtpEngineError> {
        match self {
            Self::SiphonRtp(client) => {
                client
                    .attach_ws_tee_sources(sources, ws_uri, direction, channels, sample_rate)
                    .await
            }
            Self::RtpEngine(_) => Err(RtpEngineError::Unsupported {
                operation: "attach_ws_tee",
                backend: "rtpengine",
            }),
            Self::RtpProxy(_) => Err(RtpEngineError::Unsupported {
                operation: "attach_ws_tee",
                backend: "rtpproxy",
            }),
        }
    }

    /// Detach a call's WebSocket tee.  Idempotent on `siphon-rtp`; unsupported
    /// on the other backends for the same reason as [`MediaBackend::attach_ws_tee`].
    pub async fn detach_ws_tee(&self, call_id: &str, from_tag: &str) -> Result<(), RtpEngineError> {
        self.detach_ws_tee_stream(call_id, from_tag, None).await
    }

    /// [`MediaBackend::detach_ws_tee`] for the tee named `stream_id`, leaving
    /// every other tee running; `None` is the call's default tee.
    pub async fn detach_ws_tee_stream(
        &self,
        call_id: &str,
        from_tag: &str,
        stream_id: Option<&str>,
    ) -> Result<(), RtpEngineError> {
        match self {
            Self::SiphonRtp(client) => client.detach_ws_tee(call_id, from_tag, stream_id).await,
            Self::RtpEngine(_) => Err(RtpEngineError::Unsupported {
                operation: "detach_ws_tee",
                backend: "rtpengine",
            }),
            Self::RtpProxy(_) => Err(RtpEngineError::Unsupported {
                operation: "detach_ws_tee",
                backend: "rtpproxy",
            }),
        }
    }
}
