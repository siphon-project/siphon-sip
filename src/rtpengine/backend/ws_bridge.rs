//! The WebSocket takeover bridge's attach with the per-attach `metadata` a bot
//! reads in its `start` frame.

use super::MediaBackend;
use crate::rtpengine::error::RtpEngineError;
use crate::rtpengine::profile::NgFlags;
use crate::rtpengine::ws_bridge_shape::WsBridgeShape;

impl MediaBackend {
    /// [`MediaBackend::attach_ws_bridge`], handing the bot `metadata` (a JSON
    /// object) in the `start` frame its socket opens with.
    ///
    /// siphon-rtp only, and only an engine that lists `ws_bridge_metadata`;
    /// rtpengine and rtpproxy have no takeover bridge at all. Refused, never
    /// sent without the object: a bot told nothing would read the attach as a
    /// new caller.
    pub async fn attach_ws_bridge_carrying(
        &self,
        call_id: &str,
        from_tag: &str,
        ws_uri: &str,
        profile: Option<&NgFlags>,
        metadata: Option<&serde_json::Value>,
    ) -> Result<(), RtpEngineError> {
        self.attach_ws_bridge_shaped(
            call_id,
            from_tag,
            ws_uri,
            profile,
            metadata,
            &WsBridgeShape::default(),
        )
        .await
    }

    /// [`MediaBackend::attach_ws_bridge_carrying`] taking the party
    /// `shape.party` names, or joining the call (`shape.mode` `join` or
    /// `whisper`). siphon-rtp only, and only an engine that lists the feature
    /// the shape needs (`ws_takeover_party`, `ws_bridge_join`); refused with
    /// nothing sent otherwise, since an engine that ignored the field would
    /// take the offerer over.
    pub async fn attach_ws_bridge_shaped(
        &self,
        call_id: &str,
        from_tag: &str,
        ws_uri: &str,
        profile: Option<&NgFlags>,
        metadata: Option<&serde_json::Value>,
        shape: &WsBridgeShape,
    ) -> Result<(), RtpEngineError> {
        match self {
            Self::SiphonRtp(client) => {
                client
                    .attach_ws_bridge_shaped(call_id, from_tag, ws_uri, profile, metadata, shape)
                    .await
            }
            Self::RtpEngine(_) => Err(RtpEngineError::Unsupported {
                operation: "attach_ws_bridge",
                backend: "rtpengine",
            }),
            Self::RtpProxy(_) => Err(RtpEngineError::Unsupported {
                operation: "attach_ws_bridge",
                backend: "rtpproxy",
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rtpengine::client::RtpEngineSet;
    use crate::rtpengine::rtpproxy::RtpProxyClientSet;
    use std::net::SocketAddr;
    use std::sync::Arc;

    /// rtpengine and rtpproxy carry no takeover bridge, so an attach with
    /// metadata is refused as unsupported, never answered as if the bot heard
    /// the cue.
    #[tokio::test]
    async fn metadata_is_refused_where_there_is_no_takeover_bridge() {
        let dead: SocketAddr = "127.0.0.1:1".parse().expect("address");
        let rtpengine = MediaBackend::RtpEngine(Arc::new(
            RtpEngineSet::new(vec![(dead, 200, 1)]).await.expect("set"),
        ));
        let rtpproxy = MediaBackend::RtpProxy(
            RtpProxyClientSet::new(vec![(dead, 200, 1)], 0)
                .await
                .expect("set"),
        );
        let metadata = serde_json::json!({"reason": "breakout"});
        for (backend, name) in [(&rtpengine, "rtpengine"), (&rtpproxy, "rtpproxy")] {
            let error = backend
                .attach_ws_bridge_carrying(
                    "call-1",
                    "tag-a",
                    "wss://bot.invalid/s",
                    None,
                    Some(&metadata),
                )
                .await
                .expect_err("refused");
            assert!(
                matches!(
                    error,
                    RtpEngineError::Unsupported { operation: "attach_ws_bridge", backend } if backend == name
                ),
                "{name}: {error:?}"
            );
        }
    }
}
