//! Joining a browser's DTLS-SRTP leg into another call's relay in place
//! (siphon-rtp `join_leg`). rtpengine and rtpproxy have no such verb.

use super::MediaBackend;
use crate::rtpengine::error::RtpEngineError;

impl MediaBackend {
    /// Whether this backend can join a leg into the call `host_call_id`:
    /// siphon-rtp, on an engine whose `node_info` lists `join_leg`. Asked
    /// before anything a join would need changed is touched, so a backend that
    /// cannot join leaves the caller its refusal with nothing moved.
    pub async fn supports_join_leg(&self, host_call_id: &str) -> bool {
        match self {
            Self::SiphonRtp(client) => client.supports_join_leg(host_call_id).await,
            Self::RtpEngine(_) | Self::RtpProxy(_) => false,
        }
    }

    /// Join the lender's leg into the host's call, the host leg
    /// `host_from_tag` staying: see [`crate::rtpengine::siphon_rtp`]'s
    /// `join_leg`. Unsupported, never a hollow success, on rtpengine and
    /// rtpproxy: an `Ok` there would read as two parties talking while each
    /// is still on its own call.
    pub async fn join_leg(
        &self,
        host_call_id: &str,
        host_from_tag: &str,
        lender_call_id: &str,
        lender_from_tag: &str,
    ) -> Result<(), RtpEngineError> {
        match self {
            Self::SiphonRtp(client) => {
                client
                    .join_leg(host_call_id, host_from_tag, lender_call_id, lender_from_tag)
                    .await
            }
            Self::RtpEngine(_) => Err(RtpEngineError::Unsupported {
                operation: "join_leg",
                backend: "rtpengine",
            }),
            Self::RtpProxy(_) => Err(RtpEngineError::Unsupported {
                operation: "join_leg",
                backend: "rtpproxy",
            }),
        }
    }

    /// End the join the call `host_call_id` hosts. Unsupported on rtpengine
    /// and rtpproxy, which never joined anything.
    pub async fn unjoin_leg(
        &self,
        host_call_id: &str,
        host_from_tag: &str,
    ) -> Result<(), RtpEngineError> {
        match self {
            Self::SiphonRtp(client) => client.unjoin_leg(host_call_id, host_from_tag).await,
            Self::RtpEngine(_) => Err(RtpEngineError::Unsupported {
                operation: "unjoin_leg",
                backend: "rtpengine",
            }),
            Self::RtpProxy(_) => Err(RtpEngineError::Unsupported {
                operation: "unjoin_leg",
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

    /// rtpengine and rtpproxy cannot join a leg: the check says no, and the
    /// verbs are refused as unsupported, never answered as if the parties
    /// met.
    #[tokio::test]
    async fn backends_without_the_verb_refuse_it() {
        let dead: SocketAddr = "127.0.0.1:1".parse().expect("address");
        let rtpengine = MediaBackend::RtpEngine(Arc::new(
            RtpEngineSet::new(vec![(dead, 200, 1)]).await.expect("set"),
        ));
        let rtpproxy = MediaBackend::RtpProxy(
            RtpProxyClientSet::new(vec![(dead, 200, 1)], 0)
                .await
                .expect("set"),
        );
        for (backend, name) in [(&rtpengine, "rtpengine"), (&rtpproxy, "rtpproxy")] {
            assert!(!backend.supports_join_leg("host").await, "{name}");
            let join = backend
                .join_leg("host", "host-tag", "lender", "lender-tag")
                .await
                .expect_err("refused");
            assert!(
                matches!(join, RtpEngineError::Unsupported { operation: "join_leg", backend } if backend == name),
                "{name}: {join:?}"
            );
            let unjoin = backend
                .unjoin_leg("host", "host-tag")
                .await
                .expect_err("refused");
            assert!(
                matches!(unjoin, RtpEngineError::Unsupported { operation: "unjoin_leg", backend } if backend == name),
                "{name}: {unjoin:?}"
            );
        }
    }
}
