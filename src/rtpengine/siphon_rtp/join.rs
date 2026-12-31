//! Joining a browser's DTLS-SRTP leg into another call's relay in place
//! (`join_leg` / `unjoin_leg`, siphon-rtp 1.14.0).
//!
//! The **lender** is a single-leg call the engine answered or offered itself
//! (`answer_local` / `offer_local`) whose leg is keyed with DTLS-SRTP: a
//! browser. The **host** is a plain RTP or SDES call, single-leg or relaying
//! two parties; on a two-leg host `from_tag` names the leg that stays and the
//! other is released once the join is in. Neither call is signalled: the lent
//! leg keeps its DTLS association (RFC 8842 §5.5), its ICE pair and its SRTP
//! state, so the browser never handshakes again.
//!
//! An engine from before the verb closes the whole control connection on an
//! unknown command, dropping control of every call on it, so the verbs are
//! sent only once `node_info` lists `join_leg`, and a caller asks
//! [`SiphonRtpClient::supports_join_leg`] before it changes anything a join
//! would need changed.

use siphon_rtp_proto::{CmdResult, Command, JoinedLeg};

use super::node_features::require_feature;
use super::{expect_ok, SiphonRtpClient, SiphonRtpClientSet};
use crate::rtpengine::error::RtpEngineError;

/// What an engine that joins a leg into another call lists in
/// `node_info.features`.
pub(crate) const JOIN_LEG_FEATURE: &str = "join_leg";

impl SiphonRtpClient {
    /// Whether the engine lists `join_leg`. `false` when it does not, and when
    /// `node_info` cannot be read: a join the engine may not understand is
    /// never sent.
    pub async fn supports_join_leg(&self) -> bool {
        match self.request_in(None, Command::NodeInfo).await {
            Ok(CmdResult::NodeInfo { node }) => node
                .features
                .iter()
                .any(|listed| listed == JOIN_LEG_FEATURE),
            Ok(_) => false,
            Err(error) => {
                tracing::warn!(%error, "node_info failed while checking for join_leg");
                false
            }
        }
    }

    /// Join the lender's leg (`lender_call_id`, `lender_from_tag`) into the
    /// host's call (`host_call_id`, the host leg `host_from_tag` that stays).
    ///
    /// Resolves `Ok` once the join is in. A refusal is the engine's reason,
    /// `join_leg: join-leg-<token>: <text>`
    /// ([`RtpEngineError::refusal_token`]), answered before anything changes.
    /// Refused as unsupported, with nothing sent, by an engine that does not
    /// list `join_leg`.
    pub async fn join_leg(
        &self,
        host_call_id: &str,
        host_from_tag: &str,
        lender_call_id: &str,
        lender_from_tag: &str,
    ) -> Result<(), RtpEngineError> {
        require_join_leg(self).await?;
        expect_ok(
            self.request(Command::JoinLeg {
                call_id: host_call_id.to_string(),
                from_tag: host_from_tag.to_string(),
                leg: JoinedLeg {
                    call_id: lender_call_id.to_string(),
                    from_tag: lender_from_tag.to_string(),
                },
            })
            .await?,
        )
    }

    /// End the join whose host is `host_call_id` (leg `host_from_tag`). Both
    /// calls go back to a media pipeline of their own. Refused
    /// `join-leg-not-joined` on a call that hosts no join, and
    /// `join-leg-busy` while another verb holds either call (retry).
    pub async fn unjoin_leg(
        &self,
        host_call_id: &str,
        host_from_tag: &str,
    ) -> Result<(), RtpEngineError> {
        require_join_leg(self).await?;
        expect_ok(
            self.request(Command::UnjoinLeg {
                call_id: host_call_id.to_string(),
                from_tag: host_from_tag.to_string(),
            })
            .await?,
        )
    }
}

/// Whether the engine behind `client` lists `join_leg`.
async fn require_join_leg(client: &SiphonRtpClient) -> Result<(), RtpEngineError> {
    require_feature(
        client.request_in(None, Command::NodeInfo).await?,
        JOIN_LEG_FEATURE,
        "join_leg",
        "siphon-rtp (needs an engine that lists join_leg)",
    )
}

impl SiphonRtpClientSet {
    /// [`SiphonRtpClient::supports_join_leg`] on the instance owning
    /// `host_call_id`: the one a join of that call is sent to.
    pub async fn supports_join_leg(&self, host_call_id: &str) -> bool {
        self.select(host_call_id).supports_join_leg().await
    }

    /// [`SiphonRtpClient::join_leg`] on the instance owning the host call.
    /// Both calls must live on that instance; a lender held by another one is
    /// the engine's `unknown call`.
    pub async fn join_leg(
        &self,
        host_call_id: &str,
        host_from_tag: &str,
        lender_call_id: &str,
        lender_from_tag: &str,
    ) -> Result<(), RtpEngineError> {
        self.select(host_call_id)
            .join_leg(host_call_id, host_from_tag, lender_call_id, lender_from_tag)
            .await
    }

    /// [`SiphonRtpClient::unjoin_leg`] on the instance owning the host call.
    pub async fn unjoin_leg(
        &self,
        host_call_id: &str,
        host_from_tag: &str,
    ) -> Result<(), RtpEngineError> {
        self.select(host_call_id)
            .unjoin_leg(host_call_id, host_from_tag)
            .await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::{json, Value};
    use tokio::sync::mpsc;

    use super::super::SiphonRtpClient;
    use crate::rtpengine::error::RtpEngineError;
    use crate::rtpengine::events::RtpEngineEvent;
    use crate::rtpengine::test_conference_engine::{accept, FakeEngine};

    fn client(engine: &FakeEngine) -> (Arc<SiphonRtpClient>, mpsc::Receiver<RtpEngineEvent>) {
        let (event_tx, event_rx) = mpsc::channel(16);
        (
            SiphonRtpClient::new(engine.address(), None, 2000, 5_000, event_tx),
            event_rx,
        )
    }

    fn node_info(features: &[&str]) -> Value {
        json!({
            "result": "node_info",
            "node": {
                "node_id": "engine-1",
                "version": "1.14.0",
                "media_addresses": [],
                "codecs": [],
                "features": features,
                "max_sessions": 0,
                "draining": false,
            },
        })
    }

    fn lists_join_leg(request: &Value) -> Value {
        match request["command"].as_str() {
            Some("node_info") => node_info(&["relay", "join_leg"]),
            _ => accept(request),
        }
    }

    fn lacks_join_leg(request: &Value) -> Value {
        match request["command"].as_str() {
            Some("node_info") => node_info(&["relay", "ws_bridge_join"]),
            _ => accept(request),
        }
    }

    fn refuses_dtls_both(request: &Value) -> Value {
        match request["command"].as_str() {
            Some("join_leg") => json!({
                "result": "error",
                "reason": "join_leg: join-leg-dtls-both: the host's kept leg is DTLS-SRTP too",
            }),
            _ => lists_join_leg(request),
        }
    }

    /// The frame is the documented one, written out by hand: the host call
    /// and its kept leg flat, the lender nested under `leg`.
    #[tokio::test]
    async fn a_join_is_the_documented_frame() {
        let engine = FakeEngine::start(lists_join_leg, Vec::new()).await;
        let (client, _events) = client(&engine);

        client
            .join_leg("desk-call", "desk-tag", "browser-call", "browser-tag")
            .await
            .expect("joined");

        assert_eq!(
            engine.frames("join_leg"),
            vec![json!({
                "command": "join_leg",
                "call_id": "desk-call",
                "from_tag": "desk-tag",
                "leg": {"call_id": "browser-call", "from_tag": "browser-tag"},
            })]
        );
    }

    #[tokio::test]
    async fn an_unjoin_is_the_documented_frame() {
        let engine = FakeEngine::start(lists_join_leg, Vec::new()).await;
        let (client, _events) = client(&engine);

        client
            .unjoin_leg("desk-call", "desk-tag")
            .await
            .expect("unjoined");

        assert_eq!(
            engine.frames("unjoin_leg"),
            vec![json!({
                "command": "unjoin_leg",
                "call_id": "desk-call",
                "from_tag": "desk-tag",
            })]
        );
    }

    /// An engine from before the verb closes the whole control connection on
    /// an unknown command, so nothing is sent unless `node_info` lists it, and
    /// the check says no.
    #[tokio::test]
    async fn an_engine_without_the_feature_is_refused_before_anything_is_sent() {
        let engine = FakeEngine::start(lacks_join_leg, Vec::new()).await;
        let (client, _events) = client(&engine);

        assert!(!client.supports_join_leg().await);
        let join = client
            .join_leg("desk-call", "desk-tag", "browser-call", "browser-tag")
            .await
            .expect_err("refused");
        let unjoin = client
            .unjoin_leg("desk-call", "desk-tag")
            .await
            .expect_err("refused");
        for error in [join, unjoin] {
            assert!(
                matches!(error, RtpEngineError::Unsupported { .. }),
                "{error}"
            );
            assert!(error.to_string().contains("join_leg"), "{error}");
        }
        assert!(engine.frames("join_leg").is_empty());
        assert!(engine.frames("unjoin_leg").is_empty());
    }

    #[tokio::test]
    async fn an_engine_that_lists_the_feature_supports_the_join() {
        let engine = FakeEngine::start(lists_join_leg, Vec::new()).await;
        let (client, _events) = client(&engine);
        assert!(client.supports_join_leg().await);
    }

    /// The engine's refusal reaches the caller whole, token included.
    #[tokio::test]
    async fn an_engine_refusal_keeps_its_token() {
        let engine = FakeEngine::start(refuses_dtls_both, Vec::new()).await;
        let (client, _events) = client(&engine);

        let error = client
            .join_leg("desk-call", "desk-tag", "browser-call", "browser-tag")
            .await
            .expect_err("refused");

        assert!(
            error.to_string().contains("join_leg: join-leg-dtls-both: "),
            "{error}"
        );
        assert_eq!(error.refusal_token(), Some("join-leg-dtls-both"));
    }
}
