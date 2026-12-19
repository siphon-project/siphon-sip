//! The WebSocket **takeover** bridge's attach, with the per-attach `metadata`
//! siphon-rtp 1.8.0 hands the bot in the `start` frame its socket opens with.
//!
//! The engine never reads the object; it is the one place a bot learns, before
//! any audio flows, why it was connected (a caller handed back from a queue,
//! say). It belongs to one attach: a re-point sends the new attach's value and
//! an attach without one sends none, so it is never carried over.
//!
//! An engine that does not list `ws_bridge_metadata` would read the frame and
//! drop the field, so with metadata the attach is refused as unsupported with
//! nothing sent. Without metadata the frame is the one every engine reads.

use super::node_features::require_feature;
use super::*;

/// What `node_info.features` lists when the engine carries an attach's
/// `metadata` into the bot's `start` frame.
pub(crate) const WS_BRIDGE_METADATA_FEATURE: &str = "ws_bridge_metadata";

impl SiphonRtpClient {
    /// Attach or re-point a WebSocket takeover bridge, handing the bot
    /// `metadata` (a JSON object) in its `start` frame.
    ///
    /// With `metadata`, refused as unsupported, with nothing sent, by an engine
    /// that does not list `ws_bridge_metadata`. The caller validates the
    /// object ([`siphon_rtp_proto::validate_ws_metadata`]); the engine checks
    /// it again and refuses with a `ws-metadata-` token.
    pub async fn attach_ws_bridge_carrying(
        &self,
        call_id: &str,
        from_tag: &str,
        ws_uri: &str,
        profile: Option<&NgFlags>,
        metadata: Option<&serde_json::Value>,
    ) -> Result<(), RtpEngineError> {
        if metadata.is_some() {
            require_feature(
                self.request_in(None, Command::NodeInfo).await?,
                WS_BRIDGE_METADATA_FEATURE,
                "attach_ws_bridge metadata",
                "siphon-rtp (needs an engine that lists ws_bridge_metadata)",
            )?;
        }
        expect_ok(
            self.request(Command::AttachWsBridge {
                call_id: call_id.to_string(),
                from_tag: from_tag.to_string(),
                ws_uri: ws_uri.to_string(),
                profile: profile.map(profile_flags_from_ng),
                metadata: metadata.cloned(),
            })
            .await?,
        )
    }
}

impl SiphonRtpClientSet {
    /// [`SiphonRtpClient::attach_ws_bridge_carrying`] on the instance owning
    /// this call.
    pub async fn attach_ws_bridge_carrying(
        &self,
        call_id: &str,
        from_tag: &str,
        ws_uri: &str,
        profile: Option<&NgFlags>,
        metadata: Option<&serde_json::Value>,
    ) -> Result<(), RtpEngineError> {
        self.select(call_id)
            .attach_ws_bridge_carrying(call_id, from_tag, ws_uri, profile, metadata)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use siphon_rtp_proto::{frame, Response};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn ok() -> CmdResult {
        CmdResult::Ok {
            stream_id: None,
            sdp: None,
            duration_ms: None,
            to_tag: None,
            stats: None,
            streams: Vec::new(),
            video_declined: None,
            play_id: None,
            recording_id: None,
        }
    }

    /// A fake engine listing `features` in `node_info`, answering every other
    /// command `ok` (or `refusal` for `attach_ws_bridge` when given), and
    /// reporting each frame it reads as raw JSON.
    async fn spawn_engine(
        features: &'static [&'static str],
        refusal: Option<&'static str>,
    ) -> (SocketAddr, mpsc::UnboundedReceiver<serde_json::Value>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let (capture_tx, capture_rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let capture_tx = capture_tx.clone();
                tokio::spawn(async move {
                    let mut buffer = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        let value = match frame::decode::<serde_json::Value>(&buffer) {
                            Ok(Some((value, consumed))) => {
                                buffer.drain(..consumed);
                                value
                            }
                            Ok(None) => match stream.read(&mut chunk).await {
                                Ok(0) | Err(_) => return,
                                Ok(read) => {
                                    buffer.extend_from_slice(&chunk[..read]);
                                    continue;
                                }
                            },
                            Err(_) => return,
                        };
                        let _ = capture_tx.send(value.clone());
                        let id = value["id"].as_u64().unwrap_or_default();
                        let bytes = match value["command"].as_str() {
                            Some("node_info") => frame::encode(&serde_json::json!({
                                "id": id,
                                "result": "node_info",
                                "node": {
                                    "node_id": "engine-1",
                                    "version": "1.8.0",
                                    "media_addresses": ["192.0.2.10"],
                                    "codecs": ["PCMU"],
                                    "features": features,
                                    "max_sessions": 0,
                                    "draining": false,
                                },
                            })),
                            Some("attach_ws_bridge") if refusal.is_some() => {
                                frame::encode(&Response {
                                    id,
                                    result: CmdResult::Error {
                                        reason: refusal.unwrap_or_default().to_string(),
                                    },
                                })
                            }
                            _ => frame::encode(&Response { id, result: ok() }),
                        };
                        let Ok(bytes) = bytes else { return };
                        if stream.write_all(&bytes).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (address, capture_rx)
    }

    fn client(address: SocketAddr) -> Arc<SiphonRtpClient> {
        let (event_tx, _event_rx) = mpsc::channel(16);
        SiphonRtpClient::new(address, None, 2_000, 5_000, event_tx)
    }

    /// The attach frames the engine read, skipping `node_info`.
    fn attaches(
        capture: &mut mpsc::UnboundedReceiver<serde_json::Value>,
    ) -> Vec<serde_json::Value> {
        std::iter::from_fn(|| capture.try_recv().ok())
            .filter(|frame| frame["command"] == "attach_ws_bridge")
            .collect()
    }

    /// The object reaches the engine unchanged, on an engine that lists the
    /// feature.
    #[tokio::test]
    async fn metadata_reaches_the_attach_frame_unchanged() {
        let (address, mut capture) = spawn_engine(&["relay", "ws_bridge_metadata"], None).await;
        let metadata = serde_json::json!({"reason": "breakout", "queue": "sales", "n": 2});
        client(address)
            .attach_ws_bridge_carrying(
                "call-1",
                "tag-a",
                "wss://bot.invalid/s",
                None,
                Some(&metadata),
            )
            .await
            .expect("attach");
        let frames = attaches(&mut capture);
        assert_eq!(frames.len(), 1, "{frames:?}");
        assert_eq!(frames[0]["metadata"], metadata);
        assert_eq!(frames[0]["ws_uri"], "wss://bot.invalid/s");
    }

    /// A re-point sends the new attach's value, and an attach without one
    /// sends no `metadata` key at all, so an older engine reads the frame.
    #[tokio::test]
    async fn a_re_point_sends_its_own_metadata_and_none_without_it() {
        let (address, mut capture) = spawn_engine(&["ws_bridge_metadata"], None).await;
        let client = client(address);
        let first = serde_json::json!({"reason": "new"});
        let second = serde_json::json!({"reason": "breakout"});
        for metadata in [Some(&first), Some(&second), None] {
            client
                .attach_ws_bridge_carrying("call-1", "tag-a", "wss://bot.invalid/s", None, metadata)
                .await
                .expect("attach");
        }
        let frames = attaches(&mut capture);
        assert_eq!(frames.len(), 3, "{frames:?}");
        assert_eq!(frames[0]["metadata"], first);
        assert_eq!(frames[1]["metadata"], second);
        assert!(frames[2].get("metadata").is_none(), "{}", frames[2]);
    }

    /// An engine that does not list the feature would drop the object: the
    /// attach is refused as unsupported and nothing is sent.
    #[tokio::test]
    async fn an_engine_without_the_feature_refuses_metadata_and_nothing_is_sent() {
        let (address, mut capture) = spawn_engine(&["relay"], None).await;
        let metadata = serde_json::json!({"reason": "breakout"});
        let error = client(address)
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
            matches!(error, RtpEngineError::Unsupported { .. }),
            "{error:?}"
        );
        assert!(attaches(&mut capture).is_empty());
    }

    /// Without metadata no `node_info` is asked and the frame is the old one,
    /// so every engine still takes a plain takeover.
    #[tokio::test]
    async fn without_metadata_no_feature_is_asked_for() {
        let (address, mut capture) = spawn_engine(&["relay"], None).await;
        client(address)
            .attach_ws_bridge_carrying("call-1", "tag-a", "wss://bot.invalid/s", None, None)
            .await
            .expect("attach");
        let frames: Vec<_> = std::iter::from_fn(|| capture.try_recv().ok()).collect();
        assert!(
            frames.iter().all(|frame| frame["command"] != "node_info"),
            "{frames:?}"
        );
        assert_eq!(frames.len(), 1);
        assert!(frames[0].get("metadata").is_none());
    }

    /// The engine's own refusal comes back as the engine's error, token first.
    #[tokio::test]
    async fn the_engines_metadata_refusal_comes_back_with_its_token() {
        let (address, _capture) = spawn_engine(
            &["ws_bridge_metadata"],
            Some("ws-metadata-too-large: metadata is 5000 bytes serialized, the limit is 4096"),
        )
        .await;
        let metadata = serde_json::json!({"reason": "breakout"});
        let error = client(address)
            .attach_ws_bridge_carrying(
                "call-1",
                "tag-a",
                "wss://bot.invalid/s",
                None,
                Some(&metadata),
            )
            .await
            .expect_err("refused");
        match error {
            RtpEngineError::EngineError(reason) => {
                assert!(reason.starts_with("ws-metadata-too-large"), "{reason}")
            }
            other => panic!("expected the engine's refusal, got {other:?}"),
        }
    }
}
