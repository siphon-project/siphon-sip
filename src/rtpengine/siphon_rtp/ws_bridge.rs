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

use super::node_features::require_features;
use super::*;
use crate::rtpengine::ws_bridge_shape::WsBridgeShape;
use siphon_rtp_proto::WsBridgeAttach;

/// What `node_info.features` lists when the engine carries an attach's
/// `metadata` into the bot's `start` frame.
pub(crate) const WS_BRIDGE_METADATA_FEATURE: &str = "ws_bridge_metadata";

/// What `node_info.features` lists when the engine takes over the answerer
/// (`party: answerer`). An engine without it ignores the field and takes the
/// offerer.
pub(crate) const WS_TAKEOVER_PARTY_FEATURE: &str = "ws_takeover_party";

/// What `node_info.features` lists when a bot can join a call (`mode: join`
/// or `whisper`). An engine without it ignores the field and takes over the
/// offerer.
pub(crate) const WS_BRIDGE_JOIN_FEATURE: &str = "ws_bridge_join";

/// The engine features an attach needs, each with the argument it serves.
fn needed_features(
    shape: &WsBridgeShape,
    metadata: Option<&serde_json::Value>,
) -> Vec<(&'static str, &'static str)> {
    let mut needed = Vec::new();
    if metadata.is_some() {
        needed.push((WS_BRIDGE_METADATA_FEATURE, "attach_ws_bridge metadata"));
    }
    if shape.needs_party_feature() {
        needed.push((WS_TAKEOVER_PARTY_FEATURE, "attach_ws_bridge party"));
    }
    if shape.needs_join_feature() {
        needed.push((WS_BRIDGE_JOIN_FEATURE, "attach_ws_bridge mode"));
    }
    needed
}

/// The attach frame: the shape's fields only when they say something, so a
/// plain takeover is the frame every engine reads.
fn attach_frame(
    call_id: &str,
    from_tag: &str,
    ws_uri: &str,
    profile: Option<&NgFlags>,
    metadata: Option<&serde_json::Value>,
    shape: &WsBridgeShape,
) -> WsBridgeAttach {
    let mut attach = WsBridgeAttach::new(
        call_id.to_string(),
        from_tag.to_string(),
        ws_uri.to_string(),
    );
    if let Some(profile) = profile {
        attach = attach.with_profile(profile_flags_from_ng(profile));
    }
    if let Some(metadata) = metadata {
        attach = attach.with_metadata(metadata.clone());
    }
    if let Some(party) = shape.party {
        attach = attach.with_party(party);
    }
    if let Some(mode) = shape.wire_mode() {
        attach = attach.with_mode(mode);
    }
    if let Some(whisper_to) = shape.whisper_to {
        attach = attach.with_whisper_to(whisper_to);
    }
    attach
}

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

    /// [`Self::attach_ws_bridge_carrying`] taking the party named by
    /// `shape.party`, or joining the call (`shape.mode` `join` or `whisper`).
    ///
    /// A shape the engine would refuse is refused first, with nothing sent.
    /// One `node_info` checks every feature the attach needs, and an engine
    /// missing one is refused as unsupported, with nothing sent: an engine
    /// without `ws_takeover_party` would take the offerer, one without
    /// `ws_bridge_join` would take the offerer over instead of joining.
    pub async fn attach_ws_bridge_shaped(
        &self,
        call_id: &str,
        from_tag: &str,
        ws_uri: &str,
        profile: Option<&NgFlags>,
        metadata: Option<&serde_json::Value>,
        shape: &WsBridgeShape,
    ) -> Result<(), RtpEngineError> {
        shape.validate().map_err(|refusal| {
            RtpEngineError::EngineError(format!("attach_ws_bridge: {}: {refusal}", refusal.token()))
        })?;
        let needed = needed_features(shape, metadata);
        if !needed.is_empty() {
            require_features(
                self.request_in(None, Command::NodeInfo).await?,
                &needed,
                "siphon-rtp (needs an engine that lists the feature)",
            )?;
        }
        let attach = attach_frame(call_id, from_tag, ws_uri, profile, metadata, shape);
        expect_ok(self.request(Command::AttachWsBridge(attach)).await?)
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

    /// [`SiphonRtpClient::attach_ws_bridge_shaped`] on the instance owning
    /// this call.
    pub async fn attach_ws_bridge_shaped(
        &self,
        call_id: &str,
        from_tag: &str,
        ws_uri: &str,
        profile: Option<&NgFlags>,
        metadata: Option<&serde_json::Value>,
        shape: &WsBridgeShape,
    ) -> Result<(), RtpEngineError> {
        self.select(call_id)
            .attach_ws_bridge_shaped(call_id, from_tag, ws_uri, profile, metadata, shape)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rtpengine::ws_bridge_shape::{TakeoverParty, WsBridgeMode};
    use siphon_rtp_proto::{frame, Response};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn ok() -> CmdResult {
        CmdResult::Ok {
            stream_id: None,
            fax_id: None,
            fax: None,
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

    fn shape(
        party: Option<TakeoverParty>,
        mode: Option<WsBridgeMode>,
        whisper_to: Option<TakeoverParty>,
    ) -> WsBridgeShape {
        WsBridgeShape {
            party,
            mode,
            whisper_to,
        }
    }

    async fn attach_shaped(
        address: SocketAddr,
        shape: &WsBridgeShape,
    ) -> Result<(), RtpEngineError> {
        client(address)
            .attach_ws_bridge_shaped("call-1", "tag-a", "wss://bot.invalid/s", None, None, shape)
            .await
    }

    /// A takeover of the answerer names it on the frame, on an engine that
    /// lists `ws_takeover_party`; the call's offerer tag stays the frame's
    /// `from_tag`.
    #[tokio::test]
    async fn an_answerer_takeover_names_the_party_on_an_engine_that_lists_it() {
        let (address, mut capture) = spawn_engine(&["ws_takeover_party"], None).await;
        attach_shaped(address, &shape(Some(TakeoverParty::Answerer), None, None))
            .await
            .expect("attach");
        let frames = attaches(&mut capture);
        assert_eq!(frames.len(), 1, "{frames:?}");
        assert_eq!(frames[0]["party"], "answerer");
        assert_eq!(frames[0]["from_tag"], "tag-a");
        assert!(frames[0].get("mode").is_none(), "{}", frames[0]);
    }

    /// An engine without `ws_takeover_party` would take the offerer: refused
    /// as unsupported, naming the argument, and nothing is sent.
    #[tokio::test]
    async fn an_answerer_takeover_is_refused_by_an_engine_without_the_feature() {
        let (address, mut capture) = spawn_engine(&["relay", "ws_bridge_join"], None).await;
        let error = attach_shaped(address, &shape(Some(TakeoverParty::Answerer), None, None))
            .await
            .expect_err("refused");
        assert!(
            matches!(
                error,
                RtpEngineError::Unsupported {
                    operation: "attach_ws_bridge party",
                    ..
                }
            ),
            "{error:?}"
        );
        assert!(attaches(&mut capture).is_empty());
    }

    /// An explicit offerer needs no feature: every engine takes the offerer.
    #[tokio::test]
    async fn an_offerer_takeover_needs_no_feature() {
        let (address, mut capture) = spawn_engine(&["relay"], None).await;
        attach_shaped(address, &shape(Some(TakeoverParty::Offerer), None, None))
            .await
            .expect("attach");
        let frames = attaches(&mut capture);
        assert_eq!(frames[0]["party"], "offerer");
    }

    /// A join and a whisper go on the frame on an engine that lists
    /// `ws_bridge_join`, the whisper with the party that hears the bot.
    #[tokio::test]
    async fn a_join_and_a_whisper_reach_the_frame() {
        let (address, mut capture) = spawn_engine(&["ws_bridge_join"], None).await;
        attach_shaped(address, &shape(None, Some(WsBridgeMode::Join), None))
            .await
            .expect("join");
        attach_shaped(
            address,
            &shape(
                None,
                Some(WsBridgeMode::Whisper),
                Some(TakeoverParty::Answerer),
            ),
        )
        .await
        .expect("whisper");
        let frames = attaches(&mut capture);
        assert_eq!(frames.len(), 2, "{frames:?}");
        assert_eq!(frames[0]["mode"], "join");
        assert!(frames[0].get("whisper_to").is_none());
        assert!(frames[0].get("party").is_none());
        assert_eq!(frames[1]["mode"], "whisper");
        assert_eq!(frames[1]["whisper_to"], "answerer");
    }

    /// An engine without `ws_bridge_join` would take the offerer over instead
    /// of joining: refused, naming the argument, nothing sent.
    #[tokio::test]
    async fn a_join_is_refused_by_an_engine_without_the_feature() {
        let (address, mut capture) = spawn_engine(&["ws_takeover_party"], None).await;
        let error = attach_shaped(address, &shape(None, Some(WsBridgeMode::Join), None))
            .await
            .expect_err("refused");
        assert!(
            matches!(
                error,
                RtpEngineError::Unsupported {
                    operation: "attach_ws_bridge mode",
                    ..
                }
            ),
            "{error:?}"
        );
        assert!(attaches(&mut capture).is_empty());
    }

    /// A shape the engine would refuse is refused first, with its token and
    /// without even asking the engine what it lists.
    #[tokio::test]
    async fn a_shape_the_engine_would_refuse_is_refused_with_nothing_sent() {
        let (address, mut capture) =
            spawn_engine(&["ws_bridge_join", "ws_takeover_party"], None).await;
        let error = attach_shaped(address, &shape(None, Some(WsBridgeMode::Whisper), None))
            .await
            .expect_err("refused");
        assert_eq!(
            error.refusal_token(),
            Some("ws-takeover-whisper-to-missing")
        );
        let error = attach_shaped(
            address,
            &shape(
                Some(TakeoverParty::Answerer),
                Some(WsBridgeMode::Join),
                None,
            ),
        )
        .await
        .expect_err("refused");
        assert_eq!(error.refusal_token(), Some("ws-takeover-join-party"));
        let frames: Vec<_> = std::iter::from_fn(|| capture.try_recv().ok()).collect();
        assert!(frames.is_empty(), "{frames:?}");
    }

    /// The engine's own takeover refusal comes back with its token.
    #[tokio::test]
    async fn the_engines_party_refusal_comes_back_with_its_token() {
        let (address, _capture) = spawn_engine(
            &["ws_takeover_party"],
            Some("attach_ws_bridge: ws-takeover-no-answerer: the call has no answerer"),
        )
        .await;
        let error = attach_shaped(address, &shape(Some(TakeoverParty::Answerer), None, None))
            .await
            .expect_err("refused");
        assert_eq!(error.refusal_token(), Some("ws-takeover-no-answerer"));
    }
}
