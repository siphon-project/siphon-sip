//! WebSocket tees: a call's tees, each its default one or named by a
//! `stream_id` (siphon-rtp-proto 1.8.0 `ws_tee_streams`), and one tee fed by
//! several calls (siphon-rtp 0.21.0 `additional_sources`): a recording
//! session's streams, streamed live as one.

use super::*;

impl SiphonRtpClient {
    /// Attach a WebSocket tee to a live call — stream a copy of its decoded
    /// audio to `ws_uri` while the call keeps relaying.
    ///
    /// Additive, unlike the `ws_uri` profile flag: the relay/transcode path, any
    /// SIPREC subscription and the recording all keep running.  The engine
    /// promotes a plain in-kernel relay to the userspace pipeline for the tee's
    /// lifetime and demotes it again on detach.
    pub async fn attach_ws_tee(
        &self,
        call_id: &str,
        from_tag: &str,
        ws_uri: &str,
        direction: WsTeeDirection,
        channels: Option<u8>,
        sample_rate: Option<u32>,
        stream_id: Option<&str>,
    ) -> Result<(), RtpEngineError> {
        let stream_id = named_tee_stream_id(self, stream_id).await?;
        expect_ok(
            self.request(Command::AttachWsTee {
                call_id: call_id.to_string(),
                from_tag: from_tag.to_string(),
                ws_uri: ws_uri.to_string(),
                direction: proto_ws_tee_direction(direction),
                channels,
                sample_rate,
                additional_sources: Vec::new(),
                stream_id,
            })
            .await?,
        )
    }

    /// Detach a call's WebSocket tee, closing its stream.  Idempotent — the
    /// engine does not treat detaching a call with no tee as an error.
    pub async fn detach_ws_tee(
        &self,
        call_id: &str,
        from_tag: &str,
        stream_id: Option<&str>,
    ) -> Result<(), RtpEngineError> {
        let stream_id = named_tee_stream_id(self, stream_id).await?;
        expect_ok(
            self.request(Command::DetachWsTee {
                call_id: call_id.to_string(),
                from_tag: from_tag.to_string(),
                stream_id,
            })
            .await?,
        )
    }

    /// Attach one WebSocket tee fed by several calls, one channel each in
    /// order: `sources[0]` is the call the tee is attached to and reported on.
    /// Needs an engine listing `ws_tee_multi_source`.
    pub async fn attach_ws_tee_sources(
        &self,
        sources: &[crate::rtpengine::events::MediaSource],
        ws_uri: &str,
        direction: WsTeeDirection,
        channels: Option<u8>,
        sample_rate: Option<u32>,
    ) -> Result<(), RtpEngineError> {
        let Some((first, rest)) = sources.split_first() else {
            return Err(RtpEngineError::Protocol(
                "a multi-source tee needs at least one source".to_string(),
            ));
        };
        recording::require_features(
            self.request_in(None, Command::NodeInfo).await?,
            &["ws_tee_multi_source"],
            "a multi-source tee",
        )?;
        expect_ok(
            self.request(Command::AttachWsTee {
                call_id: first.call_id.clone(),
                from_tag: first.from_tag.clone(),
                ws_uri: ws_uri.to_string(),
                direction: proto_ws_tee_direction(direction),
                channels,
                sample_rate,
                additional_sources: rest
                    .iter()
                    .map(|source| siphon_rtp_proto::RecordingSource {
                        call_id: source.call_id.clone(),
                        from_tag: source.from_tag.clone(),
                    })
                    .collect(),
                // One tee fed by several calls is the call's default tee.
                stream_id: None,
            })
            .await?,
        )
    }
}

impl SiphonRtpClientSet {
    /// Attach a WebSocket tee on the instance owning this call.
    pub async fn attach_ws_tee(
        &self,
        call_id: &str,
        from_tag: &str,
        ws_uri: &str,
        direction: WsTeeDirection,
        channels: Option<u8>,
        sample_rate: Option<u32>,
        stream_id: Option<&str>,
    ) -> Result<(), RtpEngineError> {
        self.select(call_id)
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

    /// Detach a WebSocket tee on the instance owning this call: the one named
    /// `stream_id`, or the call's default tee.
    pub async fn detach_ws_tee(
        &self,
        call_id: &str,
        from_tag: &str,
        stream_id: Option<&str>,
    ) -> Result<(), RtpEngineError> {
        self.select(call_id)
            .detach_ws_tee(call_id, from_tag, stream_id)
            .await
    }

    /// [`SiphonRtpClient::attach_ws_tee_sources`] on the instance owning the
    /// first source.
    pub async fn attach_ws_tee_sources(
        &self,
        sources: &[crate::rtpengine::events::MediaSource],
        ws_uri: &str,
        direction: WsTeeDirection,
        channels: Option<u8>,
        sample_rate: Option<u32>,
    ) -> Result<(), RtpEngineError> {
        let call_id = sources
            .first()
            .map(|source| source.call_id.as_str())
            .unwrap_or_default();
        self.select(call_id)
            .attach_ws_tee_sources(sources, ws_uri, direction, channels, sample_rate)
            .await
    }
}

/// What `node_info` lists when the engine keeps several tees on a call, each
/// named by its `stream_id` (siphon-rtp-proto 1.8.0).
const WS_TEE_STREAMS_FEATURE: &str = "ws_tee_streams";

/// The `stream_id` an `attach_ws_tee` / `detach_ws_tee` puts on the wire.
///
/// `None` is the call's default tee and is sent as before, with no `node_info`
/// round trip. A name is checked against the engine's rule and then against
/// `node_info`: an engine that does not list `ws_tee_streams` would ignore the
/// field and act on the default tee, so the name is refused as unsupported
/// and nothing is sent, never folded into the default tee.
pub(super) async fn named_tee_stream_id(
    client: &SiphonRtpClient,
    stream_id: Option<&str>,
) -> Result<Option<String>, RtpEngineError> {
    let Some(stream_id) = stream_id else {
        return Ok(None);
    };
    siphon_rtp_proto::validate_ws_tee_stream_id(stream_id)
        .map_err(|reason| RtpEngineError::Protocol(reason.to_string()))?;
    super::node_features::require_feature(
        client.request_in(None, Command::NodeInfo).await?,
        WS_TEE_STREAMS_FEATURE,
        "ws_tee stream_id",
        "siphon-rtp (needs an engine that lists ws_tee_streams)",
    )?;
    Ok(Some(stream_id.to_string()))
}
