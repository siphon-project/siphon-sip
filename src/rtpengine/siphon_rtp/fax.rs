//! Fax termination on siphon-rtp (1.17.0): arming the engine as a fax
//! receiver or sender on a single-leg call it answered or offered itself,
//! stopping it, the engine's side of the switch to T.38, and the `fax_*`
//! events.
//!
//! An engine from before the verbs closes the whole control connection on an
//! unknown command, dropping control of every call on it, so each verb is
//! sent only once `node_info` lists `fax_t38`.

use siphon_rtp_proto::{CmdResult, Command, Event};

use super::node_features::require_feature;
use super::{
    expect_ok, expect_sdp, profile_flags_from_ng, unexpected_result, SiphonRtpClient,
    SiphonRtpClientSet,
};
use crate::rtpengine::error::RtpEngineError;
use crate::rtpengine::events::RtpEngineEvent;
use crate::rtpengine::fax::{FaxDirection, FaxEvent, FaxEventKind, FaxRequest, FAX_T38_FEATURE};
use crate::rtpengine::profile::NgFlags;

impl SiphonRtpClient {
    /// Whether the engine lists `feature` in `node_info`. `false` when it
    /// does not, and when `node_info` cannot be read.
    pub async fn lists_feature(&self, feature: &str) -> bool {
        match self.request_in(None, Command::NodeInfo).await {
            Ok(CmdResult::NodeInfo { node }) => {
                node.features.iter().any(|listed| listed == feature)
            }
            Ok(_) => false,
            Err(error) => {
                tracing::warn!(%error, feature, "node_info failed while checking for a feature");
                false
            }
        }
    }

    /// Arm the engine as the fax receiver or sender of the call
    /// (`call_id`, `from_tag`), answering with the `fax_id` every fax event
    /// names. A refusal is the engine's reason, `fax_receive: fax-<token>: …`
    /// ([`RtpEngineError::refusal_token`]).
    pub async fn fax_arm(
        &self,
        call_id: &str,
        from_tag: &str,
        request: &FaxRequest,
    ) -> Result<String, RtpEngineError> {
        require_fax(self).await?;
        let call_id = call_id.to_string();
        let from_tag = from_tag.to_string();
        let path = request.path.clone();
        let local_station_id = request.local_station_id.clone();
        let sip_call_id = request.sip_call_id.clone();
        let command = match request.direction {
            FaxDirection::Receive => Command::FaxReceive {
                call_id,
                from_tag,
                path,
                local_station_id,
                ecm: request.ecm,
                max_rate_bps: request.max_rate_bps,
                sip_call_id,
            },
            FaxDirection::Send => Command::FaxSend {
                call_id,
                from_tag,
                path,
                local_station_id,
                ecm: request.ecm,
                max_rate_bps: request.max_rate_bps,
                sip_call_id,
            },
        };
        match self.request(command).await? {
            CmdResult::Ok {
                fax_id: Some(fax_id),
                ..
            } => Ok(fax_id),
            CmdResult::Ok { fax_id: None, .. } => Err(RtpEngineError::Protocol(
                "siphon-rtp accepted a fax arming without a 'fax_id'".to_string(),
            )),
            other => Err(unexpected_result("fax arming", other)),
        }
    }

    /// Stop the armed or running fax `fax_id`: `fax_failed` reason `stopped`
    /// follows with the pages kept.
    pub async fn fax_stop(
        &self,
        call_id: &str,
        from_tag: &str,
        fax_id: &str,
    ) -> Result<(), RtpEngineError> {
        require_fax(self).await?;
        expect_ok(
            self.request(Command::FaxStop {
                call_id: call_id.to_string(),
                from_tag: from_tag.to_string(),
                fax_id: fax_id.to_string(),
            })
            .await?,
        )
    }

    /// The engine's T.38 offer for the armed call: the re-INVITE's SDP.
    pub async fn fax_t38_offer(
        &self,
        call_id: &str,
        from_tag: &str,
    ) -> Result<Vec<u8>, RtpEngineError> {
        require_fax(self).await?;
        expect_sdp(
            self.request(Command::FaxT38Offer {
                call_id: call_id.to_string(),
                from_tag: from_tag.to_string(),
            })
            .await?,
        )
    }

    /// The peer's answer to [`Self::fax_t38_offer`]: the call switches to
    /// T.38 and `fax_transport_changed` follows.
    pub async fn fax_t38_answer(
        &self,
        call_id: &str,
        from_tag: &str,
        sdp: &[u8],
        flags: &NgFlags,
    ) -> Result<(), RtpEngineError> {
        require_fax(self).await?;
        expect_ok(
            self.request(Command::FaxT38Answer {
                call_id: call_id.to_string(),
                from_tag: from_tag.to_string(),
                sdp: String::from_utf8_lossy(sdp).into_owned(),
                profile: profile_flags_from_ng(flags),
            })
            .await?,
        )
    }

    /// Withdraw the engine's T.38 offer; the reply is the call's audio
    /// restated as an offer.
    pub async fn fax_t38_cancel(
        &self,
        call_id: &str,
        from_tag: &str,
    ) -> Result<Vec<u8>, RtpEngineError> {
        require_fax(self).await?;
        expect_sdp(
            self.request(Command::FaxT38Cancel {
                call_id: call_id.to_string(),
                from_tag: from_tag.to_string(),
            })
            .await?,
        )
    }

    /// The party's answer to the audio [`Self::fax_t38_cancel`] restated,
    /// when siphon offered it back after a 2xx that accepted no image
    /// stream: a plain `answer` sent while that offer is out. The engine
    /// takes it with no SDP of its own (siphon-rtp 1.17.0); `to_tag` is
    /// ignored on an engine-terminated call. A refusal carries a
    /// `fax-audio-` token, or `fax-t38-busy`.
    pub async fn fax_audio_answer(
        &self,
        call_id: &str,
        from_tag: &str,
        sdp: &[u8],
        flags: &NgFlags,
    ) -> Result<(), RtpEngineError> {
        require_fax(self).await?;
        expect_ok(
            self.request(Command::Answer {
                call_id: call_id.to_string(),
                from_tag: from_tag.to_string(),
                to_tag: String::new(),
                sdp: String::from_utf8_lossy(sdp).into_owned(),
                profile: profile_flags_from_ng(flags),
                association: None,
            })
            .await?,
        )
    }
}

/// Whether the engine behind `client` lists `fax_t38`.
async fn require_fax(client: &SiphonRtpClient) -> Result<(), RtpEngineError> {
    require_feature(
        client.request_in(None, Command::NodeInfo).await?,
        FAX_T38_FEATURE,
        "fax",
        "siphon-rtp (needs an engine that lists fax_t38)",
    )
}

impl SiphonRtpClientSet {
    /// [`SiphonRtpClient::lists_feature`] on the instance owning `call_id`.
    pub async fn lists_feature(&self, call_id: &str, feature: &str) -> bool {
        self.select(call_id).lists_feature(feature).await
    }

    /// [`SiphonRtpClient::fax_arm`] on the instance owning `call_id`.
    pub async fn fax_arm(
        &self,
        call_id: &str,
        from_tag: &str,
        request: &FaxRequest,
    ) -> Result<String, RtpEngineError> {
        self.select(call_id)
            .fax_arm(call_id, from_tag, request)
            .await
    }

    /// [`SiphonRtpClient::fax_stop`] on the instance owning `call_id`.
    pub async fn fax_stop(
        &self,
        call_id: &str,
        from_tag: &str,
        fax_id: &str,
    ) -> Result<(), RtpEngineError> {
        self.select(call_id)
            .fax_stop(call_id, from_tag, fax_id)
            .await
    }

    /// [`SiphonRtpClient::fax_t38_offer`] on the instance owning `call_id`.
    pub async fn fax_t38_offer(
        &self,
        call_id: &str,
        from_tag: &str,
    ) -> Result<Vec<u8>, RtpEngineError> {
        self.select(call_id).fax_t38_offer(call_id, from_tag).await
    }

    /// [`SiphonRtpClient::fax_t38_answer`] on the instance owning `call_id`.
    pub async fn fax_t38_answer(
        &self,
        call_id: &str,
        from_tag: &str,
        sdp: &[u8],
        flags: &NgFlags,
    ) -> Result<(), RtpEngineError> {
        self.select(call_id)
            .fax_t38_answer(call_id, from_tag, sdp, flags)
            .await
    }

    /// [`SiphonRtpClient::fax_audio_answer`] on the instance owning `call_id`.
    pub async fn fax_audio_answer(
        &self,
        call_id: &str,
        from_tag: &str,
        sdp: &[u8],
        flags: &NgFlags,
    ) -> Result<(), RtpEngineError> {
        self.select(call_id)
            .fax_audio_answer(call_id, from_tag, sdp, flags)
            .await
    }

    /// [`SiphonRtpClient::fax_t38_cancel`] on the instance owning `call_id`.
    pub async fn fax_t38_cancel(
        &self,
        call_id: &str,
        from_tag: &str,
    ) -> Result<Vec<u8>, RtpEngineError> {
        self.select(call_id).fax_t38_cancel(call_id, from_tag).await
    }
}

/// Map a proto `fax_*` event onto [`RtpEngineEvent::Fax`]: the addressing
/// fields lifted out, everything else kept as the engine sent it, so a field
/// a later engine adds reaches the controller without a siphon release.
pub(super) fn convert_fax_event(event: Event) -> RtpEngineEvent {
    let kind = match &event {
        Event::FaxDetected { .. } => FaxEventKind::Detected,
        Event::FaxTransportChanged { .. } => FaxEventKind::TransportChanged,
        Event::FaxPage { .. } => FaxEventKind::Page,
        Event::FaxCompleted { .. } => FaxEventKind::Completed,
        _ => FaxEventKind::Failed,
    };
    let mut details = match serde_json::to_value(&event) {
        Ok(serde_json::Value::Object(map)) => map,
        Ok(_) | Err(_) => serde_json::Map::new(),
    };
    let mut take = |key: &str| {
        details
            .remove(key)
            .and_then(|value| value.as_str().map(str::to_string))
    };
    let call_id = take("call_id").unwrap_or_default();
    let from_tag = take("from_tag").unwrap_or_default();
    let fax_id = take("fax_id");
    let sip_call_id = take("sip_call_id");
    details.remove("event");
    RtpEngineEvent::Fax(FaxEvent {
        call_id,
        from_tag,
        kind,
        fax_id,
        sip_call_id,
        details: serde_json::Value::Object(details),
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::{json, Value};
    use tokio::sync::mpsc;

    use super::super::SiphonRtpClient;
    use super::*;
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
                "version": "1.17.0",
                "media_addresses": [],
                "codecs": [],
                "features": features,
                "max_sessions": 0,
                "draining": false,
            },
        })
    }

    const T38_OFFER: &str = "v=0\r\nm=audio 0 RTP/AVP 0\r\nm=image 40000 udptl t38\r\n";

    fn lists_fax(request: &Value) -> Value {
        match request["command"].as_str() {
            Some("node_info") => node_info(&["relay", "fax_t38"]),
            Some("fax_receive") | Some("fax_send") => json!({"result": "ok", "fax_id": "fax-1"}),
            Some("fax_t38_offer") | Some("fax_t38_cancel") => {
                json!({"result": "ok", "sdp": T38_OFFER})
            }
            _ => accept(request),
        }
    }

    fn lacks_fax(request: &Value) -> Value {
        match request["command"].as_str() {
            Some("node_info") => node_info(&["relay", "join_leg"]),
            _ => accept(request),
        }
    }

    fn refuses_not_single_leg(request: &Value) -> Value {
        match request["command"].as_str() {
            Some("fax_receive") => json!({
                "result": "error",
                "reason": "fax_receive: fax-not-single-leg: the call relays two parties",
            }),
            _ => lists_fax(request),
        }
    }

    fn receive(path: &str) -> FaxRequest {
        FaxRequest {
            direction: FaxDirection::Receive,
            path: path.to_string(),
            local_station_id: Some("+1 555 0100".to_string()),
            ecm: Some(false),
            max_rate_bps: Some(9_600),
            sip_call_id: Some("a84b4c76e66710@pc33.example.com".to_string()),
        }
    }

    fn refuses_the_audio_codec(request: &Value) -> Value {
        match request["command"].as_str() {
            Some("answer") => json!({
                "result": "error",
                "reason": "answer: fax-audio-codec: no codec of the offer in the answer",
            }),
            _ => lists_fax(request),
        }
    }

    /// The party's answer to the audio is a plain `answer` with an empty
    /// `to_tag`, taken with no SDP; a refusal keeps its `fax-audio-` token.
    #[tokio::test]
    async fn the_audio_answer_is_a_plain_answer_taken_without_sdp() {
        let engine = FakeEngine::start(lists_fax, Vec::new()).await;
        let (taking_client, _events) = client(&engine);
        taking_client
            .fax_audio_answer("call-1", "tag-1", b"v=0\r\n", &NgFlags::default())
            .await
            .expect("taken with no SDP");
        assert_eq!(
            engine.frames("answer"),
            vec![json!({
                "command": "answer",
                "call_id": "call-1",
                "from_tag": "tag-1",
                "to_tag": "",
                "sdp": "v=0\r\n",
                "profile": {},
            })]
        );

        let refusing = FakeEngine::start(refuses_the_audio_codec, Vec::new()).await;
        let (refused_client, _refused_events) = client(&refusing);
        let error = refused_client
            .fax_audio_answer("call-1", "tag-1", b"v=0\r\n", &NgFlags::default())
            .await
            .expect_err("refused");
        assert_eq!(error.refusal_token(), Some("fax-audio-codec"));
    }

    /// The frames are the documented ones, written out by hand.
    #[tokio::test]
    async fn the_arming_verbs_are_the_documented_frames() {
        let engine = FakeEngine::start(lists_fax, Vec::new()).await;
        let (client, _events) = client(&engine);

        let fax_id = client
            .fax_arm("call-1", "tag-1", &receive("/var/spool/fax/in.tif"))
            .await
            .expect("armed");
        assert_eq!(fax_id, "fax-1");
        let send = FaxRequest {
            direction: FaxDirection::Send,
            local_station_id: None,
            ecm: None,
            max_rate_bps: None,
            sip_call_id: None,
            ..receive("/var/spool/fax/out.tif")
        };
        client
            .fax_arm("call-1", "tag-1", &send)
            .await
            .expect("armed");

        assert_eq!(
            engine.frames("fax_receive"),
            vec![json!({
                "command": "fax_receive",
                "call_id": "call-1",
                "from_tag": "tag-1",
                "path": "/var/spool/fax/in.tif",
                "local_station_id": "+1 555 0100",
                "ecm": false,
                "max_rate_bps": 9600,
                "sip_call_id": "a84b4c76e66710@pc33.example.com",
            })]
        );
        assert_eq!(
            engine.frames("fax_send"),
            vec![json!({
                "command": "fax_send",
                "call_id": "call-1",
                "from_tag": "tag-1",
                "path": "/var/spool/fax/out.tif",
            })]
        );
    }

    #[tokio::test]
    async fn stop_and_the_t38_switch_are_the_documented_frames() {
        let engine = FakeEngine::start(lists_fax, Vec::new()).await;
        let (client, _events) = client(&engine);

        client
            .fax_stop("call-1", "tag-1", "fax-1")
            .await
            .expect("stopped");
        let offer = client
            .fax_t38_offer("call-1", "tag-1")
            .await
            .expect("offered");
        assert_eq!(offer, T38_OFFER.as_bytes());
        client
            .fax_t38_answer("call-1", "tag-1", b"v=0\r\n", &NgFlags::default())
            .await
            .expect("answered");
        let audio = client
            .fax_t38_cancel("call-1", "tag-1")
            .await
            .expect("cancelled");
        assert_eq!(audio, T38_OFFER.as_bytes());

        assert_eq!(
            engine.frames("fax_stop"),
            vec![
                json!({"command": "fax_stop", "call_id": "call-1", "from_tag": "tag-1", "fax_id": "fax-1"})
            ]
        );
        assert_eq!(
            engine.frames("fax_t38_offer"),
            vec![json!({"command": "fax_t38_offer", "call_id": "call-1", "from_tag": "tag-1"})]
        );
        assert_eq!(
            engine.frames("fax_t38_answer"),
            vec![
                json!({"command": "fax_t38_answer", "call_id": "call-1", "from_tag": "tag-1", "sdp": "v=0\r\n", "profile": {}})
            ]
        );
        assert_eq!(
            engine.frames("fax_t38_cancel"),
            vec![json!({"command": "fax_t38_cancel", "call_id": "call-1", "from_tag": "tag-1"})]
        );
    }

    /// Nothing is sent to an engine that does not list `fax_t38`.
    #[tokio::test]
    async fn an_engine_without_fax_is_refused_before_anything_is_sent() {
        let engine = FakeEngine::start(lacks_fax, Vec::new()).await;
        let (client, _events) = client(&engine);

        assert!(!client.lists_feature(FAX_T38_FEATURE).await);
        let error = client
            .fax_arm("call-1", "tag-1", &receive("/tmp/in.tif"))
            .await
            .expect_err("refused");
        assert!(
            matches!(error, RtpEngineError::Unsupported { .. }),
            "{error}"
        );
        assert!(engine.frames("fax_receive").is_empty());
        assert!(client.fax_t38_offer("call-1", "tag-1").await.is_err());
        assert!(engine.frames("fax_t38_offer").is_empty());
    }

    #[tokio::test]
    async fn an_engine_refusal_keeps_its_fax_token() {
        let engine = FakeEngine::start(refuses_not_single_leg, Vec::new()).await;
        let (client, _events) = client(&engine);
        assert!(client.lists_feature(FAX_T38_FEATURE).await);

        let error = client
            .fax_arm("call-1", "tag-1", &receive("/tmp/in.tif"))
            .await
            .expect_err("refused");
        assert_eq!(error.refusal_token(), Some("fax-not-single-leg"));
    }

    fn decoded(wire: Value) -> RtpEngineEvent {
        let event: Event = serde_json::from_value(wire).expect("a proto event");
        convert_fax_event(event)
    }

    #[test]
    fn a_page_event_keeps_its_fields_and_lifts_the_addressing() {
        let RtpEngineEvent::Fax(page) = decoded(json!({
            "event": "fax_page",
            "call_id": "engine-call",
            "from_tag": "tag-1",
            "fax_id": "fax-1",
            "sip_call_id": "sip-1",
            "direction": "receive",
            "page": 1,
            "width_px": 1728,
            "x_resolution": 204,
            "y_resolution": 98,
            "compression": "mr",
            "lines": 1143,
            "bad_lines": 0,
            "result": "confirmed",
        })) else {
            panic!("a fax event");
        };
        assert_eq!(page.kind, FaxEventKind::Page);
        assert_eq!(page.call_id, "engine-call");
        assert_eq!(page.from_tag, "tag-1");
        assert_eq!(page.fax_id.as_deref(), Some("fax-1"));
        assert_eq!(page.sip_call_id.as_deref(), Some("sip-1"));
        assert_eq!(page.details["page"], 1);
        assert_eq!(page.details["result"], "confirmed");
        assert_eq!(page.details["compression"], "mr");
        assert!(page.details.get("event").is_none());
        assert!(page.details.get("call_id").is_none());
    }

    #[test]
    fn every_fax_event_maps_to_its_kind() {
        let cases = [
            (
                json!({"event": "fax_detected", "call_id": "c", "from_tag": "f", "signal": "cng", "frequency_hz": 1100.0, "offset_ms": 20}),
                FaxEventKind::Detected,
            ),
            (
                json!({"event": "fax_transport_changed", "call_id": "c", "from_tag": "f", "fax_id": "x", "transport": "t38"}),
                FaxEventKind::TransportChanged,
            ),
            (
                json!({"event": "fax_completed", "call_id": "c", "from_tag": "f", "fax_id": "x", "direction": "receive", "path": "/p", "pages": [], "transport": "t38", "rate_bps": 14400, "ecm": true}),
                FaxEventKind::Completed,
            ),
            (
                json!({"event": "fax_failed", "call_id": "c", "from_tag": "f", "fax_id": "x", "direction": "send", "reason": "stopped", "pages_transferred": 0}),
                FaxEventKind::Failed,
            ),
        ];
        for (wire, kind) in cases {
            let RtpEngineEvent::Fax(event) = decoded(wire) else {
                panic!("a fax event");
            };
            assert_eq!(event.kind, kind);
        }
    }
}
