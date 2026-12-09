//! The verbs an app client's session needs on its data-only call: a message
//! on a data channel, a channel of siphon's own, and the app's trickled ICE
//! candidates (RFC 8831, RFC 8832, RFC 8838).

use siphon_rtp_proto::{encode_data_channel_payload, CmdResult, Command};

use super::{expect_ok, unexpected_result, SiphonRtpClient, SiphonRtpClientSet};
use crate::rtpengine::error::RtpEngineError;

impl SiphonRtpClient {
    /// Send a string message on the call's channel `label`.
    pub async fn send_data_channel(
        &self,
        call_id: &str,
        from_tag: &str,
        label: &str,
        text: &str,
    ) -> Result<(), RtpEngineError> {
        expect_ok(
            self.request(Command::SendDataChannel {
                call_id: call_id.to_owned(),
                from_tag: from_tag.to_owned(),
                label: Some(label.to_owned()),
                stream_id: None,
                binary: false,
                payload: encode_data_channel_payload(false, text.as_bytes()),
            })
            .await?,
        )
    }

    /// Open a reliable, ordered channel `label` (RFC 8832 §5) and return its
    /// stream identifier.
    pub async fn open_data_channel(
        &self,
        call_id: &str,
        from_tag: &str,
        label: &str,
    ) -> Result<u16, RtpEngineError> {
        match self
            .request(Command::OpenDataChannel {
                call_id: call_id.to_owned(),
                from_tag: from_tag.to_owned(),
                label: label.to_owned(),
                protocol: None,
            })
            .await?
        {
            CmdResult::Ok {
                stream_id: Some(stream_id),
                ..
            } => Ok(stream_id),
            CmdResult::Ok {
                stream_id: None, ..
            } => Err(RtpEngineError::Protocol(
                "siphon-rtp open_data_channel result missing 'stream_id'".to_owned(),
            )),
            other => Err(unexpected_result("open_data_channel", other)),
        }
    }

    /// Hand the engine candidates the app trickled for the offerer's side of
    /// the call (`a=candidate:` lines, RFC 8839 §5.1).
    pub async fn ice_candidates(
        &self,
        call_id: &str,
        from_tag: &str,
        candidates: Vec<String>,
        end_of_candidates: bool,
    ) -> Result<(), RtpEngineError> {
        expect_ok(
            self.request(Command::IceCandidate {
                call_id: call_id.to_owned(),
                from_tag: from_tag.to_owned(),
                to_tag: None,
                candidates,
                end_of_candidates,
            })
            .await?,
        )
    }
}

impl SiphonRtpClientSet {
    /// [`SiphonRtpClient::send_data_channel`] on the instance that holds the call.
    pub async fn send_data_channel(
        &self,
        call_id: &str,
        from_tag: &str,
        label: &str,
        text: &str,
    ) -> Result<(), RtpEngineError> {
        self.select(call_id)
            .send_data_channel(call_id, from_tag, label, text)
            .await
    }

    /// [`SiphonRtpClient::open_data_channel`] on the instance that holds the call.
    pub async fn open_data_channel(
        &self,
        call_id: &str,
        from_tag: &str,
        label: &str,
    ) -> Result<u16, RtpEngineError> {
        self.select(call_id)
            .open_data_channel(call_id, from_tag, label)
            .await
    }

    /// [`SiphonRtpClient::ice_candidates`] on the instance that holds the call.
    pub async fn ice_candidates(
        &self,
        call_id: &str,
        from_tag: &str,
        candidates: Vec<String>,
        end_of_candidates: bool,
    ) -> Result<(), RtpEngineError> {
        self.select(call_id)
            .ice_candidates(call_id, from_tag, candidates, end_of_candidates)
            .await
    }
}
