//! The per-call pcap capture verbs (`start_capture` / `stop_capture`) for a
//! call that is already up.
//!
//! A capture asked for on the offer rides in the profile
//! ([`crate::rtpengine::NgFlags::capture`]); these two reach a live call.
//!
//! An engine from before the verbs closes the whole control connection on an
//! unknown command, dropping control of every call on it, so they are sent only
//! once `node_info` lists `pcap_capture`.

use siphon_rtp_proto::{
    CapturePayload, CaptureRequest, CaptureStart, CaptureStop, CmdResult, Command, ProfileFlags,
};

use super::scope::CallScope;
use super::{expect_ok, SiphonRtpClient, SiphonRtpClientSet};
use crate::rtpengine::error::RtpEngineError;

/// What an engine that serves the capture verbs lists in `node_info.features`.
pub(crate) const PCAP_CAPTURE_FEATURE: &str = "pcap_capture";

/// What the engine lists of `audio: full` captures, which it refuses above its
/// `pcap_audio_max`.
pub(crate) const PCAP_CAPTURE_AUDIO_FULL_FEATURE: &str = "pcap_capture_audio_full";

/// Whether the engine behind `client` lists `pcap_capture`, and for a request
/// of `audio: full` also `pcap_capture_audio_full`.
async fn require_pcap_capture(
    client: &SiphonRtpClient,
    request: Option<&CaptureRequest>,
) -> Result<(), RtpEngineError> {
    let (listed, audio_full) = client.pcap_capture_features().await?;
    let wants_full = request.is_some_and(|request| request.payload.audio == CapturePayload::Full);
    if listed && (audio_full || !wants_full) {
        return Ok(());
    }
    tracing::warn!(
        "capture_start asked for, but the media engine does not list '{}'",
        if listed {
            PCAP_CAPTURE_AUDIO_FULL_FEATURE
        } else {
            PCAP_CAPTURE_FEATURE
        }
    );
    Err(RtpEngineError::Unsupported {
        operation: "capture_start",
        backend: "siphon-rtp (needs an engine that lists pcap_capture, and pcap_capture_audio_full for audio: full)",
    })
}

/// The profile an offer-bearing command carries, when it has one.
fn profile_of(command: &mut Command) -> Option<&mut ProfileFlags> {
    match command {
        Command::Offer { profile, .. }
        | Command::Reoffer { profile, .. }
        | Command::Answer { profile, .. }
        | Command::AnswerLocal { profile, .. }
        | Command::OfferFar { profile, .. }
        | Command::OfferLocal { profile, .. }
        | Command::ConferenceJoin { profile, .. }
        | Command::ConferenceOffer { profile, .. } => Some(profile),
        _ => None,
    }
}

/// Whether `command` carries a capture request.
pub(super) fn carries_capture(command: &mut Command) -> bool {
    profile_of(command).is_some_and(|profile| profile.capture.is_some())
}

/// Whether an engine's refusal of a command is about the capture it carried:
/// the engine words every one of them `capture: ...`.
fn is_capture_refusal(result: &CmdResult) -> bool {
    matches!(result, CmdResult::Error { reason } if reason.contains("capture:"))
}

impl SiphonRtpClient {
    /// [`Self::request_framed_once`] for a command that may carry a capture
    /// request: an engine that does not take it is sent none, and one that
    /// refuses it anyway is sent the command again without. The call goes on
    /// either way.
    pub(super) async fn request_capture_gated(
        &self,
        frame_scope: Option<&CallScope>,
        mut command: Command,
    ) -> Result<CmdResult, RtpEngineError> {
        self.gate_capture(&mut command).await;
        let retry = carries_capture(&mut command).then(|| command.clone());
        let result = self.request_framed_once(frame_scope, command).await;
        if let (Some(retry), Ok(refused)) = (&retry, &result) {
            if let Some(again) = self.without_capture(retry, refused) {
                return self.request_framed_once(frame_scope, again).await;
            }
        }
        result
    }

    /// What the engine lists of capture: `pcap_capture`, and
    /// `pcap_capture_audio_full`. Asked once per connection.
    pub(super) async fn pcap_capture_features(&self) -> Result<(bool, bool), RtpEngineError> {
        if let Some(known) = self.x3_features.pcap_capture() {
            return Ok(known);
        }
        // `request_framed` records the features of every `node_info` it sees.
        // Boxed: this is reached from `request_framed` itself.
        match Box::pin(self.request_in(None, Command::NodeInfo)).await? {
            CmdResult::NodeInfo { .. } => Ok(self.x3_features.pcap_capture().unwrap_or_default()),
            CmdResult::Error { reason } => Err(RtpEngineError::EngineError(format!(
                "node_info refused while checking for pcap_capture: {reason}"
            ))),
            _ => Ok((false, false)),
        }
    }

    /// Take the capture request off `command` unless the engine lists what it
    /// needs. A call is never failed for its capture: without the feature the
    /// offer goes without one, and the call is captured SIP only. Returns
    /// the call is then captured SIP only.
    pub(super) async fn gate_capture(&self, command: &mut Command) {
        let Some(request) = profile_of(command).and_then(|profile| profile.capture.clone()) else {
            return;
        };
        let sip_call_id = profile_of(command).and_then(|profile| profile.sip_call_id.clone());
        let (listed, audio_full) = match self.pcap_capture_features().await {
            Ok(features) => features,
            Err(error) => {
                tracing::warn!("could not learn whether the engine captures ({error}); the call is not captured with media");
                (false, false)
            }
        };
        let wants_full = request.payload.audio == CapturePayload::Full;
        if listed && (audio_full || !wants_full) {
            return;
        }
        if let Some(profile) = profile_of(command) {
            profile.capture = None;
        }
        let why = if listed {
            "it does not list pcap_capture_audio_full, and audio: full was asked"
        } else {
            "it does not list pcap_capture (no pcap_spool_dir)"
        };
        match sip_call_id {
            Some(sip_call_id) => crate::pcap_spool::media_unavailable_at(
                &sip_call_id,
                &self.address.to_string(),
                why,
            ),
            None => tracing::warn!(call = %request.name, "the engine takes no capture ({why})"),
        }
    }

    /// An engine that listed capture still refused it on `command` (its spool
    /// or ceiling changed since): the same command without the request, once.
    /// `None` when the refusal was not about the capture.
    pub(super) fn without_capture(&self, command: &Command, result: &CmdResult) -> Option<Command> {
        if !is_capture_refusal(result) {
            return None;
        }
        let mut again = command.clone();
        let profile = profile_of(&mut again)?;
        let sip_call_id = profile.sip_call_id.clone();
        profile.capture.take()?;
        tracing::warn!("the engine refused the call's media capture ({result:?}); the offer is sent again without it");
        if let Some(sip_call_id) = sip_call_id {
            crate::pcap_spool::media_refused(&sip_call_id);
        }
        Some(again)
    }
}

impl SiphonRtpClient {
    /// Begin capturing the answered call `call_id` into the engine's pcap spool,
    /// from now on. The same name again is a no-op; another name while one
    /// runs, a node with no spool, and `audio: full` above the node's ceiling
    /// are refused by the engine, whose reason is the error.
    pub async fn start_capture(
        &self,
        call_id: &str,
        from_tag: &str,
        request: &CaptureRequest,
    ) -> Result<(), RtpEngineError> {
        require_pcap_capture(self, Some(request)).await?;
        expect_ok(
            self.request(Command::StartCapture(CaptureStart {
                call_id: call_id.to_string(),
                from_tag: from_tag.to_string(),
                capture: request.clone(),
            }))
            .await?,
        )
    }

    /// End the call's capture and finalise its file. Idempotent: a call with no
    /// capture is not an error. The engine reports the file with
    /// `pcap_finalized` once it is renamed.
    ///
    /// With [`CaptureCoverage::Leg`](siphon_rtp_proto::CaptureCoverage::Leg) it
    /// ends the capture that covers the party `from_tag` names (its own file),
    /// with `Call` every capture on the call.
    pub async fn stop_capture(
        &self,
        call_id: &str,
        from_tag: &str,
        coverage: siphon_rtp_proto::CaptureCoverage,
    ) -> Result<(), RtpEngineError> {
        require_pcap_capture(self, None).await?;
        expect_ok(
            self.request(Command::StopCapture(CaptureStop {
                call_id: call_id.to_string(),
                from_tag: from_tag.to_string(),
                coverage,
            }))
            .await?,
        )
    }
}

impl SiphonRtpClientSet {
    /// [`SiphonRtpClient::start_capture`] on the instance owning this call.
    pub async fn start_capture(
        &self,
        call_id: &str,
        from_tag: &str,
        request: &CaptureRequest,
    ) -> Result<(), RtpEngineError> {
        self.select(call_id)
            .start_capture(call_id, from_tag, request)
            .await
    }

    /// [`SiphonRtpClient::stop_capture`] on the instance owning this call.
    pub async fn stop_capture(
        &self,
        call_id: &str,
        from_tag: &str,
        coverage: siphon_rtp_proto::CaptureCoverage,
    ) -> Result<(), RtpEngineError> {
        self.select(call_id)
            .stop_capture(call_id, from_tag, coverage)
            .await
    }
}

#[cfg(test)]
#[path = "capture_tests.rs"]
mod tests;
