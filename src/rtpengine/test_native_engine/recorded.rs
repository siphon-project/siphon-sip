//! What the test engine keeps of each command it is sent.

use super::NativeCommand;

/// What a recorded command carried, before the engine decides on it.
pub(super) struct Recorded {
    pub(super) name: &'static str,
    pub(super) call_id: String,
    pub(super) from_tag: String,
    pub(super) detail: Option<String>,
    pub(super) repeat: Option<String>,
    pub(super) label: Option<String>,
    pub(super) profile: Option<siphon_rtp_proto::ProfileFlags>,
    pub(super) dtmf: Option<String>,
    pub(super) sources: Vec<String>,
    pub(super) channels: Option<String>,
    pub(super) x3_delivery: Option<crate::rtpengine::events::X3Delivery>,
    pub(super) sample_rate: Option<u32>,
    pub(super) association: Option<siphon_rtp_proto::Association>,
}

impl Recorded {
    /// What the engine keeps of `command`, once it has decided on it.
    pub(super) fn logged(
        self,
        command: &siphon_rtp_proto::Command,
        refused: bool,
        scope: Option<String>,
    ) -> NativeCommand {
        let sdp = match command {
            siphon_rtp_proto::Command::Offer { sdp, .. }
            | siphon_rtp_proto::Command::Answer { sdp, .. }
            | siphon_rtp_proto::Command::Reoffer { sdp, .. } => Some(sdp.clone()),
            _ => None,
        };
        let stream_id = match command {
            siphon_rtp_proto::Command::AttachWsTee { stream_id, .. }
            | siphon_rtp_proto::Command::DetachWsTee { stream_id, .. } => stream_id.clone(),
            _ => None,
        };
        let profile = self.profile.as_ref();
        NativeCommand {
            transport_protocol: profile.and_then(|profile| profile.transport_protocol.clone()),
            received_from: profile.and_then(|profile| profile.received_from),
            sip_call_id: profile.and_then(|profile| profile.sip_call_id.clone()),
            ws_uri: profile.and_then(|profile| profile.ws_uri.clone()),
            ws_tee: profile.and_then(|profile| profile.ws_tee.clone()),
            address_family: profile.and_then(|profile| profile.address_family.clone()),
            name: self.name,
            call_id: self.call_id,
            from_tag: self.from_tag,
            detail: self.detail,
            repeat: self.repeat,
            label: self.label,
            refused,
            dtmf: self.dtmf,
            sources: self.sources,
            channels: self.channels,
            scope,
            receiver_formats: self
                .profile
                .as_ref()
                .map(|profile| profile.receiver_formats.clone())
                .unwrap_or_default(),
            profile: self.profile,
            x3_delivery: self.x3_delivery,
            sample_rate: self.sample_rate,
            association: self.association,
            sdp,
            stream_id,
        }
    }

    pub(super) fn new(name: &'static str, call_id: &str, from_tag: &str) -> Self {
        Recorded {
            name,
            call_id: call_id.to_string(),
            from_tag: from_tag.to_string(),
            detail: None,
            repeat: None,
            label: None,
            profile: None,
            dtmf: None,
            sources: Vec::new(),
            channels: None,
            x3_delivery: None,
            sample_rate: None,
            association: None,
        }
    }
}
