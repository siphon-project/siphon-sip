//! The media verbs an app client's session uses, on the native engine only:
//! no other backend terminates WebRTC data channels or bundles a phone call
//! onto another call's transport.

use super::MediaBackend;
use crate::rtpengine::error::RtpEngineError;

fn native_only(verb: &str) -> RtpEngineError {
    RtpEngineError::Protocol(format!(
        "{verb}: app clients need the native siphon-rtp backend"
    ))
}

impl MediaBackend {
    /// Bind the phone call `call_id` to a WebRTC app's data-only call, so its
    /// offers and answers ride that call's transport (see
    /// [`crate::rtpengine::siphon_rtp::AppAssociation`]). Native `siphon-rtp`
    /// backend only: no other engine can bundle a call onto another's.
    pub fn bind_app_call(
        &self,
        call_id: &str,
        association: crate::rtpengine::siphon_rtp::AppAssociation,
        on_release: Option<crate::rtpengine::siphon_rtp::ReleaseNotice>,
    ) -> Result<(), RtpEngineError> {
        match self {
            Self::SiphonRtp(client) => {
                client.bind_app_call(call_id, association, on_release);
                Ok(())
            }
            Self::RtpEngine(_) | Self::RtpProxy(_) => Err(native_only("bind_app_call")),
        }
    }

    /// Forget the binding of `call_id`; whether there was one.
    pub fn unbind_app_call(&self, call_id: &str) -> bool {
        match self {
            Self::SiphonRtp(client) => client.unbind_app_call(call_id),
            Self::RtpEngine(_) | Self::RtpProxy(_) => false,
        }
    }

    /// Send `text` as a string message on the data call's channel `label`.
    pub async fn send_data_channel(
        &self,
        call_id: &str,
        from_tag: &str,
        label: &str,
        text: &str,
    ) -> Result<(), RtpEngineError> {
        match self {
            Self::SiphonRtp(client) => {
                client
                    .send_data_channel(call_id, from_tag, label, text)
                    .await
            }
            Self::RtpEngine(_) | Self::RtpProxy(_) => Err(native_only("send_data_channel")),
        }
    }

    /// Open a reliable, ordered channel `label` on the data call; its stream id.
    pub async fn open_data_channel(
        &self,
        call_id: &str,
        from_tag: &str,
        label: &str,
    ) -> Result<u16, RtpEngineError> {
        match self {
            Self::SiphonRtp(client) => client.open_data_channel(call_id, from_tag, label).await,
            Self::RtpEngine(_) | Self::RtpProxy(_) => Err(native_only("open_data_channel")),
        }
    }

    /// Hand the engine the app's trickled ICE candidates for the data call.
    pub async fn ice_candidates(
        &self,
        call_id: &str,
        from_tag: &str,
        candidates: Vec<String>,
        end_of_candidates: bool,
    ) -> Result<(), RtpEngineError> {
        match self {
            Self::SiphonRtp(client) => {
                client
                    .ice_candidates(call_id, from_tag, candidates, end_of_candidates)
                    .await
            }
            Self::RtpEngine(_) | Self::RtpProxy(_) => Err(native_only("ice_candidates")),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::rtpengine::profile::NgFlags;
    use crate::rtpengine::test_native_engine::NativeTestEngine;

    const DATA_ONLY_OFFER: &str = concat!(
        "v=0\r\n",
        "o=- 1 1 IN IP4 192.0.2.1\r\n",
        "s=-\r\n",
        "t=0 0\r\n",
        "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n",
        "a=mid:0\r\n",
    );

    fn detail(engine: &NativeTestEngine, verb: &str) -> String {
        engine
            .commands(verb)
            .last()
            .and_then(|command| command.detail.clone())
            .unwrap_or_default()
    }

    #[tokio::test]
    async fn the_data_call_verbs_reach_the_engine_as_sent() {
        let engine = NativeTestEngine::start().await;
        let backend = engine.backend();
        backend
            .answer_local("data-1", "tag-1", DATA_ONLY_OFFER, &NgFlags::default())
            .await
            .expect("the app's data-only call");

        backend
            .send_data_channel("data-1", "tag-1", "chat", r#"{"msgType":"call"}"#)
            .await
            .expect("sent");
        assert_eq!(
            detail(&engine, "send_data_channel"),
            "chat\n{\"msgType\":\"call\"}"
        );

        let stream_id = backend
            .open_data_channel("data-1", "tag-1", "chat")
            .await
            .expect("opened");
        assert_eq!(
            stream_id,
            crate::rtpengine::test_native_engine::OPENED_STREAM_ID
        );
        assert_eq!(detail(&engine, "open_data_channel"), "chat");

        backend
            .ice_candidates(
                "data-1",
                "tag-1",
                vec!["candidate:1 1 udp 2122260223 203.0.113.10 54081 typ host".to_owned()],
                true,
            )
            .await
            .expect("trickled");
        assert_eq!(
            detail(&engine, "ice_candidate"),
            "candidate:1 1 udp 2122260223 203.0.113.10 54081 typ host\nend-of-candidates"
        );
    }

    #[tokio::test]
    async fn a_verb_on_a_call_the_engine_does_not_hold_is_its_error() {
        let engine = NativeTestEngine::start().await;
        let backend = engine.backend();
        assert!(backend
            .send_data_channel("gone", "tag-1", "chat", "{}")
            .await
            .is_err());
        assert!(backend
            .open_data_channel("gone", "tag-1", "chat")
            .await
            .is_err());
        assert!(backend
            .ice_candidates("gone", "tag-1", Vec::new(), true)
            .await
            .is_err());
    }
}
