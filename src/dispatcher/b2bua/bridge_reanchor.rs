//! Refusing a bridge that would move a leg whose DTLS ends on the media engine
//! onto another engine call.
//!
//! A bridge keeps one engine call: the anchor's when it already relays,
//! otherwise a fresh one beside it ([`crate::b2bua::bridge::bridge_media_plan`]).
//! Every other party is offered from that call. For a browser's WebRTC leg the
//! engine terminates DTLS (RFC 5764), and it presents the same certificate on
//! every call it holds. A re-offer from another call carries new ICE
//! credentials and an unchanged fingerprint, so the browser keeps its old
//! association: it has no RFC 8842 `tls-id` to tell a new one by. ICE restarts
//! and nominates a pair, nothing keys the new call, and the bridge forms with
//! no audio. Until the engine can join two calls in place, such a bridge is
//! refused before anything moves.

use super::bridge::BridgeLegSnapshot;

/// The SIP Call-ID of the leg a bridge of `anchor` and `peer` would move onto
/// another engine call while its DTLS ends on the engine, or `None` when the
/// bridge moves no such leg.
///
/// `anchor` and `peer` are the legs after the anchor is chosen.
/// `peer_rejoining` says the peer's media was read off the anchor's own pair
/// session (the same two legs bridged again after an `unbridge`), where the
/// peer is already a party of the call it is offered from.
///
/// - The anchor moves when its session does not relay: the pair is then
///   negotiated on a fresh call.
/// - The peer moves whenever it has a session of its own, or sits on another
///   pair's: it always leaves for the anchor's call or the fresh one.
/// - A leg with no engine session runs DTLS end to end, and the engine's offer
///   is the first it hears from the engine; it is never refused.
pub(crate) fn reanchor_refusal(
    anchor: &BridgeLegSnapshot,
    peer: &BridgeLegSnapshot,
    peer_rejoining: bool,
) -> Option<String> {
    let anchor_moves = anchor.media.as_ref().is_some_and(|media| !media.relaying);
    if anchor_moves && ends_dtls_on_engine(anchor) {
        return Some(anchor.sip_call_id.clone());
    }
    if !peer_rejoining && ends_dtls_on_engine(peer) {
        return Some(peer.sip_call_id.clone());
    }
    None
}

/// Whether `leg`'s DTLS ends on the engine: it is anchored, and its own
/// endpoint description is a browser's (`UDP/TLS/RTP/SAVPF` with ICE and a
/// fingerprint on the audio section, read by the same test `webrtc: auto`
/// uses). A desk phone keyed with SDES, or plain RTP, has no DTLS to lose.
fn ends_dtls_on_engine(leg: &BridgeLegSnapshot) -> bool {
    leg.media.is_some() && crate::rtpengine::webrtc_auto::offer_is_webrtc(&leg.last_sdp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::b2bua::actor::CallState;
    use crate::b2bua::bridge::LegMedia;
    use crate::rtpengine::session::{ProfileHalf, SideFlags};

    const BROWSER: &str = concat!(
        "v=0\r\n",
        "o=- 1 1 IN IP4 192.0.2.20\r\n",
        "s=-\r\n",
        "t=0 0\r\n",
        "a=group:BUNDLE 0\r\n",
        "m=audio 9 UDP/TLS/RTP/SAVPF 111 0\r\n",
        "c=IN IP4 192.0.2.20\r\n",
        "a=mid:0\r\n",
        "a=ice-ufrag:abcd\r\n",
        "a=ice-pwd:0123456789abcdefghijkl\r\n",
        "a=fingerprint:sha-256 AA:BB:CC:DD\r\n",
        "a=setup:actpass\r\n",
        "a=rtcp-mux\r\n",
        "a=rtpmap:111 opus/48000/2\r\n",
        "a=rtpmap:0 PCMU/8000\r\n",
        "a=sendrecv\r\n",
    );

    const DESK_PHONE: &str = concat!(
        "v=0\r\n",
        "o=- 1 1 IN IP4 192.0.2.30\r\n",
        "s=-\r\n",
        "c=IN IP4 192.0.2.30\r\n",
        "t=0 0\r\n",
        "m=audio 40000 RTP/AVP 0\r\n",
        "a=rtpmap:0 PCMU/8000\r\n",
        "a=sendrecv\r\n",
    );

    /// A desk phone keyed with SDES: SRTP, but no DTLS for the engine to end.
    const SDES_PHONE: &str = concat!(
        "v=0\r\n",
        "o=- 1 1 IN IP4 192.0.2.40\r\n",
        "s=-\r\n",
        "c=IN IP4 192.0.2.40\r\n",
        "t=0 0\r\n",
        "m=audio 40000 RTP/SAVP 0\r\n",
        "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz\r\n",
        "a=rtpmap:0 PCMU/8000\r\n",
        "a=sendrecv\r\n",
    );

    fn media(call_id: &str, relaying: bool) -> LegMedia {
        LegMedia {
            media_call_id: call_id.to_string(),
            from_tag: format!("{call_id}-tag"),
            profile: "rtp_passthrough".to_string(),
            ingress: SideFlags {
                profile: "rtp_passthrough".to_string(),
                half: ProfileHalf::Answer,
            },
            relaying,
            has_tee: false,
            tee_streams: Vec::new(),
            has_ws_bridge: false,
            has_ws_split: false,
            has_playback: false,
        }
    }

    fn leg(sip_call_id: &str, sdp: &str, media: Option<LegMedia>) -> BridgeLegSnapshot {
        BridgeLegSnapshot {
            internal_call_id: format!("{sip_call_id}-internal"),
            sip_call_id: sip_call_id.to_string(),
            call_state: CallState::Answered,
            already_bridged: false,
            adopting: false,
            session_modification_barred: false,
            originated: false,
            initial_acked: true,
            last_sdp: sdp.as_bytes().to_vec(),
            agreed_formats: Vec::new(),
            source_ip: "192.0.2.50".parse().expect("an address"),
            media,
        }
    }

    #[test]
    fn a_browser_peer_with_its_own_session_is_refused_against_a_fresh_call() {
        let anchor = leg("caller", DESK_PHONE, Some(media("caller", false)));
        let peer = leg("browser", BROWSER, Some(media("browser", false)));
        assert_eq!(
            reanchor_refusal(&anchor, &peer, false),
            Some("browser".to_string())
        );
    }

    #[test]
    fn a_browser_peer_is_refused_against_a_relaying_anchor_too() {
        let anchor = leg("caller", DESK_PHONE, Some(media("caller", true)));
        let peer = leg("browser", BROWSER, Some(media("browser", false)));
        assert_eq!(
            reanchor_refusal(&anchor, &peer, false),
            Some("browser".to_string()),
            "the peer still leaves its own call for the anchor's"
        );
    }

    #[test]
    fn a_browser_peer_already_on_the_anchors_pair_call_is_not_refused() {
        let anchor = leg("caller", DESK_PHONE, Some(media("pair", true)));
        let peer = leg("browser", BROWSER, Some(media("pair", true)));
        assert_eq!(reanchor_refusal(&anchor, &peer, true), None);
    }

    #[test]
    fn a_browser_anchor_that_does_not_relay_is_refused() {
        let anchor = leg("browser", BROWSER, Some(media("browser", false)));
        let peer = leg("desk", DESK_PHONE, Some(media("desk", false)));
        assert_eq!(
            reanchor_refusal(&anchor, &peer, false),
            Some("browser".to_string())
        );
    }

    #[test]
    fn a_browser_anchor_that_relays_keeps_its_call_and_is_not_refused() {
        let anchor = leg("browser", BROWSER, Some(media("browser", true)));
        let peer = leg("desk", DESK_PHONE, Some(media("desk", false)));
        assert_eq!(reanchor_refusal(&anchor, &peer, false), None);
    }

    #[test]
    fn a_browser_leg_with_no_engine_session_is_not_refused() {
        let anchor = leg("caller", DESK_PHONE, Some(media("caller", false)));
        let peer = leg("browser", BROWSER, None);
        assert_eq!(reanchor_refusal(&anchor, &peer, false), None);
        let anchor = leg("browser", BROWSER, None);
        let peer = leg("other-browser", BROWSER, None);
        assert_eq!(reanchor_refusal(&anchor, &peer, false), None);
    }

    #[test]
    fn plain_and_sdes_legs_are_not_refused() {
        for (anchor_sdp, peer_sdp) in [
            (DESK_PHONE, DESK_PHONE),
            (SDES_PHONE, DESK_PHONE),
            (DESK_PHONE, SDES_PHONE),
        ] {
            let anchor = leg("caller", anchor_sdp, Some(media("caller", false)));
            let peer = leg("phone", peer_sdp, Some(media("phone", false)));
            assert_eq!(reanchor_refusal(&anchor, &peer, false), None);
        }
    }
}
