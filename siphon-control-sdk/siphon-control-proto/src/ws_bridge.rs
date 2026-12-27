//! Payloads of a WebSocket bridge's two events, and the parties and modes a
//! bridge names: `stream_start` with `mode: "bridge"` hands one party's media
//! to a bot (`party` says which), with `mode: "join"` adds a bot to the call
//! that both parties hear, or one alone (`whisper_to`).

use serde::{Deserialize, Serialize};

/// A party of a two-party call, as the media engine names it.
///
/// The **offerer** is the party whose engine tag is the call's `from_tag`
/// (the caller of a call siphon answered), the **answerer** the to-tag leg.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum BridgeParty {
    /// The from-tag leg: what a takeover takes when no party is named.
    Offerer,
    /// The to-tag leg.
    Answerer,
    /// A party this build does not know: what a newer server's word decodes
    /// to, so the event still arrives. Never sent.
    #[serde(other)]
    Unknown,
}

impl BridgeParty {
    /// The wire token.
    pub const fn as_str(self) -> &'static str {
        match self {
            BridgeParty::Offerer => "offerer",
            BridgeParty::Answerer => "answerer",
            BridgeParty::Unknown => "unknown",
        }
    }

    /// The party called `name`, in any case: `offerer` or `answerer`.
    pub fn from_name(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "offerer" => Some(BridgeParty::Offerer),
            "answerer" => Some(BridgeParty::Answerer),
            _ => None,
        }
    }
}

/// How a bot that joined a call is heard, on a bridge event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum BridgeJoinMode {
    /// Both parties hear the bot and keep talking to each other.
    Join,
    /// Only the `whisper_to` party hears the bot.
    Whisper,
    /// A mode this build does not know. Never sent.
    #[serde(other)]
    Unknown,
}

impl BridgeJoinMode {
    /// The wire token.
    pub const fn as_str(self) -> &'static str {
        match self {
            BridgeJoinMode::Join => "join",
            BridgeJoinMode::Whisper => "whisper",
            BridgeJoinMode::Unknown => "unknown",
        }
    }
}

/// Payload of [`SipEvent::WsBridgeStarted`](crate::sip::SipEvent::WsBridgeStarted).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsBridgeStartedPayload {
    /// The bridged leg's from-tag.
    #[serde(default)]
    pub from_tag: String,
    /// Correlator between this event and the `start` frame on the socket.
    #[serde(default)]
    pub stream_id: String,
    /// The URI the engine dialled.
    #[serde(default)]
    pub ws_uri: String,
    /// Wire sample rate in Hz (L16, little-endian).
    #[serde(default)]
    pub sample_rate: u32,
    /// The party a takeover took; `None` for a bot that joined, and from a
    /// server that predates the field (which took the offerer).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub party: Option<BridgeParty>,
    /// How a bot that joined is heard; `None` for a takeover.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<BridgeJoinMode>,
    /// The party that hears a whisper; `None` otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub whisper_to: Option<BridgeParty>,
}

/// Payload of [`SipEvent::WsBridgeEnded`](crate::sip::SipEvent::WsBridgeEnded).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsBridgeEndedPayload {
    #[serde(default)]
    pub from_tag: String,
    /// The stream id from the matching `WsBridgeStarted`.
    #[serde(default)]
    pub stream_id: String,
    /// `detached`, `server_closed`, `server_stopped`, `call_ended`,
    /// `transport_error` or `restored` (a standby took the call over without
    /// the bot that had joined it).
    #[serde(default)]
    pub reason: String,
    /// Whether the end needs acting on: a takeover ended for a reason the app
    /// did not ask for.
    ///
    /// Weightier than the tee's flag of the same name: a takeover *is* the
    /// call's media path, so anything but `detached` or `call_ended` leaves
    /// both parties up and hearing nothing. A bot that joined leaves the call
    /// relaying however it ends, so its end is never unexpected. An app that
    /// branches on nothing else should branch on this.
    #[serde(default)]
    pub unexpected: bool,
    /// As on [`WsBridgeStartedPayload::party`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub party: Option<BridgeParty>,
    /// As on [`WsBridgeStartedPayload::mode`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<BridgeJoinMode>,
    /// As on [`WsBridgeStartedPayload::whisper_to`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub whisper_to: Option<BridgeParty>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_takeover_names_its_party_and_a_join_its_mode() {
        let takeover: WsBridgeStartedPayload = serde_json::from_value(serde_json::json!({
            "from_tag": "tag-a", "stream_id": "s1", "ws_uri": "wss://bot.example.com/s",
            "sample_rate": 16000, "party": "answerer",
        }))
        .unwrap();
        assert_eq!(takeover.party, Some(BridgeParty::Answerer));
        assert_eq!(takeover.mode, None);

        let whisper: WsBridgeEndedPayload = serde_json::from_value(serde_json::json!({
            "from_tag": "tag-a", "stream_id": "s1", "reason": "restored",
            "unexpected": false, "mode": "whisper", "whisper_to": "offerer",
        }))
        .unwrap();
        assert_eq!(whisper.mode, Some(BridgeJoinMode::Whisper));
        assert_eq!(whisper.whisper_to, Some(BridgeParty::Offerer));
        assert_eq!(whisper.party, None);
    }

    /// A server older than the fields sends none; a newer one may send a
    /// word this build does not know. Both still decode.
    #[test]
    fn absent_and_unknown_values_still_decode() {
        let older: WsBridgeEndedPayload = serde_json::from_value(serde_json::json!({
            "from_tag": "tag-a", "stream_id": "s1", "reason": "detached", "unexpected": false,
        }))
        .unwrap();
        assert_eq!(
            (older.party, older.mode, older.whisper_to),
            (None, None, None)
        );
        let serialized = serde_json::to_value(&older).unwrap();
        assert!(serialized.get("party").is_none(), "{serialized}");

        let newer: WsBridgeStartedPayload = serde_json::from_value(serde_json::json!({
            "party": "third", "mode": "barge",
        }))
        .unwrap();
        assert_eq!(newer.party, Some(BridgeParty::Unknown));
        assert_eq!(newer.mode, Some(BridgeJoinMode::Unknown));
    }

    #[test]
    fn names_parse_in_any_case_and_print_as_the_wire_token() {
        assert_eq!(
            BridgeParty::from_name("Answerer"),
            Some(BridgeParty::Answerer)
        );
        assert_eq!(BridgeParty::from_name("callee"), None);
        assert_eq!(BridgeParty::Offerer.as_str(), "offerer");
        assert_eq!(BridgeJoinMode::Whisper.as_str(), "whisper");
    }
}
