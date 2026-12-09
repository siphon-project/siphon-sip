//! The JSON messages an app and siphon exchange over the session's data
//! channel once it is up.
//!
//! The shipped app speaks two dialects at once, so parsing is lenient where
//! the app is (the kind under `msgType` or `type`, the action under `action`
//! or `payload.type`, a digit or transfer target at top level or under
//! `payload`) and the builders emit exactly the shapes the app acts on: an end
//! goes out as both `signaling/end-call` (Android) and `call/end` (iOS CallKit
//! drops the call only on that one).

use serde_json::{json, Map, Value};

use crate::media::sdp::SdpBody;

/// A data-channel message from the app, by what siphon must do with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Inbound {
    /// A call from the app: a re-offer on the session's association that adds
    /// active audio. siphon acks it at once and answers it when the far party
    /// answers.
    Ring {
        /// The re-offer, verbatim.
        sdp: String,
        /// The app's id for this call, echoed on every message about it.
        call_id: Option<Value>,
    },
    /// The app's answer to a re-offer siphon sent it.
    Answer {
        /// The answer, verbatim.
        sdp: String,
    },
    /// A hang-up with nothing to answer: `call/end`, or a `signaling/end-call`
    /// without an inactive offer.
    End {
        /// The reason the app gave, `hangup` when it gave none.
        reason: String,
    },
    /// A hang-up that renegotiates: the app's re-offer with no active audio,
    /// which siphon must answer so the association can carry the next call.
    EndOffer {
        /// The inactive re-offer, verbatim.
        sdp: String,
        /// The reason the app gave, `hangup` when it gave none.
        reason: String,
    },
    /// The app's answer to an inactive re-offer siphon sent it on a hang-up.
    EndAnswer {
        /// The answer, verbatim.
        sdp: String,
    },
    /// The app heard a ring or an answer.
    Ack {
        /// `ring` or `answer`, as the app named it.
        ack_for: Option<String>,
    },
    /// A DTMF digit.
    Dtmf {
        /// The digit, as the app sent it.
        digit: String,
    },
    /// A request to transfer the call.
    Transfer {
        /// The transfer target, as the app sent it.
        target: String,
    },
    /// Anything else, named for the log.
    Other {
        /// `msgType` (or `type`), empty when absent.
        kind: String,
        /// `action` (or `payload.type`), empty when absent.
        action: String,
    },
}

/// Why a data-channel message could not be read at all.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChannelError {
    /// Not JSON.
    #[error("data channel message is not JSON")]
    NotJson,
    /// JSON, but not an object.
    #[error("data channel message is not a JSON object")]
    NotAnObject,
}

/// The `reason` an end carries when the app gave none.
const DEFAULT_END_REASON: &str = "hangup";

/// Read one data-channel message.
pub fn parse(bytes: &[u8]) -> Result<Inbound, ChannelError> {
    let value: Value = serde_json::from_slice(bytes).map_err(|_| ChannelError::NotJson)?;
    let Value::Object(message) = value else {
        return Err(ChannelError::NotAnObject);
    };
    let empty = Map::new();
    let payload = match message.get("payload") {
        Some(Value::Object(payload)) => payload,
        _ => &empty,
    };
    let kind = text(&message, "msgType")
        .or_else(|| text(&message, "type"))
        .unwrap_or_default();
    let action = text(&message, "action")
        .or_else(|| text(payload, "type"))
        .unwrap_or_default()
        .to_ascii_lowercase();
    let payload_type = text(payload, "type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let sdp = payload
        .get("sdp")
        .and_then(Value::as_str)
        .filter(|sdp| !sdp.trim().is_empty())
        .map(str::to_owned);
    let reason = || text(&message, "reason").unwrap_or_else(|| DEFAULT_END_REASON.to_owned());

    if kind == "call" && matches!(action.as_str(), "end" | "hangup") {
        return Ok(Inbound::End { reason: reason() });
    }
    if kind == "signaling" && action == "end-call" {
        return Ok(match sdp {
            Some(sdp) if payload_type == "answer" => Inbound::EndAnswer { sdp },
            Some(sdp) if !has_active_audio(&sdp) => Inbound::EndOffer {
                sdp,
                reason: reason(),
            },
            _ => Inbound::End { reason: reason() },
        });
    }
    if kind != "signaling" {
        return Ok(other_kind(&message, payload, kind, action));
    }
    match (payload_type.as_str(), sdp) {
        ("answer", Some(sdp)) if has_active_audio(&sdp) => Ok(Inbound::Answer { sdp }),
        ("offer", Some(sdp)) if has_active_audio(&sdp) => Ok(Inbound::Ring {
            sdp,
            call_id: payload
                .get("callId")
                .or_else(|| message.get("callId"))
                .filter(|id| !id.is_null())
                .cloned(),
        }),
        ("offer", Some(sdp)) => Ok(Inbound::EndOffer {
            sdp,
            reason: reason(),
        }),
        _ => Ok(Inbound::Other { kind, action }),
    }
}

/// A message that is not `signaling`: an ack, a digit, a transfer or other.
fn other_kind(
    message: &Map<String, Value>,
    payload: &Map<String, Value>,
    kind: String,
    action: String,
) -> Inbound {
    if kind == "call" && action == "ack" {
        return Inbound::Ack {
            ack_for: text(message, "ackFor"),
        };
    }
    let digit = text(message, "digit").or_else(|| text(payload, "digit"));
    if matches!(kind.as_str(), "dtmf" | "digit") || matches!(action.as_str(), "dtmf" | "digit") {
        if let Some(digit) = digit {
            return Inbound::Dtmf { digit };
        }
    }
    if matches!(action.as_str(), "transfer" | "redirect") {
        if let Some(target) = text(message, "targetId").or_else(|| text(payload, "targetId")) {
            return Inbound::Transfer { target };
        }
    }
    Inbound::Other { kind, action }
}

/// A non-empty string field, or a number written as one.
fn text(object: &Map<String, Value>, key: &str) -> Option<String> {
    match object.get(key)? {
        Value::String(text) if !text.trim().is_empty() => Some(text.trim().to_owned()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

/// Whether an SDP has an audio stream that is on: a non-zero port and not
/// `a=inactive` (RFC 3264 §5.1, §8.2). A re-offer without one is a hang-up.
pub fn has_active_audio(sdp: &str) -> bool {
    SdpBody::parse(sdp).media_sections.iter().any(|media| {
        media.media_type == "audio" && media.port != 0 && !media.attrs().contains(&"inactive")
    })
}

/// Who a signalling message is between, as the app names them, and the
/// app's id for the call it is about.
#[derive(Debug, Clone)]
pub struct Parties<'a> {
    /// The party siphon speaks as.
    pub from: &'a str,
    /// The app's identity.
    pub to: &'a str,
    /// The app's `sessionId`.
    pub session_id: &'a str,
    /// The app's id for the call, echoed as it arrived.
    pub call_id: Option<&'a Value>,
}

/// What an ack acknowledges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AckFor {
    /// siphon heard the app's ring.
    Ring,
    /// The far party answered.
    Answer,
}

impl AckFor {
    fn as_str(self) -> &'static str {
        match self {
            AckFor::Ring => "ring",
            AckFor::Answer => "answer",
        }
    }
}

/// `call/ack`, telling the app siphon heard its ring, or that the call is
/// answered.
pub fn ack(ack_for: AckFor, call_id: Option<&Value>) -> Vec<u8> {
    let mut message = json!({"msgType": "call", "action": "ack", "ackFor": ack_for.as_str()});
    with_call_id(&mut message, call_id);
    message.to_string().into_bytes()
}

/// The answer to the app's ring, sent when the far party answers.
pub fn answer(parties: &Parties<'_>, sdp: &str) -> Vec<u8> {
    let mut message = json!({
        "msgType": "signaling",
        "payload": signaling_payload("answer", parties, sdp),
    });
    with_call_id(&mut message, parties.call_id);
    message.to_string().into_bytes()
}

/// A call to the app: the engine's offer for it, bundled onto the data
/// call's transport, in the shape the app's own ring takes.
pub fn ring(parties: &Parties<'_>, sdp: &str) -> Vec<u8> {
    let mut message = json!({
        "msgType": "signaling",
        "action": "offer",
        "payload": signaling_payload("offer", parties, sdp),
    });
    with_call_id(&mut message, parties.call_id);
    message.to_string().into_bytes()
}

/// The answer to the app's inactive hang-up re-offer.
pub fn end_answer(parties: &Parties<'_>, sdp: &str) -> Vec<u8> {
    let mut message = json!({
        "msgType": "signaling",
        "action": "end-call",
        "payload": signaling_payload("answer", parties, sdp),
    });
    with_call_id(&mut message, parties.call_id);
    message.to_string().into_bytes()
}

/// A hang-up from siphon's side, in both dialects and in the order the app
/// needs them: the inactive re-offer in `signaling/end-call` (Android
/// renegotiates on it), then `call/end` (iOS CallKit ends only on that).
pub fn end(parties: &Parties<'_>, inactive_offer: &str, reason: &str) -> [Vec<u8>; 2] {
    let mut renegotiate = json!({
        "msgType": "signaling",
        "action": "end-call",
        "reason": reason,
        "payload": signaling_payload("offer", parties, inactive_offer),
    });
    with_call_id(&mut renegotiate, parties.call_id);
    let mut end = json!({"msgType": "call", "action": "end", "reason": reason});
    with_call_id(&mut end, parties.call_id);
    [
        renegotiate.to_string().into_bytes(),
        end.to_string().into_bytes(),
    ]
}

/// A hang-up with nothing to renegotiate: `call/end` (iOS CallKit drops the
/// call on it), then a `signaling/end-call` with no offer, which both apps
/// take as hang-up-now when the call id matches. Used when the call never
/// got audio, or siphon refuses it outright.
pub fn hang_up_now(call_id: Option<&Value>, reason: &str) -> [Vec<u8>; 2] {
    let mut end = json!({"msgType": "call", "action": "end", "reason": reason});
    with_call_id(&mut end, call_id);
    let mut bare = json!({"msgType": "signaling", "action": "end-call", "reason": reason});
    with_call_id(&mut bare, call_id);
    [end.to_string().into_bytes(), bare.to_string().into_bytes()]
}

fn signaling_payload(kind: &str, parties: &Parties<'_>, sdp: &str) -> Value {
    let mut payload = json!({
        "type": kind,
        "from": parties.from,
        "to": parties.to,
        "sessionId": parties.session_id,
        "sdp": sdp,
    });
    with_call_id(&mut payload, parties.call_id);
    payload
}

/// Echo the app's call id, when it gave one: iOS ignores an end whose id it
/// never adopted.
fn with_call_id(message: &mut Value, call_id: Option<&Value>) {
    if let (Value::Object(message), Some(call_id)) = (message, call_id) {
        message.insert("callId".to_owned(), call_id.clone());
    }
}

#[cfg(test)]
#[path = "channel_tests.rs"]
mod tests;
