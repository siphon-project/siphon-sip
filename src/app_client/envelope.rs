//! The `/notify` request envelope an app client posts: the JSON body, its
//! nested payload wrappers, and the auth headers that override body fields.
//!
//! Clients in the field wrap the same request several ways, and all of them
//! have to keep working:
//! - the request is the body itself, or sits under `payload`, `body` or
//!   `data.body` (or is `data` when that carries a `type`), each either a JSON
//!   object or a JSON string holding one;
//! - `x-sign`/`xsign` and `x-data`/`xdata` may be in any of those layers, and an
//!   HTTP header of that name wins over all of them (the signature is computed
//!   over the header's x-data, and a nested `xdata` can be a different value);
//! - `protocol` is in the body or a header; absent or `webrtc` is a call,
//!   `plaintext` is a messaging path siphon does not serve.

use http::HeaderMap;
use serde_json::{Map, Value};

/// What a client asked for in one `/notify` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotifyKind {
    /// A new call from the app, or an ICE restart of one (`ice_restart`).
    Offer,
    /// Trickled ICE candidates for an attempt.
    IceBatch,
    /// The app answering a call siphon offered it.
    Answer,
    /// The app withdrawing a call it offered.
    Cancel,
    /// The app declining a call siphon offered it.
    Reject,
    /// A `type` siphon has no meaning for, kept as sent (lower-cased).
    Other(String),
}

impl NotifyKind {
    fn from_type(value: Option<&str>) -> Self {
        match value
            .map(|text| text.trim().to_ascii_lowercase())
            .as_deref()
        {
            None | Some("") | Some("offer") => NotifyKind::Offer,
            Some("ice-batch") => NotifyKind::IceBatch,
            Some("answer") => NotifyKind::Answer,
            Some("cancel") => NotifyKind::Cancel,
            Some("reject") => NotifyKind::Reject,
            Some(other) => NotifyKind::Other(other.to_string()),
        }
    }
}

/// One parsed `/notify` request.
#[derive(Debug, Clone, PartialEq)]
pub struct NotifyRequest {
    pub kind: NotifyKind,
    /// The caller's identity as the client states it. Never trusted on its
    /// own: auth resolves the signer, and an offer whose `from` is not that
    /// signer is refused.
    pub from: Option<String>,
    pub to: Option<String>,
    /// The client's session key, `sorted(from, to)` joined with `|`.
    pub session_id: Option<String>,
    pub sdp: Option<String>,
    /// The trickled candidates as the client sent them.
    pub candidates: Vec<Value>,
    /// The client's per-attempt id: an integer on some clients, sent as a
    /// number or a string. `0` means none.
    pub call_id: Option<String>,
    /// The client's per-attempt nonce, on clients that send one.
    pub call_nonce: Option<String>,
    /// An offer that re-ICEs an attempt already under way.
    pub ice_restart: bool,
    pub x_sign: Option<String>,
    pub x_data: Option<String>,
    pub service_provider: Option<String>,
}

/// Why a `/notify` body is refused before anything else looks at it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EnvelopeError {
    /// 400 `{"error":"JSON object required"}`.
    #[error("JSON object required")]
    NotAnObject,
    /// 501: the messaging protocol, which siphon does not serve.
    #[error("protocol plaintext is not supported")]
    Plaintext,
    /// 400: neither a call nor messaging.
    #[error("protocol must be webrtc or plaintext")]
    UnknownProtocol(String),
}

impl EnvelopeError {
    /// The HTTP status the client gets for this refusal.
    pub fn status(&self) -> http::StatusCode {
        match self {
            EnvelopeError::Plaintext => http::StatusCode::NOT_IMPLEMENTED,
            EnvelopeError::NotAnObject | EnvelopeError::UnknownProtocol(_) => {
                http::StatusCode::BAD_REQUEST
            }
        }
    }
}

/// Parse a `/notify` request body and its headers.
pub fn parse_notify(body: &[u8], headers: &HeaderMap) -> Result<NotifyRequest, EnvelopeError> {
    let text = String::from_utf8_lossy(body);
    let text = text.trim_start_matches('\u{feff}').trim();
    let Ok(Value::Object(raw)) = serde_json::from_str::<Value>(text) else {
        return Err(EnvelopeError::NotAnObject);
    };
    let protocol = raw
        .get("protocol")
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| header(headers, &["protocol"]))
        .map(|value| value.trim().to_ascii_lowercase())
        .unwrap_or_default();
    match protocol.as_str() {
        "" | "webrtc" => {}
        "plaintext" => return Err(EnvelopeError::Plaintext),
        _ => return Err(EnvelopeError::UnknownProtocol(protocol)),
    }

    let nested = as_object(raw.get("payload"));
    let wrapped = as_object(raw.get("body"));
    let data = as_object(raw.get("data"));
    let data_body = data.as_ref().and_then(|data| as_object(data.get("body")));
    let request = nested
        .clone()
        .or_else(|| wrapped.clone())
        .or_else(|| data_body.clone())
        .or_else(|| data.clone().filter(|data| data.get("type").is_some()))
        .unwrap_or_else(|| raw.clone());
    let layers = [
        Some(&raw),
        data.as_ref(),
        nested.as_ref(),
        wrapped.as_ref(),
        data_body.as_ref(),
        Some(&request),
    ];
    let first = |keys: &[&str]| {
        layers
            .iter()
            .flatten()
            .find_map(|layer| keys.iter().find_map(|key| text_field(layer, key)))
    };

    Ok(NotifyRequest {
        kind: NotifyKind::from_type(request.get("type").and_then(Value::as_str)),
        from: text_field(&request, "from").or_else(|| {
            first_of(
                &[&request, &raw],
                &["From", "caller", "fromIdentity", "fromEns", "author"],
            )
        }),
        to: text_field(&request, "to").or_else(|| {
            first_of(
                &[&request, &raw],
                &["To", "callee", "toIdentity", "toEns", "recipient"],
            )
        }),
        session_id: text_field(&request, "sessionId"),
        // Byte for byte: an SDP body ends in CRLF (RFC 4566 §5), never trimmed.
        sdp: request
            .get("sdp")
            .and_then(Value::as_str)
            .filter(|sdp| !sdp.trim().is_empty())
            .map(str::to_string),
        candidates: match request.get("candidates") {
            Some(Value::Array(candidates)) => candidates
                .iter()
                .filter(|candidate| !is_empty(candidate))
                .cloned()
                .collect(),
            _ => Vec::new(),
        },
        call_id: call_id(request.get("callId")),
        call_nonce: text_field(&request, "callNonce"),
        ice_restart: truthy(request.get("iceRestart")),
        x_sign: header(headers, &["x-sign", "xsign"]).or_else(|| first(&["xsign", "x-sign"])),
        x_data: header(headers, &["x-data", "xdata"]).or_else(|| first(&["xdata", "x-data"])),
        service_provider: first(&["serviceProvider", "service_provider"]),
    })
}

/// A JSON object, or a JSON string holding one.
fn as_object(value: Option<&Value>) -> Option<Map<String, Value>> {
    match value? {
        Value::Object(object) => Some(object.clone()),
        Value::String(text) => match serde_json::from_str::<Value>(text.trim()) {
            Ok(Value::Object(object)) => Some(object),
            _ => None,
        },
        _ => None,
    }
}

/// A non-empty field as text: a string as is, a number as its digits.
fn text_field(object: &Map<String, Value>, key: &str) -> Option<String> {
    match object.get(key)? {
        Value::String(text) if !text.trim().is_empty() => Some(text.trim().to_string()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

fn first_of(objects: &[&Map<String, Value>], keys: &[&str]) -> Option<String> {
    objects
        .iter()
        .find_map(|object| keys.iter().find_map(|key| text_field(object, key)))
}

fn header(headers: &HeaderMap, names: &[&str]) -> Option<String> {
    names.iter().find_map(|name| {
        headers
            .get(*name)
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
    })
}

/// The client's `callId`: `0`, `false`/`true` and empty mean none.
fn call_id(value: Option<&Value>) -> Option<String> {
    let text = match value? {
        Value::Number(number) => number.to_string(),
        Value::String(text) => text.trim().to_string(),
        _ => return None,
    };
    (!text.is_empty() && text != "0").then_some(text)
}

fn truthy(value: Option<&Value>) -> bool {
    match value {
        Some(Value::Bool(flag)) => *flag,
        Some(Value::String(text)) => {
            matches!(
                text.trim().to_ascii_lowercase().as_str(),
                "true" | "1" | "yes"
            )
        }
        _ => false,
    }
}

fn is_empty(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(text) => text.is_empty(),
        _ => false,
    }
}

#[cfg(test)]
#[path = "envelope_tests.rs"]
mod tests;
