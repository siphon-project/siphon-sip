//! An SBI request or response as the JSON document of HEP protocol type
//! 0x68.
//!
//! The HEP registry names the type ("5G SBI, HTTP/2 between network
//! functions, one request or response per packet") without a schema, so the
//! document is siphon's own:
//!
//! ```json
//! {"version": 1, "kind": "request", "method": "POST",
//!  "uri": "http://pcf.example.org/npcf-policyauthorization/v1/app-sessions",
//!  "headers": {"content-type": "application/json"},
//!  "body": {"ascReqData": {}},
//!  "corr": {"sip_call_id": "...", "app_session_id": "...", "ue_ip": "...",
//!           "supi": "...", "gpsi": "...", "dnn": "..."}}
//! ```
//!
//! A response adds `"status"` and keeps the request's `method` and `uri`.
//! `body` is the JSON value when the body is JSON, else the text; a body that
//! is not UTF-8 is `body_base64`. A header named twice has its values joined
//! with `", "` (RFC 9110 §5.3). Credential fields arrive redacted
//! ([`crate::pcap_spool::http::REDACTED`]). The HTTP/2 stream id is not sent:
//! reqwest owns the connection and does not expose it. `corr` is the flat
//! object the registry asks of signalling JSON types, the identifiers found
//! in the exchange's bodies and query.

use base64::Engine;
use serde::Serialize;
use serde_json::{Map, Value};

use crate::pcap_spool::http::{Exchange, Response};
use crate::sbi::exchange::app_session_in;

/// Nesting a body is searched to for `corr` identifiers.
const SEARCH_DEPTH: u8 = 3;

/// The identifiers that tie an exchange to a call and a subscriber.
#[derive(Serialize, Default, Debug, PartialEq, Eq)]
pub struct Correlation {
    #[serde(skip_serializing_if = "Option::is_none")]
    sip_call_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    app_session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ue_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    supi: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gpsi: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dnn: Option<String>,
}

impl Correlation {
    /// The identifiers of `exchange`: the call and app session given, then
    /// the UE address, SUPI, GPSI and DNN from the query and the bodies
    /// (TS 29.514 `AppSessionContextReqData`, TS 29.521 discovery query).
    pub fn of(
        exchange: &Exchange,
        sip_call_id: Option<&str>,
        app_session_id: Option<&str>,
    ) -> Self {
        let mut correlation = Correlation {
            sip_call_id: sip_call_id.map(String::from),
            app_session_id: app_session_id.map(String::from),
            ..Correlation::default()
        };
        if let Some((_, query)) = exchange.request.path.split_once('?') {
            for pair in query.split('&') {
                if let Some((key, value)) = pair.split_once('=') {
                    correlation.offer(key, value);
                }
            }
        }
        let bodies = std::iter::once(&exchange.request.body)
            .chain(exchange.response.iter().map(|(response, _)| &response.body));
        for body in bodies {
            if let Ok(document) = serde_json::from_slice::<Value>(body) {
                correlation.search(&document, 0);
            }
        }
        correlation
    }

    fn search(&mut self, value: &Value, depth: u8) {
        let Value::Object(fields) = value else {
            return;
        };
        for (key, field) in fields {
            match field {
                Value::String(text) => self.offer(key, text),
                Value::Object(_) if depth < SEARCH_DEPTH => self.search(field, depth + 1),
                _ => {}
            }
        }
    }

    /// Keep the first value seen for each identifier.
    fn offer(&mut self, key: &str, value: &str) {
        let slot = match key {
            "ueIpv4" | "ueIpv6" | "ipv4Addr" | "ipv6Prefix" => &mut self.ue_ip,
            "supi" => &mut self.supi,
            "gpsi" => &mut self.gpsi,
            "dnn" => &mut self.dnn,
            _ => return,
        };
        if slot.is_none() && !value.is_empty() {
            *slot = Some(value.to_string());
        }
    }
}

#[derive(Serialize)]
struct Document<'a> {
    version: u8,
    kind: &'static str,
    method: &'a str,
    uri: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<u16>,
    headers: Map<String, Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    body: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    body_base64: Option<String>,
    corr: &'a Correlation,
}

fn uri(exchange: &Exchange) -> String {
    let request = &exchange.request;
    format!("{}://{}{}", request.scheme, request.authority, request.path)
}

fn headers(fields: &[(String, bytes::Bytes)]) -> Map<String, Value> {
    let mut headers = Map::new();
    for (name, value) in fields {
        let value = String::from_utf8_lossy(value);
        match headers.get_mut(name) {
            Some(Value::String(joined)) => {
                joined.push_str(", ");
                joined.push_str(&value);
            }
            _ => {
                headers.insert(name.clone(), Value::String(value.into_owned()));
            }
        }
    }
    headers
}

/// `(body, body_base64)`: the JSON value, else the text, else base64.
fn body(bytes: &[u8]) -> (Option<Value>, Option<String>) {
    if bytes.is_empty() {
        return (None, None);
    }
    if let Ok(value) = serde_json::from_slice::<Value>(bytes) {
        return (Some(value), None);
    }
    match std::str::from_utf8(bytes) {
        Ok(text) => (Some(Value::String(text.to_string())), None),
        Err(_) => (
            None,
            Some(base64::engine::general_purpose::STANDARD.encode(bytes)),
        ),
    }
}

fn to_json(document: &Document<'_>) -> Vec<u8> {
    // A Document of strings, numbers and JSON values always serializes.
    serde_json::to_vec(document).unwrap_or_default()
}

/// The request's document.
pub fn request_document(exchange: &Exchange, correlation: &Correlation) -> Vec<u8> {
    let (body, body_base64) = body(&exchange.request.body);
    to_json(&Document {
        version: 1,
        kind: "request",
        method: &exchange.request.method,
        uri: uri(exchange),
        status: None,
        headers: headers(&exchange.request.headers),
        body,
        body_base64,
        corr: correlation,
    })
}

/// The response's document.
pub fn response_document(
    exchange: &Exchange,
    response: &Response,
    correlation: &Correlation,
) -> Vec<u8> {
    let (body, body_base64) = body(&response.body);
    to_json(&Document {
        version: 1,
        kind: "response",
        method: &exchange.request.method,
        uri: uri(exchange),
        status: Some(response.status),
        headers: headers(&response.headers),
        body,
        body_base64,
        corr: correlation,
    })
}

/// The app session an exchange addresses (its path), or the one its 201
/// created (the `location` field).
pub fn created_app_session(exchange: &Exchange) -> Option<String> {
    app_session_in(&exchange.request.path).or_else(|| {
        let (response, _) = exchange.response.as_ref()?;
        let (_, location) = response
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("location"))?;
        app_session_in(std::str::from_utf8(location).ok()?)
    })
}

/// Whether the exchange deleted its app session (TS 29.514 §4.2.4: `POST
/// .../delete`, or a `DELETE`): answered 2xx, or 404 when the PCF no longer
/// had it.
pub fn ends_app_session(exchange: &Exchange, status: u16) -> bool {
    let request = &exchange.request;
    let path = request.path.split('?').next().unwrap_or_default();
    let deletes = request.method.eq_ignore_ascii_case("DELETE")
        || (request.method.eq_ignore_ascii_case("POST") && path.ends_with("/delete"));
    deletes && ((200..300).contains(&status) || status == 404)
}

#[cfg(test)]
#[path = "sbi_tests.rs"]
pub(super) mod tests;
