//! The wake webhook an app-client listener reaches a backgrounded app with.
//!
//! An app is usually not running when it is called: it has no data channel
//! up, and only a push can bring it back. siphon cannot push itself (the
//! push credentials and the identity's devices are the operator's), so it
//! asks the operator's wake webhook to. The wake carries siphon's own
//! data-only offer (RFC 8841), made by the media engine for this call; the
//! woken app answers it with a `/notify` `answer` naming the wake's
//! `call_nonce`, and is rung over the data channel that answer brings up.
//!
//! The contract is siphon's own, stated here, not any one operator's:
//!
//! ```text
//! POST <wake.url>
//! {"type": "wake", "listener": "<name>", "identity": "<who is called>",
//!  "caller": "<who calls>", "caller_display": "<display name>" | null,
//!  "call_nonce": "<128-bit hex>", "session_id": "<sorted identity|caller>",
//!  "sdp": "<siphon's data-only offer>",
//!  "candidates": [{"candidate": "candidate:...", "sdpMid": "0", "sdpMLineIndex": 0}],
//!  "sent_at": <ms since epoch>, "expires_at": <ms since epoch>}
//!
//! 200 {"ok": true, "pushed": <devices pushed>}     the app may come
//! 200 {"ok": true, "pushed": 0}                    none was: 480 App Not Reached
//! 200 {"ok": false, "status": "no-device"}         it cannot: 480 App Not Reached
//! anything else, or no answer in time              480 Wake Failed
//! ```
//!
//! The app answers with `POST /notify {"type": "answer", "from": <identity>,
//! "to": <caller>, "sdp", "candidates", "callNonce": <call_nonce>}`; an app
//! that sends no `callNonce` is matched on the pair, only while exactly one
//! call waits for it. The answer is not sent to the auth service: the nonce is
//! 128 random bits, good for this one call and one answer, and its `from`
//! must be the identity woken. A wake no app answered by `expires_at` is over.
//! A woken app that declines posts `{"type": "reject"}` the same way.
//!
//! When the call ends before an app answered (the caller gave up, or it was
//! answered elsewhere), siphon tells the webhook so the devices stop ringing:
//!
//! ```text
//! POST <wake.url>
//! {"type": "cancel", "listener": "<name>", "identity": "<who was called>",
//!  "call_nonce": "<the wake's>",
//!  "reason": "caller-cancelled" | "answered-elsewhere" | "declined"}
//! ```
//!
//! Any 2xx is enough, and a cancel is not retried: a device that misses it
//! finds the call gone when its answer arrives.

use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Mint a call token: 128 random bits as lower-case hex.
pub fn mint_call_token() -> Result<String, getrandom::Error> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// What siphon posts to wake an identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WakeRequest<'a> {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub listener: &'a str,
    pub identity: &'a str,
    pub caller: &'a str,
    pub caller_display: Option<&'a str>,
    pub call_nonce: &'a str,
    pub session_id: &'a str,
    /// siphon's data-only offer for the app to answer (RFC 8841).
    pub sdp: &'a str,
    /// The offer's ICE candidates, as the app adds them:
    /// `{candidate, sdpMid, sdpMLineIndex}`.
    pub candidates: &'a [serde_json::Value],
    pub sent_at: u64,
    pub expires_at: u64,
}

/// Why a wake is cancelled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CancelReason {
    /// The caller gave up, or the dial timed out.
    CallerCancelled,
    /// Another device, or another branch of the dial, took the call.
    AnsweredElsewhere,
    /// The user declined it on one of their devices.
    Declined,
}

impl CancelReason {
    /// As the webhook and the app are told it.
    pub fn as_str(self) -> &'static str {
        match self {
            CancelReason::CallerCancelled => "caller-cancelled",
            CancelReason::AnsweredElsewhere => "answered-elsewhere",
            CancelReason::Declined => "declined",
        }
    }
}

/// What siphon posts when a woken call ends before an app answered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CancelRequest<'a> {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub listener: &'a str,
    pub identity: &'a str,
    pub call_nonce: &'a str,
    pub reason: CancelReason,
}

/// What came of a wake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Woken {
    /// The webhook pushed the call, to `devices` devices when it said.
    Pushed { devices: Option<u64> },
    /// The identity has no device to push to.
    NoDevice,
    /// The webhook could not be reached, or said something siphon cannot
    /// read as either answer. Why, for the log.
    Failed(String),
}

#[derive(Debug, Deserialize)]
struct WakeAnswer {
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    pushed: Option<u64>,
    #[serde(default)]
    status: Option<String>,
}

/// The `status` a webhook answers with when the identity has no device.
const NO_DEVICE: &str = "no-device";

/// A client for one listener's wake webhook.
#[derive(Debug, Clone)]
pub struct WakeClient {
    http: reqwest::Client,
    url: String,
}

impl WakeClient {
    /// A client posting to `url`, giving up after `timeout`, sending `bearer`
    /// as its `Authorization` on every call when set.
    pub fn new(
        url: String,
        timeout: Duration,
        bearer: Option<http::HeaderValue>,
    ) -> Result<Self, String> {
        let mut builder = reqwest::Client::builder().timeout(timeout);
        if let Some(bearer) = bearer {
            let mut headers = reqwest::header::HeaderMap::new();
            headers.insert(reqwest::header::AUTHORIZATION, bearer);
            builder = builder.default_headers(headers);
        }
        let http = builder
            .build()
            .map_err(|error| format!("wake client: {error}"))?;
        Ok(WakeClient { http, url })
    }

    /// Ask the webhook to push `request`'s call to the identity's devices.
    pub async fn wake(&self, request: &WakeRequest<'_>) -> Woken {
        let response = match self.http.post(&self.url).json(request).send().await {
            Ok(response) => response,
            Err(error) => return Woken::Failed(error.to_string()),
        };
        let status = response.status();
        if !status.is_success() {
            return Woken::Failed(format!("HTTP {status}"));
        }
        let body = match response.bytes().await {
            Ok(body) => body,
            Err(error) => return Woken::Failed(error.to_string()),
        };
        let answer: WakeAnswer = match serde_json::from_slice(&body) {
            Ok(answer) => answer,
            Err(error) => return Woken::Failed(format!("unreadable answer: {error}")),
        };
        if answer.ok {
            return match answer.pushed {
                Some(0) => Woken::NoDevice,
                devices => Woken::Pushed { devices },
            };
        }
        match answer.status.as_deref().map(str::trim) {
            Some(NO_DEVICE) => Woken::NoDevice,
            Some(status) => Woken::Failed(format!("refused: {status}")),
            None => Woken::Failed("ok is not true".to_owned()),
        }
    }

    /// Tell the webhook a woken call is over. Whether it took it, for the
    /// log: a cancel is not retried.
    pub async fn cancel(&self, request: &CancelRequest<'_>) -> bool {
        match self.http.post(&self.url).json(request).send().await {
            Ok(response) => response.status().is_success(),
            Err(_) => false,
        }
    }
}

#[cfg(test)]
#[path = "wake_tests.rs"]
mod tests;
