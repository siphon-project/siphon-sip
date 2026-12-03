//! The auth webhook an app-client listener verifies each request with.
//!
//! siphon cannot check an app's signature itself: the key that signs `x-data`
//! belongs to an identity only the operator's directory knows. So every
//! request's `x-sign`/`x-data` goes to the operator's auth service, which says
//! whose signature it is.
//!
//! The contract is siphon's own, stated here, not any one operator's:
//!
//! ```text
//! POST <auth.url>
//! {"listener": "<name>", "from": "<identity the app claims>", "to": "<dialled>",
//!  "x_sign": "<signature>", "x_data": "<signed value>", "received_at": <ms since epoch>}
//!
//! 200 {"ok": true, "identity": "<whose signature it is>"}
//! 200 {"ok": false, "status": "<why, for the log>"}
//! ```
//!
//! Fail closed: anything but a 2xx with `ok: true` and a non-empty `identity`
//! is a refusal, and an identity other than the `from` the app claimed is
//! refused too, so one identity's key can never speak for another. A service
//! that cannot be reached, or does not answer within `timeout`, is a 503: the
//! request is refused, and the client may retry, rather than let through.

use std::time::Duration;

use serde::{Deserialize, Serialize};

/// What siphon posts to the auth service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuthRequest<'a> {
    pub listener: &'a str,
    pub from: &'a str,
    pub to: &'a str,
    pub x_sign: &'a str,
    pub x_data: &'a str,
    pub received_at: u64,
}

#[derive(Debug, Deserialize)]
struct AuthAnswer {
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    identity: Option<String>,
    #[serde(default)]
    status: Option<String>,
}

/// Why a request was not authenticated.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthRefusal {
    /// The service said no, or answered something that is not a yes.
    #[error("auth service refused: {0}")]
    Refused(String),
    /// The service said yes for another identity than the one claimed.
    #[error("signature is {signer:?}'s, not {claimed:?}'s")]
    IdentityMismatch { signer: String, claimed: String },
    /// The service could not be reached or did not answer in time.
    #[error("auth service unavailable: {0}")]
    Unavailable(String),
}

impl AuthRefusal {
    /// The HTTP status the client gets.
    pub fn status(&self) -> http::StatusCode {
        match self {
            AuthRefusal::Unavailable(_) => http::StatusCode::SERVICE_UNAVAILABLE,
            AuthRefusal::Refused(_) | AuthRefusal::IdentityMismatch { .. } => {
                http::StatusCode::FORBIDDEN
            }
        }
    }

    /// The counter label for this refusal.
    pub fn reason(&self) -> &'static str {
        match self {
            AuthRefusal::Refused(_) => "auth_refused",
            AuthRefusal::IdentityMismatch { .. } => "identity_mismatch",
            AuthRefusal::Unavailable(_) => "auth_unavailable",
        }
    }
}

/// A client for one listener's auth service.
#[derive(Debug, Clone)]
pub struct AuthClient {
    http: reqwest::Client,
    url: String,
}

impl AuthClient {
    /// A client posting to `url`, giving up after `timeout`.
    pub fn new(url: String, timeout: Duration) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .map_err(|error| format!("auth client: {error}"))?;
        Ok(AuthClient { http, url })
    }

    /// Ask the service whose signature `request` carries. `Ok` is the
    /// verified identity, which is always `request.from`.
    pub async fn verify(&self, request: &AuthRequest<'_>) -> Result<String, AuthRefusal> {
        let response = self
            .http
            .post(&self.url)
            .json(request)
            .send()
            .await
            .map_err(|error| AuthRefusal::Unavailable(error.to_string()))?;
        let status = response.status();
        if status.is_server_error() {
            return Err(AuthRefusal::Unavailable(format!("HTTP {status}")));
        }
        let body = response
            .bytes()
            .await
            .map_err(|error| AuthRefusal::Unavailable(error.to_string()))?;
        if !status.is_success() {
            return Err(AuthRefusal::Refused(format!("HTTP {status}")));
        }
        let answer: AuthAnswer = serde_json::from_slice(&body)
            .map_err(|error| AuthRefusal::Refused(format!("unreadable answer: {error}")))?;
        if !answer.ok {
            return Err(AuthRefusal::Refused(
                answer
                    .status
                    .unwrap_or_else(|| "ok is not true".to_string()),
            ));
        }
        let signer = answer
            .identity
            .map(|identity| identity.trim().to_string())
            .filter(|identity| !identity.is_empty())
            .ok_or_else(|| AuthRefusal::Refused("no identity in the answer".to_string()))?;
        if signer != request.from {
            return Err(AuthRefusal::IdentityMismatch {
                signer,
                claimed: request.from.to_string(),
            });
        }
        Ok(signer)
    }
}

#[cfg(test)]
#[path = "auth_tests.rs"]
mod tests;
