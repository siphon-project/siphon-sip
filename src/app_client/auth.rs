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
//!  "x_sign": "<signature>", "x_data": "<signed value>", "received_at": <ms since epoch>,
//!  "service_provider": "<the app's serviceProvider, when it sent one>"}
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
//!
//! A recheck asks whether an identity verified earlier may still call. It
//! carries no signature: the app's next call rides the data channel its
//! signed offer set up, so the channel is the proof of who it is, and the
//! service answers from its own state.
//!
//! ```text
//! POST <auth.url>
//! {"listener": "<name>", "identity": "<identity>", "recheck": true, "received_at": <ms>,
//!  "service_provider": "<the signed offer's serviceProvider, when it carried one>"}
//!
//! 200 {"ok": true}
//! 200 {"ok": false, "status": "<reason the app is told>", "close": <bool>}
//! ```
//!
//! Anything but a 200 with `ok: true` refuses the call; `close: true` ends the
//! app's channel as well. A service that cannot be reached refuses with
//! `auth-unavailable` and leaves the channel up.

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
    /// The app's `serviceProvider`, so one service can verify for several
    /// providers. Left out when the app sent none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_provider: Option<&'a str>,
}

#[derive(Debug, Deserialize)]
struct AuthAnswer {
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    identity: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    close: bool,
}

/// What siphon posts to recheck an identity it verified earlier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecheckRequest<'a> {
    pub listener: &'a str,
    pub identity: &'a str,
    /// Always `true`: tells the service there is no signature to check.
    pub recheck: bool,
    pub received_at: u64,
    /// The `serviceProvider` of the signed offer the channel came from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_provider: Option<&'a str>,
}

/// The service's answer to a recheck.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recheck {
    /// The identity may still call.
    Allowed,
    /// It may not: `reason` is what the app is told, and `close` whether its
    /// channel ends too.
    Refused { reason: String, close: bool },
}

/// The reason a call is refused with when the service named none, or the
/// session will not place it.
pub const NOT_ALLOWED: &str = "not-allowed";
/// The reason when the service could not be asked.
const AUTH_UNAVAILABLE: &str = "auth-unavailable";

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

    /// Ask the service whether `request.identity` may still call.
    pub async fn recheck(&self, request: &RecheckRequest<'_>) -> Recheck {
        let unavailable = || Recheck::Refused {
            reason: AUTH_UNAVAILABLE.to_owned(),
            close: false,
        };
        let Ok(response) = self.http.post(&self.url).json(request).send().await else {
            return unavailable();
        };
        if response.status() != reqwest::StatusCode::OK {
            return unavailable();
        }
        let Ok(body) = response.bytes().await else {
            return unavailable();
        };
        let Ok(answer) = serde_json::from_slice::<AuthAnswer>(&body) else {
            return unavailable();
        };
        if answer.ok {
            return Recheck::Allowed;
        }
        Recheck::Refused {
            reason: answer
                .status
                .map(|status| status.trim().to_owned())
                .filter(|status| !status.is_empty())
                .unwrap_or_else(|| NOT_ALLOWED.to_owned()),
            close: answer.close,
        }
    }
}

#[cfg(test)]
#[path = "auth_tests.rs"]
mod tests;
