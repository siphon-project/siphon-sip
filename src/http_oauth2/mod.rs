//! OAuth 2.0 client credentials (RFC 6749 §4.4) for the HTTP provisioning
//! sources, `gateway.http` and `registrant.http`, and for the LCR API (`lcr`).
//!
//! A [`TokenProvider`] posts `grant_type=client_credentials` to the token
//! endpoint, caches the access token until shortly before it expires, and
//! hands it to the source as `Authorization: Bearer` (RFC 6750). Sources that
//! name the same credentials share one provider, and so one token and one
//! request in flight at a time. A source that answers `401` makes the provider
//! drop that token and fetch a new one, and the request is retried once.
//!
//! A token that cannot be fetched fails the source read, which then follows
//! the rule every unreadable source does: the current groups and trunks stay.
//! For the LCR API it is a transport error: the query falls back.
//! Neither the client secret nor a token is ever logged or shown by `Debug`.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use prometheus::{IntCounterVec, Opts, Registry};
use reqwest::header::{HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use serde::Deserialize;
use tokio::time::Instant;

use crate::config::{HttpOAuth2Config, OAuth2ClientAuth};

/// Never cache a token for longer than its lifetime minus this.
const MAX_EXPIRY_MARGIN: Duration = Duration::from_secs(60);

/// Why a token request failed: the `reason` label of
/// `siphon_http_source_token_failures_total`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenFailure {
    /// The endpoint could not be reached, or did not answer in time.
    Connect,
    /// It answered with a status other than 2xx.
    Status,
    /// The body is not an RFC 6749 §5.1 token response.
    Body,
    /// The token is not a `Bearer` token.
    TokenType,
}

impl TokenFailure {
    fn label(self) -> &'static str {
        match self {
            TokenFailure::Connect => "connect",
            TokenFailure::Status => "status",
            TokenFailure::Body => "body",
            TokenFailure::TokenType => "token_type",
        }
    }
}

/// A failed token request. The message names the endpoint and what went
/// wrong, never the secret or a token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenError {
    pub failure: TokenFailure,
    pub message: String,
}

impl std::fmt::Display for TokenError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

/// The client secret, which `Debug` never shows.
struct Secret(String);

impl std::fmt::Debug for Secret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("[REDACTED]")
    }
}

/// A token and when it stops being used.
#[derive(Clone)]
struct CachedToken {
    /// `Bearer <token>`, marked sensitive.
    header: HeaderValue,
    /// `None` when the endpoint gave no `expires_in`: kept until a `401`.
    refresh_at: Option<Instant>,
}

impl CachedToken {
    fn fresh(&self, now: Instant) -> bool {
        self.refresh_at.is_none_or(|refresh_at| now < refresh_at)
    }
}

/// RFC 6749 §5.1.
#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    token_type: String,
    expires_in: Option<u64>,
}

/// Fetches and caches the access token for one set of client credentials.
pub struct TokenProvider {
    token_url: String,
    client_id: String,
    secret: Secret,
    client_auth: OAuth2ClientAuth,
    scope: Option<String>,
    params: BTreeMap<String, String>,
    client: reqwest::Client,
    /// Held across a fetch, so concurrent callers wait for the one request in
    /// flight and take the token it stored.
    cached: tokio::sync::Mutex<Option<CachedToken>>,
}

impl std::fmt::Debug for TokenProvider {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TokenProvider")
            .field("token_url", &self.token_url)
            .field("client_id", &self.client_id)
            .field("secret", &self.secret)
            .field("client_auth", &self.client_auth)
            .finish_non_exhaustive()
    }
}

impl TokenProvider {
    /// A provider for `config`, reading its client secret now. `label` is the
    /// block's config path, for errors; `timeout` bounds each token request.
    pub fn new(config: &HttpOAuth2Config, label: &str, timeout: Duration) -> Result<Self, String> {
        config.check(label)?;
        let secret =
            crate::config::http_oauth2::read_client_secret(&config.client_secret_file, label)?;
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .map_err(|error| format!("cannot build the token HTTP client: {error}"))?;
        Ok(Self {
            token_url: config.token_url.clone(),
            client_id: config.client_id.clone(),
            secret: Secret(secret),
            client_auth: config.client_auth,
            scope: config.scope.clone(),
            params: config.params.clone(),
            client,
            cached: tokio::sync::Mutex::new(None),
        })
    }

    /// The `Authorization: Bearer` value to send: the cached token while it is
    /// fresh, otherwise a new one. `source` labels a failure's counter.
    pub async fn bearer(&self, source: &'static str) -> Result<HeaderValue, TokenError> {
        let mut cached = self.cached.lock().await;
        if let Some(token) = cached.as_ref().filter(|token| token.fresh(Instant::now())) {
            return Ok(token.header.clone());
        }
        match self.fetch().await {
            Ok(token) => {
                let header = token.header.clone();
                *cached = Some(token);
                Ok(header)
            }
            Err(error) => {
                *cached = None;
                if let Some(counter) = token_failures() {
                    counter
                        .with_label_values(&[source, error.failure.label()])
                        .inc();
                }
                Err(error)
            }
        }
    }

    /// Forget `stale` after a source refused it, unless another caller has
    /// already replaced it with a newer token.
    pub async fn invalidate(&self, stale: &HeaderValue) {
        let mut cached = self.cached.lock().await;
        if cached.as_ref().is_some_and(|token| token.header == *stale) {
            *cached = None;
        }
    }

    /// The `application/x-www-form-urlencoded` token request body.
    fn request_body(&self) -> String {
        let mut fields: Vec<(&str, &str)> = vec![("grant_type", "client_credentials")];
        if self.client_auth == OAuth2ClientAuth::Post {
            fields.push(("client_id", &self.client_id));
            fields.push(("client_secret", &self.secret.0));
        }
        if let Some(scope) = &self.scope {
            fields.push(("scope", scope));
        }
        for (key, value) in &self.params {
            fields.push((key, value));
        }
        fields
            .iter()
            .map(|(key, value)| format!("{}={}", form_urlencode(key), form_urlencode(value)))
            .collect::<Vec<_>>()
            .join("&")
    }

    async fn fetch(&self) -> Result<CachedToken, TokenError> {
        let failed = |failure, message: String| TokenError { failure, message };
        let mut request = self
            .client
            .post(&self.token_url)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(self.request_body());
        if self.client_auth == OAuth2ClientAuth::Basic {
            let mut header =
                HeaderValue::from_str(&basic_credentials(&self.client_id, &self.secret.0))
                    .map_err(|_| {
                        failed(
                            TokenFailure::Connect,
                            format!(
                        "token request to {}: the client credentials are not a valid header",
                        self.token_url
                    ),
                        )
                    })?;
            header.set_sensitive(true);
            request = request.header(AUTHORIZATION, header);
        }
        let response = request.send().await.map_err(|error| {
            failed(
                TokenFailure::Connect,
                format!(
                    "token request to {} failed: {}",
                    self.token_url,
                    error.without_url()
                ),
            )
        })?;
        let status = response.status();
        if !status.is_success() {
            return Err(failed(
                TokenFailure::Status,
                format!("token request to {} answered {status}", self.token_url),
            ));
        }
        let body: TokenResponse = response.json().await.map_err(|_| {
            failed(
                TokenFailure::Body,
                format!(
                    "token request to {} returned no RFC 6749 token response",
                    self.token_url
                ),
            )
        })?;
        if !body.token_type.eq_ignore_ascii_case("bearer") {
            return Err(failed(
                TokenFailure::TokenType,
                format!(
                    "token request to {} returned a `{}` token; only Bearer is supported",
                    self.token_url, body.token_type
                ),
            ));
        }
        if !crate::sbi::bearer::is_b64token(&body.access_token) {
            return Err(failed(
                TokenFailure::Body,
                format!(
                    "token request to {} returned an access_token that is not an RFC 6750 b64token",
                    self.token_url
                ),
            ));
        }
        let mut header =
            HeaderValue::from_str(&format!("Bearer {}", body.access_token)).map_err(|_| {
                failed(
                    TokenFailure::Body,
                    format!(
                        "token request to {} returned an unusable access_token",
                        self.token_url
                    ),
                )
            })?;
        header.set_sensitive(true);
        let refresh_at = body.expires_in.map(|seconds| {
            let lifetime = Duration::from_secs(seconds);
            Instant::now() + lifetime.saturating_sub(expiry_margin(lifetime))
        });
        Ok(CachedToken { header, refresh_at })
    }
}

/// How long before expiry a token is replaced: a tenth of its lifetime, at
/// most a minute, so a short-lived token is still used for most of its life.
fn expiry_margin(lifetime: Duration) -> Duration {
    (lifetime / 10).min(MAX_EXPIRY_MARGIN)
}

/// `Basic base64(urlencode(id) ":" urlencode(secret))`: RFC 6749 §2.3.1
/// form-encodes both before RFC 7617 joins them, so a `:` in either survives.
fn basic_credentials(client_id: &str, secret: &str) -> String {
    use base64::Engine as _;
    let joined = format!("{}:{}", form_urlencode(client_id), form_urlencode(secret));
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(joined)
    )
}

/// `application/x-www-form-urlencoded` byte serialisation (WHATWG URL §5.2,
/// the encoding RFC 6749 Appendix B names): alphanumerics and `*-._` stay,
/// a space becomes `+`, every other byte of the UTF-8 is `%XX`.
pub(crate) fn form_urlencode(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'*' | b'-' | b'.' | b'_' => {
                encoded.push(char::from(byte));
            }
            b' ' => encoded.push('+'),
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
}

/// What identifies one set of client credentials: sources whose blocks agree
/// on all of it share a provider.
#[derive(Clone, PartialEq, Eq, Hash)]
struct ProviderKey {
    token_url: String,
    client_id: String,
    client_secret_file: String,
    client_auth: OAuth2ClientAuth,
    scope: Option<String>,
    params: BTreeMap<String, String>,
}

impl ProviderKey {
    fn of(config: &HttpOAuth2Config) -> Self {
        Self {
            token_url: config.token_url.clone(),
            client_id: config.client_id.clone(),
            client_secret_file: config.client_secret_file.clone(),
            client_auth: config.client_auth,
            scope: config.scope.clone(),
            params: config.params.clone(),
        }
    }
}

fn providers() -> &'static Mutex<HashMap<ProviderKey, Weak<TokenProvider>>> {
    static PROVIDERS: OnceLock<Mutex<HashMap<ProviderKey, Weak<TokenProvider>>>> = OnceLock::new();
    PROVIDERS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// The provider for `config`, shared with every other source that names the
/// same credentials, so they hold one token and send one request at a time.
pub fn shared_provider(
    config: &HttpOAuth2Config,
    label: &str,
    timeout: Duration,
) -> Result<Arc<TokenProvider>, String> {
    let key = ProviderKey::of(config);
    let mut providers = providers()
        .lock()
        .map_err(|_| "the token provider registry is poisoned".to_string())?;
    if let Some(provider) = providers.get(&key).and_then(Weak::upgrade) {
        return Ok(provider);
    }
    let provider = Arc::new(TokenProvider::new(config, label, timeout)?);
    providers.retain(|_, provider| provider.strong_count() > 0);
    providers.insert(key, Arc::downgrade(&provider));
    Ok(provider)
}

/// How an HTTP source authenticates its requests.
pub enum SourceAuth {
    /// No `Authorization` header.
    None,
    /// The fixed `auth_header` value.
    Header(String),
    /// A bearer token from a shared [`TokenProvider`].
    OAuth2 {
        provider: Arc<TokenProvider>,
        /// `gateway`, `registrant` or `lcr`: the source label of a token failure.
        source: &'static str,
    },
}

impl std::fmt::Debug for SourceAuth {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SourceAuth::None => formatter.write_str("None"),
            SourceAuth::Header(_) => formatter.write_str("Header([REDACTED])"),
            SourceAuth::OAuth2 { provider, source } => formatter
                .debug_struct("OAuth2")
                .field("provider", provider)
                .field("source", source)
                .finish(),
        }
    }
}

/// A request a [`SourceAuth`] could not send.
#[derive(Debug)]
pub enum SourceSendError {
    /// No token could be fetched.
    Token(TokenError),
    /// The request itself failed.
    Http(reqwest::Error),
}

impl std::fmt::Display for SourceSendError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SourceSendError::Token(error) => error.fmt(formatter),
            SourceSendError::Http(error) => error.fmt(formatter),
        }
    }
}

impl SourceAuth {
    /// The authentication `source` (`gateway`, `registrant` or `lcr`) configures:
    /// `oauth2` when set, otherwise `auth_header`. `label` is the source's
    /// config path, for errors.
    pub fn new(
        source: &'static str,
        label: &str,
        auth_header: Option<&str>,
        oauth2: Option<&HttpOAuth2Config>,
        timeout: Duration,
    ) -> Result<Self, String> {
        crate::config::http_oauth2::check_source_auth(label, auth_header, oauth2)?;
        Ok(match (oauth2, auth_header) {
            (Some(oauth2), _) => SourceAuth::OAuth2 {
                provider: shared_provider(oauth2, &format!("{label}.oauth2"), timeout)?,
                source,
            },
            (None, Some(header)) => SourceAuth::Header(header.to_string()),
            (None, None) => SourceAuth::None,
        })
    }

    /// Send the request `build` makes, authenticated. With OAuth2, a `401`
    /// drops the token it carried and the request is sent once more with a
    /// new one; whatever that answers is returned.
    pub async fn send(
        &self,
        build: impl Fn() -> reqwest::RequestBuilder,
    ) -> Result<reqwest::Response, SourceSendError> {
        match self {
            SourceAuth::None => build().send().await.map_err(SourceSendError::Http),
            SourceAuth::Header(header) => build()
                .header(AUTHORIZATION, header)
                .send()
                .await
                .map_err(SourceSendError::Http),
            SourceAuth::OAuth2 { provider, source } => {
                let token = provider
                    .bearer(source)
                    .await
                    .map_err(SourceSendError::Token)?;
                let response = build()
                    .header(AUTHORIZATION, token.clone())
                    .send()
                    .await
                    .map_err(SourceSendError::Http)?;
                if response.status() != reqwest::StatusCode::UNAUTHORIZED {
                    return Ok(response);
                }
                provider.invalidate(&token).await;
                let token = provider
                    .bearer(source)
                    .await
                    .map_err(SourceSendError::Token)?;
                build()
                    .header(AUTHORIZATION, token)
                    .send()
                    .await
                    .map_err(SourceSendError::Http)
            }
        }
    }
}

/// `siphon_http_source_token_failures_total{source, reason}`, created on first
/// use so it counts before metrics are initialised as well. `None` only if
/// prometheus refuses the constant name, which a unit test rules out.
fn token_failures() -> Option<&'static IntCounterVec> {
    static COUNTER: OnceLock<Option<IntCounterVec>> = OnceLock::new();
    COUNTER
        .get_or_init(|| {
            IntCounterVec::new(
                Opts::new(
                    "siphon_http_source_token_failures_total",
                    "OAuth2 token requests for the gateway or registrant HTTP source, or the LCR API, that failed (a source read keeps its current set; an LCR query falls back)",
                ),
                &["source", "reason"],
            )
            .ok()
        })
        .as_ref()
}

/// Register the token failure counter. Called once from
/// [`crate::metrics::init`].
pub fn register(registry: &Registry) -> Result<(), prometheus::Error> {
    match token_failures() {
        Some(counter) => registry.register(Box::new(counter.clone())),
        None => Err(prometheus::Error::Msg(
            "siphon_http_source_token_failures_total cannot be created".to_string(),
        )),
    }
}

#[cfg(test)]
pub(crate) mod tests;
