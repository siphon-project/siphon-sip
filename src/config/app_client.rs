//! `app_clients:` listeners for WebRTC app clients that signal over HTTPS
//! and a data channel instead of SIP (see [`crate::app_client`]).

use std::collections::HashSet;
use std::net::SocketAddr;
use std::time::Duration;

use serde::Deserialize;

/// One app-client listener.
///
/// ```yaml
/// app_clients:
///   - name: apps
///     listen: "0.0.0.0:9443"
///     domain: app.example.invalid
///     tls:
///       certificate: /etc/siphon/apps.crt
///       private_key: /etc/siphon/apps.key
///     auth:
///       url: https://auth.example.invalid/verify
///       timeout_ms: 5000
///     max_age_ms: 300000
///     max_future_ms: 30000
///     idle_timeout_ms: 300000
///     max_session_ms: 43200000
///     wake:
///       url: https://push.example.invalid/wake
///       timeout_ms: 5000
///       answer_timeout_ms: 30000
/// ```
#[derive(Debug, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AppClientConfig {
    /// Names the listener in logs, metrics and the auth request.
    pub name: String,
    /// Socket address the HTTPS listener binds, e.g. `0.0.0.0:9443`.
    pub listen: String,
    /// The SIP domain the listener's apps are users in: an app's calls come
    /// from `sip:<identity>@<domain>` and go to `sip:<dialled>@<domain>`.
    pub domain: String,
    /// The certificate the listener serves. Absent, it speaks plain HTTP, for
    /// a deployment that terminates TLS in front of siphon; never expose
    /// that to the internet directly, since `x-sign` and `x-data` cross it.
    #[serde(default)]
    pub tls: Option<AppClientTlsConfig>,
    /// The operator's auth service, which says whose signature a request
    /// carries (see [`crate::app_client::auth`]).
    pub auth: AppClientAuthConfig,
    /// How old a signed `x-data` timestamp may be. Default: 300000 (5 min).
    #[serde(default = "default_max_age_ms")]
    pub max_age_ms: u64,
    /// How far ahead of siphon's clock a signed `x-data` timestamp may be.
    /// Default: 30000 (30 s).
    #[serde(default = "default_max_future_ms")]
    pub max_future_ms: u64,
    /// How long an app's data channel is kept with no call on it before
    /// siphon closes it. While it is up the app counts as present: a call to
    /// it from the party the channel is with rings over the channel instead
    /// of waking the app (a call from anyone else still wakes it, since the
    /// channel names its party). Default: 300000
    /// (5 min); 10000 to 3600000.
    #[serde(default = "default_idle_timeout_ms")]
    pub idle_timeout_ms: u64,
    /// How long an app's data channel lives at most, however busy, before
    /// the app has to sign a new offer. A call still up then finishes first.
    /// Default: 43200000 (12 h); 60000 to 86400000.
    #[serde(default = "default_max_session_ms")]
    pub max_session_ms: u64,
    /// The operator's wake webhook, which pushes a call to the identity's
    /// devices (see [`crate::app_client::wake`]). Absent, a call to an app
    /// that has no channel up is answered 480.
    #[serde(default)]
    pub wake: Option<AppClientWakeConfig>,
}

/// The shortest idle timeout: under it an app hanging up and redialling
/// would race the close.
const MIN_IDLE_TIMEOUT_MS: u64 = 10_000;
/// The longest: an idle channel holds an engine call and a session.
const MAX_IDLE_TIMEOUT_MS: u64 = 3_600_000;
/// The shortest session lifetime: one minute, enough for a short call.
const MIN_SESSION_MS: u64 = 60_000;
/// The longest: a day, so a channel set up by one signed offer never
/// outlives the operator's view of who the app is by much.
const MAX_SESSION_MS: u64 = 86_400_000;

/// The certificate an app-client listener serves.
#[derive(Debug, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AppClientTlsConfig {
    /// PEM certificate chain.
    pub certificate: String,
    /// PEM private key for `certificate`.
    pub private_key: String,
}

/// The auth service an app-client listener verifies requests with.
#[derive(Debug, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AppClientAuthConfig {
    /// `http://` or `https://` URL siphon POSTs each request's signature to.
    pub url: String,
    /// How long to wait for an answer before refusing with 503. Default: 5000.
    #[serde(default = "default_auth_timeout_ms")]
    pub timeout_ms: u64,
    /// A file holding a token siphon sends as `Authorization: Bearer` on every
    /// call to `url`, so the service can tell siphon from anyone else that
    /// reaches it (a recheck carries no signature of its own). Needs an
    /// `https://` URL, or `http://` to a loopback host.
    #[serde(default)]
    pub bearer_token_file: Option<String>,
}

impl AppClientAuthConfig {
    /// The bearer header from `bearer_token_file`, if one is set.
    pub fn bearer(&self, listener: &str) -> Result<Option<http::HeaderValue>, String> {
        bearer_header(
            &format!("app_clients[{listener}].auth"),
            &self.url,
            self.bearer_token_file.as_deref(),
        )
    }
}

/// The wake webhook an app-client listener reaches backgrounded apps with.
#[derive(Debug, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AppClientWakeConfig {
    /// `http://` or `https://` URL siphon POSTs each wake and its cancel to.
    pub url: String,
    /// How long to wait for the webhook's answer before the call fails with
    /// 480 "Wake Failed". Default: 5000.
    #[serde(default = "default_wake_timeout_ms")]
    pub timeout_ms: u64,
    /// How long a woken app has to come back with its signed offer before the
    /// call fails with 480 "App Not Reached". A dial that gives up sooner
    /// cancels it first. Default: 30000; 1000 to 300000.
    #[serde(default = "default_answer_timeout_ms")]
    pub answer_timeout_ms: u64,
    /// A file holding a token siphon sends as `Authorization: Bearer` on every
    /// call to `url`. Needs an `https://` URL, or `http://` to a loopback host.
    #[serde(default)]
    pub bearer_token_file: Option<String>,
}

impl AppClientWakeConfig {
    /// The bearer header from `bearer_token_file`, if one is set.
    pub fn bearer(&self, listener: &str) -> Result<Option<http::HeaderValue>, String> {
        bearer_header(
            &format!("app_clients[{listener}].wake"),
            &self.url,
            self.bearer_token_file.as_deref(),
        )
    }

    pub fn timeout(&self) -> Duration {
        Duration::from_millis(self.timeout_ms)
    }

    pub fn answer_timeout(&self) -> Duration {
        Duration::from_millis(self.answer_timeout_ms)
    }
}

/// The shortest wait for a woken app: under it no push could arrive.
const MIN_ANSWER_TIMEOUT_MS: u64 = 1_000;
/// The longest: five minutes, past any dial's ring time.
const MAX_ANSWER_TIMEOUT_MS: u64 = 300_000;

/// The bearer header a webhook is called with, from `file` when one is set;
/// `field` names the block in errors.
fn bearer_header(
    field: &str,
    url: &str,
    file: Option<&str>,
) -> Result<Option<http::HeaderValue>, String> {
    let Some(path) = file.map(str::trim).filter(|path| !path.is_empty()) else {
        return Ok(None);
    };
    crate::sbi::bearer::require_secure_endpoint(&format!("{field}.url"), url.trim())?;
    crate::sbi::bearer::read_bearer_token(path, &format!("{field}.bearer_token_file")).map(Some)
}

/// Refuse a webhook URL that is not http(s).
fn check_url(field: &str, url: &str) -> Result<(), String> {
    let url = url.trim();
    if !(url.starts_with("https://") || url.starts_with("http://"))
        || reqwest::Url::parse(url).is_err()
    {
        return Err(format!("{field} is {url:?}, which is not an http(s) URL"));
    }
    Ok(())
}

fn default_max_age_ms() -> u64 {
    300_000
}
fn default_max_future_ms() -> u64 {
    30_000
}
fn default_auth_timeout_ms() -> u64 {
    5_000
}
fn default_idle_timeout_ms() -> u64 {
    300_000
}
fn default_max_session_ms() -> u64 {
    43_200_000
}
fn default_wake_timeout_ms() -> u64 {
    5_000
}
fn default_answer_timeout_ms() -> u64 {
    30_000
}

impl AppClientConfig {
    /// The parsed `listen` address. Call after [`validate_app_clients`].
    pub fn listen_address(&self) -> Result<SocketAddr, String> {
        self.listen.parse().map_err(|_| {
            format!(
                "app_clients[{}].listen is {:?}, which is not a socket address (e.g. \
                 \"0.0.0.0:9443\")",
                self.name, self.listen
            )
        })
    }

    /// The x-data window.
    pub fn window(&self) -> crate::app_client::freshness::Window {
        crate::app_client::freshness::Window {
            max_age: Duration::from_millis(self.max_age_ms),
            max_future: Duration::from_millis(self.max_future_ms),
        }
    }

    pub fn auth_timeout(&self) -> Duration {
        Duration::from_millis(self.auth.timeout_ms)
    }

    /// How long a data channel with no call on it is kept.
    pub fn idle_timeout(&self) -> Duration {
        Duration::from_millis(self.idle_timeout_ms)
    }

    /// How long a data channel lives at most.
    pub fn max_session(&self) -> Duration {
        Duration::from_millis(self.max_session_ms)
    }
}

/// Refuse an `app_clients:` list siphon could not serve, at load, so a
/// listener that would bind and refuse every request never starts.
pub fn validate_app_clients(listeners: &[AppClientConfig]) -> Result<(), String> {
    let mut names = HashSet::new();
    let mut addresses = HashSet::new();
    let mut domains = HashSet::new();
    for listener in listeners {
        let name = &listener.name;
        if name.trim().is_empty() {
            return Err("app_clients: every listener needs a non-empty name".to_string());
        }
        if !names.insert(name.as_str()) {
            return Err(format!(
                "app_clients: the name {name:?} is used twice; names identify a listener in \
                 logs, metrics and the auth request"
            ));
        }
        let address = listener.listen_address()?;
        if !addresses.insert(address) {
            return Err(format!(
                "app_clients[{name}].listen {address} is already another listener's"
            ));
        }
        let domain = listener.domain.trim();
        if domain.is_empty()
            || domain.contains('@')
            || crate::sip::parser::parse_uri_complete(&format!("sip:app@{domain}")).is_err()
        {
            return Err(format!(
                "app_clients[{name}].domain is {domain:?}, which is not a SIP host"
            ));
        }
        if !domains.insert(domain.to_ascii_lowercase()) {
            return Err(format!(
                "app_clients[{name}].domain {domain} is already another listener's; a domain \
                 names the one listener its users are reached through"
            ));
        }
        check_url(&format!("app_clients[{name}].auth.url"), &listener.auth.url)?;
        if listener.auth.timeout_ms == 0 {
            return Err(format!(
                "app_clients[{name}].auth.timeout_ms is 0, which would refuse every request"
            ));
        }
        listener.auth.bearer(name)?;
        if listener.max_age_ms == 0 {
            return Err(format!(
                "app_clients[{name}].max_age_ms is 0, which would refuse every request"
            ));
        }
        if !(MIN_IDLE_TIMEOUT_MS..=MAX_IDLE_TIMEOUT_MS).contains(&listener.idle_timeout_ms) {
            return Err(format!(
                "app_clients[{name}].idle_timeout_ms is {}, outside {MIN_IDLE_TIMEOUT_MS} to \
                 {MAX_IDLE_TIMEOUT_MS}",
                listener.idle_timeout_ms
            ));
        }
        if !(MIN_SESSION_MS..=MAX_SESSION_MS).contains(&listener.max_session_ms) {
            return Err(format!(
                "app_clients[{name}].max_session_ms is {}, outside {MIN_SESSION_MS} to \
                 {MAX_SESSION_MS}",
                listener.max_session_ms
            ));
        }
        if let Some(wake) = &listener.wake {
            validate_wake(name, wake)?;
        }
        if let Some(tls) = &listener.tls {
            crate::transport::tls::server_config(
                &tls.certificate,
                &tls.private_key,
                None,
                &format!("app_clients[{name}].tls"),
            )
            .map_err(|error| error.to_string())?;
        }
    }
    Ok(())
}

fn validate_wake(name: &str, wake: &AppClientWakeConfig) -> Result<(), String> {
    check_url(&format!("app_clients[{name}].wake.url"), &wake.url)?;
    if wake.timeout_ms == 0 {
        return Err(format!(
            "app_clients[{name}].wake.timeout_ms is 0, which would fail every wake"
        ));
    }
    if !(MIN_ANSWER_TIMEOUT_MS..=MAX_ANSWER_TIMEOUT_MS).contains(&wake.answer_timeout_ms) {
        return Err(format!(
            "app_clients[{name}].wake.answer_timeout_ms is {}, outside {MIN_ANSWER_TIMEOUT_MS} \
             to {MAX_ANSWER_TIMEOUT_MS}",
            wake.answer_timeout_ms
        ));
    }
    wake.bearer(name)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(yaml: &str) -> Vec<AppClientConfig> {
        crate::config::yaml::from_str(yaml).expect("app_clients list")
    }

    const ONE: &str = concat!(
        "- name: apps\n",
        "  listen: \"127.0.0.1:9443\"\n",
        "  domain: app.example.invalid\n",
        "  auth:\n",
        "    url: https://auth.example.invalid/verify\n",
    );

    #[test]
    fn a_minimal_listener_takes_the_documented_defaults() {
        let listeners = parse(ONE);
        assert_eq!(listeners.len(), 1);
        let listener = &listeners[0];
        assert_eq!(listener.tls, None);
        assert_eq!(listener.auth.timeout_ms, 5_000);
        assert_eq!(listener.max_age_ms, 300_000);
        assert_eq!(listener.max_future_ms, 30_000);
        assert_eq!(
            listener.window(),
            crate::app_client::freshness::Window {
                max_age: Duration::from_secs(300),
                max_future: Duration::from_secs(30),
            }
        );
        assert_eq!(listener.auth_timeout(), Duration::from_secs(5));
        assert_eq!(validate_app_clients(&listeners), Ok(()));
    }

    #[test]
    fn every_knob_is_read() {
        let listeners = parse(concat!(
            "- name: apps\n",
            "  listen: \"127.0.0.1:9443\"\n",
            "  domain: app.example.invalid\n",
            "  auth:\n",
            "    url: http://127.0.0.1:8080/verify\n",
            "    timeout_ms: 1500\n",
            "  max_age_ms: 60000\n",
            "  max_future_ms: 5000\n",
        ));
        assert_eq!(listeners[0].auth.timeout_ms, 1_500);
        assert_eq!(listeners[0].max_age_ms, 60_000);
        assert_eq!(listeners[0].max_future_ms, 5_000);
    }

    #[test]
    fn an_unknown_key_is_refused_rather_than_ignored() {
        let refused = crate::config::yaml::from_str::<Vec<AppClientConfig>>(concat!(
            "- name: apps\n",
            "  listen: \"127.0.0.1:9443\"\n",
            "  domain: app.example.invalid\n",
            "  max_skew_ms: 30000\n",
            "  auth:\n",
            "    url: https://auth.example.invalid/verify\n",
        ));
        assert!(refused.is_err());
    }

    fn refusal(edit: impl FnOnce(&mut AppClientConfig)) -> String {
        let mut listeners = parse(ONE);
        edit(&mut listeners[0]);
        validate_app_clients(&listeners).expect_err("refused")
    }

    #[test]
    fn a_listener_siphon_could_not_serve_is_refused_naming_it() {
        assert!(refusal(|listener| listener.name = " ".into()).contains("non-empty name"));
        assert!(
            refusal(|listener| listener.listen = "localhost:9443".into())
                .contains("app_clients[apps].listen")
        );
        assert!(refusal(|listener| listener.auth.url = "ftp://x".into())
            .contains("app_clients[apps].auth.url"));
        assert!(refusal(|listener| listener.auth.url = "https://".into())
            .contains("app_clients[apps].auth.url"));
        assert!(refusal(|listener| listener.auth.timeout_ms = 0)
            .contains("app_clients[apps].auth.timeout_ms"));
        assert!(
            refusal(|listener| listener.max_age_ms = 0).contains("app_clients[apps].max_age_ms")
        );
        assert!(refusal(|listener| {
            listener.tls = Some(AppClientTlsConfig {
                certificate: "/nonexistent/apps.crt".into(),
                private_key: "/nonexistent/apps.key".into(),
            })
        })
        .contains("app_clients[apps].tls"));
    }

    #[test]
    fn two_listeners_may_not_share_a_name_or_an_address() {
        let mut listeners = parse(ONE);
        listeners.push(listeners[0].clone());
        listeners[1].listen = "127.0.0.1:9444".into();
        assert!(validate_app_clients(&listeners)
            .expect_err("name")
            .contains("used twice"));
        listeners[1].name = "other".into();
        listeners[1].listen = listeners[0].listen.clone();
        assert!(validate_app_clients(&listeners)
            .expect_err("address")
            .contains("already another listener's"));
    }

    #[test]
    fn the_domain_is_read_and_must_be_a_sip_host() {
        assert_eq!(parse(ONE)[0].domain, "app.example.invalid");
        for refused in ["", " ", "user@app.example.invalid", "app example", "<app>"] {
            assert!(
                refusal(|listener| listener.domain = refused.into())
                    .contains("app_clients[apps].domain"),
                "{refused:?}"
            );
        }
        let missing = crate::config::yaml::from_str::<Vec<AppClientConfig>>(concat!(
            "- name: apps\n",
            "  listen: \"127.0.0.1:9443\"\n",
            "  auth:\n",
            "    url: https://auth.example.invalid/verify\n",
        ));
        assert!(missing.is_err(), "a listener without a domain is refused");
    }

    #[test]
    fn two_listeners_may_not_share_a_domain() {
        let mut listeners = parse(ONE);
        listeners.push(listeners[0].clone());
        listeners[1].name = "other".into();
        listeners[1].listen = "127.0.0.1:9444".into();
        listeners[1].domain = "APP.example.invalid".into();
        assert!(validate_app_clients(&listeners)
            .expect_err("domain")
            .contains("domain APP.example.invalid is already another listener's"));
        listeners[1].domain = "other.example.invalid".into();
        assert_eq!(validate_app_clients(&listeners), Ok(()));
    }
    #[test]
    fn an_idle_data_channel_is_kept_five_minutes_by_default() {
        let listener = &parse(ONE)[0];
        assert_eq!(listener.idle_timeout_ms, 300_000);
        assert_eq!(listener.idle_timeout(), Duration::from_secs(300));
        let read = parse(concat!(
            "- name: apps\n",
            "  listen: \"127.0.0.1:9443\"\n",
            "  domain: app.example.invalid\n",
            "  idle_timeout_ms: 60000\n",
            "  auth:\n",
            "    url: https://auth.example.invalid/verify\n",
        ));
        assert_eq!(read[0].idle_timeout(), Duration::from_secs(60));
    }

    #[test]
    fn the_idle_timeout_is_held_between_ten_seconds_and_an_hour() {
        for refused in [0, 9_999, 3_600_001] {
            assert!(
                refusal(|listener| listener.idle_timeout_ms = refused)
                    .contains("app_clients[apps].idle_timeout_ms"),
                "{refused}"
            );
        }
        for kept in [10_000, 3_600_000] {
            let mut listeners = parse(ONE);
            listeners[0].idle_timeout_ms = kept;
            assert_eq!(validate_app_clients(&listeners), Ok(()), "{kept}");
        }
    }

    #[test]
    fn a_data_channel_lives_twelve_hours_at_most_by_default() {
        let listener = &parse(ONE)[0];
        assert_eq!(listener.max_session_ms, 43_200_000);
        assert_eq!(listener.max_session(), Duration::from_secs(12 * 3_600));
        let read = parse(concat!(
            "- name: apps\n",
            "  listen: \"127.0.0.1:9443\"\n",
            "  domain: app.example.invalid\n",
            "  max_session_ms: 600000\n",
            "  auth:\n",
            "    url: https://auth.example.invalid/verify\n",
        ));
        assert_eq!(read[0].max_session(), Duration::from_secs(600));
    }

    #[test]
    fn the_session_lifetime_is_held_between_a_minute_and_a_day() {
        for refused in [0, 59_999, 86_400_001] {
            assert!(
                refusal(|listener| listener.max_session_ms = refused)
                    .contains("app_clients[apps].max_session_ms"),
                "{refused}"
            );
        }
        for kept in [60_000, 86_400_000] {
            let mut listeners = parse(ONE);
            listeners[0].max_session_ms = kept;
            assert_eq!(validate_app_clients(&listeners), Ok(()), "{kept}");
        }
    }

    #[test]
    fn the_auth_service_gets_a_bearer_only_from_a_file_with_a_token_over_a_safe_url() {
        let listener = &parse(ONE)[0];
        assert_eq!(listener.auth.bearer_token_file, None);
        assert_eq!(listener.auth.bearer("apps"), Ok(None));

        let directory = tempfile::tempdir().expect("tempdir");
        let token = directory.path().join("auth.token");
        std::fs::write(&token, "s3cr3t-token\n").expect("write");
        let path = token.to_string_lossy().into_owned();

        let mut listeners = parse(ONE);
        listeners[0].auth.bearer_token_file = Some(path.clone());
        let header = listeners[0]
            .auth
            .bearer("apps")
            .expect("loaded")
            .expect("set");
        assert_eq!(header, "Bearer s3cr3t-token");
        assert!(header.is_sensitive());
        assert_eq!(validate_app_clients(&listeners), Ok(()));

        listeners[0].auth.bearer_token_file = Some("  ".to_owned());
        assert_eq!(listeners[0].auth.bearer("apps"), Ok(None), "blank is unset");

        assert!(refusal(|listener| {
            listener.auth.bearer_token_file = Some("/nonexistent/auth.token".into())
        })
        .contains("app_clients[apps].auth.bearer_token_file"));
        assert!(refusal(|listener| {
            listener.auth.bearer_token_file = Some(path.clone());
            listener.auth.url = "http://auth.example.invalid/verify".into();
        })
        .contains("requires HTTPS"));
        let mut loopback = parse(ONE);
        loopback[0].auth.bearer_token_file = Some(path);
        loopback[0].auth.url = "http://127.0.0.1:8080/verify".into();
        assert_eq!(validate_app_clients(&loopback), Ok(()));
    }

    const WAKE: &str = concat!(
        "- name: apps\n",
        "  listen: \"127.0.0.1:9443\"\n",
        "  domain: app.example.invalid\n",
        "  auth:\n",
        "    url: https://auth.example.invalid/verify\n",
        "  wake:\n",
        "    url: https://push.example.invalid/wake\n",
    );

    #[test]
    fn no_wake_block_means_no_wake() {
        assert_eq!(parse(ONE)[0].wake, None);
    }

    #[test]
    fn a_wake_block_takes_the_documented_defaults_and_reads_every_knob() {
        let listeners = parse(WAKE);
        let wake = listeners[0].wake.as_ref().expect("wake");
        assert_eq!(wake.url, "https://push.example.invalid/wake");
        assert_eq!(wake.timeout(), Duration::from_secs(5));
        assert_eq!(wake.answer_timeout(), Duration::from_secs(30));
        assert_eq!(wake.bearer_token_file, None);
        assert_eq!(validate_app_clients(&listeners), Ok(()));

        let read = parse(concat!(
            "- name: apps\n",
            "  listen: \"127.0.0.1:9443\"\n",
            "  domain: app.example.invalid\n",
            "  auth:\n",
            "    url: https://auth.example.invalid/verify\n",
            "  wake:\n",
            "    url: http://127.0.0.1:8081/wake\n",
            "    timeout_ms: 2000\n",
            "    answer_timeout_ms: 45000\n",
        ));
        let wake = read[0].wake.as_ref().expect("wake");
        assert_eq!(wake.timeout(), Duration::from_secs(2));
        assert_eq!(wake.answer_timeout(), Duration::from_secs(45));
        assert!(
            crate::config::yaml::from_str::<Vec<AppClientConfig>>(&format!(
                "{WAKE}    retries: 3\n"
            ))
            .is_err()
        );
    }

    fn wake_refusal(edit: impl FnOnce(&mut AppClientWakeConfig)) -> String {
        let mut listeners = parse(WAKE);
        edit(listeners[0].wake.as_mut().expect("wake"));
        validate_app_clients(&listeners).expect_err("refused")
    }

    #[test]
    fn a_wake_block_siphon_could_not_use_is_refused_naming_it() {
        assert!(
            wake_refusal(|wake| wake.url = "ftp://x".into()).contains("app_clients[apps].wake.url")
        );
        assert!(
            wake_refusal(|wake| wake.timeout_ms = 0).contains("app_clients[apps].wake.timeout_ms")
        );
        for refused in [0, 999, 300_001] {
            assert!(
                wake_refusal(|wake| wake.answer_timeout_ms = refused)
                    .contains("app_clients[apps].wake.answer_timeout_ms"),
                "{refused}"
            );
        }
        for kept in [1_000, 300_000] {
            let mut listeners = parse(WAKE);
            listeners[0].wake.as_mut().expect("wake").answer_timeout_ms = kept;
            assert_eq!(validate_app_clients(&listeners), Ok(()), "{kept}");
        }
    }

    #[test]
    fn the_wake_webhook_gets_a_bearer_only_over_a_safe_url() {
        let directory = tempfile::tempdir().expect("tempdir");
        let token = directory.path().join("wake.token");
        std::fs::write(&token, "w4ke-token\n").expect("write");
        let path = token.to_string_lossy().into_owned();

        let mut listeners = parse(WAKE);
        listeners[0].wake.as_mut().expect("wake").bearer_token_file = Some(path.clone());
        let header = listeners[0]
            .wake
            .as_ref()
            .expect("wake")
            .bearer("apps")
            .expect("loaded")
            .expect("set");
        assert_eq!(header, "Bearer w4ke-token");
        assert_eq!(validate_app_clients(&listeners), Ok(()));

        assert!(wake_refusal(|wake| {
            wake.bearer_token_file = Some("/nonexistent/wake.token".into())
        })
        .contains("app_clients[apps].wake.bearer_token_file"));
        assert!(wake_refusal(|wake| {
            wake.bearer_token_file = Some(path);
            wake.url = "http://push.example.invalid/wake".into();
        })
        .contains("requires HTTPS"));
    }
}
