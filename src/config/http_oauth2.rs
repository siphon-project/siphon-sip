//! `oauth2:` under `gateway.http`, `registrant.http` and `lcr`: OAuth 2.0
//! client credentials (RFC 6749 §4.4) for an HTTP source or the LCR API.
//!
//! siphon fetches an access token from `token_url` and sends it to the source
//! as `Authorization: Bearer` (RFC 6750). The token client lives in
//! [`crate::http_oauth2`]; this is the YAML block and its start-up checks.

use std::collections::BTreeMap;

use serde::Deserialize;

/// How siphon authenticates to the token endpoint (RFC 6749 §2.3.1).
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "lowercase")]
pub enum OAuth2ClientAuth {
    /// `Authorization: Basic` with the form-encoded id and secret
    /// (`client_secret_basic`), the method every server must support.
    #[default]
    Basic,
    /// `client_id` and `client_secret` in the request body
    /// (`client_secret_post`).
    Post,
}

/// OAuth 2.0 client credentials for an HTTP source.
///
/// ```yaml
/// oauth2:
///   token_url: https://auth.example.com/oauth2/token
///   client_id: "${PROVISIONING_CLIENT_ID}"
///   client_secret_file: /etc/siphon/secrets/provisioning-client-secret
///   client_auth: basic                  # basic (default) | post
///   scope: "gateways.read"              # optional
///   params: {resource: "urn:example"}   # extra form fields (RFC 8707 resource, audience)
/// ```
#[derive(Debug, Deserialize, Clone)]
pub struct HttpOAuth2Config {
    /// The token endpoint. HTTPS, or plain HTTP to a loopback host only.
    pub token_url: String,
    /// The client identifier. Supports `${VAR}` expansion.
    pub client_id: String,
    /// File holding the client secret, read at start-up. A trailing newline
    /// is ignored. Refused when it is readable by everyone.
    pub client_secret_file: String,
    /// `basic` (default) or `post`.
    #[serde(default)]
    pub client_auth: OAuth2ClientAuth,
    /// The `scope` form field, when the token endpoint wants one.
    pub scope: Option<String>,
    /// Extra form fields sent with the token request, such as `resource`
    /// (RFC 8707) or `audience`.
    #[serde(default)]
    pub params: BTreeMap<String, String>,
}

/// Form fields the token request sets itself, which `params` cannot override.
const RESERVED_PARAMS: &[&str] = &["grant_type", "client_id", "client_secret", "scope"];

impl HttpOAuth2Config {
    /// Everything that can be checked before the first token request.
    /// `label` is the block's config path, e.g. `gateway.http.oauth2`.
    pub fn check(&self, label: &str) -> Result<(), String> {
        crate::sbi::bearer::require_secure_endpoint(
            &format!("{label}.token_url"),
            &self.token_url,
        )?;
        if self.client_id.trim().is_empty() {
            return Err(format!("{label}.client_id is empty"));
        }
        if let Some(key) = self
            .params
            .keys()
            .find(|key| RESERVED_PARAMS.contains(&key.as_str()))
        {
            return Err(format!(
                "{label}.params sets `{key}`, which siphon sets itself from the rest of the block"
            ));
        }
        read_client_secret(&self.client_secret_file, label).map(|_| ())
    }
}

/// The client secret in `path`, without its trailing newline.
///
/// Refused when the file cannot be read, is empty, or (on unix) is readable by
/// everyone: a secret any local user can read is not a secret.
pub(crate) fn read_client_secret(path: &str, label: &str) -> Result<String, String> {
    let field = format!("{label}.client_secret_file '{path}'");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = std::fs::metadata(path).map_err(|error| format!("{field}: {error}"))?;
        if metadata.permissions().mode() & 0o004 != 0 {
            return Err(format!(
                "{field} is readable by every user; restrict it (chmod 600 or 640)"
            ));
        }
    }
    let contents = std::fs::read_to_string(path).map_err(|error| format!("{field}: {error}"))?;
    let secret = contents.trim_end_matches(['\r', '\n']);
    if secret.is_empty() {
        return Err(format!("{field} is empty"));
    }
    Ok(secret.to_string())
}

/// `auth_header` and `oauth2` both set the `Authorization` header, so a
/// source takes one or the other.
pub(crate) fn check_source_auth(
    label: &str,
    auth_header: Option<&str>,
    oauth2: Option<&HttpOAuth2Config>,
) -> Result<(), String> {
    match (auth_header, oauth2) {
        (Some(_), Some(_)) => Err(format!(
            "{label} sets both auth_header and oauth2; use one (oauth2 fetches the bearer token \
             the header would carry)"
        )),
        (_, Some(oauth2)) => oauth2.check(&format!("{label}.oauth2")),
        _ => Ok(()),
    }
}

#[cfg(test)]
#[path = "http_oauth2_tests.rs"]
mod tests;
