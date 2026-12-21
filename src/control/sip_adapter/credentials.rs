//! `credentials`: a digest account a controller gives one leg.
//!
//! A carrier that puts every account behind one SIP host and authenticates
//! each with its own password cannot be served by gateway rows: the host
//! cannot say which account a call is for. A controller that knows the account
//! names it on the leg (`{username, password, realm?}`), and the leg answers
//! its challenges with it ahead of the script's and the gateway's credentials,
//! in the dialog too.
//!
//! The password is a secret on the control rail. It is held as a
//! [`crate::auth::StoredSecret`], whose `Debug` redacts it, and no refusal
//! here quotes a value: a `bad_request` names the field alone.

use std::sync::Arc;

use crate::auth::{StoredCredentials, StoredSecret};
use crate::b2bua::leg_auth::{CredentialSource, LegCredentials};

/// The fields a `credentials` object may carry.
const FIELDS: [&str; 3] = ["username", "password", "realm"];

/// Read the `credentials` of a verb or a target: absent or `null` is none.
///
/// Anything else must be an object with a non-empty `username` and
/// `password` and, optionally, a non-empty `realm`, which limits the
/// credentials to challenges naming that realm. A field it does not know is
/// refused rather than ignored, so a misspelt `realm` cannot silently widen
/// where the password goes.
pub(super) fn parse_credentials(
    object: &serde_json::Map<String, serde_json::Value>,
) -> Result<Option<Arc<LegCredentials>>, String> {
    let fields = match object.get("credentials") {
        None | Some(serde_json::Value::Null) => return Ok(None),
        Some(serde_json::Value::Object(fields)) => fields,
        Some(_) => {
            return Err("credentials must be an object {username, password, realm?}".to_string())
        }
    };
    if let Some(unknown) = fields.keys().find(|name| !FIELDS.contains(&name.as_str())) {
        return Err(format!(
            "credentials.{unknown} is not a credentials field: use username, password and realm"
        ));
    }
    let text = |name: &str, required: bool| -> Result<Option<String>, String> {
        match fields.get(name) {
            None | Some(serde_json::Value::Null) if !required => Ok(None),
            Some(serde_json::Value::String(value)) if !value.trim().is_empty() => {
                Ok(Some(value.clone()))
            }
            _ => Err(format!("credentials.{name} must be a non-empty string")),
        }
    };
    let username = text("username", true)?.unwrap_or_default();
    let password = text("password", true)?.unwrap_or_default();
    let realm = text("realm", false)?;
    Ok(Some(Arc::new(LegCredentials {
        credentials: Arc::new(StoredCredentials {
            username,
            secret: StoredSecret::Password(password),
        }),
        realm,
        source: CredentialSource::Leg,
    })))
}

/// Give every URI target of a dial that carries no credentials of its own the
/// dial's `credentials`: a target's own win, and an `{aor}` target's phones,
/// reached over their flows, take none.
pub(super) fn apply_dial_credentials(
    targets: &mut [crate::dispatcher::DialTarget],
    credentials: Option<&Arc<LegCredentials>>,
) {
    let Some(credentials) = credentials else {
        return;
    };
    for target in targets
        .iter_mut()
        .filter(|target| target.aor.is_none() && target.credentials.is_none())
    {
        target.credentials = Some(Arc::clone(credentials));
    }
}

/// The refusal for `credentials` on a registered AoR, whose phones are reached
/// over the flows they registered on and are not an account's trunk.
pub(super) const CREDENTIALS_WITH_AOR: &str =
    "credentials applies to a {uri} target: an {aor} reaches each phone over the flow it \
     registered on";

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(value: serde_json::Value) -> Result<Option<Arc<LegCredentials>>, String> {
        let object = serde_json::json!({ "credentials": value });
        parse_credentials(object.as_object().expect("an object"))
    }

    #[test]
    fn credentials_carry_the_account_and_its_realm_as_the_legs_own() {
        let parsed = parse(serde_json::json!({
            "username": "+15550100",
            "password": "leg-secret",
            "realm": "carrier.example",
        }))
        .expect("valid")
        .expect("present");
        assert_eq!(parsed.credentials.username, "+15550100");
        assert_eq!(
            parsed.credentials.secret,
            StoredSecret::Password("leg-secret".to_string())
        );
        assert_eq!(parsed.realm.as_deref(), Some("carrier.example"));
        assert_eq!(parsed.source, CredentialSource::Leg);

        let any_realm = parse(serde_json::json!({"username": "u", "password": "p"}))
            .expect("valid")
            .expect("present");
        assert_eq!(any_realm.realm, None);
    }

    #[test]
    fn absent_or_null_credentials_are_none() {
        assert!(parse(serde_json::Value::Null).expect("valid").is_none());
        let empty = serde_json::Map::new();
        assert!(parse_credentials(&empty).expect("valid").is_none());
    }

    /// Every refusal names the field and never quotes a value, the password
    /// least of all.
    #[test]
    fn a_malformed_credential_is_refused_by_field_without_its_value() {
        for (value, field) in [
            (
                serde_json::json!("leg-secret"),
                "credentials must be an object",
            ),
            (
                serde_json::json!({"password": "leg-secret"}),
                "credentials.username",
            ),
            (serde_json::json!({"username": "u"}), "credentials.password"),
            (
                serde_json::json!({"username": "u", "password": ""}),
                "credentials.password",
            ),
            (
                serde_json::json!({"username": "u", "password": 7}),
                "credentials.password",
            ),
            (
                serde_json::json!({"username": "u", "password": "leg-secret", "realm": ""}),
                "credentials.realm",
            ),
            (
                serde_json::json!({"username": "u", "password": "leg-secret", "relm": "x"}),
                "credentials.relm",
            ),
        ] {
            let error = parse(value.clone()).expect_err("refused");
            assert!(error.contains(field), "{value}: {error}");
            assert!(!error.contains("leg-secret"), "{value}: {error}");
        }
    }

    #[test]
    fn parsed_credentials_never_show_the_password_in_debug() {
        let parsed = parse(serde_json::json!({"username": "u", "password": "leg-secret"}))
            .expect("valid")
            .expect("present");
        let rendered = format!("{parsed:?}");
        assert!(!rendered.contains("leg-secret"), "{rendered}");
    }

    /// The dial's credentials reach each URI target without its own; a
    /// target's own win and an AoR's contacts take none.
    #[test]
    fn the_dial_credentials_are_the_default_a_targets_own_override() {
        let dial = parse(serde_json::json!({"username": "dial", "password": "p"})).expect("valid");
        let own = parse(serde_json::json!({"username": "own", "password": "p"})).expect("valid");
        let mut targets = vec![
            crate::dispatcher::DialTarget {
                uri: "sip:+15550100077@carrier.example".to_string(),
                ..Default::default()
            },
            crate::dispatcher::DialTarget {
                uri: "sip:+15550100078@carrier.example".to_string(),
                credentials: own,
                ..Default::default()
            },
            crate::dispatcher::DialTarget {
                uri: "sip:3207@192.0.2.40".to_string(),
                aor: Some("sip:3207@siphon.example.com".to_string()),
                ..Default::default()
            },
        ];
        apply_dial_credentials(&mut targets, dial.as_ref());
        let usernames: Vec<Option<&str>> = targets
            .iter()
            .map(|target| {
                target
                    .credentials
                    .as_ref()
                    .map(|own| own.credentials.username.as_str())
            })
            .collect();
        assert_eq!(usernames, [Some("dial"), Some("own"), None]);
    }
}
