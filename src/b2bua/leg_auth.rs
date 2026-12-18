//! What answers a leg's digest challenges, decided once, when the leg is
//! created, and kept on that leg.
//!
//! An outbound leg speaks for one account. Which one is a property of the leg,
//! not of the call: a call can ring several gateways at once or one after
//! another, and its other leg may face a peer that challenges siphon too. So
//! each leg carries its own credentials, and a challenge on a leg is answered
//! with that leg's and no other's.

use std::sync::Arc;

use crate::auth::StoredCredentials;

/// Where a leg's credentials came from, so a log can say why it answered as it
/// did without ever printing the secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialSource {
    /// Given for this leg by whoever placed it.
    Leg,
    /// Set on the call by the script (`call.set_credentials()`).
    Script,
    /// The gateway group the leg was routed to holds them.
    Gateway { group: String },
}

/// The credentials a leg answers its challenges with.
///
/// `Debug` is safe to log: [`StoredCredentials`] redacts its secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegCredentials {
    pub credentials: Arc<StoredCredentials>,
    /// When set, only a challenge naming this realm is answered.
    pub realm: Option<String>,
    pub source: CredentialSource,
}

impl LegCredentials {
    /// Credentials from `source` that answer a challenge for any realm.
    pub fn new(credentials: Arc<StoredCredentials>, source: CredentialSource) -> Self {
        Self {
            credentials,
            realm: None,
            source,
        }
    }

    /// Whether a challenge naming `realm` may be answered with these.
    pub fn answers_realm(&self, realm: &str) -> bool {
        self.realm
            .as_deref()
            .is_none_or(|expected| expected == realm)
    }
}

/// What the placer of a leg says about how it authenticates: the gateway group
/// it is routed through and credentials of its own, each when known.
#[derive(Debug, Clone, Default)]
pub struct LegAuth {
    pub gateway_group: Option<Arc<str>>,
    pub credentials: Option<Arc<LegCredentials>>,
}

impl LegAuth {
    /// A leg routed through `group`, with no credentials of its own.
    pub fn through_group(group: &str) -> Self {
        Self {
            gateway_group: Some(Arc::from(group)),
            credentials: None,
        }
    }

    /// A leg routed through `group` when it names one, answering with
    /// `credentials` of its own when given.
    pub fn new(group: Option<&str>, credentials: Option<Arc<LegCredentials>>) -> Self {
        Self {
            gateway_group: group.map(Arc::from),
            credentials,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::StoredSecret;

    fn credentials(realm: Option<&str>) -> LegCredentials {
        LegCredentials {
            credentials: Arc::new(StoredCredentials {
                username: "alice-a".to_string(),
                secret: StoredSecret::Password("alice-a-secret".to_string()),
            }),
            realm: realm.map(str::to_string),
            source: CredentialSource::Leg,
        }
    }

    #[test]
    fn credentials_without_a_realm_answer_any_realm() {
        assert!(credentials(None).answers_realm("carrier.example"));
    }

    #[test]
    fn credentials_with_a_realm_answer_only_that_realm() {
        let bound = credentials(Some("carrier.example"));
        assert!(bound.answers_realm("carrier.example"));
        assert!(!bound.answers_realm("elsewhere.example"));
    }

    #[test]
    fn a_logged_leg_credential_never_shows_its_secret() {
        let rendered = format!("{:?}", credentials(None));
        assert!(!rendered.contains("alice-a-secret"), "{rendered}");
        assert!(rendered.contains("alice-a"));
    }

    #[test]
    fn a_leg_routed_through_a_group_names_it_and_brings_no_credentials() {
        let auth = LegAuth::through_group("trunk-b");
        assert_eq!(auth.gateway_group.as_deref(), Some("trunk-b"));
        assert!(auth.credentials.is_none());
        assert!(LegAuth::default().gateway_group.is_none());
    }
}
