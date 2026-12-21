//! Digest credentials an app gives one leg.

use serde_json::json;

/// A digest account one leg answers its 401/407 challenges with, ahead of the
/// credentials of the gateway it goes to and any a script set, and for the
/// challenges of its dialog too.
///
/// For a carrier that puts every account behind one SIP host and authenticates
/// each with its own password, where the host cannot say which account a call
/// is for. [`Credentials::realm`] limits them to challenges naming one realm: a
/// leg challenged for another does not answer, and ends `unauthorized`.
///
/// `Debug` never prints the password, so an options value holding one is safe
/// to log. The server never echoes it either.
#[derive(Clone, PartialEq, Eq)]
pub struct Credentials {
    username: String,
    password: String,
    realm: Option<String>,
}

impl Credentials {
    /// An account answering a challenge for any realm.
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
            realm: None,
        }
    }

    /// Answer only a challenge naming `realm`.
    pub fn realm(mut self, realm: impl Into<String>) -> Self {
        self.realm = Some(realm.into());
        self
    }

    /// The digest username.
    pub fn username(&self) -> &str {
        &self.username
    }

    /// The realm these are limited to, if any.
    pub fn realm_name(&self) -> Option<&str> {
        self.realm.as_deref()
    }

    pub(crate) fn to_json(&self) -> serde_json::Value {
        let mut object = json!({ "username": self.username, "password": self.password });
        if let Some(realm) = &self.realm {
            object["realm"] = json!(realm);
        }
        object
    }
}

/// Deliberately hand-written: a derive would print the password.
impl std::fmt::Debug for Credentials {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Credentials")
            .field("username", &self.username)
            .field("password", &"***")
            .field("realm", &self.realm)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_go_out_under_the_names_the_server_reads() {
        assert_eq!(
            Credentials::new("org-7", "leg-secret").to_json(),
            json!({"username": "org-7", "password": "leg-secret"})
        );
        assert_eq!(
            Credentials::new("org-7", "leg-secret")
                .realm("carrier.example")
                .to_json(),
            json!({"username": "org-7", "password": "leg-secret", "realm": "carrier.example"})
        );
    }

    #[test]
    fn debug_never_prints_the_password() {
        let credentials = Credentials::new("org-7", "leg-secret").realm("carrier.example");
        let rendered = format!("{credentials:?}");
        assert!(!rendered.contains("leg-secret"), "{rendered}");
        assert!(rendered.contains("org-7"), "{rendered}");
        assert!(rendered.contains("***"), "{rendered}");
        assert_eq!(credentials.username(), "org-7");
        assert_eq!(credentials.realm_name(), Some("carrier.example"));
    }
}
