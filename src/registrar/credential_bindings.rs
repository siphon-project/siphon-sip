//! Bindings found and removed by the digest credential that registered them.
//!
//! One AoR can be registered by several devices, each with a credential of its
//! own (a desk phone, a softphone, an app), all mapped onto the AoR's identity.
//! Revoking one credential has to take that device off and leave the others
//! registered: removing the AoR would silence every device until its next
//! refresh, and leaving the binding would keep a revoked device ringing until
//! it lapses. The credential is the one [`Contact::auth`] records.

use serde::Serialize;

use super::{Contact, Registrar};

/// One binding a removal took away.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RemovedBinding {
    /// The AoR it was registered under (the primary, aliases resolved).
    pub aor: String,
    /// Its Contact URI.
    pub uri: String,
}

impl Contact {
    /// Whether this binding was registered with digest username `username`
    /// (exactly as the device sent it) and, when `realm` is named, in that
    /// realm. A binding saved without a verified digest matches nothing.
    pub fn registered_with(&self, username: &str, realm: Option<&str>) -> bool {
        self.auth_username() == Some(username)
            && realm.is_none_or(|realm| self.auth_realm() == Some(realm))
    }
}

impl Registrar {
    /// Remove every UE binding, under any AoR, registered with digest username
    /// `username` (in `realm`, when named), and return what went.
    ///
    /// Each AoR is changed the way [`remove_contact`](Self::remove_contact)
    /// changes it, so watchers see a `Deregistered` per AoR (reg-event NOTIFY,
    /// the control plane's `RegistrationChanged`, `@registrar.on_change`), the
    /// backend is written through, and an AoR left with no UE binding goes
    /// entirely. The match is re-checked under each AoR's lock, so a binding
    /// re-registered with another credential since the scan stays.
    pub fn remove_by_credential(&self, username: &str, realm: Option<&str>) -> Vec<RemovedBinding> {
        let aors: Vec<String> = self
            .bindings
            .iter()
            .filter(|entry| {
                entry
                    .value()
                    .iter()
                    .any(|contact| contact.registered_with(username, realm))
            })
            .map(|entry| entry.key().clone())
            .collect();
        aors.into_iter()
            .flat_map(|aor| {
                self.remove_bindings_where(&aor, |contact| contact.registered_with(username, realm))
                    .into_iter()
                    .map(move |uri| RemovedBinding {
                        aor: aor.clone(),
                        uri,
                    })
            })
            .collect()
    }
}

#[cfg(test)]
#[path = "credential_bindings_tests.rs"]
mod tests;
