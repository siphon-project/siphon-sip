//! Which outbound registration a call came in on, for its credentials.

use std::net::IpAddr;
use std::sync::Arc;

use super::RegistrantManager;

/// The credentials of the outbound registration a call came in on: the one
/// whose registered Contact user is `contact_user` (the user part of the
/// inbound INVITE's Request-URI) and whose registrar, or outbound proxy, is
/// `source`, the peer the call came from.
///
/// Matching both keeps a registration's credential on the dialog with its own
/// provider: a third party addressing the same Contact user from elsewhere
/// cannot have siphon answer its challenges with it.
pub fn credentials_for_inbound(
    contact_user: &str,
    source: IpAddr,
) -> Option<Arc<crate::auth::StoredCredentials>> {
    inbound_credentials_in(super::MANAGER.get()?, contact_user, source)
}

/// [`credentials_for_inbound`] against `manager`.
fn inbound_credentials_in(
    manager: &RegistrantManager,
    contact_user: &str,
    source: IpAddr,
) -> Option<Arc<crate::auth::StoredCredentials>> {
    manager.entries.iter().find_map(|entry| {
        let registered_user = match entry.contact_uri.as_deref() {
            Some(contact) => crate::sip::parser::parse_uri_standalone(contact)
                .ok()
                .and_then(|uri| uri.user),
            None => Some(entry.generated_contact_user().to_string()),
        };
        let matches =
            registered_user.as_deref() == Some(contact_user) && entry.destination.ip() == source;
        matches.then(|| {
            Arc::new(crate::auth::StoredCredentials {
                username: entry.credentials.username.clone(),
                secret: entry.credentials.secret.clone(),
            })
        })
    })
}

#[cfg(test)]
mod tests {
    use super::super::{RegistrantCredentials, RegistrantEntry};
    use super::*;
    use crate::transport::Transport;
    use std::time::Duration;

    const REGISTRAR: &str = "192.0.2.10";

    fn manager_with(contact_user: Option<&str>, contact_uri: Option<&str>) -> RegistrantManager {
        let manager = RegistrantManager::new(
            3600,
            Duration::from_secs(60),
            Duration::from_secs(300),
            crate::config::IdentityHeaders {
                server: None,
                user_agent: Some("SIPhon/test".to_string()),
            }
            .shared(),
        );
        let mut entry = RegistrantEntry::new(
            "sip:+15550100@carrier.example".to_string(),
            "sip:carrier.example".to_string(),
            format!("{REGISTRAR}:5060").parse().expect("address"),
            Transport::Udp,
            RegistrantCredentials::password("office-pbx".to_string(), "secret".to_string(), None),
            3600,
            contact_uri.map(str::to_string),
        );
        entry.contact_user = contact_user.map(str::to_string);
        manager.add(entry);
        manager
    }

    fn registrar() -> IpAddr {
        REGISTRAR.parse().expect("address")
    }

    #[test]
    fn a_call_to_the_registered_contact_user_from_the_registrar_gets_its_credentials() {
        let manager = manager_with(Some("+15550100"), None);
        let credentials = inbound_credentials_in(&manager, "+15550100", registrar())
            .expect("the registration's credentials");
        assert_eq!(credentials.username, "office-pbx");
    }

    #[test]
    fn the_auth_username_is_the_contact_user_when_none_is_configured() {
        let manager = manager_with(None, None);
        assert!(inbound_credentials_in(&manager, "office-pbx", registrar()).is_some());
    }

    #[test]
    fn a_configured_contact_uri_names_the_contact_user() {
        let manager = manager_with(Some("ignored"), Some("sip:trunk-in@192.0.2.1:5060"));
        assert!(inbound_credentials_in(&manager, "trunk-in", registrar()).is_some());
        assert!(inbound_credentials_in(&manager, "ignored", registrar()).is_none());
    }

    /// The same Contact user from any other peer gets nothing: a third party
    /// must not have siphon answer its challenges with this credential.
    #[test]
    fn the_contact_user_from_another_peer_gets_no_credentials() {
        let manager = manager_with(Some("+15550100"), None);
        let stranger: IpAddr = "203.0.113.9".parse().expect("address");
        assert!(inbound_credentials_in(&manager, "+15550100", registrar()).is_some());
        assert!(inbound_credentials_in(&manager, "+15550100", stranger).is_none());
    }

    #[test]
    fn another_user_from_the_registrar_gets_no_credentials() {
        let manager = manager_with(Some("+15550100"), None);
        assert!(inbound_credentials_in(&manager, "+15550199", registrar()).is_none());
    }
}
