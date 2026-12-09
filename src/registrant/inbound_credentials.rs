//! Which outbound registration a call came in on, for its credentials.

use std::net::IpAddr;
use std::sync::Arc;

use super::RegistrantManager;

/// The credentials of the outbound registration a call came in on: the one
/// whose registered Contact user is `contact_user` (the user part of the
/// inbound INVITE's Request-URI) and whose registrar, or outbound proxy, is
/// `source`, the peer the call came from: any address the registrar or proxy
/// name resolved to, so a carrier whose name has several addresses may send
/// the call from another one than the REGISTER went to.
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

impl RegistrantManager {
    /// `address_str` was looked up again and resolved to `addresses`: they are
    /// the registration's peers now, unless the entry was re-pointed meanwhile.
    pub(super) fn refresh_peer_addresses(
        &self,
        aor: &str,
        address_str: &str,
        addresses: &[std::net::SocketAddr],
    ) {
        if let Some(mut entry) = self.entries.get_mut(aor) {
            if entry.address_str.as_deref() == Some(address_str) {
                entry.peer_addresses = addresses.iter().map(|address| address.ip()).collect();
            }
        }
    }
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
        let from_its_peer =
            entry.destination.ip() == source || entry.peer_addresses.contains(&source);
        let matches = registered_user.as_deref() == Some(contact_user) && from_its_peer;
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

    /// A name with several addresses: the call may come from another one than
    /// the REGISTER went to.
    #[test]
    fn any_address_the_registrar_name_resolved_to_is_its_peer() {
        let manager = manager_with(Some("+15550100"), None);
        let other_node: IpAddr = "192.0.2.11".parse().expect("address");
        assert!(inbound_credentials_in(&manager, "+15550100", other_node).is_none());
        if let Some(mut entry) = manager.entries.get_mut("sip:+15550100@carrier.example") {
            entry.peer_addresses = vec![registrar(), other_node];
        }
        assert!(inbound_credentials_in(&manager, "+15550100", other_node).is_some());
    }

    /// A carrier's Request-URI carries parameters of its own beside the
    /// registered user (`;rnode=`); the user part is what is matched.
    #[test]
    fn a_request_uri_with_parameters_yields_the_registered_user() {
        let uri = crate::sip::parser::parse_uri_standalone(
            "sip:+15550100@198.51.100.10:5060;rnode=a1b2c3",
        )
        .expect("the Request-URI parses");
        let manager = manager_with(Some("+15550100"), None);
        let user = uri.user.expect("a user part");
        assert_eq!(user, "+15550100");
        assert!(inbound_credentials_in(&manager, &user, registrar()).is_some());
    }
}
