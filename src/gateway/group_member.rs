//! Sending a leg through a gateway group by name: the member it goes to, and
//! why a named group can give none.
//!
//! An LCR route has always named its carrier by group, and a controller's or a
//! script's dial can name one too. Both reach the group the same way: a member
//! [`DispatcherManager::select`] picks, lowest priority tier first, becomes the
//! leg's next hop while the dialled URI stays its Request-URI, and the leg
//! answers its challenges with that group's credentials alone.

use super::DispatcherManager;
use crate::transport::Transport;

/// Why a named gateway group gives a leg nowhere to go.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GroupMemberRefusal {
    /// No group of that name is configured.
    #[error("no gateway group named '{0}'")]
    Unknown(String),
    /// The group exists and none of its members can take a call now: every
    /// one is down or cooling off.
    #[error("gateway group '{0}' has no member available")]
    Unavailable(String),
}

impl GroupMemberRefusal {
    /// The group the refusal names.
    pub fn group(&self) -> &str {
        match self {
            Self::Unknown(group) | Self::Unavailable(group) => group,
        }
    }
}

impl DispatcherManager {
    /// The next-hop URI of the member of `group` a leg is sent to.
    ///
    /// A member is selected with the group's own algorithm, so each call
    /// advances it as an LCR carrier does. The member's transport is written
    /// into the URI when it is not UDP and the configured URI does not say, so
    /// a TLS or TCP trunk is reached over the protocol it is configured for.
    pub fn member_next_hop(&self, group: &str) -> Result<String, GroupMemberRefusal> {
        let Some(found) = self.get_group(group) else {
            return Err(GroupMemberRefusal::Unknown(group.to_string()));
        };
        let destination = found
            .select(None, None)
            .ok_or_else(|| GroupMemberRefusal::Unavailable(group.to_string()))?;
        let uri = destination.uri.clone();
        if destination.transport == Transport::Udp
            || uri.to_ascii_lowercase().contains("transport=")
        {
            Ok(uri)
        } else {
            Ok(format!(
                "{uri};transport={}",
                destination.transport.to_string().to_ascii_lowercase()
            ))
        }
    }

    /// Whether `group` could take a leg now, without selecting a member: a
    /// check made when a dial is accepted, before the member a later attempt
    /// goes to is chosen at the moment it is tried.
    pub fn check_member_available(&self, group: &str) -> Result<(), GroupMemberRefusal> {
        let Some(found) = self.get_group(group) else {
            return Err(GroupMemberRefusal::Unknown(group.to_string()));
        };
        if found
            .all_destinations()
            .iter()
            // A member still unknown counts: selection routes to one when
            // nothing in the group is up.
            .any(|destination| destination.is_selectable() || destination.is_last_resort())
        {
            Ok(())
        } else {
            Err(GroupMemberRefusal::Unavailable(group.to_string()))
        }
    }
}

/// [`DispatcherManager::member_next_hop`] on a manager that may not exist: a
/// deployment with no `gateway:` section knows no group at all.
pub fn member_next_hop(
    manager: Option<&DispatcherManager>,
    group: &str,
) -> Result<String, GroupMemberRefusal> {
    manager
        .ok_or_else(|| GroupMemberRefusal::Unknown(group.to_string()))?
        .member_next_hop(group)
}

/// [`DispatcherManager::check_member_available`] on a manager that may not
/// exist.
pub fn check_member_available(
    manager: Option<&DispatcherManager>,
    group: &str,
) -> Result<(), GroupMemberRefusal> {
    manager
        .ok_or_else(|| GroupMemberRefusal::Unknown(group.to_string()))?
        .check_member_available(group)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateway::{Algorithm, Destination, DispatcherGroup};

    fn member(uri: &str, address: &str, transport: Transport, priority: u32) -> Destination {
        Destination::new(
            uri.to_string(),
            address.parse().expect("address"),
            transport,
            1,
            priority,
        )
    }

    fn manager_with(destinations: Vec<Destination>) -> DispatcherManager {
        let manager = DispatcherManager::new();
        manager.add_group(DispatcherGroup::new(
            "trunk-b".to_string(),
            Algorithm::RoundRobin,
            destinations,
        ));
        manager
    }

    #[test]
    fn a_group_sends_a_leg_to_a_member_of_its_lowest_priority_tier() {
        let manager = manager_with(vec![
            member(
                "sip:198.51.100.20:5060",
                "198.51.100.20:5060",
                Transport::Udp,
                2,
            ),
            member(
                "sip:198.51.100.10:5060",
                "198.51.100.10:5060",
                Transport::Udp,
                1,
            ),
        ]);
        assert_eq!(
            manager.member_next_hop("trunk-b"),
            Ok("sip:198.51.100.10:5060".to_string())
        );
    }

    #[test]
    fn a_member_on_tls_is_reached_over_tls() {
        let manager = manager_with(vec![member(
            "sip:198.51.100.10:5061",
            "198.51.100.10:5061",
            Transport::Tls,
            1,
        )]);
        assert_eq!(
            manager.member_next_hop("trunk-b"),
            Ok("sip:198.51.100.10:5061;transport=tls".to_string())
        );
    }

    #[test]
    fn an_unknown_group_is_refused_by_name() {
        let manager = manager_with(Vec::new());
        let refusal = manager.member_next_hop("trunk-z").expect_err("unknown");
        assert_eq!(refusal, GroupMemberRefusal::Unknown("trunk-z".to_string()));
        assert_eq!(refusal.to_string(), "no gateway group named 'trunk-z'");
        assert_eq!(
            manager.check_member_available("trunk-z"),
            Err(GroupMemberRefusal::Unknown("trunk-z".to_string()))
        );
        assert_eq!(
            member_next_hop(None, "trunk-z"),
            Err(GroupMemberRefusal::Unknown("trunk-z".to_string()))
        );
    }

    #[test]
    fn a_group_whose_members_are_all_down_is_unavailable() {
        let manager = manager_with(vec![member(
            "sip:198.51.100.10:5060",
            "198.51.100.10:5060",
            Transport::Udp,
            1,
        )]);
        assert_eq!(manager.check_member_available("trunk-b"), Ok(()));
        assert!(manager
            .get_group("trunk-b")
            .expect("group")
            .mark_down("sip:198.51.100.10:5060"));
        let refusal = manager.member_next_hop("trunk-b").expect_err("all down");
        assert_eq!(
            refusal,
            GroupMemberRefusal::Unavailable("trunk-b".to_string())
        );
        assert_eq!(refusal.group(), "trunk-b");
        assert_eq!(
            refusal.to_string(),
            "gateway group 'trunk-b' has no member available"
        );
        assert_eq!(
            check_member_available(Some(&manager), "trunk-b"),
            Err(GroupMemberRefusal::Unavailable("trunk-b".to_string()))
        );
    }
}
