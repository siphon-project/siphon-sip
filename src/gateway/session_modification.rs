//! Groups that bar session modification toward their peers
//! (`gateway.groups[].session_modification: barred`).
//!
//! A peer such a group admits is never sent a re-INVITE or an UPDATE on a dialog
//! siphon holds with it, and runs no RFC 4028 session timer there (see
//! `dispatcher::b2bua::session_modification_bar`). Membership is the one
//! `call.from_gateway()` answers from (the destinations' resolved addresses and
//! `source_networks`), so the setting follows the peer whichever side of the call
//! it is on. Read for every in-dialog send and every session timer negotiation,
//! so the lookup reads a prebuilt snapshot of only the barring groups, and is one
//! atomic load when there are none.

use std::net::IpAddr;
use std::sync::Arc;

use arc_swap::ArcSwap;
use dashmap::DashMap;

use super::{DispatcherGroup, DispatcherManager};
use crate::b2bua::session_modification::SessionModification;

impl DispatcherGroup {
    /// Whether siphon may modify the session toward this group's peers.
    /// [`SessionModification::Allowed`] unless configured otherwise.
    pub fn with_session_modification(mut self, setting: SessionModification) -> Self {
        self.session_modification = setting;
        self
    }

    /// Whether siphon may modify the session toward this group's peers.
    pub fn session_modification(&self) -> SessionModification {
        self.session_modification
    }
}

pub(super) struct BarringGroups {
    /// The groups that bar session modification.
    barring: ArcSwap<Vec<Arc<DispatcherGroup>>>,
}

impl BarringGroups {
    pub(super) fn new() -> Self {
        Self {
            barring: ArcSwap::from_pointee(Vec::new()),
        }
    }

    /// Rebuild the snapshot from the live groups.
    pub(super) fn rebuild(&self, groups: &DashMap<String, Arc<DispatcherGroup>>) {
        let barring: Vec<Arc<DispatcherGroup>> = groups
            .iter()
            .filter(|entry| entry.value().session_modification.is_barred())
            .map(|entry| Arc::clone(entry.value()))
            .collect();
        self.barring.store(Arc::new(barring));
    }

    /// Whether no group bars session modification.
    fn is_empty(&self) -> bool {
        self.barring.load().is_empty()
    }

    fn bars(&self, peer: IpAddr) -> bool {
        let barring = self.barring.load();
        !barring.is_empty() && barring.iter().any(|group| group.contains_source(peer))
    }
}

impl DispatcherManager {
    /// Whether `peer` is admitted by a group that bars session modification.
    /// Lock-free and DNS-free; one atomic load when no group bars it.
    pub fn bars_session_modification(&self, peer: IpAddr) -> bool {
        self.barring.bars(peer)
    }

    /// Whether the leg siphon is about to dial toward `routing_uri` at
    /// `destination` faces a group that bars session modification: the group
    /// of the destination the URI names by host, else any barring group that
    /// admits the address. Considers every group (see
    /// [`Self::bars_session_modification_via_group`]).
    pub fn bars_session_modification_toward(
        &self,
        routing_uri: &str,
        destination: std::net::SocketAddr,
    ) -> bool {
        self.bars_session_modification_via_group(None, routing_uri, destination)
    }

    /// [`Self::bars_session_modification_toward`] for a leg routed through
    /// `group`, when it is known: that group's setting decides.
    ///
    /// Several groups naming the URI's host, and a leg that names none: barred
    /// when any of them bars it, as the address fallback is barred when any
    /// barring group admits the address. A re-INVITE a peer refuses fails the
    /// session; one never sent costs nothing.
    pub fn bars_session_modification_via_group(
        &self,
        group: Option<&str>,
        routing_uri: &str,
        destination: std::net::SocketAddr,
    ) -> bool {
        // With no barring group neither the named group nor membership can
        // bar: one atomic load, and no scan of every group's destinations.
        if self.barring.is_empty() {
            return false;
        }
        if let Some(group) = group.and_then(|name| self.get_group(name)) {
            return group.session_modification.is_barred();
        }
        let host_port = super::extract_address_from_uri(routing_uri);
        let (mut named, mut barred) = (false, false);
        self.visit_next_hop(None, Some(&host_port), None, |group, _| {
            named = true;
            barred |= group.session_modification.is_barred();
            if barred {
                std::ops::ControlFlow::Break(())
            } else {
                std::ops::ControlFlow::Continue(())
            }
        });
        if named {
            barred
        } else {
            self.bars_session_modification(destination.ip())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Algorithm, DispatcherManager};
    use super::*;

    fn group(name: &str, network: &str) -> DispatcherGroup {
        DispatcherGroup::new(name.to_string(), Algorithm::RoundRobin, Vec::new())
            .with_source_networks(vec![
                crate::gateway::parse_source_network(network).expect("network")
            ])
    }

    #[test]
    fn a_group_allows_session_modification_unless_configured_otherwise() {
        let plain = group("trunk", "192.0.2.0/24");
        assert_eq!(plain.session_modification(), SessionModification::Allowed);
        let barred = plain.with_session_modification(SessionModification::Barred);
        assert_eq!(barred.session_modification(), SessionModification::Barred);
    }

    #[test]
    fn only_a_peer_of_a_barring_group_is_barred() {
        let manager = DispatcherManager::new();
        manager.add_group(group("trunk", "192.0.2.0/24"));
        manager.add_group(
            group("strict", "198.51.100.0/24")
                .with_session_modification(SessionModification::Barred),
        );
        assert!(manager.bars_session_modification("198.51.100.7".parse().expect("ip")));
        assert!(!manager.bars_session_modification("192.0.2.7".parse().expect("ip")));
        assert!(!manager.bars_session_modification("203.0.113.7".parse().expect("ip")));
    }

    #[test]
    fn removing_or_replacing_the_group_lifts_the_bar() {
        let manager = DispatcherManager::new();
        let peer: IpAddr = "198.51.100.7".parse().expect("ip");
        let barred = || {
            group("strict", "198.51.100.0/24")
                .with_session_modification(SessionModification::Barred)
        };
        manager.add_group(barred());
        assert!(manager.bars_session_modification(peer));
        manager.add_group(group("strict", "198.51.100.0/24"));
        assert!(!manager.bars_session_modification(peer));
        manager.add_group(barred());
        assert!(manager.remove_group("strict"));
        assert!(!manager.bars_session_modification(peer));
    }
}
