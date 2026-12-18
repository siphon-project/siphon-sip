//! Finding the gateway group and destination a next hop belongs to: by the
//! configured hostname, by the resolved address, and what that destination's
//! group asks of a request sent to it (credentials, `verify_server`, the
//! listener a call leaves from).

use std::net::SocketAddr;
use std::sync::Arc;

#[cfg(doc)]
use super::extract_address_from_uri;
use super::next_hop::Consensus;
use super::{Destination, DispatcherGroup, DispatcherManager};
use crate::transport::Transport;
use dashmap::DashMap;

impl DispatcherManager {
    /// The probe-maintained resolved address for a next-hop `host:port`, if it
    /// belongs to a configured gateway **hostname** destination.
    ///
    /// The request datapath calls this before a blocking DNS resolve (see
    /// `crate::dispatcher::resolve_candidates`): a gateway FQDN — a trunk
    /// named by hostname — is re-resolved and
    /// `set_address`'d by the health prober every cycle, so routing a call to it
    /// can reuse that address with zero DNS on the hot path. That closes a
    /// per-call ~1s stall on a low-traffic node where the resolver's own cache
    /// has gone cold between calls.
    ///
    /// Static-IP destinations carry no `address_str` and are skipped — a bare
    /// `IP:port` next hop already short-circuits DNS. `host_port` must be the
    /// normalized form produced by [`extract_address_from_uri`]; the match is
    /// case-insensitive. Returns the destination's current address and its
    /// configured transport, or `None` when no gateway hostname matches.
    ///
    /// Considers every group: a host several groups name with a different
    /// address or transport gets `None` (see [`Self::cached_address_via_group`]).
    pub fn cached_address_for(&self, host_port: &str) -> Option<(SocketAddr, Transport)> {
        self.cached_address_via_group(None, host_port)
    }

    /// The group and destination a next-hop `host:port` belongs to, matched on
    /// the configured **hostname**.
    ///
    /// Backs [`Self::cached_address_for`] and the credential lookup on an
    /// outbound leg: a B-leg sent to a gateway that challenges needs to find
    /// its way back to the credentials configured for that destination, and the
    /// only thing it carries is where it is going.
    ///
    /// Static-IP destinations carry no `address_str` and are skipped, so this
    /// does not match them — see [`Self::destination_for_address`] for the
    /// address-keyed half.
    ///
    /// The first match: where several groups name the host, which one is not
    /// configuration. A setting a request is sent with comes from the
    /// `*_via_group` lookups instead, which never take the first match.
    pub fn hostname_destination_for(&self, host_port: &str) -> Option<(String, Arc<Destination>)> {
        for group in self.groups.iter() {
            for destination in group.value().all_destinations() {
                if let Some(ref address_str) = destination.address_str {
                    if address_str.eq_ignore_ascii_case(host_port) {
                        return Some((group.key().clone(), Arc::clone(destination)));
                    }
                }
                // A proxied destination is reached at the proxy, so its
                // `address_str` names that; the next hop a leg carries is
                // still the destination's own `uri`.
                if destination.proxy.is_some()
                    && destination.uri_host_port().eq_ignore_ascii_case(host_port)
                {
                    return Some((group.key().clone(), Arc::clone(destination)));
                }
            }
        }
        None
    }

    /// The group and destination that resolve to `address`.
    ///
    /// The complement of [`Self::hostname_destination_for`]: a destination
    /// configured as a bare `IP:port` never has an `address_str`, and one
    /// configured as a hostname is reached at whatever the prober last resolved
    /// it to. Keyed on the resolved address so both are found.
    pub fn destination_for_address(
        &self,
        address: SocketAddr,
    ) -> Option<(String, Arc<Destination>)> {
        for group in self.groups.iter() {
            for destination in group.value().all_destinations() {
                if destination.address() == address {
                    return Some((group.key().clone(), Arc::clone(destination)));
                }
            }
        }
        None
    }

    /// Every destination a next hop may belong to, for finding the credentials
    /// that answer its challenges: on the configured hostname first (`host_port`
    /// as [`extract_address_from_uri`] normalises it, `None` inside a dialog,
    /// where only the address a peer sends from counts), then, when no hostname
    /// matches, on the resolved `address`. Only `group`'s destinations when the
    /// group the leg was routed through is known.
    ///
    /// All of them, not the first: two groups may name one host, and which of
    /// them a leg belongs to is not something the host can say.
    pub fn destinations_for_next_hop(
        &self,
        group: Option<&str>,
        host_port: Option<&str>,
        address: SocketAddr,
    ) -> Vec<(String, Arc<Destination>)> {
        let candidates = || {
            self.groups
                .iter()
                .filter(|entry| group.is_none_or(|name| entry.key() == name))
                .flat_map(|entry| {
                    let name = entry.key().clone();
                    entry
                        .value()
                        .all_destinations()
                        .iter()
                        .map(|destination| (name.clone(), Arc::clone(destination)))
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>()
        };
        if let Some(host_port) = host_port {
            let by_hostname: Vec<_> = candidates()
                .into_iter()
                .filter(|(_, destination)| {
                    destination
                        .address_str
                        .as_deref()
                        .is_some_and(|configured| configured.eq_ignore_ascii_case(host_port))
                        // A proxied destination is reached at the proxy; the
                        // next hop a leg carries is still its own `uri`.
                        || (destination.proxy.is_some()
                            && destination.uri_host_port().eq_ignore_ascii_case(host_port))
                })
                .collect();
            if !by_hostname.is_empty() {
                return by_hostname;
            }
        }
        candidates()
            .into_iter()
            .filter(|(_, destination)| destination.address() == address)
            .collect()
    }

    /// The `verify_server` setting of the gateway destination a next hop
    /// belongs to, matched the way an outbound leg finds its credentials: on
    /// the configured hostname first (`host_port` as
    /// [`extract_address_from_uri`] normalises it), then on the resolved
    /// address, which is how a destination configured as a bare `IP:port` is
    /// found. `None` when no destination matches or it sets nothing.
    ///
    /// Considers every group: several on one host take the strictest (see
    /// [`Self::verify_server_via_group`]).
    pub fn verify_server_for(&self, host_port: &str, address: SocketAddr) -> Option<bool> {
        self.verify_server_via_group(None, host_port, address)
    }

    /// Every group's `listener`, once each. Empty on a node where no group
    /// sets one.
    pub fn call_listeners(&self) -> Arc<[SocketAddr]> {
        Arc::clone(&self.call_listeners.snapshot.load().listeners)
    }

    /// Whether any group sets a `listener`.
    pub fn has_call_listeners(&self) -> bool {
        !self.call_listeners.snapshot.load().listeners.is_empty()
    }

    /// Whether `local` is a gateway group's `listener`.
    pub fn is_call_listener(&self, local: SocketAddr) -> bool {
        self.call_listeners
            .snapshot
            .load()
            .listeners
            .contains(&local)
    }

    /// The listener a call to the next hop `host_port` / `address` leaves
    /// from: the `gateway.groups[].listener` of the group that has the
    /// destination, matched as an outbound leg's credentials are (the
    /// configured hostname first, then the resolved address). `None` when that
    /// group has none. Considers every group (see
    /// [`Self::call_listener_via_group`]).
    pub fn call_listener_for(&self, host_port: &str, address: SocketAddr) -> Option<SocketAddr> {
        self.call_listener_via_group(None, host_port, address)
    }

    /// [`Self::call_listener_for`] for a leg routed through `group`, when it is
    /// known: only that group's destinations count, so the leg leaves from its
    /// own group's listener on a host several groups share.
    ///
    /// Several groups on one host with different listeners (a group with none
    /// counts as different), and a leg that names none: `None`, so the request
    /// leaves the default way. Sending from one group's identity on another's
    /// call is what a peer that admits only one of them refuses.
    ///
    /// Read on every unpinned proxy relay and B2BUA dial, so it reads the
    /// snapshot of the groups and never walks the group map: a node where no
    /// group sets a listener answers from one atomic load.
    pub fn call_listener_via_group(
        &self,
        group: Option<&str>,
        host_port: &str,
        address: SocketAddr,
    ) -> Option<SocketAddr> {
        let snapshot = self.call_listeners.snapshot.load();
        if snapshot.listeners.is_empty() {
            return None;
        }
        snapshot
            .listener_consensus(group, host_port, address)
            .agreed()
            .flatten()
    }
}

/// Every group's listener and destinations, as one snapshot.
#[derive(Default)]
struct PinnedGroups {
    /// Each group's name, listener and destinations. Empty when no group sets
    /// a listener: nothing then pins a call, and no lookup reads it.
    groups: Vec<PinnedGroup>,
    /// Every group's listener, once each.
    listeners: Arc<[SocketAddr]>,
}

/// One group in a [`PinnedGroups`] snapshot.
struct PinnedGroup {
    name: String,
    listener: Option<SocketAddr>,
    destinations: Vec<Arc<Destination>>,
}

impl PinnedGroups {
    /// What the destinations the next hop may belong to say about the
    /// listener: on the hostname first, then on the address, only `group`'s
    /// when it is known (see [`super::next_hop`]).
    fn listener_consensus(
        &self,
        group: Option<&str>,
        host_port: &str,
        address: SocketAddr,
    ) -> Consensus<Option<SocketAddr>> {
        let candidates = || {
            self.groups
                .iter()
                .filter(move |pinned| group.is_none_or(|name| pinned.name == name))
                .flat_map(|pinned| {
                    pinned
                        .destinations
                        .iter()
                        .map(move |destination| (pinned.listener, destination))
                })
        };
        let mut consensus = Consensus::Nothing;
        if !host_port.is_empty() {
            for (listener, _) in
                candidates().filter(|(_, destination)| destination.is_named_by(host_port))
            {
                if consensus.note(listener).is_break() {
                    return consensus;
                }
            }
            if consensus != Consensus::Nothing {
                return consensus;
            }
        }
        for (listener, _) in
            candidates().filter(|(_, destination)| destination.address() == address)
        {
            if consensus.note(listener).is_break() {
                break;
            }
        }
        consensus
    }
}

/// The snapshot behind [`DispatcherManager::call_listener_for`], rebuilt
/// whenever a group is added, replaced or removed. A destination's address
/// moves in place (the prober's `set_address`), so the snapshot follows it.
#[derive(Default)]
pub(super) struct CallListeners {
    snapshot: arc_swap::ArcSwap<PinnedGroups>,
    /// Serialises rebuilds, so a slower one never overwrites a newer snapshot.
    rebuild: std::sync::Mutex<()>,
}

impl CallListeners {
    pub(super) fn rebuild(&self, groups: &DashMap<String, Arc<DispatcherGroup>>) {
        let _serialised = self
            .rebuild
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut pinned: Vec<PinnedGroup> = Vec::new();
        let mut listeners: Vec<SocketAddr> = Vec::new();
        for group in groups.iter() {
            if let Some(listener) = group.value().listener {
                if !listeners.contains(&listener) {
                    listeners.push(listener);
                }
            }
            pinned.push(PinnedGroup {
                name: group.key().clone(),
                listener: group.value().listener,
                destinations: group.value().all_destinations().to_vec(),
            });
        }
        // A group without a listener only matters beside one with: it is what
        // makes a host they share ambiguous.
        if listeners.is_empty() {
            pinned.clear();
        }
        self.snapshot.store(Arc::new(PinnedGroups {
            groups: pinned,
            listeners: listeners.into(),
        }));
    }
}
