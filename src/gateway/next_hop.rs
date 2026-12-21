//! What the gateway configuration says about a request to a next hop, when
//! several gateway groups may name it.
//!
//! A next hop is matched to gateway destinations on the configured hostname
//! first (`host_port` as [`super::extract_address_from_uri`] normalises it),
//! then, when no hostname matches, on the resolved address. Two groups may
//! name one carrier host, each with its own settings for it (an account, a
//! transport, a listener, server verification, session modification).
//!
//! The group a leg was routed through decides, when it is known: only that
//! group's destinations count. Without one every match counts. Where they agree
//! that is the answer, so a host one group owns behaves as it always has; where
//! they do not, each lookup takes its safe answer, documented on it. Never the
//! first match: which group a walk of the group map meets first is not
//! configuration.

use std::net::SocketAddr;
use std::ops::ControlFlow;

use super::{Destination, DispatcherGroup, DispatcherManager};
use crate::transport::Transport;

impl Destination {
    /// Whether the next hop `host_port` names this destination by hostname: its
    /// configured hostname, or, for a destination with an outbound proxy (whose
    /// `address_str` names the proxy), its own `uri`.
    pub(super) fn is_named_by(&self, host_port: &str) -> bool {
        self.address_str
            .as_deref()
            .is_some_and(|configured| configured.eq_ignore_ascii_case(host_port))
            || (self.proxy.is_some() && self.uri_host_port().eq_ignore_ascii_case(host_port))
    }
}

/// What every matching destination says about one setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Consensus<T> {
    /// No destination matched.
    Nothing,
    /// Every match says this.
    Agreed(T),
    /// The matches disagree.
    Split,
}

impl<T: PartialEq> Consensus<T> {
    /// Fold in one more match; `Break` once the matches disagree, as nothing
    /// later can change that.
    pub(super) fn note(&mut self, value: T) -> ControlFlow<()> {
        match std::mem::replace(self, Consensus::Split) {
            Consensus::Nothing => *self = Consensus::Agreed(value),
            Consensus::Agreed(seen) if seen == value => *self = Consensus::Agreed(seen),
            Consensus::Agreed(_) | Consensus::Split => return ControlFlow::Break(()),
        }
        ControlFlow::Continue(())
    }

    /// The value every match agreed on, if they did.
    pub(super) fn agreed(self) -> Option<T> {
        match self {
            Consensus::Agreed(value) => Some(value),
            Consensus::Nothing | Consensus::Split => None,
        }
    }
}

/// The stricter of two `verify_server` settings: verifying beats following
/// `tls.verify_server` (`None`), which beats not verifying.
fn stricter(first: Option<bool>, second: Option<bool>) -> Option<bool> {
    if first == Some(true) || second == Some(true) {
        Some(true)
    } else if first.is_none() || second.is_none() {
        None
    } else {
        Some(false)
    }
}

impl DispatcherManager {
    /// Visit every group `group` names (all of them when `None`), stopping
    /// when `visit` breaks. Reads the map in place: no allocation.
    pub(super) fn visit_groups(
        &self,
        group: Option<&str>,
        mut visit: impl FnMut(&DispatcherGroup) -> ControlFlow<()>,
    ) -> ControlFlow<()> {
        match group {
            Some(name) => match self.groups.get(name) {
                Some(entry) => visit(entry.value()),
                None => ControlFlow::Continue(()),
            },
            None => {
                for entry in self.groups.iter() {
                    visit(entry.value())?;
                }
                ControlFlow::Continue(())
            }
        }
    }

    /// Visit every destination the next hop may belong to, with its group: on
    /// the hostname `host_port` first, then, when no hostname matches, on
    /// `address`. Only `group`'s destinations when it is known.
    pub(super) fn visit_next_hop(
        &self,
        group: Option<&str>,
        host_port: Option<&str>,
        address: Option<SocketAddr>,
        mut visit: impl FnMut(&DispatcherGroup, &Destination) -> ControlFlow<()>,
    ) {
        if let Some(host_port) = host_port.filter(|host_port| !host_port.is_empty()) {
            let mut matched = false;
            let flow = self.visit_groups(group, |candidate| {
                for destination in candidate.all_destinations() {
                    if destination.is_named_by(host_port) {
                        matched = true;
                        visit(candidate, destination)?;
                    }
                }
                ControlFlow::Continue(())
            });
            if matched || flow.is_break() {
                return;
            }
        }
        if let Some(address) = address {
            let _ = self.visit_groups(group, |candidate| {
                for destination in candidate.all_destinations() {
                    if destination.address() == address {
                        visit(candidate, destination)?;
                    }
                }
                ControlFlow::Continue(())
            });
        }
    }

    /// The server verification for a new TLS connection to the next hop
    /// `host_port` at `address`: the `verify_server` of the destination it
    /// belongs to (`None` follows `tls.verify_server`), only `group`'s when
    /// the leg's group is known.
    ///
    /// Several groups on one host with different settings, and a leg that
    /// names none: the strictest of them, so a host never loses verification
    /// because of which group a lookup met first.
    pub fn verify_server_via_group(
        &self,
        group: Option<&str>,
        host_port: &str,
        address: SocketAddr,
    ) -> Option<bool> {
        let mut strictest: Option<Option<bool>> = None;
        self.visit_next_hop(group, Some(host_port), Some(address), |_, destination| {
            let folded = match strictest {
                None => destination.verify_server,
                Some(seen) => stricter(seen, destination.verify_server),
            };
            strictest = Some(folded);
            if folded == Some(true) {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        });
        strictest.flatten()
    }

    /// The probe-maintained address and the transport of the gateway
    /// **hostname** destination the next hop `host_port` names, only `group`'s
    /// when the leg's group is known: what lets a call to a trunk named by
    /// FQDN skip DNS (see [`Self::cached_address_for`]).
    ///
    /// Several groups on one host that disagree on either, and a leg that names
    /// none: `None`, so the next hop resolves as any URI does (its
    /// `;transport=`, then SRV and DNS) rather than with one group's transport.
    pub fn cached_address_via_group(
        &self,
        group: Option<&str>,
        host_port: &str,
    ) -> Option<(SocketAddr, Transport)> {
        let mut consensus = Consensus::Nothing;
        self.visit_next_hop(group, Some(host_port), None, |_, destination| {
            consensus.note((destination.address(), destination.transport))
        });
        consensus.agreed()
    }
}
