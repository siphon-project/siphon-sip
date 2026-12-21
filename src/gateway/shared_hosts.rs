//! Hosts several gateway groups share with different settings, said once when
//! the groups are configured.
//!
//! A leg routed through one of the groups takes that group's settings. A leg
//! that names none cannot say which group it belongs to, so each lookup takes
//! its safe choice (see [`super::next_hop`]): the strictest `verify_server`, no
//! cached address, no group listener, session modification barred, and no
//! credentials. That is right, and it is also rarely what the operator meant,
//! so it is logged where the operator can act on it: once per shared host and
//! set of differences, when the configuration that creates it is loaded, never
//! per call.

use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use dashmap::DashMap;
use tracing::warn;

use super::{Destination, DispatcherGroup};
use crate::b2bua::session_modification::SessionModification;
use crate::transport::Transport;

/// What one group configures for one destination, as far as a request sent to
/// it is concerned.
#[derive(PartialEq)]
struct Settings<'a> {
    verify_server: Option<bool>,
    transport: Transport,
    listener: Option<SocketAddr>,
    session_modification: SessionModification,
    credentials: Option<&'a crate::auth::StoredCredentials>,
    registers: Option<&'a str>,
}

impl<'a> Settings<'a> {
    fn of(group: &DispatcherGroup, destination: &'a Destination) -> Self {
        Self {
            verify_server: destination.verify_server,
            transport: destination.transport,
            listener: group.listener,
            session_modification: group.session_modification,
            credentials: destination.credentials.as_deref(),
            registers: destination.registers.as_deref(),
        }
    }

    /// The names of the settings `self` and `other` differ on.
    fn differences(&self, other: &Self, into: &mut Vec<&'static str>) {
        let mut differ = |name: &'static str, differs: bool| {
            if differs && !into.contains(&name) {
                into.push(name);
            }
        };
        differ("verify_server", self.verify_server != other.verify_server);
        differ("transport", self.transport != other.transport);
        differ("listener", self.listener != other.listener);
        differ(
            "session_modification",
            self.session_modification != other.session_modification,
        );
        differ(
            "credentials",
            self.credentials != other.credentials || self.registers != other.registers,
        );
    }
}

/// The names a next hop matches `destination` by: its configured hostname, its
/// own `uri` when it has an outbound proxy, else its address.
fn match_keys(destination: &Destination) -> Vec<String> {
    let mut keys = Vec::new();
    if let Some(configured) = destination.address_str.as_deref() {
        keys.push(configured.to_ascii_lowercase());
    }
    if destination.proxy.is_some() {
        keys.push(destination.uri_host_port().to_ascii_lowercase());
    }
    if keys.is_empty() {
        keys.push(destination.address().to_string());
    }
    keys
}

/// A host several groups share, with the settings they differ on.
#[derive(Debug, PartialEq)]
pub(super) struct SharedHost {
    pub(super) host: String,
    pub(super) groups: Vec<String>,
    pub(super) settings: Vec<&'static str>,
}

/// Every host two or more groups share with different settings, in host order.
pub(super) fn shared_hosts(groups: &DashMap<String, Arc<DispatcherGroup>>) -> Vec<SharedHost> {
    let groups: Vec<Arc<DispatcherGroup>> = groups
        .iter()
        .map(|entry| Arc::clone(entry.value()))
        .collect();
    let mut by_host: BTreeMap<String, Vec<(&str, Settings<'_>)>> = BTreeMap::new();
    for group in &groups {
        for destination in group.all_destinations() {
            for key in match_keys(destination) {
                by_host
                    .entry(key)
                    .or_default()
                    .push((group.name.as_str(), Settings::of(group, destination)));
            }
        }
    }
    let mut shared = Vec::new();
    for (host, entries) in by_host {
        let mut names: Vec<String> = entries.iter().map(|(name, _)| name.to_string()).collect();
        names.sort();
        names.dedup();
        if names.len() < 2 {
            continue;
        }
        let mut settings = Vec::new();
        let (_, first) = &entries[0];
        for (_, other) in &entries[1..] {
            first.differences(other, &mut settings);
        }
        if !settings.is_empty() {
            shared.push(SharedHost {
                host,
                groups: names,
                settings,
            });
        }
    }
    shared
}

/// The shared hosts already warned about, so a reload or another group being
/// added does not say the same thing again.
#[derive(Default)]
pub(super) struct SharedHostWarnings {
    warned: Mutex<HashSet<String>>,
}

impl SharedHostWarnings {
    /// Warn about every host `groups` share with different settings that has
    /// not been warned about in this shape before.
    pub(super) fn check(&self, groups: &DashMap<String, Arc<DispatcherGroup>>) {
        let shared = shared_hosts(groups);
        if shared.is_empty() {
            return;
        }
        let mut warned = self
            .warned
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for SharedHost {
            host,
            groups,
            settings,
        } in shared
        {
            let groups = groups.join(",");
            let settings = settings.join(",");
            if warned.insert(format!("{host}|{groups}|{settings}")) {
                warn!(
                    %host,
                    %groups,
                    %settings,
                    "gateway groups share a host with different settings: a leg routed \
                     through one of them takes that group's, and a leg that names none \
                     takes the safe choice for each (the strictest verify_server, no \
                     cached address, no group listener, session modification barred, no \
                     credentials); route such legs through their gateway group"
                );
            }
        }
    }
}
