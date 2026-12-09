//! General-purpose destination dispatcher with health probing.
//!
//! Manages named groups of SIP destinations with configurable load-balancing
//! algorithms and per-group OPTIONS health probing.
//!
//! Python scripts use:
//! ```python
//! from siphon import dispatcher
//! gw = dispatcher.select("carriers")
//! if gw:
//!     request.relay(gw.uri)
//! ```

use std::collections::{HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use dashmap::DashMap;
use ipnet::IpNet;
use tracing::{debug, error, info, warn};

mod allow_methods;
mod inbound_limit;
#[cfg(test)]
mod inbound_limit_tests;
pub mod outbound_proxy;
pub mod source;
pub mod view;

pub use inbound_limit::InboundUsage;

use crate::sip::uri::SipUri;
use crate::transport::Transport;
use crate::uac::UacSender;

// ---------------------------------------------------------------------------
// Algorithm
// ---------------------------------------------------------------------------

/// Load-balancing algorithm for a dispatcher group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    /// Simple rotation through healthy destinations.
    RoundRobin,
    /// Weighted round-robin respecting the `weight` field.
    Weighted,
    /// Consistent hash on a caller-provided key (e.g. Call-ID for sticky sessions).
    Hash,
}

impl Algorithm {
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "round_robin" => Some(Self::RoundRobin),
            "weighted" => Some(Self::Weighted),
            "hash" | "call_id_hash" | "from_uri_hash" | "to_uri_hash" => Some(Self::Hash),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::RoundRobin => "round_robin",
            Self::Weighted => "weighted",
            Self::Hash => "hash",
        }
    }
}

// ---------------------------------------------------------------------------
// Destination
// ---------------------------------------------------------------------------

/// A single destination in a dispatcher group.
#[derive(Debug)]
pub struct Destination {
    /// SIP URI to route to (e.g. "sip:gw1.carrier.com:5060").
    pub uri: String,
    /// Original address string for DNS re-resolution (e.g. "gw1.carrier.com:5060").
    pub address_str: Option<String>,
    /// Resolved socket address for sending (updated on DNS re-resolution).
    address: std::sync::Mutex<SocketAddr>,
    /// Transport protocol.
    pub transport: Transport,
    /// Outbound proxy: requests go here, not to `uri`'s host (never resolved);
    /// `address`/`address_str` are then the proxy's ([`Destination::with_proxy`]).
    pub proxy: Option<crate::config::OutboundProxy>,
    /// Weight for weighted round-robin (higher = more traffic).
    pub weight: u32,
    /// Priority group (lower number = higher priority, for failover tiers).
    pub priority: u32,
    /// User-defined attributes (e.g. {"region": "us-east", "type": "pstn"}).
    pub attrs: HashMap<String, String>,
    /// Digest credentials this destination challenges with, used to answer a
    /// 401/407 on any B-leg sent to it. `None` for a gateway that does not
    /// authenticate. Never rendered by `Debug` — the secret redacts itself.
    pub credentials: Option<Arc<crate::auth::StoredCredentials>>,
    /// AoR of an outbound registration this destination belongs to, linking one
    /// trunk's registration and its egress.
    pub registers: Option<String>,
    /// Keep this destination out of [`DispatcherGroup::select`] while the
    /// registration named by `registers` is not registered.
    pub require_registration: bool,
    /// Server verification on a new outbound TLS connection to this
    /// destination (`verify_server` on the destination, else on its group):
    /// `Some(true)` verifies, `Some(false)` does not, `None` follows
    /// `tls.verify_server`.
    pub verify_server: Option<bool>,
    /// Whether this destination is currently healthy.
    healthy: AtomicBool,
    /// Consecutive failure count.
    failures: AtomicU32,
    /// Cooldown deadline. When set and not yet elapsed, the health prober must
    /// not flip this destination back to healthy — used to honor a `503`
    /// `Retry-After` (RFC 3261 §20.33, a peer steering traffic to another
    /// site): a peer that answered "come back in N seconds" stays out of
    /// selection for at least that long even if a later probe succeeds.
    down_until: std::sync::Mutex<Option<Instant>>,
}

impl Destination {
    pub fn new(
        uri: String,
        address: SocketAddr,
        transport: Transport,
        weight: u32,
        priority: u32,
    ) -> Self {
        Self {
            uri,
            address_str: None,
            address: std::sync::Mutex::new(address),
            transport,
            proxy: None,
            weight,
            priority,
            attrs: HashMap::new(),
            credentials: None,
            registers: None,
            require_registration: false,
            verify_server: None,
            healthy: AtomicBool::new(true),
            failures: AtomicU32::new(0),
            down_until: std::sync::Mutex::new(None),
        }
    }

    /// Attach the digest credentials this destination challenges with.
    pub fn with_credentials(mut self, credentials: crate::auth::StoredCredentials) -> Self {
        self.credentials = Some(Arc::new(credentials));
        self
    }

    /// Set this destination's own server verification setting.
    pub fn with_verify_server(mut self, verify_server: Option<bool>) -> Self {
        self.verify_server = verify_server;
        self
    }

    /// Link this destination to an outbound registration.
    pub fn with_registration(mut self, aor: String, require: bool) -> Self {
        self.registers = Some(aor);
        self.require_registration = require;
        self
    }

    /// Whether this destination may be selected right now.
    ///
    /// Health, plus the registration gate: a destination that only accepts
    /// calls from a registered peer is worth skipping while its registration is
    /// down, because dialling it would just earn a rejection. Only consulted
    /// when `require_registration` is set, so the ordinary path does not look
    /// anything up.
    fn is_selectable(&self) -> bool {
        if !self.is_healthy() {
            return false;
        }
        if !self.require_registration {
            return true;
        }
        let Some(ref aor) = self.registers else {
            return true;
        };
        crate::registrant::registered(aor)
    }

    /// Get the current resolved address.
    pub fn address(&self) -> SocketAddr {
        *self
            .address
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Update the resolved address (after DNS re-resolution).
    pub fn set_address(&self, address: SocketAddr) {
        *self
            .address
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = address;
    }

    pub fn with_address_str(mut self, address_str: String) -> Self {
        self.address_str = Some(address_str);
        self
    }

    pub fn with_attrs(mut self, attrs: HashMap<String, String>) -> Self {
        self.attrs = attrs;
        self
    }

    pub fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Relaxed)
    }

    /// Consecutive health-probe failures since the last success (0 when passing).
    /// Reset to 0 by `record_success` / `mark_up`. Surfaced by the admin API as
    /// the "checks missed" count so operators can see a destination degrading
    /// before it crosses `failure_threshold` and is marked down.
    pub fn consecutive_failures(&self) -> u32 {
        self.failures.load(Ordering::Relaxed)
    }

    pub fn mark_up(&self) {
        self.healthy.store(true, Ordering::Relaxed);
        self.failures.store(0, Ordering::Relaxed);
        // Explicit operator override clears any Retry-After cooldown.
        *self
            .down_until
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    }

    pub fn mark_down(&self) {
        self.healthy.store(false, Ordering::Relaxed);
    }

    /// Mark down and hold down until at least `until`.
    ///
    /// Sets `healthy=false` (so `select()` skips it immediately) and arms the
    /// cooldown so the prober will not auto-recover it before `until`. Honors a
    /// `503` `Retry-After`. A later, longer cooldown extends the window; a
    /// shorter one never shrinks a still-pending one.
    pub fn mark_down_until(&self, until: Instant) {
        self.healthy.store(false, Ordering::Relaxed);
        let mut guard = self
            .down_until
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = Some(match *guard {
            Some(existing) if existing > until => existing,
            _ => until,
        });
    }

    /// Whether a `Retry-After` cooldown is still in effect.
    ///
    /// Side effect: clears an elapsed deadline so it is only paid once. Called
    /// off the hot path (only the prober), so the `Mutex` is fine — selection
    /// stays a lock-free atomic load via `is_healthy()`, which reads `false`
    /// for the whole cooldown because `mark_down_until` cleared the flag and
    /// only a gated `record_success` (or a manual `mark_up`) can set it again.
    pub fn in_cooldown(&self) -> bool {
        let mut guard = self
            .down_until
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match *guard {
            Some(until) if Instant::now() < until => true,
            Some(_) => {
                *guard = None;
                false
            }
            None => false,
        }
    }

    fn record_failure(&self) -> u32 {
        self.failures.fetch_add(1, Ordering::Relaxed) + 1
    }

    fn record_success(&self) {
        self.failures.store(0, Ordering::Relaxed);
        self.healthy.store(true, Ordering::Relaxed);
    }

    /// Check if this destination matches all the given attr filters.
    pub fn matches_attrs(&self, filters: &HashMap<String, String>) -> bool {
        filters
            .iter()
            .all(|(key, value)| self.attrs.get(key).is_some_and(|v| v == value))
    }
}

// ---------------------------------------------------------------------------
// Probe config (per-group)
// ---------------------------------------------------------------------------

/// Per-group health probe configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeConfig {
    pub enabled: bool,
    pub interval: Duration,
    pub failure_threshold: u32,
    /// User part for the From URI in OPTIONS probes (default: "siphon").
    pub from_user: Option<String>,
    /// Host part for the From URI in OPTIONS probes (default: local IP).
    pub from_domain: Option<String>,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval: Duration::from_secs(30),
            failure_threshold: 3,
            from_user: None,
            from_domain: None,
        }
    }
}

impl From<&crate::config::GatewayProbeConfig> for ProbeConfig {
    /// A `gateway.groups[].probe` block as the prober takes it.
    fn from(config: &crate::config::GatewayProbeConfig) -> Self {
        Self {
            enabled: config.enabled,
            interval: Duration::from_secs(u64::from(config.interval_secs)),
            failure_threshold: config.failure_threshold,
            from_user: config.from_user.clone(),
            from_domain: config.from_domain.clone(),
        }
    }
}

// ---------------------------------------------------------------------------
// DispatcherGroup
// ---------------------------------------------------------------------------

/// A named group of destinations with its own algorithm and probe config.
pub struct DispatcherGroup {
    /// Group name (e.g. "carriers", "sbc-pool").
    pub name: String,
    /// Load-balancing algorithm.
    pub algorithm: Algorithm,
    /// Health probe configuration.
    pub probe_config: ProbeConfig,
    /// `gateway.groups[].probe_listener`: the listener the probes leave from
    /// and advertise. `None` = the default egress and the transport's identity.
    pub probe_listener: Option<std::net::SocketAddr>,
    /// Destinations in this group.
    destinations: Vec<Arc<Destination>>,
    /// Round-robin counter per priority level.
    counters: DashMap<u32, AtomicU32>,
    /// Lock-free cache of every resolved source IP across all destinations.
    ///
    /// Read on the request hot path by `contains_source` (the backing store
    /// for `request.from_gateway` / `call.from_gateway`); rebuilt off the
    /// hot path by `refresh_member_ips` (startup + each probe cycle). The
    /// `ArcSwap` gives an atomic swap with no empty window during refresh.
    member_ips: ArcSwap<HashSet<IpAddr>>,
    /// Static source CIDR ranges (from `gateway.groups[].source_networks`) whose
    /// senders also count as members, checked by `contains_source` on top of
    /// `member_ips`. For a peer that sources SIP from a whole published subnet
    /// rather than only the IPs its FQDNs resolve to, so membership is stable
    /// regardless of DNS. Configured once at startup — not refreshed.
    source_networks: Vec<IpNet>,
    /// SIP response codes from a carrier in this group that trigger LCR failover
    /// to the next carrier (`gateway.groups[].reroute_causes`). Empty = the LCR
    /// path uses the global `lcr.reroute_causes` for this group's carriers.
    reroute_causes: Vec<u16>,
    /// Who created this group, so a `gateway.backend` source reconcile only
    /// ever replaces or removes groups it created itself. Without it, the first
    /// pass would delete every group from `gateway.groups` and every one a
    /// script added with `gateway.add_group()`.
    pub origin: GroupOrigin,
    /// `gateway.groups[].inbound_limit`, as configured. `None` = no limit.
    inbound_limits: Option<crate::admission::InboundLimits>,
    /// The counters that limit is enforced against, bound when the group is
    /// registered — see [`inbound_limit`]. They belong to the group's name, not
    /// to this object, so a refresh that rebuilds the group keeps the count.
    inbound_state: Option<Arc<crate::admission::LimitState>>,
    /// `gateway.groups[].allow_methods` as an `Allow` value. `None` = every
    /// method siphon implements — see [`allow_methods`].
    allow_methods: Option<Arc<str>>,
}

/// Who created a [`DispatcherGroup`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupOrigin {
    /// The `gateway.groups` list in `siphon.yaml`.
    Yaml,
    /// `gateway.add_group()` from a script.
    Script,
    /// A `gateway.backend: database` / `http` source.
    Source,
}

impl DispatcherGroup {
    pub fn new(name: String, algorithm: Algorithm, destinations: Vec<Destination>) -> Self {
        let destinations: Vec<Arc<Destination>> = destinations.into_iter().map(Arc::new).collect();
        let group = Self {
            name,
            algorithm,
            probe_config: ProbeConfig::default(),
            probe_listener: None,
            destinations,
            counters: DashMap::new(),
            member_ips: ArcSwap::from_pointee(HashSet::new()),
            source_networks: Vec::new(),
            reroute_causes: Vec::new(),
            origin: GroupOrigin::Script,
            inbound_limits: None,
            inbound_state: None,
            allow_methods: None,
        };
        // Startup resolution — sync context, `to_socket_addrs` is fine here.
        group.refresh_member_ips();
        group
    }

    /// Build from destinations that already exist, keeping their health.
    ///
    /// What a source reconcile uses: a destination whose identity has not
    /// changed carries over as the same `Arc`, so its healthy/failure/cooldown
    /// state survives the refresh. Rebuilding them instead would mark every
    /// dead carrier healthy again on every poll.
    pub fn from_existing(
        name: String,
        algorithm: Algorithm,
        destinations: Vec<Arc<Destination>>,
    ) -> Self {
        let group = Self {
            name,
            algorithm,
            probe_config: ProbeConfig::default(),
            probe_listener: None,
            destinations,
            counters: DashMap::new(),
            member_ips: ArcSwap::from_pointee(HashSet::new()),
            source_networks: Vec::new(),
            reroute_causes: Vec::new(),
            origin: GroupOrigin::Script,
            inbound_limits: None,
            inbound_state: None,
            allow_methods: None,
        };
        group.refresh_member_ips();
        group
    }

    /// Record that this group came from `siphon.yaml`.
    pub fn from_yaml(mut self) -> Self {
        self.origin = GroupOrigin::Yaml;
        self
    }

    /// Record that this group came from a `gateway.backend` source.
    pub fn from_source(mut self) -> Self {
        self.origin = GroupOrigin::Source;
        self
    }

    pub fn with_probe_config(mut self, config: ProbeConfig) -> Self {
        self.probe_config = config;
        self
    }

    /// Set the listener the group's probes leave from and advertise.
    pub fn with_probe_listener(mut self, listener: Option<std::net::SocketAddr>) -> Self {
        self.probe_listener = listener;
        self
    }

    /// Set the per-group LCR reroute-cause overrides.
    pub fn with_reroute_causes(mut self, causes: Vec<u16>) -> Self {
        self.reroute_causes = causes;
        self
    }

    /// Limit the calls arriving from the sources this group admits
    /// (`gateway.groups[].inbound_limit`). Takes effect when the group is
    /// registered with a [`DispatcherManager`].
    pub fn with_inbound_limits(mut self, limits: Option<crate::admission::InboundLimits>) -> Self {
        self.inbound_limits = limits.filter(crate::admission::InboundLimits::is_limited);
        self
    }

    /// The inbound limit this group was configured with, if any.
    pub fn inbound_limits(&self) -> Option<crate::admission::InboundLimits> {
        self.inbound_limits
    }

    /// Calls currently up from this group's sources. `None` when the group has
    /// no inbound limit, and so keeps no count.
    pub fn inbound_calls_active(&self) -> Option<u32> {
        self.inbound_state.as_ref().map(|state| state.active())
    }

    /// The per-group LCR reroute-cause overrides (empty = use the global set).
    pub fn reroute_causes(&self) -> &[u16] {
        &self.reroute_causes
    }

    /// Set the static source CIDR ranges that also count as group members for
    /// `contains_source` (`request.from_gateway` / `call.from_gateway`).
    pub fn with_source_networks(mut self, networks: Vec<IpNet>) -> Self {
        self.source_networks = networks;
        self
    }

    /// Select a destination using the group's algorithm.
    ///
    /// `key` is used by hash-based algorithms (e.g. Call-ID). Ignored for round-robin.
    /// `attr_filter` narrows candidates to those matching all given attrs.
    pub fn select(
        &self,
        key: Option<&str>,
        attr_filter: Option<&HashMap<String, String>>,
    ) -> Option<Arc<Destination>> {
        // Collect unique priority levels, sorted ascending (lowest = highest priority)
        let mut priorities: Vec<u32> = self.destinations.iter().map(|d| d.priority).collect();
        priorities.sort_unstable();
        priorities.dedup();

        for priority in priorities {
            let candidates: Vec<&Arc<Destination>> = self
                .destinations
                .iter()
                .filter(|d| {
                    d.priority == priority
                        && d.is_selectable()
                        && attr_filter.is_none_or(|f| d.matches_attrs(f))
                })
                .collect();

            if candidates.is_empty() {
                continue;
            }

            return Some(match self.algorithm {
                Algorithm::RoundRobin => self.select_round_robin(&candidates, priority),
                Algorithm::Weighted => self.select_weighted(&candidates, priority),
                Algorithm::Hash => self.select_hash(&candidates, key),
            });
        }

        None
    }

    /// Simple round-robin (ignoring weights).
    fn select_round_robin(
        &self,
        candidates: &[&Arc<Destination>],
        priority: u32,
    ) -> Arc<Destination> {
        let counter = self
            .counters
            .entry(priority)
            .or_insert_with(|| AtomicU32::new(0));
        let index = counter.value().fetch_add(1, Ordering::Relaxed) as usize % candidates.len();
        Arc::clone(candidates[index])
    }

    /// Weighted round-robin.
    fn select_weighted(&self, candidates: &[&Arc<Destination>], priority: u32) -> Arc<Destination> {
        let total_weight: u32 = candidates.iter().map(|d| d.weight).sum();
        if total_weight == 0 {
            return Arc::clone(candidates[0]);
        }

        let counter = self
            .counters
            .entry(priority)
            .or_insert_with(|| AtomicU32::new(0));
        let index = counter.value().fetch_add(1, Ordering::Relaxed) % total_weight;

        let mut cumulative = 0u32;
        for dest in candidates {
            cumulative += dest.weight;
            if index < cumulative {
                return Arc::clone(dest);
            }
        }

        Arc::clone(candidates[0])
    }

    /// Hash-based selection for sticky sessions.
    fn select_hash(&self, candidates: &[&Arc<Destination>], key: Option<&str>) -> Arc<Destination> {
        let hash_value = match key {
            Some(k) => {
                let mut hasher = DefaultHasher::new();
                k.hash(&mut hasher);
                hasher.finish()
            }
            None => 0,
        };
        let index = (hash_value as usize) % candidates.len();
        Arc::clone(candidates[index])
    }

    /// Get all destinations with their current status.
    pub fn status(&self) -> Vec<(String, bool)> {
        self.destinations
            .iter()
            .map(|d| (d.uri.clone(), d.is_healthy()))
            .collect()
    }

    /// List all destinations (for Python API).
    pub fn list_destinations(&self) -> Vec<Arc<Destination>> {
        self.destinations.iter().map(Arc::clone).collect()
    }

    /// Find a destination by URI and mark it down.
    pub fn mark_down(&self, uri: &str) -> bool {
        if let Some(dest) = self.destinations.iter().find(|d| d.uri == uri) {
            dest.mark_down();
            true
        } else {
            false
        }
    }

    /// Find a destination by URI and mark it up.
    pub fn mark_up(&self, uri: &str) -> bool {
        if let Some(dest) = self.destinations.iter().find(|d| d.uri == uri) {
            dest.mark_up();
            true
        } else {
            false
        }
    }

    /// Return all destinations (for health probing).
    pub fn all_destinations(&self) -> &[Arc<Destination>] {
        &self.destinations
    }

    /// Rebuild the cached set of member source IPs.
    ///
    /// For every destination: if `address_str` is set, resolve it and insert
    /// each resolved candidate IP (so every address of a round-robin
    /// hostname matches, not just the
    /// currently-selected address). The currently-resolved `address().ip()`
    /// is ALWAYS also inserted as a floor — this covers static-IP
    /// destinations and survives a transient resolver hiccup. The new set is
    /// swapped in atomically, so readers never observe an empty window.
    ///
    /// Uses blocking `to_socket_addrs`, so it must never run on the request
    /// hot path — it is called once at construction (startup) and once per
    /// probe cycle. Groups with probing disabled get only the startup
    /// refresh, so a DNS change on such a group is not picked up until
    /// restart; static-IP and probed groups are always correct.
    pub fn refresh_member_ips(&self) {
        let mut set: HashSet<IpAddr> = HashSet::new();
        for dest in &self.destinations {
            if let Some(ref address_str) = dest.address_str {
                if let Ok(addrs) = crate::script::waits::resolve_socket_addrs(address_str) {
                    for addr in addrs {
                        set.insert(addr.ip());
                    }
                }
            }
            // Floor: the currently-resolved address always counts as a member.
            set.insert(dest.address().ip());
        }
        self.member_ips.store(Arc::new(set));
    }

    /// True when `ip` is a member of this group — either in the cached
    /// resolved-address set (the destinations' current DNS) or inside one of the
    /// configured static `source_networks` CIDR ranges.
    ///
    /// Matches on IP only (source port is ignored — gateways answer from
    /// varied ports). Reads the lock-free cache and a small static CIDR list;
    /// never resolves DNS.
    pub fn contains_source(&self, ip: IpAddr) -> bool {
        self.member_ips.load().contains(&ip)
            || self
                .source_networks
                .iter()
                .any(|network| network.contains(&ip))
    }

    /// Every source this group admits, as CIDR ranges: each currently resolved
    /// destination address as a host prefix, plus the static `source_networks`.
    ///
    /// The two inputs [`Self::contains_source`] answers from, so the kernel
    /// allow set admits exactly what `request.from_gateway` calls a member and
    /// the two can never disagree. Reading `member_ips` rather than
    /// [`Destination::address`] is what makes a carrier behind several A
    /// records work: the probe cycle keeps every resolved address in there,
    /// not only the one currently selected.
    pub fn admitted_sources(&self) -> Vec<IpNet> {
        let members = self.member_ips.load();
        let mut sources = Vec::with_capacity(members.len() + self.source_networks.len());
        for ip in members.iter() {
            let host_prefix = if ip.is_ipv4() { 32 } else { 128 };
            if let Ok(network) = IpNet::new(*ip, host_prefix) {
                sources.push(network);
            }
        }
        sources.extend_from_slice(&self.source_networks);
        sources
    }

    /// True when this group's health probing is disabled, so nothing re-resolves
    /// its destinations after start-up.
    pub fn probing_disabled(&self) -> bool {
        !self.probe_config.enabled
    }
}

/// Parse a `source_networks` entry into an [`IpNet`].
///
/// Accepts either a CIDR (`"203.0.113.0/24"`) or a bare IP address
/// (`"203.0.113.7"`), which is treated as a host route (`/32` for IPv4, `/128`
/// for IPv6). Returns `None` for anything that is neither, so the caller can
/// warn and skip a malformed entry rather than fail startup.
pub fn parse_source_network(spec: &str) -> Option<IpNet> {
    if let Ok(network) = spec.parse::<IpNet>() {
        return Some(network);
    }
    let ip = spec.parse::<IpAddr>().ok()?;
    let host_prefix = if ip.is_ipv4() { 32 } else { 128 };
    IpNet::new(ip, host_prefix).ok()
}

// ---------------------------------------------------------------------------
// DispatcherManager
// ---------------------------------------------------------------------------

/// Manager for multiple dispatcher groups.
pub struct DispatcherManager {
    groups: Arc<DashMap<String, Arc<DispatcherGroup>>>,
    /// Every source any group admits, merged into one lock-free snapshot and
    /// republished whenever membership changes — see [`view`].
    view: Arc<view::GatewayView>,
    /// One health-prober task per group, so a group added or removed at run time
    /// starts and stops probing with it.
    ///
    /// Probing used to be a single sweep over the groups present at start-up,
    /// which left two holes: a group added later (`gateway.add_group()`) was
    /// never probed and so stayed healthy for ever, and a removed or replaced
    /// one left its task looping against a group the dispatcher no longer held.
    probers: DashMap<String, tokio::task::AbortHandle>,
    /// Set once the transport layer is up. Groups configured before that start
    /// probing when it arrives, and the stored runtime handle lets a prober be
    /// spawned from a thread that is not itself on the runtime — the Python
    /// executor calling `gateway.add_group()`, for one.
    prober_runtime: std::sync::OnceLock<ProberRuntime>,
    /// Inbound call limits of the groups that have one.
    inbound: inbound_limit::InboundLimitRegistry,
    /// `Allow` sets of the groups that narrow it.
    allow: allow_methods::AllowMethodsRegistry,
}

/// What [`spawn_health_probers`] installs so later groups can start probing.
struct ProberRuntime {
    uac_sender: Arc<UacSender>,
    runtime: tokio::runtime::Handle,
}

impl DispatcherManager {
    pub fn new() -> Self {
        Self {
            groups: Arc::new(DashMap::new()),
            view: Arc::new(view::GatewayView::new()),
            probers: DashMap::new(),
            prober_runtime: std::sync::OnceLock::new(),
            inbound: inbound_limit::InboundLimitRegistry::new(),
            allow: allow_methods::AllowMethodsRegistry::new(),
        }
    }

    /// Add a group, or replace the one already registered under its name, and
    /// (re)start its health prober.
    pub fn add_group(&self, mut group: DispatcherGroup) {
        let name = group.name.clone();
        // A group replacing one of the same name takes over its counters, so
        // the calls already up still count against the new limit.
        group.inbound_state = self.inbound.bind(&name, group.inbound_limits);
        let group = Arc::new(group);
        self.allow.register(&name);
        self.groups.insert(name.clone(), Arc::clone(&group));
        self.inbound.rebuild(&self.groups);
        self.allow.rebuild(&self.groups);
        self.republish_view();
        self.start_prober(name, &group);
    }

    pub fn get_group(&self, name: &str) -> Option<Arc<DispatcherGroup>> {
        self.groups.get(name).map(|entry| Arc::clone(entry.value()))
    }

    /// Remove a group by name, stopping its health prober.
    pub fn remove_group(&self, name: &str) -> bool {
        self.stop_prober(name);
        let removed = self.groups.remove(name).is_some();
        if removed {
            self.inbound.forget(name);
            self.inbound.rebuild(&self.groups);
            self.allow.forget(name);
            self.allow.rebuild(&self.groups);
            self.republish_view();
        }
        removed
    }

    /// The inbound limit of every group that admits `source` and has one.
    ///
    /// Read for every inbound INVITE: lock-free, and one atomic load when no
    /// group has a limit. A source two limited groups admit is returned for
    /// both, and counted against both.
    pub fn inbound_limits_admitting(&self, source: IpAddr) -> Vec<crate::admission::GroupLimit> {
        self.inbound.admitting(source)
    }

    /// The `Allow` value siphon advertises to `peer`: the
    /// `gateway.groups[].allow_methods` of the first-configured group that
    /// admits it and has one, or `None` for every method siphon implements.
    ///
    /// Read on the response and request paths: lock-free, no DNS, and one
    /// atomic load when no group narrows `Allow`.
    pub fn allow_methods_for_peer(&self, peer: IpAddr) -> Option<Arc<str>> {
        self.allow.for_peer(peer)
    }

    /// Whether any group narrows `Allow`, so a caller can skip finding the
    /// peer's address when none does.
    pub fn narrows_allow(&self) -> bool {
        self.allow.any()
    }

    /// Limits and calls up, per limited group, ordered by name.
    pub fn inbound_usage(&self) -> Vec<InboundUsage> {
        self.inbound.usage()
    }

    /// The published gateway view: every source any group admits, whichever
    /// created the group. What `security.trust_gateways` consults.
    pub fn gateway_view(&self) -> Arc<view::GatewayView> {
        Arc::clone(&self.view)
    }

    /// Rebuild the gateway view from the live groups. Returns whether it
    /// changed.
    fn republish_view(&self) -> bool {
        self.membership().republish()
    }

    fn membership(&self) -> Membership {
        Membership {
            groups: Arc::clone(&self.groups),
            view: Arc::clone(&self.view),
        }
    }

    /// Names of the groups a `gateway.backend` source created.
    ///
    /// The live half of its reconcile. Excludes YAML and script groups, so a
    /// reconcile can neither replace nor remove one.
    pub fn source_group_names(&self) -> Vec<String> {
        self.groups
            .iter()
            .filter(|entry| entry.value().origin == GroupOrigin::Source)
            .map(|entry| entry.key().clone())
            .collect()
    }

    /// Whether a group name is held by something other than a source.
    pub fn is_foreign_to_source(&self, name: &str) -> bool {
        self.groups
            .get(name)
            .is_some_and(|group| group.origin != GroupOrigin::Source)
    }

    /// The destinations of a named group, for a reconcile that wants to carry
    /// the unchanged ones over rather than rebuild them.
    pub fn destinations_of(&self, name: &str) -> Vec<Arc<Destination>> {
        self.groups
            .get(name)
            .map(|group| group.all_destinations().to_vec())
            .unwrap_or_default()
    }

    /// (Re)start the prober for one group.
    ///
    /// Aborts whatever was registered under `name` first, so this is safe on a
    /// replace: a prober task owns an `Arc` of the group it was spawned for, so
    /// leaving the old one running would keep probing destinations that are no
    /// longer in the dispatcher and writing health onto a group nothing reads.
    fn start_prober(&self, name: String, group: &Arc<DispatcherGroup>) {
        self.stop_prober(&name);
        if !group.probe_config.enabled {
            return;
        }
        // `tokio::time::interval` panics on a zero period, which would kill the
        // prober task and leave the group looking probed. Config load and the
        // source row check both refuse 0; this catches a `ProbeConfig` built
        // any other way, loudly, rather than spawning a task that dies.
        if group.probe_config.interval.is_zero() {
            error!(
                group = %name,
                "dispatcher health prober NOT started: probe interval is 0 — this group is \
                 not being health-checked"
            );
            return;
        }
        let Some(prober_runtime) = self.prober_runtime.get() else {
            // The transport layer is not up yet, so there is nothing to send
            // OPTIONS with. `spawn_health_probers` starts this group's prober.
            return;
        };
        let handle = spawn_prober(
            Arc::clone(group),
            Arc::clone(&prober_runtime.uac_sender),
            self.membership(),
            &prober_runtime.runtime,
        );
        self.probers.insert(name, handle);
    }

    /// Abort the prober registered under `name`, if any.
    fn stop_prober(&self, name: &str) {
        if let Some((_, handle)) = self.probers.remove(name) {
            handle.abort();
            debug!(group = %name, "dispatcher health prober stopped");
        }
    }

    /// Number of live prober tasks. Test-only: the lifecycle is the thing worth
    /// asserting, and it is otherwise invisible from outside the module.
    #[cfg(test)]
    pub(crate) fn prober_count(&self) -> usize {
        self.probers.len()
    }

    /// The abort handle of a named group's prober. Test-only, so a test can
    /// prove the task was *aborted* rather than merely dropped from the map.
    #[cfg(test)]
    pub(crate) fn prober_handle(&self, name: &str) -> Option<tokio::task::AbortHandle> {
        self.probers.get(name).map(|entry| entry.value().clone())
    }

    /// List all group names.
    pub fn group_names(&self) -> Vec<String> {
        self.groups.iter().map(|e| e.key().clone()).collect()
    }

    /// Every source any group admits — the input to the kernel gateway allow
    /// set (see [`crate::firewall::gateways`]). Ranges may overlap or repeat
    /// across groups; the publisher normalises.
    pub fn admitted_sources(&self) -> Vec<IpNet> {
        admitted_by_group(&self.groups)
            .into_iter()
            .map(|range| range.network)
            .collect()
    }

    /// Re-resolve the member addresses of groups whose probing is disabled.
    ///
    /// A probed group is re-resolved every probe cycle; one with
    /// `probe.enabled: false` was only ever resolved at start-up, so a change
    /// of A record on it was invisible until a restart — to routing, to
    /// `request.from_gateway`, and to the kernel allow set alike. The allow-set
    /// publisher calls this on its floor tick, which is the only periodic pass
    /// those groups get.
    ///
    /// Blocking (`to_socket_addrs`), exactly like [`DispatcherGroup::refresh_member_ips`]:
    /// never call it from the request hot path.
    pub fn refresh_member_ips_for_unprobed(&self) {
        // Resolve with the map let go: iterating holds every shard's read
        // guard, and `gateway.add_group` / `remove_group` take them for write
        // from attached script threads, which must not wait on DNS.
        let unprobed: Vec<Arc<DispatcherGroup>> = self
            .groups
            .iter()
            .filter(|entry| entry.value().probing_disabled())
            .map(|entry| Arc::clone(entry.value()))
            .collect();
        for group in unprobed {
            group.refresh_member_ips();
        }
        self.republish_view();
    }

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
    pub fn cached_address_for(&self, host_port: &str) -> Option<(SocketAddr, Transport)> {
        self.hostname_destination_for(host_port)
            .map(|(_, destination)| (destination.address(), destination.transport))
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

    /// The `verify_server` setting of the gateway destination a next hop
    /// belongs to, matched the way an outbound leg finds its credentials: on
    /// the configured hostname first (`host_port` as
    /// [`extract_address_from_uri`] normalises it), then on the resolved
    /// address, which is how a destination configured as a bare `IP:port` is
    /// found. `None` when no destination matches or it sets nothing.
    pub fn verify_server_for(&self, host_port: &str, address: SocketAddr) -> Option<bool> {
        self.hostname_destination_for(host_port)
            .or_else(|| self.destination_for_address(address))
            .and_then(|(_, destination)| destination.verify_server)
    }

    /// Select a destination from a named group.
    pub fn select(
        &self,
        group_name: &str,
        key: Option<&str>,
        attr_filter: Option<&HashMap<String, String>>,
    ) -> Option<Arc<Destination>> {
        self.get_group(group_name)
            .and_then(|group| group.select(key, attr_filter))
    }

    /// The per-group LCR reroute-cause overrides for a named group (empty when
    /// the group is unknown or has no override — the caller then uses the global
    /// `lcr.reroute_causes`).
    pub fn group_reroute_causes(&self, group_name: &str) -> Vec<u16> {
        self.get_group(group_name)
            .map(|group| group.reroute_causes().to_vec())
            .unwrap_or_default()
    }

    /// True when `ip` is a resolved member of the named group.
    ///
    /// Backs `request.from_gateway` / `call.from_gateway` — a routing-direction
    /// / trust predicate (the siphon equivalent of Kamailio `ds_is_from_list()`
    /// / OpenSIPS `ds_is_in_list()`). Returns `false` when the group does not
    /// exist, so callers can stay infallible.
    pub fn source_in_group(&self, group_name: &str, ip: IpAddr) -> bool {
        self.get_group(group_name)
            .map(|group| group.contains_source(ip))
            .unwrap_or(false)
    }
}

impl Default for DispatcherManager {
    fn default() -> Self {
        Self::new()
    }
}

/// What rebuilds the gateway view: the live groups and the view they feed.
/// Cloned into each prober, which re-resolves a group without going through
/// the manager.
#[derive(Clone)]
struct Membership {
    groups: Arc<DashMap<String, Arc<DispatcherGroup>>>,
    view: Arc<view::GatewayView>,
}

impl Membership {
    fn republish(&self) -> bool {
        self.view.publish(|| admitted_by_group(&self.groups))
    }
}

/// Every source every group admits, with the group admitting it — the single
/// definition of "who is a gateway" ([`DispatcherGroup::admitted_sources`]),
/// taken across all groups whoever created them.
fn admitted_by_group(groups: &DashMap<String, Arc<DispatcherGroup>>) -> Vec<view::AdmittedRange> {
    let mut sources = Vec::new();
    for entry in groups.iter() {
        let group: Arc<str> = Arc::from(entry.key().as_str());
        for network in entry.value().admitted_sources() {
            sources.push(view::AdmittedRange {
                network,
                group: Arc::clone(&group),
            });
        }
    }
    sources
}

// ---------------------------------------------------------------------------
// Health probing
// ---------------------------------------------------------------------------

/// Install the UAC that health probers send OPTIONS with, and start a prober for
/// every group already configured.
///
/// Called once, when the transport layer is up. Groups added after this point
/// get their prober from [`DispatcherManager::add_group`] instead, so a group
/// created at run time is probed like a configured one.
pub fn spawn_health_probers(manager: Arc<DispatcherManager>, uac_sender: Arc<UacSender>) {
    let prober_runtime = ProberRuntime {
        uac_sender,
        runtime: tokio::runtime::Handle::current(),
    };
    if manager.prober_runtime.set(prober_runtime).is_err() {
        warn!("dispatcher health probers are already running; ignoring a second start");
        return;
    }

    for entry in manager.groups.iter() {
        manager.start_prober(entry.key().clone(), entry.value());
    }
}

/// Spawn one group's probe loop, returning the handle that stops it.
///
/// Each group gets its own task with its own interval and threshold.
fn spawn_prober(
    group: Arc<DispatcherGroup>,
    uac_sender: Arc<UacSender>,
    membership: Membership,
    runtime: &tokio::runtime::Handle,
) -> tokio::task::AbortHandle {
    let interval = group.probe_config.interval;
    let threshold = group.probe_config.failure_threshold;
    let from_user = group.probe_config.from_user.clone();
    let from_domain = group.probe_config.from_domain.clone();
    let listener = group.probe_listener;

    info!(
        group = %group.name,
        interval_secs = interval.as_secs(),
        threshold = threshold,
        "dispatcher health prober started"
    );

    runtime
        .spawn(async move {
            let mut tick = tokio::time::interval(interval);
            loop {
                tick.tick().await;
                probe_group(
                    &group,
                    &uac_sender,
                    &membership,
                    threshold,
                    ProbeIdentity {
                        from_user: from_user.as_deref(),
                        from_domain: from_domain.as_deref(),
                        listener,
                    },
                )
                .await;
            }
        })
        .abort_handle()
}

/// Who a probe says it is: the From user and domain, and the listener it
/// leaves from and advertises (`probe_listener`).
#[derive(Clone, Copy)]
struct ProbeIdentity<'a> {
    from_user: Option<&'a str>,
    from_domain: Option<&'a str>,
    listener: Option<std::net::SocketAddr>,
}

async fn probe_group(
    group: &Arc<DispatcherGroup>,
    uac_sender: &UacSender,
    membership: &Membership,
    failure_threshold: u32,
    identity: ProbeIdentity<'_>,
) {
    // Refresh the cached member-IP set so `from_gateway` tracks DNS changes on
    // the probe interval. `refresh_member_ips` does blocking DNS, so run it off
    // the tokio worker; the request hot path only ever reads the cached set.
    // The gateway view is rebuilt in the same blocking hop, so a re-resolved
    // carrier is trusted (security.trust_gateways) in the cycle that found it.
    let group_for_refresh = Arc::clone(group);
    let membership = membership.clone();
    if let Err(error) = tokio::task::spawn_blocking(move || {
        group_for_refresh.refresh_member_ips();
        membership.republish();
    })
    .await
    {
        warn!(group = %group.name, %error, "member-IP refresh task failed");
    }

    for dest in group.all_destinations() {
        probe_destination(
            dest,
            uac_sender,
            failure_threshold,
            identity,
            group.allow_methods().map(|allow| &**allow),
        )
        .await;
    }
}

async fn probe_destination(
    dest: &Destination,
    uac_sender: &UacSender,
    failure_threshold: u32,
    identity: ProbeIdentity<'_>,
    allow_methods: Option<&str>,
) {
    // Build R-URI from the gateway's configured URI hostname (not the resolved IP).
    let host_part = dest
        .uri
        .strip_prefix("sip:")
        .or_else(|| dest.uri.strip_prefix("sips:"))
        .unwrap_or(&dest.uri);
    // Where the probe is sent: the destination's address, or its proxy's.
    let current_addr = dest.address();
    let (host, port) = if let Some((h, p)) = host_part.rsplit_once(':') {
        (
            h.to_string(),
            p.parse::<u16>().ok().or_else(|| {
                // Never the proxy's port: the Request-URI names the domain.
                dest.proxy.is_none().then(|| current_addr.port())
            }),
        )
    } else {
        (
            host_part.to_string(),
            dest.proxy.is_none().then(|| current_addr.port()),
        )
    };
    // Keep the configured hostname for TLS SNI — the probe addresses the
    // resolved IP (`current_addr`), but a hostname-vhost peer routes the TLS
    // handshake on SNI, so a new outbound TLS connection must present it.
    // Taken from the parsed URI, so a `;transport=tls` parameter or a user part
    // never reaches the SNI (or the name a verified certificate must carry).
    // With a proxy it is the proxy's host: the connection is made to it.
    let server_name = match dest.proxy.as_ref() {
        Some(proxy) => proxy.host.clone(),
        None => crate::sip::parser::parse_uri_standalone(&dest.uri)
            .map(|uri| uri.host)
            .unwrap_or_else(|_| host.clone()),
    };
    let send_transport = dest.send_transport();
    let mut request_uri = SipUri::new(host);
    if let Some(port) = port {
        request_uri = request_uri.with_port(port);
    }
    if dest.transport != Transport::Udp {
        request_uri = request_uri.with_param(
            "transport".to_string(),
            Some(dest.transport.to_string().to_lowercase()),
        );
    }

    let receiver = uac_sender.send_options_with_identity(
        current_addr,
        send_transport,
        request_uri,
        identity.from_user,
        identity.from_domain,
        if send_transport == Transport::Tls {
            Some(server_name.as_str())
        } else {
            None
        },
        dest.verify_server,
        // The group's `allow_methods`, so the peer reads the same `Allow` off
        // the probe as off everything else siphon sends it.
        allow_methods,
        identity.listener,
    );

    let result = tokio::time::timeout(Duration::from_secs(5), receiver).await;

    // A `Response(_)` means the peer answered; a timeout / transport error is a
    // hard failure. The health verdict on a response is not "any answer = up":
    // see `apply_probe_response`.
    let response = match result {
        Ok(Ok(crate::uac::UacResult::Response(response))) => Some(response),
        _ => None,
    };
    apply_probe_response(dest, response.as_deref(), failure_threshold);
}

/// Update a destination's health from a completed probe.
///
/// `response` is `Some` when the peer answered, `None` on timeout / transport
/// error. Split out from `probe_destination` (which owns the transport) so the
/// health logic is unit-testable without a live UAC.
///
/// Health verdict on a response:
/// - **`503 Service Unavailable`** (RFC 3261 §21.5.4) is NOT healthy. A `503`
///   is an explicit "I am temporarily unable to serve this request", which is
///   exactly what an overloaded site of a multi-site peer
///   returns (with `Retry-After`) to steer the caller to its next site. So a
///   `503` counts as a probe failure, and a `Retry-After` on it pins the
///   destination down for at least that cooldown.
/// - **`500` / `502` / `504`** (and any other non-`503` response) still count
///   as healthy: the peer answered, so it is reachable — it is erroring on this
///   particular transaction, not shedding load, and OPTIONS is not a real call
///   anyway. Only `503` carries the "stop sending me traffic" semantics.
/// - Defensively, a `Retry-After` on ANY response also triggers the cooldown —
///   a peer that says "retry later" should be believed regardless of code.
fn apply_probe_response(
    dest: &Destination,
    response: Option<&crate::sip::message::SipMessage>,
    failure_threshold: u32,
) {
    let Some(response) = response else {
        record_probe_failure(dest, failure_threshold, None);
        return;
    };

    let status = response.status_code().unwrap_or(0);
    let cooldown = crate::sip::headers::retry_after::parse_retry_after(&response.headers);

    if status == 503 || cooldown.is_some() {
        record_probe_failure(dest, failure_threshold, cooldown);
        return;
    }

    // Healthy answer. If a prior Retry-After cooldown is still pending, a good
    // probe does not clear it early — the peer told us to wait.
    if dest.in_cooldown() {
        debug!(
            uri = %dest.uri,
            "probe answered but destination still in Retry-After cooldown"
        );
        return;
    }
    if !dest.is_healthy() {
        info!(uri = %dest.uri, "destination recovered");
    }
    dest.record_success();
}

/// Record a probe failure and, past threshold (or on an explicit `Retry-After`
/// cooldown), mark the destination down and try a different resolved IP next
/// probe.
fn record_probe_failure(dest: &Destination, failure_threshold: u32, cooldown: Option<Duration>) {
    let count = dest.record_failure();
    debug!(
        uri = %dest.uri,
        failures = count,
        cooldown_secs = cooldown.map(|c| c.as_secs()),
        "destination probe failed"
    );

    // A Retry-After is an explicit directive — honor it immediately, without
    // waiting for the consecutive-failure threshold. Otherwise fall back to the
    // usual threshold gate.
    if cooldown.is_none() && count < failure_threshold {
        return;
    }

    if dest.is_healthy() {
        warn!(
            uri = %dest.uri,
            failures = count,
            cooldown_secs = cooldown.map(|c| c.as_secs()),
            "marking destination down"
        );
    }
    match cooldown {
        Some(cooldown) => dest.mark_down_until(Instant::now() + cooldown),
        None => dest.mark_down(),
    }

    // Re-resolve DNS to try a different IP on next probe.
    if let Some(ref address_str) = dest.address_str {
        if let Ok(addrs) = crate::script::waits::resolve_socket_addrs(address_str) {
            let old = dest.address();
            // Pick a different address than the current one if available.
            let new_addr = addrs
                .iter()
                .copied()
                .find(|a| *a != old)
                .or_else(|| addrs.first().copied());
            if let Some(new_addr) = new_addr {
                if new_addr != old {
                    info!(
                        uri = %dest.uri,
                        old = %old,
                        new = %new_addr,
                        "re-resolved destination to different IP"
                    );
                    dest.set_address(new_addr);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// URI utilities (shared by server init + Python gateway API)
// ---------------------------------------------------------------------------

/// Extract a `host:port` address string from a SIP URI (best-effort).
///
/// Strips the scheme prefix, `user@`, and any URI parameters (`;transport=tls`,
/// etc.) before extracting `host:port`. Falls back to port 5060 (or 5061 for
/// `sips:`).
pub fn extract_address_from_uri(uri: &str) -> String {
    let is_sips = uri.starts_with("sips:");
    let host_part = uri
        .strip_prefix("sip:")
        .or_else(|| uri.strip_prefix("sips:"))
        .unwrap_or(uri);

    // Strip user@ if present
    let host_part = host_part.split('@').next_back().unwrap_or(host_part);

    // Strip URI parameters (;transport=tls, ;lr, etc.)
    let host_port = host_part.split(';').next().unwrap_or(host_part);

    let default_port = if is_sips { 5061 } else { 5060 };

    if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{host_port}:{default_port}")
    }
}

/// Resolve an address string (`IP:port` or `hostname:port`) to a `SocketAddr`.
pub fn resolve_address(address: &str) -> Result<SocketAddr, String> {
    // Fast path: raw IP:port
    if let Ok(addr) = address.parse::<SocketAddr>() {
        return Ok(addr);
    }

    // Slow path: DNS resolution (hostname:port). Released from the interpreter
    // for the lookup: `gateway.add_group` reaches this attached.
    crate::script::waits::resolve_socket_addrs(address)
        .map_err(|e| format!("{e}"))?
        .into_iter()
        .next()
        .ok_or_else(|| "DNS returned no addresses".to_string())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod outbound_proxy_tests;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::transport::OutboundRouter;

    fn make_dest(uri: &str, port: u16, weight: u32, priority: u32) -> Destination {
        Destination::new(
            uri.to_string(),
            format!("10.0.0.1:{port}").parse().unwrap(),
            Transport::Udp,
            weight,
            priority,
        )
    }

    fn make_dest_with_attrs(
        uri: &str,
        port: u16,
        weight: u32,
        priority: u32,
        attrs: HashMap<String, String>,
    ) -> Destination {
        Destination::new(
            uri.to_string(),
            format!("10.0.0.1:{port}").parse().unwrap(),
            Transport::Udp,
            weight,
            priority,
        )
        .with_attrs(attrs)
    }

    // --- Algorithm: Weighted (default behavior) ---

    #[test]
    fn weighted_select_returns_healthy() {
        let group = DispatcherGroup::new(
            "test".to_string(),
            Algorithm::Weighted,
            vec![
                make_dest("sip:gw1.carrier.com", 5060, 1, 1),
                make_dest("sip:gw2.carrier.com", 5061, 1, 1),
            ],
        );

        let selected = group.select(None, None);
        assert!(selected.is_some());
    }

    #[test]
    fn weighted_skips_unhealthy() {
        let group = DispatcherGroup::new(
            "test".to_string(),
            Algorithm::Weighted,
            vec![
                make_dest("sip:gw1.carrier.com", 5060, 1, 1),
                make_dest("sip:gw2.carrier.com", 5061, 1, 1),
            ],
        );

        group.mark_down("sip:gw1.carrier.com");

        for _ in 0..5 {
            let selected = group.select(None, None).unwrap();
            assert_eq!(selected.uri, "sip:gw2.carrier.com");
        }
    }

    #[test]
    fn weighted_returns_none_when_all_down() {
        let group = DispatcherGroup::new(
            "test".to_string(),
            Algorithm::Weighted,
            vec![make_dest("sip:gw1.carrier.com", 5060, 1, 1)],
        );

        group.mark_down("sip:gw1.carrier.com");
        assert!(group.select(None, None).is_none());
    }

    #[test]
    fn weighted_falls_back_to_lower_priority() {
        let group = DispatcherGroup::new(
            "test".to_string(),
            Algorithm::Weighted,
            vec![
                make_dest("sip:primary.carrier.com", 5060, 1, 1),
                make_dest("sip:backup.carrier.com", 5061, 1, 2),
            ],
        );

        group.mark_down("sip:primary.carrier.com");

        let selected = group.select(None, None).unwrap();
        assert_eq!(selected.uri, "sip:backup.carrier.com");
    }

    #[test]
    fn weighted_distributes_by_weight() {
        let group = DispatcherGroup::new(
            "test".to_string(),
            Algorithm::Weighted,
            vec![
                make_dest("sip:heavy.carrier.com", 5060, 3, 1),
                make_dest("sip:light.carrier.com", 5061, 1, 1),
            ],
        );

        let mut heavy_count = 0;
        let mut light_count = 0;

        for _ in 0..100 {
            let selected = group.select(None, None).unwrap();
            if selected.uri == "sip:heavy.carrier.com" {
                heavy_count += 1;
            } else {
                light_count += 1;
            }
        }

        assert!(
            heavy_count > light_count,
            "heavy={heavy_count} light={light_count}"
        );
        assert!(heavy_count >= 60, "heavy={heavy_count} should be >= 60");
    }

    // --- Algorithm: RoundRobin ---

    #[test]
    fn round_robin_cycles_evenly() {
        let group = DispatcherGroup::new(
            "test".to_string(),
            Algorithm::RoundRobin,
            vec![
                make_dest("sip:gw1.example.com", 5060, 10, 1), // weight ignored
                make_dest("sip:gw2.example.com", 5061, 1, 1),
            ],
        );

        let mut gw1_count = 0;
        let mut gw2_count = 0;

        for _ in 0..100 {
            let selected = group.select(None, None).unwrap();
            if selected.uri == "sip:gw1.example.com" {
                gw1_count += 1;
            } else {
                gw2_count += 1;
            }
        }

        // Round-robin should be 50/50 regardless of weight
        assert_eq!(gw1_count, 50);
        assert_eq!(gw2_count, 50);
    }

    // --- Algorithm: Hash ---

    #[test]
    fn hash_same_key_same_destination() {
        let group = DispatcherGroup::new(
            "test".to_string(),
            Algorithm::Hash,
            vec![
                make_dest("sip:gw1.example.com", 5060, 1, 1),
                make_dest("sip:gw2.example.com", 5061, 1, 1),
                make_dest("sip:gw3.example.com", 5062, 1, 1),
            ],
        );

        let key = "call-id-abc-123";
        let first = group.select(Some(key), None).unwrap();

        // Same key should always return the same destination
        for _ in 0..20 {
            let selected = group.select(Some(key), None).unwrap();
            assert_eq!(selected.uri, first.uri);
        }
    }

    #[test]
    fn hash_different_keys_distribute() {
        let group = DispatcherGroup::new(
            "test".to_string(),
            Algorithm::Hash,
            vec![
                make_dest("sip:gw1.example.com", 5060, 1, 1),
                make_dest("sip:gw2.example.com", 5061, 1, 1),
            ],
        );

        let mut seen = std::collections::HashSet::new();
        for i in 0..100 {
            let key = format!("call-id-{i}");
            let selected = group.select(Some(&key), None).unwrap();
            seen.insert(selected.uri.clone());
        }

        // With 100 different keys and 2 destinations, both should be hit
        assert_eq!(seen.len(), 2);
    }

    #[test]
    fn hash_falls_back_on_unhealthy() {
        let group = DispatcherGroup::new(
            "test".to_string(),
            Algorithm::Hash,
            vec![
                make_dest("sip:primary.example.com", 5060, 1, 1),
                make_dest("sip:backup.example.com", 5061, 1, 2),
            ],
        );

        group.mark_down("sip:primary.example.com");

        let selected = group.select(Some("any-key"), None).unwrap();
        assert_eq!(selected.uri, "sip:backup.example.com");
    }

    // --- Attrs filtering ---

    #[test]
    fn select_with_attr_filter() {
        let mut attrs_east = HashMap::new();
        attrs_east.insert("region".to_string(), "us-east".to_string());
        let mut attrs_west = HashMap::new();
        attrs_west.insert("region".to_string(), "us-west".to_string());

        let group = DispatcherGroup::new(
            "test".to_string(),
            Algorithm::RoundRobin,
            vec![
                make_dest_with_attrs("sip:east.example.com", 5060, 1, 1, attrs_east.clone()),
                make_dest_with_attrs("sip:west.example.com", 5061, 1, 1, attrs_west.clone()),
            ],
        );

        let filter = HashMap::from([("region".to_string(), "us-east".to_string())]);

        // Should only return the east gateway
        for _ in 0..10 {
            let selected = group.select(None, Some(&filter)).unwrap();
            assert_eq!(selected.uri, "sip:east.example.com");
        }
    }

    #[test]
    fn select_with_no_matching_attrs_returns_none() {
        let group = DispatcherGroup::new(
            "test".to_string(),
            Algorithm::RoundRobin,
            vec![make_dest("sip:gw1.example.com", 5060, 1, 1)],
        );

        let filter = HashMap::from([("region".to_string(), "eu-west".to_string())]);
        assert!(group.select(None, Some(&filter)).is_none());
    }

    // --- Mark up/down ---

    #[test]
    fn mark_up_restores_destination() {
        let group = DispatcherGroup::new(
            "test".to_string(),
            Algorithm::Weighted,
            vec![make_dest("sip:gw1.carrier.com", 5060, 1, 1)],
        );

        group.mark_down("sip:gw1.carrier.com");
        assert!(group.select(None, None).is_none());

        group.mark_up("sip:gw1.carrier.com");
        assert!(group.select(None, None).is_some());
    }

    #[test]
    fn mark_nonexistent_returns_false() {
        let group = DispatcherGroup::new(
            "test".to_string(),
            Algorithm::Weighted,
            vec![make_dest("sip:gw1.carrier.com", 5060, 1, 1)],
        );

        assert!(!group.mark_down("sip:nonexistent.com"));
        assert!(!group.mark_up("sip:nonexistent.com"));
    }

    // --- Status and listing ---

    #[test]
    fn status_shows_all_destinations() {
        let group = DispatcherGroup::new(
            "test".to_string(),
            Algorithm::Weighted,
            vec![
                make_dest("sip:gw1.carrier.com", 5060, 1, 1),
                make_dest("sip:gw2.carrier.com", 5061, 1, 1),
            ],
        );

        group.mark_down("sip:gw2.carrier.com");

        let status = group.status();
        assert_eq!(status.len(), 2);
        assert_eq!(status[0], ("sip:gw1.carrier.com".to_string(), true));
        assert_eq!(status[1], ("sip:gw2.carrier.com".to_string(), false));
    }

    #[test]
    fn list_destinations_returns_all() {
        let group = DispatcherGroup::new(
            "test".to_string(),
            Algorithm::Weighted,
            vec![
                make_dest("sip:gw1.carrier.com", 5060, 1, 1),
                make_dest("sip:gw2.carrier.com", 5061, 1, 1),
            ],
        );

        let dests = group.list_destinations();
        assert_eq!(dests.len(), 2);
    }

    // --- DispatcherManager ---

    #[test]
    fn manager_multiple_groups() {
        let manager = DispatcherManager::new();

        manager.add_group(DispatcherGroup::new(
            "carriers".to_string(),
            Algorithm::Weighted,
            vec![make_dest("sip:gw1.pstn.com", 5060, 1, 1)],
        ));
        manager.add_group(DispatcherGroup::new(
            "sbc-pool".to_string(),
            Algorithm::Hash,
            vec![make_dest("sip:sbc1.example.com", 5060, 1, 1)],
        ));

        let carrier = manager.select("carriers", None, None).unwrap();
        assert_eq!(carrier.uri, "sip:gw1.pstn.com");

        let sbc = manager.select("sbc-pool", Some("call-123"), None).unwrap();
        assert_eq!(sbc.uri, "sip:sbc1.example.com");

        assert!(manager.select("nonexistent", None, None).is_none());
    }

    #[test]
    fn manager_remove_group() {
        let manager = DispatcherManager::new();
        manager.add_group(DispatcherGroup::new(
            "test".to_string(),
            Algorithm::RoundRobin,
            vec![make_dest("sip:gw1.example.com", 5060, 1, 1)],
        ));

        assert!(manager.remove_group("test"));
        assert!(!manager.remove_group("test")); // already removed
        assert!(manager.select("test", None, None).is_none());
    }

    #[test]
    fn manager_group_names() {
        let manager = DispatcherManager::new();
        manager.add_group(DispatcherGroup::new(
            "alpha".to_string(),
            Algorithm::RoundRobin,
            vec![make_dest("sip:a.example.com", 5060, 1, 1)],
        ));
        manager.add_group(DispatcherGroup::new(
            "beta".to_string(),
            Algorithm::Hash,
            vec![make_dest("sip:b.example.com", 5060, 1, 1)],
        ));

        let mut names = manager.group_names();
        names.sort();
        assert_eq!(names, vec!["alpha", "beta"]);
    }

    // --- Probe config ---

    #[test]
    fn probe_config_per_group() {
        let group = DispatcherGroup::new(
            "test".to_string(),
            Algorithm::Weighted,
            vec![make_dest("sip:gw1.example.com", 5060, 1, 1)],
        )
        .with_probe_config(ProbeConfig {
            enabled: true,
            interval: Duration::from_secs(10),
            failure_threshold: 5,
            from_user: Some("bgcf".to_string()),
            from_domain: Some("example.com".to_string()),
        });

        assert!(group.probe_config.enabled);
        assert_eq!(group.probe_config.interval, Duration::from_secs(10));
        assert_eq!(group.probe_config.failure_threshold, 5);
        assert_eq!(group.probe_config.from_user.as_deref(), Some("bgcf"));
        assert_eq!(
            group.probe_config.from_domain.as_deref(),
            Some("example.com")
        );
    }

    #[test]
    fn probe_config_disabled() {
        let group = DispatcherGroup::new(
            "test".to_string(),
            Algorithm::Weighted,
            vec![make_dest("sip:gw1.example.com", 5060, 1, 1)],
        )
        .with_probe_config(ProbeConfig {
            enabled: false,
            ..ProbeConfig::default()
        });

        assert!(!group.probe_config.enabled);
    }

    // --- Destination attrs ---

    #[test]
    fn destination_matches_attrs() {
        let attrs = HashMap::from([
            ("region".to_string(), "us-east".to_string()),
            ("type".to_string(), "pstn".to_string()),
        ]);
        let dest = make_dest_with_attrs("sip:gw.example.com", 5060, 1, 1, attrs);

        // Exact match
        let filter = HashMap::from([("region".to_string(), "us-east".to_string())]);
        assert!(dest.matches_attrs(&filter));

        // Multi-key match
        let filter = HashMap::from([
            ("region".to_string(), "us-east".to_string()),
            ("type".to_string(), "pstn".to_string()),
        ]);
        assert!(dest.matches_attrs(&filter));

        // No match
        let filter = HashMap::from([("region".to_string(), "eu-west".to_string())]);
        assert!(!dest.matches_attrs(&filter));

        // Missing key
        let filter = HashMap::from([("tier".to_string(), "premium".to_string())]);
        assert!(!dest.matches_attrs(&filter));

        // Empty filter matches everything
        assert!(dest.matches_attrs(&HashMap::new()));
    }

    // --- Health prober (async) ---

    #[tokio::test]
    async fn health_prober_marks_destination_down() {
        let (udp_tx, _udp_rx) = flume::unbounded();
        let (tcp_tx, _tcp_rx) = flume::unbounded();
        let (tls_tx, _tls_rx) = flume::unbounded();
        let (ws_tx, _ws_rx) = flume::unbounded();
        let (wss_tx, _wss_rx) = flume::unbounded();
        let (sctp_tx, _sctp_rx) = flume::unbounded();

        let router = Arc::new(OutboundRouter {
            udp: udp_tx.into(),
            udp_by_local: std::collections::HashMap::new(),
            udp_dynamic: None,
            tcp: tcp_tx,
            tls: tls_tx,
            ws: ws_tx,
            wss: wss_tx,
            sctp: Some(sctp_tx),
            app: None,
        });

        let uac_sender = Arc::new(UacSender::new(
            router,
            "127.0.0.1:5060".parse().unwrap(),
            std::collections::HashMap::new(),
            std::collections::HashMap::new(),
            None,
            None,
            crate::config::IdentityHeaders::default().shared(),
        ));
        let manager = Arc::new(DispatcherManager::new());

        manager.add_group(DispatcherGroup::new(
            "test".to_string(),
            Algorithm::Weighted,
            vec![make_dest("sip:gw1.test.com", 5060, 1, 1)],
        ));

        // Probe with threshold=1 — first failure should mark down
        let group = manager.get_group("test").unwrap();
        probe_group(
            &group,
            &uac_sender,
            &manager.membership(),
            1,
            ProbeIdentity {
                from_user: None,
                from_domain: None,
                listener: None,
            },
        )
        .await;

        let status = group.status();
        assert!(!status[0].1);
    }

    // --- Health prober lifecycle ---

    /// A `UacSender` over flume channels, holding every receiver open so a test
    /// can observe what a prober actually puts on the wire.
    pub(crate) struct TestUac {
        pub(crate) sender: Arc<UacSender>,
        pub(crate) udp: flume::Receiver<crate::transport::OutboundMessage>,
        pub(crate) tcp: flume::Receiver<crate::transport::OutboundMessage>,
        _other: Vec<flume::Receiver<crate::transport::OutboundMessage>>,
    }

    pub(crate) fn test_uac() -> TestUac {
        test_uac_over_mtu(None)
    }

    /// [`test_uac`] whose requests over a UE's SA flow that are over the MTU
    /// (the second element, `listen.mtu`) move to TCP on the given pool.
    pub(crate) fn test_uac_over_mtu(
        over_mtu: Option<(Arc<crate::transport::pool::ConnectionPool>, u16)>,
    ) -> TestUac {
        let (udp_tx, udp_rx) = flume::unbounded();
        let (tcp_tx, tcp_rx) = flume::unbounded();
        let (tls_tx, tls_rx) = flume::unbounded();
        let (ws_tx, ws_rx) = flume::unbounded();
        let (wss_tx, wss_rx) = flume::unbounded();
        let (sctp_tx, sctp_rx) = flume::unbounded();

        let router = Arc::new(OutboundRouter {
            udp: udp_tx.into(),
            udp_by_local: std::collections::HashMap::new(),
            udp_dynamic: None,
            tcp: tcp_tx,
            tls: tls_tx,
            ws: ws_tx,
            wss: wss_tx,
            sctp: Some(sctp_tx),
            app: None,
        });

        let sender = UacSender::new(
            router,
            "127.0.0.1:5060".parse().unwrap(),
            std::collections::HashMap::new(),
            std::collections::HashMap::new(),
            None,
            None,
            crate::config::IdentityHeaders::default().shared(),
        );
        let sender = match over_mtu {
            Some((pool, mtu)) => sender.with_over_mtu(pool, Some(mtu)),
            None => sender,
        };
        TestUac {
            sender: Arc::new(sender),
            udp: udp_rx,
            tcp: tcp_rx,
            _other: vec![tls_rx, ws_rx, wss_rx, sctp_rx],
        }
    }

    fn probed_group(name: &str) -> DispatcherGroup {
        DispatcherGroup::new(
            name.to_string(),
            Algorithm::Weighted,
            vec![make_dest("sip:gw1.test.com", 5060, 1, 1)],
        )
    }

    /// Abort is not instant: the task is cancelled at its next await point.
    async fn wait_finished(handle: &tokio::task::AbortHandle) -> bool {
        for _ in 0..100 {
            if handle.is_finished() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        handle.is_finished()
    }

    #[tokio::test]
    async fn a_group_added_after_startup_is_probed() {
        let uac = test_uac();
        let manager = Arc::new(DispatcherManager::new());
        spawn_health_probers(Arc::clone(&manager), Arc::clone(&uac.sender));
        assert_eq!(manager.prober_count(), 0);

        manager.add_group(probed_group("late"));

        assert_eq!(manager.prober_count(), 1);
        // The first interval tick fires immediately, so the OPTIONS must reach
        // the wire without waiting out a whole probe interval. Before probing
        // was per-group this group was never probed at all, and so stayed
        // healthy for ever.
        let sent = tokio::time::timeout(Duration::from_secs(5), uac.udp.recv_async())
            .await
            .expect("prober sent nothing for a group added after startup")
            .expect("outbound channel closed");
        let probe = String::from_utf8_lossy(&sent.data);
        assert!(probe.starts_with("OPTIONS "), "unexpected probe: {probe}");
    }

    #[tokio::test]
    async fn a_group_configured_before_the_transport_is_probed_once_it_is_up() {
        let uac = test_uac();
        let manager = Arc::new(DispatcherManager::new());

        // Bootstrap order: `init_gateway` builds the groups, and the transport
        // layer (and so the UAC) only comes up afterwards.
        manager.add_group(probed_group("carriers"));
        assert_eq!(manager.prober_count(), 0);

        spawn_health_probers(Arc::clone(&manager), Arc::clone(&uac.sender));

        assert_eq!(manager.prober_count(), 1);
    }

    #[tokio::test]
    async fn removing_a_group_stops_its_prober() {
        let uac = test_uac();
        let manager = Arc::new(DispatcherManager::new());
        spawn_health_probers(Arc::clone(&manager), Arc::clone(&uac.sender));
        manager.add_group(probed_group("carriers"));
        let handle = manager
            .prober_handle("carriers")
            .expect("prober registered");

        assert!(manager.remove_group("carriers"));

        assert_eq!(manager.prober_count(), 0);
        // The task owns an `Arc` of the group it was spawned for, so dropping
        // the map entry alone would leave it probing a group the dispatcher no
        // longer holds.
        assert!(
            wait_finished(&handle).await,
            "prober outlived the group it was spawned for"
        );
    }

    #[tokio::test]
    async fn replacing_a_group_leaves_exactly_one_prober() {
        let uac = test_uac();
        let manager = Arc::new(DispatcherManager::new());
        spawn_health_probers(Arc::clone(&manager), Arc::clone(&uac.sender));
        manager.add_group(probed_group("carriers"));
        let first = manager.prober_handle("carriers").expect("first prober");

        manager.add_group(probed_group("carriers"));

        assert_eq!(manager.prober_count(), 1);
        assert!(
            wait_finished(&first).await,
            "the replaced group's prober kept running"
        );
        let second = manager.prober_handle("carriers").expect("second prober");
        assert!(!second.is_finished(), "the replacement was not probed");
    }

    #[tokio::test]
    async fn a_zero_probe_interval_spawns_no_prober_rather_than_one_that_panics() {
        // Config load and the source row check refuse 0; a ProbeConfig built
        // directly (an embedding binary) must still not reach
        // `tokio::time::interval(0)`.
        let uac = test_uac();
        let manager = Arc::new(DispatcherManager::new());
        spawn_health_probers(Arc::clone(&manager), Arc::clone(&uac.sender));

        manager.add_group(probed_group("zero").with_probe_config(ProbeConfig {
            interval: Duration::ZERO,
            ..ProbeConfig::default()
        }));

        assert_eq!(manager.prober_count(), 0);
        assert!(manager.get_group("zero").is_some());
    }

    #[tokio::test]
    async fn a_group_with_probing_disabled_gets_no_prober() {
        let uac = test_uac();
        let manager = Arc::new(DispatcherManager::new());
        spawn_health_probers(Arc::clone(&manager), Arc::clone(&uac.sender));

        manager.add_group(probed_group("quiet").with_probe_config(ProbeConfig {
            enabled: false,
            ..ProbeConfig::default()
        }));

        assert_eq!(manager.prober_count(), 0);
        assert!(manager.get_group("quiet").is_some());
    }

    // --- Algorithm parsing ---

    #[test]
    fn algorithm_from_str() {
        assert_eq!(
            Algorithm::from_str("round_robin"),
            Some(Algorithm::RoundRobin)
        );
        assert_eq!(Algorithm::from_str("weighted"), Some(Algorithm::Weighted));
        assert_eq!(Algorithm::from_str("hash"), Some(Algorithm::Hash));
        assert_eq!(Algorithm::from_str("call_id_hash"), Some(Algorithm::Hash));
        assert_eq!(Algorithm::from_str("from_uri_hash"), Some(Algorithm::Hash));
        assert_eq!(Algorithm::from_str("to_uri_hash"), Some(Algorithm::Hash));
        assert_eq!(Algorithm::from_str("invalid"), None);
    }

    #[test]
    fn algorithm_as_str() {
        assert_eq!(Algorithm::RoundRobin.as_str(), "round_robin");
        assert_eq!(Algorithm::Weighted.as_str(), "weighted");
        assert_eq!(Algorithm::Hash.as_str(), "hash");
    }

    // --- DispatcherManager end-to-end ---

    #[test]
    fn manager_select_end_to_end() {
        let manager = DispatcherManager::new();
        manager.add_group(DispatcherGroup::new(
            "carriers".to_string(),
            Algorithm::Weighted,
            vec![
                make_dest("sip:gw1.carrier.com", 5060, 3, 1),
                make_dest("sip:gw2.carrier.com", 5061, 1, 1),
            ],
        ));
        manager.add_group(DispatcherGroup::new(
            "sbc-pool".to_string(),
            Algorithm::Hash,
            vec![
                make_dest("sip:sbc1.example.com", 5060, 1, 1),
                make_dest("sip:sbc2.example.com", 5061, 1, 1),
            ],
        ));

        // Weighted select returns a destination
        let destination = manager.select("carriers", None, None).unwrap();
        assert!(destination.uri.starts_with("sip:gw"));

        // Hash select with key is sticky
        let first = manager.select("sbc-pool", Some("call-abc"), None).unwrap();
        for _ in 0..10 {
            let again = manager.select("sbc-pool", Some("call-abc"), None).unwrap();
            assert_eq!(again.uri, first.uri);
        }

        // Nonexistent group returns None
        assert!(manager.select("nonexistent", None, None).is_none());
    }

    #[test]
    fn dynamic_group_creation_then_select() {
        let manager = DispatcherManager::new();

        // No groups yet
        assert!(manager.select("overflow", None, None).is_none());

        // Add group dynamically
        manager.add_group(DispatcherGroup::new(
            "overflow".to_string(),
            Algorithm::RoundRobin,
            vec![
                make_dest("sip:overflow1.example.com", 5060, 1, 1),
                make_dest("sip:overflow2.example.com", 5061, 1, 1),
            ],
        ));

        let destination = manager.select("overflow", None, None);
        assert!(destination.is_some());

        // Replace with a new group (same name, different destinations)
        manager.add_group(DispatcherGroup::new(
            "overflow".to_string(),
            Algorithm::Weighted,
            vec![make_dest("sip:replacement.example.com", 5070, 1, 1)],
        ));

        let destination = manager.select("overflow", None, None).unwrap();
        assert_eq!(destination.uri, "sip:replacement.example.com");
    }

    #[test]
    fn concurrent_select_with_mark_down_mark_up() {
        let manager = Arc::new(DispatcherManager::new());
        manager.add_group(DispatcherGroup::new(
            "concurrent".to_string(),
            Algorithm::RoundRobin,
            vec![
                make_dest("sip:gw1.concurrent.com", 5060, 1, 1),
                make_dest("sip:gw2.concurrent.com", 5061, 1, 1),
                make_dest("sip:gw3.concurrent.com", 5062, 1, 1),
            ],
        ));

        let mut handles = Vec::new();

        // Spawn 4 threads doing selects
        for _ in 0..4 {
            let manager_clone = Arc::clone(&manager);
            handles.push(std::thread::spawn(move || {
                for _ in 0..1000 {
                    let _ = manager_clone.select("concurrent", None, None);
                }
            }));
        }

        // Spawn 2 threads toggling health
        for uri in ["sip:gw1.concurrent.com", "sip:gw2.concurrent.com"] {
            let manager_clone = Arc::clone(&manager);
            let uri_owned = uri.to_string();
            handles.push(std::thread::spawn(move || {
                for iteration in 0..500 {
                    let group = manager_clone.get_group("concurrent").unwrap();
                    if iteration % 2 == 0 {
                        group.mark_down(&uri_owned);
                    } else {
                        group.mark_up(&uri_owned);
                    }
                }
            }));
        }

        for handle in handles {
            handle
                .join()
                .expect("thread panicked during concurrent test");
        }

        // Verify system is still functional after contention
        let group = manager.get_group("concurrent").unwrap();
        group.mark_up("sip:gw1.concurrent.com");
        group.mark_up("sip:gw2.concurrent.com");
        let result = manager.select("concurrent", None, None);
        assert!(result.is_some());
    }

    // --- Hash algorithm ---

    #[test]
    fn hash_determinism_across_iterations() {
        let group = DispatcherGroup::new(
            "hash-det".to_string(),
            Algorithm::Hash,
            vec![
                make_dest("sip:a.example.com", 5060, 1, 1),
                make_dest("sip:b.example.com", 5061, 1, 1),
                make_dest("sip:c.example.com", 5062, 1, 1),
                make_dest("sip:d.example.com", 5063, 1, 1),
            ],
        );

        let keys = [
            "call-id-alpha",
            "call-id-beta",
            "call-id-gamma",
            "call-id-delta",
        ];
        let expected: Vec<String> = keys
            .iter()
            .map(|key| group.select(Some(key), None).unwrap().uri.clone())
            .collect();

        // Interleave many calls and verify determinism
        for _ in 0..50 {
            for (index, key) in keys.iter().enumerate() {
                let selected = group.select(Some(key), None).unwrap();
                assert_eq!(
                    selected.uri, expected[index],
                    "hash not deterministic for key '{key}'"
                );
            }
        }
    }

    #[test]
    fn hash_distribution_across_destinations() {
        let group = DispatcherGroup::new(
            "hash-dist".to_string(),
            Algorithm::Hash,
            vec![
                make_dest("sip:node1.example.com", 5060, 1, 1),
                make_dest("sip:node2.example.com", 5061, 1, 1),
                make_dest("sip:node3.example.com", 5062, 1, 1),
            ],
        );

        let mut counts = HashMap::new();
        for index in 0..300 {
            let key = format!("unique-call-id-{index}");
            let selected = group.select(Some(&key), None).unwrap();
            *counts.entry(selected.uri.clone()).or_insert(0u32) += 1;
        }

        // All 3 destinations should receive at least some traffic
        assert_eq!(
            counts.len(),
            3,
            "not all destinations received traffic: {counts:?}"
        );
        for (uri, count) in &counts {
            assert!(*count >= 10, "{uri} only got {count} selections out of 300");
        }
    }

    #[test]
    fn hash_priority_failover() {
        let group = DispatcherGroup::new(
            "hash-failover".to_string(),
            Algorithm::Hash,
            vec![
                make_dest("sip:primary1.example.com", 5060, 1, 1),
                make_dest("sip:primary2.example.com", 5061, 1, 1),
                make_dest("sip:backup1.example.com", 5062, 1, 2),
                make_dest("sip:backup2.example.com", 5063, 1, 2),
            ],
        );

        let key = "sticky-call-id";

        // With primaries up, select from priority 1
        let primary_result = group.select(Some(key), None).unwrap();
        assert!(
            primary_result.uri.contains("primary"),
            "expected primary, got {}",
            primary_result.uri
        );

        // Mark all primaries down
        group.mark_down("sip:primary1.example.com");
        group.mark_down("sip:primary2.example.com");

        // Should failover to priority 2
        let backup_result = group.select(Some(key), None).unwrap();
        assert!(
            backup_result.uri.contains("backup"),
            "expected backup, got {}",
            backup_result.uri
        );

        // Hash should still be deterministic within the backup tier
        for _ in 0..10 {
            let again = group.select(Some(key), None).unwrap();
            assert_eq!(again.uri, backup_result.uri);
        }
    }

    // --- Round robin priority failover ---

    #[test]
    fn round_robin_priority_failover() {
        let group = DispatcherGroup::new(
            "rr-failover".to_string(),
            Algorithm::RoundRobin,
            vec![
                make_dest("sip:primary.example.com", 5060, 1, 1),
                make_dest("sip:backup1.example.com", 5061, 1, 2),
                make_dest("sip:backup2.example.com", 5062, 1, 2),
            ],
        );

        // Primary is up: should always select it (only one at priority 1)
        for _ in 0..5 {
            let selected = group.select(None, None).unwrap();
            assert_eq!(selected.uri, "sip:primary.example.com");
        }

        // Mark primary down
        group.mark_down("sip:primary.example.com");

        // Now should round-robin through backups
        let mut seen = std::collections::HashSet::new();
        for _ in 0..10 {
            let selected = group.select(None, None).unwrap();
            assert!(selected.uri.contains("backup"), "got {}", selected.uri);
            seen.insert(selected.uri.clone());
        }
        assert_eq!(seen.len(), 2, "should cycle through both backups");
    }

    // --- Registration-gated selection ---

    #[test]
    fn a_destination_gated_on_a_registration_is_withheld_while_it_is_down() {
        // No registrant manager is installed here, which is the same answer as
        // a registration that is not up: the destination only accepts calls
        // from a registered peer, so dialling it would earn a rejection.
        let gated = make_dest("sip:gw1.carrier.example", 5060, 1, 1)
            .with_registration("sip:trunk1@carrier.example".to_string(), true);
        let manager = DispatcherManager::new();
        manager.add_group(DispatcherGroup::new(
            "carriers".to_string(),
            Algorithm::Weighted,
            vec![gated],
        ));

        assert!(manager.select("carriers", None, None).is_none());
    }

    #[test]
    fn a_linked_destination_is_selected_normally_unless_it_asks_to_be_gated() {
        // The link alone only shares credentials; withholding a destination is
        // opt-in, because silently routing nowhere is worse than trying.
        let linked = make_dest("sip:gw1.carrier.example", 5060, 1, 1)
            .with_registration("sip:trunk1@carrier.example".to_string(), false);
        let manager = DispatcherManager::new();
        manager.add_group(DispatcherGroup::new(
            "carriers".to_string(),
            Algorithm::Weighted,
            vec![linked],
        ));

        assert!(manager.select("carriers", None, None).is_some());
    }

    // --- Edge cases ---

    #[test]
    fn select_with_empty_group() {
        let group = DispatcherGroup::new("empty".to_string(), Algorithm::Weighted, vec![]);

        assert!(group.select(None, None).is_none());
        assert!(group.select(Some("any-key"), None).is_none());

        // Also verify through manager
        let manager = DispatcherManager::new();
        manager.add_group(group);
        assert!(manager.select("empty", None, None).is_none());
    }

    // --- Failure tracking ---

    #[test]
    fn record_failure_threshold_behavior() {
        let destination = Destination::new(
            "sip:fragile.example.com".to_string(),
            "10.0.0.1:5060".parse().unwrap(),
            Transport::Udp,
            1,
            1,
        );

        assert!(destination.is_healthy());

        // Accumulate failures — destination stays healthy (prober decides when to mark down)
        let count1 = destination.record_failure();
        assert_eq!(count1, 1);
        assert!(destination.is_healthy());

        let count2 = destination.record_failure();
        assert_eq!(count2, 2);

        let count3 = destination.record_failure();
        assert_eq!(count3, 3);

        // Simulate what the prober does: mark down after threshold
        let threshold = 3;
        if count3 >= threshold {
            destination.mark_down();
        }
        assert!(!destination.is_healthy());
    }

    #[test]
    fn record_success_resets_failures() {
        let destination = Destination::new(
            "sip:recoverable.example.com".to_string(),
            "10.0.0.1:5060".parse().unwrap(),
            Transport::Udp,
            1,
            1,
        );

        // Accumulate some failures
        destination.record_failure();
        destination.record_failure();
        assert_eq!(destination.failures.load(Ordering::Relaxed), 2);

        // Mark down explicitly (as prober would)
        destination.mark_down();
        assert!(!destination.is_healthy());

        // record_success resets everything
        destination.record_success();
        assert!(destination.is_healthy());
        assert_eq!(destination.failures.load(Ordering::Relaxed), 0);

        // Further failures start from 0
        let count = destination.record_failure();
        assert_eq!(count, 1);
    }

    #[test]
    fn consecutive_failures_accessor_tracks_and_resets() {
        let destination = Destination::new(
            "sip:degrading.example.com".to_string(),
            "10.0.0.1:5060".parse().unwrap(),
            Transport::Udp,
            1,
            1,
        );

        // Passing destination reports zero missed checks.
        assert_eq!(destination.consecutive_failures(), 0);

        destination.record_failure();
        destination.record_failure();
        assert_eq!(destination.consecutive_failures(), 2);

        // A success clears the missed-check counter.
        destination.record_success();
        assert_eq!(destination.consecutive_failures(), 0);
    }

    // --- extract_address_from_uri ---

    #[test]
    fn extract_address_strips_sip_scheme() {
        assert_eq!(
            extract_address_from_uri("sip:gw.example.com:5060"),
            "gw.example.com:5060"
        );
    }

    #[test]
    fn extract_address_strips_uri_params() {
        assert_eq!(
            extract_address_from_uri("sip:gw.example.com:5061;transport=tls"),
            "gw.example.com:5061"
        );
    }

    #[test]
    fn extract_address_strips_multiple_params() {
        assert_eq!(
            extract_address_from_uri("sip:gw.example.com:5060;transport=tcp;lr"),
            "gw.example.com:5060"
        );
    }

    #[test]
    fn extract_address_strips_user_part() {
        assert_eq!(
            extract_address_from_uri("sip:trunk@gw.example.com:5060"),
            "gw.example.com:5060"
        );
    }

    #[test]
    fn extract_address_default_port_sip() {
        assert_eq!(
            extract_address_from_uri("sip:gw.example.com"),
            "gw.example.com:5060"
        );
    }

    #[test]
    fn extract_address_default_port_sips() {
        assert_eq!(
            extract_address_from_uri("sips:gw.example.com"),
            "gw.example.com:5061"
        );
    }

    #[test]
    fn extract_address_sips_with_params() {
        assert_eq!(
            extract_address_from_uri("sips:gw.example.com;transport=tls"),
            "gw.example.com:5061"
        );
    }

    #[test]
    fn extract_address_bare_ip_port() {
        assert_eq!(extract_address_from_uri("10.0.0.1:5060"), "10.0.0.1:5060");
    }

    // --- resolve_address ---

    #[test]
    fn resolve_address_parses_ip_port() {
        let addr = resolve_address("127.0.0.1:5060").unwrap();
        assert_eq!(addr.to_string(), "127.0.0.1:5060");
    }

    #[test]
    fn resolve_address_rejects_garbage() {
        assert!(resolve_address("not_valid").is_err());
    }

    // --- cached_address_for (datapath DNS-skip for gateway FQDNs) ---

    #[test]
    fn cached_address_for_returns_probe_address_for_hostname_dest() {
        let dest = Destination::new(
            "sip:gw.test.invalid:5060".to_string(),
            "127.0.0.9:5060".parse().unwrap(),
            Transport::Udp,
            1,
            1,
        )
        .with_address_str("gw.test.invalid:5060".to_string());
        let group = DispatcherGroup::new("t".to_string(), Algorithm::Weighted, vec![dest]);
        // Simulate the prober having re-resolved the FQDN to a concrete IP.
        let resolved: SocketAddr = "203.0.113.77:5060".parse().unwrap();
        group.all_destinations()[0].set_address(resolved);
        let manager = DispatcherManager::new();
        manager.add_group(group);

        assert_eq!(
            manager.cached_address_for("gw.test.invalid:5060"),
            Some((resolved, Transport::Udp))
        );
        // Host match is case-insensitive (DNS names are).
        assert_eq!(
            manager.cached_address_for("GW.TEST.INVALID:5060"),
            Some((resolved, Transport::Udp))
        );
    }

    #[test]
    fn cached_address_for_none_for_unknown_host_or_wrong_port() {
        let dest = Destination::new(
            "sip:gw.test.invalid:5061;transport=tls".to_string(),
            "127.0.0.9:5061".parse().unwrap(),
            Transport::Tls,
            1,
            1,
        )
        .with_address_str("gw.test.invalid:5061".to_string());
        let group = DispatcherGroup::new("t".to_string(), Algorithm::Weighted, vec![dest]);
        let manager = DispatcherManager::new();
        manager.add_group(group);

        assert!(manager
            .cached_address_for("other.host.invalid:5061")
            .is_none());
        // Same host, different port → not the same destination.
        assert!(manager.cached_address_for("gw.test.invalid:5060").is_none());
    }

    #[test]
    fn cached_address_for_ignores_static_ip_destinations() {
        // A static IP:port destination carries no address_str, so it never
        // shadows a resolve — a bare IP next hop short-circuits DNS anyway.
        let dest = Destination::new(
            "sip:198.51.100.5:5060".to_string(),
            "198.51.100.5:5060".parse().unwrap(),
            Transport::Udp,
            1,
            1,
        );
        let group = DispatcherGroup::new("t".to_string(), Algorithm::Weighted, vec![dest]);
        let manager = DispatcherManager::new();
        manager.add_group(group);

        assert!(manager.cached_address_for("198.51.100.5:5060").is_none());
    }

    // --- Member-IP set / source membership (from_gateway backing store) ---

    #[test]
    fn member_ips_populated_from_static_ip_destinations() {
        // make_dest builds destinations at 10.0.0.1:<port> with no
        // address_str, so the floor (address().ip()) is the only source.
        let group = DispatcherGroup::new(
            "static".to_string(),
            Algorithm::Weighted,
            vec![
                make_dest("sip:gw1.example.com", 5060, 1, 1),
                make_dest("sip:gw2.example.com", 5061, 1, 1),
            ],
        );
        // Constructor already called refresh_member_ips().
        assert!(group.contains_source("10.0.0.1".parse().unwrap()));
        // RFC 5737 TEST-NET-1 — never a member here.
        assert!(!group.contains_source("192.0.2.1".parse().unwrap()));
    }

    #[test]
    fn member_ips_resolve_hostname_candidates() {
        // Floor is RFC 5737 TEST-NET-2; the hostname resolves to loopback.
        // Seeing 127.0.0.1 in the set proves resolution ran (not the floor).
        let dest = Destination::new(
            "sip:local.example.com".to_string(),
            "198.51.100.1:5060".parse().unwrap(),
            Transport::Udp,
            1,
            1,
        )
        .with_address_str("localhost:5060".to_string());
        let group = DispatcherGroup::new("local".to_string(), Algorithm::Weighted, vec![dest]);

        assert!(
            group.contains_source("127.0.0.1".parse().unwrap()),
            "localhost should resolve to 127.0.0.1"
        );
        // Floor is always present too.
        assert!(group.contains_source("198.51.100.1".parse().unwrap()));
    }

    #[test]
    fn contains_source_ignores_port() {
        // Membership is IP-only; the source port never enters the set.
        let group = DispatcherGroup::new(
            "static".to_string(),
            Algorithm::Weighted,
            vec![make_dest("sip:gw1.example.com", 12345, 1, 1)],
        );
        assert!(group.contains_source("10.0.0.1".parse().unwrap()));
    }

    #[test]
    fn source_in_group_matches_and_rejects() {
        let manager = DispatcherManager::new();
        manager.add_group(DispatcherGroup::new(
            "trunks".to_string(),
            Algorithm::Weighted,
            vec![make_dest("sip:gw1.example.com", 5060, 1, 1)],
        ));

        assert!(manager.source_in_group("trunks", "10.0.0.1".parse().unwrap()));
        assert!(!manager.source_in_group("trunks", "192.0.2.1".parse().unwrap()));
    }

    #[test]
    fn source_in_group_unknown_group_is_false() {
        let manager = DispatcherManager::new();
        manager.add_group(DispatcherGroup::new(
            "trunks".to_string(),
            Algorithm::Weighted,
            vec![make_dest("sip:gw1.example.com", 5060, 1, 1)],
        ));
        // Unknown group must never raise — it returns false.
        assert!(!manager.source_in_group("nonexistent", "10.0.0.1".parse().unwrap()));
    }

    #[test]
    fn refresh_member_ips_tracks_address_change() {
        let group = DispatcherGroup::new(
            "static".to_string(),
            Algorithm::Weighted,
            vec![make_dest("sip:gw1.example.com", 5060, 1, 1)],
        );
        assert!(group.contains_source("10.0.0.1".parse().unwrap()));

        // Simulate a DNS re-resolution to a new IP (as probe_destination does),
        // then re-run the refresh the probe cycle would trigger.
        group.all_destinations()[0].set_address("203.0.113.7:5060".parse().unwrap());
        group.refresh_member_ips();
        assert!(group.contains_source("203.0.113.7".parse().unwrap()));
    }

    #[test]
    fn parse_source_network_accepts_cidr_and_bare_ip() {
        // CIDR, IPv4 and IPv6.
        assert!(parse_source_network("203.0.113.0/24").is_some());
        assert!(parse_source_network("2001:db8::/32").is_some());
        // Bare IP → host route (/32 for v4, /128 for v6).
        assert_eq!(
            parse_source_network("203.0.113.7").unwrap().prefix_len(),
            32
        );
        assert_eq!(
            parse_source_network("2001:db8::1").unwrap().prefix_len(),
            128
        );
        // Neither a CIDR nor an IP → None (caller warns and skips).
        assert!(parse_source_network("not-an-ip").is_none());
        assert!(parse_source_network("203.0.113.0/99").is_none());
        assert!(parse_source_network("").is_none());
    }

    #[test]
    fn contains_source_matches_static_source_networks_v4_and_v6() {
        // The whole point: a peer that sources SIP from a published range, not
        // only the IPs its destination FQDNs resolve to. The floor destination
        // resolves to 10.0.0.1; the ranges add membership independent of DNS.
        let group = DispatcherGroup::new(
            "range-peer".to_string(),
            Algorithm::Weighted,
            vec![make_dest("sip:gw1.example.com", 5060, 1, 1)],
        )
        .with_source_networks(vec![
            parse_source_network("203.0.113.0/24").unwrap(),
            parse_source_network("2001:db8::/32").unwrap(),
        ]);

        // Inside a configured range, though it never resolved from any FQDN.
        assert!(group.contains_source("203.0.113.199".parse().unwrap()));
        assert!(group.contains_source("2001:db8::dead:beef".parse().unwrap()));
        // The resolved-destination floor still counts.
        assert!(group.contains_source("10.0.0.1".parse().unwrap()));
        // Outside both the resolved set and the ranges → not a member.
        assert!(!group.contains_source("198.51.100.5".parse().unwrap()));
        assert!(!group.contains_source("2001:db9::1".parse().unwrap()));
    }

    #[test]
    fn source_in_group_honours_source_networks() {
        let manager = DispatcherManager::new();
        manager.add_group(
            DispatcherGroup::new(
                "range-peer".to_string(),
                Algorithm::Weighted,
                vec![make_dest("sip:gw1.example.com", 5060, 1, 1)],
            )
            .with_source_networks(vec![parse_source_network("203.0.113.0/24").unwrap()]),
        );
        assert!(manager.source_in_group("range-peer", "203.0.113.42".parse().unwrap()));
        assert!(!manager.source_in_group("range-peer", "198.51.100.1".parse().unwrap()));
    }

    // --- Probe health verdict (apply_probe_response) ---

    fn make_response(status: u16, retry_after: Option<&str>) -> crate::sip::message::SipMessage {
        use crate::sip::message::{SipMessage, StartLine, StatusLine, Version};
        let mut headers = crate::sip::headers::SipHeaders::new();
        if let Some(value) = retry_after {
            headers.set("Retry-After", value.to_string());
        }
        SipMessage {
            start_line: StartLine::Response(StatusLine {
                version: Version::sip_2_0(),
                status_code: status,
                reason_phrase: "Test".to_string(),
                generated_locally: false,
            }),
            headers,
            body: Vec::new(),
        }
    }

    #[test]
    fn probe_200_keeps_healthy() {
        let dest = make_dest("sip:gw1.example.com", 5060, 1, 1);
        let response = make_response(200, None);
        apply_probe_response(&dest, Some(&response), 3);
        assert!(dest.is_healthy());
    }

    #[test]
    fn probe_500_502_504_still_healthy() {
        // An answering peer is reachable — only 503 sheds load.
        for status in [500u16, 502, 504] {
            let dest = make_dest("sip:gw1.example.com", 5060, 1, 1);
            let response = make_response(status, None);
            apply_probe_response(&dest, Some(&response), 3);
            assert!(dest.is_healthy(), "status {status} should stay healthy");
        }
    }

    #[test]
    fn probe_503_without_retry_after_fails_and_marks_down_at_threshold() {
        let dest = make_dest("sip:gw1.example.com", 5060, 1, 1);
        // First two 503s: below threshold, not yet down.
        apply_probe_response(&dest, Some(&make_response(503, None)), 3);
        assert!(dest.is_healthy());
        apply_probe_response(&dest, Some(&make_response(503, None)), 3);
        assert!(dest.is_healthy());
        // Third 503 reaches the threshold: down.
        apply_probe_response(&dest, Some(&make_response(503, None)), 3);
        assert!(!dest.is_healthy());
    }

    #[test]
    fn probe_503_with_retry_after_marks_down_immediately_and_holds_cooldown() {
        let dest = make_dest("sip:gw1.example.com", 5060, 1, 1);
        // A single 503 + Retry-After marks down at once, without the threshold.
        apply_probe_response(&dest, Some(&make_response(503, Some("30"))), 3);
        assert!(
            !dest.is_healthy(),
            "503+Retry-After must mark down immediately"
        );
        assert!(dest.in_cooldown(), "cooldown must be armed");

        // A healthy probe DURING the cooldown does not recover it.
        apply_probe_response(&dest, Some(&make_response(200, None)), 3);
        assert!(!dest.is_healthy(), "must stay down while cooling down");
        assert!(dest.in_cooldown());
    }

    #[test]
    fn cooldown_elapses_then_healthy_probe_recovers() {
        let dest = make_dest("sip:gw1.example.com", 5060, 1, 1);
        // Arm a very short cooldown directly (seconds granularity in the wire
        // header would make this test slow).
        dest.mark_down_until(Instant::now() + Duration::from_millis(40));
        assert!(!dest.is_healthy());
        assert!(dest.in_cooldown());

        // Healthy probe while cooling: no recovery.
        apply_probe_response(&dest, Some(&make_response(200, None)), 3);
        assert!(!dest.is_healthy());

        std::thread::sleep(Duration::from_millis(70));
        assert!(!dest.in_cooldown(), "cooldown should have elapsed");

        // Now a healthy probe recovers it.
        apply_probe_response(&dest, Some(&make_response(200, None)), 3);
        assert!(dest.is_healthy(), "should recover after cooldown elapses");
    }

    #[test]
    fn retry_after_on_non_503_response_also_cools_down() {
        // Defensive: believe an explicit Retry-After regardless of status code.
        let dest = make_dest("sip:gw1.example.com", 5060, 1, 1);
        apply_probe_response(&dest, Some(&make_response(486, Some("15"))), 3);
        assert!(!dest.is_healthy());
        assert!(dest.in_cooldown());
    }

    #[test]
    fn probe_timeout_marks_down_at_threshold() {
        let dest = make_dest("sip:gw1.example.com", 5060, 1, 1);
        for _ in 0..3 {
            apply_probe_response(&dest, None, 3);
        }
        assert!(!dest.is_healthy());
    }

    #[test]
    fn mark_up_clears_cooldown() {
        let dest = make_dest("sip:gw1.example.com", 5060, 1, 1);
        dest.mark_down_until(Instant::now() + Duration::from_secs(60));
        assert!(dest.in_cooldown());
        dest.mark_up();
        assert!(dest.is_healthy());
        assert!(!dest.in_cooldown(), "operator mark_up clears the cooldown");
    }

    #[test]
    fn mark_down_until_never_shrinks_pending_cooldown() {
        let dest = make_dest("sip:gw1.example.com", 5060, 1, 1);
        let long = Instant::now() + Duration::from_secs(120);
        dest.mark_down_until(long);
        // A shorter cooldown must not shorten the still-pending long one.
        dest.mark_down_until(Instant::now() + Duration::from_secs(5));
        assert!(dest.in_cooldown());
        // Still down after the short window would have elapsed is implied by the
        // long deadline; we just assert it is still cooling.
        assert!(!dest.is_healthy());
    }

    // --- The gateway view (security.trust_gateways) ---

    fn destination_at(address: &str) -> Destination {
        Destination::new(
            format!("sip:{address}"),
            address.parse().expect("test socket address"),
            Transport::Udp,
            1,
            1,
        )
    }

    /// Every way a group comes to exist feeds the one view: siphon.yaml, a
    /// script's `gateway.add_group()`, and a `gateway.backend` source.
    #[test]
    fn the_view_holds_static_script_and_source_groups_alike() {
        let manager = DispatcherManager::new();
        let view = manager.gateway_view();
        let yaml = DispatcherGroup::new(
            "yaml".to_string(),
            Algorithm::Weighted,
            vec![destination_at("192.0.2.10:5060")],
        )
        .from_yaml();
        let script = DispatcherGroup::new(
            "script".to_string(),
            Algorithm::Weighted,
            vec![destination_at("192.0.2.20:5060")],
        );
        let source = DispatcherGroup::new(
            "source".to_string(),
            Algorithm::Weighted,
            vec![destination_at("[2001:db8::30]:5060")],
        )
        .with_source_networks(vec![parse_source_network("198.51.100.0/24").unwrap()])
        .from_source();

        for (group, address) in [
            (yaml, "192.0.2.10"),
            (script, "192.0.2.20"),
            (source, "2001:db8::30"),
        ] {
            let name = group.name.clone();
            let address: IpAddr = address.parse().unwrap();
            assert!(
                !view.contains(address),
                "{name}: admitted before it was added"
            );
            manager.add_group(group);
            assert_eq!(view.group_of(address).as_deref(), Some(name.as_str()));
        }
        // source_networks count, exactly as they do for from_gateway().
        assert_eq!(
            view.group_of("198.51.100.77".parse().unwrap()).as_deref(),
            Some("source")
        );
        // Positive control for the negatives above: a stranger is not a gateway.
        assert!(!view.contains("203.0.113.1".parse().unwrap()));
    }

    #[test]
    fn the_view_agrees_with_from_gateway() {
        // One definition of "gateway": whatever source_in_group admits, the
        // view admits, and the other way round.
        let manager = DispatcherManager::new();
        manager.add_group(
            DispatcherGroup::new(
                "carriers".to_string(),
                Algorithm::Weighted,
                vec![destination_at("192.0.2.10:5060")],
            )
            .with_source_networks(vec![parse_source_network("198.51.100.0/28").unwrap()]),
        );
        let view = manager.gateway_view();
        for probe in ["192.0.2.10", "192.0.2.11", "198.51.100.15", "198.51.100.16"] {
            let address: IpAddr = probe.parse().unwrap();
            assert_eq!(
                view.contains(address),
                manager.source_in_group("carriers", address),
                "{probe}"
            );
        }
    }

    #[test]
    fn removing_a_group_takes_it_out_of_the_view() {
        let manager = DispatcherManager::new();
        manager.add_group(DispatcherGroup::new(
            "carriers".to_string(),
            Algorithm::Weighted,
            vec![destination_at("192.0.2.10:5060")],
        ));
        let address: IpAddr = "192.0.2.10".parse().unwrap();
        assert!(manager.gateway_view().contains(address));
        assert!(manager.remove_group("carriers"));
        assert!(!manager.gateway_view().contains(address));
    }

    #[test]
    fn a_re_resolved_destination_moves_the_view() {
        // What a probe cycle does: refresh member IPs, then republish.
        let manager = DispatcherManager::new();
        manager.add_group(DispatcherGroup::new(
            "carriers".to_string(),
            Algorithm::Weighted,
            vec![destination_at("192.0.2.10:5060")],
        ));
        let group = manager.get_group("carriers").unwrap();
        group.all_destinations()[0].set_address("192.0.2.99:5060".parse().unwrap());
        group.refresh_member_ips();
        assert!(
            manager.membership().republish(),
            "a moved address changes the view"
        );
        let view = manager.gateway_view();
        assert!(view.contains("192.0.2.99".parse().unwrap()));
        assert!(!view.contains("192.0.2.10".parse().unwrap()));
    }
}
