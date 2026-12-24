//! What a destination's health is known to be, and the source rows that never
//! became destinations.
//!
//! A destination is in one of four states:
//!
//! - **unprobed**: its group is not health-checked (probing off, or no prober
//!   running yet). It is routed to, as it always was, and `healthy` reads true.
//! - **unknown**: its group is probed but no probe has answered yet. It is a
//!   last resort: [`super::DispatcherGroup::select`] picks it only when nothing
//!   in the group is up, so a new trunk that does not answer never takes
//!   traffic from one that does, and a node that just started does not refuse
//!   calls before its first probe round trip.
//! - **up**: the last probe answered (any response but `503`, see
//!   `apply_probe_response`), or an operator marked it up.
//! - **down**: past the failure threshold, a `503` / `Retry-After`, an
//!   operator's `mark_down`, or the first probe of an unknown destination
//!   failing: a destination that has never answered has nothing for the
//!   threshold to protect, which exists to keep one lost probe from taking a
//!   working trunk out.
//!
//! The state is one atomic, so selection stays a lock-free load.

use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{Duration, Instant, SystemTime};

use arc_swap::ArcSwap;
use tracing::{debug, info, warn};

/// The health of one destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthState {
    /// The group is not health-checked.
    Unprobed,
    /// Probed, but no probe has answered yet.
    Unknown,
    /// The last probe answered, or an operator marked it up.
    Up,
    /// Probes failed, a `503` / `Retry-After`, or an operator marked it down.
    Down,
}

impl HealthState {
    /// The name scripts and the admin API see.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unprobed => "unprobed",
            Self::Unknown => "unknown",
            Self::Up => "up",
            Self::Down => "down",
        }
    }

    /// Whether this state counts as healthy: up, or not probed at all.
    pub fn is_healthy(self) -> bool {
        matches!(self, Self::Up | Self::Unprobed)
    }

    fn to_raw(self) -> u8 {
        match self {
            Self::Unprobed => 0,
            Self::Unknown => 1,
            Self::Up => 2,
            Self::Down => 3,
        }
    }

    fn from_raw(raw: u8) -> Self {
        match raw {
            1 => Self::Unknown,
            2 => Self::Up,
            3 => Self::Down,
            _ => Self::Unprobed,
        }
    }
}

/// A [`HealthState`] in one atomic.
#[derive(Debug)]
pub(super) struct HealthCell(AtomicU8);

impl HealthCell {
    pub(super) fn new() -> Self {
        Self(AtomicU8::new(HealthState::Unprobed.to_raw()))
    }

    pub(super) fn load(&self) -> HealthState {
        HealthState::from_raw(self.0.load(Ordering::Relaxed))
    }

    pub(super) fn store(&self, state: HealthState) {
        self.0.store(state.to_raw(), Ordering::Relaxed);
    }

    /// Move an unprobed destination to unknown, when a prober takes its group
    /// on. One a prober already judged keeps its verdict, so a group replaced
    /// by a reconcile does not forget what it learned.
    pub(super) fn begin_probing(&self) {
        let _ = self.0.compare_exchange(
            HealthState::Unprobed.to_raw(),
            HealthState::Unknown.to_raw(),
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
    }
}

/// The outcome of the last health probe of a destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeRecord {
    /// The response's status code, or `None` when nothing answered (a timeout
    /// or a connect / transport failure).
    pub status: Option<u16>,
    /// When the probe completed.
    pub at: SystemTime,
}

/// A destination that could not be built, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectedRow {
    /// The group it was meant for.
    pub group: String,
    /// Its SIP URI as configured.
    pub uri: String,
    /// Why it was left out (an unresolvable host, a bad transport, ...).
    pub reason: String,
}

/// The destinations left out of the dispatcher, from `siphon.yaml` (once, at
/// start-up) and from the gateway source (replaced on every poll).
///
/// Swapped whole, so a script reading it never takes a lock.
pub(super) struct RejectedRows {
    configured: ArcSwap<Vec<RejectedRow>>,
    source: ArcSwap<Vec<RejectedRow>>,
}

impl RejectedRows {
    pub(super) fn new() -> Self {
        Self {
            configured: ArcSwap::from_pointee(Vec::new()),
            source: ArcSwap::from_pointee(Vec::new()),
        }
    }

    pub(super) fn set_configured(&self, rows: Vec<RejectedRow>) {
        self.configured.store(std::sync::Arc::new(rows));
    }

    pub(super) fn set_source(&self, rows: Vec<RejectedRow>) {
        self.source.store(std::sync::Arc::new(rows));
    }

    /// Every rejected row: configuration first, then the source.
    pub(super) fn all(&self) -> Vec<RejectedRow> {
        let configured = self.configured.load();
        let source = self.source.load();
        configured.iter().chain(source.iter()).cloned().collect()
    }
}

impl super::Destination {
    /// Its group stopped being probed: back in service as unprobed, with the
    /// failure count and any `Retry-After` cooldown cleared, since no prober
    /// is left to judge it again.
    pub(crate) fn end_probing(&self) {
        self.mark_up();
        self.health.store(HealthState::Unprobed);
    }
}

impl super::DispatcherManager {
    /// The destinations `siphon.yaml` named that could not be built, recorded
    /// once at start-up.
    pub fn set_configured_rejected(&self, rows: Vec<RejectedRow>) {
        self.rejected.set_configured(rows);
    }

    /// The gateway source's rows that could not be used on its last poll.
    pub fn set_source_rejected(&self, rows: Vec<RejectedRow>) {
        self.rejected.set_source(rows);
    }

    /// Every destination left out of the dispatcher, and why: configuration
    /// first, then the source's last poll. Lock-free.
    pub fn rejected(&self) -> Vec<RejectedRow> {
        self.rejected.all()
    }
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
pub(super) fn apply_probe_response(
    dest: &super::Destination,
    response: Option<&crate::sip::message::SipMessage>,
    failure_threshold: u32,
) {
    dest.record_probe(response.and_then(|response| response.status_code()));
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
    if dest.state() == HealthState::Down {
        info!(uri = %dest.uri, "destination recovered");
    }
    dest.record_success();
}

/// Record a probe failure and, past threshold (or on an explicit `Retry-After`
/// cooldown), mark the destination down and try a different resolved IP next
/// probe.
fn record_probe_failure(
    dest: &super::Destination,
    failure_threshold: u32,
    cooldown: Option<Duration>,
) {
    let count = dest.record_failure();
    debug!(
        uri = %dest.uri,
        failures = count,
        cooldown_secs = cooldown.map(|c| c.as_secs()),
        "destination probe failed"
    );

    // A Retry-After is an explicit directive — honor it immediately, without
    // waiting for the consecutive-failure threshold. So is a destination that
    // has never answered: the threshold keeps one lost probe from taking out a
    // trunk known to work, and there is no such record to protect. Otherwise
    // fall back to the usual threshold gate.
    let never_answered = dest.state() == HealthState::Unknown;
    if cooldown.is_none() && !never_answered && count < failure_threshold {
        return;
    }

    if dest.state() != HealthState::Down {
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
