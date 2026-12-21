//! Prometheus metrics for SIPhon.
//!
//! Exposes counters, histograms, and gauges for SIP traffic, transactions,
//! registrations, dialogs, and transport connections. Metrics are collected
//! inline (at the call site) and scraped via the HTTP admin API `/metrics`.

pub mod accept;
pub mod admission;
pub mod cache;
pub mod custom;
mod diameter_inbound;
pub mod enum_servers;
pub mod event_lag;
pub mod glibc;
pub mod ipsec;
pub mod li;
pub mod log_writer;
pub mod pool_connect;
mod python_stats;
pub mod rate_limit;
pub mod registrar_backend;
pub mod send_queue;
pub mod stale_shed;
pub mod subscribe_notify;
pub mod timer;

use std::sync::{Arc, OnceLock};

use prometheus::{
    CounterVec, Encoder, Gauge, GaugeVec, Histogram, HistogramOpts, HistogramVec, IntCounter,
    IntCounterVec, IntGauge, IntGaugeVec, Opts, Registry, TextEncoder,
};
use tracing::error;

use self::custom::CustomMetrics;

/// Global metrics registry — initialized once at startup.
static METRICS: OnceLock<SiphonMetrics> = OnceLock::new();

/// Custom metrics registered by Python scripts.
static CUSTOM_METRICS: OnceLock<Arc<CustomMetrics>> = OnceLock::new();

/// When metrics were initialised, i.e. process start for uptime purposes.
///
/// Kept here rather than threaded through the dispatcher because both the 30 s
/// sweep and the admin snapshot publish uptime, and a second source of truth is
/// how the gauge ended up reading zero forever in the first place.
static STARTED_AT: OnceLock<std::time::Instant> = OnceLock::new();

/// Held by every test that sets `siphon_registrations_active` and reads it
/// back: the gauge is one global, and tests run in parallel.
#[cfg(test)]
pub(crate) static REGISTRATIONS_GAUGE_TEST_LOCK: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

/// Access the global metrics instance. Returns `None` if not initialized.
pub fn metrics() -> Option<&'static SiphonMetrics> {
    METRICS.get()
}

/// Try to access the global metrics (returns None before init).
/// Alias for `metrics()`.
pub fn try_metrics() -> Option<&'static SiphonMetrics> {
    METRICS.get()
}

mod startup;
pub use diameter_inbound::*;
pub use python_stats::update_python_stats;
pub use startup::init;

/// Access the custom metrics store (for script-defined metrics).
/// Returns `None` before `init()` is called.
pub fn custom_metrics() -> Option<&'static Arc<CustomMetrics>> {
    CUSTOM_METRICS.get()
}

/// Which way a SIP message crossed the wire, as the `direction` label on
/// [`SiphonMetrics::record_request`] / [`SiphonMetrics::record_response`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// Received from a peer.
    In,
    /// Sent to a peer.
    Out,
}

impl Direction {
    pub fn as_str(self) -> &'static str {
        match self {
            Direction::In => "in",
            Direction::Out => "out",
        }
    }

    const fn index(self) -> usize {
        match self {
            Direction::In => 0,
            Direction::Out => 1,
        }
    }
}

/// Label values for the `method` dimension of `siphon_requests_total`, in the
/// order [`method_index`] maps to.
///
/// `Method::Extension(_)` collapses into the single `OTHER` bucket rather than
/// passing the token through. The method is read straight off the request line,
/// so a peer that sends `FOO1 sip:… SIP/2.0`, `FOO2 …`, … would otherwise mint
/// an unbounded number of Prometheus series through the scrape endpoint — a
/// cardinality DoS on the monitoring stack rather than on siphon itself.
pub const METHOD_LABELS: [&str; 15] = [
    "INVITE",
    "ACK",
    "BYE",
    "CANCEL",
    "OPTIONS",
    "REGISTER",
    "INFO",
    "UPDATE",
    "PRACK",
    "SUBSCRIBE",
    "NOTIFY",
    "REFER",
    "MESSAGE",
    "PUBLISH",
    "OTHER",
];

/// Label values for the `class` dimension of `siphon_responses_total`.
pub const CLASS_LABELS: [&str; 6] = ["1xx", "2xx", "3xx", "4xx", "5xx", "6xx"];

/// Index into [`METHOD_LABELS`] for a parsed method.
fn method_index(method: &crate::sip::message::Method) -> usize {
    use crate::sip::message::Method;
    match method {
        Method::Invite => 0,
        Method::Ack => 1,
        Method::Bye => 2,
        Method::Cancel => 3,
        Method::Options => 4,
        Method::Register => 5,
        Method::Info => 6,
        Method::Update => 7,
        Method::Prack => 8,
        Method::Subscribe => 9,
        Method::Notify => 10,
        Method::Refer => 11,
        Method::Message => 12,
        Method::Publish => 13,
        Method::Extension(_) => 14,
    }
}

/// Index into [`CLASS_LABELS`] for a status code. Anything outside 100–699 is
/// clamped into the nearest real class rather than dropped, so a malformed
/// status line still lands somewhere countable.
fn class_index(status_code: u16) -> usize {
    ((status_code / 100).clamp(1, 6) - 1) as usize
}

/// What an already-serialized SIP frame turned out to be.
enum Frame {
    /// Index into [`METHOD_LABELS`].
    Request(usize),
    Response(u16),
}

/// Classify a serialized SIP frame from its start line alone.
///
/// The outbound counting point sits below serialization (it is the only place
/// *everything* siphon emits passes through — relayed requests, UAC keepalives
/// and outbound REGISTERs never touch the typed reply helpers), so the kind has
/// to be recovered from the bytes. This reads the start line only: no parse, no
/// allocation, no copy.
///
/// Returns `None` for anything that is not a SIP start line, which is how
/// double-CRLF keepalives stay out of the counters.
fn classify_frame(data: &[u8]) -> Option<Frame> {
    // Response: "SIP/2.0 <code> <reason>". Only siphon's own serializer feeds
    // this path, so the version token is always canonical.
    if let Some(rest) = data.strip_prefix(b"SIP/2.0 ") {
        let digits = rest.get(..3)?;
        if !digits.iter().all(u8::is_ascii_digit) {
            return None;
        }
        let code = u16::from(digits[0] - b'0') * 100
            + u16::from(digits[1] - b'0') * 10
            + u16::from(digits[2] - b'0');
        return Some(Frame::Response(code));
    }

    // Request: "<METHOD> <request-uri> SIP/2.0". Method names are case-sensitive
    // (RFC 3261 §7.1) and we emit them canonically, so an exact byte match is
    // correct. Anything unrecognised (including a genuinely empty token) lands
    // in OTHER rather than minting a series.
    let end = data.iter().position(|&byte| byte == b' ')?;
    let token = data.get(..end)?;
    if token.is_empty() {
        return None;
    }
    let index = METHOD_LABELS
        .iter()
        .position(|label| label.as_bytes() == token)
        .unwrap_or(METHOD_LABELS.len() - 1);
    Some(Frame::Request(index))
}

/// All SIPhon metrics in one struct for easy access.
pub struct SiphonMetrics {
    pub registry: Registry,

    // --- Request counters ---
    pub requests_total: IntCounterVec,
    pub responses_total: IntCounterVec,

    /// Pre-resolved children of `requests_total`, indexed by
    /// `method_index(m) * 2 + direction.index()`.
    ///
    /// These exist because this is the only per-SIP-message counter in the
    /// process. `IntCounterVec::with_label_values` takes an `RwLock` read and
    /// hashes the label slice on every call; at 30k cps that is 60k lock+hash
    /// per second on the hot path for a value that can be an array index. Every
    /// child is materialised at startup, so each series is also present (as a
    /// zero) from the first scrape — `rate()` works immediately instead of
    /// returning "no data" until the first message of that kind arrives.
    requests_by_method: [IntCounter; METHOD_LABELS.len() * 2],

    /// Pre-resolved children of `responses_total`, indexed by
    /// `class_index(code) * 2 + direction.index()`. Same rationale as
    /// [`Self::requests_by_method`].
    responses_by_class: [IntCounter; CLASS_LABELS.len() * 2],

    // --- Transaction gauges ---
    pub transactions_active: IntGauge,

    /// In-flight UAC requests (NAT keepalive / health probe) awaiting a
    /// response.  Climbs without bound if pending entries are not swept —
    /// watch this to confirm the sweep is keeping the `UacSender` map drained.
    pub uac_pending_requests: IntGauge,

    /// Live proxy dialog-key entries (one per INVITE awaiting/within its 2xx
    /// ACK window).  Returns to ~0 when call setup is idle; a monotonic climb
    /// means completed-call dialog keys are leaking (`by_dialog_key`).
    pub proxy_dialog_sessions: IntGauge,

    /// CDRs dropped because a sink's channel was full or closed, labelled by
    /// sink. Per sink because the point of configuring several is that one
    /// falling behind does not cost the others anything — an unlabelled total
    /// cannot tell you which one is losing records.
    pub cdr_dropped_total: IntCounterVec,
    /// Live `cdr.auto_emit` per-call tracking entries (INVITE → answer → BYE).
    /// Returns to ~0 when calls are idle; a monotonic climb under a steady,
    /// completed-call workload means a call teardown hook isn't draining the
    /// `cdr_sessions` store. Zero when `cdr.auto_emit` is off.
    pub cdr_sessions: IntGauge,

    /// Live Rf offline-charging accounting sessions (ACR-START without a
    /// matching ACR-STOP). Returns to ~0 when calls are idle; a monotonic climb
    /// under a steady, completed-call workload means an ACR-STOP hook (or the
    /// interim-timer max-lifetime backstop) isn't draining the session table.
    /// Zero when `rf.enabled` is off.
    pub rf_sessions: IntGauge,

    /// Live Ro online-charging sessions (CCR-INITIAL without a matching
    /// CCR-TERMINATION). A monotonic climb under a steady, completed-call
    /// workload means a call teardown hook isn't draining the credit sessions.
    /// Zero when `ro.enabled` is off.
    pub ro_sessions: IntGauge,

    /// Sessions with a remembered lawful-intercept matching decision.
    ///
    /// The dispatcher decides once per session rather than per message, and
    /// keys that on the Call-ID — which the peer chooses. This is what makes
    /// the bound observable: it must track live dialogs and fall back, never
    /// climb monotonically. Pinned at the cap means the map is being cleared
    /// repeatedly, which is the signature of a Call-ID flood.
    pub li_remembered_sessions: IntGauge,

    /// Live SUBSCRIBE dialogs in the L1 `subscribe_state` store.  A monotonic
    /// climb under a steady subscribe/expire workload means expired dialogs
    /// are leaking (L1 has no TTL; the sweep reaps them).
    pub subscribe_dialogs: IntGauge,

    /// Live P-CSCF IPsec SA pairs in the `IpsecManager` (one per registered
    /// UE binding; each backs 4 XFRM states + 4 policies).  A monotonic climb
    /// under a steady REGISTER/expire workload means abandoned-UE SAs are
    /// leaking — the sweep reaps them on their own hard-lifetime + grace.
    pub ipsec_sa_pairs: IntGauge,

    // --- Registrar ---
    pub registrations_active: IntGauge,
    pub registrar_refusals_total: IntCounterVec,
    /// Registrar keys whose latest write-through has not reached the backend.
    pub registrar_backend_queue_depth: IntGauge,
    /// Age of the longest-waiting write-through, 0 when nothing is pending.
    pub registrar_backend_oldest_pending_seconds: IntGauge,
    /// Write-throughs replaced by a newer write to the same key.
    pub registrar_backend_coalesced_total: IntCounter,
    /// Write-throughs discarded without reaching the backend.
    pub registrar_backend_dropped_total: IntCounterVec,
    /// Time `count_aors` spent queued behind the writes ahead of it.
    pub registrar_count_aors_queue_wait_seconds: Histogram,
    /// End-to-end time for `count_aors`, queue wait included.
    pub registrar_count_aors_duration_seconds: Histogram,

    // --- Dialog gauges ---
    /// Active SIP dialogs, defined as `proxy_dialog_sessions + b2bua_calls_active`.
    ///
    /// A single number here conflates two unrelated things — a proxy retains a
    /// dialog-key entry per answered call it routed, while a B2BUA owns a
    /// `CallActor` per bridged call — so prefer the two component gauges when
    /// you care which side the load is on. This stays as the rolled-up total.
    pub dialogs_active: IntGauge,

    /// Active B2BUA calls (`CallActorStore::count()`) — the B2BUA half of
    /// `dialogs_active`.
    pub b2bua_calls_active: IntGauge,

    // --- Connection gauges ---
    /// Live inbound connections per stream transport (`TCP`/`TLS`/`WS`/`WSS`/`SCTP`).
    ///
    /// UDP is deliberately absent rather than reported as zero: it is
    /// connectionless, so there is no connection to count, and a zero here would
    /// read as "no UDP traffic" instead of "not a meaningful question".
    pub connections_active: GaugeVec,

    // --- Uptime ---
    pub uptime_seconds: Gauge,

    // --- Memory (jemalloc stats — the precise leak signal) ---
    /// Live bytes allocated by the application (`jemalloc stats.allocated`).
    /// Steady growth under constant load is a real leak — unlike RSS, this
    /// excludes allocator retention/fragmentation.  Alert on this.
    pub memory_allocated_bytes: IntGauge,
    /// Physical pages backing the allocator (`stats.resident`) — RSS-like.
    pub memory_resident_bytes: IntGauge,
    /// Bytes in active pages (`stats.active`).
    pub memory_active_bytes: IntGauge,
    /// Virtual memory retained by the allocator, not returned to the OS
    /// (`stats.retained`).  Explains RSS sitting above `allocated`.
    pub memory_retained_bytes: IntGauge,
    /// Total mapped bytes (`stats.mapped`).
    pub memory_mapped_bytes: IntGauge,
    /// Allocator bookkeeping — arena headers, extent structures, bin metadata
    /// (`stats.metadata`).  Scales with arena count, which jemalloc defaults to
    /// `4 x ncpus`, so on a many-core box this is the part of RSS that is
    /// neither live data nor retained pages and is the one to read before
    /// reaching for `narenas`.
    pub memory_metadata_bytes: IntGauge,
    /// Currently-allocated CPython memory blocks (`sys.getallocatedblocks()`).
    /// Python objects use CPython's own allocator (mimalloc on free-threaded
    /// builds), NOT jemalloc — so this is the leak signal for the *Python* side
    /// (script globals, leaked `Py<>` references) that `memory_allocated_bytes`
    /// cannot see. Steady growth at a flat, completed-call workload is a leak.
    pub python_allocated_blocks: IntGauge,

    // --- Script execution ---
    /// Python handler invocations that raised. Incremented by
    /// `dispatcher::record_script_error` alongside the `error!` log, so the
    /// counter and the logs cannot disagree.
    ///
    /// There is deliberately no matching `script_executions_total`: handler
    /// volume is already covered by `pyexec_jobs_completed_total`, and a
    /// per-handler labelled counter would put a label-map lookup on the
    /// request path to say the same thing.
    pub script_errors_total: IntCounter,

    // --- Synchronous Python executor pool (handler dispatch) ---
    /// Live worker-thread count of the synchronous Python executor pool. The
    /// pool is elastic: this grows from the core size toward `pyexec_pool_max`
    /// under load and never shrinks. Saturation = `pyexec_inflight == pyexec_pool_size`.
    pub pyexec_pool_size: IntGauge,
    /// Configured hard ceiling on executor worker threads. When `pyexec_pool_size`
    /// reaches this and stays saturated, the pool can no longer absorb more
    /// blocking handlers — the watchdog's abort condition.
    pub pyexec_pool_max: IntGauge,
    /// Handler jobs currently executing on a pool worker. Pinned at
    /// `pyexec_pool_size` means the pool is fully saturated — every worker is
    /// busy and new work is queueing. Sampled by the pool watchdog.
    pub pyexec_inflight: IntGauge,
    /// Handler jobs waiting in the pool's bounded queue. A sustained climb means
    /// handlers are not draining fast enough (blocking I/O, a wedged backend).
    /// Sampled by the pool watchdog.
    pub pyexec_queue_depth: IntGauge,
    /// Asyncio driver loops pinned by a blocking call, so every coroutine on
    /// them is stopped while the executor pool still looks healthy. A script
    /// API that blocks (Diameter, HTTP auth, DNS) runs on the loop thread when
    /// called from inside an `async def`. Equal to the driver count means no
    /// coroutine in the process is progressing.
    pub async_drivers_stalled: IntGauge,
    /// `async def` handler coroutines handed to an asyncio driver that have
    /// not settled yet. A request handler awaiting costs one of these, not an
    /// executor worker, so this is the figure that grows with slow backends.
    pub async_coroutines_pending: IntGauge,
    /// Event-handler jobs whose caller stopped waiting but which are still
    /// running on a worker, and always will be if they never return.
    ///
    /// A background drain loop bounds its *wait* on a handler, not the job.
    /// An async handler ends at `script.handler_timeout_secs`; a synchronous
    /// one cannot be interrupted from Rust at all, so it keeps its worker for
    /// the life of the process. That worker is really gone, which is why
    /// `pyexec_inflight` still counts it — this counter is how you tell the
    /// difference between a busy pool and one that has permanently lost
    /// workers to handlers that never came back.
    pub pyexec_jobs_abandoned_total: IntCounter,
    /// Handler jobs completed by the pool. With `pyexec_inflight` pinned at the
    /// pool size, a flat `completed` rate is the precise signal that the pool
    /// has wedged (zero forward progress) — what the watchdog aborts on.
    pub pyexec_jobs_completed_total: IntCounter,
    /// Handler jobs shed because the pool's bounded queue was full (load-shed
    /// under overload). Non-zero means inbound work was dropped; the SIP client
    /// retransmits. Alert on a sustained rate.
    pub pyexec_jobs_shed_total: IntCounter,

    // --- Auth (HTTP backend) ---
    /// HTTP-auth credential lookups served from the in-process HA1 cache
    /// instead of a blocking backend fetch (`auth.http.cache_ttl_secs`). A high
    /// hit ratio is what keeps a registration storm from translating 1:1 into
    /// blocking HTTP on the executor pool.
    pub auth_ha1_cache_hits_total: IntCounter,

    // --- Provisioning sources (gateway.backend / registrant.backend) ---
    /// When the gateway source was last read, as Unix seconds. **Alert on its
    /// age**, not on its value: a node whose controller went down keeps serving
    /// the last set it read, correctly and indefinitely, so nothing else says
    /// the carriers on this node are hours stale. 0 until the first successful
    /// read, which is the state a node that booted against a dead controller is
    /// in — it has no carriers at all.
    pub gateway_source_last_success_timestamp_seconds: IntGauge,
    /// Gateway-source reads that failed. Alert on a sustained `rate() > 0`; the
    /// timestamp above says how long it has been going on.
    pub gateway_source_failures_total: IntCounter,
    /// When the registrant source was last read, as Unix seconds. Same contract
    /// as the gateway pair, tracked separately because they fail separately: a
    /// node can route over stale carriers with current trunk registrations, or
    /// the reverse.
    pub registrant_source_last_success_timestamp_seconds: IntGauge,
    /// Registrant-source reads that failed.
    pub registrant_source_failures_total: IntCounter,
    /// Trunks dropped because their `hold_secs` ran out with the source unreadable.
    pub registrant_source_standdowns_total: IntCounter,

    // --- Security / abuse (failed_auth_ban scanner protection) ---
    /// Source IPs currently auto-banned. Pruned periodically; trusted_cidrs are
    /// never counted. Alert on a sustained rise to spot a scanning campaign.
    pub banned_ips: IntGauge,
    /// Total challenges issued because the request carried no credentials — the
    /// RFC 3261 §22.2 opening leg of challenge-response. Counted for visibility
    /// whether or not `failed_auth_ban.missing_credentials_weight` acts on it
    /// (it is 0 by default), so a scanning campaign is still measurable.
    pub auth_failures_total: IntCounter,
    /// Total TLS/WSS/WS handshakes that failed or timed out before completing,
    /// each recorded toward the auto-ban. These are TCP-validated source IPs
    /// (no spoofing), so a sustained rise is an unambiguous scanning campaign.
    pub handshake_failures_total: IntCounter,
    /// Total digest attempts carrying present-but-invalid credentials (wrong
    /// password), a username the backend denied, or a forged/stale/replayed
    /// nonce, each recorded toward the auto-ban as a high-confidence signal.
    /// Distinct from `auth_failures_total` (credential-less first legs) and from
    /// `auth_backend_errors_total` (the backend never answered).
    pub credential_failures_total: IntCounter,
    /// Total credential checks that could not be decided because the credential
    /// source did not answer — HTTP auth backend timeout / connection failure,
    /// or no usable backend configured. Never counted toward the auto-ban: an
    /// outage of our own backend is not evidence about the peer, and treating it
    /// as one banned real subscribers two REGISTER retries into an outage.
    ///
    /// **Alert on this.** A non-zero rate means authentication is failing open
    /// into 401s for everyone, and it is otherwise invisible — it used to be
    /// indistinguishable from a password brute-force.
    pub auth_backend_errors_total: IntCounter,
    /// Total non-SIP / unparseable messages received on a stream transport
    /// (TCP/TLS) and dropped, each recorded toward the auto-ban. Excludes
    /// incomplete-but-plausible frames, empty connections, and CRLF keepalives.
    pub malformed_messages_total: IntCounter,
    /// Total inbound payloads dropped before the SIP parser because they cannot
    /// be a SIP message under any reading, by `reason`:
    ///
    /// - `whitespace` — stray CR / LF / SP only (RFC 3261 §7.5).
    /// - `all_nul` — an all-NUL UDP datagram. No RFC defines this as a
    ///   keepalive (RFC 5626 §4.4.1 is CRLF or STUN), but it is a common vendor
    ///   NAT keepalive: a few bytes poked at a registered contact every several
    ///   seconds for as long as the registration lives.
    /// - `too_short` — a UDP datagram with fewer bytes than the shortest SIP
    ///   start line the grammar permits.
    ///
    /// Deliberately **not** a security signal, and never scored toward the
    /// auto-ban: the dominant source is a well-behaved peer holding a NAT
    /// pinhole open. The counter exists so the volume stays visible now that
    /// these drop at TRACE instead of WARN — a step change in `all_nul` means a
    /// peer changed behaviour, and a `too_short` rate with no keepalive behind
    /// it is worth one TRACE session.
    pub non_sip_datagrams_dropped_total: IntCounterVec,
    /// Inbound stream connections refused by `security.connection_limits`,
    /// labelled by which ceiling refused them (`handshakes_per_source`,
    /// `handshakes`, `connections_per_source`, `connections`).
    ///
    /// A rising `connections_per_source` is the one to read carefully: it can
    /// equally mean one source is misbehaving or that a carrier NAT legitimately
    /// fronts more registrations than the ceiling allows. `handshakes` rising is
    /// unambiguous — the box is at its concurrent-handshake ceiling.
    pub connections_refused_total: IntCounterVec,
    /// Outbound SIP messages the router refused because no transport serves
    /// that egress on this node, by `transport`.
    ///
    /// Only `sctp` can reach this today: siphon's SCTP transport writes to
    /// associations it accepted, so a node with no `listen.sctp` (or a binary
    /// built without the `sctp` feature) has no outbound SCTP path, and a
    /// message routed at one is refused rather than queued for a reader that
    /// does not exist. Any non-zero value is a configuration error — something
    /// (a script `next_hop` carrying `;transport=sctp`, a stored binding, a
    /// subscription's remote target) is steering traffic at a transport this
    /// node cannot originate.
    pub outbound_unserved_total: IntCounterVec,
    /// Inbound stream connections currently established across all sources.
    pub stream_connections_active: IntGauge,
    /// Inbound handshakes (TLS/WS) plus first-line sniffs currently in flight.
    /// Sits near zero on a healthy edge; a sustained non-zero value is a flood.
    pub handshakes_in_flight: IntGauge,
    /// Total inbound requests whose topmost Via carried no `branch` parameter,
    /// so no server transaction could be keyed for them (RFC 3261 §8.1.1.7
    /// makes it mandatory). siphon has no RFC 2543 legacy matching, so these
    /// are processed statelessly: their retransmissions are not absorbed and
    /// each one runs the script again. A non-zero rate means a legacy or
    /// broken peer is on the network.
    pub requests_without_branch_total: IntCounter,
    /// Total inbound UDP datagrams that exactly filled the receive buffer, so
    /// the kernel may have discarded a tail siphon will never see. RFC 3261
    /// §18.1.1 requires a UAC to switch to a congestion-controlled transport
    /// well before this size, so a non-zero value means a peer is sending
    /// oversized UDP — the messages are still processed, and a truncated one is
    /// then refused by the parser's Content-Length check rather than acted on.
    pub udp_datagrams_at_buffer_limit_total: IntCounter,
    /// Total inbound requests dropped because the source's User-Agent matched a
    /// `security.scanner_block` signature (sipvicious, friendly-scanner, …).
    pub scanner_blocked_total: IntCounter,
    /// Total inbound requests dropped because the source exceeded
    /// `security.rate_limit.max_requests` within the window (PIKE-style flood
    /// protection). trusted_cidrs are never counted.
    pub rate_limited_total: IntCounter,
    /// Total kernel-firewall (nf_tables) commands dropped before reaching the
    /// netlink actor because its queue was full — only plausible under a ban
    /// storm. The userspace ACL still enforces the dropped ban; a sustained
    /// rate means kernel enforcement is lagging the ban rate.
    pub firewall_commands_dropped_total: IntCounter,
    /// Total kernel-firewall (nf_tables) netlink commands that failed. Any
    /// non-zero rate means bans are NOT being enforced in the kernel (ruleset
    /// deleted out from under siphon, capability lost, nf_tables broken) —
    /// alert on it; the userspace ACL is the only enforcement left.
    pub firewall_command_failures_total: IntCounter,
    /// Times siphon found its nf_tables objects deleted or recreated underneath
    /// it — typically an operator reloading the table that holds them — and
    /// re-declared them. Expected once per such reload; a rate with no deploys
    /// behind it means something keeps rewriting the ruleset.
    pub firewall_redeclared_total: IntCounter,

    // --- Diameter ---
    pub diameter_peers_connected: IntGauge,
    /// Per-peer connection state, 0/1, keyed on the configured peer name (or the
    /// asserted `Origin-Host` for an inbound accepted peer).
    ///
    /// [`diameter_peers_connected`](Self::diameter_peers_connected) is a bare
    /// count, so "1 peer connected" cannot say *which* — the question that
    /// matters on a node with an HSS and an OCS, where losing either is a
    /// different outage. Every configured peer is pre-created at 0, so a peer
    /// that has never connected reads as down rather than being absent.
    pub diameter_peer_up: IntGaugeVec,
    pub diameter_requests_total: IntCounterVec,
    /// Total Diameter answers received, by command and Result-Code.
    ///
    /// **Alert on the non-2xxx rate.**
    /// [`diameter_request_errors_total`](Self::diameter_request_errors_total)
    /// counts only transport failures — a write that blocked, a dropped channel,
    /// a timeout. An answer that *arrives* carrying 4012 CREDIT_LIMIT_REACHED or
    /// 5012 UNABLE_TO_COMPLY is a successful round trip by that measure, so an
    /// OCS refusing every single CCR showed up as "errors: 0". This is the
    /// counter that distinguishes "the peer is unreachable" from "the peer is
    /// answering, and saying no".
    pub diameter_answers_total: IntCounterVec,
    pub diameter_request_errors_total: IntCounterVec,
    pub diameter_request_duration_seconds: HistogramVec,
    pub diameter_watchdog_failures_total: IntCounter,
    /// Requests a reacting node abated on an overload report (RFC 7683),
    /// by the reporting node.
    pub diameter_overload_abated_total: IntCounterVec,
    /// The reduction in force, in percent, by role (`reacting`: a report
    /// received, `reporting`: this node's own) and node.
    pub diameter_overload_reduction_percent: IntGaugeVec,
    /// OC-OLR AVPs handled, by direction (`received`, `sent`).
    pub diameter_overload_olr_total: IntCounterVec,
    /// Requests sent again to another peer (`reason`: `too_busy`,
    /// `unable_to_deliver`, `timeout`, `peer_failed`, `abated`).
    pub diameter_retries_total: IntCounterVec,

    // --- Diameter, inbound (server / DRA role) ---
    //
    // The four metrics above are all client-side: requests siphon *sends* and
    // answers it *receives*. A node in a server role — the `diameter.listen`
    // DRA, an outbound serving connection, an `@diameter.on_request` handler
    // answering an HSS-initiated RTR — carried none of its traffic in any
    // metric at all, so its entire inbound load was invisible.
    /// Total Diameter requests received and dispatched, by command.
    pub diameter_inbound_requests_total: IntCounterVec,
    /// Total Diameter answers siphon *emitted* as a server, by command and
    /// Result-Code.
    ///
    /// **Alert on the 3002 rate.** `DIAMETER_UNABLE_TO_DELIVER` here is siphon's
    /// own fallback for "no `@diameter.on_request` handler matched, or the
    /// handler returned `None`", which is a script gap rather than a peer
    /// problem — the peer sees a rejection either way, and nothing else records
    /// that siphon is the one rejecting.
    pub diameter_inbound_answers_total: IntCounterVec,
    /// Time from an inbound request being dispatched to its answer being
    /// written back, by command — script handler time included, since that is
    /// what the peer is waiting on.
    pub diameter_inbound_duration_seconds: HistogramVec,

    // --- Ro online charging (TS 32.299) ---
    /// Total calls refused credit by the OCS, by Result-Code.
    ///
    /// **Alert on this.** A denial is a call that did not happen, and it is
    /// invisible everywhere else: the CCR/CCA round trip succeeded, no SIP error
    /// counter moves, and the only trace was an `info!` line.
    pub ro_denials_total: IntCounterVec,
    /// Total established calls torn down mid-session on credit exhaustion, by
    /// reason. The `no_teardown_hook` label is the one to watch: it means credit
    /// ran out, siphon had nothing wired to enforce it, and the call kept running
    /// unpaid.
    pub ro_credit_teardowns_total: IntCounterVec,

    // --- RTPEngine health ---
    pub rtpengine_instances_up: IntGauge,
    pub rtpengine_instances_total: IntGauge,
    pub rtpengine_instance_up: IntGaugeVec,

    // --- SBI (5G N5/Npcf) ---
    /// Active N5/Npcf app-sessions this NF created and has not yet deleted. A
    /// steady climb under flat call rate is a session leak (a missed
    /// delete_session — e.g. the early-media Rx/N5 session stranded at the PCF).
    pub sbi_npcf_app_sessions_active: IntGauge,

    // --- glibc allocator (C-side / CPython raw domain) ---
    // The pool jemalloc and CPython's mimalloc cannot see. Sourced from
    // `malloc_info(3)` (all arenas), not `mallinfo2` (main arena only).
    /// Total OS memory held by glibc malloc across all arenas (non-mmap). The
    /// resident "dark pool"; where free-threaded-CPython per-thread 64 MB
    /// arenas show up. The C-side analogue of `siphon_memory_resident_bytes`.
    pub glibc_system_bytes: IntGauge,
    /// Live (allocated, not freed) C-side bytes = system − free. A steady climb
    /// here under flat load is a genuine raw-domain leak — the alert signal.
    pub glibc_in_use_bytes: IntGauge,
    /// Free/retained bytes inside the arenas. High free + high system + flat
    /// in_use = arena retention (tune arena_max / malloc_trim), not a leak.
    pub glibc_free_bytes: IntGauge,
    /// Bytes served by mmap (large allocations), separate from the arenas.
    pub glibc_mmap_bytes: IntGauge,
    /// Number of arenas (heaps). Each is a ~64 MB reservation; a rising count
    /// is per-thread-arena proliferation under free-threaded concurrency.
    pub glibc_arena_count: IntGauge,

    // --- External remote-control plane ---
    /// Live control-plane connections per app (drains to 0 on disconnect).
    pub control_connections: IntGaugeVec,
    /// Live controlled calls (handed over, not yet ended) per app — a
    /// drain-to-zero gauge, the control-plane analogue of proxy_dialog_sessions.
    pub control_controlled_calls: IntGaugeVec,
    /// Commands applied, by app + verb.
    pub control_commands_total: IntCounterVec,
    /// Events dropped by slow-consumer backpressure, by app.
    pub control_events_dropped_total: IntCounterVec,
    /// Control-plane auth failures (bad/missing token on the upgrade).
    pub control_auth_failures_total: IntCounter,
    /// Handoff deadlines that fired (no controller accepted + acted in time),
    /// by app.
    pub control_handoff_timeouts_total: IntCounterVec,

    // --- SIP message capture (debug ladder) ---
    /// Messages retained by the capture ring.
    pub capture_messages_total: IntCounter,
    /// Bytes currently retained.
    pub capture_bytes: IntGauge,
    /// Calls currently retained.
    pub capture_calls: IntGauge,
    /// Messages refused because their call hit the per-call cap.
    pub capture_dropped_total: IntCounter,

    // --- Per-call pcap spool ---
    /// Frames written to capture files.
    pub pcap_spool_frames_total: IntCounter,
    /// Messages not recorded because the writer queue was full or closed.
    pub pcap_spool_dropped_total: IntCounter,
    /// Calls that were to be captured and were not: the writer's queue, the
    /// finisher backlog or the packet memory had no room to open their capture.
    pub pcap_spool_uncaptured_calls_total: IntCounter,
    /// Capture files finished (renamed to `.pcap`).
    pub pcap_spool_files_total: IntCounter,
    /// Capture files that failed to open, write, flush or finish.
    pub pcap_spool_write_errors_total: IntCounter,
    /// Calls being captured now.
    pub pcap_spool_open_calls: IntGauge,
    /// What became of the media half of a call's capture, by `outcome`:
    /// `merged` (folded into the SIP file), `left_separate` (kept beside it:
    /// `merge: false`, or the engine's file is not readable here), `missing`
    /// (no `pcap_finalized` arrived in time, the SIP file was published alone),
    /// `merge_failed` (the media file was unusable, the SIP file was published
    /// alone), `unmatched` (an engine file with no SIP capture waiting for it),
    /// `engine_error` (the engine ended it with a write error, or dropped
    /// packets, so the media file has gaps), `engine_refused` (the engine
    /// took no media capture for the call, or refused a mid-call start or
    /// stop: the call goes on, SIP only), `discarded` (the engine's file of a
    /// capture the script declined, deleted).
    pub pcap_spool_media_total: IntCounterVec,

    // --- Call rating (LCR carrier cost) ---
    /// Estimated carrier spend, by carrier and ISO 4217 currency, accumulated
    /// as calls end. Derived from the rate the routing API returned — the
    /// carrier's own rating is authoritative and will differ, so this is a
    /// trend and a budget alarm, never an invoice. Never summed across
    /// currencies; the label is what keeps them apart.
    pub call_cost_total: CounterVec,
    /// Current burn: the per-minute rate of every answered call in progress,
    /// summed by currency. Answers "what is this box costing me right now".
    pub call_spend_rate: GaugeVec,

    // --- Live log tail ---
    /// Admin log-tail streams currently attached (drains to 0 on disconnect).
    pub log_tail_streams: IntGauge,
    /// Log lines dropped because a tail consumer could not keep up. Non-zero
    /// means the operator's view has gaps, not that the node lost anything:
    /// the tail drops rather than let a slow reader reach the logging thread.
    pub log_tail_dropped_total: IntCounter,
}

impl SiphonMetrics {
    #[allow(clippy::too_many_lines)] // Permanent: SiphonMetrics::new: one registration per metric — a table, like the struct it fills
    fn new() -> Result<Self, prometheus::Error> {
        let registry = Registry::new();

        // Both counters count *wire events*, not transactions: a retransmitted
        // INVITE increments once per datagram, because retransmit detection
        // happens well downstream of the dispatch point these are taken at.
        // That is the right meaning for a receive/send counter, but it does
        // mean `requests_total` is not a call or transaction count.
        let requests_total = IntCounterVec::new(
            Opts::new(
                "siphon_requests_total",
                "SIP requests crossing the wire, including retransmissions (unknown methods bucket into OTHER)",
            ),
            &["method", "direction"],
        )?;

        let responses_total = IntCounterVec::new(
            Opts::new(
                "siphon_responses_total",
                "SIP responses crossing the wire, including retransmissions",
            ),
            &["class", "direction"],
        )?;

        // Materialise every child up front so the hot path is an array index
        // (see the field docs). Label-major, direction-minor — must match
        // `method_index(m) * 2 + direction.index()`.
        let mut request_children = Vec::with_capacity(METHOD_LABELS.len() * 2);
        for method in METHOD_LABELS {
            for direction in [Direction::In, Direction::Out] {
                request_children.push(
                    requests_total.get_metric_with_label_values(&[method, direction.as_str()])?,
                );
            }
        }
        let requests_by_method: [IntCounter; METHOD_LABELS.len() * 2] = request_children
            .try_into()
            .map_err(|_| prometheus::Error::Msg("requests_total child count mismatch".into()))?;

        let mut response_children = Vec::with_capacity(CLASS_LABELS.len() * 2);
        for class in CLASS_LABELS {
            for direction in [Direction::In, Direction::Out] {
                response_children.push(
                    responses_total.get_metric_with_label_values(&[class, direction.as_str()])?,
                );
            }
        }
        let responses_by_class: [IntCounter; CLASS_LABELS.len() * 2] = response_children
            .try_into()
            .map_err(|_| prometheus::Error::Msg("responses_total child count mismatch".into()))?;

        let transactions_active = IntGauge::new(
            "siphon_transactions_active",
            "Number of active SIP transactions",
        )?;

        let uac_pending_requests = IntGauge::new(
            "siphon_uac_pending_requests",
            "In-flight UAC requests (NAT keepalive / health probe) awaiting a response",
        )?;

        let proxy_dialog_sessions = IntGauge::new(
            "siphon_proxy_dialog_sessions",
            "Live proxy dialog-key entries (INVITEs within their 2xx ACK window)",
        )?;

        let cdr_dropped_total = IntCounterVec::new(
            Opts::new(
                "siphon_cdr_dropped_total",
                "CDRs dropped because a sink's channel was full or closed",
            ),
            &["sink"],
        )?;
        let cdr_sessions = IntGauge::new(
            "siphon_cdr_sessions",
            "Live cdr.auto_emit per-call tracking entries (INVITE to BYE)",
        )?;

        let rf_sessions = IntGauge::new(
            "siphon_rf_sessions",
            "Live Rf accounting sessions (ACR-START without a matching ACR-STOP)",
        )?;

        let ro_sessions = IntGauge::new(
            "siphon_ro_sessions",
            "Live Ro online-charging sessions (CCR-INITIAL without CCR-TERMINATION)",
        )?;

        let li_remembered_sessions = IntGauge::new(
            "siphon_li_remembered_sessions",
            "Sessions with a remembered lawful-intercept matching decision",
        )?;

        let subscribe_dialogs = IntGauge::new(
            "siphon_subscribe_dialogs",
            "Live SUBSCRIBE dialogs in the L1 subscribe_state store",
        )?;

        let ipsec_sa_pairs = IntGauge::new(
            "siphon_ipsec_sa_pairs",
            "Live P-CSCF IPsec SA pairs in the IpsecManager (4 XFRM states + 4 policies each)",
        )?;

        let registrations_active = IntGauge::new(
            "siphon_registrations_active",
            "Number of active registrations (AoR bindings)",
        )?;
        let registrar_refusals_total = IntCounterVec::new(
            Opts::new("siphon_registrar_refusals_total", "REGISTER refusals"),
            &["reason"],
        )?;
        // Pending writes are coalesced per key, so this is bounded by the AoRs
        // written since the last drain, not by the write rate.
        let registrar_backend_queue_depth = IntGauge::new(
            "siphon_registrar_backend_queue_depth",
            "Registrar keys whose latest write-through is not yet applied to the backend",
        )?;
        let registrar_backend_oldest_pending_seconds = IntGauge::new(
            "siphon_registrar_backend_oldest_pending_seconds",
            "Seconds the oldest pending registrar write-through has waited (0 when caught up)",
        )?;
        let registrar_backend_coalesced_total = IntCounter::new(
            "siphon_registrar_backend_coalesced_total",
            "Registrar write-throughs superseded by a newer write to the same key",
        )?;
        // A non-zero rate means L1 and L2 have diverged. Writes that outrun the
        // backend are held and retried, so this counts only a writer task that
        // is gone (`closed`) or an unencodable write. Alert on any of it.
        let registrar_backend_dropped_total = IntCounterVec::new(
            Opts::new(
                "siphon_registrar_backend_dropped_total",
                "Registrar write-throughs discarded before reaching the backend",
            ),
            &["command", "reason"],
        )?;
        // Two histograms rather than one, because the two causes of a slow
        // count_aors have different fixes: a long queue is drained faster, a
        // slow backend is not.
        let registrar_count_aors_queue_wait_seconds = Histogram::with_opts(
            HistogramOpts::new(
                "siphon_registrar_count_aors_queue_wait_seconds",
                "Time a count_aors request waited behind queued registrar writes",
            )
            .buckets(vec![
                0.001, 0.005, 0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
            ]),
        )?;
        let registrar_count_aors_duration_seconds = Histogram::with_opts(
            HistogramOpts::new(
                "siphon_registrar_count_aors_duration_seconds",
                "End-to-end count_aors duration in seconds, including queue wait",
            )
            .buckets(vec![
                0.001, 0.005, 0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
            ]),
        )?;

        let dialogs_active = IntGauge::new(
            "siphon_dialogs_active",
            "Active SIP dialogs (proxy dialog sessions + active B2BUA calls)",
        )?;

        let b2bua_calls_active = IntGauge::new(
            "siphon_b2bua_calls_active",
            "Number of active B2BUA calls (bridged call actors)",
        )?;

        let connections_active = GaugeVec::new(
            Opts::new(
                "siphon_connections_active",
                "Live inbound connections per stream transport (UDP is connectionless and not reported)",
            ),
            &["transport"],
        )?;

        let uptime_seconds =
            Gauge::new("siphon_uptime_seconds", "Time since SIPhon process started")?;

        let memory_allocated_bytes = IntGauge::new(
            "siphon_memory_allocated_bytes",
            "Live bytes allocated by the application (jemalloc stats.allocated) — the leak signal",
        )?;
        let memory_resident_bytes = IntGauge::new(
            "siphon_memory_resident_bytes",
            "Physical pages backing the allocator (jemalloc stats.resident)",
        )?;
        let memory_active_bytes = IntGauge::new(
            "siphon_memory_active_bytes",
            "Bytes in active pages (jemalloc stats.active)",
        )?;
        let memory_retained_bytes = IntGauge::new(
            "siphon_memory_retained_bytes",
            "Virtual memory retained by the allocator, not returned to the OS (jemalloc stats.retained)",
        )?;
        let memory_mapped_bytes = IntGauge::new(
            "siphon_memory_mapped_bytes",
            "Total mapped bytes (jemalloc stats.mapped)",
        )?;
        let memory_metadata_bytes = IntGauge::new(
            "siphon_memory_metadata_bytes",
            "Allocator bookkeeping: arena headers, extents, bin metadata (jemalloc stats.metadata)",
        )?;
        let python_allocated_blocks = IntGauge::new(
            "siphon_python_allocated_blocks",
            "Currently-allocated CPython memory blocks (sys.getallocatedblocks) — the Python-side leak signal",
        )?;

        let script_errors_total = IntCounter::new(
            "siphon_script_errors_total",
            "Total Python script execution errors",
        )?;

        let pyexec_pool_size = IntGauge::new(
            "siphon_pyexec_pool_size",
            "Live worker threads in the synchronous Python executor pool (elastic; grows to pool_max)",
        )?;
        let pyexec_pool_max = IntGauge::new(
            "siphon_pyexec_pool_max",
            "Configured hard ceiling on synchronous Python executor worker threads",
        )?;
        let pyexec_inflight = IntGauge::new(
            "siphon_pyexec_inflight",
            "Handler jobs currently executing on a Python executor pool worker",
        )?;
        let async_drivers_stalled = IntGauge::new(
            "siphon_async_drivers_stalled",
            "Asyncio driver loops pinned by a blocking call (no scheduled callback ran within the heartbeat deadline)",
        )?;
        let async_coroutines_pending = IntGauge::new(
            "siphon_async_coroutines_pending",
            "Async handler coroutines running on an asyncio driver that have not settled yet",
        )?;
        let pyexec_jobs_abandoned_total = IntCounter::new(
            "siphon_pyexec_jobs_abandoned_total",
            "Event-handler jobs whose caller gave up waiting; the job still holds its worker",
        )?;
        let pyexec_queue_depth = IntGauge::new(
            "siphon_pyexec_queue_depth",
            "Handler jobs waiting in the Python executor pool's bounded queue",
        )?;
        let pyexec_jobs_completed_total = IntCounter::new(
            "siphon_pyexec_jobs_completed_total",
            "Total handler jobs completed by the Python executor pool",
        )?;
        let pyexec_jobs_shed_total = IntCounter::new(
            "siphon_pyexec_jobs_shed_total",
            "Total handler jobs shed because the Python executor pool queue was full",
        )?;

        let auth_ha1_cache_hits_total = IntCounter::new(
            "siphon_auth_ha1_cache_hits_total",
            "Total HTTP-auth credential lookups served from the in-process HA1 cache",
        )?;

        let gateway_source_last_success_timestamp_seconds = IntGauge::new(
            "siphon_gateway_source_last_success_timestamp_seconds",
            "Unix time of the last successful read of the gateway.backend source (0 = never read; alert on its age)",
        )?;
        let gateway_source_failures_total = IntCounter::new(
            "siphon_gateway_source_failures_total",
            "Total failed reads of the gateway.backend source",
        )?;
        let registrant_source_last_success_timestamp_seconds = IntGauge::new(
            "siphon_registrant_source_last_success_timestamp_seconds",
            "Unix time of the last successful read of the registrant.backend source (0 = never read; alert on its age)",
        )?;
        let registrant_source_failures_total = IntCounter::new(
            "siphon_registrant_source_failures_total",
            "Total failed reads of the registrant.backend source",
        )?;
        let registrant_source_standdowns_total = IntCounter::new(
            "siphon_registrant_source_standdowns_total",
            "Trunks that stopped registering because the registrant.backend source stayed unreadable past their hold_secs (nothing is sent)",
        )?;

        let banned_ips = IntGauge::new(
            "siphon_banned_ips",
            "Source IPs currently auto-banned by failed_auth_ban scanner protection",
        )?;

        let auth_failures_total = IntCounter::new(
            "siphon_auth_failures_total",
            "Total challenges issued because the request carried no credentials (the RFC 3261 opening leg of challenge-response); counted for visibility whether or not failed_auth_ban.missing_credentials_weight acts on it",
        )?;

        let handshake_failures_total = IntCounter::new(
            "siphon_handshake_failures_total",
            "Total TLS/WSS/WS handshakes that failed or timed out before completing, each recorded toward the auto-ban (TCP-validated source IPs)",
        )?;

        let credential_failures_total = IntCounter::new(
            "siphon_credential_failures_total",
            "Total digest attempts with present-but-invalid credentials, a denied username, or a forged/stale/replayed nonce, each recorded toward the auto-ban as a high-confidence signal",
        )?;

        let auth_backend_errors_total = IntCounter::new(
            "siphon_auth_backend_errors_total",
            "Total credential checks the credential source could not answer (HTTP auth backend timeout/connection failure, or no usable backend configured); never counted toward the auto-ban",
        )?;

        let malformed_messages_total = IntCounter::new(
            "siphon_malformed_messages_total",
            "Total non-SIP / unparseable messages received on a stream transport (TCP/TLS) and dropped, each recorded toward the auto-ban",
        )?;

        let non_sip_datagrams_dropped_total = IntCounterVec::new(
            Opts::new(
                "siphon_non_sip_datagrams_dropped_total",
                "Total inbound payloads dropped before the SIP parser because they cannot be a SIP message (whitespace-only keepalive, all-NUL vendor NAT keepalive, or fewer bytes than the shortest possible SIP start line)",
            ),
            &["reason"],
        )?;

        let connections_refused_total = IntCounterVec::new(
            Opts::new(
                "siphon_connections_refused_total",
                "Inbound stream connections refused by security.connection_limits, by which ceiling refused them",
            ),
            &["reason"],
        )?;

        let outbound_unserved_total = IntCounterVec::new(
            Opts::new(
                "siphon_outbound_unserved_total",
                "Total outbound SIP messages refused because no transport serves that egress on this node (SCTP without a listener, or built without the sctp feature)",
            ),
            &["transport"],
        )?;

        let stream_connections_active = IntGauge::new(
            "siphon_stream_connections_active",
            "Inbound stream connections currently established across all sources",
        )?;

        let handshakes_in_flight = IntGauge::new(
            "siphon_handshakes_in_flight",
            "Inbound handshakes (TLS/WS) and first-line sniffs currently in flight",
        )?;

        let requests_without_branch_total = IntCounter::new(
            "siphon_requests_without_branch_total",
            "Total inbound requests with no branch parameter in the topmost Via, processed statelessly because no server transaction can be keyed for them (no RFC 2543 legacy matching)",
        )?;

        let udp_datagrams_at_buffer_limit_total = IntCounter::new(
            "siphon_udp_datagrams_at_buffer_limit_total",
            "Total inbound UDP datagrams that exactly filled the receive buffer and may have been truncated by the kernel",
        )?;

        let scanner_blocked_total = IntCounter::new(
            "siphon_scanner_blocked_total",
            "Total inbound requests dropped because the source User-Agent matched a security.scanner_block signature",
        )?;

        let rate_limited_total = IntCounter::new(
            "siphon_rate_limited_total",
            "Total inbound requests dropped because the source exceeded security.rate_limit.max_requests within the window",
        )?;

        let firewall_commands_dropped_total = IntCounter::new(
            "siphon_firewall_commands_dropped_total",
            "Total kernel-firewall (nf_tables) commands dropped because the netlink actor queue was full",
        )?;

        let firewall_command_failures_total = IntCounter::new(
            "siphon_firewall_command_failures_total",
            "Total kernel-firewall (nf_tables) netlink commands that failed — bans not enforced in the kernel",
        )?;

        let firewall_redeclared_total = IntCounter::new(
            "siphon_firewall_redeclared_total",
            "Times siphon found its nf_tables sets deleted or recreated underneath it and re-declared them",
        )?;

        let diameter_peers_connected = IntGauge::new(
            "siphon_diameter_peers_connected",
            "Number of currently connected Diameter peers",
        )?;

        let diameter_peer_up = IntGaugeVec::new(
            Opts::new(
                "siphon_diameter_peer_up",
                "Diameter peer connection state (1 = open, 0 = closed), by peer name",
            ),
            &["peer"],
        )?;

        let diameter_requests_total = IntCounterVec::new(
            Opts::new(
                "siphon_diameter_requests_total",
                "Total Diameter requests sent",
            ),
            &["command"],
        )?;

        let diameter_answers_total = IntCounterVec::new(
            Opts::new(
                "siphon_diameter_answers_total",
                "Total Diameter answers received, by command and Result-Code",
            ),
            &["command", "result_code"],
        )?;

        let ro_denials_total = IntCounterVec::new(
            Opts::new(
                "siphon_ro_denials_total",
                "Total calls refused credit by the OCS, by Result-Code",
            ),
            &["result_code"],
        )?;

        let ro_credit_teardowns_total = IntCounterVec::new(
            Opts::new(
                "siphon_ro_credit_teardowns_total",
                "Total established calls torn down on credit exhaustion, by reason",
            ),
            &["reason"],
        )?;

        let diameter_request_errors_total = IntCounterVec::new(
            Opts::new(
                "siphon_diameter_request_errors_total",
                "Total Diameter request errors",
            ),
            &["error"],
        )?;

        let diameter_request_duration_seconds = HistogramVec::new(
            HistogramOpts::new(
                "siphon_diameter_request_duration_seconds",
                "Diameter request round-trip duration in seconds",
            )
            .buckets(vec![
                0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 5.0, 10.0,
            ]),
            &["command"],
        )?;

        let diameter_watchdog_failures_total = IntCounter::new(
            "siphon_diameter_watchdog_failures_total",
            "Total Diameter watchdog (DWR/DWA) failures indicating dead peers",
        )?;

        let diameter_overload_abated_total = IntCounterVec::new(
            Opts::new(
                "siphon_diameter_overload_abated_total",
                "Diameter requests abated on an overload report (RFC 7683), by reporting node",
            ),
            &["node"],
        )?;
        let diameter_overload_reduction_percent = IntGaugeVec::new(
            Opts::new(
                "siphon_diameter_overload_reduction_percent",
                "Diameter overload reduction in force, by role (reacting, reporting) and node",
            ),
            &["role", "node"],
        )?;
        let diameter_overload_olr_total = IntCounterVec::new(
            Opts::new(
                "siphon_diameter_overload_olr_total",
                "Diameter OC-OLR AVPs handled, by direction (received, sent)",
            ),
            &["direction"],
        )?;
        let diameter_retries_total = IntCounterVec::new(
            Opts::new(
                "siphon_diameter_retries_total",
                "Diameter requests sent again to another peer, by reason",
            ),
            &["reason"],
        )?;

        let diameter_inbound_requests_total = IntCounterVec::new(
            Opts::new(
                "siphon_diameter_inbound_requests_total",
                "Total Diameter requests received and dispatched, by command and path",
            ),
            &["command", "path"],
        )?;

        let diameter_inbound_answers_total = IntCounterVec::new(
            Opts::new(
                "siphon_diameter_inbound_answers_total",
                "Total Diameter answers emitted as a server, by command, Result-Code and path",
            ),
            &["command", "result_code", "path"],
        )?;

        let diameter_inbound_duration_seconds = HistogramVec::new(
            HistogramOpts::new(
                "siphon_diameter_inbound_duration_seconds",
                "Time to answer an inbound Diameter request, in seconds",
            )
            .buckets(vec![
                0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 5.0, 10.0,
            ]),
            &["command", "path"],
        )?;

        let rtpengine_instances_up = IntGauge::new(
            "siphon_rtpengine_instances_up",
            "Number of RTPEngine instances responding to ping",
        )?;

        let rtpengine_instances_total = IntGauge::new(
            "siphon_rtpengine_instances_total",
            "Total number of configured RTPEngine instances",
        )?;

        let rtpengine_instance_up = IntGaugeVec::new(
            Opts::new(
                "siphon_rtpengine_instance_up",
                "Per-instance RTPEngine health (1=responding to ping, 0=not responding)",
            ),
            &["address"],
        )?;

        let sbi_npcf_app_sessions_active = IntGauge::new(
            "siphon_sbi_npcf_app_sessions_active",
            "Active N5/Npcf app-sessions created by this NF and not yet deleted",
        )?;

        let glibc_system_bytes = IntGauge::new(
            "siphon_glibc_system_bytes",
            "Total OS memory held by glibc malloc across all arenas (C-side / CPython raw domain; invisible to jemalloc)",
        )?;
        let glibc_in_use_bytes = IntGauge::new(
            "siphon_glibc_in_use_bytes",
            "Live (allocated, not freed) glibc bytes across all arenas — the C-side leak signal",
        )?;
        let glibc_free_bytes = IntGauge::new(
            "siphon_glibc_free_bytes",
            "Free/retained bytes within glibc arenas (high while in_use is flat = arena retention, not a leak)",
        )?;
        let glibc_mmap_bytes = IntGauge::new(
            "siphon_glibc_mmap_bytes",
            "Bytes served by glibc via mmap (large allocations), separate from the arenas",
        )?;
        let glibc_arena_count = IntGauge::new(
            "siphon_glibc_arena_count",
            "Number of glibc malloc arenas (each a ~64 MB reservation; rises with per-thread contention)",
        )?;

        let control_connections = IntGaugeVec::new(
            Opts::new(
                "siphon_control_connections",
                "Live control-plane connections per app",
            ),
            &["app"],
        )?;
        let control_controlled_calls = IntGaugeVec::new(
            Opts::new(
                "siphon_control_controlled_calls",
                "Live controlled calls per app (handed over, not yet ended)",
            ),
            &["app"],
        )?;
        let control_commands_total = IntCounterVec::new(
            Opts::new(
                "siphon_control_commands_total",
                "Control-plane commands applied",
            ),
            &["app", "verb"],
        )?;
        let control_events_dropped_total = IntCounterVec::new(
            Opts::new(
                "siphon_control_events_dropped_total",
                "Control-plane events dropped by slow-consumer backpressure",
            ),
            &["app"],
        )?;
        let control_auth_failures_total = IntCounter::new(
            "siphon_control_auth_failures_total",
            "Control-plane auth failures (bad/missing token on the upgrade)",
        )?;
        let control_handoff_timeouts_total = IntCounterVec::new(
            Opts::new(
                "siphon_control_handoff_timeouts_total",
                "Control-plane handoff deadlines that fired (no controller acted in time)",
            ),
            &["app"],
        )?;

        let capture_messages_total = IntCounter::new(
            "siphon_capture_messages_total",
            "SIP messages recorded into the debug capture ring",
        )?;
        let capture_bytes = IntGauge::new(
            "siphon_capture_bytes",
            "Bytes currently retained by the debug capture ring",
        )?;
        let capture_calls = IntGauge::new(
            "siphon_capture_calls",
            "Calls currently retained by the debug capture ring",
        )?;
        let capture_dropped_total = IntCounter::new(
            "siphon_capture_dropped_total",
            "Messages refused because their call hit the per-call capture cap",
        )?;

        let pcap_spool_frames_total = IntCounter::new(
            "siphon_pcap_spool_frames_total",
            "Frames written to per-call pcap spool files",
        )?;
        let pcap_spool_dropped_total = IntCounter::new(
            "siphon_pcap_spool_dropped_total",
            "Messages not written to the pcap spool because its queue was full or closed",
        )?;
        let pcap_spool_uncaptured_calls_total = IntCounter::new(
            "siphon_pcap_spool_uncaptured_calls_total",
            "Calls not captured because the pcap spool's queue had no room to open their capture",
        )?;
        let pcap_spool_files_total = IntCounter::new(
            "siphon_pcap_spool_files_total",
            "Per-call pcap spool files finished",
        )?;
        let pcap_spool_write_errors_total = IntCounter::new(
            "siphon_pcap_spool_write_errors_total",
            "Per-call pcap spool files that failed to open, write or finish",
        )?;
        let pcap_spool_open_calls = IntGauge::new(
            "siphon_pcap_spool_open_calls",
            "Calls whose SIP is being captured to the pcap spool",
        )?;
        let pcap_spool_media_total = IntCounterVec::new(
            Opts::new(
                "siphon_pcap_spool_media_total",
                "Media captures of calls in the pcap spool by outcome",
            ),
            &["outcome"],
        )?;

        let call_cost_total = CounterVec::new(
            Opts::new(
                "siphon_call_cost_total",
                "Estimated carrier spend as calls end, from the routing API's rate \
                 (an estimate — the carrier's own rating is authoritative)",
            ),
            &["carrier", "currency"],
        )?;
        let call_spend_rate = GaugeVec::new(
            Opts::new(
                "siphon_call_spend_rate",
                "Per-minute rate of the answered calls currently in progress",
            ),
            &["currency"],
        )?;

        let log_tail_streams = IntGauge::new(
            "siphon_log_tail_streams",
            "Admin log-tail streams currently attached",
        )?;
        let log_tail_dropped_total = IntCounter::new(
            "siphon_log_tail_dropped_total",
            "Log lines dropped because a tail consumer could not keep up",
        )?;

        // Register all metrics
        registry.register(Box::new(capture_messages_total.clone()))?;
        registry.register(Box::new(capture_bytes.clone()))?;
        registry.register(Box::new(capture_calls.clone()))?;
        registry.register(Box::new(capture_dropped_total.clone()))?;
        registry.register(Box::new(pcap_spool_frames_total.clone()))?;
        registry.register(Box::new(pcap_spool_dropped_total.clone()))?;
        registry.register(Box::new(pcap_spool_uncaptured_calls_total.clone()))?;
        registry.register(Box::new(pcap_spool_files_total.clone()))?;
        registry.register(Box::new(pcap_spool_write_errors_total.clone()))?;
        registry.register(Box::new(pcap_spool_open_calls.clone()))?;
        registry.register(Box::new(pcap_spool_media_total.clone()))?;
        registry.register(Box::new(call_cost_total.clone()))?;
        registry.register(Box::new(call_spend_rate.clone()))?;
        registry.register(Box::new(log_tail_streams.clone()))?;
        registry.register(Box::new(log_tail_dropped_total.clone()))?;
        registry.register(Box::new(control_connections.clone()))?;
        registry.register(Box::new(control_controlled_calls.clone()))?;
        registry.register(Box::new(control_commands_total.clone()))?;
        registry.register(Box::new(control_events_dropped_total.clone()))?;
        registry.register(Box::new(control_auth_failures_total.clone()))?;
        registry.register(Box::new(control_handoff_timeouts_total.clone()))?;
        registry.register(Box::new(requests_total.clone()))?;
        registry.register(Box::new(responses_total.clone()))?;
        registry.register(Box::new(transactions_active.clone()))?;
        registry.register(Box::new(uac_pending_requests.clone()))?;
        registry.register(Box::new(proxy_dialog_sessions.clone()))?;
        registry.register(Box::new(cdr_dropped_total.clone()))?;
        registry.register(Box::new(cdr_sessions.clone()))?;
        registry.register(Box::new(rf_sessions.clone()))?;
        registry.register(Box::new(ro_sessions.clone()))?;
        registry.register(Box::new(li_remembered_sessions.clone()))?;
        registry.register(Box::new(subscribe_dialogs.clone()))?;
        registry.register(Box::new(ipsec_sa_pairs.clone()))?;
        registry.register(Box::new(registrations_active.clone()))?;
        registry.register(Box::new(registrar_refusals_total.clone()))?;
        registry.register(Box::new(registrar_backend_queue_depth.clone()))?;
        registry.register(Box::new(registrar_backend_oldest_pending_seconds.clone()))?;
        registry.register(Box::new(registrar_backend_coalesced_total.clone()))?;
        registry.register(Box::new(registrar_backend_dropped_total.clone()))?;
        registry.register(Box::new(registrar_count_aors_queue_wait_seconds.clone()))?;
        registry.register(Box::new(registrar_count_aors_duration_seconds.clone()))?;
        registry.register(Box::new(dialogs_active.clone()))?;
        registry.register(Box::new(b2bua_calls_active.clone()))?;
        registry.register(Box::new(connections_active.clone()))?;
        registry.register(Box::new(uptime_seconds.clone()))?;
        registry.register(Box::new(memory_allocated_bytes.clone()))?;
        registry.register(Box::new(memory_resident_bytes.clone()))?;
        registry.register(Box::new(memory_active_bytes.clone()))?;
        registry.register(Box::new(memory_retained_bytes.clone()))?;
        registry.register(Box::new(memory_mapped_bytes.clone()))?;
        registry.register(Box::new(memory_metadata_bytes.clone()))?;
        registry.register(Box::new(python_allocated_blocks.clone()))?;
        registry.register(Box::new(script_errors_total.clone()))?;
        registry.register(Box::new(pyexec_pool_size.clone()))?;
        registry.register(Box::new(pyexec_pool_max.clone()))?;
        registry.register(Box::new(pyexec_inflight.clone()))?;
        registry.register(Box::new(pyexec_queue_depth.clone()))?;
        registry.register(Box::new(async_drivers_stalled.clone()))?;
        registry.register(Box::new(async_coroutines_pending.clone()))?;
        registry.register(Box::new(pyexec_jobs_abandoned_total.clone()))?;
        registry.register(Box::new(pyexec_jobs_completed_total.clone()))?;
        registry.register(Box::new(pyexec_jobs_shed_total.clone()))?;
        registry.register(Box::new(auth_ha1_cache_hits_total.clone()))?;
        registry.register(Box::new(
            gateway_source_last_success_timestamp_seconds.clone(),
        ))?;
        registry.register(Box::new(gateway_source_failures_total.clone()))?;
        registry.register(Box::new(
            registrant_source_last_success_timestamp_seconds.clone(),
        ))?;
        registry.register(Box::new(registrant_source_failures_total.clone()))?;
        registry.register(Box::new(registrant_source_standdowns_total.clone()))?;
        registry.register(Box::new(banned_ips.clone()))?;
        registry.register(Box::new(auth_failures_total.clone()))?;
        registry.register(Box::new(handshake_failures_total.clone()))?;
        registry.register(Box::new(credential_failures_total.clone()))?;
        registry.register(Box::new(auth_backend_errors_total.clone()))?;
        registry.register(Box::new(malformed_messages_total.clone()))?;
        registry.register(Box::new(non_sip_datagrams_dropped_total.clone()))?;
        registry.register(Box::new(connections_refused_total.clone()))?;
        registry.register(Box::new(outbound_unserved_total.clone()))?;
        registry.register(Box::new(stream_connections_active.clone()))?;
        registry.register(Box::new(handshakes_in_flight.clone()))?;
        registry.register(Box::new(requests_without_branch_total.clone()))?;
        registry.register(Box::new(udp_datagrams_at_buffer_limit_total.clone()))?;
        registry.register(Box::new(scanner_blocked_total.clone()))?;
        registry.register(Box::new(rate_limited_total.clone()))?;
        registry.register(Box::new(firewall_commands_dropped_total.clone()))?;
        registry.register(Box::new(firewall_command_failures_total.clone()))?;
        registry.register(Box::new(firewall_redeclared_total.clone()))?;
        registry.register(Box::new(diameter_peers_connected.clone()))?;
        registry.register(Box::new(diameter_peer_up.clone()))?;
        registry.register(Box::new(diameter_requests_total.clone()))?;
        registry.register(Box::new(diameter_answers_total.clone()))?;
        registry.register(Box::new(ro_denials_total.clone()))?;
        registry.register(Box::new(ro_credit_teardowns_total.clone()))?;
        registry.register(Box::new(diameter_request_errors_total.clone()))?;
        registry.register(Box::new(diameter_request_duration_seconds.clone()))?;
        registry.register(Box::new(diameter_watchdog_failures_total.clone()))?;
        registry.register(Box::new(diameter_overload_abated_total.clone()))?;
        registry.register(Box::new(diameter_overload_reduction_percent.clone()))?;
        registry.register(Box::new(diameter_overload_olr_total.clone()))?;
        registry.register(Box::new(diameter_retries_total.clone()))?;
        registry.register(Box::new(diameter_inbound_requests_total.clone()))?;
        registry.register(Box::new(diameter_inbound_answers_total.clone()))?;
        registry.register(Box::new(diameter_inbound_duration_seconds.clone()))?;
        registry.register(Box::new(rtpengine_instances_up.clone()))?;
        registry.register(Box::new(rtpengine_instances_total.clone()))?;
        registry.register(Box::new(rtpengine_instance_up.clone()))?;
        registry.register(Box::new(sbi_npcf_app_sessions_active.clone()))?;
        registry.register(Box::new(glibc_system_bytes.clone()))?;
        registry.register(Box::new(glibc_in_use_bytes.clone()))?;
        registry.register(Box::new(glibc_free_bytes.clone()))?;
        registry.register(Box::new(glibc_mmap_bytes.clone()))?;
        registry.register(Box::new(glibc_arena_count.clone()))?;

        Ok(Self {
            registry,
            requests_total,
            responses_total,
            requests_by_method,
            responses_by_class,
            transactions_active,
            uac_pending_requests,
            proxy_dialog_sessions,
            cdr_dropped_total,
            cdr_sessions,
            rf_sessions,
            ro_sessions,
            li_remembered_sessions,
            subscribe_dialogs,
            ipsec_sa_pairs,
            registrations_active,
            registrar_refusals_total,
            registrar_backend_queue_depth,
            registrar_backend_oldest_pending_seconds,
            registrar_backend_coalesced_total,
            registrar_backend_dropped_total,
            registrar_count_aors_queue_wait_seconds,
            registrar_count_aors_duration_seconds,
            dialogs_active,
            b2bua_calls_active,
            connections_active,
            uptime_seconds,
            memory_allocated_bytes,
            memory_resident_bytes,
            memory_active_bytes,
            memory_retained_bytes,
            memory_mapped_bytes,
            memory_metadata_bytes,
            python_allocated_blocks,
            script_errors_total,
            async_drivers_stalled,
            async_coroutines_pending,
            pyexec_jobs_abandoned_total,
            pyexec_pool_size,
            pyexec_pool_max,
            pyexec_inflight,
            pyexec_queue_depth,
            pyexec_jobs_completed_total,
            pyexec_jobs_shed_total,
            auth_ha1_cache_hits_total,
            gateway_source_last_success_timestamp_seconds,
            gateway_source_failures_total,
            registrant_source_last_success_timestamp_seconds,
            registrant_source_failures_total,
            registrant_source_standdowns_total,
            banned_ips,
            auth_failures_total,
            handshake_failures_total,
            credential_failures_total,
            auth_backend_errors_total,
            malformed_messages_total,
            non_sip_datagrams_dropped_total,
            connections_refused_total,
            outbound_unserved_total,
            stream_connections_active,
            handshakes_in_flight,
            requests_without_branch_total,
            udp_datagrams_at_buffer_limit_total,
            scanner_blocked_total,
            rate_limited_total,
            firewall_commands_dropped_total,
            firewall_command_failures_total,
            firewall_redeclared_total,
            diameter_peers_connected,
            diameter_peer_up,
            diameter_requests_total,
            diameter_answers_total,
            ro_denials_total,
            ro_credit_teardowns_total,
            diameter_request_errors_total,
            diameter_request_duration_seconds,
            diameter_watchdog_failures_total,
            diameter_overload_abated_total,
            diameter_overload_reduction_percent,
            diameter_overload_olr_total,
            diameter_retries_total,
            diameter_inbound_requests_total,
            diameter_inbound_answers_total,
            diameter_inbound_duration_seconds,
            rtpengine_instances_up,
            rtpengine_instances_total,
            rtpengine_instance_up,
            sbi_npcf_app_sessions_active,
            glibc_system_bytes,
            glibc_in_use_bytes,
            glibc_free_bytes,
            glibc_mmap_bytes,
            glibc_arena_count,
            control_connections,
            control_controlled_calls,
            control_commands_total,
            control_events_dropped_total,
            control_auth_failures_total,
            control_handoff_timeouts_total,
            capture_messages_total,
            capture_bytes,
            capture_calls,
            capture_dropped_total,
            pcap_spool_frames_total,
            pcap_spool_dropped_total,
            pcap_spool_uncaptured_calls_total,
            pcap_spool_files_total,
            pcap_spool_write_errors_total,
            pcap_spool_open_calls,
            pcap_spool_media_total,
            call_cost_total,
            call_spend_rate,
            log_tail_streams,
            log_tail_dropped_total,
        })
    }

    /// Count one SIP request crossing the wire.
    ///
    /// Hot path — one array index plus one relaxed atomic add, no label-map
    /// lookup. Counts wire events, so a retransmission counts each time.
    #[inline]
    pub fn record_request(&self, method: &crate::sip::message::Method, direction: Direction) {
        // Indices come from `method_index` / `Direction::index`, both of which
        // are total over their input types, so this cannot be out of range.
        // `get` rather than `[]` keeps a future label-set edit from panicking
        // on the datapath.
        if let Some(counter) = self
            .requests_by_method
            .get(method_index(method) * 2 + direction.index())
        {
            counter.inc();
        }
    }

    /// Count one SIP response crossing the wire. See [`Self::record_request`].
    #[inline]
    pub fn record_response(&self, status_code: u16, direction: Direction) {
        if let Some(counter) = self
            .responses_by_class
            .get(class_index(status_code) * 2 + direction.index())
        {
            counter.inc();
        }
    }

    /// Count one already-serialized SIP frame, classifying it from its start
    /// line. Used on the outbound path, which sits below serialization.
    ///
    /// Non-SIP frames (the double-CRLF keepalive) are ignored.
    #[inline]
    pub fn record_frame(&self, data: &[u8], direction: Direction) {
        match classify_frame(data) {
            Some(Frame::Request(index)) => {
                if let Some(counter) = self.requests_by_method.get(index * 2 + direction.index()) {
                    counter.inc();
                }
            }
            Some(Frame::Response(code)) => self.record_response(code, direction),
            None => {}
        }
    }
}

/// Encode all metrics as Prometheus text format.
/// Returns an empty string if metrics are not initialized or encoding fails.
pub fn encode_metrics() -> String {
    let Some(metrics) = metrics() else {
        return String::new();
    };
    let encoder = TextEncoder::new();
    let metric_families = metrics.registry.gather();
    let mut buffer = Vec::new();
    if let Err(error) = encoder.encode(&metric_families, &mut buffer) {
        error!("Failed to encode metrics: {error}");
        return String::new();
    }
    String::from_utf8(buffer).unwrap_or_default()
}

/// Sum every series of a labelled counter vector across all label
/// combinations. Used to expose a single scalar total (e.g. all SIP requests
/// regardless of method) in the JSON metrics snapshot the web dashboard polls,
/// where the browser diffs the total over time to derive a rate.
pub fn sum_int_counter_vec(vector: &IntCounterVec) -> u64 {
    use prometheus::core::Collector;
    vector
        .collect()
        .iter()
        .flat_map(|family| family.get_metric())
        .map(|metric| metric.get_counter().value() as u64)
        .sum()
}

/// Collapse a labelled gauge vector into a `label-value -> summed gauge` map,
/// keyed on one label name (e.g. `"transport"` for `siphon_connections_active`).
/// Series missing the label are grouped under the empty string.
pub fn gauge_vec_by_label(
    vector: &GaugeVec,
    label: &str,
) -> std::collections::BTreeMap<String, f64> {
    use prometheus::core::Collector;
    let mut out = std::collections::BTreeMap::new();
    for family in vector.collect() {
        for metric in family.get_metric() {
            let key = metric
                .get_label()
                .iter()
                .find(|pair| pair.name() == label)
                .map(|pair| pair.value().to_owned())
                .unwrap_or_default();
            *out.entry(key).or_insert(0.0) += metric.get_gauge().value();
        }
    }
    out
}

/// Refresh `siphon_uptime_seconds`. Called from the dispatcher sweep (so a
/// Prometheus-only deployment sees it) and from the admin snapshot (so a
/// dashboard poll between sweeps is not 30 s stale).
pub fn update_uptime() {
    if let (Some(metrics), Some(started)) = (try_metrics(), STARTED_AT.get()) {
        metrics.uptime_seconds.set(started.elapsed().as_secs_f64());
    }
}

/// Bill an ended call out to `siphon_call_cost_total`.
///
/// Called from the B2BUA's single call-removal funnel, so every disposition is
/// counted once: a normal BYE, an admin hangup and a failure teardown all pass
/// through it. An unanswered or unrated call contributes nothing — there is no
/// zero-cost series to emit, because "this call cost nothing" and "this call
/// was never rated" are different statements and only the second is true.
pub fn record_call_cost(route: Option<&crate::lcr::Route>, talk_seconds: Option<u64>) {
    let (Some(metrics), Some(route), Some(talk)) = (try_metrics(), route, talk_seconds) else {
        return;
    };
    let Some(cost) = route.cost_for(talk) else {
        return;
    };
    let currency = route.currency.as_deref().unwrap_or("unknown");
    metrics
        .call_cost_total
        .with_label_values(&[route.carrier_id.as_str(), currency])
        .inc_by(cost);
}

/// Publish one Diameter peer's connection state, keyed on its configured name.
///
/// Call with `up = false` at configuration time as well as on disconnect: a peer
/// that has never once connected must read as down, not be missing from the
/// gauge. `siphon_diameter_peers_connected` is a bare count and cannot express
/// which of an HSS and an OCS is the one that went away.
pub fn set_diameter_peer_up(peer: &str, up: bool) {
    let Some(metrics) = try_metrics() else {
        return;
    };
    metrics
        .diameter_peer_up
        .with_label_values(&[peer])
        .set(if up { 1 } else { 0 });
}

/// Drop a Diameter peer's `siphon_diameter_peer_up` series.
///
/// For a peer that left its group (DNS no longer lists it): a statically
/// configured peer that goes down must keep reading 0 via
/// [`set_diameter_peer_up`], but a vanished group member would otherwise stay
/// exported at 0 until restart and keep any peer-down alert firing.
pub fn remove_diameter_peer_up(peer: &str) {
    let Some(metrics) = try_metrics() else {
        return;
    };
    let _ = metrics.diameter_peer_up.remove_label_values(&[peer]);
}

/// Count a call refused credit by the OCS (Ro, TS 32.299).
pub fn record_ro_denial(result_code: u32) {
    let Some(metrics) = try_metrics() else {
        return;
    };
    metrics
        .ro_denials_total
        .with_label_values(&[crate::diameter::dictionary::result_code_label(
            result_code,
            false,
        )])
        .inc();
}

/// Count an established call torn down on credit exhaustion (Ro, TS 32.299).
///
/// `reason` is a fixed set from the call sites, never peer-supplied.
pub fn record_ro_credit_teardown(reason: &str) {
    let Some(metrics) = try_metrics() else {
        return;
    };
    metrics
        .ro_credit_teardowns_total
        .with_label_values(&[reason])
        .inc();
}

/// Publish the current per-minute burn, one series per currency.
///
/// Deliberately *not* part of `publish_store_gauges`, which documents an O(1)
/// contract: this iterates the answered calls, so it belongs on the 30 s sweep
/// and the dashboard poll, not on anything hotter. Rates are never summed
/// across currencies — a total of "0.31" over EUR and USD would be a number
/// that means nothing.
pub fn publish_spend_rate(rates: &std::collections::HashMap<String, f64>) {
    let Some(metrics) = try_metrics() else {
        return;
    };
    // Zero the series that no longer have calls, so a currency whose last call
    // ended reads 0 rather than holding its final value forever.
    metrics.call_spend_rate.reset();
    for (currency, rate) in rates {
        metrics
            .call_spend_rate
            .with_label_values(&[currency.as_str()])
            .set(*rate);
    }
}

/// [`gauge_vec_by_label`] for an `IntGaugeVec` — e.g. per-instance media health
/// (`siphon_rtpengine_instance_up` keyed on `"address"`) or per-app control
/// connections.
pub fn int_gauge_vec_by_label(
    vector: &IntGaugeVec,
    label: &str,
) -> std::collections::BTreeMap<String, i64> {
    use prometheus::core::Collector;
    let mut out = std::collections::BTreeMap::new();
    for family in vector.collect() {
        for metric in family.get_metric() {
            let key = metric
                .get_label()
                .iter()
                .find(|pair| pair.name() == label)
                .map(|pair| pair.value().to_owned())
                .unwrap_or_default();
            *out.entry(key).or_insert(0) += metric.get_gauge().value() as i64;
        }
    }
    out
}

/// [`gauge_vec_by_label`] for an `IntCounterVec` — the per-label breakdown that
/// [`sum_int_counter_vec`] collapses away. The dashboard needs both: the total
/// to derive an overall rate, and the breakdown to say *which* method, command
/// or refusal reason is moving.
pub fn int_counter_vec_by_label(
    vector: &IntCounterVec,
    label: &str,
) -> std::collections::BTreeMap<String, u64> {
    use prometheus::core::Collector;
    let mut out = std::collections::BTreeMap::new();
    for family in vector.collect() {
        for metric in family.get_metric() {
            let key = metric
                .get_label()
                .iter()
                .find(|pair| pair.name() == label)
                .map(|pair| pair.value().to_owned())
                .unwrap_or_default();
            *out.entry(key).or_insert(0) += metric.get_counter().value() as u64;
        }
    }
    out
}

/// Integer-gauge values keyed `first/second` over two labels, for a gauge
/// whose rows are identified by both (overload reduction by role and node).
pub fn int_gauge_vec_by_two_labels(
    vector: &IntGaugeVec,
    first: &str,
    second: &str,
) -> std::collections::BTreeMap<String, i64> {
    use prometheus::core::Collector;
    let mut out = std::collections::BTreeMap::new();
    for family in vector.collect() {
        for metric in family.get_metric() {
            let label = |wanted: &str| {
                metric
                    .get_label()
                    .iter()
                    .find(|pair| pair.name() == wanted)
                    .map(|pair| pair.value().to_owned())
                    .unwrap_or_default()
            };
            out.insert(
                format!("{}/{}", label(first), label(second)),
                metric.get_gauge().value() as i64,
            );
        }
    }
    out
}

/// Float-counter totals as one row per label combination, in label order.
///
/// The two-label twin of [`int_counter_vec_by_label`], for carrier spend: a
/// single map keyed on carrier would silently add EUR to USD, so the currency
/// travels with the value rather than being collapsed away.
pub fn counter_vec_rows(
    vector: &CounterVec,
    labels: &[&str],
) -> Vec<std::collections::BTreeMap<String, serde_json::Value>> {
    use prometheus::core::Collector;
    let mut rows = Vec::new();
    for family in vector.collect() {
        for metric in family.get_metric() {
            let mut row = std::collections::BTreeMap::new();
            for label in labels {
                let value = metric
                    .get_label()
                    .iter()
                    .find(|pair| pair.name() == *label)
                    .map(|pair| pair.value().to_owned())
                    .unwrap_or_default();
                row.insert((*label).to_string(), serde_json::Value::from(value));
            }
            row.insert(
                "value".to_string(),
                serde_json::Value::from(metric.get_counter().value()),
            );
            rows.push(row);
        }
    }
    rows
}

/// Histogram summary per label value: sample count, total, mean and p95.
///
/// The dashboard cannot plot raw buckets usefully, and a histogram that only
/// ever reaches Prometheus is invisible to anyone who has not built a Grafana
/// panel for it — which is how Diameter round-trip latency stayed collected and
/// unread. Reducing it here to the three numbers an operator reads at a glance
/// ("typical, and how bad is the tail") is what makes it renderable.
///
/// p95 is interpolated within the bucket it falls in, so it is bounded by the
/// bucket edges and no more precise than they are — good enough to see a peer
/// degrade, not a substitute for `histogram_quantile` over the real series.
/// Returns `None` for a p95 that lands in the `+Inf` bucket, where there is no
/// upper edge to interpolate against and any number would be invented.
pub fn histogram_vec_summary_by_label(
    vector: &HistogramVec,
    label: &str,
) -> std::collections::BTreeMap<String, serde_json::Value> {
    use prometheus::core::Collector;
    let mut out = std::collections::BTreeMap::new();
    for family in vector.collect() {
        for metric in family.get_metric() {
            let key = metric
                .get_label()
                .iter()
                .find(|pair| pair.name() == label)
                .map(|pair| pair.value().to_owned())
                .unwrap_or_default();
            let Some(summary) = summarise_histogram(metric.get_histogram()) else {
                continue;
            };
            out.insert(key, summary);
        }
    }
    out
}

/// `{count, sum, mean, p95}` for one histogram, or `None` when nothing has been
/// observed — an untouched series renders as absent rather than as a row of
/// zeroes the dashboard would draw as real.
fn summarise_histogram(histogram: &prometheus::proto::Histogram) -> Option<serde_json::Value> {
    let count = histogram.get_sample_count();
    if count == 0 {
        return None;
    }
    let sum = histogram.get_sample_sum();
    let mut summary = serde_json::Map::new();
    summary.insert("count".into(), serde_json::Value::from(count));
    summary.insert("sum".into(), serde_json::Value::from(sum));
    summary.insert("mean".into(), serde_json::Value::from(sum / count as f64));
    if let Some(p95) = interpolated_quantile(histogram, 0.95) {
        summary.insert("p95".into(), serde_json::Value::from(p95));
    }
    Some(serde_json::Value::Object(summary))
}

/// The same summary for a plain [`Histogram`], which has one series rather than
/// one per label set.
pub fn histogram_summary(histogram: &Histogram) -> serde_json::Value {
    use prometheus::core::Collector;
    histogram
        .collect()
        .first()
        .and_then(|family| family.get_metric().first())
        .and_then(|metric| summarise_histogram(metric.get_histogram()))
        .unwrap_or(serde_json::Value::Null)
}

/// Linear interpolation of `quantile` within the cumulative bucket it falls in.
///
/// Prometheus buckets are cumulative, so `bucket[i].cumulative_count` already
/// includes every lower bucket. Returns `None` when the target rank sits above
/// the last finite bucket — the `+Inf` overflow has no upper edge, and reporting
/// its lower edge would understate a tail that is by definition worse than it.
fn interpolated_quantile(histogram: &prometheus::proto::Histogram, quantile: f64) -> Option<f64> {
    let count = histogram.get_sample_count();
    if count == 0 {
        return None;
    }
    let target = quantile * count as f64;
    let mut lower_edge = 0.0_f64;
    let mut lower_count = 0.0_f64;
    for bucket in histogram.get_bucket() {
        let cumulative = bucket.cumulative_count() as f64;
        if cumulative >= target {
            let upper_edge = bucket.upper_bound();
            if !upper_edge.is_finite() {
                return None;
            }
            let in_bucket = cumulative - lower_count;
            if in_bucket <= 0.0 {
                return Some(upper_edge);
            }
            let fraction = (target - lower_count) / in_bucket;
            return Some(lower_edge + (upper_edge - lower_edge) * fraction);
        }
        lower_edge = bucket.upper_bound();
        lower_count = cumulative;
    }
    // Every finite bucket is below the target rank: the sample is in `+Inf`.
    None
}

/// Per-label totals for one value of a second label — e.g. `requests_total`
/// broken down by `method`, restricted to `direction="in"`.
///
/// Kept separate from [`int_counter_vec_by_label`] rather than generalised into
/// a filter argument, because these two label sets are the only ones the
/// dashboard slices this way.
pub fn int_counter_vec_by_label_where(
    vector: &IntCounterVec,
    label: &str,
    filter_label: &str,
    filter_value: &str,
) -> std::collections::BTreeMap<String, u64> {
    use prometheus::core::Collector;
    let mut out = std::collections::BTreeMap::new();
    for family in vector.collect() {
        for metric in family.get_metric() {
            let labels = metric.get_label();
            let matches = labels
                .iter()
                .any(|pair| pair.name() == filter_label && pair.value() == filter_value);
            if !matches {
                continue;
            }
            let key = labels
                .iter()
                .find(|pair| pair.name() == label)
                .map(|pair| pair.value().to_owned())
                .unwrap_or_default();
            *out.entry(key).or_insert(0) += metric.get_counter().value() as u64;
        }
    }
    out
}

/// Refresh the jemalloc memory-stat gauges from the allocator's internal
/// counters.  Call periodically (the dispatcher does so on its cleanup tick).
/// No-op when metrics aren't initialised or jemalloc isn't the allocator.
///
/// `memory_allocated_bytes` is the one to alert on: it is actual live bytes,
/// so steady growth under constant load is a real leak — independent of RSS,
/// which also moves with allocator retention and fragmentation.
#[cfg(not(target_env = "msvc"))]
pub fn update_memory_stats() {
    let Some(metrics) = metrics() else {
        return;
    };
    // jemalloc snapshots stats at epoch advance; without this the reads are
    // stale (often zero) on the first call.
    if tikv_jemalloc_ctl::epoch::advance().is_err() {
        return;
    }
    if let Ok(value) = tikv_jemalloc_ctl::stats::allocated::read() {
        metrics.memory_allocated_bytes.set(value as i64);
    }
    if let Ok(value) = tikv_jemalloc_ctl::stats::resident::read() {
        metrics.memory_resident_bytes.set(value as i64);
    }
    if let Ok(value) = tikv_jemalloc_ctl::stats::active::read() {
        metrics.memory_active_bytes.set(value as i64);
    }
    if let Ok(value) = tikv_jemalloc_ctl::stats::retained::read() {
        metrics.memory_retained_bytes.set(value as i64);
    }
    if let Ok(value) = tikv_jemalloc_ctl::stats::mapped::read() {
        metrics.memory_mapped_bytes.set(value as i64);
    }
    if let Ok(value) = tikv_jemalloc_ctl::stats::metadata::read() {
        metrics.memory_metadata_bytes.set(value as i64);
    }
}

/// No-op on MSVC, where jemalloc (and thus its stats) is not the allocator.
#[cfg(target_env = "msvc")]
pub fn update_memory_stats() {}

/// Probe whether jemalloc is the live global allocator.
///
/// Allocates ~1 MiB and checks jemalloc's `allocated` stat moved: if jemalloc is
/// *not* the global allocator the probe routes through the system allocator and
/// jemalloc's internal counter doesn't budge. Read-only — never changes the
/// allocator's runtime configuration.
///
/// Note: under `cargo test` this returns `false`, because the lib/integration
/// test binaries set no `#[global_allocator]` and so run on the system allocator
/// (the same reason the jemalloc gauges read ~0 in tests). It returns `true`
/// only in a binary that emitted `siphon::install_allocator!()` (or its own
/// jemalloc `#[global_allocator]`), e.g. the `siphon` binary.
#[cfg(not(target_env = "msvc"))]
pub fn jemalloc_is_active() -> bool {
    use tikv_jemalloc_ctl::{epoch, stats};

    const PROBE_BYTES: usize = 1 << 20; // 1 MiB
    const MIN_DELTA: usize = 1 << 19; // 512 KiB — half the probe, tolerant of rounding/noise

    // If the epoch can't be advanced we can't read jemalloc stats at all, which
    // itself means jemalloc isn't the operative allocator.
    if epoch::advance().is_err() {
        return false;
    }
    let before = stats::allocated::read().unwrap_or(0);
    // `with_capacity` allocates the backing buffer immediately; `black_box`
    // stops the optimiser from eliding an otherwise-unused allocation.
    let probe = std::hint::black_box(Vec::<u8>::with_capacity(PROBE_BYTES));
    let _ = epoch::advance();
    let after = stats::allocated::read().unwrap_or(0);
    drop(probe);

    after.saturating_sub(before) >= MIN_DELTA
}

/// On MSVC jemalloc is never a dependency, so it is never the allocator.
#[cfg(target_env = "msvc")]
pub fn jemalloc_is_active() -> bool {
    false
}

/// Verify jemalloc is the live global allocator and warn loudly at boot if not.
///
/// A binary that forgot `siphon::install_allocator!()` runs siphon's Rust
/// working set on the **system** allocator — RSS bloat (per-thread glibc
/// arenas) and meaningless `siphon_memory_*` gauges, which then read jemalloc's
/// idle internal footprint instead of the real working set. Catch it in the log
/// at startup rather than in a memory post-mortem. Safe to call unconditionally:
/// the probe is read-only.
#[cfg(not(target_env = "msvc"))]
pub fn verify_global_allocator() {
    if jemalloc_is_active() {
        tracing::debug!(target: "siphon", "jemalloc confirmed as the global allocator");
    } else {
        tracing::warn!(
            target: "siphon",
            "jemalloc is NOT the active global allocator — running on the system \
             allocator. Add `siphon::install_allocator!();` to this binary's main.rs. \
             Expect RSS bloat and meaningless siphon_memory_* gauges."
        );
    }
}

/// No-op on MSVC, where jemalloc isn't a dependency and the system allocator is
/// expected — a warning there would be misleading.
#[cfg(target_env = "msvc")]
pub fn verify_global_allocator() {}

/// Refresh the glibc allocator gauges from `malloc_info`. Call periodically (the
/// dispatcher does so on its cleanup tick). This is the C-side / CPython
/// raw-domain pool that neither [`update_memory_stats`] (jemalloc) nor
/// [`update_python_stats`] (CPython's mimalloc) can see — because Rust runs on
/// jemalloc, glibc's arenas hold *only* the C side, so these gauges isolate it.
/// No-op off glibc.
///
/// `glibc_in_use_bytes` is the one to alert on (the C-side leak signal). A high
/// `glibc_system_bytes` with high `glibc_free_bytes` and flat `in_use` is arena
/// retention — address it with `memory.glibc.arena_max` / `trim_interval_secs`.
pub fn update_glibc_stats() {
    let Some(metrics) = metrics() else {
        return;
    };
    let Some(stats) = glibc::read_stats() else {
        return;
    };
    metrics.glibc_system_bytes.set(stats.system_bytes as i64);
    metrics.glibc_in_use_bytes.set(stats.in_use_bytes as i64);
    metrics.glibc_free_bytes.set(stats.free_bytes as i64);
    metrics.glibc_mmap_bytes.set(stats.mmap_bytes as i64);
    metrics.glibc_arena_count.set(stats.arena_count as i64);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// The probe must not panic, and — because the `cargo test` binaries set no
    /// `#[global_allocator]` and so run on the system allocator (the documented
    /// reason the jemalloc gauges read ~0 in tests) — it must report jemalloc as
    /// inactive here. `verify_global_allocator()` would WARN in this same case,
    /// which is exactly its job for a binary that forgot `install_allocator!()`.
    #[test]
    fn jemalloc_inactive_under_cargo_test() {
        assert!(
            !jemalloc_is_active(),
            "cargo-test binaries run on the system allocator, so jemalloc must \
             probe as inactive; if this flips, a #[global_allocator] leaked into \
             the test build"
        );
        // Smoke: the boot guard path must not panic either.
        verify_global_allocator();
    }

    /// Read one `requests_total` child directly off the vector, so the test
    /// asserts against the *registered* series rather than the pre-resolved
    /// array it is meant to be checking.
    fn request_count(method: &str, direction: &str) -> u64 {
        metrics()
            .unwrap()
            .requests_total
            .with_label_values(&[method, direction])
            .get()
    }

    #[test]
    fn record_request_increments_the_matching_series() {
        use crate::sip::message::Method;
        init().unwrap();
        let metrics = metrics().unwrap();

        // The global registry is shared across tests in this binary, so assert
        // on deltas rather than absolute values.
        let invite_in_before = request_count("INVITE", "in");
        let invite_out_before = request_count("INVITE", "out");
        let register_in_before = request_count("REGISTER", "in");

        metrics.record_request(&Method::Invite, Direction::In);
        metrics.record_request(&Method::Invite, Direction::In);
        metrics.record_request(&Method::Register, Direction::In);
        metrics.record_request(&Method::Invite, Direction::Out);

        assert_eq!(request_count("INVITE", "in") - invite_in_before, 2);
        assert_eq!(request_count("REGISTER", "in") - register_in_before, 1);
        assert_eq!(
            request_count("INVITE", "out") - invite_out_before,
            1,
            "direction must select a distinct series"
        );
    }

    #[test]
    fn unknown_methods_bucket_into_other() {
        use crate::sip::message::Method;
        init().unwrap();
        let metrics = metrics().unwrap();

        let before = request_count("OTHER", "in");
        metrics.record_request(&Method::Extension("FOO1".into()), Direction::In);
        metrics.record_request(&Method::Extension("FOO2".into()), Direction::In);

        assert_eq!(
            request_count("OTHER", "in") - before,
            2,
            "extension methods must share one series — the method token is \
             attacker-controlled, so a series per token is a cardinality DoS"
        );
        assert!(
            !encode_metrics().contains("FOO1"),
            "an extension method token must never reach a label value"
        );
    }

    #[test]
    fn record_response_buckets_by_class() {
        init().unwrap();
        let metrics = metrics().unwrap();

        let read = |class: &str| {
            metrics
                .responses_total
                .with_label_values(&[class, "out"])
                .get()
        };
        let (before_2xx, before_4xx) = (read("2xx"), read("4xx"));

        metrics.record_response(200, Direction::Out);
        metrics.record_response(202, Direction::Out);
        metrics.record_response(404, Direction::Out);

        assert_eq!(read("2xx") - before_2xx, 2);
        assert_eq!(read("4xx") - before_4xx, 1);
    }

    #[test]
    fn classify_frame_reads_the_start_line() {
        let request = |data: &[u8]| match classify_frame(data) {
            Some(Frame::Request(index)) => METHOD_LABELS[index],
            other => panic!(
                "expected a request, got {}",
                match other {
                    Some(Frame::Response(code)) => format!("response {code}"),
                    _ => "nothing".to_string(),
                }
            ),
        };

        assert_eq!(
            request(b"INVITE sip:bob@biloxi.com SIP/2.0\r\nVia: x\r\n\r\n"),
            "INVITE"
        );
        assert_eq!(request(b"ACK sip:bob@biloxi.com SIP/2.0\r\n\r\n"), "ACK");
        assert_eq!(
            request(b"REGISTER sip:biloxi.com SIP/2.0\r\n\r\n"),
            "REGISTER"
        );
        // A method siphon does not know is a label-cardinality hazard, so it
        // must collapse rather than pass through.
        assert_eq!(request(b"FROBNICATE sip:x@y SIP/2.0\r\n\r\n"), "OTHER");

        match classify_frame(b"SIP/2.0 200 OK\r\nVia: x\r\n\r\n") {
            Some(Frame::Response(code)) => assert_eq!(code, 200),
            _ => panic!("expected a 200 response"),
        }
        match classify_frame(b"SIP/2.0 486 Busy Here\r\n\r\n") {
            Some(Frame::Response(code)) => assert_eq!(code, 486),
            _ => panic!("expected a 486 response"),
        }
    }

    #[test]
    fn classify_frame_ignores_non_sip_frames() {
        // The CRLF keepalive (RFC 5626 §4.4.1) shares the outbound path and
        // must not inflate the request counter.
        assert!(classify_frame(b"\r\n\r\n").is_none());
        assert!(classify_frame(b"").is_none());
        assert!(classify_frame(b" ").is_none());
        // A truncated or non-numeric status line is not a countable response.
        assert!(classify_frame(b"SIP/2.0 2").is_none());
        assert!(classify_frame(b"SIP/2.0 OK Fine\r\n").is_none());
    }

    #[test]
    fn record_frame_counts_the_outbound_direction() {
        init().unwrap();
        let metrics = metrics().unwrap();

        let before_in = request_count("BYE", "in");
        let before_out = request_count("BYE", "out");
        metrics.record_frame(b"BYE sip:bob@biloxi.com SIP/2.0\r\n\r\n", Direction::Out);

        assert_eq!(request_count("BYE", "out") - before_out, 1);
        assert_eq!(
            request_count("BYE", "in"),
            before_in,
            "an outbound frame must not touch the inbound series"
        );
    }

    /// Field names declared on `SiphonMetrics`, read back out of this file.
    ///
    /// Rust has no reflection over struct fields, and the alternative — a
    /// hand-maintained list — would rot in exactly the way the tests below
    /// exist to prevent.
    fn declared_metric_fields() -> Vec<String> {
        let source = include_str!("mod.rs");
        let start = source
            .find("pub struct SiphonMetrics {")
            .expect("SiphonMetrics struct not found — did it get renamed?");
        let body = &source[start..];
        let end = body.find("\n}").expect("unterminated SiphonMetrics struct");

        body[..end]
            .lines()
            .filter_map(|line| {
                let line = line.trim();
                // `pub name: Type,` and the two private pre-resolved arrays.
                let declaration = line.strip_prefix("pub ").unwrap_or(line);
                let (name, rest) = declaration.split_once(':')?;
                // Skip doc comments, attributes and anything that isn't a plain
                // field declaration.
                if !rest.trim_end().ends_with(',')
                    || name.is_empty()
                    || !name
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
                {
                    return None;
                }
                Some(name.to_string())
            })
            .collect()
    }

    /// Metrics whose only writer is `src/metrics/` itself — the allocator and
    /// interpreter gauges refreshed by `update_*_stats`. Everything else must be
    /// written by the subsystem it measures.
    const WRITTEN_BY_THE_METRICS_MODULE: &[&str] = &[
        "registry",
        // Written through the pre-resolved child arrays by `record_request` /
        // `record_response` / `record_frame`, never by field name, so the
        // name-appearance heuristic cannot see them.
        // `recorders_are_called_from_the_datapath` covers these instead.
        "requests_total",
        "responses_total",
        "requests_by_method",
        "responses_by_class",
        // Published by `update_uptime`, called from the dispatcher sweep.
        "uptime_seconds",
        "memory_allocated_bytes",
        "memory_resident_bytes",
        "memory_active_bytes",
        "memory_retained_bytes",
        "memory_mapped_bytes",
        "memory_metadata_bytes",
        "python_allocated_blocks",
        "glibc_system_bytes",
        "glibc_in_use_bytes",
        "glibc_free_bytes",
        "glibc_mmap_bytes",
        "glibc_arena_count",
        // Written by `record_call_cost` / `publish_spend_rate` below, from the
        // B2BUA teardown funnel and the dispatcher sweep respectively — by
        // label, never by field name, so the heuristic cannot see them.
        // `recorders_are_called_from_the_datapath` pins those call sites.
        "call_cost_total",
        "call_spend_rate",
        // Written by `set_diameter_peer_up` / `record_ro_denial` /
        // `record_ro_credit_teardown` below — from the peer reconnect task and
        // the Ro enforcement paths, by label rather than by field name, so the
        // heuristic cannot see them either.
        // `recorders_are_called_from_the_datapath` pins those call sites.
        "diameter_peer_up",
        "ro_denials_total",
        "ro_credit_teardowns_total",
        // Written by `record_diameter_inbound` below, from the one point every
        // inbound Diameter connection type dispatches through.
        "diameter_inbound_requests_total",
        "diameter_inbound_answers_total",
        "diameter_inbound_duration_seconds",
    ];

    fn crate_source_files() -> Vec<std::path::PathBuf> {
        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            let Ok(entries) = std::fs::read_dir(dir) else {
                return;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(&path, out);
                } else if path.extension().is_some_and(|ext| ext == "rs") {
                    out.push(path);
                }
            }
        }
        let mut files = Vec::new();
        walk(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut files,
        );
        files
    }

    #[test]
    fn every_declared_metric_has_a_production_write_site() {
        // The check that would have caught siphon_requests_total,
        // siphon_responses_total, siphon_connections_active,
        // siphon_dialogs_active, siphon_transactions_active,
        // siphon_uptime_seconds and siphon_script_errors_total all shipping
        // registered-but-never-incremented — every one of them exported a flat
        // zero (or no series at all) for the life of the process, so every
        // dashboard and alert built on them was silently dead.
        //
        // "Write site" is approximated by the field name appearing in a file
        // outside src/metrics/ and src/admin/ — admin only ever *reads* for the
        // JSON snapshot, so a mention there does not prove anything is
        // publishing the metric.
        let fields = declared_metric_fields();
        assert!(
            fields.len() > 40,
            "parsed only {} fields — the struct-scraping heuristic has broken, \
             which would make this test silently vacuous",
            fields.len()
        );

        let sources: Vec<(std::path::PathBuf, String)> = crate_source_files()
            .into_iter()
            .filter(|path| {
                let text = path.to_string_lossy().replace('\\', "/");
                !text.contains("/src/metrics/") && !text.contains("/src/admin/")
            })
            .filter_map(|path| std::fs::read_to_string(&path).ok().map(|body| (path, body)))
            .collect();
        assert!(!sources.is_empty(), "no source files found to scan");

        let mut unwired = Vec::new();
        for field in &fields {
            if WRITTEN_BY_THE_METRICS_MODULE.contains(&field.as_str()) {
                continue;
            }
            let needle = format!(".{field}");
            if !sources.iter().any(|(_, body)| body.contains(&needle)) {
                unwired.push(field.clone());
            }
        }

        assert!(
            unwired.is_empty(),
            "these metrics are registered but never written outside src/metrics/ \
             — they will export a flat zero forever, so either wire them up or \
             delete them: {unwired:?}"
        );
    }

    #[test]
    fn recorders_are_called_from_the_datapath() {
        // `requests_total` / `responses_total` are allow-listed above because
        // they are written through pre-resolved children rather than by field
        // name. That allow-list would happily hide them going dead again, so
        // pin the actual call sites instead: one inbound classification point
        // and one outbound, each outside src/metrics/.
        let sources: Vec<String> = crate_source_files()
            .into_iter()
            .filter(|path| {
                !path
                    .to_string_lossy()
                    .replace('\\', "/")
                    .contains("/src/metrics/")
            })
            .filter_map(|path| std::fs::read_to_string(path).ok())
            .collect();

        for recorder in [
            "record_request(",
            "record_response(",
            "record_frame(",
            // Same reasoning for the rating metrics: allow-listed above, so
            // pin where they are actually driven from.
            "record_call_cost(",
            "publish_spend_rate(",
            // And the Diameter/Ro recorders, for the same reason.
            "set_diameter_peer_up(",
            "record_ro_denial(",
            "record_ro_credit_teardown(",
            "record_diameter_inbound(",
        ] {
            assert!(
                sources.iter().any(|body| body.contains(recorder)),
                "{recorder} has no call site outside src/metrics/ — \
                 siphon_requests_total / siphon_responses_total are dead again"
            );
        }
    }

    #[test]
    fn every_declared_metric_is_surfaced_in_the_admin_snapshot() {
        // `/admin/metrics.json` is hand-written, so it drifts behind the
        // registry — which is how the control plane, per-instance media health,
        // Diameter per-command counters and the handshake-failure counter all
        // ended up collected but unreachable from the dashboard.
        let admin = include_str!("../admin/mod.rs");
        let allowed: &[&str] = &[
            "registry",
            "requests_by_method",
            "responses_by_class",
            "control_handoff_timeouts_total",
            "memory_metadata_bytes",
            "glibc_free_bytes",
            "glibc_mmap_bytes",
            "auth_ha1_cache_hits_total",
            "registrations_active",
            "uptime_seconds",
            // Surfaced as `spend.per_minute`, computed fresh from the call
            // store on the same poll that republishes the gauge — reading it
            // back out of Prometheus to render it would be the long way round.
            "call_spend_rate",
        ];

        let missing: Vec<String> = declared_metric_fields()
            .into_iter()
            .filter(|field| !allowed.contains(&field.as_str()))
            .filter(|field| !admin.contains(&format!(".{field}")))
            .collect();

        assert!(
            missing.is_empty(),
            "these metrics exist but never reach /admin/metrics.json, so the \
             dashboard cannot show them — add them to the snapshot or to the \
             allow-list with a reason: {missing:?}"
        );
    }

    #[test]
    fn class_index_clamps_out_of_range_status_codes() {
        // A malformed status line should still land in a real bucket rather
        // than panic or silently vanish.
        assert_eq!(class_index(100), 0);
        assert_eq!(class_index(699), 5);
        assert_eq!(class_index(0), 0);
        assert_eq!(class_index(999), 5);
    }

    #[test]
    fn every_method_and_class_series_exists_before_any_traffic() {
        init().unwrap();
        let output = encode_metrics();
        // Pre-resolving every child means `rate()` works from the first scrape
        // instead of returning "no data" until that method is first seen.
        for method in METHOD_LABELS {
            assert!(
                output.contains(&format!(r#"method="{method}""#)),
                "missing requests_total series for {method}"
            );
        }
        for class in CLASS_LABELS {
            assert!(
                output.contains(&format!(r#"class="{class}""#)),
                "missing responses_total series for {class}"
            );
        }
    }

    #[test]
    fn method_index_is_unique_and_in_range() {
        use crate::sip::message::Method;
        let methods = [
            Method::Invite,
            Method::Ack,
            Method::Bye,
            Method::Cancel,
            Method::Options,
            Method::Register,
            Method::Info,
            Method::Update,
            Method::Prack,
            Method::Subscribe,
            Method::Notify,
            Method::Refer,
            Method::Message,
            Method::Publish,
            Method::Extension("X".into()),
        ];
        let mut seen = std::collections::HashSet::new();
        for method in &methods {
            let index = method_index(method);
            assert!(index < METHOD_LABELS.len(), "{method:?} out of range");
            assert!(seen.insert(index), "duplicate index for {method:?}");
            // The label must describe the method it is filed under.
            if !matches!(method, Method::Extension(_)) {
                assert_eq!(METHOD_LABELS[index], method.as_str());
            }
        }
        assert_eq!(seen.len(), METHOD_LABELS.len(), "a label has no method");
    }

    #[test]
    fn metrics_encode_produces_text() {
        init().unwrap();
        let output = encode_metrics();
        // Gauges always appear (even at zero), counters appear after first observation
        assert!(
            output.contains("siphon_transactions_active"),
            "output: {}",
            &output[..output.len().min(500)]
        );
        assert!(output.contains("siphon_registrations_active"));
    }

    /// Every jemalloc statistic siphon reads has to reach `/metrics`, or the
    /// operator is asked to reason about resident memory from a subset of the
    /// allocator's own numbers. `metadata` is the one that was missing:
    /// `resident - allocated - retained` is otherwise unattributed, and it is
    /// the arena-count term.
    #[test]
    fn every_jemalloc_stat_is_exported() {
        init().unwrap();
        let output = encode_metrics();
        for gauge in [
            "siphon_memory_allocated_bytes",
            "siphon_memory_resident_bytes",
            "siphon_memory_active_bytes",
            "siphon_memory_retained_bytes",
            "siphon_memory_mapped_bytes",
            "siphon_memory_metadata_bytes",
        ] {
            assert!(output.contains(gauge), "{gauge} missing from /metrics");
        }
    }

    #[test]
    fn gauge_operations() {
        init().unwrap();
        let metrics = metrics().unwrap();

        metrics.transactions_active.set(5);
        assert_eq!(metrics.transactions_active.get(), 5);

        metrics.transactions_active.inc();
        assert_eq!(metrics.transactions_active.get(), 6);

        metrics.transactions_active.dec();
        assert_eq!(metrics.transactions_active.get(), 5);
    }

    #[test]
    fn connection_gauge_by_transport() {
        init().unwrap();
        let metrics = metrics().unwrap();

        metrics
            .connections_active
            .with_label_values(&["TCP"])
            .set(10.0);
        metrics
            .connections_active
            .with_label_values(&["UDP"])
            .set(0.0);
        metrics
            .connections_active
            .with_label_values(&["TLS"])
            .set(3.0);

        assert_eq!(
            metrics.connections_active.with_label_values(&["TCP"]).get(),
            10.0
        );
    }

    #[test]
    fn sum_int_counter_vec_totals_all_series() {
        // Built on a local, isolated vector so the shared global registry can't
        // perturb the total.
        let vector = IntCounterVec::new(Opts::new("test_reqs_total", "test"), &["method"]).unwrap();
        vector.with_label_values(&["INVITE"]).inc_by(3);
        vector.with_label_values(&["REGISTER"]).inc_by(5);
        assert_eq!(sum_int_counter_vec(&vector), 8);
    }

    #[test]
    fn gauge_vec_by_label_groups_by_key() {
        let vector = GaugeVec::new(Opts::new("test_conns_active", "test"), &["transport"]).unwrap();
        vector.with_label_values(&["udp"]).set(6.0);
        vector.with_label_values(&["tcp"]).set(2.0);
        let map = gauge_vec_by_label(&vector, "transport");
        assert_eq!(map.get("udp"), Some(&6.0));
        assert_eq!(map.get("tcp"), Some(&2.0));
        assert_eq!(map.len(), 2);
    }

    /// Build an isolated latency histogram with siphon's own bucket set.
    fn test_latency_histogram() -> HistogramVec {
        HistogramVec::new(
            HistogramOpts::new("test_latency_seconds", "test").buckets(vec![
                0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 5.0, 10.0,
            ]),
            &["command"],
        )
        .unwrap()
    }

    #[test]
    fn histogram_summary_reports_count_mean_and_p95() {
        let vector = test_latency_histogram();
        // 100 observations: 95 fast, 5 slow. p95 sits at the boundary.
        for _ in 0..95 {
            vector.with_label_values(&["CCR"]).observe(0.002);
        }
        for _ in 0..5 {
            vector.with_label_values(&["CCR"]).observe(0.4);
        }

        let summary = histogram_vec_summary_by_label(&vector, "command");
        let ccr = summary.get("CCR").expect("CCR series present");

        assert_eq!(ccr["count"].as_u64(), Some(100));
        let mean = ccr["mean"].as_f64().unwrap();
        // (95 * 0.002 + 5 * 0.4) / 100
        assert!(
            (mean - 0.0219).abs() < 1e-9,
            "mean should be the sample sum over the count, got {mean}"
        );
        // The 95th of these lands in the (0.001, 0.005] bucket that holds the
        // 95 fast samples, so it is bounded by those edges — bucket-limited
        // precision, which is the documented contract.
        let p95 = ccr["p95"].as_f64().unwrap();
        assert!(
            (0.001..=0.005).contains(&p95),
            "p95 {p95} should fall inside the bucket holding the 95th sample"
        );
    }

    #[test]
    fn histogram_summary_skips_untouched_series_and_omits_an_unbounded_p95() {
        let vector = test_latency_histogram();

        // A series that exists but was never observed carries no information;
        // emitting a zeroed row would read as "measured, and instant".
        let _ = vector.with_label_values(&["UAR"]);
        assert!(histogram_vec_summary_by_label(&vector, "command").is_empty());

        // Every sample above the last finite bucket lands in `+Inf`, which has
        // no upper edge — reporting one would be inventing a number for a tail
        // that is by definition worse than the last edge.
        for _ in 0..10 {
            vector.with_label_values(&["SAR"]).observe(60.0);
        }
        let summary = histogram_vec_summary_by_label(&vector, "command");
        let sar = summary.get("SAR").expect("SAR series present");
        assert_eq!(sar["count"].as_u64(), Some(10));
        assert!(
            sar.get("p95").is_none(),
            "a p95 in the +Inf bucket must be omitted, not guessed: {sar:?}"
        );
    }

    #[test]
    fn diameter_peers_connected_gauge() {
        // Gauge inc/dec/get mechanics on a fresh, isolated instance. The
        // process-global gauge is shared across parallel tests — the diameter
        // peer leak tests open real loopback connections that inc it — so
        // asserting absolute values on the global here would race. A fresh
        // instance is the correct unit under test for the mechanics.
        let metrics = SiphonMetrics::new().unwrap();
        assert_eq!(metrics.diameter_peers_connected.get(), 0);
        metrics.diameter_peers_connected.inc();
        metrics.diameter_peers_connected.inc();
        assert_eq!(metrics.diameter_peers_connected.get(), 2);
        metrics.diameter_peers_connected.dec();
        assert_eq!(metrics.diameter_peers_connected.get(), 1);

        // Registration + text encoding go through the global registry.
        init().unwrap();
        assert!(encode_metrics().contains("siphon_diameter_peers_connected"));
    }

    #[test]
    fn diameter_request_counters() {
        init().unwrap();
        let metrics = metrics().unwrap();
        // The registry is the process's: labels of their own, which no other
        // test sends, keep these counts exact while tests run in parallel.

        metrics
            .diameter_requests_total
            .with_label_values(&["counter-test-uar"])
            .inc();
        metrics
            .diameter_requests_total
            .with_label_values(&["counter-test-uar"])
            .inc();
        metrics
            .diameter_requests_total
            .with_label_values(&["counter-test-sar"])
            .inc();

        assert_eq!(
            metrics
                .diameter_requests_total
                .with_label_values(&["counter-test-uar"])
                .get(),
            2
        );
        assert_eq!(
            metrics
                .diameter_requests_total
                .with_label_values(&["counter-test-sar"])
                .get(),
            1
        );
    }

    #[test]
    fn diameter_error_and_watchdog_counters() {
        init().unwrap();
        let metrics = metrics().unwrap();

        // These are process-global counters; other tests (e.g. peer
        // request-timeout paths) bump the same series under the parallel test
        // runner, so assert deltas from a baseline rather than absolute values.
        let base_timeout = metrics
            .diameter_request_errors_total
            .with_label_values(&["timeout"])
            .get();
        let base_watchdog = metrics.diameter_watchdog_failures_total.get();

        metrics
            .diameter_request_errors_total
            .with_label_values(&["timeout"])
            .inc();
        metrics
            .diameter_request_errors_total
            .with_label_values(&["channel_dropped"])
            .inc();
        metrics.diameter_watchdog_failures_total.inc();

        assert_eq!(
            metrics
                .diameter_request_errors_total
                .with_label_values(&["timeout"])
                .get(),
            base_timeout + 1
        );
        assert_eq!(
            metrics.diameter_watchdog_failures_total.get(),
            base_watchdog + 1
        );

        let output = encode_metrics();
        assert!(output.contains("siphon_diameter_request_errors_total"));
        assert!(output.contains("siphon_diameter_watchdog_failures_total"));
    }

    #[test]
    fn diameter_request_duration_histogram() {
        init().unwrap();
        let metrics = metrics().unwrap();

        metrics
            .diameter_request_duration_seconds
            .with_label_values(&["MAR"])
            .observe(0.015);

        let output = encode_metrics();
        assert!(output.contains("siphon_diameter_request_duration_seconds"));
    }
}
