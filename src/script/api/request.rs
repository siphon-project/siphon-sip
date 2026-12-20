//! PyO3 wrapper for SIP requests — the `Request` object passed to Python scripts.
//!
//! This is the primary interface between Python scripts and the Rust SIP engine.
//! Scripts interact with this object via `@proxy.on_request` handlers.

use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use ipnet::IpNet;
use pyo3::prelude::*;

pub(crate) use super::request_bound::{validate_no_response, ClientTimeouts};
use super::sip_uri::{self, PySipUri};
use crate::sip::headers::cseq::CSeq;
use crate::sip::headers::nameaddr::NameAddr;
use crate::sip::headers::route::RouteEntry;
use crate::sip::headers::via::Via;
use crate::sip::message::{SipMessage, StartLine};
use crate::sip::parser::{parse_uri_complete, parse_uri_standalone};
use crate::sip::uri::format_sip_host;

/// Shared list of local domains from config.
pub type LocalDomains = Arc<Vec<String>>;

/// Whether a script-supplied reply header should replace any existing
/// header of the same name (single-value: To, From, Contact, Expires, …)
/// or append (multi-value: Via, Route, Service-Route, P-Associated-URI, …).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyHeaderOp {
    /// Replace any existing header of the same name in the response.
    Replace,
    /// Append — preserves any existing values, allows multiple values.
    Add,
}

/// The action the script chose for this request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestAction {
    /// No action taken — silent drop.
    None,
    /// Send a response.
    Reply {
        code: u16,
        reason: String,
        /// RFC 3262 — when true and code is 101..199, send as a reliable
        /// provisional response (Require: 100rel + RSeq). The dispatcher
        /// retransmits per RFC 3262 §3 timing until a matching PRACK arrives
        /// or the deadline (32s) elapses.
        reliable: bool,
    },
    /// Relay to the Request-URI (or an explicit next-hop).
    ///
    /// `flow` (when set) bypasses DNS resolution of the URI and sends
    /// the request directly to the captured inbound flow's
    /// `(connection_id, transport, source_addr, local_addr)` —
    /// load-bearing for P-CSCF MT routing where the Contact URI is
    /// unreachable (NAT, IPSec) and the only path back is the listener
    /// that received the REGISTER.  When set, `next_hop` is ignored;
    /// Via host/port comes from `flow.local_addr` instead of the
    /// per-transport via_host so IPSec port pairs are preserved
    /// (3GPP TS 33.203 §7.4).
    Relay {
        next_hop: Option<String>,
        flow: Option<super::registrar::PyFlow>,
        /// Force-send-socket egress pin (`send_socket="udp:10.0.0.1:5060"`).
        /// Validated for format at API-call time; resolved against the
        /// configured listeners in the dispatcher.  Ignored when `flow` is set
        /// (the flow already pins the egress listener).
        send_socket: Option<String>,
        /// Header fields removed from the forwarded copy only
        /// (`strip=["P-Charging-Vector"]`). The request the proxy session
        /// holds keeps them, so charging and CDRs, which read that request,
        /// still see what the script left on it. Validated by
        /// [`validate_strip`].
        strip: Vec<String>,
        /// `no_response_ms=`: how long the branch may go without any response
        /// before it is given up on as a local `408`. Validated by
        /// [`validate_no_response`].
        no_response: Option<std::time::Duration>,
    },
    /// Fork to multiple targets.
    ///
    /// `flows` is parallel to `targets`: when `flows[i]` is `Some`, that branch
    /// is sent over the captured inbound flow (RFC 5626 §5.3 connection reuse —
    /// the only way to reach a WebSocket UE) instead of DNS-resolving the URI.
    /// A flow is only attached for a `Contact` the local process accepted
    /// (`Contact.is_local`); bare-string targets always carry `None`.
    ///
    /// `routes` is also parallel to `targets`: it holds the RFC 3327 Path
    /// vector stored with that binding.  A non-empty entry becomes that
    /// branch's Route header set (and therefore its next hop), replacing any
    /// Route the script left on the request — without this every branch would
    /// inherit branch 0's route set and a Path-token edge proxy would resolve
    /// them all back to the *same* binding.  Bare-string targets carry an
    /// empty vector and keep pure Request-URI routing.
    Fork {
        targets: Vec<String>,
        flows: Vec<Option<super::registrar::PyFlow>>,
        routes: Vec<Vec<String>>,
        strategy: String,
        /// Force-send-socket egress pin applied to every branch (see
        /// [`RequestAction::Relay::send_socket`]).  A per-branch flow (`flows[i]`)
        /// still takes precedence over it for that branch.
        send_socket: Option<String>,
        /// Header fields removed from every branch as it is sent (see
        /// [`RequestAction::Relay::strip`]).
        strip: Vec<String>,
        /// The no-response bound of every branch (see
        /// [`RequestAction::Relay::no_response`]).
        no_response: Option<std::time::Duration>,
    },
}

/// Header fields siphon builds or routes on itself, which `strip=` refuses:
/// removing one from a forwarded request would break the transaction, the
/// dialog or the routing (RFC 3261 §8.1.1, §16.6), not just leave something
/// off the wire.
const UNSTRIPPABLE_HEADERS: &[&str] = &[
    "via",
    "v",
    "route",
    "record-route",
    "call-id",
    "i",
    "cseq",
    "from",
    "f",
    "to",
    "t",
    "max-forwards",
    "content-length",
    "l",
];

/// Validate a `strip=` argument: header field names, none siphon needs to
/// forward the request. Raises `ValueError` naming the offending entry.
pub(crate) fn validate_strip(strip: Option<Vec<String>>) -> PyResult<Vec<String>> {
    let strip = strip.unwrap_or_default();
    for name in &strip {
        let trimmed = name.trim();
        if trimmed.is_empty() || trimmed.contains(|c: char| c == ':' || c.is_whitespace()) {
            return Err(pyo3::exceptions::PyValueError::new_err(format!(
                "strip: {name:?} is not a header field name"
            )));
        }
        if UNSTRIPPABLE_HEADERS.contains(&trimmed.to_ascii_lowercase().as_str()) {
            return Err(pyo3::exceptions::PyValueError::new_err(format!(
                "strip: {trimmed} is managed by siphon and cannot be stripped from a relayed request"
            )));
        }
    }
    Ok(strip
        .into_iter()
        .map(|name| name.trim().to_string())
        .collect())
}

/// Format-validate a `send_socket=` argument, raising a Python `ValueError`
/// with a helpful message on a malformed spec.  Existence as a real configured
/// listener is checked later, in the dispatcher, against the `ListenerRegistry`
/// (an unknown-but-well-formed socket warns and falls back to default routing
/// rather than dropping the request).
pub(crate) fn validate_send_socket(send_socket: Option<&str>) -> PyResult<()> {
    if let Some(spec) = send_socket {
        crate::transport::parse_send_socket(spec)
            .map_err(pyo3::exceptions::PyValueError::new_err)?;
    }
    Ok(())
}

/// Python-visible SIP request object.
#[pyclass(name = "Request")]
pub struct PyRequest {
    message: Arc<Mutex<SipMessage>>,
    /// Transport protocol this request arrived on — the hop siphon accepted.
    transport_name: String,
    /// Transport the *client* used, when a front's PROXY header said it differs
    /// from the hop (lowercase scheme token). `None` when nothing contradicts
    /// the hop. Never merged into `transport_name`: that names the socket a
    /// peer must come back to, and `registrar.save()` / `src/auth` both key on
    /// it.
    client_transport: Option<String>,
    /// Source IP address.
    source_ip: String,
    /// Source port.
    source_port: u16,
    /// Whether Record-Route was requested.
    record_routed: bool,
    /// What `request.capture()` decided for the pcap spool: `Some` overrides
    /// `capture.pcap.default` either way, `None` leaves it.
    capture_decision: Option<crate::pcap_spool::CaptureDecision>,
    /// The action the script chose.
    ///
    /// One slot, shared by every handler that runs for this request, and
    /// executed once after they all return. `reply()` / `relay()` / `fork()`
    /// assign it rather than sending, so a later handler silently replaces an
    /// earlier one's decision — [`Self::propagation_stopped`] is how a handler
    /// keeps its own.
    action: RequestAction,
    /// Set by `request.stop_propagation()`: the dispatcher runs no further
    /// handlers for this request.
    propagation_stopped: bool,
    /// Authenticated username (set after digest auth succeeds).
    auth_user: Option<String>,
    /// The digest credential that verified (username as sent, realm). Unlike
    /// `auth_user`, the script cannot rewrite it; `registrar.save()` keeps it.
    auth_credential: Option<(String, Option<String>)>,
    /// Local domains from config (for `ruri.is_local`).
    local_domains: Option<LocalDomains>,
    /// Host/port pairs that identify this proxy for Route recognition
    /// (RFC 3261 §16.4).  `loose_route()` matches against this rather than
    /// `local_domains`, which answers the narrower "which SIP domains do we
    /// serve" question and for an IP-addressed proxy legitimately contains no
    /// IP at all.  `None` makes `loose_route()` fail closed — it cannot prove a
    /// Route is ours, so it must not consume it.
    self_identity: Option<Arc<crate::proxy::core::SelfIdentity>>,
    /// Transport override for Via header (set by `force_send_via`).
    via_transport_override: Option<String>,
    /// Target override for Via header (set by `force_send_via`).
    via_target_override: Option<String>,
    /// Per-relay on_reply callback (set by `relay(on_reply=...)`)
    on_reply_callback: Option<Py<PyAny>>,
    /// Per-relay on_failure callback (set by `relay(on_failure=...)`)
    on_failure_callback: Option<Py<PyAny>>,
    /// Extra headers to include in the response.  Each entry is
    /// ``(op, name, value)`` — `op` is `Replace` (set by `set_reply_header`)
    /// or `Add` (set by `add_reply_header`).
    reply_headers: Vec<(ReplyHeaderOp, String, String)>,
    /// Optional body to attach to the response built by `reply()` — set by
    /// `set_reply_body()`.  Carries ``(body, content_type)``.
    reply_body: Option<(Vec<u8>, String)>,
    /// Local port the request arrived on.  Used by `is_ipsec_protected`
    /// and `matched_sa` to detect protected traffic.  `None` for
    /// constructors that don't supply it (defaults to non-protected).
    local_port: Option<u16>,
    /// Timer B and Timer F of the transaction layer, which `no_response_ms=`
    /// is checked against. The RFC defaults unless the dispatcher hands over
    /// its own ([`Self::with_client_timeouts`]).
    client_timeouts: ClientTimeouts,
    /// Full local SocketAddr the request arrived on.  Captured for
    /// flow-aware MT routing (`registrar.save(flow_token=...)`) so the
    /// outbound relay can egress from the same listener — load-bearing
    /// for IPSec where the protected port pair must be preserved
    /// (3GPP TS 33.203 §7.4).  Mirrors `local_port` semantically but
    /// carries the full address.
    local_addr: Option<std::net::SocketAddr>,
    /// `ConnectionId.0` of the accepted inbound connection that
    /// delivered this request (TCP/TLS/WS/WSS) or the deterministic
    /// `(local, remote)` hash for UDP.  Captured for flow-keyed MT
    /// routing — the relay path uses this to look up the live write
    /// half in `connection_map` instead of DNS-resolving the URI.
    inbound_connection_id: Option<u64>,
    /// URIs of Route entries consumed by `loose_route()` (RFC 3261 §16.4),
    /// captured in pop order (topmost first).  Exposed via the
    /// `consumed_routes` / `consumed_route_user` getters so scripts can
    /// recover pre-pop metadata such as the `orig`/`term` user-part the
    /// P-CSCF preloaded on the IMS service-route.
    consumed_routes: Vec<String>,
    /// Hold for in-dialog messages that must follow this request's reply.
    /// Set by the dispatcher for SUBSCRIBE only; `subscribe_state.accept()` /
    /// `create()` hand it to the handle they return.
    reply_gate: Option<Arc<super::proxy_utils::ReplyGate>>,
    /// The bytes it was received as, and the registrar events its saves hold.
    wire_capture: super::request_wire::WireCapture,
}

impl PyRequest {
    pub fn new(
        message: Arc<Mutex<SipMessage>>,
        transport_name: String,
        source_ip: String,
        source_port: u16,
    ) -> Self {
        Self {
            message,
            transport_name,
            client_transport: None,
            source_ip,
            source_port,
            record_routed: false,
            capture_decision: None,
            action: RequestAction::None,
            propagation_stopped: false,
            auth_user: None,
            auth_credential: None,
            local_domains: None,
            self_identity: None,
            via_transport_override: None,
            via_target_override: None,
            on_reply_callback: None,
            on_failure_callback: None,
            reply_headers: vec![],
            reply_body: None,
            local_port: None,
            client_timeouts: ClientTimeouts::default(),
            local_addr: None,
            inbound_connection_id: None,
            consumed_routes: vec![],
            reply_gate: None,
            wire_capture: Default::default(),
        }
    }

    /// Attach the Route self-identity used by `loose_route()`.
    ///
    /// Separate from `with_local_domains` because the two answer different
    /// questions: `local_domains` is which SIP domains we serve,
    /// `self_identity` is which host/port pairs identify us on the wire
    /// (RFC 3261 §16.4).  Without it `loose_route()` fails closed.
    pub fn with_self_identity(
        mut self,
        self_identity: Arc<crate::proxy::core::SelfIdentity>,
    ) -> Self {
        self.self_identity = Some(self_identity);
        self
    }

    /// Check `no_response_ms=` against the transaction timers the request will
    /// actually be relayed under.
    pub fn with_client_timeouts(mut self, timers: &crate::transaction::timer::TimerConfig) -> Self {
        self.client_timeouts = ClientTimeouts::of(timers);
        self
    }

    /// Create with local domain awareness for `ruri.is_local`.
    ///
    /// The served domains double as a baseline Route self-identity: for a proxy
    /// addressed by name, a Route at one of its own domains does identify it
    /// (RFC 3261 §16.4).  The dispatcher then overrides this with the full
    /// identity via [`Self::with_self_identity`], which also covers the
    /// addresses and ports a name-based list cannot express.
    pub fn with_local_domains(
        message: Arc<Mutex<SipMessage>>,
        transport_name: String,
        source_ip: String,
        source_port: u16,
        local_domains: LocalDomains,
    ) -> Self {
        let mut identity = crate::proxy::core::SelfIdentity::new();
        for domain in local_domains.iter() {
            identity.add_alias(domain);
        }
        Self {
            message,
            transport_name,
            client_transport: None,
            source_ip,
            source_port,
            record_routed: false,
            capture_decision: None,
            action: RequestAction::None,
            propagation_stopped: false,
            auth_user: None,
            auth_credential: None,
            local_domains: Some(local_domains),
            self_identity: Some(Arc::new(identity)),
            via_transport_override: None,
            via_target_override: None,
            on_reply_callback: None,
            on_failure_callback: None,
            reply_headers: vec![],
            reply_body: None,
            local_port: None,
            client_timeouts: ClientTimeouts::default(),
            local_addr: None,
            inbound_connection_id: None,
            consumed_routes: vec![],
            reply_gate: None,
            wire_capture: Default::default(),
        }
    }

    /// Set the local port the request arrived on (used by IPsec-aware
    /// getters like `is_ipsec_protected` and `matched_sa`).
    pub fn set_local_port(&mut self, port: u16) {
        self.local_port = Some(port);
    }

    /// Set the captured inbound flow (full local SocketAddr + accepted
    /// connection id).  Called by the dispatcher when the request enters
    /// from a listener so `registrar.save(flow_token=...)` and
    /// `request.flow` can stitch the binding to the live wire.
    pub fn set_inbound_flow(&mut self, local_addr: std::net::SocketAddr, connection_id: u64) {
        self.local_addr = Some(local_addr);
        self.inbound_connection_id = Some(connection_id);
    }

    /// Attach the gate that holds in-dialog messages behind this request's reply
    /// (the dispatcher closes its own clone once the handlers have returned).
    pub fn set_reply_gate(&mut self, gate: Arc<super::proxy_utils::ReplyGate>) {
        gate.register_dialog_of(&self.message);
        self.reply_gate = Some(gate);
    }

    /// Record the bytes this request was received as, for `request.wire`.
    /// A refcount on the receive buffer, not a copy.
    pub fn set_wire(&mut self, wire: bytes::Bytes) {
        self.wire_capture.set_wire(wire);
    }

    /// Hold the events `registrar.save()` produces until the dispatcher has
    /// handed the reply to the transport (main request dispatch only).
    pub fn defer_registrar_events(&mut self) {
        self.wire_capture.defer_registrar_events();
    }

    /// The hold this request's `registrar.save()` calls record into.
    pub(crate) fn registrar_hold(
        &mut self,
        registrar: &Arc<crate::registrar::Registrar>,
    ) -> &mut crate::registrar::RegisterEventHold {
        self.wire_capture.hold(registrar)
    }

    /// Take the hold, once every handler has returned.
    pub fn take_registrar_hold(&mut self) -> Option<crate::registrar::RegisterEventHold> {
        self.wire_capture.take_hold()
    }

    /// The gate set by [`Self::set_reply_gate`], if any.
    pub(crate) fn reply_gate(&self) -> Option<Arc<super::proxy_utils::ReplyGate>> {
        self.reply_gate.clone()
    }

    /// Record what the client spoke, when a front's PROXY header reported a
    /// transport different from the hop. Additive: the hop stays in
    /// `transport_name`, which routing, registrar and auto-ban all read.
    pub fn set_client_transport(&mut self, client_transport: Option<crate::transport::Transport>) {
        self.client_transport = client_transport.map(|t| t.as_scheme().to_string());
    }

    /// The client's own transport, when a front declared one (Rust-side accessor).
    pub fn client_transport_name(&self) -> Option<&str> {
        self.client_transport.as_deref()
    }

    /// Full local SocketAddr the request arrived on (Rust-side accessor).
    pub fn inbound_local_addr(&self) -> Option<std::net::SocketAddr> {
        self.local_addr
    }

    /// Inbound `ConnectionId.0` (Rust-side accessor).
    pub fn inbound_connection_id_u64(&self) -> Option<u64> {
        self.inbound_connection_id
    }

    /// Whether a handler asked the dispatcher to stop running the rest of the
    /// chain for this request (`request.stop_propagation()`).
    pub fn is_propagation_stopped(&self) -> bool {
        self.propagation_stopped
    }

    /// Get the action the script chose.
    pub fn action(&self) -> &RequestAction {
        &self.action
    }

    /// Whether the script called record_route().
    pub fn is_record_routed(&self) -> bool {
        self.record_routed
    }

    /// What the script decided about capturing this call to the pcap spool.
    pub fn capture_decision(&self) -> Option<crate::pcap_spool::CaptureDecision> {
        self.capture_decision
    }

    /// Set the authenticated username (called from auth module after digest check).
    pub fn set_auth_user(&mut self, username: String) {
        self.auth_user = Some(username);
    }

    /// Record a verified digest: `username` as the device sent it, in
    /// `realm`. Sets `auth_user` too, which the script may then rewrite.
    pub fn set_authenticated(&mut self, username: String, realm: Option<String>) {
        self.auth_user = Some(username.clone());
        self.auth_credential = Some((username, realm));
    }

    /// The verified digest username and realm, as [`Self::set_authenticated`] recorded them.
    pub fn auth_credential(&self) -> Option<(&str, Option<&str>)> {
        let (username, realm) = self.auth_credential.as_ref()?;
        Some((username, realm.as_deref()))
    }

    /// Get the authenticated username (Rust-side accessor).
    pub fn get_auth_user(&self) -> Option<&str> {
        self.auth_user.as_deref()
    }

    /// Set a reply action from Rust code (e.g., auth challenges).
    pub fn set_reply(&mut self, code: u16, reason: String) {
        self.action = RequestAction::Reply {
            code,
            reason,
            reliable: false,
        };
    }

    /// Get the underlying SIP message.
    pub fn message(&self) -> Arc<Mutex<SipMessage>> {
        Arc::clone(&self.message)
    }

    /// Get the source IP as a string reference (Rust-side accessor).
    pub fn source_ip_str(&self) -> &str {
        &self.source_ip
    }

    /// Get the transport name (Rust-side accessor).
    pub fn transport_name(&self) -> &str {
        &self.transport_name
    }

    /// Get the source address as a SocketAddr (for registrar received tracking).
    pub fn source_socket_addr(&self) -> Option<std::net::SocketAddr> {
        self.source_ip
            .parse::<std::net::IpAddr>()
            .ok()
            .map(|ip| std::net::SocketAddr::new(ip, self.source_port))
    }

    /// Resolve the active IPsec SA pair that decrypted this request, if any.
    ///
    /// Rust-only shared core behind the `matched_sa` Python getter and the
    /// registrar refresh re-pin (`protected_ue_flow`).  Returns `None` when
    /// the request did not arrive on a configured P-CSCF protected port or no
    /// active SA matches its source `(addr, port)`.
    pub(crate) fn resolve_protected_sa(&self) -> Option<crate::ipsec::SecurityAssociationPair> {
        let port = self.local_port?;
        if !super::ipsec::is_protected_local_port(port) {
            return None;
        }
        let ue_addr: std::net::IpAddr = self.source_ip.parse().ok()?;
        super::ipsec::find_sa_for_ue(&ue_addr, self.source_port)
    }

    /// `(ue_addr, ue_port_c)` of the IPsec SA bound to this request's flow
    /// when it arrived protected, else `None`.
    ///
    /// `ue_port_c` is the SA's canonical `contact_key` port (the UE's
    /// protected client port), resolved even when the refresh arrived from
    /// the UE's server port.  Consumed by `registrar.save_proxy` / `save` to
    /// re-pin the SA hard-lifetime on a REGISTER refresh so an actively-
    /// refreshing UE's SA tracks its binding (3GPP TS 33.203 §7.4) instead of
    /// ageing out under it.
    pub(crate) fn protected_ue_flow(&self) -> Option<(std::net::IpAddr, u16)> {
        let sa = self.resolve_protected_sa()?;
        Some((sa.ue_addr, sa.ue_port_c))
    }

    /// Get Via transport override (set by `force_send_via`).
    pub fn via_transport_override(&self) -> Option<&str> {
        self.via_transport_override.as_deref()
    }

    /// Get Via target override (set by `force_send_via`).
    pub fn via_target_override(&self) -> Option<&str> {
        self.via_target_override.as_deref()
    }

    /// Take the per-relay on_reply callback (consumes it).
    pub fn take_on_reply_callback(&mut self) -> Option<Py<PyAny>> {
        self.on_reply_callback.take()
    }

    /// Take the per-relay on_failure callback (consumes it).
    pub fn take_on_failure_callback(&mut self) -> Option<Py<PyAny>> {
        self.on_failure_callback.take()
    }

    /// Take the accumulated reply headers (consumed by the dispatcher).
    pub fn take_reply_headers(&mut self) -> Vec<(ReplyHeaderOp, String, String)> {
        std::mem::take(&mut self.reply_headers)
    }

    /// Queue a multi-value reply header (append semantics) from Rust-side
    /// callers — e.g. the registrar enumerating REGISTER 200 OK `Contact`
    /// bindings (RFC 3261 §10.3 step 8).
    pub fn push_reply_header_add(&mut self, name: &str, value: String) {
        self.reply_headers
            .push((ReplyHeaderOp::Add, name.to_string(), value));
    }

    /// Queue a single-value reply header (replace semantics) from Rust-side
    /// callers, e.g. the registrar's `Min-Expires` / `Retry-After` on a refusal.
    pub fn push_reply_header_replace(&mut self, name: &str, value: String) {
        self.reply_headers
            .push((ReplyHeaderOp::Replace, name.to_string(), value));
    }

    /// Take the response body set by `set_reply_body()` (consumed by the dispatcher).
    pub fn take_reply_body(&mut self) -> Option<(Vec<u8>, String)> {
        self.reply_body.take()
    }

    // --- CDR helper accessors (Rust-side, no PyResult) ---

    /// SIP method string for CDR.
    pub fn cdr_method(&self) -> String {
        let message = match self.message.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                tracing::warn!("lock poisoned in cdr_method, using poisoned guard");
                poisoned.into_inner()
            }
        };
        match &message.start_line {
            StartLine::Request(request_line) => request_line.method.as_str().to_string(),
            _ => "UNKNOWN".to_string(),
        }
    }

    /// Call-ID for CDR.
    pub fn cdr_call_id(&self) -> String {
        let message = match self.message.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                tracing::warn!("lock poisoned in cdr_call_id, using poisoned guard");
                poisoned.into_inner()
            }
        };
        message.headers.call_id().cloned().unwrap_or_default()
    }

    /// From URI string for CDR.
    pub fn cdr_from_uri(&self) -> String {
        let message = match self.message.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                tracing::warn!("lock poisoned in cdr_from_uri, using poisoned guard");
                poisoned.into_inner()
            }
        };
        message
            .headers
            .from()
            .and_then(|v| NameAddr::parse(v).ok())
            .map(|na| na.uri.to_string())
            .unwrap_or_default()
    }

    /// To URI string for CDR.
    pub fn cdr_to_uri(&self) -> String {
        let message = match self.message.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                tracing::warn!("lock poisoned in cdr_to_uri, using poisoned guard");
                poisoned.into_inner()
            }
        };
        message
            .headers
            .to()
            .and_then(|v| NameAddr::parse(v).ok())
            .map(|na| na.uri.to_string())
            .unwrap_or_default()
    }

    /// Request-URI string for CDR.
    pub fn cdr_ruri(&self) -> String {
        let message = match self.message.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                tracing::warn!("lock poisoned in cdr_ruri, using poisoned guard");
                poisoned.into_inner()
            }
        };
        match &message.start_line {
            StartLine::Request(request_line) => request_line.request_uri.to_string(),
            _ => String::new(),
        }
    }

    /// Source IP for CDR.
    pub fn cdr_source_ip(&self) -> String {
        self.source_ip.clone()
    }

    /// Transport name for CDR.
    pub fn cdr_transport(&self) -> String {
        self.transport_name.clone()
    }

    /// Candidate `cdr_sessions` keys for this request's auto-emit CDR.
    ///
    /// The dispatcher tracks a proxy call under `<Call-ID>\0<INVITE From-tag>`.
    /// An in-dialog request from the callee carries that tag as its *To*-tag,
    /// so both are offered and the first that resolves wins — the same
    /// caller/callee resolution `CdrProxyStop::finalize` does at teardown.
    pub fn cdr_session_key_candidates(&self) -> Vec<String> {
        let message = match self.message.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                tracing::warn!("lock poisoned in cdr_session_key_candidates, using poisoned guard");
                poisoned.into_inner()
            }
        };
        let Some(call_id) = message.headers.call_id() else {
            return Vec::new();
        };
        let from_tag = message
            .headers
            .from()
            .and_then(|v| NameAddr::parse(v).ok())
            .and_then(|na| na.tag);
        let to_tag = message
            .headers
            .to()
            .and_then(|v| NameAddr::parse(v).ok())
            .and_then(|na| na.tag);

        let mut keys = Vec::with_capacity(2);
        if let Some(tag) = &from_tag {
            keys.push(format!("{call_id}\0{tag}"));
        }
        if let Some(tag) = &to_tag {
            if from_tag.as_deref() != Some(tag.as_str()) {
                keys.push(format!("{call_id}\0{tag}"));
            }
        }
        keys
    }

    /// Candidate Rf-session storage keys for the CDR auto-stamp lookup.
    ///
    /// Mirrors the keying scheme used by the dispatcher's auto-emit
    /// hooks (TS 32.260 §5.5 ICID + role suffix, with SIP-dialog
    /// fallback): up to eight candidates spanning ICID-keyed orig/term
    /// records and dialog-keyed orig/term records via both From-tag
    /// and To-tag.  The CDR API stamps the first match.
    pub fn cdr_rf_dialog_key_candidates(&self) -> Vec<String> {
        let message = match self.message.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                tracing::warn!(
                    "lock poisoned in cdr_rf_dialog_key_candidates, using poisoned guard"
                );
                poisoned.into_inner()
            }
        };
        let icid = message
            .headers
            .get("P-Charging-Vector")
            .and_then(|v| crate::sip::headers::charging::ChargingVector::parse(v).icid);
        let call_id = message.headers.call_id();
        let from_tag = message
            .headers
            .from()
            .and_then(|v| NameAddr::parse(v).ok())
            .and_then(|na| na.tag);
        let to_tag = message
            .headers
            .to()
            .and_then(|v| NameAddr::parse(v).ok())
            .and_then(|na| na.tag);

        crate::diameter::rf_service::rf_lookup_candidates(
            icid.as_deref(),
            call_id.map(|s| s.as_str()),
            from_tag.as_deref(),
            to_tag.as_deref(),
        )
    }

    // --- LI helper accessors (Rust-side, no PyResult) ---

    /// SIP method for LI.
    pub fn li_method(&self) -> String {
        self.cdr_method()
    }

    /// Call-ID for LI correlation.
    pub fn li_call_id(&self) -> String {
        self.cdr_call_id()
    }

    /// From URI for LI target matching.
    pub fn li_from_uri(&self) -> Option<String> {
        let message = match self.message.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                tracing::warn!("lock poisoned in li_from_uri, using poisoned guard");
                poisoned.into_inner()
            }
        };
        message
            .headers
            .from()
            .and_then(|v| NameAddr::parse(v).ok())
            .map(|na| na.uri.to_string())
    }

    /// To URI for LI target matching.
    pub fn li_to_uri(&self) -> Option<String> {
        let message = match self.message.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                tracing::warn!("lock poisoned in li_to_uri, using poisoned guard");
                poisoned.into_inner()
            }
        };
        message
            .headers
            .to()
            .and_then(|v| NameAddr::parse(v).ok())
            .map(|na| na.uri.to_string())
    }

    /// Request-URI for LI target matching.
    pub fn li_ruri(&self) -> Option<String> {
        let message = match self.message.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                tracing::warn!("lock poisoned in li_ruri, using poisoned guard");
                poisoned.into_inner()
            }
        };
        match &message.start_line {
            StartLine::Request(request_line) => Some(request_line.request_uri.to_string()),
            _ => None,
        }
    }

    /// Source IP for LI target matching.
    pub fn li_source_ip(&self) -> Option<std::net::IpAddr> {
        self.source_ip.parse().ok()
    }
}

#[pymethods]
impl PyRequest {
    // -----------------------------------------------------------------------
    // Properties
    // -----------------------------------------------------------------------

    /// SIP method as a string (e.g. "INVITE", "REGISTER").
    #[getter]
    fn method(&self) -> PyResult<String> {
        let message = self.lock()?;
        match &message.start_line {
            StartLine::Request(request_line) => Ok(request_line.method.as_str().to_string()),
            _ => Err(pyo3::exceptions::PyRuntimeError::new_err("not a request")),
        }
    }

    /// The request exactly as it was received: every byte of the datagram or
    /// stream frame, compact header forms, header order, folding and body
    /// untouched (``bytes``). ``None`` where siphon did not receive this
    /// request itself: one built by a script, or the request object handed to
    /// ``on_reply`` and ``on_failure`` callbacks, which are rebuilt from the
    /// parsed message.
    ///
    /// Unlike serialising the parsed request, this is what the peer sent, which
    /// is what a third-party REGISTER carries as its ``message/sip`` body
    /// (3GPP TS 24.229 clause 5.4.1.7).
    ///
    /// ```python
    /// @proxy.on_request("REGISTER")
    /// def register(request):
    ///     raw = request.wire          # b"REGISTER sip:... SIP/2.0\r\n..."
    /// ```
    #[getter]
    fn wire<'py>(&self, python: Python<'py>) -> Option<Bound<'py, pyo3::types::PyBytes>> {
        self.wire_capture
            .wire()
            .map(|wire| pyo3::types::PyBytes::new(python, wire))
    }

    /// Request-URI as a SipUri. Assigning to its `user`, `host` or `port`
    /// rewrites the request, through the same checks as `set_ruri()`.
    #[getter]
    fn ruri(&self) -> PyResult<PySipUri> {
        let message = self.lock()?;
        match &message.start_line {
            StartLine::Request(request_line) => {
                let uri = request_line.request_uri.clone();
                let py_uri = match &self.local_domains {
                    Some(domains) => PySipUri::with_local_domains(uri, Arc::clone(domains)),
                    None => PySipUri::new(uri),
                };
                // Assigning `request.ruri.user = ...` rewrites this request.
                Ok(py_uri.bound_to_request(Arc::clone(&self.message)))
            }
            _ => Err(pyo3::exceptions::PyRuntimeError::new_err("not a request")),
        }
    }

    /// Assign the Request-URI: `request.ruri = "sip:bob@example.com"`.
    ///
    /// Same as `request.set_ruri(...)`.
    #[setter(ruri)]
    fn assign_ruri(&self, value: &Bound<'_, PyAny>) -> PyResult<()> {
        self.set_ruri(value)
    }

    /// Replace the whole Request-URI with a string or a SipUri object.
    ///
    /// The string is a complete URI, parsed exactly as it would be off the
    /// wire, so userinfo parameters, port and URI parameters all carry:
    ///
    /// ```python
    /// request.set_ruri("sip:bob@example.com")
    /// request.set_ruri("sip:+15551234567@gw1.example.net:5080;user=phone")
    /// request.set_ruri("sip:+15551234567;npdi;rn=+15559876543@carrier.example.net;user=phone")
    /// request.set_ruri("tel:+15551234567")
    /// ```
    ///
    /// Raises `ValueError` if the string does not parse, leaving the R-URI
    /// unchanged.
    fn set_ruri(&self, value: &Bound<'_, PyAny>) -> PyResult<()> {
        let candidate = if let Ok(py_uri) = value.cast::<PySipUri>() {
            py_uri.borrow().inner().clone()
        } else {
            let text: String = value.extract().map_err(|_| {
                pyo3::exceptions::PyTypeError::new_err("ruri must be a string or SipUri object")
            })?;
            parse_uri_complete(&text).map_err(|error| {
                pyo3::exceptions::PyValueError::new_err(format!("invalid SIP URI: {error}"))
            })?
        };
        sip_uri::check_components(&candidate)?;
        sip_uri::commit_request_uri(&self.message, candidate)?;
        Ok(())
    }

    /// From URI parsed from the From header.
    #[getter]
    #[allow(clippy::wrong_self_convention)]
    fn from_uri(&self) -> PyResult<Option<PySipUri>> {
        let message = self.lock()?;
        Ok(parse_nameaddr_uri(message.headers.from()))
    }

    /// To URI parsed from the To header.
    #[getter]
    fn to_uri(&self) -> PyResult<Option<PySipUri>> {
        let message = self.lock()?;
        Ok(parse_nameaddr_uri(message.headers.to()))
    }

    /// From-tag.
    #[getter]
    #[allow(clippy::wrong_self_convention)]
    fn from_tag(&self) -> PyResult<Option<String>> {
        let message = self.lock()?;
        Ok(parse_nameaddr_tag(message.headers.from()))
    }

    /// To-tag (None for initial requests).
    #[getter]
    fn to_tag(&self) -> PyResult<Option<String>> {
        let message = self.lock()?;
        Ok(parse_nameaddr_tag(message.headers.to()))
    }

    /// Call-ID header value.
    #[getter]
    fn call_id(&self) -> PyResult<Option<String>> {
        let message = self.lock()?;
        Ok(message.headers.call_id().cloned())
    }

    /// CSeq as a tuple (sequence_number, method_string).
    #[getter]
    fn cseq(&self) -> PyResult<Option<(u32, String)>> {
        let message = self.lock()?;
        match message.headers.cseq() {
            Some(raw) => match CSeq::parse(raw) {
                Ok(cseq) => Ok(Some((cseq.sequence, cseq.method.as_str().to_string()))),
                Err(_) => Ok(None),
            },
            None => Ok(None),
        }
    }

    /// Whether the request is in-dialog (has both From-tag and To-tag).
    #[getter]
    fn in_dialog(&self) -> PyResult<bool> {
        let from_tag = self.from_tag()?;
        let to_tag = self.to_tag()?;
        Ok(from_tag.is_some() && to_tag.is_some())
    }

    /// Max-Forwards value.
    #[getter]
    fn max_forwards(&self) -> PyResult<u8> {
        let message = self.lock()?;
        Ok(message.headers.max_forwards().unwrap_or(70))
    }

    /// Message body as bytes, or None if empty.
    #[getter]
    fn body(&self) -> PyResult<Option<Vec<u8>>> {
        let message = self.lock()?;
        if message.body.is_empty() {
            Ok(None)
        } else {
            Ok(Some(message.body.clone()))
        }
    }

    /// Content-Type header value.
    #[getter]
    fn content_type(&self) -> PyResult<Option<String>> {
        let message = self.lock()?;
        Ok(message.headers.content_type().cloned())
    }

    /// Transport protocol ("udp", "tcp", "tls", "ws", "wss").
    ///
    /// Always the hop siphon accepted — the socket a peer must come back to.
    /// Behind a connection-terminating front that is the *front's* transport,
    /// not the phone's; read :attr:`client_transport` for that.
    #[getter]
    fn transport(&self) -> String {
        self.transport_name.clone()
    }

    /// Transport the client used to reach the front ("tls", "wss", …), or
    /// ``None`` when no front declared one.
    ///
    /// Populated only on a ``proxy_protocol`` listener, from the v2
    /// ``PP2_TYPE_SSL`` TLV: a re-encrypting front terminates the phone's TLS
    /// and opens its own plaintext connection, so :attr:`transport` reads
    /// ``"tcp"`` while this reads ``"tls"``.
    ///
    /// ``None`` does not mean insecure — it means nothing contradicts the hop.
    /// Prefer :attr:`client_is_secure` over comparing this yourself.
    #[getter]
    pub(crate) fn client_transport(&self) -> Option<String> {
        self.client_transport.clone()
    }

    /// Whether the client reached siphon over a secure transport.
    ///
    /// Answers for the client's own hop, whichever it was: the front-declared
    /// transport when there is one, otherwise :attr:`transport`. So a UA that
    /// connected straight to a TLS listener and one that reached a
    /// TLS-terminating front both report ``True``.
    #[getter]
    pub(crate) fn client_is_secure(&self) -> bool {
        let effective = self
            .client_transport
            .as_deref()
            .unwrap_or(&self.transport_name);
        crate::transport::Transport::from_scheme(effective)
            .is_some_and(crate::transport::Transport::is_secure)
    }

    /// Source IP address.
    #[getter]
    fn source_ip(&self) -> String {
        self.source_ip.clone()
    }

    /// Source port.
    #[getter]
    fn source_port(&self) -> u16 {
        self.source_port
    }

    /// User-Agent header value.
    #[getter]
    fn user_agent(&self) -> PyResult<Option<String>> {
        let message = self.lock()?;
        Ok(message.headers.get("User-Agent").cloned())
    }

    /// Authenticated username (set after digest auth succeeds).
    #[getter]
    fn auth_user(&self) -> Option<String> {
        self.auth_user.clone()
    }

    /// Overwrite the authenticated username.
    ///
    /// The digest helpers set this to the username exactly as it appeared in
    /// the `Authorization` / `Proxy-Authorization` header, because that is the
    /// string the response was computed over and siphon must not guess at its
    /// structure. Deployments where the authentication identity is not the
    /// subscriber identity need to say so themselves — IMS is the standard
    /// case (a private identity `user@realm` authenticating a public identity),
    /// and any scheme that carries a validity prefix or a tenant qualifier in
    /// the username is the same shape.
    ///
    /// Assign it after verification, once the script has reduced the
    /// credential to the identity it wants downstream:
    ///
    /// ```python
    /// if not auth.verify_digest(request, realm):
    ///     auth.require_www_digest(request, realm)
    ///     return
    /// request.auth_user = normalise(request.auth_user)
    /// registrar.save(request)
    /// ```
    ///
    /// Everything keyed on the authenticated identity reads the new value:
    /// `registrar.enforce_auth_aor_match`, which compares it to the AoR
    /// userpart, and the CDR's `auth_user` field. Setting it *before*
    /// verifying therefore defeats that comparison — it is an assertion about
    /// an identity already proven, not a way to prove one.
    #[setter(auth_user)]
    pub(crate) fn py_set_auth_user(&mut self, username: Option<String>) {
        self.auth_user = username;
    }

    /// The digest username the request verified with, exactly as the device
    /// sent it. Read-only: assigning `request.auth_user` leaves it alone, and
    /// `registrar.save()` stores both, so a binding stays traceable to (and
    /// removable by) the credential that registered it. `None` until a digest
    /// verifies.
    #[getter(auth_username)]
    fn py_auth_username(&self) -> Option<String> {
        self.auth_credential
            .as_ref()
            .map(|(username, _)| username.clone())
    }

    /// Contact expires value — from the Contact header `expires` parameter,
    /// or the `Expires` header, or `None` if neither is present.
    ///
    /// Used to classify REGISTER as de-register (expires == 0).
    #[getter]
    fn contact_expires(&self) -> PyResult<Option<u32>> {
        let message = self.lock()?;
        // Check Contact header for expires= parameter first
        if let Some(raw) = message.headers.get("Contact") {
            if let Ok(nameaddr) = NameAddr::parse(raw) {
                if let Some(expires) = nameaddr.expires {
                    return Ok(Some(expires));
                }
            }
        }
        // Fall back to Expires header
        Ok(message
            .headers
            .get("Expires")
            .and_then(|value| value.trim().parse::<u32>().ok()))
    }

    /// Event header value (e.g. "reg", "presence").
    #[getter]
    fn event(&self) -> PyResult<Option<String>> {
        let message = self.lock()?;
        Ok(message.headers.get("Event").cloned())
    }

    // -----------------------------------------------------------------------
    // IPsec / 3GPP TS 33.203 — see src/script/api/ipsec.rs for the broader
    // sec-agree primitive surface.
    // -----------------------------------------------------------------------

    /// Parse the ``Security-Client`` header (RFC 3329, 3GPP TS 33.203) into
    /// a list of :class:`SecurityOffer`.  Returns ``[]`` when the header is
    /// absent or contains no parseable offers.  Each offer carries the UE
    /// address from :attr:`source_ip` so it can be passed directly to
    /// :func:`siphon.ipsec.allocate`.
    fn parse_security_client(&self) -> PyResult<Vec<super::ipsec::PySecurityOffer>> {
        let message = self.lock()?;
        Ok(super::ipsec::security_offers_for_register(
            &message.headers,
            &self.source_ip,
        ))
    }

    /// Whether this request arrived over an IPsec-protected SA.
    ///
    /// Returns ``True`` when the request's local port matches one of the
    /// configured P-CSCF protected ports (`ipsec.pcscf_port_c` /
    /// `ipsec.pcscf_port_s`).  Always ``False`` when no `ipsec` block is
    /// configured.  This is a fast, allocation-free check; the heavier
    /// SA lookup happens via :attr:`matched_sa`.
    #[getter]
    fn is_ipsec_protected(&self) -> bool {
        match self.local_port {
            Some(port) => super::ipsec::is_protected_local_port(port),
            None => false,
        }
    }

    /// Handle to the SA that decrypted this request, or ``None``.
    ///
    /// Resolves by walking the active SA table for one matching this
    /// request's source `(addr, port)`.  Returns ``None`` when no SA
    /// matches (including when `ipsec` is not configured).
    #[getter]
    fn matched_sa(&self) -> Option<super::ipsec::PySAHandle> {
        self.resolve_protected_sa()
            .as_ref()
            .map(super::ipsec::PySAHandle::from_sa)
    }

    // -----------------------------------------------------------------------
    // Methods
    // -----------------------------------------------------------------------

    /// Send a response with the given status code and reason phrase.
    ///
    /// `reliable=True` (RFC 3262) is only meaningful for 101..199 INVITE
    /// responses and only when the UAC advertised `100rel` in Supported or
    /// Require. The dispatcher attaches `Require: 100rel` + a fresh `RSeq`,
    /// retransmits the response (T1 doubling to T2, deadline 32s) until a
    /// matching PRACK arrives, then auto-200s the PRACK.
    #[pyo3(signature = (code, reason, reliable=false))]
    fn reply(&mut self, code: u16, reason: &str, reliable: bool) {
        self.action = RequestAction::Reply {
            code,
            reason: reason.to_string(),
            reliable,
        };
    }

    /// Stop the dispatcher running any further handlers for this request.
    ///
    /// Every ``@proxy.on_request`` handler whose filter matches runs, and they
    /// share one request object with a **single action slot**. ``reply()`` /
    /// ``relay()`` / ``fork()`` assign that slot rather than sending anything,
    /// and only its final value is executed — so a later handler silently
    /// replaces an earlier one's routing decision. Registration order decides,
    /// which is rarely what the author meant:
    ///
    /// ```python,ignore
    /// @proxy.on_request("OPTIONS")
    /// def probe(request):
    ///     request.reply(200, "OK")      # discarded below
    ///
    /// @proxy.on_request
    /// def route(request):
    ///     request.relay(NEXT_HOP)       # the probe is forwarded, not answered
    /// ```
    ///
    /// Calling ``request.stop_propagation()`` after the reply keeps it: the
    /// dispatcher stops the chain and executes what this handler chose.
    ///
    /// It is opt-in on purpose. Answering is not on its own a request to stop —
    /// a metrics or logging handler running afterwards is legitimate, and
    /// stopping by default would silently drop it.
    ///
    /// Idempotent, and it does not disturb the action already chosen.
    fn stop_propagation(&mut self) {
        self.propagation_stopped = true;
    }

    /// Relay the request to its Request-URI, or to an explicit next-hop,
    /// or — when ``flow=`` is supplied — to a captured inbound flow.
    ///
    /// `flow` (typically `binding.flow` from
    /// ``registrar.lookup_by_token(...)``) bypasses DNS resolution of
    /// the Request-URI and writes directly to the listener that received
    /// the original REGISTER.  Required for P-CSCF MT routing where
    /// the UE's Contact URI is unreachable (NAT, IPSec) and the only
    /// path back is the captured flow (TS 24.229 §5.2.7.2).  When
    /// supplied, `next_hop` is ignored.
    ///
    /// Optional callbacks:
    /// - `on_reply`: called with `(request, reply)` when a response arrives
    /// - `on_failure`: called with `(request, code, reason)` on error response
    ///
    /// `no_response_ms` gives the next hop that long to send *any* response
    /// (a `100 Trying` counts). Silent past it, the branch ends as a locally
    /// generated `408 Request Timeout` that reaches `on_failure` /
    /// `@proxy.on_failure` exactly as a Timer B / Timer F expiry does, so the
    /// script can fail over early (TS 24.229 §5.4.3.3, a next hop that does
    /// not answer within a configurable time). The request stops being
    /// retransmitted; an INVITE is not CANCELled then (RFC 3261 §9.1 forbids a
    /// CANCEL before a provisional), but a provisional that arrives later
    /// draws its CANCEL. Once any response has arrived the bound is gone: an
    /// INVITE that rang and went quiet is Timer C's. It must be below Timer B
    /// (INVITE) or Timer F (anything else), or `ValueError` is raised.
    ///
    /// `strip` names header fields to leave off the forwarded request while
    /// the request siphon keeps for the session (the one Rf, Ro and CDRs read)
    /// still carries them. A P-CSCF removes P-Charging-Vector towards the UE
    /// (TS 24.229 §5.2.1) and still reports the leg with its ICID this way.
    /// Names are case-insensitive; Via, Route, Record-Route, Call-ID, CSeq,
    /// From, To, Max-Forwards and Content-Length are refused (`ValueError`).
    #[pyo3(signature = (next_hop=None, on_reply=None, on_failure=None, flow=None, send_socket=None, strip=None, no_response_ms=None))]
    #[allow(clippy::too_many_arguments)]
    fn relay(
        &mut self,
        next_hop: Option<String>,
        on_reply: Option<Py<PyAny>>,
        on_failure: Option<Py<PyAny>>,
        flow: Option<super::registrar::PyFlow>,
        send_socket: Option<String>,
        strip: Option<Vec<String>>,
        no_response_ms: Option<i64>,
    ) -> PyResult<()> {
        validate_send_socket(send_socket.as_deref())?;
        let strip = validate_strip(strip)?;
        let no_response = self.validated_no_response(no_response_ms)?;
        self.on_reply_callback = on_reply;
        self.on_failure_callback = on_failure;
        self.action = RequestAction::Relay {
            next_hop,
            flow,
            send_socket,
            strip,
            no_response,
        };
        Ok(())
    }

    /// Fork to multiple targets.
    ///
    /// Each target is either a bare URI string or a `Contact` (from
    /// `registrar.lookup()`).  When it is a `Contact` that the local process
    /// accepted (`Contact.is_local`), the branch is routed over that binding's
    /// captured inbound flow — RFC 5626 §5.3 connection reuse, mandatory for
    /// WebSocket UEs (RFC 7118 §5).  Bare strings (and non-local contacts) are
    /// DNS-resolved as before.
    ///
    /// A `Contact` that carries an RFC 3327 Path vector additionally gets its
    /// **own** Route header set on that branch, built from the Path in order
    /// (RFC 3327 §5.3), and that route set decides the branch's next hop.  This
    /// is what makes failover between the bindings of one AoR work: two
    /// bindings usually have different Path vectors (different edge proxies, or
    /// the same edge proxy with a different per-registration token), so without
    /// it every branch would go out with branch 0's route set and a Path-token
    /// proxy would deliver them all back to the first binding.  The branch's
    /// Request-URI is still the Contact URI.
    ///
    /// Pass a bare URI string (`request.fork([c.uri for c in contacts])`) to
    /// opt a target out of Path routing and route purely by Request-URI.
    ///
    /// `strip` leaves the named header fields off every branch, as for
    /// [`relay`](Self::relay).
    ///
    /// `no_response_ms` bounds each branch on its own, as for
    /// [`relay`](Self::relay): a branch silent past it ends as a local `408`,
    /// which the fork aggregates like any other branch failure (RFC 3261
    /// §16.7), so a parallel fork keeps waiting on the branches that answer
    /// and a sequential fork moves on to its next target at once.
    ///
    /// `on_reply` / `on_failure` are the per-request callbacks of
    /// [`relay`](Self::relay), for the fork as a whole: `on_failure` runs once,
    /// with the best failure, when every branch has failed.
    #[pyo3(signature = (targets, strategy="parallel", send_socket=None, strip=None, no_response_ms=None, on_reply=None, on_failure=None))]
    #[allow(clippy::too_many_arguments)]
    fn fork(
        &mut self,
        targets: Vec<Bound<'_, PyAny>>,
        strategy: &str,
        send_socket: Option<String>,
        strip: Option<Vec<String>>,
        no_response_ms: Option<i64>,
        on_reply: Option<Py<PyAny>>,
        on_failure: Option<Py<PyAny>>,
    ) -> PyResult<()> {
        validate_send_socket(send_socket.as_deref())?;
        let strip = validate_strip(strip)?;
        let no_response = self.validated_no_response(no_response_ms)?;
        let mut target_uris: Vec<String> = Vec::with_capacity(targets.len());
        let mut flows: Vec<Option<super::registrar::PyFlow>> = Vec::with_capacity(targets.len());
        let mut routes: Vec<Vec<String>> = Vec::with_capacity(targets.len());
        for item in targets {
            if let Ok(contact) = item.extract::<PyRef<super::registrar::PyContact>>() {
                let (uri, flow, path) = contact.fork_target();
                target_uris.push(uri);
                flows.push(flow);
                routes.push(path);
            } else {
                // Bare URI string (or anything string-coercible).
                target_uris.push(item.extract::<String>()?);
                flows.push(None);
                routes.push(Vec::new());
            }
        }
        self.action = RequestAction::Fork {
            targets: target_uris,
            flows,
            routes,
            strategy: strategy.to_string(),
            send_socket,
            strip,
            no_response,
        };
        self.on_reply_callback = on_reply;
        self.on_failure_callback = on_failure;
        Ok(())
    }

    /// Decide whether this call's SIP signalling is captured to the pcap spool
    /// (`capture.pcap`), over the configured default and in either direction.
    ///
    /// Meaningful for the INVITE that opens a call, decided in `@proxy.on_request`
    /// before it is relayed: the INVITE is written first, then every message of
    /// the call, until the BYE is answered or the INVITE fails. Any other
    /// request ignores it. The last call to `capture()` wins.
    ///
    /// `media` left out follows `capture.pcap.default`: on `sip_and_media` the
    /// call is captured with its media, on `sip` without. `media=False` forces
    /// SIP only and `media=True` forces media, either way. `media=True` also
    /// captures the call's media: the media engine writes the
    /// RTP and RTCP of the call into a file of its own, and the two are merged
    /// into one file when the call ends (`capture.pcap.merge`). It needs
    /// `media.backend: siphon-rtp`; on another engine it raises `RuntimeError`.
    /// Decide it before the `rtpengine.offer()` of the call, which carries it
    /// to the engine. `payload` is a dict that overrides what the configured
    /// `capture.pcap.media_payload` keeps, per kind of media:
    /// `{"audio": "full" | "header_only", "dtmf": ..., "text": ...}`; a kind
    /// left out keeps the configured value. Capturing with no `capture.pcap`
    /// block configured raises `RuntimeError` too.
    ///
    /// Usage in Python:
    ///   request.capture()          # capture this call, whatever the default
    ///   request.capture(False)     # do not capture it, even with default: sip
    ///   request.capture(media=True, payload={"audio": "full"})
    #[pyo3(signature = (enabled=true, media=None, payload=None))]
    fn capture(
        &mut self,
        enabled: bool,
        media: Option<bool>,
        payload: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<()> {
        self.capture_decision = Some(super::pcap_capture::decide(
            "request.capture",
            enabled,
            media,
            payload,
        )?);
        Ok(())
    }

    /// Mark that Record-Route should be inserted.
    fn record_route(&mut self) {
        self.record_routed = true;
    }

    /// Process loose routing per RFC 3261 §16.4 / §16.12.
    ///
    /// Checks whether the top Route header points to **this** server
    /// (matches a configured domain/address) and has the `lr` parameter.
    /// If so, removes it (and any subsequent Routes that also match us)
    /// and returns `True`.  Otherwise returns `False` with Routes intact.
    ///
    /// Per RFC 3261 §16.4, a proxy MUST only consume Route entries that
    /// identify itself.  A Route addressed to another server (e.g. the
    /// S-CSCF Route seen by a TAS) must be left for relay().
    fn loose_route(&mut self) -> PyResult<bool> {
        // Borrow the message lock in its own scope so we don't hold it
        // across the self-mutation that records the popped Route URIs.
        let mut popped: Vec<String> = Vec::new();
        {
            let mut message = self.lock_mut()?;

            // No Route header at all — nothing to consume, relay to R-URI.
            if message.headers.get("Route").is_none() {
                return Ok(true);
            }

            // Check if top Route has ;lr
            let is_lr = crate::proxy::core::check_loose_route(&message.headers);
            if !is_lr {
                return Ok(false);
            }

            // Per RFC 3261 §16.4: only consume Route entries that identify
            // *this* server.  If the top Route isn't ours, leave it intact —
            // relay() will forward to it.
            //
            // Matched against `self_identity` (every listener, advertised host
            // and stamping fallback, with the ports we serve), NOT the
            // served-domain list: we Record-Route ourselves with the advertised
            // host, which an IP-addressed deployment has no reason to also list
            // under `domain.local`.
            //
            // No identity at all means we cannot prove the Route is ours, so we
            // must not consume it.  Failing closed here leaves the Route for
            // relay() (a routing decision the script can still see and act on)
            // instead of silently stripping a hop, which is what popping
            // unconditionally used to do.
            let Some(identity) = self.self_identity.as_ref() else {
                return Ok(false);
            };
            if !crate::proxy::core::top_route_is_local(&message.headers, identity) {
                return Ok(false);
            }

            // Pop the first (topmost) Route — it was addressed to us — plus any
            // that follow it and also point to us (double Record-Route from
            // transport bridging).  Same function the 2xx ACK path uses, so the
            // two in-dialog paths cannot disagree about one dialog's route set.
            let consumed = crate::proxy::core::consume_self_routes(&mut message.headers, identity);
            popped.extend(consumed.into_iter().map(|entry| entry.uri.to_string()));
        }
        self.consumed_routes.extend(popped);
        Ok(true)
    }

    /// Get the first value of a header, or None.
    fn get_header(&self, name: &str) -> PyResult<Option<String>> {
        let message = self.lock()?;
        Ok(message.headers.get(name).cloned())
    }

    /// Alias for get_header (confirmed: CNAM-AS script).
    fn header(&self, name: &str) -> PyResult<Option<String>> {
        self.get_header(name)
    }

    /// Every value of a header, in order — an empty list when it is absent.
    ///
    /// ``get_header`` returns only the *first* value, which silently truncates
    /// a header the peer spread over several lines. Record-Route, Via, Route,
    /// Contact, Supported, Path and the P-* family are all routinely
    /// multi-value (RFC 3261 §7.3.1), so read those with this.
    ///
    /// Values come back exactly as they arrived, one entry per header line. A
    /// single line holding several comma-separated URIs stays one entry —
    /// split it yourself if you need the individual URIs.
    ///
    /// ```python,ignore
    /// for via in request.get_headers("Via"):
    ///     log.info(via)
    /// ```
    fn get_headers(&self, name: &str) -> PyResult<Vec<String>> {
        let message = self.lock()?;
        Ok(message.headers.get_all(name).cloned().unwrap_or_default())
    }

    /// Set (replace) a header value on the request message.
    fn set_header(&self, name: &str, value: &str) -> PyResult<()> {
        let mut message = self.lock_mut()?;
        message.headers.set(name, value.to_string());
        Ok(())
    }

    /// Stash a charging-param the dispatcher's Rf auto-emit hook will
    /// read when building the IMS-Information block for this dialog.
    ///
    /// Recognised names map to TS 32.299 IMS-Information AVPs:
    ///
    /// - `"outgoing-trunk-group-id"`              — `Outgoing-Trunk-Group-Id` (BGCF/MGCF settlement)
    /// - `"incoming-trunk-group-id"`              — `Incoming-Trunk-Group-Id`
    /// - `"application-server"`                   — `Application-Server` inside `Application-Server-Information`
    /// - `"application-provided-called-party-address"` — same grouped AVP
    ///
    /// Unknown names are silently ignored so future extensions don't
    /// break existing scripts.  Typical BGCF use:
    ///
    /// ```python,ignore
    /// @proxy.on_request("INVITE")
    /// def route_breakout(request):
    ///     gw = gateway.select("trunks")
    ///     request.set_charging_param("outgoing-trunk-group-id", gw.attrs["group"])
    ///     request.relay(gw.uri)
    /// ```
    fn set_charging_param(&self, name: &str, value: &str) -> PyResult<()> {
        let message = self.lock_mut()?;
        let call_id = message.headers.call_id().cloned();
        let from_tag = message
            .headers
            .from()
            .and_then(|v| NameAddr::parse(v).ok())
            .and_then(|na| na.tag);
        drop(message);
        if let (Some(call_id), Some(from_tag)) = (call_id, from_tag) {
            let dialog_key = format!("{}\0{}", call_id, from_tag);
            crate::diameter::rf_service::set_rf_charging_param(
                &dialog_key,
                name.to_string(),
                value.to_string(),
            );
        }
        Ok(())
    }

    /// Set (replace) a header on the response built by ``request.reply()``
    /// or ``registrar.save()``.
    ///
    /// Use this for single-value headers — To, From, Contact, Expires,
    /// Server, Content-Type, Require, Min-Expires, etc. (RFC 3261 §7.3.1).
    /// The dispatcher removes any existing header of the same name before
    /// inserting this one, so the response will carry exactly one value
    /// even if the framework copied a header from the request (e.g. To,
    /// From) before the script ran.
    ///
    /// For multi-value headers (Via, Route, Service-Route,
    /// P-Associated-URI), use ``add_reply_header`` instead.
    fn set_reply_header(&mut self, name: &str, value: &str) {
        self.reply_headers
            .push((ReplyHeaderOp::Replace, name.to_string(), value.to_string()));
    }

    /// Append a header to the response built by ``request.reply()`` or
    /// ``registrar.save()``.
    ///
    /// Use this for multi-value headers — Via, Record-Route, Route,
    /// Service-Route, P-Associated-URI, Path, etc.  Multiple calls with
    /// the same name accumulate in insertion order, and any existing
    /// values copied by the framework (e.g. Via) are preserved.
    ///
    /// For single-value headers, use ``set_reply_header`` instead.
    fn add_reply_header(&mut self, name: &str, value: &str) {
        self.reply_headers
            .push((ReplyHeaderOp::Add, name.to_string(), value.to_string()));
    }

    /// Attach a To-tag to the response built by ``request.reply()``.
    ///
    /// Required by RFC 3261 §12.1.1.2 / RFC 6665 §4.1.3 on the
    /// dialog-establishing 2xx (and any 1xx that establishes early
    /// dialog) for INVITE / SUBSCRIBE / REFER from a UAS.
    ///
    /// Reads the request's ``To`` header, parses it, sets or overwrites
    /// the ``;tag=`` parameter, and queues the result for replace
    /// semantics.  Idempotent: calling twice with different tags leaves
    /// the most recent tag on the response.  No-op if the request has no
    /// ``To`` header (which would be malformed anyway).
    fn set_reply_to_tag(&mut self, tag: &str) -> PyResult<()> {
        let to_value = {
            let message = self.lock()?;
            message.headers.to().cloned()
        };
        let Some(to) = to_value else {
            return Ok(());
        };
        let mut parsed = NameAddr::parse(&to).map_err(|error| {
            pyo3::exceptions::PyValueError::new_err(format!(
                "set_reply_to_tag: failed to parse To header '{to}': {error}"
            ))
        })?;
        parsed.tag = Some(tag.to_string());
        self.reply_headers
            .push((ReplyHeaderOp::Replace, "To".to_string(), parsed.to_string()));
        Ok(())
    }

    /// Replace the body of the incoming request message.
    ///
    /// Updates ``Content-Type`` and ``Content-Length`` to match.  ``body``
    /// accepts ``str`` or ``bytes``.  Useful for PIDF-LO synthesis,
    /// SDP rewrite, XCAP/Ut document manipulation.
    #[pyo3(signature = (body, content_type=None))]
    fn set_body(&self, body: &Bound<'_, PyAny>, content_type: Option<&str>) -> PyResult<()> {
        let bytes = extract_body_bytes(body)?;
        let mut message = self.lock_mut()?;
        if let Some(ct) = content_type {
            message.headers.set("Content-Type", ct.to_string());
        }
        message
            .headers
            .set("Content-Length", bytes.len().to_string());
        message.body = bytes;
        Ok(())
    }

    /// Attach a body to the response built by ``request.reply()``.
    ///
    /// The dispatcher copies this body and sets ``Content-Type`` and
    /// ``Content-Length`` on the outgoing response.  ``body`` accepts
    /// ``str`` or ``bytes``.  Typical uses: PIDF-LO attachment on LIR/LRF
    /// 200 OK, XCAP/Ut responses, custom failure body.
    #[pyo3(signature = (body, content_type))]
    fn set_reply_body(&mut self, body: &Bound<'_, PyAny>, content_type: &str) -> PyResult<()> {
        let bytes = extract_body_bytes(body)?;
        self.reply_body = Some((bytes, content_type.to_string()));
        Ok(())
    }

    /// Remove a header entirely.
    fn remove_header(&self, name: &str) -> PyResult<()> {
        let mut message = self.lock_mut()?;
        message.headers.remove(name);
        Ok(())
    }

    /// Remove all headers whose names start with a given prefix (case-insensitive).
    fn remove_headers_matching(&self, prefix: &str) -> PyResult<()> {
        let mut message = self.lock_mut()?;
        let prefix_lower = prefix.to_lowercase();
        let names_to_remove: Vec<String> = message
            .headers
            .names()
            .iter()
            .filter(|name| name.to_lowercase().starts_with(&prefix_lower))
            .map(|name| name.to_string())
            .collect();
        for name in names_to_remove {
            message.headers.remove(&name);
        }
        Ok(())
    }

    /// Check if a header exists.
    fn has_header(&self, name: &str) -> PyResult<bool> {
        let message = self.lock()?;
        Ok(message.headers.has(name))
    }

    /// Check if the body matches a given content type.
    fn has_body(&self, content_type: &str) -> PyResult<bool> {
        let message = self.lock()?;
        if message.body.is_empty() {
            return Ok(false);
        }
        Ok(message
            .headers
            .content_type()
            .map(|ct| ct.starts_with(content_type))
            .unwrap_or(false))
    }

    // -----------------------------------------------------------------------
    // R-URI mutation
    // -----------------------------------------------------------------------

    /// Set the user part of the Request-URI, keeping everything else.
    ///
    /// Just the user (`"+15551234567"`, `"*21#"`), or `None` to drop the user
    /// part along with any user parameters. Raises `ValueError` on a value
    /// holding `@`, `:`, `;` or whitespace; a user with parameters (RFC 4694
    /// `npdi` / `rn`) is written as a whole URI with `set_ruri()`.
    fn set_ruri_user(&self, value: Option<String>) -> PyResult<()> {
        if let Some(user) = &value {
            sip_uri::check_user(user)?;
        }
        let mut candidate = sip_uri::current_request_uri(&self.message)?;
        sip_uri::set_user_part(&mut candidate, value);
        sip_uri::commit_request_uri(&self.message, candidate)?;
        Ok(())
    }

    /// Set the host part of the Request-URI: a domain, IPv4 address or IPv6
    /// address (bracketed or not). Raises `ValueError` for anything else, e.g.
    /// `"host:5080"`, which would otherwise go out as the IPv6-bracketed
    /// `[host:5080]`. Use `set_ruri()` to change the port.
    fn set_ruri_host(&self, value: &str) -> PyResult<()> {
        let host = sip_uri::check_host(value)?;
        let mut candidate = sip_uri::current_request_uri(&self.message)?;
        candidate.host = host;
        sip_uri::commit_request_uri(&self.message, candidate)?;
        Ok(())
    }

    /// Add or replace one Request-URI parameter (after the host and port),
    /// leaving the others alone. `value=None` writes a flag parameter (`;lr`).
    /// Names match case-insensitively (RFC 3261 §19.1.4).
    ///
    /// ```python
    /// request.set_ruri_param("user", "phone")     # ;user=phone
    /// request.set_ruri_param("transport", "tcp")  # ;transport=tcp
    /// request.set_ruri_param("lr")                # ;lr
    /// ```
    ///
    /// Raises `ValueError` on a name that is not a token or a value outside
    /// RFC 3261 `paramchar`. User parameters before the `@` (RFC 4694 `npdi` /
    /// `rn`) are not URI parameters; write those with `set_ruri()`.
    #[pyo3(signature = (name, value=None))]
    fn set_ruri_param(&self, name: &str, value: Option<String>) -> PyResult<()> {
        sip_uri::check_param(name, value.as_deref())?;
        let mut candidate = sip_uri::current_request_uri(&self.message)?;
        let mut replaced = false;
        candidate.params.retain_mut(|(existing, existing_value)| {
            if !existing.eq_ignore_ascii_case(name) {
                return true;
            }
            if replaced {
                return false;
            }
            replaced = true;
            *existing_value = value.clone();
            true
        });
        if !replaced {
            candidate.params.push((name.to_string(), value));
        }
        sip_uri::sync_tel_host(&mut candidate);
        sip_uri::commit_request_uri(&self.message, candidate)?;
        Ok(())
    }

    /// Remove a Request-URI parameter by name (case-insensitive). Returns
    /// `True` if it was present.
    ///
    /// ```python
    /// request.remove_ruri_param("transport")
    /// ```
    fn remove_ruri_param(&self, name: &str) -> PyResult<bool> {
        let mut candidate = sip_uri::current_request_uri(&self.message)?;
        let before = candidate.params.len();
        candidate
            .params
            .retain(|(existing, _)| !existing.eq_ignore_ascii_case(name));
        if candidate.params.len() == before {
            return Ok(false);
        }
        sip_uri::sync_tel_host(&mut candidate);
        sip_uri::commit_request_uri(&self.message, candidate)?;
        Ok(true)
    }

    /// Rewrite dialable identity userparts into a target E.164 shape.
    ///
    /// Walks From, To, P-Asserted-Identity, P-Preferred-Identity, the
    /// Request-URI (and any opted-in `Referred-By` / `Remote-Party-ID`),
    /// reformatting each dialable number in place. Display names, tags, hosts,
    /// non-numbers and preserved service codes are left untouched.
    ///
    /// Pass **either** a named `policy` from the `number_policies:` config
    /// **or** an inline `format` (`"e164"` | `"plain"` | `"international"` |
    /// `"national"`) with an optional `headers` list and a `home`
    /// country-code override. Returns the number of headers changed.
    ///
    /// ```python
    /// request.rewrite_identities("teams-outbound@2026")
    /// request.rewrite_identities(format="e164")
    /// request.rewrite_identities(format="national", headers=["From", "request-uri"])
    /// ```
    #[pyo3(signature = (policy=None, format=None, headers=None, home=None))]
    fn rewrite_identities(
        &self,
        policy: Option<&str>,
        format: Option<&str>,
        headers: Option<Vec<String>>,
        home: Option<&str>,
    ) -> PyResult<usize> {
        let resolved = super::numbers::resolve_rewrite_policy(policy, format, headers, home)?;
        let mut message = self.lock_mut()?;
        Ok(super::numbers::apply_to_message(&mut message, &resolved))
    }

    // -----------------------------------------------------------------------
    // Header manipulation
    // -----------------------------------------------------------------------

    /// Set a header only if it is not already present.
    fn ensure_header(&self, name: &str, value: &str) -> PyResult<()> {
        let mut message = self.lock_mut()?;
        if !message.headers.has(name) {
            message.headers.set(name, value.to_string());
        }
        Ok(())
    }

    /// Remove a specific value from a multi-value (comma-separated) header.
    ///
    /// If the header contains `"A, B, C"` and you remove `"B"`, the result is `"A, C"`.
    /// Matching is case-insensitive and whitespace-trimmed.
    fn remove_from_header_list(&self, name: &str, value: &str) -> PyResult<()> {
        let mut message = self.lock_mut()?;
        if let Some(values) = message.headers.get_all(name) {
            let mut remaining = Vec::new();
            for header_value in values {
                for part in header_value.split(',') {
                    let part = part.trim();
                    if !part.eq_ignore_ascii_case(value.trim()) {
                        remaining.push(part.to_string());
                    }
                }
            }
            if remaining.is_empty() {
                message.headers.remove(name);
            } else {
                message.headers.set(name, remaining.join(", "));
            }
        }
        Ok(())
    }

    /// Prepend a `Path: <uri;lr>` header.
    fn add_path(&self, uri: &str) -> PyResult<()> {
        let path_value = super::route_entries::format_loose_route_entry(uri);
        let mut message = self.lock_mut()?;
        let existing = message.headers.get("Path").cloned();
        match existing {
            Some(old) => message.headers.set("Path", format!("{path_value}, {old}")),
            None => message.headers.set("Path", path_value),
        }
        Ok(())
    }

    /// Prepend a `Route: <uri;lr>` header.
    fn prepend_route(&self, uri: &str) -> PyResult<()> {
        let route_value = super::route_entries::format_loose_route_entry(uri);
        let mut message = self.lock_mut()?;
        let existing = message.headers.get("Route").cloned();
        match existing {
            Some(old) => message
                .headers
                .set("Route", format!("{route_value}, {old}")),
            None => message.headers.set("Route", route_value),
        }
        Ok(())
    }

    /// Rewrite the display name in the From header.
    fn set_from_display(&self, display_name: &str) -> PyResult<()> {
        let mut message = self.lock_mut()?;
        rewrite_display_name(&mut message, "From", display_name)
    }

    /// Rewrite the display name in the To header.
    fn set_to_display(&self, display_name: &str) -> PyResult<()> {
        let mut message = self.lock_mut()?;
        rewrite_display_name(&mut message, "To", display_name)
    }

    /// Replace the whole From header URI (scheme/user/host/port/params) in one
    /// call, preserving the display name and From-tag. The tag survives — unlike
    /// a raw `set_header("From", "<sip:…>")`, which drops the mandatory From-tag.
    fn set_from_uri(&self, uri: &str) -> PyResult<()> {
        let mut message = self.lock_mut()?;
        rewrite_header_uri(&mut message, "From", "f", uri)
    }

    /// Replace the whole To header URI, preserving the display name and any
    /// To-tag. The tag survives — unlike a raw `set_header("To", "<sip:…>")`.
    fn set_to_uri(&self, uri: &str) -> PyResult<()> {
        let mut message = self.lock_mut()?;
        rewrite_header_uri(&mut message, "To", "t", uri)
    }

    /// Replace the whole Contact header URI, preserving the display name and any
    /// Contact params (q/expires/…).
    ///
    /// In a proxy the Contact is the UA's in-dialog target: rewriting it changes
    /// where mid-dialog requests (BYE, re-INVITE) are routed. Fine when the new
    /// target is meaningful downstream; a footgun otherwise.
    fn set_contact_uri(&self, uri: &str) -> PyResult<()> {
        let mut message = self.lock_mut()?;
        rewrite_header_uri(&mut message, "Contact", "m", uri)
    }

    /// Rewrite only the userpart of the Contact header URI, leaving host/port/
    /// params intact. An empty string clears the userpart.
    fn set_contact_user(&self, user: &str) -> PyResult<()> {
        let mut message = self.lock_mut()?;
        rewrite_header_uri_user(&mut message, "Contact", "m", user)
    }

    /// Append `;alias` parameter to the Contact URI for NAT traversal.
    fn add_contact_alias(&self) -> PyResult<()> {
        let mut message = self.lock_mut()?;
        if let Some(raw) = message.headers.get("Contact").cloned() {
            if let Ok(mut nameaddr) = NameAddr::parse(&raw) {
                nameaddr.uri.params.push(("alias".to_string(), None));
                message.headers.set("Contact", nameaddr.to_string());
            }
        }
        Ok(())
    }

    /// User part of the top Route header URI, or None.
    ///
    /// This reflects the *current* state of the Route header — after any
    /// `loose_route()` calls have consumed routes addressed to this proxy.
    /// To recover the user-part of a Route the framework consumed (e.g.
    /// the IMS service-route's ``orig``/``term`` user the P-CSCF preloaded
    /// before the S-CSCF stripped its own entry), use
    /// :attr:`consumed_route_user` instead.
    #[getter]
    fn route_user(&self) -> PyResult<Option<String>> {
        let message = self.lock()?;
        if let Some(raw) = message.headers.get("Route") {
            if let Ok(entry) = RouteEntry::parse(raw.split(',').next().unwrap_or(raw)) {
                return Ok(entry.uri.user);
            }
        }
        Ok(None)
    }

    /// User part of the first Route entry that ``loose_route()`` consumed,
    /// or ``None`` if no Route was consumed yet.
    ///
    /// On an IMS S-CSCF, the P-CSCF preloads the topmost Route from the
    /// stored Service-Route as ``<sip:orig@scscf-N.ims...:6060;lr>`` for
    /// originating sessions or ``<sip:term@...>`` for terminating ones.
    /// `loose_route()` is required to consume that Route (RFC 3261 §16.4),
    /// after which ``route_user`` reads the *next* Route — losing the
    /// service-case indicator.  This accessor returns the user-part of the
    /// popped entry so the script can drive originating- vs terminating-
    /// session-case logic without having to inspect ``P-Served-User`` as a
    /// fallback.
    #[getter]
    fn consumed_route_user(&self) -> PyResult<Option<String>> {
        for raw in &self.consumed_routes {
            if let Ok(uri) = parse_uri_standalone(raw) {
                if uri.user.is_some() {
                    return Ok(uri.user);
                }
            }
        }
        Ok(None)
    }

    /// URIs of all Route entries consumed by ``loose_route()`` (in the
    /// order they were popped, topmost first).  Empty until the script
    /// calls ``loose_route()``.
    ///
    /// Useful when more than one local Route was on the wire — e.g. a
    /// double Record-Route from transport bridging — and the script
    /// needs to inspect headers/parameters on more than just the first
    /// popped entry.
    #[getter]
    pub(crate) fn consumed_routes(&self) -> PyResult<Vec<String>> {
        Ok(self.consumed_routes.clone())
    }

    /// First Route entry that ``loose_route()`` consumed, parsed as a
    /// ``SipUri`` so the script can read ``user`` / ``host`` / ``port``
    /// / ``params`` directly without string-munging.
    ///
    /// Returns ``None`` when no Route was consumed yet, or when the
    /// consumed entry could not be parsed.  Convenience over
    /// :attr:`consumed_route_user` for P-CSCF Path-token MT routing,
    /// where the script needs both the userpart (the opaque token to
    /// look up) and the host (to verify it points at this proxy).
    #[getter]
    fn consumed_route(&self) -> PyResult<Option<PySipUri>> {
        for raw in &self.consumed_routes {
            if let Ok(uri) = parse_uri_standalone(raw) {
                return Ok(Some(PySipUri::new(uri)));
            }
        }
        Ok(None)
    }

    /// View of the inbound flow this request arrived on.  Returns
    /// ``None`` for synthetic requests (test harness, internally
    /// constructed) where the listener context wasn't captured.
    ///
    /// Use this to capture the flow at REGISTER time even when not
    /// also calling ``registrar.save(flow_token=...)`` — e.g. to stash
    /// the Flow into your own Python state for a later
    /// ``request.relay(flow=...)``.
    #[getter]
    fn flow(&self) -> Option<crate::script::api::registrar::PyFlow> {
        let local_addr = self.local_addr?;
        let connection_id = self.inbound_connection_id?;
        let source_addr = self.source_socket_addr()?;
        Some(crate::script::api::registrar::PyFlow {
            transport: self.transport_name.to_ascii_lowercase(),
            source_addr,
            local_addr,
            connection_id,
            kind: crate::script::api::registrar::FlowKind::Inbound,
        })
    }

    /// Insert a Path header (RFC 3327) of the form
    /// ``<sip:TOKEN@${path_host};lr>`` where ``path_host`` is resolved
    /// from configuration (``ipsec.path_host``).  The token is supplied
    /// by the script and is opaque to siphon — typically a UUID or the
    /// output of an internal generator.
    ///
    /// On the matching mobile-terminating request, the topmost Route
    /// will be this same URI; ``loose_route()`` consumes it,
    /// :attr:`consumed_route_user` exposes the token, and
    /// ``registrar.lookup_by_token(token)`` resolves back to the
    /// stored binding (TS 24.229 §5.2.7.2).
    ///
    /// Errors when ``ipsec.path_host`` is not configured — siphon owns
    /// the host part so MT requests reach *this* P-CSCF instance, and
    /// the script doesn't have visibility to choose it correctly.
    fn add_pcscf_path(&self, token: &str) -> PyResult<()> {
        let host = crate::script::api::ipsec::pcscf_path_host().ok_or_else(|| {
            pyo3::exceptions::PyRuntimeError::new_err(
                "add_pcscf_path: ipsec.path_host not configured — set it in \
                 siphon.yaml so MT requests route back to this P-CSCF instance",
            )
        })?;
        // Quote-escape the token's user-info characters per RFC 3261
        // §25.1: the script-supplied token may legally contain only
        // unreserved chars / escaped triplets, but defend against bad
        // input rather than silently producing an invalid Path URI.
        if token.is_empty()
            || token
                .chars()
                .any(|c| c.is_whitespace() || c == '@' || c == '<' || c == '>')
        {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "add_pcscf_path: token must be non-empty and contain no whitespace / '@' / '<' / '>'",
            ));
        }
        self.add_path(&format!("sip:{token}@{host}"))
    }

    // -----------------------------------------------------------------------
    // NAT fixup
    // -----------------------------------------------------------------------

    /// Fix NAT for REGISTER: add `received=` and `rport=` to the top Via
    /// using the actual source IP and port. On a request that came over an
    /// IPsec UDP flow `rport` is the UE's protected server port instead, the
    /// port its response goes to (TS 24.229 clause 5.2.6.3.1).
    fn fix_nated_register(&self) -> PyResult<()> {
        let rport = crate::ipsec::runtime::received_rport(
            self.source_port,
            self.transport_name.eq_ignore_ascii_case("udp"),
            self.resolve_protected_sa().as_ref(),
        );
        let mut message = self.lock_mut()?;
        if let Some(raw_via) = message.headers.get("Via").cloned() {
            if let Ok(mut via) = Via::parse(&raw_via) {
                via.received = Some(self.source_ip.clone());
                via.rport = Some(Some(rport));
                message.headers.set("Via", via.to_string());
            }
        }
        Ok(())
    }

    /// Fix NAT for Contact: rewrite Contact URI host:port with source IP:port.
    fn fix_nated_contact(&self) -> PyResult<()> {
        let mut message = self.lock_mut()?;
        if let Some(raw) = message.headers.get("Contact").cloned() {
            if let Ok(mut nameaddr) = NameAddr::parse(&raw) {
                nameaddr.uri.host = format_sip_host(&self.source_ip);
                nameaddr.uri.port = Some(self.source_port);
                message.headers.set("Contact", nameaddr.to_string());
            }
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Transport control
    // -----------------------------------------------------------------------

    /// Force the Via header to use a specific transport and target for sending.
    fn force_send_via(&mut self, transport: &str, target: &str) {
        self.via_transport_override = Some(transport.to_string());
        self.via_target_override = Some(target.to_string());
    }

    // -----------------------------------------------------------------------
    // Utilities
    // -----------------------------------------------------------------------

    /// Generate a unique ICID for P-Charging-Vector.
    fn generate_icid(&self) -> String {
        uuid::Uuid::new_v4().to_string()
    }

    /// Check if the source IP is within any of the given CIDR ranges.
    ///
    /// Example: `request.source_ip_in(["10.0.0.0/8", "172.16.0.0/12"])`
    fn source_ip_in(&self, cidr_list: Vec<String>) -> PyResult<bool> {
        let source_ip: IpAddr = self.source_ip.parse().map_err(|error| {
            pyo3::exceptions::PyValueError::new_err(format!("bad source IP: {error}"))
        })?;
        for cidr in &cidr_list {
            if let Ok(network) = cidr.parse::<IpNet>() {
                if network.contains(&source_ip) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// True when this request's source IP is a member of the resolved
    /// addresses of the gateway group named `group_name`.
    ///
    /// A routing-direction / trust predicate — the siphon equivalent of
    /// Kamailio `ds_is_from_list()` / OpenSIPS `ds_is_in_list()`. Use it to
    /// replace hardcoded source CIDRs when deciding which trunk a request
    /// arrived from (e.g. a call inbound from a hosted trunk). Matches on IP
    /// only (the source port is ignored) and against every resolved A/AAAA
    /// candidate of every destination in the group, so a hostname that
    /// round-robins across many IPs matches on any of them.
    ///
    /// Infallible — returns `false` (never raises) when the group does not
    /// exist, no gateway is configured, or the source IP does not parse.
    ///
    /// Security: on connection-oriented transports (TCP/TLS/WS/WSS) the source
    /// IP is handshake-verified and trustworthy as an authorization signal; on
    /// UDP it is spoofable, so `from_gateway` there is a best-effort direction
    /// hint, not an auth gate.
    ///
    /// Example: `if request.from_gateway("teams"): request.relay()`
    #[allow(clippy::wrong_self_convention)]
    fn from_gateway(&self, group_name: &str) -> bool {
        self.from_gateway_impl(group_name, super::gateway_manager())
    }
}

// ---------------------------------------------------------------------------
// Private helpers
// ---------------------------------------------------------------------------

impl PyRequest {
    /// Source-membership predicate shared by the `from_gateway` pymethod and
    /// its unit tests. Kept infallible: any failure (unparseable source IP,
    /// no manager, unknown group) resolves to `false`. The `manager` seam
    /// lets tests inject a `DispatcherManager` without touching the process
    /// singleton (which is a first-writer-wins `OnceLock`).
    #[allow(clippy::wrong_self_convention)]
    fn from_gateway_impl(
        &self,
        group_name: &str,
        manager: Option<&Arc<crate::gateway::DispatcherManager>>,
    ) -> bool {
        let Ok(source_ip) = self.source_ip.parse::<IpAddr>() else {
            return false;
        };
        match manager {
            Some(manager) => manager.source_in_group(group_name, source_ip),
            None => false,
        }
    }

    /// [`validate_no_response`] for this request's method and timers.
    fn validated_no_response(
        &self,
        no_response_ms: Option<i64>,
    ) -> PyResult<Option<std::time::Duration>> {
        if no_response_ms.is_none() {
            return Ok(None);
        }
        let method = self.lock()?.method().cloned();
        validate_no_response(no_response_ms, method.as_ref(), self.client_timeouts)
    }

    fn lock(&self) -> PyResult<std::sync::MutexGuard<'_, SipMessage>> {
        self.message.lock().map_err(|error| {
            pyo3::exceptions::PyRuntimeError::new_err(format!("lock poisoned: {error}"))
        })
    }

    fn lock_mut(&self) -> PyResult<std::sync::MutexGuard<'_, SipMessage>> {
        self.lock()
    }
}

/// Coerce a Python body argument (``str`` or ``bytes``) into raw bytes.
pub(super) fn extract_body_bytes(body: &Bound<'_, PyAny>) -> PyResult<Vec<u8>> {
    if let Ok(text) = body.extract::<&str>() {
        return Ok(text.as_bytes().to_vec());
    }
    if let Ok(bytes) = body.extract::<Vec<u8>>() {
        return Ok(bytes);
    }
    Err(pyo3::exceptions::PyTypeError::new_err(
        "body must be str or bytes",
    ))
}

/// Rewrite the display name in a From or To header.
fn rewrite_display_name(
    message: &mut SipMessage,
    header_name: &str,
    display_name: &str,
) -> PyResult<()> {
    if let Some(raw) = message.headers.get(header_name).cloned() {
        if let Ok(mut nameaddr) = NameAddr::parse(&raw) {
            nameaddr.display_name = Some(display_name.to_string());
            message.headers.set(header_name, nameaddr.to_string());
        }
    }
    Ok(())
}

/// Replace the whole URI inside a From/To/Contact header value while preserving
/// the display-name and header params (tag/q/expires/…). No-op when the header
/// is absent. `alias` is the RFC 3261 §7.3.3 compact form (`f`/`t`/`m`).
fn rewrite_header_uri(
    message: &mut SipMessage,
    primary: &str,
    alias: &str,
    new_uri: &str,
) -> PyResult<()> {
    let raw = message
        .headers
        .get(primary)
        .or_else(|| message.headers.get(alias))
        .cloned();
    if let Some(raw) = raw {
        let mut nameaddr = NameAddr::parse(&raw).map_err(|error| {
            pyo3::exceptions::PyValueError::new_err(format!(
                "cannot parse {primary} header: {error}"
            ))
        })?;
        nameaddr.uri = parse_uri_standalone(new_uri).map_err(|error| {
            pyo3::exceptions::PyValueError::new_err(format!("invalid SIP URI: {error}"))
        })?;
        message.headers.set(primary, nameaddr.to_string());
    }
    Ok(())
}

/// Rewrite only the userpart of the URI inside a From/To/Contact header value,
/// preserving everything else (host/port/params, display-name, header params).
/// An empty `user` clears the userpart. No-op when the header is absent.
fn rewrite_header_uri_user(
    message: &mut SipMessage,
    primary: &str,
    alias: &str,
    user: &str,
) -> PyResult<()> {
    let raw = message
        .headers
        .get(primary)
        .or_else(|| message.headers.get(alias))
        .cloned();
    if let Some(raw) = raw {
        let mut nameaddr = NameAddr::parse(&raw).map_err(|error| {
            pyo3::exceptions::PyValueError::new_err(format!(
                "cannot parse {primary} header: {error}"
            ))
        })?;
        nameaddr.uri.user = if user.is_empty() {
            None
        } else {
            Some(user.to_string())
        };
        message.headers.set(primary, nameaddr.to_string());
    }
    Ok(())
}

/// Parse a NameAddr from a raw header value and extract the URI.
fn parse_nameaddr_uri(raw: Option<&String>) -> Option<PySipUri> {
    raw.and_then(|value| NameAddr::parse(value).ok())
        .map(|nameaddr| PySipUri::new(nameaddr.uri))
}

/// Parse a NameAddr from a raw header value and extract the tag.
fn parse_nameaddr_tag(raw: Option<&String>) -> Option<String> {
    raw.and_then(|value| NameAddr::parse(value).ok())
        .and_then(|nameaddr| nameaddr.tag)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pcap_spool::CaptureDecision;
    use crate::sip::builder::SipMessageBuilder;
    use crate::sip::headers::SipHeaders;
    use crate::sip::message::{Method, RequestLine, StartLine, Version};
    use crate::sip::uri::SipUri;

    fn invite_request_message() -> SipMessage {
        SipMessageBuilder::new()
            .request(
                Method::Invite,
                SipUri::new("biloxi.com".to_string()).with_user("bob".to_string()),
            )
            .via("SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-test".to_string())
            .to("Bob <sip:bob@biloxi.com>".to_string())
            .from("\"Alice\" <sip:alice@atlanta.com>;tag=1928301774".to_string())
            .call_id("a84b4c76e66710@pc33".to_string())
            .cseq("314159 INVITE".to_string())
            .max_forwards(70)
            .header("User-Agent", "SIPhon/0.1".to_string())
            .header("Event", "reg".to_string())
            .content_length(0)
            .build()
            .unwrap()
    }

    fn make_request() -> PyRequest {
        let message = Arc::new(Mutex::new(invite_request_message()));
        PyRequest::new(message, "udp".to_string(), "10.0.0.1".to_string(), 5060)
    }

    /// The dispatcher keys a proxy call's CDR on the INVITE's From-tag, so
    /// that key has to be the first thing `cdr.write(request, extra=…)` tries
    /// — otherwise the script's fields never reach the auto-emitted record.
    #[test]
    fn cdr_session_key_is_the_invite_dialog_key() {
        let request = make_request();
        assert_eq!(
            request.cdr_session_key_candidates(),
            vec!["a84b4c76e66710@pc33\u{0}1928301774".to_string()],
        );
    }

    /// An in-dialog request from the callee (a BYE it sent) carries the
    /// INVITE's From-tag as its To-tag, so both tags are offered.
    #[test]
    fn cdr_session_keys_offer_the_to_tag_for_the_callee_direction() {
        let message = SipMessageBuilder::new()
            .request(
                Method::Bye,
                SipUri::new("atlanta.com".to_string()).with_user("alice".to_string()),
            )
            .via("SIP/2.0/UDP 10.0.0.2:5060;branch=z9hG4bK-bye".to_string())
            .from("<sip:bob@biloxi.com>;tag=callee-tag".to_string())
            .to("<sip:alice@atlanta.com>;tag=caller-tag".to_string())
            .call_id("a84b4c76e66710@pc33".to_string())
            .cseq("2 BYE".to_string())
            .content_length(0)
            .build()
            .unwrap();
        let request = PyRequest::new(
            Arc::new(Mutex::new(message)),
            "udp".to_string(),
            "10.0.0.2".to_string(),
            5060,
        );
        assert_eq!(
            request.cdr_session_key_candidates(),
            vec![
                "a84b4c76e66710@pc33\0callee-tag".to_string(),
                "a84b4c76e66710@pc33\0caller-tag".to_string(),
            ],
        );
    }

    /// A registered binding with an RFC 3327 Path vector, as `registrar.lookup()`
    /// hands it to a script.
    fn contact_with_path(uri: &str, path: Vec<String>) -> super::super::registrar::PyContact {
        let contact = crate::registrar::Contact {
            client_transport: None,
            uri: crate::sip::parser::parse_uri_standalone(uri).unwrap(),
            q: 1.0,
            registered_at: std::time::Instant::now(),
            expires_secs: 3600,
            call_id: "reg-call-id".into(),
            cseq: 1,
            source_addr: None,
            source_transport: Some(crate::transport::Transport::Udp),
            sip_instance: None,
            reg_id: None,
            path: path.into_iter().map(String::into_boxed_str).collect(),
            pending: false,
            instance: None,
            flow_token: None,
            inbound_local_addr: None,
            inbound_connection_id: None,
            params: Vec::new(),
            kind: crate::registrar::ContactKind::Ue,
            auth: None,
        };
        super::super::registrar::PyContact::from_rust_contact(&contact)
    }

    #[test]
    fn method_returns_invite() {
        let request = make_request();
        assert_eq!(request.method().unwrap(), "INVITE");
    }

    #[test]
    fn protected_ue_flow_none_when_not_ipsec_protected() {
        // A request that never arrived on a configured P-CSCF protected port
        // (here `local_port` is unset) exposes no IPsec flow, so the registrar
        // refresh re-pin (`repin_protected_sa`) no-ops.  This keeps every
        // non-IMS, non-IPsec REGISTER path unaffected by the SA-lifetime hook.
        let request = make_request();
        assert_eq!(request.protected_ue_flow(), None);
        assert!(request.matched_sa().is_none());
    }

    #[test]
    fn ruri_properties() {
        let request = make_request();
        let ruri = request.ruri().unwrap();
        assert_eq!(ruri.inner().user.as_deref(), Some("bob"));
        assert_eq!(ruri.inner().host, "biloxi.com");
    }

    #[test]
    fn from_uri_and_tag() {
        let request = make_request();
        let from = request.from_uri().unwrap().unwrap();
        assert_eq!(from.inner().user.as_deref(), Some("alice"));
        assert_eq!(from.inner().host, "atlanta.com");
        assert_eq!(request.from_tag().unwrap().as_deref(), Some("1928301774"));
    }

    #[test]
    fn to_uri_and_no_tag() {
        let request = make_request();
        let to = request.to_uri().unwrap().unwrap();
        assert_eq!(to.inner().user.as_deref(), Some("bob"));
        // Initial INVITE has no To-tag
        assert_eq!(request.to_tag().unwrap(), None);
    }

    #[test]
    fn call_id_accessor() {
        let request = make_request();
        assert_eq!(
            request.call_id().unwrap().as_deref(),
            Some("a84b4c76e66710@pc33")
        );
    }

    #[test]
    fn cseq_returns_tuple() {
        let request = make_request();
        let (seq, method) = request.cseq().unwrap().unwrap();
        assert_eq!(seq, 314159);
        assert_eq!(method, "INVITE");
    }

    #[test]
    fn in_dialog_false_for_initial_request() {
        let request = make_request();
        assert!(!request.in_dialog().unwrap());
    }

    #[test]
    fn in_dialog_true_when_both_tags() {
        let message = SipMessageBuilder::new()
            .request(Method::Bye, SipUri::new("biloxi.com".to_string()))
            .via("SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-bye".to_string())
            .to("<sip:bob@biloxi.com>;tag=bob-tag".to_string())
            .from("<sip:alice@atlanta.com>;tag=alice-tag".to_string())
            .call_id("dialog-call".to_string())
            .cseq("2 BYE".to_string())
            .content_length(0)
            .build()
            .unwrap();
        let request = PyRequest::new(
            Arc::new(Mutex::new(message)),
            "tcp".to_string(),
            "10.0.0.2".to_string(),
            5060,
        );
        assert!(request.in_dialog().unwrap());
    }

    #[test]
    fn max_forwards_accessor() {
        let request = make_request();
        assert_eq!(request.max_forwards().unwrap(), 70);
    }

    #[test]
    fn body_none_when_empty() {
        let request = make_request();
        assert!(request.body().unwrap().is_none());
    }

    #[test]
    fn transport_and_source_ip() {
        let request = make_request();
        assert_eq!(request.transport(), "udp");
        assert_eq!(request.source_ip(), "10.0.0.1");
        assert_eq!(request.source_port(), 5060);
    }

    /// A v2 `PROXY` header for TCP4 whose `PP2_TYPE_SSL` TLV says the client
    /// negotiated TLS with the front.
    fn proxy_v2_with_client_tls() -> Vec<u8> {
        // client=PP2_CLIENT_SSL, verify=0 (verified), then the version subtype.
        let mut ssl_value = vec![0x01u8, 0, 0, 0, 0];
        ssl_value.push(0x21);
        ssl_value.extend_from_slice(&7u16.to_be_bytes());
        ssl_value.extend_from_slice(b"TLSv1.3");

        let mut body = Vec::new();
        body.extend_from_slice(&std::net::Ipv4Addr::new(192, 0, 2, 10).octets());
        body.extend_from_slice(&std::net::Ipv4Addr::new(198, 51, 100, 7).octets());
        body.extend_from_slice(&51234u16.to_be_bytes());
        body.extend_from_slice(&5061u16.to_be_bytes());
        body.push(0x20); // PP2_TYPE_SSL
        body.extend_from_slice(&(ssl_value.len() as u16).to_be_bytes());
        body.extend_from_slice(&ssl_value);

        let mut header = Vec::from(
            [
                0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
            ]
            .as_slice(),
        );
        header.push(0x21); // version 2, command PROXY
        header.push(0x11); // TCP over IPv4
        header.extend_from_slice(&(body.len() as u16).to_be_bytes());
        header.extend_from_slice(&body);
        header
    }

    /// A re-encrypting front terminates the phone's TLS and opens its own
    /// plaintext connection, so the hop siphon accepted is TCP while the client
    /// spoke TLS. The `PP2_TYPE_SSL` TLV is the only place that fact exists, and
    /// it has to reach the script as `client_is_secure` — without ever being
    /// mistaken for `transport`, which still names the hop.
    #[tokio::test]
    async fn a_proxied_client_that_spoke_tls_is_secure_to_the_script() {
        use crate::transport::Transport;
        use tokio::io::AsyncWriteExt;

        let (mut front, mut accepted) = tokio::io::duplex(4096);
        front.write_all(&proxy_v2_with_client_tls()).await.unwrap();

        let (client_addr, edge_tls, _replay) = crate::transport::proxy_protocol::accept_proxied(
            &mut accepted,
            "198.51.100.7:40000".parse().unwrap(),
            Transport::Tcp,
            "tcp",
        )
        .await
        .expect("an allowed front's header must be accepted");

        let client_transport =
            crate::transport::proxy_protocol::client_transport(edge_tls.as_ref(), Transport::Tcp);
        assert_eq!(
            client_transport,
            Some(Transport::Tls),
            "PP2_CLIENT_SSL over a TCP hop means the client spoke TLS"
        );

        let mut request = PyRequest::new(
            Arc::new(Mutex::new(invite_request_message())),
            Transport::Tcp.as_scheme().to_string(),
            client_addr.ip().to_string(),
            client_addr.port(),
        );
        request.set_client_transport(client_transport);

        assert_eq!(
            request.transport(),
            "tcp",
            "transport keeps naming the hop siphon accepted"
        );
        assert_eq!(request.client_transport().as_deref(), Some("tls"));
        assert!(request.client_is_secure());
    }

    /// Without a header the client reached siphon directly, so its transport is
    /// the hop: no `client_transport` to report, and `client_is_secure` answers
    /// from the hop rather than defaulting to false.
    #[test]
    fn an_unproxied_request_reports_its_own_hop_as_the_clients_security() {
        let plaintext = make_request();
        assert_eq!(plaintext.client_transport(), None);
        assert!(!plaintext.client_is_secure());

        let direct_tls = PyRequest::new(
            Arc::new(Mutex::new(invite_request_message())),
            "tls".to_string(),
            "192.0.2.10".to_string(),
            51234,
        );
        assert_eq!(direct_tls.client_transport(), None);
        assert!(
            direct_tls.client_is_secure(),
            "a client that reached siphon over TLS itself is secure too"
        );
    }

    #[test]
    fn user_agent_accessor() {
        let request = make_request();
        assert_eq!(request.user_agent().unwrap().as_deref(), Some("SIPhon/0.1"));
    }

    #[test]
    fn event_accessor() {
        let request = make_request();
        assert_eq!(request.event().unwrap().as_deref(), Some("reg"));
    }

    #[test]
    fn reply_sets_action() {
        let mut request = make_request();
        request.reply(200, "OK", false);
        assert_eq!(
            *request.action(),
            RequestAction::Reply {
                code: 200,
                reason: "OK".to_string(),
                reliable: false,
            }
        );
    }

    /// The hazard `stop_propagation` exists for.
    ///
    /// Every handler whose filter matches runs, and they share one request with
    /// a single action slot. `reply()` and `relay()` both *assign* that slot —
    /// neither sends anything — and the dispatcher executes only its final
    /// value. So a later handler does not run "as well as" an earlier one: it
    /// silently discards the earlier one's routing decision.
    ///
    /// The shape that bit the interop stack: an `@proxy.on_request("OPTIONS")`
    /// answering a health probe, and a bare `@proxy.on_request` relaying. The
    /// probe was never answered — it was forwarded to the next hop.
    #[test]
    fn a_later_action_silently_replaces_an_earlier_one() {
        let mut request = make_request();

        // Handler 1: "I have answered this."
        request.reply(200, "OK", false);
        assert!(matches!(
            *request.action(),
            RequestAction::Reply { code: 200, .. }
        ));

        // Handler 2, which never knew handler 1 ran.
        request
            .relay(None, None, None, None, None, None, None)
            .unwrap();
        assert_eq!(
            *request.action(),
            RequestAction::Relay {
                next_hop: None,
                flow: None,
                send_socket: None,
                strip: Vec::new(),
                no_response: None,
            },
            "the reply is gone, not merged — only the last assignment executes"
        );
    }

    /// `stop_propagation()` is how a handler keeps its decision: the dispatcher
    /// stops running further handlers, so nothing can overwrite the slot.
    #[test]
    fn stop_propagation_is_off_until_a_handler_asks() {
        let mut request = make_request();
        assert!(!request.is_propagation_stopped());
        request.reply(200, "OK", false);
        assert!(
            !request.is_propagation_stopped(),
            "answering is not on its own a request to stop — a metrics handler \
             after it is legitimate"
        );
        request.stop_propagation();
        assert!(request.is_propagation_stopped());
    }

    /// Idempotent, and it does not disturb the action already chosen.
    #[test]
    fn stop_propagation_preserves_the_action_and_is_idempotent() {
        let mut request = make_request();
        request.reply(486, "Busy Here", false);
        request.stop_propagation();
        request.stop_propagation();
        assert!(request.is_propagation_stopped());
        assert!(matches!(
            *request.action(),
            RequestAction::Reply { code: 486, .. }
        ));
    }

    #[test]
    fn relay_sets_action() {
        let mut request = make_request();
        request
            .relay(None, None, None, None, None, None, None)
            .unwrap();
        assert_eq!(
            *request.action(),
            RequestAction::Relay {
                next_hop: None,
                flow: None,
                send_socket: None,
                strip: Vec::new(),
                no_response: None,
            }
        );
    }

    #[test]
    fn relay_with_next_hop() {
        let mut request = make_request();
        request
            .relay(
                Some("sip:proxy@next.com:5060".to_string()),
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .unwrap();
        assert_eq!(
            *request.action(),
            RequestAction::Relay {
                next_hop: Some("sip:proxy@next.com:5060".to_string()),
                flow: None,
                send_socket: None,
                strip: Vec::new(),
                no_response: None,
            }
        );
    }

    #[test]
    fn relay_with_flow_attaches_flow_to_action() {
        // Path-token MT routing: when the script passes `flow=`, the
        // Action must carry it through to the dispatcher so the relay
        // path bypasses DNS resolution.  This is the contract between
        // the Python surface and the dispatcher.
        let mut request = make_request();
        let flow = super::super::registrar::PyFlow {
            transport: "udp".into(),
            source_addr: "10.0.0.1:50000".parse().unwrap(),
            local_addr: "127.0.0.1:5066".parse().unwrap(),
            connection_id: 0xabcdef,
            kind: crate::script::api::registrar::FlowKind::Inbound,
        };
        request
            .relay(None, None, None, Some(flow.clone()), None, None, None)
            .unwrap();
        assert_eq!(
            *request.action(),
            RequestAction::Relay {
                next_hop: None,
                flow: Some(flow),
                send_socket: None,
                strip: Vec::new(),
                no_response: None,
            }
        );
    }

    #[test]
    fn relay_with_flow_ignores_next_hop_semantics() {
        // The dispatcher gives `flow=` priority over `next_hop` — both
        // can be set on the action, but the Relay path uses the flow
        // when present.  Verify the action stores both unchanged so the
        // dispatcher contract (its branch) is what decides; the Python
        // method doesn't preemptively erase next_hop.
        let mut request = make_request();
        let flow = super::super::registrar::PyFlow {
            transport: "udp".into(),
            source_addr: "10.0.0.1:50000".parse().unwrap(),
            local_addr: "127.0.0.1:5066".parse().unwrap(),
            connection_id: 7,
            kind: crate::script::api::registrar::FlowKind::Inbound,
        };
        request
            .relay(
                Some("sip:ignored@example.com".to_string()),
                None,
                None,
                Some(flow.clone()),
                None,
                None,
                None,
            )
            .unwrap();
        match request.action() {
            RequestAction::Relay {
                next_hop,
                flow: action_flow,
                ..
            } => {
                assert_eq!(next_hop.as_deref(), Some("sip:ignored@example.com"));
                assert_eq!(action_flow.as_ref(), Some(&flow));
            }
            other => panic!("expected Relay, got {other:?}"),
        }
    }

    #[test]
    fn request_flow_property_returns_captured_inbound() {
        // After `set_inbound_flow` is called by the dispatcher, the
        // `request.flow` property must surface the same view that
        // `Contact.flow` would surface for the equivalent binding.
        let mut request = make_request();
        request.set_inbound_flow("127.0.0.1:5066".parse().unwrap(), 0x1234_5678);
        let flow = request.flow().expect("request.flow should be present");
        assert_eq!(flow.transport, "udp");
        assert_eq!(flow.local_addr.to_string(), "127.0.0.1:5066");
        assert_eq!(flow.connection_id, 0x1234_5678);
    }

    #[test]
    fn request_flow_property_is_none_without_inbound_capture() {
        // Synthetic request (test fixture or internally constructed)
        // — no listener context, so `flow` returns None rather than
        // a half-built tuple.
        let request = make_request();
        assert!(request.flow().is_none());
    }

    #[test]
    fn add_pcscf_path_rejects_invalid_token() {
        // Defense against bad input — the token is interpolated into
        // a SIP URI userpart, so whitespace/'@'/'<'/'>' must be
        // rejected loudly rather than silently producing a malformed
        // Path header.
        let request = make_request();
        // Valid call would error on missing `ipsec.path_host`; we
        // just want to confirm validation fires before that error.
        assert!(request.add_pcscf_path("").is_err());
        assert!(request.add_pcscf_path("bad token").is_err());
        assert!(request.add_pcscf_path("token@").is_err());
        assert!(request.add_pcscf_path("token<x>").is_err());
    }

    #[test]
    fn relay_with_send_socket_stores_spec() {
        let mut request = make_request();
        request
            .relay(
                None,
                None,
                None,
                None,
                Some("udp:10.0.0.1:5060".to_string()),
                None,
                None,
            )
            .unwrap();
        assert_eq!(
            *request.action(),
            RequestAction::Relay {
                next_hop: None,
                flow: None,
                send_socket: Some("udp:10.0.0.1:5060".to_string()),
                strip: Vec::new(),
                no_response: None,
            }
        );
    }

    #[test]
    fn relay_with_malformed_send_socket_raises() {
        // Format is validated at the API so a script author gets an immediate
        // ValueError rather than a silently-ignored egress pin.
        let mut request = make_request();
        assert!(request
            .relay(
                None,
                None,
                None,
                None,
                Some("10.0.0.1:5060".to_string()),
                None,
                None
            )
            .is_err());
        assert!(request
            .relay(
                None,
                None,
                None,
                None,
                Some("udp:nonsense".to_string()),
                None,
                None
            )
            .is_err());
        assert!(request
            .relay(
                None,
                None,
                None,
                None,
                Some("pigeon:10.0.0.1:5060".to_string()),
                None,
                None,
            )
            .is_err());
        // A well-formed spec is accepted here (existence is checked later, in
        // the dispatcher, against the configured listeners).
        assert!(request
            .relay(
                None,
                None,
                None,
                None,
                Some("tls:[2001:db8::1]:5061".to_string()),
                None,
                None,
            )
            .is_ok());
    }

    #[test]
    fn relay_strip_is_stored_and_refuses_what_siphon_routes_on() {
        let mut request = make_request();
        request
            .relay(
                None,
                None,
                None,
                None,
                None,
                Some(vec![" P-Charging-Vector ".to_string()]),
                None,
            )
            .expect("a header field name is accepted");
        match request.action() {
            RequestAction::Relay { strip, .. } => {
                assert_eq!(strip, &vec!["P-Charging-Vector".to_string()]);
            }
            other => panic!("expected Relay, got {other:?}"),
        }
        for refused in [
            "Via",
            "route",
            "Call-ID",
            "CSeq",
            "To",
            "f",
            "Max-Forwards",
            "",
            "X: y",
        ] {
            assert!(
                request
                    .relay(
                        None,
                        None,
                        None,
                        None,
                        None,
                        Some(vec![refused.to_string()]),
                        None
                    )
                    .is_err(),
                "{refused:?} is refused"
            );
        }
    }

    #[test]
    fn fork_with_send_socket_stores_spec() {
        pyo3::Python::initialize();
        pyo3::Python::attach(|py| {
            let mut request = make_request();
            let targets: Vec<Bound<'_, PyAny>> =
                vec![pyo3::types::PyString::new(py, "sip:a@host").into_any()];
            request
                .fork(
                    targets,
                    "parallel",
                    Some("tcp:10.0.0.1:5060".to_string()),
                    None,
                    None,
                    None,
                    None,
                )
                .unwrap();
            match request.action() {
                RequestAction::Fork { send_socket, .. } => {
                    assert_eq!(send_socket.as_deref(), Some("tcp:10.0.0.1:5060"));
                }
                other => panic!("expected Fork, got {other:?}"),
            }

            let targets: Vec<Bound<'_, PyAny>> =
                vec![pyo3::types::PyString::new(py, "sip:a@host").into_any()];
            assert!(request
                .fork(
                    targets,
                    "parallel",
                    Some("bad-spec".to_string()),
                    None,
                    None,
                    None,
                    None
                )
                .is_err());
        });
    }

    fn bye_with_no_response_bound() -> PyRequest {
        let message = SipMessageBuilder::new()
            .request(Method::Bye, SipUri::new("atlanta.com".to_string()))
            .via("SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-bye".to_string())
            .to("<sip:alice@atlanta.com>;tag=a".to_string())
            .from("<sip:bob@biloxi.com>;tag=b".to_string())
            .call_id("no-response-bye@example.com".to_string())
            .cseq("2 BYE".to_string())
            .content_length(0)
            .build()
            .expect("the BYE builds");
        PyRequest::new(
            Arc::new(Mutex::new(message)),
            "udp".to_string(),
            "192.0.2.10".to_string(),
            5060,
        )
    }

    fn relay_bounded(request: &mut PyRequest, no_response_ms: i64) -> PyResult<()> {
        request.relay(None, None, None, None, None, None, Some(no_response_ms))
    }

    fn refusal(result: PyResult<()>) -> String {
        pyo3::Python::attach(|py| {
            let error = result.expect_err("refused");
            assert!(error.is_instance_of::<pyo3::exceptions::PyValueError>(py));
            error.to_string()
        })
    }

    /// TS 24.229 §5.4.3.3 NOTE 24: below Timer B for an INVITE. At or past it
    /// is refused, not clamped, and the action already chosen is left alone.
    #[test]
    fn no_response_ms_on_an_invite_must_be_below_timer_b() {
        pyo3::Python::initialize();
        let mut request = make_request();
        relay_bounded(&mut request, 31_999).expect("just below Timer B");
        assert!(matches!(
            request.action(),
            RequestAction::Relay { no_response: Some(bound), .. }
                if *bound == std::time::Duration::from_millis(31_999)
        ));
        for refused in [32_000, 60_000] {
            let mut request = make_request();
            let message = refusal(relay_bounded(&mut request, refused));
            assert!(message.contains("Timer B (32000 ms)"), "{message}");
            assert_eq!(*request.action(), RequestAction::None, "nothing relayed");
        }
    }

    /// Below Timer F for anything else, as the transaction layer is
    /// configured (`transaction.timeout_secs`).
    #[test]
    fn no_response_ms_on_a_non_invite_must_be_below_the_configured_timer_f() {
        pyo3::Python::initialize();
        let timers = crate::transaction::timer::TimerConfig {
            timer_f_secs: std::num::NonZeroU16::new(5),
            ..Default::default()
        };
        let mut request = bye_with_no_response_bound().with_client_timeouts(&timers);
        relay_bounded(&mut request, 4_999).expect("just below Timer F");
        let mut request = bye_with_no_response_bound().with_client_timeouts(&timers);
        let message = refusal(relay_bounded(&mut request, 5_000));
        assert!(message.contains("Timer F (5000 ms)"), "{message}");

        // Unconfigured, Timer F is 64*T1.
        let mut request = bye_with_no_response_bound();
        relay_bounded(&mut request, 31_999).expect("below 64*T1");
        let message = refusal(relay_bounded(&mut bye_with_no_response_bound(), 32_000));
        assert!(message.contains("Timer F (32000 ms)"), "{message}");
    }

    #[test]
    fn no_response_ms_must_be_positive() {
        pyo3::Python::initialize();
        for refused in [0, -1] {
            let message = refusal(relay_bounded(&mut make_request(), refused));
            assert!(message.contains("positive"), "{message}");
        }
    }

    #[test]
    fn no_response_ms_is_refused_on_an_ack() {
        assert!(
            validate_no_response(Some(1000), Some(&Method::Ack), ClientTimeouts::default())
                .is_err()
        );
        assert_eq!(
            validate_no_response(None, Some(&Method::Ack), ClientTimeouts::default())
                .expect("no bound asked for"),
            None
        );
    }

    /// `fork()` takes the bound and the per-request callbacks a relay takes.
    #[test]
    fn fork_takes_no_response_ms_and_the_relay_callbacks() {
        pyo3::Python::initialize();
        pyo3::Python::attach(|py| {
            let mut request = make_request();
            let targets: Vec<Bound<'_, PyAny>> =
                vec![pyo3::types::PyString::new(py, "sip:a@host").into_any()];
            let callback = py.None();
            request
                .fork(
                    targets,
                    "parallel",
                    None,
                    None,
                    Some(1500),
                    Some(callback.clone_ref(py)),
                    Some(callback),
                )
                .expect("a valid fork");
            assert!(matches!(
                request.action(),
                RequestAction::Fork { no_response: Some(bound), .. }
                    if *bound == std::time::Duration::from_millis(1500)
            ));
            assert!(request.take_on_reply_callback().is_some());
            assert!(request.take_on_failure_callback().is_some());

            let targets: Vec<Bound<'_, PyAny>> =
                vec![pyo3::types::PyString::new(py, "sip:a@host").into_any()];
            assert!(request
                .fork(targets, "parallel", None, None, Some(32_000), None, None)
                .is_err());
        });
    }

    #[test]
    fn fork_sets_action() {
        pyo3::Python::initialize();
        pyo3::Python::attach(|py| {
            let mut request = make_request();
            let targets: Vec<Bound<'_, PyAny>> = vec![
                pyo3::types::PyString::new(py, "sip:a@host").into_any(),
                pyo3::types::PyString::new(py, "sip:b@host").into_any(),
            ];
            request
                .fork(targets, "sequential", None, None, None, None, None)
                .unwrap();
            assert_eq!(
                *request.action(),
                RequestAction::Fork {
                    targets: vec!["sip:a@host".to_string(), "sip:b@host".to_string()],
                    flows: vec![None, None],
                    routes: vec![vec![], vec![]],
                    strategy: "sequential".to_string(),
                    send_socket: None,
                    strip: Vec::new(),
                    no_response: None,
                }
            );
        });
    }

    #[test]
    fn fork_carries_each_contacts_own_path() {
        // The bug this guards: every branch used to go out with whatever Route
        // the script left on the request (branch 0's Path in practice), so a
        // Path-token edge proxy resolved every branch back to the *first*
        // binding — sequential forking retried the dead contact N times.
        pyo3::Python::initialize();
        pyo3::Python::attach(|py| {
            let mut request = make_request();
            let contact_a = contact_with_path(
                "sip:alice@10.0.0.1:5060",
                vec!["<sip:TOKEN-A@edge.example.com;lr>".to_string()],
            );
            let contact_b = contact_with_path(
                "sip:alice@10.0.0.2:5060",
                vec!["<sip:TOKEN-B@edge.example.com;lr>".to_string()],
            );
            let targets: Vec<Bound<'_, PyAny>> = vec![
                Py::new(py, contact_a).unwrap().into_bound(py).into_any(),
                Py::new(py, contact_b).unwrap().into_bound(py).into_any(),
                // A bare string opts out of Path routing entirely.
                pyo3::types::PyString::new(py, "sip:carol@10.0.0.3").into_any(),
            ];
            request
                .fork(targets, "sequential", None, None, None, None, None)
                .unwrap();
            match request.action() {
                RequestAction::Fork {
                    targets, routes, ..
                } => {
                    assert_eq!(targets.len(), 3);
                    assert_eq!(routes.len(), 3, "routes must stay parallel to targets");
                    assert_eq!(
                        routes[0],
                        vec!["<sip:TOKEN-A@edge.example.com;lr>".to_string()]
                    );
                    assert_eq!(
                        routes[1],
                        vec!["<sip:TOKEN-B@edge.example.com;lr>".to_string()]
                    );
                    assert!(routes[2].is_empty(), "bare string target carries no Path");
                }
                other => panic!("expected Fork, got {other:?}"),
            }
        });
    }

    #[test]
    fn record_route_flag() {
        let mut request = make_request();
        assert!(!request.is_record_routed());
        request.record_route();
        assert!(request.is_record_routed());
    }

    #[test]
    fn capture_records_the_decision_in_either_direction() {
        crate::pcap_spool::test_support::install_global();
        let mut request = make_request();
        assert_eq!(request.capture_decision(), None);
        request.capture(true, None, None).expect("capture on");
        assert_eq!(request.capture_decision(), Some(CaptureDecision::sip(true)));
        request.capture(false, None, None).expect("capture off");
        assert_eq!(
            request.capture_decision(),
            Some(CaptureDecision::sip(false))
        );
    }

    #[test]
    fn request_capture_with_media_records_the_decision() {
        crate::pcap_spool::test_support::install_global();
        Python::attach(|py| {
            let request = Py::new(py, make_request()).expect("a request object");
            let request = request.bind(py);
            let payload = pyo3::types::PyDict::new(py);
            payload.set_item("dtmf", "header_only").expect("item");
            let kwargs = pyo3::types::PyDict::new(py);
            kwargs.set_item("media", true).expect("kwarg");
            kwargs.set_item("payload", payload).expect("kwarg");
            request
                .call_method("capture", (), Some(&kwargs))
                .expect("media capture is available");
            let borrowed = request.cast::<PyRequest>().expect("a Request").borrow();
            let decision = borrowed.capture_decision().expect("a decision");
            assert!(decision.wants_media());
            assert_eq!(
                decision.payload.dtmf,
                Some(crate::pcap_spool::CapturePayload::HeaderOnly)
            );
        });
    }

    #[test]
    fn request_capture_refuses_a_payload_without_media() {
        crate::pcap_spool::test_support::install_global();
        Python::attach(|py| {
            let request = Py::new(py, make_request()).expect("a request object");
            let request = request.bind(py);
            let named = pyo3::types::PyDict::new(py);
            named.set_item("audio", "full").expect("item");
            let kwargs = pyo3::types::PyDict::new(py);
            kwargs.set_item("payload", named).expect("kwarg");
            request
                .call_method("capture", (), Some(&kwargs))
                .expect_err("payload needs media=True");
        });
    }

    #[test]
    fn loose_route_no_route_header() {
        let mut request = make_request();
        assert!(request.loose_route().unwrap());
        // Nothing consumed when there was no Route to begin with.
        assert!(request.consumed_routes().unwrap().is_empty());
        assert!(request.consumed_route_user().unwrap().is_none());
    }

    #[test]
    fn loose_route_non_local_route_not_consumed() {
        // RFC 3261 §16.4: a proxy must only consume Routes that match itself.
        // A TAS (domain 192.0.2.171) receiving a Route to scscf.example.com
        // must NOT consume it — relay() should follow the Route to the S-CSCF.
        let message = SipMessage {
            start_line: StartLine::Request(RequestLine {
                method: Method::Invite,
                request_uri: crate::sip::uri::SipUri::new("example.com".to_string()),
                version: Version::sip_2_0(),
            }),
            headers: {
                let mut headers = SipHeaders::new();
                headers.add("Via", "SIP/2.0/TCP 10.0.0.1:5060;branch=z9hG4bK-1".into());
                headers.add("Route", "<sip:orig@scscf.example.com;lr>".into());
                headers
            },
            body: vec![],
        };
        let local_domains = Arc::new(vec!["192.0.2.171".to_string()]);
        let mut request = PyRequest::with_local_domains(
            Arc::new(Mutex::new(message)),
            "tcp".to_string(),
            "10.0.0.1".to_string(),
            5060,
            local_domains,
        );

        // loose_route() should return false — Route doesn't match us
        assert!(!request.loose_route().unwrap());

        // Route header must still be intact, and nothing was consumed.
        {
            let msg_arc = request.message();
            let msg = msg_arc.lock().unwrap();
            assert!(msg.headers.get("Route").is_some());
        }
        assert!(request.consumed_routes().unwrap().is_empty());
    }

    /// Build an in-dialog BYE carrying `route` as its only Route header.
    fn bye_with_route(route: &str) -> SipMessage {
        SipMessage {
            start_line: StartLine::Request(RequestLine {
                method: Method::Bye,
                request_uri: crate::sip::uri::SipUri::new("192.0.2.5".to_string()),
                version: Version::sip_2_0(),
            }),
            headers: {
                let mut headers = SipHeaders::new();
                headers.add("Via", "SIP/2.0/UDP 192.0.2.4:5060;branch=z9hG4bK-1".into());
                headers.add("Route", route.into());
                headers
            },
            body: vec![],
        }
    }

    /// A `PyRequest` over an in-dialog BYE carrying `route`, for a proxy
    /// reachable at `hosts` (each with the given ports) serving example.com.
    fn bye_request(route: &str, hosts: &[(&str, &[u16])]) -> PyRequest {
        let mut identity = crate::proxy::core::SelfIdentity::new();
        identity.add_alias("example.com");
        for (host, ports) in hosts {
            identity.add_host(host, ports);
        }
        PyRequest::with_local_domains(
            Arc::new(Mutex::new(bye_with_route(route))),
            "udp".to_string(),
            "192.0.2.4".to_string(),
            5060,
            Arc::new(vec!["example.com".to_string()]),
        )
        .with_self_identity(Arc::new(identity))
    }

    fn route_header(request: &PyRequest) -> Option<String> {
        let msg_arc = request.message();
        let msg = msg_arc.lock().unwrap();
        msg.headers.get("Route").cloned()
    }

    #[test]
    fn loose_route_consumes_own_record_route_when_domain_local_has_no_ip() {
        // Regression: a proxy addressed by IP Record-Routes itself with its
        // advertised/bind address, and the UA echoes that exact URI back on the
        // in-dialog BYE. `domain.local` holds served SIP domains and has no
        // reason to list the IP, so matching against it alone made the proxy
        // refuse its own Record-Route — the shipped scripts then answer 404.
        let mut request = bye_request(
            "<sip:192.0.2.40:5060;transport=udp;lr>",
            &[("192.0.2.40", &[5060])],
        );
        assert!(
            request.loose_route().unwrap(),
            "must recognise the Record-Route it inserted itself"
        );
        assert!(
            route_header(&request).is_none(),
            "self-Route must be consumed"
        );
        assert_eq!(request.consumed_routes().unwrap().len(), 1);
    }

    #[test]
    fn loose_route_consumes_ipv6_record_route_of_a_second_listener() {
        // The dual-stack Gm shape: the v6 listener is not the first UDP entry,
        // so an identity built from the first-per-transport maps misses the host
        // stamped toward every v6 UE. Route hosts arrive bracketed.
        let mut request = bye_request(
            "<sip:[2001:db8:ac10::10]:5064;transport=udp;lr>",
            &[
                ("192.0.2.40", &[5060]),
                ("2001:db8:ac10::10", &[5064, 5066]),
            ],
        );
        assert!(
            request.loose_route().unwrap(),
            "the v6 listener's Record-Route must be recognised"
        );
        assert!(route_header(&request).is_none());
    }

    #[test]
    fn loose_route_still_rejects_foreign_route() {
        // Widening the match must not make us consume someone else's Route
        // (RFC 3261 §16.4) — relay() has to be able to follow it.
        let mut request = bye_request("<sip:scscf.example.net;lr>", &[("192.0.2.40", &[5060])]);
        assert!(!request.loose_route().unwrap());
        assert!(route_header(&request).is_some());
        assert!(request.consumed_routes().unwrap().is_empty());
    }

    #[test]
    fn loose_route_rejects_co_located_proxy_on_our_address() {
        // Same IP, a port we do not serve — a different proxy.
        let mut request = bye_request("<sip:192.0.2.40:6060;lr>", &[("192.0.2.40", &[5060])]);
        assert!(!request.loose_route().unwrap());
        assert!(route_header(&request).is_some());
    }

    #[test]
    fn loose_route_fails_closed_without_an_identity() {
        // A PyRequest built without self-identity cannot prove the Route is
        // ours, so it must not consume it. Popping unconditionally here was the
        // §16.4 violation reachable from the on_reply/on_failure handler paths.
        let mut request = PyRequest::new(
            Arc::new(Mutex::new(bye_with_route("<sip:192.0.2.40:5060;lr>"))),
            "udp".to_string(),
            "192.0.2.4".to_string(),
            5060,
        );
        assert!(!request.loose_route().unwrap());
        assert!(
            route_header(&request).is_some(),
            "must not strip a hop it cannot attribute to itself"
        );
        assert!(request.consumed_routes().unwrap().is_empty());
    }

    #[test]
    fn loose_route_consumes_both_self_routes_of_a_bridged_dialog() {
        // Transport bridging Record-Routes twice (TLS listener + UDP listener).
        // Both must go, or our own second Route becomes the apparent next hop.
        let mut request = bye_request(
            "<sip:sip.example.com:5061;transport=tls;lr>, \
             <sip:192.0.2.40:5060;transport=udp;lr>",
            &[
                ("sip.example.com", &[5060, 5061]),
                ("192.0.2.40", &[5060, 5061]),
            ],
        );
        assert!(request.loose_route().unwrap());
        assert!(route_header(&request).is_none());
        assert_eq!(request.consumed_routes().unwrap().len(), 2);
    }

    #[test]
    fn loose_route_stops_at_a_co_located_proxy_after_consuming_ours() {
        // Ours first, then a co-located proxy's own Route: consume exactly one.
        let mut request = bye_request(
            "<sip:192.0.2.40:5060;lr>, <sip:192.0.2.40:6060;lr>",
            &[("192.0.2.40", &[5060])],
        );
        assert!(request.loose_route().unwrap());
        assert_eq!(
            route_header(&request).as_deref(),
            Some("<sip:192.0.2.40:6060;lr>"),
            "the co-located proxy must remain the next hop",
        );
        assert_eq!(request.consumed_routes().unwrap().len(), 1);
    }

    #[test]
    fn loose_route_preserves_consumed_route_user_for_path_token_routing() {
        // Path-token MT routing (RFC 3327 §5): the token rides in the userpart
        // of the Route we stamped via add_pcscf_path, and the script reads it
        // back off consumed_route_user after loose_route().
        let mut request = bye_request(
            "<sip:tok-abc123@pcscf.example.com;lr>",
            &[("pcscf.example.com", &[5060])],
        );
        assert!(request.loose_route().unwrap());
        assert_eq!(
            request.consumed_route_user().unwrap().as_deref(),
            Some("tok-abc123"),
        );
    }

    #[test]
    fn loose_route_local_route_consumed() {
        // When the Route DOES match our domain, consume it normally.
        let message = SipMessage {
            start_line: StartLine::Request(RequestLine {
                method: Method::Invite,
                request_uri: crate::sip::uri::SipUri::new("bob.example.com".to_string()),
                version: Version::sip_2_0(),
            }),
            headers: {
                let mut headers = SipHeaders::new();
                headers.add("Via", "SIP/2.0/TCP 10.0.0.1:5060;branch=z9hG4bK-1".into());
                headers.add("Route", "<sip:orig@scscf.example.com;lr>".into());
                headers
            },
            body: vec![],
        };
        let local_domains = Arc::new(vec!["scscf.example.com".to_string()]);
        let mut request = PyRequest::with_local_domains(
            Arc::new(Mutex::new(message)),
            "tcp".to_string(),
            "10.0.0.1".to_string(),
            5060,
            local_domains,
        );

        // loose_route() should return true and consume the Route
        assert!(request.loose_route().unwrap());

        // Route header should be gone, and the consumed-route accessors
        // expose the popped entry's user-part — what an S-CSCF script needs
        // for orig/term sescase decisions.
        {
            let msg_arc = request.message();
            let msg = msg_arc.lock().unwrap();
            assert!(msg.headers.get("Route").is_none());
        }
        assert_eq!(
            request.consumed_route_user().unwrap().as_deref(),
            Some("orig"),
        );
        assert_eq!(request.consumed_routes().unwrap().len(), 1);
    }

    #[test]
    fn loose_route_double_record_route_captures_all_consumed() {
        // Double Record-Route (transport bridging) leaves two consecutive
        // local Routes — both must be popped, both must be visible via
        // `consumed_routes`.
        let message = SipMessage {
            start_line: StartLine::Request(RequestLine {
                method: Method::Invite,
                request_uri: crate::sip::uri::SipUri::new("bob.example.com".to_string()),
                version: Version::sip_2_0(),
            }),
            headers: {
                let mut headers = SipHeaders::new();
                headers.add("Via", "SIP/2.0/TCP 10.0.0.1:5060;branch=z9hG4bK-1".into());
                headers.add(
                    "Route",
                    "<sip:orig@scscf.example.com;lr>, \
                     <sip:scscf.example.com;lr;transport=tcp>"
                        .into(),
                );
                headers
            },
            body: vec![],
        };
        let local_domains = Arc::new(vec!["scscf.example.com".to_string()]);
        let mut request = PyRequest::with_local_domains(
            Arc::new(Mutex::new(message)),
            "tcp".to_string(),
            "10.0.0.1".to_string(),
            5060,
            local_domains,
        );

        assert!(request.loose_route().unwrap());

        let consumed = request.consumed_routes().unwrap();
        assert_eq!(consumed.len(), 2, "both local Routes should be captured");
        // The first popped entry carries the orig sescase user.
        assert_eq!(
            request.consumed_route_user().unwrap().as_deref(),
            Some("orig"),
        );
    }

    #[test]
    fn consumed_routes_empty_before_loose_route() {
        let request = make_request();
        assert!(request.consumed_routes().unwrap().is_empty());
        assert!(request.consumed_route_user().unwrap().is_none());
    }

    #[test]
    fn header_operations() {
        let request = make_request();
        assert!(request.has_header("Via").unwrap());
        assert!(!request.has_header("X-Custom").unwrap());

        request.set_header("X-Custom", "value").unwrap();
        assert_eq!(
            request.get_header("X-Custom").unwrap(),
            Some("value".to_string())
        );
        assert_eq!(
            request.header("X-Custom").unwrap(),
            Some("value".to_string())
        );

        request.remove_header("X-Custom").unwrap();
        assert!(!request.has_header("X-Custom").unwrap());
    }

    /// `get_header` reads one value; a header the peer spread over several
    /// lines needs `get_headers`, or the script silently works off a truncated
    /// view of it. The case that made this load-bearing is RFC 3261 §12.1.1 —
    /// echoing the full Record-Route into a dialog-forming 2xx.
    #[test]
    fn get_headers_returns_every_value_in_order() {
        let mut message = invite_request_message();
        message.headers.set_all(
            "Record-Route",
            vec![
                "<sip:198.51.100.1:5060;lr>".to_string(),
                "<sip:198.51.100.1:5066;lr>".to_string(),
            ],
        );
        let request = PyRequest::new(
            Arc::new(Mutex::new(message)),
            "udp".to_string(),
            "10.0.0.1".to_string(),
            5060,
        );

        let all = request.get_headers("Record-Route").unwrap();
        assert_eq!(all.len(), 2, "both lines must come back, got {all:?}");
        assert_eq!(all[0], "<sip:198.51.100.1:5060;lr>");
        assert_eq!(all[1], "<sip:198.51.100.1:5066;lr>");

        // The truncation this exists to fix.
        assert_eq!(
            request.get_header("Record-Route").unwrap().as_deref(),
            Some("<sip:198.51.100.1:5060;lr>"),
        );
    }

    #[test]
    fn get_headers_is_case_insensitive_and_empty_when_absent() {
        let request = make_request();
        assert_eq!(
            request.get_headers("via").unwrap(),
            request.get_headers("Via").unwrap(),
        );
        assert!(request.get_headers("X-Nothing-Here").unwrap().is_empty());
    }

    #[test]
    fn remove_headers_matching_prefix() {
        let request = make_request();
        request.set_header("X-Foo", "1").unwrap();
        request.set_header("X-Bar", "2").unwrap();
        request.set_header("P-Custom", "3").unwrap();

        request.remove_headers_matching("X-").unwrap();
        assert!(!request.has_header("X-Foo").unwrap());
        assert!(!request.has_header("X-Bar").unwrap());
        assert!(request.has_header("P-Custom").unwrap());
    }

    #[test]
    fn has_body_false_when_empty() {
        let request = make_request();
        assert!(!request.has_body("application/sdp").unwrap());
    }

    #[test]
    fn auth_user_default_none() {
        let request = make_request();
        assert!(request.auth_user().is_none());
    }

    #[test]
    fn set_auth_user() {
        let mut request = make_request();
        request.set_auth_user("alice".to_string());
        assert_eq!(request.auth_user(), Some("alice".to_string()));
    }

    #[test]
    fn script_can_overwrite_the_authenticated_username() {
        // The SDK mock has always exposed `request.auth_user` as writable while
        // the binding was getter-only, so a script that normalised the identity
        // passed pytest and raised AttributeError on a node.
        let mut request = make_request();
        request.set_auth_user("qualifier:alice".to_string());

        request.py_set_auth_user(Some("alice".to_string()));
        assert_eq!(request.auth_user(), Some("alice".to_string()));
        // The Rust-side accessor the registrar and CDR read agrees.
        assert_eq!(request.get_auth_user(), Some("alice"));
    }

    #[test]
    fn auth_user_is_writable_from_python_not_just_from_rust() {
        // The bug being fixed is precisely a mock-versus-runtime parity gap, so
        // asserting the Rust setter alone would repeat it: what has to hold is
        // that the *Python attribute* accepts an assignment. Drive the real
        // pyclass through the interpreter.
        Python::initialize();
        Python::attach(|py| {
            let mut request = make_request();
            request.set_auth_user("qualifier:alice".to_string());
            let object = Py::new(py, request).expect("PyRequest into Python");

            let bound = object.bind(py);
            bound
                .setattr("auth_user", "alice")
                .expect("auth_user must be assignable from Python");

            let read_back: Option<String> = bound
                .getattr("auth_user")
                .and_then(|value| value.extract())
                .expect("auth_user readable");
            assert_eq!(read_back.as_deref(), Some("alice"));

            // And the Rust-side accessor the registrar / CDR read agrees, so
            // the assignment reaches the same field, not a Python shadow.
            assert_eq!(
                object.borrow(py).get_auth_user(),
                Some("alice"),
                "the Python assignment must land on the field Rust reads",
            );

            bound.setattr("auth_user", py.None()).expect("clearable");
            assert!(object.borrow(py).get_auth_user().is_none());
        });
    }

    #[test]
    fn script_can_clear_the_authenticated_username() {
        let mut request = make_request();
        request.set_auth_user("alice".to_string());

        request.py_set_auth_user(None);
        assert!(request.auth_user().is_none());
        assert!(request.get_auth_user().is_none());
    }

    #[test]
    fn default_action_is_none() {
        let request = make_request();
        assert_eq!(*request.action(), RequestAction::None);
    }

    // --- R-URI mutation tests ---

    #[test]
    fn set_ruri_user_changes_request_uri() {
        let request = make_request();
        request.set_ruri_user(Some("newuser".to_string())).unwrap();
        let ruri = request.ruri().unwrap();
        assert_eq!(ruri.inner().user.as_deref(), Some("newuser"));
    }

    #[test]
    fn set_ruri_user_to_none() {
        let request = make_request();
        request.set_ruri_user(None).unwrap();
        let ruri = request.ruri().unwrap();
        assert_eq!(ruri.inner().user, None);
    }

    #[test]
    fn set_ruri_host_changes_request_uri() {
        let request = make_request();
        request.set_ruri_host("newhost.com").unwrap();
        let ruri = request.ruri().unwrap();
        assert_eq!(ruri.inner().host, "newhost.com");
    }

    // --- Header manipulation tests ---

    #[test]
    fn ensure_header_sets_when_absent() {
        let request = make_request();
        request.ensure_header("X-New", "value").unwrap();
        assert_eq!(
            request.get_header("X-New").unwrap(),
            Some("value".to_string())
        );
    }

    #[test]
    fn ensure_header_skips_when_present() {
        let request = make_request();
        request.set_header("X-Existing", "original").unwrap();
        request.ensure_header("X-Existing", "replacement").unwrap();
        assert_eq!(
            request.get_header("X-Existing").unwrap(),
            Some("original".to_string())
        );
    }

    #[test]
    fn remove_from_header_list_removes_one_value() {
        let request = make_request();
        request.set_header("X-Multi", "A, B, C").unwrap();
        request.remove_from_header_list("X-Multi", "B").unwrap();
        assert_eq!(
            request.get_header("X-Multi").unwrap(),
            Some("A, C".to_string())
        );
    }

    #[test]
    fn remove_from_header_list_removes_all() {
        let request = make_request();
        request.set_header("X-Solo", "only").unwrap();
        request.remove_from_header_list("X-Solo", "only").unwrap();
        assert!(!request.has_header("X-Solo").unwrap());
    }

    #[test]
    fn add_path_prepends() {
        let request = make_request();
        request.add_path("sip:proxy1.example.com").unwrap();
        let path = request.get_header("Path").unwrap().unwrap();
        assert!(path.starts_with("<sip:proxy1.example.com;lr>"));
    }

    #[test]
    fn add_path_prepends_before_existing() {
        let request = make_request();
        request
            .set_header("Path", "<sip:old.example.com;lr>")
            .unwrap();
        request.add_path("sip:new.example.com").unwrap();
        let path = request.get_header("Path").unwrap().unwrap();
        assert!(path.starts_with("<sip:new.example.com;lr>"));
        assert!(path.contains("old.example.com"));
    }

    #[test]
    fn prepend_route_adds_before_existing() {
        let request = make_request();
        request
            .set_header("Route", "<sip:proxy2.example.com;lr>")
            .unwrap();
        request.prepend_route("sip:proxy1.example.com").unwrap();
        let route = request.get_header("Route").unwrap().unwrap();
        assert!(route.starts_with("<sip:proxy1.example.com;lr>"));
        assert!(route.contains("proxy2.example.com"));
    }

    /// Bug regression: prepend_route must be idempotent so scripts can pass
    /// back values previously emitted by siphon (stored Path entries,
    /// Service-Route bindings).  Without this, downstream RFC 3261 §16.4
    /// loose-route detection breaks — observed as 482 Loop Detected at
    /// peer P-CSCFs.
    #[test]
    fn prepend_route_idempotent_with_existing_lr() {
        let request = make_request();
        request.remove_header("Route").unwrap();
        request
            .prepend_route("sip:pcscf.ims.example.com:5060;lr")
            .unwrap();
        let route = request.get_header("Route").unwrap().unwrap();
        assert_eq!(route, "<sip:pcscf.ims.example.com:5060;lr>");
        assert!(!route.contains(";lr;lr"));
    }

    #[test]
    fn prepend_route_idempotent_with_brackets_and_lr() {
        let request = make_request();
        request.remove_header("Route").unwrap();
        request.prepend_route("<sip:scscf.example.com;lr>").unwrap();
        let route = request.get_header("Route").unwrap().unwrap();
        assert_eq!(route, "<sip:scscf.example.com;lr>");
        assert!(!route.starts_with("<<"));
        assert!(!route.contains(";lr;lr"));
    }

    #[test]
    fn prepend_route_strips_outer_brackets_when_no_lr() {
        let request = make_request();
        request.remove_header("Route").unwrap();
        request.prepend_route("<sip:proxy.example.com>").unwrap();
        let route = request.get_header("Route").unwrap().unwrap();
        assert_eq!(route, "<sip:proxy.example.com;lr>");
    }

    /// A full name-addr keeps its display name and the header parameters after
    /// its closing bracket, with `lr` added to the URI inside (RFC 3261 §20).
    #[test]
    fn prepend_route_keeps_a_display_name_and_header_parameters() {
        let request = make_request();
        request.remove_header("Route").unwrap();
        request
            .prepend_route("\"Edge, one\" <sip:proxy.example.com:5060>;hop=1")
            .unwrap();
        let route = request.get_header("Route").unwrap().unwrap();
        assert_eq!(route, "\"Edge, one\" <sip:proxy.example.com:5060;lr>;hop=1");

        request.remove_header("Path").unwrap();
        request.add_path("Edge <sip:proxy.example.com;lr>").unwrap();
        let path = request.get_header("Path").unwrap().unwrap();
        assert_eq!(path, "Edge <sip:proxy.example.com;lr>");
    }

    #[test]
    fn prepend_route_lr_with_other_uri_params() {
        let request = make_request();
        request.remove_header("Route").unwrap();
        request
            .prepend_route("sip:proxy.example.com;transport=tcp;lr")
            .unwrap();
        let route = request.get_header("Route").unwrap().unwrap();
        assert_eq!(route, "<sip:proxy.example.com;transport=tcp;lr>");
    }

    #[test]
    fn add_path_idempotent_with_existing_lr() {
        let request = make_request();
        request.add_path("sip:pcscf.example.com:5060;lr").unwrap();
        let path = request.get_header("Path").unwrap().unwrap();
        assert!(path.starts_with("<sip:pcscf.example.com:5060;lr>"));
        assert!(!path.contains(";lr;lr"));
    }

    #[test]
    fn add_path_idempotent_with_brackets_and_lr() {
        let request = make_request();
        request.add_path("<sip:pcscf.example.com:5060;lr>").unwrap();
        let path = request.get_header("Path").unwrap().unwrap();
        assert!(path.starts_with("<sip:pcscf.example.com:5060;lr>"));
        assert!(!path.starts_with("<<"));
        assert!(!path.contains(";lr;lr"));
    }

    /// Idempotency must not fire on parameter names that merely *start
    /// with* "lr" or *contain* "lr" — only on a parameter literally
    /// named `lr`.  Substring matching here would silently drop the
    /// loose-route flag from such URIs.
    #[test]
    fn prepend_route_does_not_match_lr_lookalike_params() {
        let request = make_request();
        request.remove_header("Route").unwrap();
        // ;lrid=foo is not loose-routing; siphon must still add ;lr.
        request
            .prepend_route("sip:proxy.example.com;lrid=foo")
            .unwrap();
        let route = request.get_header("Route").unwrap().unwrap();
        assert_eq!(route, "<sip:proxy.example.com;lrid=foo;lr>");
    }

    #[test]
    fn prepend_route_does_not_match_lr_inside_hostname() {
        let request = make_request();
        request.remove_header("Route").unwrap();
        // "sbclr" looks like it contains "lr" but is part of the host.
        request.prepend_route("sip:sbclr.example.com").unwrap();
        let route = request.get_header("Route").unwrap().unwrap();
        assert_eq!(route, "<sip:sbclr.example.com;lr>");
    }

    #[test]
    fn prepend_route_lr_match_is_case_insensitive() {
        let request = make_request();
        request.remove_header("Route").unwrap();
        request.prepend_route("sip:proxy.example.com;LR").unwrap();
        let route = request.get_header("Route").unwrap().unwrap();
        assert_eq!(route, "<sip:proxy.example.com;LR>");
    }

    #[test]
    fn set_from_display_rewrites_display_name() {
        let request = make_request();
        request.set_from_display("New Name").unwrap();
        let from = request.get_header("From").unwrap().unwrap();
        assert!(from.contains("\"New Name\""));
        assert!(from.contains("alice@atlanta.com"));
    }

    #[test]
    fn set_to_display_rewrites_display_name() {
        let request = make_request();
        request.set_to_display("Robert").unwrap();
        let to = request.get_header("To").unwrap().unwrap();
        assert!(to.contains("\"Robert\""));
        assert!(to.contains("bob@biloxi.com"));
    }

    #[test]
    fn add_contact_alias_appends_param() {
        let request = make_request();
        request
            .set_header("Contact", "<sip:alice@10.0.0.1:5060>")
            .unwrap();
        request.add_contact_alias().unwrap();
        let contact = request.get_header("Contact").unwrap().unwrap();
        assert!(contact.contains(";alias"));
    }

    #[test]
    fn set_from_uri_replaces_uri_preserves_display_and_tag() {
        let request = make_request();
        request
            .set_from_uri("sip:+3120@tenant.example.com:5070;transport=tcp")
            .unwrap();
        let from = request.get_header("From").unwrap().unwrap();
        assert!(from.contains("\"Alice\""), "display preserved: {from}");
        assert!(
            from.contains("+3120@tenant.example.com:5070"),
            "uri replaced: {from}"
        );
        assert!(
            from.contains("transport=tcp"),
            "uri params preserved: {from}"
        );
        assert!(
            from.contains(";tag=1928301774"),
            "From tag preserved: {from}"
        );
        assert!(!from.contains("atlanta.com"), "old host gone: {from}");
    }

    #[test]
    fn set_to_uri_replaces_uri_preserves_display() {
        let request = make_request();
        request.set_to_uri("sip:1000@ims.example.org").unwrap();
        let to = request.get_header("To").unwrap().unwrap();
        assert!(to.contains("\"Bob\""), "display preserved: {to}");
        assert!(to.contains("1000@ims.example.org"), "uri replaced: {to}");
        assert!(!to.contains("biloxi.com"), "old host gone: {to}");
    }

    #[test]
    fn set_contact_uri_replaces_contact() {
        let request = make_request();
        request
            .set_header("Contact", "<sip:alice@10.0.0.1:5060>")
            .unwrap();
        request
            .set_contact_uri("sip:bob@192.0.2.9:5080;transport=tcp")
            .unwrap();
        let contact = request.get_header("Contact").unwrap().unwrap();
        assert!(
            contact.contains("bob@192.0.2.9:5080"),
            "contact replaced: {contact}"
        );
        assert!(
            contact.contains("transport=tcp"),
            "params preserved: {contact}"
        );
        assert!(!contact.contains("10.0.0.1"), "old contact gone: {contact}");
    }

    #[test]
    fn set_contact_user_rewrites_userpart_only() {
        let request = make_request();
        request
            .set_header("Contact", "<sip:alice@10.0.0.1:5060;transport=tcp>")
            .unwrap();
        request.set_contact_user("1001").unwrap();
        let contact = request.get_header("Contact").unwrap().unwrap();
        assert!(
            contact.contains("1001@10.0.0.1:5060"),
            "user rewritten, host/port kept: {contact}"
        );
        assert!(
            contact.contains("transport=tcp"),
            "uri params kept: {contact}"
        );
        assert!(!contact.contains("alice@"), "old user gone: {contact}");
    }

    #[test]
    fn set_contact_user_empty_clears_userpart() {
        let request = make_request();
        request
            .set_header("Contact", "<sip:alice@10.0.0.1:5060>")
            .unwrap();
        request.set_contact_user("").unwrap();
        let contact = request.get_header("Contact").unwrap().unwrap();
        assert!(
            contact.contains("10.0.0.1:5060"),
            "host:port kept: {contact}"
        );
        assert!(!contact.contains("alice"), "user cleared: {contact}");
        assert!(
            !contact.contains('@'),
            "no dangling @ once userpart cleared: {contact}"
        );
    }

    #[test]
    fn set_from_uri_rejects_invalid() {
        let request = make_request();
        assert!(request.set_from_uri("not-a-uri").is_err());
    }

    #[test]
    fn route_user_returns_user_part() {
        let request = make_request();
        request
            .set_header("Route", "<sip:service@proxy.example.com;lr>")
            .unwrap();
        assert_eq!(request.route_user().unwrap(), Some("service".to_string()));
    }

    #[test]
    fn route_user_none_when_no_route() {
        let request = make_request();
        request.remove_header("Route").unwrap();
        assert_eq!(request.route_user().unwrap(), None);
    }

    // --- NAT fixup tests ---

    #[test]
    fn fix_nated_register_adds_received_and_rport() {
        let request = make_request();
        request.fix_nated_register().unwrap();
        let via = request.get_header("Via").unwrap().unwrap();
        assert!(via.contains("received=10.0.0.1"));
        assert!(via.contains("rport=5060"));
    }

    #[test]
    fn fix_nated_contact_rewrites_contact_uri() {
        let request = make_request();
        request
            .set_header("Contact", "<sip:alice@192.168.1.100:6000>")
            .unwrap();
        request.fix_nated_contact().unwrap();
        let contact = request.get_header("Contact").unwrap().unwrap();
        assert!(contact.contains("10.0.0.1"));
        assert!(contact.contains(":5060"));
    }

    // --- Transport control tests ---

    #[test]
    fn force_send_via_sets_overrides() {
        let mut request = make_request();
        request.force_send_via("tcp", "10.0.0.2:5060");
        assert_eq!(request.via_transport_override(), Some("tcp"));
        assert_eq!(request.via_target_override(), Some("10.0.0.2:5060"));
    }

    #[test]
    fn force_send_via_preserves_bracketed_ipv6_target() {
        // A bare bracketed v6 literal (no port) must round-trip verbatim so the
        // dispatcher's bracket-aware split renders a valid sent-by rather than
        // the truncated "[2001:db8:" a naive rsplit_once(':') would produce.
        let mut request = make_request();
        request.force_send_via("udp", "[2001:db8::1]");
        assert_eq!(request.via_target_override(), Some("[2001:db8::1]"));
    }

    // --- Utility tests ---

    #[test]
    fn generate_icid_returns_uuid() {
        let request = make_request();
        let icid = request.generate_icid();
        assert_eq!(icid.len(), 36); // UUID v4 format: 8-4-4-4-12
        assert!(icid.contains('-'));
    }

    #[test]
    fn source_ip_in_matching_cidr() {
        let request = make_request(); // source_ip = "10.0.0.1"
        assert!(request
            .source_ip_in(vec!["10.0.0.0/8".to_string()])
            .unwrap());
    }

    #[test]
    fn source_ip_in_non_matching_cidr() {
        let request = make_request(); // source_ip = "10.0.0.1"
        assert!(!request
            .source_ip_in(vec!["192.168.0.0/16".to_string()])
            .unwrap());
    }

    #[test]
    fn source_ip_in_multiple_cidrs() {
        let request = make_request();
        assert!(request
            .source_ip_in(vec!["192.168.0.0/16".to_string(), "10.0.0.0/8".to_string(),])
            .unwrap());
    }

    #[test]
    fn source_ip_in_empty_list() {
        let request = make_request();
        assert!(!request.source_ip_in(vec![]).unwrap());
    }

    // --- from_gateway (source-membership predicate) ---

    fn gateway_manager_with_group() -> Arc<crate::gateway::DispatcherManager> {
        use crate::gateway::{Algorithm, Destination, DispatcherGroup};
        use crate::transport::Transport;

        let manager = Arc::new(crate::gateway::DispatcherManager::new());
        manager.add_group(DispatcherGroup::new(
            "trunks".to_string(),
            Algorithm::Weighted,
            // make_request() has source_ip = "10.0.0.1".
            vec![Destination::new(
                "sip:gw1.example.com".to_string(),
                "10.0.0.1:5060".parse().unwrap(),
                Transport::Udp,
                1,
                1,
            )],
        ));
        manager
    }

    #[test]
    fn from_gateway_true_for_member_source() {
        let request = make_request(); // source_ip = "10.0.0.1"
        let manager = gateway_manager_with_group();
        assert!(request.from_gateway_impl("trunks", Some(&manager)));
    }

    #[test]
    fn from_gateway_false_for_non_member_source() {
        let message = Arc::new(Mutex::new(invite_request_message()));
        // RFC 5737 TEST-NET-1 — not a member of the group above.
        let request = PyRequest::new(message, "udp".to_string(), "192.0.2.7".to_string(), 5060);
        let manager = gateway_manager_with_group();
        assert!(!request.from_gateway_impl("trunks", Some(&manager)));
    }

    #[test]
    fn from_gateway_false_for_unknown_group() {
        let request = make_request();
        let manager = gateway_manager_with_group();
        assert!(!request.from_gateway_impl("nonexistent", Some(&manager)));
    }

    #[test]
    fn from_gateway_false_when_no_manager() {
        let request = make_request();
        assert!(!request.from_gateway_impl("trunks", None));
    }

    #[test]
    fn from_gateway_false_for_unparseable_source_ip() {
        let message = Arc::new(Mutex::new(invite_request_message()));
        let request = PyRequest::new(message, "udp".to_string(), "not-an-ip".to_string(), 5060);
        let manager = gateway_manager_with_group();
        assert!(!request.from_gateway_impl("trunks", Some(&manager)));
    }

    // --- R-URI setter tests ---

    /// Wire form of the rewritten Request-URI, i.e. what goes out on relay.
    fn request_line_uri(request: &PyRequest) -> String {
        let message_arc = request.message();
        let message = message_arc.lock().unwrap();
        match &message.start_line {
            StartLine::Request(request_line) => request_line.request_uri.to_string(),
            other => panic!("expected a request, got {other:?}"),
        }
    }

    #[test]
    fn set_ruri_is_callable_from_python_with_a_string() {
        // Scripts, the SDK mock and the number-routing cookbook all call
        // request.set_ruri(...) as a method. It only existed as the `ruri`
        // property setter, so the call raised AttributeError at runtime while
        // the mock passed. Drive the pyclass through the interpreter.
        Python::initialize();
        Python::attach(|py| {
            let object = Py::new(py, make_request()).expect("PyRequest into Python");
            object
                .bind(py)
                .call_method1("set_ruri", ("sip:newuser@newhost.com:5080",))
                .expect("set_ruri must be a method on Request");

            let request = object.borrow(py);
            let ruri = request.ruri().unwrap();
            assert_eq!(ruri.inner().user.as_deref(), Some("newuser"));
            assert_eq!(ruri.inner().host, "newhost.com");
            assert_eq!(ruri.inner().port, Some(5080));
        });
    }

    #[test]
    fn set_ruri_is_callable_from_python_with_a_sip_uri() {
        Python::initialize();
        Python::attach(|py| {
            let object = Py::new(py, make_request()).expect("PyRequest into Python");
            let replacement = Py::new(
                py,
                PySipUri::new(
                    SipUri::new("replacement.com".to_string()).with_user("carol".to_string()),
                ),
            )
            .expect("SipUri into Python");
            object
                .bind(py)
                .call_method1("set_ruri", (replacement,))
                .expect("set_ruri accepts a SipUri");

            let ruri = object.borrow(py).ruri().unwrap();
            assert_eq!(ruri.inner().user.as_deref(), Some("carol"));
            assert_eq!(ruri.inner().host, "replacement.com");
        });
    }

    #[test]
    fn set_ruri_carries_rfc4694_userinfo_parameters_onto_the_wire() {
        // The number-routing cookbook case: RFC 4694 puts npdi / rn in the
        // userinfo of a user=phone URI, so they have to reach the wire intact
        // and not be mistaken for URI parameters.
        Python::initialize();
        Python::attach(|py| {
            let object = Py::new(py, make_request()).expect("PyRequest into Python");
            let target = "sip:+15551234567;npdi;rn=+15559876543@carrier.example.net;user=phone";
            object
                .bind(py)
                .call_method1("set_ruri", (target,))
                .expect("RFC 4694 R-URI accepted");

            let request = object.borrow(py);
            let ruri = request.ruri().unwrap();
            // The bare number stays the user so ruri.user reads cleanly; the
            // RFC 4694 parameters ride alongside it.
            assert_eq!(ruri.inner().user.as_deref(), Some("+15551234567"));
            assert_eq!(
                ruri.inner().user_params(),
                &[
                    ("npdi".to_string(), None),
                    ("rn".to_string(), Some("+15559876543".to_string())),
                ]
            );
            assert_eq!(ruri.inner().host, "carrier.example.net");
            assert_eq!(request_line_uri(&request), target);
        });
    }

    #[test]
    fn set_ruri_rejects_an_unparseable_uri_and_leaves_the_ruri_alone() {
        Python::initialize();
        Python::attach(|py| {
            let object = Py::new(py, make_request()).expect("PyRequest into Python");
            let before = request_line_uri(&object.borrow(py));
            let error = object
                .bind(py)
                .call_method1("set_ruri", ("sip:",))
                .expect_err("an empty sip: URI must be refused");
            assert!(error.is_instance_of::<pyo3::exceptions::PyValueError>(py));
            assert_eq!(request_line_uri(&object.borrow(py)), before);
        });
    }

    #[test]
    fn ruri_property_assignment_still_rewrites_the_request_uri() {
        // `request.ruri = "..."` shipped before the method did; keep it.
        Python::initialize();
        Python::attach(|py| {
            let object = Py::new(py, make_request()).expect("PyRequest into Python");
            object
                .bind(py)
                .setattr("ruri", "sip:dave@elsewhere.example.com")
                .expect("ruri stays assignable");
            let ruri = object.borrow(py).ruri().unwrap();
            assert_eq!(ruri.inner().user.as_deref(), Some("dave"));
            assert_eq!(ruri.inner().host, "elsewhere.example.com");
        });
    }

    #[test]
    fn set_ruri_host_accepts_domains_and_ip_literals() {
        let request = make_request();
        for host in [
            "gw1.example.net",
            "192.0.2.10",
            "2001:db8::10",
            "[2001:db8::10]",
        ] {
            request.set_ruri_host(host).expect(host);
        }
        assert_eq!(request_line_uri(&request), "sip:bob@[2001:db8::10]");

        // Unbracketed input is stored the way the parser stores it.
        request.set_ruri_host("2001:db8::20").unwrap();
        assert_eq!(request.ruri().unwrap().inner().host, "[2001:db8::20]");
        assert_eq!(request_line_uri(&request), "sip:bob@[2001:db8::20]");
    }

    #[test]
    fn set_ruri_host_refuses_a_port_or_a_whole_uri() {
        let request = make_request();
        let before = request_line_uri(&request);
        for bad in [
            "",
            "gw1.example.net:5080",
            "192.0.2.10:5060",
            "sip:gw1.example.net",
            "bob@gw1.example.net",
            "gw1.example.net;transport=tcp",
            "[gw1.example.net]",
            "[2001:db8::10]:5060",
        ] {
            assert!(
                request.set_ruri_host(bad).is_err(),
                "{bad:?} must be refused"
            );
        }
        assert_eq!(request_line_uri(&request), before);
    }

    /// Run `code` with `request` bound, against a fresh INVITE to
    /// sip:bob@biloxi.com, and return the R-URI as it would go on the wire.
    fn ruri_after(code: &str) -> PyResult<String> {
        Python::initialize();
        Python::attach(|py| {
            let object = Py::new(py, make_request()).expect("PyRequest into Python");
            let locals = pyo3::types::PyDict::new(py);
            locals.set_item("request", object.bind(py))?;
            py.run(&std::ffi::CString::new(code).unwrap(), None, Some(&locals))?;
            let wire = request_line_uri(&object.borrow(py));
            Ok(wire)
        })
    }

    #[test]
    fn set_ruri_param_adds_replaces_and_writes_flags() {
        assert_eq!(
            ruri_after("request.set_ruri_param('user', 'phone')").unwrap(),
            "sip:bob@biloxi.com;user=phone"
        );
        assert_eq!(
            ruri_after(concat!(
                "request.set_ruri('sip:bob@biloxi.com;transport=udp;lr')\n",
                "request.set_ruri_param('Transport', 'tcp')\n",
                "request.set_ruri_param('ob')\n",
            ))
            .unwrap(),
            "sip:bob@biloxi.com;transport=tcp;lr;ob",
            "replaced in place, case-insensitively, and a flag appended",
        );
    }

    #[test]
    fn set_ruri_param_collapses_a_duplicated_name() {
        assert_eq!(
            ruri_after(concat!(
                "request.set_ruri('sip:bob@biloxi.com;x=1;y;X=2')\n",
                "request.set_ruri_param('x', '3')\n",
            ))
            .unwrap(),
            "sip:bob@biloxi.com;x=3;y"
        );
    }

    #[test]
    fn set_ruri_param_refuses_what_is_not_a_parameter() {
        for code in [
            "request.set_ruri_param('user', 'a;b')",
            "request.set_ruri_param('user', '')",
            "request.set_ruri_param('a b', 'x')",
            "request.set_ruri_param('', None)",
        ] {
            let error = ruri_after(code).expect_err(code);
            Python::attach(|py| {
                assert!(
                    error.is_instance_of::<pyo3::exceptions::PyValueError>(py),
                    "{code}"
                )
            });
        }
    }

    #[test]
    fn remove_ruri_param_reports_whether_it_removed() {
        assert_eq!(
            ruri_after(concat!(
                "request.set_ruri('sip:bob@biloxi.com;transport=tcp;lr')\n",
                "assert request.remove_ruri_param('TRANSPORT') is True\n",
                "assert request.remove_ruri_param('maddr') is False\n",
            ))
            .unwrap(),
            "sip:bob@biloxi.com;lr"
        );
    }

    #[test]
    fn rfc4694_parameters_are_readable_from_python() {
        assert_eq!(
            ruri_after(concat!(
                "request.set_ruri('sip:+15551234567;npdi;rn=+15559876543@carrier.example.net;user=phone')\n",
                "assert request.ruri.user == '+15551234567'\n",
                "assert request.ruri.user_params == {'npdi': '', 'rn': '+15559876543'}\n",
                "assert 'npdi' in request.ruri.user_params\n",
                "assert request.ruri.params == {'user': 'phone'}\n",
            ))
            .unwrap(),
            "sip:+15551234567;npdi;rn=+15559876543@carrier.example.net;user=phone"
        );
    }

    #[test]
    fn tel_phone_context_param_stays_consistent() {
        assert_eq!(
            ruri_after(concat!(
                "request.set_ruri('tel:1234;phone-context=example.com')\n",
                "request.set_ruri_param('phone-context', 'example.net')\n",
                "assert request.ruri.host == 'example.net'\n",
            ))
            .unwrap(),
            "tel:1234;phone-context=example.net"
        );
    }

    /// Parameter names are case-insensitive (RFC 3966 §3), so a tel: URI that
    /// spells `Phone-Context` still has its host, and an edit survives a reparse.
    #[test]
    fn a_mixed_case_phone_context_still_edits() {
        assert_eq!(
            ruri_after(concat!(
                "request.set_ruri('tel:8367;Phone-Context=example.com')\n",
                "request.set_ruri_param('isub', '123')\n",
                "assert request.ruri.host == 'example.com'\n",
            ))
            .unwrap(),
            "tel:8367;Phone-Context=example.com;isub=123"
        );
    }

    #[test]
    fn assigning_on_request_ruri_writes_the_request() {
        // It used to change a copy, so the relay went out unchanged and the
        // script got no error.
        assert_eq!(
            ruri_after(concat!(
                "request.ruri.user = '+15551234567'\n",
                "request.ruri.host = 'gw1.example.net'\n",
                "request.ruri.port = 5080\n",
            ))
            .unwrap(),
            "sip:+15551234567@gw1.example.net:5080"
        );
    }

    #[test]
    fn assigning_on_request_ruri_is_checked_like_set_ruri() {
        let error = ruri_after("request.ruri.host = 'gw1.example.net:5080'").unwrap_err();
        Python::attach(|py| assert!(error.is_instance_of::<pyo3::exceptions::PyValueError>(py)));
    }

    #[test]
    fn a_ruri_copy_can_be_edited_and_set_back() {
        assert_eq!(
            ruri_after(concat!(
                "uri = request.ruri\n",
                "uri.user = 'carol'\n",
                "request.set_ruri(uri)\n",
            ))
            .unwrap(),
            "sip:carol@biloxi.com"
        );
    }

    #[test]
    fn set_ruri_refuses_trailing_input() {
        for code in [
            "request.set_ruri('sip:bob@example.com garbage')",
            "request.set_ruri('sip:bob@example.com>')",
            "request.set_ruri('sip:bob@[example.com]')",
            "request.set_ruri('sip:bob@example.com;user=a b')",
        ] {
            let error = ruri_after(code).expect_err(code);
            Python::attach(|py| {
                assert!(
                    error.is_instance_of::<pyo3::exceptions::PyValueError>(py),
                    "{code}"
                )
            });
        }
    }

    #[test]
    fn set_ruri_takes_service_codes_and_service_urns() {
        assert_eq!(
            ruri_after("request.set_ruri_user('*21#')").unwrap(),
            "sip:*21#@biloxi.com"
        );
        assert_eq!(
            ruri_after("request.set_ruri('urn:service:sos')").unwrap(),
            "urn:service:sos"
        );
    }

    #[test]
    fn set_ruri_user_refuses_user_parameters_and_none_drops_them() {
        let error = ruri_after("request.set_ruri_user('123;npdi')").unwrap_err();
        Python::attach(|py| assert!(error.is_instance_of::<pyo3::exceptions::PyValueError>(py)));
        assert_eq!(
            ruri_after(concat!(
                "request.set_ruri('sip:+15551234567;npdi;rn=+15559876543@carrier.example.net')\n",
                "request.set_ruri_user(None)\n",
            ))
            .unwrap(),
            "sip:carrier.example.net"
        );
    }

    #[test]
    fn set_ruri_user_and_host_are_callable_from_python() {
        Python::initialize();
        Python::attach(|py| {
            let object = Py::new(py, make_request()).expect("PyRequest into Python");
            let bound = object.bind(py);
            bound
                .call_method1("set_ruri_user", ("+15551234567",))
                .expect("set_ruri_user is a method");
            bound
                .call_method1("set_ruri_host", ("gw1.example.net",))
                .expect("set_ruri_host is a method");
            let ruri = object.borrow(py).ruri().unwrap();
            assert_eq!(ruri.inner().user.as_deref(), Some("+15551234567"));
            assert_eq!(ruri.inner().host, "gw1.example.net");
        });
    }

    // --- contact_expires tests ---

    #[test]
    fn contact_expires_from_expires_header() {
        let message = SipMessageBuilder::new()
            .request(Method::Register, SipUri::new("example.com".to_string()))
            .via("SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-reg".to_string())
            .to("<sip:alice@example.com>".to_string())
            .from("<sip:alice@example.com>;tag=reg".to_string())
            .call_id("reg-call".to_string())
            .cseq("1 REGISTER".to_string())
            .header("Contact", "<sip:alice@10.0.0.1>".to_string())
            .header("Expires", "3600".to_string())
            .content_length(0)
            .build()
            .unwrap();
        let request = PyRequest::new(
            Arc::new(Mutex::new(message)),
            "udp".to_string(),
            "10.0.0.1".to_string(),
            5060,
        );
        assert_eq!(request.contact_expires().unwrap(), Some(3600));
    }

    #[test]
    fn contact_expires_zero_for_deregister() {
        let message = SipMessageBuilder::new()
            .request(Method::Register, SipUri::new("example.com".to_string()))
            .via("SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-dereg".to_string())
            .to("<sip:alice@example.com>".to_string())
            .from("<sip:alice@example.com>;tag=dereg".to_string())
            .call_id("dereg-call".to_string())
            .cseq("2 REGISTER".to_string())
            .header("Contact", "*".to_string())
            .header("Expires", "0".to_string())
            .content_length(0)
            .build()
            .unwrap();
        let request = PyRequest::new(
            Arc::new(Mutex::new(message)),
            "udp".to_string(),
            "10.0.0.1".to_string(),
            5060,
        );
        assert_eq!(request.contact_expires().unwrap(), Some(0));
    }

    #[test]
    fn contact_expires_none_when_absent() {
        let request = make_request(); // INVITE has no Expires
        assert_eq!(request.contact_expires().unwrap(), None);
    }

    // --- Reply-header replace/add semantics (regression) ---
    //
    // Single `set_reply_header("To", ";tag=…")` MUST end up as a single
    // To header in the response — RFC 3261 §7.3.1, §12.1.1.2 and
    // RFC 6665 §4.1.3. Two To headers (one untagged, one tagged) is
    // wire-format invalid and breaks strict parsers that key off the
    // first To value (e.g. subscribe_state dialog establishment).

    #[test]
    fn set_reply_header_records_replace_op() {
        let mut request = make_request();
        request.set_reply_header("To", "<sip:bob@biloxi.com>;tag=abc");
        let queued = request.take_reply_headers();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].0, ReplyHeaderOp::Replace);
        assert_eq!(queued[0].1, "To");
        assert_eq!(queued[0].2, "<sip:bob@biloxi.com>;tag=abc");
    }

    #[test]
    fn add_reply_header_records_add_op() {
        let mut request = make_request();
        request.add_reply_header("Service-Route", "<sip:orig@scscf:6060;lr>");
        request.add_reply_header("Service-Route", "<sip:term@scscf:6060;lr>");
        let queued = request.take_reply_headers();
        assert_eq!(queued.len(), 2);
        assert!(queued.iter().all(|(op, _, _)| *op == ReplyHeaderOp::Add));
        assert_eq!(queued[0].2, "<sip:orig@scscf:6060;lr>");
        assert_eq!(queued[1].2, "<sip:term@scscf:6060;lr>");
    }

    #[test]
    fn set_reply_to_tag_appends_tag_to_existing_to() {
        let mut request = make_request(); // To: "Bob <sip:bob@biloxi.com>"
        request.set_reply_to_tag("scscf-12345").unwrap();
        let queued = request.take_reply_headers();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].0, ReplyHeaderOp::Replace);
        assert_eq!(queued[0].1, "To");
        assert!(queued[0].2.contains(";tag=scscf-12345"));
        assert!(queued[0].2.contains("bob@biloxi.com"));
    }

    #[test]
    fn set_reply_to_tag_overwrites_existing_tag() {
        // Build a request whose To already carries a tag (mid-dialog UPDATE
        // / re-INVITE / re-SUBSCRIBE) — we should overwrite, not stack.
        let message = SipMessageBuilder::new()
            .request(Method::Subscribe, SipUri::new("biloxi.com".to_string()))
            .via("SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-resub".to_string())
            .to("<sip:bob@biloxi.com>;tag=stale-tag".to_string())
            .from("<sip:alice@atlanta.com>;tag=alice".to_string())
            .call_id("resub-call".to_string())
            .cseq("2 SUBSCRIBE".to_string())
            .content_length(0)
            .build()
            .unwrap();
        let mut request = PyRequest::new(
            Arc::new(Mutex::new(message)),
            "udp".to_string(),
            "10.0.0.1".to_string(),
            5060,
        );
        request.set_reply_to_tag("fresh-tag").unwrap();
        let queued = request.take_reply_headers();
        assert_eq!(queued.len(), 1);
        let value = &queued[0].2;
        assert!(
            value.contains(";tag=fresh-tag"),
            "expected fresh tag, got {value}"
        );
        assert!(
            !value.contains("stale-tag"),
            "stale tag must be overwritten, got {value}"
        );
    }

    #[test]
    fn set_reply_to_tag_idempotent_across_double_call() {
        let mut request = make_request();
        request.set_reply_to_tag("first").unwrap();
        request.set_reply_to_tag("second").unwrap();
        let queued = request.take_reply_headers();
        assert_eq!(queued.len(), 2);
        // Latest call wins — both ops are Replace, so build_response
        // applies them in order and the second clobbers the first.
        assert!(queued[1].2.contains(";tag=second"));
        assert!(!queued[1].2.contains(";tag=first"));
    }

    #[test]
    fn mixed_replace_and_add_preserve_order() {
        let mut request = make_request();
        request.set_reply_header("To", "<sip:bob@biloxi.com>;tag=t1");
        request.add_reply_header("Service-Route", "<sip:orig@scscf:6060;lr>");
        request.set_reply_header("Expires", "3600");
        let queued = request.take_reply_headers();
        assert_eq!(queued.len(), 3);
        assert_eq!(queued[0].0, ReplyHeaderOp::Replace);
        assert_eq!(queued[0].1, "To");
        assert_eq!(queued[1].0, ReplyHeaderOp::Add);
        assert_eq!(queued[1].1, "Service-Route");
        assert_eq!(queued[2].0, ReplyHeaderOp::Replace);
        assert_eq!(queued[2].1, "Expires");
    }
}
