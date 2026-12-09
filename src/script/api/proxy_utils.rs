//! Proxy namespace utility methods — rate limiting, sanity checking, ENUM lookup.
//!
//! These are injected onto the Python `proxy` namespace alongside the
//! decorator methods defined in `siphon_package.py`.

use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use dashmap::DashMap;
use pyo3::prelude::*;
use pyo3::types::PyDict;

use crate::dns::enum_query::{enum_query, EnumAnswer};
use crate::dns::enum_servers::{EnumServers, ServerList, DEFAULT_ATTEMPTS, DEFAULT_TIMEOUT};
use crate::dns::SipResolver;
use crate::sip::builder::SipMessageBuilder;
use crate::sip::headers::cseq::CSeq;
use crate::sip::headers::nameaddr::NameAddr;
use crate::sip::headers::route::RouteEntry;
use crate::sip::message::{Method, StartLine};
use crate::sip::parser::parse_uri_standalone;
use crate::sip::uri::SipUri;
use crate::transport::Transport;
use crate::uac::UacSender;
use std::net::SocketAddr;

use super::reply::PyReply;
use super::request::PyRequest;

/// Global UacSender — set once from main.rs after transport channels are ready.
static UAC_SENDER: OnceLock<Arc<UacSender>> = OnceLock::new();

// ---------------------------------------------------------------------------
// Deferred message queue — ensures NOTIFY is sent after the reply (RFC 3265)
// ---------------------------------------------------------------------------

use crate::sip::message::SipMessage;

/// A message waiting to be sent after the current reply is dispatched.
pub struct DeferredMessage {
    pub message: SipMessage,
    pub destination: std::net::SocketAddr,
    pub transport: Transport,
}

thread_local! {
    /// When a request handler is active, deferred messages are queued here
    /// and flushed by the dispatcher after the reply is sent.
    static DEFERRED_SENDS: std::cell::RefCell<Option<Vec<DeferredMessage>>> =
        const { std::cell::RefCell::new(None) };
}

/// Enable deferred sending mode for the current thread.
/// Call before invoking Python handlers.
pub fn enable_deferred_sends() {
    DEFERRED_SENDS.with(|cell| {
        *cell.borrow_mut() = Some(Vec::new());
    });
}

/// Drain and return all deferred messages, disabling deferred mode.
/// Call after the reply has been sent to wire.
pub fn drain_deferred_sends() -> Vec<DeferredMessage> {
    DEFERRED_SENDS.with(|cell| cell.borrow_mut().take().unwrap_or_default())
}

/// Enable deferred sending mode for the current thread, starting from
/// `carried` — messages an earlier part of the same request queued on the
/// thread it ran on before its handler suspended.
///
/// An async request handler resumes on whichever executor worker is free, and
/// this queue is per thread, so the dispatcher drains it when the handler
/// suspends ([`drain_deferred_sends`], which also switches deferral off there)
/// and hands it back here when the request continues.
pub fn resume_deferred_sends(carried: Vec<DeferredMessage>) {
    DEFERRED_SENDS.with(|cell| {
        *cell.borrow_mut() = Some(carried);
    });
}

/// Drain only the deferred messages addressed to `(destination, transport)`,
/// preserving their relative order and leaving every other queued message in
/// place for [`drain_deferred_sends`].
///
/// The caller sends these itself, ordered behind the reply going to that same
/// peer (RFC 6665 §4.1.2.3 — the initial NOTIFY follows the 2xx that accepted
/// the subscription).  Unlike [`drain_deferred_sends`] this does NOT disable
/// deferred mode: messages for other peers must still reach the flush at the
/// end of the request rather than being dropped.
pub fn drain_deferred_sends_for(
    destination: std::net::SocketAddr,
    transport: Transport,
) -> Vec<DeferredMessage> {
    DEFERRED_SENDS.with(|cell| {
        let mut guard = cell.borrow_mut();
        let Some(ref mut queue) = *guard else {
            return Vec::new();
        };
        let mut matched = Vec::new();
        let mut remaining = Vec::with_capacity(queue.len());
        for deferred in queue.drain(..) {
            if deferred.destination == destination && deferred.transport == transport {
                matched.push(deferred);
            } else {
                remaining.push(deferred);
            }
        }
        *queue = remaining;
        matched
    })
}

/// Try to queue a message for deferred sending.  Returns `true` if deferred
/// mode is active and the message was queued; `false` if no request handler
/// is active (caller should send immediately).
pub(crate) fn try_defer_send(
    message: SipMessage,
    destination: std::net::SocketAddr,
    transport: Transport,
) -> bool {
    DEFERRED_SENDS.with(|cell| {
        let mut guard = cell.borrow_mut();
        if let Some(ref mut queue) = *guard {
            queue.push(DeferredMessage {
                message,
                destination,
                transport,
            });
            true
        } else {
            false
        }
    })
}

/// Request-scoped hold for in-dialog messages that must follow the reply to
/// the request that created the dialog (RFC 6665 §4.1.2.3: the initial NOTIFY
/// follows the 2xx that accepted the subscription).
///
/// The thread-local queue above only sees sends made on the dispatcher thread
/// that ran the handler. An awaitable such as `SubscribeHandle.notify()` builds
/// and sends its message inside a future polled on a tokio worker, while an
/// `async def` handler itself runs on an asyncio driver thread, so that queue
/// is never active where the NOTIFY is sent and the NOTIFY overtook the staged
/// 200. The gate travels with the handle instead: open while the handler runs,
/// closed by the dispatcher once it has the script's decision, after which the
/// held messages ride behind the reply and later sends go straight out.
///
/// A gate is also findable by the Call-ID of the request it belongs to
/// ([`ReplyGate::register_dialog`], [`open_gate_for_dialog`]), for sends whose
/// API names the dialog but not the request (`presence.notify` takes a
/// subscription id): their future runs on a tokio worker, where neither the
/// thread-local queue nor the request object is in reach.
#[derive(Default)]
pub struct ReplyGate {
    held: Mutex<Option<Vec<DeferredMessage>>>,
    /// The Call-ID this gate is registered under in [`OPEN_GATES`], if any.
    dialog: Mutex<Option<String>>,
}

/// Open gates by the Call-ID of the request they hold sends behind. Weak, and
/// pruned on close and on drop, so an entry never outlives its gate.
static OPEN_GATES: OnceLock<dashmap::DashMap<String, std::sync::Weak<ReplyGate>>> = OnceLock::new();

fn open_gates() -> &'static dashmap::DashMap<String, std::sync::Weak<ReplyGate>> {
    OPEN_GATES.get_or_init(dashmap::DashMap::new)
}

/// The open gate of the request with this Call-ID, if its handlers are still
/// running.
pub(crate) fn open_gate_for_dialog(call_id: &str) -> Option<Arc<ReplyGate>> {
    open_gates().get(call_id).and_then(|entry| entry.upgrade())
}

/// Hold `message` behind the reply of the request on dialog `call_id` when
/// that request's handlers are still running; otherwise defer it on this
/// thread's queue if one is active, else hand it to `send`.
pub(crate) fn hold_or_send(
    call_id: &str,
    message: SipMessage,
    destination: std::net::SocketAddr,
    transport: Transport,
    send: impl FnOnce(SipMessage, std::net::SocketAddr, Transport),
) {
    let message = match open_gate_for_dialog(call_id) {
        Some(gate) => match gate.hold(message, destination, transport) {
            None => return,
            Some(message) => message,
        },
        None => message,
    };
    if !try_defer_send(message.clone(), destination, transport) {
        send(message, destination, transport);
    }
}

impl ReplyGate {
    /// An open gate, holding nothing yet.
    pub fn open() -> Arc<Self> {
        Arc::new(Self {
            held: Mutex::new(Some(Vec::new())),
            dialog: Mutex::new(None),
        })
    }

    /// Make this gate findable by the Call-ID of its request while it is open.
    pub(crate) fn register_dialog(self: &Arc<Self>, call_id: &str) {
        open_gates().insert(call_id.to_string(), Arc::downgrade(self));
        *self
            .dialog
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(call_id.to_string());
    }

    /// [`Self::register_dialog`] under the Call-ID of `message`, the request
    /// the gate belongs to.
    pub(crate) fn register_dialog_of(self: &Arc<Self>, message: &Mutex<SipMessage>) {
        let call_id = message
            .lock()
            .ok()
            .and_then(|message| message.headers.get("Call-ID").cloned());
        if let Some(call_id) = call_id {
            self.register_dialog(&call_id);
        }
    }

    /// Drop this gate's Call-ID registration, if it is still this gate's.
    fn unregister_dialog(&self) {
        let Some(call_id) = self
            .dialog
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        else {
            return;
        };
        let this: *const Self = self;
        open_gates().remove_if(&call_id, |_, registered| {
            registered.strong_count() == 0 || std::ptr::eq(registered.as_ptr(), this)
        });
    }

    /// Hold `message` until the reply has gone. Returns it back (`Some`) when
    /// the gate has already closed, so the caller sends it immediately.
    pub(crate) fn hold(
        &self,
        message: SipMessage,
        destination: std::net::SocketAddr,
        transport: Transport,
    ) -> Option<SipMessage> {
        let mut held = self
            .held
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match held.as_mut() {
            Some(queue) => {
                queue.push(DeferredMessage {
                    message,
                    destination,
                    transport,
                });
                None
            }
            None => Some(message),
        }
    }

    /// Close the gate and return what it held, in the order it was held.
    /// Idempotent: a second close returns nothing.
    pub fn close(&self) -> Vec<DeferredMessage> {
        self.unregister_dialog();
        self.held
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
            .unwrap_or_default()
    }
}

impl Drop for ReplyGate {
    fn drop(&mut self) {
        self.unregister_dialog();
    }
}

/// Global DNS resolver for send_request — set alongside the UAC sender.
static SEND_RESOLVER: OnceLock<Arc<SipResolver>> = OnceLock::new();

/// Wire the UacSender + DNS resolver so `proxy.send_request()` can originate
/// outbound SIP requests. Called once from main.rs.
pub fn set_uac_sender(sender: Arc<UacSender>, resolver: Arc<SipResolver>) {
    let _ = UAC_SENDER.set(sender);
    let _ = SEND_RESOLVER.set(resolver);
}

/// Get the global UAC sender (for use by other script API modules like presence).
pub(crate) fn uac_sender() -> Option<&'static Arc<UacSender>> {
    UAC_SENDER.get()
}

/// Get the global SIP resolver (for use by other script API modules like presence).
pub(crate) fn send_resolver() -> Option<&'static Arc<SipResolver>> {
    SEND_RESOLVER.get()
}

/// Rate limiter using a sliding window counter per source IP.
pub struct RateLimiter {
    /// Map of source IP → list of request timestamps.
    windows: DashMap<String, Vec<Instant>>,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self {
            windows: DashMap::new(),
        }
    }
}

impl RateLimiter {
    pub fn new() -> Self {
        Self::default()
    }
}

/// Proxy utility methods exposed to Python.
#[pyclass(name = "ProxyUtils")]
pub struct PyProxyUtils {
    rate_limiter: Arc<RateLimiter>,
    dns_resolver: Arc<SipResolver>,
    enum_servers: Arc<EnumServers>,
}

impl PyProxyUtils {
    pub fn new(dns_resolver: Arc<SipResolver>) -> Self {
        Self {
            rate_limiter: Arc::new(RateLimiter::new()),
            dns_resolver,
            enum_servers: Arc::new(EnumServers::default()),
        }
    }

    /// The ENUM server state `enum_query` keeps, with the hold-down of the
    /// `enum:` block.
    pub fn with_enum_servers(mut self, enum_servers: Arc<EnumServers>) -> Self {
        self.enum_servers = enum_servers;
        self
    }
}

/// The result of `proxy.enum_query`: what the query came to, every usable
/// URI in sequence, every record considered and why it was passed over, and
/// the server that answered.
#[pyclass(name = "EnumAnswer", frozen)]
pub struct PyEnumAnswer {
    answer: EnumAnswer,
}

#[pymethods]
impl PyEnumAnswer {
    /// `"ok"`, `"no_such_name"` (NXDOMAIN: the number has no entry),
    /// `"no_records"` (NODATA), `"no_usable_record"` (records, none usable
    /// for the service), `"server_failure"` (SERVFAIL, REFUSED, no server
    /// reachable) or `"timeout"`. The last two are failures of the ENUM
    /// service, worth a retry or an alarm; the middle three are answers.
    #[getter]
    fn outcome(&self) -> &'static str {
        self.answer.outcome.as_str()
    }

    /// Every usable URI, in ORDER / PREFERENCE sequence (RFC 6116 section
    /// 5.2), the URIs a followed non-terminal record leads to in its place.
    /// Try them in turn: the first is what `enum_lookup` would pick.
    #[getter]
    fn uris(&self) -> Vec<String> {
        self.answer.uris.clone()
    }

    /// Every record considered, in the same sequence, as dicts with
    /// `order`, `preference`, `flags`, `services`, `regexp`, `replacement`,
    /// `domain` (the name whose set held it) and `rejected` (`None`, or why it
    /// gave no URI).
    #[getter]
    fn records<'py>(&self, python: Python<'py>) -> PyResult<Vec<Bound<'py, PyDict>>> {
        self.answer
            .records
            .iter()
            .map(|record| {
                let dict = PyDict::new(python);
                dict.set_item("order", record.rule.order)?;
                dict.set_item("preference", record.rule.preference)?;
                dict.set_item("flags", &record.rule.flags)?;
                dict.set_item("services", &record.rule.services)?;
                dict.set_item("regexp", &record.rule.regexp)?;
                dict.set_item("replacement", &record.rule.replacement)?;
                dict.set_item("domain", &record.domain)?;
                dict.set_item("rejected", record.rejected.as_deref())?;
                Ok(dict)
            })
            .collect()
    }

    /// The server (`"ip:port"`) that answered, when `servers=` was given and
    /// one did; else `None`.
    #[getter]
    fn server(&self) -> Option<String> {
        self.answer.server.map(|server| server.to_string())
    }

    fn __repr__(&self) -> String {
        format!(
            "EnumAnswer(outcome={:?}, uris={:?})",
            self.answer.outcome.as_str(),
            self.answer.uris
        )
    }
}

/// An ENUM server as a script names it: `"ip"` (port 53), `"ip:port"` or
/// `"[v6]:port"`.
fn parse_enum_server(server: &str) -> Option<SocketAddr> {
    if let Ok(address) = server.parse::<SocketAddr>() {
        return Some(address);
    }
    let bare = server.trim_start_matches('[').trim_end_matches(']');
    bare.parse::<std::net::IpAddr>()
        .ok()
        .map(|ip| SocketAddr::new(ip, 53))
}

#[pymethods]
impl PyProxyUtils {
    /// Check if a request exceeds the rate limit for its source IP.
    ///
    /// Returns `True` if the request is within the limit (allowed),
    /// `False` if it exceeds the limit (should be blocked/dropped).
    fn rate_limit(&self, request: &PyRequest, window_secs: f64, max_requests: usize) -> bool {
        let source_ip = request.source_ip_str().to_string();
        let now = Instant::now();
        let window = std::time::Duration::from_secs_f64(window_secs);

        let mut entry = self.rate_limiter.windows.entry(source_ip).or_default();
        // Prune expired entries
        entry.retain(|timestamp| now.duration_since(*timestamp) < window);
        if entry.len() >= max_requests {
            return false;
        }
        entry.push(now);
        true
    }

    /// Perform basic RFC 3261 sanity checks on a request.
    ///
    /// Returns `True` if the request passes all checks, `False` otherwise.
    /// Checks: mandatory headers present, Max-Forwards > 0, CSeq method
    /// matches request method, Content-Length matches body length.
    fn sanity_check(&self, request: &PyRequest) -> PyResult<bool> {
        let message = request.message();
        let message = message.lock().map_err(|error| {
            pyo3::exceptions::PyRuntimeError::new_err(format!("lock poisoned: {error}"))
        })?;

        // Must be a request
        let request_line = match &message.start_line {
            StartLine::Request(request_line) => request_line,
            _ => return Ok(false),
        };

        // Mandatory headers
        for header_name in &["Via", "From", "To", "Call-ID", "CSeq"] {
            if !message.headers.has(header_name) {
                return Ok(false);
            }
        }

        // Max-Forwards > 0
        if let Some(max_forwards) = message.headers.max_forwards() {
            if max_forwards == 0 {
                return Ok(false);
            }
        }

        // CSeq method must match request method
        if let Some(raw_cseq) = message.headers.cseq() {
            if let Ok(cseq) = CSeq::parse(raw_cseq) {
                if cseq.method.as_str() != request_line.method.as_str() {
                    return Ok(false);
                }
            } else {
                return Ok(false); // Unparseable CSeq
            }
        }

        // Content-Length must match body length (if present)
        if let Some(content_length) = message.headers.content_length() {
            if content_length != message.body.len() {
                return Ok(false);
            }
        }

        Ok(true)
    }

    /// Look up a phone number via ENUM (DNS NAPTR) query.
    ///
    /// Converts a number like "+441632960083" to a DNS query against
    /// `3.8.0.0.6.9.2.3.6.1.4.4.e164.arpa.` and returns the URI the NAPTR
    /// records there yield for it (RFC 6116), or `None`.
    ///
    /// The records are taken by order, then preference. The first terminal
    /// (`u` flag) record that offers one of the Enumservices named in
    /// `service` and whose regular expression matches the number (written
    /// with its leading `+`) gives the result: its replacement, with
    /// back-references filled in. `service` is an
    /// `E2U+enumservice[+enumservice...]` field, compared without case.
    /// Non-terminal records are not followed.
    #[pyo3(signature = (number, suffix="e164.arpa.", service="E2U+sip"))]
    fn enum_lookup<'py>(
        &self,
        py: Python<'py>,
        number: String,
        suffix: &str,
        service: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let resolver = Arc::clone(&self.dns_resolver);
        let suffix = suffix.to_string();
        let service = service.to_string();

        crate::script::awaitable(py, async move {
            Ok(resolver.enum_lookup(&number, &suffix, &service).await)
        })
    }

    /// Run an ENUM query (RFC 6116) and report what it came to. Awaitable;
    /// resolves to an `EnumAnswer`.
    ///
    /// `enum_lookup` returns one URI or `None` and cannot tell "this number
    /// has no ENUM entry" from "the ENUM service did not answer". This does:
    /// `answer.outcome` is `"ok"`, `"no_such_name"` (NXDOMAIN),
    /// `"no_records"` (NODATA), `"no_usable_record"`, `"server_failure"`
    /// (SERVFAIL, REFUSED, no server reachable) or `"timeout"`, and
    /// `answer.uris` holds every usable URI in ORDER / PREFERENCE sequence, so
    /// the caller can move on to the next when one does not work (RFC 6116
    /// section 5.2, RFC 3402 section 3.3).
    ///
    /// A non-terminal record (empty Flags) names the next domain to ask in its
    /// Replacement (RFC 6116 sections 3.4.2 and 5.2.1); with
    /// `follow_non_terminal` (the default) that domain's records are walked in
    /// its place, up to five in a chain, a loop back to a name already asked
    /// ending the chain rather than the query.
    ///
    /// Args:
    ///     number: the E.164 number; characters other than digits are ignored.
    ///     suffix: the ENUM domain (default `"e164.arpa."`).
    ///     service: `E2U+enumservice[+enumservice...]`, e.g.
    ///         `"E2U+sip+pstn:tel"`; a record offering any of them qualifies.
    ///     servers: ENUM servers to ask instead of the node's resolver,
    ///         `"ip"` (port 53) or `"ip:port"`, in order. The first that
    ///         answers wins; one that times out or answers with an error is
    ///         held down for `enum.server_hold_down_secs` (default 30) and
    ///         asked only after the others (`siphon_enum_server_up`).
    ///     timeout_ms: per attempt at one server (default 2000); needs
    ///         `servers`.
    ///     attempts: per server (default 2); needs `servers`.
    ///     follow_non_terminal: follow non-terminal records (default True).
    ///
    /// Raises:
    ///     ValueError: the number holds no digit, `service` is not an E2U
    ///         field, a server does not parse, `servers` is empty, or
    ///         `timeout_ms` / `attempts` is given without `servers`.
    ///
    /// Example:
    ///
    /// ```text
    /// answer = await proxy.enum_query(
    ///     "+15550100106", service="E2U+sip+pstn:tel",
    ///     servers=["192.0.2.10:53", "192.0.2.20:53"], timeout_ms=500,
    /// )
    /// if answer.outcome in ("server_failure", "timeout"):
    ///     ...   # the ENUM service is down: retry or alarm
    /// for uri in answer.uris:
    ///     ...   # try in turn
    /// ```
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (
        number,
        suffix="e164.arpa.",
        service="E2U+sip",
        servers=None,
        timeout_ms=None,
        attempts=None,
        follow_non_terminal=true,
    ))]
    fn enum_query<'py>(
        &self,
        py: Python<'py>,
        number: String,
        suffix: &str,
        service: &str,
        servers: Option<Vec<String>>,
        timeout_ms: Option<u64>,
        attempts: Option<usize>,
        follow_non_terminal: bool,
    ) -> PyResult<Bound<'py, PyAny>> {
        let value_error = |message: String| pyo3::exceptions::PyValueError::new_err(message);
        let servers = match servers {
            Some(servers) => {
                if servers.is_empty() {
                    return Err(value_error(
                        "proxy.enum_query: servers is empty; pass None for the node's resolver"
                            .to_string(),
                    ));
                }
                let mut parsed = Vec::with_capacity(servers.len());
                for server in &servers {
                    parsed.push(parse_enum_server(server).ok_or_else(|| {
                        value_error(format!(
                            "proxy.enum_query: server {server:?} is not \"ip\" or \"ip:port\""
                        ))
                    })?);
                }
                Some(parsed)
            }
            None if timeout_ms.is_some() || attempts.is_some() => {
                return Err(value_error(
                    "proxy.enum_query: timeout_ms and attempts bound the servers= list; the node's resolver keeps its own"
                        .to_string(),
                ))
            }
            None => None,
        };
        if attempts == Some(0) || timeout_ms == Some(0) {
            return Err(value_error(
                "proxy.enum_query: timeout_ms and attempts must be above 0".to_string(),
            ));
        }
        // Refuse a bad number or service now, not from inside the awaitable.
        if crate::dns::enum_naptr::application_unique_string(&number).is_none() {
            return Err(value_error(format!(
                "proxy.enum_query: number {number:?} holds no digit"
            )));
        }
        if crate::dns::enum_naptr::requested_enumservices(service).is_none() {
            return Err(value_error(format!(
                "proxy.enum_query: service {service:?} is not an E2U service field"
            )));
        }

        let resolver = Arc::clone(&self.dns_resolver);
        let enum_servers = Arc::clone(&self.enum_servers);
        let suffix = suffix.to_string();
        let service = service.to_string();
        let timeout = timeout_ms.map_or(DEFAULT_TIMEOUT, std::time::Duration::from_millis);
        let attempts = attempts.unwrap_or(DEFAULT_ATTEMPTS);
        crate::script::awaitable(py, async move {
            let result = match &servers {
                Some(list) => {
                    let source = ServerList {
                        servers: &enum_servers,
                        list,
                        timeout,
                        attempts,
                    };
                    enum_query(&source, &number, &suffix, &service, follow_non_terminal).await
                }
                None => {
                    enum_query(&*resolver, &number, &suffix, &service, follow_non_terminal).await
                }
            };
            match result {
                Ok(answer) => {
                    crate::metrics::enum_servers::record_query(answer.outcome);
                    Ok(PyEnumAnswer { answer })
                }
                Err(error) => Err(pyo3::exceptions::PyValueError::new_err(format!(
                    "proxy.enum_query: {error}"
                ))),
            }
        })
    }

    /// End a session this proxy Record-Routed, by its Call-ID.
    ///
    /// Callable from any context: a Diameter handler (`Rx:ASR`),
    /// `@sbi.on_terminate`, a media timeout, a timer. Awaitable; resolves to `True` once the session's
    /// release is on the wire, `False` when the Call-ID names no session this
    /// proxy keeps (unknown, already ended, never Record-Routed). Nothing goes
    /// on the wire for `False`, and it never raises for an unknown Call-ID.
    ///
    /// Needs `dialog.proxy_release: true` in `siphon.yaml`, which keeps the
    /// dialog state of every INVITE the script Record-Routes.
    ///
    /// * **Confirmed dialog** (TS 24.229 §5.2.8.1.2): a BYE toward each end in
    ///   `toward`, built from the stored dialog: the Request-URI from that
    ///   end's Contact, the dialog's From, To and Call-ID, the CSeq one above
    ///   the last one seen in that direction, the stored route set toward that
    ///   end, and `reason` as the `Reason` header (RFC 3326). Toward a UE on an
    ///   IPsec SA the BYE leaves from the SA's P-CSCF port over the SA's
    ///   transport, as a relayed in-dialog request does (TS 33.203 §7.4).
    /// * **Session still being established** (§5.2.8.1.1): every pending branch
    ///   is CANCELled (with `reason`) and the caller is answered `status`;
    ///   `@proxy.on_cancel` runs once, as for the caller's own CANCEL.
    ///
    /// The Rf ACR-STOP and the CDR are closed as for a relayed BYE. Media and
    /// QoS sessions belong to the script in proxy mode and are its to end
    /// (`rtpengine.delete`, `diameter.rx_str`), as in its BYE handler. Until
    /// the BYEs are answered, any other request on the released dialog is
    /// answered `481` (§5.2.8.1.3).
    ///
    /// A spiral (one proxy on both access legs of one Call-ID, the on-net
    /// case) is released from its first leg: the BYE toward the callee follows
    /// that leg's route set back through siphon onto the second leg.
    ///
    /// Args:
    ///     call_id: the session's Call-ID.
    ///     reason: a `Reason` header value, e.g.
    ///         `'SIP;cause=503;text="Bearer released"'`. None sends none.
    ///     toward: `"both"` (default), `"caller"` or `"callee"`: which ends of
    ///         a confirmed dialog get a BYE. TS 24.229 §5.2.8.1.2 has a P-CSCF
    ///         that lost the bearer of the user it serves send it toward the
    ///         other user only.
    ///     status: the final response the caller gets when the session is
    ///         still being established, 300-699. Default 487.
    ///
    /// Raises:
    ///     ValueError: `toward` is not one of the three, or `status` is not a
    ///         final non-2xx status.
    ///
    /// Example:
    ///
    /// ```text
    /// @diameter.on_request("Rx:ASR")
    /// async def on_abort(request):
    ///     call_id = sessions.pop(request.session_id, None)
    ///     if call_id:
    ///         await proxy.release(call_id, reason='SIP;cause=503;text="Bearer released"')
    ///     return request.answer(2001)
    /// ```
    #[pyo3(signature = (call_id, reason=None, toward="both", status=487))]
    fn release<'py>(
        &self,
        py: Python<'py>,
        call_id: String,
        reason: Option<String>,
        toward: &str,
        status: u16,
    ) -> PyResult<Bound<'py, PyAny>> {
        let toward = match toward.to_ascii_lowercase().as_str() {
            "both" => crate::proxy::dialog_state::Toward::Both,
            "caller" => crate::proxy::dialog_state::Toward::Caller,
            "callee" => crate::proxy::dialog_state::Toward::Callee,
            other => {
                return Err(pyo3::exceptions::PyValueError::new_err(format!(
                "proxy.release: toward must be \"both\", \"caller\" or \"callee\", not {other:?}"
            )))
            }
        };
        if !(300..=699).contains(&status) {
            return Err(pyo3::exceptions::PyValueError::new_err(format!(
                "proxy.release: status must be a final non-2xx status (300-699), not {status}"
            )));
        }
        crate::script::awaitable(py, async move {
            // The release sends on the dispatcher's blocking paths (the TCP
            // pool), so it runs off the async worker.
            match tokio::task::spawn_blocking(move || {
                crate::dispatcher::proxy_release_call(&call_id, reason.as_deref(), toward, status)
            })
            .await
            {
                Ok(released) => Ok(released),
                Err(error) => {
                    tracing::error!(%error, "proxy.release: the release task failed");
                    Err(pyo3::exceptions::PyRuntimeError::new_err(format!(
                        "proxy.release failed: {error}"
                    )))
                }
            }
        })
    }

    /// Originate an outbound SIP request.
    ///
    /// Always returns a Python awaitable — scripts must ``await`` it.
    /// Fire-and-forget by default; pass ``wait_for_response=True`` to wait
    /// for the peer's response (or ``timeout_ms`` elapses).
    ///
    /// Args:
    ///     method: SIP method name (e.g. "NOTIFY", "OPTIONS", "MESSAGE").
    ///     ruri: Request-URI string (e.g. "sip:alice@10.0.0.1:5060").
    ///     headers: Optional dict of header name → value to add.
    ///     body: Optional body — ``str`` or ``bytes``.
    ///     next_hop: Optional next-hop URI (e.g. Path from registrar).  The
    ///               R-URI stays in the Request-Line; the message is routed
    ///               to next_hop.  Outranks a `Route` header for next-hop
    ///               selection (see "Pre-loaded route set" below).
    ///     wait_for_response: When ``True``, the awaitable resolves to a
    ///               :class:`Reply` once the peer responds (or ``None`` after
    ///               ``timeout_ms``).  When ``False`` (default), the
    ///               awaitable resolves to ``None`` as soon as the request
    ///               is on the wire.  Either way the UAC registers a pending
    ///               entry so the dispatcher silently consumes the matching
    ///               response (no "unknown branch" log noise on every reply).
    ///     timeout_ms: Response timeout in milliseconds (default 2000).
    ///               Ignored when ``wait_for_response=False``.
    ///
    /// Returns:
    ///     A Python awaitable. ``await`` it to get ``None`` (fire-and-forget
    ///     or timeout) or a :class:`Reply` (when ``wait_for_response=True``
    ///     and the peer responded in time).
    ///
    /// Pre-loaded route set: when `next_hop` is omitted but `headers` carries a
    /// `Route` (a pre-loaded route set), the request is sent to the URI of the
    /// first `Route` entry (its `;lr` loose-route target) per RFC 3261 §8.1.2 /
    /// §16.4 — the R-URI stays in the Request-Line and the `Route` rides along.
    /// Only when neither is present is the R-URI itself resolved (RFC 3263).
    /// `route=` is the same route set as a list, each entry one Route header
    /// in order; it cannot be combined with a `Route` in `headers`.
    ///
    /// `flow=` sends the request over a flow, with no DNS. A
    /// ``registration.flow(impu)`` is the UE's own security association to
    /// the P-CSCF: the request leaves from the UE's protected client port to
    /// the P-CSCF's protected server port, its Via names the UE's protected
    /// server port, and the route set goes on the wire as Route headers
    /// (TS 24.229 §5.1.2A.1.1, TS 33.203 §7.1). A callee's flow
    /// (``contact.flow``) is used when there is no route set, and yields to
    /// one, which is then its Path (RFC 3327 §5.3), as in ``call.dial``.
    /// ``flow`` and ``next_hop`` together raise ``ValueError``.
    ///
    /// Example (Python script):
    ///
    /// ```text
    /// # Fire-and-forget -- still must be awaited.
    /// await proxy.send_request("MESSAGE", "sip:alice@10.0.0.1", body=text)
    ///
    /// # Wait for the response.
    /// reply = await proxy.send_request(
    ///     "OPTIONS", target_uri,
    ///     wait_for_response=True, timeout_ms=5000,
    /// )
    /// ```
    #[pyo3(signature = (method, ruri, headers=None, body=None, next_hop=None, wait_for_response=false, timeout_ms=2000, flow=None, route=Vec::new()))]
    #[allow(clippy::too_many_arguments)]
    fn send_request<'py>(
        &self,
        python: Python<'py>,
        method: &str,
        ruri: &str,
        headers: Option<&Bound<'_, PyDict>>,
        body: Option<&Bound<'_, PyAny>>,
        next_hop: Option<&str>,
        wait_for_response: bool,
        timeout_ms: u64,
        flow: Option<super::registrar::PyFlow>,
        route: Vec<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let uac_sender = UAC_SENDER.get().ok_or_else(|| {
            pyo3::exceptions::PyRuntimeError::new_err(
                "proxy.send_request() unavailable: UAC sender not initialized",
            )
        })?;
        let resolver = SEND_RESOLVER.get().ok_or_else(|| {
            pyo3::exceptions::PyRuntimeError::new_err(
                "proxy.send_request() unavailable: DNS resolver not initialized",
            )
        })?;

        // Parse the request URI (used in the Request-Line)
        let uri = parse_uri_standalone(ruri).map_err(|error| {
            pyo3::exceptions::PyValueError::new_err(format!(
                "invalid request URI '{ruri}': {error}"
            ))
        })?;

        // Resolve the transport destination per RFC 3261 §8.1.2 (a UAC's
        // next-hop rules):
        //   1. An explicit `next_hop` override wins (local policy — e.g. a
        //      Path learned from the registrar). The R-URI stays in the
        //      Request-Line but the message is sent to next_hop.
        //   2. Otherwise, if the script pre-loaded a route set (a `Route`
        //      header), the destination is the URI of the *first* Route entry
        //      (its `;lr` loose-route target). The R-URI stays in the
        //      Request-Line and the Route header(s) ride along untouched —
        //      RFC 3261 §16.4 / §12.2.1.1. This is what lets a script steer a
        //      UAC-originated request straight to a known next hop (e.g. an
        //      AS addressing a served IMPU with the serving S-CSCF pre-loaded)
        //      instead of resolving the R-URI's home domain and taking the
        //      long way round.
        //   3. Otherwise, resolve the R-URI (RFC 3263).
        if flow.is_some() && next_hop.is_some() {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "proxy.send_request: pass flow= or next_hop=, not both",
            ));
        }
        let headers_route = route_next_hop(headers);
        let route = super::uac_flow::route_set_argument(
            &route,
            headers_route.is_some().then_some("a Route in headers="),
            "proxy.send_request",
        )?;
        let mut inputs = SendRequestInputs::extract(method, headers, body)?;
        // The route set first, in order, ahead of the script's other headers.
        inputs.other_headers.splice(
            0..0,
            route
                .iter()
                .map(|entry| ("Route".to_string(), entry.clone())),
        );
        let timeout = std::time::Duration::from_millis(timeout_ms);
        let uac = Arc::clone(uac_sender);

        // Over a flow: no resolve, and the response is awaited the same way.
        let route_set_is_empty = route.is_empty() && headers_route.is_none();
        if let Some(flow) =
            super::flow_kind::flow_under_route_set(flow.as_ref(), route_set_is_empty)
        {
            let egress = super::uac_flow::FlowEgress::of(flow, &uac)?;
            let (message, branch) = inputs
                .build(uri, egress.transport, &egress.sent_by)
                .map_err(pyo3::exceptions::PyRuntimeError::new_err)?;
            return crate::script::awaitable(python, async move {
                let receiver = egress.send(&uac, message).await;
                await_send_request_reply(uac, receiver, branch, wait_for_response, timeout).await
            });
        }

        let resolve_uri = match (next_hop, route.first()) {
            (None, Some(first)) => parse_first_route_uri(first).ok_or_else(|| {
                pyo3::exceptions::PyValueError::new_err(format!("invalid route entry '{first}'"))
            })?,
            _ => resolve_send_target(&uri, next_hop, headers)?,
        };

        let transport_hint = resolve_uri
            .get_param("transport")
            .map(|s: &str| s.to_string());
        let resolver_clone = Arc::clone(resolver);
        let host = resolve_uri.host.clone();
        let port = resolve_uri.port;
        let scheme = resolve_uri.scheme.clone();
        let resolve_target = resolve_uri.to_string();

        // Everything the message needs from Python was read above, because a
        // `Bound` cannot cross into a future. The build itself waits until
        // after the resolve: the Via sent-by depends on the transport the
        // resolve picks.

        // The resolve used to run before the coroutine was handed back, so a
        // script that never awaited still got the message out. That cost a
        // blocked calling thread, which for an `async def` handler is the
        // asyncio driver every coroutine on that loop shares.
        //
        // It lives in the coroutine now, and the no-`await` affordance goes
        // with it: this API is awaited, full stop. Ordering comes for free from
        // that — `await` *is* sequencing, so two sends a script issues in order
        // still leave in order, with no queue and no special case.
        crate::script::awaitable(python, async move {
            let destination = resolver_clone
                .resolve(&host, port, scheme.as_str(), transport_hint.as_deref())
                .await;
            let Some(target) = destination.into_iter().next() else {
                return Err(pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "cannot resolve destination for '{resolve_target}'"
                )));
            };

            let transport = match target.transport.as_deref().or(transport_hint.as_deref()) {
                Some(hint) => match hint.to_lowercase().as_str() {
                    "tcp" => Transport::Tcp,
                    "tls" => Transport::Tls,
                    "ws" => Transport::WebSocket,
                    "wss" => Transport::WebSocketSecure,
                    "sctp" => Transport::Sctp,
                    _ => Transport::Udp,
                },
                None => {
                    if scheme == "sips" {
                        Transport::Tls
                    } else {
                        Transport::Udp
                    }
                }
            };

            // Via sent-by = our advertised host (FQDN-aware) + advertised port, so
            // the peer's response comes back to us rather than the resolved
            // destination.
            // ... of the listener whose connection carries it, when known.
            let (local_host, local_port) = uac.sent_by_for(
                transport,
                Some(target.address),
                crate::transport::ConnectionId::default(),
            );
            let local_sent_by = format!("{local_host}:{local_port}");
            let (message, branch) = inputs
                .build(uri, transport, &local_sent_by)
                .map_err(pyo3::exceptions::PyRuntimeError::new_err)?;

            // Always register a pending entry. For fire-and-forget the entry
            // exists only so the dispatcher's `UacSender::match_response`
            // silently consumes the matching response — without it, every
            // legitimate response logs "response for unknown branch (not ours)".
            // A request over the MTU built for UDP leaves over TCP when the
            // next hop takes it (RFC 3261 §18.1.1, `ResolvedEgress`).
            let receiver = super::uac_resolved::ResolvedEgress::resolved(
                &resolve_target,
                target.address,
                transport,
            )
            .send(&uac, &resolver_clone, message)
            .await;
            await_send_request_reply(uac, receiver, branch, wait_for_response, timeout).await
        })
    }

    /// Return approximate RSS memory usage as a percentage (0-100).
    ///
    /// Reads `/proc/self/status` on Linux. Returns 0 on non-Linux platforms.
    fn memory_used_pct(&self) -> u32 {
        #[cfg(target_os = "linux")]
        {
            memory_pct_linux()
        }
        #[cfg(not(target_os = "linux"))]
        {
            0
        }
    }
}

/// What a `proxy.send_request()` awaitable resolves to once its request is on
/// the wire: `None` straight away for fire-and-forget, else the response, or
/// `None` after `timeout`.
async fn await_send_request_reply(
    uac: Arc<UacSender>,
    receiver: tokio::sync::oneshot::Receiver<crate::uac::UacResult>,
    branch: String,
    wait_for_response: bool,
    timeout: std::time::Duration,
) -> PyResult<Option<Py<PyReply>>> {
    if !wait_for_response {
        // Clean up the pending entry after RFC 3261 §17.1.2.2 Timer F
        // (32 s = 64 × T1) — no peer can sensibly respond after that,
        // and the slot must self-evict. On a matched response the
        // receiver fires first and `match_response` has already removed
        // it.
        tokio::spawn(async move {
            if tokio::time::timeout(std::time::Duration::from_secs(32), receiver)
                .await
                .is_err()
            {
                uac.expire_branch(&branch);
            }
        });
        return Ok(None);
    }

    match tokio::time::timeout(timeout, receiver).await {
        Ok(Ok(crate::uac::UacResult::Response(message))) => Python::attach(|py| {
            let py_reply = PyReply::new(Arc::new(std::sync::Mutex::new(*message)));
            Py::new(py, py_reply).map(Some)
        }),
        // Timeout, channel closed, or explicit UacResult::Timeout
        _ => Ok(None),
    }
}

/// Decide which URI the outbound request's next hop resolves to, per
/// RFC 3261 §8.1.2 (a UAC's next-hop selection):
///
///   1. An explicit `next_hop` override wins (local policy).
///   2. Else the URI of the first `Route` header entry, when the script
///      pre-loaded a route set (loose routing — §16.4 / §12.2.1.1).
///   3. Else the Request-URI.
///
/// In every case the Request-URI stays in the Request-Line; only the
/// *destination* (the address RFC 3263 resolution runs against) changes.
fn resolve_send_target(
    ruri: &SipUri,
    next_hop: Option<&str>,
    headers: Option<&Bound<'_, PyDict>>,
) -> PyResult<SipUri> {
    if let Some(hop) = next_hop {
        return parse_uri_standalone(hop).map_err(|error| {
            pyo3::exceptions::PyValueError::new_err(format!(
                "invalid next_hop URI '{hop}': {error}"
            ))
        });
    }
    if let Some(route_uri) = route_next_hop(headers) {
        return Ok(route_uri);
    }
    Ok(ruri.clone())
}

/// Extract the next-hop URI from a script-supplied `Route` header.
///
/// Scans the outgoing `headers` dict for a `Route` (case-insensitive) and
/// returns the URI of its first entry — the loose-route target the request
/// should be sent to (RFC 3261 §8.1.2).  Returns `None` when no `Route`
/// header is present (or its value can't be parsed), so the caller falls
/// back to resolving the Request-URI.  Non-string keys/values are skipped
/// here; `build_send_request_message` surfaces the canonical type error.
fn route_next_hop(headers: Option<&Bound<'_, PyDict>>) -> Option<SipUri> {
    let header_dict = headers?;
    for (key, value) in header_dict.iter() {
        let Ok(name) = key.extract::<String>() else {
            continue;
        };
        if !name.eq_ignore_ascii_case("Route") {
            continue;
        }
        let Ok(raw) = value.extract::<String>() else {
            continue;
        };
        return parse_first_route_uri(&raw);
    }
    None
}

/// Parse the URI of the first entry of a `Route` header value.
///
/// Handles a comma-separated route set (`<sip:a;lr>, <sip:b;lr>` → the `a`
/// URI) via the angle-bracket-aware [`RouteEntry`] parser, with a lenient
/// fallback for a bare addr-spec that omits the angle brackets.
fn parse_first_route_uri(raw: &str) -> Option<SipUri> {
    if let Ok(mut entries) = RouteEntry::parse_multi(raw) {
        if !entries.is_empty() {
            return Some(entries.remove(0).uri);
        }
    }
    // Lenient fallback: a bare addr-spec (`sip:host;lr`) without angle
    // brackets — strip an opening `<` up to `>` if present, then take the
    // first comma-separated chunk.
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix('<')
        .and_then(|rest| rest.split('>').next())
        .unwrap_or(trimmed);
    let first = inner.split(',').next().unwrap_or(inner).trim();
    parse_uri_standalone(first).ok()
}

/// Guarantee a `tag` parameter on a script-supplied `From` header value.
///
/// RFC 3261 §8.1.1.3 makes the From tag mandatory on every request.  A script
/// that hands `proxy.send_request()` a `From: <sip:a@b>` (bare user-part on
/// purpose, e.g. so an S-CSCF impu-alias lookup hits) should not have to
/// hand-roll the tag — `send_request` already owns the other mandatory
/// single-value headers (Call-ID, CSeq, Via, Max-Forwards), so it owns this
/// too.
///
/// - Already tagged → returned verbatim (some flows pin the tag for
///   correlation; RFC 3261 §8.1.1.3 wants it stable across a dialog's
///   requests, so never rewrite one the script chose).
/// - Untagged → append `;tag=<uuid>` to the raw value (header params are
///   unordered per §7.3.1, so appending is byte-preserving for everything the
///   script wrote).
/// - Unparseable → lenient scan for an existing `tag=` header param before
///   appending, so a malformed-but-tagged value is not double-tagged.
fn ensure_from_tag(raw: &str) -> String {
    let has_tag = match NameAddr::parse(raw) {
        Ok(name_addr) => name_addr.tag.is_some(),
        // Parse failed (e.g. a malformed URI) — fall back to scanning the
        // header-parameter portion (after the closing '>' of the addr-spec,
        // if any) so a `tag=` *inside* the angle brackets can't false-match.
        Err(_) => {
            let params = match raw.rfind('>') {
                Some(pos) => &raw[pos + 1..],
                None => raw,
            };
            params
                .split(';')
                .any(|param| param.trim().to_ascii_lowercase().starts_with("tag="))
        }
    };
    if has_tag {
        raw.to_string()
    } else {
        format!("{raw};tag={}", uuid::Uuid::new_v4())
    }
}

/// Build the SIP message originated by `proxy.send_request()`.
///
/// Returns the built message paired with its top-Via branch — the caller
/// needs the branch to register / expire the matching pending UAC entry.
///
/// Pulled out as a free function so it can be unit-tested without a UAC
/// sender / DNS resolver — the bug that motivated the extraction was the
/// body argument silently dropping on REGISTER 3PR (TS 24.229 §5.4.1.7).
/// Everything `send_request` needs from Python, as owned Rust values.
///
/// Split from the build because a `Bound<PyDict>` cannot cross into a future
/// and the build has to happen after the DNS resolve — the Via sent-by depends
/// on the transport the resolve chooses. Extracted on the calling thread,
/// built on tokio.
struct SendRequestInputs {
    sip_method: Method,
    user_call_id: Option<String>,
    user_cseq: Option<String>,
    user_max_forwards: Option<String>,
    user_via: Option<String>,
    user_from: Option<String>,
    other_headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
}

impl SendRequestInputs {
    fn extract(
        method: &str,
        headers: Option<&Bound<'_, PyDict>>,
        body: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Self> {
        let sip_method = Method::from_str(method);

        // Pre-extract user headers so that single-value auto-set headers
        // (Call-ID, CSeq, Max-Forwards, Via — RFC 3261 §7.3.1) get *replaced*
        // when the script supplies them, not duplicated.  Without this split,
        // builder.header() appends every user value on top of our auto-set
        // one and the resulting message has two Call-IDs / CSeqs / etc.;
        // strict UAS implementations pick the first (auto-generated) header
        // and discard the script-intended value.  Same root cause as the
        // set_reply_header dual-To bug fixed in b1b2d55.
        let mut user_call_id: Option<String> = None;
        let mut user_cseq: Option<String> = None;
        let mut user_max_forwards: Option<String> = None;
        let mut user_via: Option<String> = None;
        let mut user_from: Option<String> = None;
        let mut other_headers: Vec<(String, String)> = Vec::new();

        if let Some(header_dict) = headers {
            for (key, value) in header_dict.iter() {
                let name: String = key.extract().map_err(|error| {
                    pyo3::exceptions::PyTypeError::new_err(format!(
                        "header name must be str: {error}"
                    ))
                })?;
                let val: String = value.extract().map_err(|error| {
                    pyo3::exceptions::PyTypeError::new_err(format!(
                        "header value must be str: {error}"
                    ))
                })?;
                // Case-insensitive match — RFC 3261 §7.3 makes header names
                // case-insensitive, and Call-ID has the compact form "i".
                if name.eq_ignore_ascii_case("Call-ID") || name.eq_ignore_ascii_case("i") {
                    user_call_id = Some(val);
                } else if name.eq_ignore_ascii_case("CSeq") {
                    user_cseq = Some(val);
                } else if name.eq_ignore_ascii_case("Max-Forwards") {
                    user_max_forwards = Some(val);
                } else if name.eq_ignore_ascii_case("Via") || name.eq_ignore_ascii_case("v") {
                    user_via = Some(val);
                } else if name.eq_ignore_ascii_case("From") || name.eq_ignore_ascii_case("f") {
                    // From is single-value (RFC 3261 §7.3.1) and its `tag` is
                    // mandatory on every request (§8.1.1.3).  Pull it out here
                    // so we can guarantee the tag below — leaving it in
                    // other_headers would both risk a duplicate From and skip
                    // the tag fixup entirely.
                    user_from = Some(val);
                } else {
                    other_headers.push((name, val));
                }
            }
        }

        let body = match body {
            Some(body_obj) => Some(super::request::extract_body_bytes(body_obj)?),
            None => None,
        };

        Ok(Self {
            sip_method,
            user_call_id,
            user_cseq,
            user_max_forwards,
            user_via,
            user_from,
            other_headers,
            body,
        })
    }

    /// Build the message once the resolve has chosen a transport.
    fn build(
        self,
        uri: SipUri,
        transport: Transport,
        local_sent_by: &str,
    ) -> Result<(SipMessage, String), String> {
        let Self {
            sip_method,
            user_call_id,
            user_cseq,
            user_max_forwards,
            user_via,
            user_from,
            other_headers,
            body,
        } = self;

        // Branch returned to the caller so it can register / expire the
        // pending UAC entry.  When the script supplies its own Via, prefer
        // the branch parsed from that value so response correlation still
        // works — falling back to a fresh UAC-shaped branch if the parse
        // fails or the supplied Via has no branch param.
        let auto_branch = format!("z9hG4bK-uac-py-{}", uuid::Uuid::new_v4());
        let via_value = match user_via {
            Some(via_str) => via_str,
            // Auto Via sent-by is *our* advertised host:port (FQDN-aware, RFC 3261
            // §20.42) so the peer routes the response back to us — not the
            // destination address, which was a latent bug.
            None => format!(
                "SIP/2.0/{} {};branch={}",
                transport, local_sent_by, auto_branch
            ),
        };
        let branch = crate::sip::headers::via::Via::parse(&via_value)
            .ok()
            .and_then(|v| v.branch)
            .unwrap_or_else(|| auto_branch.clone());

        let call_id = user_call_id.unwrap_or_else(|| format!("py-{}", uuid::Uuid::new_v4()));
        let cseq_str = user_cseq.unwrap_or_else(|| format!("1 {}", sip_method.as_str()));

        // From tag is mandatory on *every* request (RFC 3261 §8.1.1.3) — it is
        // half of the transaction/dialog identity, not a dialog-only nicety, and
        // even a dialog-less MESSAGE (RFC 3428) must carry it.  A strict UAS is
        // entitled to answer 400 Bad Request on a tagless From, and real VoLTE
        // handsets do.  Guarantee one here the same way Call-ID/CSeq/Via are
        // auto-provided: keep a script-pinned tag untouched, append a generated
        // one when it is missing, and synthesize a whole From (from our advertised
        // identity) when the script supplied none at all.
        let from_value = match user_from {
            Some(raw) => ensure_from_tag(&raw),
            None => format!("<sip:{local_sent_by}>;tag={}", uuid::Uuid::new_v4()),
        };

        let mut builder = SipMessageBuilder::new()
            .request(sip_method, uri)
            .via(via_value)
            .from(from_value)
            .call_id(call_id)
            .cseq(cseq_str);

        // Max-Forwards is u8 in the builder; if the script supplied a
        // non-numeric value, fall through to the default rather than
        // erroring — header() preserves the raw string for parsers that
        // accept extension forms.
        builder = match user_max_forwards
            .as_deref()
            .map(str::trim)
            .and_then(|s| s.parse::<u8>().ok())
        {
            Some(max) => builder.max_forwards(max),
            None => match user_max_forwards {
                Some(raw) => builder.set_header("Max-Forwards", raw),
                None => builder.max_forwards(70),
            },
        };

        for (name, val) in other_headers {
            builder = builder.header(&name, val);
        }

        // Set body if provided — accept str or bytes.  body_str() / body() each
        // refresh Content-Length so any caller-provided value is corrected.
        if let Some(bytes) = body {
            builder = builder.body(bytes);
        } else {
            builder = builder.content_length(0);
        }

        let message = builder
            .build()
            .map_err(|error| format!("failed to build SIP message: {error}"))?;
        Ok((message, branch))
    }
}

/// The pre-split call shape, kept for the tests below.
///
/// They assert on the built message, not on where the extraction stops, so they
/// read better calling one function. Production goes through
/// [`SendRequestInputs::extract`] and [`SendRequestInputs::build`] separately
/// because the two halves run on different threads.
#[cfg(test)]
fn build_send_request_message(
    method: &str,
    uri: SipUri,
    transport: Transport,
    local_sent_by: &str,
    headers: Option<&Bound<'_, PyDict>>,
    body: Option<&Bound<'_, PyAny>>,
) -> PyResult<(SipMessage, String)> {
    SendRequestInputs::extract(method, headers, body)?
        .build(uri, transport, local_sent_by)
        .map_err(pyo3::exceptions::PyRuntimeError::new_err)
}

/// Read RSS and total memory from /proc on Linux.
#[cfg(target_os = "linux")]
fn memory_pct_linux() -> u32 {
    use std::fs;

    let rss_kb = fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find(|line| line.starts_with("VmRSS:"))
                .and_then(|line| {
                    line.split_whitespace()
                        .nth(1)
                        .and_then(|value| value.parse::<u64>().ok())
                })
        })
        .unwrap_or(0);

    let total_kb = fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|meminfo| {
            meminfo
                .lines()
                .find(|line| line.starts_with("MemTotal:"))
                .and_then(|line| {
                    line.split_whitespace()
                        .nth(1)
                        .and_then(|value| value.parse::<u64>().ok())
                })
        })
        .unwrap_or(1); // Avoid divide by zero

    if total_kb == 0 {
        return 0;
    }
    ((rss_kb * 100) / total_kb) as u32
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[path = "send_request_flow_tests.rs"]
mod send_request_flow_tests;

#[cfg(test)]
mod deferred_send_tests {
    use super::*;
    use crate::sip::builder::SipMessageBuilder;
    use crate::sip::message::Method;
    use crate::sip::uri::SipUri;

    fn notify_to(user: &str) -> SipMessage {
        SipMessageBuilder::new()
            .request(
                Method::Notify,
                SipUri::new("example.com".to_string()).with_user(user.to_string()),
            )
            .via("SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-test".to_string())
            .to(format!("<sip:{user}@example.com>"))
            .from("<sip:notifier@example.com>;tag=1".to_string())
            .call_id(format!("call-{user}"))
            .cseq("1 NOTIFY".to_string())
            .content_length(0)
            .build()
            .expect("NOTIFY must build")
    }

    fn addr(spec: &str) -> std::net::SocketAddr {
        spec.parse().expect("addr")
    }

    #[test]
    fn drain_for_takes_only_the_matching_peer() {
        let subscriber = addr("10.0.0.1:5060");
        let other = addr("10.0.0.2:5060");

        enable_deferred_sends();
        assert!(try_defer_send(
            notify_to("alice"),
            subscriber,
            Transport::Udp
        ));
        assert!(try_defer_send(notify_to("bob"), other, Transport::Udp));
        assert!(try_defer_send(
            notify_to("carol"),
            subscriber,
            Transport::Udp
        ));

        let matched = drain_deferred_sends_for(subscriber, Transport::Udp);
        assert_eq!(matched.len(), 2, "both messages for the reply's peer");
        // Relative order preserved — they are sent as ordered followups.
        assert_eq!(matched[0].destination, subscriber);
        assert_eq!(matched[1].destination, subscriber);
        assert!(matched[0]
            .message
            .to_bytes()
            .windows(5)
            .any(|w| w == b"alice"));
        assert!(matched[1]
            .message
            .to_bytes()
            .windows(5)
            .any(|w| w == b"carol"));

        // The other peer's message MUST survive for the end-of-request flush.
        // Draining used to disable deferred mode outright, which silently
        // dropped it.
        let remaining = drain_deferred_sends();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].destination, other);
    }

    #[test]
    fn drain_for_distinguishes_transport() {
        let peer = addr("10.0.0.1:5060");
        enable_deferred_sends();
        assert!(try_defer_send(notify_to("alice"), peer, Transport::Udp));
        assert!(try_defer_send(notify_to("bob"), peer, Transport::Tcp));

        assert_eq!(drain_deferred_sends_for(peer, Transport::Udp).len(), 1);
        let remaining = drain_deferred_sends();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].transport, Transport::Tcp);
    }

    #[test]
    fn drain_for_is_empty_when_deferred_mode_is_off() {
        // Reply paths run this unconditionally; with no handler active it must
        // be a no-op rather than a panic.
        drain_deferred_sends();
        assert!(drain_deferred_sends_for(addr("10.0.0.1:5060"), Transport::Udp).is_empty());
    }

    #[test]
    fn an_open_gate_holds_in_order_and_close_releases_everything() {
        let peer = addr("10.0.0.1:5060");
        let gate = ReplyGate::open();
        assert!(gate
            .hold(notify_to("alice"), peer, Transport::Tls)
            .is_none());
        assert!(gate.hold(notify_to("bob"), peer, Transport::Tls).is_none());

        let released = gate.close();
        assert_eq!(released.len(), 2);
        assert!(released[0]
            .message
            .to_bytes()
            .windows(5)
            .any(|w| w == b"alice"));
        assert!(released[1]
            .message
            .to_bytes()
            .windows(3)
            .any(|w| w == b"bob"));
        assert_eq!(released[0].destination, peer);
        assert_eq!(released[0].transport, Transport::Tls);
        assert!(gate.close().is_empty(), "a second close releases nothing");
    }

    #[test]
    fn a_closed_gate_hands_the_message_back_to_send_now() {
        let gate = ReplyGate::open();
        gate.close();
        let returned = gate
            .hold(notify_to("carol"), addr("10.0.0.1:5060"), Transport::Udp)
            .expect("a closed gate must not swallow a message");
        assert!(returned.to_bytes().windows(5).any(|w| w == b"carol"));
    }

    #[test]
    fn a_gate_holds_across_threads() {
        // The handle's NOTIFY future is polled on a tokio worker, not the
        // dispatcher thread that closes the gate.
        let gate = ReplyGate::open();
        let holder = Arc::clone(&gate);
        std::thread::spawn(move || {
            assert!(holder
                .hold(notify_to("dave"), addr("10.0.0.1:5060"), Transport::Udp)
                .is_none());
        })
        .join()
        .expect("holder thread");
        assert_eq!(gate.close().len(), 1);
    }

    /// A NOTIFY sent on the dialog of a SUBSCRIBE still being handled waits
    /// for that request's reply, even from a thread with no deferral queue
    /// (the tokio worker `presence.notify`'s future runs on).
    #[test]
    fn a_send_on_a_dialog_still_being_handled_waits_for_its_reply() {
        let gate = ReplyGate::open();
        gate.register_dialog("gate-dialog-held");
        let sent = std::thread::spawn(|| {
            let mut sent = false;
            hold_or_send(
                "gate-dialog-held",
                notify_to("erin"),
                addr("10.0.0.1:5060"),
                Transport::Udp,
                |_, _, _| sent = true,
            );
            sent
        })
        .join()
        .expect("sender thread");
        assert!(!sent, "held, not sent ahead of the reply");
        assert_eq!(gate.close().len(), 1, "released with the reply");
        assert!(open_gate_for_dialog("gate-dialog-held").is_none());
    }

    #[test]
    fn a_send_on_a_dialog_with_no_open_request_goes_out() {
        let mut sent = false;
        hold_or_send(
            "gate-dialog-none",
            notify_to("frank"),
            addr("10.0.0.1:5060"),
            Transport::Udp,
            |_, _, _| sent = true,
        );
        assert!(sent);
    }

    /// A gate never closed (its request failed before the reply) leaves no
    /// registration behind once it is dropped.
    #[test]
    fn dropping_a_gate_releases_its_dialog_registration() {
        for index in 0..100 {
            let gate = ReplyGate::open();
            gate.register_dialog(&format!("gate-dialog-dropped-{index}"));
            if index % 2 == 0 {
                gate.close();
            }
        }
        let left = (0..100)
            .filter(|index| open_gates().contains_key(&format!("gate-dialog-dropped-{index}")))
            .count();
        assert_eq!(left, 0, "every registration went with its gate");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sip::builder::SipMessageBuilder;
    use crate::sip::message::Method;
    use crate::sip::uri::SipUri;
    use std::sync::Mutex;

    fn make_request() -> PyRequest {
        let message = SipMessageBuilder::new()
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
            .content_length(0)
            .build()
            .unwrap();
        PyRequest::new(
            Arc::new(Mutex::new(message)),
            "udp".to_string(),
            "10.0.0.1".to_string(),
            5060,
        )
    }

    fn make_proxy_utils() -> PyProxyUtils {
        let resolver = Arc::new(SipResolver::from_system().unwrap());
        PyProxyUtils::new(resolver)
    }

    /// `proxy.enum_query` refuses what it cannot ask before anything is
    /// sent, and `timeout_ms` / `attempts` only with a server list.
    #[test]
    fn enum_query_refuses_arguments_it_cannot_act_on() {
        let utils = make_proxy_utils();
        pyo3::Python::initialize();
        Python::attach(|python| {
            type Case = (
                &'static str,
                &'static str,
                Option<Vec<String>>,
                Option<u64>,
                Option<usize>,
            );
            let cases: [Case; 6] = [
                ("+", "E2U+sip", None, None, None),
                ("+15550100106", "SIP+D2U", None, None, None),
                ("+15550100106", "E2U+sip", Some(Vec::new()), None, None),
                (
                    "+15550100106",
                    "E2U+sip",
                    Some(vec!["enum.example.com".into()]),
                    None,
                    None,
                ),
                ("+15550100106", "E2U+sip", None, Some(500), None),
                (
                    "+15550100106",
                    "E2U+sip",
                    Some(vec!["192.0.2.10".into()]),
                    None,
                    Some(0),
                ),
            ];
            for (number, service, servers, timeout_ms, attempts) in cases {
                let error = utils
                    .enum_query(
                        python,
                        number.to_string(),
                        "e164.arpa.",
                        service,
                        servers.clone(),
                        timeout_ms,
                        attempts,
                        true,
                    )
                    .err()
                    .unwrap_or_else(|| panic!("{number} {service} {servers:?} is refused"));
                assert!(
                    error.is_instance_of::<pyo3::exceptions::PyValueError>(python),
                    "{error}"
                );
            }
        });
    }

    #[test]
    fn enum_servers_parse_with_and_without_a_port() {
        assert_eq!(
            parse_enum_server("192.0.2.10"),
            Some("192.0.2.10:53".parse().expect("a literal address"))
        );
        assert_eq!(
            parse_enum_server("192.0.2.10:5353"),
            Some("192.0.2.10:5353".parse().expect("a literal address"))
        );
        assert_eq!(
            parse_enum_server("[2001:db8::53]:53"),
            Some("[2001:db8::53]:53".parse().expect("a literal address"))
        );
        assert_eq!(
            parse_enum_server("2001:db8::53"),
            Some("[2001:db8::53]:53".parse().expect("a literal address"))
        );
        assert_eq!(parse_enum_server("enum.example.com"), None);
    }

    /// `proxy.release` refuses arguments it cannot act on before anything
    /// is looked up.
    #[test]
    fn release_refuses_an_unknown_end_and_a_status_that_is_not_a_final_failure() {
        let utils = make_proxy_utils();
        pyo3::Python::initialize();
        Python::attach(|python| {
            for (toward, status) in [("sideways", 487), ("both", 200), ("callee", 700)] {
                let error = utils
                    .release(python, "call@192.0.2.1".to_string(), None, toward, status)
                    .err()
                    .unwrap_or_else(|| panic!("{toward} / {status} is refused"));
                assert!(
                    error.is_instance_of::<pyo3::exceptions::PyValueError>(python),
                    "{toward} / {status}: {error}"
                );
            }
        });
    }

    #[test]
    fn rate_limit_allows_under_limit() {
        let utils = make_proxy_utils();
        let request = make_request();
        assert!(utils.rate_limit(&request, 10.0, 5));
        assert!(utils.rate_limit(&request, 10.0, 5));
    }

    #[test]
    fn rate_limit_blocks_over_limit() {
        let utils = make_proxy_utils();
        let request = make_request();
        for _ in 0..3 {
            assert!(utils.rate_limit(&request, 60.0, 3));
        }
        // 4th request should be blocked
        assert!(!utils.rate_limit(&request, 60.0, 3));
    }

    #[test]
    fn sanity_check_valid_invite() {
        let utils = make_proxy_utils();
        let request = make_request();
        assert!(utils.sanity_check(&request).unwrap());
    }

    #[test]
    fn sanity_check_missing_via() {
        let utils = make_proxy_utils();
        let message = SipMessageBuilder::new()
            .request(Method::Invite, SipUri::new("biloxi.com".to_string()))
            .to("Bob <sip:bob@biloxi.com>".to_string())
            .from("<sip:alice@atlanta.com>;tag=123".to_string())
            .call_id("test-call".to_string())
            .cseq("1 INVITE".to_string())
            .content_length(0)
            .build()
            .unwrap();
        let request = PyRequest::new(
            Arc::new(Mutex::new(message)),
            "udp".to_string(),
            "10.0.0.1".to_string(),
            5060,
        );
        assert!(!utils.sanity_check(&request).unwrap());
    }

    #[test]
    fn sanity_check_cseq_method_mismatch() {
        let utils = make_proxy_utils();
        let message = SipMessageBuilder::new()
            .request(Method::Invite, SipUri::new("biloxi.com".to_string()))
            .via("SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-test".to_string())
            .to("Bob <sip:bob@biloxi.com>".to_string())
            .from("<sip:alice@atlanta.com>;tag=123".to_string())
            .call_id("test-call".to_string())
            .cseq("1 REGISTER".to_string()) // Mismatch: request is INVITE
            .content_length(0)
            .build()
            .unwrap();
        let request = PyRequest::new(
            Arc::new(Mutex::new(message)),
            "udp".to_string(),
            "10.0.0.1".to_string(),
            5060,
        );
        assert!(!utils.sanity_check(&request).unwrap());
    }

    #[test]
    fn sanity_check_max_forwards_zero() {
        let utils = make_proxy_utils();
        let message = SipMessageBuilder::new()
            .request(Method::Invite, SipUri::new("biloxi.com".to_string()))
            .via("SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-test".to_string())
            .to("Bob <sip:bob@biloxi.com>".to_string())
            .from("<sip:alice@atlanta.com>;tag=123".to_string())
            .call_id("test-call".to_string())
            .cseq("1 INVITE".to_string())
            .max_forwards(0)
            .content_length(0)
            .build()
            .unwrap();
        let request = PyRequest::new(
            Arc::new(Mutex::new(message)),
            "udp".to_string(),
            "10.0.0.1".to_string(),
            5060,
        );
        assert!(!utils.sanity_check(&request).unwrap());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn memory_used_pct_returns_reasonable_value() {
        let utils = make_proxy_utils();
        let pct = utils.memory_used_pct();
        // Should be between 0 and 100 for any running process
        assert!(pct <= 100, "memory_used_pct returned {pct}");
    }

    fn local_sent_by() -> &'static str {
        "192.0.2.9:5060"
    }

    fn target_uri() -> SipUri {
        SipUri::new("mmtel.ims.example.org".to_string())
    }

    /// The third-party REGISTER bodies of TS 24.229 §5.4.1.7, built by the
    /// script from a `RegisterExchange` the way its docstring shows: the user's
    /// REGISTER as `message/sip`, and `multipart/mixed` with the REGISTER, the
    /// 200 OK and the `application/3gpp-ims+xml` service information. Both go
    /// through the real `send_request` builder. With
    /// `SIPHON_THIRD_PARTY_DUMP_DIR` set, the serialised messages are written
    /// there as hex dumps for an independent decoder (`text2pcap`, `tshark`).
    #[test]
    fn third_party_register_bodies_built_from_an_exchange_are_well_formed() {
        const REQUEST: &[u8] = concat!(
            "REGISTER sip:ims.mnc001.mcc001.3gppnetwork.org SIP/2.0\r\n",
            "Via: SIP/2.0/UDP 192.0.2.20:5070;branch=z9hG4bK-3pr\r\n",
            "Max-Forwards: 70\r\n",
            "From: <sip:001010000000001@ims.mnc001.mcc001.3gppnetwork.org>;tag=ue-3pr\r\n",
            "To: <sip:001010000000001@ims.mnc001.mcc001.3gppnetwork.org>\r\n",
            "Call-ID: third-party-1\r\n",
            "CSeq: 1 REGISTER\r\n",
            "Contact: <sip:001010000000001@192.0.2.20:5070>;expires=600000\r\n",
            "Content-Length: 0\r\n",
            "\r\n",
        )
        .as_bytes();
        const RESPONSE: &[u8] = concat!(
            "SIP/2.0 200 OK\r\n",
            "Via: SIP/2.0/UDP 192.0.2.20:5070;branch=z9hG4bK-3pr\r\n",
            "From: <sip:001010000000001@ims.mnc001.mcc001.3gppnetwork.org>;tag=ue-3pr\r\n",
            "To: <sip:001010000000001@ims.mnc001.mcc001.3gppnetwork.org>;tag=scscf-3pr\r\n",
            "Call-ID: third-party-1\r\n",
            "CSeq: 1 REGISTER\r\n",
            "Contact: <sip:001010000000001@192.0.2.20:5070>;expires=600000\r\n",
            "Content-Length: 0\r\n",
            "\r\n",
        )
        .as_bytes();
        pyo3::Python::initialize();
        Python::attach(|py| {
            let exchange = std::sync::Arc::new(crate::registrar::RegisterExchange::new(REQUEST));
            exchange.set_response(bytes::Bytes::from_static(RESPONSE));
            let object = Py::new(
                py,
                crate::script::api::register_exchange::PyRegisterExchange::new(exchange),
            )
            .expect("the exchange");
            let globals = PyDict::new(py);
            globals.set_item("exchange", object).unwrap();
            let source = std::ffi::CString::new(concat!(
                "boundary = 'ims-boundary'\n",
                "service_info = b'<?xml version=\"1.0\"?><ims-3gpp version=\"1\"><service-info>info</service-info></ims-3gpp>'\n",
                "single = exchange.request\n",
                "parts = [\n",
                "    (b'message/sip', exchange.request),\n",
                "    (b'message/sip', exchange.response),\n",
                "    (b'application/3gpp-ims+xml', service_info),\n",
                "]\n",
                "multi = b''.join(\n",
                "    b'--' + boundary.encode() + b'\\r\\nContent-Type: ' + kind + b'\\r\\n\\r\\n' + data + b'\\r\\n'\n",
                "    for kind, data in parts\n",
                ") + b'--' + boundary.encode() + b'--\\r\\n'\n",
            ))
            .unwrap();
            py.run(source.as_c_str(), Some(&globals), None).unwrap();

            let cases = [
                ("message_sip", "single", "message/sip"),
                (
                    "multipart_mixed",
                    "multi",
                    "multipart/mixed;boundary=ims-boundary",
                ),
            ];
            for (name, body_name, content_type) in cases {
                let body = globals.get_item(body_name).unwrap().unwrap();
                let headers = PyDict::new(py);
                headers.set_item("Content-Type", content_type).unwrap();
                headers.set_item("Expires", "600000").unwrap();
                let (message, _branch) = build_send_request_message(
                    "REGISTER",
                    SipUri::new("as.ims.mnc001.mcc001.3gppnetwork.org".to_string()),
                    Transport::Udp,
                    local_sent_by(),
                    Some(&headers),
                    Some(&body),
                )
                .expect("build_send_request_message");
                let wire = message.to_bytes();
                let text = String::from_utf8_lossy(&wire);
                assert!(
                    text.contains(&format!("Content-Type: {content_type}")),
                    "{text}"
                );
                let body_bytes: Vec<u8> = body.extract().unwrap();
                assert!(
                    wire.ends_with(&body_bytes),
                    "the body is last on the wire, byte for byte"
                );
                if name == "multipart_mixed" {
                    assert!(text.contains("application/3gpp-ims+xml"));
                    assert!(text.contains("SIP/2.0 200 OK"));
                }
                if let Ok(dir) = std::env::var("SIPHON_THIRD_PARTY_DUMP_DIR") {
                    let mut dump = String::new();
                    for (row, chunk) in wire.chunks(16).enumerate() {
                        dump.push_str(&format!("{:06x}", row * 16));
                        for byte in chunk {
                            dump.push_str(&format!(" {byte:02x}"));
                        }
                        dump.push('\n');
                    }
                    std::fs::write(format!("{dir}/{name}.hex"), dump).unwrap();
                }
            }
        });
    }

    /// 3PR (TS 24.229 §5.4.1.7): S-CSCF sends a REGISTER body containing
    /// the original REGISTER as `message/sip` to the AS.  Both the body
    /// and the script-supplied `Content-Type` MUST appear on the wire.
    #[test]
    fn send_request_preserves_str_body_and_content_type() {
        pyo3::Python::initialize();
        Python::attach(|py| {
            let headers = PyDict::new(py);
            headers.set_item("Content-Type", "message/sip").unwrap();
            headers.set_item("Event", "registration").unwrap();
            headers.set_item("Expires", "0").unwrap();

            let body = "REGISTER sip:bob@biloxi.com SIP/2.0\r\n\
                        Content-Length: 0\r\n\
                        \r\n";
            let body_obj = body.into_pyobject(py).unwrap();
            let body_any = body_obj.as_any();

            let (message, branch) = build_send_request_message(
                "REGISTER",
                target_uri(),
                Transport::Udp,
                local_sent_by(),
                Some(&headers),
                Some(body_any),
            )
            .expect("build_send_request_message");

            assert!(
                branch.starts_with("z9hG4bK-uac-py-"),
                "branch must use the UAC-py prefix, got {branch}"
            );
            assert_eq!(
                message.body,
                body.as_bytes(),
                "body must round-trip through the builder"
            );
            assert_eq!(
                message.headers.content_length(),
                Some(body.len()),
                "Content-Length must reflect the body length, not 0"
            );
            assert_eq!(
                message.headers.get("Content-Type").map(String::as_str),
                Some("message/sip"),
                "Content-Type from headers dict must propagate"
            );

            // Wire bytes carry the body verbatim after the blank line.
            let wire = message.to_bytes();
            let wire_str = String::from_utf8_lossy(&wire);
            assert!(
                wire_str.contains("Content-Type: message/sip"),
                "wire output must include Content-Type, got:\n{wire_str}"
            );
            assert!(
                wire_str.ends_with(body),
                "wire output must end with the body, got:\n{wire_str}"
            );
        });
    }

    #[test]
    fn send_request_accepts_bytes_body() {
        pyo3::Python::initialize();
        Python::attach(|py| {
            let headers = PyDict::new(py);
            headers.set_item("Content-Type", "application/sdp").unwrap();

            let body_bytes: &[u8] = b"v=0\r\no=- 0 0 IN IP4 10.0.0.1\r\n";
            let body_obj = pyo3::types::PyBytes::new(py, body_bytes);

            let (message, _branch) = build_send_request_message(
                "MESSAGE",
                target_uri(),
                Transport::Udp,
                local_sent_by(),
                Some(&headers),
                Some(body_obj.as_any()),
            )
            .expect("build_send_request_message");

            assert_eq!(message.body, body_bytes);
            assert_eq!(message.headers.content_length(), Some(body_bytes.len()));
        });
    }

    #[test]
    fn send_request_without_body_sets_content_length_zero() {
        pyo3::Python::initialize();
        Python::attach(|py| {
            let headers = PyDict::new(py);
            headers.set_item("Event", "reg").unwrap();

            let (message, _branch) = build_send_request_message(
                "OPTIONS",
                target_uri(),
                Transport::Udp,
                local_sent_by(),
                Some(&headers),
                None,
            )
            .expect("build_send_request_message");

            assert!(message.body.is_empty());
            assert_eq!(message.headers.content_length(), Some(0));
        });
    }

    #[test]
    fn send_request_caller_content_length_is_overridden_by_body() {
        // A caller that sets `Content-Length: 0` in the headers dict (e.g.
        // because they copied headers from another message) must not end up
        // with a stale Content-Length on the wire — body() refreshes it.
        pyo3::Python::initialize();
        Python::attach(|py| {
            let headers = PyDict::new(py);
            headers.set_item("Content-Length", "0").unwrap();
            headers.set_item("Content-Type", "message/sip").unwrap();

            let body = "REGISTER sip:bob@biloxi.com SIP/2.0\r\n\r\n";
            let body_obj = body.into_pyobject(py).unwrap();

            let (message, _branch) = build_send_request_message(
                "REGISTER",
                target_uri(),
                Transport::Udp,
                local_sent_by(),
                Some(&headers),
                Some(body_obj.as_any()),
            )
            .expect("build_send_request_message");

            assert_eq!(message.headers.content_length(), Some(body.len()));
            assert_eq!(message.body, body.as_bytes());
        });
    }

    /// USSD-AS / TS 24.390 §5.3 reuses the original SUBSCRIBE Call-ID on
    /// the response NOTIFY so the UE can correlate.  When the script
    /// supplies `headers={"Call-ID": "<original>"}`, the wire output must
    /// carry exactly one Call-ID — duplicate Call-IDs cause SIPp / strict
    /// UAS impls to keep the first (auto-generated `py-…`) and discard
    /// the script value, breaking dialog correlation.
    #[test]
    fn send_request_user_call_id_replaces_auto_value() {
        pyo3::Python::initialize();
        Python::attach(|py| {
            let headers = PyDict::new(py);
            headers
                .set_item("Call-ID", "ussd-original-call-id")
                .unwrap();

            let (message, _branch) = build_send_request_message(
                "MESSAGE",
                target_uri(),
                Transport::Udp,
                local_sent_by(),
                Some(&headers),
                None,
            )
            .expect("build_send_request_message");

            let call_ids = message
                .headers
                .get_all("Call-ID")
                .expect("Call-ID must be present");
            assert_eq!(
                call_ids.len(),
                1,
                "user-supplied Call-ID must replace auto-generated, got {call_ids:?}"
            );
            assert_eq!(call_ids[0], "ussd-original-call-id");
            // No stale auto-generated Call-ID anywhere on the wire.
            let wire = String::from_utf8_lossy(&message.to_bytes()).into_owned();
            assert!(
                !wire.contains("Call-ID: py-"),
                "wire output must not carry auto-generated py- Call-ID alongside user value:\n{wire}"
            );
        });
    }

    /// CSeq is single-value (RFC 3261 §7.3.1).  A script-supplied CSeq
    /// must replace the auto-generated `1 <method>` value, not stack on
    /// top of it.
    #[test]
    fn send_request_user_cseq_replaces_auto_value() {
        pyo3::Python::initialize();
        Python::attach(|py| {
            let headers = PyDict::new(py);
            headers.set_item("CSeq", "42 MESSAGE").unwrap();

            let (message, _branch) = build_send_request_message(
                "MESSAGE",
                target_uri(),
                Transport::Udp,
                local_sent_by(),
                Some(&headers),
                None,
            )
            .expect("build_send_request_message");

            let cseqs = message
                .headers
                .get_all("CSeq")
                .expect("CSeq must be present");
            assert_eq!(cseqs.len(), 1, "CSeq must be unique, got {cseqs:?}");
            assert_eq!(cseqs[0], "42 MESSAGE");
        });
    }

    /// Max-Forwards is single-value.  Script override must replace, not
    /// duplicate, the default 70.
    #[test]
    fn send_request_user_max_forwards_replaces_auto_value() {
        pyo3::Python::initialize();
        Python::attach(|py| {
            let headers = PyDict::new(py);
            headers.set_item("Max-Forwards", "5").unwrap();

            let (message, _branch) = build_send_request_message(
                "OPTIONS",
                target_uri(),
                Transport::Udp,
                local_sent_by(),
                Some(&headers),
                None,
            )
            .expect("build_send_request_message");

            let mf = message
                .headers
                .get_all("Max-Forwards")
                .expect("Max-Forwards must be present");
            assert_eq!(mf.len(), 1, "Max-Forwards must be unique, got {mf:?}");
            assert_eq!(mf[0], "5");
        });
    }

    /// Script-supplied Via must replace the auto-generated UAC Via, and
    /// the branch returned to the caller must be parsed from the user
    /// value so response correlation can still be wired up by the UAC.
    #[test]
    fn send_request_user_via_replaces_auto_and_branch_is_extracted() {
        pyo3::Python::initialize();
        Python::attach(|py| {
            let headers = PyDict::new(py);
            headers
                .set_item(
                    "Via",
                    "SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-uac-script-supplied",
                )
                .unwrap();

            let (message, branch) = build_send_request_message(
                "MESSAGE",
                target_uri(),
                Transport::Udp,
                local_sent_by(),
                Some(&headers),
                None,
            )
            .expect("build_send_request_message");

            let vias = message.headers.get_all("Via").expect("Via must be present");
            assert_eq!(vias.len(), 1, "Via must be a single value, got {vias:?}");
            assert!(
                vias[0].contains("branch=z9hG4bK-uac-script-supplied"),
                "Via must carry script-supplied branch, got {vias:?}"
            );
            assert_eq!(
                branch, "z9hG4bK-uac-script-supplied",
                "returned branch must come from the user-supplied Via"
            );
        });
    }

    /// With no script-supplied Via, the auto Via sent-by is *our* advertised
    /// host:port (so responses route back to us), not the resolved
    /// destination — the latent bug this fixes.
    #[test]
    fn send_request_auto_via_uses_local_sent_by() {
        pyo3::Python::initialize();
        Python::attach(|py| {
            let _ = py;
            let (message, branch) = build_send_request_message(
                "MESSAGE",
                target_uri(),
                Transport::Udp,
                local_sent_by(),
                None,
                None,
            )
            .expect("build_send_request_message");

            let vias = message.headers.get_all("Via").expect("Via must be present");
            assert_eq!(vias.len(), 1, "one Via expected, got {vias:?}");
            assert!(
                vias[0].contains(&format!("SIP/2.0/UDP {}", local_sent_by())),
                "auto Via sent-by must be our advertised host:port, got {vias:?}"
            );
            assert!(
                branch.starts_with("z9hG4bK-uac-py-"),
                "auto branch must use the UAC-py prefix, got {branch}"
            );
        });
    }

    /// RFC 3261 §8.1.1.3: the From tag is mandatory on every request.  A
    /// script that supplies a `From` with no tag (e.g. IP-SM-GW delivery.py
    /// building `<sip:{aor}>` on purpose so an S-CSCF impu-alias lookup hits)
    /// must still go on the wire with a tag — a strict UAS (real VoLTE
    /// handset) answers 400 Bad Request otherwise.
    #[test]
    fn send_request_untagged_from_gets_generated_tag() {
        pyo3::Python::initialize();
        Python::attach(|py| {
            let headers = PyDict::new(py);
            headers.set_item("From", "<sip:a@b>").unwrap();

            let (message, _branch) = build_send_request_message(
                "MESSAGE",
                target_uri(),
                Transport::Udp,
                local_sent_by(),
                Some(&headers),
                None,
            )
            .expect("build_send_request_message");

            let froms = message
                .headers
                .get_all("From")
                .expect("From must be present");
            assert_eq!(froms.len(), 1, "From must be a single value, got {froms:?}");
            // Matches ^<sip:a@b>;tag=.+$
            assert!(
                froms[0].starts_with("<sip:a@b>;tag="),
                "untagged From must gain a tag, got {froms:?}"
            );
            assert!(
                froms[0].len() > "<sip:a@b>;tag=".len(),
                "generated tag must be non-empty, got {froms:?}"
            );
        });
    }

    /// A script that pins its own From tag (some flows do, for correlation)
    /// must get it back byte-for-byte — never rewritten.
    #[test]
    fn send_request_pinned_from_tag_is_preserved() {
        pyo3::Python::initialize();
        Python::attach(|py| {
            let headers = PyDict::new(py);
            headers.set_item("From", "<sip:a@b>;tag=fixed").unwrap();

            let (message, _branch) = build_send_request_message(
                "MESSAGE",
                target_uri(),
                Transport::Udp,
                local_sent_by(),
                Some(&headers),
                None,
            )
            .expect("build_send_request_message");

            let froms = message
                .headers
                .get_all("From")
                .expect("From must be present");
            assert_eq!(froms.len(), 1, "From must be a single value, got {froms:?}");
            assert_eq!(
                froms[0], "<sip:a@b>;tag=fixed",
                "pinned From tag must be preserved verbatim"
            );
        });
    }

    /// A display name and existing header params must survive the tag
    /// append (header params are unordered per RFC 3261 §7.3.1).
    #[test]
    fn send_request_untagged_from_preserves_display_name() {
        pyo3::Python::initialize();
        Python::attach(|py| {
            let headers = PyDict::new(py);
            headers
                .set_item("From", "\"Alice\" <sip:alice@atlanta.com>")
                .unwrap();

            let (message, _branch) = build_send_request_message(
                "MESSAGE",
                target_uri(),
                Transport::Udp,
                local_sent_by(),
                Some(&headers),
                None,
            )
            .expect("build_send_request_message");

            let froms = message
                .headers
                .get_all("From")
                .expect("From must be present");
            assert_eq!(froms.len(), 1, "From must be a single value, got {froms:?}");
            assert!(
                froms[0].starts_with("\"Alice\" <sip:alice@atlanta.com>;tag="),
                "display name must be preserved and a tag appended, got {froms:?}"
            );
        });
    }

    /// The From compact form `f` (RFC 3261 §20) is the same single-value
    /// header — it must be pulled out, tagged, and emitted as one canonical
    /// From with no leftover `f` header alongside.
    #[test]
    fn send_request_from_compact_form_gets_tag() {
        pyo3::Python::initialize();
        Python::attach(|py| {
            let headers = PyDict::new(py);
            headers.set_item("f", "<sip:a@b>").unwrap();

            let (message, _branch) = build_send_request_message(
                "MESSAGE",
                target_uri(),
                Transport::Udp,
                local_sent_by(),
                Some(&headers),
                None,
            )
            .expect("build_send_request_message");

            // The store expands compact forms (§7.3.3), so both names resolve
            // to the one canonical From — a single value proves there is no
            // duplicate From/`f` pair on the wire.
            let froms = message
                .headers
                .get_all("From")
                .expect("From must be present");
            assert_eq!(froms.len(), 1, "From must be a single value, got {froms:?}");
            assert!(
                froms[0].starts_with("<sip:a@b>;tag="),
                "compact-form From must gain a tag, got {froms:?}"
            );
        });
    }

    /// When the script supplies no From at all, `send_request` must still
    /// emit a valid, tagged From built from our advertised identity — a
    /// request with no From line is malformed (RFC 3261 §8.1.1).
    #[test]
    fn send_request_without_from_synthesizes_tagged_from() {
        pyo3::Python::initialize();
        Python::attach(|py| {
            let _ = py;
            let (message, _branch) = build_send_request_message(
                "MESSAGE",
                target_uri(),
                Transport::Udp,
                local_sent_by(),
                None,
                None,
            )
            .expect("build_send_request_message");

            let froms = message
                .headers
                .get_all("From")
                .expect("From must be present");
            assert_eq!(froms.len(), 1, "one From expected, got {froms:?}");
            // Built from our advertised identity, and tagged.
            assert!(
                froms[0].contains(&format!("<sip:{}>", local_sent_by())),
                "synthesized From must use our advertised identity, got {froms:?}"
            );
            assert!(
                froms[0].contains(";tag="),
                "synthesized From must carry a tag, got {froms:?}"
            );
            // Parses back to a NameAddr with a tag (RFC-valid).
            let parsed = NameAddr::parse(&froms[0]).expect("From must parse");
            assert!(parsed.tag.is_some(), "parsed From must have a tag");
        });
    }

    /// Call `proxy.send_request` from inside a running loop, the way a
    /// handler does, and drive it to completion.
    pub(super) fn run_send_request<'py>(
        python: Python<'py>,
        proxy: &Bound<'py, PyAny>,
        method: &str,
        ruri: &str,
        kwargs: &Bound<'py, PyDict>,
    ) -> PyResult<()> {
        let helper = pyo3::types::PyModule::from_code(
            python,
            &std::ffi::CString::new(SEND_HELPER).expect("helper source"),
            &std::ffi::CString::new("_send_request_test_helper.py").expect("file"),
            &std::ffi::CString::new("_send_request_test_helper").expect("module"),
        )?;
        helper
            .getattr("call")?
            .call1((proxy, method, ruri, kwargs))
            .map(|_| ())
    }

    /// Column-zero source: a Rust line continuation would indent the Python.
    const SEND_HELPER: &str = "import asyncio\ndef call(proxy, method, ruri, kwargs):\n    async def run():\n        return await proxy.send_request(method, ruri, **kwargs)\n    return asyncio.run(run())\n";

    /// The UAC sender `proxy.send_request` sends through in this process, with
    /// its UDP egress on a channel the tests read the wire off.
    ///
    /// `UAC_SENDER` is a `OnceLock`, so every test here shares the one sender
    /// and takes turns on it ([`SendFixture::turn`]).
    pub(super) struct SendFixture {
        pub(super) udp: flume::Receiver<crate::transport::OutboundMessage>,
        pub(super) tcp: flume::Receiver<crate::transport::OutboundMessage>,
        /// The pool a request over a UE's SA flow moves to TCP with (the
        /// sender's `listen.mtu` is 1280).
        pub(super) pool: Arc<crate::transport::pool::ConnectionPool>,
        pub(super) resolver: Arc<SipResolver>,
        _other: Vec<flume::Receiver<crate::transport::OutboundMessage>>,
        _inbound: flume::Receiver<crate::transport::InboundMessage>,
    }

    static SEND_FIXTURE: std::sync::OnceLock<SendFixture> = std::sync::OnceLock::new();
    static SEND_TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());

    impl SendFixture {
        /// The installed fixture and the turn on it, with nothing left unread.
        pub(super) fn turn() -> (std::sync::MutexGuard<'static, ()>, &'static SendFixture) {
            let turn = SEND_TURN
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let fixture = SEND_FIXTURE.get_or_init(|| {
                use crate::transport::OutboundRouter;
                use crate::uac::UacSender;
                use std::collections::HashMap;

                pyo3::Python::initialize();
                let (udp_tx, udp_rx) = flume::unbounded();
                let (tcp_tx, tcp_rx) = flume::unbounded();
                let (tls_tx, tls_rx) = flume::unbounded();
                let (ws_tx, ws_rx) = flume::unbounded();
                let (wss_tx, wss_rx) = flume::unbounded();
                let (sctp_tx, sctp_rx) = flume::unbounded();
                let router = Arc::new(OutboundRouter {
                    udp: udp_tx.into(),
                    udp_by_local: HashMap::new(),
                    udp_dynamic: None,
                    tcp: tcp_tx,
                    tls: tls_tx,
                    ws: ws_tx,
                    wss: wss_tx,
                    sctp: Some(sctp_tx),
                    app: None,
                });
                let (inbound_tx, inbound_rx) = flume::unbounded();
                let pool = Arc::new(crate::transport::pool::ConnectionPool::for_tests(
                    Arc::new(dashmap::DashMap::new()),
                    inbound_tx,
                ));
                let sender = Arc::new(
                    UacSender::new(
                        router,
                        "127.0.0.1:5060".parse().unwrap(),
                        HashMap::new(),
                        HashMap::new(),
                        None,
                        None,
                        crate::config::IdentityHeaders::default().shared(),
                    )
                    .with_over_mtu(Arc::clone(&pool), Some(1280)),
                );
                let resolver = Arc::new(SipResolver::from_system().unwrap());
                assert!(
                    UAC_SENDER.set(sender).is_ok(),
                    "only this fixture installs the send_request UAC"
                );
                let _ = SEND_RESOLVER.set(Arc::clone(&resolver));
                SendFixture {
                    udp: udp_rx,
                    tcp: tcp_rx,
                    pool,
                    resolver,
                    _other: vec![tls_rx, ws_rx, wss_rx, sctp_rx],
                    _inbound: inbound_rx,
                }
            });
            while fixture.udp.try_recv().is_ok() {}
            while fixture.tcp.try_recv().is_ok() {}
            (turn, fixture)
        }
    }

    /// End-to-end PyO3 dispatch test: call `proxy_utils.send_request(...)`
    /// from Python with `body=` and `headers=` kwargs, then read the wire
    /// bytes off a flume channel.  This is what `build_send_request_message`
    /// tests *can't* catch — it exercises the kwarg-binding path that the
    /// 3PR bug report says is dropping the body.
    ///
    /// Runs four scenarios back-to-back on the shared [`SendFixture`]:
    /// 1. The reporter's 3PR shape: 9 headers including Content-Type,
    ///    1809-byte str body.
    /// 2. body=bytes (binary SDP-style).
    /// 3. headers dict containing `Content-Length: 0` plus a non-empty
    ///    body — the builder must override the stale CL.
    /// 4. Fire-and-forget registers a pending UAC entry (so dispatcher
    ///    silently consumes the response — no "unknown branch" log) and
    ///    `match_response` removes it on the matching reply.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn send_request_python_kwargs_preserve_body_and_content_type() {
        // A UAC sender whose UDP egress lands on a flume channel, so the test
        // can read back the bytes that would have hit the wire.
        let (_turn, fixture) = SendFixture::turn();
        let udp_rx = &fixture.udp;
        let resolver = Arc::clone(&fixture.resolver);

        let utils = PyProxyUtils::new(resolver);
        let utils_py = Python::attach(|py| Py::new(py, utils).unwrap());

        // ---------------------------------------------------------------
        // Scenario 1 — exact 3PR shape from the bug report:
        // 9 headers (incl. Content-Type), 1809-byte str body.
        // ---------------------------------------------------------------
        let mut body_1 = String::with_capacity(1809);
        body_1
            .push_str("REGISTER sip:001010000000001@ims.mnc001.mcc001.3gppnetwork.org SIP/2.0\r\n");
        body_1.push_str("Via: SIP/2.0/UDP 172.30.0.50:5060;branch=z9hG4bK-ue-1\r\n");
        body_1
            .push_str("From: <sip:001010000000001@ims.mnc001.mcc001.3gppnetwork.org>;tag=ue-1\r\n");
        body_1.push_str("To: <sip:001010000000001@ims.mnc001.mcc001.3gppnetwork.org>\r\n");
        body_1.push_str("Call-ID: orig-call-id\r\n");
        body_1.push_str("CSeq: 2 REGISTER\r\n");
        body_1.push_str(
            "Contact: <sip:001010000000001@172.30.0.50:5060>;expires=600000;+sip.instance=\"<urn:gsma:imei:35-209900-176148-1>\"\r\n",
        );
        body_1.push_str("Authorization: Digest username=\"001010000000001\", realm=\"ims.mnc001.mcc001.3gppnetwork.org\", uri=\"sip:ims.mnc001.mcc001.3gppnetwork.org\", response=\"deadbeef\", nonce=\"feedface\", algorithm=AKAv1-MD5, opaque=\"000000\"\r\n");
        body_1.push_str("P-Access-Network-Info: 3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=00101D0F\r\n");
        body_1.push_str("P-Visited-Network-ID: ims.mnc001.mcc001.3gppnetwork.org\r\n");
        // pad to 1809 bytes total to mirror the diagnostic body_len.
        while body_1.len() < 1809 - 4 {
            body_1.push('.');
        }
        body_1.push_str("\r\n\r\n");
        let body_1: &str = &body_1;

        Python::attach(|py| {
            let bound = utils_py.bind(py);

            let headers = PyDict::new(py);
            headers
                .set_item(
                    "Contact",
                    "<sip:scscf-0.ims.mnc001.mcc001.3gppnetwork.org:6060>",
                )
                .unwrap();
            headers.set_item("Content-Type", "message/sip").unwrap();
            headers.set_item("Event", "registration").unwrap();
            headers.set_item("Expires", "0").unwrap();
            headers
                .set_item(
                    "From",
                    "<sip:scscf-0.ims.mnc001.mcc001.3gppnetwork.org:6060>;tag=scscf-3preg",
                )
                .unwrap();
            headers
                .set_item(
                    "P-Associated-URI",
                    "<sip:001010000000001@ims.mnc001.mcc001.3gppnetwork.org>",
                )
                .unwrap();
            headers
                .set_item("P-Visited-Network-ID", "ims.mnc001.mcc001.3gppnetwork.org")
                .unwrap();
            headers
                .set_item(
                    "Path",
                    "<sip:term@pcscf.ims.mnc001.mcc001.3gppnetwork.org:5060;lr>",
                )
                .unwrap();
            headers
                .set_item(
                    "To",
                    "<sip:001010000000001@ims.mnc001.mcc001.3gppnetwork.org>",
                )
                .unwrap();

            let kwargs = PyDict::new(py);
            kwargs.set_item("headers", headers).unwrap();
            kwargs.set_item("body", body_1).unwrap();

            // Numeric IP — the resolver short-circuits without DNS.
            run_send_request(py, bound, "REGISTER", "sip:127.0.0.1:5060", &kwargs)
                .expect("scenario 1: kwarg dispatch");
        });

        let outbound = udp_rx
            .try_recv()
            .expect("scenario 1: no UDP egress — dispatch dropped the message");
        let wire = String::from_utf8(outbound.data.to_vec()).unwrap();
        assert!(
            wire.contains("Content-Type: message/sip"),
            "scenario 1: missing Content-Type:\n{wire}"
        );
        assert!(
            wire.contains(&format!("Content-Length: {}", body_1.len())),
            "scenario 1: wrong Content-Length (expected {}, body {} bytes):\n{wire}",
            body_1.len(),
            body_1.len()
        );
        assert!(
            wire.ends_with(body_1),
            "scenario 1: body not verbatim on wire — kwarg dispatch dropped body="
        );

        // ---------------------------------------------------------------
        // Scenario 2 — body=bytes through the same dispatch path.
        // ---------------------------------------------------------------
        let body_2: &[u8] = b"v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\n";
        Python::attach(|py| {
            let bound = utils_py.bind(py);

            let headers = PyDict::new(py);
            headers.set_item("Content-Type", "application/sdp").unwrap();

            let kwargs = PyDict::new(py);
            kwargs.set_item("headers", headers).unwrap();
            kwargs
                .set_item("body", pyo3::types::PyBytes::new(py, body_2))
                .unwrap();

            run_send_request(py, bound, "MESSAGE", "sip:127.0.0.1:5060", &kwargs)
                .expect("scenario 2: bytes-body dispatch");
        });

        let outbound = udp_rx
            .try_recv()
            .expect("scenario 2: no UDP egress for bytes body");
        assert!(
            outbound.data.windows(body_2.len()).any(|w| w == body_2),
            "scenario 2: bytes body lost"
        );
        let wire = String::from_utf8(outbound.data.to_vec()).unwrap();
        assert!(
            wire.contains(&format!("Content-Length: {}", body_2.len())),
            "scenario 2: wrong Content-Length:\n{wire}"
        );

        // ---------------------------------------------------------------
        // Scenario 3 — caller passes Content-Length: 0 in the headers
        // dict but supplies a non-empty body.  build_send_request_message
        // must override the stale Content-Length from the dict.
        // ---------------------------------------------------------------
        let body_3 = "abc\r\nhello\r\n";
        Python::attach(|py| {
            let bound = utils_py.bind(py);

            let headers = PyDict::new(py);
            headers.set_item("Content-Length", "0").unwrap();
            headers.set_item("Content-Type", "text/plain").unwrap();

            let kwargs = PyDict::new(py);
            kwargs.set_item("headers", headers).unwrap();
            kwargs.set_item("body", body_3).unwrap();

            run_send_request(py, bound, "MESSAGE", "sip:127.0.0.1:5060", &kwargs)
                .expect("scenario 3: stale-CL dispatch");
        });

        let outbound = udp_rx
            .try_recv()
            .expect("scenario 3: no UDP egress for stale-CL test");
        let wire = String::from_utf8(outbound.data.to_vec()).unwrap();
        assert!(
            wire.contains(&format!("Content-Length: {}", body_3.len())),
            "scenario 3: stale Content-Length: 0 leaked from headers dict:\n{wire}"
        );
        assert!(
            !wire.contains("Content-Length: 0\r\n"),
            "scenario 3: Content-Length: 0 still present in wire output:\n{wire}"
        );
        assert!(
            wire.ends_with(body_3),
            "scenario 3: body not verbatim on wire:\n{wire}"
        );

        // ---------------------------------------------------------------
        // Scenario 4 — fire-and-forget registers a pending UAC entry so
        // the dispatcher silently consumes the matching response.  Without
        // this the dispatcher logs "response for unknown branch (not ours)"
        // on every legitimate reply (the second half of the bug report).
        // ---------------------------------------------------------------
        let installed_sender = UAC_SENDER
            .get()
            .expect("scenario 4: UAC_SENDER must be installed");
        let pending_before = installed_sender.pending_count();

        Python::attach(|py| {
            let bound = utils_py.bind(py);
            let kwargs = PyDict::new(py);
            run_send_request(py, bound, "OPTIONS", "sip:127.0.0.1:5060", &kwargs)
                .expect("scenario 4: fire-and-forget dispatch");
        });

        let outbound = udp_rx
            .try_recv()
            .expect("scenario 4: no UDP egress — dispatch dropped the message");
        let wire = String::from_utf8(outbound.data.to_vec()).unwrap();
        assert_eq!(
            installed_sender.pending_count(),
            pending_before + 1,
            "scenario 4: fire-and-forget must register a pending UAC entry \
             so the dispatcher can silently consume the eventual response"
        );

        // Reflect a 200 OK back with the same Via branch and verify
        // match_response consumes it (the silent-consumption path the
        // dispatcher's `handle_response` short-circuit relies on).
        let branch = wire
            .lines()
            .find(|line| line.starts_with("Via:"))
            .and_then(|via| via.split(";branch=").nth(1))
            .and_then(|rest| {
                rest.split(|c: char| c == ';' || c.is_ascii_whitespace())
                    .next()
            })
            .expect("scenario 4: outbound Via must carry branch");
        assert!(
            branch.starts_with("z9hG4bK-uac-py-"),
            "scenario 4: branch must be UAC-shaped, got {branch}"
        );

        let response = SipMessageBuilder::new()
            .response(200, "OK".to_string())
            .via(format!("SIP/2.0/UDP 127.0.0.1:5060;branch={branch}"))
            .to("<sip:127.0.0.1>".to_string())
            .from("<sip:siphon@127.0.0.1>;tag=py-1".to_string())
            .call_id("scenario4-call".to_string())
            .cseq("1 OPTIONS".to_string())
            .content_length(0)
            .build()
            .expect("scenario 4: build response");

        assert!(
            installed_sender.match_response(&response),
            "scenario 4: match_response must consume the reply for the registered branch"
        );
        assert_eq!(
            installed_sender.pending_count(),
            pending_before,
            "scenario 4: matched response must remove the pending entry"
        );

        // ---------------------------------------------------------------
        // Scenario 5 — a pre-loaded `Route` header drives the next hop
        // (RFC 3261 §8.1.2 / §16.4).  The R-URI resolves to host-B
        // (127.0.0.9), but the route set names host-A (127.0.0.5), so the
        // message MUST be sent to host-A with the R-URI unchanged and the
        // Route header riding along.  This is the reg-event-SUBSCRIBE bug:
        // pre-loading the serving S-CSCF as a loose route should bypass the
        // I-CSCF the R-URI's home domain would otherwise resolve to.
        // ---------------------------------------------------------------
        Python::attach(|py| {
            let bound = utils_py.bind(py);

            let headers = PyDict::new(py);
            headers
                .set_item("Route", "<sip:127.0.0.5:5055;lr>")
                .unwrap();
            headers.set_item("Event", "reg").unwrap();

            let kwargs = PyDict::new(py);
            kwargs.set_item("headers", headers).unwrap();

            // R-URI is host-B; Route is host-A.
            run_send_request(py, bound, "SUBSCRIBE", "sip:127.0.0.9:5099", &kwargs)
                .expect("scenario 5: route-driven dispatch");
        });

        let outbound = udp_rx
            .try_recv()
            .expect("scenario 5: no UDP egress for route-driven request");
        assert_eq!(
            outbound.destination,
            "127.0.0.5:5055".parse().unwrap(),
            "scenario 5: a pre-loaded Route must drive the next hop (host-A), \
             not the R-URI (host-B)"
        );
        let wire = String::from_utf8(outbound.data.to_vec()).unwrap();
        assert!(
            wire.starts_with("SUBSCRIBE sip:127.0.0.9:5099 SIP/2.0\r\n"),
            "scenario 5: R-URI must stay in the Request-Line unchanged:\n{wire}"
        );
        assert!(
            wire.contains("Route: <sip:127.0.0.5:5055;lr>"),
            "scenario 5: the Route header must ride along untouched:\n{wire}"
        );

        // ---------------------------------------------------------------
        // Scenario 6 — an explicit `next_hop` outranks a `Route` header
        // (local policy wins, RFC 3261 §8.1.2 step 1).  R-URI = host-B,
        // Route = host-A, next_hop = host-C (127.0.0.7) → host-C wins.
        // ---------------------------------------------------------------
        Python::attach(|py| {
            let bound = utils_py.bind(py);

            let headers = PyDict::new(py);
            headers
                .set_item("Route", "<sip:127.0.0.5:5055;lr>")
                .unwrap();

            let kwargs = PyDict::new(py);
            kwargs.set_item("headers", headers).unwrap();
            kwargs.set_item("next_hop", "sip:127.0.0.7:5077").unwrap();

            run_send_request(py, bound, "SUBSCRIBE", "sip:127.0.0.9:5099", &kwargs)
                .expect("scenario 6: next_hop-override dispatch");
        });

        let outbound = udp_rx
            .try_recv()
            .expect("scenario 6: no UDP egress for next_hop-override request");
        assert_eq!(
            outbound.destination,
            "127.0.0.7:5077".parse().unwrap(),
            "scenario 6: an explicit next_hop must outrank a Route header"
        );
    }

    #[test]
    fn parse_first_route_uri_single_loose_route() {
        let uri = parse_first_route_uri("<sip:scscf-0.ims.example.org:6060;lr>")
            .expect("loose route must parse");
        assert_eq!(uri.host, "scscf-0.ims.example.org");
        assert_eq!(uri.port, Some(6060));
        assert!(uri.params.iter().any(|(n, _)| n == "lr"));
    }

    #[test]
    fn parse_first_route_uri_picks_first_of_route_set() {
        // A comma-separated route set must yield the FIRST hop only.
        let uri = parse_first_route_uri("<sip:host-a.example.org;lr>, <sip:host-b.example.org;lr>")
            .expect("multi route must parse");
        assert_eq!(uri.host, "host-a.example.org");
    }

    #[test]
    fn parse_first_route_uri_with_transport_param() {
        let uri = parse_first_route_uri("<sip:proxy.example.org:5060;transport=tcp;lr>")
            .expect("route with transport must parse");
        assert_eq!(uri.get_param("transport"), Some("tcp"));
        assert_eq!(uri.port, Some(5060));
    }

    #[test]
    fn parse_first_route_uri_bare_addr_spec_fallback() {
        // A bare addr-spec without angle brackets is tolerated.
        let uri = parse_first_route_uri("sip:proxy.example.org:5060").expect("bare uri must parse");
        assert_eq!(uri.host, "proxy.example.org");
        assert_eq!(uri.port, Some(5060));
    }

    #[test]
    fn parse_first_route_uri_rejects_garbage() {
        assert!(parse_first_route_uri("not a uri at all").is_none());
    }

    #[test]
    fn route_next_hop_reads_route_header() {
        pyo3::Python::initialize();
        Python::attach(|py| {
            let headers = PyDict::new(py);
            headers.set_item("To", "<sip:bob@example.org>").unwrap();
            headers
                .set_item("Route", "<sip:scscf-0.example.org:6060;lr>")
                .unwrap();

            let uri = route_next_hop(Some(&headers)).expect("Route must produce a next hop");
            assert_eq!(uri.host, "scscf-0.example.org");
            assert_eq!(uri.port, Some(6060));
        });
    }

    #[test]
    fn route_next_hop_is_case_insensitive() {
        pyo3::Python::initialize();
        Python::attach(|py| {
            let headers = PyDict::new(py);
            headers
                .set_item("rOuTe", "<sip:scscf-0.example.org:6060;lr>")
                .unwrap();

            let uri = route_next_hop(Some(&headers)).expect("Route is case-insensitive");
            assert_eq!(uri.host, "scscf-0.example.org");
        });
    }

    #[test]
    fn route_next_hop_none_without_route_header() {
        pyo3::Python::initialize();
        Python::attach(|py| {
            let headers = PyDict::new(py);
            headers.set_item("To", "<sip:bob@example.org>").unwrap();
            headers.set_item("Event", "reg").unwrap();

            assert!(route_next_hop(Some(&headers)).is_none());
        });
    }

    #[test]
    fn route_next_hop_none_for_empty_headers() {
        assert!(route_next_hop(None).is_none());
    }

    #[test]
    fn resolve_send_target_prefers_explicit_next_hop() {
        pyo3::Python::initialize();
        Python::attach(|py| {
            let ruri = SipUri::new("host-b.example.org".to_string());
            let headers = PyDict::new(py);
            headers
                .set_item("Route", "<sip:host-a.example.org;lr>")
                .unwrap();

            // next_hop (host-c) outranks both the Route (host-a) and R-URI (host-b).
            let target = resolve_send_target(&ruri, Some("sip:host-c.example.org"), Some(&headers))
                .expect("explicit next_hop must parse");
            assert_eq!(target.host, "host-c.example.org");
        });
    }

    #[test]
    fn resolve_send_target_uses_route_over_ruri() {
        pyo3::Python::initialize();
        Python::attach(|py| {
            let ruri = SipUri::new("host-b.example.org".to_string());
            let headers = PyDict::new(py);
            headers
                .set_item("Route", "<sip:host-a.example.org;lr>")
                .unwrap();

            let target = resolve_send_target(&ruri, None, Some(&headers))
                .expect("route must produce a target");
            assert_eq!(
                target.host, "host-a.example.org",
                "a Route set must outrank the R-URI for next-hop selection"
            );
        });
    }

    #[test]
    fn resolve_send_target_falls_back_to_ruri() {
        pyo3::Python::initialize();
        Python::attach(|py| {
            let ruri = SipUri::new("host-b.example.org".to_string());
            let headers = PyDict::new(py);
            headers.set_item("Event", "reg").unwrap();

            let target = resolve_send_target(&ruri, None, Some(&headers))
                .expect("R-URI fallback must parse");
            assert_eq!(target.host, "host-b.example.org");
        });
    }
}
