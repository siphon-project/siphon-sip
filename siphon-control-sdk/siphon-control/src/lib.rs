//! Python bindings (PyO3) for the SIPhon external control plane.
//!
//! Wraps [`siphon_control_client`]. Async methods return Python awaitables via
//! `pyo3-async-runtimes`, so a control app reads like idiomatic asyncio.
//!
//! # Two connection modes (both exposed here)
//!
//! - **Inbound-persistent** — `ControlClient`. The app dials siphon's
//!   `/control/ws` and keeps one long-lived socket (does the `hello`
//!   handshake). Simplest to reason about; ideal for development and
//!   single-process controllers.
//!
//!   ```python
//!   from siphon_control import ControlClient
//!
//!   client = ControlClient(app="ivr-app", token="s3cr3t",
//!                          url="ws://siphon:9090/control/ws")
//!
//!   @client.on_call
//!   async def handle(call):
//!       await call.answer()
//!       await call.transfer("sip:agent@pbx")   # raises ControlError on a typed error
//!
//!   async with client:          # closes on the way out — see Shutdown below
//!       await client.run()
//!   ```
//!
//! - **Per-call-connect** — `ControlServer`. *siphon dials the app* at
//!   handover, so the app is a WebSocket server; each accepted connection owns
//!   exactly one call and the first frame is a pushed `StasisStart` (no `hello`
//!   from the app side). This is the documented production default for
//!   multi-pod controllers — "the audio lands on the wrong pod" is structurally
//!   impossible when the accepting socket *is* the call.
//!
//!   ```python
//!   from siphon_control import ControlServer
//!
//!   server = ControlServer(app="ivr-app", token="s3cr3t", bind="0.0.0.0:8790")
//!
//!   @server.on_call
//!   async def handle(call):
//!       await call.answer()
//!       await call.transfer("sip:agent@pbx")
//!
//!   async with server:
//!       await server.serve()
//!   ```
//!
//! Both modes reuse the SAME `@on_call` decorator and the SAME `Call` handle;
//! only the transport differs (dial-out vs. be-dialed). The layering mirrors the
//! Rust crate: `ControlClient.command(...)` is the generic `{module, verb,
//! target, args}` primitive for any adapter, and the `on_call` decorator +
//! `Call` verbs are the SIP facade on top.
//!
//! # Shutdown
//!
//! Both classes are async context managers, and `async with` is the recommended
//! shape (`close()` is the same thing explicitly). `run()` / `serve()` are
//! driven by a background tokio task, and each handed-over call is dispatched
//! from another one; nothing joins them and the runtime outlives the
//! interpreter, so an app that finishes without closing leaves them delivering
//! results into an asyncio loop — and then a Python — that is no longer there.
//!
//! Not closing is handled rather than fatal: `attach_if_running` declines a
//! re-entry into a departed interpreter instead of panicking, a handover onto a
//! closed loop is dropped rather than dispatched, and a handler cancelled during
//! teardown is not reported as a failure. That is damage control; closing is the
//! fix.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pyo3::exceptions::{PyException, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyList;
use pyo3_async_runtimes::TaskLocals;

use siphon_control_client::proto::ControlErrorCode;
use siphon_control_client::sip::{
    AppEvent, Call as RustCall, OriginateOptions, SipClient, SipServer,
};
use siphon_control_client::{ClientConfig, ControlError as ClientError, ServerConfig};

mod args;
mod call;
mod credentials;
mod replies;

use args::{
    extract_aor_ring, extract_dial_offer, extract_privacy, extract_session_timer,
    extract_string_pairs, optional_media_flags, originate_media,
};
use call::Call;

// ---------------------------------------------------------------------------
// Interpreter lifecycle
// ---------------------------------------------------------------------------

/// Set once Python has begun shutting down, from the `atexit` hook registered
/// at module import. See [`attach_if_running`].
static INTERPRETER_GOING_AWAY: AtomicBool = AtomicBool::new(false);

/// Run `body` attached to the interpreter, or return `None` if the interpreter
/// is no longer there to attach to.
///
/// Every `Python::attach` in this file is reachable from a **detached** tokio
/// task: the client's read loop hands a handover to `SipFacade::dispatch`,
/// which `tokio::spawn`s the handler bridge, and `future_into_py` drives each
/// awaitable on the same runtime. Nothing joins or aborts those tasks, and the
/// runtime outlives the interpreter — so a task that wakes after Python has
/// gone reaches `Python::attach`, which is not fallible: pyo3's
/// `AttachGuard::attach` sees `Py_IsInitialized() == 0`, falls into
/// `ensure_initialized()`, and asserts. That surfaces as a `tokio-rt-worker`
/// panic advising the reader to call `Python::initialize()` — advice aimed at
/// an embedder and meaningless to someone whose app just exited, printed
/// *after* the app's own clean finish and easily mistaken for the cause of it.
///
/// Two checks, because they close different windows:
///
/// * `INTERPRETER_GOING_AWAY` is the one that does the work. `atexit` runs
///   while Python is still fully alive, well before `Py_FinalizeEx` starts
///   tearing anything down, so every late callback is already declining by the
///   time finalization could race it.
/// * `Py_IsInitialized` is the backstop for a teardown that never ran `atexit`
///   at all — `os._exit`, an embedder finalizing directly.
///
/// A dropped callback is the correct outcome here, not a lossy one: the
/// process is on its way out, and the work would have had nowhere to report to
/// anyway. The same shutdown also closes the asyncio loop the handler bridge
/// resolves its awaitables on, which is the milder form of this defect — a
/// flood of `RuntimeError: Event loop is closed` from tasks still driving a
/// loop the app has finished with.
pub(crate) fn attach_if_running<R>(body: impl FnOnce(Python<'_>) -> R) -> Option<R> {
    if INTERPRETER_GOING_AWAY.load(Ordering::Acquire) {
        return None;
    }
    // SAFETY: `Py_IsInitialized` reads a process-global flag. It is callable
    // from any thread, attached or not, and touches no Python object — it is
    // the one lifecycle call that is safe to make when we do not yet know
    // whether there is an interpreter to talk to.
    if unsafe { pyo3::ffi::Py_IsInitialized() } == 0 {
        return None;
    }
    Some(Python::attach(body))
}

/// `atexit` hook: stop re-entering Python from tokio tasks. Registered at
/// module import, so it fires before the interpreter tears anything down.
#[pyfunction]
fn _mark_interpreter_going_away() {
    INTERPRETER_GOING_AWAY.store(true, Ordering::Release);
}

/// What an in-flight command resolves to when the interpreter went away under
/// it. Nothing observes this — delivering *any* result needs Python — but it
/// keeps the value in `PyResult` shape without re-entering an interpreter that
/// is gone. `ControlError::new_err` builds the exception lazily, so
/// constructing it does not itself touch Python.
pub(crate) fn interpreter_gone() -> PyErr {
    ControlError::new_err("the Python interpreter shut down while this command was in flight")
}

pyo3::create_exception!(
    siphon_control,
    ControlError,
    PyException,
    "Raised when a control command is rejected or the connection fails.\n\nA rejection carries a stable `.code` (e.g. \"invalid_state\"), the reply's machine-readable `.details` dict, and the two fields a controller most often branches on, `.token` (e.g. \"ws-takeover-party-mismatch\") and `.argument` (e.g. \"party\"). Each is None when the reply did not send it, and all four are None for a connection failure."
);

// ---------------------------------------------------------------------------
// JSON <-> Python conversion (via the stdlib `json` module — robust + dep-free)
// ---------------------------------------------------------------------------

pub(crate) fn json_to_py(py: Python<'_>, value: &serde_json::Value) -> PyResult<Py<PyAny>> {
    let text =
        serde_json::to_string(value).map_err(|error| PyValueError::new_err(error.to_string()))?;
    let json = py.import("json")?;
    Ok(json.call_method1("loads", (text,))?.unbind())
}

pub(crate) fn py_to_json(object: &Bound<'_, PyAny>) -> PyResult<serde_json::Value> {
    if object.is_none() {
        return Ok(serde_json::Value::Null);
    }
    let json = object.py().import("json")?;
    let text: String = json.call_method1("dumps", (object,))?.extract()?;
    serde_json::from_str(&text).map_err(|error| PyValueError::new_err(error.to_string()))
}

pub(crate) fn optional_json(object: Option<Bound<'_, PyAny>>) -> PyResult<serde_json::Value> {
    match object {
        Some(object) => py_to_json(&object),
        None => Ok(serde_json::Value::Null),
    }
}

fn code_to_str(code: ControlErrorCode) -> Option<String> {
    serde_json::to_value(code)
        .ok()
        .and_then(|value| value.as_str().map(str::to_string))
}

/// Map a client error to the Python `ControlError` exception, attaching `.code`,
/// `.details`, `.token` and `.argument`.
///
/// Called from inside `future_into_py` futures, i.e. on the tokio runtime, so
/// it can run after the interpreter has gone — attaching to set `.code` has to
/// go through the lifecycle guard. Without the interpreter the exception keeps
/// its message and simply carries no `.code`; `ControlError::new_err` builds
/// lazily, so returning it re-enters nothing.
pub(crate) fn to_pyerr(error: ClientError) -> PyErr {
    let code = error.code().and_then(code_to_str);
    let details = error.details().cloned();
    let token = error.token().map(str::to_string);
    let argument = error.argument().map(str::to_string);
    let message = error.to_string();
    let err = ControlError::new_err(message);
    attach_if_running(|py| {
        let value = err.value(py);
        let _ = value.setattr("code", code);
        let details = match details.as_ref() {
            // A details value that cannot be rendered is left as None rather
            // than losing the exception it rides on.
            Some(details) => json_to_py(py, details).ok(),
            None => None,
        };
        let _ = value.setattr("details", details);
        let _ = value.setattr("token", token);
        let _ = value.setattr("argument", argument);
    });
    err
}

// ---------------------------------------------------------------------------
// ControlClient pyclass
// ---------------------------------------------------------------------------

/// Where an `originate` rings: one URI as written, or every phone at an AoR.
enum Destination {
    To(String),
    Aor(String, siphon_control_client::sip::AorRing),
}

struct ClientInner {
    config: ClientConfig,
    client: tokio::sync::Mutex<Option<Arc<SipClient>>>,
    handler: Mutex<Option<Py<PyAny>>>,
    /// The `@client.on_app_event` handler, for application-level events.
    app_handler: Mutex<Option<Py<PyAny>>>,
    /// The `@client.on_reconnect` handler, told each time the connection is
    /// re-established.
    reconnect_handler: Mutex<Option<Py<PyAny>>>,
    /// Set by `close()`: nothing more is handed to a handler. See
    /// [`UnlessClosed`].
    closed: Arc<AtomicBool>,
}

/// The control client. Construct it, register a handler with `@client.on_call`,
/// then `await client.run()`.
#[pyclass(module = "siphon_control", name = "ControlClient")]
struct ControlClient {
    inner: Arc<ClientInner>,
}

#[pymethods]
impl ControlClient {
    #[new]
    #[pyo3(signature = (app, token, url=None, protocol=1, reply_timeout_ms=10_000, reconnect_backoff_ms=1_000))]
    fn new(
        app: String,
        token: String,
        url: Option<String>,
        protocol: u32,
        reply_timeout_ms: u64,
        reconnect_backoff_ms: u64,
    ) -> Self {
        let url = url.unwrap_or_else(|| "ws://127.0.0.1:9090/control/ws".to_string());
        let mut config = ClientConfig::new(url, app, token);
        config.protocol = protocol;
        config.reply_timeout = Duration::from_millis(reply_timeout_ms);
        config.reconnect_backoff = Duration::from_millis(reconnect_backoff_ms);
        Self {
            inner: Arc::new(ClientInner {
                config,
                client: tokio::sync::Mutex::new(None),
                handler: Mutex::new(None),
                app_handler: Mutex::new(None),
                reconnect_handler: Mutex::new(None),
                closed: Arc::new(AtomicBool::new(false)),
            }),
        }
    }

    /// Register the per-call handler. Usable as a decorator: `@client.on_call`.
    fn on_call(&self, py: Python<'_>, handler: Py<PyAny>) -> Py<PyAny> {
        *lock(&self.inner.handler) = Some(handler.clone_ref(py));
        handler
    }

    /// Register the handler for application-level events. Usable as a
    /// decorator: `@client.on_app_event`.
    ///
    /// These are the events an app opts into with `control.apps[].events` —
    /// `RegistrationChanged`, `RegistrantChanged`, `DialogStateChanged` —
    /// which concern no channel
    /// and so never reach an `on_call` handler. The handler is called as
    /// `handler(event, payload)` with the event name and its payload dict, and
    /// may be `async`. Installed by `run()`.
    fn on_app_event(&self, py: Python<'_>, handler: Py<PyAny>) -> Py<PyAny> {
        *lock(&self.inner.app_handler) = Some(handler.clone_ref(py));
        handler
    }

    /// Register the handler told each time the connection is lost and
    /// re-established. Usable as a decorator: `@client.on_reconnect`.
    ///
    /// Called as `handler(instance_epoch)` (the server's boot epoch, or `None`
    /// from a server that does not send one; it changes when the server
    /// restarted), and may be `async`. Events pushed to the app while it was
    /// away are gone, so re-read the state the app keeps from events
    /// (`await client.registrations()`) and apply only events numbered above
    /// the reply's `seq`. Not called for the first connection. Handlers run
    /// concurrently, so an event handler can start before this one finishes:
    /// the `seq` rule is what keeps the copy right. Installed by `run()`.
    fn on_reconnect(&self, py: Python<'_>, handler: Py<PyAny>) -> Py<PyAny> {
        *lock(&self.inner.reconnect_handler) = Some(handler.clone_ref(py));
        handler
    }

    /// The boot epoch of the siphon-sip process the connection reached, as its
    /// last `hello` reported it; `None` before the client connected or from a
    /// server that does not send one.
    #[getter]
    fn instance_epoch(&self) -> Option<String> {
        let guard = self.inner.client.try_lock().ok()?;
        guard.as_ref()?.instance_epoch()
    }

    /// Connect + `hello` (idempotent). Returns an awaitable resolving to `None`.
    fn connect<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = Arc::clone(&self.inner);
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            ensure_client(&inner).await?;
            Ok(())
        })
    }

    /// Fetch the registered adapters' schema (`describe`).
    fn describe<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = Arc::clone(&self.inner);
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let client = ensure_client(&inner).await?;
            let value = client.describe().await.map_err(to_pyerr)?;
            attach_if_running(|py| json_to_py(py, &value))
                .unwrap_or_else(|| Err(interpreter_gone()))
        })
    }

    /// Everything the registrar holds now, as a dict
    /// `{"seq": int, "registrations": [{"aor": str, "contacts": [...]}]}`
    /// (`registrations`; the app must subscribe to `registration`).
    ///
    /// Each contact carries `uri`, `expires`, `q`, `received` (where the
    /// REGISTER came from), `transport`, `client_transport` (only when a front
    /// declared a different one), `instance`, `reg_id`, `path`, `call_id`,
    /// `cseq`, `flow` (`"connected"`, or `"none"` for an RFC 8599 push binding
    /// asleep after its connection closed), `push` (`{"provider", "prid",
    /// "param"}`, only when the Contact URI names a `pn-provider`), and when it
    /// authenticated `auth_user`, `auth_username` (the digest username,
    /// verbatim) and `auth_realm`. A `RegistrationChanged` with event `asleep`
    /// says a push binding lost its connection. Every page is fetched and merged, keeping the first page's
    /// `seq`. Ask on connecting and whenever a `RegistrationChanged` `seq`
    /// skips a number: replace your copy with the reply and apply only events
    /// numbered above its `seq`.
    fn registrations<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = Arc::clone(&self.inner);
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let client = ensure_client(&inner).await?;
            let reply = client.registrations().await.map_err(to_pyerr)?;
            reply_to_py(serde_json::to_value(&reply))
        })
    }

    /// Every outbound registration's state, as a dict
    /// `{"seq": int, "registrations": [{"aor", "registrar", "state",
    /// "expires_in", "failure_count", "status_code"}]}`
    /// (`outbound_registrations`; the app must subscribe to
    /// `outbound_registration`).
    fn outbound_registrations<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = Arc::clone(&self.inner);
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let client = ensure_client(&inner).await?;
            let reply = client.outbound_registrations().await.map_err(to_pyerr)?;
            reply_to_py(serde_json::to_value(&reply))
        })
    }

    /// Send a raw command on any module — the generic `{module, verb, target,
    /// args}` primitive. Returns the reply `result` object.
    #[pyo3(signature = (verb, module=None, target=None, args=None))]
    fn command<'py>(
        &self,
        py: Python<'py>,
        verb: String,
        module: Option<String>,
        target: Option<Bound<'py, PyAny>>,
        args: Option<Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let inner = Arc::clone(&self.inner);
        let target = optional_json(target)?;
        let args = optional_json(args)?;
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let client = ensure_client(&inner).await?;
            let value = client
                .command(module.as_deref(), &verb, target, args)
                .await
                .map_err(to_pyerr)?;
            attach_if_running(|py| json_to_py(py, &value))
                .unwrap_or_else(|| Err(interpreter_gone()))
        })
    }

    /// Place an outbound call under a caller-supplied channel id.
    ///
    /// The one verb that creates a channel rather than addressing one. It
    /// resolves as soon as the INVITE is on the wire, to the `Call` it placed:
    /// the call is `calling`, and the answer, a failure or the ring timeout
    /// arrive on `call.next_event()` exactly as a handed-over call's do, while
    /// `call.hangup()` CANCELs or BYEs it. `call.payload` is the server's reply.
    /// A channel id still live on this client is `ControlError` `conflict`,
    /// refused before anything is sent.
    ///
    /// Exactly one media plan: `media=True` (siphon anchors the leg, shaped by
    /// `profile` / `ws_uri`), `sdp=` (your own offer) or `body=` with its
    /// `content_type`. `offer="early"` with `media=True` has the media engine
    /// make the INVITE's offer itself, for a peer that refuses an INVITE without
    /// SDP (`"delayed"`, the default, sends it offerless); an engine without
    /// `offer_local` refuses it with `ControlError` `unsupported_verb`,
    /// `details["reason"] == "no_offer_local"`. `from_uri`, `from_display`, `to_display`, `next_hop`,
    /// `p_asserted_identity`, `privacy` (`"allowed"` / `"restricted"`), `headers`,
    /// `timeout`, `on_lost` and `vars` shape the call as on the server.
    /// `session_timer={"expires": 1800, "min_se": 90, "refresher": "b2bua"}` runs an
    /// RFC 4028 session timer on it, each key left out taking the server's
    /// default; left out entirely, the configured timer runs, and
    /// `session_timer="off"` runs none. `session_modification="barred"` never
    /// sends the callee a re-INVITE or UPDATE, for a peer that fails the call
    /// on either (`"allowed"` permits them; left out, its gateway group decides).
    /// `contact_host="tenant-a.example.com"` presents that host in siphon's own
    /// Contact on the call (on every leg with `aor=`) in place of the address
    /// siphon advertises, for a peer that identifies the tenant or account by
    /// that host; only the host changes, and every in-dialog request on the call
    /// presents it too. The server refuses anything but a hostname or an IP
    /// address with `bad_request`. `contact_user="trunk-7"` sets the user part
    /// of that Contact, which is otherwise userless
    /// (`<sip:trunk-7@sbc.example.net:5061;transport=tls>`), alone or beside
    /// `contact_host`; an empty or invalid RFC 3261 user is `bad_request`.
    /// `gateway_group="trunk-b"` sends the call through a member of that
    /// configured gateway group (lowest priority tier first, as an LCR route)
    /// while `to` stays the Request-URI, and a 401/407 is answered with that
    /// group's credentials alone; it goes with `to` only and never with
    /// `next_hop` (`ValueError`). A group the server does not know is
    /// `ControlError` `not_found`, one with every member down `unavailable`.
    /// `credentials=Credentials("+15550100", password, realm=None)` (or a dict)
    /// answers the callee's challenges, and those of the call's dialog, ahead
    /// of the gateway's, with `to` only (`ValueError` with `aor`). Their
    /// `realm` limits them to challenges naming it; the password is never
    /// shown in a `repr()` or an error.
    ///
    /// `aor=` in place of `to` rings every phone registered at the AoR, each over
    /// its own flow and Path (RFC 5626 §5.3, RFC 3327 §5.3), as a `dial` to an
    /// AoR does; `to` is resolved as written and reaches nothing for a phone
    /// registered over TCP, TLS or WSS behind NAT. The first phone to answer
    /// becomes the channel's call and the rest are CANCELled. `strategy`
    /// (`"parallel"` / `"sequential"`) and `total_timeout` (the group's bound in
    /// seconds, `0` for none) go with `aor` only. It resolves to the `Call` too,
    /// whose `payload` is the reply (`{"channel", "group_id", "aor", "strategy",
    /// "total_timeout", "branches"}`); until a phone answers the channel's
    /// events carry the `group_id` as their call id.
    /// An AoR with nobody registered is `ControlError` `not_found` with
    /// `details["reason"] == "no_contacts"`. While the phones ring, `hangup`
    /// CANCELs them all and `drop` is refused.
    ///
    /// Raises `ValueError` before anything is sent for what the server would
    /// refuse (no media plan or two, an unknown privacy, a session timer siphon
    /// cannot run, both or neither of `to` and `aor`, a `strategy` or
    /// `total_timeout` beside `to`), and `ControlError` for the server's own
    /// refusals (`conflict` for a channel id in use, `not_found` for no route,
    /// ...).
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (
        channel,
        to=None,
        *,
        aor=None,
        strategy=None,
        total_timeout=None,
        media=false,
        profile=None,
        ws_uri=None,
        sdp=None,
        body=None,
        content_type=None,
        from_uri=None,
        from_display=None,
        to_display=None,
        next_hop=None,
        p_asserted_identity=None,
        privacy=None,
        headers=None,
        timeout=None,
        on_lost=None,
        vars=None,
        session_timer=None,
        contact_host=None,
        contact_user=None,
        media_flags=None,
        offer=None,
        session_modification=None,
        gateway_group=None,
        credentials=None,
    ))]
    fn originate<'py>(
        &self,
        py: Python<'py>,
        channel: String,
        to: Option<String>,
        aor: Option<String>,
        strategy: Option<String>,
        total_timeout: Option<u64>,
        media: bool,
        profile: Option<String>,
        ws_uri: Option<String>,
        sdp: Option<String>,
        body: Option<String>,
        content_type: Option<String>,
        from_uri: Option<String>,
        from_display: Option<String>,
        to_display: Option<String>,
        next_hop: Option<String>,
        p_asserted_identity: Option<String>,
        privacy: Option<String>,
        headers: Option<Bound<'py, PyAny>>,
        timeout: Option<u64>,
        on_lost: Option<String>,
        vars: Option<Bound<'py, PyAny>>,
        session_timer: Option<Bound<'py, PyAny>>,
        contact_host: Option<String>,
        contact_user: Option<String>,
        media_flags: Option<Bound<'py, PyAny>>,
        offer: Option<String>,
        session_modification: Option<String>,
        gateway_group: Option<String>,
        credentials: Option<Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let credentials = crate::credentials::extract_credentials(credentials.as_ref())?;
        if credentials.is_some() && aor.is_some() {
            // A registered phone is not an account's trunk; the server refuses
            // the pair.
            return Err(PyValueError::new_err(
                "originate credentials go with to=: aor= reaches each phone over its own flow",
            ));
        }
        if gateway_group.is_some() && (aor.is_some() || next_hop.is_some()) {
            // A trunk's group is for one URI, and says where the call goes as a
            // next hop would; the server refuses either pair.
            return Err(PyValueError::new_err(
                "originate gateway_group goes with to= and without next_hop",
            ));
        }
        let destination = match (to, aor) {
            (Some(to), None) if strategy.is_none() && total_timeout.is_none() => {
                Destination::To(to)
            }
            (Some(_), None) => {
                return Err(PyValueError::new_err(
                    "originate strategy and total_timeout go with aor=, not to",
                ))
            }
            (None, Some(aor)) => Destination::Aor(aor, extract_aor_ring(strategy, total_timeout)?),
            (Some(_), Some(_)) | (None, None) => {
                return Err(PyValueError::new_err(
                    "originate needs exactly one of to= and aor=",
                ))
            }
        };
        let media_flags = optional_media_flags(media_flags.as_ref())?;
        let offer = extract_dial_offer(offer)?;
        let plan = originate_media(
            media,
            profile,
            ws_uri,
            media_flags,
            offer,
            sdp,
            body,
            content_type,
        )?;
        let privacy = extract_privacy("originate", privacy)?;
        let options = OriginateOptions {
            from: from_uri,
            from_display,
            to_display,
            next_hop,
            p_asserted_identity,
            privacy,
            headers: crate::args::optional_headers(headers)?,
            timeout,
            on_lost,
            vars: vars
                .map(|vars| extract_string_pairs(&vars, "vars"))
                .transpose()?
                .unwrap_or_default(),
            session_timer: session_timer
                .map(|timer| extract_session_timer(&timer))
                .transpose()?,
            contact_host,
            contact_user,
            session_modification: crate::args::session_modification_named(session_modification)?,
            gateway_group,
            credentials,
        };
        let inner = Arc::clone(&self.inner);
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let client = ensure_client(&inner).await?;
            let placed = match destination {
                Destination::To(to) => client
                    .originate(&channel, &to, plan, options)
                    .await
                    .map_err(to_pyerr)?,
                Destination::Aor(aor, ring) => {
                    client
                        .originate_aor(&channel, &aor, plan, options, ring)
                        .await
                        .map_err(to_pyerr)?
                        .call
                }
            };
            attach_if_running(|py| Ok(Bound::new(py, Call { inner: placed })?.unbind()))
                .unwrap_or_else(|| Err(interpreter_gone()))
        })
    }

    /// Connect (if needed), register the handler bridge, then drive the
    /// supervised connection loop (reconnect + resync) to completion.
    fn run<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = Arc::clone(&self.inner);
        // Capture the running loop's task locals *now* (on the Python thread) so
        // the handler bridge can drive Python coroutines from Rust.
        let locals = pyo3_async_runtimes::tokio::get_current_locals(py)?;
        let handler = lock(&self.inner.handler).as_ref().map(|h| h.clone_ref(py));
        let app_handler = lock(&self.inner.app_handler)
            .as_ref()
            .map(|h| h.clone_ref(py));
        let reconnect_handler = lock(&self.inner.reconnect_handler)
            .as_ref()
            .map(|h| h.clone_ref(py));
        // Running is what opens a client: one run again after a `close()`
        // dispatches again.
        let closed = Arc::clone(&self.inner.closed);
        closed.store(false, Ordering::SeqCst);
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let client = ensure_client(&inner).await?;
            if let Some(app_handler) = app_handler {
                install_app_event_bridge(&client, app_handler, locals.clone(), closed.clone());
            }
            if let Some(reconnect_handler) = reconnect_handler {
                install_reconnect_bridge(
                    &client,
                    reconnect_handler,
                    locals.clone(),
                    closed.clone(),
                );
            }
            if let Some(handler) = handler {
                install_handler_bridge(&client, handler, locals, closed);
            }
            client.run().await.map_err(to_pyerr)?;
            Ok(())
        })
    }

    /// Stop the client and unblock `run`.
    fn shutdown(&self) {
        if let Ok(guard) = self.inner.client.try_lock() {
            if let Some(client) = guard.as_ref() {
                client.shutdown();
            }
        }
    }

    /// Stop the client and drop the registered handler, so nothing else is
    /// dispatched into Python on this client.
    ///
    /// Prefer this — or the `async with` form below — over letting the process
    /// exit with `run()` still in flight. `run()` is backed by a tokio task
    /// that nothing joins, and both it and any handler still dispatching
    /// re-enter Python to deliver their results; if the interpreter goes away
    /// first, that lands on a dead interpreter. This crate declines those
    /// re-entries rather than crashing (see `attach_if_running`), but declining
    /// them is damage control — closing first means there is nothing in flight
    /// to decline.
    fn close(&self) {
        // First, and on the thread the handlers run on: from here on nothing is
        // handed to one, not a call handed over between the shutdown and the
        // socket actually closing, and not one already on its way to the event
        // loop when this was called (see `UnlessClosed`).
        self.inner.closed.store(true, Ordering::SeqCst);
        self.shutdown();
        *lock(&self.inner.handler) = None;
        *lock(&self.inner.app_handler) = None;
        *lock(&self.inner.reconnect_handler) = None;
    }

    /// `async with ControlClient(...) as client:` — closes on the way out,
    /// including on an exception or a cancellation.
    fn __aenter__<'py>(slf: Bound<'py, Self>, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let slf = slf.unbind();
        pyo3_async_runtimes::tokio::future_into_py(py, async move { Ok(slf) })
    }

    #[pyo3(signature = (*_args))]
    fn __aexit__<'py>(
        &self,
        py: Python<'py>,
        _args: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        self.close();
        pyo3_async_runtimes::tokio::future_into_py(py, async move { Ok(false) })
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// A state verb's reply (every page merged) as the dict the server sent.
fn reply_to_py(reply: Result<serde_json::Value, serde_json::Error>) -> PyResult<Py<PyAny>> {
    let value = reply.map_err(|error| PyValueError::new_err(error.to_string()))?;
    attach_if_running(|py| json_to_py(py, &value)).unwrap_or_else(|| Err(interpreter_gone()))
}

/// Connect the underlying [`SipClient`] once, caching it.
async fn ensure_client(inner: &Arc<ClientInner>) -> PyResult<Arc<SipClient>> {
    let mut guard = inner.client.lock().await;
    if let Some(client) = guard.as_ref() {
        return Ok(Arc::clone(client));
    }
    let client = Arc::new(
        SipClient::connect(inner.config.clone())
            .await
            .map_err(to_pyerr)?,
    );
    *guard = Some(Arc::clone(&client));
    Ok(client)
}

/// Bridge the Rust call handler to the stored Python coroutine function: for each
/// handed-over call, build a `Call` pyobject, invoke the handler, and drive the
/// returned coroutine on the asyncio loop captured in `locals`.
fn install_handler_bridge(
    client: &SipClient,
    handler: Py<PyAny>,
    locals: TaskLocals,
    closed: Arc<AtomicBool>,
) {
    client.set_call_handler(move |call: RustCall| {
        // Runs on a detached `tokio::spawn` from `SipFacade::dispatch`, so it
        // can wake after the interpreter has gone — clone the handler through
        // the lifecycle guard rather than `Python::attach` directly.
        let handler = attach_if_running(|py| handler.clone_ref(py));
        let locals = locals.clone();
        let closed = closed.clone();
        async move {
            // `None` = Python is on its way out. Drop the call: there is nobody
            // left to hand it to and the process is not going to place it
            // either. Dropped without a word on purpose — the point of this
            // path is that a finished app exits quietly, and this crate has no
            // logger of its own to say it through.
            if let Some(handler) = handler {
                dispatch_to_python(handler, locals, call, closed).await;
            }
            Ok(())
        }
    });
}

/// Bridge application-level events to the stored Python handler: each one is
/// handed over as `handler(event, payload)` on the asyncio loop captured in
/// `locals`, off the client's receive path.
fn install_app_event_bridge(
    client: &SipClient,
    handler: Py<PyAny>,
    locals: TaskLocals,
    closed: Arc<AtomicBool>,
) {
    client.set_app_event_handler(move |event: AppEvent| {
        let Some(handler) = attach_if_running(|py| handler.clone_ref(py)) else {
            return;
        };
        let locals = locals.clone();
        tokio::spawn(dispatch_app_event(handler, locals, event, closed.clone()));
    });
}

/// Bridge reconnects to the stored Python handler: each is handed over as
/// `handler(instance_epoch)` on the asyncio loop captured in `locals`, off the
/// client's receive path.
fn install_reconnect_bridge(
    client: &SipClient,
    handler: Py<PyAny>,
    locals: TaskLocals,
    closed: Arc<AtomicBool>,
) {
    client.set_reconnect_handler(move |instance_epoch: Option<String>| {
        let Some(handler) = attach_if_running(|py| handler.clone_ref(py)) else {
            return;
        };
        let locals = locals.clone();
        let closed = closed.clone();
        tokio::spawn(dispatch_handler(
            handler,
            locals,
            closed,
            move |py: Python<'_>| (instance_epoch,).into_pyobject(py),
        ));
    });
}

/// What a handler returned, awaited on the event loop unless its client or
/// server was closed first.
///
/// A handler is called on a worker thread and what it returns is handed to the
/// event loop to run, so a `close()` on the loop's own thread can land between
/// the two: the coroutine is already on its way, and without this its body
/// would still run in an application that has said it is done. `__await__` runs
/// on the loop, as the first thing the task does, so reading the flag there
/// cannot race a `close()` on the same thread.
#[pyclass(frozen)]
struct UnlessClosed {
    awaitable: Py<PyAny>,
    closed: Arc<AtomicBool>,
}

#[pymethods]
impl UnlessClosed {
    fn __await__<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let awaitable = self.awaitable.bind(py);
        if !self.closed.load(Ordering::SeqCst) {
            return awaitable.call_method0("__await__");
        }
        // Never started. Closing a coroutine says so, where dropping it would
        // have Python warn that it was never awaited.
        if awaitable.hasattr("close")? {
            awaitable.call_method0("close")?;
        }
        // An iterator with nothing in it: awaiting this completes at once.
        Ok(pyo3::types::PyTuple::empty(py).try_iter()?.into_any())
    }
}

/// Call `handler` and turn what it returns into a future, unless `closed` is
/// set. `Ok(None)` when there is nothing to await: the handler was not called,
/// or it was not a coroutine function.
fn call_handler<'py>(
    py: Python<'py>,
    handler: &Py<PyAny>,
    arguments: Bound<'py, pyo3::types::PyTuple>,
    closed: &Arc<AtomicBool>,
) -> PyResult<Option<impl std::future::Future<Output = PyResult<Py<PyAny>>> + Send>> {
    // Read with the interpreter attached, as `close()` writes it: a handler
    // that is not a coroutine function runs right here.
    if closed.load(Ordering::SeqCst) {
        return Ok(None);
    }
    let result = handler.bind(py).call1(arguments)?;
    if !result.hasattr("__await__")? {
        return Ok(None);
    }
    let guarded = Bound::new(
        py,
        UnlessClosed {
            awaitable: result.unbind(),
            closed: Arc::clone(closed),
        },
    )?;
    Ok(Some(pyo3_async_runtimes::tokio::into_future(
        guarded.into_any(),
    )?))
}

async fn dispatch_app_event(
    handler: Py<PyAny>,
    locals: TaskLocals,
    event: AppEvent,
    closed: Arc<AtomicBool>,
) {
    let name = event.frame.event.clone();
    let payload = event.payload;
    dispatch_handler(handler, locals, closed, move |py: Python<'_>| {
        let py_payload = json_to_py(py, &payload)?;
        (name, py_payload).into_pyobject(py)
    })
    .await;
}

/// Call `handler` with the arguments `arguments` builds, on the asyncio loop in
/// `locals`, and await what it returns when it is a coroutine. Does nothing on
/// a closed loop or a closed client.
async fn dispatch_handler<Arguments>(
    handler: Py<PyAny>,
    locals: TaskLocals,
    closed: Arc<AtomicBool>,
    arguments: Arguments,
) where
    Arguments:
        for<'py> FnOnce(Python<'py>) -> PyResult<Bound<'py, pyo3::types::PyTuple>> + Send + 'static,
{
    // A closed loop cannot run the handler; see `dispatch_to_python`.
    let loop_usable = attach_if_running(|py| {
        locals
            .event_loop(py)
            .call_method0("is_closed")
            .and_then(|closed| closed.extract::<bool>())
            .map(|closed| !closed)
            .unwrap_or(false)
    });
    if loop_usable != Some(true) {
        return;
    }
    let scoped = pyo3_async_runtimes::tokio::scope(locals, async move {
        let awaitable = attach_if_running(|py| -> PyResult<Option<_>> {
            call_handler(py, &handler, arguments(py)?, &closed)
        })?;
        Some(match awaitable {
            Ok(Some(future)) => future.await.map(|_| ()),
            Ok(None) => Ok(()),
            Err(error) => Err(error),
        })
    })
    .await;
    if let Some(Err(error)) = scoped {
        attach_if_running(|py| {
            if !error.is_instance_of::<pyo3::exceptions::asyncio::CancelledError>(py) {
                error.print(py);
            }
        });
    }
}

async fn dispatch_to_python(
    handler: Py<PyAny>,
    locals: TaskLocals,
    call: RustCall,
    closed: Arc<AtomicBool>,
) {
    // The asyncio loop captured when `run()` was called can be closed while the
    // client is still live — an app that finished without closing, which is the
    // shape that produced this bug report. Dispatching onto a closed loop does
    // not fail quietly: `pyo3-async-runtimes` resolves every awaitable through
    // `loop.call_soon_threadsafe`, which raises `RuntimeError: Event loop is
    // closed` and gets dumped as a traceback from inside the dependency, once
    // per handed-over call. Nothing here can catch that after the fact, so
    // check before handing the call over at all. One `is_closed()` per
    // handover, against building a `Call` and driving a coroutine.
    let loop_usable = attach_if_running(|py| {
        locals
            .event_loop(py)
            .call_method0("is_closed")
            .and_then(|closed| closed.extract::<bool>())
            .map(|closed| !closed)
            // An event loop that cannot answer `is_closed()` is not one to
            // dispatch onto either.
            .unwrap_or(false)
    });
    if loop_usable != Some(true) {
        return;
    }

    let scoped = pyo3_async_runtimes::tokio::scope(locals, async move {
        let awaitable = attach_if_running(|py| -> PyResult<Option<_>> {
            let py_call = Bound::new(py, Call { inner: call })?;
            call_handler(py, &handler, (py_call,).into_pyobject(py)?, &closed)
        })?;
        Some(match awaitable {
            Ok(Some(future)) => future.await.map(|_| ()),
            Ok(None) => Ok(()),
            Err(error) => Err(error),
        })
    })
    .await;
    // Printing a traceback is itself a Python call, and this one runs after the
    // handler has already awaited — the widest window for shutdown to have
    // started underneath it. If the interpreter is gone the traceback goes
    // nowhere, which is correct: there is no stderr contract left to honour
    // once the app has finished, and the alternative was the panic this guard
    // exists to remove. `None` from the scope means the handler was never
    // entered at all, for the same reason.
    if let Some(Err(error)) = scoped {
        attach_if_running(|py| {
            // A handler cancelled as the loop shuts down is teardown, not a
            // failure. asyncio does not print a traceback for a cancelled task
            // and neither should this: with calls in flight it turns every
            // clean exit into a wall of CancelledError, one per call, which is
            // the same "the exit reason is buried under noise the app did not
            // cause" problem as the panic above.
            if !error.is_instance_of::<pyo3::exceptions::asyncio::CancelledError>(py) {
                error.print(py);
            }
        });
    }
}

// ---------------------------------------------------------------------------
// ControlServer pyclass (per-call-connect mode — siphon dials the app)
// ---------------------------------------------------------------------------

struct ServerInner {
    config: ServerConfig,
    server: tokio::sync::Mutex<Option<Arc<SipServer>>>,
    handler: Mutex<Option<Py<PyAny>>>,
    local_addr: Mutex<Option<String>>,
    /// Set by `close()`: no further call is handed to the handler.
    closed: Arc<AtomicBool>,
}

/// The per-call-connect control server: **siphon dials the app**, so this is a
/// WebSocket server. Construct it, register a handler with `@server.on_call`,
/// then `await server.serve()`. Each accepted connection owns exactly one call;
/// the first frame is a pushed `StasisStart` (no `hello`).
#[pyclass(module = "siphon_control", name = "ControlServer")]
struct ControlServer {
    inner: Arc<ServerInner>,
}

#[pymethods]
impl ControlServer {
    #[new]
    #[pyo3(signature = (app, token, bind=None, reply_timeout_ms=10_000))]
    fn new(
        app: String,
        token: String,
        bind: Option<String>,
        reply_timeout_ms: u64,
    ) -> PyResult<Self> {
        let bind = bind.unwrap_or_else(|| "0.0.0.0:8790".to_string());
        let listen: SocketAddr = bind.parse().map_err(|error| {
            PyValueError::new_err(format!("invalid bind address {bind:?}: {error}"))
        })?;
        let mut config = ServerConfig::new(listen, app, token);
        config.reply_timeout = Duration::from_millis(reply_timeout_ms);
        Ok(Self {
            inner: Arc::new(ServerInner {
                config,
                server: tokio::sync::Mutex::new(None),
                handler: Mutex::new(None),
                local_addr: Mutex::new(None),
                closed: Arc::new(AtomicBool::new(false)),
            }),
        })
    }

    /// Register the per-call handler. Usable as a decorator: `@server.on_call`.
    /// Reuses the SAME `Call` handle + dispatch as `ControlClient.on_call`.
    fn on_call(&self, py: Python<'_>, handler: Py<PyAny>) -> Py<PyAny> {
        *lock(&self.inner.handler) = Some(handler.clone_ref(py));
        handler
    }

    /// Bind the listener (idempotent). Returns an awaitable resolving to the
    /// bound address string, e.g. `"127.0.0.1:54321"` — useful when binding to
    /// port `0` to learn the ephemeral port before siphon dials in.
    fn bind<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = Arc::clone(&self.inner);
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            ensure_server(&inner).await?;
            Ok(lock(&inner.local_addr).clone())
        })
    }

    /// The bound address once [`ControlServer::bind`] (or `serve`) has run, else
    /// `None`. When constructed with a port-`0` bind, this is where siphon dials.
    #[getter]
    fn local_addr(&self) -> Option<String> {
        lock(&self.inner.local_addr).clone()
    }

    /// Bind (if needed), register the handler bridge, then run the accept loop
    /// forever — accepting each per-call dial siphon makes. Runs until the
    /// awaitable is cancelled or the listener fails.
    fn serve<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        self.serve_impl(py)
    }

    /// Alias for [`ControlServer::serve`].
    fn run<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        self.serve_impl(py)
    }

    /// Drop the registered handler, so no further accepted call is dispatched
    /// into Python, one accepted while `serve()` is still running included.
    /// Same reasoning as [`ControlClient::close`]: close before the
    /// interpreter goes away rather than leaving dispatches in flight for the
    /// lifecycle guard to decline.
    fn close(&self) {
        self.inner.closed.store(true, Ordering::SeqCst);
        *lock(&self.inner.handler) = None;
    }

    /// `async with ControlServer(...) as server:` — closes on the way out,
    /// including on an exception or a cancellation.
    fn __aenter__<'py>(slf: Bound<'py, Self>, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let slf = slf.unbind();
        pyo3_async_runtimes::tokio::future_into_py(py, async move { Ok(slf) })
    }

    #[pyo3(signature = (*_args))]
    fn __aexit__<'py>(
        &self,
        py: Python<'py>,
        _args: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        self.close();
        pyo3_async_runtimes::tokio::future_into_py(py, async move { Ok(false) })
    }
}

impl ControlServer {
    fn serve_impl<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = Arc::clone(&self.inner);
        // Capture the running loop's task locals *now* (on the Python thread) so
        // the handler bridge can drive Python coroutines from Rust.
        let locals = pyo3_async_runtimes::tokio::get_current_locals(py)?;
        let handler = lock(&self.inner.handler).as_ref().map(|h| h.clone_ref(py));
        // Serving is what opens a server: one served again after a `close()`
        // dispatches again.
        let closed = Arc::clone(&self.inner.closed);
        closed.store(false, Ordering::SeqCst);
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let server = ensure_server(&inner).await?;
            if let Some(handler) = handler {
                install_server_handler_bridge(&server, handler, locals, closed);
            }
            server.run().await.map_err(to_pyerr)?;
            Ok(())
        })
    }
}

/// Bind the underlying [`SipServer`] once, caching it + its bound address.
async fn ensure_server(inner: &Arc<ServerInner>) -> PyResult<Arc<SipServer>> {
    let mut guard = inner.server.lock().await;
    if let Some(server) = guard.as_ref() {
        return Ok(Arc::clone(server));
    }
    let server = Arc::new(
        SipServer::bind(inner.config.clone())
            .await
            .map_err(to_pyerr)?,
    );
    let bound = server.local_addr().map_err(to_pyerr)?;
    *lock(&inner.local_addr) = Some(bound.to_string());
    *guard = Some(Arc::clone(&server));
    Ok(server)
}

/// Bridge the stored Python handler to the SIP server, reusing the same
/// per-call dispatch as the inbound client (identical `Call` + coroutine drive).
fn install_server_handler_bridge(
    server: &SipServer,
    handler: Py<PyAny>,
    locals: TaskLocals,
    closed: Arc<AtomicBool>,
) {
    server.set_call_handler(move |call: RustCall| {
        // Same detached-task lifetime as the client bridge above — guard the
        // attach for the same reason.
        let handler = attach_if_running(|py| handler.clone_ref(py));
        let locals = locals.clone();
        let closed = closed.clone();
        async move {
            if let Some(handler) = handler {
                dispatch_to_python(handler, locals, call, closed).await;
            }
            Ok(())
        }
    });
}

// ---------------------------------------------------------------------------
// Transfer-outcome helpers
// ---------------------------------------------------------------------------
//
// `next_event()` hands back a plain ``{"kind": ..., "payload": ...}`` dict, so
// unlike the Rust client there is no `CallEvent` to hang methods off. These are
// the module-level twins of `CallEvent::is_transfer_final` /
// `CallEvent::transfer_outcome` and of TypeScript's `isTransferFinal`, and they
// exist so an application does not have to hardcode the wire strings — which is
// exactly the thing that rots in silence when the event set grows.

/// Whether an event kind ends a transfer this app asked for.
///
/// Exactly one such event arrives per ``refer()`` / ``transfer()``, so this is
/// the signal to stop waiting. The verb's own reply says only that the REFER
/// went on the wire: RFC 3515 §2.4.4 delivers the outcome afterwards, on the
/// implicit subscription, as zero or more ``TransferProgress`` and then one
/// ``TransferCompleted`` / ``TransferFailed``.
///
/// ```python
/// await call.transfer("sip:agent@example.test")
/// async for event in call.events():
///     if siphon_control.is_transfer_final(event["kind"]):
///         outcome = siphon_control.transfer_outcome(event)
///         break
/// ```
#[pyfunction]
fn is_transfer_final(kind: &str) -> bool {
    matches!(kind, "TransferCompleted" | "TransferFailed")
}

/// The transfer verdict carried by an event, or ``None`` if it is not one.
///
/// Accepts an event dict as ``next_event()`` returns it and yields its
/// ``payload`` for ``TransferProgress`` / ``TransferCompleted`` /
/// ``TransferFailed`` — ``stage``, ``refer_to``, ``status``, ``reason``,
/// ``attempt``. Anything else, including a `TransferRequested` (an *inbound*
/// REFER somebody else asked for, not a verdict on one of ours), gives ``None``.
#[pyfunction]
fn transfer_outcome(py: Python<'_>, event: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let kind: Option<String> = event
        .get_item("kind")
        .ok()
        .and_then(|value| value.extract().ok());
    let is_outcome = matches!(
        kind.as_deref(),
        Some("TransferProgress" | "TransferCompleted" | "TransferFailed")
    );
    if !is_outcome {
        return Ok(py.None());
    }
    match event.get_item("payload") {
        Ok(payload) => Ok(payload.unbind()),
        Err(_) => Ok(py.None()),
    }
}

// ---------------------------------------------------------------------------
// Module init
// ---------------------------------------------------------------------------

#[pymodule]
#[pyo3(name = "siphon_control")]
fn siphon_control(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<ControlClient>()?;
    module.add_class::<ControlServer>()?;
    module.add_class::<Call>()?;
    module.add_class::<credentials::Credentials>()?;
    module.add("ControlError", module.py().get_type::<ControlError>())?;
    module.add_function(wrap_pyfunction!(is_transfer_final, module)?)?;
    module.add_function(wrap_pyfunction!(transfer_outcome, module)?)?;

    // Stop driving Python from the tokio runtime once shutdown begins. The
    // runtime outlives the interpreter and nothing joins its tasks, so without
    // this a callback landing during teardown reaches `Python::attach` on a
    // dead interpreter and panics — see `attach_if_running`. `atexit` is the
    // right hook because it runs while Python is still fully alive, ahead of
    // finalization rather than racing it.
    let mark = wrap_pyfunction!(_mark_interpreter_going_away, module)?;
    module
        .py()
        .import("atexit")?
        .call_method1("register", (&mark,))?;
    module.add("_mark_interpreter_going_away", mark)?;
    module.add(
        "__all__",
        PyList::new(
            module.py(),
            [
                "ControlClient",
                "ControlServer",
                "Call",
                "ControlError",
                "Credentials",
                "is_transfer_final",
                "transfer_outcome",
            ],
        )?,
    )?;
    Ok(())
}
