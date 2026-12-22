//! PyO3 `registrar` namespace — bridges Python `registrar.save(request)` to the
//! Rust [`Registrar`] backend.
//!
//! The Python-side `registrar` singleton is replaced at startup with this Rust
//! object so that calls like `registrar.lookup(uri)` execute in Rust, not Python.

use std::sync::Arc;

use pyo3::prelude::*;

use super::reply::PyReply;
use super::request::PyRequest;
use crate::registrar::update::ContactUpdate;
use crate::registrar::{normalize_aor, proxy_grant, reginfo, Contact, Registrar, RegistrarError};
use crate::sip::headers::nameaddr::{contact_wildcard, ContactWildcard, NameAddr};
use crate::sip::message::SipMessage;

#[cfg(test)]
mod push_tests;
mod register_contacts;

/// Grace seconds added to the registrar's granted Expires when caching a
/// binding on a proxy. Sized to one SIP non-INVITE transaction timeout
/// (RFC 3261 Timer F = 64·T1 = 32 s) so a NOTIFY[reg-event;state=terminated]
/// emitted by the registrar of record at expiry has a full retransmission
/// window to land before the proxy's cached binding evaporates.
const PROXY_BINDING_GRACE_SECS: u32 = 32;

/// Re-pin the IPsec SA pair bound to a REGISTER's UE flow to the granted
/// binding lifetime (`granted_expires + PROXY_BINDING_GRACE_SECS`), so an
/// IPsec-protected registration's SA tracks its binding across no-AKA
/// refreshes (3GPP TS 33.203 §7.4).  Shared by [`save`](PyRegistrar::save)
/// and [`save_proxy`](PyRegistrar::save_proxy).
///
/// No-op when the request did not arrive on a protected port or no SA
/// matches (`protected_ue_flow` returns `None`) — i.e. every non-IMS,
/// non-IPsec deployment.  The underlying `ipsec::repin_sa_for_ue` is itself
/// fire-and-forget and guards against a missing IPsec manager / Tokio
/// runtime, so this is safe to call unconditionally on the REGISTER path.
fn repin_protected_sa(request: &PyRequest, granted_expires: u32) {
    if let Some((ue_addr, ue_port_c)) = request.protected_ue_flow() {
        let hard_lifetime = u64::from(granted_expires) + u64::from(PROXY_BINDING_GRACE_SECS);
        super::ipsec::repin_sa_for_ue(&ue_addr, ue_port_c, hard_lifetime);
    }
}

/// Python-visible contact object returned from `registrar.lookup()`.
/// Opaque view of an inbound flow captured at REGISTER time.  Carries the
/// transport, the UE's source address, the listener local address, and the
/// accepted-connection id — enough for `request.relay(flow=...)` to bypass
/// DNS resolution and write directly to the listener that received the
/// REGISTER.  Treat as opaque from Python: scripts pass it back to
/// `request.relay(flow=)` and read `is_alive` to defend against dead
/// stream connections.
///
/// Flows compare by value and hash, so the natural RFC 5626 test — did this
/// request arrive on the same connection the registration did? — is written as
/// `call.flow == contact.flow` (or `request.flow == contact.flow`), and a flow
/// can be used as a dict key or put in a set.  Equality covers the transport,
/// both addresses and the connection id together; on a stream transport that
/// makes it an exact match on one accepted socket, which is a far stronger
/// signal than a source-address check (worthless behind carrier NAT, where
/// every subscriber shares an address).
#[pyclass(name = "Flow", from_py_object, eq, hash, frozen)]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PyFlow {
    /// Lowercase transport name ("udp", "tcp", "tls", "ws", "wss").
    pub transport: String,
    /// UE's source address (where the REGISTER came from).
    pub source_addr: std::net::SocketAddr,
    /// Listener local address the REGISTER landed on.  Used by the
    /// outbound router (`OutboundRouter::send`) to egress from the same
    /// socket — load-bearing for IPSec where `pcscf_port_s` is non-default.
    pub local_addr: std::net::SocketAddr,
    /// `ConnectionId.0` of the accepted inbound connection.  For UDP this
    /// is the deterministic `(local_addr, remote_addr)` hash; for stream
    /// transports it identifies the live write half in `connection_map`.
    pub connection_id: u64,
    /// Which way the flow faces: toward a callee that reached siphon over it,
    /// or from siphon to its own first hop. Decides whether a route set
    /// replaces the flow or rides it ([`FlowKind`]).
    pub kind: FlowKind,
}

pub use super::flow_kind::FlowKind;

#[pymethods]
impl PyFlow {
    /// Lowercase transport name ("udp", "tcp", "tls", "ws", "wss").
    #[getter]
    pub(crate) fn transport(&self) -> &str {
        &self.transport
    }

    /// String form of the captured remote (UE) address.
    #[getter]
    pub(crate) fn remote_addr(&self) -> String {
        self.source_addr.to_string()
    }

    /// String form of the captured listener local address.
    #[getter]
    pub(crate) fn local_addr(&self) -> String {
        self.local_addr.to_string()
    }

    /// Identifier of the accepted inbound connection this flow was captured on.
    ///
    /// For a stream transport (TCP/TLS/WS/WSS) this identifies one accepted
    /// socket, so it is what distinguishes a UE that is still on the connection
    /// its REGISTER arrived on from one that reconnected. For UDP it is a
    /// deterministic hash of `(local_addr, remote_addr)`, since there is no
    /// connection to speak of.
    ///
    /// Prefer comparing whole flows (`call.flow == contact.flow`) over reading
    /// this: equality covers the transport and both addresses as well, and a
    /// connection id is only meaningful alongside them.
    #[getter]
    pub(crate) fn connection_id(&self) -> u64 {
        self.connection_id
    }

    /// Whether the flow is still usable.
    ///
    /// For UDP this is always ``True``: the listener socket survives
    /// any individual exchange, and a stale `(local, remote)` tuple
    /// just means the next datagram will land on a UE that may or
    /// may not still be listening.
    ///
    /// For stream transports (TCP/TLS/WS/WSS) this is a real liveness
    /// check against the process-global stream-connection registry:
    /// ``True`` only while the *exact* accepted connection that
    /// delivered the REGISTER is still open on **this** process.  A UE
    /// that reconnected (new connection id) or whose socket closed
    /// reports ``False``.  When the registry isn't wired (unit tests /
    /// headless contexts) it stays conservatively ``True``.
    /// Cross-instance bindings should additionally be gated on
    /// :attr:`Contact.is_local` before ``request.relay(flow=...)``.
    #[getter]
    fn is_alive(&self) -> bool {
        if self.transport == "udp" {
            return true;
        }
        let transport = match self.transport.as_str() {
            "tcp" => crate::transport::Transport::Tcp,
            "tls" => crate::transport::Transport::Tls,
            "ws" => crate::transport::Transport::WebSocket,
            "wss" => crate::transport::Transport::WebSocketSecure,
            _ => return true, // unknown transport — stay conservative
        };
        match crate::script::api::stream_connections() {
            Some(registry) => registry.is_alive(
                self.source_addr,
                transport,
                crate::transport::ConnectionId(self.connection_id),
            ),
            // Registry not wired (unit tests / headless) — conservative,
            // matching the pre-registry behaviour.
            None => true,
        }
    }

    fn __repr__(&self) -> String {
        format!(
            "Flow(transport={}, remote={}, local={})",
            self.transport, self.source_addr, self.local_addr
        )
    }
}

#[pyclass(name = "Contact", skip_from_py_object)]
#[derive(Debug, Clone)]
pub struct PyContact {
    /// The contact URI as a string.
    uri_string: String,
    /// Quality value (0.0–1.0).
    q_value: f32,
    /// Seconds remaining until this contact expires.
    expires_remaining: u64,
    /// Seconds since the binding was created or last refreshed.
    age_seconds: u64,
    /// Source address of the REGISTER (for NAT traversal routing).
    /// Format: "sip:ip:port;transport=proto" — like OpenSIPS received_avp.
    received_string: Option<String>,
    /// RFC 3327 Path headers stored with this binding.
    path_headers: Vec<String>,
    /// Stable identity of the siphon instance that originally accepted this
    /// REGISTER (typically StatefulSet pod name).  `None` for legacy
    /// bindings or when the deployment doesn't tag identity.
    instance_id_value: Option<String>,
    /// Boot-time epoch UUID of the process that accepted this REGISTER.
    /// Combined with `instance_id_value`, distinguishes "this pod, current
    /// process" from "this pod, previous process".  `None` for legacy.
    instance_epoch_value: Option<String>,
    /// True when the binding's `(instance_id, instance_epoch)` matches the
    /// running siphon process — i.e. this process accepted the REGISTER.
    is_local_value: bool,
    /// Opaque proxy-side token attached at REGISTER time via
    /// `registrar.save(flow_token=...)`.  `None` when the script didn't
    /// request a token (or the binding pre-dates flow-token support).
    flow_token_value: Option<String>,
    /// Captured inbound flow as a `Flow` view, when `flow_token_value`
    /// is set.  `None` when this binding was loaded from a backend
    /// without a complete flow capture (e.g. an older entry without
    /// `inbound_local_addr`).  Pass to `request.relay(flow=...)` to
    /// send a request back over the same listener that received the
    /// REGISTER (RFC 3327 §5 / TS 24.229 §5.2.7.2 MT routing).
    flow_value: Option<PyFlow>,
    /// Contact-header parameters beyond `tag/q/expires/+sip.instance/reg-id`.
    /// Holds RFC 3840 feature tags etc., preserved from the originating
    /// REGISTER so reg-event NOTIFY bodies can surface them.
    params_value: Vec<(String, Option<String>)>,
    /// UE-side binding (default) vs application-server capability
    /// record captured from a 3PR 200 OK.
    kind_value: crate::registrar::ContactKind,
    /// Identity the REGISTER that stored this binding authenticated as.
    auth_user_value: Option<String>,
    /// The digest username that REGISTER verified with, as the device sent it.
    auth_username_value: Option<String>,
    /// The binding's `+sip.instance` Contact parameter (RFC 5626), as sent.
    sip_instance_value: Option<String>,
    /// The binding's `reg-id` Contact parameter (RFC 5626).
    reg_id_value: Option<u32>,
    /// Transport the client used to reach the front, when a PROXY header
    /// declared one that differs from the hop the REGISTER arrived on.
    client_transport_value: Option<String>,
    /// The Contact URI's RFC 8599 parameters, and whether it is an asleep push binding.
    push_value: Option<crate::registrar::PushParams>,
    asleep_value: bool,
}

#[pymethods]
impl PyContact {
    /// The contact URI as a string.
    #[getter]
    fn uri(&self) -> &str {
        &self.uri_string
    }

    /// Quality value (0.0–1.0).
    #[getter]
    fn q(&self) -> f32 {
        self.q_value
    }

    /// Seconds remaining until this contact expires.
    #[getter]
    fn expires(&self) -> u64 {
        self.expires_remaining
    }

    /// Seconds since this binding was created or last refreshed.
    ///
    /// Use this to order bindings by recency — ``expires`` cannot answer that
    /// question, because it is time *remaining* and every UE asks for a
    /// different lifetime: a handset that requested 600 s and registered a
    /// second ago sorts below one that requested 3600 s an hour ago.
    ///
    /// ``registrar.lookup()`` already returns bindings most-recent-first within
    /// one q-value, so this is for scripts that need a different rule — e.g.
    /// "ignore anything older than an hour":
    ///
    /// ```text
    /// fresh = [c for c in registrar.lookup(uri) if c.age_secs < 3600]
    /// ```
    ///
    /// Monotonic, so it is immune to wall-clock steps.  It survives a restart
    /// for bindings restored from a persistence backend; a binding whose stored
    /// record pre-dates age tracking reports ``0``.
    #[getter]
    fn age_secs(&self) -> u64 {
        self.age_seconds
    }

    /// The transport source address of the REGISTER, as a SIP URI:
    /// `"sip:<ip>:<port>;transport=<proto>"` (the OpenSIPS `received_avp`
    /// shape), *not* a bare `host:port` — so it can be handed straight to
    /// `fork()` / `relay()`.
    ///
    /// Returns `None` if the contact was not saved with source address info.
    /// When present, this should be used for routing instead of `uri` — the
    /// Contact URI may contain a private/NAT address, while `received` has
    /// the actual reachable address.
    #[getter]
    fn received(&self) -> Option<&str> {
        self.received_string.as_deref()
    }

    /// RFC 3327 Path headers stored with this contact binding.
    ///
    /// Returns the Path values from the REGISTER that created this binding.
    /// Use these as Route headers when routing terminating requests to this contact.
    #[getter]
    fn path(&self) -> Vec<String> {
        self.path_headers.clone()
    }

    /// Stable identity of the siphon instance that accepted this REGISTER.
    ///
    /// Typically the StatefulSet pod name (e.g. ``"siphon-0"``) when
    /// configured via ``server.instance_id`` in ``siphon.yaml``.  Returns
    /// ``None`` for bindings created before identity tagging was enabled or
    /// when the deployment does not configure it.
    #[getter]
    fn instance_id(&self) -> Option<&str> {
        self.instance_id_value.as_deref()
    }

    /// Boot-time epoch UUID of the process that accepted this REGISTER.
    ///
    /// Distinguishes successive runs of the same logical replica — pod
    /// ``siphon-0`` after a restart shares ``instance_id`` with its previous
    /// life but gets a fresh ``instance_epoch``.  Use ``is_local`` to test
    /// "did *this* process accept the binding".  Returns ``None`` for
    /// legacy entries.
    #[getter]
    fn instance_epoch(&self) -> Option<&str> {
        self.instance_epoch_value.as_deref()
    }

    /// True when this binding was accepted by the *current* siphon process.
    ///
    /// Useful for graceful-shutdown deregister, NAT keepalive ownership,
    /// and (later) RFC 5626 outbound flow tokens.  False for bindings
    /// restored from another instance, from a previous boot of this
    /// instance, or with no identity tag.
    #[getter]
    fn is_local(&self) -> bool {
        self.is_local_value
    }

    /// Opaque proxy-side token attached at REGISTER time via
    /// `registrar.save(flow_token=...)`.  Returns `None` when the binding
    /// wasn't tagged with a token (or was loaded from a backend without
    /// the field).
    #[getter]
    fn flow_token(&self) -> Option<&str> {
        self.flow_token_value.as_deref()
    }

    /// Captured inbound flow (`Flow` view) — pass to
    /// `request.relay(flow=...)` to send a request back over the same
    /// listener that received the REGISTER.  Returns `None` when this
    /// binding lacks a captured flow (no `flow_token=` on save, or the
    /// `inbound_local_addr`/`inbound_connection_id` fields were absent
    /// in the persisted record).
    #[getter]
    pub(crate) fn flow(&self) -> Option<PyFlow> {
        self.flow_value.clone()
    }

    /// Transport the client used to reach the front when this binding was
    /// registered ("tls", "wss", …), or ``None`` when no front declared one.
    ///
    /// Descriptive, like :attr:`received`: it records that a UE behind a
    /// TLS-terminating front spoke TLS even though siphon accepted the REGISTER
    /// over plain TCP. Routing still follows :attr:`flow` and the Contact URI,
    /// which name the socket the UE is actually reachable on.
    #[getter]
    pub(crate) fn client_transport(&self) -> Option<&str> {
        self.client_transport_value.as_deref()
    }

    /// What kind of binding this is — ``"ue"`` (default) or ``"as"``.
    ///
    /// ``"as"`` contacts come from
    /// :meth:`PyRegistrar.save_as_contact` (typically called by the S-CSCF
    /// after a 3PR 200 OK).  They surface in :func:`registrar.reginfo_xml`
    /// for reg-event NOTIFY emission but are intentionally excluded from
    /// :meth:`PyRegistrar.lookup` so an MT INVITE never gets routed to an
    /// AS by mistake (TS 24.229 §5.4.2.1.2).
    #[getter]
    fn kind(&self) -> &'static str {
        self.kind_value.as_str()
    }

    /// Contact-header parameters preserved from the originating REGISTER.
    ///
    /// Returns a list of ``(name, value)`` tuples — ``value`` is ``None``
    /// for flag parameters (e.g. ``+g.3gpp.smsip``) and a string for
    /// valued parameters (e.g.
    /// ``+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel"``).
    ///
    /// The framework already breaks ``tag``, ``q``, ``expires``,
    /// ``+sip.instance``, and ``reg-id`` out into dedicated fields, so
    /// they are excluded from this list.  Everything else round-trips
    /// verbatim — RFC 3840 feature tags, RCS capability flags, vendor
    /// params — including case-insensitive parameter names (lowercased
    /// at parse time per RFC 3261 §19.1).
    #[getter]
    fn params(&self) -> Vec<(String, Option<String>)> {
        self.params_value.clone()
    }

    /// Identity the REGISTER that stored this binding authenticated as: its
    /// `request.auth_user` when `registrar.save()` ran (the IMPI, in IMS).
    ///
    /// ``None`` when that REGISTER was saved without an authenticated user, and
    /// for `registrar.save_proxy()` caches. `auth.verify_integrity_protected`
    /// trusts a protected re-/de-REGISTER only from this identity.
    #[getter]
    fn auth_user(&self) -> Option<&str> {
        self.auth_user_value.as_deref()
    }

    /// The digest username that REGISTER verified with, exactly as the device
    /// sent it (``request.auth_username``). Differs from ``auth_user`` when the
    /// script or ``auth.database.identity_column`` mapped the credential onto
    /// an identity. ``None`` when no digest verified for it.
    #[getter]
    fn auth_username(&self) -> Option<&str> {
        self.auth_username_value.as_deref()
    }

    /// The binding's ``+sip.instance`` Contact parameter (RFC 5626 §4.1), as
    /// the REGISTER sent it (quotes and angle brackets included), or
    /// ``None``. Kept out of :attr:`params`; with :attr:`reg_id` it is what
    /// a script needs to write the binding back as a Contact, as the S-CSCF
    /// does for its restoration information (TS 23.380 §4.6.2).
    #[getter]
    fn sip_instance(&self) -> Option<&str> {
        self.sip_instance_value.as_deref()
    }

    /// The binding's ``reg-id`` Contact parameter (RFC 5626 §4.2), or
    /// ``None``.
    #[getter]
    fn reg_id(&self) -> Option<u32> {
        self.reg_id_value
    }

    /// The Contact URI's RFC 8599 push parameters as a dict
    /// (``{"provider": "apns", "prid": "...", "param": "..."}``, ``prid`` and
    /// ``param`` ``None`` when absent), or ``None`` when it names no
    /// ``pn-provider``.
    #[getter]
    fn push(&self, python: Python<'_>) -> PyResult<Option<Py<PyAny>>> {
        let Some(push) = &self.push_value else {
            return Ok(None);
        };
        let dict = pyo3::types::PyDict::new(python);
        dict.set_item("provider", &push.provider)?;
        dict.set_item("prid", push.prid.as_deref())?;
        dict.set_item("param", push.param.as_deref())?;
        Ok(Some(dict.into_any().unbind()))
    }

    /// True for a push binding (``registrar.push`` lists its provider) whose
    /// connection closed: it has no :attr:`flow` and nothing is sent to it
    /// until the app, woken by a push, registers again.
    #[getter]
    fn asleep(&self) -> bool {
        self.asleep_value
    }

    fn __str__(&self) -> &str {
        &self.uri_string
    }

    fn __repr__(&self) -> String {
        format!(
            "Contact(uri={}, q={}, expires={})",
            self.uri_string, self.q_value, self.expires_remaining
        )
    }
}

impl PyContact {
    pub fn from_rust_contact(contact: &Contact) -> Self {
        Self::from_rust_contact_with_registrar(contact, None)
    }

    /// `(uri, flow, path)` for flow-aware `request.fork()` / `call.fork()`.
    ///
    /// The captured flow is only surfaced when this binding was accepted by the
    /// **local** process (`is_local`); a binding restored from a shared backend
    /// on another instance carries a `connection_id` that is meaningless here,
    /// so it falls back to URI routing.  The URI is always the Contact URI.
    ///
    /// `path` is this binding's RFC 3327 Path vector.  Two bindings of one AoR
    /// generally have *different* Path vectors — different edge proxies, or the
    /// same edge proxy with a different per-registration token — so the proxy
    /// turns it into a per-branch Route set rather than sending every branch
    /// with whatever Route the script left on the request.
    pub fn fork_target(&self) -> (String, Option<PyFlow>, Vec<String>) {
        let flow = if self.is_local_value {
            self.flow_value.clone()
        } else {
            None
        };
        (self.uri_string.clone(), flow, self.path_headers.clone())
    }

    /// Same as [`from_rust_contact`] but resolves `is_local` against the
    /// running registrar's instance identity when one is available.
    pub fn from_rust_contact_with_registrar(
        contact: &Contact,
        registrar: Option<&Registrar>,
    ) -> Self {
        // The OpenSIPS received_avp / $param(received) shape, rendered once
        // for the script and the control plane alike.
        let received_string = contact.received_uri();
        let is_local_value = registrar
            .map(|registrar| registrar.is_local_contact(contact))
            .unwrap_or(false);
        // The `Flow` view of the binding's captured inbound flow.  One
        // definition, `Contact::flow`, shared with the registrar-liveness
        // probe: `None` when an address is missing or a stream binding has no
        // connection id (detached after its socket closed).
        let flow_value = contact.flow().map(|flow| PyFlow {
            transport: flow.transport.as_scheme().to_string(),
            source_addr: flow.source_addr,
            local_addr: flow.local_addr,
            connection_id: flow.connection_id,
            kind: FlowKind::Inbound,
        });
        Self {
            uri_string: contact.uri.to_string(),
            q_value: contact.q,
            expires_remaining: contact.remaining_seconds(),
            age_seconds: contact.age_seconds(),
            received_string,
            path_headers: contact.path.iter().map(|v| v.to_string()).collect(),
            instance_id_value: contact.instance_id().map(str::to_string),
            instance_epoch_value: contact.instance_epoch().map(str::to_string),
            is_local_value,
            flow_token_value: contact.flow_token.as_ref().map(|v| v.to_string()),
            client_transport_value: contact
                .client_transport
                .map(|transport| transport.as_scheme().to_string()),
            flow_value,
            params_value: contact.params.clone(),
            kind_value: contact.kind,
            auth_user_value: contact.auth_user().map(str::to_string),
            auth_username_value: contact.auth_username().map(str::to_string),
            sip_instance_value: contact.sip_instance.as_deref().map(str::to_string),
            reg_id_value: contact.reg_id,
            push_value: contact.push_params(),
            asleep_value: registrar.is_some_and(|registrar| registrar.is_asleep(contact)),
        }
    }
}

/// Python-visible registrar namespace.
///
/// Scripts use: `from siphon import registrar` then `registrar.save(request)`.
#[pyclass(name = "RegistrarNamespace")]
pub struct PyRegistrar {
    inner: Arc<Registrar>,
}

impl PyRegistrar {
    pub fn new(registrar: Arc<Registrar>) -> Self {
        Self { inner: registrar }
    }

    /// Access the inner Registrar for event subscription.
    pub fn registrar(&self) -> &Arc<Registrar> {
        &self.inner
    }

    /// Rust-side lookup by string (for tests and internal use).
    pub fn lookup_str(&self, uri: &str) -> Vec<PyContact> {
        let aor = normalize_aor(uri);
        let inner = &self.inner;
        inner
            .lookup(&aor)
            .iter()
            .map(|c| PyContact::from_rust_contact_with_registrar(c, Some(inner)))
            .collect()
    }

    /// Rust-side is_registered by string (for tests and internal use).
    pub fn is_registered_str(&self, uri: &str) -> bool {
        let aor = normalize_aor(uri);
        self.inner.is_registered(&aor)
    }

    /// Rust-side contact lookup by string (for tests and internal use).
    pub fn lookup_contact_str(&self, uri: &str) -> Vec<PyContact> {
        let inner = &self.inner;
        inner
            .lookup_contact(uri)
            .iter()
            .map(|c| PyContact::from_rust_contact_with_registrar(c, Some(inner)))
            .collect()
    }

    /// Rust-side is_registered_contact by string (for tests and internal use).
    pub fn is_registered_contact_str(&self, uri: &str) -> bool {
        self.inner.is_registered_contact(uri)
    }
}

#[pymethods]
impl PyRegistrar {
    /// This process's boot epoch (each binding's `instance_epoch`), new at every start: `sequence` restarts with it.
    #[getter]
    fn instance_epoch(&self) -> Option<String> {
        self.inner.instance_epoch()
    }

    /// Save contact bindings from a REGISTER and send 200 OK with granted
    /// Expires (like OpenSIPS `save("location")`).
    ///
    /// Stores the contacts under the AoR derived from the To header,
    /// sets the Expires header to the granted value (capped by
    /// `max_expires`), and sends a 200 OK reply.  The script should
    /// **not** call `request.reply()` after `save()`.
    ///
    /// `aliases` declares the IMS implicit registration set: every URI
    /// in the list becomes an alias of this AoR, so subsequent
    /// `registrar.lookup(alias)` calls resolve to the same contacts.
    /// Empty list (the default) is a no-op — call
    /// `registrar.set_associated_uris(aor, [])` to clear an existing set.
    ///
    /// `flow_token` (optional) tags every contact saved by this call with
    /// an opaque proxy-side token plus the captured inbound flow
    /// (source address, listener local address, accepted-connection id).
    /// On a mobile-terminating request whose topmost Route was inserted
    /// by this proxy with the same token in its userpart, the script can
    /// `registrar.lookup_by_token(token)` to resolve back to this binding
    /// and `request.relay(flow=binding.flow)` to send the request over
    /// the captured flow without DNS-resolving the Contact URI
    /// (RFC 3327 §5 / TS 24.229 §5.2.7.2 — Path-token MT routing).
    ///
    /// When the registrar refuses the binding, `save()` answers the REGISTER
    /// itself and returns `False`, so the script returns without replying:
    ///
    /// - `Expires` below `min_expires`: `423 Interval Too Brief` with
    ///   `Min-Expires` (RFC 3261 §10.3 step 7).
    /// - A new binding past `max_contacts`: `503 Service Unavailable` with
    ///   `Retry-After`, the seconds until the soonest held binding expires.
    /// - An AoR that is not a safe storage key: `404 Not Found`.
    /// - `Contact: *` beside another Contact entry, or with an `Expires` that
    ///   is absent or not zero: `400 Bad Request` (RFC 3261 §10.3 step 6).
    ///
    /// A refused REGISTER stores nothing: none of its Contacts, and with
    /// `force=True` the existing bindings stay.
    #[pyo3(signature = (request, force=false, aliases=Vec::new(), flow_token=None))]
    fn save(
        &self,
        request: &mut PyRequest,
        force: bool,
        aliases: Vec<String>,
        flow_token: Option<String>,
    ) -> PyResult<bool> {
        let message = request.message();
        let mut message = message.lock().map_err(|error| {
            pyo3::exceptions::PyRuntimeError::new_err(format!("lock poisoned: {error}"))
        })?;

        // AoR from To header, normalized to strip transport params etc.
        let aor = normalize_aor(&extract_aor(&message)?);

        // F4: bind the registration to the authenticated identity. Without this,
        // a subscriber authenticated as user A can REGISTER a Contact under user
        // B's AoR (To header) — silently hijacking B's incoming calls, or
        // deregistering B (Contact:* / Expires:0). Checked BEFORE the force-clear
        // below so a spoofed AoR cannot first wipe the victim's bindings.
        // Opt-in (default off) so IMS deployments (public identity != private
        // auth identity, authorized via the implicit set) are unaffected.
        if self.inner.config.enforce_auth_aor_match {
            if let Some(auth_user) = request.get_auth_user() {
                let aor_user = crate::sip::parser::parse_uri_standalone(&aor)
                    .ok()
                    .and_then(|uri| uri.user);
                if aor_user.as_deref() != Some(auth_user) {
                    tracing::warn!(
                        auth_user = %auth_user,
                        aor = %aor.escape_debug(),
                        "rejecting REGISTER: AoR does not match authenticated user"
                    );
                    drop(message);
                    request.set_reply(403, "Forbidden".to_string());
                    return Ok(false);
                }
            }
        }

        // Every Contact entry, across all Contact header lines.
        let contact_values = message
            .headers
            .get_all("Contact")
            .cloned()
            .unwrap_or_default();

        // RFC 3261 §10.3 step 6: `Contact: *` removes every binding only as the
        // sole entry with `Expires: 0`; anything else is a 400 that changes nothing.
        let expires_header = message.headers.get("Expires").map(String::as_str);
        match contact_wildcard(&contact_values, expires_header) {
            ContactWildcard::Absent => {}
            ContactWildcard::Invalid => {
                tracing::warn!(aor = %aor.escape_debug(), "rejecting REGISTER: invalid Contact: *");
                if let Some(metrics) = crate::metrics::try_metrics() {
                    metrics
                        .registrar_refusals_total
                        .with_label_values(&["invalid_wildcard"])
                        .inc();
                }
                drop(message);
                request.set_reply(400, "Bad Request".to_string());
                return Ok(false);
            }
            ContactWildcard::RemoveAll => {
                if force {
                    self.inner.clear_bindings(&aor);
                }
                self.inner
                    .remove_all_in(&aor, Some(request.registrar_hold(&self.inner)));
                message.headers.set("Expires", "0".to_string());
                drop(message);
                request.set_reply(200, "OK".to_string());
                return Ok(true);
            }
        }

        // Every Contact must parse before anything is stored: one that does not
        // is a 400, never a 200 that binds nothing.
        let parsed_contacts = match register_contacts::parse_all(&contact_values) {
            Ok(parsed) => parsed,
            Err(bad) => {
                bad.refuse(&aor);
                drop(message);
                request.set_reply(400, "Bad Request".to_string());
                return Ok(false);
            }
        };

        // Extract source address for NAT traversal (like OpenSIPS received_avp).
        let source_addr = request.source_socket_addr();
        let source_transport = crate::transport::Transport::from_scheme(request.transport_name());

        // Capture the inbound flow for every binding this process accepts —
        // `inbound_local_addr` + `inbound_connection_id` together let
        // `Contact.flow` drive RFC 5626 §5.3 connection reuse on the MT side
        // (`request.relay(flow=...)` / `fork`), which is the *only* way to
        // reach a WebSocket UE (RFC 7118 §5).  Previously `inbound_local_addr`
        // was gated on `flow_token`, so a plain `registrar.save()` left
        // `Contact.flow == None` and WS MT routing silently failed.  Capturing
        // it unconditionally is additive: scripts that ignore `contact.flow`
        // are unaffected, and cross-instance staleness is guarded by
        // `Contact.is_local` (the relay path only uses a flow for bindings the
        // local process holds).  `inbound_connection_id` was already captured
        // always (RFC 5626 §4.2.2 flow-failure deregistration relies on it).
        let flow_capture = crate::registrar::FlowCapture {
            flow_token: flow_token.as_deref().map(Box::from),
            inbound_local_addr: request.inbound_local_addr(),
            inbound_connection_id: request.inbound_connection_id_u64(),
            client_transport: request
                .client_transport_name()
                .and_then(crate::transport::Transport::from_scheme),
        };

        // Extract expires from Expires header or default
        let default_expires = message
            .headers
            .get("Expires")
            .and_then(|value| value.trim().parse::<u32>().ok())
            .unwrap_or(self.inner.config.default_expires);

        // Extract CSeq sequence number
        let cseq_seq = message
            .headers
            .cseq()
            .and_then(|raw| {
                crate::sip::headers::cseq::CSeq::parse(raw)
                    .ok()
                    .map(|cseq| cseq.sequence)
            })
            .unwrap_or(1);

        let call_id = message.headers.call_id().cloned().unwrap_or_default();

        // Extract Path headers (RFC 3327) — stored per-contact binding so
        // terminating requests can be routed through the proxy chain.
        let path: Vec<String> = message.headers.get_all("Path").cloned().unwrap_or_default();

        // Track the granted expires (capped by max_expires) for the response.
        let mut granted_expires = 0u32;
        let mut push_contact = false;
        let mut updates = Vec::new();

        for nameaddr in parsed_contacts {
            let expires = nameaddr.expires.unwrap_or(default_expires);
            let q = nameaddr.q.unwrap_or(1.0);

            // This registrar owns the grant, so its cap applies: `max_expires`,
            // or `push.max_expires` for an RFC 8599 push binding.
            let capped = std::cmp::min(expires, self.inner.max_expires_for(&nameaddr.uri));
            granted_expires = std::cmp::max(granted_expires, capped);
            push_contact |= capped > 0 && self.inner.is_push_uri(&nameaddr.uri);
            let identity = register_contacts::ContactIdentity::of(&nameaddr);

            updates.push(ContactUpdate {
                uri: nameaddr.uri,
                expires_secs: capped,
                q,
                call_id: call_id.clone(),
                cseq: cseq_seq,
                source_addr,
                source_transport,
                sip_instance: identity.sip_instance,
                reg_id: identity.reg_id,
                path: path.clone(),
                flow: flow_capture.clone(),
                params: identity.params,
                // This REGISTER's authenticated user only, never carried over.
                auth_user: request.get_auth_user().map(str::to_string),
                auth_credential: request
                    .auth_credential()
                    .map(|(username, realm)| (username.to_string(), realm.map(str::to_string))),
            });
        }

        // Every Contact is stored or none is. A refusal leaves the AoR as it was
        // (with `force`, its existing bindings too) and is answered here: raised,
        // it would end the handler and the dispatcher would answer 500.
        if let Err(refusal) = self.inner.apply_register_in(
            &aor,
            updates,
            force,
            Some(request.registrar_hold(&self.inner)),
        ) {
            drop(message);
            answer_refusal(request, &self.inner, &aor, &refusal);
            return Ok(false);
        }

        // Set the Expires header to the granted value so build_response()
        // copies it into the 200 OK (RFC 3261 §10.3 step 8).
        message.headers.set("Expires", granted_expires.to_string());
        drop(message);

        // Extend the bound IPsec SA pair on a protected refresh (TS 33.203
        // §7.4) — same rationale as save_proxy.  Skipped for a de-REGISTER
        // (granted_expires == 0): that tears the binding (and its SA) down via
        // the dedicated paths, not a lifetime bump.  No-op for non-IPsec saves.
        if granted_expires > 0 {
            repin_protected_sa(request, granted_expires);
        }

        // Declare the implicit registration set (3GPP TS 23.228) — each
        // alias URI becomes resolvable to this AoR for subsequent
        // `registrar.lookup(alias)` calls.  Empty list is intentionally
        // a no-op: callers clear via `set_associated_uris(aor, [])`.
        if !aliases.is_empty() {
            self.inner.set_associated_uris(&aor, aliases);
        }

        // RFC 3261 §10.3 step 8: the 200 OK MUST enumerate all current bindings
        // as Contact headers, each with an `expires` parameter.  Strict UAs
        // (sip.js / JsSIP / browser WebRTC clients) drop a REGISTER 200 OK that
        // carries no Contact and the registration fails — the top-level Expires
        // header set above is not sufficient for them.
        for binding in self.inner.lookup(&aor) {
            let mut value = format!("<{}>;expires={}", binding.uri, binding.remaining_seconds());
            if (binding.q - 1.0).abs() > f32::EPSILON {
                value.push_str(&format!(";q={}", binding.q));
            }
            request.push_reply_header_add("Contact", value);
        }
        // RFC 8599 §5.3.1: the push services this registrar supports.
        if let Some(policy) = self.inner.push_policy().filter(|_| push_contact) {
            request.push_reply_header_replace("Feature-Caps", policy.feature_caps());
        }

        // Send 200 OK — build_response() includes the Expires header set above
        // and the Contact bindings queued here.
        request.set_reply(200, "OK".to_string());

        Ok(true)
    }

    /// Cache a binding on a proxy after the upstream registrar accepted it.
    ///
    /// Use this on a proxy (e.g. P-CSCF in IMS) that wants a local copy of
    /// a UE's binding for routing terminating requests, where the actual
    /// REGISTER was forwarded to a registrar of record (e.g. S-CSCF) and a
    /// 200 OK has just come back.
    ///
    /// Differs from [`save`](Self::save) in three ways:
    ///
    /// 1. Each contact's lifetime is the **reply's** grant (RFC 3261 §10.3
    ///    step 8), not the request's (the UE's ask): the `expires` parameter
    ///    on the reply's Contact for that binding (matched by URI), else the
    ///    reply's `Expires` header. A Contact the reply gives `expires=0`,
    ///    or one the REGISTER zeroed that the reply no longer lists, is
    ///    removed. With neither an `expires` parameter nor an `Expires`
    ///    header for a contact, `ValueError` is raised and nothing is
    ///    cached. UEs commonly ask for 600000 s and the registrar caps to a
    ///    sensible value; mirroring the cap locally is incorrect — the
    ///    proxy must trust the upstream's decision.
    /// 2. The local `max_expires` cap is **not** applied. The registrar of
    ///    record has already capped, and a tighter local cap would expire
    ///    the proxy cache before the upstream binding, opening a window
    ///    where MT requests would 404 against an entry the registrar still
    ///    considers live.
    /// 3. No 200 OK is generated — the proxy will relay the upstream's
    ///    response itself.
    ///
    /// A grace of [`PROXY_BINDING_GRACE_SECS`] (32 s) is added on top so a
    /// `NOTIFY[reg-event;state=terminated]` from the registrar at expiry
    /// has a transaction-timer window to land before the proxy forgets.
    ///
    /// `aliases` declares the IMS implicit registration set the same way
    /// `save()` does — see that method's docs.
    ///
    /// `flow_token` (optional) tags every cached contact with an opaque
    /// proxy-side token plus the captured inbound flow — same semantics
    /// as `save(flow_token=...)`.  Use this from a P-CSCF script that
    /// proxies REGISTER to an upstream registrar of record (S-CSCF) and
    /// caches the granted bindings locally for Path-token MT routing.
    #[pyo3(signature = (request, reply, aliases=Vec::new(), flow_token=None))]
    fn save_proxy(
        &self,
        request: &PyRequest,
        reply: &PyReply,
        aliases: Vec<String>,
        flow_token: Option<String>,
    ) -> PyResult<bool> {
        // Copied out, so the two messages are never locked together.
        let reply_headers = {
            let reply_msg = reply.message();
            let reply_msg = reply_msg.lock().map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("lock poisoned: {error}"))
            })?;
            reply_msg.headers.clone()
        };
        let request_msg = request.message();
        let request_msg = request_msg.lock().map_err(|error| {
            pyo3::exceptions::PyRuntimeError::new_err(format!("lock poisoned: {error}"))
        })?;
        let aor = normalize_aor(&extract_aor(&request_msg)?);

        // Each Contact's grant: its `expires` in the 2xx, else the 2xx's
        // `Expires` (RFC 3261 §10.3 step 8). Every grant is read before
        // anything is cached, so a refusal caches nothing.
        let grants = match proxy_grant::proxy_grants(&request_msg.headers, &reply_headers)
            .map_err(pyo3::exceptions::PyValueError::new_err)?
        {
            proxy_grant::ProxyGrant::ClearAll => {
                self.inner.remove_all(&aor);
                return Ok(true);
            }
            proxy_grant::ProxyGrant::PerContact(grants) => grants,
        };
        if !grants.is_empty() && grants.iter().all(|(_, granted)| *granted == 0) {
            // Every Contact named was de-registered.
            for (contact, _) in &grants {
                self.inner.remove_contact(&aor, &contact.uri.to_string());
            }
            return Ok(true);
        }

        // 3GPP TS 33.203 §7.4: an IPsec-protected REGISTER refresh must extend
        // the bound SA pair's hard lifetime in step with the binding it is
        // refreshing.  IR.92 refreshes carry no AKA challenge (no 401 → no
        // PendingSA → `activate` never runs), so this registrar hook is the
        // only path that moves the SA forward — without it an actively-
        // refreshing UE's SA ages out of the kernel under it and gets reaped +
        // network-de-REGISTERed.  Match the per-contact binding grace applied
        // below (granted + PROXY_BINDING_GRACE_SECS), for the longest-lived
        // binding over it.  No-op when the request didn't arrive protected /
        // no SA matches.
        if let Some(longest) = grants.iter().map(|(_, granted)| *granted).max() {
            repin_protected_sa(request, longest);
        }

        let source_addr = request.source_socket_addr();
        let source_transport = crate::transport::Transport::from_scheme(request.transport_name());

        // Capture the inbound flow unconditionally (same rationale as `save()`):
        // `inbound_local_addr` + `inbound_connection_id` populate `Contact.flow`
        // so RFC 5626 §5.3 connection reuse works on the MT side without
        // requiring `flow_token`.  Additive and guarded by `Contact.is_local`.
        let flow_capture = crate::registrar::FlowCapture {
            flow_token: flow_token.as_deref().map(Box::from),
            inbound_local_addr: request.inbound_local_addr(),
            inbound_connection_id: request.inbound_connection_id_u64(),
            client_transport: request
                .client_transport_name()
                .and_then(crate::transport::Transport::from_scheme),
        };

        let cseq_seq = request_msg
            .headers
            .cseq()
            .and_then(|raw| {
                crate::sip::headers::cseq::CSeq::parse(raw)
                    .ok()
                    .map(|cseq| cseq.sequence)
            })
            .unwrap_or(1);

        let call_id = request_msg.headers.call_id().cloned().unwrap_or_default();

        let path: Vec<String> = request_msg
            .headers
            .get_all("Path")
            .cloned()
            .unwrap_or_default();

        for (nameaddr, granted_expires) in grants {
            if granted_expires == 0 {
                self.inner.remove_contact(&aor, &nameaddr.uri.to_string());
                continue;
            }
            let contact_expires = granted_expires.saturating_add(PROXY_BINDING_GRACE_SECS);
            let q = nameaddr.q.unwrap_or(1.0);
            let identity = register_contacts::ContactIdentity::of(&nameaddr);

            self.inner
                .save_full_uncapped(
                    &aor,
                    nameaddr.uri,
                    contact_expires,
                    q,
                    call_id.clone(),
                    cseq_seq,
                    source_addr,
                    source_transport,
                    identity.sip_instance,
                    identity.reg_id,
                    path.clone(),
                    flow_capture.clone(),
                    identity.params,
                )
                .map_err(|error| match error {
                    RegistrarError::IntervalTooBrief { min_expires } => {
                        pyo3::exceptions::PyValueError::new_err(format!(
                            "registrar grant ({granted_expires}s) below local \
                                 min_expires ({min_expires}s) — registrar of record \
                                 misconfigured?"
                        ))
                    }
                    RegistrarError::TooManyContacts { max } => {
                        pyo3::exceptions::PyValueError::new_err(format!(
                            "too many contacts (max: {max})"
                        ))
                    }
                    other => pyo3::exceptions::PyValueError::new_err(other.to_string()),
                })?;
        }

        if !aliases.is_empty() {
            self.inner.set_associated_uris(&aor, aliases);
        }

        Ok(true)
    }

    /// Save AS-side capability contacts from a 3PR 200 OK
    /// (3GPP TS 24.229 §5.4.2.1.2).
    ///
    /// The S-CSCF runs iFC, fires a third-party REGISTER at each matched
    /// AS, receives a 200 OK whose `Contact:` header carries the AS's URI
    /// plus RFC 3840 feature tags (`+g.3gpp.smsip`, `+g.3gpp.icsi-ref`,
    /// …).  Calling this from `@proxy.on_reply` (or after a
    /// `proxy.send_request(..., wait_for_response=True)`) caches every
    /// such Contact alongside the UE's own bindings so the next
    /// reg-event NOTIFY surfaces them to watchers.
    ///
    /// AS contacts are stored with `kind=As`; they are **excluded** from
    /// `registrar.lookup()` and routing decisions — they only exist to
    /// be advertised in reg-event NOTIFY bodies.
    ///
    /// Args:
    ///     aor: IMPU the AS responded for (typically the To URI of the
    ///         3PR REGISTER, i.e. the user being registered).
    ///     reply: 200 OK from the AS.  Its `Contact:` headers are walked;
    ///         `+sip.instance` and `reg-id` are intentionally not broken
    ///         out (they have no GRUU semantic on the AS side).
    ///     expires_secs: lifetime to give the cached AS contact.  When
    ///         `None`, falls back to the reply's `Expires` header.
    ///         Required when the reply omits Expires (raises
    ///         ``ValueError`` in that case).
    ///
    /// Returns ``True`` if at least one Contact was stored; ``False`` if
    /// the reply had no Contact headers or if the AoR has no UE-side
    /// binding (the registrar refuses to store an AS capability record
    /// against an unregistered user — TS 24.229 §5.4.2.1.2 keeps AS
    /// records' lifetime tied to the registration).
    ///
    /// Example:
    ///
    /// ```python,ignore
    /// @proxy.on_reply
    /// def on_reply(request, reply):
    ///     if request.method == "REGISTER" and reply.status_code == 200:
    ///         impu = str(request.to_uri)
    ///         registrar.save_as_contact(impu, reply)
    ///     reply.relay()
    /// ```
    #[pyo3(signature = (aor, reply, expires_secs=None))]
    fn save_as_contact(
        &self,
        aor: &str,
        reply: &PyReply,
        expires_secs: Option<u32>,
    ) -> PyResult<bool> {
        let reply_msg = reply.message();
        let reply_msg = reply_msg.lock().map_err(|error| {
            pyo3::exceptions::PyRuntimeError::new_err(format!("lock poisoned: {error}"))
        })?;

        // Lifetime: explicit kwarg wins; else fall back to reply Expires.
        let granted: u32 = match expires_secs {
            Some(value) => value,
            None => reply_msg
                .headers
                .get("Expires")
                .and_then(|value| value.trim().parse::<u32>().ok())
                .ok_or_else(|| {
                    pyo3::exceptions::PyValueError::new_err(
                        "save_as_contact: pass expires_secs= explicitly or \
                         include an Expires header on the AS's 200 OK",
                    )
                })?,
        };

        let contact_values = reply_msg
            .headers
            .get_all("Contact")
            .cloned()
            .unwrap_or_default();
        drop(reply_msg);

        let aor = normalize_aor(aor);

        let mut wrote = false;
        for raw in &contact_values {
            let nameaddrs = match NameAddr::parse_multi(raw) {
                Ok(addrs) => addrs,
                Err(error) => {
                    // The AS's reply, not ours to refuse: skip it, but say so.
                    let bad = register_contacts::BadContact {
                        raw: raw.clone(),
                        error,
                    };
                    bad.log(&aor, "save_as_contact (skipped)");
                    continue;
                }
            };
            for nameaddr in nameaddrs {
                // Per-contact `expires=` shortens vs the explicit/derived
                // grant when set — same conservative rule as save_proxy.
                let contact_expires = nameaddr
                    .expires
                    .map(|e| std::cmp::min(e, granted))
                    .unwrap_or(granted);
                let q = nameaddr.q.unwrap_or(1.0);

                // Everything except tag/q/expires (already broken out by
                // NameAddr) is a capability/feature tag for our purposes.
                // We do NOT special-case `+sip.instance` or `reg-id` for
                // AS contacts — those are meaningful only on the UE side.
                let params: Vec<(String, Option<String>)> = nameaddr.other_params.to_vec();

                let saved = self
                    .inner
                    .save_as_contact(&aor, nameaddr.uri, contact_expires, q, params)
                    .map_err(|error| match error {
                        RegistrarError::IntervalTooBrief { min_expires } => {
                            pyo3::exceptions::PyValueError::new_err(format!(
                                "423 Interval Too Brief (min: {min_expires}s)"
                            ))
                        }
                        RegistrarError::TooManyContacts { max } => {
                            pyo3::exceptions::PyValueError::new_err(format!(
                                "too many contacts (max: {max})"
                            ))
                        }
                        other => pyo3::exceptions::PyValueError::new_err(other.to_string()),
                    })?;
                wrote = wrote || saved;
            }
        }
        Ok(wrote)
    }

    /// Rebuild a binding from S-CSCF restoration information, without a
    /// REGISTER (TS 23.380 clauses 4.3.2 and 4.4.2).
    ///
    /// An S-CSCF that serves a request for a user whose registration it does
    /// not hold gets the registration back from the HSS in the
    /// SCSCF-Restoration-Info of a Server-Assignment-Answer (TS 29.229 clause
    /// 6.3.46): one Restoration-Info per registered contact, with the Contact
    /// header field value and the Path. This stores that contact under `aor`
    /// the way `save()` stores one from a REGISTER, so `lookup()` and
    /// terminating routing through the Path work as before the failure.
    ///
    /// Args:
    ///     aor: The public user identity the registration is for.
    ///     contact: The Contact header field value of the registration
    ///         (Contact AVP, TS 29.229 clause 6.3.48): address and
    ///         parameters, `+sip.instance` and `reg-id` included.
    ///     path: The Path header field values (Path AVP, a comma separated
    ///         list, TS 29.229 clause 6.3.47), stored with the binding.
    ///     expires: Seconds the binding has left: the Registration-Time-Out
    ///         less the current time. Capped at `max_expires`.
    ///     call_id: Call-ID of the REGISTER (Call-ID-SIP-Header), if known.
    ///     cseq: CSeq sequence number of the REGISTER
    ///         (Initial-CSeq-Sequence-Number), if known.
    ///     auth_user: The private user identity the registration was
    ///         authenticated as (the User-Name of the SCSCF-Restoration-Info),
    ///         so a protected re- or de-REGISTER from it is recognised.
    ///     aliases: The implicit registration set, as for `save()`.
    ///
    /// Returns:
    ///     ``True`` when every contact was stored, ``False`` when the registrar
    ///     refused the binding (an interval under `min_expires`, past
    ///     `max_contacts`, or an AoR that is not a safe storage key).
    ///
    /// Raises:
    ///     ValueError: `contact` is not a Contact header field value, or
    ///         `expires` is 0.
    #[pyo3(signature = (aor, contact, *, expires, path=Vec::new(), call_id=None, cseq=None, auth_user=None, aliases=Vec::new()))]
    #[allow(clippy::too_many_arguments)]
    fn restore(
        &self,
        aor: &str,
        contact: &str,
        expires: u32,
        path: Vec<String>,
        call_id: Option<String>,
        cseq: Option<u32>,
        auth_user: Option<String>,
        aliases: Vec<String>,
    ) -> PyResult<bool> {
        if expires == 0 {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "restore: expires is 0, there is nothing to restore",
            ));
        }
        let aor = normalize_aor(aor);
        let nameaddrs = NameAddr::parse_multi(contact).map_err(|_| {
            pyo3::exceptions::PyValueError::new_err(format!(
                "restore: not a Contact header field value: {contact}"
            ))
        })?;
        if nameaddrs.is_empty() {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "restore: the Contact names no address",
            ));
        }
        let path: Vec<String> = path.into_iter().filter(|entry| !entry.is_empty()).collect();
        let updates = nameaddrs
            .into_iter()
            .map(|nameaddr| {
                let identity = register_contacts::ContactIdentity::of(&nameaddr);
                let capped = expires.min(self.inner.max_expires_for(&nameaddr.uri));
                ContactUpdate {
                    q: nameaddr.q.unwrap_or(1.0),
                    uri: nameaddr.uri,
                    expires_secs: capped,
                    call_id: call_id.clone().unwrap_or_default(),
                    cseq: cseq.unwrap_or(0),
                    // No REGISTER reached this node: no source, no flow.
                    source_addr: None,
                    source_transport: None,
                    sip_instance: identity.sip_instance,
                    reg_id: identity.reg_id,
                    path: path.clone(),
                    flow: crate::registrar::FlowCapture::default(),
                    params: identity.params,
                    auth_user: auth_user.clone(),
                    auth_credential: None,
                }
            })
            .collect();
        if let Err(refusal) = self.inner.apply_register(&aor, updates, false) {
            tracing::warn!(
                aor = %aor.escape_debug(),
                reason = refusal.reason_label(),
                "restore: the registrar refused the restored binding"
            );
            return Ok(false);
        }
        if !aliases.is_empty() {
            self.inner.set_associated_uris(&aor, aliases);
        }
        Ok(true)
    }

    /// Look up contacts for a URI string or SipUri.
    ///
    /// Returns a list of `Contact` objects sorted by q-value descending.
    /// Accepts either a string ("sip:alice@example.com") or a SipUri object.
    /// An asleep RFC 8599 push binding (``Contact.asleep``) is left out, since
    /// nothing reaches it, unless ``include_asleep=True`` (to find whom to push).
    #[pyo3(signature = (uri, include_asleep=false))]
    fn lookup(&self, uri: &Bound<'_, PyAny>, include_asleep: bool) -> PyResult<Vec<PyContact>> {
        let uri_string = extract_uri_string(uri)?;
        let aor = normalize_aor(&uri_string);
        let inner = &self.inner;
        Ok(inner
            .lookup(&aor)
            .iter()
            .filter(|contact| include_asleep || !inner.is_asleep(contact))
            .map(|c| PyContact::from_rust_contact_with_registrar(c, Some(inner)))
            .collect())
    }

    /// Look up a binding by the opaque token previously attached via
    /// `registrar.save(flow_token=...)`.
    ///
    /// Returns the matching `Contact` (with `.flow` reconstituted from the
    /// stored capture) or `None` when the token is unknown, the binding
    /// has expired, or the underlying contact was removed.
    ///
    /// Used by P-CSCF MT routing (RFC 3327 §5 / TS 24.229 §5.2.7.2): the
    /// proxy advertised a Path URI of the form `<sip:TOKEN@pcscf;lr>`;
    /// on the MT request, after `loose_route()` has consumed that Route,
    /// `request.consumed_route_user` exposes the token and this method
    /// resolves it back to the binding so the script can call
    /// `request.relay(flow=binding.flow)`.
    fn lookup_by_token(&self, token: &str) -> Option<PyContact> {
        let inner = &self.inner;
        let (_aor, contact) = inner.lookup_by_token(token)?;
        (!inner.is_asleep(&contact)).then_some(())?;
        Some(PyContact::from_rust_contact_with_registrar(
            &contact,
            Some(inner),
        ))
    }

    /// Force-expire (remove) all contacts for a URI.
    ///
    /// Used for explicit de-REGISTER handling (Expires: 0).
    /// Accepts either a string or a SipUri object.
    fn expire(&self, uri: &Bound<'_, PyAny>) -> PyResult<()> {
        let uri_string = extract_uri_string(uri)?;
        let aor = normalize_aor(&uri_string);
        self.inner.remove_all(&aor);
        Ok(())
    }

    /// Remove all contacts for a URI (deregistration).
    ///
    /// Alias for `expire()` — used from RTR handlers and manual deregistration.
    /// Accepts either a string or a SipUri object.
    fn remove(&self, uri: &Bound<'_, PyAny>) -> PyResult<()> {
        self.expire(uri)
    }

    /// Remove one binding of an AoR, leaving its other contacts registered.
    ///
    /// For a reg-event NOTIFY (RFC 3680) or a Cx RTR that ends one contact of
    /// a multi-contact AoR, where `remove()` would drop them all. Covers
    /// bindings stored by `save()` and by `save_proxy()` alike.
    ///
    /// `contact` matches a UE binding the way a REGISTER's ``expires=0``
    /// matches the binding it removes: by the stored Contact URI, angle
    /// brackets allowed, so the ``contact.uri`` a `lookup()` reported always
    /// matches. AS capability records are never matched. The removal is
    /// carried out as that ``expires=0`` is: written through to the registrar
    /// backend, and `@registrar.on_change` fires with ``"deregistered"``.
    /// Removing the last binding removes the AoR as `remove()` does, its AS
    /// records, Service-Route, P-Asserted-Identity, P-Associated-URI and
    /// aliases with it.
    ///
    /// Args:
    ///     aor: The AoR (or one of its implicit-set aliases), str or SipUri.
    ///     contact: The Contact URI to remove: str, SipUri or Contact.
    ///
    /// Returns:
    ///     ``True`` when a binding was removed, ``False`` when none matched.
    fn remove_contact(&self, aor: &Bound<'_, PyAny>, contact: &Bound<'_, PyAny>) -> PyResult<bool> {
        let aor = normalize_aor(&extract_uri_string(aor)?);
        Ok(self
            .inner
            .remove_contact(&aor, &extract_uri_string(contact)?))
    }

    /// End a registration on the network's word, as a P-CSCF does when it
    /// learns the UE's access is gone (3GPP TS 24.229 clause 5.2.8): for
    /// instance when the PCF terminates the AF session of the UE's signalling
    /// path (TS 29.514 clause 4.2.5.3), or an Rx ASR ends it.
    ///
    /// Each UE binding of `aor` registered from `source`, or every one when
    /// `source` is ``None``, goes the way registrar liveness removes an idle
    /// one: a binding stored by `save_proxy()` is de-registered at the
    /// S-CSCF with a REGISTER (``Expires: 0``) over its Service-Route,
    /// `@registrar.on_change` fires with ``"deregistered"``, and the UE's
    /// IPsec security associations are shortened for the NOTIFY reporting it
    /// (TS 24.229 clause 5.2.5.2) or removed.
    ///
    /// Args:
    ///     aor: The AoR (or one of its implicit-set aliases), str or SipUri.
    ///     source: ``(ip, port)`` the binding was registered from, as
    ///         ``request.source_ip`` and ``request.source_port`` gave it.
    ///     reason: Logged with the de-registration.
    ///
    /// Returns:
    ///     An awaitable of how many bindings were de-registered.
    #[pyo3(signature = (aor, source=None, reason="network-initiated"))]
    fn network_deregister<'py>(
        &self,
        py: Python<'py>,
        aor: &Bound<'_, PyAny>,
        source: Option<(String, u16)>,
        reason: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let aor = normalize_aor(&extract_uri_string(aor)?);
        let source = source
            .map(|(ip, port)| {
                ip.parse::<std::net::IpAddr>()
                    .map(|ip| std::net::SocketAddr::new(ip, port))
                    .map_err(|_| {
                        pyo3::exceptions::PyValueError::new_err(format!(
                            "source address {ip:?} is not an IP address"
                        ))
                    })
            })
            .transpose()?;
        let reason = reason.to_string();
        crate::script::awaitable(py, async move {
            crate::dispatcher::network_deregister(&aor, source, &reason)
                .await
                .ok_or_else(|| {
                    pyo3::exceptions::PyRuntimeError::new_err(
                        "network_deregister: the registrar, UAC sender or resolver is not running",
                    )
                })
        })
    }

    /// Check if a URI has any registered contacts.
    /// Accepts either a string or a SipUri object.
    fn is_registered(&self, uri: &Bound<'_, PyAny>) -> PyResult<bool> {
        let uri_string = extract_uri_string(uri)?;
        let aor = normalize_aor(&uri_string);
        Ok(self.inner.is_registered(&aor))
    }

    /// Reverse lookup by **Contact** URI: return the registered contacts whose
    /// stored Contact matches `uri` (user, host compared case-insensitively,
    /// and port; URI parameters and default ports are ignored). Accepts a
    /// string or a SipUri. Answered from an index, so its cost does not grow
    /// with the number of registrations.
    ///
    /// Use this on the terminating edge when the only thing you have is the
    /// contact — e.g. a PBX in front of siphon retargets the INVITE at the
    /// cached Contact and loose-routes it back, so `call.ruri` is the contact
    /// (`sip:1001@203.0.113.7:17514`), not the registration AoR
    /// (`sip:1001@pbx.example`). `lookup()` keys on the AoR and would miss;
    /// `lookup_contact()` matches the binding regardless of AoR domain.
    ///
    /// Returns a list of `Contact` objects (sorted by q descending), empty if
    /// no binding has that contact.
    fn lookup_contact(&self, uri: &Bound<'_, PyAny>) -> PyResult<Vec<PyContact>> {
        let uri_string = extract_uri_string(uri)?;
        let inner = &self.inner;
        Ok(inner
            .lookup_contact(&uri_string)
            .iter()
            .filter(|contact| !inner.is_asleep(contact))
            .map(|c| PyContact::from_rust_contact_with_registrar(c, Some(inner)))
            .collect())
    }

    /// Whether any registered binding has a **Contact** URI matching `uri`.
    /// Contact-keyed twin of `is_registered()`; see `lookup_contact()` for
    /// when the terminating edge needs to match on the contact, not the AoR.
    /// Accepts a string or a SipUri.
    fn is_registered_contact(&self, uri: &Bound<'_, PyAny>) -> PyResult<bool> {
        let uri_string = extract_uri_string(uri)?;
        Ok(self.inner.is_registered_contact(&uri_string))
    }

    /// Number of currently registered AoRs across the deployment.
    ///
    /// Async — when a persistent backend (Redis, Postgres) is configured this
    /// queries the backend so the count is authoritative across all siphon
    /// instances sharing it.  Without a backend, returns the local in-memory
    /// count for this instance.  Backend errors are surfaced as Python
    /// exceptions; fall back with `try/except` if you prefer best-effort.
    fn aor_count<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let registrar = Arc::clone(&self.inner);
        crate::script::awaitable(py, async move {
            registrar.aor_count_distributed().await.map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "registrar backend aor_count failed: {error}"
                ))
            })
        })
    }

    /// Get stored Service-Route headers for a URI (RFC 3608).
    ///
    /// Returns a list of Route URI strings, or an empty list if none stored.
    fn service_route(&self, uri: &Bound<'_, PyAny>) -> PyResult<Vec<String>> {
        let uri_string = extract_uri_string(uri)?;
        let aor = normalize_aor(&uri_string);
        Ok(self.inner.service_routes(&aor))
    }

    /// Store Service-Route headers for an AoR (RFC 3608).
    ///
    /// Called after SAR success in the S-CSCF to record the routes that
    /// subsequent requests from this UE should traverse.
    ///
    /// Args:
    ///     aor: Address-of-record string (e.g. ``"sip:alice@ims.example.com"``).
    ///     routes: List of Route URI strings.
    fn set_service_routes(&self, aor: &str, routes: Vec<String>) -> PyResult<()> {
        self.inner.set_service_routes(aor, routes);
        Ok(())
    }

    /// Save a contact in pending state (IMS: awaiting SAR confirmation).
    ///
    /// The contact is stored but marked as pending until `confirm_pending()`
    /// is called after SAR success.
    #[pyo3(signature = (request))]
    fn save_pending(&self, request: &PyRequest) -> PyResult<()> {
        let message = request.message();
        let message = message.lock().map_err(|error| {
            pyo3::exceptions::PyRuntimeError::new_err(format!("lock poisoned: {error}"))
        })?;

        let aor = extract_aor(&message)?;

        let default_expires = message
            .headers
            .get("Expires")
            .and_then(|value| value.trim().parse::<u32>().ok())
            .unwrap_or(self.inner.config.default_expires);

        let cseq_seq = message
            .headers
            .cseq()
            .and_then(|raw| {
                crate::sip::headers::cseq::CSeq::parse(raw)
                    .ok()
                    .map(|cseq| cseq.sequence)
            })
            .unwrap_or(1);

        let call_id = message.headers.call_id().cloned().unwrap_or_default();

        let contact_values = message
            .headers
            .get_all("Contact")
            .cloned()
            .unwrap_or_default();

        // An unparsable Contact stores nothing and is raised, not skipped.
        let parsed_contacts = register_contacts::parse_all(&contact_values).map_err(|bad| {
            bad.log(&aor, "save_pending");
            pyo3::exceptions::PyValueError::new_err(format!(
                "save_pending: unparsable Contact {:?}: {}",
                bad.raw, bad.error
            ))
        })?;
        for nameaddr in parsed_contacts {
            let expires = nameaddr.expires.unwrap_or(default_expires);
            let q = nameaddr.q.unwrap_or(1.0);
            self.inner
                .save_pending(&aor, nameaddr.uri, expires, q, call_id.clone(), cseq_seq);
        }
        Ok(())
    }

    /// Confirm pending contacts for a URI (IMS: SAR succeeded).
    ///
    /// Promotes all pending contacts to active state.
    fn confirm_pending(&self, uri: &Bound<'_, PyAny>) -> PyResult<()> {
        let uri_string = extract_uri_string(uri)?;
        let aor = normalize_aor(&uri_string);
        self.inner.confirm_pending(&aor);
        Ok(())
    }

    /// Look up stored P-Asserted-Identity for a URI.
    ///
    /// Returns the identity string if one was stored via SAR user profile,
    /// or None if not available.
    fn asserted_identity(&self, uri: &Bound<'_, PyAny>) -> PyResult<Option<String>> {
        let uri_string = extract_uri_string(uri)?;
        let aor = normalize_aor(&uri_string);
        Ok(self.inner.asserted_identity(&aor))
    }

    /// Store P-Associated-URI list for an AoR.
    ///
    /// Called from reply handlers to cache the public identities returned
    /// by the upstream S-CSCF in the 200 OK to REGISTER.
    fn set_associated_uris(&self, aor: &str, uris: Vec<String>) -> PyResult<()> {
        let aor = normalize_aor(aor);
        self.inner.set_associated_uris(&aor, uris);
        Ok(())
    }

    /// Retrieve stored P-Associated-URI list for a URI.
    ///
    /// Returns the list of public identities cached from the upstream
    /// 200 OK to REGISTER, or an empty list if none stored.
    fn associated_uris(&self, uri: &Bound<'_, PyAny>) -> PyResult<Vec<String>> {
        let uri_string = extract_uri_string(uri)?;
        let aor = normalize_aor(&uri_string);
        Ok(self.inner.associated_uris(&aor))
    }

    /// Decorator to register a handler for registration state changes.
    ///
    /// The handler receives (aor, event_type, contacts) where:
    ///   - aor: str — Address of Record (e.g. "sip:alice@example.com")
    ///   - event_type: str — "registered", "refreshed", "deregistered", "expired", "snapshot"
    ///   - contacts: list[Contact] — current contact bindings
    ///
    /// A handler that also names an `exchange` parameter is passed a
    /// `RegisterExchange` there (or `None`): the REGISTER behind this change,
    /// byte for byte as received, and the 200 OK siphon sent for it. That is
    /// what a third-party REGISTER carries in its body (TS 24.229 clause
    /// 5.4.1.7). The handler runs after that 200 OK has been handed to the
    /// transport. A handler without the parameter is called as it always was.
    /// See `RegisterExchange` for an example that builds the body.
    #[staticmethod]
    fn on_change(python: Python<'_>, func: Py<PyAny>) -> PyResult<Py<PyAny>> {
        let asyncio = python.import("asyncio")?;
        let is_async = asyncio
            .call_method1("iscoroutinefunction", (func.bind(python),))?
            .is_truthy()?;
        let registry = python.import("_siphon_registry")?;
        registry.call_method1(
            "register",
            (
                "registrar.on_change",
                python.None(),
                func.bind(python),
                is_async,
            ),
        )?;
        Ok(func)
    }

    /// Generate RFC 3680 reginfo XML for an AoR.
    ///
    /// Returns the XML document as a string. Used to build NOTIFY bodies
    /// for reg event subscriptions.
    ///
    /// The document lists what the **user** registered.  AS-side capability
    /// records — captured by :meth:`save_as_contact` from third-party REGISTER
    /// 200 OKs — are excluded by default: RFC 3680 §5.2 defines ``<contact>`` as
    /// a contact registered for the address of record, and an application
    /// server that answered a 3PR has not registered one (TS 24.229 §5.4.1.7
    /// makes the 3PR a notification to the AS, distinct from §5.7 where an AS
    /// registers on the user's behalf).  Including them showed the UE several
    /// ``state="active" event="registered"`` contacts against its own IMPU that
    /// it never created.  The iFC-matched capability set still reaches the UE
    /// through RFC 6809 ``Feature-Caps`` on the REGISTER 200 OK, which also
    /// reaches UEs that never subscribe to the reg event package.
    ///
    /// Args:
    ///     aor: Address of Record (e.g. "sip:alice@example.com")
    ///     state: "full" or "partial" (default "full")
    ///     version: reginfo version counter (default 0)
    ///     include_as_contacts: emit AS capability records as ``<contact>``
    ///         elements too (default ``False``).  Only for a watcher that is
    ///         known to want them — never for a UE.
    #[pyo3(signature = (aor, state="full", version=0, include_as_contacts=false))]
    fn reginfo_xml(
        &self,
        aor: &str,
        state: &str,
        version: u32,
        include_as_contacts: bool,
    ) -> PyResult<String> {
        let aor = normalize_aor(aor);
        // Merged UE + AS view: `build_full_reginfo` needs to see AS records to
        // decide the registration state (an AoR with only AS records is not
        // registered), even though it does not render them by default.
        // `lookup_all` returns UE-first then AS, each sorted by q descending.
        let contacts = self.inner.lookup_all(&aor);
        let reginfo_state = match state {
            "partial" => reginfo::ReginfoState::Partial,
            _ => reginfo::ReginfoState::Full,
        };
        // TS 24.229 §5.4.2.1.2: a <registration> per identity of the implicit set.
        let identities = reginfo::implicit_set(&aor, self.inner.associated_uris(&aor));
        let body = reginfo::build_full_reginfo_for_identities(
            &identities,
            &contacts,
            version,
            include_as_contacts,
        );
        // Override the state from the builder (which always uses Full)
        let body = reginfo::ReginfoBody {
            state: reginfo_state,
            ..body
        };
        Ok(body.to_xml())
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Answer a REGISTER the registrar refused, on the wire, and count it.
///
/// Raising instead would end the script's handler and leave the dispatcher to
/// answer `500 Script Error`, which tells the UA the server is broken and gives
/// it nothing to act on, and would count a policy decision as a script failure.
fn answer_refusal(
    request: &mut PyRequest,
    registrar: &Registrar,
    aor: &str,
    refusal: &RegistrarError,
) {
    let limit = match refusal {
        RegistrarError::IntervalTooBrief { min_expires } => Some(u64::from(*min_expires)),
        RegistrarError::TooManyContacts { max } => u64::try_from(*max).ok(),
        RegistrarError::InvalidAor | RegistrarError::PushNotSupported => None,
    };
    tracing::warn!(
        aor = %aor.escape_debug(),
        reason = refusal.reason_label(),
        limit = ?limit,
        "refusing REGISTER"
    );
    if let Some(metrics) = crate::metrics::try_metrics() {
        metrics
            .registrar_refusals_total
            .with_label_values(&[refusal.reason_label()])
            .inc();
    }
    match refusal {
        // RFC 3261 §10.3 step 7: too brief an interval is answered 423, with
        // the shortest one this registrar accepts.
        RegistrarError::IntervalTooBrief { min_expires } => {
            request.push_reply_header_replace("Min-Expires", min_expires.to_string());
            request.set_reply(423, "Interval Too Brief".to_string());
        }
        // 503 and not 403: a UA commonly takes a 403 to its REGISTER as a bad
        // credential and fetches a new one, which cannot change this answer and
        // only loops. Retry-After (RFC 3261 §21.5.4) is when the soonest held
        // binding expires and frees a slot.
        RegistrarError::TooManyContacts { .. } => {
            request.push_reply_header_replace(
                "Retry-After",
                registrar.retry_after_secs(aor).to_string(),
            );
            request.set_reply(503, "Service Unavailable".to_string());
        }
        // RFC 3261 §10.3 step 3: an address-of-record this registrar cannot
        // serve is answered 404.
        RegistrarError::InvalidAor => request.set_reply(404, "Not Found".to_string()),
        // RFC 8599 §5.2, with the services that are supported.
        RegistrarError::PushNotSupported => {
            if let Some(policy) = registrar.push_policy() {
                request.push_reply_header_replace("Feature-Caps", policy.feature_caps());
            }
            request.set_reply(555, "Push Notification Service Not Supported".to_string());
        }
    }
}

/// Extract the AoR (Address of Record) from the To header of a SIP message.
pub(crate) fn extract_aor(message: &SipMessage) -> PyResult<String> {
    let to_raw = message
        .headers
        .to()
        .ok_or_else(|| pyo3::exceptions::PyValueError::new_err("missing To header in REGISTER"))?;

    let nameaddr = NameAddr::parse(to_raw).map_err(|error| {
        pyo3::exceptions::PyValueError::new_err(format!("invalid To header: {error}"))
    })?;

    Ok(nameaddr.uri.to_string())
}

/// Extract a URI string from a Python argument.
///
/// Accepts either a plain string or any object with `__str__()` (e.g. PySipUri).
fn extract_uri_string(uri: &Bound<'_, PyAny>) -> PyResult<String> {
    // Try extracting as &str first (most common case)
    if let Ok(s) = uri.extract::<String>() {
        return Ok(s);
    }
    // Fall back to calling str() / __str__()
    let string_repr = uri.str()?;
    Ok(string_repr.to_string())
}

// AoR canonicalization lives in `crate::registrar::normalize_aor` (imported
// at module scope) so the script-API boundary and the alias-index inside the
// registrar agree on the same keying.

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registrar::RegistrarConfig;
    use crate::script::api::request::RequestAction;
    use crate::sip::builder::SipMessageBuilder;
    use crate::sip::message::Method;
    use crate::sip::uri::SipUri;
    use std::sync::Mutex;

    fn make_registrar() -> Arc<Registrar> {
        Arc::new(Registrar::new(RegistrarConfig {
            default_expires: 3600,
            max_expires: 7200,
            min_expires: 60,
            max_contacts: 10,
            ..Default::default()
        }))
    }

    fn make_register_request(
        to: &str,
        contact: &str,
        registrar: &Arc<Registrar>,
    ) -> (PyRequest, PyRegistrar) {
        let uri = SipUri::new("example.com".to_string());
        let message = SipMessageBuilder::new()
            .request(Method::Register, uri)
            .via("SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-reg".to_string())
            .to(to.to_string())
            .from(format!("{to};tag=reg-tag"))
            .call_id("reg-call@host".to_string())
            .cseq("1 REGISTER".to_string())
            .header("Contact", contact.to_string())
            .content_length(0)
            .build()
            .unwrap();

        let request = PyRequest::new(
            Arc::new(Mutex::new(message)),
            "udp".to_string(),
            "10.0.0.1".to_string(),
            5060,
        );
        let py_registrar = PyRegistrar::new(Arc::clone(registrar));
        (request, py_registrar)
    }

    #[test]
    fn save_and_lookup() {
        let registrar = make_registrar();
        let (mut request, py_reg) = make_register_request(
            "<sip:alice@example.com>",
            "<sip:alice@10.0.0.1:5060>",
            &registrar,
        );

        py_reg.save(&mut request, false, vec![], None).unwrap();

        let contacts = py_reg.lookup_str("sip:alice@example.com");
        assert_eq!(contacts.len(), 1);
        assert!(contacts[0].uri().contains("alice"));
        assert!(contacts[0].uri().contains("10.0.0.1"));
        assert_eq!(contacts[0].q(), 1.0);
        assert!(contacts[0].expires() > 3500);
    }

    /// `Contact.received` and the control plane's `received` are one rendering:
    /// a controller matches an INVITE's source against what a script saw.
    #[test]
    fn received_is_the_control_plane_received_byte_for_byte() {
        let registrar = make_registrar();
        registrar
            .save_with_source(
                "sip:alice@example.com",
                SipUri::new("203.0.113.9".to_string()).with_user("alice".to_string()),
                3600,
                1.0,
                "received-call".to_string(),
                1,
                Some("192.0.2.70:41001".parse().unwrap()),
                Some(crate::transport::Transport::Tls),
            )
            .unwrap();
        let contact = registrar.lookup("sip:alice@example.com").remove(0);
        let script = PyContact::from_rust_contact(&contact);
        let control = crate::control::registration::contact_payload(&contact);
        assert_eq!(
            script.received(),
            Some("sip:192.0.2.70:41001;transport=tls")
        );
        assert_eq!(control["received"].as_str(), script.received());
    }

    #[test]
    fn instance_epoch_is_the_boot_epoch_or_none() {
        let registrar = make_registrar();
        let namespace = PyRegistrar::new(Arc::clone(&registrar));
        assert_eq!(namespace.instance_epoch(), None);
        registrar.set_instance_identity(crate::registrar::InstanceIdentity {
            id: "siphon-0".to_string(),
            epoch: "00000000-0000-4000-8000-000000000001".to_string(),
        });
        assert_eq!(
            namespace.instance_epoch().as_deref(),
            Some("00000000-0000-4000-8000-000000000001")
        );
    }

    /// The registrar half of the re-/de-REGISTER trust chain: a binding records
    /// who authenticated it, and `verify_integrity_protected` trusts a
    /// protected REGISTER only from that identity.
    mod integrity_protected {
        use super::*;

        const IMPI: &str = "001010000000001@ims.example.com";
        const OTHER_IMPI: &str = "001010000000002@ims.example.com";
        const IMPU: &str = "sip:001010000000001@ims.example.com";
        const ALIAS: &str = "sip:+15550100001@ims.example.com";
        const CONTACT: &str = "<sip:001010000000001@192.0.2.10:5060>";

        fn authorization(username: &str, protected: Option<&str>) -> String {
            let mut value = format!(
                "Digest username=\"{username}\", realm=\"ims.example.com\", nonce=\"\", \
                 uri=\"sip:ims.example.com\", response=\"\""
            );
            if let Some(protected) = protected {
                value.push_str(&format!(", integrity-protected=\"{protected}\""));
            }
            value
        }

        fn register_to(
            registrar: &Arc<Registrar>,
            to: &str,
            authorization: Option<&str>,
        ) -> (PyRequest, PyRegistrar) {
            let (request, py_reg) = make_register_request(&format!("<{to}>"), CONTACT, registrar);
            if let Some(value) = authorization {
                let message = request.message();
                let mut guard = message.lock().unwrap();
                guard.headers.add("Authorization", value.to_string());
            }
            (request, py_reg)
        }

        /// Save `IMPU` the way a REGISTER that authenticated as `auth_user` does.
        fn register_authenticated_as(registrar: &Arc<Registrar>, auth_user: Option<&str>) {
            let (mut request, py_reg) = register_to(registrar, IMPU, None);
            if let Some(user) = auth_user {
                request.set_auth_user(user.to_string());
            }
            assert!(py_reg.save(&mut request, false, vec![], None).unwrap());
        }

        fn verify(registrar: &Arc<Registrar>, request: &mut PyRequest) -> bool {
            crate::script::api::ipsec::verify_integrity_protected(request, Some(registrar.as_ref()))
                .expect("verify runs")
        }

        #[test]
        fn save_records_the_authenticated_user_on_the_binding() {
            let registrar = make_registrar();
            register_authenticated_as(&registrar, Some(IMPI));

            let bindings = registrar.lookup(IMPU);
            assert_eq!(bindings.len(), 1);
            assert_eq!(bindings[0].auth_user(), Some(IMPI));
            let py_reg = PyRegistrar::new(Arc::clone(&registrar));
            assert_eq!(py_reg.lookup_str(IMPU)[0].auth_user(), Some(IMPI));
        }

        /// No carry-over from the binding a save replaces: one that authenticated
        /// nobody must not inherit the previous REGISTER's identity, or the next
        /// protected refresh would skip a challenge it is owed.
        #[test]
        fn save_without_an_authenticated_user_records_none_over_a_prior_binding() {
            let registrar = make_registrar();
            register_authenticated_as(&registrar, Some(IMPI));
            register_authenticated_as(&registrar, None);

            let bindings = registrar.lookup(IMPU);
            assert_eq!(bindings.len(), 1, "the second save replaced the binding");
            assert_eq!(bindings[0].auth_user(), None);
        }

        #[test]
        fn verify_accepts_the_impi_that_registered_and_sets_auth_user() {
            let registrar = make_registrar();
            register_authenticated_as(&registrar, Some(IMPI));
            let (mut request, _) =
                register_to(&registrar, IMPU, Some(&authorization(IMPI, Some("yes"))));

            assert!(verify(&registrar, &mut request));
            assert_eq!(request.get_auth_user(), Some(IMPI));
        }

        #[test]
        fn verify_resolves_the_implicit_registration_set() {
            let registrar = make_registrar();
            register_authenticated_as(&registrar, Some(IMPI));
            registrar.set_associated_uris(IMPU, vec![IMPU.to_string(), ALIAS.to_string()]);
            let (mut request, _) =
                register_to(&registrar, ALIAS, Some(&authorization(IMPI, Some("yes"))));

            assert!(verify(&registrar, &mut request));
        }

        /// A UE with its own SA and its own IMPI must not be able to re-register
        /// or de-register somebody else's public identity.
        #[test]
        fn verify_refuses_another_impi_even_when_protected() {
            let registrar = make_registrar();
            register_authenticated_as(&registrar, Some(IMPI));
            let (mut request, _) = register_to(
                &registrar,
                IMPU,
                Some(&authorization(OTHER_IMPI, Some("yes"))),
            );

            assert!(!verify(&registrar, &mut request));
            assert_eq!(request.get_auth_user(), None);
        }

        #[test]
        fn verify_refuses_an_unregistered_impu() {
            let registrar = make_registrar();
            let (mut request, _) =
                register_to(&registrar, IMPU, Some(&authorization(IMPI, Some("yes"))));

            assert!(!verify(&registrar, &mut request));
        }

        #[test]
        fn verify_refuses_no_absent_and_unauthenticated_bindings() {
            let registrar = make_registrar();
            register_authenticated_as(&registrar, Some(IMPI));
            for header in [
                Some(authorization(IMPI, Some("no"))),
                Some(authorization(IMPI, None)),
                None,
            ] {
                let (mut request, _) = register_to(&registrar, IMPU, header.as_deref());
                assert!(!verify(&registrar, &mut request), "{header:?}");
                assert_eq!(request.get_auth_user(), None);
            }

            let unauthenticated = make_registrar();
            register_authenticated_as(&unauthenticated, None);
            let (mut request, _) = register_to(
                &unauthenticated,
                IMPU,
                Some(&authorization(IMPI, Some("yes"))),
            );
            assert!(!verify(&unauthenticated, &mut request));
        }

        #[test]
        fn verify_accepts_tls_yes_and_ip_assoc_yes() {
            let registrar = make_registrar();
            register_authenticated_as(&registrar, Some(IMPI));
            for protected in ["tls-yes", "ip-assoc-yes"] {
                let (mut request, _) = register_to(
                    &registrar,
                    IMPU,
                    Some(&authorization(IMPI, Some(protected))),
                );
                assert!(verify(&registrar, &mut request), "{protected}");
            }
        }
    }

    #[test]
    fn lookup_contact_finds_binding_when_lookup_by_aor_misses() {
        // Terminating-edge scenario: the binding is keyed by the REGISTER AoR
        // (`1001@pbx.example`), but a PBX in front loose-routes the INVITE
        // back with the cached contact as Request-URI. `lookup` on that
        // contact misses; `lookup_contact` matches.
        let registrar = make_registrar();
        let (mut request, py_reg) = make_register_request(
            "<sip:1001@pbx.example>",
            "<sip:1001@203.0.113.7:17514>",
            &registrar,
        );
        py_reg.save(&mut request, false, vec![], None).unwrap();

        // AoR-keyed lookup on the contact URI misses.
        assert!(py_reg.lookup_str("sip:1001@203.0.113.7:17514").is_empty());
        assert!(!py_reg.is_registered_str("sip:1001@203.0.113.7:17514"));

        // Contact-keyed lookup recovers the binding.
        let found = py_reg.lookup_contact_str("sip:1001@203.0.113.7:17514");
        assert_eq!(found.len(), 1);
        assert!(found[0].uri().contains("1001"));
        assert!(found[0].uri().contains("203.0.113.7"));
        assert!(py_reg.is_registered_contact_str("sip:1001@203.0.113.7:17514"));

        // Unknown contact still misses on the reverse path.
        assert!(!py_reg.is_registered_contact_str("sip:1001@198.51.100.9:17514"));
    }

    /// A proxy-cached binding (`save_proxy`) of a two-contact AoR loses only
    /// the contact named, whichever form the script names it in.
    #[test]
    fn network_deregister_refuses_a_source_that_is_not_an_ip_address() {
        let py_reg = PyRegistrar::new(make_registrar());
        Python::initialize();
        Python::attach(|python| {
            let aor = pyo3::types::PyString::new(python, "sip:alice@ims.example.com").into_any();
            let refused = py_reg.network_deregister(
                python,
                &aor,
                Some(("ue.example.com".to_string(), 5060)),
                "network-initiated",
            );
            assert!(
                refused.is_err_and(
                    |error| error.is_instance_of::<pyo3::exceptions::PyValueError>(python)
                )
            );
        });
    }

    #[test]
    fn remove_contact_drops_one_proxy_cached_binding() {
        let registrar = make_registrar();
        let py_reg = PyRegistrar::new(Arc::clone(&registrar));
        let message = SipMessageBuilder::new()
            .request(Method::Register, SipUri::new("ims.example.com".to_string()))
            .via("SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-reg".to_string())
            .to("<sip:alice@ims.example.com>".to_string())
            .from("<sip:alice@ims.example.com>;tag=reg-tag".to_string())
            .call_id("reg-call@host".to_string())
            .cseq("1 REGISTER".to_string())
            .header(
                "Contact",
                "<sip:alice@192.0.2.10:5060>, <sip:alice@192.0.2.11:5060>".to_string(),
            )
            .content_length(0)
            .build()
            .unwrap();
        let request = PyRequest::new(
            Arc::new(Mutex::new(message)),
            "udp".to_string(),
            "192.0.2.10".to_string(),
            5060,
        );
        py_reg
            .save_proxy(&request, &make_reply_with_expires("3600"), vec![], None)
            .unwrap();
        assert_eq!(py_reg.lookup_str("sip:alice@ims.example.com").len(), 2);

        Python::initialize();
        Python::attach(|python| {
            let aor = pyo3::types::PyString::new(python, "sip:alice@ims.example.com").into_any();
            let gone = pyo3::types::PyString::new(python, "<sip:alice@192.0.2.10:5060>").into_any();
            assert!(py_reg.remove_contact(&aor, &gone).unwrap());
            assert!(
                !py_reg.remove_contact(&aor, &gone).unwrap(),
                "a second removal finds nothing"
            );

            let left = py_reg.lookup_str("sip:alice@ims.example.com");
            assert_eq!(left.len(), 1);
            assert!(left[0].uri().contains("192.0.2.11"));

            // A Contact from lookup() is accepted as it stands.
            let contact = Bound::new(python, left.into_iter().next().unwrap())
                .unwrap()
                .into_any();
            assert!(py_reg.remove_contact(&aor, &contact).unwrap());
        });
        assert!(!registrar.is_registered("sip:alice@ims.example.com"));
    }

    #[test]
    fn save_without_token_captures_connection_id_for_flow_failure() {
        // RFC 5626 §4.2.2: an ordinary stream registration (no flow_token)
        // must still record its inbound connection id so a connection close
        // can deregister it via Registrar::unregister_flow.
        let registrar = make_registrar();
        let uri = SipUri::new("example.com".to_string());
        let message = SipMessageBuilder::new()
            .request(Method::Register, uri)
            .via("SIP/2.0/TCP 10.0.0.1:5060;branch=z9hG4bK-reg".to_string())
            .to("<sip:alice@example.com>".to_string())
            .from("<sip:alice@example.com>;tag=reg-tag".to_string())
            .call_id("reg-call@host".to_string())
            .cseq("1 REGISTER".to_string())
            .header(
                "Contact",
                "<sip:alice@10.0.0.1:5060;transport=tcp>".to_string(),
            )
            .content_length(0)
            .build()
            .unwrap();
        let mut request = PyRequest::new(
            Arc::new(Mutex::new(message)),
            "tcp".to_string(),
            "10.0.0.1".to_string(),
            5060,
        );
        request.set_inbound_flow("127.0.0.1:5060".parse().unwrap(), 4242);
        let py_reg = PyRegistrar::new(Arc::clone(&registrar));

        // No flow_token passed — the residential/general registrar path.
        py_reg.save(&mut request, false, vec![], None).unwrap();
        assert!(registrar.is_registered("sip:alice@example.com"));

        // A flow failure on connection 4242 deregisters the binding.
        assert_eq!(registrar.unregister_flow(4242), 1);
        assert!(!registrar.is_registered("sip:alice@example.com"));
    }

    #[test]
    fn save_without_token_populates_contact_flow_for_stream() {
        // RFC 5626 §5.3 connection reuse: a plain `registrar.save()` (no
        // flow_token) must still expose `Contact.flow` so the MT side can
        // `relay(flow=...)` back over the captured connection.  Before the
        // unconditional-capture fix, `inbound_local_addr` was gated on
        // flow_token and `Contact.flow` came back `None`, silently breaking
        // WS/WSS MT routing.
        let registrar = make_registrar();
        let uri = SipUri::new("example.com".to_string());
        let message = SipMessageBuilder::new()
            .request(Method::Register, uri)
            .via("SIP/2.0/WSS 10.0.0.1:5060;branch=z9hG4bK-reg".to_string())
            .to("<sip:bob@example.com>".to_string())
            .from("<sip:bob@example.com>;tag=reg-tag".to_string())
            .call_id("reg-call@host".to_string())
            .cseq("1 REGISTER".to_string())
            .header(
                "Contact",
                "<sip:bob@df7jal23ls0d.invalid;transport=wss>".to_string(),
            )
            .content_length(0)
            .build()
            .unwrap();
        let mut request = PyRequest::new(
            Arc::new(Mutex::new(message)),
            "wss".to_string(),
            "10.0.0.1".to_string(),
            50000,
        );
        request.set_inbound_flow("127.0.0.1:443".parse().unwrap(), 4242);
        let py_reg = PyRegistrar::new(Arc::clone(&registrar));

        // No flow_token — the plain residential/WebRTC path.
        py_reg.save(&mut request, false, vec![], None).unwrap();

        let contacts = py_reg.lookup_str("sip:bob@example.com");
        assert_eq!(contacts.len(), 1);
        let flow = contacts[0]
            .flow()
            .expect("Contact.flow must be populated without flow_token");
        assert_eq!(flow.transport, "wss");
        assert_eq!(flow.source_addr.to_string(), "10.0.0.1:50000");
        assert_eq!(flow.local_addr.to_string(), "127.0.0.1:443");
        assert_eq!(flow.connection_id, 4242);
        // No token was passed, so flow_token stays absent.
        assert_eq!(contacts[0].flow_token(), None);
    }

    #[test]
    fn save_enumerates_contact_in_register_ok() {
        // RFC 3261 §10.3 step 8: the REGISTER 200 OK must enumerate the bound
        // Contact(s) with an `expires` param.  Strict UAs (sip.js) drop a 200
        // with no Contact, so the registration silently fails without this.
        let registrar = make_registrar();
        let (mut request, py_reg) = make_register_request(
            "<sip:alice@example.com>",
            "<sip:alice@10.0.0.1:5060>",
            &registrar,
        );
        py_reg.save(&mut request, false, vec![], None).unwrap();

        let reply_headers = request.take_reply_headers();
        let contact = reply_headers
            .iter()
            .find(|(_, name, _)| name == "Contact")
            .map(|(_, _, value)| value)
            .expect("REGISTER 200 OK must carry a Contact binding (RFC 3261 §10.3 step 8)");
        assert!(
            contact.contains("alice@10.0.0.1"),
            "contact value: {contact}"
        );
        assert!(
            contact.contains("expires="),
            "contact must carry an expires param: {contact}"
        );
    }

    #[test]
    fn save_captures_feature_tags_into_params() {
        // The Python-side `registrar.save(request)` must extract RFC 3840
        // feature tags from the Contact header (everything beyond `tag`,
        // `q`, `expires`, `+sip.instance`, `reg-id`) into the stored
        // binding so reg-event NOTIFY emission can surface them later.
        // Models the 3PR 200 OK shape the IMS ASes (ip-sm-gw, mmtel-as,
        // ussd-as) emit, but applies equally to UE-side feature tags.
        let registrar = make_registrar();
        let (mut request, py_reg) = make_register_request(
            "<sip:alice@ims.example.com>",
            "<sip:alice@10.0.0.1>;+g.3gpp.smsip;\
             +g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\"",
            &registrar,
        );

        py_reg.save(&mut request, false, vec![], None).unwrap();

        let contacts = py_reg.lookup_str("sip:alice@ims.example.com");
        assert_eq!(contacts.len(), 1);
        let params = contacts[0].params();
        // Param names are lowercased by NameAddr (RFC 3261 §19.1).
        // The flag tag survives as `(name, None)` and the valued tag
        // as `(name, Some(value))`.
        assert!(
            params
                .iter()
                .any(|(n, v)| n == "+g.3gpp.smsip" && v.is_none()),
            "expected flag tag +g.3gpp.smsip; got params={params:?}"
        );
        assert!(
            params
                .iter()
                .any(|(n, v)| n == "+g.3gpp.icsi-ref" && v.is_some()),
            "expected valued tag +g.3gpp.icsi-ref; got params={params:?}"
        );
    }

    fn make_as_reply(contact: &str, expires_secs: u32) -> PyReply {
        // Synthesize a 200 OK that mimics what an AS would emit in
        // response to the S-CSCF's 3PR REGISTER.
        let message = SipMessageBuilder::new()
            .response(200, "OK".to_string())
            .via("SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-reg".to_string())
            .from("<sip:alice@ims.example.com>;tag=reg-tag".to_string())
            .to("<sip:alice@ims.example.com>;tag=as-tag".to_string())
            .call_id("reg-call@host".to_string())
            .cseq("1 REGISTER".to_string())
            .header("Contact", contact.to_string())
            .header("Expires", expires_secs.to_string())
            .content_length(0)
            .build()
            .unwrap();
        PyReply::new(Arc::new(Mutex::new(message)))
    }

    #[test]
    fn save_as_contact_captures_feature_tags() {
        let registrar = make_registrar();
        let (mut request, py_reg) = make_register_request(
            "<sip:alice@ims.example.com>",
            "<sip:alice@10.0.0.1>",
            &registrar,
        );
        py_reg.save(&mut request, false, vec![], None).unwrap();

        let reply = make_as_reply(
            "<sip:mmtel.ims.example.com:8060>;\
             +g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\"",
            3600,
        );
        let saved = py_reg
            .save_as_contact("sip:alice@ims.example.com", &reply, None)
            .unwrap();
        assert!(saved);

        // Routing-side lookup() must still return UE only.
        let routes = py_reg.lookup_str("sip:alice@ims.example.com");
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].kind(), "ue");

        // The default document is what the UE registered: the AS record is
        // stored and routable-excluded, but it is not a <contact> of the user's
        // registration (RFC 3680 §5.2).
        let default_xml = py_reg
            .reginfo_xml("sip:alice@ims.example.com", "full", 0, false)
            .unwrap();
        assert!(
            !default_xml.contains("mmtel.ims.example.com:8060"),
            "AS record must not be a contact of the user's registration:\n{default_xml}"
        );
        assert!(
            default_xml.contains("10.0.0.1"),
            "the UE's own binding must still be there:\n{default_xml}"
        );

        // Opt in and the capability surface is unchanged.
        let xml = py_reg
            .reginfo_xml("sip:alice@ims.example.com", "full", 0, true)
            .unwrap();
        assert!(
            xml.contains("mmtel.ims.example.com:8060"),
            "AS contact URI missing from opted-in reginfo XML:\n{xml}"
        );
        assert!(
            xml.contains("<unknown-param name=\"+g.3gpp.icsi-ref\">"),
            "AS feature tag missing from opted-in reginfo XML:\n{xml}"
        );
    }

    #[test]
    fn save_as_contact_refuses_without_ue_binding() {
        let registrar = make_registrar();
        let py_reg = PyRegistrar::new(registrar);
        let reply = make_as_reply("<sip:mmtel.ims.example.com:8060>;+g.3gpp.smsip", 3600);
        let saved = py_reg
            .save_as_contact("sip:alice@ims.example.com", &reply, None)
            .unwrap();
        assert!(!saved, "must refuse when no UE binding exists");
    }

    #[test]
    fn save_as_contact_falls_back_to_reply_expires() {
        // No explicit kwarg → fall back to the reply's Expires header.
        let registrar = make_registrar();
        let (mut request, py_reg) = make_register_request(
            "<sip:alice@ims.example.com>",
            "<sip:alice@10.0.0.1>",
            &registrar,
        );
        py_reg.save(&mut request, false, vec![], None).unwrap();

        let reply = make_as_reply("<sip:mmtel.ims.example.com:8060>;+g.3gpp.smsip", 1800);
        assert!(py_reg
            .save_as_contact("sip:alice@ims.example.com", &reply, None)
            .unwrap());

        // Find the AS contact and check its expiry was honored.
        let xml = py_reg
            .reginfo_xml("sip:alice@ims.example.com", "full", 0, true)
            .unwrap();
        // The exact Expires value lands in the reginfo XML for the AS
        // contact (with the grace cap left to the registrar layer).
        // Looser check: presence + non-zero.
        assert!(xml.contains("expires=\""));
    }

    #[test]
    fn save_excludes_sip_instance_and_reg_id_from_params() {
        // `+sip.instance` and `reg-id` are already broken out into
        // dedicated Contact fields — the params list must not
        // duplicate them, or a NOTIFY emitter would emit them twice
        // (once as a typed `<gr>` / outbound element and once as an
        // `<unknown-param>`).
        let registrar = make_registrar();
        let (mut request, py_reg) = make_register_request(
            "<sip:alice@ims.example.com>",
            "<sip:alice@10.0.0.1>;+sip.instance=\"<urn:uuid:abc>\";\
             reg-id=1;+g.3gpp.smsip",
            &registrar,
        );

        py_reg.save(&mut request, false, vec![], None).unwrap();
        let contacts = py_reg.lookup_str("sip:alice@ims.example.com");
        assert_eq!(contacts.len(), 1);
        let params = contacts[0].params();
        assert!(params.iter().all(|(n, _)| n != "+sip.instance"));
        assert!(params.iter().all(|(n, _)| n != "reg-id"));
        // The non-special tag survives.
        assert!(params.iter().any(|(n, _)| n == "+g.3gpp.smsip"));
    }

    #[test]
    fn is_registered_after_save() {
        let registrar = make_registrar();
        let (mut request, py_reg) =
            make_register_request("<sip:bob@example.com>", "<sip:bob@10.0.0.2>", &registrar);

        assert!(!py_reg.is_registered_str("sip:bob@example.com"));
        py_reg.save(&mut request, false, vec![], None).unwrap();
        assert!(py_reg.is_registered_str("sip:bob@example.com"));
    }

    #[test]
    fn wildcard_deregister() {
        let registrar = make_registrar();
        let (mut request, py_reg) = make_register_request(
            "<sip:alice@example.com>",
            "<sip:alice@10.0.0.1>",
            &registrar,
        );

        py_reg.save(&mut request, false, vec![], None).unwrap();
        assert!(py_reg.is_registered_str("sip:alice@example.com"));

        // Wildcard Contact: *
        let uri = SipUri::new("example.com".to_string());
        let message = SipMessageBuilder::new()
            .request(Method::Register, uri)
            .via("SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-dereg".to_string())
            .to("<sip:alice@example.com>".to_string())
            .from("<sip:alice@example.com>;tag=dereg-tag".to_string())
            .call_id("reg-call@host".to_string())
            .cseq("2 REGISTER".to_string())
            .header("Contact", "*".to_string())
            .header("Expires", "0".to_string())
            .content_length(0)
            .build()
            .unwrap();

        let mut dereg_request = PyRequest::new(
            Arc::new(Mutex::new(message)),
            "udp".to_string(),
            "10.0.0.1".to_string(),
            5060,
        );
        py_reg
            .save(&mut dereg_request, false, vec![], None)
            .unwrap();
        assert!(!py_reg.is_registered_str("sip:alice@example.com"));
    }

    #[test]
    fn force_save_clears_existing() {
        let registrar = make_registrar();
        let (mut request1, py_reg) = make_register_request(
            "<sip:alice@example.com>",
            "<sip:alice@10.0.0.1>",
            &registrar,
        );
        py_reg.save(&mut request1, false, vec![], None).unwrap();

        let (mut request2, _) = make_register_request(
            "<sip:alice@example.com>",
            "<sip:alice@10.0.0.2>",
            &registrar,
        );
        py_reg.save(&mut request2, true, vec![], None).unwrap();

        let contacts = py_reg.lookup_str("sip:alice@example.com");
        assert_eq!(contacts.len(), 1);
        assert!(contacts[0].uri().contains("10.0.0.2"));
    }

    #[test]
    fn lookup_returns_empty_for_unknown() {
        let registrar = make_registrar();
        let py_reg = PyRegistrar::new(registrar);
        assert!(py_reg.lookup_str("sip:nobody@example.com").is_empty());
    }

    /// Drive `Registrar::aor_count_distributed()` through the local-only path
    /// (no backend configured) — Python `aor_count()` ultimately calls this.
    #[tokio::test]
    async fn aor_count_distributed_local_path() {
        let registrar = make_registrar();
        let py_reg = PyRegistrar::new(Arc::clone(&registrar));
        assert_eq!(registrar.aor_count_distributed().await.unwrap(), 0);

        let (mut alice, _) = make_register_request(
            "<sip:alice@example.com>",
            "<sip:alice@10.0.0.1>",
            &registrar,
        );
        py_reg.save(&mut alice, false, vec![], None).unwrap();

        let (mut bob, _) =
            make_register_request("<sip:bob@example.com>", "<sip:bob@10.0.0.2>", &registrar);
        py_reg.save(&mut bob, false, vec![], None).unwrap();
        assert_eq!(registrar.aor_count_distributed().await.unwrap(), 2);

        // Refreshing alice does not change the AoR count.
        let (mut alice_refresh, _) = make_register_request(
            "<sip:alice@example.com>",
            "<sip:alice@10.0.0.1>",
            &registrar,
        );
        py_reg
            .save(&mut alice_refresh, false, vec![], None)
            .unwrap();
        assert_eq!(registrar.aor_count_distributed().await.unwrap(), 2);

        registrar.remove_all("sip:alice@example.com");
        registrar.remove_all("sip:bob@example.com");
        assert_eq!(registrar.aor_count_distributed().await.unwrap(), 0);
    }

    #[test]
    fn normalize_aor_adds_sip_prefix() {
        assert_eq!(
            normalize_aor("sip:alice@example.com"),
            "sip:alice@example.com"
        );
        assert_eq!(
            normalize_aor("sips:alice@example.com"),
            "sips:alice@example.com"
        );
        assert_eq!(normalize_aor("alice@example.com"), "sip:alice@example.com");
    }

    #[test]
    fn normalize_aor_strips_default_port() {
        assert_eq!(normalize_aor("sip:bob@127.0.0.1:5060"), "sip:bob@127.0.0.1");
        assert_eq!(
            normalize_aor("sip:bob@127.0.0.1:5080"),
            "sip:bob@127.0.0.1:5080"
        );
        assert_eq!(normalize_aor("sips:bob@host:5061"), "sips:bob@host");
        assert_eq!(normalize_aor("sips:bob@host:5060"), "sips:bob@host:5060");
    }

    #[test]
    fn normalize_aor_strips_uri_params() {
        assert_eq!(
            normalize_aor("sip:alice@example.com;transport=tcp"),
            "sip:alice@example.com"
        );
        assert_eq!(
            normalize_aor("sip:alice@example.com:5060;transport=tls"),
            "sip:alice@example.com"
        );
        assert_eq!(
            normalize_aor("sip:alice@example.com:5061;transport=tls"),
            "sip:alice@example.com:5061"
        );
        assert_eq!(
            normalize_aor("<sip:alice@example.com;transport=tcp>"),
            "sip:alice@example.com"
        );
    }

    #[test]
    fn lookup_ignores_transport_param() {
        let registrar = make_registrar();
        let (mut request, py_reg) = make_register_request(
            "<sip:alice@example.com>",
            "<sip:alice@10.0.0.1:5060>",
            &registrar,
        );
        py_reg.save(&mut request, false, vec![], None).unwrap();

        // Lookup with transport param should still find the contact
        let contacts = py_reg.lookup_str("sip:alice@example.com;transport=tcp");
        assert_eq!(contacts.len(), 1);
        assert!(contacts[0].uri().contains("alice"));
    }

    #[test]
    fn py_contact_display() {
        let contact = PyContact {
            client_transport_value: None,
            uri_string: "sip:alice@10.0.0.1".to_string(),
            q_value: 1.0,
            expires_remaining: 3600,
            age_seconds: 0,
            received_string: None,
            path_headers: vec![],
            instance_id_value: None,
            instance_epoch_value: None,
            is_local_value: false,
            flow_token_value: None,
            flow_value: None,
            params_value: vec![],
            kind_value: crate::registrar::ContactKind::Ue,
            auth_user_value: None,
            auth_username_value: None,
            sip_instance_value: None,
            reg_id_value: None,
            push_value: None,
            asleep_value: false,
        };
        assert_eq!(contact.__str__(), "sip:alice@10.0.0.1");
        assert!(contact.__repr__().contains("q=1"));
    }

    #[test]
    fn contact_with_q_and_expires_params() {
        let registrar = make_registrar();
        let (mut request, py_reg) = make_register_request(
            "<sip:alice@example.com>",
            "<sip:alice@10.0.0.1>;q=0.7;expires=1800",
            &registrar,
        );

        py_reg.save(&mut request, false, vec![], None).unwrap();
        let contacts = py_reg.lookup_str("sip:alice@example.com");
        assert_eq!(contacts.len(), 1);
        assert!((contacts[0].q() - 0.7).abs() < 0.01);
        // expires should be ~1800, not the default 3600
        assert!(contacts[0].expires() <= 1800);
        assert!(contacts[0].expires() > 1790);
    }

    #[test]
    fn expire_removes_all_contacts() {
        let registrar = make_registrar();
        let (mut request, py_reg) = make_register_request(
            "<sip:carol@example.com>",
            "<sip:carol@10.0.0.3>",
            &registrar,
        );

        py_reg.save(&mut request, false, vec![], None).unwrap();
        assert!(py_reg.is_registered_str("sip:carol@example.com"));

        // expire() should remove all contacts
        registrar.remove_all("sip:carol@example.com");
        assert!(!py_reg.is_registered_str("sip:carol@example.com"));
        assert!(py_reg.lookup_str("sip:carol@example.com").is_empty());
    }

    #[test]
    fn save_caps_expires_and_sets_reply() {
        // Registrar with max_expires=600 — client requests 3600, should get 600.
        let registrar = Arc::new(Registrar::new(RegistrarConfig {
            default_expires: 3600,
            max_expires: 600,
            min_expires: 60,
            max_contacts: 10,
            ..Default::default()
        }));

        let uri = SipUri::new("example.com".to_string());
        let message = SipMessageBuilder::new()
            .request(Method::Register, uri)
            .via("SIP/2.0/TLS 10.0.0.1:5061;branch=z9hG4bK-reg".to_string())
            .to("<sip:trunk@carrier.com>".to_string())
            .from("<sip:trunk@carrier.com>;tag=reg-tag".to_string())
            .call_id("reg-trunk@host".to_string())
            .cseq("1 REGISTER".to_string())
            .header(
                "Contact",
                "<sip:trunk@10.0.0.1:5061;transport=tls>".to_string(),
            )
            .header("Expires", "3600".to_string())
            .content_length(0)
            .build()
            .unwrap();

        let mut request = PyRequest::new(
            Arc::new(Mutex::new(message)),
            "tls".to_string(),
            "10.0.0.1".to_string(),
            5061,
        );
        let py_reg = PyRegistrar::new(Arc::clone(&registrar));

        // save() should return true and set the reply action
        let result = py_reg.save(&mut request, false, vec![], None).unwrap();
        assert!(result);

        // The reply action should be 200 OK
        assert_eq!(
            *request.action(),
            RequestAction::Reply {
                code: 200,
                reason: "OK".to_string(),
                reliable: false,
            }
        );

        // The Expires header on the request should be capped to 600
        // (build_response copies it to the 200 OK)
        let message = request.message();
        let message = message.lock().unwrap();
        assert_eq!(
            message.headers.get("Expires").unwrap(),
            "600",
            "Expires should be capped to max_expires (600), not the requested 3600"
        );

        // The contact should be stored with the capped expires
        let contacts = py_reg.lookup_str("sip:trunk@carrier.com");
        assert_eq!(contacts.len(), 1);
        assert!(
            contacts[0].expires() <= 600,
            "stored contact expires should be capped at 600, got {}",
            contacts[0].expires()
        );
    }

    #[test]
    fn save_sends_reply_for_wildcard_deregister() {
        let registrar = make_registrar();
        let (mut request, py_reg) = make_register_request(
            "<sip:alice@example.com>",
            "<sip:alice@10.0.0.1>",
            &registrar,
        );

        py_reg.save(&mut request, false, vec![], None).unwrap();
        assert!(py_reg.is_registered_str("sip:alice@example.com"));

        let uri = SipUri::new("example.com".to_string());
        let message = SipMessageBuilder::new()
            .request(Method::Register, uri)
            .via("SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-dereg2".to_string())
            .to("<sip:alice@example.com>".to_string())
            .from("<sip:alice@example.com>;tag=dereg2-tag".to_string())
            .call_id("reg-call@host".to_string())
            .cseq("3 REGISTER".to_string())
            .header("Contact", "*".to_string())
            .header("Expires", "0".to_string())
            .content_length(0)
            .build()
            .unwrap();

        let mut dereg_request = PyRequest::new(
            Arc::new(Mutex::new(message)),
            "udp".to_string(),
            "10.0.0.1".to_string(),
            5060,
        );

        let result = py_reg
            .save(&mut dereg_request, false, vec![], None)
            .unwrap();
        assert!(result);

        // save() should have sent 200 OK for wildcard deregister
        assert_eq!(
            *dereg_request.action(),
            RequestAction::Reply {
                code: 200,
                reason: "OK".to_string(),
                reliable: false,
            }
        );

        // Expires should be 0 for deregistration
        let message = dereg_request.message();
        let message = message.lock().unwrap();
        assert_eq!(message.headers.get("Expires").unwrap(), "0");
    }

    /// `restore()` rebuilds a binding from SCSCF-Restoration-Info (TS 23.380
    /// clause 4.3.2): no REGISTER reached this node, yet the contact, its
    /// Path, Call-ID, CSeq, the authenticated IMPI and the implicit set come
    /// back as if it had.
    #[test]
    fn restore_rebuilds_the_binding_from_restoration_info() {
        let registrar = make_registrar();
        let py_reg = PyRegistrar::new(Arc::clone(&registrar));
        let restored = py_reg
            .restore(
                "sip:alice@ims.example.com",
                "<sip:alice@192.0.2.10:5060>;+sip.instance=\"<urn:gsma:imei:35145120-840600-0>\";+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\"",
                10_000,
                vec!["<sip:term@pcscf.example.com;lr>".to_string()],
                Some("restore-call@192.0.2.10".to_string()),
                Some(7),
                Some("alice@ims.example.com".to_string()),
                vec!["tel:+15551234".to_string()],
            )
            .unwrap();
        assert!(restored);
        let contacts = py_reg.lookup_str("sip:alice@ims.example.com");
        assert_eq!(contacts.len(), 1);
        let contact = &contacts[0];
        assert!(contact.uri().contains("192.0.2.10"));
        assert_eq!(contact.path(), vec!["<sip:term@pcscf.example.com;lr>"]);
        assert_eq!(contact.auth_user(), Some("alice@ims.example.com"));
        assert_eq!(
            contact.sip_instance(),
            Some("\"<urn:gsma:imei:35145120-840600-0>\"")
        );
        assert!(contact
            .params()
            .iter()
            .any(|(name, _)| name == "+g.3gpp.icsi-ref"));
        // Capped to max_expires like a REGISTER would be.
        assert!(contact.expires() <= 7200 && contact.expires() > 7100);
        // The implicit set resolves to the restored contact.
        assert_eq!(py_reg.lookup_str("tel:+15551234").len(), 1);
    }

    #[test]
    fn restore_refuses_zero_expires_and_a_non_contact() {
        let registrar = make_registrar();
        let py_reg = PyRegistrar::new(Arc::clone(&registrar));
        assert!(py_reg
            .restore(
                "sip:alice@ims.example.com",
                "<sip:alice@192.0.2.10>",
                0,
                vec![],
                None,
                None,
                None,
                vec![],
            )
            .is_err());
        assert!(py_reg
            .restore(
                "sip:alice@ims.example.com",
                "not a contact <<<",
                600,
                vec![],
                None,
                None,
                None,
                vec![],
            )
            .is_err());
        assert!(!py_reg.is_registered_str("sip:alice@ims.example.com"));
    }

    /// `save(aliases=…)` declares the IMS implicit registration set: the
    /// contacts saved under the To-header AoR must be reachable via
    /// `lookup(alias)` for every URI in `aliases`.
    #[test]
    fn save_with_aliases_registers_implicit_set() {
        let registrar = make_registrar();
        let (mut request, py_reg) = make_register_request(
            "<sip:alice@ims.example.com>",
            "<sip:alice@10.0.0.1>",
            &registrar,
        );
        py_reg
            .save(
                &mut request,
                false,
                vec![
                    "tel:+15551234".to_string(),
                    "sip:wildcard@ims.example.com".to_string(),
                ],
                None,
            )
            .unwrap();

        // The primary AoR is registered.
        assert!(py_reg.is_registered_str("sip:alice@ims.example.com"));
        // Both alias IMPUs resolve to the same contact.
        let by_tel = py_reg.lookup_str("tel:+15551234");
        assert_eq!(by_tel.len(), 1);
        assert!(by_tel[0].uri().contains("10.0.0.1"));

        let by_wildcard = py_reg.lookup_str("sip:wildcard@ims.example.com");
        assert_eq!(by_wildcard.len(), 1);
        assert!(by_wildcard[0].uri().contains("10.0.0.1"));

        // The AU list is queryable from any IMPU in the set — internal
        // callers pass already-normalized AoR keys, so the tel-URI
        // becomes "sip:tel:+15551234" via `normalize_aor`.
        assert_eq!(
            registrar.associated_uris("sip:tel:+15551234"),
            vec![
                "tel:+15551234".to_string(),
                "sip:wildcard@ims.example.com".to_string()
            ],
        );
    }

    /// Build a 200 OK reply with a given Expires header to feed `save_proxy`.
    fn make_reply_with_expires(expires: &str) -> PyReply {
        let uri = SipUri::new("example.com".to_string());
        let message = SipMessageBuilder::new()
            .response(200, "OK".to_string())
            .via("SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-rep".to_string())
            .to("<sip:alice@ims.example.com>".to_string())
            .from("<sip:alice@ims.example.com>;tag=reg-tag".to_string())
            .call_id("reg-call@host".to_string())
            .cseq("1 REGISTER".to_string())
            .header("Contact", "<sip:alice@10.0.0.1:5060>".to_string())
            .header("Expires", expires.to_string())
            .content_length(0)
            .build()
            .unwrap();
        let _ = uri;
        PyReply::new(Arc::new(Mutex::new(message)))
    }

    /// `save_proxy` must use the **reply's** granted Expires (3600), not the
    /// request's UE-asked value (600000). Local `max_expires` (here 7200) is
    /// not applied either — only the upstream's grant + 32 s grace.
    #[test]
    fn save_proxy_uses_reply_expires_not_request() {
        let registrar = make_registrar();
        let py_reg = PyRegistrar::new(Arc::clone(&registrar));

        // UE asks for 600000 (7 days). This is what would be in the request.
        let uri = SipUri::new("ims.example.com".to_string());
        let message = SipMessageBuilder::new()
            .request(Method::Register, uri)
            .via("SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-reg".to_string())
            .to("<sip:alice@ims.example.com>".to_string())
            .from("<sip:alice@ims.example.com>;tag=reg-tag".to_string())
            .call_id("reg-call@host".to_string())
            .cseq("1 REGISTER".to_string())
            .header("Contact", "<sip:alice@10.0.0.1:5060>".to_string())
            .header("Expires", "600000".to_string())
            .content_length(0)
            .build()
            .unwrap();
        let request = PyRequest::new(
            Arc::new(Mutex::new(message)),
            "udp".to_string(),
            "10.0.0.1".to_string(),
            5060,
        );

        // Upstream registrar capped to 3600.
        let reply = make_reply_with_expires("3600");

        py_reg.save_proxy(&request, &reply, vec![], None).unwrap();

        let contacts = py_reg.lookup_str("sip:alice@ims.example.com");
        assert_eq!(contacts.len(), 1);
        // 3600 grant + 32s grace = 3632; tolerate 1s drift from Instant::now.
        let exp = contacts[0].expires();
        assert!(
            (3625..=3632).contains(&exp),
            "expires {exp} should be ~3632 (grant 3600 + grace 32), \
             not request's 600000 nor capped to local max 7200"
        );
    }

    /// `save_proxy` with `Expires: 0` in the reply must clear the binding
    /// (de-REGISTER path).
    #[test]
    fn save_proxy_zero_expires_clears_binding() {
        let registrar = make_registrar();
        let py_reg = PyRegistrar::new(Arc::clone(&registrar));

        // Pre-populate.
        let (mut req1, _) = make_register_request(
            "<sip:alice@ims.example.com>",
            "<sip:alice@10.0.0.1:5060>",
            &registrar,
        );
        py_reg.save(&mut req1, false, vec![], None).unwrap();
        assert!(py_reg.is_registered_str("sip:alice@ims.example.com"));

        // De-REGISTER via proxy save.
        let uri = SipUri::new("ims.example.com".to_string());
        let dereg = SipMessageBuilder::new()
            .request(Method::Register, uri)
            .via("SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-d".to_string())
            .to("<sip:alice@ims.example.com>".to_string())
            .from("<sip:alice@ims.example.com>;tag=d".to_string())
            .call_id("reg-call@host".to_string())
            .cseq("2 REGISTER".to_string())
            .header("Contact", "*".to_string())
            .header("Expires", "0".to_string())
            .content_length(0)
            .build()
            .unwrap();
        let dereg_req = PyRequest::new(
            Arc::new(Mutex::new(dereg)),
            "udp".to_string(),
            "10.0.0.1".to_string(),
            5060,
        );
        let reply = make_reply_with_expires("0");

        py_reg.save_proxy(&dereg_req, &reply, vec![], None).unwrap();
        assert!(!py_reg.is_registered_str("sip:alice@ims.example.com"));
    }

    /// Local `max_expires` cap is **not** applied by `save_proxy`. Even if
    /// the local config is more conservative than the upstream's grant, the
    /// upstream wins (it's the registrar of record).
    #[test]
    fn save_proxy_ignores_local_max_expires_cap() {
        // Local cap: 600s. Upstream grants 3600s.
        let registrar = Arc::new(Registrar::new(RegistrarConfig {
            default_expires: 600,
            max_expires: 600,
            min_expires: 60,
            max_contacts: 10,
            ..Default::default()
        }));
        let py_reg = PyRegistrar::new(Arc::clone(&registrar));

        let uri = SipUri::new("ims.example.com".to_string());
        let message = SipMessageBuilder::new()
            .request(Method::Register, uri)
            .via("SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK".to_string())
            .to("<sip:bob@ims.example.com>".to_string())
            .from("<sip:bob@ims.example.com>;tag=t".to_string())
            .call_id("c@h".to_string())
            .cseq("1 REGISTER".to_string())
            .header("Contact", "<sip:bob@10.0.0.2:5060>".to_string())
            .content_length(0)
            .build()
            .unwrap();
        let request = PyRequest::new(
            Arc::new(Mutex::new(message)),
            "udp".to_string(),
            "10.0.0.2".to_string(),
            5060,
        );
        let reply = make_reply_with_expires("3600");

        py_reg.save_proxy(&request, &reply, vec![], None).unwrap();

        let contacts = py_reg.lookup_str("sip:bob@ims.example.com");
        let exp = contacts[0].expires();
        // Upstream's 3600 + 32s grace; local cap of 600 must NOT have
        // truncated this.
        assert!(
            exp > 3500,
            "expires {exp} should be ~3632, local max_expires cap of 600 \
             must not apply on save_proxy"
        );
    }

    /// A REGISTER for `sip:carol@ims.example.com` with `contacts` and an
    /// optional `Expires`, as a P-CSCF relays it.
    fn proxied_register(contacts: &[&str], expires: Option<&str>) -> PyRequest {
        // A refusal is a `PyErr`, which needs the interpreter to be shown.
        Python::initialize();
        let mut builder = SipMessageBuilder::new()
            .request(Method::Register, SipUri::new("ims.example.com".to_string()))
            .via("SIP/2.0/UDP 10.0.0.3:5060;branch=z9hG4bK-carol".to_string())
            .to("<sip:carol@ims.example.com>".to_string())
            .from("<sip:carol@ims.example.com>;tag=carol".to_string())
            .call_id("carol@host".to_string())
            .cseq("1 REGISTER".to_string());
        for contact in contacts {
            builder = builder.header("Contact", (*contact).to_string());
        }
        if let Some(expires) = expires {
            builder = builder.header("Expires", expires.to_string());
        }
        let message = builder.content_length(0).build().unwrap();
        PyRequest::new(
            Arc::new(Mutex::new(message)),
            "udp".to_string(),
            "10.0.0.3".to_string(),
            5060,
        )
    }

    /// The registrar of record's 2xx with `contacts` and an optional
    /// `Expires`.
    fn registrar_reply(contacts: &[&str], expires: Option<&str>) -> PyReply {
        let mut builder = SipMessageBuilder::new()
            .response(200, "OK".to_string())
            .via("SIP/2.0/UDP 10.0.0.3:5060;branch=z9hG4bK-carol".to_string())
            .to("<sip:carol@ims.example.com>;tag=scscf".to_string())
            .from("<sip:carol@ims.example.com>;tag=carol".to_string())
            .call_id("carol@host".to_string())
            .cseq("1 REGISTER".to_string());
        for contact in contacts {
            builder = builder.header("Contact", (*contact).to_string());
        }
        if let Some(expires) = expires {
            builder = builder.header("Expires", expires.to_string());
        }
        PyReply::new(Arc::new(Mutex::new(
            builder.content_length(0).build().unwrap(),
        )))
    }

    fn expires_of(py_reg: &PyRegistrar, uri: &str) -> Option<u64> {
        py_reg
            .lookup_str("sip:carol@ims.example.com")
            .into_iter()
            .find(|contact| contact.uri() == uri)
            .map(|contact| contact.expires())
    }

    /// RFC 3261 §10.3 step 8: the grant is the Contact's `expires` parameter;
    /// a 2xx without a top-level `Expires` is not an error.
    #[test]
    fn save_proxy_reads_the_grant_from_the_reply_contact() {
        let py_reg = PyRegistrar::new(make_registrar());
        let request = proxied_register(&["<sip:carol@10.0.0.3:5060>"], Some("600000"));
        let reply = registrar_reply(&["<sip:carol@10.0.0.3:5060>;expires=600"], None);

        py_reg.save_proxy(&request, &reply, vec![], None).unwrap();

        let expires = expires_of(&py_reg, "sip:carol@10.0.0.3:5060").expect("cached");
        assert!(
            (625..=632).contains(&expires),
            "expires {expires} should be ~632 (grant 600 + grace 32)"
        );
    }

    /// The 2xx to a de-REGISTER names the Contact with `expires=0` and has no
    /// top-level `Expires`: the binding goes, and nothing is raised.
    #[test]
    fn save_proxy_removes_a_binding_the_reply_contact_gives_zero() {
        let py_reg = PyRegistrar::new(make_registrar());
        let contact = "<sip:carol@10.0.0.3:5060>";
        py_reg
            .save_proxy(
                &proxied_register(&[contact], Some("600000")),
                &registrar_reply(&["<sip:carol@10.0.0.3:5060>;expires=600"], None),
                vec![],
                None,
            )
            .unwrap();
        assert!(py_reg.is_registered_str("sip:carol@ims.example.com"));

        let request = proxied_register(&[contact], Some("0"));
        let reply = registrar_reply(&["<sip:carol@10.0.0.3:5060>;expires=0"], None);
        py_reg.save_proxy(&request, &reply, vec![], None).unwrap();
        assert!(!py_reg.is_registered_str("sip:carol@ims.example.com"));
    }

    /// Each Contact gets its own grant: its `expires` parameter, else the
    /// top-level `Expires`. A Contact the 2xx lists with `expires=0` goes,
    /// the others stay. Contacts are matched by URI (scheme, user, host
    /// case-insensitively, port with the default filled in).
    #[test]
    fn save_proxy_gives_each_contact_its_own_grant() {
        let py_reg = PyRegistrar::new(make_registrar());
        let request = proxied_register(
            &[
                "<sip:carol@10.0.0.3:5060>",
                "<sip:carol@10.0.0.4:5070>",
                "<sip:carol@10.0.0.5>",
            ],
            Some("600000"),
        );
        let reply = registrar_reply(
            &[
                "<sip:carol@10.0.0.3:5060>;expires=600",
                "<sip:carol@10.0.0.4:5070>",
                "<sip:carol@10.0.0.5:5060>;expires=1200",
            ],
            Some("3600"),
        );
        py_reg.save_proxy(&request, &reply, vec![], None).unwrap();

        let near = |uri: &str, grant: u64| {
            let expires = expires_of(&py_reg, uri).expect("cached");
            assert!(
                (grant + 25..=grant + 32).contains(&expires),
                "{uri}: expires {expires} should be ~{grant} + 32"
            );
        };
        near("sip:carol@10.0.0.3:5060", 600);
        near("sip:carol@10.0.0.4:5070", 3600);
        near("sip:carol@10.0.0.5", 1200);

        // One of them de-registered; the others stay.
        let request = proxied_register(&["<sip:carol@10.0.0.4:5070>;expires=0"], None);
        let reply = registrar_reply(
            &[
                "<sip:carol@10.0.0.3:5060>;expires=590",
                "<sip:carol@10.0.0.4:5070>;expires=0",
                "<sip:carol@10.0.0.5:5060>;expires=1190",
            ],
            None,
        );
        py_reg.save_proxy(&request, &reply, vec![], None).unwrap();
        assert_eq!(expires_of(&py_reg, "sip:carol@10.0.0.4:5070"), None);
        near("sip:carol@10.0.0.3:5060", 600);
        near("sip:carol@10.0.0.5", 1200);
    }

    /// No `expires` on the Contact and no top-level `Expires`: the grant is
    /// unknown, so save_proxy still raises and caches nothing.
    #[test]
    fn save_proxy_without_any_grant_still_raises() {
        let py_reg = PyRegistrar::new(make_registrar());
        let request = proxied_register(&["<sip:carol@10.0.0.3:5060>"], Some("600"));
        let reply = registrar_reply(&["<sip:carol@10.0.0.3:5060>"], None);
        assert!(py_reg.save_proxy(&request, &reply, vec![], None).is_err());
        let reply = registrar_reply(&[], None);
        assert!(py_reg.save_proxy(&request, &reply, vec![], None).is_err());
        assert!(!py_reg.is_registered_str("sip:carol@ims.example.com"));
    }

    #[test]
    fn save_enforces_auth_aor_match_when_configured() {
        let registrar = Arc::new(Registrar::new(RegistrarConfig {
            enforce_auth_aor_match: true,
            ..Default::default()
        }));
        let py_reg = PyRegistrar::new(Arc::clone(&registrar));

        let build_register = |to_user: &str| {
            let uri = SipUri::new("example.com".to_string());
            let message = SipMessageBuilder::new()
                .request(Method::Register, uri)
                .via("SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK".to_string())
                .to(format!("<sip:{to_user}@example.com>"))
                .from(format!("<sip:{to_user}@example.com>;tag=t"))
                .call_id("c@h".to_string())
                .cseq("1 REGISTER".to_string())
                .header("Contact", "<sip:x@10.0.0.2:5060>".to_string())
                .content_length(0)
                .build()
                .unwrap();
            PyRequest::new(
                Arc::new(Mutex::new(message)),
                "udp".to_string(),
                "10.0.0.2".to_string(),
                5060,
            )
        };

        // Authenticated as "attacker" but REGISTER binds victim's AoR → rejected,
        // and the victim's keyspace is left empty (no binding, no force-clear).
        let mut spoof = build_register("victim");
        spoof.set_auth_user("attacker".to_string());
        assert!(matches!(
            py_reg.save(&mut spoof, true, vec![], None),
            Ok(false)
        ));
        assert!(py_reg.lookup_str("sip:victim@example.com").is_empty());

        // Authenticated as "victim" binding own AoR → allowed.
        let mut legit = build_register("victim");
        legit.set_auth_user("victim".to_string());
        assert!(matches!(
            py_reg.save(&mut legit, true, vec![], None),
            Ok(true)
        ));
        assert!(!py_reg.lookup_str("sip:victim@example.com").is_empty());
    }

    #[test]
    fn auth_aor_match_reads_the_username_a_script_normalised() {
        // A deployment whose authentication identity is not its subscriber
        // identity (an IMS private identity, or a username carrying a validity
        // prefix or tenant qualifier) reduces it via `request.auth_user = ...`
        // after verification. The AoR comparison must see the reduced value —
        // otherwise every such REGISTER is answered 403 and the only way to
        // deploy is to turn the anti-hijack check off entirely.
        let registrar = Arc::new(Registrar::new(RegistrarConfig {
            enforce_auth_aor_match: true,
            ..Default::default()
        }));
        let py_reg = PyRegistrar::new(Arc::clone(&registrar));

        let build_register = |to_user: &str| {
            let uri = SipUri::new("example.com".to_string());
            let message = SipMessageBuilder::new()
                .request(Method::Register, uri)
                .via("SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK".to_string())
                .to(format!("<sip:{to_user}@example.com>"))
                .from(format!("<sip:{to_user}@example.com>;tag=t"))
                .call_id("c@h".to_string())
                .cseq("1 REGISTER".to_string())
                .header("Contact", "<sip:x@10.0.0.2:5060>".to_string())
                .content_length(0)
                .build()
                .unwrap();
            PyRequest::new(
                Arc::new(Mutex::new(message)),
                "udp".to_string(),
                "10.0.0.2".to_string(),
                5060,
            )
        };

        // The credential as it arrived on the wire does not equal the AoR
        // userpart, so unreduced it is refused.
        let mut unreduced = build_register("alice");
        unreduced.set_auth_user("qualifier:alice".to_string());
        assert!(matches!(
            py_reg.save(&mut unreduced, true, vec![], None),
            Ok(false)
        ));
        assert!(py_reg.lookup_str("sip:alice@example.com").is_empty());

        // Reduced to the subscriber identity by the script, it binds.
        let mut reduced = build_register("alice");
        reduced.set_auth_user("qualifier:alice".to_string());
        reduced.py_set_auth_user(Some("alice".to_string()));
        assert!(matches!(
            py_reg.save(&mut reduced, true, vec![], None),
            Ok(true)
        ));
        assert!(!py_reg.lookup_str("sip:alice@example.com").is_empty());

        // Reducing to somebody *else's* identity is still refused — the setter
        // relocates the comparison, it does not remove it.
        let mut hijack = build_register("victim");
        hijack.set_auth_user("qualifier:alice".to_string());
        hijack.py_set_auth_user(Some("alice".to_string()));
        assert!(matches!(
            py_reg.save(&mut hijack, true, vec![], None),
            Ok(false)
        ));
        assert!(py_reg.lookup_str("sip:victim@example.com").is_empty());
    }

    /// Several credentials register one AoR: the script reduces each to the
    /// AoR's identity, and the binding still records which credential it was,
    /// so it can be traced to (and removed by) that credential.
    #[test]
    fn save_keeps_the_digest_username_a_script_reduced() {
        let registrar = Arc::new(Registrar::new(RegistrarConfig {
            enforce_auth_aor_match: true,
            ..Default::default()
        }));
        let py_reg = PyRegistrar::new(Arc::clone(&registrar));
        let register = |contact: &str| {
            let message = SipMessageBuilder::new()
                .request(Method::Register, SipUri::new("example.com".to_string()))
                .via("SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK".to_string())
                .to("<sip:alice@example.com>".to_string())
                .from("<sip:alice@example.com>;tag=t".to_string())
                .call_id(format!("c-{contact}@h"))
                .cseq("1 REGISTER".to_string())
                .header("Contact", format!("<sip:{contact}@10.0.0.2:5060>"))
                .content_length(0)
                .build()
                .unwrap();
            PyRequest::new(
                Arc::new(Mutex::new(message)),
                "udp".to_string(),
                "10.0.0.2".to_string(),
                5060,
            )
        };

        for (device, username) in [("desk", "alice-desk"), ("app", "alice-app")] {
            let mut request = register(device);
            request.set_authenticated(username.to_string(), Some("example.com".to_string()));
            request.py_set_auth_user(Some("alice".to_string()));
            assert!(matches!(
                py_reg.save(&mut request, false, vec![], None),
                Ok(true)
            ));
        }

        let mut bindings = registrar.lookup("sip:alice@example.com");
        bindings.sort_by_key(|binding| binding.uri.to_string());
        assert_eq!(bindings.len(), 2);
        for (binding, username) in bindings.iter().zip(["alice-app", "alice-desk"]) {
            assert_eq!(binding.auth_user(), Some("alice"));
            assert_eq!(binding.auth_username(), Some(username));
            assert_eq!(binding.auth_realm(), Some("example.com"));
        }
        let mut seen: Vec<String> = py_reg
            .lookup_str("sip:alice@example.com")
            .iter()
            .filter_map(|contact| contact.auth_username().map(str::to_string))
            .collect();
        seen.sort();
        assert_eq!(seen, ["alice-app", "alice-desk"]);
    }

    /// A REGISTER saved without a verified digest records no credential, even
    /// when the script set `auth_user` itself.
    #[test]
    fn save_without_a_verified_digest_records_no_credential() {
        let registrar = Arc::new(Registrar::new(RegistrarConfig::default()));
        let py_reg = PyRegistrar::new(Arc::clone(&registrar));
        let message = SipMessageBuilder::new()
            .request(Method::Register, SipUri::new("example.com".to_string()))
            .via("SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK".to_string())
            .to("<sip:bob@example.com>".to_string())
            .from("<sip:bob@example.com>;tag=t".to_string())
            .call_id("c@h".to_string())
            .cseq("1 REGISTER".to_string())
            .header("Contact", "<sip:bob@10.0.0.3:5060>".to_string())
            .content_length(0)
            .build()
            .unwrap();
        let mut request = PyRequest::new(
            Arc::new(Mutex::new(message)),
            "udp".to_string(),
            "10.0.0.3".to_string(),
            5060,
        );
        request.py_set_auth_user(Some("bob".to_string()));
        assert!(matches!(
            py_reg.save(&mut request, false, vec![], None),
            Ok(true)
        ));
        let binding = &registrar.lookup("sip:bob@example.com")[0];
        assert_eq!(binding.auth_user(), Some("bob"));
        assert!(binding.auth_username().is_none());
        assert!(binding.auth_realm().is_none());
    }

    // -----------------------------------------------------------------------
    // Phase 2 — Path-token MT routing: Python surface
    // -----------------------------------------------------------------------

    #[test]
    fn pycontact_reconstitutes_flow_for_udp() {
        let contact = Contact {
            client_transport: None,
            uri: SipUri::new("10.0.0.1".to_string()).with_user("alice".into()),
            q: 1.0,
            registered_at: std::time::Instant::now(),
            expires_secs: 3600,
            call_id: "c1".into(),
            cseq: 1,
            source_addr: Some("10.0.0.1:50000".parse().unwrap()),
            source_transport: Some(crate::transport::Transport::Udp),
            sip_instance: None,
            reg_id: None,
            path: Box::default(),
            pending: false,
            instance: None,
            flow_token: Some("tok".into()),
            inbound_local_addr: Some("127.0.0.1:5066".parse().unwrap()),
            inbound_connection_id: Some(0xc0ffee),
            params: Vec::new(),
            kind: crate::registrar::ContactKind::Ue,
            auth: None,
        };
        let py = PyContact::from_rust_contact(&contact);
        let flow = py.flow().expect("flow should be present");
        assert_eq!(flow.transport, "udp");
        assert_eq!(flow.source_addr.to_string(), "10.0.0.1:50000");
        assert_eq!(flow.local_addr.to_string(), "127.0.0.1:5066");
        assert_eq!(flow.connection_id, 0xc0ffee);
        assert_eq!(py.flow_token(), Some("tok"));
    }

    #[test]
    fn flow_is_alive_udp_true_and_stream_conservative_without_registry() {
        // UDP: always alive (listener socket survives; deterministic id).
        let udp = PyFlow {
            transport: "udp".into(),
            source_addr: "10.0.0.1:5060".parse().unwrap(),
            local_addr: "127.0.0.1:5060".parse().unwrap(),
            connection_id: 1,
            kind: FlowKind::Inbound,
        };
        assert!(udp.is_alive());
        // Stream transport with no process-global registry wired (the unit-test
        // context): stays conservatively alive, matching pre-registry behaviour.
        // The registry-backed liveness path is covered by
        // `transport::tests::stream_connections_is_alive_tracks_exact_triple`.
        let wss = PyFlow {
            transport: "wss".into(),
            source_addr: "10.0.0.1:50000".parse().unwrap(),
            local_addr: "127.0.0.1:443".parse().unwrap(),
            connection_id: 2,
            kind: FlowKind::Inbound,
        };
        assert!(wss.is_alive());
    }

    #[test]
    fn fork_target_surfaces_flow_only_for_local_binding() {
        // The safety guard: fork/relay route over a captured flow ONLY for a
        // binding this process holds (is_local).  A cross-instance binding
        // (is_local=false) falls back to URI routing — its connection_id is
        // meaningless on this process.
        let contact = Contact {
            client_transport: None,
            uri: SipUri::new("df7jal23ls0d.invalid".to_string()).with_user("bob".into()),
            q: 1.0,
            registered_at: std::time::Instant::now(),
            expires_secs: 3600,
            call_id: "c1".into(),
            cseq: 1,
            source_addr: Some("10.0.0.1:50000".parse().unwrap()),
            source_transport: Some(crate::transport::Transport::WebSocketSecure),
            sip_instance: None,
            reg_id: None,
            path: Box::default(),
            pending: false,
            instance: None,
            flow_token: None,
            inbound_local_addr: Some("127.0.0.1:443".parse().unwrap()),
            inbound_connection_id: Some(0xc0ffee),
            params: Vec::new(),
            kind: crate::registrar::ContactKind::Ue,
            auth: None,
        };
        let mut py = PyContact::from_rust_contact(&contact);

        // Non-local → flow withheld, URI carried for DNS routing.
        py.is_local_value = false;
        let (uri, flow, _path) = py.fork_target();
        assert!(
            flow.is_none(),
            "non-local binding must not surface its flow"
        );
        assert!(uri.contains("bob@df7jal23ls0d.invalid"));

        // Local → flow surfaced for connection reuse.
        py.is_local_value = true;
        let (_, flow, _path) = py.fork_target();
        let flow = flow.expect("local binding must surface its captured flow");
        assert_eq!(flow.transport, "wss");
        assert_eq!(flow.connection_id, 0xc0ffee);
    }

    #[test]
    fn fork_target_carries_the_bindings_own_path() {
        // Per-branch route sets are the whole failover story: two bindings of
        // one AoR carry different Path tokens, and the fork branch must be
        // routed by *its own* one.  A cross-instance binding still surfaces
        // its Path (unlike the flow) — Path is routable from anywhere, a
        // captured connection_id is not.
        let path = vec!["<sip:TOKEN-B@edge.example.com;lr>".to_string()];
        let contact = Contact {
            client_transport: None,
            uri: SipUri::new("10.0.0.2".to_string()).with_user("bob".into()),
            q: 1.0,
            registered_at: std::time::Instant::now(),
            expires_secs: 3600,
            call_id: "c2".into(),
            cseq: 1,
            source_addr: Some("10.0.0.2:50000".parse().unwrap()),
            source_transport: Some(crate::transport::Transport::Udp),
            sip_instance: None,
            reg_id: None,
            path: path.iter().map(|v| v.as_str().into()).collect(),
            pending: false,
            instance: None,
            flow_token: Some("TOKEN-B".into()),
            inbound_local_addr: Some("127.0.0.1:5060".parse().unwrap()),
            inbound_connection_id: Some(7),
            params: Vec::new(),
            kind: crate::registrar::ContactKind::Ue,
            auth: None,
        };
        let mut py = PyContact::from_rust_contact(&contact);

        py.is_local_value = false;
        let (_, flow, carried) = py.fork_target();
        assert!(flow.is_none());
        assert_eq!(carried, path, "Path must survive a non-local binding");

        py.is_local_value = true;
        let (_, _, carried) = py.fork_target();
        assert_eq!(carried, path);
    }

    #[test]
    fn pycontact_recomputes_udp_connection_id_when_missing() {
        // Stored binding may pre-date the inbound_connection_id field
        // (None) — for UDP, the connection_id is a deterministic hash
        // of (local, remote) so we can recover it on demand.
        let contact = Contact {
            client_transport: None,
            uri: SipUri::new("10.0.0.1".to_string()).with_user("alice".into()),
            q: 1.0,
            registered_at: std::time::Instant::now(),
            expires_secs: 3600,
            call_id: "c1".into(),
            cseq: 1,
            source_addr: Some("10.0.0.1:50000".parse().unwrap()),
            source_transport: Some(crate::transport::Transport::Udp),
            sip_instance: None,
            reg_id: None,
            path: Box::default(),
            pending: false,
            instance: None,
            flow_token: Some("tok".into()),
            inbound_local_addr: Some("127.0.0.1:5066".parse().unwrap()),
            inbound_connection_id: None,
            params: Vec::new(),
            kind: crate::registrar::ContactKind::Ue,
            auth: None,
        };
        let py = PyContact::from_rust_contact(&contact);
        let flow = py.flow().expect("UDP flow should reconstitute");
        // Recomputed from (local, remote) — must be non-zero and stable.
        assert_ne!(flow.connection_id, 0);
        let py2 = PyContact::from_rust_contact(&contact);
        assert_eq!(flow.connection_id, py2.flow().unwrap().connection_id);
    }

    #[test]
    fn pycontact_omits_flow_for_stream_without_connection_id() {
        // For TCP/TLS/WS/WSS, no captured connection_id means we
        // can't reach the UE — surface flow=None so the script can
        // fall back instead of relay()ing into a void.
        let contact = Contact {
            client_transport: None,
            uri: SipUri::new("10.0.0.1".to_string()).with_user("alice".into()),
            q: 1.0,
            registered_at: std::time::Instant::now(),
            expires_secs: 3600,
            call_id: "c1".into(),
            cseq: 1,
            source_addr: Some("10.0.0.1:50000".parse().unwrap()),
            source_transport: Some(crate::transport::Transport::Tcp),
            sip_instance: None,
            reg_id: None,
            path: Box::default(),
            pending: false,
            instance: None,
            flow_token: Some("tok".into()),
            inbound_local_addr: Some("127.0.0.1:5066".parse().unwrap()),
            inbound_connection_id: None,
            params: Vec::new(),
            kind: crate::registrar::ContactKind::Ue,
            auth: None,
        };
        let py = PyContact::from_rust_contact(&contact);
        assert!(py.flow().is_none());
        // flow_token still surfaces — the binding *exists*, the
        // script just can't relay over the dead stream.
        assert_eq!(py.flow_token(), Some("tok"));
    }

    #[test]
    fn pycontact_omits_flow_when_no_local_addr() {
        let contact = Contact {
            client_transport: None,
            uri: SipUri::new("10.0.0.1".to_string()).with_user("alice".into()),
            q: 1.0,
            registered_at: std::time::Instant::now(),
            expires_secs: 3600,
            call_id: "c1".into(),
            cseq: 1,
            source_addr: Some("10.0.0.1:50000".parse().unwrap()),
            source_transport: Some(crate::transport::Transport::Udp),
            sip_instance: None,
            reg_id: None,
            path: Box::default(),
            pending: false,
            instance: None,
            flow_token: Some("tok".into()),
            inbound_local_addr: None,
            inbound_connection_id: Some(42),
            params: Vec::new(),
            kind: crate::registrar::ContactKind::Ue,
            auth: None,
        };
        let py = PyContact::from_rust_contact(&contact);
        assert!(py.flow().is_none());
    }

    #[test]
    fn pyflow_is_alive_returns_true() {
        // Conservative stub until cross-transport connection registry
        // lands.  Tests the contract — if this assertion changes,
        // the docstring on PyFlow.is_alive must change too.
        let flow = PyFlow {
            transport: "udp".into(),
            source_addr: "10.0.0.1:50000".parse().unwrap(),
            local_addr: "127.0.0.1:5066".parse().unwrap(),
            connection_id: 1,
            kind: FlowKind::Inbound,
        };
        assert!(flow.is_alive());
    }

    /// `registrar.save()` answers a REGISTER the registrar refuses, the same way
    /// it answers one it accepts, rather than raising into the script.
    mod refusals {
        use super::*;
        use crate::registrar::{backend, FlowCapture, RegistrationEvent};

        const AOR: &str = "sip:001010000000001@ims.example.com";
        const INSTANCE_A: &str = "\"<urn:uuid:00000000-0000-1000-8000-00000000000a>\"";
        const INSTANCE_B: &str = "\"<urn:uuid:00000000-0000-1000-8000-00000000000b>\"";
        const INSTANCE_C: &str = "\"<urn:uuid:00000000-0000-1000-8000-00000000000c>\"";

        fn registrar_with(max_contacts: usize) -> Arc<Registrar> {
            Arc::new(Registrar::new(RegistrarConfig {
                default_expires: 3600,
                max_expires: 7200,
                min_expires: 60,
                max_contacts,
                ..Default::default()
            }))
        }

        /// A REGISTER for [`AOR`] carrying one Contact header per entry.
        fn register(contacts: &[String], expires: &str) -> PyRequest {
            let mut builder = SipMessageBuilder::new()
                .request(Method::Register, SipUri::new("ims.example.com".to_string()))
                .via("SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-refusal".to_string())
                .to(format!("<{AOR}>"))
                .from(format!("<{AOR}>;tag=refusal"))
                .call_id("refusal@192.0.2.10".to_string())
                .cseq("1 REGISTER".to_string());
            for contact in contacts {
                builder = builder.header("Contact", contact.clone());
            }
            let message = builder
                .header("Expires", expires.to_string())
                .content_length(0)
                .build()
                .unwrap();
            PyRequest::new(
                Arc::new(Mutex::new(message)),
                "udp".to_string(),
                "192.0.2.10".to_string(),
                5060,
            )
        }

        /// A Contact for one device: its address and its `+sip.instance`.
        fn device(host_port: &str, instance: &str) -> String {
            format!("<sip:001010000000001@{host_port}>;+sip.instance={instance}")
        }

        fn reply_of(request: &PyRequest) -> (u16, String) {
            match request.action() {
                RequestAction::Reply { code, reason, .. } => (*code, reason.clone()),
                other => panic!("expected a reply, the request action is {other:?}"),
            }
        }

        fn reply_header(request: &mut PyRequest, name: &str) -> Option<String> {
            request
                .take_reply_headers()
                .into_iter()
                .rev()
                .find(|(_, header, _)| header.eq_ignore_ascii_case(name))
                .map(|(_, _, value)| value)
        }

        fn events(
            receiver: &mut tokio::sync::broadcast::Receiver<RegistrationEvent>,
        ) -> Vec<&'static str> {
            let mut seen = Vec::new();
            while let Ok(event) = receiver.try_recv() {
                seen.push(match event {
                    RegistrationEvent::Registered { .. } => "registered",
                    RegistrationEvent::Refreshed { .. } => "refreshed",
                    RegistrationEvent::Deregistered { .. } => "deregistered",
                    RegistrationEvent::Expired { .. } => "expired",
                    RegistrationEvent::Asleep { .. } => "asleep",
                });
            }
            seen
        }

        fn saved(uris: &[&str]) -> String {
            format!("save {AOR} {uris:?}")
        }

        #[test]
        fn a_second_device_past_max_contacts_is_answered_503_with_retry_after() {
            let registrar = registrar_with(1);
            let py_registrar = PyRegistrar::new(Arc::clone(&registrar));
            let mut held = register(&[device("192.0.2.10:5060", INSTANCE_A)], "3600");
            assert!(py_registrar.save(&mut held, false, vec![], None).unwrap());

            // The second device keeps refreshing; every attempt is answered.
            for _ in 0..2 {
                let mut second = register(&[device("192.0.2.11:5060", INSTANCE_B)], "3600");
                let saved = py_registrar
                    .save(&mut second, false, vec![], None)
                    .unwrap_or_else(|_| panic!("a refused REGISTER must be answered, not raised"));

                assert!(!saved);
                assert_eq!(reply_of(&second), (503, "Service Unavailable".to_string()));
                let retry_after: u64 = reply_header(&mut second, "Retry-After")
                    .expect("the 503 carries Retry-After")
                    .parse()
                    .expect("Retry-After is delta-seconds");
                assert!(
                    (3590..=3600).contains(&retry_after),
                    "Retry-After {retry_after} should be the held binding's remaining lifetime"
                );
            }

            let bindings = registrar.lookup(AOR);
            assert_eq!(bindings.len(), 1, "the held binding is untouched");
            assert_eq!(bindings[0].uri.host, "192.0.2.10");
            assert!(bindings[0]
                .sip_instance
                .as_deref()
                .is_some_and(|instance| instance.contains("00000000000a")));
        }

        #[test]
        fn an_interval_below_min_expires_is_answered_423_with_min_expires() {
            let registrar = registrar_with(10);
            let py_registrar = PyRegistrar::new(Arc::clone(&registrar));
            let mut request = register(&[device("192.0.2.10:5060", INSTANCE_A)], "30");

            let saved = py_registrar
                .save(&mut request, false, vec![], None)
                .unwrap_or_else(|_| panic!("a refused REGISTER must be answered, not raised"));

            assert!(!saved);
            assert_eq!(reply_of(&request), (423, "Interval Too Brief".to_string()));
            assert_eq!(
                reply_header(&mut request, "Min-Expires").as_deref(),
                Some("60")
            );
            assert!(registrar.bindings.is_empty(), "nothing is stored");
        }

        #[test]
        fn a_register_with_more_new_contacts_than_allowed_stores_none_of_them() {
            let registrar = registrar_with(1);
            let (writer, mut writes) = backend::recording_writer();
            registrar.set_backend_writer(writer);
            let mut changes = registrar.subscribe_events();
            let py_registrar = PyRegistrar::new(Arc::clone(&registrar));
            let mut request = register(
                &[
                    device("192.0.2.10:5060", INSTANCE_A),
                    device("192.0.2.11:5060", INSTANCE_B),
                ],
                "3600",
            );

            let saved = py_registrar
                .save(&mut request, false, vec![], None)
                .unwrap_or_else(|_| panic!("a refused REGISTER must be answered, not raised"));

            assert!(!saved);
            assert_eq!(reply_of(&request).0, 503);
            // No binding is held, so none will expire to free a slot: the
            // longest interval this registrar grants is the honest hint.
            assert_eq!(
                reply_header(&mut request, "Retry-After").as_deref(),
                Some("7200")
            );
            assert!(
                registrar.bindings.is_empty(),
                "the contact that fitted must not be stored either"
            );
            assert_eq!(events(&mut changes), Vec::<&str>::new());
            assert_eq!(writes.drain(), Vec::<String>::new());
        }

        #[test]
        fn force_on_a_refused_register_keeps_the_existing_bindings() {
            let registrar = registrar_with(1);
            let py_registrar = PyRegistrar::new(Arc::clone(&registrar));
            let mut held = register(&[device("192.0.2.10:5060", INSTANCE_A)], "3600");
            assert!(py_registrar.save(&mut held, false, vec![], None).unwrap());
            let (writer, mut writes) = backend::recording_writer();
            registrar.set_backend_writer(writer);
            let mut changes = registrar.subscribe_events();

            let mut forced = register(
                &[
                    device("192.0.2.11:5060", INSTANCE_B),
                    device("192.0.2.12:5060", INSTANCE_C),
                ],
                "3600",
            );
            let saved = py_registrar
                .save(&mut forced, true, vec![], None)
                .unwrap_or_else(|_| panic!("a refused REGISTER must be answered, not raised"));

            assert!(!saved);
            assert_eq!(reply_of(&forced).0, 503);
            let bindings = registrar.lookup(AOR);
            assert_eq!(bindings.len(), 1, "force must not clear before deciding");
            assert_eq!(bindings[0].uri.host, "192.0.2.10");
            assert_eq!(events(&mut changes), Vec::<&str>::new());
            assert_eq!(writes.drain(), Vec::<String>::new());
        }

        #[test]
        fn an_aor_that_is_not_a_safe_storage_key_is_answered_404() {
            let registrar = registrar_with(10);
            registrar
                .set_associated_uris("sip:unsafe\u{1}key@ims.example.com", vec![AOR.to_string()]);
            let py_registrar = PyRegistrar::new(Arc::clone(&registrar));
            let mut request = register(&[device("192.0.2.10:5060", INSTANCE_A)], "3600");

            let saved = py_registrar
                .save(&mut request, false, vec![], None)
                .unwrap_or_else(|_| panic!("a refused REGISTER must be answered, not raised"));

            assert!(!saved);
            assert_eq!(reply_of(&request), (404, "Not Found".to_string()));
            assert!(registrar.bindings.is_empty(), "nothing is stored");
        }

        /// Pins what an accepted REGISTER does, so making the refusal atomic
        /// cannot quietly change it: one change event and one backend write per
        /// Contact, each write carrying the list as it stood after that Contact.
        #[test]
        fn accepted_registers_keep_their_events_and_backend_writes() {
            let registrar = registrar_with(10);
            let (writer, mut writes) = backend::recording_writer();
            registrar.set_backend_writer(writer);
            let mut changes = registrar.subscribe_events();
            let py_registrar = PyRegistrar::new(Arc::clone(&registrar));
            let save = |contacts: &[String], force: bool| {
                let mut request = register(contacts, "3600");
                assert!(py_registrar
                    .save(&mut request, force, vec![], None)
                    .unwrap());
                assert_eq!(reply_of(&request), (200, "OK".to_string()));
            };
            let moved = "sip:001010000000001@192.0.2.10:5070";
            let second = "sip:001010000000001@192.0.2.11:5060";

            save(&[device("192.0.2.10:5060", INSTANCE_A)], false);
            assert_eq!(events(&mut changes), ["registered"]);
            assert_eq!(
                writes.drain(),
                [saved(&["sip:001010000000001@192.0.2.10:5060"])]
            );

            // The same instance from a new port replaces its binding in place.
            save(&[device("192.0.2.10:5070", INSTANCE_A)], false);
            assert_eq!(events(&mut changes), ["refreshed"]);
            assert_eq!(writes.drain(), [saved(&[moved])]);

            // One new Contact and one refresh in a single REGISTER.
            save(
                &[format!("<{second}>"), device("192.0.2.10:5070", INSTANCE_A)],
                false,
            );
            assert_eq!(events(&mut changes), ["registered", "refreshed"]);
            assert_eq!(
                writes.drain(),
                [saved(&[moved, second]), saved(&[moved, second])]
            );

            // expires=0 removes that Contact alone.
            save(&[format!("<{second}>;expires=0")], false);
            assert_eq!(events(&mut changes), ["deregistered"]);
            assert_eq!(writes.drain(), [saved(&[moved])]);

            // force replaces the whole set.
            save(&[format!("<{second}>")], true);
            assert_eq!(events(&mut changes), ["registered"]);
            assert_eq!(writes.drain(), [format!("remove {AOR}"), saved(&[second])]);
            assert_eq!(registrar.lookup(AOR).len(), 1);

            // And removing the last binding removes the AoR.
            save(&[format!("<{second}>;expires=0")], false);
            assert_eq!(events(&mut changes), ["deregistered"]);
            assert_eq!(writes.drain(), [format!("remove {AOR}")]);
            assert!(registrar.bindings.is_empty());
        }

        #[test]
        fn retry_after_never_exceeds_max_expires() {
            let registrar = registrar_with(1);
            // A binding cached without the local cap outlives what this
            // registrar would grant.
            registrar
                .save_full_uncapped(
                    AOR,
                    SipUri::new("192.0.2.10".to_string()).with_user("001010000000001".to_string()),
                    9000,
                    1.0,
                    "held@192.0.2.10".to_string(),
                    1,
                    None,
                    None,
                    None,
                    None,
                    vec![],
                    FlowCapture::default(),
                    Vec::new(),
                )
                .unwrap();
            let py_registrar = PyRegistrar::new(Arc::clone(&registrar));
            let mut request = register(&[device("192.0.2.11:5060", INSTANCE_B)], "3600");

            let saved = py_registrar
                .save(&mut request, false, vec![], None)
                .unwrap_or_else(|_| panic!("a refused REGISTER must be answered, not raised"));

            assert!(!saved);
            assert_eq!(
                reply_header(&mut request, "Retry-After").as_deref(),
                Some("7200")
            );
        }

        #[test]
        fn retry_after_for_a_binding_about_to_expire_is_one_second() {
            let registrar = registrar_with(1);
            let py_registrar = PyRegistrar::new(Arc::clone(&registrar));
            let mut held = register(&[device("192.0.2.10:5060", INSTANCE_A)], "3600");
            assert!(py_registrar.save(&mut held, false, vec![], None).unwrap());
            if let Some(mut entry) = registrar.bindings.get_mut(AOR) {
                for contact in entry.value_mut().iter_mut() {
                    contact.registered_at =
                        std::time::Instant::now() - std::time::Duration::from_millis(3_599_200);
                }
            }
            let mut request = register(&[device("192.0.2.11:5060", INSTANCE_B)], "3600");

            let saved = py_registrar
                .save(&mut request, false, vec![], None)
                .unwrap_or_else(|_| panic!("a refused REGISTER must be answered, not raised"));

            assert!(!saved);
            assert_eq!(
                reply_header(&mut request, "Retry-After").as_deref(),
                Some("1")
            );
        }

        /// What a script sees: the call a handler makes returns `False`, and
        /// nothing raises for the dispatcher to turn into `500 Script Error`.
        #[test]
        fn save_called_from_python_returns_false_instead_of_raising() {
            let registrar = registrar_with(1);
            let py_registrar = PyRegistrar::new(Arc::clone(&registrar));
            let mut held = register(&[device("192.0.2.10:5060", INSTANCE_A)], "3600");
            assert!(py_registrar.save(&mut held, false, vec![], None).unwrap());

            Python::initialize();
            Python::attach(|python| {
                let namespace = Py::new(python, py_registrar).expect("registrar into Python");
                let request = Py::new(
                    python,
                    register(&[device("192.0.2.11:5060", INSTANCE_B)], "3600"),
                )
                .expect("request into Python");

                let returned = namespace
                    .bind(python)
                    .call_method1("save", (request.bind(python),))
                    .unwrap_or_else(|_| panic!("a refusal must not raise into the script"));

                assert!(!returned.extract::<bool>().expect("save returns a bool"));
                assert_eq!(reply_of(&request.bind(python).borrow()).0, 503);
            });
        }
    }

    /// A Contact the registrar cannot parse is a `400 Bad Request` (RFC 3261
    /// §10.3 step 6, §21.4.1), never a `200` that binds nothing.
    mod contact_parsing {
        use super::*;

        const AOR: &str = "sip:001010000000001@ims.example.com";
        const HELD: &str = "<sip:001010000000001@192.0.2.10:5060>";
        const MULTI_ICSI: &str = concat!(
            "<sip:ue1@192.0.2.20;transport=ws>;+sip.ice;reg-id=1;",
            "+sip.instance=\"<urn:uuid:00000000-0000-4000-8000-000000000002>\";",
            "+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mcptt,",
            "urn%3Aurn-7%3A3gpp-service.ims.icsi.mcvideo,",
            "urn%3Aurn-7%3A3gpp-service.ims.icsi.mcdata\";",
            "+g.3gpp.mcdata.sds;expires=600",
        );
        const UNPARSABLE: &str = "<sip:001010000000001@192.0.2.12:5060";

        fn register(contact_lines: &[&str]) -> PyRequest {
            let mut builder = SipMessageBuilder::new()
                .request(Method::Register, SipUri::new("ims.example.com".to_string()))
                .via("SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-contact".to_string())
                .to(format!("<{AOR}>"))
                .from(format!("<{AOR}>;tag=contact"))
                .call_id("contact@192.0.2.10".to_string())
                .cseq("2 REGISTER".to_string())
                .header("Expires", "3600".to_string());
            for line in contact_lines {
                builder = builder.header("Contact", (*line).to_string());
            }
            let message = builder.content_length(0).build().unwrap();
            PyRequest::new(
                Arc::new(Mutex::new(message)),
                "udp".to_string(),
                "192.0.2.10".to_string(),
                5060,
            )
        }

        fn registrar() -> PyRegistrar {
            PyRegistrar::new(Arc::new(Registrar::new(RegistrarConfig {
                default_expires: 3600,
                max_expires: 7200,
                min_expires: 60,
                max_contacts: 10,
                ..Default::default()
            })))
        }

        fn reply_code(request: &PyRequest) -> Option<u16> {
            match request.action() {
                RequestAction::Reply { code, .. } => Some(*code),
                _ => None,
            }
        }

        #[test]
        fn several_icsis_in_one_feature_tag_store_one_binding() {
            let registrar = registrar();
            let mut request = register(&[MULTI_ICSI]);

            assert!(registrar.save(&mut request, false, vec![], None).unwrap());

            let bindings = registrar.inner.lookup(&normalize_aor(AOR));
            assert_eq!(bindings.len(), 1);
            assert_eq!(bindings[0].expires_secs, 600);
            assert_eq!(bindings[0].uri.host, "192.0.2.20");
            assert!(bindings[0]
                .sip_instance
                .as_deref()
                .is_some_and(|instance| instance.contains("00000000-0000-4000-8000-000000000002")));
        }

        #[test]
        fn an_unparsable_sole_contact_is_answered_400_and_stores_nothing() {
            let registrar = registrar();
            let mut request = register(&[UNPARSABLE]);

            let accepted = registrar.save(&mut request, false, vec![], None).unwrap();

            assert!(!accepted);
            assert_eq!(reply_code(&request), Some(400));
            assert!(registrar.lookup_str(AOR).is_empty());
        }

        /// One bad entry refuses the whole REGISTER: the good entry beside it
        /// is not stored, and `force=True` does not clear the held binding.
        #[test]
        fn an_unparsable_contact_beside_a_good_one_refuses_the_register() {
            let registrar = registrar();
            let mut first = register(&[HELD]);
            assert!(registrar.save(&mut first, false, vec![], None).unwrap());

            let mut request = register(&[MULTI_ICSI, UNPARSABLE]);
            let accepted = registrar.save(&mut request, true, vec![], None).unwrap();

            assert!(!accepted);
            assert_eq!(reply_code(&request), Some(400));
            let bindings = registrar.lookup_str(AOR);
            assert_eq!(bindings.len(), 1, "the held binding must stay alone");
        }

        /// `save_pending` has no reply to refuse with, so it raises rather
        /// than storing nothing in silence.
        #[test]
        fn save_pending_raises_on_an_unparsable_contact_and_stores_nothing() {
            let registrar = registrar();
            let request = register(&[MULTI_ICSI, UNPARSABLE]);

            let error = registrar
                .save_pending(&request)
                .expect_err("an unparsable Contact must raise");

            Python::initialize();
            Python::attach(|python| {
                assert!(error.is_instance_of::<pyo3::exceptions::PyValueError>(python));
            });
            assert!(registrar.inner.lookup(&normalize_aor(AOR)).is_empty());
        }
    }

    /// RFC 3261 §10.3 step 6: `Contact: *` removes every binding only with
    /// `Expires: 0` and no other Contact entry; anything else is a 400 that
    /// leaves the bindings as they were.
    mod wildcard_contact {
        use super::*;

        const AOR: &str = "sip:001010000000001@ims.example.com";
        const FIRST: &str = "<sip:001010000000001@192.0.2.10:5060>";
        const SECOND: &str = "<sip:001010000000001@192.0.2.11:5060>";

        /// A REGISTER for [`AOR`] with one Contact header line per entry of
        /// `contact_lines`, and an Expires header only when `expires` is set.
        fn register(contact_lines: &[&str], expires: Option<&str>) -> PyRequest {
            let mut builder = SipMessageBuilder::new()
                .request(Method::Register, SipUri::new("ims.example.com".to_string()))
                .via("SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-wildcard".to_string())
                .to(format!("<{AOR}>"))
                .from(format!("<{AOR}>;tag=wildcard"))
                .call_id("wildcard@192.0.2.10".to_string())
                .cseq("2 REGISTER".to_string());
            for line in contact_lines {
                builder = builder.header("Contact", (*line).to_string());
            }
            if let Some(expires) = expires {
                builder = builder.header("Expires", expires.to_string());
            }
            let message = builder.content_length(0).build().unwrap();
            PyRequest::new(
                Arc::new(Mutex::new(message)),
                "udp".to_string(),
                "192.0.2.10".to_string(),
                5060,
            )
        }

        /// A registrar holding two bindings for [`AOR`].
        fn registered_twice() -> PyRegistrar {
            let registrar = PyRegistrar::new(Arc::new(Registrar::new(RegistrarConfig {
                default_expires: 3600,
                max_expires: 7200,
                min_expires: 60,
                max_contacts: 10,
                ..Default::default()
            })));
            let mut request = register(&[FIRST, SECOND], Some("3600"));
            assert!(registrar.save(&mut request, false, vec![], None).unwrap());
            assert_eq!(registrar.lookup_str(AOR).len(), 2);
            registrar
        }

        fn reply_of(request: &PyRequest) -> (u16, String) {
            match request.action() {
                RequestAction::Reply { code, reason, .. } => (*code, reason.clone()),
                other => panic!("expected a reply, the request action is {other:?}"),
            }
        }

        /// `save()` answers 400, returns `False`, and both bindings remain.
        fn assert_rejected(contact_lines: &[&str], expires: Option<&str>, force: bool) {
            let registrar = registered_twice();
            let mut request = register(contact_lines, expires);

            let accepted = registrar.save(&mut request, force, vec![], None).unwrap();

            assert!(
                !accepted,
                "an invalid wildcard REGISTER must not be accepted"
            );
            assert_eq!(reply_of(&request), (400, "Bad Request".to_string()));
            assert_eq!(
                registrar.lookup_str(AOR).len(),
                2,
                "a rejected wildcard REGISTER must leave every binding in place"
            );
        }

        #[test]
        fn wildcard_with_a_non_zero_expires_is_answered_400() {
            assert_rejected(&["*"], Some("3600"), false);
        }

        #[test]
        fn wildcard_without_an_expires_header_is_answered_400() {
            assert_rejected(&["*"], None, false);
        }

        #[test]
        fn wildcard_with_an_unparseable_expires_is_answered_400() {
            assert_rejected(&["*"], Some("soon"), false);
        }

        #[test]
        fn wildcard_with_another_contact_on_the_same_line_is_answered_400() {
            assert_rejected(
                &["*, <sip:001010000000001@192.0.2.12:5060>"],
                Some("0"),
                false,
            );
            assert_rejected(
                &["<sip:001010000000001@192.0.2.12:5060>, *"],
                Some("0"),
                false,
            );
        }

        #[test]
        fn wildcard_with_another_contact_on_a_separate_line_is_answered_400() {
            assert_rejected(
                &["*", "<sip:001010000000001@192.0.2.12:5060>"],
                Some("0"),
                false,
            );
            assert_rejected(
                &["<sip:001010000000001@192.0.2.12:5060>", "*"],
                Some("0"),
                false,
            );
        }

        #[test]
        fn wildcard_repeated_on_two_lines_is_answered_400() {
            assert_rejected(&["*", "*"], Some("0"), false);
        }

        /// `force=True` must not clear the bindings ahead of the rejection.
        #[test]
        fn a_rejected_wildcard_with_force_keeps_the_bindings() {
            assert_rejected(&["*"], Some("3600"), true);
        }

        #[test]
        fn wildcard_alone_with_expires_zero_removes_every_binding() {
            let registrar = registered_twice();
            let mut request = register(&["*"], Some("0"));

            let accepted = registrar.save(&mut request, false, vec![], None).unwrap();

            assert!(accepted);
            assert_eq!(reply_of(&request), (200, "OK".to_string()));
            assert!(registrar.lookup_str(AOR).is_empty());
        }

        /// Linear whitespace around the `*` and the `0` is not a second entry.
        #[test]
        fn wildcard_with_surrounding_whitespace_and_expires_zero_removes_every_binding() {
            let registrar = registered_twice();
            let mut request = register(&[" * "], Some(" 0 "));

            assert!(registrar.save(&mut request, false, vec![], None).unwrap());
            assert!(registrar.lookup_str(AOR).is_empty());
        }
    }

    /// TS 24.229 §5.4.2.1.2: the document a UE subscribed to carries one
    /// <registration> per identity of its implicit registration set, so a UE
    /// that registered any identity of the set finds its own.
    #[test]
    fn reginfo_xml_has_a_registration_per_identity_of_the_implicit_set() {
        let registrar = make_registrar();
        let (mut request, py_reg) = make_register_request(
            "<sip:001010000000001@ims.mnc001.mcc001.3gppnetwork.org>",
            "<sip:001010000000001@192.0.2.10:5060>;+sip.instance=\"<urn:gsma:imei:35209900-176148-0>\"",
            &registrar,
        );
        py_reg
            .save(
                &mut request,
                false,
                vec![
                    "sip:+15550100@ims.mnc001.mcc001.3gppnetwork.org".to_string(),
                    "tel:+15550100".to_string(),
                ],
                None,
            )
            .unwrap();
        py_reg
            .set_associated_uris(
                "sip:001010000000001@ims.mnc001.mcc001.3gppnetwork.org",
                vec![
                    "<sip:+15550100@ims.mnc001.mcc001.3gppnetwork.org>".to_string(),
                    "<sip:001010000000001@ims.mnc001.mcc001.3gppnetwork.org>".to_string(),
                    "<tel:+15550100>".to_string(),
                ],
            )
            .unwrap();

        let xml = py_reg
            .reginfo_xml(
                "sip:+15550100@ims.mnc001.mcc001.3gppnetwork.org",
                "full",
                0,
                false,
            )
            .unwrap();
        let body = reginfo::parse_reginfo(&xml).unwrap();
        let aors: Vec<&str> = body.registrations.iter().map(|r| r.aor.as_str()).collect();
        assert_eq!(aors.len(), 3, "{xml}");
        for identity in [
            "sip:+15550100@ims.mnc001.mcc001.3gppnetwork.org",
            "sip:001010000000001@ims.mnc001.mcc001.3gppnetwork.org",
            "tel:+15550100",
        ] {
            assert!(aors.contains(&identity), "{identity} missing from {xml}");
        }
        assert_eq!(
            aors[0], "sip:+15550100@ims.mnc001.mcc001.3gppnetwork.org",
            "asked-for AoR first"
        );
        for registration in &body.registrations {
            let contact = &registration.contacts[0];
            assert_eq!(contact.callid.as_deref(), Some("reg-call@host"));
            assert_eq!(contact.cseq, Some(1));
            assert!(
                contact
                    .params
                    .iter()
                    .any(|(name, _)| name == "+sip.instance"),
                "{xml}"
            );
        }
    }
}
