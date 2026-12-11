//! UAC (User Agent Client) — generates outbound SIP requests.
//!
//! Used by NAT keepalive (OPTIONS pings), PSTN health probing, and
//! any feature that needs to originate SIP requests without an
//! inbound trigger.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use dashmap::DashMap;
use tokio::sync::oneshot;
use tracing::{debug, warn};

use crate::hep::HepSender;

mod transactions;

pub use transactions::{is_uac_branch, uac_branch, UacTransactions, UAC_BRANCH_PREFIX};

/// Resolve the effective source address for a given transport, replacing
/// unspecified (0.0.0.0 / ::) with the configured advertised address.
///
/// Resolution order:
/// 1. Per-transport advertised address (e.g. `advertised_addrs[Tls] = "1.2.3.4"`)
/// 2. Global `advertised_address` from config
/// 3. Localhost fallback (127.0.0.1 or ::1)
pub fn resolve_via_addr(
    local_addr: SocketAddr,
    transport: &Transport,
    advertised_addrs: &HashMap<Transport, String>,
    advertised_address: Option<&str>,
) -> SocketAddr {
    if !local_addr.ip().is_unspecified() {
        return local_addr;
    }
    // Per-transport advertised IP literal wins.
    if let Some(adv) = advertised_addrs.get(transport) {
        if let Ok(ip) = adv.parse::<std::net::IpAddr>() {
            return SocketAddr::new(ip, local_addr.port());
        }
        // Not an IP literal (e.g. an FQDN). This resolves the *socket source*
        // address, which needs an IP; the FQDN is carried into the
        // Via/Contact/From host separately via `resolve_via_host`.
        debug!(
            transport = %transport,
            value = %adv,
            "per-transport advertised address is not an IP literal; \
             auto-detecting the local IP for the socket source"
        );
    }
    // Global advertised IP literal wins.
    if let Some(global) = advertised_address {
        if let Ok(ip) = global.parse::<std::net::IpAddr>() {
            return SocketAddr::new(ip, local_addr.port());
        }
        // FQDN (or otherwise non-IP) advertised_address. Expected and benign:
        // the SIP header host is taken from the advertised value via
        // `resolve_via_host` (RFC 3261 §20.42 permits an FQDN there); the socket
        // source falls through to auto-detection below.
        debug!(
            value = %global,
            "advertised_address is not an IP literal; auto-detecting the socket \
             source (the SIP header host uses the FQDN)"
        );
    }
    // No advertised IP literal. Auto-detect the host's routable local IP (a
    // dependency-free UDP route lookup) rather than advertising loopback, which
    // no remote peer can reach and from which no new outbound TLS connection can
    // be opened. Loopback stays only as a last resort (loopback-only host / no
    // default route).
    if let Some(ip) = crate::transport::detect_routable_local_ip(local_addr.is_ipv6()) {
        return SocketAddr::new(ip, local_addr.port());
    }
    let loopback = if local_addr.is_ipv6() {
        std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
    } else {
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
    };
    SocketAddr::new(loopback, local_addr.port())
}

/// Resolve the host (IP literal or FQDN) to advertise in the Via/From/Contact
/// of a UAC-originated request for `transport`.
///
/// Resolution order mirrors [`resolve_via_addr`]:
/// 1. Per-transport advertised address
/// 2. Global `advertised_address`
/// 3. `local_ip_fallback()` (evaluated lazily — only when no advertised
///    address is configured, so callers can pass a value whose computation
///    would otherwise log)
///
/// Unlike [`resolve_via_addr`], this preserves an FQDN instead of collapsing
/// it to `127.0.0.1`: RFC 3261 §20.42 permits an FQDN in the Via sent-by, and
/// a Contact/From host must be reachable rather than loopback. The result is
/// SIP-formatted (IPv6 addresses bracketed).
pub fn resolve_via_host(
    transport: &Transport,
    advertised_addrs: &HashMap<Transport, String>,
    advertised_address: Option<&str>,
    local_ip_fallback: impl FnOnce() -> String,
) -> String {
    if let Some(advertised) = advertised_addrs.get(transport) {
        return format_sip_host(advertised);
    }
    if let Some(global) = advertised_address {
        return format_sip_host(global);
    }
    format_sip_host(&local_ip_fallback())
}
use crate::sip::builder::SipMessageBuilder;
use crate::sip::message::{Method, SipMessage};
use crate::sip::uri::{format_sip_host, SipUri};
use crate::transport::{ConnectionId, OutboundMessage, OutboundRouter, Transport};

/// Result of a UAC request.
#[derive(Debug)]
pub enum UacResult {
    /// Received a response.
    Response(Box<SipMessage>),
    /// Request timed out with no response.
    Timeout,
}

/// A pending UAC request awaiting a response.
struct PendingRequest {
    sender: oneshot::Sender<UacResult>,
    /// When this entry was registered. The sweep expires entries older than
    /// the transaction timeout (RFC 3261 Timer F) so a probe whose response
    /// never arrives does not strand its `oneshot::Sender` forever.
    inserted_at: Instant,
    /// Deliver the final response only: a provisional one is absorbed and
    /// the entry kept for the response that ends the transaction.
    final_only: bool,
    /// The client transaction the request was sent under, once it is on the
    /// wire ([`UacSender::track_request`]): what a caller that stops waiting
    /// ends ([`UacSender::expire_branch`]).
    transaction: Option<crate::transaction::key::TransactionKey>,
}

impl PendingRequest {
    fn new(sender: oneshot::Sender<UacResult>, final_only: bool) -> Self {
        Self {
            sender,
            inserted_at: Instant::now(),
            final_only,
            transaction: None,
        }
    }
}

/// UAC sender — generates and sends outbound SIP requests.
pub struct UacSender {
    outbound: Arc<OutboundRouter>,
    local_addr: SocketAddr,
    /// Per-transport listen addresses for Via/From headers.
    listen_addrs: HashMap<Transport, SocketAddr>,
    /// Per-transport advertised addresses (e.g. TLS → "1.2.3.4").
    advertised_addrs: HashMap<Transport, String>,
    /// Per-transport advertised port, paired with `advertised_addrs`, for
    /// transports whose advertising listener names one (a front that
    /// translates the port). Absent transports advertise the bound port.
    advertised_ports: HashMap<Transport, u16>,
    /// Global advertised address fallback from config.
    advertised_address: Option<String>,
    /// Every listener and its `advertise`, for a request that leaves on a
    /// known listener (see [`sent_by_for`](Self::sent_by_for)).
    listener_registry: crate::transport::ListenerRegistry,
    /// Which listener each live stream connection belongs to. `None` in
    /// fixtures that wire no stream transport.
    stream_connections: Option<crate::transport::StreamConnections>,
    /// HEP capture sender (if tracing is enabled).
    hep_sender: Option<Arc<HepSender>>,
    /// The live `User-Agent` value, shared with the dispatcher and swapped by
    /// `POST /admin/config/reload`.
    identity: crate::config::SharedIdentityHeaders,
    /// Pending requests keyed by branch parameter.
    pending: Arc<DashMap<String, PendingRequest>>,
    cseq_counter: std::sync::atomic::AtomicU32,
    /// The security associations and P-CSCF protected server port a UDP send
    /// pinned to that port is checked against
    /// ([`crate::ipsec::pcscf_udp_egress`]). `None` without a P-CSCF `ipsec:`
    /// block.
    ipsec_egress: Option<(Arc<crate::ipsec::IpsecManager>, u16)>,
    /// The connection pool and `listen.mtu` a request over a UE's SA flow that
    /// is over the MTU moves to TCP with (RFC 3261 clause 18.1.1, see
    /// [`crate::registrant::OverMtuTcp`]). `None` without an MTU.
    over_mtu: Option<(Arc<crate::transport::pool::ConnectionPool>, u16)>,
    /// The transaction layer a request is sent under
    /// ([`attach_transactions`](Self::attach_transactions)). Unset in a fixture
    /// that wires none: every request then goes out once.
    transactions: std::sync::OnceLock<Arc<dyn UacTransactions>>,
}

impl UacSender {
    pub fn new(
        outbound: Arc<OutboundRouter>,
        local_addr: SocketAddr,
        listen_addrs: HashMap<Transport, SocketAddr>,
        advertised_addrs: HashMap<Transport, String>,
        advertised_address: Option<String>,
        hep_sender: Option<Arc<HepSender>>,
        identity: crate::config::SharedIdentityHeaders,
    ) -> Self {
        Self {
            outbound,
            local_addr,
            listen_addrs,
            advertised_addrs,
            advertised_ports: HashMap::new(),
            advertised_address,
            listener_registry: crate::transport::ListenerRegistry::default(),
            stream_connections: None,
            hep_sender,
            identity,
            pending: Arc::new(DashMap::new()),
            cseq_counter: std::sync::atomic::AtomicU32::new(1),
            ipsec_egress: None,
            over_mtu: None,
            transactions: std::sync::OnceLock::new(),
        }
    }

    /// Check UDP sends pinned to the P-CSCF's protected server port against
    /// `manager`'s security associations, so a request over a UE's captured
    /// flow (the registrar-liveness OPTIONS, an in-dialog probe) leaves from
    /// the protected client port to the UE's protected server port, as the
    /// dispatcher's own sends do (TS 33.203 clause 7.1). Either `None` leaves
    /// every send as it is.
    pub fn with_ipsec_egress(
        mut self,
        manager: Option<Arc<crate::ipsec::IpsecManager>>,
        pcscf_port_s: Option<u16>,
    ) -> Self {
        self.ipsec_egress = manager.zip(pcscf_port_s);
        self
    }

    /// Let a request over a registrant UE's SA flow that is over `mtu` move to
    /// TCP on the pooled connection from the UE's protected client port (RFC
    /// 3261 clause 18.1.1). `mtu` of `None` leaves every send on its flow's
    /// transport.
    pub fn with_over_mtu(
        mut self,
        pool: Arc<crate::transport::pool::ConnectionPool>,
        mtu: Option<u16>,
    ) -> Self {
        self.over_mtu = mtu.map(|mtu| (pool, mtu));
        self
    }

    /// The pool and `listen.mtu` an over-MTU request over a UE's SA flow moves
    /// to TCP with, when an MTU is set.
    pub fn over_mtu(&self) -> Option<(&crate::transport::pool::ConnectionPool, u16)> {
        self.over_mtu
            .as_ref()
            .map(|(pool, mtu)| (pool.as_ref(), *mtu))
    }

    /// What the over-MTU switch of a request to a resolved destination decides
    /// with (RFC 3261 clause 18.1.1): the relay's decision, read from this
    /// sender. `None` without `listen.mtu`.
    pub(crate) fn originated_over_mtu<'a>(
        &'a self,
        resolver: &'a crate::dns::SipResolver,
    ) -> Option<crate::dispatcher::OriginatedOverMtu<'a>> {
        let (pool, mtu) = self.over_mtu()?;
        Some(crate::dispatcher::OriginatedOverMtu {
            mtu,
            pool,
            ipsec: self
                .ipsec_egress
                .as_ref()
                .map(|(manager, _)| manager.as_ref()),
            resolver,
        })
    }

    /// Whether this node has a listener of its own for `transport`, whose
    /// identity a Via over that transport can name.
    pub fn listens_on(&self, transport: Transport) -> bool {
        self.listen_addrs.contains_key(&transport)
    }

    /// `(destination, source_local_addr)` a send really uses.
    fn egress(
        &self,
        transport: Transport,
        destination: SocketAddr,
        source_local_addr: Option<SocketAddr>,
    ) -> (SocketAddr, Option<SocketAddr>) {
        match &self.ipsec_egress {
            // Every send of a UacSender is a request.
            Some((manager, pcscf_port_s)) => crate::ipsec::pcscf_udp_egress(
                manager,
                *pcscf_port_s,
                transport,
                destination,
                source_local_addr,
                true,
            ),
            None => (destination, source_local_addr),
        }
    }

    /// Set the per-transport advertised ports (`advertise: "host:port"`),
    /// paired with the `advertised_addrs` hosts passed to [`new`](Self::new).
    /// Without it every transport advertises its listen port.
    pub fn with_advertised_ports(mut self, advertised_ports: HashMap<Transport, u16>) -> Self {
        self.advertised_ports = advertised_ports;
        self
    }

    /// Give the sender the listener set and the stream-connection registry,
    /// so a request leaving on a known listener advertises that listener.
    /// Without it every request advertises the per-transport identity.
    pub fn with_listeners(
        mut self,
        listener_registry: crate::transport::ListenerRegistry,
        stream_connections: crate::transport::StreamConnections,
    ) -> Self {
        self.listener_registry = listener_registry;
        self.stream_connections = Some(stream_connections);
        self
    }

    /// The sent-by `(host, port)` the listener `local` belongs to advertises
    /// ([`crate::transport::ListenerRegistry::identity`]), else the
    /// per-transport identity with `local`'s port.
    pub fn listener_sent_by(&self, transport: Transport, local: SocketAddr) -> (String, u16) {
        self.listener_registry
            .identity(transport, local)
            .unwrap_or_else(|| (self.via_host_for(&transport), local.port()))
    }

    /// The sent-by `(host, port)` for a request to `destination` on
    /// `transport`: the listener of the connection it goes out on, when the
    /// transport has several listeners and the connection is known (the given
    /// `connection_id`, else the live TLS / WS / WSS connection to
    /// `destination`, which the stream transports reuse), else the
    /// per-transport [`via_host_for`](Self::via_host_for) /
    /// [`via_port_for`](Self::via_port_for).
    pub fn sent_by_for(
        &self,
        transport: Transport,
        destination: Option<SocketAddr>,
        connection_id: ConnectionId,
    ) -> (String, u16) {
        let listener = match &self.stream_connections {
            Some(connections) if self.listener_registry.is_shared(transport) => {
                if connection_id != ConnectionId::default() {
                    connections.listener_of(connection_id)
                } else if matches!(
                    transport,
                    Transport::Tls | Transport::WebSocket | Transport::WebSocketSecure
                ) {
                    destination
                        .and_then(|destination| connections.reuse_listener(destination, transport))
                } else {
                    None
                }
            }
            _ => None,
        };
        match listener.and_then(|local| self.listener_registry.identity(transport, local)) {
            Some(sent_by) => sent_by,
            None => (self.via_host_for(&transport), self.via_port_for(&transport)),
        }
    }

    /// Return the effective address for a given transport, resolving
    /// unspecified (0.0.0.0) addresses via advertised address config.
    pub fn addr_for(&self, transport: &Transport) -> SocketAddr {
        let addr = self
            .listen_addrs
            .get(transport)
            .copied()
            .unwrap_or(self.local_addr);
        resolve_via_addr(
            addr,
            transport,
            &self.advertised_addrs,
            self.advertised_address.as_deref(),
        )
    }

    /// Return the host string (IP literal or FQDN) to advertise in the
    /// Via/From/Contact of a UAC-originated request for `transport`.
    ///
    /// Unlike [`addr_for`], this preserves an FQDN `advertised_address`
    /// instead of collapsing it to `127.0.0.1` — pair it with
    /// [`via_port_for`](Self::via_port_for) for the sent-by port.
    pub fn via_host_for(&self, transport: &Transport) -> String {
        resolve_via_host(
            transport,
            &self.advertised_addrs,
            self.advertised_address.as_deref(),
            || self.addr_for(transport).ip().to_string(),
        )
    }

    /// Return the port to advertise alongside [`via_host_for`](Self::via_host_for)
    /// in the Via/Contact of a UAC-originated request for `transport`: the
    /// advertised port when the transport's advertising listener names one,
    /// else the listen port. [`addr_for`](Self::addr_for) stays the *socket*
    /// address, which is the bound port whatever is advertised.
    pub fn via_port_for(&self, transport: &Transport) -> u16 {
        self.advertised_ports
            .get(transport)
            .copied()
            .unwrap_or_else(|| self.addr_for(transport).port())
    }

    /// Send an OPTIONS request to a target address.
    ///
    /// Returns a receiver that will get the response or timeout.
    /// The caller is responsible for applying a timeout on the receiver.
    pub fn send_options(
        &self,
        destination: SocketAddr,
        transport: Transport,
        request_uri: SipUri,
    ) -> oneshot::Receiver<UacResult> {
        self.send_options_with_identity(
            destination,
            transport,
            request_uri,
            None,
            None,
            None,
            None,
            None,
            None,
        )
    }

    /// Send an OPTIONS request on a specific existing connection (TLS reuse).
    ///
    /// Like `send_options()` but uses the given `connection_id` instead of
    /// `ConnectionId::default()`, so the message is sent on an existing
    /// connection rather than creating a new one.
    pub fn send_options_on_connection(
        &self,
        destination: SocketAddr,
        transport: Transport,
        request_uri: SipUri,
        connection_id: ConnectionId,
    ) -> oneshot::Receiver<UacResult> {
        self.send_options_on_connection_inner(
            destination,
            transport,
            request_uri,
            connection_id,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
    }

    /// Send an OPTIONS over a captured inbound flow: egress from
    /// `source_local_addr` (the listener the UE's REGISTER landed on),
    /// addressed to `destination` (the UE's source address), on
    /// `connection_id`.
    ///
    /// Mirrors the flow-relay `OutboundMessage` shape (`source_local_addr`
    /// set) so egress leaves the correct listener and the kernel IPsec XFRM
    /// egress policy — which keys on the P-CSCF source address/port — matches.
    /// The Via host/port is taken from `source_local_addr` for the same
    /// reason: the UE's 200 OK must come back to the protected port.  Used by
    /// the registrar UDP+IPsec idle-liveness probe (Part B): one OPTIONS, with
    /// the caller applying a short timeout + at most one retry.
    pub fn send_options_over_flow(
        &self,
        destination: SocketAddr,
        source_local_addr: SocketAddr,
        transport: Transport,
        connection_id: ConnectionId,
        request_uri: SipUri,
    ) -> oneshot::Receiver<UacResult> {
        self.send_options_on_connection_inner(
            destination,
            transport,
            request_uri,
            connection_id,
            None,
            None,
            Some(source_local_addr),
            None,
            None,
            None,
            None,
        )
    }

    /// Send an OPTIONS request with custom From identity.
    ///
    /// `server_name` is the TLS SNI / certificate hostname to present when the
    /// probe opens a new outbound TLS connection (the gateway health probe knows
    /// the configured hostname; an IP-addressed probe passes `None`), and
    /// `verify_server` the destination's own server verification setting
    /// (`None` follows `tls.verify_server`), so a gateway that must be verified
    /// is probed over a verified connection and a refused certificate counts
    /// against its health.
    ///
    /// `allow_methods` is the `Allow` value to advertise, when the peer is
    /// shown fewer methods than siphon implements (`gateway.groups[].allow_methods`);
    /// `None` advertises [`crate::sip::SUPPORTED_METHODS`].
    ///
    /// `listener` (a gateway group's `probe_listener`) makes the probe leave
    /// from that listener and advertise its identity in Via, From and Contact:
    /// a UDP probe is written to that listener's socket, a TLS probe opens or
    /// reuses a connection bound to its IP. `None` keeps the default egress
    /// and the per-transport identity.
    #[allow(clippy::too_many_arguments)]
    pub fn send_options_with_identity(
        &self,
        destination: SocketAddr,
        transport: Transport,
        request_uri: SipUri,
        from_user: Option<&str>,
        from_domain: Option<&str>,
        server_name: Option<&str>,
        verify_server: Option<bool>,
        allow_methods: Option<&str>,
        listener: Option<SocketAddr>,
    ) -> oneshot::Receiver<UacResult> {
        self.send_options_on_connection_inner(
            destination,
            transport,
            request_uri,
            ConnectionId::default(),
            from_user,
            from_domain,
            None,
            server_name,
            verify_server,
            allow_methods,
            listener,
        )
    }

    /// Inner OPTIONS send — supports both default (pool) and specific
    /// connection ID, and an optional captured-flow source address.
    ///
    /// When `source_local_addr` is `Some`, the egress message carries it (so
    /// it leaves the right listener / matches the IPsec egress policy) and the
    /// Via reflects it; when `None`, behaviour is unchanged (Via from the
    /// configured listen address, `source_local_addr` unset).
    #[allow(clippy::too_many_arguments)]
    fn send_options_on_connection_inner(
        &self,
        destination: SocketAddr,
        transport: Transport,
        request_uri: SipUri,
        connection_id: ConnectionId,
        from_user: Option<&str>,
        from_domain: Option<&str>,
        source_local_addr: Option<SocketAddr>,
        server_name: Option<&str>,
        verify_server: Option<bool>,
        allow_methods: Option<&str>,
        listener: Option<SocketAddr>,
    ) -> oneshot::Receiver<UacResult> {
        let branch = format!("z9hG4bK-uac-{}", uuid::Uuid::new_v4());
        let cseq = self
            .cseq_counter
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        // For a captured-flow probe the Via must reflect the listener the UE
        // will reply to (the protected P-CSCF port); otherwise use the
        // configured per-transport address.
        let addr = source_local_addr.unwrap_or_else(|| self.addr_for(&transport));
        // Via/From host and port: the exact listener IP and port for a
        // captured-flow probe, else the advertised host — which may be an FQDN
        // (RFC 3261 §20.42) rather than the loopback `addr_for` collapses an
        // FQDN to — with the advertised port when one is configured.
        // A flow on a wildcard listener carries `0.0.0.0`, which no peer can
        // answer to: that listener's identity instead. A `listener` pin names
        // its listener; anything else the connection it leaves on.
        let (via_host, via_port) = match (source_local_addr, listener) {
            (Some(local), _) if local.ip().is_unspecified() => {
                self.listener_sent_by(transport, local)
            }
            (Some(local), _) => (format_sip_host(&local.ip().to_string()), local.port()),
            (None, Some(listener)) => self.listener_sent_by(transport, listener),
            (None, None) => self.sent_by_for(transport, Some(destination), connection_id),
        };
        // The pinned listener is also where the probe leaves from: UDP writes
        // it to that socket, TLS binds a pool connection to it.
        let source_local_addr = source_local_addr.or(match transport {
            Transport::Udp | Transport::Tls => listener,
            _ => None,
        });
        let via = format!(
            "SIP/2.0/{} {}:{};branch={}",
            transport, via_host, via_port, branch
        );

        let from_name = from_user.unwrap_or("siphon");
        let from_host_str = from_domain
            .map(|domain| domain.to_string())
            .unwrap_or_else(|| via_host.clone());
        let from_uri = format!("<sip:{from_name}@{from_host_str}>;tag=uac-{cseq}");

        // RFC 3261 §11.1 permits a Contact on an OPTIONS, and some peers require
        // it: such a peer rejects an OPTIONS that carries neither Contact nor
        // Record-Route because it uses one of them to compute the next hop. Advertise
        // our own reachable address, the same host:port as the Via (so it follows
        // the advertised address, FQDN included, rather than a loopback fallback),
        // so the peer can reach us for return traffic.
        let contact = format!(
            "<sip:{from_name}@{}:{};transport={}>",
            via_host,
            via_port,
            transport.to_string().to_lowercase(),
        );

        let mut builder = SipMessageBuilder::new()
            .request(Method::Options, request_uri.clone())
            .via(via)
            .to(format!("<{request_uri}>"))
            .from(from_uri)
            .contact(contact)
            .call_id(format!("uac-keepalive-{}", uuid::Uuid::new_v4()))
            .cseq(format!("{cseq} OPTIONS"))
            .max_forwards(70)
            // Advertise our supported methods so a peer probing us via this
            // OPTIONS keepalive can discover the method set — a peer may select
            // its transfer method from the Allow it is shown, which is also why
            // a gateway group can narrow it toward its own peers.
            .header(
                "Allow",
                allow_methods
                    .unwrap_or(crate::sip::SUPPORTED_METHODS)
                    .to_string(),
            )
            .content_length(0);

        if let Some(ref user_agent) = self.identity.load().user_agent {
            builder = builder.header("User-Agent", user_agent.clone());
        }

        let message = match builder.build() {
            Ok(message) => message,
            Err(error) => {
                warn!("UAC failed to build OPTIONS message: {error}");
                let (sender, receiver) = oneshot::channel();
                let _ = sender.send(UacResult::Timeout);
                return receiver;
            }
        };

        let data = Bytes::from(message.to_bytes());
        // The Via above names the socket the flow landed on, where the answer
        // comes back; the OPTIONS itself may leave on another flow.
        let pinned = source_local_addr;
        let (destination, source_local_addr) =
            self.egress(transport, destination, source_local_addr);
        let addr = match source_local_addr {
            Some(moved) if source_local_addr != pinned => moved,
            _ => addr,
        };

        // HEP capture — outbound OPTIONS.  For a captured-flow probe `addr` is
        // the inbound flow's local socket, which is `0.0.0.0`/`[::]` when the
        // listener is wildcard-bound; resolve it to the advertised address so the
        // capture doesn't report an unspecified source (the `addr_for` fallback is
        // already resolved, so this is a no-op there).
        if let Some(ref hep) = self.hep_sender {
            let hep_local = resolve_via_addr(
                addr,
                &transport,
                &self.advertised_addrs,
                self.advertised_address.as_deref(),
            );
            hep.capture_outbound(hep_local, destination, transport, &data);
        }

        let outbound_message = OutboundMessage {
            relayed: false,
            followups: None,
            connection_id,
            transport,
            destination,
            data,
            source_local_addr,
            server_name: server_name.map(str::to_owned),
            verify_server,
        };

        let (sender, receiver) = oneshot::channel();
        self.pending
            .insert(branch.clone(), PendingRequest::new(sender, false));

        debug!(
            destination = %destination,
            branch = %branch,
            "UAC sending OPTIONS"
        );

        if let Err(error) = self.outbound.send(outbound_message) {
            warn!("UAC failed to send OPTIONS: {error}");
            // Remove the pending entry and signal timeout
            if let Some((_, pending)) = self.pending.remove(&branch) {
                let _ = pending.sender.send(UacResult::Timeout);
            }
        }

        receiver
    }

    /// Match an incoming response to a pending UAC request.
    ///
    /// Returns `true` if the response was consumed (matched a UAC branch).
    pub fn match_response(&self, message: &SipMessage) -> bool {
        uac_branch(message).is_some_and(|branch| self.deliver_response(&branch, message))
    }

    /// Hand `message`, a response on the UAC branch `branch`
    /// ([`uac_branch`]), to whoever waits on that branch. `false` when nobody
    /// does.
    pub fn deliver_response(&self, branch: &str, message: &SipMessage) -> bool {
        // A provisional response to a request that waits for its final one
        // is ours, but it does not end the transaction (RFC 3261 §17.1.2.2).
        let provisional = message.status_code().is_some_and(|status| status < 200);
        if provisional
            && self
                .pending
                .get(branch)
                .is_some_and(|pending| pending.final_only)
        {
            debug!(branch = %branch, "UAC absorbed a provisional response");
            return true;
        }

        if let Some((_, pending)) = self.pending.remove(branch) {
            debug!(branch = %branch, "UAC matched response");
            let _ = pending
                .sender
                .send(UacResult::Response(Box::new(message.clone())));
            true
        } else {
            false
        }
    }

    /// Send a pre-built SIP message and register a pending entry so that the
    /// eventual response is delivered via the returned `oneshot::Receiver`.
    ///
    /// The caller MUST ensure the topmost Via branch starts with
    /// `z9hG4bK-uac-` — this is what [`match_response`] keys on.
    pub fn send_request_with_response(
        &self,
        message: SipMessage,
        destination: SocketAddr,
        transport: Transport,
    ) -> oneshot::Receiver<UacResult> {
        self.send_request_with_response_on(
            message,
            destination,
            transport,
            ConnectionId::default(),
            None,
        )
    }

    /// [`send_request_with_response`](Self::send_request_with_response) on a
    /// known connection and from a pinned listener: the next hop of a dialog
    /// whose peer is reachable only over the flow it arrived on.
    pub fn send_request_with_response_on(
        &self,
        message: SipMessage,
        destination: SocketAddr,
        transport: Transport,
        connection_id: ConnectionId,
        source_local_addr: Option<SocketAddr>,
    ) -> oneshot::Receiver<UacResult> {
        let (sender, receiver) = oneshot::channel();

        // Without a UAC-shaped branch on the topmost Via we can't correlate:
        // signal timeout immediately.
        let Some(branch) = uac_branch(&message) else {
            warn!("send_request_with_response: message has no z9hG4bK-uac- branch");
            let _ = sender.send(UacResult::Timeout);
            return receiver;
        };

        // Registered before the request can leave, so an answer that overtakes
        // the rest of this function still finds it.
        self.pending
            .insert(branch.clone(), PendingRequest::new(sender, false));

        debug!(
            destination = %destination,
            transport = %transport,
            branch = %branch,
            "UAC send_request_with_response"
        );

        if let Err(error) = self.put_on_wire(
            &message,
            destination,
            transport,
            connection_id,
            source_local_addr,
        ) {
            warn!("UAC send_request_with_response failed: {error}");
            if let Some((_, pending)) = self.pending.remove(&branch) {
                let _ = pending.sender.send(UacResult::Timeout);
            }
        }

        receiver
    }

    /// Fire-and-forget: send a pre-built SIP message with no response tracking.
    ///
    /// Used for NOTIFY, MESSAGE, and other outbound requests where the caller
    /// does not need to correlate a response.
    pub fn send_request(&self, message: SipMessage, destination: SocketAddr, transport: Transport) {
        self.send_request_on_connection(message, destination, transport, ConnectionId::default());
    }

    /// Send a request over a known live stream, keeping dialog requests on the
    /// subscriber's connection even when its Contact is behind NAT.
    pub fn send_request_on_connection(
        &self,
        message: SipMessage,
        destination: SocketAddr,
        transport: Transport,
        connection_id: ConnectionId,
    ) {
        self.send_request_from(message, destination, transport, connection_id, None);
    }

    /// [`send_request_on_connection`](Self::send_request_on_connection) from a
    /// pinned socket: a request over a flow, such as a UE's security
    /// association, which only that socket's traffic rides.
    pub fn send_request_from(
        &self,
        message: SipMessage,
        destination: SocketAddr,
        transport: Transport,
        connection_id: ConnectionId,
        source_local_addr: Option<SocketAddr>,
    ) {
        debug!(
            destination = %destination,
            transport = %transport,
            "UAC fire-and-forget send"
        );

        if let Err(error) = self.put_on_wire(
            &message,
            destination,
            transport,
            connection_id,
            source_local_addr,
        ) {
            warn!("UAC send_request failed: {error}");
        }
    }

    /// Fire-and-forget an already-serialized message.
    ///
    /// Used for a deferred message that was serialized to ride along with a
    /// reply (RFC 6665 §4.1.2.3 ordering) but whose reply path never fired —
    /// it must still reach the peer rather than be dropped on the floor.
    pub fn send_bytes(&self, data: Bytes, destination: SocketAddr, transport: Transport) {
        if let Some(ref hep) = self.hep_sender {
            let addr = self.addr_for(&transport);
            hep.capture_outbound(addr, destination, transport, &data);
        }

        let outbound_message = OutboundMessage {
            relayed: false,
            followups: None,
            connection_id: ConnectionId::default(),
            transport,
            destination,
            data,
            source_local_addr: None,
            server_name: None,
            verify_server: None,
        };

        if let Err(error) = self.outbound.send(outbound_message) {
            warn!("UAC send_bytes failed: {error}");
        }
    }

    /// Number of in-flight UAC requests awaiting a response.
    ///
    /// Surfaced as the `siphon_uac_pending_requests` gauge. A steadily rising
    /// value means responses are not being matched and the sweep is not
    /// keeping up (or is not wired in) — the classic keepalive/probe leak.
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Expire pending requests older than `max_age`, signalling `Timeout` to
    /// any still-listening receiver. Returns the number of entries removed.
    ///
    /// Callers apply their own short receiver timeout (e.g. 5 s) and then drop
    /// the `oneshot::Receiver`, but dropping the receiver does **not** remove
    /// the `pending` entry — only a matching response ([`match_response`]) or
    /// this sweep does. Without it, every probe to a peer that never answers
    /// (NAT keepalive of an asleep UE, health probe of a down trunk) strands
    /// one entry plus its `oneshot::Sender` forever. The dispatcher's periodic
    /// cleanup task calls this with the non-INVITE transaction timeout (RFC 3261
    /// Timer F: `transaction.timeout_secs`, else 32 s) as `max_age`.
    pub fn sweep_stale(&self, max_age: Duration) -> usize {
        let now = Instant::now();
        // Collect stale keys first, then remove: holding a DashMap iterator
        // (shard read lock) while calling remove (shard write lock) on the
        // same map can deadlock.
        let stale: Vec<String> = self
            .pending
            .iter()
            .filter(|entry| now.duration_since(entry.value().inserted_at) > max_age)
            .map(|entry| entry.key().clone())
            .collect();
        for branch in &stale {
            if let Some((_, pending)) = self.pending.remove(branch) {
                let _ = pending.sender.send(UacResult::Timeout);
            }
        }
        stale.len()
    }

    /// Make every pending request `by` older, for a test that steps past a
    /// timeout without waiting it out.
    #[cfg(test)]
    pub(crate) fn age_pending(&self, by: Duration) {
        for mut entry in self.pending.iter_mut() {
            entry.inserted_at = entry
                .inserted_at
                .checked_sub(by)
                .expect("the clock reaches back that far");
        }
    }

    /// Register a pending entry for a request sent by another path (the
    /// dispatcher's own send, which retransmits and pins the egress), so its
    /// response is delivered on the returned receiver and consumed here rather
    /// than taken for a stray. `branch` must start with `z9hG4bK-uac-`, which
    /// is what [`match_response`](Self::match_response) keys on.
    pub fn expect_response(&self, branch: &str) -> oneshot::Receiver<UacResult> {
        let (sender, receiver) = oneshot::channel();
        self.pending
            .insert(branch.to_string(), PendingRequest::new(sender, false));
        receiver
    }

    /// [`expect_response`](Self::expect_response) for the *final* response:
    /// a provisional one is absorbed and the entry kept, so the receiver
    /// resolves with the response that ends the transaction, or with
    /// [`UacResult::Timeout`] once the sweep expires it at Timer F.
    pub fn expect_final_response(&self, branch: &str) -> oneshot::Receiver<UacResult> {
        let (sender, receiver) = oneshot::channel();
        self.pending
            .insert(branch.to_string(), PendingRequest::new(sender, true));
        receiver
    }

    /// Expire a specific pending request by branch: its Timer F fired, or the
    /// caller stopped waiting before that. Either way nobody is left to hear a
    /// response, so the client transaction the request went out under ends
    /// with the wait and the request is not retransmitted again.
    pub fn expire_branch(&self, branch: &str) {
        if let Some((_, pending)) = self.pending.remove(branch) {
            self.abandon_transaction(pending.transaction.as_ref());
            let _ = pending.sender.send(UacResult::Timeout);
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Returns (UacSender, Vec<Receiver>) — keep the receivers alive so sends succeed.
    fn make_uac_sender() -> (UacSender, Vec<flume::Receiver<OutboundMessage>>) {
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
            HashMap::new(),
            HashMap::new(),
            None,
            None,
            crate::config::IdentityHeaders::default().shared(),
        );
        let receivers = vec![udp_rx, tcp_rx, tls_rx, ws_rx, wss_rx, sctp_rx];
        (sender, receivers)
    }

    #[test]
    fn send_options_creates_pending() {
        let (sender, _rxs) = make_uac_sender();
        assert_eq!(sender.pending_count(), 0);

        let _receiver = sender.send_options(
            "10.0.0.1:5060".parse().unwrap(),
            Transport::Udp,
            SipUri::new("10.0.0.1".to_string()),
        );

        assert_eq!(sender.pending_count(), 1);
    }

    #[test]
    fn send_options_includes_contact_header() {
        // RFC 3261 §11.1 permits Contact on an OPTIONS; some peers
        // require it and reject an OPTIONS carrying neither
        // Contact nor Record-Route. The keepalive OPTIONS must advertise our own
        // reachable address (same host:port as the Via, transport lowercased).
        let (sender, receivers) = make_uac_sender();

        let _receiver = sender.send_options(
            "10.0.0.1:5060".parse().unwrap(),
            Transport::Udp,
            SipUri::new("10.0.0.1".to_string()),
        );

        // receivers[0] is the UDP egress channel from make_uac_sender().
        let outbound = receivers[0]
            .try_recv()
            .expect("OPTIONS must be queued on the UDP egress channel");
        let raw = String::from_utf8_lossy(&outbound.data);
        assert!(
            raw.contains("Contact: <sip:siphon@127.0.0.1:5060;transport=udp>"),
            "OPTIONS keepalive must carry a Contact header, got:\n{raw}"
        );
    }

    #[test]
    fn match_response_with_uac_branch() {
        let (sender, _rxs) = make_uac_sender();

        // Send an OPTIONS to get the branch
        let _receiver = sender.send_options(
            "10.0.0.1:5060".parse().unwrap(),
            Transport::Udp,
            SipUri::new("10.0.0.1".to_string()),
        );
        assert_eq!(sender.pending_count(), 1);

        // Get the branch from the pending map
        let branch = sender.pending.iter().next().unwrap().key().clone();

        // Build a response with that branch
        let response = SipMessageBuilder::new()
            .response(200, "OK".to_string())
            .via(format!("SIP/2.0/UDP 127.0.0.1:5060;branch={branch}"))
            .to("<sip:10.0.0.1>".to_string())
            .from("<sip:siphon@127.0.0.1>;tag=uac-1".to_string())
            .call_id("uac-test".to_string())
            .cseq("1 OPTIONS".to_string())
            .content_length(0)
            .build()
            .unwrap();

        assert!(sender.match_response(&response));
        assert_eq!(sender.pending_count(), 0);
    }

    fn response_on(branch: &str, status: u16) -> SipMessage {
        SipMessageBuilder::new()
            .response(status, "Reason".to_string())
            .via(format!("SIP/2.0/UDP 127.0.0.1:5060;branch={branch}"))
            .to("<sip:watcher@192.0.2.7>;tag=watcher".to_string())
            .from("<sip:notifier@192.0.2.1>;tag=notifier".to_string())
            .call_id("final-only".to_string())
            .cseq("2 NOTIFY".to_string())
            .content_length(0)
            .build()
            .unwrap()
    }

    /// A request waiting for its final response absorbs a provisional one
    /// and stays pending; the final one resolves it.
    #[test]
    fn expect_final_response_absorbs_provisionals() {
        let (sender, _rxs) = make_uac_sender();
        let branch = "z9hG4bK-uac-notify-final";
        let mut receiver = sender.expect_final_response(branch);

        assert!(sender.match_response(&response_on(branch, 100)));
        assert_eq!(sender.pending_count(), 1, "still waiting for the final");
        assert!(receiver.try_recv().is_err());

        assert!(sender.match_response(&response_on(branch, 481)));
        assert_eq!(sender.pending_count(), 0);
        match receiver.try_recv() {
            Ok(UacResult::Response(response)) => assert_eq!(response.status_code(), Some(481)),
            other => panic!("expected the 481, got {other:?}"),
        }
    }

    /// Any other pending request still ends on the first response, as before.
    #[test]
    fn expect_response_still_ends_on_a_provisional() {
        let (sender, _rxs) = make_uac_sender();
        let branch = "z9hG4bK-uac-any-response";
        let mut receiver = sender.expect_response(branch);
        assert!(sender.match_response(&response_on(branch, 180)));
        assert_eq!(sender.pending_count(), 0);
        assert!(matches!(receiver.try_recv(), Ok(UacResult::Response(_))));
    }

    #[test]
    fn match_response_ignores_non_uac_branch() {
        let (sender, _rxs) = make_uac_sender();

        let response = SipMessageBuilder::new()
            .response(200, "OK".to_string())
            .via("SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-regular".to_string())
            .to("<sip:bob@example.com>".to_string())
            .from("<sip:alice@example.com>;tag=abc".to_string())
            .call_id("regular-call".to_string())
            .cseq("1 INVITE".to_string())
            .content_length(0)
            .build()
            .unwrap();

        assert!(!sender.match_response(&response));
    }

    #[test]
    fn expire_branch_signals_timeout() {
        let (sender, _rxs) = make_uac_sender();

        let mut receiver = sender.send_options(
            "10.0.0.1:5060".parse().unwrap(),
            Transport::Udp,
            SipUri::new("10.0.0.1".to_string()),
        );

        let branch = sender.pending.iter().next().unwrap().key().clone();
        sender.expire_branch(&branch);

        let result = receiver.try_recv().unwrap();
        assert!(matches!(result, UacResult::Timeout));
        assert_eq!(sender.pending_count(), 0);
    }

    #[test]
    fn cseq_increments() {
        let (sender, _rxs) = make_uac_sender();

        let _r1 = sender.send_options(
            "10.0.0.1:5060".parse().unwrap(),
            Transport::Udp,
            SipUri::new("10.0.0.1".to_string()),
        );
        let _r2 = sender.send_options(
            "10.0.0.2:5060".parse().unwrap(),
            Transport::Udp,
            SipUri::new("10.0.0.2".to_string()),
        );

        assert_eq!(sender.pending_count(), 2);
    }

    #[test]
    fn sweep_stale_removes_expired_and_signals_timeout() {
        let (sender, _rxs) = make_uac_sender();

        // Simulate a probe whose response never arrives: the caller would have
        // dropped its receiver after a short timeout, but the pending entry
        // would linger forever without the sweep. Keep the receiver alive here
        // so we can observe the Timeout signal.
        let mut receiver = sender.send_options(
            "10.0.0.1:5060".parse().unwrap(),
            Transport::Udp,
            SipUri::new("10.0.0.1".to_string()),
        );
        assert_eq!(sender.pending_count(), 1);

        // Backdate the entry past the transaction timeout (RFC 3261 Timer F).
        let branch = sender.pending.iter().next().unwrap().key().clone();
        sender.pending.get_mut(&branch).unwrap().inserted_at =
            Instant::now() - Duration::from_secs(40);

        let removed = sender.sweep_stale(Duration::from_secs(32));
        assert_eq!(removed, 1);
        assert_eq!(sender.pending_count(), 0);

        // The stranded receiver is signalled Timeout, not left dangling.
        let result = receiver.try_recv().unwrap();
        assert!(matches!(result, UacResult::Timeout));
    }

    #[test]
    fn sweep_stale_keeps_fresh_entries() {
        let (sender, _rxs) = make_uac_sender();

        let _receiver = sender.send_options(
            "10.0.0.1:5060".parse().unwrap(),
            Transport::Udp,
            SipUri::new("10.0.0.1".to_string()),
        );
        assert_eq!(sender.pending_count(), 1);

        // Just sent — well within the max age, so the sweep must not touch it.
        let removed = sender.sweep_stale(Duration::from_secs(32));
        assert_eq!(removed, 0);
        assert_eq!(sender.pending_count(), 1);
    }

    #[test]
    fn sweep_stale_removes_only_expired_among_many() {
        let (sender, _rxs) = make_uac_sender();

        // Three pending probes; backdate two of them.
        for index in 1..=3 {
            let _receiver = sender.send_options(
                format!("10.0.0.{index}:5060").parse().unwrap(),
                Transport::Udp,
                SipUri::new(format!("10.0.0.{index}")),
            );
        }
        assert_eq!(sender.pending_count(), 3);

        let branches: Vec<String> = sender
            .pending
            .iter()
            .map(|entry| entry.key().clone())
            .collect();
        for branch in branches.iter().take(2) {
            sender.pending.get_mut(branch).unwrap().inserted_at =
                Instant::now() - Duration::from_secs(40);
        }

        let removed = sender.sweep_stale(Duration::from_secs(32));
        assert_eq!(removed, 2);
        assert_eq!(sender.pending_count(), 1);
    }

    #[test]
    fn send_request_fire_and_forget() {
        let (sender, receivers) = make_uac_sender();

        let message = SipMessageBuilder::new()
            .request(
                crate::sip::message::Method::Notify,
                SipUri::new("10.0.0.5".to_string()),
            )
            .via(format!(
                "SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-notify-{}",
                uuid::Uuid::new_v4()
            ))
            .to("<sip:as@10.0.0.5>".to_string())
            .from("<sip:scscf@ims.example.com>;tag=notif1".to_string())
            .call_id("notify-test-1".to_string())
            .cseq("1 NOTIFY".to_string())
            .content_length(0)
            .build()
            .unwrap();

        sender.send_request(message, "10.0.0.5:5060".parse().unwrap(), Transport::Udp);

        // No pending entry (fire-and-forget).
        assert_eq!(sender.pending_count(), 0);

        // Message was sent to UDP channel.
        let udp_rx = &receivers[0]; // UDP is index 0
        let outbound = udp_rx.try_recv().unwrap();
        assert_eq!(outbound.destination, "10.0.0.5:5060".parse().unwrap());
        assert!(!outbound.data.is_empty());
    }

    #[test]
    fn notify_on_a_known_stream_preserves_the_connection_id() {
        let (sender, receivers) = make_uac_sender();
        let message = SipMessageBuilder::new()
            .request(
                crate::sip::message::Method::Notify,
                SipUri::new("192.0.2.20".into()),
            )
            .via("SIP/2.0/TLS 198.51.100.10:5061;branch=z9hG4bK-notify".into())
            .to("<sip:201@example.com>;tag=watcher".into())
            .from("<sip:201@example.com>;tag=notifier".into())
            .call_id("notify-held-flow".into())
            .cseq("2 NOTIFY".into())
            .content_length(0)
            .build()
            .unwrap();
        sender.send_request_on_connection(
            message,
            "198.51.100.20:43210".parse().unwrap(),
            Transport::Tls,
            ConnectionId(42),
        );
        let outbound = receivers[2].try_recv().unwrap();
        assert_eq!(outbound.connection_id, ConnectionId(42));
        assert_eq!(outbound.transport, Transport::Tls);
        assert_eq!(outbound.destination, "198.51.100.20:43210".parse().unwrap());
        assert_eq!(sender.pending_count(), 0);
    }

    #[test]
    fn send_request_with_response_registers_pending() {
        let (sender, receivers) = make_uac_sender();

        let branch = format!("z9hG4bK-uac-{}", uuid::Uuid::new_v4());
        let message = SipMessageBuilder::new()
            .request(
                crate::sip::message::Method::Options,
                SipUri::new("10.0.0.5".to_string()),
            )
            .via(format!("SIP/2.0/UDP 127.0.0.1:5060;branch={branch}"))
            .to("<sip:as@10.0.0.5>".to_string())
            .from("<sip:siphon@127.0.0.1>;tag=py-1".to_string())
            .call_id("py-test-1".to_string())
            .cseq("1 OPTIONS".to_string())
            .content_length(0)
            .build()
            .unwrap();

        let _receiver = sender.send_request_with_response(
            message,
            "10.0.0.5:5060".parse().unwrap(),
            Transport::Udp,
        );

        assert_eq!(sender.pending_count(), 1);

        // Message was routed to UDP.
        let udp_rx = &receivers[0];
        let outbound = udp_rx.try_recv().unwrap();
        assert_eq!(outbound.destination, "10.0.0.5:5060".parse().unwrap());
    }

    #[test]
    fn send_request_with_response_rejects_non_uac_branch() {
        let (sender, _receivers) = make_uac_sender();

        let message = SipMessageBuilder::new()
            .request(
                crate::sip::message::Method::Options,
                SipUri::new("10.0.0.5".to_string()),
            )
            .via("SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-py-xyz".to_string())
            .to("<sip:as@10.0.0.5>".to_string())
            .from("<sip:siphon@127.0.0.1>;tag=py-1".to_string())
            .call_id("py-test-2".to_string())
            .cseq("1 OPTIONS".to_string())
            .content_length(0)
            .build()
            .unwrap();

        let receiver = sender.send_request_with_response(
            message,
            "10.0.0.5:5060".parse().unwrap(),
            Transport::Udp,
        );

        // No pending entry was registered; the receiver gets an immediate Timeout.
        assert_eq!(sender.pending_count(), 0);
        let result = receiver.blocking_recv().unwrap();
        assert!(matches!(result, UacResult::Timeout));
    }

    // --- resolve_via_addr tests ---

    #[test]
    fn send_options_includes_user_agent_when_configured() {
        let (udp_tx, udp_rx) = flume::unbounded();
        let (tcp_tx, _tcp_rx) = flume::unbounded();
        let (tls_tx, _tls_rx) = flume::unbounded();
        let (ws_tx, _ws_rx) = flume::unbounded();
        let (wss_tx, _wss_rx) = flume::unbounded();
        let (sctp_tx, _sctp_rx) = flume::unbounded();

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

        let sender = UacSender::new(
            router,
            "127.0.0.1:5060".parse().unwrap(),
            HashMap::new(),
            HashMap::new(),
            None,
            None,
            crate::config::IdentityHeaders {
                server: None,
                user_agent: Some("SIPhon/0.1".to_string()),
            }
            .shared(),
        );

        let _receiver = sender.send_options(
            "10.0.0.1:5060".parse().unwrap(),
            Transport::Udp,
            SipUri::new("10.0.0.1".to_string()),
        );

        let outbound = udp_rx.try_recv().unwrap();
        let raw = String::from_utf8_lossy(&outbound.data);
        assert!(
            raw.contains("User-Agent: SIPhon/0.1"),
            "missing User-Agent header: {raw}"
        );
    }

    /// Two UDP and two TLS listeners, the second of each advertising the FQDN
    /// a trunk insists on; the per-transport identity is the first's.
    fn two_listener_sender() -> (
        UacSender,
        flume::Receiver<OutboundMessage>,
        flume::Receiver<OutboundMessage>,
        crate::transport::StreamConnections,
    ) {
        let (udp_tx, udp_rx) = flume::unbounded();
        let (other_tx, _other_rx) = flume::unbounded();
        let (tls_tx, tls_rx) = flume::unbounded();
        let router = Arc::new(OutboundRouter {
            udp: udp_tx.into(),
            udp_by_local: HashMap::new(),
            udp_dynamic: None,
            tcp: other_tx.clone(),
            tls: tls_tx,
            ws: other_tx.clone(),
            wss: other_tx.clone(),
            sctp: Some(other_tx),
            app: None,
        });
        let trunk_name =
            || Some(crate::transport::AdvertisedAddress::parse("sbc.example.test:5068").unwrap());
        let registry = crate::transport::ListenerRegistry::from_entries(vec![
            (Transport::Udp, "192.0.2.10:5060".parse().unwrap(), None),
            (
                Transport::Udp,
                "192.0.2.10:15068".parse().unwrap(),
                trunk_name(),
            ),
            (Transport::Tls, "192.0.2.10:5061".parse().unwrap(), None),
            (
                Transport::Tls,
                "192.0.2.10:15069".parse().unwrap(),
                trunk_name(),
            ),
            (
                Transport::Tls,
                "0.0.0.0:5068".parse().unwrap(),
                Some(crate::transport::AdvertisedAddress::parse("edge.example.test:5068").unwrap()),
            ),
        ]);
        let connections = crate::transport::StreamConnections::new();
        let sender = UacSender::new(
            router,
            "192.0.2.10:5060".parse().unwrap(),
            HashMap::from([
                (Transport::Udp, "192.0.2.10:5060".parse().unwrap()),
                (Transport::Tls, "192.0.2.10:5061".parse().unwrap()),
            ]),
            HashMap::new(),
            None,
            None,
            crate::config::IdentityHeaders::default().shared(),
        )
        .with_listeners(registry, connections.clone());
        (sender, udp_rx, tls_rx, connections)
    }

    fn top_via_and_contact(outbound: &OutboundMessage) -> (String, String) {
        let raw = String::from_utf8_lossy(&outbound.data).to_string();
        let line = |name: &str| {
            raw.lines()
                .find(|line| line.starts_with(name))
                .map(str::to_string)
                .unwrap_or_default()
        };
        (line("Via:"), line("Contact:"))
    }

    #[test]
    fn a_probe_listener_probe_leaves_from_and_advertises_that_listener() {
        let (sender, udp_rx, tls_rx, _connections) = two_listener_sender();
        let trunk_udp: SocketAddr = "192.0.2.10:15068".parse().unwrap();
        let _receiver = sender.send_options_with_identity(
            "203.0.113.30:5060".parse().unwrap(),
            Transport::Udp,
            SipUri::new("203.0.113.30".to_string()),
            None,
            None,
            None,
            None,
            None,
            Some(trunk_udp),
        );
        let outbound = udp_rx.try_recv().unwrap();
        assert_eq!(outbound.source_local_addr, Some(trunk_udp));
        let (via, contact) = top_via_and_contact(&outbound);
        assert!(via.contains("SIP/2.0/UDP sbc.example.test:5068;"), "{via}");
        assert!(contact.contains("@sbc.example.test:5068;"), "{contact}");

        let trunk_tls: SocketAddr = "192.0.2.10:15069".parse().unwrap();
        let _receiver = sender.send_options_with_identity(
            "203.0.113.30:5061".parse().unwrap(),
            Transport::Tls,
            SipUri::new("203.0.113.30".to_string()),
            None,
            None,
            Some("trunk.example.test"),
            None,
            None,
            Some(trunk_tls),
        );
        let outbound = tls_rx.try_recv().unwrap();
        assert_eq!(
            outbound.source_local_addr,
            Some(trunk_tls),
            "a TLS probe's pool connection is opened from the listener"
        );
        let (via, _) = top_via_and_contact(&outbound);
        assert!(via.contains("SIP/2.0/TLS sbc.example.test:5068;"), "{via}");
    }

    #[test]
    fn a_tls_probe_from_a_wildcard_listener_advertises_its_name_in_via_from_and_contact() {
        // A gateway source group naming `probe_listener: "0.0.0.0:5068"`: the
        // listener is bound to the wildcard, so the probe is matched to it by
        // its bound address and names what it advertises, never the first TLS
        // listener's identity.
        let (sender, _udp_rx, tls_rx, _connections) = two_listener_sender();
        let wildcard: SocketAddr = "0.0.0.0:5068".parse().unwrap();
        let _receiver = sender.send_options_with_identity(
            "203.0.113.30:5061".parse().unwrap(),
            Transport::Tls,
            SipUri::new("trunk.example.test".to_string()),
            None,
            None,
            Some("trunk.example.test"),
            None,
            None,
            Some(wildcard),
        );
        let outbound = tls_rx.try_recv().unwrap();
        assert_eq!(outbound.source_local_addr, Some(wildcard));
        let (via, contact) = top_via_and_contact(&outbound);
        assert!(via.contains("SIP/2.0/TLS edge.example.test:5068;"), "{via}");
        assert!(contact.contains("@edge.example.test:5068;"), "{contact}");
        let raw = String::from_utf8_lossy(&outbound.data).to_string();
        let from = raw
            .lines()
            .find(|line| line.starts_with("From:"))
            .unwrap_or_default();
        assert!(from.contains("@edge.example.test"), "{from}");
        assert!(
            !raw.contains("192.0.2.10"),
            "no other listener's identity: {raw}"
        );
        if let Ok(path) = std::env::var("SIPHON_DUMP_PROBE") {
            std::fs::write(path, &outbound.data).unwrap();
        }
    }

    #[test]
    fn a_probe_without_a_listener_keeps_the_default_egress_and_identity() {
        let (sender, udp_rx, _tls_rx, _connections) = two_listener_sender();
        let _receiver = sender.send_options_with_identity(
            "203.0.113.30:5060".parse().unwrap(),
            Transport::Udp,
            SipUri::new("203.0.113.30".to_string()),
            None,
            None,
            None,
            None,
            None,
            None,
        );
        let outbound = udp_rx.try_recv().unwrap();
        assert_eq!(outbound.source_local_addr, None);
        let (via, _) = top_via_and_contact(&outbound);
        assert!(via.contains("SIP/2.0/UDP 192.0.2.10:5060;"), "{via}");
    }

    #[test]
    fn a_keepalive_on_a_phone_connection_names_the_listener_that_accepted_it() {
        let (sender, _udp_rx, tls_rx, connections) = two_listener_sender();
        let phone: SocketAddr = "198.51.100.20:40000".parse().unwrap();
        connections.register_on_listener(
            phone,
            Transport::Tls,
            ConnectionId(77),
            "192.0.2.10:5061".parse().unwrap(),
        );
        let _receiver = sender.send_options_on_connection(
            phone,
            Transport::Tls,
            SipUri::new("198.51.100.20".to_string()),
            ConnectionId(77),
        );
        let (via, contact) = top_via_and_contact(&tls_rx.try_recv().unwrap());
        assert!(via.contains("SIP/2.0/TLS 192.0.2.10:5061;"), "{via}");
        assert!(!contact.contains("sbc.example.test"), "{contact}");
    }

    #[test]
    fn a_flow_probe_on_a_wildcard_listener_never_advertises_the_unspecified_address() {
        let (udp_tx, udp_rx) = flume::unbounded();
        let (other_tx, _other_rx) = flume::unbounded();
        let router = Arc::new(OutboundRouter {
            udp: udp_tx.into(),
            udp_by_local: HashMap::new(),
            udp_dynamic: None,
            tcp: other_tx.clone(),
            tls: other_tx.clone(),
            ws: other_tx.clone(),
            wss: other_tx.clone(),
            sctp: Some(other_tx),
            app: None,
        });
        let wildcard: SocketAddr = "0.0.0.0:5060".parse().unwrap();
        let sender = UacSender::new(
            router,
            wildcard,
            HashMap::from([(Transport::Udp, wildcard)]),
            HashMap::new(),
            Some("203.0.113.5".to_string()),
            None,
            crate::config::IdentityHeaders::default().shared(),
        )
        .with_listeners(
            crate::transport::ListenerRegistry::from_entries(vec![(
                Transport::Udp,
                wildcard,
                None,
            )])
            .with_global_advertised(Some("203.0.113.5")),
            crate::transport::StreamConnections::new(),
        );
        let _receiver = sender.send_options_over_flow(
            "198.51.100.20:5060".parse().unwrap(),
            wildcard,
            Transport::Udp,
            ConnectionId::default(),
            SipUri::new("198.51.100.20".to_string()),
        );
        let (via, _) = top_via_and_contact(&udp_rx.try_recv().unwrap());
        assert!(via.contains("SIP/2.0/UDP 203.0.113.5:5060;"), "{via}");
    }

    #[test]
    fn send_options_with_identity_overrides_from() {
        let (udp_tx, udp_rx) = flume::unbounded();
        let (tcp_tx, _tcp_rx) = flume::unbounded();
        let (tls_tx, _tls_rx) = flume::unbounded();
        let (ws_tx, _ws_rx) = flume::unbounded();
        let (wss_tx, _wss_rx) = flume::unbounded();
        let (sctp_tx, _sctp_rx) = flume::unbounded();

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

        let sender = UacSender::new(
            router,
            "127.0.0.1:5060".parse().unwrap(),
            HashMap::new(),
            HashMap::new(),
            None,
            None,
            crate::config::IdentityHeaders::default().shared(),
        );

        let _receiver = sender.send_options_with_identity(
            "10.0.0.1:5060".parse().unwrap(),
            Transport::Udp,
            SipUri::new("10.0.0.1".to_string()),
            Some("bgcf"),
            Some("sip.connect.example.com"),
            None,
            None,
            None,
            None,
        );

        let outbound = udp_rx.try_recv().unwrap();
        let raw = String::from_utf8_lossy(&outbound.data);
        assert!(
            raw.contains("sip:bgcf@sip.connect.example.com"),
            "From should use configured user and domain: {raw}"
        );
    }

    /// A gateway group's `allow_methods` replaces the full set on the probe
    /// sent to it; no set keeps the full one byte for byte.
    #[test]
    fn send_options_with_identity_advertises_the_given_allow() {
        let (sender, rxs) = make_uac_sender();
        let narrowed = "INVITE, ACK, CANCEL, BYE, OPTIONS";
        let _receiver = sender.send_options_with_identity(
            "198.51.100.7:5060".parse().unwrap(),
            Transport::Udp,
            SipUri::new("198.51.100.7".to_string()),
            None,
            None,
            None,
            None,
            Some(narrowed),
            None,
        );
        let outbound = rxs[0].try_recv().unwrap();
        let message = crate::sip::parser::parse_sip_message_bytes(&outbound.data).unwrap();
        assert_eq!(
            message.headers.get_all("Allow"),
            Some(&vec![narrowed.to_string()])
        );

        let _receiver = sender.send_options_with_identity(
            "198.51.100.7:5060".parse().unwrap(),
            Transport::Udp,
            SipUri::new("198.51.100.7".to_string()),
            None,
            None,
            None,
            None,
            None,
            None,
        );
        let outbound = rxs[0].try_recv().unwrap();
        let message = crate::sip::parser::parse_sip_message_bytes(&outbound.data).unwrap();
        assert_eq!(
            message.headers.get_all("Allow"),
            Some(&vec![crate::sip::SUPPORTED_METHODS.to_string()])
        );
    }

    #[test]
    fn send_options_omits_user_agent_when_not_configured() {
        let (sender, rxs) = make_uac_sender();

        let _receiver = sender.send_options(
            "10.0.0.1:5060".parse().unwrap(),
            Transport::Udp,
            SipUri::new("10.0.0.1".to_string()),
        );

        let outbound = rxs[0].try_recv().unwrap();
        let raw = String::from_utf8_lossy(&outbound.data);
        assert!(
            !raw.contains("User-Agent:"),
            "should not have User-Agent: {raw}"
        );
    }

    #[test]
    fn send_options_from_falls_back_to_ip_without_domain() {
        let (sender, rxs) = make_uac_sender();

        let _receiver = sender.send_options(
            "10.0.0.1:5060".parse().unwrap(),
            Transport::Udp,
            SipUri::new("10.0.0.1".to_string()),
        );

        let outbound = rxs[0].try_recv().unwrap();
        let raw = String::from_utf8_lossy(&outbound.data);
        assert!(
            raw.contains("sip:siphon@127.0.0.1"),
            "From should use IP fallback: {raw}"
        );
    }

    // --- resolve_via_addr tests ---

    #[test]
    fn resolve_via_addr_non_unspecified_passthrough() {
        let addr: SocketAddr = "10.0.0.1:5060".parse().unwrap();
        let result = resolve_via_addr(addr, &Transport::Udp, &HashMap::new(), None);
        assert_eq!(result, addr);
    }

    #[test]
    fn resolve_via_addr_per_transport_override() {
        let addr: SocketAddr = "0.0.0.0:5060".parse().unwrap();
        let mut addrs = HashMap::new();
        addrs.insert(Transport::Udp, "203.0.113.1".to_string());
        let result = resolve_via_addr(addr, &Transport::Udp, &addrs, None);
        assert_eq!(result, "203.0.113.1:5060".parse::<SocketAddr>().unwrap());
    }

    #[test]
    fn resolve_via_addr_global_fallback() {
        let addr: SocketAddr = "0.0.0.0:5060".parse().unwrap();
        let result = resolve_via_addr(addr, &Transport::Udp, &HashMap::new(), Some("198.51.100.5"));
        assert_eq!(result, "198.51.100.5:5060".parse::<SocketAddr>().unwrap());
    }

    #[test]
    fn resolve_via_addr_autodetects_when_no_config() {
        // No advertised address: auto-detect the routable local IP instead of
        // advertising loopback (which no remote peer can reach). Loopback only
        // remains as a last resort on a host with no default route.
        let addr: SocketAddr = "0.0.0.0:5060".parse().unwrap();
        let result = resolve_via_addr(addr, &Transport::Udp, &HashMap::new(), None);
        assert_eq!(result.port(), 5060);
        assert!(!result.ip().is_unspecified());
        if crate::transport::detect_routable_local_ip(false).is_some() {
            assert!(
                !result.ip().is_loopback(),
                "expected a routable IP, got {result}"
            );
        }
    }

    #[test]
    fn resolve_via_addr_ipv6_autodetect_or_loopback() {
        // IPv6 wildcard bind, no advertised address: auto-detect a routable v6
        // when one exists, else loopback (::1). Never unspecified.
        let addr: SocketAddr = "[::]:5060".parse().unwrap();
        let result = resolve_via_addr(addr, &Transport::Udp, &HashMap::new(), None);
        assert_eq!(result.port(), 5060);
        assert!(!result.ip().is_unspecified());
        if crate::transport::detect_routable_local_ip(true).is_some() {
            assert!(
                !result.ip().is_loopback(),
                "expected a routable v6, got {result}"
            );
        }
    }

    #[test]
    fn resolve_via_addr_non_ip_global_autodetects_source() {
        // A non-IP advertised_address (FQDN) leaves the socket source to
        // auto-detection, not loopback (the FQDN is used for the SIP header host
        // separately via resolve_via_host).
        let addr: SocketAddr = "0.0.0.0:5060".parse().unwrap();
        let result = resolve_via_addr(addr, &Transport::Udp, &HashMap::new(), Some("not-an-ip"));
        assert_eq!(result.port(), 5060);
        if crate::transport::detect_routable_local_ip(false).is_some() {
            assert!(
                !result.ip().is_loopback(),
                "FQDN should auto-detect source, got {result}"
            );
        }
    }

    #[test]
    fn resolve_via_addr_invalid_per_transport_falls_through() {
        let addr: SocketAddr = "0.0.0.0:5060".parse().unwrap();
        let mut addrs = HashMap::new();
        addrs.insert(Transport::Udp, "not-valid".to_string());
        // Should skip invalid per-transport and use global
        let result = resolve_via_addr(addr, &Transport::Udp, &addrs, Some("192.0.2.1"));
        assert_eq!(result, "192.0.2.1:5060".parse::<SocketAddr>().unwrap());
    }

    #[test]
    fn resolve_via_addr_preserves_port() {
        let addr: SocketAddr = "0.0.0.0:5080".parse().unwrap();
        let result = resolve_via_addr(addr, &Transport::Tcp, &HashMap::new(), Some("10.1.1.1"));
        assert_eq!(result.port(), 5080);
    }

    // --- resolve_via_host tests ---

    #[test]
    fn resolve_via_host_per_transport_wins() {
        let mut addrs = HashMap::new();
        addrs.insert(Transport::Udp, "203.0.113.1".to_string());
        let result = resolve_via_host(&Transport::Udp, &addrs, Some("sbc.example.org"), || {
            panic!("fallback must not run when an advertised address is present")
        });
        assert_eq!(result, "203.0.113.1");
    }

    #[test]
    fn resolve_via_host_preserves_global_fqdn() {
        // The whole point: an FQDN advertised_address is kept verbatim, not
        // collapsed to an IP the way resolve_via_addr must.
        let result = resolve_via_host(
            &Transport::Udp,
            &HashMap::new(),
            Some("sbc.example.org"),
            || panic!("fallback must not run when a global advertised address is present"),
        );
        assert_eq!(result, "sbc.example.org");
    }

    #[test]
    fn resolve_via_host_global_ip_literal() {
        let result = resolve_via_host(
            &Transport::Udp,
            &HashMap::new(),
            Some("198.51.100.5"),
            || "127.0.0.1".to_string(),
        );
        assert_eq!(result, "198.51.100.5");
    }

    #[test]
    fn resolve_via_host_brackets_ipv6() {
        let result = resolve_via_host(
            &Transport::Udp,
            &HashMap::new(),
            Some("2001:db8::1"),
            || "::1".to_string(),
        );
        assert_eq!(result, "[2001:db8::1]");
    }

    #[test]
    fn resolve_via_host_lazy_fallback_used_only_without_config() {
        let result = resolve_via_host(&Transport::Udp, &HashMap::new(), None, || {
            "192.0.2.7".to_string()
        });
        assert_eq!(result, "192.0.2.7");
    }

    /// End-to-end: a sender bound to 0.0.0.0 with an FQDN `advertised_address`
    /// emits that FQDN in the OPTIONS Via and From — never the loopback that
    /// the socket-source resolver falls back to.
    #[test]
    fn send_options_via_and_from_use_fqdn_advertised_address() {
        let (udp_tx, udp_rx) = flume::unbounded();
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
        let mut listen_addrs = HashMap::new();
        listen_addrs.insert(Transport::Udp, "0.0.0.0:5060".parse().unwrap());
        let sender = UacSender::new(
            router,
            "0.0.0.0:5060".parse().unwrap(),
            listen_addrs,
            HashMap::new(),
            Some("sbc.example.org".to_string()),
            None,
            crate::config::IdentityHeaders::default().shared(),
        );

        let _receiver = sender.send_options(
            "10.0.0.1:5060".parse().unwrap(),
            Transport::Udp,
            SipUri::new("10.0.0.1".to_string()),
        );

        let outbound = udp_rx.try_recv().unwrap();
        let raw = String::from_utf8_lossy(&outbound.data);
        assert!(
            raw.contains("SIP/2.0/UDP sbc.example.org:5060"),
            "Via must advertise the FQDN with the listen port: {raw}"
        );
        assert!(
            raw.contains("sip:siphon@sbc.example.org"),
            "From must advertise the FQDN: {raw}"
        );
        assert!(
            raw.contains("Contact: <sip:siphon@sbc.example.org:5060;transport=udp>"),
            "Contact must advertise the FQDN, not the loopback fallback: {raw}"
        );
        assert!(
            !raw.contains("127.0.0.1"),
            "must not leak loopback when an FQDN is advertised: {raw}"
        );
        assert!(
            raw.contains(&format!("Allow: {}", crate::sip::SUPPORTED_METHODS)),
            "OPTIONS keepalive must advertise siphon's supported methods: {raw}"
        );
        assert!(
            raw.contains("REFER") && raw.contains("NOTIFY"),
            "Allow must include REFER/NOTIFY so peers discover transfer support: {raw}"
        );
    }

    /// A listener advertising a port other than its bound one (a front that
    /// translates the port): the OPTIONS Via and Contact name the advertised
    /// port, while the socket-level `addr_for` keeps the bound one.
    #[test]
    fn send_options_uses_the_advertised_port_in_via_and_contact() {
        let (udp_tx, udp_rx) = flume::unbounded();
        let (stream_tx, _stream_rx) = flume::unbounded();
        let router = Arc::new(OutboundRouter {
            udp: udp_tx.into(),
            udp_by_local: std::collections::HashMap::new(),
            udp_dynamic: None,
            tcp: stream_tx.clone(),
            tls: stream_tx.clone(),
            ws: stream_tx.clone(),
            wss: stream_tx.clone(),
            sctp: Some(stream_tx),
            app: None,
        });
        let bound: SocketAddr = "192.0.2.1:15060".parse().unwrap();
        let sender = UacSender::new(
            router,
            bound,
            HashMap::from([(Transport::Udp, bound)]),
            HashMap::from([(Transport::Udp, "sip.example.com".to_string())]),
            None,
            None,
            crate::config::IdentityHeaders::default().shared(),
        )
        .with_advertised_ports(HashMap::from([(Transport::Udp, 5060)]));

        assert_eq!(sender.via_port_for(&Transport::Udp), 5060);
        assert_eq!(sender.addr_for(&Transport::Udp), bound);
        // A transport with no advertised port keeps its listen port.
        assert_eq!(sender.via_port_for(&Transport::Tcp), 15060);

        let _receiver = sender.send_options(
            "198.51.100.1:5060".parse().unwrap(),
            Transport::Udp,
            SipUri::new("198.51.100.1".to_string()),
        );
        let outbound = udp_rx.try_recv().unwrap();
        let raw = String::from_utf8_lossy(&outbound.data);
        assert!(
            raw.contains("Via: SIP/2.0/UDP sip.example.com:5060;"),
            "Via must name the advertised port: {raw}"
        );
        assert!(
            raw.contains("Contact: <sip:siphon@sip.example.com:5060;transport=udp>"),
            "Contact must name the advertised port: {raw}"
        );
        assert!(
            !raw.contains(":15060"),
            "the bound port must not leak: {raw}"
        );
    }
}
