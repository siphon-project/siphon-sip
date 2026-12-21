pub mod accept_backoff;
pub mod acl;
pub mod client_tls;
pub mod crlf_keepalive;
pub(crate) mod disconnect;
pub mod flow;
pub mod hold;
mod listener_identity;
pub use listener_identity::cached_routable_local_ip;
#[cfg(test)]
mod late_response_tests;
pub mod mtu;
pub mod mux;
pub mod outbound_tls;
pub mod pool;
mod pool_writer;
pub mod proxy_protocol;
pub mod rate_limit;
pub(crate) mod response_route;
#[cfg(feature = "sctp")]
pub mod sctp;
pub mod send_queue;
#[cfg(test)]
mod send_queue_tests;
pub mod stream;
pub mod tcp;
pub mod tls;
pub(crate) mod tls_client_auth;
pub mod tls_listener;
/// Transport layer — UDP, TCP, TLS, WebSocket, WSS, SCTP.
/// Each transport sends inbound SIP messages to the core via a channel
/// and receives outbound messages via a per-connection sender.
pub mod udp;
pub mod ue_sockets;
pub mod ue_streams;
pub mod ws;

/// Test-only helpers shared by this module's unit tests.
#[cfg(test)]
pub(crate) mod testutil {
    use std::net::SocketAddr;

    /// Generate a CA, a server leaf for 127.0.0.1 and a client leaf, returning
    /// their paths. Two leaves because mutual TLS needs both ends to present
    /// one, and a client certificate needs `clientAuth` where the server's needs
    /// `serverAuth` — webpki checks the EKU, so one cert cannot do both jobs.
    pub(crate) fn write_test_chain(
        directory: &std::path::Path,
    ) -> std::collections::HashMap<&'static str, std::path::PathBuf> {
        let path = |name: &str| directory.join(name);
        let run = |arguments: Vec<std::ffi::OsString>| {
            let status = std::process::Command::new("openssl")
                .args(&arguments)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .expect("openssl must be available to generate test certificates");
            assert!(status.success(), "openssl failed: {arguments:?}");
        };
        let arg = |value: &str| std::ffi::OsString::from(value);

        std::fs::write(
            path("server.ext"),
            "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n",
        )
        .expect("write server ext");
        std::fs::write(
            path("client.ext"),
            "extendedKeyUsage=clientAuth\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n",
        )
        .expect("write client ext");

        run(vec![
            arg("req"),
            arg("-x509"),
            arg("-newkey"),
            arg("rsa:2048"),
            arg("-nodes"),
            arg("-days"),
            arg("1"),
            arg("-subj"),
            arg("/CN=siphon-control-test-ca"),
            arg("-keyout"),
            path("ca.key").into_os_string(),
            arg("-out"),
            path("ca.crt").into_os_string(),
        ]);
        for (name, subject) in [("server", "/CN=siphon-control"), ("client", "/CN=ivr-app")] {
            run(vec![
                arg("req"),
                arg("-newkey"),
                arg("rsa:2048"),
                arg("-nodes"),
                arg("-subj"),
                arg(subject),
                arg("-keyout"),
                path(&format!("{name}.key")).into_os_string(),
                arg("-out"),
                path(&format!("{name}.csr")).into_os_string(),
            ]);
            run(vec![
                arg("x509"),
                arg("-req"),
                arg("-in"),
                path(&format!("{name}.csr")).into_os_string(),
                arg("-CA"),
                path("ca.crt").into_os_string(),
                arg("-CAkey"),
                path("ca.key").into_os_string(),
                arg("-CAcreateserial"),
                arg("-days"),
                arg("1"),
                arg("-extfile"),
                path(&format!("{name}.ext")).into_os_string(),
                arg("-out"),
                path(&format!("{name}.crt")).into_os_string(),
            ]);
        }

        let mut paths = std::collections::HashMap::new();
        paths.insert("ca", path("ca.crt"));
        paths.insert("server_cert", path("server.crt"));
        paths.insert("server_key", path("server.key"));
        paths.insert("client_cert", path("client.crt"));
        paths.insert("client_key", path("client.key"));
        paths
    }

    /// A TLS client trusting `ca`, optionally presenting a client certificate.
    pub(crate) fn tls_client_config(
        ca: &std::path::Path,
        client: Option<(&std::path::Path, &std::path::Path)>,
    ) -> tokio_rustls::rustls::ClientConfig {
        use tokio_rustls::rustls::pki_types::pem::PemObject;
        use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};

        let mut roots = tokio_rustls::rustls::RootCertStore::empty();
        for certificate in CertificateDer::pem_file_iter(ca).expect("read ca") {
            roots.add(certificate.expect("parse ca")).expect("add ca");
        }
        let builder = tokio_rustls::rustls::ClientConfig::builder_with_provider(
            crate::transport::tls::crypto_provider(),
        )
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_root_certificates(roots);

        match client {
            Some((certificate_path, key_path)) => {
                let certificates: Vec<_> = CertificateDer::pem_file_iter(certificate_path)
                    .expect("read client cert")
                    .collect::<Result<Vec<_>, _>>()
                    .expect("parse client cert");
                let key = PrivateKeyDer::from_pem_file(key_path).expect("parse client key");
                builder
                    .with_client_auth_cert(certificates, key)
                    .expect("client auth cert")
            }
            None => builder.with_no_client_auth(),
        }
    }

    pub(crate) fn temp_dir(name: &str) -> std::path::PathBuf {
        // Named for this process too: two test runs at once (another checkout
        // of the same tree) would otherwise write one key over the other's
        // certificate, and each fail on a pair that does not match.
        let directory =
            std::env::temp_dir().join(format!("siphon-tls-fixture-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("temp dir");
        directory
    }

    /// A loopback TCP port the kernel picked, kept bound by this process for
    /// the rest of its life so nothing else can take it.
    ///
    /// For a test that needs an address before anything listens on it: one
    /// that must refuse connects, or a peer that only starts listening partway
    /// through. A listener under test does not need this: every transport
    /// `listen` binds port 0 and returns the address it bound.
    ///
    /// The reservation is a socket bound to port 0 with `SO_REUSEADDR` and
    /// `SO_REUSEPORT`, and never listened on. The kernel does not auto-assign a
    /// port that is already bound, to a port-0 `bind` or to a `connect`, so no
    /// other socket lands on it by chance. A listener that later binds the
    /// same address with the same options, which Linux allows for the same
    /// user, is the one handed connections, since only listening sockets are,
    /// so the anchor never takes one. Until something listens, connects are
    /// refused.
    pub(crate) fn free_tcp_port() -> SocketAddr {
        static ANCHORS: std::sync::Mutex<Vec<socket2::Socket>> = std::sync::Mutex::new(Vec::new());

        let anchor = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)
            .expect("create the port anchor");
        anchor
            .set_reuse_address(true)
            .expect("SO_REUSEADDR on the port anchor");
        #[cfg(unix)]
        anchor
            .set_reuse_port(true)
            .expect("SO_REUSEPORT on the port anchor");
        anchor
            .bind(&SocketAddr::from(([127, 0, 0, 1], 0)).into())
            .expect("bind the port anchor");
        let address = anchor
            .local_addr()
            .expect("port anchor address")
            .as_socket()
            .expect("port anchor is an IP socket");

        ANCHORS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(anchor);
        address
    }

    /// The reservation has to coexist with the options the production listeners
    /// bind with, or every test using it fails on its own anchor.
    #[tokio::test]
    async fn a_reserved_tcp_port_refuses_connects_until_a_listener_binds_it() {
        let address = free_tcp_port();

        assert!(
            tokio::net::TcpStream::connect(address).await.is_err(),
            "nothing listens on a freshly reserved port"
        );

        let listener = crate::transport::stream::bind_tcp_listener(address, None)
            .expect("a production listener binds the reserved port");
        let (connected, accepted) =
            tokio::join!(tokio::net::TcpStream::connect(address), listener.accept());
        connected.expect("connect to the listener on the reserved port");
        accepted.expect("the listener, not the anchor, takes the connection");
    }
}

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use dashmap::DashMap;
use socket2::SockRef;
use tracing::warn;

pub use crate::config::AdvertisedAddress;

/// Global monotonic counter for assigning connection-oriented connection IDs.
/// Shared across TCP and TLS listeners so IDs are globally unique.
static NEXT_CONNECTION_ID: AtomicU64 = AtomicU64::new(1);

pub fn next_connection_id() -> ConnectionId {
    ConnectionId(NEXT_CONNECTION_ID.fetch_add(1, Ordering::Relaxed))
}

/// Best-effort detection of the host's primary routable local IP for the given
/// address family.
///
/// Uses a UDP "route lookup": bind a wildcard socket, `connect()` it to a
/// documentation-range reference address, and read back the source IP the
/// kernel selected. `connect()` on a UDP socket performs no network I/O — it
/// only sets the default peer and triggers the routing-table lookup — so no
/// packets are sent and the reference address need not be reachable. Returns
/// `None` on a host with no matching route (e.g. loopback-only), so callers can
/// fall back.
///
/// This is what lets an instance bound to `0.0.0.0` / `[::]` with no
/// `advertised_address` emit a routable Via/Contact instead of a loopback
/// placeholder.
pub fn detect_routable_local_ip(ipv6: bool) -> Option<IpAddr> {
    // RFC 5737 TEST-NET-1 / RFC 3849 documentation prefix — never real peers.
    let (bind, reference) = if ipv6 {
        ("[::]:0", "[2001:db8::1]:9")
    } else {
        ("0.0.0.0:0", "192.0.2.1:9")
    };
    let socket = std::net::UdpSocket::bind(bind).ok()?;
    socket.connect(reference).ok()?;
    let ip = socket.local_addr().ok()?.ip();
    if ip.is_unspecified() || ip.is_loopback() {
        None
    } else {
        Some(ip)
    }
}

/// Default idle timeout for connection-oriented transports (TCP/TLS/WS/WSS).
/// Connections with no activity for this duration are closed to prevent
/// zombie connections from accumulating (especially behind NAT).
pub const CONNECTION_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Bound on a single write to a connection-oriented peer (TCP/TLS/WS/WSS/SCTP).
///
/// A peer that stops reading — alive, still ACKing, simply not draining, so its
/// receive window closes — makes a write block for as long as it likes.
/// `SO_KEEPALIVE` does not rescue it: probes are suppressed while there is
/// unacknowledged data or the socket sits in the persist state, which is exactly
/// this case, so the kernel probes a zero window indefinitely.
///
/// Unbounded, that pins the writer task, the connection and its
/// `connection_map` entry for the life of the process, and on the outbound pool
/// it also fills the bounded channel in front of the writer until every
/// producer parks on a channel that `is_closed()` still reports as healthy —
/// full is not closed. Breaking out on expiry closes the channel and lets the
/// normal cleanup path run.
///
/// 5 s is orders of magnitude past any legitimate write: a healthy `write_all`
/// is a memcpy into the socket buffer, not a round trip.
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Apply the DSCP mark to a socket, selecting the knob by address family.
///
/// `tos` is the full 8-bit TOS byte (DSCP << 2).  Use [`crate::config::dscp_to_tos`]
/// to convert from a 6-bit DSCP value.
///
/// v4 socket → `IP_TOS` (IPPROTO_IP).  v6 socket → `IPV6_TCLASS` (IPPROTO_IPV6)
/// for native IPv6 packets **and** `IP_TOS` too: a dual-stack `[::]` socket also
/// emits v4-mapped IPv4 packets whose DSCP rides `IP_TOS`, so setting only
/// `IPV6_TCLASS` would leave those unmarked.  `IP_TOS` alone (the pre-dual-stack
/// behaviour) is silently ineffective for native IPv6, which is the gap this
/// closes.  socket2 0.6 gates `set_tclass_v6` behind its `all` feature (not
/// enabled), so the v6 path goes straight to `libc::setsockopt` — the same
/// raw-setsockopt pattern used in [`crate::firewall`].
///
/// Best-effort: a marking failure logs and is ignored, never taking the
/// listener/connection down (DSCP is advisory; the kernel may reject some values
/// without `CAP_NET_ADMIN`).
pub fn apply_tos(sock_ref: &SockRef<'_>, tos: u32) {
    let is_ipv6 = sock_ref
        .local_addr()
        .map(|addr| addr.is_ipv6())
        .unwrap_or(false);
    if is_ipv6 {
        set_tclass_v6(sock_ref, tos);
        // Also mark v4-mapped egress on a dual-stack socket.  Best-effort: on a
        // pure-v6 socket this may be a no-op / ENOPROTOOPT, which is harmless.
        let _ = sock_ref.set_tos_v4(tos);
    } else if let Err(error) = sock_ref.set_tos_v4(tos) {
        warn!(tos, "failed to set IP_TOS (DSCP): {error}");
    }
}

/// Set `IPV6_TCLASS` on a v6 socket via a raw `setsockopt`.  Best-effort.
fn set_tclass_v6(sock_ref: &SockRef<'_>, tos: u32) {
    use std::os::fd::AsRawFd;
    let tclass = tos as libc::c_int;
    // SAFETY: `sock_ref` owns a valid open socket fd for the duration of the
    // call, and we pass a correctly-sized `c_int` option value + length.
    let ret = unsafe {
        libc::setsockopt(
            sock_ref.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_TCLASS,
            &tclass as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if ret != 0 {
        warn!(
            tos,
            "failed to set IPV6_TCLASS (DSCP): {}",
            std::io::Error::last_os_error()
        );
    }
}

/// Apply TCP_NODELAY, SO_KEEPALIVE, and optional TOS to an accepted TCP socket.
/// Called after `TcpListener::accept()` for TCP, TLS, WS, and WSS connections.
pub fn configure_tcp_socket(socket: &tokio::net::TcpStream, tos: Option<u32>) {
    let sock_ref = SockRef::from(socket);

    // Disable Nagle — SIP is request-response, every message should go immediately.
    if let Err(error) = sock_ref.set_tcp_nodelay(true) {
        warn!("failed to set TCP_NODELAY: {}", error);
    }

    // Enable SO_KEEPALIVE to detect dead connections behind NAT/firewalls.
    if let Err(error) = sock_ref.set_keepalive(true) {
        warn!("failed to set SO_KEEPALIVE: {}", error);
    }

    // Tune keepalive intervals: probe after 60s idle, every 10s, 3 retries.
    // Total detection time: 60 + 10*3 = 90 seconds.
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
    {
        if let Err(error) = sock_ref.set_tcp_keepalive(
            &socket2::TcpKeepalive::new()
                .with_time(Duration::from_secs(60))
                .with_interval(Duration::from_secs(10))
                .with_retries(3),
        ) {
            warn!("failed to set TCP keepalive params: {}", error);
        }
    }

    // Bound how long the kernel will keep trying to deliver data the peer is not
    // acknowledging, or keep probing a receive window the peer has closed.
    //
    // Keepalive above does NOT cover this: probes are suppressed while there is
    // unacknowledged data in flight or the socket is in the persist state, which
    // is exactly what a peer that stops reading produces.  Without
    // `TCP_USER_TIMEOUT` such a socket stays "established" indefinitely (Linux
    // will probe a zero window forever), so the connection never errors and
    // nothing above the socket ever learns the peer is gone.
    //
    // Matched to the keepalive budget already set here (60 s idle + 10 s × 3) so
    // both mechanisms give up at the same point rather than one silently
    // overriding the other.
    #[cfg(target_os = "linux")]
    {
        if let Err(error) = sock_ref.set_tcp_user_timeout(Some(Duration::from_secs(90))) {
            warn!("failed to set TCP_USER_TIMEOUT: {}", error);
        }
    }

    // DSCP / DiffServ marking (RFC 4594) on accepted connections (belt-and-suspenders:
    // Linux inherits TOS from the listener, but we set it explicitly for safety).
    if let Some(tos) = tos {
        apply_tos(&sock_ref, tos);
    }
}

/// Uniquely identifies a transport connection.
/// For UDP: hashed from (local_addr, remote_addr).
/// For TCP/TLS: monotonic counter assigned at accept().
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ConnectionId(pub u64);

/// An inbound SIP datagram or stream segment, including routing metadata.
#[derive(Debug, Clone)]
pub struct InboundMessage {
    pub connection_id: ConnectionId,
    /// The hop siphon accepted. Decides which connection map and pool the bytes
    /// belong to, which token goes in Via / Contact / Record-Route, and which
    /// key the advertised address is looked up under.
    pub transport: Transport,
    /// What the *client* spoke, when a front said so and it differs from the hop.
    ///
    /// Set only from a verified v2 `PP2_TYPE_SSL` TLV on a `proxy_protocol`
    /// listener. A re-encrypting front terminates the phone's TLS and opens its
    /// own plaintext connection, so `transport` is TCP while the client used
    /// TLS — this is the only place that fact exists.
    ///
    /// Deliberately parallel to `transport` rather than replacing it: the two
    /// are different facts, and overwriting the hop would route a reply for a
    /// plaintext socket over a TLS map. `None` means nothing contradicts the
    /// hop, so the client's transport is the hop's.
    pub client_transport: Option<Transport>,
    pub local_addr: SocketAddr,
    pub remote_addr: SocketAddr,
    pub data: Bytes,
}

impl InboundMessage {
    /// The transport to describe this message's *sender* by: what the client
    /// spoke when a front declared it, else the hop it arrived on.
    ///
    /// For descriptive consumers only — records and displays. Anything that has
    /// to reach the peer again must use [`transport`](Self::transport), which
    /// names the socket the reply goes back over.
    pub fn client_or_hop_transport(&self) -> Transport {
        self.client_transport.unwrap_or(self.transport)
    }
}

/// Transport protocol variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Transport {
    Udp,
    Tcp,
    Tls,
    WebSocket,
    WebSocketSecure,
    Sctp,
    /// In-process: an app client's session, signalled over HTTPS and a WebRTC
    /// data channel and carried to siphon as SIP inside the process (see
    /// [`crate::app_client`]). Never a socket, and never addressed toward a
    /// SIP peer: a message for it reaches an existing session or nobody.
    App,
}

impl Transport {
    /// Stable, allocation-free name — the `transport` label value on
    /// `siphon_connections_active` and the text [`Display`](std::fmt::Display)
    /// renders. Changing one of these renames a Prometheus series, so they are
    /// deliberately defined once, here.
    pub const fn label(self) -> &'static str {
        match self {
            Transport::Udp => "UDP",
            Transport::Tcp => "TCP",
            Transport::Tls => "TLS",
            Transport::WebSocket => "WS",
            Transport::WebSocketSecure => "WSS",
            Transport::Sctp => "SCTP",
            Transport::App => "APP",
        }
    }
}

impl std::fmt::Display for Transport {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.label())
    }
}

/// Holds `siphon_connections_active{transport}` up by one for its lifetime.
///
/// A guard rather than a matched `inc()`/`dec()` pair because this is a gauge
/// that can only ever drift *upward*: a connection task can leave through a
/// cancellation as well as its normal exit, and a single missed decrement would
/// climb for the life of the process with nothing to correct it. `Drop` runs on
/// both paths.
///
/// UDP never takes one of these — it is connectionless, so the series is absent
/// rather than pinned at zero.
pub struct ConnectionGauge {
    transport: Transport,
}

impl ConnectionGauge {
    /// Register a live inbound connection. Returns `None` before metrics are
    /// initialised, in which case nothing is counted and nothing is released.
    pub fn register(transport: Transport) -> Option<Self> {
        let metrics = crate::metrics::try_metrics()?;
        metrics
            .connections_active
            .with_label_values(&[transport.label()])
            .inc();
        Some(Self { transport })
    }
}

impl Drop for ConnectionGauge {
    fn drop(&mut self) {
        if let Some(metrics) = crate::metrics::try_metrics() {
            metrics
                .connections_active
                .with_label_values(&[self.transport.label()])
                .dec();
        }
    }
}

impl Transport {
    /// The lowercase SIP transport scheme token — the inverse of
    /// [`from_scheme`](Self::from_scheme).
    ///
    /// Lowercase on purpose: this is what goes into persisted registrar
    /// bindings, and an older reader must still recognise what a newer writer
    /// stored. `Display` is the uppercase form used in `Via` and in logs.
    pub fn as_scheme(self) -> &'static str {
        match self {
            Transport::Udp => "udp",
            Transport::Tcp => "tcp",
            Transport::Tls => "tls",
            Transport::WebSocket => "ws",
            Transport::WebSocketSecure => "wss",
            Transport::Sctp => "sctp",
            Transport::App => "app",
        }
    }

    /// Whether losing the connection is itself a signal that the flow is gone
    /// (RFC 5626 §4.2.2) — true for the connection-oriented transports a UE
    /// registers over.
    ///
    /// `Sctp` is excluded deliberately: siphon has no SCTP registrar flow to
    /// tear down, so claiming its close as a flow failure would invent a
    /// teardown path that nothing drives.
    pub fn is_stream(self) -> bool {
        matches!(
            self,
            Transport::Tcp
                | Transport::Tls
                | Transport::WebSocket
                | Transport::WebSocketSecure
                | Transport::App
        )
    }

    /// Parse a SIP transport scheme token (`"udp"`, `"tcp"`, `"tls"`, `"ws"`,
    /// `"wss"`, `"sctp"`, case-insensitive) into a [`Transport`].  Returns
    /// `None` for an unrecognized scheme.
    pub fn from_scheme(scheme: &str) -> Option<Transport> {
        match scheme.to_ascii_lowercase().as_str() {
            "udp" => Some(Transport::Udp),
            "tcp" => Some(Transport::Tcp),
            "tls" => Some(Transport::Tls),
            "ws" => Some(Transport::WebSocket),
            "wss" => Some(Transport::WebSocketSecure),
            "sctp" => Some(Transport::Sctp),
            _ => None,
        }
    }

    /// The secure sibling of this transport.
    ///
    /// A v2 `PP2_TYPE_SSL` TLV reports that the client used TLS, not *which*
    /// transport it used, so the client's transport is the secure form of the
    /// hop the front then opened: a WebSocket hop means the client spoke WSS,
    /// anything else means TLS. The already-secure forms map to themselves, so
    /// a front that re-encrypts onto TLS and still sends the TLV agrees with
    /// the hop instead of contradicting it.
    ///
    /// `Sctp` maps to itself: this enum has no SCTP-over-TLS variant, and the
    /// PROXY protocol is only read on the TCP-based listeners anyway.
    pub const fn secure_form(self) -> Transport {
        match self {
            Transport::WebSocket | Transport::WebSocketSecure => Transport::WebSocketSecure,
            Transport::Udp | Transport::Tcp | Transport::Tls => Transport::Tls,
            Transport::Sctp => Transport::Sctp,
            Transport::App => Transport::App,
        }
    }

    /// Whether this transport protects the traffic it carries.
    ///
    /// An app session is: its signalling crosses HTTPS and a DTLS data channel
    /// (an app-client listener with no `tls` must sit behind a TLS front).
    pub const fn is_secure(self) -> bool {
        matches!(
            self,
            Transport::Tls | Transport::WebSocketSecure | Transport::App
        )
    }
}

/// A script-requested egress socket ("force send socket") — the operator
/// equivalent of Kamailio's `force_send_socket()` / OpenSIPS' `$fs`.  Selects
/// which of siphon's *own* configured listeners a relayed / dialed request
/// leaves from, on a multi-homed host.  Resolved from a `send_socket=` string
/// (e.g. `"udp:10.0.0.1:5060"`) against the [`ListenerRegistry`], so it always
/// names a real listener and carries that listener's advertised address for
/// the outgoing Via (so responses come back to the same socket).
///
/// Source-socket selection is transport-specific:
/// - **UDP** pins the exact `(ip, port)` listener socket as the egress
///   ([`OutboundMessage::source_local_addr`] → `udp_by_local`).
/// - **TCP/TLS** bind the egress socket's *source IP* (interface); the source
///   port stays ephemeral, because binding the listen port for an outbound
///   connection collides on the 4-tuple in `TIME_WAIT` (`EADDRNOTAVAIL`).
#[derive(Debug, Clone)]
pub struct SendSocket {
    /// The transport of the selected listener.
    pub transport: Transport,
    /// The listener's bound socket address.
    pub addr: SocketAddr,
    /// The listener's advertised host and optional port (from
    /// `listen: { advertise: ... }`), used as the outgoing Via sent-by when set.
    pub advertise: Option<AdvertisedAddress>,
}

impl SendSocket {
    /// The Via sent-by `(host, port)` this egress socket should advertise.
    /// Prefers the configured advertised host (external reachability behind
    /// NAT / a load balancer); falls back to the bound IP literal.  The port
    /// is the advertised one when configured (a front that translates the
    /// port forwards the response to this socket), else the bound port.
    pub fn via_sent_by(&self) -> (String, u16) {
        let host = self
            .advertise
            .as_ref()
            .map(|advertise| advertise.host.clone())
            .unwrap_or_else(|| self.addr.ip().to_string());
        (host, self.advertised_port())
    }

    /// The port peers are told to use for this listener: the advertised port
    /// when one is configured, else the bound port.
    pub fn advertised_port(&self) -> u16 {
        self.advertise
            .as_ref()
            .and_then(|advertise| advertise.port)
            .unwrap_or(self.addr.port())
    }
}

/// Parse a `send_socket=` spec string of the form `"<scheme>:<ip>:<port>"`
/// (e.g. `"udp:10.0.0.1:5060"`, `"tls:[2001:db8::1]:5061"`) into its
/// `(transport, addr)` parts.  Validates *format only* — existence as a real
/// listener is checked separately against the [`ListenerRegistry`].
///
/// Returns a human-readable error string suitable for surfacing to a script
/// author as a `ValueError`.
pub fn parse_send_socket(spec: &str) -> Result<(Transport, SocketAddr), String> {
    let (scheme, addr_part) = spec.split_once(':').ok_or_else(|| {
        format!("send_socket '{spec}' must be '<transport>:<ip>:<port>' (e.g. 'udp:10.0.0.1:5060')")
    })?;
    let transport = Transport::from_scheme(scheme).ok_or_else(|| {
        format!("send_socket '{spec}': unknown transport '{scheme}' (use udp/tcp/tls/ws/wss/sctp)")
    })?;
    let addr: SocketAddr = addr_part
        .parse()
        .map_err(|error| format!("send_socket '{spec}': invalid '<ip>:<port>' address: {error}"))?;
    Ok((transport, addr))
}

/// Registry of every configured listener (`transport` + bound address +
/// advertised host), built once at startup.  Backs `send_socket=` resolution:
/// a script may only egress from a socket siphon is actually listening on, and
/// the advertised host it should put in the outgoing Via comes from here too.
///
/// This is distinct from [`OutboundRouter::udp_by_local`] (which holds only the
/// per-listener UDP *channels*) and from the per-transport `listen_addrs` map
/// (which keeps only the first listener of each transport): multi-homed
/// `send_socket` needs the *full* set across every transport.
#[derive(Debug, Default, Clone)]
pub struct ListenerRegistry {
    entries: Arc<std::collections::HashMap<(Transport, SocketAddr), Option<AdvertisedAddress>>>,
    /// Transports with more than one listener. Only on those can two messages
    /// of one transport leave from listeners with different identities, so only
    /// there does a send look up which listener its connection belongs to.
    shared_transports: Arc<std::collections::HashSet<Transport>>,
    /// The global `advertised_address`: the host a listener with no `advertise`
    /// of its own falls back to (see [`identity`](Self::identity)).
    global_advertised: Option<Arc<str>>,
    /// UDP sockets opened at run time for per-UE outbound registrations. Each
    /// is its own identity: its concrete address, never the global
    /// `advertised_address` (see [`identity`](Self::identity)).
    dynamic_udp: Option<Arc<ue_sockets::UeSockets>>,
}

impl ListenerRegistry {
    /// Build from `(transport, bound_addr, advertise)` triples.
    pub fn from_entries(
        entries: impl IntoIterator<Item = (Transport, SocketAddr, Option<AdvertisedAddress>)>,
    ) -> Self {
        let map: std::collections::HashMap<_, _> = entries
            .into_iter()
            .map(|(transport, addr, advertise)| ((transport, addr), advertise))
            .collect();
        let mut seen = std::collections::HashSet::new();
        let shared_transports = map
            .keys()
            .filter(|(transport, _)| !seen.insert(*transport))
            .map(|(transport, _)| *transport)
            .collect();
        Self {
            entries: Arc::new(map),
            shared_transports: Arc::new(shared_transports),
            global_advertised: None,
            dynamic_udp: None,
        }
    }

    /// Overlay the run-time per-UE UDP sockets, which are not in the
    /// configured set but are listeners all the same.
    pub fn with_dynamic_udp(mut self, dynamic_udp: Option<Arc<ue_sockets::UeSockets>>) -> Self {
        self.dynamic_udp = dynamic_udp;
        self
    }

    /// The run-time per-UE UDP sockets, when any can be opened.
    pub fn dynamic_udp(&self) -> Option<&Arc<ue_sockets::UeSockets>> {
        self.dynamic_udp.as_ref()
    }

    /// Whether `(transport, local)` is a run-time per-UE UDP socket or TCP
    /// listener rather than a configured listener.
    pub(crate) fn is_dynamic(&self, transport: Transport, local: SocketAddr) -> bool {
        !self.entries.contains_key(&(transport, local))
            && self
                .dynamic_udp
                .as_ref()
                .is_some_and(|dynamic| match transport {
                    Transport::Udp => dynamic.contains(&local),
                    Transport::Tcp => dynamic.contains_tcp(&local),
                    _ => false,
                })
    }

    /// Set the global `advertised_address`, the fallback host of a listener
    /// that has no `advertise` of its own.
    pub fn with_global_advertised(mut self, global_advertised: Option<&str>) -> Self {
        self.global_advertised = global_advertised.map(Arc::from);
        self
    }

    /// Whether `transport` has more than one listener.
    pub fn is_shared(&self, transport: Transport) -> bool {
        self.shared_transports.contains(&transport)
    }

    /// Resolve a parsed `(transport, addr)` to a [`SendSocket`] iff a listener
    /// with exactly that transport+address is configured.  Returns `None` for
    /// an address siphon is not listening on (the caller should then warn and
    /// fall back to default routing rather than drop the request).
    pub fn resolve(&self, transport: Transport, addr: SocketAddr) -> Option<SendSocket> {
        self.entries
            .get(&(transport, addr))
            .map(|advertise| SendSocket {
                transport,
                addr,
                advertise: advertise.clone(),
            })
    }

    /// The port configured in the `advertise` of the listener bound at exactly
    /// `(transport, addr)`, when it names one. `None` for a host-only
    /// `advertise`, no `advertise`, or an address that is not a listener: the
    /// caller then advertises the bound port, as before ports could be set.
    pub fn advertised_port(&self, transport: Transport, addr: SocketAddr) -> Option<u16> {
        self.entries
            .get(&(transport, addr))
            .and_then(|advertise| advertise.as_ref())
            .and_then(|advertise| advertise.port)
    }

    /// Resolve the listener of `transport` matching the given address family
    /// (`ipv6 == true` selects an IPv6 listener), for family-aware local
    /// identity on a dual-stack host.  When several listeners of that
    /// transport+family exist (e.g. a P-CSCF's 5060/5064/5066), the lowest
    /// bound address wins deterministically — the backing HashMap's iteration
    /// order is otherwise unstable.  Returns `None` when no listener of that
    /// family is configured for the transport.
    pub fn resolve_family(&self, transport: Transport, ipv6: bool) -> Option<SendSocket> {
        self.entries
            .iter()
            .filter(|((t, addr), _)| *t == transport && addr.is_ipv6() == ipv6)
            .min_by_key(|((_, addr), _)| *addr)
            .map(|((transport, addr), advertise)| SendSocket {
                transport: *transport,
                addr: *addr,
                advertise: advertise.clone(),
            })
    }

    /// Whether `destination` points back at one of our own listeners, for loop
    /// detection across every listener on a multi-homed / dual-stack host (not
    /// just the first-per-transport `listen_addrs` view).  A destination on a
    /// listener's port matches when its IP equals that listener's IP or is a
    /// loopback address (a peer may address us by loopback).
    pub fn matches_local(&self, destination: &SocketAddr) -> bool {
        let ip = destination.ip();
        let port = destination.port();
        self.entries
            .keys()
            .any(|(_, addr)| port == addr.port() && (ip == addr.ip() || ip.is_loopback()))
            || self
                .dynamic_udp
                .as_ref()
                .is_some_and(|dynamic| dynamic.contains_any(destination))
    }

    /// Every registered listener as `(transport, bound_addr, advertise)`.
    ///
    /// The authoritative view of what siphon is reachable at — unlike the
    /// first-per-transport `listen_addrs` / `advertised_addrs` maps the
    /// dispatcher also keeps.  Used to build the Route self-identity
    /// (RFC 3261 §16.4), which has to cover every host we can stamp.
    pub fn entries(&self) -> Vec<(Transport, SocketAddr, Option<AdvertisedAddress>)> {
        self.entries
            .iter()
            .map(|((transport, addr), advertise)| (*transport, *addr, advertise.clone()))
            .collect()
    }

    /// Number of registered listeners (diagnostics / tests).
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no listeners are registered (test fixtures).
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Why [`OutboundRouter::send_guarded`] did not take a message, with the
/// message.
#[derive(Debug)]
pub(crate) enum OutboundError {
    /// Nothing reads the transport's channel any more (or nothing serves the
    /// transport at all): the message cannot be sent by anyone.
    Closed(OutboundMessage),
    /// Refused at egress by policy, the channel being fine: a request that
    /// would reach a UE's protected port in clear because its security
    /// association pair is gone (3GPP TS 33.203 clause 7.1). A transport
    /// error for the transaction that sent it (RFC 3261 §17.1.4), logged and
    /// counted where it was refused.
    Refused(OutboundMessage),
}

impl OutboundError {
    /// The message that was not sent.
    pub(crate) fn into_message(self) -> OutboundMessage {
        match self {
            Self::Closed(message) | Self::Refused(message) => message,
        }
    }

    /// Whether egress policy refused the message ([`Self::Refused`]).
    pub(crate) fn is_refused(&self) -> bool {
        matches!(self, Self::Refused(_))
    }
}

impl std::fmt::Display for OutboundError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Closed(_) => formatter.write_str("sending on a closed channel"),
            Self::Refused(_) => formatter.write_str(
                "refused at egress: a request in clear to a UE protected port whose \
                 security association pair is gone (TS 33.203 clause 7.1)",
            ),
        }
    }
}

impl std::error::Error for OutboundError {}

/// A message to be sent outbound on a specific connection.
#[derive(Debug)]
pub struct OutboundMessage {
    pub connection_id: ConnectionId,
    pub transport: Transport,
    pub destination: SocketAddr,
    pub data: Bytes,
    /// Local socket the message must egress from.  When `Some(addr)`,
    /// the [`OutboundRouter`] forwards to the UDP listener bound to
    /// `addr`.  Required for IPsec-protected replies (3GPP TS 33.203
    /// §7.4: a response must leave on the same SA's local endpoint
    /// that the request arrived on, otherwise the kernel egress XFRM
    /// policy won't match).  When `None`, the message goes to the
    /// default UDP channel (typically the first listener configured).
    pub source_local_addr: Option<SocketAddr>,
    /// SNI / certificate hostname for an outbound TLS handshake. Only
    /// meaningful when this message must open a *new* outbound TLS connection
    /// via the connection pool (`Transport::Tls`, no reusable connection).
    /// `Some(host)` presents the resolved hostname (RFC 6066 SNI is emitted so
    /// a hostname-vhost peer can route the handshake); `None` falls back to the
    /// destination IP literal (no SNI). Ignored for non-TLS transports and for
    /// TLS connection *reuse* (no handshake occurs).
    pub server_name: Option<String>,
    /// Whether a new outbound TLS connection this message opens verifies the
    /// server: `Some(true)` / `Some(false)` is the destination's own setting
    /// (a gateway's `verify_server`), `None` follows `tls.verify_server`.
    /// Ignored like `server_name` when no handshake happens.
    pub verify_server: Option<bool>,
    /// Further messages that MUST leave after `data`, to the same destination,
    /// without anything interleaving between them.
    ///
    /// Two `OutboundMessage`s enqueued back to back for one destination already
    /// leave in that order on UDP: [`udp::UdpOutbound`] routes a destination to
    /// one worker. What that does not rule out is a message from another thread,
    /// to the same destination, landing between the two. Anything that must be
    /// adjacent as well as ordered — RFC 3515 §2.4.4's `202 Accepted` before the
    /// first `message/sipfrag` NOTIFY, where the 202 is what tells the referrer
    /// the implicit subscription exists — travels as one unit instead.
    ///
    /// `None` on effectively every message, and empty then costs no allocation.
    /// Stream transports preserve order anyway (one distributor task per
    /// listener), but honour this for free by writing the frames into the same
    /// per-connection channel in order.
    pub followups: Option<Vec<Bytes>>,
    /// Whether this is a message a proxy passes on as it received it (a
    /// relayed request or response), not one siphon builds. The lawful
    /// intercept tap skips it: what was received is already recorded as it
    /// arrived, and the relayed copy would be the same message twice.
    ///
    /// `false` for everything siphon generates. Defaulting to `false` makes a
    /// relay site that forgets to set it show up as a duplicate record, not a
    /// missing one.
    pub relayed: bool,
}

impl OutboundMessage {
    /// The frames to write, in the order they must leave: `data`, then any
    /// [`followups`](Self::followups).
    pub fn frames(&self) -> impl Iterator<Item = &Bytes> {
        std::iter::once(&self.data).chain(self.followups.iter().flat_map(|extra| extra.iter()))
    }

    /// Owned form of [`frames`](Self::frames), for senders that move each frame
    /// into a per-connection channel.
    pub fn into_frames(self) -> Vec<Bytes> {
        let mut frames = Vec::with_capacity(1 + self.followups.as_ref().map_or(0, |e| e.len()));
        frames.push(self.data);
        if let Some(extra) = self.followups {
            frames.extend(extra);
        }
        frames
    }
}

/// Routes outbound messages to the correct transport channel.
///
/// UDP traffic supports per-listener routing: when a message carries
/// `source_local_addr = Some(addr)` and a listener is bound to that
/// address (registered via `udp_by_local`), the message is delivered
/// to that listener's private channel.  Otherwise it falls back to
/// the default UDP channel.
pub struct OutboundRouter {
    /// Default UDP channels — used for messages without a specific
    /// `source_local_addr` and for any address not in `udp_by_local`.
    pub udp: udp::UdpOutbound,
    /// Per-listener UDP channels keyed by local socket address.
    /// Populated at server startup; empty in test fixtures.
    pub udp_by_local: std::collections::HashMap<SocketAddr, udp::UdpOutbound>,
    /// Sockets opened at run time for outbound registrations that each send
    /// from an address of their own (see [`ue_sockets`]). Consulted only for a
    /// pinned UDP send the static map did not serve; `None` (every deployment
    /// without per-UE addresses) leaves the send path exactly as it was.
    pub udp_dynamic: Option<Arc<ue_sockets::UeSockets>>,
    pub tcp: flume::Sender<OutboundMessage>,
    pub tls: flume::Sender<OutboundMessage>,
    pub ws: flume::Sender<OutboundMessage>,
    pub wss: flume::Sender<OutboundMessage>,
    /// SCTP egress channel, present only when something serves it.
    ///
    /// `None` is the normal state: the SCTP transport writes to associations it
    /// *accepted*, so its listener loop is the only consumer there is, and a
    /// deployment with no `listen.sctp` (or a binary built without the `sctp`
    /// feature) has nobody reading this channel at all. The option is what makes
    /// that visible — handing out a sender regardless meant every
    /// [`Transport::Sctp`] send landed in an unbounded queue that nothing ever
    /// drained: the message never reached the wire, nothing was logged, and the
    /// queue grew for the life of the process. `send` now refuses instead, and
    /// says which destination it refused.
    pub sctp: Option<flume::Sender<OutboundMessage>>,
    /// The in-process app-client lane ([`Transport::App`]), present only when
    /// an `app_clients:` listener runs and reads it. `None` refuses an app send
    /// for the same reason as `sctp`: nothing would ever drain the queue.
    pub app: Option<flume::Sender<OutboundMessage>>,
}

impl OutboundRouter {
    // flume's `SendError<T>` hands the un-sent message back to the caller by
    // design, so the Err variant is as large as `OutboundMessage` itself — the
    // type is fixed by flume's channel contract and can't be boxed without
    // rewrapping every caller. Allow the size lint here.
    #[allow(clippy::result_large_err)]
    pub fn send(&self, message: OutboundMessage) -> Result<(), flume::SendError<OutboundMessage>> {
        self.send_guarded(message, crate::ipsec::restore::egress_guard())
            .map_err(|error| flume::SendError(error.into_message()))
    }

    /// [`send`](Self::send), with `ipsec` as the manager whose barred UE
    /// endpoints are checked first: a request that would reach a UE's protected
    /// port in clear, because its security associations died with a previous
    /// process, is refused here, the one point everything siphon emits passes
    /// through ([`crate::ipsec::restore`]).
    #[allow(clippy::result_large_err)]
    pub(crate) fn send_guarded(
        &self,
        message: OutboundMessage,
        ipsec: Option<&crate::ipsec::IpsecManager>,
    ) -> Result<(), OutboundError> {
        // A P-CSCF's TCP request to a UE leaves on the connection the P-CSCF
        // opens to the UE's protected server port, not on the UE's own (TS
        // 24.229 clause 5.2.2.2 1A b). Done here, before the counters and the
        // capture, because every producer (relays over a captured flow,
        // in-dialog requests on a leg, the UAC's NOTIFY and liveness OPTIONS)
        // reaches the wire through this call.
        let message = if message.transport == Transport::Tcp {
            crate::ipsec::runtime::pcscf_tcp_egress(message)
        } else {
            message
        };
        if ipsec.is_some_and(|manager| manager.refuses_unprotected_send(&message)) {
            return Err(OutboundError::Refused(message));
        }
        // Held while a pending pair of the UE is taken into use, and sent by
        // the switch once it is over ([`crate::ipsec::switch`]).
        let Some(message) = crate::ipsec::switch::hold_or_pass(message) else {
            return Ok(());
        };
        self.deliver(message)
            .map_err(|flume::SendError(message)| OutboundError::Closed(message))
    }

    /// Put `message` on its transport's channel, past the IPsec checks of
    /// [`send_guarded`](Self::send_guarded): a message it held is sent through
    /// here once the switch it waited for is over.
    #[allow(clippy::result_large_err)]
    pub(crate) fn deliver(
        &self,
        message: OutboundMessage,
    ) -> Result<(), flume::SendError<OutboundMessage>> {
        // The `direction="out"` half of siphon_requests_total / siphon_responses_total.
        //
        // Counted here rather than at the typed reply helpers because this is the
        // only point *everything* siphon emits passes through: relayed proxy
        // requests are serialized well before `send_message_from`, and UAC
        // keepalives and outbound REGISTERs never enter the dispatcher's send
        // path at all. Counting upstream of those missed exactly the traffic a
        // proxy carries.
        //
        // Cost is a start-line byte comparison per frame — no parse, no
        // allocation. Deliberately kept lighter than the `udp_by_local` lookup
        // below, which the comment there measures at 15–20% CPU when it was
        // unconditional.
        if let Some(metrics) = crate::metrics::try_metrics() {
            for frame in message.frames() {
                metrics.record_frame(frame, crate::metrics::Direction::Out);
            }
        }

        // Debug capture, off by default — one relaxed atomic load otherwise.
        // Unlike the inbound side there is no parsed message here (frames are
        // serialized well upstream), so the Call-ID comes from a header scan
        // that stops at the first match rather than from a full parse. The
        // bytes themselves are shared, not copied.
        if crate::capture::is_enabled() {
            let store = crate::capture::capture();
            for frame in message.frames() {
                if let Some(call_id) = crate::capture::call_id_from_bytes(frame) {
                    store.record(
                        &call_id,
                        crate::capture::Direction::Out,
                        message.destination.to_string(),
                        message.transport.label(),
                        frame.clone(),
                    );
                }
            }
        }

        // Per-call pcap spool: one relaxed load while no call is captured. The
        // source is the socket the message is pinned to, else the transport's
        // listener (resolved by the spool), so an outbound frame always has a
        // local address even when `source_local_addr` is `None`.
        // Stream frames are tapped where they enter their connection's queue
        // (`send_queue`), under the connection's real 4-tuple; only the
        // connectionless transports are tapped here.
        if crate::pcap_spool::is_live()
            && !matches!(
                message.transport,
                Transport::Tcp
                    | Transport::Tls
                    | Transport::WebSocket
                    | Transport::WebSocketSecure
                    | Transport::Sctp
            )
        {
            let wire = crate::pcap_spool::Wire {
                peer: message.destination,
                local: message.source_local_addr,
                transport: message.transport,
            };
            for frame in message.frames() {
                crate::pcap_spool::tap_outbound(frame, wire);
            }
        }

        // Lawful intercept X2 for what siphon sends to a target. One relaxed
        // load per frame while nothing is intercepted; see
        // `dispatcher::x2_outbound`.
        for frame in message.frames() {
            crate::dispatcher::x2_outbound::li_tap_outbound(
                frame,
                message.destination,
                message.source_local_addr,
                message.relayed,
            );
        }

        match message.transport {
            Transport::Udp => {
                // Fast path for the common (non-P-CSCF) case: when the
                // server didn't register per-listener channels, skip the
                // HashMap entirely and use the default sender.  Branch
                // predictor pins this — it's the steady-state hot path
                // for proxy/B2BUA workloads, where adding a HashMap
                // lookup per response cost ~15–20 % CPU at 10 kcps in
                // the README scale baseline.
                if !self.udp_by_local.is_empty() {
                    if let Some(source) = message.source_local_addr {
                        if let Some(sender) = self.udp_by_local.get(&source) {
                            return sender.send(message);
                        }
                    }
                }
                // A configured listener wins; a per-UE socket is only asked
                // for an address none of them is bound to.
                let message = match &self.udp_dynamic {
                    Some(dynamic) => match ue_sockets::route(dynamic, message) {
                        Ok(sent) => return sent,
                        Err(message) => message,
                    },
                    None => message,
                };
                self.udp.send(message)
            }
            Transport::Tcp => self.tcp.send(message),
            Transport::Tls => self.tls.send(message),
            Transport::WebSocket => self.ws.send(message),
            Transport::WebSocketSecure => self.wss.send(message),
            Transport::Sctp => match &self.sctp {
                Some(sender) => sender.send(message),
                None => {
                    // Loud, and at the one point every outbound message passes
                    // through: several callers discard `send`'s Result, so a
                    // refusal reported only through the return value would still
                    // be a silent drop.
                    tracing::error!(
                        destination = %message.destination,
                        "refusing an outbound SCTP message: this node serves no SCTP \
                         egress. siphon's SCTP transport writes only to associations it \
                         accepted, so there is no outbound association to send on."
                    );
                    if let Some(metrics) = crate::metrics::try_metrics() {
                        metrics
                            .outbound_unserved_total
                            .with_label_values(&[Transport::Sctp.as_scheme()])
                            .inc();
                    }
                    Err(flume::SendError(message))
                }
            },
            Transport::App => match &self.app {
                Some(sender) => sender.send(message),
                None => {
                    tracing::error!(
                        destination = %message.destination,
                        "refusing an outbound app-client message: this node runs no \
                         app_clients listener, so no app session can receive it"
                    );
                    if let Some(metrics) = crate::metrics::try_metrics() {
                        metrics
                            .outbound_unserved_total
                            .with_label_values(&[Transport::App.as_scheme()])
                            .inc();
                    }
                    Err(flume::SendError(message))
                }
            },
        }
    }
}

/// The SCTP egress channel for this deployment, or nothing when no SCTP
/// listener will read it.
///
/// The channel's only consumer is [`sctp::listen`]'s distributor task, which
/// writes to associations the listener *accepted* — siphon has no outbound SCTP
/// dialer. So a node with no `listen.sctp`, or a binary built without the `sctp`
/// feature, has nobody to serve an outbound SCTP message, and this returns
/// `(None, None)` so [`OutboundRouter::send`] refuses one out loud. Creating the
/// channel unconditionally is what let those messages pile up in an unbounded
/// queue nothing ever drained: never on the wire, never logged.
pub fn sctp_egress_channel(
    has_sctp_listener: bool,
) -> (
    Option<flume::Sender<OutboundMessage>>,
    Option<flume::Receiver<OutboundMessage>>,
) {
    if !cfg!(feature = "sctp") || !has_sctp_listener {
        return (None, None);
    }
    let (sender, receiver) = flume::unbounded();
    (Some(sender), Some(receiver))
}

/// Cross-transport registry of live stream connections, keyed by the peer's
/// socket address *and* the transport.  Supersedes the former TLS-only
/// `tls_addr_map`: the TCP, TLS and WS/WSS listeners register their accepted
/// (inbound) connections here, and the connection pool registers the outbound
/// TLS connections it creates, so the relay path can reuse an existing
/// connection instead of dialing a new one.  For WebSocket this is the *only*
/// way to reach a UE — the connection is client-initiated and can never be
/// re-opened by the server (RFC 7118 §5 / RFC 5626 connection reuse).  The
/// same holds for a TCP peer behind NAT or behind a connection-terminating
/// front: the connection it opened is the only way back (RFC 5923 / RFC 5626
/// §5.3), which is why inbound TCP registers here too.
///
/// Registering is not routing.  Every consumer asks for one transport by name
/// (relay reuse, NAT keepalive, `Flow.is_alive`, the
/// `subscribe_state` received-flow send), and the plain-TCP URI relay never
/// consults the registry at all — it goes through the outbound pool — so a TCP
/// entry is only ever used when the signalling explicitly asked for the
/// captured connection.
///
/// The key carries the [`Transport`] so a peer holding a TCP and a TLS (or WS)
/// connection from the same source address keeps both: one transport's
/// registration can never evict, or be handed out for, another's.  Cheap to
/// clone — it is an `Arc` around the shared map.
#[derive(Clone, Default)]
pub struct StreamConnections {
    map: Arc<DashMap<(SocketAddr, Transport), ConnectionId>>,
    /// The listener each connection belongs to, for the connections that have
    /// one (see [`register_on_listener`](Self::register_on_listener)). Keyed by
    /// connection rather than peer, so a connection whose peer registration was
    /// taken over still finds its own entry to release when it closes.
    listeners: Arc<DashMap<ConnectionId, SocketAddr>>,
}

impl StreamConnections {
    pub fn new() -> Self {
        Self {
            map: Arc::new(DashMap::new()),
            listeners: Arc::new(DashMap::new()),
        }
    }

    /// Register (or overwrite) the live `transport` connection for `peer`.
    /// Called by the stream listeners on accept and by the pool when it opens
    /// an outbound connection.
    pub fn register(&self, peer: SocketAddr, transport: Transport, connection_id: ConnectionId) {
        self.map.insert((peer, transport), connection_id);
    }

    /// Remove `peer`'s `transport` registration, but only while it is still
    /// `connection_id` (the connection closed or errored).
    ///
    /// A peer address can have two live connections of one transport at once,
    /// and the later one takes the registration over: a pooled connection
    /// replaced while the old one is still open, a UE that reconnects before
    /// its old connection is torn down, or a trunk that sends from its
    /// listening port, which puts its inbound connection and siphon's outbound
    /// one to it on the same address.  Removing by address alone let the older
    /// connection's cleanup drop the survivor's registration.
    pub fn unregister(&self, peer: &SocketAddr, transport: Transport, connection_id: ConnectionId) {
        self.map.remove_if(&(*peer, transport), |_, registered| {
            *registered == connection_id
        });
        // The connection is gone whether or not it still held the peer's
        // registration, so its listener record goes with it.
        self.listeners.remove(&connection_id);
    }

    /// Exact-match lookup of the `transport` connection for `peer`, if any.
    pub fn get(&self, peer: &SocketAddr, transport: Transport) -> Option<ConnectionId> {
        self.map
            .get(&(*peer, transport))
            .map(|entry| *entry.value())
    }

    /// Find a reusable `connection_id` to `destination` on `transport` —
    /// exact socket-address match first, then an IP-only fallback (handles
    /// NAT, where the Contact-URI port differs from the live source port).
    /// Both steps are filtered by `transport` so a WS connection is never
    /// returned for a TLS relay (and vice versa).
    pub fn reuse(&self, destination: SocketAddr, transport: Transport) -> Option<ConnectionId> {
        if let Some(connection_id) = self.get(&destination, transport) {
            return Some(connection_id);
        }
        self.map
            .iter()
            .find(|entry| entry.key().0.ip() == destination.ip() && entry.key().1 == transport)
            .map(|entry| *entry.value())
    }

    /// Whether *any* connection from `ip` is currently registered (IP-only,
    /// transport-agnostic).  Diagnostic helper.
    pub fn has_ip(&self, ip: IpAddr) -> bool {
        self.map.iter().any(|entry| entry.key().0.ip() == ip)
    }

    /// True only when the exact `(peer, transport, connection_id)` triple is
    /// still registered — backs [`crate::script::api::registrar::PyFlow`]'s
    /// `is_alive` for stream transports.  A peer that re-registered with a new
    /// connection makes the old flow report dead.
    pub fn is_alive(
        &self,
        peer: SocketAddr,
        transport: Transport,
        connection_id: ConnectionId,
    ) -> bool {
        self.get(&peer, transport) == Some(connection_id)
    }

    /// Number of registered connections (diagnostics / metrics).
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Whether the registry is empty.
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Snapshot of every entry as `(peer, transport, connection_id)` — used for
    /// diagnostic logging only (mirrors the old `tls_addr_map` debug dump).
    pub fn entries(&self) -> Vec<(SocketAddr, Transport, ConnectionId)> {
        self.map
            .iter()
            .map(|entry| (entry.key().0, entry.key().1, *entry.value()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connections_gauge(transport: Transport) -> f64 {
        crate::metrics::try_metrics()
            .map(|metrics| {
                metrics
                    .connections_active
                    .with_label_values(&[transport.label()])
                    .get()
            })
            .unwrap_or(0.0)
    }

    /// Runs in a process of its own. The gauge is process-wide, and every
    /// connection another test in this binary accepts or closes moves it too:
    /// one closing between the two readings here read as a delta of 0, not 1.
    #[test]
    fn connection_gauge_releases_on_drop() {
        crate::own_process::run(
            concat!(module_path!(), "::connection_gauge_releases_on_drop"),
            || {
                crate::metrics::init().unwrap();
                let before = connections_gauge(Transport::Tcp);

                {
                    let _first = ConnectionGauge::register(Transport::Tcp);
                    assert_eq!(connections_gauge(Transport::Tcp) - before, 1.0);
                    let _second = ConnectionGauge::register(Transport::Tcp);
                    assert_eq!(connections_gauge(Transport::Tcp) - before, 2.0);
                }

                assert_eq!(
                    connections_gauge(Transport::Tcp),
                    before,
                    "the gauge must return to its starting value — it can only drift \
                     upward, so a missed release climbs for the life of the process"
                );
            },
        );
    }

    /// Runs in a process of its own, for the same reason as
    /// `connection_gauge_releases_on_drop`: TLS and WSS connections in other
    /// tests move these series too.
    #[test]
    fn connection_gauge_separates_transports() {
        crate::own_process::run(
            concat!(module_path!(), "::connection_gauge_separates_transports"),
            || {
                crate::metrics::init().unwrap();
                let before_tls = connections_gauge(Transport::Tls);
                let before_wss = connections_gauge(Transport::WebSocketSecure);

                let _tls = ConnectionGauge::register(Transport::Tls);

                assert_eq!(connections_gauge(Transport::Tls) - before_tls, 1.0);
                assert_eq!(
                    connections_gauge(Transport::WebSocketSecure),
                    before_wss,
                    "TLS and WSS must not share a series"
                );
            },
        );
    }

    #[test]
    fn transport_labels_match_display() {
        // The label is the Prometheus series name; Display renders it too, and
        // the two must not diverge.
        for transport in [
            Transport::Udp,
            Transport::Tcp,
            Transport::Tls,
            Transport::WebSocket,
            Transport::WebSocketSecure,
            Transport::Sctp,
            Transport::App,
        ] {
            assert_eq!(transport.label(), transport.to_string());
        }
        assert_eq!(Transport::WebSocket.label(), "WS");
        assert_eq!(Transport::WebSocketSecure.label(), "WSS");
        assert_eq!(Transport::App.label(), "APP");
    }

    #[test]
    fn the_app_transport_is_a_secure_stream_that_maps_to_itself() {
        // A session ending is its flow ending (RFC 5626 §4.2.2), as on a
        // WebSocket, and it is reliable, so the transaction layer never
        // retransmits over it.
        assert!(Transport::App.is_stream());
        assert!(Transport::App.is_secure());
        assert_eq!(Transport::App.secure_form(), Transport::App);
        assert_eq!(Transport::App.as_scheme(), "app");
        assert_eq!(
            crate::transaction::state::Transport::from(Transport::App),
            crate::transaction::state::Transport::Reliable
        );
    }

    fn router_with_app(app: Option<flume::Sender<OutboundMessage>>) -> OutboundRouter {
        let (dummy, _) = flume::unbounded();
        OutboundRouter {
            udp: dummy.clone().into(),
            udp_by_local: std::collections::HashMap::new(),
            udp_dynamic: None,
            tcp: dummy.clone(),
            tls: dummy.clone(),
            ws: dummy.clone(),
            wss: dummy,
            sctp: None,
            app,
        }
    }

    fn app_message() -> OutboundMessage {
        OutboundMessage {
            connection_id: ConnectionId(7),
            transport: Transport::App,
            destination: "192.0.2.1:1".parse().expect("address"),
            data: Bytes::from_static(b"SIP/2.0 200 OK\r\n\r\n"),
            source_local_addr: None,
            server_name: None,
            verify_server: None,
            followups: None,
            relayed: false,
        }
    }

    #[test]
    fn an_app_message_goes_to_the_app_lane_and_only_there() {
        let (app, received) = flume::unbounded();
        let router = router_with_app(Some(app));
        router.send(app_message()).expect("sent");
        let delivered = received.try_recv().expect("on the app lane");
        assert_eq!(delivered.connection_id, ConnectionId(7));
        assert_eq!(delivered.transport, Transport::App);
    }

    #[test]
    fn an_app_message_with_no_app_listener_is_refused_not_queued() {
        let router = router_with_app(None);
        let refused = router.send(app_message()).expect_err("refused");
        assert_eq!(refused.0.connection_id, ConnectionId(7));
    }

    #[test]
    fn detect_routable_local_ip_never_loopback_or_unspecified() {
        // On a host with a default route this returns the primary egress IP; on a
        // loopback-only host it returns None. It must never return a loopback or
        // unspecified address — that placeholder (127.0.0.1) was the foot-gun this
        // replaced. Guarded on Some() so a CI host without a default route passes.
        if let Some(ip) = detect_routable_local_ip(false) {
            assert!(!ip.is_loopback(), "IPv4 detect returned loopback: {ip}");
            assert!(
                !ip.is_unspecified(),
                "IPv4 detect returned unspecified: {ip}"
            );
            assert!(ip.is_ipv4(), "requested IPv4, got {ip}");
        }
        if let Some(ip) = detect_routable_local_ip(true) {
            assert!(!ip.is_loopback(), "IPv6 detect returned loopback: {ip}");
            assert!(
                !ip.is_unspecified(),
                "IPv6 detect returned unspecified: {ip}"
            );
        }
    }

    #[tokio::test]
    async fn configure_tcp_socket_sets_nodelay_and_keepalive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let connect_task =
            tokio::spawn(async move { tokio::net::TcpStream::connect(addr).await.unwrap() });

        let (server_socket, _) = listener.accept().await.unwrap();
        let client_socket = connect_task.await.unwrap();

        // Apply our configuration
        configure_tcp_socket(&server_socket, None);
        configure_tcp_socket(&client_socket, None);

        // Verify TCP_NODELAY is set
        assert!(
            server_socket.nodelay().unwrap(),
            "server TCP_NODELAY should be true"
        );
        assert!(
            client_socket.nodelay().unwrap(),
            "client TCP_NODELAY should be true"
        );

        // Verify SO_KEEPALIVE is set via socket2
        let server_ref = SockRef::from(&server_socket);
        assert!(
            server_ref.keepalive().unwrap(),
            "server SO_KEEPALIVE should be true"
        );
    }

    #[test]
    fn apply_tos_sets_value_on_udp_socket() {
        let socket = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .unwrap();
        let sock_ref = SockRef::from(&socket);
        apply_tos(&sock_ref, 96); // CS3
        let tos = sock_ref.tos_v4().unwrap();
        assert_eq!(tos, 96, "TOS should be 96 (CS3 = DSCP 24 << 2)");
    }

    #[test]
    fn apply_tos_sets_value_on_tcp_socket() {
        let socket = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .unwrap();
        let sock_ref = SockRef::from(&socket);
        apply_tos(&sock_ref, 184); // EF
        let tos = sock_ref.tos_v4().unwrap();
        assert_eq!(tos, 184, "TOS should be 184 (EF = DSCP 46 << 2)");
    }

    #[test]
    fn apply_tos_sets_tclass_on_ipv6_socket() {
        // A v6 socket must get IPV6_TCLASS (IP_TOS is a no-op for native v6),
        // otherwise its egress carries no DSCP mark.
        use std::os::fd::AsRawFd;
        let socket = socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .unwrap();
        let sock_ref = SockRef::from(&socket);
        apply_tos(&sock_ref, 96); // CS3
        let mut tclass: libc::c_int = -1;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: valid open v6 socket fd; correctly-sized c_int out-param.
        let ret = unsafe {
            libc::getsockopt(
                sock_ref.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_TCLASS,
                &mut tclass as *mut libc::c_int as *mut libc::c_void,
                &mut len,
            )
        };
        assert_eq!(ret, 0, "getsockopt(IPV6_TCLASS) should succeed");
        assert_eq!(tclass, 96, "IPV6_TCLASS should be 96 (CS3)");
    }

    #[tokio::test]
    async fn configure_tcp_socket_applies_tos() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let connect_task =
            tokio::spawn(async move { tokio::net::TcpStream::connect(addr).await.unwrap() });

        let (server_socket, _) = listener.accept().await.unwrap();
        let _client_socket = connect_task.await.unwrap();

        configure_tcp_socket(&server_socket, Some(96));
        let sock_ref = SockRef::from(&server_socket);
        assert_eq!(
            sock_ref.tos_v4().unwrap(),
            96,
            "TOS should be set by configure_tcp_socket"
        );
    }

    #[test]
    fn transport_display_udp() {
        assert_eq!(Transport::Udp.to_string(), "UDP");
    }

    #[test]
    fn transport_display_tcp() {
        assert_eq!(Transport::Tcp.to_string(), "TCP");
    }

    #[test]
    fn transport_display_tls() {
        assert_eq!(Transport::Tls.to_string(), "TLS");
    }

    #[test]
    fn transport_display_websocket() {
        assert_eq!(Transport::WebSocket.to_string(), "WS");
    }

    #[test]
    fn transport_display_wss() {
        assert_eq!(Transport::WebSocketSecure.to_string(), "WSS");
    }

    #[test]
    fn transport_display_sctp() {
        assert_eq!(Transport::Sctp.to_string(), "SCTP");
    }

    #[test]
    fn transport_variants_are_distinct() {
        assert_ne!(Transport::Udp, Transport::Tcp);
        assert_ne!(Transport::Tcp, Transport::Tls);
        assert_ne!(Transport::Tls, Transport::WebSocket);
        assert_ne!(Transport::WebSocket, Transport::WebSocketSecure);
        assert_ne!(Transport::WebSocketSecure, Transport::Sctp);
        assert_ne!(Transport::Udp, Transport::Sctp);
    }

    #[test]
    fn transport_clone() {
        let original = Transport::Tls;
        let cloned = original;
        assert_eq!(original, cloned);
    }

    #[test]
    fn connection_id_equality() {
        assert_eq!(ConnectionId(42), ConnectionId(42));
        assert_ne!(ConnectionId(1), ConnectionId(2));
    }

    #[test]
    fn connection_id_hash_works() {
        use std::collections::HashSet;
        let mut set = HashSet::new();
        set.insert(ConnectionId(1));
        set.insert(ConnectionId(2));
        set.insert(ConnectionId(1)); // duplicate
        assert_eq!(set.len(), 2);
    }

    #[test]
    fn connection_id_debug() {
        let id = ConnectionId(12345);
        let debug = format!("{:?}", id);
        assert!(debug.contains("12345"));
    }

    #[test]
    fn inbound_message_construction() {
        let message = InboundMessage {
            connection_id: ConnectionId(1),
            transport: Transport::Udp,
            client_transport: None,
            local_addr: "127.0.0.1:5060".parse().unwrap(),
            remote_addr: "192.168.1.1:50000".parse().unwrap(),
            data: Bytes::from_static(b"INVITE sip:bob@example.com SIP/2.0\r\n\r\n"),
        };
        assert_eq!(message.connection_id, ConnectionId(1));
        assert_eq!(message.transport, Transport::Udp);
        assert_eq!(message.local_addr.port(), 5060);
        assert_eq!(message.remote_addr.port(), 50000);
        assert!(!message.data.is_empty());
    }

    #[test]
    fn outbound_message_construction() {
        let message = OutboundMessage {
            relayed: false,
            connection_id: ConnectionId(99),
            transport: Transport::Udp,
            destination: "10.0.0.1:5060".parse().unwrap(),
            data: Bytes::from_static(b"SIP/2.0 200 OK\r\n\r\n"),
            source_local_addr: None,
            server_name: None,
            verify_server: None,
            followups: None,
        };
        assert_eq!(message.connection_id, ConnectionId(99));
        assert_eq!(message.transport, Transport::Udp);
        assert_eq!(message.destination.port(), 5060);
    }

    fn message_with_followups(followups: Option<Vec<Bytes>>) -> OutboundMessage {
        OutboundMessage {
            relayed: false,
            connection_id: ConnectionId(1),
            transport: Transport::Udp,
            destination: "10.0.0.1:5060".parse().unwrap(),
            data: Bytes::from_static(b"202"),
            source_local_addr: None,
            server_name: None,
            verify_server: None,
            followups,
        }
    }

    #[test]
    fn frames_is_just_data_without_followups() {
        let message = message_with_followups(None);
        let frames: Vec<_> = message.frames().cloned().collect();
        assert_eq!(frames, vec![Bytes::from_static(b"202")]);
        assert_eq!(message.into_frames(), vec![Bytes::from_static(b"202")]);
    }

    #[test]
    fn frames_yields_data_then_followups_in_order() {
        // The order here IS the protocol requirement (RFC 3515 §2.4.4): the
        // REFER's 202 must precede the NOTIFY that reports on the subscription
        // it opened.
        let message = message_with_followups(Some(vec![
            Bytes::from_static(b"NOTIFY-1"),
            Bytes::from_static(b"NOTIFY-2"),
        ]));
        let frames: Vec<_> = message.frames().cloned().collect();
        assert_eq!(
            frames,
            vec![
                Bytes::from_static(b"202"),
                Bytes::from_static(b"NOTIFY-1"),
                Bytes::from_static(b"NOTIFY-2"),
            ]
        );
        // Owned form must agree with the borrowed one — the stream distributors
        // use `into_frames`, the UDP workers use `frames`.
        assert_eq!(message.into_frames(), frames);
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn stream_connections_register_and_get() {
        let registry = StreamConnections::new();
        assert!(registry.is_empty());
        let peer = addr("10.0.0.1:50000");
        registry.register(peer, Transport::WebSocketSecure, ConnectionId(7));
        assert_eq!(registry.len(), 1);
        assert_eq!(
            registry.get(&peer, Transport::WebSocketSecure),
            Some(ConnectionId(7))
        );
        assert_eq!(registry.get(&peer, Transport::WebSocket), None);
        assert_eq!(
            registry.get(&addr("10.0.0.2:50000"), Transport::WebSocketSecure),
            None
        );
    }

    #[test]
    fn stream_connections_reuse_exact_match() {
        let registry = StreamConnections::new();
        let peer = addr("10.0.0.1:50000");
        registry.register(peer, Transport::WebSocket, ConnectionId(3));
        assert_eq!(
            registry.reuse(peer, Transport::WebSocket),
            Some(ConnectionId(3))
        );
    }

    #[test]
    fn stream_connections_reuse_ip_only_fallback() {
        // NAT: Contact-URI port (5060) differs from the live source port (50000).
        let registry = StreamConnections::new();
        registry.register(addr("10.0.0.1:50000"), Transport::Tls, ConnectionId(9));
        // Exact match on :5060 misses, IP-only fallback finds the :50000 conn.
        assert_eq!(
            registry.reuse(addr("10.0.0.1:5060"), Transport::Tls),
            Some(ConnectionId(9))
        );
        // Different IP — no fallback.
        assert_eq!(registry.reuse(addr("10.0.0.2:5060"), Transport::Tls), None);
    }

    #[test]
    fn stream_connections_reuse_discriminates_transport() {
        // A WS connection must never be handed back for a TLS relay.
        let registry = StreamConnections::new();
        let peer = addr("10.0.0.1:50000");
        registry.register(peer, Transport::WebSocket, ConnectionId(4));
        assert_eq!(registry.reuse(peer, Transport::Tls), None);
        assert_eq!(registry.reuse(addr("10.0.0.1:5060"), Transport::Tls), None);
        assert_eq!(
            registry.reuse(peer, Transport::WebSocket),
            Some(ConnectionId(4))
        );
    }

    /// A peer can hold a plaintext TCP and a TLS connection from the same
    /// source address at once (a trunk that binds its listening port for every
    /// connection it opens). Registering one must not evict the other, or TLS
    /// reuse to that peer silently falls back to dialing a fresh connection
    /// the moment it also connects over TCP.
    #[test]
    fn stream_connections_keep_one_entry_per_transport_for_a_shared_address() {
        let registry = StreamConnections::new();
        let peer = addr("192.0.2.20:5060");
        registry.register(peer, Transport::Tls, ConnectionId(21));
        registry.register(peer, Transport::Tcp, ConnectionId(22));

        assert_eq!(registry.reuse(peer, Transport::Tls), Some(ConnectionId(21)));
        assert_eq!(registry.reuse(peer, Transport::Tcp), Some(ConnectionId(22)));
        assert!(registry.is_alive(peer, Transport::Tls, ConnectionId(21)));
        assert!(registry.is_alive(peer, Transport::Tcp, ConnectionId(22)));
        assert_eq!(registry.len(), 2);

        // Neither transport's cleanup touches the other's entry.
        registry.unregister(&peer, Transport::Tcp, ConnectionId(21));
        assert_eq!(registry.reuse(peer, Transport::Tls), Some(ConnectionId(21)));
        registry.unregister(&peer, Transport::Tcp, ConnectionId(22));
        assert_eq!(registry.reuse(peer, Transport::Tcp), None);
        assert_eq!(registry.reuse(peer, Transport::Tls), Some(ConnectionId(21)));
        registry.unregister(&peer, Transport::Tls, ConnectionId(21));
        assert!(registry.is_empty());
    }

    #[test]
    fn stream_connections_is_alive_tracks_exact_triple() {
        let registry = StreamConnections::new();
        let peer = addr("10.0.0.1:50000");
        registry.register(peer, Transport::WebSocketSecure, ConnectionId(11));
        assert!(registry.is_alive(peer, Transport::WebSocketSecure, ConnectionId(11)));
        // Wrong transport or id → not this flow.
        assert!(!registry.is_alive(peer, Transport::WebSocket, ConnectionId(11)));
        assert!(!registry.is_alive(peer, Transport::WebSocketSecure, ConnectionId(12)));
        // Peer re-registers with a fresh connection → old flow is dead.
        registry.register(peer, Transport::WebSocketSecure, ConnectionId(12));
        assert!(!registry.is_alive(peer, Transport::WebSocketSecure, ConnectionId(11)));
        assert!(registry.is_alive(peer, Transport::WebSocketSecure, ConnectionId(12)));
        // Unregistered → dead.
        registry.unregister(&peer, Transport::WebSocketSecure, ConnectionId(12));
        assert!(!registry.is_alive(peer, Transport::WebSocketSecure, ConnectionId(12)));
    }

    #[test]
    fn stream_connections_has_ip_is_transport_agnostic() {
        let registry = StreamConnections::new();
        registry.register(
            addr("10.0.0.1:50000"),
            Transport::WebSocket,
            ConnectionId(1),
        );
        assert!(registry.has_ip("10.0.0.1".parse().unwrap()));
        assert!(!registry.has_ip("10.0.0.2".parse().unwrap()));
    }

    #[test]
    fn stream_connections_unregister_removes_entry() {
        let registry = StreamConnections::new();
        let peer = addr("10.0.0.1:50000");
        registry.register(peer, Transport::Tls, ConnectionId(5));
        registry.unregister(&peer, Transport::Tls, ConnectionId(5));
        assert!(registry.is_empty());
        assert_eq!(registry.get(&peer, Transport::Tls), None);
    }

    /// A connection that has been replaced unregisters nothing: the entry
    /// belongs to its replacement by then.
    #[test]
    fn stream_connections_unregister_leaves_a_replacement_registered() {
        let registry = StreamConnections::new();
        let peer = addr("10.0.0.1:5061");
        registry.register(peer, Transport::Tls, ConnectionId(5));
        registry.register(peer, Transport::Tls, ConnectionId(6));

        registry.unregister(&peer, Transport::Tls, ConnectionId(5));
        assert_eq!(registry.get(&peer, Transport::Tls), Some(ConnectionId(6)));
        assert!(registry.is_alive(peer, Transport::Tls, ConnectionId(6)));

        registry.unregister(&peer, Transport::Tls, ConnectionId(6));
        assert!(registry.is_empty());
    }

    #[test]
    fn stream_connections_shared_across_threads() {
        use std::thread;
        let registry = StreamConnections::new();
        let mut handles = vec![];
        for i in 0..16u16 {
            let registry = registry.clone();
            handles.push(thread::spawn(move || {
                let peer = addr(&format!("10.0.0.{}:50000", i + 1));
                registry.register(peer, Transport::WebSocket, ConnectionId(i as u64));
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        assert_eq!(registry.len(), 16);
        assert_eq!(
            registry.get(&addr("10.0.0.5:50000"), Transport::WebSocket),
            Some(ConnectionId(4)),
        );
    }

    #[test]
    fn transport_from_scheme_roundtrips() {
        assert_eq!(Transport::from_scheme("udp"), Some(Transport::Udp));
        assert_eq!(Transport::from_scheme("TCP"), Some(Transport::Tcp));
        assert_eq!(Transport::from_scheme("Tls"), Some(Transport::Tls));
        assert_eq!(Transport::from_scheme("ws"), Some(Transport::WebSocket));
        assert_eq!(
            Transport::from_scheme("wss"),
            Some(Transport::WebSocketSecure)
        );
        assert_eq!(Transport::from_scheme("sctp"), Some(Transport::Sctp));
        assert_eq!(Transport::from_scheme("carrier-pigeon"), None);
        // Never from the wire: a peer naming siphon's in-process transport in a
        // Via or a `;transport=` must not make siphon route toward it.
        assert_eq!(Transport::from_scheme("app"), None);
        assert_eq!(Transport::from_scheme("APP"), None);
    }

    #[test]
    fn parse_send_socket_valid_forms() {
        let (transport, addr) = parse_send_socket("udp:10.0.0.1:5060").unwrap();
        assert_eq!(transport, Transport::Udp);
        assert_eq!(addr, "10.0.0.1:5060".parse().unwrap());

        let (transport, addr) = parse_send_socket("tls:[2001:db8::1]:5061").unwrap();
        assert_eq!(transport, Transport::Tls);
        assert_eq!(addr, "[2001:db8::1]:5061".parse().unwrap());
    }

    #[test]
    fn parse_send_socket_rejects_malformed() {
        assert!(parse_send_socket("10.0.0.1:5060").is_err()); // no scheme
        assert!(parse_send_socket("udp:not-an-addr").is_err()); // bad addr
        assert!(parse_send_socket("udp:10.0.0.1").is_err()); // missing port
        assert!(parse_send_socket("smoke-signal:10.0.0.1:5060").is_err()); // bad scheme
    }

    #[test]
    fn outbound_router_routes_udp_by_source_local_addr() {
        // The UDP egress mechanism `send_socket=` relies on: when a message
        // carries `source_local_addr = Some(addr)` and a per-listener channel
        // is registered for `addr`, it must be delivered to *that* listener's
        // channel — not the default.  A message with no (or an unknown) source
        // falls back to the default channel.
        let default = flume::unbounded::<OutboundMessage>();
        let listener_a = flume::unbounded::<OutboundMessage>();
        let listener_b = flume::unbounded::<OutboundMessage>();
        let addr_a = addr("10.0.0.1:5060");
        let addr_b = addr("192.168.1.1:5060");

        let mut udp_by_local: std::collections::HashMap<SocketAddr, udp::UdpOutbound> =
            std::collections::HashMap::new();
        udp_by_local.insert(addr_a, listener_a.0.clone().into());
        udp_by_local.insert(addr_b, listener_b.0.clone().into());

        let (dummy, _) = flume::unbounded();
        let router = OutboundRouter {
            udp: default.0.clone().into(),
            udp_by_local,
            udp_dynamic: None,
            tcp: dummy.clone(),
            tls: dummy.clone(),
            ws: dummy.clone(),
            wss: dummy.clone(),
            sctp: Some(dummy),
            app: None,
        };

        let make = |source: Option<SocketAddr>| OutboundMessage {
            relayed: false,
            connection_id: ConnectionId(0),
            transport: Transport::Udp,
            destination: addr("203.0.113.1:5060"),
            data: Bytes::from_static(b"PING"),
            source_local_addr: source,
            server_name: None,
            verify_server: None,
            followups: None,
        };

        // Pinned to listener A → lands on A's channel.
        router.send(make(Some(addr_a))).unwrap();
        assert_eq!(
            listener_a.1.try_recv().unwrap().source_local_addr,
            Some(addr_a)
        );
        assert!(listener_b.1.try_recv().is_err());
        assert!(default.1.try_recv().is_err());

        // Pinned to listener B → lands on B's channel.
        router.send(make(Some(addr_b))).unwrap();
        assert_eq!(
            listener_b.1.try_recv().unwrap().source_local_addr,
            Some(addr_b)
        );

        // No source → default channel.
        router.send(make(None)).unwrap();
        assert!(default.1.try_recv().is_ok());

        // Unknown source (not a registered listener) → default channel.
        router.send(make(Some(addr("192.0.2.1:5060")))).unwrap();
        assert!(default.1.try_recv().is_ok());
    }

    /// Soft-UE shape (3GPP TS 33.203 IMS-AKA over IPsec): three UDP listeners on
    /// one address — plain SIP toward the local peer, plus the two protected
    /// sec-agree ports — and an MO request pinned to the protected client port.
    ///
    /// The pinned datagram MUST leave the protected client socket. The kernel
    /// XFRM selector for the UE→P-CSCF SA matches only `(ue_addr, port_uc) →
    /// (pcscf_addr, port_ps)`, so a send that falls back to the plain listener
    /// (the first-configured one, which doubles as the default channel) goes out
    /// unprotected and the P-CSCF never sees a valid request. The response
    /// direction is the mirror case: it comes back on the protected client port,
    /// which is why the Via sent-by has to name it too (see
    /// `dispatcher::pinned_sent_by`).
    #[test]
    fn outbound_router_pins_a_protected_ipsec_socket_over_the_plain_default() {
        let ue = "192.0.2.10";
        let plain = flume::unbounded::<OutboundMessage>(); // :5060, also the default
        let protected_client = flume::unbounded::<OutboundMessage>(); // port_uc
        let protected_server = flume::unbounded::<OutboundMessage>(); // port_us
        let plain_addr = addr(&format!("{ue}:5060"));
        let port_uc = addr(&format!("{ue}:6100"));
        let port_us = addr(&format!("{ue}:6101"));

        let mut udp_by_local: std::collections::HashMap<SocketAddr, udp::UdpOutbound> =
            std::collections::HashMap::new();
        udp_by_local.insert(plain_addr, plain.0.clone().into());
        udp_by_local.insert(port_uc, protected_client.0.clone().into());
        udp_by_local.insert(port_us, protected_server.0.clone().into());

        let (dummy, _) = flume::unbounded();
        let router = OutboundRouter {
            // The first configured listener's channel doubles as the default —
            // exactly the socket a lost pin would silently fall back to.
            udp: plain.0.clone().into(),
            udp_by_local,
            udp_dynamic: None,
            tcp: dummy.clone(),
            tls: dummy.clone(),
            ws: dummy.clone(),
            wss: dummy.clone(),
            sctp: Some(dummy),
            app: None,
        };

        // MO INVITE over the SA: sourced from port_uc, addressed to the P-CSCF's
        // protected server port.
        let pcscf = addr("192.0.2.20:5066");
        router
            .send(OutboundMessage {
                relayed: false,
                connection_id: ConnectionId(0),
                transport: Transport::Udp,
                destination: pcscf,
                data: Bytes::from_static(b"INVITE"),
                source_local_addr: Some(port_uc),
                server_name: None,
                verify_server: None,
                followups: None,
            })
            .unwrap();

        let sent = protected_client
            .1
            .try_recv()
            .expect("MO request must egress the protected client socket");
        assert_eq!(sent.source_local_addr, Some(port_uc));
        assert_eq!(sent.destination, pcscf);
        assert!(
            plain.1.try_recv().is_err(),
            "MO request must never fall back to the plain listener — it would leave outside the SA"
        );
        assert!(protected_server.1.try_recv().is_err());
    }

    /// The mirror guard: on a single-listener host there are no per-listener
    /// channels, so a pinned message still takes the default egress. This is the
    /// unchanged path for every non-IPsec deployment (and the branch the README
    /// throughput baseline runs on).
    #[test]
    fn outbound_router_single_listener_ignores_a_pin() {
        let default = flume::unbounded::<OutboundMessage>();
        let (dummy, _) = flume::unbounded();
        let router = OutboundRouter {
            udp: default.0.clone().into(),
            udp_by_local: std::collections::HashMap::new(),
            udp_dynamic: None,
            tcp: dummy.clone(),
            tls: dummy.clone(),
            ws: dummy.clone(),
            wss: dummy.clone(),
            sctp: Some(dummy),
            app: None,
        };

        router
            .send(OutboundMessage {
                relayed: false,
                connection_id: ConnectionId(0),
                transport: Transport::Udp,
                destination: addr("192.0.2.20:5060"),
                data: Bytes::from_static(b"INVITE"),
                source_local_addr: Some(addr("192.0.2.10:6100")),
                server_name: None,
                verify_server: None,
                followups: None,
            })
            .unwrap();

        assert!(default.1.try_recv().is_ok());
    }

    /// No SCTP listener means no consumer, so there must be no channel either —
    /// this is what stops an SCTP-routed message queueing forever behind a reader
    /// that does not exist.
    #[test]
    fn no_sctp_listener_means_no_sctp_egress_channel() {
        let (sender, receiver) = sctp_egress_channel(false);
        assert!(sender.is_none(), "nothing may hand out an unserved sender");
        assert!(receiver.is_none());
    }

    /// With a listener (and the feature) the pair exists and is connected.
    #[test]
    #[cfg(feature = "sctp")]
    fn an_sctp_listener_gets_a_connected_egress_channel() {
        let (sender, receiver) = sctp_egress_channel(true);
        let sender = sender.expect("a served egress must have a sender");
        let receiver = receiver.expect("and the receiver that serves it");
        sender
            .send(OutboundMessage {
                relayed: false,
                connection_id: ConnectionId(1),
                transport: Transport::Sctp,
                destination: addr("198.51.100.20:5060"),
                data: Bytes::from_static(b"OPTIONS"),
                source_local_addr: None,
                server_name: None,
                verify_server: None,
                followups: None,
            })
            .expect("the receiver is alive");
        assert_eq!(
            receiver.try_recv().expect("delivered").connection_id,
            ConnectionId(1)
        );
    }

    /// Built without the `sctp` feature there is no listener loop to compile in,
    /// so a configured `listen.sctp` still gets no channel — the block is warned
    /// about at startup and ignored, and an SCTP send is refused rather than
    /// queued.
    #[test]
    #[cfg(not(feature = "sctp"))]
    fn without_the_sctp_feature_a_configured_listener_still_gets_no_channel() {
        let (sender, receiver) = sctp_egress_channel(true);
        assert!(sender.is_none());
        assert!(receiver.is_none());
    }

    /// A node with no SCTP egress must REFUSE a `Transport::Sctp` send, not
    /// swallow it.
    ///
    /// The router used to hold a sender whose only consumer was the SCTP
    /// listener loop, created whether or not a listener existed. With none, every
    /// SCTP-routed message went into an unbounded queue nothing drained: it never
    /// reached the wire, nothing was logged, and the queue grew for the life of
    /// the process. `None` now makes the refusal explicit, the message comes back
    /// to the caller, and the counter records it.
    #[test]
    fn outbound_router_refuses_sctp_when_nothing_serves_it() {
        crate::metrics::init().ok();
        let before = crate::metrics::try_metrics()
            .map(|metrics| {
                metrics
                    .outbound_unserved_total
                    .with_label_values(&["sctp"])
                    .get()
            })
            .unwrap_or_default();

        let default = flume::unbounded::<OutboundMessage>();
        let (dummy, dummy_rx) = flume::unbounded();
        let router = OutboundRouter {
            udp: default.0.clone().into(),
            udp_by_local: std::collections::HashMap::new(),
            udp_dynamic: None,
            tcp: dummy.clone(),
            tls: dummy.clone(),
            ws: dummy.clone(),
            wss: dummy.clone(),
            sctp: None,
            app: None,
        };

        let destination = addr("198.51.100.20:5060");
        let error = router
            .send(OutboundMessage {
                relayed: false,
                connection_id: ConnectionId(0),
                transport: Transport::Sctp,
                destination,
                data: Bytes::from_static(b"REGISTER"),
                source_local_addr: None,
                server_name: None,
                verify_server: None,
                followups: None,
            })
            .expect_err("an unserved transport must refuse, not accept and discard");

        // The un-sent message comes back, so a caller that wants to fail the
        // procedure over it can.
        assert_eq!(error.0.destination, destination);
        assert_eq!(error.0.transport, Transport::Sctp);

        // Nothing leaked onto another transport's channel.
        assert!(default.1.try_recv().is_err());
        assert!(dummy_rx.try_recv().is_err());

        if let Some(metrics) = crate::metrics::try_metrics() {
            assert_eq!(
                metrics
                    .outbound_unserved_total
                    .with_label_values(&["sctp"])
                    .get(),
                before + 1,
                "a refused message must be counted"
            );
        }
    }

    /// With a listener serving it, the same send goes through untouched — the
    /// refusal is about there being no consumer, not about SCTP.
    #[test]
    fn outbound_router_delivers_sctp_when_a_listener_serves_it() {
        let default = flume::unbounded::<OutboundMessage>();
        let sctp = flume::unbounded::<OutboundMessage>();
        let (dummy, _) = flume::unbounded();
        let router = OutboundRouter {
            udp: default.0.clone().into(),
            udp_by_local: std::collections::HashMap::new(),
            udp_dynamic: None,
            tcp: dummy.clone(),
            tls: dummy.clone(),
            ws: dummy.clone(),
            wss: dummy.clone(),
            sctp: Some(sctp.0.clone()),
            app: None,
        };

        router
            .send(OutboundMessage {
                relayed: false,
                connection_id: ConnectionId(7),
                transport: Transport::Sctp,
                destination: addr("198.51.100.20:5060"),
                data: Bytes::from_static(b"REGISTER"),
                source_local_addr: None,
                server_name: None,
                verify_server: None,
                followups: None,
            })
            .expect("a served SCTP egress accepts the message");

        assert_eq!(
            sctp.1.try_recv().expect("delivered").connection_id,
            ConnectionId(7)
        );
        assert!(default.1.try_recv().is_err());
    }

    #[test]
    fn listener_registry_resolves_only_configured_sockets() {
        let registry = ListenerRegistry::from_entries([
            (
                Transport::Udp,
                addr("10.0.0.1:5060"),
                Some(AdvertisedAddress::host_only("sip.example.com")),
            ),
            (Transport::Udp, addr("192.168.1.1:5060"), None),
            (Transport::Tcp, addr("10.0.0.1:5060"), None),
        ]);
        assert_eq!(registry.len(), 3);

        // Exact transport+addr match resolves, carrying the advertised host.
        let resolved = registry
            .resolve(Transport::Udp, addr("10.0.0.1:5060"))
            .unwrap();
        assert_eq!(resolved.transport, Transport::Udp);
        assert_eq!(resolved.addr, addr("10.0.0.1:5060"));
        assert_eq!(
            resolved.via_sent_by(),
            ("sip.example.com".to_string(), 5060)
        );

        // No advertise → Via host falls back to the bound IP literal.
        let plain = registry
            .resolve(Transport::Udp, addr("192.168.1.1:5060"))
            .unwrap();
        assert_eq!(plain.via_sent_by(), ("192.168.1.1".to_string(), 5060));

        // Same address, different transport is a distinct listener.
        assert!(registry
            .resolve(Transport::Tcp, addr("10.0.0.1:5060"))
            .is_some());
        assert!(registry
            .resolve(Transport::Tls, addr("10.0.0.1:5060"))
            .is_none());

        // An address siphon isn't listening on does not resolve.
        assert!(registry
            .resolve(Transport::Udp, addr("192.0.2.1:5060"))
            .is_none());
    }

    #[test]
    fn via_sent_by_uses_the_advertised_port_when_configured() {
        // A front owns the public port 5061 and forwards to the inner 15061:
        // the Via has to name the port the front serves, not the bound one.
        let registry = ListenerRegistry::from_entries([
            (
                Transport::Tls,
                addr("192.0.2.10:15061"),
                Some(AdvertisedAddress::parse("sip.example.com:5061").unwrap()),
            ),
            (
                Transport::Udp,
                addr("[2001:db8::10]:15060"),
                Some(AdvertisedAddress::parse("[2001:db8::1]:5060").unwrap()),
            ),
            (
                Transport::Tcp,
                addr("192.0.2.10:5060"),
                Some(AdvertisedAddress::host_only("sip.example.com")),
            ),
        ]);
        let tls = registry
            .resolve(Transport::Tls, addr("192.0.2.10:15061"))
            .unwrap();
        assert_eq!(tls.via_sent_by(), ("sip.example.com".to_string(), 5061));
        assert_eq!(tls.advertised_port(), 5061);
        assert_eq!(
            registry.advertised_port(Transport::Tls, addr("192.0.2.10:15061")),
            Some(5061)
        );

        let v6 = registry
            .resolve(Transport::Udp, addr("[2001:db8::10]:15060"))
            .unwrap();
        assert_eq!(v6.via_sent_by(), ("[2001:db8::1]".to_string(), 5060));

        // Host only: the bound port stays the default.
        let tcp = registry
            .resolve(Transport::Tcp, addr("192.0.2.10:5060"))
            .unwrap();
        assert_eq!(tcp.via_sent_by(), ("sip.example.com".to_string(), 5060));
        assert_eq!(
            registry.advertised_port(Transport::Tcp, addr("192.0.2.10:5060")),
            None
        );
        // Not a listener at all.
        assert_eq!(
            registry.advertised_port(Transport::Tcp, addr("192.0.2.99:5060")),
            None
        );
    }

    #[test]
    fn listener_registry_resolve_family_picks_matching_family() {
        let registry = ListenerRegistry::from_entries([
            (
                Transport::Udp,
                addr("192.0.2.10:5066"),
                Some(AdvertisedAddress::host_only("v4.example")),
            ),
            (Transport::Udp, addr("192.0.2.10:5060"), None),
            (
                Transport::Udp,
                addr("[2001:db8::10]:5060"),
                Some(AdvertisedAddress::host_only("v6.example")),
            ),
        ]);
        // v6 selector → the v6 listener, carrying its advertise.
        let v6 = registry.resolve_family(Transport::Udp, true).unwrap();
        assert!(v6.addr.is_ipv6());
        assert_eq!(
            v6.advertise.map(|advertise| advertise.host).as_deref(),
            Some("v6.example")
        );
        // v4 selector → deterministically the lowest v4 addr (:5060 < :5066).
        let v4 = registry.resolve_family(Transport::Udp, false).unwrap();
        assert_eq!(v4.addr, addr("192.0.2.10:5060"));
        // No listener of that transport+family.
        assert!(registry.resolve_family(Transport::Tcp, true).is_none());
    }

    #[test]
    fn listener_registry_matches_local_covers_all_families_and_loopback() {
        let registry = ListenerRegistry::from_entries([
            (Transport::Udp, addr("192.0.2.10:5060"), None),
            (Transport::Udp, addr("[2001:db8::10]:5060"), None),
        ]);
        // Both families' listeners match (dual-stack loop detection).
        assert!(registry.matches_local(&addr("192.0.2.10:5060")));
        assert!(registry.matches_local(&addr("[2001:db8::10]:5060")));
        // Loopback on a listener port is treated as our own.
        assert!(registry.matches_local(&addr("127.0.0.1:5060")));
        // A different port is not ours; a foreign IP on a listener port isn't either.
        assert!(!registry.matches_local(&addr("192.0.2.10:5999")));
        assert!(!registry.matches_local(&addr("198.51.100.1:5060")));
    }
}
