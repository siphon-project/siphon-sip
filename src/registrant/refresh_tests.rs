use super::*;
use crate::registrant::test_support::{self, impu, trunk, ue};
use crate::transport::acl::TransportAcl;
use std::collections::HashSet;

fn router() -> (Arc<OutboundRouter>, flume::Receiver<OutboundMessage>) {
    router_with(None)
}

fn router_with(
    dynamic: Option<Arc<UeSockets>>,
) -> (Arc<OutboundRouter>, flume::Receiver<OutboundMessage>) {
    let (udp_tx, udp_rx) = flume::unbounded();
    let (tcp, _) = flume::unbounded();
    let (tls, _) = flume::unbounded();
    let (ws, _) = flume::unbounded();
    let (wss, _) = flume::unbounded();
    (
        Arc::new(OutboundRouter {
            udp: udp_tx.into(),
            udp_by_local: HashMap::new(),
            udp_dynamic: dynamic,
            tcp,
            tls,
            ws,
            wss,
            sctp: None,
            app: None,
        }),
        udp_rx,
    )
}

fn pool() -> Arc<ConnectionPool> {
    let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
    Arc::new(ConnectionPool::new(
        Arc::new(dashmap::DashMap::new()),
        flume::unbounded().0,
        "127.0.0.1:5060".parse().expect("addr"),
        None,
        None,
        None,
        crate::transport::pool::build_outbound_tls_config(
            None,
            crate::config::TlsMethod::default(),
        )
        .expect("a TLS config"),
    ))
}

fn context(
    outbound: Arc<OutboundRouter>,
    ue_sockets: Option<Arc<UeSockets>>,
    listen_port: u16,
) -> RegistrationLoopContext {
    RegistrationLoopContext {
        outbound,
        local_addr: SocketAddr::from(([127, 0, 0, 1], listen_port)),
        listen_addrs: HashMap::from([(
            Transport::Udp,
            SocketAddr::from(([127, 0, 0, 1], listen_port)),
        )]),
        advertised_addrs: HashMap::new(),
        advertised_address: None,
        hep_sender: None,
        connection_pool: pool(),
        ue_sockets,
        ipsec_manager: None,
        mtu: None,
    }
}

fn install(manager: &RegistrantManager, context: &RegistrationLoopContext) {
    manager.set_egress(RegistrantEgress {
        local_addr: context.local_addr,
        listen_addrs: context.listen_addrs.clone(),
        advertised_addrs: HashMap::new(),
        advertised_address: None,
        hep_sender: None,
    });
}

fn ue_sockets() -> Arc<UeSockets> {
    Arc::new(UeSockets::new(
        flume::unbounded().0,
        Arc::new(TransportAcl::new(Vec::new(), Vec::new())),
        None,
        0,
        Vec::new(),
    ))
}

fn free_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .and_then(|socket| socket.local_addr())
        .map(|addr| addr.port())
        .expect("a free port")
}

fn ip(text: &str) -> IpAddr {
    text.parse().expect("an IP literal")
}

/// Several UEs on loopback addresses of their own: the tick opens their
/// sockets (plain + both protected ports each) and sends every initial
/// REGISTER pinned to its own address.
#[tokio::test]
async fn a_tick_opens_each_ues_sockets_and_registers_it_from_them() {
    let manager = Arc::new(test_support::manager());
    let sockets = ue_sockets();
    let (outbound, _default) = router_with(Some(Arc::clone(&sockets)));
    let port = free_port();
    let context = context(outbound, Some(Arc::clone(&sockets)), port);
    install(&manager, &context);
    for index in 2..5u32 {
        manager
            .try_add(ue(index, Some(ip(&format!("127.0.0.{index}")))))
            .expect("added");
    }
    // One plain entry on the process address, unaffected.
    manager.add(trunk("sip:trunk@carrier.example"));

    run_tick(
        &manager,
        &context,
        manager.egress.get().expect("egress"),
        None,
    );

    assert_eq!(
        sockets.len(),
        15,
        "plain + the three rotating client ports + port_s for three UEs"
    );
    for index in 2..5u32 {
        let own = ip(&format!("127.0.0.{index}"));
        for socket_port in [port, 6100, 6102, 6103, 6101] {
            assert!(sockets.contains(&SocketAddr::new(own, socket_port)));
        }
        assert_eq!(
            manager.state(&impu(index)),
            Some(RegistrantState::Registering)
        );
    }

    // Moving one closes its old sockets on the next tick.
    manager
        .set_local_addr(&impu(2), Some(ip("127.0.0.9")))
        .expect("moved");
    run_tick(
        &manager,
        &context,
        manager.egress.get().expect("egress"),
        None,
    );
    assert!(!sockets.contains_ip(ip("127.0.0.2")));
    assert!(sockets.contains(&SocketAddr::new(ip("127.0.0.9"), 6101)));

    // Removing every UE releases every socket.
    for index in 2..5u32 {
        manager.remove(&impu(index));
    }
    run_tick(
        &manager,
        &context,
        manager.egress.get().expect("egress"),
        None,
    );
    assert!(sockets.is_empty());
}

/// Shutdown keeps every per-UE socket open: the de-REGISTERs leave from them,
/// are retransmitted from them and are answered (a challenge among them) on
/// them. The tick after the de-REGISTERs used to close them all, as the
/// entries were removed, so the answers went nowhere and a retransmission left
/// from the process's address instead.
#[tokio::test]
async fn shutdown_keeps_the_ues_sockets_for_the_de_registers() {
    let manager = Arc::new(test_support::manager());
    let sockets = ue_sockets();
    let (outbound, _default) = router_with(Some(Arc::clone(&sockets)));
    let port = free_port();
    let context = context(Arc::clone(&outbound), Some(Arc::clone(&sockets)), port);
    install(&manager, &context);
    for index in 2..4u32 {
        manager
            .try_add(ue(index, Some(ip(&format!("127.0.0.{index}")))))
            .expect("added");
    }
    tick(&manager, &context);
    for index in 2..4u32 {
        manager.handle_success(&impu(index), 600);
    }
    let open = sockets.len();
    assert!(open >= 2, "the UEs' sockets are open");

    deregister_all(&manager, &outbound);
    tick(&manager, &context);

    assert_eq!(sockets.len(), open, "a socket closed during shutdown");
}

/// The REGISTER of an entry with its own address is handed to the transport
/// pinned to that address; a process-address entry keeps the first listener.
#[tokio::test]
async fn each_register_leaves_pinned_to_its_entrys_address() {
    let manager = Arc::new(test_support::manager());
    let (outbound, sent) = router();
    let context = context(outbound, None, 5070);
    install(&manager, &context);
    manager.add(trunk("sip:trunk@carrier.example"));
    manager
        .try_add(trunk("sip:own@carrier.example").with_local_addr(ip("192.0.2.40")))
        .expect("added");

    run_tick(
        &manager,
        &context,
        manager.egress.get().expect("egress"),
        None,
    );

    let mut sources: Vec<Option<SocketAddr>> = sent
        .try_iter()
        .map(|message| message.source_local_addr)
        .collect();
    sources.sort();
    // Without per-UE socket support the entry with an address cannot bind,
    // so only the process-address entry went out.
    assert_eq!(sources, [Some("127.0.0.1:5070".parse().expect("addr"))]);
    assert_eq!(
        manager.state("sip:own@carrier.example"),
        Some(RegistrantState::Unregistered),
        "an entry that cannot bind waits"
    );
}

#[tokio::test]
async fn an_entry_whose_socket_cannot_bind_sits_the_tick_out() {
    let manager = Arc::new(test_support::manager());
    let sockets = ue_sockets();
    let (outbound, _sent) = router_with(Some(Arc::clone(&sockets)));
    let port = free_port();
    let context = context(outbound, Some(Arc::clone(&sockets)), port);
    install(&manager, &context);
    let blocked = SocketAddr::new(ip("127.0.0.7"), port);
    let holder = std::net::UdpSocket::bind(blocked).expect("held by someone else");
    manager
        .try_add(trunk("sip:blocked@carrier.example").with_local_addr(blocked.ip()))
        .expect("added");

    run_tick(
        &manager,
        &context,
        manager.egress.get().expect("egress"),
        None,
    );
    assert_eq!(
        manager.state("sip:blocked@carrier.example"),
        Some(RegistrantState::Unregistered)
    );

    drop(holder);
    run_tick(
        &manager,
        &context,
        manager.egress.get().expect("egress"),
        None,
    );
    assert_eq!(
        manager.state("sip:blocked@carrier.example"),
        Some(RegistrantState::Registering)
    );
}

/// Five consecutive free UDP ports on loopback, released before returning.
fn free_port_run() -> u16 {
    for _ in 0..200 {
        let base = free_port();
        if base > u16::MAX - 5 {
            continue;
        }
        let held: Vec<std::net::UdpSocket> = (0..5)
            .filter_map(|offset| std::net::UdpSocket::bind(("127.0.0.1", base + offset)).ok())
            .collect();
        if held.len() == 5 {
            return base;
        }
    }
    panic!("no run of five free ports");
}

/// A rotation port of a process-address IMS UE that another socket holds no
/// longer stalls the entry: the tick moves it to a free port, binds that, and
/// the entry registers.
#[tokio::test]
async fn a_process_ue_whose_rotation_port_is_taken_registers_anyway() {
    let manager = Arc::new(test_support::manager());
    let sockets = ue_sockets();
    let (outbound, sent) = router_with(Some(Arc::clone(&sockets)));
    let context = context(outbound, Some(Arc::clone(&sockets)), free_port());
    install(&manager, &context);
    let base = free_port_run();
    let mut entry = ue(1, None);
    entry.ue_ipsec = Some(crate::registrant::UeIpsec::new(
        base,
        base + 1,
        crate::ipsec::IntegrityAlgorithm::HmacSha1,
        crate::ipsec::EncryptionAlgorithm::Null,
    ));
    manager.try_add(entry).expect("added");
    let taken = SocketAddr::new(ip("127.0.0.1"), base + 2);
    let _holder = std::net::UdpSocket::bind(taken).expect("held by someone else");

    run_tick(
        &manager,
        &context,
        manager.egress.get().expect("egress"),
        None,
    );

    assert_eq!(manager.state(&impu(1)), Some(RegistrantState::Registering));
    let moved = SocketAddr::new(ip("127.0.0.1"), base + 4);
    assert!(sockets.contains(&moved), "the replacement port is bound");
    assert!(!sockets.contains(&taken));
    let register = sent.try_recv().expect("the REGISTER");
    assert!(String::from_utf8_lossy(&register.data).contains(&format!("port-c={base};")));
}

#[tokio::test]
async fn a_removed_entry_is_de_registered_from_its_own_address() {
    let manager = Arc::new(test_support::manager());
    let (outbound, sent) = router();
    let context = context(outbound, None, 5070);
    install(&manager, &context);
    manager
        .try_add(trunk("sip:own@carrier.example").with_local_addr(ip("192.0.2.40")))
        .expect("added");
    manager.handle_success("sip:own@carrier.example", 3600);
    manager.remove("sip:own@carrier.example");

    run_tick(
        &manager,
        &context,
        manager.egress.get().expect("egress"),
        None,
    );

    let message = sent.try_recv().expect("the de-REGISTER");
    assert_eq!(
        message.source_local_addr,
        Some("192.0.2.40:5070".parse().expect("addr"))
    );
    // The fetch that goes before the de-REGISTER (no Contact, no Expires).
    let raw = String::from_utf8_lossy(&message.data).into_owned();
    assert!(
        !raw.contains("Expires:") && !raw.contains("Contact:"),
        "{raw}"
    );
}

#[tokio::test]
async fn deregister_all_sends_each_binding_from_its_own_address() {
    let manager = Arc::new(test_support::manager());
    let (outbound, sent) = router();
    let context = context(Arc::clone(&outbound), None, 5070);
    install(&manager, &context);
    manager.add(trunk("sip:process@carrier.example"));
    manager
        .try_add(trunk("sip:own@carrier.example").with_local_addr(ip("192.0.2.40")))
        .expect("added");
    manager.handle_success("sip:process@carrier.example", 3600);
    manager.handle_success("sip:own@carrier.example", 3600);

    assert_eq!(deregister_all(&manager, &outbound), 2);
    let sources: HashSet<Option<SocketAddr>> = sent
        .try_iter()
        .map(|message| message.source_local_addr)
        .collect();
    assert_eq!(
        sources,
        HashSet::from([
            Some("192.0.2.40:5070".parse().expect("addr")),
            Some("127.0.0.1:5070".parse().expect("addr")),
        ])
    );
}

/// The start-rate cap under paused time: never more than the cap in any one
/// second, the longest-overdue entries first, and every entry started in the
/// end.
#[tokio::test(start_paused = true)]
async fn the_loop_ramps_at_the_capped_rate_oldest_first() {
    const CAP: u32 = 10;
    const ENTRIES: u32 = 45;
    let manager = Arc::new(test_support::manager().with_max_registers_per_sec(Some(CAP)));
    let now = std::time::Instant::now();
    for index in 0..ENTRIES {
        let mut entry = trunk(&format!("sip:t{index}@carrier.example"));
        // t0 is the longest overdue.
        entry.next_attempt = now - std::time::Duration::from_secs(u64::from(ENTRIES - index));
        manager.add(entry);
    }
    let (outbound, sent) = router();
    // The loop waits for a transaction layer, as the dispatcher attaches one.
    test_support::attach_untracked_transactions(&manager);
    let started = tokio::time::Instant::now();
    let task = tokio::spawn(registration_loop(
        Arc::clone(&manager),
        context(outbound, None, 5070),
    ));

    let mut arrivals: Vec<(tokio::time::Instant, String)> = Vec::new();
    for _ in 0..(10 * 7) {
        tokio::time::advance(std::time::Duration::from_millis(100)).await;
        tokio::task::yield_now().await;
        for message in sent.try_iter() {
            let raw = String::from_utf8_lossy(&message.data).into_owned();
            let aor = raw
                .lines()
                .find_map(|line| line.strip_prefix("To: <"))
                .and_then(|rest| rest.strip_suffix('>'))
                .expect("a To")
                .to_string();
            arrivals.push((tokio::time::Instant::now(), aor));
        }
    }
    task.abort();

    assert_eq!(arrivals.len(), ENTRIES as usize, "every entry started");
    for (index, (at, _)) in arrivals.iter().enumerate() {
        let in_second = arrivals[index..]
            .iter()
            .take_while(|(later, _)| later.duration_since(*at) < std::time::Duration::from_secs(1))
            .count();
        assert!(
            in_second <= CAP as usize,
            "{in_second} starts within one second"
        );
    }
    let order: Vec<String> = arrivals.into_iter().map(|(_, aor)| aor).collect();
    let expected: Vec<String> = (0..ENTRIES)
        .map(|index| format!("sip:t{index}@carrier.example"))
        .collect();
    assert_eq!(order, expected, "longest overdue first");
    assert!(
        tokio::time::Instant::now().duration_since(started) >= std::time::Duration::from_secs(4)
    );
}

// --- over TCP ----------------------------------------------------------------

/// A registration loop wired as the server wires it for TCP: the router's TCP
/// channel drained by the stream distributor into one pool, and the per-UE
/// sockets' TCP half attached to the same pool and connection map.
struct TcpLoop {
    context: RegistrationLoopContext,
    sockets: Arc<UeSockets>,
    pool: Arc<ConnectionPool>,
    connection_map: Arc<
        dashmap::DashMap<crate::transport::ConnectionId, crate::transport::send_queue::SendQueue>,
    >,
    inbound: flume::Receiver<crate::transport::InboundMessage>,
}

fn tcp_loop(plain_port: u16) -> TcpLoop {
    let (inbound_tx, inbound) = flume::unbounded();
    let connection_map = Arc::new(dashmap::DashMap::new());
    let pool = Arc::new(ConnectionPool::for_tests(
        Arc::clone(&connection_map),
        inbound_tx.clone(),
    ));
    let sockets = Arc::new(UeSockets::new(
        inbound_tx,
        Arc::new(TransportAcl::new(Vec::new(), Vec::new())),
        None,
        0,
        Vec::new(),
    ));
    sockets.attach_tcp(crate::transport::ue_streams::UeTcpContext {
        connection_map: Arc::clone(&connection_map),
        stream_connections: crate::transport::StreamConnections::new(),
        pool: Arc::clone(&pool),
        crlf_pong_tracker: None,
        static_addrs: HashSet::new(),
    });
    let (udp_tx, _udp_rx) = flume::unbounded();
    let (tcp_tx, tcp_rx) = flume::unbounded();
    crate::transport::stream::spawn_outbound_distributor(
        tcp_rx,
        Arc::clone(&connection_map),
        Transport::Tcp,
        Some(Arc::clone(&pool)),
    );
    let outbound = Arc::new(OutboundRouter {
        udp: udp_tx.into(),
        udp_by_local: HashMap::new(),
        udp_dynamic: Some(Arc::clone(&sockets)),
        tcp: tcp_tx,
        tls: flume::unbounded().0,
        ws: flume::unbounded().0,
        wss: flume::unbounded().0,
        sctp: None,
        app: None,
    });
    let mut context = context(outbound, Some(Arc::clone(&sockets)), plain_port);
    context.connection_pool = Arc::clone(&pool);
    TcpLoop {
        context,
        sockets,
        pool,
        connection_map,
        inbound,
    }
}

fn tick(manager: &Arc<RegistrantManager>, context: &RegistrationLoopContext) {
    run_tick(
        manager,
        context,
        manager.egress.get().expect("egress"),
        None,
    );
}

async fn eventually(mut condition: impl FnMut() -> bool) -> bool {
    for _ in 0..300 {
        if condition() {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    condition()
}

/// Read one SIP message (headers, no body) off `stream`.
async fn read_message(stream: &mut tokio::net::TcpStream) -> String {
    use tokio::io::AsyncReadExt;
    let mut received = Vec::new();
    let mut buffer = [0u8; 4096];
    while !received.windows(4).any(|window| window == b"\r\n\r\n") {
        let read =
            tokio::time::timeout(std::time::Duration::from_secs(3), stream.read(&mut buffer))
                .await
                .expect("a message within 3 s")
                .expect("read");
        assert_ne!(read, 0, "closed before a message");
        received.extend_from_slice(&buffer[..read]);
    }
    String::from_utf8_lossy(&received).into_owned()
}

/// Two UEs over TCP, each on a loopback address of its own and the same
/// ports: the tick opens a listener on each one's protected server port, and
/// each initial REGISTER reaches the P-CSCF on a connection from that UE's own
/// address and plain port. The P-CSCF's connection to a UE's protected server
/// port is accepted, its request arrives as received on that port, and the
/// answer, routed by connection id as the dispatcher routes it, goes back on
/// that connection. Removing the UEs closes everything they held.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_ues_register_from_their_own_address_and_take_the_pcscf_connection() {
    use tokio::io::AsyncWriteExt;
    let plain_port = free_port();
    let harness = tcp_loop(plain_port);
    let pcscf = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a P-CSCF");
    let pcscf_address = pcscf.local_addr().expect("its address");
    let manager = Arc::new(test_support::manager());
    install(&manager, &harness.context);
    let addresses = [ip("127.0.0.71"), ip("127.0.0.72")];
    for (index, address) in (1u32..).zip(addresses) {
        let mut entry = ue(index, Some(address));
        entry.transport = Transport::Tcp;
        entry.destination = pcscf_address;
        manager.try_add(entry).expect("a TCP UE");
    }

    tick(&manager, &harness.context);
    for address in addresses {
        assert!(harness
            .sockets
            .contains_tcp(&SocketAddr::new(address, 6101)));
        assert!(
            !harness.sockets.contains(&SocketAddr::new(address, 6101)),
            "no UDP socket"
        );
    }

    // Each REGISTER on its own connection, from its own plain port.
    let mut registered_from = HashSet::new();
    let mut held = Vec::new();
    for _ in addresses {
        let (mut connection, peer) =
            tokio::time::timeout(std::time::Duration::from_secs(3), pcscf.accept())
                .await
                .expect("a connection within 3 s")
                .expect("accepted");
        let register = read_message(&mut connection).await;
        assert!(register.starts_with("REGISTER "), "{register}");
        assert!(
            register.contains(&format!("Via: SIP/2.0/TCP {peer};")),
            "Via names the source: {register}"
        );
        assert!(register.contains(";transport=tcp"), "{register}");
        registered_from.insert(peer);
        held.push(connection);
    }
    let expected: HashSet<SocketAddr> = addresses
        .iter()
        .map(|address| SocketAddr::new(*address, plain_port))
        .collect();
    assert_eq!(registered_from, expected);

    // The P-CSCF's connection to UE 1's protected server port.
    let ue_server = SocketAddr::new(addresses[0], 6101);
    let mut towards_ue = tokio::net::TcpStream::connect(ue_server)
        .await
        .expect("the UE listens");
    let request = concat!(
        "OPTIONS sip:001010000000001@127.0.0.71:6101 SIP/2.0\r\n",
        "Via: SIP/2.0/TCP 127.0.0.1:5066;branch=z9hG4bK-mt-1\r\n",
        "Max-Forwards: 70\r\n",
        "From: <sip:pcscf.ims.mnc01.mcc001.3gppnetwork.org>;tag=p1\r\n",
        "To: <sip:001010000000001@ims.mnc01.mcc001.3gppnetwork.org>\r\n",
        "Call-ID: tcp-mt@example.test\r\n",
        "CSeq: 1 OPTIONS\r\n",
        "Content-Length: 0\r\n",
        "\r\n",
    );
    towards_ue
        .write_all(request.as_bytes())
        .await
        .expect("written");
    let inbound = loop {
        let message = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            harness.inbound.recv_async(),
        )
        .await
        .expect("the request arrives")
        .expect("open");
        if message.local_addr == ue_server {
            break message;
        }
    };
    assert_eq!(inbound.transport, Transport::Tcp);
    assert_eq!(
        manager.find_by_local(crate::registrant::address::LocalAddrQuery::Socket(
            ue_server
        )),
        Some(impu(1))
    );
    harness
        .context
        .outbound
        .send(OutboundMessage {
            relayed: false,
            connection_id: inbound.connection_id,
            transport: Transport::Tcp,
            destination: inbound.remote_addr,
            data: bytes::Bytes::from_static(b"SIP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n"),
            source_local_addr: Some(ue_server),
            server_name: None,
            verify_server: None,
            followups: None,
        })
        .expect("sent");
    let answer = read_message(&mut towards_ue).await;
    assert!(answer.starts_with("SIP/2.0 200 OK"), "{answer}");

    // Removed: the next tick closes the listeners, the accepted connection
    // and the UEs' own connections.
    for index in 1..=2u32 {
        manager.remove(&impu(index));
    }
    tick(&manager, &harness.context);
    assert!(
        eventually(|| harness.sockets.tcp_len() == (0, 0)
            && addresses
                .iter()
                .all(|address| harness.pool.connections_bound_on(*address) == 0))
        .await,
        "listeners/accepted {:?}",
        harness.sockets.tcp_len()
    );
    assert!(eventually(|| harness.connection_map.is_empty()).await);
}

/// The `Expires` of every REGISTER on the wire, by To AoR.
fn expires_by_aor(sent: &flume::Receiver<OutboundMessage>) -> Vec<(String, u32)> {
    sent.try_iter()
        .map(|message| {
            let parsed = crate::sip::parser::parse_sip_message_bytes(&message.data)
                .expect("a REGISTER that parses");
            let to = parsed.headers.get("To").cloned().expect("a To");
            let expires = parsed
                .headers
                .get("Expires")
                .and_then(|value| value.trim().parse().ok())
                // A fetch (the first request of a digest entry's clearing,
                // RFC 3261 §10.2.3) carries none and registers nothing.
                .unwrap_or(0);
            (
                to.trim_matches(|c| c == '<' || c == '>').to_string(),
                expires,
            )
        })
        .collect()
}

/// Shutdown clears every binding once and starts nothing afterwards: not the
/// refresh tick, not a failure retry, not the trunks a source reconcile or a
/// script adds back, not a forced refresh. A process that registers again on
/// its way out leaves the registrar holding a binding (and an IMS UE's P-CSCF a
/// security association) that its successor then registers over afresh.
#[tokio::test]
async fn shutdown_de_registers_each_entry_once_and_never_registers_again() {
    const ENTRIES: u32 = 8;
    const FAILED: &str = "sip:failed@carrier.example";
    let manager = Arc::new(test_support::manager());
    let (outbound, sent) = router();
    let context = context(Arc::clone(&outbound), None, 5070);
    install(&manager, &context);
    let aors: Vec<String> = (0..ENTRIES)
        .map(|index| format!("sip:trunk{index}@carrier.example"))
        .collect();
    for aor in &aors {
        manager.add(trunk(aor));
        manager.handle_success(aor, 3600);
        // Its refresh is due on the next tick.
        test_support::make_due(&manager, aor);
    }
    // And one whose last attempt failed, its retry due now.
    manager.add(trunk(FAILED));
    manager.handle_failure(FAILED, 503, Some(Duration::ZERO));

    assert_eq!(deregister_all(&manager, &outbound), ENTRIES as usize);

    // What the process does while it drains: the source reconcile and a script
    // put the trunks back, a refresh is forced, and the tick fires.
    for aor in aors.iter().map(String::as_str).chain([FAILED]) {
        manager.add(trunk(aor));
        manager.refresh(aor);
    }
    for _ in 0..3 {
        tick(&manager, &context);
    }

    let wire = expires_by_aor(&sent);
    for aor in &aors {
        let de_registers = wire
            .iter()
            .filter(|(to, expires)| to == aor && *expires == 0)
            .count();
        assert_eq!(de_registers, 1, "{aor}: {wire:?}");
    }
    let registers: Vec<&(String, u32)> = wire.iter().filter(|(_, expires)| *expires > 0).collect();
    assert!(
        registers.is_empty(),
        "registered after shutdown: {registers:?}"
    );
}

/// A removed entry de-registers once and is never registered again: not by
/// the tick, not by a forced refresh.
#[tokio::test]
async fn a_removed_entry_de_registers_once_and_never_re_registers() {
    const AOR: &str = "sip:removed@carrier.example";
    let manager = Arc::new(test_support::manager());
    let (outbound, sent) = router();
    let context = context(outbound, None, 5070);
    install(&manager, &context);
    manager.add(trunk(AOR));
    manager.handle_success(AOR, 3600);
    test_support::make_due(&manager, AOR);

    manager.remove(AOR);
    assert!(!manager.refresh(AOR));
    for _ in 0..3 {
        tick(&manager, &context);
    }

    assert_eq!(expires_by_aor(&sent), vec![(AOR.to_string(), 0)]);
}

/// Shutdown stops the source reconcile before it reads the source: a pass
/// already scheduled when the shutdown began would otherwise add every trunk
/// back.
#[tokio::test]
async fn a_reconcile_after_shutdown_reads_nothing_and_adds_nothing() {
    use crate::registrant::source::{
        reconcile_once, HttpSource, ReconcileReport, RegistrantSource,
    };
    let manager = Arc::new(test_support::manager());
    let (outbound, _sent) = router();
    // An address nothing listens on (RFC 5737): a read would fail.
    let source = RegistrantSource::Http(
        HttpSource::new(crate::config::RegistrantHttpConfig {
            url: "http://192.0.2.1:1/registrants".to_string(),
            refresh_secs: 30,
            timeout_ms: 50,
            auth_header: None,
            lookup_url: None,
            oauth2: None,
        })
        .expect("the HTTP client builds"),
    );

    deregister_all(&manager, &outbound);
    let report = reconcile_once(&manager, &source).await;

    assert_eq!(report, Ok(ReconcileReport::default()));
    assert!(manager.is_empty());
}

// --- over the MTU on an SA set -------------------------------------------------
//
// A UDP IMS UE's REGISTER over its SA set that is over the MTU goes over TCP on
// that set (RFC 3261 clause 18.1.1; TS 33.203 clause 7.1; TS 24.229 clause
// 5.1.1.2.2 1 b). Driven through the loop's tick against a P-CSCF on loopback
// that listens on the same port for UDP and TCP, with the UE on an address of
// its own on 127.0.0.0/8.

/// A P-CSCF's protected server port: UDP and TCP on one loopback port, the TCP
/// half optional.
async fn pcscf_ports(tcp: bool) -> (tokio::net::UdpSocket, Option<tokio::net::TcpListener>) {
    // A port free for both, whichever protocol is asked first.
    for _ in 0..100 {
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("a P-CSCF UDP port");
        let address = udp.local_addr().expect("its address");
        if !tcp {
            return (udp, None);
        }
        if let Ok(listener) = tokio::net::TcpListener::bind(address).await {
            return (udp, Some(listener));
        }
    }
    panic!("no loopback port free for both UDP and TCP");
}

/// A UDP IMS UE on `ue_ip` registered through `pcscf` over an established SA
/// set, due now, with `body_len` bytes of REGISTER body.
fn registered_over_a_set(
    manager: &RegistrantManager,
    index: u32,
    ue_ip: IpAddr,
    pcscf: SocketAddr,
    body_len: usize,
) -> String {
    let mut entry = ue(index, Some(ue_ip));
    entry.destination = pcscf;
    if body_len > 0 {
        entry = entry.with_register_extras(
            crate::registrant::register_extras::RegisterExtras::new(
                Some(("text/plain".to_string(), vec![b'x'; body_len])),
                Vec::new(),
            )
            .expect("extras"),
        );
    }
    manager.try_add(entry).expect("added");
    let aor = impu(index);
    crate::registrant::rotate_sa_set_against(
        manager,
        &aor,
        &format!(
            "ipsec-3gpp; alg=hmac-sha-1-96; ealg=null; spi-c=55555; spi-s=66666; \
             port-c=5064; port-s={}",
            pcscf.port()
        ),
    );
    manager.handle_success(&aor, 600);
    test_support::make_due(manager, &aor);
    aor
}

async fn datagram(socket: &tokio::net::UdpSocket) -> Option<(String, SocketAddr)> {
    let mut buffer = vec![0u8; 65535];
    let (length, from) = tokio::time::timeout(
        std::time::Duration::from_millis(1500),
        socket.recv_from(&mut buffer),
    )
    .await
    .ok()?
    .ok()?;
    Some((
        String::from_utf8_lossy(&buffer[..length]).into_owned(),
        from,
    ))
}

/// Over the threshold: the refresh leaves over TCP from the protected client
/// port of the set to the P-CSCF's protected server port, its Via says TCP,
/// and nothing goes over UDP. Before: it went UDP, fragmented.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_over_mtu_refresh_goes_over_tcp_from_the_protected_client_port() {
    let (udp, listener) = pcscf_ports(true).await;
    let listener = listener.expect("TCP");
    let pcscf = listener.local_addr().expect("its address");
    let mut harness = tcp_loop(free_port());
    harness.context.mtu = Some(1280);
    let manager = Arc::new(test_support::manager());
    install(&manager, &harness.context);
    let ue_ip = ip("127.0.0.78");
    let aor = registered_over_a_set(&manager, 1, ue_ip, pcscf, 1500);
    let held = manager.ue_egress(&aor, ue_ip).expect("a set").local;
    assert_eq!(held.port(), 6100);

    tick(&manager, &harness.context);

    let (mut connection, peer) =
        tokio::time::timeout(std::time::Duration::from_secs(3), listener.accept())
            .await
            .expect("the UE connects")
            .expect("accepted");
    assert_eq!(peer, held, "from the set's protected client port");
    let register = read_message(&mut connection).await;
    assert!(register.starts_with("REGISTER "), "{register}");
    assert!(
        register.contains("Via: SIP/2.0/TCP 127.0.0.78:6101;branch=z9hG4bK-reg-"),
        "{register}"
    );
    assert!(register.contains("Security-Verify:"), "{register}");
    assert!(datagram(&udp).await.is_none(), "nothing over UDP as well");
    assert_eq!(manager.state(&aor), Some(RegistrantState::Registering));
    assert!(harness.pool.has_live_from(held, pcscf), "kept for the next");
    harness.inbound.drain().for_each(drop);
}

/// Under the threshold, or with no MTU, it stays UDP, from the same port, and
/// no connection is opened.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_under_threshold_refresh_stays_udp_from_the_protected_client_port() {
    for (index, body_len, mtu) in [(1u32, 0usize, Some(1280u16)), (2, 1500, None)] {
        let (udp, listener) = pcscf_ports(true).await;
        let listener = listener.expect("TCP");
        let pcscf = listener.local_addr().expect("its address");
        let mut harness = tcp_loop(free_port());
        harness.context.mtu = mtu;
        let manager = Arc::new(test_support::manager());
        install(&manager, &harness.context);
        let ue_ip = ip(&format!("127.0.0.{}", 90 + index));
        let aor = registered_over_a_set(&manager, index, ue_ip, pcscf, body_len);
        let held = manager.ue_egress(&aor, ue_ip).expect("a set").local;

        tick(&manager, &harness.context);

        let (register, from) = datagram(&udp).await.expect("a datagram");
        assert!(register.starts_with("REGISTER "), "{register}");
        assert!(register.contains("Via: SIP/2.0/UDP "), "{register}");
        assert_eq!(from, held, "from the protected client port");
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(300), listener.accept())
                .await
                .is_err(),
            "body {body_len}, mtu {mtu:?}: no connection"
        );
        assert!(!harness.pool.has_live_from(held, pcscf));
        harness.inbound.drain().for_each(drop);
    }
}

/// A P-CSCF with nothing listening for TCP refuses the connection: the REGISTER
/// goes over UDP instead (RFC 3261 clause 18.1.1), from the same port, and the
/// entry is still registering.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_connection_sends_the_over_mtu_refresh_over_udp() {
    let (udp, _) = pcscf_ports(false).await;
    let pcscf = udp.local_addr().expect("its address");
    let mut harness = tcp_loop(free_port());
    harness.context.mtu = Some(1280);
    let manager = Arc::new(test_support::manager());
    install(&manager, &harness.context);
    let ue_ip = ip("127.0.0.79");
    let aor = registered_over_a_set(&manager, 1, ue_ip, pcscf, 1500);
    let held = manager.ue_egress(&aor, ue_ip).expect("a set").local;

    tick(&manager, &harness.context);

    let (register, from) = datagram(&udp).await.expect("the UDP retry");
    assert!(register.starts_with("REGISTER "), "{register}");
    assert!(register.contains("Via: SIP/2.0/UDP "), "{register}");
    assert!(register.len() > 1500, "the whole request, not a fragment");
    assert_eq!(from, held);
    assert_eq!(manager.state(&aor), Some(RegistrantState::Registering));
    assert!(!harness.pool.has_live_from(held, pcscf));
    harness.inbound.drain().for_each(drop);
}

/// Leak gate: refresh over TCP and go away, over and over: no pooled
/// connection from the UE's address, listener or accepted connection is left.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn over_mtu_register_cycles_leave_no_connection_behind() {
    let (_udp, listener) = pcscf_ports(true).await;
    let listener = listener.expect("TCP");
    let pcscf = listener.local_addr().expect("its address");
    let mut harness = tcp_loop(free_port());
    harness.context.mtu = Some(1280);
    let manager = Arc::new(test_support::manager());
    install(&manager, &harness.context);
    let ue_ip = ip("127.0.0.88");
    let mut held = Vec::new();
    for cycle in 0..10 {
        let aor = registered_over_a_set(&manager, 1, ue_ip, pcscf, 1500);
        tick(&manager, &harness.context);
        let (connection, _) =
            tokio::time::timeout(std::time::Duration::from_secs(3), listener.accept())
                .await
                .unwrap_or_else(|_| panic!("cycle {cycle}: the UE connects"))
                .expect("accepted");
        held.push(connection);
        assert!(
            eventually(|| harness.pool.connections_bound_on(ue_ip) == 1).await,
            "cycle {cycle}: the UE's connection is pooled"
        );

        manager.remove(&aor);
        // Past the wait for the de-REGISTER's answer, as a tick after it.
        manager.expire_teardowns(std::time::Instant::now() + std::time::Duration::from_secs(60));
        tick(&manager, &harness.context);
        assert!(
            eventually(|| harness.pool.connections_bound_on(ue_ip) == 0
                && harness.sockets.tcp_len() == (0, 0))
            .await,
            "cycle {cycle}: pool {}, listeners {:?}",
            harness.pool.connections_bound_on(ue_ip),
            harness.sockets.tcp_len()
        );
        harness.inbound.drain().for_each(drop);
    }
    assert!(eventually(|| harness.connection_map.is_empty()).await);
}

/// The hold runs out while the over-MTU REGISTER's TCP connection opens: the
/// task checks the entry once more before it sends, and sends nothing.
#[tokio::test]
async fn an_over_mtu_refresh_is_not_sent_when_its_hold_runs_out_while_it_connects() {
    use tokio::io::AsyncReadExt;
    let (udp, listener) = pcscf_ports(true).await;
    let listener = listener.expect("TCP");
    let pcscf = listener.local_addr().expect("its address");
    let mut harness = tcp_loop(free_port());
    harness.context.mtu = Some(1280);
    let manager = Arc::new(test_support::manager());
    install(&manager, &harness.context);
    let aor = registered_over_a_set(&manager, 1, ip("127.0.0.81"), pcscf, 1500);
    if let Some(mut entry) = manager.entries.get_mut(&aor) {
        entry.origin = crate::registrant::EntryOrigin::Source;
    }
    manager.set_source_hold(&aor, Some(30));
    manager.record_source_read();
    manager.record_source_unreadable();

    // Builds the REGISTER and queues the task that connects and sends it; the
    // task does not run until this test awaits.
    tick(&manager, &harness.context);
    manager.source_unreadable_since(std::time::Duration::from_secs(60));

    if let Ok(Ok((mut connection, _))) =
        tokio::time::timeout(std::time::Duration::from_secs(2), listener.accept()).await
    {
        let mut buffer = [0u8; 1024];
        let read = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            connection.read(&mut buffer),
        )
        .await;
        assert!(
            !matches!(read, Ok(Ok(length)) if length > 0),
            "no REGISTER over the connection"
        );
    }
    assert!(datagram(&udp).await.is_none(), "nothing over UDP either");
    assert!(manager.is_empty(), "the entry stood down");
    harness.inbound.drain().for_each(drop);
}
