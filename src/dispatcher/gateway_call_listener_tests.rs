//! `gateway.groups[].listener`: a call toward the group leaves from that
//! listener and keeps it for the dialog's life.
//!
//! The shape: a TLS listener phones register on (the default TLS identity) and
//! a second TLS listener a trunk peer admits only by its FQDN. A call dialled
//! to the trunk opens its connection from the trunk listener and names its
//! `advertise`; so do the ACK of its 2xx and every request siphon sends on the
//! dialog afterwards, also when it goes to the callee's Contact over a new
//! connection.
//!
//! Real TLS peers on loopback addresses, so the assertions are on what a peer
//! receives and on the address the connection came from: the phones' listener
//! is on 127.0.0.1, the trunk listener on 127.0.0.2, and an unpinned
//! connection to a loopback peer leaves from 127.0.0.1.

use super::test_dispatcher::{test_dispatcher_with_script, TestDispatcher};
use super::*;
use crate::transport::outbound_tls::tests::{
    dns, ensure_crypto_provider, ip, leaf, test_ca, trusting, Leaf,
};
use crate::transport::outbound_tls::ServerVerification;
use crate::transport::AdvertisedAddress;
use std::sync::Mutex as StdMutex;
use std::time::Duration;
use tokio::io::AsyncReadExt;

/// The phones' TLS listener: the default TLS identity.
pub(super) const PHONES: &str = "127.0.0.1:15061";
pub(super) const PHONES_NAME: &str = "phones.example.test:5061";
/// The trunk-facing TLS listener, the group's `listener`.
pub(super) const TRUNK: &str = "127.0.0.2:15068";
pub(super) const TRUNK_NAME: &str = "sbc.example.test:5068";
/// The caller, over UDP.
pub(super) const CALLER: &str = "192.0.2.10:5060";
const SIP_CALL_ID: &str = "gateway-listener@192.0.2.10";

pub(super) fn addr(value: &str) -> SocketAddr {
    value.parse().expect("a literal address")
}

/// Each connection a [`Recorder`] accepted: where it came from, and its bytes.
type Connections = Arc<StdMutex<Vec<(SocketAddr, Arc<StdMutex<Vec<u8>>>)>>>;

/// A TLS peer that keeps every connection's bytes with the address the
/// connection came from.
pub(super) struct Recorder {
    pub(super) address: SocketAddr,
    connections: Connections,
}

pub(super) async fn recorder(ip: &str, leaf: &Leaf) -> Recorder {
    use tokio_rustls::rustls::ServerConfig;
    ensure_crypto_provider();
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![leaf.der.clone()], leaf.key.clone_key())
        .expect("server config");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind(format!("{ip}:0"))
        .await
        .expect("bind");
    let address = listener.local_addr().expect("local addr");
    let connections: Connections = Arc::default();
    let accepted = Arc::clone(&connections);
    tokio::spawn(async move {
        loop {
            let Ok((tcp, from)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            let buffer: Arc<StdMutex<Vec<u8>>> = Arc::default();
            accepted
                .lock()
                .expect("not poisoned")
                .push((from, Arc::clone(&buffer)));
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut chunk = vec![0u8; 8192];
                while let Ok(read) = stream.read(&mut chunk).await {
                    if read == 0 {
                        return;
                    }
                    buffer
                        .lock()
                        .expect("not poisoned")
                        .extend_from_slice(&chunk[..read]);
                }
            });
        }
    });
    Recorder {
        address,
        connections,
    }
}

impl Recorder {
    /// How many connections the peer has accepted.
    pub(super) fn connection_count(&self) -> usize {
        self.connections.lock().expect("not poisoned").len()
    }

    /// Every message received so far, with the address its connection came from.
    fn received(&self) -> Vec<(SocketAddr, SipMessage)> {
        let connections = self.connections.lock().expect("not poisoned");
        let mut received = Vec::new();
        for (from, buffer) in connections.iter() {
            let bytes = buffer.lock().expect("not poisoned").clone();
            for message in split_messages(&bytes) {
                received.push((*from, message));
            }
        }
        received
    }

    /// The first `method` request received, once it has arrived.
    pub(super) async fn request(&self, method: &str) -> (SocketAddr, SipMessage) {
        for _ in 0..100 {
            let found = self.received().into_iter().find(|(_, message)| {
                message.method().map(|method| method.as_str()) == Some(method)
            });
            if let Some(found) = found {
                return found;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let seen: Vec<String> = self
            .received()
            .iter()
            .map(|(from, message)| format!("{from} {:?}", message.method()))
            .collect();
        panic!("no {method} reached {}: {seen:?}", self.address);
    }
}

/// The SIP messages in a stream's bytes, framed on `Content-Length`.
pub(super) fn split_messages(mut bytes: &[u8]) -> Vec<SipMessage> {
    let mut messages = Vec::new();
    while let Some(end) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
        let head = String::from_utf8_lossy(&bytes[..end]).to_ascii_lowercase();
        let length: usize = head
            .lines()
            .find_map(|line| line.strip_prefix("content-length:"))
            .and_then(|value| value.trim().parse().ok())
            .unwrap_or(0);
        let total = end + 4 + length;
        if bytes.len() < total {
            break;
        }
        messages.push(parse_sip_message_bytes(&bytes[..total]).expect("a message that parses"));
        bytes = &bytes[total..];
    }
    messages
}

pub(super) fn top_via(message: &SipMessage) -> String {
    message
        .headers
        .get_all("Via")
        .and_then(|vias| vias.first().cloned())
        .expect("a Via")
}

fn contact_of(message: &SipMessage) -> String {
    message.headers.get("Contact").cloned().expect("a Contact")
}

/// A B2BUA with both TLS listeners and a UDP listener for the caller, dialling
/// the trunk through `gateway`, a destination of the group `trunk` whose
/// `listener` is `group_listener`. The INVITE goes to that first hop and the
/// dialog to the callee's Contact, as with a gateway destination behind an
/// outbound `proxy`.
struct Node {
    state: Arc<DispatcherState>,
    udp: flume::Receiver<OutboundMessage>,
    /// What the pool's connections read: kept open so a reader does not end.
    _inbound: flume::Receiver<InboundMessage>,
}

fn node(gateway: SocketAddr, group_listener: Option<SocketAddr>) -> Node {
    node_verifying(gateway, group_listener, None)
}

/// [`node`] whose TLS sends verify the server against `verification`.
fn node_verifying(
    gateway: SocketAddr,
    group_listener: Option<SocketAddr>,
    verification: Option<&ServerVerification>,
) -> Node {
    let script = format!(
        concat!(
            "from siphon import b2bua\n\n",
            "@b2bua.on_invite\n",
            "def on_invite(call):\n",
            "    call.dial(\"sip:+15550100042@trunk.example.test;transport=tls\",\n",
            "              next_hop=\"sip:{gateway};transport=tls\")\n",
            "\n",
            "@b2bua.on_refer\n",
            "def on_refer(call):\n",
            "    call.accept_refer(mode=\"transparent\")\n",
        ),
        gateway = gateway,
    );
    let TestDispatcher { mut state, udp } = test_dispatcher_with_script(&script);
    let inbound = trunk_and_phones(&mut state, gateway, group_listener, verification);
    Node {
        state: Arc::new(state),
        udp,
        _inbound: inbound,
    }
}

/// Give `state` the phones' and the trunk's TLS listeners, a UDP listener for
/// the caller, the group `trunk` with `gateway` as its destination and
/// `group_listener` as its `listener`, and TLS egress as a running node wires
/// it ([`wire_tls_egress`]), verifying servers against `verification` when
/// given.
pub(super) fn trunk_and_phones(
    state: &mut DispatcherState,
    gateway: SocketAddr,
    group_listener: Option<SocketAddr>,
    verification: Option<&ServerVerification>,
) -> flume::Receiver<InboundMessage> {
    let udp_listener = state.local_addr;
    state.listen_addrs = std::collections::HashMap::from([
        (Transport::Udp, udp_listener),
        (Transport::Tls, addr(PHONES)),
    ]);
    state.advertised_addrs =
        std::collections::HashMap::from([(Transport::Tls, "phones.example.test".to_string())]);
    state.advertised_ports = std::collections::HashMap::from([(Transport::Tls, 5061)]);
    state.listener_registry = crate::transport::ListenerRegistry::from_entries(vec![
        (Transport::Udp, udp_listener, None),
        (
            Transport::Tls,
            addr(PHONES),
            Some(AdvertisedAddress::parse(PHONES_NAME).expect("valid")),
        ),
        (
            Transport::Tls,
            addr(TRUNK),
            Some(AdvertisedAddress::parse(TRUNK_NAME).expect("valid")),
        ),
    ]);
    let manager = crate::gateway::DispatcherManager::new();
    manager.add_group(
        crate::gateway::DispatcherGroup::new(
            "trunk".to_string(),
            crate::gateway::Algorithm::Weighted,
            vec![crate::gateway::Destination::new(
                format!("sip:{gateway};transport=tls"),
                gateway,
                Transport::Tls,
                1,
                1,
            )],
        )
        .with_listener(group_listener),
    );
    state.gateway = Some(Arc::new(manager));
    wire_tls_egress(state, verification)
}

/// Wire TLS egress as a running node does: the TLS channel read by the
/// outbound distributor, which falls back to a pool that records its
/// connections in the node's stream-connection registry, and a UAC (the
/// prober) that sends through the same channel and pool. With `verification`
/// the pool verifies servers as `tls.verify_server` / `tls.server_ca` make it.
pub(super) fn wire_tls_egress(
    state: &mut DispatcherState,
    verification: Option<&ServerVerification>,
) -> flume::Receiver<InboundMessage> {
    let (inbound_tx, inbound) = flume::unbounded();
    let connection_map = Arc::new(DashMap::new());
    let mut pool = crate::transport::pool::ConnectionPool::new(
        Arc::clone(&connection_map),
        inbound_tx,
        state.local_addr,
        None,
        Some(state.stream_connections.clone()),
        None,
        crate::transport::pool::build_outbound_tls_config(
            None,
            crate::config::TlsMethod::default(),
        )
        .expect("an outbound TLS config"),
    );
    if let Some(verification) = verification {
        pool = pool.with_tls_configs(
            crate::transport::outbound_tls::build_outbound_tls_configs(
                None,
                crate::config::TlsMethod::default(),
                verification,
            )
            .expect("outbound TLS configs"),
        );
    }
    let pool = Arc::new(pool);
    let (tls_sender, tls_receiver) = flume::unbounded();
    crate::transport::stream::spawn_outbound_distributor(
        tls_receiver,
        connection_map,
        Transport::Tls,
        Some(Arc::clone(&pool)),
    );
    let outbound = Arc::new(OutboundRouter {
        udp: state.outbound.udp.clone(),
        udp_by_local: std::collections::HashMap::new(),
        udp_dynamic: None,
        tcp: state.outbound.tcp.clone(),
        tls: tls_sender,
        ws: state.outbound.ws.clone(),
        wss: state.outbound.wss.clone(),
        sctp: state.outbound.sctp.clone(),
        app: state.outbound.app.clone(),
    });
    state.uac_sender = Arc::new(
        UacSender::new(
            Arc::clone(&outbound),
            state.local_addr,
            state.listen_addrs.clone(),
            state.advertised_addrs.clone(),
            None,
            None,
            Arc::clone(&state.identity),
        )
        .with_over_mtu(Arc::clone(&pool), None)
        .with_listeners(
            state.listener_registry.clone(),
            state.stream_connections.clone(),
        ),
    );
    state.outbound = outbound;
    state.connection_pool = pool;
    inbound
}

impl Node {
    /// The caller's initial INVITE, handled as the dispatcher handles it.
    fn caller_calls(&self) {
        let raw = caller_invite();
        let inbound = self.inbound_from_caller(&raw);
        let message = parse_sip_message_bytes(raw.as_bytes()).expect("the request parses");
        tokio::task::block_in_place(|| handle_b2bua_invite(inbound, message, &self.state));
    }

    fn inbound_from_caller(&self, raw: &str) -> InboundMessage {
        InboundMessage {
            client_transport: None,
            connection_id: ConnectionId::default(),
            transport: Transport::Udp,
            local_addr: self.state.local_addr,
            remote_addr: addr(CALLER),
            data: Bytes::from(raw.to_string()),
        }
    }

    /// The caller's in-dialog request `raw`, handled as the dispatcher handles it.
    fn caller_sends(&self, raw: &str) {
        let message = parse_sip_message_bytes(raw.as_bytes()).expect("the request parses");
        let method = message.method().expect("a request").as_str().to_string();
        let inbound = self.inbound_from_caller(raw);
        tokio::task::block_in_place(|| {
            super::request::handle_request(inbound, message, method, &self.state)
        });
    }

    /// The To tag siphon gave the caller's dialog, off the 200 it sent.
    fn callers_to(&self) -> String {
        while let Ok(sent) = self.udp.try_recv() {
            let frames = std::iter::once(sent.data).chain(sent.followups.unwrap_or_default());
            for frame in frames {
                let message = parse_sip_message_bytes(&frame).expect("parses");
                if message.status_code() == Some(200) {
                    return message.headers.get("To").cloned().expect("a To");
                }
            }
        }
        panic!("the caller got no 200");
    }
}

fn caller_invite() -> String {
    format!(
        concat!(
            "INVITE sip:+15550100042@example.com SIP/2.0\r\n",
            "Via: SIP/2.0/UDP {caller};branch=z9hG4bK-caller-1\r\n",
            "Max-Forwards: 70\r\n",
            "From: <sip:15550100001@example.com>;tag=caller-tag\r\n",
            "To: <sip:+15550100042@example.com>\r\n",
            "Call-ID: {call_id}\r\n",
            "CSeq: 1 INVITE\r\n",
            "Contact: <sip:15550100001@{caller}>\r\n",
            "Content-Length: 0\r\n",
            "\r\n",
        ),
        caller = CALLER,
        call_id = SIP_CALL_ID,
    )
}

/// The caller's in-dialog `method` request, CSeq `cseq`, on the dialog `to`
/// names.
fn caller_in_dialog(method: &str, cseq: u32, to: &str) -> String {
    caller_in_dialog_with(method, cseq, to, "")
}

/// [`caller_in_dialog`] with `headers` added.
fn caller_in_dialog_with(method: &str, cseq: u32, to: &str, headers: &str) -> String {
    format!(
        concat!(
            "{method} sip:siphon@127.0.0.1 SIP/2.0\r\n",
            "Via: SIP/2.0/UDP {caller};branch=z9hG4bK-caller-{cseq}\r\n",
            "Max-Forwards: 70\r\n",
            "From: <sip:15550100001@example.com>;tag=caller-tag\r\n",
            "To: {to}\r\n",
            "Call-ID: {call_id}\r\n",
            "CSeq: {cseq} {method}\r\n",
            "Contact: <sip:15550100001@{caller}>\r\n",
            "{headers}",
            "Content-Length: 0\r\n",
            "\r\n",
        ),
        method = method,
        caller = CALLER,
        cseq = cseq,
        to = to,
        headers = headers,
        call_id = SIP_CALL_ID,
    )
}

/// The callee's `status_line` response to `invite`, its Contact at `contact`,
/// `headers` added.
pub(super) fn callee_response(
    invite: &SipMessage,
    status_line: &str,
    contact: SocketAddr,
    headers: &str,
) -> SipMessage {
    let header = |name: &str| invite.headers.get(name).cloned().expect("a header");
    let mut raw = format!("SIP/2.0 {status_line}\r\n{headers}");
    for via in invite.headers.get_all("Via").cloned().unwrap_or_default() {
        raw.push_str(&format!("Via: {via}\r\n"));
    }
    raw.push_str(&format!("From: {}\r\n", header("From")));
    raw.push_str(&format!("To: {};tag=callee-tag\r\n", header("To")));
    raw.push_str(&format!("Call-ID: {}\r\n", header("Call-ID")));
    raw.push_str(&format!("CSeq: {}\r\n", header("CSeq")));
    raw.push_str(&format!(
        "Contact: <sip:callee@{contact};transport=tls>\r\n"
    ));
    raw.push_str("Content-Length: 0\r\n\r\n");
    parse_sip_message_bytes(raw.as_bytes()).expect("parses")
}

/// The callee at `gateway` answers the B-leg `invite` with a 200 whose Contact
/// is `contact`.
fn callee_answers(node: &Node, invite: &SipMessage, gateway: SocketAddr, contact: SocketAddr) {
    callee_responds(
        node,
        invite,
        gateway,
        callee_response(invite, "200 OK", contact, ""),
    );
}

/// The callee at `gateway` sends `response` to the B-leg `invite`.
fn callee_responds(
    node: &Node,
    invite: &SipMessage,
    gateway: SocketAddr,
    mut response: SipMessage,
) {
    let status_code = response.status_code().expect("a response");
    let call_id = node
        .state
        .call_actors
        .find_by_sip_call_id(SIP_CALL_ID)
        .expect("the call is up");
    let branch = super::lcr_ring_timeout_tests::top_via_branch(invite);
    let handled = tokio::task::block_in_place(|| {
        handle_b2bua_response(
            &call_id,
            &branch,
            &mut response,
            status_code,
            gateway,
            &node.state,
        )
    });
    assert!(handled, "the call was gone when the {status_code} arrived");
}

/// The first `method` request either peer received, once it has arrived.
async fn either(first: &Recorder, second: &Recorder, method: &str) -> (SocketAddr, SipMessage) {
    for _ in 0..100 {
        for recorder in [first, second] {
            if let Some(found) = recorder
                .received()
                .into_iter()
                .find(|(_, message)| message.method().map(|method| method.as_str()) == Some(method))
            {
                return found;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("no {method} reached either peer");
}

/// Assert `message`, received over a connection from `from`, left from the
/// trunk listener and names it in its top Via, and in its Contact when it
/// carries one.
pub(super) fn names_the_trunk_listener(what: &str, from: SocketAddr, message: &SipMessage) {
    left_from_the_trunk_listener(what, from, message);
    if let Some(contact) = message.headers.get("Contact") {
        assert!(contact.contains(TRUNK_NAME), "{what}: {contact}");
    }
}

/// Assert `message`, received over a connection from `from`, left from the
/// trunk listener and names it in its top Via.
pub(super) fn left_from_the_trunk_listener(what: &str, from: SocketAddr, message: &SipMessage) {
    assert_eq!(
        from.ip(),
        addr(TRUNK).ip(),
        "{what}: the connection was opened from the trunk listener"
    );
    assert!(
        top_via(message).starts_with(&format!("SIP/2.0/TLS {TRUNK_NAME};")),
        "{what}: {}",
        top_via(message)
    );
}

/// [`names_the_trunk_listener`] for a request that must carry siphon's own
/// Contact (RFC 3311 for UPDATE, RFC 3515 for REFER, RFC 6665 for NOTIFY).
fn names_the_trunk_listener_in_contact(what: &str, from: SocketAddr, message: &SipMessage) {
    assert!(
        message.headers.get("Contact").is_some(),
        "{what} carries a Contact"
    );
    names_the_trunk_listener(what, from, message);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_to_the_group_and_its_dialog_keep_the_groups_listener() {
    let ca = test_ca("test-ca");
    let certificate = leaf(&ca, vec![dns("sbc.example.net")]);
    let gateway = recorder("127.0.0.3", &certificate).await;
    let contact = recorder("127.0.0.4", &certificate).await;
    let node = node(gateway.address, Some(addr(TRUNK)));

    // No probe has run: the INVITE opens the first connection, from the
    // group's listener.
    node.caller_calls();
    let (from, invite) = gateway.request("INVITE").await;
    names_the_trunk_listener_in_contact("INVITE", from, &invite);
    assert_eq!(gateway.connection_count(), 1);

    // A reliable 180 is PRACKed by siphon itself (RFC 3262 §4).
    callee_responds(
        &node,
        &invite,
        gateway.address,
        callee_response(
            &invite,
            "180 Ringing",
            contact.address,
            "Require: 100rel\r\nRSeq: 1\r\n",
        ),
    );
    let (from, prack) = either(&gateway, &contact, "PRACK").await;
    names_the_trunk_listener("PRACK", from, &prack);

    callee_answers(&node, &invite, gateway.address, contact.address);
    let (from, ack) = contact.request("ACK").await;
    names_the_trunk_listener("ACK of the 2xx, to the Contact", from, &ack);

    let to = node.callers_to();
    node.caller_sends(&caller_in_dialog("ACK", 1, &to));
    node.caller_sends(&caller_in_dialog("INFO", 2, &to));
    let (from, info) = contact.request("INFO").await;
    names_the_trunk_listener("INFO", from, &info);

    node.caller_sends(&caller_in_dialog("UPDATE", 5, &to));
    let (from, update) = contact.request("UPDATE").await;
    names_the_trunk_listener_in_contact("UPDATE", from, &update);

    node.caller_sends(&caller_in_dialog("INVITE", 3, &to));
    let (from, reinvite) = contact.request("INVITE").await;
    names_the_trunk_listener_in_contact("re-INVITE", from, &reinvite);

    // A transfer the caller starts, forwarded transparently on the callee's
    // dialog, and its subscription's NOTIFY bridged the same way.
    node.caller_sends(&caller_in_dialog_with(
        "REFER",
        6,
        &to,
        "Refer-To: <sip:+15550100077@example.com>\r\n",
    ));
    let (from, refer) = contact.request("REFER").await;
    names_the_trunk_listener_in_contact("REFER", from, &refer);

    node.caller_sends(&caller_in_dialog_with(
        "NOTIFY",
        7,
        &to,
        "Event: refer\r\nSubscription-State: active;expires=60\r\n",
    ));
    let (from, notify) = contact.request("NOTIFY").await;
    names_the_trunk_listener_in_contact("NOTIFY", from, &notify);

    node.caller_sends(&caller_in_dialog("BYE", 4, &to));
    let (from, bye) = contact.request("BYE").await;
    names_the_trunk_listener("BYE", from, &bye);

    assert_eq!(
        contact.connection_count(),
        1,
        "every in-dialog request to the Contact rode one connection"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_to_a_group_without_a_listener_keeps_the_default_identity() {
    let ca = test_ca("test-ca");
    let certificate = leaf(&ca, vec![dns("sbc.example.net")]);
    let gateway = recorder("127.0.0.3", &certificate).await;
    let contact = recorder("127.0.0.4", &certificate).await;
    let node = node(gateway.address, None);

    node.caller_calls();
    let (from, invite) = gateway.request("INVITE").await;
    assert_eq!(from.ip(), addr(PHONES).ip());
    assert!(
        top_via(&invite).starts_with("SIP/2.0/TLS phones.example.test:5061;"),
        "{}",
        top_via(&invite)
    );
    callee_answers(&node, &invite, gateway.address, contact.address);
    let (_, ack) = contact.request("ACK").await;
    assert!(
        top_via(&ack).starts_with("SIP/2.0/TLS phones.example.test:5061;"),
        "{}",
        top_via(&ack)
    );
}

/// An originate toward the group leaves from its listener too, and keeps it
/// for the ACK of its 2xx.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_originate_to_the_group_keeps_the_groups_listener() {
    let ca = test_ca("test-ca");
    let certificate = leaf(&ca, vec![dns("sbc.example.net")]);
    let gateway = recorder("127.0.0.3", &certificate).await;
    let contact = recorder("127.0.0.4", &certificate).await;
    let node = node(gateway.address, Some(addr(TRUNK)));
    let params = OriginateParams {
        to: "sip:+15550100042@trunk.example.test;transport=tls".to_string(),
        to_display: None,
        from: Some("sip:1000@example.com".to_string()),
        from_display: None,
        next_hop: Some(format!("sip:{};transport=tls", gateway.address)),
        p_asserted_identity: None,
        privacy: None,
        headers: Vec::new(),
        timeout_secs: 30,
        media: OriginateMedia::Offer {
            body: super::originate_test_harness::phone_offer("192.0.2.1").into_bytes(),
            content_type: "application/sdp".to_string(),
        },
        session_timer: None,
    };
    let prepared = prepare_originate(&node.state, params).expect("the originate stages");
    assert!(tokio::task::block_in_place(|| dial_originate(
        &node.state,
        &prepared
    )));
    let (from, invite) = gateway.request("INVITE").await;
    names_the_trunk_listener("originated INVITE", from, &invite);
    assert!(
        contact_of(&invite).contains(TRUNK_NAME),
        "{}",
        contact_of(&invite)
    );

    let answered = callee_response(&invite, "200 OK", contact.address, "");
    tokio::task::block_in_place(|| {
        super::originate_test_harness::phone_sends(&node.state, gateway.address, &answered)
    });
    let (from, ack) = either(&gateway, &contact, "ACK").await;
    names_the_trunk_listener("ACK of the originate's 2xx", from, &ack);
}

/// The group's probe and its calls leave from one listener, so they share one
/// connection: the INVITE goes out on the connection the probe opened, with no
/// second handshake. In-dialog requests to the callee's Contact, a different
/// address, open one new connection from that same listener and all use it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_to_the_group_reuses_the_connection_its_probe_opened() {
    let ca = test_ca("test-ca");
    let certificate = leaf(&ca, vec![dns("sbc.example.net")]);
    let gateway = recorder("127.0.0.3", &certificate).await;
    let contact = recorder("127.0.0.4", &certificate).await;
    let node = node(gateway.address, Some(addr(TRUNK)));

    let _probe = node.state.uac_sender.send_options_with_identity(
        gateway.address,
        Transport::Tls,
        SipUri::new(gateway.address.ip().to_string()),
        None,
        None,
        None,
        None,
        None,
        Some(addr(TRUNK)),
    );
    let (probe_from, options) = gateway.request("OPTIONS").await;
    names_the_trunk_listener("OPTIONS probe", probe_from, &options);

    node.caller_calls();
    let (from, invite) = gateway.request("INVITE").await;
    names_the_trunk_listener("INVITE", from, &invite);
    assert_eq!(
        from, probe_from,
        "the INVITE went out on the probe's connection"
    );
    assert_eq!(
        gateway.connection_count(),
        1,
        "the INVITE opened no second connection to the gateway"
    );

    callee_answers(&node, &invite, gateway.address, contact.address);
    let (ack_from, ack) = contact.request("ACK").await;
    names_the_trunk_listener("ACK of the 2xx, to the Contact", ack_from, &ack);

    let to = node.callers_to();
    node.caller_sends(&caller_in_dialog("ACK", 1, &to));
    node.caller_sends(&caller_in_dialog("INFO", 2, &to));
    let (from, info) = contact.request("INFO").await;
    names_the_trunk_listener("INFO", from, &info);
    assert_eq!(from, ack_from, "the INFO reused the ACK's connection");

    node.caller_sends(&caller_in_dialog("BYE", 3, &to));
    let (from, bye) = contact.request("BYE").await;
    names_the_trunk_listener("BYE", from, &bye);
    assert_eq!(from, ack_from, "the BYE reused the ACK's connection");
    assert_eq!(
        contact.connection_count(),
        1,
        "the dialog opened one connection to the Contact"
    );
    assert_eq!(gateway.connection_count(), 1);
}

/// The UDP trunk listener, behind a front that advertises the trunk's name.
const TRUNK_UDP: &str = "192.0.2.2:15070";
const TRUNK_UDP_NAME: &str = "sbc.example.test:5070";
/// The UDP gateway and the callee's Contact behind it.
const UDP_GATEWAY: &str = "203.0.113.5:5060";
const UDP_CONTACT: &str = "203.0.113.6:5060";

/// A B2BUA whose default UDP listener has no `advertise` and whose trunk UDP
/// listener advertises [`TRUNK_UDP_NAME`], dialling the group `trunk` (its
/// `listener` the trunk listener) over UDP.
fn udp_node() -> Node {
    let script = format!(
        concat!(
            "from siphon import b2bua\n\n",
            "@b2bua.on_invite\n",
            "def on_invite(call):\n",
            "    call.dial(\"sip:+15550100042@trunk.example.test\",\n",
            "              next_hop=\"sip:{gateway}\")\n",
            "\n",
            "@b2bua.on_refer\n",
            "def on_refer(call):\n",
            "    call.accept_refer(mode=\"transparent\")\n",
        ),
        gateway = UDP_GATEWAY,
    );
    let TestDispatcher { mut state, udp } = test_dispatcher_with_script(&script);
    let default_udp = state.local_addr;
    state.listen_addrs = std::collections::HashMap::from([(Transport::Udp, default_udp)]);
    state.listener_registry = crate::transport::ListenerRegistry::from_entries(vec![
        (Transport::Udp, default_udp, None),
        (
            Transport::Udp,
            addr(TRUNK_UDP),
            Some(AdvertisedAddress::parse(TRUNK_UDP_NAME).expect("valid")),
        ),
    ]);
    let manager = crate::gateway::DispatcherManager::new();
    manager.add_group(
        crate::gateway::DispatcherGroup::new(
            "trunk".to_string(),
            crate::gateway::Algorithm::Weighted,
            vec![crate::gateway::Destination::new(
                format!("sip:{UDP_GATEWAY}"),
                addr(UDP_GATEWAY),
                Transport::Udp,
                1,
                1,
            )],
        )
        .with_listener(Some(addr(TRUNK_UDP))),
    );
    state.gateway = Some(Arc::new(manager));
    Node {
        state: Arc::new(state),
        udp,
        _inbound: flume::unbounded().1,
    }
}

/// Every UDP message siphon handed to the wire, kept as it arrives.
#[derive(Default)]
struct UdpWire {
    sent: Vec<(Sent, SipMessage)>,
}

/// Where a UDP message went and the socket it left from.
#[derive(Clone, Copy)]
struct Sent {
    destination: SocketAddr,
    source_local_addr: Option<SocketAddr>,
}

impl UdpWire {
    fn drain(&mut self, node: &Node) {
        while let Ok(outbound) = node.udp.try_recv() {
            let sent = Sent {
                destination: outbound.destination,
                source_local_addr: outbound.source_local_addr,
            };
            for frame in outbound.frames() {
                let message = parse_sip_message_bytes(frame).expect("parses");
                self.sent.push((sent, message));
            }
        }
    }

    /// The first `method` request sent to `destination`, once it has been.
    async fn request(
        &mut self,
        node: &Node,
        method: &str,
        destination: &str,
    ) -> (Sent, SipMessage) {
        for _ in 0..100 {
            self.drain(node);
            let found = self.sent.iter().find(|(sent, message)| {
                sent.destination == addr(destination)
                    && message.method().map(|method| method.as_str()) == Some(method)
            });
            if let Some(found) = found {
                return found.clone();
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let seen: Vec<String> = self
            .sent
            .iter()
            .map(|(sent, message)| {
                format!(
                    "{} {:?} {:?}",
                    sent.destination,
                    message.method(),
                    message.status_code()
                )
            })
            .collect();
        panic!("no {method} was sent to {destination}: {seen:?}")
    }

    /// The To siphon's 200 to the caller carries.
    fn callers_to(&mut self, node: &Node) -> String {
        self.drain(node);
        self.sent
            .iter()
            .find(|(outbound, message)| {
                outbound.destination == addr(CALLER) && message.status_code() == Some(200)
            })
            .and_then(|(_, message)| message.headers.get("To").cloned())
            .expect("the caller got a 200")
    }
}

/// [`callee_response`] with a UDP Contact: no `transport` parameter.
fn udp_callee_response(
    invite: &SipMessage,
    status_line: &str,
    contact: SocketAddr,
    headers: &str,
) -> SipMessage {
    let mut response = callee_response(invite, status_line, contact, headers);
    response
        .headers
        .set("Contact", format!("<sip:callee@{contact}>"));
    response
}

/// Assert a UDP `message` left from the trunk listener's socket and names its
/// advertised identity in its top Via, and in its Contact when it carries one.
fn names_the_udp_trunk_listener(what: &str, outbound: &Sent, message: &SipMessage) {
    assert_eq!(
        outbound.source_local_addr,
        Some(addr(TRUNK_UDP)),
        "{what}: left from the trunk listener's socket"
    );
    assert!(
        top_via(message).starts_with(&format!("SIP/2.0/UDP {TRUNK_UDP_NAME};")),
        "{what}: {}",
        top_via(message)
    );
    if let Some(contact) = message.headers.get("Contact") {
        assert!(contact.contains(TRUNK_UDP_NAME), "{what}: {contact}");
    }
}

/// On a UDP listener with an `advertise`, the dialog keeps the group's
/// listener: every request siphon sends on it leaves from that socket and
/// names the advertised identity, as the INVITE did, the ones to the callee's
/// Contact included.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_udp_call_to_the_group_keeps_its_advertised_listener() {
    let node = udp_node();
    let mut wire = UdpWire::default();

    node.caller_calls();
    let (outbound, invite) = wire.request(&node, "INVITE", UDP_GATEWAY).await;
    names_the_udp_trunk_listener("INVITE", &outbound, &invite);
    assert!(contact_of(&invite).contains(TRUNK_UDP_NAME));

    let contact = addr(UDP_CONTACT);
    callee_responds(
        &node,
        &invite,
        addr(UDP_GATEWAY),
        udp_callee_response(
            &invite,
            "180 Ringing",
            contact,
            "Require: 100rel\r\nRSeq: 1\r\n",
        ),
    );
    wire.drain(&node);
    let prack = wire
        .sent
        .iter()
        .find(|(_, message)| message.method().map(|method| method.as_str()) == Some("PRACK"))
        .cloned()
        .expect("siphon PRACKed the reliable 180");
    names_the_udp_trunk_listener("PRACK", &prack.0, &prack.1);

    callee_responds(
        &node,
        &invite,
        addr(UDP_GATEWAY),
        udp_callee_response(&invite, "200 OK", contact, ""),
    );
    let (outbound, ack) = wire.request(&node, "ACK", UDP_CONTACT).await;
    names_the_udp_trunk_listener("ACK of the 2xx, to the Contact", &outbound, &ack);

    let to = wire.callers_to(&node);
    node.caller_sends(&caller_in_dialog("ACK", 1, &to));
    for (method, cseq, headers) in [
        ("INFO", 2, ""),
        ("UPDATE", 5, ""),
        ("INVITE", 3, ""),
        ("REFER", 6, "Refer-To: <sip:+15550100077@example.com>\r\n"),
        (
            "NOTIFY",
            7,
            "Event: refer\r\nSubscription-State: active;expires=60\r\n",
        ),
        ("BYE", 4, ""),
    ] {
        node.caller_sends(&caller_in_dialog_with(method, cseq, &to, headers));
        let (outbound, request) = wire.request(&node, method, UDP_CONTACT).await;
        names_the_udp_trunk_listener(method, &outbound, &request);
        if method != "BYE" && method != "INFO" {
            assert!(
                request.headers.get("Contact").is_some(),
                "{method} carries a Contact"
            );
        }
    }
}

/// A peer that is verified (`tls.verify_server`, the trunk's certificate
/// checked against `tls.server_ca`): the probe and the call still share the
/// listener's one connection, and the dialog's requests to the Contact leave
/// from that listener over a verified connection of their own. A verified send
/// never reuses a connection the registry found unverified, so this is the
/// path where a call used to open a second connection from the default
/// listener.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_verified_call_to_the_group_shares_its_probes_connection() {
    let ca = test_ca("test-ca");
    let (_store, verification) = trusting(&ca, true);
    let gateway = recorder("127.0.0.3", &leaf(&ca, vec![ip("127.0.0.3")])).await;
    let contact = recorder("127.0.0.4", &leaf(&ca, vec![ip("127.0.0.4")])).await;
    let node = node_verifying(gateway.address, Some(addr(TRUNK)), Some(&verification));

    let _probe = node.state.uac_sender.send_options_with_identity(
        gateway.address,
        Transport::Tls,
        SipUri::new(gateway.address.ip().to_string()),
        None,
        None,
        None,
        None,
        None,
        Some(addr(TRUNK)),
    );
    let (probe_from, options) = gateway.request("OPTIONS").await;
    names_the_trunk_listener("OPTIONS probe", probe_from, &options);

    node.caller_calls();
    let (from, invite) = gateway.request("INVITE").await;
    names_the_trunk_listener("INVITE", from, &invite);
    assert_eq!(from, probe_from, "the INVITE rode the probe's connection");
    assert_eq!(gateway.connection_count(), 1);

    callee_answers(&node, &invite, gateway.address, contact.address);
    let (ack_from, ack) = contact.request("ACK").await;
    names_the_trunk_listener("ACK of the 2xx, to the Contact", ack_from, &ack);

    let to = node.callers_to();
    node.caller_sends(&caller_in_dialog("ACK", 1, &to));
    node.caller_sends(&caller_in_dialog("BYE", 2, &to));
    let (from, bye) = contact.request("BYE").await;
    names_the_trunk_listener("BYE", from, &bye);
    assert_eq!(from, ack_from, "the BYE rode the ACK's connection");
    assert_eq!(contact.connection_count(), 1);
}
