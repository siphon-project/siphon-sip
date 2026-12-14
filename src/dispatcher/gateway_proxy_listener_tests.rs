//! `gateway.groups[].listener` on the proxy path: a request the proxy relays
//! to the group leaves from that listener, and so does every request of the
//! dialog siphon Record-Routed through it, the 2xx ACK and the requests to the
//! callee's Contact included.
//!
//! The same shape as the B2BUA tests in `gateway_call_listener_tests`: the
//! phones' TLS listener on 127.0.0.1, the trunk listener on 127.0.0.2, real TLS
//! peers for the gateway and the callee's Contact, and the caller over UDP.

use super::gateway_call_listener_tests::{
    addr, callee_response, left_from_the_trunk_listener, recorder, top_via, trunk_and_phones,
    Recorder, CALLER, PHONES_NAME, TRUNK, TRUNK_NAME,
};
use super::test_dispatcher::{test_dispatcher_with_script, TestDispatcher};
use super::*;
use crate::transport::outbound_tls::tests::{dns, ip, leaf, test_ca, trusting};
use crate::transport::outbound_tls::ServerVerification;

const SIP_CALL_ID: &str = "gateway-proxy-listener@192.0.2.10";

/// A proxy that Record-Routes and relays every new request to `gateway`, and
/// follows the route set for the rest of the dialog.
struct Proxy {
    state: Arc<DispatcherState>,
    _udp: flume::Receiver<OutboundMessage>,
    _inbound: flume::Receiver<InboundMessage>,
}

fn proxy(gateway: SocketAddr, group_listener: Option<SocketAddr>) -> Proxy {
    proxy_verifying(gateway, group_listener, None)
}

/// [`proxy`] whose TLS sends verify the server against `verification`.
fn proxy_verifying(
    gateway: SocketAddr,
    group_listener: Option<SocketAddr>,
    verification: Option<&ServerVerification>,
) -> Proxy {
    let script = format!(
        concat!(
            "from siphon import proxy\n\n",
            "@proxy.on_request\n",
            "def route(request):\n",
            "    if request.in_dialog:\n",
            "        request.loose_route()\n",
            "        request.relay()\n",
            "        return\n",
            "    request.record_route()\n",
            "    request.relay(\"sip:{gateway};transport=tls\")\n",
        ),
        gateway = gateway,
    );
    let TestDispatcher { mut state, udp } = test_dispatcher_with_script(&script);
    let inbound = trunk_and_phones(&mut state, gateway, group_listener, verification);
    // The proxy recognises the Record-Routes it stamps as its own.
    let mut identity = crate::proxy::core::SelfIdentity::new();
    identity.add_host("192.0.2.1", &[5060]);
    identity.add_host("phones.example.test", &[5061]);
    identity.add_host("sbc.example.test", &[5068]);
    state.self_identity = Arc::new(identity);
    Proxy {
        state: Arc::new(state),
        _udp: udp,
        _inbound: inbound,
    }
}

impl Proxy {
    /// The caller sends `raw` over UDP, handled as the dispatcher handles it.
    fn caller_sends(&self, raw: &str) {
        let message = parse_sip_message_bytes(raw.as_bytes()).expect("the request parses");
        let method = message.method().expect("a request").as_str().to_string();
        let inbound = InboundMessage {
            client_transport: None,
            connection_id: ConnectionId::default(),
            transport: Transport::Udp,
            local_addr: self.state.local_addr,
            remote_addr: addr(CALLER),
            data: Bytes::from(raw.to_string()),
        };
        tokio::task::block_in_place(|| {
            super::request::handle_request(inbound, message, method, &self.state)
        });
    }

    /// The gateway answers over the connection it was reached on.
    fn gateway_answers(&self, gateway: SocketAddr, response: SipMessage) {
        let status_code = response.status_code().expect("a response");
        let raw = String::from_utf8(response.to_bytes()).expect("UTF-8");
        let inbound = InboundMessage {
            client_transport: None,
            connection_id: ConnectionId::default(),
            transport: Transport::Tls,
            local_addr: addr(TRUNK),
            remote_addr: gateway,
            data: Bytes::from(raw),
        };
        tokio::task::block_in_place(|| {
            super::response::handle_response(inbound, response, status_code, &self.state)
        });
    }
}

fn caller_invite() -> String {
    format!(
        concat!(
            "INVITE sip:+15550100042@example.com SIP/2.0\r\n",
            "Via: SIP/2.0/UDP {caller};branch=z9hG4bK-proxy-caller-1\r\n",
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

/// The caller's in-dialog `method` to the callee's Contact `contact`, along
/// `routes` (the route set the 2xx gave it), `headers` added.
fn caller_in_dialog(
    method: &str,
    cseq: u32,
    contact: SocketAddr,
    routes: &[String],
    headers: &str,
) -> String {
    let mut raw = format!("{method} sip:callee@{contact};transport=tls SIP/2.0\r\n");
    raw.push_str(&format!(
        "Via: SIP/2.0/UDP {CALLER};branch=z9hG4bK-proxy-caller-{method}-{cseq}\r\n"
    ));
    raw.push_str("Max-Forwards: 70\r\n");
    for route in routes {
        raw.push_str(&format!("Route: {route}\r\n"));
    }
    raw.push_str("From: <sip:15550100001@example.com>;tag=caller-tag\r\n");
    raw.push_str("To: <sip:+15550100042@example.com>;tag=callee-tag\r\n");
    raw.push_str(&format!("Call-ID: {SIP_CALL_ID}\r\n"));
    raw.push_str(&format!("CSeq: {cseq} {method}\r\n"));
    raw.push_str(&format!("Contact: <sip:15550100001@{CALLER}>\r\n"));
    raw.push_str(headers);
    raw.push_str("Content-Length: 0\r\n\r\n");
    raw
}

/// The route set a UAC builds from a 2xx's Record-Route: the entries in
/// reverse (RFC 3261 section 12.1.2).
fn uac_route_set(record_routes: &[String]) -> Vec<String> {
    let mut routes: Vec<String> = record_routes
        .iter()
        .flat_map(|value| value.split(',').map(|entry| entry.trim().to_string()))
        .collect();
    routes.reverse();
    routes
}

/// The relayed INVITE reached the gateway from the trunk listener, and the
/// Record-Route the callee sees first names it. Answer it with a 200 whose
/// Contact is `contact`, and return the caller's route set.
fn answer(
    proxy: &Proxy,
    gateway: &Recorder,
    invite: &SipMessage,
    contact: SocketAddr,
) -> Vec<String> {
    let record_routes = invite
        .headers
        .get_all("Record-Route")
        .cloned()
        .unwrap_or_default();
    assert!(
        record_routes
            .first()
            .is_some_and(|top| top.contains(TRUNK_NAME)),
        "the callee is handed the trunk listener: {record_routes:?}"
    );
    let echoed: String = record_routes
        .iter()
        .map(|value| format!("Record-Route: {value}\r\n"))
        .collect();
    proxy.gateway_answers(
        gateway.address,
        callee_response(invite, "200 OK", contact, &echoed),
    );
    uac_route_set(&record_routes)
}

/// Every request of the dialog the caller sends after the 2xx, to the callee's
/// Contact through the proxy: each leaves from the trunk listener, names it in
/// its top Via, and rides one connection to the Contact.
async fn the_dialog_keeps_the_trunk_listener(proxy: &Proxy, contact: &Recorder, routes: &[String]) {
    proxy.caller_sends(&caller_in_dialog("ACK", 1, contact.address, routes, ""));
    let (ack_from, ack) = contact.request("ACK").await;
    left_from_the_trunk_listener("ACK of the 2xx, to the Contact", ack_from, &ack);

    for (method, cseq, headers) in [
        ("INFO", 2, ""),
        ("UPDATE", 3, ""),
        ("INVITE", 4, ""),
        ("REFER", 5, "Refer-To: <sip:+15550100077@example.com>\r\n"),
        (
            "NOTIFY",
            6,
            "Event: refer\r\nSubscription-State: active;expires=60\r\n",
        ),
        ("BYE", 7, ""),
    ] {
        proxy.caller_sends(&caller_in_dialog(
            method,
            cseq,
            contact.address,
            routes,
            headers,
        ));
        // The Contact peer's first INVITE is the re-INVITE.
        let (from, request) = contact.request(method).await;
        left_from_the_trunk_listener(method, from, &request);
        assert_eq!(from, ack_from, "{method} rode the ACK's connection");
    }
    assert_eq!(contact.connection_count(), 1);
}

/// No probe has run: the relayed INVITE opens the gateway connection from the
/// group's listener, and the whole dialog keeps it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relayed_call_to_the_group_and_its_dialog_keep_the_groups_listener() {
    let ca = test_ca("test-ca");
    let certificate = leaf(&ca, vec![dns("sbc.example.net")]);
    let gateway = recorder("127.0.0.3", &certificate).await;
    let contact = recorder("127.0.0.4", &certificate).await;
    let proxy = proxy(gateway.address, Some(addr(TRUNK)));

    proxy.caller_sends(&caller_invite());
    let (from, invite) = gateway.request("INVITE").await;
    left_from_the_trunk_listener("relayed INVITE", from, &invite);
    assert_eq!(gateway.connection_count(), 1);

    let routes = answer(&proxy, &gateway, &invite, contact.address);
    the_dialog_keeps_the_trunk_listener(&proxy, &contact, &routes).await;
}

/// The group's probe opened a connection from its listener: the relayed INVITE
/// goes out on it, with no second handshake.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relayed_call_to_the_group_reuses_the_connection_its_probe_opened() {
    let ca = test_ca("test-ca");
    let certificate = leaf(&ca, vec![dns("sbc.example.net")]);
    let gateway = recorder("127.0.0.3", &certificate).await;
    let proxy = proxy(gateway.address, Some(addr(TRUNK)));

    let _probe = proxy.state.uac_sender.send_options_with_identity(
        gateway.address,
        Transport::Tls,
        crate::sip::uri::SipUri::new(gateway.address.ip().to_string()),
        None,
        None,
        None,
        None,
        None,
        Some(addr(TRUNK)),
    );
    let (probe_from, options) = gateway.request("OPTIONS").await;
    left_from_the_trunk_listener("OPTIONS probe", probe_from, &options);

    proxy.caller_sends(&caller_invite());
    let (from, invite) = gateway.request("INVITE").await;
    left_from_the_trunk_listener("relayed INVITE", from, &invite);
    assert_eq!(from, probe_from, "the INVITE rode the probe's connection");
    assert_eq!(gateway.connection_count(), 1);
}

/// A group without a `listener`: the relay leaves the way it always has, from
/// the phones' listener (the default TLS identity).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relayed_call_to_a_group_without_a_listener_keeps_the_default_identity() {
    let ca = test_ca("test-ca");
    let certificate = leaf(&ca, vec![dns("sbc.example.net")]);
    let gateway = recorder("127.0.0.3", &certificate).await;
    let proxy = proxy(gateway.address, None);

    proxy.caller_sends(&caller_invite());
    let (from, invite) = gateway.request("INVITE").await;
    assert_eq!(from.ip(), addr("127.0.0.1:0").ip());
    assert!(
        top_via(&invite).starts_with(&format!("SIP/2.0/TLS {PHONES_NAME};")),
        "{}",
        top_via(&invite)
    );
}

/// Verified peers (`tls.verify_server`): a verified send never reuses a
/// connection the registry finds, so every request of the dialog leaves from
/// the group's listener only because siphon pins it there, the scripted
/// in-dialog relays as much as the 2xx ACK.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_verified_relayed_dialog_keeps_the_groups_listener() {
    let ca = test_ca("test-ca");
    let (_store, verification) = trusting(&ca, true);
    let gateway = recorder("127.0.0.3", &leaf(&ca, vec![ip("127.0.0.3")])).await;
    let contact = recorder("127.0.0.4", &leaf(&ca, vec![ip("127.0.0.4")])).await;
    let proxy = proxy_verifying(gateway.address, Some(addr(TRUNK)), Some(&verification));

    proxy.caller_sends(&caller_invite());
    let (from, invite) = gateway.request("INVITE").await;
    left_from_the_trunk_listener("relayed INVITE", from, &invite);

    let routes = answer(&proxy, &gateway, &invite, contact.address);
    the_dialog_keeps_the_trunk_listener(&proxy, &contact, &routes).await;
}
