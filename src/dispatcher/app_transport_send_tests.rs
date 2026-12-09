//! A request that came in from an app session ([`Transport::App`]) and is sent
//! on by address: it goes to the SIP peer, and an app session is never the
//! destination of an address-routed send.

use super::target::{send_to_target, RelayTarget};
use super::test_dispatcher::test_dispatcher;
use super::*;

const OPTIONS: &str = concat!(
    "OPTIONS sip:bob@198.51.100.20 SIP/2.0\r\n",
    "Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK-app-relay\r\n",
    "Max-Forwards: 70\r\n",
    "From: <sip:alice@example.com>;tag=app-1\r\n",
    "To: <sip:bob@198.51.100.20>\r\n",
    "Call-ID: app-relay@192.0.2.1\r\n",
    "CSeq: 1 OPTIONS\r\n",
    "Content-Length: 0\r\n",
    "\r\n",
);

fn target(transport: Option<Transport>) -> RelayTarget {
    RelayTarget {
        address: "198.51.100.20:5060".parse().expect("address"),
        transport,
        server_name: None,
        verify_server: None,
    }
}

#[test]
fn a_target_naming_no_transport_after_an_app_request_goes_over_udp() {
    // The inbound transport is the fallback for a target that names none;
    // from an app session that would be the app transport, which no SIP peer
    // can be reached over.
    let dispatcher = test_dispatcher();
    let outcome = send_to_target(
        Bytes::from_static(OPTIONS.as_bytes()),
        &target(None),
        Transport::App,
        ConnectionId(41),
        None,
        &dispatcher.state,
    );
    assert!(!outcome.delivery_failed);
    let sent = dispatcher.udp.try_recv().expect("sent on the UDP egress");
    assert_eq!(sent.transport, Transport::Udp);
    assert_eq!(sent.destination, target(None).address);
}

#[test]
fn an_address_routed_send_over_the_app_transport_is_refused() {
    // Before the explicit arm this fell into the UDP arm and put an
    // in-process message on the wire.
    let dispatcher = test_dispatcher();
    let outcome = send_to_target(
        Bytes::from_static(OPTIONS.as_bytes()),
        &target(Some(Transport::App)),
        Transport::Udp,
        ConnectionId(41),
        None,
        &dispatcher.state,
    );
    assert!(outcome.delivery_failed);
    assert!(dispatcher.udp.try_recv().is_err(), "nothing reached UDP");
}

#[test]
fn an_address_routed_send_to_a_front_door_goes_over_its_connection() {
    // A front door is known by its own address for the life of its listener,
    // so a send that kept only that address (the ACK for a 2xx, a CANCEL)
    // still reaches it; an app session's address never does.
    let door: SocketAddr = "127.0.0.4:7001".parse().expect("address");
    crate::app_client::front_door::open(
        "address.example.invalid",
        ConnectionId(9_201),
        "192.0.2.1:9443".parse().expect("address"),
        door,
    );
    let (dispatcher, lane) = super::test_dispatcher::test_dispatcher_with_app_lane();
    let outcome = send_to_target(
        Bytes::from_static(OPTIONS.as_bytes()),
        &RelayTarget {
            address: door,
            transport: Some(Transport::App),
            server_name: None,
            verify_server: None,
        },
        Transport::Udp,
        ConnectionId(41),
        None,
        &dispatcher.state,
    );
    assert!(!outcome.delivery_failed);
    let sent = lane.try_recv().expect("on the app lane");
    assert_eq!(
        (sent.transport, sent.connection_id, sent.destination),
        (Transport::App, ConnectionId(9_201), door)
    );
    assert!(dispatcher.udp.try_recv().is_err(), "nothing reached UDP");
}

#[test]
fn a_target_naming_no_transport_after_another_transport_keeps_it() {
    // The control: the fallback is unchanged for every other transport.
    let dispatcher = test_dispatcher();
    send_to_target(
        Bytes::from_static(OPTIONS.as_bytes()),
        &target(None),
        Transport::Udp,
        ConnectionId(41),
        None,
        &dispatcher.state,
    );
    assert_eq!(
        dispatcher.udp.try_recv().expect("sent").transport,
        Transport::Udp
    );
}

fn resolver() -> crate::dns::SipResolver {
    crate::dns::SipResolver::from_system().expect("resolver")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_leg_to_an_app_domain_goes_to_its_listeners_front_door() {
    let door = crate::app_client::front_door::open(
        "front-door.example.invalid",
        ConnectionId(92_001),
        "127.0.0.1:9443".parse().expect("local"),
        "127.0.0.1:3001".parse().expect("remote"),
    );
    let resolved = super::target::resolve_leg_destination(
        "sip:h%3Aaaaa@front-door.example.invalid",
        None,
        None,
        &[],
        &resolver(),
    )
    .expect("an app domain is a destination without DNS");
    assert_eq!(resolved.flow, Some(door));
    assert_eq!(resolved.transport, Transport::App);
    assert_eq!(resolved.destination, door.source_addr);

    // A next hop in the app domain reaches the door with any Request-URI.
    let hopped = super::target::resolve_leg_destination(
        "sip:+15550100@pbx.example.invalid",
        Some("sip:front-door.example.invalid"),
        None,
        &[],
        &resolver(),
    )
    .expect("the next hop is the door");
    assert_eq!(hopped.flow, Some(door));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_phones_own_flow_and_other_hosts_are_not_taken_by_a_front_door() {
    crate::app_client::front_door::open(
        "front-door-b.example.invalid",
        ConnectionId(92_002),
        "127.0.0.1:9443".parse().expect("local"),
        "127.0.0.1:3002".parse().expect("remote"),
    );
    let other = super::target::resolve_leg_destination(
        "sip:2001@203.0.113.9:5070",
        None,
        None,
        &[],
        &resolver(),
    )
    .expect("an address resolves as before");
    assert!(other.flow.is_none());
    assert_eq!(other.transport, Transport::Udp);
    assert_eq!(
        other.destination,
        "203.0.113.9:5070".parse::<std::net::SocketAddr>().unwrap()
    );

    let phone = crate::script::api::registrar::PyFlow {
        transport: "tcp".to_owned(),
        source_addr: "198.51.100.40:50000".parse().unwrap(),
        local_addr: "192.0.2.1:5060".parse().unwrap(),
        connection_id: 7,
        kind: crate::script::api::registrar::FlowKind::Inbound,
    };
    let registered = super::target::resolve_leg_destination(
        "sip:h%3Aaaaa@front-door-b.example.invalid",
        None,
        Some(&phone),
        &[],
        &resolver(),
    )
    .expect("the flow wins");
    assert_eq!(registered.flow, Some(&phone), "a captured flow is kept");
    assert_eq!(registered.transport, Transport::Tcp);
}
