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
