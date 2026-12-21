//! The listener a request toward a gateway group with a `listener`
//! (`gateway.groups[].listener`) leaves from, on the proxy and B2BUA paths.
//!
//! Two ways a request is known to face such a group:
//!
//! * **Its destination is one of the group's** (the initial INVITE, or an
//!   in-dialog request whose next hop is the gateway itself):
//!   [`group_socket`], matched on the target URI's host first, then on the
//!   address it resolved to.
//! * **It follows a route set siphon Record-Routed through that listener**:
//!   [`route_socket`]. A relay that left from the group's listener while the
//!   caller reached another one Record-Routed twice, one entry per socket
//!   (RFC 5658 section 4), and an in-dialog request pops both. The last one
//!   popped names the socket facing the next hop, which is where the request
//!   has to leave from. A request to the callee's Contact, an address no group
//!   has, is matched this way.
//!
//! A group without a `listener` matches neither, and a node where no group
//! sets one answers without looking further, so either way the request leaves
//! as it did before.

use crate::dispatcher::DispatcherState;
use crate::sip::uri::SipUri;
use crate::transport::{SendSocket, Transport};
use std::net::SocketAddr;

/// A send pin on `transport` to the `listener` of the gateway group that
/// `destination`, reached through `target_uri`, belongs to. `None` when that
/// group has no listener, no group has the destination, or the listener has no
/// socket of `transport`.
pub(super) fn group_socket(
    state: &DispatcherState,
    target_uri: &str,
    destination: SocketAddr,
    transport: Transport,
) -> Option<SendSocket> {
    group_socket_via_group(state, target_uri, destination, transport, None)
}

/// [`group_socket`] for a request on a leg routed through the gateway group
/// `group`, when it is known: that group's listener, never another group's on
/// a host they share.
pub(super) fn group_socket_via_group(
    state: &DispatcherState,
    target_uri: &str,
    destination: SocketAddr,
    transport: Transport,
    group: Option<&str>,
) -> Option<SendSocket> {
    let manager = state
        .gateway
        .as_ref()
        .filter(|manager| manager.has_call_listeners())?;
    let host_port = crate::gateway::extract_address_from_uri(target_uri);
    let listener = manager.call_listener_via_group(group, &host_port, destination)?;
    state.listener_registry.resolve(transport, listener)
}

/// The pin of a relayed request the script did not pin: the gateway group's
/// listener ([`group_socket`]), else the listener in the destination's address
/// family ([`DispatcherState::family_egress_socket`]).
pub(super) fn unpinned_relay_socket(
    state: &DispatcherState,
    target_uri: &str,
    transport: Transport,
    destination: SocketAddr,
) -> Option<SendSocket> {
    group_socket(state, target_uri, destination, transport)
        .or_else(|| state.family_egress_socket(transport, destination))
}

/// The pin of an in-dialog request whose self-Routes siphon consumed, last
/// popped last: the gateway group listener the last of them names, as a socket
/// of the transport that Route names (UDP when it names none). `None` when it
/// names no group's listener.
pub(super) fn route_socket<'a>(
    state: &DispatcherState,
    consumed: impl IntoIterator<Item = &'a SipUri>,
) -> Option<SendSocket> {
    let manager = state
        .gateway
        .as_ref()
        .filter(|manager| manager.has_call_listeners())?;
    let route = consumed.into_iter().last()?;
    let transport = route
        .get_param("transport")
        .and_then(super::target::transport_from_token)
        .unwrap_or(Transport::Udp);
    let route_host = route.host.trim_start_matches('[').trim_end_matches(']');
    let route_port = route.port.unwrap_or(match transport {
        Transport::Tls | Transport::WebSocketSecure => 5061,
        _ => 5060,
    });
    manager.call_listeners().iter().find_map(|listener| {
        let socket = state.listener_registry.resolve(transport, *listener)?;
        let (host, port) = state.pin_sent_by(&socket);
        let host = host.trim_start_matches('[').trim_end_matches(']');
        (port == route_port && host.eq_ignore_ascii_case(route_host)).then_some(socket)
    })
}

/// [`route_socket`] for the consumed Routes as the script request keeps them,
/// as URI strings. One that does not parse names no listener.
pub(super) fn consumed_route_socket(
    state: &DispatcherState,
    consumed: &[String],
) -> Option<SendSocket> {
    state
        .gateway
        .as_ref()
        .filter(|manager| manager.has_call_listeners())?;
    let last = consumed.last()?;
    let uri = crate::sip::parser::parse_uri_standalone(last).ok()?;
    route_socket(state, [&uri])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dispatcher::test_dispatcher::test_dispatcher;
    use crate::transport::AdvertisedAddress;
    use std::sync::Arc;

    const TRUNK_LISTENER: &str = "192.0.2.2:15068";
    const PHONES_LISTENER: &str = "192.0.2.1:5061";
    const GATEWAY: &str = "203.0.113.30:5061";

    fn addr(text: &str) -> SocketAddr {
        text.parse().expect("a literal address")
    }

    fn uri(text: &str) -> SipUri {
        crate::sip::parser::parse_uri_standalone(text).expect("a URI that parses")
    }

    /// Two TLS listeners, the trunk one advertising `sbc.example.test:5068`,
    /// and the group `trunk` pinned to it when `pinned`.
    fn state(pinned: bool) -> DispatcherState {
        let mut state = test_dispatcher().state;
        state.listener_registry = crate::transport::ListenerRegistry::from_entries(vec![
            (Transport::Tls, addr(PHONES_LISTENER), None),
            (
                Transport::Tls,
                addr(TRUNK_LISTENER),
                Some(AdvertisedAddress::parse("sbc.example.test:5068").expect("valid")),
            ),
        ]);
        let manager = crate::gateway::DispatcherManager::new();
        manager.add_group(
            crate::gateway::DispatcherGroup::new(
                "trunk".to_string(),
                crate::gateway::Algorithm::Weighted,
                vec![crate::gateway::Destination::new(
                    format!("sip:{GATEWAY};transport=tls"),
                    addr(GATEWAY),
                    Transport::Tls,
                    1,
                    1,
                )],
            )
            .with_listener(pinned.then(|| addr(TRUNK_LISTENER))),
        );
        state.gateway = Some(Arc::new(manager));
        state
    }

    #[test]
    fn a_destination_of_the_group_takes_its_listener() {
        let state = state(true);
        let pin = unpinned_relay_socket(
            &state,
            &format!("sip:{GATEWAY};transport=tls"),
            Transport::Tls,
            addr(GATEWAY),
        )
        .expect("pinned");
        assert_eq!(pin.addr, addr(TRUNK_LISTENER));
        assert_eq!(pin.transport, Transport::Tls);
    }

    #[test]
    fn a_destination_of_no_group_is_not_pinned() {
        let state = state(true);
        assert!(unpinned_relay_socket(
            &state,
            "sip:192.0.2.99:5061;transport=tls",
            Transport::Tls,
            addr("192.0.2.99:5061"),
        )
        .is_none());
    }

    #[test]
    fn a_group_without_a_listener_pins_nothing() {
        let state = state(false);
        assert!(group_socket(
            &state,
            &format!("sip:{GATEWAY};transport=tls"),
            addr(GATEWAY),
            Transport::Tls
        )
        .is_none());
        let route = uri("sip:sbc.example.test:5068;transport=tls;lr");
        assert!(route_socket(&state, [&route]).is_none());
    }

    #[test]
    fn the_last_consumed_route_naming_the_listener_pins_it() {
        let state = state(true);
        let phones = uri("sip:192.0.2.1:5061;transport=tls;lr");
        let trunk = uri("sip:SBC.example.test:5068;transport=tls;lr");
        let pin = route_socket(&state, [&phones, &trunk]).expect("pinned");
        assert_eq!(pin.addr, addr(TRUNK_LISTENER));
        assert!(
            route_socket(&state, [&trunk, &phones]).is_none(),
            "toward the phones' side the last Route names the phones' listener"
        );
    }

    #[test]
    fn a_route_on_another_port_or_transport_pins_nothing() {
        let state = state(true);
        let other_port = uri("sip:sbc.example.test:5069;transport=tls;lr");
        assert!(route_socket(&state, [&other_port]).is_none());
        let udp = uri("sip:sbc.example.test:5068;lr");
        assert!(
            route_socket(&state, [&udp]).is_none(),
            "no UDP listener there"
        );
    }

    #[test]
    fn consumed_routes_as_the_script_keeps_them() {
        let state = state(true);
        let consumed = vec![
            "sip:192.0.2.1:5061;transport=tls;lr".to_string(),
            "sip:sbc.example.test:5068;transport=tls;lr".to_string(),
        ];
        assert_eq!(
            consumed_route_socket(&state, &consumed).map(|pin| pin.addr),
            Some(addr(TRUNK_LISTENER))
        );
        assert!(consumed_route_socket(&state, &[]).is_none());
        assert!(consumed_route_socket(&state, &["not a uri".to_string()]).is_none());
    }
}
