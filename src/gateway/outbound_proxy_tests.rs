//! A destination with an outbound `proxy`: requests go to the proxy, the
//! Request-URI stays the destination's `uri`, which is never resolved.

use super::*;
use crate::config::OutboundProxy;
use crate::gateway::outbound_proxy::{address_is_overridden, resolve_destination_route};

const CARRIER_URI: &str = "sip:carrier.invalid:5060";

fn proxy(uri: &str) -> OutboundProxy {
    OutboundProxy::parse("proxy", uri, Transport::Udp).expect("valid proxy")
}

fn proxied_destination(proxy_uri: &str) -> Destination {
    let route = resolve_destination_route(CARRIER_URI, None, Some(proxy(proxy_uri)))
        .expect("a proxy needs no record for the uri");
    let mut destination =
        Destination::new(CARRIER_URI.to_string(), route.address, Transport::Udp, 1, 1);
    if let Some(proxy) = route.proxy {
        destination = destination.with_proxy(proxy);
    }
    destination
}

fn manager_with(destination: Destination) -> DispatcherManager {
    let manager = DispatcherManager::new();
    manager.add_group(DispatcherGroup::new(
        "carriers".to_string(),
        Algorithm::Weighted,
        vec![destination],
    ));
    manager
}

#[test]
fn a_proxy_is_the_route_and_the_uri_is_never_resolved() {
    let route = resolve_destination_route(CARRIER_URI, None, Some(proxy("sip:127.0.0.1:5090")))
        .expect("route");
    assert_eq!(route.address, "127.0.0.1:5090".parse().expect("addr"));
    assert_eq!(route.address_str, None);
    // The same destination without one cannot be resolved: no DNS record.
    assert!(resolve_destination_route(CARRIER_URI, None, None).is_err());
}

#[test]
fn the_proxy_wins_over_an_explicit_address() {
    let route = resolve_destination_route(
        CARRIER_URI,
        Some("192.0.2.77:5060"),
        Some(proxy("sip:127.0.0.1:5090")),
    )
    .expect("route");
    assert_eq!(route.address, "127.0.0.1:5090".parse().expect("addr"));
    assert!(address_is_overridden(
        Some("192.0.2.77:5060"),
        Some(&proxy("sip:127.0.0.1"))
    ));
    assert!(!address_is_overridden(Some("192.0.2.77:5060"), None));
    assert!(!address_is_overridden(None, Some(&proxy("sip:127.0.0.1"))));
}

#[test]
fn without_a_proxy_the_address_is_used_as_before() {
    let route =
        resolve_destination_route(CARRIER_URI, Some("192.0.2.77:5060"), None).expect("route");
    assert_eq!(route.address, "192.0.2.77:5060".parse().expect("addr"));
    assert_eq!(route.address_str, None);
    assert!(route.proxy.is_none());
}

#[test]
fn a_hostname_proxy_is_kept_for_re_resolution() {
    let destination = Destination::new(
        CARRIER_URI.to_string(),
        "127.0.0.1:5090".parse().expect("addr"),
        Transport::Udp,
        1,
        1,
    )
    .with_proxy(proxy("sip:localhost:5090;transport=tcp"));
    assert_eq!(destination.address_str.as_deref(), Some("localhost:5090"));
    assert_eq!(destination.send_transport(), Transport::Tcp);
    // The Request-URI side keeps the destination's own transport.
    assert_eq!(destination.transport, Transport::Udp);
}

#[test]
fn proxy_route_for_matches_the_destination_uri_not_the_proxy() {
    let manager = manager_with(proxied_destination("sip:127.0.0.1:5090;transport=tcp"));

    let routes = manager.proxy_routes_for("CARRIER.invalid:5060");
    assert_eq!(routes.len(), 1, "the uri's host:port is the key");
    let route = &routes[0];
    assert_eq!(route.address, "127.0.0.1:5090".parse().expect("addr"));
    assert_eq!(route.transport, Transport::Tcp);
    assert_eq!(route.server_name, "127.0.0.1");
    assert!(manager.proxy_routes_for("127.0.0.1:5090").is_empty());
    assert!(manager.proxy_routes_for("other.invalid:5060").is_empty());
}

#[test]
fn a_destination_without_a_proxy_has_no_proxy_route() {
    let manager = manager_with(Destination::new(
        "sip:198.51.100.5:5060".to_string(),
        "198.51.100.5:5060".parse().expect("addr"),
        Transport::Udp,
        1,
        1,
    ));
    assert!(manager.proxy_routes_for("198.51.100.5:5060").is_empty());
}

#[test]
fn a_proxied_destination_is_found_by_its_uri_for_credentials_and_by_the_proxy_address() {
    let manager = manager_with(proxied_destination("sip:127.0.0.1:5090"));
    assert!(manager
        .hostname_destination_for("carrier.invalid:5060")
        .is_some());
    assert!(manager
        .destination_for_address("127.0.0.1:5090".parse().expect("addr"))
        .is_some());
}

#[test]
fn from_gateway_membership_follows_the_proxy_address() {
    let manager = manager_with(proxied_destination("sip:127.0.0.1:5090"));
    manager
        .get_group("carriers")
        .expect("group")
        .refresh_member_ips();
    assert!(manager.source_in_group("carriers", "127.0.0.1".parse().expect("ip")));
}

fn proxied_with(proxy_uri: &str, priority: u32) -> Destination {
    let route =
        resolve_destination_route(CARRIER_URI, None, Some(proxy(proxy_uri))).expect("route");
    Destination::new(
        CARRIER_URI.to_string(),
        route.address,
        Transport::Udp,
        1,
        priority,
    )
    .with_proxy(route.proxy.expect("proxy"))
}

fn two_sbcs(first: Destination, second: Destination) -> DispatcherManager {
    let manager = DispatcherManager::new();
    manager.add_group(DispatcherGroup::new(
        "carriers".to_string(),
        Algorithm::Weighted,
        vec![first, second],
    ));
    manager
}

#[test]
fn one_carrier_domain_behind_two_sbcs_yields_both_in_order() {
    let manager = two_sbcs(
        proxied_with("sip:127.0.0.1:5090", 1),
        proxied_with("sip:127.0.0.2:5091", 1),
    );
    let routes = manager.proxy_routes_for("carrier.invalid:5060");
    let addresses: Vec<_> = routes.iter().map(|route| route.address).collect();
    assert_eq!(
        addresses,
        vec![
            "127.0.0.1:5090".parse().expect("addr"),
            "127.0.0.2:5091".parse().expect("addr")
        ]
    );
}

#[test]
fn an_unhealthy_sbc_is_ordered_last_and_priority_orders_the_healthy() {
    let down = proxied_with("sip:127.0.0.1:5090", 1);
    down.mark_down();
    let manager = two_sbcs(down, proxied_with("sip:127.0.0.2:5091", 2));
    let routes = manager.proxy_routes_for("carrier.invalid:5060");
    assert_eq!(routes[0].address, "127.0.0.2:5091".parse().expect("addr"));
    assert_eq!(routes[1].address, "127.0.0.1:5090".parse().expect("addr"));

    let manager = two_sbcs(
        proxied_with("sip:127.0.0.1:5090", 2),
        proxied_with("sip:127.0.0.2:5091", 1),
    );
    let routes = manager.proxy_routes_for("carrier.invalid:5060");
    assert_eq!(routes[0].address, "127.0.0.2:5091".parse().expect("addr"));
}
