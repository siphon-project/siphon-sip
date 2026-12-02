//! An outbound `proxy` on a registrant entry and on a gateway destination,
//! from `siphon.yaml` to the datagram that reaches the proxy's socket. The
//! carrier domains here (`registrar.invalid`, `carrier.invalid`) have no DNS
//! record: they are only ever Request-URIs, never resolved.

use std::collections::HashMap;
use std::net::UdpSocket;
use std::time::Duration;

use siphon::config::Config;
use siphon::gateway::{
    extract_address_from_uri, outbound_proxy::resolve_destination_route, Algorithm, Destination,
    DispatcherGroup, DispatcherManager,
};
use siphon::registrant::entry_config::entry_from_config;
use siphon::registrant::{EgressDefaults, RegistrantManager};
use siphon::transport::Transport;

fn proxy_socket() -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind the proxy's socket");
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    socket
}

fn receive(socket: &UdpSocket) -> String {
    let mut buffer = [0u8; 4096];
    let (length, _) = socket.recv_from(&mut buffer).expect("a datagram");
    String::from_utf8_lossy(&buffer[..length]).into_owned()
}

fn config(extra: &str) -> Config {
    Config::from_str(&format!(
        concat!(
            "listen:\n  udp: [\"127.0.0.1:5060\"]\n",
            "domain:\n  local: [\"example.com\"]\n",
            "{extra}",
        ),
        extra = extra
    ))
    .expect("the config loads")
}

#[test]
fn a_register_reaches_the_proxy_with_the_domain_in_request_uri_to_and_from() {
    let proxy = proxy_socket();
    let port = proxy.local_addr().expect("addr").port();
    let config = config(&format!(
        concat!(
            "registrant:\n",
            "  entries:\n",
            "    - aor: \"sip:alice@example.com\"\n",
            "      registrar: \"sip:registrar.invalid\"\n",
            "      user: alice\n",
            "      password: secret\n",
            "      proxy: \"sip:127.0.0.1:{port}\"\n",
        ),
        port = port
    ));
    let registrant = config.registrant.as_ref().expect("registrant");
    let manager = RegistrantManager::new(
        registrant.default_interval,
        Duration::from_secs(registrant.retry_interval),
        Duration::from_secs(registrant.max_retry_interval),
        siphon::config::IdentityHeaders::default().shared(),
    );
    manager
        .try_add(entry_from_config(&registrant.entries[0], registrant).expect("entry"))
        .expect("added");

    let listen = HashMap::from([(Transport::Udp, "127.0.0.1:5060".parse().expect("addr"))]);
    let defaults = EgressDefaults::new("127.0.0.1:5060".parse().expect("addr"), &listen);
    let built = manager
        .build_register("sip:alice@example.com", defaults, 3600)
        .expect("a REGISTER");
    assert_eq!(built.transport, Transport::Udp);

    let sender = UdpSocket::bind("127.0.0.1:0").expect("bind");
    sender
        .send_to(&built.message.to_bytes(), built.destination)
        .expect("sent to where the manager said");

    let raw = receive(&proxy);
    assert!(
        raw.starts_with("REGISTER sip:registrar.invalid SIP/2.0\r\n"),
        "{raw}"
    );
    assert!(raw.contains("To: <sip:alice@example.com>"), "{raw}");
    assert!(raw.contains("From: <sip:alice@example.com>"), "{raw}");
}

#[test]
fn an_invite_through_a_gateway_with_a_proxy_reaches_the_proxy_with_the_domain_in_request_uri() {
    let proxy = proxy_socket();
    let proxy_address = proxy.local_addr().expect("addr");
    let config = config(&format!(
        concat!(
            "gateway:\n",
            "  groups:\n",
            "    - name: carriers\n",
            "      destinations:\n",
            "        - uri: \"sip:carrier.invalid:5060\"\n",
            "          address: \"192.0.2.77:5060\"\n",
            "          proxy: \"sip:127.0.0.1:{port}\"\n",
        ),
        port = proxy_address.port()
    ));
    let destination_config = &config.gateway.as_ref().expect("gateway").groups[0].destinations[0];
    let route = resolve_destination_route(
        &destination_config.uri,
        destination_config.address.as_deref(),
        destination_config
            .outbound_proxy("proxy")
            .expect("valid proxy"),
    )
    .expect("a proxy needs no record for the uri");
    // The proxy wins over `address`.
    assert_eq!(route.address, proxy_address);
    let mut destination = Destination::new(
        destination_config.uri.clone(),
        route.address,
        Transport::Udp,
        1,
        1,
    );
    destination = destination.with_proxy(route.proxy.expect("proxy"));
    let manager = DispatcherManager::new();
    manager.add_group(DispatcherGroup::new(
        "carriers".to_string(),
        Algorithm::Weighted,
        vec![destination],
    ));

    // What a script gets from `gateway.select()` is the uri; the datapath
    // sends it to the proxy.
    let selected = manager.select("carriers", None, None).expect("selected");
    let hop = manager
        .proxy_routes_for(&extract_address_from_uri(&selected.uri))
        .into_iter()
        .next()
        .expect("the next hop is proxied");
    assert_eq!(hop.address, proxy_address);

    let invite = concat!(
        "INVITE sip:+15550100@carrier.invalid:5060 SIP/2.0\r\n",
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK776\r\n",
        "From: <sip:alice@example.com>;tag=1\r\n",
        "To: <sip:+15550100@carrier.invalid>\r\n",
        "Call-ID: proxy-test\r\n",
        "CSeq: 1 INVITE\r\n",
        "Content-Length: 0\r\n",
        "\r\n",
    );
    let sender = UdpSocket::bind("127.0.0.1:0").expect("bind");
    sender
        .send_to(invite.as_bytes(), hop.address)
        .expect("sent to the proxy");

    let raw = receive(&proxy);
    assert!(
        raw.starts_with("INVITE sip:+15550100@carrier.invalid:5060 SIP/2.0\r\n"),
        "{raw}"
    );
    assert!(raw.contains("To: <sip:+15550100@carrier.invalid>"), "{raw}");
}
