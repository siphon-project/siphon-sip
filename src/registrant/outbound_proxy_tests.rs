//! An entry with an outbound `proxy`: every REGISTER (initial, refresh, the
//! answer to a challenge, the de-REGISTER of a removal) is sent to the proxy,
//! while the Request-URI stays the registrar and To/From stay the AoR. The
//! registrar here is `registrar.invalid`, which has no DNS record, and is
//! never looked up.

use std::collections::HashMap;
use std::net::SocketAddr;

use super::messages::EgressDefaults;
use super::test_support::{self, manager};
use super::{auth, BuiltRegister, RegistrantState};
use crate::config::{RegistrantEntryConfig, RegistrantYamlConfig};
use crate::registrant::entry_config::entry_from_config;
use crate::transport::Transport;

const AOR: &str = "sip:alice@example.com";
const REGISTRAR: &str = "sip:registrar.invalid";

fn yaml_config(extra: &str) -> RegistrantYamlConfig {
    serde_saphyr::from_str(&format!(
        concat!(
            "entries:\n",
            "  - aor: \"{aor}\"\n",
            "    registrar: \"{registrar}\"\n",
            "    user: \"alice\"\n",
            "    password: \"secret\"\n",
            "{extra}",
        ),
        aor = AOR,
        registrar = REGISTRAR,
        extra = extra,
    ))
    .expect("a registrant block")
}

fn entry_config(config: &RegistrantYamlConfig) -> &RegistrantEntryConfig {
    &config.entries[0]
}

fn defaults(listen: &HashMap<Transport, SocketAddr>) -> EgressDefaults<'_> {
    EgressDefaults::new("192.0.2.1:5060".parse().expect("addr"), listen)
}

fn raw_of(built: &BuiltRegister) -> String {
    String::from_utf8_lossy(&built.message.to_bytes()).to_string()
}

/// An entry through a proxy on a loopback literal, as `entry_from_config`
/// builds it.
fn proxied_entry(extra: &str) -> super::RegistrantEntry {
    let config = yaml_config(extra);
    entry_from_config(entry_config(&config), &config).expect("an entry that needs no DNS")
}

#[test]
fn the_proxy_is_the_destination_and_the_registrar_is_never_resolved() {
    let entry = proxied_entry("    proxy: \"sip:127.0.0.1:5090\"\n");
    assert_eq!(
        entry.destination,
        "127.0.0.1:5090".parse::<SocketAddr>().expect("addr")
    );
    assert_eq!(entry.transport, Transport::Udp);
    assert_eq!(entry.registrar_uri, REGISTRAR);
    assert!(entry.outbound_proxy.is_some());
}

#[test]
fn the_same_entry_without_a_proxy_cannot_be_built_because_the_registrar_has_no_record() {
    let config = yaml_config("");
    let error = entry_from_config(entry_config(&config), &config).expect_err("no DNS record");
    assert!(error.contains("registrar.invalid"), "{error}");
}

#[test]
fn an_entry_without_a_proxy_is_unchanged() {
    let config: RegistrantYamlConfig = serde_saphyr::from_str(concat!(
        "entries:\n",
        "  - aor: \"sip:alice@example.com\"\n",
        "    registrar: \"sip:192.0.2.20:5070\"\n",
        "    user: \"alice\"\n",
        "    transport: tcp\n",
    ))
    .expect("block");
    let entry = entry_from_config(entry_config(&config), &config).expect("entry");
    assert_eq!(
        entry.destination,
        "192.0.2.20:5070".parse::<SocketAddr>().expect("addr")
    );
    assert_eq!(entry.transport, Transport::Tcp);
    assert!(entry.outbound_proxy.is_none());
    assert!(entry.address_str.is_none());
}

#[test]
fn the_uri_transport_wins_over_the_entry_transport_and_sips_is_tls() {
    let entry = proxied_entry(concat!(
        "    transport: udp\n",
        "    proxy: \"sip:127.0.0.1;transport=tcp\"\n",
    ));
    assert_eq!(entry.transport, Transport::Tcp);
    assert_eq!(
        entry.destination,
        "127.0.0.1:5060".parse::<SocketAddr>().expect("addr")
    );
    let entry = proxied_entry("    proxy: \"sips:127.0.0.1\"\n");
    assert_eq!(entry.transport, Transport::Tls);
    assert_eq!(
        entry.destination,
        "127.0.0.1:5061".parse::<SocketAddr>().expect("addr")
    );
}

#[test]
fn with_no_transport_in_the_uri_the_entry_transport_applies() {
    let entry = proxied_entry("    transport: tcp\n    proxy: \"sip:127.0.0.1:5090\"\n");
    assert_eq!(entry.transport, Transport::Tcp);
}

#[test]
fn a_bad_proxy_is_refused_with_the_entry_not_built() {
    let config = yaml_config("    proxy: \"not a uri\"\n");
    let error = entry_from_config(entry_config(&config), &config).expect_err("refused");
    assert!(error.contains("registrant proxy"), "{error}");
}

#[test]
fn a_register_goes_to_the_proxy_with_the_registrar_as_request_uri_and_the_aor_in_to_and_from() {
    let manager = manager();
    manager.add(proxied_entry("    proxy: \"sip:127.0.0.1:5090\"\n"));
    let listen = HashMap::new();

    let built = manager
        .build_register(AOR, defaults(&listen), 3600)
        .expect("a REGISTER");

    assert_eq!(
        built.destination,
        "127.0.0.1:5090".parse::<SocketAddr>().expect("addr")
    );
    let raw = raw_of(&built);
    assert!(
        raw.starts_with("REGISTER sip:registrar.invalid SIP/2.0\r\n"),
        "{raw}"
    );
    assert!(raw.contains("To: <sip:alice@example.com>"), "{raw}");
    assert!(raw.contains("From: <sip:alice@example.com>"), "{raw}");
    assert!(!raw.contains("127.0.0.1:5090"), "proxy leaked into: {raw}");
}

#[test]
fn the_answer_to_a_challenge_and_the_refresh_go_to_the_proxy_too() {
    let manager = manager();
    manager.add(proxied_entry("    proxy: \"sip:127.0.0.1:5090\"\n"));
    let listen = HashMap::new();
    let proxy: SocketAddr = "127.0.0.1:5090".parse().expect("addr");

    manager
        .build_register(AOR, defaults(&listen), 3600)
        .expect("initial");
    let challenge = auth::DigestChallenge {
        realm: "example.com".to_string(),
        nonce: "abc123".to_string(),
        opaque: None,
        qop: Some("auth".to_string()),
        algorithm: auth::DigestAlgorithm::Md5,
        stale: false,
    };
    let answer = manager
        .build_register_with_auth(AOR, defaults(&listen), &challenge, false, 3600)
        .expect("the answer");
    assert_eq!(answer.destination, proxy);
    let raw = raw_of(&answer);
    assert!(
        raw.starts_with("REGISTER sip:registrar.invalid SIP/2.0\r\n"),
        "{raw}"
    );
    assert!(raw.contains("uri=\"sip:registrar.invalid\""), "{raw}");

    manager.handle_success(AOR, 3600);
    let refresh = manager
        .build_register(AOR, defaults(&listen), 3600)
        .expect("refresh");
    assert_eq!(refresh.destination, proxy);
}

#[test]
fn a_removal_deregisters_through_the_proxy() {
    let manager = manager();
    test_support::install_egress(&manager);
    manager.add(proxied_entry("    proxy: \"sip:127.0.0.1:5090\"\n"));
    let listen = HashMap::new();
    manager
        .build_register(AOR, defaults(&listen), 3600)
        .expect("initial");
    manager.handle_success(AOR, 3600);

    assert!(manager.remove(AOR).is_some());

    let pending = test_support::take_deregistrations(&manager);
    assert_eq!(pending.len(), 1, "the binding was left on the registrar");
    assert_eq!(
        pending[0].destination,
        "127.0.0.1:5090".parse::<SocketAddr>().expect("addr")
    );
    assert!(raw_of(&pending[0]).contains("REGISTER sip:registrar.invalid SIP/2.0"));
}

#[test]
fn a_shutdown_deregister_all_goes_through_the_proxy() {
    let manager = manager();
    manager.add(proxied_entry("    proxy: \"sip:127.0.0.1:5090\"\n"));
    let listen = HashMap::new();
    manager
        .build_register(AOR, defaults(&listen), 3600)
        .expect("initial");
    manager.handle_success(AOR, 3600);
    assert_eq!(manager.state(AOR), Some(RegistrantState::Registered));

    let built = manager.build_deregistrations(defaults(&listen));

    assert_eq!(built.len(), 1);
    assert_eq!(
        built[0].destination,
        "127.0.0.1:5090".parse::<SocketAddr>().expect("addr")
    );
}

#[test]
fn a_failure_re_resolves_the_proxy_and_never_the_registrar() {
    let manager = manager();
    let mut entry = proxied_entry("    proxy: \"sip:127.0.0.1:5090\"\n");
    // The proxy is named by a host, as a carrier's is: `localhost` resolves
    // here, `registrar.invalid` never does.
    entry.address_str = Some("localhost:5090".to_string());
    entry.destination = "192.0.2.99:5090".parse().expect("addr");
    manager.add(entry);

    manager.handle_failure(AOR, 503, None);

    let destination = manager
        .entries
        .get(AOR)
        .map(|entry| entry.destination)
        .expect("entry");
    assert!(
        destination.ip().is_loopback() && destination.port() == 5090,
        "the failure should have re-resolved the proxy host, got {destination}"
    );
}

#[test]
fn over_tls_the_proxy_host_is_the_name_presented() {
    let entry = proxied_entry("    proxy: \"sips:localhost:5071\"\n");
    assert_eq!(entry.tls_server_name().as_deref(), Some("localhost"));
    let manager = manager();
    manager.add(entry);
    let listen = HashMap::from([(
        Transport::Tls,
        "192.0.2.1:5061".parse::<SocketAddr>().expect("addr"),
    )]);
    let built = manager
        .build_register(AOR, defaults(&listen), 3600)
        .expect("REGISTER");
    assert_eq!(built.transport, Transport::Tls);
    assert_eq!(built.server_name.as_deref(), Some("localhost"));
    // The Request-URI is still the registrar's domain.
    assert!(raw_of(&built).starts_with("REGISTER sip:registrar.invalid SIP/2.0"));

    // Off TLS there is no name to present.
    let plain = proxied_entry("    proxy: \"sip:127.0.0.1:5090\"\n");
    assert_eq!(plain.tls_server_name(), None);
}

#[test]
fn the_proxy_survives_into_the_restart_record_and_back() {
    use crate::registrant::persist::BindingRecord;
    let manager = manager();
    manager.add(proxied_entry("    proxy: \"sips:127.0.0.1:5071\"\n"));
    let live = manager.entries.get(AOR).expect("entry");
    let uri = live
        .outbound_proxy
        .as_ref()
        .map(crate::config::OutboundProxy::to_uri);
    drop(live);
    let record = BindingRecord {
        instance: "node-a".to_string(),
        aor: AOR.to_string(),
        registrar_uri: REGISTRAR.to_string(),
        destination: "127.0.0.1:5071".parse().expect("addr"),
        address_str: None,
        proxy: uri.clone(),
        transport: Transport::Tls,
        contact: "sip:alice@192.0.2.1:5061".to_string(),
        call_id: "reg-1".to_string(),
        next_cseq: 4,
        local_addr: None,
        interval_secs: 600,
        binding_until_unix: 0,
        origin: super::EntryOrigin::Yaml,
        attempts: 0,
    };
    let round = BindingRecord::from_fields(
        &record
            .to_fields()
            .into_iter()
            .map(|(name, value)| (name.to_string(), value))
            .collect(),
    )
    .expect("a record");
    assert_eq!(round.proxy, uri);
    assert_eq!(round, record);
}
