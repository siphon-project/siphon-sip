//! `gateway.groups[].listener`: a call to a destination finds the listener
//! its group pins calls to.

use super::*;

const TRUNK: &str = "203.0.113.30:5061";
const OTHER_TRUNK: &str = "203.0.113.31:5061";
const STRANGER: &str = "192.0.2.99:5061";
const TRUNK_LISTENER: &str = "192.0.2.10:15068";

fn addr(text: &str) -> SocketAddr {
    text.parse().expect("a literal address")
}

fn group(name: &str, destination: &str) -> DispatcherGroup {
    DispatcherGroup::new(
        name.to_string(),
        Algorithm::Weighted,
        vec![Destination::new(
            format!("sip:{destination};transport=tls"),
            addr(destination),
            Transport::Tls,
            1,
            1,
        )],
    )
}

#[test]
fn a_call_to_a_destination_of_a_group_with_a_listener_leaves_from_it() {
    let manager = DispatcherManager::new();
    manager.add_group(group("trunk", TRUNK).with_listener(Some(addr(TRUNK_LISTENER))));
    manager.add_group(group("other", OTHER_TRUNK));
    assert_eq!(
        manager.call_listener_for("", addr(TRUNK)),
        Some(addr(TRUNK_LISTENER))
    );
}

#[test]
fn a_call_anywhere_else_is_not_pinned() {
    let manager = DispatcherManager::new();
    manager.add_group(group("trunk", TRUNK).with_listener(Some(addr(TRUNK_LISTENER))));
    manager.add_group(group("other", OTHER_TRUNK));
    assert_eq!(
        manager.call_listener_for("", addr(OTHER_TRUNK)),
        None,
        "a group without a listener"
    );
    assert_eq!(
        manager.call_listener_for("", addr(STRANGER)),
        None,
        "no group's destination"
    );
}

#[test]
fn a_probe_listener_alone_does_not_pin_calls() {
    let manager = DispatcherManager::new();
    manager.add_group(group("trunk", TRUNK).with_probe_listener(Some(addr(TRUNK_LISTENER))));
    assert_eq!(manager.call_listener_for("", addr(TRUNK)), None);
}

#[test]
fn every_groups_listener_is_listed_once() {
    let manager = DispatcherManager::new();
    manager.add_group(group("trunk", TRUNK).with_listener(Some(addr(TRUNK_LISTENER))));
    manager.add_group(group("backup", OTHER_TRUNK).with_listener(Some(addr(TRUNK_LISTENER))));
    manager.add_group(group("plain", STRANGER));
    assert_eq!(&*manager.call_listeners(), &[addr(TRUNK_LISTENER)]);
    assert!(manager.has_call_listeners());
    manager.remove_group("trunk");
    manager.remove_group("backup");
    assert!(
        !manager.has_call_listeners(),
        "removing the groups clears the snapshot"
    );
    manager.add_group(group("trunk", TRUNK).with_listener(Some(addr(TRUNK_LISTENER))));
    assert!(manager.is_call_listener(addr(TRUNK_LISTENER)));
    assert!(!manager.is_call_listener(addr("192.0.2.10:5061")));
}

#[test]
fn a_node_without_group_listeners_lists_none() {
    let manager = DispatcherManager::new();
    manager.add_group(group("plain", TRUNK));
    assert!(manager.call_listeners().is_empty());
    assert!(!manager.has_call_listeners());
    assert!(!manager.is_call_listener(addr(TRUNK_LISTENER)));
}

// ---------------------------------------------------------------------------
// Several groups on one host: the leg's group decides, never the first match
// ---------------------------------------------------------------------------

/// The carrier host `trunk-a` and `trunk-b` both route to, by hostname.
const SHARED: &str = "carrier.test.invalid:5061";
const SHARED_ADDRESS: &str = "203.0.113.40:5061";
/// A Request-URI on [`SHARED`].
const SHARED_URI: &str = "sip:+15550100@carrier.test.invalid:5061";
/// The host only `trunk-c` routes to.
const OWN: &str = "own.test.invalid:5061";
const OWN_ADDRESS: &str = "203.0.113.41:5061";
const LISTENER_A: &str = "192.0.2.10:15061";
const LISTENER_B: &str = "192.0.2.11:15061";
const LISTENER_C: &str = "192.0.2.12:15061";

/// What one group configures for its destination on a host.
struct Settings {
    verify_server: Option<bool>,
    transport: Transport,
    listener: Option<&'static str>,
    barred: bool,
}

/// `trunk-a`'s: verify, TLS, its own listener, session modification barred.
const TRUNK_A: Settings = Settings {
    verify_server: Some(true),
    transport: Transport::Tls,
    listener: Some(LISTENER_A),
    barred: true,
};
/// `trunk-b`'s: the opposite of `trunk-a`'s on every count.
const TRUNK_B: Settings = Settings {
    verify_server: Some(false),
    transport: Transport::Tcp,
    listener: Some(LISTENER_B),
    barred: false,
};
/// `trunk-c`'s, alone on [`OWN`].
const TRUNK_C: Settings = Settings {
    verify_server: Some(false),
    transport: Transport::Tls,
    listener: Some(LISTENER_C),
    barred: false,
};

/// A group named `name` with one destination configured by hostname (`host`,
/// resolved to `address`) and `settings`.
fn hostname_group(name: &str, host: &str, address: &str, settings: &Settings) -> DispatcherGroup {
    let destination = Destination::new(
        format!("sip:{host}"),
        addr(address),
        settings.transport,
        1,
        1,
    )
    .with_address_str(host.to_string())
    .with_verify_server(settings.verify_server);
    let setting = if settings.barred {
        crate::b2bua::session_modification::SessionModification::Barred
    } else {
        crate::b2bua::session_modification::SessionModification::Allowed
    };
    DispatcherGroup::new(name.to_string(), Algorithm::Weighted, vec![destination])
        .with_listener(settings.listener.map(addr))
        .with_session_modification(setting)
}

/// `trunk-a` and `trunk-b` on [`SHARED`], registered in `order`, and
/// `trunk-c` alone on [`OWN`].
fn shared_host(order: [&str; 2]) -> DispatcherManager {
    let manager = DispatcherManager::new();
    for name in order {
        let settings = if name == "trunk-a" {
            &TRUNK_A
        } else {
            &TRUNK_B
        };
        manager.add_group(hostname_group(name, SHARED, SHARED_ADDRESS, settings));
    }
    manager.add_group(hostname_group("trunk-c", OWN, OWN_ADDRESS, &TRUNK_C));
    manager
}

/// Both registration orders: whatever a lookup meets first must not matter.
const ORDERS: [[&str; 2]; 2] = [["trunk-a", "trunk-b"], ["trunk-b", "trunk-a"]];

#[test]
fn a_leg_through_a_group_takes_every_setting_from_that_group_on_a_shared_host() {
    for order in ORDERS {
        let manager = shared_host(order);
        let shared = addr(SHARED_ADDRESS);
        for (group, settings) in [("trunk-a", &TRUNK_A), ("trunk-b", &TRUNK_B)] {
            assert_eq!(
                manager.verify_server_via_group(Some(group), SHARED, shared),
                settings.verify_server,
                "{group}'s verify_server ({order:?})"
            );
            assert_eq!(
                manager.cached_address_via_group(Some(group), SHARED),
                Some((shared, settings.transport)),
                "{group}'s transport ({order:?})"
            );
            assert_eq!(
                manager.call_listener_via_group(Some(group), SHARED, shared),
                settings.listener.map(addr),
                "{group}'s listener ({order:?})"
            );
            assert_eq!(
                manager.bars_session_modification_via_group(Some(group), SHARED_URI, shared),
                settings.barred,
                "{group}'s session modification ({order:?})"
            );
        }
    }
}

#[test]
fn a_leg_naming_no_group_gets_the_safe_answer_where_the_groups_disagree() {
    for order in ORDERS {
        let manager = shared_host(order);
        let shared = addr(SHARED_ADDRESS);
        assert_eq!(
            manager.verify_server_via_group(None, SHARED, shared),
            Some(true),
            "the strictest: one group verifies ({order:?})"
        );
        assert_eq!(
            manager.cached_address_via_group(None, SHARED),
            None,
            "no group's transport is picked: the leg resolves as any URI ({order:?})"
        );
        assert_eq!(
            manager.call_listener_via_group(None, SHARED, shared),
            None,
            "no group's listener is picked: the leg leaves the default way ({order:?})"
        );
        assert!(
            manager.bars_session_modification_via_group(None, SHARED_URI, shared),
            "barred, as one group bars it ({order:?})"
        );
    }
}

#[test]
fn verification_without_a_group_is_the_strictest_the_groups_ask_for() {
    let cases = [
        (Some(true), None, Some(true)),
        (Some(false), None, None),
        (Some(false), Some(false), Some(false)),
        (None, None, None),
    ];
    for (first, second, strictest) in cases {
        for flip in [false, true] {
            let (one, two) = if flip {
                (second, first)
            } else {
                (first, second)
            };
            let manager = DispatcherManager::new();
            for (name, verify_server) in [("trunk-a", one), ("trunk-b", two)] {
                let settings = Settings {
                    verify_server,
                    ..TRUNK_C
                };
                manager.add_group(hostname_group(name, SHARED, SHARED_ADDRESS, &settings));
            }
            assert_eq!(
                manager.verify_server_via_group(None, SHARED, addr(SHARED_ADDRESS)),
                strictest,
                "{one:?} and {two:?}"
            );
        }
    }
}

#[test]
fn a_host_one_group_owns_answers_as_it_always_has() {
    let manager = shared_host(ORDERS[0]);
    let own = addr(OWN_ADDRESS);
    assert_eq!(manager.verify_server_via_group(None, OWN, own), Some(false));
    assert_eq!(
        manager.cached_address_via_group(None, OWN),
        Some((own, Transport::Tls))
    );
    assert_eq!(
        manager.call_listener_via_group(None, OWN, own),
        Some(addr(LISTENER_C))
    );
    assert!(!manager.bars_session_modification_via_group(
        None,
        "sip:+15550100@own.test.invalid:5061",
        own
    ));
    // The group-less forms are the same lookups.
    assert_eq!(manager.verify_server_for(OWN, own), Some(false));
    assert_eq!(manager.cached_address_for(OWN), Some((own, Transport::Tls)));
    assert_eq!(manager.call_listener_for(OWN, own), Some(addr(LISTENER_C)));
}

#[test]
fn the_group_less_forms_never_take_the_first_group_either() {
    for order in ORDERS {
        let manager = shared_host(order);
        let shared = addr(SHARED_ADDRESS);
        assert_eq!(manager.verify_server_for(SHARED, shared), Some(true));
        assert_eq!(manager.cached_address_for(SHARED), None);
        assert_eq!(manager.call_listener_for(SHARED, shared), None);
        assert!(manager.bars_session_modification_toward(SHARED_URI, shared));
    }
}

#[test]
fn a_leg_through_a_group_never_takes_another_groups_destination() {
    let manager = shared_host(ORDERS[0]);
    let shared = addr(SHARED_ADDRESS);
    assert_eq!(
        manager.verify_server_via_group(Some("trunk-c"), SHARED, shared),
        None
    );
    assert_eq!(
        manager.cached_address_via_group(Some("trunk-c"), SHARED),
        None
    );
    assert_eq!(
        manager.call_listener_via_group(Some("trunk-c"), SHARED, shared),
        None
    );
}

#[test]
fn groups_sharing_an_address_follow_the_same_rule() {
    // Destinations configured as a bare IP:port are found by address alone.
    for order in [["one", "two"], ["two", "one"]] {
        let manager = DispatcherManager::new();
        for name in order {
            let listener = if name == "one" {
                LISTENER_A
            } else {
                LISTENER_B
            };
            manager.add_group(group(name, TRUNK).with_listener(Some(addr(listener))));
        }
        assert_eq!(
            manager.call_listener_via_group(Some("two"), "", addr(TRUNK)),
            Some(addr(LISTENER_B))
        );
        assert_eq!(
            manager.call_listener_via_group(Some("one"), "", addr(TRUNK)),
            Some(addr(LISTENER_A))
        );
        assert_eq!(manager.call_listener_via_group(None, "", addr(TRUNK)), None);
    }
}

#[test]
fn a_proxied_carrier_through_a_group_goes_to_that_groups_proxies_alone() {
    let proxied = |name: &str, proxy: &str| {
        let outbound = crate::config::OutboundProxy::parse("proxy", proxy, Transport::Udp)
            .expect("a valid proxy");
        DispatcherGroup::new(
            name.to_string(),
            Algorithm::Weighted,
            vec![Destination::new(
                "sip:carrier.test.invalid:5060".to_string(),
                addr(&proxy["sip:".len()..]),
                Transport::Udp,
                1,
                1,
            )
            .with_proxy(outbound)],
        )
    };
    let manager = DispatcherManager::new();
    manager.add_group(proxied("trunk-a", "sip:192.0.2.50:5060"));
    manager.add_group(proxied("trunk-b", "sip:192.0.2.51:5060"));
    let host = "carrier.test.invalid:5060";
    let through_b = manager.proxy_routes_via_group(Some("trunk-b"), host);
    assert_eq!(
        through_b
            .iter()
            .map(|route| route.address)
            .collect::<Vec<_>>(),
        vec![addr("192.0.2.51:5060")]
    );
    assert_eq!(
        manager.proxy_routes_via_group(None, host).len(),
        2,
        "with no group every proxy stays a failover candidate"
    );
}

// ---------------------------------------------------------------------------
// One warning per shared host, at configuration time
// ---------------------------------------------------------------------------

/// Run `configure` with the gateway's warnings captured; what was logged.
fn warnings_while(configure: impl FnOnce()) -> String {
    let log = crate::log_capture::LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .with_writer(log.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        configure();
    });
    log.rendered()
}

const SHARED_HOST_WARNING: &str = "gateway groups share a host with different settings";

#[test]
fn a_host_groups_share_with_different_settings_is_warned_about_once() {
    let manager = DispatcherManager::new();
    let rendered = warnings_while(|| {
        manager.add_group(hostname_group("trunk-a", SHARED, SHARED_ADDRESS, &TRUNK_A));
        manager.add_group(hostname_group("trunk-b", SHARED, SHARED_ADDRESS, &TRUNK_B));
        // Neither an unrelated group nor the same group again warns twice.
        manager.add_group(hostname_group("trunk-c", OWN, OWN_ADDRESS, &TRUNK_C));
        manager.add_group(hostname_group("trunk-b", SHARED, SHARED_ADDRESS, &TRUNK_B));
    });
    let warnings: Vec<&str> = rendered
        .lines()
        .filter(|line| line.contains(SHARED_HOST_WARNING))
        .collect();
    assert_eq!(warnings.len(), 1, "{rendered}");
    let warning = warnings[0];
    for expected in [
        "carrier.test.invalid:5061",
        "trunk-a",
        "trunk-b",
        "verify_server",
        "transport",
        "listener",
        "session_modification",
    ] {
        assert!(warning.contains(expected), "{expected} in {warning}");
    }
    assert!(!warning.contains("trunk-c"), "{warning}");
}

#[test]
fn groups_that_agree_or_keep_to_their_own_hosts_are_not_warned_about() {
    let manager = DispatcherManager::new();
    let rendered = warnings_while(|| {
        manager.add_group(hostname_group("trunk-a", SHARED, SHARED_ADDRESS, &TRUNK_C));
        manager.add_group(hostname_group("trunk-b", SHARED, SHARED_ADDRESS, &TRUNK_C));
        manager.add_group(hostname_group("trunk-c", OWN, OWN_ADDRESS, &TRUNK_A));
    });
    assert!(!rendered.contains(SHARED_HOST_WARNING), "{rendered}");
}
