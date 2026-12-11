//! A gateway source row's `probe_listener`: the listener a source group's
//! probes leave from and advertise, checked as `gateway.groups[].probe_listener`
//! is.

use super::*;

/// The listeners of a node with a phones' TLS hop and a trunk listener bound
/// to the wildcard, advertising the name its certificate carries.
fn listen() -> crate::config::ListenConfig {
    serde_saphyr::from_str(concat!(
        "udp: [\"192.0.2.10:5060\"]\n",
        "tls:\n",
        "  - address: \"192.0.2.10:5061\"\n",
        "    advertise: \"198.51.100.7\"\n",
        "  - address: \"0.0.0.0:5068\"\n",
        "    advertise: \"sbc.example.test:5068\"\n",
    ))
    .expect("listen block")
}

/// The source's answer for `rows`, as the HTTP contract carries it.
fn rows(json: &str) -> Vec<GatewayRow> {
    let response: GatewayListResponse =
        serde_json::from_str(&format!(r#"{{"gateways":[{json}]}}"#)).expect("the contract parses");
    response.gateways
}

const TLS_TRUNK: &str = r#""group":"trunk","uri":"sip:trunk.example.test:5061;transport=tls","address":"203.0.113.30:5061""#;

fn wildcard() -> std::net::SocketAddr {
    "0.0.0.0:5068".parse().expect("address")
}

#[test]
fn the_http_contract_carries_probe_listener() {
    let parsed = rows(&format!(
        r#"{{{TLS_TRUNK},"probe_listener":"0.0.0.0:5068"}}"#
    ));
    assert_eq!(parsed[0].probe_listener.as_deref(), Some("0.0.0.0:5068"));
    let serialised = serde_json::to_string(&parsed[0]).expect("serialises");
    assert!(
        serialised.contains(r#""probe_listener":"0.0.0.0:5068""#),
        "{serialised}"
    );

    let without = rows(&format!("{{{TLS_TRUNK}}}"));
    assert_eq!(without[0].probe_listener, None);
    let serialised = serde_json::to_string(&without[0]).expect("serialises");
    assert!(
        !serialised.contains("probe_listener"),
        "no null: {serialised}"
    );
}

#[test]
fn a_row_probe_listener_reaches_the_group_the_prober_reads() {
    let manager = Arc::new(DispatcherManager::new());
    let report = apply_rows_with(
        &manager,
        &rows(&format!(
            r#"{{{TLS_TRUNK},"probe_listener":"0.0.0.0:5068"}}"#
        )),
        Some(&listen()),
    );
    assert_eq!(report.rejected, 0);
    assert_eq!(report.added, 1);
    let group = manager.get_group("trunk").expect("group");
    assert_eq!(group.probe_listener, Some(wildcard()));
}

#[test]
fn a_group_without_probe_listener_keeps_the_default_identity() {
    let manager = Arc::new(DispatcherManager::new());
    apply_rows_with(
        &manager,
        &rows(&format!("{{{TLS_TRUNK}}}")),
        Some(&listen()),
    );
    assert_eq!(
        manager.get_group("trunk").expect("group").probe_listener,
        None
    );
}

#[test]
fn probe_listener_is_group_wide_and_comes_from_the_first_row_carrying_it() {
    let manager = Arc::new(DispatcherManager::new());
    let json = format!(
        concat!(
            r#"{{"group":"trunk","uri":"sip:a.example.test:5061;transport=tls","address":"203.0.113.31:5061"}},"#,
            r#"{{{trunk},"probe_listener":"0.0.0.0:5068"}},"#,
            r#"{{"group":"trunk","uri":"sip:b.example.test:5061;transport=tls","address":"203.0.113.32:5061","probe_listener":"192.0.2.10:5061"}}"#,
        ),
        trunk = TLS_TRUNK
    );
    let report = apply_rows_with(&manager, &rows(&json), Some(&listen()));
    assert_eq!(report.rejected, 0);
    let group = manager.get_group("trunk").expect("group");
    assert_eq!(group.probe_listener, Some(wildcard()));
    assert_eq!(group.all_destinations().len(), 3);
}

#[test]
fn a_probe_listener_no_listener_binds_refuses_a_new_group() {
    let manager = Arc::new(DispatcherManager::new());
    let report = apply_rows_with(
        &manager,
        &rows(&format!(
            r#"{{{TLS_TRUNK},"probe_listener":"0.0.0.0:5099"}}"#
        )),
        Some(&listen()),
    );
    assert_eq!(report.rejected, 1);
    assert_eq!(report.added, 0);
    assert!(
        manager.get_group("trunk").is_none(),
        "never provisioned with another identity"
    );
}

#[test]
fn a_probe_listener_of_another_transport_is_refused() {
    let error = DesiredProbe {
        listener: Some("192.0.2.10:5060".to_string()),
        ..Default::default()
    }
    .listener(
        "trunk",
        &[desired_destination(&rows(&format!("{{{TLS_TRUNK}}}"))[0]).expect("row")],
        Some(&listen()),
    )
    .expect_err("a UDP listener cannot probe a TLS trunk");
    assert!(
        error.contains("gateway source group trunk: probe_listener"),
        "{error}"
    );
    assert!(
        error.contains("no TLS listener is bound at 192.0.2.10:5060"),
        "{error}"
    );
}

#[test]
fn a_probe_listener_that_is_not_an_address_is_refused() {
    let error = DesiredProbe {
        listener: Some("sbc.example.test".to_string()),
        ..Default::default()
    }
    .listener(
        "trunk",
        &[desired_destination(&rows(&format!("{{{TLS_TRUNK}}}"))[0]).expect("row")],
        Some(&listen()),
    )
    .expect_err("a host name is not a listener");
    assert!(error.contains("is not an <ip>:<port> address"), "{error}");
}

#[test]
fn a_probe_listener_on_a_node_without_listeners_is_refused() {
    let manager = Arc::new(DispatcherManager::new());
    let report = apply_rows_with(
        &manager,
        &rows(&format!(
            r#"{{{TLS_TRUNK},"probe_listener":"0.0.0.0:5068"}}"#
        )),
        None,
    );
    assert_eq!(report.rejected, 1);
    assert!(manager.get_group("trunk").is_none());
}

#[test]
fn a_bad_probe_listener_leaves_the_live_group_exactly_as_it_was() {
    let manager = Arc::new(DispatcherManager::new());
    apply_rows_with(
        &manager,
        &rows(&format!(
            r#"{{{TLS_TRUNK},"probe_listener":"0.0.0.0:5068"}}"#
        )),
        Some(&listen()),
    );
    let before = manager.get_group("trunk").expect("group");

    let report = apply_rows_with(
        &manager,
        &rows(&format!(
            r#"{{{TLS_TRUNK},"probe_listener":"0.0.0.0:5099"}}"#
        )),
        Some(&listen()),
    );
    assert_eq!(report.rejected, 1);
    assert_eq!(report.removed, 0, "a refused group is not a dropped one");
    assert_eq!(report.updated, 0);
    let after = manager.get_group("trunk").expect("still provisioned");
    assert!(
        Arc::ptr_eq(&before, &after),
        "the live group is not replaced"
    );
    assert_eq!(after.probe_listener, Some(wildcard()));
}

#[test]
fn changing_probe_listener_replaces_the_group_and_an_unchanged_one_leaves_it_alone() {
    let manager = Arc::new(DispatcherManager::new());
    let named = rows(&format!(
        r#"{{{TLS_TRUNK},"probe_listener":"0.0.0.0:5068"}}"#
    ));
    apply_rows_with(&manager, &named, Some(&listen()));
    let first = manager.get_group("trunk").expect("group");

    let report = apply_rows_with(&manager, &named, Some(&listen()));
    assert_eq!(report.updated, 0);
    assert!(Arc::ptr_eq(
        &first,
        &manager.get_group("trunk").expect("group")
    ));

    let report = apply_rows_with(
        &manager,
        &rows(&format!("{{{TLS_TRUNK}}}")),
        Some(&listen()),
    );
    assert_eq!(
        report.updated, 1,
        "dropping the listener respawns the prober"
    );
    assert_eq!(
        manager.get_group("trunk").expect("group").probe_listener,
        None
    );
}
