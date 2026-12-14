//! A gateway source row's `listener`: the listener every call toward a source
//! group leaves from, checked as `gateway.groups[].listener` is, and where the
//! group's probes leave from when no row names a `probe_listener`.

use super::*;

/// A node with a phones' TLS hop, a trunk listener bound to the wildcard and a
/// second trunk listener.
fn listen() -> crate::config::ListenConfig {
    serde_saphyr::from_str(concat!(
        "udp: [\"192.0.2.10:5060\"]\n",
        "tls:\n",
        "  - address: \"192.0.2.10:5061\"\n",
        "    advertise: \"198.51.100.7\"\n",
        "  - address: \"0.0.0.0:5068\"\n",
        "    advertise: \"sbc.example.test:5068\"\n",
        "  - \"192.0.2.10:5069\"\n",
    ))
    .expect("listen block")
}

fn rows(json: &str) -> Vec<GatewayRow> {
    let response: GatewayListResponse =
        serde_json::from_str(&format!(r#"{{"gateways":[{json}]}}"#)).expect("the contract parses");
    response.gateways
}

const TLS_TRUNK: &str = r#""group":"trunk","uri":"sip:trunk.example.test:5061;transport=tls","address":"203.0.113.30:5061""#;
const SECOND_TRUNK: &str = r#""group":"trunk","uri":"sip:trunk2.example.test:5061;transport=tls","address":"203.0.113.31:5061""#;

fn addr(text: &str) -> std::net::SocketAddr {
    text.parse().expect("address")
}

#[test]
fn the_http_contract_carries_listener() {
    let parsed = rows(&format!(r#"{{{TLS_TRUNK},"listener":"0.0.0.0:5068"}}"#));
    assert_eq!(parsed[0].listener.as_deref(), Some("0.0.0.0:5068"));
    let serialised = serde_json::to_string(&parsed[0]).expect("serialises");
    assert!(
        serialised.contains(r#""listener":"0.0.0.0:5068""#),
        "{serialised}"
    );
    let without = serde_json::to_string(&rows(&format!("{{{TLS_TRUNK}}}"))[0]).expect("serialises");
    assert!(!without.contains("listener"), "no null: {without}");
}

#[test]
fn a_row_listener_pins_the_calls_and_the_probes_of_the_group() {
    let manager = Arc::new(DispatcherManager::new());
    let report = apply_rows_with(
        &manager,
        &rows(&format!(r#"{{{TLS_TRUNK},"listener":"0.0.0.0:5068"}}"#)),
        Some(&listen()),
    );
    assert_eq!((report.rejected, report.added), (0, 1));
    let group = manager.get_group("trunk").expect("group");
    assert_eq!(group.listener, Some(addr("0.0.0.0:5068")));
    assert_eq!(group.probe_listener, Some(addr("0.0.0.0:5068")));
    assert_eq!(
        manager.call_listener_for("", addr("203.0.113.30:5061")),
        Some(addr("0.0.0.0:5068"))
    );
}

#[test]
fn a_row_probe_listener_still_names_where_the_probes_leave_from() {
    let manager = Arc::new(DispatcherManager::new());
    apply_rows_with(
        &manager,
        &rows(&format!(
            r#"{{{TLS_TRUNK},"listener":"0.0.0.0:5068","probe_listener":"192.0.2.10:5069"}}"#
        )),
        Some(&listen()),
    );
    let group = manager.get_group("trunk").expect("group");
    assert_eq!(group.listener, Some(addr("0.0.0.0:5068")));
    assert_eq!(group.probe_listener, Some(addr("192.0.2.10:5069")));
}

#[test]
fn listener_is_group_wide_and_comes_from_the_first_row_carrying_it() {
    let manager = Arc::new(DispatcherManager::new());
    apply_rows_with(
        &manager,
        &rows(&format!(
            r#"{{{TLS_TRUNK}}},{{{SECOND_TRUNK},"listener":"0.0.0.0:5068"}}"#
        )),
        Some(&listen()),
    );
    assert_eq!(
        manager.call_listener_for("", addr("203.0.113.30:5061")),
        Some(addr("0.0.0.0:5068")),
        "a destination whose own row names none takes the group's"
    );
}

#[test]
fn a_listener_no_listener_binds_refuses_the_group() {
    let manager = Arc::new(DispatcherManager::new());
    let report = apply_rows_with(
        &manager,
        &rows(&format!(r#"{{{TLS_TRUNK},"listener":"192.0.2.10:5099"}}"#)),
        Some(&listen()),
    );
    assert_eq!((report.rejected, report.added), (1, 0));
    assert!(manager.get_group("trunk").is_none());
}

#[test]
fn changing_listener_replaces_the_group() {
    let manager = Arc::new(DispatcherManager::new());
    apply_rows_with(
        &manager,
        &rows(&format!(r#"{{{TLS_TRUNK},"listener":"0.0.0.0:5068"}}"#)),
        Some(&listen()),
    );
    let unchanged = apply_rows_with(
        &manager,
        &rows(&format!(r#"{{{TLS_TRUNK},"listener":"0.0.0.0:5068"}}"#)),
        Some(&listen()),
    );
    assert_eq!(unchanged.updated, 0);
    let changed = apply_rows_with(
        &manager,
        &rows(&format!(r#"{{{TLS_TRUNK},"listener":"192.0.2.10:5069"}}"#)),
        Some(&listen()),
    );
    assert_eq!(changed.updated, 1);
    assert_eq!(
        manager.call_listener_for("", addr("203.0.113.30:5061")),
        Some(addr("192.0.2.10:5069"))
    );
}
