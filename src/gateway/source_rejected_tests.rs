//! A source row that cannot be built: no change to the group while it stays
//! broken, and listed by `gateway.rejected()` until it builds.

use super::*;
use crate::gateway::tests::test_uac;

/// The source's answer for `rows`, as the HTTP contract carries it.
fn rows(json: &str) -> Vec<GatewayRow> {
    let response: GatewayListResponse =
        serde_json::from_str(&format!(r#"{{"gateways":[{json}]}}"#)).expect("the contract parses");
    response.gateways
}

const GOOD: &str = r#"{"group":"trunk","uri":"sip:gw1.example.com:5061;transport=tls","address":"203.0.113.30:5061"}"#;
/// A hostname under `.invalid` never resolves (RFC 6761 §6.4).
const UNRESOLVABLE: &str = r#"{"group":"trunk","uri":"sip:gw2.example.com:5061;transport=tls","address":"gw2.unresolvable.invalid:5061"}"#;

/// The regression: one good row and one whose host does not resolve, on every
/// poll. After the first poll nothing changes, so the group and its prober are
/// left alone instead of being rebuilt every refresh.
#[tokio::test]
async fn a_row_that_stays_unbuildable_is_no_change_and_keeps_the_prober() {
    let uac = test_uac();
    let manager = Arc::new(DispatcherManager::new());
    crate::gateway::spawn_health_probers(Arc::clone(&manager), Arc::clone(&uac.sender));
    let answer = rows(&format!("{GOOD},{UNRESOLVABLE}"));

    let first = apply_rows(&manager, &answer);
    assert_eq!(first.added, 1);
    assert_eq!(first.rejected, 1);
    let group = manager.get_group("trunk").expect("group");
    let prober = manager.prober_handle("trunk").expect("prober started");

    let second = apply_rows(&manager, &answer);

    assert_eq!(
        second.updated, 0,
        "a persistently rejected row is no change"
    );
    assert_eq!(second.added, 0);
    assert_eq!(second.rejected, 1, "still reported as rejected");
    assert!(
        Arc::ptr_eq(&group, &manager.get_group("trunk").expect("group")),
        "the group was rebuilt"
    );
    let still = manager.prober_handle("trunk").expect("prober");
    assert!(!prober.is_finished(), "the prober was stopped");
    assert_eq!(prober.id(), still.id(), "the prober was restarted");
}

/// A real change next to the broken row still rebuilds the group.
#[test]
fn a_real_change_beside_an_unbuildable_row_still_updates_the_group() {
    let manager = Arc::new(DispatcherManager::new());
    apply_rows(&manager, &rows(&format!("{GOOD},{UNRESOLVABLE}")));

    let reweighted = GOOD.replace(r#""address""#, r#""weight":5,"address""#);
    let report = apply_rows(&manager, &rows(&format!("{reweighted},{UNRESOLVABLE}")));

    assert_eq!(report.updated, 1);
    assert_eq!(manager.destinations_of("trunk")[0].weight, 5);
}

/// A row that used to build and now does not takes its destination out.
#[test]
fn a_row_that_stops_building_removes_its_destination() {
    let manager = Arc::new(DispatcherManager::new());
    let second = r#"{"group":"trunk","uri":"sip:gw2.example.com:5061;transport=tls","address":"203.0.113.31:5061"}"#;
    apply_rows(&manager, &rows(&format!("{GOOD},{second}")));
    assert_eq!(manager.destinations_of("trunk").len(), 2);

    let report = apply_rows(&manager, &rows(&format!("{GOOD},{UNRESOLVABLE}")));

    assert_eq!(report.updated, 1);
    assert_eq!(manager.destinations_of("trunk").len(), 1);
}

#[test]
fn an_unbuildable_row_is_listed_with_its_reason_until_it_builds() {
    let manager = Arc::new(DispatcherManager::new());
    apply_rows(&manager, &rows(&format!("{GOOD},{UNRESOLVABLE}")));

    let rejected = manager.rejected();
    assert_eq!(rejected.len(), 1);
    assert_eq!(rejected[0].group, "trunk");
    assert_eq!(rejected[0].uri, "sip:gw2.example.com:5061;transport=tls");
    assert!(
        rejected[0].reason.contains("resolve"),
        "reason: {}",
        rejected[0].reason
    );

    let fixed = UNRESOLVABLE.replace("gw2.unresolvable.invalid", "203.0.113.31");
    apply_rows(&manager, &rows(&format!("{GOOD},{fixed}")));

    assert!(
        manager.rejected().is_empty(),
        "the fixed row is still listed"
    );
}

/// A row refused before it is ever built (here a secret without a username)
/// is listed too.
#[test]
fn an_invalid_row_is_listed_with_its_reason() {
    let manager = Arc::new(DispatcherManager::new());
    let orphan = r#"{"group":"trunk","uri":"sip:gw3.example.com","address":"203.0.113.32:5060","password":"secret"}"#;

    apply_rows(&manager, &rows(&format!("{GOOD},{orphan}")));

    let rejected = manager.rejected();
    assert_eq!(rejected.len(), 1);
    assert_eq!(rejected[0].uri, "sip:gw3.example.com");
    assert!(!rejected[0].reason.is_empty());
}

/// Switching a source group's probing off leaves no prober to judge its
/// destinations, so one still unknown goes back to unprobed (and in service),
/// not to an "up" no probe ever said.
#[tokio::test]
async fn switching_probing_off_makes_an_unknown_destination_unprobed() {
    let uac = test_uac();
    let manager = Arc::new(DispatcherManager::new());
    crate::gateway::spawn_health_probers(Arc::clone(&manager), Arc::clone(&uac.sender));
    apply_rows(&manager, &rows(GOOD));
    let destination = Arc::clone(&manager.destinations_of("trunk")[0]);
    assert_eq!(destination.state(), crate::gateway::HealthState::Unknown);

    let unprobed = GOOD.replace(r#""address""#, r#""probe":false,"address""#);
    assert_eq!(apply_rows(&manager, &rows(&unprobed)).updated, 1);

    assert_eq!(destination.state(), crate::gateway::HealthState::Unprobed);
    assert!(destination.is_healthy());
}
