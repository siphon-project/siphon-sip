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
