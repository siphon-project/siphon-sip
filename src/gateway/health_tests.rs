//! Destination health states: unknown until the first probe answers, unknown
//! as a last resort in selection, the last probe's outcome, and the rejected
//! rows a script can read.

use std::sync::Arc;

use super::health::{HealthState, RejectedRow};
use super::tests::test_uac;
use super::{
    apply_probe_response, spawn_health_probers, Algorithm, Destination, DispatcherGroup,
    DispatcherManager, ProbeConfig,
};
use crate::transport::Transport;

fn destination(uri: &str, host: u8, priority: u32) -> Destination {
    Destination::new(
        uri.to_string(),
        format!("198.51.100.{host}:5060").parse().expect("address"),
        Transport::Udp,
        1,
        priority,
    )
}

fn response(status: u16) -> crate::sip::message::SipMessage {
    use crate::sip::message::{SipMessage, StartLine, StatusLine, Version};
    SipMessage {
        start_line: StartLine::Response(StatusLine {
            version: Version::sip_2_0(),
            status_code: status,
            reason_phrase: "Test".to_string(),
            generated_locally: false,
        }),
        headers: crate::sip::headers::SipHeaders::new(),
        body: Vec::new(),
    }
}

fn group(name: &str, destinations: Vec<Destination>, probe: bool) -> DispatcherGroup {
    DispatcherGroup::new(name.to_string(), Algorithm::RoundRobin, destinations).with_probe_config(
        ProbeConfig {
            enabled: probe,
            ..Default::default()
        },
    )
}

/// A probed group's destination, once its prober runs, is unknown: nothing
/// has answered it yet, so it is neither healthy nor down.
#[tokio::test]
async fn a_probed_destination_is_unknown_until_a_probe_answers() {
    let uac = test_uac();
    let manager = Arc::new(DispatcherManager::new());
    spawn_health_probers(Arc::clone(&manager), Arc::clone(&uac.sender));

    manager.add_group(group(
        "carriers",
        vec![destination("sip:gw1.example.com", 1, 1)],
        true,
    ));

    let destinations = manager.destinations_of("carriers");
    assert_eq!(destinations[0].state(), HealthState::Unknown);
    assert!(!destinations[0].is_healthy(), "unknown is not healthy");
    assert_eq!(destinations[0].last_probe(), None);
}

/// A group nobody probes keeps routing to its destinations as before, and
/// says so: unprobed, healthy.
#[tokio::test]
async fn an_unprobed_group_reports_unprobed_and_healthy() {
    let uac = test_uac();
    let manager = Arc::new(DispatcherManager::new());
    spawn_health_probers(Arc::clone(&manager), Arc::clone(&uac.sender));

    manager.add_group(group(
        "static",
        vec![destination("sip:gw1.example.com", 1, 1)],
        false,
    ));

    let destinations = manager.destinations_of("static");
    assert_eq!(destinations[0].state(), HealthState::Unprobed);
    assert!(destinations[0].is_healthy());
}

#[test]
fn a_probe_answer_moves_unknown_to_up_and_is_recorded() {
    let dest = destination("sip:gw1.example.com", 1, 1);
    dest.begin_probing();
    let before = std::time::SystemTime::now();

    apply_probe_response(&dest, Some(&response(200)), 3);

    assert_eq!(dest.state(), HealthState::Up);
    assert!(dest.is_healthy());
    let record = dest.last_probe().expect("probe recorded");
    assert_eq!(record.status, Some(200));
    assert!(record.at >= before);
}

/// A destination that has never answered has no record for the threshold to
/// protect: its first failed probe takes it down.
#[test]
fn the_first_failed_probe_of_an_unknown_destination_takes_it_down() {
    let dest = destination("sip:gw1.example.com", 1, 1);
    dest.begin_probing();

    apply_probe_response(&dest, None, 3);

    assert_eq!(dest.state(), HealthState::Down);
    let record = dest.last_probe().expect("probe recorded");
    assert_eq!(record.status, None, "a timeout has no status");
}

/// An up destination keeps the threshold: one lost probe does not take a
/// working trunk out.
#[test]
fn an_up_destination_goes_down_only_past_the_threshold() {
    let dest = destination("sip:gw1.example.com", 1, 1);
    dest.begin_probing();
    apply_probe_response(&dest, Some(&response(200)), 3);

    apply_probe_response(&dest, None, 3);
    apply_probe_response(&dest, None, 3);
    assert_eq!(dest.state(), HealthState::Up);

    apply_probe_response(&dest, None, 3);
    assert_eq!(dest.state(), HealthState::Down);
}

#[test]
fn a_503_is_recorded_with_its_status() {
    let dest = destination("sip:gw1.example.com", 1, 1);
    dest.begin_probing();

    apply_probe_response(&dest, Some(&response(503)), 3);

    assert_eq!(dest.state(), HealthState::Down);
    assert_eq!(dest.last_probe().expect("recorded").status, Some(503));
}

/// The prober taking a group over must not wipe what an earlier prober
/// learned: a destination carried into a replaced group keeps its verdict.
#[test]
fn begin_probing_leaves_a_judged_destination_alone() {
    let up = destination("sip:gw1.example.com", 1, 1);
    up.mark_up();
    up.begin_probing();
    assert_eq!(up.state(), HealthState::Up);

    let down = destination("sip:gw2.example.com", 2, 1);
    down.mark_down();
    down.begin_probing();
    assert_eq!(down.state(), HealthState::Down);
}

fn probed(group: &DispatcherGroup) {
    for destination in group.all_destinations() {
        destination.begin_probing();
    }
}

/// Unknown is a last resort: never chosen while anything in the group is up,
/// even an up destination in a lower-preference tier.
#[test]
fn an_unknown_destination_is_never_chosen_over_an_up_one() {
    let group = group(
        "carriers",
        vec![
            destination("sip:new.example.com", 1, 1),
            destination("sip:known.example.com", 2, 2),
        ],
        true,
    );
    probed(&group);
    group.all_destinations()[1].mark_up();

    for _ in 0..10 {
        let chosen = group.select(None, None).expect("a destination");
        assert_eq!(chosen.uri, "sip:known.example.com");
    }
}

/// With nothing up, an unknown destination still takes the call: a node that
/// just started does not refuse traffic before its first probe answers.
#[test]
fn an_unknown_destination_is_chosen_when_nothing_is_up() {
    let group = group(
        "carriers",
        vec![
            destination("sip:dead.example.com", 1, 1),
            destination("sip:new.example.com", 2, 2),
        ],
        true,
    );
    probed(&group);
    group.all_destinations()[0].mark_down();

    let chosen = group.select(None, None).expect("the unknown one");
    assert_eq!(chosen.uri, "sip:new.example.com");
}

#[test]
fn a_down_destination_is_never_chosen() {
    let group = group(
        "carriers",
        vec![destination("sip:dead.example.com", 1, 1)],
        true,
    );
    probed(&group);
    group.all_destinations()[0].mark_down();

    assert!(group.select(None, None).is_none());
}

/// A dial into a group whose members are all still unknown is accepted, as
/// selection would route it.
#[test]
fn a_group_of_unknown_destinations_is_available_to_a_dial() {
    let manager = DispatcherManager::new();
    let group = group(
        "carriers",
        vec![destination("sip:new.example.com", 1, 1)],
        true,
    );
    probed(&group);
    manager.add_group(group);

    assert!(manager.check_member_available("carriers").is_ok());
}

#[test]
fn rejected_rows_list_configuration_then_source_and_are_replaced_whole() {
    let manager = DispatcherManager::new();
    let row = |uri: &str, reason: &str| RejectedRow {
        group: "carriers".to_string(),
        uri: uri.to_string(),
        reason: reason.to_string(),
    };
    manager.set_configured_rejected(vec![row("sip:a.invalid", "cannot resolve")]);
    manager.set_source_rejected(vec![row("sip:b.invalid", "cannot resolve")]);

    let uris: Vec<String> = manager.rejected().into_iter().map(|r| r.uri).collect();
    assert_eq!(uris, ["sip:a.invalid", "sip:b.invalid"]);

    manager.set_source_rejected(Vec::new());
    assert_eq!(manager.rejected().len(), 1);
}
