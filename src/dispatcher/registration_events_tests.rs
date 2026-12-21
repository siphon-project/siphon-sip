//! A registration consumer that falls behind its broadcast keeps delivering,
//! counts the loss, and is re-told the current state.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{broadcast, Notify};

use super::*;
use crate::metrics::event_lag::{lagged, LaggedConsumer};
use crate::registrant::{RegistrantCredentials, RegistrantEntry};
use crate::sip::uri::SipUri;
use crate::transport::Transport;

/// The registrar's broadcast capacity in these tests.
const CHANNEL: usize = 1024;

/// More than the broadcast holds, so a consumer parked on its first event
/// lags.
const STORM: usize = 1100;

fn save(registrar: &Registrar, user: &str) {
    registrar
        .save(
            &format!("sip:{user}@example.com"),
            SipUri::new("192.0.2.10".to_string()).with_user(user.to_string()),
            3600,
            1.0,
            format!("call-{user}"),
            1,
        )
        .expect("saved");
}

/// Wait until `seen` holds an entry `matches` accepts, or fail.
async fn wait_for<T: Clone>(seen: &Mutex<Vec<T>>, matches: impl Fn(&T) -> bool) {
    for _ in 0..500 {
        if seen
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .iter()
            .any(&matches)
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the delivery never arrived");
}

/// A delivery sink whose first delivery blocks until `gate` is released — the
/// slow `@registrar.on_change` handler of a registration storm.
fn slow_sink<T: Clone + Send + 'static>(
    seen: Arc<Mutex<Vec<T>>>,
    gate: Arc<Notify>,
) -> impl FnMut(T) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send>> {
    let mut first = true;
    move |change: T| {
        let seen = Arc::clone(&seen);
        let gate = Arc::clone(&gate);
        let block = std::mem::replace(&mut first, false);
        Box::pin(async move {
            if block {
                gate.notified().await;
            }
            seen.lock()
                .unwrap_or_else(|error| error.into_inner())
                .push(change);
        })
    }
}

#[tokio::test]
async fn a_registrar_lag_is_counted_snapshotted_and_survived() {
    crate::metrics::init().expect("the metrics build");
    let registrar = Arc::new(Registrar::default().with_event_capacity(CHANNEL));
    let seen = Arc::new(Mutex::new(Vec::<RegistrarChange>::new()));
    let gate = Arc::new(Notify::new());
    let task = tokio::spawn(drain_registrar_events(
        registrar.subscribe_events(),
        Arc::clone(&registrar),
        slow_sink(Arc::clone(&seen), Arc::clone(&gate)),
    ));

    // The first event parks the consumer; the storm behind it overruns the
    // channel.
    save(&registrar, "first");
    tokio::time::sleep(Duration::from_millis(20)).await;
    let lagged_before = lagged(LaggedConsumer::Registrar);
    let seq_before = crate::control::registration::registrations_reply(&registrar, None, 1)["seq"]
        .as_u64()
        .expect("a seq");
    for index in 0..STORM {
        save(&registrar, &format!("storm{index}"));
    }
    gate.notify_one();

    // Every AoR the registrar holds is re-told: as a snapshot, or by a live
    // event still held in the channel, which takes it out of the snapshot.
    wait_for(&seen, |change: &RegistrarChange| {
        change.is_snapshot() && change.aor == "sip:first@example.com"
    })
    .await;
    // Nothing more arrives once the pending set is drained.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let delivered = seen
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .clone();
    let snapshot: Vec<&String> = delivered
        .iter()
        .filter(|change| change.is_snapshot())
        .map(|change| &change.aor)
        .collect();
    let unique: std::collections::HashSet<&&String> = snapshot.iter().collect();
    assert_eq!(unique.len(), snapshot.len(), "one snapshot per AoR");
    assert!(
        snapshot.len() >= STORM + 1 - CHANNEL,
        "every AoR whose live event was lost is re-told"
    );
    let reported: std::collections::HashSet<&String> =
        delivered.iter().map(|change| &change.aor).collect();
    for aor in registrar.registered_aors() {
        assert!(reported.contains(&aor), "{aor} was not re-told");
    }
    assert!(
        lagged(LaggedConsumer::Registrar) > lagged_before,
        "the lost events are counted"
    );
    // ...and numbered: at least STORM - 1024 events were lost, and the next
    // RegistrationChanged is numbered past them, which is the gap a controller
    // sees and answers by asking for `registrations`.
    let seq_after = crate::control::registration::registrations_reply(&registrar, None, 1)["seq"]
        .as_u64()
        .expect("a seq");
    assert!(
        seq_after >= seq_before + (STORM - 1024) as u64 - 1,
        "the lost events leave a gap in seq: {seq_before} -> {seq_after}"
    );

    // The task is still alive: a change after the lag is delivered as one.
    save(&registrar, "after");
    wait_for(&seen, |change: &RegistrarChange| {
        change.aor == "sip:after@example.com" && change.event == "registered"
    })
    .await;
    assert!(!task.is_finished(), "a lag does not end the event task");
    task.abort();
}

#[tokio::test]
async fn a_registrar_snapshot_delivers_after_the_events_still_held() {
    // The events that survived the lag are still delivered after the
    // snapshot, so a removal among them still reaches the consumer.
    let registrar = Arc::new(Registrar::default().with_event_capacity(CHANNEL));
    let seen = Arc::new(Mutex::new(Vec::<RegistrarChange>::new()));
    let gate = Arc::new(Notify::new());
    let task = tokio::spawn(drain_registrar_events(
        registrar.subscribe_events(),
        Arc::clone(&registrar),
        slow_sink(Arc::clone(&seen), Arc::clone(&gate)),
    ));
    save(&registrar, "first");
    tokio::time::sleep(Duration::from_millis(20)).await;
    for index in 0..STORM {
        save(&registrar, &format!("storm{index}"));
    }
    registrar.remove_all("sip:storm0@example.com");
    gate.notify_one();

    wait_for(&seen, |change: &RegistrarChange| {
        change.aor == "sip:storm0@example.com" && change.event == "deregistered"
    })
    .await;
    let seen = seen.lock().unwrap_or_else(|error| error.into_inner());
    assert!(
        !seen
            .iter()
            .any(|change| change.is_snapshot() && change.aor == "sip:storm0@example.com"),
        "an AoR with no binding left is not in the snapshot"
    );
    task.abort();
}

#[tokio::test]
async fn the_registrar_loop_ends_only_when_the_channel_closes() {
    let registrar = Arc::new(Registrar::default());
    let (sender, receiver) = broadcast::channel(4);
    let seen = Arc::new(Mutex::new(Vec::<RegistrarChange>::new()));
    let sink = Arc::clone(&seen);
    let task = tokio::spawn(drain_registrar_events(receiver, registrar, move |change| {
        sink.lock()
            .unwrap_or_else(|error| error.into_inner())
            .push(change);
        std::future::ready(())
    }));
    sender
        .send(RegistrationEvent::Expired {
            aor: "sip:gone@example.com".to_string(),
        })
        .expect("a receiver is listening");
    drop(sender);
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("the loop ends on close")
        .expect("the loop did not panic");
    assert_eq!(
        *seen.lock().unwrap_or_else(|error| error.into_inner()),
        vec![RegistrarChange {
            aor: "sip:gone@example.com".to_string(),
            event: "expired",
            exchange: None,
        }]
    );
}

pub(super) fn registrant_manager() -> RegistrantManager {
    RegistrantManager::new(
        3600,
        Duration::from_secs(60),
        Duration::from_secs(300),
        crate::config::IdentityHeaders {
            server: None,
            user_agent: None,
        }
        .shared(),
    )
}

pub(super) fn registrant_entry(aor: &str) -> RegistrantEntry {
    RegistrantEntry::new(
        aor.to_string(),
        "sip:registrar.example.net".to_string(),
        "192.0.2.20:5060".parse().expect("an address"),
        Transport::Udp,
        RegistrantCredentials::password("trunk".to_string(), "secret".to_string(), None),
        3600,
        None,
    )
}

#[tokio::test]
async fn a_registrant_lag_is_counted_snapshotted_and_survived() {
    crate::metrics::init().expect("the metrics build");
    let registrant = Arc::new(registrant_manager());
    registrant.add(registrant_entry("sip:trunk-a@example.net"));
    registrant.add(registrant_entry("sip:trunk-b@example.net"));
    let seen = Arc::new(Mutex::new(Vec::<RegistrantChange>::new()));
    let gate = Arc::new(Notify::new());
    let task = tokio::spawn(drain_registrant_events(
        registrant.subscribe_events(),
        Arc::clone(&registrant),
        slow_sink(Arc::clone(&seen), Arc::clone(&gate)),
    ));

    registrant.handle_success("sip:trunk-a@example.net", 3600);
    tokio::time::sleep(Duration::from_millis(20)).await;
    let lagged_before = lagged(LaggedConsumer::Registrant);
    // The registrant's channel holds 64.
    for _ in 0..100 {
        registrant.handle_success("sip:trunk-a@example.net", 3600);
    }
    gate.notify_one();

    wait_for(&seen, |change: &RegistrantChange| {
        change.event == SNAPSHOT && change.aor == "sip:trunk-b@example.net"
    })
    .await;
    // trunk-a's own live events are still held and delivered, which takes it
    // out of the snapshot: it is re-told by those instead.
    let refreshed_after_lag = seen
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .iter()
        .skip(1)
        .any(|change| change.aor == "sip:trunk-a@example.net");
    assert!(refreshed_after_lag, "trunk-a is re-told after the lag");
    assert!(lagged(LaggedConsumer::Registrant) > lagged_before);

    registrant.handle_failure("sip:trunk-b@example.net", 503, None);
    wait_for(&seen, |change: &RegistrantChange| {
        change.aor == "sip:trunk-b@example.net"
            && change.event == "failed"
            && change.status_code == Some(503)
    })
    .await;
    assert!(!task.is_finished(), "a lag does not end the event task");
    task.abort();
}

/// What the script's handler recorded: `SEEN` in the module that defines it.
fn script_seen(
    state: &crate::dispatcher::DispatcherState,
    kind: crate::script::engine::HandlerKind,
) -> Vec<String> {
    use pyo3::types::PyAnyMethods;
    let engine_state = state.engine.state();
    let handlers = engine_state.handlers_for(&kind);
    let handler = handlers.first().expect("the script registered the handler");
    pyo3::Python::attach(|python| {
        handler
            .callable
            .bind(python)
            .getattr("__globals__")
            .and_then(|globals| globals.get_item("SEEN"))
            .and_then(|seen| seen.extract::<Vec<String>>())
            .expect("SEEN is a list of str")
    })
}

#[tokio::test]
async fn a_snapshot_reaches_the_script_and_the_control_plane_as_snapshot() {
    use crate::control::app_event_capture;
    let dispatcher = super::super::test_dispatcher::test_dispatcher_with_script(concat!(
        "from siphon import registrar\n",
        "SEEN = []\n",
        "@registrar.on_change\n",
        "def changed(aor, event, contacts, sequence=None):\n",
        "    SEEN.append(f\"{aor} {event} {len(contacts)} {sequence}\")\n",
    ));
    let state = Arc::new(dispatcher.state);
    let registrar = Arc::clone(crate::script::api::test_registrar());
    let aor = "sip:snapshot-delivery@example.com";
    app_event_capture::watch(aor);
    registrar
        .save(
            aor,
            SipUri::new("192.0.2.30".to_string()).with_user("snapshot-delivery".to_string()),
            3600,
            1.0,
            "call-snapshot".to_string(),
            1,
        )
        .expect("saved");

    super::super::tasks::deliver_registrar_change(
        Arc::clone(&state),
        Arc::clone(&registrar),
        RegistrarChange {
            aor: aor.to_string(),
            event: SNAPSHOT,
            exchange: None,
        },
    )
    .await;

    let published = app_event_capture::take(aor);
    assert_eq!(published.len(), 1);
    assert_eq!(published[0].0, "RegistrationChanged");
    assert_eq!(published[0].1["event"], "snapshot");
    assert_eq!(published[0].1["contacts"].as_array().map(Vec::len), Some(1));
    assert_eq!(published[0].1["contacts"][0]["call_id"], "call-snapshot");
    let sequence = published[0].1["seq"].as_u64().expect("a seq");
    // The script is handed the number the control plane published.
    assert_eq!(
        script_seen(
            &state,
            crate::script::engine::HandlerKind::RegistrarOnChange
        ),
        vec![format!("{aor} snapshot 1 {sequence}")]
    );
    registrar.remove_all(aor);
}

#[tokio::test]
async fn a_three_argument_handler_is_called_as_before_and_numbers_rise() {
    let dispatcher = super::super::test_dispatcher::test_dispatcher_with_script(concat!(
        "from siphon import registrar\n",
        "SEEN = []\n",
        "@registrar.on_change\n",
        "def changed(aor, event, contacts):\n",
        "    SEEN.append(f\"{aor} {event}\")\n",
        "@registrar.on_change\n",
        "def numbered(aor, event, contacts, **extra):\n",
        "    SEEN.append(str(extra['sequence']))\n",
    ));
    let state = Arc::new(dispatcher.state);
    let registrar = Arc::new(Registrar::default());
    for event in ["registered", "refreshed"] {
        super::super::tasks::deliver_registrar_change(
            Arc::clone(&state),
            Arc::clone(&registrar),
            RegistrarChange {
                aor: "sip:three-args@example.com".to_string(),
                event,
                exchange: None,
            },
        )
        .await;
    }
    let seen = script_seen(
        &state,
        crate::script::engine::HandlerKind::RegistrarOnChange,
    );
    assert_eq!(seen[0], "sip:three-args@example.com registered");
    assert_eq!(seen[2], "sip:three-args@example.com refreshed");
    let first: u64 = seen[1].parse().expect("a number through **kwargs");
    let second: u64 = seen[3].parse().expect("a number through **kwargs");
    assert!(second > first, "each change is numbered higher: {seen:?}");
}

#[tokio::test]
async fn a_registrant_snapshot_reaches_the_script_with_its_state() {
    let dispatcher = super::super::test_dispatcher::test_dispatcher_with_script(concat!(
        "from siphon import registration\n",
        "SEEN = []\n",
        "@registration.on_change\n",
        "def changed(aor, event, state):\n",
        "    SEEN.append(f\"{aor} {event} {state['state']} {state['failure_count']} {state.get('status_code')} {state['sequence']}\")\n",
    ));
    let state = Arc::new(dispatcher.state);
    let registrant = Arc::new(registrant_manager());
    registrant.add(registrant_entry("sip:trunk-c@example.net"));
    registrant.handle_failure("sip:trunk-c@example.net", 403, None);
    crate::control::app_event_capture::watch("sip:trunk-c@example.net");

    super::super::tasks::deliver_registrant_change(
        Arc::clone(&state),
        Arc::clone(&registrant),
        RegistrantChange {
            aor: "sip:trunk-c@example.net".to_string(),
            event: SNAPSHOT,
            status_code: None,
        },
    )
    .await;

    let published = crate::control::app_event_capture::take("sip:trunk-c@example.net");
    assert_eq!(published.len(), 1);
    assert_eq!(published[0].0, "RegistrantChanged");
    assert_eq!(published[0].1["event"], "snapshot");
    assert_eq!(published[0].1["state"], "failed");
    assert_eq!(published[0].1["status_code"], 403);
    let sequence = published[0].1["seq"].as_u64().expect("a seq");
    assert_eq!(
        script_seen(
            &state,
            crate::script::engine::HandlerKind::RegistrantOnChange
        ),
        vec![format!(
            "sip:trunk-c@example.net snapshot failed 1 403 {sequence}"
        )]
    );
}

/// A stand-down is reported as its own event, and the AoR is no longer held.
#[test]
fn a_registrant_stand_down_is_reported_as_stood_down_and_absent() {
    let source = RegistrantSource {
        registrant: Arc::new(registrant_manager()),
    };
    let change = source.change(RegistrantEvent::StoodDown {
        aor: "sip:trunk@carrier.example".to_string(),
    });
    assert_eq!(change.event, "stood_down");
    assert_eq!(change.status_code, None);
    assert_eq!(source.presence(&change), Presence::Absent);
}

/// Revoking one credential of an AoR registered by several reaches the control
/// plane and the script as that AoR's deregistration, carrying the binding
/// that stays and the credential it was registered with.
#[tokio::test]
async fn removing_a_credential_reaches_the_control_plane_as_a_deregistration() {
    use crate::control::app_event_capture;
    use crate::registrar::update::ContactUpdate;
    let dispatcher = super::super::test_dispatcher::test_dispatcher_with_script(concat!(
        "from siphon import registrar\n",
        "SEEN = []\n",
        "@registrar.on_change\n",
        "def changed(aor, event, contacts, sequence=None):\n",
        "    SEEN.append(f\"{aor} {event} {len(contacts)}\")\n",
    ));
    let state = Arc::new(dispatcher.state);
    let registrar = Arc::clone(crate::script::api::test_registrar());
    let aor = "sip:credential-revoke@example.com";
    app_event_capture::watch(aor);
    for (host, username) in [("192.0.2.31", "revoke-desk"), ("192.0.2.32", "revoke-app")] {
        registrar
            .apply_register(
                aor,
                vec![ContactUpdate {
                    uri: SipUri::new(host.to_string()).with_user("credential-revoke".to_string()),
                    expires_secs: 3600,
                    q: 1.0,
                    call_id: format!("call-{username}"),
                    cseq: 1,
                    source_addr: Some(format!("{host}:5060").parse().expect("an address")),
                    source_transport: Some(Transport::Udp),
                    sip_instance: None,
                    reg_id: None,
                    path: Vec::new(),
                    flow: crate::registrar::FlowCapture::default(),
                    params: Vec::new(),
                    auth_user: Some("credential-revoke".to_string()),
                    auth_credential: Some((username.to_string(), Some("example.com".to_string()))),
                }],
                false,
            )
            .expect("saved");
    }
    let mut events = registrar.subscribe_events();

    assert_eq!(
        registrar
            .remove_by_credential("revoke-desk", Some("example.com"))
            .len(),
        1
    );
    let event = loop {
        match events.try_recv().expect("the removal announced itself") {
            event @ RegistrationEvent::Deregistered { .. } => break event,
            _ => continue,
        }
    };
    super::super::tasks::deliver_registrar_change(
        Arc::clone(&state),
        Arc::clone(&registrar),
        RegistrarChange::from_event(event),
    )
    .await;

    let published = app_event_capture::take(aor);
    assert_eq!(published.len(), 1);
    assert_eq!(published[0].0, "RegistrationChanged");
    assert_eq!(published[0].1["event"], "deregistered");
    let contacts = published[0].1["contacts"].as_array().expect("contacts");
    assert_eq!(contacts.len(), 1, "the other device stays registered");
    assert_eq!(contacts[0]["auth_username"], "revoke-app");
    assert_eq!(
        script_seen(
            &state,
            crate::script::engine::HandlerKind::RegistrarOnChange
        ),
        vec![format!("{aor} deregistered 1")]
    );
    registrar.remove_all(aor);
}
