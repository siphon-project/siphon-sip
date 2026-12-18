use super::*;
use crate::registrar::update::ContactUpdate;
use crate::registrar::{backend, FlowCapture, RegistrationEvent};
use crate::transport::Transport;

const ALICE: &str = "sip:alice@example.com";
const CAROL: &str = "sip:carol@example.com";

/// Save a binding of `aor` at `host`, registered with `username` in `realm`,
/// over TCP connection `connection` with flow token `token`.
fn save(
    registrar: &Registrar,
    aor: &str,
    host: &str,
    credential: Option<(&str, &str)>,
    connection: u64,
) {
    registrar
        .apply_register(
            aor,
            vec![ContactUpdate {
                uri: crate::sip::parser::parse_uri_standalone(&format!("sip:dev@{host}:5060"))
                    .unwrap(),
                expires_secs: 3600,
                q: 1.0,
                call_id: format!("reg-{host}"),
                cseq: 1,
                source_addr: Some(format!("{host}:5060").parse().unwrap()),
                source_transport: Some(Transport::Tcp),
                sip_instance: None,
                reg_id: None,
                path: Vec::new(),
                flow: FlowCapture {
                    flow_token: Some(format!("token-{host}").into()),
                    inbound_local_addr: Some("198.51.100.1:5060".parse().unwrap()),
                    inbound_connection_id: Some(connection),
                    client_transport: None,
                },
                params: Vec::new(),
                auth_user: credential.map(|_| "alice".to_string()),
                auth_credential: credential
                    .map(|(username, realm)| (username.to_string(), Some(realm.to_string()))),
            }],
            false,
        )
        .unwrap();
}

fn hosts(registrar: &Registrar, aor: &str) -> Vec<String> {
    let mut hosts: Vec<String> = registrar
        .lookup(aor)
        .into_iter()
        .map(|contact| contact.uri.host)
        .collect();
    hosts.sort();
    hosts
}

fn deregistered(events: &mut tokio::sync::broadcast::Receiver<RegistrationEvent>) -> Vec<String> {
    let mut aors = Vec::new();
    while let Ok(event) = events.try_recv() {
        if let RegistrationEvent::Deregistered { aor, .. } = event {
            aors.push(aor);
        }
    }
    aors.sort();
    aors
}

/// Revoking one device's credential takes that device off and leaves the
/// AoR's other devices registered and routable.
#[test]
fn removing_a_credential_takes_only_its_binding() {
    let registrar = Registrar::default();
    save(
        &registrar,
        ALICE,
        "192.0.2.10",
        Some(("alice-desk", "example.com")),
        10,
    );
    save(
        &registrar,
        ALICE,
        "192.0.2.11",
        Some(("alice-app", "example.com")),
        11,
    );
    let (writer, mut writes) = backend::recording_writer();
    registrar.set_backend_writer(writer);
    let mut events = registrar.subscribe_events();

    let removed = registrar.remove_by_credential("alice-desk", Some("example.com"));

    assert_eq!(
        removed,
        vec![RemovedBinding {
            aor: ALICE.to_string(),
            uri: "sip:dev@192.0.2.10:5060".to_string(),
        }]
    );
    assert_eq!(hosts(&registrar, ALICE), vec!["192.0.2.11".to_string()]);
    assert_eq!(deregistered(&mut events), vec![ALICE.to_string()]);
    assert_eq!(
        writes.drain(),
        vec![format!("save {ALICE} [\"sip:dev@192.0.2.11:5060\"]")],
        "the backend keeps the binding that stays"
    );
    assert!(registrar.lookup_by_token("token-192.0.2.10").is_none());
    assert!(registrar.lookup_by_token("token-192.0.2.11").is_some());
    assert!(registrar.contact_index_is_consistent());
}

/// A credential that registered bindings under several AoRs loses all of
/// them, and each AoR announces its own change; the realm, when named, keeps
/// another realm's same username out of it.
#[test]
fn a_credential_is_removed_across_aors_and_the_realm_narrows_it() {
    let registrar = Registrar::default();
    save(
        &registrar,
        ALICE,
        "192.0.2.10",
        Some(("shared-7", "example.com")),
        10,
    );
    save(
        &registrar,
        CAROL,
        "192.0.2.12",
        Some(("shared-7", "example.com")),
        12,
    );
    save(
        &registrar,
        CAROL,
        "192.0.2.13",
        Some(("shared-7", "other.example.com")),
        13,
    );
    let mut events = registrar.subscribe_events();

    let removed = registrar.remove_by_credential("shared-7", Some("example.com"));
    assert_eq!(removed.len(), 2);
    assert_eq!(
        deregistered(&mut events),
        vec![ALICE.to_string(), CAROL.to_string()]
    );
    assert!(!registrar.is_registered(ALICE));
    assert_eq!(hosts(&registrar, CAROL), vec!["192.0.2.13".to_string()]);

    // No realm named: every realm's binding of that username.
    let removed = registrar.remove_by_credential("shared-7", None);
    assert_eq!(removed.len(), 1);
    assert!(!registrar.is_registered(CAROL));
}

/// An unknown credential, or a binding saved without one, is never touched,
/// and nothing is announced.
#[test]
fn nothing_matches_a_binding_without_that_credential() {
    let registrar = Registrar::default();
    save(&registrar, ALICE, "192.0.2.10", None, 10);
    save(
        &registrar,
        ALICE,
        "192.0.2.11",
        Some(("alice-app", "example.com")),
        11,
    );
    let mut events = registrar.subscribe_events();

    assert!(registrar
        .remove_by_credential("alice-desk", None)
        .is_empty());
    assert!(registrar
        .remove_by_credential("alice-app", Some("other.example.com"))
        .is_empty());
    assert!(deregistered(&mut events).is_empty());
    assert_eq!(hosts(&registrar, ALICE).len(), 2);
}

/// Every store a removed binding was held in drains back to empty: the
/// bindings, the flow tokens, the connection and contact indexes.
#[test]
fn removing_every_credential_drains_the_registrar() {
    let registrar = Registrar::default();
    for index in 0..50u64 {
        let aor = format!("sip:user{}@example.com", index % 10);
        let host = format!("192.0.2.{}", index + 10);
        save(
            &registrar,
            &aor,
            &host,
            Some((&format!("device-{index}"), "example.com")),
            index + 1,
        );
    }
    assert_eq!(registrar.aor_count(), 10);

    for index in 0..50u64 {
        assert_eq!(
            registrar
                .remove_by_credential(&format!("device-{index}"), Some("example.com"))
                .len(),
            1
        );
    }

    assert_eq!(registrar.aor_count(), 0);
    assert!(registrar.bindings.is_empty());
    assert!(registrar.tokens.is_empty());
    for connection in 1..=50 {
        assert_eq!(
            registrar.unregister_flow(connection),
            0,
            "connection {connection}"
        );
    }
    assert!(registrar.contact_index_is_consistent());
}
