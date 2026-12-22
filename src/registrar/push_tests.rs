//! RFC 8599 push bindings: parsing, grants, refusal, sleep on close and on
//! restore, and the stores draining back to baseline.

use super::*;
use crate::registrar::update::ContactUpdate;
use crate::registrar::{FlowCapture, RegistrarConfig, RegistrarError, RegistrationEvent};
use crate::transport::Transport;
use std::collections::HashSet;
use std::time::{Duration, Instant};

const AOR: &str = "sip:1001@example.com";

fn uri(text: &str) -> SipUri {
    crate::sip::parser::parse_uri_standalone(text).expect("a SIP URI")
}

fn app_uri(host: &str, provider: &str) -> SipUri {
    uri(&format!(
        "sip:1001@{host};transport=tcp;pn-provider={provider};pn-prid=00fc13adff78512;pn-param=ABCD1234.com.example.voip"
    ))
}

fn policy() -> PushPolicy {
    PushPolicy {
        providers: vec!["apns".into(), "fcm".into()],
        max_expires: 604_800,
    }
}

fn push_registrar() -> Registrar {
    let registrar = Registrar::new(RegistrarConfig {
        max_expires: 3600,
        ..RegistrarConfig::default()
    });
    registrar.set_push_policy(policy());
    registrar
}

/// A binding stored as a REGISTER over TCP connection `connection_id` from
/// `source` would store it.
fn register(
    registrar: &Registrar,
    contact: SipUri,
    expires: u32,
    source: &str,
    connection_id: u64,
) {
    registrar
        .save_full(
            AOR,
            contact,
            expires,
            1.0,
            format!("call-{connection_id}"),
            1,
            Some(source.parse().expect("an address")),
            Some(Transport::Tcp),
            None,
            None,
            Vec::new(),
            FlowCapture {
                inbound_local_addr: Some("192.0.2.1:5060".parse().expect("an address")),
                inbound_connection_id: Some(connection_id),
                ..FlowCapture::default()
            },
            Vec::new(),
        )
        .expect("stored");
}

fn events(receiver: &mut tokio::sync::broadcast::Receiver<RegistrationEvent>) -> Vec<&'static str> {
    let mut out = Vec::new();
    while let Ok(event) = receiver.try_recv() {
        out.push(match event {
            RegistrationEvent::Registered { .. } => "registered",
            RegistrationEvent::Refreshed { .. } => "refreshed",
            RegistrationEvent::Deregistered { .. } => "deregistered",
            RegistrationEvent::Expired { .. } => "expired",
            RegistrationEvent::Asleep { .. } => "asleep",
        });
    }
    out
}

#[test]
fn push_parameters_are_read_from_the_contact_uri_and_decoded() {
    let params = PushParams::of(&uri(
        "sip:1001@192.0.2.20;pn-provider=APNS;pn-prid=ab%3Acd;pn-param=topic%2Evoip",
    ))
    .expect("push parameters");
    assert_eq!(
        params.provider, "apns",
        "the provider is a case-insensitive token"
    );
    assert_eq!(params.prid.as_deref(), Some("ab:cd"));
    assert_eq!(params.param.as_deref(), Some("topic.voip"));

    let bare = PushParams::of(&uri("sip:1001@192.0.2.20;pn-provider=fcm")).expect("a provider");
    assert_eq!(bare.prid, None);
    assert_eq!(bare.param, None);
    assert_eq!(PushParams::of(&uri("sip:1001@192.0.2.20;pn-prid=x")), None);
    assert_eq!(PushParams::of(&uri("sip:1001@192.0.2.20")), None);
}

#[test]
fn feature_caps_name_every_listed_provider() {
    assert_eq!(
        policy().feature_caps(),
        "*;+sip.pns=\"apns\";+sip.pns=\"fcm\""
    );
}

#[test]
fn instances_compare_as_urns_whatever_their_quoting() {
    let urn = "urn:uuid:00000000-0000-1000-8000-aabbccddeeff";
    for spelled in [
        "\"<urn:uuid:00000000-0000-1000-8000-AABBCCDDEEFF>\"",
        "<urn:uuid:00000000-0000-1000-8000-aabbccddeeff>",
        "\"urn:uuid:00000000-0000-1000-8000-aabbccddeeff\"",
        "urn:uuid:00000000-0000-1000-8000-aabbccddeeff",
        "  <urn:uuid:00000000-0000-1000-8000-aabbccddeeff>  ",
    ] {
        assert_eq!(normalise_instance(spelled), urn, "{spelled}");
    }
}

#[test]
fn without_registrar_push_pn_parameters_change_nothing() {
    let registrar = Registrar::new(RegistrarConfig {
        max_expires: 3600,
        ..RegistrarConfig::default()
    });
    let contact = app_uri("192.0.2.20", "apns");
    assert!(!registrar.is_push_uri(&contact));
    assert_eq!(registrar.max_expires_for(&contact), 3600);
    assert_eq!(
        registrar.refuse_unlisted_push_provider(&app_uri("192.0.2.20", "other")),
        Ok(())
    );
    register(&registrar, contact, 604_800, "198.51.100.20:40000", 7);
    assert_eq!(registrar.lookup(AOR)[0].expires_secs, 3600, "the plain cap");
    let removed = registrar.close_flow_keeping_push(7, HashSet::new());
    assert_eq!(removed.len(), 1, "a closed flow removes it as before");
}

#[test]
fn a_push_binding_is_granted_the_push_lifetime_and_any_other_the_plain_cap() {
    let registrar = push_registrar();
    register(
        &registrar,
        app_uri("192.0.2.20", "apns"),
        604_800,
        "198.51.100.20:40000",
        7,
    );
    register(
        &registrar,
        uri("sip:1001@192.0.2.30;transport=tcp"),
        604_800,
        "198.51.100.30:40000",
        8,
    );
    let granted: Vec<(bool, u32)> = registrar
        .lookup(AOR)
        .iter()
        .map(|contact| (registrar.is_push_binding(contact), contact.expires_secs))
        .collect();
    assert!(granted.contains(&(true, 604_800)), "{granted:?}");
    assert!(granted.contains(&(false, 3600)), "{granted:?}");
}

#[test]
fn an_unlisted_provider_is_refused_and_stores_nothing() {
    let registrar = push_registrar();
    let refused = registrar.apply_register(
        AOR,
        vec![ContactUpdate {
            uri: app_uri("192.0.2.20", "unlisted"),
            expires_secs: 3600,
            q: 1.0,
            call_id: "call-1".into(),
            cseq: 1,
            source_addr: None,
            source_transport: None,
            sip_instance: None,
            reg_id: None,
            path: Vec::new(),
            flow: FlowCapture::default(),
            params: Vec::new(),
            auth_user: None,
            auth_credential: None,
        }],
        false,
    );
    assert_eq!(refused.err(), Some(RegistrarError::PushNotSupported));
    assert_eq!(registrar.bindings.len(), 0);
    assert_eq!(registrar.contact_index.len(), 0);
    assert_eq!(registrar.connection_index.len(), 0);
}

#[test]
fn a_closed_flow_puts_a_push_binding_to_sleep_and_removes_a_plain_one() {
    let registrar = push_registrar();
    register(
        &registrar,
        app_uri("192.0.2.20", "apns"),
        3600,
        "198.51.100.20:40000",
        7,
    );
    register(
        &registrar,
        uri("sip:1001@192.0.2.30;transport=tcp"),
        3600,
        "198.51.100.20:40000",
        7,
    );
    let mut receiver = registrar.subscribe_events();

    let removed = registrar.close_flow_keeping_push(7, HashSet::new());

    assert_eq!(removed.len(), 1, "the plain binding goes");
    assert!(!registrar.is_push_binding(&removed[0].1));
    let held = registrar.lookup(AOR);
    assert_eq!(held.len(), 1, "the push binding stays");
    assert!(held[0].flow().is_none(), "with no flow");
    assert!(registrar.is_asleep(&held[0]));
    let told = events(&mut receiver);
    assert!(told.contains(&"asleep"), "{told:?}");
    assert!(told.contains(&"deregistered"), "{told:?}");
    assert_eq!(registrar.connection_index.len(), 0);
}

#[test]
fn with_liveness_off_only_push_bindings_are_detached() {
    let registrar = push_registrar();
    register(
        &registrar,
        app_uri("192.0.2.20", "fcm"),
        3600,
        "198.51.100.20:40000",
        7,
    );
    register(
        &registrar,
        uri("sip:1001@192.0.2.30;transport=tcp"),
        3600,
        "198.51.100.20:40000",
        7,
    );
    let mut receiver = registrar.subscribe_events();

    assert_eq!(registrar.detach_push_bindings(7), 1);

    let held = registrar.lookup(AOR);
    assert_eq!(held.len(), 2, "liveness off removes nothing");
    let asleep: Vec<bool> = held
        .iter()
        .map(|contact| registrar.is_asleep(contact))
        .collect();
    assert_eq!(
        asleep.iter().filter(|asleep| **asleep).count(),
        1,
        "{asleep:?}"
    );
    assert_eq!(events(&mut receiver), vec!["asleep"]);
    assert_eq!(
        registrar.connection_index.len(),
        1,
        "the plain binding still holds its connection"
    );
}

#[test]
fn registering_again_on_a_new_connection_wakes_the_binding() {
    let registrar = push_registrar();
    let contact = app_uri("192.0.2.20", "apns");
    register(&registrar, contact.clone(), 3600, "198.51.100.20:40000", 7);
    registrar.close_flow_keeping_push(7, HashSet::new());
    assert!(registrar.is_asleep(&registrar.lookup(AOR)[0]));
    let mut receiver = registrar.subscribe_events();

    register(&registrar, contact, 3600, "198.51.100.20:40001", 9);

    let held = registrar.lookup(AOR);
    assert_eq!(held.len(), 1, "the same binding, repointed");
    assert_eq!(held[0].flow().map(|flow| flow.connection_id), Some(9));
    assert!(!registrar.is_asleep(&held[0]));
    assert_eq!(events(&mut receiver), vec!["refreshed"]);
}

#[test]
fn a_restored_push_binding_survives_eviction_asleep_and_a_plain_one_does_not() {
    let registrar = push_registrar();
    register(
        &registrar,
        app_uri("192.0.2.20", "apns"),
        3600,
        "198.51.100.20:40000",
        7,
    );
    register(
        &registrar,
        uri("sip:1001@192.0.2.30;transport=tcp"),
        3600,
        "198.51.100.30:40000",
        8,
    );

    // Neither carries this boot's epoch: both were restored.
    assert_eq!(registrar.evict_connection_oriented(), 1);

    let held = registrar.lookup(AOR);
    assert_eq!(held.len(), 1);
    assert!(registrar.is_push_binding(&held[0]));
    assert!(
        registrar.is_asleep(&held[0]),
        "its old connection is not this process's"
    );
    assert_eq!(registrar.connection_index.len(), 0);
}

#[test]
fn a_restored_push_binding_whose_provider_is_no_longer_listed_is_evicted() {
    // Stored by a node whose config listed the provider (or had no
    // `registrar.push`), restored by one that does not list it.
    let registrar = Registrar::new(RegistrarConfig::default());
    register(
        &registrar,
        app_uri("192.0.2.20", "webpush"),
        3600,
        "198.51.100.20:40000",
        7,
    );
    registrar.set_push_policy(policy());
    assert_eq!(registrar.evict_connection_oriented(), 1);
    assert!(registrar.lookup(AOR).is_empty());
}

#[test]
fn push_bindings_that_sleep_and_expire_leave_every_store_at_baseline() {
    let registrar = push_registrar();
    for index in 0..40u64 {
        let aor = format!("sip:app{index}@example.com");
        registrar
            .save_full(
                &aor,
                app_uri(&format!("192.0.2.{}", index + 10), "apns"),
                3600,
                1.0,
                format!("call-{index}"),
                1,
                Some(
                    format!("198.51.100.20:{}", 40_000 + index)
                        .parse()
                        .expect("an address"),
                ),
                Some(Transport::Tcp),
                Some(format!("<urn:uuid:00000000-0000-1000-8000-{index:012}>")),
                Some(1),
                Vec::new(),
                FlowCapture {
                    inbound_local_addr: Some("192.0.2.1:5060".parse().expect("an address")),
                    inbound_connection_id: Some(100 + index),
                    ..FlowCapture::default()
                },
                Vec::new(),
            )
            .expect("stored");
        if index % 2 == 0 {
            registrar.close_flow_keeping_push(100 + index, HashSet::new());
        } else {
            registrar.detach_push_bindings(100 + index);
        }
    }
    assert_eq!(
        registrar.bindings.len(),
        40,
        "every binding asleep, none removed"
    );
    assert_eq!(
        registrar.connection_index.len(),
        0,
        "no closed connection indexed"
    );

    for mut entry in registrar.bindings.iter_mut() {
        for contact in entry.value_mut().iter_mut() {
            contact.registered_at = Instant::now() - Duration::from_secs(7200);
        }
    }
    assert_eq!(registrar.expire_stale(), 40);

    assert_eq!(registrar.bindings.len(), 0);
    assert_eq!(registrar.contact_index.len(), 0);
    assert_eq!(registrar.connection_index.len(), 0);
    assert_eq!(registrar.tokens.len(), 0);
}

/// A REGISTER over an IPsec SA is capped at `max_expires` even for a push
/// binding; off an SA a push binding gets `push.max_expires`.
#[test]
fn an_ipsec_protected_register_is_never_granted_the_push_lifetime() {
    let registrar = push_registrar();
    let app = app_uri("192.0.2.20", "apns");
    let desk = uri("sip:1001@192.0.2.30;transport=tcp");
    assert_eq!(registrar.grant_cap(&app, false), 604_800);
    assert_eq!(registrar.grant_cap(&app, true), 3600);
    assert_eq!(registrar.grant_cap(&desk, false), 3600);
    assert_eq!(registrar.grant_cap(&desk, true), 3600);
}

/// `lookup_by_instance` compares instances as URNs, whatever their quoting or
/// case. The strip chain it used fell back to the untouched value at every
/// step, so a quoted instance without angle brackets kept its quotes, and an
/// instance spelled in another case never matched.
#[test]
fn lookup_by_instance_matches_any_quoting_and_case() {
    let registrar = Registrar::new(RegistrarConfig::default());
    registrar
        .save_full(
            AOR,
            uri("sip:1001@192.0.2.20;transport=tcp"),
            3600,
            1.0,
            "call-instance".into(),
            1,
            None,
            None,
            Some("<urn:uuid:f81d4fae-7dec-11d0-a765-00a0c91e6bf6>".to_string()),
            Some(1),
            Vec::new(),
            FlowCapture::default(),
            Vec::new(),
        )
        .expect("stored");
    for spelling in [
        "<urn:uuid:f81d4fae-7dec-11d0-a765-00a0c91e6bf6>",
        "\"<urn:uuid:f81d4fae-7dec-11d0-a765-00a0c91e6bf6>\"",
        "\"urn:uuid:f81d4fae-7dec-11d0-a765-00a0c91e6bf6\"",
        "urn:uuid:f81d4fae-7dec-11d0-a765-00a0c91e6bf6",
        "<URN:UUID:F81D4FAE-7DEC-11D0-A765-00A0C91E6BF6>",
    ] {
        assert_eq!(
            registrar.lookup_by_instance(AOR, spelling).len(),
            1,
            "{spelling}"
        );
    }
    assert!(registrar
        .lookup_by_instance(AOR, "<urn:uuid:00000000-0000-0000-0000-000000000000>")
        .is_empty());
}
