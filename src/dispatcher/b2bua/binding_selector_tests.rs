//! Which binding a `{aor, instance, reg_id}` target selects.

use super::*;
use crate::registrar::{FlowCapture, PushPolicy, Registrar, RegistrarConfig};
use crate::transport::Transport;

const AOR: &str = "sip:3201@example.com";
const APP: &str = "<urn:uuid:f81d4fae-7dec-11d0-a765-00a0c91e6bf6>";
const DESK: &str = "<urn:uuid:00000000-0000-1000-8000-00a0c91e6bf6>";

fn uri(text: &str) -> crate::sip::uri::SipUri {
    crate::sip::parser::parse_uri_standalone(text).expect("a SIP URI")
}

/// A binding of `instance` and `reg_id` over TCP connection `connection_id`.
fn register(registrar: &Registrar, contact: &str, instance: &str, reg_id: u32, connection_id: u64) {
    registrar
        .save_full(
            AOR,
            uri(contact),
            3600,
            1.0,
            format!("call-{connection_id}"),
            1,
            Some("192.0.2.30:40000".parse().expect("an address")),
            Some(Transport::Tcp),
            Some(instance.to_string()),
            Some(reg_id),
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

fn two_devices() -> Registrar {
    let registrar = Registrar::new(RegistrarConfig::default());
    register(&registrar, "sip:3201@192.0.2.30;transport=tcp", APP, 1, 11);
    register(&registrar, "sip:3201@192.0.2.31;transport=tcp", APP, 2, 12);
    register(&registrar, "sip:3201@192.0.2.32;transport=tcp", DESK, 1, 13);
    registrar
}

fn selected(registrar: &Registrar, selector: &BindingSelector) -> Vec<String> {
    registrar
        .lookup(AOR)
        .into_iter()
        .filter(|contact| selector.matches(contact))
        .map(|contact| contact.uri.to_string())
        .collect()
}

#[test]
fn instance_and_reg_id_select_one_binding() {
    let registrar = two_devices();
    assert_eq!(
        selected(&registrar, &BindingSelector::new(APP, Some(2))),
        vec!["sip:3201@192.0.2.31;transport=tcp".to_string()]
    );
    assert_eq!(
        selected(&registrar, &BindingSelector::new(DESK, None)),
        vec!["sip:3201@192.0.2.32;transport=tcp".to_string()]
    );
}

/// Without a reg-id, every flow of that instance (RFC 5626 §4.2: a device may
/// keep several), and nothing of another instance.
#[test]
fn an_instance_alone_selects_each_of_its_flows() {
    let registrar = two_devices();
    assert_eq!(
        selected(&registrar, &BindingSelector::new(APP, None)).len(),
        2
    );
}

#[test]
fn the_instance_matches_whatever_its_quoting_or_case() {
    let registrar = two_devices();
    for spelling in [
        "\"<urn:uuid:f81d4fae-7dec-11d0-a765-00a0c91e6bf6>\"",
        "urn:uuid:f81d4fae-7dec-11d0-a765-00a0c91e6bf6",
        "<URN:UUID:F81D4FAE-7DEC-11D0-A765-00A0C91E6BF6>",
    ] {
        assert_eq!(
            selected(&registrar, &BindingSelector::new(spelling, Some(1))).len(),
            1,
            "{spelling}"
        );
    }
}

#[test]
fn a_wrong_instance_or_reg_id_selects_nothing() {
    let registrar = two_devices();
    assert!(selected(
        &registrar,
        &BindingSelector::new("<urn:uuid:11111111-1111-1111-1111-111111111111>", None)
    )
    .is_empty());
    assert!(selected(&registrar, &BindingSelector::new(DESK, Some(2))).is_empty());
}

/// An asleep RFC 8599 push binding has no flow: the selector never picks it,
/// so the controller waits for the app to register again instead of ringing
/// an address nothing answers at.
#[test]
fn an_asleep_binding_is_never_selected() {
    let registrar = Registrar::new(RegistrarConfig::default());
    registrar.set_push_policy(PushPolicy {
        providers: vec!["apns".to_string()],
        max_expires: 604_800,
    });
    register(
        &registrar,
        "sip:3201@192.0.2.30;transport=tcp;pn-provider=apns;pn-prid=token-1",
        APP,
        1,
        21,
    );
    let selector = BindingSelector::new(APP, Some(1));
    assert_eq!(selected(&registrar, &selector).len(), 1, "awake");
    registrar.close_flow_keeping_push(21, Default::default());
    assert!(selected(&registrar, &selector).is_empty(), "asleep");
}
