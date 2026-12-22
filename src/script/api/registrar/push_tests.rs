//! `registrar.save()` and the lookups with RFC 8599 push bindings: the 555,
//! `Feature-Caps`, the push lifetime, and asleep bindings left out of every
//! lookup a script sends by.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use pyo3::prelude::*;

use super::{PyContact, PyRegistrar};
use crate::registrar::{FlowCapture, PushPolicy, Registrar, RegistrarConfig};
use crate::script::api::request::{PyRequest, RequestAction};
use crate::sip::builder::SipMessageBuilder;
use crate::sip::message::Method;
use crate::sip::uri::SipUri;
use crate::transport::Transport;

const AOR: &str = "sip:1001@example.com";
const APP: &str = "<sip:1001@192.0.2.20;transport=tcp;pn-provider=apns;pn-prid=00fc13adff78512;pn-param=ABCD1234.com.example.voip>";
const DESK: &str = "<sip:1001@192.0.2.30;transport=tcp>";

fn registrar(push: bool) -> Arc<Registrar> {
    let registrar = Registrar::new(RegistrarConfig {
        max_expires: 3600,
        ..RegistrarConfig::default()
    });
    if push {
        registrar.set_push_policy(PushPolicy {
            providers: vec!["apns".into(), "fcm".into()],
            max_expires: 604_800,
        });
    }
    Arc::new(registrar)
}

fn register(contacts: &[&str]) -> PyRequest {
    register_marked(contacts, None)
}

/// [`register`] as a P-CSCF forwards it: an `Authorization` carrying
/// `integrity-protected="<mark>"` (TS 24.229 §5.2.2.1).
fn register_marked(contacts: &[&str], integrity_protected: Option<&str>) -> PyRequest {
    let mut builder = SipMessageBuilder::new()
        .request(Method::Register, SipUri::new("example.com".to_string()))
        .via("SIP/2.0/TCP 198.51.100.20:40000;branch=z9hG4bK-push".to_string())
        .to(format!("<{AOR}>"))
        .from(format!("<{AOR}>;tag=push"))
        .call_id("push@198.51.100.20".to_string())
        .cseq("1 REGISTER".to_string());
    for contact in contacts {
        builder = builder.header("Contact", (*contact).to_string());
    }
    if let Some(mark) = integrity_protected {
        builder = builder.header(
            "Authorization",
            format!(
                "Digest username=\"001010000000001@example.com\", realm=\"example.com\", \
                 nonce=\"\", uri=\"sip:example.com\", response=\"\", integrity-protected=\"{mark}\""
            ),
        );
    }
    let message = builder
        .header("Expires", "604800".to_string())
        .content_length(0)
        .build()
        .expect("a REGISTER");
    PyRequest::new(
        Arc::new(Mutex::new(message)),
        "tcp".to_string(),
        "198.51.100.20".to_string(),
        40000,
    )
}

fn reply_of(request: &PyRequest) -> (u16, String) {
    match request.action() {
        RequestAction::Reply { code, reason, .. } => (*code, reason.clone()),
        other => panic!("expected a reply, the request action is {other:?}"),
    }
}

fn reply_header(request: &mut PyRequest, name: &str) -> Option<String> {
    request
        .take_reply_headers()
        .into_iter()
        .rev()
        .find(|(_, header, _)| header.eq_ignore_ascii_case(name))
        .map(|(_, _, value)| value)
}

#[test]
fn a_push_binding_is_answered_with_feature_caps_and_granted_the_push_lifetime() {
    let registrar = registrar(true);
    let py_registrar = PyRegistrar::new(Arc::clone(&registrar));
    let mut request = register(&[APP, DESK]);

    assert!(py_registrar
        .save(&mut request, false, vec![], None)
        .expect("answered"));

    assert_eq!(reply_of(&request), (200, "OK".to_string()));
    assert_eq!(
        reply_header(&mut request, "Feature-Caps").as_deref(),
        Some("*;+sip.pns=\"apns\";+sip.pns=\"fcm\"")
    );
    let mut lifetimes: Vec<(bool, u32)> = registrar
        .lookup(AOR)
        .iter()
        .map(|contact| (registrar.is_push_binding(contact), contact.expires_secs))
        .collect();
    lifetimes.sort_unstable();
    assert_eq!(lifetimes, vec![(false, 3600), (true, 604_800)]);
}

#[test]
fn an_unlisted_provider_is_answered_555_and_stores_nothing() {
    let registrar = registrar(true);
    let py_registrar = PyRegistrar::new(Arc::clone(&registrar));
    let mut request = register(&[
        DESK,
        "<sip:1001@192.0.2.20;transport=tcp;pn-provider=other;pn-prid=x>",
    ]);

    let saved = py_registrar
        .save(&mut request, false, vec![], None)
        .unwrap_or_else(|_| panic!("a refused REGISTER is answered, not raised"));

    assert!(!saved);
    assert_eq!(
        reply_of(&request),
        (555, "Push Notification Service Not Supported".to_string())
    );
    assert_eq!(
        reply_header(&mut request, "Feature-Caps").as_deref(),
        Some("*;+sip.pns=\"apns\";+sip.pns=\"fcm\""),
        "RFC 8599 §5.2: the 555 names the services that are supported"
    );
    assert!(
        registrar.bindings.is_empty(),
        "not even the desk phone is stored"
    );
}

#[test]
fn without_registrar_push_a_register_is_answered_as_before() {
    let registrar = registrar(false);
    let py_registrar = PyRegistrar::new(Arc::clone(&registrar));
    let mut request = register(&[
        APP,
        "<sip:1001@192.0.2.21;transport=tcp;pn-provider=other;pn-prid=x>",
    ]);

    assert!(py_registrar
        .save(&mut request, false, vec![], None)
        .expect("answered"));

    assert_eq!(reply_of(&request), (200, "OK".to_string()));
    assert_eq!(reply_header(&mut request, "Feature-Caps"), None);
    assert!(registrar
        .lookup(AOR)
        .iter()
        .all(|contact| contact.expires_secs == 3600));
}

/// A push binding over TCP connection 7 and a desk phone over 8, with the
/// app's connection closed.
fn asleep_app(registrar: &Registrar) {
    for (contact, connection_id) in [(APP, 7), (DESK, 8)] {
        let uri = crate::sip::parser::parse_uri_standalone(contact.trim_matches(['<', '>']))
            .expect("a SIP URI");
        registrar
            .save_full(
                AOR,
                uri,
                3600,
                1.0,
                format!("call-{connection_id}"),
                1,
                Some(
                    format!("198.51.100.20:{}", 40_000 + connection_id)
                        .parse()
                        .expect("an address"),
                ),
                Some(Transport::Tcp),
                None,
                None,
                Vec::new(),
                FlowCapture {
                    flow_token: Some(format!("token-{connection_id}").into()),
                    inbound_local_addr: Some("192.0.2.1:5060".parse().expect("an address")),
                    inbound_connection_id: Some(connection_id),
                    client_transport: None,
                },
                Vec::new(),
            )
            .expect("stored");
    }
    registrar.close_flow_keeping_push(7, HashSet::new());
}

#[test]
fn lookups_leave_an_asleep_binding_out_unless_asked() {
    let registrar = registrar(true);
    asleep_app(&registrar);
    let py_registrar = PyRegistrar::new(Arc::clone(&registrar));
    Python::initialize();
    Python::attach(|python| {
        let aor = pyo3::types::PyString::new(python, AOR).into_any();
        let routable = py_registrar.lookup(&aor, false).expect("a lookup");
        assert_eq!(routable.len(), 1, "only the desk phone");
        assert!(!routable[0].asleep_value);
        assert!(routable[0].push_value.is_none());

        let all = py_registrar.lookup(&aor, true).expect("a lookup");
        let asleep: Vec<&PyContact> = all.iter().filter(|contact| contact.asleep_value).collect();
        assert_eq!(asleep.len(), 1);
        assert!(asleep[0].flow_value.is_none());
        assert_eq!(
            asleep[0]
                .push_value
                .as_ref()
                .map(|push| push.provider.as_str()),
            Some("apns")
        );
        let push = asleep[0]
            .push(python)
            .expect("a dict")
            .expect("push parameters");
        let push = push.bind(python);
        assert_eq!(
            push.get_item("prid")
                .expect("prid")
                .extract::<String>()
                .expect("a str"),
            "00fc13adff78512"
        );

        let by_contact = pyo3::types::PyString::new(python, "sip:1001@192.0.2.20").into_any();
        assert!(py_registrar
            .lookup_contact(&by_contact)
            .expect("a lookup")
            .is_empty());
    });
    assert!(py_registrar.lookup_by_token("token-7").is_none(), "asleep");
    assert!(py_registrar.lookup_by_token("token-8").is_some());
}

/// A push REGISTER that arrived over an IPsec SA (sec-agree) is granted no
/// more than `registrar.max_expires`, and the SA hard lifetime re-pinned with
/// it follows that grant: neither is stretched to `push.max_expires`. It is
/// still a push binding (Feature-Caps, asleep on close); only the lifetime
/// differs.
#[test]
fn an_ipsec_protected_push_binding_is_granted_at_most_max_expires() {
    use super::protected_grant::test_hooks::{PROTECTED_FLOW, REPINNED};

    let registrar = registrar(true);
    let py_registrar = PyRegistrar::new(Arc::clone(&registrar));
    let mut request = register(&[APP]);
    PROTECTED_FLOW.with(|flow| flow.set(Some(("192.0.2.20".parse().unwrap(), 5064))));
    REPINNED.with(|repinned| repinned.set(None));

    let saved = py_registrar.save(&mut request, false, vec![], None);
    PROTECTED_FLOW.with(|flow| flow.set(None));

    assert!(saved.expect("saved"));
    assert_eq!(reply_of(&request), (200, "OK".to_string()));
    let contacts = registrar.lookup(AOR);
    assert_eq!(contacts.len(), 1);
    assert_eq!(
        contacts[0].expires_secs, 3600,
        "capped at registrar.max_expires"
    );
    assert_eq!(
        REPINNED.with(std::cell::Cell::get),
        Some(3600 + 32),
        "the SA hard lifetime follows the grant plus the proxy grace"
    );
    assert!(
        registrar.is_push_binding(&contacts[0]),
        "still a push binding"
    );
    assert_eq!(
        reply_header(&mut request, "Feature-Caps").as_deref(),
        Some("*;+sip.pns=\"apns\";+sip.pns=\"fcm\"")
    );
}

/// At the S-CSCF the SA is the P-CSCF's, so the REGISTER says it rode one
/// through the mark the P-CSCF forwards: `integrity-protected="yes"` (TS
/// 24.229 §5.4.1.2.2) caps a push binding at `registrar.max_expires`, because
/// the P-CSCF re-pins that SA to the grant. No mark, `"no"`, or a mark for
/// anything but a sec-agree IPsec SA (`tls-yes`) leaves the push lifetime.
/// Nothing is re-pinned here: the S-CSCF holds no SA.
#[test]
fn a_p_cscf_integrity_protected_register_is_capped_like_a_protected_flow() {
    use super::protected_grant::test_hooks::REPINNED;

    for (mark, granted) in [
        (Some("yes"), 3600),
        (Some("no"), 604_800),
        (None, 604_800),
        (Some("tls-yes"), 604_800),
    ] {
        let registrar = registrar(true);
        let py_registrar = PyRegistrar::new(Arc::clone(&registrar));
        let mut request = register_marked(&[APP], mark);
        REPINNED.with(|repinned| repinned.set(None));

        assert!(py_registrar
            .save(&mut request, false, vec![], None)
            .expect("answered"));

        let contacts = registrar.lookup(AOR);
        assert_eq!(
            contacts[0].expires_secs, granted,
            "integrity-protected={mark:?}"
        );
        assert!(registrar.is_push_binding(&contacts[0]), "{mark:?}");
        assert_eq!(
            REPINNED.with(std::cell::Cell::get),
            None,
            "{mark:?}: no SA here"
        );
    }
}
