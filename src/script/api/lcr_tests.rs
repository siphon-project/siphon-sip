//! `lcr.route(dialed_number=...)`: the number the API rates.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use super::*;
use crate::sip::builder::SipMessageBuilder;
use crate::sip::message::Method;
use crate::sip::uri::SipUri;

/// An INVITE whose Request-URI user is the carrier's bare national form.
fn call() -> PyCall {
    let invite = SipMessageBuilder::new()
        .request(
            Method::Invite,
            SipUri::new("sbc.example.com".to_string()).with_user("0201234567".to_string()),
        )
        .via("SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK-lcr".to_string())
        .from("<sip:+31301234567@carrier.example.com>;tag=a1".to_string())
        .to("<sip:0201234567@sbc.example.com>".to_string())
        .call_id("lcr-dialed-1".to_string())
        .cseq("1 INVITE".to_string())
        .content_length(0)
        .build()
        .expect("the INVITE builds");
    PyCall::new(
        "lcr-dialed".to_string(),
        Arc::new(Mutex::new(invite)),
        "192.0.2.1".to_string(),
        "udp".to_string(),
    )
}

#[test]
fn without_the_argument_the_request_uri_user_is_rated() {
    let mut request = call()
        .lcr_request(None, HashMap::new())
        .expect("the request builds");
    override_dialed_number(&mut request, None).expect("no override");
    assert_eq!(request.dialed_number, "0201234567");
}

#[test]
fn the_argument_replaces_the_rated_number_and_leaves_the_rest() {
    let mut request = call()
        .lcr_request(Some("carrier-in".to_string()), HashMap::new())
        .expect("the request builds");
    override_dialed_number(&mut request, Some("+31201234567".to_string())).expect("override");
    assert_eq!(request.dialed_number, "+31201234567");
    assert_eq!(request.to, "sip:0201234567@sbc.example.com");
    assert_eq!(request.source.trunk_group.as_deref(), Some("carrier-in"));
    let body = serde_json::to_value(&request).expect("serialises");
    assert_eq!(body["dialed_number"], "+31201234567");
}

#[test]
fn an_empty_number_is_refused() {
    pyo3::Python::initialize();
    let mut request = call()
        .lcr_request(None, HashMap::new())
        .expect("the request builds");
    let error = override_dialed_number(&mut request, Some("  ".to_string())).expect_err("refused");
    pyo3::Python::attach(|python| {
        assert!(error.is_instance_of::<pyo3::exceptions::PyValueError>(python));
    });
    assert_eq!(request.dialed_number, "0201234567");
}
