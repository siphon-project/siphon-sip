//! `instance` and `reg_id` on an `{aor}` target of `dial`, `accept_refer` and
//! `replace_peer`: one registered device of the AoR is rung, not all of them.

use super::routing::parse_dial_target;
use super::transfer::parse_transfer_dial;
use crate::control::protocol::{ControlErrorCode, ControlResult};
use crate::registrar::FlowCapture;
use crate::transport::Transport;

const APP: &str = "<urn:uuid:f81d4fae-7dec-11d0-a765-00a0c91e6bf6>";
const DESK: &str = "<urn:uuid:00000000-0000-1000-8000-00a0c91e6bf6>";

/// Register at `aor` the app on two flows (reg-id 1 and 2) and a desk phone,
/// each over a TCP connection of its own, and a fourth device with no flow.
fn register_devices(aor: &str, base_connection: u64) {
    let registrar = crate::script::api::test_registrar();
    for (index, (host, instance, reg_id)) in [
        ("192.0.2.40", APP, 1),
        ("192.0.2.41", APP, 2),
        ("192.0.2.42", DESK, 1),
    ]
    .into_iter()
    .enumerate()
    {
        let connection_id = base_connection + index as u64;
        registrar
            .save_full(
                aor,
                crate::sip::parser::parse_uri_standalone(&format!("sip:3301@{host};transport=tcp"))
                    .expect("a contact URI"),
                3600,
                1.0,
                format!("register-{aor}-{connection_id}"),
                1,
                Some(format!("{host}:40000").parse().expect("an address")),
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
            .expect("the binding saves");
    }
    registrar
        .save_full(
            aor,
            crate::sip::parser::parse_uri_standalone("sip:3301@192.0.2.43").expect("a URI"),
            3600,
            1.0,
            format!("register-{aor}-flowless"),
            1,
            None,
            None,
            Some("<urn:uuid:22222222-2222-2222-2222-222222222222>".to_string()),
            Some(1),
            Vec::new(),
            FlowCapture::default(),
            Vec::new(),
        )
        .expect("the binding saves");
}

fn not_found(result: Result<impl std::fmt::Debug, ControlResult>) -> bool {
    matches!(
        result,
        Err(ControlResult::Error {
            code: ControlErrorCode::NotFound,
            ..
        })
    )
}

fn bad_request(result: Result<impl std::fmt::Debug, ControlResult>) -> String {
    match result {
        Err(ControlResult::Error {
            code: ControlErrorCode::BadRequest,
            message,
            ..
        }) => message,
        other => panic!("expected bad_request, got {other:?}"),
    }
}

#[test]
fn a_dial_target_rings_only_the_selected_binding() {
    let aor = "sip:3301@binding-dial.example.com";
    register_devices(aor, 7100);
    let all = parse_dial_target(&serde_json::json!({ "aor": aor })).expect("a target");
    assert_eq!(all.len(), 4, "without a selector every binding is rung");

    let one = parse_dial_target(&serde_json::json!({
        "aor": aor, "instance": APP, "reg_id": 2,
    }))
    .expect("a target");
    assert_eq!(one.len(), 1);
    assert_eq!(one[0].uri, "sip:3301@192.0.2.41;transport=tcp");
    assert_eq!(
        one[0].flow.as_ref().map(|flow| flow.connection_id),
        Some(7101)
    );

    let both_flows = parse_dial_target(&serde_json::json!({
        "aor": aor, "instance": "urn:uuid:F81D4FAE-7DEC-11D0-A765-00A0C91E6BF6",
    }))
    .expect("a target");
    assert_eq!(
        both_flows.len(),
        2,
        "an instance alone rings each of its flows"
    );

    for unmatched in [
        serde_json::json!({ "aor": aor, "instance": "<urn:uuid:11111111-1111-1111-1111-111111111111>" }),
        serde_json::json!({ "aor": aor, "instance": DESK, "reg_id": 2 }),
        serde_json::json!({ "aor": aor, "instance": "<urn:uuid:22222222-2222-2222-2222-222222222222>" }),
    ] {
        assert!(
            parse_dial_target(&unmatched).expect("a target").is_empty(),
            "no branch, so the dial ends not_found: {unmatched}"
        );
    }
}

#[test]
fn a_selector_without_an_aor_or_malformed_is_refused() {
    for target in [
        serde_json::json!({ "uri": "sip:3301@192.0.2.40", "instance": APP }),
        serde_json::json!({ "uri": "sip:3301@192.0.2.40", "reg_id": 1 }),
        serde_json::json!({ "aor": "sip:3301@binding-dial.example.com", "reg_id": 1 }),
        serde_json::json!({ "aor": "sip:3301@binding-dial.example.com", "instance": APP, "reg_id": -1 }),
        serde_json::json!({ "aor": "sip:3301@binding-dial.example.com", "instance": APP, "reg_id": "1" }),
        serde_json::json!({ "aor": "sip:3301@binding-dial.example.com", "instance": APP, "reg_id": 1.5 }),
        serde_json::json!({ "aor": "sip:3301@binding-dial.example.com", "instance": 7 }),
        serde_json::json!({ "aor": "sip:3301@binding-dial.example.com", "instance": "" }),
    ] {
        let error = parse_dial_target(&target).expect_err("refused");
        assert!(
            error.contains("instance") || error.contains("reg_id"),
            "{target}: {error}"
        );
    }
}

#[test]
fn a_transfer_target_dials_only_the_selected_binding() {
    let aor = "sip:3301@binding-transfer.example.com";
    register_devices(aor, 7200);
    for verb in ["accept_refer", "replace_peer"] {
        let transfer = parse_transfer_dial(
            verb,
            &serde_json::json!({ "target": { "aor": aor, "instance": APP, "reg_id": 1 } }),
        )
        .unwrap_or_else(|refusal| panic!("{verb} refused: {refusal:?}"));
        assert_eq!(
            transfer.target.as_deref(),
            Some("sip:3301@192.0.2.40;transport=tcp"),
            "{verb}"
        );

        assert!(
            not_found(
                parse_transfer_dial(
                    verb,
                    &serde_json::json!({ "target": { "aor": aor, "instance": DESK, "reg_id": 9 } }),
                )
                .map(|transfer| transfer.target)
            ),
            "{verb}: no such binding"
        );
        assert!(
            not_found(parse_transfer_dial(
                verb,
                &serde_json::json!({ "target": { "aor": aor, "instance": "<urn:uuid:22222222-2222-2222-2222-222222222222>" } }),
            )
            .map(|transfer| transfer.target)),
            "{verb}: a binding with no flow"
        );
        let message = bad_request(
            parse_transfer_dial(
                verb,
                &serde_json::json!({ "target": { "uri": "sip:3301@192.0.2.40", "instance": APP } }),
            )
            .map(|transfer| transfer.target),
        );
        assert!(message.contains("instance"), "{verb}: {message}");
    }
}
