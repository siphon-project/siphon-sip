use super::*;
use http::{HeaderMap, HeaderValue, StatusCode};
use serde_json::json;

/// The data-only offer an app client opens a call with (RFC 8841), as one
/// was logged: no audio yet, trickle ICE, a 4-character ufrag.
const DATA_ONLY_OFFER: &str = concat!(
    "v=0\r\n",
    "o=- 1000000000000000001 2 IN IP4 127.0.0.1\r\n",
    "s=-\r\n",
    "t=0 0\r\n",
    "a=group:BUNDLE 0\r\n",
    "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n",
    "c=IN IP4 0.0.0.0\r\n",
    "a=ice-ufrag:AbCd\r\n",
    "a=ice-pwd:aaaaaaaaaaaaaaaaaaaaaaaa\r\n",
    "a=ice-options:trickle renomination\r\n",
    "a=setup:actpass\r\n",
    "a=mid:0\r\n",
    "a=sctp-port:5000\r\n",
    "a=max-message-size:262144\r\n",
);

const X_DATA: &str = "0F8E2C1A-7B3D-4E5F-9A6B-1C2D3E4F5A6B:1764600000000";
const X_SIGN: &str = "ab12";

fn no_headers() -> HeaderMap {
    HeaderMap::new()
}

fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, value) in pairs {
        map.insert(*name, HeaderValue::from_str(value).expect("header value"));
    }
    map
}

fn parse(body: &serde_json::Value, headers: &HeaderMap) -> NotifyRequest {
    parse_notify(body.to_string().as_bytes(), headers).expect("parses")
}

/// The offer as the app sends it: request under `payload`, auth beside it,
/// an integer `callId` and no `callNonce`.
fn app_offer() -> serde_json::Value {
    json!({
        "payload": {
            "type": "offer",
            "from": "h:aaaa",
            "to": "h:bbbb",
            "sessionId": "h:aaaa|h:bbbb",
            "callId": 1764600001,
            "sdp": DATA_ONLY_OFFER,
            "candidates": [
                {"candidate": "candidate:1 1 udp 2122260223 192.0.2.10 54081 typ host", "sdpMid": "0", "sdpMLineIndex": 0},
                {"candidate": "candidate:2 1 udp 1686052607 203.0.113.10 54081 typ srflx raddr 192.0.2.10 rport 54081", "sdpMid": "0", "sdpMLineIndex": 0}
            ]
        },
        "protocol": "webrtc",
        "serviceProvider": "provider-a",
        "x-data": X_DATA,
        "x-sign": X_SIGN
    })
}

#[test]
fn the_app_offer_reads_every_field_it_carries() {
    let request = parse(&app_offer(), &no_headers());
    assert_eq!(request.kind, NotifyKind::Offer);
    assert_eq!(request.from.as_deref(), Some("h:aaaa"));
    assert_eq!(request.to.as_deref(), Some("h:bbbb"));
    assert_eq!(request.session_id.as_deref(), Some("h:aaaa|h:bbbb"));
    assert_eq!(request.sdp.as_deref(), Some(DATA_ONLY_OFFER));
    assert_eq!(request.candidates.len(), 2);
    // An integer callId is the call key, as text.
    assert_eq!(request.call_id.as_deref(), Some("1764600001"));
    assert_eq!(request.call_nonce, None);
    assert!(!request.ice_restart);
    // Auth fields live on the outer envelope, not in the payload.
    assert_eq!(request.x_data.as_deref(), Some(X_DATA));
    assert_eq!(request.x_sign.as_deref(), Some(X_SIGN));
    assert_eq!(request.service_provider.as_deref(), Some("provider-a"));
}

#[test]
fn a_payload_sent_as_a_json_string_reads_the_same() {
    let mut body = app_offer();
    let inner = body["payload"].to_string();
    body["payload"] = json!(inner);
    assert_eq!(
        parse(&body, &no_headers()),
        parse(&app_offer(), &no_headers())
    );
}

#[test]
fn the_request_is_found_under_body_or_data_body_or_data_or_at_the_top() {
    let request = app_offer()["payload"].clone();
    let shapes = [
        json!({"body": request.clone(), "x-data": X_DATA}),
        json!({"body": request.to_string(), "x-data": X_DATA}),
        json!({"data": {"body": request.clone()}, "x-data": X_DATA}),
        json!({"data": request.clone(), "x-data": X_DATA}),
    ];
    for shape in shapes {
        let parsed = parse(&shape, &no_headers());
        assert_eq!(parsed.from.as_deref(), Some("h:aaaa"), "{shape}");
        assert_eq!(parsed.call_id.as_deref(), Some("1764600001"), "{shape}");
        assert_eq!(parsed.x_data.as_deref(), Some(X_DATA), "{shape}");
    }
    let mut top = request;
    top["x-data"] = json!(X_DATA);
    let parsed = parse(&top, &no_headers());
    assert_eq!(parsed.from.as_deref(), Some("h:aaaa"));
    assert_eq!(parsed.x_data.as_deref(), Some(X_DATA));
}

#[test]
fn data_without_a_type_is_not_the_request() {
    // `data` that carries no `type` is metadata, so the top level is the request.
    let body = json!({"type": "cancel", "from": "h:aaaa", "data": {"note": "x"}});
    let parsed = parse(&body, &no_headers());
    assert_eq!(parsed.kind, NotifyKind::Cancel);
    assert_eq!(parsed.from.as_deref(), Some("h:aaaa"));
}

#[test]
fn an_auth_header_wins_over_every_body_field() {
    // The signature is over the header's x-data; a nested xdata can be a
    // different nonce, and verifying that one recovers the wrong signer.
    let mut body = app_offer();
    body["payload"]["xdata"] = json!("nested-value");
    let parsed = parse(
        &body,
        &headers(&[("x-data", "header-data"), ("x-sign", "header-sign")]),
    );
    assert_eq!(parsed.x_data.as_deref(), Some("header-data"));
    assert_eq!(parsed.x_sign.as_deref(), Some("header-sign"));
    let parsed = parse(&body, &headers(&[("xdata", "bare-name")]));
    assert_eq!(parsed.x_data.as_deref(), Some("bare-name"));
}

#[test]
fn the_outer_auth_fields_win_over_the_nested_ones() {
    let mut body = app_offer();
    body["payload"]["xdata"] = json!("nested-value");
    assert_eq!(parse(&body, &no_headers()).x_data.as_deref(), Some(X_DATA));
}

#[test]
fn unprefixed_auth_names_are_read_too() {
    let body = json!({"payload": {"type": "ice-batch"}, "xdata": X_DATA, "xsign": X_SIGN});
    let parsed = parse(&body, &no_headers());
    assert_eq!(parsed.x_data.as_deref(), Some(X_DATA));
    assert_eq!(parsed.x_sign.as_deref(), Some(X_SIGN));
}

#[test]
fn every_type_the_client_sends_is_recognised() {
    for (sent, kind) in [
        ("offer", NotifyKind::Offer),
        ("OFFER", NotifyKind::Offer),
        ("ice-batch", NotifyKind::IceBatch),
        ("answer", NotifyKind::Answer),
        ("cancel", NotifyKind::Cancel),
        ("reject", NotifyKind::Reject),
        ("presence", NotifyKind::Other("presence".into())),
    ] {
        let body = json!({"payload": {"type": sent}});
        assert_eq!(parse(&body, &no_headers()).kind, kind, "{sent}");
    }
    // No type is an offer, as the client means it.
    assert_eq!(
        parse(&json!({"payload": {"from": "h:aaaa"}}), &no_headers()).kind,
        NotifyKind::Offer
    );
}

#[test]
fn a_call_id_of_zero_or_a_flag_is_none() {
    for value in [json!(0), json!("0"), json!(""), json!(true), json!(null)] {
        let body = json!({"payload": {"callId": value}});
        assert_eq!(parse(&body, &no_headers()).call_id, None, "{value}");
    }
    let body = json!({"payload": {"callId": " 42 "}});
    assert_eq!(parse(&body, &no_headers()).call_id.as_deref(), Some("42"));
}

#[test]
fn an_ice_restart_is_read_from_a_flag_or_its_text() {
    for (value, restart) in [
        (json!(true), true),
        (json!("true"), true),
        (json!("1"), true),
        (json!("yes"), true),
        (json!(false), false),
        (json!("no"), false),
        (json!(1), false),
    ] {
        let body = json!({"payload": {"iceRestart": value}});
        assert_eq!(parse(&body, &no_headers()).ice_restart, restart, "{value}");
    }
}

#[test]
fn caller_and_callee_aliases_fill_from_and_to() {
    let body = json!({"payload": {"caller": "h:aaaa", "callee": "h:bbbb"}});
    let parsed = parse(&body, &no_headers());
    assert_eq!(parsed.from.as_deref(), Some("h:aaaa"));
    assert_eq!(parsed.to.as_deref(), Some("h:bbbb"));
    // An alias on the outer envelope counts when the request has none.
    let body = json!({"payload": {"type": "offer"}, "fromIdentity": "h:aaaa"});
    assert_eq!(parse(&body, &no_headers()).from.as_deref(), Some("h:aaaa"));
}

#[test]
fn empty_candidates_are_dropped() {
    let body = json!({"payload": {"candidates": ["", null, {"candidate": "c"}]}});
    assert_eq!(
        parse(&body, &no_headers()).candidates,
        vec![json!({"candidate": "c"})]
    );
}

#[test]
fn a_body_that_is_not_a_json_object_is_refused_400() {
    for body in [&b"not json"[..], b"[1,2]", b"\"text\"", b""] {
        let refused = parse_notify(body, &no_headers()).expect_err("refused");
        assert_eq!(refused, EnvelopeError::NotAnObject);
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
        assert_eq!(refused.to_string(), "JSON object required");
    }
}

#[test]
fn a_byte_order_mark_and_whitespace_are_tolerated() {
    let body = format!("\u{feff}  {}\n", app_offer());
    assert!(parse_notify(body.as_bytes(), &no_headers()).is_ok());
}

#[test]
fn plaintext_is_refused_501_and_an_unknown_protocol_400() {
    let refused = parse_notify(br#"{"protocol":"plaintext"}"#, &no_headers()).expect_err("501");
    assert_eq!(refused, EnvelopeError::Plaintext);
    assert_eq!(refused.status(), StatusCode::NOT_IMPLEMENTED);
    assert_eq!(refused.to_string(), "protocol plaintext is not supported");

    let refused = parse_notify(br#"{"protocol":"sms"}"#, &no_headers()).expect_err("400");
    assert_eq!(refused, EnvelopeError::UnknownProtocol("sms".into()));
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    assert_eq!(refused.to_string(), "protocol must be webrtc or plaintext");
}

#[test]
fn the_protocol_header_counts_when_the_body_has_none() {
    let refused = parse_notify(b"{}", &headers(&[("protocol", "PlainText")])).expect_err("501");
    assert_eq!(refused, EnvelopeError::Plaintext);
    // Absent and webrtc, in either place and any case, are a call.
    for (body, header) in [
        (r#"{}"#, None),
        (r#"{"protocol":"WebRTC"}"#, None),
        (r#"{}"#, Some("webrtc")),
    ] {
        let map = header.map_or_else(HeaderMap::new, |value| headers(&[("protocol", value)]));
        assert!(
            parse_notify(body.as_bytes(), &map).is_ok(),
            "{body} {header:?}"
        );
    }
}
