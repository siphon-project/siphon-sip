use super::*;
use std::net::SocketAddr;
use std::time::SystemTime;

use bytes::Bytes;
use serde_json::json;

use crate::pcap_spool::http::{Request, Version};

fn field(name: &str, value: &str) -> (String, Bytes) {
    (name.to_string(), Bytes::from(value.to_string()))
}

/// An Npcf_PolicyAuthorization create (TS 29.514 §4.2.2) and its 201.
pub(in crate::hep) fn create() -> Exchange {
    let request_body = json!({
        "ascReqData": {
            "afAppId": "IMS Services",
            "ueIpv4": "192.0.2.1",
            "supi": "imsi-001010000000001",
            "dnn": "ims",
            "notifUri": "http://192.0.2.20:8090/sbi/events",
        }
    });
    Exchange {
        version: Version::Http2,
        client: SocketAddr::from(([192, 0, 2, 20], 50000)),
        server: SocketAddr::from(([192, 0, 2, 30], 8080)),
        request: Request {
            method: "POST".into(),
            scheme: "http".into(),
            authority: "192.0.2.30:8080".into(),
            path: "/npcf-policyauthorization/v1/app-sessions".into(),
            headers: vec![
                field("content-type", "application/json"),
                field("authorization", "[redacted]"),
            ],
            body: Bytes::from(request_body.to_string()),
        },
        requested_at: SystemTime::UNIX_EPOCH,
        response: Some((
            Response {
                status: 201,
                headers: vec![
                    field(
                        "location",
                        "http://192.0.2.30:8080/npcf-policyauthorization/v1/app-sessions/app-7",
                    ),
                    field("content-type", "application/json"),
                ],
                body: Bytes::from(
                    json!({"ascReqData": {"gpsi": "msisdn-001010000000001"}}).to_string(),
                ),
            },
            SystemTime::UNIX_EPOCH,
        )),
    }
}

pub(in crate::hep) fn delete(app_session_id: &str, status: u16) -> Exchange {
    let mut exchange = create();
    exchange.request.path =
        format!("/npcf-policyauthorization/v1/app-sessions/{app_session_id}/delete");
    exchange.request.body = Bytes::new();
    exchange.response = Some((
        Response {
            status,
            headers: Vec::new(),
            body: Bytes::new(),
        },
        SystemTime::UNIX_EPOCH,
    ));
    exchange
}

fn parse(document: &[u8]) -> Value {
    serde_json::from_slice(document).expect("valid JSON")
}

#[test]
fn the_request_document() {
    let exchange = create();
    let correlation = Correlation::of(&exchange, Some("call-1@example.org"), None);
    let document = parse(&request_document(&exchange, &correlation));
    assert_eq!(document["version"], 1);
    assert_eq!(document["kind"], "request");
    assert_eq!(document["method"], "POST");
    assert_eq!(
        document["uri"],
        "http://192.0.2.30:8080/npcf-policyauthorization/v1/app-sessions"
    );
    assert!(document.get("status").is_none());
    assert_eq!(document["headers"]["content-type"], "application/json");
    assert_eq!(document["headers"]["authorization"], "[redacted]");
    assert_eq!(document["body"]["ascReqData"]["afAppId"], "IMS Services");
}

#[test]
fn the_response_document_keeps_the_request_line() {
    let exchange = create();
    let (response, _) = exchange.response.as_ref().unwrap();
    let correlation = Correlation::of(&exchange, None, None);
    let document = parse(&response_document(&exchange, response, &correlation));
    assert_eq!(document["kind"], "response");
    assert_eq!(document["status"], 201);
    assert_eq!(document["method"], "POST");
    assert!(document["headers"]["location"]
        .as_str()
        .unwrap()
        .ends_with("/app-sessions/app-7"));
}

#[test]
fn corr_gathers_identifiers_from_both_bodies() {
    let exchange = create();
    let correlation = Correlation::of(&exchange, Some("call-1@example.org"), Some("app-7"));
    let document = parse(&request_document(&exchange, &correlation));
    assert_eq!(
        document["corr"],
        json!({
            "sip_call_id": "call-1@example.org",
            "app_session_id": "app-7",
            "ue_ip": "192.0.2.1",
            "supi": "imsi-001010000000001",
            "gpsi": "msisdn-001010000000001",
            "dnn": "ims",
        })
    );
}

/// Nbsf_Management discovery (TS 29.521 §5.3.2.3.1) names the UE in its query.
#[test]
fn corr_reads_the_discovery_query() {
    let mut exchange = create();
    exchange.request.method = "GET".into();
    exchange.request.path = "/nbsf-management/v1/pcfBindings?ipv4Addr=192.0.2.1&dnn=ims".into();
    exchange.request.body = Bytes::new();
    exchange.response = None;
    let correlation = Correlation::of(&exchange, None, None);
    let document = parse(&request_document(&exchange, &correlation));
    assert_eq!(
        document["corr"],
        json!({"ue_ip": "192.0.2.1", "dnn": "ims"})
    );
    assert!(document.get("body").is_none());
}

#[test]
fn bodies_that_are_not_json() {
    let mut exchange = create();
    exchange.request.body = Bytes::from_static(b"plain text");
    let correlation = Correlation::default();
    let document = parse(&request_document(&exchange, &correlation));
    assert_eq!(document["body"], "plain text");

    exchange.request.body = Bytes::from_static(&[0xff, 0x00, 0xfe]);
    let document = parse(&request_document(&exchange, &correlation));
    assert!(document.get("body").is_none());
    assert_eq!(document["body_base64"], "/wD+");
}

#[test]
fn a_header_named_twice_is_joined() {
    let mut exchange = create();
    exchange.request.headers = vec![field("accept", "application/json"), field("accept", "*/*")];
    let document = parse(&request_document(&exchange, &Correlation::default()));
    assert_eq!(document["headers"]["accept"], "application/json, */*");
}

#[test]
fn the_app_session_comes_from_the_path_or_the_created_location() {
    assert_eq!(created_app_session(&create()).as_deref(), Some("app-7"));
    assert_eq!(
        created_app_session(&delete("app-9", 204)).as_deref(),
        Some("app-9")
    );
    let mut nothing = create();
    nothing.response = None;
    assert_eq!(created_app_session(&nothing), None);
}

#[test]
fn deletes_end_the_app_session() {
    assert!(ends_app_session(&delete("app-7", 204), 204));
    assert!(ends_app_session(&delete("app-7", 404), 404));
    assert!(!ends_app_session(&delete("app-7", 500), 500));
    assert!(!ends_app_session(&create(), 201));
    let mut http_delete = create();
    http_delete.request.method = "DELETE".into();
    http_delete.request.path = "/npcf-policyauthorization/v1/app-sessions/app-7".into();
    assert!(ends_app_session(&http_delete, 204));
}
