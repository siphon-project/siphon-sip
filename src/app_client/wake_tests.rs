//! The wake client against a loopback webhook that answers whatever the test
//! sets, and records what siphon posted and with which `Authorization`.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{json, Value};

use super::*;

#[derive(Default)]
struct Webhook {
    answer: Mutex<Option<(StatusCode, String)>>,
    delay: Mutex<Duration>,
    /// `(body, Authorization)` of each post.
    posted: Mutex<Vec<(Value, Option<String>)>>,
}

async fn answer(
    State(webhook): State<Arc<Webhook>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, String) {
    let authorization = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    webhook.posted.lock().unwrap().push((body, authorization));
    let delay = *webhook.delay.lock().unwrap();
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
    webhook
        .answer
        .lock()
        .unwrap()
        .clone()
        .unwrap_or((StatusCode::OK, json!({"ok": true, "pushed": 2}).to_string()))
}

async fn start() -> (Arc<Webhook>, SocketAddr) {
    let webhook = Arc::new(Webhook::default());
    let app = Router::new()
        .route("/wake", post(answer))
        .with_state(Arc::clone(&webhook));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (webhook, address)
}

fn answers(webhook: &Webhook, status: StatusCode, body: &str) {
    *webhook.answer.lock().unwrap() = Some((status, body.to_owned()));
}

fn client(address: SocketAddr, bearer: Option<&'static str>) -> WakeClient {
    WakeClient::new(
        format!("http://{address}/wake"),
        Duration::from_millis(500),
        bearer.map(http::HeaderValue::from_static),
    )
    .unwrap()
}

const TOKEN: &str = "0f8e2c1a7b3d4e5f9a6b1c2d3e4f5a6b";
const OFFER: &str = "v=0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n";
fn candidate() -> Value {
    json!({"candidate": "candidate:1 1 udp 2130706431 192.0.2.10 40000 typ host",
           "sdpMid": "0", "sdpMLineIndex": 0})
}

fn request() -> WakeRequest<'static> {
    WakeRequest {
        kind: "wake",
        listener: "apps",
        identity: "h:aaaa",
        caller: "+15550100",
        caller_display: Some("Front Desk"),
        call_nonce: TOKEN,
        session_id: "+15550100|h:aaaa",
        sdp: OFFER,
        candidates: Vec::leak(vec![candidate()]),
        sent_at: 1_764_600_000_000,
        expires_at: 1_764_600_030_000,
    }
}

#[tokio::test]
async fn a_wake_posts_the_contract_body_and_a_pushed_answer_waits_for_the_app() {
    let (webhook, address) = start().await;
    assert_eq!(
        client(address, Some("Bearer w4ke")).wake(&request()).await,
        Woken::Pushed { devices: Some(2) }
    );
    let posted = webhook.posted.lock().unwrap().clone();
    assert_eq!(
        posted,
        [(
            json!({
                "type": "wake",
                "listener": "apps",
                "identity": "h:aaaa",
                "caller": "+15550100",
                "caller_display": "Front Desk",
                "call_nonce": TOKEN,
                "session_id": "+15550100|h:aaaa",
                "sdp": OFFER,
                "candidates": [candidate()],
                "sent_at": 1_764_600_000_000_u64,
                "expires_at": 1_764_600_030_000_u64,
            }),
            Some("Bearer w4ke".to_owned()),
        )]
    );
}

#[tokio::test]
async fn a_caller_with_no_display_name_is_sent_as_null() {
    let (webhook, address) = start().await;
    let mut anonymous = request();
    anonymous.caller_display = None;
    client(address, None).wake(&anonymous).await;
    let (body, authorization) = webhook.posted.lock().unwrap()[0].clone();
    assert_eq!(body["caller_display"], Value::Null);
    assert!(body.as_object().unwrap().contains_key("caller_display"));
    assert_eq!(authorization, None, "no bearer configured, none sent");
}

#[tokio::test]
async fn a_webhook_that_leaves_out_the_count_still_pushed() {
    let (webhook, address) = start().await;
    answers(&webhook, StatusCode::OK, r#"{"ok": true}"#);
    assert_eq!(
        client(address, None).wake(&request()).await,
        Woken::Pushed { devices: None }
    );
}

#[tokio::test]
async fn no_device_to_push_to_is_told_apart_from_a_failure() {
    let (webhook, address) = start().await;
    answers(
        &webhook,
        StatusCode::OK,
        r#"{"ok": false, "status": "no-device"}"#,
    );
    assert_eq!(
        client(address, None).wake(&request()).await,
        Woken::NoDevice
    );
    answers(&webhook, StatusCode::OK, r#"{"ok": true, "pushed": 0}"#);
    assert_eq!(
        client(address, None).wake(&request()).await,
        Woken::NoDevice,
        "nothing pushed is nothing coming"
    );
}

#[tokio::test]
async fn anything_but_a_readable_answer_is_a_failed_wake() {
    let (webhook, address) = start().await;
    for (status, body) in [
        (StatusCode::INTERNAL_SERVER_ERROR, r#"{"ok": true}"#),
        (StatusCode::NOT_FOUND, ""),
        (StatusCode::ACCEPTED, "not json"),
        (StatusCode::OK, r#"{"ok": false}"#),
        (StatusCode::OK, r#"{"ok": false, "status": "quota"}"#),
        (StatusCode::OK, "[]"),
    ] {
        answers(&webhook, status, body);
        assert!(
            matches!(
                client(address, None).wake(&request()).await,
                Woken::Failed(_)
            ),
            "{status} {body}"
        );
    }
}

#[tokio::test]
async fn a_webhook_that_does_not_answer_in_time_or_at_all_is_a_failed_wake() {
    let (webhook, address) = start().await;
    *webhook.delay.lock().unwrap() = Duration::from_secs(2);
    assert!(matches!(
        client(address, None).wake(&request()).await,
        Woken::Failed(_)
    ));
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let nowhere = closed.local_addr().unwrap();
    drop(closed);
    assert!(matches!(
        client(nowhere, None).wake(&request()).await,
        Woken::Failed(_)
    ));
}

#[tokio::test]
async fn a_cancel_posts_its_reason_and_any_2xx_takes_it() {
    let (webhook, address) = start().await;
    let wake = client(address, Some("Bearer w4ke"));
    for reason in [
        CancelReason::CallerCancelled,
        CancelReason::AnsweredElsewhere,
        CancelReason::Declined,
    ] {
        assert!(
            wake.cancel(&CancelRequest {
                kind: "cancel",
                listener: "apps",
                identity: "h:aaaa",
                call_nonce: TOKEN,
                reason,
            })
            .await
        );
    }
    let posted = webhook.posted.lock().unwrap().clone();
    assert_eq!(
        posted[0].0,
        json!({"type": "cancel", "listener": "apps", "identity": "h:aaaa",
               "call_nonce": TOKEN, "reason": "caller-cancelled"})
    );
    assert_eq!(posted[1].0["reason"], "answered-elsewhere");
    assert_eq!(posted[2].0["reason"], "declined");
    assert_eq!(posted[1].1.as_deref(), Some("Bearer w4ke"));

    answers(&webhook, StatusCode::NO_CONTENT, "");
    let cancel = CancelRequest {
        kind: "cancel",
        listener: "apps",
        identity: "h:aaaa",
        call_nonce: TOKEN,
        reason: CancelReason::CallerCancelled,
    };
    assert!(wake.cancel(&cancel).await, "204 takes it");
    answers(&webhook, StatusCode::BAD_GATEWAY, "");
    assert!(!wake.cancel(&cancel).await);
}

#[test]
fn a_call_token_is_128_random_bits_in_hex() {
    let first = mint_call_token().unwrap();
    assert_eq!(first.len(), 32);
    assert!(first
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)));
    let tokens: std::collections::HashSet<_> =
        (0..1_000).map(|_| mint_call_token().unwrap()).collect();
    assert_eq!(tokens.len(), 1_000, "never repeats");
}
