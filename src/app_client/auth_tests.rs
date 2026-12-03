//! The auth client against a loopback auth service that answers whatever the
//! test sets, and records what siphon posted.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{json, Value};

use super::*;

#[derive(Default)]
struct Service {
    answer: Mutex<Option<(StatusCode, String)>>,
    delay: Mutex<Duration>,
    posted: Mutex<Vec<Value>>,
}

async fn answer(
    State(service): State<Arc<Service>>,
    Json(body): Json<Value>,
) -> (StatusCode, String) {
    service.posted.lock().unwrap().push(body);
    let delay = *service.delay.lock().unwrap();
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
    service
        .answer
        .lock()
        .unwrap()
        .clone()
        .unwrap_or((StatusCode::OK, String::new()))
}

async fn start() -> (Arc<Service>, SocketAddr) {
    let service = Arc::new(Service::default());
    let app = Router::new()
        .route("/auth", post(answer))
        .with_state(Arc::clone(&service));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (service, address)
}

fn answers(service: &Service, status: StatusCode, body: Value) {
    *service.answer.lock().unwrap() = Some((status, body.to_string()));
}

fn client(address: SocketAddr) -> AuthClient {
    AuthClient::new(format!("http://{address}/auth"), Duration::from_millis(500)).unwrap()
}

fn request() -> AuthRequest<'static> {
    AuthRequest {
        listener: "apps",
        from: "h:aaaa",
        to: "h:bbbb",
        x_sign: "ab12",
        x_data: "0f8e2c1a-7b3d-4e5f-9a6b-1c2d3e4f5a6b:1764600000000",
        received_at: 1_764_600_000_100,
    }
}

#[tokio::test]
async fn a_yes_for_the_claimed_identity_authenticates_it() {
    let (service, address) = start().await;
    answers(
        &service,
        StatusCode::OK,
        json!({"ok": true, "identity": "h:aaaa"}),
    );
    assert_eq!(
        client(address).verify(&request()).await,
        Ok("h:aaaa".to_string())
    );
}

#[tokio::test]
async fn siphon_posts_its_own_contract() {
    let (service, address) = start().await;
    answers(
        &service,
        StatusCode::OK,
        json!({"ok": true, "identity": "h:aaaa"}),
    );
    client(address).verify(&request()).await.unwrap();
    assert_eq!(
        service.posted.lock().unwrap().as_slice(),
        &[json!({
            "listener": "apps",
            "from": "h:aaaa",
            "to": "h:bbbb",
            "x_sign": "ab12",
            "x_data": "0f8e2c1a-7b3d-4e5f-9a6b-1c2d3e4f5a6b:1764600000000",
            "received_at": 1_764_600_000_100u64,
        })]
    );
}

#[tokio::test]
async fn a_yes_for_another_identity_is_refused() {
    // One identity's key must never speak for another.
    let (service, address) = start().await;
    answers(
        &service,
        StatusCode::OK,
        json!({"ok": true, "identity": "h:cccc"}),
    );
    let refused = client(address).verify(&request()).await.unwrap_err();
    assert_eq!(
        refused,
        AuthRefusal::IdentityMismatch {
            signer: "h:cccc".into(),
            claimed: "h:aaaa".into()
        }
    );
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn anything_short_of_a_clear_yes_is_a_403() {
    let (service, address) = start().await;
    let cases = [
        (
            StatusCode::OK,
            json!({"ok": false, "status": "bad signature"}),
        ),
        (StatusCode::OK, json!({"identity": "h:aaaa"})),
        (StatusCode::OK, json!({"ok": "true", "identity": "h:aaaa"})),
        (StatusCode::OK, json!({"ok": true})),
        (StatusCode::OK, json!({"ok": true, "identity": "  "})),
        (StatusCode::OK, json!("not an object")),
        (
            StatusCode::FORBIDDEN,
            json!({"ok": true, "identity": "h:aaaa"}),
        ),
        (StatusCode::NOT_FOUND, json!({})),
    ];
    for (status, body) in cases {
        answers(&service, status, body.clone());
        let refused = client(address).verify(&request()).await.unwrap_err();
        assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{status} {body}");
        assert_eq!(refused.reason(), "auth_refused", "{status} {body}");
    }
}

#[tokio::test]
async fn a_body_that_is_not_json_is_refused() {
    let (service, address) = start().await;
    *service.answer.lock().unwrap() = Some((StatusCode::OK, "yes".to_string()));
    let refused = client(address).verify(&request()).await.unwrap_err();
    assert!(matches!(refused, AuthRefusal::Refused(_)), "{refused:?}");
}

#[tokio::test]
async fn the_status_the_service_gives_is_kept_for_the_log() {
    let (service, address) = start().await;
    answers(
        &service,
        StatusCode::OK,
        json!({"ok": false, "status": "unknown key"}),
    );
    assert_eq!(
        client(address).verify(&request()).await,
        Err(AuthRefusal::Refused("unknown key".into()))
    );
}

#[tokio::test]
async fn a_server_error_is_a_503_not_a_refusal() {
    let (service, address) = start().await;
    answers(
        &service,
        StatusCode::BAD_GATEWAY,
        json!({"ok": true, "identity": "h:aaaa"}),
    );
    let refused = client(address).verify(&request()).await.unwrap_err();
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(refused.reason(), "auth_unavailable");
}

#[tokio::test]
async fn a_service_that_does_not_answer_in_time_is_a_503() {
    let (service, address) = start().await;
    answers(
        &service,
        StatusCode::OK,
        json!({"ok": true, "identity": "h:aaaa"}),
    );
    *service.delay.lock().unwrap() = Duration::from_secs(5);
    let started = std::time::Instant::now();
    let refused = client(address).verify(&request()).await.unwrap_err();
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "the timeout bounds the wait"
    );
}

#[tokio::test]
async fn a_service_that_cannot_be_reached_is_a_503() {
    // Bind and drop, so nothing listens on the port.
    let address = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let refused = client(address).verify(&request()).await.unwrap_err();
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
}
