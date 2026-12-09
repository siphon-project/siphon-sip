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
    AuthClient::new(
        format!("http://{address}/auth"),
        Duration::from_millis(500),
        None,
    )
    .unwrap()
}

fn request() -> AuthRequest<'static> {
    AuthRequest {
        listener: "apps",
        from: "h:aaaa",
        to: "h:bbbb",
        x_sign: "ab12",
        x_data: "0f8e2c1a-7b3d-4e5f-9a6b-1c2d3e4f5a6b:1764600000000",
        received_at: 1_764_600_000_100,
        service_provider: None,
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
async fn the_apps_service_provider_goes_to_the_service_when_it_sent_one() {
    let (service, address) = start().await;
    answers(
        &service,
        StatusCode::OK,
        json!({"ok": true, "identity": "h:aaaa"}),
    );
    let request = AuthRequest {
        service_provider: Some("provider-a"),
        ..request()
    };
    client(address).verify(&request).await.unwrap();
    assert_eq!(
        service.posted.lock().unwrap()[0]["service_provider"],
        "provider-a"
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

/// Each post's `Authorization` header and body, as a recording service saw it.
type Seen = Arc<Mutex<Vec<(Option<String>, Value)>>>;

/// A service answering `answer` to every post, recording each one's
/// `Authorization` header and body.
async fn recording(status: StatusCode, answer: &'static str) -> (Seen, SocketAddr) {
    let seen: Seen = Arc::default();
    let record = seen.clone();
    let app = Router::new().route(
        "/auth",
        post(
            move |headers: axum::http::HeaderMap, Json(body): Json<Value>| {
                let record = record.clone();
                async move {
                    let bearer = headers
                        .get("authorization")
                        .and_then(|value| value.to_str().ok())
                        .map(str::to_owned);
                    record.lock().unwrap().push((bearer, body));
                    (status, answer)
                }
            },
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (seen, address)
}

fn recheck_request() -> RecheckRequest<'static> {
    RecheckRequest {
        listener: "apps",
        identity: "h:aaaa",
        recheck: true,
        received_at: 1_764_600_000_100,
        service_provider: None,
    }
}

#[tokio::test]
async fn a_recheck_posts_the_identity_without_a_signature() {
    let (seen, address) = recording(StatusCode::OK, r#"{"ok": true}"#).await;
    assert_eq!(
        client(address).recheck(&recheck_request()).await,
        Recheck::Allowed
    );
    let seen = seen.lock().unwrap();
    assert_eq!(
        seen[0].1,
        json!({"listener": "apps", "identity": "h:aaaa", "recheck": true, "received_at": 1_764_600_000_100_u64})
    );
}

#[tokio::test]
async fn a_recheck_carries_the_offers_service_provider() {
    let (seen, address) = recording(StatusCode::OK, r#"{"ok": true}"#).await;
    let request = RecheckRequest {
        service_provider: Some("provider-a"),
        ..recheck_request()
    };
    client(address).recheck(&request).await;
    assert_eq!(seen.lock().unwrap()[0].1["service_provider"], "provider-a");
}

#[tokio::test]
async fn a_refused_recheck_carries_the_services_reason_and_close() {
    let (_, address) = recording(
        StatusCode::OK,
        r#"{"ok": false, "status": "suspended", "close": true}"#,
    )
    .await;
    assert_eq!(
        client(address).recheck(&recheck_request()).await,
        Recheck::Refused {
            reason: "suspended".to_owned(),
            close: true
        }
    );
    let (_, address) = recording(StatusCode::OK, r#"{"ok": false}"#).await;
    assert_eq!(
        client(address).recheck(&recheck_request()).await,
        Recheck::Refused {
            reason: "not-allowed".to_owned(),
            close: false
        }
    );
}

#[tokio::test]
async fn a_recheck_fails_closed_and_keeps_the_channel() {
    let unavailable = Recheck::Refused {
        reason: "auth-unavailable".to_owned(),
        close: false,
    };
    for (status, answer) in [
        (StatusCode::INTERNAL_SERVER_ERROR, r#"{"ok": true}"#),
        (StatusCode::FORBIDDEN, r#"{"ok": true}"#),
        (StatusCode::OK, "not json"),
    ] {
        let (_, address) = recording(status, answer).await;
        assert_eq!(
            client(address).recheck(&recheck_request()).await,
            unavailable,
            "{status} {answer}"
        );
    }
    let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = closed.local_addr().unwrap();
    drop(closed);
    assert_eq!(
        client(address).recheck(&recheck_request()).await,
        unavailable
    );
}

#[tokio::test]
async fn the_bearer_goes_on_both_the_verify_and_the_recheck() {
    let (seen, address) = recording(StatusCode::OK, r#"{"ok": true, "identity": "h:aaaa"}"#).await;
    let bearer = http::HeaderValue::from_static("Bearer s3cr3t-token");
    let client = AuthClient::new(
        format!("http://{address}/auth"),
        Duration::from_millis(500),
        Some(bearer),
    )
    .unwrap();
    client.verify(&request()).await.unwrap();
    client.recheck(&recheck_request()).await;
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    for (header, _) in seen.iter() {
        assert_eq!(header.as_deref(), Some("Bearer s3cr3t-token"));
    }
}
