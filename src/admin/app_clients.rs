//! `POST /admin/app_clients/revoke`: end every app session of an identity
//! now, for an operator who has withdrawn it (a lost device, a closed
//! account) and cannot wait for the session's own lifetime to run out.

use axum::body::Bytes;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Json, Response};
use serde::Deserialize;

use crate::app_client::driver::AppConnections;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeRequest {
    identity: String,
}

/// The app-client routes, behind the admin layer's bearer gate like every
/// other mutating route.
pub(super) fn routes() -> axum::Router<super::AdminState> {
    axum::Router::new().route(
        "/admin/app_clients/revoke",
        axum::routing::post(revoke_handler),
    )
}

async fn revoke_handler(body: Bytes) -> Response {
    revoke(
        crate::app_client::connections().map(|connections| connections.as_ref()),
        &body,
    )
}

/// 404 when no app-client listener runs, so `{closed: 0}` always means "none
/// of that identity's sessions were up" and never "nothing could have been".
fn revoke(connections: Option<&AppConnections>, body: &[u8]) -> Response {
    let Some(connections) = connections else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": "app clients not enabled",
                "detail": "configure app_clients in siphon.yaml",
            })),
        )
            .into_response();
    };
    let identity = match serde_json::from_slice::<RevokeRequest>(body) {
        Ok(request) if !request.identity.trim().is_empty() => request.identity,
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": "the body must be {\"identity\": \"<identity>\"}",
                })),
            )
                .into_response();
        }
    };
    let closed = connections.revoke(identity.trim());
    tracing::info!(identity = %identity.trim(), closed, "app clients: identity revoked");
    Json(serde_json::json!({ "closed": closed })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn body(response: Response) -> (StatusCode, serde_json::Value) {
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("a body");
        (status, serde_json::from_slice(&bytes).expect("a JSON body"))
    }

    #[tokio::test]
    async fn not_found_unless_app_clients_run() {
        let (status, _) = body(revoke(None, br#"{"identity": "h:aaaa"}"#)).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn a_body_without_an_identity_is_refused() {
        let connections = AppConnections::default();
        for refused in [
            &b""[..],
            b"{}",
            br#"{"identity": " "}"#,
            br#"{"id": "h:aaaa"}"#,
        ] {
            let (status, _) = body(revoke(Some(&connections), refused)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{refused:?}");
        }
    }

    #[tokio::test]
    async fn the_route_is_gated_by_the_admin_token() {
        use super::super::{AdminFeatures, AdminState};
        use tower::util::ServiceExt;
        let state = AdminState {
            registrar: std::sync::Arc::new(crate::registrar::Registrar::new(
                crate::registrar::RegistrarConfig::default(),
            )),
            start_time: std::time::Instant::now(),
            draining: None,
            auth_token: Some(std::sync::Arc::from("admin-secret")),
            protect_reads: false,
            instance_id: None,
            features: AdminFeatures::default(),
            script_engine: None,
            script_config: None,
            config_reloader: None,
            credential_cache: None,
            ui_enabled: false,
        };
        let send = |token: Option<&str>| {
            let mut request = axum::http::Request::post("/admin/app_clients/revoke")
                .header("content-type", "application/json");
            if let Some(token) = token {
                request = request.header("authorization", format!("Bearer {token}"));
            }
            let router = super::super::router(state.clone(), None, false);
            async move {
                router
                    .oneshot(
                        request
                            .body(axum::body::Body::from(r#"{"identity": "h:aaaa"}"#))
                            .expect("request"),
                    )
                    .await
                    .expect("response")
                    .status()
            }
        };
        assert_eq!(send(None).await, StatusCode::UNAUTHORIZED);
        assert_eq!(send(Some("wrong")).await, StatusCode::UNAUTHORIZED);
        let admitted = send(Some("admin-secret")).await;
        assert!(
            admitted == StatusCode::NOT_FOUND || admitted == StatusCode::OK,
            "reaches the handler: {admitted}"
        );
    }

    #[tokio::test]
    async fn an_identity_with_no_session_closes_nothing() {
        let connections = AppConnections::default();
        let (status, json) = body(revoke(Some(&connections), br#"{"identity": "h:aaaa"}"#)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json, serde_json::json!({"closed": 0}));
    }
}
