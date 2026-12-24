//! HTTP Admin API for SIPhon.
//!
//! Provides a lightweight REST API on a separate port for:
//! - Prometheus metrics scraping (`GET /metrics`)
//! - Runtime inspection (registrations, dialogs, transactions, connections)
//! - Health/readiness probes (`GET /admin/health`)
//! - Force-unregister (`DELETE /admin/registrations/:aor`)
//! - List / lift auto-bans (`GET /admin/bans`, `DELETE /admin/bans/:ip`)
//! - Flush the credential cache (`POST /admin/auth/cache/invalidate`)

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use axum::extract::{Path, Request, State};
use axum::http::{header, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{delete, get, post};
use axum::Router;
use serde::Serialize;
use tracing::{info, warn};

mod app_clients;
mod auth_cache;
mod config_reload;
mod refresh;
mod registrations;
mod script_reload;
mod serve;
use auth_cache::auth_cache_invalidate_handler;
use config_reload::config_reload_handler;
use refresh::{gateways_refresh_handler, registrants_refresh_handler};
use script_reload::script_reload_handler;
pub use serve::serve;

use crate::config::CorsConfig;

mod calls;
mod rate_limit_bans;
use crate::dispatcher::DrainState;
use crate::registrar::Registrar;
use calls::calls_json;

/// Shared state available to all admin API handlers.
#[derive(Clone)]
pub struct AdminState {
    pub registrar: Arc<Registrar>,
    pub start_time: Instant,
    /// Drain signal, when wired by the server. `/admin/ready` returns 503 while
    /// draining so a load balancer / orchestrator stops sending new work. `None`
    /// (e.g. in tests) means "never draining".
    pub draining: Option<Arc<DrainState>>,
    /// Bearer token gating the admin API. `None` = no auth (network-placement
    /// trust only). Stored as `Arc<str>` for a cheap per-request clone in the
    /// auth layer.
    pub auth_token: Option<Arc<str>>,
    /// When true, the token is required on the read routes too, not only the
    /// mutating `DELETE` routes.
    pub protect_reads: bool,
    /// This node's instance id, surfaced in `/admin/metrics.json`. `None` when
    /// `server.instance_id` is unset and `$HOSTNAME` is absent.
    pub instance_id: Option<String>,
    /// Which optional subsystems this node has configured.
    pub features: AdminFeatures,
    /// The live script engine, when one is running, so the admin API can force
    /// a recompile and report the error. `None` in tests and on a node with no
    /// script.
    pub script_engine: Option<Arc<crate::script::engine::ScriptEngine>>,
    /// The `script_config:` document, so `POST /admin/script/reload` reads its
    /// file again as `SIGHUP` does. `None` in tests that do not exercise it.
    pub script_config: Option<Arc<crate::script::script_config::ScriptConfigStore>>,
    /// Re-reads the `--config` file for `POST /admin/config/reload`. `None`
    /// when the node was started from a config string, which has no file.
    pub config_reloader: Option<Arc<crate::server::config_reload::ConfigReloader>>,
    /// The digest credential cache, for `POST /admin/auth/cache/invalidate`.
    /// `None` when `cache_ttl_secs` is 0 (or no credential backend caches).
    pub credential_cache: Option<Arc<crate::auth::credential_cache::CredentialCache>>,
    /// Whether the embedded dashboard is served from this listener. Set by
    /// [`router`] from its own argument rather than by each caller, so the
    /// auth layer and the route table can never disagree about it. Read only to
    /// decide whether the UI shell is exempt from the bearer gate.
    pub ui_enabled: bool,
}

/// Which optional subsystems are configured on this node.
///
/// Read from the config at startup so `/admin/metrics.json` can emit `null` for
/// a subsystem that is not part of this deployment, instead of a zero that is
/// indistinguishable from "configured and idle". A permanent zero is what let a
/// dead counter sit unnoticed on the dashboard for a year, and it is why the
/// dashboard once showed a "5GC · SBI" card carrying an IPsec SA count on nodes
/// that had neither.
#[derive(Clone, Copy, Default, Debug)]
pub struct AdminFeatures {
    pub diameter: bool,
    /// A media engine is configured: the `media:` block names a backend or
    /// configures one ([`MediaConfig::expects_engine`]), which is what the
    /// `rtpengine` snapshot reports on. Not just the presence of a `media:` block:
    /// one with only `sdp_name` / `sdp_strip_attributes` anchors no media, and
    /// reporting it here showed an engine set with nothing in it.
    ///
    /// An engine configured but unreachable still counts, so it shows as
    /// instances down rather than as not configured.
    ///
    /// [`MediaConfig::expects_engine`]: crate::config::MediaConfig::expects_engine
    pub media: bool,
    pub control: bool,
    pub sbi: bool,
    pub ipsec: bool,
    pub lawful_intercept: bool,
    pub rf: bool,
    /// Ro online charging. Separate from [`rf`](Self::rf): offline and online
    /// charging are independent reference points and a node commonly has one
    /// without the other. Gating Ro on the Rf flag reported online charging as
    /// unconfigured on every node that runs `ro:` without `rf:`, while that same
    /// node's CCR counters climbed one card away.
    pub ro: bool,
}

impl AdminFeatures {
    /// Derive the flags from the loaded configuration.
    pub fn from_config(config: &crate::config::Config) -> Self {
        Self {
            diameter: config.diameter.is_some(),
            media: config
                .media
                .as_ref()
                .is_some_and(crate::config::MediaConfig::expects_engine),
            control: config.control.is_some(),
            sbi: config.sbi.is_some(),
            ipsec: config.ipsec.is_some(),
            lawful_intercept: config.lawful_intercept.is_some(),
            rf: config.rf.is_some(),
            ro: config.ro.is_some(),
        }
    }
}
/// Build the router (also used by tests without binding a port).
///
/// Layer order (outermost first): CORS → bearer auth → routes. CORS is
/// outermost so an unauthenticated `401` still carries the
/// `Access-Control-Allow-Origin` echo (else the browser hides the body from the
/// dashboard). The auth layer gates mutating routes (and reads when
/// `protect_reads`) on the configured bearer token.
pub(super) fn router(mut state: AdminState, cors: Option<&CorsConfig>, ui_enabled: bool) -> Router {
    state.ui_enabled = ui_enabled;
    let base = Router::new()
        .route("/metrics", get(metrics_handler))
        .route("/admin/metrics.json", get(metrics_json_handler))
        .route("/admin/health", get(health_handler))
        .route("/admin/ready", get(ready_handler))
        .route("/admin/stats", get(stats_handler))
        .route("/admin/bans", get(bans_handler))
        .route("/admin/bans/{ip}", delete(ban_delete_handler))
        .route(
            "/admin/rate-limit/bans",
            get(rate_limit_bans::rate_limit_bans_handler),
        )
        .route("/admin/gateways", get(gateways_handler))
        .route(
            "/admin/gateways/{group}/{destination}/{action}",
            post(gateway_action_handler),
        )
        .route("/admin/calls", get(calls_handler))
        .route("/admin/calls/{call_id}/hangup", post(call_hangup_handler))
        .route("/admin/drain", post(drain_handler))
        .route("/admin/drain", delete(drain_handler))
        .route("/admin/script/reload", post(script_reload_handler))
        .route("/admin/config/reload", post(config_reload_handler))
        .route(
            "/admin/registrants/refresh",
            post(registrants_refresh_handler),
        )
        .route("/admin/gateways/refresh", post(gateways_refresh_handler))
        .route(
            "/admin/auth/cache/invalidate",
            post(auth_cache_invalidate_handler),
        )
        .merge(app_clients::routes())
        .merge(registrations::routes())
        .route("/admin/capture/{call_id}", get(capture_handler))
        .route("/admin/search", get(search_handler))
        .route("/admin/logs", get(logs_handler))
        .route("/admin/logs/stream", get(logs_stream_handler));

    // Everything not matched by an API route falls through to the embedded
    // dashboard (single-page app), so `/` and any client route serve it.
    #[cfg(feature = "ui")]
    let base = if ui_enabled {
        base.fallback(get(ui_handler))
    } else {
        base
    };
    #[cfg(not(feature = "ui"))]
    let _ = ui_enabled;

    let app = base
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_admin_auth,
        ))
        .with_state(state);

    match cors.and_then(crate::cors::build_cors_layer) {
        Some(layer) => app.layer(layer),
        None => app,
    }
}

/// Whether a path serves subscriber-identifying content that must never be
/// readable without the bearer token.
///
/// `protect_reads` defaults to false, so every `GET` under `/admin` is open on a
/// node that configured a token to gate its `DELETE`s. That is a defensible
/// default for a registration count or a gauge; it is not one for a live log
/// stream or captured SIP signalling, which carry call-ids, numbers and peer
/// addresses in the clear. These routes therefore ignore `protect_reads` and are
/// always gated — and, because a token that does not exist cannot gate anything,
/// they refuse to serve at all when no token is configured (see
/// [`require_admin_auth`]) rather than quietly handing the data to anyone who
/// can reach the port.
fn is_sensitive_path(path: &str) -> bool {
    path.starts_with("/admin/logs")
        || path.starts_with("/admin/capture")
        || path.starts_with("/admin/search")
}

/// Bearer-token gate for the admin API (RFC 6750). No-op when no token is
/// configured, except on the sensitive routes (see [`is_sensitive_path`]) which
/// are refused outright in that case. Always lets CORS preflight (`OPTIONS`)
/// through so the browser can complete a preflight before it holds the token.
/// Otherwise requires `Authorization: Bearer <token>` on every mutating method
/// (`POST`, `PUT`, `PATCH`, `DELETE`) — and, when `protect_reads` or on a
/// sensitive route, on the read methods too — comparing in constant time.
async fn require_admin_auth(
    State(state): State<AdminState>,
    request: Request,
    next: Next,
) -> Response {
    let method = request.method();
    let is_read = method == Method::GET || method == Method::HEAD || method == Method::OPTIONS;
    let path = request.uri().path().to_string();
    let sensitive = is_sensitive_path(&path);

    // The dashboard *shell* is not data, and serving it behind the token is
    // what forced `protect_reads: false` on every node that wanted a UI: the
    // SPA fallback is registered below this layer, so its own assets 401 and it
    // can never bootstrap far enough to ask for a token. The cost was that
    // whatever the admin ACL admits could read the registration list (number,
    // contact address, expiry) and the live call list with no token at all.
    //
    // A `GET`/`HEAD` whose path is under neither `/admin` nor `/metrics` is
    // exactly the set that falls through to the SPA handler, so this exemption
    // cannot reach a data route — every one of those is `/metrics` or
    // `/admin/*`, `is_sensitive_path` included. The dashboard holds its token
    // in `sessionStorage`, attaches it to every fetch and already renders
    // "locked" rather than "failed" on a 401, so the shell loads, prompts, and
    // works with reads protected.
    let is_ui_shell = state.ui_enabled
        && (method == Method::GET || method == Method::HEAD)
        && !path.starts_with("/admin")
        && !path.starts_with("/metrics");

    // A sensitive route on a node with no token has nothing to authenticate
    // against. Serving it would publish call-ids and signalling to anyone who
    // can reach the port; 404-ing it would hide a real capability. Say why.
    if sensitive && method != Method::OPTIONS && state.auth_token.is_none() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "admin auth token required",
                "detail": "this endpoint exposes signalling and log content; set \
                           admin.auth.token in siphon.yaml to enable it",
            })),
        )
            .into_response();
    }

    let needs_auth = state.auth_token.is_some()
        && method != Method::OPTIONS
        && !is_ui_shell
        && (state.protect_reads || !is_read || sensitive);

    if needs_auth {
        let presented = request
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "));
        let authorized = match (presented, state.auth_token.as_deref()) {
            (Some(presented), Some(expected)) => {
                constant_time_eq(presented.as_bytes(), expected.as_bytes())
            }
            _ => false,
        };
        if !authorized {
            // Feed the same auto-ban signal the control listener raises on a
            // failed upgrade (src/control/listener.rs). The admin port is a
            // credential-guessing target like any other, and it had no such
            // signal at all. `ConnectInfo` is absent when the router is driven
            // directly (tests), which is not a reachable client.
            // Two shapes because the TLS listener cannot produce a bare
            // `SocketAddr` connect-info (orphan rule — see
            // `transport::tls_listener::TlsPeer`), and a failed token over TLS
            // is exactly as much of a guessing signal as one in the clear.
            let peer_ip = request
                .extensions()
                .get::<axum::extract::ConnectInfo<SocketAddr>>()
                .map(|peer| peer.0.ip())
                .or_else(|| {
                    request
                        .extensions()
                        .get::<axum::extract::ConnectInfo<crate::transport::tls_listener::TlsPeer>>(
                        )
                        .map(|peer| peer.0 .0.ip())
                });
            if let Some(peer_ip) = peer_ip {
                crate::security::record_handshake_failure(peer_ip, "admin");
            }
            return (
                StatusCode::UNAUTHORIZED,
                [(header::WWW_AUTHENTICATE, "Bearer")],
                Json(serde_json::json!({ "error": "unauthorized" })),
            )
                .into_response();
        }
    }

    next.run(request).await
}

/// Length-checked constant-time byte comparison, so a wrong token can't be
/// recovered by timing the response. (Length is allowed to leak — a bearer
/// token's length is not the secret.)
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut difference = 0u8;
    for (left, right) in a.iter().zip(b.iter()) {
        difference |= left ^ right;
    }
    difference == 0
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// `GET /metrics` — Prometheus text format scrape endpoint.
async fn metrics_handler(State(state): State<AdminState>) -> impl IntoResponse {
    refresh_live_gauges(&state).await;
    let body = crate::metrics::encode_metrics();
    (
        StatusCode::OK,
        [("content-type", "text/plain; version=0.0.4; charset=utf-8")],
        body,
    )
}

/// `POST /admin/calls/{call_id}/hangup` — tear down one live call.
///
/// Routes through the same funnel the control plane's `hangup` verb uses
/// (`crate::control::sip_adapter`), rather than composing a BYE here: that
/// funnel is what carries Rf/Ro stop records, the CDR and the media release,
/// and a hand-rolled BYE would answer the peer while silently skipping all
/// three. Which arm applies depends on how far the call got — an unanswered
/// call siphon placed is CANCELled (RFC 3261 §9.1), not answered with a final
/// response it has no business sending.
///
/// B2BUA only. A proxy has no call object to terminate: it forwarded the
/// dialog and holds no leg it could BYE, so a "drop call" button on a
/// proxy-mode node would be a lie.
async fn call_hangup_handler(Path(call_id): Path<String>) -> Response {
    let Some(store) = crate::b2bua::actor::global_call_store() else {
        return (
            StatusCode::NOT_IMPLEMENTED,
            Json(serde_json::json!({
                "error": "no B2BUA on this node",
                "detail": "call teardown is a B2BUA operation; a proxy holds no leg to terminate",
            })),
        )
            .into_response();
    };

    let Some(internal_id) = store.find_by_sip_call_id(&call_id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "no such call" })),
        )
            .into_response();
    };

    let (answered, originated) = store
        .get_call(&internal_id)
        .map(|call| {
            (
                matches!(call.state, crate::b2bua::actor::CallState::Answered),
                call.originated,
            )
        })
        .unwrap_or((false, false));

    // An answered call is BYEd, one siphon placed that has not answered is
    // CANCELled (RFC 3261 §9.1): the same call decides which, against its 2xx.
    let terminated = if answered || originated {
        crate::dispatcher::b2bua_terminate_call(&call_id, Some("admin"))
    } else {
        crate::dispatcher::b2bua_reject_call(&internal_id, 603, "Decline")
    };

    if terminated {
        info!(call_id = %call_id, answered, originated, "admin: call terminated");
        Json(serde_json::json!({ "call_id": call_id, "state": "terminated" })).into_response()
    } else {
        (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "error": "call is gone" })),
        )
            .into_response()
    }
}

/// `POST /admin/drain` / `DELETE /admin/drain` — enter or leave drain.
///
/// Drain is what an orchestrator already reads through `/admin/ready` (503
/// while draining), so flipping it here takes the node out of rotation with no
/// further wiring — and, unlike SIGTERM, it is reversible: an operator who
/// drained the wrong node can put it back without a restart.
async fn drain_handler(State(state): State<AdminState>, method: Method) -> Response {
    let Some(ref drain) = state.draining else {
        return (
            StatusCode::NOT_IMPLEMENTED,
            Json(serde_json::json!({ "error": "no drain signal wired on this node" })),
        )
            .into_response();
    };

    let draining = method != Method::DELETE;
    drain
        .is_draining
        .store(draining, std::sync::atomic::Ordering::SeqCst);
    drain.participants.set_draining(draining);
    let (transactions, calls) = drain.active_counts();
    if draining {
        info!(transactions, calls, "admin: node entering drain");
    } else {
        info!("admin: node leaving drain, ready for traffic again");
    }

    Json(serde_json::json!({
        "draining": draining,
        "active_transactions": transactions,
        "active_calls": calls,
    }))
    .into_response()
}

/// `GET /admin/capture/{call_id}` — the captured messages for one call.
async fn capture_handler(Path(call_id): Path<String>) -> Response {
    let store = crate::capture::capture();
    if !store.is_enabled() {
        return capture_disabled();
    }
    match store.get(&call_id) {
        Some(captured) => Json(captured).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": "nothing captured for that call",
                "detail": "the call may have been evicted, or it predates capture being enabled",
            })),
        )
            .into_response(),
    }
}

/// `GET /admin/search?q=` — find a call by anything an operator actually has.
///
/// Searches the capture ring (Call-ID and message content, so a dialled number
/// works) and the live call list. The question this exists for is "the call
/// from +31… at 14:02 failed", where the operator has a number and a time and
/// no Call-ID at all.
async fn search_handler(
    axum::extract::Query(params): axum::extract::Query<SearchParams>,
) -> Response {
    let needle = params.q.trim();
    if needle.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "q is required" })),
        )
            .into_response();
    }

    let store = crate::capture::capture();
    let captured = if store.is_enabled() {
        serde_json::Value::Array(store.search(needle, params.limit.unwrap_or(50)))
    } else {
        // `null`, not an empty array: "capture is off" and "capture is on and
        // found nothing" are different answers, and only one of them means the
        // call was not there.
        serde_json::Value::Null
    };

    let live = crate::b2bua::actor::global_call_store()
        .map(|store| {
            let needle = needle.to_lowercase();
            let matches: Vec<serde_json::Value> = calls_json(store)
                .as_array()
                .map(|calls| {
                    calls
                        .iter()
                        .filter(|call| call.to_string().to_lowercase().contains(&needle))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            serde_json::Value::Array(matches)
        })
        .unwrap_or(serde_json::Value::Null);

    Json(serde_json::json!({
        "query": needle,
        "captured": captured,
        "live_calls": live,
    }))
    .into_response()
}

#[derive(Debug, serde::Deserialize)]
struct SearchParams {
    q: String,
    limit: Option<usize>,
}

fn capture_disabled() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({
            "error": "message capture is not enabled",
            "detail": "set admin.capture.enabled (and admin.auth.token) in siphon.yaml",
        })),
    )
        .into_response()
}

/// `GET /admin/logs` — the retained log, newest last.
///
/// The non-streaming half of the tail: it answers "what already happened on
/// this node" without opening a stream, and it is what the log view renders
/// before its stream produces a first line. Holds WARN and above, plus the
/// levels down to `admin.log_tail.retain_level` when that is set;
/// `retained_level` in the answer says which, so an empty list reads as "no
/// warnings" rather than "nothing happened".
///
/// Takes the stream's `level` / `contains` / `call_id` filters, plus `limit`
/// (the newest N that match) and `before` (a `seq` cursor). When `truncated` is
/// true, pass the first record's `seq` as `before` for the page before it.
async fn logs_handler(
    axum::extract::Query(params): axum::extract::Query<LogReadParams>,
) -> Response {
    logs_response(crate::log_tail::log_tail(), &params)
}

fn logs_response(tail: &crate::log_tail::LogTail, params: &LogReadParams) -> Response {
    if !tail.is_enabled() {
        return log_tail_disabled();
    }
    let page = tail.retained(&crate::log_tail::RetainedQuery {
        filter: crate::log_tail::TailFilter::new(
            params.level.as_deref(),
            params.contains.as_deref(),
            params.call_id.as_deref(),
        ),
        before: params.before,
        limit: params.limit,
    });
    // `Arc<T>` only serializes under serde's `rc` feature, which is not enabled
    // (and should not be, for one endpoint) — borrow through instead.
    let records: Vec<&crate::log_tail::LogRecord> =
        page.records.iter().map(|record| record.as_ref()).collect();
    Json(serde_json::json!({
        "retained": tail.retained_count(),
        "retained_level": tail.retained_level(),
        "returned": records.len(),
        "truncated": page.truncated,
        "streams": tail.attached(),
        "records": records,
    }))
    .into_response()
}

/// Query parameters for `GET /admin/logs`, all optional.
#[derive(Debug, Default, serde::Deserialize)]
struct LogReadParams {
    /// Minimum severity: `error` / `warn` / `info` / `debug` / `trace`.
    level: Option<String>,
    /// Case-insensitive substring over message, target and field values.
    contains: Option<String>,
    /// Exact Call-ID.
    call_id: Option<String>,
    /// Newest N matching records.
    limit: Option<usize>,
    /// Only records with a `seq` below this.
    before: Option<u64>,
}

/// `GET /admin/logs/stream` — live tail as Server-Sent Events.
///
/// SSE rather than a WebSocket because a browser cannot set an `Authorization`
/// header on either `EventSource` or the `WebSocket` constructor: a WS tail
/// would have to carry the bearer token in the query string (logged, kept in
/// history, leaked by referrer) or smuggle it through a subprotocol. Read with
/// `fetch` + a stream reader instead, the token travels in the header like
/// every other admin call, and this endpoint needs no auth special-casing.
///
/// The body is a `futures_util` stream over the attached queue, so no new
/// dependency is pulled in for it.
async fn logs_stream_handler(
    axum::extract::Query(params): axum::extract::Query<LogStreamParams>,
) -> Response {
    let tail = crate::log_tail::log_tail();
    if !tail.is_enabled() {
        return log_tail_disabled();
    }

    let filter = crate::log_tail::TailFilter::new(
        params.level.as_deref(),
        params.contains.as_deref(),
        params.call_id.as_deref(),
    );

    let Some(stream) = tail.attach(filter) else {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({
                "error": "too many log tail streams",
                "detail": "raise admin.log_tail.max_streams or close another tail",
            })),
        )
            .into_response();
    };

    // The guard is what makes detach happen exactly once whether the client
    // closes cleanly, vanishes mid-write, or the task is dropped: axum drops
    // the body when the connection goes, and the queue must not outlive it.
    struct StreamGuard(Arc<crate::log_tail::TailStream>);
    impl Drop for StreamGuard {
        fn drop(&mut self) {
            crate::log_tail::log_tail().detach(&self.0);
        }
    }

    let guard = StreamGuard(Arc::clone(&stream));
    let body = futures_util::stream::unfold(guard, |guard| async move {
        let (records, dropped) = guard.0.recv_many().await;
        if records.is_empty() && dropped == 0 {
            return None; // closed
        }
        let mut chunk = String::new();
        // Report the gap before the lines that follow it, so the operator can
        // see where the view is incomplete rather than reading a continuous
        // stream that silently skipped a burst.
        if dropped > 0 {
            chunk.push_str("event: dropped\ndata: ");
            chunk.push_str(&dropped.to_string());
            chunk.push_str("\n\n");
        }
        for record in records {
            match serde_json::to_string(&*record) {
                Ok(json) => {
                    chunk.push_str("data: ");
                    chunk.push_str(&json);
                    chunk.push_str("\n\n");
                }
                Err(error) => {
                    tracing::debug!(%error, "log tail: failed to serialize a record");
                }
            }
        }
        Some((Ok::<_, std::convert::Infallible>(chunk), guard))
    });

    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/event-stream"),
            (header::CACHE_CONTROL, "no-cache"),
            // Long-lived responses through a reverse proxy get buffered into
            // uselessness without this; nginx honours it.
            (
                axum::http::HeaderName::from_static("x-accel-buffering"),
                "no",
            ),
        ],
        axum::body::Body::from_stream(body),
    )
        .into_response()
}

/// Query parameters for the log stream, all optional.
#[derive(Debug, serde::Deserialize)]
struct LogStreamParams {
    /// Minimum severity: `error` / `warn` / `info` / `debug` / `trace`.
    level: Option<String>,
    /// Case-insensitive substring over message, target and field values.
    contains: Option<String>,
    /// Exact Call-ID.
    call_id: Option<String>,
}

fn log_tail_disabled() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({
            "error": "log tail is not enabled",
            "detail": "set admin.log_tail.enabled (and admin.auth.token) in siphon.yaml",
        })),
    )
        .into_response()
}

/// `GET /admin/health` — liveness probe. 200 for as long as the process is
/// alive and the admin server is servicing requests. It does NOT flip during
/// drain (use `/admin/ready` for that): a liveness probe failing during a
/// graceful drain would make an orchestrator kill the pod mid-drain.
async fn health_handler(State(state): State<AdminState>) -> impl IntoResponse {
    let uptime = state.start_time.elapsed().as_secs();
    Json(HealthResponse {
        status: "ok".to_string(),
        uptime_seconds: uptime,
    })
}

/// `GET /admin/ready` — readiness probe. 200 normally; **503 while draining**
/// (SIGTERM received) so a load balancer / orchestrator removes this node from
/// rotation before it stops accepting new INVITEs, and **503 with the reason**
/// while a registered lifecycle participant is not ready. When no drain signal
/// is wired it always reports ready.
async fn ready_handler(State(state): State<AdminState>) -> impl IntoResponse {
    let drain = state.draining.as_ref();
    let draining = drain.is_some_and(|d| d.is_draining.load(std::sync::atomic::Ordering::SeqCst));
    if draining {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "status": "draining" })),
        );
    }
    match drain.and_then(|d| d.participants.not_ready_reason()) {
        Some(reason) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "status": "not_ready", "reason": reason })),
        ),
        None => (
            StatusCode::OK,
            Json(serde_json::json!({ "status": "ready" })),
        ),
    }
}

/// `GET /admin/stats` — aggregate counters.
async fn stats_handler(State(state): State<AdminState>) -> impl IntoResponse {
    let uptime = state.start_time.elapsed().as_secs();
    let registrations = state.registrar.aor_count();

    if let Some(metrics) = crate::metrics::try_metrics() {
        metrics.uptime_seconds.set(uptime as f64);
    }

    Json(StatsResponse {
        uptime_seconds: uptime,
        registrations_active: registrations,
    })
}

/// Gauges read at the moment they are asked for, by `/metrics` and
/// `/admin/metrics.json` alike, so the two never disagree.
///
/// `siphon_registrations_active` is the registrar's own count, not a running
/// sum: the paths that add and remove bindings (REGISTER, expiry, de-REGISTER,
/// a shared-store merge, force-unregister) each nudged it, and on a live node
/// their sum walked below zero. The store gauges are otherwise only published
/// by the 30 s dispatcher sweep, far too coarse for a dashboard polling every
/// 2 s; their inputs are O(1) `len()` reads.
async fn refresh_live_gauges(state: &AdminState) {
    crate::metrics::update_uptime();
    let Some(metrics) = crate::metrics::try_metrics() else {
        return;
    };
    state.registrar.publish_registration_count().await;
    crate::dispatcher::publish_store_gauges(
        metrics,
        state
            .draining
            .as_ref()
            .map(|drain| drain.transaction_count())
            .unwrap_or(0),
        crate::b2bua::actor::global_call_store()
            .map(|store| store.count())
            .unwrap_or(0),
        metrics.proxy_dialog_sessions.get().max(0) as usize,
    );
}

/// `GET /admin/metrics.json` — a curated JSON snapshot of the live gauges and
/// counters for the embedded dashboard. Deliberately not the Prometheus text
/// format: the browser polls this and diffs the cumulative counters over time
/// to derive rates, so no server-side time series is needed. Returns a minimal
/// shape (version/uptime/registrations) when metrics are not initialised.
async fn metrics_json_handler(State(state): State<AdminState>) -> impl IntoResponse {
    // Refresh jemalloc gauges so `memory.*` isn't stale between dispatcher ticks.
    crate::metrics::update_memory_stats();

    let uptime = state.start_time.elapsed().as_secs();
    let version = env!("CARGO_PKG_VERSION");

    refresh_live_gauges(&state).await;

    let Some(metrics) = crate::metrics::try_metrics() else {
        return Json(serde_json::json!({
            "version": version,
            "instance_id": state.instance_id,
            "uptime_seconds": uptime,
            "registrations_active": state.registrar.aor_count(),
            "metrics": "uninitialized",
        }));
    };
    // The figure the gauge reports, so the JSON and `/metrics` agree.
    let registrations = metrics.registrations_active.get().max(0) as usize;

    let connections = crate::metrics::gauge_vec_by_label(&metrics.connections_active, "transport");

    // Gateway-health rollup for the overview's "Connections & health" block. Only
    // present when a gateway block is configured (proxy-only nodes omit it, and the
    // dashboard hides the line accordingly).
    let gateways =
        crate::script::api::gateway_manager().map(|manager| gateways_summary_json(manager));

    // What the traffic on this node is costing right now. `None` on a node with
    // no B2BUA, since rating rides on the LCR route a B2BUA call carries — a
    // proxy has no carrier decision to price. Refreshing the gauge here as well
    // as on the sweep keeps a dashboard poll from reading a 30 s stale burn.
    let spend = crate::b2bua::actor::global_call_store().map(|store| {
        let rates = crate::b2bua::actor::spend_rate_by_currency(store);
        crate::metrics::publish_spend_rate(&rates);
        serde_json::json!({
            "per_minute": rates,
            "rated_calls": rates.len(),
            "cost_total": crate::metrics::counter_vec_rows(
                &metrics.call_cost_total,
                &["carrier", "currency"],
            ),
        })
    });

    Json(serde_json::json!({
        "version": version,
        "instance_id": state.instance_id,
        "uptime_seconds": uptime,
        "jemalloc_active": crate::metrics::jemalloc_is_active(),
        "registrations_active": registrations,
        "gateways": gateways,
        // Whether the provisioning sources are being read. A node whose
        // controller went down keeps serving the last set it read, correctly
        // and indefinitely, so nothing else on this page says the carriers or
        // trunks are hours stale. `last_success` is 0 until the first
        // successful read — the state of a node that booted against a dead
        // controller, which has none at all.
        "provisioning": {
            "gateway": {
                "last_success": metrics.gateway_source_last_success_timestamp_seconds.get(),
                "failures": metrics.gateway_source_failures_total.get(),
            },
            "registrant": {
                "last_success": metrics.registrant_source_last_success_timestamp_seconds.get(),
                "failures": metrics.registrant_source_failures_total.get(),
                "standdowns": metrics.registrant_source_standdowns_total.get(),
            },
        },
        "sip": {
            "dialogs_active": metrics.dialogs_active.get(),
            // The two halves of `dialogs_active`. Which side carries the load is
            // the question the roll-up cannot answer.
            "proxy_dialog_sessions": metrics.proxy_dialog_sessions.get(),
            "b2bua_calls_active": metrics.b2bua_calls_active.get(),
            "transactions_active": metrics.transactions_active.get(),
            "uac_pending": metrics.uac_pending_requests.get(),
            "subscribe_dialogs": metrics.subscribe_dialogs.get(),
            "cdr_sessions": metrics.cdr_sessions.get(),
            "pcap_spool_open_calls": metrics.pcap_spool_open_calls.get(),
            // Per sink: which one is losing records is the whole question when
            // several are configured, so the roll-up would not answer it.
            "cdr_dropped": crate::metrics::int_counter_vec_by_label(&metrics.cdr_dropped_total, "sink"),
            "connections": connections,
            "stream_connections": metrics.stream_connections_active.get(),
            "handshakes_in_flight": metrics.handshakes_in_flight.get(),
        },
        // Per-method / per-class request and response rates. The client turns
        // these into rates itself; the totals are what Prometheus scrapes.
        "traffic": {
            "requests_in": crate::metrics::int_counter_vec_by_label_where(
                &metrics.requests_total, "method", "direction", "in"),
            "requests_out": crate::metrics::int_counter_vec_by_label_where(
                &metrics.requests_total, "method", "direction", "out"),
            "responses_in": crate::metrics::int_counter_vec_by_label_where(
                &metrics.responses_total, "class", "direction", "in"),
            "responses_out": crate::metrics::int_counter_vec_by_label_where(
                &metrics.responses_total, "class", "direction", "out"),
        },
        "counters": {
            "requests_total": crate::metrics::sum_int_counter_vec(&metrics.requests_total),
            "responses_total": crate::metrics::sum_int_counter_vec(&metrics.responses_total),
            "auth_failures_total": metrics.auth_failures_total.get(),
            "credential_failures_total": metrics.credential_failures_total.get(),
            "scanner_blocked_total": metrics.scanner_blocked_total.get(),
            "rate_limited_total": metrics.rate_limited_total.get(),
            "malformed_messages_total": metrics.malformed_messages_total.get(),
            "non_sip_datagrams_dropped": crate::metrics::int_counter_vec_by_label(&metrics.non_sip_datagrams_dropped_total, "reason"),
            "outbound_unserved": crate::metrics::int_counter_vec_by_label(&metrics.outbound_unserved_total, "transport"),
            "script_errors_total": metrics.script_errors_total.get(),
            "registrar_refusals": crate::metrics::int_counter_vec_by_label(&metrics.registrar_refusals_total, "reason"),
            "pcap_spool_frames_total": metrics.pcap_spool_frames_total.get(),
            "pcap_spool_dropped_total": metrics.pcap_spool_dropped_total.get(),
            "pcap_spool_uncaptured_calls_total": metrics.pcap_spool_uncaptured_calls_total.get(),
            "pcap_spool_files_total": metrics.pcap_spool_files_total.get(),
            "pcap_spool_write_errors_total": metrics.pcap_spool_write_errors_total.get(),
            "pcap_spool_media": crate::metrics::int_counter_vec_by_label(&metrics.pcap_spool_media_total, "outcome"),
        },
        // The registrar's L2 write-through path. `dropped` is the one to watch:
        // any of it means a binding is live in memory and absent from the
        // backend, so it will not survive a restart. `queue_depth` and
        // `oldest_pending_seconds` show writes held for a slow or absent backend.
        "registrar_backend": {
            "queue_depth": metrics.registrar_backend_queue_depth.get(),
            "oldest_pending_seconds": metrics.registrar_backend_oldest_pending_seconds.get(),
            "coalesced": metrics.registrar_backend_coalesced_total.get(),
            "dropped": crate::metrics::int_counter_vec_by_label(&metrics.registrar_backend_dropped_total, "command"),
            "count_aors_queue_wait": crate::metrics::histogram_summary(&metrics.registrar_count_aors_queue_wait_seconds),
            "count_aors_duration": crate::metrics::histogram_summary(&metrics.registrar_count_aors_duration_seconds),
        },
        "memory": {
            "allocated": metrics.memory_allocated_bytes.get(),
            "resident": metrics.memory_resident_bytes.get(),
            "active": metrics.memory_active_bytes.get(),
            "retained": metrics.memory_retained_bytes.get(),
            "mapped": metrics.memory_mapped_bytes.get(),
            "metadata": metrics.memory_metadata_bytes.get(),
            "glibc_system": metrics.glibc_system_bytes.get(),
            "glibc_in_use": metrics.glibc_in_use_bytes.get(),
            "glibc_arenas": metrics.glibc_arena_count.get(),
            "python_allocated_blocks": metrics.python_allocated_blocks.get(),
        },
        "pyexec": {
            "pool_size": metrics.pyexec_pool_size.get(),
            "pool_max": metrics.pyexec_pool_max.get(),
            "inflight": metrics.pyexec_inflight.get(),
            "queue_depth": metrics.pyexec_queue_depth.get(),
            "jobs_completed": metrics.pyexec_jobs_completed_total.get(),
            "jobs_shed": metrics.pyexec_jobs_shed_total.get(),
            "queue_wait": crate::script::py_executor::queue_wait_seconds().map(crate::metrics::histogram_summary),
            // Not a pool figure, but read with them: a pinned asyncio driver
            // stops every coroutine on it while the pool itself looks healthy.
            "async_drivers_stalled": metrics.async_drivers_stalled.get(),
            // Async handlers awaiting: these hold a coroutine, not a worker.
            "async_coroutines_pending": metrics.async_coroutines_pending.get(),
            // Part of `inflight` that is never coming back.
            "jobs_abandoned": metrics.pyexec_jobs_abandoned_total.get(),
        },
        // Every optional subsystem below is `null` when it is not configured on
        // this node, so the dashboard can render "not configured" rather than a
        // row of zeros that reads as "configured and broken".
        "diameter": state.features.diameter.then(|| serde_json::json!({
            "peers_connected": metrics.diameter_peers_connected.get(),
            // Which peer, not just how many. A count of 1 across an HSS and an
            // OCS cannot say which of the two is the one that went away.
            "peers": crate::metrics::int_gauge_vec_by_label(&metrics.diameter_peer_up, "peer"),
            // Per-command totals and latency were already collected and never
            // shown; "1 peer connected" was the entire Diameter story on the
            // dashboard while this sat in the registry.
            "requests_by_command":
                crate::metrics::int_counter_vec_by_label(&metrics.diameter_requests_total, "command"),
            // Answers by Result-Code, summed across commands. `errors_by_kind`
            // below counts only transport failures, so a peer that answers every
            // request with 5012 reads as zero errors there; this is where that
            // shows up.
            "answers_by_result_code":
                crate::metrics::int_counter_vec_by_label(&metrics.diameter_answers_total, "result_code"),
            "errors_by_kind":
                crate::metrics::int_counter_vec_by_label(&metrics.diameter_request_errors_total, "error"),
            "latency_by_command":
                crate::metrics::histogram_vec_summary_by_label(&metrics.diameter_request_duration_seconds, "command"),
            "watchdog_failures": metrics.diameter_watchdog_failures_total.get(),
            // Overload control (RFC 7683) and retries to another peer.
            "overload_abated_by_node":
                crate::metrics::int_counter_vec_by_label(&metrics.diameter_overload_abated_total, "node"),
            "overload_reduction_percent":
                crate::metrics::int_gauge_vec_by_two_labels(&metrics.diameter_overload_reduction_percent, "role", "node"),
            "overload_olr_by_direction":
                crate::metrics::int_counter_vec_by_label(&metrics.diameter_overload_olr_total, "direction"),
            "retries_by_reason":
                crate::metrics::int_counter_vec_by_label(&metrics.diameter_retries_total, "reason"),
            // The server-side half. Everything above is what siphon *sends* and
            // what came back; a node in a DRA or HSS role carried none of the
            // traffic it *serves* in any metric at all.
            "inbound_requests_by_command":
                crate::metrics::int_counter_vec_by_label(&metrics.diameter_inbound_requests_total, "command"),
            "inbound_answers_by_result_code":
                crate::metrics::int_counter_vec_by_label(&metrics.diameter_inbound_answers_total, "result_code"),
            "inbound_latency_by_command":
                crate::metrics::histogram_vec_summary_merged_by_label(&metrics.diameter_inbound_duration_seconds, "command"),
        })),
        "rtpengine": state.features.media.then(|| serde_json::json!({
            "up": metrics.rtpengine_instances_up.get(),
            "total": metrics.rtpengine_instances_total.get(),
            // Per-instance health, so a partially-degraded set is visible rather
            // than reading as "3 / 4 up" with no way to tell which one is down.
            "instances": crate::metrics::int_gauge_vec_by_label(&metrics.rtpengine_instance_up, "address"),
        })),
        // Charging and interception session counts — all live gauges that the
        // dashboard never read.
        "sessions": {
            "rf": state.features.rf.then(|| metrics.rf_sessions.get()),
            "ro": state.features.ro.then(|| metrics.ro_sessions.get()),
            // A live session count says the OCS is answering; it cannot say what
            // it is answering. A denial is a call that never happened and a
            // credit teardown is one cut off mid-way, and neither moves any
            // other counter siphon keeps.
            "ro_denials": state.features.ro
                .then(|| crate::metrics::int_counter_vec_by_label(&metrics.ro_denials_total, "result_code")),
            "ro_credit_teardowns": state.features.ro
                .then(|| crate::metrics::int_counter_vec_by_label(&metrics.ro_credit_teardowns_total, "reason")),
            "li_remembered": state.features.lawful_intercept
                .then(|| metrics.li_remembered_sessions.get()),
        },
        // The external control plane (ARI/ESL-class). Keyed by app, and entirely
        // absent from the dashboard until now even while apps were connected.
        "control": state.features.control.then(|| serde_json::json!({
            "connections": crate::metrics::int_gauge_vec_by_label(&metrics.control_connections, "app"),
            "controlled_calls":
                crate::metrics::int_gauge_vec_by_label(&metrics.control_controlled_calls, "app"),
            "commands_total":
                crate::metrics::int_counter_vec_by_label(&metrics.control_commands_total, "app"),
            "events_dropped_total":
                crate::metrics::int_counter_vec_by_label(&metrics.control_events_dropped_total, "app"),
            "auth_failures": metrics.control_auth_failures_total.get(),
        })),
        "sbi": state.features.sbi.then(|| serde_json::json!({
            "npcf_sessions_active": metrics.sbi_npcf_app_sessions_active.get(),
        })),
        // `null` when the tail is switched off, which is not the same statement
        // as "enabled with nobody watching" (that is a zero).
        "spend": spend,
        // `null` when capture is off — a zero would read as "on and empty".
        "capture": crate::capture::capture().is_enabled().then(|| serde_json::json!({
            "messages_total": metrics.capture_messages_total.get(),
            "bytes": metrics.capture_bytes.get(),
            "calls": metrics.capture_calls.get(),
            "dropped_total": metrics.capture_dropped_total.get(),
        })),
        "log_tail": crate::log_tail::log_tail().is_enabled().then(|| serde_json::json!({
            "streams": metrics.log_tail_streams.get(),
            "dropped_total": metrics.log_tail_dropped_total.get(),
            "retained_warnings": crate::log_tail::log_tail().recent_warnings().len(),
        })),
        // Gm access security (3GPP TS 33.203) — an IPsec sec-agree concern, and
        // unrelated to the service-based `sbi` block above. They were previously
        // rendered in one "5GC · SBI" card, which is two different reference
        // points and, on a 4G IMS P-CSCF, one that does not exist.
        "ipsec": state.features.ipsec.then(|| serde_json::json!({
            "sa_pairs": metrics.ipsec_sa_pairs.get(),
        })),
        "security": {
            // `null` when auto-ban is off: a zero would read as "watching, and
            // nothing banned". The rest of this block is live either way.
            "banned_ips": crate::security::auto_ban_enabled().is_some().then(|| metrics.banned_ips.get()),
            // The same rule for the sources `rate_limit` has banned: `null` when it is off.
            "rate_limit_banned_sources": crate::security::security_filter()
                .filter(|filter| filter.rate_limit_enabled()).map(|filter| filter.rate_limit_bans()),
            // TLS/WS handshakes that failed outright, and connections refused by
            // the per-source ceilings. Both were live and both were invisible.
            "handshake_failures": metrics.handshake_failures_total.get(),
            "connections_refused":
                crate::metrics::int_counter_vec_by_label(&metrics.connections_refused_total, "reason"),
            "auth_backend_errors": metrics.auth_backend_errors_total.get(),
            "requests_without_branch": metrics.requests_without_branch_total.get(),
            "udp_at_buffer_limit": metrics.udp_datagrams_at_buffer_limit_total.get(),
            "firewall_commands_dropped": metrics.firewall_commands_dropped_total.get(),
            "firewall_command_failures": metrics.firewall_command_failures_total.get(),
            "firewall_redeclared": metrics.firewall_redeclared_total.get(),
        },
    }))
}

/// `GET /admin/bans` — list the sources currently auto-banned by
/// `failed_auth_ban`, each with its remaining ban time in seconds.
///
/// 404 when the feature is not configured, the same answer `DELETE` gives.
/// An empty list is the healthy "watching, nothing banned"; it used to be the
/// answer for "not watching at all" too, and those have to render differently.
async fn bans_handler() -> Response {
    bans_response(crate::security::auto_ban_enabled().map(|store| store.as_ref()))
}

fn bans_response(store: Option<&crate::security::AutoBanStore>) -> Response {
    let Some(store) = store else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": "auto-ban not enabled",
                "detail": "set security.failed_auth_ban in siphon.yaml",
            })),
        )
            .into_response();
    };
    let entries: Vec<serde_json::Value> = store
        .banned_sources()
        .into_iter()
        .map(|(address, remaining)| {
            serde_json::json!({
                "ip": address.to_string(),
                "expires_remaining": remaining,
            })
        })
        .collect();
    Json(entries).into_response()
}

/// `DELETE /admin/bans/:ip` — lift an auto-ban early (operator clearing a false
/// positive). Removes the userspace ban and, when the kernel firewall is wired,
/// the matching nf_tables element too, so the in-kernel drop is lifted in
/// lockstep. 404 when the source is not banned or `failed_auth_ban` is off,
/// 400 when `:ip` is not a valid address.
async fn ban_delete_handler(Path(ip): Path<String>) -> impl IntoResponse {
    let address: IpAddr = match ip.parse() {
        Ok(address) => address,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "invalid IP address", "ip": ip })),
            );
        }
    };

    match crate::security::auto_ban_enabled() {
        Some(store) if store.unban(address) => (
            StatusCode::OK,
            Json(serde_json::json!({ "status": "unbanned", "ip": address.to_string() })),
        ),
        Some(_) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "not banned", "ip": address.to_string() })),
        ),
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "auto-ban not enabled", "ip": address.to_string() })),
        ),
    }
}

/// `GET /admin/gateways` — per-group gateway dispatcher status: every configured
/// group with its algorithm and each destination's health, weight, priority,
/// address, transport, and attributes. Reads the shared dispatcher the routing
/// datapath and `from_gateway` predicates already use (no new state, no probe).
/// Empty array when no `gateway` block is configured.
async fn gateways_handler() -> impl IntoResponse {
    match crate::script::api::gateway_manager() {
        Some(manager) => Json(gateways_json(manager)),
        None => Json(serde_json::Value::Array(Vec::new())),
    }
}

/// Serialize the gateway dispatcher state. Split from the handler so it can be
/// unit-tested against a locally-built manager without the process-global.
fn gateways_json(manager: &crate::gateway::DispatcherManager) -> serde_json::Value {
    let mut groups: Vec<serde_json::Value> = Vec::new();
    for name in manager.group_names() {
        let Some(group) = manager.get_group(&name) else {
            continue;
        };
        let destinations: Vec<serde_json::Value> = group
            .list_destinations()
            .iter()
            .map(|destination| {
                serde_json::json!({
                    "uri": destination.uri,
                    "address": destination
                        .address_str
                        .clone()
                        .unwrap_or_else(|| destination.address().to_string()),
                    "transport": destination.transport.to_string(),
                    "proxy": destination
                        .proxy
                        .as_ref()
                        .map(crate::config::OutboundProxy::to_uri),
                    "healthy": destination.is_healthy(),
                    // unknown / up / down / unprobed: `healthy` alone reads an
                    // unknown destination the same as a down one.
                    "state": destination.state().as_str(),
                    "checks_missed": destination.consecutive_failures(),
                    "weight": destination.weight,
                    "priority": destination.priority,
                    "attrs": destination.attrs,
                })
            })
            .collect();
        let up = destinations
            .iter()
            .filter(|value| {
                value
                    .get("healthy")
                    .and_then(|h| h.as_bool())
                    .unwrap_or(false)
            })
            .count();
        groups.push(serde_json::json!({
            "name": group.name,
            "algorithm": group.algorithm.as_str(),
            "up": up,
            "total": destinations.len(),
            // Consecutive probe failures that mark a destination down — lets the
            // dashboard render "n/threshold missed" against each destination.
            "failure_threshold": group.probe_config.failure_threshold,
            "inbound_limit": group.inbound_limit_json(),
            "destinations": destinations,
        }));
    }
    // Stable order for the dashboard (DashMap iteration order is arbitrary).
    groups.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    serde_json::Value::Array(groups)
}

/// One-line gateway-health rollup for the overview poll (`/admin/metrics.json`),
/// so the dashboard can flag "N groups with issues" without fetching the full
/// per-group `/admin/gateways` payload. A group "has issues" when any of its
/// destinations is unhealthy (`up < total`). Reads the same shared dispatcher as
/// `gateways_json` — no new state, no probe.
fn gateways_summary_json(manager: &crate::gateway::DispatcherManager) -> serde_json::Value {
    let mut groups_total = 0usize;
    let mut groups_with_issues = 0usize;
    let mut destinations_up = 0usize;
    let mut destinations_total = 0usize;
    for name in manager.group_names() {
        let Some(group) = manager.get_group(&name) else {
            continue;
        };
        let destinations = group.list_destinations();
        let up = destinations.iter().filter(|d| d.is_healthy()).count();
        groups_total += 1;
        destinations_up += up;
        destinations_total += destinations.len();
        if up < destinations.len() {
            groups_with_issues += 1;
        }
    }
    serde_json::json!({
        "groups_total": groups_total,
        "groups_with_issues": groups_with_issues,
        "destinations_up": destinations_up,
        "destinations_total": destinations_total,
    })
}

/// `POST /admin/gateways/{group}/{destination}/{action}` — mark a gateway
/// destination `up` or `down` by hand (drain a bad carrier, then restore it).
/// `destination` is the destination URI exactly as returned by
/// `GET /admin/gateways`. Mutating, so it sits behind the bearer gate.
async fn gateway_action_handler(
    Path((group, destination, action)): Path<(String, String, String)>,
) -> impl IntoResponse {
    let Some(manager) = crate::script::api::gateway_manager() else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "no gateway groups configured" })),
        );
    };
    let Some(dispatcher_group) = manager.get_group(&group) else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "unknown group", "group": group })),
        );
    };
    let changed = match action.as_str() {
        "down" => dispatcher_group.mark_down(&destination),
        "up" => dispatcher_group.mark_up(&destination),
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(
                    serde_json::json!({ "error": "action must be 'up' or 'down'", "action": action }),
                ),
            );
        }
    };
    if changed {
        (
            StatusCode::OK,
            Json(
                serde_json::json!({ "status": action, "group": group, "destination": destination }),
            ),
        )
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(
                serde_json::json!({ "error": "unknown destination", "group": group, "destination": destination }),
            ),
        )
    }
}

/// `GET /admin/calls` — active B2BUA calls: internal id, SIP Call-ID, state,
/// A-party (caller), B-party (dialed callee), and the count of real B-legs
/// (re-INVITE/UPDATE tracking pseudo-legs excluded). Reads the dispatcher-owned
/// call store (published at construction). Empty array on a proxy-only node (no
/// B2BUA calls) or before a dispatcher exists.
async fn calls_handler() -> impl IntoResponse {
    match crate::b2bua::actor::global_call_store() {
        Some(store) => Json(calls_json(store)),
        None => Json(serde_json::Value::Array(Vec::new())),
    }
}

// ---------------------------------------------------------------------------
// Embedded web dashboard (feature = "ui")
// ---------------------------------------------------------------------------

#[cfg(feature = "ui")]
mod embedded {
    use rust_embed::RustEmbed;

    /// Dashboard assets baked into the binary at compile time from the `ui/`
    /// directory (a single self-contained `index.html` today — no build step).
    #[derive(RustEmbed)]
    #[folder = "ui"]
    pub struct Assets;
}

/// Serve an embedded dashboard asset by path, falling back to `index.html` for
/// any unmatched path (single-page-app routing). Content-type is guessed from
/// the served file's name.
#[cfg(feature = "ui")]
async fn ui_handler(uri: axum::http::Uri) -> Response {
    let requested = uri.path().trim_start_matches('/');
    let requested = if requested.is_empty() {
        "index.html"
    } else {
        requested
    };

    let (name, asset) = match embedded::Assets::get(requested) {
        Some(asset) => (requested, asset),
        // Only a path that looks like a client route falls back to the shell. An
        // unmatched *asset* path must 404: serving index.html in place of a
        // missing `.js` hands the browser HTML with a JavaScript content type,
        // which fails as an opaque module parse error rather than a 404.
        None if !requested.contains('.') => match embedded::Assets::get("index.html") {
            Some(asset) => ("index.html", asset),
            None => return (StatusCode::NOT_FOUND, "not found").into_response(),
        },
        None => return (StatusCode::NOT_FOUND, "not found").into_response(),
    };

    let mime = mime_guess::from_path(name).first_or_octet_stream();
    (
        [
            (header::CONTENT_TYPE, mime.as_ref()),
            // The assets are baked into the binary and have no content hash in
            // their names, so a cached copy survives an upgrade: without this a
            // browser keeps serving the previous release's stylesheet and
            // modules against the new API, which looks like the new version
            // simply not working. They are a few KB served off localhost, so
            // revalidating every load costs nothing worth measuring.
            (header::CACHE_CONTROL, "no-cache, must-revalidate"),
        ],
        asset.data.into_owned(),
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// Response types
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct HealthResponse {
    status: String,
    uptime_seconds: u64,
}

#[derive(Serialize)]
struct StatsResponse {
    uptime_seconds: u64,
    registrations_active: usize,
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::util::ServiceExt;

    fn test_state() -> AdminState {
        AdminState {
            registrar: Arc::new(Registrar::new(crate::registrar::RegistrarConfig::default())),
            start_time: Instant::now(),
            draining: None,
            auth_token: None,
            protect_reads: false,
            instance_id: None,
            features: AdminFeatures::default(),
            script_engine: None,
            script_config: None,
            config_reloader: None,
            credential_cache: None,
            ui_enabled: false,
        }
    }

    fn authed_state(token: &str, protect_reads: bool) -> AdminState {
        AdminState {
            auth_token: Some(Arc::from(token)),
            protect_reads,
            ..test_state()
        }
    }

    fn test_app() -> Router {
        router(test_state(), None, false)
    }

    /// `GET path` against a router, with an optional bearer token.
    async fn get_status(app: Router, path: &str, token: Option<&str>) -> StatusCode {
        let mut request = Request::get(path);
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        app.oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap()
            .status()
    }

    #[tokio::test]
    async fn protect_reads_gates_the_data_but_not_the_dashboard_shell() {
        // The whole point of the split: `protect_reads: true` used to make the
        // dashboard unusable, so every node that wanted a UI ran with the
        // registration list and the call list readable to anyone the admin ACL
        // admitted, with no token at all.
        for path in ["/", "/app.js", "/assets/style.css"] {
            let app = router(authed_state("secret", true), None, true);
            assert_ne!(
                get_status(app, path, None).await,
                StatusCode::UNAUTHORIZED,
                "{path} is the shell, not data — it must not 401"
            );
        }
        for path in ["/admin/registrations", "/admin/metrics.json", "/metrics"] {
            let app = router(authed_state("secret", true), None, true);
            assert_eq!(
                get_status(app, path, None).await,
                StatusCode::UNAUTHORIZED,
                "{path} is data and must stay behind the token"
            );
        }
    }

    #[tokio::test]
    async fn the_token_still_opens_every_data_route() {
        for path in ["/admin/registrations", "/admin/metrics.json", "/metrics"] {
            let app = router(authed_state("secret", true), None, true);
            assert_eq!(
                get_status(app, path, Some("secret")).await,
                StatusCode::OK,
                "{path} with the token"
            );
        }
    }

    #[tokio::test]
    async fn the_shell_exemption_is_off_when_the_ui_is() {
        // A node with no dashboard has no shell to serve, so the exemption must
        // not become a hole on a path nothing answers.
        let app = router(authed_state("secret", true), None, false);
        assert_eq!(
            get_status(app, "/app.js", None).await,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn sensitive_routes_are_unaffected_by_the_shell_exemption() {
        // `/admin/logs` is under `/admin`, so it cannot reach the exemption —
        // and with no token configured it is refused outright, as before.
        let app = router(test_state(), None, true);
        assert_eq!(
            get_status(app, "/admin/logs", None).await,
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn admin_api_answers_over_tls() {
        // The binary installs the process-level provider at start-up
        // (`server::run`); a test binary has to do it itself, and rustls panics
        // rather than picking one.
        let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
        let directory = crate::transport::testutil::temp_dir("admin");
        let paths = crate::transport::testutil::write_test_chain(&directory);
        let tls = crate::config::TlsServerConfig {
            certificate: paths["server_cert"].to_string_lossy().into_owned(),
            private_key: paths["server_key"].to_string_lossy().into_owned(),
            certificates: Vec::new(),
            method: crate::config::TlsMethod::default(),
            verify_client: false,
            client_ca: None,
            client_subject: Vec::new(),
            client_certificate: None,
            client_private_key: None,
            verify_server: false,
            server_ca: None,
        };
        let acceptor =
            crate::transport::tls::build_hot_reload_acceptor(&tls).expect("hot reload acceptor");
        let listener = crate::transport::tls_listener::TlsListener::bind(
            "127.0.0.1:0".parse().unwrap(),
            acceptor,
            "admin API test",
        )
        .await
        .expect("bind");
        let addr = axum::serve::Listener::local_addr(&listener).expect("local addr");
        let app = router(test_state(), None, false);
        tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<crate::transport::tls_listener::TlsPeer>(
                ),
            )
            .await;
        });

        let client_config = crate::transport::testutil::tls_client_config(&paths["ca"], None);
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
        let stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let server_name = tokio_rustls::rustls::pki_types::ServerName::IpAddress(
            std::net::Ipv4Addr::new(127, 0, 0, 1).into(),
        );
        let mut stream = connector
            .connect(server_name, stream)
            .await
            .expect("TLS handshake");

        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        stream
            .write_all(
                b"GET /admin/health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            )
            .await
            .expect("write request");
        let mut response = Vec::new();
        stream
            .read_to_end(&mut response)
            .await
            .expect("read response");
        let response = String::from_utf8_lossy(&response);
        assert!(
            response.starts_with("HTTP/1.1 200"),
            "admin API did not answer over TLS: {response}"
        );
    }

    #[test]
    fn sensitive_paths_are_the_signalling_and_log_routes() {
        assert!(is_sensitive_path("/admin/logs"));
        assert!(is_sensitive_path("/admin/logs/stream"));
        assert!(is_sensitive_path("/admin/capture/abc%40host"));
        assert!(is_sensitive_path("/admin/search"));

        // Everything that was already open stays open — this classification
        // must not quietly gate the probes an orchestrator depends on.
        assert!(!is_sensitive_path("/admin/health"));
        assert!(!is_sensitive_path("/admin/ready"));
        assert!(!is_sensitive_path("/metrics"));
        assert!(!is_sensitive_path("/admin/metrics.json"));
        assert!(!is_sensitive_path("/admin/registrations"));
    }

    #[tokio::test]
    async fn sensitive_route_is_refused_when_no_token_is_configured() {
        crate::metrics::init().ok();
        let app = test_app();

        let response = app
            .oneshot(Request::get("/admin/logs").body(Body::empty()).unwrap())
            .await
            .unwrap();

        // 403, not 401: there is no credential that would work, so asking for
        // one would be a lie. And not 200 — that would publish the log stream
        // to anyone who can reach the port.
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn sensitive_route_needs_the_token_even_when_reads_are_open() {
        crate::metrics::init().ok();

        // protect_reads: false — every other GET is open on this node.
        let open = router(authed_state("s3cret", false), None, false);
        let response = open
            .oneshot(
                Request::get("/admin/registrations")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let app = router(authed_state("s3cret", false), None, false);
        let response = app
            .oneshot(Request::get("/admin/logs").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn sensitive_route_accepts_the_right_token() {
        crate::metrics::init().ok();
        let app = router(authed_state("s3cret", false), None, false);

        let response = app
            .oneshot(
                Request::get("/admin/logs")
                    .header(header::AUTHORIZATION, "Bearer s3cret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        // Authorized, and the tail is not enabled in a unit test — 404 with an
        // explanation is the correct answer, and proves the auth layer passed.
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn log_stream_is_gated_by_the_same_rule() {
        crate::metrics::init().ok();
        let app = router(authed_state("s3cret", false), None, false);

        let response = app
            .oneshot(
                Request::get("/admin/logs/stream?level=warn")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn health_endpoint() {
        crate::metrics::init().unwrap();
        let app = test_app();

        let response = app
            .oneshot(Request::get("/admin/health").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["status"], "ok");
        assert!(json["uptime_seconds"].as_u64().is_some());
    }

    #[tokio::test]
    async fn ready_when_not_draining() {
        // No drain signal wired -> always ready.
        let app = test_app();

        let response = app
            .oneshot(Request::get("/admin/ready").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["status"], "ready");
    }

    #[tokio::test]
    async fn ready_returns_503_while_draining() {
        let drain = Arc::new(DrainState::new());
        drain
            .is_draining
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let state = AdminState {
            registrar: Arc::new(Registrar::new(crate::registrar::RegistrarConfig::default())),
            start_time: Instant::now(),
            draining: Some(drain),
            auth_token: None,
            protect_reads: false,
            instance_id: None,
            features: AdminFeatures::default(),
            script_engine: None,
            script_config: None,
            config_reloader: None,
            credential_cache: None,
            ui_enabled: false,
        };
        let app = router(state, None, false);

        let response = app
            .oneshot(Request::get("/admin/ready").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["status"], "draining");
    }

    fn state_with_participants(
        participants: &[Arc<crate::lifecycle::test_support::FakeParticipant>],
    ) -> (AdminState, Arc<DrainState>) {
        let drain = Arc::new(DrainState::new());
        for participant in participants {
            drain.participants.register(participant.clone());
        }
        let mut state = test_state();
        state.draining = Some(Arc::clone(&drain));
        (state, drain)
    }

    async fn json_of(response: Response) -> serde_json::Value {
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    #[tokio::test]
    async fn ready_returns_503_with_the_first_participants_reason() {
        use crate::lifecycle::test_support::FakeParticipant;
        let (state, _drain) = state_with_participants(&[
            FakeParticipant::with_outstanding(0),
            FakeParticipant::refusing("no upstream peer up"),
            FakeParticipant::refusing("second reason"),
        ]);
        let response = router(state, None, false)
            .oneshot(Request::get("/admin/ready").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let json = json_of(response).await;
        assert_eq!(json["status"], "not_ready");
        assert_eq!(json["reason"], "no upstream peer up");
    }

    /// A cache as configured by default never holds readiness back: its Redis
    /// refusing shows in the gauge, and the probe keeps answering 200.
    #[cfg(feature = "redis-backend")]
    #[tokio::test]
    async fn ready_stays_200_while_a_cache_not_marked_required_cannot_reach_its_redis() {
        let (state, drain) = state_with_participants(&[]);
        let name = "admin_ready_unmarked";
        let caches = Arc::new(crate::cache::CacheManager::new(&[
            crate::config::NamedCacheConfig {
                name: name.to_string(),
                // Nothing listens on port 1: every connect is refused.
                target: ("redis://127.0.0.1:1".to_string()).into(),
                local_ttl_secs: None,
                local_max_entries: None,
                required_for_readiness: false,
            },
        ]));
        caches.watch_backends(&drain.participants);
        // Up to the first failed probe, and for a while after it: the fetch
        // is refused at once only after the backend was found down.
        let mut found_down = false;
        for _ in 0..200 {
            let response = router(state.clone(), None, false)
                .oneshot(Request::get("/admin/ready").body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(json_of(response).await["status"], "ready");
            if found_down {
                break;
            }
            let before = crate::metrics::cache::errors(name, "get");
            assert!(caches.fetch(name, "key").await.is_none());
            found_down = crate::metrics::cache::errors(name, "get") > before
                && !crate::metrics::cache::backend_up(name);
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(found_down, "the unreachable backend was never noticed");
        assert!(!crate::metrics::cache::backend_up(name));
    }

    /// A cache marked required whose Redis refuses takes the node out of
    /// rotation through the probe an orchestrator reads.
    #[cfg(feature = "redis-backend")]
    #[tokio::test]
    async fn ready_returns_503_while_a_required_cache_cannot_reach_its_redis() {
        let (state, drain) = state_with_participants(&[]);
        let caches = Arc::new(crate::cache::CacheManager::new(&[
            crate::config::NamedCacheConfig {
                name: "admin_ready_flows".to_string(),
                // Nothing listens on port 1: every connect is refused.
                target: ("redis://127.0.0.1:1".to_string()).into(),
                local_ttl_secs: None,
                local_max_entries: None,
                required_for_readiness: true,
            },
        ]));
        caches.watch_backends(&drain.participants);
        let mut last = serde_json::Value::Null;
        for _ in 0..200 {
            let response = router(state.clone(), None, false)
                .oneshot(Request::get("/admin/ready").body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            last = json_of(response).await;
            if last["reason"] == "cache 'admin_ready_flows': Redis backend unreachable" {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert_eq!(last["status"], "not_ready");
        assert_eq!(
            last["reason"],
            "cache 'admin_ready_flows': Redis backend unreachable"
        );
    }

    #[tokio::test]
    async fn ready_is_200_when_every_participant_is_ready() {
        use crate::lifecycle::test_support::FakeParticipant;
        let (state, _drain) = state_with_participants(&[FakeParticipant::with_outstanding(0)]);
        let response = router(state, None, false)
            .oneshot(Request::get("/admin/ready").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn ready_reports_draining_ahead_of_a_participants_reason() {
        use crate::lifecycle::test_support::FakeParticipant;
        let (state, drain) = state_with_participants(&[FakeParticipant::refusing("x")]);
        drain
            .is_draining
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let response = router(state, None, false)
            .oneshot(Request::get("/admin/ready").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(json_of(response).await["status"], "draining");
    }

    #[tokio::test]
    async fn drain_post_and_delete_reach_every_participant() {
        use crate::lifecycle::test_support::FakeParticipant;
        use std::sync::atomic::Ordering;
        let first = FakeParticipant::with_outstanding(0);
        let second = FakeParticipant::with_outstanding(0);
        let (state, _drain) = state_with_participants(&[first.clone(), second.clone()]);
        let app = router(state, None, false);

        let response = app
            .clone()
            .oneshot(Request::post("/admin/drain").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(first.draining.load(Ordering::SeqCst));
        assert!(second.draining.load(Ordering::SeqCst));

        let response = app
            .oneshot(Request::delete("/admin/drain").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(!first.draining.load(Ordering::SeqCst));
        assert!(!second.draining.load(Ordering::SeqCst));
        assert_eq!(first.draining_calls.load(Ordering::SeqCst), 2);
        assert_eq!(second.draining_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn metrics_endpoint() {
        crate::metrics::init().unwrap();
        let app = test_app();

        let response = app
            .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = String::from_utf8(body.to_vec()).unwrap();
        assert!(text.contains("siphon_"));
    }

    /// The Prometheus scrape reports the registrations the registrar holds,
    /// as `/admin/metrics.json` does, not a running sum of increments and
    /// decrements: removal paths that each subtract (expiry, de-REGISTER, a
    /// shared-store merge, force-unregister) walked that sum below zero on a
    /// live S-CSCF.
    #[tokio::test]
    async fn metrics_scrape_reports_the_registrations_held() {
        let _guard = crate::metrics::REGISTRATIONS_GAUGE_TEST_LOCK.lock().await;
        crate::metrics::init().unwrap();
        let app = test_app();
        crate::metrics::try_metrics()
            .expect("metrics")
            .registrations_active
            .set(-38);

        let response = app
            .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = String::from_utf8(body.to_vec()).unwrap();
        let line = text
            .lines()
            .find(|line| line.starts_with("siphon_registrations_active "))
            .expect("the gauge");
        assert_eq!(line, "siphon_registrations_active 0", "{line}");
    }

    #[tokio::test]
    async fn stats_endpoint() {
        crate::metrics::init().unwrap();
        let app = test_app();

        let response = app
            .oneshot(Request::get("/admin/stats").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(json["uptime_seconds"].as_u64().is_some());
        assert_eq!(json["registrations_active"], 0);
    }

    #[tokio::test]
    async fn registrations_empty() {
        crate::metrics::init().unwrap();
        let app = test_app();

        let response = app
            .oneshot(
                Request::get("/admin/registrations")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(json.as_array().unwrap().is_empty());
    }

    /// Save one binding of `aor` at `contact`, registered by the digest
    /// credential `username` (realm `example.com`) mapped to identity `alice`.
    pub(super) fn save_with_credential(
        registrar: &Registrar,
        aor: &str,
        contact: &str,
        username: Option<&str>,
    ) {
        registrar
            .apply_register(
                aor,
                vec![crate::registrar::update::ContactUpdate {
                    uri: crate::sip::parser::parse_uri_standalone(contact).unwrap(),
                    expires_secs: 3600,
                    q: 1.0,
                    call_id: format!("reg-{contact}"),
                    cseq: 1,
                    source_addr: Some("192.0.2.10:5060".parse().unwrap()),
                    source_transport: Some(crate::transport::Transport::Udp),
                    sip_instance: None,
                    reg_id: None,
                    path: Vec::new(),
                    flow: crate::registrar::FlowCapture::default(),
                    params: Vec::new(),
                    auth_user: username.map(|_| "alice".to_string()),
                    auth_credential: username
                        .map(|username| (username.to_string(), Some("example.com".to_string()))),
                }],
                false,
            )
            .unwrap();
    }

    /// Each binding reports the identity and the credential it registered
    /// with, in the list and in the AoR detail; null when there was none.
    #[tokio::test]
    async fn registrations_report_the_credential_of_each_binding() {
        crate::metrics::init().unwrap();
        let state = test_state();
        save_with_credential(
            &state.registrar,
            "sip:alice@example.com",
            "sip:alice@192.0.2.10:5060",
            Some("alice-desk"),
        );
        save_with_credential(
            &state.registrar,
            "sip:bob@example.com",
            "sip:bob@192.0.2.11:5060",
            None,
        );
        let app = router(state, None, false);

        let list = json_of(
            app.clone()
                .oneshot(
                    Request::get("/admin/registrations")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        let alice = list
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["aor"] == "sip:alice@example.com")
            .expect("alice listed");
        assert_eq!(alice["auth_user"], "alice");
        assert_eq!(alice["auth_username"], "alice-desk");
        assert_eq!(alice["auth_realm"], "example.com");
        let bob = list
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["aor"] == "sip:bob@example.com")
            .expect("bob listed");
        assert!(bob["auth_username"].is_null());
        assert!(bob["auth_realm"].is_null());

        let detail = json_of(
            app.oneshot(
                Request::get("/admin/registrations/sip:alice@example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(detail["contacts"][0]["auth_username"], "alice-desk");
    }

    async fn delete(app: Router, path: &str) -> (StatusCode, serde_json::Value) {
        let response = app
            .oneshot(Request::delete(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    fn deregistered_aors(
        events: &mut tokio::sync::broadcast::Receiver<crate::registrar::RegistrationEvent>,
    ) -> Vec<String> {
        let mut aors = Vec::new();
        while let Ok(event) = events.try_recv() {
            if let crate::registrar::RegistrationEvent::Deregistered { aor, .. } = event {
                aors.push(aor);
            }
        }
        aors
    }

    /// Revoking one credential takes its binding off, under whatever AoR it
    /// registered, announces the change, and leaves the AoR's other devices.
    #[tokio::test]
    async fn delete_by_credential_removes_only_that_credentials_bindings() {
        crate::metrics::init().unwrap();
        let state = test_state();
        let registrar = Arc::clone(&state.registrar);
        save_with_credential(
            &registrar,
            "sip:alice@example.com",
            "sip:alice@192.0.2.10:5060",
            Some("alice-desk"),
        );
        save_with_credential(
            &registrar,
            "sip:alice@example.com",
            "sip:alice@192.0.2.11:5060",
            Some("alice-app"),
        );
        let mut events = registrar.subscribe_events();
        let app = router(state, None, false);

        let (status, body) = delete(
            app.clone(),
            "/admin/registrations?auth_username=alice-desk&realm=example.com",
        )
        .await;

        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["status"], "removed");
        assert_eq!(body["auth_username"], "alice-desk");
        assert_eq!(
            body["removed"],
            serde_json::json!([{"aor": "sip:alice@example.com", "uri": "sip:alice@192.0.2.10:5060"}])
        );
        let left: Vec<String> = registrar
            .lookup("sip:alice@example.com")
            .iter()
            .filter_map(|contact| contact.auth_username().map(str::to_string))
            .collect();
        assert_eq!(left, vec!["alice-app".to_string()]);
        assert_eq!(
            deregistered_aors(&mut events),
            vec!["sip:alice@example.com".to_string()]
        );

        // Nothing left registered with it: a 404 naming it, and no event.
        let (status, body) = delete(app, "/admin/registrations?auth_username=alice-desk").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body["auth_username"], "alice-desk");
        assert!(deregistered_aors(&mut events).is_empty());
    }

    /// A malformed removal is refused before anything is touched, and the
    /// answer names the parameter at fault.
    #[tokio::test]
    async fn delete_by_credential_refuses_a_bad_query_naming_the_parameter() {
        crate::metrics::init().unwrap();
        let state = test_state();
        let registrar = Arc::clone(&state.registrar);
        save_with_credential(
            &registrar,
            "sip:alice@example.com",
            "sip:alice@192.0.2.10:5060",
            Some("alice-desk"),
        );
        let app = router(state, None, false);

        for (path, parameter) in [
            ("/admin/registrations", "auth_username"),
            ("/admin/registrations?realm=example.com", "auth_username"),
            ("/admin/registrations?auth_username=", "auth_username"),
            (
                "/admin/registrations?auth_username=alice-desk&realm=",
                "realm",
            ),
            (
                "/admin/registrations?auth_username=alice-desk&user=alice",
                "user",
            ),
            (
                "/admin/registrations/sip:alice@example.com?contacts=x",
                "contacts",
            ),
        ] {
            let (status, body) = delete(app.clone(), path).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{path}");
            assert_eq!(body["parameter"], parameter, "{path}");
        }
        assert_eq!(registrar.lookup("sip:alice@example.com").len(), 1);
    }

    /// `?contact=` removes the one binding at that Contact and announces it;
    /// an unknown Contact is a 404 that changes nothing.
    #[tokio::test]
    async fn delete_one_contact_of_an_aor() {
        crate::metrics::init().unwrap();
        let state = test_state();
        let registrar = Arc::clone(&state.registrar);
        save_with_credential(
            &registrar,
            "sip:alice@example.com",
            "sip:alice@192.0.2.10:5060",
            Some("alice-desk"),
        );
        save_with_credential(
            &registrar,
            "sip:alice@example.com",
            "sip:alice@192.0.2.11:5060",
            Some("alice-app"),
        );
        let mut events = registrar.subscribe_events();
        let app = router(state, None, false);

        let (status, _) = delete(
            app.clone(),
            "/admin/registrations/sip:alice@example.com?contact=sip:alice@192.0.2.12:5060",
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(registrar.lookup("sip:alice@example.com").len(), 2);

        let (status, body) = delete(
            app,
            "/admin/registrations/sip:alice@example.com?contact=%3Csip:alice@192.0.2.10:5060%3E",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let left: Vec<String> = registrar
            .lookup("sip:alice@example.com")
            .iter()
            .map(|contact| contact.uri.to_string())
            .collect();
        assert_eq!(left, vec!["sip:alice@192.0.2.11:5060".to_string()]);
        assert_eq!(
            deregistered_aors(&mut events),
            vec!["sip:alice@example.com".to_string()]
        );
    }

    /// The collection-wide removal is a mutating route: behind the bearer gate.
    #[tokio::test]
    async fn delete_by_credential_needs_the_bearer() {
        crate::metrics::init().unwrap();
        let app = router(authed_state("s3cret", false), None, false);
        let (status, _) = delete(app, "/admin/registrations?auth_username=alice-desk").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn registration_not_found() {
        crate::metrics::init().unwrap();
        let app = test_app();

        let response = app
            .oneshot(
                Request::get("/admin/registrations/sip:nobody@example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn delete_nonexistent_registration() {
        crate::metrics::init().unwrap();
        let app = test_app();

        let response = app
            .oneshot(
                Request::delete("/admin/registrations/sip:nobody@example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    async fn response_json(response: Response) -> (StatusCode, serde_json::Value) {
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, serde_json::from_slice(&body).unwrap())
    }

    #[tokio::test]
    async fn bans_list_is_404_when_auto_ban_is_not_configured() {
        let (status, json) = response_json(bans_response(None)).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(json["error"], "auto-ban not enabled");
    }

    #[tokio::test]
    async fn bans_list_is_an_empty_array_when_configured_and_nothing_is_banned() {
        let store = crate::security::AutoBanStore::new(5, 600, 60, &[], 1, 0, 180);
        let (status, json) = response_json(bans_response(Some(&store))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json, serde_json::json!([]));
    }

    // The auto-ban store is a process-global `OnceLock` that another test in the
    // lib binary installs, so the routed checks below assert the rule relative to
    // whatever is installed: 404 and `null` together, or 200 and a number.
    #[tokio::test]
    async fn bans_route_and_metrics_json_agree_on_whether_auto_ban_is_configured() {
        crate::metrics::init().ok();
        let configured = crate::security::auto_ban_enabled().is_some();

        let response = test_app()
            .oneshot(Request::get("/admin/bans").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let (status, json) = response_json(response).await;
        if configured {
            assert_eq!(status, StatusCode::OK);
            assert!(json.is_array());
        } else {
            assert_eq!(status, StatusCode::NOT_FOUND);
        }

        let response = test_app()
            .oneshot(
                Request::get("/admin/metrics.json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let (_, snapshot) = response_json(response).await;
        let banned = &snapshot["security"]["banned_ips"];
        assert_eq!(banned.is_null(), !configured, "banned_ips: {banned}");
        // The rest of the block stays live either way.
        assert!(snapshot["security"]["handshake_failures"].is_number());
    }

    fn tail_retaining_info() -> crate::log_tail::LogTail {
        let tail = crate::log_tail::LogTail::with_settings(crate::log_tail::LogTailSettings {
            retain_level: Some("INFO"),
            ..crate::log_tail::LogTailSettings::default()
        });
        tail.publish_for_test("INFO", "call one answered", Some("call-1"));
        tail.publish_for_test("INFO", "call two answered", Some("call-2"));
        tail.publish_for_test("WARN", "call two media timeout", Some("call-2"));
        tail.publish_for_test("INFO", "call two ended", Some("call-2"));
        tail
    }

    fn messages(json: &serde_json::Value) -> Vec<String> {
        json["records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|record| record["message"].as_str().unwrap().to_string())
            .collect()
    }

    #[tokio::test]
    async fn logs_default_read_states_what_the_ring_holds() {
        let tail = crate::log_tail::LogTail::with_settings(Default::default());
        tail.publish_for_test("INFO", "not retained", None);
        let (status, json) = response_json(logs_response(&tail, &LogReadParams::default())).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["retained_level"], "WARN");
        assert_eq!(json["retained"], 0);
        assert_eq!(json["records"], serde_json::json!([]));
    }

    #[tokio::test]
    async fn logs_read_after_the_fact_by_call_id() {
        let tail = tail_retaining_info();
        let params = LogReadParams {
            call_id: Some("call-2".to_string()),
            ..LogReadParams::default()
        };
        let (_, json) = response_json(logs_response(&tail, &params)).await;
        assert_eq!(json["retained_level"], "INFO");
        assert_eq!(json["retained"], 4);
        assert_eq!(
            messages(&json),
            [
                "call two answered",
                "call two media timeout",
                "call two ended"
            ]
        );
    }

    #[tokio::test]
    async fn logs_level_and_contains_filters_apply() {
        let tail = tail_retaining_info();
        let warn_only = LogReadParams {
            level: Some("warn".to_string()),
            ..LogReadParams::default()
        };
        let (_, json) = response_json(logs_response(&tail, &warn_only)).await;
        assert_eq!(messages(&json), ["call two media timeout"]);

        let text = LogReadParams {
            contains: Some("ANSWERED".to_string()),
            ..LogReadParams::default()
        };
        let (_, json) = response_json(logs_response(&tail, &text)).await;
        assert_eq!(messages(&json), ["call one answered", "call two answered"]);
    }

    #[tokio::test]
    async fn logs_page_backwards_with_limit_and_before() {
        let tail = tail_retaining_info();
        let first = LogReadParams {
            limit: Some(3),
            ..LogReadParams::default()
        };
        let (_, json) = response_json(logs_response(&tail, &first)).await;
        assert_eq!(json["returned"], 3);
        assert_eq!(json["truncated"], true);
        let cursor = json["records"][0]["seq"].as_u64().unwrap();

        let second = LogReadParams {
            limit: Some(3),
            before: Some(cursor),
            ..LogReadParams::default()
        };
        let (_, json) = response_json(logs_response(&tail, &second)).await;
        assert_eq!(messages(&json), ["call one answered"]);
        assert_eq!(json["truncated"], false);
    }

    #[tokio::test]
    async fn logs_route_rejects_a_non_numeric_limit() {
        crate::metrics::init().ok();
        let app = router(authed_state("s3cret", false), None, false);
        let response = app
            .oneshot(
                Request::get("/admin/logs?limit=lots")
                    .header(header::AUTHORIZATION, "Bearer s3cret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn ban_delete_invalid_ip_returns_400() {
        let app = test_app();

        let response = app
            .oneshot(
                Request::delete("/admin/bans/not-an-ip")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"], "invalid IP address");
    }

    #[tokio::test]
    async fn cors_echoes_configured_origin_on_metrics() {
        crate::metrics::init().unwrap();
        let cors = CorsConfig {
            allowed_origins: vec!["http://localhost:5173".to_owned()],
        };
        let app = router(test_state(), Some(&cors), false);

        // A simple cross-origin GET must come back with the allow-origin echo,
        // or the browser hides the body from the dashboard.
        let response = app
            .oneshot(
                Request::get("/metrics")
                    .header("origin", "http://localhost:5173")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get("access-control-allow-origin")
                .and_then(|value| value.to_str().ok()),
            Some("http://localhost:5173"),
        );
    }

    #[tokio::test]
    async fn cors_preflight_is_answered_for_admin_delete() {
        let cors = CorsConfig {
            allowed_origins: vec!["http://localhost:5173".to_owned()],
        };
        let app = router(test_state(), Some(&cors), false);

        // The admin DELETE routes are non-simple requests, so the browser sends
        // an OPTIONS preflight first; the layer must answer it 2xx with the echo.
        let response = app
            .oneshot(
                Request::builder()
                    .method("OPTIONS")
                    .uri("/admin/registrations/sip:alice@example.com")
                    .header("origin", "http://localhost:5173")
                    .header("access-control-request-method", "DELETE")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert!(response.status().is_success());
        assert_eq!(
            response
                .headers()
                .get("access-control-allow-origin")
                .and_then(|value| value.to_str().ok()),
            Some("http://localhost:5173"),
        );
    }

    #[tokio::test]
    async fn no_cors_config_emits_no_header() {
        crate::metrics::init().unwrap();
        // Default (no cors block) stays byte-for-byte as before — no CORS header.
        let app = router(test_state(), None, false);

        let response = app
            .oneshot(
                Request::get("/metrics")
                    .header("origin", "http://localhost:5173")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert!(response
            .headers()
            .get("access-control-allow-origin")
            .is_none());
    }

    #[tokio::test]
    async fn metrics_json_endpoint_shape() {
        crate::metrics::init().unwrap();
        let app = test_app();

        let response = app
            .oneshot(
                Request::get("/admin/metrics.json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["version"], env!("CARGO_PKG_VERSION"));
        assert!(json["uptime_seconds"].as_u64().is_some());
        // Metrics are initialised in this test, so the rich shape is present.
        assert!(json["sip"]["dialogs_active"].as_i64().is_some());
        assert!(json["counters"]["requests_total"].as_u64().is_some());
        assert!(json["memory"]["allocated"].as_i64().is_some());
        // The two halves of the dialog roll-up, and the per-method traffic
        // breakdown, must both be present.
        assert!(json["sip"]["proxy_dialog_sessions"].as_i64().is_some());
        assert!(json["sip"]["b2bua_calls_active"].as_i64().is_some());
        assert!(json["traffic"]["requests_in"]["INVITE"].as_u64().is_some());
        assert!(json["traffic"]["responses_out"]["2xx"].as_u64().is_some());
    }

    #[tokio::test]
    async fn unconfigured_subsystems_report_null_not_zero() {
        // The whole point of the feature flags: an operator must be able to tell
        // "this node has no Diameter" from "Diameter is configured and every
        // peer is down". Rendering both as 0 is what let a card of permanent
        // zeros sit on the dashboard unnoticed.
        crate::metrics::init().unwrap();
        let app = test_app(); // built with AdminFeatures::default() — nothing configured

        let response = app
            .oneshot(
                Request::get("/admin/metrics.json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

        for subsystem in ["diameter", "rtpengine", "control", "sbi", "ipsec"] {
            assert!(
                json[subsystem].is_null(),
                "{subsystem} is not configured, so it must be null rather than a \
                 zeroed object: {:?}",
                json[subsystem]
            );
        }
        for session in ["rf", "ro", "li_remembered"] {
            assert!(
                json["sessions"][session].is_null(),
                "sessions.{session} must be null when its subsystem is unconfigured"
            );
        }

        // Core SIP state is never optional, so it stays a real number.
        assert!(json["sip"]["transactions_active"].as_i64().is_some());
    }

    /// Fetch `/admin/metrics.json` for a node with exactly `features` configured.
    async fn snapshot_with(features: AdminFeatures) -> serde_json::Value {
        let app = router(
            AdminState {
                features,
                ..test_state()
            },
            None,
            false,
        );
        let response = app
            .oneshot(
                Request::get("/admin/metrics.json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    #[tokio::test]
    async fn ro_reports_configured_without_rf() {
        // Offline (Rf) and online (Ro) charging are independent reference
        // points, and a node commonly runs one without the other. Ro was gated
        // on the *Rf* flag, so every `ro:`-without-`rf:` node reported online
        // charging as unconfigured while its own CCR counter climbed on the
        // card beside it — the dashboard actively denying what the same
        // snapshot showed.
        crate::metrics::init().unwrap();
        let json = snapshot_with(AdminFeatures {
            ro: true,
            ..AdminFeatures::default()
        })
        .await;

        assert!(
            json["sessions"]["ro"].as_i64().is_some(),
            "ro: is configured, so sessions.ro must be a number: {:?}",
            json["sessions"]["ro"]
        );
        assert!(
            json["sessions"]["rf"].is_null(),
            "rf: is NOT configured, so sessions.rf must stay null"
        );
        // The two Ro breakdowns ride the same flag.
        assert!(json["sessions"]["ro_denials"].is_object());
        assert!(json["sessions"]["ro_credit_teardowns"].is_object());
    }

    #[tokio::test]
    async fn rf_reports_configured_without_ro() {
        // The mirror image, so the fix cannot be a swap of one wrong flag for
        // another.
        crate::metrics::init().unwrap();
        let json = snapshot_with(AdminFeatures {
            rf: true,
            ..AdminFeatures::default()
        })
        .await;

        assert!(json["sessions"]["rf"].as_i64().is_some());
        assert!(json["sessions"]["ro"].is_null());
        assert!(json["sessions"]["ro_denials"].is_null());
    }

    #[tokio::test]
    async fn each_subsystem_is_gated_on_its_own_flag() {
        // The generalisation of the two tests above, and the one that would
        // have caught the Ro/Rf mix-up on the day it was written: enabling one
        // subsystem must surface that subsystem and *only* that subsystem.
        // Asserting the negative half is the whole point — a gate wired to a
        // neighbouring flag passes every test that only checks its own key.
        crate::metrics::init().unwrap();

        /// A subsystem's flag setter, paired with the snapshot pointers that
        /// flag alone must populate.
        type GateCase = (fn(&mut AdminFeatures), &'static [&'static str]);

        let cases: &[GateCase] = &[
            (|f| f.diameter = true, &["/diameter"]),
            (|f| f.media = true, &["/rtpengine"]),
            (|f| f.control = true, &["/control"]),
            (|f| f.sbi = true, &["/sbi"]),
            (|f| f.ipsec = true, &["/ipsec"]),
            (|f| f.rf = true, &["/sessions/rf"]),
            (
                |f| f.ro = true,
                &[
                    "/sessions/ro",
                    "/sessions/ro_denials",
                    "/sessions/ro_credit_teardowns",
                ],
            ),
            (|f| f.lawful_intercept = true, &["/sessions/li_remembered"]),
        ];

        // Every pointer any case owns; each case must leave the rest null.
        let all: Vec<&str> = cases.iter().flat_map(|(_, keys)| *keys).copied().collect();

        for (enable, owned) in cases {
            let mut features = AdminFeatures::default();
            enable(&mut features);
            let json = snapshot_with(features).await;

            for pointer in &all {
                let value = json.pointer(pointer).unwrap_or(&serde_json::Value::Null);
                if owned.contains(pointer) {
                    assert!(
                        !value.is_null(),
                        "{pointer} belongs to the one subsystem enabled here, so it \
                         must be populated, not null"
                    );
                } else {
                    assert!(
                        value.is_null(),
                        "{pointer} is NOT the subsystem enabled here, so it must be \
                         null — it is gated on the wrong feature flag: {value:?}"
                    );
                }
            }
        }
    }

    /// `media` says whether this node drives a media engine, not whether its
    /// config has a `media:` block. A block with only `sdp_name` or
    /// `sdp_strip_attributes` anchors nothing, so `rtpengine` is null for it,
    /// exactly as for a node with no block at all, and the dashboard shows media
    /// anchoring as not configured rather than an engine set with nothing in it.
    #[tokio::test]
    async fn media_is_reported_only_where_a_media_engine_is_configured() {
        crate::metrics::init().unwrap();
        let config = |media: &str| {
            crate::config::Config::from_str(&format!(
                "listen:\n  udp: [\"0.0.0.0:5060\"]\ndomain:\n  local: [\"example.com\"]\n{media}"
            ))
            .expect("the config loads")
        };

        for (media, engine) in [
            ("", false),
            ("media:\n  sdp_name: \"SIPhon\"\n", false),
            ("media:\n  sdp_strip_attributes: [\"msid\"]\n", false),
            (
                "media:\n  rtpengine:\n    address: \"127.0.0.1:22222\"\n",
                true,
            ),
            (
                "media:\n  backend: siphon-rtp\n  siphon_rtp:\n    address: \"127.0.0.1:8080\"\n",
                true,
            ),
        ] {
            let features = AdminFeatures::from_config(&config(media));
            assert_eq!(features.media, engine, "{media:?}");
            let json = snapshot_with(features).await;
            assert_eq!(
                json["rtpengine"].is_null(),
                !engine,
                "{media:?} reported rtpengine as {:?}",
                json["rtpengine"]
            );
        }
    }

    #[tokio::test]
    async fn auth_rejects_delete_without_bearer() {
        crate::metrics::init().unwrap();
        // A token is configured, so the mutating DELETE route must present it.
        let app = router(authed_state("s3cret", false), None, false);

        let response = app
            .oneshot(
                Request::delete("/admin/registrations/sip:alice@example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn auth_allows_delete_with_bearer() {
        crate::metrics::init().unwrap();
        let app = router(authed_state("s3cret", false), None, false);

        let response = app
            .oneshot(
                Request::delete("/admin/registrations/sip:nobody@example.com")
                    .header("authorization", "Bearer s3cret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        // Passed the auth layer; the AoR isn't registered, so it's a 404, not 401.
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn auth_wrong_bearer_is_rejected() {
        crate::metrics::init().unwrap();
        let app = router(authed_state("s3cret", false), None, false);

        let response = app
            .oneshot(
                Request::delete("/admin/registrations/sip:alice@example.com")
                    .header("authorization", "Bearer wrong")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn reads_open_by_default_even_with_token() {
        crate::metrics::init().unwrap();
        // Token set but protect_reads = false: GET routes stay open.
        let app = router(authed_state("s3cret", false), None, false);

        let response = app
            .oneshot(Request::get("/admin/stats").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn protect_reads_requires_bearer_on_get() {
        crate::metrics::init().unwrap();
        let app = router(authed_state("s3cret", true), None, false);

        let unauth = app
            .clone()
            .oneshot(Request::get("/admin/stats").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        let authed = app
            .oneshot(
                Request::get("/admin/stats")
                    .header("authorization", "Bearer s3cret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(authed.status(), StatusCode::OK);
    }

    #[test]
    fn constant_time_eq_matches_and_rejects() {
        assert!(constant_time_eq(b"token", b"token"));
        assert!(!constant_time_eq(b"token", b"tokeX"));
        assert!(!constant_time_eq(b"token", b"tok"));
        assert!(!constant_time_eq(b"", b"x"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn gateways_json_empty_manager_is_empty_array() {
        let manager = crate::gateway::DispatcherManager::new();
        assert_eq!(gateways_json(&manager), serde_json::json!([]));
    }

    #[test]
    fn gateways_json_reports_a_groups_inbound_limit_and_the_calls_it_has_up() {
        use crate::admission::{AdmissionController, InboundLimits};
        use crate::gateway::{Algorithm, Destination, DispatcherGroup, DispatcherManager};
        use crate::transport::Transport;

        let destination = |address: &str| {
            Destination::new(
                format!("sip:{address}"),
                address.parse().unwrap(),
                Transport::Udp,
                1,
                1,
            )
        };
        let manager = DispatcherManager::new();
        manager.add_group(
            DispatcherGroup::new(
                "limited".to_string(),
                Algorithm::Weighted,
                vec![destination("203.0.113.10:5060")],
            )
            .with_inbound_limits(Some(InboundLimits {
                max_concurrent_calls: 300,
                max_calls_per_second: 30,
                reject_code: 486,
                retry_after_secs: 0,
            })),
        );
        manager.add_group(DispatcherGroup::new(
            "open".to_string(),
            Algorithm::Weighted,
            vec![destination("203.0.113.20:5060")],
        ));
        let controller = AdmissionController::unlimited();
        let _held = controller
            .admit_from(&manager.inbound_limits_admitting("203.0.113.10".parse().unwrap()))
            .unwrap();

        let json = gateways_json(&manager);
        assert_eq!(
            json[0]["inbound_limit"],
            serde_json::json!({
                "max_concurrent_calls": 300,
                "max_calls_per_second": 30,
                "reject_code": 486,
                "retry_after_secs": 0,
                "calls_active": 1,
            })
        );
        assert_eq!(json[1]["name"], "open");
        assert!(json[1]["inbound_limit"].is_null());
    }

    #[test]
    fn gateways_json_serializes_groups_and_destinations() {
        use crate::gateway::{Algorithm, Destination, DispatcherGroup, DispatcherManager};
        use crate::transport::Transport;

        let manager = DispatcherManager::new();
        let dest_one = Destination::new(
            "sip:gw1.carrier.com:5060".to_string(),
            "10.0.0.1:5060".parse().unwrap(),
            Transport::Udp,
            3,
            1,
        );
        let dest_two = Destination::new(
            "sip:gw2.carrier.com:5061".to_string(),
            "10.0.0.2:5061".parse().unwrap(),
            Transport::Udp,
            1,
            2,
        );
        manager.add_group(DispatcherGroup::new(
            "carriers".to_string(),
            Algorithm::Weighted,
            vec![dest_one, dest_two],
        ));

        let json = gateways_json(&manager);
        let groups = json.as_array().unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0]["name"], "carriers");
        assert_eq!(groups[0]["algorithm"], "weighted");
        assert_eq!(groups[0]["total"], 2);
        // Fresh destinations start healthy.
        assert_eq!(groups[0]["up"], 2);
        // Default probe threshold is surfaced for the "n/threshold missed" render.
        assert_eq!(groups[0]["failure_threshold"], 3);
        let destinations = groups[0]["destinations"].as_array().unwrap();
        assert_eq!(destinations.len(), 2);
        assert_eq!(destinations[0]["uri"], "sip:gw1.carrier.com:5060");
        assert_eq!(destinations[0]["weight"], 3);
        assert_eq!(destinations[0]["healthy"], true);
        // A passing destination has missed zero checks.
        assert_eq!(destinations[0]["checks_missed"], 0);
        // No prober runs here, so nothing is judged yet.
        assert_eq!(destinations[0]["state"], "unprobed");
        assert_eq!(destinations[0]["address"], "10.0.0.1:5060");
    }

    #[test]
    fn gateways_summary_json_empty_manager_is_zeroes() {
        let manager = crate::gateway::DispatcherManager::new();
        let summary = gateways_summary_json(&manager);
        assert_eq!(summary["groups_total"], 0);
        assert_eq!(summary["groups_with_issues"], 0);
        assert_eq!(summary["destinations_up"], 0);
        assert_eq!(summary["destinations_total"], 0);
    }

    #[test]
    fn gateways_summary_json_counts_degraded_group() {
        use crate::gateway::{Algorithm, Destination, DispatcherGroup, DispatcherManager};
        use crate::transport::Transport;

        let manager = DispatcherManager::new();
        let healthy = Destination::new(
            "sip:gw1.carrier.com:5060".to_string(),
            "10.0.0.1:5060".parse().unwrap(),
            Transport::Udp,
            1,
            1,
        );
        let sick = Destination::new(
            "sip:gw2.carrier.com:5061".to_string(),
            "10.0.0.2:5061".parse().unwrap(),
            Transport::Udp,
            1,
            1,
        );
        let group = DispatcherGroup::new(
            "carriers".to_string(),
            Algorithm::Weighted,
            vec![healthy, sick],
        );
        // Drain one destination so the group is degraded (up < total).
        assert!(group.mark_down("sip:gw2.carrier.com:5061"));
        manager.add_group(group);

        let summary = gateways_summary_json(&manager);
        assert_eq!(summary["groups_total"], 1);
        assert_eq!(summary["groups_with_issues"], 1);
        assert_eq!(summary["destinations_up"], 1);
        assert_eq!(summary["destinations_total"], 2);
    }

    #[tokio::test]
    async fn gateway_action_post_requires_bearer() {
        crate::metrics::init().unwrap();
        // The write action is a POST — the generalized gate must cover it, not
        // just DELETE.
        let app = router(authed_state("s3cret", false), None, false);
        let response = app
            .oneshot(
                Request::post("/admin/gateways/carriers/sip:gw1.example.com:5060/down")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn gateway_action_unknown_group_is_404_with_token() {
        crate::metrics::init().unwrap();
        let app = router(authed_state("s3cret", false), None, false);
        let response = app
            .oneshot(
                Request::post("/admin/gateways/nope/sip:gw1.example.com:5060/down")
                    .header("authorization", "Bearer s3cret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        // No gateway manager is wired in unit tests -> no groups configured.
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[cfg(feature = "ui")]
    #[tokio::test]
    async fn ui_served_at_root_when_enabled() {
        let app = router(test_state(), None, true);

        let response = app
            .oneshot(Request::get("/").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let content_type = response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        assert!(content_type.starts_with("text/html"));
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(body.windows(6).any(|window| window == b"SIPhon"));
    }

    #[cfg(feature = "ui")]
    #[tokio::test]
    async fn ui_serves_bundled_fonts_with_a_font_content_type() {
        let app = router(test_state(), None, true);

        for name in [
            "SpaceGrotesk-Regular.ttf",
            "SpaceGrotesk-Bold.ttf",
            "JetBrainsMono-Medium.ttf",
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::get(format!("/fonts/{name}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();

            assert_eq!(response.status(), StatusCode::OK, "{name}");
            let content_type = response
                .headers()
                .get("content-type")
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
                .to_owned();
            assert!(
                content_type.starts_with("font/ttf"),
                "{name}: {content_type}"
            );
        }
    }

    #[cfg(feature = "ui")]
    #[tokio::test]
    async fn ui_absent_when_disabled() {
        // Feature is on but the operator left admin.ui.enabled off.
        let app = router(test_state(), None, false);

        let response = app
            .oneshot(Request::get("/").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    // --- Source refresh ---

    /// Both refresh routes, so each assertion below covers the pair rather than
    /// passing for one and silently not existing for the other.
    const REFRESH_ROUTES: [&str; 2] = ["/admin/registrants/refresh", "/admin/gateways/refresh"];

    #[tokio::test]
    async fn a_refresh_on_a_node_with_no_source_is_not_an_error() {
        // Nothing failed — this node reads no source, so there is nothing to
        // re-read. Reporting it as a failure would have a controller retrying
        // for ever against a node that is configured statically on purpose.
        crate::metrics::init().ok();

        for route in REFRESH_ROUTES {
            let app = test_app();
            let response = app
                .oneshot(Request::post(route).body(Body::empty()).unwrap())
                .await
                .unwrap();

            assert_eq!(
                response.status(),
                StatusCode::NOT_IMPLEMENTED,
                "{route} answered {} instead",
                response.status()
            );
        }
    }

    #[tokio::test]
    async fn a_refresh_needs_the_token_when_one_is_configured() {
        // It mutates the live trunk and carrier set, so it sits behind the
        // bearer gate with the other mutating routes rather than with the
        // reads.
        crate::metrics::init().ok();

        for route in REFRESH_ROUTES {
            let app = router(authed_state("s3cret", false), None, false);
            let response = app
                .oneshot(Request::post(route).body(Body::empty()).unwrap())
                .await
                .unwrap();

            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "{route} is reachable without the token"
            );
        }
    }

    #[tokio::test]
    async fn a_refresh_with_the_token_reaches_the_handler() {
        crate::metrics::init().ok();

        for route in REFRESH_ROUTES {
            let app = router(authed_state("s3cret", false), None, false);
            let response = app
                .oneshot(
                    Request::post(route)
                        .header("Authorization", "Bearer s3cret")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();

            // Past the gate: the handler answers for itself (no source here).
            assert_eq!(
                response.status(),
                StatusCode::NOT_IMPLEMENTED,
                "{route} did not reach its handler"
            );
        }
    }

    #[tokio::test]
    async fn a_refresh_is_not_a_read_route() {
        // A GET must not refresh anything: re-reading a source is a side
        // effect, and a route that did it on GET would be triggered by any
        // dashboard that polls.
        crate::metrics::init().ok();

        for route in REFRESH_ROUTES {
            let app = test_app();
            let response = app
                .oneshot(Request::get(route).body(Body::empty()).unwrap())
                .await
                .unwrap();

            assert_eq!(
                response.status(),
                StatusCode::METHOD_NOT_ALLOWED,
                "{route} answers GET"
            );
        }
    }
}
