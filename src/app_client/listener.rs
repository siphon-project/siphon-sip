//! An `app_clients:` listener: the HTTPS `/notify` endpoint an app posts its
//! offer and follow-ups to.
//!
//! An offer is checked (fresh, signed by the identity it claims, never seen
//! before), answered by the media engine as a data-only call, and starts a
//! session ([`super::driver`]) that waits on the call's data channel for the
//! app to ring. The reply carries the engine's answer and its candidates; the
//! engine gathers before it answers, so they are all in the answer SDP.
//!
//! Follow-ups name their attempt by the app's `sessionId` and its per-attempt
//! id (`callNonce`, or `callId` on clients without one), and each carries a
//! fresh `x-sign`/`x-data` that must verify as the attempt's identity before
//! siphon acts on it, the same way the offer's did. An `ice-batch` hands
//! the app's trickled candidates to the engine and answers with ours again;
//! a `cancel` ends the attempt. An `ice-batch` that arrives before its offer is
//! answered is held for the attempt ([`super::early_ice`]) and applied once
//! the attempt exists. Follow-ups siphon has nothing to do for are
//! answered 200 `{ok, ignored, reason}`, which the shipped app expects.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use dashmap::DashMap;
use serde_json::{json, Value};
use tracing::{info, warn};

use super::auth::{AuthClient, AuthRequest};
use super::driver::{self, Connection, Context};
use super::early_ice::{EarlyIce, HeldBatch};
use super::envelope::{parse_notify, NotifyKind, NotifyRequest};
use super::freshness::{parse_x_data, ReplayGuard};
use super::session::{Input, Setup};
use super::ua::Endpoint;
use crate::config::app_client::AppClientConfig;
use crate::rtpengine::profile::NgFlags;
use crate::transport::{next_connection_id, ConnectionId};

/// How long a session waits for the phone call's release after its call
/// ends before it stops waiting (the call may never have reached the engine).
const RELEASE_GRACE: Duration = Duration::from_secs(5);
/// How often used `x-data` ids and ended attempts are forgotten.
const SWEEP_EVERY: Duration = Duration::from_secs(30);

/// One attempt: an offer that set up a data call and its session.
#[derive(Debug, Clone)]
struct Attempt {
    data_call_id: String,
    data_from_tag: String,
    connection_id: ConnectionId,
    /// The engine's candidates, as the offer's reply gave them.
    candidates: Vec<Value>,
    /// The app's identity and who it called, as the reply named them.
    from: String,
    to: String,
}

/// A listener's state, shared by its requests.
pub struct AppListener {
    name: String,
    endpoint: Endpoint,
    idle_timeout: Duration,
    max_session: Duration,
    guard: ReplayGuard,
    /// Attempts by (`sessionId`, attempt id).
    attempts: DashMap<(String, String), Attempt>,
    /// Batches trickled before their offer was answered.
    early_ice: EarlyIce,
    context: Context,
}

impl AppListener {
    /// The listener for `config`, its sessions run with `context`.
    pub fn new(config: &AppClientConfig, context: Context) -> Self {
        AppListener {
            name: config.name.clone(),
            endpoint: Endpoint {
                domain: config.domain.trim().to_owned(),
                sent_by: context.local_addr.to_string(),
            },
            idle_timeout: config.idle_timeout(),
            max_session: config.max_session(),
            guard: ReplayGuard::new(config.window()),
            attempts: DashMap::new(),
            early_ice: EarlyIce::default(),
            context,
        }
    }

    /// How many attempts are remembered.
    pub fn attempts(&self) -> usize {
        self.attempts.len()
    }

    /// How many attempts early ICE is held for.
    pub fn early_ice(&self) -> usize {
        self.early_ice.len()
    }

    /// Forget used ids that have left the window, attempts whose session has
    /// ended and early ICE no attempt came for.
    pub fn sweep(&self) {
        let now = (self.context.clock)();
        self.guard.sweep(now);
        self.early_ice.sweep(now);
        let connections = &self.context.connections;
        self.attempts
            .retain(|_, attempt| connections.contains(attempt.connection_id));
    }
}

/// The wall clock, in ms since the epoch.
pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// The `/notify` router.
pub fn router(listener: Arc<AppListener>) -> Router {
    Router::new()
        .route("/notify", post(notify).options(preflight))
        .with_state(listener)
}

/// The CORS headers every answer carries: the app is a web view.
fn with_cors(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert("access-control-allow-origin", HeaderValue::from_static("*"));
    headers.insert(
        "access-control-allow-methods",
        HeaderValue::from_static("POST, OPTIONS"),
    );
    headers.insert(
        "access-control-allow-headers",
        HeaderValue::from_static("Content-Type, x-sign, x-data, xsign, xdata, protocol"),
    );
    response
}

async fn preflight() -> Response {
    with_cors(StatusCode::NO_CONTENT.into_response())
}

fn reply(status: StatusCode, body: Value) -> Response {
    with_cors((status, Json(body)).into_response())
}

fn refuse(status: StatusCode, error: impl std::fmt::Display) -> Response {
    reply(status, json!({"error": error.to_string()}))
}

fn ignored(request: &NotifyRequest, kind: &str, reason: &str) -> Response {
    reply(
        StatusCode::OK,
        json!({
            "ok": true,
            "ignored": true,
            "reason": reason,
            "type": kind,
            "sessionId": request.session_id,
        }),
    )
}

async fn notify(
    State(listener): State<Arc<AppListener>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let request = match parse_notify(&body, &headers) {
        Ok(request) => request,
        Err(error) => return refuse(error.status(), error),
    };
    match &request.kind {
        NotifyKind::Offer if request.ice_restart => {
            ignored(&request, "offer", "ice-restart-unsupported")
        }
        NotifyKind::Offer => offer(&listener, request).await,
        NotifyKind::IceBatch => ice_batch(&listener, request).await,
        NotifyKind::Cancel => cancel(&listener, request).await,
        NotifyKind::Answer => ignored(&request, "answer", "no-call-offered"),
        NotifyKind::Reject => ignored(&request, "reject", "no-call-offered"),
        NotifyKind::Other(kind) => ignored(&request, kind, "unknown-type"),
    }
}

/// The app's id for an attempt: its nonce, else its call id.
fn attempt_id(request: &NotifyRequest) -> String {
    request
        .call_nonce
        .clone()
        .or_else(|| request.call_id.clone())
        .unwrap_or_default()
}

/// `sorted(from, to)` joined with `|`, as the app keys a session.
fn session_id(from: &str, to: &str) -> String {
    if from <= to {
        format!("{from}|{to}")
    } else {
        format!("{to}|{from}")
    }
}

async fn offer(listener: &Arc<AppListener>, request: NotifyRequest) -> Response {
    let (Some(from), Some(to), Some(sdp), Some(x_sign), Some(x_data)) = (
        request.from.as_deref(),
        request.to.as_deref(),
        request.sdp.as_deref(),
        request.x_sign.as_deref(),
        request.x_data.as_deref(),
    ) else {
        return refuse(
            StatusCode::BAD_REQUEST,
            "an offer needs from, to, sdp, x-sign and x-data",
        );
    };
    let signature = Signature {
        from,
        to,
        x_sign,
        x_data,
        service_provider: request.service_provider.as_deref(),
    };
    let session_id = request
        .session_id
        .clone()
        .unwrap_or_else(|| session_id(from, to));
    let key = (session_id.clone(), attempt_id(&request));
    if let Some(refused) = verify(listener, "offer", &signature).await {
        // No attempt is coming for whatever was trickled ahead of this offer.
        listener.early_ice.take(&key, (listener.context.clock)());
        return refused;
    }

    let uuid = uuid::Uuid::new_v4().as_simple().to_string();
    let data_call_id = format!("app-dc-{uuid}");
    let data_from_tag = format!("app-{}", &uuid[..16]);
    let backend = &listener.context.backend;
    let flags = NgFlags::default();
    let answer = match backend
        .answer_local(&data_call_id, &data_from_tag, sdp, &flags)
        .await
    {
        Ok(answer) => answer,
        Err(error) => {
            warn!(listener = %listener.name, %error, "app offer: the media engine refused it");
            listener.early_ice.take(&key, (listener.context.clock)());
            return refuse(
                StatusCode::BAD_GATEWAY,
                "the media engine refused the offer",
            );
        }
    };

    let connection_id = next_connection_id();
    let candidates = candidates_from_sdp(&answer);
    driver::start(
        Setup {
            endpoint: listener.endpoint.clone(),
            identity: from.to_owned(),
            dialled: to.to_owned(),
            session_id: session_id.clone(),
            data_call_id: data_call_id.clone(),
            data_from_tag: data_from_tag.clone(),
            idle_timeout: listener.idle_timeout,
            release_grace: RELEASE_GRACE,
            max_session: listener.max_session,
            service_provider: request.service_provider.clone(),
        },
        Connection {
            connection_id,
            remote_addr: app_address(connection_id),
        },
        listener.context.clone(),
    );
    let attempt = Attempt {
        data_call_id,
        data_from_tag,
        connection_id,
        candidates: candidates.clone(),
        from: from.to_owned(),
        to: to.to_owned(),
    };
    listener.attempts.insert(key.clone(), attempt.clone());
    let held = listener.early_ice.take(&key, (listener.context.clock)());
    if !held.is_empty() {
        // Off the reply: each batch is verified with the auth service first.
        tokio::spawn(apply_held(Arc::clone(listener), attempt, held));
    }
    info!(listener = %listener.name, %session_id, "app offer answered");
    reply(
        StatusCode::OK,
        json!({
            "type": "answer",
            "from": to,
            "to": from,
            "sessionId": session_id,
            "sdp": answer,
            "offerUfrag": sdp_ufrag(sdp),
            "callNonce": request.call_nonce,
            "candidates": candidates,
            "ok": true,
        }),
    )
}

/// The attempt a follow-up names: by its id, or the session's only attempt
/// when it carries none.
fn find_attempt(listener: &AppListener, request: &NotifyRequest) -> Option<Attempt> {
    let session_id = request
        .session_id
        .clone()
        .or_else(|| Some(session_id(request.from.as_deref()?, request.to.as_deref()?)))?;
    if let Some(attempt) = listener
        .attempts
        .get(&(session_id.clone(), attempt_id(request)))
    {
        return Some(attempt.value().clone());
    }
    let mut matching = listener
        .attempts
        .iter()
        .filter(|entry| entry.key().0 == session_id);
    let only = matching.next()?;
    if matching.next().is_some() {
        return None;
    }
    Some(only.value().clone())
}

/// What a request is signed with, and who it claims to be between.
struct Signature<'a> {
    from: &'a str,
    to: &'a str,
    x_sign: &'a str,
    x_data: &'a str,
    service_provider: Option<&'a str>,
}

/// Check a signed request: its `x-data` fresh and never used, the auth
/// service saying the signature is `from`'s, and only then its id recorded,
/// so a forged request cannot burn an id the real app is about to use.
/// `None` when it passes, else the refusal to send back.
async fn verify(listener: &AppListener, kind: &str, signature: &Signature<'_>) -> Option<Response> {
    let received_at = (listener.context.clock)();
    let signed = match parse_x_data(signature.x_data) {
        Ok(signed) => signed,
        Err(error) => return Some(refuse(StatusCode::FORBIDDEN, error)),
    };
    if let Err(error) = listener.guard.precheck(&signed, received_at) {
        return Some(refuse(StatusCode::FORBIDDEN, error));
    }
    let verified = listener
        .context
        .auth
        .verify(&AuthRequest {
            listener: &listener.name,
            from: signature.from,
            to: signature.to,
            x_sign: signature.x_sign,
            x_data: signature.x_data,
            received_at,
            service_provider: signature.service_provider,
        })
        .await;
    if let Err(refusal) = verified {
        warn!(listener = %listener.name, kind, reason = refusal.reason(), %refusal, "app request refused");
        return Some(refuse(refusal.status(), refusal));
    }
    listener
        .guard
        .accept(&signed, (listener.context.clock)())
        .err()
        .map(|error| refuse(StatusCode::FORBIDDEN, error))
}

/// Check a follow-up's own signature against the attempt it names: it must
/// be the attempt's identity's, as the offer's was. Every follow-up carries a
/// fresh one; without it, anyone who knew the two parties and the attempt id
/// could cancel the attempt or point its ICE elsewhere.
async fn verify_follow_up(
    listener: &AppListener,
    kind: &str,
    request: &NotifyRequest,
    attempt: &Attempt,
) -> Option<Response> {
    let (Some(x_sign), Some(x_data)) = (request.x_sign.as_deref(), request.x_data.as_deref())
    else {
        warn!(listener = %listener.name, kind, "app follow-up without a signature refused");
        return Some(refuse(
            StatusCode::FORBIDDEN,
            format!("a {kind} needs x-sign and x-data"),
        ));
    };
    verify(
        listener,
        kind,
        &Signature {
            from: &attempt.from,
            to: &attempt.to,
            x_sign,
            x_data,
            service_provider: request.service_provider.as_deref(),
        },
    )
    .await
}

/// Hand the app's candidates to the engine; false when it refused them.
async fn apply_candidates(
    listener: &AppListener,
    attempt: &Attempt,
    lines: Vec<String>,
    end_of_candidates: bool,
) -> bool {
    if lines.is_empty() && !end_of_candidates {
        return true;
    }
    match listener
        .context
        .backend
        .ice_candidates(
            &attempt.data_call_id,
            &attempt.data_from_tag,
            lines,
            end_of_candidates,
        )
        .await
    {
        Ok(()) => true,
        Err(error) => {
            warn!(listener = %listener.name, %error, "app ice-batch: the media engine refused it");
            false
        }
    }
}

/// Apply the batches held for `attempt`, each only once its own signature
/// verifies as the attempt's identity.
async fn apply_held(listener: Arc<AppListener>, attempt: Attempt, held: Vec<HeldBatch>) {
    for batch in held {
        let signature = Signature {
            from: &attempt.from,
            to: &attempt.to,
            x_sign: &batch.x_sign,
            x_data: &batch.x_data,
            service_provider: batch.service_provider.as_deref(),
        };
        if verify(&listener, "early ice-batch", &signature)
            .await
            .is_some()
        {
            continue;
        }
        apply_candidates(&listener, &attempt, batch.lines, batch.end_of_candidates).await;
    }
}

/// Hold an `ice-batch` that names no attempt yet, for the offer it follows.
/// Only a signed one: it is verified when its attempt exists.
fn hold_early(listener: &AppListener, request: &NotifyRequest) -> Response {
    let session_id = request
        .session_id
        .clone()
        .or_else(|| Some(session_id(request.from.as_deref()?, request.to.as_deref()?)));
    let (Some(session_id), Some(x_sign), Some(x_data)) = (
        session_id,
        request.x_sign.as_deref(),
        request.x_data.as_deref(),
    ) else {
        return ignored(request, "ice-batch", "session-not-ready");
    };
    let (lines, end_of_candidates) = candidate_lines(&request.candidates);
    let held = listener.early_ice.hold(
        (session_id, attempt_id(request)),
        HeldBatch {
            lines,
            end_of_candidates,
            x_sign: x_sign.to_owned(),
            x_data: x_data.to_owned(),
            service_provider: request.service_provider.clone(),
        },
        (listener.context.clock)(),
    );
    if held.is_err() {
        warn!(listener = %listener.name, "app ice-batch: too much early ICE held; dropped");
        return ignored(request, "ice-batch", "session-not-ready");
    }
    // What the edge answers an early batch with; the app keeps trickling.
    ignored(request, "ice-batch", "stale-nonce")
}

async fn ice_batch(listener: &AppListener, request: NotifyRequest) -> Response {
    let Some(attempt) = find_attempt(listener, &request) else {
        return hold_early(listener, &request);
    };
    if let Some(refused) = verify_follow_up(listener, "ice-batch", &request, &attempt).await {
        return refused;
    }
    let (lines, end_of_candidates) = candidate_lines(&request.candidates);
    let applied = lines.len();
    if !apply_candidates(listener, &attempt, lines, end_of_candidates).await {
        return ignored(&request, "ice-batch", "session-not-ready");
    }
    reply(
        StatusCode::OK,
        json!({
            "ok": true,
            "applied": applied,
            "type": "ice-batch",
            "sessionId": request.session_id,
            "from": attempt.to,
            "to": attempt.from,
            "candidates": attempt.candidates,
        }),
    )
}

async fn cancel(listener: &AppListener, request: NotifyRequest) -> Response {
    let Some(attempt) = find_attempt(listener, &request) else {
        return ignored(&request, "cancel", "session-not-ready");
    };
    if let Some(refused) = verify_follow_up(listener, "cancel", &request, &attempt).await {
        return refused;
    }
    listener
        .context
        .connections
        .send(attempt.connection_id, Input::ChannelClosed);
    reply(
        StatusCode::OK,
        json!({"ok": true, "type": "cancel", "sessionId": request.session_id}),
    )
}

/// The address a session is known by inside siphon: loopback, so it can
/// never name a host on any network, with a port per connection.
fn app_address(connection_id: ConnectionId) -> SocketAddr {
    let port = u16::try_from(connection_id.0 % 64_511 + 1_024).unwrap_or(1_024);
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

/// The `a=ice-ufrag` of an SDP, session or first media level.
fn sdp_ufrag(sdp: &str) -> Option<String> {
    sdp.lines()
        .find_map(|line| line.trim().strip_prefix("a=ice-ufrag:"))
        .map(str::to_owned)
}

/// The `a=candidate:` lines of an SDP, as browser candidates: the attribute
/// with its `candidate:` name, the media section's `a=mid` and its index.
pub(crate) fn candidates_from_sdp(sdp: &str) -> Vec<Value> {
    let mut sections: Vec<(Option<String>, Vec<String>)> = Vec::new();
    for line in sdp.lines().map(str::trim) {
        if line.starts_with("m=") {
            sections.push((None, Vec::new()));
        } else if let Some((mid, candidates)) = sections.last_mut() {
            if let Some(value) = line.strip_prefix("a=mid:") {
                *mid = Some(value.to_owned());
            } else if let Some(value) = line.strip_prefix("a=candidate:") {
                candidates.push(format!("candidate:{value}"));
            }
        }
    }
    sections
        .into_iter()
        .enumerate()
        .flat_map(|(index, (mid, candidates))| {
            candidates.into_iter().map(move |candidate| {
                json!({"candidate": candidate, "sdpMid": mid, "sdpMLineIndex": index})
            })
        })
        .collect()
}

/// The app's trickled candidates as `candidate:` lines, and whether it said
/// no more are coming (an empty candidate, RFC 8838 §4.4).
pub(crate) fn candidate_lines(candidates: &[Value]) -> (Vec<String>, bool) {
    let mut lines = Vec::new();
    let mut end = false;
    for candidate in candidates {
        let text = match candidate {
            Value::String(text) => text.as_str(),
            Value::Object(object) => object
                .get("candidate")
                .and_then(Value::as_str)
                .unwrap_or_default(),
            _ => continue,
        };
        let text = text.trim();
        let text = text.strip_prefix("a=").unwrap_or(text);
        if text.is_empty() || text == "end-of-candidates" {
            end = true;
        } else if text.starts_with("candidate:") {
            lines.push(text.to_owned());
        }
    }
    (lines, end)
}

/// Serve `listener` on `address`, over TLS when `tls` is set, sweeping it
/// while it runs. Logs and returns when it cannot listen.
pub async fn serve(
    listener: Arc<AppListener>,
    address: SocketAddr,
    tls: Option<&crate::config::app_client::AppClientTlsConfig>,
) {
    let sweeper = {
        let listener = listener.clone();
        tokio::spawn(async move {
            let mut every = tokio::time::interval(SWEEP_EVERY);
            loop {
                every.tick().await;
                listener.sweep();
            }
        })
    };
    let name = listener.name.clone();
    let service = router(listener).into_make_service();
    match tls {
        None => match tokio::net::TcpListener::bind(address).await {
            Ok(socket) => {
                info!(%address, listener = %name, "app clients listening (HTTP)");
                if let Err(error) = axum::serve(socket, service).await {
                    warn!(%error, listener = %name, "app client listener stopped");
                }
            }
            Err(error) => {
                warn!(%address, %error, listener = %name, "app client listener could not bind")
            }
        },
        Some(tls) => {
            let label = format!("app_clients[{name}].tls");
            let config = match crate::transport::tls::server_config(
                &tls.certificate,
                &tls.private_key,
                None,
                &label,
            ) {
                Ok(config) => config,
                Err(error) => {
                    warn!(%address, %error, listener = %name, "app client listener: TLS unusable, not listening");
                    sweeper.abort();
                    return;
                }
            };
            let acceptor: crate::transport::tls::SharedTlsAcceptor =
                Arc::new(arc_swap::ArcSwap::from(Arc::new(
                    tokio_rustls::TlsAcceptor::from(Arc::new(config)),
                )));
            match crate::transport::tls_listener::TlsListener::bind(
                address,
                acceptor,
                "app clients",
            )
            .await
            {
                Ok(socket) => {
                    info!(%address, listener = %name, "app clients listening (HTTPS)");
                    if let Err(error) = axum::serve(socket, service).await {
                        warn!(%error, listener = %name, "app client listener stopped");
                    }
                }
                Err(error) => {
                    warn!(%address, %error, listener = %name, "app client listener could not bind")
                }
            }
        }
    }
    sweeper.abort();
}

#[cfg(test)]
#[path = "listener_tests.rs"]
mod tests;

/// Start every `app_clients:` listener, and the distributor that hands their
/// sessions what siphon sends on the app transport. Returns the app lane for
/// the outbound router, `None` when there is no listener or no native media
/// engine to answer an app's data call (the router then refuses app sends).
pub fn start_all(
    configs: &[AppClientConfig],
    backend: Option<&Arc<crate::rtpengine::backend::MediaBackend>>,
    inbound: &flume::Sender<crate::transport::InboundMessage>,
) -> Option<flume::Sender<crate::transport::OutboundMessage>> {
    if configs.is_empty() {
        return None;
    }
    let Some(backend) = backend.filter(|backend| {
        matches!(
            ***backend,
            crate::rtpengine::backend::MediaBackend::SiphonRtp(_)
        )
    }) else {
        tracing::error!(
            "app_clients needs the native siphon-rtp media engine to answer an app's data \
             channel; no app client listener is started"
        );
        return None;
    };
    let (lane, lane_rx) = flume::unbounded();
    let connections = super::connections_or_init();
    driver::spawn_distributor(lane_rx, connections.clone());
    for config in configs {
        let address = match config.listen_address() {
            Ok(address) => address,
            Err(error) => {
                tracing::error!(%error, "app client listener not started");
                continue;
            }
        };
        let auth = match config.auth.bearer(&config.name).and_then(|bearer| {
            AuthClient::new(
                config.auth.url.trim().to_owned(),
                config.auth_timeout(),
                bearer,
            )
        }) {
            Ok(auth) => auth,
            Err(error) => {
                tracing::error!(listener = %config.name, %error, "app client listener not started");
                continue;
            }
        };
        let context = Context {
            backend: backend.clone(),
            inbound: inbound.clone(),
            connections: connections.clone(),
            channels: super::channels::channels(),
            local_addr: address,
            data_flags: NgFlags::default(),
            auth,
            listener: Arc::from(config.name.as_str()),
            clock: now_ms,
        };
        let listener = Arc::new(AppListener::new(config, context));
        let tls = config.tls.clone();
        tokio::spawn(async move { serve(listener, address, tls.as_ref()).await });
    }
    Some(lane)
}
