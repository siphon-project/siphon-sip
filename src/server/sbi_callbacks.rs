//! AF-side listener for the Npcf_PolicyAuthorization callbacks (TS 29.514).
//!
//! A script advertises one base URI, `http://<sbi.notif_listen>/sbi/events`,
//! as `ascReqData.notifUri` and as `ascReqData.evSubsc.notifUri`. The PCF
//! appends a different suffix per callback, so one listener serves both:
//!
//! | Route                        | TS 29.514 callback   | Body                 | Hook                 |
//! |------------------------------|----------------------|----------------------|----------------------|
//! | `POST /sbi/events/notify`    | `eventNotification`  | `EventsNotification` | `@sbi.on_event`      |
//! | `POST /sbi/events/terminate` | `terminationRequest` | `TerminationInfo`    | `@sbi.on_terminate`  |
//!
//! Everything else is 404, including the bare `POST /sbi/events`. That route
//! predated the suffixed ones and served a PCF that posted to the advertised
//! URI without the suffix; it was deprecated in 1.9.0 and removed in 1.10.0.

use std::net::SocketAddr;
use std::sync::Arc;

use arc_swap::ArcSwap;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode, Uri, Version};
use axum::routing::post;
use axum::Extension;
use axum::Router;
use pyo3::prelude::*;
use tracing::{debug, error, info, warn};

use crate::script::engine::{HandlerKind, ScriptState};

#[derive(Clone)]
struct CallbackState {
    /// The engine's swappable handler set, read per callback so a hot reload
    /// applies to the next one.
    script_state: Arc<ArcSwap<ScriptState>>,
    /// A HEP sender to copy callbacks to in place of the installed one; set
    /// only by tests, which cannot install one process-wide.
    hep: Option<Arc<crate::hep::HepSender>>,
}

impl CallbackState {
    /// Where callbacks go over HEP, if anywhere.
    fn hep(&self) -> Option<&crate::hep::HepSender> {
        match &self.hep {
            Some(sender) => Some(sender.as_ref()).filter(|sender| sender.sends_sbi()),
            None => crate::hep::signalling::sbi_sender(),
        }
    }
}

/// The connection a callback arrived on, layered onto the router per
/// connection by the listener, so a captured callback carries real addresses.
#[derive(Clone, Copy, Debug)]
pub(super) struct CallbackConnection {
    pub peer: SocketAddr,
    pub local: SocketAddr,
    pub tls: bool,
}

/// What a callback's request looked like, for the call's capture.
struct Arrival {
    method: Method,
    uri: Uri,
    version: Version,
    headers: HeaderMap,
    connection: Option<CallbackConnection>,
}

/// The callback routes, dispatching to the handlers in `script_state`.
pub(super) fn router(script_state: Arc<ArcSwap<ScriptState>>) -> Router {
    routes(CallbackState {
        script_state,
        hep: None,
    })
}

/// [`router`], copying callbacks to `hep` rather than the installed sender.
#[cfg(test)]
pub(super) fn router_with_hep(
    script_state: Arc<ArcSwap<ScriptState>>,
    hep: Arc<crate::hep::HepSender>,
) -> Router {
    routes(CallbackState {
        script_state,
        hep: Some(hep),
    })
}

fn routes(state: CallbackState) -> Router {
    Router::new()
        .route(
            "/sbi/events/notify",
            post(
                |State(state): State<CallbackState>,
                 connection: Option<Extension<CallbackConnection>>,
                 method: Method,
                 uri: Uri,
                 version: Version,
                 headers: HeaderMap,
                 body: Bytes| {
                    let arrival = Arrival {
                        method,
                        uri,
                        version,
                        headers,
                        connection: connection.map(|Extension(connection)| connection),
                    };
                    handle_callback(
                        state,
                        HandlerKind::SbiOnEvent,
                        "sbi.on_event",
                        arrival,
                        body,
                    )
                },
            ),
        )
        .route(
            "/sbi/events/terminate",
            post(
                |State(state): State<CallbackState>,
                 connection: Option<Extension<CallbackConnection>>,
                 method: Method,
                 uri: Uri,
                 version: Version,
                 headers: HeaderMap,
                 body: Bytes| {
                    let arrival = Arrival {
                        method,
                        uri,
                        version,
                        headers,
                        connection: connection.map(|Extension(connection)| connection),
                    };
                    handle_callback(
                        state,
                        HandlerKind::SbiOnTerminate,
                        "sbi.on_terminate",
                        arrival,
                        body,
                    )
                },
            ),
        )
        .with_state(state)
}

/// Validate TLS at startup, then bind and serve the configured callback listener.
pub(super) fn spawn_listener(
    config: &crate::config::SbiYamlConfig,
    script_state: Arc<ArcSwap<ScriptState>>,
) -> Result<(), String> {
    let acceptor = super::sbi_notif_tls::load(config.notif_tls.as_ref())?;
    let Some(listen) = &config.notif_listen else {
        return Ok(());
    };
    let address: SocketAddr = listen
        .parse()
        .map_err(|error| format!("Invalid sbi.notif_listen address '{listen}': {error}"))?;
    let app = router(script_state);
    tokio::spawn(async move {
        match tokio::net::TcpListener::bind(address).await {
            Ok(listener) => {
                info!(
                    %address,
                    "SBI callback listener started on /sbi/events/notify and /sbi/events/terminate"
                );
                if let Some(acceptor) = acceptor {
                    super::sbi_notif_tls::serve(listener, app, acceptor).await;
                } else {
                    super::sbi_notif_tls::serve_plain(listener, app).await;
                }
            }
            Err(error) => {
                error!(%address, "failed to bind SBI callback listener: {error}");
            }
        }
    });
    Ok(())
}

async fn handle_callback(
    state: CallbackState,
    kind: HandlerKind,
    decorator: &'static str,
    arrival: Arrival,
    body: Bytes,
) -> StatusCode {
    // The PCF document is handed to the script verbatim, never projected
    // through a typed struct (see pcf_notification_body_to_json).
    let Some(document) = pcf_notification_body_to_json(&body) else {
        error!(decorator, "PCF callback body was not valid JSON");
        return StatusCode::BAD_REQUEST;
    };
    // Found before dispatch, so the request is only copied for a captured
    // call or for HEP; written after, with the answer siphon gave.
    let hep = state.hep();
    let app_session_id = notification_app_session_id(&body, hep.is_some());
    let capture = app_session_id
        .as_deref()
        .and_then(|app_session_id| crate::pcap_spool::sbi_target(None, Some(app_session_id)));
    let requested_at = std::time::SystemTime::now();
    let script_state = Arc::clone(&state.script_state);
    let outcome = crate::script::py_executor::try_run(move || {
        run_handlers(&script_state, &kind, decorator, &document);
    })
    .await;
    if let Err(payload) = &outcome {
        error!(
            decorator,
            reason = refusal_reason(payload.as_ref()),
            "PCF callback was not dispatched, answering 503"
        );
    }
    let status = status_for_dispatch(&outcome);
    if capture.is_some() || hep.is_some() {
        let exchange = captured_callback(arrival, body, requested_at, status);
        if let Some(hep) = hep {
            hep.capture_sbi(&exchange, None, app_session_id.as_deref());
        }
        if let Some(target) = capture {
            crate::pcap_spool::record_sbi(&target, exchange);
        }
    }
    status
}

/// The app session a callback is about: the `/app-sessions/{id}` segment of
/// `evSubsUri` (an `EventsNotification`) or `resUri` (a `TerminationInfo`),
/// TS 29.514 §5.6.2.
/// Parsed only while a capture is live or SBI goes to HEP.
fn notification_app_session_id(body: &[u8], hep: bool) -> Option<String> {
    if !hep && !crate::pcap_spool::is_live() {
        return None;
    }
    app_session_id_in(&serde_json::from_slice(body).ok()?)
}

pub(super) fn app_session_id_in(document: &serde_json::Value) -> Option<String> {
    let uri = document
        .get("evSubsUri")
        .or_else(|| document.get("resUri"))?
        .as_str()?;
    crate::sbi::exchange::app_session_in(uri)
}

/// A callback and siphon's answer as the call's capture records them: the
/// PCF is the client, this listener the server.
fn captured_callback(
    arrival: Arrival,
    body: Bytes,
    requested_at: std::time::SystemTime,
    status: StatusCode,
) -> crate::pcap_spool::http::Exchange {
    use crate::pcap_spool::http;
    let unspecified = SocketAddr::from(([0, 0, 0, 0], 0));
    let (client, server, tls) = arrival
        .connection
        .map(|connection| (connection.peer, connection.local, connection.tls))
        .unwrap_or((unspecified, unspecified, false));
    let authority = arrival
        .uri
        .authority()
        .map(ToString::to_string)
        .or_else(|| {
            arrival
                .headers
                .get(axum::http::header::HOST)
                .and_then(|host| host.to_str().ok())
                .map(String::from)
        })
        .unwrap_or_else(|| server.to_string());
    let headers = arrival
        .headers
        .iter()
        .filter(|(name, _)| *name != axum::http::header::HOST)
        .map(|(name, value)| {
            let value = if http::is_credential(name.as_str()) {
                Bytes::from_static(http::REDACTED)
            } else {
                Bytes::copy_from_slice(value.as_bytes())
            };
            (name.as_str().to_string(), value)
        })
        .collect();
    http::Exchange {
        version: if arrival.version == Version::HTTP_2 {
            http::Version::Http2
        } else {
            http::Version::Http11
        },
        client,
        server,
        request: http::Request {
            method: arrival.method.as_str().to_string(),
            scheme: if tls { "https" } else { "http" }.to_string(),
            authority,
            path: arrival
                .uri
                .path_and_query()
                .map(ToString::to_string)
                .unwrap_or_else(|| arrival.uri.path().to_string()),
            headers,
            body,
        },
        requested_at,
        response: Some((
            http::Response {
                status: status.as_u16(),
                headers: Vec::new(),
                body: Bytes::new(),
            },
            std::time::SystemTime::now(),
        )),
    }
}

/// The answer for one dispatch attempt. TS 29.514 acknowledges both callbacks
/// with 204.
///
/// `Ok` means the handlers ran, including one that raised: that exception is
/// logged where it happens, and a retry cannot fix a script bug. `Err` is what
/// `py_executor::try_run` returns when the job did not complete (the executor
/// queue was full or closed, or the job panicked), so the PCF gets a 503 rather
/// than an acknowledgement for a notification no handler saw.
pub(super) fn status_for_dispatch<T>(outcome: &std::thread::Result<T>) -> StatusCode {
    match outcome {
        Ok(_) => StatusCode::NO_CONTENT,
        Err(_) => StatusCode::SERVICE_UNAVAILABLE,
    }
}

fn refusal_reason(payload: &(dyn std::any::Any + Send)) -> &str {
    payload
        .downcast_ref::<&'static str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("unknown")
}

/// Run every handler registered for `kind` with `document` loaded as a dict.
/// Runs on a Python executor thread.
fn run_handlers(
    script_state: &ArcSwap<ScriptState>,
    kind: &HandlerKind,
    decorator: &'static str,
    document: &str,
) {
    Python::attach(|python| {
        let snapshot = script_state.load();
        let handlers = snapshot.handlers_for(kind);
        if handlers.is_empty() {
            if *kind == HandlerKind::SbiOnTerminate {
                // TS 29.514 expects the AF to delete the app session after a
                // termination; with no hook nothing will.
                warn!(
                    "PCF terminated an app session and no @sbi.on_terminate handler is registered"
                );
            } else {
                debug!(decorator, "no handler registered for PCF callback");
            }
            return;
        }

        let parsed = match python
            .import("json")
            .and_then(|json| json.call_method1("loads", (document,)))
        {
            Ok(parsed) => parsed,
            Err(error) => {
                error!(decorator, %error, "failed to load PCF callback body as a Python dict");
                return;
            }
        };

        for handler in handlers {
            let outcome = match handler.callable.bind(python).call1((&parsed,)) {
                Ok(returned) if handler.is_async => {
                    crate::script::engine::run_coroutine(python, &returned)
                }
                Ok(_) => Ok(()),
                Err(error) => Err(error),
            };
            if let Err(error) = outcome {
                error!(decorator, error = %crate::script::error_report::describe(python, &error), "PCF callback handler failed");
            }
        }
    });
}

/// Decode a PCF callback body (TS 29.514 `EventsNotification` or
/// `TerminationInfo`) into the JSON string handed verbatim to the script.
///
/// The body is passed through **losslessly**, never projected through a typed
/// Rust struct. `EventsNotification` is large and evolving (`evSubsUri`,
/// `qosMonReports`, `succResourcAllocReports`, `accessType`, `plmnId`, …); a
/// typed model would silently drop every field it doesn't list, including the
/// required `evSubsUri` the script needs to correlate the event with a session,
/// and an unmodelled inner shape (e.g. `flows` = `{medCompN, fNums}`, not
/// `{flowId, …}`) would fail deserialization and `422` the entire callback,
/// dropping the event. Returns `None` only when the body is not well-formed
/// JSON.
pub(super) fn pcf_notification_body_to_json(raw: &[u8]) -> Option<String> {
    // Validate it parses as JSON (rejecting genuine garbage with a 400), then
    // re-emit — every key/value is preserved.
    let value: serde_json::Value = serde_json::from_slice(raw).ok()?;
    serde_json::to_string(&value).ok()
}
