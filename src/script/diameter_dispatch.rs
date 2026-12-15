//! Diameter server bootstrap and dispatch.
//!
//! Wires the server-mode pieces (Phases 0–5) into a running agent:
//!   - connects each tenant's backend `servers` as outbound clients (so pools
//!     can reach them);
//!   - binds the inbound TCP/SCTP listeners and runs the staged
//!     [`ServerHandshake`] (ACL + Origin-Host gates + `@on_inbound_cer`) on
//!     each accepted connection;
//!   - dispatches every inbound request to `@diameter.on_request` on its own
//!     task (bounded by a global semaphore so a slow backend can't exhaust
//!     resources), then ships the returned answer back over the inbound
//!     connection.
//!
//! Per-request concurrency is the key difference from the client-mode
//! `dispatcher.rs` loop, which awaits each handler serially: a Diameter server relay can
//! block for the backend round-trip, so serial dispatch would head-of-line-block
//! every tenant.

mod backend;
mod shed;
use shed::shed_too_busy;
#[cfg(test)]
mod direct_tests;
#[cfg(test)]
mod native_tests;
#[cfg(test)]
use backend::spawn_backend_connection;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use pyo3::prelude::*;
use tokio::sync::{mpsc, Semaphore};
use tracing::{error, info, warn};

use crate::config::DiameterConfig;
use crate::diameter::auth::{AclMatch, OriginHostPolicy, SourceIpAcl};
use crate::diameter::codec::{Avp, DiameterMsg};
use crate::diameter::dictionary;
use crate::diameter::forward::{self, emitted_answer_result_label};
use crate::diameter::peer::{self, DiameterPeer, IncomingRequest, PeerConfig};
use crate::diameter::reauthorize::ServingConnection;
use crate::diameter::server::{CerDecision, ServerHandshake, ServerIdentity, TenantApplications};
use crate::diameter::transport::DiameterListener;
use crate::diameter::{native, DiameterClient, DiameterManager};
use crate::script::api::diameter_server::{PyDiameterAnswer, PyDiameterRequest, PyInboundPeer};
use crate::script::engine::{
    run_coroutine_value, HandlerEntry, HandlerKind, ScriptEngine, ScriptState,
};
use crate::script::inline_dispatch::{start_handler_coroutine, HandlerStart, PendingHandler};
use crate::script::runner::Admit;

/// Global cap on concurrently in-flight inbound requests being relayed.
const MAX_INFLIGHT: usize = 512;

/// Per-tenant advertised identity, indexed by tenant name.
type TenantIdentities = Arc<HashMap<String, (String, String)>>;

/// The applications a tenant serves, as `(vendor_id, application_id)` pairs in
/// the order they are advertised (RFC 6733 §5.3): the tenant's configured
/// `applications`, then every application a registered
/// `@diameter.on_request("<App>:<CMD>")` filter names, each once.
///
/// A bare-command or catch-all filter names no application and so adds
/// nothing. That is deliberate: such a handler takes whatever arrives, and
/// advertising everything the dictionary knows would claim applications the
/// script may not implement.
fn served_applications(configured: &[(u32, u32)], state: &ScriptState) -> Vec<(u32, u32)> {
    let named = state
        .diameter_request_handlers()
        .filter_map(|(filter, _)| split_request_filter(filter?).0)
        .filter_map(dictionary::app_id_by_name);
    let mut applications: Vec<(u32, u32)> = Vec::new();
    let native = native::served_applications();
    for application in configured.iter().copied().chain(named).chain(native) {
        if !applications.iter().any(|known| known.1 == application.1) {
            applications.push(application);
        }
    }
    applications
}

/// [`served_applications`] per tenant, read off the running script each time
/// it is asked so that a reload which adds or drops a handler changes what the
/// next capabilities exchange advertises.
fn tenant_applications(
    tenants: &indexmap::IndexMap<String, crate::config::DiameterTenant>,
    engine: &Arc<ScriptEngine>,
) -> TenantApplications {
    let configured: HashMap<String, Vec<(u32, u32)>> = tenants
        .iter()
        .map(|(name, tenant)| (name.clone(), tenant.application_ids()))
        .collect();
    let engine = Arc::clone(engine);
    Arc::new(move |tenant: &str| {
        served_applications(
            configured.get(tenant).map_or(&[][..], Vec::as_slice),
            &engine.state(),
        )
    })
}

/// Bootstrap the Diameter server / server NF: connect backends, dial any outbound serving
/// connections (`connect_to`), and bind the inbound listeners. Runs whenever
/// `diameter.listen` is set OR any tenant has `connect_to` peers.
pub fn spawn(
    config: &DiameterConfig,
    manager: Arc<DiameterManager>,
    engine: Arc<ScriptEngine>,
    product_name: &str,
    product_version: &str,
) {
    // Boot-time guard: if SCTP is referenced anywhere in the Diameter config
    // but this build lacks the `sctp` feature, say so once and loudly instead
    // of letting each connect attempt fail with an opaque error.
    warn_if_sctp_without_feature(config);

    // Single-domain configs (flat clients/servers, no `tenants:` block) and
    // multi-tenant configs both resolve to the same tenant map here.
    let tenants = config.effective_tenants();
    let has_connect_to = tenants.values().any(|t| !t.connect_to.is_empty());
    if config.listen.is_none() && !has_connect_to {
        return;
    }

    let semaphore = Arc::new(Semaphore::new(MAX_INFLIGHT));
    let applications = tenant_applications(&tenants, &engine);

    // Tenant identities + connect backend servers (relay targets) + outbound
    // serving connections (e.g. a node dialling an upstream).
    let mut identities: HashMap<String, (String, String)> = HashMap::new();
    for (tenant_name, tenant) in &tenants {
        let identity = (
            tenant.identity.origin_host.clone(),
            tenant.identity.origin_realm.clone(),
        );
        identities.insert(tenant_name.clone(), identity.clone());
        if applications(tenant_name).is_empty() {
            warn!(
                tenant = %tenant_name,
                "Diameter server: no application to advertise in the capabilities exchange: no \
                 @diameter.on_request filter names one and `applications` is not set, so the \
                 CER/CEA lists none and a strict peer answers DIAMETER_NO_COMMON_APPLICATION \
                 (list them under `applications`, or `relay` for an agent)"
            );
        }
        for server in &tenant.servers {
            backend::spawn(
                tenant_name,
                tenant,
                server,
                Arc::clone(&manager),
                Arc::clone(&engine),
                Arc::clone(&semaphore),
                Arc::clone(&applications),
                product_name,
                product_version,
                config.resolve_interval,
            );
        }
        for upstream in &tenant.connect_to {
            spawn_serving_connection(
                tenant_name.clone(),
                identity.clone(),
                upstream.clone(),
                Arc::clone(&engine),
                Arc::clone(&semaphore),
                Arc::clone(&applications),
                product_name,
                product_version,
            );
        }
    }
    let identities: TenantIdentities = Arc::new(identities);

    // No inbound listener (e.g. a pure HSS that only dials out) → done.
    let Some(listen) = config.listen.clone() else {
        return;
    };

    // Build the two auth gates from every tenant's client list.
    let mut acl = SourceIpAcl::new();
    let mut origin_policy = OriginHostPolicy::new();
    for (tenant_name, tenant) in &tenants {
        for client in &tenant.clients {
            for cidr in &client.allowed_ips {
                if let Err(error) = acl.add_str(cidr, tenant_name, &client.name) {
                    warn!(%error, tenant = %tenant_name, peer = %client.name, "Diameter server: bad allowed_ips entry");
                }
            }
            if let Some(expected) = &client.expected_origin_host {
                origin_policy.set(&client.name, expected);
            }
        }
    }

    // Default identity for error/reject CEAs (before a tenant is chosen):
    // top-level origin if set, else the first tenant's identity.
    let (default_origin_host, default_origin_realm) = if !config.origin_host.is_empty() {
        (config.origin_host.clone(), config.origin_realm.clone())
    } else {
        identities
            .values()
            .next()
            .cloned()
            .unwrap_or_else(|| ("diam.localdomain".to_string(), "localdomain".to_string()))
    };

    let handshake = Arc::new(ServerHandshake {
        acl: Arc::new(acl),
        origin_policy: Arc::new(origin_policy),
        identity: ServerIdentity {
            default_origin_host,
            default_origin_realm,
            local_ip: std::net::Ipv4Addr::UNSPECIFIED,
            product_name: config
                .product_name
                .clone()
                .unwrap_or_else(|| product_name.to_string()),
            firmware_revision: peer::version_to_firmware_revision(product_version),
            watchdog_interval: config.watchdog_interval,
        },
        applications,
    });

    if let Some(tcp_addr) = listen.tcp {
        spawn_listener(
            tcp_addr,
            "tcp",
            Arc::clone(&handshake),
            Arc::clone(&engine),
            Arc::clone(&semaphore),
            Arc::clone(&identities),
        );
    }
    if let Some(sctp_addr) = listen.sctp {
        spawn_listener(
            sctp_addr,
            "sctp",
            Arc::clone(&handshake),
            Arc::clone(&engine),
            Arc::clone(&semaphore),
            Arc::clone(&identities),
        );
    }
}

/// Warn once at boot when SCTP is referenced anywhere in the Diameter config
/// but this build wasn't compiled with the `sctp` feature. Without it those
/// peers/listeners would silently fail to use SCTP (the listener is skipped;
/// outbound connects fail with `ErrorKind::Unsupported` on every retry). No-op
/// when the feature is enabled.
#[cfg(not(feature = "sctp"))]
fn warn_if_sctp_without_feature(config: &DiameterConfig) {
    let is_sctp = |transport: &str| transport.eq_ignore_ascii_case("sctp");
    let mut surfaces: Vec<String> = Vec::new();

    if config
        .listen
        .as_ref()
        .and_then(|listen| listen.sctp.as_ref())
        .is_some()
    {
        surfaces.push("diameter.listen.sctp".to_string());
    }
    let default_is_sctp = is_sctp(&config.transport);
    for peer in &config.peers {
        let uses_sctp = peer
            .transport
            .as_deref()
            .map(is_sctp)
            .unwrap_or(default_is_sctp);
        if uses_sctp {
            surfaces.push(format!("diameter.peers[{}]", peer.name));
        }
    }
    for server in &config.servers {
        if is_sctp(&server.transport) {
            surfaces.push(format!("diameter.servers[{}]", server.name));
        }
    }
    for entry in &config.connect_to {
        if is_sctp(&entry.transport) {
            surfaces.push(format!("diameter.connect_to[{}]", entry.name));
        }
    }
    for (tenant_name, tenant) in &config.tenants {
        for server in &tenant.servers {
            if is_sctp(&server.transport) {
                surfaces.push(format!(
                    "diameter.tenants.{tenant_name}.servers[{}]",
                    server.name
                ));
            }
        }
        for entry in &tenant.connect_to {
            if is_sctp(&entry.transport) {
                surfaces.push(format!(
                    "diameter.tenants.{tenant_name}.connect_to[{}]",
                    entry.name
                ));
            }
        }
    }

    if !surfaces.is_empty() {
        warn!(
            surfaces = %surfaces.join(", "),
            "Diameter: SCTP is configured but this build has no `sctp` feature — \
             these surfaces will not use SCTP (rebuild with `--features sctp`)"
        );
    }
}

#[cfg(feature = "sctp")]
fn warn_if_sctp_without_feature(_config: &DiameterConfig) {}

/// Dial an outbound connection and **serve** the inbound requests it carries
/// via `@diameter.on_request` — the HSS-dials-Diameter server case. siphon sends the CER
/// with the tenant identity; reconnects on drop. Per-request dispatch is
/// bounded by the same global semaphore as the listener path.
#[allow(clippy::too_many_arguments)]
fn spawn_serving_connection(
    tenant_name: String,
    identity: (String, String),
    entry: crate::config::DiameterServerEntry,
    engine: Arc<ScriptEngine>,
    semaphore: Arc<Semaphore>,
    applications: TenantApplications,
    product_name: &str,
    product_version: &str,
) {
    let (origin_host, origin_realm) = identity;
    let mut config = PeerConfig {
        host: entry.host.clone(),
        port: entry.port,
        origin_host: origin_host.clone(),
        origin_realm: origin_realm.clone(),
        destination_host: None,
        destination_realm: origin_realm.clone(),
        local_ip: std::net::Ipv4Addr::UNSPECIFIED,
        application_ids: vec![],
        watchdog_interval: entry.watchdog_interval.unwrap_or(30),
        reconnect_delay: entry.reconnect_delay.unwrap_or(5),
        source_address: entry.source_address,
        lifecycle: entry.lifecycle(),
        product_name: product_name.to_string(),
        firmware_revision: peer::version_to_firmware_revision(product_version),
    };
    let mut schedule = crate::diameter::backoff::ReconnectSchedule::new(
        config.reconnect_delay,
        config.lifecycle.reconnect_delay_max,
    );
    let transport = entry.transport.clone();
    let peer_info = PyInboundPeer {
        name: entry.name.clone(),
        tenant: tenant_name.clone(),
        addr: format!("{}:{}", entry.host, entry.port),
        transport: transport.clone(),
        // The peer's CER/CEA identity, once connected (`serve_requests`).
        host: String::new(),
    };

    tokio::spawn(async move {
        loop {
            let delay;
            // Asked per attempt: the CER advertises what the script serves now.
            config.application_ids = applications(&tenant_name);
            match peer::connect_with_transport(config.clone(), &transport).await {
                Ok((connected, incoming_rx)) => {
                    if schedule.connected() {
                        connected.enter_reopen().await;
                    }
                    info!(
                        peer = %entry.name,
                        tenant = %tenant_name,
                        "Diameter server: outbound serving connection established (inbound requests → on_request)"
                    );
                    let ended = Arc::clone(&connected);
                    serve_requests(
                        connected,
                        incoming_rx,
                        peer_info.clone(),
                        Arc::clone(&engine),
                        Arc::clone(&semaphore),
                        (origin_host.clone(), origin_realm.clone()),
                    )
                    .await;
                    match schedule.ended(&ended) {
                        None => {
                            info!(peer = %entry.name, "Diameter server: outbound serving connection disconnected by this node, not reconnecting");
                            return;
                        }
                        Some(wait) => {
                            warn!(peer = %entry.name, wait_secs = wait.as_secs(), "Diameter server: outbound serving connection dropped, reconnecting");
                            delay = wait;
                        }
                    }
                }
                Err(error) => {
                    delay = schedule.failed();
                    warn!(peer = %entry.name, %error, wait_secs = delay.as_secs(), "Diameter server: outbound serving connect failed, retrying");
                }
            }
            tokio::time::sleep(delay).await;
        }
    });
}

/// Bind one listener (TCP or SCTP) and accept connections forever.
fn spawn_listener(
    addr: String,
    transport: &'static str,
    handshake: Arc<ServerHandshake>,
    engine: Arc<ScriptEngine>,
    semaphore: Arc<Semaphore>,
    identities: TenantIdentities,
) {
    tokio::spawn(async move {
        let listener = match transport {
            #[cfg(feature = "sctp")]
            "sctp" => match addr.parse::<SocketAddr>() {
                Ok(socket_addr) => DiameterListener::bind_sctp(socket_addr),
                Err(error) => {
                    warn!(%addr, %error, "Diameter server: bad SCTP listen address");
                    return;
                }
            },
            #[cfg(not(feature = "sctp"))]
            "sctp" => {
                warn!(
                    %addr,
                    "Diameter server: diameter.listen.sctp is set but this build has no `sctp` feature — \
                     SCTP listener not started (rebuild with `--features sctp`)"
                );
                return;
            }
            _ => DiameterListener::bind_tcp(&addr).await,
        };
        let listener = match listener {
            Ok(listener) => listener,
            Err(error) => {
                warn!(%addr, %transport, %error, "Diameter server: failed to bind listener");
                return;
            }
        };
        info!(%addr, %transport, "Diameter server listening");

        // An accept error used to end this task, so one EMFILE took the
        // Diameter server down for good; `accept_forever` backs off instead.
        listener
            .accept_forever(&addr, |stream, peer_addr| {
                let handshake = Arc::clone(&handshake);
                let engine = Arc::clone(&engine);
                let semaphore = Arc::clone(&semaphore);
                let identities = Arc::clone(&identities);
                tokio::spawn(async move {
                    serve_connection(
                        stream, peer_addr, transport, handshake, engine, semaphore, identities,
                    )
                    .await;
                });
            })
            .await;
    });
}

/// Run the handshake on one accepted connection and, on success, consume its
/// inbound requests.
async fn serve_connection(
    stream: crate::diameter::transport::DiameterStream,
    peer_addr: SocketAddr,
    transport: &'static str,
    handshake: Arc<ServerHandshake>,
    engine: Arc<ScriptEngine>,
    semaphore: Arc<Semaphore>,
    identities: TenantIdentities,
) {
    let (incoming_tx, incoming_rx) = mpsc::channel::<IncomingRequest>(256);

    // The CER identity resolver: invoke @on_inbound_cer, else the tenant's
    // configured identity.
    let resolver_engine = Arc::clone(&engine);
    let resolver_identities = Arc::clone(&identities);
    //
    // On the script executor, never on this tokio worker: an attach here parks
    // the worker through every garbage collection's stop-the-world, and an
    // `async def` hook would hold it for as long as its coroutine runs. A
    // reconnect storm opens many of these at once.
    let resolve = move |acl_match: &AclMatch, asserted: &str| {
        let acl_match = acl_match.clone();
        let asserted = asserted.to_string();
        async move {
            let fallback_identities = Arc::clone(&resolver_identities);
            let fallback_match = acl_match.clone();
            match crate::script::py_executor::run_queued(move || {
                resolve_cer_identity(
                    &resolver_engine,
                    &resolver_identities,
                    &acl_match,
                    &asserted,
                    peer_addr,
                )
            })
            .await
            {
                Ok(decision) => decision,
                Err(_) => {
                    warn!(%peer_addr, "Diameter server: on_inbound_cer did not run; using the tenant identity");
                    tenant_identity(&fallback_identities, &fallback_match)
                }
            }
        }
    };

    let (admitted_peer, acl_match) = match handshake
        .run_resolving(stream, peer_addr, incoming_tx, resolve)
        .await
    {
        Ok(result) => result,
        Err(error) => {
            warn!(%peer_addr, %transport, %error, "Diameter server: handshake rejected");
            return;
        }
    };

    let local_origin_host = admitted_peer.config().origin_host.clone();
    let local_origin_realm = admitted_peer.config().origin_realm.clone();
    let peer_info = PyInboundPeer {
        name: acl_match.peer.clone(),
        tenant: acl_match.tenant.clone(),
        addr: peer_addr.to_string(),
        transport: transport.to_string(),
        host: String::new(),
    };

    serve_requests(
        admitted_peer,
        incoming_rx,
        peer_info,
        engine,
        semaphore,
        (local_origin_host, local_origin_realm),
    )
    .await;
}

/// Serve the requests the other end sends on one open connection, whichever
/// side dialled it, until the connection ends: each goes to
/// `@diameter.on_request`, bounded by `semaphore`. For as long as it runs the
/// connection is listed by the Origin-Host the peer gave in its CER or CEA
/// (`diameter.peer_for_host`), and by the hosts its requests carry
/// (`diameter.reauthorize`, `diameter.originate`).
async fn serve_requests(
    connected: Arc<DiameterPeer>,
    mut incoming_rx: mpsc::Receiver<IncomingRequest>,
    peer_info: PyInboundPeer,
    engine: Arc<ScriptEngine>,
    semaphore: Arc<Semaphore>,
    local_identity: (String, String),
) {
    let mut peer_info = peer_info;
    peer_info.host = connected
        .remote_origin_host()
        .unwrap_or_default()
        .to_owned();
    let _listing = crate::diameter::directory::list(&peer_info.tenant, &peer_info.name, &connected);
    let mut serving = ServingConnection::new(&peer_info.tenant, &peer_info.name, &connected);
    while let Some(incoming) = incoming_rx.recv().await {
        serving.observe(&incoming.avps);
        let engine = Arc::clone(&engine);
        let semaphore = Arc::clone(&semaphore);
        let inbound_peer = Arc::clone(&connected);
        let peer_info = peer_info.clone();
        let (local_origin_host, local_origin_realm) = local_identity.clone();
        tokio::spawn(async move {
            let _permit = match semaphore.acquire_owned().await {
                Ok(permit) => permit,
                Err(_) => return,
            };
            dispatch_request(
                engine,
                inbound_peer,
                incoming,
                peer_info,
                local_origin_host,
                local_origin_realm,
            )
            .await;
        });
    }
}

/// The tenant's configured CEA identity, or a rejection when it has none.
fn tenant_identity(identities: &TenantIdentities, acl_match: &AclMatch) -> CerDecision {
    match identities.get(&acl_match.tenant) {
        Some((origin_host, origin_realm)) => CerDecision::Accept {
            origin_host: origin_host.clone(),
            origin_realm: origin_realm.clone(),
        },
        None => CerDecision::Reject(dictionary::DIAMETER_UNKNOWN_PEER),
    }
}

/// Resolve the CEA identity for an authenticated peer via `@on_inbound_cer`,
/// falling back to the tenant's configured identity when no handler exists.
fn resolve_cer_identity(
    engine: &Arc<ScriptEngine>,
    identities: &TenantIdentities,
    acl_match: &AclMatch,
    asserted: &str,
    peer_addr: SocketAddr,
) -> CerDecision {
    let fallback = || tenant_identity(identities, acl_match);

    crate::script::attach::attach(|python| {
        let state = engine.state();
        let handlers = state.handlers_for(&HandlerKind::DiameterOnInboundCer);
        let Some(handler) = handlers.first() else {
            return fallback();
        };
        let call = handler.callable.bind(python).call1((
            peer_addr.ip().to_string(),
            acl_match.peer.as_str(),
            asserted,
        ));
        let returned = match call {
            Ok(value) => {
                if handler.is_async {
                    match run_coroutine_value(python, &value) {
                        Ok(resolved) => resolved.into_bound(python),
                        Err(error) => {
                            warn!(%error, "Diameter server: async on_inbound_cer failed");
                            return fallback();
                        }
                    }
                } else {
                    value
                }
            }
            Err(error) => {
                warn!(%error, "Diameter server: on_inbound_cer failed");
                return fallback();
            }
        };
        if returned.is_none() {
            return CerDecision::Reject(dictionary::DIAMETER_UNKNOWN_PEER);
        }
        match returned.extract::<(String, String)>() {
            Ok((origin_host, origin_realm)) => CerDecision::Accept {
                origin_host,
                origin_realm,
            },
            Err(_) => {
                warn!("Diameter server: on_inbound_cer must return (origin_host, origin_realm) or None");
                fallback()
            }
        }
    })
}

/// Dispatch a single inbound request to `@diameter.on_request`, ship the
/// answer back, then fire `@diameter.on_request_completed`.
///
/// Shared by the Diameter server listener, outbound serving connections, AND the legacy
/// `diameter.peers` inbound path (dispatcher.rs) — one inbound model for every
/// connection type and every application.
pub(crate) async fn dispatch_request(
    engine: Arc<ScriptEngine>,
    inbound_peer: Arc<DiameterPeer>,
    incoming: IncomingRequest,
    peer_info: PyInboundPeer,
    local_origin_host: String,
    local_origin_realm: String,
) {
    // A Re-Auth-Request or Abort-Session-Request for one of siphon's own Ro
    // sessions is answered by the session (RFC 8506 §5.5), never by a script:
    // the session state it acts on is Rust's. Anything else — including a RAR
    // for a session a script opened with the raw `diameter.ro_ccr_*` calls —
    // goes on to `@diameter.on_request` as before.
    if let Some(wire) =
        crate::dispatcher::ro_answer_ocs_request(&incoming, &local_origin_host, &local_origin_realm)
    {
        if let Err(error) = inbound_peer.send_response(wire).await {
            tracing::warn!(error = %error, "ro: could not send the answer to the charging system");
        }
        return;
    }
    let start = Instant::now();
    // Counted while it is served: the pending-request depth a reporting node
    // derives its overload from.
    let _serving = crate::diameter::overload::track_inflight();
    // Captured before `incoming` moves into the handler closure below.
    let command_code = incoming.command_code;
    let request_features = crate::diameter::overload::request_features(&incoming.raw);

    // Above the admission limit the answer is 3004 and the OC-OLR, made here:
    // the request never reaches the Python executor.
    if crate::diameter::overload::over_admission_limit() {
        shed_too_busy(
            &inbound_peer,
            &incoming,
            (&local_origin_host, &local_origin_realm),
            "admission_limit",
            start,
        )
        .await;
        return;
    }

    // A request with a native handler is answered there, without the script.
    let inbound = native::dispatch::Inbound {
        peer: &inbound_peer,
        peer_name: &peer_info.name,
        tenant: &peer_info.tenant,
        origin: (&local_origin_host, &local_origin_realm),
    };
    let served = native::dispatch::serve(inbound, incoming, request_features, start).await;
    let native::dispatch::Served::Script(incoming) = served else {
        return;
    };

    // Build the answer (and keep the Py request/answer for the completed hook)
    // on the Python executor. An `async def` handler that awaits — at any of
    // the three stages — ends that job instead of holding its worker: its
    // coroutine stays on an asyncio driver, this task awaits it with nothing
    // attached, and the stage continues as a new job. Awaiting therefore costs
    // a pending coroutine, not an executor thread.
    let engine_for_handler = Arc::clone(&engine);
    let join = crate::script::py_executor::try_run(move || -> DispatchStep {
        pyo3::Python::attach(|python| {
            match build_answer_via_handler(
                python,
                &engine_for_handler,
                &incoming,
                &peer_info,
                &local_origin_host,
                &local_origin_realm,
            ) {
                AnswerStart::Done(outcome) => {
                    reply_stage(python, &engine_for_handler.state(), outcome, 0)
                }
                AnswerStart::Awaiting(pending, suspended) => {
                    DispatchStep::AwaitingRequestHandler { pending, suspended }
                }
                AnswerStart::Refused => DispatchStep::Refused {
                    incoming,
                    origin: (local_origin_host, local_origin_realm),
                },
            }
        })
    })
    .await;

    let mut step = match join {
        // Every asyncio driver was full (`script.direct_dispatch`): the
        // handler never ran, and the request is answered 3004 as one the
        // admission limit sheds.
        Ok(DispatchStep::Refused { incoming, origin }) => {
            shed_too_busy(
                &inbound_peer,
                &incoming,
                (&origin.0, &origin.1),
                "runner_admission",
                start,
            )
            .await;
            return;
        }
        Ok(step) => step,
        Err(_panic) => {
            warn!("Diameter server: dispatch task panicked");
            return;
        }
    };
    let outcome = loop {
        let resumed = match step {
            DispatchStep::Answered(outcome) => break outcome,
            // Only the request handler is refused, and that was answered above.
            DispatchStep::Refused { .. } => return,
            DispatchStep::AwaitingRequestHandler { pending, suspended } => {
                let result = pending.wait().await;
                let engine = Arc::clone(&engine);
                crate::script::py_executor::run_queued(move || {
                    pyo3::Python::attach(|python| {
                        let outcome = suspended.finish(python, result);
                        reply_stage(python, &engine.state(), outcome, 0)
                    })
                })
                .await
            }
            DispatchStep::AwaitingReplyHandler {
                pending,
                script,
                outcome,
                next,
            } => {
                let result = pending.wait().await;
                crate::script::py_executor::run_queued(move || {
                    pyo3::Python::attach(|python| {
                        if let Err(error) = result {
                            warn!(error = %crate::script::error_report::describe(python, &error), "Diameter server: async on_reply failed");
                        }
                        reply_stage(python, &script, outcome, next)
                    })
                })
                .await
            }
        };
        step = match resumed {
            Ok(step) => step,
            Err(_panic) => {
                warn!("Diameter server: dispatch task panicked");
                return;
            }
        };
    };

    // Read the label off the final wire before it moves into the send. Counted
    // whether or not the write succeeds: the request was received, dispatched
    // and answered, and a send failure is a transport problem recorded
    // separately rather than a reason to lose the transaction.
    let result_label = emitted_answer_result_label(&outcome.wire);

    // The overload this node reports, to a requester that advertised DOIC.
    let wire = crate::diameter::overload::annotate_answer(request_features, outcome.wire);
    if let Err(error) = inbound_peer.send_response(wire).await {
        warn!(%error, "Diameter server: failed to send answer upstream");
    }

    // The server-side twin of the client-side request/answer/latency trio. A
    // node in a DRA or HSS role carried none of its inbound load in any metric
    // before this — `diameter_requests_total` counts only what siphon sends.
    let path = crate::metrics::DIAMETER_PATH_SCRIPT;
    crate::metrics::record_diameter_inbound(command_code, result_label, start.elapsed(), path);

    // Post-answer hook (best-effort).
    let latency_us = start.elapsed().as_micros() as u64;
    if let (Some(request_py), Some(answer_py)) = (outcome.request_py, outcome.answer_py) {
        let engine = Arc::clone(&engine);
        let mut step = crate::script::py_executor::run(move || {
            pyo3::Python::attach(|python| {
                run_on_request_completed(
                    python,
                    &engine.state(),
                    CompletedHook {
                        request_py,
                        answer_py,
                        latency_us,
                    },
                    0,
                )
            })
        })
        .await;
        while let CompletedStep::Awaiting {
            pending,
            script,
            hook,
            next,
        } = step
        {
            let result = pending.wait().await;
            let resumed = crate::script::py_executor::run_queued(move || {
                pyo3::Python::attach(|python| {
                    if let Err(error) = result {
                        warn!(%error, "Diameter server: async on_request_completed failed");
                    }
                    run_on_request_completed(python, &script, hook, next)
                })
            })
            .await;
            step = match resumed {
                Ok(step) => step,
                Err(_panic) => {
                    warn!("Diameter server: on_request_completed task panicked");
                    break;
                }
            };
        }
    }
}

/// Where an inbound request's handling stopped: answered, or waiting for an
/// async handler's coroutine on an asyncio driver.
enum DispatchStep {
    Answered(AnswerOutcome),
    /// `@diameter.on_request` could not be started: no asyncio driver had
    /// room for it. The request comes back, with the identity to answer as,
    /// to be answered 3004.
    Refused {
        incoming: IncomingRequest,
        origin: (String, String),
    },
    /// `@diameter.on_request` is awaiting.
    AwaitingRequestHandler {
        pending: PendingHandler,
        suspended: SuspendedAnswer,
    },
    /// The `@diameter.on_reply` handler before `next` is awaiting.
    AwaitingReplyHandler {
        pending: PendingHandler,
        /// The script the handlers come from, so a reload while one awaits
        /// neither changes nor frees the handlers still to run.
        script: Arc<ScriptState>,
        outcome: AnswerOutcome,
        next: usize,
    },
}

/// Run the `@diameter.on_reply` handlers from index `from` on the answer, then
/// re-serialize it if any ran — unless an async one suspends.
///
/// The handlers rewrite the answer in place before it goes back upstream.
/// Only runs when the request reached a script handler (request/answer Py
/// objects present); siphon's own error answers pass through.
fn reply_stage(
    python: Python<'_>,
    script: &Arc<ScriptState>,
    mut outcome: AnswerOutcome,
    from: usize,
) -> DispatchStep {
    let (Some(request_py), Some(answer_py)) = (&outcome.request_py, &outcome.answer_py) else {
        return DispatchStep::Answered(outcome);
    };
    match run_on_reply(python, script, request_py, answer_py, from) {
        ReplyRun::Done { ran } => {
            if ran {
                if let Ok(wire) = answer_py.borrow(python).to_wire() {
                    outcome.wire = wire;
                }
            }
            DispatchStep::Answered(outcome)
        }
        ReplyRun::Awaiting { pending, next } => DispatchStep::AwaitingReplyHandler {
            pending,
            script: Arc::clone(script),
            outcome,
            next,
        },
    }
}

/// What `@diameter.on_request_completed` is called with.
struct CompletedHook {
    request_py: Py<PyDiameterRequest>,
    answer_py: Py<PyDiameterAnswer>,
    latency_us: u64,
}

/// Where the `@diameter.on_request_completed` handlers stopped.
enum CompletedStep {
    Done,
    /// The handler before `next` is awaiting.
    Awaiting {
        pending: PendingHandler,
        script: Arc<ScriptState>,
        hook: CompletedHook,
        next: usize,
    },
}

/// Run the `@diameter.on_request_completed` handlers from index `from`, until
/// one suspends.
fn run_on_request_completed(
    python: Python<'_>,
    script: &Arc<ScriptState>,
    hook: CompletedHook,
    from: usize,
) -> CompletedStep {
    let handlers = script.handlers_for(&HandlerKind::DiameterOnRequestCompleted);
    for (index, handler) in handlers.iter().enumerate().skip(from) {
        let call = handler.callable.bind(python).call1((
            hook.request_py.bind(python),
            hook.answer_py.bind(python),
            hook.latency_us,
        ));
        match call {
            // The request was admitted and answered: its hooks are never
            // refused a place.
            Ok(value) if handler.is_async => {
                match start_handler_coroutine(python, &value, &handler.callable, Admit::Accepted) {
                    Ok(HandlerStart::Finished(_)) => {}
                    Ok(HandlerStart::Suspended(pending)) => {
                        return CompletedStep::Awaiting {
                            pending,
                            script: Arc::clone(script),
                            hook,
                            next: index + 1,
                        };
                    }
                    Ok(HandlerStart::Refused(error)) | Err(error) => {
                        warn!(%error, "Diameter server: async on_request_completed failed")
                    }
                }
            }
            Ok(_) => {}
            Err(error) => warn!(%error, "Diameter server: on_request_completed failed"),
        }
    }
    CompletedStep::Done
}

/// The answer bytes plus optional Py handles for the completed hook.
struct AnswerOutcome {
    wire: Vec<u8>,
    request_py: Option<Py<PyDiameterRequest>>,
    answer_py: Option<Py<PyDiameterAnswer>>,
}

/// Invoke `@diameter.on_request` and produce the answer wire bytes.
///
/// Three failure answers, and the peer is meant to be able to tell them apart:
///
/// - **3002 DIAMETER_UNABLE_TO_DELIVER** — there is no route for this request.
///   No handler matched its (application, command), or the handler that did
///   deliberately returned `None`. Both are "nothing here serves this".
/// - **5012 DIAMETER_UNABLE_TO_COMPLY** — siphon has a handler and could not
///   carry it out: the handler raised, returned something that is not a
///   `DiameterAnswer`, or produced an answer that would not serialize. This is
///   a fault on siphon's side of the interface, not a decision about the
///   request.
/// - **5014 DIAMETER_INVALID_AVP_LENGTH** — the inbound message did not parse.
///
/// The 3002/5012 split is load-bearing on the Ro path, where a 3002 to a
/// CCR-UPDATE is read as a credit denial and tears the call down: a Python
/// exception in a charging bridge would otherwise drop every live call at its
/// first re-authorisation, with nothing in the answer pointing at the script.
fn build_answer_via_handler(
    python: Python<'_>,
    engine: &Arc<ScriptEngine>,
    incoming: &IncomingRequest,
    peer_info: &PyInboundPeer,
    local_origin_host: &str,
    local_origin_realm: &str,
) -> AnswerStart {
    // Parse the inbound request into the lossless tree.
    let request_msg = match DiameterMsg::from_wire(&incoming.raw) {
        Ok(msg) => msg,
        Err(error) => {
            warn!(%error, "Diameter server: malformed inbound request");
            let stub = stub_message(incoming);
            let answer = forward::build_error_answer(
                &stub,
                local_origin_host,
                local_origin_realm,
                dictionary::DIAMETER_INVALID_AVP_LENGTH,
                "malformed request",
            );
            return AnswerStart::Done(AnswerOutcome {
                wire: answer.to_wire(),
                request_py: None,
                answer_py: None,
            });
        }
    };

    let state = engine.state();
    // Route to the most specific @diameter.on_request handler for this
    // request's (application_id, command_code) — matched by code so the
    // vocabulary stays consistent with decoration-time validation.
    let selected =
        select_request_handler(&state, request_msg.application_id, request_msg.command_code);
    let answer_with = |result_code: u32, error_message: &str| {
        forward::build_error_answer(
            &request_msg,
            local_origin_host,
            local_origin_realm,
            result_code,
            error_message,
        )
    };
    // No route: nothing serves this request. Kept for the two cases that
    // genuinely mean that, and not used for a handler that failed.
    let no_route_answer = || {
        answer_with(
            dictionary::DIAMETER_UNABLE_TO_DELIVER,
            "no on_request handler",
        )
    };
    // siphon has a handler and could not carry it out. `reason` names which of
    // the ways, so the peer's log says more than "5012".
    let cannot_comply = |reason: &str| answer_with(dictionary::DIAMETER_UNABLE_TO_COMPLY, reason);

    let Some(handler) = selected else {
        let answer = no_route_answer();
        return AnswerStart::Done(AnswerOutcome {
            wire: answer.to_wire(),
            request_py: None,
            answer_py: None,
        });
    };

    // Build the PyDiameterRequest and hand it to the script.
    let request = PyDiameterRequest::new(
        request_msg.clone(),
        peer_info.clone(),
        local_origin_host.to_string(),
        local_origin_realm.to_string(),
    );
    let request_py = match Py::new(python, request) {
        Ok(handle) => handle,
        Err(error) => {
            // A handler was selected, so this is not "no route" — siphon could
            // not build the object to hand it.
            error!(%error, "Diameter server: failed to build request object");
            let answer = cannot_comply("could not build the request object");
            return AnswerStart::Done(AnswerOutcome {
                wire: answer.to_wire(),
                request_py: None,
                answer_py: None,
            });
        }
    };

    let handler_callable = handler.callable.bind(python);
    let resolved = match handler_callable.call1((request_py.bind(python),)) {
        Ok(value) if handler.is_async => {
            match start_handler_coroutine(python, &value, &handler.callable, Admit::Bounded) {
                Ok(HandlerStart::Finished(resolved)) => Ok(resolved),
                Ok(HandlerStart::Refused(refused)) => {
                    tracing::debug!(%refused, "Diameter server: on_request handler refused; answering 3004");
                    return AnswerStart::Refused;
                }
                Ok(HandlerStart::Suspended(pending)) => {
                    return AnswerStart::Awaiting(
                        pending,
                        SuspendedAnswer {
                            request_msg,
                            request_py,
                            handler_callable: handler_callable.clone().unbind(),
                            local_origin_host: local_origin_host.to_string(),
                            local_origin_realm: local_origin_realm.to_string(),
                        },
                    );
                }
                Err(error) => Err(HandlerFailure::Coroutine(error)),
            }
        }
        Ok(value) => Ok(value.unbind()),
        Err(error) => Err(HandlerFailure::Call(error)),
    };
    AnswerStart::Done(finish_answer(
        python,
        &request_msg,
        request_py,
        handler_callable,
        resolved,
        local_origin_host,
        local_origin_realm,
    ))
}

/// What became of the request handler's answer: built here, or awaited on an
/// asyncio driver.
enum AnswerStart {
    Done(AnswerOutcome),
    Awaiting(PendingHandler, SuspendedAnswer),
    /// No asyncio driver had room for the handler: the request is to be
    /// answered DIAMETER_TOO_BUSY.
    Refused,
}

#[cfg(test)]
impl AnswerStart {
    /// The answer built in place: off an executor worker, which is where tests
    /// call this, a coroutine is waited for rather than suspended.
    fn into_done(self) -> AnswerOutcome {
        match self {
            AnswerStart::Done(outcome) => outcome,
            AnswerStart::Awaiting(..) => panic!("a handler suspended off an executor worker"),
            AnswerStart::Refused => panic!("a handler was refused off an executor worker"),
        }
    }
}

/// How an `@diameter.on_request` handler failed: raising when called, or in
/// its coroutine.
enum HandlerFailure {
    Call(PyErr),
    Coroutine(PyErr),
}

/// What building the answer needs once an awaiting request handler settles.
struct SuspendedAnswer {
    request_msg: DiameterMsg,
    request_py: Py<PyDiameterRequest>,
    handler_callable: Py<PyAny>,
    local_origin_host: String,
    local_origin_realm: String,
}

impl SuspendedAnswer {
    /// Build the answer from the handler's settled coroutine.
    fn finish(self, python: Python<'_>, result: PyResult<Py<PyAny>>) -> AnswerOutcome {
        finish_answer(
            python,
            &self.request_msg,
            self.request_py,
            self.handler_callable.bind(python),
            result.map_err(HandlerFailure::Coroutine),
            &self.local_origin_host,
            &self.local_origin_realm,
        )
    }
}

/// Turn what the request handler returned — or how it failed — into the answer.
fn finish_answer(
    python: Python<'_>,
    request_msg: &DiameterMsg,
    request_py: Py<PyDiameterRequest>,
    handler_callable: &Bound<'_, PyAny>,
    resolved: Result<Py<PyAny>, HandlerFailure>,
    local_origin_host: &str,
    local_origin_realm: &str,
) -> AnswerOutcome {
    let answer_with = |result_code: u32, error_message: &str| {
        forward::build_error_answer(
            request_msg,
            local_origin_host,
            local_origin_realm,
            result_code,
            error_message,
        )
    };
    let no_route_answer = || {
        answer_with(
            dictionary::DIAMETER_UNABLE_TO_DELIVER,
            "no on_request handler",
        )
    };
    let cannot_comply = |reason: &str| answer_with(dictionary::DIAMETER_UNABLE_TO_COMPLY, reason);

    let resolved = match resolved {
        Ok(value) => value.into_bound(python),
        Err(HandlerFailure::Coroutine(error)) => {
            error!(
                handler = %handler_name(handler_callable),
                error = %crate::script::error_report::describe(python, &error),
                "Diameter server: async on_request handler raised; answering 5012"
            );
            let answer = cannot_comply("on_request handler raised");
            return AnswerOutcome {
                wire: answer.to_wire(),
                request_py: Some(request_py),
                answer_py: None,
            };
        }
        Err(HandlerFailure::Call(error)) => {
            error!(
                handler = %handler_name(handler_callable),
                error = %crate::script::error_report::describe(python, &error),
                "Diameter server: on_request handler raised; answering 5012"
            );
            let answer = cannot_comply("on_request handler raised");
            return AnswerOutcome {
                wire: answer.to_wire(),
                request_py: Some(request_py),
                answer_py: None,
            };
        }
    };

    // `None` is a decision — the handler declined the request — so it keeps the
    // no-route answer. A return value of the wrong type is not a decision.
    let answer_py: Py<PyDiameterAnswer> = if resolved.is_none() {
        let answer = no_route_answer();
        match Py::new(python, PyDiameterAnswer::from_msg(answer)) {
            Ok(handle) => handle,
            Err(_) => {
                return AnswerOutcome {
                    wire: no_route_answer().to_wire(),
                    request_py: Some(request_py),
                    answer_py: None,
                }
            }
        }
    } else {
        match resolved.cast::<PyDiameterAnswer>() {
            Ok(answer_bound) => answer_bound.clone().unbind(),
            Err(_) => {
                error!(
                    handler = %handler_name(handler_callable),
                    "Diameter server: on_request must return a DiameterAnswer or None; answering 5012"
                );
                let answer = cannot_comply("on_request returned a non-answer");
                match Py::new(python, PyDiameterAnswer::from_msg(answer)) {
                    Ok(handle) => handle,
                    Err(_) => {
                        return AnswerOutcome {
                            wire: cannot_comply("on_request returned a non-answer").to_wire(),
                            request_py: Some(request_py),
                            answer_py: None,
                        }
                    }
                }
            }
        }
    };

    let wire = match answer_py.borrow(python).to_wire() {
        Ok(bytes) => bytes,
        Err(error) => {
            error!(
                handler = %handler_name(handler_callable),
                %error,
                "Diameter server: failed to serialize the answer; answering 5012"
            );
            cannot_comply("answer could not be serialized").to_wire()
        }
    };

    AnswerOutcome {
        wire,
        request_py: Some(request_py),
        answer_py: Some(answer_py),
    }
}

/// Where the `@diameter.on_reply` handlers stopped.
enum ReplyRun {
    /// Every handler from the start index has returned; `ran` says whether
    /// any handler ran at all, so the caller can skip a redundant
    /// re-serialization when none are registered.
    Done { ran: bool },
    /// The handler before `next` is awaiting.
    Awaiting {
        pending: PendingHandler,
        next: usize,
    },
}

/// Invoke the `@diameter.on_reply` handlers from index `from` on the answer
/// before it goes upstream, letting the script rewrite AVPs in place (topology
/// hiding, Origin-Host/Result-Code mapping). The handler's return value is
/// ignored — it mutates `answer_py`.
fn run_on_reply(
    python: Python<'_>,
    script: &ScriptState,
    request_py: &Py<PyDiameterRequest>,
    answer_py: &Py<PyDiameterAnswer>,
    from: usize,
) -> ReplyRun {
    // A handler before `from` already ran, before an await.
    let mut ran = from > 0;
    let handlers = script.handlers_for(&HandlerKind::DiameterOnReply);
    for (index, handler) in handlers.iter().enumerate().skip(from) {
        ran = true;
        match handler
            .callable
            .bind(python)
            .call1((request_py.bind(python), answer_py.bind(python)))
        {
            // The request was admitted: its reply handlers are never refused.
            Ok(value) if handler.is_async => {
                match start_handler_coroutine(python, &value, &handler.callable, Admit::Accepted) {
                    Ok(HandlerStart::Finished(_)) => {}
                    Ok(HandlerStart::Suspended(pending)) => {
                        return ReplyRun::Awaiting {
                            pending,
                            next: index + 1,
                        };
                    }
                    Ok(HandlerStart::Refused(error)) | Err(error) => {
                        warn!(error = %crate::script::error_report::describe(python, &error), "Diameter server: async on_reply failed");
                    }
                }
            }
            Ok(_) => {}
            Err(error) => {
                warn!(error = %crate::script::error_report::describe(python, &error), "Diameter server: on_reply handler raised")
            }
        }
    }
    ReplyRun::Done { ran }
}

/// Pick the single best `@diameter.on_request` handler for an inbound
/// request's `(application_id, command_code)`. A request is answered by at most
/// one handler, so the **most specific** filter wins: `App:CMD` (2) > `CMD` (1)
/// > catch-all (0). Ties resolve to the earliest-registered handler.
fn select_request_handler(
    state: &ScriptState,
    application_id: u32,
    command_code: u32,
) -> Option<&HandlerEntry> {
    let mut best: Option<(u8, &HandlerEntry)> = None;
    for (filter, handler) in state.diameter_request_handlers() {
        if let Some(score) = request_filter_score(filter, application_id, command_code) {
            // Strict `>` keeps the earliest-registered handler on ties.
            if best.is_none_or(|(best_score, _)| score > best_score) {
                best = Some((score, handler));
            }
        }
    }
    best.map(|(_, handler)| handler)
}

/// The script author's name for a handler, for the log line when it fails.
///
/// `__qualname__` names the `def` as written; `__name__` covers a callable that
/// has no qualname (a functools wrapper, a callable object). Read only on the
/// failure paths — "which of my handlers raised" is unanswerable from
/// `(application, command)` alone once a script registers several, and that was
/// the whole difficulty in tracing a bridge exception back to its script.
///
/// The twin of [`crate::script::async_pool`]'s `coroutine_name`, which does the
/// same for the coroutine-timeout line.
fn handler_name(callable: &Bound<'_, PyAny>) -> String {
    callable
        .getattr("__qualname__")
        .and_then(|value| value.extract::<String>())
        .or_else(|_| {
            callable
                .getattr("__name__")
                .and_then(|value| value.extract::<String>())
        })
        .unwrap_or_else(|_| "<unknown>".to_string())
}

/// Score a `@diameter.on_request` filter against an inbound request's
/// `(application_id, command_code)`, or `None` if it doesn't match. Resolves
/// tokens via `command_code_by_name` / `app_id_by_name` — the same vocabulary
/// `@on_request(...)` validates with — so validation and dispatch never drift.
fn request_filter_score(
    filter: Option<&str>,
    application_id: u32,
    command_code: u32,
) -> Option<u8> {
    let Some(filter) = filter else {
        return Some(0); // catch-all
    };
    let (app_token, commands) = split_request_filter(filter);
    // A name is read in the application the filter names: "Sy:SNR" is Sy's
    // Spending-Status-Notification, a bare "SNR" is Sh's.
    let filter_application = match app_token {
        Some(app) => match dictionary::app_id_by_name(app) {
            Some((_, app_id)) if app_id == application_id => app_id,
            _ => return None,
        },
        None => 0,
    };
    let command_matches = commands.split('|').any(|token| {
        dictionary::command_code_in_application(filter_application, token.trim())
            == Some(command_code)
    });
    if !command_matches {
        return None;
    }
    Some(if app_token.is_some() { 2 } else { 1 })
}

/// Split a `@diameter.on_request` filter into the application it names, if
/// any, and its command list: `"App:CMD|CMD"` or `"CMD|CMD"`.
fn split_request_filter(filter: &str) -> (Option<&str>, &str) {
    match filter.split_once(':') {
        Some((app, commands)) => (Some(app.trim()), commands),
        None => (None, filter),
    }
}

/// Minimal tree carrying just the header fields of a malformed inbound request,
/// so an error answer can echo its command/app/hbh/e2e.
fn stub_message(incoming: &IncomingRequest) -> DiameterMsg {
    DiameterMsg {
        flags: crate::diameter::codec::FLAG_REQUEST | crate::diameter::codec::FLAG_PROXIABLE,
        command_code: incoming.command_code,
        application_id: incoming.application_id,
        hop_by_hop: incoming.hop_by_hop,
        end_to_end: incoming.end_to_end,
        avps: vec![Avp::utf8(dictionary::avp::SESSION_ID, 0, "")],
    }
}

#[cfg(test)]
mod served_applications_tests {
    use super::*;

    const S6A: (u32, u32) = (dictionary::VENDOR_3GPP, dictionary::S6A_APP_ID);
    const CX: (u32, u32) = (dictionary::VENDOR_3GPP, dictionary::CX_APP_ID);
    const RF: (u32, u32) = (0, dictionary::RF_APP_ID);
    const RELAY: (u32, u32) = (0, dictionary::RELAY_APP_ID);

    fn engine(handlers: &str) -> Arc<ScriptEngine> {
        let source = format!("{ON_REQUEST}{handlers}");
        Arc::new(ScriptEngine::new_embedded(&source).expect("the test script should compile"))
    }

    fn served(configured: &[(u32, u32)], source: &str) -> Vec<(u32, u32)> {
        served_applications(configured, &engine(source).state())
    }

    /// What `@diameter.on_request("<filter>")` does. The decorator that takes
    /// a filter belongs to the namespace installed once `diameter:` is
    /// configured, which an embedded test script does not have, so the scripts
    /// below make the same registry call themselves.
    const ON_REQUEST: &str = concat!(
        "import _siphon_registry\n",
        "def on_request(filter=None):\n",
        "    def decorator(handler):\n",
        "        _siphon_registry.register('diameter.on_request', filter, handler, False)\n",
        "        return handler\n",
        "    return decorator\n",
    );

    #[test]
    fn non3gpp_handler_filters_advertise_only_their_own_applications() {
        let source = "@on_request('SWx:MAR')\ndef mar(req): return req.answer(2001)\n@on_request('S6b:ASR')\ndef asr(req): return req.answer(2001)\n@on_request('SWm:DER')\ndef der(req): return req.answer(2001)\n";
        let mut applications = served(&[], source);
        applications.sort_unstable();
        assert_eq!(
            applications,
            vec![(10415, 16777264), (10415, 16777265), (10415, 16777272)]
        );
    }

    const HSS_HANDLERS: &str = concat!(
        "@on_request('s6a:AIR')\n",
        "def on_air(request):\n",
        "    return request.answer(2001)\n",
        "@on_request('S6a:ULR|purge-ue')\n",
        "def on_ulr(request):\n",
        "    return request.answer(2001)\n",
        "@on_request('Rf:ACR')\n",
        "def on_acr(request):\n",
        "    return request.answer(2001)\n",
    );

    const CATCH_ALL_HANDLERS: &str = concat!(
        "@on_request()\n",
        "def relay(request):\n",
        "    return None\n",
        "@on_request('RAR')\n",
        "def on_rar(request):\n",
        "    return request.answer(2001)\n",
    );

    #[test]
    fn filters_naming_an_application_are_served_once_each() {
        assert_eq!(served(&[], HSS_HANDLERS), vec![S6A, RF]);
    }

    #[test]
    fn a_zn_filter_makes_the_node_a_zn_server() {
        let handlers = concat!(
            "@on_request('Zn:BIR')\n",
            "def on_bir(request):\n",
            "    return request.answer(2001)\n",
        );
        assert_eq!(served(&[], handlers), vec![(10415, 16_777_220)]);
    }

    #[test]
    fn a_sy_filter_makes_the_node_a_sy_server_or_client() {
        let handlers = concat!(
            "@on_request('sy:SNR')\n",
            "def on_snr(request):\n",
            "    return request.answer(2001)\n",
            "@on_request('Sy:SLR|STR')\n",
            "def on_slr(request):\n",
            "    return request.answer(2001)\n",
        );
        assert_eq!(served(&[], handlers), vec![(10415, 16_777_302)]);
    }

    #[test]
    fn an_s13_filter_makes_the_node_an_s13_server() {
        let handlers = concat!(
            "@on_request('S13:ECR')\n",
            "def on_ecr(request):\n",
            "    return request.answer(2001)\n",
        );
        assert_eq!(served(&[], handlers), vec![(10415, 16_777_252)]);
    }

    #[test]
    fn bare_and_catch_all_filters_name_no_application() {
        // Not "every application the dictionary knows": nothing at all.
        assert!(served(&[], CATCH_ALL_HANDLERS).is_empty());
    }

    #[test]
    fn configured_applications_come_first_and_are_not_repeated() {
        assert_eq!(served(&[CX, S6A], HSS_HANDLERS), vec![CX, S6A, RF]);
        assert_eq!(served(&[RELAY], CATCH_ALL_HANDLERS), vec![RELAY]);
    }

    #[test]
    fn each_tenant_gets_its_own_configured_list_and_the_shared_script() {
        let mut tenants = indexmap::IndexMap::new();
        tenants.insert(
            "alpha".to_string(),
            crate::config::DiameterTenant {
                applications: vec![crate::config::DiameterAdvertisedApplication::Application(
                    crate::config::DiameterApplication::Cx,
                )],
                ..Default::default()
            },
        );
        tenants.insert("beta".to_string(), crate::config::DiameterTenant::default());
        let applications = tenant_applications(&tenants, &engine(HSS_HANDLERS));
        assert_eq!(applications("alpha"), vec![CX, S6A, RF]);
        assert_eq!(applications("beta"), vec![S6A, RF]);
        // A tenant the config does not know still serves what the script names.
        assert_eq!(applications("gamma"), vec![S6A, RF]);
    }
}

#[cfg(test)]
mod emitted_label_tests {
    use super::*;
    use crate::diameter::codec::encode_avp_u32;

    /// A minimal well-formed CCA carrying the given top-level AVPs.
    fn answer_wire(avps: Vec<u8>) -> Vec<u8> {
        let mut wire = Vec::with_capacity(20 + avps.len());
        wire.push(1); // version
        wire.extend_from_slice(&((20 + avps.len()) as u32).to_be_bytes()[1..]);
        wire.push(0); // flags: answer (R-bit clear)
        wire.extend_from_slice(&272u32.to_be_bytes()[1..]); // CCA
        wire.extend_from_slice(&4u32.to_be_bytes()); // application id
        wire.extend_from_slice(&7u32.to_be_bytes()); // hop-by-hop
        wire.extend_from_slice(&8u32.to_be_bytes()); // end-to-end
        wire.extend_from_slice(&avps);
        wire
    }

    #[test]
    fn a_base_result_code_labels_itself() {
        let wire = answer_wire(encode_avp_u32(dictionary::avp::RESULT_CODE, 4012));
        assert_eq!(emitted_answer_result_label(&wire), "4012");
    }

    #[test]
    fn a_nested_experimental_result_keeps_its_namespace() {
        // Cx/Sh/Rx answers report through Experimental-Result instead of the
        // base code, so without this the whole 3GPP failure space would be
        // labelled "none" on the server side.
        let mut children = encode_avp_u32(dictionary::avp::VENDOR_ID, dictionary::VENDOR_3GPP);
        children.extend_from_slice(&encode_avp_u32(
            dictionary::avp::EXPERIMENTAL_RESULT_CODE,
            5001,
        ));
        // The vendor-flagged encoding, which is what a 3GPP peer actually
        // sends — and the case a `(code, vendor)` match would have missed,
        // since the group is a base AVP whose contents are vendor-specific.
        let group = crate::diameter::codec::encode_avp_grouped_3gpp(
            dictionary::avp::EXPERIMENTAL_RESULT,
            &children,
        );
        let wire = answer_wire(group);
        assert_eq!(emitted_answer_result_label(&wire), "exp:5001");
    }

    #[test]
    fn an_answer_with_no_result_code_is_labelled_none() {
        let wire = answer_wire(Vec::new());
        assert_eq!(emitted_answer_result_label(&wire), "none");
        // And garbage never panics or mints a label.
        assert_eq!(emitted_answer_result_label(&[0u8; 4]), "none");
    }

    #[test]
    fn the_no_handler_fallback_is_labelled_3002() {
        // siphon's own "no on_request handler matched" answer. This is the
        // series that says the gap is in the script rather than at the peer,
        // and nothing else records it.
        let wire = answer_wire(encode_avp_u32(
            dictionary::avp::RESULT_CODE,
            dictionary::DIAMETER_UNABLE_TO_DELIVER,
        ));
        assert_eq!(emitted_answer_result_label(&wire), "3002");
    }
}

#[cfg(test)]
mod filter_tests {
    use super::*;
    use crate::diameter::dictionary;

    #[test]
    fn request_filter_score_keeps_gx_and_ro_credit_control_apart() {
        // Credit-Control (272) is one command code on two applications: Ro
        // (RFC 4006, application 4) and Gx (TS 29.212, application 16777238).
        // The application id in the header is the only thing that tells them
        // apart, so an app-qualified filter must match on it.
        let gx = dictionary::GX_APP_ID;
        let ro = dictionary::RO_APP_ID;
        let ccr = dictionary::CMD_CREDIT_CONTROL;
        let rar = dictionary::CMD_RE_AUTH;

        assert_eq!(request_filter_score(Some("Gx:CCR"), gx, ccr), Some(2));
        assert_eq!(request_filter_score(Some("Gx:CCR"), ro, ccr), None);
        assert_eq!(request_filter_score(Some("Ro:CCR"), ro, ccr), Some(2));
        assert_eq!(request_filter_score(Some("Ro:CCR"), gx, ccr), None);
        // Case and whitespace tolerance, as for every other application.
        assert_eq!(request_filter_score(Some(" gx : ccr "), gx, ccr), Some(2));
        // Re-Auth (258) is shared with Rx in the same way.
        assert_eq!(request_filter_score(Some("Gx:RAR"), gx, rar), Some(2));
        assert_eq!(
            request_filter_score(Some("Gx:RAR"), dictionary::RX_APP_ID, rar),
            None
        );
        assert_eq!(request_filter_score(Some("Rx:RAR"), gx, rar), None);
        // A bare command still matches either application, at lower
        // specificity than the app-qualified form.
        assert_eq!(request_filter_score(Some("CCR"), gx, ccr), Some(1));
        assert_eq!(request_filter_score(Some("CCR"), ro, ccr), Some(1));
    }

    #[test]
    fn request_filter_score_keeps_zh_and_cx_multimedia_auth_apart() {
        // Multimedia-Auth (303) is one command code on two applications: Cx
        // (TS 29.229) and Zh (TS 29.109 clause 6.1, "the same Command-Code
        // value 303"). Bootstrapping-Info (310) is Zn's own.
        let zh = 16_777_221;
        let zn = 16_777_220;
        let cx = dictionary::CX_APP_ID;
        let mar = dictionary::CMD_MULTIMEDIA_AUTH;

        assert_eq!(request_filter_score(Some("Zh:MAR"), zh, mar), Some(2));
        assert_eq!(request_filter_score(Some("Zh:MAR"), cx, mar), None);
        assert_eq!(request_filter_score(Some("Cx:MAR"), zh, mar), None);
        assert_eq!(request_filter_score(Some("Cx:MAR"), cx, mar), Some(2));
        assert_eq!(request_filter_score(Some("Zn:BIR"), zn, 310), Some(2));
        assert_eq!(
            request_filter_score(Some(" zn : bootstrapping-info "), zn, 310),
            Some(2)
        );
        assert_eq!(request_filter_score(Some("Zn:BIR"), zh, 310), None);
        assert_eq!(request_filter_score(Some("BIR"), zn, 310), Some(1));
    }

    #[test]
    fn request_filter_score_finds_the_s13_identity_check() {
        let s13 = dictionary::S13_APP_ID;
        let s6a = dictionary::S6A_APP_ID;
        assert_eq!(request_filter_score(Some("S13:ECR"), s13, 324), Some(2));
        assert_eq!(request_filter_score(Some("s13:ECR"), s13, 324), Some(2));
        assert_eq!(
            request_filter_score(Some("S13:ME-Identity-Check"), s13, 324),
            Some(2)
        );
        assert_eq!(request_filter_score(Some("S13:ECR"), s6a, 324), None);
        assert_eq!(request_filter_score(Some("ECR"), s13, 324), Some(1));
    }

    #[test]
    fn request_filter_score_reads_snr_by_its_application() {
        let sy = dictionary::SY_APP_ID;
        let sh = dictionary::SH_APP_ID;
        let sy_snr = dictionary::CMD_SPENDING_STATUS_NOTIFICATION;
        let sh_snr = dictionary::CMD_SH_SUBSCRIBE_NOTIFICATIONS;
        assert_eq!((sy_snr, sh_snr), (8_388_636, 308));

        assert_eq!(request_filter_score(Some("Sy:SNR"), sy, sy_snr), Some(2));
        assert_eq!(request_filter_score(Some("sy:snr"), sy, sy_snr), Some(2));
        assert_eq!(request_filter_score(Some("Sy:SNR"), sh, sh_snr), None);
        assert_eq!(request_filter_score(Some("Sy:SNR"), sy, sh_snr), None);
        assert_eq!(request_filter_score(Some("Sh:SNR"), sh, sh_snr), Some(2));
        assert_eq!(request_filter_score(Some("Sh:SNR"), sy, sy_snr), None);
        // A bare SNR is still Sh's.
        assert_eq!(request_filter_score(Some("SNR"), sh, sh_snr), Some(1));
        assert_eq!(request_filter_score(Some("SNR"), sy, sy_snr), None);
        // The other Sy commands, alone and in a list.
        assert_eq!(
            request_filter_score(Some("sy:SLR"), sy, dictionary::CMD_SPENDING_LIMIT),
            Some(2)
        );
        assert_eq!(
            request_filter_score(Some("sy:STR"), sy, dictionary::CMD_SESSION_TERMINATION),
            Some(2)
        );
        assert_eq!(
            request_filter_score(Some("Sy:SLR|SNR|STR"), sy, sy_snr),
            Some(2)
        );
        assert_eq!(
            request_filter_score(Some("sy:STR"), dictionary::GX_APP_ID, 275),
            None
        );
    }

    #[test]
    fn request_filter_score_specificity() {
        let s6a = dictionary::S6A_APP_ID;
        let ulr = dictionary::CMD_UPDATE_LOCATION;
        let air = dictionary::CMD_AUTHENTICATION_INFORMATION;

        // Catch-all matches anything at the lowest score.
        assert_eq!(request_filter_score(None, s6a, ulr), Some(0));
        // Bare command (any app) → 1; non-matching command → None.
        assert_eq!(request_filter_score(Some("ULR"), s6a, ulr), Some(1));
        assert_eq!(request_filter_score(Some("ULR"), s6a, air), None);
        // App-qualified → 2, and only for the right app.
        assert_eq!(request_filter_score(Some("S6a:ULR"), s6a, ulr), Some(2));
        assert_eq!(
            request_filter_score(Some("S6a:ULR"), dictionary::CX_APP_ID, ulr),
            None
        );
        // Pipe sets + case/whitespace tolerance.
        assert_eq!(request_filter_score(Some("ULR|AIR"), s6a, air), Some(1));
        assert_eq!(
            request_filter_score(Some(" s6a : ulr | air "), s6a, air),
            Some(2)
        );
    }

    #[test]
    fn request_filter_score_is_case_insensitive() {
        // App + command tokens lowercase through the dictionary, so any case
        // works: S6A / S6a / s6a and ULR / ulr all resolve identically.
        let s6a = dictionary::S6A_APP_ID;
        let ulr = dictionary::CMD_UPDATE_LOCATION;
        for filter in ["S6A:ULR", "S6a:ulr", "s6a:ULR", "s6a:ulr", "S6A:UlR"] {
            assert_eq!(
                request_filter_score(Some(filter), s6a, ulr),
                Some(2),
                "{filter}"
            );
        }
        for filter in ["ULR", "ulr", "Ulr"] {
            assert_eq!(
                request_filter_score(Some(filter), s6a, ulr),
                Some(1),
                "{filter}"
            );
        }
    }

    #[test]
    fn request_filter_score_disambiguates_pur_by_code() {
        // Sh-PUR (307) vs S6a Purge-UE (321): distinct codes, distinct tokens.
        let sh = dictionary::SH_APP_ID;
        let s6a = dictionary::S6A_APP_ID;
        let sh_pur = dictionary::CMD_SH_PROFILE_UPDATE;
        let s6a_pur = dictionary::CMD_PURGE_UE;
        assert_eq!(request_filter_score(Some("Sh:PUR"), sh, sh_pur), Some(2));
        assert_eq!(request_filter_score(Some("Sh:PUR"), s6a, s6a_pur), None);
        assert_eq!(
            request_filter_score(Some("S6a:purge-ue"), s6a, s6a_pur),
            Some(2)
        );
        assert_eq!(request_filter_score(Some("S6a:purge-ue"), sh, sh_pur), None);
    }
}

/// What a failing `@diameter.on_request` answers.
///
/// The peer has to be able to tell "nothing serves this" (3002) from "siphon
/// has a handler and it broke" (5012). On Ro those two mean opposite things: a
/// 3002 to a CCR-UPDATE is a credit denial and the call is torn down, so
/// answering a Python exception with 3002 drops live calls and blames the OCS.
#[cfg(test)]
mod handler_failure_tests {
    use super::*;

    /// A minimal well-formed request (R-bit set) siphon will parse and route.
    fn request_wire(command_code: u32, application_id: u32) -> Vec<u8> {
        let mut wire = Vec::with_capacity(20);
        wire.push(1); // version
        wire.extend_from_slice(&20u32.to_be_bytes()[1..]); // length
        wire.push(0x80); // flags: request
        wire.extend_from_slice(&command_code.to_be_bytes()[1..]);
        wire.extend_from_slice(&application_id.to_be_bytes());
        wire.extend_from_slice(&7u32.to_be_bytes()); // hop-by-hop
        wire.extend_from_slice(&8u32.to_be_bytes()); // end-to-end
        wire
    }

    fn incoming() -> crate::diameter::peer::IncomingRequest {
        incoming_credit_control(dictionary::RO_APP_ID)
    }

    /// An inbound Credit-Control-Request on the given application.
    fn incoming_credit_control(application_id: u32) -> crate::diameter::peer::IncomingRequest {
        incoming_request(application_id, dictionary::CMD_CREDIT_CONTROL)
    }

    /// An inbound request of the given application and command.
    fn incoming_request(
        application_id: u32,
        command_code: u32,
    ) -> crate::diameter::peer::IncomingRequest {
        crate::diameter::peer::IncomingRequest {
            command_code,
            application_id,
            hop_by_hop: 7,
            end_to_end: 8,
            avps: serde_json::Value::Null,
            raw: request_wire(command_code, application_id),
        }
    }

    fn peer() -> PyInboundPeer {
        PyInboundPeer {
            name: "ocs".to_string(),
            tenant: "default".to_string(),
            addr: "192.0.2.10:3868".to_string(),
            transport: "tcp".to_string(),
            host: String::new(),
        }
    }

    /// Compile `source` as the running script and return the Result-Code of the
    /// answer siphon produces for one inbound CCR.
    fn answer_result_code(source: &str) -> u32 {
        answer_result_code_for(source, &incoming())
    }

    /// As [`answer_result_code`], for a caller-supplied inbound request.
    fn answer_result_code_for(
        source: &str,
        request: &crate::diameter::peer::IncomingRequest,
    ) -> u32 {
        let (base, _experimental) = answer_for(source, request).answer_result_codes();
        base.expect("every failure answer carries a base Result-Code")
    }

    /// The answer siphon puts on the wire for one inbound request with
    /// `source` as the running script.
    fn answer_for(source: &str, request: &crate::diameter::peer::IncomingRequest) -> DiameterMsg {
        let engine =
            Arc::new(ScriptEngine::new_embedded(source).expect("the test script should compile"));
        let peer_info = peer();
        let wire = Python::attach(|python| {
            build_answer_via_handler(
                python,
                &engine,
                request,
                &peer_info,
                "siphon.example.net",
                "example.net",
            )
            .into_done()
            .wire
        });
        DiameterMsg::from_wire(&wire).expect("siphon's own answer should parse")
    }

    fn handler_returning(expression: &str) -> String {
        format!(
            "from siphon import diameter\n\n@diameter.on_request\ndef handle(request):\n    return {expression}\n"
        )
    }

    /// RFC 6733 section 7.1.5 on the permanent failures: "these errors SHOULD
    /// be used in answer messages whose 'E' bit is not set". A handler that
    /// refuses a request has answered it in the grammar of the command, so
    /// its answer is not the `answer-message` of section 7.2.
    #[test]
    fn a_handler_refusing_with_a_permanent_failure_sends_no_error_bit() {
        for expression in [
            "request.answer(5012)",
            "request.reject(5012)",
            "request.answer(5001)",
            "request.reject(5002, 'unknown session')",
        ] {
            let answer = answer_for(&handler_returning(expression), &incoming());
            assert!(!answer.is_error(), "{expression} set the E bit");
            assert!(!answer.is_request());
        }
    }

    /// RFC 6733 section 7.1.3 on the protocol errors: "these errors MUST only
    /// be used in answer messages whose 'E' bit is set".
    #[test]
    fn a_handler_answering_a_protocol_error_sends_the_error_bit() {
        for expression in ["request.reject(3002)", "request.answer(3004)"] {
            let answer = answer_for(&handler_returning(expression), &incoming());
            assert!(answer.is_error(), "{expression} left the E bit clear");
        }
    }

    #[test]
    fn a_handler_answering_success_or_a_transient_failure_sends_no_error_bit() {
        for expression in ["request.answer(2001)", "request.answer(4002)"] {
            let answer = answer_for(&handler_returning(expression), &incoming());
            assert!(!answer.is_error(), "{expression} set the E bit");
        }
    }

    const RAISING_HANDLER: &str = concat!(
        "from siphon import diameter\n",
        "\n",
        "@diameter.on_request\n",
        "def handle(request):\n",
        "    raise RuntimeError('the bridge is down')\n",
    );

    /// When the handler raises, siphon answers for it and has no way to
    /// compose the answer of the command. RFC 6733 section 7.1.5 allows the
    /// generic form there: "In error conditions where it is not possible or
    /// efficient to compose application-specific answer grammar, answer
    /// messages with the 'E' bit set and which comply to the grammar
    /// described in Section 7.2 MAY also be used for permanent errors."
    #[test]
    fn the_answer_for_a_handler_that_raised_is_a_generic_error_message() {
        let answer = answer_for(RAISING_HANDLER, &incoming());
        assert!(answer.is_error());
        let (base, _experimental) = answer.answer_result_codes();
        assert_eq!(base, Some(dictionary::DIAMETER_UNABLE_TO_COMPLY));
    }

    /// RFC 6733 section 4.5 lists Error-Message with V and M under "MUST
    /// NOT". The AVP by hand: code 281 (0x119), no flag, length 8 plus the
    /// 25 octets of the text (0x21), then padding.
    #[test]
    fn the_error_message_is_sent_without_the_m_bit() {
        let answer = answer_for(RAISING_HANDLER, &incoming());
        let error_message = answer
            .find(dictionary::avp::ERROR_MESSAGE, 0)
            .expect("the answer says what went wrong");
        assert_eq!(error_message.flags, 0, "Error-Message MUST NOT carry M");

        let mut expected = vec![0x00, 0x00, 0x01, 0x19, 0x00, 0x00, 0x00, 0x21];
        expected.extend_from_slice(b"on_request handler raised");
        expected.extend_from_slice(&[0, 0, 0]);
        let wire = answer.to_wire();
        assert!(
            wire.windows(expected.len())
                .any(|window| window == expected),
            "{wire:02x?}"
        );

        // A handler that names its own reason gets the same AVP.
        let answer = answer_for(
            &handler_returning("request.reject(3002, 'no route')"),
            &incoming(),
        );
        let error_message = answer
            .find(dictionary::avp::ERROR_MESSAGE, 0)
            .expect("the reason the handler gave");
        assert_eq!(error_message.flags, 0);
        assert_eq!(error_message.as_str().as_deref(), Some("no route"));
    }

    #[test]
    fn a_handler_that_raises_answers_unable_to_comply() {
        assert_eq!(
            answer_result_code(concat!(
                "from siphon import diameter\n",
                "\n",
                "@diameter.on_request\n",
                "def handle(request):\n",
                "    raise RuntimeError('the bridge is down')\n",
            )),
            dictionary::DIAMETER_UNABLE_TO_COMPLY,
        );
    }

    #[test]
    fn an_async_handler_that_raises_answers_unable_to_comply() {
        assert_eq!(
            answer_result_code(concat!(
                "from siphon import diameter\n",
                "\n",
                "@diameter.on_request\n",
                "async def handle(request):\n",
                "    raise RuntimeError('the bridge is down')\n",
            )),
            dictionary::DIAMETER_UNABLE_TO_COMPLY,
        );
    }

    #[test]
    fn a_handler_returning_a_non_answer_answers_unable_to_comply() {
        // Returning the wrong type is a script bug, not a decision about the
        // request — so it is not the same answer as returning None.
        assert_eq!(
            answer_result_code(concat!(
                "from siphon import diameter\n",
                "\n",
                "@diameter.on_request\n",
                "def handle(request):\n",
                "    return 2001\n",
            )),
            dictionary::DIAMETER_UNABLE_TO_COMPLY,
        );
    }

    #[test]
    fn a_handler_returning_none_still_answers_unable_to_deliver() {
        // `None` is the documented way to decline, and declining is a routing
        // answer. This is the case 3002 describes, and it must not move.
        assert_eq!(
            answer_result_code(concat!(
                "from siphon import diameter\n",
                "\n",
                "@diameter.on_request\n",
                "def handle(request):\n",
                "    return None\n",
            )),
            dictionary::DIAMETER_UNABLE_TO_DELIVER,
        );
    }

    #[test]
    fn no_registered_handler_still_answers_unable_to_deliver() {
        assert_eq!(
            answer_result_code(concat!(
                "from siphon import proxy\n",
                "\n",
                "@proxy.on_request\n",
                "def handle(request):\n",
                "    pass\n",
            )),
            dictionary::DIAMETER_UNABLE_TO_DELIVER,
        );
    }

    #[test]
    fn a_handler_that_answers_is_untouched() {
        // The guard on the four failure paths: a working handler still gets its
        // own Result-Code out, not 5012.
        assert_eq!(
            answer_result_code(concat!(
                "from siphon import diameter\n",
                "\n",
                "@diameter.on_request\n",
                "def handle(request):\n",
                "    return request.answer(2001)\n",
            )),
            dictionary::DIAMETER_SUCCESS,
        );
    }

    /// One script serving Credit-Control on both applications that use it.
    /// Each handler answers a Result-Code the other does not, so the answer
    /// says which one ran.
    ///
    /// The handlers go into the registry the way the filtered decorator puts
    /// them there (`"diameter.on_request"`, the filter string, the function):
    /// the embedded test engine carries the placeholder `diameter` namespace,
    /// which has only the bare decorator. The decorator's own acceptance of
    /// `"Gx:CCR"` is covered next to it in `script::api::diameter`.
    const GX_AND_RO_HANDLERS: &str = concat!(
        "import _siphon_registry\n",
        "\n",
        "def gx_credit_control(request):\n",
        "    return request.answer(2001)\n",
        "\n",
        "def ro_credit_control(request):\n",
        "    return request.answer(4012)\n",
        "\n",
        "_siphon_registry.register('diameter.on_request', 'Gx:CCR', gx_credit_control, False)\n",
        "_siphon_registry.register('diameter.on_request', 'Ro:CCR', ro_credit_control, False)\n",
    );

    #[test]
    fn a_gx_ccr_reaches_only_the_gx_handler() {
        assert_eq!(
            answer_result_code_for(
                GX_AND_RO_HANDLERS,
                &incoming_credit_control(dictionary::GX_APP_ID),
            ),
            2001,
        );
    }

    #[test]
    fn an_ro_ccr_reaches_only_the_ro_handler() {
        assert_eq!(
            answer_result_code_for(
                GX_AND_RO_HANDLERS,
                &incoming_credit_control(dictionary::RO_APP_ID),
            ),
            4012,
        );
    }

    #[test]
    fn a_ccr_on_one_application_is_not_served_by_the_others_handler() {
        // With no handler for its application the request is unserved (3002);
        // it must not fall through to the other application's handler because
        // the command code happens to match.
        let ro_only = concat!(
            "import _siphon_registry\n",
            "\n",
            "def ro_credit_control(request):\n",
            "    return request.answer(2001)\n",
            "\n",
            "_siphon_registry.register('diameter.on_request', 'Ro:CCR', ro_credit_control, False)\n",
        );
        assert_eq!(
            answer_result_code_for(ro_only, &incoming_credit_control(dictionary::GX_APP_ID)),
            dictionary::DIAMETER_UNABLE_TO_DELIVER,
        );
        let gx_only = concat!(
            "import _siphon_registry\n",
            "\n",
            "def gx_credit_control(request):\n",
            "    return request.answer(2001)\n",
            "\n",
            "_siphon_registry.register('diameter.on_request', 'gx:ccr', gx_credit_control, False)\n",
        );
        assert_eq!(
            answer_result_code_for(gx_only, &incoming_credit_control(dictionary::RO_APP_ID)),
            dictionary::DIAMETER_UNABLE_TO_DELIVER,
        );
    }

    /// A script serving Sy: the three commands of TS 29.219 table 5.6.1 and
    /// clause 5.6.6, each answering a Result-Code of its own.
    const SY_HANDLERS: &str = concat!(
        "import _siphon_registry\n",
        "\n",
        "def spending_limit(request):\n",
        "    return request.answer(2001)\n",
        "\n",
        "def spending_status_notification(request):\n",
        "    return request.answer(2002)\n",
        "\n",
        "def session_termination(request):\n",
        "    return request.answer(2003)\n",
        "\n",
        "_siphon_registry.register('diameter.on_request', 'sy:SLR', spending_limit, False)\n",
        "_siphon_registry.register('diameter.on_request', 'sy:SNR', spending_status_notification, False)\n",
        "_siphon_registry.register('diameter.on_request', 'sy:STR', session_termination, False)\n",
    );

    #[test]
    fn each_sy_command_reaches_its_own_handler() {
        for (command_code, expected) in [
            (dictionary::CMD_SPENDING_LIMIT, 2001),
            (dictionary::CMD_SPENDING_STATUS_NOTIFICATION, 2002),
            (dictionary::CMD_SESSION_TERMINATION, 2003),
        ] {
            assert_eq!(
                answer_result_code_for(
                    SY_HANDLERS,
                    &incoming_request(dictionary::SY_APP_ID, command_code),
                ),
                expected,
                "command {command_code}"
            );
        }
    }

    #[test]
    fn an_sh_subscribe_notifications_does_not_reach_the_sy_snr_handler() {
        // Same abbreviation, different application and command code (308).
        assert_eq!(
            answer_result_code_for(
                SY_HANDLERS,
                &incoming_request(
                    dictionary::SH_APP_ID,
                    dictionary::CMD_SH_SUBSCRIBE_NOTIFICATIONS,
                ),
            ),
            dictionary::DIAMETER_UNABLE_TO_DELIVER,
        );
        // And an STR on another application does not reach Sy's STR handler.
        assert_eq!(
            answer_result_code_for(
                SY_HANDLERS,
                &incoming_request(dictionary::GX_APP_ID, dictionary::CMD_SESSION_TERMINATION),
            ),
            dictionary::DIAMETER_UNABLE_TO_DELIVER,
        );
    }

    #[test]
    fn handler_name_reads_the_script_authors_name() {
        // The log line for a raise names the handler; `(application, command)`
        // alone cannot say which of several registered handlers it was.
        Python::attach(|python| {
            let module = pyo3::types::PyModule::from_code(
                python,
                &std::ffi::CString::new("def on_ccr(request):\n    pass\n").unwrap(),
                &std::ffi::CString::new("t.py").unwrap(),
                &std::ffi::CString::new("t").unwrap(),
            )
            .expect("module compiles");
            let callable = module.getattr("on_ccr").expect("handler is defined");
            assert_eq!(handler_name(&callable), "on_ccr");

            // Anything without either attribute degrades rather than panicking.
            let not_a_function = python.None().into_bound(python);
            assert_eq!(handler_name(&not_a_function), "<unknown>");
        });
    }
}

/// Serving Zn (TS 29.109 clause 5.2) from a script: a Bootstrapping-Info-
/// Request a NAF sent reaches the handler with its AVPs readable, and the
/// answer the handler builds is the one of the ABNF.
#[cfg(test)]
pub(crate) mod zn_serving_tests {
    use super::*;
    use crate::diameter::codec::{Avp, AvpData};
    use crate::diameter::gba_test_vectors as vectors;

    /// A BSF as a script: it knows one bootstrapping transaction. The handler
    /// checks every AVP it reads against what the hand-written request holds,
    /// so reading one wrongly raises and the answer is 5012.
    pub(crate) const BSF_SCRIPT: &str = concat!(
        "import _siphon_registry\n",
        "\n",
        "TGPP = 10415\n",
        "B_TID = b'EBESExQVFhcYGRobHB0eHw==@bsf.mnc001.mcc001.pub.3gppnetwork.org'\n",
        "NAF_ID = b'naf.example.com' + bytes([0x01, 0x00, 0x01, 0x13, 0x01])\n",
        "\n",
        "def on_bir(request):\n",
        "    assert request.application_id == 16777220, request.application_id\n",
        "    assert request.application_name == 'Zn', request.application_name\n",
        "    assert request.command_code == 310, request.command_code\n",
        "    assert request.command_name == 'BIR', request.command_name\n",
        "    assert request.origin_host == 'naf.example.com', request.origin_host\n",
        "    assert request.get_avp('NAF-Id') == NAF_ID, request.get_avp('NAF-Id')\n",
        "    assert request.get_avp('GBA_U-Awareness-Indicator') == 1\n",
        "    assert request.get_avp(407, TGPP) == 1\n",
        "    services = [value for code, vendor, value in request.iter_avps()\n",
        "                if (code, vendor) == (403, TGPP)]\n",
        "    assert services == [b'1', b'4'], services\n",
        "\n",
        "    if request.get_avp('Transaction-Identifier') != B_TID:\n",
        "        # TS 29.109 clause 6.2: an Experimental-Result, and no Result-Code.\n",
        "        answer = request.answer(2001)\n",
        "        answer.remove_avp('Result-Code')\n",
        "        answer.set_avp('Experimental-Result', [\n",
        "            ('Vendor-Id', TGPP),\n",
        "            ('Experimental-Result-Code', 5403),\n",
        "        ])\n",
        "    else:\n",
        "        answer = request.answer(2001)\n",
        "        answer.set_avp('User-Name', '001010000000001@ims.mnc001.mcc001.3gppnetwork.org')\n",
        "        answer.set_avp('ME-Key-Material', bytes(range(0x60, 0x80)))\n",
        "        answer.set_avp('UICC-Key-Material', bytes(range(0x80, 0xa0)))\n",
        "        answer.set_avp('Key-ExpiryTime', 1767229200)\n",
        "        answer.set_avp('BootstrapInfoCreationTime', 1767225600)\n",
        "        answer.set_avp('GBA-UserSecSettings', '<ussList><uss id=\"1\" type=\"1\"/></ussList>')\n",
        "        answer.set_avp('GBA-Type', 0)\n",
        "    answer.set_avp('Vendor-Specific-Application-Id', [\n",
        "        ('Vendor-Id', TGPP),\n",
        "        ('Auth-Application-Id', 16777220),\n",
        "    ])\n",
        "    answer.set_avp('Auth-Session-State', 1)\n",
        "    return answer\n",
        "\n",
        "_siphon_registry.register('diameter.on_request', 'Zn:BIR', on_bir, False)\n",
    );

    /// The octets of the answer `source` gives to the request `raw`.
    pub(crate) fn answer_wire(source: &str, raw: &[u8]) -> Vec<u8> {
        let request = crate::diameter::codec::decode_diameter(raw).expect("a request");
        let incoming = crate::diameter::peer::IncomingRequest {
            command_code: request.command_code,
            application_id: request.application_id,
            hop_by_hop: request.hop_by_hop,
            end_to_end: request.end_to_end,
            avps: request.avps,
            raw: raw.to_vec(),
        };
        let engine =
            Arc::new(ScriptEngine::new_embedded(source).expect("the test script should compile"));
        let peer = PyInboundPeer {
            name: "naf".to_string(),
            tenant: "default".to_string(),
            addr: "192.0.2.20:3868".to_string(),
            transport: "tcp".to_string(),
            host: String::new(),
        };
        Python::attach(|python| {
            build_answer_via_handler(
                python,
                &engine,
                &incoming,
                &peer,
                "bsf.mnc001.mcc001.pub.3gppnetwork.org",
                "mnc001.mcc001.pub.3gppnetwork.org",
            )
            .into_done()
            .wire
        })
    }

    /// The hand-written request with another B-TID of the same length.
    pub(crate) fn bir_for_an_unknown_transaction() -> Vec<u8> {
        let mut raw = vectors::ZN_BIR.to_vec();
        let position = raw
            .windows(vectors::B_TID.len())
            .position(|window| window == vectors::B_TID.as_bytes())
            .expect("the B-TID is in the request");
        raw[position] = b'X';
        raw
    }

    fn header(avp: &Avp) -> (u32, u32, u8) {
        (avp.code, avp.vendor, avp.flags)
    }

    #[test]
    fn a_bir_reaches_the_zn_handler_and_is_answered_with_the_key_material() {
        let wire = answer_wire(BSF_SCRIPT, vectors::ZN_BIR);
        let answer = DiameterMsg::from_wire(&wire).expect("the BIA");
        assert_eq!(answer.answer_result_codes(), (Some(2001), None));
        assert_eq!(answer.command_code, 310);
        assert_eq!(answer.application_id, 16_777_220);
        assert!(!answer.is_request());
        assert!(!answer.is_error());
        // Hop-by-hop and end-to-end of the request (RFC 6733 clause 6.2).
        assert_eq!((answer.hop_by_hop, answer.end_to_end), (0x33, 0x44));
        assert_eq!(
            answer.get_str(dictionary::avp::SESSION_ID).as_deref(),
            Some("naf.example.com;7;1")
        );

        let vendor = dictionary::VENDOR_3GPP;
        let gba = |code: u32| answer.find(code, vendor).expect("a GBA AVP of the answer");
        // TS 29.109 Table 6.1: each of these carries V and M.
        for code in [400, 404, 405, 406, 408, 410] {
            assert_eq!(header(gba(code)), (code, 10415, 0xc0), "AVP {code}");
        }
        assert_eq!(gba(405).raw_bytes(), Some(&vectors::KS_EXT_NAF[..]));
        assert_eq!(gba(406).raw_bytes(), Some(&vectors::KS_INT_NAF[..]));
        // Time: seconds since 1900 (RFC 6733 clause 4.3.1), the octets of the
        // hand-written answer.
        assert_eq!(gba(404).raw_bytes(), Some(&[0xed, 0x00, 0x45, 0x90][..]));
        assert_eq!(gba(408).raw_bytes(), Some(&[0xed, 0x00, 0x37, 0x80][..]));
        assert_eq!(gba(400).raw_bytes(), Some(vectors::USS_LIST.as_bytes()));
        assert_eq!(gba(410).as_u32(), Some(0));
        assert_eq!(
            answer.get_str(dictionary::avp::USER_NAME).as_deref(),
            Some(vectors::IMPI)
        );
    }

    #[test]
    fn an_unknown_transaction_is_answered_with_an_experimental_result_alone() {
        let wire = answer_wire(BSF_SCRIPT, &bir_for_an_unknown_transaction());
        let answer = DiameterMsg::from_wire(&wire).expect("the BIA");
        // "it shall be inside an Experimental-Result AVP and Result-Code AVP
        // shall be absent" (TS 29.109 clause 6.2).
        assert_eq!(answer.answer_result_codes(), (None, Some(5403)));
        assert!(!answer.is_error(), "an application error does not set E");
        let group = answer
            .find(dictionary::avp::EXPERIMENTAL_RESULT, 0)
            .expect("Experimental-Result");
        let AvpData::Grouped(members) = &group.value else {
            panic!("Experimental-Result is grouped");
        };
        let vendor_id = members
            .iter()
            .find(|member| member.code == dictionary::avp::VENDOR_ID)
            .and_then(Avp::as_u32);
        assert_eq!(vendor_id, Some(10415));
        assert!(answer.find(405, dictionary::VENDOR_3GPP).is_none());
        assert_eq!(emitted_answer_result_label(&wire), "exp:5403");
    }

    #[test]
    fn a_bir_is_not_served_by_a_handler_of_another_application() {
        let cx_only = concat!(
            "import _siphon_registry\n",
            "def on_mar(request):\n",
            "    return request.answer(2001)\n",
            "_siphon_registry.register('diameter.on_request', 'Cx:MAR', on_mar, False)\n",
            "_siphon_registry.register('diameter.on_request', 'Zh:MAR', on_mar, False)\n",
        );
        let wire = answer_wire(cx_only, vectors::ZN_BIR);
        let answer = DiameterMsg::from_wire(&wire).expect("the answer");
        assert_eq!(
            answer.answer_result_codes().0,
            Some(dictionary::DIAMETER_UNABLE_TO_DELIVER)
        );
    }
}

/// Serving S13 (TS 29.272 clause 5.2.4) from a script: the
/// ME-Identity-Check-Request an MME sent reaches the handler with the
/// Terminal-Information readable, and the answer the handler builds is the
/// hand-written ME-Identity-Check-Answer, octet for octet.
#[cfg(test)]
mod s13_serving_tests {
    use super::*;
    use crate::diameter::s13_test_vectors as vectors;

    /// An EIR as a script: it knows one terminal, prohibited from use. The
    /// handler checks every field it reads against what the hand-written
    /// request holds, so reading one wrongly raises and the answer is 5012.
    const EIR_SCRIPT: &str = concat!(
        "import _siphon_registry\n",
        "\n",
        "TGPP = 10415\n",
        "PROHIBITEDLISTED = 1\n",
        "EQUIPMENT = {'00100001000001': PROHIBITEDLISTED}\n",
        "\n",
        "def on_ecr(request):\n",
        "    assert request.application_id == 16777252, request.application_id\n",
        "    assert request.application_name == 'S13', request.application_name\n",
        "    assert request.command_code == 324, request.command_code\n",
        "    assert request.command_name == 'ECR', request.command_name\n",
        "    assert request.get_avp('User-Name') == '001010000000001'\n",
        "    terminal = {code: value for code, value, vendor\n",
        "                in request.get_avp('Terminal-Information')}\n",
        "    assert set(terminal) == {1402, 1403}, terminal\n",
        "    assert terminal[1403] == '01', terminal\n",
        "    named = {member.name: member.value for avp in request.avps()\n",
        "             if avp.name == 'Terminal-Information' for member in avp.value}\n",
        "    assert named['IMEI'] == terminal[1402], named\n",
        "\n",
        "    status = EQUIPMENT.get(terminal[1402])\n",
        "    answer = request.answer(2001)\n",
        "    if status is None:\n",
        "        # TS 29.272 clause 7.4.3.5, in an Experimental-Result.\n",
        "        answer.remove_avp('Result-Code')\n",
        "        answer.set_avp('Experimental-Result', [\n",
        "            ('Vendor-Id', TGPP),\n",
        "            ('Experimental-Result-Code', 5422),\n",
        "        ])\n",
        "        return answer\n",
        "    answer.set_avp('Equipment-Status', status)\n",
        "    return answer\n",
        "\n",
        "_siphon_registry.register('diameter.on_request', 'S13:ECR', on_ecr, False)\n",
    );

    /// The octets of the answer `source` gives to the request `raw`.
    fn answer_wire(source: &str, raw: &[u8]) -> Vec<u8> {
        let request = crate::diameter::codec::decode_diameter(raw).expect("a request");
        let incoming = crate::diameter::peer::IncomingRequest {
            command_code: request.command_code,
            application_id: request.application_id,
            hop_by_hop: request.hop_by_hop,
            end_to_end: request.end_to_end,
            avps: request.avps,
            raw: raw.to_vec(),
        };
        let engine =
            Arc::new(ScriptEngine::new_embedded(source).expect("the test script should compile"));
        let peer = PyInboundPeer {
            name: "mme".to_string(),
            tenant: "default".to_string(),
            addr: "192.0.2.30:3868".to_string(),
            transport: "tcp".to_string(),
            host: String::new(),
        };
        Python::attach(|python| {
            build_answer_via_handler(
                python,
                &engine,
                &incoming,
                &peer,
                "eir.epc.mnc001.mcc001.3gppnetwork.org",
                "epc.mnc001.mcc001.3gppnetwork.org",
            )
            .into_done()
            .wire
        })
    }

    /// The hand-written request for a terminal the EIR does not know: the
    /// last digit of the IMEI changed.
    fn ecr_for_unknown_equipment() -> Vec<u8> {
        let mut raw = vectors::S13_ECR.to_vec();
        let position = raw
            .windows(vectors::IMEI.len())
            .position(|window| window == vectors::IMEI.as_bytes())
            .expect("the IMEI is in the request");
        raw[position + vectors::IMEI.len() - 1] = b'2';
        raw
    }

    /// The hand-written request decodes as TS 29.272 has it: the command and
    /// application of the header, and Terminal-Information a group of IMEI
    /// and Software-Version, every one of them with V and M.
    #[test]
    fn the_hand_written_ecr_decodes_as_an_identity_check() {
        let request = DiameterMsg::from_wire(vectors::S13_ECR).expect("the ECR");
        assert_eq!(request.command_code, dictionary::CMD_ME_IDENTITY_CHECK);
        assert_eq!(request.application_id, dictionary::S13_APP_ID);
        assert!(request.is_request());
        assert_eq!(request.flags, 0xc0, "REQ and PXY (TS 29.272 clause 7.2.19)");
        let terminal = request
            .find(
                dictionary::avp::TERMINAL_INFORMATION,
                dictionary::VENDOR_3GPP,
            )
            .expect("Terminal-Information");
        assert_eq!(terminal.flags, 0xc0);
        let crate::diameter::codec::AvpData::Grouped(members) = &terminal.value else {
            panic!("Terminal-Information is grouped");
        };
        let member = |code: u32| {
            members
                .iter()
                .find(|member| member.code == code && member.vendor == 10415)
                .expect("a member of Terminal-Information")
        };
        assert_eq!(member(dictionary::avp::IMEI).flags, 0xc0);
        assert_eq!(
            member(dictionary::avp::IMEI).raw_bytes(),
            Some(vectors::IMEI.as_bytes())
        );
        assert_eq!(
            member(dictionary::avp::SOFTWARE_VERSION).raw_bytes(),
            Some(vectors::SOFTWARE_VERSION.as_bytes())
        );
        assert_eq!(
            request.get_str(dictionary::avp::USER_NAME).as_deref(),
            Some(vectors::IMSI)
        );
        // Re-encoding gives back the same octets.
        assert_eq!(request.to_wire(), vectors::S13_ECR);
    }

    #[test]
    fn an_ecr_is_answered_with_the_equipment_status() {
        pyo3::Python::initialize();
        let wire = answer_wire(EIR_SCRIPT, vectors::S13_ECR);
        assert_eq!(wire, vectors::S13_ECA, "the ECA, octet for octet");

        let answer = DiameterMsg::from_wire(&wire).expect("the ECA");
        assert_eq!(answer.answer_result_codes(), (Some(2001), None));
        assert!(!answer.is_request());
        assert!(!answer.is_error());
        let status = answer
            .find(dictionary::avp::EQUIPMENT_STATUS, dictionary::VENDOR_3GPP)
            .expect("Equipment-Status");
        assert_eq!(status.flags, 0xc0, "V and M (TS 29.272 Table 7.3.1/1)");
        assert_eq!(
            status.as_u32(),
            Some(dictionary::EQUIPMENT_STATUS_PROHIBITEDLISTED)
        );
    }

    #[test]
    fn unknown_equipment_is_answered_with_experimental_result_5422_alone() {
        pyo3::Python::initialize();
        let wire = answer_wire(EIR_SCRIPT, &ecr_for_unknown_equipment());
        assert_eq!(wire, vectors::S13_ECA_UNKNOWN, "the ECA, octet for octet");

        let answer = DiameterMsg::from_wire(&wire).expect("the ECA");
        assert_eq!(
            answer.answer_result_codes(),
            (None, Some(dictionary::DIAMETER_ERROR_EQUIPMENT_UNKNOWN))
        );
        assert!(!answer.is_error(), "an application error does not set E");
        assert!(answer
            .find(dictionary::avp::EQUIPMENT_STATUS, dictionary::VENDOR_3GPP)
            .is_none());
        assert_eq!(emitted_answer_result_label(&wire), "exp:5422");
    }

    #[test]
    fn an_ecr_is_not_served_by_a_handler_of_s6a() {
        pyo3::Python::initialize();
        let s6a_only = concat!(
            "import _siphon_registry\n",
            "def on_request(request):\n",
            "    return request.answer(2001)\n",
            "_siphon_registry.register('diameter.on_request', 'S6a:ULR', on_request, False)\n",
        );
        let wire = answer_wire(s6a_only, vectors::S13_ECR);
        let answer = DiameterMsg::from_wire(&wire).expect("the answer");
        assert_eq!(
            answer.answer_result_codes().0,
            Some(dictionary::DIAMETER_UNABLE_TO_DELIVER)
        );
    }

    fn hex_dump(wire: &[u8]) -> String {
        let mut dump = String::new();
        for (offset, chunk) in wire.chunks(16).enumerate() {
            dump.push_str(&format!("{:06x}", offset * 16));
            for byte in chunk {
                dump.push_str(&format!(" {byte:02x}"));
            }
            dump.push('\n');
        }
        dump.push_str(&format!("{:06x}\n", wire.len()));
        dump
    }

    /// Emit the capabilities exchange of an EIR, the answers its script
    /// built, and the hand-written messages, as hex for
    /// `scripts/validate_diameter_s13.sh` to feed to tshark.
    #[test]
    fn emit_s13_messages_for_external_dissection() {
        let Ok(directory) = std::env::var("SIPHON_S13_HEX_DIR") else {
            // Nothing to do in an ordinary test run.
            return;
        };
        pyo3::Python::initialize();
        let write = |name: &str, wire: &[u8]| {
            std::fs::write(format!("{directory}/{name}.hex"), hex_dump(wire))
                .expect("hex dump must be writable");
        };
        let config = crate::diameter::peer::PeerConfig {
            host: "127.0.0.1".to_string(),
            port: 0,
            origin_host: "eir.epc.mnc001.mcc001.3gppnetwork.org".to_string(),
            origin_realm: "epc.mnc001.mcc001.3gppnetwork.org".to_string(),
            destination_host: None,
            destination_realm: "epc.mnc001.mcc001.3gppnetwork.org".to_string(),
            local_ip: "127.0.0.1".parse().expect("a literal address"),
            application_ids: vec![(dictionary::VENDOR_3GPP, dictionary::S13_APP_ID)],
            watchdog_interval: 3600,
            reconnect_delay: 5,
            source_address: None,
            lifecycle: Default::default(),
            product_name: "SIPhon".to_string(),
            firmware_revision: 1,
        };
        write(
            "cea",
            &crate::diameter::peer::build_cea(&config, 2001, 1, 1),
        );
        write("eca", &answer_wire(EIR_SCRIPT, vectors::S13_ECR));
        write(
            "eca_unknown",
            &answer_wire(EIR_SCRIPT, &ecr_for_unknown_equipment()),
        );
        write("written_ecr", vectors::S13_ECR);
        write("written_eca", vectors::S13_ECA);
        write("written_eca_unknown", vectors::S13_ECA_UNKNOWN);
    }
}

/// An `async def` Diameter handler that awaits gives its executor worker back
/// for the wait, at each stage of an inbound request: `on_request`, `on_reply`
/// and `on_request_completed`.
#[cfg(test)]
mod awaiting_handler_tests {
    use super::*;
    use std::time::Duration;

    /// The registry calls `@diameter.on_request` and friends make once
    /// `diameter:` is configured, which an embedded test script is not.
    const SCRIPT: &str = concat!(
        "import asyncio\n",
        "import _siphon_registry\n",
        "\n",
        "completed = []\n",
        "\n",
        "async def handle(request):\n",
        "    await asyncio.sleep(1.0)\n",
        "    return request.answer(2001)\n",
        "\n",
        "async def rewrite(request, answer):\n",
        "    await asyncio.sleep(0.05)\n",
        "    answer.set_avp('Origin-Host', 'rewritten.example.net')\n",
        "\n",
        "async def done(request, answer, latency_us):\n",
        "    await asyncio.sleep(0.05)\n",
        "    completed.append(latency_us)\n",
        "\n",
        "_siphon_registry.register('diameter.on_request', None, handle, True)\n",
        "_siphon_registry.register('diameter.on_reply', None, rewrite, True)\n",
        "_siphon_registry.register('diameter.on_request_completed', None, done, True)\n",
    );

    /// A bare Credit-Control-Request header with the given end-to-end id.
    fn incoming(end_to_end: u32) -> IncomingRequest {
        let command_code = dictionary::CMD_CREDIT_CONTROL;
        let application_id = dictionary::RO_APP_ID;
        let mut raw = Vec::with_capacity(20);
        raw.push(1);
        raw.extend_from_slice(&20u32.to_be_bytes()[1..]);
        raw.push(0x80);
        raw.extend_from_slice(&command_code.to_be_bytes()[1..]);
        raw.extend_from_slice(&application_id.to_be_bytes());
        raw.extend_from_slice(&end_to_end.to_be_bytes());
        raw.extend_from_slice(&end_to_end.to_be_bytes());
        IncomingRequest {
            command_code,
            application_id,
            hop_by_hop: end_to_end,
            end_to_end,
            avps: serde_json::Value::Null,
            raw,
        }
    }

    fn peer_config() -> PeerConfig {
        PeerConfig {
            host: "192.0.2.10".to_string(),
            port: 3868,
            origin_host: "siphon.example.net".to_string(),
            origin_realm: "example.net".to_string(),
            destination_host: None,
            destination_realm: "example.net".to_string(),
            local_ip: "192.0.2.1".parse().expect("a literal address"),
            application_ids: vec![],
            watchdog_interval: 30,
            reconnect_delay: 5,
            source_address: None,
            lifecycle: Default::default(),
            product_name: "SIPhon".to_string(),
            firmware_revision: 100,
        }
    }

    fn completed_count(engine: &ScriptEngine) -> usize {
        Python::attach(|python| {
            let state = engine.state();
            let handlers = state.handlers_for(&HandlerKind::DiameterOnRequestCompleted);
            let handler = handlers.first().expect("the completed hook is registered");
            handler
                .callable
                .bind(python)
                .getattr("__globals__")
                .and_then(|globals| globals.get_item("completed"))
                .and_then(|completed| completed.len())
                .expect("the script keeps a completed list")
        })
    }

    // A plain test that blocks on the pools' runtime: the serialising
    // guard is a std mutex, which is not held across an await of this test's.
    #[test]
    fn awaiting_handlers_beyond_the_executor_size_are_answered_at_once() {
        let _serial = crate::script::async_pool::pool_test_guard();
        crate::script::async_pool::test_pools_runtime().block_on(async {
            let (executor, _async_pool) = crate::script::async_pool::ensure_test_pools();
            let engine =
                Arc::new(ScriptEngine::new_embedded(SCRIPT).expect("the test script compiles"));
            let (write_tx, mut write_rx) = mpsc::channel(64);
            let inbound_peer = Arc::new(DiameterPeer::new_for_test(peer_config(), write_tx));

            // Twice the executor's ceiling and one more: parked workers would run
            // these in three waves of one second each.
            let requests = 2 * executor.max_size() + 1;
            let started = Instant::now();
            for index in 0..requests {
                tokio::spawn(dispatch_request(
                    Arc::clone(&engine),
                    Arc::clone(&inbound_peer),
                    incoming(100 + index as u32),
                    PyInboundPeer {
                        name: "ocs".to_string(),
                        tenant: "default".to_string(),
                        addr: "192.0.2.10:3868".to_string(),
                        transport: "tcp".to_string(),
                        host: String::new(),
                    },
                    "siphon.example.net".to_string(),
                    "example.net".to_string(),
                ));
            }
            let mut answers = Vec::new();
            while answers.len() < requests {
                let wire = tokio::time::timeout(Duration::from_secs(15), write_rx.recv())
                    .await
                    .expect("every request is answered")
                    .expect("the peer's write channel stays open");
                answers.push(DiameterMsg::from_wire(&wire).expect("siphon's answer parses"));
            }
            let elapsed = started.elapsed();

            for answer in &answers {
                assert_eq!(answer.answer_result_codes().0, Some(2001));
                assert_eq!(
                    answer.get_str(dictionary::avp::ORIGIN_HOST).as_deref(),
                    Some("rewritten.example.net"),
                    "the awaiting on_reply rewrote the answer before it went out"
                );
            }
            assert!(
                elapsed < Duration::from_secs(2),
                "{requests} requests whose handlers each await 1 s on {} executor workers \
                 took {elapsed:?}",
                executor.max_size()
            );

            let deadline = Instant::now() + Duration::from_secs(5);
            while completed_count(&engine) < requests && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert_eq!(
                completed_count(&engine),
                requests,
                "the awaiting on_request_completed hook ran for every request"
            );
        });
    }
}

#[cfg(test)]
mod admission_limit_tests {
    use super::*;
    use crate::diameter::codec::{FLAG_PROXIABLE, FLAG_REQUEST};
    use crate::diameter::overload::{self, Overload};
    use std::time::Duration;

    const SCRIPT: &str = concat!(
        "import _siphon_registry\n",
        "\n",
        "calls = []\n",
        "\n",
        "def handle(request):\n",
        "    calls.append(1)\n",
        "    return request.answer(2001)\n",
        "\n",
        "_siphon_registry.register('diameter.on_request', None, handle, False)\n",
    );

    fn calls(engine: &ScriptEngine) -> usize {
        Python::attach(|python| {
            let state = engine.state();
            let handlers = state.handlers_for(&HandlerKind::DiameterOnRequest(None));
            let handler = handlers.first().expect("the handler is registered");
            handler
                .callable
                .bind(python)
                .getattr("__globals__")
                .and_then(|globals| globals.get_item("calls"))
                .and_then(|calls| calls.len())
                .expect("the script keeps a call list")
        })
    }

    fn peer_config() -> PeerConfig {
        PeerConfig {
            host: "192.0.2.10".to_string(),
            port: 3868,
            origin_host: "siphon.example.net".to_string(),
            origin_realm: "example.net".to_string(),
            destination_host: None,
            destination_realm: "example.net".to_string(),
            local_ip: "192.0.2.1".parse().expect("a literal address"),
            application_ids: vec![],
            watchdog_interval: 30,
            reconnect_delay: 5,
            source_address: None,
            lifecycle: Default::default(),
            product_name: "SIPhon".to_string(),
            firmware_revision: 100,
        }
    }

    fn incoming(advertise_doic: bool) -> IncomingRequest {
        let mut avps = vec![
            Avp::utf8(dictionary::avp::SESSION_ID, 0, "mme.example.net;1;1"),
            Avp::utf8(dictionary::avp::ORIGIN_HOST, 0, "mme.example.net"),
            Avp::utf8(dictionary::avp::ORIGIN_REALM, 0, "example.net"),
        ];
        if advertise_doic {
            avps.push(overload::supported_features_avp(overload::FEATURE_LOSS));
        }
        let request = DiameterMsg {
            flags: FLAG_REQUEST | FLAG_PROXIABLE,
            command_code: 318,
            application_id: dictionary::S6A_APP_ID,
            hop_by_hop: 0x41,
            end_to_end: 0x42,
            avps,
        };
        IncomingRequest {
            command_code: request.command_code,
            application_id: request.application_id,
            hop_by_hop: request.hop_by_hop,
            end_to_end: request.end_to_end,
            avps: serde_json::Value::Null,
            raw: request.to_wire(),
        }
    }

    async fn dispatch(engine: &Arc<ScriptEngine>, advertise_doic: bool) -> DiameterMsg {
        let (write_tx, mut write_rx) = mpsc::channel(4);
        let inbound_peer = Arc::new(DiameterPeer::new_for_test(peer_config(), write_tx));
        tokio::spawn(dispatch_request(
            Arc::clone(engine),
            inbound_peer,
            incoming(advertise_doic),
            PyInboundPeer {
                name: "mme".to_string(),
                tenant: "default".to_string(),
                addr: "192.0.2.10:3868".to_string(),
                transport: "tcp".to_string(),
                host: String::new(),
            },
            "siphon.example.net".to_string(),
            "example.net".to_string(),
        ));
        let wire = tokio::time::timeout(Duration::from_secs(10), write_rx.recv())
            .await
            .expect("every request is answered")
            .expect("the peer's write channel stays open");
        DiameterMsg::from_wire(&wire).expect("the answer parses")
    }

    #[test]
    fn a_shed_request_is_always_told_to_back_off_even_with_nothing_set() {
        let _serial = crate::script::async_pool::pool_test_guard();
        crate::script::async_pool::test_pools_runtime().block_on(async {
            crate::script::async_pool::ensure_test_pools();
            let engine =
                Arc::new(ScriptEngine::new_embedded(SCRIPT).expect("the test script compiles"));
            // No set_overload, no pending_requests: only the limit.
            let config: crate::config::DiameterConfig =
                serde_saphyr::from_str("overload:\n  reporting:\n    admission_limit: 0\n")
                    .expect("the configuration parses");
            overload::install(Overload::from_config(config.overload.as_ref()));
            let answer = dispatch(&engine, true).await;
            assert_eq!(answer.answer_result_codes().0, Some(3004));
            let report = overload::parse_olr(&answer).expect("a 3004 comes with an OC-OLR");
            assert!(report.reduction_percentage > 0);
            assert_eq!(report.report_type, overload::ReportType::Host);
            assert_eq!(calls(&engine), 0);
            overload::install(Overload::new(false, None));
        });
    }

    #[test]
    fn above_the_admission_limit_the_answer_is_3004_with_the_report_and_no_script_runs() {
        let _serial = crate::script::async_pool::pool_test_guard();
        crate::script::async_pool::test_pools_runtime().block_on(async {
            crate::script::async_pool::ensure_test_pools();
            let engine =
                Arc::new(ScriptEngine::new_embedded(SCRIPT).expect("the test script compiles"));
            let config: crate::config::DiameterConfig = serde_saphyr::from_str(
                "overload:\n  reporting:\n    validity: 30\n    admission_limit: 0\n",
            )
            .expect("the configuration parses");
            overload::install(Overload::from_config(config.overload.as_ref()));
            overload::current()
                .reporting
                .as_ref()
                .expect("reporting is configured")
                .set(60, None, Instant::now());

            // A requester that advertised DOIC hears the overload.
            let answer = dispatch(&engine, true).await;
            assert_eq!(answer.answer_result_codes().0, Some(3004));
            assert!(
                answer.flags & crate::diameter::codec::FLAG_ERROR != 0,
                "E bit"
            );
            assert_eq!(answer.hop_by_hop, 0x41);
            assert_eq!(answer.end_to_end, 0x42);
            let report = overload::parse_olr(&answer).expect("the OC-OLR is there");
            assert!(
                report.reduction_percentage >= 60,
                "the larger of the set and the shed"
            );
            assert_eq!(report.report_type, overload::ReportType::Host);
            assert!(overload::supports_loss(&answer));

            // One that did not gets the plain 3004.
            let plain = dispatch(&engine, false).await;
            assert_eq!(plain.answer_result_codes().0, Some(3004));
            assert!(overload::parse_olr(&plain).is_none());

            assert_eq!(calls(&engine), 0, "the script was never called");

            // Within the limit the script serves it.
            let config: crate::config::DiameterConfig =
                serde_saphyr::from_str("overload:\n  reporting:\n    admission_limit: 100\n")
                    .expect("the configuration parses");
            overload::install(Overload::from_config(config.overload.as_ref()));
            let served = dispatch(&engine, true).await;
            assert_eq!(served.answer_result_codes().0, Some(2001));
            assert_eq!(calls(&engine), 1);
            overload::install(Overload::new(false, None));
        });
    }
}

#[cfg(test)]
mod backend_connection_tests {
    use super::*;
    use crate::config::{DiameterServerEntry, DiameterTenant, DiameterTenantIdentity};
    use crate::diameter::codec::Avp;
    use std::time::Duration;

    const SCRIPT: &str = concat!(
        "import _siphon_registry\n",
        "\n",
        "def handle(request):\n",
        "    return request.answer(2001)\n",
        "\n",
        "_siphon_registry.register('diameter.on_request', None, handle, False)\n",
    );

    const CANCEL_LOCATION: u32 = 317;
    const S6A: u32 = 16_777_251;

    fn far_config() -> PeerConfig {
        PeerConfig {
            host: "127.0.0.1".to_string(),
            port: 0,
            origin_host: "hss-1.epc.example.net".to_string(),
            origin_realm: "epc.example.net".to_string(),
            destination_host: None,
            destination_realm: "epc.example.net".to_string(),
            local_ip: "127.0.0.1".parse().expect("a literal address"),
            application_ids: vec![(10_415, S6A)],
            watchdog_interval: 30,
            reconnect_delay: 5,
            source_address: None,
            lifecycle: Default::default(),
            product_name: "far".to_string(),
            firmware_revision: 1,
        }
    }

    /// A Cancel-Location-Request the backend sends toward an MME.
    fn cancel_location(hop_by_hop: u32) -> Vec<u8> {
        DiameterMsg {
            flags: crate::diameter::codec::FLAG_REQUEST | crate::diameter::codec::FLAG_PROXIABLE,
            command_code: CANCEL_LOCATION,
            application_id: S6A,
            hop_by_hop,
            end_to_end: 0x5151,
            avps: vec![
                Avp::utf8(dictionary::avp::SESSION_ID, 0, "hss-1.epc.example.net;1;1"),
                Avp::utf8(dictionary::avp::ORIGIN_HOST, 0, "hss-1.epc.example.net"),
                Avp::utf8(dictionary::avp::ORIGIN_REALM, 0, "epc.example.net"),
                Avp::utf8(
                    dictionary::avp::DESTINATION_HOST,
                    0,
                    "mme-1.epc.example.net",
                ),
                Avp::utf8(dictionary::avp::DESTINATION_REALM, 0, "epc.example.net"),
                Avp::utf8(dictionary::avp::USER_NAME, 0, "001010000000001"),
            ],
        }
        .to_wire()
    }

    /// A relay that sends a request to the directly connected peer its
    /// Destination-Host names (RFC 6733 section 6.1.6).
    const RELAY_SCRIPT: &str = concat!(
        "from siphon import diameter\n",
        "\n",
        "@diameter.on_request\n",
        "async def handle(request):\n",
        "    peer = diameter.peer_for_host(request.dest_host, tenant=request.peer.tenant)\n",
        "    if peer is None:\n",
        "        return request.reject(3002)\n",
        "    # One subscriber's request is a retransmission of the script's own.\n",
        "    again = request.extract_imsi() == '001010000000003'\n",
        "    return await request.forward_to(peer, timeout_secs=1.0, retransmitted=again)\n",
    );

    fn peer_config(origin_host: &str) -> PeerConfig {
        PeerConfig {
            origin_host: origin_host.to_string(),
            ..far_config()
        }
    }

    /// Accept one connection on a loopback port and complete its capabilities
    /// exchange as `origin_host`.
    async fn far_end(
        origin_host: &'static str,
    ) -> (
        u16,
        tokio::task::JoinHandle<(Arc<DiameterPeer>, mpsc::Receiver<IncomingRequest>)>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a loopback port");
        let port = listener.local_addr().expect("bound").port();
        let accepted = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("the relay connects");
            peer::accept(stream.into(), peer_config(origin_host))
                .await
                .expect("the capabilities exchange completes")
        });
        (port, accepted)
    }

    async fn listed(tenant: &str, host: &str) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while crate::diameter::directory::find(tenant, host).is_none() {
            assert!(Instant::now() < deadline, "{host} is never listed");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[test]
    fn a_request_for_a_directly_connected_host_is_relayed_to_that_peer() {
        let _serial = crate::script::async_pool::pool_test_guard();
        crate::script::async_pool::test_pools_runtime().block_on(async {
            crate::script::async_pool::ensure_test_pools();
            let engine = Arc::new(
                ScriptEngine::new_embedded(RELAY_SCRIPT).expect("the test script compiles"),
            );
            // The Rust namespace a configured server injects, in this script
            // only: the process-wide singleton would reach every other test.
            Python::attach(|python| {
                let namespace = Py::new(
                    python,
                    crate::script::api::diameter::PyDiameter::new(Arc::new(DiameterManager::new())),
                )
                .expect("the namespace is created");
                let state = engine.state();
                let handlers = state.handlers_for(&HandlerKind::DiameterOnRequest(None));
                let handler = handlers.first().expect("the relay handler is registered");
                handler
                    .callable
                    .bind(python)
                    .getattr("__globals__")
                    .and_then(|globals| globals.set_item("diameter", namespace))
                    .expect("the script's globals take the namespace");
            });
            let tenant = DiameterTenant {
                identity: DiameterTenantIdentity {
                    origin_host: "dra-1.epc.example.net".to_string(),
                    origin_realm: "epc.example.net".to_string(),
                },
                ..DiameterTenant::default()
            };
            let applications: TenantApplications = Arc::new(|_| vec![(10_415, S6A)]);
            let semaphore = Arc::new(Semaphore::new(8));

            // The HSS: a backend the relay dials.
            let (hss_port, hss) = far_end("hss-1.epc.example.net").await;
            spawn_backend_connection(
                "t-relay",
                &tenant,
                &DiameterServerEntry {
                    all_addresses: false,
                    name: "hss".to_string(),
                    host: "127.0.0.1".to_string(),
                    port: hss_port,
                    transport: "tcp".to_string(),
                    ..Default::default()
                },
                Arc::new(DiameterManager::new()),
                Arc::clone(&engine),
                Arc::clone(&semaphore),
                Arc::clone(&applications),
                "SIPhon",
                "1.0.0",
            );
            // The MME: a peer on a connection of its own, which answers.
            let (mme_port, mme) = far_end("mme-1.epc.example.net").await;
            spawn_serving_connection(
                "t-relay".to_string(),
                (
                    "dra-1.epc.example.net".to_string(),
                    "epc.example.net".to_string(),
                ),
                DiameterServerEntry {
                    all_addresses: false,
                    name: "mme".to_string(),
                    host: "127.0.0.1".to_string(),
                    port: mme_port,
                    transport: "tcp".to_string(),
                    ..Default::default()
                },
                Arc::clone(&engine),
                Arc::clone(&semaphore),
                Arc::clone(&applications),
                "SIPhon",
                "1.0.0",
            );
            let (hss_peer, _hss_incoming) = hss.await.expect("the HSS accepts");
            let (mme_peer, mut mme_incoming) = mme.await.expect("the MME accepts");
            let mme_answering = Arc::clone(&mme_peer);
            let (route_records_tx, mut route_records) = mpsc::channel::<(Vec<String>, u8, u32)>(4);
            tokio::spawn(async move {
                while let Some(incoming) = mme_incoming.recv().await {
                    let request = DiameterMsg::from_wire(&incoming.raw).expect("the CLR parses");
                    let records = request
                        .find_all(dictionary::avp::ROUTE_RECORD, 0)
                        .filter_map(|record| record.as_str())
                        .collect();
                    let _ = route_records_tx
                        .send((records, request.flags, request.end_to_end))
                        .await;
                    // One subscriber's requests are never answered.
                    if request.get_str(dictionary::avp::USER_NAME).as_deref()
                        == Some("001010000000002")
                    {
                        continue;
                    }
                    let answer = forward::build_answer(
                        &request,
                        "mme-1.epc.example.net",
                        "epc.example.net",
                        2001,
                        None,
                    );
                    let _ = mme_answering.send_response(answer.to_wire()).await;
                }
            });
            listed("t-relay", "hss-1.epc.example.net").await;
            listed("t-relay", "mme-1.epc.example.net").await;

            let answer = hss_peer
                .send_request_timeout(
                    cancel_location(0x7000_0000 + hss_peer.next_hbh()),
                    Duration::from_secs(5),
                )
                .await
                .expect("the relay answers");
            let answer = DiameterMsg::from_wire(&answer.raw).expect("the answer parses");
            assert_eq!(answer.answer_result_codes().0, Some(2001));
            assert_eq!(
                answer.get_str(dictionary::avp::ORIGIN_HOST).as_deref(),
                Some("mme-1.epc.example.net"),
                "the MME answered: the request reached the peer its Destination-Host names"
            );
            // RFC 6733 section 6.1.9: the identity of the peer the request
            // was received from, which is the HSS, not the relay itself.
            let (records, flags, _) = route_records.recv().await.expect("the MME saw the request");
            assert_eq!(records, vec!["hss-1.epc.example.net".to_string()]);
            assert_eq!(
                flags & crate::diameter::codec::FLAG_RETRANSMITTED,
                0,
                "a request forwarded as it came has no T flag"
            );

            // The MME stays silent. The relay's 3004 must carry the HSS's own
            // Hop-by-Hop Identifier, which is how the HSS matches it (RFC 6733
            // section 6.2). The HSS's identifiers start at 0x7000_0000, apart
            // from the relay's counter towards the MME, which also starts at 1.
            let mut silent =
                DiameterMsg::from_wire(&cancel_location(0x7000_0000 + hss_peer.next_hbh()))
                    .expect("the CLR parses");
            silent
                .avps
                .retain(|avp| avp.code != dictionary::avp::USER_NAME);
            silent
                .avps
                .push(Avp::utf8(dictionary::avp::USER_NAME, 0, "001010000000002"));
            let answer = hss_peer
                .send_request_timeout(silent.to_wire(), Duration::from_secs(5))
                .await
                .expect("the relay's own answer reaches the HSS");
            let answer = DiameterMsg::from_wire(&answer.raw).expect("the answer parses");
            assert_eq!(answer.answer_result_codes().0, Some(3004));
            route_records
                .recv()
                .await
                .expect("the MME saw the second request");

            // A script that retransmits sets T (RFC 6733 section 5.5.4); the
            // End-to-End Identifier stays, the Hop-by-Hop is the relay's.
            let mut again =
                DiameterMsg::from_wire(&cancel_location(0x7000_0000 + hss_peer.next_hbh()))
                    .expect("the CLR parses");
            again
                .avps
                .retain(|avp| avp.code != dictionary::avp::USER_NAME);
            again
                .avps
                .push(Avp::utf8(dictionary::avp::USER_NAME, 0, "001010000000003"));
            let answer = hss_peer
                .send_request_timeout(again.to_wire(), Duration::from_secs(5))
                .await
                .expect("the relay answers");
            let answer = DiameterMsg::from_wire(&answer.raw).expect("the answer parses");
            assert_eq!(answer.answer_result_codes().0, Some(2001));
            let (_, flags, end_to_end) = route_records
                .recv()
                .await
                .expect("the MME saw the retransmission");
            assert_ne!(
                flags & crate::diameter::codec::FLAG_RETRANSMITTED,
                0,
                "retransmitted=True sets the T flag"
            );
            assert_eq!(end_to_end, 0x5151, "End-to-End Identifier preserved");

            // A host no connection has: the relay's own 3002.
            let mut unknown =
                DiameterMsg::from_wire(&cancel_location(0x7000_0000 + hss_peer.next_hbh()))
                    .expect("the CLR parses");
            unknown
                .avps
                .retain(|avp| avp.code != dictionary::avp::DESTINATION_HOST);
            unknown.avps.push(Avp::utf8(
                dictionary::avp::DESTINATION_HOST,
                0,
                "mme-9.epc.example.net",
            ));
            let answer = hss_peer
                .send_request_timeout(unknown.to_wire(), Duration::from_secs(5))
                .await
                .expect("the relay answers");
            let answer = DiameterMsg::from_wire(&answer.raw).expect("the answer parses");
            assert_eq!(answer.answer_result_codes().0, Some(3002));
            mme_peer.shutdown();
            hss_peer.shutdown();
        });
    }

    // A plain test that blocks on the pools' runtime, as the other dispatch
    // tests do: the serialising guard is a std mutex.
    #[test]
    fn a_request_a_backend_sends_on_its_connection_is_served_and_the_backend_is_listed() {
        let _serial = crate::script::async_pool::pool_test_guard();
        crate::script::async_pool::test_pools_runtime().block_on(async {
            crate::script::async_pool::ensure_test_pools();
            let engine =
                Arc::new(ScriptEngine::new_embedded(SCRIPT).expect("the test script compiles"));

            // The backend: accepts the relay's connection and answers its CER.
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("a loopback port");
            let port = listener.local_addr().expect("bound").port();
            let backend = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.expect("the relay connects");
                peer::accept(stream.into(), far_config())
                    .await
                    .expect("the capabilities exchange completes")
            });

            let tenant = DiameterTenant {
                identity: DiameterTenantIdentity {
                    origin_host: "dra-0.epc.example.net".to_string(),
                    origin_realm: "epc.example.net".to_string(),
                },
                ..DiameterTenant::default()
            };
            let server = DiameterServerEntry {
                all_addresses: false,
                name: "hss".to_string(),
                host: "127.0.0.1".to_string(),
                port,
                transport: "tcp".to_string(),
                ..Default::default()
            };
            let applications: TenantApplications = Arc::new(|_| vec![(10_415, S6A)]);
            spawn_backend_connection(
                "t-backend",
                &tenant,
                &server,
                Arc::new(DiameterManager::new()),
                Arc::clone(&engine),
                Arc::new(Semaphore::new(8)),
                applications,
                "SIPhon",
                "1.0.0",
            );

            let (backend_peer, _backend_incoming) =
                tokio::time::timeout(Duration::from_secs(5), backend)
                    .await
                    .expect("the relay dials its backend")
                    .expect("the backend task completes");
            assert_eq!(
                backend_peer.remote_origin_host(),
                Some("dra-0.epc.example.net"),
                "an accepted connection records the CER's Origin-Host"
            );

            // Listed by the CEA's Origin-Host once the connection is open.
            let deadline = Instant::now() + Duration::from_secs(5);
            let listed = loop {
                if let Some(found) =
                    crate::diameter::directory::find("t-backend", "HSS-1.epc.example.net")
                {
                    break found;
                }
                assert!(Instant::now() < deadline, "the backend is never listed");
                tokio::time::sleep(Duration::from_millis(10)).await;
            };
            assert_eq!(listed.0, "hss");
            assert_eq!(listed.1.remote_origin_realm(), Some("epc.example.net"));

            // RFC 6733 lets either end send requests: the backend's own
            // request is served, not dropped.
            let answer = backend_peer
                .send_request_timeout(
                    cancel_location(backend_peer.next_hbh()),
                    Duration::from_secs(5),
                )
                .await
                .expect("the relay answers a request its backend sends");
            let answer = DiameterMsg::from_wire(&answer.raw).expect("the answer parses");
            assert_eq!(answer.command_code, CANCEL_LOCATION);
            assert_eq!(answer.answer_result_codes().0, Some(2001));

            // Gone from the directory once the backend closes the connection.
            backend_peer.shutdown();
            let deadline = Instant::now() + Duration::from_secs(5);
            while crate::diameter::directory::find("t-backend", "hss-1.epc.example.net").is_some() {
                assert!(Instant::now() < deadline, "a closed backend stays listed");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
    }
}
