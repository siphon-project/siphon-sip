//! External remote-control plane (ARI/ESL-class) — protocol-agnostic substrate
//! + per-protocol adapters.
//!
//! An out-of-process application connects over a WebSocket (either inbound
//! persistent, or siphon dials it per handed-over call) and drives calls that a
//! Python `@b2bua.on_invite` handler explicitly hands over with
//! `call.handover("app")` (the ARI *Stasis* model). Calls not handed over cost
//! nothing.
//!
//! ## Substrate vs adapter
//!
//! The **substrate** ([`listener`], [`outbound`], [`registry`], [`protocol`])
//! owns the WebSocket transport, JSON envelope, auth, app registry, ownership,
//! event bus + backpressure, and command routing *by module*. It knows nothing
//! about SIP — it moves opaque `serde_json::Value` DTOs between apps and
//! adapters.
//!
//! An **adapter** ([`ControlAdapter`]) owns one protocol's resource model + maps
//! generic verbs onto its internal machinery. The SIP adapter
//! ([`sip_adapter`]) lives in core (and would move with SIP if extracted); other
//! protocols register their own via [`register_control_adapter`](crate::server::SiphonServer::register_control_adapter).
//!
//! ## I/O discipline (the load-bearing rule)
//!
//! Control-socket I/O is pure async tokio; event fan-out is `try_push` on a
//! bounded per-connection queue (never `.await`); command ingress is an
//! unbounded flume send then an awaited `oneshot`; and `apply` performs only the
//! bounded local action and returns immediately — a far-end outcome (the callee
//! answering / BYEing) arrives later as an event, never as the command reply.

pub mod listener;
pub mod outbound;
pub mod protocol;
#[cfg(test)]
mod refusal_tests;
pub mod registration;
pub mod registry;
pub mod sip_adapter;

/// Bound on one WebSocket write to a controller.
///
/// The outbound queue in front of these writers never parks a producer (it is a
/// mutex-and-notify queue with an explicit slow-consumer policy), so a stalled
/// write cannot wedge the engine — but unbounded it still pins the write task,
/// its connection and its queue for the life of the process, with the socket
/// still showing as established. Bounding it closes the connection instead, and
/// a controller that wants to come back can reconnect.
pub(crate) const CONTROL_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use futures_util::future::BoxFuture;
use serde::Serialize;
use tracing::{debug, error, info, warn};

use crate::config::ControlConfig;

pub use protocol::{
    CommandFrame, ControlErrorCode, ControlResult, EventFrame, HelloArgs, ReplyFrame, ReplyStatus,
    PROTOCOL_VERSION, SUBPROTOCOL,
};
pub use registry::{
    ChannelRef, ConnHandle, ControlBus, ControlCommand, HangupInitiator, OfferOutcome,
    OutboundFrame, OutboundQueue, Ownership, PushOutcome, SlowConsumerPolicy, TransferOutcome,
    TransferReferrer, TransferStage, CHANNEL_TOMBSTONE_GRACE,
};

/// Push an event to the control channel owning `sip_call_id`, if the call is
/// controlled. A no-op when the control plane is not installed. Signalling-path
/// helper — never blocks, never panics.
pub fn notify_channel_event(sip_call_id: &str, event: &str, payload: serde_json::Value) {
    #[cfg(test)]
    channel_event_capture::record(sip_call_id, event, &payload);
    if let Some(bus) = ControlBus::global() {
        bus.forward_channel_event(sip_call_id, event, payload);
    }
}

/// Deliver the media engine's summary for `sip_call_id` as `MediaSummary`: to
/// the call's live channel, or, after `StasisEnd` removed it, to the connection
/// that owned it within [`CHANNEL_TOMBSTONE_GRACE`]. A no-op when the control
/// plane is not installed or nobody controlled the call.
pub fn notify_media_summary(sip_call_id: &str, payload: serde_json::Value) {
    #[cfg(test)]
    channel_event_capture::record(sip_call_id, "MediaSummary", &payload);
    if let Some(bus) = ControlBus::global() {
        bus.forward_media_summary(sip_call_id, payload);
    }
}

/// Publish an application-level event of `class` to every app that opted into
/// it (`control.apps[].events`). A no-op when the control plane is not
/// installed. Signalling-path helper — never blocks, never panics.
pub fn notify_app_event(class: &str, event: &str, payload: serde_json::Value) {
    #[cfg(test)]
    app_event_capture::record(event, &payload);
    if let Some(bus) = ControlBus::global_ref() {
        bus.publish_app_event(class, event, payload);
    }
}

/// Whether any configured app opted into the application-level event `class`.
///
/// Asked before the work that builds such an event, so a deployment nobody
/// subscribed to it pays nothing: the answer is fixed at start-up, and without
/// a control plane it is `false`.
pub fn app_event_wanted(class: &str) -> bool {
    #[cfg(test)]
    if app_event_capture::active() {
        return true;
    }
    ControlBus::global_ref().is_some_and(|bus| bus.wants_app_class(class))
}

/// What [`notify_app_event`] was asked to publish, for the AoRs a test watches.
///
/// The application-level twin of [`channel_event_capture`], for the same
/// reason: the bus is process-global. Keyed by the payload's `aor`, so each
/// test reads only the events of the extensions it registered. Watching turns
/// [`app_event_wanted`] on for the rest of the test binary; events for an AoR
/// nobody watches are dropped at once.
#[cfg(test)]
pub(crate) mod app_event_capture {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Mutex, OnceLock};

    /// `(event, payload)` in the order they were published.
    pub(crate) type Captured = Vec<(String, serde_json::Value)>;

    static ACTIVE: AtomicBool = AtomicBool::new(false);

    fn store() -> &'static Mutex<HashMap<String, Captured>> {
        static STORE: OnceLock<Mutex<HashMap<String, Captured>>> = OnceLock::new();
        STORE.get_or_init(|| Mutex::new(HashMap::new()))
    }

    /// Start recording the events published for `aor`.
    pub(crate) fn watch(aor: &str) {
        let mut store = store().lock().unwrap_or_else(|error| error.into_inner());
        store.insert(aor.to_string(), Vec::new());
        ACTIVE.store(true, Ordering::SeqCst);
    }

    pub(super) fn active() -> bool {
        ACTIVE.load(Ordering::SeqCst)
    }

    pub(super) fn record(event: &str, payload: &serde_json::Value) {
        let Some(aor) = payload.get("aor").and_then(|aor| aor.as_str()) else {
            return;
        };
        let mut store = store().lock().unwrap_or_else(|error| error.into_inner());
        if let Some(captured) = store.get_mut(aor) {
            captured.push((event.to_string(), payload.clone()));
        }
    }

    /// The events published for `aor` since the last look.
    pub(crate) fn take(aor: &str) -> Captured {
        let mut store = store().lock().unwrap_or_else(|error| error.into_inner());
        store.get_mut(aor).map(std::mem::take).unwrap_or_default()
    }
}

/// What [`notify_channel_event`] was asked to publish, for the Call-IDs a test
/// watches.
///
/// The bus it publishes on is process-global and installed once, and installing
/// one in the library tests would change what every other test sees (a handover
/// with no bus fails fast, for one). This records the event at the one function
/// every channel event passes through, before the bus is looked up, so a test can
/// read the events a signalling path produced without one. Only a watched
/// Call-ID is recorded, so the lib test binary does not accumulate the events of
/// every call it ever ran.
#[cfg(test)]
pub(crate) mod channel_event_capture {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};

    /// `(event, payload)` in the order they were published.
    pub(crate) type Captured = Vec<(String, serde_json::Value)>;

    fn store() -> &'static Mutex<HashMap<String, Captured>> {
        static STORE: OnceLock<Mutex<HashMap<String, Captured>>> = OnceLock::new();
        STORE.get_or_init(|| Mutex::new(HashMap::new()))
    }

    /// Start recording the events published for `sip_call_id`.
    pub(crate) fn watch(sip_call_id: &str) {
        let mut store = store().lock().unwrap_or_else(|error| error.into_inner());
        store.insert(sip_call_id.to_string(), Vec::new());
    }

    pub(crate) fn record(sip_call_id: &str, event: &str, payload: &serde_json::Value) {
        let mut store = store().lock().unwrap_or_else(|error| error.into_inner());
        if let Some(captured) = store.get_mut(sip_call_id) {
            captured.push((event.to_string(), payload.clone()));
        }
    }

    /// The events published for `sip_call_id` since the last look.
    pub(crate) fn take(sip_call_id: &str) -> Captured {
        let mut store = store().lock().unwrap_or_else(|error| error.into_inner());
        store
            .get_mut(sip_call_id)
            .map(std::mem::take)
            .unwrap_or_default()
    }
}

/// The resolved target of an adapter command. The substrate resolves + ownership
/// -checks a `{channel}` target before handing the command to the adapter, so an
/// adapter never sees a channel its connection does not own.
#[derive(Debug, Clone)]
pub enum ResolvedTarget {
    /// A channel the commanding connection owns.
    Channel(ChannelRef),
    /// No addressable resource (module-level verb).
    None,
}

/// The authenticated connection a command arrived on.
///
/// Carried alongside the resolved target because a verb that *creates* a
/// resource (`originate`) has no target to resolve ownership from and must
/// still register what it creates to exactly one owner — the connection that
/// asked for it. Server-authoritative: the substrate fills this in from the
/// authenticated socket, it is never read off the frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOrigin {
    /// The application the connection authenticated as.
    pub app: String,
    /// The originating connection id.
    pub conn_id: u64,
}

/// A command handed to an adapter, with its target already resolved +
/// ownership-checked by the substrate. `verb`/`args` are opaque to the substrate.
#[derive(Debug, Clone)]
pub struct AdapterCommand {
    /// The verb to apply (adapter-defined).
    pub verb: String,
    /// The arguments (adapter-defined opaque JSON).
    pub args: serde_json::Value,
    /// The resolved, ownership-checked target.
    pub target: ResolvedTarget,
    /// The authenticated connection this command came in on.
    pub origin: CommandOrigin,
}

/// Introspection schema for one adapter (`describe`).
#[derive(Debug, Clone, Serialize)]
pub struct AdapterSchema {
    /// The routing key (`"sip"`, `"smpp"`, …).
    pub module: String,
    /// The verbs this adapter accepts.
    pub verbs: Vec<VerbSchema>,
    /// The events this adapter emits.
    pub events: Vec<String>,
}

/// One verb in an [`AdapterSchema`].
#[derive(Debug, Clone, Serialize)]
pub struct VerbSchema {
    /// The verb name.
    pub verb: String,
    /// A one-line human summary.
    pub summary: String,
}

/// A per-protocol control adapter. Implementors map generic verbs onto their
/// own machinery and (de)serialize their own `args`/`payload` — the substrate
/// never parses them.
pub trait ControlAdapter: Send + Sync {
    /// The routing key (`"sip"`, `"smpp"`, …).
    fn module(&self) -> &str;

    /// Apply one command's **local, bounded** action and return immediately.
    /// Must never wait on a far-end outcome (rule #4): the callee's answer / ACK
    /// / BYE-200 arrive later as events.
    fn apply<'a>(&'a self, command: AdapterCommand) -> BoxFuture<'a, ControlResult>;

    /// The adapter's verb/event schema (for `describe` + generated docs/SDKs).
    fn describe(&self) -> AdapterSchema;
}

/// Boot the control plane: build + install the [`ControlBus`], spawn the command
/// consumer, and start the inbound WebSocket listener (if `control.listen` is
/// set). Per-call-connect apps are dialed lazily at handover, so they need no
/// boot-time listener.
///
/// `extra_adapters` are the adapters registered by a host binary via
/// `SiphonServer::register_control_adapter`; the built-in SIP adapter is always
/// registered.
pub fn spawn_control_plane(config: &ControlConfig, extra_adapters: Vec<Arc<dyn ControlAdapter>>) {
    let mut adapters: HashMap<String, Arc<dyn ControlAdapter>> = HashMap::new();
    let sip: Arc<dyn ControlAdapter> = Arc::new(sip_adapter::SipControlAdapter::new());
    adapters.insert(sip.module().to_string(), sip);
    for adapter in extra_adapters {
        let module = adapter.module().to_string();
        if adapters.insert(module.clone(), adapter).is_some() {
            warn!(module = %module, "control plane: duplicate adapter module — later registration wins");
        }
    }

    let (command_tx, command_rx) = flume::unbounded();
    let policy = SlowConsumerPolicy::from_config(&config.limits.slow_consumer);
    let bus = ControlBus::new(
        command_tx,
        config.apps.clone(),
        config.limits.event_queue_depth,
        policy,
        config.limits.reattach_grace_secs,
        config.limits.handoff_deadline_ms,
    );
    if ControlBus::install(Arc::clone(&bus)).is_err() {
        warn!("control plane already installed — ignoring second boot");
        return;
    }

    let adapters = Arc::new(adapters);

    // Command consumer: routes each command to its adapter (or handles a
    // substrate verb) as a plain async task — zero blocking-pool slots.
    tokio::spawn(run_consumer(
        Arc::clone(&bus),
        Arc::clone(&adapters),
        command_rx,
    ));

    if let Some(listen) = config.listen.as_deref() {
        match listen.parse::<SocketAddr>() {
            Ok(addr) => {
                let tls = config.tls.clone();
                let bus = Arc::clone(&bus);
                tokio::spawn(async move { listener::serve(addr, bus, tls.as_ref()).await });
            }
            Err(error) => {
                error!(%listen, %error, "invalid control.listen address — inbound control disabled");
            }
        }
    }

    let modules: Vec<String> = adapters.keys().cloned().collect();
    info!(
        apps = config.apps.len(),
        listen = ?config.listen,
        ?modules,
        "control plane started"
    );
}

/// The command consumer. One task; each command is applied on its own spawned
/// task so a slow adapter for one command never head-of-line-blocks another.
pub(crate) async fn run_consumer(
    bus: Arc<ControlBus>,
    adapters: Arc<HashMap<String, Arc<dyn ControlAdapter>>>,
    command_rx: flume::Receiver<ControlCommand>,
) {
    while let Ok(command) = command_rx.recv_async().await {
        let bus = Arc::clone(&bus);
        let adapters = Arc::clone(&adapters);
        tokio::spawn(async move {
            let ControlCommand {
                app,
                conn_id,
                module,
                verb,
                target,
                args,
                response_tx,
                ..
            } = command;
            let result = dispatch(
                &bus,
                &adapters,
                &app,
                conn_id,
                module.as_deref(),
                &verb,
                target,
                args,
            )
            .await;
            let _ = response_tx.send(result);
        });
    }
}

/// Apply one command and log what it did.
///
/// The logging is here rather than in each verb because every refusal has to be
/// covered, including the ones the substrate answers before an adapter is
/// reached. A verb that is *carried out* leaves its own trace (the call's
/// logging, the CDR); a verb that is **refused** left none, so a controller told
/// "siphon refused it" could not be corroborated from siphon's side at all — and
/// the natural reading of a silent log is that the command never arrived.
#[allow(clippy::too_many_arguments)]
async fn dispatch(
    bus: &Arc<ControlBus>,
    adapters: &HashMap<String, Arc<dyn ControlAdapter>>,
    app: &str,
    conn_id: u64,
    module: Option<&str>,
    verb: &str,
    target: serde_json::Value,
    args: serde_json::Value,
) -> ControlResult {
    // Both are moved into the dispatch below. `originate` names the channel it
    // is about to create in `args`, every other verb in `target`.
    let channel_id = json_str(&target, "channel").or_else(|| json_str(&args, "channel"));
    let result = dispatch_verb(bus, adapters, app, conn_id, module, verb, target, args).await;
    log_command_outcome(bus, app, module, verb, channel_id.as_deref(), &result);
    result
}

/// Read a string member of a JSON object, if it is one and it is set.
fn json_str(value: &serde_json::Value, name: &str) -> Option<String> {
    value
        .get(name)
        .and_then(|value| value.as_str())
        .map(str::to_string)
}

/// One log line per applied command: `debug` when it was carried out, `warn`
/// when the controller asked for something impossible, `error` when the stack
/// could not do something possible (`unavailable` — the thing behind the verb is
/// not there).
///
/// One message string across both refusal levels on purpose: a single grep finds
/// every refusal, and the level is what separates "look in the controller" from
/// "look in siphon". Fields are the ones already in hand — the application, the
/// channel, its SIP Call-ID (the CDR / HEP / capture join key), the verb, the
/// stable error code and the message the controller got.
fn log_command_outcome(
    bus: &Arc<ControlBus>,
    app: &str,
    module: Option<&str>,
    verb: &str,
    channel_id: Option<&str>,
    result: &ControlResult,
) {
    let channel = channel_id.unwrap_or("-");
    let module = module.unwrap_or("-");
    let sip_call_id = channel_id
        .and_then(|channel| bus.sip_call_id_for_channel(channel))
        .unwrap_or_else(|| "-".to_string());
    match result {
        ControlResult::Ok(_) => {
            debug!(
                app,
                module, verb, channel, sip_call_id, "control plane: command applied"
            );
        }
        ControlResult::Error { code, message, .. } if code.is_caller_fault() => {
            warn!(
                app,
                module,
                verb,
                channel,
                sip_call_id,
                code = code.as_str(),
                error = %message,
                "control plane: command refused"
            );
        }
        ControlResult::Error { code, message, .. } => {
            error!(
                app,
                module,
                verb,
                channel,
                sip_call_id,
                code = code.as_str(),
                error = %message,
                "control plane: command refused"
            );
        }
    }
}

/// Route one command: substrate verbs (`resync`/`describe`/`set_var`/`get_var`,
/// `registrations`/`outbound_registrations`) are handled here; everything else
/// routes to the adapter named by `module` after the target is resolved +
/// ownership-checked.
#[allow(clippy::too_many_arguments)]
async fn dispatch_verb(
    bus: &Arc<ControlBus>,
    adapters: &HashMap<String, Arc<dyn ControlAdapter>>,
    app: &str,
    conn_id: u64,
    module: Option<&str>,
    verb: &str,
    target: serde_json::Value,
    args: serde_json::Value,
) -> ControlResult {
    match verb {
        "resync" => {
            let owned = bus.resync(app, conn_id);
            let channels: Vec<serde_json::Value> = owned
                .into_iter()
                .map(|channel| channel_snapshot(bus, &channel))
                .collect();
            return ControlResult::Ok(serde_json::json!({ "channels": channels }));
        }
        "registrations" | "outbound_registrations" => {
            return registration::state_verb(bus, app, verb, &args);
        }
        "describe" => {
            let schemas: Vec<AdapterSchema> = adapters.values().map(|a| a.describe()).collect();
            return match serde_json::to_value(&schemas) {
                Ok(value) => ControlResult::Ok(serde_json::json!({ "adapters": value })),
                Err(error) => ControlResult::error(
                    ControlErrorCode::Unavailable,
                    format!("failed to serialize schema: {error}"),
                ),
            };
        }
        "set_var" | "get_var" => {
            let channel_id = match target.get("channel").and_then(|v| v.as_str()) {
                Some(id) => id.to_string(),
                None => {
                    return ControlResult::error(
                        ControlErrorCode::BadRequest,
                        "set_var/get_var require target.channel",
                    );
                }
            };
            match bus.owns(&channel_id, app, conn_id) {
                Ownership::Unknown => {
                    return ControlResult::error(ControlErrorCode::NotFound, "no such channel");
                }
                Ownership::Forbidden => {
                    return ControlResult::error(
                        ControlErrorCode::Forbidden,
                        "channel owned by another app",
                    );
                }
                Ownership::Owned(_) => {}
            }
            if verb == "set_var" {
                let key = args.get("key").and_then(|v| v.as_str());
                let value = args.get("value").and_then(|v| v.as_str());
                return match (key, value) {
                    (Some(key), Some(value)) => {
                        bus.set_var(&channel_id, key, value);
                        ControlResult::Ok(serde_json::json!({ "channel": channel_id, "key": key }))
                    }
                    _ => ControlResult::error(
                        ControlErrorCode::BadRequest,
                        "set_var requires args.key and args.value",
                    ),
                };
            } else {
                let key = match args.get("key").and_then(|v| v.as_str()) {
                    Some(key) => key,
                    None => {
                        return ControlResult::error(
                            ControlErrorCode::BadRequest,
                            "get_var requires args.key",
                        );
                    }
                };
                let value = bus.get_var(&channel_id, key);
                return ControlResult::Ok(
                    serde_json::json!({ "channel": channel_id, "key": key, "value": value }),
                );
            }
        }
        _ => {}
    }

    // Adapter verb: route by module. Default to the sole adapter when a single
    // one is registered and the client omitted `module`.
    let module_name = match module {
        Some(name) => name.to_string(),
        None if adapters.len() == 1 => adapters.keys().next().cloned().unwrap_or_default(),
        None => {
            return ControlResult::error(
                ControlErrorCode::BadRequest,
                "command is missing a 'module' (adapter routing key)",
            );
        }
    };
    let adapter = match adapters.get(&module_name) {
        Some(adapter) => adapter,
        None => {
            return ControlResult::error(
                ControlErrorCode::BadRequest,
                format!("unknown module '{module_name}'"),
            );
        }
    };

    // Resolve + ownership-check a channel target when present.
    let resolved = match target.get("channel").and_then(|v| v.as_str()) {
        Some(channel_id) => match bus.owns(channel_id, app, conn_id) {
            Ownership::Owned(channel) => ResolvedTarget::Channel(channel),
            Ownership::Forbidden => {
                return ControlResult::error(
                    ControlErrorCode::Forbidden,
                    "channel owned by another app",
                );
            }
            Ownership::Unknown => {
                return ControlResult::error(
                    ControlErrorCode::NotFound,
                    "no such channel (already gone?)",
                );
            }
        },
        None => ResolvedTarget::None,
    };

    adapter
        .apply(AdapterCommand {
            verb: verb.to_string(),
            args,
            target: resolved,
            origin: CommandOrigin {
                app: app.to_string(),
                conn_id,
            },
        })
        .await
}

/// Build a resync channel snapshot (ids + current state + vars).
fn channel_snapshot(bus: &Arc<ControlBus>, channel: &ChannelRef) -> serde_json::Value {
    let state = crate::b2bua::actor::global_call_store()
        .and_then(|store| {
            store
                .get_call(&channel.call_actor_id)
                .map(|call| call_state_str(&call.state))
        })
        .unwrap_or("gone");
    // A fax in progress is reported, so a controller that reconnects mid-fax
    // knows the fax_id its events will name. `null` with none.
    let fax = crate::rtpengine::fax::armed_on(&channel.sip_call_id).map(|fax| fax.snapshot());
    serde_json::json!({
        "channel": channel.channel_id,
        "call_id": channel.call_actor_id,
        "sip_call_id": channel.sip_call_id,
        "state": state,
        "vars": bus.vars(&channel.channel_id),
        "fax": fax,
    })
}

/// Render a `CallState` to the wire string the control app sees.
pub(in crate::control) fn call_state_str(state: &crate::b2bua::actor::CallState) -> &'static str {
    state.as_str()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ControlAppConfig;

    fn app_cfg(name: &str) -> ControlAppConfig {
        ControlAppConfig {
            name: name.to_string(),
            token: "tok".to_string(),
            per_call_connect: false,
            connect_url: None,
            on_lost: Some("hangup".to_string()),
            ca_file: None,
            events: Vec::new(),
        }
    }

    fn sip_only() -> HashMap<String, Arc<dyn ControlAdapter>> {
        let mut adapters: HashMap<String, Arc<dyn ControlAdapter>> = HashMap::new();
        adapters.insert(
            "sip".to_string(),
            Arc::new(sip_adapter::SipControlAdapter::new()),
        );
        adapters
    }

    fn bus_with_channel() -> (Arc<ControlBus>, Arc<ConnHandle>) {
        let (command_tx, _rx) = flume::unbounded();
        let bus = ControlBus::new(
            command_tx,
            vec![app_cfg("ivr-app"), app_cfg("other")],
            64,
            SlowConsumerPolicy::DropOldest,
            10,
            3000,
        );
        let conn = bus.register_connection("ivr-app");
        bus.register_channel(
            "ch1",
            &conn,
            "call-uuid",
            "sipcid@h",
            "hangup",
            Default::default(),
        );
        (bus, conn)
    }

    #[tokio::test]
    async fn describe_lists_registered_adapters() {
        let (bus, conn) = bus_with_channel();
        let result = dispatch(
            &bus,
            &sip_only(),
            "ivr-app",
            conn.id,
            None,
            "describe",
            serde_json::Value::Null,
            serde_json::Value::Null,
        )
        .await;
        match result {
            ControlResult::Ok(value) => {
                let adapters = value["adapters"].as_array().unwrap();
                assert!(adapters.iter().any(|a| a["module"] == "sip"));
            }
            other => panic!("expected ok, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn set_var_then_get_var_roundtrips_with_ownership() {
        let (bus, conn) = bus_with_channel();
        let set = dispatch(
            &bus,
            &sip_only(),
            "ivr-app",
            conn.id,
            None,
            "set_var",
            serde_json::json!({ "channel": "ch1" }),
            serde_json::json!({ "key": "queue", "value": "support" }),
        )
        .await;
        assert!(matches!(set, ControlResult::Ok(_)));

        let get = dispatch(
            &bus,
            &sip_only(),
            "ivr-app",
            conn.id,
            None,
            "get_var",
            serde_json::json!({ "channel": "ch1" }),
            serde_json::json!({ "key": "queue" }),
        )
        .await;
        match get {
            ControlResult::Ok(value) => assert_eq!(value["value"], "support"),
            other => panic!("expected ok, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn cross_app_target_is_forbidden() {
        let (bus, _conn) = bus_with_channel();
        let intruder = bus.register_connection("other");
        let result = dispatch(
            &bus,
            &sip_only(),
            "other",
            intruder.id,
            Some("sip"),
            "answer",
            serde_json::json!({ "channel": "ch1" }),
            serde_json::json!({ "code": 200 }),
        )
        .await;
        assert!(matches!(
            result,
            ControlResult::Error {
                code: ControlErrorCode::Forbidden,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn unknown_channel_is_not_found() {
        let (bus, conn) = bus_with_channel();
        let result = dispatch(
            &bus,
            &sip_only(),
            "ivr-app",
            conn.id,
            Some("sip"),
            "answer",
            serde_json::json!({ "channel": "nope" }),
            serde_json::json!({ "code": 200 }),
        )
        .await;
        assert!(matches!(
            result,
            ControlResult::Error {
                code: ControlErrorCode::NotFound,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn unknown_module_is_bad_request() {
        let (bus, conn) = bus_with_channel();
        let result = dispatch(
            &bus,
            &sip_only(),
            "ivr-app",
            conn.id,
            Some("smpp"),
            "submit_sm",
            serde_json::Value::Null,
            serde_json::Value::Null,
        )
        .await;
        assert!(matches!(
            result,
            ControlResult::Error {
                code: ControlErrorCode::BadRequest,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn resync_enumerates_owned_channels() {
        let (bus, conn) = bus_with_channel();
        let result = dispatch(
            &bus,
            &sip_only(),
            "ivr-app",
            conn.id,
            None,
            "resync",
            serde_json::Value::Null,
            serde_json::Value::Null,
        )
        .await;
        match result {
            ControlResult::Ok(value) => {
                let channels = value["channels"].as_array().unwrap();
                assert_eq!(channels.len(), 1);
                assert_eq!(channels[0]["channel"], "ch1");
                assert_eq!(channels[0]["sip_call_id"], "sipcid@h");
                assert!(channels[0]["fax"].is_null(), "no fax armed");
            }
            other => panic!("expected ok, got {other:?}"),
        }
    }

    /// A reconnecting controller learns of the fax in progress on its channel.
    #[tokio::test]
    async fn resync_carries_a_fax_in_progress() {
        let (command_tx, _rx) = flume::unbounded();
        let bus = ControlBus::new(
            command_tx,
            vec![app_cfg("fax-app")],
            64,
            SlowConsumerPolicy::DropOldest,
            10,
            3000,
        );
        let conn = bus.register_connection("fax-app");
        bus.register_channel(
            "fax-ch",
            &conn,
            "fax-call-uuid",
            "resync-fax@192.0.2.10",
            "hangup",
            Default::default(),
        );
        crate::rtpengine::fax::record_armed(crate::rtpengine::fax::FaxRecord {
            fax_id: "fax-resync-1".to_string(),
            engine_call_id: "resync-fax@192.0.2.10".to_string(),
            from_tag: "caller-tag".to_string(),
            sip_call_id: "resync-fax@192.0.2.10".to_string(),
            direction: crate::rtpengine::fax::FaxDirection::Receive,
            t38: crate::rtpengine::fax::T38Policy::Prefer,
            transport: Some("t38".to_string()),
            pages: 2,
            owner: 0,
        });
        let result = dispatch(
            &bus,
            &sip_only(),
            "fax-app",
            conn.id,
            None,
            "resync",
            serde_json::Value::Null,
            serde_json::Value::Null,
        )
        .await;
        crate::rtpengine::fax::fax_registry().remove("fax-resync-1");
        match result {
            ControlResult::Ok(value) => {
                assert_eq!(
                    value["channels"][0]["fax"],
                    serde_json::json!({
                        "fax_id": "fax-resync-1",
                        "direction": "receive",
                        "t38": "prefer",
                        "transport": "t38",
                        "pages": 2,
                    })
                );
            }
            other => panic!("expected ok, got {other:?}"),
        }
    }
}
