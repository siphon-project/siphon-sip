//! App clients: WebRTC apps that call through siphon over HTTPS signalling
//! and a data channel, instead of SIP.
//!
//! An app posts its offer to `/notify`; siphon authenticates it with the
//! operator's auth service, answers the data-only session through the media
//! engine, and from then on the app signals over its data channel. Inside
//! siphon each app session is a SIP UA on an in-process transport, so its
//! calls reach the B2BUA and the control plane exactly as SIP calls do.

pub mod auth;
pub mod channel;
pub mod channels;
pub mod driver;
pub mod early_ice;
pub mod envelope;
pub mod freshness;
pub mod front_door;
pub mod front_door_task;
pub mod incoming;
pub mod listener;
pub mod session;
pub mod ua;
pub mod ua_callee;
pub mod wake;

use std::sync::{Arc, OnceLock};

use driver::AppConnections;

/// Every listener's live sessions, once a listener has started.
static CONNECTIONS: OnceLock<Arc<AppConnections>> = OnceLock::new();

/// The live app sessions, `None` when no app-client listener runs.
pub fn connections() -> Option<&'static Arc<AppConnections>> {
    CONNECTIONS.get()
}

fn connections_or_init() -> Arc<AppConnections> {
    CONNECTIONS.get_or_init(Arc::default).clone()
}

/// Start the configured app-client listeners; the app lane for the outbound
/// router (see [`listener::start_all`]).
pub fn start(
    config: &crate::config::Config,
    media: &crate::dispatcher::RtpEngineComponents,
    inbound: &flume::Sender<crate::transport::InboundMessage>,
) -> Option<flume::Sender<crate::transport::OutboundMessage>> {
    listener::start_all(&config.app_clients, media.0.as_ref(), inbound)
}
