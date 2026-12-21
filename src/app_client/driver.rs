//! Runs app sessions: carries out a [`Session`]'s effects against the media
//! engine, siphon's SIP core and the app's data channel, and feeds back what
//! they answer.
//!
//! Each session is one task. Its SIP rides the in-process app transport: what
//! the session sends siphon enters the core as an [`InboundMessage`] on the
//! session's connection, and what siphon sends that connection comes back
//! through [`AppConnections`], fed by the router's app lane.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use dashmap::DashMap;
use tracing::{error, warn};

use super::auth::{AuthClient, RecheckRequest};
use super::channel;
use super::channels::AppChannels;
use super::front_door::{DoorInput, FrontDoor};
use super::session::{Effect, Input, Session, Setup};
use crate::rtpengine::backend::MediaBackend;
use crate::rtpengine::data_channel::{DataChannelEvent, DataChannelEventKind};
use crate::rtpengine::profile::NgFlags;
use crate::sip::parser::parse_sip_message_bytes;
use crate::transport::{ConnectionId, InboundMessage, OutboundMessage, Transport};

/// The most messages held for an app whose channel has not opened yet: a
/// ring, its cancel and the ends that may follow.
const MAX_UNSENT: usize = 8;

/// A live session's inputs and whose session it is.
#[derive(Debug)]
struct Live {
    inputs: flume::Sender<Input>,
    identity: String,
    /// The app's `sessionId`: the pair of the app and the party it talks to.
    session_id: String,
}

/// Live sessions by the app-transport connection their SIP rides, and each
/// listener's front door by its own.
#[derive(Debug, Default)]
pub struct AppConnections {
    by_connection: DashMap<ConnectionId, Live>,
    doors: DashMap<ConnectionId, flume::Sender<DoorInput>>,
}

impl AppConnections {
    pub(super) fn insert(
        &self,
        connection_id: ConnectionId,
        inputs: flume::Sender<Input>,
        identity: String,
        session_id: String,
    ) {
        self.by_connection.insert(
            connection_id,
            Live {
                inputs,
                identity,
                session_id,
            },
        );
    }

    /// The live sessions with `session_id`: the devices a call between that
    /// pair can be rung on without a wake.
    pub(super) fn live_sessions(&self, session_id: &str) -> Vec<ConnectionId> {
        self.by_connection
            .iter()
            .filter(|entry| entry.value().session_id == session_id)
            .map(|entry| *entry.key())
            .collect()
    }

    /// End every session of `identity` now: a call on one is hung up and
    /// its data call deleted. How many sessions were told.
    pub fn revoke(&self, identity: &str) -> usize {
        let targets: Vec<flume::Sender<Input>> = self
            .by_connection
            .iter()
            .filter(|entry| entry.value().identity == identity)
            .map(|entry| entry.value().inputs.clone())
            .collect();
        targets
            .into_iter()
            .filter(|inputs| inputs.send(Input::Revoked).is_ok())
            .count()
    }

    fn remove(&self, connection_id: ConnectionId) {
        self.by_connection.remove(&connection_id);
    }

    /// Take what siphon sends `connection_id` at a front door.
    pub(super) fn open_door(&self, connection_id: ConnectionId, inputs: flume::Sender<DoorInput>) {
        self.doors.insert(connection_id, inputs);
    }

    pub(super) fn close_door(&self, connection_id: ConnectionId) {
        self.doors.remove(&connection_id);
    }

    /// Hand a message siphon sent on the app transport, and any messages that
    /// must follow it, to its session in order. False when it names no live
    /// session or any part is not SIP.
    pub fn deliver(&self, message: OutboundMessage) -> bool {
        let connection_id = message.connection_id;
        if let Some(door) = self
            .doors
            .get(&connection_id)
            .map(|entry| entry.value().clone())
        {
            return std::iter::once(message.data)
                .chain(message.followups.into_iter().flatten())
                .all(|data| match parse_sip_message_bytes(&data) {
                    Ok(parsed) => door.send(DoorInput::Sip(parsed)).is_ok(),
                    Err(error) => {
                        error!(
                            connection_id = connection_id.0,
                            %error, "app transport: siphon sent bytes its own parser refuses"
                        );
                        false
                    }
                });
        }
        let Some(inputs) = self
            .by_connection
            .get(&connection_id)
            .map(|entry| entry.value().inputs.clone())
        else {
            warn!(
                connection_id = connection_id.0,
                "app transport: a message for a session that has ended; dropped"
            );
            return false;
        };
        std::iter::once(message.data)
            .chain(message.followups.into_iter().flatten())
            .all(|data| match parse_sip_message_bytes(&data) {
                Ok(parsed) => inputs.send(Input::Sip(parsed)).is_ok(),
                Err(error) => {
                    error!(
                        connection_id = connection_id.0,
                        %error, "app transport: siphon sent bytes its own parser refuses"
                    );
                    false
                }
            })
    }

    /// Whether the session on `connection_id` is live.
    pub fn contains(&self, connection_id: ConnectionId) -> bool {
        self.by_connection.contains_key(&connection_id)
    }

    /// Hand `input` to the session on `connection_id`; false when it has gone.
    pub fn send(&self, connection_id: ConnectionId, input: Input) -> bool {
        self.by_connection
            .get(&connection_id)
            .map(|entry| entry.value().inputs.clone())
            .is_some_and(|inputs| inputs.send(input).is_ok())
    }

    /// How many sessions are live.
    pub fn len(&self) -> usize {
        self.by_connection.len()
    }

    /// Whether no session is live.
    pub fn is_empty(&self) -> bool {
        self.by_connection.is_empty()
    }
}

/// Feed every message the router puts on the app lane to its session.
pub fn spawn_distributor(
    lane: flume::Receiver<OutboundMessage>,
    connections: Arc<AppConnections>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Ok(message) = lane.recv_async().await {
            connections.deliver(message);
        }
    })
}

/// What a session's task works with.
#[derive(Clone)]
pub struct Context {
    pub backend: Arc<MediaBackend>,
    /// siphon's inbound SIP queue.
    pub inbound: flume::Sender<InboundMessage>,
    pub connections: Arc<AppConnections>,
    pub channels: &'static AppChannels,
    /// The listener's address: the app transport's local end.
    pub local_addr: SocketAddr,
    /// The flags the data call was answered with, for its re-offers.
    pub data_flags: NgFlags,
    /// The listener's auth service, for rechecks.
    pub auth: AuthClient,
    /// The listener's name, as the auth service knows it.
    pub listener: Arc<str>,
    /// The wall clock in ms since the epoch, for `received_at`.
    pub clock: fn() -> u64,
    /// The listener's front door, which rings sessions with calls to their
    /// apps; none in tests that only place calls.
    pub front_door: Option<Arc<FrontDoor>>,
}

/// One session's own addresses on the app transport.
#[derive(Debug, Clone, Copy)]
pub struct Connection {
    pub connection_id: ConnectionId,
    /// The address the app is known by inside siphon; never on a wire.
    pub remote_addr: SocketAddr,
}

/// Start a session whose data call is up, subscribed to its channel events
/// before this returns so none is missed.
pub fn start(setup: Setup, connection: Connection, context: Context) {
    let (inputs_tx, inputs) = flume::unbounded();
    let (events_tx, events) = flume::unbounded();
    let (releases_tx, releases) = flume::unbounded();
    context
        .channels
        .subscribe(&setup.data_call_id, &setup.data_from_tag, events_tx);
    context.connections.insert(
        connection.connection_id,
        inputs_tx.clone(),
        setup.identity.clone(),
        setup.session_id.clone(),
    );
    let (session, effects) = Session::new(setup.clone());
    let task = Task {
        session,
        data_call_id: setup.data_call_id,
        data_from_tag: setup.data_from_tag,
        connection,
        context,
        label: None,
        unsent: Vec::new(),
        inputs_tx,
        releases_tx,
    };
    tokio::spawn(task.run(effects, inputs, events, releases));
}

struct Task {
    session: Session,
    data_call_id: String,
    data_from_tag: String,
    connection: Connection,
    context: Context,
    /// The app's channel, learnt from its first event.
    label: Option<String>,
    /// Messages for the app from before its channel opened: a woken app is
    /// rung as soon as its offer is answered, before ICE and DTLS are up.
    unsent: Vec<Vec<u8>>,
    inputs_tx: flume::Sender<Input>,
    releases_tx: flume::Sender<String>,
}

impl Task {
    async fn run(
        mut self,
        effects: Vec<Effect>,
        inputs: flume::Receiver<Input>,
        events: flume::Receiver<DataChannelEvent>,
        releases: flume::Receiver<String>,
    ) {
        let mut queue: VecDeque<Effect> = effects.into();
        loop {
            while let Some(effect) = queue.pop_front() {
                if let Some(input) = self.carry_out(effect).await {
                    queue.extend(self.session.handle(input));
                }
            }
            if self.session.is_closed() {
                break;
            }
            let input = tokio::select! {
                Ok(input) = inputs.recv_async() => Some(input),
                Ok(event) = events.recv_async() => {
                    let input = self.on_event(event);
                    if self.label.is_some() {
                        // The channel is open: what waited for it goes first.
                        queue.extend(std::mem::take(&mut self.unsent).into_iter().map(Effect::ToApp));
                    }
                    input
                }
                Ok(phone_call_id) = releases.recv_async() => {
                    Some(Input::Released { phone_call_id })
                }
                else => Some(Input::ChannelClosed),
            };
            if let Some(input) = input {
                queue.extend(self.session.handle(input));
            }
        }
        self.context
            .channels
            .unsubscribe(&self.data_call_id, &self.data_from_tag);
        self.context
            .connections
            .remove(self.connection.connection_id);
    }

    /// What a channel event means to the session.
    fn on_event(&mut self, event: DataChannelEvent) -> Option<Input> {
        match event.kind {
            DataChannelEventKind::Open { .. } => {
                self.label.get_or_insert(event.label);
                None
            }
            DataChannelEventKind::Message { binary, payload } => {
                self.label.get_or_insert(event.label);
                if binary {
                    warn!(
                        data_call_id = %self.data_call_id,
                        "app session: a binary message on the data channel; ignored"
                    );
                    return None;
                }
                match channel::parse(&payload) {
                    Ok(inbound) => Some(Input::App(inbound)),
                    Err(error) => {
                        warn!(data_call_id = %self.data_call_id, %error, "app session: unreadable message");
                        None
                    }
                }
            }
            DataChannelEventKind::Closed { reason } => {
                let ours = self
                    .label
                    .as_deref()
                    .is_none_or(|label| label == event.label);
                if ours || reason == siphon_rtp_proto::DataChannelCloseReason::AssociationLost {
                    Some(Input::ChannelClosed)
                } else {
                    None
                }
            }
        }
    }

    /// Carry out one effect; what it answers, for the session.
    async fn carry_out(&mut self, effect: Effect) -> Option<Input> {
        let backend = &self.context.backend;
        match effect {
            Effect::ToSiphon(message) => {
                let message = InboundMessage {
                    connection_id: self.connection.connection_id,
                    transport: Transport::App,
                    client_transport: None,
                    local_addr: self.context.local_addr,
                    remote_addr: self.connection.remote_addr,
                    data: Bytes::from(message.to_bytes()),
                };
                if self.context.inbound.send(message).is_err() {
                    error!(data_call_id = %self.data_call_id, "app session: siphon's SIP core has stopped");
                }
                None
            }
            Effect::ToApp(bytes) => {
                let Some(label) = self.label.clone() else {
                    if self.unsent.len() >= MAX_UNSENT {
                        error!(data_call_id = %self.data_call_id, "app session: the channel never opened; dropping a message for the app");
                    } else {
                        self.unsent.push(bytes);
                    }
                    return None;
                };
                let text = String::from_utf8_lossy(&bytes);
                if let Err(error) = backend
                    .send_data_channel(&self.data_call_id, &self.data_from_tag, &label, &text)
                    .await
                {
                    warn!(data_call_id = %self.data_call_id, %error, "app session: could not tell the app");
                }
                None
            }
            Effect::Bind {
                phone_call_id,
                association,
            } => {
                if let Err(error) = backend.bind_app_call(
                    &phone_call_id,
                    association,
                    Some(self.releases_tx.clone()),
                ) {
                    error!(%phone_call_id, %error, "app session: could not bind the phone call");
                }
                None
            }
            Effect::Unbind { phone_call_id } => {
                backend.unbind_app_call(&phone_call_id);
                None
            }
            Effect::ReofferData { sdp } => {
                let result = backend
                    .reoffer(
                        &self.data_call_id,
                        &self.data_from_tag,
                        sdp.as_bytes(),
                        &self.context.data_flags,
                    )
                    .await
                    .map(|answer| String::from_utf8_lossy(&answer).into_owned())
                    .map_err(|error| error.to_string());
                Some(Input::DataReoffered(result))
            }
            Effect::ReleaseAfter {
                phone_call_id,
                grace,
            } => {
                self.after(grace, Input::ReleaseTimedOut { phone_call_id });
                None
            }
            Effect::IdleAfter { epoch, timeout } => {
                self.after(timeout, Input::IdleExpired { epoch });
                None
            }
            Effect::SessionAfter { timeout } => {
                self.after(timeout, Input::SessionExpired);
                None
            }
            Effect::Recheck {
                identity,
                service_provider,
            } => {
                // Off the session's loop, so a close or a revoke is not held
                // up by a slow auth service.
                let auth = self.context.auth.clone();
                let listener = self.context.listener.clone();
                let received_at = (self.context.clock)();
                let inputs = self.inputs_tx.downgrade();
                tokio::spawn(async move {
                    let answer = auth
                        .recheck(&RecheckRequest {
                            listener: &listener,
                            identity: &identity,
                            recheck: true,
                            received_at,
                            service_provider: service_provider.as_deref(),
                        })
                        .await;
                    if let Some(inputs) = inputs.upgrade() {
                        let _ = inputs.send(Input::Rechecked(answer));
                    }
                });
                None
            }
            Effect::Close => {
                if let Err(error) = backend
                    .delete(&self.data_call_id, &self.data_from_tag)
                    .await
                {
                    warn!(data_call_id = %self.data_call_id, %error, "app session: could not delete the data call");
                }
                None
            }
            Effect::OfferPhone {
                phone_call_id,
                from_tag,
                sdp,
            } => {
                let result = backend
                    .offer(
                        &phone_call_id,
                        &from_tag,
                        sdp.as_bytes(),
                        &NgFlags::default(),
                    )
                    .await
                    .map(|offer| String::from_utf8_lossy(&offer).into_owned())
                    .map_err(|error| error.to_string());
                Some(Input::PhoneOffered(result))
            }
            Effect::AnswerPhone {
                phone_call_id,
                from_tag,
                to_tag,
                sdp,
            } => {
                let result = backend
                    .answer(
                        &phone_call_id,
                        &from_tag,
                        &to_tag,
                        sdp.as_bytes(),
                        &NgFlags::default(),
                    )
                    .await
                    .map(|answer| String::from_utf8_lossy(&answer).into_owned())
                    .map_err(|error| error.to_string());
                Some(Input::PhoneAnswered(result))
            }
            Effect::DeletePhone {
                phone_call_id,
                from_tag,
            } => {
                // Deleting it unbinds it, and the release notice follows.
                if let Err(error) = backend.delete(&phone_call_id, &from_tag).await {
                    warn!(%phone_call_id, %error, "app session: could not delete the phone call");
                }
                None
            }
            Effect::ToFrontDoor { sip_call_id, event } => {
                let told = self.context.front_door.as_ref().is_some_and(|door| {
                    door.send(DoorInput::Device {
                        sip_call_id,
                        device: self.connection.connection_id,
                        event,
                    })
                });
                if !told {
                    warn!(data_call_id = %self.data_call_id, "app session: no front door to tell");
                }
                None
            }
        }
    }

    fn after(&self, delay: Duration, input: Input) {
        let inputs = self.inputs_tx.downgrade();
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            if let Some(inputs) = inputs.upgrade() {
                let _ = inputs.send(input);
            }
        });
    }
}

#[cfg(test)]
#[path = "driver_tests.rs"]
mod tests;
