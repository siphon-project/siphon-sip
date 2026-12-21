//! Runs a listener's front door: takes every INVITE siphon sends it, holds
//! each call ([`IncomingCall`]) and carries out what the call asks for, against
//! siphon's SIP core, the media engine, the wake webhook and the devices'
//! sessions.
//!
//! A wake carries the engine's data-only offer for the call (RFC 8841), made
//! with `offer_local` before the webhook is posted. The data call is the
//! answering app's session's from its answer on; until then it is the front
//! door's, deleted when the call ends without one.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tracing::{debug, error, warn};

use super::driver::AppConnections;
use super::front_door::{DoorInput, FrontDoor, Offered};
use super::incoming::{Effect, IncomingCall, Input, Notice, Parties};
use super::session::{self, DeviceEvent};
use super::ua::Endpoint;
use super::ua_callee::{AppCallee, CalleeAction};
use super::wake::{CancelReason, CancelRequest, WakeClient, WakeRequest, Woken};
use crate::rtpengine::backend::MediaBackend;
use crate::rtpengine::profile::NgFlags;
use crate::sip::builder::build_response_skeleton;
use crate::sip::message::{Method, SipMessage};
use crate::transport::{ConnectionId, InboundMessage, Transport};

/// The listener's wake webhook and how long a woken app has to come.
#[derive(Debug, Clone)]
pub struct Wake {
    pub client: WakeClient,
    pub answer_timeout: Duration,
}

/// What a front door works with.
#[derive(Clone)]
pub struct DoorSetup {
    /// The listener's name, as the webhook knows it.
    pub listener: Arc<str>,
    /// The listener's domain and the app transport's address.
    pub endpoint: Endpoint,
    /// The front door's connection on the app transport.
    pub connection_id: ConnectionId,
    /// The address the front door is known by inside siphon.
    pub remote_addr: SocketAddr,
    /// The listener's address: the app transport's local end.
    pub local_addr: SocketAddr,
    /// The webhook; none answers every call 480.
    pub wake: Option<Wake>,
    /// The media engine the wake's data call is offered by.
    pub backend: Arc<MediaBackend>,
    /// The flags data calls are made with; the offer adds the data-only
    /// transport and ICE.
    pub data_flags: NgFlags,
    /// siphon's inbound SIP queue.
    pub inbound: flume::Sender<InboundMessage>,
    /// The devices' sessions.
    pub connections: Arc<AppConnections>,
    /// The wall clock in ms since the epoch.
    pub clock: fn() -> u64,
}

/// Open the front door: register it to take its connection's SIP and start
/// its task.
pub fn start(setup: DoorSetup) -> Arc<FrontDoor> {
    let (inputs_tx, inputs) = flume::unbounded();
    let door = Arc::new(FrontDoor::new(inputs_tx.clone()));
    setup
        .connections
        .open_door(setup.connection_id, inputs_tx.clone());
    let task = Task {
        setup,
        door: door.clone(),
        inputs_tx: inputs_tx.downgrade(),
        calls: HashMap::new(),
    };
    tokio::spawn(task.run(inputs));
    door
}

struct Task {
    setup: DoorSetup,
    door: Arc<FrontDoor>,
    inputs_tx: flume::WeakSender<DoorInput>,
    /// Calls by their SIP Call-ID.
    calls: HashMap<String, IncomingCall>,
}

impl Task {
    async fn run(mut self, inputs: flume::Receiver<DoorInput>) {
        while let Ok(input) = inputs.recv_async().await {
            self.on_input(input);
        }
        self.setup.connections.close_door(self.setup.connection_id);
    }

    fn on_input(&mut self, input: DoorInput) {
        match input {
            DoorInput::Sip(message) => self.on_sip(message),
            DoorInput::Arrived { call_token, device } => {
                match self.door.waiting_call(&call_token) {
                    Some(sip_call_id) => self.handle(&sip_call_id, Input::DeviceArrived(device)),
                    // The call ended between the answer and now.
                    None => {
                        self.setup.connections.send(
                            device,
                            session::Input::RingCancelled(CancelReason::CallerCancelled),
                        );
                    }
                }
            }
            DoorInput::Rejected { call_token } => {
                if let Some(sip_call_id) = self.door.waiting_call(&call_token) {
                    self.handle(&sip_call_id, Input::Rejected);
                }
            }
            DoorInput::AnswerFailed { call_token } => {
                if let Some(sip_call_id) = self.door.waiting_call(&call_token) {
                    self.handle(&sip_call_id, Input::AnswerFailed);
                }
            }
            DoorInput::Device {
                sip_call_id,
                device,
                event,
            } => {
                let input = match event {
                    DeviceEvent::Answered { sdp } => Input::DeviceAnswered { device, sdp },
                    DeviceEvent::Declined => Input::DeviceDeclined(device),
                    DeviceEvent::Lost => Input::DeviceLost(device),
                    DeviceEvent::HungUp => Input::AppHungUp(device),
                };
                self.handle(&sip_call_id, input);
            }
            DoorInput::Woken { sip_call_id, woken } => {
                self.handle(&sip_call_id, Input::Woken(woken));
            }
            DoorInput::AnswerTimedOut { sip_call_id } => {
                self.handle(&sip_call_id, Input::AnswerTimedOut);
            }
        }
    }

    fn on_sip(&mut self, message: SipMessage) {
        let Some(call_id) = message.headers.call_id().cloned() else {
            return;
        };
        if self.calls.contains_key(&call_id) {
            self.handle(&call_id, Input::Sip(message));
            return;
        }
        match message.method() {
            Some(Method::Invite) if message.is_request() => self.take(&message),
            // An ACK needs no answer; a response for no call is stale.
            Some(Method::Ack) => {}
            _ if message.is_request() => self.send(build_response_skeleton(
                &message,
                481,
                "Call/Transaction Does Not Exist",
            )),
            _ => {}
        }
    }

    /// A new call to an app: ring the session it has up with the caller, else
    /// wake it, or refuse when it can be neither.
    fn take(&mut self, invite: &SipMessage) {
        let Some(identity) = called_identity(invite) else {
            self.send(build_response_skeleton(invite, 404, "Not Found"));
            return;
        };
        let mut callee = match AppCallee::take(self.setup.endpoint.clone(), &identity, invite) {
            Ok(callee) => callee,
            Err(error) => {
                warn!(%error, "app front door: an INVITE it cannot take");
                self.send(build_response_skeleton(invite, 400, "Bad Request"));
                return;
            }
        };
        if callee.offer().iter().all(u8::is_ascii_whitespace) {
            // The app is rung with the caller's media; a dial settles an early
            // offer for an app target unless told otherwise.
            debug!(%identity, "app front door: an INVITE with no offer");
            self.send_actions(callee.refuse(
                488,
                "Offer Required",
                Some("SIP;cause=488;text=\"Offer Required\""),
            ));
            return;
        }
        let (caller, caller_display) = calling_party(invite);
        // A session the app has up with this caller is rung on its channel:
        // the app is present, so it is not pushed (`idle_timeout_ms`).
        let live = self
            .setup
            .connections
            .live_sessions(&super::listener::session_id(&identity, &caller));
        let answer_timeout = self.setup.wake.as_ref().map(|wake| wake.answer_timeout);
        if live.is_empty() && answer_timeout.is_none() {
            debug!(%identity, "app front door: no wake webhook; the app cannot be reached");
            self.send_actions(callee.refuse(
                480,
                "App Not Reached",
                Some("SIP;cause=480;text=\"App Not Reached\""),
            ));
            return;
        }
        // The app's id for the call, whether it is rung or woken.
        let call_token = match super::wake::mint_call_token() {
            Ok(token) => token,
            Err(error) => {
                error!(%error, "app front door: no randomness for a call token");
                self.send_actions(callee.refuse(
                    480,
                    "Wake Failed",
                    Some("SIP;cause=480;text=\"Wake Failed\""),
                ));
                return;
            }
        };
        let parties = Parties {
            identity: identity.clone(),
            caller,
            caller_display,
        };
        let (call, effects) =
            IncomingCall::new(callee, parties, call_token.clone(), answer_timeout, live);
        let sip_call_id = call.call_id().to_owned();
        let caller = call.parties().caller.clone();
        self.door
            .hold(call_token, sip_call_id.clone(), identity, caller);
        self.calls.insert(sip_call_id.clone(), call);
        self.door.set_calls(self.calls.len());
        self.carry_out(&sip_call_id, effects);
    }

    fn handle(&mut self, sip_call_id: &str, input: Input) {
        let Some(call) = self.calls.get_mut(sip_call_id) else {
            // A device answering a call that has gone is told so.
            if let Input::DeviceAnswered { device, .. } | Input::DeviceArrived(device) = input {
                self.setup.connections.send(
                    device,
                    session::Input::RingCancelled(CancelReason::CallerCancelled),
                );
            }
            return;
        };
        let effects = call.handle(input);
        self.carry_out(sip_call_id, effects);
    }

    fn carry_out(&mut self, sip_call_id: &str, effects: Vec<Effect>) {
        for effect in effects {
            match effect {
                Effect::Send(message) => self.send(message),
                Effect::Wake => self.wake(sip_call_id),
                Effect::CancelWake(reason) => self.cancel_wake(sip_call_id, reason),
                Effect::AnswerAfter(timeout) => {
                    let inputs = self.inputs_tx.clone();
                    let sip_call_id = sip_call_id.to_owned();
                    tokio::spawn(async move {
                        tokio::time::sleep(timeout).await;
                        if let Some(inputs) = inputs.upgrade() {
                            let _ = inputs.send(DoorInput::AnswerTimedOut { sip_call_id });
                        }
                    });
                }
                Effect::Tell { device, notice } => self.tell(sip_call_id, device, notice),
                Effect::Over => {
                    if let Some(call) = self.calls.remove(sip_call_id) {
                        if let Some(offered) = self.door.release(call.call_token()) {
                            delete_offered(self.setup.backend.clone(), offered);
                        }
                    }
                    self.door.set_calls(self.calls.len());
                }
            }
        }
    }

    fn tell(&self, sip_call_id: &str, device: ConnectionId, notice: Notice) {
        let input = match notice {
            Notice::Ring {
                offer,
                sip_call_id,
                call_token,
            } => session::Input::Rung {
                sip_call_id,
                offer,
                call_token,
            },
            Notice::Cancel(reason) => session::Input::RingCancelled(reason),
            Notice::HangUp => session::Input::RungHungUp,
        };
        if !self.setup.connections.send(device, input) {
            // The device's session has gone: the call hears it lost it.
            if let Some(inputs) = self.inputs_tx.upgrade() {
                let _ = inputs.send(DoorInput::Device {
                    sip_call_id: sip_call_id.to_owned(),
                    device,
                    event: DeviceEvent::Lost,
                });
            }
        }
    }

    /// Have the engine offer the call's data call, then post the wake with
    /// it. An offer the engine refuses fails the wake.
    fn wake(&self, sip_call_id: &str) {
        let (Some(wake), Some(call)) = (self.setup.wake.clone(), self.calls.get(sip_call_id))
        else {
            return;
        };
        let parties = call.parties().clone();
        let call_token = call.call_token().to_owned();
        let listener = self.setup.listener.clone();
        let backend = self.setup.backend.clone();
        let flags = offer_flags(&self.setup.data_flags);
        let door = self.door.clone();
        let clock = self.setup.clock;
        let inputs = self.inputs_tx.clone();
        let sip_call_id = sip_call_id.to_owned();
        tokio::spawn(async move {
            let uuid = uuid::Uuid::new_v4().as_simple().to_string();
            let offered = Offered {
                data_call_id: format!("app-dc-{uuid}"),
                data_from_tag: format!("app-{}", &uuid[..16]),
            };
            let woken = match backend
                .offer_local(&offered.data_call_id, &offered.data_from_tag, &flags)
                .await
            {
                Err(error) => {
                    // Nothing pending to delete: a refused offer_local holds
                    // no call.
                    Woken::Failed(format!("the media engine refused the offer: {error}"))
                }
                Ok(sdp) => {
                    if !door.offered(&call_token, offered.clone()) {
                        // The call ended while the engine was offering.
                        delete_offered(backend, offered);
                        return;
                    }
                    let candidates = super::listener::candidates_from_sdp(&sdp);
                    let session_id =
                        super::listener::session_id(&parties.identity, &parties.caller);
                    let sent_at = clock();
                    let expires_at = sent_at.saturating_add(
                        u64::try_from(wake.answer_timeout.as_millis()).unwrap_or(u64::MAX),
                    );
                    wake.client
                        .wake(&WakeRequest {
                            kind: "wake",
                            listener: &listener,
                            identity: &parties.identity,
                            caller: &parties.caller,
                            caller_display: parties.caller_display.as_deref(),
                            call_nonce: &call_token,
                            session_id: &session_id,
                            sdp: &sdp,
                            candidates: &candidates,
                            sent_at,
                            expires_at,
                        })
                        .await
                }
            };
            if let Woken::Failed(why) = &woken {
                warn!(%sip_call_id, %why, "app front door: the wake failed");
            }
            if let Some(inputs) = inputs.upgrade() {
                let _ = inputs.send(DoorInput::Woken { sip_call_id, woken });
            }
        });
    }

    fn cancel_wake(&self, sip_call_id: &str, reason: CancelReason) {
        let (Some(wake), Some(call)) = (self.setup.wake.clone(), self.calls.get(sip_call_id))
        else {
            return;
        };
        let identity = call.parties().identity.clone();
        let call_token = call.call_token().to_owned();
        let listener = self.setup.listener.clone();
        tokio::spawn(async move {
            let taken = wake
                .client
                .cancel(&CancelRequest {
                    kind: "cancel",
                    listener: &listener,
                    identity: &identity,
                    call_nonce: &call_token,
                    reason,
                })
                .await;
            if !taken {
                debug!(%identity, "app front door: the webhook did not take the cancel");
            }
        });
    }

    fn send_actions(&self, actions: Vec<CalleeAction>) {
        for action in actions {
            if let CalleeAction::Send(message) = action {
                self.send(message);
            }
        }
    }

    /// Hand `message` to siphon from the front door's connection.
    fn send(&self, message: SipMessage) {
        let message = InboundMessage {
            connection_id: self.setup.connection_id,
            transport: Transport::App,
            client_transport: None,
            local_addr: self.setup.local_addr,
            remote_addr: self.setup.remote_addr,
            data: Bytes::from(message.to_bytes()),
        };
        if self.setup.inbound.send(message).is_err() {
            error!("app front door: siphon's SIP core has stopped");
        }
    }
}

/// The flags a wake's data call is offered with: the listener's data flags,
/// a data-only session (RFC 8841) and ICE, which the app's WebRTC stack needs
/// and the engine serves on an offer only with its full agent (`--ice-full`).
pub(super) fn offer_flags(data_flags: &NgFlags) -> NgFlags {
    let mut flags = data_flags.clone();
    flags.transport_protocol = Some("UDP/DTLS/SCTP".to_owned());
    flags.ice = Some("force".to_owned());
    flags
}

/// Delete a data call offered to an app that never answered it.
fn delete_offered(backend: Arc<MediaBackend>, offered: Offered) {
    tokio::spawn(async move {
        if let Err(error) = backend
            .delete(&offered.data_call_id, &offered.data_from_tag)
            .await
        {
            warn!(%error, call_id = %offered.data_call_id, "app front door: deleting an unanswered data call failed");
        }
    });
}

/// The app identity a call is to: the Request-URI's user, unescaped.
fn called_identity(invite: &SipMessage) -> Option<String> {
    let user = invite.request_uri()?.user.as_deref()?;
    let identity = super::ua::unescape_user(user);
    (!identity.trim().is_empty()).then_some(identity)
}

/// Who calls: the From URI's user (or the URI, when it has none), and its
/// display name.
fn calling_party(invite: &SipMessage) -> (String, Option<String>) {
    let from = invite.headers.from().cloned().unwrap_or_default();
    let display = from
        .find('<')
        .map(|start| from[..start].trim().trim_matches('"').trim().to_owned())
        .filter(|display| !display.is_empty());
    let uri = super::ua::name_addr_uri(&from);
    let caller = crate::sip::parser::parse_uri_complete(&uri)
        .ok()
        .and_then(|uri| uri.user.map(|user| super::ua::unescape_user(&user)))
        .unwrap_or(uri);
    (caller, display)
}

#[cfg(test)]
#[path = "front_door_task_tests.rs"]
mod tests;
