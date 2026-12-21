//! One app's session: its data channel, and the call it places over it.
//!
//! An app reaches siphon with an HTTPS offer that sets up a data-only engine
//! call (the data call, `D`). Over that call's data channel it rings, and
//! siphon places the call as the app ([`super::ua`]); the phone call (`P`) is
//! an engine call of its own whose app side borrows `D`'s transport. The
//! session is sans-IO: it takes what the app, siphon and the engine say, and
//! returns [`Effect`]s for its driver to carry out.
//!
//! The order of a hang-up is the engine's: `D` can only renegotiate its audio
//! back to inactive once `P` is deleted (siphon-rtp refuses it before with
//! `association-audio-changed`). The B2BUA deletes `P`, not the session, so
//! the session learns it from the binding's release notice; if `P` was never
//! created there is nothing to release, so a grace timer stands in for it.
//!
//! After the call the channel is kept, so the app counts as present and its
//! next inactive re-offer can be answered, until it has been idle for the
//! listener's `idle_timeout_ms`. A later ring on it is rechecked with the
//! auth service first.
//!
//! A call *to* the app runs the other way ([`super::incoming`]): the front
//! door rings the session, which makes the phone call itself. `P` is offered
//! from the caller's side with the app as the answerer (the association's
//! `far` side), its offer rings the app over the channel, and the app's
//! answer goes back through the engine to the front door. The session deletes
//! `P` itself when that call ends, and the same release notice then hands the
//! channel back.

use std::time::Duration;

use serde_json::Value;
use tracing::{debug, warn};

use super::auth::{Recheck, NOT_ALLOWED};
use super::channel::{self, AckFor, Inbound, Parties};
use super::ua::{Action, AppCall, EndCause, Endpoint};
use super::wake::CancelReason;
use crate::rtpengine::siphon_rtp::AppAssociation;
use crate::sip::message::{Method, SipMessage};

/// Who the session is between and what it holds.
#[derive(Debug, Clone)]
pub struct Setup {
    /// The listener's domain and the app transport's address.
    pub endpoint: Endpoint,
    /// The app's identity: the calling party.
    pub identity: String,
    /// Who the app called: the party siphon speaks as toward the app.
    pub dialled: String,
    /// The app's `sessionId`.
    pub session_id: String,
    /// The data call's engine `call_id`.
    pub data_call_id: String,
    /// The `from_tag` the data call was made with.
    pub data_from_tag: String,
    /// How long the channel is kept with no call on it.
    pub idle_timeout: Duration,
    /// How long to wait for the phone call's release after the call ends.
    pub release_grace: Duration,
    /// How long the session lives at most; a call still up then finishes
    /// first.
    pub max_session: Duration,
    /// The signed offer's `serviceProvider`, for the auth service's rechecks.
    pub service_provider: Option<String>,
}

/// What happened, for the session to act on.
#[derive(Debug)]
pub enum Input {
    /// A message the app sent on the data channel.
    App(Inbound),
    /// The data channel closed.
    ChannelClosed,
    /// SIP siphon sent the app's UA.
    Sip(SipMessage),
    /// The phone call's binding went: the engine call was deleted.
    Released {
        /// The phone call's Call-ID.
        phone_call_id: String,
    },
    /// A [`Effect::ReleaseAfter`] ran out.
    ReleaseTimedOut {
        /// The phone call's Call-ID.
        phone_call_id: String,
    },
    /// The result of an [`Effect::ReofferData`]: the session answer, or why
    /// the engine refused.
    DataReoffered(Result<String, String>),
    /// An [`Effect::IdleAfter`] ran out.
    IdleExpired {
        /// The epoch the timer was set for.
        epoch: u64,
    },
    /// The auth service's answer to an [`Effect::Recheck`].
    Rechecked(Recheck),
    /// The [`Effect::SessionAfter`] ran out: the session has lived its time.
    SessionExpired,
    /// The operator revoked the app's identity: end everything now.
    Revoked,
    /// The front door rings the app with a call to it.
    Rung {
        /// The call's SIP Call-ID at the front door.
        sip_call_id: String,
        /// The caller's session description.
        offer: String,
        /// The wake's token: the app's id for the call.
        call_token: String,
    },
    /// The call to the app went another way before the app answered.
    RingCancelled(CancelReason),
    /// The far party hung up the call the app answered.
    RungHungUp,
    /// The result of an [`Effect::OfferPhone`]: the offer for the app.
    PhoneOffered(Result<String, String>),
    /// The result of an [`Effect::AnswerPhone`]: the answer for the caller.
    PhoneAnswered(Result<String, String>),
}

/// What a rung session tells the front door's call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceEvent {
    /// The app answered: this is the session answer for the caller's side.
    Answered { sdp: String },
    /// The app declined the call.
    Declined,
    /// The app cannot take it: its channel went, or it is busy.
    Lost,
    /// The app hung up the call it answered.
    HungUp,
}

/// What the driver must do for the session.
#[derive(Debug)]
pub enum Effect {
    /// Hand this SIP message to siphon over the app transport.
    ToSiphon(SipMessage),
    /// Send this message to the app on its data channel.
    ToApp(Vec<u8>),
    /// Bind the phone call to the data call, with the session hearing of its
    /// release, before the INVITE goes.
    Bind {
        /// The phone call's Call-ID.
        phone_call_id: String,
        /// The data call it borrows its app side from.
        association: AppAssociation,
    },
    /// Drop the phone call's binding; its release notice follows.
    Unbind {
        /// The phone call's Call-ID.
        phone_call_id: String,
    },
    /// Re-offer the data call with the app's SDP and feed the result back as
    /// [`Input::DataReoffered`].
    ReofferData {
        /// The app's re-offer, verbatim.
        sdp: String,
    },
    /// Feed back [`Input::ReleaseTimedOut`] after `grace`.
    ReleaseAfter {
        /// The phone call's Call-ID.
        phone_call_id: String,
        /// How long to wait.
        grace: Duration,
    },
    /// Feed back [`Input::IdleExpired`] with `epoch` after `timeout`.
    IdleAfter {
        /// Names this timer; an older one is ignored.
        epoch: u64,
        /// How long to wait.
        timeout: Duration,
    },
    /// Feed back [`Input::SessionExpired`] after `timeout`.
    SessionAfter {
        /// How long the session may live.
        timeout: Duration,
    },
    /// Ask the auth service whether `identity` may still call, and feed the
    /// answer back as [`Input::Rechecked`].
    Recheck {
        /// The app's identity.
        identity: String,
        /// The signed offer's `serviceProvider`.
        service_provider: Option<String>,
    },
    /// The session is over: delete the data call and forget the session.
    Close,
    /// Offer the phone call from the caller's side and feed the result back
    /// as [`Input::PhoneOffered`].
    OfferPhone {
        phone_call_id: String,
        from_tag: String,
        sdp: String,
    },
    /// Answer the phone call with the app's answer and feed the result back
    /// as [`Input::PhoneAnswered`].
    AnswerPhone {
        phone_call_id: String,
        from_tag: String,
        to_tag: String,
        sdp: String,
    },
    /// Delete the phone call; its release notice follows.
    DeletePhone {
        phone_call_id: String,
        from_tag: String,
    },
    /// Tell the front door's call what this device did.
    ToFrontDoor {
        /// The call's SIP Call-ID at the front door.
        sip_call_id: String,
        event: DeviceEvent,
    },
}

/// Where a call to the app is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RungState {
    /// The phone call is being offered.
    Offering,
    /// The app is rung.
    Ringing,
    /// The app answered; the engine is taking its answer.
    Answering,
    /// The call is up.
    Up,
    /// The phone call is being deleted.
    Ending,
}

/// A call to the app.
struct Rung {
    sip_call_id: String,
    phone_call_id: String,
    /// The caller's side's tag on the phone call.
    sip_tag: String,
    /// The app's side's tag.
    app_tag: String,
    state: RungState,
    /// The phone call's binding has gone.
    released: bool,
}

enum Phase {
    /// The channel is up with no call on it.
    Idle,
    /// The app's call, from the INVITE until the phone call is released.
    InCall {
        call: Box<AppCall>,
        /// The phone call's binding has gone.
        released: bool,
    },
    /// A ring on a channel that has carried a call, waiting for the auth
    /// service to allow it.
    Rechecking {
        /// The ring's offer.
        sdp: String,
        /// The app's id for the call it rang.
        call_id: Option<Value>,
    },
    /// A call to the app, from its ring until the phone call is released.
    Rung(Box<Rung>),
    /// The data call is being re-offered.
    Reoffering,
    /// Nothing more to do.
    Closed,
}

/// One app's session.
pub struct Session {
    setup: Setup,
    phase: Phase,
    /// The app has placed a call on this channel: its next is rechecked.
    placed: bool,
    /// The app's inactive re-offer, waiting for the phone call to go.
    pending_reoffer: Option<String>,
    /// Close once the call is over.
    closing: bool,
    /// The channel closed: nothing more can reach the app.
    app_gone: bool,
    idle_epoch: u64,
    /// The app's id for its call, echoed on every message about it.
    app_call_id: Option<Value>,
}

impl Session {
    /// A session for an app whose data call is up, with the idle timer to set.
    pub fn new(setup: Setup) -> (Self, Vec<Effect>) {
        let mut session = Session {
            setup,
            phase: Phase::Idle,
            placed: false,
            pending_reoffer: None,
            closing: false,
            app_gone: false,
            idle_epoch: 0,
            app_call_id: None,
        };
        let idle = session.enter_idle();
        let lifetime = Effect::SessionAfter {
            timeout: session.setup.max_session,
        };
        (session, vec![idle, lifetime])
    }

    /// Whether the session is over.
    pub fn is_closed(&self) -> bool {
        matches!(self.phase, Phase::Closed)
    }

    /// Act on `input`.
    pub fn handle(&mut self, input: Input) -> Vec<Effect> {
        if self.is_closed() {
            // A ring that reached a session as it closed is lost, not left to
            // ring forever.
            return match input {
                Input::Rung { sip_call_id, .. } => vec![Effect::ToFrontDoor {
                    sip_call_id,
                    event: DeviceEvent::Lost,
                }],
                _ => Vec::new(),
            };
        }
        match input {
            Input::App(inbound) => self.on_app(inbound),
            Input::ChannelClosed => self.on_channel_closed(),
            Input::Sip(message) => self.on_sip(&message),
            Input::Released { phone_call_id } => self.on_released(&phone_call_id, false),
            Input::ReleaseTimedOut { phone_call_id } => self.on_released(&phone_call_id, true),
            Input::DataReoffered(result) => self.on_reoffered(result),
            Input::IdleExpired { epoch } => {
                if matches!(self.phase, Phase::Idle) && epoch == self.idle_epoch {
                    self.close()
                } else {
                    Vec::new()
                }
            }
            Input::Rechecked(answer) => self.on_rechecked(answer),
            Input::SessionExpired => self.on_session_expired(),
            Input::Revoked => {
                debug!(
                    data_call_id = %self.setup.data_call_id,
                    "app session: the identity was revoked; closing"
                );
                self.on_channel_closed()
            }
            Input::Rung {
                sip_call_id,
                offer,
                call_token,
            } => self.on_rung(sip_call_id, offer, call_token),
            Input::RingCancelled(reason) => match self.rung_state() {
                Some(RungState::Offering | RungState::Ringing | RungState::Answering) => {
                    self.end_rung(None, Some(reason.as_str()))
                }
                _ => Vec::new(),
            },
            Input::RungHungUp => match self.rung_state() {
                Some(RungState::Up) => self.end_rung(None, Some(EndCause::RemoteHangUp.reason())),
                _ => Vec::new(),
            },
            Input::PhoneOffered(result) => self.on_phone_offered(result),
            Input::PhoneAnswered(result) => self.on_phone_answered(result),
        }
    }

    fn rung_state(&self) -> Option<RungState> {
        match &self.phase {
            Phase::Rung(rung) => Some(rung.state),
            _ => None,
        }
    }

    /// The front door rings the app: make the phone call from the caller's
    /// side, bound to the data call with the app as the answerer.
    fn on_rung(&mut self, sip_call_id: String, offer: String, call_token: String) -> Vec<Effect> {
        if !matches!(self.phase, Phase::Idle) {
            // Busy with a call of its own: this device cannot take another.
            return vec![Effect::ToFrontDoor {
                sip_call_id,
                event: DeviceEvent::Lost,
            }];
        }
        self.placed = true;
        let tag = || uuid::Uuid::new_v4().as_simple().to_string()[..16].to_owned();
        let rung = Rung {
            sip_call_id,
            phone_call_id: format!("app-in-{}", uuid::Uuid::new_v4().as_simple()),
            sip_tag: format!("sip-{}", tag()),
            app_tag: format!("app-{}", tag()),
            state: RungState::Offering,
            released: false,
        };
        self.app_call_id = Some(Value::String(call_token));
        let effects = vec![
            Effect::Bind {
                phone_call_id: rung.phone_call_id.clone(),
                association: AppAssociation {
                    data_call_id: self.setup.data_call_id.clone(),
                    data_from_tag: self.setup.data_from_tag.clone(),
                    app_tag: rung.app_tag.clone(),
                },
            },
            Effect::OfferPhone {
                phone_call_id: rung.phone_call_id.clone(),
                from_tag: rung.sip_tag.clone(),
                sdp: offer,
            },
        ];
        self.phase = Phase::Rung(Box::new(rung));
        effects
    }

    fn on_phone_offered(&mut self, result: Result<String, String>) -> Vec<Effect> {
        if self.rung_state() != Some(RungState::Offering) {
            return Vec::new();
        }
        match result {
            Ok(sdp) => {
                let ring = channel::ring(&self.parties(), &sdp);
                if let Phase::Rung(rung) = &mut self.phase {
                    rung.state = RungState::Ringing;
                }
                vec![Effect::ToApp(ring)]
            }
            Err(error) => {
                warn!(
                    data_call_id = %self.setup.data_call_id,
                    %error, "app session: the engine would not offer the call to the app"
                );
                self.end_rung(Some(DeviceEvent::Lost), None)
            }
        }
    }

    fn on_phone_answered(&mut self, result: Result<String, String>) -> Vec<Effect> {
        if self.rung_state() != Some(RungState::Answering) {
            return Vec::new();
        }
        match result {
            Ok(sdp) => {
                let Phase::Rung(rung) = &mut self.phase else {
                    return Vec::new();
                };
                rung.state = RungState::Up;
                let sip_call_id = rung.sip_call_id.clone();
                vec![
                    Effect::ToFrontDoor {
                        sip_call_id,
                        event: DeviceEvent::Answered { sdp },
                    },
                    Effect::ToApp(channel::ack(AckFor::Answer, self.app_call_id.as_ref())),
                ]
            }
            Err(error) => {
                warn!(
                    data_call_id = %self.setup.data_call_id,
                    %error, "app session: the engine would not take the app's answer"
                );
                self.end_rung(
                    Some(DeviceEvent::Lost),
                    Some(EndCause::Refused(500).reason()),
                )
            }
        }
    }

    /// The app answered the call it was rung with.
    fn on_rung_answer(&mut self, sdp: String) -> Vec<Effect> {
        let Phase::Rung(rung) = &mut self.phase else {
            return Vec::new();
        };
        if rung.state != RungState::Ringing {
            return Vec::new();
        }
        rung.state = RungState::Answering;
        vec![Effect::AnswerPhone {
            phone_call_id: rung.phone_call_id.clone(),
            from_tag: rung.sip_tag.clone(),
            to_tag: rung.app_tag.clone(),
            sdp,
        }]
    }

    /// The app ended the call it was rung with: a decline before it
    /// answered, a hang-up after.
    fn on_rung_app_end(&mut self, inactive_offer: Option<String>) -> Vec<Effect> {
        let Some(state) = self.rung_state() else {
            return Vec::new();
        };
        if inactive_offer.is_some() {
            self.pending_reoffer = inactive_offer;
        }
        match state {
            RungState::Up => self.end_rung(Some(DeviceEvent::HungUp), None),
            RungState::Ending => Vec::new(),
            RungState::Offering | RungState::Ringing | RungState::Answering => {
                self.end_rung(Some(DeviceEvent::Declined), None)
            }
        }
    }

    /// End the call to the app: tell the front door and the app as asked,
    /// then delete the phone call and wait for its release.
    fn end_rung(&mut self, event: Option<DeviceEvent>, tell_app: Option<&str>) -> Vec<Effect> {
        let Phase::Rung(rung) = &mut self.phase else {
            return Vec::new();
        };
        if rung.state == RungState::Ending {
            return Vec::new();
        }
        rung.state = RungState::Ending;
        let sip_call_id = rung.sip_call_id.clone();
        let phone_call_id = rung.phone_call_id.clone();
        let from_tag = rung.sip_tag.clone();
        let mut effects = Vec::new();
        if let Some(reason) = tell_app {
            if !self.app_gone {
                effects.extend(refuse(self.app_call_id.as_ref(), reason));
            }
        }
        if let Some(event) = event {
            effects.push(Effect::ToFrontDoor { sip_call_id, event });
        }
        effects.push(Effect::DeletePhone {
            phone_call_id: phone_call_id.clone(),
            from_tag,
        });
        effects.push(Effect::ReleaseAfter {
            phone_call_id,
            grace: self.setup.release_grace,
        });
        effects
    }

    fn on_app(&mut self, inbound: Inbound) -> Vec<Effect> {
        if matches!(self.phase, Phase::Rung(_)) {
            return match inbound {
                Inbound::Answer { sdp } => self.on_rung_answer(sdp),
                Inbound::EndOffer { sdp, .. } => self.on_rung_app_end(Some(sdp)),
                Inbound::End { .. } => self.on_rung_app_end(None),
                Inbound::Ring { call_id, .. } => refuse(call_id.as_ref(), NOT_ALLOWED),
                _ => Vec::new(),
            };
        }
        match inbound {
            Inbound::Ring { sdp, call_id } => self.on_ring(&sdp, call_id),
            Inbound::EndOffer { sdp, .. } => match &mut self.phase {
                Phase::InCall { call, .. } => {
                    self.pending_reoffer = Some(sdp);
                    let actions = call.hang_up();
                    self.on_actions(actions)
                }
                Phase::Reoffering => {
                    self.pending_reoffer = Some(sdp);
                    Vec::new()
                }
                // The app gave up on the ring the service is still asked about.
                Phase::Idle | Phase::Rechecking { .. } => self.reoffer(sdp),
                Phase::Rung(_) | Phase::Closed => Vec::new(),
            },
            Inbound::End { .. } => match &mut self.phase {
                Phase::InCall { call, .. } => {
                    let actions = call.hang_up();
                    self.on_actions(actions)
                }
                Phase::Rechecking { .. } => vec![self.enter_idle()],
                _ => Vec::new(),
            },
            Inbound::Dtmf { .. } | Inbound::Transfer { .. } => {
                warn!(
                    data_call_id = %self.setup.data_call_id,
                    "app session: digits and transfers are not mapped to the call yet; ignored"
                );
                Vec::new()
            }
            Inbound::Answer { .. } | Inbound::EndAnswer { .. } => {
                // siphon sends the app no offer of its own yet, so there is
                // nothing an answer could answer.
                warn!(
                    data_call_id = %self.setup.data_call_id,
                    "app session: an answer to an offer siphon did not make; ignored"
                );
                Vec::new()
            }
            Inbound::Ack { .. } => Vec::new(),
            Inbound::Other { kind, action } => {
                debug!(
                    data_call_id = %self.setup.data_call_id,
                    kind, action, "app session: unhandled data channel message"
                );
                Vec::new()
            }
        }
    }

    fn on_ring(&mut self, sdp: &str, call_id: Option<Value>) -> Vec<Effect> {
        if !matches!(self.phase, Phase::Idle) {
            return refuse(call_id.as_ref(), NOT_ALLOWED);
        }
        if !self.placed {
            // The signed offer this channel came from vouches for this ring.
            return self.place(sdp, call_id);
        }
        self.phase = Phase::Rechecking {
            sdp: sdp.to_owned(),
            call_id,
        };
        vec![Effect::Recheck {
            identity: self.setup.identity.clone(),
            service_provider: self.setup.service_provider.clone(),
        }]
    }

    fn on_rechecked(&mut self, answer: Recheck) -> Vec<Effect> {
        let Phase::Rechecking { sdp, call_id } = std::mem::replace(&mut self.phase, Phase::Idle)
        else {
            return Vec::new();
        };
        match answer {
            Recheck::Allowed => self.place(&sdp, call_id),
            Recheck::Refused { reason, close } => {
                debug!(
                    data_call_id = %self.setup.data_call_id,
                    %reason, close, "app session: the auth service refused the call"
                );
                let mut effects = refuse(call_id.as_ref(), &reason);
                if close {
                    effects.extend(self.close());
                } else {
                    effects.push(self.enter_idle());
                }
                effects
            }
        }
    }

    /// The session has lived its time: close now, or once the call is over.
    fn on_session_expired(&mut self) -> Vec<Effect> {
        debug!(
            data_call_id = %self.setup.data_call_id,
            "app session: the session reached its maximum age"
        );
        match self.phase {
            Phase::InCall { .. } | Phase::Rung(_) => {
                self.closing = true;
                self.pending_reoffer = None;
                Vec::new()
            }
            Phase::Idle | Phase::Rechecking { .. } | Phase::Reoffering => self.close(),
            Phase::Closed => Vec::new(),
        }
    }

    /// Place the app's call: bind it, ack the ring and send the INVITE.
    fn place(&mut self, sdp: &str, call_id: Option<Value>) -> Vec<Effect> {
        self.placed = true;
        let placed = AppCall::place(
            self.setup.endpoint.clone(),
            &self.setup.identity,
            &self.setup.dialled,
            sdp,
            call_id.clone(),
        );
        let (call, invite) = match placed {
            Ok(placed) => placed,
            Err(error) => {
                warn!(
                    data_call_id = %self.setup.data_call_id,
                    %error, "app session: the ring makes no SIP call"
                );
                return refuse(call_id.as_ref(), EndCause::Refused(500).reason());
            }
        };
        let effects = vec![
            Effect::Bind {
                phone_call_id: call.call_id().to_owned(),
                association: AppAssociation {
                    data_call_id: self.setup.data_call_id.clone(),
                    data_from_tag: self.setup.data_from_tag.clone(),
                    app_tag: call.local_tag().to_owned(),
                },
            },
            Effect::ToApp(channel::ack(AckFor::Ring, call_id.as_ref())),
            Effect::ToSiphon(invite),
        ];
        self.app_call_id = call_id;
        self.phase = Phase::InCall {
            call: Box::new(call),
            released: false,
        };
        effects
    }

    fn on_sip(&mut self, message: &SipMessage) -> Vec<Effect> {
        let Phase::InCall { call, .. } = &mut self.phase else {
            if message.is_request() && message.method() != Some(&Method::Ack) {
                // A request for a call that is over (RFC 3261 §12.2.2).
                return vec![Effect::ToSiphon(
                    crate::sip::builder::build_response_skeleton(
                        message,
                        481,
                        "Call/Transaction Does Not Exist",
                    ),
                )];
            }
            return Vec::new();
        };
        let actions = if message.is_request() {
            call.on_request(message)
        } else {
            call.on_response(message)
        };
        self.on_actions(actions)
    }

    /// Carry out the UA's actions.
    fn on_actions(&mut self, actions: Vec<Action>) -> Vec<Effect> {
        let mut effects = Vec::new();
        let mut ended = false;
        for action in actions {
            match action {
                Action::Send(message) => effects.push(Effect::ToSiphon(message)),
                Action::Answered { sdp } => {
                    let answer = channel::answer(&self.parties(), &sdp);
                    effects.push(Effect::ToApp(answer));
                    effects.push(Effect::ToApp(channel::ack(
                        AckFor::Answer,
                        self.app_call_id.as_ref(),
                    )));
                }
                Action::Ended { cause, tell_app } => {
                    ended = true;
                    if tell_app && !self.app_gone {
                        effects.extend(refuse(self.app_call_id.as_ref(), cause.reason()));
                    }
                }
            }
        }
        if ended {
            effects.extend(self.after_call_ended());
        }
        effects
    }

    /// The UA's call is over: wait for the phone call's release, unless it
    /// has been heard already.
    fn after_call_ended(&mut self) -> Vec<Effect> {
        let Phase::InCall { call, released } = &self.phase else {
            return Vec::new();
        };
        if *released {
            return self.after_release();
        }
        vec![Effect::ReleaseAfter {
            phone_call_id: call.call_id().to_owned(),
            grace: self.setup.release_grace,
        }]
    }

    fn on_released(&mut self, phone_call_id: &str, timed_out: bool) -> Vec<Effect> {
        if let Phase::Rung(rung) = &mut self.phase {
            if rung.phone_call_id != phone_call_id || rung.released {
                return Vec::new();
            }
            if timed_out && rung.state != RungState::Ending {
                return Vec::new();
            }
            rung.released = true;
            let mut effects = Vec::new();
            if timed_out {
                effects.push(Effect::Unbind {
                    phone_call_id: phone_call_id.to_owned(),
                });
            }
            if rung.state == RungState::Ending {
                effects.extend(self.after_release());
            }
            return effects;
        }
        let Phase::InCall { call, released } = &mut self.phase else {
            return Vec::new();
        };
        if call.call_id() != phone_call_id || *released {
            return Vec::new();
        }
        if timed_out && !call.is_ended() {
            return Vec::new();
        }
        *released = true;
        let mut effects = Vec::new();
        if timed_out {
            effects.push(Effect::Unbind {
                phone_call_id: phone_call_id.to_owned(),
            });
        }
        if call.is_ended() {
            effects.extend(self.after_release());
        }
        effects
    }

    /// The call is over and the phone call is gone.
    fn after_release(&mut self) -> Vec<Effect> {
        if self.closing {
            return self.close();
        }
        match self.pending_reoffer.take() {
            Some(sdp) => self.reoffer(sdp),
            None => vec![self.enter_idle()],
        }
    }

    fn reoffer(&mut self, sdp: String) -> Vec<Effect> {
        self.phase = Phase::Reoffering;
        vec![Effect::ReofferData { sdp }]
    }

    fn on_reoffered(&mut self, result: Result<String, String>) -> Vec<Effect> {
        if !matches!(self.phase, Phase::Reoffering) {
            return Vec::new();
        }
        let answer = match result {
            Ok(answer) => answer,
            Err(error) => {
                warn!(
                    data_call_id = %self.setup.data_call_id,
                    %error,
                    "app session: the data call could not take the app's re-offer; closing"
                );
                return self.close();
            }
        };
        let mut effects = vec![Effect::ToApp(channel::end_answer(&self.parties(), &answer))];
        effects.extend(self.after_release());
        effects
    }

    fn on_channel_closed(&mut self) -> Vec<Effect> {
        self.closing = true;
        self.app_gone = true;
        self.pending_reoffer = None;
        match &mut self.phase {
            Phase::InCall { call, .. } if !call.is_ended() => {
                let actions = call.hang_up();
                self.on_actions(actions)
            }
            Phase::InCall { .. } => Vec::new(),
            Phase::Rung(_) => {
                let event = if self.rung_state() == Some(RungState::Up) {
                    DeviceEvent::HungUp
                } else {
                    DeviceEvent::Lost
                };
                self.end_rung(Some(event), None)
            }
            Phase::Idle | Phase::Rechecking { .. } | Phase::Reoffering => self.close(),
            Phase::Closed => Vec::new(),
        }
    }

    fn enter_idle(&mut self) -> Effect {
        self.phase = Phase::Idle;
        self.idle_epoch += 1;
        Effect::IdleAfter {
            epoch: self.idle_epoch,
            timeout: self.setup.idle_timeout,
        }
    }

    fn close(&mut self) -> Vec<Effect> {
        self.phase = Phase::Closed;
        vec![Effect::Close]
    }

    fn parties(&self) -> Parties<'_> {
        Parties {
            from: &self.setup.dialled,
            to: &self.setup.identity,
            session_id: &self.setup.session_id,
            call_id: self.app_call_id.as_ref(),
        }
    }
}

/// End a call on the app's side with nothing to renegotiate.
fn refuse(call_id: Option<&Value>, reason: &str) -> Vec<Effect> {
    channel::hang_up_now(call_id, reason)
        .into_iter()
        .map(Effect::ToApp)
        .collect()
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "session_rung_tests.rs"]
mod rung_tests;
