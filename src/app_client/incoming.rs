//! A call to an app, from the INVITE at its listener's front door to the end
//! of the dialog.
//!
//! The front door ([`super::front_door`]) takes the INVITE as the app's UAS
//! ([`super::ua_callee`]) and, the app being usually backgrounded, wakes it
//! through the operator's webhook ([`super::wake`]), the push carrying
//! siphon's data-only offer. The device that answers that offer gets a
//! session and is rung over its new data channel; its answer there takes the
//! call. Any other device the push reached is told it was answered elsewhere.
//!
//! The call is sans-IO: it takes what siphon, the webhook and the devices say,
//! and returns [`Effect`]s for the front door's driver to carry out.
//!
//! What the caller's side is told when the app is not reached (the reason
//! phrase is what a controller's `DialBranchFailed.reason` shows, the RFC 3326
//! `Reason` what a SIP peer reads):
//!
//! | situation | response |
//! |---|---|
//! | the webhook failed or did not answer | 480 Wake Failed |
//! | no device to push to, or none came in time | 480 App Not Reached |
//! | every device that came lost its channel before answering, or the data call could not be completed | 480 Channel Lost |
//! | the app declined | 603 Decline |

use std::time::Duration;

use tracing::debug;

use super::ua_callee::{AppCallee, CalleeAction};
use super::wake::{CancelReason, Woken};
use crate::sip::message::SipMessage;
use crate::transport::ConnectionId;

/// A device: the app-transport connection of the session a woken app set up.
pub type Device = ConnectionId;

/// Who the call is between, as the wake and the devices are told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parties {
    /// The app identity called.
    pub identity: String,
    /// Who calls.
    pub caller: String,
    /// The caller's display name, when the INVITE carried one.
    pub caller_display: Option<String>,
}

/// What happened, for the call to act on.
#[derive(Debug)]
pub enum Input {
    /// The webhook's answer to the [`Effect::Wake`].
    Woken(Woken),
    /// The [`Effect::AnswerAfter`] ran out.
    AnswerTimedOut,
    /// A woken device's session is up and can be rung.
    DeviceArrived(Device),
    /// A device answered with this session description (the engine's, for
    /// the caller's side).
    DeviceAnswered { device: Device, sdp: String },
    /// A device's user declined the call.
    DeviceDeclined(Device),
    /// A device's channel went before it answered.
    DeviceLost(Device),
    /// The device that took the call hung up.
    AppHungUp(Device),
    /// The woken app declined the call before taking it.
    Rejected,
    /// The woken app's answer could not complete the data call.
    AnswerFailed,
    /// SIP siphon sent the front door for this call.
    Sip(SipMessage),
}

/// What the driver must tell a device's session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notice {
    /// Ring the app with the caller's offer.
    Ring {
        /// The INVITE's session description.
        offer: String,
        /// The call's SIP Call-ID.
        sip_call_id: String,
        /// The wake's token: the app's id for the call.
        call_token: String,
    },
    /// Stop ringing: the call went another way.
    Cancel(CancelReason),
    /// The far party hung up the answered call.
    HangUp,
}

/// What the driver must do for the call.
#[derive(Debug)]
pub enum Effect {
    /// Hand this SIP message to siphon from the front door.
    Send(SipMessage),
    /// Post the wake for this call.
    Wake,
    /// Tell the webhook the woken call is over.
    CancelWake(CancelReason),
    /// Feed back [`Input::AnswerTimedOut`] after this long.
    AnswerAfter(Duration),
    /// Tell a device's session.
    Tell { device: Device, notice: Notice },
    /// The call is over: forget it and its token.
    Over,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// The wake is out.
    Waking,
    /// The webhook pushed; no device has come yet.
    Waiting,
    /// At least one device has come and is being rung.
    Ringing,
    /// A device answered.
    Answered(Device),
    /// Nothing more to do.
    Over,
}

/// One call to an app.
#[derive(Debug)]
pub struct IncomingCall {
    callee: AppCallee,
    parties: Parties,
    call_token: String,
    /// How long a woken app has to come; `None` when there is no wake
    /// webhook, so only a session already up can be rung.
    answer_timeout: Option<Duration>,
    /// Whether the wake was posted, so there is one to cancel.
    woken: bool,
    /// Whether the caller was sent `180 Ringing`: once, at the first ring.
    ringback: bool,
    phase: Phase,
    /// Devices rung and not yet gone.
    ringing: Vec<Device>,
}

const WAKE_FAILED: &str = "Wake Failed";
const APP_NOT_REACHED: &str = "App Not Reached";
const CHANNEL_LOST: &str = "Channel Lost";

impl IncomingCall {
    /// A call taken by `callee` for `parties`: trying, then the app's `live`
    /// sessions with the caller rung on their channels, or, with none, the
    /// wake. `answer_timeout` is the wake's, `None` when there is no webhook
    /// (the caller only calls this with a live session then).
    pub fn new(
        callee: AppCallee,
        parties: Parties,
        call_token: String,
        answer_timeout: Option<Duration>,
        live: Vec<Device>,
    ) -> (Self, Vec<Effect>) {
        let mut effects: Vec<Effect> = sends(callee.trying());
        let mut call = IncomingCall {
            callee,
            parties,
            call_token,
            answer_timeout,
            woken: false,
            ringback: false,
            phase: Phase::Waking,
            ringing: Vec::new(),
        };
        if live.is_empty() {
            effects.extend(call.wake_or_fail());
        } else {
            // The app counts as present while its channel is up: it is rung
            // there, with no push.
            for device in live {
                effects.extend(call.on_device(device));
            }
        }
        (call, effects)
    }

    /// Post the wake, or fail the call when there is no webhook to post it to.
    fn wake_or_fail(&mut self) -> Vec<Effect> {
        if self.answer_timeout.is_none() {
            // Only reached once the sessions that were up have gone.
            return self.not_reached(CHANNEL_LOST);
        }
        self.woken = true;
        self.phase = Phase::Waking;
        vec![Effect::Wake]
    }

    /// Tell the webhook the call went `reason`, when a wake was posted.
    fn cancel_wake(&self, reason: CancelReason) -> Option<Effect> {
        self.woken.then_some(Effect::CancelWake(reason))
    }

    /// The call's SIP Call-ID.
    pub fn call_id(&self) -> &str {
        self.callee.call_id()
    }

    /// The wake's token.
    pub fn call_token(&self) -> &str {
        &self.call_token
    }

    /// Who the call is between.
    pub fn parties(&self) -> &Parties {
        &self.parties
    }

    /// Whether the call is over.
    pub fn is_over(&self) -> bool {
        self.phase == Phase::Over
    }

    /// Act on `input`.
    pub fn handle(&mut self, input: Input) -> Vec<Effect> {
        if self.is_over() {
            return match input {
                // A device that comes after the end is told so.
                Input::DeviceArrived(device) | Input::DeviceAnswered { device, .. } => {
                    vec![Effect::Tell {
                        device,
                        notice: Notice::Cancel(CancelReason::CallerCancelled),
                    }]
                }
                _ => Vec::new(),
            };
        }
        match input {
            Input::Woken(woken) => self.on_woken(woken),
            Input::Rejected => match self.phase {
                Phase::Waking | Phase::Waiting | Phase::Ringing => {
                    let mut effects = sends(self.callee.refuse(603, "Decline", None));
                    let ringing = std::mem::take(&mut self.ringing);
                    effects.extend(ringing.into_iter().map(|device| Effect::Tell {
                        device,
                        notice: Notice::Cancel(CancelReason::Declined),
                    }));
                    effects.extend(self.cancel_wake(CancelReason::Declined));
                    effects.push(self.over());
                    effects
                }
                _ => Vec::new(),
            },
            Input::AnswerFailed => match self.phase {
                Phase::Waking | Phase::Waiting => {
                    let mut effects: Vec<Effect> = self
                        .cancel_wake(CancelReason::CallerCancelled)
                        .into_iter()
                        .collect();
                    effects.extend(self.not_reached(CHANNEL_LOST));
                    effects
                }
                _ => Vec::new(),
            },
            Input::AnswerTimedOut => match self.phase {
                Phase::Waking | Phase::Waiting => {
                    let mut effects: Vec<Effect> = self
                        .cancel_wake(CancelReason::CallerCancelled)
                        .into_iter()
                        .collect();
                    effects.extend(self.not_reached(APP_NOT_REACHED));
                    effects
                }
                _ => Vec::new(),
            },
            Input::DeviceArrived(device) => self.on_device(device),
            Input::DeviceAnswered { device, sdp } => self.on_answered(device, &sdp),
            Input::DeviceDeclined(device) => self.on_declined(device),
            Input::DeviceLost(device) => self.on_lost(device),
            Input::AppHungUp(device) => {
                if self.phase == Phase::Answered(device) {
                    let actions = self.callee.hang_up();
                    self.on_actions(actions)
                } else {
                    Vec::new()
                }
            }
            Input::Sip(message) => {
                let actions = if message.is_request() {
                    self.callee.on_request(&message)
                } else {
                    self.callee.on_response(&message)
                };
                self.on_actions(actions)
            }
        }
    }

    fn on_woken(&mut self, woken: Woken) -> Vec<Effect> {
        if self.phase != Phase::Waking {
            // A device came before the webhook answered: it is being rung.
            return Vec::new();
        }
        match woken {
            Woken::Pushed { devices } => {
                debug!(call_id = %self.call_id(), ?devices, "app call: the webhook pushed the wake");
                self.phase = Phase::Waiting;
                self.answer_timeout
                    .map(Effect::AnswerAfter)
                    .into_iter()
                    .collect()
            }
            Woken::NoDevice => self.not_reached(APP_NOT_REACHED),
            Woken::Failed(why) => {
                debug!(call_id = %self.call_id(), %why, "app call: the wake failed");
                self.not_reached(WAKE_FAILED)
            }
        }
    }

    fn on_device(&mut self, device: Device) -> Vec<Effect> {
        match self.phase {
            Phase::Waking | Phase::Waiting | Phase::Ringing => {
                let first = !self.ringback;
                self.ringback = true;
                self.ringing.push(device);
                self.phase = Phase::Ringing;
                let mut effects = vec![Effect::Tell {
                    device,
                    notice: Notice::Ring {
                        offer: String::from_utf8_lossy(self.callee.offer()).into_owned(),
                        sip_call_id: self.call_id().to_owned(),
                        call_token: self.call_token.clone(),
                    },
                }];
                if first {
                    effects.extend(sends(self.callee.ringing()));
                }
                effects
            }
            Phase::Answered(_) => vec![Effect::Tell {
                device,
                notice: Notice::Cancel(CancelReason::AnsweredElsewhere),
            }],
            Phase::Over => Vec::new(),
        }
    }

    fn on_answered(&mut self, device: Device, sdp: &str) -> Vec<Effect> {
        if self.phase == Phase::Answered(device) {
            // The winner saying it again: its call is already up.
            return Vec::new();
        }
        if self.phase != Phase::Ringing || !self.ringing.contains(&device) {
            return vec![Effect::Tell {
                device,
                notice: Notice::Cancel(CancelReason::AnsweredElsewhere),
            }];
        }
        self.phase = Phase::Answered(device);
        let mut effects = sends(self.callee.answer(sdp));
        effects.extend(self.release_others(device, CancelReason::AnsweredElsewhere));
        // Devices the push reached that have not come yet stop ringing.
        effects.extend(self.cancel_wake(CancelReason::AnsweredElsewhere));
        effects
    }

    fn on_declined(&mut self, device: Device) -> Vec<Effect> {
        if self.phase != Phase::Ringing || !self.ringing.contains(&device) {
            return Vec::new();
        }
        let mut effects = sends(self.callee.refuse(603, "Decline", None));
        effects.extend(self.release_others(device, CancelReason::Declined));
        effects.extend(self.cancel_wake(CancelReason::Declined));
        effects.push(self.over());
        effects
    }

    fn on_lost(&mut self, device: Device) -> Vec<Effect> {
        match self.phase {
            Phase::Ringing => {
                self.ringing.retain(|rung| *rung != device);
                if !self.ringing.is_empty() {
                    return Vec::new();
                }
                if !self.woken {
                    // Every session that was up is busy or went: the app may
                    // still take the call on a device the wake reaches.
                    return self.wake_or_fail();
                }
                let mut effects = vec![Effect::CancelWake(CancelReason::CallerCancelled)];
                effects.extend(self.not_reached(CHANNEL_LOST));
                effects
            }
            // The answering device's channel went mid-call: hang up for it.
            Phase::Answered(winner) if winner == device => {
                let actions = self.callee.hang_up();
                self.on_actions(actions)
            }
            _ => Vec::new(),
        }
    }

    /// Carry out the UAS's actions.
    fn on_actions(&mut self, actions: Vec<CalleeAction>) -> Vec<Effect> {
        let mut effects = Vec::new();
        for action in actions {
            match action {
                CalleeAction::Send(message) => effects.push(Effect::Send(message)),
                CalleeAction::Cancelled { answered_elsewhere } => {
                    let reason = if answered_elsewhere {
                        CancelReason::AnsweredElsewhere
                    } else {
                        CancelReason::CallerCancelled
                    };
                    let ringing = std::mem::take(&mut self.ringing);
                    effects.extend(ringing.into_iter().map(|device| Effect::Tell {
                        device,
                        notice: Notice::Cancel(reason),
                    }));
                    effects.extend(self.cancel_wake(reason));
                    effects.push(self.over());
                }
                CalleeAction::RemoteHangUp => {
                    if let Phase::Answered(device) = self.phase {
                        effects.push(Effect::Tell {
                            device,
                            notice: Notice::HangUp,
                        });
                    }
                    effects.push(self.over());
                }
                CalleeAction::Done => effects.push(self.over()),
            }
        }
        effects
    }

    /// Fail the call: 480 with `why`, every device rung told the call went.
    fn not_reached(&mut self, why: &'static str) -> Vec<Effect> {
        let reason = format!("SIP;cause=480;text=\"{why}\"");
        let mut effects = sends(self.callee.refuse(480, why, Some(&reason)));
        let ringing = std::mem::take(&mut self.ringing);
        effects.extend(ringing.into_iter().map(|device| Effect::Tell {
            device,
            notice: Notice::Cancel(CancelReason::CallerCancelled),
        }));
        effects.push(self.over());
        effects
    }

    /// Tell every device rung but `keep` that the call went `reason`.
    fn release_others(&mut self, keep: Device, reason: CancelReason) -> Vec<Effect> {
        let others: Vec<Device> = self
            .ringing
            .iter()
            .copied()
            .filter(|device| *device != keep)
            .collect();
        self.ringing.retain(|device| *device == keep);
        others
            .into_iter()
            .map(|device| Effect::Tell {
                device,
                notice: Notice::Cancel(reason),
            })
            .collect()
    }

    fn over(&mut self) -> Effect {
        self.phase = Phase::Over;
        Effect::Over
    }
}

fn sends(actions: Vec<CalleeAction>) -> Vec<Effect> {
    actions
        .into_iter()
        .filter_map(|action| match action {
            CalleeAction::Send(message) => Some(Effect::Send(message)),
            _ => None,
        })
        .collect()
}

#[cfg(test)]
#[path = "incoming_tests.rs"]
mod tests;
