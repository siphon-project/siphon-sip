//! The SIP user agent that takes a call to an app inside siphon.
//!
//! A call to `sip:<identity>@<domain>` reaches the listener's front door
//! ([`super::front_door`]) as an INVITE over the in-process app transport.
//! The front door answers it as this UA while the app is woken and rung over
//! its data channel, and holds the dialog for the call's life. Like the UAC
//! side ([`super::ua`]) it is sans-IO and sends no retransmissions: the app
//! transport is reliable and in-process (RFC 3261 §17.2.1, §13.3.1.4 hand a
//! lost 2xx to the transport layer, which here cannot lose one).
//!
//! It plays the UAS side of an INVITE dialog (RFC 3261 §13.3, §12.1.1, §15):
//! provisional and final responses to the INVITE, CANCEL (§9.2), the ACK,
//! and BYE in both directions.

use tracing::warn;

use crate::sip::builder::{build_response_skeleton, SipMessageBuilder};
use crate::sip::message::{Method, SipMessage};
use crate::sip::parser::parse_uri_complete;
use crate::sip::uri::SipUri;

use super::ua::Endpoint;

/// What the front door must do for the UA.
#[derive(Debug, Clone)]
pub enum CalleeAction {
    /// Hand this SIP message to siphon over the app transport.
    Send(SipMessage),
    /// The caller's side cancelled before the call was answered. True when
    /// the CANCEL said the call was answered elsewhere (RFC 3326 cause 200).
    Cancelled { answered_elsewhere: bool },
    /// The far party hung up an answered call.
    RemoteHangUp,
    /// The app's hang-up has been answered: nothing more will happen.
    Done,
}

impl PartialEq for CalleeAction {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (CalleeAction::Send(left), CalleeAction::Send(right)) => {
                left.to_bytes() == right.to_bytes()
            }
            (
                CalleeAction::Cancelled {
                    answered_elsewhere: left,
                },
                CalleeAction::Cancelled {
                    answered_elsewhere: right,
                },
            ) => left == right,
            (CalleeAction::RemoteHangUp, CalleeAction::RemoteHangUp)
            | (CalleeAction::Done, CalleeAction::Done) => true,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// The INVITE is unanswered.
    Proceeding,
    /// A 2xx went; waiting for its ACK.
    Answered,
    /// The 2xx was ACKed.
    Confirmed,
    /// A final non-2xx went: only its ACK can follow.
    Refused,
    /// BYE sent; waiting for its response.
    Ending,
    /// Nothing more to do.
    Ended,
}

/// One call to an app, as its UAS.
#[derive(Debug)]
pub struct AppCallee {
    endpoint: Endpoint,
    invite: SipMessage,
    call_id: String,
    local_tag: String,
    /// The caller's side: the INVITE's Contact.
    remote_target: SipUri,
    /// The INVITE's Record-Route, in order (§12.1.1).
    route_set: Vec<String>,
    /// The identity called, for the Contact.
    identity: String,
    cseq: u32,
    state: State,
    /// The app hung up before the 2xx was ACKed: BYE once it is (§15).
    bye_on_ack: bool,
}

/// Why an INVITE cannot be taken as a call.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CalleeError {
    #[error("the INVITE has no {0}")]
    Missing(&'static str),
    #[error("the INVITE's Contact is not a SIP URI: {0}")]
    Contact(String),
}

impl AppCallee {
    /// Take `invite` for `identity`.
    pub fn take(
        endpoint: Endpoint,
        identity: &str,
        invite: &SipMessage,
    ) -> Result<Self, CalleeError> {
        let call_id = invite
            .headers
            .call_id()
            .cloned()
            .ok_or(CalleeError::Missing("Call-ID"))?;
        let contact = invite
            .headers
            .contact()
            .ok_or(CalleeError::Missing("Contact"))?;
        let remote_target =
            parse_uri_complete(&super::ua::name_addr_uri(contact)).map_err(CalleeError::Contact)?;
        let route_set = invite
            .headers
            .get_all("Record-Route")
            .map(|routes| {
                routes
                    .iter()
                    .flat_map(|value| super::ua::split_list(value))
                    .collect()
            })
            .unwrap_or_default();
        Ok(AppCallee {
            endpoint,
            invite: invite.clone(),
            call_id,
            local_tag: format!(
                "app-{}",
                &uuid::Uuid::new_v4().as_simple().to_string()[..16]
            ),
            remote_target,
            route_set,
            identity: identity.to_owned(),
            cseq: 0,
            state: State::Proceeding,
            bye_on_ack: false,
        })
    }

    /// The call's SIP Call-ID.
    pub fn call_id(&self) -> &str {
        &self.call_id
    }

    /// The INVITE's session description.
    pub fn offer(&self) -> &[u8] {
        &self.invite.body
    }

    /// The INVITE the call was taken from.
    pub fn invite(&self) -> &SipMessage {
        &self.invite
    }

    /// Whether the INVITE has a final response.
    pub fn is_answered_or_refused(&self) -> bool {
        self.state != State::Proceeding
    }

    /// Whether nothing more will happen on this call.
    pub fn is_ended(&self) -> bool {
        matches!(self.state, State::Ended | State::Refused)
    }

    /// `100 Trying`: no tag, no dialog (§8.2.6.1).
    pub fn trying(&self) -> Vec<CalleeAction> {
        if self.state != State::Proceeding {
            return Vec::new();
        }
        vec![CalleeAction::Send(build_response_skeleton(
            &self.invite,
            100,
            "Trying",
        ))]
    }

    /// `180 Ringing`, with the UAS's tag (§13.3.1.1).
    pub fn ringing(&self) -> Vec<CalleeAction> {
        if self.state != State::Proceeding {
            return Vec::new();
        }
        vec![CalleeAction::Send(self.response(180, "Ringing"))]
    }

    /// Answer with `sdp` (§13.3.1.4).
    pub fn answer(&mut self, sdp: &str) -> Vec<CalleeAction> {
        if self.state != State::Proceeding {
            return Vec::new();
        }
        let mut ok = self.response(200, "OK");
        ok.headers.set("Contact", format!("<{}>", self.contact()));
        ok.headers.set("Content-Type", "application/sdp".to_owned());
        ok.body = sdp.as_bytes().to_vec();
        ok.headers.set("Content-Length", ok.body.len().to_string());
        self.state = State::Answered;
        vec![CalleeAction::Send(ok)]
    }

    /// Refuse the INVITE with a final `status` and, when given, an RFC 3326
    /// `Reason` saying why (§13.3.1.3).
    pub fn refuse(&mut self, status: u16, phrase: &str, reason: Option<&str>) -> Vec<CalleeAction> {
        if self.state != State::Proceeding {
            return Vec::new();
        }
        let mut response = self.response(status, phrase);
        if let Some(reason) = reason {
            response.headers.set("Reason", reason.to_owned());
        }
        self.state = State::Refused;
        vec![CalleeAction::Send(response)]
    }

    /// A request siphon sent on this call.
    pub fn on_request(&mut self, request: &SipMessage) -> Vec<CalleeAction> {
        match request.method() {
            Some(Method::Cancel) => self.on_cancel(request),
            Some(Method::Ack) => {
                if self.state == State::Answered {
                    self.state = State::Confirmed;
                    if self.bye_on_ack {
                        return self.bye();
                    }
                }
                Vec::new()
            }
            Some(Method::Bye) => {
                let mut actions = vec![CalleeAction::Send(build_response_skeleton(
                    request, 200, "OK",
                ))];
                if matches!(
                    self.state,
                    State::Answered | State::Confirmed | State::Ending
                ) {
                    let was_ending = self.state == State::Ending;
                    self.state = State::Ended;
                    actions.push(if was_ending {
                        CalleeAction::Done
                    } else {
                        CalleeAction::RemoteHangUp
                    });
                }
                actions
            }
            // The INVITE again: the dialog is already being answered.
            Some(Method::Invite) if self.is_initial_invite(request) => Vec::new(),
            Some(Method::Invite | Method::Update) => {
                warn!(
                    call_id = %self.call_id,
                    "app callee: refusing a mid-call re-offer, which is not mapped to the app yet"
                );
                vec![CalleeAction::Send(build_response_skeleton(
                    request,
                    488,
                    "Not Acceptable Here",
                ))]
            }
            _ => vec![CalleeAction::Send(build_response_skeleton(
                request,
                501,
                "Not Implemented",
            ))],
        }
    }

    /// A CANCEL: 200 for it always, and 487 for the INVITE when it is still
    /// unanswered (§9.2).
    fn on_cancel(&mut self, cancel: &SipMessage) -> Vec<CalleeAction> {
        let mut actions = vec![CalleeAction::Send(build_response_skeleton(
            cancel, 200, "OK",
        ))];
        if self.state == State::Proceeding {
            actions.push(CalleeAction::Send(self.response(487, "Request Terminated")));
            self.state = State::Refused;
            actions.push(CalleeAction::Cancelled {
                answered_elsewhere: answered_elsewhere(cancel),
            });
        }
        actions
    }

    /// A response siphon sent the UA: only its own BYE's matters.
    pub fn on_response(&mut self, response: &SipMessage) -> Vec<CalleeAction> {
        let is_bye = response
            .headers
            .cseq()
            .and_then(|cseq| cseq.split_whitespace().nth(1))
            .is_some_and(|method| method.eq_ignore_ascii_case("BYE"));
        let final_status = response.status_code().is_some_and(|status| status >= 200);
        if is_bye && final_status && self.state == State::Ending {
            self.state = State::Ended;
            return vec![CalleeAction::Done];
        }
        Vec::new()
    }

    /// The app hung up an answered call: BYE now, or once the 2xx is ACKed.
    pub fn hang_up(&mut self) -> Vec<CalleeAction> {
        match self.state {
            State::Confirmed => self.bye(),
            State::Answered => {
                self.bye_on_ack = true;
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn bye(&mut self) -> Vec<CalleeAction> {
        self.cseq += 1;
        self.state = State::Ending;
        let mut builder = SipMessageBuilder::new()
            .request(Method::Bye, self.remote_target.clone())
            .via(super::ua::via(&self.endpoint));
        for route in &self.route_set {
            builder = builder.header("Route", route.clone());
        }
        let bye = builder
            .max_forwards(70)
            .from(self.local_party())
            .to(self.invite.headers.from().cloned().unwrap_or_default())
            .call_id(self.call_id.clone())
            .cseq(format!("{} BYE", self.cseq))
            .content_length(0)
            .build();
        match bye {
            Ok(bye) => vec![CalleeAction::Send(bye)],
            Err(error) => {
                warn!(call_id = %self.call_id, %error, "app callee: could not build BYE");
                self.state = State::Ended;
                vec![CalleeAction::Done]
            }
        }
    }

    fn is_initial_invite(&self, request: &SipMessage) -> bool {
        request.headers.cseq() == self.invite.headers.cseq()
            && request.headers.via() == self.invite.headers.via()
    }

    /// A response to the INVITE carrying the UAS's tag.
    fn response(&self, status: u16, phrase: &str) -> SipMessage {
        let mut response = build_response_skeleton(&self.invite, status, phrase);
        response.headers.set("To", self.local_party());
        response
    }

    /// The INVITE's To with the UAS's tag: siphon's view of the app's side.
    fn local_party(&self) -> String {
        let to = self.invite.headers.to().cloned().unwrap_or_default();
        if to.contains(";tag=") {
            to
        } else {
            format!("{to};tag={}", self.local_tag)
        }
    }

    /// The app's Contact: the identity at the listener's domain, which is
    /// what routes siphon's in-dialog requests back to the front door (an
    /// address over the app transport reaches no one).
    fn contact(&self) -> String {
        format!(
            "sip:{}@{};transport=app",
            super::ua::escape_user(&self.identity),
            self.endpoint.domain
        )
    }
}

/// Whether a CANCEL says the call was answered elsewhere: an RFC 3326
/// `Reason` with protocol SIP and cause 200 (§2).
fn answered_elsewhere(cancel: &SipMessage) -> bool {
    cancel
        .headers
        .get_all("Reason")
        .into_iter()
        .flatten()
        .flat_map(|value| split_outside_quotes(value, ','))
        .any(|reason| {
            let mut parts = split_outside_quotes(reason, ';').into_iter().map(str::trim);
            let protocol = parts.next().unwrap_or_default();
            protocol.eq_ignore_ascii_case("SIP")
                && parts.any(|param| {
                    param.split_once('=').is_some_and(|(name, value)| {
                        name.trim().eq_ignore_ascii_case("cause") && value.trim() == "200"
                    })
                })
        })
}

/// `value` split at `separator`, except inside a quoted string (RFC 3261
/// §25.1 `quoted-string`, with its `\\` escapes).
fn split_outside_quotes(value: &str, separator: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut quoted = false;
    let mut escaped = false;
    let mut start = 0;
    for (index, character) in value.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match character {
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            _ if character == separator && !quoted => {
                parts.push(&value[start..index]);
                start = index + character.len_utf8();
            }
            _ => {}
        }
    }
    parts.push(&value[start..]);
    parts
}

#[cfg(test)]
#[path = "ua_callee_tests.rs"]
mod tests;
