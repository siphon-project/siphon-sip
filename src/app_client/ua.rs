//! The SIP user agent that stands in for an app inside siphon, one call at a
//! time.
//!
//! An app does not speak SIP. When it rings over its data channel, the
//! adapter places the call as this UA: an INVITE over the in-process app
//! transport, so the call reaches the B2BUA and the control plane like any
//! other. The UA is sans-IO: it takes the SIP siphon sends it and what the app
//! does, and returns what to send and what to tell the app. The app transport
//! is reliable and in-process, so there are no retransmissions (RFC 3261
//! §17.1.1.2: Timer A runs only over unreliable transports).
//!
//! It plays the UAC side of an INVITE dialog (RFC 3261 §13.2, §12.1.2, §15):
//! it ACKs every final response, CANCELs or BYEs on the app's hang-up, and
//! answers a BYE from siphon.

use serde_json::Value;
use tracing::warn;

use crate::sip::builder::{build_response_skeleton, SipMessageBuilder};
use crate::sip::message::{Method, SipMessage};
use crate::sip::parser::parse_uri_complete;
use crate::sip::uri::SipUri;

/// The CSeq number of the call's INVITE, and so of its ACK and CANCEL.
const INVITE_CSEQ: u32 = 1;

/// Where the UA's SIP comes from: the listener's domain and the address the
/// app transport is known by inside siphon.
#[derive(Debug, Clone)]
pub struct Endpoint {
    /// The listener's SIP domain (`app_clients[].domain`).
    pub domain: String,
    /// The `host:port` the UA's Via and Contact carry: the listener's address.
    /// Only siphon reads it, and only to send back over the app transport.
    pub sent_by: String,
}

/// What the adapter must do for the UA.
#[derive(Debug, Clone)]
pub enum Action {
    /// Hand this SIP message to siphon over the app transport.
    Send(SipMessage),
    /// The far party answered: send the app this answer SDP and ack it.
    Answered {
        /// The session answer, from the 2xx.
        sdp: String,
    },
    /// The call is over: forget it. `tell_app` says whether the app must be
    /// told (it is not when the app hung up itself).
    Ended {
        /// Why the call ended.
        cause: EndCause,
        /// Whether to send the app an end.
        tell_app: bool,
    },
}

/// Two actions are the same when they would do the same: a SIP message by
/// its wire bytes.
impl PartialEq for Action {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Action::Send(left), Action::Send(right)) => left.to_bytes() == right.to_bytes(),
            (Action::Answered { sdp: left }, Action::Answered { sdp: right }) => left == right,
            (
                Action::Ended {
                    cause: left_cause,
                    tell_app: left_tell,
                },
                Action::Ended {
                    cause: right_cause,
                    tell_app: right_tell,
                },
            ) => left_cause == right_cause && left_tell == right_tell,
            _ => false,
        }
    }
}

/// Why a call ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndCause {
    /// siphon answered the INVITE with this final non-2xx status.
    Refused(u16),
    /// The far party hung up (a BYE from siphon).
    RemoteHangUp,
    /// The app hung up.
    AppHangUp,
}

impl EndCause {
    /// The `reason` the app is told.
    pub fn reason(self) -> &'static str {
        match self {
            EndCause::Refused(486 | 600) => "busy",
            EndCause::Refused(603) => "declined",
            EndCause::Refused(_) => "failed",
            EndCause::RemoteHangUp | EndCause::AppHangUp => "hangup",
        }
    }
}

/// A call the UA could not place.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UaError {
    /// The identity or dialled party makes no SIP URI in the domain.
    #[error("{0}")]
    Uri(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum State {
    /// INVITE sent, no provisional yet: a CANCEL must wait for one (§9.1).
    Calling,
    /// A provisional arrived: a CANCEL may go.
    Proceeding,
    /// CANCEL sent; waiting for the INVITE's final response.
    Cancelling,
    /// 2xx ACKed.
    Confirmed,
    /// BYE sent; waiting for its response.
    Ending,
    /// Nothing more to do.
    Ended,
}

/// The dialog a 2xx set up (RFC 3261 §12.1.2).
#[derive(Debug, Clone)]
struct Dialog {
    /// The To header of the 2xx, carrying the remote tag.
    remote: String,
    /// The 2xx's Contact: the remote target.
    target: SipUri,
    /// The 2xx's Record-Route, reversed.
    route_set: Vec<String>,
}

/// One call placed by an app.
#[derive(Debug)]
pub struct AppCall {
    endpoint: Endpoint,
    invite: SipMessage,
    call_id: String,
    local_tag: String,
    cseq: u32,
    state: State,
    /// A hang-up arrived before any provisional: CANCEL on the first one.
    cancel_on_provisional: bool,
    dialog: Option<Dialog>,
    /// The app's id for this call, echoed to it.
    pub app_call_id: Option<Value>,
}

impl AppCall {
    /// Place a call from `identity` to `dialled` with the app's offer, and
    /// return it with the INVITE to send.
    pub fn place(
        endpoint: Endpoint,
        identity: &str,
        dialled: &str,
        sdp: &str,
        app_call_id: Option<Value>,
    ) -> Result<(Self, SipMessage), UaError> {
        let caller = user_uri(identity, &endpoint.domain)?;
        let callee = user_uri(dialled, &endpoint.domain)?;
        let call_id = format!("app-{}", uuid::Uuid::new_v4().as_simple());
        let local_tag = format!(
            "app-{}",
            &uuid::Uuid::new_v4().as_simple().to_string()[..16]
        );
        let invite = SipMessageBuilder::new()
            .request(Method::Invite, callee.clone())
            .via(via(&endpoint))
            .max_forwards(70)
            .from(format!("<{caller}>;tag={local_tag}"))
            .to(format!("<{callee}>"))
            .call_id(call_id.clone())
            .cseq(format!("{INVITE_CSEQ} INVITE"))
            .contact(format!("<{}>", contact(identity, &endpoint)?))
            .header("P-Asserted-Identity", format!("<{caller}>"))
            .content_type("application/sdp".to_owned())
            .body_str(sdp)
            .build()
            .map_err(UaError::Uri)?;
        let call = AppCall {
            endpoint,
            invite: invite.clone(),
            call_id,
            local_tag,
            cseq: INVITE_CSEQ,
            state: State::Calling,
            cancel_on_provisional: false,
            dialog: None,
            app_call_id,
        };
        Ok((call, invite))
    }

    /// The call's SIP Call-ID.
    pub fn call_id(&self) -> &str {
        &self.call_id
    }

    /// The tag of the app's side of the call.
    pub fn local_tag(&self) -> &str {
        &self.local_tag
    }

    /// Whether nothing more will happen on this call.
    pub fn is_ended(&self) -> bool {
        self.state == State::Ended
    }

    /// A response siphon sent the UA.
    pub fn on_response(&mut self, response: &SipMessage) -> Vec<Action> {
        let Some(status) = response.status_code() else {
            return Vec::new();
        };
        match cseq_method(response) {
            Some(Method::Invite) => self.on_invite_response(status, response),
            Some(Method::Bye) if self.state == State::Ending && status >= 200 => {
                self.state = State::Ended;
                vec![Action::Ended {
                    cause: EndCause::AppHangUp,
                    tell_app: false,
                }]
            }
            // The CANCEL's own 200 says nothing; the INVITE's 487 ends the call.
            _ => Vec::new(),
        }
    }

    fn on_invite_response(&mut self, status: u16, response: &SipMessage) -> Vec<Action> {
        match status {
            100..=199 => {
                if self.state == State::Calling {
                    self.state = State::Proceeding;
                    if self.cancel_on_provisional {
                        return self.cancel();
                    }
                }
                Vec::new()
            }
            200..=299 => self.on_success(response),
            _ => self.on_failure(status, response),
        }
    }

    fn on_success(&mut self, response: &SipMessage) -> Vec<Action> {
        if matches!(self.state, State::Confirmed | State::Ending) {
            // A retransmitted 2xx: ACK it again (§13.2.2.4).
            return self.ack_success().into_iter().map(Action::Send).collect();
        }
        if self.state == State::Ended {
            return Vec::new();
        }
        let Some(target) = response
            .headers
            .contact()
            .and_then(|contact| parse_uri_complete(&name_addr_uri(contact)).ok())
        else {
            warn!(call_id = %self.call_id, "app call: 2xx without a usable Contact; ending it");
            return self.end_after_bad_success(response);
        };
        let mut route_set: Vec<String> = response
            .headers
            .get_all("Record-Route")
            .map(|routes| routes.iter().flat_map(|value| split_list(value)).collect())
            .unwrap_or_default();
        route_set.reverse();
        self.dialog = Some(Dialog {
            remote: response.headers.to().cloned().unwrap_or_default(),
            target,
            route_set,
        });
        let cancelled = matches!(self.state, State::Cancelling) || self.cancel_on_provisional;
        self.state = State::Confirmed;
        let mut actions: Vec<Action> = self.ack_success().into_iter().map(Action::Send).collect();
        if cancelled {
            // The 2xx crossed our CANCEL: the call is up and must be hung up
            // (RFC 3261 §9.1, §15).
            actions.extend(self.bye());
            return actions;
        }
        actions.push(Action::Answered {
            sdp: String::from_utf8_lossy(&response.body).into_owned(),
        });
        actions
    }

    /// A 2xx the UA cannot route an ACK or BYE by. Its ACK still goes,
    /// addressed as the INVITE was, so siphon's dialog stops retransmitting,
    /// and the app is told the call failed.
    fn end_after_bad_success(&mut self, response: &SipMessage) -> Vec<Action> {
        self.dialog = Some(Dialog {
            remote: response.headers.to().cloned().unwrap_or_default(),
            target: self.request_uri(),
            route_set: Vec::new(),
        });
        let mut actions: Vec<Action> = self.ack_success().into_iter().map(Action::Send).collect();
        actions.extend(self.bye());
        actions.push(Action::Ended {
            cause: EndCause::Refused(500),
            tell_app: true,
        });
        self.state = State::Ended;
        actions
    }

    fn on_failure(&mut self, status: u16, response: &SipMessage) -> Vec<Action> {
        if matches!(self.state, State::Confirmed | State::Ending | State::Ended) {
            return Vec::new();
        }
        let app_hung_up = self.state == State::Cancelling || self.cancel_on_provisional;
        self.state = State::Ended;
        let mut actions = Vec::new();
        if let Some(ack) = self.ack_failure(response) {
            actions.push(Action::Send(ack));
        }
        actions.push(Action::Ended {
            cause: if app_hung_up {
                EndCause::AppHangUp
            } else {
                EndCause::Refused(status)
            },
            tell_app: !app_hung_up,
        });
        actions
    }

    /// A request siphon sent the UA, in its dialog.
    pub fn on_request(&mut self, request: &SipMessage) -> Vec<Action> {
        match request.method() {
            Some(Method::Bye) => {
                let mut actions = vec![Action::Send(build_response_skeleton(request, 200, "OK"))];
                if self.state != State::Ended {
                    self.state = State::Ended;
                    actions.push(Action::Ended {
                        cause: EndCause::RemoteHangUp,
                        tell_app: true,
                    });
                }
                actions
            }
            // An ACK needs no answer (§17.1.1.3); the UA sends 2xx to none.
            Some(Method::Ack) => Vec::new(),
            Some(Method::Invite | Method::Update) => {
                // Renegotiating the app's session mid-call is not mapped to the
                // data channel yet; refuse it with the status §14.2 gives a UAS
                // that cannot take the offer, so the dialog stays as it was.
                warn!(
                    call_id = %self.call_id,
                    "app call: refusing a mid-call re-offer, which is not mapped to the app yet"
                );
                vec![Action::Send(build_response_skeleton(
                    request,
                    488,
                    "Not Acceptable Here",
                ))]
            }
            _ => vec![Action::Send(build_response_skeleton(
                request,
                501,
                "Not Implemented",
            ))],
        }
    }

    /// The app hung up.
    pub fn hang_up(&mut self) -> Vec<Action> {
        match self.state {
            State::Calling => {
                // No provisional yet: the CANCEL waits for one (§9.1).
                self.cancel_on_provisional = true;
                Vec::new()
            }
            State::Proceeding => self.cancel(),
            State::Confirmed => self.bye(),
            State::Cancelling | State::Ending | State::Ended => Vec::new(),
        }
    }

    fn cancel(&mut self) -> Vec<Action> {
        self.state = State::Cancelling;
        let mut builder = SipMessageBuilder::new().request(Method::Cancel, self.request_uri());
        if let Some(via) = self.invite.headers.via() {
            builder = builder.via(via.clone());
        }
        let cancel = builder
            .max_forwards(70)
            .from(self.local_from())
            .to(self.invite.headers.to().cloned().unwrap_or_default())
            .call_id(self.call_id.clone())
            .cseq(format!("{} CANCEL", INVITE_CSEQ))
            .content_length(0)
            .build();
        match cancel {
            Ok(cancel) => vec![Action::Send(cancel)],
            Err(error) => {
                warn!(call_id = %self.call_id, %error, "app call: could not build CANCEL");
                Vec::new()
            }
        }
    }

    fn bye(&mut self) -> Vec<Action> {
        let Some(dialog) = self.dialog.clone() else {
            return Vec::new();
        };
        self.state = State::Ending;
        self.cseq += 1;
        let mut builder = SipMessageBuilder::new()
            .request(Method::Bye, dialog.target.clone())
            .via(via(&self.endpoint));
        for route in &dialog.route_set {
            builder = builder.header("Route", route.clone());
        }
        let bye = builder
            .max_forwards(70)
            .from(self.local_from())
            .to(dialog.remote.clone())
            .call_id(self.call_id.clone())
            .cseq(format!("{} BYE", self.cseq))
            .content_length(0)
            .build();
        match bye {
            Ok(bye) => vec![Action::Send(bye)],
            Err(error) => {
                warn!(call_id = %self.call_id, %error, "app call: could not build BYE");
                Vec::new()
            }
        }
    }

    /// The ACK for a 2xx: a new transaction to the remote target (§13.2.2.4).
    fn ack_success(&self) -> Option<SipMessage> {
        let dialog = self.dialog.as_ref()?;
        let mut builder = SipMessageBuilder::new()
            .request(Method::Ack, dialog.target.clone())
            .via(via(&self.endpoint));
        for route in &dialog.route_set {
            builder = builder.header("Route", route.clone());
        }
        builder
            .max_forwards(70)
            .from(self.local_from())
            .to(dialog.remote.clone())
            .call_id(self.call_id.clone())
            .cseq(format!("{} ACK", INVITE_CSEQ))
            .content_length(0)
            .build()
            .ok()
    }

    /// The ACK for a non-2xx final: part of the INVITE transaction, so its
    /// branch and Request-URI are the INVITE's (§17.1.1.3).
    fn ack_failure(&self, response: &SipMessage) -> Option<SipMessage> {
        let mut builder = SipMessageBuilder::new().request(Method::Ack, self.request_uri());
        if let Some(via) = self.invite.headers.via() {
            builder = builder.via(via.clone());
        }
        builder
            .max_forwards(70)
            .from(self.local_from())
            .to(response.headers.to().cloned().unwrap_or_default())
            .call_id(self.call_id.clone())
            .cseq(format!("{} ACK", INVITE_CSEQ))
            .content_length(0)
            .build()
            .ok()
    }

    fn request_uri(&self) -> SipUri {
        self.invite
            .request_uri()
            .cloned()
            .unwrap_or_else(|| self.invite_target_fallback())
    }

    /// Unreachable in practice (the INVITE was built as a request); a URI in
    /// the domain keeps the type total without a panic.
    fn invite_target_fallback(&self) -> SipUri {
        SipUri::new(self.endpoint.domain.clone())
    }

    fn local_from(&self) -> String {
        self.invite.headers.from().cloned().unwrap_or_default()
    }
}

pub(super) fn via(endpoint: &Endpoint) -> String {
    format!(
        "SIP/2.0/APP {};branch={}",
        endpoint.sent_by,
        crate::transaction::key::TransactionKey::generate_branch()
    )
}

fn contact(identity: &str, endpoint: &Endpoint) -> Result<SipUri, UaError> {
    parse_uri_complete(&format!(
        "sip:{}@{};transport=app",
        escape_user(identity),
        endpoint.sent_by
    ))
    .map_err(UaError::Uri)
}

/// `sip:<user>@<domain>`, the user escaped (RFC 3261 §25.1: a user part holds
/// unreserved and user-unreserved characters; the rest is %-escaped).
fn user_uri(user: &str, domain: &str) -> Result<SipUri, UaError> {
    if user.trim().is_empty() {
        return Err(UaError::Uri(
            "an app call needs a non-empty party".to_owned(),
        ));
    }
    parse_uri_complete(&format!("sip:{}@{domain}", escape_user(user.trim()))).map_err(UaError::Uri)
}

/// %-escape everything a SIP user part may not carry as is (RFC 3261 §25.1
/// `user`): an app identity such as `h:aaaa` has a colon, which would
/// otherwise start a password.
pub(crate) fn escape_user(user: &str) -> String {
    let mut escaped = String::with_capacity(user.len());
    for byte in user.bytes() {
        let allowed = byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'_'
                    | b'.'
                    | b'!'
                    | b'~'
                    | b'*'
                    | b'\''
                    | b'('
                    | b')'
                    | b'&'
                    | b'='
                    | b'+'
                    | b'$'
                    | b','
                    | b';'
                    | b'?'
                    | b'/'
            );
        if allowed {
            escaped.push(char::from(byte));
        } else {
            escaped.push_str(&format!("%{byte:02X}"));
        }
    }
    escaped
}

/// The user part as it was before [`escape_user`]: `%XX` decoded, anything
/// that is not a valid escape kept as it is.
pub(crate) fn unescape_user(user: &str) -> String {
    let bytes = user.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let escape = (bytes[index] == b'%')
            .then(|| bytes.get(index + 1..index + 3))
            .flatten()
            .and_then(|hex| std::str::from_utf8(hex).ok())
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        match escape {
            Some(byte) => {
                decoded.push(byte);
                index += 3;
            }
            None => {
                decoded.push(bytes[index]);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

fn cseq_method(message: &SipMessage) -> Option<Method> {
    let cseq = message.headers.cseq()?;
    let method = cseq.split_whitespace().nth(1)?;
    Some(Method::from_str(method))
}

/// The URI of a name-addr (`<uri>;params`) or a bare addr-spec.
pub(super) fn name_addr_uri(value: &str) -> String {
    let value = value.trim();
    match (value.find('<'), value.find('>')) {
        (Some(start), Some(end)) if start < end => value[start + 1..end].to_owned(),
        _ => value.split(';').next().unwrap_or(value).trim().to_owned(),
    }
}

/// The comma-separated values of a header, keeping each name-addr whole.
pub(super) fn split_list(value: &str) -> Vec<String> {
    let mut values = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (index, character) in value.char_indices() {
        match character {
            '<' => depth += 1,
            '>' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                values.push(value[start..index].trim().to_owned());
                start = index + 1;
            }
            _ => {}
        }
    }
    values.push(value[start..].trim().to_owned());
    values.retain(|value| !value.is_empty());
    values
}

#[cfg(test)]
#[path = "ua_tests.rs"]
mod tests;
