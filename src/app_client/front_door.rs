//! Where a call to an app goes inside siphon: its listener's front door.
//!
//! An app user is `sip:<identity>@<domain>`, and the domain is the listener's
//! (`app_clients[].domain`). A call to one is placed like any SIP call; it is
//! the domain that decides where the INVITE goes, never the registrar, since a
//! backgrounded app has no binding at all. Each listener opens one front door:
//! a connection on the in-process app transport that the listener answers as
//! a SIP UAS ([`super::incoming`]). The dispatcher's leg routing looks the
//! target's host up here and sends the INVITE over that connection.
//!
//! The front door is a flow like a registered phone's, so every path that
//! places a call (a controller `dial`, a script's `call.dial`, a hunt, LCR, a
//! transfer) reaches an app without knowing it is one.

use std::net::SocketAddr;
use std::sync::OnceLock;

use dashmap::DashMap;

use crate::script::api::registrar::{FlowKind, PyFlow};
use crate::transport::ConnectionId;

/// The front doors by lower-cased domain.
static FRONT_DOORS: OnceLock<DashMap<String, &'static PyFlow>> = OnceLock::new();

fn front_doors() -> &'static DashMap<String, &'static PyFlow> {
    FRONT_DOORS.get_or_init(DashMap::new)
}

/// Open the front door of the listener serving `domain`: its connection on
/// the app transport, known inside siphon by `remote_addr`, behind the
/// listener's `local_addr`. A listener opened again replaces its door.
///
/// The flow is kept for the life of the process (once per listener start), so
/// a leg can hold it by reference as it holds a registered phone's.
pub fn open(
    domain: &str,
    connection_id: ConnectionId,
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
) -> &'static PyFlow {
    let flow: &'static PyFlow = Box::leak(Box::new(PyFlow {
        transport: crate::transport::Transport::App.as_scheme().to_owned(),
        source_addr: remote_addr,
        local_addr,
        connection_id: connection_id.0,
        kind: FlowKind::Inbound,
    }));
    front_doors().insert(domain.trim().to_ascii_lowercase(), flow);
    flow
}

/// The front door of the listener whose domain is `host`, if one serves it.
pub fn flow_for_host(host: &str) -> Option<&'static PyFlow> {
    let doors = FRONT_DOORS.get()?;
    doors
        .get(&host.trim().trim_end_matches('.').to_ascii_lowercase())
        .map(|entry| *entry.value())
}

/// The front door known inside siphon by `address`, if any: what a send that
/// kept only a leg's address (an ACK for a 2xx, a CANCEL) reaches it by.
pub fn flow_for_address(address: SocketAddr) -> Option<&'static PyFlow> {
    let doors = FRONT_DOORS.get()?;
    doors
        .iter()
        .map(|entry| *entry.value())
        .find(|flow| flow.source_addr == address)
}

/// The front door a SIP URI's host names, if any.
pub fn flow_for_uri(uri: &str) -> Option<&'static PyFlow> {
    let uri = crate::sip::parser::parse_uri_complete(uri).ok()?;
    flow_for_host(&uri.host)
}

/// What a listener's front door acts on.
#[derive(Debug)]
pub enum DoorInput {
    /// SIP siphon sent the front door.
    Sip(crate::sip::message::SipMessage),
    /// A woken app answered the wake's offer and its session is up on
    /// `device`: ring it.
    Arrived {
        call_token: String,
        device: ConnectionId,
    },
    /// A woken app declined the call before answering it on its channel.
    Rejected { call_token: String },
    /// A woken app's answer could not complete the data call.
    AnswerFailed { call_token: String },
    /// A rung device's session did something.
    Device {
        sip_call_id: String,
        device: ConnectionId,
        event: super::session::DeviceEvent,
    },
    /// The webhook answered a wake.
    Woken {
        sip_call_id: String,
        woken: super::wake::Woken,
    },
    /// A call's wait for its app ran out.
    AnswerTimedOut { sip_call_id: String },
}

/// The data-only call siphon offered a woken app (RFC 8841).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offered {
    pub data_call_id: String,
    pub data_from_tag: String,
}

/// Candidates a woken app trickled before its answer, applied with it.
const MAX_HELD_CANDIDATES: usize = 32;

/// A call waiting at the front door, by its nonce.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Waiting {
    sip_call_id: String,
    /// The identity the call is to: only its app may take it.
    identity: String,
    /// Who calls, as the wake named them.
    caller: String,
    /// The data call offered in the wake, once the engine made it.
    offered: Option<Offered>,
    /// An answer took the offer: it is the session's now.
    taken: bool,
    /// Candidates trickled ahead of the answer.
    held: Vec<String>,
    held_end: bool,
}

/// A woken app's answer, matched to its call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Taken {
    pub call_token: String,
    pub sip_call_id: String,
    pub identity: String,
    pub caller: String,
    pub offered: Offered,
    /// Candidates trickled ahead of the answer.
    pub held: Vec<String>,
    pub held_end: bool,
}

/// Why a woken app's request is not matched to a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unmatched {
    /// No call waits for it (gone, answered, or never this listener's).
    Stale,
    /// No nonce, and more than one call waits for the pair.
    Ambiguous,
    /// The nonce is another identity's call.
    OtherIdentity,
}

/// A listener's front door, shared between its task and the listener's
/// HTTPS side, which matches a woken app's answer against it.
#[derive(Debug)]
pub struct FrontDoor {
    inputs: flume::Sender<DoorInput>,
    tokens: DashMap<String, Waiting>,
    /// Calls the task holds, for the leak tests.
    calls: std::sync::atomic::AtomicUsize,
}

impl FrontDoor {
    pub(super) fn new(inputs: flume::Sender<DoorInput>) -> Self {
        FrontDoor {
            inputs,
            tokens: DashMap::new(),
            calls: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Keep `call_token` good for the call `sip_call_id` from `caller` to
    /// `identity`.
    pub(super) fn hold(
        &self,
        call_token: String,
        sip_call_id: String,
        identity: String,
        caller: String,
    ) {
        self.tokens.insert(
            call_token,
            Waiting {
                sip_call_id,
                identity,
                caller,
                offered: None,
                taken: false,
                held: Vec::new(),
                held_end: false,
            },
        );
    }

    /// The engine made `offered` for `call_token`'s call. False when the call
    /// has gone meanwhile: the caller of this then deletes the data call.
    pub(super) fn offered(&self, call_token: &str, offered: Offered) -> bool {
        match self.tokens.get_mut(call_token) {
            Some(mut waiting) => {
                waiting.offered = Some(offered);
                true
            }
            None => false,
        }
    }

    /// The call `call_token` is good for.
    pub(super) fn waiting_call(&self, call_token: &str) -> Option<String> {
        self.tokens
            .get(call_token)
            .map(|waiting| waiting.sip_call_id.clone())
    }

    /// The call `call_token` was good for is over. The data call it offered,
    /// when no answer took it: the caller of this deletes it.
    pub(super) fn release(&self, call_token: &str) -> Option<Offered> {
        let (_, waiting) = self.tokens.remove(call_token)?;
        if waiting.taken {
            None
        } else {
            waiting.offered
        }
    }

    pub(super) fn set_calls(&self, calls: usize) {
        self.calls.store(calls, std::sync::atomic::Ordering::SeqCst);
    }

    /// The call a woken app's request names: by its `nonce`, else by the
    /// pair, `from` the identity woken and `to` (when given) the caller, and
    /// then only when exactly one call waits for that pair. `open` keeps to
    /// calls no answer has taken.
    fn find(
        &self,
        nonce: Option<&str>,
        from: &str,
        to: Option<&str>,
        open: bool,
    ) -> Result<String, Unmatched> {
        if let Some(nonce) = nonce.filter(|nonce| !nonce.is_empty()) {
            let waiting = self.tokens.get(nonce).ok_or(Unmatched::Stale)?;
            if waiting.identity != from {
                return Err(Unmatched::OtherIdentity);
            }
            if open && waiting.taken {
                return Err(Unmatched::Stale);
            }
            return Ok(nonce.to_owned());
        }
        let mut matching = self.tokens.iter().filter(|entry| {
            let waiting = entry.value();
            waiting.identity == from
                && to.is_none_or(|to| waiting.caller == to)
                && !(open && waiting.taken)
        });
        let only = matching.next().ok_or(Unmatched::Stale)?.key().clone();
        if matching.next().is_some() {
            return Err(Unmatched::Ambiguous);
        }
        Ok(only)
    }

    /// Take the offer a woken app answers: once only, and only once the
    /// engine has made it.
    pub fn take_answer(
        &self,
        nonce: Option<&str>,
        from: &str,
        to: Option<&str>,
    ) -> Result<Taken, Unmatched> {
        let call_token = self.find(nonce, from, to, true)?;
        let mut waiting = self.tokens.get_mut(&call_token).ok_or(Unmatched::Stale)?;
        if waiting.taken {
            return Err(Unmatched::Stale);
        }
        let offered = waiting.offered.clone().ok_or(Unmatched::Stale)?;
        waiting.taken = true;
        Ok(Taken {
            call_token,
            sip_call_id: waiting.sip_call_id.clone(),
            identity: waiting.identity.clone(),
            caller: waiting.caller.clone(),
            offered,
            held: std::mem::take(&mut waiting.held),
            held_end: std::mem::take(&mut waiting.held_end),
        })
    }

    /// Keep candidates a woken app trickled before answering, for its answer.
    /// False when no open call is named, or too many are held already.
    pub fn hold_candidates(
        &self,
        nonce: Option<&str>,
        from: &str,
        to: Option<&str>,
        lines: Vec<String>,
        end_of_candidates: bool,
    ) -> bool {
        let Ok(call_token) = self.find(nonce, from, to, true) else {
            return false;
        };
        let Some(mut waiting) = self.tokens.get_mut(&call_token) else {
            return false;
        };
        if waiting.held.len() + lines.len() > MAX_HELD_CANDIDATES {
            return false;
        }
        waiting.held.extend(lines);
        waiting.held_end |= end_of_candidates;
        true
    }

    /// A woken app declined the call `nonce` (or the pair) names, answered
    /// or not.
    pub fn reject(
        &self,
        nonce: Option<&str>,
        from: &str,
        to: Option<&str>,
    ) -> Result<(), Unmatched> {
        let call_token = self.find(nonce, from, to, false)?;
        self.inputs
            .send(DoorInput::Rejected { call_token })
            .map_err(|_| Unmatched::Stale)
    }

    /// A woken app's session is up on `device`: ring it. False when the
    /// front door has stopped.
    pub fn arrived(&self, call_token: &str, device: ConnectionId) -> bool {
        self.inputs
            .send(DoorInput::Arrived {
                call_token: call_token.to_owned(),
                device,
            })
            .is_ok()
    }

    /// Hand the front door an input. False when it has stopped.
    pub fn send(&self, input: DoorInput) -> bool {
        self.inputs.send(input).is_ok()
    }

    /// How many calls the front door holds.
    pub fn calls(&self) -> usize {
        self.calls.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// How many tokens are good.
    pub fn tokens(&self) -> usize {
        self.tokens.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    fn door() -> (FrontDoor, flume::Receiver<DoorInput>) {
        let (inputs, received) = flume::unbounded();
        (FrontDoor::new(inputs), received)
    }

    fn offered(name: &str) -> Offered {
        Offered {
            data_call_id: format!("app-dc-{name}"),
            data_from_tag: format!("app-{name}"),
        }
    }

    fn waiting(door: &FrontDoor, token: &str, identity: &str, caller: &str) {
        door.hold(
            token.to_owned(),
            format!("sip-{token}"),
            identity.to_owned(),
            caller.to_owned(),
        );
        assert!(door.offered(token, offered(token)));
    }

    #[test]
    fn an_answer_takes_its_nonces_offer_once() {
        let (door, _) = door();
        waiting(&door, "n1", "h:aaaa", "+15550100");
        let taken = door
            .take_answer(Some("n1"), "h:aaaa", Some("+15550100"))
            .unwrap();
        assert_eq!(taken.call_token, "n1");
        assert_eq!(taken.sip_call_id, "sip-n1");
        assert_eq!(taken.caller, "+15550100");
        assert_eq!(taken.offered, offered("n1"));
        assert_eq!(
            door.take_answer(Some("n1"), "h:aaaa", None),
            Err(Unmatched::Stale),
            "a second answer, from another device, finds it taken"
        );
        assert_eq!(
            door.release("n1"),
            None,
            "a taken data call is the session's to delete"
        );
        assert_eq!(door.tokens(), 0);
    }

    #[test]
    fn an_answer_is_only_ever_the_woken_identitys() {
        let (door, _) = door();
        waiting(&door, "n1", "h:aaaa", "+15550100");
        assert_eq!(
            door.take_answer(Some("n1"), "h:bbbb", None),
            Err(Unmatched::OtherIdentity)
        );
        assert_eq!(
            door.take_answer(None, "h:bbbb", None),
            Err(Unmatched::Stale),
            "nor does the pair name it for another identity"
        );
        assert_eq!(
            door.take_answer(Some("unknown"), "h:aaaa", None),
            Err(Unmatched::Stale),
            "an unknown nonce never falls back to the pair"
        );
        assert!(door.take_answer(Some("n1"), "h:aaaa", None).is_ok());
    }

    #[test]
    fn without_a_nonce_only_a_unique_pair_names_the_call() {
        let (door, _) = door();
        waiting(&door, "n1", "h:aaaa", "+15550100");
        waiting(&door, "n2", "h:aaaa", "+15550199");
        assert_eq!(
            door.take_answer(None, "h:aaaa", None),
            Err(Unmatched::Ambiguous)
        );
        assert_eq!(
            door.take_answer(None, "h:aaaa", Some("+15550100"))
                .unwrap()
                .call_token,
            "n1"
        );
        waiting(&door, "n3", "h:aaaa", "+15550199");
        assert_eq!(
            door.take_answer(None, "h:aaaa", Some("+15550199")),
            Err(Unmatched::Ambiguous),
            "two calls from one caller cannot be told apart"
        );
        door.release("n3");
        assert_eq!(
            door.take_answer(None, "h:aaaa", None).unwrap().call_token,
            "n2",
            "a taken call no longer competes"
        );
    }

    #[test]
    fn an_answer_before_the_engine_offered_finds_nothing_to_take() {
        let (door, _) = door();
        door.hold(
            "n1".to_owned(),
            "sip-n1".to_owned(),
            "h:aaaa".to_owned(),
            "+15550100".to_owned(),
        );
        assert_eq!(
            door.take_answer(Some("n1"), "h:aaaa", None),
            Err(Unmatched::Stale)
        );
        assert_eq!(door.release("n1"), None, "nothing was offered to delete");
        assert!(
            !door.offered("n1", offered("n1")),
            "an offer made after the call went is the maker's to delete"
        );
    }

    #[test]
    fn an_unanswered_offer_is_handed_back_for_deleting() {
        let (door, _) = door();
        waiting(&door, "n1", "h:aaaa", "+15550100");
        assert_eq!(door.release("n1"), Some(offered("n1")));
        assert_eq!(door.release("n1"), None);
    }

    #[test]
    fn candidates_ahead_of_the_answer_go_with_it_up_to_a_bound() {
        let (door, _) = door();
        waiting(&door, "n1", "h:aaaa", "+15550100");
        let line = |port: u16| format!("candidate:1 1 udp 1 192.0.2.10 {port} typ host");
        assert!(door.hold_candidates(Some("n1"), "h:aaaa", None, vec![line(1)], false));
        assert!(door.hold_candidates(None, "h:aaaa", None, vec![line(2)], true));
        assert!(!door.hold_candidates(Some("n1"), "h:bbbb", None, vec![line(3)], false));
        assert!(!door.hold_candidates(
            Some("n1"),
            "h:aaaa",
            None,
            (0..MAX_HELD_CANDIDATES as u16).map(line).collect(),
            false
        ));
        let taken = door.take_answer(Some("n1"), "h:aaaa", None).unwrap();
        assert_eq!(taken.held, vec![line(1), line(2)]);
        assert!(taken.held_end);
        assert!(
            !door.hold_candidates(Some("n1"), "h:aaaa", None, vec![line(4)], false),
            "after the answer the attempt takes them"
        );
    }

    #[test]
    fn a_reject_names_its_call_answered_or_not() {
        let (door, inputs) = door();
        waiting(&door, "n1", "h:aaaa", "+15550100");
        door.take_answer(Some("n1"), "h:aaaa", None).unwrap();
        assert_eq!(door.reject(None, "h:aaaa", Some("+15550100")), Ok(()));
        assert!(matches!(
            inputs.try_recv(),
            Ok(DoorInput::Rejected { call_token }) if call_token == "n1"
        ));
        assert_eq!(
            door.reject(Some("n1"), "h:bbbb", None),
            Err(Unmatched::OtherIdentity)
        );
        assert_eq!(
            door.reject(Some("gone"), "h:aaaa", None),
            Err(Unmatched::Stale)
        );
    }

    #[test]
    fn a_door_is_found_by_its_domain_in_any_case() {
        let flow = open(
            "Doors-A.example.invalid",
            ConnectionId(91_001),
            address(9443),
            address(2001),
        );
        assert_eq!(flow.transport, "app");
        assert_eq!(flow.connection_id, 91_001);
        assert_eq!(flow.source_addr, address(2001));
        assert_eq!(flow.local_addr, address(9443));
        for host in [
            "doors-a.example.invalid",
            "DOORS-A.EXAMPLE.INVALID",
            "doors-a.example.invalid.",
        ] {
            assert_eq!(flow_for_host(host), Some(flow), "{host}");
        }
        assert_eq!(
            flow_for_uri("sip:h%3Aaaaa@doors-a.example.invalid"),
            Some(flow)
        );
        assert_eq!(
            flow_for_uri("sip:h%3Aaaaa@doors-a.example.invalid:5060;transport=tcp"),
            Some(flow),
            "a port or a parameter names the same domain"
        );
    }

    #[test]
    fn another_host_has_no_door() {
        open(
            "doors-b.example.invalid",
            ConnectionId(91_002),
            address(9443),
            address(2002),
        );
        assert_eq!(flow_for_host("other.example.invalid"), None);
        assert_eq!(flow_for_host("sub.doors-b.example.invalid"), None);
        assert_eq!(flow_for_uri("sip:2001@203.0.113.9"), None);
        assert_eq!(flow_for_uri("not a uri"), None);
    }

    #[test]
    fn a_door_opened_again_replaces_the_old_one() {
        open(
            "doors-c.example.invalid",
            ConnectionId(91_003),
            address(9443),
            address(2003),
        );
        let again = open(
            "doors-c.example.invalid",
            ConnectionId(91_004),
            address(9443),
            address(2004),
        );
        assert_eq!(flow_for_host("doors-c.example.invalid"), Some(again));
    }
}
