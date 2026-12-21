//! A single SIP dialog leg and the routing table over legs.
//!
//! [`Leg`] owns its [`Dialog`] (Call-ID, tags, CSeq) and [`TransportInfo`]
//! independently of every other leg, which is what lets a forked call hold
//! several B-legs with unrelated dialog state. [`LegRegistry`] is the
//! SIP-level routing table (Call-ID, Via branch → internal call id) the
//! dispatcher consults to get an inbound message to the right call.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use dashmap::DashMap;

use crate::sip::message::SipMessage;
use crate::transport::{ConnectionId, Transport};

use super::*;

// ---------------------------------------------------------------------------

/// The `o=` identity of one SDP siphon sends a dialog's peer (RFC 4566 §5.2):
/// the username (`None` for siphon's configured `sdp_name`), the session id and
/// the version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdpOrigin {
    pub username: Option<String>,
    pub session_id: u64,
    pub version: u64,
}

impl SdpOrigin {
    /// The username to write: the dialog's own, or `sdp_name` when siphon's name
    /// has been the dialog's from its first SDP.
    pub fn username_or<'a>(&'a self, sdp_name: &'a str) -> &'a str {
        self.username.as_deref().unwrap_or(sdp_name)
    }
}

/// The RFC 4028 session timer of one dialog: its session interval, which side
/// refreshes, and when the session was last refreshed (§7.2, §9). The rules that
/// drive it are in [`crate::b2bua::session_timer`].
#[derive(Debug, Clone)]
pub struct SessionTimerState {
    /// The session interval in seconds: the `Session-Expires` of the most recent
    /// 2xx to a session refresh request on the dialog.
    pub session_expires: u32,
    /// Whether siphon is the refresher on the dialog. The `refresher` parameter
    /// names a role in the transaction that set it, so the same value names
    /// siphon on one dialog of a call and the other party on the other.
    pub siphon_refreshes: bool,
    /// The dialog's `Min-SE`: the largest of siphon's own minimum and any
    /// received on the dialog in a 422 or a session refresh request (§7.4).
    pub min_se: u32,
    /// When the 2xx that last refreshed the session was sent or received.
    pub last_refresh: std::time::Instant,
    /// siphon's refresh on the dialog that has not had a final response.
    pub refresh_in_flight: Option<RefreshInFlight>,
    /// When siphon tries again after a refused refresh. `None` means at half the
    /// session interval.
    pub retry_at: Option<std::time::Instant>,
}

/// A session refresh siphon sent and has not had a final response to.
#[derive(Debug, Clone)]
pub struct RefreshInFlight {
    /// The refresh's Via branch, which its response carries.
    pub branch: String,
    /// When it went out.
    pub sent_at: std::time::Instant,
    /// The session interval its `Session-Expires` asked for, in seconds.
    pub session_expires: u32,
    /// When its transaction times out: Timer B for a re-INVITE, Timer F
    /// (`transaction.timeout_secs`) for an UPDATE.
    pub timeout: std::time::Duration,
}

// ---------------------------------------------------------------------------
// Leg identity
// ---------------------------------------------------------------------------

/// Which side of the B2BUA this leg represents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegSide {
    /// Inbound leg (caller → SIPhon).
    A,
    /// Outbound leg (SIPhon → callee).
    B,
}
/// Unique identifier for a leg.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LegId(pub String);
impl Default for LegId {
    fn default() -> Self {
        Self::new()
    }
}
impl LegId {
    pub fn new() -> Self {
        Self(uuid::Uuid::new_v4().to_string())
    }
}
impl std::fmt::Display for LegId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

// ---------------------------------------------------------------------------
// Dialog state (owned by each leg)
// ---------------------------------------------------------------------------

/// SIP dialog state owned by a single leg.
///
/// Each leg has its own Call-ID, tags, CSeq counters, and target URI.
#[derive(Debug, Clone)]
pub struct Dialog {
    /// SIP Call-ID for this leg's dialog.
    pub call_id: String,
    /// Our local tag (From-tag for UAC/outbound, To-tag for UAS/inbound).
    pub local_tag: String,
    /// Remote party's tag (learned from responses/requests).
    pub remote_tag: Option<String>,
    /// Local CSeq counter (incremented for each request we originate).
    pub local_cseq: u32,
    /// Last CSeq received from the remote side.
    pub remote_cseq: Option<u32>,
    /// Target URI for this leg (Request-URI for outbound INVITEs).
    pub target_uri: Option<String>,
    /// Contact URI we advertised to the remote side for this leg.
    pub local_contact: Option<String>,
    /// Contact URI the remote side advertised (from INVITE Contact or 200 OK Contact).
    pub remote_contact: Option<String>,
    /// Remote party's AoR (Address of Record) — the To URI host from the
    /// initial INVITE. Used in in-dialog To headers (not the Contact/RURI
    /// which changes per RFC 3261 §12.2.1.1).
    pub remote_aor_host: Option<String>,
    /// Dialog route set (RFC 3261 §12.1.2): Record-Route from the dialog-
    /// creating transaction, reversed for the UAC side. Used as Route
    /// headers in subsequent in-dialog requests (BYE, re-INVITE, etc.).
    pub route_set: Vec<String>,
    /// Our From URI for this dialog (for mid-dialog requests like BYE).
    /// Must match the From used in the dialog-creating request.
    pub local_from_uri: Option<String>,
    /// Remote To URI for this dialog (for mid-dialog requests like BYE).
    pub remote_to_uri: Option<String>,
    /// siphon's owned SDP `o=` session-id for SDP it emits toward this leg's
    /// peer (RFC 4566 §5.2). Stable for the dialog's life — generated once at
    /// creation — so every offer/answer siphon sends this peer shares one
    /// session identity (RFC 3264 §8).
    pub sdp_session_id: u64,
    /// Monotonic SDP `o=` version for SDP siphon emits toward this leg's peer.
    /// Incremented on every emit so a re-INVITE that changes the media (e.g. a
    /// transfer re-anchor) presents a strictly greater version than the last
    /// SDP the peer saw — otherwise a strict RFC 3264 §8 answerer may treat the
    /// changed offer as unchanged and skip re-answering.
    pub sdp_version: u64,
    /// The `o=` username of the first SDP siphon sent this leg's peer when that
    /// SDP went out under someone else's origin (a media engine's or a script's
    /// answer, the callee's early media), which the dialog then adopted. Every
    /// later SDP on the dialog keeps it (RFC 3264 §8). `None` when siphon's own
    /// `sdp_name` named the dialog's first SDP.
    pub sdp_origin_username: Option<String>,
    /// The session description siphon has in force toward this leg's peer: the
    /// SDP of the last offer the peer accepted, or of the last answer siphon sent
    /// it, as it went on the wire. What an RFC 4028 session refresh offers again,
    /// so a held call stays held and an unchanged session keeps its `o=` version
    /// (RFC 3264 §8). `None` until siphon has sent the peer a session description.
    pub last_sent_sdp: Option<Vec<u8>>,
    /// The RFC 4028 session timer of this dialog, negotiated by the 2xx of the
    /// last session refresh request on it. `None` when the dialog runs none.
    pub session_timer: Option<SessionTimerState>,
    /// Whether the peer on this dialog listed UPDATE in its `Allow`, which makes
    /// a session refresh without an offer an UPDATE (RFC 4028 §7.4).
    pub peer_allows_update: bool,
}
impl Dialog {
    /// Create a new outbound dialog (B-leg / UAC side).
    pub fn new_outbound(call_id: String, local_tag: String, target_uri: String) -> Self {
        Self {
            call_id,
            local_tag,
            remote_tag: None,
            local_cseq: 1,
            remote_cseq: None,
            target_uri: Some(target_uri),
            local_contact: None,
            remote_contact: None,
            remote_aor_host: None,
            route_set: vec![],
            local_from_uri: None,
            remote_to_uri: None,
            sdp_session_id: generate_sdp_session_id(),
            sdp_version: 0,
            sdp_origin_username: None,
            last_sent_sdp: None,
            session_timer: None,
            peer_allows_update: false,
        }
    }

    /// Create a dialog from an inbound INVITE (A-leg / UAS side).
    pub fn from_inbound(call_id: String, remote_tag: String) -> Self {
        let local_tag = generate_tag();
        Self {
            call_id,
            local_tag,
            remote_tag: Some(remote_tag),
            local_cseq: 1,
            remote_cseq: None,
            target_uri: None,
            local_contact: None,
            remote_contact: None,
            remote_aor_host: None,
            route_set: vec![],
            local_from_uri: None,
            remote_to_uri: None,
            sdp_session_id: generate_sdp_session_id(),
            sdp_version: 0,
            sdp_origin_username: None,
            last_sent_sdp: None,
            session_timer: None,
            peer_allows_update: false,
        }
    }

    /// Reserve the `o=` for the next SDP siphon sends this dialog's peer: the
    /// dialog's username and session id at its next version (RFC 3264 §8), which
    /// this advances.
    pub fn reserve_sdp_origin(&mut self) -> SdpOrigin {
        let origin = SdpOrigin {
            username: self.sdp_origin_username.clone(),
            session_id: self.sdp_session_id,
            version: self.sdp_version,
        };
        self.sdp_version += 1;
        origin
    }

    /// The `o=` an SDP someone else described (a media engine's or a script's
    /// answer) has to go out under on this dialog, `sent` being the `o=` it has.
    ///
    /// `None` when it goes as it is: it repeats the session in force byte for
    /// byte, or it is the first SDP the dialog sends, whose `origin` the dialog
    /// takes as its own (RFC 3264 §8). Otherwise the dialog's own username and
    /// session id at its next version, which this reserves.
    pub fn continue_origin(&mut self, sdp: &[u8], sent: Option<SdpOrigin>) -> Option<SdpOrigin> {
        if self.last_sent_sdp.as_deref() == Some(sdp) {
            return None;
        }
        if self.sdp_version == 0 {
            if let Some(sent) = sent {
                self.sdp_origin_username = sent.username;
                self.sdp_session_id = sent.session_id;
                self.sdp_version = sent.version.saturating_add(1);
            }
            return None;
        }
        Some(self.reserve_sdp_origin())
    }

    /// Put `sdp`, a session description siphon sent this dialog's peer without
    /// putting its own `o=` on it, in force on the dialog.
    ///
    /// When it is the first SDP the dialog sent, its `origin` becomes the
    /// dialog's (RFC 3264 §8): the username and session id every later SDP keeps,
    /// at the version after it. After that the dialog's origin is settled, and an
    /// SDP under another one cannot be taken back; the version still moves past
    /// it, so the next SDP is not older than one the peer has seen.
    pub fn adopt_sent_sdp(&mut self, sdp: Vec<u8>, origin: Option<SdpOrigin>) {
        if let Some(origin) = origin {
            let next_version = origin.version.saturating_add(1);
            if self.sdp_version == 0 {
                self.sdp_origin_username = origin.username;
                self.sdp_session_id = origin.session_id;
                self.sdp_version = next_version;
            } else {
                if origin.session_id != self.sdp_session_id {
                    tracing::warn!(
                        call_id = %self.call_id,
                        "B2BUA: an SDP went to the peer under an o= other than the dialog's (RFC 3264 §8)"
                    );
                }
                self.sdp_version = self.sdp_version.max(next_version);
            }
        }
        self.last_sent_sdp = Some(sdp);
    }

    /// Rewrite dialog headers (Call-ID + From-tag, optionally To-tag) on a SIP message.
    ///
    /// - Replaces `Call-ID` with `new_call_id`.
    /// - Swaps `old_from_tag` → `new_from_tag` in the From header (string match
    ///   on `;tag=…`). Same swap is applied to the To header — load-bearing for
    ///   the rare case where From-tag and To-tag happen to coincide, otherwise
    ///   a no-op there.
    /// - When `new_to_tag` is `Some(tag)` AND the inbound message already
    ///   carries a To-tag, the To-tag is replaced with `tag` (RFC 3261
    ///   §12.2.1.1 — across a B2BUA dialog boundary, the receiving UA matches
    ///   on the dialog tags *we* assigned to its leg, not the far end's).
    ///   `Some("")` clears the tag; `None` leaves the To header untouched
    ///   (caller's responsibility for tagless messages — out-of-dialog
    ///   requests, 100 Trying without an early dialog, …).
    pub fn rewrite_headers(
        message: &mut SipMessage,
        new_call_id: &str,
        old_from_tag: &str,
        new_from_tag: &str,
        new_to_tag: Option<&str>,
    ) {
        message.headers.set("Call-ID", new_call_id.to_string());

        let old_pattern = format!("tag={}", old_from_tag);
        let new_pattern = format!("tag={}", new_from_tag);

        if let Some(from) = message
            .headers
            .get("From")
            .or_else(|| message.headers.get("f"))
        {
            if from.contains(&old_pattern) {
                let new_from = from.replace(&old_pattern, &new_pattern);
                message.headers.set("From", new_from);
            }
        }
        if let Some(to) = message
            .headers
            .get("To")
            .or_else(|| message.headers.get("t"))
        {
            if to.contains(&old_pattern) {
                let new_to = to.replace(&old_pattern, &new_pattern);
                message.headers.set("To", new_to);
            }
        }

        if let Some(new_tag) = new_to_tag {
            if let Some(to) = message
                .headers
                .get("To")
                .or_else(|| message.headers.get("t"))
            {
                if let Ok(mut name_addr) = crate::sip::headers::nameaddr::NameAddr::parse(to) {
                    if name_addr.tag.is_some() {
                        name_addr.tag = if new_tag.is_empty() {
                            None
                        } else {
                            Some(new_tag.to_string())
                        };
                        message.headers.set("To", name_addr.to_string());
                    }
                }
            }
        }
    }
}
// ---------------------------------------------------------------------------

/// Network transport binding for a leg.
#[derive(Debug, Clone)]
pub struct TransportInfo {
    /// Remote peer address.
    pub remote_addr: SocketAddr,
    /// Connection ID (for TCP/TLS/WS connection reuse).
    pub connection_id: ConnectionId,
    /// Transport protocol.
    pub transport: Transport,
    /// Local listener socket this leg is anchored on, when known. Set for the
    /// A-leg to the address the inbound INVITE arrived on so siphon-originated
    /// requests to this leg (framework BYE, forwarded in-dialog requests) and the
    /// advertised Via/Contact use the *arrival* listener, not the first-configured
    /// one — the multi-homed-host source-port parity the response paths already
    /// enforce. `None` for outbound B-legs (source socket chosen by the send path /
    /// `send_socket=`) and in tests; consumers fall back to the default listener,
    /// so on a single-listener host this is a no-op.
    pub local_addr: Option<SocketAddr>,
}

// ---------------------------------------------------------------------------
// Leg — pure state for one side of a B2BUA call
// ---------------------------------------------------------------------------

/// Per-leg state in a B2BUA call.
///
/// Each leg owns its SIP dialog state and transport binding independently.
/// Multiple B-legs can coexist (forking) with separate dialogs.
#[derive(Debug, Clone)]
pub struct Leg {
    /// Unique leg identifier.
    pub id: LegId,
    /// Which side of the B2BUA.
    pub side: LegSide,
    /// This leg's SIP dialog state.
    pub dialog: Dialog,
    /// Network transport binding.
    pub transport: TransportInfo,
    /// Via branch for this leg.
    /// A-leg: the inbound INVITE's Via branch.
    /// B-leg: our generated branch for the outbound INVITE.
    pub branch: String,
    /// Stored Via headers from re-INVITE originator (for response routing).
    pub stored_vias: Vec<String>,
    /// Stored CSeq from re-INVITE originator (for response CSeq restoration).
    pub stored_cseq: Option<String>,
    /// Stored From header of the request that created this (pseudo-)leg, kept
    /// verbatim so a response relayed back to the originator echoes it exactly
    /// (RFC 3261 §8.2.6.2). Used by the transparent REFER/NOTIFY relay: the
    /// dialog-derived URI can differ from what the peer actually sent (e.g. a
    /// `:5060` the peer omitted), so reconstructing From/To from dialog state
    /// would break the verbatim-echo MUST. `None` for legs that don't need it.
    pub stored_from: Option<String>,
    /// Stored To header of the request that created this (pseudo-)leg. See
    /// [`Leg::stored_from`].
    pub stored_to: Option<String>,
    /// This leg's own most-recent endpoint SDP, stored **raw** (the peer's true
    /// media address, before any rtpengine rewrite or topology masking). Kept so
    /// a siphon-terminated transfer can offer the *surviving* leg's real media
    /// to the transfer target (or feed it to an rtpengine re-anchor) instead of
    /// the referrer's SDP. `None` until the leg has negotiated a body.
    pub last_sdp: Option<Vec<u8>>,
    /// Whether the initial INVITE on this leg has been ACKed.
    pub initial_acked: bool,
    /// Whether a re-INVITE toward this leg is currently in flight
    /// (awaiting a final response). Used by glare detection
    /// (RFC 3261 §14.1): if a new re-INVITE arrives while one is
    /// already pending toward the same leg we respond 491 Request
    /// Pending rather than forward a second concurrent offer/answer.
    pub pending_reinvite: bool,
    /// On a B-leg: the first hop its initial INVITE went to, when that was a
    /// proxy, a route set a controller or script named or a pinned `next_hop`,
    /// rather than the peer, and the INVITE was not sent over a captured flow.
    /// Set where the INVITE's destination is chosen (`b2bua_send_b_leg_invite`)
    /// and kept: every 2xx on the leg is ACKed per its own dialog from it
    /// (`proxy_first_target`). `None` on every other leg, the A-leg included.
    pub proxy_first_hop: Option<(std::net::SocketAddr, crate::transport::Transport)>,
    /// On a B-leg: the answer that settled which dialog the leg adopted has been
    /// seen, so the remote target is decided once and a later copy or a fork's
    /// other dialog never moves the leg's cached address.
    pub remote_target_settled: bool,
    /// Highest RSeq we've already PRACKed for each early dialog on this leg
    /// (RFC 3262 auto-PRACK), keyed by the early dialog's remote To-tag.
    /// Reliable 1xx responses retransmit until PRACKed — without this guard we
    /// would emit a fresh PRACK for every retransmit, racking up CSeq numbers
    /// and confusing the peer. Keyed per To-tag (not a single value) because a
    /// downstream fork produces several early dialogs on this one INVITE
    /// branch, each with an INDEPENDENT RSeq space (RFC 3262 §3) that commonly
    /// restarts at 1 — a single monotonic slot would swallow the second
    /// dialog's low RSeqs.
    pub prack_acked_rseq: HashMap<String, u32>,
    /// Last-sent outbound INVITE for this leg (B-leg only).
    /// Persisted at the end of [`b2bua_send_b_leg_invite`] so that the
    /// 401/407 auto-retry path can rebuild the retry from the fully
    /// hygiene-processed B-leg INVITE rather than the raw A-leg INVITE
    /// (which would leak A-leg headers, identity, and Record-Routes).
    pub b_leg_invite: Option<Arc<Mutex<SipMessage>>>,
    /// Inbound A-leg CANCEL arrived before this B-leg's INVITE was
    /// actually sent (b_leg_invite stash hadn't landed yet — race
    /// between the script's call.dial() actioning the outbound INVITE
    /// and the upstream CANCEL on the A-leg).  When set, the moment
    /// b_leg_invite gets stashed in b2bua_send_b_leg_invite the deferred
    /// CANCEL is emitted immediately so RFC 3261 §9.1 correlation
    /// (same Via branch + CSeq seq as the INVITE being cancelled) holds.
    pub pending_cancel: bool,
    /// Whether a 401/407 digest challenge on this leg has already driven an
    /// auth retry (B-leg only). The trunk's INVITE server transaction
    /// retransmits the challenge until it is ACKed (RFC 3261 §17.1.1.3); each
    /// retransmit re-enters the response handler on this same branch. Without
    /// this guard every retransmit would emit a fresh authenticated INVITE at
    /// the same CSeq on a new branch, which the trunk sees as a merged request
    /// (RFC 3261 §8.2.2.2) and rejects 482. Set once on the first challenge;
    /// subsequent challenges on this branch are absorbed (re-ACKed only).
    pub auth_challenged: bool,
    /// On a re-INVITE or UPDATE tracking leg: the SDP offer siphon sent the
    /// responder, as it went on the wire. It becomes the session description in
    /// force on the responder's dialog ([`Dialog::last_sent_sdp`]) only when the
    /// responder accepts it with a 2xx, so a refused offer, a hold the far end
    /// turned down, never becomes what a later session refresh offers again.
    pub offered_sdp: Option<Vec<u8>>,
    /// On the tracking leg of an in-dialog request siphon originated: what it
    /// takes to send that request again with credentials when the peer
    /// challenges it (RFC 3261 §22.2). `None` on every other leg.
    pub originated_retry: Option<Box<OriginatedRetry>>,
    /// On a B-leg: the SDP of the last early media response from it that siphon
    /// relayed to the caller, as the caller got it. The session description in
    /// force on the caller's dialog when this leg answers with a 2xx that carries
    /// none.
    pub early_answer_sent: Option<Vec<u8>>,
    /// On a B-leg: the SDP of an early media response from it that a script kept
    /// from the caller (`reply.relay(body=False)`, `reply.withhold()`), as the
    /// caller would have got it. The answer the caller's 2xx has to carry, when
    /// no later response from this leg showed the caller one.
    pub early_answer_withheld: Option<Vec<u8>>,
    /// On a B-leg: the callee's session description after an UPDATE of its own
    /// that siphon answered on this leg's early dialog without the caller
    /// (`answer_callee_early_update`), as the caller is to get it. The answer
    /// the caller's 2xx carries from then on, whatever a provisional showed.
    pub early_answer_revised: Option<Vec<u8>>,
    /// The callee's To tag on the response either of the two came in: the early
    /// dialog whose answer it is, which a fork beyond the callee can make one of
    /// several on this leg (RFC 3261 §12.1.2). `None` when the response carried
    /// no tag.
    pub early_answer_dialog: Option<String>,
    /// On a B-leg before its final response: siphon has PRACKed the reliable
    /// provisional that carried the callee's session description on this leg's
    /// early dialog, which completes the INVITE's offer/answer exchange there
    /// (RFC 3262 §5). From then on a new offer may cross that dialog in an
    /// UPDATE, either way (RFC 3311 §5.1).
    pub early_exchange_complete: bool,
    /// On a re-INVITE or UPDATE tracking leg: the session interval the request's
    /// `Session-Expires` asked for, which a 2xx without one leaves siphon
    /// refreshing at (RFC 4028 §7.2).
    pub request_session_expires: Option<u32>,
    /// On a tracking leg for a relayed re-INVITE or UPDATE: the originator's
    /// `Session-Expires`, `Min-SE`, `Supported` and `Require`, from which siphon
    /// answers the refresh on the originator's dialog (RFC 4028 §9).
    pub session_refresh_request: Option<crate::sip::headers::SipHeaders>,
    /// On a tracking leg for a relayed UPDATE: the flow the UPDATE arrived on,
    /// which is where its response goes (RFC 3261 §18.2.2), wherever the other
    /// requests of the dialog arrived from.
    pub request_source: Option<TransportInfo>,
    /// On a tracking leg for a relayed re-INVITE or UPDATE: the offer as
    /// `@b2bua.on_reoffer_answered` is shown it with its final response. Set
    /// only while a script has that hook, and taken by the final response.
    pub reoffer: Option<std::sync::Arc<crate::b2bua::reoffer::ReofferFacts>>,
    /// Whether siphon may send this leg's party a re-INVITE or an UPDATE, as a
    /// controller set it (`session_modification` on `dial`, `originate`,
    /// `accept_refer`, `replace_peer`). `None` leaves it to
    /// the gateway group that admits the party
    /// (`gateway.groups[].session_modification`), and allows it without one.
    /// See `dispatcher::b2bua::session_modification_bar`.
    pub session_modification: Option<crate::b2bua::session_modification::SessionModification>,
    /// The credentials this leg answers a digest challenge with, decided when
    /// the leg was placed (`crate::b2bua::leg_auth`). Only this leg's: a
    /// challenge on another leg of the call never gets them.
    pub credentials: Option<std::sync::Arc<crate::b2bua::leg_auth::LegCredentials>>,
    /// The gateway group this leg was routed through, when it is known. A
    /// gateway lookup for this leg considers that group's destinations alone.
    pub gateway_group: Option<std::sync::Arc<str>>,
    /// How many credentialed INVITEs this leg has sent after a challenge,
    /// against `MAX_B2BUA_AUTH_RETRIES`: per leg, so one branch's failures
    /// leave another branch its own.
    pub auth_retries: u32,
}
impl Leg {
    /// Create a new A-leg from an inbound INVITE.
    pub fn new_a_leg(
        call_id: String,
        from_tag: String,
        branch: String,
        transport: TransportInfo,
    ) -> Self {
        Self {
            id: LegId::new(),
            side: LegSide::A,
            dialog: Dialog::from_inbound(call_id, from_tag),
            transport,
            branch,
            stored_vias: Vec::new(),
            stored_cseq: None,
            stored_from: None,
            stored_to: None,
            last_sdp: None,
            initial_acked: false,
            pending_reinvite: false,
            proxy_first_hop: None,
            remote_target_settled: false,
            prack_acked_rseq: HashMap::new(),
            b_leg_invite: None,
            pending_cancel: false,
            auth_challenged: false,
            offered_sdp: None,
            originated_retry: None,
            early_answer_sent: None,
            early_answer_withheld: None,
            early_answer_revised: None,
            early_answer_dialog: None,
            early_exchange_complete: false,
            request_session_expires: None,
            reoffer: None,
            session_refresh_request: None,
            request_source: None,
            session_modification: None,
            credentials: None,
            gateway_group: None,
            auth_retries: 0,
        }
    }

    /// Create the single leg of a call **siphon itself placed** (`originate`).
    ///
    /// Siphon is the UAC on this leg — there is no inbound INVITE and no caller
    /// to bridge to — so it carries an *outbound* dialog ([`Dialog::new_outbound`])
    /// while still occupying the A-leg slot: the A-leg is "the leg the call
    /// starts from", and every teardown / in-dialog path
    /// ([`crate::b2bua::actor::CallActor::request_direction`], the framework BYE
    /// builder, the media safety-net) keys on it. `local_tag` is our From-tag
    /// (RFC 3261 §8.1.1.3) and `branch` the INVITE's own Via branch.
    pub fn new_originating_leg(
        call_id: String,
        local_tag: String,
        target_uri: String,
        branch: String,
        transport: TransportInfo,
    ) -> Self {
        Self {
            side: LegSide::A,
            ..Self::new_b_leg(call_id, local_tag, target_uri, branch, transport)
        }
    }

    /// Create a new B-leg for an outbound INVITE.
    pub fn new_b_leg(
        call_id: String,
        local_tag: String,
        target_uri: String,
        branch: String,
        transport: TransportInfo,
    ) -> Self {
        Self {
            id: LegId::new(),
            side: LegSide::B,
            dialog: Dialog::new_outbound(call_id, local_tag, target_uri),
            transport,
            branch,
            stored_vias: Vec::new(),
            stored_cseq: None,
            stored_from: None,
            stored_to: None,
            last_sdp: None,
            initial_acked: false,
            pending_reinvite: false,
            proxy_first_hop: None,
            remote_target_settled: false,
            prack_acked_rseq: HashMap::new(),
            b_leg_invite: None,
            pending_cancel: false,
            auth_challenged: false,
            offered_sdp: None,
            originated_retry: None,
            early_answer_sent: None,
            early_answer_withheld: None,
            early_answer_revised: None,
            early_answer_dialog: None,
            early_exchange_complete: false,
            request_session_expires: None,
            reoffer: None,
            session_refresh_request: None,
            request_source: None,
            session_modification: None,
            credentials: None,
            gateway_group: None,
            auth_retries: 0,
        }
    }

    /// Record `sdp`, the session description of an early media response from
    /// this B-leg on the callee's early dialog `dialog`, as the caller got it,
    /// or, when a script kept it from the caller (`shown` false), as the caller
    /// would have.
    ///
    /// One the caller was shown replaces whatever was kept from it. One kept
    /// from the caller leaves what the caller was shown on the same early
    /// dialog, which is what its 2xx repeats (RFC 6337 §3.1.1). Another early
    /// dialog starts over, since its answer is its own (RFC 3261 §13.2.1).
    ///
    /// Neither replaces a description an UPDATE on the same early dialog left
    /// ([`record_early_answer_revision`](Self::record_early_answer_revision)):
    /// once the callee has its answer, the session description of a later
    /// provisional is not another one (RFC 3261 §13.2.1).
    pub fn record_early_answer(&mut self, sdp: Vec<u8>, dialog: Option<String>, shown: bool) {
        self.start_over_on_another_early_dialog(dialog);
        if shown {
            self.early_answer_sent = Some(sdp);
            self.early_answer_withheld = None;
        } else {
            self.early_answer_withheld = Some(sdp);
        }
    }

    /// Record `sdp`, this callee's session description as an UPDATE on its
    /// early dialog `dialog` left it and as the caller is to get it, when
    /// siphon answered that UPDATE without the caller. What a provisional on
    /// the same early dialog showed the caller, or a script kept from it,
    /// stays recorded: the caller's 2xx is a revision of what it was shown.
    pub fn record_early_answer_revision(&mut self, sdp: Vec<u8>, dialog: Option<String>) {
        self.start_over_on_another_early_dialog(dialog);
        self.early_answer_revised = Some(sdp);
    }

    /// Forget the session descriptions of another early dialog than `dialog`,
    /// which is the one the next is recorded for.
    fn start_over_on_another_early_dialog(&mut self, dialog: Option<String>) {
        if self.early_answer_dialog != dialog {
            self.early_answer_sent = None;
            self.early_answer_withheld = None;
            self.early_answer_revised = None;
            self.early_answer_dialog = dialog;
        }
    }

    /// The audio formats this leg's party has agreed, by its own payload-type
    /// numbers: its own session description ([`Leg::last_sdp`]) against the one
    /// siphon has in force toward it ([`Dialog::last_sent_sdp`]). Empty until
    /// both exist, so a leg with no agreement yet asks the engine for nothing.
    pub fn agreed_formats(&self) -> Vec<siphon_rtp_proto::AgreedFormat> {
        match (&self.dialog.last_sent_sdp, &self.last_sdp) {
            (Some(sent), Some(received)) => crate::media::sdp::agreed_formats(sent, received),
            _ => Vec::new(),
        }
    }

    /// True for the re-INVITE/UPDATE/REFER/NOTIFY/INFO response-tracking
    /// pseudo-legs the dispatcher inserts as B-legs. Their `target_uri` is a
    /// direction marker (`reinvite:`/`update:`/`refer_out:`, a
    /// [`ForwardedMarker`] target, or any of those `…_done:`) and they
    /// deliberately reuse another leg's Call-ID for response routing, so they
    /// must be excluded from dialog-identity direction matching.
    pub fn is_tracking_leg(&self) -> bool {
        self.dialog.target_uri.as_deref().is_some_and(|target| {
            target.starts_with("reinvite:")
                || target.starts_with("reinvite_done:")
                || target.starts_with("update:")
                || target.starts_with("update_done:")
                || ForwardedMarker::from_tracking_target(target).is_some()
                || ForwardedMarker::is_done_target(target)
                || target.starts_with("refer_out:")
                || target.starts_with("refer_out_done:")
        })
    }
}

/// A non-INVITE in-dialog request siphon relays across a two-leg call, naming
/// the response-tracking pseudo-leg that routes the far leg's answer back.
///
/// An enum rather than the string it was, because four places have to agree on
/// the set: the forward that tags the pseudo-leg, the response arm that
/// recognises the tag, [`Leg::is_tracking_leg`], and the guard that absorbs a
/// completed forward's retransmitted response. As a string, INFO was tagged
/// `info:` by the forward and recognised by none of the other three — its 200
/// fell into the INVITE-answer path, was swallowed as a 2xx retransmission, and
/// drew an ACK, which a non-INVITE transaction never takes (RFC 3261 §17.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardedMarker {
    /// Transparent-transfer REFER (RFC 3515).
    Refer,
    /// Transparent-transfer sipfrag NOTIFY (RFC 3515 §2.4.5).
    Notify,
    /// INFO (RFC 6086).
    Info,
}

impl ForwardedMarker {
    /// Every marker, so a check that must cover the set iterates it rather than
    /// restating it.
    pub const ALL: [ForwardedMarker; 3] = [Self::Refer, Self::Notify, Self::Info];

    /// The marker's name as it appears in a pseudo-leg target.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Refer => "refer",
            Self::Notify => "notify",
            Self::Info => "info",
        }
    }

    /// The pseudo-leg target while the forward is in flight, e.g. `info:a2b`.
    pub fn tracking_target(self, direction: &str) -> String {
        format!("{}:{direction}", self.as_str())
    }

    /// The pseudo-leg target once a final 2xx has been relayed, e.g.
    /// `info_done:a2b`.
    pub fn done_target(self, direction: &str) -> String {
        format!("{}_done:{direction}", self.as_str())
    }

    /// Recognise an in-flight target, returning its marker and direction.
    ///
    /// A `…_done:` target is deliberately not matched: its response was already
    /// relayed, so another one is a retransmission to absorb, not to relay.
    pub fn from_tracking_target(target: &str) -> Option<(Self, &str)> {
        Self::ALL.into_iter().find_map(|marker| {
            target
                .strip_prefix(marker.as_str())?
                .strip_prefix(':')
                .map(|direction| (marker, direction))
        })
    }

    /// Whether `target` is a completed forward of any marker.
    pub fn is_done_target(target: &str) -> bool {
        Self::ALL.into_iter().any(|marker| {
            target
                .strip_prefix(marker.as_str())
                .is_some_and(|rest| rest.starts_with("_done:"))
        })
    }
}

// ---------------------------------------------------------------------------
// Per-leg status (for forking coordination)
// ---------------------------------------------------------------------------

/// Status of a B-leg in a forked call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BLegStatus {
    /// INVITE sent, waiting for response.
    Trying,
    /// Received 180/183 — ringing.
    Ringing,
    /// Received 2xx — this leg answered (winner).
    Answered,
    /// Received a final error response.
    Failed(u16),
    /// CANCEL sent (another leg won, or A-leg cancelled).
    Cancelled,
}

// ---------------------------------------------------------------------------
// LegRegistry — global routing table
// ---------------------------------------------------------------------------

/// Global registry mapping SIP identifiers to internal call IDs.
///
/// The dispatcher uses this to route inbound SIP messages to the correct
/// call actor.
#[derive(Debug)]
pub struct LegRegistry {
    /// SIP Call-ID → the calls a dialog with that Call-ID belongs to (for
    /// matching inbound requests).
    ///
    /// Nearly always one. Two when an INVITE this node dialled is routed back
    /// to it as a new call (RFC 3261 §16.3, a spiral): the Call-ID is then the
    /// callee dialog of the call that dialled it and the caller dialog of the
    /// call that received it, and a request on it belongs to one or the other
    /// by its tags.
    by_call_id: DashMap<String, Vec<CallIdOwner>>,
    /// Via branch → internal call ID (for matching responses).
    by_branch: DashMap<String, BranchEntry>,
    /// Via branch → the siphon-originated REFER that branch belongs to.
    ///
    /// Kept apart from [`Self::by_branch`], which maps a branch to a *leg* whose
    /// responses run the INVITE/B-leg machinery in `handle_b2bua_response`. An
    /// in-dialog REFER siphon originates is a non-INVITE transaction on an
    /// existing leg, so it needs the call for a credentialed retry but none of
    /// that machinery. Registering it in `by_branch` would send its 401 down the
    /// B-leg path, which ACKs (wrong for a non-INVITE, RFC 3261 §17.1.2) and
    /// reasons about legs that do not exist on a single-leg call.
    originated_refers: DashMap<String, OriginatedRefer>,
    /// Via branch → internal call ID for an INVITE **siphon originated**
    /// (`originate`).
    ///
    /// Kept apart from [`Self::by_branch`] for the same reason
    /// [`Self::originated_refers`] is: a response matched there runs
    /// `handle_b2bua_response`, which relays the far end's provisionals/finals
    /// to an A-leg and reasons about B-legs. An originated call *is* the A-leg
    /// and has no B-leg, so relaying its own 180 back at the peer we are calling
    /// is exactly wrong. This index gives the response path a first, explicit
    /// hook (checked before the leg-branch lookup) into the UAC-side handler.
    originated_calls: DashMap<String, BranchEntry>,
}
/// One call that has a dialog with a given SIP Call-ID.
#[derive(Debug, Clone)]
struct CallIdOwner {
    /// The internal id of the call.
    call_id: String,
    /// Whether the Call-ID is that call's caller dialog (its A-leg), which is
    /// the one a script, a control application and the admin API name the call
    /// by.
    caller_dialog: bool,
}
/// What the registry keeps for a Via branch siphon is matching responses on.
#[derive(Debug)]
struct BranchEntry {
    /// The internal id of the call the branch belongs to.
    call_id: String,
    /// Whether a provisional response has arrived on the branch, a
    /// `100 Trying` included.
    ///
    /// RFC 3261 §9.1 allows a CANCEL for an INVITE only once one has, so this
    /// is what a CANCEL waits on. It is kept here, beside the branch, because
    /// the response path has the branch in hand and nothing else: a
    /// `100 Trying` is absorbed before any call is looked up, and recording it
    /// on the leg would cost every provisional a call lookup and its lock.
    provisional: AtomicBool,
}

impl BranchEntry {
    fn new(internal_id: &str) -> Self {
        Self {
            call_id: internal_id.to_string(),
            provisional: AtomicBool::new(false),
        }
    }
}
/// A REFER siphon sent on one of its own legs, awaiting a response.
///
/// Tracked so a 401/407 can be retried with the call's credentials
/// (`call.set_credentials()`); without this the challenge matches no branch at
/// all and the transfer fails silently.
/// An in-dialog request siphon originated, kept on its tracking leg so a 401 or
/// 407 to it can be answered by the same request with credentials: a new
/// transaction in the same dialog at the next CSeq (RFC 3261 §22.2), carrying
/// the same body.
#[derive(Debug, Clone)]
pub struct OriginatedRetry {
    /// Which of the call's legs the request went out on (`true` = A-leg).
    pub on_a_leg: bool,
    /// INVITE or UPDATE.
    pub method: crate::sip::message::Method,
    /// The headers the request carried on top of what the dialog gives it.
    pub extra_headers: Vec<(String, String)>,
    /// The body as it went on the wire when it framed the SDP in another part
    /// (RFC 5621): its `Content-Type` and bytes.
    pub framed: Option<(String, Vec<u8>)>,
    /// Credentialed retries already sent for this request, capped so a peer
    /// that challenges unconditionally cannot drive an unbounded loop.
    pub auth_retries: u32,
}

#[derive(Debug, Clone)]
pub struct OriginatedRefer {
    /// Internal call id the REFER was sent on.
    pub call_id: String,
    /// Which leg it went out on (`true` = A-leg, the connected caller).
    pub on_a_leg: bool,
    /// Request-URI the REFER was addressed to — the digest `uri` parameter of
    /// any credentialed retry must match it (RFC 7616 §3.4.6).
    pub target_uri: String,
    /// The `Refer-To` this REFER carried, so a retry reproduces it exactly.
    pub refer_to: crate::sip::headers::refer::ReferTo,
    /// Credentialed retries already sent for this REFER, capped so a peer that
    /// challenges unconditionally cannot drive an unbounded loop.
    pub auth_retries: u32,
}
impl LegRegistry {
    pub fn new() -> Self {
        Self {
            by_call_id: DashMap::new(),
            by_branch: DashMap::new(),
            originated_refers: DashMap::new(),
            originated_calls: DashMap::new(),
        }
    }

    /// Record a siphon-originated INVITE branch so its responses reach the
    /// UAC-side handler instead of the B-leg relay machinery.
    pub fn register_originated_call(&self, branch: &str, internal_id: &str) {
        self.originated_calls
            .insert(branch.to_string(), BranchEntry::new(internal_id));
    }

    /// The internal call id of the originate this branch belongs to, if any.
    pub fn lookup_originated_call(&self, branch: &str) -> Option<String> {
        self.originated_calls
            .get(branch)
            .map(|entry| entry.call_id.clone())
    }

    /// Record that a provisional response arrived on `branch`, for an INVITE
    /// siphon sent on a leg or placed itself. A branch that is neither misses.
    ///
    /// Runs for every provisional on the response path: two map reads and one
    /// atomic store at most, and no allocation.
    pub fn note_provisional(&self, branch: &str) {
        if let Some(entry) = self.by_branch.get(branch) {
            entry.provisional.store(true, Ordering::SeqCst);
        } else if let Some(entry) = self.originated_calls.get(branch) {
            entry.provisional.store(true, Ordering::SeqCst);
        }
    }

    /// Whether a provisional response has arrived on `branch`. `false` for a
    /// branch that is not registered: nothing was ever recorded for it.
    pub fn provisional_received(&self, branch: &str) -> bool {
        let seen = |entry: &BranchEntry| entry.provisional.load(Ordering::SeqCst);
        self.by_branch
            .get(branch)
            .map(|entry| seen(&entry))
            .or_else(|| self.originated_calls.get(branch).map(|entry| seen(&entry)))
            .unwrap_or(false)
    }

    /// Drop the originate branch index entry of a call that is gone.
    pub fn clear_originated_calls(&self, internal_id: &str) {
        self.originated_calls
            .retain(|_, entry| entry.call_id != internal_id);
    }

    /// Number of tracked originate branches (leak-test accessor).
    #[cfg(test)]
    pub fn originated_call_count(&self) -> usize {
        self.originated_calls.len()
    }

    /// Record a siphon-originated REFER so its response can be matched.
    pub fn register_originated_refer(&self, branch: &str, refer: OriginatedRefer) {
        self.originated_refers.insert(branch.to_string(), refer);
    }

    /// Look up (without removing) the originated REFER a branch belongs to.
    pub fn lookup_originated_refer(&self, branch: &str) -> Option<OriginatedRefer> {
        self.originated_refers
            .get(branch)
            .map(|entry| entry.clone())
    }

    /// Remove and return the originated REFER a branch belongs to — the final
    /// response for a non-INVITE transaction ends it, so the entry goes with it.
    pub fn take_originated_refer(&self, branch: &str) -> Option<OriginatedRefer> {
        self.originated_refers
            .remove(branch)
            .map(|(_, refer)| refer)
    }

    /// Drop every originated REFER belonging to a call.
    pub fn clear_originated_refers(&self, internal_id: &str) {
        self.originated_refers
            .retain(|_, refer| refer.call_id.as_str() != internal_id);
    }

    /// Register a SIP Call-ID → internal call ID mapping, for the dialog on
    /// `side` of that call.
    ///
    /// Adds to whatever the Call-ID already maps to: another call that has a
    /// dialog with the same Call-ID keeps its own entry. Registering a call a
    /// second time changes nothing, except that a Call-ID first seen on a
    /// callee dialog becomes the caller dialog's once that registers it.
    pub fn register_call_id(&self, sip_call_id: &str, internal_id: &str, side: LegSide) {
        let caller_dialog = side == LegSide::A;
        let mut owners = self.by_call_id.entry(sip_call_id.to_string()).or_default();
        match owners.iter_mut().find(|owner| owner.call_id == internal_id) {
            Some(owner) => owner.caller_dialog |= caller_dialog,
            None => owners.push(CallIdOwner {
                call_id: internal_id.to_string(),
                caller_dialog,
            }),
        }
    }

    /// Register a Via branch → internal call ID mapping.
    pub fn register_branch(&self, branch: &str, internal_id: &str) {
        self.by_branch
            .insert(branch.to_string(), BranchEntry::new(internal_id));
    }

    /// Look up internal call ID by SIP Call-ID.
    ///
    /// When two calls have a dialog with this Call-ID, the one whose caller
    /// dialog it is: that is the call the Call-ID names everywhere outside a
    /// SIP message. A request or response is matched with its tags instead,
    /// see [`Self::lookup_call_ids`].
    pub fn lookup_call_id(&self, sip_call_id: &str) -> Option<String> {
        let owners = self.by_call_id.get(sip_call_id)?;
        owners
            .iter()
            .find(|owner| owner.caller_dialog)
            .or_else(|| owners.first())
            .map(|owner| owner.call_id.clone())
    }

    /// Every call that has a dialog with this SIP Call-ID, the one whose caller
    /// dialog it is first.
    pub fn lookup_call_ids(&self, sip_call_id: &str) -> Vec<String> {
        let Some(owners) = self.by_call_id.get(sip_call_id) else {
            return Vec::new();
        };
        let mut ids: Vec<String> = Vec::with_capacity(owners.len());
        for caller_dialog in [true, false] {
            ids.extend(
                owners
                    .iter()
                    .filter(|owner| owner.caller_dialog == caller_dialog)
                    .map(|owner| owner.call_id.clone()),
            );
        }
        ids
    }

    /// Look up internal call ID by Via branch.
    pub fn lookup_branch(&self, branch: &str) -> Option<String> {
        self.by_branch
            .get(branch)
            .map(|entry| entry.call_id.clone())
    }

    /// Remove one call's mapping for a SIP Call-ID. Another call that has a
    /// dialog with the same Call-ID keeps its own.
    pub fn remove_call_id(&self, sip_call_id: &str, internal_id: &str) {
        if let Some(mut owners) = self.by_call_id.get_mut(sip_call_id) {
            owners.retain(|owner| owner.call_id != internal_id);
        }
        self.by_call_id
            .remove_if(sip_call_id, |_, owners| owners.is_empty());
    }

    /// Remove a branch mapping.
    pub fn remove_branch(&self, branch: &str) {
        self.by_branch.remove(branch);
    }

    /// Remove the mapping of `branch` only when it is `internal_id`'s. A leg
    /// that may be a caller's (a transfer's referrer) has a branch another
    /// call's B-leg may own, when its INVITE was that B-leg's come back to
    /// this node; that call keeps its mapping.
    pub fn remove_branch_of(&self, branch: &str, internal_id: &str) {
        self.by_branch
            .remove_if(branch, |_, entry| entry.call_id == internal_id);
    }

    /// Remove all mappings for a call (Call-IDs + branches).
    pub fn remove_all_for_call(&self, internal_id: &str) {
        // Remove all Call-ID mappings for this call
        self.by_call_id.retain(|_, owners| {
            owners.retain(|owner| owner.call_id != internal_id);
            !owners.is_empty()
        });
        // Remove all branch mappings for this call
        self.by_branch
            .retain(|_, entry| entry.call_id != internal_id);
        // ...including any REFER siphon originated on it and is still awaiting a
        // response. A call that is gone cannot be transferred, and leaving the
        // entry would leak one per abandoned transfer.
        self.originated_refers
            .retain(|_, refer| refer.call_id.as_str() != internal_id);
        // ...and the originate branch, for the same reason: one entry per placed
        // call would otherwise never drain.
        self.originated_calls
            .retain(|_, entry| entry.call_id != internal_id);
    }

    /// Number of registered calls (unique internal IDs in Call-ID map).
    pub fn call_count(&self) -> usize {
        let mut ids: Vec<String> = self
            .by_call_id
            .iter()
            .flat_map(|entry| {
                entry
                    .value()
                    .iter()
                    .map(|owner| owner.call_id.clone())
                    .collect::<Vec<_>>()
            })
            .collect();
        ids.sort();
        ids.dedup();
        ids.len()
    }
}
impl Default for LegRegistry {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// CallState
