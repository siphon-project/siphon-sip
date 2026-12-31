//! Bridging two answered legs this process already owns.
//!
//! A *bridge* joins two confirmed dialogs — a parked inbound call and a call
//! siphon placed (`originate`), two originated calls, whatever the controller
//! owns — so the two parties hear each other. It is the primitive behind a
//! callback-and-connect, an attended hand-off, and a controller-driven
//! transfer.
//!
//! ## Why both legs get re-offered, and in that order
//!
//! siphon is a B2BUA: each leg is its own offer/answer context (RFC 3264 §8),
//! and siphon is the offerer on both. Neither party ever offers to the other —
//! the parties never share a dialog. So a bridge is two RFC 3261 §14 re-INVITEs
//! run back to back:
//!
//! 1. the **peer** leg is re-INVITEd with the anchor leg's current media
//!    description, and
//! 2. the **anchor** leg is re-INVITEd with the answer that came back.
//!
//! The peer goes first because that is the order in which a failure costs the
//! least: a peer that answers `488`/`491` leaves the anchor leg untouched and
//! the two calls exactly as they were. Doing it the other way round would
//! re-point a leg at media the second party then refused.
//!
//! The *anchor* is the leg the verb is addressed to (`bridge` target). An
//! anchor that is already relaying keeps its media session — its ports, its
//! recording fork, anything still riding on it. An anchor siphon answered
//! itself has only a single-party session, so the pair is negotiated on an
//! engine call of its own and that session is deleted once the bridge forms,
//! with whatever rode on it: a recording there ends, reported `bridged`. The
//! peer's own media session is deleted then too; the peer joins the pair as
//! the second party.
//!
//! ## Re-negotiation, not replacement
//!
//! An anchor that is **already relaying between two parties** is renegotiated
//! with `reoffer` ([`MediaStep::Reoffer`]) on the call-id it already holds,
//! never a repeat `offer`. On the native backend a repeat offer on a live
//! call-id is a *replacement*: it frees the ports and drops everything attached
//! to them, and hands the peer an address it was never told about.
//! [`crate::rtpengine::MediaBackend::reoffer`] is the verb that keeps them. That
//! is the re-bridge path — a pair that was bridged, unbridged, and joined again.
//!
//! An anchor the engine answered **itself** is a different shape and cannot be
//! renegotiated into a relay: `answer_local` leaves the session with one party
//! and the engine as the far side, and the engine refuses an `answer` on it
//! ("no far leg to answer") rather than pointing the new party at the caller's
//! own endpoint. Every leg a controller owns starts that way — an answer-first
//! handover and an `originate(media=true)` both answer locally — so the bridge
//! `offer`s the pair onto a **fresh** engine call-id ([`MediaStep::Offer`]).
//! That is not the replacement bug above: nothing live is being offered over.
//!
//! ## Nothing is taken away until the peer has said yes
//!
//! The fresh session is built *beside* the two single-party sessions, not in
//! place of them. Both stay on the engine, and the anchor's store entry keeps
//! pointing at its own, until the bridge forms: only then are the two old
//! sessions deleted and the anchor's entry moved to the fresh call-id (the
//! store key stays the leg's SIP Call-ID, so every media verb still resolves).
//! A peer that answers the bridge offer `488` therefore leaves the caller
//! exactly as it was — its media, its prompts, its ringback all still work —
//! and the fresh session, which only ever had one party, is deleted.
//!
//! ## Which profile shapes which leg
//!
//! The engine's `offer` produces the SDP the **peer** is offered, and its
//! `answer` the SDP the **anchor** is re-INVITEd with, so the two halves of a
//! media profile land on different parties. A bridge given a *pair* profile
//! uses its `offer` half for the peer and its `answer` half for the anchor —
//! the way one profile describes both parties of an ordinary dial. With none,
//! each party is shaped by the profile it was anchored with: the peer's for
//! the offer (an SRTP phone rung with an SRTP profile is offered SRTP), the
//! anchor's for the answer (a caller answered with plain RTP is re-INVITEd with
//! plain RTP). See [`bridge_offer_profile`].
//!
//! A bridge changes what is stored under both legs: the peer's own session is
//! retired, and the anchor's becomes the pair's, under the profile the pair
//! was shaped with. What each call was first anchored with is therefore kept
//! for the call the first time that happens
//! ([`crate::rtpengine::session::OwnMedia`]) and never rewritten. A leg
//! bridged again after an `unbridge`, to the same leg or another, as anchor or
//! as peer, is read from there: a party that needs SRTP is offered SRTP by
//! whichever anchor it is bridged to next and is pinned by its own policy, and
//! a pair profile named for one bridge says nothing about the next.
//!
//! Where a parted peer sits on the engine is read off the pair's session,
//! which its first anchor still holds ([`LegMedia::of_bridged_peer`]); bridged
//! to a different anchor it is on no session of that anchor's
//! ([`LegMedia::of_retired_peer`]). A leg that never had a session of its own
//! has no record, and the anchor's profile describes it.
//!
//! ## Which profile pins which party's media ingress
//!
//! That is a different question, with the opposite answer. The `offer` that
//! yields the peer's SDP *carries the anchor's*, and the `answer` that yields
//! the anchor's carries the peer's. A profile's `received_from` policy pins a
//! party's media ingress to its signalling source, which is where its media
//! comes from when the address in its SDP is not (a party behind NAT), and
//! the hint on a command is about the party whose SDP it carries. So the hint
//! follows that party's own profile, while everything else on the command
//! follows the other's: the anchor is pinned when the anchor's profile asks,
//! the peer when the peer's does. Reading the hint off the shaping profile
//! pins a party by somebody else's policy, which both leaves a party behind
//! NAT gated on an address it never sends from and gates one that never asked
//! to be. A pair profile describes both parties, so its halves decide both.
//! See [`bridge_anchor_ingress`] and [`bridge_peer_ingress`].
//!
//! ## Attachments come off first, and the teardown is confirmed
//!
//! An announcement still playing on a leg *replaces that leg's outgoing audio*,
//! and a WebSocket bridge makes the engine the far side of it. Either one still
//! live when the bridge forms is one-way audio. So every attachment is torn
//! down before the media is re-pointed, each step awaited and its reply
//! checked — [`bridge_media_plan`] fixes the order, and a step the backend
//! refuses fails the bridge rather than forming half of one.
//!
//! Each teardown runs only where there is something to tear down: the detach
//! where a tee is attached, the stop where siphon started a playback. Firing
//! them blind is not free — the engine answers a stop on an idle leg by
//! *rejecting* it, into the same counter that means "siphon sent something the
//! engine refused".

use std::fmt;
use std::net::IpAddr;

use crate::rtpengine::session::{MediaSession, ProfileHalf, SideFlags};

/// Which side of a bridge a leg is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeRole {
    /// The leg the `bridge` was addressed to. Keeps its media session — its
    /// ports and everything attached to them survive the bridge.
    Anchor,
    /// The leg named by `with`. It joins the anchor's media session as the
    /// second party, and its own session is deleted once the bridge forms.
    Peer,
}

impl BridgeRole {
    /// The wire/log token.
    pub fn as_str(&self) -> &'static str {
        match self {
            BridgeRole::Anchor => "anchor",
            BridgeRole::Peer => "peer",
        }
    }
}

/// How far a bridge has got. A bridge is two re-INVITEs, so it is not complete
/// until both have been answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeStage {
    /// The peer leg has been re-INVITEd with the anchor's media; waiting for
    /// its answer.
    OfferingPeer,
    /// The peer answered; the anchor leg has been re-INVITEd with that answer,
    /// waiting for its 2xx.
    OfferingAnchor,
    /// Both legs renegotiated — the media meets.
    Bridged,
    /// Being parted: the hold offer is out and its answer is outstanding. The
    /// half is kept until then so `ChannelUnbridged` can mean "this leg is
    /// parted **and** held" — which is what lets a controller bridge it again
    /// straight away instead of racing the hold's own re-INVITE into an
    /// RFC 3261 §14.1 glare refusal.
    Releasing,
}

impl BridgeStage {
    /// The wire/log token.
    pub fn as_str(&self) -> &'static str {
        match self {
            BridgeStage::OfferingPeer => "offering_peer",
            BridgeStage::OfferingAnchor => "offering_anchor",
            BridgeStage::Bridged => "bridged",
            BridgeStage::Releasing => "releasing",
        }
    }

    /// Whether the bridge is still forming (a re-INVITE is outstanding).
    pub fn is_pending(&self) -> bool {
        !matches!(self, BridgeStage::Bridged)
    }
}

/// What happens to the surviving leg when its bridge partner hangs up.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PeerHangupPolicy {
    /// Tear the survivor down too (the default): a bridged pair behaves like
    /// one call, so when one party leaves the other has nobody to talk to.
    #[default]
    Hangup,
    /// Keep the survivor up and held (RFC 3264 §8.4), still owned and still
    /// addressable, so the controller can bridge it to somebody else. The
    /// supervisor / attended-hand-off case.
    Hold,
}

impl PeerHangupPolicy {
    /// Parse the control-plane / script argument. `None` for an unrecognised
    /// value — guessing at a teardown policy is how calls get stranded.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "hangup" => Some(PeerHangupPolicy::Hangup),
            "hold" => Some(PeerHangupPolicy::Hold),
            _ => None,
        }
    }

    /// The wire token.
    pub fn as_str(&self) -> &'static str {
        match self {
            PeerHangupPolicy::Hangup => "hangup",
            PeerHangupPolicy::Hold => "hold",
        }
    }
}

/// One half of a bridge, stored on each of the two call actors so either side's
/// teardown finds the other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeContext {
    /// The internal `CallActor` id of the leg on the other side.
    pub peer_call_id: String,
    /// The peer leg's SIP Call-ID — the control-plane / CDR join key, kept here
    /// so a teardown can name the peer without a second store lookup.
    pub peer_sip_call_id: String,
    /// Which side this leg is.
    pub role: BridgeRole,
    /// How far the bridge has got.
    pub stage: BridgeStage,
    /// What happens to this leg when the peer hangs up.
    pub on_peer_hangup: PeerHangupPolicy,
    /// The media-engine call-id the bridged pair lives on (the anchor leg's),
    /// when the bridge is anchored. `None` for a raw SDP crossing.
    pub media_call_id: Option<String>,
    /// The anchor's engine tag on [`BridgeContext::media_call_id`], kept here
    /// because the session on a fresh call-id is in no store entry until the
    /// bridge forms, and a failure or a hangup before then has to delete it.
    pub media_from_tag: Option<String>,
    /// The profile whose `answer` half shapes the SDP the anchor is re-INVITEd
    /// with, and which the pair's session carries once formed: the bridge's
    /// pair profile when it was given one, the anchor's own otherwise.
    pub media_profile: Option<String>,
    /// The profile whose `offer` half shaped what the peer was offered
    /// ([`bridge_offer_profile`]). With [`BridgeContext::media_profile`] it is
    /// what the pair's session records per side once formed, so a re-offer
    /// relayed to either party later is shaped the way that party was bridged.
    pub media_peer_profile: Option<String>,
    /// Whose `received_from` policy pins the anchor's media ingress
    /// ([`bridge_anchor_ingress`]). Kept with the peer's so the pair's session
    /// records both once formed, for a re-offer relayed to either party later.
    pub media_anchor_ingress: Option<SideFlags>,
    /// Whose `received_from` policy pins the peer's media ingress when its
    /// answer is given to the engine ([`bridge_peer_ingress`]). Not
    /// [`BridgeContext::media_profile`], which shapes that answer for the
    /// anchor: the SDP in it is the peer's.
    pub media_peer_ingress: Option<SideFlags>,
    /// Whether [`BridgeContext::media_call_id`] is a fresh session the anchor's
    /// store entry does not point at yet. It is adopted — the two single-party
    /// sessions deleted, the anchor's entry moved to it — when the bridge
    /// forms, and deleted when the bridge fails or a leg hangs up first.
    pub media_pending_adoption: bool,
    /// The SDP siphon last **offered this leg**, kept because an unbridge has to
    /// re-offer the same media held (RFC 3264 §8.4) and the leg's own
    /// description is the far party's, not siphon's — offering it back would
    /// point the endpoint's RTP at itself.
    pub last_local_offer: Vec<u8>,
    /// Why the pair is being parted, carried from the `unbridge` (or the
    /// peer-hangup policy) to the `ChannelUnbridged` the hold's answer emits.
    /// `None` until the half enters [`BridgeStage::Releasing`].
    pub release_reason: Option<String>,
    /// The two engine calls of a bridge formed by **joining** a browser's leg
    /// into the other leg's call in place ([`JoinedMedia`]): no re-INVITE was
    /// sent and none is sent to part them. `None` for a bridge formed by
    /// re-INVITEs.
    pub joined: Option<JoinedMedia>,
}

/// A bridge formed by joining a browser's DTLS-SRTP leg into the other leg's
/// engine call in place (siphon-rtp `join_leg`).
///
/// A bridge that re-INVITEs a browser from another engine call leaves it on
/// its old DTLS association and silent (RFC 8842: the engine presents the same
/// certificate on every call, and the browser has no `tls-id` to tell a new
/// association by). On an engine that lists `join_leg` the browser's leg (the
/// **lender**) is joined into the other leg's call (the **host**) instead:
/// each leg keeps its own dialog, its own engine call and its own SDP, nothing
/// is signalled to either, and the engine relays between the two, transcoding
/// where the codecs differ. A re-INVITE on either leg while joined is answered
/// by that leg's own engine call (`reoffer`), never relayed to the other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinedMedia {
    /// The host leg's SIP Call-ID.
    pub host_sip_call_id: String,
    /// The host's engine call.
    pub host_media_call_id: String,
    /// The host leg's tag on that call: the leg that stays when the host
    /// relayed two parties (the other is released by the join).
    pub host_from_tag: String,
    /// The lender (browser) leg's SIP Call-ID.
    pub lender_sip_call_id: String,
    /// The lender's engine call, which the engine answered or offered itself.
    pub lender_media_call_id: String,
    /// The lender leg's tag on that call.
    pub lender_from_tag: String,
}

impl JoinedMedia {
    /// The engine call and tag of the leg whose SIP Call-ID is
    /// `sip_call_id`, when it is one of the two.
    pub fn engine_leg_of(&self, sip_call_id: &str) -> Option<(&str, &str)> {
        if sip_call_id == self.host_sip_call_id {
            Some((&self.host_media_call_id, &self.host_from_tag))
        } else if sip_call_id == self.lender_sip_call_id {
            Some((&self.lender_media_call_id, &self.lender_from_tag))
        } else {
            None
        }
    }
}

/// Why a bridge (or unbridge) was refused. Each variant maps to its own
/// control-plane error code — a caller must be able to tell "no such leg" from
/// "that leg has not answered" from "you named the same leg twice" from "this
/// backend cannot do it".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeError {
    /// No such leg (unknown channel, or the call is already gone).
    UnknownLeg {
        /// Which side the caller named.
        which: &'static str,
        /// The identifier that resolved to nothing.
        id: String,
    },
    /// The same leg was named on both sides.
    SameLeg(String),
    /// The leg exists but has not answered. A bridge renegotiates two
    /// *confirmed* dialogs (RFC 3261 §14 defines the re-INVITE only inside
    /// one), so an unanswered leg is refused rather than waited on — the
    /// controller gets `answered` as an event and can bridge then.
    NotAnswered {
        /// The leg that is in the wrong state.
        id: String,
        /// Its current state.
        state: String,
    },
    /// The leg is already part of a bridge.
    AlreadyBridged {
        /// The leg that is already bridged.
        id: String,
    },
    /// The leg is not bridged (an `unbridge` of a leg that never was).
    NotBridged {
        /// The leg named.
        id: String,
    },
    /// A re-INVITE is already outstanding on that leg, so a second offer/answer
    /// exchange would leave the media state undefined (RFC 3261 §14.1). The
    /// caller retries; siphon does not guess when.
    Glare {
        /// The leg with the outstanding transaction.
        id: String,
    },
    /// The leg carries no media description to cross, so there is nothing to
    /// bridge it with.
    NoMediaDescription {
        /// The leg with no SDP.
        id: String,
    },
    /// The leg bars re-INVITE and UPDATE, and a bridge re-anchors a leg only
    /// by re-INVITEing it.
    SessionModificationBarred {
        /// The barred leg.
        id: String,
    },
    /// The configured media backend refused one of the bridge's media steps.
    Unsupported(String),
    /// The dispatcher is not running, or the media backend failed.
    Unavailable(String),
}

impl BridgeError {
    /// The stable machine-readable token for this refusal.
    ///
    /// One token per cause, shared by both rails: the control adapter renders it
    /// as the reply's `error.code`, and the in-process primitive prefixes its
    /// `ValueError` with it — so "you named the same leg twice" never reads the
    /// same as "that leg has not answered" on either.
    pub fn code(&self) -> &'static str {
        match self {
            BridgeError::UnknownLeg { .. } => "not_found",
            BridgeError::SameLeg(_) => "bad_request",
            BridgeError::NotAnswered { .. }
            | BridgeError::AlreadyBridged { .. }
            | BridgeError::NotBridged { .. }
            | BridgeError::Glare { .. }
            | BridgeError::NoMediaDescription { .. } => "invalid_state",
            BridgeError::SessionModificationBarred { .. } => {
                crate::b2bua::session_modification::SESSION_MODIFICATION_BARRED
            }
            BridgeError::Unsupported(_) => "unsupported_verb",
            BridgeError::Unavailable(_) => "unavailable",
        }
    }
}

impl fmt::Display for BridgeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BridgeError::UnknownLeg { which, id } => {
                write!(formatter, "no such {which} leg '{id}' — it is unknown or already gone")
            }
            BridgeError::SameLeg(id) => write!(
                formatter,
                "cannot bridge leg '{id}' to itself — name two different legs"
            ),
            BridgeError::NotAnswered { id, state } => write!(
                formatter,
                "leg '{id}' is {state}, not answered — a bridge renegotiates two confirmed \
                 dialogs, so wait for its answered event and bridge then"
            ),
            BridgeError::AlreadyBridged { id } => {
                write!(formatter, "leg '{id}' is already bridged — unbridge it first")
            }
            BridgeError::NotBridged { id } => {
                write!(formatter, "leg '{id}' is not bridged")
            }
            BridgeError::SessionModificationBarred { id } => write!(
                formatter,
                "{}: leg '{id}' bars re-INVITE and UPDATE, so it cannot be bridged",
                crate::b2bua::session_modification::SESSION_MODIFICATION_BARRED
            ),
            BridgeError::Glare { id } => write!(
                formatter,
                "leg '{id}' already has a re-INVITE outstanding (RFC 3261 §14.1) — retry once it settles"
            ),
            BridgeError::NoMediaDescription { id } => write!(
                formatter,
                "leg '{id}' carries no media description to bridge"
            ),
            BridgeError::Unsupported(detail) => write!(formatter, "{detail}"),
            BridgeError::Unavailable(detail) => write!(formatter, "{detail}"),
        }
    }
}

/// The reason a bridge is refused when it would move a leg whose DTLS
/// association ends on the media engine onto another engine call.
pub(crate) const WEBRTC_PEER_REANCHOR_UNSUPPORTED: &str = "webrtc_peer_reanchor_unsupported";

/// The reason a bridge is refused when the media engine refused to join the
/// browser's leg into the other leg's call (`join_leg`); the engine's own
/// `join-leg-<reason>` token says why.
pub(crate) const JOIN_LEG_REFUSED: &str = "join_leg_refused";

/// Why a bridge was refused, as the crate sees it: every published
/// [`BridgeError`], plus refusals that have no variant of their own there.
///
/// Kept crate-private so a refusal can be added in a patch release:
/// `BridgeError` is published and exhaustive, so a new variant would break
/// every caller that matches it. The control plane reads the extra refusals
/// directly; the published entry points flatten them with
/// [`BridgeRefusal::into_bridge_error`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BridgeRefusal {
    /// A published refusal.
    Bridge(BridgeError),
    /// Leg `id` terminates DTLS on the media engine (a browser's WebRTC leg)
    /// and the bridge would offer it from another engine call. The engine
    /// presents the same certificate on every call, so the browser keeps its
    /// old association (it has no RFC 8842 `tls-id` to tell a new one by),
    /// the new call is never keyed and the bridge would form silent.
    WebrtcPeerReanchor {
        /// The SIP Call-ID of the leg that would move.
        id: String,
    },
    /// The engine refused to join leg `id` (a browser's) into the other leg's
    /// call. It answers a refusal before anything changes, so both legs are
    /// left as they were.
    JoinLegRefused {
        /// The SIP Call-ID of the browser leg that was to be joined.
        id: String,
        /// The engine's `join-leg-<reason>` token, when its refusal carried
        /// one: `join-leg-busy` is worth a retry, `join-leg-dtls-both` (both
        /// legs browsers) is not on this engine.
        token: Option<String>,
        /// The engine's refusal, whole.
        detail: String,
    },
}

impl From<BridgeError> for BridgeRefusal {
    fn from(error: BridgeError) -> Self {
        BridgeRefusal::Bridge(error)
    }
}

impl BridgeRefusal {
    /// The refusal as a published [`BridgeError`]: itself, or
    /// [`BridgeError::Unsupported`] naming the reason for one that has no
    /// variant there (the media engine cannot express the bridge).
    pub(crate) fn into_bridge_error(self) -> BridgeError {
        match self {
            BridgeRefusal::Bridge(error) => error,
            refusal @ (BridgeRefusal::WebrtcPeerReanchor { .. }
            | BridgeRefusal::JoinLegRefused { .. }) => {
                BridgeError::Unsupported(refusal.to_string())
            }
        }
    }
}

impl fmt::Display for BridgeRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BridgeRefusal::Bridge(error) => error.fmt(formatter),
            BridgeRefusal::WebrtcPeerReanchor { id } => write!(
                formatter,
                "{WEBRTC_PEER_REANCHOR_UNSUPPORTED}: leg '{id}' terminates DTLS on the media \
                 engine and the bridge would move it onto another engine call, which leaves it \
                 without a DTLS association and the bridge silent"
            ),
            BridgeRefusal::JoinLegRefused { id, detail, .. } => write!(
                formatter,
                "{JOIN_LEG_REFUSED}: the media engine refused to join leg '{id}' into the other \
                 leg's call, and both legs are left as they were: {detail}"
            ),
        }
    }
}

/// The media-engine facts about one leg that the bridge needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegMedia {
    /// The engine call-id this leg's media lives on.
    pub media_call_id: String,
    /// The endpoint's tag — the engine keys the leg's monologue on the offerer's
    /// tag, which for every anchor siphon creates is the far party's.
    pub from_tag: String,
    /// The media profile the session was established with.
    pub profile: String,
    /// The profile half this leg's own `received_from` policy is read from:
    /// the one its SDP reached the engine under. A session the engine answered
    /// itself was anchored with its profile's `answer` half; the offerer of a
    /// relay with the `offer` half; the anchor of a formed bridge with what
    /// that bridge recorded for it.
    pub ingress: SideFlags,
    /// Whether the session already relays between **two** parties. A session the
    /// engine answered itself (`answer_local`) has one, and cannot be
    /// renegotiated into a relay — see the module docs.
    pub relaying: bool,
    /// Whether a WebSocket **tee** is attached to this session. The detach only
    /// runs when there is one: a backend that cannot hold a tee, or a session
    /// that never had one, has nothing to confirm.
    pub has_tee: bool,
    /// The stream ids of the **named** tees on this session, beside the
    /// default one [`LegMedia::has_tee`] tracks. Each needs its own detach:
    /// a detach without a stream id only reaches the default tee.
    pub tee_streams: Vec<String>,
    /// Whether a WebSocket **takeover bridge** was attached to this session
    /// mid-call and is therefore detachable.
    ///
    /// Tracked apart from [`LegMedia::has_tee`] because the two need different
    /// verbs and the wrong one *succeeds*: `detach_ws_tee` on a leg holding a
    /// takeover answers ok (it is idempotent), so a conflated flag would let
    /// the plan renegotiate a media path the WebSocket server still owns.
    ///
    /// A bridge negotiated through the profile's `ws_uri` is not counted here:
    /// it cannot be detached, and it does not need to be — such a session is
    /// not `relaying`, so the plan already deletes it and offers the leg onto a
    /// fresh call-id, which ends the bridge with it.
    pub has_ws_bridge: bool,
    /// Whether a **split bridge** is on this session: both parties streamed
    /// to one WebSocket and isolated from each other.
    ///
    /// Tracked apart from [`LegMedia::has_ws_bridge`] because the verbs differ
    /// and the wrong one does not undo the other. It stays set for a split
    /// that ended for any reason but `detached` and `call_deleted`: the engine
    /// leaves that call isolated and silent until a detach, so the plan still
    /// has to send one. Without the step, an in-place re-offer of a relaying
    /// anchor ends the split as `renegotiated` and the new pairing is left
    /// isolated.
    pub has_ws_split: bool,
    /// Whether siphon started a playback on this leg and has not stopped it.
    /// The stop only runs when it did: on an idle leg the engine answers
    /// "this call has no active media playback", and it counts that answer as a
    /// rejected command in the counter operators alert on.
    pub has_playback: bool,
}

impl LegMedia {
    /// The media of the **peer** a formed bridge left on `pair`, the session
    /// stored under its anchor: what a second bridge of the same two legs
    /// reads for a peer that has no session of its own any more.
    ///
    /// The peer's own session is retired when a bridge forms. Where its party
    /// sits on the engine is read off the pair's session. What it was
    /// anchored with is `own`, the record kept for the peer's own call
    /// ([`crate::rtpengine::session::OwnMedia`]), which a pair profile named
    /// for the first bridge does not change. A peer with no such record never
    /// had a session of its own, and what the pair's session recorded for its
    /// side is all there is. Without either a bridge of the same pair after an
    /// `unbridge` offers the peer the anchor's transport and pins it by the
    /// anchor's policy.
    ///
    /// `None` for a session no bridge recorded sides on, or with no second
    /// party. Whether the leg in hand *is* that party is the caller's to
    /// establish: a session's sides describe the party it relays to, not
    /// whoever is bridged to its anchor next.
    pub fn of_bridged_peer(
        pair: &MediaSession,
        own: Option<crate::rtpengine::session::OwnMedia>,
        has_playback: bool,
    ) -> Option<Self> {
        let sides = pair.bridge_sides.as_ref()?;
        let tag = pair.to_tag.clone()?;
        // What the peer's own call was anchored with, when it had a session of
        // its own to say so. A peer that never had one was shaped and pinned
        // by its anchor, and the pair's session is the only record of how.
        let (profile, ingress) = match own {
            Some(own) => (own.profile, own.ingress),
            None => (sides.peer.profile.clone(), sides.peer_ingress.clone()),
        };
        Some(LegMedia {
            media_call_id: pair.rtpengine_id().to_string(),
            from_tag: tag,
            profile,
            ingress,
            relaying: true,
            // A tee or a takeover bridge is recorded on a leg's own session,
            // and this party has none.
            has_tee: false,
            tee_streams: Vec::new(),
            has_ws_bridge: false,
            has_ws_split: false,
            has_playback,
        })
    }

    /// The media of a leg whose own session an earlier bridge retired, as a
    /// bridge to an anchor that does **not** relay to it reads it: what that
    /// earlier bridge shaped and pinned the party with, kept for the leg's own
    /// call ([`crate::rtpengine::session::OwnMedia`]).
    ///
    /// The leg has nothing on the engine the new anchor's session knows of,
    /// so there is no engine call or tag to name and nothing attached to take
    /// off: only the profile and the policy are read.
    pub fn of_retired_peer(own: crate::rtpengine::session::OwnMedia) -> Self {
        LegMedia {
            media_call_id: String::new(),
            from_tag: String::new(),
            profile: own.profile,
            ingress: own.ingress,
            relaying: false,
            has_tee: false,
            tee_streams: Vec::new(),
            has_ws_bridge: false,
            has_ws_split: false,
            has_playback: false,
        }
    }
}

/// One step of the media work a bridge performs, in the order
/// [`bridge_media_plan`] emits them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MediaStep {
    /// Stop whatever announcement is playing on this leg. A prompt *replaces*
    /// the leg's outgoing audio, so one still running when the bridge forms is
    /// audible to the other party instead of the caller.
    StopPlayback {
        /// Engine call-id.
        media_call_id: String,
        /// The leg's engine tag.
        from_tag: String,
    },
    /// Detach this leg's WebSocket tee. Ordered after the playback stop so the
    /// tee is not torn down mid-prompt.
    DetachTee {
        /// Engine call-id.
        media_call_id: String,
        /// The leg's engine tag.
        from_tag: String,
        /// The tee's stream id; `None` is the call's default tee.
        stream_id: Option<String>,
    },
    /// Detach this leg's WebSocket **takeover bridge**, handing its media path
    /// back to the relay. Ordered after the tee detach: the tee is a copy of
    /// the audio and comes off first, then the path itself is returned, and
    /// only then is the leg renegotiated into the new bridge.
    ///
    /// Without this the leg would be re-INVITEd while the WebSocket server is
    /// still its far side — the bridge would form on paper and neither party
    /// would hear the other.
    DetachBridge {
        /// Engine call-id.
        media_call_id: String,
        /// The leg's engine tag.
        from_tag: String,
    },
    /// Detach this leg's **split bridge**, putting the direct path back
    /// between the parties without a re-INVITE. Ordered after the takeover
    /// detach and before the leg is renegotiated into the new bridge: a re-offer
    /// while the split holds the call ends it `renegotiated` and leaves the new
    /// pairing isolated and silent. Idempotent on the engine.
    DetachSplit {
        /// Engine call-id.
        media_call_id: String,
        /// The leg's engine tag.
        from_tag: String,
    },
    /// Delete a media session the pair no longer needs: the two single-party
    /// sessions once the bridge has formed on a fresh call-id, or the fresh one
    /// when the bridge failed before it could be adopted.
    DeleteSession {
        /// Engine call-id.
        media_call_id: String,
        /// The leg's engine tag.
        from_tag: String,
    },
    /// Put the pair onto a **fresh** engine call-id, yielding the SDP to offer
    /// the peer. Used when the anchor's own session is one the engine answered
    /// itself (`answer_local`) and so cannot become a relay. The anchor's own
    /// session is left where it is until the bridge forms, and the call-id is
    /// one nothing else uses, so this never offers over a live call.
    Offer {
        /// The fresh engine call-id the bridged pair will live on.
        media_call_id: String,
        /// The anchor leg's engine tag.
        from_tag: String,
        /// The media profile whose offer flags to use ([`bridge_offer_profile`]).
        profile: String,
        /// The anchor endpoint's current media description.
        sdp: Vec<u8>,
        /// The anchor's signalling source, pinned as the media ingress when
        /// `ingress` asks for it: the SDP in this offer is the anchor's.
        received_from: Option<IpAddr>,
        /// Whose `received_from` policy decides that ([`bridge_anchor_ingress`]).
        /// Not `profile`, which shapes what the peer is offered.
        ingress: SideFlags,
        /// The anchor's SIP Call-ID: the SDP in this offer is the anchor's, so
        /// the engine files the offerer leg's captures under the anchor's dialog
        /// rather than the pair's engine call-id.
        sip_call_id: String,
        /// What the party the resulting SDP goes to (the peer) has already
        /// agreed, by its own numbers; empty when it has agreed nothing.
        receiver_formats: Vec<siphon_rtp_proto::AgreedFormat>,
    },
    /// Renegotiate the anchor leg's **live, relaying** session on the ports it
    /// already holds, yielding the SDP to offer the peer. Never a repeat
    /// `offer`: that is a replacement on the native backend and would free the
    /// ports and drop everything attached to them.
    Reoffer {
        /// Engine call-id.
        media_call_id: String,
        /// The anchor leg's engine tag.
        from_tag: String,
        /// The media profile whose offer flags to use ([`bridge_offer_profile`]).
        profile: String,
        /// The anchor endpoint's current media description.
        sdp: Vec<u8>,
        /// The anchor's signalling source, as for [`MediaStep::Offer`].
        received_from: Option<IpAddr>,
        /// Whose policy pins it, as for [`MediaStep::Offer`].
        ingress: SideFlags,
        /// The anchor's SIP Call-ID, as for [`MediaStep::Offer`].
        sip_call_id: String,
        /// The peer's agreed formats, as for [`MediaStep::Offer`].
        receiver_formats: Vec<siphon_rtp_proto::AgreedFormat>,
    },
}

/// The profile whose `offer` half shapes what the peer is offered.
///
/// A pair profile, when the bridge was given one, describes both parties: its
/// `offer` half is the peer's. Without one it is the profile the **peer** was
/// anchored with, because that profile was chosen for that party — an SRTP
/// phone rung with an SRTP profile has to be offered SRTP, whatever the caller
/// it is joined to was answered with. A peer with no session of its own has no
/// such choice to honour, so the anchor's profile shapes both sides.
pub fn bridge_offer_profile<'a>(
    pair_profile: Option<&'a str>,
    anchor: &'a LegMedia,
    peer: Option<&'a LegMedia>,
) -> &'a str {
    pair_profile
        .or_else(|| peer.map(|peer| peer.profile.as_str()))
        .unwrap_or(anchor.profile.as_str())
}

/// The profile whose `answer` half shapes what the anchor is re-INVITEd with:
/// the pair profile when there is one, the anchor's own otherwise — the party
/// being answered was anchored with it.
pub fn bridge_answer_profile<'a>(pair_profile: Option<&'a str>, anchor: &'a LegMedia) -> &'a str {
    pair_profile.unwrap_or(anchor.profile.as_str())
}

/// Whose `received_from` policy pins the **anchor's** media ingress to its
/// signalling source, on the `offer` / `reoffer` that carries the anchor's SDP.
///
/// A pair profile describes both parties the way a dial's profile does: its
/// `offer` half is the one an offerer's SDP is sent under. Without one it is
/// the anchor's own ([`LegMedia::ingress`]), never the profile that shapes the
/// command, which is the peer's ([`bridge_offer_profile`]): the peer's policy
/// is about the peer's media, and applying it here would pin an anchor that
/// did not ask to be, or leave one that did open to the address in its SDP.
pub fn bridge_anchor_ingress(pair_profile: Option<&str>, anchor: &LegMedia) -> SideFlags {
    match pair_profile {
        Some(profile) => SideFlags {
            profile: profile.to_string(),
            half: ProfileHalf::Offer,
        },
        None => anchor.ingress.clone(),
    }
}

/// Whose `received_from` policy pins the **peer's** media ingress to its
/// signalling source, on the `answer` that carries the peer's SDP.
///
/// The mirror of [`bridge_anchor_ingress`]: the pair profile's `answer` half
/// when there is one, the peer's own policy otherwise, never the anchor's
/// profile that shapes the answer ([`bridge_answer_profile`]). A peer with no
/// session of its own has no policy of its own to read, so the anchor's
/// `answer` half decides, as it shapes.
pub fn bridge_peer_ingress(
    pair_profile: Option<&str>,
    anchor: &LegMedia,
    peer: Option<&LegMedia>,
) -> SideFlags {
    match (pair_profile, peer) {
        (Some(profile), _) => SideFlags {
            profile: profile.to_string(),
            half: ProfileHalf::Answer,
        },
        (None, Some(peer)) => peer.ingress.clone(),
        (None, None) => SideFlags {
            profile: anchor.profile.clone(),
            half: ProfileHalf::Answer,
        },
    }
}

/// What the anchor side of a bridge brings to the engine's offer.
#[derive(Debug, Clone, Copy)]
pub struct AnchorOffer<'a> {
    /// The anchor endpoint's current media description — what the engine is
    /// told the offerer looks like now.
    pub sdp: &'a [u8],
    /// The pair profile the bridge was given, if any ([`bridge_offer_profile`]).
    pub pair_profile: Option<&'a str>,
    /// The anchor's signalling source address.
    pub source: Option<IpAddr>,
    /// The anchor's SIP Call-ID, the dialog the offered SDP belongs to.
    pub sip_call_id: &'a str,
    /// What the peer, the party the engine's SDP goes to, has already agreed in
    /// its own dialog (RFC 3264 §8.3.2); empty when it has agreed nothing.
    pub receiver_formats: &'a [siphon_rtp_proto::AgreedFormat],
}

/// The ordered media work a bridge performs before it puts anything on the SIP
/// wire.
///
/// Order is the whole point: every attachment on **both** legs comes off first
/// (an announcement or a WebSocket bridge still live when the media is
/// re-pointed is one-way audio), and only then is the pair's media negotiated.
/// No session is deleted here: the peer has not accepted anything yet, and a
/// bridge it refuses must leave both legs' media where it was (see the module
/// docs). The sessions the pair no longer needs go once it forms.
///
/// The last step is the one that yields the SDP to offer the peer, and which
/// verb it is depends on what the anchor's session already is:
///
/// * **already relaying** → [`MediaStep::Reoffer`] on the call-id it holds, so
///   the ports and everything on them survive;
/// * **answered by the engine itself** → the pair is [`MediaStep::Offer`]ed
///   onto `fresh_call_id`, beside the anchor's own session.
///
/// An unanchored anchor yields no negotiation: the bridge crosses the
/// endpoints' own descriptions instead.
pub fn bridge_media_plan(
    anchor: Option<&LegMedia>,
    peer: Option<&LegMedia>,
    anchor_offer: AnchorOffer<'_>,
    fresh_call_id: &str,
) -> Vec<MediaStep> {
    let mut steps = Vec::new();
    for leg in [anchor, peer].into_iter().flatten() {
        if leg.has_playback {
            steps.push(MediaStep::StopPlayback {
                media_call_id: leg.media_call_id.clone(),
                from_tag: leg.from_tag.clone(),
            });
        }
        // The default tee, then each named one: a detach without a stream id
        // only reaches the default tee.
        let default_tee = leg.has_tee.then_some(None);
        let named_tees = leg
            .tee_streams
            .iter()
            .map(|stream_id| Some(stream_id.clone()));
        for stream_id in default_tee.into_iter().chain(named_tees) {
            steps.push(MediaStep::DetachTee {
                media_call_id: leg.media_call_id.clone(),
                from_tag: leg.from_tag.clone(),
                stream_id,
            });
        }
        if leg.has_ws_bridge {
            steps.push(MediaStep::DetachBridge {
                media_call_id: leg.media_call_id.clone(),
                from_tag: leg.from_tag.clone(),
            });
        }
        if leg.has_ws_split {
            steps.push(MediaStep::DetachSplit {
                media_call_id: leg.media_call_id.clone(),
                from_tag: leg.from_tag.clone(),
            });
        }
    }
    if let Some(anchor) = anchor {
        let profile = bridge_offer_profile(anchor_offer.pair_profile, anchor, peer).to_string();
        let sdp = anchor_offer.sdp.to_vec();
        let received_from = anchor_offer.source;
        let ingress = bridge_anchor_ingress(anchor_offer.pair_profile, anchor);
        let sip_call_id = anchor_offer.sip_call_id.to_string();
        let receiver_formats = anchor_offer.receiver_formats.to_vec();
        steps.push(if anchor.relaying {
            MediaStep::Reoffer {
                media_call_id: anchor.media_call_id.clone(),
                from_tag: anchor.from_tag.clone(),
                profile,
                sdp,
                received_from,
                ingress,
                sip_call_id,
                receiver_formats,
            }
        } else {
            MediaStep::Offer {
                media_call_id: fresh_call_id.to_string(),
                from_tag: anchor.from_tag.clone(),
                profile,
                sdp,
                received_from,
                ingress,
                sip_call_id,
                receiver_formats,
            }
        });
    }
    steps
}

/// Whether a media step's failure stops the bridge, and with which typed
/// refusal.
///
/// The two teardown steps tolerate both "the engine has no such call" and "this
/// backend has no such thing": there is then nothing attached to come off, which
/// is the state the bridge wanted. The two steps that *form* the bridge tolerate
/// neither — a refused `reoffer` or a session that could not be deleted is a
/// bridge that would carry audio one way or not at all, and it is surfaced as
/// the typed `unsupported` / `unavailable` refusal rather than formed anyway.
///
/// `None` means "carry on".
pub fn classify_media_failure(
    step: &MediaStep,
    call_not_found: bool,
    unsupported: bool,
    detail: &str,
) -> Option<BridgeError> {
    let teardown = matches!(
        step,
        MediaStep::StopPlayback { .. }
            | MediaStep::DetachTee { .. }
            | MediaStep::DetachSplit { .. }
    );
    if teardown && (call_not_found || unsupported) {
        return None;
    }
    // "Nothing is playing" is the guarantee the stop was asking for, not a
    // failure — the engine says it plainly rather than answering ok, and the
    // bridge must read it as met (the same way `is_call_not_found` reads the
    // engine's own not-found wording).
    if matches!(step, MediaStep::StopPlayback { .. }) && is_nothing_playing(detail) {
        return None;
    }
    if unsupported {
        return Some(BridgeError::Unsupported(detail.to_string()));
    }
    if call_not_found && matches!(step, MediaStep::DeleteSession { .. }) {
        // The session the bridge wanted gone is already gone.
        return None;
    }
    Some(BridgeError::Unavailable(detail.to_string()))
}

/// Whether an engine's refusal of a playback stop means "there was nothing
/// playing".
///
/// The native engine answers a stop on a call with no playback with
/// `"call has no active media playback"` (and a targeted one with
/// `"no playback <id> is running on this call"`) rather than a hollow ok. For a
/// bridge that is the wanted state, so it is read as met — the same string-level
/// reading [`crate::rtpengine::error::RtpEngineError::is_call_not_found`] does
/// of the engines' not-found wording.
pub fn is_nothing_playing(detail: &str) -> bool {
    let lower = detail.to_ascii_lowercase();
    lower.contains("no active media playback") || lower.contains("no playback")
}

/// A media direction attribute (RFC 3264 §6.1 / RFC 4566 §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaDirection {
    /// Both ways — what a formed bridge offers.
    SendRecv,
    /// Offerer sends only: the RFC 6337 §3.1 way to put a stream on hold
    /// (preferred over `c=0.0.0.0`, which RFC 6337 §5.1 warns against).
    SendOnly,
}

impl MediaDirection {
    /// The attribute token.
    pub fn as_str(&self) -> &'static str {
        match self {
            MediaDirection::SendRecv => "sendrecv",
            MediaDirection::SendOnly => "sendonly",
        }
    }
}

/// Every direction attribute RFC 3264 §6.1 defines. Removed wholesale before
/// the wanted one is set, so a stream never carries two.
const DIRECTION_ATTRS: [&str; 4] = ["sendrecv", "sendonly", "recvonly", "inactive"];

/// Restate an SDP body's direction as siphon's own.
///
/// siphon is the offerer on each leg's dialog, so the direction attribute it
/// sends states *siphon's* intent for that stream, not the far party's
/// (RFC 3264 §6.1 — the attribute is a property of the offer, and the answerer
/// mirrors it). Crossing another leg's description verbatim would replay that
/// party's direction: a leg that was held `sendonly` answers `recvonly`, and
/// replaying *that* to the other side tells it not to send at all — the exact
/// one-way audio a re-bridge must not produce.
///
/// The attribute is removed at session level and re-set on every media section,
/// so the media-level value (which overrides the session-level one per
/// RFC 4566 §6) is unambiguous. A body that does not parse as SDP is returned
/// untouched rather than mangled.
pub fn set_media_direction(body: &[u8], direction: MediaDirection) -> Vec<u8> {
    let Ok(text) = std::str::from_utf8(body) else {
        return body.to_vec();
    };
    let mut sdp = crate::media::sdp::SdpBody::parse(text);
    if sdp.media_sections.is_empty() {
        return body.to_vec();
    }
    for attribute in DIRECTION_ATTRS {
        sdp.session_remove_attr(attribute);
    }
    for media in &mut sdp.media_sections {
        for attribute in DIRECTION_ATTRS {
            media.remove_attr(attribute);
        }
        media.set_attr(direction.as_str(), "");
    }
    sdp.to_string().into_bytes()
}

/// Whether every stream `body` describes runs both ways.
///
/// `sendrecv` is the default (RFC 3264 §6.1), so a stream says so by naming no
/// direction, and a media-level attribute overrides the session-level one
/// (RFC 4566 §6). A body that is not SDP describes no stream and offers
/// nothing.
pub fn offers_both_ways(body: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(body) else {
        return false;
    };
    let sdp = crate::media::sdp::SdpBody::parse(text);
    if sdp.media_sections.is_empty() {
        return false;
    }
    let session_direction = DIRECTION_ATTRS
        .into_iter()
        .find(|attribute| sdp.session_has_attr(attribute));
    sdp.media_sections.iter().all(|media| {
        DIRECTION_ATTRS
            .into_iter()
            .find(|attribute| media.has_attr(attribute))
            .or(session_direction)
            .is_none_or(|direction| direction == "sendrecv")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE_STREAM: &str = concat!(
        "v=0\r\n",
        "o=- 1 1 IN IP4 192.0.2.10\r\n",
        "s=-\r\n",
        "c=IN IP4 192.0.2.10\r\n",
        "t=0 0\r\n",
    );

    #[test]
    fn a_stream_naming_no_direction_or_sendrecv_is_offered_both_ways() {
        let unnamed = format!("{ONE_STREAM}m=audio 40000 RTP/AVP 0\r\n");
        assert!(offers_both_ways(unnamed.as_bytes()));
        let named = format!("{ONE_STREAM}m=audio 40000 RTP/AVP 0\r\na=sendrecv\r\n");
        assert!(offers_both_ways(named.as_bytes()));
    }

    #[test]
    fn a_held_stream_is_not_offered_both_ways() {
        for direction in ["sendonly", "recvonly", "inactive"] {
            let media = format!("{ONE_STREAM}m=audio 40000 RTP/AVP 0\r\na={direction}\r\n");
            assert!(
                !offers_both_ways(media.as_bytes()),
                "media-level {direction}"
            );
            let session = format!("{ONE_STREAM}a={direction}\r\nm=audio 40000 RTP/AVP 0\r\n");
            assert!(
                !offers_both_ways(session.as_bytes()),
                "session-level {direction}"
            );
        }
    }

    #[test]
    fn the_media_level_direction_overrides_the_session_level_one() {
        let resumed =
            format!("{ONE_STREAM}a=inactive\r\nm=audio 40000 RTP/AVP 0\r\na=sendrecv\r\n");
        assert!(offers_both_ways(resumed.as_bytes()));
        let one_held = format!(
            "{ONE_STREAM}m=audio 40000 RTP/AVP 0\r\nm=video 40002 RTP/AVP 96\r\na=sendonly\r\n"
        );
        assert!(!offers_both_ways(one_held.as_bytes()));
    }

    #[test]
    fn a_body_that_is_not_sdp_offers_nothing() {
        assert!(!offers_both_ways(b"not sdp at all"));
        assert!(!offers_both_ways(&[0xff, 0xfe]));
        assert!(!offers_both_ways(b""));
    }

    /// The `answer` half of `profile`: what a leg the engine answered itself
    /// was anchored under.
    fn own_ingress(profile: &str) -> SideFlags {
        SideFlags {
            profile: profile.to_string(),
            half: ProfileHalf::Answer,
        }
    }

    /// A single-party session the engine answered itself with no tee — what
    /// every leg a controller owns starts as.
    fn local_leg(call_id: &str, tag: &str) -> LegMedia {
        LegMedia {
            media_call_id: call_id.to_string(),
            from_tag: tag.to_string(),
            profile: "rtp_passthrough".to_string(),
            ingress: own_ingress("rtp_passthrough"),
            relaying: false,
            has_tee: false,
            tee_streams: Vec::new(),
            has_ws_bridge: false,
            has_ws_split: false,
            has_playback: false,
        }
    }

    /// A session already relaying between two parties — what a leg looks like
    /// after a bridge, i.e. on a re-bridge.
    fn relaying_leg(call_id: &str, tag: &str) -> LegMedia {
        LegMedia {
            relaying: true,
            ..local_leg(call_id, tag)
        }
    }

    /// A relaying session with a mid-call WebSocket takeover bridge attached —
    /// a leg whose far side is a media server rather than the other party.
    fn bridged_leg(call_id: &str, tag: &str) -> LegMedia {
        LegMedia {
            relaying: true,
            has_ws_bridge: true,
            has_ws_split: false,
            ..local_leg(call_id, tag)
        }
    }

    fn kinds(steps: &[MediaStep]) -> Vec<&'static str> {
        steps
            .iter()
            .map(|step| match step {
                MediaStep::StopPlayback { .. } => "stop",
                MediaStep::DetachTee { .. } => "detach",
                MediaStep::DetachBridge { .. } => "detach_bridge",
                MediaStep::DetachSplit { .. } => "detach_split",
                MediaStep::DeleteSession { .. } => "delete",
                MediaStep::Offer { .. } => "offer",
                MediaStep::Reoffer { .. } => "reoffer",
            })
            .collect()
    }

    // -----------------------------------------------------------------------
    // Media plan — the ordering is the contract
    // -----------------------------------------------------------------------

    /// What an anchor with this description, no pair profile and no known
    /// source offers.
    fn offer_of(sdp: &[u8]) -> AnchorOffer<'_> {
        AnchorOffer {
            sdp,
            pair_profile: None,
            source: None,
            sip_call_id: "anchor-dialog@192.0.2.10",
            receiver_formats: &[],
        }
    }

    /// The peer's agreed formats ride on the negotiating step, whichever verb
    /// the anchor's session calls for, and an anchor offered with none carries
    /// none (the control that makes the carried list the plan's doing).
    #[test]
    fn plan_carries_the_peers_agreed_formats_on_the_negotiating_step() {
        let agreed = vec![siphon_rtp_proto::AgreedFormat {
            payload_type: 96,
            encoding: "telephone-event".to_string(),
            clock_rate: 8000,
            channels: 1,
        }];
        let carried = |steps: &[MediaStep]| match steps.last() {
            Some(MediaStep::Offer {
                receiver_formats, ..
            })
            | Some(MediaStep::Reoffer {
                receiver_formats, ..
            }) => receiver_formats.clone(),
            other => panic!("no negotiating step last: {other:?}"),
        };
        for anchor in [relaying_leg("cid-a", "tag-a"), local_leg("cid-a", "tag-a")] {
            let offer = |receiver_formats| AnchorOffer {
                receiver_formats,
                ..offer_of(b"v=0\r\n")
            };
            let with = bridge_media_plan(Some(&anchor), None, offer(&agreed), "cid-fresh");
            let without = bridge_media_plan(Some(&anchor), None, offer(&[]), "cid-fresh");
            assert_eq!(carried(&with), agreed);
            assert!(carried(&without).is_empty());
        }
    }

    /// Whether a step deletes a session.
    fn deletes(steps: &[MediaStep]) -> bool {
        steps
            .iter()
            .any(|step| matches!(step, MediaStep::DeleteSession { .. }))
    }

    #[test]
    fn plan_tears_every_attachment_down_before_it_re_points_the_media() {
        let anchor = LegMedia {
            has_tee: true,
            has_playback: true,
            ..relaying_leg("cid-a", "tag-a")
        };
        let peer = LegMedia {
            has_tee: true,
            has_playback: true,
            ..local_leg("cid-b", "tag-b")
        };
        let steps = bridge_media_plan(
            Some(&anchor),
            Some(&peer),
            offer_of(b"v=0\r\n"),
            "cid-fresh",
        );

        // Both legs' attachments first, then the anchor's renegotiation.
        // Anything else is one-way audio.
        assert_eq!(
            kinds(&steps),
            vec!["stop", "detach", "stop", "detach", "reoffer"]
        );
    }

    /// A split holds the call isolated, and a re-offer while it does ends it
    /// `renegotiated` with the new pairing still silent: it comes off first,
    /// after the takeover and before the renegotiation.
    #[test]
    fn plan_detaches_a_split_before_it_re_points_the_media() {
        let anchor = LegMedia {
            has_tee: true,
            has_ws_split: true,
            ..relaying_leg("cid-a", "tag-a")
        };
        let peer = LegMedia {
            has_ws_bridge: true,
            has_ws_split: true,
            ..local_leg("cid-b", "tag-b")
        };
        let steps = bridge_media_plan(
            Some(&anchor),
            Some(&peer),
            offer_of(b"v=0\r\n"),
            "cid-fresh",
        );
        assert_eq!(
            kinds(&steps),
            vec![
                "detach",
                "detach_split",
                "detach_bridge",
                "detach_split",
                "reoffer"
            ]
        );
        assert!(matches!(
            &steps[1],
            MediaStep::DetachSplit { media_call_id, from_tag }
                if media_call_id == "cid-a" && from_tag == "tag-a"
        ));
    }

    /// A split that is already gone or an engine that never had one leaves
    /// nothing to take off, as for a tee; any other refusal stops the bridge.
    #[test]
    fn a_split_detach_failing_on_a_missing_call_or_backend_is_tolerated() {
        let step = MediaStep::DetachSplit {
            media_call_id: "c".to_string(),
            from_tag: "t".to_string(),
        };
        assert!(classify_media_failure(&step, true, false, "unknown call").is_none());
        assert!(classify_media_failure(&step, false, true, "unsupported").is_none());
        assert!(matches!(
            classify_media_failure(&step, false, false, "boom"),
            Some(BridgeError::Unavailable(_))
        ));
    }

    #[test]
    fn plan_only_tears_down_what_is_actually_attached() {
        // A detach on a session with no tee, or a stop on a leg with nothing
        // playing, draws a refusal from the engine that says nothing — and the
        // engine counts it as a command it rejected. Only run the step when
        // there is something to confirm.
        let anchor = relaying_leg("cid-a", "tag-a");
        let peer = local_leg("cid-b", "tag-b");
        let steps = bridge_media_plan(
            Some(&anchor),
            Some(&peer),
            offer_of(b"v=0\r\n"),
            "cid-fresh",
        );
        assert_eq!(kinds(&steps), vec!["reoffer"]);

        // …and it still runs where there is: a playback on the anchor only.
        let playing = LegMedia {
            has_playback: true,
            ..relaying_leg("cid-a", "tag-a")
        };
        let steps = bridge_media_plan(
            Some(&playing),
            Some(&peer),
            offer_of(b"v=0\r\n"),
            "cid-fresh",
        );
        assert_eq!(kinds(&steps), vec!["stop", "reoffer"]);
    }

    #[test]
    fn plan_renegotiates_a_relaying_anchor_and_never_replaces_it() {
        // The bug this guards: a plain repeat `offer` on a live call-id frees
        // its ports and drops the WebSocket bridge / tee / SIPREC subscription
        // riding on them. A relaying anchor gets `reoffer`, never `offer`, and
        // its own session is never deleted.
        let anchor = relaying_leg("cid-a", "tag-a");
        let steps = bridge_media_plan(
            Some(&anchor),
            None,
            offer_of(b"v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\n"),
            "cid-fresh",
        );
        assert_eq!(kinds(&steps), vec!["reoffer"]);
        match &steps[0] {
            MediaStep::Reoffer {
                media_call_id,
                from_tag,
                profile,
                sdp,
                received_from,
                sip_call_id,
                ..
            } => {
                assert_eq!(media_call_id, "cid-a");
                assert_eq!(from_tag, "tag-a");
                assert_eq!(profile, "rtp_passthrough");
                assert_eq!(sdp, b"v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\n");
                assert_eq!(*received_from, None);
                assert_eq!(sip_call_id, "anchor-dialog@192.0.2.10");
            }
            other => panic!("expected Reoffer, got {other:?}"),
        }
    }

    #[test]
    fn plan_offers_a_locally_answered_anchor_on_a_fresh_call_beside_its_own() {
        // The engine refuses an `answer` on a call it answered itself — there is
        // no far leg to answer — so a single-party anchor cannot become a relay
        // in place. The pair is offered onto a fresh id, and the anchor's own
        // session is left alone: the peer has accepted nothing yet.
        let anchor = local_leg("cid-a", "tag-a");
        let steps = bridge_media_plan(Some(&anchor), None, offer_of(b"v=0\r\n"), "cid-fresh");
        assert_eq!(kinds(&steps), vec!["offer"]);
        match &steps[0] {
            MediaStep::Offer {
                media_call_id,
                from_tag,
                sip_call_id,
                ..
            } => {
                assert_eq!(media_call_id, "cid-fresh");
                assert_eq!(
                    sip_call_id, "anchor-dialog@192.0.2.10",
                    "the pair's own call-id, the anchor's dialog"
                );
                assert_ne!(
                    media_call_id, "cid-a",
                    "the offer must not reuse the live id"
                );
                assert_eq!(from_tag, "tag-a");
            }
            other => panic!("expected an offer, got {other:?}"),
        }
    }

    #[test]
    fn plan_never_deletes_a_session_before_the_peer_has_accepted() {
        // A peer that refuses the bridge must find both legs' media where it
        // was: the caller's prompts, ringback and recording all still work.
        for anchor in [local_leg("cid-a", "tag-a"), relaying_leg("cid-a", "tag-a")] {
            let peer = LegMedia {
                has_playback: true,
                ..local_leg("cid-b", "tag-b")
            };
            let steps = bridge_media_plan(
                Some(&anchor),
                Some(&peer),
                offer_of(b"v=0\r\n"),
                "cid-fresh",
            );
            assert!(!deletes(&steps), "{:?}", kinds(&steps));
            // Positive control: the plan still negotiates and still clears
            // what is attached.
            assert!(kinds(&steps).contains(&"stop"));
            assert!(kinds(&steps)
                .iter()
                .any(|kind| *kind == "offer" || *kind == "reoffer"));
        }
    }

    #[test]
    fn plan_for_two_unanchored_legs_is_empty() {
        assert!(bridge_media_plan(None, None, offer_of(b"v=0\r\n"), "cid-fresh").is_empty());
    }

    #[test]
    fn plan_with_only_a_peer_anchor_clears_it_and_negotiates_nothing() {
        let peer = LegMedia {
            has_tee: true,
            has_playback: true,
            ..local_leg("cid-b", "tag-b")
        };
        let steps = bridge_media_plan(None, Some(&peer), offer_of(b"v=0\r\n"), "cid-fresh");
        assert_eq!(kinds(&steps), vec!["stop", "detach"]);
    }

    /// The profile named on a step, for either negotiation.
    fn offered_profile(steps: &[MediaStep]) -> Option<&str> {
        steps.iter().find_map(|step| match step {
            MediaStep::Offer { profile, .. } | MediaStep::Reoffer { profile, .. } => {
                Some(profile.as_str())
            }
            _ => None,
        })
    }

    #[test]
    fn the_peer_is_offered_media_shaped_by_its_own_profile() {
        // The bug: a plain-RTP caller bridged to an SRTP phone offered the
        // phone RTP/AVP, because the offer was built from the caller's
        // profile. The phone was anchored with its own; that is the one that
        // describes it.
        let anchor = local_leg("cid-a", "tag-a");
        let peer = LegMedia {
            profile: "srtp_phone".to_string(),
            ..local_leg("cid-b", "tag-b")
        };
        for anchor in [anchor.clone(), relaying_leg("cid-a", "tag-a")] {
            let steps = bridge_media_plan(
                Some(&anchor),
                Some(&peer),
                offer_of(b"v=0\r\n"),
                "cid-fresh",
            );
            assert_eq!(offered_profile(&steps), Some("srtp_phone"));
        }
        // A pair profile overrides both.
        let steps = bridge_media_plan(
            Some(&anchor),
            Some(&peer),
            AnchorOffer {
                pair_profile: Some("rtp_to_srtp"),
                ..offer_of(b"v=0\r\n")
            },
            "cid-fresh",
        );
        assert_eq!(offered_profile(&steps), Some("rtp_to_srtp"));
        // Positive control: a peer with no session of its own leaves the
        // anchor's profile in charge.
        let steps = bridge_media_plan(Some(&anchor), None, offer_of(b"v=0\r\n"), "cid-fresh");
        assert_eq!(offered_profile(&steps), Some("rtp_passthrough"));
    }

    #[test]
    fn the_anchor_is_answered_with_its_own_profile_unless_a_pair_names_one() {
        let anchor = local_leg("cid-a", "tag-a");
        assert_eq!(bridge_answer_profile(None, &anchor), "rtp_passthrough");
        assert_eq!(
            bridge_answer_profile(Some("rtp_to_srtp"), &anchor),
            "rtp_to_srtp"
        );
    }

    #[test]
    fn the_offer_carries_the_anchors_signalling_source() {
        // The SDP in the bridge's offer is the anchor's, so the anchor is the
        // party whose media ingress `received_from` pins.
        let source: IpAddr = "192.0.2.10".parse().expect("an address");
        for anchor in [local_leg("cid-a", "tag-a"), relaying_leg("cid-a", "tag-a")] {
            let steps = bridge_media_plan(
                Some(&anchor),
                None,
                AnchorOffer {
                    source: Some(source),
                    ..offer_of(b"v=0\r\n")
                },
                "cid-fresh",
            );
            let carried = steps.iter().find_map(|step| match step {
                MediaStep::Offer { received_from, .. }
                | MediaStep::Reoffer { received_from, .. } => Some(*received_from),
                _ => None,
            });
            assert_eq!(carried, Some(Some(source)));
        }
    }

    /// The ingress policy named on a step, for either negotiation.
    fn offered_ingress(steps: &[MediaStep]) -> Option<SideFlags> {
        steps.iter().find_map(|step| match step {
            MediaStep::Offer { ingress, .. } | MediaStep::Reoffer { ingress, .. } => {
                Some(ingress.clone())
            }
            _ => None,
        })
    }

    #[test]
    fn each_party_is_pinned_by_its_own_profile_never_the_one_that_shapes_the_command() {
        // The bug: the offer carries the anchor's SDP and is shaped by the
        // peer's profile, the answer carries the peer's and is shaped by the
        // anchor's, and the hint was read off the shaping profile. A peer
        // behind NAT bridged to a caller whose profile asks for no hint was
        // then gated on the address in its SDP.
        let anchor = LegMedia {
            profile: "open_caller".to_string(),
            ingress: own_ingress("open_caller"),
            ..local_leg("cid-a", "tag-a")
        };
        let peer = LegMedia {
            profile: "pinned_phone".to_string(),
            ingress: own_ingress("pinned_phone"),
            ..local_leg("cid-b", "tag-b")
        };
        assert_eq!(
            bridge_anchor_ingress(None, &anchor),
            own_ingress("open_caller")
        );
        assert_eq!(
            bridge_peer_ingress(None, &anchor, Some(&peer)),
            own_ingress("pinned_phone")
        );
        // The plan names the anchor's policy beside the peer's shaping.
        let steps = bridge_media_plan(
            Some(&anchor),
            Some(&peer),
            offer_of(b"v=0\r\n"),
            "cid-fresh",
        );
        assert_eq!(offered_profile(&steps), Some("pinned_phone"));
        assert_eq!(offered_ingress(&steps), Some(own_ingress("open_caller")));

        // A relaying anchor keeps what its session recorded for it.
        let relaying = LegMedia {
            relaying: true,
            ingress: SideFlags {
                profile: "open_caller".to_string(),
                half: ProfileHalf::Offer,
            },
            ..anchor.clone()
        };
        let steps = bridge_media_plan(
            Some(&relaying),
            Some(&peer),
            offer_of(b"v=0\r\n"),
            "cid-fresh",
        );
        assert_eq!(offered_ingress(&steps), Some(relaying.ingress.clone()));
    }

    #[test]
    fn a_pair_profile_decides_both_parties_ingress_and_a_lone_anchor_decides_its_peers() {
        let anchor = local_leg("cid-a", "tag-a");
        let peer = LegMedia {
            profile: "pinned_phone".to_string(),
            ingress: own_ingress("pinned_phone"),
            ..local_leg("cid-b", "tag-b")
        };
        // One profile for the pair: its offer half is the offerer's (the
        // anchor's SDP), its answer half the answerer's, as on a dial.
        assert_eq!(
            bridge_anchor_ingress(Some("rtp_to_srtp"), &anchor),
            SideFlags {
                profile: "rtp_to_srtp".to_string(),
                half: ProfileHalf::Offer,
            }
        );
        assert_eq!(
            bridge_peer_ingress(Some("rtp_to_srtp"), &anchor, Some(&peer)),
            own_ingress("rtp_to_srtp")
        );
        // A peer with no session of its own: the anchor's answer half, the
        // same profile that shapes the answer.
        assert_eq!(
            bridge_peer_ingress(None, &anchor, None),
            own_ingress(bridge_answer_profile(None, &anchor))
        );
    }

    /// The session a formed bridge leaves under its anchor: a plain-RTP caller
    /// on `tag-a` joined to an SRTP phone on `tag-b`, each with a policy of
    /// its own.
    fn formed_pair() -> MediaSession {
        let side = |profile: &str, half| SideFlags {
            profile: profile.to_string(),
            half,
        };
        MediaSession {
            call_id: "anchor-dialog@192.0.2.10".to_string(),
            rtpengine_call_id: "cid-pair".to_string(),
            from_tag: "tag-a".to_string(),
            to_tag: Some("tag-b".to_string()),
            profile: "open_caller".to_string(),
            ws_uri: None,
            ws_tee: None,
            ws_tee_streams: Default::default(),
            ws_bridge_attached: false,
            ws_split_attached: false,
            bridge_sides: Some(crate::rtpengine::session::BridgeSides {
                anchor: side("open_caller", ProfileHalf::Answer),
                peer: side("pinned_phone", ProfileHalf::Offer),
                anchor_ingress: own_ingress("open_caller"),
                peer_ingress: own_ingress("pinned_phone"),
            }),
            created_at: std::time::Instant::now(),
        }
    }

    #[test]
    fn a_pair_bridged_again_reads_the_peers_own_profile_off_the_pairs_session() {
        // The bug: after an unbridge the peer has no session of its own, so
        // the second bridge shaped and pinned it with the anchor's profile.
        let pair = formed_pair();
        let peer =
            LegMedia::of_bridged_peer(&pair, None, false).expect("the pair recorded its peer");
        assert_eq!(peer.media_call_id, "cid-pair");
        assert_eq!(peer.from_tag, "tag-b");
        assert_eq!(peer.profile, "pinned_phone");
        assert_eq!(peer.ingress, own_ingress("pinned_phone"));
        assert!(!peer.has_tee && !peer.has_ws_bridge && !peer.has_playback);

        // The anchor as its snapshot reads it after the unbridge: relaying,
        // on its own profile and policy.
        let anchor = LegMedia {
            profile: "open_caller".to_string(),
            ingress: own_ingress("open_caller"),
            ..relaying_leg("cid-pair", "tag-a")
        };
        let steps = bridge_media_plan(
            Some(&anchor),
            Some(&peer),
            offer_of(b"v=0\r\n"),
            "cid-fresh",
        );
        assert_eq!(
            kinds(&steps),
            vec!["reoffer"],
            "nothing to tear down on a party with no session of its own"
        );
        assert_eq!(offered_profile(&steps), Some("pinned_phone"));
        assert_eq!(offered_ingress(&steps), Some(own_ingress("open_caller")));
        assert_eq!(
            bridge_peer_ingress(None, &anchor, Some(&peer)),
            own_ingress("pinned_phone")
        );
        // Positive control: without it the anchor's profile decides both.
        let steps = bridge_media_plan(Some(&anchor), None, offer_of(b"v=0\r\n"), "cid-fresh");
        assert_eq!(offered_profile(&steps), Some("open_caller"));
        assert_eq!(
            bridge_peer_ingress(None, &anchor, None),
            own_ingress("open_caller")
        );
    }

    #[test]
    fn a_session_no_bridge_recorded_sides_on_names_no_bridged_peer() {
        let plain = MediaSession {
            bridge_sides: None,
            ..formed_pair()
        };
        assert_eq!(LegMedia::of_bridged_peer(&plain, None, false), None);
        let single = MediaSession {
            to_tag: None,
            ..formed_pair()
        };
        assert_eq!(LegMedia::of_bridged_peer(&single, None, false), None);
    }

    // -----------------------------------------------------------------------
    // Media-failure classification
    // -----------------------------------------------------------------------

    /// A takeover bridge must come off before the leg is renegotiated. Without
    /// the detach the re-INVITE forms a bridge on paper while the WebSocket
    /// server is still the leg's far side, and neither party hears the other.
    #[test]
    fn a_leg_holding_a_takeover_bridge_has_it_detached_before_renegotiation() {
        let anchor = bridged_leg("call-a", "tag-a");
        let peer = relaying_leg("call-b", "tag-b");
        let steps = bridge_media_plan(Some(&anchor), Some(&peer), offer_of(b"v=0\r\n"), "fresh");
        let kinds = kinds(&steps);

        let detach = kinds
            .iter()
            .position(|kind| *kind == "detach_bridge")
            .expect("a leg with a takeover bridge must have it detached");
        let renegotiate = kinds
            .iter()
            .position(|kind| *kind == "reoffer" || *kind == "offer")
            .expect("the bridge must renegotiate the anchor");
        assert!(
            detach < renegotiate,
            "the takeover must be handed back before the leg is renegotiated, got {kinds:?}"
        );
    }

    /// The bug this pair of flags exists to prevent: a leg holding a *takeover*
    /// used to be read as holding a *tee*, so the plan sent `detach_ws_tee` —
    /// which is idempotent and answers ok — and then renegotiated a media path
    /// the WebSocket server still owned. A takeover must produce the bridge
    /// detach and never the tee detach.
    #[test]
    fn a_takeover_bridge_is_never_mistaken_for_a_tee() {
        let anchor = bridged_leg("call-a", "tag-a");
        let steps = bridge_media_plan(Some(&anchor), None, offer_of(b"v=0\r\n"), "fresh");
        let kinds = kinds(&steps);
        assert!(
            kinds.contains(&"detach_bridge"),
            "a takeover must be detached as a bridge, got {kinds:?}"
        );
        assert!(
            !kinds.contains(&"detach"),
            "a takeover must not be detached as a tee, got {kinds:?}"
        );
    }

    /// The other half of the same bug: a leg with a real tee and no takeover
    /// must still get the tee detach.
    #[test]
    fn a_tee_is_still_detached_as_a_tee() {
        let anchor = LegMedia {
            relaying: true,
            has_tee: true,
            ..local_leg("call-a", "tag-a")
        };
        let steps = bridge_media_plan(Some(&anchor), None, offer_of(b"v=0\r\n"), "fresh");
        let kinds = kinds(&steps);
        assert!(
            kinds.contains(&"detach"),
            "a tee must be detached as a tee, got {kinds:?}"
        );
        assert!(
            !kinds.contains(&"detach_bridge"),
            "a tee must not be detached as a bridge, got {kinds:?}"
        );
    }

    /// A leg with several tees gets one detach per tee: the default one and
    /// each named one by its stream id. A detach without a stream id only
    /// reaches the default tee, so a named tee left out would keep streaming
    /// from a leg the bridge re-points.
    #[test]
    fn every_tee_on_a_leg_is_detached_by_its_own_stream_id() {
        let anchor = LegMedia {
            relaying: true,
            has_tee: true,
            tee_streams: vec!["agent-assist".to_string(), "transcript".to_string()],
            ..local_leg("call-a", "tag-a")
        };
        let steps = bridge_media_plan(Some(&anchor), None, offer_of(b"v=0\r\n"), "fresh");
        let detached: Vec<Option<&str>> = steps
            .iter()
            .filter_map(|step| match step {
                MediaStep::DetachTee {
                    media_call_id,
                    from_tag,
                    stream_id,
                } => {
                    assert_eq!(
                        (media_call_id.as_str(), from_tag.as_str()),
                        ("call-a", "tag-a")
                    );
                    Some(stream_id.as_deref())
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            detached,
            vec![None, Some("agent-assist"), Some("transcript")]
        );
        assert_eq!(
            kinds(&steps),
            vec!["detach", "detach", "detach", "reoffer"],
            "every tee comes off before the renegotiation"
        );
    }

    /// Named tees with no default tee still come off, and no default detach
    /// is invented for a tee the leg does not have.
    #[test]
    fn named_tees_without_a_default_tee_are_detached_alone() {
        let anchor = LegMedia {
            relaying: true,
            tee_streams: vec!["transcript".to_string()],
            ..local_leg("call-a", "tag-a")
        };
        let steps = bridge_media_plan(Some(&anchor), None, offer_of(b"v=0\r\n"), "fresh");
        let detached: Vec<Option<&str>> = steps
            .iter()
            .filter_map(|step| match step {
                MediaStep::DetachTee { stream_id, .. } => Some(stream_id.as_deref()),
                _ => None,
            })
            .collect();
        assert_eq!(detached, vec![Some("transcript")]);
    }

    /// A leg holding both a copy and a takeover peels the copy off first, then
    /// hands the path back — the tee is a consumer of the audio, so detaching
    /// it after the path has already moved would stream from a leg that is
    /// mid-renegotiation.
    #[test]
    fn a_tee_comes_off_before_the_takeover_it_sits_on() {
        let anchor = LegMedia {
            has_tee: true,
            ..bridged_leg("call-a", "tag-a")
        };
        let steps = bridge_media_plan(Some(&anchor), None, offer_of(b"v=0\r\n"), "fresh");
        let kinds = kinds(&steps);
        let tee = kinds
            .iter()
            .position(|k| *k == "detach")
            .expect("tee detach");
        let bridge = kinds
            .iter()
            .position(|k| *k == "detach_bridge")
            .expect("bridge detach");
        assert!(tee < bridge, "tee must come off first, got {kinds:?}");
    }

    #[test]
    fn a_backend_with_no_tee_is_a_leg_with_no_tee_not_a_failed_bridge() {
        // rtpengine and rtpproxy answer `detach_ws_tee` with Unsupported. That
        // means the leg cannot be holding a tee, which is what the step wanted.
        let step = MediaStep::DetachTee {
            media_call_id: "cid".to_string(),
            from_tag: "tag".to_string(),
            stream_id: None,
        };
        assert_eq!(
            classify_media_failure(&step, false, true, "no tee here"),
            None
        );
        assert_eq!(
            classify_media_failure(&step, true, false, "unknown call"),
            None
        );
    }

    #[test]
    fn nothing_playing_is_not_a_failed_bridge() {
        let step = MediaStep::StopPlayback {
            media_call_id: "cid".to_string(),
            from_tag: "tag".to_string(),
        };
        assert_eq!(
            classify_media_failure(&step, true, false, "unknown call"),
            None
        );
        assert_eq!(
            classify_media_failure(&step, false, true, "no player"),
            None
        );
    }

    #[test]
    fn the_engines_own_nothing_playing_refusal_reads_as_the_stop_having_worked() {
        // The native engine refuses a stop on a call with no playback rather
        // than answering ok. That refusal IS the guarantee the step wanted, so
        // reading it as a failure would make every bridge on an idle leg fail.
        let step = MediaStep::StopPlayback {
            media_call_id: "cid".to_string(),
            from_tag: "tag".to_string(),
        };
        for detail in [
            "stop_media error: call has no active media playback",
            "no playback 7 is running on this call",
        ] {
            assert_eq!(
                classify_media_failure(&step, false, false, detail),
                None,
                "{detail}"
            );
            assert!(is_nothing_playing(detail));
        }
        // A real failure on the same step still stops the bridge.
        assert!(!is_nothing_playing(
            "media actor closed before the stop was applied"
        ));
        assert_eq!(
            classify_media_failure(
                &step,
                false,
                false,
                "media actor closed before the stop was applied"
            ),
            Some(BridgeError::Unavailable(
                "media actor closed before the stop was applied".to_string()
            ))
        );
    }

    #[test]
    fn a_refused_offer_or_reoffer_is_the_typed_unsupported_refusal_never_a_formed_bridge() {
        let step = MediaStep::Reoffer {
            media_call_id: "cid".to_string(),
            from_tag: "tag".to_string(),
            profile: "rtp_passthrough".to_string(),
            sdp: b"v=0\r\n".to_vec(),
            received_from: None,
            ingress: own_ingress("rtp_passthrough"),
            sip_call_id: "anchor-dialog@192.0.2.10".to_string(),
            receiver_formats: Vec::new(),
        };
        assert_eq!(
            classify_media_failure(&step, false, true, "backend cannot reoffer"),
            Some(BridgeError::Unsupported(
                "backend cannot reoffer".to_string()
            ))
        );
        // A vanished anchor session is not "nothing to do" — the bridge has no
        // media to renegotiate, so it is refused rather than formed blind.
        assert_eq!(
            classify_media_failure(&step, true, false, "unknown call"),
            Some(BridgeError::Unavailable("unknown call".to_string()))
        );
        // The fresh-call form is held to the same rule.
        let offer = MediaStep::Offer {
            media_call_id: "cid-fresh".to_string(),
            from_tag: "tag".to_string(),
            profile: "rtp_passthrough".to_string(),
            sdp: b"v=0\r\n".to_vec(),
            received_from: None,
            ingress: own_ingress("rtp_passthrough"),
            sip_call_id: "anchor-dialog@192.0.2.10".to_string(),
            receiver_formats: Vec::new(),
        };
        assert_eq!(
            classify_media_failure(&offer, false, true, "backend cannot offer"),
            Some(BridgeError::Unsupported("backend cannot offer".to_string()))
        );
    }

    #[test]
    fn an_already_deleted_peer_session_is_tolerated_but_a_refused_delete_is_not() {
        let step = MediaStep::DeleteSession {
            media_call_id: "cid".to_string(),
            from_tag: "tag".to_string(),
        };
        assert_eq!(
            classify_media_failure(&step, true, false, "unknown call"),
            None
        );
        assert_eq!(
            classify_media_failure(&step, false, false, "engine timeout"),
            Some(BridgeError::Unavailable("engine timeout".to_string()))
        );
        assert_eq!(
            classify_media_failure(&step, false, true, "no delete"),
            Some(BridgeError::Unsupported("no delete".to_string()))
        );
    }

    // -----------------------------------------------------------------------
    // Direction rewrite
    // -----------------------------------------------------------------------

    const HELD_ANSWER: &str = concat!(
        "v=0\r\n",
        "o=alice 1 1 IN IP4 192.0.2.1\r\n",
        "s=-\r\n",
        "c=IN IP4 192.0.2.1\r\n",
        "t=0 0\r\n",
        "m=audio 40000 RTP/AVP 0\r\n",
        "a=rtpmap:0 PCMU/8000\r\n",
        "a=recvonly\r\n",
    );

    #[test]
    fn direction_rewrite_restores_sendrecv_on_a_held_description() {
        let rewritten = set_media_direction(HELD_ANSWER.as_bytes(), MediaDirection::SendRecv);
        let text = String::from_utf8(rewritten).expect("utf-8");
        assert!(text.contains("a=sendrecv"), "{text}");
        assert!(!text.contains("a=recvonly"), "{text}");
        // Everything else survives — the rewrite is a direction change, not a
        // re-authoring of the media.
        assert!(text.contains("m=audio 40000 RTP/AVP 0"), "{text}");
        assert!(text.contains("a=rtpmap:0 PCMU/8000"), "{text}");
        assert!(text.contains("c=IN IP4 192.0.2.1"), "{text}");
    }

    #[test]
    fn direction_rewrite_holds_with_sendonly_not_a_null_connection() {
        // RFC 6337 §3.1 prefers a=sendonly; §5.1 warns against c=0.0.0.0.
        let rewritten = set_media_direction(HELD_ANSWER.as_bytes(), MediaDirection::SendOnly);
        let text = String::from_utf8(rewritten).expect("utf-8");
        assert!(text.contains("a=sendonly"), "{text}");
        assert!(!text.contains("0.0.0.0"), "{text}");
    }

    #[test]
    fn direction_rewrite_never_leaves_two_direction_attributes() {
        let both = concat!(
            "v=0\r\n",
            "o=- 1 1 IN IP4 192.0.2.1\r\n",
            "s=-\r\n",
            "c=IN IP4 192.0.2.1\r\n",
            "t=0 0\r\n",
            "a=inactive\r\n",
            "m=audio 40000 RTP/AVP 0\r\n",
            "a=sendonly\r\n",
        );
        let text = String::from_utf8(set_media_direction(
            both.as_bytes(),
            MediaDirection::SendRecv,
        ))
        .expect("utf-8");
        for attribute in ["sendonly", "recvonly", "inactive"] {
            assert!(
                !text.contains(&format!("a={attribute}")),
                "left a={attribute} behind: {text}"
            );
        }
        assert_eq!(text.matches("a=sendrecv").count(), 1, "{text}");
    }

    #[test]
    fn direction_rewrite_sets_every_media_section() {
        let two_streams = concat!(
            "v=0\r\n",
            "o=- 1 1 IN IP4 192.0.2.1\r\n",
            "s=-\r\n",
            "c=IN IP4 192.0.2.1\r\n",
            "t=0 0\r\n",
            "m=audio 40000 RTP/AVP 0\r\n",
            "a=recvonly\r\n",
            "m=video 40002 RTP/AVP 96\r\n",
            "a=recvonly\r\n",
        );
        let text = String::from_utf8(set_media_direction(
            two_streams.as_bytes(),
            MediaDirection::SendRecv,
        ))
        .expect("utf-8");
        assert_eq!(text.matches("a=sendrecv").count(), 2, "{text}");
    }

    #[test]
    fn direction_rewrite_keeps_formats_that_are_not_payload_types() {
        // A re-bridge re-serializes the whole body, so a T.38 or data channel
        // section has to come back out with its token format (RFC 8866 §5.14),
        // not as an m= line with no format.
        let mixed = concat!(
            "v=0\r\n",
            "o=- 1 1 IN IP4 192.0.2.1\r\n",
            "s=-\r\n",
            "c=IN IP4 192.0.2.1\r\n",
            "t=0 0\r\n",
            "m=audio 0 RTP/AVP 0\r\n",
            "a=recvonly\r\n",
            "m=image 40002 udptl t38\r\n",
            "a=T38FaxVersion:0\r\n",
            "a=recvonly\r\n",
            "m=application 40004 UDP/DTLS/SCTP webrtc-datachannel\r\n",
            "a=sctp-port:5000\r\n",
        );
        let text = String::from_utf8(set_media_direction(
            mixed.as_bytes(),
            MediaDirection::SendRecv,
        ))
        .expect("utf-8");
        assert_eq!(
            text,
            concat!(
                "v=0\r\n",
                "o=- 1 1 IN IP4 192.0.2.1\r\n",
                "s=-\r\n",
                "c=IN IP4 192.0.2.1\r\n",
                "t=0 0\r\n",
                "m=audio 0 RTP/AVP 0\r\n",
                "a=sendrecv\r\n",
                "m=image 40002 udptl t38\r\n",
                "a=T38FaxVersion:0\r\n",
                "a=sendrecv\r\n",
                "m=application 40004 UDP/DTLS/SCTP webrtc-datachannel\r\n",
                "a=sctp-port:5000\r\n",
                "a=sendrecv\r\n",
            )
        );
    }

    #[test]
    fn direction_rewrite_leaves_a_non_sdp_body_untouched() {
        assert_eq!(
            set_media_direction(b"not sdp at all", MediaDirection::SendRecv),
            b"not sdp at all".to_vec()
        );
        assert_eq!(
            set_media_direction(&[0xff, 0xfe], MediaDirection::SendRecv),
            vec![0xff, 0xfe]
        );
        // No m= line: nothing to set a direction on.
        assert_eq!(
            set_media_direction(
                b"v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\n",
                MediaDirection::SendRecv
            ),
            b"v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\n".to_vec()
        );
    }

    // -----------------------------------------------------------------------
    // Typed errors + policy parsing
    // -----------------------------------------------------------------------

    #[test]
    fn every_refusal_renders_a_distinct_actionable_message() {
        let rendered: Vec<String> = [
            BridgeError::UnknownLeg {
                which: "with",
                id: "ch-2".to_string(),
            },
            BridgeError::SameLeg("ch-1".to_string()),
            BridgeError::NotAnswered {
                id: "ch-1".to_string(),
                state: "ringing".to_string(),
            },
            BridgeError::AlreadyBridged {
                id: "ch-1".to_string(),
            },
            BridgeError::NotBridged {
                id: "ch-1".to_string(),
            },
            BridgeError::Glare {
                id: "ch-1".to_string(),
            },
            BridgeError::NoMediaDescription {
                id: "ch-1".to_string(),
            },
            BridgeError::Unsupported("backend cannot".to_string()),
            BridgeError::Unavailable("no dispatcher".to_string()),
        ]
        .iter()
        .map(|error| error.to_string())
        .collect();
        let mut unique = rendered.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(
            unique.len(),
            rendered.len(),
            "messages collide: {rendered:?}"
        );
        assert!(rendered.iter().all(|message| !message.is_empty()));
    }

    #[test]
    fn each_refusal_carries_its_own_stable_code() {
        // The four causes the rails must keep apart: no such leg, wrong state,
        // the same leg twice, a backend that cannot express it.
        assert_eq!(
            BridgeError::UnknownLeg {
                which: "with",
                id: "ch".to_string()
            }
            .code(),
            "not_found"
        );
        assert_eq!(BridgeError::SameLeg("ch".to_string()).code(), "bad_request");
        assert_eq!(
            BridgeError::NotAnswered {
                id: "ch".to_string(),
                state: "ringing".to_string()
            }
            .code(),
            "invalid_state"
        );
        assert_eq!(
            BridgeError::AlreadyBridged {
                id: "ch".to_string()
            }
            .code(),
            "invalid_state"
        );
        assert_eq!(
            BridgeError::Unsupported("no".to_string()).code(),
            "unsupported_verb"
        );
        assert_eq!(
            BridgeError::Unavailable("gone".to_string()).code(),
            "unavailable"
        );
    }

    #[test]
    fn peer_hangup_policy_refuses_anything_it_does_not_implement() {
        assert_eq!(
            PeerHangupPolicy::parse("hangup"),
            Some(PeerHangupPolicy::Hangup)
        );
        assert_eq!(
            PeerHangupPolicy::parse("hold"),
            Some(PeerHangupPolicy::Hold)
        );
        assert_eq!(PeerHangupPolicy::parse("continue"), None);
        assert_eq!(PeerHangupPolicy::parse(""), None);
        assert_eq!(PeerHangupPolicy::default(), PeerHangupPolicy::Hangup);
        assert_eq!(PeerHangupPolicy::Hold.as_str(), "hold");
    }

    #[test]
    fn stage_is_pending_until_both_legs_have_renegotiated() {
        assert!(BridgeStage::OfferingPeer.is_pending());
        assert!(BridgeStage::OfferingAnchor.is_pending());
        assert!(!BridgeStage::Bridged.is_pending());
        // A leg whose hold offer is still outstanding is pending too: bridging
        // it again would collide with that very re-INVITE (RFC 3261 §14.1).
        assert!(BridgeStage::Releasing.is_pending());
        assert_eq!(BridgeStage::Releasing.as_str(), "releasing");
        assert_eq!(BridgeStage::OfferingPeer.as_str(), "offering_peer");
        assert_eq!(BridgeRole::Anchor.as_str(), "anchor");
        assert_eq!(BridgeRole::Peer.as_str(), "peer");
    }
}

#[cfg(test)]
mod refusal_tests {
    use super::*;

    #[test]
    fn a_published_refusal_passes_through_unchanged() {
        let error = BridgeError::Glare {
            id: "leg-1".to_string(),
        };
        assert_eq!(
            BridgeRefusal::from(error.clone()).into_bridge_error(),
            error
        );
        assert_eq!(
            BridgeRefusal::from(error.clone()).to_string(),
            error.to_string()
        );
    }

    #[test]
    fn a_webrtc_reanchor_refusal_is_published_as_unsupported_naming_its_reason() {
        let refusal = BridgeRefusal::WebrtcPeerReanchor {
            id: "browser-leg".to_string(),
        };
        let published = refusal.clone().into_bridge_error();
        assert_eq!(
            published.code(),
            "unsupported_verb",
            "the published code is the engine-cannot-express-it one"
        );
        let BridgeError::Unsupported(message) = published else {
            panic!("published as unsupported");
        };
        assert!(
            message.starts_with(WEBRTC_PEER_REANCHOR_UNSUPPORTED),
            "{message}"
        );
        assert!(message.contains("'browser-leg'"), "{message}");
        assert_eq!(message, refusal.to_string());
    }
}
