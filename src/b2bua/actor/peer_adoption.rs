//! The claim two calls hold while `adopt_peer` moves a colleague from one onto
//! the other, and the one question both that and a merge into a room ask of a
//! call before they take it apart: whether anything is in flight on it.

use super::*;

/// What a call is doing in a peer adoption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerAdoptionRole {
    /// The call that keeps its caller and takes the colleague in (the target).
    Target,
    /// The consultation call, whose colleague is being moved. `branch` is the
    /// Via branch of the re-INVITE that offers the colleague the target's
    /// media, which its final response is matched to; `previous_offer` is what
    /// the colleague was sent before (the session in force toward it), which
    /// puts it back where it was if the move cannot be completed.
    Source {
        branch: String,
        previous_offer: Option<Vec<u8>>,
        /// Whether the colleague is in the consultation call's A-leg slot.
        colleague_in_a_slot: bool,
        /// When the sweep gave the adoption up while the colleague's
        /// re-INVITE was still out: the target is put back and released, and
        /// this claim is kept only so the colleague's late answer is still
        /// the adoption's (and puts the colleague back on its own call).
        abandoned_at: Option<std::time::Instant>,
    },
}

/// A peer adoption in progress on a call. Both calls carry one for as long as
/// it lasts, so nothing else repairs, merges, bridges or transfers either of
/// them meanwhile, and a re-INVITE crossing the colleague's is answered 491.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerAdoptionClaim {
    /// The other call (`CallActor` id).
    pub counterpart: String,
    /// When the sweep gives the adoption up: the colleague's re-INVITE has
    /// had its Timer B and a margin.
    pub deadline: std::time::Instant,
    /// Which call this one is.
    pub role: PeerAdoptionRole,
}

impl CallActor {
    /// Why this call cannot be taken apart now (a peer adoption, a merge into
    /// a room): the name of the first thing found in flight on it, or `None`
    /// when it is quiet enough. Only what the call itself holds is read; what
    /// the dispatcher keeps beside it (a relay, a stream, a held REFER) is
    /// asked of it by the caller.
    pub fn busy_for_repair(&self) -> Option<&'static str> {
        if self.adoption.is_some() {
            return Some("adoption");
        }
        if self.peer_adoption.is_some() {
            return Some("peer-adoption");
        }
        if self.transfer.is_some() {
            return Some("transfer");
        }
        if self.bridge.is_some() {
            return Some("bridge");
        }
        if self.deferred_takeover.is_some() {
            return Some("deferred-takeover");
        }
        if self.pending_replaces.is_some() {
            return Some("pending-replaces");
        }
        if !self.refer_subscriptions.is_empty() {
            return Some("refer-subscription");
        }
        if self.pending_local_offer.is_some() {
            return Some("local-offer");
        }
        if self.pending_refresh_answer.is_some() {
            return Some("refresh-answer");
        }
        if !self.refresh_offer_relays.is_empty() {
            return Some("refresh-offer-relay");
        }
        if std::iter::once(&self.a_leg)
            .chain(self.b_legs.iter())
            .any(|leg| leg.pending_reinvite)
        {
            return Some("reinvite-pending");
        }
        if self
            .dial_branches
            .iter()
            .any(|branch| branch.outcome.is_none())
        {
            return Some("dial-ringing");
        }
        if self.preserve_call_id {
            return Some("preserve-call-id");
        }
        // An UPDATE relayed across the call that has no answer yet.
        if self.b_legs.iter().any(|leg| {
            leg.dialog
                .target_uri
                .as_deref()
                .is_some_and(|target| target.starts_with("update:"))
        }) {
            return Some("update-pending");
        }
        None
    }
}

/// What the colleague's final response settles: the target call, what the
/// colleague was sent before, and the slot it is in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettlingPeerAdoption {
    pub target: String,
    pub previous_offer: Option<Vec<u8>>,
    pub colleague_in_a_slot: bool,
}

/// Why moving the colleague did not happen. Either way the media engine is the
/// caller's to put back.
#[derive(Debug)]
pub enum PeerMoveFailure {
    /// The target is gone, being torn down, or no longer has the referrer
    /// where the plan found it. Nothing moved: the colleague is still on its
    /// own call.
    TargetLost,
    /// The consultation call is gone, being torn down, or no longer has the
    /// colleague. Its teardown ends the colleague. The target is as it was,
    /// except that a `stranded` referrer, whose dialog the target's teardown
    /// no longer knows, is the caller's to end.
    SourceLost { stranded: Option<Box<Leg>> },
}

/// What moving a colleague onto another call took off both: the legs and
/// Call-IDs the media session, the control channels and the referrer's
/// release follow.
#[derive(Debug, Clone)]
pub struct PeerSwap {
    /// The referrer's dialog, off the target call now. Its dialog is not ended:
    /// the referrer BYEs it itself after the final NOTIFY.
    pub referrer: Leg,
    /// Whether the colleague took the target's A-leg slot (the referrer was its
    /// A-leg) rather than its winning B-leg slot.
    pub colleague_in_a_slot: bool,
    /// The colleague's SIP Call-ID, its dialog on the target call now.
    pub colleague_call_id: String,
    /// The target's A-leg SIP Call-ID before the move and after it.
    pub target_previous_a_call_id: String,
    pub target_a_call_id: String,
    /// The consultation call's A-leg SIP Call-ID before the move and after it.
    pub source_previous_a_call_id: String,
    pub source_a_call_id: String,
}
