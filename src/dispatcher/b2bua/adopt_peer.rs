//! `adopt_peer`: move the party on the other end of a consultation call onto the
//! call a REFER with `Replaces` came in on.
//!
//! An attended transfer by a handset H: H holds call X (caller C on the other
//! leg) and has called a colleague K on a second call Y, which H's own dialog is
//! the other leg of. H REFERs the party it holds on X, with a `Replaces` naming
//! its dialog on Y. The application accepts the REFER in mode `controller` and
//! then runs this verb on X's channel, naming H's dialog on Y.
//!
//! The party that moves is K, the *other* leg of Y. K is re-INVITEd onto the
//! media X's caller is anchored on (the engine re-offers C's description in
//! place, shaped for K, and K's answer is C's new far side under the tag H's
//! dialog had), and once it answers K takes H's slot on X. H's dialog is not
//! ended: it is parked until H BYEs it itself after the final NOTIFY (RFC 5589
//! §7.3), and siphon BYEs it if H does not. Y is left with H alone, which the
//! application hangs up. A refusal at any point leaves both calls as they were.
//!
//! What is held while it runs is a claim on each call, so nothing else repairs,
//! merges, bridges or transfers either, and a re-INVITE crossing K's is
//! answered 491; and a plan, with what putting the engine back needs.

use std::net::IpAddr;
use std::sync::Arc;

use crate::b2bua::actor::{same_party, PeerMoveFailure, PeerSwap, SettlingPeerAdoption};
use crate::control::ControlBus;
use crate::dispatcher::*;
use crate::media::direction::sendrecv_offer;
use crate::media::sdp::SdpBody;
use crate::rtpengine::session::{BridgeSides, SideFlags};

/// Margin past Timer B that the sweep waits before it gives an adoption up on
/// its own: the colleague's own 408 comes first and settles it.
const PEER_ADOPTION_MARGIN: std::time::Duration = std::time::Duration::from_secs(2);

/// How long a consultation call whose adoption was given up is held for the
/// colleague's late answer: 64*T1, the time an INVITE client transaction
/// waits for a final response (RFC 3261 §17.1.1.2). A colleague that has not
/// answered by then is taken not to.
const LATE_ANSWER_WAIT: std::time::Duration = std::time::Duration::from_secs(32);

/// Test hooks that run inside the moments of a settlement that wait on the
/// media engine, where another thread's work would land in production.
#[cfg(test)]
pub(crate) mod settle_race {
    use crate::dispatcher::DispatcherState;
    use std::cell::RefCell;

    type Hook = Box<dyn FnMut(&str, &DispatcherState)>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    /// Run `hook` with the name of each stage this thread's settlement reaches:
    /// `answer` (before the engine is given the colleague's answer), `commit`
    /// (before the legs move), `delete` (before the consultation call's
    /// engine call is deleted), `restore` (before the target's engine call
    /// is put back) and `offer` (before the colleague's offer is asked of the
    /// engine, with both calls claimed).
    pub(crate) fn run_during_settlement(hook: impl FnMut(&str, &DispatcherState) + 'static) {
        HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
    }

    pub(crate) fn reached(stage: &str, state: &DispatcherState) {
        let taken = HOOK.with(|slot| slot.borrow_mut().take());
        if let Some(mut hook) = taken {
            hook(stage, state);
            HOOK.with(|slot| {
                let mut slot = slot.borrow_mut();
                if slot.is_none() {
                    *slot = Some(hook);
                }
            });
        }
    }
}

/// What `adopt_peer` is asked to do.
#[derive(Debug, Clone)]
pub struct AdoptPeerRequest<'a> {
    /// The call that keeps its caller and takes the colleague in: the channel
    /// the verb was sent on.
    pub target_call_id: &'a str,
    /// The control app that sent it.
    pub app: &'a str,
    /// The consultation call, as `replaces.local.call_actor_id` reported it.
    pub from_call_id: &'a str,
    /// The leg of it the `Replaces` named: the referrer's own dialog.
    pub from_on_a_leg: bool,
}

/// What a started adoption reports to the controller at once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerAdoptionStarted {
    /// The colleague's SIP Call-ID: the dialog that is joining the call.
    pub peer_sip_call_id: String,
}

/// Why `adopt_peer` did nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerAdoptionRefusal {
    /// A call it names does not exist.
    UnknownCall(String),
    /// The consultation call belongs to another control app.
    OtherApp,
    /// The calls are not in a state it can act on. `token` is the
    /// machine-readable reason a controller branches on.
    InvalidState { token: &'static str, detail: String },
}

fn refused(token: &'static str, detail: impl Into<String>) -> PeerAdoptionRefusal {
    PeerAdoptionRefusal::InvalidState {
        token,
        detail: detail.into(),
    }
}

/// What a peer adoption in flight needs to be completed, or undone.
pub struct PeerAdoptionPlan {
    /// The control plane the channels and the events belong to.
    pub bus: Arc<ControlBus>,
    /// The consultation call (`CallActor` id).
    pub source_call_id: String,
    /// The referrer's leg on the target, and the slot it is in.
    pub referrer_leg_id: String,
    pub referrer_in_a_slot: bool,
    /// The caller on the target: the party that stays.
    pub survivor_leg_id: String,
    pub survivor_in_a_slot: bool,
    /// The colleague on the consultation call.
    pub colleague_leg_id: String,
    /// The key of the target's media session: its A-leg's SIP Call-ID.
    pub media_key: String,
    /// The consultation call's media session key, deleted once K has moved.
    pub source_media_key: String,
    /// The target's engine call and the tag of each party on it.
    pub engine_call_id: String,
    /// The tag the target's media session deletes its engine call by.
    pub engine_from_tag: String,
    pub survivor_tag: String,
    pub referrer_tag: String,
    /// The caller's SIP Call-ID, the SDP the engine is offered being its own.
    pub survivor_sip_call_id: String,
    /// Where each party signals from, for the engine's ingress pin.
    pub survivor_source: IpAddr,
    pub referrer_source: IpAddr,
    /// The caller's own description before this, and the referrer's, which put
    /// the engine back.
    pub survivor_previous_sdp: Option<Vec<u8>>,
    pub referrer_current_sdp: Option<Vec<u8>>,
    /// What shapes the SDP the engine sends each party, and whose policy pins
    /// each one's ingress: the colleague's from where it was, the others from
    /// the target's session.
    pub colleague_shape: SideFlags,
    pub colleague_ingress: SideFlags,
    pub survivor_shape: SideFlags,
    pub survivor_ingress: SideFlags,
    pub referrer_shape: SideFlags,
    pub referrer_ingress: SideFlags,
    /// When the sweep gives the adoption up.
    pub deadline: std::time::Instant,
}

/// Plans of the adoptions in flight, by the target call's id.
///
/// New per-call state: a plan leaves on the colleague's final response, which
/// the Timer B 408 makes certain of, and on the sweep, which also drops one
/// whose call has gone, so the store drains back to baseline whatever ended
/// the calls (covered by `adopt_peer_bookkeeping_drains_to_baseline`).
#[derive(Default)]
pub struct PeerAdoptionStore {
    plans: DashMap<String, PeerAdoptionPlan>,
    /// Consultation calls whose adoption the sweep gave up while the
    /// colleague's re-INVITE was still out, held for its late answer. One
    /// leaves when that answer settles it, when the call is gone, or
    /// [`LATE_ANSWER_WAIT`] after it was given up.
    abandoned: DashMap<String, ()>,
}

impl PeerAdoptionStore {
    fn insert(&self, target_call_id: &str, plan: PeerAdoptionPlan) {
        self.plans.insert(target_call_id.to_string(), plan);
    }

    /// The plan of `target_call_id`'s adoption from `source_call_id`. Not a
    /// newer adoption's, from another consultation call, that the target took
    /// up after the sweep gave this one up.
    fn take(&self, target_call_id: &str, source_call_id: &str) -> Option<PeerAdoptionPlan> {
        if self.plans.is_empty() {
            return None;
        }
        self.plans
            .remove_if(target_call_id, |_, plan| {
                plan.source_call_id == source_call_id
            })
            .map(|(_, plan)| plan)
    }

    /// The plans past their deadline, or whose consultation call is gone (the
    /// colleague went with it, and nothing is left to answer). A plan whose
    /// *target* has gone while the colleague's re-INVITE is still out stays:
    /// the colleague's answer has to find it, to be put back on its own call.
    fn take_abandoned(
        &self,
        now: std::time::Instant,
        exists: impl Fn(&str) -> bool,
    ) -> Vec<(String, PeerAdoptionPlan)> {
        if self.plans.is_empty() {
            return Vec::new();
        }
        let abandoned: Vec<String> = self
            .plans
            .iter()
            .filter(|entry| entry.value().deadline <= now || !exists(&entry.value().source_call_id))
            .map(|entry| entry.key().clone())
            .collect();
        abandoned
            .into_iter()
            .filter_map(|key| self.plans.remove(&key))
            .collect()
    }

    /// The number of adoptions in flight (leak-test accessor).
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.plans.len()
    }

    /// The number of consultation calls held for a late answer (leak-test
    /// accessor).
    #[cfg(test)]
    pub fn abandoned_len(&self) -> usize {
        self.abandoned.len()
    }

    fn abandon(&self, source_call_id: &str) {
        self.abandoned.insert(source_call_id.to_string(), ());
    }

    fn forget_abandoned(&self, source_call_id: &str) {
        if !self.abandoned.is_empty() {
            self.abandoned.remove(source_call_id);
        }
    }

    fn abandoned_sources(&self) -> Vec<String> {
        if self.abandoned.is_empty() {
            return Vec::new();
        }
        self.abandoned
            .iter()
            .map(|entry| entry.key().clone())
            .collect()
    }
}

/// Everything the request is checked against, read once.
struct Resolved {
    referrer_leg: Leg,
    referrer_in_a_slot: bool,
    survivor_leg: Leg,
    survivor_in_a_slot: bool,
    colleague_leg: Leg,
    colleague_in_a_slot: bool,
    media_key: String,
    source_media_key: String,
}

/// `adopt_peer` on the running dispatcher is [`b2bua_adopt_peer_with_state`]
/// with its state; this is the one the control adapter calls.
pub fn b2bua_adopt_peer_with_state(
    state: &DispatcherState,
    bus: &Arc<ControlBus>,
    request: &AdoptPeerRequest<'_>,
) -> Result<PeerAdoptionStarted, PeerAdoptionRefusal> {
    let resolved = resolve(state, request)?;
    let plan = media_plan(state, bus, request, &resolved)?;

    // Claim both calls, so nothing else moves them while the colleague answers.
    let deadline = plan.deadline;
    state
        .call_actors
        .claim_peer_adoption(request.target_call_id, request.from_call_id, deadline)
        .map_err(|reason| refused("busy", format!("a call is not free to adopt: {reason}")))?;

    // The colleague's offer: the caller's own description, re-offered in place
    // on the target's engine call and shaped for the colleague.
    #[cfg(test)]
    settle_race::reached("offer", state);
    let offer = match offer_for_colleague(state, &plan, &resolved) {
        Ok(offer) => offer,
        Err(reason) => {
            // An error does not say the engine left the call alone: a command
            // whose answer was lost may still have been carried out. The
            // target is put back (or, ending, its engine call dropped).
            restore_engine(state, request.target_call_id, &plan);
            release_claims(state, request.target_call_id, request.from_call_id);
            return Err(refused("media-refused", reason));
        }
    };
    // The target began to end while the engine was asked: its teardown may
    // have deleted the engine call before the offer made it again.
    if state.call_actors.is_ending(request.target_call_id) {
        drop_target_media(state, &plan);
        release_claims(state, request.target_call_id, request.from_call_id);
        return Err(refused("not-answered", "the call ended as it was claimed"));
    }
    let previous_offer = resolved.colleague_leg.dialog.last_sent_sdp.clone();
    let tracking = if resolved.colleague_in_a_slot {
        "reinvite:b2a"
    } else {
        "reinvite:a2b"
    };
    state.peer_adoptions.insert(request.target_call_id, plan);
    let sent = b2bua_send_reinvite_on_leg_then(
        request.from_call_id,
        resolved.colleague_in_a_slot,
        offer,
        tracking,
        |branch| {
            state.call_actors.set_peer_adoption_branch(
                request.from_call_id,
                branch,
                previous_offer.clone(),
                resolved.colleague_in_a_slot,
            )
        },
        state,
    );
    if !sent {
        if let Some(plan) = state
            .peer_adoptions
            .take(request.target_call_id, request.from_call_id)
        {
            restore_engine(state, request.target_call_id, &plan);
        }
        release_claims(state, request.target_call_id, request.from_call_id);
        // A colleague that bars session modification can be moved only by the
        // re-INVITE it refuses (see `session_modification_bar`).
        if bars_session_modification(state, &resolved.colleague_leg) {
            return Err(refused(
                crate::b2bua::session_modification::SESSION_MODIFICATION_BARRED,
                "the colleague bars re-INVITE and UPDATE, so it cannot be moved",
            ));
        }
        return Err(refused(
            "busy",
            "the colleague could not be sent a re-INVITE",
        ));
    }
    info!(
        target_call = %request.target_call_id,
        source_call = %request.from_call_id,
        colleague = %resolved.colleague_leg.dialog.call_id,
        "adopt_peer: the colleague is re-INVITEd onto the caller's media"
    );
    Ok(PeerAdoptionStarted {
        peer_sip_call_id: resolved.colleague_leg.dialog.call_id,
    })
}

fn release_claims(state: &DispatcherState, target_call_id: &str, source_call_id: &str) {
    state
        .call_actors
        .release_peer_adoption(target_call_id, source_call_id);
    state
        .call_actors
        .release_peer_adoption(source_call_id, target_call_id);
}

/// Check the request against both calls and read the legs it moves.
fn resolve(
    state: &DispatcherState,
    request: &AdoptPeerRequest<'_>,
) -> Result<Resolved, PeerAdoptionRefusal> {
    let target = request.target_call_id;
    let source = request.from_call_id;
    if state.call_actors.get_call(target).is_none() {
        return Err(PeerAdoptionRefusal::UnknownCall(target.to_string()));
    }
    if state.call_actors.get_call(source).is_none() {
        return Err(PeerAdoptionRefusal::UnknownCall(source.to_string()));
    }
    if state.call_actors.control_app(source).as_deref() != Some(request.app) {
        return Err(PeerAdoptionRefusal::OtherApp);
    }

    // An attended transfer the application is carrying out, and the dialog its
    // REFER named.
    let (Some(replaces), Some(referrer_leg_id)) = (
        state.controller_refers.replaces_of(target),
        state.controller_refers.referrer_leg_id(target),
    ) else {
        return Err(refused(
            "no-attended-transfer",
            "no REFER with a Replaces is accepted in mode \"controller\" on this call",
        ));
    };
    let Some((named, named_answered)) = state.call_actors.replaced_dialog_party(
        &replaces.call_id,
        &replaces.from_tag,
        &replaces.to_tag,
    ) else {
        return Err(refused(
            "not-the-replaced-dialog",
            "the dialog the REFER's Replaces names is not hosted here",
        ));
    };
    let named_leg = state
        .call_actors
        .find_call_by_replaces_dialog(&replaces.call_id, &replaces.from_tag, &replaces.to_tag)
        .map(|matched| matched.leg_id);
    let named_slot_leg_id = state
        .call_actors
        .leg_identity(source, request.from_on_a_leg)
        .map(|(leg_id, _)| leg_id);
    if named.internal_call_id != source
        || named.on_a_leg != request.from_on_a_leg
        || named_leg.is_none()
        || named_leg != named_slot_leg_id
    {
        return Err(refused(
            "not-the-replaced-dialog",
            "`from` is not the dialog the REFER's Replaces names",
        ));
    }
    // RFC 3891 §3: the named dialog must be the referrer's own.
    let Some(referrer_in_a_slot) = state.call_actors.slot_of_leg(target, &referrer_leg_id) else {
        return Err(refused(
            "no-attended-transfer",
            "the referrer's dialog has left the call",
        ));
    };
    let Some(referrer_party) = state.call_actors.dialog_party(target, referrer_in_a_slot) else {
        return Err(refused(
            "no-attended-transfer",
            "the referrer's dialog has left the call",
        ));
    };
    if let Err(why) = same_party(&referrer_party, &named) {
        warn!(target_call = %target, named = %named.sip_call_id, "adopt_peer: {why}");
        return Err(refused("replaces-not-referrers", why));
    }
    if replaces.early_only && named_answered {
        return Err(refused(
            "early-only",
            "the Replaces is early-only and the dialog is confirmed",
        ));
    }
    if !named_answered {
        return Err(refused("not-answered", "the named dialog is not answered"));
    }

    // Both calls answered, and nothing in flight on either.
    let answered = |call_id: &str| {
        state.call_actors.get_call(call_id).is_some_and(|call| {
            call.state == crate::b2bua::actor::CallState::Answered
                && call.winner.is_some()
                && !call.teardown_claimed
        })
    };
    if !answered(target) || !answered(source) {
        return Err(refused("not-answered", "a call is not answered"));
    }
    if let Some(reason) = dispatcher_busy(state, target, source) {
        return Err(refused(
            "busy",
            format!("a call is not free to adopt: {reason}"),
        ));
    }
    for call_id in [target, source] {
        if let Some(reason) = state
            .call_actors
            .get_call(call_id)
            .and_then(|call| call.busy_for_repair())
        {
            return Err(refused(
                "busy",
                format!("a call is not free to adopt: {reason}"),
            ));
        }
    }

    // The legs: the caller stays on the target, the colleague is the other
    // leg of the consultation call.
    let survivor_in_a_slot = !referrer_in_a_slot;
    let (Some(referrer_leg), Some(survivor_leg)) = (
        state.call_actors.clone_leg(target, referrer_in_a_slot),
        state.call_actors.clone_leg(target, survivor_in_a_slot),
    ) else {
        return Err(refused(
            "not-answered",
            "the target call has no two parties",
        ));
    };
    let colleague_in_a_slot = !request.from_on_a_leg;
    let Some(colleague_leg) = state.call_actors.clone_leg(source, colleague_in_a_slot) else {
        return Err(refused(
            "not-answered",
            "the consultation call has no other party",
        ));
    };
    let media_key = state
        .call_actors
        .get_call(target)
        .map(|call| call.a_leg.dialog.call_id.clone())
        .unwrap_or_default();
    let source_media_key = state
        .call_actors
        .get_call(source)
        .map(|call| call.a_leg.dialog.call_id.clone())
        .unwrap_or_default();
    Ok(Resolved {
        referrer_leg,
        referrer_in_a_slot,
        survivor_leg,
        survivor_in_a_slot,
        colleague_leg,
        colleague_in_a_slot,
        media_key,
        source_media_key,
    })
}

/// What the dispatcher holds beside the two calls that makes them unsafe to
/// take apart, as the first reason found.
fn dispatcher_busy(state: &DispatcherState, target: &str, source: &str) -> Option<&'static str> {
    let attached = |call_id: &str| {
        let key = state
            .call_actors
            .get_call(call_id)
            .map(|call| call.a_leg.dialog.call_id.clone())?;
        let session = state.rtpengine_sessions.as_ref()?.get(&key)?;
        (session.ws_bridge_attached || session.ws_split_attached).then_some("ws-attached")
    };
    if state.pending_inbound_refer.entries.contains_key(target)
        || state.pending_inbound_refer.entries.contains_key(source)
    {
        return Some("pending-refer");
    }
    // The target's own subscription is the transfer being carried out; the
    // consultation call must have none of its own.
    if state.controller_refers.entries.contains_key(source) {
        return Some("controller-refer");
    }
    if state.bridge_relays.is_pending_for(target) || state.bridge_relays.is_pending_for(source) {
        return Some("bridge-relay");
    }
    if let Some(reason) = attached(target).or_else(|| attached(source)) {
        return Some(reason);
    }
    let recording = |call_id: &str| {
        state
            .call_actors
            .get_call(call_id)
            .is_some_and(|call| call.li_record)
    };
    if recording(target) != recording(source) {
        return Some("li-record");
    }
    if state.call_actors.has_call_id_collision(target)
        || state.call_actors.has_call_id_collision(source)
    {
        return Some("call-id-collision");
    }
    None
}

/// Read the media sessions into a plan, or refuse as unanchored.
fn media_plan(
    state: &DispatcherState,
    bus: &Arc<ControlBus>,
    request: &AdoptPeerRequest<'_>,
    resolved: &Resolved,
) -> Result<PeerAdoptionPlan, PeerAdoptionRefusal> {
    let (Some(_), Some(sessions), Some(_)) = (
        state.rtpengine_set.as_ref(),
        state.rtpengine_sessions.as_ref(),
        state.rtpengine_profiles.as_ref(),
    ) else {
        return Err(refused("unanchored", "the call has no media engine"));
    };
    let Some(session) = sessions.get(&resolved.media_key) else {
        return Err(refused(
            "unanchored",
            "the target call's media is not anchored: nothing to re-point the colleague at",
        ));
    };
    let tag_of = |in_a_slot: bool| {
        session
            .offer_tag(in_a_slot)
            .map(str::to_string)
            .ok_or_else(|| {
                refused(
                    "media-refused",
                    "the target call's media session has no tag for both parties",
                )
            })
    };
    let survivor_tag = tag_of(resolved.survivor_in_a_slot)?;
    let referrer_tag = tag_of(resolved.referrer_in_a_slot)?;
    // The colleague is shaped as it was where it came from, and a call whose
    // media is not anchored (a script's own SDP crossing) takes the referrer's.
    let source_session = sessions.get(&resolved.source_media_key);
    let (colleague_shape, colleague_ingress) = match &source_session {
        Some(source) => (
            source.party_shape(resolved.colleague_in_a_slot),
            source.party_ingress(resolved.colleague_in_a_slot),
        ),
        None => (
            session.party_shape(resolved.referrer_in_a_slot),
            session.party_ingress(resolved.referrer_in_a_slot),
        ),
    };
    let wait = state.b2bua_retransmits.timeout_for(&Method::Invite);
    Ok(PeerAdoptionPlan {
        bus: Arc::clone(bus),
        source_call_id: request.from_call_id.to_string(),
        referrer_leg_id: resolved.referrer_leg.id.to_string(),
        referrer_in_a_slot: resolved.referrer_in_a_slot,
        survivor_leg_id: resolved.survivor_leg.id.to_string(),
        survivor_in_a_slot: resolved.survivor_in_a_slot,
        colleague_leg_id: resolved.colleague_leg.id.to_string(),
        media_key: resolved.media_key.clone(),
        source_media_key: resolved.source_media_key.clone(),
        engine_call_id: session.rtpengine_id().to_string(),
        engine_from_tag: session.from_tag.clone(),
        survivor_tag,
        referrer_tag,
        survivor_sip_call_id: resolved.survivor_leg.dialog.call_id.clone(),
        survivor_source: resolved.survivor_leg.transport.remote_addr.ip(),
        referrer_source: resolved.referrer_leg.transport.remote_addr.ip(),
        survivor_previous_sdp: resolved.survivor_leg.last_sdp.clone(),
        referrer_current_sdp: resolved.referrer_leg.last_sdp.clone(),
        colleague_shape,
        colleague_ingress,
        survivor_shape: session.party_shape(resolved.survivor_in_a_slot),
        survivor_ingress: session.party_ingress(resolved.survivor_in_a_slot),
        referrer_shape: session.party_shape(resolved.referrer_in_a_slot),
        referrer_ingress: session.party_ingress(resolved.referrer_in_a_slot),
        deadline: std::time::Instant::now() + wait + PEER_ADOPTION_MARGIN,
    })
}

/// Re-offer the caller's description on the target's engine call, sending
/// `sendrecv` whatever the caller's last direction was (the colleague is a new
/// party, not the one that was held), shaped for the colleague. In place: the
/// caller was told its ports and cannot be given others.
fn offer_for_colleague(
    state: &DispatcherState,
    plan: &PeerAdoptionPlan,
    resolved: &Resolved,
) -> Result<Vec<u8>, String> {
    let (Some(backend), Some(profiles)) = (
        state.rtpengine_set.as_ref(),
        state.rtpengine_profiles.as_ref(),
    ) else {
        return Err("no media engine".to_string());
    };
    let caller_sdp = resolved
        .survivor_leg
        .last_sdp
        .as_deref()
        .filter(|sdp| !sdp.is_empty())
        .ok_or("the caller's media description is not known")?;
    let caller_sdp = crate::b2bua::bridge::set_media_direction(
        caller_sdp,
        crate::b2bua::bridge::MediaDirection::SendRecv,
    );
    let mut flags = plan
        .colleague_shape
        .resolve(profiles)
        .ok_or_else(|| format!("unknown media profile '{}'", plan.colleague_shape.profile))?;
    plan.survivor_ingress
        .stamp_ingress(&mut flags, profiles, plan.survivor_source);
    flags.stamp_sip_call_id(&plan.survivor_sip_call_id);
    // The SDP this yields goes to the colleague, which keeps the numbers it has
    // agreed in its own dialog (RFC 3264 §8.3.2).
    flags.stamp_receiver_formats(
        resolved.colleague_leg.agreed_formats(),
        &resolved.colleague_leg.dialog.call_id,
    );
    crate::script::blocking::block_on_released(backend.reoffer_in_place(
        &plan.engine_call_id,
        &plan.survivor_tag,
        &caller_sdp,
        &flags,
    ))
    .map_err(|error| error.to_string())
}

/// Put the target's engine call back where it was before the colleague was
/// offered it: the caller's own description re-offered, shaped for the referrer,
/// and closed with the referrer's.
///
/// Not a target that is ending: its teardown deletes the engine call, and on an
/// engine whose re-offer is an offer (rtpengine, rtpproxy) putting it back
/// would make a new one that no call owns. A target that began to end while it
/// was being put back has the engine call deleted here, whichever came first.
fn restore_engine(state: &DispatcherState, target: &str, plan: &PeerAdoptionPlan) {
    #[cfg(test)]
    settle_race::reached("restore", state);
    if state.call_actors.is_ending(target) {
        drop_target_media(state, plan);
        return;
    }
    put_engine_back(state, plan);
    if state.call_actors.is_ending(target) {
        drop_target_media(state, plan);
    }
}

/// The target is ending: its media session and engine call go with it. Its
/// teardown looks the session up under its A-leg's Call-ID, which a swap that
/// was undone may have changed, and an offer made after the teardown deleted
/// the engine call may have made it again, so both are dropped here too. A
/// teardown that got there first leaves nothing to drop, and the engine
/// answers a second delete with an error and nothing else.
fn drop_target_media(state: &DispatcherState, plan: &PeerAdoptionPlan) {
    if let Some(sessions) = state.rtpengine_sessions.as_ref() {
        let ours = sessions
            .get(&plan.media_key)
            .is_some_and(|session| session.rtpengine_id() == plan.engine_call_id);
        if ours {
            sessions.remove(&plan.media_key);
        }
    }
    b2bua_transfer_rtpengine_delete(state, &plan.engine_call_id, &plan.engine_from_tag);
}

/// The two engine operations [`restore_engine`] runs.
fn put_engine_back(state: &DispatcherState, plan: &PeerAdoptionPlan) {
    let (Some(backend), Some(profiles)) = (
        state.rtpengine_set.as_ref(),
        state.rtpengine_profiles.as_ref(),
    ) else {
        return;
    };
    let (Some(previous), Some(current)) = (
        plan.survivor_previous_sdp.as_deref(),
        plan.referrer_current_sdp.as_deref(),
    ) else {
        warn!(
            engine_call = %plan.engine_call_id,
            "adopt_peer: no media description to put the target's engine call back to"
        );
        return;
    };
    let (Some(mut offer_flags), Some(mut answer_flags)) = (
        plan.referrer_shape.resolve(profiles),
        plan.survivor_shape.resolve(profiles),
    ) else {
        return;
    };
    plan.survivor_ingress
        .stamp_ingress(&mut offer_flags, profiles, plan.survivor_source);
    offer_flags.stamp_sip_call_id(&plan.survivor_sip_call_id);
    plan.referrer_ingress
        .stamp_ingress(&mut answer_flags, profiles, plan.referrer_source);
    let restored = crate::script::blocking::block_on_released(backend.reoffer(
        &plan.engine_call_id,
        &plan.survivor_tag,
        previous,
        &offer_flags,
    ))
    .and_then(|_| {
        crate::script::blocking::block_on_released(backend.answer(
            &plan.engine_call_id,
            &plan.survivor_tag,
            &plan.referrer_tag,
            current,
            &answer_flags,
        ))
    });
    if let Err(error) = restored {
        warn!(
            engine_call = %plan.engine_call_id,
            "adopt_peer: the target's engine call could not be put back: {error}"
        );
    }
}

/// The SIP Call-ID the target's channel is bound to now: its A-leg's.
fn channel_call_id(state: &DispatcherState, call_id: &str) -> Option<String> {
    state
        .call_actors
        .get_call(call_id)
        .map(|call| call.a_leg.dialog.call_id.clone())
}

/// Tell the target's channel the adoption failed and nothing moved.
fn report_failure(state: &DispatcherState, plan: &PeerAdoptionPlan, target: &str, status: u16) {
    if let Some(sip_call_id) = channel_call_id(state, target) {
        plan.bus.forward_channel_event(
            &sip_call_id,
            "ReplaceFailed",
            serde_json::json!({
                "status": status,
                "call_kept": true,
                "origin": "adopt",
            }),
        );
    }
}

/// The colleague's re-INVITE was answered `status_code` (a final response, or
/// the Timer B 408 siphon makes of none) on `call_id`'s dialog: settle the
/// adoption it belongs to. Nothing for any other re-INVITE.
///
/// 2xx with an answer: the engine learns the colleague's answer, the colleague
/// takes the referrer's slot on the target, and the engine call the colleague
/// came from is deleted. Anything else: the target's engine is put back, both
/// calls are released, and `ReplaceFailed` says nothing moved.
pub fn settle_adoption(
    state: &DispatcherState,
    call_id: &str,
    branch: &str,
    message: &SipMessage,
    response_source: SocketAddr,
) {
    let response_source = response_source.ip();
    let Some(status_code) = message.status_code() else {
        return;
    };
    if status_code < 200 {
        return;
    }
    // The claims stay on both calls until the adoption is settled or undone:
    // the colleague is being moved, and nothing else may touch either call.
    let Some(SettlingPeerAdoption {
        target,
        previous_offer,
        colleague_in_a_slot,
    }) = state
        .call_actors
        .begin_settling_peer_adoption(call_id, branch)
    else {
        return;
    };
    let answered = (200..300).contains(&status_code) && !message.body.is_empty();
    let Some(plan) = state.peer_adoptions.take(&target, call_id) else {
        // The sweep gave the adoption up: the target is the sweep's to put
        // back and release (it may be doing so right now), and only the
        // consultation call is this answer's. A colleague that took the
        // target's media after all is put back on its own call's; one that
        // refused it is still there.
        if answered {
            put_colleague_back(state, call_id, colleague_in_a_slot, previous_offer);
        }
        state.call_actors.release_peer_adoption(call_id, &target);
        state.peer_adoptions.forget_abandoned(call_id);
        return;
    };
    // Every way out below puts back what is to be put back before it releases
    // the claims: until then an offer on either call would be overwritten.
    if !answered {
        restore_engine(state, &target, &plan);
        release_claims(state, &target, call_id);
        let status = if (200..300).contains(&status_code) {
            488
        } else {
            status_code
        };
        report_failure(state, &plan, &target, status);
        warn!(
            target_call = %target,
            source_call = %call_id,
            status,
            "adopt_peer: the colleague did not take the caller's media, nothing moved"
        );
        return;
    }
    // The colleague accepted the caller's media, so it is on the target's
    // engine now. Anything that stops the move from here has to put it back.
    if !still_adoptable(state, &target, call_id, &plan) {
        warn!(
            target_call = %target,
            source_call = %call_id,
            "adopt_peer: a call changed while the colleague answered, putting it back"
        );
        restore_engine(state, &target, &plan);
        put_colleague_back(state, call_id, colleague_in_a_slot, previous_offer);
        release_claims(state, &target, call_id);
        report_failure(state, &plan, &target, 481);
        return;
    }
    #[cfg(test)]
    settle_race::reached("answer", state);
    let Some(rewritten) = answer_engine(state, &target, &plan, &message.body, response_source)
    else {
        put_colleague_back(state, call_id, colleague_in_a_slot, previous_offer);
        release_claims(state, &target, call_id);
        report_failure(state, &plan, &target, 488);
        return;
    };
    #[cfg(test)]
    settle_race::reached("commit", state);
    let survivor_sent = state
        .call_actors
        .clone_leg(&target, plan.survivor_in_a_slot)
        .and_then(|leg| leg.dialog.last_sent_sdp);
    match state.call_actors.complete_peer_adoption(
        &target,
        call_id,
        &plan.referrer_leg_id,
        &plan.colleague_leg_id,
    ) {
        Ok(swap) => finish(
            state,
            &target,
            call_id,
            &plan,
            swap,
            rewritten,
            survivor_sent,
        ),
        Err(failure) => {
            // Something left a call between the answer and the move.
            restore_engine(state, &target, &plan);
            match failure {
                PeerMoveFailure::TargetLost => {
                    put_colleague_back(state, call_id, colleague_in_a_slot, previous_offer)
                }
                PeerMoveFailure::SourceLost { stranded } => {
                    if let Some(referrer) = stranded {
                        end_orphaned_referrer(state, &target, &referrer);
                    }
                }
            }
            release_claims(state, &target, call_id);
            report_failure(state, &plan, &target, 481);
        }
    }
}

/// Both calls still hold the legs the plan moves, and neither is ending.
fn still_adoptable(
    state: &DispatcherState,
    target: &str,
    source: &str,
    plan: &PeerAdoptionPlan,
) -> bool {
    let answered = state.call_actors.get_call(target).is_some_and(|call| {
        call.state == crate::b2bua::actor::CallState::Answered && !call.teardown_claimed
    });
    answered
        && !state.call_actors.is_ending(source)
        && state
            .call_actors
            .slot_of_leg(target, &plan.referrer_leg_id)
            .is_some()
        && state
            .call_actors
            .slot_of_leg(target, &plan.survivor_leg_id)
            .is_some()
        && state
            .call_actors
            .slot_of_leg(source, &plan.colleague_leg_id)
            .is_some()
}

/// Give the engine the colleague's answer, under the tag the referrer's dialog
/// had. The result is the caller's description, which the caller is sent only
/// if it moved. `None` when the engine refused.
fn answer_engine(
    state: &DispatcherState,
    target: &str,
    plan: &PeerAdoptionPlan,
    answer: &[u8],
    colleague_source: IpAddr,
) -> Option<Vec<u8>> {
    let (Some(backend), Some(profiles)) = (
        state.rtpengine_set.as_ref(),
        state.rtpengine_profiles.as_ref(),
    ) else {
        return None;
    };
    let mut flags = plan.survivor_shape.resolve(profiles)?;
    plan.colleague_ingress
        .stamp_ingress(&mut flags, profiles, colleague_source);
    // The description this yields is offered to the caller, which keeps the
    // numbers it has agreed (RFC 3264 §8.3.2).
    if let Some(survivor) = state
        .call_actors
        .slot_of_leg(target, &plan.survivor_leg_id)
        .and_then(|in_a_slot| state.call_actors.clone_leg(target, in_a_slot))
    {
        flags.stamp_receiver_formats(survivor.agreed_formats(), &plan.survivor_sip_call_id);
    }
    match crate::script::blocking::block_on_released(backend.answer(
        &plan.engine_call_id,
        &plan.survivor_tag,
        &plan.referrer_tag,
        answer,
        &flags,
    )) {
        Ok(rewritten) => Some(rewritten),
        Err(error) => {
            warn!(
                engine_call = %plan.engine_call_id,
                "adopt_peer: the engine refused the colleague's answer: {error}"
            );
            restore_engine(state, target, plan);
            None
        }
    }
}

/// The colleague is on the target's media and the move did not happen: offer
/// it what it had before, so it is on its own call's media again. Not a
/// consultation call that is ending: its teardown ends the colleague.
fn put_colleague_back(
    state: &DispatcherState,
    source: &str,
    colleague_in_a_slot: bool,
    previous_offer: Option<Vec<u8>>,
) {
    if state.call_actors.is_ending(source) {
        return;
    }
    let Some(previous) = previous_offer else {
        warn!(source_call = %source, "adopt_peer: the colleague has no previous offer to be put back to");
        return;
    };
    let tracking = if colleague_in_a_slot {
        "reinvite:b2a"
    } else {
        "reinvite:a2b"
    };
    // Reserved under the claim, so no other INVITE starts on the colleague's
    // dialog once the claim is released and before this one is answered
    // (RFC 3261 §14.1); its final response clears the reservation.
    if !state
        .call_actors
        .reserve_reinvite_for_peer_adoption(source, colleague_in_a_slot)
    {
        warn!(source_call = %source, "adopt_peer: the colleague's dialog is not free to be put back on its own call's media");
        return;
    }
    if !b2bua_send_reinvite_on_leg(source, colleague_in_a_slot, previous, tracking, state) {
        state
            .call_actors
            .set_pending_reinvite(source, colleague_in_a_slot, false);
        warn!(source_call = %source, "adopt_peer: the colleague could not be put back on its own call's media");
    }
}

/// A referrer taken off the target that the target has no slot to give back
/// to (it ended as the move was undone): nobody else knows its dialog, so it
/// is ended here.
fn end_orphaned_referrer(state: &DispatcherState, target: &str, referrer: &Leg) {
    warn!(
        target_call = %target,
        referrer = %referrer.dialog.call_id,
        "adopt_peer: the target call ended as the move was undone, ending the referrer's dialog"
    );
    // The target's teardown cleared the names of the legs it had, and the
    // referrer's was not one of them.
    state.call_actors.forget_released_referrer(target, referrer);
    state.call_actors.retire_dialog(&referrer.dialog.call_id);
    if let Some(bye) = build_b2bua_bye(referrer, state) {
        send_or_hold_bye(target, referrer, bye, ByeSender::Dialog, state);
    }
}

/// The colleague has taken the referrer's slot: everything that follows it.
///
/// Nothing that waits on the media engine runs between the move and the
/// referrer being parked, or between the move and the target's media session
/// being re-keyed: a request in either dialog, or a teardown of the target,
/// finds what it looks for. The consultation call's engine call is deleted
/// last, with both claims still held.
fn finish(
    state: &DispatcherState,
    target: &str,
    source: &str,
    plan: &PeerAdoptionPlan,
    swap: PeerSwap,
    rewritten: Vec<u8>,
    survivor_sent: Option<Vec<u8>>,
) {
    // The referrer's dialog is its own now. It BYEs it after the final NOTIFY;
    // one that does not is sent a BYE 32 s after that NOTIFY. Parked before
    // the target forgets its name, so a BYE in it is always answered.
    let report_by = state
        .controller_refers
        .entries
        .get(target)
        .map(|record| record.deadline)
        .unwrap_or_else(|| {
            std::time::Instant::now()
                + std::time::Duration::from_secs(CONTROLLER_REFER_MAX_SECS.into())
        });
    pending_refer_leg_released(state, target, &swap.referrer);
    state.released_referrers.park(
        swap.referrer.clone(),
        target,
        report_by + RELEASED_REFERRER_BYE_WAIT,
    );
    state
        .call_actors
        .forget_released_referrer(target, &swap.referrer);

    // The consultation call's own engine call is of no use to the party that
    // is left on it. Taken out of the store first, deleted at the end: when
    // the colleague was its A-leg, its Call-ID is the target's A-leg now, and
    // names the target's session below.
    let doomed = state
        .rtpengine_sessions
        .as_ref()
        .and_then(|sessions| sessions.remove(&plan.source_media_key));
    // The target's media session, under the key of its A-leg now, naming the
    // colleague's shape and ingress where the referrer's was.
    follow_in_session(state, target, plan, &swap);
    // The consultation call's channel first: when the colleague was its A-leg,
    // the Call-ID that channel is bound to is the one the target's takes over.
    channel_follows(state, plan, source, &swap.source_previous_a_call_id);
    channel_follows(state, plan, target, &swap.target_previous_a_call_id);

    let y_channel = channel_call_id(state, source)
        .and_then(|sip_call_id| plan.bus.channel_id_for_sip_call_id(&sip_call_id));
    if let Some(sip_call_id) = channel_call_id(state, target) {
        plan.bus.forward_channel_event(
            &sip_call_id,
            "PeerReplaced",
            serde_json::json!({
                "target_sip_call_id": swap.colleague_call_id,
                "replaced_leg_released": false,
                "origin": "adopt",
                // The colleague joins the target's engine call in place;
                // siphon deletes no engine call a stream of this call runs on.
                "streams_ended": [],
                "from": { "call_actor_id": source, "channel": y_channel },
            }),
        );
    }
    info!(
        target_call = %target,
        source_call = %source,
        colleague = %swap.colleague_call_id,
        "adopt_peer: the colleague is the caller's peer, the referrer's dialog is parked"
    );
    #[cfg(test)]
    settle_race::reached("delete", state);
    if let Some(session) = doomed {
        b2bua_transfer_rtpengine_delete(state, session.rtpengine_id(), &session.from_tag);
    }
    // Everything the claims kept out has happened.
    release_claims(state, target, source);
    resume_survivor(state, target, plan, &rewritten, survivor_sent);
}

/// The caller hears the colleague. Its ports are unchanged on an engine that
/// re-offers in place, and it needs nothing then; one whose media moved is
/// told where, and a caller still held is taken off hold.
fn resume_survivor(
    state: &DispatcherState,
    target: &str,
    plan: &PeerAdoptionPlan,
    rewritten: &[u8],
    survivor_sent: Option<Vec<u8>>,
) {
    let parse = |bytes: &[u8]| std::str::from_utf8(bytes).ok().map(SdpBody::parse);
    let moved = match (survivor_sent.as_deref().and_then(parse), parse(rewritten)) {
        (Some(before), Some(after)) => media_moved(&before, &after),
        _ => false,
    };
    let offer = if moved {
        Some(rewritten.to_vec())
    } else {
        survivor_sent.as_deref().and_then(sendrecv_offer)
    };
    let Some(offer) = offer else {
        return;
    };
    match reoffer_leg(state, target, plan.survivor_in_a_slot, Some(offer)) {
        Ok(Reoffered::Sent { .. }) => {
            info!(call_id = %target, moved, "adopt_peer: the caller is re-INVITEd onto the colleague's media")
        }
        Ok(Reoffered::Crossing) => {
            warn!(call_id = %target, "adopt_peer: an INVITE toward the caller is in progress, not re-INVITEing it")
        }
        Err(refusal) => {
            warn!(call_id = %target, "adopt_peer: the caller could not be re-INVITEd: {refusal}")
        }
    }
}

/// Record what the move did to the target's media session: the key follows its
/// A-leg, the colleague is shaped and pinned where the referrer was, and the
/// engine call's parties are the caller and the colleague.
///
/// A target that is ending took its session out under the key it read; one
/// that began to end before the key moved did not find it, and the session
/// is deleted here, as the teardown would have.
fn follow_in_session(
    state: &DispatcherState,
    target: &str,
    plan: &PeerAdoptionPlan,
    swap: &PeerSwap,
) {
    let Some(sessions) = state.rtpengine_sessions.as_ref() else {
        return;
    };
    let Some(mut session) = sessions.get(&plan.media_key) else {
        return;
    };
    let mut sides = session.bridge_sides.clone().unwrap_or_else(|| BridgeSides {
        anchor: session.party_shape(true),
        peer: session.party_shape(false),
        anchor_ingress: session.party_ingress(true),
        peer_ingress: session.party_ingress(false),
    });
    if plan.referrer_in_a_slot {
        sides.anchor = plan.colleague_shape.clone();
        sides.anchor_ingress = plan.colleague_ingress.clone();
    } else {
        sides.peer = plan.colleague_shape.clone();
        sides.peer_ingress = plan.colleague_ingress.clone();
    }
    session.bridge_sides = Some(sides);
    if swap.target_previous_a_call_id != swap.target_a_call_id {
        sessions.remove(&plan.media_key);
        session.call_id = swap.target_a_call_id.clone();
    }
    session.rtpengine_call_id = plan.engine_call_id.clone();
    sessions.insert(session);
    // The tags are the engine's, not the dialogs': the caller's, and the
    // colleague's under the one the referrer's dialog had.
    let key = &swap.target_a_call_id;
    sessions.record_parties(
        key,
        &plan.engine_call_id,
        &[
            (&plan.survivor_sip_call_id, Some(&plan.survivor_tag)),
            (&swap.colleague_call_id, Some(&plan.referrer_tag)),
        ],
    );
    // The key moved, and a teardown that read the old one has missed it.
    if state.call_actors.is_ending(target) {
        if let Some(session) = sessions.remove(key) {
            b2bua_transfer_rtpengine_delete(state, session.rtpengine_id(), &session.from_tag);
        }
    }
}

/// The channel of `call_id` follows its call to the A-leg's new Call-ID.
fn channel_follows(
    state: &DispatcherState,
    plan: &PeerAdoptionPlan,
    call_id: &str,
    previous: &str,
) {
    channel_follows_a_leg(&plan.bus, state, call_id, previous);
}

/// A request that would renegotiate the media of a call a colleague is being
/// moved onto or off (a re-INVITE, an UPDATE with an offer) is glare, and is
/// answered `491 Request Pending` (RFC 3261 §14.2, RFC 3311 §5.2): its sender
/// retries when the move is over. `true` when it was answered here.
pub fn refuse_during_peer_adoption(
    inbound: &InboundMessage,
    message: &SipMessage,
    call_id: &str,
    state: &DispatcherState,
) -> bool {
    if !state.call_actors.in_peer_adoption(call_id) {
        return false;
    }
    debug!(
        call_id = %call_id,
        "B2BUA: rejecting an offer with 491, a peer is being adopted on this call"
    );
    let response = build_response(
        message,
        491,
        "Request Pending",
        state.identity.load().server.as_deref(),
        &[],
    );
    send_message_from(
        response,
        inbound.transport,
        inbound.remote_addr,
        inbound.connection_id,
        Some(inbound.local_addr),
        state,
    );
    true
}

/// The sweep: end an adoption whose colleague never answered, or whose call has
/// gone, putting back what is still there. Driven from the 500 ms tick.
pub fn check_peer_adoptions(state: &DispatcherState) {
    check_peer_adoptions_at(state, std::time::Instant::now());
}

/// [`check_peer_adoptions`] as of `now`.
pub fn check_peer_adoptions_at(state: &DispatcherState, now: std::time::Instant) {
    let abandoned = state
        .peer_adoptions
        .take_abandoned(now, |call_id| state.call_actors.get_call(call_id).is_some());
    for (target, plan) in abandoned {
        let target_here = state.call_actors.get_call(&target).is_some();
        let source_here = state.call_actors.get_call(&plan.source_call_id).is_some();
        warn!(
            target_call = %target,
            source_call = %plan.source_call_id,
            target_here,
            source_here,
            "adopt_peer: the colleague never answered, or a call ended, giving the adoption up"
        );
        // The colleague's re-INVITE may still be out (it said 100 Trying, and
        // its transaction waits for a final response with no timer of its
        // own), or its answer be settled right now: the target is put back
        // and released here, and the consultation call stays claimed for
        // that answer, which releases it (or LATE_ANSWER_WAIT does).
        let waiting = source_here
            && state
                .call_actors
                .abandon_peer_adoption_source(&plan.source_call_id, &target, now);
        restore_engine(state, &target, &plan);
        if waiting {
            state
                .call_actors
                .release_peer_adoption(&target, &plan.source_call_id);
            state.peer_adoptions.abandon(&plan.source_call_id);
        } else {
            release_claims(state, &target, &plan.source_call_id);
        }
        if target_here {
            report_failure(state, &plan, &target, 408);
        }
    }
    // A colleague that has not answered by LATE_ANSWER_WAIT after the
    // adoption was given up is taken not to.
    // (Nothing can have waited that long on a clock younger than it.)
    let Some(cutoff) = now.checked_sub(LATE_ANSWER_WAIT) else {
        return;
    };
    for source in state.peer_adoptions.abandoned_sources() {
        if state.call_actors.expire_abandoned_source(&source, cutoff) {
            state.peer_adoptions.forget_abandoned(&source);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_carries_the_token_a_controller_branches_on() {
        let refusal = refused("busy", "a call is not free to adopt: transfer");
        assert_eq!(
            refusal,
            PeerAdoptionRefusal::InvalidState {
                token: "busy",
                detail: "a call is not free to adopt: transfer".to_string(),
            }
        );
    }
}
