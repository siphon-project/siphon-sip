//! The two ends of an RFC 3261 §14.1 `491 Request Pending` on a bridge.
//!
//! * **A bridge's own re-INVITE answered `491`** (its `offer` to the peer, or
//!   its `answer` to the anchor) is sent again after the §14.1 wait
//!   ([`glare_retry_delay`]), up to [`GLARE_RETRIES`] times, before the bridge
//!   is reported failed. The far side is often siphon itself, refusing because
//!   the leg the re-INVITE is for was a moment from ACKed.
//! * **That refusal, on the receiving side**: a re-INVITE whose only obstacle
//!   is that siphon has not yet sent the ACK for the target leg's 2xx is held
//!   until it has, and then handled as if it had just arrived, instead of
//!   being answered `491`. It is answered `491` after all when the ACK does
//!   not come within [`HELD_REINVITE_TIMEOUT`], so no re-INVITE is ever left
//!   unanswered.
//!
//! Both are deadlines kept in a table and acted on by the dispatcher's 100 ms
//! sweep ([`sweep_bridge_glare`]), the way the B2BUA's other call deadlines are,
//! so nothing blocks and no task is spawned per call. Both tables drain: an
//! entry goes when it is acted on, and one whose call or bridge has gone is
//! dropped by the next sweep.

use crate::b2bua::bridge::BridgeStage;
use crate::dispatcher::*;
use std::time::{Duration, Instant};

/// How long a re-INVITE is held for the ACK of the target leg's 2xx before it
/// is answered `491` after all. The ACK it waits for is siphon's own, normally
/// sent within a round trip of the 2xx; the bound only covers an ACK that is
/// lost or never owed, so the originator still gets its answer well inside its
/// INVITE transaction (Timer B, 32 s) and retries on the §14.1 wait.
pub const HELD_REINVITE_TIMEOUT: Duration = Duration::from_secs(2);

/// Identity of the call store of `state`: the tables are process-wide, and a
/// sweep may only act on the entries of its own store.
fn store_identity(state: &DispatcherState) -> usize {
    Arc::as_ptr(&state.call_actors) as usize
}

/// A bridge re-INVITE answered `491`: how often, and when it goes again.
struct BridgeRetry {
    /// The tracking target the re-INVITE is sent under
    /// ([`BRIDGE_TRACKING_OFFER`] / [`BRIDGE_TRACKING_ANSWER`]).
    tracking: &'static str,
    /// The bridge stage it is sent in: the retry is dropped once the bridge is
    /// past it or gone.
    stage: BridgeStage,
    /// Retries sent so far.
    attempts: u32,
    /// When the next one goes; `None` while one is outstanding.
    due: Option<Instant>,
}

fn bridge_retries() -> &'static dashmap::DashMap<(usize, String), BridgeRetry> {
    static RETRIES: std::sync::OnceLock<dashmap::DashMap<(usize, String), BridgeRetry>> =
        std::sync::OnceLock::new();
    RETRIES.get_or_init(dashmap::DashMap::new)
}

/// A re-INVITE held for the ACK of its target leg's 2xx.
struct HeldReinvite {
    inbound: InboundMessage,
    message: SipMessage,
    /// Its top Via branch, so a retransmission of it is absorbed.
    branch: String,
    /// When it is answered `491` after all.
    deadline: Instant,
}

/// Keyed by store, call and whether the re-INVITE came from the A-leg.
fn held_reinvites() -> &'static dashmap::DashMap<(usize, String, bool), HeldReinvite> {
    static HELD: std::sync::OnceLock<dashmap::DashMap<(usize, String, bool), HeldReinvite>> =
        std::sync::OnceLock::new();
    HELD.get_or_init(dashmap::DashMap::new)
}

/// The bridge stage a re-INVITE sent under `tracking` belongs to, and the
/// stage name a failure of it reports.
fn stage_of(tracking: &str) -> Option<(&'static str, BridgeStage, &'static str)> {
    match tracking {
        BRIDGE_TRACKING_OFFER => Some((
            BRIDGE_TRACKING_OFFER,
            BridgeStage::OfferingPeer,
            "offering_peer",
        )),
        BRIDGE_TRACKING_ANSWER => Some((
            BRIDGE_TRACKING_ANSWER,
            BridgeStage::OfferingAnchor,
            "offering_anchor",
        )),
        _ => None,
    }
}

/// A bridge re-INVITE on `call_id`, sent under `tracking`, was answered `491`:
/// arrange to send it again after the RFC 3261 §14.1 wait. `false` when it
/// may not be (the retries are spent, or the bridge is no longer at that
/// stage), and the caller fails the bridge as for any other refusal.
pub fn schedule_bridge_glare_retry(call_id: &str, tracking: &str, state: &DispatcherState) -> bool {
    schedule_bridge_glare_retry_at(call_id, tracking, state, Instant::now())
}

/// [`schedule_bridge_glare_retry`] as of `now`.
pub fn schedule_bridge_glare_retry_at(
    call_id: &str,
    tracking: &str,
    state: &DispatcherState,
    now: Instant,
) -> bool {
    let Some((tracking, stage, stage_name)) = stage_of(tracking) else {
        return false;
    };
    let Some(call) = state.call_actors.get_call(call_id) else {
        return false;
    };
    if call.bridge.as_ref().map(|bridge| bridge.stage) != Some(stage) {
        return false;
    }
    // A bridged leg is the A-leg of its own call: siphon chose its Call-ID
    // only when it placed the call itself.
    let owns_call_id = call.originated;
    drop(call);
    let key = (store_identity(state), call_id.to_string());
    let mut entry = bridge_retries().entry(key).or_insert(BridgeRetry {
        tracking,
        stage,
        attempts: 0,
        due: None,
    });
    if entry.stage != stage {
        // A retry left over from the other stage of the same bridge.
        *entry = BridgeRetry {
            tracking,
            stage,
            attempts: 0,
            due: None,
        };
    }
    if entry.attempts >= GLARE_RETRIES {
        drop(entry);
        bridge_retries().remove(&(store_identity(state), call_id.to_string()));
        warn!(
            %call_id,
            stage = stage_name,
            attempts = GLARE_RETRIES,
            "B2BUA bridge: re-INVITE answered 491 Request Pending again, retries spent"
        );
        return false;
    }
    let delay = glare_retry_delay(owns_call_id);
    entry.due = Some(now + delay);
    let attempt = entry.attempts + 1;
    drop(entry);
    info!(
        %call_id,
        stage = stage_name,
        attempt,
        delay_ms = delay.as_millis() as u64,
        "B2BUA bridge: re-INVITE answered 491 Request Pending, sending it again after the RFC 3261 §14.1 wait"
    );
    true
}

/// Forget the retries of a bridge that formed or failed.
pub fn forget_bridge_glare_retry(call_id: &str, state: &DispatcherState) {
    bridge_retries().remove(&(store_identity(state), call_id.to_string()));
}

/// Hold the re-INVITE `message` on `call_id` for the ACK of its target leg's
/// 2xx, instead of answering it `491`. `false` when one from the same side is
/// already held: that is a second offer while the first is unanswered, the
/// glare §14.1 is for, and the caller answers it `491`. A retransmission of the
/// held one is absorbed (`true`).
pub fn hold_reinvite_for_ack(
    call_id: &str,
    from_a_leg: bool,
    inbound: &InboundMessage,
    message: &SipMessage,
    state: &DispatcherState,
) -> bool {
    hold_reinvite_for_ack_at(call_id, from_a_leg, inbound, message, state, Instant::now())
}

/// [`hold_reinvite_for_ack`] as of `now`.
pub fn hold_reinvite_for_ack_at(
    call_id: &str,
    from_a_leg: bool,
    inbound: &InboundMessage,
    message: &SipMessage,
    state: &DispatcherState,
    now: Instant,
) -> bool {
    let branch = top_via_branch(message).unwrap_or_default();
    let key = (store_identity(state), call_id.to_string(), from_a_leg);
    match held_reinvites().entry(key) {
        dashmap::mapref::entry::Entry::Occupied(held) => {
            // The same request again (UDP retransmission) is absorbed; a
            // different one is a second offer while the first is pending.
            !branch.is_empty() && held.get().branch == branch
        }
        dashmap::mapref::entry::Entry::Vacant(slot) => {
            slot.insert(HeldReinvite {
                inbound: inbound.clone(),
                message: message.clone(),
                branch,
                deadline: now + HELD_REINVITE_TIMEOUT,
            });
            info!(
                %call_id,
                from_a_leg,
                "B2BUA: holding re-INVITE until the target leg's ACK is sent, instead of 491"
            );
            // A provisional stops the originator retransmitting it over UDP
            // while it waits (RFC 3261 §17.2.1).
            let trying = build_response(
                message,
                100,
                "Trying",
                state.identity.load().server.as_deref(),
                &[],
            );
            send_message_from(
                trying,
                inbound.transport,
                inbound.remote_addr,
                inbound.connection_id,
                Some(inbound.local_addr),
                state,
            );
            true
        }
    }
}

fn top_via_branch(message: &SipMessage) -> Option<String> {
    let via = message.headers.get("Via")?;
    via.split(';').find_map(|parameter| {
        let (name, value) = parameter.trim().split_once('=')?;
        name.trim()
            .eq_ignore_ascii_case("branch")
            .then(|| value.trim().to_string())
    })
}

/// Whether the leg a re-INVITE from `from_a_leg` is for has been ACKed:
/// the winning B-leg for one from the A-leg, the A-leg otherwise, read as the
/// re-INVITE handler reads it (no winning B-leg is not ACKed, so such a hold
/// ends in its 491 rather than being handled and held again). A call that
/// is gone counts as settled, so the held re-INVITE goes back through the
/// handler and is answered there (481).
fn target_acked(call_id: &str, from_a_leg: bool, state: &DispatcherState) -> bool {
    let Some(call) = state.call_actors.get_call(call_id) else {
        return true;
    };
    if from_a_leg {
        call.winning_b_leg()
            .map(|leg| leg.initial_acked)
            .unwrap_or(false)
    } else {
        call.a_leg.initial_acked
    }
}

/// Act on every due bridge retry and held re-INVITE. Run with the dispatcher's
/// 100 ms sweep.
pub fn sweep_bridge_glare(state: &DispatcherState) {
    sweep_bridge_glare_at(state, Instant::now());
}

/// [`sweep_bridge_glare`] as of `now`.
pub fn sweep_bridge_glare_at(state: &DispatcherState, now: Instant) {
    let store = store_identity(state);
    fire_bridge_retries(state, store, now);
    release_held_reinvites(state, store, now);
}

fn fire_bridge_retries(state: &DispatcherState, store: usize, now: Instant) {
    let mut due: Vec<(String, &'static str, BridgeStage, u32)> = Vec::new();
    bridge_retries().retain(|(entry_store, call_id), retry| {
        if *entry_store != store {
            return true;
        }
        // The bridge formed, failed or moved on: nothing is left to retry.
        let current = state.call_actors.bridge(call_id).map(|bridge| bridge.stage);
        if current != Some(retry.stage) {
            return false;
        }
        if retry.due.is_some_and(|when| when <= now) {
            retry.due = None;
            retry.attempts += 1;
            due.push((call_id.clone(), retry.tracking, retry.stage, retry.attempts));
        }
        true
    });
    for (call_id, tracking, stage, attempt) in due {
        let Some(offer) = state
            .call_actors
            .bridge(&call_id)
            .filter(|bridge| bridge.stage == stage)
            .map(|bridge| bridge.last_local_offer)
        else {
            continue;
        };
        let stage_name = stage_of(tracking).map_or("", |(_, _, name)| name);
        info!(
            %call_id,
            stage = stage_name,
            attempt,
            "B2BUA bridge: sending the re-INVITE answered 491 again"
        );
        if !b2bua_send_reinvite_on_leg(&call_id, true, offer, tracking, state) {
            forget_bridge_glare_retry(&call_id, state);
            bridge_fail(&call_id, stage_name, 491, state);
        }
    }
}

fn release_held_reinvites(state: &DispatcherState, store: usize, now: Instant) {
    let mut ready: Vec<(String, bool, HeldReinvite)> = Vec::new();
    let keys: Vec<(usize, String, bool)> = held_reinvites()
        .iter()
        .filter(|entry| entry.key().0 == store)
        .map(|entry| entry.key().clone())
        .collect();
    for key in keys {
        let acked = target_acked(&key.1, key.2, state);
        let expired = held_reinvites()
            .get(&key)
            .is_some_and(|held| held.deadline <= now);
        if acked {
            if let Some((_, held)) = held_reinvites().remove(&key) {
                ready.push((key.1.clone(), true, held));
            }
        } else if expired {
            if let Some((_, held)) = held_reinvites().remove(&key) {
                ready.push((key.1.clone(), false, held));
            }
        }
    }
    for (call_id, acked, held) in ready {
        if acked {
            info!(
                %call_id,
                "B2BUA: the target leg is ACKed, handling the held re-INVITE"
            );
            handle_b2bua_reinvite(held.inbound, held.message, state);
        } else {
            info!(
                %call_id,
                "B2BUA: no ACK for the target leg in time, answering the held re-INVITE 491"
            );
            let response = build_response(
                &held.message,
                491,
                "Request Pending",
                state.identity.load().server.as_deref(),
                &[],
            );
            send_message_from(
                response,
                held.inbound.transport,
                held.inbound.remote_addr,
                held.inbound.connection_id,
                Some(held.inbound.local_addr),
                state,
            );
        }
    }
}

/// How many bridge retries and held re-INVITEs `state`'s store has pending.
#[cfg(test)]
pub fn pending_bridge_glare(state: &DispatcherState) -> (usize, usize) {
    let store = store_identity(state);
    (
        bridge_retries()
            .iter()
            .filter(|entry| entry.key().0 == store)
            .count(),
        held_reinvites()
            .iter()
            .filter(|entry| entry.key().0 == store)
            .count(),
    )
}
