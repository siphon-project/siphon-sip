//! The store side of `adopt_peer`: finding a leg by its id, and the claim two
//! calls hold while a colleague is moved from one onto the other.

use std::net::SocketAddr;

use super::*;

impl CallActorStore {
    /// Claim `target` and `source` for a peer adoption, or say why not: the
    /// first thing in flight on either (`busy_for_repair`), `call-gone`, or
    /// `not-answered`. Each call is claimed under its own lock and never both
    /// at once, so the claim of the second is undone when it fails.
    pub fn claim_peer_adoption(
        &self,
        target: &str,
        source: &str,
        deadline: Instant,
    ) -> Result<(), &'static str> {
        {
            let mut call = self.calls.get_mut(target).ok_or("call-gone")?;
            Self::quiet_and_answered(&call)?;
            call.peer_adoption = Some(PeerAdoptionClaim {
                counterpart: source.to_string(),
                deadline,
                role: PeerAdoptionRole::Target,
            });
        }
        let claimed = match self.calls.get_mut(source) {
            Some(mut call) => Self::quiet_and_answered(&call).map(|()| {
                call.peer_adoption = Some(PeerAdoptionClaim {
                    counterpart: target.to_string(),
                    deadline,
                    role: PeerAdoptionRole::Source {
                        branch: String::new(),
                        previous_offer: None,
                        colleague_in_a_slot: false,
                        abandoned_at: None,
                    },
                });
            }),
            None => Err("call-gone"),
        };
        if claimed.is_err() {
            self.release_peer_adoption(target, source);
        }
        claimed
    }

    fn quiet_and_answered(call: &CallActor) -> Result<(), &'static str> {
        if call.state != CallState::Answered || call.winner.is_none() || call.teardown_claimed {
            return Err("not-answered");
        }
        call.busy_for_repair().map_or(Ok(()), Err)
    }

    /// Record the re-INVITE that offers the colleague the target's media: its
    /// Via branch, which its final response is matched to, and the offer the
    /// colleague had before it.
    pub fn set_peer_adoption_branch(
        &self,
        source: &str,
        branch: &str,
        previous_offer: Option<Vec<u8>>,
        colleague_in_a_slot: bool,
    ) {
        if let Some(mut call) = self.calls.get_mut(source) {
            if let Some(claim) = call.peer_adoption.as_mut() {
                claim.role = PeerAdoptionRole::Source {
                    branch: branch.to_string(),
                    previous_offer,
                    colleague_in_a_slot,
                    abandoned_at: None,
                };
            }
        }
    }

    /// Whether `branch` is the colleague's re-INVITE of an adoption on `call_id`:
    /// its answer is the colleague's, not the call's media session's.
    pub fn is_peer_adoption_branch(&self, call_id: &str, branch: &str) -> bool {
        self.calls.get(call_id).is_some_and(|call| {
            matches!(
                call.peer_adoption.as_ref().map(|claim| &claim.role),
                Some(PeerAdoptionRole::Source { branch: kept, .. }) if kept == branch
            )
        })
    }

    /// The colleague's re-INVITE `branch` has its final response: the target
    /// call and what the colleague was sent before. The claim itself stays,
    /// with no branch to match, until the adoption is settled or undone, so
    /// nothing else repairs, bridges or re-INVITEs the consultation call
    /// while the colleague is moved. `None` for any other branch (including a
    /// retransmission of a final response already taken).
    pub fn begin_settling_peer_adoption(
        &self,
        source: &str,
        branch: &str,
    ) -> Option<SettlingPeerAdoption> {
        let mut call = self.calls.get_mut(source)?;
        let claim = call.peer_adoption.as_mut()?;
        let PeerAdoptionRole::Source {
            branch: kept,
            previous_offer,
            colleague_in_a_slot,
            ..
        } = &mut claim.role
        else {
            return None;
        };
        if kept != branch {
            return None;
        }
        kept.clear();
        let previous = previous_offer.take();
        Some(SettlingPeerAdoption {
            target: claim.counterpart.clone(),
            previous_offer: previous,
            colleague_in_a_slot: *colleague_in_a_slot,
        })
    }

    /// The sweep gives up the adoption of `target`: keep `source`'s claim as
    /// abandoned at `now`, for the colleague's final response to settle (its
    /// re-INVITE may still be out, or its answer being settled right now) or
    /// [`Self::expire_abandoned_source`] to release. `false` when `source`
    /// holds no claim of this adoption, and there is nothing to release.
    pub fn abandon_peer_adoption_source(&self, source: &str, target: &str, now: Instant) -> bool {
        let Some(mut call) = self.calls.get_mut(source) else {
            return false;
        };
        let Some(claim) = call.peer_adoption.as_mut() else {
            return false;
        };
        if claim.counterpart != target {
            return false;
        }
        match &mut claim.role {
            PeerAdoptionRole::Source { abandoned_at, .. } => {
                *abandoned_at = Some(now);
                true
            }
            PeerAdoptionRole::Target => false,
        }
    }

    /// Release `source`'s abandoned claim once it was abandoned at or before
    /// `cutoff`: the colleague never answered. `true` when nothing is left to
    /// wait for on `source` (released now, or already gone, settled or taken
    /// by something else), `false` while it is still waiting.
    pub fn expire_abandoned_source(&self, source: &str, cutoff: Instant) -> bool {
        let Some(mut call) = self.calls.get_mut(source) else {
            return true;
        };
        let abandoned_at = match call.peer_adoption.as_ref().map(|claim| &claim.role) {
            Some(PeerAdoptionRole::Source {
                abandoned_at: Some(at),
                ..
            }) => *at,
            _ => return true,
        };
        if abandoned_at <= cutoff {
            call.peer_adoption = None;
            true
        } else {
            false
        }
    }

    /// Whether `call_id` is being torn down, or is no longer there.
    pub fn is_ending(&self, call_id: &str) -> bool {
        self.calls
            .get(call_id)
            .is_none_or(|call| call.teardown_claimed || call.state == CallState::Terminated)
    }

    /// Drop `call_id`'s peer-adoption claim, if it is the one shared with
    /// `counterpart`: a claim a newer adoption took since is left alone.
    /// Idempotent.
    pub fn release_peer_adoption(&self, call_id: &str, counterpart: &str) {
        if let Some(mut call) = self.calls.get_mut(call_id) {
            if call
                .peer_adoption
                .as_ref()
                .is_some_and(|claim| claim.counterpart == counterpart)
            {
                call.peer_adoption = None;
            }
        }
    }

    /// Reserve the re-INVITE an adoption sends on `call_id`'s leg while it
    /// holds the claim (which refuses every other reservation), so the
    /// reservation outlives the claim until the re-INVITE's final response
    /// clears it. `false` when the leg is gone or already reserved.
    pub fn reserve_reinvite_for_peer_adoption(&self, call_id: &str, on_a_leg: bool) -> bool {
        let Some(mut call) = self.calls.get_mut(call_id) else {
            return false;
        };
        let leg = if on_a_leg {
            Some(&mut call.a_leg)
        } else {
            call.winner.and_then(|index| call.b_legs.get_mut(index))
        };
        match leg {
            Some(leg) if !leg.pending_reinvite => {
                leg.pending_reinvite = true;
                true
            }
            _ => false,
        }
    }

    /// Whether `call_id` holds a peer-adoption claim.
    pub fn in_peer_adoption(&self, call_id: &str) -> bool {
        self.calls
            .get(call_id)
            .is_some_and(|call| call.peer_adoption.is_some())
    }

    /// Move the colleague `colleague_leg_id` of `source` into the slot of the
    /// referrer `referrer_leg_id` of `target`. Both claims stay: the caller
    /// releases them once everything that follows the move is done.
    ///
    /// - **Target** takes the colleague in the referrer's slot first. The
    ///   referrer's dialog is handed back unended, and its Call-ID is still the
    ///   target's in the registry, so the dialog stays routable until the
    ///   caller has parked it ([`Self::forget_released_referrer`]).
    /// - **Source** then gives the colleague up: its dialog leaves (its
    ///   Call-ID and branch are the target's now, so nothing here is retired or
    ///   remembered as terminated), and when the colleague was the A-leg the
    ///   other party takes the A-leg slot. No winner is left, as on any call
    ///   down to one leg. The colleague's dialog watch goes with it.
    ///
    /// Each call is locked on its own, never both at once, and each is checked
    /// under its lock: a call being torn down is neither moved onto nor off.
    /// The colleague's dialog is registered on the target before the source
    /// lets it go, so a request in it is never routed to no call. The target
    /// goes first because it is the one that can be undone: until the source
    /// has let the colleague go, the target's change is put back, and a
    /// colleague whose source is lost is the source's teardown's to end.
    pub fn complete_peer_adoption(
        &self,
        target: &str,
        source: &str,
        referrer_leg_id: &str,
        colleague_leg_id: &str,
    ) -> Result<PeerSwap, PeerMoveFailure> {
        // The colleague as the source has it now.
        let colleague = {
            let call = self
                .calls
                .get(source)
                .ok_or(PeerMoveFailure::SourceLost { stranded: None })?;
            if call.teardown_claimed || call.state != CallState::Answered {
                return Err(PeerMoveFailure::SourceLost { stranded: None });
            }
            let in_slot = |leg: &Leg| leg.id.0 == colleague_leg_id;
            let winner_leg = call.winner.and_then(|index| call.b_legs.get(index));
            if in_slot(&call.a_leg) {
                call.a_leg.clone()
            } else {
                match winner_leg {
                    Some(leg) if in_slot(leg) => leg.clone(),
                    _ => return Err(PeerMoveFailure::SourceLost { stranded: None }),
                }
            }
        };
        let colleague_call_id = colleague.dialog.call_id.clone();
        let colleague_branch = colleague.branch.clone();

        // 1. The target takes the colleague in the referrer's slot.
        let (referrer, referrer_in_a_slot, target_previous, previous_local_addr) = {
            let mut call = self
                .calls
                .get_mut(target)
                .ok_or(PeerMoveFailure::TargetLost)?;
            if call.teardown_claimed
                || call.state != CallState::Answered
                || call.peer_adoption.is_none()
            {
                return Err(PeerMoveFailure::TargetLost);
            }
            let target_previous = call.a_leg.dialog.call_id.clone();
            let previous_local_addr = call.a_leg_local_addr;
            let referrer_in_a_slot = if call.a_leg.id.0 == referrer_leg_id {
                true
            } else if call
                .winner
                .and_then(|index| call.b_legs.get(index))
                .is_some_and(|leg| leg.id.0 == referrer_leg_id)
            {
                false
            } else {
                return Err(PeerMoveFailure::TargetLost);
            };
            let referrer = if referrer_in_a_slot {
                call.a_leg_local_addr = colleague.transport.local_addr;
                std::mem::replace(&mut call.a_leg, colleague.clone())
            } else {
                let Some(slot) = call.winner.and_then(|index| call.b_legs.get_mut(index)) else {
                    return Err(PeerMoveFailure::TargetLost);
                };
                std::mem::replace(slot, colleague.clone())
            };
            (
                referrer,
                referrer_in_a_slot,
                target_previous,
                previous_local_addr,
            )
        };

        #[cfg(test)]
        move_race::reached("target-taken", self);

        // 2. The source gives the colleague up.
        let side = if referrer_in_a_slot {
            LegSide::A
        } else {
            LegSide::B
        };
        let taken = {
            let Some(mut call) = self.calls.get_mut(source) else {
                return Err(self.put_referrer_back(
                    target,
                    colleague_leg_id,
                    referrer,
                    referrer_in_a_slot,
                    previous_local_addr,
                ));
            };
            let colleague_in_a_slot = call.a_leg.id.0 == colleague_leg_id;
            let winner = call.winner;
            let winner_is_colleague = winner
                .and_then(|index| call.b_legs.get(index))
                .is_some_and(|leg| leg.id.0 == colleague_leg_id);
            if call.teardown_claimed
                || call.state != CallState::Answered
                || (!colleague_in_a_slot && !winner_is_colleague)
            {
                drop(call);
                return Err(self.put_referrer_back(
                    target,
                    colleague_leg_id,
                    referrer,
                    referrer_in_a_slot,
                    previous_local_addr,
                ));
            }
            let Some(winner) = winner else {
                drop(call);
                return Err(self.put_referrer_back(
                    target,
                    colleague_leg_id,
                    referrer,
                    referrer_in_a_slot,
                    previous_local_addr,
                ));
            };
            call.shutdown_actors();
            let source_previous = call.a_leg.dialog.call_id.clone();
            let mut legs = std::mem::take(&mut call.b_legs);
            call.b_leg_status.clear();
            call.b_leg_handles.clear();
            call.winner = None;
            let moved = legs.remove(winner);
            if colleague_in_a_slot {
                // The other party stays, as the caller of what is left.
                call.a_leg_local_addr = moved.transport.local_addr;
                call.a_leg = moved;
            }
            let watch = call
                .dialog_watches
                .iter()
                .position(|watch| watch.leg_id == colleague_leg_id)
                .map(|index| call.dialog_watches.remove(index));
            publish_dialog_states(call.end_orphaned_dialogs());
            // The colleague's dialog is the target's before the source lets go
            // of its name (registry only: no call is read).
            self.registry
                .register_call_id(&colleague_call_id, target, side);
            self.registry.register_branch(&colleague_branch, target);
            // The colleague's completed re-INVITEs (the move's own among them)
            // go with it: a retransmission of their 2xx, whose ACK was lost, is
            // ACKed from what they completed (RFC 3261 §13.2.2.4).
            let (carried, legs): (Vec<Leg>, Vec<Leg>) = legs.into_iter().partition(|leg| {
                leg.dialog.call_id == colleague_call_id
                    && leg
                        .dialog
                        .target_uri
                        .as_deref()
                        .is_some_and(|marker| marker.starts_with("reinvite_done:"))
            });
            for leg in &carried {
                self.registry.register_branch(&leg.branch, target);
            }
            // The party left takes the A-leg's name under the same lock: once
            // it is released the source's teardown can remove the call, and a
            // name registered after that would outlive it.
            if call.a_leg.dialog.call_id != source_previous {
                self.registry
                    .register_call_id(&call.a_leg.dialog.call_id, source, LegSide::A);
            }
            (
                watch,
                source_previous,
                call.a_leg.dialog.call_id.clone(),
                legs,
                carried,
            )
        };
        let (watch, source_previous, source_now, dropped, carried) = taken;
        #[cfg(test)]
        move_race::reached("source-released", self);
        self.registry.remove_call_id(&colleague_call_id, source);
        for leg in &dropped {
            self.registry.remove_branch(&leg.branch);
            if leg.dialog.call_id != source_now {
                self.registry.remove_call_id(&leg.dialog.call_id, source);
            }
        }

        // 3. What the colleague's dialog left behind on the target.
        let (target_now, dropped_tracking) = match self.calls.get_mut(target) {
            Some(mut call) => {
                call.shutdown_actors();
                // Request tracking pseudo-legs of the dialogs that changed
                // hands go with them.
                let mut dropped_tracking = Vec::new();
                let mut index = call.b_legs.len();
                while index > 0 {
                    index -= 1;
                    if call.b_legs[index].is_tracking_leg() {
                        if let Some(leg) = call.remove_b_leg(index) {
                            dropped_tracking.push(leg);
                        }
                    }
                }
                // A completed re-INVITE is marked with the direction it was
                // sent in, which is the colleague's slot here now.
                let marker = if referrer_in_a_slot {
                    "reinvite_done:b2a"
                } else {
                    "reinvite_done:a2b"
                };
                for mut leg in carried {
                    leg.dialog.target_uri = Some(marker.to_string());
                    call.add_b_leg(leg);
                }
                if let Some(watch) = watch {
                    call.dialog_watches.push(watch);
                }
                publish_dialog_states(call.end_orphaned_dialogs());
                (call.a_leg.dialog.call_id.clone(), dropped_tracking)
            }
            // The target ended as the colleague moved onto it: its teardown
            // has the colleague for its BYE. It may have cleared its names
            // before the source registered the colleague's to it, so they are
            // cleared here too.
            None => {
                self.registry.remove_call_id(&colleague_call_id, target);
                for branch in
                    std::iter::once(&colleague_branch).chain(carried.iter().map(|leg| &leg.branch))
                {
                    if self.registry.lookup_branch(branch).as_deref() == Some(target) {
                        self.registry.remove_branch(branch);
                    }
                }
                (target_previous.clone(), Vec::new())
            }
        };
        for leg in &dropped_tracking {
            self.registry.remove_branch(&leg.branch);
        }
        // The colleague's dialog is the target's now: what it sends and receives
        // from here on belongs in the target's capture, when it has one.
        crate::pcap_spool::adopt_leg(&[&target_previous, &target_now], &colleague_call_id);
        Ok(PeerSwap {
            referrer,
            colleague_in_a_slot: referrer_in_a_slot,
            colleague_call_id,
            target_previous_a_call_id: target_previous,
            target_a_call_id: target_now,
            source_previous_a_call_id: source_previous,
            source_a_call_id: source_now,
        })
    }

    /// The source was lost after the target took the colleague: put the
    /// referrer back where the colleague is. A target that is gone or being
    /// torn down has nothing to put back into, and the referrer, whose
    /// dialog its teardown no longer knows, is handed back to be ended.
    fn put_referrer_back(
        &self,
        target: &str,
        colleague_leg_id: &str,
        referrer: Leg,
        referrer_in_a_slot: bool,
        previous_local_addr: Option<SocketAddr>,
    ) -> PeerMoveFailure {
        let Some(mut call) = self.calls.get_mut(target) else {
            return PeerMoveFailure::SourceLost {
                stranded: Some(Box::new(referrer)),
            };
        };
        if call.teardown_claimed {
            return PeerMoveFailure::SourceLost {
                stranded: Some(Box::new(referrer)),
            };
        }
        let slot = if referrer_in_a_slot {
            Some(&mut call.a_leg)
        } else {
            call.winner.and_then(|index| call.b_legs.get_mut(index))
        };
        match slot {
            Some(slot) if slot.id.0 == colleague_leg_id => {
                *slot = referrer;
                if referrer_in_a_slot {
                    call.a_leg_local_addr = previous_local_addr;
                }
                PeerMoveFailure::SourceLost { stranded: None }
            }
            _ => PeerMoveFailure::SourceLost {
                stranded: Some(Box::new(referrer)),
            },
        }
    }

    /// The referrer's dialog is parked: it is no longer one of `target`'s.
    /// Its Call-ID and branch are forgotten here, and nothing is tombstoned
    /// (its own BYE is answered 200 from the parked record).
    pub fn forget_released_referrer(&self, target: &str, referrer: &Leg) {
        self.registry
            .remove_call_id(&referrer.dialog.call_id, target);
        self.registry.remove_branch_of(&referrer.branch, target);
    }
}

impl CallActorStore {
    /// Whether any dialog of `call_id` shares its SIP Call-ID with a dialog of
    /// another call: a call routed back to this node, whose Call-ID the
    /// registry cannot tell apart by name alone.
    pub fn has_call_id_collision(&self, call_id: &str) -> bool {
        let Some(call) = self.calls.get(call_id) else {
            return false;
        };
        std::iter::once(&call.a_leg)
            .chain(call.b_legs.iter())
            .any(|leg| self.registry.lookup_call_ids(&leg.dialog.call_id).len() > 1)
    }

    /// Answer `481` to later requests in the dialog `sip_call_id`, which has
    /// ended without passing through a teardown that would have said so.
    pub fn retire_dialog(&self, sip_call_id: &str) {
        self.remember_terminated(sip_call_id);
    }
}

impl CallActorStore {
    /// The leg-id and SIP Call-ID of the A-leg (`on_a_leg`) or winning B-leg of
    /// `call_id`: who is in a slot now, to be found again by id wherever that
    /// dialog sits later.
    pub fn leg_identity(&self, call_id: &str, on_a_leg: bool) -> Option<(String, String)> {
        let call = self.calls.get(call_id)?;
        let leg = if on_a_leg {
            Some(&call.a_leg)
        } else {
            call.winner.and_then(|index| call.b_legs.get(index))
        }?;
        Some((leg.id.to_string(), leg.dialog.call_id.clone()))
    }

    /// Whether the leg `leg_id` is the A-leg (`Some(true)`) or the winning
    /// B-leg (`Some(false)`) of `call_id`; `None` when it is neither.
    pub fn slot_of_leg(&self, call_id: &str, leg_id: &str) -> Option<bool> {
        let call = self.calls.get(call_id)?;
        if call.a_leg.id.0 == leg_id {
            return Some(true);
        }
        let winner = call.b_legs.get(call.winner?)?;
        (winner.id.0 == leg_id).then_some(false)
    }

    /// Clone the leg `leg_id` of `call_id` (its A-leg or its winning B-leg),
    /// taking the next local CSeq on its dialog, for a request siphon sends on
    /// it. `None` when the call or the leg is not there.
    pub fn reserve_cseq_for_leg_id(&self, call_id: &str, leg_id: &str) -> Option<(Leg, u32)> {
        let mut call = self.calls.get_mut(call_id)?;
        let winner = call.winner;
        let leg = if call.a_leg.id.0 == leg_id {
            &mut call.a_leg
        } else {
            let index = winner?;
            let leg = call.b_legs.get_mut(index)?;
            if leg.id.0 != leg_id {
                return None;
            }
            leg
        };
        let cseq = leg.dialog.local_cseq;
        leg.dialog.local_cseq += 1;
        Some((leg.clone(), cseq))
    }
}

/// A test hook run between the two calls' locks in
/// [`CallActorStore::complete_peer_adoption`], where another thread's teardown
/// would land in production.
#[cfg(test)]
pub(crate) mod move_race {
    use super::CallActorStore;
    use std::cell::RefCell;

    type Hook = Box<dyn FnMut(&str, &CallActorStore)>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    /// Run `hook` with each stage this thread's move reaches: `target-taken`
    /// (the target has the colleague, the source still has it too) and
    /// `source-released` (the source has let it go).
    pub(crate) fn run_during_move(hook: impl FnMut(&str, &CallActorStore) + 'static) {
        HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
    }

    pub(crate) fn reached(stage: &str, store: &CallActorStore) {
        let taken = HOOK.with(|slot| slot.borrow_mut().take());
        if let Some(mut hook) = taken {
            hook(stage, store);
            HOOK.with(|slot| {
                let mut slot = slot.borrow_mut();
                if slot.is_none() {
                    *slot = Some(hook);
                }
            });
        }
    }
}
