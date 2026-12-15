//! The engine's offer held on a call until the caller's ACK answers it, and
//! the pending re-INVITE guard it and every other INVITE on a dialog take.

use super::*;

impl CallActorStore {
    /// Set the `pending_reinvite` flag on the A-leg or the winning B-leg.
    ///
    /// Returns the previous value so callers can implement the RFC 3261
    /// §14.1 glare check in one step: take-and-check if there was already
    /// a pending re-INVITE toward this leg.
    pub fn set_pending_reinvite(&self, call_id: &str, on_a_leg: bool, pending: bool) -> bool {
        let Some(mut call) = self.calls.get_mut(call_id) else {
            return false;
        };
        // A colleague is being moved onto or off the call (`adopt_peer`): no
        // new INVITE is reserved on it until the move is over, read under the
        // same lock as the claim so a reservation cannot slip in after it.
        // Reported as already pending, which every caller treats as glare.
        if pending && call.peer_adoption.is_some() {
            return true;
        }
        let leg = if on_a_leg {
            Some(&mut call.a_leg)
        } else {
            call.winner.and_then(|idx| call.b_legs.get_mut(idx))
        };
        match leg {
            Some(leg) => {
                let previous = leg.pending_reinvite;
                leg.pending_reinvite = pending;
                previous
            }
            None => false,
        }
    }

    /// Hold the engine's offer a 2xx carried for a caller that sent none, until
    /// its ACK answers it.
    pub fn set_pending_local_offer(&self, call_id: &str, pending: PendingLocalOffer) {
        if let Some(mut call) = self.get_call_mut(call_id) {
            call.pending_local_offer = Some(pending);
        }
    }

    /// Claim the offer awaiting the caller's answer, once: a retransmitted ACK
    /// finds it claimed and completes nothing again. The offer stays on the call
    /// until [`Self::finish_pending_local_offer`], so a verb that arrives while
    /// the answer is with the engine still waits for it.
    pub fn claim_pending_local_offer(&self, call_id: &str) -> Option<PendingLocalOffer> {
        let mut call = self.get_call_mut(call_id)?;
        let pending = call.pending_local_offer.as_mut()?;
        if pending.claimed {
            return None;
        }
        pending.claimed = true;
        Some(pending.clone())
    }

    /// The answer has been applied or refused: drop the offer, which wakes
    /// everything waiting on it.
    pub fn finish_pending_local_offer(&self, call_id: &str) {
        if let Some(mut call) = self.get_call_mut(call_id) {
            call.pending_local_offer = None;
        }
    }

    /// Something to wait on while the call's offer has no answer yet, or `None`
    /// when it has none pending. Resolves (`changed()` is an error) once the
    /// offer is finished or the call is gone.
    pub fn pending_local_offer_wait(
        &self,
        call_id: &str,
    ) -> Option<tokio::sync::watch::Receiver<()>> {
        self.get_call(call_id)?
            .pending_local_offer
            .as_ref()
            .map(|pending| pending.completion.subscribe())
    }

    /// How many calls hold an offer still waiting for its answer.
    pub fn pending_local_offer_count(&self) -> usize {
        self.calls
            .iter()
            .filter(|call| call.pending_local_offer.is_some())
            .count()
    }

    /// An offerless re-INVITE was answered with the session in force, which is
    /// an offer (RFC 3261 §14.1): its ACK carries the answer. The caller's leg
    /// is held on the pending re-INVITE guard, the one a re-INVITE of the other
    /// party and an offer of siphon's own toward the caller read, until
    /// [`Self::finish_refresh_answer`]. An exchange on the winning callee's
    /// dialog holds that leg instead.
    pub fn expect_refresh_answer(&self, call_id: &str, pending: PendingRefreshAnswer) {
        if let Some(mut call) = self.get_call_mut(call_id) {
            let on_a_leg = pending.on_a_leg;
            call.pending_refresh_answer = Some(pending);
            if let Some(leg) = refresh_leg(&mut call, on_a_leg) {
                leg.pending_reinvite = true;
            }
        }
    }

    /// The exchange outstanding on the call: its CSeq, Via branch and `200`.
    pub fn refresh_in_progress(&self, call_id: &str) -> Option<PendingRefreshAnswer> {
        self.get_call(call_id)?.pending_refresh_answer.clone()
    }

    /// Claim the answer an ACK of CSeq `cseq` brings to such an offer, once.
    /// `on_a_leg` names the dialog the ACK came in on, which has to be the
    /// exchange's.
    pub fn claim_refresh_answer(&self, call_id: &str, cseq: u32, on_a_leg: bool) -> bool {
        self.get_call_mut(call_id).is_some_and(|mut call| {
            match call.pending_refresh_answer.as_mut() {
                Some(pending)
                    if pending.cseq == cseq && pending.on_a_leg == on_a_leg && !pending.claimed =>
                {
                    pending.claimed = true;
                    true
                }
                _ => false,
            }
        })
    }

    /// The answer has been applied (or refused): the dialog has no offer
    /// outstanding, and the guard is released.
    pub fn finish_refresh_answer(&self, call_id: &str) {
        if let Some(mut call) = self.get_call_mut(call_id) {
            let Some(pending) = call.pending_refresh_answer.take() else {
                return;
            };
            if let Some(leg) = refresh_leg(&mut call, pending.on_a_leg) {
                leg.pending_reinvite = false;
            }
        }
    }
}

/// The leg whose dialog an offerless refresh exchange runs on: the caller's
/// (`on_a_leg`) or the winning callee's.
fn refresh_leg(call: &mut CallActor, on_a_leg: bool) -> Option<&mut Leg> {
    if on_a_leg {
        return Some(&mut call.a_leg);
    }
    let winner = call.winner?;
    call.b_legs.get_mut(winner)
}
