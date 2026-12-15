//! The LCR route sequence of a [`CallActor`]: the carriers a sequential call
//! fails over through, which one is active, and what each attempt came to.
//!
//! Split from `call.rs` to keep that file inside its size budget.

use super::*;

impl CallActor {
    /// Pop the next carrier from the failover queue, mark it active, and return
    /// a clone. `None` when this is not a sequential call or the queue is empty
    /// (all carriers exhausted).
    pub fn take_next_route(&mut self) -> Option<crate::lcr::Route> {
        let legs_so_far = self.b_legs.len();
        let sequence = self.route_sequence.as_mut()?;
        let route = sequence.pending.pop_front()?;
        sequence.active = Some(route.clone());
        sequence.active_since = Some(std::time::Instant::now());
        sequence.active_progressed = false;
        sequence.active_legs_start = legs_so_far;
        Some(route)
    }

    /// Note a provisional `status_code` on the B-leg `branch` of a sequential
    /// failover call. Returns whether it was the in-flight attempt's first
    /// progress.
    ///
    /// Progress is a 101-199. RFC 3261 §16.7 step 2 resets a proxy's Timer C on
    /// any provisional but a 100, which is hop-by-hop and says nothing about the
    /// far end. It counts only on a still-pending leg of the attempt in flight,
    /// so a late provisional from a carrier already tried, CANCELled or not,
    /// cannot mark the carrier after it.
    ///
    /// The first one moves the answer deadline to the later of the route's own
    /// and the sequence's ring bound, both counted from the dial, so progress
    /// never shortens a ring. A ring bound of 0 is no bound, as `timeout=0` is
    /// for a dial; a deadline that was never armed stays unarmed. A route with
    /// `reroute_after_progress` is recorded as having shown progress but keeps
    /// its own deadline, and [`route_kept_by_progress`](Self::route_kept_by_progress)
    /// stays false for it.
    pub fn record_route_progress(&mut self, branch: &str, status_code: u16) -> bool {
        if !(101..=199).contains(&status_code) {
            return false;
        }
        let Some(index) = self.b_legs.iter().position(|leg| leg.branch == branch) else {
            return false;
        };
        if !self.is_pending_branch(index) {
            return false;
        }
        let answer_deadline = self.answer_deadline;
        let Some(sequence) = self.route_sequence.as_mut() else {
            return false;
        };
        if sequence.active_progressed || index < sequence.active_legs_start {
            return false;
        }
        let Some(reroute_after_progress) = sequence
            .active
            .as_ref()
            .map(|route| route.reroute_after_progress)
        else {
            return false;
        };
        sequence.active_progressed = true;
        if reroute_after_progress {
            return true;
        }
        let ring_bound = sequence.default_timeout;
        if let (Some(deadline), Some(dialled)) = (answer_deadline, sequence.active_since) {
            self.answer_deadline = match ring_bound {
                0 => None,
                seconds => {
                    Some(deadline.max(dialled + std::time::Duration::from_secs(u64::from(seconds))))
                }
            };
        }
        true
    }

    /// Whether the carrier in flight has shown progress and so keeps the call
    /// past its ring timeout: when its deadline fires the call fails rather than
    /// advancing. See [`record_route_progress`](Self::record_route_progress).
    pub fn route_kept_by_progress(&self) -> bool {
        self.route_sequence.as_ref().is_some_and(|sequence| {
            sequence.active_progressed
                && sequence
                    .active
                    .as_ref()
                    .is_some_and(|route| !route.reroute_after_progress)
        })
    }

    /// Whether the carrier in flight has sent a 101-199, whatever its route does
    /// with it. Unlike [`route_kept_by_progress`](Self::route_kept_by_progress)
    /// this holds for a route with `reroute_after_progress` too: it says the
    /// carrier got as far as the callee, which is what decides the status a
    /// call fails with when that carrier's ring timeout ends the sequence.
    pub fn route_attempt_progressed(&self) -> bool {
        self.route_sequence
            .as_ref()
            .is_some_and(|sequence| sequence.active_progressed)
    }

    /// Settle the B-leg at `index` of a sequential failover call on its final
    /// failure `status_code`, before the sequence moves on. Returns whether the
    /// leg was still waiting for one: `false` for a leg already settled, failed
    /// or CANCELled, which makes the response a retransmission or a straggler.
    ///
    /// A parallel fork settles a branch through
    /// [`record_branch_failure`](Self::record_branch_failure), which also ranks
    /// it against its siblings. A sequence ranks its carriers on its attempt
    /// list instead, so this only marks the leg failed. Without it a carrier
    /// that had failed and been ACKed stayed pending, and every later sweep of
    /// pending branches (the next carrier's ring timeout, a caller CANCEL, an
    /// answer, a re-route from `@b2bua.on_failure`) sent it a CANCEL, which
    /// RFC 3261 §9.1 says SHOULD NOT follow a final response.
    pub fn settle_route_branch(&mut self, index: usize, status_code: u16) -> bool {
        if !self.is_pending_branch(index) {
            return false;
        }
        if let Some(status) = self.b_leg_status.get_mut(index) {
            *status = BLegStatus::Failed(status_code);
        }
        true
    }

    /// Record a failed attempt against the carrier that was in flight. No-op for
    /// a non-sequential call.
    ///
    /// Returns the attempt, so the caller can log it and hand it to
    /// `@b2bua.on_route_failure` without re-reading the actor.
    pub fn record_route_failure(&mut self, status_code: u16) -> Option<RouteAttempt> {
        self.record_route_attempt(status_code, true)
    }

    /// Record a carrier that was burned **without ever being dialled** — its
    /// gateway group was unknown or entirely down, or its destination would not
    /// resolve, so no INVITE left the box.
    ///
    /// It still belongs on the attempt list: the sequence consumed that carrier
    /// and the caller's call took the consequences. `dialed: false` is what
    /// keeps it from reading as the carrier's own answer.
    pub fn record_route_undialed(&mut self, status_code: u16) -> Option<RouteAttempt> {
        self.record_route_attempt(status_code, false)
    }

    fn record_route_attempt(&mut self, status_code: u16, dialed: bool) -> Option<RouteAttempt> {
        let sequence = self.route_sequence.as_mut()?;
        let attempt = RouteAttempt {
            carrier_id: sequence
                .active
                .as_ref()
                .map(|route| route.carrier_id.clone())
                .unwrap_or_default(),
            status: status_code,
            elapsed_ms: sequence
                .active_since
                .map(|since| since.elapsed().as_millis() as u64)
                .unwrap_or_default(),
            dialed,
        };
        sequence.attempts.push(attempt.clone());
        Some(attempt)
    }

    /// Every failed attempt so far, in the order they were tried.
    pub fn route_attempts(&self) -> &[RouteAttempt] {
        self.route_sequence
            .as_ref()
            .map(|sequence| sequence.attempts.as_slice())
            .unwrap_or_default()
    }

    /// Whether more carriers remain to try in the failover queue.
    pub fn has_pending_routes(&self) -> bool {
        self.route_sequence
            .as_ref()
            .is_some_and(|sequence| !sequence.pending.is_empty())
    }

    /// Whether this call is running a sequential route/failover sequence.
    pub fn is_route_sequence(&self) -> bool {
        self.route_sequence.is_some()
    }

    /// The best failure across the attempts so far, ranked per RFC 3261 §16.7
    /// step 6 ([`crate::sip::best_response`]). Derived from
    /// [`RouteSequenceState::attempts`] rather than accumulated, so it and the
    /// per-attempt record can never disagree.
    pub fn best_route_error(&self) -> Option<u16> {
        crate::sip::best_response::best_status(
            self.route_attempts().iter().map(|attempt| attempt.status),
        )
    }

    /// The carrier currently in flight / that won (for `call.active_route`).
    pub fn active_route(&self) -> Option<&crate::lcr::Route> {
        self.route_sequence.as_ref().and_then(|s| s.active.as_ref())
    }

    /// Call-level send-socket pin applied to every sequential attempt.
    pub fn route_send_socket(&self) -> Option<&str> {
        self.route_sequence
            .as_ref()
            .and_then(|s| s.send_socket.as_deref())
    }

    /// Ring timeout for a route: its own `timeout_secs`, else the sequence
    /// default, else 30s.
    pub fn route_timeout(&self, route: &crate::lcr::Route) -> u32 {
        route.timeout_secs.unwrap_or_else(|| {
            self.route_sequence
                .as_ref()
                .map(|s| s.default_timeout)
                .unwrap_or(30)
        })
    }

    /// Number of not-yet-tried carriers (leak-test accessor).
    #[cfg(test)]
    pub fn pending_route_len(&self) -> usize {
        self.route_sequence
            .as_ref()
            .map(|s| s.pending.len())
            .unwrap_or(0)
    }
}
