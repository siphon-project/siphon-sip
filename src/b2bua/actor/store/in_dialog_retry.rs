//! The store side of answering a challenge to an in-dialog request siphon
//! originated: what waited on the challenged request's final response waits on
//! its credentialed retry instead.

use super::*;

impl CallActorStore {
    /// The challenged in-dialog request on `old_branch` went out again on
    /// `new_branch`. Everything keyed on the request's Via branch follows it:
    /// a session refresh in flight on the leg's dialog, a takeover or a peer
    /// adoption waiting on the answer, and what the challenged request's
    /// tracking leg carried for its final response (`challenged`).
    pub fn continue_in_dialog_request(
        &self,
        call_id: &str,
        on_a_leg: bool,
        old_branch: &str,
        new_branch: &str,
        challenged: &Leg,
    ) {
        let Some(mut call) = self.calls.get_mut(call_id) else {
            return;
        };
        if let Some(deferred) = call.deferred_takeover.as_mut() {
            if deferred.branch == old_branch {
                deferred.branch = new_branch.to_string();
            }
        }
        if let Some(claim) = call.peer_adoption.as_mut() {
            if let PeerAdoptionRole::Source { branch, .. } = &mut claim.role {
                if branch == old_branch {
                    *branch = new_branch.to_string();
                }
            }
        }
        if let Some(in_flight) = super::session_timer::dialog_leg(&mut call, on_a_leg)
            .and_then(|leg| leg.dialog.session_timer.as_mut())
            .and_then(|timer| timer.refresh_in_flight.as_mut())
        {
            if in_flight.branch == old_branch {
                in_flight.branch = new_branch.to_string();
            }
        }
        if let Some((_, tracking)) = call.find_b_leg_by_branch_mut(new_branch) {
            tracking.reoffer = challenged.reoffer.clone();
            tracking.session_refresh_request = challenged.session_refresh_request.clone();
            tracking.request_source = challenged.request_source.clone();
        }
    }
}
