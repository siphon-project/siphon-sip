//! A transfer's referrer whose dialog has been taken off its call but not
//! ended: `adopt_peer` puts the transfer's colleague on the referrer's side of
//! the target call, and the referrer's own dialog (RFC 5589 §7.3: it BYEs it
//! itself after the final NOTIFY) lives on here until it does.
//!
//! What is kept is the leg itself, because the subscription's NOTIFYs still go
//! on it ([`ReleasedReferrerStore::reserve_cseq`] hands one out with the CSeq
//! reserved) and the BYE it ends with has to be answered `200` rather than the
//! `481` a dialog nobody knows would get. A referrer that never BYEs is sent
//! one by the sweep once its deadline passes: 32 s after the final NOTIFY
//! (RFC 3261 §17.1.2.2 Timer F, the bound on that NOTIFY's own transaction).
//!
//! New per-call state: every entry leaves on the referrer's BYE or on its
//! deadline, which is armed at the final NOTIFY and, until then, held out at
//! the longest a controller may take to report plus the same 32 s, so a call
//! that ends any other way cannot strand one. Covered by the co-located leak
//! test `released_referrer_store_drains_to_baseline`.

use crate::dispatcher::*;

/// How long after the final NOTIFY a referrer has to send its own BYE before
/// siphon sends it one.
pub const RELEASED_REFERRER_BYE_WAIT: std::time::Duration = std::time::Duration::from_secs(32);

/// A referrer's dialog, off its call.
#[derive(Debug, Clone)]
pub struct ReleasedReferrer {
    /// The referrer's dialog, with the CSeq its next request carries.
    pub leg: Leg,
    /// The call it was released from (`CallActor` id), for the log and the CDR.
    pub call_id: String,
    /// When siphon ends the dialog itself.
    pub deadline: std::time::Instant,
}

/// Released referrers, by the SIP Call-ID of their dialog.
#[derive(Default)]
pub struct ReleasedReferrerStore {
    entries: DashMap<String, ReleasedReferrer>,
}

impl ReleasedReferrerStore {
    /// Park `leg`, released from `call_id`, until `deadline`.
    pub fn park(&self, leg: Leg, call_id: &str, deadline: std::time::Instant) {
        self.entries.insert(
            leg.dialog.call_id.clone(),
            ReleasedReferrer {
                leg,
                call_id: call_id.to_string(),
                deadline,
            },
        );
    }

    /// Whether `sip_call_id` is a parked referrer's dialog. Asked of every BYE
    /// that matches no call, so it stays cheap when nothing is parked.
    pub fn contains(&self, sip_call_id: &str) -> bool {
        !self.entries.is_empty() && self.entries.contains_key(sip_call_id)
    }

    /// Whether a request carrying `from_tag` and `to_tag` is in the dialog
    /// parked under `sip_call_id` (RFC 3261 §12.2.2: the Call-ID and both tags
    /// name it). `None` when nothing is parked under the Call-ID.
    pub fn in_dialog(
        &self,
        sip_call_id: &str,
        from_tag: Option<&str>,
        to_tag: Option<&str>,
    ) -> Option<bool> {
        let entry = self.entries.get(sip_call_id)?;
        let dialog = &entry.leg.dialog;
        Some(from_tag == dialog.remote_tag.as_deref() && to_tag == Some(dialog.local_tag.as_str()))
    }

    /// Release the dialog, returning it (the referrer's BYE, the sweep).
    pub fn take(&self, sip_call_id: &str) -> Option<ReleasedReferrer> {
        if self.entries.is_empty() {
            return None;
        }
        self.entries
            .remove(sip_call_id)
            .map(|(_, released)| released)
    }

    /// The dialog's leg with the next local CSeq taken, for a NOTIFY on it.
    pub fn reserve_cseq(&self, sip_call_id: &str) -> Option<(Leg, u32)> {
        let mut entry = self.entries.get_mut(sip_call_id)?;
        let cseq = entry.leg.dialog.local_cseq;
        entry.leg.dialog.local_cseq += 1;
        Some((entry.leg.clone(), cseq))
    }

    /// The final NOTIFY went out: the referrer has `wait` from `now` to BYE.
    pub fn arm_backstop(&self, sip_call_id: &str, deadline: std::time::Instant) {
        if let Some(mut entry) = self.entries.get_mut(sip_call_id) {
            entry.deadline = deadline;
        }
    }

    /// Drain every dialog whose deadline passed.
    pub fn take_expired(&self, now: std::time::Instant) -> Vec<ReleasedReferrer> {
        if self.entries.is_empty() {
            return Vec::new();
        }
        let expired: Vec<String> = self
            .entries
            .iter()
            .filter(|entry| entry.value().deadline <= now)
            .map(|entry| entry.key().clone())
            .collect();
        expired
            .into_iter()
            .filter_map(|key| self.entries.remove(&key).map(|(_, released)| released))
            .collect()
    }

    /// The number of parked dialogs (leak-test accessor).
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }
}

/// A BYE in the dialog of a referrer `adopt_peer` released: answered `200`
/// (RFC 3261 §15.1.2), the record and the subscription it was the referrer of
/// forgotten, and the dialog retired so a late request in it gets `481`. It
/// touches no call: the dialog is on none. Returns whether it was one.
pub fn answer_released_referrer_bye(
    inbound: &InboundMessage,
    message: &SipMessage,
    sip_call_id: &str,
    state: &DispatcherState,
) -> bool {
    let from_tag = message
        .typed_from()
        .ok()
        .flatten()
        .and_then(|from| from.tag);
    let to_tag = message.typed_to().ok().flatten().and_then(|to| to.tag);
    match state
        .released_referrers
        .in_dialog(sip_call_id, from_tag.as_deref(), to_tag.as_deref())
    {
        None => return false,
        Some(false) => {
            // The Call-ID is a parked dialog's and the tags are not: no dialog
            // of that name (RFC 3261 §12.2.2), and the parked one is not ended.
            warn!(%sip_call_id, "B2BUA: a BYE with a parked dialog's Call-ID and other tags, 481");
            let response = build_response(
                message,
                481,
                "Call/Transaction Does Not Exist",
                state.identity.load().server.as_deref(),
                &[],
            );
            answer_bye(response, message, inbound, state);
            return true;
        }
        Some(true) => {}
    }
    let Some(released) = state.released_referrers.take(sip_call_id) else {
        return false;
    };
    let _ = state.controller_refers.take_for_dialog(sip_call_id);
    state.call_actors.retire_dialog(sip_call_id);
    debug!(
        call_id = %released.call_id,
        %sip_call_id,
        "B2BUA: the released referrer ended its own dialog, BYE answered, nothing else moves"
    );
    let response = build_response(
        message,
        200,
        "OK",
        state.identity.load().server.as_deref(),
        &[],
    );
    answer_bye(response, message, inbound, state);
    true
}

/// The 500 ms sweep: a referrer that did not BYE its own dialog within the
/// wait after the final NOTIFY is sent a BYE, and the dialog retired.
pub fn check_released_referrers(state: &DispatcherState) {
    for released in state
        .released_referrers
        .take_expired(std::time::Instant::now())
    {
        let _ = state
            .controller_refers
            .take_for_dialog(&released.leg.dialog.call_id);
        state
            .call_actors
            .retire_dialog(&released.leg.dialog.call_id);
        match build_b2bua_bye(&released.leg, state) {
            Some(bye) => {
                info!(
                    call_id = %released.call_id,
                    sip_call_id = %released.leg.dialog.call_id,
                    "B2BUA: the released referrer did not end its dialog, BYE sent"
                );
                send_or_hold_bye(
                    &released.call_id,
                    &released.leg,
                    bye,
                    ByeSender::Dialog,
                    state,
                );
            }
            None => warn!(
                call_id = %released.call_id,
                "B2BUA: could not build the BYE for a released referrer's dialog"
            ),
        }
    }
}
