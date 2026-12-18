//! An inbound REFER on a tracked call (RFC 3515 / 3891 / 5589): the pending
//! decision, the deferred referrer BYE, and the dispatch to the script.
use crate::dispatcher::*;

/// A REFER received on a *controlled* B2BUA call, held un-answered while the
/// owning control app decides via `accept_refer` / `reject_refer`.
///
/// The inbound datagram + parsed message are owned here so the deferred decision
/// can drive [`b2bua_refer_accept`] (accept) or build the final SIP response
/// (reject / deadline) — both need the original request to route the answer back
/// on the flow the REFER arrived on. The entry is removed on accept, reject, OR
/// the decision deadline (a `603 Decline`, matching the no-`@b2bua.on_refer`
/// -handler default). A REFER left pending forever would strand the referrer's
/// transaction, so the deadline is a hard backstop, never optional.
pub struct PendingInboundRefer {
    /// The inbound datagram (transport + flow) the REFER arrived on.
    pub inbound: InboundMessage,
    /// The parsed REFER request.
    pub message: SipMessage,
    /// Parsed Refer-To — target URI + any embedded Replaces (attended transfer).
    pub refer_to: crate::sip::headers::refer::ReferTo,
    /// When the decision deadline expires and the sweep applies the 603 default.
    pub deadline: std::time::Instant,
    /// The SIP Call-ID the call's control channel was bound to when the REFER
    /// was held: how a decision still finds it once the call itself is gone
    /// ([`PendingInboundReferStore::take_for_channel`]).
    pub channel_sip_call_id: String,
}

impl PendingInboundRefer {
    /// Whether the held REFER was sent in the dialog `sip_call_id` by the party
    /// tagged `peer_tag` (RFC 3261 §12: a request's Call-ID and From-tag name
    /// its dialog and its sender).
    pub fn sent_in_dialog(&self, sip_call_id: &str, peer_tag: Option<&str>) -> bool {
        self.message
            .headers
            .call_id()
            .is_some_and(|held| held == sip_call_id)
            && self.referrer_tag().as_deref() == peer_tag
    }

    /// The referrer's own tag: the REFER's From-tag.
    fn referrer_tag(&self) -> Option<String> {
        self.message
            .typed_from()
            .ok()
            .flatten()
            .and_then(|from| from.tag)
    }

    /// Which leg of `call` the referrer is on now: `true` for the A-leg. Read
    /// off the REFER's own dialog, as the direction of any in-dialog request
    /// is, and not remembered from when the REFER arrived: a `Replaces`
    /// takeover that replaced the callee has moved the caller to the call's
    /// other slot since. `None` when that dialog is no longer on the call.
    pub fn referrer_on_a_leg(&self, call: &crate::b2bua::actor::CallActor) -> Option<bool> {
        let sip_call_id = self.message.headers.call_id()?;
        call.request_direction(sip_call_id, self.referrer_tag().as_deref())
            .map(|side| side == crate::b2bua::actor::LegSide::A)
    }
}

/// What became of a REFER offered to the pending store.
pub enum ReferHold {
    /// Held: the owning app is to be told.
    Held,
    /// A retransmission of the REFER already held: absorbed.
    Retransmit,
    /// Another REFER is already awaiting a decision on this call. Handed back so
    /// the caller can answer it.
    Busy(Box<PendingInboundRefer>),
}

/// Per-call store of inbound REFERs on *controlled* calls awaiting a control-app
/// decision, keyed by the call's own id (the `CallActor` id), as
/// [`ControllerReferStore`] is.
///
/// Not by the SIP Call-ID its control channel is bound to, which is the
/// A-leg's: a `Replaces` takeover or a replacement of the caller puts another
/// dialog in the A-leg slot, and an entry kept under the Call-ID that left was
/// found by nothing afterwards but its deadline. The `accept_refer` /
/// `reject_refer` verbs present the channel's Call-ID, which is resolved to the
/// call it names now ([`take_held_refer`]).
///
/// New per-call state: every entry is removed on accept, reject, or the decision
/// deadline, so the store drains back to baseline under a completed workload (the
/// classic never-evicted-per-call-entry leak). Covered by the co-located
/// steady-state leak test `pending_inbound_refer_store_drains_to_baseline`.
#[derive(Default)]
pub struct PendingInboundReferStore {
    pub entries: DashMap<String, PendingInboundRefer>,
}

impl PendingInboundReferStore {
    /// Record a pending REFER. Returns `false` (dropping `pending`) when an entry
    /// already exists for this call — a REFER retransmit is absorbed rather than
    /// pushing a duplicate `TransferRequested` to the app or resetting the
    /// deadline. Race-safe via the map entry API (the junction is not guaranteed
    /// serialized per Call-ID across workers).
    #[cfg(test)]
    pub fn insert(&self, call_id: &str, pending: PendingInboundRefer) -> bool {
        matches!(self.hold(call_id, pending), ReferHold::Held)
    }

    /// Record a pending REFER, telling a retransmission of the one already held
    /// from a second REFER on the same call.
    ///
    /// One decision is pending per call, and a call has two dialogs a REFER can
    /// arrive on, so an occupied entry is not always a retransmit: the same
    /// request (Call-ID and CSeq, RFC 3261 §17.2.3) is absorbed, anything else
    /// is handed back to be answered rather than dropped. Race-safe via the map
    /// entry API.
    pub fn hold(&self, call_id: &str, pending: PendingInboundRefer) -> ReferHold {
        use dashmap::mapref::entry::Entry;
        match self.entries.entry(call_id.to_string()) {
            Entry::Occupied(held) => {
                if same_request(&held.get().message, &pending.message) {
                    ReferHold::Retransmit
                } else {
                    ReferHold::Busy(Box::new(pending))
                }
            }
            Entry::Vacant(slot) => {
                slot.insert(pending);
                ReferHold::Held
            }
        }
    }

    /// Remove + return the REFER held for the call `call_id`. `None` when
    /// nothing is pending (already decided, timed out, or never controlled).
    pub fn take(&self, call_id: &str) -> Option<PendingInboundRefer> {
        self.entries.remove(call_id).map(|(_, pending)| pending)
    }

    /// Remove + return the REFER held for the call a control channel's Call-ID
    /// names (the accept / reject path). `call_id` is the call that Call-ID
    /// resolves to now. With the call gone there is nothing to resolve, and
    /// the REFER is found by the Call-ID the channel stood on when it was
    /// held, so it can still be answered.
    pub fn take_for_channel(
        &self,
        channel_sip_call_id: &str,
        call_id: Option<&str>,
    ) -> Option<PendingInboundRefer> {
        if let Some(call_id) = call_id {
            return self.take(call_id);
        }
        let orphaned = self
            .entries
            .iter()
            .find(|entry| entry.value().channel_sip_call_id == channel_sip_call_id)
            .map(|entry| entry.key().clone())?;
        self.take(&orphaned)
    }

    /// Remove + return the call's pending REFER when it was sent in the dialog
    /// `sip_call_id` by the party tagged `peer_tag` (that party's dialog is
    /// ending). `None` when nothing is pending or the other party sent it.
    pub fn take_from_dialog(
        &self,
        call_id: &str,
        sip_call_id: &str,
        peer_tag: Option<&str>,
    ) -> Option<PendingInboundRefer> {
        self.entries
            .remove_if(call_id, |_, pending| {
                pending.sent_in_dialog(sip_call_id, peer_tag)
            })
            .map(|(_, pending)| pending)
    }

    /// Whether nothing is pending on any call: the steady state, which the
    /// per-BYE and per-teardown lookups check before anything else.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Drain every entry whose decision deadline has passed; the sweep applies the
    /// 603 default to each drained REFER.
    pub fn take_expired(&self, now: std::time::Instant) -> Vec<PendingInboundRefer> {
        let expired: Vec<String> = self
            .entries
            .iter()
            .filter(|entry| entry.value().deadline <= now)
            .map(|entry| entry.key().clone())
            .collect();
        expired
            .into_iter()
            .filter_map(|key| self.entries.remove(&key).map(|(_, pending)| pending))
            .collect()
    }

    /// The number of pending REFERs (leak-test + observability accessor).
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Whether two requests are the same request, retransmitted: one dialog's
/// Call-ID and one CSeq.
fn same_request(held: &SipMessage, arrived: &SipMessage) -> bool {
    let identity = |message: &SipMessage| {
        (
            message.headers.call_id().cloned(),
            message.headers.cseq().cloned(),
        )
    };
    identity(held) == identity(arrived)
}

/// A `BYE` for a replaced referrer leg, held back until the terminating
/// `NOTIFY` that shares its dialog has been answered.
///
/// Built at registration rather than at send time: the leg it is addressed to has
/// already been promoted out of the call by then, so the leg is kept here with
/// the frame, which is byte-identical to the one the immediate send produced.
pub struct DeferredReferrerBye {
    /// The fully built `BYE`, ready to serialize.
    pub message: SipMessage,
    /// The referrer's leg, off the call: the dialog the `BYE` ends, and the flow
    /// the terminating `NOTIFY` went out on, which the `BYE` follows.
    pub leg: Leg,
    /// When the sweep gives up waiting for the `NOTIFY` to be answered.
    pub deadline: std::time::Instant,
    /// For the log line on either path.
    pub call_id: String,
}

/// Store of `BYE`s owed to a transfer referrer, keyed by the `Via` branch of
/// the terminating `NOTIFY` whose answer releases them.
///
/// New per-transfer state: every entry leaves on the `NOTIFY`'s final response
/// or on the deadline, so the store drains back to baseline under a completed
/// workload (the classic never-evicted-per-call-entry leak). Covered by the
/// co-located steady-state leak test
/// `deferred_referrer_bye_store_drains_to_baseline`.
#[derive(Default)]
pub struct DeferredReferrerByeStore {
    pub entries: DashMap<String, DeferredReferrerBye>,
}

impl DeferredReferrerByeStore {
    /// Hold a `BYE` until the `NOTIFY` on `branch` is answered.
    pub fn insert(&self, branch: &str, deferred: DeferredReferrerBye) {
        self.entries.insert(branch.to_string(), deferred);
    }

    /// Release the `BYE` waiting on this branch, if any. Called from the
    /// response path for every inbound response, so it must stay cheap when
    /// nothing is in flight — which is the steady state.
    pub fn take(&self, branch: &str) -> Option<DeferredReferrerBye> {
        if self.entries.is_empty() {
            return None;
        }
        self.entries.remove(branch).map(|(_, deferred)| deferred)
    }

    /// The `BYE` this response releases, if it is the one the parked `BYE` was
    /// waiting for.
    ///
    /// Any final response releases it, not just a `2xx`: a `481` means the
    /// referrer has already dropped the dialog, so the `BYE` is moot but
    /// harmless, and every other failure still ends the `NOTIFY` transaction
    /// and with it any reason to keep waiting. A provisional does not — the
    /// transaction is still running and the referrer has not read the sipfrag
    /// yet.
    pub fn take_for_response(
        &self,
        message: &SipMessage,
        status_code: u16,
    ) -> Option<DeferredReferrerBye> {
        if status_code < 200 {
            return None;
        }
        self.take(top_via_branch(message)?)
    }

    /// Drain every `BYE` whose referrer never answered its `NOTIFY`.
    pub fn take_expired(&self, now: std::time::Instant) -> Vec<DeferredReferrerBye> {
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
            .filter_map(|key| self.entries.remove(&key).map(|(_, deferred)| deferred))
            .collect()
    }

    /// The number of `BYE`s in flight (leak-test accessor).
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }
}

/// How long a deferred referrer `BYE` waits for its `NOTIFY` to be answered.
///
/// RFC 3261 §17.1.2.2 Timer F (`64*T1`) is the bound on the `NOTIFY`'s own
/// non-INVITE client transaction, so a referrer that has not answered by then
/// is never going to: releasing the `BYE` at exactly that point means the leg
/// is torn down no later than it would have been, and the wait costs nothing
/// against a referrer that answers — which a live one does in milliseconds.
pub const DEFERRED_REFERRER_BYE_TIMEOUT: std::time::Duration =
    std::time::Duration::from_millis(64 * 500);

/// Send a `BYE` that was held back for its terminating `NOTIFY`.
pub fn send_deferred_referrer_bye(deferred: DeferredReferrerBye, state: &DispatcherState) {
    let DeferredReferrerBye {
        message,
        leg,
        call_id,
        ..
    } = deferred;
    debug!(
        call_id = %call_id,
        "B2BUA REFER (terminate): terminating NOTIFY settled — releasing the referrer BYE"
    );
    // Sent now, or after the referrer ACKs a 2xx it has not ACKed yet (RFC 3261
    // §15): an answered NOTIFY does not confirm the dialog.
    send_or_hold_bye(&call_id, &leg, message, ByeSender::Dialog, state);
}

/// Release the referrer `BYE` waiting on this response's branch, if there is
/// one — see [`DeferredReferrerByeStore::take_for_response`] for which
/// responses qualify. Driven from [`handle_response`] for every inbound
/// response.
pub fn release_deferred_referrer_bye(
    message: &SipMessage,
    status_code: u16,
    state: &DispatcherState,
) {
    if let Some(deferred) = state
        .deferred_referrer_bye
        .take_for_response(message, status_code)
    {
        send_deferred_referrer_bye(deferred, state);
    }
}

/// Release every referrer `BYE` whose `NOTIFY` was never answered. Driven from
/// the 500 ms maintenance tick.
pub fn check_deferred_referrer_byes(state: &DispatcherState) {
    for deferred in state
        .deferred_referrer_bye
        .take_expired(std::time::Instant::now())
    {
        warn!(
            call_id = %deferred.call_id,
            "B2BUA REFER (terminate): referrer never answered the terminating NOTIFY — sending the BYE anyway"
        );
        send_deferred_referrer_bye(deferred, state);
    }
}

/// Send the final SIP response to an inbound REFER on the flow it arrived on.
///
/// The single builder every "answer the REFER now" path funnels through — the
/// no-`@b2bua.on_refer`-handler and script-reject arms of [`handle_b2bua_refer`],
/// the control-plane `reject_refer` verb, and the decision-deadline 603 default.
/// RFC 3515 §2.4.2: a REFER is always answered, never silently dropped.
pub fn b2bua_refer_send_final(
    inbound: &InboundMessage,
    message: &SipMessage,
    code: u16,
    reason: &str,
    state: &DispatcherState,
) {
    let response = build_response(
        message,
        code,
        reason,
        state.identity.load().server.as_deref(),
        &[],
    );
    // Kept for the REFER's retransmissions, which get this response again
    // rather than a second decision (RFC 3261 §17.2.2).
    remember_refer_response(&response, state);
    send_message_from(
        response,
        inbound.transport,
        inbound.remote_addr,
        inbound.connection_id,
        Some(inbound.local_addr),
        state,
    );
}

/// The `id` of the subscription a REFER creates: its CSeq number (RFC 3515
/// §2.4.6).
pub fn refer_subscription_id(message: &SipMessage) -> u32 {
    message
        .headers
        .get("CSeq")
        .and_then(|value| value.split_whitespace().next())
        .and_then(|number| number.parse::<u32>().ok())
        .unwrap_or(1)
}

/// The `202 Accepted` to a REFER from the leg `origin_leg`.
///
/// A REFER creates a subscription, so its 2xx is dialog-forming and `Contact`
/// is mandatory in it — RFC 3515 §2.2 marks Contact `m` for both REFER and its
/// 2xx ("REFER creates a dialog, and MAY be Record-Routed, hence MUST contain a
/// single Contact header field value"). `build_response` copies only the
/// mandatory *echo* headers, which is right for a plain response and one header
/// short for this one. It is the leg's own local contact, the same value the
/// NOTIFYs carry, so the referrer sees one target for the whole subscription.
pub fn build_refer_accepted(
    message: &SipMessage,
    origin_leg: Option<&Leg>,
    state: &DispatcherState,
) -> SipMessage {
    let mut accepted = build_response(
        message,
        202,
        "Accepted",
        state.identity.load().server.as_deref(),
        &[],
    );
    if let Some(contact) = origin_leg.and_then(|leg| leg.dialog.local_contact.clone()) {
        if !accepted.headers.has("Contact") {
            accepted.headers.set("Contact", contact);
        }
    }
    advertise_supported_options(&mut accepted.headers);
    accepted
}

/// Answer a REFER `202 Accepted` on the flow it arrived on and follow it with
/// the first NOTIFY (sipfrag `100 Trying`), which opens the implicit
/// subscription for `expires` seconds. Returns whether the NOTIFY was built —
/// it is not when the referrer's leg is no longer on the call.
///
/// RFC 3515 §2.4.4 orders these: the 202 is what tells the referrer the
/// subscription exists, so a NOTIFY that overtakes it can be rejected as being
/// for an unknown subscription. They are enqueued as one ordered unit because
/// two separate sends do NOT order on UDP — the workers share the outbound
/// channel and each owns its own SO_REUSEPORT socket, so the NOTIFY could and
/// did win the race.
pub fn send_refer_accepted(
    inbound: &InboundMessage,
    message: &SipMessage,
    call_id: &str,
    from_a_leg: bool,
    refer_cseq: u32,
    expires: u32,
    state: &DispatcherState,
) -> bool {
    let notify_cseq = state.call_actors.reserve_leg_cseq(call_id, from_a_leg);
    let origin_leg = state.call_actors.clone_leg(call_id, from_a_leg);
    let accepted = build_refer_accepted(message, origin_leg.as_ref(), state);
    // Kept for the REFER's retransmissions: its 202 was lost, and it is owed
    // that 202 again, not a second transfer (RFC 3261 §17.2.2).
    state
        .answered_refers
        .answered(call_id, &accepted, std::time::Instant::now());
    let mut ordered = vec![accepted];

    if let (Some(cseq), Some(leg)) = (notify_cseq, origin_leg) {
        let extra_headers = [
            (
                "Event",
                crate::b2bua::transfer::refer_event_header(refer_cseq),
            ),
            (
                "Subscription-State",
                crate::b2bua::transfer::subscription_state_header(
                    &crate::b2bua::transfer::TransferState::Trying,
                    expires,
                ),
            ),
        ];
        if let Some(notify) = build_b2bua_in_dialog_request(
            &leg,
            state,
            Method::Notify,
            cseq,
            &extra_headers,
            Some((
                "message/sipfrag",
                crate::b2bua::transfer::build_sipfrag_body(100, "Trying").into_bytes(),
            )),
        ) {
            ordered.push(notify);
        }
    }
    let notified = ordered.len() > 1;

    send_messages_in_order_from(
        ordered,
        inbound.transport,
        inbound.remote_addr,
        inbound.connection_id,
        Some(inbound.local_addr),
        state,
    );
    notified
}

/// A NOTIFY for a REFER subscription, with the flow it goes out on: the
/// referrer's dialog route, not the flow the REFER arrived on, which a later
/// NOTIFY has no claim to.
pub struct ReferNotify {
    pub message: SipMessage,
    pub transport: Transport,
    pub destination: SocketAddr,
    pub connection_id: ConnectionId,
    pub local_addr: Option<SocketAddr>,
}

/// Build the NOTIFY that ends a REFER subscription: a sipfrag of `code` and
/// `reason` with `Subscription-State: terminated` (RFC 3515 §2.4.4), on the
/// referrer's leg of the call.
///
/// `None` when the call or that leg is gone: there is no dialog left to send it
/// in. Only builds — what else ending the subscription takes (releasing the
/// referrer, clearing the record of it) is the caller's.
pub fn build_refer_final_notify(
    call_id: &str,
    referrer_on_a_leg: bool,
    event_id: u32,
    code: u16,
    reason: &str,
    state: &DispatcherState,
) -> Option<ReferNotify> {
    let cseq = state
        .call_actors
        .reserve_leg_cseq(call_id, referrer_on_a_leg)?;
    let referrer_leg = state.call_actors.clone_leg(call_id, referrer_on_a_leg)?;
    build_refer_final_notify_for_leg(&referrer_leg, cseq, event_id, code, reason, state)
}

/// [`build_refer_final_notify`] on a referrer's dialog in hand, with the CSeq
/// already taken: the leg is wherever it is found, on the call or parked off
/// it, and the NOTIFY goes on that dialog whatever slot it was accepted in.
pub fn build_refer_final_notify_for_leg(
    referrer_leg: &Leg,
    cseq: u32,
    event_id: u32,
    code: u16,
    reason: &str,
    state: &DispatcherState,
) -> Option<ReferNotify> {
    let outcome = if (200..300).contains(&code) {
        crate::b2bua::transfer::TransferState::Succeeded
    } else {
        crate::b2bua::transfer::TransferState::Failed {
            code,
            reason: reason.to_string(),
        }
    };
    let extra_headers = [
        (
            "Event",
            crate::b2bua::transfer::refer_event_header(event_id),
        ),
        (
            "Subscription-State",
            crate::b2bua::transfer::subscription_state_header(&outcome, 0),
        ),
    ];
    let message = build_b2bua_in_dialog_request(
        referrer_leg,
        state,
        Method::Notify,
        cseq,
        &extra_headers,
        Some((
            "message/sipfrag",
            crate::b2bua::transfer::build_sipfrag_body(code, reason).into_bytes(),
        )),
    )?;
    let (destination, transport) = resolve_in_dialog_destination(
        &referrer_leg.dialog.route_set,
        state,
        referrer_leg.transport.remote_addr,
        referrer_leg.transport.transport,
    );
    Some(ReferNotify {
        message,
        transport,
        destination,
        connection_id: referrer_leg.transport.connection_id,
        local_addr: referrer_leg.transport.local_addr,
    })
}

/// The window a controlled call's inbound REFER waits for an `accept_refer` /
/// `reject_refer` decision before the sweep applies the 603 default.
///
/// Reuses the control app's handoff-deadline knob (the same "how long to wait for
/// the controller to act" budget), flooring a disabled (`0`) value at 30 s so the
/// REFER is always answered inside the referrer's transaction (RFC 3261 Timer F =
/// 64·T1 ≈ 32 s) — a REFER left pending forever would strand the referrer.
pub fn refer_decision_deadline(bus: &crate::control::ControlBus) -> std::time::Duration {
    match bus.handoff_deadline_ms() {
        0 => std::time::Duration::from_secs(30),
        ms => std::time::Duration::from_millis(ms),
    }
}

/// How long `@b2bua.on_refer` has to decide on a REFER before the sweep
/// answers it `603 Decline`: inside the REFER's own transaction lifetime (64*T1,
/// RFC 3261 §17.2.2), the same default a controller's decision gets.
const SCRIPT_REFER_DECISION_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

/// Who sent a REFER: the call it arrived on and the leg of it.
pub struct Referrer<'a> {
    /// The `CallActor` id.
    pub call_id: &'a str,
    pub from_a_leg: bool,
    pub from_tag: Option<&'a str>,
}

/// The control channel owning the call a REFER arrived on, with the SIP Call-ID
/// it is bound to.
///
/// A channel is bound to one Call-ID, the A-leg's. A REFER from the B-leg
/// travels on a dialog of its own, with a Call-ID siphon generated, so it is
/// resolved through the call it belongs to rather than by its own Call-ID —
/// which is what a party transferring a call it *answered* sends.
fn controlling_channel(
    bus: &crate::control::ControlBus,
    call_id: &str,
    sip_call_id: &str,
    state: &DispatcherState,
) -> Option<(String, String)> {
    if let Some(channel_id) = bus.channel_id_for_sip_call_id(sip_call_id) {
        return Some((channel_id, sip_call_id.to_string()));
    }
    let a_leg_call_id = state
        .call_actors
        .get_call(call_id)
        .map(|call| call.a_leg.dialog.call_id.clone())?;
    let channel_id = bus.channel_id_for_sip_call_id(&a_leg_call_id)?;
    Some((channel_id, a_leg_call_id))
}

/// A call's A-leg was replaced by another party: bind the call's control
/// channel to the new A-leg's Call-ID.
///
/// A channel is bound to its call's A-leg Call-ID, and every verb finds the
/// call through it. A transfer that replaces the A-leg, or a `Replaces`
/// takeover, retires that Call-ID, so a channel left on it addresses nothing:
/// its verbs answer `not_found` and the call's events have nowhere to go.
/// `previous` is the Call-ID the channel was bound to. Returns whether a
/// channel was moved.
pub fn channel_follows_a_leg(
    bus: &crate::control::ControlBus,
    state: &DispatcherState,
    call_id: &str,
    previous: &str,
) -> bool {
    let Some(current) = state
        .call_actors
        .get_call(call_id)
        .map(|call| call.a_leg.dialog.call_id.clone())
    else {
        return false;
    };
    if current == previous {
        return false;
    }
    let Some(channel_id) = bus.channel_id_for_sip_call_id(previous) else {
        return false;
    };
    let moved = bus.rebind_channel(&channel_id, call_id, &current);
    if moved {
        info!(
            call_id = %call_id,
            channel = %channel_id,
            from = %previous,
            to = %current,
            "control plane: channel follows its call to the new A-leg dialog"
        );
    }
    moved
}

/// [`channel_follows_a_leg`] on the process's control plane, when there is one.
pub fn control_channel_follows_a_leg(state: &DispatcherState, call_id: &str, previous: &str) {
    if let Some(bus) = crate::control::ControlBus::global() {
        channel_follows_a_leg(&bus, state, call_id, previous);
    }
}

/// What a controller needs to know about a dialog this node hosts, when a
/// `Replaces` names it: the call it belongs to, the channel controlling that
/// call, which leg of it the dialog is, the channel that call is bridged with
/// and the party that stays when the named one is replaced (`peer`).
///
/// A `Replaces` carries a Call-ID and two tags, none of which a controller
/// ever sees: it addresses calls by channel. This is the translation.
pub fn hosted_dialog(
    bus: &crate::control::ControlBus,
    state: &DispatcherState,
    matched: &crate::b2bua::actor::ReplacesMatch,
) -> serde_json::Value {
    let (channel, bridged_with, peer) = state
        .call_actors
        .get_call(&matched.call_id)
        .map(|call| {
            (
                bus.channel_id_for_sip_call_id(&call.a_leg.dialog.call_id),
                call.bridge
                    .as_ref()
                    .and_then(|bridge| bus.channel_id_for_sip_call_id(&bridge.peer_sip_call_id)),
                hosted_peer(bus, state, &call, matched),
            )
        })
        .unwrap_or_default();
    serde_json::json!({
        "call_actor_id": matched.call_id,
        "channel": channel,
        "leg": if matched.on_a_leg { "a" } else { "b" },
        "bridged_with": bridged_with,
        "peer": peer,
    })
}

/// The party that stays when the dialog `matched` names is replaced, as
/// `{leg, sip_call_id, leg_id, channel}`; `null` when nobody is connected to it.
///
/// - A bridged call: the bridge peer's caller, whose channel is `bridged_with`.
/// - Otherwise the A-leg's peer is the call's winning B-leg (a dialled leg has
///   no channel), and the winning B-leg's peer is the A-leg.
/// - A fork loser, or a call with no winner and no bridge, has none.
fn hosted_peer(
    bus: &crate::control::ControlBus,
    state: &DispatcherState,
    call: &crate::b2bua::actor::CallActor,
    matched: &crate::b2bua::actor::ReplacesMatch,
) -> serde_json::Value {
    let describe = |leg_side: &str, leg: &crate::b2bua::actor::Leg| {
        serde_json::json!({
            "leg": leg_side,
            "sip_call_id": leg.dialog.call_id,
            "leg_id": leg.id.to_string(),
            "channel": bus.channel_id_for_sip_call_id(&leg.dialog.call_id),
        })
    };
    if let Some(bridge) = call.bridge.as_ref() {
        return state
            .call_actors
            .get_call(&bridge.peer_call_id)
            .map(|peer_call| describe("a", &peer_call.a_leg))
            .unwrap_or(serde_json::Value::Null);
    }
    let winner = call.winning_b_leg();
    if matched.on_a_leg {
        return winner
            .map(|leg| describe("b", leg))
            .unwrap_or(serde_json::Value::Null);
    }
    match winner {
        Some(leg) if leg.id.to_string() == matched.leg_id => describe("a", &call.a_leg),
        _ => serde_json::Value::Null,
    }
}

/// Hold a REFER on a controlled call for its owning app, and tell the app.
///
/// `None` when the REFER was taken: held and reported as `TransferRequested`,
/// absorbed as a retransmission, or answered `491 Request Pending` because
/// another REFER on the same call is still awaiting its decision or its
/// application's report (RFC 3261 §21.4.27 — the request is not dropped, and
/// the referrer may try again). The request is handed back when no app controls
/// the call.
pub fn hold_controlled_refer(
    bus: &crate::control::ControlBus,
    inbound: InboundMessage,
    message: SipMessage,
    refer_to: &crate::sip::headers::refer::ReferTo,
    referrer: &Referrer<'_>,
    state: &DispatcherState,
) -> Option<(InboundMessage, SipMessage)> {
    let call_id = referrer.call_id;
    let sip_call_id = message.headers.call_id().cloned().unwrap_or_default();
    let Some((channel_id, channel_call_id)) =
        controlling_channel(bus, call_id, &sip_call_id, state)
    else {
        return Some((inbound, message));
    };
    if answer_refer_during_controller_transfer(&inbound, &message, referrer, state) {
        return None;
    }
    // Held under the call, not under the Call-ID its channel stands on today.
    let held = state.pending_inbound_refer.hold(
        call_id,
        PendingInboundRefer {
            inbound,
            message,
            refer_to: refer_to.clone(),
            deadline: std::time::Instant::now() + refer_decision_deadline(bus),
            channel_sip_call_id: channel_call_id.clone(),
        },
    );
    match held {
        ReferHold::Held => {
            // The dialog an attended transfer names, when this node hosts it.
            let replaces_local = refer_to.replaces.as_ref().and_then(|replaces| {
                state
                    .call_actors
                    .find_call_by_replaces_dialog(
                        &replaces.call_id,
                        &replaces.from_tag,
                        &replaces.to_tag,
                    )
                    .map(|matched| hosted_dialog(bus, state, &matched))
            });
            bus.forward_transfer_requested(
                &channel_id,
                &channel_call_id,
                refer_to,
                crate::control::TransferReferrer {
                    from_tag: referrer.from_tag,
                    from_a_leg: referrer.from_a_leg,
                    sip_call_id: &sip_call_id,
                    replaces_local,
                },
            );
            info!(
                call_id = %call_id,
                %sip_call_id,
                channel = %channel_id,
                from_a_leg = referrer.from_a_leg,
                target = %refer_to.uri,
                "B2BUA REFER: controlled call — TransferRequested, awaiting accept/reject"
            );
        }
        // A REFER retransmit (non-INVITE over UDP retransmits to Timer F): a
        // decision is already pending, so absorb it rather than emit a
        // duplicate event or reset the deadline.
        ReferHold::Retransmit => {
            debug!(call_id = %call_id, %sip_call_id, "B2BUA REFER: retransmit for a pending controlled transfer — absorbed");
        }
        ReferHold::Busy(second) => {
            warn!(
                call_id = %call_id,
                %sip_call_id,
                "B2BUA REFER: another REFER on this call is still awaiting its decision — 491"
            );
            b2bua_refer_send_final(
                &second.inbound,
                &second.message,
                491,
                "Request Pending",
                state,
            );
        }
    }
    None
}

/// Handle an in-dialog REFER (RFC 3515) belonging to a tracked B2BUA call.
///
/// This is the intercept that stops the REFER loop: without it, an in-dialog
/// REFER whose Request-URI names siphon is proxy-relayed by R-URI back at
/// siphon's advertised address and ping-pongs against the trunk until
/// Max-Forwards drains. Here siphon owns the transfer instead.
///
/// Flow: resolve the dialog leg the REFER arrived on (by dialog identity, never
/// source socket — a peer may reconnect per transaction over TLS), parse Refer-To,
/// then split on ownership:
///   - **Controlled call** (handed to an external control app): hold the REFER
///     un-answered, emit a `TransferRequested` event to the owning connection,
///     and arm the decision deadline. The app decides via `accept_refer` /
///     `reject_refer`; a missed deadline applies the 603 default. The in-process
///     `@b2bua.on_refer` path does NOT run.
///   - **Uncontrolled call**: fire `@b2bua.on_refer(call)`, then act on the
///     deferred action:
///     - no `@b2bua.on_refer` handler registered → local `603 Decline` (siphon
///       *does* implement REFER, so `501 Not Implemented` would be untruthful),
///     - `reject_refer(code, reason)` → that final response,
///     - `accept_refer(...)` → run the transfer in the resolved mode
///       (siphon-terminated by default, transparent forward when selected).
///
/// Every path answers the REFER — never a silent drop, never a proxy relay.
pub fn handle_b2bua_refer(inbound: InboundMessage, message: SipMessage, state: &DispatcherState) {
    let bus = crate::control::ControlBus::global();
    handle_b2bua_refer_on(bus.as_deref(), inbound, message, state);
}

/// [`handle_b2bua_refer`] with the control plane named: `None` when there is
/// none, and every call is then uncontrolled.
pub fn handle_b2bua_refer_on(
    bus: Option<&crate::control::ControlBus>,
    inbound: InboundMessage,
    message: SipMessage,
    state: &DispatcherState,
) {
    let sip_call_id = message
        .headers
        .get("Call-ID")
        .map(|s| s.to_string())
        .unwrap_or_default();

    let call_id = match state.call_actors.find_by_message(&message) {
        Some(id) => id,
        None => {
            // Raced a concurrent teardown. 481 like the no-dialog-leg arm below,
            // never a silent drop (RFC 3515 §2.4.2 defers to RFC 3261 §12.2.2).
            warn!(sip_call_id = %sip_call_id, "B2BUA REFER: no matching call — 481");
            let response = build_response(
                &message,
                481,
                "Call/Transaction Does Not Exist",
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
            return;
        }
    };

    // In-dialog direction by dialog identity (RFC 3261 §12), never source
    // socket — a Call-ID matching no live dialog leg is answered 481.
    let from_tag = message.typed_from().ok().flatten().and_then(|na| na.tag);
    let from_a_leg = match state
        .call_actors
        .get_call(&call_id)
        .and_then(|call| call.request_direction(&sip_call_id, from_tag.as_deref()))
    {
        Some(crate::b2bua::actor::LegSide::A) => true,
        Some(crate::b2bua::actor::LegSide::B) => false,
        None => {
            warn!(sip_call_id = %sip_call_id, "B2BUA REFER: Call-ID matches no dialog leg — 481");
            let response = build_response(
                &message,
                481,
                "Call/Transaction Does Not Exist",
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
            return;
        }
    };

    // A REFER already decided on, arriving again because its final response
    // was lost or is still on its way: answered as it was, and shown to neither
    // the application nor the script as a new request (RFC 3261 §17.2.2).
    if answer_refer_retransmission(&inbound, &message, &call_id, state) {
        return;
    }

    // Parse Refer-To (+ any embedded Replaces). A missing/malformed Refer-To is
    // a client error (RFC 3515 §2.4.1) — 400, don't relay.
    let refer_to = match message
        .headers
        .get("Refer-To")
        .or_else(|| message.headers.get("r"))
        .map(|value| crate::sip::headers::refer::parse_refer_to(value))
    {
        Some(Ok(refer_to)) => refer_to,
        _ => {
            warn!(call_id = %call_id, "B2BUA REFER: missing or malformed Refer-To — 400");
            b2bua_refer_send_final(&inbound, &message, 400, "Bad Request", state);
            return;
        }
    };

    // One transfer at a time: while another is being carried out on this call
    // the REFER is refused, before an application or a script is shown it.
    if refuse_refer_during_transfer(&inbound, &message, &call_id, state) {
        return;
    }

    // Control-plane interception (RFC 3515 on a *controlled* call): when the call
    // has been handed to an external control app, that app owns the transfer
    // decision — NOT the in-process `@b2bua.on_refer` path. Hold the REFER
    // un-answered, surface it as a `TransferRequested` event on the owning
    // connection, and arm the decision deadline (603 Decline default on timeout,
    // matching the no-handler default below). An UNCONTROLLED call falls through
    // to the Python path unchanged — the control interception is only for
    // controlled calls.
    let (inbound, message) = match bus {
        Some(bus) => {
            let referrer = Referrer {
                call_id: &call_id,
                from_a_leg,
                from_tag: from_tag.as_deref(),
            };
            match hold_controlled_refer(bus, inbound, message, &refer_to, &referrer, state) {
                None => return,
                Some(uncontrolled) => uncontrolled,
            }
        }
        None => (inbound, message),
    };

    // Fire @b2bua.on_refer(call). No handler → local 603 Decline (loop killer for
    // scripts that don't handle REFER at all).
    let engine_state = state.engine.state();
    let handlers = engine_state.handlers_for(&HandlerKind::B2buaRefer);
    if handlers.is_empty() {
        debug!(call_id = %call_id, "B2BUA REFER: no @b2bua.on_refer handler — 603 Decline");
        b2bua_refer_send_final(&inbound, &message, 603, "Decline", state);
        return;
    }

    // A transfer accepted in mode "script" is still awaiting the script's
    // report: a retransmission of its REFER gets the 202 again, any other
    // REFER on the call 491 (RFC 3261 §21.4.27).
    let referrer = Referrer {
        call_id: &call_id,
        from_a_leg,
        from_tag: from_tag.as_deref(),
    };
    if answer_refer_during_controller_transfer(&inbound, &message, &referrer, state) {
        return;
    }

    // The handler decides from here, and every path out of it answers. A copy
    // of this REFER arriving on another worker meanwhile is absorbed instead
    // of running the handler, and the transfer, a second time.
    state
        .answered_refers
        .proceeding(&call_id, &message, std::time::Instant::now());

    // `call.source_ip` and `call.transport` are the caller's, as they are in
    // every other handler: a script tells its two sides apart by them
    // (`from_gateway()`, `source_ip_in()`), and which party sent this REFER is
    // `call.refer_side`. Taken from the REFER, a transfer by the callee showed
    // the script the callee's address under the caller's name.
    let (caller_source, caller_transport) = match state.call_actors.clone_leg(&call_id, true) {
        Some(a_leg) => (
            a_leg.transport.remote_addr.ip().to_string(),
            format!("{}", a_leg.transport.transport).to_lowercase(),
        ),
        None => (
            inbound.remote_addr.ip().to_string(),
            format!("{}", inbound.transport).to_lowercase(),
        ),
    };
    let mut py_call = PyCall::new(
        call_id.clone(),
        Arc::new(std::sync::Mutex::new(message.clone())),
        caller_source,
        caller_transport,
    )
    .with_flow(py_flow_from_inbound(&inbound));

    // Held while the handler runs, for `call.accept_refer(mode="script")` to
    // answer at once: a script that carries the REFER out itself does the
    // work inside the handler, after the 202 (RFC 3515 §2.4.2), not before
    // it. Taken back once the handler returns for any other decision. A
    // handler that outlives the deadline leaves it to the sweep's 603.
    match state.pending_inbound_refer.hold(
        &call_id,
        PendingInboundRefer {
            inbound,
            message: message.clone(),
            refer_to: refer_to.clone(),
            deadline: std::time::Instant::now() + SCRIPT_REFER_DECISION_DEADLINE,
            channel_sip_call_id: sip_call_id.clone(),
        },
    ) {
        ReferHold::Held => {}
        ReferHold::Retransmit => {
            debug!(call_id = %call_id, "B2BUA REFER: retransmit of a REFER its script is deciding on — absorbed");
            return;
        }
        ReferHold::Busy(second) => {
            warn!(call_id = %call_id, "B2BUA REFER: another REFER on this call is still awaiting its decision — 491");
            b2bua_refer_send_final(
                &second.inbound,
                &second.message,
                491,
                "Request Pending",
                state,
            );
            return;
        }
    }
    py_call.set_refer_to(refer_to.uri.clone(), refer_to.replaces.clone());
    // Which side referred decides which side survives, and therefore what the
    // surviving pair's media profile has to be (see `accept_refer(profile=…)`).
    py_call.set_refer_from_a_leg(from_a_leg);
    // The call the `Replaces` names, read here and not from the handler: a
    // store read while attached to Python is what script-dispatch rule 4 bans.
    py_call.set_refer_replaces_call(refer_to.replaces.as_ref().and_then(|replaces| {
        state
            .call_actors
            .replaced_dialog_party(&replaces.call_id, &replaces.from_tag, &replaces.to_tag)
            .map(|(party, _)| party)
    }));

    let (action, ignored_overrides) = Python::attach(|python| {
        let call_obj = match Py::new(python, py_call) {
            Ok(obj) => obj,
            Err(error) => {
                error!("failed to create PyCall for on_refer: {error}");
                return (
                    CallAction::RejectRefer {
                        code: 500,
                        reason: "Script Error".to_string(),
                    },
                    false,
                );
            }
        };
        for handler in &handlers {
            let callable = handler.callable.bind(python);
            match callable.call1((call_obj.bind(python),)) {
                Ok(ret) => {
                    if handler.is_async {
                        if let Err(error) = run_coroutine(python, &ret) {
                            record_script_error("async B2BUA on_refer", &error);
                            return (
                                CallAction::RejectRefer {
                                    code: 500,
                                    reason: "Script Error".to_string(),
                                },
                                false,
                            );
                        }
                    }
                }
                Err(error) => {
                    record_script_error("B2BUA on_refer", &error);
                    return (
                        CallAction::RejectRefer {
                            code: 500,
                            reason: "Script Error".to_string(),
                        },
                        false,
                    );
                }
            }
        }
        let borrowed = call_obj.borrow(python);
        // The B-leg shaping setters belong to the `on_invite` → `dial()` path:
        // they are read off the PyCall built there, and this one is a throwaway
        // whose only surviving output is the action below. Silently doing
        // nothing is the expensive failure — the script looks like it steered
        // the transferred leg and the wire says otherwise — so say so.
        //
        // Message mutations (`set_header`, `rewrite_identities`) are the same
        // shape and worse to detect: they land on this call's own clone of the
        // REFER, while the leg is dialled from a clone of the *stored* A-leg
        // INVITE. `accept_refer`'s own arguments are what reach the new leg.
        let ignored_overrides = borrowed.contact_override().is_some()
            || borrowed.contact_user_override().is_some()
            || borrowed.from_host_override().is_some()
            || borrowed.to_host_override().is_some();
        (borrowed.action().clone(), ignored_overrides)
    });

    // Decided by the script on the spot (`accept_refer(mode="script")`), or
    // already answered by the deadline sweep or the referrer's BYE.
    let Some(PendingInboundRefer {
        inbound, message, ..
    }) = state.pending_inbound_refer.take(&call_id)
    else {
        debug!(call_id = %call_id, ?action, "B2BUA REFER: answered while the handler ran");
        return;
    };

    if ignored_overrides {
        warn!(
            call_id = %call_id,
            "B2BUA on_refer: set_contact_uri / set_contact_user / set_from_host / set_to_host have no effect in this handler — they shape a leg dialled by call.dial(), and a transfer leg is dialled from the stored A-leg INVITE. Use accept_refer(target=…, next_hop=…, number_policy=…) instead"
        );
    }

    match action {
        CallAction::RejectRefer { code, reason } => {
            debug!(call_id = %call_id, code, "B2BUA REFER: script rejected");
            b2bua_refer_send_final(&inbound, &message, code, &reason, state);
        }
        CallAction::AcceptRefer {
            target,
            next_hop,
            mode,
            profile,
            number_shape,
            gateway_group,
        } => {
            let mode = effective_refer_mode(state, mode);
            let target_uri = target.unwrap_or_else(|| refer_to.uri.clone());
            let dial = ReplacementDial {
                gateway_group,
                ..ReplacementDial::default()
            };
            // A member of the group the script named, checked when it accepted;
            // gone since, the REFER is answered rather than left hanging.
            let next_hop = match super::dial_gateway_group::transfer_next_hop(
                next_hop.as_deref(),
                &dial,
                state,
            ) {
                Ok(next_hop) => next_hop,
                Err(refusal) => {
                    warn!(call_id = %call_id, "B2BUA REFER: {refusal} — 503");
                    b2bua_refer_send_final(&inbound, &message, 503, "Service Unavailable", state);
                    return;
                }
            };
            b2bua_refer_accept(
                inbound,
                message,
                &call_id,
                from_a_leg,
                &target_uri,
                next_hop.as_deref(),
                refer_to.replaces.clone(),
                mode,
                profile.as_deref(),
                number_shape.as_ref(),
                &dial,
                state,
            );
        }
        // Any other (or no) action from the handler: the script neither accepted
        // nor rejected. Decline locally rather than leave the referrer hanging or
        // fall through to a relay (RFC 3515 — the recipient must answer).
        other => {
            debug!(call_id = %call_id, ?other, "B2BUA REFER: handler took no accept/reject action — 603 Decline");
            b2bua_refer_send_final(&inbound, &message, 603, "Decline", state);
        }
    }
}
