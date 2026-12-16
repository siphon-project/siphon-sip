//! The timer wheel: firing due entries and acting on what they produce.
//!
//! Transaction timers, B2BUA retransmits and media-session cleanup all land
//! here, so this runs on every sweep tick regardless of call rate.

use super::*;

/// Drop siphon-sip's own media-session bookkeeping for a call the media engine
/// already reaped (media-timeout). The engine owns the call and tore it down
/// before emitting the `MediaTimeout` event, so a later safety-net `delete`
/// would just return "unknown call". Every safety-net delete site is gated on
/// `if let Some(session) = rtpengine_sessions.remove(&…)`, so removing the
/// record here makes those sites no-ops — no delete is issued.
///
/// `call_id` is the engine call the event names. A bridged pair's is an id of
/// its own, stored under the anchor's SIP Call-ID, so the record is found
/// through the engine call rather than by that id as a key.
///
/// Returns true if a record was actually present (i.e. we cleared something).
pub(super) fn clear_media_session_on_timeout(
    rtpengine_sessions: Option<&Arc<crate::rtpengine::session::MediaSessionStore>>,
    call_id: &str,
) -> bool {
    let Some(store) = rtpengine_sessions else {
        return false;
    };
    let Some(key) = store.session_key_for_engine_call(call_id) else {
        return false;
    };
    if store.remove(&key).is_none() {
        return false;
    }
    debug!(
        engine_call_id = %call_id,
        call_id = %key,
        "media timeout: dropped media-session bookkeeping (engine already reaped call)"
    );
    true
}

/// The local UDP socket [`send_to_target`] will egress from for `destination`,
/// given the caller's own pin.
///
/// Mirrors that helper's UDP arm exactly — IPsec auto-source first (the kernel
/// XFRM selector requires it), then the caller's pin — so anything that has to
/// predict where a datagram will leave from (a retransmit schedule, a
/// transaction timer entry) agrees with where it actually left from. Stream
/// transports get `None`: they are reached over a live connection keyed by
/// `connection_id`, and RFC 3261 §17.1.1.2/§17.1.2.2 do not retransmit on a
/// reliable transport anyway.
pub(super) fn udp_egress_source(
    transport: Transport,
    destination: SocketAddr,
    pin: Option<SocketAddr>,
) -> Option<SocketAddr> {
    match transport {
        Transport::Udp => crate::script::api::ipsec::outbound_local_addr_for(destination).or(pin),
        _ => None,
    }
}

/// The local socket a relayed request will actually leave from, so the client
/// transaction's Timer A / Timer E retransmits egress from the same place the
/// first attempt did.
///
/// A retransmission that leaves a different socket is not a retransmission: on
/// a multi-listener host the fallback is the *default* UDP channel — the first
/// configured listener, typically the plain `:5060` — so a request relayed over
/// an IPsec-protected flow would have its retries emitted outside the SA and
/// silently dropped by the peer's kernel selector (3GPP TS 33.203 §7.4). The
/// first send has resolved this correctly since flows shipped; the timer entry
/// pinned `None` and quietly downgraded every retry.
///
/// A captured flow wins outright — that branch bypasses [`send_to_target`] and
/// writes to the flow's socket (`flow_local_addr`) directly. Everything else defers to
/// [`udp_egress_source`].
pub(super) fn client_retransmit_source(
    outbound_transport: Transport,
    destination: SocketAddr,
    flow_local_addr: Option<SocketAddr>,
    send_socket: Option<&crate::transport::SendSocket>,
) -> Option<SocketAddr> {
    if outbound_transport == Transport::Udp {
        if let Some(local) = flow_local_addr {
            return Some(local);
        }
    }
    udp_egress_source(
        outbound_transport,
        destination,
        send_socket.map(|pin| pin.addr),
    )
}

/// The transaction layer's timers as the `transaction:` block of the
/// configuration sets them, or their defaults without one.
pub(super) fn transaction_timers(
    transaction: Option<&crate::config::TransactionConfig>,
) -> TimerConfig {
    let mut timers = TimerConfig::default();
    if let Some(transaction) = transaction {
        timers.auto_100_trying = transaction.auto_emit_100_trying;
        timers.auto_100_delay =
            std::time::Duration::from_millis(transaction.auto_emit_100_trying_delay_ms);
        timers.timer_c_secs = transaction.timer_c_secs;
        // Seconds in a u16: a longer timeout (over 18 hours) is held at the
        // most it can say, which mod.rs warns about at startup.
        timers.timer_f_secs = transaction
            .timeout_secs
            .and_then(|secs| std::num::NonZeroU16::new(u16::try_from(secs).unwrap_or(u16::MAX)));
    }
    timers
}

/// RFC 3261 §16.6 step 11: "Timer C MUST be set for each client transaction
/// when an INVITE request is proxied. The timer MUST be larger than 3
/// minutes." Whether `timer_c_secs` is not.
pub(super) fn timer_c_is_below_the_rfc_minimum(timer_c_secs: u32) -> bool {
    timer_c_secs <= 180
}

/// Re-emit every siphon-originated B2BUA request whose RFC 3261 §17.1
/// retransmit interval has elapsed, and reap the schedules that reached 64·T1.
///
/// Runs on the same 100 ms tick as [`fire_expired_timers`] and costs nothing
/// when nothing is armed — entries exist only for requests still awaiting
/// their first response.
///
/// Each retransmission goes back out through [`send_outbound_from`] with the
/// **original** `source_local_addr`, so a flow-pinned B-leg's retransmit leaves
/// the same protected socket the first attempt did. Falling back to the default
/// listener here would put the retry outside the IPsec SA, which is precisely
/// the failure this whole path exists to survive (3GPP TS 33.203 §7.4).
pub(super) fn sweep_b2bua_retransmits(state: &DispatcherState) {
    sweep_b2bua_retransmits_at(state, std::time::Instant::now());
}

/// [`sweep_b2bua_retransmits`] as of `now`.
pub(super) fn sweep_b2bua_retransmits_at(state: &DispatcherState, now: std::time::Instant) {
    use crate::b2bua::retransmit::Due;

    // `due` walks every shard, so skip it outright on a proxy-only deployment
    // or a B2BUA with nothing in flight — one relaxed atomic read per tick.
    if !state.b2bua_retransmits.is_armed() {
        return;
    }

    for event in state.b2bua_retransmits.due(now) {
        match event {
            Due::Send {
                key,
                data,
                target,
                attempt,
            } => {
                debug!(
                    branch = %key.branch,
                    method = %key.method.as_str(),
                    destination = %target.destination,
                    source = ?target.source_local_addr,
                    transport = %target.transport,
                    attempt,
                    size = data.len(),
                    "B2BUA: retransmitting request (RFC 3261 §17.1)"
                );
                send_outbound_from(
                    data,
                    target.transport,
                    target.destination,
                    target.connection_id,
                    target.source_local_addr,
                    state,
                );
            }
            Due::GaveUp {
                key,
                data,
                destination,
                attempts,
            } => {
                warn!(
                    branch = %key.branch,
                    method = %key.method.as_str(),
                    %destination,
                    attempts,
                    "B2BUA: no response within the transaction timeout — giving up on retransmitting request"
                );
                // Timer B (RFC 3261 §17.1.1.2): the INVITE's client transaction
                // is over. A leg siphon had given up on, whose CANCEL was still
                // waiting for a provisional (§9.1), ends here with it, and no
                // CANCEL is ever sent.
                if key.method == crate::sip::message::Method::Invite {
                    state.call_actors.invite_transaction_timed_out(&key.branch);
                    // A re-INVITE tracked on a call ends as the 408 it
                    // stands for (§8.1.3.1).
                    super::b2bua::reinvite_timed_out(&key.branch, &data, destination, state);
                }
            }
        }
    }
}

/// Fire all expired timers in the timer wheel.
pub(super) fn fire_expired_timers(state: &DispatcherState) {
    fire_expired_timers_at(state, std::time::Instant::now());
}

/// [`fire_expired_timers`] as of `now`.
pub(super) fn fire_expired_timers_at(state: &DispatcherState, now: std::time::Instant) {
    let mut fired: Vec<TimerEntry> = Vec::new();

    state.timer_wheel.retain(|_id, entry| {
        if now >= entry.fires_at {
            // Deref out of the box: the wheel owns boxes, the fired list is
            // consumed by value below.
            fired.push((**entry).clone());
            false // remove from wheel
        } else {
            true
        }
    });

    for entry in fired {
        // Non-ACK INVITE auto-ban signal. Timer H is the INVITE *server*
        // transaction timeout (RFC 3261 §17.2.1 — a non-2xx final was sent and no
        // ACK arrived within 64*T1). That is exactly the toll-fraud-scanner
        // pattern: the peer sent an INVITE, got the 401/403, and walked away
        // without ACKing. `entry.destination` is the UAC (the source), so this can
        // only ever count against the originator — never a downstream relay/trunk
        // (whose failures would surface as ICT Timer B, deliberately not counted).
        if matches!(entry.name, TimerName::H) {
            if let (Some(ban), Some(dest)) = (crate::security::auto_ban(), entry.destination) {
                if ban.record_failure(dest.ip()) {
                    warn!(source = %dest.ip(), "auto-ban: source banned (non-ACK INVITE timeout)");
                }
                if let Some(metrics) = crate::metrics::try_metrics() {
                    metrics.auth_failures_total.inc();
                }
            }
        }

        let event = match entry.name {
            // Server transaction timers
            TimerName::J => Some(ServerEvent::Nist(NistEvent::TimerJ)),
            TimerName::G => Some(ServerEvent::Ist(IstEvent::TimerG)),
            TimerName::H => Some(ServerEvent::Ist(IstEvent::TimerH)),
            TimerName::I => Some(ServerEvent::Ist(IstEvent::TimerI)),
            TimerName::Trying100 => Some(ServerEvent::Nist(NistEvent::Trying100Fired)),
            _ => None,
        };

        if let Some(server_event) = event {
            match state
                .transaction_manager
                .process_server_event(&entry.key, server_event)
            {
                Ok(actions) => {
                    process_timer_actions(
                        &actions,
                        &entry.key,
                        entry.destination,
                        entry.transport,
                        entry.connection_id,
                        entry.source_local_addr,
                        state,
                    );
                }
                Err(error) => {
                    debug!(key = %entry.key, timer = ?entry.name, "timer fire for gone transaction: {error}");
                }
            }
            continue;
        }

        let client_event = match entry.name {
            TimerName::A => Some(ClientEvent::Ict(IctEvent::TimerA)),
            TimerName::B => Some(ClientEvent::Ict(IctEvent::TimerB)),
            TimerName::C => Some(ClientEvent::Ict(IctEvent::TimerC)),
            TimerName::D => Some(ClientEvent::Ict(IctEvent::TimerD)),
            TimerName::E => Some(ClientEvent::Nict(NictEvent::TimerE)),
            TimerName::F => Some(ClientEvent::Nict(NictEvent::TimerF)),
            TimerName::K => Some(ClientEvent::Nict(NictEvent::TimerK)),
            // Ends the branch down the same `Action::Timeout` path as Timer B /
            // Timer F, so the script's failure handling sees the same `408`.
            TimerName::NoResponse if entry.key.method == crate::sip::message::Method::Invite => {
                Some(ClientEvent::Ict(IctEvent::NoResponse))
            }
            TimerName::NoResponse => Some(ClientEvent::Nict(NictEvent::NoResponse)),
            _ => None,
        };

        if let Some(client_event) = client_event {
            match state
                .transaction_manager
                .process_client_event(&entry.key, client_event)
            {
                Ok(actions) => {
                    let refused = process_timer_actions_marked(
                        &actions,
                        &entry.key,
                        entry.destination,
                        entry.transport,
                        entry.connection_id,
                        entry.source_local_addr,
                        Vec::new(),
                        false,
                        state,
                    );
                    if refused {
                        fail_refused_retransmission(&entry.key, state);
                    }
                }
                Err(error) => {
                    debug!(key = %entry.key, timer = ?entry.name, "timer fire for gone transaction: {error}");
                }
            }
        }
    }
}

/// A client transaction's retransmission was not taken by egress: refused
/// there (a request in clear to a UE protected port whose security association
/// pair is gone, TS 33.203 clause 7.1) or with nothing left to carry it. That
/// is a transport error: the transaction ends (RFC 3261 §17.1.4) and a proxy
/// branch is answered as if a 503 had been received (§16.9), instead of
/// retransmitting into the same refusal until Timer F answers it 408. Its
/// remaining client timers go with it.
///
/// A transaction with no proxy branch behind it (a registrant's or a UAC's
/// own request) has nobody `fail_branch_locally` could answer, and is left to
/// its timeout as before.
fn fail_refused_retransmission(key: &TransactionKey, state: &DispatcherState) {
    if state.session_store.get_by_client_key(key).is_none() {
        return;
    }
    for name in [
        TimerName::A,
        TimerName::B,
        TimerName::C,
        TimerName::E,
        TimerName::F,
        TimerName::NoResponse,
    ] {
        state.timer_wheel.remove(&format!("{}:{:?}", key, name));
    }
    fail_branch_locally(
        key,
        503,
        "Service Unavailable",
        "retransmission not taken by egress (RFC 3261 §16.9, §17.1.4)",
        state,
    );
}

/// Process actions from a timer-driven state machine event.
///
/// `source_local_addr` is the local socket the original request
/// arrived on — required by 3GPP TS 33.203 §7.4 for IPsec sec-agree
/// (responses cached by server transactions and re-emitted as
/// `Action::SendMessage` must egress on the same socket the request
/// arrived on).  For client transactions or paths where the source
/// doesn't matter, callers pass `None`.
pub(super) fn process_timer_actions(
    actions: &[Action],
    key: &TransactionKey,
    destination: Option<SocketAddr>,
    transport: Option<Transport>,
    connection_id: Option<ConnectionId>,
    source_local_addr: Option<SocketAddr>,
    state: &DispatcherState,
) {
    process_timer_actions_with_followups(
        actions,
        key,
        destination,
        transport,
        connection_id,
        source_local_addr,
        Vec::new(),
        state,
    )
}

/// As [`process_timer_actions`], but `followups` are appended to the FIRST
/// `Action::SendMessage` so they leave immediately after it, in order, with
/// nothing interleaved (see [`OutboundMessage::followups`]).
///
/// Only the first-send path of a script reply passes a non-empty list. Every
/// other caller — timer-driven retransmits above all — goes through
/// [`process_timer_actions`] with an empty one, so a cached response being
/// re-emitted never drags a stale NOTIFY along with it.
#[allow(clippy::too_many_arguments)]
pub(super) fn process_timer_actions_with_followups(
    actions: &[Action],
    key: &TransactionKey,
    destination: Option<SocketAddr>,
    transport: Option<Transport>,
    connection_id: Option<ConnectionId>,
    source_local_addr: Option<SocketAddr>,
    followups: Vec<Bytes>,
    state: &DispatcherState,
) {
    process_timer_actions_marked(
        actions,
        key,
        destination,
        transport,
        connection_id,
        source_local_addr,
        followups,
        false,
        state,
    );
}

/// [`process_timer_actions`] for the response a proxy passes upstream: the
/// message the transaction sends is one lawful intercept recorded when it
/// arrived from the downstream branch.
pub(super) fn process_relayed_timer_actions(
    actions: &[Action],
    key: &TransactionKey,
    destination: Option<SocketAddr>,
    transport: Option<Transport>,
    connection_id: Option<ConnectionId>,
    source_local_addr: Option<SocketAddr>,
    state: &DispatcherState,
) {
    process_timer_actions_marked(
        actions,
        key,
        destination,
        transport,
        connection_id,
        source_local_addr,
        Vec::new(),
        true,
        state,
    );
}

#[allow(clippy::too_many_arguments)]
fn process_timer_actions_marked(
    actions: &[Action],
    key: &TransactionKey,
    destination: Option<SocketAddr>,
    transport: Option<Transport>,
    connection_id: Option<ConnectionId>,
    source_local_addr: Option<SocketAddr>,
    mut followups: Vec<Bytes>,
    relayed: bool,
    state: &DispatcherState,
) -> bool {
    // A registrant's REGISTER is only re-sent while the registrant still owns
    // it (one cheap branch, for REGISTER client transactions alone).
    let registrant_owned = super::registrant::is_register_branch(&key.branch);
    for action in actions {
        match action {
            Action::SendMessage(message) => {
                if registrant_owned
                    && destination.is_some()
                    && super::registrant::registrant_send_refused(
                        key,
                        message.headers.get("Call-ID").map(String::as_str),
                        state,
                    )
                {
                    return false;
                }
                if let (Some(dest), Some(trans)) = (destination, transport) {
                    let conn_id = connection_id.unwrap_or_default();
                    if followups.is_empty() {
                        if !send_message_marked(
                            message.clone(),
                            trans,
                            dest,
                            conn_id,
                            source_local_addr,
                            relayed,
                            state,
                        ) {
                            return true;
                        }
                    } else {
                        if !send_frames_in_order_from(
                            Bytes::from(message.to_bytes()),
                            std::mem::take(&mut followups),
                            trans,
                            dest,
                            conn_id,
                            source_local_addr,
                            state,
                        ) {
                            return true;
                        }
                    }
                }
            }
            Action::SendFrame(frame) => {
                if registrant_owned
                    && destination.is_some()
                    && super::registrant::registrant_send_refused(
                        key,
                        super::registrant::call_id_of_frame(frame).as_deref(),
                        state,
                    )
                {
                    return false;
                }
                // A client transaction's Timer A / Timer E retransmit: the
                // octets that already went out, re-emitted verbatim
                // (RFC 3261 §17.1.1.2 / §17.1.2.2). No serialize, and byte
                // identity is a property of the representation rather than of
                // the serializer.
                if let (Some(dest), Some(trans)) = (destination, transport) {
                    let conn_id = connection_id.unwrap_or_default();
                    debug!(
                        destination = %dest,
                        size = frame.len(),
                        "retransmitting cached frame"
                    );
                    if followups.is_empty() {
                        if !send_outbound_from(
                            frame.clone(),
                            trans,
                            dest,
                            conn_id,
                            source_local_addr,
                            state,
                        ) {
                            return true;
                        }
                    } else {
                        if !send_frames_in_order_from(
                            frame.clone(),
                            std::mem::take(&mut followups),
                            trans,
                            dest,
                            conn_id,
                            source_local_addr,
                            state,
                        ) {
                            return true;
                        }
                    }
                }
            }
            Action::SendCancel(cancel) => send_proxy_branch_cancel(cancel, state),
            Action::StartTimer(name, duration) => {
                let timer_id = format!("{}:{:?}", key, name);
                state.timer_wheel.insert(
                    timer_id,
                    Box::new(TimerEntry {
                        key: key.clone(),
                        name: *name,
                        fires_at: std::time::Instant::now() + *duration,
                        destination,
                        transport,
                        connection_id,
                        source_local_addr,
                    }),
                );
                // Inserted after the registrant ended the transaction (an
                // action produced before it, executed after): nothing may stay.
                if registrant_owned && !state.transaction_manager.contains(key) {
                    state.timer_wheel.remove(&format!("{}:{:?}", key, name));
                }
            }
            Action::CancelTimer(name) => {
                let timer_id = format!("{}:{:?}", key, name);
                state.timer_wheel.remove(&timer_id);
            }
            // The registrant's own REGISTER, not a proxied branch: its entry
            // fails instead (Timer F, RFC 3261 §17.1.2.2).
            Action::Timeout if is_register_branch(&key.branch) => {
                registrant_transaction_timed_out(key, state);
            }
            // A request the UAC sender originated: whoever waits for its final
            // response is told it timed out (Timer F, RFC 3261 §17.1.2.2).
            Action::Timeout if crate::uac::is_uac_branch(&key.branch) => {
                debug!(key = %key, "UAC request unanswered at Timer F");
                state.uac_sender.expire_branch(&key.branch);
            }
            Action::Timeout => {
                // RFC 3261 §16.7 step 2: when a client transaction times out
                // (Timer B for INVITE, Timer F otherwise), the proxy MUST
                // behave as if a 408 had been received on that branch.  Logging
                // and reaping left the upstream UAC waiting on its `100 Trying`
                // until its own Timer F — the proxy knew the branch was dead 32
                // seconds earlier and said nothing.
                //
                // This is the backstop for *every* way a branch can go quiet,
                // not just the connect failures §16.9 covers: a black-holed
                // route, a peer that accepts the TCP connection and never
                // answers, a datagram lost on the wire.
                //
                // Server transactions reach this arm too (Timer H waiting for
                // an ACK); `fail_branch_locally` no-ops for anything that is
                // not a client branch of a live proxy session.
                warn!(key = %key, "transaction timeout");
                // A branch whose answer runs a script (`@proxy.on_reply`,
                // `@proxy.on_failure`, a relay's callbacks) is answered as an
                // executor job of its own (see `post_expiry`); one that runs
                // none is answered here, off the executor altogether.
                const REASON: &str = "Request Timeout";
                const CAUSE: &str = "client transaction timed out (RFC 3261 §16.7)";
                if branch_failure_reaches_script(key, state) {
                    let key = key.clone();
                    super::tasks::post_expiry(state, move |state| {
                        fail_branch_locally(&key, 408, REASON, CAUSE, state);
                    });
                } else {
                    fail_branch_locally(key, 408, REASON, CAUSE, state);
                }
                // Remaining session cleanup happens via sweep_stale_entries.
            }
            Action::ProtocolError(message) => {
                warn!(key = %key, "transaction protocol error: {message}");
            }
            Action::Terminated | Action::PassToTu(_) => {
                // PassToTu from timer context is unusual (shouldn't happen)
                // Terminated: transaction already auto-removed by manager
            }
        }
    }
    false
}
