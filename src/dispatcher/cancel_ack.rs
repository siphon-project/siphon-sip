//! CANCEL and ACK on the proxy path.
//!
//! A 2xx ACK is a new transaction (RFC 3261 §13.2.2.4), not part of the INVITE
//! one, so it is routed by dialog rather than by branch. CANCEL fans out to
//! every fork branch still pending: one that has drawn a provisional is sent
//! it at once, and one that has drawn nothing when it does (RFC 3261 §9.1,
//! [`cancel_proxy_branch`]).

use super::*;

// ---------------------------------------------------------------------------
// Fork helpers
// ---------------------------------------------------------------------------

/// Cancel all fork branches except the winning one, each CANCEL carrying
/// `reasons` (RFC 3326): [`answered_elsewhere`](crate::transaction::cancel::answered_elsewhere)
/// when the winner answered, none when it declined.
pub(super) fn cancel_other_fork_branches(
    winning_key: &TransactionKey,
    server_key: &TransactionKey,
    reasons: &[String],
    state: &DispatcherState,
) {
    cancel_fork_branches(server_key, Some(winning_key), reasons, state);
}

/// CANCEL the pending downstream branches of a proxy session.
///
/// `exclude` skips one branch — the branch that won (`Some(winning_key)`, used
/// by fork aggregation when a 2xx/6xx settles the fork).  Pass `None` to CANCEL
/// every branch, which is what a reply-time `reply.reject(code, reason)` needs:
/// it aborts the whole in-progress INVITE, including the branch whose
/// provisional triggered the reject.
///
/// "Pending" is RFC 3261 §9.1's: each branch is offered to
/// [`cancel_proxy_branch`], which sends the CANCEL to a branch that has drawn a
/// provisional, keeps it for one that has drawn nothing, and sends none to one
/// that has its final response.
///
/// RFC 3261 §9.1: each branch's CANCEL is built from that branch's own INVITE
/// as its client transaction sent it, so its Request-URI is the branch target,
/// its Route set the branch's, and its one Via the INVITE's top Via.
pub(super) fn cancel_fork_branches(
    server_key: &TransactionKey,
    exclude: Option<&TransactionKey>,
    reasons: &[String],
    state: &DispatcherState,
) {
    let session_arc = match state.session_store.get_by_server_key(server_key) {
        Some(arc) => arc,
        None => return,
    };
    let session = match session_arc.read() {
        Ok(s) => s,
        Err(_) => return,
    };
    // The registered callees among the branches CANCELled stop ringing.
    proxy_dialog_branches_cancelled(
        &session.original_request,
        exclude.map(|key| key.branch.as_str()),
        state,
    );

    for client_key in &session.client_keys {
        if Some(client_key) == exclude {
            continue;
        }
        cancel_proxy_branch(client_key, reasons, false, state);
    }
    // The branches that had already ended when the request got its final
    // response (they failed while the fork was still open) go now; `exclude`,
    // the branch whose response is going upstream, is its caller's to release.
    let client_keys = session.client_keys.clone();
    drop(session);
    release_ended_branches(&client_keys, exclude, state);
}

/// CANCEL one branch of a proxied INVITE, when RFC 3261 §9.1 allows it;
/// `reasons` are the `Reason` values the CANCEL carries (RFC 3326). The one place the proxy decides to send a branch its CANCEL,
/// whatever gave up on the branch: another branch's 2xx or 6xx, a
/// `reply.reject()`, the caller's own CANCEL.
///
/// §9.1: "If no provisional response has been received, the CANCEL request
/// MUST NOT be sent; rather, the client MUST wait for the arrival of a
/// provisional response before sending the request", and a CANCEL "SHOULD NOT
/// be sent" for a request with its final response. §16.10 and §16.7 step 10
/// have a proxy CANCEL its *pending* client transactions, which are those.
///
/// What the branch has drawn is the state of its INVITE client transaction,
/// and the decision is taken there, under the lock the response path holds
/// for the same transaction:
///
/// * a provisional and no final: the CANCEL is sent now;
/// * nothing yet: the CANCEL is left with the transaction. The INVITE stays an
///   unanswered request, retransmitted on Timer A, and its first provisional
///   (a `100 Trying` counts) sends the CANCEL from the response path. A final
///   response instead drops it unsent, and so does Timer B;
/// * a final response, or a transaction that is over: nothing is sent.
///
/// The waiting CANCEL does not depend on the proxy session, which the caller's
/// CANCEL removes at once.
fn cancel_proxy_branch(
    client_key: &TransactionKey,
    reasons: &[String],
    passed_on: bool,
    state: &DispatcherState,
) {
    use crate::transaction::state::CancelOutcome;

    // The branch is being given up on anyway: a no-response timer on it would
    // only answer it a second time.
    if state.transaction_manager.disarm_no_response(client_key) {
        state
            .timer_wheel
            .remove(&format!("{}:{:?}", client_key, TimerName::NoResponse));
    }

    match state
        .transaction_manager
        .cancel_invite_client_marked(client_key, reasons, passed_on)
    {
        CancelOutcome::SendNow(cancel) => send_proxy_branch_cancel(&cancel, state),
        CancelOutcome::Deferred => debug!(
            client_key = %client_key,
            "proxy: no provisional on this branch yet — its INVITE keeps retransmitting and the CANCEL follows its first provisional (RFC 3261 §9.1)"
        ),
        CancelOutcome::NothingToSend => debug!(
            client_key = %client_key,
            "proxy: branch has its final response or its CANCEL already — nothing to send (RFC 3261 §9.1)"
        ),
        CancelOutcome::Unbuildable(error) => warn!(
            client_key = %client_key,
            "proxy: cannot build the CANCEL of a branch from its INVITE as sent ({error}) — it rings on until it answers or times out"
        ),
    }
}

/// Put the CANCEL of a proxied INVITE on the wire, to the hop that INVITE went
/// to and from the socket it left from (RFC 3261 §9.1: the same destination
/// address, port and transport; on a multi-homed host, or a flow pinned to
/// one listener, a CANCEL from another socket is another sender to the peer).
///
/// Reached from the two places a branch's CANCEL is released: at once, when
/// the branch already had a provisional, and from the response path, on the
/// first provisional of a branch that had none ([`Action::SendCancel`]).
pub(super) fn send_proxy_branch_cancel(
    cancel: &crate::transaction::state::BranchCancel,
    state: &DispatcherState,
) {
    debug!(
        destination = %cancel.hop.destination,
        transport = %cancel.hop.transport,
        "proxy: sending a branch its CANCEL"
    );
    // The proxy passing on the CANCEL it received was recorded as it arrived;
    // one it decided on itself (a fork settled, a reject, Timer C) was not.
    let send = if cancel.passed_on {
        send_relayed_from
    } else {
        send_outbound_from
    };
    send(
        cancel.frame.clone(),
        cancel.hop.transport,
        cancel.hop.destination,
        cancel.hop.connection_id,
        cancel.hop.source_local_addr,
        state,
    );
}

/// Fail an in-progress proxied INVITE from the reply context.
///
/// Driven by `reply.reject(code, reason)` in a `@proxy.on_reply` handler (the
/// IMS P-CSCF media-authorization reject — N5/Rx fails at answer time, so the
/// leg must be rejected with a SIP error rather than proceed medialess).
///
/// Two halves, in order:
/// 1. Mark the session finalized *first* so any branch response that races in
///    (the `487` the CANCEL draws back, or a late provisional) is absorbed by
///    the straggler guard in `handle_response` rather than forwarded upstream.
/// 2. CANCEL every pending downstream branch (RFC 3261 §9.1 — the branch whose
///    provisional drew the reject at once, any other when it has drawn a
///    provisional of its own), then send `code reason` upstream
///    to the UAC through the server transaction so retransmission and ACK
///    absorption are handled by the transaction layer.
///
/// The session is deliberately left in the store: the in-flight `487`(s) from
/// the CANCEL still need to resolve to it (to be ACKed downstream and absorbed).
/// Per-branch final cleanup (`remove_client_key`) and the session TTL sweep
/// tear it down afterwards.
pub(super) fn reject_pending_invite(
    server_key: &TransactionKey,
    session_arc: &Arc<RwLock<ProxySession>>,
    code: u16,
    reason: &str,
    original_request: &SipMessage,
    transport: crate::transport::Transport,
    source_addr: SocketAddr,
    connection_id: ConnectionId,
    inbound_local_addr: SocketAddr,
    state: &DispatcherState,
) {
    // 1. Latch the finalized flag before anything goes on the wire.
    match session_arc.write() {
        Ok(mut session) => session.final_response_sent = true,
        Err(error) => {
            error!("proxy session lock poisoned during reject: {error}");
            return;
        }
    }

    // A rejected INVITE is over for every party it was tracked for.
    proxy_dialog_invite_abandoned(original_request, state);

    // Hygiene: a rejected INVITE establishes no dialog, so its `by_dialog_key`
    // entry (which exists only to route the end-to-end 2xx ACK) is now dead.
    // Drop it so a stray/non-compliant ACK can't match this rejected call's
    // dialog and reach the ACK relay path.  The client-key indices stay intact
    // so the CANCEL's `487` straggler is still matched and absorbed.
    state.session_store.remove_dialog_key(original_request);

    info!(
        server_key = %server_key,
        code = code,
        "reply-time reject: failing in-progress INVITE and cancelling downstream"
    );

    // 2a. CANCEL all pending downstream branches (no winner to exclude).
    cancel_fork_branches(server_key, None, &[], state);

    // The call has failed with the script's response: its record is written
    // now. Nothing later closes it, since what the branches answer is
    // absorbed.
    cdr_finalize_proxy_fail(state, original_request, code);
    // Likewise its Rf ACR-EVENT (TS 32.260 table 5.2.1.1-1, an unsuccessful
    // session set-up), with the status the caller is answered: the 487s the
    // CANCELs draw back are absorbed and never reach the response path's own.
    spawn_rf_proxy_event_on_failed_invite(state, server_key, original_request, code, session_arc);

    // 2b. Build and send the error response upstream via the server
    // transaction (handles retransmission + UAC-ACK absorption for INVITE).
    let response = build_response(
        original_request,
        code,
        reason,
        state.identity.load().server.as_deref(),
        &[],
    );

    send_final_through_server_transaction(
        server_key,
        response,
        transport,
        source_addr,
        connection_id,
        inbound_local_addr,
        state,
    );
}

/// Send `response`, a final response the proxy itself gives an INVITE, through
/// that INVITE's server transaction: RFC 3261 §17.2.1 has it retransmitted on
/// Timer G over an unreliable transport until the caller's ACK, which the
/// transaction then absorbs, and sent again for a retransmission of the
/// INVITE. Sent around the transaction it is sent once, a lost copy is never
/// repeated, and the transaction is left waiting for a final response that
/// already went.
///
/// With no live server transaction (or one that would not send it) the
/// response goes straight to the transport, from the listener the INVITE
/// arrived on, so an IPsec-protected response egresses on the right SA
/// (TS 33.203 §7.4).
fn send_final_through_server_transaction(
    server_key: &TransactionKey,
    response: SipMessage,
    transport: Transport,
    source_addr: SocketAddr,
    connection_id: ConnectionId,
    inbound_local_addr: SocketAddr,
    state: &DispatcherState,
) {
    let event = ServerEvent::Ist(IstEvent::TuNon2xxFinal(response.clone()));
    let mut sent_by_transaction = false;
    if let Ok(actions) = state
        .transaction_manager
        .process_server_event(server_key, event)
    {
        sent_by_transaction = actions.iter().any(|a| matches!(a, Action::SendMessage(_)));
        process_timer_actions(
            &actions,
            server_key,
            Some(source_addr),
            Some(transport),
            Some(connection_id),
            Some(inbound_local_addr),
            state,
        );
    }

    if !sent_by_transaction {
        send_message_from(
            response,
            transport,
            source_addr,
            connection_id,
            Some(inbound_local_addr),
            state,
        );
    }
}

/// Start the next branch in a sequential fork.
pub(super) fn start_next_fork_branch(
    next_index: usize,
    session_arc: &Arc<RwLock<ProxySession>>,
    server_key: &TransactionKey,
    state: &DispatcherState,
) {
    let (
        original_request,
        record_routed,
        source_addr,
        connection_id,
        transport,
        agg,
        branch_flow,
        branch_path,
        send_socket,
        strip,
        no_response,
    ) = {
        let session = match session_arc.read() {
            Ok(s) => s,
            Err(_) => return,
        };
        (
            session.original_request.clone(),
            session.record_routed,
            session.source_addr,
            session.connection_id,
            session.transport,
            session.fork_aggregator.clone(),
            session.fork_flows.get(next_index).cloned().flatten(),
            // The failover branch's own Path route set — the whole reason
            // sequential forking across an AoR's bindings can work at all.
            session
                .fork_routes
                .get(next_index)
                .cloned()
                .unwrap_or_default(),
            session.fork_send_socket.clone(),
            session.fork_strip.clone(),
            session.fork_no_response,
        )
    };

    let agg = match agg {
        Some(a) => a,
        None => return,
    };

    let target = {
        let agg_lock = match agg.lock() {
            Ok(a) => a,
            Err(_) => return,
        };
        agg_lock
            .branches
            .get(next_index)
            .map(|b| b.target.to_string())
    };

    if let Some(target_str) = target {
        let inbound_info = InboundMessage {
            client_transport: None,
            remote_addr: source_addr,
            local_addr: state.local_addr,
            connection_id,
            transport,
            data: Bytes::new(),
        };
        relay_fork_branch(
            &original_request,
            &target_str,
            next_index,
            record_routed,
            &inbound_info,
            server_key,
            session_arc,
            &agg,
            branch_flow.as_ref(),
            &branch_path,
            send_socket.as_ref(),
            state,
            &strip,
            no_response,
        );
    }
}

/// Map a SIP error code to its reason phrase: RFC 3261 §21, plus the session
/// timer (RFC 4028) and precondition (RFC 3312) codes siphon speaks.
///
/// A failure siphon generates for the caller, rather than relays, carries this
/// phrase, so an unlisted code reads "Error" and a listed one reads as the RFC
/// names it.
pub(super) fn best_error_reason(code: u16) -> &'static str {
    match code {
        300 => "Multiple Choices",
        301 => "Moved Permanently",
        302 => "Moved Temporarily",
        305 => "Use Proxy",
        380 => "Alternative Service",
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        407 => "Proxy Authentication Required",
        408 => "Request Timeout",
        410 => "Gone",
        413 => "Request Entity Too Large",
        414 => "Request-URI Too Long",
        415 => "Unsupported Media Type",
        416 => "Unsupported URI Scheme",
        420 => "Bad Extension",
        421 => "Extension Required",
        422 => "Session Interval Too Small",
        423 => "Interval Too Brief",
        480 => "Temporarily Unavailable",
        481 => "Call/Transaction Does Not Exist",
        482 => "Loop Detected",
        483 => "Too Many Hops",
        484 => "Address Incomplete",
        485 => "Ambiguous",
        486 => "Busy Here",
        487 => "Request Terminated",
        488 => "Not Acceptable Here",
        491 => "Request Pending",
        493 => "Undecipherable",
        500 => "Server Internal Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Server Time-out",
        505 => "Version Not Supported",
        513 => "Message Too Large",
        580 => "Precondition Failure",
        600 => "Busy Everywhere",
        603 => "Decline",
        604 => "Does Not Exist Anywhere",
        606 => "Not Acceptable",
        _ => "Error",
    }
}

// ---------------------------------------------------------------------------
// CANCEL handling
// ---------------------------------------------------------------------------

/// Handle an inbound CANCEL request (RFC 3261 §9.2).
///
/// CANCEL shares the same Via branch as the INVITE it cancels.
/// We look up the original INVITE's relay destination and forward CANCEL there.
pub(super) fn handle_cancel(
    inbound: InboundMessage,
    message: SipMessage,
    uac_branch: Option<&str>,
    uac_sent_by: &str,
    state: &DispatcherState,
) {
    let uac_branch = match uac_branch {
        Some(branch) => branch,
        None => {
            warn!("CANCEL without Via branch — dropping");
            return;
        }
    };

    // Does this CANCEL belong to a B2BUA call? The call actor's existence is the
    // whole test. It used to be reached only when the script had registered a
    // B2BUA handler, which asks the wrong question: a call created over
    // `control.inbound` and driven by a control application has an actor and no
    // script handlers, so its CANCEL fell through to the ProxySession lookup —
    // which cannot match a B2BUA call — and was answered 481 while the callee
    // kept ringing and the flow went on to answer a call the caller had already
    // abandoned. `handle_b2bua_cancel` does its own lookup and answers 481
    // itself when there is genuinely no actor, so a proxy CANCEL still falls
    // through to the branch below.
    if let Some(sip_call_id) = message.headers.get("Call-ID") {
        if state.call_actors.find_by_sip_call_id(sip_call_id).is_some() {
            handle_b2bua_cancel(inbound, message, state);
            return;
        }
    }

    // A CANCEL of a SIPREC INVITE the SRS is answering (RFC 3261 §9.2).
    if handle_srs_cancel(&inbound, &message, uac_branch, state) {
        return;
    }

    // --- Try ProxySession-based CANCEL routing first ---
    // CANCEL shares the same Via branch as the INVITE it cancels.
    // Build the server key for the original INVITE transaction.
    let invite_server_key = TransactionKey::new(
        uac_branch.to_string(),
        crate::sip::message::Method::Invite,
        uac_sent_by.to_string(),
    );

    // Already accepted a CANCEL for this INVITE — this is a retransmission
    // (RFC 3261 §9.2). Answer 200 as the CANCEL's own server transaction would
    // have, and do nothing else: the downstream branches were cancelled and the
    // 487 sent on the first copy, and repeating either would put a second final
    // response on one INVITE server transaction (§17.2.1).
    if state.cancelled_invites.contains_key(&invite_server_key) {
        debug!(uac_branch = %uac_branch, "CANCEL retransmission — answering 200, side effects already done");
        let response = build_response(
            &message,
            200,
            "OK",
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

    if let Some(session_arc) = state.session_store.get_by_server_key(&invite_server_key) {
        handle_cancel_via_session(inbound, message, &invite_server_key, session_arc, state);
        return;
    }

    // The INVITE's script is still deciding, so it has a server transaction and
    // no session yet (RFC 3261 §9.2: still a matching INVITE, still 200).
    match take_scripted_invite(&state.scripted_invites, &invite_server_key, &message) {
        ScriptedCancel::Taken(pending) => {
            handle_cancel_while_scripted(inbound, message, invite_server_key, *pending, state);
            return;
        }
        // Being forwarded this instant: the request path abandons it once its
        // session exists. Answer the CANCEL now.
        ScriptedCancel::Relaying => {
            debug!(server_key = %invite_server_key, "CANCEL while the INVITE is being forwarded — answering 200, abandoned once its session exists (RFC 3261 §16.10)");
            let response = build_response(
                &message,
                200,
                "OK",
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
        ScriptedCancel::Absent => {}
    }

    // RFC 3261 §9.2: a CANCEL is matched to the INVITE's server transaction,
    // and one that matches is answered 200 whatever became of the INVITE. The
    // session goes with the INVITE's final response; its server transaction
    // outlives it (`Completed` until the ACK, `Confirmed` until Timer I). A
    // CANCEL arriving in that time still has its transaction, and "has no
    // effect on the processing of the original request".
    if state
        .transaction_manager
        .invite_server_has_final(&invite_server_key)
    {
        debug!(uac_branch = %uac_branch, "CANCEL for an INVITE that already has its final response — answered 200, no effect (RFC 3261 §9.2)");
        let response = build_response(
            &message,
            200,
            "OK",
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

    // The INVITE is registered and has no call yet: its server transaction
    // exists (RFC 3261 §9.2) though siphon has nothing to match the CANCEL to.
    // Held, and run once the call exists.
    let Some((inbound, message)) = hold_cancel(inbound, message, state) else {
        return;
    };

    // No matching session or B2BUA call
    debug!(uac_branch = %uac_branch, "CANCEL for unknown transaction");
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
}

enum ScriptedCancel {
    Taken(Box<ScriptedInvite>),
    Relaying,
    Absent,
}

/// Under the entry's lock: take an INVITE still with its script, or, when its
/// decision is already being acted on, record the CANCEL on the entry.
fn take_scripted_invite(
    store: &DashMap<TransactionKey, ScriptedInvite>,
    key: &TransactionKey,
    cancel: &SipMessage,
) -> ScriptedCancel {
    use dashmap::mapref::entry::Entry;
    match store.entry(key.clone()) {
        Entry::Occupied(mut occupied) if occupied.get().relaying => {
            let pending = occupied.get_mut();
            pending.cancelled = true;
            if let Some(reasons) = cancel.headers.get_all("Reason") {
                pending.cancel_reasons = reasons.clone();
            }
            ScriptedCancel::Relaying
        }
        Entry::Occupied(occupied) => ScriptedCancel::Taken(Box::new(occupied.remove())),
        Entry::Vacant(_) => ScriptedCancel::Absent,
    }
}

/// A CANCEL for an INVITE whose `@proxy.on_request` handlers have not returned:
/// no branch has been forwarded, and none will be (RFC 3261 §16.10). Answer the
/// CANCEL 200 and the INVITE 487, run `@proxy.on_cancel` and write the record.
/// The entry the caller took from `scripted_invites` is what tells
/// `finish_request` not to forward.
fn handle_cancel_while_scripted(
    inbound: InboundMessage,
    message: SipMessage,
    invite_server_key: TransactionKey,
    pending: ScriptedInvite,
    state: &DispatcherState,
) {
    debug!(server_key = %invite_server_key, "CANCEL while the INVITE's script runs — answering 200 and 487, nothing to forward (RFC 3261 §9.2)");
    let cancel_response = build_response(
        &message,
        200,
        "OK",
        state.identity.load().server.as_deref(),
        &[],
    );
    send_message_from(
        cancel_response,
        inbound.transport,
        inbound.remote_addr,
        inbound.connection_id,
        Some(inbound.local_addr),
        state,
    );
    let response = build_response(
        &pending.request,
        487,
        "Request Terminated",
        state.identity.load().server.as_deref(),
        &[],
    );
    send_final_through_server_transaction(
        &invite_server_key,
        response,
        pending.transport,
        pending.source_addr,
        pending.connection_id,
        pending.inbound_local_addr,
        state,
    );
    if !state
        .engine
        .state()
        .handlers_for(&HandlerKind::ProxyCancel)
        .is_empty()
    {
        run_proxy_cancel_handlers(
            pending.request.clone(),
            pending.transport,
            pending.source_addr,
            pending.inbound_local_addr,
            pending.connection_id,
            state,
        );
    }
    cdr_finalize_proxy_fail(state, &pending.request, 487);
    remember_cancelled_invite(&state.cancelled_invites, invite_server_key);
}

/// Remember that a CANCEL was accepted for `key`, for the 64×T1 window a
/// CANCEL's own server transaction would have held its cached response
/// (RFC 3261 Timer J). Mirrors [`schedule_zombie_cancelled_cleanup`].
pub(super) fn remember_cancelled_invite(
    store: &Arc<DashMap<TransactionKey, ()>>,
    key: TransactionKey,
) {
    store.insert(key.clone(), ());
    let store = Arc::clone(store);
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(32)).await;
        store.remove(&key);
    });
}

// ---------------------------------------------------------------------------
// ProxySession-based ACK (2xx) handling
// ---------------------------------------------------------------------------

/// Determine the next-hop URI for an end-to-end 2xx ACK after the proxy has
/// popped its own Route (RFC 3261 §16.12): the top remaining Route URI, or the
/// Request-URI when the route set is empty.
///
/// This is what makes the ACK follow the dialog route set rather than the
/// cached INVITE forward path. Returns `None` only for a non-request message
/// (an ACK is always a request, so this is a defensive guard).
pub(super) fn ack_next_hop_uri(headers: &SipHeaders, start_line: &StartLine) -> Option<String> {
    core::next_hop_from_route(headers).or_else(|| match start_line {
        StartLine::Request(request_line) => Some(request_line.request_uri.to_string()),
        _ => None,
    })
}

/// Handle ACK for 2xx responses by relaying it downstream via the ProxySession.
///
/// ACK for 2xx is end-to-end (RFC 3261 §13.2.2.4): the proxy must relay it
/// downstream to the UAS. Unlike ACK for non-2xx (which is hop-by-hop and
/// absorbed by the transaction layer), this ACK has a new Via branch and must
/// be matched by Call-ID.
pub(super) fn handle_ack_via_session(
    inbound: InboundMessage,
    message: SipMessage,
    session_arc: Arc<RwLock<ProxySession>>,
    state: &DispatcherState,
) {
    let from_protected_ue =
        crate::ipsec::runtime::is_protected_local_port(inbound.local_addr.port());
    relay_ack_via_session(message, session_arc, from_protected_ue, state);
}

/// [`handle_ack_via_session`] with the one fact it reads from the inbound
/// socket given: whether the ACK came over an IPsec-protected Gm port.
pub(super) fn relay_ack_via_session(
    message: SipMessage,
    session_arc: Arc<RwLock<ProxySession>>,
    from_protected_ue: bool,
    state: &DispatcherState,
) {
    // The ACK ends the 2xx's retransmissions (RFC 3261 §13.3.1.4).
    state.session_store.forget_forwarded_answer(&message);
    let session = match session_arc.read() {
        Ok(s) => s,
        Err(_) => {
            error!("ProxySession lock poisoned during ACK handling");
            return;
        }
    };

    // Forward the ACK once per distinct downstream destination.
    //
    // A 2xx ACK is a new request routed by the *dialog route set* (RFC 3261
    // §13.2.2.4), so every branch of a fork resolves it to the same place: the
    // one UAS that answered.  Iterating the branches without this guard sent
    // the UAS one ACK per branch — harmless on the wire only if the UAS is
    // forgiving, but a strict one treats the duplicate as an out-of-sequence
    // request on a dialog it has already confirmed.  The dedupe key is the
    // resolved hop, not the branch, so a session that genuinely has two remote
    // targets still gets one ACK each.
    // Keyed on the resolved hop only — NOT on the connection id, which is
    // derived per branch (for UDP it is a hash of the branch's own remote
    // address) and would make two branches that resolve to the same UAS look
    // like different hops.
    let mut sent_destinations: Vec<(SocketAddr, Transport)> = Vec::new();
    for client_key in &session.client_keys {
        if let Some(client_branch) = session.get_client_branch(client_key) {
            let mut ack_downstream = message.clone();

            // An ACK over a protected Gm port ends the UE's security agreement
            // there (RFC 3329 §2.3.1, TS 24.229 §5.2.6): its Security-Verify
            // and `sec-agree` tags, and the identity it asked for, are for this
            // proxy alone. The script strips the same from every other request
            // of the dialog, but never sees this one.
            if from_protected_ue {
                crate::ipsec::sec_agree::strip_sec_agree(&mut ack_downstream.headers, |_| false);
                ack_downstream.headers.remove("P-Preferred-Identity");
            }

            // Consume our own Route entries (loose routing — RFC 3261 §16.4 /
            // §16.12), mirroring the script-side loose_route() that the
            // in-dialog BYE/UPDATE path uses. A doubly-Record-Routed dialog
            // (transport bridging, e.g. an IMS P-CSCF/S-CSCF spanning UDP and
            // TCP) leaves two consecutive self-Routes, and consuming only the
            // top would leave our own second Route as the apparent next hop (a
            // routing loop) — so pop every leading self-Route in one pass.
            //
            // Matching on `self_identity` is what keeps this identical to the
            // BYE: both paths ask the same "does this Route indicate me"
            // question about the same dialog. It also stops the ACK stripping a
            // Route that belongs to a *downstream* proxy, which the previous
            // unconditional `pop_top_route` did in violation of §16.4.
            //
            // The identity must cover every listener, not just the first per
            // transport: an unrecognised self-Route stays on, becomes the
            // computed next hop, and is then silently dropped by the
            // `is_own_address` loop guard below — which *does* consult the full
            // listener registry. That asymmetry turns a 404 into a lost ACK.
            let consumed =
                core::consume_self_routes(&mut ack_downstream.headers, &state.self_identity);

            // The 2xx ACK is end-to-end (RFC 3261 §13.2.2.4 / §17.1.1.3): it is
            // a new request routed by the *dialog route set*, NOT retraced along
            // the INVITE's forward path. After popping our own Route, the next
            // hop is the top remaining Route URI, or the Request-URI when the
            // route set is empty (RFC 3261 §16.12). For an INVITE forwarded
            // through a hop that did not Record-Route (a transparent iFC AS, an
            // IMS I-CSCF), the cached branch destination and the dialog route set
            // diverge; sending to the cached destination retraces the INVITE
            // path and the ACK never reaches the UAS. This is the proxy-mode
            // sibling of the B2BUA in-dialog route-set fix.
            //
            // `resolve_in_dialog_flow_uri` keeps the established connection
            // (RFC 5923) whenever the route-set next hop still resolves to the
            // member the INVITE was relayed to (`client_branch`): re-resolving a
            // load-balanced trunk domain would, since the RFC 3263 §4.2 shuffle,
            // pick a sibling member at random and `send_to_target` would then ACK
            // the wrong node (or reuse an unrelated keepalive connection to it).
            // It falls back to the cached branch on resolution failure, so
            // non-routed dialogs (loopback baseline) are unaffected.
            //
            // A branch the script pinned to a flow, ACKed at the same remote
            // target with no Route left, keeps that flow: the target's Contact
            // may be a private address only the flow reaches
            // (`ack_rides_branch_flow`). No next hop makes
            // `resolve_in_dialog_flow_uri` reuse the branch's connection.
            let next_hop_uri = if ack_rides_branch_flow(&ack_downstream, client_branch) {
                None
            } else {
                ack_next_hop_uri(&ack_downstream.headers, &ack_downstream.start_line)
            };
            let (destination, out_transport, ack_connection_id) = resolve_in_dialog_flow_uri(
                next_hop_uri.as_deref(),
                &state.dns_resolver,
                client_branch.destination,
                client_branch.transport,
                client_branch.connection_id,
            );

            // Loop guard (RFC 3261 §16.3): never forward an ACK back to one of
            // our own listen addresses.  A next hop that resolves to us means
            // the UAC kept the proxy's address in the ACK's R-URI instead of
            // the dialog's remote target (RFC 3261 §12.2.1.1) — but the ACK is
            // dialog-matched, and the session's established branch IS the
            // remote target, so fall back to it rather than dropping an ACK we
            // can deliver (a dropped 2xx ACK leaves the UAS retransmitting its
            // 200 until Timer H and tearing the dialog down).  Only when the
            // established branch is *also* one of our own addresses is this a
            // genuine loop; ACK gets no response (RFC 3261 §17.1.1.3), so drop
            // silently — mirroring the relay-path guard in `relay_request`.
            let (destination, out_transport, ack_connection_id) = match ack_forward_hop(
                (destination, out_transport, ack_connection_id),
                (
                    client_branch.destination,
                    client_branch.transport,
                    client_branch.connection_id,
                ),
                &|address| state.is_own_address(address),
            ) {
                Some(hop) => {
                    if hop.0 != destination {
                        debug!(
                            client_key = %client_key,
                            resolved = %destination,
                            destination = %hop.0,
                            "2xx ACK next hop resolves to ourselves — falling back to the dialog's established branch (RFC 3261 §12.2.1.1)"
                        );
                    }
                    hop
                }
                None => {
                    debug!(
                        client_key = %client_key,
                        %destination,
                        "ACK to self via dialog route set — dropping (loop guard)"
                    );
                    continue;
                }
            };

            // The socket the script made the INVITE leave from (`send_socket=`,
            // a UDP flow) is the one the ACK leaves from, while it goes to the
            // same remote target: a UE answers only the address it has been
            // talking to. An IPsec-protected destination keeps the SA's own
            // source, which the send resolves from the destination.
            let pinned_source = client_branch
                .egress_local_addr
                .filter(|_| destination == client_branch.destination)
                .filter(|_| {
                    crate::script::api::ipsec::outbound_for(destination, out_transport).is_none()
                })
                // Through a gateway group's listener: leave from it, wherever
                // the route set sends the ACK (see `gateway_egress`).
                .or_else(|| {
                    super::gateway_egress::route_socket(
                        state,
                        consumed.iter().map(|entry| &entry.uri),
                    )
                    .filter(|pin| pin.transport == out_transport)
                    .map(|pin| pin.addr)
                });

            // Add our Via on top (preserving existing Vias), reflecting the
            // transport we will actually send over.
            let transport_str = format!("{out_transport}");
            let (via_host, via_port) = match pinned_source {
                Some(local) => state.listener_sent_by(out_transport, local),
                None => state.unpinned_sent_by(out_transport, destination),
            };
            core::add_via(
                &mut ack_downstream.headers,
                &transport_str,
                &via_host,
                Some(via_port),
            );

            let hop = (destination, out_transport);
            if sent_destinations.contains(&hop) {
                debug!(
                    client_key = %client_key,
                    %destination,
                    "2xx ACK already relayed to this hop by another fork branch — skipping"
                );
                continue;
            }
            sent_destinations.push(hop);

            let data = Bytes::from(ack_downstream.to_bytes());
            debug!(
                client_key = %client_key,
                %destination,
                transport = %out_transport,
                "relaying ACK for 2xx downstream via dialog route set"
            );

            // Send to the resolved dialog next hop. `send_to_target` picks the
            // right connection per transport (TCP/TLS pool, UDP outbound + IPsec
            // source), using the established connection as the UDP fallback.
            let target = RelayTarget {
                address: destination,
                transport: Some(out_transport),
                server_name: None,
                verify_server: None,
            };
            send_relayed_to_target(
                data,
                &target,
                client_branch.transport,
                ack_connection_id,
                pinned_source,
                state,
            );
        }
    }
}

// ---------------------------------------------------------------------------
// ProxySession-based CANCEL handling
// ---------------------------------------------------------------------------

/// Handle CANCEL using ProxySession — forwards CANCEL to the pending client
/// branches and sends 487 Request Terminated upstream.
///
/// The caller is answered, and the session removed, at once. A branch that
/// has drawn no response yet is not sent the CANCEL then (RFC 3261 §9.1): it
/// stays with the branch's INVITE client transaction, which outlives the
/// session, and goes on that INVITE's first provisional
/// ([`cancel_proxy_branch`]).
pub(super) fn handle_cancel_via_session(
    inbound: InboundMessage,
    message: SipMessage,
    invite_server_key: &TransactionKey,
    session_arc: Arc<RwLock<ProxySession>>,
    state: &DispatcherState,
) {
    // A poisoned session lock still owes the CANCEL a response.
    if session_arc.read().is_err() {
        error!("ProxySession lock poisoned during CANCEL handling");
        let response = build_response(
            &message,
            500,
            "Internal Server Error",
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

    // Send 200 OK to CANCEL (RFC 3261 §9.2: always 200) on the arrival socket —
    // the 487 below already pins `session.inbound_local_addr`; keep the 200 on the
    // same listener so a multi-homed UDP host answers both from one source port.
    let cancel_response = build_response(
        &message,
        200,
        "OK",
        state.identity.load().server.as_deref(),
        &[],
    );
    send_message_from(
        cancel_response,
        inbound.transport,
        inbound.remote_addr,
        inbound.connection_id,
        Some(inbound.local_addr),
        state,
    );

    // What the caller's CANCEL adds to each branch's is why (RFC 3326), and that
    // is relayed.
    let reasons = message
        .headers
        .get_all("Reason")
        .cloned()
        .unwrap_or_default();
    abandon_pending_invite(
        invite_server_key,
        session_arc,
        &reasons,
        true,
        487,
        "Request Terminated",
        state,
    );
}

/// Give up a proxied INVITE that has no final response yet: CANCEL every
/// pending branch with `reasons` (RFC 3326), answer the caller `status`, run
/// `@proxy.on_cancel` and write the CDR. The caller's CANCEL comes here
/// (`487`), and so does `proxy.release` of a session still being established
/// (TS 24.229 §5.2.8.1.1). Returns `false`, with nothing sent, when the INVITE
/// already has its final response.
pub(super) fn abandon_pending_invite(
    invite_server_key: &TransactionKey,
    session_arc: Arc<RwLock<ProxySession>>,
    reasons: &[String],
    passed_on: bool,
    status: u16,
    reason_phrase: &str,
    state: &DispatcherState,
) -> bool {
    // Whether the INVITE already has its final response, and if it has not,
    // the mark that from here on it has: the final response below. Latched
    // before anything goes on the wire, as a reply-time reject does, so that
    // what a branch answers its CANCEL with, on whichever worker and however
    // soon, finds the INVITE finally answered and is absorbed: neither
    // forwarded as a second final response nor taken for a branch failure by
    // `@proxy.on_failure`.
    //
    // RFC 3261 §9.2: "the CANCEL request has no effect on the processing of
    // the original request" once that has its final response, and an INVITE
    // server transaction sends one final response (§17.2.1). An INVITE already
    // rejected from the reply path, or already answered by a fork branch while
    // this session lingers for the branches still to end, gets nothing more,
    // least of all a 487.
    let already_answered = match session_arc.write() {
        Ok(mut session) => {
            let answered = session.final_response_sent
                || session.fork_aggregator.as_ref().is_some_and(|aggregator| {
                    match aggregator.lock() {
                        Ok(aggregator) => aggregator.has_settled(),
                        Err(_) => false,
                    }
                });
            session.final_response_sent = true;
            answered
        }
        Err(_) => {
            error!("ProxySession lock poisoned while abandoning an INVITE");
            return false;
        }
    };
    if already_answered {
        debug!(
            server_key = %invite_server_key,
            "INVITE already has its final response — nothing to abandon (RFC 3261 §9.2)"
        );
        return false;
    }
    let session = match session_arc.read() {
        Ok(session) => session,
        Err(_) => {
            error!("ProxySession lock poisoned while abandoning an INVITE");
            return false;
        }
    };

    for client_key in &session.client_keys {
        // RFC 3261 §9.1 / §16.10: the CANCEL of a branch is that branch's
        // INVITE over again (Request-URI, Route, From, To, Call-ID, CSeq
        // number, and its top Via as the one Via), so it is built from the
        // INVITE as sent, not from the caller's CANCEL, whose Request-URI and
        // route set are the caller's.
        //
        // Sent now to a branch that has answered with a provisional, kept for
        // one that has answered nothing, dropped for one that already has its
        // final response (RFC 3261 §9.1).
        cancel_proxy_branch(client_key, reasons, passed_on, state);
    }

    // The final response upstream, built from the original INVITE of the
    // session, as the final response of that INVITE's server transaction
    // (RFC 3261 §9.2, §17.2.1).
    let response = build_response(
        &session.original_request,
        status,
        reason_phrase,
        state.identity.load().server.as_deref(),
        &[],
    );
    send_final_through_server_transaction(
        invite_server_key,
        response,
        session.transport,
        session.source_addr,
        session.connection_id,
        session.inbound_local_addr,
        state,
    );
    // The INVITE is abandoned: its dialog, and every branch's, is over.
    proxy_dialog_invite_abandoned(&session.original_request, state);

    // Fire @proxy.on_cancel before the session is evicted so scripts can
    // release per-call resources (Diameter Rx/N5 QoS, rtpengine media) that
    // no BYE will ever clear — the only teardown signal for a
    // CANCELled-before-answer INVITE (RFC 3261 §9). Guard the clone: the
    // common no-handler path stays allocation-free.
    let server_key = invite_server_key.clone();
    let has_cancel_handlers = !state
        .engine
        .state()
        .handlers_for(&HandlerKind::ProxyCancel)
        .is_empty();
    if has_cancel_handlers {
        let cancel_request = session.original_request.clone();
        let cancel_transport = session.transport;
        let cancel_source_addr = session.source_addr;
        let cancel_inbound_local_addr = session.inbound_local_addr;
        let cancel_connection_id = session.connection_id;
        drop(session);
        run_proxy_cancel_handlers(
            cancel_request,
            cancel_transport,
            cancel_source_addr,
            cancel_inbound_local_addr,
            cancel_connection_id,
            state,
        );
    } else {
        drop(session);
    }

    // The call's record is written, as cancelled: after the `@proxy.on_cancel`
    // handlers, so what one of them adds to it with `cdr.write` is on it.
    // Nothing later closes it (what the branches answer is absorbed), and an
    // open one would sit until the day-long backstop with no record written.
    if let Ok(session) = session_arc.read() {
        cdr_finalize_proxy_fail(state, &session.original_request, status);
    }
    // Its Rf ACR-EVENT goes now too: TS 32.260 table 5.2.1.1-1 gives "SIP
    // CANCEL, indicating abortion of a SIP session set-up" an EVENT of its own,
    // and the caller has its final response. The response path's EVENT never
    // sees this attempt: what the branches answer from here on (their 487s, a
    // timeout's 408) is absorbed as a straggler, and the latch above lets this
    // run once per INVITE server transaction, however many branches it forked.
    let original_request = session_arc
        .read()
        .ok()
        .map(|session| session.original_request.clone());
    if let Some(original_request) = original_request {
        spawn_rf_proxy_event_on_failed_invite(
            state,
            &server_key,
            &original_request,
            status,
            &session_arc,
        );
    }
    release_cancelled_session(&session_arc, state);
    // A retransmitted CANCEL is answered 200 and does none of this again
    // (RFC 3261 §9.2).
    remember_cancelled_invite(&state.cancelled_invites, server_key);
    true
}

/// Leave a cancelled INVITE's session to its branches still owed a final
/// response, and to nothing else.
///
/// The caller has its `487`, so the session is marked as finally answered:
/// whatever a branch still sends is absorbed, except a 2xx, which RFC 3261
/// §16.7 step 5 has forwarded even now and which needs the session to reach
/// the caller. The dialog index goes at once (no dialog was established; a
/// late 2xx puts it back for its own ACK), and so does every branch that has
/// nothing more to send. A branch still pending is released by its final
/// response or by its transaction timing out; with none left the session is
/// gone here.
fn release_cancelled_session(session_arc: &Arc<RwLock<ProxySession>>, state: &DispatcherState) {
    let (original_request, client_keys) = match session_arc.write() {
        Ok(mut session) => {
            session.final_response_sent = true;
            (
                session.original_request.clone(),
                session.client_keys.clone(),
            )
        }
        Err(error) => {
            error!("proxy session lock poisoned while releasing a cancelled INVITE: {error}");
            return;
        }
    };
    state.session_store.remove_dialog_key(&original_request);
    release_ended_branches(&client_keys, None, state);
}

/// Release the branches of a request that has its final response upstream and
/// that have nothing more to send: every one of `client_keys`, bar `keep`,
/// whose INVITE is no longer owed a final response. A branch still pending is
/// released by that response when it comes (or by its timeout); once none is
/// left the session is gone, without waiting for the sweep.
pub(super) fn release_ended_branches(
    client_keys: &[TransactionKey],
    keep: Option<&TransactionKey>,
    state: &DispatcherState,
) {
    for client_key in client_keys {
        if Some(client_key) != keep
            && !state
                .transaction_manager
                .invite_client_is_pending(client_key)
        {
            state.session_store.remove_client_key(client_key);
        }
    }
}

// ---------------------------------------------------------------------------
// B2BUA CANCEL handling
// ---------------------------------------------------------------------------

/// Build a CANCEL for an outbound INVITE per RFC 3261 §9.1, from that INVITE
/// as siphon put it on the wire: for the B2BUA the leg's stashed INVITE, for
/// the proxy the octets the branch's client transaction sent.
///
/// `reasons` are the `Reason` header field values it carries (RFC 3326).
///
/// See [`crate::transaction::cancel::build_cancel`], which this is.
pub(super) fn build_cancel_from_invite(
    invite: &SipMessage,
    reasons: &[String],
) -> Option<SipMessage> {
    crate::transaction::cancel::build_cancel(invite, reasons)
}
