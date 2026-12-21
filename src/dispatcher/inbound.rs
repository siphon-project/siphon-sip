//! The entry point every inbound datagram and stream frame reaches.
//!
//! Frames, parses, validates and routes a message to the right handler. The
//! helpers here answer the questions that routing needs before it can decide:
//! is this an ACK, does it terminate a dialog, which branch is it on.

use super::*;

/// Handle a single inbound SIP message (request or response).
#[cfg(test)]
pub(super) fn handle_inbound(inbound: InboundMessage, state: &Arc<DispatcherState>) {
    // What the dispatch loop does before it hands the message to a worker.
    let _inflight_invite = register_inbound(&inbound, state);
    handle_inbound_after_queue(inbound, std::time::Duration::ZERO, state);
}

/// [`handle_inbound`] for a message that waited `queue_wait` in the script
/// executor's queue before this ran. Only an initial request reads it
/// ([`super::stale_shed`]); every other message is handled as if it had not
/// waited.
pub(super) fn handle_inbound_after_queue(
    inbound: InboundMessage,
    queue_wait: std::time::Duration,
    state: &Arc<DispatcherState>,
) {
    #[cfg(test)]
    super::inflight_invite::pause::checkpoint_raw("start", &inbound.data);
    // Defensive drop of payloads that cannot be a SIP message at all — stray
    // CRLF (RFC 3261 §7.5), a vendor's all-NUL UDP NAT keepalive, or a datagram
    // too short to hold a start line.  Stream transports (TCP/TLS/WSS/pool)
    // handle RFC 5626 §4.4.1 ping/pong in their own read tasks before
    // forwarding here, so in practice this only fires for UDP.  TRACE plus a
    // counter rather than a warning: these are well-behaved peers doing
    // something the RFCs do not describe, at a steady several-per-minute per
    // registration, and a WARN an operator learns to scroll past is worse than
    // none.  See `classify_non_sip` for why each shape qualifies.
    if let Some(reason) = classify_non_sip(&inbound.data, inbound.transport) {
        trace!(
            remote = %inbound.remote_addr,
            transport = inbound.transport.label(),
            bytes = inbound.data.len(),
            reason = reason.label(),
            "dropping a payload that cannot be SIP"
        );
        if let Some(metrics) = crate::metrics::try_metrics() {
            metrics
                .non_sip_datagrams_dropped_total
                .with_label_values(&[reason.label()])
                .inc();
        }
        return;
    }

    // Parse SIP message — supports binary bodies (e.g. SMS TPDU)
    let message = match parse_sip_message_bytes(&inbound.data) {
        Ok(message) => message,
        Err(error) => {
            // One line per source per window, not one per datagram.  A peer
            // sending something unparseable every few seconds otherwise buries
            // every other parse error in the log.  The suppressed count rides
            // the next summary (and `ParseErrorLimiter::prune` flushes it if the
            // peer goes quiet first), so nothing is swallowed.
            let error = error.to_string();
            let detail = truncate_for_log(&error);
            match state
                .parse_error_log
                .record(inbound.remote_addr.ip(), std::time::Instant::now())
            {
                ParseErrorAction::Log { suppressed: 0 } => warn!(
                    remote = %inbound.remote_addr,
                    "SIP parse error: {}", detail
                ),
                ParseErrorAction::Log { suppressed } => warn!(
                    remote = %inbound.remote_addr,
                    suppressed,
                    "SIP parse error: {} (further unparseable messages from this source went unlogged)",
                    detail
                ),
                ParseErrorAction::Suppress => {}
            }
            return;
        }
    };

    // HEP capture — inbound (received from network)
    if let Some(ref hep) = state.hep_sender {
        hep.capture_inbound(
            inbound.remote_addr,
            state.hep_local_addr(inbound.local_addr, inbound.transport),
            inbound.transport,
            &inbound.data,
        );
    }

    // RFC 3261 validation of a message that parsed but is still invalid — an
    // unsupported version, a CSeq at odds with the Request-Line, a malformed
    // address header. The peer is owed the status the RFC names, so this runs
    // before any routing. A response that fails validation cannot be answered,
    // so it is discarded (RFC 4475 §3.1.2.5).
    if let Err(rejection) = crate::sip::validate::validate_message(&message) {
        match &message.start_line {
            StartLine::Request(_) => {
                warn!(
                    remote = %inbound.remote_addr,
                    status = rejection.status,
                    "rejecting malformed request: {}", rejection.detail
                );
                // Building a response needs the Via to route it back; without
                // one there is nowhere to send it (RFC 3261 §8.2.6.1).
                if message.headers.get("Via").is_some() {
                    let response = build_response(
                        &message,
                        rejection.status,
                        rejection.reason,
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
            }
            StartLine::Response(_) => {
                warn!(
                    remote = %inbound.remote_addr,
                    "discarding malformed response: {}", rejection.detail
                );
            }
        }
        return;
    }

    // Registrar-liveness SIP-layer last-seen (Part B, fix A).  Any message
    // arriving on a P-CSCF protected port is inbound traffic from a UE with a
    // live IPsec SA — a direct liveness signal siphon observes even when the
    // kernel XFRM `use_time` counter fails to advance.  The SA-idle sweep folds
    // this into its idle test, so a UE that just answered anything (its
    // keepalive, an MO request, or the OPTIONS probe's 200) is not re-probed
    // for a full idle window.  Gated on `enabled` first so it is a single bool
    // read when liveness is off (the default); `is_protected_local_port` bounds
    // the keyspace to active IPsec UEs.
    if state.registrar_liveness.enabled
        && crate::script::api::ipsec::is_protected_local_port(inbound.local_addr.port())
    {
        if let Some(now) = now_unix() {
            state
                .liveness_last_seen
                .insert(inbound.remote_addr.ip(), now);
        }
    }

    // A message over a new SA pair whose 2xx has left takes it into use for
    // requests to the UE (TS 33.203 clause 7.4.2a). One atomic load while no
    // pair waits for one.
    if let Some(manager) = state.ipsec_manager.as_ref() {
        manager.note_protected_inbound(inbound.remote_addr, inbound.local_addr.port());
    }

    // --- Lawful interception (ETSI TS 103 221) ---
    //
    // Every message, every leg, every path — before routing, and before any
    // Python handler runs. This is deliberately not something a script opts
    // into: a warrant a script forgot to act on is a missed intercept, and a
    // missed leg on a warranted intercept is a reportable failure.
    //
    // Placed after parse and validation so the identities are trustworthy, and
    // before dispatch so a script cannot drop the message first.
    //
    // That placement is also before transaction matching, so a UDP
    // retransmission produces a second record for a message the mediation
    // function has already seen. That is deliberate and not an oversight: the
    // element reports what arrived, and de-duplicating would mean keeping
    // another map keyed on peer-supplied values and accepting a way to *drop* a
    // record that only looked like a repeat. For a warrant, a duplicated record
    // is recoverable at the mediation function and a missing one is not.
    intercept_message(&message, &inbound, state);

    // Count the message on the way past. This is the one point every transport
    // funnels through where the start line is still typed, so it is where the
    // `direction="in"` half of `siphon_requests_total` / `siphon_responses_total`
    // is taken. It sits *above* transaction matching, so retransmissions count
    // each time — these are wire-event counters, not transaction counters (the
    // metric help text says so).
    let recorded_metrics = crate::metrics::try_metrics();

    // Debug capture rides the same chokepoint as the inbound counters, for the
    // same reason: it is the one place every transport funnels through. Off by
    // default, so the steady-state cost is one relaxed atomic load; when on,
    // the Call-ID is already parsed here and the wire bytes are already in
    // hand, so recording is a refcount bump rather than a re-serialization.
    if crate::capture::is_enabled() {
        crate::capture::capture().record(
            message
                .headers
                .call_id()
                .map(String::as_str)
                .unwrap_or_default(),
            crate::capture::Direction::In,
            inbound.remote_addr.to_string(),
            inbound.transport.label(),
            inbound.data.clone(),
        );
    }

    // Per-call pcap spool, at the same chokepoint: one relaxed load while no
    // call is being captured, and a Call-ID lookup plus a queue push when one
    // is. The file work is on the spool's own thread.
    if crate::pcap_spool::is_live() {
        if let Some(call_id) = message.headers.call_id() {
            crate::pcap_spool::tap_inbound(
                call_id,
                crate::pcap_spool::Wire {
                    peer: inbound.remote_addr,
                    local: Some(inbound.local_addr),
                    transport: inbound.transport,
                },
                &inbound.data,
            );
        }
    }

    match &message.start_line {
        StartLine::Request(request_line) => {
            if let Some(metrics) = recorded_metrics {
                metrics.record_request(&request_line.method, crate::metrics::Direction::In);
            }
            let method = request_line.method.as_str().to_string();
            handle_request_after_queue(inbound, message, method, queue_wait, state);
        }
        StartLine::Response(status_line) => {
            if let Some(metrics) = recorded_metrics {
                metrics.record_response(status_line.status_code, crate::metrics::Direction::In);
            }
            let status_code = status_line.status_code;
            handle_response(inbound, message, status_code, state);
        }
    }
}

/// A stable identity for one message *instance*, for retransmission detection.
///
/// Built from the top `Via` branch, the CSeq, the method and the status. RFC
/// 3261 §8.1.1.7 requires a new branch for every new transaction, so a resend
/// keeps its branch while anything genuinely new does not — and the remaining
/// fields separate the messages within one transaction, so an ACK, a second
/// provisional and a final response never collide with each other.
///
/// Hashed rather than assembled, because the only question asked of it is
/// whether it has been seen, and a per-message allocation on this path is
/// exactly what the rest of this function avoids.
pub(super) fn message_instance_key(message: &SipMessage) -> u64 {
    // FNV-1a, matching `correlation_from_call_id`: no allocation, and stable
    // within the process, which is all this needs.
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = OFFSET_BASIS;
    let mut absorb = |bytes: &[u8]| {
        for byte in bytes {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(PRIME);
        }
        // A separator, so that ("ab", "c") and ("a", "bc") do not collide.
        hash ^= 0xff;
        hash = hash.wrapping_mul(PRIME);
    };

    absorb(top_via_branch(message).unwrap_or_default().as_bytes());
    absorb(
        message
            .headers
            .get("CSeq")
            .map(String::as_str)
            .unwrap_or_default()
            .as_bytes(),
    );
    match &message.start_line {
        StartLine::Request(request_line) => absorb(request_line.method.as_str().as_bytes()),
        StartLine::Response(status_line) => absorb(&status_line.status_code.to_be_bytes()),
    }
    hash
}

/// The branch parameter of the top `Via`.
///
/// Read straight out of the header rather than through the typed parser: this
/// runs per intercepted message and only needs the token, not a parsed Via.
pub(super) fn top_via_branch(message: &SipMessage) -> Option<&str> {
    // A single header line may carry several comma-separated Vias; the top one
    // is the first.
    let top = message.headers.get("Via")?.split(',').next()?;
    top.split(';')
        .map(str::trim)
        .find_map(|parameter| parameter.strip_prefix("branch="))
}

/// Whether this message ends the dialog it belongs to.
///
/// Used to release a session's remembered matching decision. Deliberately
/// generous about what counts: releasing early costs one re-derivation on the
/// next message of a session that turned out not to be over, while releasing
/// late costs memory on a busy node.
pub(super) fn terminates_dialog(message: &SipMessage) -> bool {
    match &message.start_line {
        StartLine::Request(request_line) => {
            matches!(request_line.method.as_str(), "BYE" | "CANCEL")
        }
        StartLine::Response(status_line) => {
            // A final failure to an INVITE ends a session that never started.
            // A 2xx to an INVITE does not — that is where the dialog begins.
            if status_line.status_code >= 300 {
                return true;
            }
            // The response to a BYE or CANCEL is the last message of the
            // dialog, and it has to count.
            //
            // Releasing on the BYE alone is not enough, and the way it fails is
            // quiet: the BYE frees the session, its 200 arrives, finds nothing
            // remembered, re-derives a decision that still matches — the To
            // header carries the target either way — and puts it straight back.
            // Nothing after that ever removes it, so a node leaked one entry
            // for every call it completed.
            let cseq_method = message
                .headers
                .get("CSeq")
                .and_then(|cseq| cseq.split_whitespace().nth(1));
            matches!(cseq_method, Some("BYE") | Some("CANCEL"))
        }
    }
}

/// Whether this message is an ACK request.
///
/// The point in a dialog where offer/answer is complete and the media session
/// is established on both legs (RFC 3261 §13.2.2.4), which is what an X3
/// attachment needs to be true.
pub(super) fn is_ack(message: &SipMessage, method: &str) -> bool {
    matches!(message.start_line, StartLine::Request(_)) && method == "ACK"
}
