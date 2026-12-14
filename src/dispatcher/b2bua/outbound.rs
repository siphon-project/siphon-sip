//! Sending to a B-leg, and the retransmit timers that back it.
//!
//! `send_b2bua_to_bleg` has 16 callers — every path that puts a message on the
//! B-leg goes through here.

use crate::dispatcher::*;

/// Send a siphon-originated message to a B-leg.
///
/// `source_local_addr` is the leg's anchored egress socket
/// ([`LegTransport::local_addr`]): set when the leg was dialled over a
/// captured flow (`call.dial(flow=…)`), or pinned to a listener (a gateway
/// group's `listener`, a `send_socket=`), `None` otherwise.  A flow-dialled leg
/// MUST keep leaving from that socket: on an IPsec sec-agree UE leg it is the
/// protected client port, and the kernel XFRM selector matches nothing else, so
/// a default-listener send goes out unprotected (3GPP TS 33.203 §7.4).  A
/// pinned leg keeps its listener the same way, so a request to the callee's
/// Contact over a new connection names the listener the INVITE did.  `None`
/// falls back to the default egress, which is what every other leg and every
/// single-listener host has always done.
///
/// On UDP the socket selects the listener socket to egress from
/// (`udp_by_local`). On TLS and TCP a live connection to the destination on
/// that listener is reused as it always was (a phone's flow, the INVITE's own
/// connection); with none, the connection is opened from the listener
/// ([`stream_send_source`]). WS/WSS legs are reached over the client's own
/// connection only (RFC 7118 §5), so the socket is never applied there.
pub fn send_b2bua_to_bleg(
    message: SipMessage,
    transport: Transport,
    destination: SocketAddr,
    source_local_addr: Option<SocketAddr>,
    state: &DispatcherState,
) {
    send_b2bua_to_bleg_checked(message, transport, destination, source_local_addr, state);
}

/// [`send_b2bua_to_bleg`], returning whether the transport took the message. One it
/// refused (the outbound channel is gone, a pool connection failed) is not on its
/// way, so the retransmit schedule armed for it is disarmed again, and a caller
/// that registered something for its response takes that back.
pub fn send_b2bua_to_bleg_checked(
    message: SipMessage,
    transport: Transport,
    destination: SocketAddr,
    source_local_addr: Option<SocketAddr>,
    state: &DispatcherState,
) -> bool {
    let data = Bytes::from(message.to_bytes());
    // A leg dialled over a phone's captured TCP flow is reachable on that
    // connection alone: behind NAT, a fresh connection to the address it came
    // from reaches nothing (RFC 5626 §5.3). TLS and WebSocket already reuse the
    // live connection in `send_to_target`; the TCP arm there always goes
    // through the connection pool, which is right for a trunk and wrong here.
    if transport == Transport::Tcp {
        if let Some(local_addr) = source_local_addr {
            if let Some(connection_id) = state.stream_connections.reuse(destination, transport) {
                let call_id = message.headers.call_id().cloned().unwrap_or_default();
                return match send_over_flow(
                    &call_id,
                    data,
                    CapturedFlow {
                        local_addr,
                        connection_id,
                    },
                    transport,
                    destination,
                    state,
                ) {
                    Ok(()) => true,
                    Err(error) => {
                        error!(%destination, %transport, "B2BUA: flow send failed: {error}");
                        false
                    }
                };
            }
        }
    }
    let target = RelayTarget {
        address: destination,
        transport: Some(transport),
        server_name: None,
        verify_server: None,
    };
    let send_source = stream_send_source(transport, destination, source_local_addr, state);
    // The schedule has to record the socket the datagram will *actually* leave
    // from, which for an IPsec destination is the auto-source `send_to_target`
    // resolves rather than the pin handed in here.
    arm_b2bua_retransmit(
        &message,
        &data,
        transport,
        destination,
        udp_egress_source(transport, destination, send_source),
        state,
    );
    let outcome = send_to_target(
        data,
        &target,
        transport,
        ConnectionId::default(),
        send_source,
        state,
    );
    if outcome.delivery_failed {
        if let Some(key) = retransmit_key(&message) {
            state.b2bua_retransmits.disarm(&key);
        }
        return false;
    }
    true
}

/// Send siphon-originated messages to a B-leg in the given order, with nothing
/// interleaved.
///
/// [`send_b2bua_to_bleg`] once per message does not order them on UDP: the
/// workers share the outbound channel and each owns its own socket, so two
/// enqueues race to the wire (see [`OutboundMessage::followups`]). An ACK and
/// the BYE that releases the dialog it confirms are such a pair: a callee that
/// gets the BYE first has not yet seen the dialog confirmed (RFC 3261 §13.2.2.4,
/// §15), and a strict one rejects or drops it. Each request's retransmit
/// schedule is armed as usual. Stream transports already keep order on their
/// connection, so there the messages go out one by one.
pub fn send_b2bua_sequence_to_bleg(
    messages: Vec<SipMessage>,
    transport: Transport,
    destination: SocketAddr,
    source_local_addr: Option<SocketAddr>,
    state: &DispatcherState,
) {
    if !matches!(transport, Transport::Udp) {
        for message in messages {
            send_b2bua_to_bleg(message, transport, destination, source_local_addr, state);
        }
        return;
    }
    // The socket every frame leaves from, the same one `send_to_target` would
    // pick: the IPsec auto-source for a protected destination, else the pin.
    let egress = udp_egress_source(transport, destination, source_local_addr);
    let mut frames = Vec::with_capacity(messages.len());
    for message in &messages {
        let data = Bytes::from(message.to_bytes());
        arm_b2bua_retransmit(message, &data, transport, destination, egress, state);
        frames.push(data);
    }
    let mut frames = frames.into_iter();
    let Some(first) = frames.next() else {
        return;
    };
    send_frames_in_order_from(
        first,
        frames.collect(),
        transport,
        destination,
        ConnectionId::default(),
        egress,
        state,
    );
}

/// Arm an RFC 3261 §17.1 retransmit schedule for a siphon-originated B2BUA
/// request, keyed on its own topmost Via branch.
///
/// Only requests qualify, and only those that expect a response:
///
/// * **Responses** also travel through [`send_b2bua_to_bleg`] (the B2BUA relays
///   the far leg's provisionals and finals through it). Response
///   retransmission belongs to the server transaction, never here.
/// * **ACK** is excluded by RFC 3261 §17.1.1.3: an ACK for a non-2xx final is
///   re-emitted only in answer to a retransmitted final, and the 2xx ACK is
///   re-emitted by the TU when the 2xx is retransmitted (which
///   [`crate::b2bua::actor::CallActorStore`] already drives). Putting ACK on a
///   timer would flood the peer.
///
/// A message with no parseable Via branch cannot be correlated to its response,
/// so it is left unarmed rather than retransmitted blindly.
pub fn arm_b2bua_retransmit(
    message: &SipMessage,
    data: &Bytes,
    transport: Transport,
    destination: SocketAddr,
    source_local_addr: Option<SocketAddr>,
    state: &DispatcherState,
) {
    let Some(key) = retransmit_key(message) else {
        return;
    };

    // RFC 3261 §9.1: a CANCEL abandons the INVITE it shares a branch with, so
    // stop retransmitting that INVITE the moment we cancel it. Doing this here
    // covers every site that emits a CANCEL (answer timeout, LCR ring timeout,
    // upstream CANCEL relay, deferred CANCEL drain) from one place.
    if key.method == crate::sip::message::Method::Cancel {
        state
            .b2bua_retransmits
            .disarm(&crate::b2bua::retransmit::RetransmitKey::new(
                key.branch.clone(),
                crate::sip::message::Method::Invite,
            ));
    }

    let target = crate::b2bua::retransmit::RetransmitTarget {
        destination,
        transport,
        // Retransmission is for UDP only (`B2buaRetransmits::arm` refuses
        // reliable transports), and UDP egress selects its socket from
        // `source_local_addr`, never from the connection id.
        connection_id: ConnectionId::default(),
        source_local_addr,
    };
    let now = std::time::Instant::now();
    if !state
        .b2bua_retransmits
        .arm(key.clone(), data.clone(), target.clone(), now)
    {
        // A reliable transport: nothing to retransmit, but an INVITE's Timer B
        // runs there too (RFC 3261 §17.1.1.2).
        state
            .b2bua_retransmits
            .arm_timeout(key, data.clone(), target, now);
    }
}

/// Stop retransmitting for every B-leg of `call` that cannot be CANCELled: one
/// whose INVITE was handed to the transport but never stashed on the leg, so
/// no CANCEL can be built for it and nothing else would ever stop it.
///
/// For a call whose ring is being given up on. A leg whose INVITE *is* stashed
/// is left alone on purpose: when it has drawn a provisional its schedule is
/// already gone, and when it has drawn nothing RFC 3261 §9.1 has the INVITE
/// retransmit until a provisional lets its CANCEL out
/// ([`cancel_kept_branches`]) or Timer B ends it.
pub fn disarm_unstashed_b_leg_invites(
    call: &crate::b2bua::actor::CallActor,
    state: &DispatcherState,
) {
    for b_leg in &call.b_legs {
        if b_leg.b_leg_invite.is_none() {
            state.b2bua_retransmits.disarm_branch(&b_leg.branch);
        }
    }
}

/// The key a retransmit schedule for `message` is armed under: its method and its
/// topmost Via branch. `None` for a response, an ACK, and a request without a
/// parseable branch, none of which [`arm_b2bua_retransmit`] arms.
fn retransmit_key(message: &SipMessage) -> Option<crate::b2bua::retransmit::RetransmitKey> {
    let method = match message.method() {
        Some(method) if *method != crate::sip::message::Method::Ack => method.clone(),
        // A response, or an ACK: see `arm_b2bua_retransmit`.
        _ => return None,
    };
    let branch = message
        .headers
        .get("Via")
        .and_then(|raw| Via::parse_multi(raw).ok())
        .and_then(|vias| vias.first().and_then(|via| via.branch.clone()))?;
    Some(crate::b2bua::retransmit::RetransmitKey::new(branch, method))
}

/// Cancel the retransmit schedule of the request this response answers.
///
/// Reads the branch off the topmost Via and the method off CSeq — the response
/// echoes both, per RFC 3261 §8.2.6.2 — so a CANCEL's 200 stops the CANCEL and
/// leaves the INVITE it shares a branch with alone (§9.1). Called for every
/// inbound response; one that belongs to no B2BUA leg simply misses.
pub fn disarm_b2bua_retransmit_for_response(message: &SipMessage, state: &DispatcherState) {
    // This runs on every inbound response, including the entire proxy datapath
    // where nothing is ever armed. Bail on one relaxed atomic read before
    // building a key — that would otherwise cost a String clone and a shard
    // lock per message at full CPS.
    if !state.b2bua_retransmits.is_armed() {
        return;
    }

    let branch = match message
        .headers
        .get("Via")
        .and_then(|raw| Via::parse_multi(raw).ok())
        .and_then(|vias| vias.first().and_then(|via| via.branch.clone()))
    {
        Some(branch) => branch,
        None => return,
    };
    let method = match message
        .headers
        .get("CSeq")
        .and_then(|raw| crate::sip::headers::cseq::CSeq::parse(raw).ok())
    {
        Some(cseq) => cseq.method,
        None => return,
    };

    state
        .b2bua_retransmits
        .disarm(&crate::b2bua::retransmit::RetransmitKey::new(
            branch, method,
        ));
}

/// The source `send_to_target` binds a send to a B-leg at `destination` to,
/// from the leg's socket `source` (see [`send_b2bua_to_bleg`]).
///
/// UDP takes the socket as it is. TLS takes it as well: `send_to_target`
/// reuses a live connection of that listener's itself, and otherwise opens or
/// reuses a pool connection bound to it, verified or not. TCP takes it only
/// when no live connection to `destination` belongs to that listener: one that
/// does (a phone's flow, the connection the INVITE opened) is reused unbound,
/// the way it always was, and a bound send would bypass it for a new
/// connection. A socket of the other address family cannot reach
/// `destination` and is not applied. WS/WSS never take one.
fn stream_send_source(
    transport: Transport,
    destination: SocketAddr,
    source: Option<SocketAddr>,
    state: &DispatcherState,
) -> Option<SocketAddr> {
    match transport {
        Transport::Udp => source,
        Transport::Tls => source.filter(|listener| listener.is_ipv4() == destination.is_ipv4()),
        Transport::Tcp => source.filter(|listener| {
            listener.is_ipv4() == destination.is_ipv4()
                && state
                    .stream_connections
                    .reuse_listener(destination, transport)
                    != Some(*listener)
        }),
        _ => None,
    }
}
