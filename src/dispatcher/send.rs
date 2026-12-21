//! Handing a built message to the transport.
//!
//! `send_message_from` has 39 callers — the last step of almost every path in
//! the dispatcher — so it is deliberately thin.

use super::*;

/// Send raw bytes to a specific destination via the outbound channel, with
/// automatic HEP capture, pinning the local egress address when given.  Reply
/// paths set `source_local_addr = Some(inbound.local_addr)` so the
/// response leaves on the same SA's local endpoint that the request
/// arrived on (3GPP TS 33.203 §7.4 — required for IPsec-protected
/// REGISTER cycles).
pub(super) fn send_outbound_from(
    data: Bytes,
    transport: Transport,
    destination: SocketAddr,
    connection_id: ConnectionId,
    source_local_addr: Option<SocketAddr>,
    state: &DispatcherState,
) -> bool {
    send_outbound_marked(
        data,
        transport,
        destination,
        connection_id,
        source_local_addr,
        false,
        state,
    )
}

/// [`send_outbound_from`] for a message a proxy passes on as it received it.
/// Lawful intercept has recorded it on arrival and skips this copy.
pub(super) fn send_relayed_from(
    data: Bytes,
    transport: Transport,
    destination: SocketAddr,
    connection_id: ConnectionId,
    source_local_addr: Option<SocketAddr>,
    state: &DispatcherState,
) -> bool {
    send_outbound_marked(
        data,
        transport,
        destination,
        connection_id,
        source_local_addr,
        true,
        state,
    )
}

fn send_outbound_marked(
    data: Bytes,
    transport: Transport,
    destination: SocketAddr,
    connection_id: ConnectionId,
    source_local_addr: Option<SocketAddr>,
    relayed: bool,
    state: &DispatcherState,
) -> bool {
    let (destination, source_local_addr) =
        protected_udp_egress(&data, transport, destination, source_local_addr, state);

    // HEP capture — outbound, of what egress took: a request refused there
    // never reaches the network, and a capture that showed it would say it did.
    let captured = state.hep_sender.as_ref().map(|_| data.clone());

    let outbound_message = OutboundMessage {
        relayed,
        connection_id,
        transport,
        destination,
        data,
        source_local_addr,
        server_name: None,
        verify_server: None,
        followups: None,
    };

    let sent = egress(outbound_message, state);
    if let (true, Some(hep), Some(data)) = (sent, state.hep_sender.as_ref(), captured) {
        hep.capture_outbound(
            hep_capture_local(state, transport, source_local_addr),
            destination,
            transport,
            &data,
        );
    }
    sent
}

/// Hand `message` to the transport through the IPsec egress guard of this
/// dispatcher's manager (the process-wide one where the dispatcher has none),
/// and say why it was not taken. Callers that log the reason themselves use
/// this; the rest go through [`egress`].
#[allow(clippy::result_large_err)]
pub(super) fn egress_result(
    message: OutboundMessage,
    state: &DispatcherState,
) -> Result<(), crate::transport::OutboundError> {
    let guard = state
        .ipsec_manager
        .as_deref()
        .or_else(|| crate::ipsec::restore::egress_guard());
    state.outbound.send_guarded(message, guard)
}

/// Log a flow send that failed. A refusal was logged at WARN and counted where
/// it was refused, so it is DEBUG here; anything else is an ERROR.
pub(super) fn log_flow_send_failure(
    error: &crate::transport::OutboundError,
    context: &str,
    branch: Option<&dyn std::fmt::Display>,
    destination: &dyn std::fmt::Display,
    transport: &dyn std::fmt::Display,
) {
    let branch = branch.map(tracing::field::display);
    if error.is_refused() {
        debug!(branch, destination = %destination, transport = %transport, "{context}: {error}");
    } else {
        error!(branch, destination = %destination, transport = %transport, "{context}: {error}");
    }
}

/// Hand `message` to the transport through the IPsec egress guard of this
/// dispatcher's manager (the process-wide one where the dispatcher has none).
/// Whether it was taken. A message refused at egress was logged and counted
/// where it was refused; a closed channel is logged here.
fn egress(message: OutboundMessage, state: &DispatcherState) -> bool {
    match egress_result(message, state) {
        Ok(()) => true,
        Err(error @ crate::transport::OutboundError::Refused(_)) => {
            debug!("outbound message not sent: {error}");
            false
        }
        Err(error) => {
            error!("failed to enqueue outbound message: {error}");
            false
        }
    }
}

/// Where a UDP message really goes: `(destination, source_local_addr)`,
/// readdressed when `destination` is the protected client port of a UE's
/// security association and it leaves from the P-CSCF's protected server port
/// ([`crate::ipsec::pcscf_udp_egress`]).
///
/// 3GPP TS 33.203 clause 7.1, UDP case: the P-CSCF "sends requests and
/// responses protected with ESP to a UE on the port port_pc"; the UE
/// "receives requests and responses protected with ESP on the port port_us".
/// TS 24.229 clause 5.2.2.2 NOTE 3: "in case of UDP the P-CSCF sends the
/// responses to a different UE's port then the one from which the request was
/// received from the UE", which is also why the `rport` of a protected request
/// is ignored, and clause 5.2.2.2 1A a) puts the P-CSCF's own requests on the
/// same flow. Every reply path hands its response here with the request's
/// source as `destination` and the socket it arrived on as
/// `source_local_addr`, and a request sent over a UE's captured flow is
/// addressed the same way, so this one point covers answered, relayed,
/// refused and retransmitted responses and requests alike. Without a P-CSCF
/// setup, a registrant's response is handed to the UE side instead.
///
/// Everything not over UDP is left alone: over TCP the message goes on the
/// connection. Nothing is dropped: a pair that cannot carry UDP is logged and
/// the message goes where it was going.
pub(super) fn protected_udp_egress(
    frame: &[u8],
    transport: Transport,
    destination: SocketAddr,
    source_local_addr: Option<SocketAddr>,
    state: &DispatcherState,
) -> (SocketAddr, Option<SocketAddr>) {
    let unchanged = (destination, source_local_addr);
    if transport != Transport::Udp {
        return unchanged;
    }
    let (Some(manager), Some(config)) =
        (state.ipsec_manager.as_deref(), state.ipsec_config.as_ref())
    else {
        return registrant_udp_response_egress(frame, destination, source_local_addr)
            .unwrap_or(unchanged);
    };
    crate::ipsec::pcscf_udp_egress(
        manager,
        config.pcscf_port_s,
        transport,
        destination,
        source_local_addr,
        crate::ipsec::is_request(frame),
    )
}

/// The UE side of [`protected_udp_egress`]: a UDP response siphon
/// sends as a registrant, from a UE's protected server port to the P-CSCF,
/// leaves from that UE's protected client port for the P-CSCF's protected
/// server port (TS 33.203 clause 7.1, UDP case; see
/// [`crate::registrant::RegistrantManager::ue_udp_response_egress`]). `None`
/// leaves it where it was going: no registrant, no source pin, a request, or
/// no IPsec entry answering from that socket.
fn registrant_udp_response_egress(
    frame: &[u8],
    destination: SocketAddr,
    source_local_addr: Option<SocketAddr>,
) -> Option<(SocketAddr, Option<SocketAddr>)> {
    let local = source_local_addr?;
    let manager = crate::registrant::manager()?;
    if !crate::transport::response_route::is_response(frame) {
        return None;
    }
    let (protected, client) = manager.ue_udp_response_egress(local, destination)?;
    debug!(
        from = %local,
        to = %protected,
        local = %client,
        "IPsec: UDP response from the UE's protected client port (TS 33.203 clause 7.1)"
    );
    Some((protected, Some(client)))
}

/// siphon's own endpoint on the HEP capture of a send leaving from
/// `source_local_addr`: that socket, else the transport's listener, else the
/// default local address, with a wildcard bind replaced by the advertised address
/// ([`DispatcherState::hep_local_addr`]).
fn hep_capture_local(
    state: &DispatcherState,
    transport: Transport,
    source_local_addr: Option<SocketAddr>,
) -> SocketAddr {
    let local = source_local_addr
        .or_else(|| state.listen_addrs.get(&transport).copied())
        .unwrap_or(state.local_addr);
    state.hep_local_addr(local, transport)
}

/// The HEP capture for the messages a spawned task puts on the wire.
///
/// A task that resends a message on a timer (the A-leg 2xx until its ACK, a
/// reliable provisional until its PRACK) holds the outbound channel but no
/// `DispatcherState`, so it cannot capture the way [`send_outbound_from`] does,
/// and those sends used to reach the transport uncaptured. Everything the capture
/// needs is resolved here, once, when the task is armed. Without HEP this is
/// `None`: nothing is cloned or resolved, and the task pays one branch per send.
#[derive(Clone)]
pub(super) struct TaskCapture {
    sender: Arc<HepSender>,
    local: SocketAddr,
}

impl TaskCapture {
    /// The capture for sends on `transport` leaving from `source_local_addr`, or
    /// `None` when HEP capture is off.
    pub(super) fn for_task(
        state: &DispatcherState,
        transport: Transport,
        source_local_addr: Option<SocketAddr>,
    ) -> Option<TaskCapture> {
        let sender = state.hep_sender.as_ref()?;
        Some(TaskCapture {
            sender: Arc::clone(sender),
            local: hep_capture_local(state, transport, source_local_addr),
        })
    }

    /// Capture `data` as sent to `destination`.
    pub(super) fn capture(&self, destination: SocketAddr, transport: Transport, data: &[u8]) {
        self.sender
            .capture_outbound(self.local, destination, transport, data);
    }
}

/// Serialize and enqueue `messages` as ONE outbound unit, so they leave in the
/// given order with nothing interleaved.
///
/// Separate `send_message_from` calls do not order on UDP — the workers share
/// the outbound channel and each owns its own socket, so two enqueues race (see
/// [`OutboundMessage::followups`]). Use this wherever the sequence is part of
/// the protocol rather than an accident of timing.
pub(super) fn send_messages_in_order_from(
    messages: Vec<SipMessage>,
    transport: Transport,
    destination: SocketAddr,
    connection_id: ConnectionId,
    source_local_addr: Option<SocketAddr>,
    state: &DispatcherState,
) {
    let mut frames = messages
        .into_iter()
        .map(|message| Bytes::from(message.to_bytes()));
    let Some(first) = frames.next() else {
        return;
    };
    send_frames_in_order_from(
        first,
        frames.collect(),
        transport,
        destination,
        connection_id,
        source_local_addr,
        state,
    );
}

/// [`send_messages_in_order_from`] for callers that already hold serialized
/// frames — `first` leaves before every entry of `followups`, in order.
#[allow(clippy::too_many_arguments)]
pub(super) fn send_frames_in_order_from(
    first: Bytes,
    followups: Vec<Bytes>,
    transport: Transport,
    destination: SocketAddr,
    connection_id: ConnectionId,
    source_local_addr: Option<SocketAddr>,
    state: &DispatcherState,
) -> bool {
    // The frames travel as one unit to one destination, so the first decides.
    let (destination, source_local_addr) =
        protected_udp_egress(&first, transport, destination, source_local_addr, state);

    // HEP sees each frame individually — they are distinct SIP messages on the
    // wire, and a capture that merged them would not decode. Captured once
    // egress took them, as in `send_outbound_marked`.
    let captured = state
        .hep_sender
        .as_ref()
        .map(|_| (first.clone(), followups.clone()));

    debug!(
        destination = %destination,
        frames = 1 + followups.len(),
        "sending ordered message group"
    );

    let outbound_message = OutboundMessage {
        relayed: false,
        connection_id,
        transport,
        destination,
        data: first,
        source_local_addr,
        server_name: None,
        verify_server: None,
        followups: if followups.is_empty() {
            None
        } else {
            Some(followups)
        },
    };

    let sent = egress(outbound_message, state);
    if let (true, Some(hep), Some((first, followups))) = (sent, state.hep_sender.as_ref(), captured)
    {
        let local = hep_capture_local(state, transport, source_local_addr);
        hep.capture_outbound(local, destination, transport, &first);
        for frame in &followups {
            hep.capture_outbound(local, destination, transport, frame);
        }
    }
    sent
}

/// Serialize a SIP message and send it to a specific destination, pinning the
/// local egress socket via `source_local_addr`.  Used for reply-direction sends
/// (responses to inbound requests, server-transaction retransmits, and
/// siphon-originated in-dialog requests) so the packet leaves on the same local
/// socket the dialog is anchored on — multi-homed source-port parity, and
/// required by 3GPP TS 33.203 §7.4 for IPsec-protected REGISTER / MO INVITE
/// cycles.  Pass `None` to fall back to the default egress (single-listener
/// hosts / no anchor).
pub(super) fn send_message_from(
    message: SipMessage,
    transport: Transport,
    destination: SocketAddr,
    connection_id: ConnectionId,
    source_local_addr: Option<SocketAddr>,
    state: &DispatcherState,
) {
    send_message_marked(
        message,
        transport,
        destination,
        connection_id,
        source_local_addr,
        false,
        state,
    );
}

/// [`send_message_from`] for a response a proxy passes on as it received it.
pub(super) fn send_relayed_message_from(
    message: SipMessage,
    transport: Transport,
    destination: SocketAddr,
    connection_id: ConnectionId,
    source_local_addr: Option<SocketAddr>,
    state: &DispatcherState,
) {
    send_message_marked(
        message,
        transport,
        destination,
        connection_id,
        source_local_addr,
        true,
        state,
    );
}

pub(super) fn send_message_marked(
    message: SipMessage,
    transport: Transport,
    destination: SocketAddr,
    connection_id: ConnectionId,
    source_local_addr: Option<SocketAddr>,
    relayed: bool,
    state: &DispatcherState,
) -> bool {
    let data = Bytes::from(message.to_bytes());
    remember_invite_final(&message, &data, state);

    debug!(
        destination = %destination,
        size = data.len(),
        "sending message"
    );

    send_outbound_marked(
        data,
        transport,
        destination,
        connection_id,
        source_local_addr,
        relayed,
        state,
    )
}

/// Drain deferred messages queued by presence.notify() etc. during the handler
/// and send each one via the UacSender.  Called after the reply/relay has been
/// dispatched, so the reply is *enqueued* first (RFC 6665 §4.1.2.3 — the
/// notifier sends the initial NOTIFY after the 200 to the SUBSCRIBE).
///
/// By this point the reply path has already claimed any deferred message going
/// to the *same* peer as the reply and sent it as an ordered followup, so what
/// reaches here is addressed elsewhere and has nothing to be ordered against.
/// Enqueueing is not the same as leaving — on UDP the workers share the outbound
/// channel and each owns its own socket — which is why that ordering is done by
/// pairing the frames rather than by send order (see `OutboundMessage::followups`).
pub(super) fn flush_deferred_sends(state: &DispatcherState) {
    // Through this dispatcher's own UAC sender, the one the script API sends
    // through in a running node. A message that was moved to TCP for its size
    // (RFC 3261 §18.1.1) while it was held is one of these: it goes to the
    // peer the reply went to, but not over the reply's transport.
    for msg in crate::script::api::proxy_utils::drain_deferred_sends() {
        state
            .uac_sender
            .send_request(msg.message, msg.destination, msg.transport);
    }
}
