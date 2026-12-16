//! Forwarding a request onward, single target or forked.
//!
//! Stamps Via and Record-Route, registers the client transaction and the
//! session entry before the send — responses on loopback can beat a
//! post-send registration and strand the call.

use super::gateway_egress::unpinned_relay_socket;
use super::*;

/// Where `request.relay(flow=...)` sends: the UE's source address, over the
/// flow's transport, egressing the listener the REGISTER landed on, on the
/// captured connection.  An unrecognised transport name falls back to
/// `fallback` (the inbound transport) with a warning.
///
/// Named so the registrar-liveness probe's agreement test builds the MT route
/// from the relay's own mapping rather than from a copy of it.
pub(super) fn flow_relay_egress(
    flow: &crate::script::api::registrar::PyFlow,
    fallback: Transport,
) -> (SocketAddr, Transport, SocketAddr, ConnectionId) {
    let transport = match flow.transport.as_str() {
        "udp" => Transport::Udp,
        "tcp" => Transport::Tcp,
        "tls" => Transport::Tls,
        "ws" => Transport::WebSocket,
        "wss" => Transport::WebSocketSecure,
        other => {
            warn!(transport = %other, "flow-relay: unknown transport, falling back to inbound");
            fallback
        }
    };
    (
        flow.source_addr,
        transport,
        flow.local_addr,
        ConnectionId(flow.connection_id),
    )
}

/// Where a request sent over a captured flow leaves from and goes to, with the
/// HEP capture `send_to_target` would have done (this path bypasses it, so a
/// flow-pinned relay would otherwise never reach Homer). Over IPsec UDP the
/// UE's flow is the one it sends on, so the request takes the P-CSCF's own
/// (TS 24.229 5.2.2.2 1A a); the Via keeps naming the flow's socket.
fn captured_flow_egress(
    transport: Transport,
    destination: SocketAddr,
    flow_local: SocketAddr,
    data: &[u8],
    state: &DispatcherState,
) -> (SocketAddr, Option<SocketAddr>) {
    let (destination, local) =
        protected_udp_egress(data, transport, destination, Some(flow_local), state);
    if let Some(ref hep) = state.hep_sender {
        hep.capture_outbound(
            state.hep_local_addr(local.unwrap_or(flow_local), transport),
            destination,
            transport,
            data,
        );
    }
    (destination, local)
}

/// [`crate::ipsec::runtime::protected_request`] against this dispatcher's
/// P-CSCF manager: `None` without one, or for a destination of no pair.
pub(super) fn protected_request(
    destination: SocketAddr,
    transport: Transport,
    state: &DispatcherState,
) -> Option<crate::ipsec::runtime::ProtectedRequest> {
    let manager = state.ipsec_manager.as_deref()?;
    crate::ipsec::runtime::protected_request(manager, destination, transport)
}

/// Sent-by of a request to `destination` with no flow and no egress pin: the
/// pair's protected server port toward a UE's protected port, else the
/// listener whose connection the send reuses, else the transport's identity.
pub(super) fn unpinned_request_sent_by(
    destination: SocketAddr,
    transport: Transport,
    state: &DispatcherState,
) -> (String, u16) {
    match protected_request(destination, transport, state) {
        Some(protected) => protected_sent_by(protected.sent_by, &transport, state),
        None => state.connection_sent_by(transport, destination),
    }
}

/// The Via sent-by naming a P-CSCF's protected server port `server`.
pub(super) fn protected_sent_by(
    server: SocketAddr,
    transport: &Transport,
    state: &DispatcherState,
) -> (String, u16) {
    pinned_sent_by(server, || state.wildcard_pinned_sent_by(transport, server))
}

/// The local socket the script made a relayed request leave from, for the
/// branch record: a UDP flow's listener, or the `send_socket=` pin. A stream
/// flow is not recorded: its ACK rides the connection, not a bound source.
fn branch_egress_local_addr(
    flow: Option<&crate::script::api::registrar::PyFlow>,
    transport: Transport,
    send_socket: Option<&crate::transport::SendSocket>,
) -> Option<SocketAddr> {
    match flow {
        Some(flow) if transport == Transport::Udp => Some(flow.local_addr),
        Some(_) => None,
        None => send_socket.map(|pin| pin.addr),
    }
}

/// Relay a SIP request to its destination.
///
/// 1. Determine target address (explicit next_hop, or Request-URI)
/// 2. Clone the message, add Via, decrement Max-Forwards
/// 3. Store branch in pending map for response routing
/// 4. Send to target
///
/// When `flow` is `Some`, target resolution is bypassed entirely:
/// the destination, transport, and outbound listener are taken from
/// the captured inbound flow.  Used for P-CSCF Path-token MT routing
/// (TS 24.229 §5.2.7.2) where the Contact URI is unreachable and
/// the only path back to the UE is the listener that received the
/// REGISTER.  Via host/port are derived from `flow.local_addr` so
/// the UE's response routes back to the right port (load-bearing for
/// IPSec sec-agree port pairs — 3GPP TS 33.203 §7.4).
#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines)]
// TODO(1.9.0 split): decomposed by the dispatcher module split. relay_request: shares most of its body with relay_fork_branch; dedupe pending
pub(super) fn relay_request(
    message: &SipMessage,
    next_hop: Option<&str>,
    record_routed: bool,
    inbound: &InboundMessage,
    server_key: Option<&TransactionKey>,
    state: &DispatcherState,
    on_reply_callback: Option<Py<PyAny>>,
    on_failure_callback: Option<Py<PyAny>>,
    send_via_transport: Option<&str>,
    send_via_target: Option<&str>,
    flow: Option<&crate::script::api::registrar::PyFlow>,
    send_socket: Option<&crate::transport::SendSocket>,
    strip: &[String],
    no_response: Option<std::time::Duration>,
) {
    // Two ways to know where this request is going:
    //   a) flow=Some — use the captured inbound flow directly,
    //      bypassing DNS resolution of any URI.
    //   b) flow=None — resolve the next_hop / top Route / R-URI as usual.
    let (target_uri_string, mut destination, mut outbound_transport, flow_local_addr, mut tls_peer) =
        if let Some(flow) = flow {
            let (flow_destination, transport, flow_local, _) =
                flow_relay_egress(flow, inbound.transport);
            // For diagnostics only — the URI isn't used to pick the destination.
            let uri_string = match &message.start_line {
                StartLine::Request(request_line) => request_line.request_uri.to_string(),
                _ => {
                    error!("flow-relay called on non-request");
                    return;
                }
            };
            (
                uri_string,
                flow_destination,
                transport,
                Some(flow_local),
                (None, None),
            )
        } else {
            // Determine target URI string (RFC 3261 §16.6 step 6):
            // 1. Explicit next-hop from script
            // 2. Top Route header URI (loose-routing — remaining after loose_route() popped ours)
            // 3. Request-URI (no Route headers)
            let target_uri_string = match next_hop {
                Some(hop) => hop.to_string(),
                None => {
                    if let Some(route_uri) = core::next_hop_from_route(&message.headers) {
                        route_uri
                    } else {
                        match &message.start_line {
                            StartLine::Request(request_line) => {
                                request_line.request_uri.to_string()
                            }
                            _ => {
                                error!("relay called on non-request");
                                return;
                            }
                        }
                    }
                }
            };
            let target = match resolve_target(&target_uri_string, &state.dns_resolver) {
                Some(t) => t,
                None => {
                    // The next hop didn't resolve.  For an in-dialog request to
                    // a WebSocket UE this is expected — its Contact is an
                    // unresolvable `<uuid>.invalid` host (RFC 7118), so fall
                    // back to the connection the dialog was established on
                    // (RFC 5923 / RFC 5626 §5.3).  `send_to_target` then reuses
                    // the live WS/WSS/TLS connection.  Mirrors the 2xx-ACK path
                    // (`handle_ack_via_session`), which already does this — that
                    // is why the ACK reaches the UE but the BYE used to 502.
                    match in_dialog_reuse_destination(message, state) {
                        Some((dest, transport)) => RelayTarget {
                            address: dest,
                            transport: Some(transport),
                            server_name: None,
                            verify_server: None,
                        },
                        None => {
                            warn!(target = %target_uri_string, "cannot resolve relay target");
                            let response = build_response(
                                message,
                                502,
                                "Bad Gateway",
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
                    }
                }
            };
            (
                target_uri_string,
                target.address,
                target.transport.unwrap_or(inbound.transport),
                None,
                // The routed host and its verify_server, for a new TLS connection.
                (target.server_name, target.verify_server),
            )
        };

    // Apply force_send_via transport override from script (non-flow path only;
    // the flow already pins the transport).
    if flow.is_none() {
        if let Some(via_transport) = send_via_transport {
            outbound_transport = match via_transport.to_lowercase().as_str() {
                "udp" => Transport::Udp,
                "tcp" => Transport::Tcp,
                "tls" => Transport::Tls,
                "ws" => Transport::WebSocket,
                "wss" => Transport::WebSocketSecure,
                _ => outbound_transport,
            };
        }
    }

    // Prevent routing loops — don't relay to ourselves.  Before treating this
    // as a loop, try the mid-dialog rescue: a UAC that keeps the proxy's
    // address in the R-URI of its re-INVITE/UPDATE/BYE (instead of the remote
    // target per RFC 3261 §12.2.1.1) computes a next hop that is us, but the
    // dialog's session still knows the established downstream branch — forward
    // there rather than failing a call we can route (§16.5).
    if state.is_own_address(&destination) {
        if let Some((established_destination, established_transport)) =
            rescue_in_dialog_self_next_hop(message, &state.session_store, &|address| {
                state.is_own_address(address)
            })
        {
            debug!(
                target = %target_uri_string,
                resolved = %destination,
                destination = %established_destination,
                "in-dialog next hop resolves to ourselves — forwarding to the dialog's established branch (RFC 3261 §12.2.1.1)"
            );
            destination = established_destination;
            outbound_transport = established_transport;
            // Routed by address now, so no name of the original next hop.
            tls_peer = (None, None);
        } else {
            // ACK to 2xx is end-to-end and should go to the UAS Contact, not the
            // proxy. If the R-URI still points at us, silently drop rather than
            // generating a response (ACK never gets a response per RFC 3261).
            let is_ack = matches!(
                &message.start_line,
                StartLine::Request(rl) if rl.method == crate::sip::message::Method::Ack
            );
            if is_ack {
                debug!(target = %target_uri_string, "ACK to self — silently dropping");
                return;
            }

            warn!(
                target = %target_uri_string,
                destination = %destination,
                "relay loop detected — destination is ourselves"
            );
            let response = build_response(
                message,
                482,
                "Loop Detected",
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
    }

    // Clone the message for modification
    let mut relayed = message.clone();
    // The wire copy only: the session keeps `message` as the script left it.
    strip_headers(&mut relayed, strip);

    // Decrement Max-Forwards
    if core::decrement_max_forwards(&mut relayed.headers).is_err() {
        let response = build_response(
            message,
            483,
            "Too Many Hops",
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

    // Ask the IPsec module whether this destination is on a registered
    // SA pair — if so, the source (and therefore Via) must reflect the
    // matching P-CSCF port (e.g. `pcscf_port_c` for an MT INVITE landing
    // on the UE's `port_us`) rather than the default per-transport
    // via_host / listener (3GPP TS 33.203 §6.3 / §7.4).  The SA's
    // pinned protocol (UDP/TCP, TS 33.203 §7.1) also overrides whatever
    // transport the URI / inbound suggested: in-dialog BYE/UPDATE often
    // routes via a cached Contact that lacks `;transport=`, and the
    // kernel XFRM selector silently drops every protected frame whose
    // upper-layer protocol doesn't match.  Initial INVITE works without
    // this pin because the script stamps the Path; in-dialog re-uses
    // the dialog route set and that stamp is gone.
    //
    // Applies to both UDP (ESP-over-UDP, the common case) and TCP
    // (ESP-over-TCP, used by some iOS clients).  For TCP the source
    // also drives `pool.send_tcp_from(source, ...)` so the outbound
    // socket binds to the SA's source endpoint instead of ephemeral;
    // an ephemerally-bound socket would never match the kernel
    // selector for SA #3.  Returns `None` for non-IPsec deployments
    // and ordinary destinations — zero impact on the hot path when
    // no IpsecManager is wired.  Computed once here and reused for
    // Via construction and the outbound send.
    //
    // The Via names the pair's protected server port, not the source: see
    // `crate::ipsec::runtime::protected_request`.
    let mut protected = match outbound_transport {
        Transport::Udp | Transport::Tcp => {
            protected_request(destination, outbound_transport, state)
        }
        _ => None,
    };
    if let Some(protected) = protected {
        if protected.transport != outbound_transport {
            debug!(
                %destination,
                from = %outbound_transport,
                to = %protected.transport,
                "IPsec: pinning outbound transport to SA protocol",
            );
            outbound_transport = protected.transport;
        }
    }
    let mut ipsec_source = protected.map(|protected| protected.source);

    // RFC 3261 §18.1.1 — bias an over-MTU UDP request to TCP.  The length is
    // measured before our Via is added (`mtu - 200` leaves headroom for it plus
    // downstream Via additions).  Skipped for flow-pinned egress, whose
    // transport is the flow's.  Toward a UE with a security association the
    // TCP path is the P-CSCF's own connection to the UE's protected server
    // port (see `over_mtu_upgrade`), and the protected source and Via follow
    // it.  The `state.mtu.is_some()` guard keeps the serialise off the default
    // hot path.
    //
    // Over siphon's own UE flow (the registrant's SA) the switch is the same
    // rule on the flow's own connection (`flow_over_mtu_upgrade`); the Via
    // sent-by stays the flow's socket, only its transport token changes.
    let flow_transport = outbound_transport;
    if flow_over_mtu_upgrade(state, flow, &relayed) {
        outbound_transport = Transport::Tcp;
        upgrade_metrics::record(OverMtuPath::Relay);
    }
    if state.mtu.is_some() && flow.is_none() {
        if let Some((tcp_transport, tcp_addr)) = over_mtu_upgrade(
            state,
            outbound_transport,
            relayed.to_bytes().len(),
            &target_uri_string,
            destination,
        ) {
            // A _sip._tcp path back to us would loop (UDP passed is_own_address).
            if state.is_own_address(&tcp_addr) {
                warn!(%tcp_addr, "§18.1.1: TCP path loops back to us — keeping UDP");
            } else {
                outbound_transport = tcp_transport;
                destination = tcp_addr;
                upgrade_metrics::record(OverMtuPath::Relay);
                if protected.is_some() {
                    protected = protected_request(destination, outbound_transport, state);
                    ipsec_source = protected.map(|protected| protected.source);
                }
            }
        }
    }

    // Resolve the script `send_socket=` egress pin against the *final*
    // outbound transport (the IPsec block above may have re-pinned it).  It
    // applies only when: there is no captured flow (a flow already pins the
    // egress listener), IPsec has not claimed the source (the kernel XFRM
    // selector must win), and its transport matches the outbound transport.
    // A transport mismatch is an operator config error — warn and ignore it
    // rather than egress on the wrong socket.
    let send_socket = match send_socket {
        _ if flow.is_some() || ipsec_source.is_some() => None,
        Some(pin) if pin.transport == outbound_transport => Some(pin),
        Some(pin) => {
            warn!(
                send_socket = %pin.addr,
                requested_transport = %pin.transport,
                outbound_transport = %outbound_transport,
                "send_socket transport does not match the outbound transport — ignoring the egress pin"
            );
            None
        }
        None => None,
    };
    // No pin of any kind: a gateway group's `listener`, else the listener that
    // can reach a destination outside the default one's address family (see
    // `unpinned_relay_socket`).  A script force_send_via keeps its own sent-by.
    let family_egress = if send_socket.is_none()
        && flow.is_none()
        && ipsec_source.is_none()
        && send_via_target.is_none()
    {
        unpinned_relay_socket(state, &target_uri_string, outbound_transport, destination)
    } else {
        None
    };
    let send_socket = send_socket.or(family_egress.as_ref());

    // Add our Via — use the outbound transport for the Via header.
    // If force_send_via set a target, use it as the Via sent-by address.
    let transport_str = format!("{}", outbound_transport);
    let (via_host, via_port) = if let Some(local) = flow_local_addr {
        // Flow-relay: pin Via to the listener that received the
        // REGISTER.  Critical for IPSec sec-agree where the protected
        // server port (e.g. 5066) is non-default — using the per-
        // transport via_host would emit a Via with the wrong port and
        // the UE's response would land on the wrong listener
        // (3GPP TS 33.203 §7.4).  A datagram flow names its socket, a
        // stream flow the public identity of the listener that accepted
        // it — see `flow_sent_by`.
        let (host, port) = flow_sent_by(local, state, &flow_transport);
        (host, Some(port))
    } else if let Some(protected) = protected {
        // IPsec auto-source: the request leaves from the pair's port, but the
        // Via names the protected server port, where the UE's response comes
        // back (TS 24.229 clause 5.2.6.4.3 step 6, 5.2.6.4.5 step 1) — the
        // same port the flow path names.
        let (host, port) = protected_sent_by(protected.sent_by, &outbound_transport, state);
        (host, Some(port))
    } else if let Some(pin) = send_socket {
        // Script send_socket= egress pin: advertise the selected listener's
        // sent-by (its configured advertise host, else the bound IP) with the
        // listener's port, so the peer's response comes back to this socket.
        let (host, port) = state.pin_sent_by(pin);
        (host, Some(port))
    } else if let Some(target_str) = send_via_target {
        // Script force_send_via override — bracket-aware split so a bare
        // bracketed v6 literal (`[2001:db8::1]`, no port) isn't truncated by a
        // naive rsplit_once(':').  Re-bracket the host so an unbracketed v6
        // still renders a valid sent-by.
        let (host, port) = split_host_port(target_str);
        (format_sip_host(host), port)
    } else {
        // No pin: the listener whose connection the send reuses, else the
        // transport's identity.
        let (host, port) = state.connection_sent_by(outbound_transport, destination);
        (host, Some(port))
    };
    let branch = core::add_via(&mut relayed.headers, &transport_str, &via_host, via_port);

    // An INVITE of a registered AoR's dialog is tracked for `DialogStateChanged`
    // and Record-Routed whatever the script asked, so the dialog's BYE comes
    // back through siphon (RFC 3261 §16.6 step 4, §12.2).
    let tracked = {
        let request_uri = match &relayed.start_line {
            StartLine::Request(request_line) => request_line.request_uri.to_string(),
            StartLine::Response(_) => String::new(),
        };
        proxy_dialog_branch(
            message,
            &request_uri,
            flow,
            next_hop,
            &branch,
            record_routed,
            state,
        )
    };
    let siphon_record_routes = !record_routed && tracked.is_some();
    // The session keeps the script's own choice: a later branch of this
    // request (a failure retarget) decides for itself whether it is tracked.
    let adds_record_route = record_routed || tracked.is_some();
    let record_routes_before = record_route_count(&relayed);

    // Add Record-Route if the script requested it — one entry per *socket* the
    // dialog crosses, so each peer is handed the socket facing it.  See
    // [`record_route_uris`].  The outbound leg reuses the Via sent-by computed
    // above, so the two can never disagree about which listener this relay
    // used; the Gm port pair is the one place they are allowed to differ,
    // because a Record-Route advertises where requests *arrive* and a Via where
    // the response comes back (see `protected_server_port_for`).
    if adds_record_route {
        let outbound_rr_port = crate::script::api::ipsec::protected_server_port_for(
            via_port.unwrap_or_else(|| state.via_port(&outbound_transport)),
        );
        let egress_listener = flow_local_addr
            .or(ipsec_source)
            .or(send_socket.map(|pin| pin.addr))
            .or_else(|| match send_via_target {
                Some(_) => None,
                None => state.default_egress_listener(outbound_transport, destination),
            });
        let (mut first, mut second) = record_route_uris(
            inbound.transport,
            crate::script::api::ipsec::protected_server_port_for(
                state.a_leg_advertised_port(Some(inbound.local_addr), &inbound.transport),
            ),
            || state.a_leg_advertised_host(Some(inbound.local_addr), &inbound.transport),
            crosses_interfaces(inbound.local_addr, egress_listener),
            outbound_transport,
            outbound_rr_port,
            &via_host,
        );
        if siphon_record_routes {
            first = own_record_route(first);
            second = second.map(own_record_route);
        }
        core::add_record_route(&mut relayed.headers, &first);
        if let Some(ref second) = second {
            core::add_record_route(&mut relayed.headers, second);
        }
    }

    if let Some(tracked) = tracked {
        tracked.register(
            message,
            inbound,
            crate::proxy::dialog_state::Hop {
                destination,
                transport: outbound_transport,
                connection_id: flow
                    .map(|flow| ConnectionId(flow.connection_id))
                    .unwrap_or_default(),
                local_addr: flow_local_addr,
            },
            record_route_count(&relayed) - record_routes_before,
            state,
        );
    }

    // Serialize the relayed request
    let data = Bytes::from(relayed.to_bytes());
    let flow_request_uri = flow.and_then(|_| relayed_request_uri(&relayed));
    let egress_local_addr = branch_egress_local_addr(flow, outbound_transport, send_socket);

    debug!(
        branch = %branch,
        destination = %destination,
        transport = %outbound_transport,
        "relaying request"
    );

    // IMPORTANT: register the client transaction and session BEFORE sending.
    // On low-latency transports (loopback, fast LANs), the response can arrive
    // before this code finishes, leaving the response handler with no matching
    // session ("response for unknown branch"). The connection_id stored here is
    // a placeholder for UDP (where send_to_target returns the same value passed
    // in) and is updated below for TCP/TLS once the connection is established.
    let txn_transport = crate::transaction::state::Transport::from(outbound_transport);
    let placeholder_connection_id = inbound.connection_id;
    let retransmit_source = client_retransmit_source(
        outbound_transport,
        destination,
        flow.map(|flow| flow.local_addr),
        send_socket,
    );
    let mut inserted_session_arc: Option<Arc<RwLock<ProxySession>>> = None;
    let client_key_opt = match state.transaction_manager.new_client_transaction(
        &relayed,
        data.clone(),
        txn_transport,
    ) {
        Ok((client_key, actions)) => {
            for action in &with_no_response_timer(actions, &client_key, no_response, state) {
                if let Action::StartTimer(name, duration) = action {
                    let timer_id = format!("{}:{:?}", client_key, name);
                    state.timer_wheel.insert(
                        timer_id,
                        Box::new(TimerEntry {
                            key: client_key.clone(),
                            name: *name,
                            fires_at: std::time::Instant::now() + *duration,
                            destination: Some(destination),
                            transport: Some(outbound_transport),
                            connection_id: Some(placeholder_connection_id),
                            source_local_addr: retransmit_source,
                        }),
                    );
                }
            }

            record_client_hop(
                &client_key,
                destination,
                outbound_transport,
                flow.map(|flow| ConnectionId(flow.connection_id))
                    .unwrap_or(placeholder_connection_id),
                retransmit_source,
                state,
            );

            if let Some(srv_key) = server_key {
                let mut session = ProxySession::new(
                    srv_key.clone(),
                    inbound.remote_addr,
                    inbound.local_addr,
                    inbound.connection_id,
                    inbound.transport,
                    message.clone(),
                    record_routed,
                );
                session.add_client_key(client_key.clone());
                session.set_client_branch(
                    client_key.clone(),
                    ClientBranch {
                        destination,
                        transport: outbound_transport,
                        connection_id: placeholder_connection_id,
                        flow_request_uri: flow_request_uri.clone(),
                        egress_local_addr,
                    },
                );
                session.on_reply_callback = on_reply_callback.map(Arc::new);
                session.on_failure_callback = on_failure_callback.map(Arc::new);
                let arc = state.session_store.insert(session);
                inserted_session_arc = Some(arc);
            }
            Some(client_key)
        }
        Err(error) => {
            debug!(branch = %branch, "failed to create client transaction: {error}");
            None
        }
    };

    // Now actually send.  Two paths:
    //   - Flow-relay: build the OutboundMessage directly with the captured
    //     `(connection_id, transport, destination, source_local_addr)` so
    //     UDP egresses from the right listener and stream transports route
    //     to the live accepted-connection write half registered in
    //     `connection_map`.  No DNS, no pool lookup.
    //   - URI-relay: the legacy path through `send_to_target`.
    let outcome = if let Some(local) = flow_local_addr {
        let (destination, local) =
            captured_flow_egress(outbound_transport, destination, local, &data, state);
        let outbound_message = OutboundMessage {
            relayed: true,
            followups: None,
            connection_id: ConnectionId(flow.map(|f| f.connection_id).unwrap_or(0)),
            transport: outbound_transport,
            destination,
            data,
            source_local_addr: local,
            server_name: None,
            verify_server: None,
        };
        let cid = outbound_message.connection_id;
        if let Err(error) = egress_result(outbound_message, state) {
            // A refusal was logged at WARN and counted where it was refused.
            if error.is_refused() {
                debug!(
                    destination = %destination,
                    transport = %outbound_transport,
                    "flow-relay outbound send failed: {error}"
                );
            } else {
                error!(
                    destination = %destination,
                    transport = %outbound_transport,
                    "flow-relay outbound send failed: {error}"
                );
            }
            SendOutcome::failed()
        } else {
            debug!(
                destination = %destination,
                transport = %outbound_transport,
                connection_id = ?cid,
                "relayed via captured flow"
            );
            SendOutcome::sent(cid)
        }
    } else {
        // Build the legacy RelayTarget for the URI path.
        let target = RelayTarget {
            address: destination,
            transport: Some(outbound_transport),
            server_name: tls_peer.0,
            verify_server: tls_peer.1,
        };
        send_relayed_to_target(
            data,
            &target,
            inbound.transport,
            inbound.connection_id,
            send_socket.map(|pin| pin.addr),
            state,
        )
    };
    let connection_id = outcome.connection_id;

    // CDR: the record opened at INVITE learns where the call actually went.
    // Here rather than at open time because the destination is the script's
    // decision, and here rather than on the response because an unanswered call
    // still has one (`cdr.auto_emit`).
    if !outcome.delivery_failed {
        cdr_stamp_destination_for_invite(&state.cdr_sessions, message, destination.ip());
    }

    // RFC 3261 §16.9: a transport error on forwarding MUST be handled as if a
    // 503 had been received on that branch.  Without this the branch simply
    // goes quiet — the upstream UAC sits on the 100 Trying until its own
    // Timer F, which is 32 s of nothing where the caller should have been
    // told in milliseconds.
    if outcome.delivery_failed {
        if let Some(ref client_key) = client_key_opt {
            fail_branch_locally(
                client_key,
                503,
                "Service Unavailable",
                "transport error on forwarding (RFC 3261 §16.9)",
                state,
            );
            return;
        }
    }

    hold_client_connection(
        client_key_opt.as_ref(),
        outbound_transport,
        connection_id,
        state,
    );

    // Patch the session's ClientBranch via the locally-held `Arc` we got
    // back from `session_store.insert(...)` rather than re-looking up
    // through the store: at high CPS on TCP loopback the UAS 200 OK can
    // arrive and trigger `remove_client_key` before `send_to_target`
    // returns here, dropping the by_client_key / server_to_clients index
    // entries — a store-side lookup would then miss and the branch would
    // stay pinned to `placeholder_connection_id` (the inbound UAC's
    // connection_id), routing every later in-dialog send (ACK, BYE) to
    // the UAC instead of the UAS.  The `Arc` keeps the session alive
    // across the index removal, so the write always lands.
    if connection_id != placeholder_connection_id {
        if let Some(client_key) = client_key_opt.as_ref() {
            state
                .transaction_manager
                .set_client_connection(client_key, connection_id);
        }
        if let (Some(client_key), Some(arc)) =
            (client_key_opt.as_ref(), inserted_session_arc.as_ref())
        {
            if let Ok(mut session) = arc.write() {
                session.set_client_branch(
                    client_key.clone(),
                    ClientBranch {
                        destination,
                        transport: outbound_transport,
                        connection_id,
                        flow_request_uri,
                        egress_local_addr,
                    },
                );
            }
        }
    }
}

/// Relay a forked request to multiple targets.
///
/// Creates a ProxySession with a ForkAggregator and sends to all targets
/// (parallel) or just the first (sequential, rest tried on failure).
#[allow(clippy::too_many_arguments)]
pub(super) fn relay_fork_request(
    message: &SipMessage,
    targets: &[String],
    flows: &[Option<crate::script::api::registrar::PyFlow>],
    routes: &[Vec<String>],
    strategy: crate::proxy::fork::ForkStrategy,
    record_routed: bool,
    inbound: &InboundMessage,
    server_key: Option<&TransactionKey>,
    state: &DispatcherState,
    send_socket: Option<&crate::transport::SendSocket>,
    on_reply_callback: Option<Py<PyAny>>,
    on_failure_callback: Option<Py<PyAny>>,
    strip: &[String],
    no_response: Option<std::time::Duration>,
) {
    use crate::proxy::fork::ForkAggregator;

    // Parse target URIs
    let target_uris: Vec<crate::sip::uri::SipUri> = targets
        .iter()
        .filter_map(|target| parse_uri_standalone(target).ok())
        .collect();

    if target_uris.is_empty() {
        warn!("fork: no valid target URIs");
        let response = build_response(
            message,
            500,
            "No Valid Targets",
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

    let aggregator = Arc::new(std::sync::Mutex::new(ForkAggregator::new(
        target_uris,
        strategy,
    )));

    // Create ProxySession (even without server_key, we need the aggregator)
    let srv_key = match server_key {
        Some(key) => key.clone(),
        None => {
            // Fall back to single-target relay if no server transaction —
            // carry the first branch's flow so a single WS contact still
            // routes, its Path route set so it still reaches the right
            // binding, and the per-relay callbacks the script attached (this
            // path is a plain relay in everything but name, so silently
            // dropping them would make `relay(on_failure=…)` a no-op).
            let first_target = targets.first().map(|s| s.as_str()).unwrap_or("");
            let first_path = routes.first().map(Vec::as_slice).unwrap_or(&[]);
            let Some(routing) = core::branch_routing(first_path, first_target) else {
                warn!(
                    target = %first_target,
                    path = ?first_path,
                    "fork: single target has an unusable Path route set — dropping"
                );
                return;
            };
            // A branch with a Path route set is routed by its top Route
            // (RFC 3261 §16.6 step 6), not by the Contact URI — passing no
            // next-hop lets relay_request pick that Route up itself.
            let has_route_set = routing.route_set.is_some();
            let next_hop = if has_route_set {
                None
            } else {
                targets.first().map(|s| s.as_str())
            };
            let single_message;
            let relay_message = match routing.route_set {
                Some(route_value) => {
                    let mut cloned = message.clone();
                    cloned.headers.set("Route", route_value);
                    single_message = cloned;
                    &single_message
                }
                None => message,
            };
            relay_request(
                relay_message,
                next_hop,
                record_routed,
                inbound,
                None,
                state,
                on_reply_callback,
                on_failure_callback,
                None,
                None,
                // Same precedence as a real fork branch: a Path route set
                // outranks the captured flow (see `relay_fork_branch`).
                flows
                    .first()
                    .and_then(|f| f.as_ref())
                    .filter(|_| !has_route_set),
                send_socket,
                strip,
                no_response,
            );
            return;
        }
    };

    let mut session = ProxySession::new(
        srv_key.clone(),
        inbound.remote_addr,
        inbound.local_addr,
        inbound.connection_id,
        inbound.transport,
        message.clone(),
        record_routed,
    );
    session.fork_aggregator = Some(Arc::clone(&aggregator));
    session.fork_flows = flows.to_vec();
    session.fork_routes = routes.to_vec();
    session.fork_send_socket = send_socket.cloned();
    session.fork_strip = strip.to_vec();
    session.fork_no_response = no_response;
    // `fork(on_reply=…, on_failure=…)`: the same per-request callbacks a relay
    // takes, read by the response path for whichever branch answers.
    session.on_reply_callback = on_reply_callback.map(Arc::new);
    session.on_failure_callback = on_failure_callback.map(Arc::new);

    // Determine which branches to start now
    let branches_to_start: Vec<usize> = match strategy {
        crate::proxy::fork::ForkStrategy::Parallel => (0..targets.len()).collect(),
        crate::proxy::fork::ForkStrategy::Sequential => {
            if targets.is_empty() {
                vec![]
            } else {
                vec![0]
            }
        }
    };

    // Insert the session into the store *before* any branch is sent so the
    // response handler can look it up via by_client_key (after each branch
    // pre-registers itself below). Without this, a fast peer (loopback) can
    // deliver a response before the branch is registered, stranding the call.
    let session_arc = state.session_store.insert_for_fork(session);

    for branch_index in branches_to_start {
        let target = &targets[branch_index];
        relay_fork_branch(
            message,
            target,
            branch_index,
            record_routed,
            inbound,
            &srv_key,
            &session_arc,
            &aggregator,
            flows.get(branch_index).and_then(|f| f.as_ref()),
            routes.get(branch_index).map(Vec::as_slice).unwrap_or(&[]),
            send_socket,
            state,
            strip,
            no_response,
        );
    }
}

/// Relay a single branch of a forked request.
///
/// Resolves the target, adds Via, sends the request, creates a client transaction,
/// and registers the branch in the ProxySession.
///
/// `branch_path` is this branch's RFC 3327 Path vector (empty for a bare-URI
/// target).  When non-empty it becomes the branch's Route header set, replacing
/// whatever Route the request carried, and the top Route becomes the branch's
/// next hop (RFC 3327 §5.3 + RFC 3261 §16.6 step 6).  The Request-URI stays the
/// branch target either way.
#[allow(clippy::too_many_arguments)]
pub(super) fn relay_fork_branch(
    message: &SipMessage,
    target: &str,
    branch_index: usize,
    record_routed: bool,
    inbound: &InboundMessage,
    server_key: &TransactionKey,
    session_arc: &Arc<RwLock<ProxySession>>,
    aggregator: &Arc<std::sync::Mutex<crate::proxy::fork::ForkAggregator>>,
    flow: Option<&crate::script::api::registrar::PyFlow>,
    branch_path: &[String],
    send_socket: Option<&crate::transport::SendSocket>,
    state: &DispatcherState,
    strip: &[String],
    no_response: Option<std::time::Duration>,
) {
    // This branch's own route set, from the Path stored with its registration
    // binding.  Two bindings of one AoR usually traverse different proxy chains
    // (or the same edge proxy with a different per-registration token), so
    // without this every branch inherits branch 0's Route and a Path-token
    // proxy resolves them all back to the *first* binding — the second branch
    // is then a retry of the first, not a second contact.
    let routing = match core::branch_routing(branch_path, target) {
        Some(routing) => routing,
        None => {
            warn!(
                target = %target,
                branch = branch_index,
                path = ?branch_path,
                "fork: branch has an unusable Path route set — dropping the branch"
            );
            return;
        }
    };
    let branch_route_set = routing.route_set;

    // A Path route set outranks the captured inbound flow.  A binding with a
    // Path was registered *through* an intermediate proxy, and RFC 3327 §5.3
    // makes that vector the route set for reaching it — the per-registration
    // token in the Path URI is the only thing that tells the edge proxy which
    // of its bindings this request is for.  The captured flow answers a
    // narrower question ("the Contact URI is unreachable, write back on the
    // connection the REGISTER came in on"), and using it here would send the
    // branch to the REGISTER's source while dropping the token that identifies
    // the binding.  With no Path, the flow is still the only way back to a
    // WebSocket UE (RFC 5626 §5.3 / RFC 7118 §5), so nothing changes there.
    let flow = flow.filter(|_| branch_route_set.is_none());

    // Resolve the branch destination + transport: over the captured inbound flow
    // when one applies, else by DNS-resolving the branch's top Route (RFC 3261
    // §16.6 step 6) or, with no route set, the target URI.
    // The routed host and its verify_server go with a resolved destination, so
    // a new TLS connection presents and verifies the name it was routed on.
    let (destination, outbound_transport, tls_server_name, verify_server) = if let Some(flow) = flow
    {
        let Some(transport) = transport_from_token(&flow.transport) else {
            warn!(target = %target, branch = branch_index, transport = %flow.transport, "fork: unknown flow transport");
            return;
        };
        (flow.source_addr, transport, None, None)
    } else {
        // Route set present → the next hop is its topmost entry, not the
        // Contact URI (RFC 3261 §16.6 step 6).  This is what actually sends
        // branch N through binding N's own edge proxy.
        let relay_target = match resolve_target(&routing.next_hop, &state.dns_resolver) {
            Some(t) => t,
            None => {
                warn!(target = %routing.next_hop, branch = branch_index, "fork: cannot resolve target");
                return;
            }
        };
        (
            relay_target.address,
            relay_target.transport.unwrap_or(inbound.transport),
            relay_target.server_name,
            relay_target.verify_server,
        )
    };

    // Loop detection — check all listen addresses (including per-transport)
    if state.is_own_address(&destination) {
        warn!(target = %target, "fork: loop detected");
        return;
    }

    // Clone and modify message
    let mut relayed = message.clone();
    // The wire copy only, as for a single relay.
    strip_headers(&mut relayed, strip);

    // Give the branch its own route set (RFC 3327 §5.3).  This *replaces* any
    // Route on the request: the Path vector is the complete route set for
    // reaching this binding, and leaving an inherited entry in front of it
    // would send the branch through the previous binding's proxy chain.
    if let Some(ref route_value) = branch_route_set {
        relayed.headers.set("Route", route_value.clone());
    }

    if core::decrement_max_forwards(&mut relayed.headers).is_err() {
        return; // caller handles the error for the whole fork
    }

    // RFC 3261 §18.1.1 — bias an over-MTU UDP fork branch to TCP (see
    // `fork_branch_over_mtu`). Over siphon's own UE flow the Via keeps the
    // flow's socket (see `relay_request`).
    let flow_transport = outbound_transport;
    let (outbound_transport, destination) = fork_branch_over_mtu(
        state,
        flow,
        &relayed,
        target,
        destination,
        outbound_transport,
    );

    // A script send_socket= egress pin applies to this branch only when it has
    // no captured flow (a flow already pins egress) and its transport matches
    // the branch's outbound transport.  When it applies, the Via sent-by is the
    // pinned listener's advertised address so the branch's response comes back
    // to that socket.
    let send_socket = match send_socket {
        _ if flow.is_some() => None,
        Some(pin) if pin.transport == outbound_transport => Some(pin),
        Some(pin) => {
            warn!(
                send_socket = %pin.addr,
                requested_transport = %pin.transport,
                outbound_transport = %outbound_transport,
                branch = branch_index,
                "fork: send_socket transport does not match the branch transport — ignoring"
            );
            None
        }
        None => None,
    };
    // Unpinned branch: a gateway group's `listener`, else the listener that can
    // reach the other address family (see `unpinned_relay_socket`).
    let family_egress = if send_socket.is_none() && flow.is_none() {
        unpinned_relay_socket(state, &routing.next_hop, outbound_transport, destination)
    } else {
        None
    };
    let send_socket = send_socket.or(family_egress.as_ref());

    let transport_str = format!("{}", outbound_transport);
    // Same egress-pin precedence as every other request siphon originates: a
    // captured flow writes this branch to its own socket (see the flow arm of
    // the send below), so the sent-by has to name *that* socket or the peer
    // answers somewhere we are not — on an IPsec-protected MT branch, to a port
    // with no SA covering it (3GPP TS 33.203 §7.4).
    // A branch to a UE's protected port names the pair's protected server
    // port, as `relay_request` does (TS 24.229 clause 5.2.6.4.3 step 6).
    let (via_host, via_port) = match (flow, send_socket) {
        (Some(flow), _) => flow_sent_by(flow.local_addr, state, &flow_transport),
        (None, Some(pin)) => state.pin_sent_by(pin),
        (None, None) => unpinned_request_sent_by(destination, outbound_transport, state),
    };
    let branch = core::add_via(
        &mut relayed.headers,
        &transport_str,
        &via_host,
        Some(via_port),
    );

    // Tracked for `DialogStateChanged`, and then Record-Routed — see the same
    // step in [`relay_request`].
    let tracked = proxy_dialog_branch(message, target, flow, None, &branch, record_routed, state);
    let siphon_record_routes = !record_routed && tracked.is_some();
    let record_routed = record_routed || tracked.is_some();
    let record_routes_before = record_route_count(&relayed);

    // One Record-Route entry per socket the dialog crosses — see the same block
    // in [`relay_request`] and [`record_route_uris`].
    if record_routed {
        let egress_listener = flow
            .map(|flow| flow.local_addr)
            .or(send_socket.map(|pin| pin.addr))
            .or_else(|| state.default_egress_listener(outbound_transport, destination));
        let (mut first, mut second) = record_route_uris(
            inbound.transport,
            crate::script::api::ipsec::protected_server_port_for(
                state.a_leg_advertised_port(Some(inbound.local_addr), &inbound.transport),
            ),
            || state.a_leg_advertised_host(Some(inbound.local_addr), &inbound.transport),
            crosses_interfaces(inbound.local_addr, egress_listener),
            outbound_transport,
            crate::script::api::ipsec::protected_server_port_for(via_port),
            &via_host,
        );
        if siphon_record_routes {
            first = own_record_route(first);
            second = second.map(own_record_route);
        }
        core::add_record_route(&mut relayed.headers, &first);
        if let Some(ref second) = second {
            core::add_record_route(&mut relayed.headers, second);
        }
    }

    if let Some(tracked) = tracked {
        tracked.register(
            message,
            inbound,
            crate::proxy::dialog_state::Hop {
                destination,
                transport: outbound_transport,
                connection_id: flow
                    .map(|flow| ConnectionId(flow.connection_id))
                    .unwrap_or_default(),
                local_addr: flow.map(|flow| flow.local_addr),
            },
            record_route_count(&relayed) - record_routes_before,
            state,
        );
    }

    // Update Request-URI to the fork target (each branch gets its own Contact URI)
    if let Ok(new_uri) = parse_uri_standalone(target) {
        if let StartLine::Request(ref mut request_line) = relayed.start_line {
            request_line.request_uri = new_uri;
        }
    }

    let data = Bytes::from(relayed.to_bytes());
    let flow_request_uri = flow.and_then(|_| relayed_request_uri(&relayed));
    let egress_local_addr = branch_egress_local_addr(flow, outbound_transport, send_socket);

    // Mark branch as Trying in aggregator (before any send, so a synchronous
    // response can find a branch in the right state).
    if let Ok(mut agg) = aggregator.lock() {
        agg.mark_trying(branch_index);
    }

    // Pre-register the client transaction and the branch in the session_store
    // BEFORE sending. The placeholder connection_id is fine for UDP (the
    // listener fd is shared); for TCP/TLS it's updated below once the actual
    // connection is established.
    let txn_transport = crate::transaction::state::Transport::from(outbound_transport);
    let placeholder_connection_id = inbound.connection_id;
    let retransmit_source = client_retransmit_source(
        outbound_transport,
        destination,
        flow.map(|flow| flow.local_addr),
        send_socket,
    );
    let client_key_opt = match state.transaction_manager.new_client_transaction(
        &relayed,
        data.clone(),
        txn_transport,
    ) {
        Ok((client_key, actions)) => {
            for action in &with_no_response_timer(actions, &client_key, no_response, state) {
                if let Action::StartTimer(name, duration) = action {
                    let timer_id = format!("{}:{:?}", client_key, name);
                    state.timer_wheel.insert(
                        timer_id,
                        Box::new(TimerEntry {
                            key: client_key.clone(),
                            name: *name,
                            fires_at: std::time::Instant::now() + *duration,
                            destination: Some(destination),
                            transport: Some(outbound_transport),
                            connection_id: Some(placeholder_connection_id),
                            source_local_addr: retransmit_source,
                        }),
                    );
                }
            }
            record_client_hop(
                &client_key,
                destination,
                outbound_transport,
                flow.map(|flow| ConnectionId(flow.connection_id))
                    .unwrap_or(placeholder_connection_id),
                retransmit_source,
                state,
            );
            state.session_store.register_fork_branch(
                session_arc,
                server_key,
                client_key.clone(),
                ClientBranch {
                    destination,
                    transport: outbound_transport,
                    connection_id: placeholder_connection_id,
                    flow_request_uri,
                    egress_local_addr,
                },
                branch_index,
            );
            Some(client_key)
        }
        Err(error) => {
            debug!(branch = %branch, "fork: failed to create client transaction: {error}");
            None
        }
    };

    // Send: over the captured flow (direct OutboundMessage, bypassing DNS/pool
    // — mirrors the relay(flow=...) path) when one is attached, else via the
    // normal resolver/pool path.
    let outcome = if let Some(flow) = flow {
        let (destination, local) = captured_flow_egress(
            outbound_transport,
            destination,
            flow.local_addr,
            &data,
            state,
        );
        let outbound_message = OutboundMessage {
            relayed: true,
            followups: None,
            connection_id: ConnectionId(flow.connection_id),
            transport: outbound_transport,
            destination,
            data,
            source_local_addr: local,
            server_name: None,
            verify_server: None,
        };
        let cid = outbound_message.connection_id;
        if let Err(error) = egress_result(outbound_message, state) {
            // A refusal was logged at WARN and counted where it was refused.
            if error.is_refused() {
                debug!(branch = %branch, destination = %destination, transport = %outbound_transport, "fork: flow send failed: {error}");
            } else {
                error!(branch = %branch, destination = %destination, transport = %outbound_transport, "fork: flow send failed: {error}");
            }
            SendOutcome::failed()
        } else {
            SendOutcome::sent(cid)
        }
    } else {
        let relay_target = RelayTarget {
            address: destination,
            transport: Some(outbound_transport),
            server_name: tls_server_name,
            verify_server,
        };
        send_relayed_to_target(
            data,
            &relay_target,
            inbound.transport,
            inbound.connection_id,
            send_socket.map(|pin| pin.addr),
            state,
        )
    };
    let connection_id = outcome.connection_id;

    // CDR: as in `relay_request`. On a parallel fork every branch stamps, so
    // the record carries the last branch dialed until the answered branch
    // overwrites it (see the 2xx path in `response.rs`); on a sequential fork
    // the last stamp is the branch the call ended on.
    if !outcome.delivery_failed {
        cdr_stamp_destination_for_invite(&state.cdr_sessions, message, destination.ip());
    }

    // RFC 3261 §16.9 — a transport error on this branch is a 503 on this
    // branch.  Feeding it to the aggregator is what lets a parallel fork carry
    // on with its other branches and a sequential fork move to the next one,
    // instead of the whole fork stalling on a branch that never left the box.
    if outcome.delivery_failed {
        if let Some(ref client_key) = client_key_opt {
            fail_branch_locally(
                client_key,
                503,
                "Service Unavailable",
                "transport error on forwarding (RFC 3261 §16.9)",
                state,
            );
            return;
        }
    }

    debug!(
        branch = %branch,
        target = %target,
        branch_index = branch_index,
        destination = %destination,
        transport = %outbound_transport,
        flow = flow.is_some(),
        "fork: sent branch"
    );

    hold_client_connection(
        client_key_opt.as_ref(),
        outbound_transport,
        connection_id,
        state,
    );

    // For TCP/TLS the actual connection_id may differ from the placeholder
    // — patch the session's ClientBranch so retransmits/CANCEL hit the right
    // connection.
    //
    // Patch via the local `session_arc` rather than re-looking up through
    // `state.session_store.update_branch_connection_id(...)`: under TCP
    // loopback at high CPS, the UAS 200 OK can arrive and be forwarded
    // (which calls `session_store.remove_client_key`) before
    // `send_to_target` returns here.  A store-side lookup would then miss
    // and the branch would stay pinned to `placeholder_connection_id`
    // (the inbound UAC's connection_id).  Subsequent in-dialog ACK relay
    // via `handle_ack_via_session` would route on that placeholder and
    // bounce the ACK back to the UAC — sipp logs it as "ACK CSeq value
    // does NOT match value of related INVITE CSeq -- aborting call" and
    // drops the subsequent BYE 200 OK.  The local `session_arc` survives
    // `remove_client_key`, so this write always lands.
    if connection_id != placeholder_connection_id {
        if let Some(client_key) = client_key_opt.as_ref() {
            state
                .transaction_manager
                .set_client_connection(client_key, connection_id);
            if let Ok(mut session) = session_arc.write() {
                if let Some(branch) = session.client_branches.get_mut(client_key) {
                    branch.connection_id = connection_id;
                }
            }
        }
    }
}

/// Keep the connection a relayed request left on open for as long as its
/// client transaction lives.
///
/// The outbound pool closes a TCP connection that has been silent for its idle
/// timeout, and a callee that rings for longer than that is silent for exactly
/// that long. The final response is owed on the connection the request went
/// out on (RFC 3261 §18.2.2), so that connection has to outlast the ringing.
/// The hold is stored in the transaction and released with it.
///
/// TCP only: it is the one transport whose pooled connections idle out. A
/// pooled TLS connection has no idle timer, and a WebSocket connection is the
/// client's to keep.
/// Remove the `strip=` header fields from a request about to be forwarded.
/// Names are matched case-insensitively (RFC 3261 §7.3.1); the script API has
/// already refused the ones siphon routes on.
/// The timers a new client transaction starts with, plus its no-response
/// timer when the script bounded the branch (`no_response_ms=`).
///
/// Armed here, before the request is sent, like every other timer of the
/// transaction: a fast next hop's first response has to find it to stop it.
fn with_no_response_timer(
    mut actions: Vec<Action>,
    client_key: &TransactionKey,
    no_response: Option<std::time::Duration>,
    state: &DispatcherState,
) -> Vec<Action> {
    actions.extend(
        no_response.and_then(|after| state.transaction_manager.arm_no_response(client_key, after)),
    );
    actions
}

fn strip_headers(relayed: &mut SipMessage, strip: &[String]) {
    for name in strip {
        relayed.headers.remove(name);
    }
}

fn hold_client_connection(
    client_key: Option<&TransactionKey>,
    transport: Transport,
    connection_id: ConnectionId,
    state: &DispatcherState,
) {
    if transport != Transport::Tcp {
        return;
    }
    if let Some(client_key) = client_key {
        state
            .transaction_manager
            .hold_client_connection(client_key, state.connection_pool.hold(connection_id));
    }
}

/// Record on client transaction `client_key` where its request is about to
/// go: the hop its CANCEL and the ACK of its failure follow it to
/// (RFC 3261 §9.1, §17.1.1.3), from the socket a retransmission would leave
/// from. Before the send, like the session's own record of the branch.
fn record_client_hop(
    client_key: &TransactionKey,
    destination: SocketAddr,
    transport: Transport,
    connection_id: ConnectionId,
    source_local_addr: Option<SocketAddr>,
    state: &DispatcherState,
) {
    state.transaction_manager.set_client_hop(
        client_key,
        crate::transaction::state::BranchHop {
            destination,
            transport,
            connection_id,
            source_local_addr,
        },
    );
}

/// Record-Route entries on `message`, flattened.
/// The Request-URI a relayed request went out with: for a flow-pinned branch,
/// the remote target it reached over that flow ([`ClientBranch::flow_request_uri`]).
fn relayed_request_uri(relayed: &SipMessage) -> Option<crate::sip::uri::SipUri> {
    match &relayed.start_line {
        StartLine::Request(request_line) => Some(request_line.request_uri.clone()),
        StartLine::Response(_) => None,
    }
}

fn record_route_count(message: &SipMessage) -> usize {
    message
        .headers
        .get_all("Record-Route")
        .map(|values| flatten_record_route_headers(values).len())
        .unwrap_or(0)
}
