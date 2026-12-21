//! Resolving a request URI to somewhere to send it, and sending it.
//!
//! Candidate resolution (RFC 3263), the MTU-driven UDP-to-TCP upgrade, and
//! `send_to_target`, which every relay and fork branch goes through.

use super::*;

/// The over-MTU UDP-to-TCP decision toward a UE with a security association.
mod over_mtu;
pub(super) use over_mtu::{flow_over_mtu_upgrade, fork_branch_over_mtu, over_mtu_upgrade};
/// Next hops whose TCP path just failed, not probed again for a while.
mod probe_cache;
pub(super) use probe_cache::probe_cache;
/// The same decision for a request siphon originates as a UAC, awaited.
mod originated;
#[cfg(test)]
pub(crate) use originated::forget_tcp_probe;
pub(crate) use originated::{OriginatedOverMtu, OriginatedTcp};

/// Resolve a SIP URI string to a socket address using DNS (RFC 3263).
///
/// Supports numeric IPs, bare `ip:port` strings, and full SIP URIs with
/// DNS A/AAAA/SRV resolution.  Called from synchronous context using
/// `block_in_place` because the callers (relay, fork, B2BUA) are sync
/// functions running on the tokio multi-threaded runtime.
/// Resolved relay target: address + optional transport override.
pub(super) struct RelayTarget {
    pub(super) address: SocketAddr,
    /// Transport from URI params or SRV; `None` means use the inbound transport.
    pub(super) transport: Option<Transport>,
    /// Hostname from the resolved SIP URI, used as TLS SNI / certificate
    /// hostname when a new outbound TLS connection must be opened. `None` for
    /// bare-IP targets (RFC 6066 sends no SNI for an IP literal) and for
    /// in-dialog / failover paths that route by address.
    pub(super) server_name: Option<String>,
    /// The destination's own server verification setting for a new outbound
    /// TLS connection (a gateway's or a control `dial` target's
    /// `verify_server`); `None` follows `tls.verify_server`.
    pub(super) verify_server: Option<bool>,
}

/// Resolve a SIP target URI to its full ordered candidate set (RFC 3263).
///
/// A bare `IP:port` short-circuits to a single candidate. A SIP URI is resolved
/// via DNS (SRV → A/AAAA); the order is the resolver's RFC 3263 §4.2 /
/// RFC 2782 selection (A/AAAA Fisher-Yates shuffled per call, SRV
/// weighted-random), so a caller that wants a single target takes
/// `.into_iter().next()` — see [`resolve_target`]. In-dialog connection reuse
/// ([`resolve_in_dialog_flow_uri`]) needs the *whole* set to test whether the
/// dialog's established peer is still among the next hop's members.
pub(super) fn resolve_candidates(uri_string: &str, resolver: &SipResolver) -> Vec<RelayTarget> {
    resolve_candidates_through(uri_string, None, resolver)
}

/// [`resolve_candidates`] for a leg routed through the gateway group `group`,
/// when it is known: what the gateway configuration contributes (an outbound
/// proxy, the prober's cached address, `verify_server`) comes from that group
/// alone, never from another group naming the same host.
pub(super) fn resolve_candidates_through(
    uri_string: &str,
    group: Option<&str>,
    resolver: &SipResolver,
) -> Vec<RelayTarget> {
    // Inject the process-wide gateway manager (the same one `from_gateway`
    // reads) so a next hop that is a configured gateway FQDN can reuse the
    // prober's already-resolved address instead of a per-call DNS lookup.
    resolve_candidates_via_group(
        uri_string,
        group,
        resolver,
        crate::script::api::gateway_manager().map(|manager| &**manager),
    )
}

/// Map a SIP `transport=` token (or SRV proto hint) to the internal
/// [`Transport`]. Case-insensitive; `None` for an unrecognised token.
pub(super) fn transport_from_token(token: &str) -> Option<Transport> {
    match token.to_lowercase().as_str() {
        "tcp" => Some(Transport::Tcp),
        "tls" => Some(Transport::Tls),
        "udp" => Some(Transport::Udp),
        "ws" => Some(Transport::WebSocket),
        "wss" => Some(Transport::WebSocketSecure),
        _ => None,
    }
}

/// [`resolve_candidates_via_group`] for a leg that names no gateway group.
#[cfg(test)]
pub(super) fn resolve_candidates_inner(
    uri_string: &str,
    resolver: &SipResolver,
    gateway: Option<&crate::gateway::DispatcherManager>,
) -> Vec<RelayTarget> {
    resolve_candidates_via_group(uri_string, None, resolver, gateway)
}

/// Core of [`resolve_candidates_through`] with the gateway address cache
/// injected, so it is unit-testable without the process-wide gateway
/// singleton. What the gateway configuration contributes comes from `group`
/// alone when the leg's group is known.
///
/// Before falling back to a blocking DNS resolve, this checks whether the next
/// hop is a configured gateway hostname destination whose address the health
/// prober has already resolved (and `set_address`'d every probe cycle). A hit
/// returns that cached, health-checked address with **zero** DNS on the hot
/// path — the fix for a per-call ~1s stall routing to a trunk named by FQDN
/// on a low-traffic node where the resolver's own cache has
/// gone cold between calls. The hostname is preserved as `server_name` so TLS
/// SNI is unchanged, and the R-URI (built elsewhere from the same URI) is
/// untouched.
pub(super) fn resolve_candidates_via_group(
    uri_string: &str,
    group: Option<&str>,
    resolver: &SipResolver,
    gateway: Option<&crate::gateway::DispatcherManager>,
) -> Vec<RelayTarget> {
    // Try as bare IP:port first (cheapest check)
    if let Ok(addr) = uri_string.parse::<SocketAddr>() {
        return vec![RelayTarget {
            address: addr,
            transport: None,
            server_name: None,
            verify_server: gateway
                .and_then(|gateway| gateway.verify_server_via_group(group, uri_string, addr)),
        }];
    }

    // Try parsing as a full SIP URI
    if let Ok(uri) = parse_uri_standalone(uri_string) {
        // Extract transport hint from URI params (e.g. ;transport=tcp)
        let transport_hint = uri.get_param("transport").map(|s| s.to_string());

        // A gateway destination with an outbound proxy: the next hop is the
        // proxy, whatever the URI's host is (it may have no DNS record, and is
        // never looked up). A script-supplied `;transport=` does not apply:
        // the destination's own transport is appended to its URI by the
        // gateway resolver, and the hop is the proxy's.
        if let Some(gateway) = gateway {
            let host_port = crate::gateway::extract_address_from_uri(uri_string);
            let routes = gateway.proxy_routes_via_group(group, &host_port);
            if !routes.is_empty() {
                // One per edge host, healthy first: the caller's candidate
                // failover walks them.
                return routes
                    .into_iter()
                    .map(|route| RelayTarget {
                        address: route.address,
                        transport: Some(route.transport),
                        server_name: Some(route.server_name),
                        verify_server: route.verify_server,
                    })
                    .collect();
            }
        }

        // Gateway hot-path shortcut: if this next hop is a gateway hostname
        // destination, reuse the address the prober already resolved instead of
        // a blocking resolver.resolve on every call. Keyed on the same
        // normalized `host:port` the gateway stored (extract_address_from_uri).
        if let Some(gateway) = gateway {
            let host_port = crate::gateway::extract_address_from_uri(uri_string);
            if let Some((address, gateway_transport)) =
                gateway.cached_address_via_group(group, &host_port)
            {
                // A script-supplied ;transport= wins; else the destination's
                // configured transport.
                let transport = transport_hint
                    .as_deref()
                    .and_then(transport_from_token)
                    .or(Some(gateway_transport));
                return vec![RelayTarget {
                    address,
                    transport,
                    server_name: Some(uri.host.clone()),
                    verify_server: gateway.verify_server_via_group(group, &host_port, address),
                }];
            }
        }

        let results = crate::script::blocking::block_on_released(resolver.resolve(
            &uri.host,
            uri.port,
            uri.scheme.as_str(),
            transport_hint.as_deref(),
        ));
        let host_port = crate::gateway::extract_address_from_uri(uri_string);

        return results
            .into_iter()
            .map(|r| {
                let transport = r
                    .transport
                    .as_deref()
                    .or(transport_hint.as_deref())
                    .and_then(transport_from_token);
                // All candidates from one URI share the target hostname — carry
                // it for TLS SNI so a hostname-vhost peer routes the handshake.
                RelayTarget {
                    address: r.address,
                    transport,
                    server_name: Some(uri.host.clone()),
                    verify_server: gateway.and_then(|gateway| {
                        gateway.verify_server_via_group(group, &host_port, r.address)
                    }),
                }
            })
            .collect();
    }

    Vec::new()
}

/// Resolve a SIP target URI to a single send destination (RFC 3263).
///
/// Returns the first candidate from [`resolve_candidates`] — the resolver has
/// already applied RFC 3263 §4.2 / RFC 2782 ordering, so "first" is a fresh
/// weighted-random / shuffled pick on every call.
pub(super) fn resolve_target(uri_string: &str, resolver: &SipResolver) -> Option<RelayTarget> {
    resolve_candidates(uri_string, resolver).into_iter().next()
}

/// [`resolve_target`] for a leg routed through `group`, when it is known
/// (see [`resolve_candidates_through`]).
pub(super) fn resolve_target_through(
    uri_string: &str,
    group: Option<&str>,
    resolver: &SipResolver,
) -> Option<RelayTarget> {
    resolve_candidates_through(uri_string, group, resolver)
        .into_iter()
        .next()
}

/// RFC 3261 §18.1.1: a UDP request whose serialised length exceeds `mtu - 200`
/// bytes must be sent over a congestion-controlled transport (TCP).  Shared
/// with the registrant's over-MTU REGISTER, see [`crate::transport::mtu`].
pub(super) use crate::transport::mtu::{over_mtu, upgrade_metrics, OverMtuPath};

/// Time budget for the §18.1.1 TCP-reachability probe (below).  Kept short so a
/// blackholed TCP port on the (rare) over-MTU path adds only bounded latency; a
/// peer with no TCP listener refuses immediately (ECONNREFUSED), well under it.
pub(super) const TCP_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

/// Probe a **reachable** TCP path to the next hop for the §18.1.1 over-MTU
/// switch.  Returns the TCP `SocketAddr` to send to, or `None` when no TCP
/// listener answers — in which case the caller keeps UDP and delivers the
/// request (fragmented) rather than dropping it, honouring RFC 3261 §18.1.1's
/// "retry using UDP" on a TCP connection failure.
///
/// The candidate address is the same `SocketAddr` for a numeric next hop (SIP
/// peers co-locate UDP+TCP; there is no SRV to consult, matching Kamailio's
/// `udp_mtu_try_proto=TCP`), or the `_sip._tcp` SRV / A/AAAA result for a
/// hostname.  A short blocking connect then confirms a TCP listener is actually
/// there before we commit the Via/transaction to TCP: the resolver's A/AAAA
/// fallback means a hostname almost always "resolves" for TCP even with no TCP
/// service, so the connect — not the resolution — is the real reachability test.
#[allow(clippy::disallowed_methods)] // inside blocking_released
pub(super) fn resolve_tcp_path(
    uri_string: &str,
    udp_destination: SocketAddr,
    resolver: &SipResolver,
) -> Option<SocketAddr> {
    let candidate = match tcp_candidate(uri_string)? {
        TcpCandidate::SameAddress => udp_destination,
        TcpCandidate::Lookup(uri) => {
            let results = crate::script::blocking::block_on_released(resolver.resolve(
                &uri.host,
                uri.port,
                uri.scheme.as_str(),
                Some("tcp"),
            ));
            results.into_iter().next()?.address
        }
    };
    // The real reachability test: only switch if a TCP listener answers.
    let reachable = crate::script::blocking::blocking_released(|| {
        std::net::TcpStream::connect_timeout(&candidate, TCP_PROBE_TIMEOUT).is_ok()
    });
    reachable.then_some(candidate)
}

/// Where the TCP path of a next hop named by `uri_string` is looked for.
pub(super) enum TcpCandidate {
    /// A numeric next hop: the UDP destination itself, over TCP.
    SameAddress,
    /// A hostname: its `_sip._tcp` SRV / A/AAAA result.
    Lookup(SipUri),
}

/// The [`TcpCandidate`] of `uri_string`, a bare `ip:port` or a SIP URI; `None`
/// when it is neither.
pub(super) fn tcp_candidate(uri_string: &str) -> Option<TcpCandidate> {
    if uri_string.parse::<SocketAddr>().is_ok() {
        return Some(TcpCandidate::SameAddress);
    }
    let uri = parse_uri_standalone(uri_string).ok()?;
    if crate::sip::uri::strip_ipv6_brackets(&uri.host)
        .parse::<std::net::IpAddr>()
        .is_ok()
    {
        // Numeric host (v4 or bracketed v6) — same address, TCP.
        Some(TcpCandidate::SameAddress)
    } else {
        Some(TcpCandidate::Lookup(uri))
    }
}

/// Whether a B-leg INVITE routes over the binding's captured inbound flow, or
/// is freshly resolved because it has a Path route set to follow.
///
/// A Path route set wins — the same precedence `relay_fork_branch` applies on the
/// proxy path, and the reason is RFC 3327 §5.3: the Path *is* the route set for
/// terminating requests to that binding, an explicit statement by the edge proxy
/// that MT traffic comes back through it carrying its per-registration token.
/// Routing over the flow instead reaches whatever address the REGISTER happened
/// to arrive from and drops that statement on the floor — and since
/// `registrar.lookup()` marks a binding this process accepted as `is_local`, its
/// flow is surfaced, so flow-first would mean a single siphon acting as both
/// registrar and B2BUA never honoured a Path at all.
///
/// A binding with **no** Path still routes over its flow, which is what keeps
/// connection reuse (RFC 5626 §5.3, mandatory for a WebSocket callee per RFC
/// 7118 §5) working for a UE that registered directly.
///
/// All of that is about a flow toward the callee ([`FlowKind::Inbound`]). A
/// flow siphon holds to its own first hop as a UA ([`FlowKind::Outbound`], the
/// registrant's SA to the P-CSCF) is kept whatever the route set: that route
/// set is the UA's own, its first entry is the far end of the flow, and it goes
/// on the wire as Route headers over the flow (RFC 5626 §4.3, TS 24.229
/// §5.1.2A.1.1). Resolving its topmost Route instead would send the request
/// from the process listener, outside the SA.
///
/// [`FlowKind::Inbound`]: crate::script::api::registrar::FlowKind::Inbound
/// [`FlowKind::Outbound`]: crate::script::api::registrar::FlowKind::Outbound
pub(super) fn b_leg_flow<'a>(
    flow: Option<&'a crate::script::api::registrar::PyFlow>,
    b_leg_route: &[String],
) -> Option<&'a crate::script::api::registrar::PyFlow> {
    crate::script::api::flow_kind::flow_under_route_set(flow, b_leg_route.is_empty())
}

/// Which URI a B-leg INVITE's wire destination is resolved from.
///
/// Precedence, highest first:
///
/// 1. an explicit `next_hop=` — the script overrode routing outright;
/// 2. the topmost `Route` of the B-leg route set (RFC 3261 §16.6 step 6), which
///    for a binding registered through an edge proxy is its RFC 3327 Path;
/// 3. the target URI, i.e. plain Request-URI routing.
///
/// Separate from the R-URI, which stays `target_uri` in every case so the called
/// party's IMPU shape survives on the wire.  Every destination decision in
/// [`b2bua_send_b_leg_invite`] resolves from this one value — the initial
/// resolve and the over-MTU TCP re-probe alike, so the two cannot disagree about
/// which host the B-leg is going to.
pub(super) fn b_leg_routing_uri<'a>(
    next_hop: Option<&'a str>,
    route_next_hop: Option<&'a str>,
    target_uri: &'a str,
) -> &'a str {
    next_hop.or(route_next_hop).unwrap_or(target_uri)
}

/// Where an INVITE siphon sends toward a callee goes on the wire: over the
/// callee's captured flow, or to a destination resolved from its route set, an
/// explicit next hop or its URI. What [`resolve_leg_destination`] decides.
#[derive(Debug)]
pub(super) struct LegDestination<'a> {
    /// The captured flow the INVITE goes over, once a Path route set has had
    /// its say ([`b_leg_flow`]). `None` for a resolved destination.
    pub(super) flow: Option<&'a crate::script::api::registrar::PyFlow>,
    /// The URI the destination was resolved from ([`b_leg_routing_uri`]). Every
    /// later decision about the host this leg is going to (gateway
    /// credentials, the over-MTU TCP re-probe) has to use this one.
    pub(super) routing_uri: String,
    /// Where the INVITE goes: the flow's source address, or the resolved one.
    pub(super) destination: SocketAddr,
    /// The transport it goes over.
    pub(super) transport: Transport,
    /// The host a new TLS connection presents and verifies: the routed URI's
    /// host. `None` over a flow, which opens no connection.
    pub(super) server_name: Option<String>,
    /// The routed destination's own server verification setting (a gateway's
    /// `verify_server`), `None` over a flow or when it sets none.
    pub(super) verify_server: Option<bool>,
}

/// Why [`resolve_leg_destination`] found nowhere to send an INVITE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum LegDestinationError {
    /// The captured flow names a transport siphon cannot send a leg over.
    UnknownFlowTransport(String),
    /// The routing URI resolves to no address.
    Unresolvable {
        /// The URI that did not resolve.
        routing_uri: String,
    },
}

impl std::fmt::Display for LegDestinationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LegDestinationError::UnknownFlowTransport(transport) => {
                write!(formatter, "the captured flow's transport '{transport}' is not one a call leg can be sent over")
            }
            LegDestinationError::Unresolvable { routing_uri } => {
                write!(
                    formatter,
                    "cannot resolve a destination for '{routing_uri}'"
                )
            }
        }
    }
}

/// Decide where an INVITE toward `target_uri` goes, for every call leg siphon
/// dials: a B-leg ([`b2bua_send_b_leg_invite`]) and a call it places itself
/// ([`prepare_originate`]). One function so the two cannot disagree about how a
/// registered phone is reached.
///
/// In order:
///
/// 1. A Path route set outranks a callee's captured flow ([`b_leg_flow`], RFC
///    3327 §5.3): the edge proxy said terminating traffic comes back through
///    it. siphon's own flow to its first hop is never outranked: the route set
///    rides it.
/// 2. With a route set and no explicit `next_hop`, the INVITE goes to the
///    topmost Route (RFC 3261 §16.6 step 6), not to the Request-URI. The Route
///    headers themselves are the caller's to put on the message.
/// 3. A flow left standing is where the INVITE goes, over the connection the
///    phone registered on (RFC 5626 §5.3, and the only way to reach a WebSocket
///    phone, RFC 7118 §5).
/// 4. A routing URI in an app-client listener's domain goes to that listener's
///    front door ([`crate::app_client::front_door`]): an app user is reached
///    through its listener, never through DNS or the registrar.
/// 5. Otherwise the routing URI ([`b_leg_routing_uri`]) is resolved (RFC 3263).
///
/// The Request-URI is not decided here: it stays `target_uri` in every case, so
/// the called party's shape survives on the wire.
#[cfg(test)]
pub(super) fn resolve_leg_destination<'a>(
    target_uri: &str,
    next_hop: Option<&str>,
    flow: Option<&'a crate::script::api::registrar::PyFlow>,
    route: &[String],
    resolver: &SipResolver,
) -> Result<LegDestination<'a>, LegDestinationError> {
    resolve_leg_destination_through(target_uri, next_hop, flow, route, None, resolver)
}

/// [`resolve_leg_destination`] for a leg routed through the gateway group
/// `group`, when its placer knows it: the routing URI resolves with that
/// group's settings alone ([`resolve_candidates_through`]).
pub(super) fn resolve_leg_destination_through<'a>(
    target_uri: &str,
    next_hop: Option<&str>,
    flow: Option<&'a crate::script::api::registrar::PyFlow>,
    route: &[String],
    group: Option<&str>,
    resolver: &SipResolver,
) -> Result<LegDestination<'a>, LegDestinationError> {
    let flow = b_leg_flow(flow, route);
    let route_next_hop = if next_hop.is_none() && !route.is_empty() {
        let mut route_headers = crate::sip::headers::SipHeaders::new();
        route_headers.set("Route", route.join(", "));
        core::next_hop_from_route(&route_headers)
    } else {
        None
    };
    let routing_uri =
        b_leg_routing_uri(next_hop, route_next_hop.as_deref(), target_uri).to_string();

    let flow = flow.or_else(|| crate::app_client::front_door::flow_for_uri(&routing_uri));
    if let Some(flow) = flow {
        let transport = match flow.transport.as_str() {
            "udp" => Transport::Udp,
            "tcp" => Transport::Tcp,
            "tls" => Transport::Tls,
            "ws" => Transport::WebSocket,
            "wss" => Transport::WebSocketSecure,
            "app" => Transport::App,
            other => return Err(LegDestinationError::UnknownFlowTransport(other.to_string())),
        };
        return Ok(LegDestination {
            flow: Some(flow),
            routing_uri,
            destination: flow.source_addr,
            transport,
            server_name: None,
            verify_server: None,
        });
    }
    match resolve_target_through(&routing_uri, group, resolver) {
        Some(resolved) => Ok(LegDestination {
            flow: None,
            destination: resolved.address,
            transport: resolved.transport.unwrap_or(Transport::Udp),
            routing_uri,
            server_name: resolved.server_name,
            verify_server: resolved.verify_server,
        }),
        None => Err(LegDestinationError::Unresolvable { routing_uri }),
    }
}

/// The two halves of a captured flow a send needs: the listener socket the
/// phone registered on, and the connection it registered over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct CapturedFlow {
    /// The listener the frame leaves from.
    pub(super) local_addr: SocketAddr,
    /// The connection it goes over.
    pub(super) connection_id: ConnectionId,
}

impl From<&crate::script::api::registrar::PyFlow> for CapturedFlow {
    fn from(flow: &crate::script::api::registrar::PyFlow) -> Self {
        CapturedFlow {
            local_addr: flow.local_addr,
            connection_id: ConnectionId(flow.connection_id),
        }
    }
}

/// Write `data` straight to a captured flow's socket: the connection the phone
/// registered on, bypassing DNS and the connection pool (the proxy's
/// `relay(flow=…)` twin, RFC 5626 §5.3).
///
/// This path skips [`send_to_target`], so it does that function's HEP capture
/// itself, or a flow-pinned INVITE would be the one request that never reaches
/// Homer. Returns the transport's refusal when it would not take the frame.
pub(super) fn send_over_flow(
    call_id: &str,
    data: Bytes,
    flow: CapturedFlow,
    transport: Transport,
    destination: SocketAddr,
    state: &DispatcherState,
) -> Result<(), String> {
    // Over IPsec UDP, onto the sending side's flow (TS 33.203 7.1).
    let (destination, local) =
        protected_udp_egress(&data, transport, destination, Some(flow.local_addr), state);
    let local = local.unwrap_or(flow.local_addr);
    if let Some(ref hep) = state.hep_sender {
        hep.capture_outbound(
            state.hep_local_addr(local, transport),
            destination,
            transport,
            &data,
        );
    }
    debug!(
        call_id = %call_id,
        destination = %destination,
        source = %local,
        transport = %transport,
        size = data.len(),
        "sending an INVITE over the callee's captured flow"
    );
    state
        .outbound
        .send(OutboundMessage {
            relayed: false,
            followups: None,
            connection_id: flow.connection_id,
            transport,
            destination,
            data,
            source_local_addr: Some(local),
            server_name: None,
            verify_server: None,
        })
        .map_err(|error| error.to_string())
}

/// Apply the RFC 3261 §18.1.1 over-MTU UDP→TCP decision for one outbound
/// request.  Given the current transport, the serialised (pre-Via) request
/// length and its next hop, returns `Some((Tcp, tcp_addr))` when the request is
/// too big for UDP and a TCP path resolves, else `None` (keep UDP — logging the
/// forced over-MTU send when a switch was wanted but no TCP path exists).
///
/// `target_uri_string` decides *which host* is probed, and the probe's result
/// replaces `destination` — so it must be the URI `destination` itself was
/// resolved from, not some other URI attached to the same request.
pub(super) fn mtu_tcp_upgrade(
    mtu: Option<u16>,
    outbound_transport: Transport,
    serialized_len: usize,
    target_uri_string: &str,
    destination: SocketAddr,
    resolver: &SipResolver,
) -> Option<(Transport, SocketAddr)> {
    let probe = TcpProbe::claim(mtu, outbound_transport, serialized_len, destination)?;
    let path = resolve_tcp_path(target_uri_string, destination, resolver);
    probe.conclude(path)
}

/// One over-MTU request's right to probe its next hop for a TCP path: the
/// parts of [`mtu_tcp_upgrade`] on either side of the probe itself, shared with
/// the awaited probe of a request siphon originates
/// ([`OriginatedOverMtu::upgrade`]), so both decide, cache and log alike.
pub(super) struct TcpProbe {
    probe: probe_cache::Probe<'static>,
    mtu: u16,
    serialized_len: usize,
    destination: SocketAddr,
}

impl TcpProbe {
    /// `Some` when the request is a UDP one over the threshold (RFC 3261
    /// §18.1.1) and its next hop may be probed now: one probe per next hop at
    /// a time, and none for a window after one failed, since a peer that
    /// stopped accepting would otherwise cost every over-MTU request its own
    /// connect timeout (see `probe_cache`).
    pub(super) fn claim(
        mtu: Option<u16>,
        outbound_transport: Transport,
        serialized_len: usize,
        destination: SocketAddr,
    ) -> Option<Self> {
        let mtu = mtu?;
        if outbound_transport != Transport::Udp || !over_mtu(serialized_len, mtu) {
            return None;
        }
        match probe_cache().claim(destination, std::time::Instant::now()) {
            Ok(probe) => Some(Self {
                probe,
                mtu,
                serialized_len,
                destination,
            }),
            Err(skip) => {
                debug!(
                    serialized_len, mtu, %destination, ?skip,
                    "transport: forced UDP over-MTU send (TCP path not probed: it failed recently, \
                     or is being probed)"
                );
                None
            }
        }
    }

    /// Record what the probe found: the switch to TCP at `path`, or the forced
    /// UDP send, warned about once per window.
    pub(super) fn conclude(self, path: Option<SocketAddr>) -> Option<(Transport, SocketAddr)> {
        let Self {
            probe,
            mtu,
            serialized_len,
            destination,
        } = self;
        probe.finish(path.is_some(), std::time::Instant::now());
        match path {
            Some(tcp_addr) => {
                debug!(
                    serialized_len, mtu, %destination,
                    "RFC 3261 §18.1.1: over-MTU UDP request → TCP"
                );
                Some((Transport::Tcp, tcp_addr))
            }
            None => {
                warn!(
                    serialized_len, mtu, %destination,
                    skip_secs = probe_cache::UNREACHABLE_WINDOW.as_secs(),
                    "transport: forced UDP over-MTU send (no reachable TCP path); this next hop is \
                     not probed again for skip_secs seconds"
                );
                None
            }
        }
    }
}

/// For a B→A in-dialog forward over **TLS**, decide whether to dial the remote
/// target Contact instead of the target leg's cached socket.
///
/// A peer that opens a fresh TLS connection per transaction closes its old
/// connection; the leg's cached
/// `remote_addr` is then the peer's dead *source* port and its cached
/// `connection_id` is gone from the connection map, so both the reuse path and
/// the cached-socket fallback would time out. In that case dial the remote
/// target Contact's resolved host:port (RFC 3261 §12.2.1.1 — e.g. the SBC's
/// `…pstnhub…:443`), carrying the SNI needed for the new TLS handshake.
///
/// Returns `None` (keep the default reuse / cached-socket path) unless: the
/// forward is B→A, over TLS, there is no dialog route set to follow, and the
/// leg's TLS connection is no longer registered as alive. Scoped to TLS on
/// purpose: inbound TCP connections are in `stream_connections` too, but a
/// NAT'd TCP peer must keep its cached source socket (its Contact is often
/// unreachable), so a dead TCP flow is not a reason to dial the Contact.
pub(super) fn contact_fallback_target(
    from_a_leg: bool,
    send_dest: SocketAddr,
    send_transport: Transport,
    target_connection_id: ConnectionId,
    route_set_empty: bool,
    remote_contact: Option<&str>,
    state: &DispatcherState,
) -> Option<RelayTarget> {
    if from_a_leg
        || send_transport != Transport::Tls
        || !route_set_empty
        || state
            .stream_connections
            .is_alive(send_dest, send_transport, target_connection_id)
    {
        return None;
    }
    resolve_target(remote_contact?, &state.dns_resolver)
}

/// Send a relayed request to a resolved target, using the connection pool for
/// TCP/TLS when no existing inbound connection is available.
///
/// Returns the `ConnectionId` used (new pool connection or the existing one).
/// What a downstream send did.
///
/// The connection id alone cannot carry this: on failure the stream transports
/// return `ConnectionId::default()` as a sentinel, but UDP returns the caller's
/// `fallback_connection_id` — which several call sites legitimately pass as
/// `ConnectionId::default()`. A caller cannot tell the two apart, which is why
/// a transport failure used to reach nobody.
#[derive(Debug, Clone, Copy)]
pub(super) struct SendOutcome {
    /// Connection the message went out on, or `ConnectionId::default()` when it
    /// did not go out at all.
    pub(super) connection_id: ConnectionId,
    /// The transport refused the message outright — a pool connect failed, a
    /// WebSocket peer has no live connection, the outbound channel is gone.
    ///
    /// RFC 3261 §16.9 makes this equivalent to having received a 503 on that
    /// branch, so a caller that owns a client transaction must answer upstream
    /// rather than fall silent.
    ///
    /// `false` is **not** a delivery guarantee: a UDP datagram that is enqueued
    /// and then lost reports success here, and only the client transaction's
    /// timeout (§16.7 step 2) covers that.
    pub(super) delivery_failed: bool,
}

impl SendOutcome {
    pub(super) fn sent(connection_id: ConnectionId) -> Self {
        Self {
            connection_id,
            delivery_failed: false,
        }
    }

    pub(super) fn failed() -> Self {
        Self {
            connection_id: ConnectionId::default(),
            delivery_failed: true,
        }
    }
}

/// Log a request the pool could not send. One whose destination is backing
/// off after a failed connect was already counted and logged by the pool, once
/// per window, so it stays out of the error log here.
fn log_pool_send_failure(destination: SocketAddr, what: &str, error: &std::io::Error) {
    if crate::transport::pool::is_destination_down(error) {
        debug!(destination = %destination, "{what}: {error}");
    } else {
        error!(destination = %destination, "{what}: {error}");
    }
}

/// Whether a TLS send pinned to `listener` goes out on the live connection the
/// generic reuse below picks for `destination`: only when that connection
/// belongs to `listener` (accepted on it, or opened from it) and the reuse
/// path is taken at all (a TLS listener reads its channel, and the server need
/// not be verified). A verified send keeps the pin, and the pool finds the
/// listener's verified connection itself.
fn listener_connection_reused(
    state: &DispatcherState,
    destination: SocketAddr,
    listener: SocketAddr,
    target: &RelayTarget,
) -> bool {
    !state.connection_pool.verifies(target.verify_server)
        && state.listen_addrs.contains_key(&Transport::Tls)
        && state
            .stream_connections
            .reuse_listener(destination, Transport::Tls)
            == Some(listener)
}

pub(super) fn send_to_target(
    data: Bytes,
    target: &RelayTarget,
    fallback_transport: Transport,
    fallback_connection_id: ConnectionId,
    send_source: Option<SocketAddr>,
    state: &DispatcherState,
) -> SendOutcome {
    send_to_target_marked(
        data,
        target,
        fallback_transport,
        fallback_connection_id,
        send_source,
        false,
        state,
    )
}

/// [`send_to_target`] for a request a proxy passes on as it received it.
/// Lawful intercept has recorded it on arrival and skips this copy.
pub(super) fn send_relayed_to_target(
    data: Bytes,
    target: &RelayTarget,
    fallback_transport: Transport,
    fallback_connection_id: ConnectionId,
    send_source: Option<SocketAddr>,
    state: &DispatcherState,
) -> SendOutcome {
    send_to_target_marked(
        data,
        target,
        fallback_transport,
        fallback_connection_id,
        send_source,
        true,
        state,
    )
}

fn send_to_target_marked(
    data: Bytes,
    target: &RelayTarget,
    fallback_transport: Transport,
    fallback_connection_id: ConnectionId,
    send_source: Option<SocketAddr>,
    relayed: bool,
    state: &DispatcherState,
) -> SendOutcome {
    let transport = match (target.transport, fallback_transport) {
        (Some(transport), _) => transport,
        // A request that came in from an app session and goes on to a target
        // that names no transport goes to a SIP peer, which speaks UDP unless
        // told otherwise (RFC 3263 §4.1); the app transport has no address to
        // send to.
        (None, Transport::App) => Transport::Udp,
        (None, inbound) => inbound,
    };
    let destination = target.address;
    // A script `send_socket=` egress pin translated to a bind address:
    // - UDP pins the exact `(ip, port)` listener socket (`source_local_addr`).
    // - TCP/TLS bind the source *IP* with an ephemeral port (`port 0`) — the
    //   listen port would collide on the 4-tuple in `TIME_WAIT`.
    let send_bind_stream = send_source.map(|addr| SocketAddr::new(addr.ip(), 0));

    // HEP capture — outbound (sent to network)
    if let Some(ref hep) = state.hep_sender {
        let local = super::timers::udp_egress_source(transport, destination, send_source)
            .unwrap_or_else(|| {
                state
                    .listen_addrs
                    .get(&transport)
                    .copied()
                    .unwrap_or(state.local_addr)
            });
        hep.capture_outbound(
            state.hep_local_addr(local, transport),
            destination,
            transport,
            &data,
        );
    }

    // The pool branches below open their own connection and never reach
    // `OutboundRouter::deliver`, where lawful intercept taps what leaves, so
    // they tap it themselves, once the send has succeeded.
    let tapped = super::x2_outbound::li_tap_wanted().then(|| data.clone());

    match transport {
        Transport::Tcp => {
            // Use connection pool for outbound TCP.  For ESP-over-TCP
            // IPsec destinations (TS 33.203 §7.1, iOS clients),
            // bind the local socket to the SA-pair source endpoint
            // (`pcscf_addr:pcscf_port_c`) so the kernel egress XFRM
            // selector for SA #3 matches.  An ephemerally-bound socket
            // never matches and the packet is silently dropped.
            let pool = Arc::clone(&state.connection_pool);
            let data_clone = data;
            // IPsec's fixed-port source wins over a script send_socket pin (the
            // kernel XFRM selector requires it); otherwise use the pin's
            // interface IP with an ephemeral source port.
            let source = protected_request(destination, transport, state)
                .map(|protected| protected.source)
                .or(send_bind_stream);
            let connect_result = crate::script::blocking::block_on_released(async {
                match source {
                    Some(source) => pool.send_tcp_from(source, destination, data_clone).await,
                    None => pool.send_tcp(destination, data_clone).await,
                }
            });
            match connect_result {
                Ok(connection_id) => {
                    if let Some(frame) = tapped.as_ref() {
                        super::x2_outbound::li_tap_outbound(frame, destination, source, relayed);
                    }
                    debug!(
                        destination = %destination,
                        connection_id = ?connection_id,
                        "relayed via TCP pool"
                    );
                    SendOutcome::sent(connection_id)
                }
                Err(error) => {
                    // Pool send failed (connect refused, broken pipe, etc.).
                    // DO NOT fall back to the inbound connection_id — for TCP
                    // that's the UAC's connection, and routing the outbound
                    // request to it would echo the message back to the sender.
                    // Return the sentinel ConnectionId::default() so the
                    // caller stores 0 on the ClientBranch; future in-dialog
                    // sends (ACK, BYE) on that branch will miss the
                    // connection_map lookup and be dropped — which is the
                    // correct outcome when we never reached the upstream.
                    log_pool_send_failure(destination, "TCP pool send failed", &error);
                    SendOutcome::failed()
                }
            }
        }
        Transport::Tls => {
            // Script send_socket= egress pin over TLS: open (or reuse) a
            // source-bound pool connection.  The pool keys on the bind address,
            // so this stays distinct from a default-source connection to the
            // same peer.  We bypass the generic `reuse` below because that
            // ignores the source — reusing a connection off the wrong interface
            // would violate the operator's egress pin — unless the connection
            // it would pick belongs to the pinned listener (see
            // `listener_connection_reused`).
            if let Some(listener) = send_source.filter(|listener| {
                !listener_connection_reused(state, destination, *listener, target)
            }) {
                let pool = Arc::clone(&state.connection_pool);
                let server_name = target.server_name.clone();
                let data_clone = data;
                return match crate::script::blocking::block_on_released(pool.send_tls_from(
                    listener,
                    destination,
                    server_name.as_deref(),
                    target.verify_server,
                    data_clone,
                )) {
                    Ok(connection_id) => {
                        if let Some(frame) = tapped.as_ref() {
                            super::x2_outbound::li_tap_outbound(
                                frame,
                                destination,
                                Some(listener),
                                relayed,
                            );
                        }
                        debug!(
                            destination = %destination,
                            connection_id = ?connection_id,
                            listener = %listener,
                            "relayed via source-bound TLS pool (send_socket)"
                        );
                        SendOutcome::sent(connection_id)
                    }
                    Err(error) => {
                        log_pool_send_failure(
                            destination,
                            "source-bound TLS pool send failed",
                            &error,
                        );
                        SendOutcome::failed()
                    }
                };
            }

            // TLS connection reuse: find an existing inbound (or pool-created
            // outbound) TLS connection to the destination (like OpenSIPS
            // connection reuse).  `reuse` tries an exact SocketAddr match, then
            // an IP-only fallback (handles NAT where the Contact-URI port
            // differs from the source port), filtered to TLS.
            //
            // Not when the server must be verified: the connection found here
            // may be one the peer opened to us, or one the pool opened without
            // verifying, and reusing it would skip the check this destination
            // asked for. The pool keys verified connections by the name they
            // verified, so it finds a reusable one itself.
            //
            // Only with a TLS listener: its outbound distributor is what reads
            // the channel a reused connection is written through, and falls
            // back to the pool for a connection the pool owns. A node with no
            // TLS listener has no reader, so a message put there never reached
            // the wire (the ACK and BYE after an INVITE the pool carried); the
            // pool below reuses its own connection to the destination instead.
            let verify = state.connection_pool.verifies(target.verify_server);
            let tls_listener = state.listen_addrs.contains_key(&Transport::Tls);
            let connection_id = if verify || !tls_listener {
                None
            } else {
                state.stream_connections.reuse(destination, Transport::Tls)
            };

            if let Some(connection_id) = connection_id {
                let outbound_message = OutboundMessage {
                    relayed,
                    followups: None,
                    connection_id,
                    transport: Transport::Tls,
                    destination,
                    data,
                    source_local_addr: None,
                    // Connection *reuse* — no TLS handshake, so no SNI needed.
                    server_name: None,
                    verify_server: None,
                };
                if let Err(error) = state.outbound.send(outbound_message) {
                    error!(destination = %destination, "TLS connection reuse send failed: {error}");
                } else {
                    debug!(
                        destination = %destination,
                        connection_id = ?connection_id,
                        "relayed via TLS connection reuse"
                    );
                }
                SendOutcome::sent(connection_id)
            } else {
                // No inbound connection to reuse (or no listener to write it
                // through): the pool reuses its own connection or opens one.
                let pool = Arc::clone(&state.connection_pool);
                let data_clone = data;
                let server_name = target.server_name.clone();
                match crate::script::blocking::block_on_released(pool.send_tls_with_policy(
                    destination,
                    server_name.as_deref(),
                    Some(verify),
                    data_clone,
                )) {
                    Ok(connection_id) => {
                        if let Some(frame) = tapped.as_ref() {
                            super::x2_outbound::li_tap_outbound(frame, destination, None, relayed);
                        }
                        debug!(
                            destination = %destination,
                            connection_id = ?connection_id,
                            "relayed via TLS pool"
                        );
                        SendOutcome::sent(connection_id)
                    }
                    Err(error) => {
                        // Same rationale as the TCP arm above — never echo to
                        // the inbound connection on outbound failure.
                        log_pool_send_failure(destination, "TLS pool send failed", &error);
                        SendOutcome::failed()
                    }
                }
            }
        }
        Transport::WebSocket | Transport::WebSocketSecure => {
            // WebSocket connection reuse is *mandatory*: the connection is
            // client-initiated and can never be re-opened by the server
            // (RFC 7118 §5 / RFC 5626 §5.3).  Look up the live connection for
            // this UE (exact, then IP-only fallback, filtered to this WS/WSS
            // transport).
            //
            // This URI-relay path only fires when the target resolved to the
            // UE's real address — the primary WS MT path is the captured-flow
            // path (`relay(flow=...)` / forked flow), which bypasses
            // `send_to_target` entirely.  On a miss we DROP (return the
            // sentinel `ConnectionId::default()`) instead of falling back to
            // `fallback_connection_id` (the inbound caller's connection): the
            // UE is simply unreachable, and echoing the request back to the
            // sender — the pre-fix behaviour of the `_` arm — is exactly the
            // bug being closed.
            match state.stream_connections.reuse(destination, transport) {
                Some(connection_id) => {
                    let outbound_message = OutboundMessage {
                        relayed,
                        followups: None,
                        connection_id,
                        transport,
                        destination,
                        data,
                        source_local_addr: None,
                        server_name: None,
                        verify_server: None,
                    };
                    if let Err(error) = state.outbound.send(outbound_message) {
                        error!(destination = %destination, %transport, "WS/WSS connection reuse send failed: {error}");
                    } else {
                        debug!(
                            destination = %destination,
                            connection_id = ?connection_id,
                            %transport,
                            "relayed via WS/WSS connection reuse"
                        );
                    }
                    SendOutcome::sent(connection_id)
                }
                None => {
                    warn!(
                        destination = %destination,
                        %transport,
                        "no live WS/WSS connection to reuse — dropping (client-initiated transport cannot be dialed; use relay(flow=...) for MT routing)"
                    );
                    SendOutcome::failed()
                }
            }
        }
        Transport::App => {
            // A listener's front door keeps its address for the life of the
            // listener, so a send that kept only a leg's address (the ACK for a
            // 2xx, a CANCEL) still reaches it over its connection.
            if let Some(door) = crate::app_client::front_door::flow_for_address(destination) {
                let connection_id = ConnectionId(door.connection_id);
                let outbound_message = OutboundMessage {
                    relayed,
                    followups: None,
                    connection_id,
                    transport,
                    destination,
                    data,
                    source_local_addr: Some(door.local_addr),
                    server_name: None,
                    verify_server: None,
                };
                return match state.outbound.send(outbound_message) {
                    Ok(()) => SendOutcome::sent(connection_id),
                    Err(error) => {
                        error!(%destination, "app front door send failed: {error}");
                        SendOutcome::failed()
                    }
                };
            }
            // An app session is reached only over its own flow (its session's
            // connection), never by address: it has no address a send could
            // resolve to. Falling through to the arm below would hand it to the
            // UDP socket and put an in-process message on the wire.
            error!(
                destination = %destination,
                "refusing an address-routed send over the app transport: an app \
                 session is reached only through its flow"
            );
            SendOutcome::failed()
        }
        _ => {
            // UDP and other transports: use the existing outbound channel.
            //
            // IPsec auto-source (3GPP TS 33.203 §6.3): when the
            // destination matches an installed SA pair, ask the IPsec
            // module which P-CSCF port to egress from.  Without this,
            // an MT INVITE to an IPsec-protected UE leaves on the
            // default listener (typically port 5060), the kernel
            // selector for SA #3 (src=`port_pc`, dst=`port_us`)
            // doesn't match, and the packet is silently dropped.
            // Returns `None` for non-IPsec deployments and ordinary
            // (non-UE) destinations — i.e. zero impact on the hot
            // path when no IpsecManager is wired.
            // IPsec auto-source wins over a script send_socket pin (kernel XFRM
            // selector); otherwise the pin selects the exact `(ip, port)` UDP
            // listener socket to egress from (routed via `udp_by_local`).
            let source_local_addr = protected_request(destination, transport, state)
                .map(|protected| protected.source)
                .or(send_source);
            // A target that is a UE's protected client port (a Contact
            // rewritten to the source) gets the P-CSCF's flow instead.
            let (destination, source_local_addr) =
                protected_udp_egress(&data, transport, destination, source_local_addr, state);
            let outbound_message = OutboundMessage {
                relayed,
                followups: None,
                connection_id: fallback_connection_id,
                transport,
                destination,
                data,
                source_local_addr,
                server_name: None,
                verify_server: None,
            };
            if let Err(error) = state.outbound.send(outbound_message) {
                // The outbound router is gone (shutdown, or the task died).
                // Nothing will ever carry this message, so report it as a
                // transport failure rather than a delivered send.
                error!("failed to enqueue relayed request: {error}");
                return SendOutcome::failed();
            }
            SendOutcome::sent(fallback_connection_id)
        }
    }
}
