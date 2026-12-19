//! Building and sending the B-leg INVITE, spawning the leg actor behind it,
//! and classifying the responses that come back.
use crate::dispatcher::*;

use super::contact_user::presented_contact_user;

/// The credentials a B-leg answers its challenges with, decided as the leg is
/// built: the leg's own (`leg_auth`), else the ones the script set on the call
/// (`call.set_credentials()`), else those of the gateway destination the leg
/// belongs to ([`gateway_credentials`], within the leg's gateway group when it
/// is known). `None` when nothing applies, and when the gateway lookup is
/// ambiguous, which is logged as an error: a host two groups share with
/// different accounts cannot say which account this leg speaks for.
pub(crate) fn decide_leg_credentials(
    call_id: &str,
    leg_auth: &crate::b2bua::leg_auth::LegAuth,
    routing_uri: &str,
    destination: std::net::SocketAddr,
    state: &DispatcherState,
) -> Option<Arc<crate::b2bua::leg_auth::LegCredentials>> {
    use crate::b2bua::leg_auth::{CredentialSource, LegCredentials};
    if let Some(own) = leg_auth.credentials.as_ref() {
        return Some(Arc::clone(own));
    }
    let script = state
        .call_actors
        .get_call(call_id)
        .and_then(|call| call.outbound_credentials.clone());
    if let Some(credentials) = script {
        return Some(Arc::new(LegCredentials::new(
            credentials,
            CredentialSource::Script,
        )));
    }
    let manager = state.gateway.as_ref()?;
    let host_port = crate::gateway::extract_address_from_uri(routing_uri);
    match gateway_credentials(
        manager,
        leg_auth.gateway_group.as_deref(),
        Some(&host_port),
        destination,
    ) {
        GatewayCredentials::Found { group, credentials } => {
            debug!(
                call_id = %call_id,
                group = %group,
                username = %credentials.username,
                "B2BUA: this gateway's configured credentials will answer the leg's challenges"
            );
            Some(Arc::new(LegCredentials::new(
                credentials,
                CredentialSource::Gateway { group },
            )))
        }
        GatewayCredentials::None => None,
        GatewayCredentials::Ambiguous { groups } => {
            error!(
                call_id = %call_id,
                next_hop = %host_port,
                %destination,
                groups = %groups.join(","),
                "B2BUA: several gateway groups hold different credentials for this leg's \
                 next hop and the leg names no group, so none will answer its challenges; \
                 route the leg through its gateway group"
            );
            None
        }
    }
}

/// What the gateway configuration says answers a leg's digest challenges.
#[derive(Debug)]
pub(crate) enum GatewayCredentials {
    /// The destination the leg belongs to, and its credentials.
    Found {
        group: String,
        credentials: Arc<crate::auth::StoredCredentials>,
    },
    /// No gateway destination is the leg's, or the one that is holds no
    /// credentials: the ordinary case for a leg not going to a trunk that
    /// authenticates.
    None,
    /// Several destinations could be the leg's and they hold different
    /// credentials (one holding none counts as different). The host cannot say
    /// which account the leg speaks for, so none answers: handing over one
    /// account's secret on another's call is worse than the call failing.
    Ambiguous { groups: Vec<String> },
}

/// The credentials of the gateway destination a leg belongs to.
///
/// `group` is the gateway group the leg was routed through, when it is known:
/// only that group's destinations are then considered. `host_port` is the next
/// hop the leg was sent to (`None` for a peer challenging inside a dialog,
/// whose Contact it writes itself and so must not choose the account), and
/// `address` where it was sent or where the challenge came from. Matched on
/// the configured hostname first, then on the resolved address
/// ([`crate::gateway::DispatcherManager::destinations_for_next_hop`]), and
/// never resolved by taking the first match.
pub(crate) fn gateway_credentials(
    manager: &crate::gateway::DispatcherManager,
    group: Option<&str>,
    host_port: Option<&str>,
    address: std::net::SocketAddr,
) -> GatewayCredentials {
    let matches = manager.destinations_for_next_hop(group, host_port, address);
    let mut resolved = matches
        .iter()
        .map(|(name, destination)| (name, destination_credentials(destination)));
    let Some((first_group, first)) = resolved.next() else {
        return GatewayCredentials::None;
    };
    let mut groups = vec![first_group.clone()];
    let mut differ = false;
    for (name, credentials) in resolved {
        if !groups.contains(name) {
            groups.push(name.clone());
        }
        differ |= credentials.as_deref() != first.as_deref();
    }
    match first {
        _ if differ => GatewayCredentials::Ambiguous { groups },
        Some(credentials) => GatewayCredentials::Found {
            group: first_group.clone(),
            credentials,
        },
        None => GatewayCredentials::None,
    }
}

/// A gateway destination's own credentials, or else those of the outbound
/// registration it is linked to (`registers:`), so one trunk's secret is
/// defined once instead of on both halves.
fn destination_credentials(
    gateway_destination: &crate::gateway::Destination,
) -> Option<Arc<crate::auth::StoredCredentials>> {
    match gateway_destination.credentials.clone() {
        Some(credentials) => Some(credentials),
        None => {
            let aor = gateway_destination.registers.as_deref()?;
            crate::registrant::credentials_for(aor)
        }
    }
}

/// Send a B-leg INVITE for a B2BUA call.
///
/// `target_uri` drives the new INVITE's R-URI (so the called party's IMPU
/// shape is preserved on the wire).  `next_hop`, when set, is used for the
/// wire destination instead of `target_uri` — IMS edge use-case where the
/// R-URI must carry the canonical home-domain IMPU but the message has to
/// be routed via a fixed next-hop (BGCF, I-CSCF, outbound proxy, …).
#[allow(clippy::too_many_arguments)]
/// Build and send a B-leg INVITE. Returns whether it actually reached the
/// transport.
///
/// **The return value is load-bearing** — every caller has already armed an
/// answer deadline by the time this returns, so a caller that ignores a `false`
/// leaves the A-leg ringing for the full ring timeout on a failure siphon knew
/// about instantly (and, on the LCR path, blames the carrier for a `408` it
/// never saw a packet for). The proxy's own relay answers `502` the moment a
/// target will not resolve; this is the B2BUA half of that.
///
/// The parameters are [`b2bua_dial_b_leg`]'s, which does the work and is
/// where each is described.
#[must_use = "an unsent B-leg INVITE must fail the call now, not at the ring timeout"]
pub fn b2bua_send_b_leg_invite(
    call_id: &str,
    target_uri: &str,
    next_hop: Option<&str>,
    flow: Option<&crate::script::api::registrar::PyFlow>,
    b_leg_route: &[String],
    send_socket: Option<&crate::transport::SendSocket>,
    forced_call_id: Option<&str>,
    original_request: &SipMessage,
    number_policy: Option<&crate::numbers::policy::NumberPolicy>,
    retarget_number: Option<&str>,
    caller_id: Option<&str>,
    caller_id_presentation: Option<crate::sip::privacy::CallerIdPresentation>,
    branch_from_host: Option<&str>,
    branch_to: Option<&str>,
    branch_contact_host: Option<&str>,
    branch_contact_user: Option<&str>,
    verify_server: Option<bool>,
    session_modification: Option<crate::b2bua::session_modification::SessionModification>,
    extra_headers: &[(String, String)],
    route_from_path: bool,
    leg_auth: &crate::b2bua::leg_auth::LegAuth,
    state: &DispatcherState,
) -> bool {
    b2bua_dial_b_leg(
        call_id,
        target_uri,
        next_hop,
        flow,
        b_leg_route,
        send_socket,
        forced_call_id,
        original_request,
        number_policy,
        retarget_number,
        caller_id,
        caller_id_presentation,
        branch_from_host,
        branch_to,
        branch_contact_host,
        branch_contact_user,
        verify_server,
        session_modification,
        extra_headers,
        route_from_path,
        leg_auth,
        state,
    )
    .is_some()
}

/// [`b2bua_send_b_leg_invite`], handing back the Via branch of the INVITE it
/// sent, or `None` when nothing reached the transport.
///
/// The branch is the one identity a leg has that no other leg can share (RFC
/// 3261 §8.1.1.7), and every response to the INVITE carries it. A caller that
/// rings several targets for one call tells them apart by it, where the leg's
/// position on the call moves and its Call-ID may be the caller's own.
#[must_use = "an unsent B-leg INVITE must fail the call now, not at the ring timeout"]
#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines)] // TODO(1.9.0 split): decomposed by the dispatcher module split. b2bua_send_b_leg_invite
pub fn b2bua_dial_b_leg(
    call_id: &str,
    target_uri: &str,
    next_hop: Option<&str>,
    flow: Option<&crate::script::api::registrar::PyFlow>,
    b_leg_route: &[String],
    send_socket: Option<&crate::transport::SendSocket>,
    // When `Some`, forces the new B-leg's SIP Call-ID (and therefore the
    // MediaSessionStore key for a re-anchor). Used by the REFER-terminate
    // transfer so the fresh survivor↔target anchor is keyed on a Call-ID the
    // caller pre-generated. `None` → the normal preserve/generate logic.
    forced_call_id: Option<&str>,
    original_request: &SipMessage,
    number_policy: Option<&crate::numbers::policy::NumberPolicy>,
    // Retargeted destination number (LCR `destination`), when the call was
    // re-aimed. The To userpart follows it so the dialled-in access number
    // never reaches the carrier. Named apart from the local `destination`
    // (a resolved SocketAddr) further down this function.
    retarget_number: Option<&str>,
    // Injected verbatim onto the B-leg INVITE, last, after both the header
    // policy and the number policy. Callers must not put a dialog-defining
    // header in here — see [`lcr_injectable_headers`], which is where the one
    // caller with externally-supplied headers filters them.
    // Presented CLI for this carrier (LCR `caller_id`), substituted before the
    // number policy reshapes its format.
    caller_id: Option<&str>,
    // Whether the calling identity may be presented to this carrier (LCR
    // `caller_id_presentation`). Applied last, after the number policy.
    caller_id_presentation: Option<crate::sip::privacy::CallerIdPresentation>,
    // `From` host this branch alone pins, over the call's own
    // (`call.set_from_host()` / a dial-level `from`): a controller `dial`
    // target that names its own `from`, whose host belongs to that carrier.
    branch_from_host: Option<&str>,
    // The whole `To` this branch alone is addressed to (`<uri>`, no tag): a
    // controller `dial` target that names its own called party. Replaces the
    // caller's `To` outright, so neither the authority rewrite, a pinned To
    // host nor a retarget number touches it.
    branch_to: Option<&str>,
    // The host this branch alone presents in siphon's own `Contact`, in place
    // of the advertised one: a controller `dial` or `route` target naming its
    // `contact_host` ([`DialTarget::contact_host`]). Port, transport and user
    // part stay as built below, and the leg keeps it as its dialog's local
    // Contact, so every in-dialog request siphon sends on the leg presents it.
    branch_contact_host: Option<&str>,
    // The user part this branch alone presents in siphon's own `Contact`: a
    // controller target's `contact_user` ([`DialTarget::contact_user`]). Over
    // the script's `set_contact_user()`, under its `set_contact_uri()`, and
    // kept with the rest of the Contact for every in-dialog request.
    branch_contact_user: Option<&str>,
    // Server verification on a new TLS connection for this branch alone: a
    // controller `dial` target's `verify_server`. Wins over the gateway the
    // branch routes to and over `tls.verify_server`; `None` leaves it to them.
    verify_server: Option<bool>,
    // The session modification this branch alone was named (a controller or
    // script target's `session_modification`); `None` leaves it to the
    // gateway group the branch faces ([`branch_session_modification_for`]).
    // A parameter, not call state, so two dials on one call never see each
    // other's.
    session_modification: Option<crate::b2bua::session_modification::SessionModification>,
    extra_headers: &[(String, String)],
    // Whether `b_leg_route` is a registered binding's Path rather than a route
    // set a controller or script named. A registered peer's leg is reached at the
    // address siphon has for it, so a Path never makes the INVITE's first hop a
    // proxy whose dialog's remote target is the Contact.
    route_from_path: bool,
    // The leg's gateway group and credentials of its own, when its placer
    // knows them: what answers its digest challenges
    // ([`decide_leg_credentials`]).
    leg_auth: &crate::b2bua::leg_auth::LegAuth,
    state: &DispatcherState,
) -> Option<String> {
    // Checked where every caller converges, so no path can put a port or a
    // parameter into the Contact's host: the controller paths refuse one before
    // they get here, and anything else is refused now, before a leg exists.
    let branch_contact_host = match branch_contact_host.map(checked_contact_host).transpose() {
        Ok(host) => host,
        Err(error) => {
            warn!(call_id = %call_id, target = %target_uri, "B2BUA: cannot dial the B-leg: {error}");
            return None;
        }
    };
    let branch_contact_user = match branch_contact_user.map(checked_contact_user).transpose() {
        Ok(user) => user,
        Err(error) => {
            warn!(call_id = %call_id, target = %target_uri, "B2BUA: cannot dial the B-leg: {error}");
            return None;
        }
    };
    // Where the INVITE goes: over the captured flow, or to the topmost Route of
    // a Path route set, an explicit next hop or the target. The same decision
    // an originate to a registered phone makes (`resolve_leg_destination`).
    //
    // `flow` is shadowed rather than branched so every flow-derived decision
    // below — MTU bias, egress pin, Via sent-by, Contact, leg connection id —
    // treats a Path-routed B-leg as the freshly-resolved leg it now is. The
    // routing URI is the single URI every destination decision below resolves
    // from — the gateway credentials and the over-MTU TCP re-probe alike, so
    // the two can never disagree about which host this B-leg is going to. The
    // R-URI built further down still uses `target_uri` unconditionally — that
    // split is the whole point of next_hop.
    let LegDestination {
        flow,
        routing_uri,
        mut destination,
        transport: mut outbound_transport,
        server_name: tls_server_name,
        verify_server: routed_verify_server,
    } = match resolve_leg_destination_through(
        target_uri,
        next_hop,
        flow,
        b_leg_route,
        leg_auth.gateway_group.as_deref(),
        &state.dns_resolver,
    ) {
        Ok(resolved) => resolved,
        Err(error) => {
            warn!(
                call_id = %call_id,
                target = %target_uri,
                next_hop = ?next_hop,
                route = ?b_leg_route,
                "B2BUA: cannot dial the B-leg: {error}",
            );
            return None;
        }
    };
    let routing_uri = routing_uri.as_str();

    // What answers this leg's challenges, decided now and kept on the leg: a
    // B-leg going to a configured gateway that challenges answers with that
    // gateway's own credentials, so a trunk authenticates without a script
    // doing it per call. Credentials the leg was given, then a script's
    // `set_credentials()`, win — they are the more specific instruction.
    let leg_credentials =
        decide_leg_credentials(call_id, leg_auth, routing_uri, destination, state);

    // RFC 3261 §18.1.1 — bias an over-MTU UDP B-leg INVITE to TCP.  Skipped for a
    // flow-pinned B-leg.  The length is measured on the A-leg request as an
    // approximation of the derived B-leg INVITE (header-policy strips/adds mean
    // it is not exact); the decision must precede the Via build below so the
    // Via/txn reflect the chosen transport.  An over-estimate cannot drop the
    // call — the reachability probe in resolve_tcp_path keeps UDP when the peer
    // has no TCP listener; an under-estimate simply leaves a borderline B-leg on
    // UDP (fragmenting, as it would pre-feature).
    // It probes `routing_uri` — the same URI the UDP destination was resolved
    // from, which with a route set is the topmost Route and not the callee's
    // Contact.  Handing it the Contact instead would let resolve_tcp_path's
    // A/AAAA lookup replace the destination with the Contact's own address, so
    // an over-MTU B-leg would bypass the very Path the resolve above followed.
    //
    // A leg dialled over siphon's own UE flow (the registrant's SA) takes the
    // same rule on the flow's connection: over the MTU it goes TCP from the
    // protected client port to the P-CSCF's protected server port, the INVITE's
    // Via says TCP, and the leg is a TCP leg from here on (the CANCEL, the ACK
    // of a non-2xx and the in-dialog requests follow the INVITE's transport,
    // RFC 3261 sections 9.1 and 17.1.1.3). The Via sent-by, the Contact and the
    // identity host stay the flow's: `flow_transport`.
    let flow_transport = outbound_transport;
    if flow_over_mtu_upgrade(state, flow, original_request) {
        outbound_transport = Transport::Tcp;
        upgrade_metrics::record(OverMtuPath::BLeg);
    }
    if state.mtu.is_some() && flow.is_none() {
        if let Some((tcp_transport, tcp_addr)) = over_mtu_upgrade(
            state,
            outbound_transport,
            original_request.to_bytes().len(),
            routing_uri,
            destination,
        ) {
            outbound_transport = tcp_transport;
            destination = tcp_addr;
            upgrade_metrics::record(OverMtuPath::BLeg);
        }
    }

    // A script send_socket= egress pin applies to the B-leg only when it has no
    // captured flow (a flow already pins egress) and its transport matches the
    // B-leg's outbound transport.  When it applies, the B-leg Via sent-by is the
    // pinned listener's advertised address so the callee's response comes back
    // to that socket.
    let send_socket = match send_socket {
        _ if flow.is_some() => None,
        Some(pin) if pin.transport == outbound_transport => Some(pin),
        Some(pin) => {
            warn!(
                call_id = %call_id,
                send_socket = %pin.addr,
                requested_transport = %pin.transport,
                outbound_transport = %outbound_transport,
                "B2BUA: send_socket transport does not match the B-leg transport — ignoring"
            );
            None
        }
        None => None,
    };
    // A destination of a gateway group with a `listener` leaves from it.
    let group_socket = (send_socket.is_none() && flow.is_none())
        .then(|| {
            super::gateway_listener::gateway_group_socket(
                call_id,
                routing_uri,
                destination,
                outbound_transport,
                leg_auth.gateway_group.as_deref(),
                state,
            )
        })
        .flatten();
    let send_socket = send_socket.or(group_socket.as_ref());
    // Unpinned B-leg to the other address family: it leaves from the listener
    // bound in that family, so the Via and Contact name that one (see
    // `family_egress_socket`).
    let family_egress = if send_socket.is_none() && flow.is_none() {
        state.family_egress_socket(outbound_transport, destination)
    } else {
        None
    };
    let send_socket = send_socket.or(family_egress.as_ref());

    // The local socket this B-leg is anchored on — `Some` when the script
    // dialled over a captured flow, which is what pins the egress.  The leg
    // keeps it (see `LegTransport::local_addr` below) so every later
    // siphon-originated request on this leg leaves from the same socket.
    let flow_local_addr = flow.map(|f| f.local_addr);

    // Build a new INVITE for the B-leg
    let branch = TransactionKey::generate_branch();
    // The one identity this B-leg advertises — Via sent-by, Contact and the
    // From host.  All of them have to name the listener the INVITE actually
    // leaves from: a flow's socket, the `send_socket=` listener, the listener
    // whose connection the send reuses, else the transport's identity.  The
    // far end answers to the Via, sends every in-dialog request to the
    // Contact, and a peer that admits only one name refuses any other.
    let (via_host, via_port) = if flow_local_addr.is_some() {
        b_leg_sent_by(flow_local_addr, destination, state, &flow_transport)
    } else {
        egress_sent_by(
            None,
            |local| state.wildcard_pinned_sent_by(&outbound_transport, local),
            send_socket.map(|pin| state.pin_sent_by(pin)),
            // A UE's protected port: the pair's protected server port, where
            // the UE's response comes back (TS 24.229 clause 5.2.6.4.3 step 6).
            || unpinned_request_sent_by(destination, outbound_transport, state),
        )
    };
    let via_value = format!(
        "SIP/2.0/{} {}:{};branch={}",
        outbound_transport, via_host, via_port, branch,
    );
    // The host the From and the SDP `o=` hide the caller behind: the B-leg's
    // identity, except over a captured flow, whose Via names a socket (an IPsec
    // protected port, say) rather than a name to present; that keeps the
    // transport's advertised host it has always had.
    let identity_host = match flow_local_addr {
        Some(_) => state.via_host(&flow_transport),
        None => via_host.clone(),
    };

    let mut b_leg_invite = original_request.clone();

    // Framework-auto strips — `Record-Route` and `Route` carry the A-leg
    // dialog routing state, independent of B-leg per RFC 3261 §16.  No
    // preset can opt them in (the dialog model breaks if they cross).
    //
    // `Authorization` (RFC 3261 §22.2, end-to-end) and `Proxy-Authorization`
    // (RFC 3261 §22.3, hop-by-hop) are both policy-managed.  Every built-in
    // preset strips them by default; scripts can opt in via
    // `call.dial(copy=[…])` for transparent-federation / transparent-proxy
    // cases (preset validator rejects combinations that would break
    // the Digest hash).
    b_leg_invite.headers.remove("Record-Route");
    b_leg_invite.headers.remove("Route");

    // Script-supplied Route set (`call.dial(route=[…])`) — the captured IMS
    // Service-Route on MO calls, prepended here *after* the A-leg Route strip so
    // the B-leg traverses the originating S-CSCF (RFC 3608 / TS 24.229).
    if !b_leg_route.is_empty() {
        b_leg_invite.headers.set_all("Route", b_leg_route.to_vec());
    }

    // Replace Via with our own (set preserves header position)
    b_leg_invite.headers.set("Via", via_value);
    // Update Request-URI: use dial target for routing (host/port/transport) but
    // preserve the called party's user part from the A-leg RURI.
    // The dial target is a routing destination, not the called party.
    // If the script dials `sip:specific-user@host`, that user is respected.
    // Only a SIP URI has a user part to fill in (RFC 3261 §19.1.1): a `tel:` URI
    // is its number (RFC 3966 §3), and any other scheme is opaque here and goes
    // out as written.
    if let Ok(mut target_parsed) = parse_uri_standalone(target_uri) {
        if target_parsed.user.is_none() && target_parsed.scheme.is_sip_family() {
            if let StartLine::Request(ref orig_rl) = original_request.start_line {
                target_parsed.user = orig_rl.request_uri.user.clone();
            }
        }
        b_leg_invite.start_line = StartLine::Request(crate::sip::message::RequestLine {
            method: crate::sip::message::Method::Invite,
            request_uri: target_parsed,
            version: crate::sip::message::Version::sip_2_0(),
        });
    }

    // Generate fresh dialog identifiers for the B-leg (proper B2BUA behavior).
    // Call-ID is new by default unless the script called call.preserve_call_id().
    // From-tag is always unique per B-leg regardless.
    let (
        per_call_override,
        preserve_call_id,
        a_leg_call_id,
        a_leg_from_tag,
        from_host_override,
        to_host_override,
        contact_user_override,
        contact_override,
        script_shaped_headers,
    ) = match state.call_actors.get_call(call_id) {
        Some(c) => (
            c.session_timer_override.clone(),
            c.preserve_call_id,
            c.a_leg.dialog.call_id.clone(),
            c.a_leg.dialog.remote_tag.clone().unwrap_or_default(),
            c.from_host_override.clone(),
            c.to_host_override.clone(),
            c.contact_user_override.clone(),
            c.contact_override.clone(),
            c.script_shaped_headers.clone(),
        ),
        None => (
            None,
            false,
            String::new(),
            String::new(),
            None,
            None,
            None,
            None,
            Vec::new(),
        ),
    };

    let b_leg_call_id = if let Some(forced) = forced_call_id {
        forced.to_string()
    } else if preserve_call_id {
        a_leg_call_id
    } else {
        crate::b2bua::actor::generate_call_id()
    };
    let b_leg_from_tag = crate::b2bua::actor::generate_tag();

    // Rewrite Call-ID for B-leg dialog
    b_leg_invite.headers.set("Call-ID", b_leg_call_id.clone());

    // Rewrite From for B-leg dialog:
    //  - Replace the tag with a fresh B-leg tag
    //  - Rewrite the URI host (default: mask A-leg identity with our own host)
    if let Some(from) = b_leg_invite
        .headers
        .get("From")
        .or_else(|| b_leg_invite.headers.get("f"))
    {
        let old_pattern = format!("tag={}", a_leg_from_tag);
        let new_pattern = format!("tag={}", b_leg_from_tag);
        let mut new_from = from.replace(&old_pattern, &new_pattern);

        // Rewrite the host in the From URI.  Default: the B2BUA advertised
        // address (topology hiding — mask A-leg identity).  When the script
        // pinned a host via `call.set_from_host()`, use that instead — opt
        // out of From topology-hiding for multitenant edges that select the
        // tenant from the From domain (a domainless call would otherwise land
        // in the downstream's unauthenticated/default routing context). A
        // branch's own pin (a `dial` target naming its own `from`) outranks the
        // call's: that host is the one carrier's the branch is going to.
        // From header format: ["Display" ]<sip:user@host[:port][;params]>[;tag=...]
        let from_host = branch_from_host
            .map(str::to_string)
            .or(from_host_override)
            .unwrap_or_else(|| identity_host.clone());
        new_from = crate::b2bua::actor::rewrite_uri_host(&new_from, &from_host);

        b_leg_invite.headers.set("From", new_from);
    }

    // Set Contact to siphon's own address so in-dialog requests route through us:
    // the B-leg identity resolved for the Via above, which applies the
    // advertised_address fallback and never leaks an unspecified bind.
    //
    // The Contact is userless by default (RFC 3261 §8.1.1.8 puts no identity in
    // the Contact userpart; siphon's own address is all that's needed for the
    // §12.2.1.1 in-dialog remote target). A script may override it:
    //   set_contact_user() → keep our host:port, inject a userpart (safe — we
    //     still receive in-dialog requests, the userpart just rides along, e.g.
    //     for a downstream that keys a tenant/extension off the Contact user);
    //   set_contact_uri()  → replace the whole URI (edge/GRUU deployments that
    //     front siphon — the deployment owns routing the in-dialog target back).
    //
    // A datagram flow's Contact names its protected socket. A stream flow keeps
    // the same listener port but advertises its public identity so a peer can
    // route later in-dialog requests through a NAT or TLS proxy. A
    // `send_socket=` pin, and a reused connection on one of several listeners,
    // name that listener: the in-dialog remote target is the listener the
    // dialog was set up through, the same identity as the Via above.
    //
    // A branch's `contact_host` replaces the host alone, composing with
    // `set_contact_user()`. `set_contact_uri()` names the whole URI and wins:
    // a deployment that fronts siphon owns where in-dialog requests go, and
    // splicing a host into its URI would send them somewhere neither meant.
    let (b_contact_host, b_contact_port) = (via_host.clone(), via_port);
    if let Some(script_contact) = contact_override.as_deref() {
        for (argument, pinned) in [
            ("contact_host", branch_contact_host.as_deref()),
            ("contact_user", branch_contact_user.as_deref()),
        ] {
            if let Some(pinned) = pinned {
                warn!(
                    call_id = %call_id,
                    %argument,
                    value = %pinned,
                    contact = %script_contact,
                    "B2BUA: the script pinned the whole B-leg Contact with set_contact_uri(); \
                     the target's {argument} is not applied"
                );
            }
        }
    }
    // A target's `contact_user` outranks the script's `set_contact_user()`.
    let b_contact_value = build_b_leg_contact(
        branch_contact_host.as_deref().unwrap_or(&b_contact_host),
        b_contact_port,
        flow_transport,
        presented_contact_user(
            branch_contact_user.as_deref(),
            contact_user_override.as_deref(),
        ),
        contact_override.as_deref(),
    );
    b_leg_invite.headers.set("Contact", b_contact_value.clone());

    // User-Agent rewrite is policy-managed (see `transparent-b2bua@2026`
    // → User-Agent: Rewrite(ReplaceWithUserAgentHeader)).  Topology-hiding
    // presets at trust boundaries do the same.

    // Strip any To-tag (B-leg INVITE should not have one) and rewrite the To URI
    // host to match the dial target (topology hiding — A-leg advertised address
    // must not leak to B-leg).
    //
    // A branch naming its own called party replaces the To outright. A divert
    // reaches a different number from the one the caller dialled; keeping the
    // caller's user would address the B-leg to the original number, and a next
    // hop routing on To would serve it as such and could send it back.
    if let Some(to) = branch_to {
        b_leg_invite.headers.remove("t");
        b_leg_invite.headers.set("To", to.to_string());
    } else if let Some(to) = b_leg_invite
        .headers
        .get("To")
        .or_else(|| b_leg_invite.headers.get("t"))
    {
        let mut new_to = to.clone();
        if let Some(tag_start) = new_to.find(";tag=") {
            new_to = new_to[..tag_start].to_string();
        }
        // Rewrite the To URI host.
        if let Some(ref pinned) = to_host_override {
            // Script pinned a host via `call.set_to_host()`: host only — the
            // original To port and URI params are preserved (documented
            // `set_to_host` contract: `value` is a bare host, no port).
            new_to = crate::b2bua::actor::rewrite_uri_host(&new_to, pinned);
        } else if let Some(target_parsed) = parse_uri_standalone(target_uri)
            .ok()
            .filter(|target| target.scheme.is_sip_family())
        {
            // Default: topology-hide the To to the dial-target authority.  The
            // original To host+port is siphon's own inbound address (leaked
            // from the A-leg) and is meaningless on the B-leg, so replace host
            // AND port with the target's `host[:port]`.  Replacing host-only
            // here would leave the old `:port` in place and, when the target
            // carries a port, emit a malformed `host:newport:oldport`
            // (RFC 3261 §19.1.1 — a URI carries at most one port), which SBCs
            // reject as `400 Wrong URI`.
            let target_authority = match target_parsed.port {
                Some(port) => format!("{}:{}", target_parsed.host, port),
                None => target_parsed.host.clone(),
            };
            new_to = crate::b2bua::actor::rewrite_uri_authority(&new_to, &target_authority);
        }
        // A target with no authority to give and no override — leave the To
        // host untouched. That is an unparseable target, and one that is not a
        // SIP URI: a `tel:` URI has no host (RFC 3966 §3) and another scheme's
        // URI is opaque, so splicing one in left the To with an empty host or
        // with whatever followed the scheme. The To names the logical
        // recipient and need not track the Request-URI (RFC 3261 §8.1.1.2), so
        // the caller's crosses as written; `call.set_to_host()` pins a host
        // where the caller-facing one must not.

        // A retargeted call must not carry the number it was originally
        // addressed to. RFC 3261 §8.1.1.2 does not require To to track the
        // R-URI, but a To still naming the access number both leaks it and
        // reads as malformed to elements that expect the two to agree.
        //
        // The tech prefix is deliberately NOT applied here: it is a carrier
        // routing artifact that `tech_prefix` documents as belonging to the
        // R-URI, and the called-party identity is not the place for it.
        // `number_policy` still owns To's format on top of this.
        if let Some(retarget) = retarget_number.filter(|value| !value.is_empty()) {
            new_to = rewrite_uri_userpart(&new_to, retarget);
        }

        b_leg_invite.headers.set("To", new_to);
    }

    // Regenerate CSeq for B-leg dialog (independent CSeq space, RFC 3261)
    b_leg_invite.headers.set("CSeq", "1 INVITE".to_string());

    // Decrement Max-Forwards (RFC 7332 — B2BUAs MUST decrement)
    let _ = crate::proxy::core::decrement_max_forwards(&mut b_leg_invite.headers);

    // Apply per-call header policy.  Resolves to the per-call preset (when
    // the script attached one via `call.dial(header_policy=…)`), otherwise
    // the configured `b2bua.default_header_policy` (defaults to
    // `transparent-b2bua@2026`, which reproduces siphon's pre-policy B-leg
    // INVITE construction — Authorization strip + User-Agent/PAI rewrite).
    {
        let policy = state.resolve_header_policy(call_id);
        let identity = state.identity.load();
        let ctx = crate::b2bua::header_policy::PolicyContext {
            b2bua_host: &b_contact_host,
            b2bua_port: b_contact_port,
            user_agent_header: identity.user_agent.as_deref(),
            server_header: identity.server.as_deref(),
        };
        // A header the script set or removed on the A-leg INVITE is precedence 1:
        // the policy leaves it as the script left it. The framework-managed
        // headers were already rewritten above and are not the policy's anyway.
        crate::b2bua::header_policy::apply_to_request_keeping(
            &mut b_leg_invite,
            &policy,
            &ctx,
            &script_shaped_headers,
        );

        // siphon is the UAC of this INVITE, so `Supported` and `Allow` say what
        // siphon supports (RFC 3261 §20.37, §20.5). Relaying the caller's lists
        // claimed whatever it happened to name — `outbound`, `path`, `gruu` —
        // for a leg where nothing implements them. Settled right after the
        // policy, so the per-carrier headers below still land last.
        // A destination in a gateway group that narrows `Allow` is shown that
        // group's set (`gateway.groups[].allow_methods`).
        let allow = allow_toward(state, || Some(destination.ip()));
        advertise_b_leg_capabilities(
            &mut b_leg_invite.headers,
            &script_shaped_headers,
            &policy,
            allow_value(&allow),
        );

        // The caller's security agreement belongs to its hop with siphon (RFC
        // 3329 §2.3.1): `sec-agree` leaves Require and Proxy-Require, and the
        // caller's Security-Verify and Security-Client stay behind. What a script
        // set for an agreement of the B-leg's own goes out as written.
        crate::ipsec::sec_agree::strip_sec_agree(&mut b_leg_invite.headers, |name| {
            crate::b2bua::header_policy::is_script_shaped(&script_shaped_headers, name)
        });
    }

    // Per-carrier (LCR) presented CLI: substitute the calling number before the
    // number policy reshapes its format, through the tag-preserving path so the
    // B-leg's From tag survives. `set_header("From", ...)` cannot do this — the
    // host is rewritten after the script runs, and a From written without a tag
    // drops the mandatory dialog tag (RFC 3261 §8.1.1.3).
    if let Some(caller_id) = caller_id.filter(|value| !value.is_empty()) {
        crate::sip::privacy::set_calling_number(&mut b_leg_invite, caller_id);
    }

    // Assert an identity when this leg has none (RFC 3325 §9.1). The policy
    // above stripped whatever the access leg sent, correctly — a UE's P-* is
    // not an assertion siphon can make — and nothing put one back, so a route's
    // `caller_id` reached the carrier as a rewritten From and nothing else.
    //
    // The position is load-bearing in three directions. After
    // `set_calling_number`, so the PAI carries the route's presented CLI rather
    // than the caller's own. Before the number policy, so the carrier's format
    // is applied to the PAI too and the two headers do not disagree. Before the
    // CLIR step below, which is what closes the other half: on a restricted
    // call with no `caller_id` the From still holds the real caller here, so
    // the identity asserted is the real one, and `Privacy: id` finally has
    // something behind it for the trusted next hop to withhold.
    if state.assert_identity {
        crate::sip::privacy::assert_calling_identity(&mut b_leg_invite);
    }

    // Per-leg number policy (an LCR route's, or a transfer's): reshape this
    // B-leg's identity headers (From / To / P-Asserted-Identity /
    // P-Preferred-Identity) to the carrier's format. The Request-URI is not
    // walked here: every caller that passes a policy has already shaped its
    // target with it — an LCR route in `b2bua_carrier_ruri`, before the route's
    // `tech_prefix` goes on, and a transfer in `reformat_dial_target`. Walking
    // it again would read a tech prefix as part of the number.
    if let Some(policy) = number_policy {
        crate::script::api::numbers::apply_identity_headers(&mut b_leg_invite, policy);
    }

    // Per-carrier (LCR) CLIR: withhold the calling identity from this carrier
    // (RFC 3323 §4.1 / TS 24.607). Deliberately *after* the number policy —
    // anonymisation is the last identity step, or the policy would try to
    // reshape "anonymous" as a number.
    if caller_id_presentation == Some(crate::sip::privacy::CallerIdPresentation::Restricted) {
        crate::sip::privacy::restrict_calling_identity(&mut b_leg_invite);
    }

    // Inject per-carrier (LCR) headers after the header policy, so a carrier's
    // account token / routing tag always lands on the wire regardless of the
    // policy's strip set.
    for (name, value) in extra_headers {
        // The route set is the `b_leg_route` this leg's destination was chosen
        // from, set above: an injected `Route` would replace it with another.
        if name.eq_ignore_ascii_case("Route") {
            warn!(
                call_id = %call_id,
                "B2BUA: ignoring a Route injected as a header, the route set is the leg's own",
            );
            continue;
        }
        b_leg_invite.headers.set(name, value.clone());
    }

    // Inject RFC 4028 session timer headers if configured.
    // Per-call override (from call.session_timer()) takes precedence over global config.
    //
    // REPLACE, never append. This INVITE is a clone of the A-leg's, so whatever
    // the caller asked for is already on it — an INVITE may arrive carrying
    // `Session-Expires: 3600` and `Min-SE: 300`. `Session-Expires` and `Min-SE`
    // are single-value headers (RFC 4028 §4, §5), so appending emitted two of
    // each and left the callee to pick: siphon's `Min-SE: 90` next to the
    // caller's `Min-SE: 300` is not a longer list, it is two contradictory
    // floors, and which one the far end honours is undefined. Getting the lower
    // one through negotiates a refresh below the interval the caller demanded.
    //
    // The refresher parameter is the configured preference as a UAC may state it
    // (RFC 4028 §7.1): `refresher=uac` where siphon would refresh, left out where
    // it would have the callee refresh.
    // A barred leg runs none, nor does a call whose timer is `"off"`, and what
    // the caller's INVITE carried is taken off (see `session_modification_bar`).
    let session_modification = branch_session_modification_for(
        state,
        session_modification,
        leg_auth.gateway_group.as_deref(),
        (routing_uri, destination),
    );
    let timer_off = per_call_override
        .as_ref()
        .is_some_and(crate::b2bua::session_timer::SessionTimerSetting::is_off);
    if session_modification.is_barred() || timer_off {
        withdraw_session_timer(&mut b_leg_invite.headers);
    } else if let Some(policy) = session_timer_policy_for(state, per_call_override.as_ref()) {
        b_leg_invite
            .headers
            .set("Session-Expires", policy.uac_request_value());
        b_leg_invite
            .headers
            .set("Min-SE", policy.min_se.to_string());
        // `Supported` *is* a list header (RFC 3261 §7.3.1), so a second line is
        // legal — but it is still the same option tag twice on the wire. Merge
        // the tag into the `Supported` already settled on above instead.
        advertise_option_tag(&mut b_leg_invite.headers, "timer");
    }

    // siphon's unconditional option tag, merged into whichever `Supported` the
    // steps above settled on: siphon's own, the script's, or a carrier's. RFC
    // 5589 §7.3 needs the transfer *target* to advertise `replaces` as well as
    // the transferee, and the callee learns siphon's capability from this INVITE.
    advertise_supported_options(&mut b_leg_invite.headers);

    // Sanitize SDP: mask A-leg identity in o= and s= lines, and rewrite
    // the o= address to our advertised address for topology hiding.
    hide_sdp_identity(&mut b_leg_invite.body, state, Some(&identity_host));

    // Update Content-Length after SDP rewrite (o=/s= changes may alter body size)
    if !b_leg_invite.body.is_empty() {
        b_leg_invite
            .headers
            .set("Content-Length", b_leg_invite.body.len().to_string());
    }

    // Register B-leg with call manager (Contact built above; local_contact must
    // match the wire Contact so siphon's own mid-dialog requests advertise the
    // same address the callee will target).
    let mut b_leg = Leg::new_b_leg(
        b_leg_call_id,
        b_leg_from_tag,
        target_uri.to_string(),
        branch.clone(),
        LegTransport {
            remote_addr: destination,
            connection_id: flow
                .map(|f| ConnectionId(f.connection_id))
                .unwrap_or_default(),
            transport: outbound_transport,
            // Anchor the leg on the flow's socket so every later B-leg egress
            // leaves from the same place the INVITE did (the Via/Contact above
            // advertise it, and on an IPsec SA it is the only source address
            // the kernel selector matches).
            // A pinned leg keeps its socket too, so the dialog's requests
            // name and leave from the listener the INVITE did.
            local_addr: flow_local_addr.or_else(|| {
                send_socket.and_then(|pin| {
                    super::gateway_listener::dialog_socket(
                        pin,
                        destination,
                        outbound_transport,
                        state,
                    )
                })
            }),
        },
    );
    // The INVITE went to a proxy first: a route set a controller or script named
    // (not a registered binding's Path) or a pinned next hop, and not over a
    // captured flow. With no Record-Route in the 2xx the dialog's
    // remote target is then the peer's Contact, not this first hop
    // (`proxy_first_target`).
    b_leg.proxy_first_hop =
        (flow.is_none() && !route_from_path && (!b_leg_route.is_empty() || next_hop.is_some()))
            .then_some((destination, outbound_transport));
    b_leg.dialog.local_contact = Some(b_contact_value);
    b_leg.session_modification = Some(session_modification);
    b_leg.credentials = leg_credentials;
    b_leg.gateway_group = leg_auth.gateway_group.clone();
    // Store From/To URIs for mid-dialog requests (BYE, re-INVITE).
    // These must match the dialog-creating INVITE's From/To exactly.
    b_leg.dialog.local_from_uri = b_leg_invite.headers.from().cloned();
    b_leg.dialog.remote_to_uri = b_leg_invite.headers.to().cloned();
    debug!(
        call_id = %call_id,
        b_leg_from = ?b_leg.dialog.local_from_uri,
        b_leg_to = ?b_leg.dialog.remote_to_uri,
        "B2BUA: stored B-leg dialog From/To",
    );
    // Store the B-leg's remote AoR host (from dial target) for in-dialog To headers.
    // In-dialog To uses the original AoR, NOT the remote Contact (which is for RURI).
    // Only a SIP target has one: a `tel:` URI or an opaque one names no host.
    if let Some(target_parsed) = parse_uri_standalone(target_uri)
        .ok()
        .filter(|target| target.scheme.is_sip_family())
    {
        b_leg.dialog.remote_aor_host = Some(if let Some(port) = target_parsed.port {
            format!("{}:{}", target_parsed.host, port)
        } else {
            target_parsed.host.clone()
        });
    }
    // Stamp siphon's owned o= identity for this new B-leg (RFC 3264 §8): this is
    // the first SDP siphon emits toward the callee, so it fixes the leg's stable
    // session-id at version 0; the stored leg starts at version 1 for the next
    // emit. Keeps the o= address = siphon's advertised address (as the sanitize
    // above does) for topology hiding. Empty body → no-op.
    if !b_leg_invite.body.is_empty() {
        let origin = b_leg.dialog.reserve_sdp_origin();
        stamp_sdp_origin(
            &mut b_leg_invite.body,
            &state.sdp_name,
            &origin,
            Some(&identity_host),
        );
        b_leg_invite
            .headers
            .set("Content-Length", b_leg_invite.body.len().to_string());
    }
    // `media.sdp_strip_attributes`, last: after the script's media engine offer
    // and the o=/s= rewrite above. The copy stashed on the leg below is this
    // message, and the 401/407 retry is rebuilt from that stash, so the retry
    // carries the stripped SDP too.
    strip_relayed_sdp_attributes(&mut b_leg_invite, state);
    // The offer as it goes on the wire is the session description the dialog
    // starts from. An initial offer the callee refuses leaves no dialog, so it can
    // be recorded now rather than on the 2xx.
    b_leg.dialog.last_sent_sdp =
        sdp_in_body(message_content_type(&b_leg_invite), &b_leg_invite.body);
    // A call that ended while this INVITE was being built — a CANCEL or the ring
    // timeout landing during destination resolution — has nothing left to dial
    // for. Sending anyway rang the callee for a call nobody was on, with no
    // CANCEL ever coming.
    //
    // The leg is complete before it can be found: the hygiene-processed INVITE
    // the 401/407 retry is rebuilt from is stashed on it, and CSeq 1 is spent
    // (later requests on the leg use CSeq >= 2), before `add_b_leg`. A response
    // can be handled on another thread the moment the INVITE is on the wire; a
    // challenge from a peer answering within microseconds once found the leg
    // without its INVITE and was forwarded as final instead of answered.
    b_leg.b_leg_invite = Some(Arc::new(Mutex::new(b_leg_invite.clone())));
    b_leg.dialog.local_cseq += 1;
    if !state.call_actors.add_b_leg(call_id, b_leg.clone()) {
        debug!(
            call_id = %call_id,
            "B2BUA: the call ended before its B-leg INVITE went out — not sending it"
        );
        return None;
    }
    spawn_b_leg_actor(call_id, &b_leg, state);
    // A branch of a controller-issued `dial` is named to the controller now,
    // with the Call-ID this INVITE carries: before the send, so nothing the
    // branch answers can be reported ahead of it.
    control_dial_branch_created(call_id, &b_leg, target_uri, state);
    // And a leg that rings a registered AoR is watched for its dialog state,
    // from the same point and for the same reason.
    watch_callee_dialog(call_id, &b_leg, target_uri, &b_leg_invite, state);

    let data = Bytes::from(b_leg_invite.to_bytes());

    // `b2bua.log_dial` — report the outbound leg at info, from the send itself.
    // Deliberately here and not in `call.dial()`: that binding only records a
    // `CallAction` the dispatcher executes after the handler returns, so a line
    // written there (by siphon or by the script) precedes the dial and still
    // claims it when the destination fails to resolve — the paths above this
    // one that `warn!` and return. By this point routing, the header policy,
    // the number policy and the LCR tech-prefix / retarget / CLIR steps have
    // all run, so the R-URI logged is the one on the wire rather than the
    // string the script passed, and `b_leg_call_id` is what the far end quotes
    // back. Every B-leg INVITE funnels through here — dial, each fork branch,
    // each LCR carrier attempt, a REFER-terminate re-dial.
    if state.log_dial {
        let ruri = match &b_leg_invite.start_line {
            StartLine::Request(request_line) => request_line.request_uri.to_string(),
            StartLine::Response(_) => String::new(),
        };
        info!(
            call_id = %call_id,
            b_leg_call_id = %b_leg.dialog.call_id,
            ruri = %ruri,
            next_hop = ?next_hop,
            destination = %destination,
            transport = %outbound_transport,
            source = ?flow.map(|flow| flow.local_addr).or(send_socket.map(|pin| pin.addr)),
            "B2BUA: dialling B-leg",
        );
    }

    // The window a fast peer's response can land in: the leg is on the call and
    // the INVITE is about to leave. A test runs the response handler here.
    #[cfg(test)]
    before_send_hook::run(&b_leg_invite, state);

    // Send: over the captured flow (direct OutboundMessage, bypassing DNS/pool —
    // mirrors the proxy relay(flow=...) path) when one is attached, else via the
    // resolver/pool path.
    //
    // Either way the INVITE gets an RFC 3261 §17.1.1.2 Timer A schedule first
    // (UDP only). Without it this INVITE left the socket exactly once: one lost
    // datagram — the first packet after an idle gap, or one dropped across an
    // IPsec re-key — meant total silence until the 30 s answer timeout
    // synthesised a 408, with the next call seconds later succeeding.
    arm_b2bua_retransmit(
        &b_leg_invite,
        &data,
        outbound_transport,
        destination,
        client_retransmit_source(
            outbound_transport,
            destination,
            flow.map(|flow| flow.local_addr),
            send_socket,
        ),
        state,
    );

    if let Some(flow) = flow {
        if let Err(error) = send_over_flow(
            call_id,
            data,
            CapturedFlow::from(flow),
            outbound_transport,
            destination,
            state,
        ) {
            error!(call_id = %call_id, destination = %destination, transport = %outbound_transport, "B2BUA: flow send failed: {error}");
            // The leg is registered and its actor spawned by this point, but the
            // INVITE is not on the wire and nothing will ever answer it. Report
            // the failure so the caller fails the call now instead of leaving it
            // to the ring timeout; the leg goes with the call's teardown.
            control_dial_branch_ended(
                call_id,
                &branch,
                503,
                "Service Unavailable",
                crate::b2bua::actor::DialBranchCause::Unsent,
                state,
            );
            callee_dialog_ended(call_id, &branch, state);
            return None;
        }
    } else {
        // The routed host, so a TLS B-leg to a trunk named by hostname presents
        // it as SNI and, when verified, checks the certificate against it
        // rather than the address it resolved to.
        let relay_target = RelayTarget {
            address: destination,
            transport: Some(outbound_transport),
            server_name: tls_server_name,
            verify_server: verify_server.or(routed_verify_server),
        };
        send_to_target(
            data,
            &relay_target,
            outbound_transport,
            ConnectionId::default(),
            send_socket.map(|pin| pin.addr),
            state,
        );
    }

    // CDR: the record opened at the A-leg INVITE learns where the call went.
    // Stamped per B-leg INVITE, so an LCR failover that burns a carrier and
    // completes on the next records the one it completed on — the burned ones
    // are in `lcr_attempts`.
    if crate::cdr::auto_emit_enabled() {
        crate::dispatcher::cdr::cdr_stamp_destination(
            &state.cdr_sessions,
            call_id,
            destination.ip(),
        );
    }

    // Take up the CANCEL this INVITE is owed, if any (RFC 3261 §9.1 — a CANCEL
    // copies the INVITE's Via branch and CSeq, so it can only go once the
    // INVITE is on the wire). The INVITE and its CSeq were stashed on the leg
    // before `add_b_leg` (above), so nothing is stashed here:
    //  * a CANCEL was deferred onto the leg while the INVITE was being built —
    //    the caller's CANCEL, or a sibling fork branch answering; or
    //  * the call is gone — torn down between the send above and here — so no
    //    CANCEL path can still reach the leg at all.
    // The leg is found by its branch rather than taken as the last one, since
    // another leg (a fork sibling, a re-INVITE tracker) can be added meanwhile.
    let cancel_now: Option<Leg> = match state.call_actors.get_call_mut(call_id) {
        Some(mut call) => call
            .find_b_leg_by_branch_mut(&branch)
            .and_then(|(_, stashed)| {
                if stashed.pending_cancel {
                    stashed.pending_cancel = false;
                    Some(stashed.clone())
                } else {
                    None
                }
            }),
        None => Some(b_leg.clone()),
    };

    if let Some(leg) = cancel_now {
        debug!(
            call_id = %call_id,
            branch = %leg.branch,
            "B2BUA: a B-leg INVITE is owed a CANCEL as soon as it is stashed"
        );
        // Kept answerable, so whatever this INVITE draws is handled even though
        // the call may be gone. The INVITE has only just left and has drawn no
        // provisional, so the CANCEL itself waits for the first one (RFC 3261
        // §9.1), and then goes from the socket the INVITE left on: §9.1 puts
        // it on the INVITE's own hop, the flow's socket on a flow-pinned leg.
        state.call_actors.keep_answerable(std::iter::once(&leg));
        cancel_kept_branches(std::slice::from_ref(&leg), state);
    }

    Some(branch)
}

/// Apply 401/407 digest-retry edits to a previously sent B-leg INVITE.
///
/// Clones `original` and returns a copy with:
///   - `Via` replaced (carries the new client-transaction branch).
///   - `CSeq` bumped to `cseq` (RFC 3261 §22.2 — retry uses an incremented
///     sequence number within the same dialog).
///   - Both `Authorization` and `Proxy-Authorization` removed, then
///     `auth_header` (one of those two) added with `auth_value`.
///
/// Every other header — `Contact`, `Call-ID`, `From`, `To`, the Request-URI,
/// `User-Agent`, `P-Asserted-Identity`, the absence of `Record-Route`/`Route`,
/// and the (possibly rtpengine-anchored) SDP body — is preserved verbatim
/// from the prior B-leg INVITE. This is the core fix for the 401/407 retry
/// leak: the prior INVITE was already fully hygiene-processed by
/// [`b2bua_send_b_leg_invite`], so we must not rebuild from the raw A-leg
/// INVITE.
pub fn build_digest_retry_invite(
    original: &SipMessage,
    new_via: String,
    cseq: u32,
    auth_header: &str,
    auth_value: String,
) -> SipMessage {
    let mut retry = build_retry_invite(original, new_via, cseq);
    retry.headers.remove("Authorization");
    retry.headers.remove("Proxy-Authorization");
    retry.headers.add(auth_header, auth_value);
    retry
}

/// Retry a B-leg INVITE as a new transaction on the same leg: the INVITE siphon
/// sent, under a new Via and the next CSeq (RFC 3261 §8.1.3.5).
///
/// Everything else goes out again as it went out the first time, the SDP
/// included, so the retry keeps the hygiene the original had: header policy,
/// siphon's Contact, From topology hiding, and the SDP's `o=`/`s=` hiding,
/// attribute strip and `o=` version.
pub fn build_retry_invite(original: &SipMessage, new_via: String, cseq: u32) -> SipMessage {
    let mut retry = original.clone();
    retry.headers.set("Via", new_via);
    retry.headers.set("CSeq", format!("{cseq} INVITE"));
    retry
}

/// Spawn a [`LegActor`] for a B-leg and store its handle in the call.
///
/// The actor classifies inbound SIP messages into [`CallEvent`]s. Call this
/// after the leg is on the call, appended (`add_b_leg`) or superseding a failed
/// attempt in place (`replace_b_leg_on`, the 401/407 and 422 retries).
///
/// The handle goes to the slot of the leg carrying `b_leg`'s Via branch, found
/// under the lock that stores it. The call is not held while the actor is
/// spawned, and a leg added or taken off in between moves the positions: "the
/// last leg", or a position read before, would then hold another leg's actor.
pub fn spawn_b_leg_actor(call_id: &str, b_leg: &Leg, state: &DispatcherState) {
    let Some(event_tx) = state
        .call_actors
        .get_call(call_id)
        .and_then(|call| call.event_tx.clone())
    else {
        return;
    };
    let (actor, handle) = LegActor::new(b_leg.clone(), event_tx);
    tokio::spawn(actor.run());
    if let Some(mut call) = state.call_actors.get_call_mut(call_id) {
        if let Some(index) = call
            .find_b_leg_by_branch(&b_leg.branch)
            .map(|(index, _)| index)
        {
            call.set_b_leg_handle(index, handle);
        }
    }
}

/// Receive the next B-leg response classification from the shared per-call
/// event channel, discarding stale `CallEvent::Terminated` notifications.
///
/// Every [`LegActor`] emits `CallEvent::Terminated` as it falls out of its run
/// loop. A 401/407/422 outbound retry supersedes the failed B-leg in place
/// (`CallActorStore::replace_b_leg`), which drops the old leg's actor handle;
/// that actor then exits and pushes a `Terminated` onto the SHARED per-call
/// channel — the very channel the dispatcher block-recvs for each response's
/// classification.
///
/// `Terminated` is a lifecycle notification, never a response classification,
/// and nothing else consumes this channel. Taking one here as though it
/// classified the response just handed to the live actor desyncs the stream by
/// one: the next 200 OK then reads the previous 18x's `Provisional` event, so
/// the 2xx is misclassified as provisional — `set_winner` and the deferred
/// B-leg ACK are skipped, the trunk's 200 OK is never ACKed, and it retransmits
/// until the dialog collapses (BYE storm ~5 s after answer). Filtering
/// `Terminated` out restores the strict one-response/one-classification
/// invariant the caller relies on.
///
/// The caller block-recvs only after a successful `try_send` of the response to
/// the live actor, so exactly one non-`Terminated` classification event is
/// always forthcoming and this loop terminates.
/// How a B-leg response drives the B2BUA: an answer, a ringing indication, or a
/// failure.
#[derive(Debug, PartialEq, Eq)]
pub enum ResponseClass {
    Answered,
    Provisional,
    Failed,
}

/// Classify a B-leg response from its status code. `None` means "absorb" — a
/// `100 Trying` is hop-by-hop and drives nothing here.
///
/// Deliberately a pure function of the status line. This used to be decided by
/// the leg actor's `CallEvent`, which is delivered on a per-call channel shared
/// by every leg and is not guaranteed to describe the response being handled;
/// a 2xx read as its predecessor's `Provisional` skips `set_winner` and the
/// B-leg ACK, so the callee's 200 is never ACKed and it retransmits
/// until the dialog collapses.
pub fn classify_b_leg_response(status_code: u16) -> Option<ResponseClass> {
    if (200..300).contains(&status_code) {
        Some(ResponseClass::Answered)
    } else if (180..200).contains(&status_code) {
        Some(ResponseClass::Provisional)
    } else if status_code >= 300 {
        Some(ResponseClass::Failed)
    } else {
        None
    }
}

/// How long the caller waits for a leg actor's classification event.
///
/// The actor is in-process and handling a message it was just handed, so this
/// normally settles in microseconds. The bound is for when it never settles:
/// `LegActor::run` leaves its loop on `Cancel`/`Shutdown`, sends `Terminated`,
/// then drops its mailbox receiver, and a `try_send` landing in that window
/// succeeds but is never read. The only event that then arrives is that
/// `Terminated`, which the filter below skips — turning the one signal that
/// would have released this wait into a reason to keep waiting.
///
/// Unbounded, the caller is released only by the next B-leg response on the
/// call or by teardown dropping the last sender, so a pool worker can sit here
/// for the length of a call. Generous against a microsecond-scale normal case,
/// and short enough that losing it costs one response's classification.
const CLASSIFICATION_WAIT: std::time::Duration = std::time::Duration::from_millis(250);

/// Take the next classification event for a B-leg response, skipping a stale
/// `Terminated` from a superseded leg (a 401/407/422 retry replaces the leg,
/// and consuming its `Terminated` here would misclassify the real 200 OK as
/// provisional).
///
/// Returns `None` if no classification arrives within [`CLASSIFICATION_WAIT`];
/// the caller treats that the same as an absent actor and classifies from the
/// status code instead. Draining still matters — the actors emit events with
/// an awaiting `send` on a 64-deep channel, so a channel nobody drains parks
/// the actor — but draining is not worth a worker held for a whole call.
#[allow(clippy::disallowed_methods)] // blocking_recv only with no runtime (a unit test); block_on inside released
pub fn recv_b_leg_classification_event(
    rx: &mut tokio::sync::mpsc::Receiver<CallEvent>,
) -> Option<CallEvent> {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        // No runtime to time against (a unit test driving this directly):
        // keep the original unbounded behaviour rather than silently
        // changing what such a test exercises.
        loop {
            match rx.blocking_recv() {
                Some(CallEvent::Terminated { .. }) => continue,
                other => return other,
            }
        }
    };

    let deadline = tokio::time::Instant::now() + CLASSIFICATION_WAIT;
    // Released, not just blocked: this thread may be attached to the
    // interpreter (see `script::blocking::released`).
    crate::script::blocking::released(|| {
        handle.block_on(async {
            loop {
                match tokio::time::timeout_at(deadline, rx.recv()).await {
                    Ok(Some(CallEvent::Terminated { .. })) => continue,
                    Ok(other) => return other,
                    Err(_elapsed) => {
                        warn!(
                            wait = ?CLASSIFICATION_WAIT,
                            "B2BUA: no classification event from the B-leg actor within its \
                             window — classifying from the status code instead. The actor \
                             most likely exited between accepting the response and reading \
                             it; holding the worker any longer costs a whole call."
                        );
                        return None;
                    }
                }
            }
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{StoredCredentials, StoredSecret};
    use crate::gateway::{Algorithm, Destination, DispatcherGroup, DispatcherManager};

    fn credentials() -> StoredCredentials {
        StoredCredentials {
            username: "trunk1".to_string(),
            secret: StoredSecret::Password("secret123".to_string()),
        }
    }

    /// A destination configured as a hostname: it carries an `address_str` and
    /// is reached at whatever the prober last resolved it to.
    fn hostname_destination(with_auth: bool) -> Destination {
        let destination = Destination::new(
            "sip:gw1.carrier.example:5060".to_string(),
            "203.0.113.10:5060".parse().expect("test address"),
            Transport::Udp,
            1,
            1,
        )
        .with_address_str("gw1.carrier.example:5060".to_string());
        if with_auth {
            destination.with_credentials(credentials())
        } else {
            destination
        }
    }

    /// A destination configured as a bare `IP:port`: no `address_str`, so it is
    /// only findable by resolved address.
    fn address_destination() -> Destination {
        Destination::new(
            "sip:203.0.113.20:5060".to_string(),
            "203.0.113.20:5060".parse().expect("test address"),
            Transport::Udp,
            1,
            1,
        )
        .with_credentials(credentials())
    }

    fn manager_with(destinations: Vec<Destination>) -> DispatcherManager {
        let manager = DispatcherManager::new();
        manager.add_group(DispatcherGroup::new(
            "carriers".to_string(),
            Algorithm::Weighted,
            destinations,
        ));
        manager
    }

    fn address(text: &str) -> std::net::SocketAddr {
        text.parse().expect("test address")
    }

    fn found(lookup: GatewayCredentials) -> (String, Arc<StoredCredentials>) {
        match lookup {
            GatewayCredentials::Found { group, credentials } => (group, credentials),
            other => panic!("expected credentials, got {other:?}"),
        }
    }

    #[test]
    fn a_gateway_matched_by_hostname_supplies_its_credentials() {
        let manager = manager_with(vec![hostname_destination(true)]);

        let (group, credentials) = found(gateway_credentials(
            &manager,
            None,
            Some("gw1.carrier.example:5060"),
            address("203.0.113.10:5060"),
        ));

        assert_eq!(group, "carriers");
        assert_eq!(credentials.username, "trunk1");
    }

    #[test]
    fn a_gateway_matched_by_resolved_address_supplies_its_credentials() {
        // A bare IP:port destination carries no `address_str`, so the hostname
        // match cannot find it — the address match is what covers it.
        let manager = manager_with(vec![address_destination()]);

        let (_, credentials) = found(gateway_credentials(
            &manager,
            None,
            Some("203.0.113.20:5060"),
            address("203.0.113.20:5060"),
        ));

        assert_eq!(credentials.username, "trunk1");
    }

    #[test]
    fn a_gateway_without_credentials_supplies_none() {
        let manager = manager_with(vec![hostname_destination(false)]);

        assert!(matches!(
            gateway_credentials(
                &manager,
                None,
                Some("gw1.carrier.example:5060"),
                address("203.0.113.10:5060"),
            ),
            GatewayCredentials::None
        ));
    }

    /// Inside a dialog only the address the peer sends from picks the gateway:
    /// a Contact naming another trunk's host gets that trunk nothing.
    #[test]
    fn a_challenging_peer_is_matched_on_its_address_alone() {
        let manager = manager_with(vec![hostname_destination(true)]);
        let gateway = address("203.0.113.10:5060");
        let elsewhere = address("198.51.100.7:5060");

        found(gateway_credentials(&manager, None, None, gateway));
        assert!(matches!(
            gateway_credentials(&manager, None, None, elsewhere),
            GatewayCredentials::None
        ));
        // Where the Contact-host match would have found it.
        found(gateway_credentials(
            &manager,
            None,
            Some("gw1.carrier.example:5060"),
            elsewhere,
        ));
    }

    #[test]
    fn a_challenging_peer_at_a_gateway_without_credentials_gets_none() {
        let manager = manager_with(vec![hostname_destination(false)]);
        assert!(matches!(
            gateway_credentials(&manager, None, None, address("203.0.113.10:5060")),
            GatewayCredentials::None
        ));
    }

    #[test]
    fn a_destination_in_no_group_supplies_none() {
        let manager = manager_with(vec![hostname_destination(true)]);

        assert!(matches!(
            gateway_credentials(
                &manager,
                None,
                Some("elsewhere.example:5060"),
                address("198.51.100.7:5060"),
            ),
            GatewayCredentials::None
        ));
    }

    fn named(username: &str) -> StoredCredentials {
        StoredCredentials {
            username: username.to_string(),
            secret: StoredSecret::Password(format!("{username}-secret")),
        }
    }

    /// Two groups whose destinations are one carrier host, each with its own
    /// account on it.
    fn two_groups_on_one_host(first: Option<&str>, second: Option<&str>) -> DispatcherManager {
        let manager = DispatcherManager::new();
        for (name, username) in [("trunk-a", first), ("trunk-b", second)] {
            let destination = Destination::new(
                "sip:gw1.carrier.example:5060".to_string(),
                "203.0.113.10:5060".parse().expect("test address"),
                Transport::Udp,
                1,
                1,
            )
            .with_address_str("gw1.carrier.example:5060".to_string());
            let destination = match username {
                Some(username) => destination.with_credentials(named(username)),
                None => destination,
            };
            manager.add_group(DispatcherGroup::new(
                name.to_string(),
                Algorithm::Weighted,
                vec![destination],
            ));
        }
        manager
    }

    #[test]
    fn a_host_two_groups_share_with_different_accounts_answers_with_neither() {
        let manager = two_groups_on_one_host(Some("account-a"), Some("account-b"));
        let lookup = gateway_credentials(
            &manager,
            None,
            Some("gw1.carrier.example:5060"),
            address("203.0.113.10:5060"),
        );
        let GatewayCredentials::Ambiguous { mut groups } = lookup else {
            panic!("expected an ambiguous lookup, got {lookup:?}");
        };
        groups.sort();
        assert_eq!(groups, ["trunk-a", "trunk-b"]);
    }

    /// A peer challenging inside a dialog, at an address two groups share, is
    /// refused the same way as the next hop of a new leg.
    #[test]
    fn a_challenging_peer_two_groups_share_with_different_accounts_gets_neither() {
        let manager = two_groups_on_one_host(Some("account-a"), Some("account-b"));
        assert!(matches!(
            gateway_credentials(&manager, None, None, address("203.0.113.10:5060")),
            GatewayCredentials::Ambiguous { .. }
        ));
    }

    /// One group holding credentials and the other none is as ambiguous as two
    /// different accounts: the leg may belong to the group that has none.
    #[test]
    fn a_host_one_group_holds_credentials_for_and_one_not_answers_with_neither() {
        let manager = two_groups_on_one_host(Some("account-a"), None);
        assert!(matches!(
            gateway_credentials(
                &manager,
                None,
                Some("gw1.carrier.example:5060"),
                address("203.0.113.10:5060"),
            ),
            GatewayCredentials::Ambiguous { .. }
        ));
    }

    #[test]
    fn a_host_two_groups_share_with_one_account_answers_with_it() {
        let manager = two_groups_on_one_host(Some("account-a"), Some("account-a"));
        let (_, credentials) = found(gateway_credentials(
            &manager,
            None,
            Some("gw1.carrier.example:5060"),
            address("203.0.113.10:5060"),
        ));
        assert_eq!(credentials.username, "account-a");
    }

    #[test]
    fn a_named_group_picks_its_own_account_on_a_shared_host() {
        let manager = two_groups_on_one_host(Some("account-a"), Some("account-b"));
        for (group, username) in [("trunk-a", "account-a"), ("trunk-b", "account-b")] {
            let (matched, credentials) = found(gateway_credentials(
                &manager,
                Some(group),
                Some("gw1.carrier.example:5060"),
                address("203.0.113.10:5060"),
            ));
            assert_eq!(matched, group);
            assert_eq!(credentials.username, username);
            // A peer inside a dialog on that leg, by address alone.
            let (_, credentials) = found(gateway_credentials(
                &manager,
                Some(group),
                None,
                address("203.0.113.10:5060"),
            ));
            assert_eq!(credentials.username, username);
        }
    }

    #[test]
    fn a_named_group_without_the_host_supplies_none() {
        let manager = two_groups_on_one_host(Some("account-a"), Some("account-b"));
        assert!(matches!(
            gateway_credentials(
                &manager,
                Some("trunk-elsewhere"),
                Some("gw1.carrier.example:5060"),
                address("203.0.113.10:5060"),
            ),
            GatewayCredentials::None
        ));
    }

    #[test]
    fn credentials_never_reach_a_debug_log() {
        // `Destination` derives Debug and is logged; the secret must not be.
        let rendered = format!("{:?}", hostname_destination(true));
        assert!(!rendered.contains("secret123"), "{rendered}");
        assert!(rendered.contains("trunk1"), "the username is not a secret");
    }
}

/// A test-only seam in the window between a B-leg going on its call and its
/// INVITE leaving, where a response from a peer that answers within
/// microseconds is handled on another thread. Thread-local, so tests running in
/// parallel never see each other's hook.
#[cfg(test)]
pub(crate) mod before_send_hook {
    use crate::dispatcher::DispatcherState;
    use crate::sip::message::SipMessage;
    use std::cell::RefCell;

    type Hook = Box<dyn FnOnce(&SipMessage, &DispatcherState)>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = RefCell::new(None);
    }

    /// Run `hook` once, with the INVITE about to leave, on this thread's next
    /// B-leg send.
    pub(crate) fn set(hook: impl FnOnce(&SipMessage, &DispatcherState) + 'static) {
        HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
    }

    pub(super) fn run(invite: &SipMessage, state: &DispatcherState) {
        if let Some(hook) = HOOK.with(|slot| slot.borrow_mut().take()) {
            hook(invite, state);
        }
    }
}
