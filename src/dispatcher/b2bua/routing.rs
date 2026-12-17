//! Choosing where a B-leg goes, and what to try next when it fails.
//!
//! Gateway groups, the LCR route sequence, and the serial failover that
//! advances through carriers on reject or timeout. Each attempt is a fresh
//! B-leg dialog — reusing the Call-ID is the serial-fork footgun.

use crate::dispatcher::*;

/// Resolve a gateway group to a healthy member's next-hop URI (LCR carrier
/// pools). `None` when the group is unknown or entirely down — the caller skips
/// that carrier. The transport is baked into the URI so a TLS/TCP carrier pool
/// routes over the right protocol even if the configured URI omitted it.
pub fn b2bua_resolve_gateway_member(group: &str, state: &DispatcherState) -> Option<String> {
    state.gateway.as_ref()?.member_next_hop(group).ok()
}

/// Whether a carrier's failure `status` should trigger LCR failover to the next
/// carrier, per the effective reroute-cause set for the carrier currently in
/// flight: the active route's own set (from the API) > its gateway group's
/// override (`gateway.groups[].reroute_causes`) > the global set
/// (`lcr.reroute_causes`, else the built-in default). Some carriers don't play
/// nice with the standard codes, hence the per-gateway / per-route overrides.
pub fn b2bua_status_reroutes(call_id: &str, status: u16, state: &DispatcherState) -> bool {
    if let Some(route) = state.call_actors.active_route(call_id) {
        if !route.reroute_causes.is_empty() {
            return route.reroute_causes.contains(&status);
        }
        if let Some(group) = route.gateway_group.as_deref() {
            if let Some(manager) = state.gateway.as_ref() {
                let group_causes = manager.group_reroute_causes(group);
                if !group_causes.is_empty() {
                    return group_causes.contains(&status);
                }
            }
        }
    }
    crate::lcr::global_reroute_contains(status)
}

/// The per-route `headers` from an LCR answer that may be injected onto the
/// B-leg INVITE, with the dialog-defining headers filtered out.
///
/// The answer comes from an external routing backend, and the injection runs
/// last — after the header policy and the number policy — so an unfiltered
/// `From` in a route's `headers` overwrote the B-leg From *including its tag*.
/// That doesn't fail visibly: the INVITE goes out, and the damage surfaces
/// later as ACKs and BYEs that no longer match the dialog. `To`, `Call-ID`,
/// `CSeq`, `Via` and `Contact` are exposed the same way.
///
/// The names filtered here are exactly
/// [`crate::b2bua::header_policy::is_framework_auto`] — the set no header
/// policy is allowed to touch either, for the same reason. `Proxy-Authorization`
/// is deliberately *not* in that set and stays injectable, since a per-carrier
/// trunk credential is a legitimate use of this field.
///
/// A refused header is logged at warn naming the carrier and the header, so a
/// backend sending one finds out rather than debugging dropped mid-dialog
/// requests.
pub fn lcr_injectable_headers(route: &crate::lcr::Route, call_id: &str) -> Vec<(String, String)> {
    route
        .headers
        .iter()
        .filter(|(name, _)| {
            if crate::b2bua::header_policy::is_framework_auto(name) {
                warn!(
                    call_id = %call_id,
                    carrier = %route.carrier_id,
                    header = %name,
                    "LCR: refusing to inject a dialog header from a route, ignoring it",
                );
                return false;
            }
            true
        })
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect()
}

/// Re-apply a controller-issued `dial`'s shaping to an attempt built from the
/// stored A-leg INVITE.
///
/// That INVITE deliberately keeps the caller's own offer and own identity — a
/// failed dial still has to be answerable into voicemail, and the caller's own
/// 2xx has to echo its From — so an attempt built straight from it would
/// present the caller's extension to the trunk and hand the next phone the very
/// SDP the media profile exists to replace. `None` for every call that is not a
/// shaped control dial, which is every LCR and `route` attempt.
fn control_dial_shaping(
    call_id: &str,
    original_request: &SipMessage,
    state: &DispatcherState,
) -> Option<SipMessage> {
    let (from_header, offer) = state.call_actors.get_call(call_id).map(|call| {
        (
            call.control_dial_from_header.clone(),
            call.control_dial_offer.clone(),
        )
    })?;
    if from_header.is_none() && offer.is_none() {
        return None;
    }
    let mut shaped = original_request.clone();
    if let Some(from_header) = from_header {
        crate::sip::privacy::present_calling_identity(&mut shaped, from_header);
    }
    if let Some(offer) = offer {
        shaped
            .headers
            .set("Content-Length", offer.len().to_string());
        shaped.body = offer;
    }
    Some(shaped)
}

/// The inbound flow an INVITE arrived on, for `call.flow`.
///
/// Built straight off the transport frame, so the connection id is the accepted
/// socket the INVITE came in on — which is what makes `call.flow ==
/// contact.flow` an RFC 5626 connection-reuse test on a stream transport rather
/// than an address comparison.
pub fn py_flow_from_inbound(
    inbound: &crate::transport::InboundMessage,
) -> Option<crate::script::api::registrar::PyFlow> {
    Some(crate::script::api::registrar::PyFlow {
        transport: format!("{}", inbound.transport).to_ascii_lowercase(),
        source_addr: inbound.remote_addr,
        local_addr: inbound.local_addr,
        connection_id: inbound.connection_id.0,
        kind: crate::script::api::registrar::FlowKind::Inbound,
    })
}

/// The same flow, recovered from a leg's stored transport binding for the
/// handlers that run after the INVITE frame is gone (`on_answer`, `on_bye`,
/// `on_failure`, `on_cancel`, `on_refer`).
///
/// `local_addr` is only recorded for A-legs, so this yields `None` for a B-leg
/// — which is correct: `call.flow` describes how the caller reached siphon, and
/// a B-leg has no inbound flow to describe.
pub fn py_flow_from_leg(
    transport: &crate::b2bua::actor::TransportInfo,
) -> Option<crate::script::api::registrar::PyFlow> {
    Some(crate::script::api::registrar::PyFlow {
        transport: format!("{}", transport.transport).to_ascii_lowercase(),
        source_addr: transport.remote_addr,
        local_addr: transport.local_addr?,
        connection_id: transport.connection_id.0,
        kind: crate::script::api::registrar::FlowKind::Inbound,
    })
}

/// Build the B-leg R-URI for a carrier route.
///
/// In this order: the base is the route's `ruri` (else the A-leg R-URI); the
/// route's `destination` replaces the number; the route's number policy
/// reshapes that number to the policy's Request-URI format; the carrier's
/// `tech_prefix` is prepended to the shaped number. For a bare dialed-number
/// route (no `ruri`) dialed via a carrier next-hop, the R-URI host is then
/// pointed at the carrier so it sees itself as the target.
///
/// `number_policy` is the route's resolved policy
/// ([`b2bua_route_number_policy`]), the same one that shapes the identity
/// headers when the INVITE is built, so the dialled number cannot go out in one
/// shape while From and To carry another. It is applied here rather than there
/// because once `tech_prefix` is on, the userpart no longer parses as the
/// number the carrier is being asked to reach.
pub fn b2bua_carrier_ruri(
    route: &crate::lcr::Route,
    a_leg_ruri: &str,
    next_hop: Option<&str>,
    number_policy: Option<&crate::numbers::policy::NumberPolicy>,
) -> String {
    let base = route.ruri.as_deref().unwrap_or(a_leg_ruri);
    // Per-route destination beats the answer-level one; either replaces the
    // dialled number before anything else touches the R-URI.
    // The answer-level default was already resolved onto each route by
    // `LcrResponse::resolved_routes`, so per-route is the only level here.
    let destination = route
        .destination
        .as_deref()
        .map(lcr_destination_userpart)
        .filter(|value| !value.is_empty());

    let mut uri = match parse_uri_standalone(base) {
        Ok(uri) => uri,
        Err(_) => {
            // Unparseable base — best-effort string prefix so neither the
            // retarget nor the prefix is silently dropped. There is no parsed
            // userpart here for the number policy to shape.
            let base = match destination.as_deref() {
                Some(destination) => destination,
                None => base,
            };
            return match route.tech_prefix.as_deref().filter(|p| !p.is_empty()) {
                Some(prefix) => format!("{prefix}{base}"),
                None => base.to_string(),
            };
        }
    };

    // Retarget first (RFC 3261 §16.5), so tech_prefix prepends to the *new*
    // number and gateway-group selection is untouched — the whole point of
    // having this alongside `ruri`, which replaces the host too and so bypasses
    // member selection and health checking.
    if let Some(destination) = destination {
        uri.user = Some(destination);
    }

    // Shape the number before the prefix goes on, through the helper a transfer
    // shapes its target with, so a userpart that is not a number (`sip:alice@…`)
    // is left alone. Only the userpart is taken back; host and parameters stay
    // as the base wrote them.
    if let Some(policy) = number_policy {
        let shaped = crate::script::api::numbers::reformat_dial_target(&uri.to_string(), policy);
        if let Ok(shaped) = parse_uri_standalone(&shaped) {
            uri.user = shaped.user;
        }
    }

    if let Some(prefix) = route.tech_prefix.as_deref().filter(|p| !p.is_empty()) {
        let user = uri.user.clone().unwrap_or_default();
        uri.user = Some(format!("{prefix}{user}"));
    }
    if route.ruri.is_none() {
        if let Some(next_hop_uri) = next_hop.and_then(|nh| parse_uri_standalone(nh).ok()) {
            uri.host = next_hop_uri.host;
            uri.port = next_hop_uri.port;
        }
    }
    uri.to_string()
}

/// Replace the userpart of the URI inside a `name-addr` (or of a bare URI),
/// leaving the display name, the host, the port, every URI parameter and every
/// header parameter alone.
///
/// Used to align a retargeted call's To with its new destination. Returns the
/// input unchanged when it cannot be parsed, so a header siphon does not
/// understand is never corrupted.
pub fn rewrite_uri_userpart(value: &str, user: &str) -> String {
    match crate::sip::headers::nameaddr::NameAddr::parse(value) {
        Ok(mut entry) => {
            entry.uri.user = Some(user.to_string());
            entry.to_string()
        }
        Err(_) => value.to_string(),
    }
}

/// The number out of an LCR `destination`, which may be given as a bare number
/// (`"+12025550123"`) or as a full URI whose userpart is the number
/// (`"sip:+12025550123@carrier.net"`).
///
/// Only the userpart is ever taken: the host is siphon's to decide, from the
/// gateway group or the next-hop, so that a retarget can never route the call
/// somewhere the operator did not configure.
pub fn lcr_destination_userpart(destination: &str) -> String {
    match parse_uri_standalone(destination) {
        Ok(uri) => uri.user.unwrap_or_else(|| destination.to_string()),
        Err(_) => destination.to_string(),
    }
}

/// Outcome of one [`b2bua_advance_route`] pass.
pub struct RouteAdvance {
    /// Whether a carrier's INVITE actually reached the transport.
    pub dialed: bool,
    /// Carriers this pass burned **without dialling** — an unroutable one
    /// (gateway group unknown or entirely down, no explicit next-hop) or one
    /// whose INVITE could not be sent. Each is already on the call's attempt
    /// list; the caller fires `@b2bua.on_route_failure` for them.
    ///
    /// Returned rather than dispatched here because the hook re-locks the A-leg
    /// INVITE that every caller of this function is holding a guard on — the
    /// same reason the reject and ring-timeout paths already fire it *before*
    /// taking that guard. Firing it inline would deadlock the dispatcher.
    pub burned: Vec<(crate::lcr::Route, u16)>,
}

impl RouteAdvance {
    /// No carrier dialled and nothing burned — the queue was already empty, or
    /// the A-leg INVITE could not be locked.
    pub fn none() -> Self {
        Self {
            dialed: false,
            burned: Vec::new(),
        }
    }

    /// Whether this pass ended the sequence on carriers it could not dial: it
    /// burned at least one and dialled none, so every carrier that was left was
    /// undialable.
    ///
    /// The call then fails [`LCR_UNDIALED_STATUS`], whatever the carrier before
    /// them did. That carrier's own outcome is already on the attempt list, and
    /// the sequence did not end on it: it went on, and ran out on carriers
    /// siphon could not reach. So a carrier that rang and moved on anyway
    /// (`reroute_after_progress`) does not make it a `408`, and a carrier's
    /// relayed `503` does not become the `500` §16.7 step 6 sends upstream.
    pub fn ended_on_undialable(&self) -> bool {
        !self.dialed && !self.burned.is_empty()
    }
}

/// Status recorded against a carrier the sequence burned without dialling it,
/// and the status a call fails with when its sequence ends on such carriers
/// ([`RouteAdvance::ended_on_undialable`]).
///
/// siphon has no more specific code for either kind of undialable carrier (a
/// route with nothing to route it by, or an INVITE that could not be sent), and
/// `503` is what the A-leg already receives when no carrier at all is routable
/// (`503 No Route`), so an exhausted sequence hands the caller the same code
/// however it got there. The attempt's `dialed: false` is what says the carrier
/// never answered this — it is siphon's verdict on the route.
pub const LCR_UNDIALED_STATUS: u16 = 503;

/// The number policy an LCR route's attempt is shaped with: the route's own
/// `number_policy`, else `b2bua.default_number_policy`, else none. That is the
/// order `call.dial(number_policy=…)` resolves in, so a route that names no
/// policy gets what a script dial naming none gets.
///
/// Resolved once per attempt, before the carrier target is built, and that one
/// result shapes both the Request-URI ([`b2bua_carrier_ruri`]) and the identity
/// headers ([`b2bua_send_b_leg_invite`]).
///
/// A name the configuration does not define shapes nothing, the default
/// included: the routing backend asked for a specific shape, and putting a
/// different one on the wire would hide its typo behind a call that still goes
/// out. It is logged once per attempt, naming the carrier and the policy.
pub fn b2bua_route_number_policy(
    route: &crate::lcr::Route,
    numbers: &crate::script::api::numbers::NumberRuntime,
    call_id: &str,
) -> Option<Arc<crate::numbers::policy::NumberPolicy>> {
    match numbers.dial_policy(route.number_policy.as_deref()) {
        Ok(policy) => policy,
        Err(unknown) => {
            warn!(
                call_id = %call_id,
                carrier = %route.carrier_id,
                policy = %unknown.0,
                "LCR: unknown number_policy on route, leaving the dialled number and identity headers unshaped"
            );
            None
        }
    }
}

/// Dial the next routable carrier in a call's sequential-failover queue (LCR
/// `call.route(...)` or `fork(strategy="sequential")`).
///
/// Pops carriers off the pending queue until one resolves — a `gateway_group`
/// to a healthy member (skipping a group that is entirely down), an explicit
/// `next_hop`, or an `ruri` — then sends its B-leg INVITE (a **fresh** dialog:
/// `b2bua_send_b_leg_invite` mints a new Call-ID/From-tag/CSeq) and arms the
/// per-attempt answer deadline. [`RouteAdvance::dialed`] says whether a carrier
/// was dialled; it is `false` once the queue is exhausted. `original_request`
/// is the stored A-leg INVITE (its R-URI is the default dial target when a route
/// omits its own `ruri`); the caller passes the locked message so this never
/// re-locks it.
pub fn b2bua_advance_route(
    call_id: &str,
    original_request: &SipMessage,
    state: &DispatcherState,
) -> RouteAdvance {
    let numbers = crate::script::api::numbers::number_runtime();
    b2bua_advance_route_with_numbers(call_id, original_request, state, &numbers)
}

/// [`b2bua_advance_route`] with the number policies passed in rather than read
/// from the process-wide runtime, which is installed once per process (the
/// first installer wins) and so cannot give a test a policy set of its own.
pub fn b2bua_advance_route_with_numbers(
    call_id: &str,
    original_request: &SipMessage,
    state: &DispatcherState,
    numbers: &crate::script::api::numbers::NumberRuntime,
) -> RouteAdvance {
    // A controller-issued `dial` shaped its first attempt on a template of its
    // own; the attempts after it arrive here built from the stored A-leg
    // INVITE, so they have to be re-shaped or the hunt would change identity
    // and media path halfway down its target list.
    let shaped = control_dial_shaping(call_id, original_request, state);
    let original_request = shaped.as_ref().unwrap_or(original_request);
    // Behind an early answer siphon gave the caller, every attempt carries the
    // engine's far-leg offer, made afresh when an earlier callee's SDP took it.
    let behind_early_answer = match super::invite_for_dial(state, call_id, original_request) {
        Ok(invite) => invite,
        Err(reason) => {
            warn!(call_id = %call_id, %reason, "LCR: no route can be dialled behind the caller's early answer");
            return RouteAdvance {
                dialed: false,
                burned: Vec::new(),
            };
        }
    };
    let original_request = behind_early_answer.as_ref().unwrap_or(original_request);
    let send_socket_str = state.call_actors.route_send_socket(call_id);
    let send_socket = state.resolve_send_socket(send_socket_str.as_deref());
    let a_leg_ruri = match &original_request.start_line {
        StartLine::Request(request_line) => request_line.request_uri.to_string(),
        _ => String::new(),
    };
    let mut burned: Vec<(crate::lcr::Route, u16)> = Vec::new();
    loop {
        let route = match state.call_actors.take_next_route(call_id) {
            Some(route) => route,
            None => {
                return RouteAdvance {
                    dialed: false,
                    burned,
                }
            }
        };
        // Prefer a healthy gateway-group member; fall back to an explicit
        // next-hop. Warn (not silent) when the API named a group that siphon
        // doesn't know or that's entirely down, so a misconfig is visible; the
        // route is still usable if it carries an explicit next_hop / ruri.
        let group_member = route
            .gateway_group
            .as_deref()
            .and_then(|group| b2bua_resolve_gateway_member(group, state));
        // A `dial` target that named its group goes through that group or not
        // at all: its URI is a number at the carrier, not a host to fall back
        // to, and a leg sent there would answer no challenge as the group's
        // account. The attempt is burned like a carrier with nothing to dial.
        if route.gateway_group_required && group_member.is_none() {
            warn!(
                call_id = %call_id,
                carrier = %route.carrier_id,
                group = route.gateway_group.as_deref().unwrap_or_default(),
                "dial: gateway group unknown or all members down — target skipped",
            );
            b2bua_record_undialed_carrier(call_id, &route, &mut burned, state);
            continue;
        }
        if route.gateway_group.is_some() && group_member.is_none() {
            warn!(
                call_id = %call_id,
                carrier = %route.carrier_id,
                group = route.gateway_group.as_deref().unwrap_or_default(),
                "LCR: gateway group unknown or all members down — falling back to next_hop / skipping carrier",
            );
        }
        // A leg sent to a group member answers challenges with that group's
        // credentials alone; a leg on an explicit next_hop names no group. A
        // target's own credentials outrank either.
        let group = route
            .gateway_group
            .as_deref()
            .filter(|_| group_member.is_some());
        let leg_auth = crate::b2bua::leg_auth::LegAuth::new(group, route.credentials.clone());
        let next_hop = group_member.or_else(|| route.next_hop.clone());
        if next_hop.is_none() && route.ruri.is_none() {
            debug!(
                call_id = %call_id,
                carrier = %route.carrier_id,
                "LCR: carrier unroutable (group unknown/down, no next-hop), skipping",
            );
            // Burned, so it belongs on the attempt list: the sequence consumed
            // this carrier and the call took the consequence. Skipping it
            // silently left `route_attempts` unable to name every carrier the
            // call went through, which is the one thing that list is for.
            b2bua_record_undialed_carrier(call_id, &route, &mut burned, state);
            continue;
        }
        // The carrier's number shape, resolved before its target is built: the
        // one policy shapes the dialled number in the R-URI here and the
        // identity headers when the INVITE is built, so it has to exist first.
        let carrier_number_policy = b2bua_route_number_policy(&route, numbers, call_id);
        let target = b2bua_carrier_ruri(
            &route,
            &a_leg_ruri,
            next_hop.as_deref(),
            carrier_number_policy.as_deref(),
        );
        // The retarget number b2bua_carrier_ruri started from, so the To can be
        // aligned with it. Resolved here rather than re-derived from the target,
        // which by then carries the policy's shape and the tech prefix too; the
        // To gets the policy's shape when the identity headers are reshaped.
        let retarget = route
            .destination
            .as_deref()
            .map(lcr_destination_userpart)
            .filter(|value| !value.is_empty());
        let extra_headers = lcr_injectable_headers(&route, call_id);
        let timeout = route.timeout_secs.unwrap_or(30);
        // An unparseable presentation must not silently become "allowed": a
        // withheld call going out with the caller's real number is the failure
        // that matters here, so refuse the value loudly and present nothing
        // rather than guess.
        let caller_id_presentation = match route.caller_id_presentation.as_deref() {
            None => None,
            Some(value) => match crate::sip::privacy::CallerIdPresentation::parse(value) {
                Some(parsed) => Some(parsed),
                None => {
                    warn!(
                        call_id = %call_id,
                        carrier = %route.carrier_id,
                        caller_id_presentation = %value,
                        "LCR: unknown caller_id_presentation, treating the call as restricted",
                    );
                    Some(crate::sip::privacy::CallerIdPresentation::Restricted)
                }
            },
        };
        debug!(
            call_id = %call_id,
            carrier = %route.carrier_id,
            target = %target,
            next_hop = ?next_hop,
            "LCR: dialing carrier",
        );
        // A sequential `dial` target that named its own media profile is
        // offered that profile's allocation on this attempt alone.
        let offered = route_media_request(call_id, &route, original_request, state);
        let original_request = offered.as_ref().unwrap_or(original_request);
        // A sequential `dial` target that named its own identity presents it
        // on this attempt alone, over the dial's.
        let presented = route.presented_from.as_ref().map(|from| {
            let mut own = original_request.clone();
            crate::sip::privacy::present_calling_identity(&mut own, from.clone());
            own
        });
        let sent = b2bua_send_b_leg_invite(
            call_id,
            &target,
            next_hop.as_deref(),
            None,
            &route.route,
            send_socket.as_ref(),
            None,
            presented.as_ref().unwrap_or(original_request),
            carrier_number_policy.as_deref(),
            retarget.as_deref(),
            route.caller_id.as_deref(),
            caller_id_presentation,
            route.from_host.as_deref(),
            route.presented_to.as_deref(),
            route.contact_host.as_deref(),
            route.contact_user.as_deref(),
            route.verify_server,
            route.session_modification,
            &extra_headers,
            !route.route.is_empty() && !route.named_route,
            &leg_auth,
            state,
        );
        if !sent {
            // The INVITE never left the box (unresolvable destination, dead
            // egress). Arming the answer deadline here would sit on the caller
            // for this carrier's whole ring timeout and then charge the carrier
            // a 408 for a packet it never received. Burn it and take the next
            // one now — the failure is already known.
            b2bua_record_undialed_carrier(call_id, &route, &mut burned, state);
            continue;
        }
        // Charging: the call is on this carrier from here. Stamped at the dial
        // rather than at the answer so every record after it names the carrier
        // the call was actually on — a re-authorization firing while it rings,
        // and the CCR-TERMINATION of a call that never answers at all, which is
        // most of them (a caller cancelling during ringing is the single largest
        // class). The answer path stamps again, last write wins, so an answered
        // call still names the carrier that answered.
        //
        // After the `!sent` burn, not before: a carrier that never reached the
        // wire is not one the call was on, which is also what keeps the AVP
        // consistent with `dialed` on the CDR's `lcr_attempts`.
        ro_stamp_dialed_carrier(state, call_id, &route.carrier_id);
        set_b2bua_answer_deadline(call_id, timeout, state);
        return RouteAdvance {
            dialed: true,
            burned,
        };
    }
}

/// Record the failure of the carrier in flight, which was dialled, and fire
/// `@b2bua.on_route_failure` for it.
///
/// Every dialled carrier that fails goes onto the attempt list here, once,
/// whether it failed with a final response or rang out (a ring timeout is
/// recorded as `408`, the code the attempt effectively ended on). That is what
/// keeps `call.route_attempts`, the CDR's `lcr_attempts` and the hook in step.
/// Both callers run it before the attempt's transaction is ended on the wire,
/// by its ACK or its CANCEL, and before the sequence advances or the call
/// concludes, so a `@b2bua.on_failure` that ends the call on this carrier
/// already finds it on `call.route_attempts`.
///
/// **Call this only once the A-leg INVITE guard is released** — the handler
/// re-locks it (see [`RouteAdvance::burned`]).
pub fn b2bua_record_carrier_failure(
    call_id: &str,
    status_code: u16,
    a_leg: &crate::b2bua::actor::Leg,
    a_leg_invite: Option<&Arc<Mutex<SipMessage>>>,
    state: &DispatcherState,
) {
    let failed_route = state.call_actors.active_route(call_id);
    // A carrier failing is an operational event, so it is logged at info: an
    // answered call that burned a carrier on the way has to leave something to
    // alert on or trend.
    if let Some(attempt) = state.call_actors.record_route_failure(call_id, status_code) {
        info!(
            call_id = %call_id,
            carrier = %attempt.carrier_id,
            status = status_code,
            elapsed_ms = attempt.elapsed_ms,
            "LCR: carrier attempt failed"
        );
    }
    if let Some(route) = &failed_route {
        b2bua_dispatch_route_failure(call_id, route, status_code, a_leg, a_leg_invite, state);
    }
}

/// Record a carrier burned without ever being dialled, and queue it for the
/// `@b2bua.on_route_failure` notification its caller will fire.
///
/// Both halves matter: the attempt list is what `call.route_attempts`, the CDR's
/// `lcr_attempts` and the hook all read, and the commitment is that the three
/// never disagree about which carriers a sequence went through.
pub fn b2bua_record_undialed_carrier(
    call_id: &str,
    route: &crate::lcr::Route,
    burned: &mut Vec<(crate::lcr::Route, u16)>,
    state: &DispatcherState,
) {
    if let Some(attempt) = state
        .call_actors
        .record_route_undialed(call_id, LCR_UNDIALED_STATUS)
    {
        info!(
            call_id = %call_id,
            carrier = %attempt.carrier_id,
            status = attempt.status,
            "LCR: carrier burned without dialling — advancing immediately (the carrier never saw this call)"
        );
    }
    burned.push((route.clone(), LCR_UNDIALED_STATUS));
}

/// Fire `@b2bua.on_route_failure` for every carrier a [`RouteAdvance`] burned.
///
/// **Call this only once the A-leg INVITE guard is released** — the handler
/// re-locks it (see [`RouteAdvance::burned`]).
pub fn b2bua_dispatch_burned_routes(
    call_id: &str,
    burned: &[(crate::lcr::Route, u16)],
    state: &DispatcherState,
) {
    if burned.is_empty() {
        return;
    }
    let Some((a_leg, a_leg_invite)) = state
        .call_actors
        .get_call(call_id)
        .map(|call| (call.a_leg.clone(), call.a_leg_invite.clone()))
    else {
        return;
    };
    for (route, status) in burned {
        b2bua_dispatch_route_failure(
            call_id,
            route,
            *status,
            &a_leg,
            a_leg_invite.as_ref(),
            state,
        );
    }
}

#[cfg(test)]
mod tests {
    use crate::registrar::{Contact, ContactKind};
    use crate::script::api::registrar::PyContact;
    use crate::sip::uri::SipUri;
    use crate::transport::{ConnectionId, InboundMessage, Transport};

    /// RFC 5626 connection reuse is written `call.flow == contact.flow`, and a
    /// `Flow`'s transport is part of its equality *and* its hash. So the
    /// REGISTER-time derivation (`Contact::flow`) and the request-time one
    /// ([`py_flow_from_inbound`](super::py_flow_from_inbound)) have to agree —
    /// and both must keep naming the **hop**.
    ///
    /// Behind a TLS-terminating front the client's transport differs from the
    /// hop, so letting either side pick the client's transport up instead would
    /// silently stop the two matching, breaking connection reuse for exactly the
    /// WebSocket UEs that have no other way back (RFC 7118 §5).
    #[test]
    fn a_proxied_binding_still_matches_a_request_on_the_same_connection() {
        let local_addr: std::net::SocketAddr = "127.0.0.1:443".parse().expect("listener address");
        let source_addr: std::net::SocketAddr = "192.0.2.10:51234".parse().expect("UE address");
        let connection_id = 0xc0ffee_u64;

        // The binding as the registrar stored it for a UE that reached a
        // WSS-terminating front and arrived here as plain WS.
        let contact = Contact {
            uri: SipUri::new("192.0.2.10".to_string()).with_user("alice".to_string()),
            q: 1.0,
            registered_at: std::time::Instant::now(),
            expires_secs: 3600,
            call_id: "edge-tls".into(),
            cseq: 1,
            source_addr: Some(source_addr),
            source_transport: Some(Transport::WebSocket),
            client_transport: Some(Transport::WebSocketSecure),
            sip_instance: None,
            reg_id: None,
            path: Box::default(),
            pending: false,
            instance: None,
            flow_token: None,
            inbound_local_addr: Some(local_addr),
            inbound_connection_id: Some(connection_id),
            params: Vec::new(),
            kind: ContactKind::Ue,
            auth_user: None,
        };
        let binding_flow = PyContact::from_rust_contact(&contact)
            .flow()
            .expect("a stream binding with a captured flow has one");

        // A later request over that same accepted connection, via the same front.
        let inbound = InboundMessage {
            connection_id: ConnectionId(connection_id),
            transport: Transport::WebSocket,
            client_transport: Some(Transport::WebSocketSecure),
            local_addr,
            remote_addr: source_addr,
            data: bytes::Bytes::new(),
        };
        let request_flow =
            super::py_flow_from_inbound(&inbound).expect("an inbound message always yields a flow");

        assert_eq!(
            binding_flow.transport, "ws",
            "the binding's flow names the hop, not the client's transport at the front"
        );
        assert_eq!(
            request_flow.transport, "ws",
            "the request's flow names the hop too, or the two can never match"
        );
        assert_eq!(
            binding_flow, request_flow,
            "call.flow == contact.flow must still hold behind a front"
        );
    }
}
