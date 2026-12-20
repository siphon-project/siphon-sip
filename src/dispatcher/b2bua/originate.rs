//! Calls siphon places itself, with no A-leg INVITE behind them
//! (`b2bua.originate()`), and the responses they get back.
use super::originate_progress as progress;
use crate::dispatcher::*;

// ---------------------------------------------------------------------------
// originate — a call siphon places itself (no inbound INVITE)
// ---------------------------------------------------------------------------

/// The media plan of an [`OriginateParams`] — how the originated INVITE gets an
/// offer/answer. There is deliberately no "neither" variant: an INVITE with no
/// offer and no plan to answer the callee's would leave a 2xx un-answerable
/// (RFC 3261 §13.2.2.4 requires the answer in the ACK when the INVITE carried
/// no offer), i.e. a connected call with no media.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OriginateMedia {
    /// The controller supplied the body; it rides on the INVITE verbatim under
    /// `content_type`, and the callee's answer arrives in the 2xx (RFC 3264 §5).
    /// Works on every media backend, and on none at all.
    ///
    /// `content_type` is `application/sdp` for a plain offer, or a `multipart/*`
    /// carrying the offer as one of its parts (RFC 5621 §3) — beside ISUP on a
    /// SIP-I trunk, a PIDF-LO location object, an operator-specific document.
    /// Either way the body has to carry an SDP offer, and
    /// [`build_originate_invite`] refuses one that does not: a callee that reads
    /// the INVITE as offerless offers in its own 2xx, and this plan has nothing
    /// to answer that with (RFC 3261 §13.2.2.4).
    Offer {
        /// The bytes carried on the INVITE.
        body: Vec<u8>,
        /// The `Content-Type` they are carried under.
        content_type: String,
    },
    /// siphon anchors the leg on the configured media backend: the INVITE goes
    /// out **offerless**, the callee's 2xx carries the offer, and siphon answers
    /// it locally (`answer_local`) with the answer riding on the ACK — RFC 3261
    /// §13.2.2.4 / RFC 3264 §5, the delayed-offer half of RFC 3725's 3PCC flows.
    /// The resulting media session is keyed on this leg's SIP Call-ID, so every
    /// media verb (`play` / `dtmf` / `hold` / `stream_start`) resolves against it
    /// exactly as it does for an inbound-anchored channel.
    Anchor {
        /// Media profile whose `answer` flags the local anchor uses.
        profile: String,
        /// Per-call WebSocket bridge URI (templated), overriding the profile's.
        ws_uri: Option<String>,
        /// The INVITE carries the engine's own offer (`offer_local`, the
        /// `originate` verb's `offer: "early"`), and the callee answers it in
        /// its 2xx (RFC 3264 §5), for a peer that refuses an INVITE without
        /// SDP. The leg is anchored the same as an offerless one once the
        /// answer completes the offer. `false` sends the INVITE offerless.
        engine_offer: bool,
    },
}

/// Everything an [`b2bua_originate_prepare`] needs. Every field is applied to
/// the INVITE that goes on the wire — none is decorative.
#[derive(Debug, Clone)]
pub struct OriginateParams {
    /// Called party — the Request-URI and the To URI (RFC 3261 §8.1.1.1/§8.1.1.2).
    pub to: String,
    /// Optional To display name.
    pub to_display: Option<String>,
    /// Calling identity — the From URI (RFC 3261 §8.1.1.3). Defaults to
    /// `sip:<advertised-host>` when absent.
    pub from: Option<String>,
    /// Optional From display name.
    pub from_display: Option<String>,
    /// Route the INVITE here instead of resolving the Request-URI — the R-URI
    /// still carries the called party's shape (IMS edge / trunk steering).
    pub next_hop: Option<String>,
    /// `P-Asserted-Identity` for a trusted next hop (RFC 3325 §9.1).
    pub p_asserted_identity: Option<String>,
    /// Calling-identity presentation (RFC 3323 §4.1 / TS 24.607). `Restricted`
    /// anonymises From and asserts `Privacy: id`, keeping the real identity in
    /// `P-Asserted-Identity` for the trusted next hop.
    pub privacy: Option<crate::sip::privacy::CallerIdPresentation>,
    /// Arbitrary custom headers, applied last.
    pub headers: Vec<(String, String)>,
    /// Ring timeout in seconds; `0` disables it (the orphan sweep stays the
    /// backstop). The call is CANCELled (RFC 3261 §9.1) when it elapses.
    pub timeout_secs: u32,
    /// The media plan.
    pub media: OriginateMedia,
    /// The RFC 4028 session timer the script set on the originate, over the
    /// `session_timer:` block. `None` runs the configured one, if any.
    pub session_timer: Option<crate::b2bua::session_timer::SessionTimerSetting>,
}

/// Where an originate goes when it rings a registered contact rather than a
/// URI siphon resolves itself: the contact it rings, the flow the phone
/// registered over and the route set its Path names.
///
/// Kept apart from [`OriginateParams`], which is part of the published API and
/// is built field by field: a field added there would break every embedder
/// that builds one. This is crate-internal, reached through
/// [`prepare_originate_routed`].
#[derive(Debug, Clone, Default)]
pub struct OriginateRoute {
    /// The Request-URI: the registered contact. `None` rings
    /// [`OriginateParams::to`], which then names the call's R-URI and its To.
    /// When set, `to` stays the To (the AoR the phone registered) and this is
    /// where the INVITE is addressed (RFC 3261 §8.1.1.1, §10.3 retargeting).
    pub request_uri: Option<String>,
    /// The flow the phone registered over (RFC 5626 §5.3). A phone behind NAT
    /// on TCP, TLS or WSS is reachable on that connection alone.
    pub flow: Option<crate::script::api::registrar::PyFlow>,
    /// The route set the binding's Path names (RFC 3327 §5.3), carried as the
    /// INVITE's Route headers; its topmost entry is the next hop. Outranks the
    /// flow, as for a dialled B-leg.
    pub route: Vec<String>,
    /// Rewrite the host of [`OriginateParams::from`] to the address siphon
    /// advertises on the leg's transport (see [`DialTarget::hide_from_host`]).
    /// Settled here rather than by the caller because that address is only
    /// known once the leg's destination has resolved to a transport.
    pub hide_from_host: bool,
    /// Host siphon presents in its own `Contact` on this leg, in place of the
    /// address it advertises on the leg's transport (see
    /// [`DialTarget::contact_host`]). Kept as the leg's dialog local Contact,
    /// so every in-dialog request siphon sends on the leg presents it too.
    pub contact_host: Option<String>,
    /// User part of siphon's own `Contact` on this leg ([`DialTarget::contact_user`]).
    pub contact_user: Option<String>,
    /// Offer the leg in its INVITE (`offer: "early"` on a bridging dial):
    /// the caller it is offered from. The leg's anchor profile shapes the
    /// offer, made on an engine allocation of the leg's own
    /// ([`allocate_leg_offer`]), and the callee answers in its 2xx. `None`
    /// sends an anchored originate offerless, as ever.
    pub early_offer: Option<LegOfferCaller>,
    /// Server verification on a new TLS connection for this leg (see
    /// [`DialTarget::verify_server`]). Wins over the gateway the leg routes to
    /// and over `tls.verify_server`; `None` leaves it to them.
    pub verify_server: Option<bool>,
    /// The `originate` verb's `media_flags`: overrides of the anchor profile's
    /// processing settings for this call, merged over its answer half when the
    /// callee's 2xx is answered. Only an offerless [`OriginateMedia::Anchor`]
    /// takes them; anything else is refused rather than placed without them.
    pub media_flags: Option<crate::rtpengine::media_flags::MediaFlags>,
    /// Whether the callee may be sent a re-INVITE or UPDATE (the verb's
    /// `session_modification`); `None` takes the default of the gateway group
    /// the leg routes to (see `session_modification_bar`).
    pub session_modification: Option<crate::b2bua::session_modification::SessionModification>,
    /// The gateway group the leg routes through and any credentials of its
    /// own: what answers the callee's 401/407 on this leg alone.
    pub auth: crate::b2bua::leg_auth::LegAuth,
}

/// Why an originate was refused. Each variant maps to its own control-plane
/// error code — a caller must be able to tell "your URI is wrong" from "no
/// route" from "this backend cannot do that".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OriginateError {
    /// The dispatcher is not running (headless / shutting down).
    Unavailable(String),
    /// A supplied URI did not parse.
    InvalidUri {
        /// Which argument.
        field: &'static str,
        /// Parser detail.
        detail: String,
    },
    /// No wire destination could be resolved for the target / next hop.
    Unroutable(String),
    /// The configured backend cannot serve the requested media plan.
    Unsupported(String),
    /// An early offer the engine makes itself (`engine_offer`) was asked of a
    /// deployment with no media backend, or of an engine that does not list
    /// `offer_local`.
    OfferLocalUnsupported(String),
    /// The supplied body is not one an INVITE can carry an offer in: a
    /// `Content-Type` naming neither SDP nor a multipart carrying it, a
    /// multipart body that does not parse, or one with no SDP part in it.
    InvalidBody(String),
    /// The INVITE could not be built (should not happen; surfaced, never panicked).
    BuildFailed(String),
}

impl std::fmt::Display for OriginateError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OriginateError::Unavailable(detail) => write!(formatter, "{detail}"),
            OriginateError::InvalidUri { field, detail } => {
                write!(formatter, "invalid {field}: {detail}")
            }
            OriginateError::Unroutable(detail) => write!(formatter, "{detail}"),
            OriginateError::Unsupported(detail) => write!(formatter, "{detail}"),
            OriginateError::OfferLocalUnsupported(detail) => write!(formatter, "{detail}"),
            OriginateError::InvalidBody(detail) => write!(formatter, "{detail}"),
            OriginateError::BuildFailed(detail) => write!(formatter, "{detail}"),
        }
    }
}

/// A staged originate: the call exists in the store and is addressable, but its
/// INVITE has **not** left the socket yet.
///
/// The two-phase split exists so the control plane can register the channel
/// under the caller-supplied id *before* anything is on the wire. Dialing first
/// would open a window where a fast callee's `180`/`200` arrives with no channel
/// registered and its event is dropped on the floor — an outcome the controller
/// could never recover from, since a missed `answered` looks identical to a call
/// that never answered.
#[derive(Debug)]
pub struct PreparedOriginate {
    /// The internal `CallActor` id.
    pub internal_call_id: String,
    /// The originated leg's SIP Call-ID (CDR / HEP / media-session join key).
    pub sip_call_id: String,
    /// Our From-tag on the originated dialog.
    pub from_tag: String,
    pub invite: SipMessage,
    pub destination: SocketAddr,
    pub transport: Transport,
    /// The routed host a new TLS connection presents and verifies.
    pub tls_server_name: Option<String>,
    /// The routed destination's own server verification setting (a gateway's
    /// `verify_server`); `None` follows `tls.verify_server`.
    pub verify_server: Option<bool>,
    pub timeout_secs: u32,
}

/// Stage a call siphon places: build the INVITE, create the `CallActor` whose
/// A-leg is the outbound (UAC) dialog, and index the INVITE's branch so its
/// responses reach [`handle_originated_call_response`]. Nothing is sent — call
/// [`b2bua_originate_dial`] to put it on the wire.
pub fn b2bua_originate_prepare(
    params: OriginateParams,
) -> Result<PreparedOriginate, OriginateError> {
    let Some(control) = B2BUA_CONTROL.get() else {
        return Err(OriginateError::Unavailable(
            "b2bua is not running — nothing to originate from".to_string(),
        ));
    };
    prepare_originate(&control.state, params)
}

/// [`b2bua_originate_prepare`] on the dispatcher the caller already holds, which
/// is what lets a test stage an originate: the control handle is set once per
/// process, and tests elsewhere rely on it being absent.
pub fn prepare_originate(
    state: &DispatcherState,
    params: OriginateParams,
) -> Result<PreparedOriginate, OriginateError> {
    prepare_originate_routed(state, params, &OriginateRoute::default())
}

/// [`b2bua_originate`] placed as `route` says: its route set (RFC 3261
/// §8.1.2) is carried as the INVITE's Route headers, and its CANCEL and the ACK of a
/// failure copy them (§9.1, §17.1.1.3). With no `next_hop` the INVITE goes to
/// the topmost entry (§16.6 step 6). What an application server needs to hand
/// a request it originates to its S-CSCF with the session case in the Route
/// entry (TS 24.229 §5.7.3), which steering the INVITE there cannot say. Its
/// `session_modification` bars or allows re-INVITEs and UPDATEs toward the
/// callee (`b2bua.originate(session_modification=…)`), and its `gateway_group`
/// sends it through a member of that group, as its account
/// (`b2bua.originate(gateway_group=…)`).
pub fn b2bua_originate_with_route(
    params: OriginateParams,
    (route, session_modification): (
        Vec<String>,
        Option<crate::b2bua::session_modification::SessionModification>,
    ),
    gateway_group: Option<&str>,
) -> Result<PreparedOriginate, OriginateError> {
    let route = OriginateRoute {
        route,
        session_modification,
        auth: super::dial_gateway_group::leg_auth(gateway_group, None),
        ..OriginateRoute::default()
    };
    let Some(control) = B2BUA_CONTROL.get() else {
        return Err(OriginateError::Unavailable(
            "b2bua is not running — nothing to originate from".to_string(),
        ));
    };
    dial_in_process(prepare_originate_routed(&control.state, params, &route)?)
}

/// Dial an originate staged for the in-process `b2bua.originate()` surface.
/// Marked as the script's first, while its INVITE is still unsent, so that
/// every provisional it draws runs `@b2bua.on_originate_progress`.
fn dial_in_process(prepared: PreparedOriginate) -> Result<PreparedOriginate, OriginateError> {
    if let Some(control) = B2BUA_CONTROL.get() {
        let calls = &control.state.call_actors;
        calls.mark_script_originated(&prepared.internal_call_id);
    }
    if !b2bua_originate_dial(&prepared) {
        return Err(OriginateError::Unavailable(
            "originate was staged but the call vanished or the transport refused its INVITE"
                .to_string(),
        ));
    }
    Ok(prepared)
}

/// [`prepare_originate`] with a pre-loaded route set, on the dispatcher the
/// caller already holds (see [`b2bua_originate_with_route`]).
#[cfg(test)]
pub fn prepare_originate_with_route(
    state: &DispatcherState,
    params: OriginateParams,
    route: Vec<String>,
) -> Result<PreparedOriginate, OriginateError> {
    prepare_originate_routed(
        state,
        params,
        &OriginateRoute {
            route,
            ..OriginateRoute::default()
        },
    )
}

/// [`prepare_originate`] to a registered contact: the INVITE is addressed to
/// `route.request_uri`, carries `route.route` as its Route headers and goes
/// over `route.flow`, resolved exactly as a dialled B-leg is
/// ([`resolve_leg_destination`]).
pub fn prepare_originate_routed(
    state: &DispatcherState,
    mut params: OriginateParams,
    route: &OriginateRoute,
) -> Result<PreparedOriginate, OriginateError> {
    // Through a gateway group: to a member of it, never its URI's host.
    super::dial_gateway_group::originate_through_group(&mut params, route, state)?;
    let (request_uri, request_uri_field) = match route.request_uri.as_deref() {
        Some(contact) => (contact, "contact"),
        None => (params.to.as_str(), "to"),
    };
    let target_uri =
        parse_uri_standalone(request_uri).map_err(|error| OriginateError::InvalidUri {
            field: request_uri_field,
            detail: error.to_string(),
        })?;
    for (field, value) in [
        ("to", route.request_uri.as_ref().map(|_| params.to.as_str())),
        ("from", params.from.as_deref()),
        ("next_hop", params.next_hop.as_deref()),
        ("p_asserted_identity", params.p_asserted_identity.as_deref()),
    ] {
        if let Some(value) = value {
            parse_uri_standalone(value).map_err(|error| OriginateError::InvalidUri {
                field,
                detail: error.to_string(),
            })?;
        }
    }
    let (contact_host, contact_user) = super::contact_user::checked_originate_contact(route)?;

    // Validate the media plan against the *configured* backend before anything
    // is created: a plan this deployment cannot serve must fail visibly at the
    // command, never as a connected call with no audio.
    if let OriginateMedia::Anchor {
        engine_offer: true, ..
    } = &params.media
    {
        super::originate_engine_offer::check_engine_offer(state)?;
        if route.early_offer.is_some() {
            return Err(OriginateError::Unsupported(
                "a leg offers either its caller's media or the engine's own, not both".to_string(),
            ));
        }
    }
    if let OriginateMedia::Anchor { profile, .. } = &params.media {
        originate_validate_anchor(profile, state)?;
    }
    // Per-call flags shape the local answer to the callee's 2xx offer. An
    // offer the controller supplied gets no local answer, and an early offer
    // is made from the profile's offer half, whose step carries a name only:
    // either would place the call with the flags silently unapplied.
    if route.media_flags.is_some() {
        if !matches!(params.media, OriginateMedia::Anchor { .. }) {
            return Err(OriginateError::Unsupported(
                "media_flags shape the media siphon anchors, and this originate carries an \
                 offer of its own"
                    .to_string(),
            ));
        }
        if route.early_offer.is_some() {
            return Err(OriginateError::Unsupported(
                "media_flags apply to an offerless anchor, not to a leg offered early".to_string(),
            ));
        }
    }

    // Resolve the wire destination. `next_hop` steers egress without touching
    // the R-URI (the called party's shape is preserved on the wire) — the same
    // split `call.dial(next_hop=…)` and `proxy.send_request(next_hop=…)` make.
    // A registered contact goes over its Path, or else its flow, exactly as a
    // dialled B-leg does.
    let LegDestination {
        flow,
        routing_uri,
        destination,
        transport,
        server_name: tls_server_name,
        verify_server,
    } = resolve_leg_destination_through(
        request_uri,
        params.next_hop.as_deref(),
        route.flow.as_ref(),
        &route.route,
        route.auth.gateway_group.as_deref(),
        &state.dns_resolver,
    )
    .map_err(|error| OriginateError::Unroutable(error.to_string()))?;
    // A flow's socket, else the listener a gateway group's `listener` pins a
    // call to its destination to, kept for the dialog as a dialled leg keeps it.
    let flow_local_addr = flow.map(|flow| flow.local_addr).or_else(|| {
        let pin = super::gateway_listener::gateway_group_socket(
            "originate",
            &routing_uri,
            destination,
            transport,
            route.auth.gateway_group.as_deref(),
            state,
        )?;
        super::gateway_listener::dialog_socket(&pin, destination, transport, state)
    });

    // Topology hiding, with the host a dialled B-leg masks its From with: the
    // transport's advertised address, not the flow's socket.
    if route.hide_from_host {
        if let Some(from) = params.from.as_mut() {
            *from = crate::b2bua::actor::rewrite_uri_host(from, &state.via_host(&transport));
        }
    }

    let sip_call_id = crate::b2bua::actor::generate_call_id();
    let from_tag = crate::b2bua::actor::generate_tag();
    let branch = TransactionKey::generate_branch();
    // The socket the INVITE leaves from is the one it advertises, Via and
    // Contact alike, or the phone answers somewhere siphon is not listening on
    // its flow. A wildcard listener's flow names that socket's advertised
    // identity, never `0.0.0.0` (see `pinned_sent_by`).
    let (via_host, via_port) = b_leg_sent_by(flow_local_addr, destination, state, &transport);

    // A `contact_host` replaces the Contact's host alone and a `contact_user`
    // adds a user part: the port and transport stay the socket's, so the
    // phone's in-dialog requests still reach it.
    let contact = build_b_leg_contact(
        contact_host.as_deref().unwrap_or(&via_host),
        via_port,
        transport,
        contact_user.as_deref(),
        None,
    );
    let identity = state.identity.load();
    let allow = allow_toward(state, || Some(destination.ip()));
    let (session_modification, timer_off) = super::originated_session_modification(
        state,
        route.session_modification,
        route.auth.gateway_group.as_deref(),
        (&routing_uri, destination),
        params.session_timer.as_ref(),
    );
    let mut invite = build_originate_invite(
        &params,
        target_uri,
        OriginateIdentity {
            sip_call_id: &sip_call_id,
            from_tag: &from_tag,
            branch: &branch,
            via_host: &via_host,
            via_port,
            transport,
            contact: &contact,
            user_agent: identity
                .user_agent
                .as_deref()
                .or(identity.server.as_deref()),
            allow: allow_value(&allow),
        },
        session_timer_policy_for(state, params.session_timer.as_ref()).filter(|_| !timer_off),
    )?;
    if timer_off {
        super::withdraw_session_timer(&mut invite.headers);
    }
    // The binding's Path, as the route set the INVITE carries (RFC 3261
    // §8.1.2, RFC 3327 §5.3). Its CANCEL copies it (§9.1).
    if !route.route.is_empty() {
        invite.headers.set_all("Route", route.route.clone());
    }
    // An early offer is the last thing that can refuse the originate, so an
    // allocation is never left behind by a refusal after it. From here it is
    // the leg's media session, which every teardown of the leg deletes.
    let early_offer = match (&route.early_offer, &params.media) {
        (None, _) => None,
        (Some(caller), OriginateMedia::Anchor { profile, .. }) => {
            let (offer, offered) = allocate_leg_offer(caller, profile, state)?;
            invite
                .headers
                .set("Content-Type", "application/sdp".to_string());
            invite
                .headers
                .set("Content-Length", offer.len().to_string());
            invite.body = offer;
            if let Some(sessions) = state.rtpengine_sessions.as_ref() {
                sessions.insert(leg_offer_session(&sip_call_id, profile, &offered));
            }
            Some(offered)
        }
        (Some(_), OriginateMedia::Offer { .. }) => {
            return Err(OriginateError::Unsupported(
                "an early offer is allocated on the media engine, and this originate carries \
                 an offer of its own"
                    .to_string(),
            ))
        }
    };
    let engine_offer = match &params.media {
        OriginateMedia::Anchor {
            engine_offer: true,
            profile,
            ws_uri,
        } => Some(super::originate_engine_offer::make_engine_offer(
            state,
            &mut invite,
            &sip_call_id,
            &from_tag,
            profile,
            ws_uri.as_deref(),
            route.media_flags.as_ref(),
        )?),
        _ => None,
    };

    let mut leg = crate::b2bua::actor::Leg::new_originating_leg(
        sip_call_id.clone(),
        from_tag.clone(),
        request_uri.to_string(),
        branch.clone(),
        LegTransport {
            remote_addr: destination,
            connection_id: flow
                .map(|flow| ConnectionId(flow.connection_id))
                .unwrap_or_default(),
            transport,
            // Anchored on the flow's socket, so the ACK, CANCEL and BYE leave
            // from where the INVITE did.
            local_addr: flow_local_addr,
        },
    );
    leg.dialog.local_contact = Some(contact);
    leg.session_modification = Some(session_modification);
    // An originate aimed at a configured gateway answers that gateway's
    // challenges with its credentials. The `originate` verb carries none of
    // its own: a controller should not be shipping trunk passwords over the
    // control rail when the gateway already holds them. They belong to this
    // leg alone, never to the call.
    leg.credentials = super::b_leg::decide_leg_credentials(
        &sip_call_id,
        &route.auth,
        &routing_uri,
        destination,
        state,
    );
    leg.gateway_group = route.auth.gateway_group.clone();
    leg.dialog.local_from_uri = invite.headers.from().cloned();
    leg.dialog.remote_to_uri = invite.headers.to().cloned();
    if !invite.body.is_empty() {
        // The SDP alone, never the whole body: `last_sdp` is this leg's current
        // media description and a later re-INVITE (hold, bridge) re-offers it,
        // while the other parts of a multipart body belong to the initial
        // INVITE only. `build_originate_invite` has already refused a body with
        // no SDP in it, so this cannot quietly drop an offer.
        leg.last_sdp =
            crate::media::body::sdp_from_body(message_content_type(&invite), &invite.body).ok();
    }

    let internal_call_id = state.call_actors.create_call(leg);
    // No script decides an originated call: the configured default does. It
    // opens before the INVITE below goes out, which the outbound tap writes.
    crate::pcap_spool::begin_originated(&sip_call_id);
    state
        .call_actors
        .set_a_leg_invite(&internal_call_id, Arc::new(Mutex::new(invite.clone())));
    state
        .call_actors
        .mark_originated(&internal_call_id, &branch);
    // A call siphon places counts toward the instance's total and is never
    // refused by it: the ceiling is on what the instance accepts. The call owns
    // the slot from here, so whichever path removes the call releases it.
    if let Some(mut call) = state.call_actors.get_call_mut(&internal_call_id) {
        call.admission = Some(state.admission.admit_unrefused());
    }
    if let Some(offered) = early_offer {
        state
            .call_actors
            .set_originate_offer(&internal_call_id, offered);
    }
    if let OriginateMedia::Anchor {
        profile, ws_uri, ..
    } = &params.media
    {
        state.call_actors.set_originate_anchor(
            &internal_call_id,
            crate::b2bua::actor::OriginateAnchor {
                profile: profile.clone(),
                ws_uri: ws_uri.clone(),
                media_flags: route.media_flags.clone(),
                engine_offer,
            },
        );
    }

    // The event channel every leg actor on this call shares. An originated call
    // has no B-leg today, but the store's teardown paths expect the pair to
    // exist, and a later bridge dials one.
    let (event_tx, event_rx) = tokio::sync::mpsc::channel::<CallEvent>(64);
    if let Some(mut call) = state.call_actors.get_call_mut(&internal_call_id) {
        call.event_tx = Some(event_tx);
        // What a refresh, a bridge re-INVITE and the 2xx read the call's session
        // timer policy from.
        call.session_timer_override = params.session_timer.clone();
    }
    state
        .call_event_receivers
        .insert(internal_call_id.clone(), event_rx);

    info!(
        call_id = %internal_call_id,
        %sip_call_id,
        target = %request_uri,
        %destination,
        %transport,
        source = ?flow_local_addr,
        "B2BUA: originate staged"
    );
    Ok(PreparedOriginate {
        internal_call_id,
        sip_call_id,
        from_tag,
        invite,
        destination,
        transport,
        tls_server_name,
        verify_server: route.verify_server.or(verify_server),
        timeout_secs: params.timeout_secs,
    })
}

/// The dialog identity + local socket identity an originate INVITE advertises.
/// Grouped so [`build_originate_invite`] stays a pure, testable function rather
/// than a nine-argument one.
pub struct OriginateIdentity<'a> {
    pub sip_call_id: &'a str,
    pub from_tag: &'a str,
    pub branch: &'a str,
    pub via_host: &'a str,
    pub via_port: u16,
    pub transport: Transport,
    pub contact: &'a str,
    pub user_agent: Option<&'a str>,
    /// `Allow`: the destination's gateway group `allow_methods`, else every method.
    pub allow: &'a str,
}

/// Build the INVITE an originate puts on the wire. Pure — no state, no I/O — so
/// the identity rules that matter (From/To shape, PAI, CLIR ordering, the
/// reserved-header guard, offer vs offerless body) are unit-testable.
///
/// `session_timer` is the RFC 4028 session timer siphon runs on the call, the
/// script's or the configured one. The INVITE asks for it the way every INVITE
/// siphon sends does (§7.1): `Session-Expires` with the refresher siphon prefers,
/// `Min-SE`, and `timer` in `Supported`.
pub fn build_originate_invite(
    params: &OriginateParams,
    target_uri: SipUri,
    identity: OriginateIdentity<'_>,
    session_timer: Option<crate::b2bua::session_timer::SessionTimerPolicy>,
) -> Result<SipMessage, OriginateError> {
    let from_uri = params
        .from
        .clone()
        .unwrap_or_else(|| format!("sip:{}", identity.via_host));
    let from_header = match params.from_display.as_deref().filter(|d| !d.is_empty()) {
        Some(display) => format!("\"{display}\" <{from_uri}>;tag={}", identity.from_tag),
        None => format!("<{from_uri}>;tag={}", identity.from_tag),
    };
    // RFC 3261 §12.1.2: the UAC's To carries no tag until the callee assigns one.
    let to_header = match params.to_display.as_deref().filter(|d| !d.is_empty()) {
        Some(display) => format!("\"{display}\" <{}>", params.to),
        None => format!("<{}>", params.to),
    };

    let mut builder = SipMessageBuilder::new()
        .request(Method::Invite, target_uri)
        .via(format!(
            "SIP/2.0/{} {}:{};branch={}",
            identity.transport, identity.via_host, identity.via_port, identity.branch
        ))
        .from(from_header)
        .to(to_header)
        .call_id(identity.sip_call_id.to_string())
        .cseq("1 INVITE".to_string())
        .header("Max-Forwards", "70".to_string())
        .header("Contact", identity.contact.to_string())
        .header("Allow", identity.allow.to_string());
    if let Some(user_agent) = identity.user_agent {
        builder = builder.header("User-Agent", user_agent.to_string());
    }
    if let Some(ref asserted) = params.p_asserted_identity {
        builder = builder.header(
            "P-Asserted-Identity",
            crate::sip::privacy::asserted_identity_value(asserted),
        );
    }
    let builder = match &params.media {
        OriginateMedia::Offer { body, content_type } => builder
            .content_type(content_type.clone())
            // `body` derives Content-Length from the bytes themselves, so the
            // framing always describes what is actually carried.
            .body(body.clone()),
        // Offerless: the callee offers in its 2xx and we answer in the ACK.
        OriginateMedia::Anchor { .. } => builder.content_length(0),
    };
    let mut invite = builder
        .build()
        .map_err(|error| OriginateError::BuildFailed(format!("cannot build INVITE: {error}")))?;
    if let Some(policy) = session_timer {
        invite
            .headers
            .set("Session-Expires", policy.uac_request_value());
        invite.headers.set("Min-SE", policy.min_se.to_string());
        advertise_supported_options(&mut invite.headers);
        advertise_option_tag(&mut invite.headers, "timer");
    }

    // Custom headers last, so a caller can shape anything the framework set
    // above short of the dialog-defining ones it must not touch.
    for (name, value) in &params.headers {
        if is_originate_reserved_header(name) {
            warn!(
                sip_call_id = %identity.sip_call_id,
                header = %name,
                "originate: ignoring a dialog-defining header supplied in args.headers"
            );
            continue;
        }
        invite.headers.set(name, value.clone());
    }

    // The body and the Content-Type describing it have to still agree once
    // `headers` has had its say. Content-Type is deliberately not reserved —
    // rewriting it is how a caller wraps its offer in a `multipart/*` beside a
    // part SIP does not interpret (RFC 5621 §3) — but rewriting it to something
    // that carries no offer at all is a different act: the callee then reads an
    // offerless INVITE and offers in its own 2xx, which an `Offer` plan has
    // nothing to answer with (RFC 3261 §13.2.2.4). That is a connected call
    // with no audio, so it is refused here rather than placed.
    originate_check_body(&invite, &params.media)?;

    // A restricted originate needs something for `Privacy: id` to withhold
    // (RFC 3325 §7): the trusted next hop identifies the caller by the PAI, so
    // anonymising the From over an absent one leaves a privacy request nobody
    // can honour correctly. Asserted from the From while it still holds the
    // real identity, and only when the caller did not supply its own
    // `p_asserted_identity` — an explicit one is the caller's decision and is
    // already on the message, so this is a no-op there.
    //
    // Scoped to the restricted path on purpose. An unrestricted originate is a
    // call the caller composed header by header; the B-leg builder's assertion
    // exists because a *relayed* leg has had its P-* stripped by the header
    // policy, which never happened here.
    if params.privacy == Some(crate::sip::privacy::CallerIdPresentation::Restricted) {
        crate::sip::privacy::assert_calling_identity(&mut invite);
        // CLIR last of all — anonymisation is the final identity step, or a
        // custom From / P-Asserted-Identity header set after it would undo it
        // (RFC 3323 §4.1 / TS 24.607).
        crate::sip::privacy::restrict_calling_identity(&mut invite);
    }
    Ok(invite)
}

/// Gate an [`OriginateMedia::Anchor`] plan against the configured backend +
/// profile registry. Pure enough to unit-test through
/// [`originate_anchor_rejection`]; returns the typed refusal the caller
/// surfaces verbatim.
pub fn originate_validate_anchor(
    profile: &str,
    state: &DispatcherState,
) -> Result<(), OriginateError> {
    let Some(backend) = state.rtpengine_set.as_ref() else {
        return Err(OriginateError::Unsupported(
            "originate media anchoring requires a media backend (media.backend), none configured"
                .to_string(),
        ));
    };
    let Some(registry) = state.rtpengine_profiles.as_ref() else {
        return Err(OriginateError::Unsupported(
            "originate media anchoring requires media profiles, none configured".to_string(),
        ));
    };
    originate_anchor_rejection(backend.kind(), registry.get(profile).is_some(), profile)
        .map_or(Ok(()), Err)
}

/// The refusal an anchor plan draws, if any — split out so both gates (backend
/// kind, profile existence) are testable without a `DispatcherState`.
pub fn originate_anchor_rejection(
    kind: crate::config::MediaBackendKind,
    profile_known: bool,
    profile: &str,
) -> Option<OriginateError> {
    // `answer_local` is the siphon-rtp native verb; rtpengine / rtpproxy have no
    // equivalent, so an anchored originate on them must fail here rather than
    // connect a call whose 2xx offer nothing can answer.
    if !matches!(kind, crate::config::MediaBackendKind::SiphonRtp) {
        return Some(OriginateError::Unsupported(format!(
            "originate media anchoring requires the siphon-rtp media backend; media.backend is {}",
            kind.as_str()
        )));
    }
    if !profile_known {
        return Some(OriginateError::Unsupported(format!(
            "unknown media profile '{profile}' for originate"
        )));
    }
    None
}

/// Put a staged originate on the wire: arm the RFC 3261 §17.1.1.2 retransmit
/// schedule (UDP), send the INVITE, and arm the ring timeout. Returns `false`
/// (never panics) when the call was torn down between prepare and dial.
pub fn b2bua_originate_dial(prepared: &PreparedOriginate) -> bool {
    let Some(control) = B2BUA_CONTROL.get() else {
        return false;
    };
    // The send path may spawn (TCP/TLS connect) and the caller may be on a
    // non-tokio thread (the control command consumer, an async-pool loop).
    let _enter = control.runtime.enter();
    dial_originate(&control.state, prepared)
}

/// [`b2bua_originate_dial`] on the dispatcher the caller already holds, inside a
/// tokio runtime: the dial half of [`prepare_originate`], and what lets a test
/// place a staged originate the way the control plane does.
pub fn dial_originate(state: &DispatcherState, prepared: &PreparedOriginate) -> bool {
    // The flow the INVITE is pinned to, when it rings a phone over the
    // connection it registered on: the leg was anchored on it at prepare.
    // A socket with no connection on a stream transport is a listener the call
    // is pinned to (a gateway group's `listener`), not a flow: the INVITE is
    // sent bound to it instead.
    let Some((pinned, source, branch)) = state
        .call_actors
        .get_call(&prepared.internal_call_id)
        .map(|call| {
            let leg = &call.a_leg.transport;
            let flow =
                leg.transport == Transport::Udp || leg.connection_id != ConnectionId::default();
            let pinned = leg
                .local_addr
                .filter(|_| flow)
                .map(|local_addr| CapturedFlow {
                    local_addr,
                    connection_id: leg.connection_id,
                });
            let source = leg.local_addr.filter(|_| !flow);
            (pinned, source, call.a_leg.branch.clone())
        })
    else {
        return false;
    };

    // A call placed to a registered phone is that phone's dialog: watched
    // before the INVITE goes, so no response can overtake it.
    watch_originated_dialog(&prepared.internal_call_id, &prepared.invite, state);

    let data = Bytes::from(prepared.invite.to_bytes());
    arm_b2bua_retransmit(
        &prepared.invite,
        &data,
        prepared.transport,
        prepared.destination,
        client_retransmit_source(
            prepared.transport,
            prepared.destination,
            pinned.map(|flow| flow.local_addr),
            None,
        ),
        state,
    );
    let refused = match pinned {
        Some(flow) => send_over_flow(
            &prepared.internal_call_id,
            data,
            flow,
            prepared.transport,
            prepared.destination,
            state,
        )
        .err()
        .map(|error| format!("the flow would not take the INVITE: {error}")),
        None => {
            let relay_target = RelayTarget {
                address: prepared.destination,
                transport: Some(prepared.transport),
                server_name: prepared.tls_server_name.clone(),
                verify_server: prepared.verify_server,
            };
            // RFC 3261 §8.1.3.1: a transport error is treated as a 503 received
            // for the INVITE. A connect that is refused, a TLS handshake or
            // certificate verification that fails, a send the transport will
            // not take: none of them is ever answered, so waiting for the ring
            // timeout would only delay the caller's next step.
            send_to_target(
                data,
                &relay_target,
                prepared.transport,
                ConnectionId::default(),
                source,
                state,
            )
            .delivery_failed
            .then(|| "the transport would not take the INVITE".to_string())
        }
    };
    if let Some(reason) = refused {
        // Nothing will answer an INVITE that never left: say so now, rather
        // than at the ring timeout.
        error!(
            call_id = %prepared.internal_call_id,
            destination = %prepared.destination,
            transport = %prepared.transport,
            "originate: {reason}"
        );
        // The call exists only for this INVITE; it goes with it, the way a
        // call torn down before dialling is gone, so a `false` here leaves
        // nothing behind for the caller to clean up.
        state.b2bua_retransmits.disarm_branch(&branch);
        state.call_actors.remove_call(&prepared.internal_call_id);
        state
            .call_event_receivers
            .remove(&prepared.internal_call_id);
        // An early offer's allocation goes with it.
        originate_delete_media(&prepared.sip_call_id, state);
        return false;
    }
    set_b2bua_answer_deadline(&prepared.internal_call_id, prepared.timeout_secs, state);
    debug!(
        call_id = %prepared.internal_call_id,
        sip_call_id = %prepared.sip_call_id,
        destination = %prepared.destination,
        "B2BUA: originate INVITE sent"
    );
    true
}

/// Stage **and** dial in one step, for the in-process `b2bua.originate()`
/// surface (there is no channel to register between the two phases there).
pub fn b2bua_originate(params: OriginateParams) -> Result<PreparedOriginate, OriginateError> {
    dial_in_process(b2bua_originate_prepare(params)?)
}

/// Handle a response to an INVITE **siphon originated**.
///
/// The UAC-side twin of [`handle_b2bua_response`]. Nothing here is relayed:
/// there is no A-leg to forward to — this call *is* the A-leg — so the response
/// is turned into control-plane events and the local dialog transitions the
/// RFC 3261 §17.1.1 client transaction owes the callee:
///
/// * **1xx** — record the early dialog's remote tag/target (§12.1.2) and surface
///   `ChannelStateChange`. `100 Trying` never reaches here (absorbed upstream).
/// * **2xx** — confirm the dialog (§13.2.2.4): capture the remote tag, Contact
///   and reversed Record-Route as the route set, ACK (carrying the local media
///   answer when the INVITE went out offerless), mark the call answered.
/// * **3xx-6xx** — ACK the final (§17.1.1.3, on the INVITE's own branch), then
///   tear the call down with the cause the callee gave.
pub fn handle_originated_call_response(
    internal_call_id: &str,
    message: &SipMessage,
    status_code: u16,
    response_source: SocketAddr,
    state: &DispatcherState,
) {
    let Some((mut leg, sip_call_id, already_answered)) =
        state.call_actors.get_call(internal_call_id).map(|call| {
            (
                call.a_leg.clone(),
                call.a_leg.dialog.call_id.clone(),
                matches!(call.state, CallState::Answered),
            )
        })
    else {
        warn!(call_id = %internal_call_id, "originate: response for a call that is gone");
        return;
    };

    // A response to our CANCEL shares the INVITE's top Via branch (RFC 3261
    // §9.1); it is not the callee's answer and needs nothing here.
    let cseq_method = message
        .headers
        .cseq()
        .and_then(|cseq| cseq.split_whitespace().nth(1).map(str::to_string))
        .unwrap_or_default();
    if !cseq_method.eq_ignore_ascii_case("INVITE") {
        debug!(
            call_id = %internal_call_id,
            status = status_code,
            method = %cseq_method,
            "originate: absorbing a non-INVITE response on the originate branch"
        );
        return;
    }

    // A provisional or the first 2xx moves a registered callee's dialog state;
    // a retransmitted 2xx moves nothing, and a final failure ends the call below.
    if !already_answered {
        observe_originated_response(internal_call_id, message, status_code, state);
    }

    if (100..200).contains(&status_code) {
        progress::handle_provisional(
            internal_call_id,
            &sip_call_id,
            message,
            status_code,
            response_source,
            state,
        );
        return;
    }

    if (200..300).contains(&status_code) {
        // A retransmitted 200 (our ACK was lost) must be re-ACKed and nothing
        // else — the dialog is already confirmed and the controller has already
        // been told (RFC 3261 §13.2.2.4). The ACK re-sent is the one that was
        // lost, so an offerless originate's carries its answer again: without
        // it the callee's offer in the 2xx would stay unanswered.
        if already_answered {
            let answer = state
                .call_actors
                .get_call(internal_call_id)
                .and_then(|call| call.originate_answer_sdp.clone());
            originate_ack_2xx(&leg, message, answer.as_deref(), state);
            return;
        }

        // A leg of an originate group answers only if it is the first to: the
        // claim is taken before anything is anchored, so a leg that lost the
        // race costs no media session. The loser's dialog is real and is
        // released, ACK then BYE (RFC 3261 §13.2.2.4, §15).
        let group_win = match originate_group_claim_answer(state, internal_call_id, status_code) {
            OriginateGroupClaim::Ungrouped => None,
            OriginateGroupClaim::Won(win) => Some(win),
            // The first copy of this 2xx is still being carried out; it ACKs.
            OriginateGroupClaim::Duplicate => return,
            OriginateGroupClaim::Lost => {
                originate_release_losing_answer(internal_call_id, message, state);
                originate_group_leg_released(state, internal_call_id);
                return;
            }
        };

        // Confirm the dialog from the 2xx (RFC 3261 §12.1.2).
        let remote_tag = crate::b2bua::actor::extract_to_tag(message);
        let remote_contact = message
            .headers
            .get("Contact")
            .map(|contact| crate::b2bua::actor::extract_contact_uri(contact));
        // §12.1.2: the UAC's route set is the Record-Route of the 2xx, reversed.
        let route_set: Vec<String> = message
            .headers
            .get_all("Record-Route")
            .map(|values| {
                values
                    .iter()
                    .flat_map(|value| value.split(','))
                    .map(|entry| entry.trim().to_string())
                    .filter(|entry| !entry.is_empty())
                    .rev()
                    .collect()
            })
            .unwrap_or_default();

        // Anchor the media before the ACK is built: an offerless originate owes
        // the callee its answer *in* the ACK, so the engine round-trip has to
        // complete first. A failure is loud and terminal — a connected call with
        // no answer would be a call with no audio.
        //
        // An INVITE that carried the offer is owed the answer *in* this 2xx
        // instead (RFC 3261 §13.2.1, RFC 3264 §5): it is kept for the bridge
        // to give the leg's allocation, and a 2xx without one is a protocol
        // error the leg is released over, ACK then BYE, as for a failed anchor.
        let anchor = state.call_actors.originate_anchor(internal_call_id);
        let engine_offer = anchor
            .as_ref()
            .and_then(|anchor| anchor.engine_offer.clone());
        let offered = engine_offer.is_some()
            || state
                .call_actors
                .originate_offer(internal_call_id)
                .is_some();
        let mut offered_answer = None;
        // RFC 3262 §5: an offer the callee made in a reliable provisional was
        // answered in siphon's PRACK, and the 2xx brings no other.
        let prack_answer = progress::prack_answer(internal_call_id, remote_tag.as_deref(), state);
        let mut answered_early = None;
        let anchor_answer = match anchor {
            Some(anchor) => {
                let anchored = if offered {
                    super::originate_engine_offer::offered_leg_answer_completed(
                        internal_call_id,
                        &sip_call_id,
                        message,
                        remote_tag.as_deref(),
                        engine_offer.as_ref(),
                        (status_code, response_source),
                        state,
                    )
                    .map(|answer| {
                        offered_answer = Some(answer);
                        None
                    })
                } else if let Some(early) = prack_answer {
                    early
                        .map(|answer| {
                            answered_early = Some(answer);
                            None
                        })
                        .map_err(|reason| (status_code, reason))
                } else {
                    progress::claim_media_for_answer(
                        internal_call_id,
                        remote_tag.as_deref(),
                        state,
                    );
                    originate_anchor_2xx(
                        &sip_call_id,
                        remote_tag.as_deref().unwrap_or_default(),
                        message,
                        &anchor,
                        response_source,
                        state,
                    )
                    .map(Some)
                    .map_err(|reason| (status_code, reason))
                };
                match anchored {
                    Ok(answer) => answer,
                    Err((failure_code, reason)) => {
                        error!(
                            call_id = %internal_call_id,
                            %sip_call_id,
                            %reason,
                            "originate: media anchor failed on the callee's answer — ACK + BYE"
                        );
                        // ACK (the 2xx must be acknowledged either way, §13.2.2.4)
                        // then release the dialog we cannot carry audio for (§15).
                        originate_ack_2xx(&leg, message, None, state);
                        if let Some(tag) = remote_tag.clone() {
                            leg.dialog.remote_tag = Some(tag);
                        }
                        leg.dialog.remote_contact = remote_contact.clone();
                        let counter = state.call_actors.get_call(internal_call_id);
                        let counter = counter.map_or(1, |call| call.a_leg.dialog.local_cseq);
                        leg.dialog.local_cseq = progress::next_cseq_after(message, counter);
                        if let Some(bye) = build_b2bua_bye(&leg, state) {
                            send_b2bua_to_bleg(
                                bye,
                                leg.transport.transport,
                                leg.transport.remote_addr,
                                leg.transport.local_addr,
                                state,
                            );
                        }
                        control_notify_terminated_with_cause(
                            &sip_call_id,
                            "media_failed",
                            Some(failure_code),
                            Some(&reason),
                        );
                        state.call_actors.remove_call(internal_call_id);
                        // An early offer's allocation, never to be answered.
                        // After the call, so that an offer still being
                        // answered finds the call gone and releases its own.
                        originate_delete_media(&sip_call_id, state);
                        state.call_event_receivers.remove(internal_call_id);
                        // The group's winner cannot carry audio: a group whose
                        // first answer was final fails with it, one whose
                        // answers are confirmed carries on with its other legs.
                        if let Some(win) = group_win {
                            win.media_failed(state, failure_code, &reason);
                        }
                        return;
                    }
                }
            }
            None => None,
        };

        // The dialog is confirmed and the call marked answered under its lock,
        // against a hangup or ring timeout giving up on it at this moment
        // (`give_up_on_pending`): either that finds the call answered and
        // leaves it to a BYE, or it came first and this 2xx crossed its
        // CANCEL (RFC 3261 §9.1), in which case the call is not answered for
        // anybody and the dialog the 2xx opened is released below.
        let confirmed = state
            .call_actors
            .confirm_originated_answer(internal_call_id, |call| {
                call.a_leg.dialog.remote_tag = remote_tag.clone();
                if remote_contact.is_some() {
                    call.a_leg.dialog.remote_contact = remote_contact.clone();
                }
                if !route_set.is_empty() {
                    call.a_leg.dialog.route_set = route_set;
                }
                if !message.body.is_empty() {
                    call.a_leg.last_sdp = Some(message.body.clone());
                }
                // The answer to siphon's offer, its SDP alone: what the bridge
                // gives the leg's allocation.
                if let Some(answer) = offered_answer {
                    call.a_leg.last_sdp = Some(answer);
                }
                // Every later in-dialog request (BYE, re-INVITE) must exceed the
                // INVITE's CSeq and that of each PRACK sent since (RFC 3261
                // §12.2.1.1).
                let counter = call.a_leg.dialog.local_cseq;
                call.a_leg.dialog.local_cseq = progress::next_cseq_after(message, counter);
                // Kept for the ACK a retransmitted 2xx is owed, which has to be
                // this one.
                call.originate_answer_sdp = anchor_answer.clone();
                leg = call.a_leg.clone();
            });
        if !confirmed {
            release_answer_of_abandoned_call(&leg, &sip_call_id, message, state);
            // The group this leg had won is told it has no winner after all,
            // the way it is told of one whose media could not be anchored.
            if let Some(win) = group_win {
                win.media_failed(state, 487, "Request Terminated");
            }
            return;
        }
        originate_answered_session(
            internal_call_id,
            message,
            anchor_answer.as_deref().or(answered_early.as_deref()),
            state,
        );
        originate_ack_2xx(&leg, message, anchor_answer.as_deref(), state);
        if crate::cdr::auto_emit_enabled() {
            cdr_mark_answer(state, internal_call_id, status_code);
        }
        // The group's winner is handed to whoever drives the group before its
        // answer is published, so the answer reaches the channel it now owns.
        if let Some(win) = group_win {
            win.answered(&sip_call_id);
        }
        control_notify_channel_event(
            &sip_call_id,
            "ChannelStateChange",
            serde_json::json!({
                "state": "answered",
                "code": status_code,
                "sdp": originate_body_text(message),
            }),
        );
        originate_fire_answer_handlers(internal_call_id, &leg, message, state);
        info!(call_id = %internal_call_id, %sip_call_id, status = status_code, "originate: answered");
        return;
    }

    // RFC 3261 §22: a trunk that challenges gets a credentialed re-INVITE,
    // provided this call has credentials — its own or the gateway's. Handled
    // here rather than through the B-leg's `retry_with_credentials`, because an
    // originated call has no B-leg: siphon is the UAC on its A-leg, which is
    // why this response path is separate in the first place.
    if super::originate_auth::retry_originate_with_credentials(
        internal_call_id,
        &leg,
        message,
        status_code,
        state,
    ) {
        return;
    }

    // Final non-2xx. RFC 3261 §17.1.1.3: the INVITE client transaction ACKs it
    // on the INVITE's own Via branch — without that the callee retransmits its
    // final on Timer G until Timer H.
    let reason_phrase = match &message.start_line {
        StartLine::Response(status_line) => status_line.reason_phrase.clone(),
        StartLine::Request(_) => String::new(),
    };
    let (via_host, via_port) = placed_leg_sent_by(&leg, state);
    let ack = build_b2bua_ack_for_non2xx(
        message,
        &leg.branch,
        leg.dialog.target_uri.as_deref(),
        leg.transport.transport,
        &via_host,
        via_port,
    );
    send_b2bua_to_bleg(
        with_invite_route_set(ack, internal_call_id, state),
        leg.transport.transport,
        leg.transport.remote_addr,
        leg.transport.local_addr,
        state,
    );

    // A copy of the rejection handled while the first is still concluding the
    // call (its @b2bua.on_failure runs without the lock) is owed the ACK above
    // and nothing more.
    if state.call_actors.claim_failure_conclusion(internal_call_id)
        == crate::b2bua::actor::FailureConclusion::AlreadyConcluding
    {
        debug!(
            call_id = %internal_call_id,
            status = status_code,
            "originate: absorbing a retransmitted rejection"
        );
        return;
    }
    warn!(
        call_id = %internal_call_id,
        %sip_call_id,
        status = status_code,
        "originate: rejected by the callee"
    );
    if crate::cdr::auto_emit_enabled() {
        cdr_finalize_b2bua_fail(state, internal_call_id, status_code);
    }
    run_originated_failure_handlers(
        internal_call_id,
        status_code,
        &reason_phrase,
        Some(message.clone()),
        state,
    );
    control_notify_terminated_with_cause(
        &sip_call_id,
        crate::b2bua::actor::DialBranchCause::of_final_status(status_code).as_str(),
        Some(status_code),
        Some(&reason_phrase),
    );
    state.call_actors.remove_call(internal_call_id);
    originate_delete_media(&sip_call_id, state);
    state.call_event_receivers.remove(internal_call_id);
    // A leg of an originate group: the group decides what its rejection means.
    originate_group_leg_rejected(
        state,
        internal_call_id,
        status_code,
        &reason_phrase,
        message,
    );
}

/// `ack` with the Route headers of the INVITE it acknowledges. RFC 3261
/// §17.1.1.3: an ACK to a non-2xx final carries the INVITE's Route header
/// fields, so an originate routed through a binding's Path has its ACK take the
/// same path. A no-op for an INVITE that carried none.
pub(super) fn with_invite_route_set(
    ack: SipMessage,
    internal_call_id: &str,
    state: &DispatcherState,
) -> SipMessage {
    let invite = state
        .call_actors
        .get_call(internal_call_id)
        .and_then(|call| call.a_leg_invite.clone());
    match invite {
        Some(invite) => ack_with_invite_routes(ack, &invite),
        None => ack,
    }
}

/// What the callee's 2xx settles on the dialog of a call siphon placed besides
/// the dialog itself: its RFC 4028 session timer (§7.2), and the session in force
/// on it. That is the SDP siphon sent the callee, under the `o=` it went out
/// with: the answer the ACK carries (`anchor_answer`), or else the INVITE's offer.
fn originate_answered_session(
    internal_call_id: &str,
    answer: &SipMessage,
    anchor_answer: Option<&str>,
    state: &DispatcherState,
) {
    let stored = state
        .call_actors
        .get_call(internal_call_id)
        .and_then(|call| call.a_leg_invite.clone());
    let invite = stored
        .as_ref()
        .and_then(|invite| invite.lock().ok().map(|invite| invite.clone()));
    negotiate_uac_answer_session_timer(
        internal_call_id,
        true,
        invite.as_ref().map(|invite| &invite.headers),
        &answer.headers,
        state,
    );
    match (anchor_answer, &invite) {
        (Some(sdp), _) => adopt_sdp_sent_to_leg(
            state,
            internal_call_id,
            true,
            "application/sdp",
            sdp.as_bytes(),
        ),
        (None, Some(invite)) => adopt_sdp_sent_to_leg(
            state,
            internal_call_id,
            true,
            message_content_type(invite),
            &invite.body,
        ),
        (None, None) => {}
    }
}

/// The response body as text, for a control event payload. `None` for an empty
/// or non-UTF-8 body — the rail is JSON text, so a binary body is reported by
/// its absence rather than mangled.
pub fn originate_body_text(message: &SipMessage) -> Option<String> {
    if message.body.is_empty() {
        return None;
    }
    std::str::from_utf8(&message.body).ok().map(str::to_string)
}

/// ACK a 2xx on an originated dialog (RFC 3261 §13.2.2.4), optionally carrying
/// the local media answer to an offer the callee made in that 2xx.
pub fn originate_ack_2xx(
    leg: &crate::b2bua::actor::Leg,
    response: &SipMessage,
    answer_sdp: Option<&str>,
    state: &DispatcherState,
) {
    let (via_host, via_port) = placed_leg_sent_by(leg, state);
    let Some(mut ack) =
        build_b2bua_ack_for_2xx(response, leg.transport.transport, &via_host, via_port)
    else {
        return;
    };
    if let Some(sdp) = answer_sdp {
        ack.headers
            .set("Content-Type", "application/sdp".to_string());
        ack.body = sdp.as_bytes().to_vec();
        ack.headers
            .set("Content-Length", ack.body.len().to_string());
    }
    // The ACK carries the route set (built into it from the 2xx's Record-Route)
    // and so goes to its first hop, not the address the INVITE was dialled at
    // (RFC 3261 §12.2.1.1). A no-op when the callee's side does not record-route.
    let (destination, transport) = resolve_in_dialog_destination(
        &leg.dialog.route_set,
        state,
        leg.transport.remote_addr,
        leg.transport.transport,
    );
    send_b2bua_to_bleg(ack, transport, destination, leg.transport.local_addr, state);
}

/// Fire `@b2bua.on_answer(call, reply)` for an originated call, so an in-process
/// script driving `b2bua.originate()` sees the answer through the same handler
/// an inbound-driven call uses.
pub fn originate_fire_answer_handlers(
    internal_call_id: &str,
    leg: &crate::b2bua::actor::Leg,
    response: &SipMessage,
    state: &DispatcherState,
) {
    let engine_state = state.engine.state();
    let handlers = engine_state.handlers_for(&HandlerKind::B2buaAnswer);
    if handlers.is_empty() {
        return;
    }
    let Some(invite_arc) = state
        .call_actors
        .get_call(internal_call_id)
        .and_then(|call| call.a_leg_invite.clone())
    else {
        return;
    };
    let response_arc = Arc::new(std::sync::Mutex::new(response.clone()));
    let py_call = PyCall::new(
        internal_call_id.to_string(),
        Arc::clone(&invite_arc),
        leg.transport.remote_addr.ip().to_string(),
        format!("{}", leg.transport.transport).to_lowercase(),
    );
    let py_reply = PyReply::new(Arc::clone(&response_arc)).with_a_leg(Arc::clone(&invite_arc));
    Python::attach(|python| {
        let call_obj = match Py::new(python, py_call) {
            Ok(obj) => obj,
            Err(error) => {
                error!("failed to create PyCall for originate on_answer: {error}");
                return;
            }
        };
        let reply_obj = match Py::new(python, py_reply) {
            Ok(obj) => obj,
            Err(error) => {
                error!("failed to create PyReply for originate on_answer: {error}");
                return;
            }
        };
        for handler in &handlers {
            let callable = handler.callable.bind(python);
            match callable.call1((call_obj.bind(python), reply_obj.bind(python))) {
                Ok(returned) => {
                    if handler.is_async {
                        if let Err(error) = run_coroutine(python, &returned) {
                            record_script_error("async originate on_answer", &error);
                        }
                    }
                }
                Err(error) => record_script_error("originate on_answer", &error),
            }
        }
    });
}
