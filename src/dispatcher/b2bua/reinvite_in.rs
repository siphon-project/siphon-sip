//! An inbound re-INVITE on a bridged call: glare, the offer/answer it drives
//! across the bridge, and the media re-anchor behind it.
use crate::b2bua::reoffer::{AnswerExtras, ReofferDecision};
use crate::dispatcher::*;

#[allow(clippy::too_many_lines)] // TODO(1.9.0 split): decomposed by the dispatcher module split. handle_b2bua_reinvite
pub fn handle_b2bua_reinvite(
    inbound: InboundMessage,
    message: SipMessage,
    state: &DispatcherState,
) {
    let sip_call_id = message
        .headers
        .get("Call-ID")
        .map(|s| s.to_string())
        .unwrap_or_default();

    let call_id = match state.call_actors.find_by_message(&message) {
        Some(id) => id,
        None => {
            // Raced a concurrent teardown (the `is_reinvite` gate had matched).
            // 481 like the no-dialog-leg arm below, never a silent drop.
            warn!(sip_call_id = %sip_call_id, "B2BUA re-INVITE: no matching call — 481");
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
            return;
        }
    };

    // In-dialog direction by dialog identity (RFC 3261 §12 — Call-ID + From-tag),
    // never by source socket: a peer may open a NEW TLS connection (new
    // source port) for its re-INVITE, so a socket comparison misclassifies the
    // direction and reflects the re-INVITE back at the leg it came from.
    let from_tag = message.typed_from().ok().flatten().and_then(|na| na.tag);
    let from_a_leg = match state
        .call_actors
        .get_call(&call_id)
        .and_then(|call| call.request_direction(&sip_call_id, from_tag.as_deref()))
    {
        Some(crate::b2bua::actor::LegSide::A) => true,
        Some(crate::b2bua::actor::LegSide::B) => false,
        None => {
            warn!(sip_call_id = %sip_call_id, "B2BUA re-INVITE: Call-ID matches no dialog leg — 481");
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
            return;
        }
    };

    // RFC 4028 §9: a refresh asking for too brief a session interval is refused
    // here, on the dialog it arrived on, and goes nowhere.
    if refuse_too_brief_refresh(&call_id, &inbound, &message, state) {
        return;
    }
    // A barred party may not require the session timer (`session_modification_bar`).
    let barred = leg_session_modification_barred(state, &call_id, from_a_leg);
    if refuse_required_timer_from_barred_party(&inbound, &message, barred, state) {
        return;
    }

    // A colleague is being moved onto or off this call (`adopt_peer`): its
    // media is being re-pointed, and a re-INVITE crossing that is glare.
    if refuse_during_peer_adoption(&inbound, &message, &call_id, state) {
        return;
    }

    // An offer of the caller's own refresh is still outstanding: nothing else
    // from the caller is an exchange until its answer has been applied.
    if from_a_leg
        && super::refresh_answer::answer_outstanding_refresh(&inbound, &message, &call_id, state)
    {
        return;
    }

    // Flow refresh (RFC 5626 / RFC 3261 §12.2.2): the peer may have sent this
    // in-dialog re-INVITE on a new flow (TLS reconnect / NAT rebind). Re-anchor
    // the originating leg's transport + remote target on the arrival flow so the
    // 200 OK toward that peer — and later in-dialog requests — reach the live
    // connection instead of the peer's dead original socket. Done before the
    // snapshot below so the clones carry the live flow.
    let refreshed_contact = message
        .headers
        .get("Contact")
        .or_else(|| message.headers.get("m"))
        .map(|value| crate::b2bua::actor::extract_contact_uri(value));
    if let Some(mut call) = state.call_actors.get_call_mut(&call_id) {
        let winner_index = call.winner;
        // Not while the leg's INVITE is pending, whose responses follow the
        // INVITE (RFC 3261 §18.2.2).
        let moves_flow = call.in_dialog_request_moves_flow(from_a_leg);
        let origin_leg: Option<&mut Leg> = if from_a_leg {
            Some(&mut call.a_leg)
        } else if let Some(index) = winner_index {
            call.b_legs.get_mut(index)
        } else {
            None
        };
        if let Some(leg) = origin_leg {
            if moves_flow
                && (leg.transport.remote_addr != inbound.remote_addr
                    || leg.transport.connection_id != inbound.connection_id)
            {
                leg.transport.remote_addr = inbound.remote_addr;
                leg.transport.connection_id = inbound.connection_id;
                leg.transport.local_addr = Some(inbound.local_addr);
            }
            if let Some(ref contact) = refreshed_contact {
                leg.dialog.remote_contact = Some(contact.clone());
            }
        }
    }

    // A leg of a formed controller bridge: the other party is another call
    // actor, and the offer is relayed to it there.
    if from_a_leg && relay_bridged_offer(&inbound, &message, &call_id, state) {
        return;
    }
    // RFC 3261 §14.2: an INVITE received while one siphon sent on the same
    // dialog is in progress is answered 491. With no second party nothing
    // else stands in for that check when a script has siphon re-INVITE this
    // party.
    if from_a_leg && refuse_crossing_own_offer(&inbound, &message, &call_id, state) {
        return;
    }
    // A leg with no second party and no session the engine answers for it: a
    // leg parted from its bridge. Before its offer is taken for its media.
    if from_a_leg && answer_unanchored_reoffer(&inbound, &message, &call_id, state) {
        return;
    }

    // The description the offering party last gave on its dialog, before the
    // line below replaces it: what `@b2bua.on_reoffer` reads the offer
    // against, and what a refused offer leaves in force (RFC 3261 §14.1).
    let in_force = state.call_actors.get_call(&call_id).and_then(|call| {
        if from_a_leg {
            call.a_leg.last_sdp.clone()
        } else {
            call.winner
                .and_then(|index| call.b_legs.get(index))
                .and_then(|leg| leg.last_sdp.clone())
        }
    });

    // Track the offerer's own new endpoint SDP (its re-INVITE offer, raw —
    // before any topology/rtpengine rewrite) so a later siphon-terminated
    // transfer offers this leg's *current* media if it is the survivor.
    // The SDP part alone of a multipart body (RFC 5621 §3).
    if let Some(description) = description_given(&message) {
        state
            .call_actors
            .set_leg_last_sdp(&call_id, from_a_leg, &description);
    }

    // Snapshot routing info + per-leg contacts AFTER the flow refresh.
    let (a_leg, winner_b_leg) = match state.call_actors.get_call(&call_id) {
        Some(call) => {
            let b_leg = call.winner.and_then(|i| call.b_legs.get(i).cloned());
            (call.a_leg.clone(), b_leg)
        }
        None => return,
    };

    // Per-leg Contact URIs for RURI and Contact rewriting (RFC 3261 §12.2.1.1)
    let (target_remote_contact, target_local_contact, _target_remote_aor_host) = if from_a_leg {
        // A→B: target is B-leg
        winner_b_leg
            .as_ref()
            .map(|b| {
                (
                    b.dialog.remote_contact.clone(),
                    b.dialog.local_contact.clone(),
                    b.dialog.remote_aor_host.clone(),
                )
            })
            .unwrap_or((None, None, None))
    } else {
        // B→A: target is A-leg
        (
            a_leg.dialog.remote_contact.clone(),
            a_leg.dialog.local_contact.clone(),
            a_leg.dialog.remote_aor_host.clone(),
        )
    };

    // A call with no second leg: siphon *is* the far party — an IVR, a queue,
    // voicemail, or a call a controller answered and anchored. There is nothing
    // to forward to and no glare to have, so this must be answered here.
    //
    // Before this, the glare check below read the absent winning B-leg's
    // `initial_acked` as `false` and answered `491 Request Pending`, so a hold
    // from the handset retried, got `491` again, and never completed. RFC 3261
    // §14.1 reserves `491` for a genuinely crossing offer/answer; there is no
    // second offer here to cross with.
    if from_a_leg && winner_b_leg.is_none() {
        answer_one_legged_reoffer(
            &inbound,
            &message,
            &call_id,
            &a_leg,
            "re-INVITE",
            in_force,
            state,
        );
        return;
    }

    // A refresh with no SDP (RFC 4028 §10, RFC 3261 §14.2) on a call the media
    // engine anchors is answered from the session in force toward the caller,
    // as on a bridged leg, and goes no further. Relayed offerless, the callee's
    // 2xx would bring an offer that the engine takes for an answer to nothing,
    // and the caller's answer in its ACK would have nowhere to go.
    if from_a_leg
        && message.body.is_empty()
        && a_leg.dialog.last_sent_sdp.is_some()
        && state
            .rtpengine_sessions
            .as_ref()
            .is_some_and(|sessions| sessions.get(&a_leg.dialog.call_id).is_some())
    {
        // The 200 repeats the session in force, which makes it an offer: the
        // caller's ACK answers it, and is read as such.
        super::refresh_answer::answer_offerless_refresh(&inbound, &message, &call_id, state);
        return;
    }

    // The other party's session may not be modified: siphon answers the offer
    // itself and it goes no further (see `session_modification_bar`).
    if leg_session_modification_barred(state, &call_id, !from_a_leg) {
        let offerer = Offerer {
            from_a_leg,
            b_leg_branch: winner_b_leg.as_ref().map(|leg| leg.branch.as_str()),
        };
        answer_offer_toward_barred_leg(
            &inbound,
            &message,
            &call_id,
            offerer,
            false,
            in_force,
            "re-INVITE",
            state,
        );
        return;
    }

    // Glare prevention (RFC 3261 §14.1):
    //  (a) Don't forward a re-INVITE if the target hasn't ACKed the initial
    //      INVITE yet — the offer/answer from the initial transaction is
    //      still in flight.
    //  (b) Don't forward a second re-INVITE while one is already pending
    //      toward the same leg — two concurrent offer/answer exchanges
    //      would leave the media state undefined.
    // In either case we respond 491 Request Pending so the originator can
    // retry after a random delay per the RFC.
    let target_acked = if from_a_leg {
        winner_b_leg
            .as_ref()
            .map(|b| b.initial_acked)
            .unwrap_or(false)
    } else {
        a_leg.initial_acked
    };
    // The only obstacle being that siphon has not yet ACKed the target leg's
    // 2xx, the re-INVITE waits for that ACK rather than costing the originator
    // a 491 and the §14.1 wait (`hold_reinvite_for_ack`).
    if !target_acked && hold_reinvite_for_ack(&call_id, from_a_leg, &inbound, &message, state) {
        return;
    }
    if !target_acked {
        debug!(
            call_id = %call_id,
            from_a_leg = from_a_leg,
            "B2BUA: rejecting re-INVITE with 491 — target leg not yet ACKed"
        );
        let response = build_response(
            &message,
            491,
            "Request Pending",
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

    // `on_a_leg = !from_a_leg` because the "target" of the re-INVITE is the
    // OPPOSITE side from where it arrived. A re-INVITE from the A-leg is
    // forwarded toward the B-leg (and vice versa). Take-and-set the pending
    // flag atomically so the glare check races against nothing.
    let already_pending =
        state
            .call_actors
            .set_pending_reinvite(&call_id, /*on_a_leg=*/ !from_a_leg, true);
    if already_pending {
        debug!(
            call_id = %call_id,
            from_a_leg = from_a_leg,
            "B2BUA: rejecting re-INVITE with 491 — another re-INVITE already pending toward target"
        );
        let response = build_response(
            &message,
            491,
            "Request Pending",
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

    debug!(
        call_id = %call_id,
        from_a_leg = from_a_leg,
        "B2BUA: forwarding re-INVITE"
    );

    // Send 100 Trying to the re-INVITE sender
    let trying = build_response(
        &message,
        100,
        "Trying",
        state.identity.load().server.as_deref(),
        &[],
    );
    // Answer on the same listener the request arrived on so a multi-homed UDP
    // host keeps a symmetric source port (a peer that sent to :5066 rejects a
    // reply sourced from :5060). No-op for stream transports / single listener.
    send_message_from(
        trying,
        inbound.transport,
        inbound.remote_addr,
        inbound.connection_id,
        Some(inbound.local_addr),
        state,
    );

    // `@b2bua.on_reoffer`: relay the offer, refuse it, or answer it here.
    let offerer = Offerer {
        from_a_leg,
        b_leg_branch: winner_b_leg.as_ref().map(|leg| leg.branch.as_str()),
    };
    let hook = run_reoffer_hook(
        &call_id,
        &inbound,
        &message,
        offerer,
        false,
        in_force.as_deref(),
        state,
    );
    if hook.decision != ReofferDecision::Relay {
        // Nothing goes toward the target leg, so nothing is pending there.
        state
            .call_actors
            .set_pending_reinvite(&call_id, /*on_a_leg=*/ !from_a_leg, false);
        let response = decide_reoffer_here(
            &inbound,
            &message,
            &call_id,
            offerer,
            false,
            in_force.as_deref(),
            &hook.decision,
            state,
        );
        if response.status_code().is_some_and(|code| code >= 300) {
            restore_offerer_sdp(&call_id, offerer, in_force, state);
        }
        notify_reoffer_response(&call_id, hook.facts, &response, true, state);
        return;
    }
    let reoffer = hook.facts;

    // Build the forwarded re-INVITE with new Via/branch
    let branch = TransactionKey::generate_branch();

    let mut forwarded = hook.edited.unwrap_or_else(|| message.clone());
    // Register this branch for response routing back to the re-INVITE sender
    let reinvite_target = if from_a_leg {
        // A→B: forward to winning B-leg, rewrite A-leg → B-leg dialog headers
        if let Some(b_leg) = &winner_b_leg {
            crate::b2bua::actor::Dialog::rewrite_headers(
                &mut forwarded,
                &b_leg.dialog.call_id,
                a_leg.dialog.remote_tag.as_deref().unwrap_or(""),
                &b_leg.dialog.local_tag,
                b_leg.dialog.remote_tag.as_deref(),
            );
            Some((
                b_leg.transport.remote_addr,
                b_leg.transport.transport,
                b_leg.transport.local_addr,
                b_leg.transport.connection_id,
                b_leg.dialog.call_id.clone(),
                b_leg.dialog.local_tag.clone(),
            ))
        } else {
            // Unreachable since the one-legged arm above returns first, but a
            // request must never be dropped in silence: the originator would
            // retransmit to Timer F and learn nothing.
            warn!(call_id = %call_id, "B2BUA re-INVITE: no winning B-leg");
            let response = build_response(
                &message,
                500,
                "Server Internal Error",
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
    } else {
        // B→A: forward to A-leg, rewrite B-leg → A-leg dialog headers
        if let Some(b_leg) = &winner_b_leg {
            crate::b2bua::actor::Dialog::rewrite_headers(
                &mut forwarded,
                &a_leg.dialog.call_id,
                &b_leg.dialog.local_tag,
                a_leg.dialog.remote_tag.as_deref().unwrap_or(""),
                Some(&a_leg.dialog.local_tag),
            );
        }
        Some((
            a_leg.transport.remote_addr,
            a_leg.transport.transport,
            a_leg.transport.local_addr,
            a_leg.transport.connection_id,
            a_leg.dialog.call_id.clone(),
            a_leg.dialog.remote_tag.clone().unwrap_or_default(),
        ))
    };

    if let Some((
        destination,
        transport,
        target_local_addr,
        target_connection_id,
        leg_call_id,
        leg_from_tag,
    )) = reinvite_target
    {
        // Set Via with correct transport for the target leg.
        // Via host + port = the target leg's anchored socket: the A-leg's arrival
        // listener (family-correct, advertised identity) on a B→A forward, the
        // B-leg's flow socket on an A→B forward when it was dialled over one.
        // Unanchored legs keep the per-transport via_host/via_port.
        let transport_str = format!("{}", transport).to_uppercase();
        let (via_host, via_port) = if from_a_leg {
            b_leg_sent_by(target_local_addr, destination, state, &transport)
        } else {
            (
                state.a_leg_advertised_host(target_local_addr, &transport),
                state.a_leg_advertised_port(target_local_addr, &transport),
            )
        };
        let via_value = format!(
            "SIP/2.0/{} {}:{};branch={}",
            transport_str, via_host, via_port, branch,
        );
        forwarded.headers.set("Via", via_value);

        // Sanitize: strip headers that leak the other leg's identity/capabilities.
        // A B2BUA terminates the dialog — no cross-leg headers should pass through.
        if let Some(ref user_agent) = state.identity.load().user_agent {
            forwarded.headers.set("User-Agent", user_agent.clone());
        } else {
            forwarded.headers.remove("User-Agent");
        }
        forwarded.headers.remove("Server");
        forwarded.headers.remove("Allow");
        forwarded.headers.remove("Allow-Events");
        forwarded.headers.remove("Supported");
        forwarded.headers.remove("Require");
        forwarded.headers.remove("Proxy-Require");
        forwarded.headers.remove("P-Asserted-Identity");
        forwarded.headers.remove("P-Access-Network-Info");
        forwarded.headers.remove("Security-Verify");
        forwarded.headers.remove("Security-Client");
        forwarded.headers.remove("Authorization");
        forwarded.headers.remove("Proxy-Authorization");
        // Strip cross-leg Record-Route and Route — replace with target leg's route set
        forwarded.headers.remove("Record-Route");
        forwarded.headers.remove("Route");

        // Add target leg's dialog route set as Route headers
        let target_route_set = if from_a_leg {
            winner_b_leg
                .as_ref()
                .map(|b| b.dialog.route_set.clone())
                .unwrap_or_default()
        } else {
            a_leg.dialog.route_set.clone()
        };
        for route in &target_route_set {
            forwarded.headers.add("Route", route.clone());
        }

        // From/To: stitch URI string with dialog tag (RFC 3261 §12.2 —
        // dialog identity requires the tag). The URIs are captured at
        // INVITE-send time without tags; tags arrive in the 2xx and are
        // stored separately. ensure_tag survives the URI being reset by
        // a 401/407 retry path (which re-captures the bare URI).
        let (target_from_uri, target_from_tag, target_to_uri, target_to_tag) = if from_a_leg {
            let b = winner_b_leg.as_ref();
            (
                b.and_then(|b| b.dialog.local_from_uri.clone()),
                b.map(|b| b.dialog.local_tag.clone()),
                b.and_then(|b| b.dialog.remote_to_uri.clone()),
                b.and_then(|b| b.dialog.remote_tag.clone()),
            )
        } else {
            (
                a_leg.dialog.local_from_uri.clone(),
                Some(a_leg.dialog.local_tag.clone()),
                a_leg.dialog.remote_to_uri.clone(),
                a_leg.dialog.remote_tag.clone(),
            )
        };
        if let Some(uri) = target_from_uri {
            forwarded.headers.set(
                "From",
                crate::b2bua::actor::ensure_tag(&uri, target_from_tag.as_deref()),
            );
        }
        if let Some(uri) = target_to_uri {
            forwarded.headers.set(
                "To",
                crate::b2bua::actor::ensure_tag(&uri, target_to_tag.as_deref()),
            );
        }

        // Regenerate CSeq for the target leg's dialog (RFC 3261 — independent CSeq per dialog)
        let target_cseq = if from_a_leg {
            winner_b_leg
                .as_ref()
                .map(|b| b.dialog.local_cseq)
                .unwrap_or(1)
        } else {
            a_leg.dialog.local_cseq
        };
        forwarded
            .headers
            .set("CSeq", format!("{} INVITE", target_cseq));

        // Decrement Max-Forwards (RFC 7332 — B2BUAs MUST decrement)
        let _ = crate::proxy::core::decrement_max_forwards(&mut forwarded.headers);

        // Sanitize SDP: mask other leg's identity in o= and s= lines, and
        // rewrite the o= address for topology hiding — family-matched to the
        // target leg (same arrival socket as the Via above), so a v6 A-leg gets
        // a v6 o= address to go with its v6 Via.
        let sdp_addr = state.a_leg_advertised_host(target_local_addr, &transport);
        hide_sdp_identity(&mut forwarded.body, state, Some(&sdp_addr));

        // RTPEngine: rewrite re-INVITE SDP through offer to maintain media anchoring.
        // Without this, re-INVITE SDP passes through unmodified — if the remote side
        // includes stale or cross-wired RTP ports, media breaks (one-way audio).
        if !forwarded.body.is_empty() {
            match reoffer_through_media_engine(
                state,
                &a_leg.dialog.call_id,
                from_a_leg,
                inbound.remote_addr.ip(),
                &sip_call_id,
                &forwarded.body,
            ) {
                ReofferOutcome::NotAnchored => {}
                ReofferOutcome::Rewritten(rewritten_sdp) => {
                    forwarded.body = rewritten_sdp;
                    debug!(call_id = %call_id, "RTPEngine: rewrote re-INVITE SDP (offer)");
                }
                ReofferOutcome::NoOfferTag => {
                    warn!(
                        call_id = %call_id,
                        "B2BUA re-INVITE from the callee on a media session with no \
                         recorded answerer tag: rejecting with 488 rather than naming the \
                         caller to the media engine"
                    );
                    reject_unanchorable_offer(
                        &message,
                        &inbound,
                        state,
                        &call_id,
                        Some(!from_a_leg),
                    );
                    notify_reoffer_refused_here(&call_id, reoffer, 488, state);
                    return;
                }
                ReofferOutcome::Failed(error) => {
                    error!(
                        call_id = %call_id,
                        "RTPEngine offer for re-INVITE failed: {error}: rejecting the \
                         re-INVITE with 488 rather than forwarding SDP that routes both \
                         parties around the anchor"
                    );
                    reject_unanchorable_offer(
                        &message,
                        &inbound,
                        state,
                        &call_id,
                        Some(!from_a_leg),
                    );
                    notify_reoffer_refused_here(&call_id, reoffer, 488, state);
                    return;
                }
            }
        }

        // A hold relayed to a party that is holding the call itself is offered
        // `inactive` (RFC 3264 §8.4).
        if let Some(inactive) = state
            .call_actors
            .leg_last_sdp(&call_id, !from_a_leg)
            .and_then(|party| {
                crate::media::direction::hold_offer_toward_a_holding_party(&forwarded.body, &party)
            })
        {
            forwarded.body = inactive;
        }

        // Own the o= identity toward the leg this re-INVITE is sent to (RFC 3264
        // §8): stable per-leg session-id + monotonic version, applied AFTER any
        // rtpengine rewrite so siphon's o= is final on the wire (address left as
        // rtpengine/sanitize set it — §8 keys on the session-id, not the address).
        if !forwarded.body.is_empty() {
            if let Some(origin) = state
                .call_actors
                .reserve_leg_sdp_origin(&call_id, !from_a_leg)
            {
                stamp_sdp_origin(&mut forwarded.body, &state.sdp_name, &origin, None);
            }
        }

        // `media.sdp_strip_attributes`, last: after the media engine re-offer and
        // the o= stamp. The engine was handed the offer as the peer sent it.
        strip_relayed_sdp_attributes(&mut forwarded, state);

        // Update Content-Length after SDP rewrite (o=/s= and RTPEngine changes may alter body size)
        if !forwarded.body.is_empty() {
            forwarded
                .headers
                .set("Content-Length", forwarded.body.len().to_string());
        }

        // Rewrite RURI to target leg's remote Contact (RFC 3261 §12.2.1.1).
        // In-dialog requests MUST use the remote target from the last 2xx/INVITE.
        if let Some(ref uri_str) = target_remote_contact {
            if let Ok(parsed) = parse_uri_standalone(uri_str) {
                forwarded.start_line = StartLine::Request(crate::sip::message::RequestLine {
                    method: crate::sip::message::Method::Invite,
                    request_uri: parsed,
                    version: crate::sip::message::Version::sip_2_0(),
                });
            }
        }

        // Rewrite Contact to what we advertised to the target leg
        if let Some(ref contact) = target_local_contact {
            forwarded.headers.set("Contact", contact.clone());
        }

        // In-dialog requests follow the dialog route set (RFC 3261 §12.2.1.1):
        // send to the route-set first hop, not the cached INVITE next-hop. In an
        // IMS topology the INVITE was sent to a non-Record-Routing I-CSCF while
        // the dialog routes via the S-CSCF, so the cached leg destination is the
        // wrong target for an in-dialog re-INVITE (mirrors the PRACK/ACK/BYE
        // paths). Falls back to the cached destination when there is no route set.
        let (send_dest, send_transport) =
            resolve_in_dialog_destination(&target_route_set, state, destination, transport);

        // Track the re-INVITE branch → call_id for response routing.
        // Encode the direction so the response handler knows where to relay.
        // Store the originator's Via(s) so we can restore them on the response.
        let direction = if from_a_leg {
            "reinvite:a2b"
        } else {
            "reinvite:b2a"
        };
        let originator_vias = message
            .headers
            .get_all("Via")
            .map(|v| v.to_vec())
            .unwrap_or_default();
        let mut reinvite_leg = Leg::new_b_leg(
            leg_call_id,
            leg_from_tag,
            direction.to_string(),
            branch.clone(),
            LegTransport {
                remote_addr: send_dest,
                // Reuse the target leg's live connection (mirrors the framework
                // BYE) so a B→A forward writes on the connection the peer is on
                // rather than dialing its dead ephemeral source port.
                connection_id: target_connection_id,
                transport: send_transport,
                // Anchor the tracking leg on the target's socket (the A-leg's arrival
                // listener for B→A) so a post-teardown zombie re-ACK to this leg
                // still leaves from the right port on a multi-homed host.
                local_addr: target_local_addr,
            },
        );
        reinvite_leg.stored_vias = originator_vias;
        reinvite_leg.stored_cseq = message.headers.cseq().map(|c| c.to_string());
        // The originator's own From/To, kept verbatim for the same reason as its
        // Via and CSeq: RFC 3261 §8.2.6.2 requires the response to echo the
        // request being answered, and this re-INVITE is that request. The
        // forwarded response is a clone of the *responder's* 200, whose From/To
        // name the far leg's dialog, and swapping only the tags (what
        // `Dialog::rewrite_headers` does) leaves the far leg's URIs in place.
        // Both are in-dialog here, so the To arrives already tagged and is
        // echoed as-is — §8.2.6.2's "if a request contained a To tag ... the To
        // header field in the response MUST equal that of the request".
        reinvite_leg.stored_from = message.headers.from().map(|f| f.to_string());
        reinvite_leg.stored_to = message.headers.to().map(|t| t.to_string());
        // The route set the forwarded re-INVITE carries, so the ACK for its 200
        // is routed identically (RFC 3261 §12.2.1.1).
        reinvite_leg.dialog.route_set = target_route_set.clone();
        // The offer as the target leg is sent it. It is committed to that leg's
        // dialog only when the leg answers 2xx (`forward_reinvite_response`).
        reinvite_leg.offered_sdp = sdp_in_body(message_content_type(&forwarded), &forwarded.body);
        // The interval the relayed request asks for, which a 2xx without a
        // Session-Expires leaves siphon refreshing at (RFC 4028 §7.2).
        reinvite_leg.request_session_expires =
            crate::b2bua::session_timer::requested_interval_of(&forwarded.headers);
        // And what the originator asked of its own dialog, which siphon answers.
        reinvite_leg.session_refresh_request = Some(
            crate::b2bua::session_timer::session_refresh_request(&message.headers),
        );
        // Shown to `@b2bua.on_reoffer_answered` with the final response.
        reinvite_leg.reoffer = reoffer;
        state.call_actors.add_b_leg(&call_id, reinvite_leg);
        note_session_refresh_request(&call_id, from_a_leg, &message.headers, state);

        // Forward to the target leg. A→B: destination-keyed reuse via
        // stream_connections + pool/SNI. B→A: reuse the target leg's live
        // connection via the connection_map exactly like the framework BYE
        // (send_message_from → OutboundRouter → TLS/TCP distributor connection_map
        // lookup, dialing only on a miss); target_local_addr keeps the UDP egress
        // pinned for multi-homed source-port parity. If the target's TLS
        // connection is dead, dial its remote-target Contact instead of the dead
        // cached socket (RFC 3261 §12.2.1.1).
        let contact_fallback = contact_fallback_target(
            from_a_leg,
            send_dest,
            send_transport,
            target_connection_id,
            target_route_set.is_empty(),
            target_remote_contact.as_deref(),
            state,
        );
        if from_a_leg {
            send_b2bua_to_bleg(
                forwarded,
                send_transport,
                send_dest,
                target_local_addr,
                state,
            );
        } else if let Some(target) = contact_fallback {
            warn!(
                call_id = %call_id, dest = %target.address,
                "B2BUA re-INVITE B→A: stored TLS connection dead — dialing remote target Contact"
            );
            let data = Bytes::from(forwarded.to_bytes());
            send_to_target(
                data,
                &target,
                send_transport,
                ConnectionId::default(),
                target_local_addr,
                state,
            );
        } else {
            send_message_from(
                forwarded,
                send_transport,
                send_dest,
                target_connection_id,
                target_local_addr,
                state,
            );
        }

        // Increment the target leg's local CSeq after sending the re-INVITE
        if let Some(mut call) = state.call_actors.get_call_mut(&call_id) {
            if from_a_leg {
                if let Some(winner_idx) = call.winner {
                    if let Some(b_leg) = call.b_legs.get_mut(winner_idx) {
                        b_leg.dialog.local_cseq += 1;
                    }
                }
            } else {
                call.a_leg.dialog.local_cseq += 1;
            }
        }
    }

    // Reset session timer on successful re-INVITE (timer reset happens on 200 OK
    // via handle_b2bua_response which calls set_state — we reset the timer there)
}

/// Answer `491 Request Pending` to a re-INVITE or an UPDATE from the caller of
/// a call with no second party while a re-INVITE a script had siphon send
/// that caller is still in progress (RFC 3261 §14.2; RFC 3311 §5.2 for an
/// UPDATE that crosses an offer siphon has outstanding). The caller retries
/// after the wait of §14.1, and so does siphon when its own re-INVITE draws a
/// 491. Returns whether the request was answered here.
///
/// Keyed on the re-offer itself ([`script_reoffer_in_progress`]), which ends
/// with its final response, and not on the leg's `pending_reinvite` flag:
/// bridges claim that flag for a pairing as a whole, for longer than an
/// INVITE of theirs is outstanding on this dialog.
pub fn refuse_crossing_own_offer(
    inbound: &InboundMessage,
    message: &SipMessage,
    call_id: &str,
    state: &DispatcherState,
) -> bool {
    let no_second_party = state
        .call_actors
        .get_call(call_id)
        .is_some_and(|call| call.winner.is_none());
    if !no_second_party || !script_reoffer_in_progress(call_id, true) {
        return false;
    }
    debug!(call_id = %call_id, "B2BUA: a request crossing a re-INVITE siphon has in progress on the dialog: 491");
    let response = build_response(
        message,
        491,
        "Request Pending",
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
    true
}

/// Answer an in-dialog re-offer on a call siphon terminates itself.
///
/// Shared by the re-INVITE and UPDATE paths, which owe the same answer: the
/// offer goes to the media engine as a re-offer siphon answers locally
/// (`answer_local`), and the engine's answer is the body of the `200 OK`. The
/// engine decides the direction, so a `sendonly` hold comes back `recvonly`
/// (RFC 3264 §6.1) and a resume comes back `sendrecv`.
///
/// An offerless refresh (RFC 4028 §10) is answered with the leg's current media
/// instead, because RFC 3261 §13.2.1 makes the 2xx to an offerless INVITE carry
/// the offer.
///
/// Only a session the engine is the far side of gets here. A leg with no
/// session, or with one that relays to a second party (a leg parted from its
/// bridge), is answered by [`answer_unanchored_reoffer`] before this is
/// reached: the engine has nothing to answer that leg from on its own.
///
/// `@b2bua.on_reoffer` is shown the offer first, as on a bridged call and on a
/// leg the engine does not answer for, read against `in_force`, the
/// description the party had given before it. A handler that refuses it, or
/// answers it with an SDP of its own, decides ([`decide_reoffer_here`]). One
/// that answers it without (`offer.answer()`) gets the engine's answer, the
/// engine's current description of the leg, with the body and headers it put
/// beside it. `@b2bua.on_reoffer_answered` sees the response either way.
pub fn answer_one_legged_reoffer(
    inbound: &InboundMessage,
    message: &SipMessage,
    call_id: &str,
    a_leg: &Leg,
    what: &str,
    in_force: Option<Vec<u8>>,
    state: &DispatcherState,
) {
    let offerer = Offerer {
        from_a_leg: true,
        b_leg_branch: None,
    };
    // An UPDATE on the early dialog of a call siphon has not answered yet
    // (RFC 3311 §5.1).
    let early = state
        .call_actors
        .get_call(call_id)
        .is_some_and(|call| !matches!(call.state, CallState::Answered));
    let hook = run_reoffer_hook(
        call_id,
        inbound,
        message,
        offerer,
        early,
        in_force.as_deref(),
        state,
    );
    let extras = match &hook.decision {
        ReofferDecision::Relay => AnswerExtras::default(),
        ReofferDecision::TakeOver { sdp: None, extras } => extras.clone(),
        decision => {
            let response = decide_reoffer_here(
                inbound,
                message,
                call_id,
                offerer,
                early,
                in_force.as_deref(),
                decision,
                state,
            );
            if response.status_code().is_some_and(|code| code >= 300) {
                restore_offerer_sdp(call_id, offerer, in_force, state);
            }
            notify_reoffer_response(call_id, hook.facts, &response, true, state);
            return;
        }
    };
    match one_legged_engine_answer(inbound, message, call_id, a_leg, what, state) {
        Ok(sdp) => {
            let response = send_one_legged_ok_with(inbound, message, call_id, sdp, &extras, state);
            notify_reoffer_response(call_id, hook.facts, &response, true, state);
        }
        Err(status_code) => {
            // The offer was refused and never became the party's media
            // (RFC 3261 §14.1): the description it had is the one in force.
            restore_offerer_sdp(call_id, offerer, in_force, state);
            notify_reoffer_refused_here(call_id, hook.facts, status_code, state);
        }
    }
}

/// The media engine's answer to a one-legged re-offer: the SDP of the `200`,
/// empty where the call has no media backend and the refresh is accepted
/// without a body. The status the offer was refused with here otherwise:
/// `491` while the engine is making its own switch to T.38
/// (`fax-t38-busy`, the engine's glare), `488` for anything else, a switch
/// to T.38 on a call with no fax armed (`fax-not-armed`) among them.
fn one_legged_engine_answer(
    inbound: &InboundMessage,
    message: &SipMessage,
    call_id: &str,
    a_leg: &Leg,
    what: &str,
    state: &DispatcherState,
) -> Result<Vec<u8>, u16> {
    let (Some(rtpengine_set), Some(media_sessions), Some(profiles)) = (
        state.rtpengine_set.as_ref(),
        state.rtpengine_sessions.as_ref(),
        state.rtpengine_profiles.as_ref(),
    ) else {
        // No media backend at all: the leg carries whatever SDP the peer and
        // siphon agreed at answer, and there is nothing to re-negotiate. A
        // refresh is still a refresh, so accept it without a body.
        debug!(call_id = %call_id, what, "B2BUA: one-legged re-offer with no media backend — 200 without a body");
        return Ok(Vec::new());
    };

    let session = media_sessions.get(&a_leg.dialog.call_id);
    let profile = session
        .as_ref()
        .and_then(|session| profiles.get(&session.profile));
    let (Some(session), Some(profile)) = (session.as_ref(), profile) else {
        warn!(
            call_id = %call_id,
            what,
            "B2BUA: one-legged re-offer on a call with no media session — 488 rather than an \
             answer describing a media path that does not exist"
        );
        reject_unanchorable_offer(message, inbound, state, call_id, Some(true));
        return Err(488);
    };

    // The A-leg is the offering party on a one-legged call, so its own tag is
    // what identifies it to the engine.
    let Some(offer_tag) = session.offer_tag(true) else {
        warn!(call_id = %call_id, what, "B2BUA: one-legged re-offer with no recorded offerer tag — 488");
        reject_unanchorable_offer(message, inbound, state, call_id, Some(true));
        return Err(488);
    };

    // An offerless refresh asks us for the offer; answer from the media the leg
    // last described, which is what the engine is already wired to. The offer
    // is the SDP the request carries, alone or as a part of a multipart body
    // (RFC 5621 §3): the engine is handed the session description, never the
    // MIME framing around it.
    let offer = match description_given(message) {
        Some(offer) => offer,
        None => match a_leg.last_sdp.as_ref() {
            Some(sdp) => sdp.clone(),
            None => {
                warn!(
                    call_id = %call_id,
                    what,
                    "B2BUA: offerless one-legged re-offer with no stored media to offer back — 488"
                );
                reject_unanchorable_offer(message, inbound, state, call_id, Some(true));
                return Err(488);
            }
        },
    };

    let mut answer_flags = profile.answer.clone();
    // Pin media ingress where this request actually came from, as the offer path
    // does: a handset that changed network re-offers from a new public address.
    // By the offering party's own policy, which for the one party of a session
    // the engine answered itself is this same `answer` half.
    session.party_ingress(true).stamp_ingress(
        &mut answer_flags,
        profiles,
        inbound.remote_addr.ip(),
    );
    answer_flags.stamp_sip_call_id_of(message);

    // A leg joined into another call's relay (`bridge_join`) is answered by
    // its own engine call with `reoffer`, which keeps the join: the engine
    // refuses a second `answer_local` there, since a re-answer would free the
    // endpoint the join uses. Its engine leg is the one the join named, which
    // for a phone offered early is its tag on the allocation, not the
    // session's offerer tag.
    let joined_leg = state
        .call_actors
        .bridge(call_id)
        .and_then(|context| context.joined)
        .and_then(|joined| {
            joined
                .engine_leg_of(&a_leg.dialog.call_id)
                .map(|(engine_call_id, tag)| (engine_call_id.to_string(), tag.to_string()))
        });
    let answer_sdp = match &joined_leg {
        Some((engine_call_id, tag)) => crate::script::blocking::block_on_released(
            rtpengine_set.reoffer(engine_call_id, tag, &offer, &answer_flags),
        ),
        None => crate::script::blocking::block_on_released(rtpengine_set.answer_local(
            session.rtpengine_id(),
            offer_tag,
            &String::from_utf8_lossy(&offer),
            &answer_flags,
        ))
        .map(String::into_bytes),
    };

    match answer_sdp {
        Ok(sdp) => {
            // The answer is the session description now in force on the leg, under
            // the dialog's own `o=` at its next version (RFC 3264 §8): the engine
            // numbers its answers on its own, and the caller has seen SDP from
            // siphon in between.
            let mut answer = sdp;
            continue_sdp_origin_toward_leg(state, call_id, true, "application/sdp", &mut answer);
            debug!(call_id = %call_id, what, "B2BUA: answered a one-legged re-offer from the media engine");
            Ok(answer)
        }
        // The engine is switching the call to T.38 itself: the two offers
        // crossed, which is glare (RFC 3261 §14.2), and the party tries again
        // after its own backoff once siphon's re-INVITE is settled.
        Err(error) if error.refusal_token() == Some("fax-t38-busy") => {
            debug!(
                call_id = %call_id,
                what,
                "B2BUA: a one-legged re-offer crossed the media engine's own switch to T.38 — 491"
            );
            refuse_offer_with(
                message,
                inbound,
                state,
                call_id,
                Some(true),
                (491, "Request Pending"),
            );
            Err(491)
        }
        Err(error) => {
            error!(
                call_id = %call_id,
                what,
                "B2BUA: the media engine refused a one-legged re-offer: {error} — 488 rather than \
                 an answer it will not honour"
            );
            reject_unanchorable_offer(message, inbound, state, call_id, Some(true));
            Err(488)
        }
    }
}

/// Send the `200 OK` for a one-legged re-offer, with `body` as its SDP.
///
/// The re-offer is a session refresh request too (RFC 4028 §7.4). With no other
/// party to relay it to, siphon answers it itself (§9): the 2xx answers the
/// request's session timer and restarts the session on the dialog.
pub fn send_one_legged_ok(
    inbound: &InboundMessage,
    message: &SipMessage,
    call_id: &str,
    body: Vec<u8>,
    state: &DispatcherState,
) {
    send_one_legged_ok_with(
        inbound,
        message,
        call_id,
        body,
        &AnswerExtras::default(),
        state,
    );
}

/// [`send_one_legged_ok`] with what a script put beside the answer
/// (`offer.answer(body=…, headers=…)`): its body as a part of a multipart
/// body with the SDP (RFC 5621 §3), and its headers. Returns the response
/// sent.
pub fn send_one_legged_ok_with(
    inbound: &InboundMessage,
    message: &SipMessage,
    call_id: &str,
    body: Vec<u8>,
    extras: &AnswerExtras,
    state: &DispatcherState,
) -> SipMessage {
    let response = build_one_legged_ok(inbound, message, call_id, body, extras, state);
    send_message_from(
        response.clone(),
        inbound.transport,
        inbound.remote_addr,
        inbound.connection_id,
        Some(inbound.local_addr),
        state,
    );
    response
}

/// The `200` [`send_one_legged_ok_with`] sends, built and not sent: the
/// caller of an offerless refresh puts it under retransmission first.
pub(super) fn build_one_legged_ok(
    inbound: &InboundMessage,
    message: &SipMessage,
    call_id: &str,
    body: Vec<u8>,
    extras: &AnswerExtras,
    state: &DispatcherState,
) -> SipMessage {
    let mut response = build_response(
        message,
        200,
        "OK",
        state.identity.load().server.as_deref(),
        &[],
    );
    // A 2xx to a target refresh request carries siphon's Contact on the dialog
    // it arrived on (RFC 3261 §12.2.2, §13.3.1.4; RFC 3311 §5.2). Every caller
    // here answers a leg's A-side dialog.
    if let Some(contact) = local_answer_contact(state, call_id, AnsweringDialog::Caller, inbound) {
        response.headers.set("Contact", contact);
    }
    note_session_refresh_request(call_id, true, &message.headers, state);
    negotiate_relayed_session_timer(
        call_id,
        true,
        Some(&message.headers),
        &mut response.headers,
        state,
    );
    let sdp = (!body.is_empty()).then_some(body.as_slice());
    if let Err(why) = extras.apply(&mut response, sdp) {
        // The body was proven to take the SDP part when the handler gave it,
        // and the answer is already the engine's: it goes out, on its own.
        error!(call_id = %call_id, "B2BUA: the script's body cannot go beside the answer ({why}): sending the answer alone");
        let alone = AnswerExtras {
            body: None,
            headers: extras.headers.clone(),
            supported: extras.supported.clone(),
        };
        if let Err(why) = alone.apply(&mut response, sdp) {
            error!(call_id = %call_id, "B2BUA: the answer could not be framed: {why}");
        }
    }
    response
}

/// Stamp `flags` with the formats the party on the caller's slot
/// (`on_a_leg`) or the callee's of the call whose caller's dialog is
/// `a_leg_sip_call_id` has agreed in its own dialog, for a command whose
/// result goes to that party (RFC 3264 §8.3.2). A party that is not there, or
/// has agreed nothing, stamps nothing.
pub(crate) fn stamp_agreed_formats_of_leg(
    state: &DispatcherState,
    a_leg_sip_call_id: &str,
    on_a_leg: bool,
    flags: &mut crate::rtpengine::NgFlags,
) {
    let Some(leg) = state
        .call_actors
        .find_by_sip_call_id(a_leg_sip_call_id)
        .and_then(|internal_call_id| state.call_actors.clone_leg(&internal_call_id, on_a_leg))
    else {
        return;
    };
    flags.stamp_receiver_formats(leg.agreed_formats(), &leg.dialog.call_id);
}

/// What the media engine made of an offer one party of an anchored call re-offers.
pub enum ReofferOutcome {
    /// The call's media is not anchored: the offer goes on as it is.
    NotAnchored,
    /// The engine's offer, facing the other party.
    Rewritten(Vec<u8>),
    /// The engine session has no tag for the offering party, so it cannot be
    /// named to the engine without claiming to be the other one.
    NoOfferTag,
    /// The engine refused the offer.
    Failed(String),
}

/// Re-offer `offer`, from the caller when `from_a_leg` and else from the callee,
/// through the media engine anchoring the call keyed by `a_leg_call_id`, with
/// media ingress pinned to `received_from` where the offering party's own policy
/// asks for it ([`crate::rtpengine::MediaSession::party_ingress`]) and the offer
/// filed under `offerer_sip_call_id`, the Call-ID of the offering party's own
/// dialog.
///
/// The offering party is named by its own tag: the engine resolves the
/// re-offering party by tag and answers with the leg facing the other one, so the
/// other party's tag would come back wired to the wrong leg.
///
/// The command is shaped by the side of the profile that describes the party
/// the rewritten offer is relayed to. A re-INVITE and an UPDATE both come
/// through here.
pub fn reoffer_through_media_engine(
    state: &DispatcherState,
    a_leg_call_id: &str,
    from_a_leg: bool,
    received_from: std::net::IpAddr,
    offerer_sip_call_id: &str,
    offer: &[u8],
) -> ReofferOutcome {
    reoffer_through_engine(
        state,
        a_leg_call_id,
        from_a_leg,
        received_from,
        offerer_sip_call_id,
        offer,
        false,
    )
}

/// [`reoffer_through_media_engine`] for an offer that is an *answer* to one
/// the party already holds the ports of (the ACK to an offerless refresh's
/// `200`): an engine that could take it only by replacing the session fails it
/// instead, as a replacement would leave that party signalled with the old
/// ports.
pub fn reoffer_in_place_through_media_engine(
    state: &DispatcherState,
    a_leg_call_id: &str,
    from_a_leg: bool,
    received_from: std::net::IpAddr,
    offerer_sip_call_id: &str,
    offer: &[u8],
) -> ReofferOutcome {
    reoffer_through_engine(
        state,
        a_leg_call_id,
        from_a_leg,
        received_from,
        offerer_sip_call_id,
        offer,
        true,
    )
}

fn reoffer_through_engine(
    state: &DispatcherState,
    a_leg_call_id: &str,
    from_a_leg: bool,
    received_from: std::net::IpAddr,
    offerer_sip_call_id: &str,
    offer: &[u8],
    in_place: bool,
) -> ReofferOutcome {
    let (Some(rtpengine_set), Some(media_sessions), Some(profiles)) = (
        &state.rtpengine_set,
        &state.rtpengine_sessions,
        &state.rtpengine_profiles,
    ) else {
        return ReofferOutcome::NotAnchored;
    };
    let Some(session) = media_sessions.get(a_leg_call_id) else {
        return ReofferOutcome::NotAnchored;
    };
    // Shaped for the party the engine's result is relayed to, the other one:
    // by its own side of the profile, whoever offers
    // ([`crate::rtpengine::MediaSession::party_shape`]).
    let Some(mut offer_flags) = session.party_shape(!from_a_leg).resolve(profiles) else {
        return ReofferOutcome::NotAnchored;
    };
    let Some(offer_tag) = session.offer_tag(from_a_leg) else {
        return ReofferOutcome::NoOfferTag;
    };
    // Pin media ingress to where the offer actually came from, the way the initial
    // offer does: a client that changed network re-offers from a new public
    // address, and the engine gates the leg on the last hint it was given. The
    // SDP is the offering party's, so the policy that asks for the pin is that
    // party's own, not the `offer` half's: a callee that re-offers was set up
    // under the `answer` half.
    session
        .party_ingress(from_a_leg)
        .stamp_ingress(&mut offer_flags, profiles, received_from);
    offer_flags.stamp_sip_call_id(offerer_sip_call_id);
    // The result is relayed to the other party, which keeps the numbers it has
    // agreed in its own dialog (RFC 3264 §8.3.2).
    stamp_agreed_formats_of_leg(state, a_leg_call_id, !from_a_leg, &mut offer_flags);
    let reoffered = if in_place {
        crate::script::blocking::block_on_released(rtpengine_set.reoffer_in_place(
            session.rtpengine_id(),
            offer_tag,
            offer,
            &offer_flags,
        ))
    } else {
        crate::script::blocking::block_on_released(rtpengine_set.reoffer(
            session.rtpengine_id(),
            offer_tag,
            offer,
            &offer_flags,
        ))
    };
    match reoffered {
        Ok(rewritten) => ReofferOutcome::Rewritten(rewritten),
        Err(error) => ReofferOutcome::Failed(error.to_string()),
    }
}
