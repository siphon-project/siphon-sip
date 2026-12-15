//! An inbound UPDATE on a bridged call (RFC 3311).
use crate::b2bua::reoffer::ReofferDecision;
use crate::dispatcher::*;

/// Bridge an in-dialog UPDATE (RFC 3311) across the B2BUA.
///
/// Mirrors `handle_b2bua_reinvite` minus the INVITE-specific bits:
///   * no 491 glare gate once the call is answered: both parties get the
///     other's UPDATE and each refuses the one that crosses its own
///     (RFC 3311 §5.2). Before the answer siphon decides it, since the offer
///     may only cross when both early dialogs can carry it
///     ([`early_dialog_update`])
///   * no ACK on 2xx — RFC 3311 §5.4: UPDATE is a normal non-INVITE
///     transaction; the 2xx ACK rule applies to INVITE only
///   * SDP / RTPEngine path is conditional on a non-empty body — empty-body
///     UPDATEs (RFC 4028 session-timer refresh — the common case) bridge
///     headers only
///
/// Tracking uses the `update:` / `update_done:` target_uri prefixes so that
/// concurrent re-INVITE and UPDATE on the same dialog don't collide on a
/// single B-leg slot.
#[allow(clippy::too_many_lines)] // TODO(1.9.0 split): decomposed by the dispatcher module split. handle_b2bua_update
pub fn handle_b2bua_update(inbound: InboundMessage, message: SipMessage, state: &DispatcherState) {
    let sip_call_id = message
        .headers
        .get("Call-ID")
        .map(|s| s.to_string())
        .unwrap_or_default();

    let call_id = match state.call_actors.find_by_message(&message) {
        Some(id) => id,
        None => {
            // Raced a concurrent teardown. 481 like the no-dialog-leg arm below
            // (RFC 3311 UPDATE, answered per RFC 3261 §12.2.2).
            warn!(sip_call_id = %sip_call_id, "B2BUA UPDATE: no matching call — 481");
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
    // never by source socket (RFC 3311 UPDATE; same reconnect/NAT hazard as the
    // re-INVITE path). A Call-ID matching no live dialog leg is answered 481.
    let from_tag = message.typed_from().ok().flatten().and_then(|na| na.tag);
    let from_a_leg = match state
        .call_actors
        .get_call(&call_id)
        .and_then(|call| call.request_direction(&sip_call_id, from_tag.as_deref()))
    {
        Some(crate::b2bua::actor::LegSide::A) => true,
        Some(crate::b2bua::actor::LegSide::B) => false,
        None => {
            warn!(sip_call_id = %sip_call_id, "B2BUA UPDATE: Call-ID matches no dialog leg — 481");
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

    // An offer that crosses a colleague being moved onto or off this call
    // (`adopt_peer`) would renegotiate the media under it: glare (RFC 3311 §5.2).
    if description_given(&message).is_some()
        && refuse_during_peer_adoption(&inbound, &message, &call_id, state)
    {
        return;
    }

    // Flow refresh (RFC 5626 / RFC 3261 §12.2.2): re-anchor the originating leg
    // on the arrival flow so later in-dialog requests reach the live connection.
    // Done before the snapshot so the clones carry it. Not while the leg's
    // INVITE is pending: its responses and its CANCEL follow the INVITE
    // (`in_dialog_request_moves_flow`).
    let refreshed_contact = message
        .headers
        .get("Contact")
        .or_else(|| message.headers.get("m"))
        .map(|value| crate::b2bua::actor::extract_contact_uri(value));
    // The callee's leg the UPDATE arrived on, by the Via branch of its INVITE:
    // the winner, or before anybody has answered the pending leg whose early
    // dialog the request names (RFC 3311 §5.1 has either party send one there).
    let origin_branch = if from_a_leg {
        None
    } else {
        state.call_actors.get_call(&call_id).and_then(|call| {
            call.winner
                .or_else(|| call.early_request_leg(&sip_call_id, from_tag.as_deref()))
                .and_then(|index| call.b_legs.get(index))
                .map(|leg| leg.branch.clone())
        })
    };
    if let Some(mut call) = state.call_actors.get_call_mut(&call_id) {
        let moves_flow = call.in_dialog_request_moves_flow(from_a_leg);
        let origin_leg: Option<&mut Leg> = match origin_branch.as_deref() {
            None if from_a_leg => Some(&mut call.a_leg),
            None => None,
            Some(branch) => call.find_b_leg_by_branch_mut(branch).map(|(_, leg)| leg),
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

    // A call nobody has answered: an UPDATE without an offer is answered here,
    // and one with an offer crosses only when both early dialogs can carry it,
    // refused otherwise by what RFC 3311 §5.2 has a UAS do.
    let early = early_dialog_update(
        &inbound,
        &message,
        &call_id,
        from_a_leg,
        origin_branch.as_deref(),
        state,
    );
    if early == EarlyUpdate::Answered {
        return;
    }
    let on_early_dialog = early == EarlyUpdate::Relay;

    // A leg of a formed controller bridge: the other party is another call
    // actor, and the offer is relayed to it there.
    if from_a_leg
        && !on_early_dialog
        && crate::dispatcher::b2bua::relay_bridged_offer(&inbound, &message, &call_id, state)
    {
        return;
    }
    // An offer that crosses a re-INVITE siphon has in progress on a dialog
    // with no second party (RFC 3311 §5.2): 491.
    if from_a_leg
        && !on_early_dialog
        && description_given(&message).is_some()
        && crate::dispatcher::b2bua::refuse_crossing_own_offer(&inbound, &message, &call_id, state)
    {
        return;
    }
    // A leg with no second party and no session the engine answers for it: a
    // leg parted from its bridge. Before its offer is taken for its media.
    if from_a_leg
        && !on_early_dialog
        && crate::dispatcher::b2bua::answer_unanchored_reoffer(&inbound, &message, &call_id, state)
    {
        return;
    }

    // The description the offering party last gave on its dialog, before the
    // lines below replace it (see the re-INVITE path).
    let offerer = Offerer {
        from_a_leg,
        b_leg_branch: origin_branch.as_deref(),
    };
    let in_force = offerer.last_sdp(&call_id, state);

    // Track the offerer's own new endpoint SDP (its UPDATE offer, raw) so a
    // later siphon-terminated transfer offers this leg's current media if it is
    // the survivor.
    if let Some(description) = description_given(&message) {
        if from_a_leg {
            state
                .call_actors
                .set_leg_last_sdp(&call_id, true, &description);
        } else if let Some(branch) = origin_branch.as_deref() {
            state
                .call_actors
                .update_b_leg_on(&call_id, branch, |leg| leg.last_sdp = Some(description));
        }
    }

    // Snapshot routing info + per-leg contacts AFTER the flow refresh. The
    // callee's leg is the winner, or on the early dialog the one the caller's
    // session is shared with.
    let (a_leg, winner_b_leg) = match state.call_actors.get_call(&call_id) {
        Some(call) => {
            let index = if on_early_dialog {
                call.bridged_b_leg_index()
            } else {
                call.winner
            };
            let b_leg = index.and_then(|i| call.b_legs.get(i).cloned());
            (call.a_leg.clone(), b_leg)
        }
        None => return,
    };
    // The callee's leg by the Via branch of its INVITE from here on: a leg's
    // position on the call moves when one ahead of it is taken off.
    let callee_branch = winner_b_leg.as_ref().map(|leg| leg.branch.clone());

    // An UPDATE from a callee that is not the call's other party: a pending
    // branch on a call siphon answered itself, or one that ended meanwhile. It
    // is on no dialog an UPDATE could cross from (RFC 3261 §12.2.2).
    if !from_a_leg && winner_b_leg.is_none() {
        warn!(sip_call_id = %sip_call_id, "B2BUA UPDATE: from a callee that is not the call's other party — 481");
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

    let (target_remote_contact, target_local_contact) = if from_a_leg {
        winner_b_leg
            .as_ref()
            .map(|b| {
                (
                    b.dialog.remote_contact.clone(),
                    b.dialog.local_contact.clone(),
                )
            })
            .unwrap_or((None, None))
    } else {
        (
            a_leg.dialog.remote_contact.clone(),
            a_leg.dialog.local_contact.clone(),
        )
    };

    // A call with no second leg: siphon is the far party, so the UPDATE is
    // answered here rather than forwarded. Before this the no-B-leg arm below
    // returned after the `100 Trying` and sent no final response at all, so the
    // originator's non-INVITE transaction ran to Timer F — and a session-timer
    // refresh sent as an UPDATE (RFC 4028 §10) that is never answered ends the
    // call when the refresher gives up.
    if from_a_leg && winner_b_leg.is_none() {
        crate::dispatcher::b2bua::answer_one_legged_reoffer(
            &inbound, &message, &call_id, &a_leg, "UPDATE", in_force, state,
        );
        return;
    }

    // The other party's session may not be modified: siphon answers the offer
    // itself and it goes no further (see `session_modification_bar`).
    let target_barred = if from_a_leg {
        winner_b_leg
            .as_ref()
            .is_some_and(|leg| bars_session_modification(state, leg))
    } else {
        bars_session_modification(state, &a_leg)
    };
    if target_barred {
        crate::dispatcher::b2bua::answer_offer_toward_barred_leg(
            &inbound,
            &message,
            &call_id,
            offerer,
            on_early_dialog,
            in_force,
            "UPDATE",
            state,
        );
        return;
    }

    debug!(
        call_id = %call_id,
        from_a_leg = from_a_leg,
        has_body = !message.body.is_empty(),
        "B2BUA: forwarding UPDATE"
    );

    // Send 100 Trying so the originator stops T1-backoff retransmits while we
    // forward. UPDATE responses are usually fast, but the 100 keeps the
    // request-side UAC quiet over UDP if the far end stalls.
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
    let hook = run_reoffer_hook(
        &call_id,
        &inbound,
        &message,
        offerer,
        on_early_dialog,
        in_force.as_deref(),
        state,
    );
    if hook.decision != ReofferDecision::Relay {
        let response = decide_reoffer_here(
            &inbound,
            &message,
            &call_id,
            offerer,
            on_early_dialog,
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

    let branch = TransactionKey::generate_branch();
    let mut forwarded = hook.edited.unwrap_or_else(|| message.clone());

    let update_target = if from_a_leg {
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
            warn!(call_id = %call_id, "B2BUA UPDATE: no winning B-leg");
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
    )) = update_target
    {
        // Via host + port = the target leg's anchored socket (see the re-INVITE
        // forward above for the A/B split).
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

        // Strip cross-leg headers (same set as re-INVITE bridging).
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
        // The preconditions in the offer are the other party's to meet, so
        // their option tag crosses where the call's policy passes them end to
        // end (RFC 3312 §11).
        relay_precondition_tag(
            &message.headers,
            &mut forwarded.headers,
            &state.resolve_header_policy(&call_id),
        );
        forwarded.headers.remove("P-Asserted-Identity");
        forwarded.headers.remove("P-Access-Network-Info");
        forwarded.headers.remove("Security-Verify");
        forwarded.headers.remove("Security-Client");
        forwarded.headers.remove("Authorization");
        forwarded.headers.remove("Proxy-Authorization");
        forwarded.headers.remove("Record-Route");
        forwarded.headers.remove("Route");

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

        // From/To: stitch the target leg's URI string with the dialog tag.
        // The URI strings are captured at INVITE-send time without tags;
        // the tags arrive in the 2xx response and are stored separately
        // (see the splice at the 2xx capture path). Use ensure_tag so
        // we're robust to the splice not having run (e.g. a 401/407
        // retry path that resets remote_to_uri after the original 2xx,
        // or an early-dialog UPDATE before the 2xx — RFC 3311 §5.2).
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

        // CSeq: target leg's local sequence + UPDATE method. Per RFC 3311
        // §6, UPDATE shares the dialog's CSeq sequence with INVITE/BYE.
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
            .set("CSeq", format!("{} UPDATE", target_cseq));

        let _ = crate::proxy::core::decrement_max_forwards(&mut forwarded.headers);

        // Body-aware media handling: empty-body UPDATE (session-timer
        // refresh) bypasses SDP rewrite and rtpengine entirely.
        if !forwarded.body.is_empty() {
            // Family-matched to the target leg (same arrival socket as the Via).
            let sdp_addr = state.a_leg_advertised_host(target_local_addr, &transport);
            hide_sdp_identity(&mut forwarded.body, state, Some(&sdp_addr));

            if !update_offer_through_media_engine(
                &inbound,
                &message,
                &call_id,
                &a_leg.dialog.call_id,
                from_a_leg,
                &mut forwarded.body,
                state,
            ) {
                notify_reoffer_refused_here(&call_id, reoffer, 488, state);
                return;
            }
            // Own the o= identity toward the leg this UPDATE is sent to (RFC 3264
            // §8), after any rtpengine rewrite.
            let identity = if from_a_leg {
                callee_branch.as_deref().and_then(|branch| {
                    state
                        .call_actors
                        .update_b_leg_on(&call_id, branch, |leg| leg.dialog.reserve_sdp_origin())
                })
            } else {
                state.call_actors.reserve_leg_sdp_origin(&call_id, true)
            };
            if let Some(origin) = identity {
                stamp_sdp_origin(&mut forwarded.body, &state.sdp_name, &origin, None);
            }
            // `media.sdp_strip_attributes`, last: after the media engine re-offer
            // and the o= stamp.
            strip_relayed_sdp_attributes(&mut forwarded, state);
            forwarded
                .headers
                .set("Content-Length", forwarded.body.len().to_string());
        }

        // RURI = target leg's remote Contact (RFC 3261 §12.2.1.1).
        if let Some(ref uri_str) = target_remote_contact {
            if let Ok(parsed) = parse_uri_standalone(uri_str) {
                forwarded.start_line = StartLine::Request(crate::sip::message::RequestLine {
                    method: crate::sip::message::Method::Update,
                    request_uri: parsed,
                    version: crate::sip::message::Version::sip_2_0(),
                });
            }
        }

        if let Some(ref contact) = target_local_contact {
            forwarded.headers.set("Contact", contact.clone());
        }

        // In-dialog requests follow the dialog route set (RFC 3261 §12.2.1.1):
        // send to the route-set first hop, not the cached INVITE next-hop. In an
        // IMS topology the INVITE was sent to a non-Record-Routing I-CSCF while
        // the dialog routes via the S-CSCF, so the cached leg destination is the
        // wrong target for an in-dialog UPDATE (mirrors the PRACK/ACK/BYE paths).
        // Falls back to the cached destination when there is no route set.
        let (send_dest, send_transport) =
            resolve_in_dialog_destination(&target_route_set, state, destination, transport);

        // Track the UPDATE branch under "update:" so the response handler
        // routes the cross-leg response correctly without colliding with a
        // concurrent re-INVITE on the same dialog.
        let direction = if from_a_leg {
            "update:a2b"
        } else {
            "update:b2a"
        };
        let originator_vias = message
            .headers
            .get_all("Via")
            .map(|v| v.to_vec())
            .unwrap_or_default();
        let mut update_leg = Leg::new_b_leg(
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
        update_leg.stored_vias = originator_vias;
        // The response goes back where this request came from (RFC 3261
        // §18.2.2), which before the answer need not be where the leg's INVITE
        // did.
        update_leg.request_source = Some(LegTransport {
            remote_addr: inbound.remote_addr,
            connection_id: inbound.connection_id,
            transport: inbound.transport,
            local_addr: Some(inbound.local_addr),
        });
        update_leg.stored_cseq = message.headers.cseq().map(|c| c.to_string());
        // See the re-INVITE tracking leg: the response forwarded to this
        // originator must echo this request's From/To (RFC 3261 §8.2.6.2), not
        // the responder-dialog URIs the relayed answer carries.
        update_leg.stored_from = message.headers.from().map(|f| f.to_string());
        update_leg.stored_to = message.headers.to().map(|t| t.to_string());
        // The offer as the target leg is sent it, committed to that leg's dialog
        // only when the leg answers 2xx (`forward_update_response`).
        update_leg.offered_sdp = sdp_in_body(message_content_type(&forwarded), &forwarded.body);
        // See the re-INVITE tracking leg: the interval the relayed request asks for.
        update_leg.request_session_expires =
            crate::b2bua::session_timer::requested_interval_of(&forwarded.headers);
        update_leg.session_refresh_request = Some(
            crate::b2bua::session_timer::session_refresh_request(&message.headers),
        );
        // Shown to `@b2bua.on_reoffer_answered` with the final response.
        update_leg.reoffer = reoffer;
        state.call_actors.add_b_leg(&call_id, update_leg);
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
                "B2BUA UPDATE B→A: stored TLS connection dead — dialing remote target Contact"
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

        // Bump local CSeq on the target leg after sending.
        if let Some(mut call) = state.call_actors.get_call_mut(&call_id) {
            if from_a_leg {
                if let Some((_, b_leg)) = callee_branch
                    .as_deref()
                    .and_then(|branch| call.find_b_leg_by_branch_mut(branch))
                {
                    b_leg.dialog.local_cseq += 1;
                }
            } else {
                call.a_leg.dialog.local_cseq += 1;
            }
        }
    }
}

/// The Request-URI of a request siphon sends inside a leg's dialog: the remote
/// target (RFC 3261 §12.2.1.1). It is also the digest `uri` a credentialed
/// retry of such a request must carry (RFC 7616 §3.4.6).
pub fn in_dialog_request_uri(dialog: &crate::b2bua::actor::Dialog) -> SipUri {
    dialog
        .remote_contact
        .as_deref()
        .and_then(|uri_str| parse_uri_standalone(uri_str).ok())
        .unwrap_or_else(|| {
            dialog
                .target_uri
                .as_deref()
                .and_then(|uri_str| parse_uri_standalone(uri_str).ok())
                .unwrap_or_else(|| SipUri::new("invalid".to_string()))
        })
}

/// Build an in-dialog request (NOTIFY, REFER, …) toward a leg, using that
/// leg's own dialog identity (Call-ID / tags / Route set / remote target).
///
/// Generalization of [`build_b2bua_bye`]: same From/To/Contact/Route/Via
/// construction, but the caller chooses the method, the CSeq number, any extra
/// headers, and an optional body. Used for siphon-originated `message/sipfrag`
/// NOTIFYs on a REFER subscription and for the outbound `call.refer()` REFER.
///
/// `cseq` is used as-is — the caller must have reserved (incremented) the leg's
/// `local_cseq` for this request first.
pub fn build_b2bua_in_dialog_request(
    leg: &crate::b2bua::actor::Leg,
    state: &DispatcherState,
    method: Method,
    cseq: u32,
    extra_headers: &[(&str, String)],
    body: Option<(&str, Vec<u8>)>,
) -> Option<SipMessage> {
    let dialog = &leg.dialog;
    let method_str = method.as_str().to_string();

    let ruri = in_dialog_request_uri(dialog);

    let transport_str = format!("{}", leg.transport.transport).to_uppercase();
    let branch = TransactionKey::generate_branch();
    // Sent-by is the socket this leg is anchored on (see `leg_sent_by`).
    let (via_host, via_port) = leg_sent_by(leg, state);
    let via = format!(
        "SIP/2.0/{} {}:{};branch={}",
        transport_str, via_host, via_port, branch,
    );

    let from_header = match &dialog.local_from_uri {
        Some(uri) => crate::b2bua::actor::ensure_tag(uri, Some(&dialog.local_tag)),
        None => format!(
            "<{}>;tag={}",
            dialog.local_contact.as_deref().unwrap_or("sip:invalid"),
            dialog.local_tag,
        ),
    };
    let to_header = match &dialog.remote_to_uri {
        Some(uri) => crate::b2bua::actor::ensure_tag(uri, dialog.remote_tag.as_deref()),
        None => {
            let to_uri = dialog
                .remote_contact
                .as_deref()
                .unwrap_or(dialog.target_uri.as_deref().unwrap_or("sip:invalid"));
            match &dialog.remote_tag {
                Some(tag) => format!("<{}>;tag={}", to_uri, tag),
                None => format!("<{}>", to_uri),
            }
        }
    };

    let mut builder = SipMessageBuilder::new()
        .request(method, ruri)
        .via(via)
        .from(from_header)
        .to(to_header)
        .call_id(dialog.call_id.clone())
        .cseq(format!("{cseq} {method_str}"))
        .header("Max-Forwards", "70".to_string());

    if let Some(ref contact) = dialog.local_contact {
        builder = builder.header("Contact", contact.clone());
    }
    let identity = state.identity.load();
    if let Some(ref user_agent) = identity.user_agent {
        builder = builder.header("User-Agent", user_agent.clone());
    } else if let Some(ref server) = identity.server {
        builder = builder.header("User-Agent", server.clone());
    }
    for route in &dialog.route_set {
        builder = builder.header("Route", route.clone());
    }
    for (name, value) in extra_headers {
        builder = builder.header(name, value.clone());
    }

    let builder = match body {
        Some((content_type, bytes)) => builder
            .content_type(content_type.to_string())
            .content_length(bytes.len())
            .body(bytes),
        None => builder.content_length(0),
    };

    match builder.build() {
        Ok(message) => Some(message),
        Err(error) => {
            warn!("B2BUA: failed to build in-dialog {method_str}: {error}");
            None
        }
    }
}
