//! Responses to a re-INVITE siphon forwarded between the two legs.

use crate::dispatcher::*;

/// Where a final response to a tracked re-INVITE came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReinviteResponseOrigin {
    /// Received from the party the re-INVITE was sent to.
    Wire,
    /// The `408` siphon stands in for when Timer B ends the re-INVITE with no
    /// response at all (RFC 3261 §17.1.1.2, §8.1.3.1). Nothing came from the
    /// party, so nothing is ACKed to it.
    TimerB,
}

/// A response to a re-INVITE siphon forwarded between the legs. Returns
/// `true` when the response was consumed here.
pub fn forward_reinvite_response(
    call_id: &str,
    branch: &str,
    message: &mut SipMessage,
    status_code: u16,
    response_source: SocketAddr,
    state: &DispatcherState,
    snapshot: &BLegResponseSnapshot,
) -> bool {
    // A challenge to a re-INVITE siphon originated (a session refresh, a hold, a
    // media re-anchor) is answered with credentials, and the retry's response
    // settles the re-INVITE.
    let tracked_reinvite = snapshot
        .b_leg_target
        .as_deref()
        .is_some_and(|target| target.starts_with("reinvite:"));
    if tracked_reinvite
        && retry_if_originated(call_id, branch, message, status_code, snapshot, state)
    {
        return true;
    }
    forward_reinvite_response_from(
        call_id,
        branch,
        message,
        status_code,
        response_source,
        state,
        snapshot,
        ReinviteResponseOrigin::Wire,
    )
}

/// [`forward_reinvite_response`] for a response from `origin`.
#[allow(clippy::too_many_arguments)]
pub fn forward_reinvite_response_from(
    call_id: &str,
    branch: &str,
    message: &mut SipMessage,
    status_code: u16,
    response_source: SocketAddr,
    state: &DispatcherState,
    snapshot: &BLegResponseSnapshot,
    origin: ReinviteResponseOrigin,
) -> bool {
    // Detect re-INVITE responses: target_uri starts with "reinvite:".
    // Re-INVITE tracking legs don't have actors — handled directly below.
    let reinvite_direction = snapshot
        .b_leg_target
        .as_deref()
        .and_then(|t| t.strip_prefix("reinvite:"));

    if let Some(direction) = reinvite_direction {
        let is_a2b = direction == "a2b";
        // The offer `@b2bua.on_reoffer_answered` is to be shown with the final
        // response, taken so that only one response ever shows it.
        let reoffer = take_reoffer_for_final(call_id, &snapshot.branch, status_code, state);

        // The responder's own dialog, read before the rewrites below put the
        // originator's Call-ID on a bridged re-INVITE's response: the ACK below
        // is its, and so is any BYE that has to follow that ACK.
        let responder_dialog_call_id = message.headers.call_id().cloned();
        owe_reinvite_ack(responder_dialog_call_id.as_deref(), status_code, state);

        // A siphon-originated re-INVITE (session-timer refresh / transfer media
        // re-anchor) has no originator leg — its tracking entry carries empty
        // stored Vias. Its response is absorbed (only used to ACK the responder),
        // so it must NOT be rewritten to the snapshot.a_leg identity nor Contact-sanitized:
        // the ACK is built from the responder's own 200. Only a bridged re-INVITE
        // (a real originator leg) rewrites the response identity.
        let is_bridged_reinvite = !snapshot.b_leg_stored_vias.is_empty();

        // Determine where to route the response: back to the leg that sent the re-INVITE.
        // A→B re-INVITE: response goes to A-leg, rewrite B-leg→A-leg headers
        // B→A re-INVITE: response goes to B-leg, rewrite A-leg→B-leg headers
        // The 4th element is the responder leg's anchored egress socket, so the
        // forwarded response leaves from the same socket that leg is bridged on
        // (A-leg: its arrival listener; B-leg: its flow socket, when dialled
        // with `call.dial(flow=…)`). A siphon-originated re-INVITE is forwarded
        // nowhere, and may be on a call with no B-leg at all (one siphon answered
        // or placed itself), so it never looks for a winning B-leg.
        let (resp_dest, resp_transport, resp_conn_id, resp_local_addr) =
            if is_a2b || !is_bridged_reinvite {
                (
                    snapshot.a_leg.transport.remote_addr,
                    snapshot.a_leg.transport.transport,
                    snapshot.a_leg.transport.connection_id,
                    snapshot.a_leg_local_addr,
                )
            } else {
                // B→A: send response to winning B-leg
                match state.call_actors.get_call(call_id) {
                    Some(call) => {
                        // The winner's position is read and used under one hold of the call's lock.
                        let winner = call.winner.and_then(|i| call.b_legs.get(i));
                        if let Some(b) = winner {
                            (
                                b.transport.remote_addr,
                                b.transport.transport,
                                ConnectionId::default(),
                                b.transport.local_addr,
                            )
                        } else {
                            warn!(call_id = %call_id, "B2BUA re-INVITE response: no winning B-leg");
                            return true;
                        }
                    }
                    None => return true,
                }
            };

        // The response's headers as they arrived, before the rewrites below: they
        // decide the responder dialog's session timer.
        let responder_headers = message.headers.clone();

        // The responder's OWN From/To, captured before the rewrite below edits
        // them in place — the same "capture before we overwrite it" the CSeq and
        // Contact below already do, and for the same consumer: the 2xx ACK that
        // goes back to the responder.
        //
        // That ACK is part of the responder's dialog, so RFC 3261 §13.2.2.4 /
        // §12.2.1.1 want the tags that dialog was established with. Building it
        // from `message` after the rewrite sent the *originator's* tag pair to
        // the responder — an A-leg tag pair on the B-leg dialog — which the
        // responder cannot match to the transaction it just answered, so it
        // retransmits its 200 until the ACK is repeated by the retransmission
        // handler. Only visible on a bridged re-INVITE: the siphon-originated
        // one skips the rewrite entirely, which is why the session-timer and
        // transfer re-anchor refreshes were unaffected.
        let responder_from = message.headers.from().cloned();
        let responder_to = message.headers.to().cloned();

        if is_bridged_reinvite && is_a2b {
            // A→B: response from B-leg → rewrite B-leg identifiers back to A-leg
            if let Some((ref _b_cid, ref b_ftag)) = snapshot.b_leg_dialog {
                crate::b2bua::actor::Dialog::rewrite_headers(
                    message,
                    &snapshot.a_leg.dialog.call_id,
                    b_ftag,
                    snapshot.a_leg.dialog.remote_tag.as_deref().unwrap_or(""),
                    Some(&snapshot.a_leg.dialog.local_tag),
                );
            }
        } else if is_bridged_reinvite {
            // B→A: response from A-leg → rewrite A-leg identifiers back to B-leg
            if let Some(call) = state.call_actors.get_call(call_id) {
                // The winner's position is read and used under one hold of the call's lock.
                if let Some(winner) = call.winner.and_then(|i| call.b_legs.get(i)) {
                    crate::b2bua::actor::Dialog::rewrite_headers(
                        message,
                        &winner.dialog.call_id,
                        snapshot.a_leg.dialog.remote_tag.as_deref().unwrap_or(""),
                        &winner.dialog.local_tag,
                        winner.dialog.remote_tag.as_deref(),
                    );
                }
            }
        }

        // Capture responder's CSeq before we overwrite it with the originator's.
        // The ACK sent to the responder must use the responder's CSeq (the one used
        // in the forwarded re-INVITE), not the originator's.
        let responder_cseq_num = message
            .headers
            .cseq()
            .and_then(|c| c.split_whitespace().next().map(|s| s.to_string()))
            .unwrap_or_else(|| "1".to_string());

        // Replace Via(s) and CSeq — restore the originator's Via headers and CSeq
        // from the re-INVITE (stored_vias/stored_cseq), NOT from the initial INVITE.
        // Both A→B and B→A use stored values captured when the re-INVITE arrived.
        message
            .headers
            .set_all("Via", snapshot.b_leg_stored_vias.clone());
        // Restore originator's CSeq (RFC 3261 §8.2.6.2 — response CSeq MUST
        // match the request being responded to, which is the originator's re-INVITE).
        if let Some(ref cseq) = snapshot.b_leg_stored_cseq {
            message.headers.set("CSeq", cseq.clone());
        }
        // ...and its From/To, from the same capture and under the same MUST.
        // The rewrite above swaps the tags but leaves the responder-dialog URIs,
        // so a hold/resume answered on the far leg came back to the originator
        // naming the far leg's host — its own re-INVITE's To answered with a
        // different URI than it sent. Only for a bridged re-INVITE: a
        // siphon-originated one is absorbed, not forwarded, and its ACK is built
        // from the responder's untouched 200.
        if is_bridged_reinvite {
            if let Some(ref from) = snapshot.b_leg_stored_from {
                message.headers.set("From", from.clone());
            }
            if let Some(ref to) = snapshot.b_leg_stored_to {
                message.headers.set("To", to.clone());
            }
        }

        // The responder's OWN Contact, taken before the sanitize below overwrites
        // it. That rewrite points Contact at siphon, which is right for the copy
        // forwarded to the other leg — in-dialog requests have to come back here
        // — but the ACK goes back to the responder, and RFC 3261 §13.2.2.4 wants
        // its Request-URI to be that party's remote target. Reading it afterwards
        // addressed the ACK to siphon's own URI, so the responder did not accept
        // it and retransmitted its 200 until the retransmission handler above
        // sent a second, correct ACK. Self-correcting, at the cost of a
        // retransmit and the delay before it.
        //
        // The siphon-originated case was safe only because its response skips
        // sanitize entirely; the bridged case — every ordinary hold and resume —
        // was not.
        let responder_contact = message
            .headers
            .get("Contact")
            .or_else(|| message.headers.get("m"))
            .cloned();

        // A-facing (is_a2b) response: anchor Contact to the A-leg's arrival socket;
        // B-facing: the callee dialog's own Contact, the one its INVITE carried. Skipped
        // for a siphon-originated re-INVITE — its response is absorbed, not
        // forwarded, and the ACK needs the responder's own Contact intact.
        if is_bridged_reinvite {
            sanitize_b2bua_response(
                message,
                state,
                resp_transport,
                if is_a2b {
                    snapshot.a_leg_local_addr
                } else {
                    None
                },
                call_id,
            );
            if !is_a2b {
                present_callee_dialog_contact(message, call_id, state);
            }
        }

        let answer_anchored = rewrite_reinvite_answer_sdp(
            call_id,
            message,
            status_code,
            response_source,
            state,
            snapshot,
            is_a2b,
            is_bridged_reinvite,
            responder_dialog_call_id.as_deref(),
        );

        // The route set the re-INVITE itself carried, stored on the tracking leg
        // when it was sent. The ACK is its own request and has to carry the
        // dialog's route set (RFC 3261 §12.2.1.1) or it reaches the responder
        // without the state tokens the proxies in between put in their
        // Record-Route — signalling survives on a lenient proxy, but one that
        // keys media on that token never opens the path, so the call answers
        // silent. It cannot be rebuilt from the response: a mid-dialog 2xx does
        // not re-advertise Record-Route the way an initial INVITE's does
        // (§12.1.2). Read off the *tracking* leg rather than the winning B-leg
        // because a transfer promotes legs while its re-anchor re-INVITE is in
        // flight, so the winner is not reliably the party this ACK addresses.
        // The tracking leg is the one this response's Via branch names, not the
        // one at the position the snapshot read.
        let responder_route_set: Vec<String> = state
            .call_actors
            .read_b_leg_on(call_id, &snapshot.branch, |leg| {
                leg.dialog.route_set.clone()
            })
            .unwrap_or_default();

        // Helper: build and send ACK to the responder of the re-INVITE.
        // For 2xx: ACK uses a NEW branch (end-to-end, RFC 3261 §13.2.2.4).
        // For non-2xx: ACK uses the SAME branch (hop-by-hop, RFC 3261 §17.1.1.3).
        let send_reinvite_ack = |ack_branch: String, state: &DispatcherState| {
            if let Some((responder_dest, responder_transport)) = snapshot.b_leg_dest {
                if let Some((ref responder_cid, ref _responder_ftag)) = snapshot.b_leg_dialog {
                    let transport_str = format!("{}", responder_transport).to_uppercase();
                    // ACK Via sent-by: the responder's anchored listener. When the
                    // responder is the A-leg (B→A re-INVITE, !is_a2b) that's the
                    // arrival socket on a multi-homed host; when it is the B-leg,
                    // the flow socket the leg was dialled over (`b_leg_sent_by`).
                    let (outbound_host, outbound_port) = if is_a2b {
                        b_leg_sent_by(
                            snapshot.b_leg_local_addr,
                            responder_dest,
                            state,
                            &responder_transport,
                        )
                    } else {
                        (
                            state.a_leg_advertised_host(
                                snapshot.a_leg.transport.local_addr,
                                &responder_transport,
                            ),
                            state.a_leg_advertised_port(
                                snapshot.a_leg.transport.local_addr,
                                &responder_transport,
                            ),
                        )
                    };
                    // Use the responder's CSeq (captured before originator CSeq restoration).
                    let cseq_num = responder_cseq_num.clone();
                    // The responder's own dialog identity, captured before the
                    // originator rewrite (RFC 3261 §12.2.1.1 — this ACK belongs
                    // to the responder's dialog, not the originator's). Reading
                    // `message` here sent it the far leg's tag pair.
                    let from = responder_from.clone().unwrap_or_default();
                    let to = responder_to.clone().unwrap_or_default();
                    // RURI: the responder's own Contact as it arrived (RFC 3261
                    // §12.2.1.1), captured above before sanitize rewrote it to
                    // siphon's address — reading `message` here addressed the ACK
                    // to ourselves. Falls back to the stored remote_contact.
                    let ack_uri = responder_contact
                        .as_deref()
                        .map(crate::b2bua::actor::extract_contact_uri)
                        .and_then(|u| parse_uri_standalone(&u).ok())
                        .or_else(|| {
                            if is_a2b {
                                snapshot
                                    .b_leg_remote_contact
                                    .as_deref()
                                    .and_then(|u| parse_uri_standalone(u).ok())
                            } else {
                                snapshot
                                    .a_leg
                                    .dialog
                                    .remote_contact
                                    .as_deref()
                                    .and_then(|u| parse_uri_standalone(u).ok())
                            }
                        })
                        .unwrap_or_else(|| {
                            SipUri::new(responder_dest.ip().to_string())
                                .with_port(responder_dest.port())
                        });
                    let Some(ack) = build_reinvite_ack(ReinviteAck {
                        request_uri: ack_uri,
                        via_transport: &transport_str,
                        via_host: &outbound_host,
                        via_port: outbound_port,
                        branch: &ack_branch,
                        from: from.as_str(),
                        to: to.as_str(),
                        call_id: responder_cid,
                        cseq_number: &cseq_num,
                        route_set: &responder_route_set,
                    }) else {
                        return;
                    };
                    // With a route set the ACK goes to its first hop, not the
                    // cached leg address (RFC 3261 §12.2.1.1) — the same
                    // resolution the re-INVITE used. A no-op when the route set
                    // is empty or still resolves to the established peer.
                    let (ack_dest, ack_transport) = resolve_in_dialog_destination(
                        &responder_route_set,
                        state,
                        responder_dest,
                        responder_transport,
                    );
                    if is_a2b {
                        send_b2bua_to_bleg(
                            ack,
                            ack_transport,
                            ack_dest,
                            snapshot.b_leg_local_addr,
                            state,
                        );
                    } else {
                        // ACK to the A-leg responder — source it from the A-leg's
                        // anchored socket (multi-homed source-port parity; Via above
                        // matches). No-op for single-listener hosts.
                        send_message_from(
                            ack,
                            ack_transport,
                            ack_dest,
                            snapshot.a_leg.transport.connection_id,
                            snapshot.a_leg.transport.local_addr,
                            state,
                        );
                    }
                }
            }
        };

        if (200..300).contains(&status_code) {
            // The responder took the offer, so it is now the session description
            // in force on the responder's dialog (a re-INVITE toward the B-leg when
            // `is_a2b`). The answer relayed back is in force on the originator's.
            if let Some(offer) = &snapshot.b_leg_offered_sdp {
                state
                    .call_actors
                    .set_leg_sent_sdp(call_id, !is_a2b, offer.clone());
            }
            if is_bridged_reinvite {
                record_sdp_sent_to_leg(
                    state,
                    call_id,
                    is_a2b,
                    message_content_type(message),
                    &message.body,
                );
            }

            // ACK the responder with a new branch (end-to-end ACK for 2xx)
            send_reinvite_ack(TransactionKey::generate_branch(), state);
            debug!(
                call_id = %call_id,
                direction = direction,
                "B2BUA: sent ACK to responder for re-INVITE 2xx"
            );
            // The dialog is confirmed again, so a BYE parked behind this ACK can
            // go (RFC 3261 §15). Enqueued after it, and on the same connection
            // for a stream dialog, so the peer sees them in that order.
            release_owed_reinvite_ack(responder_dialog_call_id.as_deref(), state);

            // Mark the re-INVITE B-leg entry as done (not removed!) so that
            // retransmitted 200 OKs can still be matched and re-ACKed.
            // The entry will be cleaned up when the call terminates.
            mark_tracking_leg_done(
                call_id,
                snapshot,
                format!("reinvite_done:{direction}"),
                state,
            );
            // RFC 3261 §14.1: the re-INVITE toward the target leg has
            // completed — clear the pending flag so a subsequent re-INVITE
            // (from either side) is allowed to start. `is_a2b` means the
            // re-INVITE was forwarded TOWARD the B-leg, so the pending flag
            // was set on the B-leg.
            state
                .call_actors
                .set_pending_reinvite(call_id, /*on_a_leg=*/ !is_a2b, false);
            end_call_unless_answer_anchored(call_id, answer_anchored, state);
        } else if status_code >= 300 {
            // Non-2xx: ACK is hop-by-hop — reuse the SAME branch as the
            // forwarded re-INVITE (RFC 3261 §17.1.1.3). A Timer B 408 was
            // never sent by the responder, so there is nothing to ACK.
            if origin == ReinviteResponseOrigin::Wire {
                send_reinvite_ack(branch.to_string(), state);
                debug!(%call_id, direction, status_code, "B2BUA: ACKed re-INVITE non-2xx");
            }
            // The re-INVITE failed, so the dialog keeps the session it had
            // (RFC 3261 §14.1) and owes nothing further: release its BYE too.
            release_owed_reinvite_ack(responder_dialog_call_id.as_deref(), state);

            // Remove the re-INVITE B-leg entry — no retransmission expected
            // since the IST will transition Completed→Confirmed on our ACK.
            state.call_actors.remove_b_leg_on(call_id, &snapshot.branch);
            // Clear pending-reinvite on the target leg (see comment above).
            state
                .call_actors
                .set_pending_reinvite(call_id, /*on_a_leg=*/ !is_a2b, false);
        }

        // RFC 4028: the session timers of the dialogs this response crossed, and
        // a refresh whose offer this re-INVITE carried to its other party.
        settle_reinvite_response(
            call_id,
            is_a2b,
            status_code,
            &responder_headers,
            message,
            is_bridged_reinvite,
            snapshot,
            state,
        );

        // Forward the response to the originator — but ONLY for a bridged
        // re-INVITE (one leg originated it, the other must see the response). A
        // siphon-originated re-INVITE (session-timer refresh, transfer media
        // re-anchor) has no originator leg — its tracking entry carries no
        // stored Via — so the responder is already ACKed above and the response
        // is absorbed rather than forwarded as a spurious one to the far leg.
        if snapshot.b_leg_stored_vias.is_empty() {
            debug!(
                call_id = %call_id,
                direction = direction,
                "B2BUA: absorbing siphon-originated re-INVITE response (no originator to forward to)"
            );
            // The survivor of an unanchored takeover answered the new party's offer.
            settle_deferred_takeover(call_id, &snapshot.branch, status_code, message, state);
            // The colleague another call is adopting answered that call's offer.
            settle_adoption(state, call_id, branch, message, response_source);
        } else if is_a2b {
            // A→B re-INVITE: the response goes to the A-leg — pin its arrival socket.
            send_message_from(
                message.clone(),
                resp_transport,
                resp_dest,
                resp_conn_id,
                resp_local_addr,
                state,
            );
        } else {
            send_b2bua_to_bleg(
                message.clone(),
                resp_transport,
                resp_dest,
                resp_local_addr,
                state,
            );
        }
        notify_reoffer_response(call_id, reoffer, message, false, state);

        debug!(
            call_id = %call_id,
            status = status_code,
            direction = direction,
            "B2BUA: forwarded re-INVITE response"
        );
        return true;
    }

    false
}

/// The SDP half of a forwarded re-INVITE answer: remember the answerer's own
/// endpoint SDP raw, push the answer through rtpengine, and own the `o=`
/// identity toward the originator (RFC 3264 §8). `responder_dialog_call_id`
/// is the answering leg's own Call-ID, read before the response was rewritten
/// toward the originator.
///
/// The media engine is sent an `answer` only for a re-INVITE whose offer it
/// made: one relayed between the legs, or the one carrying the offer a refresh
/// drew to the other party. Every other re-INVITE siphon sends (a transfer's
/// media re-anchor, a session refresh, a colleague put back) offers what the
/// engine has already settled, and the answer to it is new SDP from the
/// answerer, not an answer to anything the engine has open. Where it repeats
/// the answerer's description (the same `o=`, RFC 3264 §8) the engine is sent
/// nothing; where it changes it, the engine takes it in place under the
/// answerer's tag, so media follows the answerer and the ports it was
/// signalled stay. `false` when the engine could not take it: the answerer's
/// media then goes nowhere.
pub fn rewrite_reinvite_answer_sdp(
    call_id: &str,
    message: &mut SipMessage,
    status_code: u16,
    response_source: SocketAddr,
    state: &DispatcherState,
    snapshot: &BLegResponseSnapshot,
    is_a2b: bool,
    is_bridged_reinvite: bool,
    responder_dialog_call_id: Option<&str>,
) -> bool {
    // Track the ANSWERER's own endpoint SDP — raw, before the rtpengine
    // rewrite just below — so a later siphon-terminated transfer offers this
    // leg's *current* media if it turns out to be the survivor.
    //
    // The offer side of a re-INVITE was already tracked, but only for the leg
    // that offered (`handle_b2bua_reinvite`). A leg that merely *answers* kept
    // whatever it had answered the ORIGINAL INVITE with, which goes wrong the
    // moment the two disagree: a call that starts `a=recvonly` and is later
    // re-INVITEd to `sendrecv` leaves the answering leg still remembered as
    // `sendonly`, and the transfer then offers the target that stale
    // direction. Both surviving parties end up half-duplex — one able only to
    // send, the other only to receive — with no hold signalled anywhere for
    // either of them to display.
    //
    // Which leg goes stale depends on who offered the re-INVITE, which is why
    // this only broke transfers initiated from one side.
    // The SDP part alone of a multipart answer (RFC 5621 §3).
    let answer = (200..300)
        .contains(&status_code)
        .then(|| description_given(message))
        .flatten();
    let mut previous_answerer_sdp = None;
    if let Some(answer) = &answer {
        // The answer to siphon's own re-INVITE to T.38, for the fax switch
        // waiting on it.
        note_fax_answer(&snapshot.branch, answer, response_source.ip());
        // A script's re-offer of the session in force to the caller of a call
        // the engine answered itself: the caller's answer is its description
        // from now on, and the engine's to know where it changed.
        if !is_a2b {
            hand_reoffer_answer_to_engine(
                call_id,
                &snapshot.branch,
                &snapshot.a_leg.dialog.call_id,
                answer,
                snapshot.a_leg.last_sdp.as_deref(),
                response_source.ip(),
                state,
            );
        }
        previous_answerer_sdp = state.call_actors.leg_last_sdp(call_id, !is_a2b);
        state.call_actors.set_leg_last_sdp(call_id, !is_a2b, answer);
    }

    let engine_offer_open =
        is_bridged_reinvite || is_refresh_offer_relay_branch(state, call_id, &snapshot.branch);
    let mut answer_anchored = true;
    if let (false, Some(answer)) = (engine_offer_open, &answer) {
        if !is_script_reoffer(&snapshot.branch)
            && !is_seated_adoption(state, call_id)
            && !state
                .call_actors
                .is_peer_adoption_branch(call_id, &snapshot.branch)
        {
            answer_anchored = follow_answerer_in_place(
                call_id,
                snapshot,
                !is_a2b,
                answer,
                previous_answerer_sdp.as_deref(),
                response_source,
                responder_dialog_call_id,
                state,
            );
        }
    }

    // RTPEngine: rewrite re-INVITE 2xx response SDP through answer.
    // Mirrors the offer processing done on the request side, which a script's
    // re-offer did not take: its answer is not the engine's. Nor is the answer
    // to a merged call's refresh: a seat takes no offer/answer.
    if engine_offer_open
        && (200..300).contains(&status_code)
        && !message.body.is_empty()
        && !is_script_reoffer(&snapshot.branch)
        && !is_seated_adoption(state, call_id)
        // A colleague another call is adopting answers on that call's engine call.
        && !state.call_actors.is_peer_adoption_branch(call_id, &snapshot.branch)
    {
        if let (Some(ref rtpengine_set), Some(ref media_sessions), Some(ref profiles)) = (
            &state.rtpengine_set,
            &state.rtpengine_sessions,
            &state.rtpengine_profiles,
        ) {
            let a_sip_call_id = &snapshot.a_leg.dialog.call_id;
            if let Some(session) = media_sessions.get(a_sip_call_id) {
                // Shaped for the party the answer is relayed to, the one that
                // offered, by its own side of the profile.
                if let Some(shape) = session.party_shape(is_a2b).resolve(profiles) {
                    // The answer comes from the opposite side of the offer, and the engine keys
                    // the exchange on the offerer. A B→A answer must therefore name the callee
                    // as offerer: the caller's tag would claim the exchange ran the other way
                    // round and re-point the wrong leg's media. A 2xx cannot be refused, so when
                    // the pair cannot be named the SDP is left alone and the gap is logged.
                    if let Some((answer_from, answer_to)) = session.answer_tags(is_a2b) {
                        let mut answer_flags = shape;
                        // Pin the answering party's ingress to where its own 2xx arrived from,
                        // as the offer side now does for the offerer, and by its own policy:
                        // a caller answering the callee's re-offer was set up under the
                        // `offer` half, not the `answer` half that shapes this command.
                        session.party_ingress(!is_a2b).stamp_ingress(
                            &mut answer_flags,
                            profiles,
                            response_source.ip(),
                        );
                        if let Some(responder_call_id) = responder_dialog_call_id {
                            answer_flags.stamp_sip_call_id(responder_call_id);
                        }
                        // The answer goes to the party that offered, which keeps
                        // the numbers it has agreed (RFC 3264 §8.3.2).
                        super::super::reinvite_in::stamp_agreed_formats_of_leg(
                            state,
                            a_sip_call_id,
                            is_a2b,
                            &mut answer_flags,
                        );
                        match crate::script::blocking::block_on_released(rtpengine_set.answer(
                            session.rtpengine_id(),
                            answer_from,
                            answer_to,
                            &message.body,
                            &answer_flags,
                        )) {
                            Ok(rewritten_sdp) => {
                                message.body = rewritten_sdp;
                                message
                                    .headers
                                    .set("Content-Length", message.body.len().to_string());
                                debug!(call_id = %call_id, "RTPEngine: rewrote re-INVITE response SDP (answer)");
                            }
                            Err(error) => {
                                warn!(call_id = %call_id, "RTPEngine answer for re-INVITE failed: {error}");
                            }
                        }
                    } else {
                        error!(
                            call_id = %call_id,
                            "re-INVITE from the callee answered on a media session with no \
                             recorded answerer tag — leaving the answer SDP unanchored rather \
                             than naming the caller to the media engine"
                        );
                    }
                }
            }
        }
    }

    // Own the o= identity toward the re-INVITE originator on the relayed
    // answer (RFC 3264 §8): the offerer is the A-leg when is_a2b, else the
    // winning B-leg. Stamped after any rtpengine rewrite. Only for bridged
    // re-INVITEs — a siphon-originated re-INVITE response is absorbed, not
    // forwarded.
    if is_bridged_reinvite && (200..300).contains(&status_code) && !message.body.is_empty() {
        if let Some(origin) = state.call_actors.reserve_leg_sdp_origin(call_id, is_a2b) {
            stamp_sdp_origin(&mut message.body, &state.sdp_name, &origin, None);
            message
                .headers
                .set("Content-Length", message.body.len().to_string());
        }
    }

    // `media.sdp_strip_attributes`, last: after the media engine answer and the
    // o= stamp. Only a bridged re-INVITE's response is forwarded; the response
    // to a siphon-originated one is absorbed.
    if is_bridged_reinvite {
        strip_relayed_sdp_attributes(message, state);
    }
    answer_anchored
}

/// End the call whose answerer moved its media where the engine could not
/// follow it (`answer_anchored` false): its media goes nowhere. Called once the
/// answerer's 2xx is ACKed, so the BYE follows the ACK (RFC 3261 §15).
fn end_call_unless_answer_anchored(call_id: &str, answer_anchored: bool, state: &DispatcherState) {
    if !answer_anchored {
        b2bua_terminate_call_inner(
            call_id,
            Some(super::super::ack::MEDIA_ANCHOR_FAILED_REASON),
            "b2bua",
            state,
        );
    }
}

/// Whether `branch` is the re-INVITE carrying the offer a refresh drew to the
/// other party: the engine made that offer, and the 2xx answers it.
fn is_refresh_offer_relay_branch(state: &DispatcherState, call_id: &str, branch: &str) -> bool {
    state.call_actors.get_call(call_id).is_some_and(|call| {
        call.refresh_offer_relays
            .iter()
            .any(|relay| !relay.sent && relay.relay_branch.as_deref() == Some(branch))
    })
}

/// Whether `answer` describes what `known` did: the same `o=` (RFC 3264 §8),
/// or every line but the `o=` the same, as from a party that steps its version
/// on every answer whether or not anything changed. Line endings aside.
fn same_description(known: &[u8], answer: &[u8]) -> bool {
    use super::super::unanchored_reoffer::origin_line;
    let lines_but_origin = |sdp: &[u8]| -> Vec<Vec<u8>> {
        sdp.split(|byte| *byte == b'\n')
            .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
            .filter(|line| !line.is_empty() && !line.starts_with(b"o="))
            .map(<[u8]>::to_vec)
            .collect()
    };
    origin_line(known).is_some_and(|origin| origin_line(answer) == Some(origin))
        || lines_but_origin(known) == lines_but_origin(answer)
}

/// Give the media engine `answer`, the SDP the answerer (the A-leg's party when
/// `answerer_on_a_leg`) put in its 2xx to a re-INVITE siphon sent with what the
/// engine had already settled, when it changes the answerer's description
/// (`previous`): taken in place under the answerer's tag, so its media follows
/// it and the ports it was signalled stay. A description that repeats the one
/// it had ([`same_description`]) sends the engine nothing. With none known for
/// the answerer, whether it changed cannot be told, and the engine is given it.
/// `false` when the engine refused it or cannot name the answerer.
#[allow(clippy::too_many_arguments)]
fn follow_answerer_in_place(
    call_id: &str,
    snapshot: &BLegResponseSnapshot,
    answerer_on_a_leg: bool,
    answer: &[u8],
    previous: Option<&[u8]>,
    response_source: SocketAddr,
    responder_dialog_call_id: Option<&str>,
    state: &DispatcherState,
) -> bool {
    if previous.is_some_and(|known| same_description(known, answer)) {
        return true;
    }
    match super::super::reinvite_in::reoffer_in_place_through_media_engine(
        state,
        &snapshot.a_leg.dialog.call_id,
        answerer_on_a_leg,
        response_source.ip(),
        responder_dialog_call_id.unwrap_or_default(),
        answer,
    ) {
        ReofferOutcome::Rewritten(_) => {
            debug!(call_id = %call_id, answerer_on_a_leg, "B2BUA: the media engine follows the description a re-INVITE's 2xx changed");
            true
        }
        ReofferOutcome::NotAnchored => true,
        ReofferOutcome::NoOfferTag => {
            error!(call_id = %call_id, answerer_on_a_leg, "B2BUA: a re-INVITE's 2xx changed the answerer's media and the engine has no tag for it; ending the call");
            false
        }
        ReofferOutcome::Failed(why) => {
            error!(call_id = %call_id, answerer_on_a_leg, "B2BUA: a re-INVITE's 2xx changed the answerer's media and the engine refused it: {why}; ending the call");
            false
        }
    }
}

/// Mark this dialog as owing the ACK for the re-INVITE answer now being handled,
/// so a BYE for it waits (`send_or_hold_bye`) instead of overtaking that ACK.
///
/// Everything between here and the ACK runs while a BYE for the same dialog can
/// be generated on another task — a transfer's media re-anchor is answered by
/// the surviving party exactly as the transfer target hangs up — and the
/// rewriting and media work in between is long enough for the BYE to win.
/// RFC 3261 §13.2.2.4 wants the 2xx ACKed and §15 releases the dialog only once
/// it is. Bounded at 64×T1 by [`sweep_owed_reinvite_acks`], for the paths that
/// return before an ACK is built.
fn owe_reinvite_ack(dialog_call_id: Option<&str>, status_code: u16, state: &DispatcherState) {
    // Only a final response is ACKed; a provisional owes nothing.
    let (Some(dialog_call_id), 200..) = (dialog_call_id, status_code) else {
        return;
    };
    state.pending_reinvite_acks.insert(
        dialog_call_id.to_string(),
        tokio::time::Instant::now() + crate::transaction::timer::TimerConfig::default().t1 * 64,
    );
}

/// Settle the re-INVITE ACK this dialog was owed, now that it has been enqueued,
/// and send the BYE that was parked behind it.
///
/// `dialog_call_id` is the responder's, captured before the response was
/// rewritten: a bridged re-INVITE's response leaves here carrying the
/// originator's Call-ID, which names the wrong dialog.
fn release_owed_reinvite_ack(dialog_call_id: Option<&str>, state: &DispatcherState) {
    let Some(dialog_call_id) = dialog_call_id else {
        return;
    };
    release_bye_held_for_reinvite_ack(dialog_call_id, state);
}

/// The survivor of an unanchored takeover answered the new party's offer with
/// this final response (`status_code` >= 200): the new party gets that answer,
/// or the refusal. Nothing for any other re-INVITE.
fn settle_deferred_takeover(
    call_id: &str,
    branch: &str,
    status_code: u16,
    message: &SipMessage,
    state: &DispatcherState,
) {
    if status_code < 200 {
        return;
    }
    let Some(deferred) = state.call_actors.take_deferred_takeover(call_id, branch) else {
        return;
    };
    let reason = match &message.start_line {
        crate::sip::message::StartLine::Response(line) => line.reason_phrase.clone(),
        crate::sip::message::StartLine::Request(_) => String::new(),
    };
    complete_deferred_takeover(deferred, status_code, &reason, &message.body, state);
}
