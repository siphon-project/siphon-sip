//! Answering a digest challenge to an in-dialog request siphon originated on
//! one of its own legs: a bridge's re-INVITEs, and a re-offer relayed across a
//! formed bridge.
//!
//! A trunk may challenge every INVITE it receives, in-dialog ones included
//! (RFC 3261 §22.2 allows a UAS to challenge any request). Without an answer
//! the bridge fails on the first re-INVITE and the call is torn down, though
//! siphon holds the credentials that would have satisfied it.
//!
//! The retry is a new transaction in the same dialog: the challenge is ACKed on
//! its own branch (§17.1.1.3), and the same request goes out again at the next
//! CSeq with the same body, tracked under the same target so its response
//! drives the same step. The caller's stage stays pending across the retry.
use crate::dispatcher::*;

/// [`retry_challenged_in_dialog_request`] for a re-INVITE or UPDATE siphon
/// originated itself (a session refresh, a hold, a media re-anchor), whose
/// tracking leg carries no stored Via. A relayed request's challenge is not
/// siphon's to answer: it goes back to the leg that sent the request.
pub fn retry_if_originated(
    call_id: &str,
    branch: &str,
    message: &SipMessage,
    status_code: u16,
    snapshot: &BLegResponseSnapshot,
    state: &DispatcherState,
) -> bool {
    snapshot.b_leg_stored_vias.is_empty()
        && retry_challenged_in_dialog_request(
            call_id,
            branch,
            message,
            status_code,
            snapshot,
            state,
        )
}

/// Answer a 401 / 407 to the in-dialog request tracked on `branch` with
/// credentials. Returns `true` when the retry went out and the response is
/// fully handled; `false` when the response is not a challenge or cannot be
/// answered, and the caller settles it as a failure as before (a warning says
/// why when it was a challenge).
pub fn retry_challenged_in_dialog_request(
    call_id: &str,
    branch: &str,
    message: &SipMessage,
    status_code: u16,
    snapshot: &BLegResponseSnapshot,
    state: &DispatcherState,
) -> bool {
    if status_code != 401 && status_code != 407 {
        return false;
    }
    let tracking = snapshot.b_leg_target.as_deref().unwrap_or("");
    let Some(retry) = snapshot.b_leg_originated_retry.as_ref() else {
        warn!(%call_id, status = status_code, %tracking,
            "B2BUA: in-dialog request challenged, not retried: the request is not tracked for a retry");
        return false;
    };
    if retry.auth_retries >= MAX_B2BUA_AUTH_RETRIES {
        warn!(%call_id, status = status_code, %tracking, retries = retry.auth_retries,
            "B2BUA: in-dialog request challenged, not retried: the retry cap is reached");
        return false;
    }
    let Some(leg) = state.call_actors.clone_leg(call_id, retry.on_a_leg) else {
        return false;
    };
    let Some(credentials) = dialog_leg_credentials(call_id, retry.on_a_leg, &leg, state) else {
        // Name what was looked for, so a carrier's challenge from an address
        // no registration or gateway knows is plain in the log.
        warn!(%call_id, status = status_code, %tracking,
            peer = %leg.transport.remote_addr,
            request_user = %inbound_request_user(call_id, state).unwrap_or_default(),
            "B2BUA: in-dialog request challenged, not retried: the call has no credentials, \
             no outbound registration has this request user from this peer, and the peer is \
             no gateway with credentials");
        return false;
    };
    let (challenge_header, auth_header_name) = if status_code == 401 {
        ("WWW-Authenticate", "Authorization")
    } else {
        ("Proxy-Authenticate", "Proxy-Authorization")
    };
    let Some(challenge) = message
        .headers
        .get(challenge_header)
        .and_then(|value| crate::auth::parse_challenge(value))
    else {
        warn!(%call_id, status = status_code, %tracking,
            "B2BUA: in-dialog request challenged, not retried: the challenge cannot be read");
        return false;
    };
    // Credentials the leg was given for one realm answer that realm alone.
    if !leg_answers_realm(&leg, &challenge.realm) {
        warn!(%call_id, status = status_code, %tracking, realm = %challenge.realm,
            "B2BUA: in-dialog request challenged, not retried: the leg's credentials are for \
             another realm");
        return false;
    }

    // RFC 7616 §3.3: nc starts at 1 for a fresh nonce and counts up on reuse.
    let nonce_count = state
        .call_actors
        .get_call(call_id)
        .map(|call| call.digest_nc.next_for(&challenge.nonce))
        .unwrap_or(1);
    let digest_uri = in_dialog_request_uri(&leg.dialog).to_string();
    let authorization = match crate::auth::format_stored_authorization_header(
        &challenge,
        &credentials.username,
        &credentials.secret,
        retry.method.as_str(),
        &digest_uri,
        Some(nonce_count),
        None,
    ) {
        Ok(value) => value,
        Err(mismatch) => {
            error!(%call_id, status = status_code, %tracking, realm = %challenge.realm,
                error = %mismatch,
                "B2BUA: cannot answer the in-dialog challenge with the stored credential");
            return false;
        }
    };

    // The challenge ends the INVITE client transaction: ACK it on its own branch
    // (RFC 3261 §17.1.1.3). An UPDATE is not ACKed.
    if retry.method == Method::Invite {
        if let Some(ack) = build_ack_for_owned_leg(&leg, message, branch, state) {
            let (destination, transport) = resolve_in_dialog_destination(
                &leg.dialog.route_set,
                state,
                leg.transport.remote_addr,
                leg.transport.transport,
            );
            send_message_from(
                ack,
                transport,
                destination,
                leg.transport.connection_id,
                leg.transport.local_addr,
                state,
            );
        }
    }
    // What waits on the challenged request's final response waits on the
    // retry's: its tracking leg's facts, and anything keyed on its branch.
    let challenged = state.call_actors.get_call(call_id).and_then(|call| {
        call.find_b_leg_by_branch(branch)
            .map(|(_, tracking)| tracking.clone())
    });
    state.call_actors.remove_b_leg_on(call_id, branch);

    // The same request again, with the credential the challenge asked for in
    // place of any earlier one of the same kind.
    let headers: Vec<(&str, String)> = retry
        .extra_headers
        .iter()
        .filter(|(name, _)| !name.eq_ignore_ascii_case(auth_header_name))
        .map(|(name, value)| (name.as_str(), value.clone()))
        .chain(std::iter::once((auth_header_name, authorization)))
        .collect();
    let attempt = retry.auth_retries + 1;
    let sent = send_in_dialog_request_attempt(
        call_id,
        retry.on_a_leg,
        InDialogRequest {
            method: retry.method.clone(),
            body: snapshot.b_leg_offered_sdp.clone(),
            extra_headers: &headers,
            tracking_target: tracking,
            requested_session_expires: snapshot.b_leg_request_session_expires,
        },
        retry.framed.clone(),
        attempt,
        |new_branch| {
            if let Some(challenged) = &challenged {
                state.call_actors.continue_in_dialog_request(
                    call_id,
                    retry.on_a_leg,
                    branch,
                    new_branch,
                    challenged,
                );
            }
        },
        state,
    );
    if sent {
        info!(%call_id, status = status_code, %tracking, realm = %challenge.realm, attempt,
            "B2BUA: in-dialog request challenged, retrying with credentials");
    } else {
        warn!(%call_id, status = status_code, %tracking,
            "B2BUA: in-dialog request challenged, the leg went away before the retry went out");
    }
    sent
}

/// The credentials that answer a challenge from the far end of one dialog leg:
/// the leg's own (its gateway's, or the script's, decided when the leg was
/// built), else what its peer is known by. Never the other leg's: an A-leg
/// peer challenging siphon must not be handed the credentials of the trunk the
/// B-leg went to. The one exception is a call with no B-leg at all (one siphon
/// answered itself): the account the script set for it can only be meant for
/// the one peer it has, the trunk a REFER moving the call away goes to.
pub fn dialog_leg_credentials(
    call_id: &str,
    on_a_leg: bool,
    leg: &Leg,
    state: &DispatcherState,
) -> Option<Arc<crate::auth::StoredCredentials>> {
    leg.credentials
        .as_ref()
        .map(|own| Arc::clone(&own.credentials))
        .or_else(|| {
            on_a_leg
                .then(|| state.call_actors.get_call(call_id))
                .flatten()
                .filter(|call| call.b_legs.is_empty())
                .and_then(|call| call.outbound_credentials.clone())
        })
        .or_else(|| peer_credentials(call_id, on_a_leg, leg, state))
}

/// Whether a challenge naming `realm` on `leg` may be answered: always, unless
/// the leg's own credentials are bound to another realm.
pub fn leg_answers_realm(leg: &Leg, realm: &str) -> bool {
    leg.credentials
        .as_ref()
        .is_none_or(|own| own.answers_realm(realm))
}

/// Credentials for a challenge from the peer of a call that carries none of
/// its own, which is every call a trunk sent siphon: the outbound registration
/// the call came in on (its Request-URI user is the registered Contact user,
/// and it came from that registration's registrar or proxy), else the
/// configured gateway the peer is.
pub fn peer_credentials(
    call_id: &str,
    on_a_leg: bool,
    leg: &Leg,
    state: &DispatcherState,
) -> Option<Arc<crate::auth::StoredCredentials>> {
    let registration = on_a_leg
        .then(|| inbound_request_user(call_id, state))
        .flatten()
        .and_then(|user| {
            crate::registrant::credentials_for_inbound(&user, leg.transport.remote_addr.ip())
        });
    if registration.is_some() {
        debug!(%call_id, "B2BUA: answering the in-dialog challenge with the credentials of the registration the call came in on");
        return registration;
    }
    peer_gateway_credentials(call_id, leg, state)
}

/// The user part of the Request-URI of the INVITE that opened the call.
pub fn inbound_request_user(call_id: &str, state: &DispatcherState) -> Option<String> {
    let invite = state.call_actors.get_call(call_id)?.a_leg_invite.clone()?;
    let invite = invite.lock().ok()?;
    invite.request_uri()?.user.clone()
}

/// The credentials of the configured gateway this leg's peer is, for a leg
/// that carries none of its own: a call the trunk sent siphon has no outbound
/// credentials, yet the trunk may challenge siphon's re-INVITE on it. Limited
/// to the leg's gateway group when it names one; an address several groups
/// share with different credentials answers with none.
fn peer_gateway_credentials(
    call_id: &str,
    leg: &Leg,
    state: &DispatcherState,
) -> Option<Arc<crate::auth::StoredCredentials>> {
    let manager = state.gateway.as_ref()?;
    let peer = leg.transport.remote_addr;
    match gateway_credentials(manager, leg.gateway_group.as_deref(), None, peer) {
        GatewayCredentials::Found { group, credentials } => {
            debug!(%call_id, %group, username = %credentials.username,
                "B2BUA: answering the in-dialog challenge with the peer gateway's credentials");
            Some(credentials)
        }
        GatewayCredentials::None => None,
        GatewayCredentials::Ambiguous { groups } => {
            error!(%call_id, %peer, groups = %groups.join(","),
                "B2BUA: several gateway groups hold different credentials for this peer, \
                 so none will answer its in-dialog challenge");
            None
        }
    }
}
