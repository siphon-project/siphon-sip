//! Responses to the outbound REGISTER client (`src/registrant/`): the
//! registrar's answer, and the IMS AKA challenge it may carry.
use super::*;
use crate::registrant::Deregistration;

/// Extract the `expires=` parameter value from a Contact header value.
///
/// Skips URI parameters inside angle brackets so that only Contact-level
/// parameters (after the closing `>`) are considered.  Handles both
/// unquoted (`expires=3600`) and quoted (`expires="3600"`) forms.
pub(super) fn parse_contact_expires(contact: &str) -> Option<u32> {
    // If the Contact contains angle brackets, only look at params after '>'
    let params_part = if let Some(pos) = contact.find('>') {
        &contact[pos + 1..]
    } else {
        contact
    };
    params_part.split(';').find_map(|param| {
        let param = param.trim();
        param
            .strip_prefix("expires=")
            .and_then(|value| value.trim().trim_matches('"').parse::<u32>().ok())
    })
}

/// Handle a response to an outbound registration (z9hG4bK-reg- branch).
pub(super) fn handle_registrant_response(
    registrant: &Arc<crate::registrant::RegistrantManager>,
    message: &SipMessage,
    status_code: u16,
    branch: &str,
    state: &DispatcherState,
) {
    // A provisional only moves the client transaction to Proceeding (RFC 3261
    // 17.1.2.2); the REGISTER is still in flight and Timer F still bounds it.
    // A P-CSCF emits a 100 Trying once Timer E reaches T2 (RFC 4320 4.2), and
    // reading that as the outcome failed the refresh and dropped its SA set.
    // A retransmitted final response is absorbed by the client transaction
    // (RFC 3261 17.1.2.2): acting on a repeated 401 again would start a second
    // authentication.
    if !drive_client_transaction(message, status_code, state) {
        debug!(
            status_code,
            "registrant: response absorbed by its client transaction"
        );
        return;
    }
    if status_code < 200 {
        debug!(
            status_code,
            "registrant: provisional answer, REGISTER still in flight"
        );
        return;
    }
    handle_answer(registrant, message, status_code, branch, state);
    // The SA sets the answer superseded, abandoned or finished with.
    if let Some(ipsec) = state.ipsec_manager.as_ref() {
        registrant.spawn_sa_deletions(ipsec, state.local_addr.ip());
    }
}

fn handle_answer(
    registrant: &Arc<crate::registrant::RegistrantManager>,
    message: &SipMessage,
    status_code: u16,
    _branch: &str,
    state: &DispatcherState,
) {
    // Match response to a registration entry by Call-ID
    let call_id = match message.headers.get("Call-ID") {
        Some(cid) => cid.clone(),
        None => {
            warn!("registrant response has no Call-ID");
            return;
        }
    };

    // The fetch before a de-REGISTER, or the de-REGISTER itself, of a removed
    // entry or of one shutting down: the removal path answers it, challenge
    // included (see `registrant::removed`).
    if registrant.is_deregistering(&call_id) {
        handle_removed_entry_answer(registrant, message, status_code, &call_id, state);
        return;
    }

    let aor = match registrant.find_by_call_id(&call_id) {
        Some(aor) => aor,
        None => {
            handle_removed_entry_answer(registrant, message, status_code, &call_id, state);
            return;
        }
    };

    // Shutdown (see `registrant::lifecycle`): the final answer to a
    // de-REGISTER ends it, a challenge to one is answered below with
    // `Expires: 0`.
    let deregistration = registrant.deregistration(&aor);
    if deregistration == Deregistration::InFlight && !matches!(status_code, 401 | 407) {
        registrant.finish_deregistration(&aor, status_code);
        return;
    }

    let is_aka = registrant.auth_mode(&aor) == Some(crate::registrant::AuthMode::Aka);

    // A registrar that rejects with a Retry-After
    // (RFC 3261 §20.33) is telling us exactly when to re-REGISTER — thread it
    // into the failure handler so it schedules the next attempt at that cooldown
    // instead of the local exponential backoff.
    let retry_after = crate::sip::headers::retry_after::parse_retry_after(&message.headers);

    match status_code {
        200 => {
            // Parse granted expires: top-level Expires header first,
            // then Contact expires= parameter (RFC 3261 §10.2.4),
            // finally fall back to the originally requested value.
            let expires = message
                .headers
                .get("Expires")
                .and_then(|v| v.trim().parse::<u32>().ok())
                .or_else(|| {
                    message
                        .headers
                        .get("Contact")
                        .and_then(|contact| parse_contact_expires(contact))
                })
                .unwrap_or_else(|| registrant.interval_for(&aor));

            // IMS: capture the Service-Route / P-Associated-URI / Path the
            // S-CSCF granted, for MO call routing and implicit-set resolution
            // (Phase 3). Only for AKA entries so the carrier-trunk path is
            // byte-identical.
            if is_aka {
                registrant.store_registration_routes(
                    &aor,
                    collect_route_set(message, "Service-Route"),
                    collect_route_set(message, "P-Associated-URI"),
                    collect_route_set(message, "Path"),
                );
            }

            // IPsec: settle the SA sets the exchange produced (TS 33.203
            // 7.4.1a), then set the established set's lifetime to "the
            // longest of either the previously existing security association
            // lifetime, or the lifetime of the just completed registration
            // plus 30 seconds" (TS 24.229 5.1.1.2.2, 5.1.1.4.2, 5.1.1.5.1; the
            // lifetime of an SA is never decreased).
            if is_aka && registrant.is_ipsec_entry(&aor) {
                if let (Some(ipsec_manager), Some(concluded)) = (
                    state.ipsec_manager.clone(),
                    registrant.conclude_ipsec_exchange(&aor),
                ) {
                    // The entry's own address when it has one: the SAs were
                    // installed there (see `handle_registrant_ipsec_challenge`).
                    let ue_addr = registrant
                        .ue_addr(&aor)
                        .unwrap_or_else(|| state.local_addr.ip());
                    let granted =
                        (expires as u64) + crate::registrant::protected::SA_LIFETIME_MARGIN_SECS;
                    tokio::spawn(async move {
                        let remaining = |port: u16| {
                            ipsec_manager
                                .remaining_lifetime_secs(&ue_addr, port)
                                .unwrap_or(0)
                        };
                        let own = if concluded.keeps_own_lifetime {
                            remaining(concluded.established.ue_port_c)
                        } else {
                            0
                        };
                        let hard_lifetime = granted
                            .max(own)
                            .max(concluded.previous.map_or(0, |key| remaining(key.ue_port_c)));
                        if let Err(error) = ipsec_manager
                            .update_sa_pair_lifetime(
                                &ue_addr,
                                concluded.established.ue_port_c,
                                Some(hard_lifetime),
                            )
                            .await
                        {
                            warn!(%error, "IPsec UE: failed to set the SA lifetime");
                        }
                    });
                }
            }

            registrant.handle_success_for(&aor, &call_id, expires);
            // A REGISTER that was in flight at shutdown got its binding: clear
            // it at once, over the SA set the answer just settled.
            if deregistration == Deregistration::Owed {
                let defaults = state_defaults(registrant, state);
                if let Some(built) = registrant.take_owed_deregistration(&aor, defaults) {
                    send_registrant_request(registrant, &aor, &built, state);
                }
            }
        }
        401 | 407 => {
            // An answer to a registration this entry no longer is (stood down
            // and back, replaced) is not answered with the new one's state.
            if !registrant.holds_call_id(&aor, &call_id) {
                debug!(aor = %aor, "registrant challenge for an earlier registration: ignored");
                return;
            }
            // Parse challenge header
            let header_name = if status_code == 401 {
                "WWW-Authenticate"
            } else {
                "Proxy-Authenticate"
            };

            let challenge_raw = match message.headers.get(header_name) {
                Some(raw) => raw.clone(),
                None => {
                    warn!(aor = %aor, status_code, "registrant: {status_code} without {header_name}");
                    registrant.handle_failure_for(&aor, &call_id, status_code, retry_after);
                    return;
                }
            };

            if let Some(challenge) = crate::auth::parse_challenge(&challenge_raw) {
                // IMS AKA + IPsec sec-agree: parse the P-CSCF's Security-Server,
                // build the protected re-REGISTER (which stashes CK/IK), install
                // the UE SAs, then send over the SA. The install MUST precede the
                // send so the kernel encrypts the protected REGISTER — both run
                // ordered inside one spawned task (TS 33.203 §7.4).
                if is_aka && registrant.is_ipsec_entry(&aor) {
                    handle_registrant_ipsec_challenge(
                        registrant,
                        message,
                        &aor,
                        &challenge,
                        status_code,
                        retry_after,
                        state,
                    );
                    return;
                }

                // IMS AKA entries run Milenage over the RAND/AUTN in the nonce;
                // carrier-trunk entries use password digest. The IMS challenge
                // always arrives as a 401 (WWW-Authenticate).
                let defaults = state_defaults(registrant, state);
                let built = if is_aka {
                    registrant.build_register_aka(
                        &aor,
                        defaults,
                        &challenge,
                        registrant.challenge_expires(&aor),
                        None,
                    )
                } else {
                    registrant.build_register_with_auth(
                        &aor,
                        defaults,
                        &challenge,
                        status_code == 407,
                        registrant.challenge_expires(&aor),
                    )
                };

                if let Some(built) = built {
                    // Pinned to the socket the first REGISTER left from (the
                    // entry's own address, or the first UDP listener), so the
                    // retry carries the source its Via names; it used to leave
                    // from whichever socket was the default.
                    send_registrant_request(registrant, &aor, &built, state);
                } else {
                    registrant.handle_failure_for(&aor, &call_id, status_code, retry_after);
                }
            } else {
                warn!(
                    aor = %aor,
                    challenge = %challenge_raw,
                    "registrant: unparseable digest challenge in {header_name}"
                );
                registrant.handle_failure_for(&aor, &call_id, status_code, retry_after);
            }
        }
        _ => {
            registrant.handle_failure_for(&aor, &call_id, status_code, retry_after);
        }
    }
}

/// Handle a 401 challenge for an IPsec sec-agree (UE) registration.
///
/// Records the P-CSCF's Security-Server answer, builds the protected
/// re-REGISTER (which stashes CK/IK on the entry), then installs the four UE
/// SAs and sends the REGISTER over them. The SA install and the send run
/// ordered inside one spawned task so the kernel encrypts the protected
/// REGISTER (3GPP TS 33.203 §7.4) — sourced from the UE protected client port
/// so the outbound XFRM selector matches.
pub(super) fn handle_registrant_ipsec_challenge(
    registrant: &Arc<crate::registrant::RegistrantManager>,
    message: &SipMessage,
    aor: &str,
    challenge: &crate::auth::DigestChallenge,
    status_code: u16,
    retry_after: Option<std::time::Duration>,
    state: &DispatcherState,
) {
    match message.headers.get("Security-Server").cloned() {
        Some(server_raw) => match crate::ipsec::parse_security_client(&server_raw) {
            Some(server) => registrant.store_security_server(aor, &server, &server_raw),
            None => {
                warn!(aor = %aor, "IPsec UE: unparseable Security-Server, failing registration");
                registrant.handle_failure(aor, status_code, retry_after);
                return;
            }
        },
        None => {
            warn!(aor = %aor, "IPsec UE: 401 without Security-Server, failing registration");
            registrant.handle_failure(aor, status_code, retry_after);
            return;
        }
    }

    // build_register_aka stashes CK/IK and targets the P-CSCF protected server
    // port; the Security-Verify echoes the Security-Server recorded above.
    let verify = registrant.security_server_value(aor);
    let built = registrant.build_register_aka(
        aor,
        state_defaults(registrant, state),
        challenge,
        registrant.challenge_expires(aor),
        verify.as_deref(),
    );
    let Some(built) = built else {
        registrant.handle_failure(aor, status_code, retry_after);
        return;
    };
    // An invalid challenge is answered over the set the UE already has, or
    // unprotected, and sets up no temporary set (TS 24.229 5.1.1.5.3).
    if built.challenge_rejected {
        send_registrant_request(registrant, aor, &built, state);
        return;
    }
    // Over the MTU it goes over TCP on the temporary set, once the connection
    // from the protected client port is up (RFC 3261 clause 18.1.1).
    let over_mtu = built.over_mtu_tcp(state.mtu);
    let pool = Arc::clone(&state.connection_pool);
    let (mut retry_message, destination, mut transport) =
        (built.message, built.destination, built.transport);

    // The UE side of the SAs: the entry's own address when it has one, else the
    // process's (TS 33.203 §7.1). The protected REGISTER leaves from its
    // protected client port there, the source the outbound SA selector names.
    let ue_port_c = registrant.ue_protected_client_port(aor).unwrap_or(0);
    let source = built.source_local_addr.unwrap_or_else(|| {
        std::net::SocketAddr::new(
            registrant
                .ue_addr(aor)
                .unwrap_or_else(|| state.local_addr.ip()),
            ue_port_c,
        )
    });
    let ue_addr = source.ip();
    let pcscf_addr = destination.ip();
    // A temporary set lives as long as the reg-await-auth timer (TS 24.229
    // 5.1.1.5.1 step 2); the 200 sets the established lifetime.
    let sa = registrant.ue_sa_pair(
        aor,
        ue_addr,
        pcscf_addr,
        Some(crate::registrant::protected::REG_AWAIT_AUTH_SECS),
        crate::ipsec::SaProtocol::Any,
    );

    let ipsec_manager = match state.ipsec_manager.clone() {
        Some(manager) => manager,
        None => {
            warn!(aor = %aor, "IPsec UE: no IpsecManager configured, failing registration");
            registrant.handle_failure(aor, status_code, retry_after);
            return;
        }
    };

    // The temporary set this REGISTER rides, alongside any established one
    // (TS 33.203 7.4.1a); a retiring set goes, the 401 having arrived over
    // its successor.
    let authorization = retry_message
        .headers
        .get("Authorization")
        .cloned()
        .unwrap_or_default();
    registrant.begin_authentication(aor, &authorization);

    let call_id = retry_message
        .headers
        .get("Call-ID")
        .cloned()
        .unwrap_or_default();
    let outbound = state.outbound.clone();
    // Sent from the task below, past `send_outbound_from`'s capture.
    let capture = TaskCapture::for_task(state, transport, Some(source));
    let registrant_task = Arc::clone(registrant);
    let aor_task = aor.to_string();
    // What the set just installed is called, to delete it again if the
    // registration ended while it was being installed.
    let installed = sa.as_ref().map(|sa| {
        (
            crate::registrant::protected::SaDeletion {
                address: registrant.ue_addr(aor),
                key: crate::registrant::protected::UeSaKey {
                    ue_port_c: sa.ue_port_c,
                    spi_uc: sa.spi_uc,
                    spi_us: sa.spi_us,
                },
            },
            state.local_addr.ip(),
        )
    });

    tokio::spawn(async move {
        // The install below is a kernel round trip: shutdown, or the entry's
        // removal, may have come first, and then nothing registers.
        if !registrant_task.registration_live(&aor_task, &call_id) {
            debug!(aor = %aor_task, "IPsec UE: registration ended before its protected REGISTER; not sent");
            return;
        }
        let sa = match sa {
            Some(sa) => sa,
            None => {
                warn!(aor = %aor_task, "IPsec UE: missing CK/IK or Security-Server, protected REGISTER not sent");
                registrant_task.handle_failure(&aor_task, 0, None);
                return;
            }
        };
        // Make before break: the new set goes on a client port no held set
        // uses (TS 33.203 7.4.0), so it installs beside the established one,
        // which keeps protecting everything but this authentication. A stale
        // pair on the same port (an earlier attempt) is replaced by the
        // install.
        if let Err(error) = ipsec_manager.create_ue_sa_pair(sa).await {
            warn!(aor = %aor_task, %error, "IPsec UE: SA install failed, protected REGISTER not sent");
            registrant_task.handle_failure(&aor_task, 0, None);
            return;
        }
        // The install was a kernel round trip: the registration may have ended
        // (removed, shut down, past its hold) while it ran. The set just made
        // goes again, and nothing is sent.
        if !registrant_task.registration_live(&aor_task, &call_id) {
            debug!(aor = %aor_task, "IPsec UE: registration ended during the SA install; not sent");
            if let Some((deletion, process_ue_ip)) = installed {
                registrant_task.queue_sa_deletions_for(deletion);
                registrant_task.spawn_sa_deletions(&ipsec_manager, process_ue_ip);
            }
            return;
        }
        // The set is installed, so the P-CSCF may connect to the protected
        // server port from now on, for an over-MTU request after the REGISTER
        // (RFC 3261 18.1.1): the listener is there before the REGISTER leaves,
        // not at the next registration tick.
        registrant_task.reconcile_streams_now();
        // The set is installed, so a connection from its client port is carried
        // by it. A failed connect leaves the REGISTER on UDP.
        if let Some(path) = &over_mtu {
            if path.connect(&pool, &aor_task).await {
                path.apply(&mut retry_message);
                transport = crate::transport::Transport::Tcp;
            }
        }
        let data = bytes::Bytes::from(retry_message.to_bytes());
        let outbound_message = crate::transport::OutboundMessage {
            relayed: false,
            followups: None,
            connection_id: crate::transport::ConnectionId::default(),
            transport,
            destination,
            data,
            source_local_addr: Some(source),
            server_name: None,
            verify_server: None,
        };
        // Under its client transaction, so over UDP it is retransmitted from
        // this same protected client port, through the set just installed.
        if let Err(error) = registrant_task.open_transaction(&retry_message, &outbound_message) {
            warn!(aor = %aor_task, %error, "IPsec UE: protected REGISTER not sent");
            registrant_task.handle_failure(&aor_task, 0, None);
            return;
        }
        if let Some(capture) = &capture {
            capture.capture(destination, transport, &outbound_message.data);
        }
        if let Err(error) = outbound.send(outbound_message) {
            warn!(aor = %aor_task, %error, "IPsec UE: failed to send protected REGISTER");
        }
    });
}

/// Whether `branch` is the Via branch of a REGISTER the registrant sent.
pub(super) fn is_register_branch(branch: &str) -> bool {
    branch.starts_with("z9hG4bK-reg-")
}

/// Send a REGISTER the dispatcher built (a challenge answered) under its client
/// transaction (see [`crate::registrant::RegisterTransactions`]), so over UDP
/// it is retransmitted from the socket it left from.
fn send_registrant_request(
    registrant: &crate::registrant::RegistrantManager,
    aor: &str,
    built: &crate::registrant::BuiltRegister,
    state: &DispatcherState,
) {
    if let Err(error) = try_send_registrant_request(registrant, built, state) {
        warn!(aor = %aor, %error, "registrant: REGISTER not sent");
        registrant.handle_failure(aor, 0, None);
    }
}

/// [`send_registrant_request`] without failing an entry when it cannot go.
fn try_send_registrant_request(
    registrant: &crate::registrant::RegistrantManager,
    built: &crate::registrant::BuiltRegister,
    state: &DispatcherState,
) -> Result<(), String> {
    let data = bytes::Bytes::from(built.message.to_bytes());
    let message = crate::transport::OutboundMessage {
        relayed: false,
        followups: None,
        connection_id: crate::transport::ConnectionId::default(),
        transport: built.transport,
        destination: built.destination,
        data: data.clone(),
        source_local_addr: built.source_local_addr,
        server_name: None,
        verify_server: None,
    };
    registrant.open_transaction(&built.message, &message)?;
    send_outbound_from(
        data,
        built.transport,
        built.destination,
        crate::transport::ConnectionId::default(),
        built.source_local_addr,
        state,
    );
    Ok(())
}

/// The answer to a REGISTER no live entry owns: the de-REGISTER of a removed
/// entry. A challenge to it is answered once, with `Expires: 0` (RFC 3261
/// §22, §10.2.2); any other final answer ends it. The answer to a removed IMS
/// entry's protected de-REGISTER releases its SA sets (TS 24.229 5.1.1.6.1).
fn handle_removed_entry_answer(
    registrant: &Arc<crate::registrant::RegistrantManager>,
    message: &SipMessage,
    status_code: u16,
    call_id: &str,
    state: &DispatcherState,
) {
    use crate::registrant::RemovedAnswer;

    let header_name = if status_code == 407 {
        "Proxy-Authenticate"
    } else {
        "WWW-Authenticate"
    };
    let challenge = matches!(status_code, 401 | 407)
        .then(|| message.headers.get(header_name))
        .flatten()
        .and_then(|raw| crate::auth::parse_challenge(raw));
    let defaults = state_defaults(registrant, state);
    let contacts: Vec<String> = message
        .headers
        .get_all("Contact")
        .map(|lines| lines.iter().map(|line| line.to_string()).collect())
        .unwrap_or_default();
    let answer = registrant.answer_removed_registration(
        call_id,
        crate::registrant::cseq_number(message),
        status_code,
        challenge
            .as_ref()
            .map(|challenge| (challenge, status_code == 407)),
        &contacts,
        message
            .headers
            .get("Expires")
            .and_then(|value| value.trim().parse().ok()),
        defaults,
    );
    match answer {
        RemovedAnswer::Retry(built) => {
            if let Err(error) = try_send_registrant_request(registrant, &built, state) {
                registrant
                    .removed_deregistration_ended(&built.branch, &format!("not sent: {error}"));
            }
        }
        // The credentials come from the source, asked off this thread; the
        // authenticated de-REGISTER goes out on the loop's next tick.
        RemovedAnswer::Lookup(request) => {
            let request = *request;
            match tokio::runtime::Handle::try_current() {
                Ok(runtime) => {
                    runtime.spawn(Arc::clone(registrant).complete_credential_lookup(request));
                }
                Err(_) => {
                    registrant.answer_after_lookup(
                        &request,
                        Err("no runtime to ask the source on".to_string()),
                        defaults,
                    );
                }
            }
        }
        RemovedAnswer::Finished | RemovedAnswer::Stale | RemovedAnswer::Continued => {}
        RemovedAnswer::NotTracked => {
            // Any final answer ends the protected de-REGISTER of a removed UE.
            if status_code >= 200 && registrant.finish_teardown(call_id) {
                debug!(call_id = %call_id, "removed registrant's de-REGISTER answered, SA sets deleted");
            } else {
                debug!(call_id = %call_id, "registrant response: no matching entry");
            }
        }
    }
}

/// The dispatcher's transaction layer as the registrant sends under it: a
/// REGISTER opens a non-INVITE client transaction whose timers the sweep fires
/// ([`super::timers::fire_expired_timers`]), Timer E re-sending the octets that
/// went out, from the same local address, and Timer F ending it
/// ([`registrant_transaction_timed_out`]).
pub(crate) struct RegisterTransactionLayer {
    transactions: Arc<TransactionManager>,
    timer_wheel: Arc<DashMap<String, Box<TimerEntry>>>,
    /// Asked once more after a transaction is opened, to close the window in
    /// which a stand-down ran between the check and the timers being armed.
    registrant: std::sync::Weak<crate::registrant::RegistrantManager>,
}

impl RegisterTransactionLayer {
    pub(crate) fn of(state: &DispatcherState) -> Self {
        Self {
            transactions: Arc::clone(&state.transaction_manager),
            timer_wheel: Arc::clone(&state.timer_wheel),
            registrant: state
                .registrant_manager
                .as_ref()
                .map(Arc::downgrade)
                .unwrap_or_default(),
        }
    }
}

impl crate::registrant::RegisterTransactions for RegisterTransactionLayer {
    fn open(
        &self,
        request: &SipMessage,
        message: &crate::transport::OutboundMessage,
    ) -> Result<(), String> {
        let key = open_client_transaction(&self.transactions, &self.timer_wheel, request, message)?;
        // Stood down between the caller's check and the timers being armed:
        // the abandon found none to stop, so end it here.
        let refused = self.registrant.upgrade().is_some_and(|registrant| {
            request
                .headers
                .get("Call-ID")
                .is_some_and(|call_id| registrant.send_refused(call_id))
        });
        if refused {
            terminate_register_transaction(&self.transactions, &self.timer_wheel, &key);
            return Err("the registration stood down (hold_secs): not sent".to_string());
        }
        Ok(())
    }

    fn transaction_lifetime(&self) -> std::time::Duration {
        let timers = self.transactions.timers();
        timers.timer_f() + timers.t4
    }

    fn abandon(&self, branch: &str) {
        // The key also holds the sent-by, which the registrant does not keep;
        // Timer F is armed for as long as the transaction is open, so the
        // wheel names every key of the branch.
        let keys: Vec<TransactionKey> = self
            .timer_wheel
            .iter()
            .filter(|entry| entry.key.branch == branch)
            .map(|entry| entry.key.clone())
            .collect();
        for key in keys {
            terminate_register_transaction(&self.transactions, &self.timer_wheel, &key);
        }
    }
}

/// End the client transaction `key` of a registrant REGISTER and stop its
/// timers. The transaction goes first: a timer inserted meanwhile by an action
/// produced before this ran finds no transaction to act on, and the insert
/// checks for that (see [`registrant_send_refused`]).
pub(super) fn terminate_register_transaction(
    transactions: &TransactionManager,
    timer_wheel: &DashMap<String, Box<TimerEntry>>,
    key: &TransactionKey,
) {
    transactions.remove(key);
    for name in [TimerName::E, TimerName::F, TimerName::K] {
        timer_wheel.remove(&format!("{key}:{name:?}"));
    }
}

/// Whether the registrant refuses to send what its client transaction `key`
/// wants on the wire (Timer E's retransmission): its manager is asked, with
/// the Call-ID of the REGISTER, and a refusal ends the transaction. The same
/// rule as the first send ([`crate::registrant::RegistrantManager::send_refused`]);
/// an action produced before the entry went is refused here when it is executed.
/// A request already queued at a transport may still leave: the controller's
/// margin below the lease covers that window.
pub(super) fn registrant_send_refused(
    key: &TransactionKey,
    call_id: Option<&str>,
    state: &DispatcherState,
) -> bool {
    let Some(registrant) = state.registrant_manager.as_ref() else {
        return false;
    };
    if !call_id.is_some_and(|call_id| registrant.send_refused(call_id)) {
        return false;
    }
    debug!(branch = %key.branch, "registrant REGISTER no longer owned: transaction ended, nothing sent");
    terminate_register_transaction(&state.transaction_manager, &state.timer_wheel, key);
    true
}

/// The Call-ID of a REGISTER's wire form.
pub(super) fn call_id_of_frame(frame: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(frame).ok()?;
    text.split("\r\n")
        .take_while(|line| !line.is_empty())
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            (name.trim().eq_ignore_ascii_case("call-id") || name.trim().eq_ignore_ascii_case("i"))
                .then(|| value.trim().to_string())
        })
}

/// Timer F of a registrant REGISTER fired (RFC 3261 17.1.2.2): the entry
/// still waiting on that branch fails as on any other failure. Run off the
/// timer sweep ([`super::tasks::post_expiry`]): a failure re-resolves the
/// registrar, which can block.
pub(super) fn registrant_transaction_timed_out(key: &TransactionKey, state: &DispatcherState) {
    let Some(registrant) = state.registrant_manager.clone() else {
        return;
    };
    let branch = key.branch.clone();
    super::tasks::post_expiry(state, move |state| {
        // A removed entry's de-REGISTER got no answer: give up on it.
        if registrant.removed_deregistration_ended(&branch, "unanswered") {
            return;
        }
        if registrant.transaction_timed_out(&branch).is_some() {
            // The temporary SA set the failure abandoned.
            if let Some(ipsec) = state.ipsec_manager.as_ref() {
                registrant.spawn_sa_deletions(ipsec, state.local_addr.ip());
            }
        }
    });
}

/// Expand a route-set header (Service-Route, P-Associated-URI, Path) into its
/// individual values: each header line plus any comma-folded values within it,
/// splitting only on top-level commas (not inside `<...>` or quotes).
pub(super) fn collect_route_set(message: &SipMessage, header_name: &str) -> Vec<String> {
    let mut values = Vec::new();
    if let Some(lines) = message.headers.get_all(header_name) {
        for line in lines {
            let mut start = 0;
            let mut depth = 0i32;
            let mut in_quotes = false;
            for (index, byte) in line.bytes().enumerate() {
                match byte {
                    b'"' => in_quotes = !in_quotes,
                    b'<' if !in_quotes => depth += 1,
                    b'>' if !in_quotes => depth -= 1,
                    b',' if !in_quotes && depth == 0 => {
                        let part = line[start..index].trim();
                        if !part.is_empty() {
                            values.push(part.to_string());
                        }
                        start = index + 1;
                    }
                    _ => {}
                }
            }
            let tail = line[start..].trim();
            if !tail.is_empty() {
                values.push(tail.to_string());
            }
        }
    }
    values
}

#[cfg(test)]
#[path = "registrant_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "registrant_protected_tests.rs"]
mod protected_tests;

#[cfg(test)]
#[path = "registrant_sa_lifecycle_tests.rs"]
mod sa_lifecycle_tests;

#[cfg(test)]
#[path = "registrant_mt_tests.rs"]
mod mt_tests;

#[cfg(test)]
#[path = "registrant_transaction_tests.rs"]
mod transaction_tests;

#[cfg(test)]
#[path = "registrant_over_mtu_tests.rs"]
mod over_mtu_tests;

/// The addressing a REGISTER the dispatcher builds (a challenge answer, a
/// removed entry's de-REGISTER) leaves with: the one the registration loop
/// built the first REGISTER with, so the Contact is the same. The dispatcher's
/// own view (`state.local_addr` is already resolved to an address, and its
/// advertised map only inherits the global value for transports that listen)
/// is the fallback before the loop has started.
fn state_defaults<'a>(
    registrant: &'a crate::registrant::RegistrantManager,
    state: &'a DispatcherState,
) -> crate::registrant::EgressDefaults<'a> {
    registrant.egress_defaults().unwrap_or_else(|| {
        crate::registrant::EgressDefaults::new(state.local_addr, &state.listen_addrs)
            .with_advertised(&state.advertised_addrs, None)
    })
}
