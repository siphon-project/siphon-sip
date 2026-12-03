//! Building the REGISTER requests an outbound registration sends.
//!
//! Split out of [`super`] rather than living beside the manager's state because
//! it is a distinct job: the manager decides *when* a REGISTER goes out and what
//! happens to the answer, while this decides what the message looks like —
//! digest, IMS AKA (RFC 3310) and IPsec sec-agree (3GPP TS 33.203) included.
//!
//! An `impl RegistrantManager` block in a child module, so it keeps full access
//! to the manager's private state and every call site is unchanged.

use super::register_extras::RegisterExtras;
use super::*;

/// The process-wide addressing a REGISTER falls back to: what every entry
/// without a `local_addr` of its own registers from.
#[derive(Clone, Copy, Debug)]
pub struct EgressDefaults<'a> {
    /// The process's primary listen address.
    pub local_addr: SocketAddr,
    /// The first listener of each transport.
    pub listen_addrs: &'a HashMap<Transport, SocketAddr>,
    /// The UE side of a process-address entry's IPsec SAs (the dispatcher's
    /// resolved local address).
    pub ue_ip: IpAddr,
    /// `advertised_addrs`: the per-transport advertised addresses, merged by
    /// the caller with the global one or not. Empty when none are set.
    pub advertised_addrs: Option<&'a HashMap<Transport, String>>,
    /// The global `advertised_address`.
    pub advertised_address: Option<&'a str>,
}

impl<'a> EgressDefaults<'a> {
    /// Defaults from the process's listen address and per-transport
    /// listeners; the IPsec UE address is `local_addr`'s IP.
    pub fn new(local_addr: SocketAddr, listen_addrs: &'a HashMap<Transport, SocketAddr>) -> Self {
        Self {
            local_addr,
            listen_addrs,
            ue_ip: local_addr.ip(),
            advertised_addrs: None,
            advertised_address: None,
        }
    }

    /// The same defaults with the node's advertised addresses: a wildcard
    /// listener names one of them, not itself, in a Via and Contact.
    pub fn with_advertised(
        mut self,
        advertised_addrs: &'a HashMap<Transport, String>,
        advertised_address: Option<&'a str>,
    ) -> Self {
        self.advertised_addrs = Some(advertised_addrs);
        self.advertised_address = advertised_address;
        self
    }

    /// The `host:port` an entry's REGISTER names in its Via sent-by and default
    /// Contact. For a wildcard listener with an advertised address configured,
    /// that address as written, a host name or an IP literal, per transport
    /// before global, on the listener's port (RFC 3261 §20.42 and §19.1 allow a
    /// name in both); otherwise the socket address `egress` resolved. The
    /// socket and the source it is pinned to stay addresses, separate from it.
    pub(super) fn header_sent_by(&self, transport: Transport, egress: EntryEgress) -> String {
        let listener = self
            .listen_addrs
            .get(&transport)
            .copied()
            .unwrap_or(self.local_addr);
        if egress.own_address || !listener.ip().is_unspecified() {
            return egress.sent_by.to_string();
        }
        let advertised = self
            .advertised_addrs
            .and_then(|addrs| addrs.get(&transport).map(String::as_str))
            .or(self.advertised_address)
            .map(str::trim)
            .filter(|value| !value.is_empty());
        match advertised {
            Some(host) => format!(
                "{}:{}",
                crate::sip::uri::format_sip_host(host),
                listener.port()
            ),
            None => egress.sent_by.to_string(),
        }
    }

    /// The address a request leaving from `listener` (a socket of `transport`)
    /// names in its Via sent-by and Contact (RFC 3261 §18.2.1, §20.42, §10.2.1):
    /// the listener's own address when it is specific, else, for a wildcard,
    /// the advertised address (per transport, then global) on the listener's
    /// port, else the routable local address: the rule the proxy's own Via
    /// follows, never `0.0.0.0` or `::` on the wire.
    pub fn sent_by_of(&self, transport: Transport, listener: SocketAddr) -> SocketAddr {
        if !listener.ip().is_unspecified() {
            return listener;
        }
        let none = HashMap::new();
        crate::uac::resolve_via_addr(
            listener,
            &transport,
            self.advertised_addrs.unwrap_or(&none),
            self.advertised_address,
        )
    }

    /// The port an entry's plain (unprotected) SIP socket uses on its own
    /// address: the first UDP listener's, else 5060.
    pub fn plain_port(&self) -> u16 {
        self.listen_addrs
            .get(&Transport::Udp)
            .map_or(5060, |addr| addr.port())
    }
}

/// Where one entry's REGISTER says it is and leaves from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct EntryEgress {
    /// The Via sent-by and default Contact host:port.
    pub(super) sent_by: SocketAddr,
    /// The UDP socket the REGISTER is pinned to; `None` for TCP/TLS, whose
    /// outbound connection is the pool's, not a listener's.
    pub(super) source: Option<SocketAddr>,
    /// Whether this is the entry's own address rather than the process's.
    pub(super) own_address: bool,
}

impl EntryEgress {
    pub(super) fn of(entry: &RegistrantEntry, defaults: EgressDefaults<'_>) -> Self {
        match entry.local_addr {
            // The process's address: unchanged from before per-entry addresses.
            // UDP egresses from the same local address advertised in the Via,
            // so the source port matches the Via and the response / conntrack
            // return path is consistent. With multiple UDP listeners + IPsec, a
            // `None` source picks a non-deterministic default — the initial
            // REGISTER could egress from a protected port while the Via said
            // 5060, breaking the 401 return path.
            None => Self {
                // The socket it leaves from stays the listener (`source`); what
                // it names is the advertised address when that is a wildcard.
                sent_by: defaults.sent_by_of(
                    entry.transport,
                    defaults
                        .listen_addrs
                        .get(&entry.transport)
                        .copied()
                        .unwrap_or(defaults.local_addr),
                ),
                source: (entry.transport == Transport::Udp).then(|| {
                    defaults
                        .listen_addrs
                        .get(&Transport::Udp)
                        .copied()
                        .unwrap_or(defaults.local_addr)
                }),
                own_address: false,
            },
            // An address of its own (UDP only, refused otherwise): Via, Contact
            // and source all name the plain port on that address.
            Some(ip) => {
                let addr = SocketAddr::new(ip, defaults.plain_port());
                Self {
                    sent_by: addr,
                    source: Some(addr),
                    own_address: true,
                }
            }
        }
    }
}

/// A REGISTER ready to send, and how it has to leave.
#[derive(Debug)]
pub struct BuiltRegister {
    pub message: SipMessage,
    /// The Via branch.
    pub branch: String,
    pub destination: SocketAddr,
    pub transport: Transport,
    /// The UDP socket it must leave from. `None` only for a stream transport.
    /// For a protected REGISTER, the UE protected client port (TS 33.203 §7.1).
    pub source_local_addr: Option<SocketAddr>,
    /// The Via sent-by.
    pub sent_by: SocketAddr,
    /// Whether the entry registers from an address of its own.
    pub own_address: bool,
    /// Whether it rides an established IPsec SA set (a protected re- or
    /// de-REGISTER, see [`super::protected`]).
    pub protected: bool,
    /// Whether it leaves over an SA set (a protected re- or de-REGISTER, or
    /// the authenticated one on the temporary set a 401 made), so that over
    /// the MTU it may take TCP on that set: see [`super::protected_tcp`].
    pub over_sa_set: bool,
    /// Whether it tells the network its AKA challenge was invalid (TS 24.229
    /// 5.1.1.5.3): it goes as built, and no temporary SA set is made for it.
    pub challenge_rejected: bool,
    /// The name a TLS connection for it presents and verifies, when that is
    /// not the Request-URI's host: the entry's outbound proxy.
    pub server_name: Option<String>,
}

impl RegistrantManager {
    /// Build a REGISTER request for an entry.
    ///
    /// An entry with a `local_addr` names that address (on the plain UDP
    /// port) in its Via and Contact and leaves from it. Every other entry uses
    /// `defaults`: the listener of its transport for the Contact and Via,
    /// falling back to `defaults.local_addr` when that transport has none.
    pub fn build_register(
        &self,
        aor: &str,
        defaults: EgressDefaults<'_>,
        expires: u32,
    ) -> Option<BuiltRegister> {
        if self.refuses_registration(aor, expires) {
            return None;
        }
        let mut entry = self.entries.get_mut(aor)?;
        // A registered IMS UE re-registers and de-registers over the SA set it
        // holds (TS 24.229 5.1.1.4.1, 5.1.1.6.1).
        if let Some(built) = self.build_protected_register(&mut entry, defaults, expires) {
            return built;
        }
        self.build_unprotected_register(&mut entry, defaults, expires, None)
    }

    /// The unprotected REGISTER of [`build_register`](Self::build_register):
    /// from the plain port, an IMS one with the empty Authorization of an
    /// initial registration, or `authorization` when it answers an invalid
    /// challenge (TS 24.229 5.1.1.5.3).
    pub(super) fn build_unprotected_register(
        &self,
        entry: &mut RegistrantEntry,
        defaults: EgressDefaults<'_>,
        expires: u32,
        authorization: Option<String>,
    ) -> Option<BuiltRegister> {
        self.build_unprotected_register_as(entry, defaults, expires, authorization, false)
    }

    /// [`build_unprotected_register`](Self::build_unprotected_register), or with
    /// `fetch` the query of RFC 3261 §10.2.3: no Contact and no Expires, so the
    /// registrar answers with the bindings it holds and changes none. `expires`
    /// is 0 then (a fetch registers nothing).
    pub(super) fn build_unprotected_register_as(
        &self,
        entry: &mut RegistrantEntry,
        defaults: EgressDefaults<'_>,
        expires: u32,
        authorization: Option<String>,
        fetch: bool,
    ) -> Option<BuiltRegister> {
        let challenge_rejected = authorization.is_some();
        let egress = EntryEgress::of(entry, defaults);
        let effective_addr = defaults.header_sent_by(entry.transport, egress);
        let cseq = entry.next_cseq();
        let branch = format!("z9hG4bK-reg-{}", uuid::Uuid::new_v4());

        let request_uri = registrar_request_uri(&entry.registrar_uri);

        let contact = entry.contact_uri.clone().unwrap_or_else(|| {
            default_contact_uri(
                entry.generated_contact_user(),
                &effective_addr,
                entry.transport,
                self.contact_token(entry).as_deref(),
            )
        });
        entry.sent_contact = Some(contact.clone());

        let via = format!(
            "SIP/2.0/{} {};branch={};rport",
            entry.transport, effective_addr, branch
        );

        let mut builder = SipMessageBuilder::new()
            .request(Method::Register, request_uri)
            .via(via)
            .to(format!("<{}>", entry.aor))
            .from(format!("<{}>;tag=reg-{}", entry.aor, cseq))
            .call_id(entry.call_id.clone())
            .cseq(format!("{cseq} REGISTER"))
            .max_forwards(70)
            .content_length(0);
        if !fetch {
            builder = builder
                .header(
                    "Contact",
                    build_contact_header(&contact, entry.ims_contact.as_ref()),
                )
                .header("Expires", expires.to_string());
        }

        if let Some(ref user_agent) = self.identity.load().user_agent {
            builder = builder.header("User-Agent", user_agent.clone());
        }

        // IMS AKA: the initial (unprotected) REGISTER carries an Authorization
        // header with an empty response so the S-CSCF learns the IMPI and
        // fetches an authentication vector — the 401 challenge then comes back
        // through build_register_aka (RFC 3310 / TS 24.229 §5.1.1.2).
        if entry.auth_mode == AuthMode::Aka {
            let realm = entry
                .credentials
                .realm
                .clone()
                .unwrap_or_else(|| home_domain_from_aor(&entry.aor));
            let registrar_host = entry
                .registrar_uri
                .strip_prefix("sip:")
                .unwrap_or(&entry.registrar_uri);
            let digest_uri = format!("sip:{registrar_host}");
            builder = builder.header(
                "Authorization",
                authorization.unwrap_or_else(|| {
                    initial_aka_authorization(&entry.credentials.username, &realm, &digest_uri)
                }),
            );
        }

        // IMS IPsec sec-agree: the initial (unprotected) REGISTER offers the
        // UE's transform, freshly allocated SPIs, and a free protected client
        // port in Security-Client, and demands the extension via
        // Require/Proxy-Require (RFC 3329 / TS 33.203 §7.2). The 401 answers
        // with Security-Server. An unprotected de-registration (no SA set left
        // to ride) does not offer.
        if expires > 0 && entry.ue_ipsec.is_some() {
            self.begin_unprotected_offer(entry, defaults, challenge_rejected);
            if let Some(ipsec) = entry.ue_ipsec.as_ref() {
                let security_client = build_security_client(&ipsec.offer());
                builder = builder
                    .header("Security-Client", security_client)
                    .header("Require", "sec-agree".to_string())
                    .header("Proxy-Require", "sec-agree".to_string())
                    .header("Supported", "path, sec-agree".to_string())
                    .header("Allow", IMS_ALLOW_METHODS.to_string());
            }
        }

        let message =
            RegisterExtras::apply(entry.register_extras.as_ref(), builder, expires).build();

        let destination = entry.destination;
        let transport = entry.transport;

        if expires > 0 {
            entry.state = RegistrantState::Registering;
            entry.in_flight_branch = Some(branch.clone());
        }

        match message {
            Ok(message) => Some(BuiltRegister {
                message,
                branch,
                destination,
                transport,
                source_local_addr: egress.source,
                sent_by: egress.sent_by,
                own_address: egress.own_address,
                protected: false,
                over_sa_set: false,
                challenge_rejected,
                server_name: entry.tls_server_name(),
            }),
            Err(error) => {
                warn!(aor = %entry.aor, %error, "failed to build REGISTER");
                None
            }
        }
    }

    /// Build an authenticated REGISTER retry after receiving a 401/407 challenge.
    pub fn build_register_with_auth(
        &self,
        aor: &str,
        defaults: EgressDefaults<'_>,
        challenge: &DigestChallenge,
        is_proxy_auth: bool,
        expires: u32,
    ) -> Option<BuiltRegister> {
        if self.refuses_registration(aor, expires) {
            return None;
        }
        let mut entry = self.entries.get_mut(aor)?;
        self.build_register_with_auth_for(&mut entry, defaults, challenge, is_proxy_auth, expires)
    }

    /// [`build_register_with_auth`](Self::build_register_with_auth) for an
    /// entry the caller holds: a live one, or a removed one answering the
    /// challenge to its de-REGISTER.
    pub(super) fn build_register_with_auth_for(
        &self,
        entry: &mut RegistrantEntry,
        defaults: EgressDefaults<'_>,
        challenge: &DigestChallenge,
        is_proxy_auth: bool,
        expires: u32,
    ) -> Option<BuiltRegister> {
        self.build_register_with_auth_as(entry, defaults, challenge, is_proxy_auth, expires, false)
    }

    /// [`build_register_with_auth_for`](Self::build_register_with_auth_for), or
    /// with `fetch` the authenticated query of RFC 3261 §10.2.3 (no Contact, no
    /// Expires; `expires` is 0).
    pub(super) fn build_register_with_auth_as(
        &self,
        entry: &mut RegistrantEntry,
        defaults: EgressDefaults<'_>,
        challenge: &DigestChallenge,
        is_proxy_auth: bool,
        expires: u32,
        fetch: bool,
    ) -> Option<BuiltRegister> {
        let egress = EntryEgress::of(entry, defaults);
        let effective_addr = defaults.header_sent_by(entry.transport, egress);
        let cseq = entry.next_cseq();
        let branch = format!("z9hG4bK-reg-{}", uuid::Uuid::new_v4());

        let request_uri_str = entry
            .registrar_uri
            .strip_prefix("sip:")
            .unwrap_or(&entry.registrar_uri)
            .to_string();
        let request_uri = registrar_request_uri(&entry.registrar_uri);

        let contact = entry.contact_uri.clone().unwrap_or_else(|| {
            default_contact_uri(
                entry.generated_contact_user(),
                &effective_addr,
                entry.transport,
                self.contact_token(entry).as_deref(),
            )
        });
        entry.sent_contact = Some(contact.clone());

        let via = format!(
            "SIP/2.0/{} {};branch={};rport",
            entry.transport, effective_addr, branch
        );

        let nc = entry.nonce_counter.next_for(&challenge.nonce);
        let cnonce = format!("{:08x}", rand_u32());

        let digest_uri = format!("sip:{request_uri_str}");
        let auth_header_value = match auth::format_stored_authorization_header(
            challenge,
            &entry.credentials.username,
            &entry.credentials.secret,
            "REGISTER",
            &digest_uri,
            Some(nc),
            Some(&cnonce),
        ) {
            Ok(value) => value,
            Err(mismatch) => {
                // A stored ha1 for the wrong hash cannot answer this registrar.
                // Reported rather than answered wrongly: the wrong ha1 makes a
                // well-formed response the registrar reads as a bad password,
                // which looks like a credential fault instead of a
                // configuration one.
                error!(
                    aor = %entry.aor,
                    realm = %challenge.realm,
                    error = %mismatch,
                    "cannot answer the registrar's challenge with the stored credential"
                );
                return None;
            }
        };

        let auth_header_name = if is_proxy_auth {
            "Proxy-Authorization"
        } else {
            "Authorization"
        };

        entry.state = RegistrantState::Challenging;
        entry.in_flight_branch = Some(branch.clone());

        let mut builder = SipMessageBuilder::new()
            .request(Method::Register, request_uri)
            .via(via)
            .to(format!("<{}>", entry.aor))
            .from(format!("<{}>;tag=reg-{}", entry.aor, cseq))
            .call_id(entry.call_id.clone())
            .cseq(format!("{cseq} REGISTER"))
            .header(auth_header_name, auth_header_value)
            .max_forwards(70)
            .content_length(0);
        if !fetch {
            builder = builder
                .header(
                    "Contact",
                    build_contact_header(&contact, entry.ims_contact.as_ref()),
                )
                .header("Expires", expires.to_string());
        }

        if let Some(ref user_agent) = self.identity.load().user_agent {
            builder = builder.header("User-Agent", user_agent.clone());
        }

        let message =
            RegisterExtras::apply(entry.register_extras.as_ref(), builder, expires).build();

        let destination = entry.destination;
        let transport = entry.transport;

        match message {
            Ok(message) => Some(BuiltRegister {
                message,
                branch,
                destination,
                transport,
                source_local_addr: egress.source,
                sent_by: egress.sent_by,
                own_address: egress.own_address,
                protected: false,
                over_sa_set: false,
                challenge_rejected: false,
                server_name: entry.tls_server_name(),
            }),
            Err(error) => {
                warn!(aor = %entry.aor, %error, "failed to build authenticated REGISTER");
                None
            }
        }
    }

    /// Build an authenticated REGISTER in response to an IMS AKAv1-MD5 challenge.
    ///
    /// Runs Milenage over the challenge's RAND/AUTN (carried base64 in the
    /// nonce). On success, the Authorization response is computed from RES and
    /// `SQN_MS` advances, and CK/IK are stashed for the temporary SA set; with
    /// `security_verify` the REGISTER is the one that rides that set.
    ///
    /// An invalid challenge is answered as TS 24.229 5.1.1.5.3 has it: an SQN
    /// out of range with an `auts=` re-synchronisation token (3GPP TS 33.102
    /// §6.3.3), a MAC failure with an empty response and no `auts`; an IPsec
    /// entry sends it over its established set, or unprotected, and never
    /// sets up a temporary set for it ([`BuiltRegister::challenge_rejected`]).
    /// A third consecutive invalid challenge returns `None` (5.1.1.5.12).
    pub fn build_register_aka(
        &self,
        aor: &str,
        defaults: EgressDefaults<'_>,
        challenge: &DigestChallenge,
        expires: u32,
        security_verify: Option<&str>,
    ) -> Option<BuiltRegister> {
        if self.refuses_registration(aor, expires) {
            return None;
        }
        let mut entry = self.entries.get_mut(aor)?;

        let credentials = entry.aka.clone()?;
        let (rand, autn) = match aka::decode_aka_nonce(&challenge.nonce) {
            Some(parts) => parts,
            None => {
                warn!(aor = %entry.aor, "AKA challenge nonce is not valid base64(RAND||AUTN)");
                return None;
            }
        };

        let (res, auts): (Vec<u8>, Option<String>) = match aka::aka_challenge(
            &credentials,
            &rand,
            &autn,
            &entry.sqn_ms,
        ) {
            aka::AkaOutcome::Success { res, ck, ik, sqn } => {
                entry.sqn_ms = sqn;
                // Stash CK/IK so the dispatcher can derive the IPsec SA
                // keys before sending the protected REGISTER (Phase 2).
                if let Some(ipsec) = entry.ue_ipsec.as_mut() {
                    ipsec.ck = Some(ck);
                    ipsec.ik = Some(ik);
                }
                entry.invalid_challenges = 0;
                (res, None)
            }
            aka::AkaOutcome::SyncFailure { auts } => {
                warn!(aor = %entry.aor, "AKA SQN out of range — sending AUTS re-synchronisation");
                if !Self::answer_invalid_challenge(&mut entry) {
                    return None;
                }
                // RFC 3310 §3.4: the resync REGISTER carries the auts token;
                // the response is computed over an empty RES and the server
                // re-bases SQN and re-challenges.
                (Vec::new(), Some(aka::encode_auts(&auts)))
            }
            aka::AkaOutcome::MacFailure => {
                // TS 24.229 5.1.1.5.3: "no "auts" Authorization header field
                // parameter and an empty "response" Authorization header
                // field parameter".
                warn!(aor = %entry.aor, "AKA AUTN MAC failed — telling the network its challenge is invalid");
                if !Self::answer_invalid_challenge(&mut entry) {
                    return None;
                }
                (Vec::new(), None)
            }
        };
        let challenge_rejected = res.is_empty();

        let egress = EntryEgress::of(&entry, defaults);
        let effective_addr = defaults.header_sent_by(entry.transport, egress);
        let cseq = entry.next_cseq();
        let branch = format!("z9hG4bK-reg-{}", uuid::Uuid::new_v4());

        let request_uri_str = entry
            .registrar_uri
            .strip_prefix("sip:")
            .unwrap_or(&entry.registrar_uri)
            .to_string();
        let request_uri = registrar_request_uri(&entry.registrar_uri);

        // A REGISTER protected by an SA set names the UE protected server port
        // in its Via sent-by, where the P-CSCF answers it, and in its Contact,
        // the binding the network then sends requests to over the set (TS
        // 24.229 5.1.1.2.2 b, c; 5.1.1.4.2 b, c; TS 33.203 7.1); any other
        // names the plain port.
        let (via_sent_by, via_host) = match entry.ue_ipsec.as_ref() {
            Some(ipsec) if security_verify.is_some() => {
                let protected =
                    SocketAddr::new(entry.local_addr.unwrap_or(defaults.ue_ip), ipsec.ue_port_s);
                (protected, protected.to_string())
            }
            _ => (egress.sent_by, effective_addr.clone()),
        };
        let contact = entry.contact_uri.clone().unwrap_or_else(|| {
            default_contact_uri(
                entry.generated_contact_user(),
                &via_host,
                entry.transport,
                None,
            )
        });
        let via = format!(
            "SIP/2.0/{} {};branch={};rport",
            entry.transport, via_host, branch
        );

        let nc = entry.nonce_counter.next_for(&challenge.nonce);
        let cnonce = format!("{:08x}", rand_u32());
        let digest_uri = format!("sip:{request_uri_str}");

        let mut auth_header_value = auth::format_aka_authorization_header(
            challenge,
            &entry.credentials.username,
            &res,
            &digest_uri,
            Some(nc),
            Some(&cnonce),
            auts.as_deref(),
        );
        if challenge_rejected && auts.is_none() {
            // A bad MAC is answered with no response at all, not a digest
            // computed over an empty RES (TS 24.229 5.1.1.5.3).
            auth_header_value = empty_response(&auth_header_value);
        }
        if challenge_rejected && entry.ue_ipsec.is_some() {
            return self.build_challenge_rejection(
                &mut entry,
                defaults,
                expires,
                auth_header_value,
            );
        }

        entry.state = RegistrantState::Challenging;
        entry.in_flight_branch = Some(branch.clone());

        let mut builder = SipMessageBuilder::new()
            .request(Method::Register, request_uri)
            .via(via)
            .to(format!("<{}>", entry.aor))
            .from(format!("<{}>;tag=reg-{}", entry.aor, cseq))
            .call_id(entry.call_id.clone())
            .cseq(format!("{cseq} REGISTER"))
            .header(
                "Contact",
                build_contact_header(&contact, entry.ims_contact.as_ref()),
            )
            .header("Expires", expires.to_string())
            .header("Authorization", auth_header_value)
            .max_forwards(70)
            .content_length(0);

        if let Some(ref user_agent) = self.identity.load().user_agent {
            builder = builder.header("User-Agent", user_agent.clone());
        }

        // IPsec sec-agree: on the protected re-REGISTER, echo the P-CSCF's
        // Security-Server verbatim in Security-Verify and repeat Security-Client
        // (RFC 3329 §2.4 / TS 33.203 §7.4). This REGISTER egresses over the SA
        // the dispatcher installs from the stashed CK/IK.
        if let Some(verify) = security_verify {
            builder = builder.header("Security-Verify", verify.to_string());
            if let Some(ipsec) = entry.ue_ipsec.as_ref() {
                builder = builder
                    .header("Security-Client", build_security_client(&ipsec.offer()))
                    .header("Require", "sec-agree".to_string())
                    .header("Proxy-Require", "sec-agree".to_string())
                    .header("Supported", "path, sec-agree".to_string())
                    .header("Allow", IMS_ALLOW_METHODS.to_string());
            }
        }

        let message =
            RegisterExtras::apply(entry.register_extras.as_ref(), builder, expires).build();
        let transport = entry.transport;

        // The protected REGISTER goes to the P-CSCF's protected server port
        // (from Security-Server), not the default SIP port the initial REGISTER
        // used. Without a recorded answer, fall back to the default destination.
        let destination = match entry.ue_ipsec.as_ref() {
            Some(ipsec) if security_verify.is_some() && ipsec.pcscf_port_s != 0 => {
                SocketAddr::new(entry.destination.ip(), ipsec.pcscf_port_s)
            }
            _ => entry.destination,
        };
        // The protected REGISTER leaves from the UE protected client port on
        // the entry's address, the source its outbound SA selector names
        // (TS 33.203 §7.1); anything else from the plain socket.
        let source_local_addr = match entry.ue_ipsec.as_ref() {
            Some(ipsec) if security_verify.is_some() => Some(SocketAddr::new(
                entry.local_addr.unwrap_or(defaults.ue_ip),
                ipsec.ue_port_c,
            )),
            _ => egress.source,
        };

        match message {
            Ok(message) => Some(BuiltRegister {
                message,
                branch,
                destination,
                transport,
                source_local_addr,
                sent_by: via_sent_by,
                own_address: egress.own_address,
                protected: false,
                // The authenticated REGISTER of a handshake rides the
                // temporary set the dispatcher installs for it.
                over_sa_set: security_verify.is_some() && entry.ue_ipsec.is_some(),
                challenge_rejected,
                server_name: entry.tls_server_name(),
            }),
            Err(error) => {
                warn!(aor = %entry.aor, %error, "failed to build AKA REGISTER");
                None
            }
        }
    }
}

/// `authorization` with its `response` parameter emptied: the answer to a
/// challenge whose MAC failed carries no response (TS 24.229 5.1.1.5.3).
pub(super) fn empty_response(authorization: &str) -> String {
    let Some(start) = authorization.find("response=\"") else {
        return authorization.to_string();
    };
    let value_start = start + "response=\"".len();
    match authorization[value_start..].find('"') {
        Some(length) => format!(
            "{}{}",
            &authorization[..value_start],
            &authorization[value_start + length..]
        ),
        None => authorization.to_string(),
    }
}

#[cfg(test)]
#[path = "advertised_tests.rs"]
mod advertised_tests;
