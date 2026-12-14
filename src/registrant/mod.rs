//! Outbound Registration (UAC Registrant) — maintains REGISTER bindings
//! to upstream carriers/SBCs.
//!
//! Each [`RegistrantEntry`] represents a single AoR that SIPhon keeps
//! registered at an upstream registrar.  The [`RegistrantManager`] owns
//! all entries and runs a background refresh loop that:
//!
//! - Sends REGISTER at startup for every configured entry.
//! - Re-registers inside `refresh_window` of the granted `expires` interval
//!   (50 % unless configured, see [`pacing`]).
//! - Registers each entry from an address of its own when it has a
//!   `local_addr` (see [`address`]), opening sockets there at run time.
//! - Handles 401/407 challenges using [`crate::auth`] digest computation.
//! - Applies exponential backoff on failure.
//! - Sends de-registration (Expires: 0) on shutdown.

pub mod address;
pub mod aka;
mod inbound_credentials;
pub use inbound_credentials::credentials_for_inbound;
mod contact;
pub mod destination;
#[cfg(test)]
pub(crate) use contact::contact_token_for_tests;
use contact::default_contact_uri;
pub use contact::parse_contact_user;
mod egress;
#[cfg(test)]
pub(crate) use egress::{established_ue, rotate_sa_set, rotate_sa_set_against};
pub mod entry_config;
mod hold;
pub mod ipsec_offer;
mod lifecycle;
pub mod messages;
#[cfg(test)]
mod outbound_proxy_tests;
pub mod pacing;
pub mod persist;
pub mod protected;
mod protected_tcp;
mod refresh;
pub mod register_extras;
mod removed;
pub mod source;
pub mod startup;
mod status;
#[cfg(test)]
pub(crate) mod test_support;

use contact::build_contact_header;
pub use contact::ImsContactParams;
pub use egress::UeEgress;
pub use lifecycle::{Deregistration, RegisterTransactions};
pub use messages::{BuiltRegister, EgressDefaults};
pub use pacing::RefreshWindow;
pub use protected::{PortDegradation, SaDeletion, UeExchange, UeSaKey, UeSaSets};
pub(crate) use protected_tcp::tcp_via;
pub use protected_tcp::OverMtuTcp;
pub use refresh::{
    await_deregistrations, deregister_all, registration_loop, retire_ue_security_associations,
    RegistrationLoopContext, SHUTDOWN_ANSWER_WAIT,
};
pub use removed::{cseq_number, CredentialRequest, RemovedAnswer};
pub use status::RegistrantStatus;

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use tokio::sync::broadcast;
use tracing::{debug, error, info, warn};

use crate::auth::{self, DigestChallenge, NonceCounter};
use std::net::IpAddr;

use crate::hep::HepSender;
use crate::ipsec::ue::{build_security_client, UeSecurityOffer, UeTransform};
use crate::ipsec::{
    EncryptionAlgorithm, IntegrityAlgorithm, IpsecManager, SaProtocol, SaRole,
    SecurityAssociationPair, SecurityClient,
};
use crate::sip::builder::SipMessageBuilder;
use crate::sip::message::{Method, SipMessage};
use crate::sip::uri::SipUri;
use crate::transport::Transport;
#[cfg(test)]
use crate::transport::{OutboundMessage, OutboundRouter};
#[cfg(test)]
use refresh::{exempt_trunk_connections_from_idle_reap, force_refresh_lost_connections};

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

/// A registrant state change event emitted by the manager.
#[derive(Debug, Clone)]
pub enum RegistrantEvent {
    /// Registration succeeded (first time or after failure).
    Registered { aor: String },
    /// Re-registration succeeded (was already registered).
    Refreshed { aor: String },
    /// Registration failed (non-auth error or auth exhaustion).
    Failed { aor: String, status_code: u16 },
    /// De-registration sent (shutdown or manual remove).
    Deregistered { aor: String },
    /// A source's trunk stopped registering because its `hold_secs` ran out
    /// with the source unreadable (see [`hold`]). Nothing was sent: no
    /// de-REGISTER, since another node may hold the binding.
    StoodDown { aor: String },
    /// The entry needs an address of its own and has none: it stopped
    /// registering until [`RegistrantManager::set_local_addr`] gives it one.
    AwaitingAddress { aor: String },
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

/// Registration state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistrantState {
    /// Not yet attempted.
    Unregistered,
    /// REGISTER sent, waiting for response.
    Registering,
    /// 401/407 received, re-sending with credentials.
    Challenging,
    /// 200 OK received — binding is active.
    Registered,
    /// Last attempt failed (non-401/407 error or auth failure).
    Failed,
    /// Registers only from an address of its own, and has none right now
    /// (see [`RegistrantManager::set_local_addr`]). Never due.
    AwaitingAddress,
}

impl fmt::Display for RegistrantState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unregistered => write!(formatter, "unregistered"),
            Self::Registering => write!(formatter, "registering"),
            Self::Challenging => write!(formatter, "challenging"),
            Self::Registered => write!(formatter, "registered"),
            Self::Failed => write!(formatter, "failed"),
            Self::AwaitingAddress => write!(formatter, "awaiting_address"),
        }
    }
}

// ---------------------------------------------------------------------------
// Credentials
// ---------------------------------------------------------------------------

/// Authentication credentials for a registration entry.
///
/// The secret is a password or a pre-computed H(A1), so a source that must not
/// hold a reversible secret can still register a trunk. An H(A1) is bound to
/// the hash it was computed with (RFC 7616 §3.4.3), so it only answers a
/// registrar that challenges with that hash.
#[derive(Debug, Clone)]
pub struct RegistrantCredentials {
    pub username: String,
    pub secret: crate::auth::StoredSecret,
    /// Optional realm hint — if `None`, derived from the 401 challenge.
    pub realm: Option<String>,
}

impl RegistrantCredentials {
    /// Credentials from a plaintext password — what YAML and
    /// `registration.add()` supply.
    pub fn password(username: String, password: String, realm: Option<String>) -> Self {
        Self {
            username,
            secret: crate::auth::StoredSecret::Password(password),
            realm,
        }
    }
}

/// How an entry authenticates to its upstream registrar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuthMode {
    /// RFC 2617 / RFC 7616 password digest (carriers, SBCs). The default.
    #[default]
    Digest,
    /// IMS AKAv1-MD5 (RFC 3310 / 3GPP TS 33.203) — register *into* an IMS core
    /// as a UE. The digest "password" is the Milenage RES; CK/IK seed the
    /// IPsec SAs (wired in Phase 2).
    Aka,
}

impl fmt::Display for AuthMode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Digest => write!(formatter, "digest"),
            Self::Aka => write!(formatter, "aka"),
        }
    }
}

/// UE-side IPsec sec-agree parameters for an AKA registration (3GPP TS 33.203).
///
/// `ue_port_c`/`ue_port_s` are the UE's protected client/server ports: the
/// protected REGISTER leaves from a client port and MT requests arrive on
/// `ue_port_s`. The client port changes on every authenticated
/// re-registration while the server port stays (TS 33.203 §7.4.0), so the UE
/// rotates through three client ports, [`client_ports`](Self::client_ports);
/// siphon opens the sockets for all of them. The transform (`aalg`/`ealg`) is
/// what the UE offers in Security-Client.
///
/// `spi_uc`/`spi_us` and `ck`/`ik` are per-handshake runtime state: SPIs are
/// freshly allocated each initial REGISTER (and echoed in Security-Client), and
/// CK/IK are filled from the AKA challenge before the SAs are installed.
#[derive(Debug, Clone)]
pub struct UeIpsec {
    /// The UE protected client port offered in the latest Security-Client:
    /// the one the SA set being negotiated uses. One of
    /// [`client_ports`](Self::client_ports).
    pub ue_port_c: u16,
    /// UE protected server port, the same for every SA set.
    pub ue_port_s: u16,
    /// The protected client ports the UE rotates through, the configured
    /// `ue_port_c` first (see [`protected::protected_client_ports`]).
    pub client_ports: [u16; 3],
    /// The SA sets the UE holds and the REGISTER exchange in flight.
    pub sa_sets: UeSaSets,
    /// Chosen integrity algorithm for the SA (the preferred one until the
    /// P-CSCF picks one in Security-Server, see [`record_server_answer`]).
    pub aalg: IntegrityAlgorithm,
    /// The `(alg, ealg)` pairs offered in Security-Client (one `ipsec-3gpp`
    /// mechanism each), preference order. By default the preferred pair, then
    /// SHA-1 and MD5 with the same ealg (what handsets offer); see
    /// [`with_offer`](Self::with_offer) for an explicit set. Fixed for the
    /// life of the entry: the P-CSCF's answer never changes what is offered.
    pub offered: Vec<UeTransform>,
    /// Encryption algorithm of the SA: the preferred one until the P-CSCF
    /// picks one in Security-Server (see [`record_server_answer`]).
    pub ealg: EncryptionAlgorithm,
    /// UE client SPI for the current handshake (0 before the first offer).
    pub spi_uc: u32,
    /// UE server SPI for the current handshake (0 before the first offer).
    pub spi_us: u32,
    /// Cipher key from the most recent successful AKA challenge (SA encryption).
    pub ck: Option<[u8; 16]>,
    /// Integrity key from the most recent successful AKA challenge (SA integrity).
    pub ik: Option<[u8; 16]>,

    // --- P-CSCF answer (from the 401's Security-Server) ---
    /// P-CSCF protected client port.
    pub pcscf_port_c: u16,
    /// P-CSCF protected server port — destination for the protected REGISTER.
    pub pcscf_port_s: u16,
    /// P-CSCF client SPI.
    pub spi_pc: u32,
    /// P-CSCF server SPI.
    pub spi_ps: u32,
    /// Raw Security-Server value, echoed verbatim in Security-Verify.
    pub security_server: Option<String>,
    /// Client ports moved off a port that would not bind (see
    /// [`RegistrantManager::degrade_unbindable_ports`]), and whether it ran
    /// out of moves with no port left to offer.
    pub port_replacements: u32,
    pub ports_exhausted: bool,
}

/// The transforms a UE offers in Security-Client when none are named: the
/// preferred pair first, then the interoperable defaults (HMAC-SHA-1-96,
/// HMAC-MD5-96) with the same ealg, deduped. Real handsets offer both SHA-1 and
/// MD5, letting the P-CSCF pick. With the defaults (`hmac-sha-1-96`, `null`)
/// that is exactly two mechanisms.
fn default_offer(preferred: IntegrityAlgorithm, ealg: EncryptionAlgorithm) -> Vec<UeTransform> {
    let mut offer = vec![(preferred, ealg)];
    for alg in [IntegrityAlgorithm::HmacSha1, IntegrityAlgorithm::HmacMd5] {
        if !offer.iter().any(|(offered, _)| *offered == alg) {
            offer.push((alg, ealg));
        }
    }
    offer
}

impl UeIpsec {
    /// Build from configured ports + transform; runtime fields start empty.
    pub fn new(
        ue_port_c: u16,
        ue_port_s: u16,
        aalg: IntegrityAlgorithm,
        ealg: EncryptionAlgorithm,
    ) -> Self {
        Self {
            ue_port_c,
            ue_port_s,
            client_ports: protected::protected_client_ports(ue_port_c, ue_port_s),
            sa_sets: UeSaSets::default(),
            aalg,
            offered: default_offer(aalg, ealg),
            ealg,
            spi_uc: 0,
            spi_us: 0,
            ck: None,
            ik: None,
            pcscf_port_c: 0,
            pcscf_port_s: 0,
            spi_pc: 0,
            spi_ps: 0,
            security_server: None,
            port_replacements: 0,
            ports_exhausted: false,
        }
    }

    /// The Security-Client offer for the current SPIs/ports — one mechanism per
    /// offered `(alg, ealg)` pair.
    pub fn offer(&self) -> UeSecurityOffer {
        UeSecurityOffer::new(
            self.offered.clone(),
            self.spi_uc,
            self.spi_us,
            self.ue_port_c,
            self.ue_port_s,
        )
    }

    /// Record the P-CSCF's Security-Server answer for the current handshake.
    ///
    /// Adopts the P-CSCF's chosen transform for the SA (it selects from the
    /// UE's offer; falls back to the offered algorithm if the token is
    /// unrecognised) and stashes the raw value for the Security-Verify echo.
    pub fn record_server_answer(&mut self, server: &SecurityClient, raw: &str) {
        self.pcscf_port_c = server.port_c;
        self.pcscf_port_s = server.port_s;
        self.spi_pc = server.spi_c;
        self.spi_ps = server.spi_s;
        if let Some(alg) = IntegrityAlgorithm::from_sec_agree_name(&server.algorithm) {
            self.aalg = alg;
        }
        if let Some(ealg_token) = server.ealg.as_deref() {
            if let Some(ealg) = EncryptionAlgorithm::from_sec_agree_name(ealg_token) {
                self.ealg = ealg;
            }
        }
        self.security_server = Some(raw.to_string());
    }

    /// Forget the current sec-agree handshake (SPIs, CK/IK, the P-CSCF's
    /// answer) and the SA sets, and go back to offering the preferred
    /// transform from the first client port, so the next REGISTER starts a
    /// fresh one. For an entry that moved to another address; the caller
    /// queues the SA sets for deletion first.
    pub fn reset_handshake(&mut self) {
        if let Some((aalg, ealg)) = self.offered.first().copied() {
            self.aalg = aalg;
            self.ealg = ealg;
        }
        self.ue_port_c = self.client_ports[0];
        self.sa_sets = UeSaSets::default();
        self.spi_uc = 0;
        self.spi_us = 0;
        self.ck = None;
        self.ik = None;
        self.pcscf_port_c = 0;
        self.pcscf_port_s = 0;
        self.spi_pc = 0;
        self.spi_ps = 0;
        self.security_server = None;
    }

    /// Construct the four-SA descriptor for `create_ue_sa_pair`, deriving the
    /// ESP keys from CK (encryption) and IK (integrity). Returns `None` until
    /// both an AKA challenge (CK/IK) and a Security-Server answer have landed.
    pub fn sa_pair(
        &self,
        ue_addr: IpAddr,
        pcscf_addr: IpAddr,
        hard_lifetime_secs: Option<u64>,
        protocol: SaProtocol,
    ) -> Option<SecurityAssociationPair> {
        let ck = self.ck?;
        let ik = self.ik?;
        self.security_server.as_ref()?;
        let integrity_key = IpsecManager::derive_integrity_key(self.aalg, &ik)?;
        let encryption_key = if self.ealg == EncryptionAlgorithm::Null {
            String::new()
        } else {
            crate::ipsec::bytes_to_hex(&ck)
        };
        Some(SecurityAssociationPair {
            ue_addr,
            pcscf_addr,
            ue_port_c: self.ue_port_c,
            ue_port_s: self.ue_port_s,
            pcscf_port_c: self.pcscf_port_c,
            pcscf_port_s: self.pcscf_port_s,
            spi_uc: self.spi_uc,
            spi_us: self.spi_us,
            spi_pc: self.spi_pc,
            spi_ps: self.spi_ps,
            ealg: self.ealg,
            aalg: self.aalg,
            encryption_key,
            integrity_key: crate::ipsec::bytes_to_hex(&integrity_key),
            hard_lifetime_secs,
            protocol,
            // Recomputed authoritatively inside create_ue_sa_pair (→ create_sa_pair).
            expires_at: Instant::now(),
            created_at: Instant::now(),
            role: SaRole::Ue,
            impi: None,
            security_server: None,
        })
    }
}

// ---------------------------------------------------------------------------
// Entry
// ---------------------------------------------------------------------------

/// The process's registrant manager, for callers with no `Arc` in scope.
///
/// The gateway's selection gate is the one that needs it: a destination linked
/// to a registration has to ask whether that registration is up, and the
/// dispatcher group it lives on knows nothing about the registrant.
static MANAGER: std::sync::OnceLock<Arc<RegistrantManager>> = std::sync::OnceLock::new();

/// Record the process's registrant manager. Called once, at start-up.
pub fn set_manager(manager: Arc<RegistrantManager>) {
    let _ = MANAGER.set(manager);
}

/// The process's registrant manager, if outbound registration is configured.
pub fn manager() -> Option<&'static Arc<RegistrantManager>> {
    MANAGER.get()
}

/// Whether `aor` is an outbound registration that is currently registered.
///
/// `false` when outbound registration is not configured at all, which is the
/// safe reading for a destination that asked to be gated on one: a link to a
/// registration that does not exist is a misconfiguration, and withholding the
/// destination makes it visible instead of silently dialling an unregistered
/// trunk.
pub fn registered(aor: &str) -> bool {
    MANAGER
        .get()
        .and_then(|manager| manager.state(aor))
        .is_some_and(|state| state == RegistrantState::Registered)
}

/// The credentials an outbound registration authenticates with.
///
/// Lets a gateway destination linked to a registration (`registers:`) inherit
/// its secret, so one trunk's credential is defined once rather than repeated
/// on both halves and left to drift.
pub fn credentials_for(aor: &str) -> Option<Arc<crate::auth::StoredCredentials>> {
    let manager = MANAGER.get()?;
    let entry = manager.entries.get(aor)?;
    Some(Arc::new(crate::auth::StoredCredentials {
        username: entry.credentials.username.clone(),
        secret: entry.credentials.secret.clone(),
    }))
}

/// Who created a [`RegistrantEntry`].
///
/// Reconciling a `registrant.backend` source against the live set is only safe
/// if the source owns a subset of it: a YAML entry and a script-added one are
/// not its to delete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryOrigin {
    /// The `registrant.entries` list in `siphon.yaml`.
    Yaml,
    /// `registration.add()` from a script.
    Script,
    /// A `registrant.backend: database` / `http` source.
    Source,
}

/// A single outbound registration binding.
#[derive(Debug)]
pub struct RegistrantEntry {
    /// Address-of-Record (e.g. `sip:alice@carrier.com`).
    pub aor: String,
    /// Registrar URI (e.g. `sip:registrar.carrier.com:5060`).
    pub registrar_uri: String,
    /// Resolved destination for sending REGISTER.
    pub destination: SocketAddr,
    /// Original hostname:port for DNS re-resolution on failure.
    pub address_str: Option<String>,
    /// Transport to use (default: UDP).
    pub transport: Transport,
    /// Authentication credentials.
    pub credentials: RegistrantCredentials,
    /// Desired registration interval (seconds).
    pub interval_secs: u32,
    /// Contact URI to bind (auto-generated if not specified).
    pub contact_uri: Option<String>,

    // --- Runtime state ---
    pub state: RegistrantState,
    /// When the current registration expires.
    pub expires_at: Option<Instant>,
    /// Until when the registrar may hold the binding it last granted. Set on
    /// each 2xx from the granted `Expires` and left alone by a failure, so a
    /// refresh that fails does not make a removal forget the earlier grant
    /// (`expires_at`, which status reports, is cleared by a failure).
    pub binding_until: Option<Instant>,
    /// A REGISTER of this entry ended without an answer (Timer F), or was in
    /// flight when a source update replaced the entry: the registrar may have
    /// accepted it all the same. Cleared by any answer.
    pub register_unanswered: bool,
    /// When to next attempt registration.
    pub next_attempt: Instant,
    /// Current backoff duration for retries after failure.
    pub backoff: Duration,
    pub sent_contact: Option<String>, // the Contact of the last REGISTER, for [`persist`]
    /// Per-entry CSeq counter.
    pub cseq: AtomicU32,
    /// Nonce counter for digest auth.
    pub nonce_counter: NonceCounter,
    /// Call-ID for this registration dialog (stable across refreshes).
    pub call_id: String,
    /// Number of consecutive failures.
    pub failure_count: u32,
    /// The status of the last failed attempt, cleared by a success.
    pub last_failure_status: Option<u16>,
    /// The Via branch of the REGISTER in flight, set when one with
    /// `Expires > 0` is built. Its client transaction's Timer F names it when
    /// the REGISTER goes unanswered ([`RegistrantManager::transaction_timed_out`]).
    pub in_flight_branch: Option<String>,
    /// Where this entry is in the shutdown de-registration (see [`lifecycle`]).
    pub deregistration: Deregistration,
    /// Consecutive invalid AKA challenges answered (TS 24.229 5.1.1.5.12).
    pub invalid_challenges: u32,
    /// Who created this entry.
    ///
    /// A source reconcile only ever adds, updates or removes entries it created
    /// itself. Without that, its first pass would delete every YAML entry and
    /// every one a script added with `registration.add` — including the IMS
    /// soft-UE, which no database knows about.
    pub origin: EntryOrigin,
    /// Fingerprint of the source row this was built from, for
    /// [`source::reconcile`]. `None` for anything not created by a source.
    pub source_fingerprint: Option<u64>,
    /// The row's `hold_secs` (see [`hold`]). `None` for anything not created by
    /// a source, and for a row that serves none.
    pub hold_secs: Option<u32>,
    /// When a refresh past the hold began waiting for a source read ([`hold`]).
    pub(crate) awaiting_source_read: Option<tokio::time::Instant>,

    // --- IMS AKA (Phase 1) ---
    /// Authentication mode. `Digest` (default) keeps the carrier-trunk path
    /// unchanged; `Aka` routes the 401 through Milenage (see [`aka`]).
    pub auth_mode: AuthMode,
    /// IMS AKA credentials (K/OPc/AMF). `Some` only when `auth_mode == Aka`.
    pub aka: Option<aka::AkaCredentials>,
    /// UE's stored sequence number `SQN_MS`. Advances on each accepted
    /// challenge; a challenge whose SQN is not strictly greater triggers an
    /// AUTS re-synchronisation (3GPP TS 33.102 §6.3.3).
    pub sqn_ms: [u8; 6],

    // --- Captured from the 200 OK (IMS) ---
    /// Service-Route set (RFC 3608) — the path to the S-CSCF for originating
    /// requests. Consumed by the B2BUA when routing MO calls (Phase 3).
    pub service_route: Vec<String>,
    /// P-Associated-URI list (the implicit registration set).
    pub associated_uris: Vec<String>,
    /// Path header set (RFC 3327) returned by the registrar.
    pub path: Vec<String>,

    /// UE IPsec sec-agree parameters (3GPP TS 33.203). `Some` when this AKA
    /// registration must establish IPsec SAs with the P-CSCF; the initial
    /// REGISTER then carries Security-Client and the protected re-REGISTER
    /// carries Security-Verify. `None` = AKA without IPsec (test cores).
    pub ue_ipsec: Option<UeIpsec>,

    /// IMS Contact feature tags (instance ID + MMTel/video/SMS). `Some` →
    /// appended to the Contact so the S-CSCF registers the implied services.
    pub ims_contact: Option<ImsContactParams>,

    /// Headers and a body for every registering REGISTER of this entry
    /// ([`register_extras`]).
    pub register_extras: Option<register_extras::RegisterExtras>,

    // --- Per-entry address (see `address`) ---
    /// The address this entry registers from: its Via/Contact host, the UDP
    /// source of every REGISTER, and with IPsec the UE side of its SAs.
    /// `None` = the process's own address, as every entry used before.
    pub local_addr: Option<IpAddr>,
    /// Register only from an address of its own: with `local_addr` unset the
    /// entry waits in [`RegistrantState::AwaitingAddress`] instead of falling
    /// back to the process's address, which would register this UE from
    /// somewhere it is not.
    pub require_local_addr: bool,
    /// This entry's refresh window; `None` takes the manager's.
    pub refresh_window: Option<RefreshWindow>,

    /// The outbound proxy every request of this entry is sent to, with the
    /// registrar left as the Request-URI. When set, `destination`,
    /// `address_str` and `transport` already describe the proxy; this keeps
    /// what they cannot, namely the name a TLS connection to it presents.
    pub outbound_proxy: Option<crate::config::OutboundProxy>,
    /// User part of the generated Contact in place of the auth username (a
    /// trunk whose provider routes inbound calls by the Contact user). Ignored
    /// when `contact_uri` is set; validated by `contact::parse_contact_user`.
    pub contact_user: Option<String>,
    /// Every address the registrar (or outbound proxy) name resolved to when it
    /// was last looked up: the peers a call on this registration may come from
    /// ([`credentials_for_inbound`]). The destination alone when it is a
    /// literal.
    pub peer_addresses: Vec<std::net::IpAddr>,
}

impl RegistrantEntry {
    pub fn new(
        aor: String,
        registrar_uri: String,
        destination: SocketAddr,
        transport: Transport,
        credentials: RegistrantCredentials,
        interval_secs: u32,
        contact_uri: Option<String>,
    ) -> Self {
        Self {
            aor,
            registrar_uri,
            destination,
            address_str: None,
            transport,
            credentials,
            interval_secs,
            contact_uri,
            state: RegistrantState::Unregistered,
            expires_at: None,
            binding_until: None,
            register_unanswered: false,
            next_attempt: Instant::now(),
            backoff: Duration::from_secs(5),
            sent_contact: None,
            cseq: AtomicU32::new(1),
            nonce_counter: NonceCounter::new(),
            call_id: format!("reg-{}", uuid::Uuid::new_v4()),
            failure_count: 0,
            last_failure_status: None,
            in_flight_branch: None,
            deregistration: Deregistration::NotStarted,
            invalid_challenges: 0,
            origin: EntryOrigin::Script,
            source_fingerprint: None,
            hold_secs: None,
            awaiting_source_read: None,
            auth_mode: AuthMode::Digest,
            aka: None,
            sqn_ms: [0u8; 6],
            service_route: Vec::new(),
            associated_uris: Vec::new(),
            path: Vec::new(),
            ue_ipsec: None,
            ims_contact: None,
            register_extras: None,
            local_addr: None,
            require_local_addr: false,
            refresh_window: None,
            outbound_proxy: None,
            contact_user: None,
            peer_addresses: vec![destination.ip()],
        }
    }

    /// The user part of the Contact siphon generates for this entry: its
    /// `contact_user`, else the auth username.
    pub(crate) fn generated_contact_user(&self) -> &str {
        self.contact_user
            .as_deref()
            .unwrap_or(&self.credentials.username)
    }

    /// Send this entry's requests to `proxy` ([`destination::RegistrarDestination`]
    /// has already put the proxy's address and transport on the entry). Over
    /// TLS the proxy's host, not the registrar's, is the name the connection
    /// presents and verifies.
    pub fn with_outbound_proxy(mut self, proxy: Option<crate::config::OutboundProxy>) -> Self {
        self.outbound_proxy = proxy;
        self
    }

    /// The name a TLS REGISTER of this entry presents, when it is not the
    /// Request-URI's host: the proxy's.
    pub fn tls_server_name(&self) -> Option<String> {
        self.outbound_proxy
            .as_ref()
            .and_then(crate::config::OutboundProxy::tls_server_name)
    }

    /// Register from `local_addr` rather than the process's address (see
    /// [`RegistrantManager::set_local_addr`]). Setting one also makes it
    /// required: an entry given an address of its own never falls back to the
    /// process's.
    pub fn with_local_addr(mut self, local_addr: IpAddr) -> Self {
        self.local_addr = Some(local_addr);
        self.require_local_addr = true;
        self
    }

    /// Wait for an address of its own instead of registering from the
    /// process's while it has none.
    pub fn requiring_local_addr(mut self) -> Self {
        self.require_local_addr = true;
        self
    }

    /// Refresh inside `window` instead of the manager's.
    pub fn with_refresh_window(mut self, window: RefreshWindow) -> Self {
        self.refresh_window = Some(window);
        self
    }

    /// Record that this entry came from `siphon.yaml`.
    pub fn from_yaml(mut self) -> Self {
        self.origin = EntryOrigin::Yaml;
        self
    }

    /// Record that this entry came from a `registrant.backend` source, and the
    /// fingerprint of the row it was built from.
    pub fn from_source(mut self, fingerprint: u64) -> Self {
        self.origin = EntryOrigin::Source;
        self.source_fingerprint = Some(fingerprint);
        self
    }

    /// Switch this entry to IMS AKAv1-MD5 authentication (3GPP TS 33.203).
    ///
    /// `initial_sqn` seeds `SQN_MS`; pass all-zeros for a fresh soft-UE (the
    /// first in-range challenge then sets the real baseline). The digest
    /// `username` carried in `RegistrantCredentials` should be the IMPI.
    pub fn with_aka(mut self, credentials: aka::AkaCredentials, initial_sqn: [u8; 6]) -> Self {
        self.auth_mode = AuthMode::Aka;
        self.aka = Some(credentials);
        self.sqn_ms = initial_sqn;
        self
    }

    /// Enable IPsec sec-agree for this (AKA) registration (3GPP TS 33.203).
    /// Only meaningful together with [`with_aka`](Self::with_aka).
    pub fn with_ipsec(mut self, ipsec: UeIpsec) -> Self {
        self.ue_ipsec = Some(ipsec);
        self
    }

    /// Attach IMS Contact feature tags (instance ID + MMTel/video/SMS) so the
    /// S-CSCF registers the implied services (TS 24.229 / GSMA IR.92).
    pub fn with_ims_contact(mut self, ims: ImsContactParams) -> Self {
        self.ims_contact = Some(ims);
        self
    }

    /// Add `extras` to every registering REGISTER of this entry.
    pub fn with_register_extras(mut self, extras: register_extras::RegisterExtras) -> Self {
        self.register_extras = Some(extras);
        self
    }

    /// Returns seconds until expiry, or 0 if expired/not registered.
    pub fn expires_in(&self) -> u64 {
        self.expires_at
            .map(|at| {
                at.checked_duration_since(Instant::now())
                    .map(|duration| duration.as_secs())
                    .unwrap_or(0)
            })
            .unwrap_or(0)
    }

    /// Next CSeq value.
    pub fn next_cseq(&self) -> u32 {
        self.cseq.fetch_add(1, Ordering::Relaxed)
    }
}

// ---------------------------------------------------------------------------
// Manager
// ---------------------------------------------------------------------------

/// Manages all outbound registrations.
pub struct RegistrantManager {
    entries: DashMap<String, RegistrantEntry>,
    /// Default interval when not specified per-entry.
    pub default_interval: u32,
    /// Base retry interval on failure.
    pub retry_interval: Duration,
    /// Maximum retry interval (backoff cap).
    pub max_retry_interval: Duration,
    /// The live `User-Agent` for outbound REGISTERs (`server.user_agent_header`).
    identity: crate::config::SharedIdentityHeaders,
    /// Broadcast channel for registrant state change events.
    event_sender: broadcast::Sender<RegistrantEvent>,
    /// Monotonic counter for UE-side IPsec SPIs (sec-agree). Each initial
    /// REGISTER that offers IPsec consumes a pair. Seeded high so it never
    /// overlaps a co-resident P-CSCF's SPI range.
    ue_spi_counter: AtomicU32,
    /// Where outbound REGISTERs egress from, installed by [`registration_loop`]
    /// when it starts.
    ///
    /// The manager itself has no transport, so without this it cannot build a
    /// message at all — and a de-registration has to be built at the moment the
    /// entry is removed, while its Call-ID and CSeq are still there.
    egress: std::sync::OnceLock<RegistrantEgress>,
    /// What an immediate stream reconcile needs, installed by
    /// [`registration_loop`] (see [`Self::reconcile_streams_now`]).
    stream_reconcile: std::sync::OnceLock<refresh::StreamReconcile>,
    /// De-registrations built by [`Self::remove`], waiting for the loop to send
    /// them. Holds finished messages rather than live entries, so a removed
    /// trunk is gone from `entries` immediately.
    pending_deregistrations: std::sync::Mutex<Vec<BuiltRegister>>,
    /// The de-REGISTERs of removed entries in flight, by Call-ID, kept to
    /// answer a challenge (see [`removed`]).
    draining_deregistrations: DashMap<String, removed::DrainingDeregistration>,
    /// Call-IDs a stand-down retired and until when (see [`hold`]): a REGISTER
    /// on one is refused, wherever it is asked.
    stood_down_call_ids: DashMap<String, Instant>,
    /// How many live entries have a `hold_secs`: while none does (and no drain
    /// of one is tracked) no sweep has anything to do.
    held_entries: std::sync::atomic::AtomicUsize,
    /// A tracked de-registration carries a hold (see [`hold`]); cleared by the
    /// loop's sweep once none does.
    held_drains: std::sync::atomic::AtomicBool,
    /// Some stood-down Call-ID is remembered; cleared by the sweep once none is.
    tombstones_live: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    expiry_scans: std::sync::atomic::AtomicUsize,
    /// UE SA pairs to tear down: an entry moved off an address (see
    /// [`address`]), a superseded or abandoned SA set (see [`protected`]), a
    /// removed entry's sets. The manager has no kernel access; the loop and the
    /// dispatcher drain this into the IPsec manager.
    pending_sa_deletions: std::sync::Mutex<Vec<SaDeletion>>,
    /// The SA sets of removed entries, deleted once their protected
    /// de-REGISTER is answered or times out (see [`protected`]).
    teardowns: std::sync::Mutex<Vec<protected::Teardown>>,
    /// The kernel the UE SAs live in, installed by [`registration_loop`]: lets
    /// a REGISTER check that the SA set it would ride is still there.
    ipsec: std::sync::OnceLock<Arc<IpsecManager>>,
    /// SA deletion tasks still running, which shutdown waits for.
    sa_deletions_in_flight: Arc<std::sync::atomic::AtomicUsize>,
    /// SPIs of the kernel's states when the loop started: never offered.
    kernel_spis_at_start: std::sync::OnceLock<HashSet<u32>>,
    /// Serialises the address-uniqueness check with the write it guards, so
    /// two concurrent adds cannot both claim one address.
    address_lock: std::sync::Mutex<()>,
    /// Default refresh window (`registrant.refresh_window`).
    refresh_window: RefreshWindow,
    /// `registrant.max_registers_per_sec`: cap on new REGISTERs the loop
    /// starts per second. `None` = no cap and the five-second tick.
    max_registers_per_sec: Option<u32>,
    /// Set once shutdown begins (see [`lifecycle`]): no REGISTER with
    /// `Expires > 0` is started from then on.
    shutting_down: std::sync::atomic::AtomicBool,
    /// When shutdown stops waiting for the answers to its de-REGISTERs (and the
    /// fetches before them), set by [`deregister_all`] as the signal arrives.
    shutdown_answer_by: std::sync::OnceLock<tokio::time::Instant>,
    /// The client transaction layer every REGISTER is sent under, attached by
    /// the dispatcher (see [`lifecycle`]).
    transactions: std::sync::OnceLock<Arc<dyn RegisterTransactions>>,
    /// `server.instance_id`: what the Contact token (see [`contact`]) is made of.
    instance_id: Option<String>,
    restart: startup::RestartState, // clearing a killed process's bindings (see [`startup`])
    source_read: hold::SourceRead,  // when the source was last read (see [`hold`])
}

/// Everything [`registration_loop`] needs to put a REGISTER on the wire.
///
/// Held on the manager so a de-registration can be built and sent from outside
/// the loop — when an entry is removed, and at shutdown.
struct RegistrantEgress {
    local_addr: SocketAddr,
    listen_addrs: HashMap<Transport, SocketAddr>,
    advertised_addrs: HashMap<Transport, String>,
    advertised_address: Option<String>,
    hep_sender: Option<Arc<HepSender>>,
}

impl RegistrantEgress {
    /// The process-wide addressing an entry without a `local_addr` uses.
    fn defaults(&self) -> EgressDefaults<'_> {
        EgressDefaults::new(self.local_addr, &self.listen_addrs)
            .with_advertised(&self.advertised_addrs, self.advertised_address.as_deref())
    }
}

impl RegistrantManager {
    pub fn new(
        default_interval: u32,
        retry_interval: Duration,
        max_retry_interval: Duration,
        identity: crate::config::SharedIdentityHeaders,
    ) -> Self {
        let (event_sender, _) = broadcast::channel(Self::MIN_EVENT_CAPACITY);
        Self {
            entries: DashMap::new(),
            default_interval,
            retry_interval,
            max_retry_interval,
            identity,
            event_sender,
            ue_spi_counter: AtomicU32::new(Self::UE_SPI_BASE),
            egress: std::sync::OnceLock::new(),
            stream_reconcile: std::sync::OnceLock::new(),
            pending_deregistrations: std::sync::Mutex::new(Vec::new()),
            draining_deregistrations: DashMap::new(),
            stood_down_call_ids: DashMap::new(),
            held_entries: std::sync::atomic::AtomicUsize::new(0),
            held_drains: std::sync::atomic::AtomicBool::new(false),
            tombstones_live: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            expiry_scans: std::sync::atomic::AtomicUsize::new(0),
            pending_sa_deletions: std::sync::Mutex::new(Vec::new()),
            teardowns: std::sync::Mutex::new(Vec::new()),
            ipsec: std::sync::OnceLock::new(),
            sa_deletions_in_flight: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            kernel_spis_at_start: std::sync::OnceLock::new(),
            address_lock: std::sync::Mutex::new(()),
            refresh_window: RefreshWindow::HALF,
            max_registers_per_sec: None,
            shutting_down: std::sync::atomic::AtomicBool::new(false),
            shutdown_answer_by: std::sync::OnceLock::new(),
            transactions: std::sync::OnceLock::new(),
            instance_id: None,
            restart: startup::RestartState::default(),
            source_read: hold::SourceRead::default(),
        }
    }

    /// The smallest state-change channel: what every manager had before the
    /// capacity could be set.
    pub const MIN_EVENT_CAPACITY: usize = 64;

    /// Hold up to `capacity` undelivered state-change events (at least
    /// [`MIN_EVENT_CAPACITY`](Self::MIN_EVENT_CAPACITY)) before a slow consumer
    /// lags. A fleet of entries changing state together (a restart, an address
    /// pool moving) emits one event each, and a lag costs a full snapshot.
    /// Call before anything subscribes.
    pub fn with_event_capacity(mut self, capacity: usize) -> Self {
        let (event_sender, _) = broadcast::channel(capacity.max(Self::MIN_EVENT_CAPACITY));
        self.event_sender = event_sender;
        self
    }

    /// Refresh every entry without a window of its own inside `window`.
    pub fn with_refresh_window(mut self, window: RefreshWindow) -> Self {
        self.refresh_window = window;
        self
    }

    /// Start at most `per_second` new REGISTERs per second.
    pub fn with_max_registers_per_sec(mut self, per_second: Option<u32>) -> Self {
        self.max_registers_per_sec = per_second;
        self
    }

    /// The configured start-rate cap.
    pub fn max_registers_per_sec(&self) -> Option<u32> {
        self.max_registers_per_sec
    }

    /// The addressing REGISTERs egress with: what the loop recorded, the same
    /// for every request of every entry. `None` until the loop has started.
    ///
    /// A challenged REGISTER, a refresh and a de-REGISTER must carry the
    /// Contact the first one did, so whoever builds one asks here rather than
    /// rebuilding the addressing from its own, differently resolved, view.
    pub fn egress_defaults(&self) -> Option<EgressDefaults<'_>> {
        self.egress.get().map(RegistrantEgress::defaults)
    }

    /// Record how REGISTERs egress. Called once by [`registration_loop`].
    fn set_egress(&self, egress: RegistrantEgress) {
        let _ = self.egress.set(egress);
    }

    /// Base for UE IPsec SPI allocation, well clear of the RFC 4303 §2.1
    /// reserved 0..255 range and kept in a normal, handset-like magnitude (not
    /// 0x20000000): the value advertised in Security-Client IS the value
    /// installed in the kernel inbound SA.
    ///
    /// It lies *inside* the default P-CSCF SPI partition (`ipsec.spi_range_start`
    /// 10000, two-million-plus SPIs wide), so a host running a P-CSCF and a
    /// UE registrant against one kernel must move the P-CSCF partition with
    /// `ipsec.spi_range_start` to keep the two apart.
    const UE_SPI_BASE: u32 = 50_000;

    /// Allocate a fresh `(spi_uc, spi_us)` pair for a UE sec-agree offer.
    ///
    /// Monotonic from [`UE_SPI_BASE`](Self::UE_SPI_BASE); when the pair would
    /// run past `u32::MAX` it starts again at the base, never at 0, so no
    /// reserved SPI is ever offered.
    pub fn allocate_ue_spi_pair(&self) -> (u32, u32) {
        // `fetch_update` is deprecated from Rust 1.99 for `try_update`, which
        // the MSRV does not have. Same operation under either name.
        #[allow(deprecated)]
        let previous = self
            .ue_spi_counter
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                Some(Self::next_spi_slot(current))
            })
            .unwrap_or(Self::UE_SPI_BASE);
        let first = Self::spi_slot(previous);
        (first, first + 1)
    }

    /// The pair a counter value hands out: the value itself while it and its
    /// successor are valid SPIs, else the base.
    fn spi_slot(counter: u32) -> u32 {
        if counter < Self::UE_SPI_BASE || counter == u32::MAX {
            Self::UE_SPI_BASE
        } else {
            counter
        }
    }

    /// The counter value after handing out [`spi_slot`](Self::spi_slot)'s pair.
    fn next_spi_slot(counter: u32) -> u32 {
        Self::spi_slot(counter)
            .checked_add(2)
            .unwrap_or(Self::UE_SPI_BASE)
    }

    /// Subscribe to registrant state change events.
    pub fn subscribe_events(&self) -> broadcast::Receiver<RegistrantEvent> {
        self.event_sender.subscribe()
    }

    /// Emit a registrant event (best-effort, ignores if no receivers).
    fn emit_event(&self, event: RegistrantEvent) {
        let _ = self.event_sender.send(event);
    }

    /// Add a new registration entry.
    ///
    /// An entry whose `local_addr` cannot be used (another entry holds it, or
    /// it is not UDP) is refused and logged; [`try_add`](Self::try_add) returns
    /// the reason instead.
    pub fn add(&self, entry: RegistrantEntry) {
        let aor = entry.aor.clone();
        if let Err(reason) = self.try_add(entry) {
            if self.is_shutting_down() {
                debug!(aor = %aor, "registrant refused: {reason}");
            } else {
                error!(aor = %aor, "registrant refused: {reason}");
            }
        }
    }

    /// Remove a registration entry by AoR, clearing its binding upstream.
    ///
    /// The binding lives on the registrar, not here, so dropping local state on
    /// its own leaves the trunk registered until its `Expires` runs out — long
    /// enough for a carrier to keep offering calls to a trunk that was deleted.
    /// A `Registered` entry therefore gets an `Expires: 0` REGISTER queued for
    /// [`registration_loop`] to send (RFC 3261 §10.2.2), after a fetch of the
    /// AoR's bindings (§10.2.3) for a digest entry: the `Expires: 0` follows only
    /// when the registrar still lists this node's Contact, so a registrar that
    /// keeps one binding per AoR and has already bound another node is left
    /// alone (see [`removed`]).
    ///
    /// The message is built here rather than by the loop because it needs the
    /// entry's Call-ID and next CSeq, which go away with the entry. It is
    /// fire-and-forget: the entry is gone either way, and a lost de-REGISTER
    /// leaves exactly the expiry-based cleanup that was the only behaviour
    /// before.
    pub fn remove(&self, aor: &str) -> Option<RegistrantEntry> {
        // Past its hold nothing is sent for it, not even this (see [`hold`]).
        if let Some(stood_down) = self.stand_down_entry(aor) {
            return Some(stood_down);
        }
        let deregistration = self.build_deregistration(aor);
        let removed = self.entries.remove(aor).map(|(_, entry)| entry);
        if let Some(entry) = removed.as_ref() {
            self.hold_removed(entry.hold_secs);
            self.retire_sa_sets(entry, deregistration.as_ref());
            if let Some(message) = deregistration {
                self.queue_removed_deregistration(entry, message);
            }
            self.forget_untracked_binding_record(entry);
            self.emit_event(RegistrantEvent::Deregistered {
                aor: aor.to_string(),
            });
        }
        removed
    }

    /// Get number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Check if empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Get the state of an entry.
    pub fn state(&self, aor: &str) -> Option<RegistrantState> {
        self.entries.get(aor).map(|entry| entry.state)
    }

    /// List all AoRs and their states.
    pub fn list(&self) -> Vec<(String, RegistrantState, u64)> {
        self.entries
            .iter()
            .map(|entry| (entry.aor.clone(), entry.state, entry.expires_in()))
            .collect()
    }

    /// Force an immediate refresh for a specific AoR. `false` for an unknown
    /// AoR, and for every AoR once shutdown has begun.
    pub fn refresh(&self, aor: &str) -> bool {
        if self.is_shutting_down() {
            return false;
        }
        if let Some(mut entry) = self.entries.get_mut(aor) {
            entry.next_attempt = Instant::now();
            entry.state = RegistrantState::Unregistered;
            true
        } else {
            false
        }
    }

    /// The authentication mode of an entry (used by the dispatcher to pick the
    /// digest vs. AKA challenge path).
    pub fn auth_mode(&self, aor: &str) -> Option<AuthMode> {
        self.entries.get(aor).map(|entry| entry.auth_mode)
    }

    /// Store the routing headers captured from a 200 OK (IMS). Replaces any
    /// previously captured set. Called from the dispatcher's 200 handler.
    pub fn store_registration_routes(
        &self,
        aor: &str,
        service_route: Vec<String>,
        associated_uris: Vec<String>,
        path: Vec<String>,
    ) {
        if let Some(mut entry) = self.entries.get_mut(aor) {
            entry.service_route = service_route;
            entry.associated_uris = associated_uris;
            entry.path = path;
        }
    }

    /// Captured Service-Route set for an AoR (RFC 3608) — empty if none.
    pub fn service_route(&self, aor: &str) -> Vec<String> {
        self.entries
            .get(aor)
            .map(|entry| entry.service_route.clone())
            .unwrap_or_default()
    }

    /// Captured P-Associated-URI list for an AoR — empty if none.
    pub fn associated_uris(&self, aor: &str) -> Vec<String> {
        self.entries
            .get(aor)
            .map(|entry| entry.associated_uris.clone())
            .unwrap_or_default()
    }

    /// Whether this entry negotiates IPsec sec-agree (UE side).
    pub fn is_ipsec_entry(&self, aor: &str) -> bool {
        self.entries
            .get(aor)
            .map(|entry| entry.ue_ipsec.is_some())
            .unwrap_or(false)
    }

    /// The UE's protected client port — the source the protected REGISTER and
    /// subsequent protected traffic egress from. `None` for non-IPsec entries.
    pub fn ue_protected_client_port(&self, aor: &str) -> Option<u16> {
        self.entries
            .get(aor)
            .and_then(|entry| entry.ue_ipsec.as_ref().map(|ipsec| ipsec.ue_port_c))
    }

    /// Record the P-CSCF's Security-Server answer (from the 401) on the entry,
    /// so the protected REGISTER can echo it and the SA keys can be derived.
    pub fn store_security_server(&self, aor: &str, server: &SecurityClient, raw: &str) {
        if let Some(mut entry) = self.entries.get_mut(aor) {
            if let Some(ipsec) = entry.ue_ipsec.as_mut() {
                ipsec.record_server_answer(server, raw);
            }
        }
    }

    /// The raw Security-Server value to echo in Security-Verify, if recorded.
    pub fn security_server_value(&self, aor: &str) -> Option<String> {
        self.entries.get(aor).and_then(|entry| {
            entry
                .ue_ipsec
                .as_ref()
                .and_then(|i| i.security_server.clone())
        })
    }

    /// Components for the UE→P-CSCF SA flow, used to build a `Flow` the B2BUA
    /// can dial over for MO calls: `(pcscf_addr, pcscf_port_s, ue_port_c)`.
    /// Returns `None` until an SA set is established. The MO B-leg sends to
    /// `pcscf_addr:pcscf_port_s` sourced from the established set's client
    /// port, so it rides that set.
    pub fn ue_flow_components(&self, aor: &str) -> Option<(IpAddr, u16, u16)> {
        self.entries.get(aor).and_then(|entry| {
            Self::established_ports(&entry)
                .map(|(ue_port_c, pcscf_port_s)| (entry.destination.ip(), pcscf_port_s, ue_port_c))
        })
    }

    /// Build the four-SA descriptor to install for this entry's UE side.
    /// Returns `None` until both an AKA challenge (CK/IK) and a Security-Server
    /// answer have been recorded.
    pub fn ue_sa_pair(
        &self,
        aor: &str,
        ue_addr: IpAddr,
        pcscf_addr: IpAddr,
        hard_lifetime_secs: Option<u64>,
        protocol: SaProtocol,
    ) -> Option<SecurityAssociationPair> {
        self.entries.get(aor).and_then(|entry| {
            entry
                .ue_ipsec
                .as_ref()
                .and_then(|ipsec| ipsec.sa_pair(ue_addr, pcscf_addr, hard_lifetime_secs, protocol))
        })
    }

    /// Handle a successful 200 OK response.
    pub fn handle_success(&self, aor: &str, granted_expires: u32) {
        self.handle_success_with_draw(aor, granted_expires, pacing::unit_draw());
    }

    /// [`handle_success`](Self::handle_success) with the point inside the
    /// refresh window chosen by `unit` (`[0, 1)`) rather than at random, so a
    /// test can pin it.
    pub fn handle_success_with_draw(&self, aor: &str, granted_expires: u32, unit: f64) {
        self.apply_success(aor, None, granted_expires, unit);
    }

    /// [`handle_success`](Self::handle_success) for the answer to the REGISTER
    /// on `call_id`: applied only if the entry still holds that Call-ID, so an
    /// answer that raced a stand-down and the entry's return is not credited to
    /// the new registration.
    pub fn handle_success_for(&self, aor: &str, call_id: &str, granted_expires: u32) {
        self.apply_success(aor, Some(call_id), granted_expires, pacing::unit_draw());
    }

    fn apply_success(&self, aor: &str, call_id: Option<&str>, granted_expires: u32, unit: f64) {
        if let Some(mut entry) = self
            .entries
            .get_mut(aor)
            .filter(|entry| call_id.is_none_or(|call_id| entry.call_id == call_id))
        {
            // A refresh, not a new registration, when the registrar still held
            // a binding granted to this entry. Not read from the state: sending
            // the refresh moved it to Registering (or Challenging on a 401),
            // which is how the loop knows a REGISTER is in flight, so a state
            // check reported every refresh as a fresh `registered`.
            let was_registered = entry.expires_at.is_some_and(|at| at > Instant::now());
            let window = entry.refresh_window.unwrap_or(self.refresh_window);
            let refresh_at = window.delay(granted_expires, unit);
            entry.state = RegistrantState::Registered;
            entry.expires_at = Some(Instant::now() + Duration::from_secs(granted_expires as u64));
            entry.binding_until = entry.expires_at;
            entry.register_unanswered = false;
            entry.next_attempt = Instant::now() + refresh_at;
            entry.failure_count = 0;
            entry.last_failure_status = None;
            entry.backoff = Duration::from_secs(5);
            entry.in_flight_branch = None;
            entry.invalid_challenges = 0;
            info!(
                aor = %entry.aor,
                expires = granted_expires,
                refresh_in = ?refresh_at,
                "registered successfully"
            );
            let aor_owned = entry.aor.clone();
            // During shutdown a binding the registrar just granted is cleared
            // straight away (see `lifecycle`); nothing acts on it meanwhile.
            let shutting_down = entry.deregistration != Deregistration::NotStarted;
            self.persist_granted(&entry, u64::from(granted_expires));
            drop(entry);
            if shutting_down {
                return;
            }
            if was_registered {
                self.emit_event(RegistrantEvent::Refreshed { aor: aor_owned });
            } else {
                self.emit_event(RegistrantEvent::Registered { aor: aor_owned });
            }
        }
    }

    /// Handle a failure response (non-401/407, or auth failed twice).
    ///
    /// `retry_after` carries the response's `Retry-After` header (RFC 3261
    /// §20.33) when present: a registrar that
    /// answers `503` with `Retry-After` is telling us exactly when to come back,
    /// so we schedule the next attempt at that cooldown instead of the local
    /// exponential backoff. The backoff state is still advanced so that if the
    /// registrar stops sending `Retry-After` we resume climbing from where we
    /// were rather than resetting.
    pub fn handle_failure(&self, aor: &str, status_code: u16, retry_after: Option<Duration>) {
        self.apply_failure(aor, None, status_code, retry_after);
    }

    /// [`handle_failure`](Self::handle_failure) for the answer to the REGISTER
    /// on `call_id`: applied only if the entry still holds that Call-ID.
    pub fn handle_failure_for(
        &self,
        aor: &str,
        call_id: &str,
        status_code: u16,
        retry_after: Option<Duration>,
    ) {
        self.apply_failure(aor, Some(call_id), status_code, retry_after);
    }

    fn apply_failure(
        &self,
        aor: &str,
        call_id: Option<&str>,
        status_code: u16,
        retry_after: Option<Duration>,
    ) {
        if call_id.is_some_and(|call_id| !self.holds_call_id(aor, call_id)) {
            return;
        }
        if self.deregistration_owed_or_in_flight(aor) {
            // Shutting down: nothing is retried, the de-registration is over.
            self.finish_deregistration(aor, status_code);
            return;
        }
        if let Some(mut entry) = self
            .entries
            .get_mut(aor)
            .filter(|entry| call_id.is_none_or(|call_id| entry.call_id == call_id))
        {
            self.abandon_ipsec_exchange(&mut entry);
            entry.state = RegistrantState::Failed;
            entry.failure_count += 1;
            entry.last_failure_status = Some(status_code);
            entry.register_unanswered = status_code == 0;
            entry.expires_at = None;

            // Exponential backoff capped at max_retry_interval.
            let backoff = std::cmp::min(entry.backoff * 2, self.max_retry_interval);
            entry.backoff = backoff;

            // A server-supplied Retry-After wins over local backoff — honor the
            // registrar's explicit cooldown directive.
            let retry_in = retry_after.unwrap_or(backoff);
            entry.next_attempt = Instant::now() + retry_in;

            warn!(
                aor = %entry.aor,
                status_code,
                failures = entry.failure_count,
                retry_in = ?retry_in,
                retry_after = ?retry_after,
                "registration failed"
            );

            let re_resolve = entry
                .address_str
                .clone()
                .map(|address_str| (address_str, entry.destination));
            let aor_owned = entry.aor.clone();
            drop(entry);

            // Re-resolve DNS to try a different IP on next attempt. With the
            // entry let go: getaddrinfo can take seconds, and the script API
            // (`registration.status`, `list`, `add`) reads these entries from
            // attached threads, which must not wait on a lookup.
            if let Some((address_str, old)) = re_resolve {
                if let Ok(addrs) = crate::script::waits::resolve_socket_addrs(&address_str) {
                    self.refresh_peer_addresses(aor, &address_str, &addrs);
                    let new_addr = addrs
                        .iter()
                        .copied()
                        .find(|a| *a != old)
                        .or_else(|| addrs.first().copied());
                    if let Some(new_addr) = new_addr.filter(|new_addr| *new_addr != old) {
                        if let Some(mut entry) = self.entries.get_mut(aor) {
                            // Only if nothing re-pointed it meanwhile.
                            if entry.destination == old
                                && entry.address_str.as_deref() == Some(address_str.as_str())
                            {
                                info!(
                                    aor = %entry.aor,
                                    old = %old,
                                    new = %new_addr,
                                    "re-resolved registrar to different IP"
                                );
                                entry.destination = new_addr;
                            }
                        }
                    }
                }
            }

            self.emit_event(RegistrantEvent::Failed {
                aor: aor_owned,
                status_code,
            });
        }
    }

    /// Get entries that are due for registration attempt.
    pub fn entries_due(&self) -> Vec<String> {
        self.entries_due_at(Instant::now())
    }

    /// [`entries_due`](Self::entries_due) as of `now` — the schedule taken as a
    /// parameter, so a test can assert what a trunk owes hours from now without
    /// sleeping through it.
    ///
    /// Longest-overdue first, so a loop that may only start some of them per
    /// tick (`max_registers_per_sec`) never starves the same few.
    pub fn entries_due_at(&self, now: Instant) -> Vec<String> {
        if self.is_shutting_down() {
            return Vec::new();
        }
        // Past its hold with the source down, an entry is gone before it can be
        // picked (see [`hold`]).
        self.stand_down_expired();
        let mut due: Vec<(Instant, String)> = self
            .entries
            .iter()
            .filter(|entry| entry.next_attempt <= now)
            .filter(|entry| {
                matches!(
                    entry.state,
                    RegistrantState::Unregistered
                        | RegistrantState::Registered
                        | RegistrantState::Failed
                )
            })
            .map(|entry| (entry.next_attempt, entry.aor.clone()))
            .collect();
        self.hold_back_for_source_read(&mut due);
        due.sort();
        due.into_iter().map(|(_, aor)| aor).collect()
    }

    /// Build a bare de-registration (`Expires: 0`, no fetch) for all registered
    /// entries. Not what shutdown or a removal sends: those fetch first (see
    /// [`removed`]).
    pub fn build_deregistrations(&self, defaults: EgressDefaults<'_>) -> Vec<BuiltRegister> {
        // Collect AoRs first to avoid deadlock: iter() holds a read lock on
        // each DashMap shard, and build_register() needs a write lock (get_mut).
        let registered_aors: Vec<String> = self
            .entries
            .iter()
            .filter(|entry| entry.state == RegistrantState::Registered)
            .map(|entry| entry.aor.clone())
            .collect();

        registered_aors
            .iter()
            .filter_map(|aor| self.build_register(aor, defaults, 0))
            .collect()
    }

    /// Match an incoming response to a registrant entry by branch prefix.
    ///
    /// Returns the AoR if matched, plus the status code for processing.
    pub fn match_response(&self, branch: &str) -> Option<String> {
        if !branch.starts_with("z9hG4bK-reg-") {
            return None;
        }
        // Find entry by matching call_id in the response — but since we
        // can't easily do that here, we search all entries whose state is
        // Registering or Challenging.
        for entry in self.entries.iter() {
            if matches!(
                entry.state,
                RegistrantState::Registering | RegistrantState::Challenging
            ) {
                return Some(entry.aor.clone());
            }
        }
        None
    }

    /// More precise matching: find entry by Call-ID.
    pub fn find_by_call_id(&self, call_id: &str) -> Option<String> {
        self.entries
            .iter()
            .find(|entry| entry.call_id == call_id)
            .map(|entry| entry.aor.clone())
    }
}

impl fmt::Debug for RegistrantManager {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RegistrantManager")
            .field("entries", &self.entries.len())
            .field("default_interval", &self.default_interval)
            .finish()
    }
}

/// Methods the soft-UE advertises in `Allow` on IMS REGISTERs (RFC 3261 §20.5)
/// — what a real VoLTE handset offers, so the S-CSCF/AS see the supported set.
const IMS_ALLOW_METHODS: &str =
    "INVITE, ACK, OPTIONS, CANCEL, BYE, UPDATE, INFO, REFER, NOTIFY, MESSAGE, PRACK";

/// Parse a registrar URI ("sip:host:port" or "sip:host") into the REGISTER
/// Request-URI. Uses the full SIP-URI parser so host and port are split
/// correctly — `SipUri::new("host:port")` would put the whole thing in the
/// host field, and the IPv6 heuristic in `format_sip_host` would then bracket
/// it (`sip:[192.0.2.143:5060]`), which breaks the registrar's DNS/relay.
fn registrar_request_uri(registrar_uri: &str) -> SipUri {
    crate::sip::parser::parse_uri_standalone(registrar_uri).unwrap_or_else(|_| {
        SipUri::new(
            registrar_uri
                .strip_prefix("sip:")
                .or_else(|| registrar_uri.strip_prefix("sips:"))
                .unwrap_or(registrar_uri)
                .to_string(),
        )
    })
}

/// Build the empty-response Authorization header the UE puts on its initial
/// (unprotected) IMS REGISTER (RFC 3310 / TS 24.229). Carries the IMPI as
/// `username` so the network can fetch an authentication vector; `nonce` and
/// `response` are empty because no challenge has been received yet.
fn initial_aka_authorization(impi: &str, realm: &str, digest_uri: &str) -> String {
    format!(
        "Digest username=\"{impi}\", realm=\"{realm}\", uri=\"{digest_uri}\", nonce=\"\", response=\"\", algorithm=AKAv1-MD5"
    )
}

/// Extract the home-network domain (host) from an AoR/IMPU like
/// `sip:user@home.domain` or `sip:home.domain`, stripping any port/parameters.
/// Used as the digest realm on the initial IMS REGISTER when none is configured.
fn home_domain_from_aor(aor: &str) -> String {
    let without_scheme = aor
        .strip_prefix("sip:")
        .or_else(|| aor.strip_prefix("sips:"))
        .unwrap_or(aor);
    let host = without_scheme.rsplit('@').next().unwrap_or(without_scheme);
    host.split([':', ';']).next().unwrap_or(host).to_string()
}

/// Simple PRNG for cnonce generation — not cryptographic, just unique enough.
fn rand_u32() -> u32 {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let state = RandomState::new();
    let mut hasher = state.build_hasher();
    hasher.write_u64(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64,
    );
    hasher.finish() as u32
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::outbound_tls::registrar_server_name;
    use std::sync::Arc;

    fn make_manager() -> RegistrantManager {
        RegistrantManager::new(
            3600,
            Duration::from_secs(60),
            Duration::from_secs(300),
            crate::config::IdentityHeaders {
                server: None,
                user_agent: Some("SIPhon/test".to_string()),
            }
            .shared(),
        )
    }

    fn make_entry(aor: &str) -> RegistrantEntry {
        RegistrantEntry::new(
            aor.to_string(),
            "sip:registrar.carrier.com:5060".to_string(),
            "10.0.0.1:5060".parse().unwrap(),
            Transport::Udp,
            RegistrantCredentials::password("alice".to_string(), "secret123".to_string(), None),
            3600,
            None,
        )
    }

    #[test]
    fn add_and_list() {
        let manager = make_manager();
        manager.add(make_entry("sip:alice@carrier.com"));
        manager.add(make_entry("sip:bob@carrier.com"));

        assert_eq!(manager.len(), 2);
        let list = manager.list();
        assert_eq!(list.len(), 2);
    }

    #[test]
    fn remove_entry() {
        let manager = make_manager();
        manager.add(make_entry("sip:alice@carrier.com"));
        assert_eq!(manager.len(), 1);

        let removed = manager.remove("sip:alice@carrier.com");
        assert!(removed.is_some());
        assert_eq!(manager.len(), 0);
    }

    #[test]
    fn remove_nonexistent() {
        let manager = make_manager();
        assert!(manager.remove("sip:nobody@example.com").is_none());
    }

    #[test]
    fn initial_state_is_unregistered() {
        let manager = make_manager();
        manager.add(make_entry("sip:alice@carrier.com"));
        assert_eq!(
            manager.state("sip:alice@carrier.com"),
            Some(RegistrantState::Unregistered)
        );
    }

    #[test]
    fn a_register_over_tls_presents_the_registrar_domain() {
        let register = crate::sip::parser::parse_sip_message_bytes(
            concat!(
                "REGISTER sip:registrar.example.net SIP/2.0\r\n",
                "Via: SIP/2.0/TLS 192.0.2.1:5061;branch=z9hG4bK-reg\r\n",
                "From: <sip:trunk@example.net>;tag=reg\r\n",
                "To: <sip:trunk@example.net>\r\n",
                "Call-ID: reg@192.0.2.1\r\n",
                "CSeq: 1 REGISTER\r\n",
                "Content-Length: 0\r\n",
                "\r\n",
            )
            .as_bytes(),
        )
        .expect("REGISTER parses");
        assert_eq!(
            registrar_server_name(&register, Transport::Tls).as_deref(),
            Some("registrar.example.net"),
            "TLS presents (and verifies) the Request-URI host, not the resolved address"
        );
        assert_eq!(registrar_server_name(&register, Transport::Tcp), None);
        assert_eq!(registrar_server_name(&register, Transport::Udp), None);
    }

    #[test]
    fn entries_due_includes_new_entries() {
        let manager = make_manager();
        manager.add(make_entry("sip:alice@carrier.com"));

        let due = manager.entries_due();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0], "sip:alice@carrier.com");
    }

    #[test]
    fn build_register_sets_registering() {
        let manager = make_manager();
        manager.add(make_entry("sip:alice@carrier.com"));

        let result = manager.build_register(
            "sip:alice@carrier.com",
            EgressDefaults::new("127.0.0.1:5060".parse().unwrap(), &HashMap::new()),
            3600,
        );
        assert!(result.is_some());

        let BuiltRegister {
            message,
            branch,
            destination,
            transport,
            ..
        } = result.unwrap();
        assert!(branch.starts_with("z9hG4bK-reg-"));
        assert_eq!(destination, "10.0.0.1:5060".parse::<SocketAddr>().unwrap());
        assert_eq!(transport, Transport::Udp);

        // Check the message has correct headers
        let bytes = message.to_bytes();
        let raw = String::from_utf8_lossy(&bytes);
        assert!(raw.contains("REGISTER"));
        assert!(raw.contains("sip:alice@carrier.com"));
        assert!(raw.contains("Expires: 3600"));
        assert!(raw.contains("Contact:"));

        assert_eq!(
            manager.state("sip:alice@carrier.com"),
            Some(RegistrantState::Registering)
        );
    }

    #[test]
    fn build_register_tls_uses_correct_port_and_transport() {
        let manager = make_manager();
        let mut entry = make_entry("sip:trunk@carrier.com");
        entry.transport = Transport::Tls;
        entry.destination = "10.0.0.1:5061".parse().unwrap();
        manager.add(entry);

        let mut listen = HashMap::new();
        listen.insert(Transport::Tls, "192.0.2.149:5061".parse().unwrap());

        let result = manager.build_register(
            "sip:trunk@carrier.com",
            EgressDefaults::new("192.0.2.149:5060".parse().unwrap(), &listen),
            3600,
        );
        assert!(result.is_some());

        let BuiltRegister {
            message, transport, ..
        } = result.unwrap();
        assert_eq!(transport, Transport::Tls);

        let bytes = message.to_bytes();
        let raw = String::from_utf8_lossy(&bytes);
        // Contact should use TLS listen port and transport param
        assert!(
            raw.contains("192.0.2.149:5061;transport=tls"),
            "Contact should use TLS port 5061 and transport=tls: {raw}"
        );
        // Via should also use TLS port
        assert!(
            raw.contains("SIP/2.0/TLS 192.0.2.149:5061"),
            "Via should use TLS port 5061: {raw}"
        );
    }

    #[test]
    fn handle_success_transitions_to_registered() {
        let manager = make_manager();
        manager.add(make_entry("sip:alice@carrier.com"));

        // Simulate registration attempt
        let _ = manager.build_register(
            "sip:alice@carrier.com",
            EgressDefaults::new("127.0.0.1:5060".parse().unwrap(), &HashMap::new()),
            3600,
        );

        manager.handle_success("sip:alice@carrier.com", 3600);

        assert_eq!(
            manager.state("sip:alice@carrier.com"),
            Some(RegistrantState::Registered)
        );

        // Should not be due immediately — refresh at 50% of expires
        let due = manager.entries_due();
        assert!(due.is_empty());
    }

    #[test]
    fn handle_failure_transitions_to_failed_with_backoff() {
        let manager = make_manager();
        manager.add(make_entry("sip:alice@carrier.com"));

        manager.handle_failure("sip:alice@carrier.com", 403, None);

        assert_eq!(
            manager.state("sip:alice@carrier.com"),
            Some(RegistrantState::Failed)
        );

        // Should not be due immediately due to backoff
        let due = manager.entries_due();
        assert!(due.is_empty());
    }

    #[test]
    fn retry_after_overrides_backoff() {
        let manager = make_manager();
        manager.add(make_entry("sip:alice@carrier.com"));

        // Local backoff after one failure would be ~10s (5s initial doubled).
        // A registrar Retry-After of 120s must win, pushing next_attempt out far
        // beyond the backoff.
        let before = Instant::now();
        manager.handle_failure("sip:alice@carrier.com", 503, Some(Duration::from_secs(120)));

        let next_attempt = manager
            .entries
            .get("sip:alice@carrier.com")
            .unwrap()
            .next_attempt;
        assert!(
            next_attempt >= before + Duration::from_secs(60),
            "Retry-After should schedule far past the ~10s local backoff"
        );
    }

    #[test]
    fn retry_after_honored_even_when_shorter_than_backoff() {
        let manager = make_manager();
        manager.add(make_entry("sip:alice@carrier.com"));

        // A Retry-After shorter than the local backoff is still honored — the
        // registrar's explicit directive wins in both directions.
        let before = Instant::now();
        manager.handle_failure("sip:alice@carrier.com", 503, Some(Duration::from_secs(1)));

        let next_attempt = manager
            .entries
            .get("sip:alice@carrier.com")
            .unwrap()
            .next_attempt;
        assert!(
            next_attempt <= before + Duration::from_secs(3),
            "Retry-After=1s should win over the ~10s backoff"
        );
    }

    #[test]
    fn backoff_still_advances_under_retry_after() {
        // Retry-After schedules the next attempt, but the backoff state keeps
        // climbing so a later failure without Retry-After resumes correctly.
        let manager = make_manager();
        manager.add(make_entry("sip:alice@carrier.com"));

        manager.handle_failure("sip:alice@carrier.com", 503, Some(Duration::from_secs(30)));
        let backoff = manager
            .entries
            .get("sip:alice@carrier.com")
            .unwrap()
            .backoff;
        assert_eq!(backoff, Duration::from_secs(10)); // 5s doubled
    }

    #[test]
    fn backoff_increases_on_repeated_failures() {
        let manager = make_manager();
        manager.add(make_entry("sip:alice@carrier.com"));

        // First failure
        manager.handle_failure("sip:alice@carrier.com", 503, None);
        let backoff_1 = manager
            .entries
            .get("sip:alice@carrier.com")
            .unwrap()
            .backoff;

        // Override next_attempt to make it due again
        manager
            .entries
            .get_mut("sip:alice@carrier.com")
            .unwrap()
            .next_attempt = Instant::now();

        // Second failure
        manager.handle_failure("sip:alice@carrier.com", 503, None);
        let backoff_2 = manager
            .entries
            .get("sip:alice@carrier.com")
            .unwrap()
            .backoff;

        assert!(backoff_2 > backoff_1);
    }

    #[test]
    fn backoff_capped_at_max() {
        let manager = RegistrantManager::new(
            3600,
            Duration::from_secs(10),
            Duration::from_secs(30),
            crate::config::IdentityHeaders::default().shared(),
        );
        manager.add(make_entry("sip:alice@carrier.com"));

        // Fail many times
        for _ in 0..20 {
            manager.handle_failure("sip:alice@carrier.com", 503, None);
        }

        let backoff = manager
            .entries
            .get("sip:alice@carrier.com")
            .unwrap()
            .backoff;
        assert!(backoff <= Duration::from_secs(30));
    }

    #[test]
    fn success_resets_backoff_and_failure_count() {
        let manager = make_manager();
        manager.add(make_entry("sip:alice@carrier.com"));

        // Fail a few times
        manager.handle_failure("sip:alice@carrier.com", 503, None);
        manager.handle_failure("sip:alice@carrier.com", 503, None);

        // Then succeed
        manager.handle_success("sip:alice@carrier.com", 3600);

        let entry = manager.entries.get("sip:alice@carrier.com").unwrap();
        assert_eq!(entry.failure_count, 0);
        assert_eq!(entry.backoff, Duration::from_secs(5));
    }

    #[test]
    fn refresh_resets_state_and_schedule() {
        let manager = make_manager();
        manager.add(make_entry("sip:alice@carrier.com"));
        manager.handle_success("sip:alice@carrier.com", 3600);

        // Not due yet
        assert!(manager.entries_due().is_empty());

        // Force refresh
        assert!(manager.refresh("sip:alice@carrier.com"));

        // Now it should be due
        let due = manager.entries_due();
        assert_eq!(due.len(), 1);
    }

    #[test]
    fn refresh_nonexistent_returns_false() {
        let manager = make_manager();
        assert!(!manager.refresh("sip:nobody@example.com"));
    }

    #[test]
    fn find_by_call_id() {
        let manager = make_manager();
        let entry = make_entry("sip:alice@carrier.com");
        let call_id = entry.call_id.clone();
        manager.add(entry);

        assert_eq!(
            manager.find_by_call_id(&call_id),
            Some("sip:alice@carrier.com".to_string())
        );
        assert!(manager.find_by_call_id("nonexistent-call-id").is_none());
    }

    #[test]
    fn expires_in_when_not_registered() {
        let entry = make_entry("sip:alice@carrier.com");
        assert_eq!(entry.expires_in(), 0);
    }

    #[test]
    fn cseq_increments() {
        let entry = make_entry("sip:alice@carrier.com");
        let first = entry.next_cseq();
        let second = entry.next_cseq();
        assert_eq!(second, first + 1);
    }

    #[test]
    fn state_display() {
        assert_eq!(RegistrantState::Unregistered.to_string(), "unregistered");
        assert_eq!(RegistrantState::Registering.to_string(), "registering");
        assert_eq!(RegistrantState::Challenging.to_string(), "challenging");
        assert_eq!(RegistrantState::Registered.to_string(), "registered");
        assert_eq!(RegistrantState::Failed.to_string(), "failed");
    }

    #[test]
    fn build_register_with_auth_sets_challenging() {
        let manager = make_manager();
        manager.add(make_entry("sip:alice@carrier.com"));

        let challenge = DigestChallenge {
            realm: "carrier.com".to_string(),
            nonce: "abc123".to_string(),
            opaque: None,
            qop: Some("auth".to_string()),
            algorithm: auth::DigestAlgorithm::Md5,
            stale: false,
        };

        let result = manager.build_register_with_auth(
            "sip:alice@carrier.com",
            EgressDefaults::new("127.0.0.1:5060".parse().unwrap(), &HashMap::new()),
            &challenge,
            false,
            3600,
        );
        assert!(result.is_some());

        let BuiltRegister {
            message, branch, ..
        } = result.unwrap();
        assert!(branch.starts_with("z9hG4bK-reg-"));

        let bytes = message.to_bytes();
        let raw = String::from_utf8_lossy(&bytes);
        assert!(raw.contains("Authorization:"));
        assert!(raw.contains("username=\"alice\""));
        assert!(raw.contains("realm=\"carrier.com\""));

        assert_eq!(
            manager.state("sip:alice@carrier.com"),
            Some(RegistrantState::Challenging)
        );
    }

    // --- Source-owned entries ---

    fn source_entry(aor: &str, fingerprint: u64) -> RegistrantEntry {
        make_entry(aor).from_source(fingerprint)
    }

    #[test]
    fn only_source_entries_are_offered_to_a_reconcile() {
        // The rule the whole design rests on: a reconcile must never see a
        // YAML or script entry, or its first pass would delete the IMS soft-UE
        // and every other trunk no database knows about.
        let manager = make_manager();
        manager.add(make_entry("sip:script@carrier.example"));
        manager.add(make_entry("sip:yaml@carrier.example").from_yaml());
        manager.add(source_entry("sip:source@carrier.example", 42));

        let live = manager.source_fingerprints();

        assert_eq!(live.len(), 1);
        assert_eq!(live.get("sip:source@carrier.example"), Some(&42));
    }

    #[test]
    fn an_aor_held_by_a_script_is_foreign_to_a_source() {
        let manager = make_manager();
        manager.add(make_entry("sip:script@carrier.example"));
        manager.add(source_entry("sip:source@carrier.example", 1));

        assert!(manager.is_foreign_to_source("sip:script@carrier.example"));
        assert!(!manager.is_foreign_to_source("sip:source@carrier.example"));
        // An AoR nobody holds is not foreign — it is simply new.
        assert!(!manager.is_foreign_to_source("sip:nobody@carrier.example"));
    }

    #[test]
    fn an_update_keeps_the_registration_identity() {
        // RFC 3261 §10.2.4: a credential change refreshes the binding the
        // registrar already holds. A fresh Call-ID with CSeq back at 1 would
        // read as an unrelated registration and be rejected as out of order.
        let manager = make_manager();
        manager.add(source_entry("sip:a@carrier.example", 1));
        manager.handle_success("sip:a@carrier.example", 3600);
        let (call_id, cseq) = manager
            .entries
            .get("sip:a@carrier.example")
            .map(|entry| {
                (
                    entry.call_id.clone(),
                    entry.cseq.load(std::sync::atomic::Ordering::Relaxed),
                )
            })
            .expect("entry present");

        assert!(manager.update_from_source(source_entry("sip:a@carrier.example", 2)));

        let updated = manager
            .entries
            .get("sip:a@carrier.example")
            .expect("entry present");
        assert_eq!(updated.call_id, call_id, "the Call-ID must carry over");
        assert_eq!(
            updated.cseq.load(std::sync::atomic::Ordering::Relaxed),
            cseq,
            "the CSeq must continue, not restart"
        );
        assert_eq!(updated.source_fingerprint, Some(2));
        // Due at once, so a rotated password does not wait out the refresh.
        assert_eq!(updated.state, RegistrantState::Unregistered);
    }

    #[test]
    fn an_update_refuses_an_entry_a_source_does_not_own() {
        let manager = make_manager();
        manager.add(make_entry("sip:script@carrier.example"));

        assert!(!manager.update_from_source(source_entry("sip:script@carrier.example", 7)));

        // Untouched: still the script's, still without a fingerprint.
        let entry = manager
            .entries
            .get("sip:script@carrier.example")
            .expect("entry present");
        assert_eq!(entry.origin, EntryOrigin::Script);
        assert_eq!(entry.source_fingerprint, None);
    }

    #[test]
    fn repeated_add_and_remove_cycles_return_the_store_to_baseline() {
        // The per-module steady-state check: a reconcile adds and removes
        // entries for the life of the process, so anything it leaves behind
        // grows without bound.
        let manager = make_manager();
        manager.add(make_entry("sip:permanent@carrier.example"));
        let baseline = manager.len();

        for cycle in 0..500 {
            let aor = format!("sip:trunk{cycle}@carrier.example");
            manager.add(source_entry(&aor, cycle as u64));
            manager.handle_success(&aor, 3600);
            manager.remove(&aor);
        }

        assert_eq!(manager.len(), baseline);
        assert!(manager.source_fingerprints().is_empty());
    }

    #[test]
    fn build_deregistrations_only_for_registered() {
        let manager = make_manager();
        manager.add(make_entry("sip:alice@carrier.com"));
        manager.add(make_entry("sip:bob@carrier.com"));

        // Register only alice
        manager.handle_success("sip:alice@carrier.com", 3600);

        let dereg = manager.build_deregistrations(EgressDefaults::new(
            "127.0.0.1:5060".parse().unwrap(),
            &HashMap::new(),
        ));
        assert_eq!(dereg.len(), 1);

        let bytes = dereg[0].message.to_bytes();
        let raw = String::from_utf8_lossy(&bytes);
        assert!(raw.contains("Expires: 0"));
    }

    // --- De-registration of a trunk removed after its settings changed ---

    const SOURCED_AOR: &str = "sip:a@carrier.example";

    /// A removal's first request is the fetch of RFC 3261 §10.2.3 (no Contact, no
    /// Expires): the `Expires: 0` follows only when the registrar lists this
    /// node's Contact, so it cannot clear another node's binding.
    pub(super) fn assert_is_fetch(raw: &str) {
        assert!(raw.starts_with("REGISTER "), "not a REGISTER: {raw}");
        assert!(!raw.contains("Expires:"), "carries an Expires: {raw}");
        assert!(!raw.contains("Contact:"), "carries a Contact: {raw}");
    }

    fn raw_of(built: &BuiltRegister) -> String {
        String::from_utf8_lossy(&built.message.to_bytes()).into_owned()
    }

    fn cseq_of(raw: &str) -> u32 {
        raw.lines()
            .find_map(|line| line.strip_prefix("CSeq: "))
            .and_then(|value| value.split_whitespace().next())
            .and_then(|number| number.parse().ok())
            .expect("a CSeq header")
    }

    fn call_id_of(manager: &RegistrantManager, aor: &str) -> String {
        manager
            .entries
            .get(aor)
            .map(|entry| entry.call_id.clone())
            .expect("entry present")
    }

    /// A registered source trunk whose last REGISTER used `cseq`.
    fn registered_source_trunk(manager: &RegistrantManager) -> u32 {
        install_test_egress(manager);
        manager.add(source_entry(SOURCED_AOR, 1));
        let no_listeners = HashMap::new();
        let defaults = EgressDefaults::new("127.0.0.1:5060".parse().unwrap(), &no_listeners);
        let built = manager
            .build_register(SOURCED_AOR, defaults, 600)
            .expect("a REGISTER");
        manager.handle_success(SOURCED_AOR, 600);
        cseq_of(&raw_of(&built))
    }

    #[test]
    fn a_trunk_removed_right_after_an_update_is_deregistered() {
        let manager = make_manager();
        let last_cseq = registered_source_trunk(&manager);
        let call_id = call_id_of(&manager, SOURCED_AOR);

        assert!(manager.update_from_source(source_entry(SOURCED_AOR, 2)));
        // Before the next tick: nothing has refreshed the binding yet.
        assert!(manager.remove(SOURCED_AOR).is_some());

        let pending = manager.take_pending_deregistrations();
        assert_eq!(pending.len(), 1, "the binding on the registrar was left");
        let raw = raw_of(&pending[0]);
        assert_is_fetch(&raw);
        assert!(raw.contains(&call_id), "Call-ID {call_id} not in: {raw}");
        assert!(cseq_of(&raw) > last_cseq, "CSeq must rise: {raw}");
    }

    #[test]
    fn a_trunk_removed_during_the_challenge_after_an_update_is_deregistered() {
        let manager = make_manager();
        let last_cseq = registered_source_trunk(&manager);
        let call_id = call_id_of(&manager, SOURCED_AOR);
        assert!(manager.update_from_source(source_entry(SOURCED_AOR, 2)));

        // The refresh went out and was challenged; its answer is in flight.
        let no_listeners = HashMap::new();
        let defaults = EgressDefaults::new("127.0.0.1:5060".parse().unwrap(), &no_listeners);
        let challenge = DigestChallenge {
            realm: "carrier.example".to_string(),
            nonce: "abc123".to_string(),
            opaque: None,
            qop: Some("auth".to_string()),
            algorithm: auth::DigestAlgorithm::Md5,
            stale: false,
        };
        let refresh = manager
            .build_register(SOURCED_AOR, defaults, 600)
            .expect("the refresh");
        let answer = manager
            .build_register_with_auth(SOURCED_AOR, defaults, &challenge, false, 600)
            .expect("the answer to the challenge");
        assert_eq!(
            manager.state(SOURCED_AOR),
            Some(RegistrantState::Challenging)
        );
        let answer_cseq = cseq_of(&raw_of(&answer));
        assert!(cseq_of(&raw_of(&refresh)) > last_cseq);

        assert!(manager.remove(SOURCED_AOR).is_some());

        let pending = manager.take_pending_deregistrations();
        assert_eq!(pending.len(), 1, "the binding on the registrar was left");
        let raw = raw_of(&pending[0]);
        assert_is_fetch(&raw);
        assert!(raw.contains(&call_id), "Call-ID {call_id} not in: {raw}");
        // Above the REGISTER already in flight, so the registrar never
        // applies that one after this.
        assert!(cseq_of(&raw) > answer_cseq, "CSeq must rise: {raw}");
        // Nothing left to re-create the binding or to answer.
        assert!(manager.state(SOURCED_AOR).is_none());
    }

    #[test]
    fn an_update_to_another_registrar_clears_the_binding_on_the_old_one() {
        let manager = make_manager();
        registered_source_trunk(&manager);
        let old_call_id = call_id_of(&manager, SOURCED_AOR);
        let mut moved = source_entry(SOURCED_AOR, 2);
        moved.registrar_uri = "sip:registrar.other.example:5060".to_string();
        moved.destination = "198.51.100.2:5060".parse().unwrap();

        assert!(manager.update_from_source(moved));

        // The binding is on the old registrar: cleared there, at once.
        let pending = manager.take_pending_deregistrations();
        assert_eq!(pending.len(), 1);
        let raw = raw_of(&pending[0]);
        assert_is_fetch(&raw);
        assert!(raw.contains(&old_call_id), "wrong Call-ID: {raw}");
        assert!(
            raw.contains("registrar.carrier.com"),
            "wrong registrar: {raw}"
        );
        assert_eq!(pending[0].destination, "10.0.0.1:5060".parse().unwrap());

        // The new registrar holds nothing yet, so removing sends nothing.
        assert!(manager.remove(SOURCED_AOR).is_some());
        assert!(manager.take_pending_deregistrations().is_empty());
    }

    #[test]
    fn an_updated_trunk_that_never_registered_sends_nothing_on_removal() {
        let manager = make_manager();
        install_test_egress(&manager);
        manager.add(source_entry(SOURCED_AOR, 1));

        assert!(manager.update_from_source(source_entry(SOURCED_AOR, 2)));
        assert!(manager.remove(SOURCED_AOR).is_some());

        assert!(manager.take_pending_deregistrations().is_empty());
    }

    #[test]
    fn an_update_that_leaves_the_target_alone_sends_nothing_by_itself() {
        let manager = make_manager();
        registered_source_trunk(&manager);

        assert!(manager.update_from_source(source_entry(SOURCED_AOR, 2)));

        assert!(manager.take_pending_deregistrations().is_empty());
    }

    #[test]
    fn update_and_remove_cycles_leave_no_entry_or_queued_message() {
        let manager = make_manager();
        install_test_egress(&manager);
        let baseline = manager.len();
        for cycle in 0..200u64 {
            let aor = format!("sip:trunk{cycle}@carrier.example");
            manager.add(source_entry(&aor, cycle));
            manager.handle_success(&aor, 600);
            let mut next = source_entry(&aor, cycle + 1000);
            if cycle % 2 == 0 {
                next.destination = "198.51.100.2:5060".parse().unwrap();
            }
            assert!(manager.update_from_source(next));
            manager.remove(&aor);
            assert!(!manager.take_pending_deregistrations().is_empty());
        }

        assert_eq!(manager.len(), baseline);
        assert!(manager.take_pending_deregistrations().is_empty());
    }

    // --- A binding the registrar may hold without a granted `Registered` ---

    fn no_listeners_defaults() -> HashMap<Transport, SocketAddr> {
        HashMap::new()
    }

    #[test]
    fn a_trunk_removed_after_a_failed_refresh_is_deregistered_while_the_grant_lasts() {
        let manager = make_manager();
        let last_cseq = registered_source_trunk(&manager);
        // A refresh goes out and ends in a final failure: the entry reports no
        // expiry, but the registrar still holds the earlier grant.
        let listeners = no_listeners_defaults();
        let defaults = EgressDefaults::new("127.0.0.1:5060".parse().unwrap(), &listeners);
        manager.build_register(SOURCED_AOR, defaults, 600);
        manager.handle_failure(SOURCED_AOR, 503, None);
        assert_eq!(manager.state(SOURCED_AOR), Some(RegistrantState::Failed));

        assert!(manager.remove(SOURCED_AOR).is_some());

        let pending = manager.take_pending_deregistrations();
        assert_eq!(pending.len(), 1, "the earlier grant was forgotten");
        let raw = raw_of(&pending[0]);
        assert_is_fetch(&raw);
        assert!(cseq_of(&raw) > last_cseq + 1, "CSeq must rise: {raw}");
    }

    #[test]
    fn a_trunk_removed_after_its_failed_refresh_s_old_grant_ran_out_sends_nothing() {
        let manager = make_manager();
        registered_source_trunk(&manager);
        let listeners = no_listeners_defaults();
        let defaults = EgressDefaults::new("127.0.0.1:5060".parse().unwrap(), &listeners);
        manager.build_register(SOURCED_AOR, defaults, 600);
        manager.handle_failure(SOURCED_AOR, 503, None);
        if let Some(mut entry) = manager.entries.get_mut(SOURCED_AOR) {
            entry.binding_until = Instant::now().checked_sub(Duration::from_secs(1));
        }

        assert!(manager.remove(SOURCED_AOR).is_some());

        assert!(manager.take_pending_deregistrations().is_empty());
    }

    #[test]
    fn a_trunk_removed_with_its_first_register_unanswered_is_deregistered() {
        let manager = make_manager();
        install_test_egress(&manager);
        manager.add(source_entry(SOURCED_AOR, 1));
        let listeners = no_listeners_defaults();
        let defaults = EgressDefaults::new("127.0.0.1:5060".parse().unwrap(), &listeners);
        let first = manager
            .build_register(SOURCED_AOR, defaults, 600)
            .expect("the first REGISTER");
        let first_cseq = cseq_of(&raw_of(&first));
        let call_id = call_id_of(&manager, SOURCED_AOR);

        assert!(manager.remove(SOURCED_AOR).is_some());

        let pending = manager.take_pending_deregistrations();
        assert_eq!(pending.len(), 1, "an in-flight REGISTER may bind later");
        let raw = raw_of(&pending[0]);
        assert_is_fetch(&raw);
        assert!(raw.contains(&call_id), "wrong Call-ID: {raw}");
        assert!(cseq_of(&raw) > first_cseq, "must outrank the first: {raw}");

        // The late 200 to the first REGISTER finds no entry and makes none.
        manager.handle_success(SOURCED_AOR, 600);
        assert!(manager.state(SOURCED_AOR).is_none());
        assert!(manager.is_empty());
    }

    #[test]
    fn a_trunk_whose_register_timed_out_is_deregistered_on_removal() {
        let manager = make_manager();
        install_test_egress(&manager);
        manager.add(source_entry(SOURCED_AOR, 1));
        let listeners = no_listeners_defaults();
        let defaults = EgressDefaults::new("127.0.0.1:5060".parse().unwrap(), &listeners);
        manager.build_register(SOURCED_AOR, defaults, 600);
        manager.handle_failure(SOURCED_AOR, 0, None);

        manager.remove(SOURCED_AOR);

        assert_eq!(manager.take_pending_deregistrations().len(), 1);
    }

    #[test]
    fn a_trunk_whose_register_was_refused_leaves_nothing_to_clear() {
        let manager = make_manager();
        install_test_egress(&manager);
        manager.add(source_entry(SOURCED_AOR, 1));
        let listeners = no_listeners_defaults();
        let defaults = EgressDefaults::new("127.0.0.1:5060".parse().unwrap(), &listeners);
        manager.build_register(SOURCED_AOR, defaults, 600);
        manager.handle_failure(SOURCED_AOR, 403, None);

        manager.remove(SOURCED_AOR);

        assert!(manager.take_pending_deregistrations().is_empty());
    }

    #[test]
    fn an_update_with_a_register_in_flight_still_clears_it_on_removal() {
        let manager = make_manager();
        install_test_egress(&manager);
        manager.add(source_entry(SOURCED_AOR, 1));
        let listeners = no_listeners_defaults();
        let defaults = EgressDefaults::new("127.0.0.1:5060".parse().unwrap(), &listeners);
        manager.build_register(SOURCED_AOR, defaults, 600);

        assert!(manager.update_from_source(source_entry(SOURCED_AOR, 2)));
        manager.remove(SOURCED_AOR);

        assert_eq!(manager.take_pending_deregistrations().len(), 1);
    }

    // --- De-registration on removal ---

    /// Stand in for what `registration_loop` installs when it starts.
    fn install_test_egress(manager: &RegistrantManager) {
        manager.set_egress(RegistrantEgress {
            local_addr: "127.0.0.1:5060".parse().expect("test address"),
            listen_addrs: HashMap::new(),
            advertised_addrs: HashMap::new(),
            advertised_address: None,
            hep_sender: None,
        });
    }

    fn test_outbound_router() -> (Arc<OutboundRouter>, flume::Receiver<OutboundMessage>) {
        let (udp_tx, udp_rx) = flume::unbounded();
        let (tcp_tx, _tcp_rx) = flume::unbounded();
        let (tls_tx, _tls_rx) = flume::unbounded();
        let (ws_tx, _ws_rx) = flume::unbounded();
        let (wss_tx, _wss_rx) = flume::unbounded();
        let (sctp_tx, _sctp_rx) = flume::unbounded();

        let router = Arc::new(OutboundRouter {
            udp: udp_tx.into(),
            udp_by_local: HashMap::new(),
            udp_dynamic: None,
            tcp: tcp_tx,
            tls: tls_tx,
            ws: ws_tx,
            wss: wss_tx,
            sctp: Some(sctp_tx),
            app: None,
        });
        (router, udp_rx)
    }

    #[test]
    fn removing_a_registered_entry_queues_a_deregistration() {
        let manager = make_manager();
        install_test_egress(&manager);
        manager.add(make_entry("sip:alice@carrier.com"));
        manager.handle_success("sip:alice@carrier.com", 3600);

        assert!(manager.remove("sip:alice@carrier.com").is_some());

        let pending = manager.take_pending_deregistrations();
        assert_eq!(
            pending.len(),
            1,
            "a removed trunk left its binding on the registrar"
        );
        let raw = String::from_utf8_lossy(&pending[0].message.to_bytes()).into_owned();
        assert!(raw.starts_with("REGISTER "), "not a REGISTER: {raw}");
        assert_is_fetch(&raw);
        assert!(raw.contains("sip:alice@carrier.com"), "wrong AoR: {raw}");
    }

    #[test]
    fn a_queued_deregistration_reuses_the_entrys_call_id() {
        // RFC 3261 §10.2.2: the de-registration belongs to the same
        // registration as the binding it clears, so it carries that Call-ID
        // with a higher CSeq — a fresh one reads as an unrelated request.
        let manager = make_manager();
        install_test_egress(&manager);
        manager.add(make_entry("sip:alice@carrier.com"));
        manager.handle_success("sip:alice@carrier.com", 3600);
        let call_id = manager
            .entries
            .get("sip:alice@carrier.com")
            .map(|entry| entry.call_id.clone())
            .expect("entry present");

        manager.remove("sip:alice@carrier.com");

        let pending = manager.take_pending_deregistrations();
        let raw = String::from_utf8_lossy(&pending[0].message.to_bytes()).into_owned();
        assert!(raw.contains(&call_id), "Call-ID {call_id} not in: {raw}");
    }

    #[test]
    fn removing_an_entry_that_never_registered_queues_nothing() {
        let manager = make_manager();
        install_test_egress(&manager);
        manager.add(make_entry("sip:alice@carrier.com"));

        assert!(manager.remove("sip:alice@carrier.com").is_some());

        // There is no binding upstream, so there is nothing to clear.
        assert!(manager.take_pending_deregistrations().is_empty());
    }

    #[test]
    fn removing_an_unknown_entry_queues_nothing() {
        let manager = make_manager();
        install_test_egress(&manager);

        assert!(manager.remove("sip:nobody@carrier.com").is_none());

        assert!(manager.take_pending_deregistrations().is_empty());
    }

    #[test]
    fn deregister_all_sends_queued_and_active_bindings() {
        let manager = make_manager();
        install_test_egress(&manager);
        let (router, udp_rx) = test_outbound_router();

        manager.add(make_entry("sip:alice@carrier.com"));
        manager.add(make_entry("sip:bob@carrier.com"));
        manager.handle_success("sip:alice@carrier.com", 3600);
        manager.handle_success("sip:bob@carrier.com", 3600);
        // One removed just before shutdown, still queued and unsent.
        manager.remove("sip:alice@carrier.com");

        let sent = deregister_all(&manager, &router);

        assert_eq!(sent, 2, "both the queued and the still-active binding");
        for _ in 0..2 {
            let message = udp_rx.try_recv().expect("de-REGISTER on the wire");
            let raw = String::from_utf8_lossy(&message.data).into_owned();
            assert_is_fetch(&raw);
        }
        assert!(udp_rx.try_recv().is_err(), "sent more than it reported");
    }

    #[test]
    fn deregister_all_is_a_no_op_before_the_loop_starts() {
        // Nothing ever registered, so there is nothing to clear — and no
        // egress to build a message from either.
        let manager = make_manager();
        let (router, udp_rx) = test_outbound_router();
        manager.add(make_entry("sip:alice@carrier.com"));

        assert_eq!(deregister_all(&manager, &router), 0);
        assert!(udp_rx.try_recv().is_err());
    }

    #[test]
    fn concurrent_access() {
        let manager = Arc::new(make_manager());
        let mut handles = Vec::new();

        for index in 0..10 {
            let manager = Arc::clone(&manager);
            handles.push(std::thread::spawn(move || {
                let aor = format!("sip:user{}@carrier.com", index);
                manager.add(make_entry(&aor));
                manager.state(&aor);
                manager.list();
            }));
        }

        for handle in handles {
            handle.join().unwrap();
        }

        assert_eq!(manager.len(), 10);
    }

    #[test]
    fn is_empty_on_new_manager() {
        let manager = make_manager();
        assert!(manager.is_empty());
        manager.add(make_entry("sip:alice@carrier.com"));
        assert!(!manager.is_empty());
    }

    #[test]
    fn manager_debug() {
        let manager = make_manager();
        let debug = format!("{:?}", manager);
        assert!(debug.contains("RegistrantManager"));
        assert!(debug.contains("entries"));
    }

    #[test]
    fn event_emitted_on_first_registration() {
        let manager = make_manager();
        let mut receiver = manager.subscribe_events();
        manager.add(make_entry("sip:alice@carrier.com"));

        manager.handle_success("sip:alice@carrier.com", 3600);

        let event = receiver.try_recv().unwrap();
        assert!(
            matches!(event, RegistrantEvent::Registered { ref aor } if aor == "sip:alice@carrier.com")
        );
    }

    #[test]
    fn event_emitted_on_refresh() {
        let manager = make_manager();
        manager.add(make_entry("sip:alice@carrier.com"));
        manager.handle_success("sip:alice@carrier.com", 3600);

        let mut receiver = manager.subscribe_events();
        // Second success while already Registered → Refreshed
        manager.handle_success("sip:alice@carrier.com", 3600);

        let event = receiver.try_recv().unwrap();
        assert!(
            matches!(event, RegistrantEvent::Refreshed { ref aor } if aor == "sip:alice@carrier.com")
        );
    }

    /// A real refresh: the REGISTER is built (which moves the entry to
    /// Registering) before its 200 arrives. Still a refresh, not a new
    /// registration, because the registrar's binding had not run out.
    #[test]
    fn a_refresh_that_was_sent_is_reported_as_refreshed() {
        let manager = make_manager();
        manager.add(make_entry("sip:alice@carrier.com"));
        manager.handle_success("sip:alice@carrier.com", 3600);

        let mut receiver = manager.subscribe_events();
        manager
            .build_register(
                "sip:alice@carrier.com",
                EgressDefaults::new("127.0.0.1:5060".parse().unwrap(), &HashMap::new()),
                3600,
            )
            .expect("the refresh REGISTER");
        manager.handle_success("sip:alice@carrier.com", 3600);

        let event = receiver.try_recv().unwrap();
        assert!(
            matches!(event, RegistrantEvent::Refreshed { ref aor } if aor == "sip:alice@carrier.com"),
            "{event:?}"
        );
    }

    #[test]
    fn event_emitted_on_failure() {
        let manager = make_manager();
        let mut receiver = manager.subscribe_events();
        manager.add(make_entry("sip:alice@carrier.com"));

        manager.handle_failure("sip:alice@carrier.com", 503, None);

        let event = receiver.try_recv().unwrap();
        assert!(
            matches!(event, RegistrantEvent::Failed { ref aor, status_code: 503 } if aor == "sip:alice@carrier.com")
        );
    }

    #[test]
    fn event_emitted_on_remove() {
        let manager = make_manager();
        let mut receiver = manager.subscribe_events();
        manager.add(make_entry("sip:alice@carrier.com"));

        manager.remove("sip:alice@carrier.com");

        let event = receiver.try_recv().unwrap();
        assert!(
            matches!(event, RegistrantEvent::Deregistered { ref aor } if aor == "sip:alice@carrier.com")
        );
    }

    #[test]
    fn no_event_on_remove_nonexistent() {
        let manager = make_manager();
        let mut receiver = manager.subscribe_events();

        manager.remove("sip:nobody@carrier.com");

        assert!(receiver.try_recv().is_err());
    }

    #[test]
    fn build_register_records_the_branch_in_flight() {
        let manager = make_manager();
        manager.add(make_entry("sip:alice@carrier.com"));
        let in_flight = || {
            manager
                .entries
                .get("sip:alice@carrier.com")
                .unwrap()
                .in_flight_branch
                .clone()
        };
        assert!(in_flight().is_none());

        let built = manager
            .build_register(
                "sip:alice@carrier.com",
                EgressDefaults::new("127.0.0.1:5060".parse().unwrap(), &HashMap::new()),
                3600,
            )
            .unwrap();

        assert_eq!(in_flight(), Some(built.branch));
    }

    #[test]
    fn success_clears_the_branch_in_flight() {
        let manager = make_manager();
        manager.add(make_entry("sip:alice@carrier.com"));

        manager.build_register(
            "sip:alice@carrier.com",
            EgressDefaults::new("127.0.0.1:5060".parse().unwrap(), &HashMap::new()),
            3600,
        );
        manager.handle_success("sip:alice@carrier.com", 3600);
        assert!(manager
            .entries
            .get("sip:alice@carrier.com")
            .unwrap()
            .in_flight_branch
            .is_none());
    }

    #[test]
    fn a_timer_f_on_another_branch_fails_nothing() {
        let manager = make_manager();
        manager.add(make_entry("sip:alice@carrier.com"));
        manager.build_register(
            "sip:alice@carrier.com",
            EgressDefaults::new("127.0.0.1:5060".parse().unwrap(), &HashMap::new()),
            3600,
        );

        assert_eq!(manager.transaction_timed_out("z9hG4bK-reg-other"), None);
        assert_eq!(
            manager.state("sip:alice@carrier.com"),
            Some(RegistrantState::Registering)
        );
    }

    #[test]
    fn a_timer_f_on_the_branch_in_flight_fails_the_entry() {
        let manager = make_manager();
        manager.add(make_entry("sip:alice@carrier.com"));
        let built = manager
            .build_register(
                "sip:alice@carrier.com",
                EgressDefaults::new("127.0.0.1:5060".parse().unwrap(), &HashMap::new()),
                3600,
            )
            .unwrap();

        assert_eq!(
            manager.transaction_timed_out(&built.branch).as_deref(),
            Some("sip:alice@carrier.com")
        );
        assert_eq!(
            manager.state("sip:alice@carrier.com"),
            Some(RegistrantState::Failed)
        );
    }

    #[test]
    fn build_register_includes_user_agent() {
        let manager = make_manager();
        manager.add(make_entry("sip:alice@carrier.com"));

        let result = manager.build_register(
            "sip:alice@carrier.com",
            EgressDefaults::new("127.0.0.1:5060".parse().unwrap(), &HashMap::new()),
            3600,
        );
        let BuiltRegister { message, .. } = result.unwrap();
        let bytes = message.to_bytes();
        let raw = String::from_utf8_lossy(&bytes);
        assert!(
            raw.contains("User-Agent: SIPhon/test"),
            "REGISTER should include User-Agent header: {raw}"
        );
    }

    #[test]
    fn build_register_omits_user_agent_when_none() {
        let manager = RegistrantManager::new(
            3600,
            Duration::from_secs(60),
            Duration::from_secs(300),
            crate::config::IdentityHeaders::default().shared(),
        );
        manager.add(make_entry("sip:alice@carrier.com"));

        let result = manager.build_register(
            "sip:alice@carrier.com",
            EgressDefaults::new("127.0.0.1:5060".parse().unwrap(), &HashMap::new()),
            3600,
        );
        let BuiltRegister { message, .. } = result.unwrap();
        let bytes = message.to_bytes();
        let raw = String::from_utf8_lossy(&bytes);
        assert!(
            !raw.contains("User-Agent:"),
            "REGISTER should not include User-Agent header when None: {raw}"
        );
    }

    #[test]
    fn build_register_with_auth_includes_user_agent() {
        let manager = make_manager();
        manager.add(make_entry("sip:alice@carrier.com"));

        let challenge = DigestChallenge {
            realm: "carrier.com".to_string(),
            nonce: "abc123".to_string(),
            opaque: None,
            qop: Some("auth".to_string()),
            algorithm: auth::DigestAlgorithm::Md5,
            stale: false,
        };

        let result = manager.build_register_with_auth(
            "sip:alice@carrier.com",
            EgressDefaults::new("127.0.0.1:5060".parse().unwrap(), &HashMap::new()),
            &challenge,
            false,
            3600,
        );
        let BuiltRegister { message, .. } = result.unwrap();
        let bytes = message.to_bytes();
        let raw = String::from_utf8_lossy(&bytes);
        assert!(
            raw.contains("User-Agent: SIPhon/test"),
            "Authenticated REGISTER should include User-Agent header: {raw}"
        );
    }

    #[test]
    fn a_late_timer_f_does_not_fail_a_registered_entry() {
        let manager = make_manager();
        manager.add(make_entry("sip:alice@carrier.com"));
        let built = manager
            .build_register(
                "sip:alice@carrier.com",
                EgressDefaults::new("127.0.0.1:5060".parse().unwrap(), &HashMap::new()),
                3600,
            )
            .unwrap();
        manager.handle_success("sip:alice@carrier.com", 3600);

        assert_eq!(manager.transaction_timed_out(&built.branch), None);
        assert_eq!(
            manager.state("sip:alice@carrier.com"),
            Some(RegistrantState::Registered)
        );
    }

    // -- IMS AKA registration (Phase 1) --

    // 3GPP test IMSI range (MCC 001 / MNC 01) — never a real subscriber.
    const AKA_AOR: &str = "sip:001010000000001@ims.mnc01.mcc001.3gppnetwork.org";
    const AKA_REALM: &str = "ims.mnc01.mcc001.3gppnetwork.org";

    fn make_aka_entry(aor: &str) -> RegistrantEntry {
        // TS 35.208 Test Set 1 secrets.
        let credentials = aka::AkaCredentials::from_hex(
            "465b5ce8b199b49faa5f0a2ee238a6bc",
            None,
            Some("cd63cb71954a9f4e48a5994e37a02baf"),
            "b9b9",
        )
        .unwrap();
        RegistrantEntry::new(
            aor.to_string(),
            format!("sip:pcscf.{AKA_REALM}:5060"),
            "10.0.0.1:5060".parse().unwrap(),
            Transport::Udp,
            RegistrantCredentials::password(
                "001010000000001@ims.mnc01.mcc001.3gppnetwork.org".to_string(),
                String::new(), // unused for AKA
                Some(AKA_REALM.to_string()),
            ),
            600000,
            None,
        )
        .with_aka(credentials, [0u8; 6])
    }

    /// Build a well-formed AKAv1-MD5 challenge for a given network SQN, using
    /// the same Test Set 1 secrets as `make_aka_entry` so Milenage verifies.
    fn build_aka_challenge(sqn_hex: &str) -> DigestChallenge {
        use crate::ipsec::milenage::{generate_vector_with_rand, hex_to_bytes};
        use base64::Engine as _;

        let to_array = |hex: &str, out: &mut [u8]| {
            out.copy_from_slice(&hex_to_bytes(hex).unwrap());
        };
        let mut key = [0u8; 16];
        to_array("465b5ce8b199b49faa5f0a2ee238a6bc", &mut key);
        let mut op = [0u8; 16];
        to_array("cdc202d5123e20f62b6d676ac72cb318", &mut op);
        let mut sqn = [0u8; 6];
        to_array(sqn_hex, &mut sqn);
        let mut rand = [0u8; 16];
        to_array("23553cbe9637a89d218ae64dae47bf35", &mut rand);
        let amf = [0xb9u8, 0xb9u8];

        let vector = generate_vector_with_rand(&key, &op, &sqn, &amf, &rand);
        let mut joined = Vec::new();
        joined.extend_from_slice(&vector.rand);
        joined.extend_from_slice(&vector.autn);
        let nonce = base64::engine::general_purpose::STANDARD.encode(&joined);

        DigestChallenge {
            realm: AKA_REALM.to_string(),
            nonce,
            opaque: None,
            qop: Some("auth".to_string()),
            algorithm: auth::DigestAlgorithm::AkaV1Md5,
            stale: false,
        }
    }

    #[test]
    fn build_register_initial_aka_carries_empty_auth() {
        let manager = make_manager();
        manager.add(make_aka_entry(AKA_AOR));

        let BuiltRegister { message, .. } = manager
            .build_register(
                AKA_AOR,
                EgressDefaults::new("127.0.0.1:5060".parse().unwrap(), &HashMap::new()),
                600000,
            )
            .unwrap();
        let bytes = message.to_bytes();
        let raw = String::from_utf8_lossy(&bytes);
        assert!(raw.contains("Authorization: Digest"), "{raw}");
        assert!(raw.contains("algorithm=AKAv1-MD5"));
        assert!(raw.contains("nonce=\"\""));
        assert!(raw.contains("response=\"\""));
        assert!(raw.contains("username=\"001010000000001@ims.mnc01.mcc001.3gppnetwork.org\""));
        assert!(raw.contains(&format!("realm=\"{AKA_REALM}\"")));
    }

    #[test]
    fn build_register_aka_success_advances_sqn() {
        let manager = make_manager();
        manager.add(make_aka_entry(AKA_AOR));

        let challenge = build_aka_challenge("ff9bb4d0b607");
        let result = manager.build_register_aka(
            AKA_AOR,
            EgressDefaults::new("127.0.0.1:5060".parse().unwrap(), &HashMap::new()),
            &challenge,
            600000,
            None,
        );
        assert!(result.is_some());

        let BuiltRegister {
            message, branch, ..
        } = result.unwrap();
        assert!(branch.starts_with("z9hG4bK-reg-"));
        let bytes = message.to_bytes();
        let raw = String::from_utf8_lossy(&bytes);
        assert!(raw.contains("Authorization: Digest"));
        assert!(raw.contains("algorithm=AKAv1-MD5"));
        assert!(
            !raw.contains("auts="),
            "fresh challenge must not resync: {raw}"
        );

        let entry = manager.entries.get(AKA_AOR).unwrap();
        assert_eq!(entry.sqn_ms, [0xff, 0x9b, 0xb4, 0xd0, 0xb6, 0x07]);
        assert_eq!(entry.state, RegistrantState::Challenging);
    }

    #[test]
    fn build_register_aka_resync_includes_auts() {
        let manager = make_manager();
        let mut entry = make_aka_entry(AKA_AOR);
        entry.sqn_ms = [0, 0, 0, 0, 0, 0x10]; // ahead of the challenge SQN (0x05)
        manager.add(entry);

        let challenge = build_aka_challenge("000000000005");
        let BuiltRegister { message, .. } = manager
            .build_register_aka(
                AKA_AOR,
                EgressDefaults::new("127.0.0.1:5060".parse().unwrap(), &HashMap::new()),
                &challenge,
                600000,
                None,
            )
            .unwrap();
        let bytes = message.to_bytes();
        let raw = String::from_utf8_lossy(&bytes);
        assert!(raw.contains("auts="), "SQN mismatch must emit AUTS: {raw}");
    }

    /// TS 24.229 5.1.1.5.3: a challenge whose MAC fails is answered with "no
    /// "auts" Authorization header field parameter and an empty "response"
    /// Authorization header field parameter", and 5.1.1.5.12: "A UE shall only
    /// respond to two consecutive invalid challenges". It used to give up at
    /// once, which left the network waiting out reg-await-auth.
    #[test]
    fn build_register_aka_mac_failure_is_answered_twice_then_given_up() {
        use base64::Engine as _;
        let manager = make_manager();
        manager.add(make_aka_entry(AKA_AOR));

        let good = build_aka_challenge("ff9bb4d0b607");
        // Corrupt the AUTN MAC (bytes 24..32 of RAND‖AUTN) so authentication fails.
        let mut bytes = base64::engine::general_purpose::STANDARD
            .decode(good.nonce.as_bytes())
            .unwrap();
        bytes[24] ^= 0xff;
        let corrupted = DigestChallenge {
            nonce: base64::engine::general_purpose::STANDARD.encode(&bytes),
            ..good
        };

        let attempt = || {
            manager.build_register_aka(
                AKA_AOR,
                EgressDefaults::new("127.0.0.1:5060".parse().unwrap(), &HashMap::new()),
                &corrupted,
                600000,
                None,
            )
        };
        for _ in 0..2 {
            let built = attempt().expect("an invalid challenge is answered");
            assert!(built.challenge_rejected);
            let authorization = built
                .message
                .headers
                .get("Authorization")
                .cloned()
                .expect("an Authorization");
            assert!(authorization.contains("response=\"\""), "{authorization}");
            assert!(!authorization.contains("auts="), "{authorization}");
        }
        assert!(attempt().is_none(), "the third goes unanswered");
        // Having given up, the next attempt counts afresh.
        assert!(attempt().is_some());
    }

    #[test]
    fn an_empty_response_keeps_every_other_parameter() {
        assert_eq!(
            messages::empty_response(
                "Digest username=\"u\", response=\"0123abcd\", nonce=\"n\", algorithm=AKAv1-MD5"
            ),
            "Digest username=\"u\", response=\"\", nonce=\"n\", algorithm=AKAv1-MD5"
        );
        assert_eq!(
            messages::empty_response("Digest username=\"u\""),
            "Digest username=\"u\""
        );
    }

    #[test]
    fn auth_mode_reports_digest_and_aka() {
        let manager = make_manager();
        manager.add(make_entry("sip:alice@carrier.com"));
        manager.add(make_aka_entry(AKA_AOR));
        assert_eq!(
            manager.auth_mode("sip:alice@carrier.com"),
            Some(AuthMode::Digest)
        );
        assert_eq!(manager.auth_mode(AKA_AOR), Some(AuthMode::Aka));
        assert_eq!(manager.auth_mode("sip:nobody@x.com"), None);
    }

    #[test]
    fn store_and_get_registration_routes() {
        let manager = make_manager();
        manager.add(make_aka_entry(AKA_AOR));

        manager.store_registration_routes(
            AKA_AOR,
            vec![format!("<sip:scscf.{AKA_REALM}:6060;lr>")],
            vec![AKA_AOR.to_string(), "tel:+15551234567".to_string()],
            vec![format!("<sip:pcscf.{AKA_REALM}:5060;lr>")],
        );

        assert_eq!(manager.service_route(AKA_AOR).len(), 1);
        assert_eq!(manager.associated_uris(AKA_AOR).len(), 2);
        assert!(manager.service_route("sip:nobody@x.com").is_empty());
    }

    #[test]
    fn home_domain_extraction() {
        assert_eq!(home_domain_from_aor(AKA_AOR), AKA_REALM);
        assert_eq!(
            home_domain_from_aor("sip:ims.example.com:5060"),
            "ims.example.com"
        );
        assert_eq!(
            home_domain_from_aor("sip:user@host.com;transport=tcp"),
            "host.com"
        );
    }

    #[test]
    fn build_contact_header_emits_ims_feature_tags() {
        // No IMS params → plain Contact.
        assert_eq!(
            build_contact_header("sip:bob@10.0.0.2:5060", None),
            "<sip:bob@10.0.0.2:5060>"
        );

        // Full handset-shaped tag set, in order.
        let ims = ImsContactParams {
            instance_id: Some("35436012-861541-0".to_string()),
            mmtel: true,
            video: true,
            mcptt: false,
            smsip: true,
        };
        let header = build_contact_header("sip:208909990000002@100.65.0.4:5060", Some(&ims));
        assert!(header.starts_with("<sip:208909990000002@100.65.0.4:5060>"));
        assert!(header.contains(";+sip.instance=\"<urn:gsma:imei:35436012-861541-0>\""));
        assert!(header.contains(";q=1.0"));
        assert!(header.contains(";+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\""));
        assert!(header.contains(";video"));
        assert!(header.contains(";+g.3gpp.smsip"));

        // No mmtel → no ICSI; q=1.0 still emitted when IMS params present.
        let minimal = ImsContactParams::default();
        assert_eq!(
            build_contact_header("sip:x@y:5060", Some(&minimal)),
            "<sip:x@y:5060>;q=1.0"
        );
    }

    /// Regression: an IPv4:port registrar must produce a clean Request-URI
    /// (no IPv6 brackets), and an IMPI username (user@domain) must produce a
    /// single-`@` Contact. Both broke the live REGISTER (P-CSCF 502 + DNS fail).
    #[test]
    fn build_register_ip_registrar_and_impi_contact_are_well_formed() {
        let manager = make_manager();
        // 3GPP test range; IMPI username + IPv4:port registrar — the combo
        // that produced `sip:[192.0.2.143:5060]` and `user@domain@ip`.
        let credentials = aka::AkaCredentials::from_hex(
            "465b5ce8b199b49faa5f0a2ee238a6bc",
            None,
            Some("cd63cb71954a9f4e48a5994e37a02baf"),
            "b9b9",
        )
        .unwrap();
        let aor = "sip:001019999999999@ims.mnc01.mcc001.3gppnetwork.org";
        let entry = RegistrantEntry::new(
            aor.to_string(),
            "sip:192.0.2.143:5060".to_string(),
            "192.0.2.143:5060".parse().unwrap(),
            Transport::Udp,
            RegistrantCredentials::password(
                "001019999999999@ims.mnc01.mcc001.3gppnetwork.org".to_string(),
                String::new(),
                Some("ims.mnc01.mcc001.3gppnetwork.org".to_string()),
            ),
            3600,
            None,
        )
        .with_aka(credentials, [0u8; 6]);
        manager.add(entry);

        let BuiltRegister { message, .. } = manager
            .build_register(
                aor,
                EgressDefaults::new("100.65.0.3:5060".parse().unwrap(), &HashMap::new()),
                3600,
            )
            .unwrap();
        let bytes = message.to_bytes();
        let raw = String::from_utf8_lossy(&bytes);

        // Request-URI: IPv4:port, no brackets.
        assert!(
            raw.starts_with("REGISTER sip:192.0.2.143:5060 SIP/2.0"),
            "R-URI must not be bracketed: {raw}"
        );
        assert!(!raw.contains("sip:[192.0.2.143"), "{raw}");

        // Via carries rport (RFC 3581) so the P-CSCF can respond to the actual
        // source port (NAT / symmetric-response robustness).
        assert!(raw.contains(";branch="), "{raw}");
        assert!(raw.contains(";rport"), "Via must carry rport: {raw}");

        // Contact: single @, userpart only (domain stripped).
        assert!(
            raw.contains("Contact: <sip:001019999999999@100.65.0.3:5060>"),
            "Contact must be single-@: {raw}"
        );
        assert!(!raw.contains("3gppnetwork.org@100.65.0.3"), "{raw}");
    }

    fn make_aka_ipsec_entry(aor: &str) -> RegistrantEntry {
        make_aka_entry(aor).with_ipsec(UeIpsec::new(
            6100,
            6101,
            IntegrityAlgorithm::HmacSha1,
            EncryptionAlgorithm::Null,
        ))
    }

    #[test]
    fn allocate_ue_spi_pair_is_monotonic_and_paired() {
        let manager = make_manager();
        let (a0, a1) = manager.allocate_ue_spi_pair();
        let (b0, b1) = manager.allocate_ue_spi_pair();
        assert_eq!(a1, a0 + 1);
        assert_eq!(b1, b0 + 1);
        assert_eq!(b0, a0 + 2);
        // Above the default P-CSCF partition and well clear of the RFC 4303
        // reserved 1..255 range, but a normal magnitude (not 0x20000000).
        assert!(a0 >= 50_000);
    }

    #[test]
    fn build_register_ipsec_emits_security_client() {
        let manager = make_manager();
        manager.add(make_aka_ipsec_entry(AKA_AOR));

        let BuiltRegister { message, .. } = manager
            .build_register(
                AKA_AOR,
                EgressDefaults::new("127.0.0.1:5060".parse().unwrap(), &HashMap::new()),
                600000,
            )
            .unwrap();
        let bytes = message.to_bytes();
        let raw = String::from_utf8_lossy(&bytes);

        // Handset-shaped Security-Client: mandatory prot=esp;mod=trans, and one
        // mechanism per offered algorithm (SHA-1 + MD5).
        assert!(
            raw.contains("Security-Client: ipsec-3gpp;prot=esp;mod=trans;"),
            "{raw}"
        );
        assert!(raw.contains("alg=hmac-sha-1-96"));
        assert!(raw.contains("alg=hmac-md5-96"));
        assert!(raw.contains("ealg=null"));
        assert!(raw.contains("port-c=6100;port-s=6101"));
        assert!(raw.contains("Require: sec-agree"));
        assert!(raw.contains("Proxy-Require: sec-agree"));
        assert!(raw.contains("Supported: path, sec-agree"));
        assert!(raw.contains("Allow: INVITE, ACK, OPTIONS"));

        // SPIs were allocated (sane magnitude) and appear in the header.
        let entry = manager.entries.get(AKA_AOR).unwrap();
        let ipsec = entry.ue_ipsec.as_ref().unwrap();
        assert!(ipsec.spi_uc >= 50_000);
        assert_eq!(ipsec.spi_us, ipsec.spi_uc + 1);
        assert!(raw.contains(&format!("spi-c={}", ipsec.spi_uc)));
        assert!(raw.contains(&format!("spi-s={}", ipsec.spi_us)));
    }

    /// The user's SPI concern: the spi-c advertised in Security-Client MUST be
    /// the exact value installed as the UE inbound SA (`spi_uc`) — a mismatch
    /// silently breaks decryption of the protected REGISTER.
    #[test]
    fn advertised_security_client_spi_matches_installed_sa() {
        let manager = make_manager();
        manager.add(make_aka_ipsec_entry(AKA_AOR));
        let local = "127.0.0.1:5060".parse().unwrap();

        // Initial REGISTER allocates the SPIs.
        manager
            .build_register(AKA_AOR, EgressDefaults::new(local, &HashMap::new()), 600000)
            .unwrap();
        // Record server answer + run the challenge so the SA descriptor exists.
        let server = crate::ipsec::parse_security_client(SECURITY_SERVER).unwrap();
        manager.store_security_server(AKA_AOR, &server, SECURITY_SERVER);
        let challenge = build_aka_challenge("ff9bb4d0b607");
        manager
            .build_register_aka(
                AKA_AOR,
                EgressDefaults::new(local, &HashMap::new()),
                &challenge,
                600000,
                Some(SECURITY_SERVER),
            )
            .unwrap();

        let advertised = manager
            .entries
            .get(AKA_AOR)
            .unwrap()
            .ue_ipsec
            .as_ref()
            .unwrap()
            .spi_uc;
        let sa = manager
            .ue_sa_pair(
                AKA_AOR,
                "127.0.0.1".parse().unwrap(),
                "10.0.0.1".parse().unwrap(),
                Some(600000),
                SaProtocol::Any,
            )
            .expect("SA descriptor");
        assert_eq!(
            advertised, sa.spi_uc,
            "advertised spi-c must equal installed UE inbound SA SPI"
        );
        assert!(sa.spi_uc >= 256, "RFC 4303 §2.1: SPI must be >= 256");
    }

    #[test]
    fn build_register_aka_without_ipsec_has_no_security_client() {
        let manager = make_manager();
        manager.add(make_aka_entry(AKA_AOR)); // AKA but no IPsec

        let BuiltRegister { message, .. } = manager
            .build_register(
                AKA_AOR,
                EgressDefaults::new("127.0.0.1:5060".parse().unwrap(), &HashMap::new()),
                600000,
            )
            .unwrap();
        let bytes = message.to_bytes();
        let raw = String::from_utf8_lossy(&bytes);
        assert!(!raw.contains("Security-Client"), "{raw}");
        assert!(!raw.contains("sec-agree"), "{raw}");
    }

    #[test]
    fn deregister_does_not_reoffer_security_client() {
        let manager = make_manager();
        manager.add(make_aka_ipsec_entry(AKA_AOR));

        // expires == 0 → de-REGISTER must not carry a fresh Security-Client.
        let BuiltRegister { message, .. } = manager
            .build_register(
                AKA_AOR,
                EgressDefaults::new("127.0.0.1:5060".parse().unwrap(), &HashMap::new()),
                0,
            )
            .unwrap();
        let bytes = message.to_bytes();
        let raw = String::from_utf8_lossy(&bytes);
        assert!(!raw.contains("Security-Client"), "{raw}");
    }

    const SECURITY_SERVER: &str =
        "ipsec-3gpp; alg=hmac-sha-1-96; ealg=null; spi-c=55555; spi-s=66666; port-c=5064; port-s=5066";

    /// Drive the full UE handshake message flow: initial REGISTER (allocates UE
    /// SPIs + Security-Client) → record Security-Server → protected REGISTER.
    #[test]
    fn build_register_aka_protected_carries_security_verify_and_targets_protected_port() {
        let manager = make_manager();
        manager.add(make_aka_ipsec_entry(AKA_AOR));
        let local = "127.0.0.1:5060".parse().unwrap();

        // Initial REGISTER allocates the UE SPIs (stored on the entry).
        manager
            .build_register(AKA_AOR, EgressDefaults::new(local, &HashMap::new()), 600000)
            .unwrap();

        // Record the P-CSCF's Security-Server answer.
        let server = crate::ipsec::parse_security_client(SECURITY_SERVER).unwrap();
        manager.store_security_server(AKA_AOR, &server, SECURITY_SERVER);

        // Protected re-REGISTER.
        let challenge = build_aka_challenge("ff9bb4d0b607");
        let BuiltRegister {
            message,
            destination,
            ..
        } = manager
            .build_register_aka(
                AKA_AOR,
                EgressDefaults::new(local, &HashMap::new()),
                &challenge,
                600000,
                Some(SECURITY_SERVER),
            )
            .unwrap();
        let bytes = message.to_bytes();
        let raw = String::from_utf8_lossy(&bytes);

        assert!(
            raw.contains(&format!("Security-Verify: {SECURITY_SERVER}")),
            "{raw}"
        );
        // RFC 3329: Security-Client repeated on the protected request.
        assert!(raw.contains("Security-Client: ipsec-3gpp"), "{raw}");
        assert!(raw.contains("Authorization: Digest"));
        // Protected REGISTER targets the P-CSCF protected server port (5066),
        // not the initial 5060.
        assert_eq!(destination.port(), 5066, "must target pcscf_port_s");

        // CK/IK were stashed for the SA install.
        let entry = manager.entries.get(AKA_AOR).unwrap();
        let ipsec = entry.ue_ipsec.as_ref().unwrap();
        assert!(ipsec.ck.is_some());
        assert!(ipsec.ik.is_some());
        assert_eq!(ipsec.spi_pc, 55555);
        assert_eq!(ipsec.spi_ps, 66666);
        assert_eq!(ipsec.pcscf_port_s, 5066);
    }

    #[test]
    fn ue_sa_pair_built_after_challenge_and_server_answer() {
        let manager = make_manager();
        manager.add(make_aka_ipsec_entry(AKA_AOR));
        let local = "127.0.0.1:5060".parse().unwrap();
        manager
            .build_register(AKA_AOR, EgressDefaults::new(local, &HashMap::new()), 600000)
            .unwrap();

        let ue_addr: IpAddr = "127.0.0.1".parse().unwrap();
        let pcscf_addr: IpAddr = "10.0.0.1".parse().unwrap();

        // Before the server answer → no SA descriptor.
        assert!(manager
            .ue_sa_pair(AKA_AOR, ue_addr, pcscf_addr, Some(600000), SaProtocol::Any)
            .is_none());

        let server = crate::ipsec::parse_security_client(SECURITY_SERVER).unwrap();
        manager.store_security_server(AKA_AOR, &server, SECURITY_SERVER);
        // Still no CK/IK until a challenge runs.
        assert!(manager
            .ue_sa_pair(AKA_AOR, ue_addr, pcscf_addr, Some(600000), SaProtocol::Any)
            .is_none());

        // Run the challenge (stashes CK/IK).
        let challenge = build_aka_challenge("ff9bb4d0b607");
        manager
            .build_register_aka(
                AKA_AOR,
                EgressDefaults::new(local, &HashMap::new()),
                &challenge,
                600000,
                Some(SECURITY_SERVER),
            )
            .unwrap();

        let sa = manager
            .ue_sa_pair(AKA_AOR, ue_addr, pcscf_addr, Some(600000), SaProtocol::Any)
            .expect("SA descriptor ready");
        assert_eq!(sa.role, SaRole::Ue);
        assert_eq!(sa.ue_addr, ue_addr);
        assert_eq!(sa.pcscf_addr, pcscf_addr);
        assert_eq!(sa.spi_pc, 55555);
        assert_eq!(sa.spi_ps, 66666);
        assert_eq!(sa.pcscf_port_s, 5066);
        assert_eq!(sa.ue_port_c, 6100);
        // NULL encryption → empty encryption key; HMAC-SHA-1 integrity key is
        // the 128-bit IK zero-padded to 20 bytes (40 hex chars).
        assert!(sa.encryption_key.is_empty());
        assert_eq!(sa.integrity_key.len(), 40);
        assert!(sa.integrity_key.ends_with("00000000"));
    }

    #[test]
    fn ipsec_helpers_report_entry_state() {
        let manager = make_manager();
        manager.add(make_aka_ipsec_entry(AKA_AOR));
        manager.add(make_aka_entry("sip:plain@ims.mnc01.mcc001.3gppnetwork.org"));

        assert!(manager.is_ipsec_entry(AKA_AOR));
        assert!(!manager.is_ipsec_entry("sip:plain@ims.mnc01.mcc001.3gppnetwork.org"));
        assert_eq!(manager.ue_protected_client_port(AKA_AOR), Some(6100));
        assert_eq!(
            manager.ue_protected_client_port("sip:plain@ims.mnc01.mcc001.3gppnetwork.org"),
            None
        );
    }

    #[test]
    fn aka_mode_does_not_disturb_digest_entries() {
        // A digest entry's initial REGISTER must NOT gain an AKA Authorization.
        let manager = make_manager();
        manager.add(make_entry("sip:alice@carrier.com"));
        let BuiltRegister { message, .. } = manager
            .build_register(
                "sip:alice@carrier.com",
                EgressDefaults::new("127.0.0.1:5060".parse().unwrap(), &HashMap::new()),
                3600,
            )
            .unwrap();
        let bytes = message.to_bytes();
        let raw = String::from_utf8_lossy(&bytes);
        assert!(
            !raw.contains("Authorization"),
            "digest initial REGISTER has no auth: {raw}"
        );
    }
}

/// Connection-loss detection for Registered trunks on stream transports.
#[cfg(test)]
mod liveness_tests {
    use super::*;
    use crate::transport::pool::{build_outbound_tls_config, ConnectionPool};
    use crate::transport::{ConnectionId, StreamConnections};
    use bytes::Bytes;
    use tokio::net::{TcpListener, TcpStream};

    const AOR: &str = "sip:trunk@example.com";

    fn manager() -> RegistrantManager {
        RegistrantManager::new(
            3600,
            Duration::from_secs(60),
            Duration::from_secs(300),
            crate::config::IdentityHeaders {
                server: None,
                user_agent: Some("SIPhon/test".to_string()),
            }
            .shared(),
        )
    }

    /// A manager holding one trunk that the registrar has already accepted.
    fn registered_trunk(destination: SocketAddr, transport: Transport) -> RegistrantManager {
        let manager = manager();
        manager.add(RegistrantEntry::new(
            AOR.to_string(),
            format!("sip:registrar.example.com;transport={}", transport.label()),
            destination,
            transport,
            RegistrantCredentials::password("trunk".to_string(), "secret".to_string(), None),
            3600,
            None,
        ));
        manager.handle_success(AOR, 3600);
        assert_eq!(manager.state(AOR), Some(RegistrantState::Registered));
        manager
    }

    fn pool(registry: &StreamConnections) -> ConnectionPool {
        let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
        ConnectionPool::new(
            Arc::new(DashMap::new()),
            flume::unbounded().0,
            "127.0.0.1:5060".parse().unwrap(),
            None,
            Some(registry.clone()),
            None,
            build_outbound_tls_config(None, crate::config::TlsMethod::default()).unwrap(),
        )
    }

    /// Open the pool's outbound TCP connection to a local registrar and hand
    /// back the registrar's end of it, so the test decides when it closes.
    async fn pooled_tcp_registrar(pool: &ConnectionPool) -> (SocketAddr, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let registrar = listener.local_addr().unwrap();
        pool.send_tcp(
            registrar,
            Bytes::from_static(b"REGISTER sip:example.com SIP/2.0\r\n\r\n"),
        )
        .await
        .unwrap();
        let (accepted, _) = listener.accept().await.unwrap();
        (registrar, accepted)
    }

    #[tokio::test]
    async fn a_registered_tcp_trunk_with_a_live_pool_connection_is_not_refreshed() {
        let registry = StreamConnections::new();
        let pool = pool(&registry);
        let (registrar, _held_open) = pooled_tcp_registrar(&pool).await;
        let manager = registered_trunk(registrar, Transport::Tcp);

        let refreshed = force_refresh_lost_connections(&manager, &pool);

        assert!(
            refreshed.is_empty(),
            "live trunk was force-refreshed: {refreshed:?}"
        );
        assert_eq!(manager.state(AOR), Some(RegistrantState::Registered));
        assert!(manager.entries_due().is_empty());
    }

    #[tokio::test]
    async fn a_registered_tcp_trunk_whose_pool_connection_closed_re_registers_at_once() {
        let registry = StreamConnections::new();
        let pool = pool(&registry);
        let (registrar, held_open) = pooled_tcp_registrar(&pool).await;
        let manager = registered_trunk(registrar, Transport::Tcp);

        drop(held_open);
        tokio::time::timeout(Duration::from_secs(5), async {
            while pool.active_connections() != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the pool never noticed the registrar closed the connection");

        let refreshed = force_refresh_lost_connections(&manager, &pool);

        assert_eq!(refreshed, vec![AOR.to_string()]);
        assert_eq!(manager.entries_due(), vec![AOR.to_string()]);
    }

    #[tokio::test]
    async fn an_inbound_tls_connection_from_the_registrar_ip_does_not_mask_a_dead_trunk() {
        let registry = StreamConnections::new();
        let pool = pool(&registry);
        registry.register(
            "192.0.2.10:40000".parse().unwrap(),
            Transport::Tls,
            ConnectionId(77),
        );
        let manager = registered_trunk("192.0.2.10:5061".parse().unwrap(), Transport::Tls);

        let refreshed = force_refresh_lost_connections(&manager, &pool);

        assert_eq!(refreshed, vec![AOR.to_string()]);
    }

    #[tokio::test]
    async fn an_inbound_tcp_connection_from_the_registrar_ip_does_not_mask_a_dead_trunk() {
        let registry = StreamConnections::new();
        let pool = pool(&registry);
        // A real TCP listener sharing the registry, as the server wires it:
        // every accepted connection is registered for flow reuse.
        let (_outbound_tx, outbound_rx) = flume::unbounded::<OutboundMessage>();
        let listener = crate::transport::tcp::listen(
            "127.0.0.1:0".parse().unwrap(),
            flume::unbounded().0,
            outbound_rx,
            Arc::new(DashMap::new()),
            Arc::new(crate::transport::acl::TransportAcl::new(vec![], vec![])),
            registry.clone(),
            None,
            None,
            None,
            None,
            None,
        )
        .await
        .unwrap();
        // The registrar's host opens a connection to siphon's listener.
        let inbound = TcpStream::connect(listener).await.unwrap();
        let inbound_peer = inbound.local_addr().unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while registry.get(&inbound_peer, Transport::Tcp).is_none() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the inbound TCP connection was never registered");

        // siphon's own connection to the registrar, on the same host, is gone
        // (nothing was ever pooled to it).
        let registrar = SocketAddr::new(inbound_peer.ip(), 9);
        assert!(
            registry.reuse(registrar, Transport::Tcp).is_some(),
            "precondition: the registry matches the registrar's IP for TCP, \
             which is what an IP-level check would have read as alive"
        );
        let manager = registered_trunk(registrar, Transport::Tcp);

        let refreshed = force_refresh_lost_connections(&manager, &pool);

        assert_eq!(refreshed, vec![AOR.to_string()]);
    }

    /// An idle trunk keeps its connection, so it re-REGISTERs on its own
    /// schedule and not on the pool's idle timeout.
    ///
    /// Without the exemption: the pool closed a connection that had been silent
    /// for 30 s, the liveness check above read the trunk as dead on the next
    /// 5 s tick, and it re-REGISTERed — about every 35 s, whatever the
    /// configured interval said.
    ///
    /// A second, unexempted destination is the control: waiting for *its*
    /// connection to be reaped proves the reaper ran, so the trunk's surviving
    /// is an exemption rather than a test that did not wait long enough.
    #[tokio::test]
    async fn an_idle_tcp_trunk_is_not_re_registered_before_its_interval() {
        let registry = StreamConnections::new();
        let mut pool = pool(&registry);
        pool.set_idle_timeout(Duration::from_millis(150));
        let (registrar, _trunk_peer) = pooled_tcp_registrar(&pool).await;
        let manager = registered_trunk(registrar, Transport::Tcp);
        let registered_at = Instant::now();

        assert_eq!(
            exempt_trunk_connections_from_idle_reap(&manager, &pool),
            vec![(registrar, Transport::Tcp)]
        );
        // Opened after the trunk's, so the trunk's window has passed by the time
        // this one is reaped.  Neither peer ever sends a byte.
        let (control, _control_peer) = pooled_tcp_registrar(&pool).await;
        tokio::time::timeout(Duration::from_secs(10), async {
            while pool.has_live(control, Transport::Tcp) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the pool's idle timeout never fired, so nothing is being proven here");

        assert!(
            pool.has_live(registrar, Transport::Tcp),
            "the trunk's connection was closed for idleness"
        );
        assert!(
            force_refresh_lost_connections(&manager, &pool).is_empty(),
            "an idle trunk was judged dead and re-registered"
        );
        assert_eq!(manager.state(AOR), Some(RegistrantState::Registered));

        // The schedule is untouched: the registrar granted 3600 s, so the next
        // REGISTER is owed at half of that and at nothing sooner.
        assert!(
            manager
                .entries_due_at(registered_at + Duration::from_secs(1799))
                .is_empty(),
            "a REGISTER came due before the refresh point"
        );
        assert_eq!(
            manager.entries_due_at(registered_at + Duration::from_secs(1801)),
            vec![AOR.to_string()],
            "the scheduled refresh stopped coming due"
        );
    }

    /// Exempting the trunk's connection from the idle timeout does not make
    /// siphon blind to a registrar that goes away: the pool still drops the
    /// connection, and the trunk re-registers on the next tick.
    #[tokio::test]
    async fn an_exempt_tcp_trunk_whose_connection_dies_is_re_registered_at_once() {
        let registry = StreamConnections::new();
        let mut pool = pool(&registry);
        pool.set_idle_timeout(Duration::from_millis(150));
        let (registrar, held_open) = pooled_tcp_registrar(&pool).await;
        let manager = registered_trunk(registrar, Transport::Tcp);
        exempt_trunk_connections_from_idle_reap(&manager, &pool);
        assert!(pool.is_idle_exempt(registrar, Transport::Tcp));

        drop(held_open);
        tokio::time::timeout(Duration::from_secs(5), async {
            while pool.has_live(registrar, Transport::Tcp) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("an exempt connection the registrar closed still reads as live");

        let refreshed = force_refresh_lost_connections(&manager, &pool);

        assert_eq!(refreshed, vec![AOR.to_string()]);
        assert_eq!(manager.entries_due(), vec![AOR.to_string()]);
    }

    /// Only the stream transports are exempted — a UDP trunk has no connection
    /// to keep, and the pool opens none for it.
    #[test]
    fn only_stream_transport_trunks_are_exempted() {
        let registry = StreamConnections::new();
        let pool = pool(&registry);
        let manager = manager();
        for (aor, transport, port) in [
            ("sip:tcp@example.com", Transport::Tcp, 5060u16),
            ("sip:tls@example.com", Transport::Tls, 5061),
            ("sip:udp@example.com", Transport::Udp, 5062),
        ] {
            manager.add(RegistrantEntry::new(
                aor.to_string(),
                "sip:registrar.example.com".to_string(),
                SocketAddr::new("192.0.2.10".parse().unwrap(), port),
                transport,
                RegistrantCredentials::password("trunk".to_string(), "secret".to_string(), None),
                3600,
                None,
            ));
        }

        let exempted = exempt_trunk_connections_from_idle_reap(&manager, &pool);

        assert_eq!(exempted.len(), 2, "exempted: {exempted:?}");
        assert!(pool.is_idle_exempt("192.0.2.10:5060".parse().unwrap(), Transport::Tcp));
        assert!(pool.is_idle_exempt("192.0.2.10:5061".parse().unwrap(), Transport::Tls));
        assert!(!pool.is_idle_exempt("192.0.2.10:5062".parse().unwrap(), Transport::Udp));
    }

    /// Steady state: the exemption set the registrant keeps in the pool is one
    /// entry per live trunk and returns to its starting size once the trunks are
    /// gone, however many times trunks come and go.
    #[test]
    fn the_exemption_set_drains_to_its_starting_len_as_trunks_come_and_go() {
        let registry = StreamConnections::new();
        let pool = pool(&registry);
        let manager = manager();
        let baseline = pool.idle_exempt_len();

        for cycle in 0..50u16 {
            let aors: Vec<String> = (0..4u16)
                .map(|index| format!("sip:trunk{index}@example.com"))
                .collect();
            for (index, aor) in aors.iter().enumerate() {
                manager.add(RegistrantEntry::new(
                    aor.clone(),
                    "sip:registrar.example.com".to_string(),
                    SocketAddr::new(
                        format!("192.0.2.{}", index + 1).parse().unwrap(),
                        5060 + cycle,
                    ),
                    Transport::Tcp,
                    RegistrantCredentials::password(
                        "trunk".to_string(),
                        "secret".to_string(),
                        None,
                    ),
                    3600,
                    None,
                ));
            }
            exempt_trunk_connections_from_idle_reap(&manager, &pool);
            assert_eq!(pool.idle_exempt_len(), aors.len(), "cycle {cycle}");

            for aor in &aors {
                manager.remove(aor);
            }
            let _ = manager.take_pending_deregistrations();
            exempt_trunk_connections_from_idle_reap(&manager, &pool);
            assert_eq!(
                pool.idle_exempt_len(),
                baseline,
                "the exemption set kept a destination whose trunk was removed, on cycle {cycle}"
            );
        }

        assert_eq!(manager.entries.len(), 0);
    }
}
