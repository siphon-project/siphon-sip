//! Least-Cost Routing (LCR) — external HTTP JSON routing API client.
//!
//! LCR keeps the *rating decision* (which carrier, in what order, at what cost)
//! in an **external HTTP API**, not in siphon.  siphon asks the API, caches the
//! answer, and executes the returned ordered route set against its `gateway`
//! health/failover machinery — it is not a rating engine.
//!
//! Split of responsibility:
//! - **API owns cost order** (rate decks, prefix match, margin) — returned as an
//!   ordered [`Route`] list, cached with an API-controlled TTL.
//! - **siphon owns liveness + execution** — a [`Route`] may name a configured
//!   gateway group; siphon picks the healthy member, skips dead carriers, and
//!   drives sequential failover across the list on the B2BUA (dialog hygiene:
//!   each carrier attempt is a fresh B-leg dialog).
//!
//! LCR is **B2BUA-only** — see `docs/cookbook/least-cost-routing.md` for why
//! (Call-ID / dialog hygiene, per-carrier media, charging).
//!
//! The wire contract in this module is the single source of truth; the SDK
//! dataclasses in `sdk/siphon_sdk/lcr.py` mirror it, and the reference server
//! in `examples/lcr_api_server.py` implements it.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};

use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::cache::CacheManager;

/// Contract version siphon sends in [`LcrRequest::version`] and expects the API
/// to understand.  Bump only on a breaking wire change.
pub const LCR_CONTRACT_VERSION: &str = "1";

// ---------------------------------------------------------------------------
// Reroute causes — which SIP response codes trigger failover to the next carrier
// ---------------------------------------------------------------------------

/// The built-in default set of SIP response codes that trigger LCR failover to
/// the next carrier: network / server-failure codes (a carrier down or out of
/// circuits, or a ring-timeout mapped to 408), **not** definitive call outcomes
/// (486 Busy, 603 Decline, 600, 487). Operators extend/override this globally
/// (`lcr.reroute_causes`), per gateway group (`gateway.groups[].reroute_causes`),
/// or per route (the API's `reroute_causes`), because some carriers don't play
/// nice with the standard codes.
pub fn default_reroute_causes() -> HashSet<u16> {
    [408, 500, 502, 503, 504].into_iter().collect()
}

static GLOBAL_REROUTE_CAUSES: OnceLock<HashSet<u16>> = OnceLock::new();

/// Install the process-wide reroute-cause set (from `lcr.reroute_causes`, else
/// [`default_reroute_causes`]). Called once at startup.
pub fn set_global_reroute_causes(causes: HashSet<u16>) {
    let _ = GLOBAL_REROUTE_CAUSES.set(causes);
}

/// Whether `status` is in the process-wide reroute set (falls back to
/// [`default_reroute_causes`] when unset).
pub fn global_reroute_contains(status: u16) -> bool {
    match GLOBAL_REROUTE_CAUSES.get() {
        Some(set) => set.contains(&status),
        None => default_reroute_causes().contains(&status),
    }
}

// ---------------------------------------------------------------------------
// Wire contract (siphon <-> external LCR API)
// ---------------------------------------------------------------------------

/// The query siphon `POST`s to the external LCR API for each new call.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LcrRequest {
    /// Contract version ([`LCR_CONTRACT_VERSION`]).
    pub version: String,
    /// A-leg Call-ID (for the API's own correlation/logging).
    pub call_id: String,
    /// A-leg From URI.
    pub from: String,
    /// A-leg To URI.
    pub to: String,
    /// The number being dialed, normalized by the script before the query
    /// (canonical `+E.164` is recommended). This is what the API rates.
    pub dialed_number: String,
    /// Ingress context.
    pub source: LcrSource,
    /// Free-form script-supplied hints (customer id, rate-deck id, …).
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub attributes: HashMap<String, String>,
}

/// Ingress context on an [`LcrRequest`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LcrSource {
    /// Source IP of the A-leg.
    pub ip: String,
    /// Ingress trunk / customer group the call arrived on, if the script knows
    /// it (e.g. from `call.from_gateway(...)`). Part of the cache key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trunk_group: Option<String>,
    /// A-leg transport (`udp` | `tcp` | `tls` | `ws` | `wss`).
    pub transport: String,
}

/// The ordered decision the external API returns.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct LcrResponse {
    /// Carriers to try, cheapest/most-preferred first. Empty + `reject: None`
    /// means "no route" (the script should answer 4xx/5xx).
    #[serde(default)]
    pub routes: Vec<Route>,
    /// How long (seconds) siphon may cache this decision. `None` or `0` = do
    /// not cache. The API fully controls caching via this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_ttl_secs: Option<u64>,
    /// When set, siphon rejects the call with this code/reason instead of
    /// dialing (an API-side block, e.g. no route / fraud / balance).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reject: Option<LcrReject>,
    /// Retarget the call at a different destination number before routing
    /// (RFC 3261 §16.5). Applies to every route that does not override it with
    /// its own `destination`.
    ///
    /// This is the number the carrier is asked to reach; `tech_prefix`,
    /// `number_policy` and gateway-group member selection all apply **on top**
    /// of it, unchanged. That is the difference from `ruri`, which replaces the
    /// whole Request-URI including the host and so forces the API to compose
    /// each carrier's URI by hand, bypassing group member selection and health
    /// checks entirely.
    ///
    /// Accepts a bare number (`"+12025550123"`) or a full URI, of which only
    /// the userpart is taken.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<String>,
}

impl LcrResponse {
    /// The answer's routes with the answer-level `destination` resolved onto
    /// every route that does not carry its own.
    ///
    /// Applying the precedence once, here, keeps it out of the dial path — the
    /// dispatcher only ever reads `Route::destination`, and there is one place
    /// where "per-route wins" is decided.
    pub fn resolved_routes(&self) -> Vec<Route> {
        self.routes
            .iter()
            .map(|route| {
                let mut route = route.clone();
                if route.destination.is_none() {
                    route.destination = self.destination.clone();
                }
                route
            })
            .collect()
    }
}

/// An API-side instruction to reject the call.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LcrReject {
    /// SIP status code (e.g. 503, 403).
    pub code: u16,
    /// SIP reason phrase.
    pub reason: String,
}

/// One carrier attempt in an [`LcrResponse`]. At least one of `gateway_group` /
/// `next_hop` must be set (validated when the route is executed).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct Route {
    /// Opaque carrier identifier — carried into CDR/charging, never routed on.
    pub carrier_id: String,
    /// Configured `gateway:` group to route through. siphon resolves it to a
    /// healthy member at dial time (skipping the route if the whole group is
    /// down). Preferred over `next_hop` so carrier health-probing applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_group: Option<String>,
    /// Explicit next-hop URI (used when no `gateway_group`, or to pin the wire
    /// destination while `ruri` shapes the Request-URI).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_hop: Option<String>,
    /// R-URI override for this carrier (else the dialed number is kept). Full
    /// control over the number shape the carrier sees.
    ///
    /// Replaces the *whole* Request-URI, host included, so the API has to
    /// compose the carrier's URI itself — which bypasses gateway-group member
    /// selection and health checking. Prefer `destination` when only the
    /// number needs to change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ruri: Option<String>,
    /// Retarget this carrier's attempt at a different destination number,
    /// overriding the answer-level `destination` (RFC 3261 §16.5).
    ///
    /// Replaces the dialled number *before* the ordinary dial path runs, so
    /// `tech_prefix`, `number_policy` and gateway-group member selection still
    /// apply on top. Accepts a bare number or a full URI, of which only the
    /// userpart is taken.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<String>,
    /// Tech-prefix / dial-prefix prepended to the B-leg R-URI userpart for this
    /// carrier (e.g. `"1010288"` or `"#31#"`). Many carriers key routing/billing
    /// on a prefix in front of the E.164 number. Prepended to `ruri`'s userpart
    /// when set, else the dialed number's, after `number_policy` has shaped that
    /// number, so the prefix goes in front of the carrier's shape of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tech_prefix: Option<String>,
    /// Per-minute rate — carried into CDR/charging (not used for routing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate: Option<f64>,
    /// Rate currency (ISO 4217), e.g. `"USD"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub currency: Option<String>,
    /// Billing increment in seconds (e.g. 60 = per-minute, 1 = per-second).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub billing_increment: Option<u32>,
    /// Minimum billable duration in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_duration: Option<u32>,
    /// Per-attempt ring timeout in seconds (else the call-level default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u32>,
    /// Calling number this carrier should see (the presented CLI), or `None` to
    /// keep the caller's own.
    ///
    /// Applied through the same tag-preserving path that reshapes identity
    /// headers, so the B-leg's `From` tag survives — which is why this is a
    /// field rather than something to put in `headers`, where a `From` is
    /// refused precisely because it would take the dialog tag with it.
    /// `number_policy` reshapes the *format* of whatever number is present; this
    /// substitutes a different one, which `number_policy` cannot do.
    ///
    /// Also applied to `P-Asserted-Identity` / `P-Preferred-Identity` when the
    /// message carries them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_id: Option<String>,
    /// Whether the calling identity may be presented to this carrier:
    /// `"allowed"` (default) or `"restricted"` (CLIR).
    ///
    /// `restricted` applies RFC 3323 §4.1 / TS 24.607: the `From` becomes
    /// `"Anonymous" <sip:anonymous@anonymous.invalid>` with its tag intact,
    /// `Privacy: id` is asserted, `P-Preferred-Identity` is dropped, and
    /// `P-Asserted-Identity` keeps the real identity for the trusted next hop
    /// (RFC 3325 §7).
    ///
    /// Asserting `Privacy: id` without anonymising the `From` leaks the number
    /// to every carrier that renders `From` rather than PAI, which defeats CLIR
    /// while looking like it works — so the two always move together.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_id_presentation: Option<String>,
    /// Named `number_policies:` preset applied to *this carrier's* B-leg: the
    /// dialled number in the Request-URI and the identity headers (From / To /
    /// P-Asserted-Identity / P-Preferred-Identity) get the same shape, and a
    /// failover to a second carrier reshapes independently. `tech_prefix` is
    /// prepended to the shaped number. When absent,
    /// `b2bua.default_number_policy` applies, as it does for `call.dial()`; a
    /// name that is not configured shapes nothing and is logged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub number_policy: Option<String>,
    /// Headers to inject on this carrier's B-leg INVITE (e.g. a carrier account
    /// token or routing tag). Applied after the header policy, so they always
    /// land on the wire.
    ///
    /// Dialog-defining headers are refused and logged: `Via`, `Call-ID`,
    /// `CSeq`, `Max-Forwards`, `Content-Length`, `From`, `To`, `Contact`,
    /// `Record-Route`, `Route`. siphon owns those on the B-leg, and overwriting
    /// one — `From`, say, which carries the dialog tag — doesn't fail visibly:
    /// the INVITE goes out and the damage surfaces later as ACKs and BYEs that
    /// no longer match. Use `number_policy` (per-carrier identity reshaping) for
    /// the From/To shape. `Proxy-Authorization` is *not* refused, so a
    /// per-carrier trunk credential still works.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub headers: HashMap<String, String>,
    /// Fields siphon auto-stamps onto the CDR when this carrier wins — the API
    /// can push billing/routing metadata straight into the record without the
    /// script naming each field. Merged into the auto-emitted CDR's `extra`
    /// (a manual `cdr.write(extra=…)` still overrides on key collision).
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub cdr_fields: HashMap<String, String>,
    /// SIP response codes from *this* carrier that trigger failover to the next
    /// carrier. When set, overrides the per-gateway and global reroute sets for
    /// this route (for a carrier the API knows misbehaves — e.g. one that sends
    /// `404` when it means "no circuits"). Empty = fall back to the per-gateway
    /// then global set.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reroute_causes: Vec<u16>,
    /// Fail this carrier over when `timeout_secs` passes, even after it has
    /// shown progress.
    ///
    /// A route's `timeout_secs` bounds the wait for the carrier to show
    /// progress: any provisional from 101 to 199, the line RFC 3261 §16.7 step
    /// 2 draws for a proxy's Timer C. Once a carrier has, it keeps the call
    /// until the later of its own timeout and the sequence's ring bound, both
    /// counted from its dial, and the call then fails with 408 instead of going
    /// to the next carrier. A carrier that answers 183 with ringback of its own
    /// before it has reached anyone shows progress it does not have; `true`
    /// puts that one carrier back on failing over at `timeout_secs`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reroute_after_progress: bool,
    /// Ask for this call to be recorded when this carrier carries it.
    ///
    /// siphon starts nothing on its own: the script reads it off
    /// `call.active_route` once the call is answered and starts the recording
    /// it wants (`rtpengine.start_recording`), so there is one place a
    /// recording is started from whatever asked for it. On every route of an
    /// answer when the call as a whole is to be recorded, whichever carrier
    /// wins.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub record: bool,
    /// The whole `From` this attempt presents, dialog tag included, when a
    /// controller `dial` target named an identity of its own.
    ///
    /// Not part of the LCR API: a sequential `dial` runs on this failover
    /// engine, and a target's identity is a URI with a host and a display name,
    /// which `caller_id` (a number) cannot carry.
    #[serde(skip)]
    pub presented_from: Option<String>,
    /// Whether this attempt goes through `gateway_group` or not at all, set
    /// for a sequential `dial` target that named its group. Not part of the
    /// LCR API, whose route falls back to its `next_hop` or `ruri` when its
    /// group has no member: a target's URI is a number at the carrier, and a
    /// leg sent to its host would answer no challenge as the group's account.
    #[serde(skip)]
    pub gateway_group_required: bool,
    /// Digest credentials this attempt answers its challenges with, set for a
    /// sequential `dial` target that named its own. Not part of the LCR API,
    /// and never serialised: it holds a password.
    #[serde(skip)]
    pub credentials: Option<std::sync::Arc<crate::b2bua::leg_auth::LegCredentials>>,
    /// The `From` host this attempt pins over the B-leg host rewrite, set with
    /// `presented_from` when the target's `from` named one. Not part of the
    /// LCR API.
    #[serde(skip)]
    pub from_host: Option<String>,
    /// The whole `To` this attempt is addressed to, when a controller `dial`
    /// target named its own called party (`to`). Not part of the LCR API: a
    /// route re-aims the number with `destination`, which keeps the caller's
    /// `To` host.
    #[serde(skip)]
    pub presented_to: Option<String>,
    /// The route set this attempt's INVITE carries, topmost first, when a
    /// controller `route` or sequential `dial` target named one (`route`).
    /// The attempt goes to the topmost entry unless `next_hop` pins it
    /// elsewhere, and keeps every entry on the wire (RFC 3261 §16.6 step 6).
    ///
    /// Not part of the LCR API: a routing decision names carriers, while a
    /// route set belongs to a controller continuing a request where it came
    /// from — an IMS application server sending it back through the S-CSCF.
    #[serde(skip)]
    pub route: Vec<String>,
    /// Whether [`route`](Self::route) is a route set a controller named, as
    /// opposed to a registered binding's Path (RFC 3327 §5.3), which a script's
    /// sequential hunt over registered contacts fills in and leaves this unset.
    /// A registered peer's dialog keeps going to the address siphon has for it,
    /// not to its Contact, however its INVITE was routed
    /// (`Leg::proxy_first_hop`).
    #[serde(skip)]
    pub named_route: bool,
    /// The host siphon presents in its own `Contact` on this attempt's leg, in
    /// place of the advertised one, when a controller `route` or sequential
    /// `dial` target named one (`contact_host`). Only the host: port,
    /// transport and user part stay siphon's own.
    ///
    /// Not part of the LCR API, like `route`: it serves a peer that identifies
    /// the tenant or account by the host of the Contact, which is the
    /// controller's to know, not a rating decision.
    #[serde(skip)]
    pub contact_host: Option<String>,
    /// The user part siphon presents in its own `Contact` on this attempt's
    /// leg, when a controller `route` or sequential `dial` target named one
    /// (`contact_user`). Not part of the LCR API, like `contact_host`.
    #[serde(skip)]
    pub contact_user: Option<String>,
    /// This attempt is a target of a sequential controller `dial` (a hunt),
    /// which ends on the hunt's own rule as well as on the reroute causes: a
    /// 6xx ends it, and so does any failure of a target that showed progress
    /// and does not set `reroute_after_progress` (see
    /// [`crate::b2bua::actor::hunt_stops_at`]).
    ///
    /// Not part of the LCR API: a carrier sequence fails over after progress
    /// on its reroute causes, which the routing decision names.
    #[serde(skip)]
    pub hunt: bool,
    /// The media profile this attempt is offered, when it is a sequential
    /// `dial` target on a dial that anchors its media. A profile other than the
    /// call's own session's sends the attempt the anchored offer made for it.
    ///
    /// Not part of the LCR API, like `route`: an LCR route is dialled on the
    /// call's own media.
    #[serde(skip)]
    pub media_profile: Option<String>,
    /// Server verification on a new TLS connection for this attempt's leg,
    /// when a controller `route` or sequential `dial` target named one
    /// (`verify_server`). Not part of the LCR API: a carrier reached through a
    /// gateway takes the gateway destination's own `verify_server`.
    #[serde(skip)]
    pub verify_server: Option<bool>,
    /// Whether siphon may modify the session on this attempt's leg, when a
    /// controller `route` or sequential `dial` target named it
    /// (`session_modification`). Not part of the LCR API.
    #[serde(skip)]
    pub session_modification: Option<crate::b2bua::session_modification::SessionModification>,
}

impl Route {
    /// A route is routable if it names either a gateway group or a next-hop.
    ///
    /// `destination` is deliberately not enough on its own: it says *who* to
    /// reach, never *how*, so a route carrying only a destination has nowhere
    /// to send the INVITE.
    pub fn is_routable(&self) -> bool {
        self.gateway_group.is_some() || self.next_hop.is_some() || self.ruri.is_some()
    }

    /// Billable seconds for `talk_seconds` of conversation on this carrier:
    /// at least `min_duration`, rounded up to `billing_increment`.
    ///
    /// This is how a wholesale carrier rates, and it is why raw talk time is
    /// the wrong number to show an operator: a 1-second call on a 60-second
    /// increment costs a full minute.
    pub fn billed_seconds(&self, talk_seconds: u64) -> u64 {
        let billable = talk_seconds.max(self.min_duration.unwrap_or(0) as u64);
        match self.billing_increment {
            Some(step) if step > 1 => {
                let step = step as u64;
                billable.div_ceil(step) * step
            }
            _ => billable,
        }
    }

    /// Estimated cost of `talk_seconds` on this carrier, or `None` when the
    /// routing API returned no rate for it.
    ///
    /// **An estimate.** The carrier's own rating is authoritative and will
    /// differ — connection fees, mid-call rate changes and their own rounding
    /// are not modelled. Good enough to trend, to alarm on, and to spot a
    /// carrier that is quietly ten times the price of its neighbour; not good
    /// enough to bill from.
    pub fn cost_for(&self, talk_seconds: u64) -> Option<f64> {
        self.rate
            .map(|rate| rate * (self.billed_seconds(talk_seconds) as f64) / 60.0)
    }
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

/// Outcome of an LCR query.
#[derive(Debug, Clone, PartialEq)]
pub enum LcrOutcome {
    /// A decision — fresh from the API, from cache, or a synthesized fallback.
    Decision(LcrResponse),
    /// The API was unreachable and no fallback gateway group is configured.
    /// The script should answer a 5xx (siphon has no route to offer).
    Unavailable,
}

/// HTTP client for the external LCR API, with decision caching and a static
/// fallback. One `reqwest::Client` (internally pooled) is reused for all queries.
pub struct LcrClient {
    http: reqwest::Client,
    api_url: String,
    /// `auth_header`, an OAuth2 bearer token (`lcr.oauth2`), or nothing.
    auth: crate::http_oauth2::SourceAuth,
    /// One budget for a whole query: the token request when one is due, the
    /// POST, and the retry after a `401`. A call never waits longer than this.
    timeout: std::time::Duration,
    cache: Option<Arc<CacheManager>>,
    cache_name: Option<String>,
    /// Default TTL used only when the API omits `cache_ttl_secs`.
    default_cache_ttl_secs: u64,
    fallback_gateway_group: Option<String>,
}

impl LcrClient {
    /// Build a client. `timeout_ms` bounds each query (set on the reqwest client).
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        api_url: String,
        timeout_ms: u64,
        auth_header: Option<String>,
        cache: Option<Arc<CacheManager>>,
        cache_name: Option<String>,
        default_cache_ttl_secs: u64,
        fallback_gateway_group: Option<String>,
    ) -> Self {
        let timeout = std::time::Duration::from_millis(timeout_ms);
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .unwrap_or_default();
        Self {
            http,
            api_url,
            auth: match auth_header {
                Some(header) => crate::http_oauth2::SourceAuth::Header(header),
                None => crate::http_oauth2::SourceAuth::None,
            },
            timeout,
            cache,
            cache_name,
            default_cache_ttl_secs,
            fallback_gateway_group,
        }
    }

    /// The client `lcr:` configures. `cache_manager` resolves `lcr.cache`;
    /// with `lcr.oauth2` the token provider is shared with any HTTP source
    /// that names the same credentials. Fails when the OAuth2 client secret
    /// cannot be read.
    pub fn from_config(
        config: &crate::config::LcrConfig,
        cache_manager: Option<&Arc<CacheManager>>,
    ) -> Result<Self, String> {
        // Its L2 (Redis) is shared by key with every replica, so a decision
        // cached on one node is reused fleet-wide; the L1 LRU is process-local.
        let (cache, cache_name) = match (config.cache.as_ref(), cache_manager) {
            (Some(name), Some(manager)) if manager.has_cache(name) => {
                (Some(Arc::clone(manager)), Some(name.clone()))
            }
            (Some(name), _) => {
                warn!(
                    cache = %name,
                    "lcr.cache names an unconfigured cache — LCR decisions won't be cached",
                );
                (None, None)
            }
            (None, _) => (None, None),
        };
        let auth = crate::http_oauth2::SourceAuth::new(
            "lcr",
            "lcr",
            config.auth_header.as_deref(),
            config.oauth2.as_ref(),
            std::time::Duration::from_millis(config.timeout_ms),
        )?;
        let mut client = Self::new(
            config.api_url.clone(),
            config.timeout_ms,
            None,
            cache,
            cache_name,
            config.cache_ttl_secs,
            config.fallback_gateway_group.clone(),
        );
        client.auth = auth;
        Ok(client)
    }

    /// Cache key for a query: `{trunk_group}:{dialed_number}`. Full-number
    /// granularity — the API's `cache_ttl_secs` governs lifetime. (Prefix-level
    /// caching would require prefix knowledge, i.e. rating logic, which stays in
    /// the API.)
    fn cache_key(request: &LcrRequest) -> String {
        let trunk = request.source.trunk_group.as_deref().unwrap_or("-");
        format!("{trunk}:{}", request.dialed_number)
    }

    /// Synthesize a single-route fallback decision from the configured fallback
    /// gateway group, or `None` when none is configured.
    fn fallback_response(&self) -> Option<LcrResponse> {
        let group = self.fallback_gateway_group.as_ref()?;
        Some(LcrResponse {
            routes: vec![Route {
                carrier_id: format!("fallback:{group}"),
                gateway_group: Some(group.clone()),
                ..Route::default()
            }],
            cache_ttl_secs: None, // never cache a fallback
            reject: None,
            // A fallback keeps the dialled number: siphon is standing in for an
            // API that did not answer, so it must not invent a destination.
            destination: None,
        })
    }

    /// Query the external API, honoring cache and falling back on transport error.
    pub async fn route(&self, request: &LcrRequest) -> LcrOutcome {
        // 1. Cache lookup.
        if let (Some(cache), Some(name)) = (&self.cache, &self.cache_name) {
            let key = Self::cache_key(request);
            if let Some(json) = cache.fetch(name, &key).await {
                if let Ok(decision) = serde_json::from_str::<LcrResponse>(&json) {
                    return LcrOutcome::Decision(decision);
                }
            }
        }

        // 2. Live query.
        match self.query_api(request).await {
            Ok(decision) => {
                self.maybe_cache(request, &decision).await;
                LcrOutcome::Decision(decision)
            }
            Err(error) => {
                // On transport error / timeout / 5xx, degrade to the static
                // fallback group rather than failing the call outright.
                warn!(%error, url = %self.api_url, "lcr: API query failed");
                match self.fallback_response() {
                    Some(decision) => LcrOutcome::Decision(decision),
                    None => LcrOutcome::Unavailable,
                }
            }
        }
    }

    /// One query under one deadline. A token that cannot be fetched, a
    /// second `401` and running out of time are all transport errors, so the
    /// caller falls back exactly as it does for an API that is down.
    async fn query_api(&self, request: &LcrRequest) -> Result<LcrResponse, String> {
        let exchange = async {
            let response = self
                .auth
                .send(|| self.http.post(&self.api_url).json(request))
                .await
                .map_err(|error| error.to_string())?;
            if !response.status().is_success() {
                return Err(format!("HTTP {}", response.status().as_u16()));
            }
            response
                .json::<LcrResponse>()
                .await
                .map_err(|error| error.to_string())
        };
        tokio::time::timeout(self.timeout, exchange)
            .await
            .map_err(|_| format!("no answer within {} ms", self.timeout.as_millis()))?
    }

    async fn maybe_cache(&self, request: &LcrRequest, decision: &LcrResponse) {
        let (Some(cache), Some(name)) = (&self.cache, &self.cache_name) else {
            return;
        };
        let ttl = decision
            .cache_ttl_secs
            .unwrap_or(self.default_cache_ttl_secs);
        if ttl == 0 {
            return; // API opted out of caching for this decision.
        }
        if let Ok(json) = serde_json::to_string(decision) {
            cache
                .store(name, &Self::cache_key(request), &json, Some(ttl))
                .await;
        }
    }
}

#[cfg(test)]
#[path = "oauth2_tests.rs"]
mod oauth2_tests;

#[cfg(test)]
mod rating_tests {
    use super::*;

    fn route(rate: Option<f64>, increment: Option<u32>, minimum: Option<u32>) -> Route {
        Route {
            carrier_id: "carrier-a".to_string(),
            rate,
            billing_increment: increment,
            min_duration: minimum,
            currency: Some("EUR".to_string()),
            ..Route::default()
        }
    }

    #[test]
    fn per_second_billing_bills_what_was_talked() {
        let route = route(Some(0.60), Some(1), None);
        assert_eq!(route.billed_seconds(37), 37);
        // 0.60/min for 37s.
        assert!((route.cost_for(37).unwrap() - 0.37).abs() < 1e-9);
    }

    #[test]
    fn per_minute_billing_rounds_up_to_the_increment() {
        let route = route(Some(0.60), Some(60), None);
        assert_eq!(route.billed_seconds(1), 60);
        assert_eq!(route.billed_seconds(60), 60);
        assert_eq!(route.billed_seconds(61), 120);
        // A one-second call still costs a full minute — the reason raw talk
        // time is the wrong number to show.
        assert!((route.cost_for(1).unwrap() - 0.60).abs() < 1e-9);
    }

    #[test]
    fn minimum_duration_applies_before_the_increment() {
        // 30s minimum, then rounded up to a 6s increment.
        let route = route(Some(1.20), Some(6), Some(30));
        assert_eq!(route.billed_seconds(5), 30);
        assert_eq!(route.billed_seconds(31), 36);
    }

    #[test]
    fn a_zero_length_call_still_bills_its_minimum() {
        let route = route(Some(0.60), Some(60), Some(60));
        assert_eq!(route.billed_seconds(0), 60);
    }

    #[test]
    fn an_unrated_route_costs_nothing_rather_than_zero() {
        // The distinction the dashboard renders as "not rated": a route the
        // API returned without a rate is unknown, not free.
        let route = route(None, Some(60), None);
        assert!(route.cost_for(120).is_none());
        // Billing seconds are still well-defined without a rate.
        assert_eq!(route.billed_seconds(61), 120);
    }

    #[test]
    fn absent_increment_is_treated_as_per_second() {
        let route = route(Some(0.60), None, None);
        assert_eq!(route.billed_seconds(45), 45);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A response matching the documented JSON contract, verbatim.
    const SAMPLE_RESPONSE: &str = r#"{
        "routes": [
            { "carrier_id": "carrier-a",
              "gateway_group": "carrier-a-pool",
              "next_hop": "sip:10.0.0.1:5060",
              "ruri": "sip:+12025550123@carrier-a.net",
              "rate": 0.0042, "currency": "USD", "billing_increment": 60, "min_duration": 0,
              "timeout_secs": 12 },
            { "carrier_id": "carrier-b", "gateway_group": "carrier-b-pool", "rate": 0.0051 }
        ],
        "cache_ttl_secs": 300,
        "reject": null
    }"#;

    #[test]
    fn response_contract_round_trips() {
        let decision: LcrResponse = serde_json::from_str(SAMPLE_RESPONSE).expect("parse sample");
        assert_eq!(decision.routes.len(), 2);
        assert_eq!(decision.cache_ttl_secs, Some(300));
        assert!(decision.reject.is_none());

        let first = &decision.routes[0];
        assert_eq!(first.carrier_id, "carrier-a");
        assert_eq!(first.gateway_group.as_deref(), Some("carrier-a-pool"));
        assert_eq!(first.rate, Some(0.0042));
        assert_eq!(first.timeout_secs, Some(12));
        assert_eq!(
            first.ruri.as_deref(),
            Some("sip:+12025550123@carrier-a.net")
        );
        assert!(first.is_routable());

        // Second route: only carrier_id + group + rate; every other field defaults.
        let second = &decision.routes[1];
        assert_eq!(second.carrier_id, "carrier-b");
        assert!(second.next_hop.is_none());
        assert!(second.ruri.is_none());
        assert!(second.is_routable());

        // Re-serialize and re-parse — stable.
        let json = serde_json::to_string(&decision).expect("serialize");
        let reparsed: LcrResponse = serde_json::from_str(&json).expect("reparse");
        assert_eq!(decision, reparsed);
    }

    #[test]
    fn request_contract_serializes_expected_shape() {
        let request = LcrRequest {
            version: LCR_CONTRACT_VERSION.to_string(),
            call_id: "abc@host".to_string(),
            from: "sip:+31650001111@example.com".to_string(),
            to: "sip:+12025550123@example.com".to_string(),
            dialed_number: "+12025550123".to_string(),
            source: LcrSource {
                ip: "203.0.113.5".to_string(),
                trunk_group: Some("cust-trunks".to_string()),
                transport: "udp".to_string(),
            },
            attributes: HashMap::from([("customer_id".to_string(), "cust-42".to_string())]),
        };
        let value: serde_json::Value =
            serde_json::to_value(&request).expect("request to json value");
        assert_eq!(value["version"], "1");
        assert_eq!(value["dialed_number"], "+12025550123");
        assert_eq!(value["source"]["trunk_group"], "cust-trunks");
        assert_eq!(value["attributes"]["customer_id"], "cust-42");

        // Round-trips back to an equal request.
        let reparsed: LcrRequest = serde_json::from_value(value).expect("reparse request");
        assert_eq!(request, reparsed);
    }

    #[test]
    fn empty_attributes_and_none_trunk_are_omitted() {
        let request = LcrRequest {
            version: LCR_CONTRACT_VERSION.to_string(),
            call_id: "x".to_string(),
            from: "sip:a@h".to_string(),
            to: "sip:b@h".to_string(),
            dialed_number: "+100".to_string(),
            source: LcrSource {
                ip: "203.0.113.9".to_string(),
                trunk_group: None,
                transport: "tls".to_string(),
            },
            attributes: HashMap::new(),
        };
        let json = serde_json::to_string(&request).expect("serialize");
        assert!(!json.contains("attributes"), "empty attributes omitted");
        assert!(!json.contains("trunk_group"), "None trunk_group omitted");
    }

    #[test]
    fn cache_key_uses_trunk_and_number() {
        let mut request = LcrRequest {
            version: "1".to_string(),
            call_id: "x".to_string(),
            from: "sip:a@h".to_string(),
            to: "sip:b@h".to_string(),
            dialed_number: "+12025550123".to_string(),
            source: LcrSource {
                ip: "203.0.113.5".to_string(),
                trunk_group: Some("cust-42".to_string()),
                transport: "udp".to_string(),
            },
            attributes: HashMap::new(),
        };
        assert_eq!(LcrClient::cache_key(&request), "cust-42:+12025550123");
        request.source.trunk_group = None;
        assert_eq!(LcrClient::cache_key(&request), "-:+12025550123");
    }

    #[test]
    fn fallback_response_synthesizes_group_route() {
        let with_fallback = LcrClient::new(
            "http://lcr.invalid/route".to_string(),
            100,
            None,
            None,
            None,
            300,
            Some("emergency-pstn".to_string()),
        );
        let decision = with_fallback.fallback_response().expect("fallback present");
        assert_eq!(decision.routes.len(), 1);
        assert_eq!(
            decision.routes[0].gateway_group.as_deref(),
            Some("emergency-pstn")
        );
        assert_eq!(decision.routes[0].carrier_id, "fallback:emergency-pstn");
        assert!(decision.cache_ttl_secs.is_none());

        let without_fallback = LcrClient::new(
            "http://lcr.invalid/route".to_string(),
            100,
            None,
            None,
            None,
            300,
            None,
        );
        assert!(without_fallback.fallback_response().is_none());
    }

    #[test]
    fn default_reroute_causes_are_server_failures_only() {
        let causes = default_reroute_causes();
        assert!(causes.contains(&503));
        assert!(causes.contains(&408));
        assert!(causes.contains(&500));
        // Definitive call outcomes are NOT reroute causes by default.
        assert!(!causes.contains(&486)); // Busy Here
        assert!(!causes.contains(&603)); // Decline
        assert!(!causes.contains(&404)); // operators opt this in per carrier
    }

    #[test]
    fn route_per_carrier_fields_round_trip() {
        let json = r#"{ "carrier_id": "carrier-a", "gateway_group": "pool-a",
            "tech_prefix": "1010288", "number_policy": "pstn-national@2026",
            "headers": { "X-Account": "42" }, "cdr_fields": { "billing_id": "B-9" },
            "reroute_causes": [404, 503], "reroute_after_progress": true, "record": true }"#;
        let route: Route = serde_json::from_str(json).expect("parse route");
        assert!(route.reroute_after_progress);
        assert!(route.record);
        assert_eq!(route.tech_prefix.as_deref(), Some("1010288"));
        assert_eq!(route.number_policy.as_deref(), Some("pstn-national@2026"));
        assert_eq!(
            route.headers.get("X-Account").map(String::as_str),
            Some("42")
        );
        assert_eq!(
            route.cdr_fields.get("billing_id").map(String::as_str),
            Some("B-9")
        );
        assert_eq!(route.reroute_causes, vec![404, 503]);

        let reparsed: Route =
            serde_json::from_str(&serde_json::to_string(&route).unwrap()).unwrap();
        assert_eq!(route, reparsed);

        // Absent per-carrier fields default cleanly (and are omitted on the wire).
        let minimal: Route =
            serde_json::from_str(r#"{ "carrier_id": "c", "next_hop": "sip:h" }"#).unwrap();
        assert!(minimal.tech_prefix.is_none());
        assert!(minimal.headers.is_empty());
        assert!(minimal.reroute_causes.is_empty());
        assert!(
            !minimal.reroute_after_progress,
            "a carrier that has shown progress keeps the call unless the API says otherwise"
        );
        let wire = serde_json::to_string(&minimal).unwrap();
        assert!(!wire.contains("tech_prefix"));
        assert!(!wire.contains("reroute_causes"));
        assert!(!wire.contains("reroute_after_progress"));
        assert!(!minimal.record, "a call is recorded only when the API asks");
        assert!(!wire.contains("record"));
    }

    #[test]
    fn reject_only_response_parses() {
        let json = r#"{ "routes": [], "reject": { "code": 503, "reason": "No Route" } }"#;
        let decision: LcrResponse = serde_json::from_str(json).expect("parse reject");
        assert!(decision.routes.is_empty());
        let reject = decision.reject.expect("reject present");
        assert_eq!(reject.code, 503);
        assert_eq!(reject.reason, "No Route");
    }

    // --- LcrClient against an in-process mock HTTP server ---

    fn sample_request() -> LcrRequest {
        LcrRequest {
            version: LCR_CONTRACT_VERSION.to_string(),
            call_id: "c@h".to_string(),
            from: "sip:+13105550100@sbc".to_string(),
            to: "sip:+12025550123@sbc".to_string(),
            dialed_number: "+12025550123".to_string(),
            source: LcrSource {
                ip: "203.0.113.5".to_string(),
                trunk_group: Some("cust".to_string()),
                transport: "udp".to_string(),
            },
            attributes: HashMap::new(),
        }
    }

    /// Spawn a one-shot HTTP/1.1 server that returns `body` and return its URL.
    async fn spawn_mock_api(body: &'static str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buffer = [0u8; 8192];
                let _ = socket.read(&mut buffer).await; // drain the request
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.flush().await;
            }
        });
        format!("http://{addr}/route")
    }

    /// A URL whose port refuses connections.
    ///
    /// The port stays bound, never listened on, for the life of the test
    /// process. A port bound and then released is free again at once, and a
    /// listener another test binds to port 0 can be handed it, so the connect
    /// the test expects refused could reach that listener instead.
    async fn closed_port_url() -> String {
        let addr = crate::transport::testutil::free_tcp_port();
        format!("http://{addr}/route")
    }

    #[tokio::test]
    async fn client_returns_decision_from_api() {
        let url = spawn_mock_api(
            r#"{"routes":[{"carrier_id":"carrier-a","gateway_group":"pool-a","rate":0.004}],"cache_ttl_secs":0}"#,
        )
        .await;
        let client = LcrClient::new(url, 2000, None, None, None, 300, None);
        match client.route(&sample_request()).await {
            LcrOutcome::Decision(decision) => {
                assert_eq!(decision.routes.len(), 1);
                assert_eq!(decision.routes[0].carrier_id, "carrier-a");
                assert!(decision.reject.is_none());
            }
            LcrOutcome::Unavailable => panic!("expected a decision"),
        }
    }

    #[tokio::test]
    async fn client_surfaces_api_reject() {
        let url =
            spawn_mock_api(r#"{"routes":[],"reject":{"code":503,"reason":"No Route"}}"#).await;
        let client = LcrClient::new(url, 2000, None, None, None, 300, None);
        match client.route(&sample_request()).await {
            LcrOutcome::Decision(decision) => {
                let reject = decision.reject.expect("reject present");
                assert_eq!(reject.code, 503);
                assert!(decision.routes.is_empty());
            }
            LcrOutcome::Unavailable => panic!("expected a reject decision"),
        }
    }

    #[tokio::test]
    async fn client_falls_back_to_gateway_group_on_transport_error() {
        let url = closed_port_url().await;
        let client = LcrClient::new(
            url,
            500,
            None,
            None,
            None,
            300,
            Some("emergency".to_string()),
        );
        match client.route(&sample_request()).await {
            LcrOutcome::Decision(decision) => {
                assert_eq!(decision.routes.len(), 1);
                assert_eq!(
                    decision.routes[0].gateway_group.as_deref(),
                    Some("emergency")
                );
                assert!(decision.cache_ttl_secs.is_none());
            }
            LcrOutcome::Unavailable => panic!("expected the fallback decision"),
        }
    }

    #[tokio::test]
    async fn client_unavailable_without_fallback() {
        let url = closed_port_url().await;
        let client = LcrClient::new(url, 500, None, None, None, 300, None);
        assert_eq!(
            client.route(&sample_request()).await,
            LcrOutcome::Unavailable
        );
    }
    #[test]
    fn answer_level_destination_applies_to_routes_without_their_own() {
        let response = LcrResponse {
            destination: Some("+12025550199".to_string()),
            routes: vec![
                Route {
                    carrier_id: "a".into(),
                    ..Default::default()
                },
                Route {
                    carrier_id: "b".into(),
                    destination: Some("+12025550188".to_string()),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let resolved = response.resolved_routes();
        assert_eq!(resolved[0].destination.as_deref(), Some("+12025550199"));
        assert_eq!(
            resolved[1].destination.as_deref(),
            Some("+12025550188"),
            "a route's own destination wins over the answer-level one",
        );
    }

    #[test]
    fn no_answer_level_destination_leaves_routes_alone() {
        let response = LcrResponse {
            routes: vec![Route {
                carrier_id: "a".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(response.resolved_routes()[0].destination.is_none());
    }

    #[test]
    fn destination_round_trips_through_the_api_json() {
        let json = r#"{
            "destination": "+12025550199",
            "routes": [
                {"carrier_id": "a", "gateway_group": "carriers"},
                {"carrier_id": "b", "gateway_group": "carriers", "destination": "+12025550188"}
            ]
        }"#;
        let response: LcrResponse = serde_json::from_str(json).expect("parses");

        assert_eq!(response.destination.as_deref(), Some("+12025550199"));
        assert_eq!(
            response.routes[1].destination.as_deref(),
            Some("+12025550188")
        );

        // Absent on the wire when unset, so the contract stays additive.
        let minimal: LcrResponse =
            serde_json::from_str(r#"{"routes":[{"carrier_id":"a"}]}"#).expect("parses");
        assert!(minimal.destination.is_none());
        assert!(!serde_json::to_string(&minimal)
            .unwrap()
            .contains("destination"));
    }

    #[test]
    fn caller_id_and_presentation_round_trip_through_the_api_json() {
        let json = r#"{
            "routes": [
                {"carrier_id": "a", "gateway_group": "carriers",
                 "caller_id": "+12025550111"},
                {"carrier_id": "b", "gateway_group": "carriers",
                 "caller_id": "+12025550122",
                 "caller_id_presentation": "restricted"}
            ]
        }"#;
        let response: LcrResponse = serde_json::from_str(json).expect("parses");

        assert_eq!(
            response.routes[0].caller_id.as_deref(),
            Some("+12025550111")
        );
        assert!(response.routes[0].caller_id_presentation.is_none());
        assert_eq!(
            response.routes[1].caller_id.as_deref(),
            Some("+12025550122")
        );
        assert_eq!(
            response.routes[1].caller_id_presentation.as_deref(),
            Some("restricted")
        );
    }

    #[test]
    fn a_destination_alone_does_not_make_a_route_routable() {
        // It says who to reach, never how — such a route has nowhere to send
        // the INVITE and must still be skipped.
        let route = Route {
            carrier_id: "a".into(),
            destination: Some("+12025550199".to_string()),
            ..Default::default()
        };
        assert!(!route.is_routable());
    }

    #[test]
    fn two_carriers_in_one_answer_can_present_different_clis() {
        // The per-call, per-carrier decision the contract could not express:
        // `number_policy` reshapes a number's format but cannot substitute a
        // different one, and `headers` refuses `From` because it would take the
        // dialog tag with it.
        let response: LcrResponse = serde_json::from_str(
            r#"{"routes":[
                {"carrier_id":"a","gateway_group":"g","caller_id":"+12025550111"},
                {"carrier_id":"b","gateway_group":"g","caller_id":"+442071838750"}
            ]}"#,
        )
        .expect("parses");

        let presented: Vec<_> = response
            .routes
            .iter()
            .map(|route| route.caller_id.as_deref())
            .collect();
        assert_eq!(presented, vec![Some("+12025550111"), Some("+442071838750")]);
    }

    #[test]
    fn caller_id_fields_are_absent_from_the_wire_when_unset() {
        // Additive: an API that never sets them sees no change.
        let route = Route {
            carrier_id: "a".into(),
            gateway_group: Some("g".into()),
            ..Default::default()
        };
        let wire = serde_json::to_string(&route).expect("serializes");
        assert!(!wire.contains("caller_id"), "{wire}");
        assert!(!wire.contains("caller_id_presentation"), "{wire}");
    }
}
