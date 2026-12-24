//! `gateway:` dispatcher groups and `lcr:` least-cost routing.

use super::bool_true;
use serde::Deserialize;

// ---------------------------------------------------------------------------
// Gateway dispatcher
// ---------------------------------------------------------------------------

/// Gateway dispatcher configuration.
///
/// Example siphon.yaml:
/// ```yaml
/// gateway:
///   groups:
///     - name: "carriers"
///       algorithm: weighted
///       probe:
///         enabled: true
///         interval_secs: 15
///         failure_threshold: 3
///       destinations:
///         - uri: "sip:gw1.carrier.com:5060"
///           address: "10.0.0.1:5060"
///           weight: 3
///           attrs: { region: "us-east" }
///         - uri: "sip:gw2.carrier.com:5060"
///           address: "10.0.0.2:5060"
///           priority: 2
/// ```
#[derive(Debug, Deserialize, Clone)]
pub struct GatewayConfig {
    /// Where the groups come from. Default: `static`, the `groups` list below.
    ///
    /// `database` and `http` read them from a source the controller owns and
    /// reconcile against it on an interval, so a gateway added, edited or
    /// deleted there is followed without a restart. Groups declared in `groups`
    /// and ones a script created with `gateway.add_group()` are never touched
    /// by that reconcile — it owns only what it created.
    #[serde(default = "default_gateway_backend")]
    pub backend: GatewayBackendType,
    /// SQL source for `backend: database`.
    pub database: Option<GatewayDatabaseConfig>,
    /// HTTP source for `backend: http`.
    pub http: Option<GatewayHttpConfig>,
    /// Named destination groups. May be empty when a source supplies them.
    #[serde(default)]
    pub groups: Vec<GatewayGroupConfig>,
}

/// Where `gateway:` reads its destination groups from.
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum GatewayBackendType {
    /// The `groups` list in this file.
    Static,
    /// A PostgreSQL query the controller owns.
    Database,
    /// A JSON endpoint the controller serves.
    Http,
}

/// SQL source for `gateway.backend: database`.
///
/// The query is the operator's. Columns are read by name: `group` (or
/// `group_name`) and `uri` are required; `address`, `transport`, `weight`,
/// `priority`, `username`, `password`, `ha1`, `ha1_algorithm`,
/// `source_networks`, `enabled`, `registers`, `require_registration` and
/// `verify_server` are optional. When the statement references `$1`, the
/// instance id (`server.instance_id`) is bound to it, so a deployment can shard
/// its gateways across nodes.
#[derive(Debug, Deserialize, Clone)]
pub struct GatewayDatabaseConfig {
    /// libpq connection URI.
    pub url: String,
    /// Statement returning one row per destination.
    #[serde(default = "default_gateway_query")]
    pub query: String,
    /// How often to re-read the source and reconcile, in seconds. `POST
    /// /admin/gateways/refresh` applies a change at once, so this is the floor
    /// rather than the mechanism.
    #[serde(default = "default_gateway_refresh_secs")]
    pub refresh_secs: u64,
    /// Per-query deadline in milliseconds, connection included.
    #[serde(default = "default_gateway_source_timeout_ms")]
    pub timeout_ms: u64,
}

/// JSON source for `gateway.backend: http`.
///
/// The endpoint answers `GET {url}` with the contract in
/// `docs/reference/gateway-api.md` (typed in `siphon_sdk.gateways`). Use this
/// form when gateway credentials are sealed at rest: the controller unseals
/// in-process and serves them over a trusted local channel.
#[derive(Debug, Deserialize, Clone)]
pub struct GatewayHttpConfig {
    /// URL siphon `GET`s the gateway list from.
    pub url: String,
    /// How often to re-read the source and reconcile, in seconds.
    #[serde(default = "default_gateway_refresh_secs")]
    pub refresh_secs: u64,
    /// Per-request deadline in milliseconds.
    #[serde(default = "default_gateway_source_timeout_ms")]
    pub timeout_ms: u64,
    /// Full `Authorization` header value sent with each request.
    pub auth_header: Option<String>,
    /// OAuth 2.0 client credentials: siphon fetches a bearer token and sends
    /// it in place of `auth_header`, which cannot be set with it.
    pub oauth2: Option<super::HttpOAuth2Config>,
}

impl GatewayHttpConfig {
    /// `auth_header` or `oauth2`, and an `oauth2` block siphon can use.
    pub fn check_auth(&self) -> Result<(), String> {
        super::http_oauth2::check_source_auth(
            "gateway.http",
            self.auth_header.as_deref(),
            self.oauth2.as_ref(),
        )
    }
}

fn default_gateway_backend() -> GatewayBackendType {
    GatewayBackendType::Static
}

fn default_gateway_query() -> String {
    "SELECT \"group\", uri, address, transport, weight, priority, username, password, \
     enabled FROM gateways"
        .to_string()
}

fn default_gateway_refresh_secs() -> u64 {
    30
}

fn default_gateway_source_timeout_ms() -> u64 {
    2000
}

/// A named group of destinations.
#[derive(Debug, Deserialize, Clone)]
pub struct GatewayGroupConfig {
    /// Group name — used in `gateway.select("name")`.
    pub name: String,
    /// Load-balancing algorithm: "round_robin", "weighted" (default), "hash".
    #[serde(default = "default_gateway_algorithm")]
    pub algorithm: String,
    /// Per-group health probe configuration.
    #[serde(default)]
    pub probe: GatewayProbeConfig,
    /// The listener the group's OPTIONS probes leave from and advertise, by
    /// its bound address (`"192.0.2.10:5068"`, as written under `listen:`).
    ///
    /// For a peer that admits only one of siphon's identities: the probe's
    /// Via, From and Contact name that listener's `advertise`, a UDP probe is
    /// written to its socket and a TLS probe opens its connection from its IP.
    /// Unset, a probe leaves the default way and advertises the transport's
    /// identity. Every destination's transport must have a listener bound at
    /// this address; the load refuses one that does not.
    /// Unset, the probes leave from [`listener`](Self::listener) when that is
    /// set.
    #[serde(default)]
    pub probe_listener: Option<String>,
    /// The listener every call toward the group leaves from and advertises, by
    /// its bound address, as `probe_listener` names one.
    ///
    /// A B2BUA leg dialled to one of the group's destinations opens its
    /// connection from this listener (a UDP leg writes to its socket) and names
    /// its `advertise` in Via and Contact, and every request siphon later sends
    /// on that dialog (ACK, BYE, re-INVITE, UPDATE, INFO, PRACK, REFER, NOTIFY)
    /// does the same, a new connection to the callee's Contact included. A
    /// request the proxy relays to one of the destinations leaves from it too,
    /// and so does every request of a dialog the proxy Record-Routed through it.
    /// For a peer that admits only one of siphon's identities. A script's
    /// `send_socket=` wins over it. Checked like `probe_listener`.
    #[serde(default)]
    pub listener: Option<String>,
    /// Destinations in this group.
    pub destinations: Vec<GatewayDestConfig>,
    /// Source IP CIDR ranges whose senders count as members of this group for
    /// `request.from_gateway` / `call.from_gateway`, in addition to the
    /// destinations' resolved addresses.
    ///
    /// Use this for a peer that sources SIP from a whole published subnet rather
    /// than only the IPs its signalling FQDNs resolve to — a carrier trunk or
    /// cloud voice service whose inbound signalling can arrive from any address
    /// in a documented range, not just what its SIP FQDNs currently resolve to.
    /// Listing the ranges here makes membership stable regardless of DNS. Each
    /// entry is a CIDR or a bare IP, IPv4 or IPv6: `"203.0.113.0/24"`,
    /// `"2001:db8::/32"`, or a bare address (`"203.0.113.7"` → `/32`,
    /// `"2001:db8::1"` → `/128`).
    #[serde(default)]
    pub source_networks: Vec<String>,
    /// SIP response codes from a carrier in this group that trigger LCR failover
    /// to the next carrier, overriding the global `lcr.reroute_causes` for routes
    /// dialed through this group. For a carrier that doesn't play nice with the
    /// standard codes (e.g. sends `404`/`403` for "no circuits"). Empty = use the
    /// global set. A per-route `reroute_causes` from the API wins over this.
    #[serde(default)]
    pub reroute_causes: Vec<u16>,
    /// Ceiling on the calls arriving **from** this group: from the addresses
    /// its destinations resolve to and from `source_networks`, the same
    /// membership `call.from_gateway()` answers from. **Unset by default.**
    ///
    /// B2BUA mode only. Checked on the inbound initial INVITE before
    /// `@b2bua.on_invite` runs, ahead of `b2bua.inbound_limit`, so a carrier
    /// over its own limit is refused with this block's `reject_code` and costs
    /// the instance nothing. A source two limited groups admit is counted
    /// against both. Calls *to* the group are not counted.
    ///
    /// The count is per instance, and on UDP the source address it is matched
    /// on can be forged.
    ///
    /// ```yaml
    /// gateway:
    ///   groups:
    ///     - name: "carrier-a"
    ///       inbound_limit:
    ///         max_concurrent_calls: 300
    ///         max_calls_per_second: 30
    ///         reject_code: 486
    /// ```
    #[serde(default)]
    pub inbound_limit: Option<super::InboundLimitConfig>,
    /// Verify the server certificate on outbound TLS connections to this
    /// group's destinations (see `tls.verify_server`), for each destination
    /// that does not set its own. Unset: `tls.verify_server` decides.
    #[serde(default)]
    pub verify_server: Option<bool>,
    /// The methods siphon advertises in `Allow` (RFC 3261 §20.5) on what it
    /// sends to this group's peers or answers them with. **Unset by default**,
    /// which advertises every method siphon implements.
    ///
    /// For a peer that decides how to transfer a call from the `Allow` it is
    /// shown: leave `REFER` out and it transfers the call itself rather than
    /// sending siphon a REFER. Applies to the responses relayed to a caller
    /// from the group, siphon's own answers to it (`answer` / `ring` /
    /// `progress`, OPTIONS), the health-probe OPTIONS sent to it, and INVITEs
    /// siphon sends to it. A peer is in the group by the same membership
    /// `call.from_gateway()` answers from; a peer two groups with a set admit
    /// gets the set of the group configured first. An `Allow` a script or a
    /// controller's `headers` sets still wins.
    ///
    /// Each entry is a method siphon implements, written in upper case, once;
    /// `INVITE`, `ACK`, `CANCEL` and `BYE` are required. Anything else refuses
    /// the configuration at load.
    ///
    /// ```yaml
    /// gateway:
    ///   groups:
    ///     - name: "trunk-a"
    ///       allow_methods: [INVITE, ACK, CANCEL, BYE, OPTIONS, PRACK, UPDATE]
    /// ```
    #[serde(default)]
    pub allow_methods: Option<Vec<String>>,
    /// Whether siphon may modify the session toward this group's peers: send
    /// them a re-INVITE or an UPDATE on an established dialog. **`allowed` by
    /// default.**
    ///
    /// `barred` is for a peer that fails the call on any in-dialog session
    /// modification. It applies to the leg facing the group, by the same
    /// membership `call.from_gateway()` answers from, whichever side placed
    /// the call. On that leg siphon:
    ///
    /// - sends no re-INVITE and no UPDATE (BYE, ACK and INFO still go);
    /// - runs no RFC 4028 session timer: no `Session-Expires`, `Min-SE` or
    ///   `timer` tag on the INVITE it sends there or the 2xx it answers with, so
    ///   no refresh is ever due. The other legs keep theirs;
    /// - answers a hold, re-INVITE or UPDATE the other party sends itself;
    /// - re-points the media of a transfer inside the media engine, which
    ///   transcodes when the new party's codec differs.
    ///
    /// A controller sets it per leg instead (`session_modification` on `dial`
    /// targets, `originate`, `accept_refer` and `replace_peer`).
    ///
    /// ```yaml
    /// gateway:
    ///   groups:
    ///     - name: "strict-peer"
    ///       session_modification: barred
    /// ```
    #[serde(default)]
    pub session_modification: crate::b2bua::session_modification::SessionModification,
}

impl GatewayGroupConfig {
    /// Check [`probe_listener`](Self::probe_listener) against the configured
    /// listeners: it must be a socket address, and a listener of every
    /// destination's transport must be bound there, or a probe would advertise
    /// a socket it does not leave from.
    pub fn validate_probe_listener(&self, listen: &super::ListenConfig) -> Result<(), String> {
        for (key, spec) in [
            ("probe_listener", self.probe_listener.as_deref()),
            ("listener", self.listener.as_deref()),
        ] {
            let Some(spec) = spec else {
                continue;
            };
            let field = format!("gateway.groups[{}].{key}", self.name);
            let mut destinations = Vec::with_capacity(self.destinations.len());
            for destination in &self.destinations {
                destinations.push((
                    destination.uri.as_str(),
                    destination.outbound_transport(&field)?,
                ));
            }
            check_probe_listener(&field, spec, destinations, listen)?;
        }
        Ok(())
    }

    /// Where the probes leave from, once validated:
    /// [`probe_listener`](Self::probe_listener), else
    /// [`listener`](Self::listener).
    pub fn probe_listener_addr(&self) -> Option<std::net::SocketAddr> {
        self.probe_listener
            .as_deref()
            .and_then(|spec| spec.parse().ok())
            .or_else(|| self.listener_addr())
    }

    /// [`listener`](Self::listener) as an address, once validated.
    pub fn listener_addr(&self) -> Option<std::net::SocketAddr> {
        self.listener.as_deref().and_then(|spec| spec.parse().ok())
    }

    /// The group's inbound limit with the defaults filled in, or `None` when
    /// the block is absent — see [`inbound_limit`](Self::inbound_limit).
    pub fn resolved_inbound_limits(&self) -> Option<crate::admission::InboundLimits> {
        self.inbound_limit
            .as_ref()
            .map(super::InboundLimitConfig::resolved)
    }

    /// The group's `allow_methods` rendered as an `Allow` value, `Ok(None)`
    /// when unset, or why the list is refused
    /// ([`crate::sip::allow::render_allow_methods`]).
    pub fn rendered_allow_methods(&self) -> std::result::Result<Option<String>, String> {
        self.allow_methods
            .as_deref()
            .map(crate::sip::allow::render_allow_methods)
            .transpose()
    }

    /// [`rendered_allow_methods`](Self::rendered_allow_methods) for building
    /// the group. Load refuses an invalid list, so a refusal here means the
    /// config was built some other way: it is logged and the full set kept.
    pub fn allow_methods_value(&self) -> Option<String> {
        self.rendered_allow_methods().unwrap_or_else(|reason| {
            tracing::error!(
                group = %self.name,
                "gateway allow_methods refused ({reason}), advertising every method"
            );
            None
        })
    }
}

impl super::Config {
    /// Refuse a `gateway.groups[].allow_methods` that is not a set siphon can
    /// advertise: see [`GatewayGroupConfig::allow_methods`].
    pub(super) fn validate_gateway_allow_methods(&self) -> crate::error::Result<()> {
        let Some(gateway) = &self.gateway else {
            return Ok(());
        };
        for group in &gateway.groups {
            group.rendered_allow_methods().map_err(|reason| {
                crate::error::SiphonError::Config(format!(
                    "gateway.groups[{}].allow_methods: {reason}",
                    group.name
                ))
            })?;
        }
        Ok(())
    }
}

/// Per-group health probe settings.
#[derive(Debug, Deserialize, Clone)]
pub struct GatewayProbeConfig {
    /// Enable SIP OPTIONS probing. Default: true.
    #[serde(default = "bool_true")]
    pub enabled: bool,
    /// Probe interval in seconds. Default: 30.
    #[serde(default = "default_gateway_probe_interval")]
    pub interval_secs: u32,
    /// Consecutive failures before marking down. Default: 3.
    #[serde(default = "default_gateway_failure_threshold")]
    pub failure_threshold: u32,
    /// User part for the From URI in OPTIONS probes. Default: `"siphon"`.
    pub from_user: Option<String>,
    /// Host part for the From URI in OPTIONS probes. Default: local IP.
    pub from_domain: Option<String>,
}

impl Default for GatewayProbeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_secs: 30,
            failure_threshold: 3,
            from_user: None,
            from_domain: None,
        }
    }
}

/// A single destination in a group.
#[derive(Debug, Deserialize, Clone)]
pub struct GatewayDestConfig {
    /// SIP URI to route to (e.g. "sip:gw1.carrier.com:5060;transport=tls").
    /// Port and transport can be embedded in the URI and will be derived
    /// automatically when `address` / `transport` fields are omitted.
    pub uri: String,
    /// Socket address for sending (e.g. "10.0.0.1:5060").
    /// If omitted, resolved from the URI hostname.
    #[serde(default)]
    pub address: Option<String>,
    /// Transport protocol: "udp", "tcp", "tls".
    /// If omitted, derived from URI `;transport=` param (default: "udp").
    #[serde(default)]
    pub transport: Option<String>,
    /// Optional outbound proxy: a SIP URI
    /// (`sip:host[:port][;transport=udp|tcp|tls]`, `sips:` is TLS) that every
    /// out-of-dialog request to this destination (a call's INVITE, the health
    /// probe) is sent to, resolved per RFC 3263, instead of the host of `uri`.
    /// The Request-URI stays `uri`, which is then never resolved and may be a
    /// domain with no DNS record. Wins over `address`, which is ignored when a
    /// proxy is set. The URI's transport wins over `transport`; with none in
    /// the URI, the destination's transport applies. Unset: requests go to
    /// `uri` / `address`.
    #[serde(default)]
    pub proxy: Option<String>,
    /// Weight for weighted round-robin (higher = more traffic). Default: 1.
    #[serde(default = "default_gateway_weight")]
    pub weight: u32,
    /// Priority group (lower = higher priority, for failover tiers). Default: 1.
    #[serde(default = "default_gateway_priority")]
    pub priority: u32,
    /// User-defined attributes (e.g. {"region": "us-east"}).
    #[serde(default)]
    pub attrs: std::collections::HashMap<String, String>,
    /// Digest credentials this destination challenges with, used to answer a
    /// 401/407 on any B-leg sent to it.
    #[serde(default)]
    pub auth: Option<GatewayAuthConfig>,
    /// AoR of an outbound registration this destination belongs to, linking one
    /// trunk's registration and its egress. When set and this destination has
    /// no `auth` of its own, it answers challenges with that registration's
    /// credentials, so one trunk's secret is defined once.
    #[serde(default)]
    pub registers: Option<String>,
    /// Keep this destination out of `gateway.select()` while the registration
    /// named by `registers` is not registered.
    ///
    /// Off by default: a gateway that authenticates per call does not need its
    /// registration to be up, and silently withholding a destination is worse
    /// than trying it. Turn it on for a trunk that only accepts calls from a
    /// registered peer, where dialling it unregistered just earns a 403.
    #[serde(default)]
    pub require_registration: bool,
    /// Verify this destination's server certificate on outbound TLS: the chain
    /// against `tls.server_ca` (or the bundled Mozilla roots), and the host of
    /// `uri` as a SIP domain (RFC 5922 §7), or an iPAddress subjectAltName for
    /// an IP-literal `uri`. Wins over the group's `verify_server` and over
    /// `tls.verify_server`. Unset: the group, then `tls.verify_server`, decide.
    #[serde(default)]
    pub verify_server: Option<bool>,
}

/// Digest credentials for one gateway destination.
///
/// Supply `password` or `ha1`, not both. An `ha1` is
/// `H(username:realm:password)` for the realm the gateway challenges with, so
/// a credential store need not hold a reversible secret — but it is still
/// password-equivalent *for that realm*, and it is bound to one hash
/// (RFC 7616 §3.4.3), so a gateway that challenges with SHA-256 cannot be
/// answered from an MD5 one.
#[derive(Deserialize, Clone)]
pub struct GatewayAuthConfig {
    /// Digest username.
    pub username: String,
    /// Plaintext password. Supports `${VAR}` expansion, so it need not sit in
    /// the file.
    #[serde(default)]
    pub password: Option<String>,
    /// Pre-computed `H(username:realm:password)` as a hex string.
    #[serde(default)]
    pub ha1: Option<String>,
    /// Which hash `ha1` was computed with: `md5` (default), `sha-256`, or
    /// `sha-512-256`.
    #[serde(default = "default_gateway_ha1_algorithm")]
    pub ha1_algorithm: String,
}

/// Deliberately hand-written: this sits on config that gets `Debug`-logged,
/// and a derive would print the password and the ha1, which is
/// password-equivalent for its realm.
impl std::fmt::Debug for GatewayAuthConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redacted = |secret: &Option<String>| secret.as_ref().map(|_| "***");
        formatter
            .debug_struct("GatewayAuthConfig")
            .field("username", &self.username)
            .field("password", &redacted(&self.password))
            .field("ha1", &redacted(&self.ha1))
            .field("ha1_algorithm", &self.ha1_algorithm)
            .finish()
    }
}

fn default_gateway_ha1_algorithm() -> String {
    "md5".to_string()
}

impl GatewayDestConfig {
    /// The outbound proxy of this destination, `None` when it has none (unset
    /// or empty), or the refusal to report under `field`.
    pub fn outbound_proxy(
        &self,
        field: &str,
    ) -> std::result::Result<Option<crate::config::OutboundProxy>, String> {
        let fallback = self.outbound_transport(field)?;
        crate::config::OutboundProxy::parse_optional(field, self.proxy.as_deref(), fallback)
    }

    /// Return the effective transport string: explicit field, URI `;transport=`
    /// param, or `"udp"` as default.
    ///
    /// **Not normalised** — the explicit field comes back exactly as written, so
    /// an error can quote what the operator typed. Parse it with
    /// [`crate::config::parse_outbound_transport`], which lowercases and refuses
    /// what siphon cannot dial; matching on this string directly is what let
    /// `transport: TLS` become plaintext UDP.
    pub fn effective_transport(&self) -> String {
        if let Some(ref transport) = self.transport {
            return transport.clone();
        }
        let uri_lower = self.uri.to_lowercase();
        if let Some(pos) = uri_lower.find(";transport=") {
            let after = &uri_lower[pos + 11..];
            let end = after.find([';', '>', ' ']).unwrap_or(after.len());
            return after[..end].to_string();
        }
        "udp".to_string()
    }

    /// Which config key carried [`effective_transport`](Self::effective_transport)'s
    /// value, for an error to name — it can come from either.
    pub fn transport_source(&self) -> &'static str {
        if self.transport.is_some() {
            "transport"
        } else {
            "uri (;transport= parameter)"
        }
    }

    /// The transport siphon will dial this destination over, or the refusal to
    /// report under `field`.
    ///
    /// The one place the gateway's transport string becomes a
    /// [`Transport`](crate::transport::Transport):
    /// [`Config::validate_gateway_transports`](crate::config::Config) refuses an
    /// `Err` at load and the startup loop skips the destination, so nothing is
    /// left that can match `"tcp"`/`"tls"` and send the rest over plaintext UDP.
    pub fn outbound_transport(
        &self,
        field: &str,
    ) -> std::result::Result<crate::transport::Transport, String> {
        let token = self.effective_transport();
        crate::config::parse_outbound_transport(&token)
            .ok_or_else(|| crate::config::outbound_transport_error(field, &token))
    }
}

fn default_gateway_algorithm() -> String {
    "weighted".to_string()
}
fn default_gateway_probe_interval() -> u32 {
    30
}
fn default_gateway_failure_threshold() -> u32 {
    3
}
fn default_gateway_weight() -> u32 {
    1
}
fn default_gateway_priority() -> u32 {
    1
}

// ---------------------------------------------------------------------------
// Least-Cost Routing (LCR)
// ---------------------------------------------------------------------------

/// Top-level `lcr:` configuration — the external Least-Cost-Routing API.
///
/// ```yaml
/// lcr:
///   api_url: "${LCR_API_URL:-https://lcr.internal/route}"
///   timeout_ms: 2000
///   cache: "lcr"                     # optional: a name from the cache: list
///   cache_ttl_secs: 300              # default TTL when the API omits one
///   auth_header: "Bearer ${LCR_TOKEN}"   # or oauth2: (not both)
///   fallback_gateway_group: "emergency-pstn"   # used when the API is down
/// ```
#[derive(Debug, Deserialize, Clone)]
pub struct LcrConfig {
    /// URL siphon `POST`s each LCR query to (JSON contract v1). Required.
    pub api_url: String,
    /// Per-query timeout in milliseconds.
    #[serde(default = "default_lcr_timeout_ms")]
    pub timeout_ms: u64,
    /// Name of a `cache:` entry to cache decisions in (L1 LRU + optional Redis
    /// so a decision cached on one node is reused fleet-wide). When unset,
    /// decisions are not cached.
    pub cache: Option<String>,
    /// Default cache TTL (seconds) used only when a decision omits
    /// `cache_ttl_secs`. A decision's own `cache_ttl_secs` always wins;
    /// `0` disables caching for that decision.
    #[serde(default = "default_lcr_cache_ttl_secs")]
    pub cache_ttl_secs: u64,
    /// Full `Authorization` header value sent with each query (e.g.
    /// `"Bearer …"`). Supports `${VAR}` expansion.
    pub auth_header: Option<String>,
    /// OAuth 2.0 client credentials: siphon fetches a bearer token and sends
    /// it in place of `auth_header`, which cannot be set with it. The token
    /// request counts against `timeout_ms`.
    pub oauth2: Option<super::HttpOAuth2Config>,
    /// Configured `gateway:` group to fall back to when the API is unreachable
    /// or times out — degrades routing instead of failing the call. When unset,
    /// an API failure surfaces to the script as "unavailable" (no decision).
    pub fallback_gateway_group: Option<String>,
    /// SIP response codes that trigger failover to the next carrier (the generic
    /// level). When unset, the built-in default `[408, 500, 502, 503, 504]` is
    /// used. A per-gateway `reroute_causes` or a per-route one (from the API)
    /// overrides this for that carrier.
    pub reroute_causes: Option<Vec<u16>>,
}

impl LcrConfig {
    /// `auth_header` or `oauth2`, and an `oauth2` block siphon can use.
    pub fn check_auth(&self) -> Result<(), String> {
        super::http_oauth2::check_source_auth(
            "lcr",
            self.auth_header.as_deref(),
            self.oauth2.as_ref(),
        )
    }
}

fn default_lcr_timeout_ms() -> u64 {
    2000
}

fn default_lcr_cache_ttl_secs() -> u64 {
    300
}

/// Check a gateway group's `probe_listener` or `listener` against the
/// configured listeners: it must be an `<ip>:<port>` address, and a listener of
/// every destination's transport must be bound there, or a request would
/// advertise a socket it does not leave from. `field` names the setting in the error (the YAML key, or a
/// gateway source group). Shared by `gateway.groups[]` and the gateway source,
/// so both refuse the same listeners with the same words.
pub fn check_probe_listener<'a>(
    field: &str,
    spec: &str,
    destinations: impl IntoIterator<Item = (&'a str, crate::transport::Transport)>,
    listen: &super::ListenConfig,
) -> Result<std::net::SocketAddr, String> {
    let address: std::net::SocketAddr = spec
        .parse()
        .map_err(|error| format!("{field}: '{spec}' is not an <ip>:<port> address: {error}"))?;
    for (uri, transport) in destinations {
        let listeners = match transport {
            crate::transport::Transport::Udp => &listen.udp,
            crate::transport::Transport::Tcp => &listen.tcp,
            crate::transport::Transport::Tls => &listen.tls,
            crate::transport::Transport::WebSocket => &listen.ws,
            crate::transport::Transport::WebSocketSecure => &listen.wss,
            crate::transport::Transport::Sctp => &listen.sctp,
            // A gateway is a SIP peer; the in-process app transport never
            // reaches one, and has no `listen` entry to probe from.
            crate::transport::Transport::App => {
                return Err(format!(
                    "{field}: destination {uri} names the app transport, which no SIP peer \
                     can be reached over"
                ))
            }
        };
        let bound = listeners
            .iter()
            .any(|entry| entry.address().parse::<std::net::SocketAddr>() == Ok(address));
        if !bound {
            return Err(format!(
                "{field}: no {transport} listener is bound at {address}, and destination {uri} \
                 is reached over {transport}"
            ));
        }
    }
    Ok(address)
}

#[cfg(test)]
mod auth_debug_tests {
    use super::GatewayAuthConfig;

    /// A gateway's credentials sit on config that gets `Debug`-logged: neither
    /// its password nor its ha1 may show.
    #[test]
    fn a_logged_gateway_credential_never_shows_its_secret() {
        for config in [
            GatewayAuthConfig {
                username: "trunk-user".to_string(),
                password: Some("gateway-password".to_string()),
                ha1: None,
                ha1_algorithm: "md5".to_string(),
            },
            GatewayAuthConfig {
                username: "trunk-user".to_string(),
                password: None,
                ha1: Some("0123456789abcdef0123456789abcdef".to_string()),
                ha1_algorithm: "md5".to_string(),
            },
        ] {
            let rendered = format!("{config:?}");
            assert!(rendered.contains("trunk-user"), "{rendered}");
            assert!(!rendered.contains("gateway-password"), "{rendered}");
            assert!(
                !rendered.contains("0123456789abcdef0123456789abcdef"),
                "{rendered}"
            );
        }
    }
}
