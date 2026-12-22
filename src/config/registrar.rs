//! `registrar:` store, liveness and persistence backends.

use serde::Deserialize;

// ---------------------------------------------------------------------------
// Registrar
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, Clone)]
#[serde(default)]
pub struct RegistrarConfig {
    pub backend: RegistrarBackendType,
    pub default_expires: u32,
    pub max_expires: u32,
    /// Floor on Expires: header value. Requests below this are rejected with 423.
    pub min_expires: Option<u32>,
    /// Maximum contacts per AoR (None = unlimited). Use 1 for single-device deployments.
    pub max_contacts: Option<u32>,
    /// Require the REGISTER's AoR (To-URI user) to match the authenticated
    /// digest user, rejecting attempts to bind a contact under another
    /// subscriber's AoR. Default false (backward-compatible; IMS deployments
    /// where the public identity differs from the private auth identity must
    /// leave this off and authorize via the implicit registration set).
    #[serde(default)]
    pub enforce_auth_aor_match: bool,
    /// How many state-change events (`@registrar.on_change`,
    /// `RegistrationChanged`) may wait for a slow consumer before it lags and
    /// is re-told every registered AoR as a snapshot. Default 4096, floor 64.
    pub event_capacity: Option<usize>,
    pub redis: Option<RedisBackendConfig>,
    pub postgres: Option<PostgresBackendConfig>,
    /// Registration liveness — network-initiated deregistration when a UE
    /// vanishes without a SIP de-REGISTER (flow failure on TCP/TLS, idle
    /// IPsec SA on UDP).  Default off.
    #[serde(default)]
    pub liveness: RegistrarLivenessConfig,
    /// RFC 8599 push-notification bindings. Absent (the default): pn-*
    /// Contact URI parameters are opaque, as they always were.
    pub push: Option<RegistrarPushConfig>,
}

/// `registrar.push`: which push notification services this deployment can wake
/// a suspended app through (RFC 8599).
///
/// A binding whose Contact URI carries a listed `pn-provider` is a push
/// binding: it is granted up to `max_expires` (instead of
/// `registrar.max_expires`), its REGISTER is answered with
/// `Feature-Caps: *;+sip.pns="<provider>"`, and when its connection closes it
/// is kept asleep (no flow) instead of being removed, so a controller can push
/// the app and ring it once it registers again. A `pn-provider` that is not
/// listed is refused `555 Push Notification Service Not Supported` (RFC 8599
/// §5.2).
#[derive(Debug, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RegistrarPushConfig {
    /// `pn-provider` values (`apns`, `fcm`, `webpush`, ...): RFC 8599 §4.1.1 tokens.
    pub providers: Vec<String>,
    /// The longest lifetime a push binding is granted, in seconds. Default
    /// 604800 (seven days): an app the OS suspended refreshes rarely.
    #[serde(default = "default_push_max_expires")]
    pub max_expires: u32,
}

fn default_push_max_expires() -> u32 {
    604_800
}

impl RegistrarConfig {
    /// The longest lifetime any binding is granted: `max_expires`, or
    /// `push.max_expires` when that is longer. What a backend key must outlive.
    pub fn longest_binding_secs(&self) -> u32 {
        self.push.as_ref().map_or(self.max_expires, |push| {
            push.max_expires.max(self.max_expires)
        })
    }

    /// The registrar section, checked: no `backend: python`, and a sound
    /// `push` block ([`Self::validate_push`]).
    pub fn validate(&self) -> crate::error::Result<()> {
        if self.backend == RegistrarBackendType::Python {
            return Err(crate::error::SiphonError::Config(
                "registrar.backend: python selects a custom-hook backend that does not exist — \
                 there are no `@registrar.on_save` / `@registrar.on_lookup` hooks, and the \
                 setting silently behaved as `memory`, so registrations were not persisted. \
                 Use \"redis\" or \"postgres\" for shared persistence, or \"memory\" to be \
                 explicit about keeping bindings in-process."
                    .to_string(),
            ));
        }
        self.validate_push()
    }

    /// `registrar.push`, checked: at least one provider, each an RFC 3261 token
    /// (RFC 8599 §4.1.1), and a lifetime no registration could be refused for
    /// as too brief.
    pub fn validate_push(&self) -> crate::error::Result<()> {
        let Some(push) = &self.push else {
            return Ok(());
        };
        let invalid = |reason: String| {
            Err(crate::error::SiphonError::Config(format!(
                "registrar.push: {reason}"
            )))
        };
        if push.providers.is_empty() {
            return invalid("providers is empty; list the pn-provider values to support".into());
        }
        let token = |provider: &str| {
            !provider.is_empty()
                && provider
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-.!%*_+`'~".contains(&byte))
        };
        if let Some(bad) = push.providers.iter().find(|provider| !token(provider)) {
            return invalid(format!("provider {bad:?} is not a token (RFC 8599 §4.1.1)"));
        }
        let min_expires = self.min_expires.unwrap_or(60);
        if push.max_expires < min_expires {
            return invalid(format!(
                "max_expires {} is below registrar.min_expires {min_expires}",
                push.max_expires
            ));
        }
        Ok(())
    }

    /// The state-change channel capacity: `event_capacity`, else
    /// [`crate::registrar::Registrar::DEFAULT_EVENT_CAPACITY`]. The registrar
    /// raises anything below its floor.
    pub fn effective_event_capacity(&self) -> usize {
        self.event_capacity
            .unwrap_or(crate::registrar::Registrar::DEFAULT_EVENT_CAPACITY)
    }
}

impl Default for RegistrarConfig {
    fn default() -> Self {
        Self {
            backend: RegistrarBackendType::Memory,
            default_expires: 3600,
            max_expires: 7200,
            min_expires: None,
            max_contacts: None,
            enforce_auth_aor_match: false,
            event_capacity: None,
            redis: None,
            postgres: None,
            liveness: RegistrarLivenessConfig::default(),
            push: None,
        }
    }
}

/// Registration-liveness configuration (network-initiated deregistration).
///
/// When `enabled`, siphon clears a registration on its own initiative once it
/// detects the UE is gone, instead of waiting for the SIP `Expires` timer
/// (often hours):
///   - **TCP/TLS/WS/WSS**: the binding is removed when its inbound connection
///     closes (peer FIN/RST, read error, idle timeout, or CRLF-keepalive
///     failure) — RFC 5626 §4.2.2 flow failure.
///   - **UDP+IPsec**: an idle binding is detected by polling the kernel XFRM
///     SA inbound use-time; the UE's RFC 6223 keepalive (~every 30 s) keeps
///     the SA warm, so silence beyond `idle_multiplier × keepalive_interval`
///     marks the binding suspect.  A single OPTIONS probe confirms before the
///     binding is deregistered.
#[derive(Debug, Deserialize, Clone)]
#[serde(default)]
pub struct RegistrarLivenessConfig {
    /// Master switch.  Default `false` until the feature is proven in the
    /// field; with it off, siphon behaves exactly as before (Expires-only).
    pub enabled: bool,
    /// Negotiated UE keepalive cadence in seconds (RFC 6223 Flow-Timer / NAT
    /// keepalive).  Used as the base unit for the UDP+IPsec idle window.
    pub keepalive_interval_secs: u32,
    /// Grace multiplier: a UDP+IPsec binding is suspect after
    /// `idle_multiplier × keepalive_interval_secs` of SA silence.  Default 3
    /// (~90 s against a 30 s keepalive) survives a brief radio blip or a
    /// single dropped keepalive without false-deregistering a live UE.
    pub idle_multiplier: u32,
    /// Per-attempt timeout (milliseconds) for the one-shot OPTIONS liveness
    /// probe sent to a suspect UDP+IPsec binding before deregistration.
    /// Default 4000 — long enough to cover one ECM-IDLE paging + reconnect
    /// (an OPTIONS to an idle UE *is* a paging trigger, so the answer can't
    /// arrive until the radio is back up); with 2 attempts that is ~8 s of
    /// patience per sweep before a suspect binding counts as one miss.
    pub probe_timeout_ms: u64,
    /// Consecutive sweeps a suspect binding must fail its OPTIONS probe before
    /// it is deregistered.  Default 2 — a UE mid-wakeup (ECM-IDLE → paging →
    /// reconnect) misses one sweep and answers the next, so it survives; a
    /// genuinely gone UE (reboot / airplane mode) misses every sweep and reaps
    /// after the grace.  Biased toward patience: a lingering vanished binding
    /// is benign (it re-registers or ages out on its own `Expires`), whereas a
    /// false deregistration is a dropped registration + a failed MT call.
    /// Reap latency for a truly-gone UE grows by `miss_threshold ×` the 30 s
    /// sweep interval (~60 s), still far inside any registration `Expires`.
    pub miss_threshold: u32,
    /// What to do once a binding is declared dead.
    pub dereg_mode: LivenessDeregMode,
    /// Under `network_dereg`, how long (milliseconds) a de-registered UE's
    /// IPsec SA pair is kept so the NOTIFY reporting the de-registration
    /// reaches it over the pair (3GPP TS 24.229 clause 5.2.5.2 NOTE 2). The
    /// pair goes as soon as the UE answers a NOTIFY, or once this is over.
    /// Default 4000.
    pub network_dereg_sa_grace_ms: u64,
}

impl Default for RegistrarLivenessConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            keepalive_interval_secs: 30,
            idle_multiplier: 3,
            probe_timeout_ms: 4000,
            miss_threshold: 2,
            dereg_mode: LivenessDeregMode::NetworkDereg,
            network_dereg_sa_grace_ms: 4000,
        }
    }
}

/// How siphon clears a binding once liveness detection declares the UE dead.
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LivenessDeregMode {
    /// Authoritative registrar (S-CSCF / single box): drop the binding locally
    /// and emit the `@registrar.on_change` cascade.  P-CSCF cache: additionally
    /// synthesize a de-REGISTER (`Expires: 0`) on the UE's behalf toward the
    /// S-CSCF so the registrar of record also clears the binding. The same
    /// de-REGISTER goes for a binding a restart dropped because its IPsec
    /// security associations died with the process.
    NetworkDereg,
    /// Drop local state only (binding + IPsec SA) and emit the local
    /// `on_change` event; never synthesize an upstream de-REGISTER.  Use on a
    /// box that is the registrar of record, where the reg-event NOTIFY already
    /// propagates the teardown.
    LocalOnly,
}

#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum RegistrarBackendType {
    Memory,
    Redis,
    Postgres,
    /// Rejected at config load: the `@registrar.on_save` / `@registrar.on_lookup`
    /// hooks this names were never implemented, and selecting it silently
    /// behaved as `Memory`. Kept as a variant so an existing config fails with
    /// an explanation rather than a deserialization error; removed at 2.0.
    Python,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(try_from = "RawRedisBackendConfig")]
pub struct RedisBackendConfig {
    pub target: crate::redis_target::RedisTarget,
    pub urls: Vec<crate::redis_target::RedisTarget>,
    pub shard_count: usize,
    /// Key prefix for all registrar entries (default: "siphon:reg:").
    pub key_prefix: String,
    /// Extra seconds beyond `expires` to retain keys, to avoid race conditions.
    pub ttl_slack_secs: u32,
    /// Key prefix of the presence store's subscriptions, written through to
    /// this same Redis and restored at boot (default: "siphon:presence:").
    /// Kept apart from `key_prefix`, so neither restore walks the other's keys.
    pub presence_key_prefix: String,
    /// Key prefix of the outbound registrations' bindings, written through to
    /// this same Redis so a restarted node can de-register what the process
    /// before it left on a registrar (default: "siphon:registrant:"). Holds no
    /// credential. Kept apart from `key_prefix` for the same reason as
    /// `presence_key_prefix`.
    pub registrant_key_prefix: String,
    /// How long, in milliseconds, a node serves an AoR from its own memory
    /// before reading Redis again (default 1000). This is the bound on how
    /// stale another node's registration, refresh or removal can look.
    /// `0` turns read-through off: lookups read only this process's memory,
    /// loaded at boot and written through (the behaviour before it existed).
    pub read_through_ttl_ms: u64,
    /// Hold `/admin/ready` at 503 until the backend has been connected
    /// (default false). The backend is retried in the background either way;
    /// off, the node takes traffic on memory alone meanwhile.
    pub required_for_readiness: bool,
}

#[derive(Deserialize)]
struct RawRedisBackendConfig {
    #[serde(flatten)]
    pub target: crate::redis_target::TargetFields,
    #[serde(default, deserialize_with = "crate::redis_target::deserialize_shards")]
    pub urls: Vec<crate::redis_target::RedisTarget>,
    #[serde(default)]
    pub shard_count: usize,
    /// Key prefix for all registrar entries (default: "siphon:reg:").
    #[serde(default = "default_redis_key_prefix")]
    pub key_prefix: String,
    /// Extra seconds beyond `expires` to retain keys, to avoid race conditions.
    #[serde(default = "default_ttl_slack")]
    pub ttl_slack_secs: u32,
    /// Key prefix of the presence store's subscriptions, written through to
    /// this same Redis and restored at boot (default: "siphon:presence:").
    /// Kept apart from `key_prefix`, so neither restore walks the other's keys.
    #[serde(default = "default_presence_key_prefix")]
    pub presence_key_prefix: String,
    #[serde(default = "default_registrant_key_prefix")]
    pub registrant_key_prefix: String,
    #[serde(default = "default_read_through_ttl_ms")]
    pub read_through_ttl_ms: u64,
    #[serde(default)]
    pub required_for_readiness: bool,
}

impl TryFrom<RawRedisBackendConfig> for RedisBackendConfig {
    type Error = String;
    fn try_from(raw: RawRedisBackendConfig) -> Result<Self, Self::Error> {
        if raw.urls.len() != raw.shard_count {
            return Err("Redis shard_count must match the number of urls".into());
        }
        // The registrar builds its index by scanning `{key_prefix}*`: a prefix
        // of ours under it would be read as bindings.
        if raw.registrant_key_prefix.is_empty()
            || raw.registrant_key_prefix.starts_with(&raw.key_prefix)
            || raw.key_prefix.starts_with(&raw.registrant_key_prefix)
        {
            return Err(format!(
                "registrar.redis.registrant_key_prefix {:?} must be non-empty and apart from \
                 key_prefix {:?} (neither may begin with the other)",
                raw.registrant_key_prefix, raw.key_prefix
            ));
        }
        // In sharded mode the first shard also hosts iFC and presence data.
        let target = if raw.target.url.is_none() && raw.target.sentinel.is_none() {
            match raw.urls.first() {
                Some(target) => target.clone(),
                None => return Err("Redis requires exactly one of url or sentinel".into()),
            }
        } else {
            raw.target.resolve()?
        };
        Ok(Self {
            target,
            urls: raw.urls,
            shard_count: raw.shard_count,
            key_prefix: raw.key_prefix,
            ttl_slack_secs: raw.ttl_slack_secs,
            presence_key_prefix: raw.presence_key_prefix,
            registrant_key_prefix: raw.registrant_key_prefix,
            read_through_ttl_ms: raw.read_through_ttl_ms,
            required_for_readiness: raw.required_for_readiness,
        })
    }
}

fn default_redis_key_prefix() -> String {
    "siphon:reg:".to_owned()
}

fn default_registrant_key_prefix() -> String {
    crate::registrant::persist::DEFAULT_REGISTRANT_KEY_PREFIX.to_owned()
}

fn default_presence_key_prefix() -> String {
    crate::presence::persist::DEFAULT_PRESENCE_KEY_PREFIX.to_owned()
}

fn default_read_through_ttl_ms() -> u64 {
    1000
}

fn default_ttl_slack() -> u32 {
    30
}

#[derive(Debug, Deserialize, Clone)]
pub struct PostgresBackendConfig {
    pub url: String,
    #[serde(default = "default_postgres_table")]
    pub table: String,
    /// Hold `/admin/ready` at 503 until the backend has been connected
    /// (default false). The backend is retried in the background either way.
    #[serde(default)]
    pub required_for_readiness: bool,
}

fn default_postgres_table() -> String {
    "registrar".to_owned()
}
