//! Npcf_PolicyAuthorization — 5G QoS policy control (TS 29.514).
//!
//! Provides a typed client for creating, updating, and deleting app sessions
//! via the PCF policy authorization API. Used by P-CSCF to request QoS
//! resources for IMS media sessions.

mod pcscf_restoration;
pub use pcscf_restoration::{PcscfRestorationOutcome, PcscfRestorationRequestData};

use crate::sbi::exchange::Capture;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

/// Media sub-component describing an individual IP flow within a media
/// component (TS 29.514 §5.6.2.8). Serialized with the exact 3GPP wire names —
/// `fNum`, `fDescs`, `fStatus`, `flowUsage` — not a `camelCase` of the Rust
/// field names, which the PCF would silently ignore.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediaSubComponent {
    /// Flow number identifying this sub-component within the media component
    /// (`fNum`, required — also the key in the parent `medSubComps` map).
    #[serde(rename = "fNum")]
    pub f_num: u32,
    /// IPFilterRule flow descriptions (`fDescs`, e.g.
    /// "permit in ip from any to 10.0.0.1 20000"; 1–2 entries).
    #[serde(rename = "fDescs", default, skip_serializing_if = "Option::is_none")]
    pub f_descs: Option<Vec<String>>,
    /// Flow status (`fStatus`): "ENABLED", "DISABLED", "ENABLED-UPLINK",
    /// "ENABLED-DOWNLINK", "REMOVED".
    #[serde(rename = "fStatus", default, skip_serializing_if = "Option::is_none")]
    pub f_status: Option<String>,
    /// Flow usage (`flowUsage`): "NO_INFO", "RTCP", "AF_SIGNALLING".
    #[serde(rename = "flowUsage", default, skip_serializing_if = "Option::is_none")]
    pub flow_usage: Option<String>,
}

/// Media component for QoS policy (TS 29.514 §5.6.2.7). Serialized with the
/// exact 3GPP wire names — `medCompN`, `medType`, `fStatus`, `codecs`,
/// `medSubComps`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediaComponent {
    /// Ordinal number identifying this media component (`medCompN`, required —
    /// also the key in the parent `medComponents` map).
    #[serde(rename = "medCompN")]
    pub med_comp_n: u32,
    /// Media type (`medType`): "AUDIO", "VIDEO", "APPLICATION", etc.
    #[serde(rename = "medType")]
    pub med_type: String,
    /// Flow status (`fStatus`): "ENABLED", "DISABLED", "ENABLED-UPLINK",
    /// "ENABLED-DOWNLINK", "REMOVED".
    #[serde(rename = "fStatus")]
    pub f_status: String,
    /// Codec descriptions (`codecs`, SDP per RFC 4566; 1–2 entries).
    #[serde(rename = "codecs", default, skip_serializing_if = "Option::is_none")]
    pub codecs: Option<Vec<String>>,
    /// Media sub-components describing individual IP flows (`medSubComps`), a
    /// map keyed by the sub-component's `fNum` (TS 29.514 §5.6.2.7) — NOT an
    /// array.
    #[serde(
        rename = "medSubComps",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub med_sub_comps: Option<IndexMap<String, MediaSubComponent>>,
}

/// `notifMethod` for an event reported each time it is detected.
const EVENT_DETECTION: &str = "EVENT_DETECTION";

/// One event an AF subscribes to (TS 29.514 `AfEventSubscription`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AfEventSubscription {
    /// Event name (`event`, required), e.g. "FAILED_RESOURCES_ALLOCATION" or
    /// "QOS_NOTIF". A string rather than an enum because `AfEvent` is
    /// extensible.
    pub event: String,
    /// When the PCF reports it (`notifMethod`): "EVENT_DETECTION", "ONE_TIME",
    /// "PERIODIC".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notif_method: Option<String>,
}

/// The events an AF subscribes to and where the PCF posts them (TS 29.514
/// `EventsSubscReqData`, carried as `evSubsc`).
///
/// The PCF posts each notification to `{notifUri}/notify`. `notifUri` is
/// optional in the schema, but without it the PCF has nowhere to post. On
/// modify the member is `EventsSubscReqDataRm`: present replaces the stored
/// subscription and `null` removes it, which is why every `ev_subsc` field is
/// skipped when `None` rather than serialized as `null`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventsSubscReqData {
    /// The subscribed events (`events`, required, at least one).
    pub events: Vec<AfEventSubscription>,
    /// Callback base the PCF appends `/notify` to (`notifUri`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notif_uri: Option<String>,
}

impl EventsSubscReqData {
    /// Subscribe to each of `events` with `notifMethod` `EVENT_DETECTION`,
    /// posted to `notif_uri`.
    pub fn event_detection(events: Vec<String>, notif_uri: Option<String>) -> Self {
        Self {
            events: events
                .into_iter()
                .map(|event| AfEventSubscription {
                    event,
                    notif_method: Some(EVENT_DETECTION.to_string()),
                })
                .collect(),
            notif_uri,
        }
    }
}

/// Request data for an app-session create (TS 29.514 §5.6.2.3,
/// `AppSessionContextReqData`).
///
/// On the wire this is **nested under `ascReqData`** inside the top-level
/// `AppSessionContext` (see [`AppSessionContextBody`]) — the PCF reads
/// `ascReqData.ueIpv4` to match the SM policy, so a flat (un-enveloped) body
/// produces a session that is created but never bound to the UE's bearer.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSessionContextReqData {
    /// Application Function application identifier (`afAppId`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub af_app_id: Option<String>,
    /// Media components describing the session's media flows (`medComponents`),
    /// a map keyed by each component's `medCompN` (TS 29.514 §5.6.2.3) — NOT an
    /// array.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub med_components: Option<IndexMap<String, MediaComponent>>,
    /// Subscription Permanent Identifier (`supi`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supi: Option<String>,
    /// UE IPv4 address (`ueIpv4`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ue_ipv4: Option<String>,
    /// UE IPv6 address (`ueIpv6`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ue_ipv6: Option<String>,
    /// Data Network Name (`dnn`, APN equivalent in 5GC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dnn: Option<String>,
    /// Event subscription (`evSubsc`); the PCF posts events to its
    /// `notifUri` with `/notify` appended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ev_subsc: Option<EventsSubscReqData>,
    /// Callback base (`notifUri`) the PCF posts a termination to, with
    /// `/terminate` appended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notif_uri: Option<String>,
    /// MCPTT identifier (`mcpttId`): the session is an MCPTT one (TS 29.514
    /// clause 4.2.2.19). Needs the `MCPTT` feature in `supp_feat`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcptt_id: Option<String>,
    /// MCVideo identifier (`mcVideoId`): the session is an MCVideo one
    /// (clause 4.2.2.20). Needs the `MCVideo` feature in `supp_feat`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mc_video_id: Option<String>,
    /// Reservation priority of the AF session (`resPrio`, a `ReservPriority`
    /// of clause 5.6.3.4: "PRIO_1" to "PRIO_16"). See [`reserv_priority`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub res_prio: Option<String>,
    /// Supported features (`suppFeat`, the feature negotiation bitmask in
    /// hexadecimal). The attribute is required in `AppSessionContextReqData`,
    /// so it is always sent: `None` goes out as [`NO_OPTIONAL_FEATURES`].
    #[serde(default, serialize_with = "serialize_supp_feat")]
    pub supp_feat: Option<String>,
}

/// `suppFeat` of a client that implements none of the optional features of
/// TS 29.514 clause 5.8.
pub const NO_OPTIONAL_FEATURES: &str = "0";

/// Feature numbers of TS 29.514 table 5.8-1. Feature number 1 is the lowest
/// bit of the `SupportedFeatures` bitmask (TS 29.571 clause 5.2.2).
const FEATURE_NUMBER_MCPTT: u32 = 9;
const FEATURE_NUMBER_MCVIDEO: u32 = 10;

/// `suppFeat` for request data that uses the optional features its members
/// belong to: `MCPTT` for `mcpttId` and `MCVideo` for `mcVideoId`, the
/// applicability table 5.6.2.3-1 gives those two. Clause 5.8: "the NF service
/// consumer shall indicate the optional features the NF service consumer
/// supports ... by including the "suppFeat" attribute". `None` when neither
/// is used, which goes out as [`NO_OPTIONAL_FEATURES`].
///
/// The value is a string of hexadecimal characters with the lowest features
/// last (TS 29.571 clause 5.2.2): "100" for MCPTT, "200" for MCVideo.
pub fn supp_feat_for(mcptt: bool, mc_video: bool) -> Option<String> {
    let bit = |used: bool, number: u32| if used { 1u32 << (number - 1) } else { 0 };
    let features = bit(mcptt, FEATURE_NUMBER_MCPTT) | bit(mc_video, FEATURE_NUMBER_MCVIDEO);
    (features != 0).then(|| format!("{features:X}"))
}

/// The `ReservPriority` (TS 29.514 clause 5.6.3.4) for a reservation
/// priority of 0 to 15, the value an Rx Reservation-Priority AVP carries.
///
/// Both scales run lowest to highest and both start at the value an absent
/// attribute stands for: Rx DEFAULT (0) and N5 "PRIO_1" ("If the "resPrio"
/// attribute is not specified, the requested priority is PRIO_1", clause
/// 4.2.2.2). Clause 5.6.3.4: "The lowest priority shall be indicated with the
/// "PRIO_1" value, the next after the lowest with the "PRIO_2" value, and so
/// on up to the highest priority which shall be indicated with "PRIO_16"."
/// Clause B.13.2 pins the scale to the same Resource-Priority value Rx uses
/// (TS 29.214 clause A.13.2): "PRIO_1 (Resource-Priority header value 0) ...
/// PRIO_16 (Resource-Priority header value 15)". So priority n is PRIO_(n+1).
pub fn reserv_priority(priority: crate::diameter::rx::ReservationPriority) -> String {
    format!("PRIO_{}", u32::from(priority.value()) + 1)
}

/// Whether `value` is a `ReservPriority`: "PRIO_1" to "PRIO_16", written
/// exactly so.
pub fn is_reserv_priority(value: &str) -> bool {
    value
        .strip_prefix("PRIO_")
        .filter(|number| !number.starts_with('0') && !number.starts_with('+'))
        .and_then(|number| number.parse::<u32>().ok())
        .is_some_and(|number| (1..=16).contains(&number))
}

fn serialize_supp_feat<S: serde::Serializer>(
    supp_feat: &Option<String>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(supp_feat.as_deref().unwrap_or(NO_OPTIONAL_FEATURES))
}

/// Top-level POST body for an app-session create (TS 29.514 §5.6.2.2,
/// `AppSessionContext`). The request data is carried under `ascReqData`.
#[derive(Debug, Serialize)]
struct AppSessionContextBody<'a> {
    #[serde(rename = "ascReqData")]
    asc_req_data: &'a AppSessionContextReqData,
}

/// Request data for an app-session modify (TS 29.514
/// `AppSessionContextUpdateData`): the members a PATCH may change, which
/// excludes create-only ones such as `ueIpv4`, `supi` or `notifUri`.
///
/// On the wire this is nested under `ascReqData` inside
/// `AppSessionContextUpdateDataPatch`, the same envelope create uses.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSessionContextUpdateData {
    /// Media components to modify (`medComponents`), a map keyed by each
    /// component's `medCompN`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub med_components: Option<IndexMap<String, MediaComponent>>,
    /// Replacement event subscription (`evSubsc`). `None` leaves the member
    /// out, so the PCF keeps the subscription it holds; it is never sent as
    /// `null`, which would remove it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ev_subsc: Option<EventsSubscReqData>,
    /// MCPTT identifier (`mcpttId`): the modification is the priority
    /// adjustment of an MCPTT session (TS 29.514 clause 4.2.3.19). Left out
    /// when `None`, as every member of a merge patch that is to stay as it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcptt_id: Option<String>,
    /// MCVideo identifier (`mcVideoId`), the same for an MCVideo session
    /// (clause 4.2.3.20).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mc_video_id: Option<String>,
    /// New reservation priority of the AF session (`resPrio`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub res_prio: Option<String>,
}

/// Top-level PATCH body for an app-session modify (TS 29.514
/// `AppSessionContextUpdateDataPatch`), sent as `application/merge-patch+json`.
#[derive(Debug, Serialize)]
struct AppSessionContextUpdateDataPatch<'a> {
    #[serde(rename = "ascReqData")]
    asc_req_data: &'a AppSessionContextUpdateData,
}

// The inbound PCF event notification (TS 29.514 `EventsNotification`) is NOT
// modelled as a typed struct here. It is a large, evolving document
// (`evSubsUri`, `evNotifs`, `qosMonReports`, `succResourcAllocReports`,
// `accessType`, …) and the `@sbi.on_event` handler receives it verbatim as a
// JSON dict — see `server::pcf_notification_body_to_json`. A typed projection
// would silently drop fields the script needs (notably the required
// `evSubsUri` correlation key) and `422` any notification whose inner shape we
// failed to model exactly.

/// Result of a successful app-session create (`201 Created`).
///
/// Per TS 29.514 §4.2.2.2 the assigned `appSessionId` is carried **only** in
/// the `Location` header — not in the response body — so the id is derived from
/// the last path segment of `location`. `location` is the replica-independent
/// resource URI; the script persists it and hands it back on teardown so
/// `update`/`delete` reach the same PCF even from a different siphon replica.
#[derive(Debug, Clone)]
pub struct CreatedAppSession {
    /// PCF-assigned session id (last path segment of the `Location` header).
    pub app_session_id: String,
    /// Whether the create was accepted (`true` on a `2xx`). Finer-grained
    /// per-component authorization, if ever needed, lives in `ascRespData`.
    pub authorized: bool,
    /// Absolute app-session resource URI (`Location` header), if present.
    pub location: Option<String>,
}

/// SBI error type.
#[derive(Debug)]
pub enum SbiError {
    /// Transport-level error (connection refused, timeout, etc.).
    Transport(String),
    /// HTTP error with status code.
    HttpError(u16),
    /// Failed to deserialize the response body.
    Deserialization(String),
}

impl std::fmt::Display for SbiError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport(message) => write!(formatter, "SBI transport error: {message}"),
            Self::HttpError(code) => write!(formatter, "SBI HTTP error: {code}"),
            Self::Deserialization(message) => {
                write!(formatter, "SBI deserialization error: {message}")
            }
        }
    }
}

impl std::error::Error for SbiError {}

/// HTTP header carrying the target NF apiRoot for SCP indirect communication,
/// Model C (TS 29.500 §5.2.3.2.2).
const TARGET_APIROOT_HEADER: &str = "3gpp-Sbi-Target-apiRoot";

/// Npcf client for policy authorization.
pub struct NpcfClient {
    base_url: String,
    client: reqwest::Client,
    communication: crate::sbi::Communication,
    /// Local registry of app-sessions this client created and has not yet
    /// deleted, keyed by app-session id. Drives the
    /// `siphon_sbi_npcf_app_sessions_active` gauge and is the leak surface a
    /// missed `delete_session` shows up in. Complementary to — not a replacement
    /// for — the script's Redis call_id↔session correlation used for HA across
    /// replicas; this one tracks only what *this* process created, for the gauge
    /// and orphan visibility.
    sessions: dashmap::DashMap<String, std::time::Instant>,
}

impl NpcfClient {
    /// Create a new Npcf client pointing at the given base URL (the PCF in
    /// `Direct` mode, the SCP in `Indirect` mode). Defaults to `Direct`.
    pub fn new(base_url: &str, client: reqwest::Client) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client,
            communication: crate::sbi::Communication::Direct,
            sessions: dashmap::DashMap::new(),
        }
    }

    /// Set the SBI communication model. `Indirect` routes via the SCP and emits
    /// the `3gpp-Sbi-Target-apiRoot` header (Model C).
    pub fn with_communication(mut self, communication: crate::sbi::Communication) -> Self {
        self.communication = communication;
        self
    }

    /// Number of app-sessions this client currently tracks (created and not yet
    /// deleted). Backs the `siphon_sbi_npcf_app_sessions_active` gauge and the
    /// per-module leak test.
    pub fn active_app_sessions(&self) -> usize {
        self.sessions.len()
    }

    /// Publish the live app-session count to Prometheus. No-op when metrics are
    /// not initialised (tests / CLI).
    fn publish_session_gauge(&self) {
        if let Some(metrics) = crate::metrics::try_metrics() {
            metrics
                .sbi_npcf_app_sessions_active
                .set(self.sessions.len() as i64);
        }
    }

    /// Create a new app session (POST /npcf-policyauthorization/v1/app-sessions).
    ///
    /// `target` overrides the base URL for this one call — used to address the
    /// N5 transaction at a BSF-discovered PCF (`pcfFqdn`) instead of the
    /// configured SCP/fallback. `None` posts to `self.base_url` (today's
    /// VoLTE-via-SCP path, byte-for-byte unchanged).
    ///
    /// Returns the `Location` header (the absolute resource URI) and the
    /// `appSessionId` derived from it, so the caller can address the same
    /// session on teardown.
    pub async fn create_app_session(
        &self,
        target: Option<&str>,
        request_data: &AppSessionContextReqData,
    ) -> Result<CreatedAppSession, SbiError> {
        self.create_app_session_for_call(target, request_data, None)
            .await
    }

    /// [`create_app_session`](Self::create_app_session) run for the SIP call
    /// `sip_call_id`: when that call is captured, the exchange is written into
    /// its file and the new app session is bound to it, so the update, the
    /// delete and the PCF's notifications follow.
    pub async fn create_app_session_for_call(
        &self,
        target: Option<&str>,
        request_data: &AppSessionContextReqData,
        sip_call_id: Option<&str>,
    ) -> Result<CreatedAppSession, SbiError> {
        // The PCF this session belongs to (the per-call target, else base_url).
        // Used as the apiRoot in Indirect mode and to resolve a relative
        // Location in either mode.
        let target_apiroot = target
            .map(|target| target.trim_end_matches('/'))
            .unwrap_or(&self.base_url);

        let (url, send_target_header) = match self.communication {
            // Direct: POST straight at the target PCF.
            crate::sbi::Communication::Direct => (
                format!("{target_apiroot}/npcf-policyauthorization/v1/app-sessions"),
                false,
            ),
            // Indirect (Model C): POST to the SCP, target carried in the header.
            crate::sbi::Communication::Indirect => (
                format!("{}/npcf-policyauthorization/v1/app-sessions", self.base_url),
                true,
            ),
        };

        // TS 29.514 §5.6.2.2: the request data is nested under `ascReqData`.
        let body = AppSessionContextBody {
            asc_req_data: request_data,
        };
        let mut request = self.client.post(&url).json(&body);
        if send_target_header {
            request = request.header(TARGET_APIROOT_HEADER, target_apiroot);
        }
        let response = self
            .exchange(
                request,
                Capture {
                    sip_call_id,
                    app_session_id: None,
                },
            )
            .await?;

        if !response.status.is_success() {
            return Err(SbiError::HttpError(response.status.as_u16()));
        }

        // The created resource id lives in the Location header only (the 201
        // body is `AppSessionContext` with `ascRespData`, never a flat
        // `{appSessionId,…}`), so we never parse the body. Resolve a relative
        // Location against the target PCF apiRoot (the resource lives on the
        // PCF, not the SCP).
        let location = response
            .headers
            .get(reqwest::header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .map(|location| resolve_location(target_apiroot, location));

        let app_session_id = location
            .as_deref()
            .map(app_session_id_from_location)
            .unwrap_or_default();

        let created = CreatedAppSession {
            app_session_id,
            authorized: true,
            location,
        };
        // Track locally so the active-session gauge reflects the N5 sessions
        // this NF holds; a missed delete then surfaces as gauge growth.
        if !created.app_session_id.is_empty() {
            self.sessions
                .insert(created.app_session_id.clone(), std::time::Instant::now());
            self.publish_session_gauge();
            if let Some(sip_call_id) = sip_call_id {
                crate::pcap_spool::bind_sbi(&created.app_session_id, sip_call_id);
                crate::hep::bind_sbi(&created.app_session_id, sip_call_id);
            }
        }
        Ok(created)
    }

    /// Delete an app session.
    ///
    /// `session_ref` is either a bare app-session id (resolved against
    /// `self.base_url`, the legacy behaviour) or an absolute resource URI
    /// (`http(s)://…`, used verbatim — the replica-independent teardown path).
    ///
    /// Returns `Ok(())` when the session no longer exists on the PCF: it was
    /// deleted (`2xx`) or was already gone (`404`). Both release the local
    /// tracking entry. Any other answer is `Err` and the entry stays.
    pub async fn delete_app_session(&self, session_ref: &str) -> Result<(), SbiError> {
        let (url, target_apiroot) = self.resolve_session_request(session_ref);
        // TS 29.514 §5.6.2.4: the Individual Application Session Context
        // resource supports GET and PATCH only — there is no DELETE. Removal is
        // a custom operation: POST {url}/delete (optional EventsSubscReqData
        // body) returning 204 No Content. The target-apiRoot header still
        // routes the POST to the originating PCF in indirect mode.
        let mut request = self.client.post(format!("{url}/delete"));
        if let Some(ref apiroot) = target_apiroot {
            request = request.header(TARGET_APIROOT_HEADER, apiroot);
        }
        let app_session_id = app_session_id_from_location(session_ref);
        let response = self
            .exchange(
                request,
                Capture {
                    sip_call_id: None,
                    app_session_id: Some(&app_session_id),
                },
            )
            .await?;

        let status = response.status;
        // 404: the Individual Application Session Context does not exist on the
        // PCF. It already removed the session (the usual case after it sent a
        // termination) or another replica deleted it. That is the state a delete
        // asks for, so it releases the local entry like a 204; treating it as a
        // failure would keep every PCF-removed session tracked forever.
        if status == reqwest::StatusCode::NOT_FOUND {
            tracing::debug!(
                session_ref,
                "app session already gone on the PCF (404 on delete)"
            );
        } else if !status.is_success() {
            return Err(SbiError::HttpError(status.as_u16()));
        }
        // Session is gone PCF-side — drop the local tracking entry.
        self.sessions.remove(&app_session_id);
        self.publish_session_gauge();
        Ok(())
    }

    /// Update an app session (PATCH the resource).
    ///
    /// Used for media renegotiation (re-INVITE/UPDATE) to modify QoS.
    /// `session_ref` follows the same id-or-absolute-URI rule as
    /// [`delete_app_session`].
    ///
    /// The modify operation is a JSON merge-patch
    /// (`application/merge-patch+json`) whose body is TS 29.514
    /// `AppSessionContextUpdateDataPatch`: the update data nested under
    /// `ascReqData`, as on create. Returns `Ok(())` on any `2xx`; the response
    /// body (the updated `AppSessionContext`) is not parsed.
    pub async fn update_app_session(
        &self,
        session_ref: &str,
        update_data: &AppSessionContextUpdateData,
    ) -> Result<(), SbiError> {
        let (url, target_apiroot) = self.resolve_session_request(session_ref);
        let patch_body = serde_json::to_vec(&AppSessionContextUpdateDataPatch {
            asc_req_data: update_data,
        })
        .map_err(|error| SbiError::Deserialization(error.to_string()))?;
        let mut request = self
            .client
            .patch(&url)
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/merge-patch+json",
            )
            .body(patch_body);
        if let Some(ref apiroot) = target_apiroot {
            request = request.header(TARGET_APIROOT_HEADER, apiroot);
        }
        let app_session_id = app_session_id_from_location(session_ref);
        let response = self
            .exchange(
                request,
                Capture {
                    sip_call_id: None,
                    app_session_id: Some(&app_session_id),
                },
            )
            .await?;

        if !response.status.is_success() {
            return Err(SbiError::HttpError(response.status.as_u16()));
        }
        Ok(())
    }

    /// Build and run one request through [`exchange`](crate::sbi::exchange).
    async fn exchange(
        &self,
        request: reqwest::RequestBuilder,
        capture: Capture<'_>,
    ) -> Result<crate::sbi::exchange::Answer, SbiError> {
        let request = request
            .build()
            .map_err(|error| SbiError::Transport(error.to_string()))?;
        crate::sbi::exchange::exchange(&self.client, request, capture)
            .await
            .map_err(|error| SbiError::Transport(error.to_string()))
    }

    /// Resolve a session reference to a concrete request URL plus an optional
    /// `3gpp-Sbi-Target-apiRoot` value.
    ///
    /// - `Direct`: absolute references are used verbatim; a bare id is appended
    ///   to `self.base_url`'s app-sessions collection. No target header.
    /// - `Indirect`: send to the SCP (`self.base_url`). An absolute resource
    ///   URI is split into apiRoot (→ header) and path (→ appended to the SCP);
    ///   a bare id targets the SCP collection with no specific PCF.
    fn resolve_session_request(&self, session_ref: &str) -> (String, Option<String>) {
        match self.communication {
            crate::sbi::Communication::Direct => {
                if is_absolute_http_url(session_ref) {
                    (session_ref.to_string(), None)
                } else {
                    (
                        format!(
                            "{}/npcf-policyauthorization/v1/app-sessions/{}",
                            self.base_url, session_ref
                        ),
                        None,
                    )
                }
            }
            crate::sbi::Communication::Indirect => {
                if let Some((apiroot, path)) = apiroot_and_path(session_ref) {
                    (format!("{}{}", self.base_url, path), Some(apiroot))
                } else {
                    (
                        format!(
                            "{}/npcf-policyauthorization/v1/app-sessions/{}",
                            self.base_url, session_ref
                        ),
                        None,
                    )
                }
            }
        }
    }

    /// Get the base URL this client is configured to use.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }
}

/// Whether a string is an absolute `http`/`https` URL.
fn is_absolute_http_url(value: &str) -> bool {
    value.starts_with("http://") || value.starts_with("https://")
}

/// Split an absolute `http(s)` URL into its apiRoot (`{scheme}://{authority}`)
/// and the remaining path (`/...`, empty if none). Returns `None` for a
/// non-absolute reference (a bare id).
fn apiroot_and_path(value: &str) -> Option<(String, String)> {
    let scheme_end = value.find("://")? + 3;
    let (scheme_host, rest) = value.split_at(scheme_end);
    // `rest` is `authority[/path...]`; the apiRoot stops at the first `/`.
    match rest.find('/') {
        Some(slash) => {
            let authority = &rest[..slash];
            let path = &rest[slash..];
            Some((format!("{scheme_host}{authority}"), path.to_string()))
        }
        None => Some((value.to_string(), String::new())),
    }
}

/// Derive the `appSessionId` from a (resolved) app-session resource URI — the
/// last non-empty path segment (TS 29.514 §4.2.2.2:
/// `{apiRoot}/npcf-policyauthorization/v1/app-sessions/{appSessionId}`).
///
/// Also the id-or-absolute-URI normalizer used by the Python binding to echo a
/// bare `app_session_id` back from an `update_session` whose ref may be the
/// absolute `app_session_uri`.
pub(crate) fn app_session_id_from_location(location: &str) -> String {
    location
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_string()
}

/// Resolve a (possibly relative) `Location` header against the base URL the
/// request was sent to. Absolute Locations are returned verbatim.
fn resolve_location(base: &str, location: &str) -> String {
    if is_absolute_http_url(location) {
        location.to_string()
    } else {
        format!(
            "{}/{}",
            base.trim_end_matches('/'),
            location.trim_start_matches('/')
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build the `medComponents` map keyed by each component's `medCompN`,
    /// mirroring what the Python binding does before a create/update.
    fn components_map(components: Vec<MediaComponent>) -> IndexMap<String, MediaComponent> {
        components
            .into_iter()
            .map(|component| (component.med_comp_n.to_string(), component))
            .collect()
    }

    #[test]
    fn media_component_serialization() {
        let media_component = MediaComponent {
            med_comp_n: 1,
            med_type: "AUDIO".to_string(),
            f_status: "ENABLED".to_string(),
            codecs: Some(vec!["PCMU".to_string()]),
            med_sub_comps: None,
        };
        let json = serde_json::to_string(&media_component).unwrap();
        // Exact 3GPP wire names — a `camelCase` of the Rust fields would be
        // silently ignored by the PCF (TS 29.514 §5.6.2.7).
        assert!(json.contains("\"medCompN\":1"), "{json}");
        assert!(json.contains("\"medType\":\"AUDIO\""), "{json}");
        assert!(json.contains("\"fStatus\":\"ENABLED\""), "{json}");
        assert!(json.contains("\"codecs\":[\"PCMU\"]"), "{json}");
        // The pre-spec names must NOT appear.
        assert!(!json.contains("mediaComponentNumber"), "{json}");
        assert!(!json.contains("codecData"), "{json}");
    }

    #[test]
    fn media_component_deserialization() {
        let json = r#"{
            "medCompN": 2,
            "medType": "VIDEO",
            "fStatus": "DISABLED",
            "codecs": null
        }"#;
        let media_component: MediaComponent = serde_json::from_str(json).unwrap();
        assert_eq!(media_component.med_comp_n, 2);
        assert_eq!(media_component.med_type, "VIDEO");
        assert!(media_component.codecs.is_none());
    }

    #[test]
    fn app_session_context_serialization() {
        let request_data = AppSessionContextReqData {
            af_app_id: Some("siphon".to_string()),
            med_components: Some(components_map(vec![MediaComponent {
                med_comp_n: 1,
                med_type: "AUDIO".to_string(),
                f_status: "ENABLED".to_string(),
                codecs: None,
                med_sub_comps: None,
            }])),
            ..Default::default()
        };
        let json = serde_json::to_string(&request_data).unwrap();
        assert!(json.contains("afAppId"));
        assert!(json.contains("medComponents"));
        // The media components are an object keyed by medCompN, not an array.
        assert!(json.contains("\"medComponents\":{\"1\":{"), "{json}");
    }

    /// The headline regression: the POST body MUST nest the request data under
    /// `ascReqData` (TS 29.514 §5.6.2.2). A flat body created a session the PCF
    /// never bound to the UE (ueIpv4 read as null).
    #[test]
    fn create_body_nests_request_data_under_asc_req_data() {
        let request_data = AppSessionContextReqData {
            af_app_id: Some("IMS Services".to_string()),
            ue_ipv4: Some("100.65.0.4".to_string()),
            supi: Some("imsi-001010000000001".to_string()),
            ..Default::default()
        };
        let body = AppSessionContextBody {
            asc_req_data: &request_data,
        };
        let value = serde_json::to_value(&body).unwrap();
        // ueIpv4 lives under ascReqData, not at the top level.
        assert!(value.get("ueIpv4").is_none(), "{value}");
        let asc = value.get("ascReqData").expect("ascReqData envelope");
        assert_eq!(
            asc.get("ueIpv4").and_then(|v| v.as_str()),
            Some("100.65.0.4")
        );
        assert_eq!(
            asc.get("afAppId").and_then(|v| v.as_str()),
            Some("IMS Services")
        );
        assert_eq!(
            asc.get("supi").and_then(|v| v.as_str()),
            Some("imsi-001010000000001")
        );
    }

    #[test]
    fn app_session_id_derived_from_location_path() {
        assert_eq!(
            app_session_id_from_location(
                "http://pcf01:8080/npcf-policyauthorization/v1/app-sessions/sess-abc-123"
            ),
            "sess-abc-123"
        );
        // Trailing slash tolerated.
        assert_eq!(
            app_session_id_from_location("http://pcf01/a/b/sess-xyz/"),
            "sess-xyz"
        );
        // A bare id normalizes to itself (used by update_session echo).
        assert_eq!(app_session_id_from_location("sess-bare"), "sess-bare");
    }

    #[test]
    fn sbi_error_display() {
        let transport_error = SbiError::Transport("connection refused".to_string());
        assert!(transport_error.to_string().contains("connection refused"));

        let http_error = SbiError::HttpError(503);
        assert!(http_error.to_string().contains("503"));

        let deser_error = SbiError::Deserialization("missing field".to_string());
        assert!(deser_error.to_string().contains("missing field"));
    }

    #[test]
    fn npcf_client_base_url_trimmed() {
        let client = NpcfClient::new("https://pcf.5gc.example.com/", reqwest::Client::new());
        assert_eq!(client.base_url(), "https://pcf.5gc.example.com");
    }

    #[test]
    fn npcf_client_base_url_no_trailing_slash() {
        let client = NpcfClient::new("https://pcf.5gc.example.com", reqwest::Client::new());
        assert_eq!(client.base_url(), "https://pcf.5gc.example.com");
    }

    #[test]
    fn app_session_context_with_extended_fields() {
        let mut sub_comps = IndexMap::new();
        sub_comps.insert(
            "1".to_string(),
            MediaSubComponent {
                f_num: 1,
                f_descs: Some(vec!["permit in ip from any to 10.0.0.1 20000".to_string()]),
                f_status: Some("ENABLED".to_string()),
                flow_usage: None,
            },
        );
        let request_data = AppSessionContextReqData {
            af_app_id: Some("siphon".to_string()),
            med_components: Some(components_map(vec![MediaComponent {
                med_comp_n: 1,
                med_type: "AUDIO".to_string(),
                f_status: "ENABLED".to_string(),
                codecs: None,
                med_sub_comps: Some(sub_comps),
            }])),
            supi: Some("imsi-001010000000001".to_string()),
            ue_ipv4: Some("10.0.0.1".to_string()),
            dnn: Some("ims".to_string()),
            ev_subsc: Some(EventsSubscReqData::event_detection(
                vec!["QOS_NOTIF".to_string()],
                Some("http://pcscf:8080/sbi/events".to_string()),
            )),
            notif_uri: Some("http://pcscf:8080/sbi/events".to_string()),
            supp_feat: Some("1".to_string()),
            ..Default::default()
        };
        let json = serde_json::to_string(&request_data).unwrap();
        assert!(json.contains("supi"));
        assert!(json.contains("ueIpv4"));
        assert!(json.contains("dnn"));
        assert!(json.contains("evSubsc"));
        assert!(json.contains("notifUri"));
        assert!(json.contains("medSubComps"));
        assert!(json.contains("fDescs"));
        // medSubComps is a map keyed by fNum.
        assert!(json.contains("\"medSubComps\":{\"1\":{"), "{json}");

        // Roundtrip
        let parsed: AppSessionContextReqData = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.supi.as_deref(), Some("imsi-001010000000001"));
        assert_eq!(parsed.ue_ipv4.as_deref(), Some("10.0.0.1"));
        assert_eq!(parsed.dnn.as_deref(), Some("ims"));
        let components = parsed.med_components.as_ref().unwrap();
        let sub_comps = components["1"].med_sub_comps.as_ref().unwrap();
        assert_eq!(sub_comps["1"].f_num, 1);
    }

    #[test]
    fn app_session_context_minimal_deserialization() {
        // Empty object — every field defaults to None.
        let json = r#"{}"#;
        let request_data: AppSessionContextReqData = serde_json::from_str(json).unwrap();
        assert!(request_data.af_app_id.is_none());
        assert!(request_data.supi.is_none());
        assert!(request_data.ue_ipv4.is_none());
        assert!(request_data.med_components.is_none());
    }

    #[test]
    fn is_absolute_http_url_detects_scheme() {
        assert!(is_absolute_http_url("http://pcf/x"));
        assert!(is_absolute_http_url("https://pcf/x"));
        assert!(!is_absolute_http_url("sess-abc-123"));
        assert!(!is_absolute_http_url(
            "/npcf-policyauthorization/v1/app-sessions/1"
        ));
    }

    #[test]
    fn resolve_session_request_direct_bare_id_against_base() {
        let client = NpcfClient::new("http://scp.local:8080", reqwest::Client::new());
        let (url, target) = client.resolve_session_request("sess-1");
        assert_eq!(
            url,
            "http://scp.local:8080/npcf-policyauthorization/v1/app-sessions/sess-1"
        );
        assert!(target.is_none());
    }

    #[test]
    fn resolve_session_request_direct_absolute_uri_verbatim() {
        let client = NpcfClient::new("http://scp.local:8080", reqwest::Client::new());
        let absolute = "http://pcf01.5gc:8080/npcf-policyauthorization/v1/app-sessions/abc";
        let (url, target) = client.resolve_session_request(absolute);
        assert_eq!(url, absolute);
        assert!(target.is_none());
    }

    #[test]
    fn resolve_session_request_indirect_absolute_splits_apiroot_and_path() {
        let client = NpcfClient::new("http://scp:8080", reqwest::Client::new())
            .with_communication(crate::sbi::Communication::Indirect);
        let absolute = "http://pcf01.5gc:8080/npcf-policyauthorization/v1/app-sessions/abc";
        let (url, target) = client.resolve_session_request(absolute);
        // Sent to the SCP at the resource path; PCF carried in the header.
        assert_eq!(
            url,
            "http://scp:8080/npcf-policyauthorization/v1/app-sessions/abc"
        );
        assert_eq!(target.as_deref(), Some("http://pcf01.5gc:8080"));
    }

    #[test]
    fn apiroot_and_path_splits_correctly() {
        assert_eq!(
            apiroot_and_path("http://pcf01:8080/npcf/v1/x"),
            Some(("http://pcf01:8080".to_string(), "/npcf/v1/x".to_string()))
        );
        assert_eq!(
            apiroot_and_path("https://pcf01/"),
            Some(("https://pcf01".to_string(), "/".to_string()))
        );
        assert_eq!(
            apiroot_and_path("https://pcf01"),
            Some(("https://pcf01".to_string(), String::new()))
        );
        assert_eq!(apiroot_and_path("sess-bare-id"), None);
    }

    #[test]
    fn resolve_location_relative_and_absolute() {
        assert_eq!(
            resolve_location(
                "http://pcf01:8080",
                "/npcf-policyauthorization/v1/app-sessions/x"
            ),
            "http://pcf01:8080/npcf-policyauthorization/v1/app-sessions/x"
        );
        assert_eq!(
            resolve_location("http://pcf01:8080", "http://other/abs/x"),
            "http://other/abs/x"
        );
    }

    /// Spawn an axum router on `127.0.0.1:0` and return its base URL.
    async fn spawn_mock(router: axum::Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        format!("http://{addr}")
    }

    fn create_router() -> axum::Router {
        use axum::routing::post;
        axum::Router::new().route(
            "/npcf-policyauthorization/v1/app-sessions",
            post(|| async {
                (
                    axum::http::StatusCode::CREATED,
                    [(
                        "location",
                        "/npcf-policyauthorization/v1/app-sessions/sess-xyz",
                    )],
                    r#"{"appSessionId": "sess-xyz", "authorized": true}"#,
                )
            }),
        )
    }

    #[tokio::test]
    async fn create_posts_to_target_not_base_url() {
        let _gauge = locked_gauge().await;
        let base = spawn_mock(create_router()).await;
        // Base URL is unroutable; only the per-call target is reachable. If
        // the call ignored `target` it would fail with a transport error.
        let client = NpcfClient::new("http://127.0.0.1:9", reqwest::Client::new());
        let request_data = AppSessionContextReqData {
            af_app_id: Some("IMS Services".to_string()),
            ..Default::default()
        };
        let created = client
            .create_app_session(Some(&base), &request_data)
            .await
            .expect("create against target must succeed");
        // appSessionId derived from the Location header (not the body).
        assert_eq!(created.app_session_id, "sess-xyz");
        assert!(created.authorized);
        // Location resolved against the target base.
        assert_eq!(
            created.location.as_deref(),
            Some(format!("{base}/npcf-policyauthorization/v1/app-sessions/sess-xyz").as_str())
        );
    }

    #[tokio::test]
    async fn create_none_target_posts_to_base_url() {
        let _gauge = locked_gauge().await;
        let base = spawn_mock(create_router()).await;
        let client = NpcfClient::new(&base, reqwest::Client::new());
        let created = client
            .create_app_session(None, &AppSessionContextReqData::default())
            .await
            .expect("create against base must succeed");
        assert!(created.authorized);
        assert_eq!(
            created.location.as_deref(),
            Some(format!("{base}/npcf-policyauthorization/v1/app-sessions/sess-xyz").as_str())
        );
    }

    // --- Indirect communication (SCP, Model C: 3gpp-Sbi-Target-apiRoot) ---

    use std::sync::{Arc, Mutex};

    fn empty_context() -> AppSessionContextReqData {
        AppSessionContextReqData::default()
    }

    /// A create router that records the `3gpp-Sbi-Target-apiRoot` header value
    /// (None when absent) seen on each request.
    fn capturing_create_router(captured: Arc<Mutex<Vec<Option<String>>>>) -> axum::Router {
        use axum::http::HeaderMap;
        use axum::routing::post;
        axum::Router::new().route(
            "/npcf-policyauthorization/v1/app-sessions",
            post(move |headers: HeaderMap| {
                let captured = Arc::clone(&captured);
                async move {
                    let target = headers
                        .get("3gpp-sbi-target-apiroot")
                        .and_then(|value| value.to_str().ok())
                        .map(|value| value.to_string());
                    captured.lock().unwrap().push(target);
                    (
                        axum::http::StatusCode::CREATED,
                        [(
                            "location",
                            "/npcf-policyauthorization/v1/app-sessions/sess-xyz",
                        )],
                        r#"{"appSessionId": "sess-xyz", "authorized": true}"#,
                    )
                }
            }),
        )
    }

    #[tokio::test]
    async fn create_indirect_posts_to_scp_with_target_apiroot_header() {
        let _gauge = locked_gauge().await;
        let captured: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
        let scp = spawn_mock(capturing_create_router(Arc::clone(&captured))).await;
        let client = NpcfClient::new(&scp, reqwest::Client::new())
            .with_communication(crate::sbi::Communication::Indirect);

        let created = client
            // pcf_uri (the per-call target) becomes the target apiRoot header.
            .create_app_session(Some("http://pcf01.5gc:8080"), &empty_context())
            .await
            .expect("indirect create must succeed");

        assert_eq!(created.app_session_id, "sess-xyz");
        // Location resolves against the PCF apiRoot, not the SCP.
        assert_eq!(
            created.location.as_deref(),
            Some("http://pcf01.5gc:8080/npcf-policyauthorization/v1/app-sessions/sess-xyz")
        );
        let captured = captured.lock().unwrap();
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0].as_deref(), Some("http://pcf01.5gc:8080"));
    }

    #[tokio::test]
    async fn create_direct_sends_no_target_apiroot_header() {
        let _gauge = locked_gauge().await;
        let captured: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
        let pcf = spawn_mock(capturing_create_router(Arc::clone(&captured))).await;
        // Direct by default.
        let client = NpcfClient::new(&pcf, reqwest::Client::new());

        client
            .create_app_session(None, &empty_context())
            .await
            .expect("direct create must succeed");

        let captured = captured.lock().unwrap();
        assert_eq!(captured.len(), 1);
        assert!(
            captured[0].is_none(),
            "direct mode must not send 3gpp-Sbi-Target-apiRoot"
        );
    }

    /// TS 29.514 lists `suppFeat` as required in `AppSessionContextReqData`.
    /// The client implements none of the optional features of clause 5.8, so
    /// request data that names none goes out with `"0"`.
    #[test]
    fn create_request_data_always_carries_supp_feat() {
        let value = serde_json::to_value(AppSessionContextReqData::default()).unwrap();
        assert_eq!(value["suppFeat"], "0", "{value}");

        let named = AppSessionContextReqData {
            supp_feat: Some("1".to_string()),
            ..Default::default()
        };
        let value = serde_json::to_value(&named).unwrap();
        assert_eq!(value["suppFeat"], "1", "{value}");
    }

    /// Every member the create body may carry is one TS 29.514 defines for
    /// `AppSessionContextReqData`; `sipCallId` is not among them.
    #[tokio::test]
    async fn create_wire_body_has_supp_feat_and_only_defined_members() {
        let _gauge = locked_gauge().await;
        let captured: Arc<Mutex<Option<serde_json::Value>>> = Arc::new(Mutex::new(None));
        let pcf = spawn_mock(body_capturing_router(Arc::clone(&captured))).await;
        let client = NpcfClient::new(&pcf, reqwest::Client::new());

        let request_data = AppSessionContextReqData {
            af_app_id: Some("IMS Services".to_string()),
            supi: Some("imsi-001010000000001".to_string()),
            ue_ipv4: Some("192.0.2.7".to_string()),
            dnn: Some("ims".to_string()),
            notif_uri: Some(NOTIF_URI.to_string()),
            ..Default::default()
        };
        client
            .create_app_session(None, &request_data)
            .await
            .expect("create must succeed");

        let body = captured.lock().unwrap().clone().expect("captured body");
        assert_eq!(body["ascReqData"]["suppFeat"], "0", "{body}");
        let mut members: Vec<&str> = body["ascReqData"]
            .as_object()
            .expect("ascReqData object")
            .keys()
            .map(String::as_str)
            .collect();
        members.sort_unstable();
        assert_eq!(
            members,
            ["afAppId", "dnn", "notifUri", "supi", "suppFeat", "ueIpv4"],
            "{body}"
        );
    }

    /// `AppSessionContextUpdateData` has no `suppFeat`: features are
    /// negotiated once, at creation.
    #[tokio::test]
    async fn update_wire_body_has_no_supp_feat() {
        let update_data = AppSessionContextUpdateData {
            med_components: Some(components_map(vec![MediaComponent {
                med_comp_n: 1,
                med_type: "AUDIO".to_string(),
                f_status: "ENABLED".to_string(),
                codecs: None,
                med_sub_comps: None,
            }])),
            ..Default::default()
        };
        let (_, body) = capture_update(&update_data).await;
        let members: Vec<&String> = body["ascReqData"]
            .as_object()
            .expect("ascReqData object")
            .keys()
            .collect();
        assert_eq!(members, vec!["medComponents"], "{body}");
    }

    /// `ReservPriority` runs "PRIO_1" (lowest) to "PRIO_16" (highest), clause
    /// 5.6.3.4; reservation priority n of Rx is PRIO_(n+1), clause B.13.2.
    #[test]
    fn reserv_priority_is_one_above_the_rx_value() {
        use crate::diameter::rx::ReservationPriority;
        let of = |value: u8| reserv_priority(ReservationPriority::new(value).unwrap());
        assert_eq!(of(0), "PRIO_1");
        assert_eq!(of(1), "PRIO_2");
        assert_eq!(of(9), "PRIO_10");
        assert_eq!(of(15), "PRIO_16");
        for value in 0..=15 {
            assert!(is_reserv_priority(&of(value)), "{value}");
        }
    }

    #[test]
    fn only_the_sixteen_enumerated_values_are_a_reserv_priority() {
        for value in ["PRIO_1", "PRIO_9", "PRIO_10", "PRIO_16"] {
            assert!(is_reserv_priority(value), "{value}");
        }
        for value in [
            "", "PRIO_", "PRIO_0", "PRIO_17", "PRIO_01", "PRIO_+1", "PRIO_-1", "prio_1", "1",
            "PRIO_1 ", "PRIO_1.0",
        ] {
            assert!(!is_reserv_priority(value), "{value:?}");
        }
    }

    /// Table 5.8-1: MCPTT is feature number 9 and MCVideo 10, so bits 8 and 9
    /// of the bitmask, written in hexadecimal.
    #[test]
    fn supp_feat_names_the_features_of_the_mission_critical_members() {
        assert_eq!(supp_feat_for(false, false), None);
        assert_eq!(supp_feat_for(true, false).as_deref(), Some("100"));
        assert_eq!(supp_feat_for(false, true).as_deref(), Some("200"));
        assert_eq!(supp_feat_for(true, true).as_deref(), Some("300"));
    }

    /// The POST body carries `mcpttId`, `mcVideoId` and `resPrio` under
    /// `ascReqData`, by the names of the TS 29.514 OpenAPI, and `suppFeat`
    /// names the two features.
    #[tokio::test]
    async fn create_wire_body_carries_the_mission_critical_members() {
        let _gauge = locked_gauge().await;
        let captured: Arc<Mutex<Option<serde_json::Value>>> = Arc::new(Mutex::new(None));
        let pcf = spawn_mock(body_capturing_router(Arc::clone(&captured))).await;
        let client = NpcfClient::new(&pcf, reqwest::Client::new());

        let request_data = AppSessionContextReqData {
            notif_uri: Some(NOTIF_URI.to_string()),
            mcptt_id: Some("mcpttp".to_string()),
            mc_video_id: Some("mcpttq".to_string()),
            res_prio: Some("PRIO_16".to_string()),
            supp_feat: supp_feat_for(true, true),
            ..Default::default()
        };
        client
            .create_app_session(None, &request_data)
            .await
            .expect("create must succeed");

        let body = captured.lock().unwrap().clone().expect("captured body");
        assert_eq!(
            body,
            serde_json::json!({
                "ascReqData": {
                    "notifUri": NOTIF_URI,
                    "mcpttId": "mcpttp",
                    "mcVideoId": "mcpttq",
                    "resPrio": "PRIO_16",
                    "suppFeat": "300"
                }
            })
        );
    }

    /// The PATCH body carries them under `ascReqData` too
    /// (`AppSessionContextUpdateData`), and nothing else when nothing else
    /// changes.
    #[tokio::test]
    async fn update_wire_body_carries_the_mission_critical_members() {
        let update_data = AppSessionContextUpdateData {
            mcptt_id: Some("mcpttp".to_string()),
            mc_video_id: Some("mcpttq".to_string()),
            res_prio: Some("PRIO_3".to_string()),
            ..Default::default()
        };
        let (content_type, body) = capture_update(&update_data).await;
        assert_eq!(
            content_type.as_deref(),
            Some("application/merge-patch+json")
        );
        assert_eq!(
            body,
            serde_json::json!({
                "ascReqData": {
                    "mcpttId": "mcpttp",
                    "mcVideoId": "mcpttq",
                    "resPrio": "PRIO_3"
                }
            })
        );
    }

    /// A create router that records the raw request body it received.
    fn body_capturing_router(captured: Arc<Mutex<Option<serde_json::Value>>>) -> axum::Router {
        use axum::routing::post;
        axum::Router::new().route(
            "/npcf-policyauthorization/v1/app-sessions",
            post(move |body: axum::body::Bytes| {
                let captured = Arc::clone(&captured);
                async move {
                    *captured.lock().unwrap() = serde_json::from_slice(&body).ok();
                    (
                        axum::http::StatusCode::CREATED,
                        [(
                            "location",
                            "/npcf-policyauthorization/v1/app-sessions/sess-xyz",
                        )],
                        "",
                    )
                }
            }),
        )
    }

    /// End-to-end: the on-the-wire POST body nests the data under `ascReqData`
    /// (with `ueIpv4` reachable by the PCF) and carries `medComponents` as an
    /// object keyed by `medCompN`. Guards both reported symptoms at once.
    #[tokio::test]
    async fn create_wire_body_has_asc_req_data_and_med_components_map() {
        let _gauge = locked_gauge().await;
        let captured: Arc<Mutex<Option<serde_json::Value>>> = Arc::new(Mutex::new(None));
        let pcf = spawn_mock(body_capturing_router(Arc::clone(&captured))).await;
        let client = NpcfClient::new(&pcf, reqwest::Client::new());

        let request_data = AppSessionContextReqData {
            af_app_id: Some("IMS Services".to_string()),
            ue_ipv4: Some("100.65.0.4".to_string()),
            med_components: Some(components_map(vec![MediaComponent {
                med_comp_n: 1,
                med_type: "AUDIO".to_string(),
                f_status: "ENABLED".to_string(),
                codecs: None,
                med_sub_comps: None,
            }])),
            ..Default::default()
        };
        client
            .create_app_session(None, &request_data)
            .await
            .expect("create must succeed");

        let body = captured.lock().unwrap().clone().expect("captured body");
        let asc = body.get("ascReqData").expect("body must nest ascReqData");
        assert_eq!(
            asc.get("ueIpv4").and_then(|v| v.as_str()),
            Some("100.65.0.4"),
            "ueIpv4 must be reachable under ascReqData: {body}"
        );
        // medComponents must be an object keyed by medCompN, not an array.
        let med = asc.get("medComponents").expect("medComponents present");
        assert!(med.is_object(), "medComponents must be a map: {body}");
        assert_eq!(
            med.get("1")
                .and_then(|c| c.get("medCompN"))
                .and_then(|v| v.as_u64()),
            Some(1),
            "component keyed by medCompN: {body}"
        );
    }

    // --- Event subscription (EventsSubscReqData) ---

    const NOTIF_URI: &str = "http://pcscf.example.com:8080/sbi/events";

    #[test]
    fn event_detection_subscription_serializes_with_wire_names() {
        let subscription = EventsSubscReqData::event_detection(
            vec![
                "FAILED_RESOURCES_ALLOCATION".to_string(),
                "QOS_NOTIF".to_string(),
            ],
            Some(NOTIF_URI.to_string()),
        );
        assert_eq!(
            serde_json::to_value(&subscription).unwrap(),
            serde_json::json!({
                "events": [
                    {"event": "FAILED_RESOURCES_ALLOCATION", "notifMethod": "EVENT_DETECTION"},
                    {"event": "QOS_NOTIF", "notifMethod": "EVENT_DETECTION"}
                ],
                "notifUri": NOTIF_URI
            })
        );

        // No notifUri is left out, never sent as null.
        let without_uri = EventsSubscReqData::event_detection(vec!["QOS_NOTIF".to_string()], None);
        assert_eq!(
            serde_json::to_value(&without_uri).unwrap(),
            serde_json::json!({
                "events": [{"event": "QOS_NOTIF", "notifMethod": "EVENT_DETECTION"}]
            })
        );
    }

    /// The PCF posts `/notify` to `ascReqData.evSubsc.notifUri`, so the
    /// subscription has to arrive as `EventsSubscReqData` (an `events` array plus
    /// `notifUri`), not as a single `{event, notifMethod}`.
    #[tokio::test]
    async fn create_wire_body_carries_the_event_subscription_only_when_given() {
        let _gauge = locked_gauge().await;
        let captured: Arc<Mutex<Option<serde_json::Value>>> = Arc::new(Mutex::new(None));
        let pcf = spawn_mock(body_capturing_router(Arc::clone(&captured))).await;
        let client = NpcfClient::new(&pcf, reqwest::Client::new());

        let subscribed = AppSessionContextReqData {
            ev_subsc: Some(EventsSubscReqData::event_detection(
                vec!["FAILED_RESOURCES_ALLOCATION".to_string()],
                Some(NOTIF_URI.to_string()),
            )),
            notif_uri: Some(NOTIF_URI.to_string()),
            ..Default::default()
        };
        client
            .create_app_session(None, &subscribed)
            .await
            .expect("create must succeed");
        let body = captured.lock().unwrap().clone().expect("captured body");
        assert_eq!(
            body["ascReqData"]["evSubsc"],
            serde_json::json!({
                "events": [
                    {"event": "FAILED_RESOURCES_ALLOCATION", "notifMethod": "EVENT_DETECTION"}
                ],
                "notifUri": NOTIF_URI
            }),
            "{body}"
        );

        let unsubscribed = AppSessionContextReqData {
            notif_uri: Some(NOTIF_URI.to_string()),
            ..Default::default()
        };
        client
            .create_app_session(None, &unsubscribed)
            .await
            .expect("create must succeed");
        let body = captured.lock().unwrap().clone().expect("captured body");
        let request_data = body["ascReqData"].as_object().expect("ascReqData object");
        assert!(!request_data.contains_key("evSubsc"), "{body}");
        assert_eq!(body["ascReqData"]["notifUri"], NOTIF_URI, "{body}");
    }

    // --- Modify (TS 29.514 ModAppSession: PATCH, AppSessionContextUpdateDataPatch) ---

    /// Content type and JSON body of the one PATCH a modify router received.
    type CapturedPatch = Arc<Mutex<Option<(Option<String>, serde_json::Value)>>>;

    /// A present `evSubsc` in the merge patch replaces the subscription; an
    /// absent one leaves it alone. siphon never sends `evSubsc: null`, which
    /// would remove it.
    #[tokio::test]
    async fn update_wire_body_carries_the_event_subscription_only_when_given() {
        let subscribed = AppSessionContextUpdateData {
            ev_subsc: Some(EventsSubscReqData::event_detection(
                vec!["QOS_NOTIF".to_string()],
                None,
            )),
            ..Default::default()
        };
        let (content_type, body) = capture_update(&subscribed).await;
        assert_eq!(
            content_type.as_deref(),
            Some("application/merge-patch+json")
        );
        assert_eq!(
            body["ascReqData"]["evSubsc"],
            serde_json::json!({
                "events": [{"event": "QOS_NOTIF", "notifMethod": "EVENT_DETECTION"}]
            }),
            "{body}"
        );

        let (_, body) = capture_update(&AppSessionContextUpdateData::default()).await;
        let update_data = body["ascReqData"].as_object().expect("ascReqData object");
        assert!(!update_data.contains_key("evSubsc"), "{body}");
    }

    /// A modify router on `.../app-sessions/sess-1` that records the PATCH.
    fn patch_capturing_router(captured: CapturedPatch) -> axum::Router {
        use axum::http::HeaderMap;
        use axum::routing::patch;
        axum::Router::new().route(
            "/npcf-policyauthorization/v1/app-sessions/sess-1",
            patch(move |headers: HeaderMap, body: axum::body::Bytes| {
                let captured = Arc::clone(&captured);
                async move {
                    let content_type = headers
                        .get("content-type")
                        .and_then(|value| value.to_str().ok())
                        .map(|value| value.to_string());
                    let value = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
                    *captured.lock().unwrap() = Some((content_type, value));
                    axum::http::StatusCode::NO_CONTENT
                }
            }),
        )
    }

    /// Send `update_data` as a modify and return what the PCF received.
    async fn capture_update(
        update_data: &AppSessionContextUpdateData,
    ) -> (Option<String>, serde_json::Value) {
        let captured: CapturedPatch = Arc::new(Mutex::new(None));
        let pcf = spawn_mock(patch_capturing_router(Arc::clone(&captured))).await;
        let client = NpcfClient::new(&pcf, reqwest::Client::new());
        client
            .update_app_session("sess-1", update_data)
            .await
            .expect("modify must succeed");
        let received = captured.lock().unwrap().clone();
        received.expect("PATCH captured")
    }

    /// ModAppSession takes an `AppSessionContextUpdateDataPatch`, which carries
    /// the update data under `ascReqData` exactly as create does. A flat body
    /// carries none of the members the PCF reads.
    #[tokio::test]
    async fn update_wire_body_nests_update_data_under_asc_req_data() {
        let update_data = AppSessionContextUpdateData {
            med_components: Some(components_map(vec![MediaComponent {
                med_comp_n: 1,
                med_type: "AUDIO".to_string(),
                f_status: "ENABLED".to_string(),
                codecs: None,
                med_sub_comps: None,
            }])),
            ..Default::default()
        };

        let (content_type, body) = capture_update(&update_data).await;

        assert_eq!(
            content_type.as_deref(),
            Some("application/merge-patch+json")
        );
        let members: Vec<&String> = body.as_object().expect("JSON object").keys().collect();
        assert_eq!(members, vec!["ascReqData"], "{body}");
        assert!(
            body["ascReqData"]["medComponents"]["1"].is_object(),
            "medComponents keyed by medCompN under ascReqData: {body}"
        );
    }

    // --- Delete (TS 29.514 §5.6.2.4: POST {resource}/delete → 204) ---

    /// Serialises every test that writes `siphon_sbi_npcf_app_sessions_active`.
    /// The gauge is process-wide and each client create/delete sets it, so a
    /// test reading it must not interleave with another test's client. Any test
    /// that calls `create_app_session` or `delete_app_session` takes this.
    static APP_SESSION_GAUGE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    async fn locked_gauge() -> tokio::sync::MutexGuard<'static, ()> {
        APP_SESSION_GAUGE.lock().await
    }

    /// The live `siphon_sbi_npcf_app_sessions_active` value.
    fn app_sessions_gauge() -> i64 {
        crate::metrics::try_metrics()
            .expect("metrics initialised")
            .sbi_npcf_app_sessions_active
            .get()
    }

    /// Router for the app-session leak tests: each create mints a unique
    /// app-session id (so the store can grow), and any `.../{id}/delete` answers
    /// `delete_status` — 204 for the spec-correct removal, 404 for a session the
    /// PCF has already removed.
    fn leak_create_delete_router(delete_status: axum::http::StatusCode) -> axum::Router {
        use axum::routing::post;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let counter = Arc::new(AtomicUsize::new(0));
        axum::Router::new()
            .route(
                "/npcf-policyauthorization/v1/app-sessions",
                post(move || {
                    let counter = Arc::clone(&counter);
                    async move {
                        let n = counter.fetch_add(1, Ordering::Relaxed);
                        (
                            axum::http::StatusCode::CREATED,
                            [(
                                "location",
                                format!("/npcf-policyauthorization/v1/app-sessions/sess-{n}"),
                            )],
                            "",
                        )
                    }
                }),
            )
            .route(
                "/npcf-policyauthorization/v1/app-sessions/{id}/delete",
                post(move || async move { delete_status }),
            )
    }

    /// Leak guard for the path an `@sbi.on_terminate` handler takes: the PCF has
    /// already removed the session, so `delete_session(resUri)` is answered 404.
    /// The session is gone either way, so the store and the gauge MUST drain
    /// exactly as on a 204, or every PCF-terminated session strands one entry.
    ///
    /// The client's store starts empty, so its baseline is `len() == 0` and a
    /// published gauge of 0 (the gauge holds the publishing client's `len()`).
    #[tokio::test]
    async fn app_session_store_drains_when_the_delete_finds_the_session_gone() {
        crate::metrics::init().ok();
        let _gauge = locked_gauge().await;
        let base = spawn_mock(leak_create_delete_router(axum::http::StatusCode::NOT_FOUND)).await;
        let client = NpcfClient::new(&base, reqwest::Client::new());
        let request = AppSessionContextReqData::default();
        let baseline = client.active_app_sessions();
        assert_eq!(baseline, 0);

        // Created sessions are tracked and published.
        let mut locations = Vec::new();
        for _ in 0..50 {
            let created = client.create_app_session(None, &request).await.unwrap();
            locations.push(created.location.expect("create returns a Location"));
        }
        assert_eq!(client.active_app_sessions(), baseline + 50);
        assert_eq!(app_sessions_gauge(), (baseline + 50) as i64);

        // A 404 on each delete releases the entry like a 204 would.
        for location in &locations {
            client
                .delete_app_session(location)
                .await
                .expect("a 404 delete means the session is already gone");
        }
        assert_eq!(
            client.active_app_sessions(),
            baseline,
            "store must drain to baseline when the PCF answers 404"
        );
        assert_eq!(app_sessions_gauge(), baseline as i64);

        // Repeated create -> 404-delete cycles stay flat.
        for _ in 0..200 {
            let created = client.create_app_session(None, &request).await.unwrap();
            let location = created.location.expect("create returns a Location");
            client.delete_app_session(&location).await.unwrap();
        }
        assert_eq!(client.active_app_sessions(), baseline);
        assert_eq!(app_sessions_gauge(), baseline as i64);
    }

    /// Only a 404 means "already gone". Any other error answer leaves the
    /// session on the PCF as far as siphon knows, so it stays tracked and the
    /// delete reports the failure.
    #[tokio::test]
    async fn delete_error_other_than_not_found_keeps_the_session_tracked() {
        crate::metrics::init().ok();
        let _gauge = locked_gauge().await;
        let base = spawn_mock(leak_create_delete_router(
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        ))
        .await;
        let client = NpcfClient::new(&base, reqwest::Client::new());
        let created = client
            .create_app_session(None, &AppSessionContextReqData::default())
            .await
            .unwrap();
        let location = created.location.expect("create returns a Location");

        let error = client
            .delete_app_session(&location)
            .await
            .expect_err("a 500 delete is a failure");

        assert!(matches!(error, SbiError::HttpError(500)), "{error}");
        assert_eq!(client.active_app_sessions(), 1);
        assert_eq!(app_sessions_gauge(), 1);
    }

    /// Leak guard for the N5/Npcf app-session registry: `create_session` inserts,
    /// `delete_session` removes, so a full create→delete cycle MUST leave the
    /// store empty. A regression — or a script that misses a delete — surfaces as
    /// growth in `active_app_sessions()` and the
    /// `siphon_sbi_npcf_app_sessions_active` gauge (the stranded early-media Rx/N5
    /// session the P-CSCF guards against). The store IS the leak surface here.
    #[tokio::test]
    async fn app_session_store_drains_on_create_delete() {
        let _gauge = locked_gauge().await;
        let base = spawn_mock(leak_create_delete_router(
            axum::http::StatusCode::NO_CONTENT,
        ))
        .await;
        let client = NpcfClient::new(&base, reqwest::Client::new());
        let request = AppSessionContextReqData::default();

        // Phase 1 — create without deleting: the store must hold every session.
        let mut locations = Vec::new();
        for _ in 0..50 {
            let created = client.create_app_session(None, &request).await.unwrap();
            locations.push(created.location.expect("create returns a Location"));
        }
        assert_eq!(
            client.active_app_sessions(),
            50,
            "every created app-session must be tracked"
        );

        // Phase 2 — delete each: the store must drain back to empty.
        for location in &locations {
            client.delete_app_session(location).await.unwrap();
        }
        assert_eq!(
            client.active_app_sessions(),
            0,
            "store must drain to empty once every session is deleted"
        );

        // Phase 3 — many full create→delete cycles stay flat at zero.
        for _ in 0..200 {
            let created = client.create_app_session(None, &request).await.unwrap();
            let location = created.location.expect("create returns a Location");
            client.delete_app_session(&location).await.unwrap();
        }
        assert_eq!(
            client.active_app_sessions(),
            0,
            "store must not grow across repeated create→delete cycles"
        );
    }

    /// A router that serves ONLY the spec-correct custom delete operation
    /// (`POST .../app-sessions/sess-1/delete` → 204 No Content) and records the
    /// `3gpp-Sbi-Target-apiRoot` header seen on it. The bare resource has no
    /// `DELETE` route, so the pre-fix code (which issued `DELETE {resource}`)
    /// would 404/405 here and the call would error.
    fn delete_router(captured: Arc<Mutex<Vec<Option<String>>>>) -> axum::Router {
        use axum::http::HeaderMap;
        use axum::routing::post;
        axum::Router::new().route(
            "/npcf-policyauthorization/v1/app-sessions/sess-1/delete",
            post(move |headers: HeaderMap| {
                let captured = Arc::clone(&captured);
                async move {
                    let target = headers
                        .get("3gpp-sbi-target-apiroot")
                        .and_then(|value| value.to_str().ok())
                        .map(|value| value.to_string());
                    captured.lock().unwrap().push(target);
                    axum::http::StatusCode::NO_CONTENT
                }
            }),
        )
    }

    #[tokio::test]
    async fn delete_posts_to_delete_subresource_and_accepts_204() {
        let _gauge = locked_gauge().await;
        let captured: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
        let pcf = spawn_mock(delete_router(Arc::clone(&captured))).await;
        let client = NpcfClient::new(&pcf, reqwest::Client::new());

        client
            .delete_app_session("sess-1")
            .await
            .expect("delete via POST {url}/delete must succeed on 204");

        let captured = captured.lock().unwrap();
        assert_eq!(
            captured.len(),
            1,
            "the custom delete operation must be hit exactly once"
        );
        assert!(
            captured[0].is_none(),
            "direct mode must not send 3gpp-Sbi-Target-apiRoot"
        );
    }

    #[tokio::test]
    async fn delete_indirect_sends_target_apiroot_on_delete_subresource() {
        let _gauge = locked_gauge().await;
        let captured: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
        let scp = spawn_mock(delete_router(Arc::clone(&captured))).await;
        let client = NpcfClient::new(&scp, reqwest::Client::new())
            .with_communication(crate::sbi::Communication::Indirect);

        // Absolute app_session_uri at the originating PCF: in indirect mode the
        // path routes through the SCP while the PCF apiRoot rides the
        // target-apiRoot header — on the `/delete` POST, not a DELETE.
        client
            .delete_app_session(
                "http://pcf01.5gc:8080/npcf-policyauthorization/v1/app-sessions/sess-1",
            )
            .await
            .expect("indirect delete must succeed");

        let captured = captured.lock().unwrap();
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0].as_deref(), Some("http://pcf01.5gc:8080"));
    }
}
