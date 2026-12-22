//! Rf Diameter interface per 3GPP TS 32.299.
//!
//! Offline charging for IMS sessions between the CTF (S-CSCF/P-CSCF/AS)
//! and the CDF (Charging Data Function):
//!
//! | Command | Code | Direction | Purpose |
//! |---------|------|-----------|---------|
//! | ACR/ACA | 271 | CTF → CDF | Accounting record (START/INTERIM/STOP/EVENT) |
//!
//! Rf uses the base Diameter accounting application (Acct-Application-Id = 3)
//! with 3GPP IMS-specific AVPs in the Service-Information grouped AVP.

use std::sync::Arc;
use std::time::SystemTime;

use tracing::debug;

use crate::diameter::codec::*;
use crate::diameter::dictionary::{self, avp};
use crate::diameter::peer::DiameterPeer;
use crate::diameter::ro::{ImsChargingData, SmsChargingData, SubscriberId};

// ── Service-Context-Id (TS 32.260 §5.0) ────────────────────────────────

/// Default `Service-Context-Id` for IMS offline charging per TS 32.260
/// (release-agnostic).  Identifies the service category being charged.
pub const SERVICE_CONTEXT_ID_IMS: &str = "32260@3gpp.org";

// ── Termination-Cause (RFC 6733 §8.15) ─────────────────────────────────

/// `Termination-Cause` AVP enumerated values per RFC 6733 §8.15.
/// Required in ACR-STOP records.
pub mod termination_cause {
    pub const DIAMETER_LOGOUT: u32 = 1;
    pub const DIAMETER_SERVICE_NOT_PROVIDED: u32 = 2;
    pub const DIAMETER_BAD_ANSWER: u32 = 3;
    pub const DIAMETER_ADMINISTRATIVE: u32 = 4;
    pub const DIAMETER_LINK_BROKEN: u32 = 5;
    pub const DIAMETER_AUTH_EXPIRED: u32 = 6;
    pub const DIAMETER_USER_MOVED: u32 = 7;
    pub const DIAMETER_SESSION_TIMEOUT: u32 = 8;
}

/// Map a SIP final response code to the IMS-Information `Cause-Code`
/// (TS 32.299 V18.0.0 clause 7.2.35) of the record that response ends.
///
/// Clause 7.2.35 puts successful causes at values <= 0 and failures at >= 1,
/// and "in case of errors where the session has been terminated as a result of
/// a specific known SIP error code, then the SIP error code is also used as the
/// cause code": a 4xx, 5xx or 6xx is its own status, positive (486 Busy Here is
/// 486). A 3xx is listed with the successful causes as `-3xx`. A 2xx ending a
/// session is 0, "Normal end of session". The negated 4xx-6xx this used to
/// send is the pre-Release 8 convention, which a Release 18 CDF reads as a
/// successful cause it does not know.
///
/// Returns `None` for a provisional and for codes outside 100-699.
pub fn sip_status_to_cause_code(status: u16) -> Option<i32> {
    match status {
        200..=299 => Some(0),
        300..=399 => Some(-i32::from(status)),
        400..=699 => Some(i32::from(status)),
        _ => None,
    }
}

// ── Accounting-Record-Type (RFC 6733 §9.8.1) ───────────────────────────

/// Accounting record type per RFC 6733 table 9.8.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum AccountingRecordType {
    EventRecord = 1,
    StartRecord = 2,
    InterimRecord = 3,
    StopRecord = 4,
}

impl AccountingRecordType {
    fn as_u32(self) -> u32 {
        self as u32
    }

    fn label(self) -> &'static str {
        match self {
            AccountingRecordType::EventRecord => "EVENT",
            AccountingRecordType::StartRecord => "START",
            AccountingRecordType::InterimRecord => "INTERIM",
            AccountingRecordType::StopRecord => "STOP",
        }
    }
}

// ── Accounting Answer (parsed) ──────────────────────────────────────────

/// Parsed Accounting-Answer from the CDF.
#[derive(Debug, Clone)]
pub struct AccountingAnswer {
    pub result_code: u32,
    pub record_type: Option<u32>,
    pub record_number: Option<u32>,
    pub session_id: Option<String>,
    /// `Acct-Interim-Interval` (RFC 6733 §8.19) returned by the CDF in
    /// ACA-START.  When present, the CTF must use this value for
    /// subsequent ACR-INTERIM cadence in preference to its local default.
    pub interim_interval: Option<u32>,
}

impl AccountingAnswer {
    pub fn is_success(&self) -> bool {
        self.result_code == dictionary::DIAMETER_SUCCESS
    }
}

fn parse_aca(avps: &serde_json::Value) -> AccountingAnswer {
    AccountingAnswer {
        result_code: avps
            .get("Result-Code")
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32,
        record_type: avps
            .get("Accounting-Record-Type")
            .and_then(|v| v.as_u64())
            .map(|n| n as u32),
        record_number: avps
            .get("Accounting-Record-Number")
            .and_then(|v| v.as_u64())
            .map(|n| n as u32),
        session_id: avps
            .get("Session-Id")
            .and_then(|v| v.as_str())
            .map(String::from),
        interim_interval: avps
            .get("Acct-Interim-Interval")
            .and_then(|v| v.as_u64())
            .map(|n| n as u32),
    }
}

// ── ACR parameters ──────────────────────────────────────────────────────

/// Full set of parameters for an Accounting-Request per TS 32.299 §6.2.2.
pub struct AccountingParams<'a> {
    pub record_type: AccountingRecordType,
    pub record_number: u32,
    pub session_id: Option<&'a str>,
    pub ims_data: Option<&'a ImsChargingData>,
    /// SMS-Information charging data per TS 32.299 §7.2.79.  When set,
    /// emits the `SMS-Information` grouped AVP under
    /// `Service-Information`.  May be combined with `ims_data` when a
    /// record needs both — most call sites use exactly one.
    pub sms_data: Option<&'a SmsChargingData>,

    /// `Event-Timestamp` AVP (RFC 6733 §8.21).  Defaults to the wall-clock
    /// time of `send_acr` when `None`.
    pub event_timestamp: Option<SystemTime>,
    /// `Service-Context-Id` AVP (TS 32.299 §7.2.91).  Defaults to
    /// [`SERVICE_CONTEXT_ID_IMS`] when `None`.
    pub service_context_id: Option<&'a str>,
    /// `User-Name` AVP (RFC 6733 §8.14) — typically a SIP URI / IMPU
    /// identifying the served subscriber.
    pub user_name: Option<&'a str>,
    /// `Subscription-Id` AVP (RFC 4006 §8.46) — **0..n** per TS 32.299
    /// §6.2.2.  Identifies the served party in the form the CDF bills on
    /// (E.164 / IMSI / SIP URI).  Without it a CDR carries no subscriber
    /// identity at all and the collector has to resolve the IMPU against an
    /// HSS after the fact, which only works for locally-provisioned users.
    pub subscription_ids: &'a [SubscriberId],
    /// `Termination-Cause` AVP (RFC 6733 §8.15).  Mandatory in ACR-STOP;
    /// must be `None` for START/INTERIM/EVENT.
    pub termination_cause: Option<u32>,
}

impl<'a> AccountingParams<'a> {
    /// Construct a parameter set with sensible defaults.  Only
    /// `record_type` is required; everything else is optional.
    pub fn new(record_type: AccountingRecordType) -> Self {
        Self {
            record_type,
            record_number: 0,
            session_id: None,
            ims_data: None,
            sms_data: None,
            event_timestamp: None,
            service_context_id: None,
            user_name: None,
            subscription_ids: &[],
            termination_cause: None,
        }
    }
}

// ── ACR encoder ─────────────────────────────────────────────────────────

/// Encode the AVP payload of an Accounting-Request per TS 32.299 §6.2.2.
///
/// Pure function — testable without a live peer.
pub fn encode_acr_payload(
    origin_host: &str,
    origin_realm: &str,
    destination_realm: &str,
    destination_host: Option<&str>,
    session_id: &str,
    params: &AccountingParams<'_>,
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(512);
    payload.extend_from_slice(&encode_avp_utf8(avp::SESSION_ID, session_id));
    payload.extend_from_slice(&encode_avp_utf8(avp::ORIGIN_HOST, origin_host));
    payload.extend_from_slice(&encode_avp_utf8(avp::ORIGIN_REALM, origin_realm));
    payload.extend_from_slice(&encode_avp_utf8(avp::DESTINATION_REALM, destination_realm));
    if let Some(host) = destination_host {
        payload.extend_from_slice(&encode_avp_utf8(avp::DESTINATION_HOST, host));
    }

    // Acct-Application-Id = 3 (Rf uses base accounting, not Vendor-Specific-Application-Id).
    payload.extend_from_slice(&encode_avp_u32(
        avp::ACCT_APPLICATION_ID,
        dictionary::RF_APP_ID,
    ));

    // Service-Context-Id (TS 32.299 §7.2.91) — mandatory for IMS Rf.
    let service_context = params.service_context_id.unwrap_or(SERVICE_CONTEXT_ID_IMS);
    payload.extend_from_slice(&encode_avp_utf8(avp::SERVICE_CONTEXT_ID, service_context));

    payload.extend_from_slice(&encode_avp_u32(
        avp::ACCOUNTING_RECORD_TYPE,
        params.record_type.as_u32(),
    ));
    payload.extend_from_slice(&encode_avp_u32(
        avp::ACCOUNTING_RECORD_NUMBER,
        params.record_number,
    ));

    // User-Name (RFC 6733 §8.14) — IMS uses this to carry the served
    // subscriber's SIP URI / IMPU.
    if let Some(name) = params.user_name {
        payload.extend_from_slice(&encode_avp_utf8(avp::USER_NAME, name));
    }

    // Subscription-Id (RFC 4006 §8.46), 0..n — the served party's billable
    // identity.  Repeated rather than merged so a subscriber addressed by both
    // an IMPU and an E.164 alias lands as two typed AVPs.
    for subscriber in params.subscription_ids {
        payload.extend_from_slice(&subscriber.encode());
    }

    // Event-Timestamp (RFC 6733 §8.21) — required for START/STOP/INTERIM
    // per TS 32.299 §6.2.2.
    let event_ts = params.event_timestamp.unwrap_or_else(SystemTime::now);
    payload.extend_from_slice(&encode_avp_time(avp::EVENT_TIMESTAMP, event_ts));

    // Termination-Cause (RFC 6733 §8.15) — mandatory in ACR-STOP per
    // TS 32.299 §6.2.2.
    if let Some(cause) = params.termination_cause {
        payload.extend_from_slice(&encode_avp_u32(avp::TERMINATION_CAUSE, cause));
    }

    // Service-Information → IMS-Information (shared with Ro) and/or
    // SMS-Information (TS 32.299 §7.2.79).  TS 32.299 §7.2.87 allows at most
    // ONE Service-Information per ACR, so when both are set they nest under a
    // single envelope (IMS-Information on the call tab, SMS-Information on the
    // SMS tab of a CDR collector).
    payload.extend_from_slice(&crate::diameter::ro::encode_service_information(
        params.ims_data,
        params.sms_data,
    ));

    payload
}

// ── ACR sender ──────────────────────────────────────────────────────────

/// Send an Accounting-Request to the CDF.
///
/// Per TS 32.299 §6.3.2, the CTF generates ACRs at session boundaries
/// (START/STOP) and optionally mid-session (INTERIM). EVENT records
/// are used for one-shot transactions (e.g., MESSAGE, REGISTER).
pub async fn send_acr(
    peer: &Arc<DiameterPeer>,
    params: &AccountingParams<'_>,
) -> Result<AccountingAnswer, String> {
    let config = peer.config();
    let hbh = peer.next_hbh();
    let e2e = peer.next_e2e();

    // Use provided session_id for continuity, or generate a new one
    let owned_session;
    let session_id = match params.session_id {
        Some(id) => id,
        None => {
            owned_session = peer.new_session_id();
            &owned_session
        }
    };
    // The call this record is about, by the SIP Call-ID it names
    // (User-Session-Id): a captured call's file gets the session's ACR/ACA.
    if let Some(sip_call_id) = params
        .ims_data
        .and_then(|data| data.user_session_id.as_deref())
    {
        crate::pcap_spool::bind_diameter(session_id, sip_call_id);
    }

    let payload = encode_acr_payload(
        &config.origin_host,
        &config.origin_realm,
        &config.destination_realm,
        config.destination_host.as_deref(),
        session_id,
        params,
    );

    let wire = encode_diameter_message(
        FLAG_REQUEST | FLAG_PROXIABLE,
        dictionary::CMD_ACCOUNTING,
        dictionary::RF_APP_ID,
        hbh,
        e2e,
        &payload,
    );

    // One per accounting request: the answer is what the caller logs, a
    // failure at warning level.
    debug!(
        session = %session_id,
        record_type = %params.record_type.label(),
        record_number = params.record_number,
        "Rf: sending ACR"
    );
    let answer = peer.send_request(wire).await?;

    let mut parsed = parse_aca(&answer.avps);
    // Session-Id continuity (RFC 6733 §9.8): the request Session-Id is
    // authoritative for the whole START→INTERIM→STOP accounting session. If the
    // CDF's ACA omits it, fall back to the request's so the caller can key
    // INTERIM/STOP correctly instead of orphaning the session.
    if parsed.session_id.is_none() {
        parsed.session_id = Some(session_id.to_string());
    }
    Ok(parsed)
}

/// Send ACR-START (begin accounting session).  Record-Number is fixed at 0
/// per RFC 6733 §9.8.3.
pub async fn send_acr_start(
    peer: &Arc<DiameterPeer>,
    user_name: Option<&str>,
    ims_data: Option<&ImsChargingData>,
    sms_data: Option<&SmsChargingData>,
) -> Result<AccountingAnswer, String> {
    let mut params = AccountingParams::new(AccountingRecordType::StartRecord);
    params.user_name = user_name;
    params.ims_data = ims_data;
    params.sms_data = sms_data;
    send_acr(peer, &params).await
}

/// Send ACR-INTERIM (mid-session accounting update).  `record_number` must
/// be a strictly increasing non-zero integer for the same Session-Id per
/// RFC 6733 §9.8.3.
pub async fn send_acr_interim(
    peer: &Arc<DiameterPeer>,
    session_id: &str,
    record_number: u32,
    user_name: Option<&str>,
    ims_data: Option<&ImsChargingData>,
    sms_data: Option<&SmsChargingData>,
) -> Result<AccountingAnswer, String> {
    let mut params = AccountingParams::new(AccountingRecordType::InterimRecord);
    params.record_number = record_number;
    params.session_id = Some(session_id);
    params.user_name = user_name;
    params.ims_data = ims_data;
    params.sms_data = sms_data;
    send_acr(peer, &params).await
}

/// Send ACR-STOP (end accounting session).  `termination_cause` should
/// match the actual termination reason per RFC 6733 §8.15
/// ([`termination_cause::DIAMETER_LOGOUT`] for normal BYE,
/// [`termination_cause::DIAMETER_SESSION_TIMEOUT`] for session-timer
/// expiry, etc.).
pub async fn send_acr_stop(
    peer: &Arc<DiameterPeer>,
    session_id: &str,
    record_number: u32,
    termination_cause: u32,
    user_name: Option<&str>,
    ims_data: Option<&ImsChargingData>,
    sms_data: Option<&SmsChargingData>,
) -> Result<AccountingAnswer, String> {
    let mut params = AccountingParams::new(AccountingRecordType::StopRecord);
    params.record_number = record_number;
    params.session_id = Some(session_id);
    params.user_name = user_name;
    params.ims_data = ims_data;
    params.sms_data = sms_data;
    params.termination_cause = Some(termination_cause);
    send_acr(peer, &params).await
}

/// Send ACR-EVENT (one-shot accounting, e.g., SIP MESSAGE or REGISTER).
/// Record-Number is fixed at 0 per RFC 6733 §9.8.3.
pub async fn send_acr_event(
    peer: &Arc<DiameterPeer>,
    user_name: Option<&str>,
    ims_data: Option<&ImsChargingData>,
    sms_data: Option<&SmsChargingData>,
) -> Result<AccountingAnswer, String> {
    let mut params = AccountingParams::new(AccountingRecordType::EventRecord);
    params.user_name = user_name;
    params.ims_data = ims_data;
    params.sms_data = sms_data;
    send_acr(peer, &params).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diameter::ro::{ImsChargingData, NodeFunctionality, NodeRole};

    // ── Accounting-Record-Type compliance (RFC 6733 §9.8.1) ─────────────

    #[test]
    fn accounting_record_type_rfc6733_values() {
        assert_eq!(AccountingRecordType::EventRecord.as_u32(), 1);
        assert_eq!(AccountingRecordType::StartRecord.as_u32(), 2);
        assert_eq!(AccountingRecordType::InterimRecord.as_u32(), 3);
        assert_eq!(AccountingRecordType::StopRecord.as_u32(), 4);
    }

    #[test]
    fn accounting_record_type_labels() {
        assert_eq!(AccountingRecordType::EventRecord.label(), "EVENT");
        assert_eq!(AccountingRecordType::StartRecord.label(), "START");
        assert_eq!(AccountingRecordType::InterimRecord.label(), "INTERIM");
        assert_eq!(AccountingRecordType::StopRecord.label(), "STOP");
    }

    // ── ACA parsing ────────────────────────────────────────────────────

    #[test]
    fn aca_start_success() {
        let json = serde_json::json!({
            "Result-Code": 2001,
            "Accounting-Record-Type": 2,
            "Accounting-Record-Number": 0,
            "Session-Id": "cdf.ims.mnc001.mcc001.3gppnetwork.org;sess;42"
        });
        let answer = parse_aca(&json);
        assert!(answer.is_success());
        assert_eq!(answer.record_type, Some(2));
        assert_eq!(answer.record_number, Some(0));
        assert_eq!(
            answer.session_id.as_deref(),
            Some("cdf.ims.mnc001.mcc001.3gppnetwork.org;sess;42")
        );
    }

    #[test]
    fn aca_interim_success() {
        let json = serde_json::json!({
            "Result-Code": 2001,
            "Accounting-Record-Type": 3,
            "Accounting-Record-Number": 5
        });
        let answer = parse_aca(&json);
        assert!(answer.is_success());
        assert_eq!(answer.record_type, Some(3));
        assert_eq!(answer.record_number, Some(5));
        assert!(answer.session_id.is_none());
    }

    #[test]
    fn aca_stop_success() {
        let json = serde_json::json!({
            "Result-Code": 2001,
            "Accounting-Record-Type": 4,
            "Accounting-Record-Number": 10
        });
        let answer = parse_aca(&json);
        assert!(answer.is_success());
        assert_eq!(answer.record_type, Some(4));
        assert_eq!(answer.record_number, Some(10));
    }

    #[test]
    fn aca_event_success() {
        let json = serde_json::json!({
            "Result-Code": 2001,
            "Accounting-Record-Type": 1,
            "Accounting-Record-Number": 0
        });
        let answer = parse_aca(&json);
        assert!(answer.is_success());
        assert_eq!(answer.record_type, Some(1));
    }

    #[test]
    fn aca_out_of_space() {
        // DIAMETER_OUT_OF_SPACE (4002) — CDF cannot store more records
        let json = serde_json::json!({
            "Result-Code": 4002,
            "Accounting-Record-Type": 2,
            "Accounting-Record-Number": 0
        });
        let answer = parse_aca(&json);
        assert!(!answer.is_success());
        assert_eq!(answer.result_code, 4002);
    }

    #[test]
    fn aca_unknown_session() {
        // DIAMETER_UNKNOWN_SESSION_ID (5002) — CDF lost the session
        let json = serde_json::json!({
            "Result-Code": 5002,
            "Accounting-Record-Type": 3,
            "Accounting-Record-Number": 3
        });
        let answer = parse_aca(&json);
        assert!(!answer.is_success());
        assert_eq!(answer.result_code, 5002);
    }

    #[test]
    fn aca_minimal_response() {
        let json = serde_json::json!({"Result-Code": 2001});
        let answer = parse_aca(&json);
        assert!(answer.is_success());
        assert!(answer.record_type.is_none());
        assert!(answer.record_number.is_none());
        assert!(answer.session_id.is_none());
    }

    #[test]
    fn aca_missing_result_code_defaults_to_zero() {
        let json = serde_json::json!({});
        let answer = parse_aca(&json);
        assert_eq!(answer.result_code, 0);
        assert!(!answer.is_success());
    }

    // ── IMS charging data shared with Ro ────────────────────────────────

    #[test]
    fn ims_data_invite_originating() {
        let data = ImsChargingData {
            calling_party: vec!["sip:alice@ims.mnc001.mcc001.3gppnetwork.org".into()],
            called_party: Some("sip:bob@ims.mnc001.mcc001.3gppnetwork.org".into()),
            sip_method: Some("INVITE".into()),
            role_of_node: Some(NodeRole::OriginatingRole),
            node_functionality: Some(NodeFunctionality::SCscf),
            ims_charging_identifier: Some("icid-rf-test-001".into()),
            cause_code: Some(0),
            ..Default::default()
        };
        let encoded = data.encode_service_information();
        assert!(!encoded.is_empty());
        // Outer AVP code must be Service-Information (873)
        let code = u32::from_be_bytes([encoded[0], encoded[1], encoded[2], encoded[3]]);
        assert_eq!(code, avp::SERVICE_INFORMATION);
        // Substantial payload with nested IMS-Information
        assert!(encoded.len() > 100);
    }

    #[test]
    fn ims_data_register_event_pcscf() {
        let data = ImsChargingData {
            calling_party: vec!["sip:alice@ims.mnc001.mcc001.3gppnetwork.org".into()],
            sip_method: Some("REGISTER".into()),
            role_of_node: Some(NodeRole::OriginatingRole),
            node_functionality: Some(NodeFunctionality::PCscf),
            ..Default::default()
        };
        let encoded = data.encode_service_information();
        assert!(!encoded.is_empty());
    }

    #[test]
    fn ims_data_minimal_empty() {
        let data = ImsChargingData::default();
        let encoded = data.encode_service_information();
        // Even with no fields, the nested grouped structure is present
        assert!(!encoded.is_empty());
    }

    // ── ACR wire-format roundtrip ──────────────────────────────────────

    /// Helper: build an ACR on the wire for testing (bypasses peer).
    fn build_acr_wire_for_test(
        record_type: AccountingRecordType,
        record_number: u32,
        session_id: &str,
        ims_data: Option<&ImsChargingData>,
    ) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&encode_avp_utf8(avp::SESSION_ID, session_id));
        payload.extend_from_slice(&encode_avp_utf8(
            avp::ORIGIN_HOST,
            "scscf.ims.mnc001.mcc001.3gppnetwork.org",
        ));
        payload.extend_from_slice(&encode_avp_utf8(
            avp::ORIGIN_REALM,
            "ims.mnc001.mcc001.3gppnetwork.org",
        ));
        payload.extend_from_slice(&encode_avp_utf8(
            avp::DESTINATION_REALM,
            "ims.mnc001.mcc001.3gppnetwork.org",
        ));
        payload.extend_from_slice(&encode_avp_u32(
            avp::ACCT_APPLICATION_ID,
            dictionary::RF_APP_ID,
        ));
        payload.extend_from_slice(&encode_avp_u32(
            avp::ACCOUNTING_RECORD_TYPE,
            record_type.as_u32(),
        ));
        payload.extend_from_slice(&encode_avp_u32(
            avp::ACCOUNTING_RECORD_NUMBER,
            record_number,
        ));
        if let Some(ims) = ims_data {
            payload.extend_from_slice(&ims.encode_service_information());
        }
        encode_diameter_message(
            FLAG_REQUEST | FLAG_PROXIABLE,
            dictionary::CMD_ACCOUNTING,
            dictionary::RF_APP_ID,
            1,
            2,
            &payload,
        )
    }

    #[test]
    fn acr_start_wire_roundtrip() {
        let ims = ImsChargingData {
            calling_party: vec!["sip:alice@ims.mnc001.mcc001.3gppnetwork.org".into()],
            called_party: Some("sip:bob@ims.mnc001.mcc001.3gppnetwork.org".into()),
            sip_method: Some("INVITE".into()),
            role_of_node: Some(NodeRole::OriginatingRole),
            node_functionality: Some(NodeFunctionality::SCscf),
            ims_charging_identifier: Some("icid-rf-roundtrip-001".into()),
            ..Default::default()
        };

        let wire = build_acr_wire_for_test(
            AccountingRecordType::StartRecord,
            0,
            "cdf.ims.mnc001.mcc001.3gppnetwork.org;rf;sess;1",
            Some(&ims),
        );
        let decoded = decode_diameter(&wire).unwrap();

        assert!(decoded.is_request);
        assert_eq!(decoded.command_code, dictionary::CMD_ACCOUNTING);
        assert_eq!(decoded.application_id, dictionary::RF_APP_ID);
        assert_eq!(
            decoded.avps.get("Session-Id").and_then(|v| v.as_str()),
            Some("cdf.ims.mnc001.mcc001.3gppnetwork.org;rf;sess;1")
        );
        assert_eq!(
            decoded
                .avps
                .get("Accounting-Record-Type")
                .and_then(|v| v.as_u64()),
            Some(2) // START
        );
        assert_eq!(
            decoded
                .avps
                .get("Accounting-Record-Number")
                .and_then(|v| v.as_u64()),
            Some(0)
        );
        assert_eq!(
            decoded
                .avps
                .get("Acct-Application-Id")
                .and_then(|v| v.as_u64()),
            Some(3) // base accounting
        );

        // Verify nested Service-Information → IMS-Information
        let svc_info = decoded.avps.get("Service-Information").unwrap();
        let ims_info = svc_info.get("IMS-Information").unwrap();
        assert!(ims_info.get("Calling-Party-Address").is_some());
        assert!(ims_info.get("Called-Party-Address").is_some());
        assert!(ims_info.get("IMS-Charging-Identifier").is_some());
    }

    #[test]
    fn acr_interim_wire_roundtrip() {
        let wire = build_acr_wire_for_test(
            AccountingRecordType::InterimRecord,
            3,
            "cdf.ims.mnc001.mcc001.3gppnetwork.org;rf;sess;1",
            None,
        );
        let decoded = decode_diameter(&wire).unwrap();

        assert_eq!(
            decoded
                .avps
                .get("Accounting-Record-Type")
                .and_then(|v| v.as_u64()),
            Some(3) // INTERIM
        );
        assert_eq!(
            decoded
                .avps
                .get("Accounting-Record-Number")
                .and_then(|v| v.as_u64()),
            Some(3)
        );
    }

    #[test]
    fn acr_stop_wire_roundtrip() {
        let wire = build_acr_wire_for_test(
            AccountingRecordType::StopRecord,
            7,
            "cdf.ims.mnc001.mcc001.3gppnetwork.org;rf;sess;1",
            None,
        );
        let decoded = decode_diameter(&wire).unwrap();

        assert_eq!(
            decoded
                .avps
                .get("Accounting-Record-Type")
                .and_then(|v| v.as_u64()),
            Some(4) // STOP
        );
        assert_eq!(
            decoded
                .avps
                .get("Accounting-Record-Number")
                .and_then(|v| v.as_u64()),
            Some(7)
        );
    }

    #[test]
    fn acr_event_wire_roundtrip() {
        let ims = ImsChargingData {
            calling_party: vec!["sip:alice@ims.mnc001.mcc001.3gppnetwork.org".into()],
            called_party: None,
            sip_method: Some("MESSAGE".into()),
            role_of_node: Some(NodeRole::OriginatingRole),
            node_functionality: Some(NodeFunctionality::ApplicationServer),
            ..Default::default()
        };

        let wire = build_acr_wire_for_test(
            AccountingRecordType::EventRecord,
            0,
            "cdf.ims.mnc001.mcc001.3gppnetwork.org;rf;event;1",
            Some(&ims),
        );
        let decoded = decode_diameter(&wire).unwrap();

        assert_eq!(
            decoded
                .avps
                .get("Accounting-Record-Type")
                .and_then(|v| v.as_u64()),
            Some(1) // EVENT
        );
        // Event records use record_number = 0
        assert_eq!(
            decoded
                .avps
                .get("Accounting-Record-Number")
                .and_then(|v| v.as_u64()),
            Some(0)
        );
    }

    #[test]
    fn acr_without_ims_data() {
        // Rf allows ACR without Service-Information (e.g., for non-IMS accounting)
        let wire = build_acr_wire_for_test(
            AccountingRecordType::EventRecord,
            0,
            "cdf.ims.mnc001.mcc001.3gppnetwork.org;rf;bare;1",
            None,
        );
        let decoded = decode_diameter(&wire).unwrap();
        assert!(decoded.avps.get("Service-Information").is_none());
    }

    // ── App ID and command code compliance ──────────────────────────────

    #[test]
    fn rf_app_id_is_base_accounting() {
        // Rf uses Acct-Application-Id = 3, NOT a vendor-specific application
        assert_eq!(dictionary::RF_APP_ID, 3);
    }

    #[test]
    fn rf_command_code_rfc6733() {
        // ACR/ACA uses command code 271 (base Diameter accounting)
        assert_eq!(dictionary::CMD_ACCOUNTING, 271);
    }

    #[test]
    fn rf_command_name_acr() {
        assert_eq!(command_name(271, true), "ACR");
    }

    #[test]
    fn rf_command_name_aca() {
        assert_eq!(command_name(271, false), "ACA");
    }

    #[test]
    fn rf_diameter_success_code() {
        assert_eq!(dictionary::DIAMETER_SUCCESS, 2001);
    }

    // ── Event-Timestamp / Service-Context-Id / User-Name (TS 32.299 §6.2.2) ─

    #[test]
    fn acr_encodes_event_timestamp() {
        use std::time::{Duration, UNIX_EPOCH};
        let event_time = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let mut params = AccountingParams::new(AccountingRecordType::StartRecord);
        params.event_timestamp = Some(event_time);

        let payload = encode_acr_payload(
            "scscf.ims.example.com",
            "example.com",
            "example.com",
            None,
            "sess;1",
            &params,
        );
        let wire = encode_diameter_message(
            FLAG_REQUEST | FLAG_PROXIABLE,
            dictionary::CMD_ACCOUNTING,
            dictionary::RF_APP_ID,
            1,
            2,
            &payload,
        );
        let decoded = decode_diameter(&wire).unwrap();
        assert_eq!(
            decoded.avps.get("Event-Timestamp").and_then(|v| v.as_u64()),
            Some(1_700_000_000)
        );
    }

    #[test]
    fn acr_encodes_service_context_id_default_ims() {
        let params = AccountingParams::new(AccountingRecordType::StartRecord);
        let payload = encode_acr_payload(
            "scscf.example.com",
            "example.com",
            "example.com",
            None,
            "sess;1",
            &params,
        );
        let wire = encode_diameter_message(
            FLAG_REQUEST | FLAG_PROXIABLE,
            dictionary::CMD_ACCOUNTING,
            dictionary::RF_APP_ID,
            1,
            2,
            &payload,
        );
        let decoded = decode_diameter(&wire).unwrap();
        assert_eq!(
            decoded
                .avps
                .get("Service-Context-Id")
                .and_then(|v| v.as_str()),
            Some("32260@3gpp.org")
        );
    }

    #[test]
    fn acr_encodes_service_context_id_override() {
        let mut params = AccountingParams::new(AccountingRecordType::StartRecord);
        params.service_context_id = Some("32274@3gpp.org"); // MMTel SC
        let payload = encode_acr_payload(
            "scscf.example.com",
            "example.com",
            "example.com",
            None,
            "sess;1",
            &params,
        );
        let wire = encode_diameter_message(
            FLAG_REQUEST | FLAG_PROXIABLE,
            dictionary::CMD_ACCOUNTING,
            dictionary::RF_APP_ID,
            1,
            2,
            &payload,
        );
        let decoded = decode_diameter(&wire).unwrap();
        assert_eq!(
            decoded
                .avps
                .get("Service-Context-Id")
                .and_then(|v| v.as_str()),
            Some("32274@3gpp.org")
        );
    }

    #[test]
    fn acr_encodes_user_name_when_set() {
        let mut params = AccountingParams::new(AccountingRecordType::StartRecord);
        params.user_name = Some("sip:alice@ims.mnc001.mcc001.3gppnetwork.org");
        let payload = encode_acr_payload(
            "scscf.example.com",
            "example.com",
            "example.com",
            None,
            "sess;1",
            &params,
        );
        let wire = encode_diameter_message(
            FLAG_REQUEST | FLAG_PROXIABLE,
            dictionary::CMD_ACCOUNTING,
            dictionary::RF_APP_ID,
            1,
            2,
            &payload,
        );
        let decoded = decode_diameter(&wire).unwrap();
        assert_eq!(
            decoded.avps.get("User-Name").and_then(|v| v.as_str()),
            Some("sip:alice@ims.mnc001.mcc001.3gppnetwork.org")
        );
    }

    #[test]
    fn acr_omits_user_name_when_none() {
        let params = AccountingParams::new(AccountingRecordType::StartRecord);
        let payload = encode_acr_payload(
            "scscf.example.com",
            "example.com",
            "example.com",
            None,
            "sess;1",
            &params,
        );
        let wire = encode_diameter_message(
            FLAG_REQUEST | FLAG_PROXIABLE,
            dictionary::CMD_ACCOUNTING,
            dictionary::RF_APP_ID,
            1,
            2,
            &payload,
        );
        let decoded = decode_diameter(&wire).unwrap();
        assert!(decoded.avps.get("User-Name").is_none());
    }

    // ── Termination-Cause (RFC 6733 §8.15, mandatory in ACR-STOP) ────────

    #[test]
    fn acr_stop_encodes_termination_cause_logout() {
        let mut params = AccountingParams::new(AccountingRecordType::StopRecord);
        params.session_id = Some("sess;1");
        params.record_number = 1;
        params.termination_cause = Some(termination_cause::DIAMETER_LOGOUT);
        let payload = encode_acr_payload(
            "scscf.example.com",
            "example.com",
            "example.com",
            None,
            "sess;1",
            &params,
        );
        let wire = encode_diameter_message(
            FLAG_REQUEST | FLAG_PROXIABLE,
            dictionary::CMD_ACCOUNTING,
            dictionary::RF_APP_ID,
            1,
            2,
            &payload,
        );
        let decoded = decode_diameter(&wire).unwrap();
        assert_eq!(
            decoded
                .avps
                .get("Termination-Cause")
                .and_then(|v| v.as_u64()),
            Some(1) // DIAMETER_LOGOUT
        );
    }

    #[test]
    fn acr_stop_encodes_termination_cause_session_timeout() {
        let mut params = AccountingParams::new(AccountingRecordType::StopRecord);
        params.session_id = Some("sess;1");
        params.record_number = 5;
        params.termination_cause = Some(termination_cause::DIAMETER_SESSION_TIMEOUT);
        let payload = encode_acr_payload(
            "scscf.example.com",
            "example.com",
            "example.com",
            None,
            "sess;1",
            &params,
        );
        let wire = encode_diameter_message(
            FLAG_REQUEST | FLAG_PROXIABLE,
            dictionary::CMD_ACCOUNTING,
            dictionary::RF_APP_ID,
            1,
            2,
            &payload,
        );
        let decoded = decode_diameter(&wire).unwrap();
        assert_eq!(
            decoded
                .avps
                .get("Termination-Cause")
                .and_then(|v| v.as_u64()),
            Some(8) // DIAMETER_SESSION_TIMEOUT
        );
    }

    #[test]
    fn acr_start_omits_termination_cause() {
        let params = AccountingParams::new(AccountingRecordType::StartRecord);
        let payload = encode_acr_payload(
            "scscf.example.com",
            "example.com",
            "example.com",
            None,
            "sess;1",
            &params,
        );
        let wire = encode_diameter_message(
            FLAG_REQUEST | FLAG_PROXIABLE,
            dictionary::CMD_ACCOUNTING,
            dictionary::RF_APP_ID,
            1,
            2,
            &payload,
        );
        let decoded = decode_diameter(&wire).unwrap();
        assert!(
            decoded.avps.get("Termination-Cause").is_none(),
            "Termination-Cause must NOT be present in ACR-START per TS 32.299 §6.2.2"
        );
    }

    #[test]
    fn termination_cause_constants_match_rfc6733() {
        // RFC 6733 §8.15 Termination-Cause enumerated values
        assert_eq!(termination_cause::DIAMETER_LOGOUT, 1);
        assert_eq!(termination_cause::DIAMETER_SERVICE_NOT_PROVIDED, 2);
        assert_eq!(termination_cause::DIAMETER_BAD_ANSWER, 3);
        assert_eq!(termination_cause::DIAMETER_ADMINISTRATIVE, 4);
        assert_eq!(termination_cause::DIAMETER_LINK_BROKEN, 5);
        assert_eq!(termination_cause::DIAMETER_AUTH_EXPIRED, 6);
        assert_eq!(termination_cause::DIAMETER_USER_MOVED, 7);
        assert_eq!(termination_cause::DIAMETER_SESSION_TIMEOUT, 8);
    }

    // ── Acct-Interim-Interval round-trip (RFC 6733 §8.19) ────────────────

    #[test]
    fn aca_with_interim_interval_returned_by_cdf() {
        let json = serde_json::json!({
            "Result-Code": 2001,
            "Accounting-Record-Type": 2,
            "Accounting-Record-Number": 0,
            "Acct-Interim-Interval": 600,
        });
        let answer = parse_aca(&json);
        assert!(answer.is_success());
        assert_eq!(answer.interim_interval, Some(600));
    }

    #[test]
    fn aca_without_interim_interval_is_none() {
        let json = serde_json::json!({
            "Result-Code": 2001,
            "Accounting-Record-Type": 2,
        });
        let answer = parse_aca(&json);
        assert!(answer.interim_interval.is_none());
    }

    // ── SIP → Diameter Cause-Code mapping (TS 32.299 §5.2.5) ─────────────

    #[test]
    fn sip_status_to_cause_code_2xx_is_zero() {
        assert_eq!(sip_status_to_cause_code(200), Some(0));
        assert_eq!(sip_status_to_cause_code(202), Some(0));
    }

    #[test]
    fn sip_status_to_cause_code_4xx_is_the_positive_status() {
        // TS 32.299 V18.0.0 clause 7.2.35: failures are >= 1, the SIP error
        // code itself.
        assert_eq!(sip_status_to_cause_code(486), Some(486));
        assert_eq!(sip_status_to_cause_code(404), Some(404));
        assert_eq!(sip_status_to_cause_code(487), Some(487));
        assert_eq!(sip_status_to_cause_code(408), Some(408));
    }

    #[test]
    fn sip_status_to_cause_code_5xx_6xx_is_the_positive_status() {
        assert_eq!(sip_status_to_cause_code(503), Some(503));
        assert_eq!(sip_status_to_cause_code(603), Some(603));
    }

    #[test]
    fn sip_status_to_cause_code_3xx_is_negative() {
        // Clause 7.2.35 lists "-3xx 3xx Redirection" with the successful causes.
        assert_eq!(sip_status_to_cause_code(302), Some(-302));
        assert_eq!(sip_status_to_cause_code(380), Some(-380));
    }

    #[test]
    fn sip_status_to_cause_code_provisional_is_none() {
        assert_eq!(sip_status_to_cause_code(180), None);
        assert_eq!(sip_status_to_cause_code(100), None);
    }

    #[test]
    fn sip_status_to_cause_code_out_of_range_is_none() {
        assert_eq!(sip_status_to_cause_code(99), None);
        assert_eq!(sip_status_to_cause_code(700), None);
    }

    // ── Service-Context-Id constant (TS 32.260 §5.0) ──────────────────────

    #[test]
    fn service_context_id_ims_constant() {
        assert_eq!(SERVICE_CONTEXT_ID_IMS, "32260@3gpp.org");
    }

    // ── SMS-Information ACR wire-format (TS 32.299 §7.2.79) ──────────────

    #[test]
    fn acr_event_carries_sms_information() {
        let sms = SmsChargingData {
            originator_address: Some("0015551234001".into()),
            recipient_address: Some("0015551234002".into()),
            sm_message_type: Some(0), // SUBMISSION
            sms_node: Some(1),        // IP-SM-GW
            sms_result: Some(0),      // Success
            originating_ioi: Some("orig.example.com".into()),
            terminating_ioi: Some("term.example.com".into()),
            ..Default::default()
        };
        let mut params = AccountingParams::new(AccountingRecordType::EventRecord);
        params.sms_data = Some(&sms);

        let payload = encode_acr_payload(
            "ipsmgw.example.com",
            "example.com",
            "example.com",
            None,
            "cdf;sms;event;1",
            &params,
        );
        let wire = encode_diameter_message(
            FLAG_REQUEST | FLAG_PROXIABLE,
            dictionary::CMD_ACCOUNTING,
            dictionary::RF_APP_ID,
            1,
            2,
            &payload,
        );
        let decoded = decode_diameter(&wire).unwrap();

        // Service-Information must contain SMS-Information (not IMS-Information)
        let svc_info = decoded
            .avps
            .get("Service-Information")
            .expect("Service-Information present");
        let sms_info = svc_info
            .get("SMS-Information")
            .expect("SMS-Information emitted");
        assert!(
            svc_info.get("IMS-Information").is_none(),
            "pure SMS record must NOT also carry IMS-Information"
        );

        // Calling/called party reach the wire
        let orig_addr = sms_info
            .get("Originator-Received-Address")
            .expect("Originator-Received-Address");
        assert_eq!(
            orig_addr.get("Address-Data").and_then(|v| v.as_str()),
            Some("0015551234001")
        );
        let recip_addr = sms_info
            .get("Recipient-Info")
            .and_then(|r| r.get("Recipient-Address"))
            .expect("Recipient-Address inside Recipient-Info");
        assert_eq!(
            recip_addr.get("Address-Data").and_then(|v| v.as_str()),
            Some("0015551234002")
        );
        assert_eq!(
            sms_info.get("SM-Message-Type").and_then(|v| v.as_u64()),
            Some(0)
        );
        assert_eq!(sms_info.get("SMS-Node").and_then(|v| v.as_u64()), Some(1));
        assert_eq!(sms_info.get("SMS-Result").and_then(|v| v.as_u64()), Some(0));
    }

    #[test]
    fn acr_can_carry_both_ims_and_sms() {
        // Hybrid record — when both ims_data and sms_data are set the encoder
        // nests IMS-Information and SMS-Information under a SINGLE
        // Service-Information envelope (TS 32.299 §7.2.87 permits at most one),
        // so a CDR collector surfaces both tabs from one record.
        let ims = ImsChargingData {
            sip_method: Some("MESSAGE".into()),
            node_functionality: Some(NodeFunctionality::ApplicationServer),
            cause_code: Some(0),
            ..Default::default()
        };
        let sms = SmsChargingData {
            originator_address: Some("0015551234001".into()),
            recipient_address: Some("0015551234002".into()),
            sm_message_type: Some(0),
            ..Default::default()
        };
        let mut params = AccountingParams::new(AccountingRecordType::EventRecord);
        params.ims_data = Some(&ims);
        params.sms_data = Some(&sms);

        let payload = encode_acr_payload(
            "ipsmgw.example.com",
            "example.com",
            "example.com",
            None,
            "cdf;hybrid;event;1",
            &params,
        );
        let wire = encode_diameter_message(
            FLAG_REQUEST | FLAG_PROXIABLE,
            dictionary::CMD_ACCOUNTING,
            dictionary::RF_APP_ID,
            1,
            2,
            &payload,
        );
        let decoded = decode_diameter(&wire).unwrap();

        // Exactly one Service-Information, carrying BOTH IMS-Information and
        // SMS-Information as sub-groups (not two separate envelopes).
        let svc = decoded
            .avps
            .get("Service-Information")
            .expect("Service-Information present");
        assert!(
            !svc.is_array(),
            "must be a single Service-Information, not an array of envelopes"
        );
        assert!(
            svc.get("IMS-Information").is_some(),
            "IMS-Information must nest under the single Service-Information"
        );
        assert!(
            svc.get("SMS-Information").is_some(),
            "SMS-Information must nest under the single Service-Information"
        );
    }

    // ── Wire-level AVP cardinality (TS 32.299 §6.2.2) ───────────────────
    //
    // These walk the encoded bytes rather than `decode_diameter`, whose JSON
    // view keys AVPs by name and so collapses a repeated AVP to whichever
    // occurrence it saw last — exactly the property under test here.

    struct WireAvp<'a> {
        code: u32,
        data: &'a [u8],
    }

    /// Split one run of encoded AVPs into (code, payload) pairs, skipping the
    /// vendor-id word when the V bit is set and honouring the 4-octet padding
    /// (RFC 6733 §4.1).
    fn split_avps(buf: &[u8]) -> Vec<WireAvp<'_>> {
        let mut out = Vec::new();
        let mut offset = 0usize;
        while offset + 8 <= buf.len() {
            let code = u32::from_be_bytes([
                buf[offset],
                buf[offset + 1],
                buf[offset + 2],
                buf[offset + 3],
            ]);
            let flags = buf[offset + 4];
            let length =
                u32::from_be_bytes([0, buf[offset + 5], buf[offset + 6], buf[offset + 7]]) as usize;
            if length < 8 || offset + length > buf.len() {
                break;
            }
            let header = if flags & 0x80 != 0 { 12 } else { 8 };
            out.push(WireAvp {
                code,
                data: &buf[offset + header..offset + length],
            });
            offset += length.div_ceil(4) * 4;
        }
        out
    }

    fn avps_with_code(buf: &[u8], code: u32) -> Vec<&[u8]> {
        split_avps(buf)
            .into_iter()
            .filter(|avp| avp.code == code)
            .map(|avp| avp.data)
            .collect()
    }

    fn first_avp(buf: &[u8], code: u32) -> Option<&[u8]> {
        avps_with_code(buf, code).into_iter().next()
    }

    /// Descend Service-Information (873) → IMS-Information (876).
    fn ims_information(payload: &[u8]) -> &[u8] {
        let service_info = first_avp(payload, avp::SERVICE_INFORMATION)
            .expect("Service-Information must be present");
        first_avp(service_info, avp::IMS_INFORMATION).expect("IMS-Information must be present")
    }

    fn utf8(data: &[u8]) -> String {
        String::from_utf8(data.to_vec()).expect("UTF8String AVP")
    }

    fn diameter_time(data: &[u8]) -> u64 {
        let secs = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as u64;
        secs - crate::diameter::codec::NTP_UNIX_EPOCH_OFFSET
    }

    fn unix_secs(time: SystemTime) -> u64 {
        time.duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn encode_for_test(params: &AccountingParams<'_>) -> Vec<u8> {
        encode_acr_payload(
            "scscf.ims.mnc001.mcc001.3gppnetwork.org",
            "ims.mnc001.mcc001.3gppnetwork.org",
            "ims.mnc001.mcc001.3gppnetwork.org",
            None,
            "scscf.ims.mnc001.mcc001.3gppnetwork.org;1;1",
            params,
        )
    }

    /// Known answer for Access-Network-Information (TS 32.299, AVP 1263,
    /// vendor 10415, OctetString holding one P-Access-Network-Info
    /// access-net-spec). The header bytes are written out by hand from RFC 6733
    /// section 4.1 rather than produced by the encoder under test:
    ///
    /// ```text
    /// 00 00 04 EF   AVP code 1263
    /// C0            flags: V (vendor-specific) + M (mandatory)
    /// 00 00 40      AVP length 64 = 12 header + 52 data
    /// 00 00 28 AF   Vendor-Id 10415 (3GPP)
    /// ```
    #[test]
    fn access_network_information_avp_known_answer() {
        const VALUE: &str = "3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=0010100010000101";
        let ims = ImsChargingData {
            access_network_information: vec![VALUE.to_string()],
            ..Default::default()
        };

        let mut expected = vec![
            0x00, 0x00, 0x04, 0xEF, 0xC0, 0x00, 0x00, 0x40, 0x00, 0x00, 0x28, 0xAF,
        ];
        expected.extend_from_slice(VALUE.as_bytes());
        assert_eq!(expected.len(), 64);

        // The IMS-Information grouped AVP holds exactly this one member.
        let ims_information_avp = ims.encode_ims_information_avp();
        assert_eq!(&ims_information_avp[12..], expected.as_slice());
        // And its own header: code 876, V+M, length 12 + 64, vendor 10415.
        assert_eq!(
            &ims_information_avp[..12],
            &[0x00, 0x00, 0x03, 0x6C, 0xC0, 0x00, 0x00, 0x4C, 0x00, 0x00, 0x28, 0xAF]
        );
    }

    /// A value whose length is not a multiple of four is padded with zero
    /// octets that the AVP length does not count (RFC 6733 section 4.1).
    #[test]
    fn access_network_information_avp_is_padded_to_a_word_boundary() {
        let ims = ImsChargingData {
            access_network_information: vec!["IEEE-802.11".to_string()],
            ..Default::default()
        };
        let ims_information_avp = ims.encode_ims_information_avp();
        assert_eq!(
            &ims_information_avp[12..],
            &[
                0x00, 0x00, 0x04, 0xEF, 0xC0, 0x00, 0x00, 0x17, 0x00, 0x00, 0x28,
                0xAF, // header
                b'I', b'E', b'E', b'E', b'-', b'8', b'0', b'2', b'.', b'1', b'1', // 11 octets
                0x00, // 1 octet of padding
            ]
        );
    }

    /// One AVP per access-net-spec, in order, inside IMS-Information and after
    /// Cause-Code, in an ACR built the way the service builds one.
    #[test]
    fn acr_carries_one_access_network_information_per_spec() {
        let ims = ImsChargingData {
            sip_method: Some("INVITE".into()),
            cause_code: Some(0),
            access_network_information: vec![
                "3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=0010100010000101".into(),
                "3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=0010100010000101;network-provided".into(),
            ],
            ..Default::default()
        };
        let mut params = AccountingParams::new(AccountingRecordType::EventRecord);
        params.ims_data = Some(&ims);
        let payload = encode_for_test(&params);

        let ims_info = ims_information(&payload);
        let values: Vec<String> = avps_with_code(ims_info, avp::ACCESS_NETWORK_INFORMATION)
            .into_iter()
            .map(utf8)
            .collect();
        assert_eq!(
            values,
            vec![
                "3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=0010100010000101",
                "3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=0010100010000101;network-provided",
            ]
        );

        let codes: Vec<u32> = split_avps(ims_info).iter().map(|avp| avp.code).collect();
        let cause_code_at = codes.iter().position(|code| *code == avp::CAUSE_CODE);
        let first_access_network_at = codes
            .iter()
            .position(|code| *code == avp::ACCESS_NETWORK_INFORMATION);
        assert!(cause_code_at.is_some() && cause_code_at < first_access_network_at);

        // Not at the top level of the ACR, and not directly under
        // Service-Information: only inside IMS-Information.
        assert!(avps_with_code(&payload, avp::ACCESS_NETWORK_INFORMATION).is_empty());
        let service_info = first_avp(&payload, avp::SERVICE_INFORMATION).unwrap();
        assert!(avps_with_code(service_info, avp::ACCESS_NETWORK_INFORMATION).is_empty());
    }

    #[test]
    fn acr_without_access_network_information_emits_none() {
        let ims = ImsChargingData {
            sip_method: Some("INVITE".into()),
            ..Default::default()
        };
        let mut params = AccountingParams::new(AccountingRecordType::EventRecord);
        params.ims_data = Some(&ims);
        let payload = encode_for_test(&params);
        assert!(
            avps_with_code(ims_information(&payload), avp::ACCESS_NETWORK_INFORMATION).is_empty()
        );
    }

    #[test]
    fn access_network_information_is_in_the_dictionary_as_a_3gpp_octet_string() {
        let definition = dictionary::lookup_avp(1263, dictionary::VENDOR_3GPP)
            .expect("Access-Network-Information is in the dictionary");
        assert_eq!(definition.name, "Access-Network-Information");
        assert_eq!(definition.data_type, dictionary::AvpType::OctetString);
        assert_eq!(avp::ACCESS_NETWORK_INFORMATION, 1263);
    }

    /// A P-Asserted-Identity asserting an IMPU, its tel alias and the
    /// IMSI-derived IMPU must produce three Calling-Party-Address AVPs — not
    /// one AVP holding the raw header line.
    #[test]
    fn calling_party_address_repeats_once_per_identity() {
        let ims = ImsChargingData {
            calling_party: vec![
                "sip:3001@ims.mnc001.mcc001.3gppnetwork.org".into(),
                "tel:3001".into(),
                "sip:001010000000001@ims.mnc001.mcc001.3gppnetwork.org".into(),
            ],
            called_party: Some("sip:3002@ims.mnc001.mcc001.3gppnetwork.org".into()),
            ..Default::default()
        };
        let mut params = AccountingParams::new(AccountingRecordType::StartRecord);
        params.ims_data = Some(&ims);
        let payload = encode_for_test(&params);

        let addresses: Vec<String> =
            avps_with_code(ims_information(&payload), avp::CALLING_PARTY_ADDRESS)
                .into_iter()
                .map(utf8)
                .collect();
        assert_eq!(
            addresses,
            vec![
                "sip:3001@ims.mnc001.mcc001.3gppnetwork.org".to_string(),
                "tel:3001".to_string(),
                "sip:001010000000001@ims.mnc001.mcc001.3gppnetwork.org".to_string(),
            ]
        );
        for address in &addresses {
            assert!(
                !address.contains(','),
                "identities must not be concatenated: {address}"
            );
        }
    }

    /// Subscription-Id is what the CDF bills on; without it every CDR lands
    /// with an empty subscriber and the collector has to resolve the IMPU
    /// out-of-band.
    #[test]
    fn subscription_id_emitted_once_per_served_identity_and_typed_by_scheme() {
        let subscribers = [
            SubscriberId::sip_uri("sip:3001@ims.mnc001.mcc001.3gppnetwork.org"),
            SubscriberId::msisdn("+31612345678"),
            SubscriberId::imsi("001010000000001"),
        ];
        let mut params = AccountingParams::new(AccountingRecordType::StartRecord);
        params.subscription_ids = &subscribers;
        let payload = encode_for_test(&params);

        let ids = avps_with_code(&payload, avp::SUBSCRIPTION_ID);
        assert_eq!(ids.len(), 3, "Subscription-Id is 0..n, one per identity");

        let decoded: Vec<(u64, String)> = ids
            .iter()
            .map(|group| {
                let kind = first_avp(group, avp::SUBSCRIPTION_ID_TYPE)
                    .map(|d| u32::from_be_bytes([d[0], d[1], d[2], d[3]]) as u64)
                    .expect("Subscription-Id-Type");
                let data = first_avp(group, avp::SUBSCRIPTION_ID_DATA)
                    .map(utf8)
                    .expect("Subscription-Id-Data");
                (kind, data)
            })
            .collect();
        assert_eq!(
            decoded,
            vec![
                (2, "sip:3001@ims.mnc001.mcc001.3gppnetwork.org".to_string()), // END_USER_SIP_URI
                (0, "+31612345678".to_string()),                               // END_USER_E164
                (1, "001010000000001".to_string()),                            // END_USER_IMSI
            ]
        );
    }

    #[test]
    fn acr_without_subscription_ids_emits_none() {
        let params = AccountingParams::new(AccountingRecordType::StartRecord);
        let payload = encode_for_test(&params);
        assert!(avps_with_code(&payload, avp::SUBSCRIPTION_ID).is_empty());
    }

    /// The answer instant. ACR-START is emitted on the 200 OK, so
    /// Event-Timestamp is the answer and Time-Stamps must carry the INVITE and
    /// the 200 OK separately — otherwise a CDF cannot separate ring time from
    /// billable duration, which is the whole point of the AVP.
    #[test]
    fn acr_start_carries_both_time_stamps() {
        let invite_at = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_787_059_616);
        let answer_at = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_787_059_622);
        let ims = ImsChargingData {
            sip_method: Some("INVITE".into()),
            request_timestamp: Some(invite_at),
            response_timestamp: Some(answer_at),
            ..Default::default()
        };
        let mut params = AccountingParams::new(AccountingRecordType::StartRecord);
        params.ims_data = Some(&ims);
        params.event_timestamp = Some(answer_at);
        let payload = encode_for_test(&params);

        let time_stamps =
            first_avp(ims_information(&payload), avp::TIME_STAMPS).expect("Time-Stamps");
        let request = first_avp(time_stamps, avp::SIP_REQUEST_TIMESTAMP)
            .map(diameter_time)
            .expect("SIP-Request-Timestamp");
        let response = first_avp(time_stamps, avp::SIP_RESPONSE_TIMESTAMP)
            .map(diameter_time)
            .expect("SIP-Response-Timestamp");
        let event = first_avp(&payload, avp::EVENT_TIMESTAMP)
            .map(diameter_time)
            .expect("Event-Timestamp");

        assert_eq!(request, unix_secs(invite_at));
        assert_eq!(response, unix_secs(answer_at));
        assert_eq!(
            event,
            unix_secs(answer_at),
            "START is stamped at the answer"
        );
        assert_eq!(
            response - request,
            6,
            "ring time must be recoverable from Time-Stamps alone"
        );
    }

    /// An unsuccessful session establishment is reported as ACR-EVENT with the
    /// SIP status as a positive Cause-Code (TS 32.299 V18.0.0 clause 7.2.35):
    /// the only record a failed call produces, and the only one that ever
    /// distinguishes failure from success.
    #[test]
    fn acr_event_for_failed_setup_carries_the_status_as_cause_code() {
        let ims = ImsChargingData {
            sip_method: Some("INVITE".into()),
            cause_code: sip_status_to_cause_code(486),
            ims_charging_identifier: Some("icid-failed-setup".into()),
            ..Default::default()
        };
        let mut params = AccountingParams::new(AccountingRecordType::EventRecord);
        params.ims_data = Some(&ims);
        let payload = encode_for_test(&params);

        let ims_info = ims_information(&payload);
        let cause = first_avp(ims_info, avp::CAUSE_CODE)
            .map(|d| i32::from_be_bytes([d[0], d[1], d[2], d[3]]))
            .expect("Cause-Code");
        assert_eq!(cause, 486);
        // Integer32 486, big-endian (RFC 6733 §4.2): not the two's complement
        // of -486 (ff ff fe 1a) a pre-Release 8 client sends.
        assert_eq!(
            first_avp(ims_info, avp::CAUSE_CODE).map(|d| d.to_vec()),
            Some(vec![0x00, 0x00, 0x01, 0xe6])
        );
        assert_eq!(
            first_avp(ims_info, avp::IMS_CHARGING_IDENTIFIER).map(utf8),
            Some("icid-failed-setup".to_string()),
            "the failure record must correlate with the rest of the session"
        );
        assert_eq!(
            first_avp(&payload, avp::ACCOUNTING_RECORD_TYPE)
                .map(|d| u32::from_be_bytes([d[0], d[1], d[2], d[3]])),
            Some(1) // EVENT
        );
    }
}
