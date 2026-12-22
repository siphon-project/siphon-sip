//! Ro Diameter interface per 3GPP TS 32.299 / RFC 4006.
//!
//! Online charging for IMS sessions between the CTF (S-CSCF/P-CSCF/AS)
//! and the OCS (Online Charging System):
//!
//! | Command | Code | Direction | Purpose |
//! |---------|------|-----------|---------|
//! | CCR/CCA | 272 | CTF → OCS | Credit control (INITIAL/UPDATE/TERMINATION/EVENT) |

use std::sync::Arc;
use std::time::SystemTime;

use tracing::info;

use crate::diameter::codec::*;
use crate::diameter::dictionary::{self, avp};
use crate::diameter::peer::DiameterPeer;

// ── CC-Request-Type (RFC 4006 §8.3) ────────────────────────────────────

/// Credit-Control request type per RFC 4006 table 8.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum CcRequestType {
    Initial = 1,
    Update = 2,
    Termination = 3,
    Event = 4,
}

impl CcRequestType {
    fn as_u32(self) -> u32 {
        self as u32
    }

    fn label(self) -> &'static str {
        match self {
            CcRequestType::Initial => "INITIAL",
            CcRequestType::Update => "UPDATE",
            CcRequestType::Termination => "TERMINATION",
            CcRequestType::Event => "EVENT",
        }
    }
}

// ── Subscription-Id-Type (RFC 4006 §8.47) ──────────────────────────────

/// Identifies how the subscriber is addressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum SubscriberIdKind {
    EndUserE164 = 0,
    EndUserImsi = 1,
    EndUserSipUri = 2,
    EndUserNai = 3,
    EndUserPrivate = 4,
}

impl SubscriberIdKind {
    fn as_u32(self) -> u32 {
        self as u32
    }
}

// ── Role-of-Node (TS 32.299 §7.2.177) ──────────────────────────────────

/// The role of the node in a session, per TS 32.299 V18 clause 7.2.177.
///
/// The role is the session case the node serves, not the kind of node it is:
/// an application server acting as a B2BUA on the originating side of a call
/// is in the originating role. Release 18 has only these three values; the
/// PROXY and B2BUA roles of earlier releases are gone, and 2 now means
/// FORWARDING, so a Release 18 charging function refuses a 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum NodeRole {
    /// ORIGINATING_ROLE: serving the calling party.
    OriginatingRole = 0,
    /// TERMINATING_ROLE: serving the called party.
    TerminatingRole = 1,
    /// FORWARDING_ROLE: an originating role, serving the forwarding party of
    /// a diverted call (session case `orig-cdiv`, RFC 8498).
    ForwardingRole = 2,
}

impl NodeRole {
    pub fn as_u32(self) -> u32 {
        self as u32
    }

    /// Parse a Python-style role string (`"originating"`, `"terminating"`,
    /// `"forwarding"`, or the session cases `"orig"`, `"term"`,
    /// `"orig-cdiv"`).  Case-insensitive.  Returns `None` for unknown
    /// values so the caller can emit a structured error.
    pub fn from_str_ci(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "originating" | "orig" => Some(NodeRole::OriginatingRole),
            "terminating" | "term" => Some(NodeRole::TerminatingRole),
            "forwarding" | "orig-cdiv" => Some(NodeRole::ForwardingRole),
            _ => None,
        }
    }
}

// ── Node-Functionality (TS 32.299 §7.2.113) ────────────────────────────

/// The functionality of the node that sends the record, TS 32.299 clause
/// 7.2.113 (Node-Functionality, AVP 862). The values are the specification's
/// and Wireshark's (dictionary.xml), and they are not contiguous with the IMS
/// names alone: 8 to 10 are the EPC gateways, 11 the E-CSCF, 15 the ATCF and
/// 16 the Proxy Function of TS 32.276 voice call charging (an SCP), up to 21
/// IWK-SCEF.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum NodeFunctionality {
    SCscf = 0,
    PCscf = 1,
    ICscf = 2,
    Mrfc = 3,
    Mgcf = 4,
    Bgcf = 5,
    ApplicationServer = 6,
    Ibcf = 7,
    SGw = 8,
    PGw = 9,
    Hsgw = 10,
    Ecscf = 11,
    Mme = 12,
    Trf = 13,
    Tf = 14,
    Atcf = 15,
    /// Proxy Function (TS 32.276): the gsmSCF / SCP charging a CS call.
    ProxyFunction = 16,
    Epdg = 17,
    Tdf = 18,
    Twag = 19,
    Scef = 20,
    IwkScef = 21,
}

impl NodeFunctionality {
    pub fn as_u32(self) -> u32 {
        self as u32
    }

    /// Parse a functionality name (`"scscf"`, `"pcscf"`, `"as"`,
    /// `"proxy"`, ...). Case-insensitive. An MMTel AS is an application
    /// server: `"mmtel"` is `ApplicationServer`, there is no value of its own.
    pub fn from_str_ci(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "scscf" | "s-cscf" => Some(NodeFunctionality::SCscf),
            "pcscf" | "p-cscf" => Some(NodeFunctionality::PCscf),
            "icscf" | "i-cscf" => Some(NodeFunctionality::ICscf),
            "mrfc" => Some(NodeFunctionality::Mrfc),
            "mgcf" => Some(NodeFunctionality::Mgcf),
            "bgcf" => Some(NodeFunctionality::Bgcf),
            "as" | "applicationserver" | "application-server" | "mmtel" => {
                Some(NodeFunctionality::ApplicationServer)
            }
            "ibcf" => Some(NodeFunctionality::Ibcf),
            "sgw" | "s-gw" => Some(NodeFunctionality::SGw),
            "pgw" | "p-gw" => Some(NodeFunctionality::PGw),
            "hsgw" => Some(NodeFunctionality::Hsgw),
            "ecscf" | "e-cscf" => Some(NodeFunctionality::Ecscf),
            "mme" => Some(NodeFunctionality::Mme),
            "trf" => Some(NodeFunctionality::Trf),
            "tf" => Some(NodeFunctionality::Tf),
            "atcf" => Some(NodeFunctionality::Atcf),
            "proxy" | "proxy-function" | "proxy_function" => Some(NodeFunctionality::ProxyFunction),
            "epdg" => Some(NodeFunctionality::Epdg),
            "tdf" => Some(NodeFunctionality::Tdf),
            "twag" => Some(NodeFunctionality::Twag),
            "scef" => Some(NodeFunctionality::Scef),
            "iwk-scef" | "iwk_scef" | "iwkscef" => Some(NodeFunctionality::IwkScef),
            _ => None,
        }
    }
}

// ── Subscriber identity ─────────────────────────────────────────────────

/// Subscriber identification for charging (Subscription-Id AVP).
#[derive(Debug, Clone)]
pub struct SubscriberId {
    pub kind: SubscriberIdKind,
    pub data: String,
}

impl SubscriberId {
    /// E.164 MSISDN subscriber.
    pub fn msisdn(number: &str) -> Self {
        Self {
            kind: SubscriberIdKind::EndUserE164,
            data: number.to_string(),
        }
    }

    /// IMSI subscriber.
    pub fn imsi(value: &str) -> Self {
        Self {
            kind: SubscriberIdKind::EndUserImsi,
            data: value.to_string(),
        }
    }

    /// SIP URI subscriber.
    pub fn sip_uri(uri: &str) -> Self {
        Self {
            kind: SubscriberIdKind::EndUserSipUri,
            data: uri.to_string(),
        }
    }

    /// Classify a bare SIP-layer identity (an IMPU taken from
    /// `P-Asserted-Identity`, `From`, or a `To` URI) into the
    /// `Subscription-Id-Type` the CDF expects per RFC 4006 §8.47:
    ///
    /// - `tel:` URIs and bare `+E.164` strings → `END_USER_E164`, with the
    ///   scheme stripped so the CDF stores a dialable number rather than a URI.
    /// - everything else (`sip:` / `sips:` IMPUs) → `END_USER_SIP_URI`,
    ///   kept verbatim.
    ///
    /// IMSI-typed records are never inferred here — an IMSI is not derivable
    /// from a SIP identity, so callers that hold one build it with
    /// [`SubscriberId::imsi`].
    pub fn from_identity(identity: &str) -> Self {
        let trimmed = identity.trim();
        if let Some(number) = trimmed.strip_prefix("tel:") {
            // A tel URI may carry parameters (`tel:+31612345678;phone-context=…`);
            // only the subscriber part belongs in Subscription-Id-Data.
            let number = number.split(';').next().unwrap_or(number);
            return Self::msisdn(number);
        }
        if trimmed.starts_with('+') && trimmed[1..].chars().all(|c| c.is_ascii_digit()) {
            return Self::msisdn(trimmed);
        }
        Self::sip_uri(trimmed)
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut inner = Vec::new();
        inner.extend_from_slice(&encode_avp_u32(
            avp::SUBSCRIPTION_ID_TYPE,
            self.kind.as_u32(),
        ));
        inner.extend_from_slice(&encode_avp_utf8(avp::SUBSCRIPTION_ID_DATA, &self.data));
        encode_avp_grouped(avp::SUBSCRIPTION_ID, &inner)
    }
}

// ── Service units ───────────────────────────────────────────────────────

/// Requested, granted, or used service units for credit control.
#[derive(Debug, Clone, Default)]
pub struct ServiceUnit {
    pub time_seconds: Option<u32>,
    pub total_octets: Option<u64>,
    pub input_octets: Option<u64>,
    pub output_octets: Option<u64>,
}

impl ServiceUnit {
    fn encode_as(&self, wrapper_code: u32) -> Vec<u8> {
        let mut inner = Vec::new();
        if let Some(t) = self.time_seconds {
            inner.extend_from_slice(&encode_avp_u32(avp::CC_TIME, t));
        }
        if let Some(v) = self.total_octets {
            inner.extend_from_slice(&encode_avp_u64(avp::CC_TOTAL_OCTETS, v));
        }
        if let Some(v) = self.input_octets {
            inner.extend_from_slice(&encode_avp_u64(avp::CC_INPUT_OCTETS, v));
        }
        if let Some(v) = self.output_octets {
            inner.extend_from_slice(&encode_avp_u64(avp::CC_OUTPUT_OCTETS, v));
        }
        encode_avp_grouped(wrapper_code, &inner)
    }
}

// ── IMS charging information ────────────────────────────────────────────

/// IMS-specific charging data carried in Service-Information → IMS-Information
/// per TS 32.299 §7.2.71.  Used by both Ro (online) and Rf (offline)
/// charging — every field is optional to support partial population by
/// proxy/B2BUA hooks where some context (e.g. called party for REGISTER)
/// is not applicable.
#[derive(Debug, Clone, Default)]
pub struct ImsChargingData {
    /// `Calling-Party-Address` (TS 32.299 §7.2.33) — **0..n**.  A SIP
    /// `P-Asserted-Identity` may assert several identities for one party
    /// (typically a `sip:` IMPU plus its `tel:` alias), and the spec models
    /// that as a repeated AVP, not one concatenated string.  Order is
    /// significant only in that the first entry is treated as canonical for
    /// `User-Name` and for the served-party `Subscription-Id`.
    pub calling_party: Vec<String>,
    pub called_party: Option<String>,
    pub sip_method: Option<String>,
    pub event: Option<String>,
    pub role_of_node: Option<NodeRole>,
    pub node_functionality: Option<NodeFunctionality>,
    pub ims_charging_identifier: Option<String>,
    pub cause_code: Option<i32>,

    /// SIP Call-ID — emitted as `User-Session-Id` (TS 32.299 §7.2.193).
    pub user_session_id: Option<String>,
    /// Time the trigger SIP request was received (`SIP-Request-Timestamp`,
    /// TS 32.299 §7.2.183).
    pub request_timestamp: Option<std::time::SystemTime>,
    /// Time the corresponding SIP response was received
    /// (`SIP-Response-Timestamp`, TS 32.299 §7.2.183).
    pub response_timestamp: Option<std::time::SystemTime>,
    /// Originating IOI (TS 32.299 §7.2.71, RFC 7315 §5.6).
    pub originating_ioi: Option<String>,
    /// Terminating IOI (TS 32.299 §7.2.71, RFC 7315 §5.6).
    pub terminating_ioi: Option<String>,
    /// `Application-Server` URI (TS 32.299 §7.2.6).  When present it
    /// is emitted as the mandatory child of the grouped
    /// `Application-Server-Information` AVP (TS 32.299 §7.2.5).
    pub application_server: Option<String>,
    /// `Application-Provided-Called-Party-Address` (TS 32.299 §7.2.7)
    /// — set by an AS that rewrote the called party.  Co-emitted
    /// inside `Application-Server-Information` when `application_server`
    /// is also set.
    pub application_provided_called_party_address: Option<String>,
    /// IMS Visited Network Identifier (TS 32.299 §7.2.74) — populated
    /// from inbound `P-Visited-Network-ID` for roaming users.
    pub visited_network_id: Option<String>,
    /// `Incoming-Trunk-Group-Id` AVP (TS 32.299 §7.2.71) — set by
    /// BGCF/MGCF to identify the trunk group on the originating side
    /// for inter-operator settlement.
    pub incoming_trunk_group_id: Option<String>,
    /// `Outgoing-Trunk-Group-Id` AVP — same on the terminating side
    /// (typically the chosen `gateway.select(...)` group).
    pub outgoing_trunk_group_id: Option<String>,
    /// `Access-Network-Information` (TS 32.299, AVP 1263), **0..n**: the
    /// content of the SIP `P-Access-Network-Info` header (RFC 7315 §5.4), one
    /// entry per `access-net-spec`. A request can carry several, typically the
    /// one the terminal supplied and a `network-provided` one, and each is an
    /// AVP of its own. Sent as received: the value is an OctetString.
    pub access_network_information: Vec<String>,
}

impl ImsChargingData {
    fn encode_ims_information(&self) -> Vec<u8> {
        let mut ims_inner = Vec::new();

        // Event-Type grouped AVP
        if self.sip_method.is_some() || self.event.is_some() {
            let mut event_children = Vec::new();
            if let Some(ref method) = self.sip_method {
                event_children
                    .extend_from_slice(&encode_avp_utf8_3gpp(avp::SIP_METHOD_CHARGING, method));
            }
            if let Some(ref event) = self.event {
                event_children.extend_from_slice(&encode_avp_utf8_3gpp(avp::EVENT, event));
            }
            ims_inner.extend_from_slice(&encode_avp_grouped_3gpp(avp::EVENT_TYPE, &event_children));
        }

        if let Some(role) = self.role_of_node {
            ims_inner.extend_from_slice(&encode_avp_u32_3gpp(avp::ROLE_OF_NODE, role.as_u32()));
        }
        if let Some(func) = self.node_functionality {
            ims_inner
                .extend_from_slice(&encode_avp_u32_3gpp(avp::NODE_FUNCTIONALITY, func.as_u32()));
        }
        if let Some(ref session_id) = self.user_session_id {
            ims_inner.extend_from_slice(&encode_avp_utf8_3gpp(avp::USER_SESSION_ID, session_id));
        }
        // Calling-Party-Address is 0..n (TS 32.299 §7.2.33) — repeat the AVP
        // once per asserted identity.  Concatenating them into a single AVP
        // loses the boundaries and breaks the moment an identity contains the
        // separator.
        for caller in &self.calling_party {
            ims_inner.extend_from_slice(&encode_avp_utf8_3gpp(avp::CALLING_PARTY_ADDRESS, caller));
        }
        if let Some(ref callee) = self.called_party {
            ims_inner.extend_from_slice(&encode_avp_utf8_3gpp(avp::CALLED_PARTY_ADDRESS, callee));
        }

        // Time-Stamps grouped AVP (TS 32.299 §7.2.183)
        if self.request_timestamp.is_some() || self.response_timestamp.is_some() {
            let mut ts_children = Vec::new();
            if let Some(t) = self.request_timestamp {
                ts_children.extend_from_slice(&encode_avp_time_3gpp(avp::SIP_REQUEST_TIMESTAMP, t));
            }
            if let Some(t) = self.response_timestamp {
                ts_children
                    .extend_from_slice(&encode_avp_time_3gpp(avp::SIP_RESPONSE_TIMESTAMP, t));
            }
            ims_inner.extend_from_slice(&encode_avp_grouped_3gpp(avp::TIME_STAMPS, &ts_children));
        }

        // Application-Server-Information grouped AVP (TS 32.299 §7.2.5)
        // wraps Application-Server (mandatory when present) and any
        // Application-Provided-Called-Party-Address children.
        if self.application_server.is_some()
            || self.application_provided_called_party_address.is_some()
        {
            let mut info = Vec::new();
            if let Some(ref server) = self.application_server {
                info.extend_from_slice(&encode_avp_utf8_3gpp(avp::APPLICATION_SERVER, server));
            }
            if let Some(ref addr) = self.application_provided_called_party_address {
                info.extend_from_slice(&encode_avp_utf8_3gpp(
                    avp::APPLICATION_PROVIDED_CALLED_PARTY_ADDRESS,
                    addr,
                ));
            }
            ims_inner.extend_from_slice(&encode_avp_grouped_3gpp(
                avp::APPLICATION_SERVER_INFORMATION,
                &info,
            ));
        }

        // Trunk-Group-Id grouped AVP (TS 32.299 §7.2.71) — used by
        // BGCF/MGCF for inter-operator settlement.
        if self.incoming_trunk_group_id.is_some() || self.outgoing_trunk_group_id.is_some() {
            let mut tg = Vec::new();
            if let Some(ref id) = self.incoming_trunk_group_id {
                tg.extend_from_slice(&encode_avp_utf8_3gpp(avp::INCOMING_TRUNK_GROUP_ID, id));
            }
            if let Some(ref id) = self.outgoing_trunk_group_id {
                tg.extend_from_slice(&encode_avp_utf8_3gpp(avp::OUTGOING_TRUNK_GROUP_ID, id));
            }
            ims_inner.extend_from_slice(&encode_avp_grouped_3gpp(avp::TRUNK_GROUP_ID, &tg));
        }

        // Inter-Operator-Identifier grouped AVP (TS 32.299 §7.2.71)
        if self.originating_ioi.is_some() || self.terminating_ioi.is_some() {
            let mut ioi_children = Vec::new();
            if let Some(ref orig) = self.originating_ioi {
                ioi_children.extend_from_slice(&encode_avp_utf8_3gpp(avp::ORIGINATING_IOI, orig));
            }
            if let Some(ref term) = self.terminating_ioi {
                ioi_children.extend_from_slice(&encode_avp_utf8_3gpp(avp::TERMINATING_IOI, term));
            }
            ims_inner.extend_from_slice(&encode_avp_grouped_3gpp(
                avp::INTER_OPERATOR_IDENTIFIER,
                &ioi_children,
            ));
        }

        if let Some(ref icid) = self.ims_charging_identifier {
            ims_inner.extend_from_slice(&encode_avp_utf8_3gpp(avp::IMS_CHARGING_IDENTIFIER, icid));
        }
        if let Some(ref vnid) = self.visited_network_id {
            ims_inner.extend_from_slice(&encode_avp_utf8_3gpp(
                avp::IMS_VISITED_NETWORK_IDENTIFIER,
                vnid,
            ));
        }
        if let Some(cause) = self.cause_code {
            ims_inner.extend_from_slice(&encode_avp_i32_3gpp(avp::CAUSE_CODE, cause));
        }
        // Access-Network-Information is 0..n: one AVP per access-net-spec.
        for access_network in &self.access_network_information {
            ims_inner.extend_from_slice(&encode_avp_octet_3gpp(
                avp::ACCESS_NETWORK_INFORMATION,
                access_network.as_bytes(),
            ));
        }

        ims_inner
    }

    /// Encode just the `IMS-Information` (876) grouped AVP, ready to nest
    /// inside a `Service-Information` envelope. `User-Session-Id` lives here,
    /// as a child of IMS-Information (TS 32.299 §7.2.101) — not under
    /// Service-Information directly.
    pub fn encode_ims_information_avp(&self) -> Vec<u8> {
        encode_avp_grouped_3gpp(avp::IMS_INFORMATION, &self.encode_ims_information())
    }

    /// Encode the full `Service-Information → IMS-Information` grouped AVP
    /// chain (IMS-only). For records that also carry SMS-Information, use the
    /// free [`encode_service_information`] so both nest under one envelope.
    pub fn encode_service_information(&self) -> Vec<u8> {
        encode_avp_grouped_3gpp(avp::SERVICE_INFORMATION, &self.encode_ims_information_avp())
    }
}

/// Encode a single `Service-Information` (873) grouped AVP carrying the
/// `IMS-Information` and/or `SMS-Information` sub-groups. TS 32.299 §7.2.87
/// permits at most **one** Service-Information per ACR/CCR, so a record with
/// both IMS and SMS data must nest both under one envelope (the prior code
/// emitted two separate Service-Information AVPs). Returns an empty vector when
/// neither is supplied.
pub fn encode_service_information(
    ims: Option<&ImsChargingData>,
    sms: Option<&SmsChargingData>,
) -> Vec<u8> {
    encode_service_information_with(ims, sms, None)
}

/// [`encode_service_information`] with `VCS-Information` (TS 32.276) as a
/// third member.
pub fn encode_service_information_with(
    ims: Option<&ImsChargingData>,
    sms: Option<&SmsChargingData>,
    vcs: Option<&VcsInformation>,
) -> Vec<u8> {
    let mut inner = Vec::new();
    if let Some(ims) = ims {
        inner.extend_from_slice(&ims.encode_ims_information_avp());
    }
    if let Some(sms) = sms {
        inner.extend_from_slice(&sms.encode_sms_information_avp());
        if let Some(mms) = sms.encode_mms_information_avp() {
            inner.extend_from_slice(&mms);
        }
    }
    if let Some(vcs) = vcs {
        inner.extend_from_slice(&vcs.encode_vcs_information_avp());
    }
    if inner.is_empty() {
        return Vec::new();
    }
    encode_avp_grouped_3gpp(avp::SERVICE_INFORMATION, &inner)
}

// ── VCS charging information (TS 32.276) ───────────────────────────────

/// Basic-Service-Code (TS 32.299, AVP 3411): the bearer service or the
/// teleservice of the call, as the gsmSSF reported it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BasicServiceCode {
    /// Bearer-Service (854), octets as in TS 29.002 BearerServiceCode.
    pub bearer_service: Option<Vec<u8>>,
    /// Teleservice (3413), octets as in TS 29.002 TeleserviceCode.
    pub teleservice: Option<Vec<u8>>,
}

/// ISUP-Cause (AVP 3416, TS 32.299 §7.2.80B): why the circuit-switched call
/// was released, from the ISUP cause (ITU-T Q.850). Sent on CCR-TERMINATION
/// only (TS 32.276 table 6.3.1.4.1). Wireshark labels the AVP
/// ISUP-Release-Cause.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IsupCause {
    /// ISUP-Cause-Location (3423), Unsigned32 per TS 32.299 §7.2.80D (Wireshark's
    /// dictionary has it as an OctetString).
    pub location: Option<u32>,
    /// ISUP-Cause-Value (3424): the Q.850 cause value.
    pub value: Option<u32>,
    /// ISUP-Cause-Diagnostics (3422).
    pub diagnostics: Option<Vec<u8>>,
}

/// VCS-Information (TS 32.299 §7.2.242A, AVP 3410): what a Proxy Function
/// (an SCP, TS 32.276) knows of a circuit-switched call. MSC-Address,
/// ISUP-Location-Number and VLR-Number are the TBCD digits only, without the
/// nature-of-address / numbering-plan octet an ISDN-AddressString starts with
/// (TS 32.299 §7.2.111B, §7.2.80F, §7.2.242B): the caller strips it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VcsInformation {
    /// Bearer-Capability (3412).
    pub bearer_capability: Option<Vec<u8>>,
    /// Network-Call-Reference-Number (3418).
    pub network_call_reference_number: Option<Vec<u8>>,
    /// MSC-Address (3417).
    pub msc_address: Option<Vec<u8>>,
    pub basic_service_code: Option<BasicServiceCode>,
    /// ISUP-Location-Number (3414).
    pub isup_location_number: Option<Vec<u8>>,
    /// VLR-Number (3420).
    pub vlr_number: Option<Vec<u8>>,
    /// Forwarding-Pending (3415): 0 not pending, 1 pending.
    pub forwarding_pending: Option<u32>,
    pub isup_cause: Option<IsupCause>,
    /// Start-Time (2041).
    pub start_time: Option<std::time::SystemTime>,
    /// Start-of-Charging (3419).
    pub start_of_charging: Option<std::time::SystemTime>,
    /// Stop-Time (2042).
    pub stop_time: Option<std::time::SystemTime>,
    /// PS-Free-Format-Data (866). TS 32.276 has the OCS send it (in the
    /// answer, see [`CreditControlAnswer::free_format_data`]), not the Proxy
    /// Function; kept for an OCS that wants it echoed.
    pub ps_free_format_data: Option<Vec<u8>>,
}

impl VcsInformation {
    /// Encode the `VCS-Information` grouped AVP, members in the order of the
    /// TS 32.299 ABNF.
    pub fn encode_vcs_information_avp(&self) -> Vec<u8> {
        let mut inner = Vec::new();
        let octets = |inner: &mut Vec<u8>, code: u32, value: &Option<Vec<u8>>| {
            if let Some(value) = value {
                inner.extend_from_slice(&encode_avp_octet_3gpp(code, value));
            }
        };
        octets(&mut inner, avp::BEARER_CAPABILITY, &self.bearer_capability);
        octets(
            &mut inner,
            avp::NETWORK_CALL_REFERENCE_NUMBER,
            &self.network_call_reference_number,
        );
        octets(&mut inner, avp::MSC_ADDRESS, &self.msc_address);
        if let Some(code) = &self.basic_service_code {
            let mut members = Vec::new();
            octets(&mut members, avp::BEARER_SERVICE, &code.bearer_service);
            octets(&mut members, avp::TELESERVICE, &code.teleservice);
            inner.extend_from_slice(&encode_avp_grouped_3gpp(avp::BASIC_SERVICE_CODE, &members));
        }
        octets(
            &mut inner,
            avp::ISUP_LOCATION_NUMBER,
            &self.isup_location_number,
        );
        octets(&mut inner, avp::VLR_NUMBER, &self.vlr_number);
        if let Some(pending) = self.forwarding_pending {
            inner.extend_from_slice(&encode_avp_u32_3gpp(avp::FORWARDING_PENDING, pending));
        }
        if let Some(cause) = &self.isup_cause {
            let mut members = Vec::new();
            if let Some(location) = cause.location {
                members.extend_from_slice(&encode_avp_u32_3gpp(avp::ISUP_CAUSE_LOCATION, location));
            }
            if let Some(value) = cause.value {
                members.extend_from_slice(&encode_avp_u32_3gpp(avp::ISUP_CAUSE_VALUE, value));
            }
            octets(
                &mut members,
                avp::ISUP_CAUSE_DIAGNOSTICS,
                &cause.diagnostics,
            );
            inner.extend_from_slice(&encode_avp_grouped_3gpp(avp::ISUP_CAUSE, &members));
        }
        if let Some(time) = self.start_time {
            inner.extend_from_slice(&encode_avp_time_3gpp(avp::START_TIME, time));
        }
        if let Some(time) = self.start_of_charging {
            inner.extend_from_slice(&encode_avp_time_3gpp(avp::START_OF_CHARGING, time));
        }
        if let Some(time) = self.stop_time {
            inner.extend_from_slice(&encode_avp_time_3gpp(avp::STOP_TIME, time));
        }
        octets(
            &mut inner,
            avp::PS_FREE_FORMAT_DATA,
            &self.ps_free_format_data,
        );
        encode_avp_grouped_3gpp(avp::VCS_INFORMATION, &inner)
    }

    /// Lay `update` over this: every member `update` carries replaces the one
    /// held, the rest stay. A Proxy Function learns ISUP-Cause and Stop-Time
    /// only at the release (TS 32.276 table 6.3.1.4.1: CCR-TERMINATION only)
    /// and Start-of-Charging at the answer, after the CCR-INITIAL went out.
    pub fn overlay(&mut self, update: VcsInformation) {
        fn take<T>(held: &mut Option<T>, new: Option<T>) {
            if new.is_some() {
                *held = new;
            }
        }
        take(&mut self.bearer_capability, update.bearer_capability);
        take(
            &mut self.network_call_reference_number,
            update.network_call_reference_number,
        );
        take(&mut self.msc_address, update.msc_address);
        take(&mut self.basic_service_code, update.basic_service_code);
        take(&mut self.isup_location_number, update.isup_location_number);
        take(&mut self.vlr_number, update.vlr_number);
        take(&mut self.forwarding_pending, update.forwarding_pending);
        take(&mut self.isup_cause, update.isup_cause);
        take(&mut self.start_time, update.start_time);
        take(&mut self.start_of_charging, update.start_of_charging);
        take(&mut self.stop_time, update.stop_time);
        take(&mut self.ps_free_format_data, update.ps_free_format_data);
    }
}

// ── SMS charging information ────────────────────────────────────────────

/// SMS-specific charging data carried in `Service-Information →
/// SMS-Information` per TS 32.299 §7.2.79.  Used by Rf (offline)
/// charging for SIP-MESSAGE-based SMS, SMPP-bridged SMS, and SS7
/// MO/MT-Forward-SM events emitted by an IP-SM-GW / SMS-Router.
///
/// Every field is optional — populate only what the originating node
/// actually has.  Address-Type for the four party-address fields is
/// pinned to MSISDN (1) which is what every CDR collector renders as
/// the calling/called party for SMS; if a deployment needs the other
/// Address-Type values (1=MSISDN, 2=IPv4, 3=IPv6, 4=NAI, …) extend
/// the API rather than changing the constant here.
#[derive(Debug, Clone, Default)]
pub struct SmsChargingData {
    /// Calling party — emitted as `Originator-Received-Address (2027)`
    /// grouped AVP containing `Address-Type=MSISDN (1) + Address-Data`.
    /// This is what CDR collectors render as the SMS calling party.
    pub originator_address: Option<String>,
    /// Called party — emitted inside `Recipient-Info (2026)` as
    /// `Recipient-Address (1201)` grouped with the same Address-Type +
    /// Address-Data shape as the originator.
    pub recipient_address: Option<String>,

    /// SCCP-layer calling address (TS 32.299 §7.2.119), typed `Address`.
    /// Only meaningful for SS7-bridged paths; omit for pure IP-SM-GW.
    pub originator_sccp_address: Option<std::net::IpAddr>,
    /// SCCP-layer called address (TS 32.299 §7.2.151) — emitted inside
    /// `Recipient-Info (2026)` so it stays grouped with the recipient.
    pub recipient_sccp_address: Option<std::net::IpAddr>,

    /// `SM-Message-Type (2007)` (TS 32.299 §7.2.171) — Enumerated.
    /// 0=SUBMISSION, 1=DELIVERY_REPORT, 2=SM_SERVICE_REQUEST,
    /// 3=T4_DEVICE_TRIGGER, 4=SM_DEVICE_TRIGGER.
    pub sm_message_type: Option<u32>,
    /// `Reply-Path-Requested (2011)` (TS 32.299 §7.2.165) — Enumerated.
    /// 0=No_Reply_Path_Set, 1=Reply_Path_Set.
    pub reply_path_requested: Option<u32>,
    /// `SM-User-Data-Header (2015)` (TS 32.299 §7.2.172) — OctetString,
    /// raw bytes of the TP-UDH (concatenated-SMS / port-number headers).
    pub sm_user_data_header: Option<Vec<u8>>,
    /// `SM-Service-Type (2029)` (TS 32.299 §7.2.170) — Enumerated.
    /// 0=VAS4SMS_Short_Message_content_processing,
    /// 1=VAS4SMS_Short_Message_forwarding, 2=…_forwarding_multiple_subscriptions,
    /// 3=…_filtering, 4=…_receipt, 5=…_network_storage,
    /// 6=…_to_multiple_destinations, 7=…_virtual_private_network,
    /// 8=…_auto_reply, 9=…_personal_signature, 10=…_deferred_delivery.
    pub sm_service_type: Option<u32>,
    /// `SMS-Node (2016)` (TS 32.299 §7.2.169) — Enumerated.
    /// 0=SMS_Router, 1=IP_SM_GW, 2=SMS_Router_and_IP_SM_GW,
    /// 3=SMS_Service_Centre.
    pub sms_node: Option<u32>,
    /// `SM-Discharge-Time (2012)` — Time AVP, when the SM was delivered
    /// to or received by the recipient.
    pub sm_discharge_time: Option<std::time::SystemTime>,
    /// `Number-of-Messages-Sent (2019)` — Unsigned32, count of
    /// concatenated SMS segments billed by this record.
    pub number_of_messages_sent: Option<u32>,
    /// `Client-Address (2018)` — Address AVP, the originating
    /// IP-SM-GW / MTC-IWF / SMSC client address.
    pub client_address: Option<std::net::IpAddr>,
    /// `Data-Coding-Scheme (2001)` — Integer32, GSM TS 23.038 DCS octet.
    pub data_coding_scheme: Option<i32>,
    /// `SMS-Result (3409)` (TS 32.299 §7.2.211) — Unsigned32 result
    /// code for the SMS submission/delivery attempt. 0=Success;
    /// non-zero values map to the SMS-Result enumeration (typically
    /// surfaced from the SM-RP-CAUSE / Mobile Application Part cause).
    pub sms_result: Option<u32>,

    /// `SM-Protocol-ID (2013)` — OctetString, GSM TS 23.040 TP-PID octet.
    pub sm_protocol_id: Option<Vec<u8>>,
    /// `SM-Status (2014)` — OctetString, GSM TS 23.040 TP-Status octet
    /// from a delivery report.
    pub sm_status: Option<Vec<u8>>,

    /// `Application-Port-Identifier (3010)` — Unsigned32, destination
    /// application port for WAP-Push / WDP / WBXML SMS.
    pub application_port_identifier: Option<u32>,
    /// `External-Identifier (3111)` — UTF8String, 3GPP external
    /// identifier of the served MTC subscriber (TS 23.682).
    pub external_identifier: Option<String>,

    /// `SM-Device-Trigger-Indicator (3407)` — Enumerated.  0=Not_Trigger,
    /// 1=Trigger (TS 32.299 §7.2.169a).
    pub sm_device_trigger_indicator: Option<u32>,
    /// `MTC-IWF-Address (3406)` — Address AVP, identity of the
    /// originating MTC-IWF when this SM is a device-trigger.
    pub mtc_iwf_address: Option<std::net::IpAddr>,

    /// Originating IOI (TS 32.299 §7.2.71, RFC 7315 §5.6).  Emitted
    /// inside `Inter-Operator-Identifier (838)` grouped AVP at the
    /// SMS-Information level — same AVP shape as inside IMS-Information.
    pub originating_ioi: Option<String>,
    /// Terminating IOI — pair to [`Self::originating_ioi`].
    pub terminating_ioi: Option<String>,

    /// `User-Session-Id (830)` — typically the SIP Call-ID for
    /// SIP-MESSAGE-based SMS.  Carried directly under
    /// `Service-Information` alongside the SMS-Information grouped AVP.
    pub user_session_id: Option<String>,

    /// `Message-ID (1210)` in `MMS-Information`: the TP-Message-Reference
    /// (TP-MR) of the SM (TS 32.274 table 6.3.1.1.1, "Message Id"). The
    /// CDF's SMS records require it (TS 32.298 `messageReference`).
    pub message_id: Option<String>,
    /// `Message-Size (1212)` in `MMS-Information`: the TP-User-Data-Length
    /// (TP-UDL) of the SM.
    pub message_size: Option<u32>,
    /// `Delivery-Report-Requested (1216)` in `MMS-Information`: the
    /// TP-Status-Report-Request (TP-SRR) of the SM, YES (1) or NO (0).
    pub delivery_report_requested: Option<bool>,
}

impl SmsChargingData {
    /// Encode an `Address-Type + Address-Data` grouped child for either
    /// `Originator-Received-Address (2027)` or `Recipient-Address (1201)`.
    /// Address-Type is pinned to MSISDN (1) which is what every CDR
    /// collector renders as the calling/called party for SMS.
    fn encode_party_address_children(value: &str) -> Vec<u8> {
        let mut children = Vec::with_capacity(32);
        children.extend_from_slice(&encode_avp_u32_3gpp(avp::ADDRESS_TYPE, 1)); // MSISDN
        children.extend_from_slice(&encode_avp_utf8_3gpp(avp::ADDRESS_DATA, value));
        children
    }

    /// Encode the `SMS-Information (2000)` grouped AVP body
    /// per TS 32.299 §7.2.79.  Field order follows the spec's ABNF.
    fn encode_sms_information(&self) -> Vec<u8> {
        let mut sms_inner = Vec::new();

        if let Some(node) = self.sms_node {
            sms_inner.extend_from_slice(&encode_avp_u32_3gpp(avp::SMS_NODE, node));
        }
        if let Some(addr) = self.client_address {
            sms_inner.extend_from_slice(&encode_avp_address_3gpp(avp::CLIENT_ADDRESS, addr));
        }
        if let Some(addr) = self.originator_sccp_address {
            sms_inner
                .extend_from_slice(&encode_avp_address_3gpp(avp::ORIGINATOR_SCCP_ADDRESS, addr));
        }
        if let Some(dcs) = self.data_coding_scheme {
            sms_inner.extend_from_slice(&encode_avp_i32_3gpp(avp::DATA_CODING_SCHEME, dcs));
        }
        if let Some(time) = self.sm_discharge_time {
            sms_inner.extend_from_slice(&encode_avp_time_3gpp(avp::SM_DISCHARGE_TIME, time));
        }
        if let Some(message_type) = self.sm_message_type {
            sms_inner.extend_from_slice(&encode_avp_u32_3gpp(avp::SM_MESSAGE_TYPE, message_type));
        }
        if let Some(ref pid) = self.sm_protocol_id {
            sms_inner.extend_from_slice(&encode_avp_octet_3gpp(avp::SM_PROTOCOL_ID, pid));
        }
        if let Some(reply_path) = self.reply_path_requested {
            sms_inner
                .extend_from_slice(&encode_avp_u32_3gpp(avp::REPLY_PATH_REQUESTED, reply_path));
        }
        if let Some(ref status) = self.sm_status {
            sms_inner.extend_from_slice(&encode_avp_octet_3gpp(avp::SM_STATUS, status));
        }
        if let Some(ref udh) = self.sm_user_data_header {
            sms_inner.extend_from_slice(&encode_avp_octet_3gpp(avp::SM_USER_DATA_HEADER, udh));
        }
        if let Some(count) = self.number_of_messages_sent {
            sms_inner.extend_from_slice(&encode_avp_u32_3gpp(avp::NUMBER_OF_MESSAGES_SENT, count));
        }

        // Recipient-Info (2026) grouped — wraps the called-party
        // address children (Recipient-Address + Recipient-SCCP-Address).
        if self.recipient_address.is_some() || self.recipient_sccp_address.is_some() {
            let mut recipient_info = Vec::new();
            if let Some(ref addr) = self.recipient_address {
                let children = Self::encode_party_address_children(addr);
                recipient_info
                    .extend_from_slice(&encode_avp_grouped_3gpp(avp::RECIPIENT_ADDRESS, &children));
            }
            if let Some(sccp) = self.recipient_sccp_address {
                recipient_info
                    .extend_from_slice(&encode_avp_address_3gpp(avp::RECIPIENT_SCCP_ADDRESS, sccp));
            }
            sms_inner.extend_from_slice(&encode_avp_grouped_3gpp(
                avp::RECIPIENT_INFO,
                &recipient_info,
            ));
        }

        // Originator-Received-Address (2027) grouped — Address-Type +
        // Address-Data envelope for the calling party.
        if let Some(ref addr) = self.originator_address {
            let children = Self::encode_party_address_children(addr);
            sms_inner.extend_from_slice(&encode_avp_grouped_3gpp(
                avp::ORIGINATOR_RECEIVED_ADDRESS,
                &children,
            ));
        }

        if let Some(service_type) = self.sm_service_type {
            sms_inner.extend_from_slice(&encode_avp_u32_3gpp(avp::SM_SERVICE_TYPE, service_type));
        }
        if let Some(result) = self.sms_result {
            sms_inner.extend_from_slice(&encode_avp_u32_3gpp(avp::SMS_RESULT, result));
        }
        if let Some(trigger) = self.sm_device_trigger_indicator {
            sms_inner.extend_from_slice(&encode_avp_u32_3gpp(
                avp::SM_DEVICE_TRIGGER_INDICATOR,
                trigger,
            ));
        }
        if let Some(addr) = self.mtc_iwf_address {
            sms_inner.extend_from_slice(&encode_avp_address_3gpp(avp::MTC_IWF_ADDRESS, addr));
        }
        if let Some(port) = self.application_port_identifier {
            sms_inner
                .extend_from_slice(&encode_avp_u32_3gpp(avp::APPLICATION_PORT_IDENTIFIER, port));
        }
        if let Some(ref ext_id) = self.external_identifier {
            sms_inner.extend_from_slice(&encode_avp_utf8_3gpp(avp::EXTERNAL_IDENTIFIER, ext_id));
        }

        // Inter-Operator-Identifier (838) grouped — same shape as inside
        // IMS-Information.  Permitted at the SMS-Information level per
        // TS 32.299 §7.2.71 for inter-operator SMS settlement.
        if self.originating_ioi.is_some() || self.terminating_ioi.is_some() {
            let mut ioi_children = Vec::new();
            if let Some(ref orig) = self.originating_ioi {
                ioi_children.extend_from_slice(&encode_avp_utf8_3gpp(avp::ORIGINATING_IOI, orig));
            }
            if let Some(ref term) = self.terminating_ioi {
                ioi_children.extend_from_slice(&encode_avp_utf8_3gpp(avp::TERMINATING_IOI, term));
            }
            sms_inner.extend_from_slice(&encode_avp_grouped_3gpp(
                avp::INTER_OPERATOR_IDENTIFIER,
                &ioi_children,
            ));
        }

        sms_inner
    }

    /// The `MMS-Information` (877) grouped AVP that carries the SM's
    /// Message Id, Message Size and Delivery Report Requested (TS 32.274
    /// table 6.3.1.1.1), in the order of its ABNF (TS 32.299 clause
    /// 7.2.106); `None` when the SM has none of them.
    pub fn encode_mms_information_avp(&self) -> Option<Vec<u8>> {
        let mut members = Vec::new();
        if let Some(ref id) = self.message_id {
            members.extend_from_slice(&encode_avp_utf8_3gpp(avp::MESSAGE_ID, id));
        }
        if let Some(size) = self.message_size {
            members.extend_from_slice(&encode_avp_u32_3gpp(avp::MESSAGE_SIZE, size));
        }
        if let Some(requested) = self.delivery_report_requested {
            members.extend_from_slice(&encode_avp_u32_3gpp(
                avp::DELIVERY_REPORT_REQUESTED,
                u32::from(requested),
            ));
        }
        (!members.is_empty()).then(|| encode_avp_grouped_3gpp(avp::MMS_INFORMATION, &members))
    }

    /// Encode just the `SMS-Information` (2000) grouped AVP, ready to nest
    /// inside a `Service-Information` envelope.
    pub fn encode_sms_information_avp(&self) -> Vec<u8> {
        encode_avp_grouped_3gpp(avp::SMS_INFORMATION, &self.encode_sms_information())
    }

    /// Encode the full `Service-Information → SMS-Information` grouped AVP
    /// chain (SMS-only). `User-Session-Id` is NOT emitted directly under
    /// Service-Information — that placement is non-conformant (TS 32.299
    /// §7.2.87 lists no such child) and a strict CDF rejects it; the top-level
    /// `Session-Id` carries the correlation, and IMS-Information carries
    /// `User-Session-Id` for hybrid records via [`encode_service_information`].
    pub fn encode_service_information(&self) -> Vec<u8> {
        let mut members = self.encode_sms_information_avp();
        if let Some(mms) = self.encode_mms_information_avp() {
            members.extend_from_slice(&mms);
        }
        encode_avp_grouped_3gpp(avp::SERVICE_INFORMATION, &members)
    }
}

// ── Credit-Control Answer (parsed) ──────────────────────────────────────

/// Parsed Credit-Control-Answer from the OCS.
#[derive(Debug, Clone)]
pub struct CreditControlAnswer {
    /// Effective Result-Code — command level, overridden by a non-success
    /// per-service Result-Code inside Multiple-Services-Credit-Control
    /// (RFC 8506 §5.1.2).
    pub result_code: u32,
    pub request_type: Option<u32>,
    pub request_number: Option<u32>,
    /// Granted CC-Time (seconds) from Granted-Service-Unit — the quota to
    /// consume before the next CCR-UPDATE.
    pub granted_time: Option<u32>,
    pub granted_total_octets: Option<u64>,
    /// Validity-Time (seconds) — an absolute re-authorization deadline that
    /// runs from CCA receipt regardless of usage (RFC 8506 §5.1.2).
    pub validity_time: Option<u32>,
    /// Final-Unit-Action inside Final-Unit-Indication (0 = TERMINATE,
    /// 1 = REDIRECT, 2 = RESTRICT_ACCESS) — present on the last grant.
    pub final_unit_action: Option<u32>,
    /// Session-Id echoed by the OCS (falls back to the request's for
    /// continuity so UPDATE/TERMINATION key the same session).
    pub session_id: Option<String>,
    /// Time-Quota-Threshold (TS 32.299 §7.2.229): re-authorise when this many
    /// seconds of the granted time are left, not when it has all gone.
    pub time_quota_threshold: Option<u32>,
    /// Redirect-Server-Address inside Final-Unit-Indication, for a final grant
    /// whose action is REDIRECT (RFC 8506 §5.6.2).
    pub redirect_server_address: Option<String>,
    /// Credit-Control-Failure-Handling (RFC 8506 §8.14): what the client does
    /// when the server stops answering. It overrides the configured default for
    /// the rest of the session (RFC 8506 §5.7).
    pub credit_control_failure_handling: Option<u32>,
    /// CC-Session-Failover (RFC 8506 §8.4): whether the session may move to an
    /// alternative server when this one stops answering.
    pub cc_session_failover: Option<u32>,
    /// Tariff-Time-Change (RFC 8506 §8.20), Unix seconds: the instant the
    /// tariff of the grant changes. Read from the Granted-Service-Unit, where
    /// RFC 8506 §8.17 and TS 32.276 table 6.3.1.4.2 put it.
    pub tariff_time_change: Option<u64>,
    /// PS-Free-Format-Data (TS 32.299 §7.2.156) the OCS returns in the
    /// answer's Service-Information / VCS-Information: the Free Format Data a
    /// Proxy Function passes to the MSC (CAMEL FurnishChargingInformation),
    /// TS 32.276 table 6.3.1.4.2.
    pub free_format_data: Option<Vec<u8>>,
}

impl CreditControlAnswer {
    pub fn is_success(&self) -> bool {
        self.result_code == dictionary::DIAMETER_SUCCESS
    }
}

/// Parse a CCA, reading grants from **both** the command level and inside
/// Multiple-Services-Credit-Control (a 3GPP OCS returns Granted-Service-Unit,
/// Validity-Time and Final-Unit-Indication inside MSCC — the prior parser saw
/// only the command level and silently missed every MSCC grant).
fn parse_cca(avps: &serde_json::Value) -> CreditControlAnswer {
    let command_result = avps
        .get("Result-Code")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;

    // MSCC may decode as an object or, with multiple instances, an array —
    // take the first.
    let mscc = avps
        .get("Multiple-Services-Credit-Control")
        .map(|m| m.as_array().and_then(|a| a.first()).unwrap_or(m));

    // Prefer the MSCC-level value, fall back to the command level.
    let at_either = |name: &str| -> Option<&serde_json::Value> {
        mscc.and_then(|m| m.get(name)).or_else(|| avps.get(name))
    };
    let granted = at_either("Granted-Service-Unit");
    let fui = at_either("Final-Unit-Indication");

    // A non-success per-service Result-Code inside MSCC overrides a
    // command-level success (RFC 8506 §5.1.2) — e.g. command 2001 but MSCC
    // 4012 credit-limit-reached.
    let result_code = match mscc
        .and_then(|m| m.get("Result-Code"))
        .and_then(|v| v.as_u64())
        .map(|n| n as u32)
    {
        Some(rc)
            if command_result == dictionary::DIAMETER_SUCCESS
                && rc != dictionary::DIAMETER_SUCCESS =>
        {
            rc
        }
        _ => command_result,
    };

    CreditControlAnswer {
        result_code,
        request_type: avps
            .get("CC-Request-Type")
            .and_then(|v| v.as_u64())
            .map(|n| n as u32),
        request_number: avps
            .get("CC-Request-Number")
            .and_then(|v| v.as_u64())
            .map(|n| n as u32),
        granted_time: granted
            .and_then(|g| g.get("CC-Time"))
            .and_then(|v| v.as_u64())
            .map(|n| n as u32),
        granted_total_octets: granted
            .and_then(|g| g.get("CC-Total-Octets"))
            .and_then(|v| v.as_u64()),
        validity_time: at_either("Validity-Time")
            .and_then(|v| v.as_u64())
            .map(|n| n as u32),
        final_unit_action: fui
            .and_then(|f| f.get("Final-Unit-Action"))
            .and_then(|v| v.as_u64())
            .map(|n| n as u32),
        session_id: avps
            .get("Session-Id")
            .and_then(|v| v.as_str())
            .map(String::from),
        time_quota_threshold: at_either("Time-Quota-Threshold")
            .and_then(|v| v.as_u64())
            .map(|n| n as u32),
        redirect_server_address: fui
            .and_then(|f| f.get("Redirect-Server"))
            .and_then(|r| r.get("Redirect-Server-Address"))
            .and_then(|v| v.as_str())
            .map(String::from),
        credit_control_failure_handling: avps
            .get("Credit-Control-Failure-Handling")
            .and_then(|v| v.as_u64())
            .map(|n| n as u32),
        cc_session_failover: avps
            .get("CC-Session-Failover")
            .and_then(|v| v.as_u64())
            .map(|n| n as u32),
        tariff_time_change: granted
            .and_then(|g| g.get("Tariff-Time-Change"))
            .or_else(|| at_either("Tariff-Time-Change"))
            .and_then(|v| v.as_u64()),
        free_format_data: avps
            .get("Service-Information")
            .and_then(|s| s.get("VCS-Information"))
            .and_then(|v| v.get("PS-Free-Format-Data"))
            .and_then(|v| v.as_str())
            .and_then(hex::decode),
    }
}

// ── CCR sender ──────────────────────────────────────────────────────────

/// Default Service-Context-Id for IMS voice online charging (TS 32.260).
pub const SERVICE_CONTEXT_ID_IMS: &str = "32260@3gpp.org";
/// Service-Context-Id for SMS online charging (TS 32.274).
pub const SERVICE_CONTEXT_ID_SMS: &str = "32274@3gpp.org";

/// Multiple-Services-Indicator = MULTIPLE_SERVICES_SUPPORTED (RFC 8506 §8.40).
const MSI_SUPPORTED: u32 = 1;
/// Requested-Action = DIRECT_DEBITING (RFC 8506 §8.41) — IEC event charging.
pub const REQUESTED_ACTION_DIRECT_DEBITING: u32 = 0;

/// Full set of parameters for a Credit-Control-Request.
pub struct CreditControlParams<'a> {
    pub request_type: CcRequestType,
    pub request_number: u32,
    pub subscriber: &'a SubscriberId,
    /// Mandatory Service-Context-Id (RFC 8506 §8.42) — voice `32260@3gpp.org`,
    /// SMS `32274@3gpp.org`, etc.
    pub service_context_id: &'a str,
    /// Session-Id for continuity. `Some` for UPDATE/TERMINATION (reuse the
    /// INITIAL's); `None` mints a fresh one (INITIAL / EVENT).
    pub session_id: Option<&'a str>,
    pub ims_data: Option<&'a ImsChargingData>,
    /// SMS-Information for IEC SMS/RCS event charging.
    pub sms_data: Option<&'a SmsChargingData>,
    pub requested_units: Option<&'a ServiceUnit>,
    pub used_units: Option<&'a ServiceUnit>,
    pub rating_group: Option<u32>,
    pub service_identifier: Option<u32>,
    /// Requested-Action for one-time IEC events (e.g. DIRECT_DEBITING).
    pub requested_action: Option<u32>,
    /// Emit Multiple-Services-Indicator = SUPPORTED (set on CCR-INITIAL).
    pub multiple_services_indicator: bool,
    /// More Subscription-Id AVPs after `subscriber` (`*[ Subscription-Id ]`,
    /// RFC 8506 §3.1): the IMSI next to the MSISDN, say.
    pub additional_subscribers: &'a [SubscriberId],
    /// VCS-Information for a Proxy Function's record (TS 32.276).
    pub vcs_data: Option<&'a VcsInformation>,
}

/// Send a Credit-Control-Request to the OCS.
///
/// Per TS 32.299 §6.4.2, the CTF sends CCR at session start (INITIAL),
/// during the session (UPDATE), at session end (TERMINATION), or for
/// one-time events (EVENT). The returned answer carries the Session-Id used
/// so the caller can thread UPDATE/TERMINATION onto the same session.
pub async fn send_ccr(
    peer: &Arc<DiameterPeer>,
    params: &CreditControlParams<'_>,
) -> Result<CreditControlAnswer, String> {
    send_ccr_with(peer, params, &CcrSendOptions::default()).await
}

/// How one Credit-Control-Request goes on the wire, beyond its AVPs.
#[derive(Debug, Clone, Default)]
pub struct CcrSendOptions {
    /// End-to-End Identifier to use. A request re-sent to an alternative
    /// server keeps the identifier of the first attempt (RFC 6733 §5.5.4), so
    /// the caller mints it once and passes it to both. `None` mints one.
    pub end_to_end: Option<u32>,
    /// Set the T (potentially retransmitted) flag: this request may already
    /// have reached another server (RFC 6733 §3, RFC 8506 §5.7).
    pub retransmit: bool,
    /// How long to wait for the answer: the client's Tx timer (RFC 8506
    /// §13). `None` is the peer's default request timeout.
    pub timeout: Option<std::time::Duration>,
}

/// [`send_ccr`] with the wire options a failover needs.
pub async fn send_ccr_with(
    peer: &Arc<DiameterPeer>,
    params: &CreditControlParams<'_>,
    options: &CcrSendOptions,
) -> Result<CreditControlAnswer, String> {
    let config = peer.config();
    let hbh = peer.next_hbh();
    let e2e = options.end_to_end.unwrap_or_else(|| peer.next_e2e());
    // Session-Id continuity: reuse the caller's (UPDATE/TERMINATION) or mint one.
    let owned_session;
    let session_id: &str = match params.session_id {
        Some(id) => id,
        None => {
            owned_session = peer.new_session_id();
            &owned_session
        }
    };
    // The call this credit is for, by the SIP Call-ID it names: a captured
    // call's file gets the session (CCR and CCA, RAR, ASR) from this request on.
    if let Some(sip_call_id) = params
        .ims_data
        .and_then(|data| data.user_session_id.as_deref())
    {
        crate::pcap_spool::bind_diameter(session_id, sip_call_id);
    }

    let mut payload = Vec::with_capacity(512);
    payload.extend_from_slice(&encode_avp_utf8(avp::SESSION_ID, session_id));
    payload.extend_from_slice(&encode_avp_u32(
        avp::AUTH_APPLICATION_ID,
        dictionary::RO_APP_ID,
    ));
    payload.extend_from_slice(&encode_avp_utf8(avp::ORIGIN_HOST, &config.origin_host));
    payload.extend_from_slice(&encode_avp_utf8(avp::ORIGIN_REALM, &config.origin_realm));
    payload.extend_from_slice(&encode_avp_utf8(
        avp::DESTINATION_REALM,
        &config.destination_realm,
    ));
    if let Some(ref host) = config.destination_host {
        payload.extend_from_slice(&encode_avp_utf8(avp::DESTINATION_HOST, host));
    }

    // Service-Context-Id (mandatory, RFC 8506 §8.42).
    payload.extend_from_slice(&encode_avp_utf8(
        avp::SERVICE_CONTEXT_ID,
        params.service_context_id,
    ));

    payload.extend_from_slice(&encode_avp_u32(
        avp::CC_REQUEST_TYPE,
        params.request_type.as_u32(),
    ));
    payload.extend_from_slice(&encode_avp_u32(
        avp::CC_REQUEST_NUMBER,
        params.request_number,
    ));

    // Subscription-Id, then any more of them.
    payload.extend_from_slice(&params.subscriber.encode());
    for subscriber in params.additional_subscribers {
        payload.extend_from_slice(&subscriber.encode());
    }

    // Event-Timestamp (RFC 6733 §8.21) — many OCS templates key on it.
    payload.extend_from_slice(&encode_avp_time(avp::EVENT_TIMESTAMP, SystemTime::now()));

    if params.multiple_services_indicator {
        payload.extend_from_slice(&encode_avp_u32(
            avp::MULTIPLE_SERVICES_INDICATOR,
            MSI_SUPPORTED,
        ));
    }
    if let Some(action) = params.requested_action {
        payload.extend_from_slice(&encode_avp_u32(avp::REQUESTED_ACTION, action));
    }

    // Service units go EITHER inside one Multiple-Services-Credit-Control (when
    // Rating-Group / Service-Identifier make this multi-service, i.e. SCUR) OR
    // at command level (single-service, e.g. an IEC event) — never both
    // (RFC 8506 §5.1.2).
    if params.rating_group.is_some() || params.service_identifier.is_some() {
        let mut mscc = Vec::new();
        if let Some(rg) = params.rating_group {
            mscc.extend_from_slice(&encode_avp_u32(avp::RATING_GROUP, rg));
        }
        if let Some(si) = params.service_identifier {
            mscc.extend_from_slice(&encode_avp_u32(avp::SERVICE_IDENTIFIER, si));
        }
        if let Some(rsu) = params.requested_units {
            mscc.extend_from_slice(&rsu.encode_as(avp::REQUESTED_SERVICE_UNIT));
        }
        if let Some(usu) = params.used_units {
            mscc.extend_from_slice(&usu.encode_as(avp::USED_SERVICE_UNIT));
        }
        // MSCC is base RFC 8506 code 456 (vendor 0) — no vendor flag.
        payload.extend_from_slice(&encode_avp_grouped(
            avp::MULTIPLE_SERVICES_CREDIT_CONTROL,
            &mscc,
        ));
    } else {
        if let Some(rsu) = params.requested_units {
            payload.extend_from_slice(&rsu.encode_as(avp::REQUESTED_SERVICE_UNIT));
        }
        if let Some(usu) = params.used_units {
            payload.extend_from_slice(&usu.encode_as(avp::USED_SERVICE_UNIT));
        }
    }

    // A single Service-Information carrying IMS-Information and/or
    // SMS-Information (IEC SMS/RCS).
    payload.extend_from_slice(&encode_service_information_with(
        params.ims_data,
        params.sms_data,
        params.vcs_data,
    ));

    let flags = if options.retransmit {
        FLAG_REQUEST | FLAG_PROXIABLE | FLAG_RETRANSMITTED
    } else {
        FLAG_REQUEST | FLAG_PROXIABLE
    };
    let wire = encode_diameter_message(
        flags,
        dictionary::CMD_CREDIT_CONTROL,
        dictionary::RO_APP_ID,
        hbh,
        e2e,
        &payload,
    );

    info!(
        session = %session_id,
        request_type = %params.request_type.label(),
        request_number = params.request_number,
        "Ro: sending CCR"
    );
    let answer = match options.timeout {
        Some(timeout) => peer.send_request_timeout(wire, timeout).await?,
        None => peer.send_request(wire).await?,
    };

    let mut parsed = parse_cca(&answer.avps);
    // Session-Id continuity: fall back to the request's if the OCS omitted it.
    if parsed.session_id.is_none() {
        parsed.session_id = Some(session_id.to_string());
    }
    Ok(parsed)
}

/// Build the answer to a Re-Auth-Request or an Abort-Session-Request on a
/// Credit-Control session: `command_code` is
/// [`dictionary::CMD_RE_AUTH`] or [`dictionary::CMD_ABORT_SESSION`].
///
/// RFC 6733 §8.3.2 / §8.5.2: `< Session-Id > { Result-Code } { Origin-Host }
/// { Origin-Realm }`, the request's Hop-by-Hop and End-to-End Identifiers, the
/// P bit copied from the request, and the application of the request (Ro).
pub fn build_session_answer(
    command_code: u32,
    session_id: &str,
    result_code: u32,
    origin_host: &str,
    origin_realm: &str,
    hop_by_hop: u32,
    end_to_end: u32,
    proxiable: bool,
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(128);
    payload.extend_from_slice(&encode_avp_utf8(avp::SESSION_ID, session_id));
    payload.extend_from_slice(&encode_avp_u32(avp::RESULT_CODE, result_code));
    payload.extend_from_slice(&encode_avp_utf8(avp::ORIGIN_HOST, origin_host));
    payload.extend_from_slice(&encode_avp_utf8(avp::ORIGIN_REALM, origin_realm));
    encode_diameter_message(
        if proxiable { FLAG_PROXIABLE } else { 0 },
        command_code,
        dictionary::RO_APP_ID,
        hop_by_hop,
        end_to_end,
        &payload,
    )
}

/// Send CCR-Initial (start of charging session) with the IMS voice service
/// context and a freshly minted Session-Id. For full control (Session-Id
/// continuity, Rating-Group, SMS context) call [`send_ccr`] directly.
pub async fn send_ccr_initial(
    peer: &Arc<DiameterPeer>,
    subscriber: &SubscriberId,
    ims_data: Option<&ImsChargingData>,
    requested_units: Option<&ServiceUnit>,
) -> Result<CreditControlAnswer, String> {
    send_ccr(
        peer,
        &CreditControlParams {
            request_type: CcRequestType::Initial,
            request_number: 0,
            subscriber,
            service_context_id: SERVICE_CONTEXT_ID_IMS,
            session_id: None,
            ims_data,
            sms_data: None,
            requested_units,
            used_units: None,
            rating_group: None,
            service_identifier: None,
            requested_action: None,
            multiple_services_indicator: true,
            additional_subscribers: &[],
            vcs_data: None,
        },
    )
    .await
}

/// Send CCR-Termination (end of charging session). Pass the INITIAL's
/// `session_id` for continuity.
pub async fn send_ccr_termination(
    peer: &Arc<DiameterPeer>,
    subscriber: &SubscriberId,
    request_number: u32,
    session_id: Option<&str>,
    ims_data: Option<&ImsChargingData>,
    used_units: Option<&ServiceUnit>,
) -> Result<CreditControlAnswer, String> {
    send_ccr(
        peer,
        &CreditControlParams {
            request_type: CcRequestType::Termination,
            request_number,
            subscriber,
            service_context_id: SERVICE_CONTEXT_ID_IMS,
            session_id,
            ims_data,
            sms_data: None,
            requested_units: None,
            used_units,
            rating_group: None,
            service_identifier: None,
            requested_action: None,
            multiple_services_indicator: false,
            additional_subscribers: &[],
            vcs_data: None,
        },
    )
    .await
}

/// Send CCR-Event (one-shot IEC event charging, e.g. SMS/RCS DIRECT_DEBITING).
pub async fn send_ccr_event(
    peer: &Arc<DiameterPeer>,
    subscriber: &SubscriberId,
    service_context_id: &str,
    ims_data: Option<&ImsChargingData>,
    sms_data: Option<&SmsChargingData>,
    requested_action: Option<u32>,
) -> Result<CreditControlAnswer, String> {
    send_ccr(
        peer,
        &CreditControlParams {
            request_type: CcRequestType::Event,
            request_number: 0,
            subscriber,
            service_context_id,
            session_id: None,
            ims_data,
            sms_data,
            requested_units: None,
            used_units: None,
            rating_group: None,
            service_identifier: None,
            requested_action,
            multiple_services_indicator: false,
            additional_subscribers: &[],
            vcs_data: None,
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── 3GPP enum compliance (RFC 4006 + TS 32.299) ─────────────────────

    #[test]
    fn cc_request_type_rfc4006_values() {
        assert_eq!(CcRequestType::Initial.as_u32(), 1);
        assert_eq!(CcRequestType::Update.as_u32(), 2);
        assert_eq!(CcRequestType::Termination.as_u32(), 3);
        assert_eq!(CcRequestType::Event.as_u32(), 4);
    }

    #[test]
    fn cc_request_type_labels() {
        assert_eq!(CcRequestType::Initial.label(), "INITIAL");
        assert_eq!(CcRequestType::Update.label(), "UPDATE");
        assert_eq!(CcRequestType::Termination.label(), "TERMINATION");
        assert_eq!(CcRequestType::Event.label(), "EVENT");
    }

    #[test]
    fn subscriber_id_kind_rfc4006_values() {
        assert_eq!(SubscriberIdKind::EndUserE164.as_u32(), 0);
        assert_eq!(SubscriberIdKind::EndUserImsi.as_u32(), 1);
        assert_eq!(SubscriberIdKind::EndUserSipUri.as_u32(), 2);
        assert_eq!(SubscriberIdKind::EndUserNai.as_u32(), 3);
        assert_eq!(SubscriberIdKind::EndUserPrivate.as_u32(), 4);
    }

    /// TS 32.299 V18 clause 7.2.177 defines exactly three values.
    #[test]
    fn node_role_ts32299_values() {
        assert_eq!(NodeRole::OriginatingRole.as_u32(), 0);
        assert_eq!(NodeRole::TerminatingRole.as_u32(), 1);
        assert_eq!(NodeRole::ForwardingRole.as_u32(), 2);
    }

    /// Each role reaches the wire as the clause value, inside IMS-Information.
    #[test]
    fn node_role_encodes_to_the_clause_value() {
        for (role, value) in [
            (NodeRole::OriginatingRole, 0u64),
            (NodeRole::TerminatingRole, 1),
            (NodeRole::ForwardingRole, 2),
        ] {
            let ims = ImsChargingData {
                role_of_node: Some(role),
                ..Default::default()
            };
            let wire = build_ccr_wire_for_test(
                CcRequestType::Initial,
                0,
                &SubscriberId::msisdn("+15551234567"),
                Some(&ims),
                None,
                None,
            );
            let decoded = crate::diameter::codec::decode_diameter(&wire).expect("a CCR");
            let encoded = decoded
                .avps
                .get("Service-Information")
                .and_then(|v| v.get("IMS-Information"))
                .and_then(|v| v.get("Role-of-Node"))
                .and_then(|v| v.as_u64());
            assert_eq!(encoded, Some(value), "{role:?}");
        }
    }

    #[test]
    fn node_role_from_str() {
        assert_eq!(
            NodeRole::from_str_ci("originating"),
            Some(NodeRole::OriginatingRole)
        );
        assert_eq!(
            NodeRole::from_str_ci("ORIG"),
            Some(NodeRole::OriginatingRole)
        );
        assert_eq!(
            NodeRole::from_str_ci("terminating"),
            Some(NodeRole::TerminatingRole)
        );
        assert_eq!(
            NodeRole::from_str_ci("term"),
            Some(NodeRole::TerminatingRole)
        );
        assert_eq!(
            NodeRole::from_str_ci("forwarding"),
            Some(NodeRole::ForwardingRole)
        );
        assert_eq!(
            NodeRole::from_str_ci("orig-cdiv"),
            Some(NodeRole::ForwardingRole)
        );
        // Earlier releases' PROXY/B2BUA values are not Release 18 roles.
        assert_eq!(NodeRole::from_str_ci("proxy"), None);
        assert_eq!(NodeRole::from_str_ci("b2bua"), None);
        assert_eq!(NodeRole::from_str_ci("unknown"), None);
    }

    #[test]
    fn node_functionality_ts32299_values() {
        assert_eq!(NodeFunctionality::SCscf.as_u32(), 0);
        assert_eq!(NodeFunctionality::PCscf.as_u32(), 1);
        assert_eq!(NodeFunctionality::ICscf.as_u32(), 2);
        assert_eq!(NodeFunctionality::Mrfc.as_u32(), 3);
        assert_eq!(NodeFunctionality::Mgcf.as_u32(), 4);
        assert_eq!(NodeFunctionality::Bgcf.as_u32(), 5);
        assert_eq!(NodeFunctionality::ApplicationServer.as_u32(), 6);
        assert_eq!(NodeFunctionality::Ibcf.as_u32(), 7);
        // TS 32.299 §7.2.113; Wireshark's dictionary.xml agrees. The table
        // pinned here before had 8 = "S-CSCF restore", 9 = E-CSCF,
        // 10 = ATCF, 11 = MMTel: an E-CSCF record went out as a P-GW one.
        assert_eq!(NodeFunctionality::SGw.as_u32(), 8);
        assert_eq!(NodeFunctionality::PGw.as_u32(), 9);
        assert_eq!(NodeFunctionality::Hsgw.as_u32(), 10);
        assert_eq!(NodeFunctionality::Ecscf.as_u32(), 11);
        assert_eq!(NodeFunctionality::Mme.as_u32(), 12);
        assert_eq!(NodeFunctionality::Trf.as_u32(), 13);
        assert_eq!(NodeFunctionality::Tf.as_u32(), 14);
        assert_eq!(NodeFunctionality::Atcf.as_u32(), 15);
        assert_eq!(NodeFunctionality::ProxyFunction.as_u32(), 16);
        assert_eq!(NodeFunctionality::Epdg.as_u32(), 17);
        assert_eq!(NodeFunctionality::Tdf.as_u32(), 18);
        assert_eq!(NodeFunctionality::Twag.as_u32(), 19);
        assert_eq!(NodeFunctionality::Scef.as_u32(), 20);
        assert_eq!(NodeFunctionality::IwkScef.as_u32(), 21);
    }

    /// Known-answer bytes for VCS-Information (TS 32.299, AVP 3410), built
    /// by hand from the RFC 6733 §4.1 AVP header: code, V+M flags (0xC0),
    /// 24-bit length, vendor 10415 (0x28AF), data padded to 32 bits. Members
    /// in the order of the TS 32.299 ABNF: MSC-Address (3417) before
    /// Forwarding-Pending (3415).
    #[test]
    fn vcs_information_encodes_to_the_known_answer() {
        let vcs = VcsInformation {
            msc_address: Some(vec![0x21, 0x43, 0x65]),
            forwarding_pending: Some(1),
            ..Default::default()
        };
        let expected: Vec<u8> = vec![
            0x00, 0x00, 0x0d, 0x52, 0xc0, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x28,
            0xaf, // 3410, 44
            0x00, 0x00, 0x0d, 0x59, 0xc0, 0x00, 0x00, 0x0f, 0x00, 0x00, 0x28,
            0xaf, // 3417, 15
            0x21, 0x43, 0x65, 0x00, // TBCD digits 123456 + 1 pad
            0x00, 0x00, 0x0d, 0x57, 0xc0, 0x00, 0x00, 0x10, 0x00, 0x00, 0x28,
            0xaf, // 3415, 16
            0x00, 0x00, 0x00, 0x01, // FORWARDING_PENDING
        ];
        assert_eq!(vcs.encode_vcs_information_avp(), expected);
    }

    /// Basic-Service-Code (3411) groups Bearer-Service (854) and Teleservice
    /// (3413); ISUP-Cause (3416) its location, value, diagnostics.
    #[test]
    fn vcs_information_nests_its_two_groups() {
        let vcs = VcsInformation {
            basic_service_code: Some(BasicServiceCode {
                bearer_service: None,
                teleservice: Some(vec![0x11]),
            }),
            isup_cause: Some(IsupCause {
                location: None,
                value: Some(16),
                diagnostics: None,
            }),
            ..Default::default()
        };
        let expected: Vec<u8> = vec![
            0x00, 0x00, 0x0d, 0x52, 0xc0, 0x00, 0x00, 0x44, 0x00, 0x00, 0x28,
            0xaf, // 3410, 68
            0x00, 0x00, 0x0d, 0x53, 0xc0, 0x00, 0x00, 0x1c, 0x00, 0x00, 0x28,
            0xaf, // 3411, 28
            0x00, 0x00, 0x0d, 0x55, 0xc0, 0x00, 0x00, 0x0d, 0x00, 0x00, 0x28,
            0xaf, // 3413, 13
            0x11, 0x00, 0x00, 0x00, // telephony + 3 pad
            0x00, 0x00, 0x0d, 0x58, 0xc0, 0x00, 0x00, 0x1c, 0x00, 0x00, 0x28,
            0xaf, // 3416, 28
            0x00, 0x00, 0x0d, 0x60, 0xc0, 0x00, 0x00, 0x10, 0x00, 0x00, 0x28,
            0xaf, // 3424, 16
            0x00, 0x00, 0x00, 0x10, // normal call clearing
        ];
        assert_eq!(vcs.encode_vcs_information_avp(), expected);
    }

    #[test]
    fn node_functionality_from_str() {
        assert_eq!(
            NodeFunctionality::from_str_ci("scscf"),
            Some(NodeFunctionality::SCscf)
        );
        assert_eq!(
            NodeFunctionality::from_str_ci("S-CSCF"),
            Some(NodeFunctionality::SCscf)
        );
        assert_eq!(
            NodeFunctionality::from_str_ci("pcscf"),
            Some(NodeFunctionality::PCscf)
        );
        assert_eq!(
            NodeFunctionality::from_str_ci("as"),
            Some(NodeFunctionality::ApplicationServer)
        );
        assert_eq!(
            NodeFunctionality::from_str_ci("application-server"),
            Some(NodeFunctionality::ApplicationServer)
        );
        assert_eq!(
            NodeFunctionality::from_str_ci("mmtel"),
            Some(NodeFunctionality::ApplicationServer)
        );
        assert_eq!(
            NodeFunctionality::from_str_ci("proxy"),
            Some(NodeFunctionality::ProxyFunction)
        );
        assert_eq!(NodeFunctionality::from_str_ci("bogus"), None);
    }

    // ── Subscriber identity encoding ────────────────────────────────────

    #[test]
    fn subscriber_msisdn_encoding_roundtrip() {
        let sub = SubscriberId::msisdn("+15551234567");
        let encoded = sub.encode();
        let code = u32::from_be_bytes([encoded[0], encoded[1], encoded[2], encoded[3]]);
        assert_eq!(code, avp::SUBSCRIPTION_ID);
        // Decode the grouped AVP to verify children
        let wire = build_ccr_wire_for_test(CcRequestType::Event, 0, &sub, None, None, None);
        let decoded = decode_diameter(&wire).unwrap();
        let sub_id = decoded.avps.get("Subscription-Id").unwrap();
        assert_eq!(
            sub_id.get("Subscription-Id-Type").and_then(|v| v.as_u64()),
            Some(0)
        );
        assert_eq!(
            sub_id.get("Subscription-Id-Data").and_then(|v| v.as_str()),
            Some("+15551234567")
        );
    }

    #[test]
    fn subscriber_imsi_encoding() {
        let sub = SubscriberId::imsi("001011234567890");
        assert_eq!(sub.kind, SubscriberIdKind::EndUserImsi);
        assert_eq!(sub.data, "001011234567890");
    }

    #[test]
    fn subscriber_sip_uri_encoding() {
        let sub = SubscriberId::sip_uri("sip:alice@ims.mnc001.mcc001.3gppnetwork.org");
        assert_eq!(sub.kind, SubscriberIdKind::EndUserSipUri);
    }

    // ── Service unit encoding ───────────────────────────────────────────

    #[test]
    fn requested_service_unit_encoding() {
        let rsu = ServiceUnit {
            time_seconds: Some(3600),
            total_octets: Some(10_000_000),
            input_octets: None,
            output_octets: None,
        };
        let encoded = rsu.encode_as(avp::REQUESTED_SERVICE_UNIT);
        let code = u32::from_be_bytes([encoded[0], encoded[1], encoded[2], encoded[3]]);
        assert_eq!(code, avp::REQUESTED_SERVICE_UNIT);
    }

    #[test]
    fn used_service_unit_encoding() {
        let usu = ServiceUnit {
            time_seconds: Some(120),
            total_octets: None,
            input_octets: Some(50000),
            output_octets: Some(80000),
        };
        let encoded = usu.encode_as(avp::USED_SERVICE_UNIT);
        let code = u32::from_be_bytes([encoded[0], encoded[1], encoded[2], encoded[3]]);
        assert_eq!(code, avp::USED_SERVICE_UNIT);
    }

    #[test]
    fn empty_service_unit_encoding() {
        let empty = ServiceUnit::default();
        let encoded = empty.encode_as(avp::GRANTED_SERVICE_UNIT);
        // Even empty, it should have a valid grouped AVP header
        assert!(!encoded.is_empty());
    }

    // ── IMS charging data encoding (TS 32.299 §7.2.71) ─────────────────

    #[test]
    fn ims_charging_invite_originating() {
        let data = ImsChargingData {
            calling_party: vec!["sip:alice@ims.mnc001.mcc001.3gppnetwork.org".into()],
            called_party: Some("sip:bob@ims.mnc001.mcc001.3gppnetwork.org".into()),
            sip_method: Some("INVITE".into()),
            role_of_node: Some(NodeRole::OriginatingRole),
            node_functionality: Some(NodeFunctionality::SCscf),
            ims_charging_identifier: Some("icid-001011234567890-1709734800".into()),
            ..Default::default()
        };
        let encoded = data.encode_service_information();
        let code = u32::from_be_bytes([encoded[0], encoded[1], encoded[2], encoded[3]]);
        assert_eq!(code, avp::SERVICE_INFORMATION);
        // Service-Information must be substantial with nested IMS-Information
        assert!(encoded.len() > 100);
    }

    #[test]
    fn ims_charging_bye_with_cause_code() {
        let data = ImsChargingData {
            calling_party: vec!["sip:alice@ims.mnc001.mcc001.3gppnetwork.org".into()],
            called_party: Some("sip:bob@ims.mnc001.mcc001.3gppnetwork.org".into()),
            sip_method: Some("BYE".into()),
            role_of_node: Some(NodeRole::OriginatingRole),
            node_functionality: Some(NodeFunctionality::SCscf),
            ims_charging_identifier: Some("icid-bye-test".into()),
            cause_code: Some(0), // Normal call clearing
            ..Default::default()
        };
        let encoded = data.encode_service_information();
        assert!(!encoded.is_empty());
    }

    #[test]
    fn ims_charging_with_event_type() {
        let data = ImsChargingData {
            event: Some("reg".into()),
            role_of_node: Some(NodeRole::OriginatingRole),
            node_functionality: Some(NodeFunctionality::PCscf),
            ..Default::default()
        };
        let encoded = data.encode_service_information();
        assert!(!encoded.is_empty());
    }

    #[test]
    fn ims_charging_minimal() {
        let data = ImsChargingData::default();
        let encoded = data.encode_service_information();
        // Even with no fields, the nested grouped structure is present
        assert!(!encoded.is_empty());
    }

    #[test]
    fn ims_charging_with_user_session_id() {
        let data = ImsChargingData {
            user_session_id: Some("call-id-1234@example.com".into()),
            node_functionality: Some(NodeFunctionality::SCscf),
            role_of_node: Some(NodeRole::OriginatingRole),
            ..Default::default()
        };
        let _encoded = data.encode_service_information();
        let wire = build_acr_like_wire_for_test(&data);
        let decoded = decode_diameter(&wire).unwrap();
        let svc = decoded.avps.get("Service-Information").unwrap();
        let ims = svc.get("IMS-Information").unwrap();
        assert_eq!(
            ims.get("User-Session-Id").and_then(|v| v.as_str()),
            Some("call-id-1234@example.com")
        );
    }

    #[test]
    fn ims_charging_with_time_stamps() {
        use std::time::{Duration, UNIX_EPOCH};
        let request_time = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let response_time = UNIX_EPOCH + Duration::from_secs(1_700_000_002);
        let data = ImsChargingData {
            sip_method: Some("INVITE".into()),
            request_timestamp: Some(request_time),
            response_timestamp: Some(response_time),
            ..Default::default()
        };
        let wire = build_acr_like_wire_for_test(&data);
        let decoded = decode_diameter(&wire).unwrap();
        let ts = decoded
            .avps
            .get("Service-Information")
            .and_then(|s| s.get("IMS-Information"))
            .and_then(|i| i.get("Time-Stamps"))
            .expect("Time-Stamps grouped AVP missing");
        assert_eq!(
            ts.get("SIP-Request-Timestamp").and_then(|v| v.as_u64()),
            Some(1_700_000_000)
        );
        assert_eq!(
            ts.get("SIP-Response-Timestamp").and_then(|v| v.as_u64()),
            Some(1_700_000_002)
        );
    }

    #[test]
    fn ims_charging_with_inter_operator_identifier() {
        let data = ImsChargingData {
            originating_ioi: Some("home1.net".into()),
            terminating_ioi: Some("home2.net".into()),
            ..Default::default()
        };
        let wire = build_acr_like_wire_for_test(&data);
        let decoded = decode_diameter(&wire).unwrap();
        let ioi = decoded
            .avps
            .get("Service-Information")
            .and_then(|s| s.get("IMS-Information"))
            .and_then(|i| i.get("Inter-Operator-Identifier"))
            .expect("Inter-Operator-Identifier grouped AVP missing");
        assert_eq!(
            ioi.get("Originating-IOI").and_then(|v| v.as_str()),
            Some("home1.net")
        );
        assert_eq!(
            ioi.get("Terminating-IOI").and_then(|v| v.as_str()),
            Some("home2.net")
        );
    }

    #[test]
    fn ims_charging_with_application_server_information_grouped() {
        // TS 32.299 §7.2.5: Application-Server is wrapped in the
        // Application-Server-Information grouped AVP, not emitted bare
        // inside IMS-Information.
        let data = ImsChargingData {
            application_server: Some("sip:mmtel.ims.example.com".into()),
            application_provided_called_party_address: Some("sip:bob@example.com".into()),
            node_functionality: Some(NodeFunctionality::ApplicationServer),
            ..Default::default()
        };
        let wire = build_acr_like_wire_for_test(&data);
        let decoded = decode_diameter(&wire).unwrap();
        let asi = decoded
            .avps
            .get("Service-Information")
            .and_then(|s| s.get("IMS-Information"))
            .and_then(|i| i.get("Application-Server-Information"))
            .expect("Application-Server-Information grouped AVP missing");
        assert_eq!(
            asi.get("Application-Server").and_then(|v| v.as_str()),
            Some("sip:mmtel.ims.example.com")
        );
        assert_eq!(
            asi.get("Application-Provided-Called-Party-Address")
                .and_then(|v| v.as_str()),
            Some("sip:bob@example.com")
        );
    }

    #[test]
    fn ims_charging_with_trunk_group_id_grouped() {
        // TS 32.299 §7.2.71: Trunk-Group-Id is grouped, carrying
        // optional Incoming- and Outgoing-Trunk-Group-Id children.
        // Required for BGCF/MGCF settlement charging.
        let data = ImsChargingData {
            incoming_trunk_group_id: Some("trunk-in-001".into()),
            outgoing_trunk_group_id: Some("carrier-A".into()),
            node_functionality: Some(NodeFunctionality::Bgcf),
            ..Default::default()
        };
        let wire = build_acr_like_wire_for_test(&data);
        let decoded = decode_diameter(&wire).unwrap();
        let trunk = decoded
            .avps
            .get("Service-Information")
            .and_then(|s| s.get("IMS-Information"))
            .and_then(|i| i.get("Trunk-Group-Id"))
            .expect("Trunk-Group-Id grouped AVP missing");
        assert_eq!(
            trunk
                .get("Incoming-Trunk-Group-Id")
                .and_then(|v| v.as_str()),
            Some("trunk-in-001")
        );
        assert_eq!(
            trunk
                .get("Outgoing-Trunk-Group-Id")
                .and_then(|v| v.as_str()),
            Some("carrier-A")
        );
    }

    #[test]
    fn ims_charging_outgoing_trunk_group_id_only() {
        let data = ImsChargingData {
            outgoing_trunk_group_id: Some("carrier-A".into()),
            ..Default::default()
        };
        let wire = build_acr_like_wire_for_test(&data);
        let decoded = decode_diameter(&wire).unwrap();
        let trunk = decoded
            .avps
            .get("Service-Information")
            .and_then(|s| s.get("IMS-Information"))
            .and_then(|i| i.get("Trunk-Group-Id"))
            .expect("Trunk-Group-Id grouped AVP missing");
        assert_eq!(
            trunk
                .get("Outgoing-Trunk-Group-Id")
                .and_then(|v| v.as_str()),
            Some("carrier-A")
        );
        assert!(trunk.get("Incoming-Trunk-Group-Id").is_none());
    }

    #[test]
    fn ims_charging_with_visited_network_id() {
        let data = ImsChargingData {
            visited_network_id: Some("visited.example.com".into()),
            ..Default::default()
        };
        let wire = build_acr_like_wire_for_test(&data);
        let decoded = decode_diameter(&wire).unwrap();
        let ims = decoded
            .avps
            .get("Service-Information")
            .and_then(|s| s.get("IMS-Information"))
            .unwrap();
        assert_eq!(
            ims.get("IMS-Visited-Network-Identifier")
                .and_then(|v| v.as_str()),
            Some("visited.example.com")
        );
    }

    /// Helper: wrap an `ImsChargingData` Service-Information block in a
    /// minimal Diameter message so the standard decoder can be used to
    /// inspect grouped AVP children.
    fn build_acr_like_wire_for_test(data: &ImsChargingData) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&encode_avp_utf8(avp::SESSION_ID, "test;sess"));
        payload.extend_from_slice(&encode_avp_utf8(avp::ORIGIN_HOST, "scscf.example.com"));
        payload.extend_from_slice(&encode_avp_utf8(avp::ORIGIN_REALM, "example.com"));
        payload.extend_from_slice(&encode_avp_utf8(avp::DESTINATION_REALM, "example.com"));
        payload.extend_from_slice(&data.encode_service_information());
        encode_diameter_message(
            FLAG_REQUEST | FLAG_PROXIABLE,
            dictionary::CMD_ACCOUNTING,
            dictionary::RF_APP_ID,
            1,
            2,
            &payload,
        )
    }

    // ── CCA parsing ─────────────────────────────────────────────────────

    #[test]
    fn cca_initial_success_with_grant() {
        let json = serde_json::json!({
            "Result-Code": 2001,
            "CC-Request-Type": 1,
            "CC-Request-Number": 0,
            "Granted-Service-Unit": {
                "CC-Time": 3600,
                "CC-Total-Octets": 10000000
            },
            "Validity-Time": 1800
        });
        let answer = parse_cca(&json);
        assert!(answer.is_success());
        assert_eq!(answer.request_type, Some(1));
        assert_eq!(answer.request_number, Some(0));
        assert_eq!(answer.granted_time, Some(3600));
        assert_eq!(answer.granted_total_octets, Some(10_000_000));
        assert_eq!(answer.validity_time, Some(1800));
    }

    #[test]
    fn cca_credit_limit_reached() {
        let json = serde_json::json!({
            "Result-Code": 4012,
            "CC-Request-Type": 2,
            "CC-Request-Number": 5
        });
        let answer = parse_cca(&json);
        assert!(!answer.is_success());
        assert_eq!(answer.result_code, 4012);
        assert_eq!(answer.request_type, Some(2));
        assert!(answer.granted_time.is_none());
        assert!(answer.granted_total_octets.is_none());
    }

    #[test]
    fn cca_termination_no_grant() {
        let json = serde_json::json!({
            "Result-Code": 2001,
            "CC-Request-Type": 3,
            "CC-Request-Number": 10
        });
        let answer = parse_cca(&json);
        assert!(answer.is_success());
        assert_eq!(answer.request_type, Some(3));
        assert!(answer.granted_time.is_none());
    }

    #[test]
    fn cca_minimal_response() {
        let json = serde_json::json!({"Result-Code": 2001});
        let answer = parse_cca(&json);
        assert!(answer.is_success());
        assert!(answer.request_type.is_none());
        assert!(answer.validity_time.is_none());
    }

    #[test]
    fn cca_grant_inside_mscc() {
        // A 3GPP OCS (and CGRateS in 3GPP-template mode) returns the grant
        // inside Multiple-Services-Credit-Control — the prior parser read only
        // the command level and missed it entirely.
        let json = serde_json::json!({
            "Result-Code": 2001,
            "CC-Request-Type": 1,
            "Multiple-Services-Credit-Control": {
                "Granted-Service-Unit": { "CC-Time": 30 },
                "Validity-Time": 60
            }
        });
        let answer = parse_cca(&json);
        assert!(answer.is_success());
        assert_eq!(
            answer.granted_time,
            Some(30),
            "grant must be read from inside MSCC"
        );
        assert_eq!(answer.validity_time, Some(60));
    }

    #[test]
    fn cca_mscc_result_overrides_command_success() {
        // Command-level 2001 but a per-service 4012 inside MSCC means the
        // service was denied (RFC 8506 §5.1.2).
        let json = serde_json::json!({
            "Result-Code": 2001,
            "Multiple-Services-Credit-Control": { "Result-Code": 4012 }
        });
        let answer = parse_cca(&json);
        assert!(!answer.is_success());
        assert_eq!(answer.result_code, 4012);
    }

    /// TS 32.276 table 6.3.1.4.2: the OCS answers a Proxy Function with
    /// Tariff-Time-Change inside the Granted-Service-Unit (RFC 8506 §8.17)
    /// and Free Format Data as PS-Free-Format-Data in
    /// Service-Information / VCS-Information. Decoded from wire bytes so the
    /// dictionary path is the one exercised.
    #[test]
    fn cca_carries_the_tariff_change_and_free_format_data_of_a_vcs_grant() {
        let tariff_change = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_800_003_600);
        let mut granted = encode_avp_u32(avp::CC_TIME, 300);
        granted.extend_from_slice(&encode_avp_time(avp::TARIFF_TIME_CHANGE, tariff_change));
        let mut mscc = encode_avp_grouped(avp::GRANTED_SERVICE_UNIT, &granted);
        mscc.extend_from_slice(&encode_avp_u32(avp::VALIDITY_TIME, 600));
        let vcs = encode_avp_grouped_3gpp(
            avp::VCS_INFORMATION,
            &encode_avp_octet_3gpp(avp::PS_FREE_FORMAT_DATA, &[0x30, 0x03, 0x80, 0x01, 0x07]),
        );
        let mut avps = encode_avp_utf8(avp::SESSION_ID, "pf.example;1;1");
        avps.extend_from_slice(&encode_avp_u32(avp::RESULT_CODE, 2001));
        avps.extend_from_slice(&encode_avp_grouped(
            avp::MULTIPLE_SERVICES_CREDIT_CONTROL,
            &mscc,
        ));
        avps.extend_from_slice(&encode_avp_grouped_3gpp(avp::SERVICE_INFORMATION, &vcs));
        let wire = encode_diameter_message(
            0,
            dictionary::CMD_CREDIT_CONTROL,
            dictionary::RO_APP_ID,
            1,
            2,
            &avps,
        );
        let message = decode_diameter(&wire).expect("a CCA");
        let answer = parse_cca(&message.avps);
        assert_eq!(answer.granted_time, Some(300));
        assert_eq!(answer.validity_time, Some(600));
        assert_eq!(answer.tariff_time_change, Some(1_800_003_600));
        assert_eq!(
            answer.free_format_data.as_deref(),
            Some(&[0x30, 0x03, 0x80, 0x01, 0x07][..])
        );
    }

    #[test]
    fn vcs_overlay_replaces_only_what_the_update_carries() {
        let mut held = VcsInformation {
            msc_address: Some(vec![0x21, 0x43]),
            forwarding_pending: Some(1),
            ..Default::default()
        };
        held.overlay(VcsInformation {
            forwarding_pending: Some(0),
            isup_cause: Some(IsupCause {
                value: Some(16),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert_eq!(held.msc_address, Some(vec![0x21, 0x43]));
        assert_eq!(held.forwarding_pending, Some(0));
        assert_eq!(held.isup_cause.and_then(|cause| cause.value), Some(16));
    }

    #[test]
    fn cca_final_unit_action_terminate_inside_mscc() {
        let json = serde_json::json!({
            "Result-Code": 2001,
            "Multiple-Services-Credit-Control": {
                "Granted-Service-Unit": { "CC-Time": 10 },
                "Final-Unit-Indication": { "Final-Unit-Action": 0 }
            }
        });
        let answer = parse_cca(&json);
        assert_eq!(answer.granted_time, Some(10), "final grant still consumed");
        assert_eq!(answer.final_unit_action, Some(0), "TERMINATE (0)");
    }

    #[test]
    fn credit_control_avps_use_rfc8506_codes_on_the_wire() {
        // Raw known-answer (independent of the dictionary name mapping): the
        // first 4 octets of each encoded AVP are its RFC 8506 code. This is the
        // byte-level gate that a real OCS parses.
        let code_of = |bytes: &[u8]| u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        assert_eq!(code_of(&encode_avp_u32(avp::CC_TIME, 30)), 420, "CC-Time");
        assert_eq!(
            code_of(&encode_avp_grouped(avp::GRANTED_SERVICE_UNIT, &[])),
            431,
            "Granted-Service-Unit"
        );
        assert_eq!(
            code_of(&encode_avp_grouped(
                avp::MULTIPLE_SERVICES_CREDIT_CONTROL,
                &[]
            )),
            456,
            "Multiple-Services-Credit-Control (base, vendor 0)"
        );
        assert_eq!(
            code_of(&encode_avp_u32(avp::RATING_GROUP, 1)),
            432,
            "Rating-Group"
        );
        assert_eq!(
            code_of(&encode_avp_u32(avp::FINAL_UNIT_ACTION, 0)),
            449,
            "Final-Unit-Action"
        );
        assert_eq!(
            code_of(&encode_avp_utf8(
                avp::SERVICE_CONTEXT_ID,
                SERVICE_CONTEXT_ID_IMS
            )),
            461,
            "Service-Context-Id"
        );
    }

    #[test]
    fn scur_ccr_nests_units_in_a_single_mscc() {
        // When Rating-Group is present the units go inside one MSCC (SCUR),
        // never at command level (RFC 8506 §5.1.2). Build the payload the way
        // send_ccr does and decode it back.
        let mut mscc = Vec::new();
        mscc.extend_from_slice(&encode_avp_u32(avp::RATING_GROUP, 100));
        let rsu = ServiceUnit {
            time_seconds: Some(30),
            ..Default::default()
        };
        mscc.extend_from_slice(&rsu.encode_as(avp::REQUESTED_SERVICE_UNIT));
        let mut payload = Vec::new();
        payload.extend_from_slice(&encode_avp_utf8(avp::SESSION_ID, "ro;kat;1"));
        payload.extend_from_slice(&encode_avp_utf8(
            avp::SERVICE_CONTEXT_ID,
            SERVICE_CONTEXT_ID_IMS,
        ));
        payload.extend_from_slice(&encode_avp_u32(avp::CC_REQUEST_TYPE, 1));
        payload.extend_from_slice(&encode_avp_grouped(
            avp::MULTIPLE_SERVICES_CREDIT_CONTROL,
            &mscc,
        ));
        let wire = encode_diameter_message(
            FLAG_REQUEST | FLAG_PROXIABLE,
            dictionary::CMD_CREDIT_CONTROL,
            dictionary::RO_APP_ID,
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
            Some(SERVICE_CONTEXT_ID_IMS)
        );
        // Units are inside the MSCC, not at command level.
        assert!(decoded.avps.get("Requested-Service-Unit").is_none());
        let mscc_decoded = decoded
            .avps
            .get("Multiple-Services-Credit-Control")
            .expect("MSCC present");
        assert_eq!(
            mscc_decoded.get("Rating-Group").and_then(|v| v.as_u64()),
            Some(100)
        );
        assert_eq!(
            mscc_decoded
                .get("Requested-Service-Unit")
                .and_then(|r| r.get("CC-Time"))
                .and_then(|v| v.as_u64()),
            Some(30)
        );
    }

    // ── CCR wire-format roundtrip ───────────────────────────────────────

    /// Helper: build a CCR on the wire for testing (bypasses peer).
    fn build_ccr_wire_for_test(
        request_type: CcRequestType,
        request_number: u32,
        subscriber: &SubscriberId,
        ims_data: Option<&ImsChargingData>,
        requested_units: Option<&ServiceUnit>,
        used_units: Option<&ServiceUnit>,
    ) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&encode_avp_utf8(avp::SESSION_ID, "ro;test;sess;1"));
        payload.extend_from_slice(&encode_avp_u32(
            avp::AUTH_APPLICATION_ID,
            dictionary::RO_APP_ID,
        ));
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
        payload.extend_from_slice(&encode_avp_u32(avp::CC_REQUEST_TYPE, request_type.as_u32()));
        payload.extend_from_slice(&encode_avp_u32(avp::CC_REQUEST_NUMBER, request_number));
        payload.extend_from_slice(&subscriber.encode());
        if let Some(rsu) = requested_units {
            payload.extend_from_slice(&rsu.encode_as(avp::REQUESTED_SERVICE_UNIT));
        }
        if let Some(usu) = used_units {
            payload.extend_from_slice(&usu.encode_as(avp::USED_SERVICE_UNIT));
        }
        if let Some(ims) = ims_data {
            payload.extend_from_slice(&ims.encode_service_information());
        }
        encode_diameter_message(
            FLAG_REQUEST | FLAG_PROXIABLE,
            dictionary::CMD_CREDIT_CONTROL,
            dictionary::RO_APP_ID,
            1,
            2,
            &payload,
        )
    }

    #[test]
    fn ccr_initial_wire_roundtrip() {
        let sub = SubscriberId::msisdn("+15551234567");
        let rsu = ServiceUnit {
            time_seconds: Some(3600),
            ..Default::default()
        };
        let ims = ImsChargingData {
            calling_party: vec!["sip:alice@ims.mnc001.mcc001.3gppnetwork.org".into()],
            called_party: Some("sip:bob@ims.mnc001.mcc001.3gppnetwork.org".into()),
            sip_method: Some("INVITE".into()),
            role_of_node: Some(NodeRole::OriginatingRole),
            node_functionality: Some(NodeFunctionality::SCscf),
            ims_charging_identifier: Some("icid-roundtrip-001".into()),
            ..Default::default()
        };

        let wire = build_ccr_wire_for_test(
            CcRequestType::Initial,
            0,
            &sub,
            Some(&ims),
            Some(&rsu),
            None,
        );
        let decoded = decode_diameter(&wire).unwrap();

        assert!(decoded.is_request);
        assert_eq!(decoded.command_code, dictionary::CMD_CREDIT_CONTROL);
        assert_eq!(decoded.application_id, dictionary::RO_APP_ID);
        assert_eq!(
            decoded.avps.get("Session-Id").and_then(|v| v.as_str()),
            Some("ro;test;sess;1")
        );
        assert_eq!(
            decoded.avps.get("CC-Request-Type").and_then(|v| v.as_u64()),
            Some(1)
        );
        assert_eq!(
            decoded
                .avps
                .get("CC-Request-Number")
                .and_then(|v| v.as_u64()),
            Some(0)
        );

        // Verify nested Service-Information → IMS-Information
        let svc_info = decoded.avps.get("Service-Information").unwrap();
        let ims_info = svc_info.get("IMS-Information").unwrap();
        assert!(ims_info.get("Calling-Party-Address").is_some());
        assert!(ims_info.get("Called-Party-Address").is_some());
        assert!(ims_info.get("IMS-Charging-Identifier").is_some());
    }

    #[test]
    fn ccr_termination_wire_roundtrip() {
        let sub = SubscriberId::imsi("001011234567890");
        let usu = ServiceUnit {
            time_seconds: Some(120),
            input_octets: Some(50000),
            output_octets: Some(80000),
            ..Default::default()
        };

        let wire =
            build_ccr_wire_for_test(CcRequestType::Termination, 5, &sub, None, None, Some(&usu));
        let decoded = decode_diameter(&wire).unwrap();

        assert_eq!(
            decoded.avps.get("CC-Request-Type").and_then(|v| v.as_u64()),
            Some(3)
        );
        assert_eq!(
            decoded
                .avps
                .get("CC-Request-Number")
                .and_then(|v| v.as_u64()),
            Some(5)
        );
    }

    #[test]
    fn ccr_event_wire_roundtrip() {
        let sub = SubscriberId::sip_uri("sip:alice@ims.mnc001.mcc001.3gppnetwork.org");
        let wire = build_ccr_wire_for_test(CcRequestType::Event, 0, &sub, None, None, None);
        let decoded = decode_diameter(&wire).unwrap();

        assert_eq!(
            decoded.avps.get("CC-Request-Type").and_then(|v| v.as_u64()),
            Some(4)
        );
        let sub_id = decoded.avps.get("Subscription-Id").unwrap();
        assert_eq!(
            sub_id.get("Subscription-Id-Type").and_then(|v| v.as_u64()),
            Some(2)
        );
    }

    // ── App ID and command code compliance ──────────────────────────────

    #[test]
    fn ro_app_id_is_rfc4006() {
        // Ro uses Auth-Application-Id = 4 (Credit-Control per RFC 4006)
        assert_eq!(dictionary::RO_APP_ID, 4);
    }

    #[test]
    fn ro_command_code_rfc4006() {
        assert_eq!(dictionary::CMD_CREDIT_CONTROL, 272);
    }

    // ── SMS-Information (TS 32.299 §7.2.79) ────────────────────────────

    /// The ACR of an SM with MMS-Information as a `text2pcap` hex dump in
    /// `SIPHON_SMS_MMS_HEX`, for Wireshark to read with its own dictionary
    /// (it shares none of our misreadings). Nothing in an ordinary run.
    #[test]
    fn emit_sms_acr_with_mms_information_for_external_dissection() {
        let Ok(path) = std::env::var("SIPHON_SMS_MMS_HEX") else {
            return;
        };
        let data = SmsChargingData {
            originator_address: Some("001010000000001".into()),
            recipient_address: Some("001010000000002".into()),
            sm_message_type: Some(0),
            message_id: Some("7".into()),
            message_size: Some(140),
            delivery_report_requested: Some(true),
            ..Default::default()
        };
        let mut payload = Vec::new();
        payload.extend_from_slice(&encode_avp_utf8(avp::SESSION_ID, "test;sms"));
        payload.extend_from_slice(&encode_avp_u32(avp::ACCOUNTING_RECORD_TYPE, 1));
        payload.extend_from_slice(&data.encode_service_information());
        let wire = encode_diameter_message(
            FLAG_REQUEST | FLAG_PROXIABLE,
            dictionary::CMD_ACCOUNTING,
            dictionary::RF_APP_ID,
            1,
            2,
            &payload,
        );
        let mut dump = String::new();
        for (offset, chunk) in wire.chunks(16).enumerate() {
            dump.push_str(&format!("{:06x}", offset * 16));
            for byte in chunk {
                dump.push_str(&format!(" {byte:02x}"));
            }
            dump.push('\n');
        }
        std::fs::write(path, dump).expect("a writable hex dump");
    }

    /// TS 32.274 table 6.3.1.1.1: the Message Id (TP-MR), Message Size
    /// (TP-UDL) and Delivery Report Requested (TP-SRR) of an SM go in
    /// MMS-Information (877, TS 32.299 clause 7.2.106), beside SMS-Information.
    /// Octets by hand from RFC 6733 clause 4.1 and the AVP table of TS 32.299
    /// (Message-ID 1210 UTF8String, Message-Size 1212 Unsigned32,
    /// Delivery-Report-Requested 1216 Enumerated YES = 1; V and M set, vendor
    /// 10415), in the order of the MMS-Information ABNF.
    #[test]
    fn sms_message_reference_size_and_report_request_go_in_mms_information() {
        let data = SmsChargingData {
            sm_message_type: Some(0),
            message_id: Some("7".into()),
            message_size: Some(140),
            delivery_report_requested: Some(true),
            ..Default::default()
        };
        #[rustfmt::skip]
        let expected: Vec<u8> = [
            &[0x00, 0x00, 0x03, 0x6d, 0xc0, 0x00, 0x00, 0x3c, 0x00, 0x00, 0x28, 0xaf][..],
            &[0x00, 0x00, 0x04, 0xba, 0xc0, 0x00, 0x00, 0x0d, 0x00, 0x00, 0x28, 0xaf, 0x37, 0x00, 0x00, 0x00],
            &[0x00, 0x00, 0x04, 0xbc, 0xc0, 0x00, 0x00, 0x10, 0x00, 0x00, 0x28, 0xaf, 0x00, 0x00, 0x00, 0x8c],
            &[0x00, 0x00, 0x04, 0xc0, 0xc0, 0x00, 0x00, 0x10, 0x00, 0x00, 0x28, 0xaf, 0x00, 0x00, 0x00, 0x01],
        ]
        .concat();
        let sms = data.encode_sms_information_avp();
        let mut members = sms.clone();
        members.extend_from_slice(&expected);
        assert_eq!(
            data.encode_service_information(),
            encode_avp_grouped_3gpp(avp::SERVICE_INFORMATION, &members)
        );
        // The same when the record is a hybrid with IMS-Information.
        let ims = ImsChargingData::default();
        let mut hybrid = ims.encode_ims_information_avp();
        hybrid.extend_from_slice(&sms);
        hybrid.extend_from_slice(&expected);
        assert_eq!(
            encode_service_information_with(Some(&ims), Some(&data), None),
            encode_avp_grouped_3gpp(avp::SERVICE_INFORMATION, &hybrid)
        );
        // A CDF on this library reads them back by name (the dictionary
        // knows MMS-Information as grouped), not as opaque octets.
        let decoded = decode_sms_service_info(&data);
        let mms = decoded
            .get("Service-Information")
            .and_then(|service| service.get("MMS-Information"))
            .expect("MMS-Information decoded as a group");
        assert_eq!(mms.get("Message-ID").and_then(|v| v.as_str()), Some("7"));
        assert_eq!(mms.get("Message-Size").and_then(|v| v.as_u64()), Some(140));
        assert_eq!(
            mms.get("Delivery-Report-Requested")
                .and_then(|v| v.as_u64()),
            Some(1)
        );
        // Nothing of MMS-Information without any of the three.
        let bare = SmsChargingData {
            sm_message_type: Some(0),
            ..Default::default()
        };
        assert_eq!(
            bare.encode_service_information(),
            encode_avp_grouped_3gpp(avp::SERVICE_INFORMATION, &bare.encode_sms_information_avp())
        );
    }

    /// Roundtrip helper: wrap an `SmsChargingData` Service-Information
    /// block in a minimal ACR-EVENT envelope and decode it.
    fn decode_sms_service_info(data: &SmsChargingData) -> serde_json::Value {
        let mut payload = Vec::new();
        payload.extend_from_slice(&encode_avp_utf8(avp::SESSION_ID, "test;sess"));
        payload.extend_from_slice(&encode_avp_utf8(avp::ORIGIN_HOST, "scscf.example.com"));
        payload.extend_from_slice(&encode_avp_utf8(avp::ORIGIN_REALM, "example.com"));
        payload.extend_from_slice(&encode_avp_utf8(avp::DESTINATION_REALM, "example.com"));
        payload.extend_from_slice(&encode_avp_u32(
            avp::ACCT_APPLICATION_ID,
            dictionary::RF_APP_ID,
        ));
        payload.extend_from_slice(&encode_avp_u32(avp::ACCOUNTING_RECORD_TYPE, 1));
        payload.extend_from_slice(&encode_avp_u32(avp::ACCOUNTING_RECORD_NUMBER, 0));
        payload.extend_from_slice(&data.encode_service_information());
        let wire = encode_diameter_message(
            FLAG_REQUEST | FLAG_PROXIABLE,
            dictionary::CMD_ACCOUNTING,
            dictionary::RF_APP_ID,
            1,
            2,
            &payload,
        );
        decode_diameter(&wire).unwrap().avps
    }

    #[test]
    fn sms_charging_data_minimal_addresses() {
        // Bare-bones SMS event with only calling/called numbers and message type
        let data = SmsChargingData {
            originator_address: Some("0015551234001".into()),
            recipient_address: Some("0015551234002".into()),
            sm_message_type: Some(0), // SUBMISSION
            ..Default::default()
        };
        let avps = decode_sms_service_info(&data);
        let svc_info = avps
            .get("Service-Information")
            .expect("Service-Information");
        let sms_info = svc_info.get("SMS-Information").expect("SMS-Information");

        // SM-Message-Type lives flat under SMS-Information
        assert_eq!(
            sms_info.get("SM-Message-Type").and_then(|v| v.as_u64()),
            Some(0)
        );

        // Originator-Received-Address (calling party) — grouped with
        // Address-Type=1 (MSISDN) + Address-Data
        let orig_addr = sms_info
            .get("Originator-Received-Address")
            .expect("Originator-Received-Address");
        assert_eq!(
            orig_addr.get("Address-Type").and_then(|v| v.as_u64()),
            Some(1)
        );
        assert_eq!(
            orig_addr.get("Address-Data").and_then(|v| v.as_str()),
            Some("0015551234001")
        );

        // Recipient-Info → Recipient-Address (called party) — same shape
        let recip_info = sms_info.get("Recipient-Info").expect("Recipient-Info");
        let recip_addr = recip_info
            .get("Recipient-Address")
            .expect("Recipient-Address inside Recipient-Info");
        assert_eq!(
            recip_addr.get("Address-Type").and_then(|v| v.as_u64()),
            Some(1)
        );
        assert_eq!(
            recip_addr.get("Address-Data").and_then(|v| v.as_str()),
            Some("0015551234002")
        );
    }

    #[test]
    fn sms_charging_data_full_envelope() {
        use std::time::{Duration, UNIX_EPOCH};
        let data = SmsChargingData {
            originator_address: Some("0015551234001".into()),
            recipient_address: Some("0015551234002".into()),
            originator_sccp_address: Some("10.0.0.1".parse().unwrap()),
            recipient_sccp_address: Some("10.0.0.2".parse().unwrap()),
            sm_message_type: Some(0),
            reply_path_requested: Some(0),
            sm_user_data_header: Some(vec![0x05, 0x00, 0x03, 0x42, 0x02, 0x01]),
            sm_service_type: Some(1),
            sms_node: Some(1), // IP-SM-GW
            sm_discharge_time: Some(UNIX_EPOCH + Duration::from_secs(1_700_000_000)),
            number_of_messages_sent: Some(1),
            client_address: Some("10.0.0.3".parse().unwrap()),
            data_coding_scheme: Some(0),
            sms_result: Some(0),
            sm_protocol_id: Some(vec![0x00]),
            sm_status: Some(vec![0x40]),
            application_port_identifier: Some(8080),
            external_identifier: None,
            sm_device_trigger_indicator: Some(0),
            mtc_iwf_address: None,
            originating_ioi: Some("orig.example.com".into()),
            terminating_ioi: Some("term.example.com".into()),
            user_session_id: Some("call-id-abc-123".into()),
            message_id: None,
            message_size: None,
            delivery_report_requested: None,
        };
        let avps = decode_sms_service_info(&data);
        let svc_info = avps
            .get("Service-Information")
            .expect("Service-Information");
        let sms_info = svc_info.get("SMS-Information").expect("SMS-Information");

        assert_eq!(sms_info.get("SMS-Node").and_then(|v| v.as_u64()), Some(1));
        assert_eq!(
            sms_info.get("Client-Address").and_then(|v| v.as_str()),
            Some("10.0.0.3")
        );
        assert_eq!(
            sms_info
                .get("Originator-SCCP-Address")
                .and_then(|v| v.as_str()),
            Some("10.0.0.1")
        );
        assert_eq!(
            sms_info.get("Data-Coding-Scheme").and_then(|v| v.as_i64()),
            Some(0)
        );
        assert_eq!(
            sms_info.get("SM-Discharge-Time").and_then(|v| v.as_u64()),
            Some(1_700_000_000)
        );
        assert_eq!(
            sms_info.get("SM-Message-Type").and_then(|v| v.as_u64()),
            Some(0)
        );
        assert_eq!(
            sms_info
                .get("Reply-Path-Requested")
                .and_then(|v| v.as_u64()),
            Some(0)
        );
        assert_eq!(
            sms_info
                .get("Number-of-Messages-Sent")
                .and_then(|v| v.as_u64()),
            Some(1)
        );
        assert_eq!(
            sms_info.get("SM-Service-Type").and_then(|v| v.as_u64()),
            Some(1)
        );
        assert_eq!(sms_info.get("SMS-Result").and_then(|v| v.as_u64()), Some(0));
        assert_eq!(
            sms_info
                .get("Application-Port-Identifier")
                .and_then(|v| v.as_u64()),
            Some(8080)
        );

        // Recipient-Info carries both the address grouping and the SCCP addr
        let recip_info = sms_info.get("Recipient-Info").expect("Recipient-Info");
        assert_eq!(
            recip_info
                .get("Recipient-SCCP-Address")
                .and_then(|v| v.as_str()),
            Some("10.0.0.2")
        );

        // Inter-Operator-Identifier mirrors the IMS-Information shape
        let ioi = sms_info
            .get("Inter-Operator-Identifier")
            .expect("Inter-Operator-Identifier");
        assert_eq!(
            ioi.get("Originating-IOI").and_then(|v| v.as_str()),
            Some("orig.example.com")
        );
        assert_eq!(
            ioi.get("Terminating-IOI").and_then(|v| v.as_str()),
            Some("term.example.com")
        );

        // User-Session-Id must NOT sit directly under Service-Information —
        // that placement is non-conformant (TS 32.299 §7.2.87 lists no such
        // child) and a strict CDF rejects it. Correlation is via the top-level
        // Session-Id; IMS-Information carries User-Session-Id for hybrid records.
        assert!(
            svc_info.get("User-Session-Id").is_none(),
            "User-Session-Id must not be a direct child of Service-Information"
        );
    }

    #[test]
    fn sms_charging_data_empty_emits_nothing_meaningful() {
        // Default-empty must still emit a Service-Information wrapper with
        // an SMS-Information envelope — callers gate emission upstream.
        let data = SmsChargingData::default();
        let encoded = data.encode_service_information();
        assert!(!encoded.is_empty());
        // Outer AVP code must be Service-Information (873)
        let code = u32::from_be_bytes([encoded[0], encoded[1], encoded[2], encoded[3]]);
        assert_eq!(code, avp::SERVICE_INFORMATION);
    }

    #[test]
    fn sms_charging_data_ipv6_addresses() {
        let data = SmsChargingData {
            client_address: Some("2001:db8::1".parse().unwrap()),
            sm_message_type: Some(0),
            ..Default::default()
        };
        let avps = decode_sms_service_info(&data);
        let sms_info = avps
            .get("Service-Information")
            .and_then(|s| s.get("SMS-Information"))
            .expect("SMS-Information");
        assert_eq!(
            sms_info.get("Client-Address").and_then(|v| v.as_str()),
            Some("2001:db8::1")
        );
    }
}
