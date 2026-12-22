//! A Diameter message as the JSON document of HEP protocol type 0x38.
//!
//! The document has the shape heplify (the sipcapture capture agent) sends
//! for type 0x38, key for key, so a collector or UI built for heplify's
//! Diameter reads siphon's unchanged:
//!
//! * `command`, `command_name`, `command-flags` (the raw flags octet), `type`
//!   (`Request`, `Proxyable`, `Error`, `reTransmit` joined by `|`, empty for a
//!   plain answer), `app-ID`, `app-name`, `hop-by-hop-ID` and `end-to-end-ID`
//!   as `0x`-prefixed hex, and `avps`. Zero numbers and empty strings are left
//!   out, as heplify leaves them out.
//! * Each AVP is `{code, name, vendor_id, vendor, data}`; `vendor` only when
//!   the V bit is set. Names come from siphon's dictionary.
//! * `data` follows the AVP's dictionary type: a string for UTF8String and
//!   DiameterIdentity, a number for the integer types, Enumerated and Time, an
//!   IP string for Address, the digits for a TBCD string, `{"avps": [...]}` for
//!   Grouped, base64 for OctetString and for an AVP the dictionary does not
//!   know. heplify decides by AVP code from a fixed table; the two agree on
//!   the AVPs that table covers.
//! * `corr`, which heplify does not send: the flat object the HEP registry
//!   asks of signalling JSON types, with the identifiers that tie the message
//!   to a call or subscriber.
//!
//! The document is built from the message after
//! [`crate::diameter::wire::mask_secrets`], so key material and expected
//! responses show as base64 zeros.

use std::net::{Ipv4Addr, Ipv6Addr};

use base64::Engine;
use serde::Serialize;
use serde_json::Value;

use crate::diameter::dictionary::{self, AvpType};
use crate::diameter::wire::{self, AvpView};

/// The Diameter header (RFC 6733 §3).
const HEADER: usize = 20;
/// Nesting a grouped AVP is followed to; deeper ones are base64.
const MAX_DEPTH: u8 = 8;
const TGPP: u32 = 10415;

const FLAG_REQUEST: u8 = 0x80;
const FLAG_PROXYABLE: u8 = 0x40;
const FLAG_ERROR: u8 = 0x20;
const FLAG_RETRANSMIT: u8 = 0x10;

const CMD_ACCOUNTING: u32 = 271;
const CMD_CREDIT_CONTROL: u32 = 272;
const CMD_SESSION_TERMINATION: u32 = 275;

const SESSION_ID: (u32, Option<u32>) = (263, None);
const FRAMED_IP_ADDRESS: (u32, Option<u32>) = (8, None);
const CC_REQUEST_TYPE: (u32, Option<u32>) = (416, None);
const ACCOUNTING_RECORD_TYPE: (u32, Option<u32>) = (480, None);
const SUBSCRIPTION_ID: (u32, Option<u32>) = (443, None);
const SUBSCRIPTION_ID_DATA: (u32, Option<u32>) = (444, None);
const SUBSCRIPTION_ID_TYPE: (u32, Option<u32>) = (450, None);
const PUBLIC_IDENTITY: (u32, Option<u32>) = (601, Some(TGPP));

/// CC-Request-Type TERMINATION_REQUEST (RFC 4006 §8.3).
const TERMINATION_REQUEST: u32 = 3;
/// Accounting-Record-Type EVENT_RECORD and STOP_RECORD (RFC 6733 §9.8.1).
const EVENT_RECORD: u32 = 1;
const STOP_RECORD: u32 = 4;
/// Subscription-Id-Type END_USER_E164 and END_USER_IMSI (RFC 4006 §8.47).
const END_USER_E164: u32 = 0;
const END_USER_IMSI: u32 = 1;

/// One message, rendered.
pub struct Rendered {
    pub json: Vec<u8>,
    pub session_id: Option<String>,
    /// The answer that closes its session: STA, the CCA to a
    /// TERMINATION_REQUEST, the ACA to a STOP or EVENT record.
    pub ends_session: bool,
}

#[derive(Serialize)]
struct Report<'a> {
    #[serde(skip_serializing_if = "is_zero")]
    command: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    command_name: Option<&'static str>,
    #[serde(rename = "command-flags", skip_serializing_if = "is_zero_u8")]
    command_flags: u8,
    #[serde(rename = "type", skip_serializing_if = "String::is_empty")]
    kind: String,
    #[serde(rename = "app-ID", skip_serializing_if = "is_zero")]
    application_id: u32,
    #[serde(rename = "app-name")]
    application_name: &'static str,
    #[serde(rename = "hop-by-hop-ID")]
    hop_by_hop: String,
    #[serde(rename = "end-to-end-ID")]
    end_to_end: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    avps: Vec<Avp>,
    corr: Correlation<'a>,
}

#[derive(Serialize)]
struct Avp {
    code: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'static str>,
    #[serde(skip_serializing_if = "is_zero")]
    vendor_id: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    vendor: Option<&'static str>,
    #[serde(skip_serializing_if = "Value::is_null")]
    data: Value,
}

#[derive(Serialize, Default)]
struct Correlation<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sip_call_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    imsi: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    msisdn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    public_identity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ue_ip: Option<String>,
}

fn is_zero(value: &u32) -> bool {
    *value == 0
}

fn is_zero_u8(value: &u8) -> bool {
    *value == 0
}

/// Render `message` (already masked) as a type 0x38 document. `sip_call_id`
/// is the call its session is bound to, for `corr`. `None` when the bytes
/// are not a Diameter message.
pub fn render(message: &[u8], sip_call_id: Option<&str>) -> Option<Rendered> {
    let header = message.get(..HEADER)?;
    if header[0] != 1 {
        return None;
    }
    let flags = header[4];
    let command = u32::from_be_bytes([0, header[5], header[6], header[7]]);
    let application_id = u32::from_be_bytes([header[8], header[9], header[10], header[11]]);
    let hop_by_hop = u32::from_be_bytes([header[12], header[13], header[14], header[15]]);
    let end_to_end = u32::from_be_bytes([header[16], header[17], header[18], header[19]]);
    let section = wire::message_avps(message)?;

    let mut correlation = Correlation {
        sip_call_id,
        ..Correlation::default()
    };
    let mut cc_request_type = None;
    let mut accounting_record_type = None;
    for avp in wire::avps(section) {
        match (avp.code, avp.vendor) {
            SESSION_ID => correlation.session_id = utf8(avp.value),
            FRAMED_IP_ADDRESS => {
                correlation.ue_ip = <[u8; 4]>::try_from(avp.value)
                    .ok()
                    .map(|octets| Ipv4Addr::from(octets).to_string())
            }
            PUBLIC_IDENTITY => correlation.public_identity = utf8(avp.value),
            CC_REQUEST_TYPE => cc_request_type = unsigned(avp.value),
            ACCOUNTING_RECORD_TYPE => accounting_record_type = unsigned(avp.value),
            SUBSCRIPTION_ID => subscription(avp.value, &mut correlation),
            _ => {}
        }
    }
    let answer = flags & FLAG_REQUEST == 0;
    let ends_session = answer
        && match command {
            CMD_SESSION_TERMINATION => true,
            CMD_CREDIT_CONTROL => cc_request_type == Some(TERMINATION_REQUEST),
            CMD_ACCOUNTING => matches!(accounting_record_type, Some(EVENT_RECORD | STOP_RECORD)),
            _ => false,
        };

    let session_id = correlation.session_id.clone();
    let report = Report {
        command,
        command_name: dictionary::command_name_by_code(command),
        command_flags: flags,
        kind: flag_names(flags),
        application_id,
        application_name: application_name(application_id),
        hop_by_hop: format!("0x{hop_by_hop:08x}"),
        end_to_end: format!("0x{end_to_end:08x}"),
        avps: render_avps(section, 0),
        corr: correlation,
    };
    let json = serde_json::to_vec(&report).ok()?;
    Some(Rendered {
        json,
        session_id,
        ends_session,
    })
}

fn flag_names(flags: u8) -> String {
    [
        (FLAG_REQUEST, "Request"),
        (FLAG_PROXYABLE, "Proxyable"),
        (FLAG_ERROR, "Error"),
        (FLAG_RETRANSMIT, "reTransmit"),
    ]
    .iter()
    .filter(|(bit, _)| flags & bit != 0)
    .map(|(_, name)| *name)
    .collect::<Vec<_>>()
    .join("|")
}

/// The application's name: the IANA name of the base applications, the
/// dictionary's for the rest, `unknown` otherwise.
fn application_name(application_id: u32) -> &'static str {
    match application_id {
        0 => "Diameter Common Messages",
        3 => "Diameter Base Accounting",
        4 => "Diameter Credit Control Application",
        other => dictionary::app_name_by_id(other).unwrap_or("unknown"),
    }
}

fn vendor_name(vendor_id: u32) -> Option<&'static str> {
    match vendor_id {
        0 => Some("IETF"),
        TGPP => Some("3GPP"),
        5535 => Some("3GPP2"),
        13019 => Some("ETSI"),
        _ => None,
    }
}

fn render_avps(section: &[u8], depth: u8) -> Vec<Avp> {
    wire::avps(section)
        .map(|avp| {
            let vendor_id = avp.vendor.unwrap_or(0);
            let definition = dictionary::lookup_avp(avp.code, vendor_id);
            Avp {
                code: avp.code,
                name: definition.map(|definition| definition.name),
                vendor_id,
                vendor: avp.vendor.and_then(vendor_name),
                data: render_data(&avp, definition.map(|d| d.data_type), depth),
            }
        })
        .collect()
}

fn render_data(avp: &AvpView<'_>, data_type: Option<AvpType>, depth: u8) -> Value {
    let value = avp.value;
    let rendered = match data_type {
        Some(AvpType::Grouped) if depth < MAX_DEPTH => {
            let mut group = serde_json::Map::new();
            group.insert(
                "avps".into(),
                serde_json::to_value(render_avps(value, depth + 1)).unwrap_or(Value::Null),
            );
            Some(Value::Object(group))
        }
        Some(AvpType::UTF8String | AvpType::DiameterIdentity) => utf8(value).map(Value::String),
        Some(AvpType::Unsigned32 | AvpType::Enumerated | AvpType::Time) => {
            unsigned(value).map(Value::from)
        }
        Some(AvpType::Integer32) => <[u8; 4]>::try_from(value)
            .ok()
            .map(|octets| Value::from(i32::from_be_bytes(octets))),
        Some(AvpType::Unsigned64) => <[u8; 8]>::try_from(value)
            .ok()
            .map(|octets| Value::from(u64::from_be_bytes(octets))),
        Some(AvpType::Address) => address(value).map(Value::String),
        Some(AvpType::TbcdString) if !value.is_empty() => Some(Value::String(
            crate::diameter::codec::decode_tbcd_digits(value),
        )),
        _ => None,
    };
    rendered
        .unwrap_or_else(|| Value::String(base64::engine::general_purpose::STANDARD.encode(value)))
}

fn utf8(value: &[u8]) -> Option<String> {
    std::str::from_utf8(value).ok().map(String::from)
}

fn unsigned(value: &[u8]) -> Option<u32> {
    <[u8; 4]>::try_from(value).ok().map(u32::from_be_bytes)
}

/// An Address AVP (RFC 6733 §4.3.1): a two-octet family, then the address.
fn address(value: &[u8]) -> Option<String> {
    let (family, address) = value.split_at_checked(2)?;
    match (u16::from_be_bytes([family[0], family[1]]), address.len()) {
        (1, 4) => Some(Ipv4Addr::from(<[u8; 4]>::try_from(address).ok()?).to_string()),
        (2, 16) => Some(Ipv6Addr::from(<[u8; 16]>::try_from(address).ok()?).to_string()),
        _ => None,
    }
}

/// The IMSI or MSISDN a Subscription-Id (RFC 4006 §8.46) names.
fn subscription(group: &[u8], correlation: &mut Correlation<'_>) {
    let mut kind = None;
    let mut data = None;
    for avp in wire::avps(group) {
        match (avp.code, avp.vendor) {
            SUBSCRIPTION_ID_TYPE => kind = unsigned(avp.value),
            SUBSCRIPTION_ID_DATA => data = utf8(avp.value),
            _ => {}
        }
    }
    match kind {
        Some(END_USER_E164) => correlation.msisdn = data,
        Some(END_USER_IMSI) => correlation.imsi = data,
        _ => {}
    }
}

#[cfg(test)]
#[path = "diameter_tests.rs"]
pub(super) mod tests;
