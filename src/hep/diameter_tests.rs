use super::*;
use serde_json::json;

const TGPP_VENDOR: Option<u32> = Some(10415);

/// An AVP as RFC 6733 §4.1 lays it out: code, flags (V when vendored, M),
/// 24-bit length of header and value, the vendor, the value, padding to four.
pub(in crate::hep) fn avp(code: u32, vendor: Option<u32>, value: &[u8]) -> Vec<u8> {
    let header = if vendor.is_some() { 12 } else { 8 };
    let length = header + value.len();
    let mut bytes = code.to_be_bytes().to_vec();
    bytes.push(if vendor.is_some() { 0xc0 } else { 0x40 });
    bytes.extend_from_slice(&(length as u32).to_be_bytes()[1..]);
    if let Some(vendor) = vendor {
        bytes.extend_from_slice(&vendor.to_be_bytes());
    }
    bytes.extend_from_slice(value);
    bytes.resize(length.div_ceil(4) * 4, 0);
    bytes
}

pub(in crate::hep) fn u32_avp(code: u32, vendor: Option<u32>, value: u32) -> Vec<u8> {
    avp(code, vendor, &value.to_be_bytes())
}

fn grouped(code: u32, vendor: Option<u32>, members: &[Vec<u8>]) -> Vec<u8> {
    avp(code, vendor, &members.concat())
}

/// Version 1, the flags, command and application, fixed hop-by-hop and
/// end-to-end identifiers, the AVPs.
pub(in crate::hep) fn message(
    flags: u8,
    command: u32,
    application: u32,
    avps: &[Vec<u8>],
) -> Vec<u8> {
    let body = avps.concat();
    let length = HEADER + body.len();
    let mut bytes = vec![1];
    bytes.extend_from_slice(&(length as u32).to_be_bytes()[1..]);
    bytes.push(flags);
    bytes.extend_from_slice(&command.to_be_bytes()[1..]);
    bytes.extend_from_slice(&application.to_be_bytes());
    bytes.extend_from_slice(&0x1a2b_3c4du32.to_be_bytes());
    bytes.extend_from_slice(&0x0000_0007u32.to_be_bytes());
    bytes.extend_from_slice(&body);
    bytes
}

const RX: u32 = 16_777_236;
pub(in crate::hep) const SESSION: &[u8] = b"pcscf.ims.example.org;1700000000;42";

fn origin() -> [Vec<u8>; 2] {
    [
        avp(264, None, b"pcscf.ims.example.org"),
        avp(296, None, b"ims.example.org"),
    ]
}

/// CER (RFC 6733 §5.3.1): Host-IP-Address (Address), Vendor-Id,
/// Product-Name, Supported-Vendor-Id, Auth-Application-Id.
fn cer() -> Vec<u8> {
    let [host, realm] = origin();
    message(
        0x80,
        257,
        0,
        &[
            host,
            realm,
            avp(257, None, &[0, 1, 192, 0, 2, 10]),
            u32_avp(266, None, 10415),
            avp(269, None, b"siphon"),
            u32_avp(265, None, 10415),
            u32_avp(258, None, RX),
        ],
    )
}

/// Rx AAR (TS 29.214 §5.6.1) for a call: Framed-IP-Address, a
/// Subscription-Id with an E.164 number, a Media-Component-Description.
pub(in crate::hep) fn aar() -> Vec<u8> {
    let [host, realm] = origin();
    message(
        0xc0,
        265,
        RX,
        &[
            avp(263, None, SESSION),
            u32_avp(258, None, RX),
            host,
            realm,
            avp(283, None, b"epc.example.org"),
            avp(8, None, &[192, 0, 2, 1]),
            grouped(
                443,
                None,
                &[u32_avp(450, None, 0), avp(444, None, b"001010000000001")],
            ),
            grouped(
                517,
                TGPP_VENDOR,
                &[u32_avp(518, TGPP_VENDOR, 1), u32_avp(520, TGPP_VENDOR, 0)],
            ),
        ],
    )
}

pub(in crate::hep) fn aaa() -> Vec<u8> {
    let [host, realm] = origin();
    message(
        0x40,
        265,
        RX,
        &[
            avp(263, None, SESSION),
            u32_avp(258, None, RX),
            host,
            realm,
            u32_avp(268, None, 2001),
        ],
    )
}

/// Ro CCR-T (TS 32.299 §6.4.2): CC-Request-Type TERMINATION_REQUEST, a
/// Subscription-Id with an IMSI, Event-Timestamp (Time), a
/// Multiple-Services-Credit-Control holding Used-Service-Unit.
pub(in crate::hep) fn ccr_termination() -> Vec<u8> {
    let [host, realm] = origin();
    message(
        0xc0,
        272,
        4,
        &[
            avp(263, None, b"scscf.ims.example.org;1700000000;7"),
            host,
            realm,
            u32_avp(258, None, 4),
            avp(461, None, b"32260@3gpp.org"),
            u32_avp(416, None, 3),
            u32_avp(415, None, 2),
            u32_avp(55, None, 3_908_000_000),
            grouped(
                443,
                None,
                &[u32_avp(450, None, 1), avp(444, None, b"001010123456789")],
            ),
            grouped(456, None, &[grouped(446, None, &[u32_avp(420, None, 61)])]),
        ],
    )
}

pub(in crate::hep) fn cca_termination() -> Vec<u8> {
    let [host, realm] = origin();
    message(
        0x40,
        272,
        4,
        &[
            avp(263, None, b"scscf.ims.example.org;1700000000;7"),
            host,
            realm,
            u32_avp(258, None, 4),
            u32_avp(416, None, 3),
            u32_avp(415, None, 2),
            u32_avp(268, None, 2001),
        ],
    )
}

/// Cx MAA (TS 29.229 §6.1.8) carrying an AKA vector: the expected response
/// and both keys sit in SIP-Auth-Data-Item.
pub(in crate::hep) fn maa() -> Vec<u8> {
    let [host, realm] = origin();
    message(
        0x40,
        303,
        16_777_216,
        &[
            avp(263, None, b"icscf.ims.example.org;1;1"),
            host,
            realm,
            avp(1, None, b"001010000000001@ims.example.org"),
            avp(601, TGPP_VENDOR, b"sip:001010000000001@ims.example.org"),
            u32_avp(607, TGPP_VENDOR, 1),
            grouped(
                612,
                TGPP_VENDOR,
                &[
                    u32_avp(613, TGPP_VENDOR, 1),
                    avp(608, TGPP_VENDOR, b"Digest-AKAv1-MD5"),
                    avp(609, TGPP_VENDOR, &[0x11; 32]),
                    avp(610, TGPP_VENDOR, &[0x22; 8]),
                    avp(625, TGPP_VENDOR, &[0x33; 16]),
                    avp(626, TGPP_VENDOR, &[0x44; 16]),
                ],
            ),
            u32_avp(268, None, 2001),
        ],
    )
}

fn document(message: &[u8], sip_call_id: Option<&str>) -> Value {
    let rendered = render(message, sip_call_id).expect("renders");
    serde_json::from_slice(&rendered.json).expect("valid JSON")
}

#[test]
fn header_fields_follow_heplify_names() {
    let document = document(&aar(), None);
    assert_eq!(document["command"], 265);
    assert_eq!(document["command_name"], "AA");
    assert_eq!(document["command-flags"], 0xc0);
    assert_eq!(document["type"], "Request|Proxyable");
    assert_eq!(document["app-ID"], RX);
    assert_eq!(document["app-name"], "Rx");
    assert_eq!(document["hop-by-hop-ID"], "0x1a2b3c4d");
    assert_eq!(document["end-to-end-ID"], "0x00000007");
}

/// A plain answer has no type, and the base application's zero ID is left
/// out as heplify leaves it out, its name kept.
#[test]
fn zero_and_empty_fields_are_left_out() {
    let mut answer = cer();
    answer[4] = 0;
    let document = document(&answer, None);
    assert!(document.get("type").is_none());
    assert!(document.get("command-flags").is_none());
    assert!(document.get("app-ID").is_none());
    assert_eq!(document["app-name"], "Diameter Common Messages");
    assert_eq!(document["command_name"], "Capabilities-Exchange");
}

#[test]
fn avp_data_follows_the_dictionary_type() {
    let document = document(&cer(), None);
    let avps = document["avps"].as_array().unwrap();
    let by_code = |code: u32| avps.iter().find(|avp| avp["code"] == code).unwrap();
    assert_eq!(by_code(264)["data"], "pcscf.ims.example.org");
    assert_eq!(by_code(264)["name"], "Origin-Host");
    assert_eq!(by_code(257)["data"], "192.0.2.10");
    assert_eq!(by_code(266)["data"], 10415);
    assert_eq!(by_code(265)["data"], 10415);
    // No V bit: neither vendor_id nor vendor.
    assert!(by_code(264).get("vendor").is_none());
    assert!(by_code(264).get("vendor_id").is_none());
}

#[test]
fn grouped_avps_nest_and_vendor_avps_name_their_vendor() {
    let document = document(&aar(), None);
    let avps = document["avps"].as_array().unwrap();
    let media = avps.iter().find(|avp| avp["code"] == 517).unwrap();
    assert_eq!(media["vendor_id"], 10415);
    assert_eq!(media["vendor"], "3GPP");
    let members = media["data"]["avps"].as_array().unwrap();
    assert_eq!(members[0]["code"], 518);
    assert_eq!(members[0]["data"], 1);
    let framed = avps.iter().find(|avp| avp["code"] == 8).unwrap();
    // Framed-IP-Address is an OctetString: base64, as heplify sends it.
    assert_eq!(framed["data"], "wAACAQ==");
}

#[test]
fn time_and_unknown_avps() {
    let document = document(&ccr_termination(), None);
    let avps = document["avps"].as_array().unwrap();
    let timestamp = avps.iter().find(|avp| avp["code"] == 55).unwrap();
    assert_eq!(timestamp["data"], 3_908_000_000u32);

    let unknown = message(0x80, 257, 0, &[avp(99_999, Some(99), b"\x01\x02")]);
    let document = super::tests::document(&unknown, None);
    let avp = &document["avps"][0];
    assert!(avp.get("name").is_none());
    assert!(avp.get("vendor").is_none());
    assert_eq!(avp["vendor_id"], 99);
    assert_eq!(avp["data"], "AQI=");
}

#[test]
fn corr_carries_the_session_the_call_and_the_subscriber() {
    let rx = document(&aar(), Some("call-1@example.org"));
    assert_eq!(
        rx["corr"],
        json!({
            "session_id": "pcscf.ims.example.org;1700000000;42",
            "sip_call_id": "call-1@example.org",
            "msisdn": "001010000000001",
            "ue_ip": "192.0.2.1",
        })
    );
    let ro = document(&ccr_termination(), None);
    assert_eq!(ro["corr"]["imsi"], "001010123456789");
    assert!(ro["corr"].get("sip_call_id").is_none());
    let cx = document(&maa(), None);
    assert_eq!(
        cx["corr"]["public_identity"],
        "sip:001010000000001@ims.example.org"
    );
}

#[test]
fn the_answers_that_close_a_session_are_recognised() {
    assert!(render(&cca_termination(), None).unwrap().ends_session);
    // The request that asks for the end does not end it; its answer does.
    assert!(!render(&ccr_termination(), None).unwrap().ends_session);
    assert!(!render(&aaa(), None).unwrap().ends_session);

    let sta = message(
        0x40,
        275,
        RX,
        &[avp(263, None, SESSION), u32_avp(268, None, 2001)],
    );
    assert!(render(&sta, None).unwrap().ends_session);

    let aca = |record_type| {
        message(
            0x40,
            271,
            3,
            &[avp(263, None, SESSION), u32_avp(480, None, record_type)],
        )
    };
    assert!(render(&aca(4), None).unwrap().ends_session, "STOP");
    assert!(render(&aca(1), None).unwrap().ends_session, "EVENT");
    assert!(!render(&aca(3), None).unwrap().ends_session, "INTERIM");
    assert!(!render(&aca(2), None).unwrap().ends_session, "START");

    let cca_update = message(
        0x40,
        272,
        4,
        &[avp(263, None, SESSION), u32_avp(416, None, 2)],
    );
    assert!(!render(&cca_update, None).unwrap().ends_session);
}

/// The document of a masked MAA holds none of the vector's secret octets.
#[test]
fn a_masked_vector_shows_zeros() {
    let original = maa();
    let masked = crate::diameter::wire::mask_secrets(&original);
    let json = render(&masked, None).unwrap().json;
    let document: Value = serde_json::from_slice(&json).unwrap();
    let item = document["avps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|avp| avp["code"] == 612)
        .unwrap();
    let members = item["data"]["avps"].as_array().unwrap();
    let data = |code: u32| members.iter().find(|avp| avp["code"] == code).unwrap()["data"].clone();
    let engine = base64::engine::general_purpose::STANDARD;
    assert_eq!(data(610), engine.encode([0u8; 8]));
    assert_eq!(data(625), engine.encode([0u8; 16]));
    assert_eq!(data(626), engine.encode([0u8; 16]));
    // SIP-Authenticate (RAND || AUTN) is not a secret and stays.
    assert_eq!(data(609), engine.encode([0x11u8; 32]));
    for secret in [engine.encode([0x22u8; 8]), engine.encode([0x33u8; 16])] {
        assert!(!String::from_utf8_lossy(&json).contains(&secret));
    }
}

#[test]
fn bytes_that_are_not_diameter_render_nothing() {
    assert!(render(b"", None).is_none());
    assert!(render(&[2; 20], None).is_none());
    // A header with no AVPs still renders.
    let empty = message(0x80, 280, 0, &[]);
    let document = document(&empty, None);
    assert!(document.get("avps").is_none());
}

/// The vectors heplify's decoder was run on, by fixture name.
fn vectors() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("cer", cer()),
        ("aar", aar()),
        ("aaa", aaa()),
        ("ccr_termination", ccr_termination()),
        ("cca_termination", cca_termination()),
        ("maa", maa()),
    ]
}

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/hep/diameter");

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The checked-in vectors are these builders' bytes.
#[test]
fn fixture_vectors_are_the_builders_bytes() {
    for (name, bytes) in vectors() {
        let path = format!("{FIXTURES}/{name}.hex");
        let fixture = std::fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("{path}: {error}; expected\n{}", hex(&bytes)));
        assert_eq!(fixture.trim(), hex(&bytes), "{name}");
    }
}

/// Where heplify's per-code table and siphon's dictionary types render the
/// same bytes differently. Each arm proves the bytes are the same; any other
/// difference fails the golden test.
fn same_bytes_rendered_differently(heplify: &Value, siphon: &Value) -> bool {
    let engine = base64::engine::general_purpose::STANDARD;
    match (heplify, siphon) {
        // Supported-Vendor-Id: heplify reads the value as a list of vendors;
        // RFC 6733 §5.3.6 makes it one Unsigned32 per AVP.
        (Value::Array(list), Value::Number(_)) => list.len() == 1 && list[0] == *siphon,
        // An integer AVP heplify's table lacks (CC-Request-Type,
        // CC-Request-Number, Event-Timestamp): heplify sends the four octets
        // as base64, siphon the number they encode.
        (Value::String(encoded), Value::Number(number)) => engine
            .decode(encoded)
            .ok()
            .and_then(|octets| <[u8; 4]>::try_from(octets.as_slice()).ok())
            .is_some_and(|octets| number.as_u64() == Some(u64::from(u32::from_be_bytes(octets)))),
        // A grouped AVP heplify's table does not list (Subscription-Id,
        // Multiple-Services-Credit-Control, Media-Component-Description):
        // heplify sends the value as base64, siphon nests its members. The
        // members heplify's bytes hold are the ones siphon shows.
        (Value::String(encoded), Value::Object(group)) => {
            let Ok(octets) = engine.decode(encoded) else {
                return false;
            };
            let theirs: Vec<u64> = crate::diameter::wire::avps(&octets)
                .map(|avp| u64::from(avp.code))
                .collect();
            let ours: Vec<u64> = group["avps"]
                .as_array()
                .map(|members| members.iter().filter_map(|m| m["code"].as_u64()).collect())
                .unwrap_or_default();
            !theirs.is_empty() && theirs == ours
        }
        // An OctetString whose octets happen to be printable (an AVP outside
        // heplify's table): heplify's text heuristic sends them as text,
        // siphon as base64.
        (Value::String(text), Value::String(encoded)) => {
            engine.decode(encoded).ok().as_deref() == Some(text.as_bytes())
        }
        _ => false,
    }
}

fn compare_avps(name: &str, heplify: &Value, siphon: &Value) {
    let heplify = heplify.as_array().map(Vec::as_slice).unwrap_or_default();
    let siphon = siphon.as_array().map(Vec::as_slice).unwrap_or_default();
    assert_eq!(heplify.len(), siphon.len(), "{name}: AVP count");
    for (theirs, ours) in heplify.iter().zip(siphon) {
        let code = theirs["code"].as_u64().unwrap();
        assert_eq!(theirs["code"], ours["code"], "{name}");
        assert_eq!(
            theirs.get("vendor_id"),
            ours.get("vendor_id"),
            "{name}: {code}"
        );
        match (theirs["data"].get("avps"), ours["data"].get("avps")) {
            (Some(their_group), Some(our_group)) => {
                compare_avps(&format!("{name}/{code}"), their_group, our_group)
            }
            _ if theirs["data"] == ours["data"] => {}
            _ => assert!(
                same_bytes_rendered_differently(&theirs["data"], &ours["data"]),
                "{name}: AVP {code}: heplify {} siphon {}",
                theirs["data"],
                ours["data"]
            ),
        }
    }
}

/// Golden test against heplify's decoder (`src/decoder/diameter.go`): the
/// expected documents were produced by running it on the `.hex` vectors (see
/// `tests/fixtures/hep/diameter/README.md`). The envelope matches key for
/// key; AVPs match on code, vendor and data, or render the same bytes in the
/// ways [`same_bytes_rendered_differently`] allows. Names are each side's own dictionary and are
/// not compared; `corr` is siphon's addition.
#[test]
fn documents_match_heplify() {
    for (name, bytes) in vectors() {
        let path = format!("{FIXTURES}/{name}.heplify.json");
        let heplify: Value = serde_json::from_str(
            &std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{path}: {error}")),
        )
        .unwrap();
        let siphon = document(&bytes, None);
        for key in [
            "command",
            "command-flags",
            "type",
            "app-ID",
            "hop-by-hop-ID",
            "end-to-end-ID",
        ] {
            assert_eq!(heplify.get(key), siphon.get(key), "{name}: {key}");
        }
        let their_keys: Vec<_> = heplify.as_object().unwrap().keys().collect();
        for key in their_keys {
            assert!(siphon.get(key).is_some(), "{name}: siphon lacks {key}");
        }
        compare_avps(name, &heplify["avps"], &siphon["avps"]);
    }
}
