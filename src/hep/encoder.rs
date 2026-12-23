//! HEP v3 (EEP) binary packet encoder.
//!
//! Implements the chunk-based TLV format used by Homer/heplify-server
//! for SIP message capture and correlation.

use std::net::{IpAddr, SocketAddr};

use bytes::{BufMut, BytesMut};

use crate::transport::Transport;

// --- HEP v3 constants ---

const HEP3_MAGIC: &[u8; 4] = b"HEP3";
const CHUNK_HEADER_LEN: u16 = 6; // vendor_id(2) + type_id(2) + length(2)
const GENERIC_VENDOR: u16 = 0x0000;

// Chunk type IDs (generic vendor)
const CHUNK_IP_FAMILY: u16 = 0x0001;
const CHUNK_IP_PROTOCOL: u16 = 0x0002;
const CHUNK_IPV4_SRC: u16 = 0x0003;
const CHUNK_IPV4_DST: u16 = 0x0004;
const CHUNK_IPV6_SRC: u16 = 0x0005;
const CHUNK_IPV6_DST: u16 = 0x0006;
const CHUNK_SRC_PORT: u16 = 0x0007;
const CHUNK_DST_PORT: u16 = 0x0008;
const CHUNK_TIMESTAMP_SEC: u16 = 0x0009;
const CHUNK_TIMESTAMP_USEC: u16 = 0x000a;
const CHUNK_PROTOCOL_TYPE: u16 = 0x000b;
const CHUNK_AGENT_ID: u16 = 0x000c;
const CHUNK_PAYLOAD: u16 = 0x000f;
const CHUNK_CORRELATION_ID: u16 = 0x0011;
/// Capture agent ID, full uint32 range (draft-dubovikov-eep-hep-01 Table 2).
/// Sent next to 0x000c: a receiver that knows it uses it, the others keep
/// reading 0x000c.
const CHUNK_AGENT_ID_FULL: u16 = 0x003e;
/// Capture agent name: what Homer shows as the node (it keeps 128 octets).
const CHUNK_NODE_NAME: u16 = 0x0013;

/// The largest packet the 16-bit total length can state. The extended form
/// (`HEP3-extended-packet-length`) is understood only by collectors that
/// advertise it, so siphon never sends it: a bigger packet is not encoded.
pub const MAX_PACKET_LEN: usize = u16::MAX as usize;

// Address family
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;

/// The IP protocol a captured message rode on (chunk 0x0002).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum IpProtocol {
    Tcp = 6,
    Udp = 17,
    Sctp = 132,
}

impl From<Transport> for IpProtocol {
    fn from(transport: Transport) -> Self {
        match transport {
            // An app session's signalling reaches siphon over HTTPS, so its SIP
            // leg is captured as the TCP it rode in on.
            Transport::Tcp
            | Transport::Tls
            | Transport::WebSocket
            | Transport::WebSocketSecure
            | Transport::App => IpProtocol::Tcp,
            Transport::Sctp => IpProtocol::Sctp,
            Transport::Udp => IpProtocol::Udp,
        }
    }
}

/// What the payload chunk holds (chunk 0x000b, HEP protocol-type registry).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ProtocolType {
    /// The SIP message as sent or received.
    Sip = 0x01,
    /// One Diameter message as a JSON document.
    Diameter = 0x38,
    /// One 5G SBI request or response as a JSON document.
    Sbi = 0x68,
}

/// One packet to encode.
pub struct CaptureInfo<'a> {
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub ip_protocol: IpProtocol,
    pub protocol_type: ProtocolType,
    pub timestamp_secs: u32,
    pub timestamp_usecs: u32,
    pub agent_id: u32,
    /// Chunk 0x0013: the configured `agent_id` as written, so a collector
    /// shows the name rather than the number derived from it.
    pub node_name: Option<&'a [u8]>,
    pub payload: &'a [u8],
    /// Chunk 0x0011: the key that ties the packet to a call or session.
    pub correlation_id: Option<&'a [u8]>,
}

/// Encode a capture into a HEP v3 packet, ready to send to a collector.
///
/// `None` when the packet would be longer than [`MAX_PACKET_LEN`]: its
/// length cannot be stated, so it is not sent at all rather than truncated.
pub fn encode_hep3(info: &CaptureInfo<'_>) -> Option<BytesMut> {
    let is_ipv6 = info.source.is_ipv6() || info.destination.is_ipv6();
    let address_len = if is_ipv6 { 16 } else { 4 };
    let header = usize::from(CHUNK_HEADER_LEN);
    let total_len = 4 + 2 // magic + total length
        + (header + 1) // IP family
        + (header + 1) // IP protocol
        + 2 * (header + address_len)
        + 2 * (header + 2) // ports
        + 2 * (header + 4) // timestamps
        + (header + 1) // protocol type
        + 2 * (header + 4) // agent ID, 0x000c and 0x003e
        + header + info.payload.len()
        + info.correlation_id.map_or(0, |id| header + id.len())
        + info.node_name.map_or(0, |name| header + name.len());
    let total = u16::try_from(total_len).ok()?;

    let mut buffer = BytesMut::with_capacity(total_len);
    buffer.put_slice(HEP3_MAGIC);
    buffer.put_u16(total);

    let family = if is_ipv6 { AF_INET6 } else { AF_INET };
    put_chunk_u8(&mut buffer, CHUNK_IP_FAMILY, family);
    put_chunk_u8(&mut buffer, CHUNK_IP_PROTOCOL, info.ip_protocol as u8);

    match (info.source.ip(), info.destination.ip()) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            put_chunk_bytes(&mut buffer, CHUNK_IPV4_SRC, &src.octets());
            put_chunk_bytes(&mut buffer, CHUNK_IPV4_DST, &dst.octets());
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            put_chunk_bytes(&mut buffer, CHUNK_IPV6_SRC, &src.octets());
            put_chunk_bytes(&mut buffer, CHUNK_IPV6_DST, &dst.octets());
        }
        // Mixed v4/v6: map v4 to v6
        (IpAddr::V4(src), IpAddr::V6(dst)) => {
            put_chunk_bytes(&mut buffer, CHUNK_IPV6_SRC, &src.to_ipv6_mapped().octets());
            put_chunk_bytes(&mut buffer, CHUNK_IPV6_DST, &dst.octets());
        }
        (IpAddr::V6(src), IpAddr::V4(dst)) => {
            put_chunk_bytes(&mut buffer, CHUNK_IPV6_SRC, &src.octets());
            put_chunk_bytes(&mut buffer, CHUNK_IPV6_DST, &dst.to_ipv6_mapped().octets());
        }
    }

    put_chunk_u16(&mut buffer, CHUNK_SRC_PORT, info.source.port());
    put_chunk_u16(&mut buffer, CHUNK_DST_PORT, info.destination.port());
    put_chunk_u32(&mut buffer, CHUNK_TIMESTAMP_SEC, info.timestamp_secs);
    put_chunk_u32(&mut buffer, CHUNK_TIMESTAMP_USEC, info.timestamp_usecs);
    put_chunk_u8(&mut buffer, CHUNK_PROTOCOL_TYPE, info.protocol_type as u8);
    // A plain big-endian uint32, as the draft's own §4 example writes it and as
    // Homer 11 and heplify-server decode it. Draft §3.2.1 describes a uint16 in
    // the first two octets for senders that did that; those collectors would
    // read it as `id << 16`, so it is not used.
    put_chunk_u32(&mut buffer, CHUNK_AGENT_ID, info.agent_id);
    put_chunk_bytes(&mut buffer, CHUNK_PAYLOAD, info.payload);
    put_chunk_u32(&mut buffer, CHUNK_AGENT_ID_FULL, info.agent_id);
    if let Some(correlation_id) = info.correlation_id {
        put_chunk_bytes(&mut buffer, CHUNK_CORRELATION_ID, correlation_id);
    }
    if let Some(node_name) = info.node_name {
        put_chunk_bytes(&mut buffer, CHUNK_NODE_NAME, node_name);
    }
    Some(buffer)
}

/// Write a chunk with a single u8 value.
fn put_chunk_u8(buffer: &mut BytesMut, type_id: u16, value: u8) {
    buffer.put_u16(GENERIC_VENDOR);
    buffer.put_u16(type_id);
    buffer.put_u16(CHUNK_HEADER_LEN + 1);
    buffer.put_u8(value);
}

/// Write a chunk with a u16 value.
fn put_chunk_u16(buffer: &mut BytesMut, type_id: u16, value: u16) {
    buffer.put_u16(GENERIC_VENDOR);
    buffer.put_u16(type_id);
    buffer.put_u16(CHUNK_HEADER_LEN + 2);
    buffer.put_u16(value);
}

/// Write a chunk with a u32 value.
fn put_chunk_u32(buffer: &mut BytesMut, type_id: u16, value: u32) {
    buffer.put_u16(GENERIC_VENDOR);
    buffer.put_u16(type_id);
    buffer.put_u16(CHUNK_HEADER_LEN + 4);
    buffer.put_u32(value);
}

/// Write a chunk with raw bytes.
fn put_chunk_bytes(buffer: &mut BytesMut, type_id: u16, value: &[u8]) {
    buffer.put_u16(GENERIC_VENDOR);
    buffer.put_u16(type_id);
    // Fits: encode_hep3 checked the whole packet against u16 first.
    buffer.put_u16(CHUNK_HEADER_LEN + value.len() as u16);
    buffer.put_slice(value);
}

/// Extract the Call-ID from a raw SIP message for correlation.
///
/// Does a simple line scan — avoids full SIP parse overhead in the capture path.
pub fn extract_call_id(payload: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(payload).ok()?;
    for line in text.split("\r\n") {
        // Check for "Call-ID:" or compact form "i:"
        let value = if let Some(rest) = line.strip_prefix("Call-ID:") {
            Some(rest)
        } else if let Some(rest) = line.strip_prefix("call-id:") {
            Some(rest)
        } else if let Some(rest) = line.strip_prefix("Call-Id:") {
            Some(rest)
        } else if line.starts_with("i:") && line.len() > 2 {
            Some(&line[2..])
        } else {
            None
        };
        if let Some(v) = value {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    fn sample_sip_payload() -> &'static [u8] {
        concat!(
            "INVITE sip:bob@biloxi.com SIP/2.0\r\n",
            "Via: SIP/2.0/UDP pc33.atlanta.com;branch=z9hG4bK776\r\n",
            "Call-ID: a84b4c76e66710@pc33.atlanta.com\r\n",
            "Content-Length: 0\r\n",
            "\r\n",
        )
        .as_bytes()
    }

    fn make_capture_info(payload: &[u8]) -> CaptureInfo<'_> {
        CaptureInfo {
            source: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 5060),
            destination: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 5060),
            ip_protocol: IpProtocol::from(Transport::Udp),
            protocol_type: ProtocolType::Sip,
            timestamp_secs: 1700000000,
            timestamp_usecs: 123456,
            agent_id: 42,
            node_name: None,
            payload,
            correlation_id: Some(b"a84b4c76e66710@pc33.atlanta.com"),
        }
    }

    #[test]
    fn encode_hep3_magic_and_length() {
        let payload = sample_sip_payload();
        let info = make_capture_info(payload);
        let packet = encode_hep3(&info).unwrap();

        // Magic bytes
        assert_eq!(&packet[0..4], b"HEP3");

        // Total length matches actual buffer size
        let total_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
        assert_eq!(total_len, packet.len());
    }

    #[test]
    fn encode_hep3_ipv4_chunks() {
        let payload = sample_sip_payload();
        let info = make_capture_info(payload);
        let packet = encode_hep3(&info).unwrap();

        // Parse chunks after the 6-byte header
        let chunks = parse_chunks(&packet[6..]);

        // IP family = AF_INET (2)
        assert_eq!(chunks.get(&CHUNK_IP_FAMILY).unwrap(), &[AF_INET]);

        // IP protocol = UDP (17)
        assert_eq!(
            chunks.get(&CHUNK_IP_PROTOCOL).unwrap(),
            &[IpProtocol::Udp as u8]
        );

        // Source IPv4
        assert_eq!(chunks.get(&CHUNK_IPV4_SRC).unwrap(), &[192, 168, 1, 10]);

        // Destination IPv4
        assert_eq!(chunks.get(&CHUNK_IPV4_DST).unwrap(), &[10, 0, 0, 1]);

        // Source port
        let src_port = u16::from_be_bytes(
            chunks.get(&CHUNK_SRC_PORT).unwrap()[..2]
                .try_into()
                .unwrap(),
        );
        assert_eq!(src_port, 5060);

        // Destination port
        let dst_port = u16::from_be_bytes(
            chunks.get(&CHUNK_DST_PORT).unwrap()[..2]
                .try_into()
                .unwrap(),
        );
        assert_eq!(dst_port, 5060);
    }

    #[test]
    fn encode_hep3_wildcard_local_resolves_to_advertised() {
        use crate::uac::resolve_via_addr;
        use std::collections::HashMap;

        let payload = sample_sip_payload();

        // siphon bound to the wildcard address — the usual production `listen`
        // config. The raw bind/recv address is unspecified.
        let wildcard = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 5060);

        // The encoder is a faithful writer: hand it the raw wildcard and it emits
        // `0.0.0.0`, which is exactly the leak the pre-fix HEP path produced.
        let raw = CaptureInfo {
            source: wildcard,
            ..make_capture_info(payload)
        };
        let raw_chunks = parse_chunks(&encode_hep3(&raw).unwrap()[6..]);
        assert_eq!(raw_chunks.get(&CHUNK_IPV4_SRC).unwrap(), &[0, 0, 0, 0]);

        // The dispatcher/uac resolve the local addr through `resolve_via_addr`
        // before encoding, substituting the advertised address for the wildcard
        // and preserving the port.
        let mut advertised = HashMap::new();
        advertised.insert(Transport::Udp, "203.0.113.7".to_string());
        let resolved = resolve_via_addr(wildcard, &Transport::Udp, &advertised, None);
        assert_eq!(resolved.ip(), IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)));
        assert_eq!(resolved.port(), 5060);

        let fixed = CaptureInfo {
            source: resolved,
            ..make_capture_info(payload)
        };
        let fixed_chunks = parse_chunks(&encode_hep3(&fixed).unwrap()[6..]);
        assert_eq!(
            fixed_chunks.get(&CHUNK_IPV4_SRC).unwrap(),
            &[203, 0, 113, 7]
        );
    }

    #[test]
    fn encode_hep3_ipv6_chunks() {
        let payload = sample_sip_payload();
        let source = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 5060);
        let destination = SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            5061,
        );
        let info = CaptureInfo {
            source,
            destination,
            ip_protocol: IpProtocol::from(Transport::Tcp),
            protocol_type: ProtocolType::Sip,
            timestamp_secs: 1700000000,
            timestamp_usecs: 0,
            agent_id: 1,
            node_name: None,
            payload,
            correlation_id: None,
        };
        let packet = encode_hep3(&info).unwrap();
        let chunks = parse_chunks(&packet[6..]);

        // IP family = AF_INET6 (10)
        assert_eq!(chunks.get(&CHUNK_IP_FAMILY).unwrap(), &[AF_INET6]);

        // IP protocol = TCP (6)
        assert_eq!(
            chunks.get(&CHUNK_IP_PROTOCOL).unwrap(),
            &[IpProtocol::Tcp as u8]
        );

        // IPv6 source
        let src_bytes = chunks.get(&CHUNK_IPV6_SRC).unwrap();
        assert_eq!(src_bytes.len(), 16);
        assert_eq!(src_bytes, &Ipv6Addr::LOCALHOST.octets());

        // IPv6 destination
        let dst_bytes = chunks.get(&CHUNK_IPV6_DST).unwrap();
        assert_eq!(dst_bytes.len(), 16);

        // No correlation chunk when call_id is None
        assert!(!chunks.contains_key(&CHUNK_CORRELATION_ID));
    }

    #[test]
    fn encode_hep3_timestamps_and_agent_id() {
        let payload = sample_sip_payload();
        let info = make_capture_info(payload);
        let packet = encode_hep3(&info).unwrap();
        let chunks = parse_chunks(&packet[6..]);

        let ts_sec = u32::from_be_bytes(
            chunks.get(&CHUNK_TIMESTAMP_SEC).unwrap()[..4]
                .try_into()
                .unwrap(),
        );
        assert_eq!(ts_sec, 1700000000);

        let ts_usec = u32::from_be_bytes(
            chunks.get(&CHUNK_TIMESTAMP_USEC).unwrap()[..4]
                .try_into()
                .unwrap(),
        );
        assert_eq!(ts_usec, 123456);

        let agent = u32::from_be_bytes(
            chunks.get(&CHUNK_AGENT_ID).unwrap()[..4]
                .try_into()
                .unwrap(),
        );
        assert_eq!(agent, 42);
        let full = u32::from_be_bytes(
            chunks.get(&CHUNK_AGENT_ID_FULL).unwrap()[..4]
                .try_into()
                .unwrap(),
        );
        assert_eq!(full, 42);
    }

    /// 0x003e carries the whole uint32. 0x000c keeps the four-octet form
    /// Homer 11 and heplify-server decode (both read it as a big-endian
    /// uint32, neither knows 0x003e), not the uint16-in-two-octets form of
    /// draft §3.2.1, which they would read as `id << 16`.
    #[test]
    fn encode_hep3_sends_the_node_name_when_given() {
        let payload = sample_sip_payload();
        let mut info = make_capture_info(payload);
        assert!(
            !parse_chunks(&encode_hep3(&info).unwrap()[6..]).contains_key(&CHUNK_NODE_NAME),
            "no name configured, no 0x0013"
        );
        info.node_name = Some(b"siphon-sbc");
        let packet = encode_hep3(&info).unwrap();
        let chunks = parse_chunks(&packet[6..]);
        assert_eq!(chunks.get(&CHUNK_NODE_NAME).unwrap(), b"siphon-sbc");
        assert_eq!(
            usize::from(u16::from_be_bytes([packet[4], packet[5]])),
            packet.len()
        );
    }

    #[test]
    fn encode_hep3_sends_the_agent_id_in_both_chunks() {
        let payload = sample_sip_payload();
        let mut info = make_capture_info(payload);
        info.agent_id = 70_000;
        let packet = encode_hep3(&info).unwrap();
        let chunks = parse_chunks(&packet[6..]);
        assert_eq!(
            chunks.get(&CHUNK_AGENT_ID).unwrap(),
            &70_000u32.to_be_bytes()
        );
        assert_eq!(
            chunks.get(&CHUNK_AGENT_ID_FULL).unwrap(),
            &70_000u32.to_be_bytes()
        );
        assert_eq!(
            usize::from(u16::from_be_bytes([packet[4], packet[5]])),
            packet.len()
        );
    }

    #[test]
    fn encode_hep3_payload_and_correlation() {
        let payload = sample_sip_payload();
        let info = make_capture_info(payload);
        let packet = encode_hep3(&info).unwrap();
        let chunks = parse_chunks(&packet[6..]);

        // SIP payload chunk
        assert_eq!(chunks.get(&CHUNK_PAYLOAD).unwrap(), payload);

        // Protocol type = SIP (1)
        assert_eq!(
            chunks.get(&CHUNK_PROTOCOL_TYPE).unwrap(),
            &[ProtocolType::Sip as u8]
        );

        // Correlation ID = Call-ID
        let corr = chunks.get(&CHUNK_CORRELATION_ID).unwrap();
        assert_eq!(
            std::str::from_utf8(corr).unwrap(),
            "a84b4c76e66710@pc33.atlanta.com"
        );
    }

    #[test]
    fn encode_hep3_transport_mapping() {
        let payload = b"SIP/2.0 200 OK\r\n\r\n";

        // TLS → TCP protocol
        let info = CaptureInfo {
            source: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5061),
            destination: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5061),
            ip_protocol: IpProtocol::from(Transport::Tls),
            protocol_type: ProtocolType::Sip,
            timestamp_secs: 0,
            timestamp_usecs: 0,
            agent_id: 0,
            node_name: None,
            payload,
            correlation_id: None,
        };
        let packet = encode_hep3(&info).unwrap();
        let chunks = parse_chunks(&packet[6..]);
        assert_eq!(
            chunks.get(&CHUNK_IP_PROTOCOL).unwrap(),
            &[IpProtocol::Tcp as u8]
        );

        // WebSocket → TCP protocol
        let info = CaptureInfo {
            ip_protocol: IpProtocol::from(Transport::WebSocket),
            protocol_type: ProtocolType::Sip,
            ..info
        };
        let packet = encode_hep3(&info).unwrap();
        let chunks = parse_chunks(&packet[6..]);
        assert_eq!(
            chunks.get(&CHUNK_IP_PROTOCOL).unwrap(),
            &[IpProtocol::Tcp as u8]
        );

        // SCTP → SCTP protocol
        let info = CaptureInfo {
            ip_protocol: IpProtocol::from(Transport::Sctp),
            protocol_type: ProtocolType::Sip,
            ..info
        };
        let packet = encode_hep3(&info).unwrap();
        let chunks = parse_chunks(&packet[6..]);
        assert_eq!(
            chunks.get(&CHUNK_IP_PROTOCOL).unwrap(),
            &[IpProtocol::Sctp as u8]
        );
    }

    /// The example packet of draft-dubovikov-eep-hep-01 §4 (HEP3 REV_38),
    /// byte for byte, followed by the 0x003e capture agent ID chunk the
    /// draft says senders SHOULD send (Table 2). The example predates that
    /// chunk, so only its total length differs: 113 + 10 octets.
    #[test]
    fn encode_hep3_matches_the_specification_example() {
        let expected: &[u8] = &[
            0x48, 0x45, 0x50, 0x33, 0x00, 0x7b, // HEP3, 113 + 10 octets
            0x00, 0x00, 0x00, 0x01, 0x00, 0x07, 0x02, // IPv4
            0x00, 0x00, 0x00, 0x02, 0x00, 0x07, 0x11, // UDP
            0x00, 0x00, 0x00, 0x03, 0x00, 0x0a, 0xd4, 0xca, 0x00, 0x01, // source address
            0x00, 0x00, 0x00, 0x04, 0x00, 0x0a, 0x52, 0x74, 0x00, 0xd3, // destination address
            0x00, 0x00, 0x00, 0x07, 0x00, 0x08, 0x2e, 0xea, // source port 12010
            0x00, 0x00, 0x00, 0x08, 0x00, 0x08, 0x13, 0xc4, // destination port 5060
            0x00, 0x00, 0x00, 0x09, 0x00, 0x0a, 0x4e, 0x49, 0x82, 0xcb, // seconds
            0x00, 0x00, 0x00, 0x0a, 0x00, 0x0a, 0x00, 0x01, 0xd4, 0xc0, // microseconds
            0x00, 0x00, 0x00, 0x0b, 0x00, 0x07, 0x01, // SIP
            0x00, 0x00, 0x00, 0x0c, 0x00, 0x0a, 0x00, 0x00, 0x00, 0xe4, // capture ID 228
            0x00, 0x00, 0x00, 0x0f, 0x00, 0x14, 0x49, 0x4e, 0x56, 0x49, // payload
            0x54, 0x45, 0x20, 0x73, 0x69, 0x70, 0x3a, 0x62, 0x6f, 0x62, 0x00, 0x00, 0x00, 0x3e,
            0x00, 0x0a, 0x00, 0x00, 0x00, 0xe4, // capture ID 228, uint32
        ];
        let info = CaptureInfo {
            source: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(212, 202, 0, 1)), 12010),
            destination: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(82, 116, 0, 211)), 5060),
            ip_protocol: IpProtocol::Udp,
            protocol_type: ProtocolType::Sip,
            timestamp_secs: 1_313_440_459,
            timestamp_usecs: 120_000,
            agent_id: 228,
            node_name: None,
            payload: b"INVITE sip:bob",
            correlation_id: None,
        };
        assert_eq!(&encode_hep3(&info).unwrap()[..], expected);
    }

    #[test]
    fn encode_hep3_carries_the_protocol_type_and_ip_protocol_it_is_given() {
        let info = CaptureInfo {
            ip_protocol: IpProtocol::Sctp,
            protocol_type: ProtocolType::Diameter,
            correlation_id: Some(b"call-1@example.org"),
            ..make_capture_info(b"{}")
        };
        let chunks = parse_chunks(&encode_hep3(&info).unwrap()[6..]);
        assert_eq!(chunks.get(&CHUNK_PROTOCOL_TYPE).unwrap(), &[0x38]);
        assert_eq!(chunks.get(&CHUNK_IP_PROTOCOL).unwrap(), &[132]);
        assert_eq!(
            chunks.get(&CHUNK_CORRELATION_ID).unwrap(),
            b"call-1@example.org"
        );

        let sbi = CaptureInfo {
            protocol_type: ProtocolType::Sbi,
            ..make_capture_info(b"{}")
        };
        let chunks = parse_chunks(&encode_hep3(&sbi).unwrap()[6..]);
        assert_eq!(chunks.get(&CHUNK_PROTOCOL_TYPE).unwrap(), &[0x68]);
    }

    /// A v4 source with a v6 destination is sent as IPv6 throughout, and the
    /// stated length is the length written.
    #[test]
    fn encode_hep3_mixed_families_are_sent_as_ipv6() {
        let info = CaptureInfo {
            source: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 5060),
            destination: SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
                5060,
            ),
            ..make_capture_info(sample_sip_payload())
        };
        let packet = encode_hep3(&info).unwrap();
        assert_eq!(
            usize::from(u16::from_be_bytes([packet[4], packet[5]])),
            packet.len()
        );
        let chunks = parse_chunks(&packet[6..]);
        assert_eq!(chunks.get(&CHUNK_IP_FAMILY).unwrap(), &[AF_INET6]);
        assert_eq!(
            chunks.get(&CHUNK_IPV6_SRC).unwrap(),
            &Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped().octets()
        );
    }

    /// A packet whose length the 16-bit field cannot state is not encoded;
    /// one that just fits is.
    #[test]
    fn encode_hep3_refuses_a_packet_over_the_length_field() {
        let probe = encode_hep3(&make_capture_info(b"")).unwrap();
        let overhead = probe.len();
        let fits = vec![b'x'; MAX_PACKET_LEN - overhead];
        let packet = encode_hep3(&make_capture_info(&fits)).unwrap();
        assert_eq!(packet.len(), MAX_PACKET_LEN);
        assert_eq!(u16::from_be_bytes([packet[4], packet[5]]), u16::MAX);

        let too_long = vec![b'x'; MAX_PACKET_LEN - overhead + 1];
        assert!(encode_hep3(&make_capture_info(&too_long)).is_none());
    }

    #[test]
    fn extract_call_id_standard() {
        let payload = concat!(
            "INVITE sip:bob@biloxi.com SIP/2.0\r\n",
            "Via: SIP/2.0/UDP pc33.atlanta.com\r\n",
            "Call-ID: abc123@host\r\n",
            "Content-Length: 0\r\n",
            "\r\n",
        );
        assert_eq!(extract_call_id(payload.as_bytes()), Some("abc123@host"));
    }

    #[test]
    fn extract_call_id_compact_form() {
        let payload = concat!(
            "INVITE sip:bob@biloxi.com SIP/2.0\r\n",
            "i: compact-id@host\r\n",
            "\r\n",
        );
        assert_eq!(extract_call_id(payload.as_bytes()), Some("compact-id@host"));
    }

    #[test]
    fn extract_call_id_missing() {
        let payload = concat!(
            "INVITE sip:bob@biloxi.com SIP/2.0\r\n",
            "Via: SIP/2.0/UDP pc33.atlanta.com\r\n",
            "\r\n",
        );
        assert_eq!(extract_call_id(payload.as_bytes()), None);
    }

    #[test]
    fn extract_call_id_case_variations() {
        // Mixed case "Call-Id:"
        let payload = "Call-Id: mixed-case@host\r\n\r\n";
        assert_eq!(extract_call_id(payload.as_bytes()), Some("mixed-case@host"));

        // Lowercase "call-id:"
        let payload = "call-id: lower@host\r\n\r\n";
        assert_eq!(extract_call_id(payload.as_bytes()), Some("lower@host"));
    }

    /// Helper: parse HEP v3 chunks into a map of type_id → value bytes.
    fn parse_chunks(data: &[u8]) -> std::collections::HashMap<u16, Vec<u8>> {
        let mut map = std::collections::HashMap::new();
        let mut offset = 0;
        while offset + 6 <= data.len() {
            let _vendor = u16::from_be_bytes([data[offset], data[offset + 1]]);
            let type_id = u16::from_be_bytes([data[offset + 2], data[offset + 3]]);
            let length = u16::from_be_bytes([data[offset + 4], data[offset + 5]]) as usize;
            if offset + length > data.len() {
                break;
            }
            let value = data[offset + 6..offset + length].to_vec();
            map.insert(type_id, value);
            offset += length;
        }
        map
    }
}
