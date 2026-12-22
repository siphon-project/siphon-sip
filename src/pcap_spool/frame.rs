//! Synthetic link, network and transport framing around a SIP message.
//!
//! siphon holds the SIP text, not the packets it arrived in, so a capture
//! frames each message afresh: Ethernet (`LINKTYPE_ETHERNET`), IPv4 or IPv6,
//! and UDP or TCP. The addresses and ports are the real ones; the link-layer
//! addresses, IP identification and TCP sequence numbers are invented but
//! consistent, so Wireshark follows and reassembles a stream.
//!
//! * UDP, SCTP and the in-process app lane are framed as UDP. SCTP carries no
//!   chunk framing here: the file records the SIP message, not the association.
//! * TCP, TLS, WS and WSS are framed as TCP carrying the **plaintext** SIP
//!   message. TLS and WebSocket framing are not reconstructed (siphon never
//!   holds the ciphertext at this point). Wireshark reads the usual TLS and WSS
//!   ports as SIP anyway; a WS listener on another port needs "Decode As ... SIP".
//! * Each TCP direction has its own sequence counter, advanced by the payload
//!   length, and a segment acknowledges what the other direction has sent.
//!   There is no handshake: the connection predates the capture.
//! * Diameter ([`FrameBuilder::diameter_frames`]) is framed as what its
//!   connection is: TCP, or SCTP with real DATA chunks ([`sctp`]), so
//!   Wireshark's Diameter dissector reads either. SIP over SCTP stays as above.
//! * SBI exchanges ([`FrameBuilder::stream_frames`]) are the HTTP/2 or HTTP/1.1
//!   bytes [`crate::pcap_spool::http`] reconstructs, on a TCP flow.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::transport::Transport;

mod sctp;

const ETHERNET_HEADER: usize = 14;
const ETHERTYPE_IPV4: [u8; 2] = [0x08, 0x00];
const ETHERTYPE_IPV6: [u8; 2] = [0x86, 0xdd];
const PROTOCOL_TCP: u8 = 6;
const PROTOCOL_UDP: u8 = 17;
/// The most one TCP segment carries here. Well under the 16-bit IP length, so
/// a large message becomes several segments Wireshark reassembles.
pub const TCP_SEGMENT_PAYLOAD: usize = 60_000;
/// The largest UDP payload one IPv4 datagram can hold.
const UDP_PAYLOAD_LIMIT_V4: usize = 65_507;
/// The largest UDP payload one IPv6 datagram can hold (no jumbogram).
const UDP_PAYLOAD_LIMIT_V6: usize = 65_527;
const TCP_FLAG_ACK: u8 = 0x10;
const TCP_FLAG_PSH: u8 = 0x08;
const TCP_WINDOW: u16 = 65_535;

/// The two directions of one TCP stream, keyed order-independently.
type FlowKey = (SocketAddr, SocketAddr);

#[derive(Debug, Default)]
struct TcpFlow {
    /// Next sequence number each side sends: index 0 is the lower endpoint.
    next_sequence: [u32; 2],
    /// Whether each side has sent anything, so the other can acknowledge it.
    started: [bool; 2],
}

/// Frames messages for one capture file. Owns the per-stream TCP state, so
/// one builder serves one file.
#[derive(Debug, Default)]
pub struct FrameBuilder {
    flows: HashMap<FlowKey, TcpFlow>,
    sctp: sctp::SctpFlows,
    identification: u16,
}

/// Diameter's SCTP payload protocol identifier (RFC 6733 §2.1, IANA).
pub const PPID_DIAMETER: u32 = 46;

/// Both endpoints in one address family, promoting IPv4 to an IPv4-mapped IPv6
/// address when the two differ so a frame can always be built.
fn same_family(source: SocketAddr, destination: SocketAddr) -> (SocketAddr, SocketAddr) {
    match (source.ip(), destination.ip()) {
        (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_)) => (source, destination),
        (IpAddr::V4(address), IpAddr::V6(_)) => (
            SocketAddr::new(IpAddr::V6(address.to_ipv6_mapped()), source.port()),
            destination,
        ),
        (IpAddr::V6(_), IpAddr::V4(address)) => (
            source,
            SocketAddr::new(IpAddr::V6(address.to_ipv6_mapped()), destination.port()),
        ),
    }
}

fn flow_key(source: SocketAddr, destination: SocketAddr) -> (FlowKey, usize) {
    let source_key = (source.ip(), source.port());
    let destination_key = (destination.ip(), destination.port());
    if source_key <= destination_key {
        ((source, destination), 0)
    } else {
        ((destination, source), 1)
    }
}

/// A starting sequence number for one side of a stream: arbitrary, but the
/// same for the same endpoints so a re-run produces the same file.
fn initial_sequence(source: SocketAddr, destination: SocketAddr) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    let mut absorb = |bytes: &[u8]| {
        for byte in bytes {
            hash ^= u32::from(*byte);
            hash = hash.wrapping_mul(0x0100_0193);
        }
    };
    for endpoint in [source, destination] {
        match endpoint.ip() {
            IpAddr::V4(address) => absorb(&address.octets()),
            IpAddr::V6(address) => absorb(&address.octets()),
        }
        absorb(&endpoint.port().to_be_bytes());
    }
    hash
}

/// A locally administered unicast MAC derived from the last four address
/// bytes, so each endpoint keeps one MAC for the whole file.
fn mac_for(address: IpAddr) -> [u8; 6] {
    let tail = match address {
        IpAddr::V4(address) => address.octets(),
        IpAddr::V6(address) => {
            let octets = address.octets();
            [octets[12], octets[13], octets[14], octets[15]]
        }
    };
    [0x02, 0x00, tail[0], tail[1], tail[2], tail[3]]
}

/// RFC 1071 ones-complement sum of `bytes`, folded to 16 bits, not inverted.
fn checksum_sum(bytes: &[u8], mut sum: u32) -> u32 {
    let (pairs, remainder) = bytes.as_chunks::<2>();
    for pair in pairs {
        sum += u32::from(u16::from_be_bytes(*pair));
    }
    if let [last] = remainder {
        sum += u32::from(*last) << 8;
    }
    sum
}

fn fold(mut sum: u32) -> u16 {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// The pseudo-header sum a TCP or UDP checksum starts from (RFC 793, RFC 8200).
fn pseudo_header_sum(source: IpAddr, destination: IpAddr, protocol: u8, length: usize) -> u32 {
    let mut sum = 0u32;
    match (source, destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            sum = checksum_sum(&source.octets(), sum);
            sum = checksum_sum(&destination.octets(), sum);
            sum += u32::from(protocol);
            sum += length as u32;
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            sum = checksum_sum(&source.octets(), sum);
            sum = checksum_sum(&destination.octets(), sum);
            sum += (length as u32 >> 16) + (length as u32 & 0xffff);
            sum += u32::from(protocol);
        }
        // `same_family` has made both ends one family before this is reached.
        _ => {}
    }
    sum
}

fn transport_checksum(source: IpAddr, destination: IpAddr, protocol: u8, segment: &[u8]) -> u16 {
    let sum = pseudo_header_sum(source, destination, protocol, segment.len());
    !fold(checksum_sum(segment, sum))
}

impl FrameBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    /// The Ethernet frames that carry `payload` from `source` to `destination`
    /// over `transport`: one for a datagram, one or more for a stream.
    pub fn frames(
        &mut self,
        source: SocketAddr,
        destination: SocketAddr,
        transport: Transport,
        payload: &[u8],
    ) -> Vec<Vec<u8>> {
        let (source, destination) = same_family(source, destination);
        let datagram_limit = match source.ip() {
            IpAddr::V4(_) => UDP_PAYLOAD_LIMIT_V4,
            IpAddr::V6(_) => UDP_PAYLOAD_LIMIT_V6,
        };
        let stream = match transport {
            Transport::Tcp | Transport::Tls | Transport::WebSocket | Transport::WebSocketSecure => {
                true
            }
            // A datagram that cannot fit one is carried as a stream rather than
            // truncated: the file must hold the whole message.
            Transport::Udp | Transport::Sctp | Transport::App => payload.len() > datagram_limit,
        };
        if stream {
            self.tcp_frames(source, destination, payload)
        } else {
            vec![self.udp_frame(source, destination, payload)]
        }
    }

    /// The frames that carry one Diameter message: TCP segments, or SCTP
    /// DATA chunks with PPID 46 when the connection is an SCTP association.
    pub fn diameter_frames(
        &mut self,
        source: SocketAddr,
        destination: SocketAddr,
        over_sctp: bool,
        payload: &[u8],
    ) -> Vec<Vec<u8>> {
        let (source, destination) = same_family(source, destination);
        if !over_sctp {
            return self.tcp_frames(source, destination, payload);
        }
        self.sctp
            .packets(source, destination, PPID_DIAMETER, payload)
            .into_iter()
            .map(|packet| self.wrap(source, destination, sctp::PROTOCOL_SCTP, &packet))
            .collect()
    }

    /// Frames for a byte stream that crossed a TCP connection, such as an SBI
    /// exchange ([`crate::pcap_spool::http`]): segments on the flow's own
    /// sequence numbers.
    pub fn stream_frames(
        &mut self,
        source: SocketAddr,
        destination: SocketAddr,
        payload: &[u8],
    ) -> Vec<Vec<u8>> {
        let (source, destination) = same_family(source, destination);
        self.tcp_frames(source, destination, payload)
    }

    fn next_identification(&mut self) -> u16 {
        self.identification = self.identification.wrapping_add(1);
        self.identification
    }

    /// Wrap one transport segment in IP and Ethernet.
    fn wrap(
        &mut self,
        source: SocketAddr,
        destination: SocketAddr,
        protocol: u8,
        segment: &[u8],
    ) -> Vec<u8> {
        let mut frame = Vec::with_capacity(ETHERNET_HEADER + 40 + segment.len());
        frame.extend_from_slice(&mac_for(destination.ip()));
        frame.extend_from_slice(&mac_for(source.ip()));
        match (source.ip(), destination.ip()) {
            (IpAddr::V4(source_ip), IpAddr::V4(destination_ip)) => {
                frame.extend_from_slice(&ETHERTYPE_IPV4);
                let identification = self.next_identification();
                frame.extend_from_slice(&ipv4_header(
                    source_ip,
                    destination_ip,
                    protocol,
                    identification,
                    segment.len(),
                ));
            }
            (IpAddr::V6(source_ip), IpAddr::V6(destination_ip)) => {
                frame.extend_from_slice(&ETHERTYPE_IPV6);
                frame.extend_from_slice(&ipv6_header(
                    source_ip,
                    destination_ip,
                    protocol,
                    segment.len(),
                ));
            }
            // Unreachable after `same_family`; an empty header keeps the frame
            // well-formed rather than panicking.
            _ => {}
        }
        frame.extend_from_slice(segment);
        frame
    }

    fn udp_frame(
        &mut self,
        source: SocketAddr,
        destination: SocketAddr,
        payload: &[u8],
    ) -> Vec<u8> {
        let length = 8 + payload.len();
        let mut segment = Vec::with_capacity(length);
        segment.extend_from_slice(&source.port().to_be_bytes());
        segment.extend_from_slice(&destination.port().to_be_bytes());
        segment.extend_from_slice(&(length as u16).to_be_bytes());
        segment.extend_from_slice(&[0, 0]);
        segment.extend_from_slice(payload);
        let mut checksum =
            transport_checksum(source.ip(), destination.ip(), PROTOCOL_UDP, &segment);
        if checksum == 0 {
            // Zero means "no checksum" on UDP; the computed zero is sent as ones.
            checksum = 0xffff;
        }
        segment[6..8].copy_from_slice(&checksum.to_be_bytes());
        self.wrap(source, destination, PROTOCOL_UDP, &segment)
    }

    fn tcp_frames(
        &mut self,
        source: SocketAddr,
        destination: SocketAddr,
        payload: &[u8],
    ) -> Vec<Vec<u8>> {
        let (key, side) = flow_key(source, destination);
        let other = 1 - side;
        // An empty payload still takes one segment, so the stream shows it.
        let mut chunks: Vec<&[u8]> = payload.chunks(TCP_SEGMENT_PAYLOAD).collect();
        if chunks.is_empty() {
            chunks.push(&[]);
        }
        let mut frames = Vec::with_capacity(chunks.len());
        for chunk in chunks {
            let flow = self.flows.entry(key).or_insert_with(|| TcpFlow {
                next_sequence: [
                    initial_sequence(key.0, key.1),
                    initial_sequence(key.1, key.0),
                ],
                started: [false, false],
            });
            let sequence = flow.next_sequence[side];
            let (acknowledgement, flags) = if flow.started[other] {
                (flow.next_sequence[other], TCP_FLAG_ACK | TCP_FLAG_PSH)
            } else {
                (0, TCP_FLAG_PSH)
            };
            flow.next_sequence[side] = sequence.wrapping_add(chunk.len() as u32);
            flow.started[side] = true;

            let length = 20 + chunk.len();
            let mut segment = Vec::with_capacity(length);
            segment.extend_from_slice(&source.port().to_be_bytes());
            segment.extend_from_slice(&destination.port().to_be_bytes());
            segment.extend_from_slice(&sequence.to_be_bytes());
            segment.extend_from_slice(&acknowledgement.to_be_bytes());
            segment.push(5 << 4); // data offset: five words, no options
            segment.push(flags);
            segment.extend_from_slice(&TCP_WINDOW.to_be_bytes());
            segment.extend_from_slice(&[0, 0]); // checksum, below
            segment.extend_from_slice(&[0, 0]); // urgent pointer
            segment.extend_from_slice(chunk);
            let checksum =
                transport_checksum(source.ip(), destination.ip(), PROTOCOL_TCP, &segment);
            segment[16..18].copy_from_slice(&checksum.to_be_bytes());
            frames.push(self.wrap(source, destination, PROTOCOL_TCP, &segment));
        }
        frames
    }
}

fn ipv4_header(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    protocol: u8,
    identification: u16,
    payload_length: usize,
) -> [u8; 20] {
    let mut header = [0u8; 20];
    header[0] = 0x45;
    header[2..4].copy_from_slice(&((20 + payload_length) as u16).to_be_bytes());
    header[4..6].copy_from_slice(&identification.to_be_bytes());
    header[6] = 0x40; // don't fragment
    header[8] = 64;
    header[9] = protocol;
    header[12..16].copy_from_slice(&source.octets());
    header[16..20].copy_from_slice(&destination.octets());
    let checksum = !fold(checksum_sum(&header, 0));
    header[10..12].copy_from_slice(&checksum.to_be_bytes());
    header
}

fn ipv6_header(
    source: Ipv6Addr,
    destination: Ipv6Addr,
    protocol: u8,
    payload_length: usize,
) -> [u8; 40] {
    let mut header = [0u8; 40];
    header[0] = 0x60;
    header[4..6].copy_from_slice(&(payload_length as u16).to_be_bytes());
    header[6] = protocol;
    header[7] = 64;
    header[8..24].copy_from_slice(&source.octets());
    header[24..40].copy_from_slice(&destination.octets());
    header
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(text: &str) -> SocketAddr {
        text.parse().expect("test address")
    }

    /// Verify a folded checksum over `bytes` (with its checksum field in place)
    /// is the all-ones value.
    fn checksum_holds(bytes: &[u8], pseudo: u32) -> bool {
        fold(checksum_sum(bytes, pseudo)) == 0xffff
    }

    #[test]
    fn a_udp_datagram_is_ethernet_ipv4_udp_around_the_payload() {
        let mut builder = FrameBuilder::new();
        let frames = builder.frames(
            address("192.0.2.10:5060"),
            address("198.51.100.20:5080"),
            Transport::Udp,
            b"SIP",
        );
        assert_eq!(frames.len(), 1);
        let frame = &frames[0];
        assert_eq!(frame.len(), 14 + 20 + 8 + 3);
        assert_eq!(&frame[12..14], &ETHERTYPE_IPV4);
        assert_eq!(frame[14], 0x45);
        assert_eq!(frame[23], PROTOCOL_UDP);
        assert_eq!(&frame[26..30], &[192, 0, 2, 10]);
        assert_eq!(&frame[30..34], &[198, 51, 100, 20]);
        assert_eq!(u16::from_be_bytes([frame[34], frame[35]]), 5060);
        assert_eq!(u16::from_be_bytes([frame[36], frame[37]]), 5080);
        assert_eq!(u16::from_be_bytes([frame[38], frame[39]]), 11);
        assert_eq!(&frame[42..], b"SIP");
    }

    #[test]
    fn the_ipv4_and_udp_checksums_verify() {
        let mut builder = FrameBuilder::new();
        let source = address("192.0.2.10:5060");
        let destination = address("198.51.100.20:5080");
        let frames = builder.frames(source, destination, Transport::Udp, b"odd");
        let frame = &frames[0];
        assert!(checksum_holds(&frame[14..34], 0), "IPv4 header checksum");
        let pseudo = pseudo_header_sum(
            source.ip(),
            destination.ip(),
            PROTOCOL_UDP,
            frame.len() - 34,
        );
        assert!(checksum_holds(&frame[34..], pseudo), "UDP checksum");
    }

    #[test]
    fn an_ipv6_datagram_has_a_v6_header_and_a_valid_udp_checksum() {
        let mut builder = FrameBuilder::new();
        let source = address("[2001:db8::1]:5060");
        let destination = address("[2001:db8::2]:5070");
        let frames = builder.frames(source, destination, Transport::Udp, b"hello");
        let frame = &frames[0];
        assert_eq!(&frame[12..14], &ETHERTYPE_IPV6);
        assert_eq!(frame[14] >> 4, 6);
        assert_eq!(u16::from_be_bytes([frame[18], frame[19]]), 8 + 5);
        assert_eq!(frame[20], PROTOCOL_UDP);
        let pseudo = pseudo_header_sum(
            source.ip(),
            destination.ip(),
            PROTOCOL_UDP,
            frame.len() - 54,
        );
        assert!(checksum_holds(&frame[54..], pseudo));
    }

    #[test]
    fn tcp_sequence_numbers_advance_by_the_payload_per_direction() {
        let mut builder = FrameBuilder::new();
        let client = address("192.0.2.10:40000");
        let server = address("198.51.100.20:5060");
        let first = &builder.frames(client, server, Transport::Tcp, b"0123456789")[0];
        let second = &builder.frames(client, server, Transport::Tcp, b"abcde")[0];
        let sequence =
            |frame: &[u8]| u32::from_be_bytes([frame[38], frame[39], frame[40], frame[41]]);
        assert_eq!(sequence(second), sequence(first).wrapping_add(10));
        // The first segment of a stream acknowledges nothing; a reply does.
        assert_eq!(first[47] & TCP_FLAG_ACK, 0);
        let reply = &builder.frames(server, client, Transport::Tcp, b"ok")[0];
        assert_ne!(reply[47] & TCP_FLAG_ACK, 0);
        let acknowledged = u32::from_be_bytes([reply[42], reply[43], reply[44], reply[45]]);
        assert_eq!(acknowledged, sequence(second).wrapping_add(5));
    }

    #[test]
    fn a_tcp_checksum_verifies() {
        let mut builder = FrameBuilder::new();
        let source = address("192.0.2.10:40000");
        let destination = address("198.51.100.20:5060");
        let frames = builder.frames(source, destination, Transport::Tls, b"payload-odd");
        let frame = &frames[0];
        let pseudo = pseudo_header_sum(
            source.ip(),
            destination.ip(),
            PROTOCOL_TCP,
            frame.len() - 34,
        );
        assert!(checksum_holds(&frame[34..], pseudo));
    }

    #[test]
    fn a_large_stream_message_is_split_into_ordered_segments() {
        let mut builder = FrameBuilder::new();
        let payload = vec![b'x'; TCP_SEGMENT_PAYLOAD * 2 + 7];
        let frames = builder.frames(
            address("192.0.2.10:40000"),
            address("198.51.100.20:5060"),
            Transport::Tcp,
            &payload,
        );
        assert_eq!(frames.len(), 3);
        let carried: usize = frames.iter().map(|frame| frame.len() - 54).sum();
        assert_eq!(carried, payload.len());
        let sequence =
            |frame: &Vec<u8>| u32::from_be_bytes([frame[38], frame[39], frame[40], frame[41]]);
        assert_eq!(
            sequence(&frames[1]),
            sequence(&frames[0]).wrapping_add(TCP_SEGMENT_PAYLOAD as u32)
        );
    }

    #[test]
    fn stream_transports_share_the_tcp_framing_and_datagrams_do_not() {
        for transport in [
            Transport::Tcp,
            Transport::Tls,
            Transport::WebSocket,
            Transport::WebSocketSecure,
        ] {
            let mut builder = FrameBuilder::new();
            let frames = builder.frames(
                address("192.0.2.10:40000"),
                address("198.51.100.20:5060"),
                transport,
                b"x",
            );
            assert_eq!(frames[0][23], PROTOCOL_TCP, "{transport:?}");
        }
        for transport in [Transport::Udp, Transport::Sctp, Transport::App] {
            let mut builder = FrameBuilder::new();
            let frames = builder.frames(
                address("192.0.2.10:40000"),
                address("198.51.100.20:5060"),
                transport,
                b"x",
            );
            assert_eq!(frames[0][23], PROTOCOL_UDP, "{transport:?}");
        }
    }

    #[test]
    fn a_datagram_too_big_for_udp_is_carried_whole_over_tcp() {
        let mut builder = FrameBuilder::new();
        let payload = vec![b'y'; UDP_PAYLOAD_LIMIT_V4 + 1];
        let frames = builder.frames(
            address("192.0.2.10:5060"),
            address("198.51.100.20:5060"),
            Transport::Sctp,
            &payload,
        );
        assert_eq!(frames[0][23], PROTOCOL_TCP);
        let carried: usize = frames.iter().map(|frame| frame.len() - 54).sum();
        assert_eq!(carried, payload.len());
    }

    #[test]
    fn mixed_address_families_are_promoted_to_one() {
        let mut builder = FrameBuilder::new();
        let frames = builder.frames(
            address("192.0.2.10:5060"),
            address("[2001:db8::2]:5060"),
            Transport::Udp,
            b"x",
        );
        assert_eq!(&frames[0][12..14], &ETHERTYPE_IPV6);
    }

    #[test]
    fn two_streams_keep_independent_sequence_numbers() {
        let mut builder = FrameBuilder::new();
        let server = address("198.51.100.20:5060");
        let one = &builder.frames(address("192.0.2.10:40000"), server, Transport::Tcp, b"a")[0];
        let two = &builder.frames(address("192.0.2.11:40000"), server, Transport::Tcp, b"a")[0];
        assert_ne!(&one[38..42], &two[38..42]);
    }
}
