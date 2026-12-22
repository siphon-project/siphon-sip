//! SCTP framing (RFC 9260) for a message siphon sent or received on an SCTP
//! association: one common header and DATA chunks, the checksum a CRC32c.
//!
//! As with TCP the association predates the capture, so there is no INIT
//! exchange: each direction keeps its own TSN and stream sequence, and its own
//! verification tag, invented but consistent. A message too large for one IP
//! packet is fragmented over several DATA chunks (B and E bits), one per frame,
//! as a sender would.

use std::collections::HashMap;
use std::net::SocketAddr;

/// SCTP over IP (IANA protocol number 132).
pub(super) const PROTOCOL_SCTP: u8 = 132;
/// The most user data one DATA chunk carries here, well under the IP length.
const CHUNK_PAYLOAD: usize = 60_000;
const COMMON_HEADER: usize = 12;
const DATA_HEADER: usize = 16;
const CHUNK_DATA: u8 = 0;
const FLAG_BEGINNING: u8 = 0x02;
const FLAG_ENDING: u8 = 0x01;

/// Next TSN and stream sequence of one direction of one association.
#[derive(Debug)]
struct Direction {
    tsn: u32,
    stream_sequence: u16,
}

/// The directions seen in one file, by (source, destination).
#[derive(Debug, Default)]
pub(super) struct SctpFlows {
    directions: HashMap<(SocketAddr, SocketAddr), Direction>,
}

impl SctpFlows {
    /// The SCTP packets carrying `payload` from `source` to `destination`
    /// with payload protocol identifier `ppid`, on stream 0.
    pub(super) fn packets(
        &mut self,
        source: SocketAddr,
        destination: SocketAddr,
        ppid: u32,
        payload: &[u8],
    ) -> Vec<Vec<u8>> {
        let direction = self
            .directions
            .entry((source, destination))
            .or_insert_with(|| Direction {
                tsn: super::initial_sequence(source, destination),
                stream_sequence: 0,
            });
        // The tag a receiver checks is its own, the one it gave the sender in
        // its INIT: derived from the destination side so both directions of
        // one association differ and stay fixed.
        let verification_tag = super::initial_sequence(destination, source);
        let mut fragments: Vec<&[u8]> = payload.chunks(CHUNK_PAYLOAD).collect();
        if fragments.is_empty() {
            fragments.push(&[]);
        }
        let last = fragments.len() - 1;
        let stream_sequence = direction.stream_sequence;
        direction.stream_sequence = direction.stream_sequence.wrapping_add(1);
        let mut packets = Vec::with_capacity(fragments.len());
        for (index, fragment) in fragments.into_iter().enumerate() {
            let mut flags = 0;
            if index == 0 {
                flags |= FLAG_BEGINNING;
            }
            if index == last {
                flags |= FLAG_ENDING;
            }
            let tsn = direction.tsn;
            direction.tsn = direction.tsn.wrapping_add(1);
            let chunk_length = DATA_HEADER + fragment.len();
            let mut packet = Vec::with_capacity(COMMON_HEADER + chunk_length.div_ceil(4) * 4);
            packet.extend_from_slice(&source.port().to_be_bytes());
            packet.extend_from_slice(&destination.port().to_be_bytes());
            packet.extend_from_slice(&verification_tag.to_be_bytes());
            packet.extend_from_slice(&[0; 4]); // checksum, below
            packet.push(CHUNK_DATA);
            packet.push(flags);
            packet.extend_from_slice(&(chunk_length as u16).to_be_bytes());
            packet.extend_from_slice(&tsn.to_be_bytes());
            packet.extend_from_slice(&0u16.to_be_bytes()); // stream identifier
            packet.extend_from_slice(&stream_sequence.to_be_bytes());
            packet.extend_from_slice(&ppid.to_be_bytes());
            packet.extend_from_slice(fragment);
            // The chunk is padded to four; the padding is not in its length.
            packet.resize(COMMON_HEADER + chunk_length.div_ceil(4) * 4, 0);
            // RFC 9260 Appendix A: the CRC32c goes in least significant byte
            // first, as the reference implementation and Linux store it.
            let checksum = crc32c(&packet);
            packet[8..12].copy_from_slice(&checksum.to_le_bytes());
            packets.push(packet);
        }
        packets
    }
}

/// The reflected CRC32c table (polynomial 0x82F63B78), built at compile time.
const CRC32C_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut index = 0;
    while index < 256 {
        let mut crc = index as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x82F6_3B78
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[index] = crc;
        index += 1;
    }
    table
};

/// CRC32c (Castagnoli) of `bytes`, as RFC 3720 Appendix B.4 defines it.
pub(super) fn crc32c(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for byte in bytes {
        crc = (crc >> 8) ^ CRC32C_TABLE[((crc ^ u32::from(*byte)) & 0xff) as usize];
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 3720 Appendix B.4 known answers.
    #[test]
    fn crc32c_matches_rfc3720_b4() {
        assert_eq!(crc32c(&[0u8; 32]), 0x8A91_36AA);
        assert_eq!(crc32c(&[0xffu8; 32]), 0x62A8_AB43);
        let ascending: Vec<u8> = (0u8..32).collect();
        assert_eq!(crc32c(&ascending), 0x46DD_794E);
        let descending: Vec<u8> = (0u8..32).rev().collect();
        assert_eq!(crc32c(&descending), 0x113F_DB5C);
    }

    fn address(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    #[test]
    fn tsn_and_stream_sequence_advance_per_direction() {
        let mut flows = SctpFlows::default();
        let client = address("192.0.2.1:40000");
        let server = address("192.0.2.2:3868");
        let first = flows.packets(client, server, 46, b"one");
        let second = flows.packets(client, server, 46, b"two");
        let reply = flows.packets(server, client, 46, b"answer");
        let tsn = |packet: &[u8]| u32::from_be_bytes(packet[16..20].try_into().unwrap());
        let ssn = |packet: &[u8]| u16::from_be_bytes(packet[22..24].try_into().unwrap());
        assert_eq!(tsn(&second[0]), tsn(&first[0]).wrapping_add(1));
        assert_eq!((ssn(&first[0]), ssn(&second[0]), ssn(&reply[0])), (0, 1, 0));
        assert_ne!(first[0][4..8], reply[0][4..8], "each side has its own tag");
    }

    #[test]
    fn the_checksum_verifies_and_the_chunk_is_padded() {
        let mut flows = SctpFlows::default();
        let packet = flows
            .packets(address("192.0.2.1:1"), address("192.0.2.2:2"), 46, b"abcde")
            .remove(0);
        assert_eq!(packet.len(), COMMON_HEADER + 24);
        assert_eq!(u16::from_be_bytes([packet[14], packet[15]]), 21);
        assert_eq!(packet[13], FLAG_BEGINNING | FLAG_ENDING);
        assert_eq!(u32::from_be_bytes(packet[24..28].try_into().unwrap()), 46);
        let mut zeroed = packet.clone();
        zeroed[8..12].fill(0);
        assert_eq!(packet[8..12], crc32c(&zeroed).to_le_bytes());
    }

    #[test]
    fn a_large_message_is_fragmented_with_one_stream_sequence() {
        let mut flows = SctpFlows::default();
        let payload = vec![7u8; CHUNK_PAYLOAD * 2 + 10];
        let packets = flows.packets(address("192.0.2.1:1"), address("192.0.2.2:2"), 46, &payload);
        assert_eq!(packets.len(), 3);
        let flags: Vec<u8> = packets.iter().map(|packet| packet[13]).collect();
        assert_eq!(flags, vec![FLAG_BEGINNING, 0, FLAG_ENDING]);
        assert!(packets
            .iter()
            .all(|packet| packet[22..24] == packets[0][22..24]));
    }
}
