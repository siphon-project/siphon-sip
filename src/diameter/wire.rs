//! Read-only helpers over one encoded Diameter message, for the taps that
//! copy messages out of a connection (the per-call pcap).
//!
//! Neither helper decodes the message: they walk the AVP headers (RFC 6733
//! §4.1) and nothing more, because they run on a connection's reader and
//! writer tasks for every message while a capture is live.

use std::borrow::Cow;
use std::net::SocketAddr;

/// The two ends of one Diameter connection and what carries it, taken from
/// the socket when the connection is set up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Endpoints {
    pub local: SocketAddr,
    pub remote: SocketAddr,
    /// An SCTP association rather than a TCP connection.
    pub sctp: bool,
}

/// A connection's [`Endpoints`], when it is on a socket. An in-process stream
/// (a test's duplex pipe) has none, and its messages are not tapped.
pub trait ConnectionEndpoints {
    fn endpoints(&self) -> Option<Endpoints> {
        None
    }
}

impl ConnectionEndpoints for crate::diameter::transport::DiameterStream {
    fn endpoints(&self) -> Option<Endpoints> {
        Some(Endpoints {
            local: self.local_addr().ok()?,
            remote: self.peer_addr().ok()?,
            sctp: self.transport_name() == "SCTP",
        })
    }
}

impl ConnectionEndpoints for tokio::net::TcpStream {
    fn endpoints(&self) -> Option<Endpoints> {
        Some(Endpoints {
            local: self.local_addr().ok()?,
            remote: self.peer_addr().ok()?,
            sctp: false,
        })
    }
}

impl ConnectionEndpoints for tokio::io::DuplexStream {}

/// A message crossed a connection (`outbound` when siphon sent it): hand it
/// to the per-call pcap and to HEP. Each is one relaxed load when off.
#[inline]
pub fn tap(outbound: bool, endpoints: &Endpoints, message: &[u8]) {
    crate::pcap_spool::tap_diameter(outbound, endpoints, message);
    crate::hep::tap_diameter(outbound, endpoints, message);
}

/// The session `session_id` is run for the SIP call `sip_call_id`: its
/// messages go into that call's capture and carry its Call-ID over HEP.
pub fn bind_call(session_id: &str, sip_call_id: &str) {
    crate::pcap_spool::bind_diameter(session_id, sip_call_id);
    crate::hep::bind_diameter(session_id, sip_call_id);
}

/// The Diameter header (RFC 6733 §3).
const HEADER: usize = 20;
/// Session-Id (RFC 6733 §8.8).
const SESSION_ID: u32 = 263;
const VENDOR_BIT: u8 = 0x80;
const TGPP: u32 = 10415;

/// Grouped AVPs a secret may sit in, walked into by [`mask_secrets`].
const GROUPED_HOLDING_SECRETS: [(u32, u32); 5] = [
    // SIP-Auth-Data-Item (TS 29.229 §6.3.13): Cx MAA, SWx MAA, Zh MAA.
    (612, TGPP),
    // Authentication-Info (TS 29.272 §7.3.17): S6a/S6d AIA.
    (1413, TGPP),
    // E-UTRAN-Vector (TS 29.272 §7.3.18).
    (1414, TGPP),
    // UTRAN-Vector (TS 29.272 §7.3.19).
    (1415, TGPP),
    // GERAN-Vector (TS 29.272 §7.3.20).
    (1416, TGPP),
];

/// AVPs whose value is key material or an expected response: zeroed by
/// [`mask_secrets`] wherever they appear.
const SECRETS: [(u32, u32); 10] = [
    // SIP-Authorization (TS 29.229 §6.3.14): XRES in an AKA vector.
    (610, TGPP),
    // Confidentiality-Key (TS 29.229 §6.3.27, TS 29.272 UTRAN-Vector).
    (625, TGPP),
    // Integrity-Key (TS 29.229 §6.3.28, TS 29.272 UTRAN-Vector).
    (626, TGPP),
    // XRES (TS 29.272 §7.3.23).
    (1448, TGPP),
    // KASME (TS 29.272 §7.3.25).
    (1450, TGPP),
    // Kc (TS 29.272 §7.3.27).
    (1453, TGPP),
    // SRES (TS 29.272 §7.3.28).
    (1454, TGPP),
    // ME-Key-Material (TS 29.109 §6.3.2): Ks_(ext)_NAF on Zn.
    (405, TGPP),
    // UICC-Key-Material (TS 29.109 §6.3.3): Ks_int_NAF on Zn.
    (406, TGPP),
    // EAP-Master-Session-Key (RFC 4072 §4.1.1): SWm/STa DEA.
    (464, 0),
];

/// One AVP header: where its value starts and ends, and how far to step to
/// the next AVP (the length padded to four).
struct Avp {
    code: u32,
    /// The V bit was set: `vendor` was on the wire.
    vendor_specific: bool,
    vendor: u32,
    value_start: usize,
    value_end: usize,
    next: usize,
}

/// The AVP at `offset` of `bytes`, or `None` when its header or its stated
/// length does not fit.
fn avp_at(bytes: &[u8], offset: usize) -> Option<Avp> {
    let header = bytes.get(offset..offset + 8)?;
    let code = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
    let flags = header[4];
    let length = u32::from_be_bytes([0, header[5], header[6], header[7]]) as usize;
    let (vendor, value_start) = if flags & VENDOR_BIT != 0 {
        let vendor = bytes.get(offset + 8..offset + 12)?;
        (
            u32::from_be_bytes([vendor[0], vendor[1], vendor[2], vendor[3]]),
            offset + 12,
        )
    } else {
        (0, offset + 8)
    };
    let value_end = offset.checked_add(length)?;
    if length < value_start - offset || value_end > bytes.len() {
        return None;
    }
    let next = offset + length.div_ceil(4) * 4;
    Some(Avp {
        code,
        vendor_specific: flags & VENDOR_BIT != 0,
        vendor,
        value_start,
        value_end,
        next,
    })
}

/// One AVP read in place: its code, its vendor when the V bit is set, and
/// its value without padding.
#[derive(Debug, Clone, Copy)]
pub struct AvpView<'a> {
    pub code: u32,
    pub vendor: Option<u32>,
    pub value: &'a [u8],
}

/// The AVPs in `avps` (a message's AVP section, or a grouped AVP's value),
/// up to the first one whose header or length does not fit.
pub fn avps(avps: &[u8]) -> impl Iterator<Item = AvpView<'_>> {
    let mut offset = 0;
    std::iter::from_fn(move || {
        let avp = avp_at(avps, offset)?;
        offset = avp.next;
        Some(AvpView {
            code: avp.code,
            vendor: avp.vendor_specific.then_some(avp.vendor),
            value: &avps[avp.value_start..avp.value_end],
        })
    })
}

/// The AVPs of a message, after its header and within its stated length.
pub fn message_avps(message: &[u8]) -> Option<&[u8]> {
    let header = message.get(..HEADER)?;
    let length = u32::from_be_bytes([0, header[1], header[2], header[3]]) as usize;
    message.get(HEADER..length.min(message.len()))
}

/// The Session-Id of an encoded message, when it has one.
///
/// RFC 6733 §8.8 puts it first, so the first AVP is looked at before the rest
/// are walked for a sender that does not.
pub fn session_id(message: &[u8]) -> Option<&str> {
    let avps = message_avps(message)?;
    let mut offset = 0;
    while let Some(avp) = avp_at(avps, offset) {
        if avp.code == SESSION_ID && avp.vendor == 0 {
            return std::str::from_utf8(&avps[avp.value_start..avp.value_end]).ok();
        }
        offset = avp.next;
    }
    None
}

/// `message` with the value of every secret AVP ([`SECRETS`]) zeroed, at the
/// same length, inside the grouped AVPs that carry them too. Borrowed, not
/// copied, when there is nothing to zero (every message but an
/// authentication answer).
pub fn mask_secrets(message: &[u8]) -> Cow<'_, [u8]> {
    let Some(avps) = message_avps(message) else {
        return Cow::Borrowed(message);
    };
    let mut ranges = Vec::new();
    secret_ranges(avps, HEADER, &mut ranges);
    if ranges.is_empty() {
        return Cow::Borrowed(message);
    }
    let mut masked = message.to_vec();
    for (start, end) in ranges {
        masked[start..end].fill(0);
    }
    Cow::Owned(masked)
}

/// Collect, as offsets into the whole message, the value ranges of the secret
/// AVPs in `avps`, which starts at `base` in the message.
fn secret_ranges(avps: &[u8], base: usize, ranges: &mut Vec<(usize, usize)>) {
    let mut offset = 0;
    while let Some(avp) = avp_at(avps, offset) {
        let key = (avp.code, avp.vendor);
        if SECRETS.contains(&key) {
            ranges.push((base + avp.value_start, base + avp.value_end));
        } else if GROUPED_HOLDING_SECRETS.contains(&key) {
            secret_ranges(
                &avps[avp.value_start..avp.value_end],
                base + avp.value_start,
                ranges,
            );
        }
        offset = avp.next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An AVP as RFC 6733 §4.1 lays it out: code, flags, 24-bit length (the
    /// header and the value, not the padding), the vendor when flagged, the
    /// value, padding to four.
    fn avp(code: u32, vendor: Option<u32>, value: &[u8]) -> Vec<u8> {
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

    /// A message: version 1, the given flags and command, application 0, the
    /// AVPs after a 20-byte header.
    fn message(flags: u8, command: u32, avps: &[Vec<u8>]) -> Vec<u8> {
        let body: Vec<u8> = avps.concat();
        let length = HEADER + body.len();
        let mut bytes = vec![1];
        bytes.extend_from_slice(&(length as u32).to_be_bytes()[1..]);
        bytes.push(flags);
        bytes.extend_from_slice(&command.to_be_bytes()[1..]);
        bytes.extend_from_slice(&[0; 12]);
        bytes.extend_from_slice(&body);
        bytes
    }

    /// The RFC 6733 §8.8 example Session-Id in a hand-framed STR: header
    /// (version 1, length 68, flags R|P, command 275, application 0), then
    /// AVP code 263 (0x107), flags M (0x40), length 8 + 39 = 47 (0x2f), the
    /// value, one byte of padding.
    #[test]
    fn session_id_reads_the_first_avp_byte_for_byte() {
        let mut bytes = vec![
            0x01, 0x00, 0x00, 0x44, 0xc0, 0x00, 0x01, 0x13, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1,
            0x00, 0x00, 0x01, 0x07, 0x40, 0x00, 0x00, 0x2f,
        ];
        bytes.extend_from_slice(b"accesspoint7.example.com;1876543210;523");
        bytes.push(0);
        assert_eq!(bytes.len(), 68);
        assert_eq!(
            session_id(&bytes),
            Some("accesspoint7.example.com;1876543210;523")
        );
    }

    #[test]
    fn session_id_found_when_not_first() {
        let bytes = message(
            0x80,
            265,
            &[
                avp(264, None, b"pcscf.ims.example.net"),
                avp(263, None, b"pcscf.ims.example.net;1;2"),
            ],
        );
        assert_eq!(session_id(&bytes), Some("pcscf.ims.example.net;1;2"));
    }

    #[test]
    fn session_id_ignores_a_vendor_avp_with_the_same_code() {
        let bytes = message(0x80, 265, &[avp(263, Some(TGPP), b"not-it")]);
        assert_eq!(session_id(&bytes), None);
    }

    #[test]
    fn session_id_absent_or_truncated_is_none() {
        let watchdog = message(0x80, 280, &[avp(264, None, b"host")]);
        assert_eq!(session_id(&watchdog), None);
        let mut cut = message(0x80, 265, &[avp(263, None, b"a;b;c")]);
        cut.truncate(HEADER + 6);
        assert_eq!(session_id(&cut), None);
        assert_eq!(session_id(&[1, 0, 0]), None);
    }

    #[test]
    fn mask_borrows_a_message_without_secrets() {
        let bytes = message(0x80, 265, &[avp(263, None, b"x;1;2")]);
        assert!(matches!(mask_secrets(&bytes), Cow::Borrowed(_)));
    }

    /// A Cx MAA's SIP-Auth-Data-Item: SIP-Authenticate (RAND || AUTN) stays,
    /// SIP-Authorization (XRES), Confidentiality-Key and Integrity-Key are
    /// zeroed at their length; nothing else in the message moves.
    #[test]
    fn mask_zeroes_cx_aka_vector_secrets_in_place() {
        let authenticate = [0xaa; 32];
        let xres = [0x11; 8];
        let ck = [0x22; 16];
        let ik = [0x33; 16];
        let item = avp(
            612,
            Some(TGPP),
            &[
                avp(609, Some(TGPP), &authenticate),
                avp(610, Some(TGPP), &xres),
                avp(625, Some(TGPP), &ck),
                avp(626, Some(TGPP), &ik),
            ]
            .concat(),
        );
        let bytes = message(0x40, 303, &[avp(263, None, b"s;1;2"), item]);
        let masked = mask_secrets(&bytes);
        assert_eq!(masked.len(), bytes.len());
        let find = |needle: &[u8]| masked.windows(needle.len()).any(|window| window == needle);
        assert!(find(&authenticate));
        assert!(!find(&xres) && !find(&ck) && !find(&ik));
        let differing = bytes
            .iter()
            .zip(masked.iter())
            .filter(|(before, after)| before != after)
            .count();
        assert_eq!(differing, 8 + 16 + 16);
        assert_eq!(session_id(&masked), Some("s;1;2"));
    }

    /// An S6a AIA: Authentication-Info > E-UTRAN-Vector keeps RAND and AUTN,
    /// loses XRES and KASME; a UTRAN-Vector loses XRES, CK, IK; a GERAN-Vector
    /// loses SRES and Kc.
    #[test]
    fn mask_zeroes_s6a_vectors() {
        let rand = [0x01; 16];
        let autn = [0x02; 16];
        let eutran = avp(
            1414,
            Some(TGPP),
            &[
                avp(1447, Some(TGPP), &rand),
                avp(1448, Some(TGPP), &[0x44; 8]),
                avp(1449, Some(TGPP), &autn),
                avp(1450, Some(TGPP), &[0x55; 32]),
            ]
            .concat(),
        );
        let utran = avp(
            1415,
            Some(TGPP),
            &[
                avp(1448, Some(TGPP), &[0x66; 8]),
                avp(625, Some(TGPP), &[0x77; 16]),
                avp(626, Some(TGPP), &[0x88; 16]),
            ]
            .concat(),
        );
        let geran = avp(
            1416,
            Some(TGPP),
            &[
                avp(1454, Some(TGPP), &[0x99; 4]),
                avp(1453, Some(TGPP), &[0xab; 8]),
            ]
            .concat(),
        );
        let info = avp(1413, Some(TGPP), &[eutran, utran, geran].concat());
        let bytes = message(0x40, 318, &[avp(263, None, b"m;1"), info]);
        let masked = mask_secrets(&bytes);
        let find = |needle: &[u8]| masked.windows(needle.len()).any(|window| window == needle);
        assert!(find(&rand) && find(&autn));
        for secret in [
            &[0x44; 8][..],
            &[0x55; 32],
            &[0x66; 8],
            &[0x77; 16],
            &[0x88; 16],
            &[0x99; 4],
            &[0xab; 8],
        ] {
            assert!(!find(secret), "{secret:02x?} left in the message");
        }
    }

    #[test]
    fn mask_zeroes_eap_msk_and_naf_keys() {
        let bytes = message(
            0x40,
            268,
            &[
                avp(263, None, b"e;1"),
                avp(464, None, &[0x5a; 64]),
                avp(405, Some(TGPP), &[0x6b; 32]),
                avp(406, Some(TGPP), &[0x7c; 32]),
            ],
        );
        let masked = mask_secrets(&bytes);
        for byte in [0x5a, 0x6b, 0x7c] {
            assert!(!masked.windows(4).any(|window| window == [byte; 4]));
        }
    }

    /// A secret's code without the 3GPP vendor is another AVP and is kept.
    #[test]
    fn mask_keeps_a_same_code_avp_of_another_vendor() {
        let bytes = message(0x40, 303, &[avp(610, None, &[0x12; 8])]);
        assert!(matches!(mask_secrets(&bytes), Cow::Borrowed(_)));
    }

    #[test]
    fn mask_survives_a_truncated_group() {
        let mut item = avp(612, Some(TGPP), &avp(610, Some(TGPP), &[0x13; 8]));
        // Inner length claims more than the group holds.
        item[12 + 7] = 0xff;
        let bytes = message(0x40, 303, &[item]);
        assert_eq!(mask_secrets(&bytes).len(), bytes.len());
    }
}
