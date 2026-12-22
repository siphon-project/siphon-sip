//! An SBI exchange as the bytes of its TCP stream, for a call's capture.
//!
//! siphon holds the request it built and the response it read, not the
//! connection's bytes (reqwest owns the socket, HPACK state and stream ids),
//! so the file carries a reconstruction:
//!
//! * The content is what was exchanged: method, path, status, the header
//!   fields siphon set or received, and the body byte for byte.
//! * **HTTP/2** (what the client negotiated, TS 29.500 §5.2): per flow, the
//!   client connection preface and an empty SETTINGS frame once, and the
//!   server's empty SETTINGS before its first frame. Each exchange gets the
//!   flow's next odd stream id (RFC 9113 §5.1.1): request HEADERS and DATA,
//!   response HEADERS and DATA. The header block is HPACK (RFC 7541) with
//!   literal fields only: no Huffman coding and no dynamic table, so every
//!   block decodes on its own. Those stream ids and that encoding are siphon's,
//!   not what was on the wire.
//! * **HTTP/1.1** when that is what the connection spoke: request line, a
//!   `host` field, the fields, a `content-length`, the body.
//! * `authorization` and `proxy-authorization` values are replaced with
//!   `[redacted]` by the producer, before they reach the spool; under HTTP/2 the
//!   field is coded never-indexed (RFC 7541 §6.2.3).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::SystemTime;

use bytes::Bytes;

/// The value a credential header field is captured with.
pub const REDACTED: &[u8] = b"[redacted]";

/// Header fields whose values never reach a capture.
pub fn is_credential(name: &str) -> bool {
    name.eq_ignore_ascii_case("authorization") || name.eq_ignore_ascii_case("proxy-authorization")
}

/// The HTTP version an exchange used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    Http11,
    Http2,
}

/// The request half of an exchange.
#[derive(Debug, Clone)]
pub struct Request {
    pub method: String,
    pub scheme: String,
    pub authority: String,
    /// Path and query.
    pub path: String,
    /// Lower-case names; credential values already redacted.
    pub headers: Vec<(String, Bytes)>,
    pub body: Bytes,
}

/// The response half of an exchange.
#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, Bytes)>,
    pub body: Bytes,
}

/// One SBI request and its response, as a capture records it.
#[derive(Debug, Clone)]
pub struct Exchange {
    pub version: Version,
    /// The side that sent the request.
    pub client: SocketAddr,
    pub server: SocketAddr,
    pub request: Request,
    pub requested_at: SystemTime,
    /// `None` when no response came (a transport error or timeout): the file
    /// then shows the request alone.
    pub response: Option<(Response, SystemTime)>,
}

impl Exchange {
    /// HTTP messages in the exchange, for the sidecar.
    pub fn messages(&self) -> u64 {
        1 + u64::from(self.response.is_some())
    }
}

/// Client preface (RFC 9113 §3.4).
pub const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
/// SETTINGS_MAX_FRAME_SIZE's initial value (RFC 9113 §6.5.2).
const MAX_FRAME_PAYLOAD: usize = 16_384;
const FRAME_DATA: u8 = 0x0;
const FRAME_HEADERS: u8 = 0x1;
const FRAME_SETTINGS: u8 = 0x4;
const FRAME_CONTINUATION: u8 = 0x9;
const FLAG_END_STREAM: u8 = 0x1;
const FLAG_END_HEADERS: u8 = 0x4;

#[derive(Debug, Default)]
struct Flow {
    /// The last stream id given out; the next is two more.
    last_stream: u32,
    client_started: bool,
    server_started: bool,
}

/// HTTP/2 connection state for one capture file: per (client, server) flow,
/// the next stream id and whether each side has sent its preface.
#[derive(Debug, Default)]
pub struct Http2Connections {
    flows: HashMap<(SocketAddr, SocketAddr), Flow>,
}

impl Http2Connections {
    /// The exchange's request bytes (client to server) and, if it was
    /// answered, its response bytes (server to client).
    pub fn encode(&mut self, exchange: &Exchange) -> (Vec<u8>, Option<Vec<u8>>) {
        match exchange.version {
            Version::Http11 => (
                http1_request(&exchange.request),
                exchange
                    .response
                    .as_ref()
                    .map(|(response, _)| http1_response(response)),
            ),
            Version::Http2 => self.http2(exchange),
        }
    }

    fn http2(&mut self, exchange: &Exchange) -> (Vec<u8>, Option<Vec<u8>>) {
        let flow = self
            .flows
            .entry((exchange.client, exchange.server))
            .or_default();
        // Odd, client-initiated, increasing; 2^31-1 is the last one.
        flow.last_stream = if flow.last_stream == 0 || flow.last_stream >= 0x7fff_fffd {
            1
        } else {
            flow.last_stream + 2
        };
        let stream = flow.last_stream;

        let mut client = Vec::new();
        if !flow.client_started {
            flow.client_started = true;
            client.extend_from_slice(PREFACE);
            frame(&mut client, FRAME_SETTINGS, 0, 0, &[]);
        }
        let request = &exchange.request;
        let mut block = Vec::new();
        field(&mut block, ":method", request.method.as_bytes());
        field(&mut block, ":scheme", request.scheme.as_bytes());
        field(&mut block, ":authority", request.authority.as_bytes());
        field(&mut block, ":path", request.path.as_bytes());
        for (name, value) in &request.headers {
            field(&mut block, name, value);
        }
        message(&mut client, stream, &block, &request.body);

        let server = exchange.response.as_ref().map(|(response, _)| {
            let mut server = Vec::new();
            if !flow.server_started {
                flow.server_started = true;
                frame(&mut server, FRAME_SETTINGS, 0, 0, &[]);
            }
            let mut block = Vec::new();
            field(
                &mut block,
                ":status",
                response.status.to_string().as_bytes(),
            );
            for (name, value) in &response.headers {
                field(&mut block, name, value);
            }
            message(&mut server, stream, &block, &response.body);
            server
        });
        (client, server)
    }
}

/// HEADERS (with CONTINUATION past the frame size) then DATA, END_STREAM on
/// the last frame of the message.
fn message(out: &mut Vec<u8>, stream: u32, block: &[u8], body: &[u8]) {
    let mut chunks = block.chunks(MAX_FRAME_PAYLOAD).peekable();
    let mut first = true;
    if block.is_empty() {
        let end_stream = if body.is_empty() { FLAG_END_STREAM } else { 0 };
        frame(
            out,
            FRAME_HEADERS,
            FLAG_END_HEADERS | end_stream,
            stream,
            &[],
        );
    }
    while let Some(chunk) = chunks.next() {
        let last = chunks.peek().is_none();
        let mut flags = if last { FLAG_END_HEADERS } else { 0 };
        let kind = if first {
            // END_STREAM belongs on HEADERS even when CONTINUATION follows.
            if body.is_empty() {
                flags |= FLAG_END_STREAM;
            }
            FRAME_HEADERS
        } else {
            FRAME_CONTINUATION
        };
        frame(out, kind, flags, stream, chunk);
        first = false;
    }
    let mut chunks = body.chunks(MAX_FRAME_PAYLOAD).peekable();
    while let Some(chunk) = chunks.next() {
        let flags = if chunks.peek().is_none() {
            FLAG_END_STREAM
        } else {
            0
        };
        frame(out, FRAME_DATA, flags, stream, chunk);
    }
}

/// One frame (RFC 9113 §4.1). `payload` is at most the frame size.
fn frame(out: &mut Vec<u8>, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
    let length = payload.len() as u32;
    out.extend_from_slice(&length.to_be_bytes()[1..]);
    out.push(kind);
    out.push(flags);
    out.extend_from_slice(&(stream & 0x7fff_ffff).to_be_bytes());
    out.extend_from_slice(payload);
}

/// The static table index of the pseudo-header names (RFC 7541 Appendix A).
fn static_name_index(name: &str) -> Option<u64> {
    match name {
        ":authority" => Some(1),
        ":method" => Some(2),
        ":path" => Some(4),
        ":scheme" => Some(6),
        ":status" => Some(8),
        _ => None,
    }
}

/// One header field as a literal: without indexing, with the static table's
/// name where it has one (§6.2.2); credentials never indexed (§6.2.3).
fn field(out: &mut Vec<u8>, name: &str, value: &[u8]) {
    if let Some(index) = static_name_index(name) {
        integer(out, index, 4, 0x00);
    } else {
        out.push(if is_credential(name) { 0x10 } else { 0x00 });
        string(out, name.as_bytes());
    }
    string(out, value);
}

/// A string literal without Huffman coding (§5.2).
fn string(out: &mut Vec<u8>, value: &[u8]) {
    integer(out, value.len() as u64, 7, 0x00);
    out.extend_from_slice(value);
}

/// An integer with an N-bit prefix (§5.1); `pattern` holds the bits above it.
fn integer(out: &mut Vec<u8>, mut value: u64, prefix: u32, pattern: u8) {
    let limit = (1u64 << prefix) - 1;
    if value < limit {
        out.push(pattern | value as u8);
        return;
    }
    out.push(pattern | limit as u8);
    value -= limit;
    while value >= 128 {
        out.push((value % 128) as u8 | 0x80);
        value /= 128;
    }
    out.push(value as u8);
}

const FRAMING_FIELDS: [&str; 4] = ["host", "content-length", "transfer-encoding", "connection"];

fn http1_fields(out: &mut Vec<u8>, headers: &[(String, Bytes)], body: &[u8]) {
    for (name, value) in headers {
        if FRAMING_FIELDS.contains(&name.as_str()) {
            continue;
        }
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("content-length: {}\r\n\r\n", body.len()).as_bytes());
    out.extend_from_slice(body);
}

fn http1_request(request: &Request) -> Vec<u8> {
    let mut out = format!(
        "{} {} HTTP/1.1\r\nhost: {}\r\n",
        request.method, request.path, request.authority
    )
    .into_bytes();
    http1_fields(&mut out, &request.headers, &request.body);
    out
}

fn http1_response(response: &Response) -> Vec<u8> {
    let reason = http::StatusCode::from_u16(response.status)
        .ok()
        .and_then(|status| status.canonical_reason())
        .unwrap_or("");
    let mut out = format!("HTTP/1.1 {} {reason}\r\n", response.status).into_bytes();
    http1_fields(&mut out, &response.headers, &response.body);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        digits
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn integers_match_rfc7541_c1() {
        // C.1.1: 10 with a 5-bit prefix.
        let mut out = Vec::new();
        integer(&mut out, 10, 5, 0);
        assert_eq!(out, [0x0a]);
        // C.1.2: 1337 with a 5-bit prefix.
        let mut out = Vec::new();
        integer(&mut out, 1337, 5, 0);
        assert_eq!(out, [0x1f, 0x9a, 0x0a]);
        // C.1.3: 42 starting at an octet boundary.
        let mut out = Vec::new();
        integer(&mut out, 42, 8, 0);
        assert_eq!(out, [0x2a]);
    }

    #[test]
    fn a_literal_with_an_indexed_name_matches_rfc7541_c2_2() {
        let mut out = Vec::new();
        field(&mut out, ":path", b"/sample/path");
        assert_eq!(out, hex("040c 2f73 616d 706c 652f 7061 7468"));
    }

    #[test]
    fn a_credential_is_never_indexed_as_in_rfc7541_c2_3() {
        // C.2.3 codes "password: secret" never-indexed with a new name; the
        // same representation is what a credential field gets.
        let mut out = vec![0x10];
        string(&mut out, b"password");
        string(&mut out, b"secret");
        assert_eq!(out, hex("1008 7061 7373 776f 7264 0673 6563 7265 74"));
        let mut field_out = Vec::new();
        field(&mut field_out, "authorization", REDACTED);
        assert_eq!(field_out[0], 0x10);
        let mut plain = Vec::new();
        field(&mut plain, "content-type", b"application/json");
        assert_eq!(plain[0], 0x00);
    }

    #[test]
    fn the_preface_is_rfc9113s() {
        assert_eq!(
            PREFACE,
            hex("505249202a20485454502f322e300d0a0d0a534d0d0a0d0a").as_slice()
        );
    }

    fn exchange(version: Version, body: &[u8], answered: bool) -> Exchange {
        Exchange {
            version,
            client: "192.0.2.1:50000".parse().unwrap(),
            server: "192.0.2.30:8080".parse().unwrap(),
            request: Request {
                method: "POST".into(),
                scheme: "http".into(),
                authority: "192.0.2.30:8080".into(),
                path: "/npcf-policyauthorization/v1/app-sessions".into(),
                headers: vec![(
                    "content-type".into(),
                    Bytes::from_static(b"application/json"),
                )],
                body: Bytes::copy_from_slice(body),
            },
            requested_at: SystemTime::UNIX_EPOCH,
            response: answered.then(|| {
                (
                    Response {
                        status: 201,
                        headers: vec![(
                            "location".into(),
                            Bytes::from_static(b"http://192.0.2.30:8080/x/app-sessions/1"),
                        )],
                        body: Bytes::new(),
                    },
                    SystemTime::UNIX_EPOCH,
                )
            }),
        }
    }

    /// Frames of an HTTP/2 byte stream: (type, flags, stream, payload).
    fn frames(mut bytes: &[u8]) -> Vec<(u8, u8, u32, Vec<u8>)> {
        if bytes.starts_with(PREFACE) {
            bytes = &bytes[PREFACE.len()..];
        }
        let mut out = Vec::new();
        while !bytes.is_empty() {
            let length = u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]]) as usize;
            let stream = u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]);
            out.push((bytes[3], bytes[4], stream, bytes[9..9 + length].to_vec()));
            bytes = &bytes[9 + length..];
        }
        out
    }

    #[test]
    fn the_first_exchange_opens_the_connection_and_later_ones_take_the_next_odd_stream() {
        let mut connections = Http2Connections::default();
        let (client, server) = connections.encode(&exchange(Version::Http2, b"{}", true));
        assert!(client.starts_with(PREFACE));
        let client_frames = frames(&client);
        assert_eq!(client_frames[0], (FRAME_SETTINGS, 0, 0, vec![]));
        assert_eq!(
            (client_frames[1].0, client_frames[1].1, client_frames[1].2),
            (FRAME_HEADERS, FLAG_END_HEADERS, 1)
        );
        assert_eq!(
            client_frames[2],
            (FRAME_DATA, FLAG_END_STREAM, 1, b"{}".to_vec())
        );
        let server_frames = frames(&server.unwrap());
        assert_eq!(server_frames[0], (FRAME_SETTINGS, 0, 0, vec![]));
        // :status 201 with no body ends the stream on HEADERS.
        assert_eq!(
            (server_frames[1].0, server_frames[1].1, server_frames[1].2),
            (FRAME_HEADERS, FLAG_END_HEADERS | FLAG_END_STREAM, 1)
        );
        assert!(server_frames[1].3.starts_with(&hex("0803 323031")));

        let (client, server) = connections.encode(&exchange(Version::Http2, b"{}", true));
        assert!(!client.starts_with(PREFACE));
        let client_frames = frames(&client);
        assert_eq!(client_frames[0].2, 3);
        assert_eq!(frames(&server.unwrap())[0].0, FRAME_HEADERS);
    }

    #[test]
    fn a_body_past_the_frame_size_is_split_and_ends_the_stream_once() {
        let mut connections = Http2Connections::default();
        let body = vec![b'x'; MAX_FRAME_PAYLOAD * 2 + 5];
        let (client, _) = connections.encode(&exchange(Version::Http2, &body, false));
        let data: Vec<_> = frames(&client)
            .into_iter()
            .filter(|frame| frame.0 == FRAME_DATA)
            .collect();
        assert_eq!(data.len(), 3);
        assert_eq!(
            data.iter().map(|frame| frame.1).collect::<Vec<_>>(),
            [0, 0, FLAG_END_STREAM]
        );
        assert_eq!(
            data.iter().map(|frame| frame.3.len()).sum::<usize>(),
            body.len()
        );
    }

    #[test]
    fn a_header_block_past_the_frame_size_continues() {
        let mut connections = Http2Connections::default();
        let mut big = exchange(Version::Http2, b"", false);
        big.request.headers.push((
            "x-big".into(),
            Bytes::from(vec![b'a'; MAX_FRAME_PAYLOAD + 10]),
        ));
        let (client, _) = connections.encode(&big);
        let kinds: Vec<_> = frames(&client)
            .into_iter()
            .skip(1)
            .map(|frame| (frame.0, frame.1))
            .collect();
        assert_eq!(
            kinds,
            [
                (FRAME_HEADERS, FLAG_END_STREAM),
                (FRAME_CONTINUATION, FLAG_END_HEADERS)
            ]
        );
    }

    #[test]
    fn an_unanswered_exchange_has_no_server_bytes() {
        let mut connections = Http2Connections::default();
        let (_, server) = connections.encode(&exchange(Version::Http2, b"{}", false));
        assert!(server.is_none());
        assert_eq!(exchange(Version::Http2, b"", false).messages(), 1);
        assert_eq!(exchange(Version::Http2, b"", true).messages(), 2);
    }

    #[test]
    fn http1_reconstructs_the_request_and_response() {
        let mut connections = Http2Connections::default();
        let (client, server) = connections.encode(&exchange(Version::Http11, b"{}", true));
        assert_eq!(
            String::from_utf8(client).unwrap(),
            concat!(
                "POST /npcf-policyauthorization/v1/app-sessions HTTP/1.1\r\n",
                "host: 192.0.2.30:8080\r\n",
                "content-type: application/json\r\n",
                "content-length: 2\r\n",
                "\r\n",
                "{}",
            )
        );
        assert_eq!(
            String::from_utf8(server.unwrap()).unwrap(),
            concat!(
                "HTTP/1.1 201 Created\r\n",
                "location: http://192.0.2.30:8080/x/app-sessions/1\r\n",
                "content-length: 0\r\n",
                "\r\n",
            )
        );
    }

    #[test]
    fn credentials_are_recognised_in_any_case() {
        assert!(is_credential("Authorization"));
        assert!(is_credential("proxy-authorization"));
        assert!(!is_credential("content-type"));
    }
}
