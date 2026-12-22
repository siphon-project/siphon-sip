//! The Diameter and SBI paths of a real sender, read back by a UDP collector.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, SystemTime};

use serde_json::Value;
use tokio::net::UdpSocket;

use super::super::diameter::tests as vectors;
use super::super::sbi::tests as exchanges;
use super::*;
use crate::config::{HepConfig, HepTransport};

const CHUNK_IP_PROTOCOL: u16 = 0x0002;
const CHUNK_IPV4_SRC: u16 = 0x0003;
const CHUNK_IPV4_DST: u16 = 0x0004;
const CHUNK_SRC_PORT: u16 = 0x0007;
const CHUNK_TIMESTAMP_SEC: u16 = 0x0009;
const CHUNK_PROTOCOL_TYPE: u16 = 0x000b;
const CHUNK_PAYLOAD: u16 = 0x000f;
const CHUNK_CORRELATION_ID: u16 = 0x0011;

async fn sender(diameter: bool, sbi: bool) -> (HepSender, UdpSocket) {
    let collector = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sender = HepSender::new(&HepConfig {
        endpoint: collector.local_addr().unwrap().to_string(),
        version: 3,
        transport: HepTransport::Udp,
        agent_id: Some("7".into()),
        ca_cert: None,
        tls_server_name: None,
        error_log_interval: 60,
        diameter,
        sbi,
    })
    .await
    .unwrap();
    (sender, collector)
}

/// The next packet's chunks, by type.
async fn receive(collector: &UdpSocket) -> HashMap<u16, Vec<u8>> {
    let mut buffer = vec![0u8; 70_000];
    let length = tokio::time::timeout(Duration::from_secs(2), collector.recv(&mut buffer))
        .await
        .expect("a HEP packet")
        .unwrap();
    let packet = &buffer[..length];
    assert_eq!(&packet[..4], b"HEP3");
    assert_eq!(
        usize::from(u16::from_be_bytes([packet[4], packet[5]])),
        length
    );
    let mut chunks = HashMap::new();
    let mut offset = 6;
    while offset + 6 <= length {
        let kind = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
        let chunk_length =
            usize::from(u16::from_be_bytes([packet[offset + 4], packet[offset + 5]]));
        chunks.insert(kind, packet[offset + 6..offset + chunk_length].to_vec());
        offset += chunk_length;
    }
    assert_eq!(offset, length, "chunks fill the packet");
    chunks
}

async fn nothing_arrives(collector: &UdpSocket) {
    let mut buffer = vec![0u8; 70_000];
    assert!(
        tokio::time::timeout(Duration::from_millis(200), collector.recv(&mut buffer))
            .await
            .is_err(),
        "no packet expected"
    );
}

fn json(chunks: &HashMap<u16, Vec<u8>>) -> Value {
    serde_json::from_slice(&chunks[&CHUNK_PAYLOAD]).expect("a JSON payload")
}

fn correlation(chunks: &HashMap<u16, Vec<u8>>) -> &str {
    std::str::from_utf8(&chunks[&CHUNK_CORRELATION_ID]).unwrap()
}

fn endpoints(sctp: bool) -> Endpoints {
    Endpoints {
        local: SocketAddr::from(([192, 0, 2, 20], 3868)),
        remote: SocketAddr::from(([192, 0, 2, 40], 41000)),
        sctp,
    }
}

const SESSION: &str = "pcscf.ims.example.org;1700000000;42";

#[tokio::test]
async fn a_diameter_message_is_type_0x38_keyed_by_its_session() {
    let (sender, collector) = sender(true, false).await;
    let at = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    sender.capture_diameter(true, &endpoints(false), &vectors::aar(), at);
    let chunks = receive(&collector).await;
    assert_eq!(chunks[&CHUNK_PROTOCOL_TYPE], [0x38]);
    assert_eq!(chunks[&CHUNK_IP_PROTOCOL], [6]);
    // Sent by siphon: local to remote.
    assert_eq!(chunks[&CHUNK_IPV4_SRC], [192, 0, 2, 20]);
    assert_eq!(chunks[&CHUNK_IPV4_DST], [192, 0, 2, 40]);
    assert_eq!(chunks[&CHUNK_SRC_PORT], 3868u16.to_be_bytes());
    assert_eq!(chunks[&CHUNK_TIMESTAMP_SEC], 1_700_000_000u32.to_be_bytes());
    assert_eq!(correlation(&chunks), SESSION);
    assert_eq!(json(&chunks)["command"], 265);

    // Received over SCTP: remote to local.
    sender.capture_diameter(false, &endpoints(true), &vectors::aaa(), at);
    let chunks = receive(&collector).await;
    assert_eq!(chunks[&CHUNK_IP_PROTOCOL], [132]);
    assert_eq!(chunks[&CHUNK_IPV4_SRC], [192, 0, 2, 40]);
}

#[tokio::test]
async fn a_bound_session_carries_its_call_until_it_ends() {
    let (sender, collector) = sender(true, false).await;
    let at = SystemTime::now();
    let session = "scscf.ims.example.org;1700000000;7";
    sender
        .correlations
        .bind(Kind::Diameter, session, "call-1@example.org");

    sender.capture_diameter(true, &endpoints(false), &vectors::ccr_termination(), at);
    let chunks = receive(&collector).await;
    assert_eq!(correlation(&chunks), "call-1@example.org");
    assert_eq!(json(&chunks)["corr"]["sip_call_id"], "call-1@example.org");
    assert_eq!(json(&chunks)["corr"]["session_id"], session);

    // The CCA to the TERMINATION_REQUEST still carries the call, then ends it.
    sender.capture_diameter(false, &endpoints(false), &vectors::cca_termination(), at);
    assert_eq!(
        correlation(&receive(&collector).await),
        "call-1@example.org"
    );
    assert!(sender.correlations.is_empty());

    sender.capture_diameter(true, &endpoints(false), &vectors::ccr_termination(), at);
    assert_eq!(correlation(&receive(&collector).await), session);
}

#[tokio::test]
async fn no_secret_octet_leaves_in_a_packet() {
    let (sender, collector) = sender(true, false).await;
    sender.capture_diameter(false, &endpoints(false), &vectors::maa(), SystemTime::now());
    let chunks = receive(&collector).await;
    let payload = &chunks[&CHUNK_PAYLOAD];
    let engine = base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    for secret in [
        engine.encode([0x22u8; 8]),
        engine.encode([0x33u8; 16]),
        engine.encode([0x44u8; 16]),
    ] {
        assert!(
            !String::from_utf8_lossy(payload).contains(&secret),
            "{secret}"
        );
    }
}

/// A message without a Session-Id (a CER) is keyed "unknown", as heplify
/// keys it.
#[tokio::test]
async fn a_message_without_a_session_is_keyed_unknown() {
    let (sender, collector) = sender(true, false).await;
    let cer = vectors::message(
        0x80,
        257,
        0,
        &[vectors::avp(264, None, b"pcscf.ims.example.org")],
    );
    sender.capture_diameter(true, &endpoints(false), &cer, SystemTime::now());
    assert_eq!(correlation(&receive(&collector).await), "unknown");
}

/// A document too long for a HEP3 packet is dropped, and the sender goes on.
#[tokio::test]
async fn an_oversize_message_is_dropped_and_the_next_one_sent() {
    let (sender, collector) = sender(true, false).await;
    let huge = vectors::message(
        0x80,
        265,
        0,
        &[
            vectors::avp(263, None, SESSION.as_bytes()),
            vectors::avp(9_999, None, &vec![0x5a; 60_000]),
        ],
    );
    sender.capture_diameter(true, &endpoints(false), &huge, SystemTime::now());
    nothing_arrives(&collector).await;
    sender.capture_diameter(true, &endpoints(false), &vectors::aar(), SystemTime::now());
    assert_eq!(correlation(&receive(&collector).await), SESSION);
}

#[tokio::test]
async fn an_sbi_exchange_is_two_type_0x68_packets() {
    let (sender, collector) = sender(false, true).await;
    let exchange = exchanges::create();
    sender.capture_sbi(&exchange, Some("call-1@example.org"), None);

    let request = receive(&collector).await;
    assert_eq!(request[&CHUNK_PROTOCOL_TYPE], [0x68]);
    assert_eq!(request[&CHUNK_IP_PROTOCOL], [6]);
    assert_eq!(request[&CHUNK_IPV4_SRC], [192, 0, 2, 20]);
    assert_eq!(correlation(&request), "call-1@example.org");
    let document = json(&request);
    assert_eq!(document["kind"], "request");
    // The created session's id, from the 201's location.
    assert_eq!(document["corr"]["app_session_id"], "app-7");

    let response = receive(&collector).await;
    assert_eq!(response[&CHUNK_IPV4_SRC], [192, 0, 2, 30]);
    assert_eq!(json(&response)["status"], 201);
    assert_eq!(correlation(&response), "call-1@example.org");
}

#[tokio::test]
async fn a_bound_app_session_carries_its_call_until_deleted() {
    let (sender, collector) = sender(false, true).await;
    sender
        .correlations
        .bind(Kind::Sbi, "app-7", "call-1@example.org");

    sender.capture_sbi(&exchanges::delete("app-7", 204), None, Some("app-7"));
    assert_eq!(
        correlation(&receive(&collector).await),
        "call-1@example.org"
    );
    assert_eq!(
        correlation(&receive(&collector).await),
        "call-1@example.org"
    );
    assert!(sender.correlations.is_empty());

    // After the delete, the app session's own id is the key.
    sender.capture_sbi(&exchanges::delete("app-7", 404), None, Some("app-7"));
    assert_eq!(correlation(&receive(&collector).await), "app-7");
}

/// A request that got no response is sent alone; one with neither call nor
/// app session carries no correlation chunk.
#[tokio::test]
async fn a_lone_request_without_ids() {
    let (sender, collector) = sender(false, true).await;
    let mut exchange = exchanges::create();
    exchange.response = None;
    sender.capture_sbi(&exchange, None, None);
    let request = receive(&collector).await;
    assert!(!request.contains_key(&CHUNK_CORRELATION_ID));
    nothing_arrives(&collector).await;
}

/// Drops are counted between reports; one report per interval.
#[test]
fn drops_report_at_most_once_per_interval() {
    let drops = super::super::Drops::new(Duration::from_secs(3600));
    drops.record(&drops.oversize);
    // The first drop reported and reset its counter.
    assert_eq!(drops.oversize.load(std::sync::atomic::Ordering::Relaxed), 0);
    drops.record(&drops.oversize);
    drops.record(&drops.queue_full);
    assert_eq!(drops.oversize.load(std::sync::atomic::Ordering::Relaxed), 1);
    assert_eq!(
        drops.queue_full.load(std::sync::atomic::Ordering::Relaxed),
        1
    );
}
