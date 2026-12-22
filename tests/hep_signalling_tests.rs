//! Diameter and SBI over HEP with the sender installed as siphon installs it:
//! a real Diameter connection (CER/CEA, an Rx AAR bound to a SIP call, its
//! STR) and a real HTTP/2 PCF (an app session created for the call, updated
//! and deleted), read back by a UDP collector. One test: the installed sender
//! is process-wide.

#![allow(clippy::disallowed_methods)] // test runtime may block

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use serde_json::Value;
use siphon::config::{HepConfig, HepTransport};
use siphon::diameter::codec::{self, DiameterMsg};
use siphon::diameter::dictionary;
use siphon::diameter::forward;
use siphon::diameter::lifecycle::PeerLifecycle;
use siphon::diameter::peer::{self, PeerConfig};
use siphon::diameter::rx::{self, RxRequestType, RxSessionRequest};
use siphon::hep::HepSender;
use siphon::sbi::npcf::{AppSessionContextReqData, AppSessionContextUpdateData, NpcfClient};
use siphon::sbi::{SbiConfig, SbiManager};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, UdpSocket};

const CALL_ID: &str = "hep-signalling@example.org";
const APP_SESSION: &str = "hep-app-session-1";

fn config(origin_host: &str, port: u16) -> PeerConfig {
    PeerConfig {
        host: "127.0.0.1".to_string(),
        port,
        origin_host: origin_host.to_string(),
        origin_realm: "example.org".to_string(),
        destination_host: None,
        destination_realm: "example.org".to_string(),
        local_ip: "127.0.0.1".parse().expect("a literal address"),
        application_ids: vec![(0, dictionary::RX_APP_ID)],
        watchdog_interval: 3600,
        reconnect_delay: 5,
        source_address: None,
        lifecycle: PeerLifecycle::default(),
        product_name: "SIPhon".to_string(),
        firmware_revision: 1,
    }
}

/// A PCRF that answers the capabilities exchange and every request with
/// DIAMETER_SUCCESS.
async fn pcrf() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("address").port();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let (read_half, mut write_half) = tokio::io::split(stream);
        let mut reader = tokio::io::BufReader::new(read_half);
        while let Ok(bytes) = codec::read_diameter_message(&mut reader).await {
            let Ok(request) = DiameterMsg::from_wire(&bytes) else {
                break;
            };
            let answer = if request.command_code == dictionary::CMD_CAPABILITIES_EXCHANGE {
                peer::build_cea(
                    &config("pcrf.example.org", 0),
                    dictionary::DIAMETER_SUCCESS,
                    request.hop_by_hop,
                    request.end_to_end,
                )
            } else {
                forward::build_answer(
                    &request,
                    "pcrf.example.org",
                    "example.org",
                    dictionary::DIAMETER_SUCCESS,
                    None,
                )
                .to_wire()
            };
            if write_half.write_all(&answer).await.is_err() {
                break;
            }
        }
    });
    port
}

/// A PCF speaking h2c: 201 with a Location for a create, 200 for an update,
/// 204 for a delete.
async fn pcf() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let service = hyper::service::service_fn(
                    move |request: http::Request<hyper::body::Incoming>| {
                        let path = request.uri().path().to_string();
                        let method = request.method().clone();
                        async move {
                            let builder = http::Response::builder();
                            if method == http::Method::PATCH {
                                builder.status(200).body(http_body_util::Full::new(
                                    bytes::Bytes::from_static(b"{\"ascRespData\":{}}"),
                                ))
                            } else if path.ends_with("/delete") {
                                builder
                                    .status(204)
                                    .body(http_body_util::Full::new(bytes::Bytes::new()))
                            } else {
                                builder
                                    .status(201)
                                    .header(
                                        "location",
                                        format!(
                                            "http://{address}/npcf-policyauthorization/v1/app-sessions/{APP_SESSION}"
                                        ),
                                    )
                                    .body(http_body_util::Full::new(bytes::Bytes::new()))
                            }
                        }
                    },
                );
                let _ = Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    address
}

struct Packet {
    protocol_type: u8,
    correlation_id: Option<String>,
    document: Value,
}

async fn receive(collector: &UdpSocket) -> Packet {
    let mut buffer = vec![0u8; 70_000];
    let length = tokio::time::timeout(Duration::from_secs(5), collector.recv(&mut buffer))
        .await
        .expect("a HEP packet")
        .expect("received");
    let packet = &buffer[..length];
    assert_eq!(&packet[..4], b"HEP3");
    let mut chunks = HashMap::new();
    let mut offset = 6;
    while offset + 6 <= length {
        let kind = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
        let chunk = usize::from(u16::from_be_bytes([packet[offset + 4], packet[offset + 5]]));
        chunks.insert(kind, packet[offset + 6..offset + chunk].to_vec());
        offset += chunk;
    }
    Packet {
        protocol_type: chunks[&0x000b][0],
        correlation_id: chunks
            .get(&0x0011)
            .map(|id| String::from_utf8(id.clone()).expect("UTF-8")),
        document: serde_json::from_slice(&chunks[&0x000f]).expect("a JSON payload"),
    }
}

#[tokio::test]
async fn diameter_and_sbi_reach_the_collector_tied_to_their_call() {
    let collector = UdpSocket::bind("127.0.0.1:0").await.expect("collector");
    let sender = Arc::new(
        HepSender::new(&HepConfig {
            endpoint: collector.local_addr().expect("address").to_string(),
            version: 3,
            transport: HepTransport::Udp,
            agent_id: Some("9".into()),
            ca_cert: None,
            tls_server_name: None,
            error_log_interval: 60,
            diameter: true,
            sbi: true,
        })
        .await
        .expect("sender"),
    );
    siphon::hep::install(Arc::clone(&sender));

    // --- Diameter ---
    let (peer, incoming) = peer::connect(config("pcscf.example.org", pcrf().await))
        .await
        .expect("connected");
    std::mem::forget(incoming);
    let cer = receive(&collector).await;
    assert_eq!(cer.protocol_type, 0x38);
    assert_eq!(cer.document["command"], 257);
    assert_eq!(cer.document["type"], "Request");
    assert_eq!(cer.correlation_id.as_deref(), Some("unknown"));
    let cea = receive(&collector).await;
    assert_eq!(cea.document["command"], 257);
    assert!(cea.document.get("type").is_none(), "an answer");

    let answer = rx::send_aar(
        &peer,
        &RxSessionRequest {
            session_id: None,
            af_application_id: b"IMS Services",
            media_components: &[],
            specific_actions: &[],
            rx_request_type: RxRequestType::InitialRequest,
            framed_ip: Some(&[192, 0, 2, 1]),
            framed_ipv6: None,
            subscription_id: None,
            service_urn: None,
            mcptt_identifier: None,
            mcvideo_identifier: None,
            reservation_priority: None,
            sip_call_id: Some(CALL_ID),
        },
    )
    .await
    .expect("AAA");
    let session_id = answer.session_id.clone().expect("a Session-Id");
    for command in ["AAR", "AAA"] {
        let packet = receive(&collector).await;
        assert_eq!(packet.document["command"], 265, "{command}");
        assert_eq!(packet.correlation_id.as_deref(), Some(CALL_ID), "{command}");
        assert_eq!(packet.document["corr"]["session_id"], session_id.as_str());
        if command == "AAR" {
            // Framed-IP-Address is in the request; the answer has none.
            assert_eq!(packet.document["corr"]["ue_ip"], "192.0.2.1");
        }
    }
    assert_eq!(sender.correlations_held(), 1);

    rx::send_str(&peer, &session_id, 1).await.expect("STA");
    for command in ["STR", "STA"] {
        let packet = receive(&collector).await;
        assert_eq!(packet.document["command"], 275, "{command}");
        assert_eq!(packet.correlation_id.as_deref(), Some(CALL_ID), "{command}");
    }
    assert_eq!(sender.correlations_held(), 0, "the STA ended the session");

    // --- SBI ---
    let pcf = pcf().await;
    let manager = SbiManager::new(SbiConfig::default()).expect("manager");
    let npcf = NpcfClient::new(&format!("http://{pcf}"), manager.client().clone());
    let created = npcf
        .create_app_session_for_call(None, &AppSessionContextReqData::default(), Some(CALL_ID))
        .await
        .expect("created");
    for (kind, status) in [("request", None), ("response", Some(201))] {
        let packet = receive(&collector).await;
        assert_eq!(packet.protocol_type, 0x68);
        assert_eq!(packet.document["kind"], kind);
        assert_eq!(packet.document["method"], "POST");
        assert_eq!(
            packet.document.get("status").and_then(Value::as_u64),
            status
        );
        assert_eq!(packet.correlation_id.as_deref(), Some(CALL_ID));
        assert_eq!(packet.document["corr"]["app_session_id"], APP_SESSION);
    }
    assert_eq!(sender.correlations_held(), 1, "the app session is bound");

    let location = created.location.expect("a Location");
    npcf.update_app_session(&location, &AppSessionContextUpdateData::default())
        .await
        .expect("updated");
    for _ in 0..2 {
        let packet = receive(&collector).await;
        assert_eq!(packet.document["method"], "PATCH");
        assert_eq!(packet.correlation_id.as_deref(), Some(CALL_ID));
    }
    npcf.delete_app_session(&location).await.expect("deleted");
    for _ in 0..2 {
        let packet = receive(&collector).await;
        assert!(packet.document["uri"]
            .as_str()
            .expect("uri")
            .ends_with("/delete"));
        assert_eq!(packet.correlation_id.as_deref(), Some(CALL_ID));
    }
    assert_eq!(
        sender.correlations_held(),
        0,
        "the delete ended the session"
    );

    // An exchange for no call carries the app session it names.
    npcf.delete_app_session("someone-else")
        .await
        .expect("deleted");
    let packet = receive(&collector).await;
    assert_eq!(packet.correlation_id.as_deref(), Some("someone-else"));
}
