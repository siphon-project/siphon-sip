//! Criterion perf gate for Diameter and SBI over HEP.
//!
//! Run with `PYO3_PYTHON=python3 cargo bench --bench hep_signalling`.
//!
//! The Diameter tap sits on every message of every Diameter connection; with
//! `tracing.hep.diameter` on, every message is rendered as a JSON document,
//! framed and queued.
//!
//! - `diameter_tap_off`: no sender installed (or Diameter not enabled): one
//!   load. Runs first, before the sender is installed.
//! - `diameter_render_aar`: the type 0x38 document of an Rx AAR.
//! - `diameter_render_maa`: secret masking and the document of a Cx MAA
//!   carrying an AKA vector (the masking copy plus a nested group).
//! - `sbi_render_create`: the request and response documents of an
//!   Npcf_PolicyAuthorization create.
//! - `encode_sip`: a SIP INVITE framed as HEP3 (the existing SIP path).
//! - `diameter_tap_on`: the whole tap on an installed sender: masking, the
//!   correlation lookup, the document, the frame and the queue push (the
//!   send is on the sender's task).
#![allow(clippy::disallowed_methods)] // test, bench and example code may block

use std::hint::black_box;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::SystemTime;

use bytes::Bytes;
use criterion::{criterion_group, criterion_main, Criterion};
use siphon::config::{HepConfig, HepTransport};
use siphon::diameter::codec::{
    encode_avp_grouped_3gpp, encode_avp_octet_3gpp, encode_avp_u32, encode_avp_utf8,
    encode_diameter_message,
};
use siphon::diameter::wire::{mask_secrets, Endpoints};
use siphon::hep::encoder::{encode_hep3, CaptureInfo, IpProtocol, ProtocolType};
use siphon::hep::{diameter, sbi, HepSender};
use siphon::pcap_spool::http::{Exchange, Request, Response, Version};

/// An AAR the size of a P-CSCF's.
fn aar() -> Vec<u8> {
    let mut avps = encode_avp_utf8(263, "pcscf.ims.example.org;1700000000;42");
    avps.extend_from_slice(&encode_avp_u32(258, 16_777_236));
    avps.extend_from_slice(&encode_avp_utf8(264, "pcscf.ims.example.org"));
    avps.extend_from_slice(&encode_avp_utf8(296, "ims.example.org"));
    avps.extend_from_slice(&encode_avp_utf8(283, "ims.example.org"));
    avps.extend_from_slice(&encode_avp_octet_3gpp(504, b"IMS Services"));
    avps.extend_from_slice(&encode_avp_octet_3gpp(8, &[192, 0, 2, 1]));
    encode_diameter_message(0xc0, 265, 16_777_236, 1, 1, &avps)
}

/// A Cx MAA carrying one AKA vector.
fn maa() -> Vec<u8> {
    let mut item = encode_avp_octet_3gpp(609, &[0xaa; 32]);
    item.extend_from_slice(&encode_avp_octet_3gpp(610, &[0x11; 8]));
    item.extend_from_slice(&encode_avp_octet_3gpp(625, &[0x22; 16]));
    item.extend_from_slice(&encode_avp_octet_3gpp(626, &[0x33; 16]));
    let mut avps = encode_avp_utf8(263, "scscf;1;1");
    avps.extend_from_slice(&encode_avp_u32(268, 2001));
    avps.extend_from_slice(&encode_avp_grouped_3gpp(612, &item));
    encode_diameter_message(0x40, 303, 16_777_216, 1, 1, &avps)
}

fn create() -> Exchange {
    let field = |name: &str, value: &str| (name.to_string(), Bytes::from(value.to_string()));
    Exchange {
        version: Version::Http2,
        client: "192.0.2.1:50000".parse().expect("address"),
        server: "192.0.2.30:8080".parse().expect("address"),
        request: Request {
            method: "POST".into(),
            scheme: "http".into(),
            authority: "192.0.2.30:8080".into(),
            path: "/npcf-policyauthorization/v1/app-sessions".into(),
            headers: vec![field("content-type", "application/json")],
            body: Bytes::from_static(
                br#"{"ascReqData":{"afAppId":"IMS Services","ueIpv4":"192.0.2.1","supi":"imsi-001010000000001","dnn":"ims","notifUri":"http://192.0.2.1:8090/sbi/events","medComponents":{"1":{"medCompN":1,"medType":"AUDIO"}}}}"#,
            ),
        },
        requested_at: SystemTime::UNIX_EPOCH,
        response: Some((
            Response {
                status: 201,
                headers: vec![field(
                    "location",
                    "http://192.0.2.30:8080/npcf-policyauthorization/v1/app-sessions/app-1",
                )],
                body: Bytes::new(),
            },
            SystemTime::UNIX_EPOCH,
        )),
    }
}

fn endpoints() -> Endpoints {
    Endpoints {
        local: "192.0.2.1:40000".parse().expect("address"),
        remote: "192.0.2.20:3868".parse().expect("address"),
        sctp: false,
    }
}

fn bench_hep(criterion: &mut Criterion) {
    let aar = aar();
    let maa = maa();
    let endpoints = endpoints();
    let mut group = criterion.benchmark_group("hep_signalling");

    group.bench_function("diameter_tap_off", |bencher| {
        bencher.iter(|| siphon::hep::tap_diameter(true, &endpoints, black_box(&aar)));
    });
    group.bench_function("diameter_render_aar", |bencher| {
        bencher
            .iter(|| diameter::render(black_box(&aar), None).map(|rendered| rendered.json.len()));
    });
    group.bench_function("diameter_render_maa", |bencher| {
        bencher.iter(|| {
            let masked = mask_secrets(black_box(&maa));
            diameter::render(&masked, None).map(|rendered| rendered.json.len())
        });
    });
    let exchange = create();
    group.bench_function("sbi_render_create", |bencher| {
        bencher.iter(|| {
            let exchange = black_box(&exchange);
            let correlation = sbi::Correlation::of(exchange, Some("call@example.org"), None);
            let request = sbi::request_document(exchange, &correlation);
            let (response, _) = exchange.response.as_ref().expect("a response");
            request.len() + sbi::response_document(exchange, response, &correlation).len()
        });
    });
    let invite = concat!(
        "INVITE sip:bob@example.org SIP/2.0\r\n",
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-bench\r\n",
        "Call-ID: bench@example.org\r\n",
        "CSeq: 1 INVITE\r\n",
        "Content-Length: 0\r\n",
        "\r\n",
    );
    let source: SocketAddr = "192.0.2.10:5060".parse().expect("address");
    group.bench_function("encode_sip", |bencher| {
        bencher.iter(|| {
            encode_hep3(&CaptureInfo {
                source,
                destination: endpoints.local,
                ip_protocol: IpProtocol::Udp,
                protocol_type: ProtocolType::Sip,
                timestamp_secs: 1,
                timestamp_usecs: 2,
                agent_id: 3,
                node_name: None,
                payload: black_box(invite.as_bytes()),
                correlation_id: Some(b"bench@example.org"),
            })
            .map(|packet| packet.len())
        });
    });

    // A sender on a sink that is never read: the queue push is measured,
    // the socket send runs on the sender's task.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("runtime");
    let sink = std::net::UdpSocket::bind("127.0.0.1:0").expect("sink");
    let sender = runtime.block_on(async {
        Arc::new(
            HepSender::new(&HepConfig {
                endpoint: sink.local_addr().expect("address").to_string(),
                version: 3,
                transport: HepTransport::Udp,
                agent_id: None,
                ca_cert: None,
                tls_server_name: None,
                error_log_interval: 3600,
                diameter: true,
                sbi: true,
            })
            .await
            .expect("sender"),
        )
    });
    {
        let _entered = runtime.enter();
        siphon::hep::install(sender);
    }
    group.bench_function("diameter_tap_on", |bencher| {
        bencher.iter(|| siphon::hep::tap_diameter(true, &endpoints, black_box(&aar)));
    });
    group.finish();
}

criterion_group!(benches, bench_hep);
criterion_main!(benches);
