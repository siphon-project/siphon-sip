//! Criterion perf gate for the per-call pcap spool's tap.
//!
//! Run with `PYO3_PYTHON=python3 cargo bench --bench pcap_spool_tap`.
//!
//! The tap sits on the two points every SIP message passes. What it costs a
//! node is what it does when nothing is captured, and what it adds once a call
//! is:
//!
//! - `gate_off`: no call is being captured, one relaxed atomic load.
//! - `gate_on_miss`: some call is captured, this message is not its: the load
//!   and a lookup by Call-ID.
//! - `gate_on_hit`: this message is a captured call's: the lookup and a push
//!   on the writer's queue (the file work is on its own thread).
//! - `outbound_gate_on_miss`: as `gate_on_miss` for a serialized frame, where
//!   the Call-ID is found by a header scan first.
//!
//! The Diameter tap sits on every message of every Diameter connection:
//!
//! - `diameter_gate_off`: no call captured, one relaxed load.
//! - `diameter_unbound`: a call captured, no session bound: a second load.
//! - `diameter_other_session`: sessions bound, not this one: the Session-Id
//!   read and a lookup.
//! - `diameter_bound`: this session is bound: the lookup, the secret scan, a
//!   copy and a push.
//! - `mask_secrets_maa`: the secret scan alone on an MAA that carries an AKA
//!   vector, the one case that copies.
//!
//! The SBI target lookup runs before every SBI request siphon sends:
//!
//! - `sbi_gate_off`: no call captured, one relaxed load.
//! - `sbi_uncaptured_call`: a call captured, the request names another: a
//!   capture lookup by Call-ID.
//! - `sbi_unbound_session`: a request addressing an app session nothing is
//!   bound to: one more load.
//!
//! The gate-off row has to run before anything is captured, so the groups run
//! in that order within one bench function.
#![allow(clippy::disallowed_methods)] // test, bench and example code may block

use std::hint::black_box;
use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use criterion::{criterion_group, criterion_main, Criterion};
use siphon::diameter::codec::{
    encode_avp_grouped_3gpp, encode_avp_octet_3gpp, encode_avp_u32, encode_avp_utf8,
    encode_diameter_message,
};
use siphon::diameter::wire::{mask_secrets, Endpoints};
use siphon::pcap_spool::{
    begin_invite_capture, bind_diameter, install, sbi_target, tap_diameter, tap_inbound,
    tap_outbound, CaptureMode, LocalAddresses, SpoolSettings, Wire,
};
use siphon::transport::Transport;

const CAPTURED: &str = "captured@example.test";
const OTHER: &str = "someone-else@example.test";

fn message(call_id: &str) -> Bytes {
    Bytes::from(format!(
        concat!(
            "INVITE sip:bob@example.test SIP/2.0\r\n",
            "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-bench\r\n",
            "From: <sip:alice@example.test>;tag=a1\r\n",
            "To: <sip:bob@example.test>\r\n",
            "Call-ID: {call_id}\r\n",
            "CSeq: 1 INVITE\r\n",
            "Content-Length: 0\r\n",
            "\r\n",
        ),
        call_id = call_id
    ))
}

/// An AAR of `session`, the size of a P-CSCF's.
fn aar(session: &str) -> Vec<u8> {
    let mut avps = encode_avp_utf8(263, session);
    avps.extend_from_slice(&encode_avp_u32(258, 16_777_236));
    avps.extend_from_slice(&encode_avp_utf8(
        264,
        "pcscf.ims.mnc001.mcc001.3gppnetwork.org",
    ));
    avps.extend_from_slice(&encode_avp_utf8(296, "ims.mnc001.mcc001.3gppnetwork.org"));
    avps.extend_from_slice(&encode_avp_utf8(283, "ims.mnc001.mcc001.3gppnetwork.org"));
    avps.extend_from_slice(&encode_avp_octet_3gpp(504, b"IMS Services"));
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

fn endpoints() -> Endpoints {
    Endpoints {
        local: "192.0.2.1:40000".parse().expect("address"),
        remote: "192.0.2.20:3868".parse().expect("address"),
        sctp: false,
    }
}

fn wire() -> Wire {
    let peer: SocketAddr = "192.0.2.10:5060".parse().expect("address");
    Wire {
        peer,
        local: Some("192.0.2.1:5060".parse().expect("address")),
        transport: Transport::Udp,
    }
}

fn bench_tap(criterion: &mut Criterion) {
    let other = message(OTHER);
    let captured = message(CAPTURED);

    let bound_aar = aar("bound;1;1");
    let other_aar = aar("other;1;1");
    let endpoints = endpoints();

    let mut group = criterion.benchmark_group("pcap_spool_tap");
    group.bench_function("gate_off", |bencher| {
        bencher.iter(|| tap_inbound(black_box(OTHER), wire(), black_box(&other)));
    });
    group.bench_function("diameter_gate_off", |bencher| {
        bencher.iter(|| tap_diameter(true, &endpoints, black_box(&other_aar)));
    });
    group.bench_function("sbi_gate_off", |bencher| {
        bencher.iter(|| sbi_target(black_box(Some(OTHER)), black_box(None)).is_some());
    });
    let maa = maa();
    group.bench_function("mask_secrets_maa", |bencher| {
        bencher.iter(|| mask_secrets(black_box(&maa)).len());
    });

    let directory = tempfile::tempdir().expect("tempdir");
    let local: SocketAddr = "192.0.2.1:5060".parse().expect("address");
    install(
        SpoolSettings {
            directory: directory.path().to_path_buf(),
            layout: "%Y-%m-%d/%H".to_string(),
            default_on: false,
            open_call_max: Duration::from_secs(3600),
            // Room for the run: a full queue would measure the drop path.
            queue_messages: 4_000_000,
            close_linger: Duration::from_secs(2),
            include_diameter: true,
            include_sbi: true,
            modes: Default::default(),
            media: Default::default(),
        },
        LocalAddresses::new(
            local,
            std::collections::HashMap::new(),
            std::collections::HashMap::new(),
            None,
        ),
    )
    .expect("the spool installs");
    assert!(begin_invite_capture(
        CaptureMode::B2bua,
        Some(siphon::pcap_spool::CaptureDecision::sip(true)),
        CAPTURED,
        None,
        wire(),
        &captured,
    ));

    group.bench_function("gate_on_miss", |bencher| {
        bencher.iter(|| tap_inbound(black_box(OTHER), wire(), black_box(&other)));
    });
    group.bench_function("outbound_gate_on_miss", |bencher| {
        bencher.iter(|| tap_outbound(black_box(&other), wire()));
    });
    group.bench_function("gate_on_hit", |bencher| {
        bencher.iter(|| tap_inbound(black_box(CAPTURED), wire(), black_box(&captured)));
    });
    group.bench_function("diameter_unbound", |bencher| {
        bencher.iter(|| tap_diameter(true, &endpoints, black_box(&other_aar)));
    });
    group.bench_function("sbi_uncaptured_call", |bencher| {
        bencher.iter(|| sbi_target(black_box(Some(OTHER)), black_box(None)).is_some());
    });
    group.bench_function("sbi_unbound_session", |bencher| {
        bencher.iter(|| sbi_target(black_box(None), black_box(Some("app-session-1"))).is_some());
    });
    assert!(bind_diameter("bound;1;1", CAPTURED));
    group.bench_function("diameter_other_session", |bencher| {
        bencher.iter(|| tap_diameter(true, &endpoints, black_box(&other_aar)));
    });
    group.bench_function("diameter_bound", |bencher| {
        bencher.iter(|| tap_diameter(true, &endpoints, black_box(&bound_aar)));
    });
    group.finish();
    siphon::pcap_spool::shutdown();
}

criterion_group!(benches, bench_tap);
criterion_main!(benches);
