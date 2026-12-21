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
//! The gate-off row has to run before anything is captured, so the groups run
//! in that order within one bench function.
#![allow(clippy::disallowed_methods)] // test, bench and example code may block

use std::hint::black_box;
use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use criterion::{criterion_group, criterion_main, Criterion};
use siphon::pcap_spool::{
    begin_invite_capture, install, tap_inbound, tap_outbound, CaptureMode, LocalAddresses,
    SpoolSettings, Wire,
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

    let mut group = criterion.benchmark_group("pcap_spool_tap");
    group.bench_function("gate_off", |bencher| {
        bencher.iter(|| tap_inbound(black_box(OTHER), wire(), black_box(&other)));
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
    group.finish();
    siphon::pcap_spool::shutdown();
}

criterion_group!(benches, bench_tap);
criterion_main!(benches);
