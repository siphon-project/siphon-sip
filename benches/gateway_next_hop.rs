//! Criterion perf gate for the gateway lookups a request makes of its next hop.
//!
//! Run with `PYO3_PYTHON=python3 cargo bench --bench gateway_next_hop`.
//!
//! Every unpinned proxy relay and B2BUA dial asks which group listener the
//! request leaves from, and every new outbound TLS connection which
//! `verify_server` applies. The ids cover the common case (each host one
//! group's), a host two groups share asked through one of them, and the same
//! host asked with no group.
#![allow(clippy::disallowed_methods)] // test, bench and example code may block

use criterion::{criterion_group, criterion_main, Criterion};
use siphon::gateway::{Algorithm, Destination, DispatcherGroup, DispatcherManager};
use siphon::transport::Transport;
use std::hint::black_box;
use std::net::SocketAddr;

fn addr(text: &str) -> SocketAddr {
    text.parse().expect("a literal address")
}

/// A group named `name` with one destination on `host` (by hostname),
/// resolved to `address`, and its own listener.
fn group(name: &str, host: &str, address: &str, listener: &str, verify: bool) -> DispatcherGroup {
    DispatcherGroup::new(
        name.to_string(),
        Algorithm::Weighted,
        vec![
            Destination::new(format!("sip:{host}"), addr(address), Transport::Tls, 1, 1)
                .with_address_str(host.to_string())
                .with_verify_server(Some(verify)),
        ],
    )
    .with_listener(Some(addr(listener)))
}

/// 16 groups, each alone on its own host; with `shared`, two more on one host.
fn gateway(shared: bool) -> DispatcherManager {
    let manager = DispatcherManager::new();
    for index in 0..16 {
        manager.add_group(group(
            &format!("carrier-{index:02}"),
            &format!("carrier-{index:02}.test.invalid:5061"),
            &format!("198.51.100.{}:5061", index + 1),
            &format!("192.0.2.{}:15061", index + 1),
            index % 2 == 0,
        ));
    }
    if shared {
        for (name, listener, verify) in [
            ("shared-a", "192.0.2.100:15061", true),
            ("shared-b", "192.0.2.101:15061", false),
        ] {
            manager.add_group(group(
                name,
                "shared.test.invalid:5061",
                "198.51.100.100:5061",
                listener,
                verify,
            ));
        }
    }
    manager
}

fn bench_next_hop(criterion: &mut Criterion) {
    let mut group = criterion.benchmark_group("gateway_next_hop");

    let single = gateway(false);
    let host = "carrier-15.test.invalid:5061";
    let address = addr("198.51.100.16:5061");
    group.bench_function("call_listener_single_group", |bencher| {
        bencher.iter(|| single.call_listener_for(black_box(host), black_box(address)))
    });
    group.bench_function("verify_server_single_group", |bencher| {
        bencher.iter(|| single.verify_server_for(black_box(host), black_box(address)))
    });

    let shared = gateway(true);
    let host = "shared.test.invalid:5061";
    let address = addr("198.51.100.100:5061");
    group.bench_function("call_listener_shared_host_through_group", |bencher| {
        bencher.iter(|| {
            shared.call_listener_via_group(
                black_box(Some("shared-b")),
                black_box(host),
                black_box(address),
            )
        })
    });
    group.bench_function("call_listener_shared_host_no_group", |bencher| {
        bencher.iter(|| shared.call_listener_via_group(None, black_box(host), black_box(address)))
    });
    group.bench_function("verify_server_shared_host_through_group", |bencher| {
        bencher.iter(|| {
            shared.verify_server_via_group(
                black_box(Some("shared-b")),
                black_box(host),
                black_box(address),
            )
        })
    });
    group.bench_function("verify_server_shared_host_no_group", |bencher| {
        bencher.iter(|| shared.verify_server_via_group(None, black_box(host), black_box(address)))
    });
    group.finish();
}

criterion_group!(benches, bench_next_hop);
criterion_main!(benches);
