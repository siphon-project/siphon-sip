//! Criterion perf gate for the gateway `session_modification` lookup.
//!
//! Run with `PYO3_PYTHON=python3 cargo bench --bench gateway_session_modification`.
//!
//! Every inbound B2BUA INVITE asks whether the caller's address belongs to a
//! gateway group that bars session modification, and every dialled branch asks
//! the same of its destination. The ids cover the default (no group bars
//! anything: one atomic load), a miss and a hit among barring groups, and the
//! per-branch lookup by routing URI with and without a barring group.
#![allow(clippy::disallowed_methods)] // test, bench and example code may block

use criterion::{criterion_group, criterion_main, Criterion};
use siphon::b2bua::session_modification::SessionModification;
use siphon::gateway::{Algorithm, Destination, DispatcherGroup, DispatcherManager};
use siphon::transport::Transport;
use std::hint::black_box;
use std::net::{IpAddr, SocketAddr};

/// A manager with `groups` gateway groups, each with one destination and a
/// /29 of its own; every other group bars session modification when `barring`.
fn gateway(groups: usize, barring: bool) -> DispatcherManager {
    let manager = DispatcherManager::new();
    for index in 0..groups {
        let address = format!("198.51.100.{}:5060", index + 1);
        let group = DispatcherGroup::new(
            format!("carrier-{index:02}"),
            Algorithm::Weighted,
            vec![Destination::new(
                format!("sip:{address}"),
                address.parse().expect("a literal address"),
                Transport::Udp,
                1,
                1,
            )],
        )
        .with_source_networks(vec![format!("203.0.113.{}/29", index * 8)
            .parse()
            .expect("a literal network")]);
        let setting = if barring && index % 2 == 0 {
            SessionModification::Barred
        } else {
            SessionModification::Allowed
        };
        manager.add_group(group.with_session_modification(setting));
    }
    manager
}

fn bench_session_modification(criterion: &mut Criterion) {
    let mut group = criterion.benchmark_group("gateway_session_modification");
    let stranger: IpAddr = "192.0.2.9".parse().expect("a literal address");

    let none_barring = gateway(16, false);
    group.bench_function("inbound_no_group_bars", |bencher| {
        bencher.iter(|| none_barring.bars_session_modification(black_box(stranger)))
    });

    let barring = gateway(16, true);
    group.bench_function("inbound_miss_among_8_barring", |bencher| {
        bencher.iter(|| barring.bars_session_modification(black_box(stranger)))
    });
    let member: IpAddr = "203.0.113.113".parse().expect("a literal address");
    group.bench_function("inbound_hit_last_of_8_barring", |bencher| {
        bencher.iter(|| barring.bars_session_modification(black_box(member)))
    });

    let destination: SocketAddr = "198.51.100.15:5060".parse().expect("a literal address");
    group.bench_function("branch_no_group_bars", |bencher| {
        bencher.iter(|| {
            none_barring.bars_session_modification_toward(
                black_box("sip:+15550100@198.51.100.15:5060"),
                black_box(destination),
            )
        })
    });
    group.bench_function("branch_by_routing_uri", |bencher| {
        bencher.iter(|| {
            barring.bars_session_modification_toward(
                black_box("sip:+15550100@198.51.100.15:5060"),
                black_box(destination),
            )
        })
    });
    group.finish();
}

criterion_group!(benches, bench_session_modification);
criterion_main!(benches);
