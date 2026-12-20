//! A B2BUA call is captured one file per leg, tied together by a sidecar.

use super::*;
use std::os::unix::fs::PermissionsExt;

const FORK_ONE: &str = "call-fork-one@example.test";
const FORK_TWO: &str = "call-fork-two@example.test";

/// The sidecar beside `pcap`, read back.
fn sidecar_beside(pcap: &Path) -> serde_json::Value {
    let path = pcap.with_extension("json");
    let bytes = std::fs::read(&path).expect("a sidecar beside the pcap");
    serde_json::from_slice(&bytes).expect("a sidecar is JSON")
}

fn pcap_named(directory: &Path, prefix: &str) -> PathBuf {
    let found: Vec<PathBuf> = files_with_extension(directory, "pcap")
        .into_iter()
        .filter(|path| file_name_starts_with(path, prefix))
        .collect();
    assert_eq!(found.len(), 1, "{prefix}: {found:?}");
    found[0].clone()
}

/// A call with two forked B-legs, each carrying its own dialog.
fn forked_call(spool: &Spool) {
    spool
        .begin(CaptureMode::B2bua, CALL_ID, None)
        .expect("begins");
    spool.add_leg(CALL_ID, FORK_ONE);
    spool.add_leg(CALL_ID, FORK_TWO);
    feed_in(spool, CALL_ID, &invite(CALL_ID));
    feed_out(spool, FORK_ONE, &invite(FORK_ONE));
    feed_out(spool, FORK_TWO, &invite(FORK_TWO));
}

#[test]
fn a_fork_loser_closes_its_own_file_while_the_call_and_the_other_legs_carry_on() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    forked_call(&spool);
    assert_eq!(spool.open_calls(), 3);

    assert!(spool.end_leg(FORK_ONE));
    spool.flush();
    let finished = files_with_extension(directory.path(), "pcap");
    assert_eq!(finished.len(), 1, "only the loser's file: {finished:?}");
    assert!(file_name_starts_with(&finished[0], "call-fork-one"));
    assert!(spool.is_capturing(CALL_ID), "the call goes on");
    assert!(spool.is_capturing(FORK_TWO), "so does the other fork");
    assert!(!spool.is_capturing(FORK_ONE));

    feed_in(&spool, FORK_TWO, &response(FORK_TWO, 200, "OK", "1 INVITE"));
    spool.end(CALL_ID);
    spool.flush();
    assert_eq!(files_with_extension(directory.path(), "pcap").len(), 3);
    assert_eq!(spool.open_calls(), 0);
    assert_eq!(spool.mapped_call_ids(), 0);
    spool.shutdown();
}

#[test]
fn ending_the_call_by_any_leg_ends_every_leg() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    forked_call(&spool);
    // The way `remove_call` ends the call, by a B-leg's Call-ID.
    assert!(spool.end(FORK_TWO));
    spool.flush();
    assert_eq!(files_with_extension(directory.path(), "pcap").len(), 3);
    assert!(files_with_extension(directory.path(), "part").is_empty());
    assert_eq!(spool.open_calls(), 0);
    assert_eq!(spool.mapped_call_ids(), 0);
    spool.shutdown();
}

#[test]
fn a_leg_that_is_not_captured_yet_gets_a_file_when_it_joins() {
    // A transfer, an adoption or a replace brings a Call-ID the capture has
    // never seen into the call.
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    spool
        .begin(CaptureMode::B2bua, CALL_ID, None)
        .expect("begins");
    spool.rehome(&[CALL_ID], "transferred-in@example.test");
    feed_in(
        &spool,
        "transferred-in@example.test",
        &invite("transferred-in@example.test"),
    );
    spool.end(CALL_ID);
    spool.flush();
    let joined = pcap_named(directory.path(), "transferred-in");
    assert_eq!(texts(&joined).len(), 1);
    let sidecar = sidecar_beside(&joined);
    assert_eq!(sidecar["call_id"], CALL_ID);
    assert_eq!(sidecar["leg"], "b");
    spool.shutdown();
}

#[test]
fn the_a_leg_sidecar_lists_every_leg_in_creation_order() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    forked_call(&spool);
    spool.end(CALL_ID);
    spool.flush();

    let a_file = pcap_named(directory.path(), "call-a_example.test-");
    let a_sidecar = sidecar_beside(&a_file);
    assert_eq!(a_sidecar["call_id"], CALL_ID);
    assert_eq!(a_sidecar["leg"], "a");
    assert_eq!(a_sidecar["sip_call_id"], CALL_ID);
    assert_eq!(a_sidecar["media"], "sip_only");
    assert_eq!(a_sidecar["packets"], 1);
    assert_eq!(a_sidecar["dropped"], 0);
    let file_of = |prefix: &str| {
        pcap_named(directory.path(), prefix)
            .file_name()
            .expect("name")
            .to_string_lossy()
            .to_string()
    };
    let legs = a_sidecar["legs"].as_array().expect("legs");
    let listed: Vec<(String, String, String)> = legs
        .iter()
        .map(|leg| {
            (
                leg["leg"].as_str().expect("leg").to_string(),
                leg["sip_call_id"].as_str().expect("id").to_string(),
                leg["file"].as_str().expect("file").to_string(),
            )
        })
        .collect();
    assert_eq!(
        listed,
        vec![
            ("a".into(), CALL_ID.into(), file_of("call-a_example.test-")),
            ("b".into(), FORK_ONE.into(), file_of("call-fork-one")),
            ("b2".into(), FORK_TWO.into(), file_of("call-fork-two")),
        ]
    );
    assert_eq!(a_sidecar["file"], listed[0].2.as_str());

    // Every leg's own sidecar names the call by the A-leg and itself by its
    // own label.
    let second = sidecar_beside(&pcap_named(directory.path(), "call-fork-two"));
    assert_eq!(second["call_id"], CALL_ID);
    assert_eq!(second["leg"], "b2");
    assert_eq!(second["sip_call_id"], FORK_TWO);
    assert_eq!(second["legs"], a_sidecar["legs"]);
    spool.shutdown();
}

#[test]
fn a_leg_that_ended_early_is_in_the_a_leg_sidecar_and_knows_only_the_legs_before_it() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    forked_call(&spool);
    spool.end_leg(FORK_ONE);
    spool.flush();
    spool.end(CALL_ID);
    spool.flush();
    let a_sidecar = sidecar_beside(&pcap_named(directory.path(), "call-a_example.test-"));
    assert_eq!(a_sidecar["legs"].as_array().expect("legs").len(), 3);
    let early = sidecar_beside(&pcap_named(directory.path(), "call-fork-one"));
    assert_eq!(early["leg"], "b");
    let known = early["legs"].as_array().expect("legs").len();
    assert!(
        (1..=3).contains(&known),
        "what was known at its close: {known}"
    );
    spool.shutdown();
}

#[test]
fn the_sidecar_has_the_pcaps_mode_and_times_in_utc_and_leaves_no_part_behind() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    spool
        .begin(CaptureMode::B2bua, CALL_ID, None)
        .expect("begins");
    feed_in(&spool, CALL_ID, &invite(CALL_ID));
    spool.end(CALL_ID);
    spool.flush();
    let pcap = pcap_named(directory.path(), "call-a_example.test-");
    let sidecar_path = pcap.with_extension("json");
    let pcap_mode = std::fs::metadata(&pcap).expect("pcap").permissions().mode() & 0o777;
    let sidecar_mode = std::fs::metadata(&sidecar_path)
        .expect("sidecar")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(sidecar_mode, pcap_mode, "the same mode as the capture");
    assert!(files_with_extension(directory.path(), "part").is_empty());
    let sidecar = sidecar_beside(&pcap);
    for field in ["started", "ended"] {
        let text = sidecar[field].as_str().expect(field);
        assert!(
            text.ends_with('Z') && text.contains('T'),
            "{field} is RFC 3339 UTC: {text}"
        );
    }
    spool.shutdown();
}

#[test]
fn a_proxied_call_is_one_file_with_one_leg_in_its_sidecar() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    spool
        .begin(CaptureMode::Proxy, CALL_ID, Some(1))
        .expect("begins");
    feed_in(&spool, CALL_ID, &invite(CALL_ID));
    feed_in(&spool, CALL_ID, &bye(CALL_ID));
    feed_out(&spool, CALL_ID, &response(CALL_ID, 200, "OK", "2 BYE"));
    spool.flush();
    let finished = files_with_extension(directory.path(), "pcap");
    assert_eq!(finished.len(), 1, "{finished:?}");
    let sidecar = sidecar_beside(&finished[0]);
    assert_eq!(sidecar["leg"], "proxy");
    assert_eq!(sidecar["call_id"], CALL_ID);
    assert_eq!(sidecar["legs"].as_array().expect("legs").len(), 1);
    spool.shutdown();
}

#[test]
fn a_per_leg_file_holds_only_its_own_dialog_as_wireshark_reads_it() {
    let tshark = std::process::Command::new("tshark")
        .arg("--version")
        .output();
    if !tshark.is_ok_and(|output| output.status.success()) {
        eprintln!("skipped: tshark is not installed");
        return;
    }
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    spool
        .begin(CaptureMode::B2bua, CALL_ID, None)
        .expect("begins");
    spool.add_leg(CALL_ID, B_LEG_ID);
    feed_in(&spool, CALL_ID, &invite(CALL_ID));
    feed_out(&spool, B_LEG_ID, &invite(B_LEG_ID));
    feed_in(&spool, B_LEG_ID, &response(B_LEG_ID, 200, "OK", "1 INVITE"));
    spool.end(CALL_ID);
    spool.flush();
    for (prefix, call_id) in [
        ("call-a_example.test-", CALL_ID),
        ("call-b_example.test-", B_LEG_ID),
    ] {
        let pcap = pcap_named(directory.path(), prefix);
        let output = std::process::Command::new("tshark")
            .arg("-r")
            .arg(&pcap)
            .args(["-T", "fields", "-e", "sip.Call-ID"])
            .output()
            .expect("tshark runs");
        assert!(output.status.success());
        let ids: Vec<String> = String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(str::to_string)
            .collect();
        assert!(!ids.is_empty(), "{prefix}: no SIP read");
        assert!(
            ids.iter().all(|id| id == call_id),
            "{prefix} holds another leg's dialog: {ids:?}"
        );
    }
    spool.shutdown();
}

/// Forks, failover, transfer joins and ended calls all drain: no capture, no
/// mapped Call-ID, no group outlives its call.
#[test]
fn multi_leg_calls_of_every_shape_drain_the_store_and_free_their_groups() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    let mut groups = Vec::new();
    for index in 0..30 {
        let a_leg = format!("shape-a-{index}@example.test");
        let first = format!("shape-first-{index}@example.test");
        let second = format!("shape-second-{index}@example.test");
        let joined = format!("shape-joined-{index}@example.test");
        let call = spool
            .begin(CaptureMode::B2bua, &a_leg, None)
            .expect("begins");
        groups.push(std::sync::Arc::downgrade(&call.group()));
        spool.add_leg(&a_leg, &first);
        spool.add_leg(&a_leg, &second);
        // Failover: the first leg fails, the second is tried.
        spool.end_leg(&first);
        // A transfer brings another dialog in.
        spool.rehome(&[&a_leg], &joined);
        drop(call);
        match index % 3 {
            0 => {
                spool.end(&a_leg);
            }
            1 => {
                spool.end(&second);
            }
            _ => {
                spool.end(&joined);
            }
        }
    }
    assert!(wait_until(|| {
        spool.open_calls() == 0 && spool.mapped_call_ids() == 0
    }));
    spool.flush();
    assert!(
        wait_until(|| groups.iter().all(|group| group.upgrade().is_none())),
        "a group is still held after its call ended"
    );
    assert_eq!(files_with_extension(directory.path(), "pcap").len(), 30 * 4);
    assert!(files_with_extension(directory.path(), "part").is_empty());
    assert_eq!(
        files_with_extension(directory.path(), "json").len(),
        30 * 4,
        "a sidecar for every file"
    );
    spool.shutdown();
}
