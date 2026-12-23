//! The media half of a capture: the engine's file merged into the SIP file, in
//! either order of arrival, or the SIP file published alone when it never comes.

use super::*;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

const CALL_ID: &str = "media-call-a@example.test";
const NODE: &str = "node-one";

fn settings(directory: &Path, merge: bool, wait: Duration) -> SpoolSettings {
    SpoolSettings {
        directory: directory.to_path_buf(),
        layout: "%Y-%m-%d/%H".to_string(),
        default_on: false,
        open_call_max: Duration::from_secs(3600),
        queue_messages: 65_536,
        close_linger: Duration::ZERO,
        include_diameter: true,
        include_sbi: true,
        modes: Default::default(),
        media: MediaSettings {
            default_media: false,
            payload: CapturePayloadPolicy::default(),
            merge,
            wait,
            available: true,
        },
    }
}

fn locals() -> LocalAddresses {
    let mut listen = std::collections::HashMap::new();
    let address: SocketAddr = "192.0.2.1:5060".parse().expect("address");
    listen.insert(Transport::Udp, address);
    LocalAddresses::new(address, listen, std::collections::HashMap::new(), None)
}

fn spool_in(directory: &Path, merge: bool, wait: Duration) -> Arc<Spool> {
    Spool::start(settings(directory, merge, wait), locals()).expect("spool starts")
}

fn invite(call_id: &str) -> String {
    format!(
        concat!(
            "INVITE sip:bob@example.test SIP/2.0\r\n",
            "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-one\r\n",
            "From: <sip:alice@example.test>;tag=a1\r\n",
            "To: <sip:bob@example.test>\r\n",
            "Call-ID: {call_id}\r\n",
            "CSeq: 1 INVITE\r\n",
            "Content-Length: 0\r\n",
            "\r\n",
        ),
        call_id = call_id
    )
}

fn feed(spool: &Spool, call_id: &str, text: &str) {
    spool.record(
        call_id,
        false,
        "192.0.2.10:5060".parse().expect("peer"),
        Some("192.0.2.1:5060".parse().expect("local")),
        Transport::Udp,
        &Bytes::from(text.to_string()),
    );
}

/// Ethernet, IPv4, UDP and an RTP header (PCMU) carrying `payload` bytes.
fn rtp_frame(sequence: u16, payload: usize) -> Vec<u8> {
    let rtp_length = 12 + payload;
    let udp_length = 8 + rtp_length;
    let ip_length = 20 + udp_length;
    let mut frame = vec![0u8; 14];
    frame[0..6].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x02]);
    frame[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x01]);
    frame[12..14].copy_from_slice(&[0x08, 0x00]);
    frame.extend_from_slice(&[0x45, 0]);
    frame.extend_from_slice(&(ip_length as u16).to_be_bytes());
    frame.extend_from_slice(&[0, 0, 0, 0, 64, 17, 0, 0]);
    frame.extend_from_slice(&[198, 51, 100, 1]);
    frame.extend_from_slice(&[198, 51, 100, 2]);
    frame.extend_from_slice(&40_000u16.to_be_bytes());
    frame.extend_from_slice(&40_002u16.to_be_bytes());
    frame.extend_from_slice(&(udp_length as u16).to_be_bytes());
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(&[0x80, 0x00]);
    frame.extend_from_slice(&sequence.to_be_bytes());
    frame.extend_from_slice(&(u32::from(sequence) * 160).to_be_bytes());
    frame.extend_from_slice(&0x1122_3344u32.to_be_bytes());
    frame.extend(std::iter::repeat_n(0xffu8, payload));
    frame
}

/// A media file as the engine writes it: little-endian, microseconds, snaplen
/// 65535, Ethernet. Each record is `(seconds, micros, frame)`.
fn media_file(records: &[(u32, u32, Vec<u8>)]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
    bytes.extend_from_slice(&2u16.to_le_bytes());
    bytes.extend_from_slice(&4u16.to_le_bytes());
    bytes.extend_from_slice(&0i32.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&65_535u32.to_le_bytes());
    bytes.extend_from_slice(&1u32.to_le_bytes());
    for (seconds, micros, frame) in records {
        bytes.extend_from_slice(&seconds.to_le_bytes());
        bytes.extend_from_slice(&micros.to_le_bytes());
        bytes.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        bytes.extend_from_slice(frame);
    }
    bytes
}

fn now_seconds() -> u32 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("after the epoch")
        .as_secs() as u32
}

/// Write a media file named the way the engine names it, in `directory`.
fn write_media(directory: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = directory.join(format!("{name}.{NODE}.media.pcap"));
    std::fs::write(&path, bytes).expect("write media");
    path
}

fn report(name: &str, path: &Path) -> MediaFinalized {
    MediaFinalized {
        name: name.to_string(),
        path: path.to_path_buf(),
        packets: 0,
        dropped: 0,
        reason: "call_deleted",
    }
}

/// Every record of a pcap, any byte order: (seconds, micros, data).
fn records(path: &Path) -> Vec<(u32, u32, Vec<u8>)> {
    let bytes = std::fs::read(path).expect("read pcap");
    let little = bytes[0..4] == 0xa1b2_c3d4u32.to_le_bytes();
    let word = |at: usize| -> u32 {
        let four: [u8; 4] = bytes[at..at + 4].try_into().expect("four");
        if little {
            u32::from_le_bytes(four)
        } else {
            u32::from_be_bytes(four)
        }
    };
    let mut found = Vec::new();
    let mut at = 24;
    while at + 16 <= bytes.len() {
        let included = word(at + 8) as usize;
        found.push((
            word(at),
            word(at + 4),
            bytes[at + 16..at + 16 + included].to_vec(),
        ));
        at += 16 + included;
    }
    found
}

fn published(directory: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    collect(directory, &mut found);
    found.retain(|path| {
        path.extension()
            .is_some_and(|extension| extension == "pcap")
    });
    found.retain(|path| !path.to_string_lossy().ends_with(".media.pcap"));
    found.sort();
    found
}

/// The sidecar published beside `pcap`, read back.
fn sidecar_of(pcap: &Path) -> serde_json::Value {
    // Written right after the pcap is renamed into place.
    assert!(
        wait_until(|| pcap.with_extension("json").exists()),
        "a sidecar beside the pcap"
    );
    let text = std::fs::read(pcap.with_extension("json")).expect("a sidecar beside the pcap");
    serde_json::from_slice(&text).expect("a sidecar is JSON")
}

fn collect(root: &Path, found: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect(&path, found);
        } else {
            found.push(path);
        }
    }
}

fn leftovers(directory: &Path, suffix: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    collect(directory, &mut found);
    found.retain(|path| path.to_string_lossy().ends_with(suffix));
    found
}

/// No `.part` is left. A sidecar is written as a `.json.part` after its pcap
/// is renamed into place, so the pcap can be seen while that part is still
/// there: wait (bounded) for it rather than read the directory once.
fn assert_no_parts_left(directory: &Path) {
    assert!(
        wait_until(|| leftovers(directory, ".part").is_empty()),
        "parts left: {:?}",
        leftovers(directory, ".part")
    );
}

fn wait_until(mut condition: impl FnMut() -> bool) -> bool {
    for _ in 0..500 {
        if condition() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    false
}

/// A started, fed call with media requested; returns its capture name.
fn call_with_media(spool: &Spool, call_id: &str) -> String {
    let call = spool
        .begin(CaptureMode::B2bua, call_id, None)
        .expect("begins");
    spool.start_media(&call, PayloadOverride::default());
    let request = call.media_request().expect("a media request");
    assert_eq!(request.name, call.name());
    feed(spool, call_id, &invite(call_id));
    call.name().to_string()
}

fn media_records(count: u16) -> Vec<(u32, u32, Vec<u8>)> {
    let base = now_seconds() + 1;
    (0..count)
        .map(|index| (base, u32::from(index) * 20_000, rtp_frame(index, 160)))
        .collect()
}

#[test]
fn media_reported_after_the_call_ends_is_merged_into_the_sip_file() {
    let directory = tempfile::tempdir().expect("tempdir");
    let media_directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path(), true, Duration::from_secs(30));
    let name = call_with_media(&spool, CALL_ID);
    assert!(spool.end(CALL_ID));
    spool.flush();
    assert_eq!(spool.pending_media(), 1, "waiting for the engine");
    assert!(published(directory.path()).is_empty(), "not published yet");

    let path = write_media(
        media_directory.path(),
        &name,
        &media_file(&media_records(5)),
    );
    spool.media_finalized(report(&name, &path));
    spool.flush();
    assert!(wait_until(|| spool.pending_media() == 0));
    assert!(wait_until(|| published(directory.path()).len() == 1));

    let merged = published(directory.path());
    let found = records(&merged[0]);
    assert_eq!(found.len(), 6, "one INVITE and five RTP packets");
    assert!(found[0].2[42..].starts_with(b"INVITE "), "SIP first");
    let times: Vec<(u32, u32)> = found.iter().map(|(s, u, _)| (*s, *u)).collect();
    let mut sorted = times.clone();
    sorted.sort();
    assert_eq!(times, sorted, "frames are in time order");
    // The merge publishes, then removes the media file: wait for the removal.
    assert!(
        wait_until(|| !path.exists()),
        "the media file is folded in and removed"
    );
    assert_no_parts_left(directory.path());
    let sidecar = sidecar_of(&merged[0]);
    assert_eq!(sidecar["media"], "merged");
    assert_eq!(sidecar["engine_node"], NODE);
    assert_eq!(sidecar["call_id"], CALL_ID);
    assert_eq!(sidecar["leg"], "a");
    spool.shutdown();
}

/// Each leg of a B2BUA call is a capture with its own engine file: the one the
/// engine names after that leg is merged into that leg's pcap only.
#[test]
fn each_legs_media_is_merged_into_its_own_pcap_and_noted_in_its_own_sidecar() {
    const B_LEG: &str = "media-call-b@example.test";
    let directory = tempfile::tempdir().expect("tempdir");
    let media_directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path(), true, Duration::from_secs(30));
    let a_name = call_with_media(&spool, CALL_ID);
    spool.add_leg(CALL_ID, B_LEG);
    let b_call = spool.capture_of(B_LEG).expect("the B-leg is captured");
    let b_request = b_call.media_request().expect("the B-leg's request");
    assert_ne!(b_request.name, a_name, "a file of its own");
    assert_eq!(b_request.coverage, siphon_rtp_proto::CaptureCoverage::Leg);
    feed(&spool, B_LEG, &invite(B_LEG));
    spool.end(CALL_ID);
    spool.flush();
    assert_eq!(spool.pending_media(), 2, "each leg waits for its own file");

    let b_path = write_media(
        media_directory.path(),
        &b_request.name,
        &media_file(&media_records(5)),
    );
    let a_path = write_media(
        media_directory.path(),
        &a_name,
        &media_file(&media_records(3)),
    );
    spool.media_finalized(report(&b_request.name, &b_path));
    spool.media_finalized(report(&a_name, &a_path));
    assert!(wait_until(|| published(directory.path()).len() == 2));
    assert!(wait_until(|| spool.pending_media() == 0));

    let files = published(directory.path());
    let of = |prefix: &str| {
        files
            .iter()
            .find(|path| {
                path.file_name()
                    .is_some_and(|name| name.to_string_lossy().starts_with(prefix))
            })
            .cloned()
            .expect("the leg's file")
    };
    let a_file = of("media-call-a");
    let b_file = of("media-call-b");
    assert_eq!(records(&a_file).len(), 1 + 3, "the A-leg's own media");
    assert_eq!(records(&b_file).len(), 1 + 5, "the B-leg's own media");
    assert!(wait_until(|| !a_path.exists() && !b_path.exists()));
    let a_sidecar = sidecar_of(&a_file);
    let b_sidecar = sidecar_of(&b_file);
    assert_eq!(a_sidecar["media"], "merged");
    assert_eq!(b_sidecar["media"], "merged");
    assert_eq!(a_sidecar["leg"], "a");
    assert_eq!(b_sidecar["leg"], "b");
    assert_eq!(b_sidecar["call_id"], CALL_ID);
    spool.shutdown();
}

/// A leg whose engine file never comes is `missing` in its own sidecar, while
/// the other leg's merge stands.
#[test]
fn one_legs_missing_media_does_not_hold_back_or_mark_the_other() {
    const B_LEG: &str = "media-call-b-missing@example.test";
    let directory = tempfile::tempdir().expect("tempdir");
    let media_directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path(), true, Duration::from_millis(300));
    let a_name = call_with_media(&spool, CALL_ID);
    spool.add_leg(CALL_ID, B_LEG);
    let b_request = spool
        .capture_of(B_LEG)
        .expect("captured")
        .media_request()
        .expect("request");
    feed(&spool, B_LEG, &invite(B_LEG));
    spool.end(CALL_ID);
    spool.flush();
    let a_path = write_media(
        media_directory.path(),
        &a_name,
        &media_file(&media_records(2)),
    );
    spool.media_finalized(report(&a_name, &a_path));
    assert!(wait_until(|| published(directory.path()).len() == 2));
    let files = published(directory.path());
    let b_file = files
        .iter()
        .find(|path| path.to_string_lossy().contains("media-call-b-missing"))
        .expect("the B-leg's file");
    let a_file = files
        .iter()
        .find(|path| path.to_string_lossy().contains("media-call-a"))
        .expect("the A-leg's file");
    assert_eq!(sidecar_of(b_file)["media"], "missing");
    assert_eq!(sidecar_of(a_file)["media"], "merged");
    assert_ne!(b_request.name, a_name);
    spool.shutdown();
}

/// The engine taking no capture of a call leaves every leg SIP only, and each
/// says so.
#[test]
fn an_engine_refusal_leaves_every_leg_sip_only_and_each_sidecar_says_so() {
    const B_LEG: &str = "media-call-b-refused@example.test";
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path(), true, Duration::from_secs(30));
    call_with_media(&spool, CALL_ID);
    spool.add_leg(CALL_ID, B_LEG);
    let b_call = spool.capture_of(B_LEG).expect("captured");
    b_call.media_request().expect("request");
    feed(&spool, B_LEG, &invite(B_LEG));
    b_call.media_refused();
    spool.end(CALL_ID);
    spool.flush();
    assert_eq!(spool.pending_media(), 0, "no leg waits");
    assert!(wait_until(|| published(directory.path()).len() == 2));
    for file in published(directory.path()) {
        assert_eq!(sidecar_of(&file)["media"], "engine_refused", "{file:?}");
    }
    spool.shutdown();
}

/// Per-leg media of forked, failed-over and ended calls, reported or timed
/// out, leaves nothing pending and nothing mapped.
#[test]
fn multi_leg_media_calls_drain_the_pending_state_whether_reported_or_not() {
    let directory = tempfile::tempdir().expect("tempdir");
    let media_directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path(), true, Duration::from_millis(300));
    for index in 0..20 {
        let a_leg = format!("drain-a-{index}@example.test");
        let first = format!("drain-first-{index}@example.test");
        let second = format!("drain-second-{index}@example.test");
        let a_name = call_with_media(&spool, &a_leg);
        spool.add_leg(&a_leg, &first);
        spool.add_leg(&a_leg, &second);
        let second_request = spool
            .capture_of(&second)
            .expect("captured")
            .media_request()
            .expect("request");
        // The first leg failed before it had media: it asked for none and is
        // published at once.
        spool.end_leg(&first);
        spool.end(&a_leg);
        if index % 2 == 0 {
            for name in [&a_name, &second_request.name] {
                let path =
                    write_media(media_directory.path(), name, &media_file(&media_records(1)));
                spool.media_finalized(report(name, &path));
            }
        }
    }
    spool.flush();
    assert!(
        wait_until(|| spool.pending_media() == 0
            && spool.open_calls() == 0
            && spool.mapped_call_ids() == 0),
        "{} pending, {} open",
        spool.pending_media(),
        spool.open_calls()
    );
    assert_eq!(published(directory.path()).len(), 20 * 3);
    assert_no_parts_left(directory.path());
    spool.shutdown();
}

#[test]
fn a_proxied_call_asks_for_one_capture_of_the_whole_call() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path(), true, Duration::from_secs(30));
    let call = spool
        .begin(CaptureMode::Proxy, CALL_ID, Some(1))
        .expect("begins");
    spool.start_media(&call, PayloadOverride::default());
    let request = call.media_request().expect("request");
    assert_eq!(request.coverage, siphon_rtp_proto::CaptureCoverage::Call);
    spool.end(CALL_ID);
    spool.shutdown();
}

#[test]
fn media_reported_before_the_call_ends_waits_for_it_and_merges() {
    let directory = tempfile::tempdir().expect("tempdir");
    let media_directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path(), true, Duration::from_secs(30));
    let name = call_with_media(&spool, CALL_ID);
    let path = write_media(
        media_directory.path(),
        &name,
        &media_file(&media_records(3)),
    );
    spool.media_finalized(report(&name, &path));
    spool.flush();
    assert_eq!(spool.pending_media(), 1, "the early report is held");
    assert!(path.exists());

    assert!(spool.end(CALL_ID));
    spool.flush();
    assert!(wait_until(|| spool.pending_media() == 0));
    assert!(wait_until(|| published(directory.path()).len() == 1));
    assert_eq!(records(&published(directory.path())[0]).len(), 4);
    assert!(wait_until(|| !path.exists()));
    spool.shutdown();
}

/// A mid-call stop reaches the engine as the call ends, so its report can come
/// while the SIP file is still being finished: after the capture is closed and
/// before the finisher has said so. The report is held for it, not turned away
/// as unmatched (which left the SIP file waiting out `media_wait_secs`).
#[test]
fn a_report_that_comes_while_the_sip_file_is_being_finished_is_held_for_it() {
    let directory = tempfile::tempdir().expect("tempdir");
    let media_directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path(), true, Duration::from_secs(60));
    let name = call_with_media(&spool, CALL_ID);
    let path = write_media(
        media_directory.path(),
        &name,
        &media_file(&media_records(3)),
    );
    // The files of this spool stay in the pool until released. Held for this
    // test only: others wait out the short span.
    spool.hold_finisher(true);
    spool.end(CALL_ID);
    // The writer closes an ended capture at its next tick; the engine's report
    // then arrives while the file is still in the pool.
    std::thread::sleep(Duration::from_millis(400));
    spool.media_finalized(report(&name, &path));
    std::thread::sleep(Duration::from_millis(200));
    spool.hold_finisher(false);
    assert!(
        wait_until(|| published(directory.path()).len() == 1),
        "merged as soon as the SIP file is finished, not after the wait"
    );
    assert!(wait_until(|| spool.pending_media() == 0));
    assert!(wait_until(|| !path.exists()), "merged in");
    assert_eq!(
        sidecar_of(&published(directory.path())[0])["media"],
        "merged"
    );
    spool.shutdown();
}

#[test]
fn media_older_than_the_sip_messages_sorts_ahead_of_them() {
    let directory = tempfile::tempdir().expect("tempdir");
    let media_directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path(), true, Duration::from_secs(30));
    let name = call_with_media(&spool, CALL_ID);
    spool.end(CALL_ID);
    spool.flush();
    // Media from long before the call: it sorts ahead of the SIP, in order.
    let early = vec![(1_000, 0, rtp_frame(1, 10)), (1_000, 0, rtp_frame(2, 10))];
    let path = write_media(media_directory.path(), &name, &media_file(&early));
    spool.media_finalized(report(&name, &path));
    assert!(wait_until(|| published(directory.path()).len() == 1));
    let found = records(&published(directory.path())[0]);
    assert_eq!(found.len(), 3);
    assert_eq!(found[0].0, 1_000);
    assert!(
        found[2].2[42..].starts_with(b"INVITE "),
        "SIP sorts after old media"
    );
    spool.shutdown();
}

#[test]
fn an_empty_media_file_leaves_the_sip_file_whole() {
    let directory = tempfile::tempdir().expect("tempdir");
    let media_directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path(), true, Duration::from_secs(30));
    let name = call_with_media(&spool, CALL_ID);
    spool.end(CALL_ID);
    spool.flush();
    let path = write_media(media_directory.path(), &name, &media_file(&[]));
    spool.media_finalized(report(&name, &path));
    assert!(wait_until(|| published(directory.path()).len() == 1));
    assert_eq!(records(&published(directory.path())[0]).len(), 1);
    spool.shutdown();
}

#[test]
fn a_truncated_media_file_merges_what_is_whole() {
    let directory = tempfile::tempdir().expect("tempdir");
    let media_directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path(), true, Duration::from_secs(30));
    let name = call_with_media(&spool, CALL_ID);
    spool.end(CALL_ID);
    spool.flush();
    let mut bytes = media_file(&media_records(4));
    bytes.truncate(bytes.len() - 20);
    let path = write_media(media_directory.path(), &name, &bytes);
    spool.media_finalized(report(&name, &path));
    assert!(wait_until(|| published(directory.path()).len() == 1));
    assert_eq!(records(&published(directory.path())[0]).len(), 1 + 3);
    spool.shutdown();
}

#[test]
fn a_corrupt_media_file_publishes_the_sip_alone_and_is_left_in_place() {
    let directory = tempfile::tempdir().expect("tempdir");
    let media_directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path(), true, Duration::from_secs(30));
    let name = call_with_media(&spool, CALL_ID);
    spool.end(CALL_ID);
    spool.flush();
    let path = write_media(
        media_directory.path(),
        &name,
        b"this is not a pcap file at all",
    );
    spool.media_finalized(report(&name, &path));
    assert!(wait_until(|| published(directory.path()).len() == 1));
    assert_eq!(records(&published(directory.path())[0]).len(), 1);
    assert!(path.exists(), "an unreadable media file is not deleted");
    assert_no_parts_left(directory.path());
    assert!(wait_until(|| spool.pending_media() == 0));
    let sidecar = sidecar_of(&published(directory.path())[0]);
    assert_eq!(sidecar["media"], "left_separate");
    assert_eq!(sidecar["media_file"], path.to_string_lossy().as_ref());
    spool.shutdown();
}

#[test]
fn an_unreadable_path_is_left_separate_and_the_sip_is_published() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path(), true, Duration::from_secs(30));
    let name = call_with_media(&spool, CALL_ID);
    spool.end(CALL_ID);
    spool.flush();
    // The engine runs on another host: its path does not exist here.
    let path = PathBuf::from(format!(
        "/nonexistent-engine-spool/{name}.{NODE}.media.pcap"
    ));
    spool.media_finalized(report(&name, &path));
    assert!(wait_until(|| published(directory.path()).len() == 1));
    assert_eq!(records(&published(directory.path())[0]).len(), 1);
    let sidecar = sidecar_of(&published(directory.path())[0]);
    assert_eq!(sidecar["media"], "left_separate");
    assert_eq!(sidecar["engine_node"], NODE);
    spool.shutdown();
}

#[test]
fn a_path_that_is_not_the_engines_media_file_is_never_touched() {
    let directory = tempfile::tempdir().expect("tempdir");
    let media_directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path(), true, Duration::from_secs(30));
    let name = call_with_media(&spool, CALL_ID);
    spool.end(CALL_ID);
    spool.flush();
    let bystander = media_directory.path().join("precious.pcap");
    std::fs::write(&bystander, media_file(&media_records(2))).expect("write");
    spool.media_finalized(report(&name, &bystander));
    assert!(wait_until(|| published(directory.path()).len() == 1));
    assert!(
        bystander.exists(),
        "a file with another name is not deleted"
    );
    assert_eq!(records(&published(directory.path())[0]).len(), 1);
    spool.shutdown();
}

#[test]
fn with_merge_off_both_files_are_left_and_the_sip_is_published_when_the_engine_reports() {
    let directory = tempfile::tempdir().expect("tempdir");
    let media_directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path(), false, Duration::from_secs(30));
    let name = call_with_media(&spool, CALL_ID);
    spool.end(CALL_ID);
    spool.flush();
    assert!(
        published(directory.path()).is_empty(),
        "the sidecar names the engine's file, so the SIP file waits for its report"
    );
    let path = write_media(
        media_directory.path(),
        &name,
        &media_file(&media_records(2)),
    );
    spool.media_finalized(report(&name, &path));
    assert!(wait_until(|| published(directory.path()).len() == 1));
    assert!(path.exists());
    assert_eq!(records(&published(directory.path())[0]).len(), 1);
    let sidecar = sidecar_of(&published(directory.path())[0]);
    assert_eq!(sidecar["media"], "left_separate");
    assert_eq!(sidecar["media_file"], path.to_string_lossy().as_ref());
    spool.shutdown();
}

#[test]
fn a_report_that_never_comes_publishes_the_sip_alone_and_a_late_one_changes_nothing() {
    let directory = tempfile::tempdir().expect("tempdir");
    let media_directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path(), true, Duration::from_millis(200));
    let name = call_with_media(&spool, CALL_ID);
    spool.end(CALL_ID);
    spool.flush();
    assert!(wait_until(|| published(directory.path()).len() == 1));
    assert!(wait_until(|| spool.pending_media() == 0));
    let before = std::fs::read(&published(directory.path())[0]).expect("read");
    assert_eq!(records(&published(directory.path())[0]).len(), 1);
    assert_eq!(
        sidecar_of(&published(directory.path())[0])["media"],
        "missing"
    );

    // The engine reports after all: nothing is resurrected or written twice.
    let path = write_media(
        media_directory.path(),
        &name,
        &media_file(&media_records(3)),
    );
    spool.media_finalized(report(&name, &path));
    spool.flush();
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(published(directory.path()).len(), 1);
    assert_eq!(
        std::fs::read(&published(directory.path())[0]).expect("read"),
        before
    );
    assert!(
        path.exists(),
        "a late media file is left as the engine wrote it"
    );
    assert_eq!(spool.pending_media(), 0);
    assert_no_parts_left(directory.path());
    spool.shutdown();
}

#[test]
fn a_call_that_asked_for_no_media_publishes_without_waiting() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path(), true, Duration::from_secs(30));
    spool
        .begin(CaptureMode::B2bua, CALL_ID, None)
        .expect("begins");
    feed(&spool, CALL_ID, &invite(CALL_ID));
    spool.end(CALL_ID);
    spool.flush();
    assert_eq!(published(directory.path()).len(), 1);
    assert_eq!(spool.pending_media(), 0);
    assert!(wait_until(|| {
        published(directory.path())[0]
            .with_extension("json")
            .exists()
    }));
    assert_eq!(
        sidecar_of(&published(directory.path())[0])["media"],
        "sip_only"
    );
    spool.shutdown();
}

#[test]
fn a_call_whose_engine_refused_the_capture_does_not_wait() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path(), true, Duration::from_secs(30));
    let name = call_with_media(&spool, CALL_ID);
    assert_eq!(name, spool.capture_of(CALL_ID).expect("call").name());
    spool.capture_of(CALL_ID).expect("call").media_refused();
    spool.end(CALL_ID);
    spool.flush();
    assert_eq!(published(directory.path()).len(), 1);
    assert_eq!(spool.pending_media(), 0);
    assert!(wait_until(|| {
        published(directory.path())[0]
            .with_extension("json")
            .exists()
    }));
    assert_eq!(
        sidecar_of(&published(directory.path())[0])["media"],
        "engine_refused"
    );
    spool.shutdown();
}

#[test]
fn completed_cancelled_and_timed_out_media_calls_all_drain_the_pending_state() {
    let directory = tempfile::tempdir().expect("tempdir");
    let media_directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path(), true, Duration::from_millis(300));
    let count = 12;
    for index in 0..count {
        // Completed: the engine reports.
        let id = format!("done-{index}@example.test");
        let name = call_with_media(&spool, &id);
        spool.end(&id);
        let path = write_media(
            media_directory.path(),
            &name,
            &media_file(&media_records(2)),
        );
        spool.media_finalized(report(&name, &path));

        // Timed out: the engine never reports.
        let id = format!("silent-{index}@example.test");
        call_with_media(&spool, &id);
        spool.end(&id);

        // Cancelled: the call is discarded before it ends; an early report
        // for it has nowhere to go.
        let id = format!("cancelled-{index}@example.test");
        assert!(spool.begin_provisional(CaptureMode::Proxy, &id, None, Some("z9hG4bK-cancel")));
        let call = spool.capture_of(&id).expect("provisional capture");
        spool.start_media(&call, PayloadOverride::default());
        let name = call.media_request().expect("request").name;
        let path = write_media(
            media_directory.path(),
            &name,
            &media_file(&media_records(1)),
        );
        spool.media_finalized(report(&name, &path));
        spool.flush();
        assert!(spool.discard(&id));
    }
    spool.flush();
    assert!(
        wait_until(|| spool.pending_media() == 0),
        "pending media state left: {}",
        spool.pending_media()
    );
    assert_eq!(spool.open_calls(), 0);
    assert_eq!(spool.mapped_call_ids(), 0);
    assert!(wait_until(|| published(directory.path()).len() == count * 2));
    assert_no_parts_left(directory.path());
    spool.shutdown();
}

fn default_media_spool(directory: &Path) -> Arc<Spool> {
    let mut with_media = settings(directory, true, Duration::from_secs(30));
    with_media.media.default_media = true;
    Spool::start(with_media, locals()).expect("spool starts")
}

#[test]
fn the_default_gives_a_call_with_no_decision_its_media() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = default_media_spool(directory.path());
    assert!(spool.begin_provisional(CaptureMode::Proxy, CALL_ID, None, Some("z9hG4bK-a")));
    let call = spool.capture_of(CALL_ID).expect("capture");
    let policy = call.media_policy().expect("the default asks for media");
    assert_eq!(policy, CapturePayloadPolicy::default());
    assert_eq!(
        call.media_request().expect("request").name,
        call.name(),
        "the request is named for the capture"
    );
    spool.discard(CALL_ID);
    spool.flush();
    spool.shutdown();
}

#[test]
fn a_decision_overrides_the_default_either_way() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = default_media_spool(directory.path());
    for (id, decision, media) in [
        ("sip-only@example.test", CaptureDecision::sip(true), false),
        (
            "with-payload@example.test",
            CaptureDecision {
                enabled: true,
                media: true,
                payload: PayloadOverride {
                    audio: Some(CapturePayload::Full),
                    ..PayloadOverride::default()
                },
                per_leg: false,
            },
            true,
        ),
    ] {
        assert!(spool.begin_provisional(CaptureMode::Proxy, id, None, Some("z9hG4bK-b")));
        let call = spool.capture_of(id).expect("capture");
        spool.apply_media_decision(&call, Some(decision));
        assert_eq!(call.media_policy().is_some(), media, "{id}");
        if media {
            assert_eq!(
                call.media_policy().expect("policy").audio,
                CapturePayload::Full
            );
        }
        spool.discard(id);
    }
    spool.flush();
    spool.shutdown();
}

#[test]
fn a_node_without_siphon_rtp_never_asks_for_media() {
    let directory = tempfile::tempdir().expect("tempdir");
    let mut plain = settings(directory.path(), true, Duration::from_secs(30));
    plain.media.available = false;
    plain.media.default_media = true;
    let spool = Spool::start(plain, locals()).expect("starts");
    assert!(spool.begin_provisional(CaptureMode::Proxy, CALL_ID, None, Some("z9hG4bK-c")));
    let call = spool.capture_of(CALL_ID).expect("capture");
    spool.apply_media_decision(
        &call,
        Some(CaptureDecision {
            enabled: true,
            media: true,
            payload: PayloadOverride::default(),
            per_leg: false,
        }),
    );
    assert!(call.media_policy().is_none());
    spool.discard(CALL_ID);
    spool.flush();
    spool.shutdown();
}

#[test]
fn a_merge_part_left_by_a_crash_is_removed_at_startup() {
    let directory = tempfile::tempdir().expect("tempdir");
    let stale = directory.path().join("2020-01-01").join("00");
    std::fs::create_dir_all(&stale).expect("dirs");
    let leftover = stale.join("abc.merge.part");
    std::fs::write(&leftover, b"partial").expect("write");
    let spool = spool_in(directory.path(), true, Duration::from_secs(1));
    assert!(!leftover.exists());
    spool.shutdown();
}

/// A provisional capture that an offer already carried the media request of.
fn provisional_with_media(spool: &Spool, call_id: &str) -> String {
    assert!(spool.begin_provisional(CaptureMode::Proxy, call_id, None, Some("z9hG4bK-stray")));
    let call = spool.capture_of(call_id).expect("provisional capture");
    spool.start_media(&call, PayloadOverride::default());
    call.media_request().expect("request").name
}

#[test]
fn a_declined_capture_deletes_the_engines_file_when_it_is_reported() {
    let directory = tempfile::tempdir().expect("tempdir");
    let media_directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path(), true, Duration::from_secs(30));
    let name = provisional_with_media(&spool, CALL_ID);
    assert_eq!(spool.discard_declined(CALL_ID), Some(true));
    spool.flush();
    assert_eq!(spool.pending_media(), 1, "the file is expected");

    let path = write_media(
        media_directory.path(),
        &name,
        &media_file(&media_records(2)),
    );
    spool.media_finalized(report(&name, &path));
    spool.flush();
    assert!(
        wait_until(|| !path.exists()),
        "the unwanted file is deleted"
    );
    assert!(wait_until(|| spool.pending_media() == 0));
    assert!(published(directory.path()).is_empty(), "no SIP file either");
    spool.shutdown();
}

#[test]
fn a_report_that_came_before_the_decline_is_deleted_at_the_decline() {
    let directory = tempfile::tempdir().expect("tempdir");
    let media_directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path(), true, Duration::from_secs(30));
    let name = provisional_with_media(&spool, CALL_ID);
    let path = write_media(
        media_directory.path(),
        &name,
        &media_file(&media_records(1)),
    );
    spool.media_finalized(report(&name, &path));
    spool.flush();
    assert!(path.exists());
    spool.discard_declined(CALL_ID);
    spool.flush();
    assert!(wait_until(|| !path.exists()));
    assert_eq!(spool.pending_media(), 0);
    spool.shutdown();
}

#[test]
fn a_declined_capture_leaves_a_file_it_cannot_read_or_that_is_not_the_engines() {
    let directory = tempfile::tempdir().expect("tempdir");
    let media_directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path(), true, Duration::from_secs(30));
    let name = provisional_with_media(&spool, CALL_ID);
    spool.discard_declined(CALL_ID);
    spool.flush();
    // The engine runs elsewhere: nothing to delete here, its retention does.
    let elsewhere = PathBuf::from(format!(
        "/nonexistent-engine-spool/{name}.{NODE}.media.pcap"
    ));
    spool.media_finalized(report(&name, &elsewhere));
    spool.flush();
    assert!(wait_until(|| spool.pending_media() == 0));

    // A file that is not named the way the engine names its own is not touched.
    let other = "stray-other@example.test";
    let other_name = provisional_with_media(&spool, other);
    spool.discard_declined(other);
    spool.flush();
    let bystander = media_directory.path().join("precious.pcap");
    std::fs::write(&bystander, media_file(&media_records(1))).expect("write");
    spool.media_finalized(report(&other_name, &bystander));
    spool.flush();
    assert!(wait_until(|| spool.pending_media() == 0));
    assert!(bystander.exists());
    spool.shutdown();
}

/// The engine need not report a file for a capture withdrawn before it began
/// (the decline came ahead of the answer), so the decline itself is counted
/// once, and the file a late report brings is not counted again.
#[test]
fn a_declined_media_capture_is_counted_discarded_once() {
    let directory = tempfile::tempdir().expect("tempdir");
    let media_directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path(), true, Duration::from_secs(30));
    let name = provisional_with_media(&spool, CALL_ID);
    assert_eq!(spool.discard_declined(CALL_ID), Some(true));
    spool.flush();
    assert_eq!(spool.media_discarded(), 1, "counted at the decline");

    // A report that does come is deleted without a second count.
    let path = write_media(
        media_directory.path(),
        &name,
        &media_file(&media_records(3)),
    );
    spool.media_finalized(report(&name, &path));
    spool.flush();
    assert!(wait_until(|| !path.exists()));
    assert_eq!(spool.media_discarded(), 1, "and not again at the report");

    // A decline that carried no media request counts nothing.
    let other = "declined-without-media@example.test";
    assert!(spool.begin_provisional(CaptureMode::B2bua, other, None, Some("z9hG4bK-none")));
    assert_eq!(spool.discard_declined(other), Some(false));
    spool.flush();
    assert_eq!(spool.media_discarded(), 1);
    spool.shutdown();
}

#[test]
fn a_decline_before_any_media_request_expects_nothing() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path(), true, Duration::from_secs(30));
    assert!(spool.begin_provisional(CaptureMode::Proxy, CALL_ID, None, Some("z9hG4bK-plain")));
    assert_eq!(spool.discard_declined(CALL_ID), Some(false));
    spool.flush();
    assert_eq!(spool.pending_media(), 0);
    spool.shutdown();
}

#[test]
fn an_expected_stray_that_never_arrives_is_forgotten() {
    let directory = tempfile::tempdir().expect("tempdir");
    let mut short = settings(directory.path(), true, Duration::from_millis(100));
    short.open_call_max = Duration::from_millis(100);
    let spool = Spool::start(short, locals()).expect("starts");
    for index in 0..8 {
        let id = format!("stray-{index}@example.test");
        provisional_with_media(&spool, &id);
        spool.discard_declined(&id);
    }
    spool.flush();
    assert!(
        wait_until(|| spool.pending_media() == 0),
        "{}",
        spool.pending_media()
    );
    spool.shutdown();
}

#[test]
fn a_refusal_before_the_capture_opens_makes_it_sip_only_and_drains() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path(), true, Duration::from_secs(30));
    // A proxied call's handler offered before its capture existed.
    assert!(spool.media_refused_for(CALL_ID));
    assert_eq!(spool.refused_early_held(), 1);
    assert!(spool.begin_provisional(CaptureMode::Proxy, CALL_ID, None, Some("z9hG4bK-early")));
    let call = spool.capture_of(CALL_ID).expect("capture");
    spool.apply_media_decision(
        &call,
        Some(CaptureDecision {
            enabled: true,
            media: true,
            payload: PayloadOverride::default(),
            per_leg: false,
        }),
    );
    assert!(call.media_policy().is_none(), "the refusal is honoured");
    assert!(!call.media_requested(), "so nothing is waited for");
    assert_eq!(spool.refused_early_held(), 0, "and the note is consumed");
    // The sidecar says the engine refused, not that SIP only was asked for.
    spool.end(CALL_ID);
    spool.flush();
    assert!(wait_until(|| {
        published(directory.path())
            .first()
            .is_some_and(|file| file.with_extension("json").exists())
    }));
    assert_eq!(
        sidecar_of(&published(directory.path())[0])["media"],
        "engine_refused"
    );
    spool.shutdown();
}

#[test]
fn a_refusal_on_an_open_capture_drops_its_media_once() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path(), true, Duration::from_secs(30));
    call_with_media(&spool, CALL_ID);
    assert!(spool.media_refused_for(CALL_ID), "media was lost");
    assert!(!spool.media_refused_for(CALL_ID), "nothing more to lose");
    let call = spool.capture_of(CALL_ID).expect("capture");
    assert!(
        call.media_request().is_none(),
        "later commands stamp nothing"
    );
    spool.end(CALL_ID);
    spool.flush();
    assert_eq!(published(directory.path()).len(), 1, "published at once");
    assert_eq!(spool.pending_media(), 0);
    spool.shutdown();
}

mod wireshark {
    use super::*;
    use std::process::Command;

    fn tshark_available() -> bool {
        match Command::new("tshark").arg("--version").output() {
            Ok(output) => output.status.success(),
            Err(_) => {
                eprintln!("skipped: tshark is not installed");
                false
            }
        }
    }

    fn tshark(path: &Path, extra: &[&str], fields: &[&str]) -> String {
        let mut command = Command::new("tshark");
        command.arg("-r").arg(path).args(extra);
        if fields.is_empty() {
            command.arg("-V");
        } else {
            command.args(["-T", "fields"]);
            for field in fields {
                command.args(["-e", field]);
            }
            command.args(["-E", "separator=|"]);
        }
        let output = command.output().expect("tshark runs");
        assert!(
            output.status.success(),
            "tshark failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    #[test]
    fn wireshark_decodes_sip_and_rtp_in_a_merged_file_in_order() {
        if !tshark_available() {
            return;
        }
        let directory = tempfile::tempdir().expect("tempdir");
        let media_directory = tempfile::tempdir().expect("tempdir");
        let spool = spool_in(directory.path(), true, Duration::from_secs(30));
        let name = call_with_media(&spool, CALL_ID);
        spool.end(CALL_ID);
        spool.flush();
        let path = write_media(
            media_directory.path(),
            &name,
            &media_file(&media_records(4)),
        );
        spool.media_finalized(report(&name, &path));
        assert!(wait_until(|| published(directory.path()).len() == 1));
        let merged = published(directory.path()).remove(0);

        let decode = ["-d", "udp.port==40000,rtp", "-d", "udp.port==40002,rtp"];
        let verbose = tshark(&merged, &decode, &[]);
        assert!(!verbose.contains("[Malformed"), "{verbose}");
        assert!(verbose.contains("Session Initiation Protocol"), "{verbose}");
        assert!(
            verbose.contains("Real-Time Transport Protocol"),
            "{verbose}"
        );

        let rows = tshark(
            &merged,
            &decode,
            &["frame.time_epoch", "sip.Method", "rtp.seq", "rtp.p_type"],
        );
        let lines: Vec<&str> = rows.lines().collect();
        assert_eq!(lines.len(), 5, "{rows}");
        assert!(lines[0].contains("INVITE"), "{rows}");
        let mut previous = 0f64;
        for line in &lines {
            let epoch: f64 = line
                .split('|')
                .next()
                .expect("time")
                .parse()
                .expect("epoch");
            assert!(epoch >= previous, "frames out of order: {rows}");
            previous = epoch;
        }
        let sequences: Vec<&str> = lines[1..]
            .iter()
            .map(|line| line.split('|').nth(2).expect("seq"))
            .collect();
        assert_eq!(sequences, ["0", "1", "2", "3"], "{rows}");
        assert!(lines[1].ends_with("|0"), "payload type 0 (PCMU): {rows}");
        spool.shutdown();
    }
}

#[test]
fn a_call_id_reused_inside_the_linger_keeps_its_media_report_matching() {
    // The first capture of the Call-ID is still lingering when the same
    // Call-ID opens a second one. Closing the first must not forget the name
    // the second waits for its engine file under.
    let directory = tempfile::tempdir().expect("tempdir");
    let media_directory = tempfile::tempdir().expect("tempdir");
    let mut lingering = settings(directory.path(), true, Duration::from_secs(30));
    lingering.close_linger = Duration::from_millis(300);
    let spool = Spool::start(lingering, locals()).expect("spool starts");

    let first = spool
        .begin(CaptureMode::B2bua, CALL_ID, None)
        .expect("begins");
    feed(&spool, CALL_ID, &invite(CALL_ID));
    assert!(spool.end(CALL_ID));
    let name = call_with_media(&spool, CALL_ID);
    assert_eq!(name, first.name(), "the same Call-ID, the same name");
    // The first capture closes after its linger.
    std::thread::sleep(Duration::from_millis(700));
    spool.flush();

    let path = write_media(
        media_directory.path(),
        &name,
        &media_file(&media_records(4)),
    );
    spool.media_finalized(report(&name, &path));
    spool.flush();
    assert!(
        path.exists(),
        "the second call is still open: its report is held, not dropped as unmatched"
    );
    assert!(spool.end(CALL_ID));
    spool.flush();
    assert!(wait_until(|| spool.pending_media() == 0));
    assert!(
        wait_until(|| published(directory.path())
            .iter()
            .any(|file| records(file).len() == 5)),
        "the second capture was merged with its media"
    );
    spool.shutdown();
}

fn decision_with_media() -> CaptureDecision {
    CaptureDecision {
        enabled: true,
        media: true,
        payload: PayloadOverride::default(),
        per_leg: false,
    }
}

fn wire() -> Wire {
    Wire {
        peer: "192.0.2.5:5060".parse().expect("address"),
        local: Some("192.0.2.1:5060".parse().expect("address")),
        transport: Transport::Udp,
    }
}

#[test]
fn a_decline_after_an_offer_carried_the_request_deletes_the_engines_file() {
    // Default off: no capture exists when the handler's offer carries the
    // media request, so nothing but a note remembers it. The script then says
    // no. The engine's file must go when it is reported, not count as
    // unmatched.
    let spool = test_support::install_global();
    let media_directory = tempfile::tempdir().expect("tempdir");
    let call_id = "decline-after-offer@example.test";
    let name = naming::capture_file_name(call_id);
    let request =
        media_request(call_id, Some(decision_with_media())).expect("the offer carries it");
    assert_eq!(request.name, name);

    let invite = Bytes::from(invite(call_id));
    let captured = begin_invite_capture(
        CaptureMode::B2bua,
        Some(CaptureDecision::sip(false)),
        call_id,
        None,
        wire(),
        &invite,
    );
    assert!(!captured);
    assert!(
        !spool.decline_offered(call_id),
        "the note was consumed by the decline"
    );

    let path = write_media(
        media_directory.path(),
        &name,
        &media_file(&media_records(3)),
    );
    spool.media_finalized(report(&name, &path));
    spool.flush();
    assert!(
        wait_until(|| !path.exists()),
        "the engine's file of a declined call is deleted"
    );
    assert!(files_of(call_id).is_empty(), "and no SIP file was made");
}

#[test]
fn media_turned_off_after_an_offer_carried_it_discards_the_engines_file_and_keeps_the_sip() {
    let spool = test_support::install_global();
    let media_directory = tempfile::tempdir().expect("tempdir");
    let call_id = "media-false-after-offer@example.test";
    let name = naming::capture_file_name(call_id);
    // The offer carries the request (media=True decided so far)...
    assert!(media_request(call_id, Some(decision_with_media())).is_some());
    // ...then the handler's final word is SIP only.
    let invite = Bytes::from(invite(call_id));
    assert!(begin_invite_capture(
        CaptureMode::B2bua,
        Some(CaptureDecision::sip(true)),
        call_id,
        None,
        wire(),
        &invite,
    ));
    let capture = spool.capture_of(call_id).expect("captured");
    assert_eq!(capture.media_policy(), None, "the call is SIP only now");
    assert!(!capture.media_requested(), "and nothing is waited for");

    let path = write_media(
        media_directory.path(),
        &name,
        &media_file(&media_records(3)),
    );
    spool.media_finalized(report(&name, &path));
    spool.flush();
    assert!(
        wait_until(|| !path.exists()),
        "the engine's file is not wanted: deleted, not merged"
    );
    spool.end(call_id);
    spool.flush();
}

fn files_of(call_id: &str) -> Vec<PathBuf> {
    test_support::files_for(call_id)
}

#[test]
fn an_engine_refusal_counts_once_per_call_not_once_per_command() {
    // The offer is refused, then the answer of the same call would carry the
    // same request: it must not be stamped again, nor counted again.
    let _spool = test_support::install_global();
    let call_id = "refused-once@example.test";
    assert!(media_request(call_id, Some(decision_with_media())).is_some());
    assert!(media_refused(call_id), "the first refusal lost the media");
    assert!(
        media_request(call_id, Some(decision_with_media())).is_none(),
        "a call the engine refused is not asked again"
    );
    assert!(!media_refused(call_id), "and nothing more is lost");

    // The same with a capture that exists already.
    let other = "refused-once-open@example.test";
    let invite = Bytes::from(invite(other));
    assert!(begin_invite_capture(
        CaptureMode::B2bua,
        Some(CaptureDecision::sip(true)),
        other,
        None,
        wire(),
        &invite,
    ));
    assert!(media_request(other, Some(decision_with_media())).is_some());
    assert!(media_refused(other));
    assert!(media_request(other, Some(decision_with_media())).is_none());
    assert!(!media_refused(other));
    test_support::install_global().end(other);
}

#[test]
fn a_capture_confirmed_after_its_offer_carried_the_request_is_known_to_have_asked_the_engine() {
    // The B2BUA handler decides, offers, and the capture opens when it
    // returns. The post-handler start must see the offer carried the request,
    // or it asks again (and an unanswered call refuses).
    let spool = test_support::install_global();
    let call_id = "carried-by-offer@example.test";
    assert!(!media_already_requested(call_id));
    assert!(media_request(call_id, Some(decision_with_media())).is_some());
    let invite = Bytes::from(invite(call_id));
    assert!(begin_invite_capture(
        CaptureMode::B2bua,
        Some(decision_with_media()),
        call_id,
        None,
        wire(),
        &invite,
    ));
    assert!(
        media_already_requested(call_id),
        "the offer asked: siphon does not send a start_capture on top"
    );
    spool.end(call_id);
}
