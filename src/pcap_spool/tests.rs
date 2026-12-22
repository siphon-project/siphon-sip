//! Behaviour of the spool: files, mapping, ending, bounds, and Wireshark as an
//! independent reader of what it writes.

use super::spool::{proxy_end, ProxyEnd};

fn ends_proxy_capture(payload: &Bytes, initial_cseq: Option<u32>, outbound: bool) -> bool {
    proxy_end(payload, initial_cseq, outbound) == ProxyEnd::Ends
}
use super::file::PcapFile;
use super::*;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

const CALL_ID: &str = "call-a@example.test";
const B_LEG_ID: &str = "call-b@example.test";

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

fn response(call_id: &str, status: u16, reason: &str, cseq: &str) -> String {
    format!(
        concat!(
            "SIP/2.0 {status} {reason}\r\n",
            "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-one\r\n",
            "From: <sip:alice@example.test>;tag=a1\r\n",
            "To: <sip:bob@example.test>;tag=b1\r\n",
            "Call-ID: {call_id}\r\n",
            "CSeq: {cseq}\r\n",
            "Content-Length: 0\r\n",
            "\r\n",
        ),
        status = status,
        reason = reason,
        call_id = call_id,
        cseq = cseq
    )
}

fn bye(call_id: &str) -> String {
    format!(
        concat!(
            "BYE sip:bob@example.test SIP/2.0\r\n",
            "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-two\r\n",
            "From: <sip:alice@example.test>;tag=a1\r\n",
            "To: <sip:bob@example.test>;tag=b1\r\n",
            "Call-ID: {call_id}\r\n",
            "CSeq: 2 BYE\r\n",
            "Content-Length: 0\r\n",
            "\r\n",
        ),
        call_id = call_id
    )
}

fn address(text: &str) -> SocketAddr {
    text.parse().expect("test address")
}

fn locals() -> LocalAddresses {
    let mut listen = std::collections::HashMap::new();
    for transport in [Transport::Udp, Transport::Tcp] {
        listen.insert(transport, address("192.0.2.1:5060"));
    }
    listen.insert(Transport::Tls, address("192.0.2.1:5061"));
    listen.insert(Transport::WebSocket, address("192.0.2.1:8080"));
    LocalAddresses::new(
        address("192.0.2.1:5060"),
        listen,
        std::collections::HashMap::new(),
        None,
    )
}

fn settings(directory: &Path) -> SpoolSettings {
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
        media: Default::default(),
    }
}

fn spool_in(directory: &Path) -> Arc<Spool> {
    Spool::start(settings(directory), locals()).expect("spool starts")
}

fn peer() -> SocketAddr {
    address("192.0.2.10:5060")
}

fn feed_in(spool: &Spool, call_id: &str, text: &str) {
    spool.record(
        call_id,
        false,
        peer(),
        Some(address("192.0.2.1:5060")),
        Transport::Udp,
        &Bytes::from(text.to_string()),
    );
}

fn feed_out(spool: &Spool, call_id: &str, text: &str) {
    spool.record(
        call_id,
        true,
        peer(),
        None,
        Transport::Udp,
        &Bytes::from(text.to_string()),
    );
}

fn files_with_extension(root: &Path, extension: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let Ok(entries) = std::fs::read_dir(root) else {
        return found;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            found.extend(files_with_extension(&path, extension));
        } else if path.extension().is_some_and(|found| found == extension) {
            found.push(path);
        }
    }
    found.sort();
    found
}

/// The packets of a pcap file written by this module: each as its bytes.
fn read_packets(path: &Path) -> Vec<Vec<u8>> {
    let bytes = std::fs::read(path).expect("read pcap");
    assert_eq!(&bytes[0..4], &0xa1b2_c3d4u32.to_ne_bytes());
    let mut packets = Vec::new();
    let mut at = 24;
    while at + 16 <= bytes.len() {
        let included =
            u32::from_ne_bytes(bytes[at + 8..at + 12].try_into().expect("four")) as usize;
        packets.push(bytes[at + 16..at + 16 + included].to_vec());
        at += 16 + included;
    }
    packets
}

fn wait_until(mut condition: impl FnMut() -> bool) -> bool {
    for _ in 0..300 {
        if condition() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    false
}

#[test]
fn a_capture_whose_writes_failed_is_finished_with_what_was_written_not_orphaned() {
    // A full disk: the first messages are on disk, the rest cannot be. The
    // `.part` must not stay behind (it would count against the size bound
    // for as long as the process runs).
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    spool
        .begin(CaptureMode::B2bua, CALL_ID, None)
        .expect("begins");
    feed_in(&spool, CALL_ID, &invite(CALL_ID));
    spool.flush();
    spool.fail_writes(CALL_ID);
    feed_out(&spool, CALL_ID, &response(CALL_ID, 200, "OK", "1 INVITE"));
    feed_in(&spool, CALL_ID, &bye(CALL_ID));
    spool.end(CALL_ID);
    spool.flush();

    assert!(
        files_with_extension(directory.path(), "part").is_empty(),
        "an orphan part: {:?}",
        files_with_extension(directory.path(), "part")
    );
    let finished = files_with_extension(directory.path(), "pcap");
    assert_eq!(finished.len(), 1, "{finished:?}");
    let packets = read_packets(&finished[0]);
    assert_eq!(packets.len(), 1, "what reached the disk before the failure");
    assert!(packets[0][42..].starts_with(b"INVITE "));
    assert_eq!(spool.open_calls(), 0);
    spool.shutdown();
}

#[test]
fn a_file_that_cannot_be_written_is_salvaged_to_its_last_whole_packet() {
    let directory = tempfile::tempdir().expect("tempdir");
    let mut file = PcapFile::create(directory.path(), "full-disk").expect("create");
    for _ in 0..3 {
        file.write_packet(SystemTime::now(), &[7u8; 90])
            .expect("write");
    }
    file.flush().expect("flush");
    // Buffered and never flushed: this is what the failed flush loses.
    file.write_packet(SystemTime::now(), &[8u8; 90])
        .expect("write");
    let kept = file.salvage().expect("salvage").expect("something kept");
    assert_eq!(kept, directory.path().join("full-disk.pcap"));
    assert_eq!(read_packets(&kept).len(), 3);
    assert!(files_with_extension(directory.path(), "part").is_empty());
}

#[test]
fn a_file_with_nothing_written_salvages_to_nothing() {
    let directory = tempfile::tempdir().expect("tempdir");
    let file = PcapFile::create(directory.path(), "nothing").expect("create");
    assert_eq!(file.salvage().expect("salvage"), None);
    assert!(files_with_extension(directory.path(), "part").is_empty());
    assert!(files_with_extension(directory.path(), "pcap").is_empty());
}

#[test]
fn a_captured_call_leaves_one_pcap_with_every_message_in_order() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    spool
        .begin(CaptureMode::B2bua, CALL_ID, None)
        .expect("begins");
    feed_in(&spool, CALL_ID, &invite(CALL_ID));
    feed_out(&spool, CALL_ID, &response(CALL_ID, 200, "OK", "1 INVITE"));
    feed_in(&spool, CALL_ID, &bye(CALL_ID));
    assert!(spool.is_capturing(CALL_ID));
    assert!(spool.end(CALL_ID));
    spool.flush();

    assert!(files_with_extension(directory.path(), "part").is_empty());
    let finished = files_with_extension(directory.path(), "pcap");
    assert_eq!(finished.len(), 1, "{finished:?}");
    let packets = read_packets(&finished[0]);
    assert_eq!(packets.len(), 3);
    // Ethernet + IPv4 + UDP in front of the text.
    assert!(packets[0][42..].starts_with(b"INVITE "));
    assert!(packets[1][42..].starts_with(b"SIP/2.0 200 OK"));
    assert!(packets[2][42..].starts_with(b"BYE "));
    // The layout put it in <date>/<hour>.
    let hour = finished[0].parent().expect("hour folder");
    let day = hour.parent().expect("day folder");
    assert_eq!(hour.file_name().expect("name").len(), 2);
    assert_eq!(day.file_name().expect("name").len(), 10);
    assert_eq!(day.parent().expect("root"), directory.path());
    assert!(!spool.is_capturing(CALL_ID), "an ended capture is unmapped");
    spool.shutdown();
}

#[test]
fn an_outbound_frame_with_no_pinned_socket_gets_the_listener_as_its_source() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    spool
        .begin(CaptureMode::B2bua, CALL_ID, None)
        .expect("begins");
    feed_out(
        &spool,
        CALL_ID,
        &response(CALL_ID, 180, "Ringing", "1 INVITE"),
    );
    spool.end(CALL_ID);
    spool.flush();
    let packets = read_packets(&files_with_extension(directory.path(), "pcap")[0]);
    // IPv4 source (offset 26) is siphon's listener, destination the peer.
    assert_eq!(&packets[0][26..30], &[192, 0, 2, 1]);
    assert_eq!(&packets[0][30..34], &[192, 0, 2, 10]);
    assert_eq!(u16::from_be_bytes([packets[0][34], packets[0][35]]), 5060);
    spool.shutdown();
}

#[test]
fn each_leg_of_a_b2bua_call_writes_its_own_file_named_after_its_call_id() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    spool
        .begin(CaptureMode::B2bua, CALL_ID, None)
        .expect("begins");
    spool.add_leg(CALL_ID, B_LEG_ID);
    feed_in(&spool, CALL_ID, &invite(CALL_ID));
    feed_out(&spool, B_LEG_ID, &invite(B_LEG_ID));
    feed_in(&spool, B_LEG_ID, &response(B_LEG_ID, 200, "OK", "1 INVITE"));
    assert_eq!(spool.open_calls(), 2, "one capture per leg");
    assert_eq!(spool.mapped_call_ids(), 2);
    spool.end(CALL_ID);
    spool.flush();
    let finished = files_with_extension(directory.path(), "pcap");
    assert_eq!(finished.len(), 2, "{finished:?}");
    let a_file = finished
        .iter()
        .find(|path| file_name_starts_with(path, "call-a_example.test-"))
        .expect("the A-leg's file");
    let b_file = finished
        .iter()
        .find(|path| file_name_starts_with(path, "call-b_example.test-"))
        .expect("the B-leg's file");
    let in_a = texts(a_file);
    assert_eq!(in_a.len(), 1, "only the caller's dialog");
    assert!(in_a[0].contains(&format!("Call-ID: {CALL_ID}")));
    let in_b = texts(b_file);
    assert_eq!(in_b.len(), 2, "only the callee's dialog");
    assert!(in_b
        .iter()
        .all(|message| message.contains(&format!("Call-ID: {B_LEG_ID}"))));
    assert_eq!(spool.mapped_call_ids(), 0, "both ids are unmapped");
    assert_eq!(spool.open_calls(), 0);
    spool.shutdown();
}

fn file_name_starts_with(path: &Path, prefix: &str) -> bool {
    path.file_name()
        .is_some_and(|name| name.to_string_lossy().starts_with(prefix))
}

#[test]
fn a_call_that_is_not_captured_writes_nothing() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    feed_in(&spool, "someone-else", &invite("someone-else"));
    spool.flush();
    assert!(files_with_extension(directory.path(), "part").is_empty());
    assert!(files_with_extension(directory.path(), "pcap").is_empty());
    spool.shutdown();
}

#[test]
fn beginning_twice_joins_the_same_capture() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    let first = spool
        .begin(CaptureMode::B2bua, CALL_ID, None)
        .expect("first");
    let second = spool
        .begin(CaptureMode::B2bua, CALL_ID, None)
        .expect("second");
    assert!(Arc::ptr_eq(&first, &second));
    assert_eq!(spool.open_calls(), 1);
    spool.end(CALL_ID);
    spool.flush();
    assert_eq!(files_with_extension(directory.path(), "pcap").len(), 1);
    spool.shutdown();
}

#[test]
fn a_call_id_used_again_after_its_call_ended_gets_its_own_file() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    for _ in 0..2 {
        spool
            .begin(CaptureMode::B2bua, CALL_ID, None)
            .expect("begins");
        feed_in(&spool, CALL_ID, &invite(CALL_ID));
        spool.end(CALL_ID);
        spool.flush();
    }
    assert_eq!(files_with_extension(directory.path(), "pcap").len(), 2);
    spool.shutdown();
}

#[test]
fn the_capture_stays_open_for_the_linger_so_the_last_messages_are_in_it() {
    let directory = tempfile::tempdir().expect("tempdir");
    let mut with_linger = settings(directory.path());
    with_linger.close_linger = Duration::from_millis(400);
    let spool = Spool::start(with_linger, locals()).expect("spool starts");
    spool
        .begin(CaptureMode::B2bua, CALL_ID, None)
        .expect("begins");
    feed_in(&spool, CALL_ID, &bye(CALL_ID));
    spool.end(CALL_ID);
    // The far leg's answer to the BYE arrives after the teardown.
    feed_in(&spool, CALL_ID, &response(CALL_ID, 200, "OK", "2 BYE"));
    spool.flush();
    assert!(
        files_with_extension(directory.path(), "pcap").is_empty(),
        "still inside the linger"
    );
    assert!(wait_until(|| {
        spool.flush();
        !files_with_extension(directory.path(), "pcap").is_empty()
    }));
    let finished = files_with_extension(directory.path(), "pcap");
    assert_eq!(read_packets(&finished[0]).len(), 2);
    assert!(!spool.is_capturing(CALL_ID));
    spool.shutdown();
}

#[test]
fn a_full_queue_drops_and_counts_but_never_blocks() {
    let directory = tempfile::tempdir().expect("tempdir");
    let mut tiny = settings(directory.path());
    tiny.queue_messages = 1;
    let spool = Spool::start(tiny, locals()).expect("spool starts");
    spool
        .begin(CaptureMode::B2bua, CALL_ID, None)
        .expect("begins");
    let message = Bytes::from(invite(CALL_ID));
    let sent = 5_000u64;
    for _ in 0..sent {
        spool.record(CALL_ID, false, peer(), None, Transport::Udp, &message);
    }
    spool.end(CALL_ID);
    spool.flush();
    let finished = files_with_extension(directory.path(), "pcap");
    let written = read_packets(&finished[0]).len() as u64;
    assert!(spool.dropped() > 0, "a one-message queue must overflow");
    assert_eq!(
        written + spool.dropped(),
        sent,
        "every message is either written or counted"
    );
    spool.shutdown();
}

#[test]
fn a_capture_whose_call_never_ended_is_closed_by_the_orphan_guard() {
    let directory = tempfile::tempdir().expect("tempdir");
    let mut short = settings(directory.path());
    short.open_call_max = Duration::from_millis(250);
    let spool = Spool::start(short, locals()).expect("spool starts");
    spool
        .begin(CaptureMode::B2bua, CALL_ID, None)
        .expect("begins");
    spool.add_leg(CALL_ID, B_LEG_ID);
    feed_in(&spool, CALL_ID, &invite(CALL_ID));
    assert!(wait_until(|| spool.mapped_call_ids() == 0));
    spool.flush();
    assert_eq!(
        files_with_extension(directory.path(), "pcap").len(),
        2,
        "every leg's file is closed by the guard"
    );
    assert!(files_with_extension(directory.path(), "part").is_empty());
    spool.shutdown();
}

#[test]
fn completed_cancelled_and_orphaned_calls_all_drain_the_map() {
    let directory = tempfile::tempdir().expect("tempdir");
    let mut short = settings(directory.path());
    short.open_call_max = Duration::from_millis(600);
    let spool = Spool::start(short, locals()).expect("spool starts");
    let count = 40;
    for index in 0..count {
        // Completed: answered and hung up.
        let completed = format!("completed-{index}@example.test");
        spool
            .begin(CaptureMode::B2bua, &completed, None)
            .expect("begins");
        spool.add_leg(&completed, &format!("completed-leg-{index}@example.test"));
        feed_in(&spool, &completed, &invite(&completed));
        spool.end(&completed);

        // Cancelled: a proxied INVITE the caller gave up on, ended by the
        // 487 the proxy sends.
        let cancelled = format!("cancelled-{index}@example.test");
        spool
            .begin(CaptureMode::Proxy, &cancelled, Some(1))
            .expect("begins");
        feed_in(&spool, &cancelled, &invite(&cancelled));
        feed_out(
            &spool,
            &cancelled,
            &response(&cancelled, 487, "Request Terminated", "1 INVITE"),
        );

        // Orphaned: nothing ever ends it.
        let orphaned = format!("orphaned-{index}@example.test");
        spool
            .begin(CaptureMode::B2bua, &orphaned, None)
            .expect("begins");
        feed_in(&spool, &orphaned, &invite(&orphaned));
    }
    assert!(
        wait_until(|| spool.mapped_call_ids() == 0 && spool.open_calls() == 0),
        "{} ids still mapped",
        spool.mapped_call_ids()
    );
    spool.flush();
    assert_eq!(
        files_with_extension(directory.path(), "pcap").len(),
        count * 4,
        "a file per leg: two for each completed call, one for the others"
    );
    assert!(files_with_extension(directory.path(), "part").is_empty());
    spool.shutdown();
}

#[test]
fn a_proxied_call_ends_on_the_answer_to_its_bye_in_either_direction() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    spool
        .begin(CaptureMode::Proxy, CALL_ID, Some(1))
        .expect("begins");
    feed_in(&spool, CALL_ID, &invite(CALL_ID));
    feed_out(&spool, CALL_ID, &response(CALL_ID, 200, "OK", "1 INVITE"));
    feed_in(&spool, CALL_ID, &bye(CALL_ID));
    spool.flush();
    assert!(
        spool.is_capturing(CALL_ID),
        "the BYE itself does not end it"
    );
    feed_in(&spool, CALL_ID, &response(CALL_ID, 200, "OK", "2 BYE"));
    spool.flush();
    assert!(!spool.is_capturing(CALL_ID));
    assert_eq!(files_with_extension(directory.path(), "pcap").len(), 1);
    spool.shutdown();
}

#[test]
fn a_proxied_call_ends_on_the_failure_sent_for_its_own_invite_only() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    spool
        .begin(CaptureMode::Proxy, CALL_ID, Some(1))
        .expect("begins");
    // A branch's 486 arriving is not the proxy's answer to the caller.
    feed_in(
        &spool,
        CALL_ID,
        &response(CALL_ID, 486, "Busy Here", "1 INVITE"),
    );
    // A later re-INVITE (CSeq 7) refused toward the caller is not the end.
    feed_out(
        &spool,
        CALL_ID,
        &response(CALL_ID, 488, "Not Acceptable", "7 INVITE"),
    );
    spool.flush();
    assert!(spool.is_capturing(CALL_ID));
    // The failure the proxy sends the caller for the first INVITE is.
    feed_out(
        &spool,
        CALL_ID,
        &response(CALL_ID, 486, "Busy Here", "1 INVITE"),
    );
    spool.flush();
    assert!(!spool.is_capturing(CALL_ID));
    spool.shutdown();
}

#[test]
fn a_b2bua_capture_is_not_ended_by_message_content() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    spool
        .begin(CaptureMode::B2bua, CALL_ID, None)
        .expect("begins");
    feed_out(&spool, CALL_ID, &response(CALL_ID, 200, "OK", "2 BYE"));
    feed_out(
        &spool,
        CALL_ID,
        &response(CALL_ID, 486, "Busy Here", "1 INVITE"),
    );
    spool.flush();
    assert!(
        spool.is_capturing(CALL_ID),
        "only the call actor's removal ends a B2BUA capture"
    );
    spool.end(CALL_ID);
    spool.shutdown();
}

#[test]
fn what_ends_a_proxy_capture_is_read_from_the_status_line_and_cseq() {
    let ok_bye = Bytes::from(response("c", 200, "OK", "2 BYE"));
    let provisional_bye = Bytes::from(response("c", 100, "Trying", "2 BYE"));
    let failed = Bytes::from(response("c", 503, "Service Unavailable", "1 INVITE"));
    let request = Bytes::from(bye("c"));
    assert!(ends_proxy_capture(&ok_bye, Some(1), false));
    assert!(ends_proxy_capture(&ok_bye, None, true));
    assert!(!ends_proxy_capture(&provisional_bye, Some(1), true));
    assert!(ends_proxy_capture(&failed, Some(1), true));
    assert!(
        !ends_proxy_capture(&failed, Some(1), false),
        "inbound branch failure"
    );
    assert!(
        !ends_proxy_capture(&failed, Some(2), true),
        "another transaction"
    );
    assert!(!ends_proxy_capture(&failed, None, true));
    assert!(
        !ends_proxy_capture(&request, Some(1), true),
        "a request ends nothing"
    );
    assert!(!ends_proxy_capture(
        &Bytes::from_static(b"\xff\xfe"),
        Some(1),
        true
    ));
}

#[test]
fn the_capture_decision_follows_the_script_then_the_default() {
    // The script wins in either direction.
    assert!(capture_wanted(Some(true), false, false));
    assert!(!capture_wanted(Some(false), true, false));
    // Silent: the default decides.
    assert!(capture_wanted(None, true, false));
    assert!(!capture_wanted(None, false, false));
    // A capture the script started in its handler stays.
    assert!(capture_wanted(None, false, true));
    assert!(!capture_wanted(Some(false), false, true));
}

#[test]
fn a_wildcard_listener_is_replaced_by_the_advertised_address() {
    let mut listen = std::collections::HashMap::new();
    listen.insert(Transport::Udp, address("0.0.0.0:5060"));
    let mut advertised = std::collections::HashMap::new();
    advertised.insert(Transport::Udp, "198.51.100.7".to_string());
    let locals = LocalAddresses::new(address("0.0.0.0:5060"), listen, advertised, None);
    assert_eq!(
        locals.resolve(Transport::Udp, None),
        address("198.51.100.7:5060")
    );
    assert_eq!(
        locals.resolve(Transport::Udp, Some(address("0.0.0.0:5070"))),
        address("198.51.100.7:5070")
    );
    assert_eq!(
        locals.resolve(Transport::Udp, Some(address("203.0.113.5:5080"))),
        address("203.0.113.5:5080")
    );
}

#[test]
fn a_sidecar_part_a_dead_process_left_is_removed_not_recovered_as_a_capture() {
    let directory = tempfile::tempdir().expect("tempdir");
    let folder = directory.path().join("2026-01-01/05");
    std::fs::create_dir_all(&folder).expect("folder");
    std::fs::write(folder.join("dead.json.part"), b"{").expect("write");
    let spool = spool_in(directory.path());
    assert!(files_with_extension(directory.path(), "part").is_empty());
    assert!(files_with_extension(directory.path(), "pcap").is_empty());
    spool.shutdown();
}

#[test]
fn files_a_dead_process_left_behind_are_finished_when_the_spool_starts() {
    let directory = tempfile::tempdir().expect("tempdir");
    let mut file =
        file::PcapFile::create(&directory.path().join("2026-01-01/05"), "dead").expect("create");
    file.write_packet(std::time::SystemTime::now(), b"frame")
        .expect("write");
    file.flush().expect("flush");
    std::mem::forget(file);
    let spool = spool_in(directory.path());
    assert_eq!(files_with_extension(directory.path(), "part").len(), 0);
    assert_eq!(files_with_extension(directory.path(), "pcap").len(), 1);
    spool.shutdown();
}

// ---------------------------------------------------------------------------
// Wireshark as the independent reader
// ---------------------------------------------------------------------------

fn texts(path: &Path) -> Vec<String> {
    read_packets(path)
        .iter()
        .map(|packet| String::from_utf8_lossy(&packet[42..]).into_owned())
        .collect()
}

/// A spiral: the same Call-ID passes through the proxy twice, each pass a
/// dialog of its own. The first to be removed leaves the capture open and
/// recording; only the last closes it.
#[test]
fn a_spiral_closes_its_capture_only_when_the_last_dialog_lets_go() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    spool
        .begin(CaptureMode::Proxy, CALL_ID, Some(1))
        .expect("first pass");
    spool
        .begin(CaptureMode::Proxy, CALL_ID, Some(1))
        .expect("second pass joins the capture");
    assert_eq!(spool.open_calls(), 1, "one capture, two holds");
    feed_in(&spool, CALL_ID, &invite(CALL_ID));

    assert!(spool.end(CALL_ID), "the first dialog is removed");
    spool.flush();
    assert!(spool.is_capturing(CALL_ID), "still held by the second");
    feed_out(&spool, CALL_ID, &response(CALL_ID, 200, "OK", "1 INVITE"));
    spool.flush();
    assert!(files_with_extension(directory.path(), "pcap").is_empty());
    assert_eq!(files_with_extension(directory.path(), "part").len(), 1);

    assert!(spool.end(CALL_ID), "the second dialog is removed");
    spool.flush();
    assert!(!spool.is_capturing(CALL_ID));
    assert_eq!(spool.open_calls(), 0);
    let finished = files_with_extension(directory.path(), "pcap");
    assert_eq!(finished.len(), 1, "{finished:?}");
    let written = texts(&finished[0]);
    assert_eq!(
        written.len(),
        2,
        "what arrived between the two removals too"
    );
    assert!(written[1].starts_with("SIP/2.0 200 OK"));
    spool.shutdown();
}

/// The answer to the BYE ends the call whatever holds are left: the call is
/// A retransmitted INVITE reaches the script twice with the same top Via
/// branch: one hold, so one removal closes the capture.
#[test]
fn the_same_invite_joining_twice_is_one_hold() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    for _ in 0..2 {
        spool
            .begin_for_branch(CaptureMode::Proxy, CALL_ID, Some(1), Some("z9hG4bK-one"))
            .expect("joins");
    }
    assert!(spool.end(CALL_ID));
    spool.flush();
    assert!(!spool.is_capturing(CALL_ID), "one removal closes it");
    assert_eq!(files_with_extension(directory.path(), "pcap").len(), 1);
    spool.shutdown();
}

/// A spiral's second pass has a branch of its own: two holds, two removals.
#[test]
fn two_branches_need_two_removals() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    for branch in ["z9hG4bK-one", "z9hG4bK-two", "z9hG4bK-one"] {
        spool.begin_for_branch(CaptureMode::Proxy, CALL_ID, Some(1), Some(branch));
    }
    assert!(spool.end(CALL_ID));
    spool.flush();
    assert!(
        spool.is_capturing(CALL_ID),
        "the other branch still holds it"
    );
    assert!(spool.end(CALL_ID));
    spool.flush();
    assert!(!spool.is_capturing(CALL_ID));
    spool.shutdown();
}

/// The capture opened on receipt is the first pass's hold: confirming it with
/// the same branch adds none, a later pass's branch adds one.
#[test]
fn a_capture_opened_on_receipt_holds_for_its_own_branch_only_once() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    assert!(spool.begin_provisional(CaptureMode::Proxy, CALL_ID, Some(1), Some("z9hG4bK-one")));
    spool.begin_for_branch(CaptureMode::Proxy, CALL_ID, Some(1), Some("z9hG4bK-one"));
    spool.begin_for_branch(CaptureMode::Proxy, CALL_ID, Some(1), Some("z9hG4bK-one"));
    assert!(spool.end(CALL_ID));
    spool.flush();
    assert!(!spool.is_capturing(CALL_ID));
    spool.shutdown();
}

#[test]
fn the_top_via_branch_names_an_invite_instance() {
    assert_eq!(
        top_via_branch(invite(CALL_ID).as_bytes()).as_deref(),
        Some("z9hG4bK-one")
    );
    let compact = concat!(
        "INVITE sip:bob@example.test SIP/2.0\r\n",
        "v: SIP/2.0/UDP 192.0.2.10:5060;rport;BRANCH=z9hG4bK-compact, SIP/2.0/UDP 192.0.2.11\r\n",
        "Via: SIP/2.0/UDP 192.0.2.12;branch=z9hG4bK-lower\r\n",
        "\r\n",
    );
    assert_eq!(
        top_via_branch(compact.as_bytes()).as_deref(),
        Some("z9hG4bK-compact")
    );
    assert_eq!(top_via_branch(b"INVITE sip:a SIP/2.0\r\n\r\n"), None);
}

/// over for every pass of it.
#[test]
fn the_answer_to_the_bye_ends_a_spiral_whatever_holds_remain() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    for _ in 0..3 {
        spool.begin(CaptureMode::Proxy, CALL_ID, Some(1));
    }
    feed_in(&spool, CALL_ID, &response(CALL_ID, 200, "OK", "2 BYE"));
    spool.flush();
    assert!(!spool.is_capturing(CALL_ID));
    assert_eq!(files_with_extension(directory.path(), "pcap").len(), 1);
    spool.shutdown();
}

/// A B2BUA call has one owner, the call: joining its capture a second time
/// (a script's `capture_start` after the default opened it) adds no hold.
#[test]
fn a_b2bua_capture_is_ended_by_one_end_however_often_it_was_joined() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    spool.begin(CaptureMode::B2bua, CALL_ID, None);
    spool.begin(CaptureMode::B2bua, CALL_ID, None);
    assert!(spool.end(CALL_ID));
    spool.flush();
    assert!(!spool.is_capturing(CALL_ID));
    spool.shutdown();
}

/// With the default on the capture opens when the INVITE arrives, so what is
/// sent before the script has decided is in the file, in order; the script
/// confirming it keeps that file.
#[test]
fn a_capture_opened_on_receipt_keeps_what_came_before_the_script_decided() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    assert!(spool.begin_provisional(CaptureMode::Proxy, CALL_ID, Some(1), None));
    assert!(
        !spool.begin_provisional(CaptureMode::Proxy, CALL_ID, Some(1), None),
        "a retransmitted INVITE opens nothing more"
    );
    assert!(spool.is_provisional(CALL_ID));
    feed_in(&spool, CALL_ID, &invite(CALL_ID));
    feed_out(
        &spool,
        CALL_ID,
        &response(CALL_ID, 100, "Trying", "1 INVITE"),
    );

    spool
        .begin(CaptureMode::B2bua, CALL_ID, None)
        .expect("the script's decision confirms it");
    assert!(!spool.is_provisional(CALL_ID));
    assert!(
        !spool.take_initial_pending(CALL_ID),
        "the INVITE is in the file already"
    );
    assert!(
        !spool.discard(CALL_ID),
        "a confirmed capture is not discarded"
    );
    feed_out(&spool, CALL_ID, &response(CALL_ID, 200, "OK", "1 INVITE"));
    assert!(spool.end(CALL_ID), "one end, one owner");
    spool.flush();

    let finished = files_with_extension(directory.path(), "pcap");
    assert_eq!(finished.len(), 1, "{finished:?}");
    let written = texts(&finished[0]);
    assert_eq!(written.len(), 3);
    assert!(written[0].starts_with("INVITE "));
    assert!(written[1].starts_with("SIP/2.0 100 Trying"));
    assert!(written[2].starts_with("SIP/2.0 200 OK"));
    spool.shutdown();
}

/// The script says no: the capture opened on receipt goes, file and all, and
/// leaves nothing mapped or open.
#[test]
fn a_capture_opened_on_receipt_is_discarded_when_the_script_declines() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    assert!(spool.begin_provisional(CaptureMode::Proxy, CALL_ID, Some(1), None));
    feed_in(&spool, CALL_ID, &invite(CALL_ID));
    feed_out(
        &spool,
        CALL_ID,
        &response(CALL_ID, 100, "Trying", "1 INVITE"),
    );
    spool.flush();
    assert_eq!(files_with_extension(directory.path(), "part").len(), 1);
    assert_eq!(spool.open_calls(), 1);

    assert!(spool.discard(CALL_ID));
    spool.flush();
    assert!(!spool.is_capturing(CALL_ID));
    assert_eq!(spool.open_calls(), 0);
    assert_eq!(spool.mapped_call_ids(), 0);
    assert!(files_with_extension(directory.path(), "part").is_empty());
    assert!(files_with_extension(directory.path(), "pcap").is_empty());
    // A frame arriving afterwards finds nothing to write to.
    feed_in(&spool, CALL_ID, &bye(CALL_ID));
    spool.flush();
    assert!(files_with_extension(directory.path(), "part").is_empty());
    spool.shutdown();
}

/// A colleague leg moved onto another call carries on in its own file, as a
/// leg of the call it joined: the call it left ending does not take it along,
/// and the call it joined ending does.
#[test]
fn a_moved_leg_carries_on_in_its_own_file_as_a_leg_of_the_call_it_joined() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    let target = "target-a@example.test";
    let source = "source-a@example.test";
    let colleague = "source-b@example.test";
    spool.begin(CaptureMode::B2bua, target, None);
    spool.begin(CaptureMode::B2bua, source, None);
    spool.add_leg(source, colleague);
    assert!(spool.capture_of(colleague).is_some());

    spool.rehome(&["no-such-call@example.test", target], colleague);
    let joined = spool.capture_of(colleague).expect("still captured");
    assert!(
        !Arc::ptr_eq(&joined, &spool.capture_of(target).expect("target")),
        "its own capture, not the target's"
    );
    assert!(Arc::ptr_eq(
        &joined.group(),
        &spool.capture_of(target).expect("target").group()
    ));

    spool.end(source);
    spool.flush();
    assert!(
        spool.is_capturing(colleague),
        "the call it left ending does not take it along"
    );
    feed_in(&spool, colleague, &bye(colleague));
    spool.end(target);
    spool.flush();
    let finished = files_with_extension(directory.path(), "pcap");
    assert_eq!(finished.len(), 3, "{finished:?}");
    let in_colleague = finished
        .iter()
        .find(|path| file_name_starts_with(path, "source-b"))
        .expect("the colleague's own file");
    assert!(texts(in_colleague)[0].starts_with("BYE "));
    assert_eq!(spool.mapped_call_ids(), 0);
    assert_eq!(spool.open_calls(), 0);
    spool.shutdown();
}

/// A target with no capture takes nothing in: the colleague stays with the
/// call it had.
#[test]
fn a_moved_leg_is_left_alone_when_its_new_call_is_not_captured() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    spool.begin(CaptureMode::B2bua, "source-a@example.test", None);
    spool.add_leg("source-a@example.test", "source-b@example.test");
    spool.rehome(&["uncaptured@example.test"], "source-b@example.test");
    assert!(Arc::ptr_eq(
        &spool
            .capture_of("source-b@example.test")
            .expect("kept")
            .group(),
        &spool
            .capture_of("source-a@example.test")
            .expect("source")
            .group()
    ));
    spool.shutdown();
}

mod buffering;
mod diameter;
mod legs;
mod sbi;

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

    /// `tshark -T fields` over `path`, one line per frame, `|`-separated.
    fn fields(path: &Path, extra: &[&str], names: &[&str]) -> Vec<Vec<String>> {
        let mut command = Command::new("tshark");
        command
            .arg("-r")
            .arg(path)
            .args(extra)
            .args(["-T", "fields"]);
        for name in names {
            command.args(["-e", name]);
        }
        command.args(["-E", "separator=|"]);
        let output = command.output().expect("tshark runs");
        assert!(
            output.status.success(),
            "tshark failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(|line| line.split('|').map(str::to_string).collect())
            .collect()
    }

    /// The full dissection, to prove nothing in it is malformed.
    fn verbose(path: &Path, extra: &[&str]) -> String {
        let output = Command::new("tshark")
            .arg("-r")
            .arg(path)
            .args(extra)
            .arg("-V")
            .output()
            .expect("tshark runs");
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    fn capture_call(
        transport: Transport,
        local: SocketAddr,
        remote: SocketAddr,
        messages: &[(bool, String)],
    ) -> (tempfile::TempDir, PathBuf) {
        let directory = tempfile::tempdir().expect("tempdir");
        let mut listen = std::collections::HashMap::new();
        listen.insert(transport, local);
        let spool = Spool::start(
            settings(directory.path()),
            LocalAddresses::new(local, listen, std::collections::HashMap::new(), None),
        )
        .expect("spool starts");
        spool
            .begin(CaptureMode::B2bua, CALL_ID, None)
            .expect("begins");
        for (outbound, text) in messages {
            spool.record(
                CALL_ID,
                *outbound,
                remote,
                None,
                transport,
                &Bytes::from(text.clone()),
            );
        }
        spool.end(CALL_ID);
        spool.flush();
        spool.shutdown();
        let path = files_with_extension(directory.path(), "pcap")
            .pop()
            .expect("a finished file");
        (directory, path)
    }

    fn dialog() -> Vec<(bool, String)> {
        vec![
            (false, invite(CALL_ID)),
            (true, response(CALL_ID, 100, "Trying", "1 INVITE")),
            (true, response(CALL_ID, 200, "OK", "1 INVITE")),
            (false, bye(CALL_ID)),
            (true, response(CALL_ID, 200, "OK", "2 BYE")),
        ]
    }

    fn expect_dialog(rows: &[Vec<String>]) {
        assert_eq!(rows.len(), 5, "{rows:?}");
        let expected = [
            ("INVITE", ""),
            ("", "100"),
            ("", "200"),
            ("BYE", ""),
            ("", "200"),
        ];
        for (row, (method, status)) in rows.iter().zip(expected) {
            assert_eq!(row[0], CALL_ID, "{row:?}");
            assert_eq!(row[1], method, "{row:?}");
            assert_eq!(row[2], status, "{row:?}");
        }
    }

    #[test]
    fn wireshark_reads_a_udp_ipv4_capture() {
        if !tshark_available() {
            return;
        }
        let (_directory, path) = capture_call(
            Transport::Udp,
            address("192.0.2.1:5060"),
            address("192.0.2.10:5060"),
            &dialog(),
        );
        let rows = fields(
            &path,
            &[],
            &["sip.Call-ID", "sip.Method", "sip.Status-Code"],
        );
        expect_dialog(&rows);
        let text = verbose(&path, &[]);
        assert!(!text.contains("Malformed"), "{text}");
        assert!(!text.contains("[Expert Info (Error"), "{text}");
        let addresses = fields(
            &path,
            &[],
            &["ip.src", "ip.dst", "udp.srcport", "udp.dstport"],
        );
        assert_eq!(addresses[0], ["192.0.2.10", "192.0.2.1", "5060", "5060"]);
        assert_eq!(addresses[1], ["192.0.2.1", "192.0.2.10", "5060", "5060"]);
        let checksums = verbose(
            &path,
            &[
                "-o",
                "udp.check_checksum:TRUE",
                "-o",
                "ip.check_checksum:TRUE",
            ],
        );
        assert!(!checksums.contains("incorrect"), "{checksums}");
    }

    #[test]
    fn wireshark_reads_a_udp_ipv6_capture() {
        if !tshark_available() {
            return;
        }
        let (_directory, path) = capture_call(
            Transport::Udp,
            address("[2001:db8::1]:5060"),
            address("[2001:db8::10]:5060"),
            &dialog(),
        );
        let rows = fields(
            &path,
            &[],
            &["sip.Call-ID", "sip.Method", "sip.Status-Code"],
        );
        expect_dialog(&rows);
        let text = verbose(&path, &["-o", "udp.check_checksum:TRUE"]);
        assert!(!text.contains("Malformed"), "{text}");
        assert!(!text.contains("incorrect"), "{text}");
        let addresses = fields(&path, &[], &["ipv6.src", "ipv6.dst"]);
        assert_eq!(addresses[0], ["2001:db8::10", "2001:db8::1"]);
    }

    #[test]
    fn wireshark_reads_and_reassembles_sip_over_tcp() {
        if !tshark_available() {
            return;
        }
        // A body past one TCP segment, so reassembly is exercised.
        let body = "a=x\r\n".repeat(26_000);
        let big_invite = format!(
            concat!(
                "INVITE sip:bob@example.test SIP/2.0\r\n",
                "Via: SIP/2.0/TCP 192.0.2.10:5060;branch=z9hG4bK-big\r\n",
                "From: <sip:alice@example.test>;tag=a1\r\n",
                "To: <sip:bob@example.test>\r\n",
                "Call-ID: {call_id}\r\n",
                "CSeq: 1 INVITE\r\n",
                "Content-Type: application/sdp\r\n",
                "Content-Length: {length}\r\n",
                "\r\n",
                "{body}",
            ),
            call_id = CALL_ID,
            length = body.len(),
            body = body
        );
        let mut messages = dialog();
        messages.insert(1, (false, big_invite));
        let (_directory, path) = capture_call(
            Transport::Tcp,
            address("192.0.2.1:5060"),
            address("192.0.2.10:40000"),
            &messages,
        );
        let rows = fields(
            &path,
            &[],
            &["sip.Call-ID", "sip.Method", "sip.Status-Code"],
        );
        // The reassembled message shows once, on its last segment.
        let methods: Vec<&str> = rows
            .iter()
            .map(|row| row[1].as_str())
            .filter(|method| !method.is_empty())
            .collect();
        assert_eq!(methods, ["INVITE", "INVITE", "BYE"], "{rows:?}");
        let text = verbose(&path, &[]);
        assert!(!text.contains("Malformed"), "{text}");
        assert!(
            text.contains("Reassembled TCP"),
            "the big INVITE must reassemble"
        );
        let streams = fields(&path, &[], &["tcp.stream"]);
        assert!(
            streams.iter().all(|row| row[0] == "0"),
            "one stream: {streams:?}"
        );
        let checksums = verbose(&path, &["-o", "tcp.check_checksum:TRUE"]);
        assert!(!checksums.contains("incorrect"), "{checksums}");
        let analysis = verbose(&path, &[]);
        assert!(
            !analysis.contains("Previous segment(s) not captured"),
            "{analysis}"
        );
    }

    #[test]
    fn wireshark_reads_tls_ws_and_wss_written_as_plaintext_sip_over_tcp() {
        if !tshark_available() {
            return;
        }
        for (transport, local, remote) in [
            (Transport::Tls, "[2001:db8::1]:5061", "[2001:db8::10]:40001"),
            (Transport::WebSocket, "192.0.2.1:8080", "192.0.2.10:40002"),
            (
                Transport::WebSocketSecure,
                "192.0.2.1:443",
                "192.0.2.10:40003",
            ),
        ] {
            let (_directory, path) =
                capture_call(transport, address(local), address(remote), &dialog());
            // The listener port is one Wireshark would dissect as TLS or HTTP
            // (documented): ask for SIP on it, as an operator would.
            let decode = format!("tcp.port=={},sip", address(local).port());
            let rows = fields(
                &path,
                &["-d", &decode],
                &["sip.Call-ID", "sip.Method", "sip.Status-Code"],
            );
            expect_dialog(&rows);
            let text = verbose(&path, &["-d", &decode]);
            assert!(!text.contains("Malformed"), "{transport:?}: {text}");
        }
    }
}

#[test]
fn a_challenged_invite_does_not_end_the_proxy_capture_and_its_retry_continues_the_file() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    spool
        .begin(CaptureMode::Proxy, CALL_ID, Some(1))
        .expect("begins");
    feed_in(&spool, CALL_ID, &invite(CALL_ID));
    feed_out(
        &spool,
        CALL_ID,
        &response(CALL_ID, 407, "Proxy Authentication Required", "1 INVITE"),
    );
    spool.flush();
    assert!(spool.is_capturing(CALL_ID), "a challenge is not the end");
    // The retry, with credentials, is the same call: the same file.
    let retry = invite(CALL_ID).replace("CSeq: 1 INVITE", "CSeq: 2 INVITE");
    spool
        .begin(CaptureMode::Proxy, CALL_ID, Some(2))
        .expect("joins");
    feed_in(&spool, CALL_ID, &retry);
    feed_out(&spool, CALL_ID, &response(CALL_ID, 200, "OK", "2 INVITE"));
    feed_in(&spool, CALL_ID, &bye(CALL_ID));
    feed_out(&spool, CALL_ID, &response(CALL_ID, 200, "OK", "3 BYE"));
    spool.flush();
    assert!(!spool.is_capturing(CALL_ID));
    let finished = files_with_extension(directory.path(), "pcap");
    assert_eq!(finished.len(), 1, "one call, one file: {finished:?}");
    assert_eq!(read_packets(&finished[0]).len(), 6);
    spool.shutdown();
}

#[test]
fn the_failure_of_the_retried_invite_ends_the_capture() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    spool
        .begin(CaptureMode::Proxy, CALL_ID, Some(1))
        .expect("begins");
    feed_out(
        &spool,
        CALL_ID,
        &response(CALL_ID, 401, "Unauthorized", "1 INVITE"),
    );
    spool.flush();
    assert!(spool.is_capturing(CALL_ID));
    feed_out(
        &spool,
        CALL_ID,
        &response(CALL_ID, 486, "Busy Here", "2 INVITE"),
    );
    spool.flush();
    assert!(!spool.is_capturing(CALL_ID));
    spool.shutdown();
}

#[test]
fn only_a_final_answer_that_is_not_a_retried_challenge_ends_a_proxied_bye() {
    for (status, ends) in [
        (200u16, true),
        (408, true),
        (481, true),
        (500, true),
        (401, false),
        (407, false),
        (491, false),
        (183, false),
    ] {
        let message = Bytes::from(response("c", status, "Reason", "2 BYE"));
        assert_eq!(
            ends_proxy_capture(&message, Some(1), false),
            ends,
            "BYE answered {status}"
        );
    }
    for status in [401u16, 407, 491] {
        let message = Bytes::from(response("c", status, "Reason", "1 INVITE"));
        assert_eq!(
            proxy_end(&message, Some(1), true),
            ProxyEnd::Retry { next_cseq: 2 },
            "INVITE challenged with {status}"
        );
    }
}

#[test]
fn the_end_of_a_proxied_call_is_seen_even_when_the_queue_is_full() {
    let directory = tempfile::tempdir().expect("tempdir");
    let mut tiny = settings(directory.path());
    tiny.queue_messages = 1;
    let spool = Spool::start(tiny, locals()).expect("spool starts");
    spool
        .begin(CaptureMode::Proxy, CALL_ID, Some(1))
        .expect("begins");
    let message = Bytes::from(invite(CALL_ID));
    for _ in 0..2_000 {
        spool.record(CALL_ID, false, peer(), None, Transport::Udp, &message);
    }
    assert!(spool.dropped() > 0, "the queue overflowed");
    let ending = Bytes::from(response(CALL_ID, 200, "OK", "2 BYE"));
    // Keep the queue full right up to the answer to the BYE.
    for _ in 0..2_000 {
        spool.record(CALL_ID, false, peer(), None, Transport::Udp, &message);
    }
    spool.record(CALL_ID, true, peer(), None, Transport::Udp, &ending);
    spool.flush();
    assert!(!spool.is_capturing(CALL_ID), "the end was not lost");
    spool.shutdown();
}

#[test]
fn a_capture_a_script_stopped_takes_nothing_more_while_a_natural_end_lingers() {
    let directory = tempfile::tempdir().expect("tempdir");
    let mut lingering = settings(directory.path());
    lingering.close_linger = Duration::from_millis(400);
    let spool = Spool::start(lingering, locals()).expect("spool starts");

    // A call that ends keeps taking messages for the linger.
    spool
        .begin(CaptureMode::B2bua, CALL_ID, None)
        .expect("begins");
    feed_in(&spool, CALL_ID, &invite(CALL_ID));
    spool.end(CALL_ID);
    feed_in(&spool, CALL_ID, &bye(CALL_ID));

    // A capture a script stopped does not.
    spool
        .begin(CaptureMode::B2bua, B_LEG_ID, None)
        .expect("begins");
    feed_in(&spool, B_LEG_ID, &invite(B_LEG_ID));
    assert!(spool.stop(B_LEG_ID));
    feed_in(&spool, B_LEG_ID, &bye(B_LEG_ID));
    std::thread::sleep(Duration::from_millis(800));
    spool.flush();

    let mut counts = Vec::new();
    for path in files_with_extension(directory.path(), "pcap") {
        counts.push((path.display().to_string(), read_packets(&path).len()));
    }
    counts.sort();
    assert_eq!(counts.len(), 2, "{counts:?}");
    let lingered = counts
        .iter()
        .find(|(path, _)| path.contains("call-a"))
        .unwrap();
    let stopped = counts
        .iter()
        .find(|(path, _)| path.contains("call-b"))
        .unwrap();
    assert_eq!(lingered.1, 2, "the natural end took the BYE sent after it");
    assert_eq!(stopped.1, 1, "the stopped capture did not");
    spool.shutdown();
}

#[tokio::test]
async fn the_retention_task_is_kept_and_stopped_at_shutdown() {
    let directory = tempfile::tempdir().expect("tempdir");
    spawn_retention(
        directory.path().to_path_buf(),
        retention::Bounds {
            max_age: None,
            max_total_bytes: None,
            stale_part_after: None,
        },
        Duration::from_millis(10),
    );
    let held = || {
        RETENTION
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some()
    };
    assert!(held(), "the handle is kept");
    stop_retention();
    assert!(!held(), "and let go once stopped");
    stop_retention();
}

/// How fast the writer thread can finish captures, fsync and directory sync
/// included. `PCAP_CLOSE_RATE_DIR` names a directory on the disk to measure
/// (the default temporary directory is often a memory file system, where an
/// fsync costs nothing).
#[test]
fn closing_captures_keeps_up_with_a_thousand_calls_a_second() {
    let rate: u64 = std::env::var("PCAP_CLOSE_RATE_PER_SEC")
        .ok()
        .and_then(|text| text.parse().ok())
        .unwrap_or(1_000);
    let calls = rate * 3;
    let directory = match std::env::var("PCAP_CLOSE_RATE_DIR") {
        Ok(path) => tempfile::tempdir_in(path).expect("tempdir in the measured disk"),
        Err(_) => tempfile::tempdir().expect("tempdir"),
    };
    let spool = spool_in(directory.path());
    let message = Bytes::from(invite("x"));
    let started = std::time::Instant::now();
    let mut refused = 0u64;
    for index in 0..calls {
        let call_id = format!("rate-{index}@example.test");
        if spool.begin(CaptureMode::B2bua, &call_id, None).is_none() {
            refused += 1;
            continue;
        }
        spool.record(&call_id, false, peer(), None, Transport::Udp, &message);
        spool.end(&call_id);
        // Paced at `rate` calls a second.
        let due = started + Duration::from_micros((index + 1) * 1_000_000 / rate);
        if let Some(wait) = due.checked_duration_since(std::time::Instant::now()) {
            std::thread::sleep(wait);
        }
    }
    let offered_in = started.elapsed();
    spool.flush();
    let drained_in = started.elapsed();
    eprintln!(
        "close rate: {calls} calls offered in {offered_in:?}, all closed by {drained_in:?} \
         ({:.0} closes/s sustained), {refused} refused, {} dropped",
        calls as f64 / drained_in.as_secs_f64(),
        spool.dropped()
    );
    assert_eq!(refused, 0, "no call went uncaptured at a thousand a second");
    assert_eq!(
        files_with_extension(directory.path(), "pcap").len() as u64,
        calls
    );
    spool.shutdown();
}

#[test]
fn a_call_whose_capture_cannot_be_opened_is_counted_not_silent() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    assert_eq!(spool.uncaptured(), 0);
    for _ in 0..3 {
        spool.note_uncaptured("lost@example.test");
    }
    assert_eq!(spool.uncaptured(), 3, "every refusal is counted");
    assert_eq!(spool.dropped(), 3, "and is a drop too");
    spool.shutdown();
}

/// A spool whose data queue holds `queue_messages` and whose writer is held, so
/// the queue stays full.
fn small_queue_spool(directory: &Path, queue_messages: usize) -> Arc<Spool> {
    let mut small = settings(directory);
    small.queue_messages = queue_messages;
    Spool::start(small, locals()).expect("spool starts")
}

fn is_finished(directory: &Path, call_id: &str) -> bool {
    let stem = crate::pcap_spool::naming::capture_file_name(call_id);
    files_with_extension(directory, "pcap")
        .iter()
        .any(|path| path.to_string_lossy().contains(&stem))
        && files_with_extension(directory, "part").is_empty()
}

/// With the data queue full, a burst of new calls must not eat the room kept
/// for ends: the calls are refused as uncaptured, and a call that ends still
/// has its file finished at the writer's next tick.
#[test]
fn an_end_is_not_lost_when_a_burst_of_opens_meets_a_full_queue() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = small_queue_spool(directory.path(), 16);
    spool
        .begin(CaptureMode::B2bua, CALL_ID, None)
        .expect("begins");
    spool.flush();
    spool.hold_writer(true);
    // Frames up to the limit (one slot is the open, already taken in).
    for _ in 0..64 {
        feed_in(&spool, CALL_ID, &invite(CALL_ID));
    }
    // More new calls than the headroom holds.
    let burst = 4096 + 200;
    let mut refused = 0;
    for index in 0..burst {
        if spool
            .begin(
                CaptureMode::B2bua,
                &format!("burst-{index}@example.test"),
                None,
            )
            .is_none()
        {
            refused += 1;
        }
    }
    assert!(refused >= burst - 16, "only {refused} of {burst} refused");
    assert!(spool.end(CALL_ID));
    spool.hold_writer(false);
    assert!(
        wait_until(|| is_finished(directory.path(), CALL_ID)),
        "the call ended and its file is finished, not left open: {:?}",
        files_with_extension(directory.path(), "part")
    );
    spool.shutdown();
}

/// An end that cannot be queued is set aside and taken in at the next tick.
#[test]
fn an_end_that_could_not_be_queued_takes_effect_on_the_next_tick() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = small_queue_spool(directory.path(), 64);
    spool
        .begin(CaptureMode::B2bua, CALL_ID, None)
        .expect("begins");
    feed_in(&spool, CALL_ID, &invite(CALL_ID));
    spool.flush();
    spool.fail_control_sends(true);
    assert!(spool.end(CALL_ID));
    spool.fail_control_sends(false);
    assert_eq!(spool.overflow_held(), 1, "set aside, not lost");
    assert!(
        wait_until(|| is_finished(directory.path(), CALL_ID)),
        "ended at the next tick, not at the orphan guard"
    );
    assert_eq!(spool.overflow_held(), 0);
    spool.shutdown();
}

/// Completed, cancelled and refused calls all leave the store empty.
#[test]
fn the_store_drains_after_completed_cancelled_and_overloaded_calls() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = small_queue_spool(directory.path(), 64);
    let calls = 40;
    for index in 0..calls {
        let done = format!("done-{index}@example.test");
        spool
            .begin(CaptureMode::B2bua, &done, None)
            .expect("begins");
        feed_in(&spool, &done, &invite(&done));
        spool.end(&done);
        let cancelled = format!("cancelled-{index}@example.test");
        assert!(spool.begin_provisional(CaptureMode::B2bua, &cancelled, None, Some("z9hG4bK-c")));
        assert!(spool.discard(&cancelled));
        // The writer keeps up: nothing here may be refused.
        spool.flush();
    }
    // Overloaded: the writer held, the queue filled, the rest refused.
    spool.flush();
    spool.hold_writer(true);
    let mut refused = Vec::new();
    for index in 0..calls * 4 {
        let overloaded = format!("overloaded-{index}@example.test");
        if spool.begin(CaptureMode::B2bua, &overloaded, None).is_none() {
            refused.push(overloaded);
        }
    }
    assert!(!refused.is_empty(), "some calls were refused");
    for index in 0..calls * 4 {
        spool.end(&format!("overloaded-{index}@example.test"));
    }
    spool.hold_writer(false);
    spool.flush();
    assert!(wait_until(|| spool.open_calls() == 0 || {
        spool.flush();
        spool.open_calls() == 0
    }));
    assert!(wait_until(|| spool.data_queued() == 0));
    assert_eq!(spool.overflow_held(), 0);
    assert!(
        files_with_extension(directory.path(), "part").is_empty(),
        "no open file left"
    );
    spool.shutdown();
}
