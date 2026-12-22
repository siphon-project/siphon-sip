//! The per-call pcap spool with `capture.pcap.default: sip`, in a process of
//! its own because the spool and its default are process-wide.
//!
//! With the default on a call's capture opens when its INVITE arrives, ahead
//! of the script, and the script's decision then confirms it or removes it.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use siphon::pcap_spool::{
    begin_invite_capture, begin_on_receipt, captures_by_default, discard_pending, end_call,
    tap_inbound, tap_outbound, CaptureMode, LocalAddresses, Spool, SpoolSettings, Wire,
};
use siphon::transport::Transport;

fn address(text: &str) -> SocketAddr {
    text.parse().expect("test address")
}

struct Installed {
    spool: Arc<Spool>,
    directory: PathBuf,
    _guard: tempfile::TempDir,
}

fn installed() -> &'static Installed {
    static INSTALLED: OnceLock<Installed> = OnceLock::new();
    INSTALLED.get_or_init(|| {
        let guard = tempfile::tempdir().expect("tempdir");
        let directory = guard.path().to_path_buf();
        let mut listen = std::collections::HashMap::new();
        listen.insert(Transport::Udp, address("192.0.2.1:5060"));
        let spool = siphon::pcap_spool::install(
            SpoolSettings {
                directory: directory.clone(),
                layout: "%Y-%m-%d/%H".to_string(),
                default_on: true,
                open_call_max: Duration::from_secs(3600),
                queue_messages: 65_536,
                close_linger: Duration::ZERO,
                include_diameter: true,
                include_sbi: true,
                modes: Default::default(),
                media: Default::default(),
            },
            LocalAddresses::new(
                address("192.0.2.1:5060"),
                listen,
                std::collections::HashMap::new(),
                None,
            ),
        )
        .expect("the spool installs once");
        Installed {
            spool,
            directory,
            _guard: guard,
        }
    })
}

/// The spool is process-wide, so the counts these tests compare are only
/// theirs while they run one at a time.
fn serial() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    match LOCK.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn invite_text(call_id: &str) -> String {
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

fn trying_text(call_id: &str) -> String {
    format!(
        concat!(
            "SIP/2.0 100 Trying\r\n",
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

fn wire() -> Wire {
    Wire {
        peer: address("192.0.2.10:5060"),
        local: Some(address("192.0.2.1:5060")),
        transport: Transport::Udp,
    }
}

fn files_for(call_id: &str) -> Vec<PathBuf> {
    fn walk(root: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(root) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, out);
            } else {
                out.push(path);
            }
        }
    }
    let mut all = Vec::new();
    walk(&installed().directory, &mut all);
    let stem = siphon::pcap_spool::naming::capture_file_name(call_id);
    // The captures, not the sidecars beside them.
    all.retain(|path| {
        path.extension().is_none_or(|extension| extension != "json")
            && path
                .file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with(&stem))
    });
    all
}

/// The first line of each packet's SIP text.
fn first_lines(path: &Path) -> Vec<String> {
    let bytes = std::fs::read(path).expect("read pcap");
    let mut at = 24;
    let mut lines = Vec::new();
    while at + 16 <= bytes.len() {
        let included =
            u32::from_ne_bytes(bytes[at + 8..at + 12].try_into().expect("four")) as usize;
        let text = String::from_utf8_lossy(&bytes[at + 16 + 42..at + 16 + included]).into_owned();
        lines.push(text.lines().next().unwrap_or_default().to_string());
        at += 16 + included;
    }
    lines
}

/// What the INVITE path does for a call: open on receipt (which writes the
/// INVITE), send the 100, then the script's decision.
fn receive(call_id: &str, decision: Option<bool>, mode: CaptureMode) -> bool {
    begin_on_receipt(
        mode,
        call_id,
        Some(1),
        wire(),
        &Bytes::from(invite_text(call_id)),
    );
    tap_outbound(&Bytes::from(trying_text(call_id)), wire());
    begin_invite_capture(
        mode,
        decision.map(siphon::pcap_spool::CaptureDecision::sip),
        call_id,
        Some(1),
        wire(),
        &Bytes::from(invite_text(call_id)),
    )
}

#[test]
fn the_default_is_on_and_a_silent_script_keeps_what_came_before_it() {
    let _serial = serial();
    let installed = installed();
    assert!(captures_by_default());
    let call_id = "early-100@example.test";
    assert!(receive(call_id, None, CaptureMode::B2bua));
    end_call(call_id);
    installed.spool.flush();

    let files = files_for(call_id);
    assert_eq!(files.len(), 1, "{files:?}");
    assert_eq!(
        first_lines(&files[0]),
        [
            "INVITE sip:bob@example.test SIP/2.0".to_string(),
            "SIP/2.0 100 Trying".to_string()
        ],
        "the INVITE once, and the 100 siphon sent before the script decided"
    );
}

#[test]
fn a_script_that_says_yes_keeps_the_capture_in_either_mode() {
    let _serial = serial();
    let installed = installed();
    for (call_id, mode) in [
        ("yes-b2bua@example.test", CaptureMode::B2bua),
        ("yes-proxy@example.test", CaptureMode::Proxy),
    ] {
        assert!(receive(call_id, Some(true), mode));
        end_call(call_id);
        installed.spool.flush();
        assert_eq!(files_for(call_id).len(), 1, "{call_id}");
    }
}

#[test]
fn a_script_that_says_no_leaves_no_file_and_nothing_open() {
    let _serial = serial();
    let installed = installed();
    let baseline = installed.spool.open_calls();
    for (call_id, mode) in [
        ("no-b2bua@example.test", CaptureMode::B2bua),
        ("no-proxy@example.test", CaptureMode::Proxy),
    ] {
        assert!(!receive(call_id, Some(false), mode));
        installed.spool.flush();
        assert!(!installed.spool.is_capturing(call_id));
        assert!(files_for(call_id).is_empty(), "no .part and no .pcap");
    }
    assert_eq!(installed.spool.open_calls(), baseline);
    // What arrives for the call afterwards is not recorded either.
    tap_inbound(
        "no-b2bua@example.test",
        wire(),
        &Bytes::from(invite_text("no-b2bua@example.test")),
    );
    installed.spool.flush();
    assert!(files_for("no-b2bua@example.test").is_empty());
}

#[test]
fn an_invite_the_script_dropped_takes_its_capture_with_it() {
    let _serial = serial();
    let installed = installed();
    let call_id = "dropped@example.test";
    begin_on_receipt(
        CaptureMode::B2bua,
        call_id,
        Some(1),
        wire(),
        &Bytes::from(invite_text(call_id)),
    );
    assert!(installed.spool.is_capturing(call_id));
    discard_pending(call_id);
    installed.spool.flush();
    assert!(!installed.spool.is_capturing(call_id));
    assert!(files_for(call_id).is_empty());
}

/// A refusal siphon sends before its script has decided anything (the
/// provisional capture sees an outbound final answer to the INVITE) leaves no
/// file: N of them leave zero files and zero open captures.
#[test]
fn an_invite_refused_before_its_script_decided_leaves_no_file_and_nothing_open() {
    let _serial = serial();
    let installed = installed();
    let baseline = installed.spool.open_calls();
    for index in 0..25 {
        let call_id = format!("refused-{index}@example.test");
        begin_on_receipt(
            CaptureMode::B2bua,
            &call_id,
            Some(1),
            wire(),
            &Bytes::from(invite_text(&call_id)),
        );
        assert!(installed.spool.is_capturing(&call_id));
        let refusal = trying_text(&call_id).replace("100 Trying", "503 Service Unavailable");
        tap_outbound(&Bytes::from(refusal), wire());
    }
    installed.spool.flush();
    assert_eq!(installed.spool.open_calls(), baseline);
    for index in 0..25 {
        let call_id = format!("refused-{index}@example.test");
        assert!(!installed.spool.is_capturing(&call_id));
        assert!(files_for(&call_id).is_empty(), "{call_id}");
    }
    // A final answer after the script confirmed the capture is the script's
    // own, and keeps its file.
    let call_id = "refused-by-script@example.test";
    assert!(receive(call_id, Some(true), CaptureMode::B2bua));
    tap_outbound(
        &Bytes::from(trying_text(call_id).replace("100 Trying", "486 Busy Here")),
        wire(),
    );
    end_call(call_id);
    installed.spool.flush();
    assert_eq!(files_for(call_id).len(), 1);
}

#[test]
fn a_retransmitted_invite_opens_no_second_capture_and_drains_to_baseline() {
    let _serial = serial();
    let installed = installed();
    let baseline = installed.spool.open_calls();
    for index in 0..40 {
        let call_id = format!("leak-{index}@example.test");
        // The INVITE and two retransmissions of it, each reaching the open and
        // the tap: the open happens once, every arrival is recorded.
        for _ in 0..3 {
            begin_on_receipt(
                CaptureMode::B2bua,
                &call_id,
                Some(1),
                wire(),
                &Bytes::from(invite_text(&call_id)),
            );
            tap_inbound(&call_id, wire(), &Bytes::from(invite_text(&call_id)));
        }
        let decision = match index % 3 {
            0 => Some(true),
            1 => Some(false),
            _ => None,
        };
        begin_invite_capture(
            CaptureMode::B2bua,
            decision.map(siphon::pcap_spool::CaptureDecision::sip),
            &call_id,
            Some(1),
            wire(),
            &Bytes::from(invite_text(&call_id)),
        );
        end_call(&call_id);
    }
    installed.spool.flush();
    assert_eq!(installed.spool.open_calls(), baseline);
    assert_eq!(installed.spool.mapped_call_ids(), 0);
    for index in 0..40 {
        let call_id = format!("leak-{index}@example.test");
        let files = files_for(&call_id);
        if index % 3 == 1 {
            assert!(files.is_empty(), "{call_id}: {files:?}");
        } else {
            assert_eq!(files.len(), 1, "{call_id}: {files:?}");
            assert!(files[0]
                .extension()
                .is_some_and(|extension| extension == "pcap"));
            assert_eq!(
                first_lines(&files[0]).len(),
                4,
                "the INVITE written on receipt, and the three arrivals after it"
            );
        }
    }
}
