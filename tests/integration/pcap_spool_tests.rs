//! The per-call pcap spool across modules: the decision a script or the
//! default makes, the outbound transport tap, and every teardown path that
//! must end a capture.
//!
//! The spool is a process-wide singleton, so these share one installed spool
//! (default off, no linger, a short orphan guard) and tell their calls apart
//! by Call-ID.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use siphon::b2bua::actor::{CallActorStore, Leg, TransportInfo};
use siphon::pcap_spool::{
    begin_invite_capture, CaptureMode, LocalAddresses, Spool, SpoolSettings, Wire,
};
use siphon::proxy::session::ProxySessionStore;
use siphon::sip::parser::parse_sip_message_bytes;
use siphon::transport::{ConnectionId, OutboundMessage, OutboundRouter, Transport};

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
                default_on: false,
                open_call_max: Duration::from_millis(700),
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

fn wire() -> Wire {
    Wire {
        peer: address("192.0.2.10:5060"),
        local: Some(address("192.0.2.1:5060")),
        transport: Transport::Udp,
    }
}

fn finished_for(call_id: &str) -> Vec<PathBuf> {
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
    all.sort();
    all
}

fn packet_count(path: &Path) -> usize {
    let bytes = std::fs::read(path).expect("read pcap");
    let mut at = 24;
    let mut count = 0;
    while at + 16 <= bytes.len() {
        let included =
            u32::from_ne_bytes(bytes[at + 8..at + 12].try_into().expect("four")) as usize;
        at += 16 + included;
        count += 1;
    }
    count
}

fn wait_until(mut condition: impl FnMut() -> bool) -> bool {
    for _ in 0..400 {
        if condition() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    false
}

fn router() -> (OutboundRouter, flume::Receiver<OutboundMessage>) {
    let (udp_tx, udp_rx) = flume::unbounded();
    let (dummy, _dummy_rx) = flume::unbounded();
    (
        OutboundRouter {
            udp: udp_tx.into(),
            udp_by_local: std::collections::HashMap::new(),
            udp_dynamic: None,
            tcp: dummy.clone(),
            tls: dummy.clone(),
            ws: dummy.clone(),
            wss: dummy,
            sctp: None,
            app: None,
        },
        udp_rx,
    )
}

fn outbound(text: String, source_local_addr: Option<SocketAddr>) -> OutboundMessage {
    OutboundMessage {
        connection_id: ConnectionId::default(),
        transport: Transport::Udp,
        destination: address("192.0.2.10:5060"),
        data: Bytes::from(text),
        source_local_addr,
        server_name: None,
        verify_server: None,
        followups: None,
        relayed: false,
    }
}

fn transport_info() -> TransportInfo {
    TransportInfo {
        remote_addr: address("192.0.2.10:5060"),
        connection_id: ConnectionId::default(),
        transport: Transport::Udp,
        local_addr: None,
    }
}

/// A call in the store with one B-leg, captured as the dispatcher would.
fn captured_b2bua_call(store: &CallActorStore, tag: &str) -> (String, String, String) {
    let a_leg_id = format!("{tag}-a@example.test");
    let b_leg_id = format!("{tag}-b@example.test");
    let internal = store.create_call(Leg::new_a_leg(
        a_leg_id.clone(),
        "caller-tag".to_string(),
        format!("z9hG4bK-{tag}"),
        transport_info(),
    ));
    assert!(begin_invite_capture(
        CaptureMode::B2bua,
        Some(siphon::pcap_spool::CaptureDecision::sip(true)),
        &a_leg_id,
        None,
        wire(),
        &Bytes::from(invite_text(&a_leg_id)),
    ));
    assert!(store.add_b_leg(
        &internal,
        Leg::new_b_leg(
            b_leg_id.clone(),
            "siphon-tag".to_string(),
            "sip:bob@192.0.2.20".to_string(),
            format!("z9hG4bK-{tag}-b"),
            transport_info(),
        ),
    ));
    (internal, a_leg_id, b_leg_id)
}

#[test]
fn the_script_decision_wins_over_the_default_in_either_direction() {
    let spool = &installed().spool;
    let body = Bytes::from(invite_text("decide@example.test"));
    // Default off, silent script: not captured.
    assert!(!begin_invite_capture(
        CaptureMode::B2bua,
        None,
        "decide-none@example.test",
        None,
        wire(),
        &body,
    ));
    // Default off, script says capture: captured, and the INVITE is first.
    assert!(begin_invite_capture(
        CaptureMode::B2bua,
        Some(siphon::pcap_spool::CaptureDecision::sip(true)),
        "decide-on@example.test",
        None,
        wire(),
        &body,
    ));
    // The script says do not.
    assert!(!begin_invite_capture(
        CaptureMode::B2bua,
        Some(siphon::pcap_spool::CaptureDecision::sip(false)),
        "decide-off@example.test",
        None,
        wire(),
        &body,
    ));
    assert!(spool.is_capturing("decide-on@example.test"));
    assert!(!spool.is_capturing("decide-none@example.test"));
    assert!(!spool.is_capturing("decide-off@example.test"));
    siphon::pcap_spool::end_call("decide-on@example.test");
    spool.flush();
    let files = finished_for("decide-on@example.test");
    assert_eq!(files.len(), 1);
    assert_eq!(packet_count(&files[0]), 1, "the held INVITE is written");
}

#[test]
fn the_outbound_tap_writes_with_the_listener_as_source_and_stops_when_the_call_ends() {
    let spool = &installed().spool;
    let (router, _sent) = router();
    let call_id = "tap@example.test";
    // Nothing captured yet: a send leaves no trace.
    router
        .send(outbound(invite_text(call_id), None))
        .expect("sent");
    assert!(!spool.is_capturing(call_id));

    assert!(begin_invite_capture(
        CaptureMode::B2bua,
        Some(siphon::pcap_spool::CaptureDecision::sip(true)),
        call_id,
        None,
        wire(),
        &Bytes::from(invite_text(call_id)),
    ));
    // Unpinned: the source is resolved, not left blank.
    router
        .send(outbound(invite_text(call_id), None))
        .expect("sent");
    // Pinned to another of siphon's sockets.
    router
        .send(outbound(
            invite_text(call_id),
            Some(address("192.0.2.1:5070")),
        ))
        .expect("sent");
    siphon::pcap_spool::end_call(call_id);
    spool.flush();

    let files = finished_for(call_id);
    assert_eq!(files.len(), 1);
    let bytes = std::fs::read(&files[0]).expect("read");
    // The three records: held INVITE (in), then the two sends (out).
    assert_eq!(packet_count(&files[0]), 3);
    let first_out = 24 + 16 + (14 + 20 + 8 + invite_text(call_id).len()) + 16;
    assert_eq!(&bytes[first_out + 26..first_out + 30], &[192, 0, 2, 1]);
    assert_eq!(
        u16::from_be_bytes([bytes[first_out + 34], bytes[first_out + 35]]),
        5060
    );
}

#[test]
fn removing_a_b2bua_call_ends_its_capture_and_unmaps_both_legs() {
    let spool = &installed().spool;
    let store = CallActorStore::new();
    let (internal, a_leg_id, b_leg_id) = captured_b2bua_call(&store, "completed");
    assert!(spool.is_capturing(&a_leg_id));
    assert!(
        spool.is_capturing(&b_leg_id),
        "the B-leg has a capture of its own"
    );

    // A message on the B-leg lands in the B-leg's file, not the A-leg's.
    let (router, _sent) = router();
    router
        .send(outbound(invite_text(&b_leg_id), None))
        .expect("sent");

    store.remove_call(&internal);
    spool.flush();
    assert!(!spool.is_capturing(&a_leg_id));
    assert!(!spool.is_capturing(&b_leg_id));
    let files = finished_for(&a_leg_id);
    assert_eq!(files.len(), 1, "{files:?}");
    assert_eq!(packet_count(&files[0]), 1, "the caller's INVITE only");
    let b_files = finished_for(&b_leg_id);
    assert_eq!(b_files.len(), 1, "{b_files:?}");
    assert_eq!(packet_count(&b_files[0]), 1, "the B-leg's own INVITE");
    assert!(
        b_files[0].with_extension("json").exists(),
        "a sidecar beside each leg's file"
    );
}

#[test]
fn a_cancelled_b2bua_call_ends_its_capture() {
    let spool = &installed().spool;
    let store = CallActorStore::new();
    let (internal, a_leg_id, b_leg_id) = captured_b2bua_call(&store, "cancelled");
    store.remove_call_after_cancel(&internal);
    spool.flush();
    assert!(!spool.is_capturing(&a_leg_id));
    assert!(!spool.is_capturing(&b_leg_id));
    assert_eq!(finished_for(&a_leg_id).len(), 1);
}

#[test]
fn a_rejected_proxied_invite_ends_its_capture() {
    let spool = &installed().spool;
    let call_id = "proxied-reject@example.test";
    assert!(begin_invite_capture(
        CaptureMode::Proxy,
        Some(siphon::pcap_spool::CaptureDecision::sip(true)),
        call_id,
        Some(1),
        wire(),
        &Bytes::from(invite_text(call_id)),
    ));
    let invite = parse_sip_message_bytes(invite_text(call_id).as_bytes()).expect("parses");
    ProxySessionStore::new().remove_dialog_key(&invite);
    spool.flush();
    assert!(!spool.is_capturing(call_id));
    assert_eq!(finished_for(call_id).len(), 1);
}

/// A spiral is two dialogs on one Call-ID, each ended by its own removal: the
/// first leaves the capture open and recording, the second closes it.
#[test]
fn a_spiral_keeps_its_capture_until_its_second_dialog_key_is_removed() {
    let spool = &installed().spool;
    let call_id = "spiral@example.test";
    let invite = Bytes::from(invite_text(call_id));
    // Two passes, each with a branch of its own, and a retransmission of the
    // first: two holds.
    let second = Bytes::from(invite_text(call_id).replace("z9hG4bK-one", "z9hG4bK-two"));
    for pass in [&invite, &second, &invite] {
        assert!(begin_invite_capture(
            CaptureMode::Proxy,
            Some(siphon::pcap_spool::CaptureDecision::sip(true)),
            call_id,
            Some(1),
            wire(),
            pass,
        ));
    }
    let request = parse_sip_message_bytes(invite_text(call_id).as_bytes()).expect("parses");
    let sessions = ProxySessionStore::new();

    sessions.remove_dialog_key(&request);
    spool.flush();
    assert!(
        spool.is_capturing(call_id),
        "the second pass still holds it"
    );
    siphon::pcap_spool::tap_inbound(call_id, wire(), &Bytes::from(invite_text(call_id)));
    spool.flush();
    assert!(
        finished_for(call_id).is_empty()
            || finished_for(call_id).iter().all(|path| path
                .extension()
                .is_some_and(|extension| extension == "part"))
    );

    sessions.remove_dialog_key(&request);
    spool.flush();
    assert!(!spool.is_capturing(call_id));
    let files = finished_for(call_id);
    assert_eq!(files.len(), 1, "{files:?}");
    assert_eq!(
        packet_count(&files[0]),
        2,
        "the INVITE, and the one that arrived between the two removals"
    );
}

#[test]
fn completed_cancelled_and_orphaned_calls_leave_nothing_mapped() {
    let spool = &installed().spool;
    let store = CallActorStore::new();
    let count = 30;
    let mut orphans = Vec::new();
    for index in 0..count {
        let (internal, _, _) = captured_b2bua_call(&store, &format!("leak-done-{index}"));
        store.remove_call(&internal);

        let (internal, _, _) = captured_b2bua_call(&store, &format!("leak-cancel-{index}"));
        store.remove_call_after_cancel(&internal);

        // A spiral, both dialogs removed.
        let spiral = format!("leak-spiral-{index}@example.test");
        let spiral_invite = Bytes::from(invite_text(&spiral));
        let second_pass = Bytes::from(invite_text(&spiral).replace("z9hG4bK-one", "z9hG4bK-two"));
        for pass in [&spiral_invite, &second_pass, &spiral_invite] {
            begin_invite_capture(
                CaptureMode::Proxy,
                Some(siphon::pcap_spool::CaptureDecision::sip(true)),
                &spiral,
                Some(1),
                wire(),
                pass,
            );
        }
        let spiral_request = parse_sip_message_bytes(spiral_invite.as_ref()).expect("parses");
        ProxySessionStore::new().remove_dialog_key(&spiral_request);
        ProxySessionStore::new().remove_dialog_key(&spiral_request);

        // Orphaned: the call actor is never removed.
        let (_, a_leg_id, b_leg_id) = captured_b2bua_call(&store, &format!("leak-orphan-{index}"));
        orphans.push((a_leg_id, b_leg_id));
    }
    for (a_leg_id, _) in &orphans {
        assert!(spool.is_capturing(a_leg_id), "an orphan is still open");
    }
    // The orphan guard closes them; nothing is left mapped for any of them.
    assert!(wait_until(|| orphans.iter().all(|(a_leg, b_leg)| !spool
        .is_capturing(a_leg)
        && !spool.is_capturing(b_leg))));
    spool.flush();
    for index in 0..count {
        let spiral = format!("leak-spiral-{index}@example.test");
        assert!(!spool.is_capturing(&spiral), "both holds were released");
        assert_eq!(finished_for(&spiral).len(), 1);
        assert_eq!(
            finished_for(&format!("leak-done-{index}-a@example.test")).len(),
            1
        );
        assert_eq!(
            finished_for(&format!("leak-cancel-{index}-a@example.test")).len(),
            1
        );
        assert_eq!(
            finished_for(&format!("leak-orphan-{index}-a@example.test")).len(),
            1
        );
    }
    assert!(
        finished_for("leak-").iter().all(|path| path
            .extension()
            .is_some_and(|extension| extension == "pcap")),
        "no .part is left behind"
    );
}
