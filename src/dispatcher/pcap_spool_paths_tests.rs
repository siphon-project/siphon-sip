//! Where the per-call pcap spool opens and closes on the paths a call takes
//! besides a plain INVITE from a script: the INVITE's receipt with the default
//! on, a call siphon places itself, and the legs a transfer creates.
//!
//! The spool is process-wide, so each test names its calls apart, and the ones
//! that switch `capture.pcap.default` on run one at a time.

use super::dialog_state_events_tests::invite_raw;
use super::dialog_state_transfer_tests::{establish_running, Established};
use super::originate_test_harness::drain;
use super::test_dispatcher::{test_dispatcher_with_script, TestDispatcher};
use super::transfer_route_tests::{accept_refer, replace_callee};
use super::*;
use crate::pcap_spool::test_support::{files_for, install_global, message_texts, DefaultOn};

const CALLER_ADDRESS: &str = "192.0.2.10:5060";

fn script_running(routing: &str) -> String {
    format!(
        concat!(
            "from siphon import b2bua\n",
            "\n",
            "@b2bua.on_invite\n",
            "def on_invite(call):\n",
            "{routing}\n",
        ),
        routing = routing
    )
}

/// An INVITE arriving off the wire, through the receipt path.
fn arrives(state: &Arc<DispatcherState>, call_id: &str) {
    let raw = invite_raw(
        CALLER_ADDRESS,
        call_id,
        "<sip:alice@example.com>;tag=a-tag",
        "sip:bob@example.com",
    );
    let inbound = InboundMessage {
        client_transport: None,
        connection_id: ConnectionId::default(),
        transport: Transport::Udp,
        local_addr: state.local_addr,
        remote_addr: CALLER_ADDRESS.parse().expect("a literal address"),
        data: Bytes::from(raw),
    };
    tokio::task::block_in_place(|| super::inbound::handle_inbound(inbound, state));
}

fn dispatcher_running(routing: &str) -> (Arc<DispatcherState>, TestDispatcher) {
    dispatcher_tuned(routing, |_| {})
}

fn dispatcher_tuned(
    routing: &str,
    tune: impl FnOnce(&mut DispatcherState),
) -> (Arc<DispatcherState>, TestDispatcher) {
    let mut dispatcher = test_dispatcher_with_script(&script_running(routing));
    let mut state = std::mem::replace(&mut dispatcher.state, test_dispatcher_with_script("").state);
    tune(&mut state);
    (Arc::new(state), dispatcher)
}

/// [`arrives`] for an INVITE that queued `waited` before a worker took it.
fn arrives_after(state: &Arc<DispatcherState>, call_id: &str, waited: std::time::Duration) {
    let raw = invite_raw(
        CALLER_ADDRESS,
        call_id,
        "<sip:alice@example.com>;tag=a-tag",
        "sip:bob@example.com",
    );
    let inbound = InboundMessage {
        client_transport: None,
        connection_id: ConnectionId::default(),
        transport: Transport::Udp,
        local_addr: state.local_addr,
        remote_addr: CALLER_ADDRESS.parse().expect("a literal address"),
        data: Bytes::from(raw),
    };
    tokio::task::block_in_place(|| {
        super::inbound::handle_inbound_after_queue(inbound, waited, state)
    });
}

fn lines(path: &std::path::Path) -> Vec<String> {
    message_texts(path)
        .iter()
        .map(|text| text.lines().next().unwrap_or_default().to_string())
        .collect()
}

/// With the default on the INVITE is captured from its receipt, so what siphon
/// sends the caller is in the file with it, in order.
#[tokio::test(flavor = "multi_thread")]
async fn an_invite_received_with_the_default_on_is_captured_from_its_receipt() {
    let guard = DefaultOn::switch(true);
    let spool = install_global();
    let call_id = "receipt-default-on@192.0.2.10";
    let (state, dispatcher) = dispatcher_running("    call.reject(486, \"Busy Here\")");
    arrives(&state, call_id);
    spool.flush();
    let _ = drain(&dispatcher.udp);
    // Ended by the call's removal, or at the latest by the answer siphon sent.
    crate::pcap_spool::end_call(call_id);
    spool.flush();
    drop(guard);

    let files = files_for(call_id);
    assert_eq!(files.len(), 1, "{files:?}");
    let written = lines(&files[0]);
    assert!(
        written[0].starts_with("INVITE "),
        "the INVITE is first, once: {written:?}"
    );
    assert_eq!(
        written
            .iter()
            .filter(|line| line.starts_with("INVITE "))
            .count(),
        1,
        "{written:?}"
    );
    assert_eq!(
        written.get(1).map(String::as_str),
        Some("SIP/2.0 100 Trying"),
        "the 100 siphon sent before the script ran is second: {written:?}"
    );
    assert!(
        written.iter().any(|line| line.starts_with("SIP/2.0 486")),
        "what siphon answered is in the file: {written:?}"
    );
}

/// A script that says no discards the capture the receipt opened: no file, no
/// mapping, nothing left open.
#[tokio::test(flavor = "multi_thread")]
async fn a_script_declining_discards_the_capture_the_receipt_opened() {
    let guard = DefaultOn::switch(true);
    let spool = install_global();
    let call_id = "receipt-declined@192.0.2.10";
    let (state, dispatcher) =
        dispatcher_running("    call.capture(False)\n    call.reject(486, \"Busy Here\")");
    arrives(&state, call_id);
    spool.flush();
    let _ = drain(&dispatcher.udp);
    drop(guard);
    assert!(!spool.is_capturing(call_id));
    assert!(files_for(call_id).is_empty(), "{:?}", files_for(call_id));
}

/// With the default off nothing opens on receipt, and a script that says yes
/// captures from its decision on, the held INVITE first.
#[tokio::test(flavor = "multi_thread")]
async fn with_the_default_off_the_script_enables_the_capture_after_its_handler() {
    let _guard = DefaultOn::switch(false);
    let spool = install_global();
    let call_id = "receipt-default-off@192.0.2.10";
    let (state, dispatcher) =
        dispatcher_running("    call.capture(True)\n    call.reject(486, \"Busy Here\")");
    arrives(&state, call_id);
    spool.flush();
    let _ = drain(&dispatcher.udp);
    crate::pcap_spool::end_call(call_id);
    spool.flush();
    let files = files_for(call_id);
    assert_eq!(files.len(), 1, "{files:?}");
    assert!(lines(&files[0])[0].starts_with("INVITE "));
}

fn originate_to(state: &DispatcherState, target: &str) -> PreparedOriginate {
    let params = OriginateParams {
        to: target.to_string(),
        to_display: None,
        from: Some("sip:1000@siphon.example.com".to_string()),
        from_display: None,
        next_hop: None,
        p_asserted_identity: None,
        privacy: None,
        headers: Vec::new(),
        timeout_secs: 30,
        media: OriginateMedia::Offer {
            body: concat!(
                "v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\n",
                "t=0 0\r\nm=audio 40000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"
            )
            .as_bytes()
            .to_vec(),
            content_type: "application/sdp".to_string(),
        },
        session_timer: None,
    };
    prepare_originate(state, params).expect("the originate stages")
}

/// A call siphon places has no script: the configured default decides, from the
/// INVITE it sends, and the call's removal ends the capture.
#[tokio::test(flavor = "multi_thread")]
async fn an_originated_call_is_captured_with_the_default_on_and_closes_with_the_call() {
    let guard = DefaultOn::switch(true);
    let spool = install_global();
    let dispatcher = test_dispatcher_with_script("");
    let prepared = originate_to(&dispatcher.state, "sip:2001@198.51.100.31:5060");
    assert!(dial_originate(&dispatcher.state, &prepared));
    spool.flush();
    assert!(spool.is_capturing(&prepared.sip_call_id));
    dispatcher
        .state
        .call_actors
        .remove_call(&prepared.internal_call_id);
    spool.flush();
    drop(guard);

    assert!(
        !spool.is_capturing(&prepared.sip_call_id),
        "closed with the call"
    );
    let files = files_for(&prepared.sip_call_id);
    assert_eq!(files.len(), 1, "{files:?}");
    assert!(files[0]
        .extension()
        .is_some_and(|extension| extension == "pcap"));
    let written = message_texts(&files[0]);
    assert_eq!(written.len(), 1, "the INVITE siphon sent: {written:?}");
    assert!(written[0].starts_with("INVITE sip:2001@198.51.100.31:5060"));
    assert!(written[0].contains(&format!("Call-ID: {}", prepared.sip_call_id)));
}

/// With the default off an originated call is not captured.
#[tokio::test(flavor = "multi_thread")]
async fn an_originated_call_is_not_captured_with_the_default_off() {
    let _guard = DefaultOn::switch(false);
    let spool = install_global();
    let dispatcher = test_dispatcher_with_script("");
    let prepared = originate_to(&dispatcher.state, "sip:2002@198.51.100.32:5060");
    assert!(dial_originate(&dispatcher.state, &prepared));
    spool.flush();
    assert!(!spool.is_capturing(&prepared.sip_call_id));
    dispatcher
        .state
        .call_actors
        .remove_call(&prepared.internal_call_id);
    spool.flush();
    assert!(files_for(&prepared.sip_call_id).is_empty());
}

/// A call whose script asked for the capture, in its dialled and its
/// transferred legs: each new leg is captured in a file of its own, as a leg
/// of the call.
fn captured_call(prefix: u32) -> Established {
    install_global();
    establish_running(
        prefix,
        &script_running("    call.capture(True)\n    call.dial(str(call.ruri))\n"),
    )
}

fn leg_call_id(sent: &super::dialog_state_events_tests::Sent) -> String {
    sent.message
        .headers
        .call_id()
        .cloned()
        .expect("the INVITE has a Call-ID")
}

fn assert_joins_the_calls_capture(verb: &str, call: &Established, new_leg: &str) {
    let spool = install_global();
    spool.flush();
    let a_leg = &call.a_call_id;
    let call_capture = spool
        .capture_of(a_leg)
        .unwrap_or_else(|| panic!("{verb}: the call is captured"));
    let leg_capture = spool
        .capture_of(new_leg)
        .unwrap_or_else(|| panic!("{verb}: the new leg {new_leg} is in the capture"));
    assert!(!Arc::ptr_eq(&call_capture, &leg_capture), "{verb}");
    assert_eq!(
        call_capture.group_key(),
        leg_capture.group_key(),
        "{verb}: one call"
    );

    // Closes on the call's removal, the new leg's INVITE in the file of its own.
    call.dispatcher
        .state
        .call_actors
        .remove_call(&call.call_id());
    spool.flush();
    assert!(!spool.is_capturing(a_leg), "{verb}");
    assert!(!spool.is_capturing(new_leg), "{verb}");
    let files = files_for(a_leg);
    assert_eq!(files.len(), 1, "{verb}: {files:?}");
    assert!(
        message_texts(&files[0])
            .iter()
            .any(|text| text.contains(&format!("Call-ID: {a_leg}"))),
        "{verb}: the caller's own messages are in the A-leg's file"
    );
    let leg_files = files_for(new_leg);
    assert_eq!(leg_files.len(), 1, "{verb}: {leg_files:?}");
    let written = message_texts(&leg_files[0]);
    assert!(
        written.iter().any(
            |text| text.starts_with("INVITE ") && text.contains(&format!("Call-ID: {new_leg}"))
        ),
        "{verb}: the new leg's INVITE is in its own file"
    );
    assert!(
        written
            .iter()
            .all(|text| !text.contains(&format!("Call-ID: {a_leg}"))),
        "{verb}: and nothing of the caller's dialog"
    );
}

/// `replace_peer` dials a new leg on the call.
#[tokio::test(flavor = "multi_thread")]
async fn a_leg_dialled_by_replace_peer_joins_the_calls_capture_and_closes_with_it() {
    let call = captured_call(8100);
    let sent = replace_callee(&call, &ReplacementDial::default(), None);
    assert_joins_the_calls_capture("replace_peer", &call, &leg_call_id(&sent));
}

/// A REFER accepted in mode `terminate` dials the Refer-To as a new leg.
#[tokio::test(flavor = "multi_thread")]
async fn a_leg_dialled_for_a_terminated_refer_joins_the_calls_capture_and_closes_with_it() {
    let call = captured_call(8160);
    let sent = accept_refer(&call, &ReplacementDial::default(), None);
    assert_joins_the_calls_capture("accept_refer", &call, &leg_call_id(&sent));
}

/// With nothing asked for, the same transfer leaves no capture behind.
#[tokio::test(flavor = "multi_thread")]
async fn a_transfer_on_an_uncaptured_call_captures_nothing() {
    let _guard = DefaultOn::switch(false);
    install_global();
    let call = establish_running(8220, &script_running("    call.dial(str(call.ruri))\n"));
    let sent = replace_callee(&call, &ReplacementDial::default(), None);
    assert!(!install_global().is_capturing(&call.a_call_id));
    assert!(!install_global().is_capturing(&leg_call_id(&sent)));
}

/// A node that is draining answers a new INVITE 503 before any script: with the
/// default on that leaves no capture, for any number of them.
#[tokio::test(flavor = "multi_thread")]
async fn invites_refused_while_draining_leave_no_capture() {
    let _guard = DefaultOn::switch(true);
    let spool = install_global();
    let (state, dispatcher) = dispatcher_running("    call.reject(486, \"Busy Here\")");
    state
        .is_draining
        .is_draining
        .store(true, std::sync::atomic::Ordering::Relaxed);
    for index in 0..25 {
        arrives(&state, &format!("drain-refused-{index}@192.0.2.10"));
    }
    spool.flush();
    let sent = drain(&dispatcher.udp);
    assert_eq!(sent.len(), 25, "each refused once");
    assert!(sent
        .iter()
        .all(|frame| frame.message.status_code() == Some(503)));
    for index in 0..25 {
        let call_id = format!("drain-refused-{index}@192.0.2.10");
        assert!(!spool.is_capturing(&call_id));
        assert!(files_for(&call_id).is_empty(), "{call_id}");
    }
}

/// An INVITE that queued past the age budget is shed with a 503 before any
/// script: no capture either.
#[tokio::test(flavor = "multi_thread")]
async fn invites_shed_for_age_leave_no_capture() {
    let _guard = DefaultOn::switch(true);
    let spool = install_global();
    let (state, dispatcher) = dispatcher_tuned("    call.reject(486, \"Busy Here\")", |state| {
        state.stale_request_budget = std::time::Duration::from_millis(1);
    });
    for index in 0..25 {
        arrives_after(
            &state,
            &format!("stale-refused-{index}@192.0.2.10"),
            std::time::Duration::from_secs(5),
        );
    }
    spool.flush();
    let sent = drain(&dispatcher.udp);
    assert!(!sent.is_empty());
    assert!(sent
        .iter()
        .all(|frame| frame.message.status_code() == Some(503)));
    for index in 0..25 {
        let call_id = format!("stale-refused-{index}@192.0.2.10");
        assert!(!spool.is_capturing(&call_id));
        assert!(files_for(&call_id).is_empty(), "{call_id}");
    }
}

fn proxy_script(body: &str) -> String {
    format!(
        concat!(
            "from siphon import proxy\n",
            "\n",
            "@proxy.on_request(\"INVITE\")\n",
            "def route(request):\n",
            "{body}\n",
        ),
        body = body
    )
}

fn proxy_node(body: &str) -> (Arc<DispatcherState>, TestDispatcher) {
    let mut dispatcher = test_dispatcher_with_script(&proxy_script(body));
    let state = std::mem::replace(&mut dispatcher.state, test_dispatcher_with_script("").state);
    (Arc::new(state), dispatcher)
}

/// The proxy path opens at the script too: the answer the script gives is in
/// the file behind the INVITE, and `request.capture(False)` removes it.
#[tokio::test(flavor = "multi_thread")]
async fn a_proxied_invite_is_captured_from_its_receipt_and_the_script_can_decline() {
    let _guard = DefaultOn::switch(true);
    let spool = install_global();
    let (state, dispatcher) = proxy_node("    request.reply(486, \"Busy Here\")");
    let kept = "proxy-receipt-kept@192.0.2.10";
    arrives(&state, kept);
    spool.flush();
    let _ = drain(&dispatcher.udp);
    let files = files_for(kept);
    assert_eq!(files.len(), 1, "{files:?}");
    let written = lines(&files[0]);
    assert!(written[0].starts_with("INVITE "), "{written:?}");
    assert!(
        written.iter().any(|line| line.starts_with("SIP/2.0 486")),
        "{written:?}"
    );

    let (state, dispatcher) =
        proxy_node("    request.capture(False)\n    request.reply(486, \"Busy Here\")");
    let declined = "proxy-receipt-declined@192.0.2.10";
    arrives(&state, declined);
    spool.flush();
    let _ = drain(&dispatcher.udp);
    assert!(!spool.is_capturing(declined));
    assert!(files_for(declined).is_empty());
}

/// A proxied INVITE refused ahead of the script (Max-Forwards 0, 483) opens
/// nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_proxied_invite_refused_ahead_of_its_script_leaves_no_capture() {
    let _guard = DefaultOn::switch(true);
    let spool = install_global();
    let (state, dispatcher) = proxy_node("    request.reply(486, \"Busy Here\")");
    for index in 0..25 {
        let call_id = format!("proxy-483-{index}@192.0.2.10");
        let raw = invite_raw(
            CALLER_ADDRESS,
            &call_id,
            "<sip:alice@example.com>;tag=a-tag",
            "sip:bob@example.com",
        )
        .replace("Max-Forwards: 70", "Max-Forwards: 0");
        let inbound = InboundMessage {
            client_transport: None,
            connection_id: ConnectionId::default(),
            transport: Transport::Udp,
            local_addr: state.local_addr,
            remote_addr: CALLER_ADDRESS.parse().expect("a literal address"),
            data: Bytes::from(raw),
        };
        tokio::task::block_in_place(|| super::inbound::handle_inbound(inbound, &state));
    }
    spool.flush();
    let sent = drain(&dispatcher.udp);
    assert!(sent
        .iter()
        .any(|frame| frame.message.status_code() == Some(483)));
    for index in 0..25 {
        let call_id = format!("proxy-483-{index}@192.0.2.10");
        assert!(!spool.is_capturing(&call_id));
        assert!(files_for(&call_id).is_empty(), "{call_id}");
    }
}

/// A capture opened on receipt is of the kind of call that received the INVITE
/// from the start: the offer a handler makes before it returns reads its
/// coverage from that, not from the mode the capture takes at confirmation.
#[tokio::test(flavor = "multi_thread")]
async fn a_capture_opened_on_receipt_is_of_the_kind_of_call_that_received_the_invite() {
    use crate::pcap_spool::CaptureMode;
    use siphon_rtp_proto::CaptureCoverage;
    let guard = DefaultOn::switch(true);
    let spool = install_global();
    let (state, _dispatcher) = dispatcher_running("    call.reject(486, \"Busy Here\")");
    for (mode, call_id, expected) in [
        (
            CaptureMode::B2bua,
            "receipt-mode-b2bua@192.0.2.10",
            CaptureCoverage::Leg,
        ),
        (
            CaptureMode::Proxy,
            "receipt-mode-proxy@192.0.2.10",
            CaptureCoverage::Call,
        ),
    ] {
        let raw = invite_raw(
            CALLER_ADDRESS,
            call_id,
            "<sip:alice@example.com>;tag=a-tag",
            "sip:bob@example.com",
        );
        let message = parse_sip_message_bytes(raw.as_bytes()).expect("the INVITE parses");
        let inbound = InboundMessage {
            client_transport: None,
            connection_id: ConnectionId::default(),
            transport: Transport::Udp,
            local_addr: state.local_addr,
            remote_addr: CALLER_ADDRESS.parse().expect("a literal address"),
            data: Bytes::from(raw),
        };
        super::b2bua::open_on_receipt(mode, &inbound, &message);
        let call = spool.capture_of(call_id).expect("opened on receipt");
        assert!(spool.is_provisional(call_id));
        assert_eq!(call.mode(), mode, "{call_id}");
        spool.start_media(&call, Default::default());
        assert_eq!(
            call.media_request().expect("a request").coverage,
            expected,
            "{call_id}: what an offer made in the handler asks of the engine"
        );
        spool.discard(call_id);
    }
    spool.flush();
    drop(guard);
}
