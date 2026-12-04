use std::time::Duration;

use serde_json::{json, Value};

use super::*;
use crate::app_client::ua::Endpoint;
use crate::rtpengine::test_native_engine::NativeTestEngine;
use crate::sip::builder::build_response_skeleton;
use crate::sip::message::{Method, SipMessage};
use siphon_rtp_proto::DataChannelCloseReason;

const RING_SDP: &str = concat!(
    "v=0\r\n",
    "o=- 1 3 IN IP4 127.0.0.1\r\n",
    "s=-\r\n",
    "t=0 0\r\n",
    "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n",
    "m=audio 9 UDP/TLS/RTP/SAVPF 0\r\n",
    "a=sendrecv\r\n",
);

const INACTIVE_SDP: &str = concat!(
    "v=0\r\n",
    "o=- 1 4 IN IP4 127.0.0.1\r\n",
    "s=-\r\n",
    "t=0 0\r\n",
    "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n",
    "m=audio 9 UDP/TLS/RTP/SAVPF 0\r\n",
    "a=inactive\r\n",
);

const ANSWER_SDP: &str = concat!(
    "v=0\r\n",
    "o=- 2 1 IN IP4 192.0.2.10\r\n",
    "s=-\r\n",
    "t=0 0\r\n",
    "m=audio 40000 UDP/TLS/RTP/SAVPF 0\r\n",
    "a=sendrecv\r\n",
);

const CONNECTION: ConnectionId = ConnectionId(7001);
const WAIT: Duration = Duration::from_secs(5);

fn setup() -> Setup {
    Setup {
        endpoint: Endpoint {
            domain: "app.example.invalid".to_owned(),
            sent_by: "192.0.2.1:9443".to_owned(),
        },
        identity: "h:aaaa".to_owned(),
        dialled: "+15550100".to_owned(),
        session_id: "h:aaaa|+15550100".to_owned(),
        data_call_id: "data-1".to_owned(),
        data_from_tag: "dtag-1".to_owned(),
        idle_timeout: Duration::from_secs(300),
        release_grace: Duration::from_secs(5),
    }
}

struct Rig {
    engine: NativeTestEngine,
    backend: Arc<MediaBackend>,
    channels: &'static AppChannels,
    connections: Arc<AppConnections>,
    inbound: flume::Receiver<InboundMessage>,
}

async fn rig() -> Rig {
    let engine = NativeTestEngine::start().await;
    engine.admit("data-1");
    let backend = engine.backend();
    let channels: &'static AppChannels = Box::leak(Box::default());
    let connections = Arc::new(AppConnections::default());
    let (inbound_tx, inbound) = flume::unbounded();
    start(
        setup(),
        Connection {
            connection_id: CONNECTION,
            remote_addr: "192.0.2.200:1".parse().expect("address"),
        },
        Context {
            backend: backend.clone(),
            inbound: inbound_tx,
            connections: connections.clone(),
            channels,
            local_addr: "192.0.2.1:9443".parse().expect("address"),
            data_flags: NgFlags::default(),
        },
    );
    Rig {
        engine,
        backend,
        channels,
        connections,
        inbound,
    }
}

fn event(kind: DataChannelEventKind) -> DataChannelEvent {
    DataChannelEvent {
        call_id: "data-1".to_owned(),
        from_tag: "dtag-1".to_owned(),
        label: "signaling".to_owned(),
        stream_id: 1,
        kind,
    }
}

fn app_says(rig: &Rig, message: Value) {
    assert!(rig.channels.deliver(event(DataChannelEventKind::Message {
        binary: false,
        payload: message.to_string().into_bytes(),
    })));
}

async fn to_siphon(rig: &Rig) -> SipMessage {
    let message = tokio::time::timeout(WAIT, rig.inbound.recv_async())
        .await
        .expect("in time")
        .expect("sent");
    assert_eq!(message.transport, Transport::App);
    assert_eq!(message.connection_id, CONNECTION);
    parse_sip_message_bytes(&message.data).expect("sip")
}

fn from_siphon(rig: &Rig, message: SipMessage, followups: Vec<SipMessage>) {
    let followups: Vec<Bytes> = followups
        .iter()
        .map(|message| Bytes::from(message.to_bytes()))
        .collect();
    assert!(rig.connections.deliver(OutboundMessage {
        connection_id: CONNECTION,
        transport: Transport::App,
        destination: "192.0.2.200:1".parse().expect("address"),
        data: Bytes::from(message.to_bytes()),
        source_local_addr: None,
        server_name: None,
        verify_server: None,
        followups: (!followups.is_empty()).then_some(followups),
        relayed: false,
    }));
}

/// The messages sent on the app's channel, once there are `count`.
async fn told_app(rig: &Rig, count: usize) -> Vec<Value> {
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let sent = rig.engine.commands("send_data_channel");
        if sent.len() >= count {
            return sent
                .iter()
                .map(|command| {
                    let detail = command.detail.clone().unwrap_or_default();
                    let (label, payload) = detail.split_once('\n').expect("label then payload");
                    assert_eq!(label, "signaling", "on the app's own channel");
                    serde_json::from_str(payload).expect("json")
                })
                .collect();
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the app was told {} of {count}",
            sent.len()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while !done() {
        assert!(tokio::time::Instant::now() < deadline, "{what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn response(invite: &SipMessage, status: u16, reason: &str) -> SipMessage {
    let mut response = build_response_skeleton(invite, status, reason);
    if status > 100 {
        let to = invite.headers.get("To").cloned().unwrap_or_default();
        response.headers.set("To", format!("{to};tag=b2b-1"));
    }
    response
}

fn success(invite: &SipMessage) -> SipMessage {
    let mut ok = response(invite, 200, "OK");
    ok.headers.set(
        "Contact",
        "<sip:b2b@192.0.2.1:9443;transport=app>".to_owned(),
    );
    ok.headers.set("Content-Type", "application/sdp".to_owned());
    ok.body = ANSWER_SDP.as_bytes().to_vec();
    ok.headers
        .set("Content-Length", ANSWER_SDP.len().to_string());
    ok
}

fn bye_from_siphon(invite: &SipMessage) -> SipMessage {
    let header = |name: &str| invite.headers.get(name).cloned().unwrap_or_default();
    let raw = format!(
        concat!(
            "BYE sip:h%3Aaaaa@192.0.2.1:9443;transport=app SIP/2.0\r\n",
            "Via: SIP/2.0/APP 192.0.2.1:9443;branch=z9hG4bKb2bbye1\r\n",
            "Max-Forwards: 70\r\n",
            "From: {to};tag=b2b-1\r\n",
            "To: {from}\r\n",
            "Call-ID: {call_id}\r\n",
            "CSeq: 7 BYE\r\n",
            "Content-Length: 0\r\n",
            "\r\n",
        ),
        to = header("To"),
        from = header("From"),
        call_id = header("Call-ID"),
    );
    parse_sip_message_bytes(raw.as_bytes()).expect("bye")
}

#[tokio::test]
async fn an_app_call_rides_the_app_transport_end_to_end_and_the_session_drains() {
    let rig = rig().await;
    rig.channels.deliver(event(DataChannelEventKind::Open {
        protocol: String::new(),
    }));

    // The app rings: the call is bound to the data call and placed as the app.
    app_says(
        &rig,
        json!({"msgType": "signaling", "payload": {"type": "offer", "sdp": RING_SDP, "callId": 41}}),
    );
    let invite = to_siphon(&rig).await;
    assert_eq!(invite.method(), Some(&Method::Invite));
    let phone_call_id = invite.headers.get("Call-ID").cloned().expect("call-id");
    assert_eq!(
        told_app(&rig, 1).await[0],
        json!({"msgType": "call", "action": "ack", "ackFor": "ring", "callId": 41})
    );
    match &*rig.backend {
        MediaBackend::SiphonRtp(set) => assert_eq!(set.app_calls(), 1, "bound before the INVITE"),
        _ => panic!("native backend"),
    }

    // siphon answers, the 200 riding as a follow-up of the 100.
    from_siphon(
        &rig,
        response(&invite, 100, "Trying"),
        vec![success(&invite)],
    );
    let ack = to_siphon(&rig).await;
    assert_eq!(ack.method(), Some(&Method::Ack));
    let told = told_app(&rig, 3).await;
    assert_eq!(told[1]["payload"]["type"], "answer");
    assert_eq!(told[1]["payload"]["sdp"], ANSWER_SDP);
    assert_eq!(told[2]["ackFor"], "answer");

    // The far party hangs up; the app is told, and the B2BUA deletes the
    // phone call, which releases the binding.
    from_siphon(&rig, bye_from_siphon(&invite), Vec::new());
    let ok = to_siphon(&rig).await;
    assert_eq!(ok.status_code(), Some(200));
    let told = told_app(&rig, 5).await;
    assert_eq!(told[3]["action"], "end");
    assert_eq!(told[4]["action"], "end-call");
    rig.engine.admit(&phone_call_id);
    rig.backend
        .delete(&phone_call_id, "b2b-1")
        .await
        .expect("deleted");

    // The app renegotiates its audio away; the data call answers it.
    app_says(
        &rig,
        json!({"msgType": "signaling", "action": "end-call", "payload": {"type": "offer", "sdp": INACTIVE_SDP}}),
    );
    let told = told_app(&rig, 6).await;
    assert_eq!(told[5]["action"], "end-call");
    assert_eq!(told[5]["payload"]["type"], "answer");
    let reoffers = rig.engine.commands("reoffer");
    assert_eq!(reoffers.len(), 1);
    assert_eq!(reoffers[0].call_id, "data-1");

    // The channel closes: the data call is deleted and nothing is left.
    rig.channels.deliver(event(DataChannelEventKind::Closed {
        reason: DataChannelCloseReason::Peer,
    }));
    until("the data call is deleted", || !rig.engine.holds("data-1")).await;
    until("the session is forgotten", || {
        rig.connections.is_empty() && rig.channels.is_empty()
    })
    .await;
}

#[tokio::test]
async fn a_message_for_a_session_that_has_ended_is_not_delivered() {
    let connections = AppConnections::default();
    let invite = parse_sip_message_bytes(
        concat!(
            "SIP/2.0 100 Trying\r\n",
            "Via: SIP/2.0/APP 192.0.2.1:9443;branch=z9hG4bK1\r\n",
            "From: <sip:a@app.example.invalid>;tag=1\r\n",
            "To: <sip:b@app.example.invalid>\r\n",
            "Call-ID: gone\r\n",
            "CSeq: 1 INVITE\r\n",
            "Content-Length: 0\r\n",
            "\r\n",
        )
        .as_bytes(),
    )
    .expect("sip");
    assert!(!connections.deliver(OutboundMessage {
        connection_id: CONNECTION,
        transport: Transport::App,
        destination: "192.0.2.200:1".parse().expect("address"),
        data: Bytes::from(invite.to_bytes()),
        source_local_addr: None,
        server_name: None,
        verify_server: None,
        followups: None,
        relayed: false,
    }));
}

#[tokio::test]
async fn an_idle_channel_is_closed_once_the_timeout_passes() {
    let engine = NativeTestEngine::start().await;
    engine.admit("data-1");
    let channels: &'static AppChannels = Box::leak(Box::default());
    let connections = Arc::new(AppConnections::default());
    let (inbound_tx, _inbound) = flume::unbounded();
    let mut setup = setup();
    setup.idle_timeout = Duration::from_millis(50);
    start(
        setup,
        Connection {
            connection_id: CONNECTION,
            remote_addr: "192.0.2.200:1".parse().expect("address"),
        },
        Context {
            backend: engine.backend(),
            inbound: inbound_tx,
            connections: connections.clone(),
            channels,
            local_addr: "192.0.2.1:9443".parse().expect("address"),
            data_flags: NgFlags::default(),
        },
    );
    until("the idle data call is deleted", || !engine.holds("data-1")).await;
    until("the session is forgotten", || {
        connections.is_empty() && channels.is_empty()
    })
    .await;
}

#[tokio::test]
async fn many_sessions_leave_nothing_behind() {
    let engine = NativeTestEngine::start().await;
    let backend = engine.backend();
    let channels: &'static AppChannels = Box::leak(Box::default());
    let connections = Arc::new(AppConnections::default());
    let (inbound_tx, _inbound) = flume::unbounded();
    for index in 0..50u64 {
        let mut setup = setup();
        setup.data_call_id = format!("data-{index}");
        engine.admit(&setup.data_call_id);
        start(
            setup,
            Connection {
                connection_id: ConnectionId(10_000 + index),
                remote_addr: "192.0.2.200:1".parse().expect("address"),
            },
            Context {
                backend: backend.clone(),
                inbound: inbound_tx.clone(),
                connections: connections.clone(),
                channels,
                local_addr: "192.0.2.1:9443".parse().expect("address"),
                data_flags: NgFlags::default(),
            },
        );
    }
    assert_eq!(connections.len(), 50);
    assert_eq!(channels.len(), 50);
    for index in 0..50u64 {
        channels.deliver(DataChannelEvent {
            call_id: format!("data-{index}"),
            ..event(DataChannelEventKind::Closed {
                reason: DataChannelCloseReason::AssociationLost,
            })
        });
    }
    until("every session is forgotten", || {
        connections.is_empty() && channels.is_empty()
    })
    .await;
    until("every data call is deleted", || engine.held_count() == 0).await;
}
