use std::time::Duration;

use serde_json::{json, Value};

use super::*;
use crate::app_client::front_door::{DoorInput, FrontDoor};
use crate::app_client::session::DeviceEvent;
use crate::app_client::ua::Endpoint;
use crate::rtpengine::test_native_engine::{NativeCommand, NativeTestEngine};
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
        max_session: Duration::from_secs(43_200),
        service_provider: None,
    }
}

/// The test clock, in ms since the epoch.
fn fixed_clock() -> u64 {
    1_764_600_000_000
}

/// A session context whose auth service is at `auth_url`.
fn context(
    backend: Arc<MediaBackend>,
    inbound: flume::Sender<InboundMessage>,
    connections: Arc<AppConnections>,
    channels: &'static AppChannels,
    auth_url: String,
) -> Context {
    Context {
        backend,
        inbound,
        connections,
        channels,
        local_addr: "192.0.2.1:9443".parse().expect("address"),
        data_flags: NgFlags::default(),
        auth: AuthClient::new(auth_url, Duration::from_secs(1), None).expect("client"),
        listener: Arc::from("apps"),
        clock: fixed_clock,
        front_door: None,
    }
}

/// An auth URL nothing listens on: a session that never rechecks.
const NO_AUTH: &str = "http://127.0.0.1:9/auth";

/// An auth service answering every recheck with `answer`, recording each.
async fn auth_service(answer: Value) -> (String, Arc<std::sync::Mutex<Vec<Value>>>) {
    let posted: Arc<std::sync::Mutex<Vec<Value>>> = Arc::default();
    let record = posted.clone();
    let service = axum::Router::new().route(
        "/auth",
        axum::routing::post(move |axum::Json(body): axum::Json<Value>| {
            let record = record.clone();
            let answer = answer.clone();
            async move {
                record.lock().expect("lock").push(body);
                axum::Json(answer)
            }
        }),
    );
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = socket.local_addr().expect("address");
    tokio::spawn(async move {
        axum::serve(socket, service).await.expect("serve");
    });
    (format!("http://{address}/auth"), posted)
}

struct Rig {
    engine: NativeTestEngine,
    backend: Arc<MediaBackend>,
    channels: &'static AppChannels,
    connections: Arc<AppConnections>,
    inbound: flume::Receiver<InboundMessage>,
}

async fn rig() -> Rig {
    rig_with(setup(), NO_AUTH.to_owned()).await
}

async fn rig_with(setup: Setup, auth_url: String) -> Rig {
    rig_at_door(setup, auth_url, None).await
}

async fn rig_at_door(setup: Setup, auth_url: String, front_door: Option<Arc<FrontDoor>>) -> Rig {
    let engine = NativeTestEngine::start().await;
    engine.admit(&setup.data_call_id);
    let backend = engine.backend();
    let channels: &'static AppChannels = Box::leak(Box::default());
    let connections = Arc::new(AppConnections::default());
    let (inbound_tx, inbound) = flume::unbounded();
    start(
        setup,
        Connection {
            connection_id: CONNECTION,
            remote_addr: "192.0.2.200:1".parse().expect("address"),
        },
        Context {
            front_door,
            ..context(
                backend.clone(),
                inbound_tx,
                connections.clone(),
                channels,
                auth_url,
            )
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
        context(
            engine.backend(),
            inbound_tx,
            connections.clone(),
            channels,
            NO_AUTH.to_owned(),
        ),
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
            context(
                backend.clone(),
                inbound_tx.clone(),
                connections.clone(),
                channels,
                NO_AUTH.to_owned(),
            ),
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

/// Ring, answer and hang up the app's first call, the phone call released
/// and the app's audio renegotiated away, as the app does after a call.
async fn first_call_done(rig: &Rig) {
    rig.channels.deliver(event(DataChannelEventKind::Open {
        protocol: String::new(),
    }));
    app_says(
        rig,
        json!({"msgType": "signaling", "payload": {"type": "offer", "sdp": RING_SDP, "callId": 41}}),
    );
    let invite = to_siphon(rig).await;
    let phone_call_id = invite.headers.get("Call-ID").cloned().expect("call-id");
    from_siphon(rig, success(&invite), Vec::new());
    assert_eq!(to_siphon(rig).await.method(), Some(&Method::Ack));
    from_siphon(rig, bye_from_siphon(&invite), Vec::new());
    assert_eq!(to_siphon(rig).await.status_code(), Some(200));
    told_app(rig, 5).await;
    rig.engine.admit(&phone_call_id);
    rig.backend
        .delete(&phone_call_id, "b2b-1")
        .await
        .expect("deleted");
    app_says(
        rig,
        json!({"msgType": "signaling", "action": "end-call", "payload": {"type": "offer", "sdp": INACTIVE_SDP}}),
    );
    assert_eq!(told_app(rig, 6).await[5]["payload"]["type"], "answer");
}

#[tokio::test]
async fn a_second_call_on_the_channel_is_placed_once_the_auth_service_allows_it() {
    let (auth_url, posted) = auth_service(json!({"ok": true})).await;
    let rig = rig_with(setup(), auth_url).await;
    first_call_done(&rig).await;
    app_says(
        &rig,
        json!({"msgType": "signaling", "payload": {"type": "offer", "sdp": RING_SDP, "callId": 42}}),
    );
    let invite = to_siphon(&rig).await;
    assert_eq!(invite.method(), Some(&Method::Invite));
    assert_eq!(
        posted.lock().expect("lock").clone(),
        vec![json!({
            "listener": "apps",
            "identity": "h:aaaa",
            "recheck": true,
            "received_at": fixed_clock(),
        })]
    );
    assert_eq!(told_app(&rig, 7).await[6]["ackFor"], "ring");
}

#[tokio::test]
async fn a_second_call_the_auth_service_refuses_with_close_ends_the_channel() {
    let (auth_url, _) =
        auth_service(json!({"ok": false, "status": "suspended", "close": true})).await;
    let rig = rig_with(setup(), auth_url).await;
    first_call_done(&rig).await;
    app_says(
        &rig,
        json!({"msgType": "signaling", "payload": {"type": "offer", "sdp": RING_SDP, "callId": 42}}),
    );
    let told = told_app(&rig, 8).await;
    assert_eq!(told[6]["reason"], "suspended");
    assert_eq!(told[7]["action"], "end-call");
    until("the data call is deleted", || !rig.engine.holds("data-1")).await;
    until("the session is forgotten", || rig.connections.is_empty()).await;
    assert!(rig.inbound.is_empty(), "no INVITE went");
}

#[tokio::test]
async fn revoking_an_identity_ends_its_sessions_and_no_other() {
    let engine = NativeTestEngine::start().await;
    let backend = engine.backend();
    let channels: &'static AppChannels = Box::leak(Box::default());
    let connections = Arc::new(AppConnections::default());
    let (inbound_tx, _inbound) = flume::unbounded();
    for (index, identity) in ["h:aaaa", "h:aaaa", "h:bbbb"].into_iter().enumerate() {
        let mut setup = setup();
        setup.identity = identity.to_owned();
        setup.data_call_id = format!("data-{index}");
        engine.admit(&setup.data_call_id);
        start(
            setup,
            Connection {
                connection_id: ConnectionId(20_000 + index as u64),
                remote_addr: "192.0.2.200:1".parse().expect("address"),
            },
            context(
                backend.clone(),
                inbound_tx.clone(),
                connections.clone(),
                channels,
                NO_AUTH.to_owned(),
            ),
        );
    }
    assert_eq!(connections.revoke("h:aaaa"), 2);
    until("the revoked data calls are deleted", || {
        !engine.holds("data-0") && !engine.holds("data-1")
    })
    .await;
    until("the revoked sessions are forgotten", || {
        connections.len() == 1
    })
    .await;
    assert!(engine.holds("data-2"), "another identity's session stays");
    assert_eq!(connections.revoke("h:cccc"), 0);
}

#[tokio::test]
async fn a_session_is_closed_at_its_maximum_age_however_busy() {
    let mut setup = setup();
    setup.max_session = Duration::from_millis(50);
    let rig = rig_with(setup, NO_AUTH.to_owned()).await;
    until("the aged data call is deleted", || {
        !rig.engine.holds("data-1")
    })
    .await;
    until("the session is forgotten", || {
        rig.connections.is_empty() && rig.channels.is_empty()
    })
    .await;
}

/// The engine's commands named `name` for the phone call, not the data call.
fn phone_commands(rig: &Rig, name: &str) -> Vec<NativeCommand> {
    rig.engine
        .commands(name)
        .into_iter()
        .filter(|command| command.call_id.starts_with("app-in-"))
        .collect()
}

async fn door_told(told: &flume::Receiver<DoorInput>) -> (String, ConnectionId, DeviceEvent) {
    match tokio::time::timeout(WAIT, told.recv_async())
        .await
        .expect("the front door is told in time")
        .expect("open")
    {
        DoorInput::Device {
            sip_call_id,
            device,
            event,
        } => (sip_call_id, device, event),
        other => panic!("a device event, not {other:?}"),
    }
}

#[tokio::test]
async fn a_rung_app_is_offered_the_call_as_the_far_side_and_its_answer_reaches_the_door() {
    let (door_inputs, told) = flume::unbounded();
    let door = Arc::new(FrontDoor::new(door_inputs));
    let rig = rig_at_door(setup(), NO_AUTH.to_owned(), Some(door)).await;
    const TOKEN: &str = "0f8e2c1a7b3d4e5f9a6b1c2d3e4f5a6b";

    // Rung before its channel is open: a woken app is.
    assert!(rig.connections.send(
        CONNECTION,
        Input::Rung {
            sip_call_id: "b2b-call-1".to_owned(),
            offer: ANSWER_SDP.to_owned(),
            call_token: TOKEN.to_owned(),
        },
    ));
    until("the engine is offered the call", || {
        phone_commands(&rig, "offer").len() == 1
    })
    .await;
    let offer = &phone_commands(&rig, "offer")[0];
    let association = offer.association.clone().expect("bound to the data call");
    assert_eq!(association.call_id, "data-1");
    assert_eq!(association.from_tag, "dtag-1");
    assert_eq!(association.side, siphon_rtp_proto::AssociationSide::Far);
    assert!(
        rig.engine.commands("send_data_channel").is_empty(),
        "the ring waits for the channel"
    );

    rig.channels.deliver(event(DataChannelEventKind::Open {
        protocol: String::new(),
    }));
    let ring = &told_app(&rig, 1).await[0];
    assert_eq!(ring["action"], "offer");
    assert_eq!(ring["callId"], TOKEN);
    assert_eq!(ring["payload"]["type"], "offer");
    assert!(ring["payload"]["sdp"]
        .as_str()
        .expect("sdp")
        .starts_with("v=0"));

    app_says(
        &rig,
        json!({"msgType": "signaling", "payload": {"type": "answer", "sdp": ANSWER_SDP}, "callId": TOKEN}),
    );
    let (sip_call_id, device, answered) = door_told(&told).await;
    assert_eq!((sip_call_id.as_str(), device), ("b2b-call-1", CONNECTION));
    let DeviceEvent::Answered { sdp } = answered else {
        panic!("answered, not {answered:?}");
    };
    assert!(sdp.starts_with("v=0"));
    let answer = &phone_commands(&rig, "answer")[0];
    assert_eq!(answer.call_id, offer.call_id);
    assert!(
        offer.from_tag.starts_with("sip-"),
        "offered as the caller's side"
    );
    assert!(
        answer
            .detail
            .as_deref()
            .is_some_and(|to_tag| to_tag.starts_with("app-")),
        "answered as the app's side: {:?}",
        answer.detail
    );
    assert_eq!(told_app(&rig, 2).await[1]["ackFor"], "answer");

    // The far party hangs up: the app is told and the phone call deleted,
    // which releases the binding.
    assert!(rig.connections.send(CONNECTION, Input::RungHungUp));
    let end = &told_app(&rig, 3).await[2];
    assert_eq!(end["action"], "end");
    until("the phone call is deleted", || {
        phone_commands(&rig, "delete").len() == 1
    })
    .await;
    match &*rig.backend {
        MediaBackend::SiphonRtp(set) => {
            until("the binding is released", || set.app_calls() == 0).await;
        }
        _ => panic!("native backend"),
    }
    assert!(told.is_empty(), "the door ended it, so it is not told back");
}
