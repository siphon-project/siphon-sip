//! An app client's call, end to end, through the parts a deployment runs: the
//! app's ring on its data channel, the app-client session's UA, the in-process
//! app transport, the dispatcher's B2BUA with `control.inbound`, and a
//! controller on the control plane. Nothing in between is stubbed: the INVITE
//! the session builds is what the dispatcher parses, the controller's verbs go
//! through the frame processing and the SIP adapter, and what siphon sends the
//! app comes back over the router's app lane to the session.
//!
//! Run in a process of its own: the controller's verbs reach the dispatcher
//! through the process-wide control bus, call store and B2BUA handle.

use std::time::Duration;

use serde_json::{json, Value};

use super::test_dispatcher::{test_dispatcher_with_app_lane, TestDispatcher};
use super::*;
use crate::app_client::channels::AppChannels;
use crate::app_client::driver::{self, AppConnections, Connection, Context};
use crate::app_client::session::Setup;
use crate::app_client::ua::Endpoint;
use crate::control::{ConnHandle, ControlAdapter, ControlBus, OutboundFrame, SlowConsumerPolicy};
use crate::rtpengine::data_channel::{DataChannelEvent, DataChannelEventKind};
use crate::rtpengine::test_native_engine::NativeTestEngine;

const NAME: &str = "dispatcher::app_client_control_tests::an_app_call_reaches_the_controller_with_the_apps_identity_and_hangs_up_both_ways";
const APP: &str = "pbx";
const IDENTITY: &str = "h:aaaa";
const DIALLED: &str = "+15550100";
const DOMAIN: &str = "app.example.invalid";
const CONNECTION: ConnectionId = ConnectionId(7_001);
const DATA_CALL: &str = "app-dc-1";
const WAIT: Duration = Duration::from_secs(10);

const RING_SDP: &str = concat!(
    "v=0\r\n",
    "o=- 1 3 IN IP4 127.0.0.1\r\n",
    "s=-\r\n",
    "t=0 0\r\n",
    "m=audio 9 UDP/TLS/RTP/SAVPF 0\r\n",
    "c=IN IP4 0.0.0.0\r\n",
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

const CONTROLLER_SDP: &str = concat!(
    "v=0\r\n",
    "o=- 2 1 IN IP4 192.0.2.10\r\n",
    "s=-\r\n",
    "t=0 0\r\n",
    "m=audio 40000 RTP/AVP 0\r\n",
    "c=IN IP4 192.0.2.10\r\n",
    "a=sendrecv\r\n",
);

#[test]
fn an_app_call_reaches_the_controller_with_the_apps_identity_and_hangs_up_both_ways() {
    super::own_process_test::run_in_own_process(NAME, Duration::from_secs(90), scenario);
}

/// What the test sees of the app side: the session's channel and engine.
struct App {
    engine: NativeTestEngine,
    channels: &'static AppChannels,
    /// `(transport, connection)` of every message siphon put on the app lane.
    lane: Arc<std::sync::Mutex<Vec<(Transport, ConnectionId)>>>,
}

impl App {
    fn says(&self, message: Value) {
        assert!(self.channels.deliver(DataChannelEvent {
            call_id: DATA_CALL.to_owned(),
            from_tag: "dtag-1".to_owned(),
            label: "signaling".to_owned(),
            stream_id: 1,
            kind: DataChannelEventKind::Message {
                binary: false,
                payload: message.to_string().into_bytes(),
            },
        }));
    }

    /// Everything the app has been told on its channel, once there are `count`.
    async fn told(&self, count: usize) -> Vec<Value> {
        let deadline = tokio::time::Instant::now() + WAIT;
        loop {
            let sent = self.engine.commands("send_data_channel");
            if sent.len() >= count {
                return sent
                    .iter()
                    .map(|command| {
                        let detail = command.detail.clone().unwrap_or_default();
                        let (_, payload) = detail.split_once('\n').expect("label then payload");
                        serde_json::from_str(payload).expect("json")
                    })
                    .collect();
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the app was told {} of {count}: {sent:?}",
                sent.len()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

/// The controller's connection and the bus it is on.
struct Controller {
    bus: Arc<ControlBus>,
    connection: Arc<ConnHandle>,
    /// Events read with a reply, kept for the next look.
    events: std::collections::VecDeque<crate::control::EventFrame>,
}

impl Controller {
    /// The next event named `name`, skipping others.
    async fn event(&mut self, name: &str) -> crate::control::EventFrame {
        let deadline = tokio::time::Instant::now() + WAIT;
        loop {
            while let Some(event) = self.events.pop_front() {
                if event.event == name {
                    return event;
                }
            }
            let frames = tokio::time::timeout_at(deadline, self.connection.events.recv_many())
                .await
                .unwrap_or_else(|_| panic!("no {name} in time"));
            for frame in frames {
                if let OutboundFrame::Event(event) = frame {
                    self.events.push_back(event);
                }
            }
        }
    }

    /// Send `verb` on `channel` and return the reply.
    async fn command(&mut self, verb: &str, channel: &str, args: Value) -> Value {
        let frame = json!({
            "id": format!("c-{verb}"),
            "type": "command",
            "module": "sip",
            "verb": verb,
            "target": {"channel": channel},
            "args": args,
        });
        let mut said_hello = true;
        assert!(
            crate::control::listener::process_text(
                &frame.to_string(),
                &mut said_hello,
                &self.connection,
                &self.bus,
            )
            .await
        );
        let deadline = tokio::time::Instant::now() + WAIT;
        loop {
            let frames = tokio::time::timeout_at(deadline, self.connection.events.recv_many())
                .await
                .unwrap_or_else(|_| panic!("no reply to {verb}"));
            let mut reply = None;
            for frame in frames {
                match frame {
                    OutboundFrame::Reply(frame) => {
                        reply = serde_json::to_value(frame).ok();
                    }
                    OutboundFrame::Event(event) => self.events.push_back(event),
                }
            }
            if let Some(reply) = reply {
                return reply;
            }
        }
    }
}

fn controller() -> Controller {
    let (command_tx, command_rx) = flume::unbounded();
    let bus = ControlBus::new(
        command_tx,
        vec![crate::config::ControlAppConfig {
            name: APP.to_owned(),
            token: "token".to_owned(),
            ..Default::default()
        }],
        64,
        SlowConsumerPolicy::DropOldest,
        10,
        3_000,
    );
    assert!(
        ControlBus::install(Arc::clone(&bus)).is_ok(),
        "the only bus in this process"
    );
    let mut adapters: std::collections::HashMap<String, Arc<dyn ControlAdapter>> =
        std::collections::HashMap::new();
    adapters.insert(
        "sip".to_owned(),
        Arc::new(crate::control::sip_adapter::SipControlAdapter::new()),
    );
    tokio::spawn(crate::control::run_consumer(
        Arc::clone(&bus),
        Arc::new(adapters),
        command_rx,
    ));
    let connection = bus.register_connection(APP);
    Controller {
        bus,
        connection,
        events: std::collections::VecDeque::new(),
    }
}

/// An auth service that allows every recheck.
async fn auth_allowing() -> String {
    let service = axum::Router::new().route(
        "/auth",
        axum::routing::post(|| async { axum::Json(json!({"ok": true})) }),
    );
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = socket.local_addr().expect("address");
    tokio::spawn(async move {
        axum::serve(socket, service).await.expect("serve");
    });
    format!("http://{address}/auth")
}

fn now_ms() -> u64 {
    1_764_600_000_000
}

/// Start the app's session on `state`, wired as `app_client::start` wires it:
/// its SIP into the dispatcher, the app lane back to it.
async fn app_session(state: &Arc<DispatcherState>, lane: flume::Receiver<OutboundMessage>) -> App {
    let engine = NativeTestEngine::start().await;
    engine.admit(DATA_CALL);
    let channels: &'static AppChannels = Box::leak(Box::default());
    let connections = Arc::new(AppConnections::default());

    // The app lane, recording what reached it before the session gets it.
    let seen: Arc<std::sync::Mutex<Vec<(Transport, ConnectionId)>>> = Arc::default();
    let (to_sessions, from_lane) = flume::unbounded();
    driver::spawn_distributor(from_lane, Arc::clone(&connections));
    let record = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok(message) = lane.recv_async().await {
            record
                .lock()
                .expect("lock")
                .push((message.transport, message.connection_id));
            let _ = to_sessions.send(message);
        }
    });

    // The session's SIP, into the dispatcher in order.
    let (inbound_tx, inbound_rx) = flume::unbounded::<InboundMessage>();
    let dispatcher = Arc::clone(state);
    tokio::spawn(async move {
        while let Ok(message) = inbound_rx.recv_async().await {
            let dispatcher = Arc::clone(&dispatcher);
            let _ = tokio::task::spawn_blocking(move || {
                super::inbound::handle_inbound(message, &dispatcher)
            })
            .await;
        }
    });

    let auth = crate::app_client::auth::AuthClient::new(
        auth_allowing().await,
        Duration::from_secs(2),
        None,
    )
    .expect("auth client");
    let app_listener: SocketAddr = "192.0.2.1:9443".parse().expect("address");
    driver::start(
        Setup {
            endpoint: Endpoint {
                domain: DOMAIN.to_owned(),
                sent_by: app_listener.to_string(),
            },
            identity: IDENTITY.to_owned(),
            dialled: DIALLED.to_owned(),
            session_id: format!("{DIALLED}|{IDENTITY}"),
            data_call_id: DATA_CALL.to_owned(),
            data_from_tag: "dtag-1".to_owned(),
            idle_timeout: Duration::from_secs(300),
            // No media engine behind the dispatcher deletes the phone call, so
            // its release is the grace timer's.
            release_grace: Duration::from_millis(200),
            max_session: Duration::from_secs(3_600),
            service_provider: None,
        },
        Connection {
            connection_id: CONNECTION,
            remote_addr: "127.0.0.1:8025".parse().expect("address"),
        },
        Context {
            backend: engine.backend(),
            inbound: inbound_tx,
            connections,
            channels,
            local_addr: app_listener,
            data_flags: crate::rtpengine::profile::NgFlags::default(),
            auth,
            listener: Arc::from("apps"),
            clock: now_ms,
            front_door: None,
        },
    );
    channels.deliver(DataChannelEvent {
        call_id: DATA_CALL.to_owned(),
        from_tag: "dtag-1".to_owned(),
        label: "signaling".to_owned(),
        stream_id: 1,
        kind: DataChannelEventKind::Open {
            protocol: String::new(),
        },
    });
    App {
        engine,
        channels,
        lane: seen,
    }
}

fn header<'a>(event: &'a crate::control::EventFrame, name: &str) -> Option<&'a str> {
    event.payload["invite"]["headers"]
        .as_array()?
        .iter()
        .find(|pair| {
            pair[0]
                .as_str()
                .is_some_and(|key| key.eq_ignore_ascii_case(name))
        })
        .and_then(|pair| pair[1].as_str())
}

/// The app rings with `call_id`; the controller gets the call and answers it.
/// Returns the controller's channel and the call's SIP Call-ID.
async fn ring_and_answer(
    app: &App,
    controller: &mut Controller,
    call_id: u64,
    told_before: usize,
) -> (String, String) {
    app.says(json!({"msgType": "signaling", "payload": {"type": "offer", "sdp": RING_SDP, "callId": call_id}}));

    let start = controller.event("StasisStart").await;
    let expected = format!(
        "<sip:{}@{DOMAIN}>",
        crate::app_client::ua::escape_user(IDENTITY)
    );
    assert_eq!(
        header(&start, "P-Asserted-Identity"),
        Some(expected.as_str()),
        "the controller is told who the app is: {}",
        start.payload
    );
    assert!(
        header(&start, "From").is_some_and(|from| from.starts_with(expected.as_str())),
        "{}",
        start.payload
    );
    assert_eq!(start.payload["transport"], "app", "{}", start.payload);
    let channel = start.channel.clone().expect("a channel");
    let sip_call_id = start.sip_call_id.clone().expect("a Call-ID");

    let reply = controller
        .command(
            "answer",
            &channel,
            json!({"code": 200, "body": CONTROLLER_SDP, "content_type": "application/sdp"}),
        )
        .await;
    assert_eq!(reply["status"], "ok", "{reply}");

    // ack ring, the answer, ack answer.
    let told = app.told(told_before + 3).await;
    assert_eq!(told[told_before]["ackFor"], "ring", "{told:?}");
    assert_eq!(told[told_before + 1]["payload"]["type"], "answer");
    assert_eq!(told[told_before + 1]["payload"]["sdp"], CONTROLLER_SDP);
    assert_eq!(told[told_before + 1]["callId"], call_id);
    assert_eq!(told[told_before + 2]["ackFor"], "answer");
    (channel, sip_call_id)
}

fn scenario() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("a runtime");
    runtime.block_on(async {
        let (TestDispatcher { mut state, .. }, lane) = test_dispatcher_with_app_lane();
        state.control_inbound = Some(crate::config::ControlInboundConfig {
            app: APP.to_owned(),
            ..Default::default()
        });
        let state = Arc::new(state);
        install_charging_hooks(&state);
        crate::b2bua::actor::set_global_call_store(Arc::clone(&state.call_actors));
        let mut controller = controller();
        let app = app_session(&state, lane).await;

        // The app calls; the controller answers, then hangs up.
        let (channel, sip_call_id) = ring_and_answer(&app, &mut controller, 41, 0).await;
        let reply = controller.command("hangup", &channel, json!({})).await;
        assert_eq!(reply["status"], "ok", "{reply}");
        let told = app.told(5).await;
        assert_eq!(
            told[3],
            json!({"msgType": "call", "action": "end", "reason": "hangup", "callId": 41}),
            "the app hears the controller's BYE"
        );
        assert_eq!(told[4]["action"], "end-call");
        let end = controller.event("StasisEnd").await;
        assert_eq!(end.sip_call_id.as_deref(), Some(sip_call_id.as_str()));

        // The app renegotiates its audio away, as it does after a call; it is
        // answered once the phone call is released.
        app.says(json!({"msgType": "signaling", "action": "end-call", "payload": {"type": "offer", "sdp": INACTIVE_SDP}}));
        let told = app.told(6).await;
        assert_eq!(told[5]["payload"]["type"], "answer");

        // The app calls again on the same channel, and hangs up itself.
        let (_, sip_call_id) = ring_and_answer(&app, &mut controller, 42, 6).await;
        app.says(json!({"msgType": "call", "action": "end", "reason": "hangup", "callId": 42}));
        let end = controller.event("StasisEnd").await;
        assert_eq!(end.sip_call_id.as_deref(), Some(sip_call_id.as_str()));
        assert_eq!(end.payload["reason"], "bye", "{}", end.payload);

        // Everything siphon sent the app rode its own connection.
        let lane = app.lane.lock().expect("lock").clone();
        assert!(!lane.is_empty());
        assert!(
            lane.iter()
                .all(|(transport, connection)| *transport == Transport::App
                    && *connection == CONNECTION),
            "{lane:?}"
        );
    });
}
