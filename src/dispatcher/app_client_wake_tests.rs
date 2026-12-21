//! A call to an app client, end to end, through the parts a deployment runs:
//! a controller's `originate` to the app's URI, the dispatcher routing it to
//! the listener's front door over the in-process app transport, the engine's
//! data-only offer in the wake, the woken app's `/notify` answer to it naming
//! the wake's nonce, the ring on its data channel, its answer, and the
//! hang-up both ways.
//! Nothing in between is stubbed: the listeners are started as
//! `app_client::start` starts them, the INVITE the dispatcher builds is what
//! the front door parses, and every answer it makes goes back through the
//! dispatcher's inbound path.
//!
//! Run in a process of its own: the controller's verbs reach the dispatcher
//! through the process-wide control bus, call store and B2BUA handle, and the
//! listeners register the process-wide app sessions.

use std::sync::Mutex;
use std::time::Duration;

use serde_json::{json, Value};

use super::sdp_strip_tests::endpoint_sdp;
use super::test_dispatcher::{test_dispatcher_with_app_lane, TestDispatcher};
use super::*;
use crate::control::sip_adapter::staged::{stage, OriginateRail};
use crate::control::{ConnHandle, ControlAdapter, ControlBus, OutboundFrame, SlowConsumerPolicy};
use crate::rtpengine::data_channel::{DataChannelEvent, DataChannelEventKind};
use crate::rtpengine::test_native_engine::NativeTestEngine;

const NAME: &str =
    "dispatcher::app_client_wake_tests::a_call_to_an_app_wakes_it_rings_it_and_hangs_up_both_ways";
const APP: &str = "dialer";
const IDENTITY: &str = "h:aaaa";
const DOMAIN: &str = "wake.example.invalid";
const WAIT: Duration = Duration::from_secs(10);

/// The woken app's answer to the data-only offer its wake carried.
const DATA_ANSWER: &str = concat!(
    "v=0\r\n",
    "o=- 1 1 IN IP4 127.0.0.1\r\n",
    "s=-\r\n",
    "t=0 0\r\n",
    "a=group:BUNDLE 0\r\n",
    "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n",
    "c=IN IP4 0.0.0.0\r\n",
    "a=mid:0\r\n",
    "a=ice-ufrag:Zx9q\r\n",
    "a=ice-pwd:abcdefghijklmnopqrstuvwx\r\n",
    "a=fingerprint:sha-256 00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF\r\n",
    "a=setup:active\r\n",
    "a=sctp-port:5000\r\n",
);

/// The app's answer to the ring: the bundle with its audio.
const APP_ANSWER: &str = concat!(
    "v=0\r\n",
    "o=- 2 2 IN IP4 127.0.0.1\r\n",
    "s=-\r\n",
    "t=0 0\r\n",
    "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n",
    "m=audio 9 UDP/TLS/RTP/SAVPF 0\r\n",
    "c=IN IP4 0.0.0.0\r\n",
    "a=sendrecv\r\n",
);

#[test]
fn a_call_to_an_app_wakes_it_rings_it_and_hangs_up_both_ways() {
    super::own_process_test::run_in_own_process(NAME, Duration::from_secs(90), scenario);
}

/// The dispatcher as the originate rail and the B2BUA's tasks reach it.
struct Shared(Arc<DispatcherState>);

impl DispatcherHandle for Shared {
    fn state(&self) -> Option<&DispatcherState> {
        Some(&self.0)
    }

    fn runtime(&self) -> Option<tokio::runtime::Handle> {
        tokio::runtime::Handle::try_current().ok()
    }
}

/// The operator's services: an auth service that vouches for whoever signs,
/// and a wake webhook that pushes to one device, recording what it is sent.
#[derive(Default)]
struct Operator {
    hooks: Mutex<Vec<Value>>,
}

impl Operator {
    fn posted(&self, kind: &str) -> Vec<Value> {
        self.hooks
            .lock()
            .expect("lock")
            .iter()
            .filter(|body| body["type"] == kind)
            .cloned()
            .collect()
    }

    async fn when(&self, kind: &str, count: usize) -> Vec<Value> {
        let deadline = tokio::time::Instant::now() + WAIT;
        loop {
            let posted = self.posted(kind);
            if posted.len() >= count {
                return posted;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the webhook had {} {kind} of {count}",
                posted.len()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

async fn operator() -> (Arc<Operator>, SocketAddr) {
    let operator = Arc::new(Operator::default());
    let hooks = Arc::clone(&operator);
    let service = axum::Router::new()
        .route(
            "/auth",
            axum::routing::post(|axum::Json(body): axum::Json<Value>| async move {
                axum::Json(json!({"ok": true, "identity": body["from"]}))
            }),
        )
        .route(
            "/wake",
            axum::routing::post(move |axum::Json(body): axum::Json<Value>| {
                let hooks = Arc::clone(&hooks);
                async move {
                    let wake = body["type"] == "wake";
                    hooks.hooks.lock().expect("lock").push(body);
                    if wake {
                        axum::Json(json!({"ok": true, "pushed": 1}))
                    } else {
                        axum::Json(json!({"ok": true}))
                    }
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
    (operator, address)
}

/// A loopback port nothing listens on, for the app-client listener.
fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind")
        .local_addr()
        .expect("address")
        .port()
}

/// The controller's connection and the bus it is on.
struct Controller {
    bus: Arc<ControlBus>,
    connection: Arc<ConnHandle>,
    events: std::collections::VecDeque<crate::control::EventFrame>,
}

impl Controller {
    async fn frames(&mut self, deadline: tokio::time::Instant) -> Option<Value> {
        let frames = tokio::time::timeout_at(deadline, self.connection.events.recv_many())
            .await
            .expect("the controller hears something in time");
        let mut reply = None;
        for frame in frames {
            match frame {
                OutboundFrame::Reply(frame) => reply = serde_json::to_value(frame).ok(),
                OutboundFrame::Event(event) => self.events.push_back(event),
            }
        }
        reply
    }

    /// The next event named `name` with `payload.state` equal to `state`
    /// when given, skipping others.
    async fn event(&mut self, name: &str, state: Option<&str>) -> crate::control::EventFrame {
        let deadline = tokio::time::Instant::now() + WAIT;
        loop {
            while let Some(event) = self.events.pop_front() {
                if event.event == name && state.is_none_or(|state| event.payload["state"] == state)
                {
                    return event;
                }
            }
            self.frames(deadline).await;
        }
    }

    async fn send(&mut self, verb: &str, target: Value, args: Value) -> Value {
        let frame = json!({
            "id": format!("c-{verb}"),
            "type": "command",
            "module": "sip",
            "verb": verb,
            "target": target,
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
            if let Some(reply) = self.frames(deadline).await {
                return reply;
            }
        }
    }
}

fn controller(dispatcher: &Arc<DispatcherState>) -> Controller {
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
    let shared = Arc::new(Shared(Arc::clone(dispatcher)));
    let (staged_on, dialled_on, grouped_on, started_on) = (
        Arc::clone(dispatcher),
        Arc::clone(dispatcher),
        Arc::clone(dispatcher),
        Arc::clone(dispatcher),
    );
    stage(
        APP,
        OriginateRail {
            bus: Arc::clone(&bus),
            dispatcher: shared as Arc<dyn DispatcherHandle>,
            prepare: Box::new(
                move |params,
                      contact_host,
                      contact_user,
                      media_flags,
                      session_modification,
                      auth| {
                    prepare_originate_with_contact_host(
                        &staged_on,
                        params,
                        contact_host,
                        contact_user,
                        media_flags,
                        session_modification,
                        auth,
                    )
                },
            ),
            dial: Box::new(move |prepared| dial_originate(&dialled_on, prepared)),
            create_group: Box::new(move |spec, sink| {
                create_originate_group(&grouped_on, spec, sink)
            }),
            start_group: Box::new(move |group_id| start_originate_group(&started_on, group_id)),
        },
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

/// The app as the test plays it: its listener, and the engine its sessions
/// run on.
struct App {
    engine: NativeTestEngine,
    notify: String,
    http: reqwest::Client,
}

impl App {
    /// Post the woken app's answer to the offer its wake carried; the data
    /// call the engine offered, now completed.
    async fn answers(&self, wake: &Value) -> (String, String) {
        let offered = self
            .engine
            .commands("offer_local")
            .into_iter()
            .last()
            .expect("the engine offered the wake's data call");
        let response = self
            .http
            .post(&self.notify)
            .json(&json!({
                "type": "answer",
                "from": IDENTITY,
                "to": wake["caller"],
                "sessionId": wake["session_id"],
                "sdp": DATA_ANSWER,
                "candidates": [],
                "callNonce": wake["call_nonce"],
            }))
            .send()
            .await
            .expect("the listener answers");
        let status = response.status();
        let body: Value = response.json().await.unwrap_or(Value::Null);
        assert_eq!(status, reqwest::StatusCode::OK, "{body}");
        assert!(body.get("ignored").is_none(), "{body}");
        assert!(
            self.engine
                .commands("answer")
                .iter()
                .any(|answer| answer.call_id == offered.call_id),
            "the app's answer completes the offered data call"
        );
        (offered.call_id, offered.from_tag)
    }

    fn channel(&self, data: &(String, String), kind: DataChannelEventKind) {
        assert!(
            crate::app_client::channels::channels().deliver(DataChannelEvent {
                call_id: data.0.clone(),
                from_tag: data.1.clone(),
                label: "signaling".to_owned(),
                stream_id: 1,
                kind,
            })
        );
    }

    fn says(&self, data: &(String, String), message: Value) {
        self.channel(
            data,
            DataChannelEventKind::Message {
                binary: false,
                payload: message.to_string().into_bytes(),
            },
        );
    }

    /// What the app has been told on `data`'s channel, once there are `count`.
    async fn told(&self, data: &(String, String), count: usize) -> Vec<Value> {
        let deadline = tokio::time::Instant::now() + WAIT;
        loop {
            let sent: Vec<Value> = self
                .engine
                .commands("send_data_channel")
                .iter()
                .filter(|command| command.call_id == data.0)
                .map(|command| {
                    let detail = command.detail.clone().unwrap_or_default();
                    let (_, payload) = detail.split_once('\n').expect("label then payload");
                    serde_json::from_str(payload).expect("json")
                })
                .collect();
            if sent.len() >= count {
                return sent;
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

/// Start the app-client listener on `state` as `app_client::start` does: its
/// SIP into the dispatcher, the router's app lane to its sessions and door.
async fn listener(
    state: &Arc<DispatcherState>,
    lane: flume::Receiver<OutboundMessage>,
    operator: SocketAddr,
) -> App {
    let engine = NativeTestEngine::start_with_offer_local().await;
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
    let port = free_port();
    let config: crate::config::app_client::AppClientConfig =
        crate::config::yaml::from_str(&format!(
            concat!(
                "name: apps\n",
                "listen: \"127.0.0.1:{port}\"\n",
                "domain: {domain}\n",
                "auth:\n",
                "  url: http://{operator}/auth\n",
                "wake:\n",
                "  url: http://{operator}/wake\n",
                "  answer_timeout_ms: 20000\n",
            ),
            port = port,
            domain = DOMAIN,
            operator = operator,
        ))
        .expect("config");
    let app_lane = crate::app_client::listener::start_all(
        std::slice::from_ref(&config),
        Some(&engine.backend()),
        &inbound_tx,
    )
    .expect("the app lane");
    tokio::spawn(async move {
        while let Ok(message) = lane.recv_async().await {
            let _ = app_lane.send(message);
        }
    });
    let notify = format!("http://127.0.0.1:{port}/notify");
    let http = reqwest::Client::new();
    let deadline = tokio::time::Instant::now() + WAIT;
    while http.post(&notify).send().await.is_err() {
        assert!(tokio::time::Instant::now() < deadline, "the listener is up");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    App {
        engine,
        notify,
        http,
    }
}

/// The controller originates a call to the app; the app is woken with an
/// offer, answers it, is rung and answers the ring. The originate's channel
/// and the app's data call.
async fn call_answered(
    app: &App,
    operator: &Operator,
    controller: &mut Controller,
    channel: &str,
    nth: usize,
) -> (String, String, String) {
    let reply = controller
        .send(
            "originate",
            Value::Null,
            json!({
                "channel": channel,
                "to": format!("sip:{}@{DOMAIN}", crate::app_client::ua::escape_user(IDENTITY)),
                "sdp": endpoint_sdp("192.0.2.10"),
            }),
        )
        .await;
    assert_eq!(reply["status"], "ok", "{reply}");

    let wake = operator.when("wake", nth).await.remove(nth - 1);
    assert_eq!(wake["identity"], IDENTITY);
    assert_eq!(wake["listener"], "apps");
    let token = wake["call_nonce"].as_str().expect("a nonce").to_owned();
    assert!(
        wake["sdp"]
            .as_str()
            .is_some_and(|sdp| sdp.contains("UDP/DTLS/SCTP webrtc-datachannel")),
        "{wake}"
    );

    let data = app.answers(&wake).await;
    let deadline = tokio::time::Instant::now() + WAIT;
    while !app
        .engine
        .commands("open_data_channel")
        .iter()
        .any(|open| open.call_id == data.0 && open.detail.as_deref() == Some("chat"))
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "siphon opens the chat channel"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    app.channel(
        &data,
        DataChannelEventKind::Open {
            protocol: String::new(),
        },
    );
    let ring = app.told(&data, 1).await.remove(0);
    assert_eq!(ring["msgType"], "signaling", "{ring}");
    assert_eq!(ring["payload"]["type"], "offer");
    assert_eq!(ring["callId"], token.as_str());
    assert_eq!(ring["payload"]["to"], IDENTITY);
    let ringing = controller
        .event("ChannelStateChange", Some("ringing"))
        .await;
    assert_eq!(ringing.payload["code"], 180, "{}", ringing.payload);

    app.says(
        &data,
        json!({"msgType": "signaling", "payload": {"type": "answer", "sdp": APP_ANSWER}, "callId": token}),
    );
    controller
        .event("ChannelStateChange", Some("answered"))
        .await;
    assert_eq!(app.told(&data, 2).await[1]["ackFor"], "answer");
    let cancels = operator.when("cancel", nth).await;
    assert_eq!(cancels[nth - 1]["reason"], "answered-elsewhere");
    assert_eq!(cancels[nth - 1]["call_nonce"], token.as_str());
    (data.0, data.1, token)
}

fn scenario() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("a runtime");
    runtime.block_on(async {
        let (TestDispatcher { mut state, .. }, lane) = test_dispatcher_with_app_lane();
        // A controller-driven deployment: the B2BUA owns its calls' dialogs.
        state.control_inbound = Some(crate::config::ControlInboundConfig {
            app: APP.to_owned(),
            ..Default::default()
        });
        let state = Arc::new(state);
        install_charging_hooks(&state);
        crate::b2bua::actor::set_global_call_store(Arc::clone(&state.call_actors));
        let (operator, operator_address) = operator().await;
        let app = listener(&state, lane, operator_address).await;
        let mut controller = controller(&state);

        // Answered, then hung up by the controller: the app hears it.
        let (data_call, data_tag, token) =
            call_answered(&app, &operator, &mut controller, "w-1", 1).await;
        let data = (data_call, data_tag);
        let first_token = token.clone();
        let reply = controller
            .send("hangup", json!({"channel": "w-1"}), json!({}))
            .await;
        assert_eq!(reply["status"], "ok", "{reply}");
        let end = app.told(&data, 3).await.remove(2);
        assert_eq!(
            end,
            json!({"msgType": "call", "action": "end", "reason": "hangup", "callId": token})
        );
        controller.event("StasisEnd", None).await;

        // Called again while its channel is still up: the app is present, so
        // it is rung there with no push, answers, and hangs up itself.
        let seen = app.told(&data, 3).await.len();
        let reply = controller
            .send(
                "originate",
                Value::Null,
                json!({
                    "channel": "w-2",
                    "to": format!("sip:{}@{DOMAIN}", crate::app_client::ua::escape_user(IDENTITY)),
                    "sdp": endpoint_sdp("192.0.2.10"),
                }),
            )
            .await;
        assert_eq!(reply["status"], "ok", "{reply}");
        let mut told = seen;
        let ring = loop {
            told += 1;
            let sent = app.told(&data, told).await;
            if let Some(ring) = sent[seen..].iter().find(|message| {
                message["msgType"] == "signaling"
                    && message["payload"]["type"] == "offer"
                    && message["callId"] != first_token.as_str()
            }) {
                break ring.clone();
            }
        };
        let token = ring["callId"].as_str().expect("the call's id").to_owned();
        assert_ne!(
            token,
            first_token.as_str(),
            "a call of its own on the same channel"
        );
        controller
            .event("ChannelStateChange", Some("ringing"))
            .await;
        app.says(
            &data,
            json!({"msgType": "signaling", "payload": {"type": "answer", "sdp": APP_ANSWER}, "callId": token}),
        );
        controller
            .event("ChannelStateChange", Some("answered"))
            .await;
        let deadline = tokio::time::Instant::now() + WAIT;
        while !app.told(&data, 1).await.iter().any(|message| {
            message["ackFor"] == "answer" && message["callId"] == token.as_str()
        }) {
            assert!(tokio::time::Instant::now() < deadline, "the answer is acked");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(operator.posted("wake").len(), 1, "no second push");
        assert_eq!(operator.posted("cancel").len(), 1, "no wake to cancel");
        app.says(
            &data,
            json!({"msgType": "call", "action": "end", "reason": "hangup", "callId": token}),
        );
        let end = controller.event("StasisEnd", None).await;
        assert_eq!(end.payload["reason"], "bye", "{}", end.payload);

        // Each call's phone call was deleted on the engine, which releases
        // its binding to the data call.
        let deadline = tokio::time::Instant::now() + WAIT;
        while app
            .engine
            .commands("delete")
            .iter()
            .filter(|command| command.call_id.starts_with("app-in-"))
            .count()
            < 2
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "phone calls deleted"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });
}
