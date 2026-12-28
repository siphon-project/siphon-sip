//! End-to-end tests against an in-process stub control server that speaks the
//! `siphon-control.v1` handshake, echoes correlated replies, and pushes events.
//! Covers BOTH connection modes: inbound-persistent ([`ControlClient`]) and
//! per-call-connect ([`ControlServer`]).

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use futures_util::{SinkExt, StreamExt};

use siphon_control_client::{
    ClientConfig, ClientEvent, ControlClient, ControlError, ControlErrorCode, PeerHangupPolicy,
    ServerConfig, SipClient, SipServer,
};

const APP: &str = "ivr-app";
const TOKEN: &str = "s3cr3t";

// ---------------------------------------------------------------------------
// Inbound-persistent stub: an axum WS server the ControlClient connects to.
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Stub {
    conn_count: AtomicU64,
    /// resync channels returned by the `resync` verb (2nd+ connection).
    resync_channels: Mutex<Vec<serde_json::Value>>,
    /// When true, connection index 0 closes right after replying `hello`.
    close_first_after_hello: bool,
    /// When true, every connection after the first pushes an application-level
    /// event the instant it has replied `hello`, before the client has had a
    /// chance to `resync`.
    push_event_after_hello: bool,
}

async fn start_stub(stub: Arc<Stub>) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new()
        .route("/control/ws", get(ws_handler))
        .with_state(stub);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app.into_make_service()).await;
    });
    addr
}

async fn ws_handler(
    ws: WebSocketUpgrade,
    State(stub): State<Arc<Stub>>,
    headers: HeaderMap,
) -> Response {
    let authorized = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(|token| token == TOKEN)
        .unwrap_or(false);
    if !authorized {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    ws.protocols(["siphon-control.v1"])
        .on_upgrade(move |socket| drive_stub(socket, stub))
}

async fn drive_stub(mut socket: WebSocket, stub: Arc<Stub>) {
    let index = stub.conn_count.fetch_add(1, Ordering::SeqCst);
    let mut said_hello = false;
    while let Some(Ok(message)) = socket.next().await {
        let Message::Text(text) = message else {
            continue;
        };
        let frame: serde_json::Value = match serde_json::from_str(text.as_str()) {
            Ok(frame) => frame,
            Err(_) => continue,
        };
        let id = frame["id"].as_str().unwrap_or_default().to_string();
        let verb = frame["verb"].as_str().unwrap_or_default().to_string();

        if !said_hello {
            // First frame is the mandatory hello.
            assert_eq!(verb, "hello", "first frame must be hello");
            send_ok(
                &mut socket,
                &id,
                serde_json::json!({
                    "app": APP,
                    "protocol": 1,
                    "subprotocol": "siphon-control.v1",
                    "instance_epoch": format!("boot-{}", index + 1),
                }),
            )
            .await;
            said_hello = true;
            if stub.push_event_after_hello && index > 0 {
                let event = serde_json::json!({
                    "type": "event",
                    "event": "RegistrationChanged",
                    "app": APP,
                    "payload": { "aor": "sip:200@example.com" },
                });
                let _ = socket.send(Message::Text(event.to_string().into())).await;
            }
            if stub.close_first_after_hello && index == 0 {
                let _ = socket.send(Message::Close(None)).await;
                return;
            }
            continue;
        }

        match verb.as_str() {
            "resync" => {
                let channels = stub.resync_channels.lock().unwrap().clone();
                send_ok(
                    &mut socket,
                    &id,
                    serde_json::json!({ "channels": channels }),
                )
                .await;
            }
            "describe" => {
                send_ok(
                    &mut socket,
                    &id,
                    serde_json::json!({ "adapters": [{ "module": "sip", "verbs": [], "events": [] }] }),
                )
                .await;
            }
            "answer" | "progress" | "reject" | "hangup" | "refer" | "set_header" | "set_var" => {
                send_ok(
                    &mut socket,
                    &id,
                    serde_json::json!({ "channel": frame["target"]["channel"], "state": "answered" }),
                )
                .await;
            }
            "get_header" | "get_var" => {
                send_ok(
                    &mut socket,
                    &id,
                    serde_json::json!({ "value": "203.0.113.7" }),
                )
                .await;
            }
            // A bridge reply reports the LOCAL action only — the media is
            // re-pointed and the first re-INVITE is on the wire. Whether the two
            // far ends accept theirs arrives later as ChannelBridged /
            // BridgeFailed, so the reply never says "bridged".
            "bridge" => {
                send_ok(
                    &mut socket,
                    &id,
                    serde_json::json!({
                        "channel": frame["target"]["channel"],
                        "with": frame["args"]["with"],
                        "call_id": "call-a",
                        "peer_call_id": "call-b",
                        "anchored": true,
                        "on_peer_hangup": frame["args"]["on_peer_hangup"],
                        "state": "bridging",
                    }),
                )
                .await;
            }
            "replace_peer" => {
                send_ok(
                    &mut socket,
                    &id,
                    serde_json::json!({
                        "channel": frame["target"]["channel"],
                        "replacement": "dialing",
                        "target": frame["args"]["target"],
                        // Echoed back so the test can assert the client put the
                        // optional arguments on the wire under their wire names.
                        "echo_args": frame["args"],
                    }),
                )
                .await;
            }
            "adopt_peer" => {
                send_ok(
                    &mut socket,
                    &id,
                    serde_json::json!({
                        "channel": frame["target"]["channel"],
                        "adoption": "offering",
                        "peer_sip_call_id": "colleague@host",
                        "echo_args": frame["args"],
                    }),
                )
                .await;
            }
            "unbridge" => {
                send_ok(
                    &mut socket,
                    &id,
                    serde_json::json!({
                        "channel": frame["target"]["channel"],
                        "with": "ch2",
                        "reason": frame["args"]["reason"],
                        "state": "unbridged",
                    }),
                )
                .await;
            }
            // Two pages: the first names the second by `next`.
            "registrations" if frame["args"]["after"].is_null() => {
                send_ok(
                    &mut socket,
                    &id,
                    serde_json::json!({
                        "seq": 41,
                        "instance_epoch": "boot-1",
                        "next": "sip:200@example.com",
                        "registrations": [{"aor": "sip:200@example.com", "contacts": []}]
                    }),
                )
                .await;
            }
            "registrations" => {
                assert_eq!(frame["args"]["after"], "sip:200@example.com");
                send_ok(
                    &mut socket,
                    &id,
                    serde_json::json!({
                        "seq": 45,
                        "next": null,
                        "registrations": [{
                            "aor": "sip:201@example.com",
                            "contacts": [{
                                "uri": "sip:201@203.0.113.40", "expires": 600, "q": 1.0,
                                "received": "sip:192.0.2.50:41000;transport=tcp",
                                "transport": "tcp", "instance": null, "reg_id": null,
                                "path": [], "call_id": "reg-1", "cseq": 3
                            }]
                        }]
                    }),
                )
                .await;
            }
            "outbound_registrations" => {
                send_ok(
                    &mut socket,
                    &id,
                    serde_json::json!({
                        "seq": 7,
                        "registrations": [{
                            "aor": "sip:trunk@example.net",
                            "registrar": "sip:registrar.example.net",
                            "state": "failed", "expires_in": 0,
                            "failure_count": 2, "status_code": 503
                        }]
                    }),
                )
                .await;
            }
            // Test trigger: push a StasisStart, then ack.
            "test_push_stasis" => {
                let event = serde_json::json!({
                    "type": "event",
                    "event": "StasisStart",
                    "channel": "ch1",
                    "app": APP,
                    "call_id": "call-uuid",
                    "sip_call_id": "sipcid@host",
                    "payload": { "source_ip": "203.0.113.7" }
                });
                let _ = socket.send(Message::Text(event.to_string().into())).await;
                send_ok(&mut socket, &id, serde_json::json!({})).await;
            }
            // The WebSocket-tee verbs are siphon-rtp-only; a non-siphon-rtp
            // backend answers unsupported_verb (the stub plays that backend).
            "stream_start" | "stream_stop" => {
                send_error(
                    &mut socket,
                    &id,
                    "unsupported_verb",
                    "ws_tee is only supported by the siphon-rtp backend",
                )
                .await;
            }
            // Test trigger for the typed-error path.
            "boom" => {
                send_error(&mut socket, &id, "not_found", "no such channel").await;
            }
            _ => send_ok(&mut socket, &id, serde_json::json!({})).await,
        }
    }
}

async fn send_ok(socket: &mut WebSocket, id: &str, result: serde_json::Value) {
    let reply = serde_json::json!({ "id": id, "type": "reply", "status": "ok", "result": result });
    let _ = socket.send(Message::Text(reply.to_string().into())).await;
}

async fn send_error(socket: &mut WebSocket, id: &str, code: &str, message: &str) {
    let reply = serde_json::json!({
        "id": id, "type": "reply", "status": "error",
        "error": { "code": code, "message": message }
    });
    let _ = socket.send(Message::Text(reply.to_string().into())).await;
}

fn client_config(addr: SocketAddr) -> ClientConfig {
    let mut config = ClientConfig::new(format!("ws://{addr}/control/ws"), APP, TOKEN);
    config.reply_timeout = Duration::from_secs(3);
    config.reconnect_backoff = Duration::from_millis(50);
    config
}

// ---------------------------------------------------------------------------
// Inbound-mode tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn bad_token_is_unauthorized_before_upgrade() {
    let addr = start_stub(Arc::new(Stub::default())).await;
    let mut config = client_config(addr);
    config.token = "wrong".to_string();
    match SipClient::connect(config).await {
        Err(ControlError::Unauthorized { status }) => assert_eq!(status, 401),
        other => panic!("expected Unauthorized, got {other:?}"),
    }
}

#[tokio::test]
async fn hello_then_command_correlates_a_typed_reply() {
    let addr = start_stub(Arc::new(Stub::default())).await;
    let client = SipClient::connect(client_config(addr))
        .await
        .expect("connect + hello");

    // A substrate command round-trips.
    let value = client.describe().await.expect("describe ok");
    assert_eq!(value["adapters"][0]["module"], "sip");
}

#[tokio::test]
async fn registration_state_verbs_return_typed_replies() {
    let addr = start_stub(Arc::new(Stub::default())).await;
    let client = SipClient::connect(client_config(addr))
        .await
        .expect("connect + hello");

    let registrations = client.registrations().await.expect("registrations");
    assert_eq!(registrations.seq, 41, "the first page's seq is kept");
    assert_eq!(registrations.instance_epoch.as_deref(), Some("boot-1"));
    assert_eq!(
        registrations.registrations.len(),
        2,
        "both pages are merged"
    );
    assert_eq!(registrations.next, None);
    let contact = &registrations.registrations[1].contacts[0];
    assert_eq!(
        contact.received.as_deref(),
        Some("sip:192.0.2.50:41000;transport=tcp")
    );
    assert_eq!(contact.cseq, Some(3));

    let outbound = client
        .outbound_registrations()
        .await
        .expect("outbound registrations");
    assert_eq!(outbound.seq, 7);
    assert_eq!(outbound.registrations[0].status_code, Some(503));
    assert_eq!(outbound.registrations[0].state.as_deref(), Some("failed"));
}

#[tokio::test]
async fn generic_core_command_routes_any_module() {
    // The protocol-agnostic core sends `{module, verb, target, args}` for ANY
    // module — no SIP knowledge required.
    let addr = start_stub(Arc::new(Stub::default())).await;
    let client = ControlClient::connect(client_config(addr)).await.unwrap();
    let value = client
        .command(
            Some("smpp"),
            "submit_sm",
            serde_json::Value::Null,
            serde_json::json!({ "short_message": "hi" }),
        )
        .await
        .expect("generic command ok");
    assert!(value.is_object());
}

#[tokio::test]
async fn error_reply_maps_to_typed_control_error() {
    let addr = start_stub(Arc::new(Stub::default())).await;
    let client = SipClient::connect(client_config(addr)).await.unwrap();

    match client
        .command(
            Some("sip"),
            "boom",
            serde_json::json!({ "channel": "ch1" }),
            serde_json::json!({}),
        )
        .await
    {
        Err(ControlError::Command { code, message, .. }) => {
            assert_eq!(code, ControlErrorCode::NotFound);
            assert_eq!(message, "no such channel");
        }
        other => panic!("expected Command error, got {other:?}"),
    }
}

#[tokio::test]
async fn stasis_start_dispatches_a_call_and_verbs_round_trip() {
    let addr = start_stub(Arc::new(Stub::default())).await;
    let client = SipClient::connect(client_config(addr)).await.unwrap();
    let mut calls = client.calls();

    // Trigger the stub to push a StasisStart (deterministic, after the stream is
    // registered so there is no dispatch race).
    client
        .command(
            None,
            "test_push_stasis",
            serde_json::Value::Null,
            serde_json::Value::Null,
        )
        .await
        .unwrap();

    let call = tokio::time::timeout(Duration::from_secs(3), calls.next())
        .await
        .expect("a call should arrive")
        .expect("call present");
    assert_eq!(call.channel_id(), "ch1");
    assert_eq!(call.sip_call_id(), Some("sipcid@host"));
    assert_eq!(call.payload()["source_ip"], "203.0.113.7");
    assert!(!call.is_reattached());

    // The high-level verbs each send + await a correlated reply.
    call.answer().await.expect("answer ok");
    assert_eq!(
        call.get_header("P-Asserted-Identity")
            .await
            .unwrap()
            .as_deref(),
        Some("203.0.113.7")
    );
    call.transfer("sip:agent@pbx").await.expect("refer ok");

    // Bridging this leg to another the app owns: the reply is the local action,
    // and the policy rides the frame the server validates.
    let bridged = call
        .bridge("ch2", Some(PeerHangupPolicy::Hold))
        .await
        .expect("bridge ok");
    assert_eq!(bridged["with"], "ch2");
    assert_eq!(bridged["on_peer_hangup"], "hold");
    assert_eq!(bridged["state"], "bridging");
    let unbridged = call
        .unbridge(Some("agent hung up"))
        .await
        .expect("unbridge ok");
    assert_eq!(unbridged["state"], "unbridged");
    assert_eq!(unbridged["reason"], "agent hung up");

    // replace_peer carries every optional argument under its wire name, and
    // resolves on the accept — the outcome is an event, not this reply.
    let replacing = call
        .replace_peer(
            "sip:operator@pbx.example",
            Some("sip:10.0.0.9:5060"),
            Some(true),
            Some("ims_to_trunk"),
            Some(45),
        )
        .await
        .expect("replace_peer ok");
    assert_eq!(replacing["replacement"], "dialing");
    assert_eq!(replacing["target"], "sip:operator@pbx.example");
    let sent = &replacing["echo_args"];
    assert_eq!(sent["target"], "sip:operator@pbx.example");
    assert_eq!(sent["next_hop"], "sip:10.0.0.9:5060");
    assert_eq!(sent["replace_a_leg"], true);
    assert_eq!(sent["profile"], "ims_to_trunk");
    assert_eq!(sent["timeout"], 45);

    // Omitted options are absent rather than sent as null, so the server's own
    // defaults apply instead of being overwritten with nothing.
    let minimal = call
        .replace_peer("sip:agent@pbx.example", None, None, None, None)
        .await
        .expect("replace_peer minimal ok");
    let sent = &minimal["echo_args"];
    assert!(sent.get("next_hop").is_none(), "next_hop leaked: {sent}");
    assert!(sent.get("timeout").is_none(), "timeout leaked: {sent}");

    // A transfer's URI target carries its route set to the server as the
    // `{uri, route}` object a dial target is.
    let routed = call
        .replace_peer_dialling(
            &siphon_control_client::sip::TransferTarget::uri_routed(
                "sip:+15550100@ims.example.test",
                ["<sip:term@scscf.example.test;lr;odi=4f1c>"],
            ),
            None,
            None,
            None,
            &siphon_control_client::sip::TransferDial::default(),
        )
        .await
        .expect("replace_peer_dialling ok");
    assert_eq!(
        routed["echo_args"]["target"],
        serde_json::json!({
            "uri": "sip:+15550100@ims.example.test",
            "route": ["<sip:term@scscf.example.test;lr;odi=4f1c>"],
        })
    );

    // adopt_peer names the dialog by the `{call_actor_id, leg}` the
    // TransferRequested event reported, and nothing else.
    let hosted = siphon_control_proto::sip::HostedDialog {
        call_actor_id: "call-7".to_string(),
        channel: Some("ch7".to_string()),
        leg: "a".to_string(),
        bridged_with: None,
        peer: None,
    };
    let adopting = call.adopt_peer(&hosted).await.expect("adopt_peer ok");
    assert_eq!(adopting["adoption"], "offering");
    assert_eq!(adopting["peer_sip_call_id"], "colleague@host");
    assert_eq!(
        adopting["echo_args"],
        serde_json::json!({ "from": { "call_actor_id": "call-7", "leg": "a" } })
    );

    // A backend-gated verb (ws_tee is siphon-rtp-only) surfaces the server's
    // unsupported_verb as a typed error.
    match call.stream_start("ws://ai:9000/stream", None, None).await {
        Err(error) => assert!(
            error.is_unsupported_verb(),
            "expected unsupported_verb, got {error:?}"
        ),
        Ok(()) => panic!("stream_start should be unsupported on a non-siphon-rtp backend"),
    }
}

#[tokio::test]
async fn on_call_handler_fires_for_stasis_start() {
    let addr = start_stub(Arc::new(Stub::default())).await;
    let client = SipClient::connect(client_config(addr)).await.unwrap();

    let (fired_tx, fired_rx) = tokio::sync::oneshot::channel();
    let fired_tx = Arc::new(Mutex::new(Some(fired_tx)));
    client.set_call_handler(move |call| {
        let fired_tx = Arc::clone(&fired_tx);
        async move {
            call.answer().await?;
            if let Some(sender) = fired_tx.lock().unwrap().take() {
                let _ = sender.send(call.channel_id().to_string());
            }
            Ok(())
        }
    });

    client
        .command(
            None,
            "test_push_stasis",
            serde_json::Value::Null,
            serde_json::Value::Null,
        )
        .await
        .unwrap();

    let channel = tokio::time::timeout(Duration::from_secs(3), fired_rx)
        .await
        .expect("handler should fire")
        .expect("channel id");
    assert_eq!(channel, "ch1");
}

#[tokio::test]
async fn reconnect_resyncs_and_reattaches_owned_calls() {
    let stub = Arc::new(Stub {
        close_first_after_hello: true,
        ..Default::default()
    });
    *stub.resync_channels.lock().unwrap() = vec![serde_json::json!({
        "channel": "ch-live",
        "call_id": "call-uuid",
        "sip_call_id": "sipcid@h",
        "state": "answered",
        "vars": { "queue": "support" }
    })];
    let addr = start_stub(Arc::clone(&stub)).await;

    let client = Arc::new(SipClient::connect(client_config(addr)).await.unwrap());
    let mut calls = client.calls();

    // Drive the supervised loop: it reconnects after the stub drops conn 0 and
    // re-attaches the owned channel via resync.
    let driver = Arc::clone(&client);
    tokio::spawn(async move {
        let _ = driver.run().await;
    });

    let call = tokio::time::timeout(Duration::from_secs(5), calls.next())
        .await
        .expect("a reattached call should arrive")
        .expect("call present");
    assert_eq!(call.channel_id(), "ch-live");
    assert!(
        call.is_reattached(),
        "resync-delivered calls are reattached"
    );
    assert!(
        stub.conn_count.load(Ordering::SeqCst) >= 2,
        "the client reconnected"
    );

    client.shutdown();
}

/// A reconnect that re-claims no channel is still announced, with the new
/// process's `instance_epoch`, and before any event of the new connection: an
/// app reads its whole state on it, so an event delivered ahead of it would be
/// applied to a copy that is about to be replaced.
#[tokio::test]
async fn a_reconnect_is_announced_before_the_first_event_of_the_new_connection() {
    let stub = Arc::new(Stub {
        close_first_after_hello: true,
        push_event_after_hello: true,
        ..Default::default()
    });
    let addr = start_stub(Arc::clone(&stub)).await;

    let client = Arc::new(ControlClient::connect(client_config(addr)).await.unwrap());
    assert_eq!(client.instance_epoch().as_deref(), Some("boot-1"));
    let mut events = client.events();
    let driver = Arc::clone(&client);
    tokio::spawn(async move {
        let _ = driver.run().await;
    });

    let first = tokio::time::timeout(Duration::from_secs(5), events.next())
        .await
        .expect("an event")
        .expect("present");
    match first {
        ClientEvent::Reconnected { instance_epoch } => {
            assert_eq!(instance_epoch.as_deref(), Some("boot-2"));
        }
        other => panic!("the reconnect must come first, got {other:?}"),
    }
    let second = tokio::time::timeout(Duration::from_secs(5), events.next())
        .await
        .expect("an event")
        .expect("present");
    match second {
        ClientEvent::Event(frame) => assert_eq!(frame.event, "RegistrationChanged"),
        other => panic!("the held event follows, got {other:?}"),
    }
    assert_eq!(client.instance_epoch().as_deref(), Some("boot-2"));

    client.shutdown();
}

// ---------------------------------------------------------------------------
// Per-call-connect (ControlServer) tests — siphon dials the app.
// ---------------------------------------------------------------------------

/// Simulate siphon dialing the app: connect as a WS client presenting the token
/// and subprotocol, then push StasisStart and service the one command the
/// handler sends.
async fn dial_as_siphon(
    addr: SocketAddr,
    token: &str,
) -> Result<
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
    tokio_tungstenite::tungstenite::Error,
> {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::http::HeaderValue;
    let mut request = format!("ws://{addr}/siphon").into_client_request().unwrap();
    let headers = request.headers_mut();
    headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
    );
    headers.insert(
        "Sec-WebSocket-Protocol",
        HeaderValue::from_static("siphon-control.v1"),
    );
    let (socket, _response) = tokio_tungstenite::connect_async(request).await?;
    Ok(socket)
}

#[tokio::test]
async fn per_call_connect_bad_token_is_rejected() {
    let config = ServerConfig::new("127.0.0.1:0".parse().unwrap(), APP, TOKEN);
    let server = Arc::new(SipServer::bind(config).await.unwrap());
    let addr = server.local_addr().unwrap();
    let driver = Arc::clone(&server);
    tokio::spawn(async move {
        let _ = driver.run().await;
    });

    match dial_as_siphon(addr, "wrong").await {
        Err(tokio_tungstenite::tungstenite::Error::Http(response)) => {
            assert_eq!(response.status(), 401);
        }
        other => panic!("expected HTTP 401, got {other:?}"),
    }
}

#[tokio::test]
async fn per_call_connect_owns_the_dialed_call_and_verbs_round_trip() {
    let config = ServerConfig::new("127.0.0.1:0".parse().unwrap(), APP, TOKEN);
    let server = SipServer::bind(config).await.unwrap();
    let addr = server.local_addr().unwrap();
    let mut calls = server.calls();
    let server = Arc::new(server);
    let driver = Arc::clone(&server);
    tokio::spawn(async move {
        let _ = driver.run().await;
    });

    // siphon dials in and pushes StasisStart (ownership) as its first frame.
    let mut siphon = dial_as_siphon(addr, TOKEN).await.expect("dial accepted");
    let stasis = serde_json::json!({
        "type": "event", "event": "StasisStart",
        "channel": "ch-out", "app": APP,
        "call_id": "call-uuid", "sip_call_id": "sipcid@out",
        "payload": { "from": "sip:alice@example.com" }
    });
    siphon
        .send(tokio_tungstenite::tungstenite::Message::Text(
            stasis.to_string().into(),
        ))
        .await
        .unwrap();

    // The accepting socket owns the call — it surfaces on the stream.
    let call = tokio::time::timeout(Duration::from_secs(3), calls.next())
        .await
        .expect("dialed call arrives")
        .expect("call present");
    assert_eq!(call.channel_id(), "ch-out");
    assert_eq!(call.sip_call_id(), Some("sipcid@out"));

    // Drive a verb; siphon (this stub) receives the command and replies ok.
    let answer_task = tokio::spawn(async move { call.answer().await });

    let command = next_text_frame(&mut siphon).await;
    assert_eq!(command["type"], "command");
    assert_eq!(command["verb"], "answer");
    assert_eq!(command["module"], "sip");
    assert_eq!(command["target"]["channel"], "ch-out");
    let id = command["id"].as_str().unwrap();
    let reply = serde_json::json!({ "id": id, "type": "reply", "status": "ok", "result": { "state": "answered" } });
    siphon
        .send(tokio_tungstenite::tungstenite::Message::Text(
            reply.to_string().into(),
        ))
        .await
        .unwrap();

    answer_task.await.unwrap().expect("answer ok");
}

async fn next_text_frame(
    socket: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
) -> serde_json::Value {
    loop {
        let message = tokio::time::timeout(Duration::from_secs(3), socket.next())
            .await
            .expect("frame within timeout")
            .expect("stream open")
            .expect("no ws error");
        if let tokio_tungstenite::tungstenite::Message::Text(text) = message {
            return serde_json::from_str(text.as_str()).unwrap();
        }
    }
}
