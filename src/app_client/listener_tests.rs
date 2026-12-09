//! The `/notify` endpoint against a loopback auth service and the test
//! media engine, driven in-process.

use std::sync::Mutex;

use axum::body::Body;
use axum::http::Request;
use tower::util::ServiceExt;

use super::*;
use crate::app_client::channels::AppChannels;
use crate::app_client::driver::AppConnections;
use crate::rtpengine::test_native_engine::{NativeTestEngine, NATIVE_ENGINE_REFUSED_OFFER};

/// The test clock, in ms since the epoch.
const NOW: u64 = 1_764_600_000_000;

fn fixed_clock() -> u64 {
    NOW
}

const OFFER_SDP: &str = concat!(
    "v=0\r\n",
    "o=- 1 1 IN IP4 127.0.0.1\r\n",
    "s=-\r\n",
    "t=0 0\r\n",
    "a=group:BUNDLE 0\r\n",
    "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n",
    "c=IN IP4 0.0.0.0\r\n",
    "a=mid:0\r\n",
    "a=ice-ufrag:Zx9q\r\n",
    "a=ice-pwd:4fd2c1e7a0b9384d5e6f7a8b\r\n",
    "a=fingerprint:sha-256 0A:1B:2C:3D:4E:5F:60:71:82:93:A4:B5:C6:D7:E8:F9:0A:1B:2C:3D:4E:5F:60:71:82:93:A4:B5:C6:D7:E8:F9\r\n",
    "a=setup:actpass\r\n",
    "a=sctp-port:5000\r\n",
);

#[derive(Default)]
struct Auth {
    /// `(status, body)` the service answers; a yes for the claimed identity
    /// when unset.
    answer: Mutex<Option<(StatusCode, Value)>>,
    /// An `x_data` the service says no to, whatever `answer` is.
    refuse_x_data: Mutex<Option<String>>,
    posted: Mutex<Vec<Value>>,
}

async fn auth_answer(State(auth): State<Arc<Auth>>, Json(body): Json<Value>) -> Response {
    let from = body["from"].clone();
    let refused = auth.refuse_x_data.lock().unwrap().as_deref() == body["x_data"].as_str();
    auth.posted.lock().unwrap().push(body);
    if refused {
        return (StatusCode::OK, Json(json!({"ok": false}))).into_response();
    }
    let (status, answer) = auth
        .answer
        .lock()
        .unwrap()
        .clone()
        .unwrap_or((StatusCode::OK, json!({"ok": true, "identity": from})));
    (status, Json(answer)).into_response()
}

struct Rig {
    engine: NativeTestEngine,
    auth: Arc<Auth>,
    listener: Arc<AppListener>,
    channels: &'static AppChannels,
}

async fn rig() -> Rig {
    let auth = Arc::new(Auth::default());
    let service = Router::new()
        .route("/auth", post(auth_answer))
        .with_state(auth.clone());
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let auth_address = socket.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(socket, service).await.unwrap();
    });

    let engine = NativeTestEngine::start().await;
    let channels: &'static AppChannels = Box::leak(Box::default());
    let (inbound, _) = flume::unbounded();
    let config: AppClientConfig = crate::config::yaml::from_str(&format!(
        concat!(
            "name: apps\n",
            "listen: \"127.0.0.1:9443\"\n",
            "domain: app.example.invalid\n",
            "auth:\n",
            "  url: http://{}/auth\n",
            "  timeout_ms: 1000\n",
        ),
        auth_address
    ))
    .unwrap();
    let auth_client =
        AuthClient::new(config.auth.url.clone(), config.auth_timeout(), None).unwrap();
    let listener = AppListener::new(
        &config,
        Context {
            backend: engine.backend(),
            inbound,
            connections: Arc::new(AppConnections::default()),
            channels,
            local_addr: "127.0.0.1:9443".parse().unwrap(),
            data_flags: NgFlags::default(),
            auth: auth_client,
            listener: Arc::from("apps"),
            clock: fixed_clock,
        },
    );
    Rig {
        engine,
        auth,
        listener: Arc::new(listener),
        channels,
    }
}

fn offer_body(x_data_id: &str) -> Value {
    json!({
        "type": "offer",
        "protocol": "webrtc",
        "from": "h:aaaa",
        "to": "+15550100",
        "sessionId": "+15550100|h:aaaa",
        "sdp": OFFER_SDP,
        "callNonce": "n-1",
        "serviceProvider": "provider-a",
        "x-sign": "ab12",
        "x-data": format!("{x_data_id}:{NOW}"),
    })
}

async fn post_notify(rig: &Rig, body: Value) -> (StatusCode, HeaderMap, Value) {
    let response = router(rig.listener.clone())
        .oneshot(
            Request::post("/notify")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        headers,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn sessions(rig: &Rig) -> usize {
    rig.listener.context.connections.len()
}

#[tokio::test]
async fn a_preflight_is_answered_with_the_headers_the_app_sends() {
    let rig = rig().await;
    let response = router(rig.listener.clone())
        .oneshot(Request::options("/notify").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let headers = response.headers();
    assert_eq!(headers["access-control-allow-origin"], "*");
    assert_eq!(headers["access-control-allow-methods"], "POST, OPTIONS");
    let allowed = headers["access-control-allow-headers"].to_str().unwrap();
    for header in ["Content-Type", "x-sign", "x-data"] {
        assert!(allowed.contains(header), "{header}");
    }
}

#[tokio::test]
async fn a_verified_offer_is_answered_as_a_data_call_and_starts_a_session() {
    let rig = rig().await;
    let (status, headers, reply) = post_notify(&rig, offer_body("id-1")).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(headers["access-control-allow-origin"], "*");
    assert_eq!(reply["ok"], true);
    assert_eq!(reply["type"], "answer");
    assert_eq!(reply["from"], "+15550100");
    assert_eq!(reply["to"], "h:aaaa");
    assert_eq!(reply["sessionId"], "+15550100|h:aaaa");
    assert_eq!(reply["callNonce"], "n-1");
    assert_eq!(reply["offerUfrag"], "Zx9q");
    assert!(reply["sdp"].as_str().unwrap().starts_with("v=0"));
    assert!(reply["candidates"].is_array());

    let posted = rig.auth.posted.lock().unwrap().clone();
    assert_eq!(posted.len(), 1);
    assert_eq!(posted[0]["listener"], "apps");
    assert_eq!(posted[0]["from"], "h:aaaa");
    assert_eq!(posted[0]["received_at"], NOW);
    assert_eq!(posted[0]["service_provider"], "provider-a");

    let answered = rig.engine.commands("answer_local");
    assert_eq!(answered.len(), 1);
    assert_eq!(answered[0].detail.as_deref(), Some(OFFER_SDP));
    assert!(answered[0].call_id.starts_with("app-dc-"));
    assert_eq!(sessions(&rig), 1);
    assert_eq!(rig.channels.len(), 1, "subscribed to its channel");
    assert_eq!(rig.listener.attempts(), 1);
}

#[tokio::test]
async fn an_x_data_is_used_once() {
    let rig = rig().await;
    assert_eq!(
        post_notify(&rig, offer_body("id-1")).await.0,
        StatusCode::OK
    );
    let (status, _, reply) = post_notify(&rig, offer_body("id-1")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(reply["error"].as_str().unwrap().contains("already used"));
    assert_eq!(
        rig.auth.posted.lock().unwrap().len(),
        1,
        "refused before auth"
    );
    assert_eq!(rig.engine.commands("answer_local").len(), 1);
}

#[tokio::test]
async fn a_stale_or_malformed_x_data_never_reaches_auth() {
    let rig = rig().await;
    let mut stale = offer_body("id-1");
    stale["x-data"] = json!(format!("id-1:{}", NOW - 3_600_000));
    assert_eq!(post_notify(&rig, stale).await.0, StatusCode::FORBIDDEN);
    let mut malformed = offer_body("id-2");
    malformed["x-data"] = json!("no-timestamp");
    assert_eq!(post_notify(&rig, malformed).await.0, StatusCode::FORBIDDEN);
    assert!(rig.auth.posted.lock().unwrap().is_empty());
    assert!(rig.engine.commands("answer_local").is_empty());
}

#[tokio::test]
async fn a_refused_signature_starts_nothing_and_leaves_its_id_unused() {
    let rig = rig().await;
    *rig.auth.answer.lock().unwrap() = Some((StatusCode::OK, json!({"ok": false})));
    assert_eq!(
        post_notify(&rig, offer_body("id-1")).await.0,
        StatusCode::FORBIDDEN
    );
    *rig.auth.answer.lock().unwrap() =
        Some((StatusCode::OK, json!({"ok": true, "identity": "h:other"})));
    assert_eq!(
        post_notify(&rig, offer_body("id-1")).await.0,
        StatusCode::FORBIDDEN,
        "a yes for another identity is a no"
    );
    *rig.auth.answer.lock().unwrap() = Some((StatusCode::INTERNAL_SERVER_ERROR, json!({})));
    assert_eq!(
        post_notify(&rig, offer_body("id-1")).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(rig.engine.commands("answer_local").is_empty());
    assert_eq!(sessions(&rig), 0);

    *rig.auth.answer.lock().unwrap() = None;
    assert_eq!(
        post_notify(&rig, offer_body("id-1")).await.0,
        StatusCode::OK,
        "a forged request cannot burn the real app's id"
    );
}

#[tokio::test]
async fn an_offer_missing_what_it_needs_is_a_400_and_plaintext_a_501() {
    let rig = rig().await;
    for field in ["from", "to", "sdp", "x-sign", "x-data"] {
        let mut body = offer_body("id-1");
        body.as_object_mut().unwrap().remove(field);
        assert_eq!(
            post_notify(&rig, body).await.0,
            StatusCode::BAD_REQUEST,
            "{field}"
        );
    }
    let mut plaintext = offer_body("id-1");
    plaintext["protocol"] = json!("plaintext");
    assert_eq!(
        post_notify(&rig, plaintext).await.0,
        StatusCode::NOT_IMPLEMENTED
    );
    assert!(rig.auth.posted.lock().unwrap().is_empty());
}

#[tokio::test]
async fn an_offer_the_engine_refuses_is_a_502_and_starts_nothing() {
    let rig = rig().await;
    let mut body = offer_body("id-1");
    body["sdp"] = json!(format!("{OFFER_SDP}{NATIVE_ENGINE_REFUSED_OFFER}\r\n"));
    assert_eq!(post_notify(&rig, body).await.0, StatusCode::BAD_GATEWAY);
    assert_eq!(sessions(&rig), 0);
    assert_eq!(rig.listener.attempts(), 0);
}

#[tokio::test]
async fn an_ice_batch_reaches_the_engine_and_is_answered_with_our_candidates() {
    let rig = rig().await;
    let (_, _, offered) = post_notify(&rig, offer_body("id-1")).await;
    let (status, _, reply) = post_notify(
        &rig,
        json!({
            "type": "ice-batch",
            "sessionId": "+15550100|h:aaaa",
            "callNonce": "n-1",
            "from": "h:aaaa",
            "to": "+15550100",
            "x-sign": "cd34",
            "x-data": format!("id-2:{NOW}"),
            "candidates": [
                {"candidate": "candidate:1 1 udp 2122260223 192.0.2.40 50000 typ host", "sdpMid": "0", "sdpMLineIndex": 0},
                {"candidate": "", "sdpMid": "0", "sdpMLineIndex": 0},
            ],
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(reply["applied"], 1);
    assert_eq!(reply["type"], "ice-batch");
    assert_eq!(reply["from"], "+15550100");
    assert_eq!(reply["candidates"], offered["candidates"]);
    let trickled = rig.engine.commands("ice_candidate");
    assert_eq!(trickled.len(), 1);
    assert_eq!(
        trickled[0].detail.as_deref(),
        Some("candidate:1 1 udp 2122260223 192.0.2.40 50000 typ host\nend-of-candidates")
    );
    assert!(trickled[0].call_id.starts_with("app-dc-"));
    let posted = rig.auth.posted.lock().unwrap().clone();
    assert_eq!(posted.len(), 2, "the offer and the follow-up");
    assert_eq!(
        posted[1]["from"], "h:aaaa",
        "verified as the attempt's identity"
    );
    assert_eq!(posted[1]["x_data"], format!("id-2:{NOW}"));
}

fn follow_up(kind: &str, x_data_id: Option<&str>) -> Value {
    let mut body = json!({
        "type": kind,
        "sessionId": "+15550100|h:aaaa",
        "callNonce": "n-1",
        "candidates": ["candidate:1 1 udp 2122260223 192.0.2.40 50000 typ host"],
    });
    if let Some(id) = x_data_id {
        body["x-sign"] = json!("cd34");
        body["x-data"] = json!(format!("{id}:{NOW}"));
    }
    body
}

/// Whether the attempt's session is still up and its ICE untouched.
fn untouched(rig: &Rig) -> bool {
    sessions(rig) == 1 && rig.engine.commands("ice_candidate").is_empty()
}

#[tokio::test]
async fn a_follow_up_without_a_signature_is_refused_and_changes_nothing() {
    let rig = rig().await;
    post_notify(&rig, offer_body("id-1")).await;
    for kind in ["ice-batch", "cancel"] {
        let (status, _, reply) = post_notify(&rig, follow_up(kind, None)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{kind}");
        assert!(
            reply["error"].as_str().unwrap().contains("x-sign"),
            "{reply}"
        );
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(untouched(&rig));
    assert_eq!(rig.auth.posted.lock().unwrap().len(), 1, "only the offer");
}

#[tokio::test]
async fn a_follow_up_signed_by_another_identity_is_refused_and_changes_nothing() {
    let rig = rig().await;
    post_notify(&rig, offer_body("id-1")).await;
    *rig.auth.answer.lock().unwrap() =
        Some((StatusCode::OK, json!({"ok": true, "identity": "h:bbbb"})));
    for (kind, id) in [("ice-batch", "id-2"), ("cancel", "id-3")] {
        let (status, _, _) = post_notify(&rig, follow_up(kind, Some(id))).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{kind}");
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(untouched(&rig));
}

#[tokio::test]
async fn a_follow_ups_x_data_is_used_once() {
    let rig = rig().await;
    post_notify(&rig, offer_body("id-1")).await;
    let (status, _, _) = post_notify(&rig, follow_up("ice-batch", Some("id-2"))).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, reply) = post_notify(&rig, follow_up("cancel", Some("id-2"))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{reply}");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(sessions(&rig), 1, "the replayed cancel ended nothing");
}

#[tokio::test]
async fn a_follow_up_for_no_attempt_is_ignored_not_refused() {
    let rig = rig().await;
    for kind in ["ice-batch", "cancel", "answer", "reject", "bogus"] {
        let (status, _, reply) = post_notify(
            &rig,
            json!({"type": kind, "sessionId": "+15550100|h:aaaa", "callNonce": "n-9"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{kind}");
        assert_eq!(reply["ok"], true, "{kind}");
        assert_eq!(reply["ignored"], true, "{kind}");
    }
    assert_eq!(rig.listener.early_ice(), 0, "an unsigned batch is not held");
}

/// Wait until the engine has been handed `count` trickles.
async fn trickled(rig: &Rig, count: usize) -> Vec<String> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let trickled = rig.engine.commands("ice_candidate");
        if trickled.len() >= count {
            return trickled
                .into_iter()
                .filter_map(|command| command.detail)
                .collect();
        }
        assert!(tokio::time::Instant::now() < deadline, "{count} trickles");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn ice_trickled_before_the_offer_is_answered_is_applied_once_it_is() {
    let rig = rig().await;
    let (status, _, reply) = post_notify(&rig, follow_up("ice-batch", Some("id-2"))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(reply["ignored"], true);
    assert_eq!(reply["reason"], "stale-nonce", "what the edge answers");
    assert_eq!(rig.listener.early_ice(), 1);
    assert!(
        rig.auth.posted.lock().unwrap().is_empty(),
        "nothing is verified until the attempt exists"
    );

    assert_eq!(
        post_notify(&rig, offer_body("id-1")).await.0,
        StatusCode::OK
    );
    assert_eq!(
        trickled(&rig, 1).await,
        ["candidate:1 1 udp 2122260223 192.0.2.40 50000 typ host"]
    );
    assert_eq!(rig.listener.early_ice(), 0);
    let posted = rig.auth.posted.lock().unwrap().clone();
    assert_eq!(posted.len(), 2, "the offer, then the held batch");
    assert_eq!(
        posted[1]["from"], "h:aaaa",
        "verified as the attempt's identity"
    );
    assert_eq!(posted[1]["x_data"], format!("id-2:{NOW}"));
}

#[tokio::test]
async fn a_held_batch_whose_signature_fails_is_not_applied() {
    let rig = rig().await;
    *rig.auth.refuse_x_data.lock().unwrap() = Some(format!("id-2:{NOW}"));
    post_notify(&rig, follow_up("ice-batch", Some("id-2"))).await;
    post_notify(&rig, follow_up("ice-batch", Some("id-3"))).await;
    assert_eq!(rig.listener.early_ice(), 1, "both held for one attempt");
    assert_eq!(
        post_notify(&rig, offer_body("id-1")).await.0,
        StatusCode::OK
    );
    trickled(&rig, 1).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while rig.auth.posted.lock().unwrap().len() < 3 {
        assert!(tokio::time::Instant::now() < deadline, "both verified");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        rig.engine.commands("ice_candidate").len(),
        1,
        "only the batch that verified"
    );
}

#[tokio::test]
async fn a_refused_offer_drops_the_ice_held_for_it() {
    let rig = rig().await;
    post_notify(&rig, follow_up("ice-batch", Some("id-2"))).await;
    assert_eq!(rig.listener.early_ice(), 1);
    *rig.auth.answer.lock().unwrap() = Some((StatusCode::OK, json!({"ok": false})));
    assert_eq!(
        post_notify(&rig, offer_body("id-1")).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(rig.listener.early_ice(), 0);

    post_notify(&rig, follow_up("ice-batch", Some("id-3"))).await;
    *rig.auth.answer.lock().unwrap() = None;
    let mut body = offer_body("id-4");
    body["sdp"] = json!(format!("{OFFER_SDP}{NATIVE_ENGINE_REFUSED_OFFER}\r\n"));
    assert_eq!(post_notify(&rig, body).await.0, StatusCode::BAD_GATEWAY);
    assert_eq!(rig.listener.early_ice(), 0, "nor when the engine refuses");
    assert!(rig.engine.commands("ice_candidate").is_empty());
}

#[tokio::test]
async fn a_sweep_keeps_early_ice_that_is_still_young() {
    // The age limit itself is covered by the store's own tests.
    let rig = rig().await;
    post_notify(&rig, follow_up("ice-batch", Some("id-2"))).await;
    rig.listener.sweep();
    assert_eq!(rig.listener.early_ice(), 1);
}

#[tokio::test]
async fn a_cancel_ends_the_attempt_and_a_sweep_forgets_it() {
    let rig = rig().await;
    post_notify(&rig, offer_body("id-1")).await;
    let data_call = rig.engine.commands("answer_local")[0].call_id.clone();
    let (status, _, reply) = post_notify(&rig, follow_up("cancel", Some("id-2"))).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert!(reply.get("ignored").is_none());
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while sessions(&rig) != 0 || rig.engine.holds(&data_call) {
        assert!(tokio::time::Instant::now() < deadline, "the attempt ended");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(rig.listener.attempts(), 1);
    rig.listener.sweep();
    assert_eq!(rig.listener.attempts(), 0);
    assert!(rig.channels.is_empty());
}

#[test]
fn the_engines_candidates_are_lifted_per_media_section() {
    let sdp = concat!(
        "v=0\r\n",
        "m=application 40000 UDP/DTLS/SCTP webrtc-datachannel\r\n",
        "a=candidate:1 1 udp 2130706431 198.51.100.7 40000 typ host\r\n",
        "a=mid:data\r\n",
        "a=end-of-candidates\r\n",
        "m=audio 40000 UDP/TLS/RTP/SAVPF 0\r\n",
        "a=mid:1\r\n",
        "a=candidate:2 1 udp 2130706431 198.51.100.7 40002 typ host\r\n",
    );
    assert_eq!(
        candidates_from_sdp(sdp),
        vec![
            json!({"candidate": "candidate:1 1 udp 2130706431 198.51.100.7 40000 typ host", "sdpMid": "data", "sdpMLineIndex": 0}),
            json!({"candidate": "candidate:2 1 udp 2130706431 198.51.100.7 40002 typ host", "sdpMid": "1", "sdpMLineIndex": 1}),
        ]
    );
    assert!(
        candidates_from_sdp("v=0\r\na=candidate:x\r\n").is_empty(),
        "session level has none"
    );
}

#[test]
fn the_apps_candidates_are_read_from_strings_or_objects() {
    let (lines, end) = candidate_lines(&[
        json!("a=candidate:1 1 udp 1 192.0.2.40 50000 typ host"),
        json!({"candidate": "candidate:2 1 udp 1 192.0.2.40 50001 typ host"}),
        json!({"candidate": "not a candidate"}),
        json!(7),
    ]);
    assert_eq!(
        lines,
        vec![
            "candidate:1 1 udp 1 192.0.2.40 50000 typ host".to_owned(),
            "candidate:2 1 udp 1 192.0.2.40 50001 typ host".to_owned(),
        ]
    );
    assert!(!end);
    assert!(candidate_lines(&[json!("a=end-of-candidates")]).1);
}

#[test]
fn an_apps_address_is_loopback_and_never_port_zero() {
    for id in [0, 1, 64_510, 64_511, u64::MAX] {
        let address = app_address(ConnectionId(id));
        assert!(address.ip().is_loopback());
        assert!(address.port() >= 1_024);
    }
}

fn listener_config(listen: &str) -> AppClientConfig {
    crate::config::yaml::from_str(&format!(
        concat!(
            "name: apps\n",
            "listen: \"{}\"\n",
            "domain: app.example.invalid\n",
            "auth:\n",
            "  url: http://127.0.0.1:9/auth\n",
        ),
        listen
    ))
    .unwrap()
}

#[tokio::test]
async fn no_listener_means_no_app_lane() {
    let engine = NativeTestEngine::start().await;
    let (inbound, _) = flume::unbounded();
    assert!(start_all(&[], Some(&engine.backend()), &inbound).is_none());
}

#[tokio::test]
async fn an_app_listener_needs_the_native_media_engine() {
    let (inbound, _) = flume::unbounded();
    let configs = [listener_config("127.0.0.1:0")];
    assert!(start_all(&configs, None, &inbound).is_none());
    let set =
        crate::rtpengine::client::RtpEngineSet::new(vec![("127.0.0.1:1".parse().unwrap(), 200, 1)])
            .await
            .unwrap();
    let backend = Arc::new(crate::rtpengine::MediaBackend::RtpEngine(Arc::new(set)));
    assert!(start_all(&configs, Some(&backend), &inbound).is_none());
}

#[tokio::test]
async fn a_listener_on_the_native_engine_serves_notify() {
    let engine = NativeTestEngine::start().await;
    let (inbound, _) = flume::unbounded();
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = probe.local_addr().unwrap();
    drop(probe);
    let configs = [listener_config(&address.to_string())];
    assert!(start_all(&configs, Some(&engine.backend()), &inbound).is_some());
    let client = reqwest::Client::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let response = loop {
        match client
            .request(reqwest::Method::OPTIONS, format!("http://{address}/notify"))
            .send()
            .await
        {
            Ok(response) => break response,
            Err(error) => {
                assert!(tokio::time::Instant::now() < deadline, "{error}");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    };
    assert_eq!(response.status(), reqwest::StatusCode::NO_CONTENT);
}
