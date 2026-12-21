use super::*;
use crate::sip::parser::parse_sip_message_bytes;

fn invite(request_uri: &str, from: &str) -> SipMessage {
    let raw = format!(
        concat!(
            "INVITE {} SIP/2.0\r\n",
            "Via: SIP/2.0/APP 192.0.2.1:9443;branch=z9hG4bK-b2b-1\r\n",
            "Max-Forwards: 70\r\n",
            "From: {};tag=b2b-from\r\n",
            "To: <{}>\r\n",
            "Call-ID: b2b-call-1\r\n",
            "CSeq: 1 INVITE\r\n",
            "Contact: <sip:b2bua@192.0.2.1:9443;transport=app>\r\n",
            "Content-Length: 0\r\n",
            "\r\n",
        ),
        request_uri, from, request_uri
    );
    parse_sip_message_bytes(raw.as_bytes()).expect("invite")
}

#[test]
fn the_identity_called_is_the_request_uris_user_unescaped() {
    let called = invite(
        "sip:h%3Aaaaa@app.example.invalid",
        "<sip:+15550100@pbx.example.invalid>",
    );
    assert_eq!(called_identity(&called).as_deref(), Some("h:aaaa"));
    let nobody = invite(
        "sip:app.example.invalid",
        "<sip:+15550100@pbx.example.invalid>",
    );
    assert_eq!(called_identity(&nobody), None, "no user, no identity");
}

#[test]
fn the_caller_is_the_from_user_with_its_display_name() {
    let named = invite(
        "sip:h%3Aaaaa@app.example.invalid",
        "\"Front Desk\" <sip:+15550100@pbx.example.invalid>",
    );
    assert_eq!(
        calling_party(&named),
        ("+15550100".to_owned(), Some("Front Desk".to_owned()))
    );
    let app_caller = invite(
        "sip:h%3Aaaaa@app.example.invalid",
        "<sip:h%3Abbbb@app.example.invalid>",
    );
    assert_eq!(
        calling_party(&app_caller),
        ("h:bbbb".to_owned(), None),
        "another app's identity, unescaped"
    );
    let anonymous = invite(
        "sip:h%3Aaaaa@app.example.invalid",
        "\"\" <sip:anonymous.invalid>",
    );
    assert_eq!(
        calling_party(&anonymous),
        ("sip:anonymous.invalid".to_owned(), None),
        "a URI with no user is the caller itself"
    );
}

mod driven {
    //! The front door's task against a loopback webhook, siphon's inbound
    //! queue and stand-in device sessions.

    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use axum::extract::State;
    use axum::http::StatusCode;
    use axum::routing::post;
    use axum::{Json, Router};
    use serde_json::{json, Value};

    use super::super::*;
    use crate::rtpengine::test_native_engine::{NativeTestEngine, NATIVE_ENGINE_DATA_OFFER};
    use crate::sip::message::StartLine;
    use crate::sip::parser::parse_sip_message_bytes;

    const OFFER: &str = concat!(
        "v=0\r\n",
        "o=- 1 1 IN IP4 192.0.2.10\r\n",
        "s=-\r\n",
        "t=0 0\r\n",
        "c=IN IP4 192.0.2.10\r\n",
        "m=audio 40000 RTP/AVP 0\r\n",
    );
    const ANSWER: &str = concat!(
        "v=0\r\n",
        "o=- 5 1 IN IP4 198.51.100.7\r\n",
        "s=-\r\n",
        "t=0 0\r\n",
        "c=IN IP4 198.51.100.7\r\n",
        "m=audio 41000 RTP/AVP 0\r\n",
    );
    const WAIT: Duration = Duration::from_secs(5);

    #[derive(Default)]
    struct Webhook {
        /// The wake answer; a pushed one by default.
        wake: Mutex<Option<(StatusCode, String)>>,
        posted: Mutex<Vec<Value>>,
    }

    impl Webhook {
        fn posted(&self, kind: &str) -> Vec<Value> {
            self.posted
                .lock()
                .unwrap()
                .iter()
                .filter(|body| body["type"] == kind)
                .cloned()
                .collect()
        }
    }

    async fn answer(
        State(webhook): State<Arc<Webhook>>,
        Json(body): Json<Value>,
    ) -> (StatusCode, String) {
        let wake = body["type"] == "wake";
        webhook.posted.lock().unwrap().push(body);
        if !wake {
            return (StatusCode::NO_CONTENT, String::new());
        }
        webhook
            .wake
            .lock()
            .unwrap()
            .clone()
            .unwrap_or((StatusCode::OK, json!({"ok": true, "pushed": 1}).to_string()))
    }

    async fn webhook() -> (Arc<Webhook>, SocketAddr) {
        let webhook = Arc::new(Webhook::default());
        let app = Router::new()
            .route("/wake", post(answer))
            .with_state(Arc::clone(&webhook));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (webhook, address)
    }

    struct Door {
        door: Arc<FrontDoor>,
        sip: flume::Receiver<InboundMessage>,
        connections: Arc<AppConnections>,
        engine: NativeTestEngine,
    }

    /// A door whose engine makes data-only offers, as siphon-rtp 1.2.0 does.
    async fn open(wake: Option<(SocketAddr, Duration)>) -> Door {
        open_on(NativeTestEngine::start_with_offer_local().await, wake)
    }

    fn open_on(engine: NativeTestEngine, wake: Option<(SocketAddr, Duration)>) -> Door {
        let (inbound, sip) = flume::unbounded();
        let connections = Arc::new(AppConnections::default());
        let wake = wake.map(|(address, answer_timeout)| Wake {
            client: WakeClient::new(
                format!("http://{address}/wake"),
                Duration::from_millis(500),
                None,
            )
            .unwrap(),
            answer_timeout,
        });
        let door = start(DoorSetup {
            listener: Arc::from("apps"),
            endpoint: Endpoint {
                domain: "app.example.invalid".to_owned(),
                sent_by: "192.0.2.1:9443".to_owned(),
            },
            connection_id: ConnectionId(900),
            remote_addr: "127.0.0.2:5060".parse().unwrap(),
            local_addr: "192.0.2.1:9443".parse().unwrap(),
            wake,
            backend: engine.backend(),
            data_flags: crate::rtpengine::profile::NgFlags::default(),
            inbound,
            connections: connections.clone(),
            clock: || 1_764_600_000_000,
        });
        Door {
            door,
            sip,
            connections,
            engine,
        }
    }

    fn request(
        method: &str,
        call_id: &str,
        cseq: u32,
        to_tag: Option<&str>,
        body: &str,
    ) -> SipMessage {
        let to_tag = to_tag.map(|tag| format!(";tag={tag}")).unwrap_or_default();
        let raw = format!(
            concat!(
                "{method} sip:h%3Aaaaa@app.example.invalid SIP/2.0\r\n",
                "Via: SIP/2.0/APP 127.0.0.2:5060;branch=z9hG4bK-{call_id}-{cseq}\r\n",
                "Max-Forwards: 70\r\n",
                "From: \"Front Desk\" <sip:+15550100@pbx.example.invalid>;tag=b2b-from\r\n",
                "To: <sip:h%3Aaaaa@app.example.invalid>{to_tag}\r\n",
                "Call-ID: {call_id}\r\n",
                "CSeq: {cseq} {method}\r\n",
                "Contact: <sip:b2bua@127.0.0.2:5060;transport=app>\r\n",
                "Content-Type: application/sdp\r\n",
                "Content-Length: {length}\r\n",
                "\r\n",
                "{body}",
            ),
            method = method,
            call_id = call_id,
            cseq = cseq,
            to_tag = to_tag,
            length = body.len(),
            body = body,
        );
        parse_sip_message_bytes(raw.as_bytes()).unwrap()
    }

    fn invite(call_id: &str) -> SipMessage {
        request("INVITE", call_id, 1, None, OFFER)
    }

    /// The next message the front door sends siphon.
    async fn next(door: &Door) -> SipMessage {
        let message = tokio::time::timeout(WAIT, door.sip.recv_async())
            .await
            .expect("the front door answers in time")
            .unwrap();
        assert_eq!(message.connection_id, ConnectionId(900));
        assert_eq!(message.transport, crate::transport::Transport::App);
        parse_sip_message_bytes(&message.data).unwrap()
    }

    fn status(message: &SipMessage) -> (u16, String) {
        match &message.start_line {
            StartLine::Response(line) => (line.status_code, line.reason_phrase.clone()),
            other => panic!("a response, not {other:?}"),
        }
    }

    async fn status_of_next(door: &Door) -> (u16, String) {
        status(&next(door).await)
    }

    /// A stand-in device session on `connection`, as a woken app sets one
    /// up once the call it was woken for has reached the door.
    fn device(door: &Door, connection: u64) -> flume::Receiver<session::Input> {
        session_with(door, connection, &format!("woken-{connection}"))
    }

    /// A stand-in session on `connection` whose `sessionId` is `session_id`.
    fn session_with(
        door: &Door,
        connection: u64,
        session_id: &str,
    ) -> flume::Receiver<session::Input> {
        let (inputs, received) = flume::unbounded();
        door.connections.insert(
            ConnectionId(connection),
            inputs,
            "h:aaaa".to_owned(),
            session_id.to_owned(),
        );
        received
    }

    async fn rung(device: &flume::Receiver<session::Input>) -> (String, String, String) {
        match tokio::time::timeout(WAIT, device.recv_async())
            .await
            .unwrap()
            .unwrap()
        {
            session::Input::Rung {
                sip_call_id,
                offer,
                call_token,
            } => (sip_call_id, offer, call_token),
            other => panic!("a ring, not {other:?}"),
        }
    }

    async fn told(device: &flume::Receiver<session::Input>) -> session::Input {
        tokio::time::timeout(WAIT, device.recv_async())
            .await
            .unwrap()
            .unwrap()
    }

    async fn until(what: &str, check: impl Fn() -> bool) {
        let deadline = tokio::time::Instant::now() + WAIT;
        while !check() {
            assert!(tokio::time::Instant::now() < deadline, "{what}");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// The wake's token, once the webhook has it.
    async fn woken(webhook: &Webhook, count: usize) -> Vec<Value> {
        until("the webhook is posted to", || {
            webhook.posted("wake").len() >= count
        })
        .await;
        webhook.posted("wake")
    }

    #[tokio::test]
    async fn a_call_to_an_app_wakes_it_rings_it_and_is_answered_and_hung_up() {
        let (webhook, address) = webhook().await;
        let door = open(Some((address, Duration::from_secs(30)))).await;
        door.door.send(DoorInput::Sip(invite("call-1")));
        assert_eq!(status_of_next(&door).await.0, 100);
        let wake = woken(&webhook, 1).await.remove(0);
        let token = wake["call_nonce"].as_str().unwrap().to_owned();
        assert_eq!(token.len(), 32);
        // The wake carries the engine's data-only offer for this call.
        assert_eq!(wake["sdp"], NATIVE_ENGINE_DATA_OFFER);
        assert_eq!(
            wake["candidates"],
            json!([{
                "candidate": "candidate:1 1 udp 2130706431 203.0.113.63 54100 typ host",
                "sdpMid": "0",
                "sdpMLineIndex": 0,
            }])
        );
        let offers = door.engine.commands("offer_local");
        assert_eq!(offers.len(), 1);
        let profile = offers[0].profile.clone().unwrap();
        assert_eq!(profile.transport_protocol.as_deref(), Some("UDP/DTLS/SCTP"));
        assert_eq!(profile.ice.as_deref(), Some("force"));
        assert!(offers[0].call_id.starts_with("app-dc-"));
        assert_eq!(wake["listener"], "apps");
        assert_eq!(wake["identity"], "h:aaaa");
        assert_eq!(wake["caller"], "+15550100");
        assert_eq!(wake["caller_display"], "Front Desk");
        assert_eq!(wake["session_id"], "+15550100|h:aaaa");
        assert_eq!(wake["sent_at"], 1_764_600_000_000_u64);
        assert_eq!(wake["expires_at"], 1_764_600_030_000_u64);
        assert_eq!((door.door.calls(), door.door.tokens()), (1, 1));

        let phone = device(&door, 1);
        assert!(door.door.arrived(&token, ConnectionId(1)));
        assert_eq!(
            rung(&phone).await,
            ("call-1".to_owned(), OFFER.to_owned(), token.clone())
        );
        assert_eq!(status_of_next(&door).await.0, 180);

        door.door.send(DoorInput::Device {
            sip_call_id: "call-1".to_owned(),
            device: ConnectionId(1),
            event: DeviceEvent::Answered {
                sdp: ANSWER.to_owned(),
            },
        });
        let ok = next(&door).await;
        assert_eq!(status(&ok).0, 200);
        assert_eq!(ok.body.as_slice(), ANSWER.as_bytes());
        until("the wake is cancelled", || {
            webhook.posted("cancel").len() == 1
        })
        .await;
        let cancel = webhook.posted("cancel").remove(0);
        assert_eq!(cancel["reason"], "answered-elsewhere");
        assert_eq!(cancel["call_nonce"], token.as_str());
        assert_eq!(
            door.door.tokens(),
            1,
            "a late device still finds the call, to be told it was answered elsewhere"
        );

        let to_tag = ok
            .headers
            .to()
            .unwrap()
            .split(";tag=")
            .nth(1)
            .unwrap()
            .to_owned();
        door.door.send(DoorInput::Sip(request(
            "ACK",
            "call-1",
            1,
            Some(&to_tag),
            "",
        )));
        door.door.send(DoorInput::Sip(request(
            "BYE",
            "call-1",
            2,
            Some(&to_tag),
            "",
        )));
        assert_eq!(status_of_next(&door).await.0, 200);
        assert!(matches!(told(&phone).await, session::Input::RungHungUp));
        until("the call is gone", || door.door.calls() == 0).await;
        assert_eq!(door.door.tokens(), 0);
    }

    #[tokio::test]
    async fn the_apps_hang_up_is_a_bye_to_siphon() {
        let (webhook, address) = webhook().await;
        let door = open(Some((address, Duration::from_secs(30)))).await;
        door.door.send(DoorInput::Sip(invite("call-2")));
        next(&door).await;
        let token = woken(&webhook, 1).await[0]["call_nonce"]
            .as_str()
            .unwrap()
            .to_owned();
        let phone = device(&door, 2);
        door.door.arrived(&token, ConnectionId(2));
        rung(&phone).await;
        next(&door).await;
        door.door.send(DoorInput::Device {
            sip_call_id: "call-2".to_owned(),
            device: ConnectionId(2),
            event: DeviceEvent::Answered {
                sdp: ANSWER.to_owned(),
            },
        });
        let ok = next(&door).await;
        let to_tag = ok
            .headers
            .to()
            .unwrap()
            .split(";tag=")
            .nth(1)
            .unwrap()
            .to_owned();
        door.door.send(DoorInput::Sip(request(
            "ACK",
            "call-2",
            1,
            Some(&to_tag),
            "",
        )));
        door.door.send(DoorInput::Device {
            sip_call_id: "call-2".to_owned(),
            device: ConnectionId(2),
            event: DeviceEvent::HungUp,
        });
        let bye = next(&door).await;
        assert!(matches!(bye.method(), Some(Method::Bye)));
        assert_eq!(bye.headers.call_id().map(String::as_str), Some("call-2"));
    }

    #[tokio::test]
    async fn the_first_of_two_devices_to_answer_wins_and_the_other_is_told() {
        let (webhook, address) = webhook().await;
        let door = open(Some((address, Duration::from_secs(30)))).await;
        door.door.send(DoorInput::Sip(invite("call-3")));
        next(&door).await;
        let token = woken(&webhook, 1).await[0]["call_nonce"]
            .as_str()
            .unwrap()
            .to_owned();
        let (phone, tablet) = (device(&door, 3), device(&door, 4));
        door.door.arrived(&token, ConnectionId(3));
        door.door.arrived(&token, ConnectionId(4));
        rung(&phone).await;
        rung(&tablet).await;
        door.door.send(DoorInput::Device {
            sip_call_id: "call-3".to_owned(),
            device: ConnectionId(4),
            event: DeviceEvent::Answered {
                sdp: ANSWER.to_owned(),
            },
        });
        loop {
            if status_of_next(&door).await.0 == 200 {
                break;
            }
        }
        assert!(matches!(
            told(&phone).await,
            session::Input::RingCancelled(CancelReason::AnsweredElsewhere)
        ));
        assert!(tablet.is_empty(), "the winner is not cancelled");
    }

    #[tokio::test]
    async fn a_door_with_no_webhook_refuses_at_once() {
        let door = open(None).await;
        door.door.send(DoorInput::Sip(invite("call-5")));
        let refused = next(&door).await;
        assert_eq!(status(&refused), (480, "App Not Reached".to_owned()));
        assert_eq!(
            refused.headers.get("Reason").map(String::as_str),
            Some("SIP;cause=480;text=\"App Not Reached\"")
        );
        assert_eq!((door.door.calls(), door.door.tokens()), (0, 0));
    }

    /// An app with a channel up to the caller is present: it is rung there,
    /// and the webhook is never posted to, even when there is one.
    #[tokio::test]
    async fn a_session_up_with_the_caller_is_rung_without_a_wake() {
        let (webhook, address) = webhook().await;
        let door = open(Some((address, Duration::from_secs(30)))).await;
        let phone = session_with(&door, 21, "+15550100|h:aaaa");
        door.door.send(DoorInput::Sip(invite("call-21")));
        assert_eq!(status_of_next(&door).await.0, 100);
        let (sip_call_id, offer, token) = rung(&phone).await;
        assert_eq!((sip_call_id.as_str(), offer.as_str()), ("call-21", OFFER));
        assert_eq!(token.len(), 32, "the app's id for the call");
        assert_eq!(status_of_next(&door).await.0, 180);
        door.door.send(DoorInput::Device {
            sip_call_id: "call-21".to_owned(),
            device: ConnectionId(21),
            event: DeviceEvent::Answered {
                sdp: ANSWER.to_owned(),
            },
        });
        assert_eq!(status_of_next(&door).await.0, 200);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(webhook.posted("wake").is_empty(), "no push");
        assert!(webhook.posted("cancel").is_empty(), "no wake to cancel");
    }

    /// A channel the app has up to someone else names another party: the
    /// app is woken for this caller, as before.
    #[tokio::test]
    async fn a_session_with_another_party_does_not_take_the_call() {
        let (webhook, address) = webhook().await;
        let door = open(Some((address, Duration::from_secs(30)))).await;
        let other = session_with(&door, 22, "+15550199|h:aaaa");
        door.door.send(DoorInput::Sip(invite("call-22")));
        assert_eq!(status_of_next(&door).await.0, 100);
        assert_eq!(woken(&webhook, 1).await.len(), 1);
        assert!(other.try_recv().is_err(), "the other session is not rung");
    }

    /// With no webhook, a session up with the caller still takes the call.
    #[tokio::test]
    async fn a_door_with_no_webhook_rings_a_session_up_with_the_caller() {
        let door = open(None).await;
        let phone = session_with(&door, 23, "+15550100|h:aaaa");
        door.door.send(DoorInput::Sip(invite("call-23")));
        assert_eq!(status_of_next(&door).await.0, 100);
        assert_eq!(rung(&phone).await.0, "call-23");
        // Busy after all: with nothing to wake, the call fails.
        door.door.send(DoorInput::Device {
            sip_call_id: "call-23".to_owned(),
            device: ConnectionId(23),
            event: DeviceEvent::Lost,
        });
        let next_status = status_of_next(&door).await;
        let refused = if next_status.0 == 180 {
            status_of_next(&door).await
        } else {
            next_status
        };
        assert_eq!(refused, (480, "Channel Lost".to_owned()));
    }

    /// An app is rung with the caller's media: an INVITE with no offer is
    /// refused before anyone is woken.
    #[tokio::test]
    async fn an_invite_with_no_offer_is_488_and_wakes_nobody() {
        let (webhook, address) = webhook().await;
        let door = open(Some((address, Duration::from_secs(30)))).await;
        door.door
            .send(DoorInput::Sip(request("INVITE", "call-4", 1, None, "")));
        let refused = next(&door).await;
        assert_eq!(status(&refused), (488, "Offer Required".to_owned()));
        assert_eq!(
            refused.headers.get("Reason").map(String::as_str),
            Some("SIP;cause=488;text=\"Offer Required\"")
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(webhook.posted("wake").is_empty());
        assert_eq!((door.door.calls(), door.door.tokens()), (0, 0));
    }

    #[tokio::test]
    async fn a_failed_wake_or_no_device_refuses_with_its_reason() {
        for (status_code, body, phrase) in [
            (StatusCode::BAD_GATEWAY, "{}", "Wake Failed"),
            (
                StatusCode::OK,
                r#"{"ok": false, "status": "no-device"}"#,
                "App Not Reached",
            ),
        ] {
            let (webhook, address) = webhook().await;
            *webhook.wake.lock().unwrap() = Some((status_code, body.to_owned()));
            let door = open(Some((address, Duration::from_secs(30)))).await;
            door.door.send(DoorInput::Sip(invite("call-6")));
            assert_eq!(status_of_next(&door).await.0, 100);
            assert_eq!(status_of_next(&door).await, (480, phrase.to_owned()));
            until("the call is gone", || door.door.calls() == 0).await;
            assert_eq!(door.door.tokens(), 0);
        }
    }

    #[tokio::test]
    async fn no_user_is_not_found_and_a_request_for_no_call_is_481() {
        let door = open(None).await;
        let mut nobody = invite("call-7");
        if let StartLine::Request(line) = &mut nobody.start_line {
            line.request_uri =
                crate::sip::parser::parse_uri_complete("sip:app.example.invalid").unwrap();
        }
        door.door.send(DoorInput::Sip(nobody));
        assert_eq!(status_of_next(&door).await.0, 404);
        door.door
            .send(DoorInput::Sip(request("BYE", "call-8", 2, Some("x"), "")));
        assert_eq!(status_of_next(&door).await.0, 481);
    }

    #[tokio::test]
    async fn a_ring_to_a_session_that_has_gone_loses_the_device() {
        let (webhook, address) = webhook().await;
        let door = open(Some((address, Duration::from_secs(30)))).await;
        door.door.send(DoorInput::Sip(invite("call-9")));
        next(&door).await;
        let token = woken(&webhook, 1).await[0]["call_nonce"]
            .as_str()
            .unwrap()
            .to_owned();
        // A device that arrived, but whose session is not there to ring.
        door.door.arrived(&token, ConnectionId(99));
        let mut codes = Vec::new();
        while codes.last().is_none_or(|(code, _)| *code < 300) {
            codes.push(status_of_next(&door).await);
        }
        assert_eq!(codes.last().unwrap(), &(480, "Channel Lost".to_owned()));
    }

    #[tokio::test]
    async fn an_engine_that_cannot_offer_fails_the_wake_before_the_webhook_hears_of_it() {
        let (webhook, address) = webhook().await;
        // An engine that does not list offer_local.
        let door = open_on(
            NativeTestEngine::start().await,
            Some((address, Duration::from_secs(30))),
        );
        door.door.send(DoorInput::Sip(invite("call-10")));
        assert_eq!(status_of_next(&door).await.0, 100);
        let refused = next(&door).await;
        assert_eq!(status(&refused), (480, "Wake Failed".to_owned()));
        assert_eq!(
            refused.headers.get("Reason").map(String::as_str),
            Some("SIP;cause=480;text=\"Wake Failed\"")
        );
        until("the call is gone", || door.door.calls() == 0).await;
        assert_eq!(door.door.tokens(), 0);
        assert!(webhook.posted("wake").is_empty(), "nobody is woken");
    }

    #[tokio::test]
    async fn a_call_cancelled_before_an_answer_deletes_its_offered_data_call() {
        let (webhook, address) = webhook().await;
        let door = open(Some((address, Duration::from_secs(30)))).await;
        door.door.send(DoorInput::Sip(invite("call-11")));
        next(&door).await;
        woken(&webhook, 1).await;
        let offered = door.engine.commands("offer_local").remove(0).call_id;
        assert_eq!(door.engine.offer_local_pending_count(), 1);
        door.door
            .send(DoorInput::Sip(request("CANCEL", "call-11", 1, None, "")));
        let mut codes = Vec::new();
        while !codes.contains(&487) {
            codes.push(status_of_next(&door).await.0);
        }
        until("the offered data call is deleted", || {
            door.engine
                .commands("delete")
                .iter()
                .any(|delete| delete.call_id == offered)
        })
        .await;
        until("the engine holds nothing pending", || {
            door.engine.offer_local_pending_count() == 0
        })
        .await;
        until("the wake is cancelled", || {
            !webhook.posted("cancel").is_empty()
        })
        .await;
        assert_eq!(webhook.posted("cancel")[0]["reason"], "caller-cancelled");
    }

    #[tokio::test]
    async fn a_reject_from_the_woken_app_is_603_and_deletes_the_offer() {
        let (webhook, address) = webhook().await;
        let door = open(Some((address, Duration::from_secs(30)))).await;
        door.door.send(DoorInput::Sip(invite("call-12")));
        next(&door).await;
        let token = woken(&webhook, 1).await[0]["call_nonce"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(
            door.door.reject(Some(&token), "h:aaaa", Some("+15550100")),
            Ok(())
        );
        assert_eq!(status_of_next(&door).await, (603, "Decline".to_owned()));
        until("the call is gone", || door.door.calls() == 0).await;
        assert_eq!(door.door.tokens(), 0);
        until("the offer is deleted", || {
            door.engine.offer_local_pending_count() == 0
        })
        .await;
        until("the wake is cancelled", || {
            !webhook.posted("cancel").is_empty()
        })
        .await;
        assert_eq!(webhook.posted("cancel")[0]["reason"], "declined");
    }

    /// Calls answered and calls no app came for both leave the door empty.
    #[tokio::test]
    async fn the_door_drains_after_answered_and_timed_out_calls() {
        const CALLS: usize = 20;
        let (webhook, address) = webhook().await;
        let door = open(Some((address, Duration::from_millis(50)))).await;
        for call in 0..CALLS {
            door.door
                .send(DoorInput::Sip(invite(&format!("lapse-{call}"))));
        }
        let mut lapsed = 0;
        while lapsed < CALLS {
            let (code, phrase) = status_of_next(&door).await;
            if code == 480 {
                assert_eq!(phrase, "App Not Reached");
                lapsed += 1;
            }
        }
        let door_two = open(Some((address, Duration::from_secs(30)))).await;
        for call in 0..CALLS {
            let call_id = format!("answered-{call}");
            door_two.door.send(DoorInput::Sip(invite(&call_id)));
            next(&door_two).await;
            let token = woken(&webhook, CALLS + call + 1).await[CALLS + call]["call_nonce"]
                .as_str()
                .unwrap()
                .to_owned();
            let phone = device(&door_two, 1_000 + call as u64);
            door_two
                .door
                .arrived(&token, ConnectionId(1_000 + call as u64));
            rung(&phone).await;
            next(&door_two).await;
            door_two.door.send(DoorInput::Device {
                sip_call_id: call_id.clone(),
                device: ConnectionId(1_000 + call as u64),
                event: DeviceEvent::Answered {
                    sdp: ANSWER.to_owned(),
                },
            });
            let ok = next(&door_two).await;
            let to_tag = ok
                .headers
                .to()
                .unwrap()
                .split(";tag=")
                .nth(1)
                .unwrap()
                .to_owned();
            door_two.door.send(DoorInput::Sip(request(
                "ACK",
                &call_id,
                1,
                Some(&to_tag),
                "",
            )));
            door_two.door.send(DoorInput::Sip(request(
                "BYE",
                &call_id,
                2,
                Some(&to_tag),
                "",
            )));
            assert_eq!(status_of_next(&door_two).await.0, 200);
        }
        until("both doors drain", || {
            (
                door.door.calls(),
                door.door.tokens(),
                door_two.door.calls(),
                door_two.door.tokens(),
            ) == (0, 0, 0, 0)
        })
        .await;
        until("no offered data call is left in either engine", || {
            door.engine.offer_local_pending_count() == 0
                && door_two.engine.offer_local_pending_count() == 0
        })
        .await;
    }
}
