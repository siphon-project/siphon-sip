use super::super::scope::CallScopes;
use super::*;
use crate::rtpengine::test_native_engine::NativeTestEngine;
use crate::rtpengine::MediaBackend;

fn scope(name: &str) -> CallScope {
    CallScope::per_call(name).expect("a valid scope")
}

#[test]
fn a_scoped_key_is_never_a_call_id() {
    assert_eq!(scoped_key("call-1", None), "call-1");
    let key = scoped_key("call-1", Some(&scope("orig")));
    assert_eq!(key, "call-1\norig");
    assert_ne!(key, scoped_key("call-1", Some(&scope("term"))));
}

#[test]
fn a_per_call_scope_is_held_to_the_node_scopes_rules() {
    assert!(CallScope::per_call("orig-2_b").is_ok());
    for refused in ["", "has space", "semi;colon", &"x".repeat(65)] {
        let error = CallScope::per_call(refused).expect_err(refused);
        assert!(error.contains("scope="), "{error}");
    }
}

#[test]
fn a_named_scope_is_the_connections_and_the_names_are_bounded() {
    let scopes = CallScopes::new(None);
    let orig = serde_json::json!({"event": "media_timeout", "call_id": "c", "scope": "orig"});
    assert!(!scopes.accepts(&orig), "not named yet");
    scopes.name(&scope("orig")).expect("named");
    scopes.name(&scope("orig")).expect("naming again is free");
    assert!(scopes.accepts(&orig));
    assert_eq!(scopes.named_count(), 1);

    for index in 1..256 {
        scopes
            .name(&scope(&format!("s{index}")))
            .expect("under the cap");
    }
    let error = scopes
        .name(&scope("one-too-many"))
        .expect_err("over the cap");
    assert!(error.to_string().contains("256"), "{error}");
}

#[test]
fn a_node_info_without_the_feature_refuses_a_per_call_scope() {
    let node_info = |features: &[&str]| -> siphon_rtp_proto::CmdResult {
        serde_json::from_value(serde_json::json!({
            "result": "node_info",
            "node": {
                "node_id": "engine-1",
                "version": "0.13.0",
                "media_addresses": ["192.0.2.10"],
                "codecs": ["PCMU"],
                "features": features,
                "max_sessions": 0,
                "draining": false,
            },
        }))
        .expect("a node_info result")
    };
    assert!(super::require_scope_feature(node_info(&["scope"]), "scope=x").is_ok());
    let error = super::require_scope_feature(node_info(&["relay"]), "scope=\"orig\" was named")
        .expect_err("no scope feature");
    assert!(error.to_string().contains("0.13.0"), "{error}");
}

#[tokio::test]
async fn two_scopes_of_one_call_id_are_two_engine_calls() {
    let engine = NativeTestEngine::start().await;
    let backend = engine.backend();
    let flags = NgFlags::default();
    let (orig, term) = (scope("orig"), scope("term"));

    backend
        .offer_in(Some(&orig), "call-1", "tag-a", b"v=0\r\n", &flags)
        .await
        .expect("orig offered");
    backend
        .offer_in(Some(&term), "call-1", "tag-a", b"v=0\r\n", &flags)
        .await
        .expect("term offered");
    assert!(engine.holds_in(Some("orig"), "call-1"));
    assert!(engine.holds_in(Some("term"), "call-1"));
    assert!(!engine.holds("call-1"), "nothing anchored unscoped");
    assert_eq!(backend.active_sessions(), 2);

    backend
        .answer_in(Some(&term), "call-1", "tag-a", "tag-b", b"v=0\r\n", &flags)
        .await
        .expect("term answered on its own call");
    backend
        .reoffer_in(Some(&orig), "call-1", "tag-a", b"v=0\r\n", &flags)
        .await
        .expect("orig re-offered on its own call");

    backend
        .delete_in(Some(&orig), "call-1", "tag-a")
        .await
        .expect("orig deleted");
    assert!(engine.holds_in(Some("term"), "call-1"), "term untouched");
    backend
        .delete_call_in(Some(&term), "call-1")
        .await
        .expect("term deleted by id");
    assert_eq!(engine.held_count(), 0);
    assert_eq!(backend.active_sessions(), 0);
}

#[tokio::test]
async fn a_node_scope_named_per_call_is_the_node_scope() {
    let engine = NativeTestEngine::start().await;
    let (event_tx, _event_rx) = tokio::sync::mpsc::channel(16);
    let set = SiphonRtpClientSet::with_scope(
        vec![(engine.address(), 2000, 1)],
        None,
        Some(scope("pcscf")),
        5_000,
        event_tx,
    )
    .expect("a set");
    let backend = MediaBackend::SiphonRtp(set);
    assert!(backend.is_node_scope(&scope("pcscf")));
    assert!(!backend.is_node_scope(&scope("orig")));
    backend
        .offer_in(None, "call-1", "tag-a", b"v=0\r\n", &NgFlags::default())
        .await
        .expect("offered");
    assert!(engine.holds_in(Some("pcscf"), "call-1"));
}

fn data_call() -> AppAssociation {
    AppAssociation {
        data_call_id: "data-1".to_owned(),
        data_from_tag: "data-tag".to_owned(),
        app_tag: "app-tag".to_owned(),
    }
}

fn associated(engine: &NativeTestEngine, verb: &str) -> Option<siphon_rtp_proto::Association> {
    engine
        .commands(verb)
        .last()
        .expect("the verb reached the engine")
        .association
        .clone()
}

#[tokio::test]
async fn a_bound_phone_call_names_the_apps_data_call_on_offer_and_answer() {
    let engine = NativeTestEngine::start().await;
    let (event_tx, _event_rx) = tokio::sync::mpsc::channel(16);
    let set = SiphonRtpClientSet::new(vec![(engine.address(), 2000, 1)], None, 5_000, event_tx)
        .expect("a set");
    let flags = NgFlags::default();

    // Control: an unbound call carries no association.
    set.offer_in(None, "plain-1", "tag-a", b"v=0\r\n", &flags)
        .await
        .expect("offered");
    assert_eq!(associated(&engine, "offer"), None);

    set.bind_app_call("phone-1", data_call(), None);
    set.offer_in(None, "phone-1", "app-tag", b"v=0\r\n", &flags)
        .await
        .expect("the app's offer");
    let near = associated(&engine, "offer").expect("the app's offer names the data call");
    assert_eq!(near.call_id, "data-1");
    assert_eq!(near.from_tag, "data-tag");
    assert_eq!(near.side, siphon_rtp_proto::AssociationSide::Near);

    set.answer_in(None, "phone-1", "app-tag", "far-tag", b"v=0\r\n", &flags)
        .await
        .expect("the far answer");
    assert_eq!(
        associated(&engine, "answer").map(|association| association.side),
        Some(siphon_rtp_proto::AssociationSide::Near)
    );

    set.bind_app_call("phone-2", data_call(), None);
    set.offer_in(None, "phone-2", "desk-tag", b"v=0\r\n", &flags)
        .await
        .expect("a desk phone rings the app");
    assert_eq!(
        associated(&engine, "offer").map(|association| association.side),
        Some(siphon_rtp_proto::AssociationSide::Far)
    );
}

#[tokio::test]
async fn deleting_a_bound_phone_call_drains_its_binding() {
    let engine = NativeTestEngine::start().await;
    let (event_tx, _event_rx) = tokio::sync::mpsc::channel(16);
    let set = SiphonRtpClientSet::new(vec![(engine.address(), 2000, 1)], None, 5_000, event_tx)
        .expect("a set");
    let flags = NgFlags::default();
    for call in 0..20 {
        let call_id = format!("phone-{call}");
        set.bind_app_call(&call_id, data_call(), None);
        set.offer_in(None, &call_id, "app-tag", b"v=0\r\n", &flags)
            .await
            .expect("offered");
    }
    assert_eq!(set.app_calls(), 20);
    for call in 0..10 {
        set.delete_in(None, &format!("phone-{call}"), "app-tag")
            .await
            .expect("deleted by tag");
    }
    for call in 10..20 {
        set.delete_call_in(None, &format!("phone-{call}"))
            .await
            .expect("deleted by id");
    }
    assert_eq!(set.app_calls(), 0);
    // The next offer on a reused id is an ordinary call again.
    set.offer_in(None, "phone-0", "app-tag", b"v=0\r\n", &flags)
        .await
        .expect("offered");
    assert_eq!(associated(&engine, "offer"), None);
}

#[tokio::test]
async fn a_bound_phone_call_follows_the_data_call_to_its_instance() {
    let first = NativeTestEngine::start().await;
    let second = NativeTestEngine::start().await;
    let (event_tx, _event_rx) = tokio::sync::mpsc::channel(16);
    let set = SiphonRtpClientSet::new(
        vec![(first.address(), 2000, 1), (second.address(), 2000, 1)],
        None,
        5_000,
        event_tx,
    )
    .expect("a set");
    let flags = NgFlags::default();
    let offer = concat!(
        "v=0\r\n",
        "o=- 1 1 IN IP4 192.0.2.1\r\n",
        "s=-\r\n",
        "t=0 0\r\n",
        "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n",
    );
    // Round-robin would put consecutive new calls on alternate instances, so
    // each data call lands somewhere and its phone call must follow it there.
    for call in 0..4 {
        let data_call_id = format!("data-{call}");
        set.answer_local(&data_call_id, "data-tag", offer, &flags)
            .await
            .expect("the app's data-only call");
        let phone = format!("phone-{call}");
        set.bind_app_call(
            &phone,
            AppAssociation {
                data_call_id: data_call_id.clone(),
                ..data_call()
            },
            None,
        );
        set.offer_in(None, &phone, "app-tag", b"v=0\r\n", &flags)
            .await
            .expect("offered");
        let data_on_first = first.holds(&data_call_id);
        assert_eq!(
            first.holds(&phone),
            data_on_first,
            "call {call}: the phone call is on the data call's instance"
        );
        assert_eq!(second.holds(&phone), !data_on_first, "call {call}");
    }
}

#[tokio::test]
async fn deleting_a_bound_phone_call_tells_the_session_that_bound_it() {
    let engine = NativeTestEngine::start().await;
    let (event_tx, _event_rx) = tokio::sync::mpsc::channel(16);
    let set = SiphonRtpClientSet::new(vec![(engine.address(), 2000, 1)], None, 5_000, event_tx)
        .expect("a set");
    let (notice, released) = flume::unbounded();
    set.bind_app_call("phone-1", data_call(), Some(notice));
    set.offer_in(None, "phone-1", "app-tag", b"v=0\r\n", &NgFlags::default())
        .await
        .expect("offered");
    assert!(released.try_recv().is_err(), "the phone call is live");
    set.delete_in(None, "phone-1", "app-tag")
        .await
        .expect("deleted");
    assert_eq!(released.try_recv(), Ok("phone-1".to_owned()));
}
