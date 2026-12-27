//! `stream_start` with `party`, `mode: "join"` and `whisper_to`, and the
//! prompt verbs with `party`: what each refuses before the call is touched,
//! and what reaches the engine when it is not.

use serde_json::json;

use super::super::media::{parse_stream_mode, stream_start, StreamMode};
use super::{
    attach_bridge, attach_error, attached_reply, parse_shape, party_tag, prompt_error,
    BridgeRequest,
};
use crate::control::protocol::{ControlErrorCode, ControlResult};
use crate::control::registry::ChannelRef;
use crate::control::ControlAdapter;
use crate::rtpengine::client::PlayMediaSource;
use crate::rtpengine::error::RtpEngineError;
use crate::rtpengine::test_native_engine::NativeTestEngine;
use crate::rtpengine::ws_bridge_shape::{TakeoverParty, WsBridgeMode, WsBridgeShape};
use crate::rtpengine::NgFlags;

const CALL_ID: &str = "party-cid@host";
const BOT: &str = "wss://bot.example.net/s";
const ANSWER_SDP: &[u8] = b"v=0\r\no=- 1 1 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 40000 RTP/AVP 0\r\n";

fn channel() -> ChannelRef {
    ChannelRef {
        channel_id: "ch-party".to_string(),
        call_actor_id: "call-uuid".to_string(),
        sip_call_id: CALL_ID.to_string(),
        app: "ivr-app".to_string(),
    }
}

fn refusal(result: &ControlResult) -> (ControlErrorCode, String, serde_json::Value) {
    match result {
        ControlResult::Error {
            code,
            message,
            details,
        } => (
            *code,
            message.clone(),
            details.clone().unwrap_or(serde_json::Value::Null),
        ),
        other => panic!("expected an error, got {other:?}"),
    }
}

fn request(shape: WsBridgeShape) -> BridgeRequest {
    BridgeRequest {
        ws_uri: BOT.to_string(),
        profile: None,
        metadata: None,
        shape,
    }
}

fn takeover(party: TakeoverParty) -> WsBridgeShape {
    WsBridgeShape {
        party: Some(party),
        mode: None,
        whisper_to: None,
    }
}

fn joining(whisper_to: Option<TakeoverParty>) -> WsBridgeShape {
    WsBridgeShape {
        party: None,
        mode: Some(if whisper_to.is_some() {
            WsBridgeMode::Whisper
        } else {
            WsBridgeMode::Join
        }),
        whisper_to,
    }
}

/// The attach frame the engine read, as JSON.
fn attach_frames(engine: &NativeTestEngine) -> Vec<serde_json::Value> {
    engine
        .commands("attach_ws_bridge")
        .iter()
        .map(|command| {
            serde_json::from_str(command.detail.as_deref().expect("the frame"))
                .expect("the frame is JSON")
        })
        .collect()
}

/// A takeover-capable engine holding an answered call, the answerer `tag-b`.
async fn answered_engine() -> NativeTestEngine {
    let engine = NativeTestEngine::start_with_ws_takeover().await;
    engine.admit(CALL_ID);
    engine
        .backend()
        .answer(CALL_ID, "tag-a", "tag-b", ANSWER_SDP, &NgFlags::default())
        .await
        .expect("answered");
    engine
}

#[test]
fn join_is_a_stream_mode() {
    assert_eq!(
        parse_stream_mode(Some(&json!("join")), "stream_start"),
        Ok(StreamMode::Join)
    );
    let refused = parse_stream_mode(Some(&json!("sideways")), "stream_start");
    let ControlResult::Error { message, .. } = refused.expect_err("not a mode") else {
        panic!("a typed error");
    };
    assert!(message.contains("tee/bridge/split/join"), "{message}");
}

#[test]
fn a_bridge_shape_reads_party_and_defaults_to_the_offerer() {
    let none = parse_shape(&json!({}), StreamMode::Bridge).expect("default");
    assert_eq!(none, WsBridgeShape::default());
    let answerer =
        parse_shape(&json!({"party": "answerer"}), StreamMode::Bridge).expect("answerer");
    assert_eq!(answerer, takeover(TakeoverParty::Answerer));
    let offerer = parse_shape(&json!({"party": "offerer"}), StreamMode::Bridge).expect("offerer");
    assert_eq!(offerer, takeover(TakeoverParty::Offerer));
}

#[test]
fn a_join_shape_is_a_whisper_when_it_names_who_hears_it() {
    let join = parse_shape(&json!({}), StreamMode::Join).expect("join");
    assert_eq!(join, joining(None));
    let whisper =
        parse_shape(&json!({"whisper_to": "offerer"}), StreamMode::Join).expect("whisper");
    assert_eq!(whisper, joining(Some(TakeoverParty::Offerer)));
}

/// An unknown party used to go unread (the offerer taken, `bridged` replied);
/// it is refused, naming the argument.
#[tokio::test]
async fn an_unknown_party_is_refused_before_the_call_is_looked_up() {
    for (mode, argument, value) in [
        ("bridge", "party", json!("callee")),
        ("bridge", "party", json!(1)),
        ("bridge", "party", json!("")),
        ("join", "whisper_to", json!("both")),
    ] {
        let mut args = json!({"ws_uri": BOT, "mode": mode});
        args[argument] = value.clone();
        let result = stream_start(&channel(), &args).await;
        let (code, message, details) = refusal(&result);
        assert_eq!(code, ControlErrorCode::BadRequest, "{value}: {message}");
        assert_eq!(details["argument"], argument);
        assert_eq!(details["reason"], "invalid_value");
        assert!(message.contains("offerer"), "{message}");
    }
}

#[tokio::test]
async fn a_tee_and_a_split_refuse_party_and_whisper_to() {
    for mode in ["tee", "split"] {
        for argument in ["party", "whisper_to"] {
            let mut args = json!({"ws_uri": BOT, "mode": mode});
            args[argument] = json!("answerer");
            let result = stream_start(&channel(), &args).await;
            let (code, message, details) = refusal(&result);
            assert_eq!(code, ControlErrorCode::BadRequest, "{mode} {argument}");
            assert_eq!(details["argument"], argument, "{message}");
            assert_eq!(details["reason"], "mode");
        }
    }
}

/// What the engine would refuse is refused here with its token, before the
/// call is touched.
#[tokio::test]
async fn a_shape_the_engine_refuses_is_refused_with_its_token() {
    for (args, argument, token) in [
        (
            json!({"ws_uri": BOT, "mode": "bridge", "whisper_to": "answerer"}),
            "whisper_to",
            "ws-takeover-whisper-to-unexpected",
        ),
        (
            json!({"ws_uri": BOT, "mode": "join", "party": "answerer"}),
            "party",
            "ws-takeover-join-party",
        ),
        (
            json!({"ws_uri": BOT, "mode": "join", "party": "offerer", "whisper_to": "answerer"}),
            "party",
            "ws-takeover-join-party",
        ),
    ] {
        let result = stream_start(&channel(), &args).await;
        let (code, message, details) = refusal(&result);
        assert_eq!(code, ControlErrorCode::BadRequest, "{message}");
        assert_eq!(details["argument"], argument, "{message}");
        assert_eq!(details["token"], token, "{message}");
    }
}

/// Well-formed arguments get as far as the call's media, of which a unit test
/// has none.
#[tokio::test]
async fn a_well_formed_join_looks_for_the_calls_media() {
    for args in [
        json!({"ws_uri": BOT, "mode": "join"}),
        json!({"ws_uri": BOT, "mode": "join", "whisper_to": "offerer"}),
        json!({"ws_uri": BOT, "mode": "bridge", "party": "answerer"}),
    ] {
        let result = stream_start(&channel(), &args).await;
        assert_eq!(refusal(&result).0, ControlErrorCode::NotFound, "{args}");
    }
}

#[tokio::test]
async fn an_answerer_takeover_reaches_the_engine_and_names_the_party() {
    let engine = answered_engine().await;
    let attached = attach_bridge(
        &engine.backend(),
        CALL_ID,
        "tag-a",
        &channel(),
        &request(takeover(TakeoverParty::Answerer)),
    )
    .await;
    assert_eq!(
        attached,
        ControlResult::Ok(json!({"channel": "ch-party", "state": "bridged", "party": "answerer"}))
    );
    let frames = attach_frames(&engine);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0]["call_id"], CALL_ID);
    assert_eq!(frames[0]["from_tag"], "tag-a");
    assert_eq!(frames[0]["ws_uri"], BOT);
    assert_eq!(frames[0]["party"], "answerer");
    assert!(frames[0].get("mode").is_none_or(|mode| mode.is_null()));
}

/// A takeover that names no party is the offerer's, sent as it always was
/// (no `party` on the frame), so an engine without the feature takes it.
#[tokio::test]
async fn a_default_takeover_sends_no_party_and_needs_no_feature() {
    let engine = NativeTestEngine::start().await;
    engine.admit(CALL_ID);
    let attached = attach_bridge(
        &engine.backend(),
        CALL_ID,
        "tag-a",
        &channel(),
        &request(WsBridgeShape::default()),
    )
    .await;
    assert_eq!(
        attached,
        ControlResult::Ok(json!({"channel": "ch-party", "state": "bridged", "party": "offerer"}))
    );
    let frames = attach_frames(&engine);
    assert_eq!(frames.len(), 1);
    assert!(frames[0].get("party").is_none_or(|party| party.is_null()));
}

#[tokio::test]
async fn a_join_and_a_whisper_reach_the_engine_with_their_mode() {
    let engine = answered_engine().await;
    let backend = engine.backend();
    let joined = attach_bridge(
        &backend,
        CALL_ID,
        "tag-a",
        &channel(),
        &request(joining(None)),
    )
    .await;
    assert_eq!(
        joined,
        ControlResult::Ok(json!({"channel": "ch-party", "state": "joined", "mode": "join"}))
    );
    backend
        .detach_ws_bridge(CALL_ID, "tag-a")
        .await
        .expect("detached");
    let whispered = attach_bridge(
        &backend,
        CALL_ID,
        "tag-a",
        &channel(),
        &request(joining(Some(TakeoverParty::Answerer))),
    )
    .await;
    assert_eq!(
        whispered,
        ControlResult::Ok(
            json!({"channel": "ch-party", "state": "joined", "mode": "whisper",
                                 "whisper_to": "answerer"})
        )
    );
    let frames = attach_frames(&engine);
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0]["mode"], "join");
    assert!(frames[0].get("whisper_to").is_none_or(|to| to.is_null()));
    assert_eq!(frames[1]["mode"], "whisper");
    assert_eq!(frames[1]["whisper_to"], "answerer");
    assert_eq!(engine.commands("detach_ws_bridge").len(), 1);
}

/// An engine that does not list the feature a shape needs is
/// `unsupported_verb` naming the argument and the feature, and nothing
/// reaches it.
#[tokio::test]
async fn an_engine_without_the_feature_is_unsupported() {
    let engine = NativeTestEngine::start().await;
    engine.admit(CALL_ID);
    for (shape, argument, feature) in [
        (
            takeover(TakeoverParty::Answerer),
            "party",
            "ws_takeover_party",
        ),
        (joining(None), "mode", "ws_bridge_join"),
        (
            joining(Some(TakeoverParty::Offerer)),
            "mode",
            "ws_bridge_join",
        ),
    ] {
        let result = attach_bridge(
            &engine.backend(),
            CALL_ID,
            "tag-a",
            &channel(),
            &request(shape),
        )
        .await;
        let (code, message, details) = refusal(&result);
        assert_eq!(code, ControlErrorCode::UnsupportedVerb, "{message}");
        assert_eq!(details["argument"], argument);
        assert_eq!(details["feature"], feature);
        assert_eq!(details["reason"], "engine_feature");
    }
    assert!(engine.commands("attach_ws_bridge").is_empty());
}

/// The engine's own refusal comes back with its token: the call's state is
/// `invalid_state`, an argument is `bad_request`.
#[tokio::test]
async fn an_answerer_takeover_of_an_unanswered_call_is_the_calls_state() {
    let engine = NativeTestEngine::start_with_ws_takeover().await;
    engine.admit(CALL_ID);
    let result = attach_bridge(
        &engine.backend(),
        CALL_ID,
        "tag-a",
        &channel(),
        &request(takeover(TakeoverParty::Answerer)),
    )
    .await;
    let (code, message, details) = refusal(&result);
    assert_eq!(code, ControlErrorCode::InvalidState, "{message}");
    assert_eq!(details["token"], "ws-takeover-no-answerer");
    assert!(message.contains("ws-takeover-no-answerer"), "{message}");
}

#[test]
fn each_takeover_token_maps_to_its_code_and_argument() {
    for (token, code, argument) in [
        (
            "ws-takeover-whisper-to-missing",
            ControlErrorCode::BadRequest,
            Some("whisper_to"),
        ),
        (
            "ws-takeover-whisper-to-unexpected",
            ControlErrorCode::BadRequest,
            Some("whisper_to"),
        ),
        (
            "ws-takeover-join-party",
            ControlErrorCode::BadRequest,
            Some("party"),
        ),
        (
            "ws-takeover-join-profile",
            ControlErrorCode::BadRequest,
            Some("profile"),
        ),
        (
            "ws-takeover-mode-mismatch",
            ControlErrorCode::InvalidState,
            None,
        ),
        (
            "ws-takeover-no-answerer",
            ControlErrorCode::InvalidState,
            None,
        ),
        (
            "ws-takeover-party-mismatch",
            ControlErrorCode::InvalidState,
            None,
        ),
    ] {
        let error =
            RtpEngineError::EngineError(format!("attach_ws_bridge: {token}: the engine's text"));
        let (got, message, details) = refusal(&attach_error(error));
        assert_eq!(got, code, "{token}");
        assert_eq!(details["token"], token);
        assert!(message.contains("the engine's text"), "{message}");
        match argument {
            Some(argument) => assert_eq!(details["argument"], argument, "{token}"),
            None => assert!(details.get("argument").is_none(), "{token}"),
        }
    }
}

#[test]
fn the_reply_names_what_was_attached() {
    assert_eq!(
        attached_reply("ch", &WsBridgeShape::default()),
        json!({"channel": "ch", "state": "bridged", "party": "offerer"})
    );
    assert_eq!(
        attached_reply("ch", &joining(Some(TakeoverParty::Offerer))),
        json!({"channel": "ch", "state": "joined", "mode": "whisper", "whisper_to": "offerer"})
    );
}

#[test]
fn a_prompt_party_resolves_to_its_tag() {
    let tag = |party, answerer: Option<&str>| {
        party_tag(
            party,
            "tag-a".to_string(),
            answerer.map(str::to_string),
            "play",
        )
    };
    assert_eq!(tag(None, Some("tag-b")), Ok("tag-a".to_string()));
    assert_eq!(
        tag(Some(TakeoverParty::Offerer), Some("tag-b")),
        Ok("tag-a".to_string())
    );
    assert_eq!(
        tag(Some(TakeoverParty::Answerer), Some("tag-b")),
        Ok("tag-b".to_string())
    );
    let refused = tag(Some(TakeoverParty::Answerer), None).expect_err("no answerer");
    let (code, _message, details) = refusal(&refused);
    assert_eq!(code, ControlErrorCode::InvalidState);
    assert_eq!(details["argument"], "party");
    assert_eq!(details["reason"], "no_answerer");
}

#[tokio::test]
async fn a_prompt_verb_refuses_an_unknown_party_before_the_call_is_looked_up() {
    use crate::control::{AdapterCommand, CommandOrigin, ResolvedTarget};
    let adapter = super::super::SipControlAdapter::new();
    for verb in ["play", "dtmf", "stop"] {
        let args = json!({"party": "callee", "file": "/srv/prompts/hello.wav", "digits": "1"});
        let result = adapter
            .apply(AdapterCommand {
                verb: verb.to_string(),
                args,
                target: ResolvedTarget::Channel(channel()),
                origin: CommandOrigin {
                    app: "ivr-app".to_string(),
                    conn_id: 1,
                },
            })
            .await;
        let (code, _message, details) = refusal(&result);
        assert_eq!(code, ControlErrorCode::BadRequest, "{verb}");
        assert_eq!(details["argument"], "party", "{verb}");
        assert_eq!(details["verb"], verb);
    }
}

/// While a bot holds the answerer, a prompt to the answerer is refused with
/// the engine's token as the call's state; the parked offerer hears it.
#[tokio::test]
async fn a_prompt_to_the_taken_party_is_refused_and_the_parked_party_hears_it() {
    let engine = answered_engine().await;
    let backend = engine.backend();
    attach_bridge(
        &backend,
        CALL_ID,
        "tag-a",
        &channel(),
        &request(takeover(TakeoverParty::Answerer)),
    )
    .await;

    let refused = backend
        .play_dtmf(CALL_ID, "tag-b", "5", None, None, None, None)
        .await
        .expect_err("the answerer is taken");
    let (code, _message, details) = refusal(&prompt_error(refused, "dtmf"));
    assert_eq!(code, ControlErrorCode::InvalidState);
    assert_eq!(details["token"], "play-dtmf-party-taken-over");
    assert_eq!(details["argument"], "party");

    let refused = backend
        .play_media(
            CALL_ID,
            "tag-b",
            &PlayMediaSource::Tone("ringback".to_string()),
            None,
            None,
            None,
            None,
            false,
            None,
            false,
        )
        .await
        .expect_err("the answerer is taken");
    let (code, _message, details) = refusal(&prompt_error(refused, "play"));
    assert_eq!(code, ControlErrorCode::InvalidState);
    assert_eq!(details["token"], "play-media-party-taken-over");

    backend
        .play_dtmf(CALL_ID, "tag-a", "5", None, None, None, None)
        .await
        .expect("the parked offerer hears it");
    let sent = engine.commands("play_dtmf");
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[1].from_tag, "tag-a");
    assert_eq!(sent[1].dtmf.as_deref(), Some("5"));
}

#[test]
fn describe_names_the_party_and_the_join() {
    let schema = super::super::SipControlAdapter::new().describe();
    let summary = |name: &str| {
        schema
            .verbs
            .iter()
            .find(|verb| verb.verb == name)
            .map(|verb| verb.summary.clone())
            .expect("described")
    };
    let stream_start = summary("stream_start");
    for expected in [
        "mode=join",
        "ws_takeover_party",
        "ws_bridge_join",
        "whisper_to",
    ] {
        assert!(
            stream_start.contains(expected),
            "{expected}: {stream_start}"
        );
    }
    for verb in ["play", "stop", "dtmf"] {
        assert!(summary(verb).contains("party"), "{verb}");
    }
}
