//! An anchored originate that offers early: the INVITE carries the media
//! engine's own offer (`offer_local`), for a peer that refuses an INVITE with
//! no SDP, and the callee's answer completes it (RFC 3264 §5).
//!
//! The leg is anchored as an offerless originate is once answered: a single
//! engine call keyed on the leg's SIP Call-ID, which every media verb resolves.

use super::originate_test_harness::{
    anchored_dispatcher, anchored_params, drain, phone_offer, phone_response, phone_sends,
    pinned_ingress_profiles, requests_to, socket, PINNED_INGRESS,
};
use super::test_dispatcher::{test_dispatcher, TestDispatcher};
use super::*;
use crate::rtpengine::test_native_engine::{NativeTestEngine, NATIVE_ENGINE_LOCAL_OFFER};

const PHONE_TAG: &str = "callee-tag";

/// Anchored originate params to `phone` that offer early.
fn engine_offer_params(phone: &str, profile: &str) -> OriginateParams {
    let mut params = anchored_params(&format!("sip:2101@{phone}"));
    params.media = OriginateMedia::Anchor {
        profile: profile.to_string(),
        ws_uri: None,
        engine_offer: true,
    };
    params
}

/// Stage and dial an early-offer originate, returning the INVITE that left.
fn place(dispatcher: &TestDispatcher, params: OriginateParams) -> (PreparedOriginate, SipMessage) {
    let phone = params.to.trim_start_matches("sip:2101@").to_string();
    let prepared = prepare_originate(&dispatcher.state, params).expect("the originate stages");
    assert!(dial_originate(&dispatcher.state, &prepared));
    let invite = requests_to(&drain(&dispatcher.udp), socket(&phone), Method::Invite)
        .pop()
        .expect("siphon sent the phone an INVITE")
        .message;
    (prepared, invite)
}

fn content_type(message: &SipMessage) -> Option<String> {
    message.headers.get("Content-Type").cloned()
}

/// The INVITE carries the engine's offer, made on an engine call keyed on the
/// leg's own Call-ID and siphon's From-tag.
#[tokio::test(flavor = "multi_thread")]
async fn an_early_offer_originate_carries_the_engines_offer() {
    const PHONE: &str = "198.51.100.51:5060";
    let engine = NativeTestEngine::start_with_offer_local().await;
    let dispatcher = anchored_dispatcher(&engine);
    let (prepared, invite) = place(&dispatcher, engine_offer_params(PHONE, "rtp_passthrough"));

    assert_eq!(
        String::from_utf8_lossy(&invite.body),
        NATIVE_ENGINE_LOCAL_OFFER
    );
    assert_eq!(content_type(&invite).as_deref(), Some("application/sdp"));
    let offers = engine.commands("offer_local");
    assert_eq!(offers.len(), 1, "one engine offer for the INVITE");
    assert_eq!(offers[0].call_id, prepared.sip_call_id);
    assert_eq!(offers[0].from_tag, prepared.from_tag);
    assert_eq!(
        offers[0].sip_call_id.as_deref(),
        Some(prepared.sip_call_id.as_str())
    );
    assert!(engine.commands("answer_local").is_empty());
}

/// Positive control: without `engine_offer` the INVITE goes out offerless
/// and the engine is not asked for anything until the 2xx.
#[tokio::test(flavor = "multi_thread")]
async fn an_offerless_originate_asks_the_engine_for_no_offer() {
    const PHONE: &str = "198.51.100.52:5060";
    let engine = NativeTestEngine::start_with_offer_local().await;
    let dispatcher = anchored_dispatcher(&engine);
    let (_, invite) = place(&dispatcher, anchored_params(&format!("sip:2101@{PHONE}")));
    assert!(invite.body.is_empty());
    assert!(engine.commands("offer_local").is_empty());
}

/// The callee's 2xx answer completes the engine's offer: an `answer` naming
/// the callee's tag, no `answer_local`, an ACK without a body (the answer came
/// in the 2xx, RFC 3261 §13.2.2.4), and media verbs then reach the engine call.
#[tokio::test(flavor = "multi_thread")]
async fn the_callees_answer_completes_the_engines_offer_and_media_plays() {
    const PHONE: &str = "198.51.100.53:5060";
    let engine = NativeTestEngine::start_with_offer_local().await;
    let mut dispatcher = anchored_dispatcher(&engine);
    dispatcher.state.rtpengine_profiles = Some(pinned_ingress_profiles());
    let (prepared, invite) = place(&dispatcher, engine_offer_params(PHONE, PINNED_INGRESS));
    let answered = phone_response(
        &invite,
        200,
        "OK",
        PHONE_TAG,
        &format!("sip:2101@{PHONE}"),
        Some(&phone_offer("198.51.100.53")),
    );
    phone_sends(&dispatcher.state, socket(PHONE), &answered);

    let answers = engine.commands("answer");
    assert_eq!(answers.len(), 1, "the 2xx completed the offer once");
    assert_eq!(answers[0].call_id, prepared.sip_call_id);
    assert_eq!(answers[0].from_tag, prepared.from_tag);
    assert_eq!(answers[0].detail.as_deref(), Some(PHONE_TAG));
    assert_eq!(answers[0].received_from, Some(socket(PHONE).ip()));
    assert!(engine.commands("answer_local").is_empty());
    assert_eq!(engine.offer_local_pending_count(), 0);

    let acks = requests_to(&drain(&dispatcher.udp), socket(PHONE), Method::Ack);
    assert_eq!(acks.len(), 1);
    assert!(acks[0].message.body.is_empty(), "the ACK owes no answer");
    let call = dispatcher
        .state
        .call_actors
        .get_call(&prepared.internal_call_id)
        .expect("the call is up");
    assert_eq!(call.state, CallState::Answered);
    drop(call);

    let sessions = dispatcher.state.rtpengine_sessions.as_ref().expect("store");
    let session = sessions
        .get(&prepared.sip_call_id)
        .expect("the leg's media session");
    assert_eq!(session.from_tag, prepared.from_tag);
    let backend = dispatcher.state.rtpengine_set.clone().expect("backend");
    let played = backend
        .play_media(
            session.rtpengine_id(),
            &session.from_tag,
            &crate::rtpengine::client::PlayMediaSource::File("/tmp/prompt.wav".to_string()),
            None,
            None,
            None,
            None,
            false,
            None,
            false,
        )
        .await;
    assert!(played.is_ok(), "play reaches the answered call: {played:?}");
}

/// A reliable provisional's SDP answers siphon's offer: it is not taken for a
/// callee offer (no `answer_local`, a bare PRACK), and a 2xx that does not
/// repeat it completes the offer with it (RFC 3262 §5).
#[tokio::test(flavor = "multi_thread")]
async fn a_reliable_provisional_answer_completes_the_offer_at_the_2xx() {
    const PHONE: &str = "198.51.100.54:5060";
    let engine = NativeTestEngine::start_with_offer_local().await;
    let dispatcher = anchored_dispatcher(&engine);
    let mut params = engine_offer_params(PHONE, "rtp_passthrough");
    params
        .headers
        .push(("Supported".to_string(), "100rel".to_string()));
    let (prepared, invite) = place(&dispatcher, params);
    let contact = format!("sip:2101@{PHONE}");
    let mut progress = phone_response(
        &invite,
        183,
        "Session Progress",
        PHONE_TAG,
        &contact,
        Some(&phone_offer("198.51.100.54")),
    );
    progress.headers.set("Require", "100rel".to_string());
    progress.headers.set("RSeq", "1".to_string());
    phone_sends(&dispatcher.state, socket(PHONE), &progress);
    let pracks = requests_to(&drain(&dispatcher.udp), socket(PHONE), Method::Prack);
    assert_eq!(pracks.len(), 1);
    assert!(pracks[0].message.body.is_empty(), "nothing to answer");
    assert!(engine.commands("answer_local").is_empty());
    assert!(engine.commands("answer").is_empty(), "completed at the 2xx");

    let answered = phone_response(&invite, 200, "OK", PHONE_TAG, &contact, None);
    phone_sends(&dispatcher.state, socket(PHONE), &answered);
    let answers = engine.commands("answer");
    assert_eq!(answers.len(), 1);
    assert_eq!(answers[0].call_id, prepared.sip_call_id);
    assert!(requests_to(&drain(&dispatcher.udp), socket(PHONE), Method::Bye).is_empty());
}

/// A 2xx with no answer and none given earlier leaves the offer unanswered:
/// the leg is released, ACK then BYE, and its engine call deleted.
#[tokio::test(flavor = "multi_thread")]
async fn a_2xx_without_an_answer_releases_the_leg() {
    const PHONE: &str = "198.51.100.55:5060";
    let engine = NativeTestEngine::start_with_offer_local().await;
    let dispatcher = anchored_dispatcher(&engine);
    let (prepared, invite) = place(&dispatcher, engine_offer_params(PHONE, "rtp_passthrough"));
    let answered = phone_response(
        &invite,
        200,
        "OK",
        PHONE_TAG,
        &format!("sip:2101@{PHONE}"),
        None,
    );
    phone_sends(&dispatcher.state, socket(PHONE), &answered);
    let sent = drain(&dispatcher.udp);
    assert_eq!(requests_to(&sent, socket(PHONE), Method::Ack).len(), 1);
    assert_eq!(requests_to(&sent, socket(PHONE), Method::Bye).len(), 1);
    assert!(dispatcher
        .state
        .call_actors
        .get_call(&prepared.internal_call_id)
        .is_none());
    let sessions = dispatcher.state.rtpengine_sessions.as_ref().expect("store");
    assert!(sessions.get(&prepared.sip_call_id).is_none());
}

/// An answer the engine refuses ends the leg the same way, the engine call
/// included.
#[tokio::test(flavor = "multi_thread")]
async fn an_answer_the_engine_refuses_releases_the_leg() {
    const PHONE: &str = "198.51.100.56:5060";
    let engine = NativeTestEngine::start_with_offer_local().await;
    let dispatcher = anchored_dispatcher(&engine);
    let (prepared, invite) = place(&dispatcher, engine_offer_params(PHONE, "rtp_passthrough"));
    let refused = format!(
        "{}a=x-test-answer-codec-not-offered\r\n",
        phone_offer("198.51.100.56")
    );
    let answered = phone_response(
        &invite,
        200,
        "OK",
        PHONE_TAG,
        &format!("sip:2101@{PHONE}"),
        Some(&refused),
    );
    phone_sends(&dispatcher.state, socket(PHONE), &answered);
    let sent = drain(&dispatcher.udp);
    assert_eq!(requests_to(&sent, socket(PHONE), Method::Bye).len(), 1);
    let sessions = dispatcher.state.rtpengine_sessions.as_ref().expect("store");
    assert!(sessions.get(&prepared.sip_call_id).is_none());
}

/// A callee that declines leaves no engine call behind.
#[tokio::test(flavor = "multi_thread")]
async fn a_declined_early_offer_deletes_its_engine_call() {
    const PHONE: &str = "198.51.100.57:5060";
    let engine = NativeTestEngine::start_with_offer_local().await;
    let dispatcher = anchored_dispatcher(&engine);
    let (prepared, invite) = place(&dispatcher, engine_offer_params(PHONE, "rtp_passthrough"));
    let declined = phone_response(
        &invite,
        486,
        "Busy Here",
        PHONE_TAG,
        &format!("sip:2101@{PHONE}"),
        None,
    );
    phone_sends(&dispatcher.state, socket(PHONE), &declined);
    let sessions = dispatcher.state.rtpengine_sessions.as_ref().expect("store");
    assert!(sessions.get(&prepared.sip_call_id).is_none());
    let deleted = (0..50).any(|_| {
        std::thread::sleep(std::time::Duration::from_millis(20));
        engine
            .commands("delete")
            .iter()
            .any(|delete| delete.call_id == prepared.sip_call_id)
    });
    assert!(deleted, "the engine call was deleted");
}

/// An engine that does not list `offer_local` refuses the originate before
/// anything is placed or kept.
#[tokio::test(flavor = "multi_thread")]
async fn an_engine_without_offer_local_refuses_the_originate() {
    const PHONE: &str = "198.51.100.58:5060";
    let engine = NativeTestEngine::start().await;
    let dispatcher = anchored_dispatcher(&engine);
    let refused = prepare_originate(
        &dispatcher.state,
        engine_offer_params(PHONE, "rtp_passthrough"),
    )
    .expect_err("refused");
    assert!(
        matches!(refused, OriginateError::OfferLocalUnsupported(_)),
        "{refused:?}"
    );
    assert_eq!(dispatcher.state.call_actors.count(), 0);
    let sessions = dispatcher.state.rtpengine_sessions.as_ref().expect("store");
    assert_eq!(sessions.len(), 0);
}

/// No media backend at all: refused the same way.
#[tokio::test(flavor = "multi_thread")]
async fn an_early_offer_without_a_media_backend_is_refused() {
    let dispatcher = test_dispatcher();
    let refused = prepare_originate(
        &dispatcher.state,
        engine_offer_params("198.51.100.59:5060", "rtp_passthrough"),
    )
    .expect_err("refused");
    assert!(
        matches!(refused, OriginateError::OfferLocalUnsupported(_)),
        "{refused:?}"
    );
}

/// The call's `media_flags` and its `ws_uri` shape the engine's offer, as they
/// shape the local answer of an offerless originate, the bridge URI templated
/// with the leg's Call-ID and the tag the engine call is keyed on.
#[tokio::test(flavor = "multi_thread")]
async fn media_flags_and_ws_uri_shape_the_engines_offer() {
    const PHONE: &str = "198.51.100.60:5060";
    let engine = NativeTestEngine::start_with_offer_local().await;
    let dispatcher = anchored_dispatcher(&engine);
    let mut params = engine_offer_params(PHONE, "rtp_passthrough");
    params.media = OriginateMedia::Anchor {
        profile: "rtp_passthrough".to_string(),
        ws_uri: Some("ws://bot.example.com/{call_id}/{from_tag}".to_string()),
        engine_offer: true,
    };
    let media_flags = crate::rtpengine::media_flags::MediaFlags {
        ws_vad_min_speech_ms: Some(60),
        ..crate::rtpengine::media_flags::MediaFlags::default()
    };
    let route = OriginateRoute {
        media_flags: Some(media_flags),
        ..OriginateRoute::default()
    };
    let prepared =
        prepare_originate_routed(&dispatcher.state, params, &route).expect("the originate stages");
    let offers = engine.commands("offer_local");
    assert_eq!(offers.len(), 1);
    let profile = offers[0].profile.as_ref().expect("a profile");
    assert_eq!(profile.ws_vad_min_speech_ms, Some(60));
    assert_eq!(
        profile.ws_uri.as_deref(),
        Some(
            format!(
                "ws://bot.example.com/{}/{}",
                prepared.sip_call_id, prepared.from_tag
            )
            .as_str()
        )
    );
}

/// A trunk that challenges the INVITE (RFC 3261 §22): the credentialed retry
/// carries the same engine offer, the engine call survives the challenge, and
/// the answer to the retry completes it.
#[tokio::test(flavor = "multi_thread")]
async fn a_challenged_early_offer_retries_with_the_same_offer() {
    const PHONE: &str = "198.51.100.50:5060";
    let engine = NativeTestEngine::start_with_offer_local().await;
    let dispatcher = anchored_dispatcher(&engine);
    let (prepared, invite) = place(&dispatcher, engine_offer_params(PHONE, "rtp_passthrough"));
    if let Some(mut call) = dispatcher
        .state
        .call_actors
        .get_call_mut(&prepared.internal_call_id)
    {
        call.a_leg.credentials = Some(Arc::new(crate::b2bua::leg_auth::LegCredentials::new(
            Arc::new(crate::auth::StoredCredentials {
                username: "trunk1".to_string(),
                secret: crate::auth::StoredSecret::Password("secret123".to_string()),
            }),
            crate::b2bua::leg_auth::CredentialSource::Leg,
        )));
    }
    let mut challenge = build_response(&invite, 401, "Unauthorized", None, &[]);
    challenge.headers.set(
        "WWW-Authenticate",
        r#"Digest realm="carrier.example", nonce="abc123", qop="auth", algorithm=MD5"#.to_string(),
    );
    phone_sends(&dispatcher.state, socket(PHONE), &challenge);
    let retry = requests_to(&drain(&dispatcher.udp), socket(PHONE), Method::Invite)
        .pop()
        .expect("a credentialed retry")
        .message;
    assert!(retry.headers.get("Authorization").is_some());
    assert_eq!(retry.body, invite.body, "the retry carries the same offer");
    assert_eq!(engine.commands("offer_local").len(), 1, "no second offer");
    let sessions = dispatcher.state.rtpengine_sessions.as_ref().expect("store");
    assert!(sessions.get(&prepared.sip_call_id).is_some());

    let answered = phone_response(
        &retry,
        200,
        "OK",
        PHONE_TAG,
        &format!("sip:2101@{PHONE}"),
        Some(&phone_offer("198.51.100.50")),
    );
    phone_sends(&dispatcher.state, socket(PHONE), &answered);
    assert_eq!(engine.commands("answer").len(), 1);
    assert_eq!(engine.offer_local_pending_count(), 0);
}
