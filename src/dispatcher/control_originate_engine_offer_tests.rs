//! `originate {media: true, offer: "early"}` over the control rail: the INVITE
//! carries the media engine's own offer, and the refusals are typed.

use super::control_originate_tests::{controller_on, originate};
use super::originate_test_harness::{anchored_dispatcher, drain, requests_to, socket};
use super::*;
use crate::rtpengine::test_native_engine::{NativeTestEngine, NATIVE_ENGINE_LOCAL_OFFER};

/// The INVITE the phone at `phone` was sent, when one was.
fn invite_to(
    controller: &super::control_originate_tests::Controller,
    phone: &str,
) -> Option<SipMessage> {
    requests_to(
        &drain(&controller.dispatcher.udp),
        socket(phone),
        Method::Invite,
    )
    .pop()
    .map(|sent| sent.message)
}

#[tokio::test(flavor = "multi_thread")]
async fn an_early_originate_sends_the_engines_offer() {
    const PHONE: &str = "198.51.100.61:5060";
    let engine = NativeTestEngine::start_with_offer_local().await;
    let controller = controller_on("early-originate", anchored_dispatcher(&engine));
    let reply = originate(
        &controller,
        serde_json::json!({
            "channel": "early-1",
            "to": format!("sip:300@{PHONE}"),
            "media": true,
            "offer": "early",
        }),
    )
    .await;
    assert_eq!(reply["status"], "ok", "{reply}");
    let invite = invite_to(&controller, PHONE).expect("an INVITE");
    assert_eq!(
        String::from_utf8_lossy(&invite.body),
        NATIVE_ENGINE_LOCAL_OFFER
    );
    assert_eq!(engine.commands("offer_local").len(), 1);
}

/// `delayed`, like no `offer`, sends the INVITE offerless.
#[tokio::test(flavor = "multi_thread")]
async fn a_delayed_originate_stays_offerless() {
    const PHONE: &str = "198.51.100.62:5060";
    let engine = NativeTestEngine::start_with_offer_local().await;
    let controller = controller_on("delayed-originate", anchored_dispatcher(&engine));
    let reply = originate(
        &controller,
        serde_json::json!({
            "channel": "delayed-1",
            "to": format!("sip:300@{PHONE}"),
            "media": true,
            "offer": "delayed",
        }),
    )
    .await;
    assert_eq!(reply["status"], "ok", "{reply}");
    let invite = invite_to(&controller, PHONE).expect("an INVITE");
    assert!(invite.body.is_empty());
    assert!(engine.commands("offer_local").is_empty());
}

/// An early offer is the engine's: one beside the controller's own `sdp`, or a
/// value that is neither `early` nor `delayed`, is refused before anything is
/// placed.
#[tokio::test(flavor = "multi_thread")]
async fn an_early_originate_with_an_offer_of_its_own_or_a_bad_value_is_bad_request() {
    const PHONE: &str = "198.51.100.63:5060";
    let engine = NativeTestEngine::start_with_offer_local().await;
    let controller = controller_on("early-refusals", anchored_dispatcher(&engine));
    for (channel, args, reason) in [
        (
            "own-offer",
            serde_json::json!({ "sdp": "v=0\r\n", "offer": "early" }),
            Some("own_offer"),
        ),
        (
            "bad-value",
            serde_json::json!({ "media": true, "offer": "late" }),
            None,
        ),
    ] {
        let mut args = args;
        args["channel"] = serde_json::json!(channel);
        args["to"] = serde_json::json!(format!("sip:300@{PHONE}"));
        let reply = originate(&controller, args.clone()).await;
        assert_eq!(reply["status"], "error", "{args}: {reply}");
        assert_eq!(reply["error"]["code"], "bad_request", "{reply}");
        if let Some(reason) = reason {
            assert_eq!(reply["error"]["details"]["reason"], reason, "{reply}");
        }
    }
    assert!(invite_to(&controller, PHONE).is_none());
    assert!(engine.commands("offer_local").is_empty());
}

/// An engine that cannot make an offer of its own: `unsupported_verb` with
/// `reason: "no_offer_local"`, no INVITE and no engine call.
#[tokio::test(flavor = "multi_thread")]
async fn an_early_originate_on_an_engine_without_offer_local_is_refused_by_name() {
    const PHONE: &str = "198.51.100.64:5060";
    let engine = NativeTestEngine::start().await;
    let controller = controller_on("early-unsupported", anchored_dispatcher(&engine));
    let reply = originate(
        &controller,
        serde_json::json!({
            "channel": "early-unsupported-1",
            "to": format!("sip:300@{PHONE}"),
            "media": true,
            "offer": "early",
        }),
    )
    .await;
    assert_eq!(reply["status"], "error", "{reply}");
    assert_eq!(reply["error"]["code"], "unsupported_verb", "{reply}");
    assert_eq!(
        reply["error"]["details"]["reason"], "no_offer_local",
        "{reply}"
    );
    assert!(invite_to(&controller, PHONE).is_none());
    assert!(!controller.bus.channel_exists("early-unsupported-1"));
}

/// `originate {aor}` offers early on every leg: each phone gets an offer of
/// its own engine call, the one that answers completes its own, and the leg
/// that loses has its engine call deleted with it.
#[tokio::test(flavor = "multi_thread")]
async fn every_leg_of_an_aor_originate_offers_early_and_the_loser_releases_its_offer() {
    use super::originate_test_harness::{phone_offer, phone_response, phone_sends};
    const DESK: &str = "198.51.100.65:5060";
    const MOBILE: &str = "198.51.100.66:5060";
    let aor = "sip:3165@siphon.example.com";
    for (contact, q) in [(DESK, 1.0), (MOBILE, 0.5)] {
        crate::script::api::test_registrar()
            .save_with_source(
                aor,
                parse_uri_standalone(&format!("sip:3165@{contact}")).expect("a contact URI"),
                3600,
                q,
                format!("register-{contact}"),
                1,
                None,
                None,
            )
            .expect("the binding saves");
    }
    let engine = NativeTestEngine::start_with_offer_local().await;
    let controller = controller_on("early-aor", anchored_dispatcher(&engine));
    let reply = originate(
        &controller,
        serde_json::json!({ "channel": "early-aor-1", "aor": aor, "media": true, "offer": "early" }),
    )
    .await;
    assert_eq!(reply["status"], "ok", "{reply}");
    let sent = drain(&controller.dispatcher.udp);
    let desk = requests_to(&sent, socket(DESK), Method::Invite)
        .pop()
        .expect("the desk's INVITE")
        .message;
    let mobile = requests_to(&sent, socket(MOBILE), Method::Invite)
        .pop()
        .expect("the mobile's INVITE")
        .message;
    let call_id = |invite: &SipMessage| invite.headers.call_id().cloned().expect("a Call-ID");
    let offers = engine.commands("offer_local");
    assert_eq!(offers.len(), 2, "one engine offer per leg");
    for invite in [&desk, &mobile] {
        assert_eq!(
            String::from_utf8_lossy(&invite.body),
            NATIVE_ENGINE_LOCAL_OFFER
        );
        assert!(offers.iter().any(|offer| offer.call_id == call_id(invite)));
    }

    // The desk rings first: a CANCEL waits for a provisional (RFC 3261 §9.1).
    phone_sends(
        &controller.dispatcher.state,
        socket(DESK),
        &phone_response(
            &desk,
            180,
            "Ringing",
            "desk-tag",
            &format!("sip:3165@{DESK}"),
            None,
        ),
    );
    phone_sends(
        &controller.dispatcher.state,
        socket(MOBILE),
        &phone_response(
            &mobile,
            200,
            "OK",
            "mobile-tag",
            &format!("sip:3165@{MOBILE}"),
            Some(&phone_offer("198.51.100.66")),
        ),
    );
    let answers = engine.commands("answer");
    assert_eq!(answers.len(), 1);
    assert_eq!(answers[0].call_id, call_id(&mobile));
    let cancel = requests_to(
        &drain(&controller.dispatcher.udp),
        socket(DESK),
        Method::Cancel,
    );
    assert_eq!(cancel.len(), 1, "the desk is cancelled");
    phone_sends(
        &controller.dispatcher.state,
        socket(DESK),
        &phone_response(
            &desk,
            487,
            "Request Terminated",
            "desk-tag",
            &format!("sip:3165@{DESK}"),
            None,
        ),
    );
    let sessions = controller
        .dispatcher
        .state
        .rtpengine_sessions
        .as_ref()
        .expect("store");
    assert!(
        sessions.get(&call_id(&desk)).is_none(),
        "the desk's offer is gone"
    );
    assert!(
        sessions.get(&call_id(&mobile)).is_some(),
        "the mobile's call stays"
    );
    let deleted = (0..50).any(|_| {
        std::thread::sleep(std::time::Duration::from_millis(20));
        engine
            .commands("delete")
            .iter()
            .any(|delete| delete.call_id == call_id(&desk))
    });
    assert!(deleted, "the desk's engine call was deleted");
    assert_eq!(engine.offer_local_pending_count(), 0);
}
