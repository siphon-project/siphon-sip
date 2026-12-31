//! A bridge that would move a browser's WebRTC leg onto another engine call is
//! refused before anything moves.
//!
//! The engine ends DTLS for a browser leg and presents the same certificate on
//! every call, so a re-offer from another call leaves the browser on its old
//! association and the bridge silent (see `bridge_reanchor`). The refusal is
//! `invalid_state` with reason `webrtc_peer_reanchor_unsupported`, and both legs
//! are left exactly as they were: answered, unbridged, their re-INVITE slots
//! free, each still on its own engine session, and nothing sent to either.
//!
//! Driven through the control consumer against the in-process native engine,
//! the way the other bridge tests are.

use super::control_bridge_media_tests::{bridge_offer_to, caller_accepts, second_leg, stored};
use super::control_originate_tests::Controller;
use super::dial_bridge_test_harness::{
    answered_caller, assert_drained, bridging_dispatcher, command, controller_owning, dial,
    events_through, eventually, invite_to, register, reinvites_to, sent_until, Caller,
};
use super::originate_test_harness::{drain, phone_offer, phone_response, phone_sends, socket};
use super::*;
use crate::rtpengine::test_native_engine::NativeTestEngine;

/// A browser's description: `UDP/TLS/RTP/SAVPF` with ICE and a fingerprint.
pub(super) fn browser_sdp(host: &str) -> String {
    format!(
        concat!(
            "v=0\r\n",
            "o=- 4001 4001 IN IP4 {host}\r\n",
            "s=-\r\n",
            "t=0 0\r\n",
            "m=audio 9 UDP/TLS/RTP/SAVPF 0 101\r\n",
            "c=IN IP4 {host}\r\n",
            "a=ice-ufrag:abcd\r\n",
            "a=ice-pwd:0123456789abcdefghijkl\r\n",
            "a=fingerprint:sha-256 AA:BB:CC:DD\r\n",
            "a=setup:actpass\r\n",
            "a=rtcp-mux\r\n",
            "a=rtpmap:0 PCMU/8000\r\n",
            "a=rtpmap:101 telephone-event/8000\r\n",
            "a=sendrecv\r\n",
        ),
        host = host
    )
}

/// Record `sdp` as the endpoint description of `leg`, as the INVITE or 2xx
/// path does for the endpoint's own body.
pub(super) fn describe(state: &DispatcherState, leg: &Caller, sdp: &str) {
    let mut call = state
        .call_actors
        .get_call_mut(&leg.internal_call_id)
        .expect("the leg's call");
    call.a_leg.last_sdp = Some(sdp.as_bytes().to_vec());
}

/// What a refused bridge must leave of a leg: what it was before.
#[derive(Debug, PartialEq)]
struct LegState {
    state: crate::b2bua::actor::CallState,
    bridged: bool,
    pending_reinvite: bool,
    media_call_id: Option<String>,
    from_tag: Option<String>,
    to_tag: Option<String>,
}

fn leg_state(state: &DispatcherState, leg: &Caller) -> LegState {
    let call = state
        .call_actors
        .get_call(&leg.internal_call_id)
        .expect("the leg's call");
    let session = stored(state, &leg.call_id);
    LegState {
        state: call.state.clone(),
        bridged: call.bridge.is_some(),
        pending_reinvite: call.a_leg.pending_reinvite,
        media_call_id: session
            .as_ref()
            .map(|session| session.rtpengine_id().to_string()),
        from_tag: session.as_ref().map(|session| session.from_tag.clone()),
        to_tag: session.and_then(|session| session.to_tag),
    }
}

/// `bridge anchor with peer` and the refusal it must be: `invalid_state`, the
/// reason, and the leg it names.
async fn refused(controller: &Controller, expected: (&str, &str)) {
    let (reply, _) = command(
        controller,
        "bridge",
        "anchor",
        serde_json::json!({ "with": "peer" }),
    )
    .await;
    assert_eq!(reply["status"], "error", "{reply}");
    assert_eq!(reply["error"]["code"], "invalid_state", "{reply}");
    let details = &reply["error"]["details"];
    assert_eq!(details["verb"], "bridge", "{reply}");
    assert_eq!(
        details["reason"], "webrtc_peer_reanchor_unsupported",
        "{reply}"
    );
    assert_eq!(details["channel"], expected.0, "{reply}");
    assert_eq!(details["sip_call_id"], expected.1, "{reply}");
}

/// Both legs as they were, nothing on the wire or the engine, and the same
/// pair bridges once the browser is out of it: the refusal claimed nothing.
async fn left_as_it_was(
    controller: &Controller,
    engine: &NativeTestEngine,
    sent_before: [usize; 3],
    legs: [(&Caller, LegState); 2],
) {
    let state = &controller.dispatcher.state;
    for (leg, before) in &legs {
        let after = leg_state(state, leg);
        assert_eq!(&after, before, "{} is left as it was", leg.call_id);
        assert_eq!(after.state, crate::b2bua::actor::CallState::Answered);
        assert!(!after.bridged, "no bridge context on {}", leg.call_id);
        assert!(!after.pending_reinvite, "{} is unclaimed", leg.call_id);
        assert_eq!(
            after.media_call_id.as_deref(),
            Some(leg.call_id.as_str()),
            "{} is still on its own engine session",
            leg.call_id
        );
        assert!(engine.holds(&leg.call_id), "the engine still holds it");
    }
    assert!(
        drain(&controller.dispatcher.udp).is_empty(),
        "nothing was sent to either leg"
    );
    assert_eq!(
        engine_commands(engine),
        sent_before,
        "no offer, answer or delete reached the engine"
    );
}

/// How many `offer`, `answer` and `delete` commands the engine has been sent.
fn engine_commands(engine: &NativeTestEngine) -> [usize; 3] {
    ["offer", "answer", "delete"].map(|kind| engine.commands(kind).len())
}

/// The P53 case: a browser leg with its own engine session (a controller's
/// call to it), bridged as the peer of a caller the engine answered itself.
/// The pair would be negotiated on a fresh call and the browser offered from
/// it, so the bridge is refused naming the browser, and both legs are left
/// untouched.
#[tokio::test(flavor = "multi_thread")]
async fn a_browser_peer_with_its_own_engine_session_is_refused_and_both_legs_are_left_untouched() {
    const BROWSER: &str = "198.51.100.181:5060";
    let engine = NativeTestEngine::start().await;
    let dispatcher = bridging_dispatcher(&engine);
    let caller = answered_caller(&dispatcher, "reanchor-peer@192.0.2.10");
    let controller = controller_owning("reanchor-peer", dispatcher, &caller, "anchor", "hangup");
    let browser = second_leg(
        &controller,
        "reanchor-peer-browser@198.51.100.181",
        BROWSER,
        "peer",
    );
    let state = &controller.dispatcher.state;
    describe(state, &browser, &browser_sdp("198.51.100.181"));
    drain(&controller.dispatcher.udp);
    let sent_before = engine_commands(&engine);
    let before = [
        (&caller, leg_state(state, &caller)),
        (&browser, leg_state(state, &browser)),
    ];

    refused(&controller, ("peer", &browser.call_id)).await;
    left_as_it_was(&controller, &engine, sent_before, before).await;

    // Positive control: the same two legs bridge once the peer is a desk
    // phone, so the refusal left both re-INVITE slots free.
    describe(state, &browser, &phone_offer("198.51.100.181"));
    let (reply, _) = command(
        &controller,
        "bridge",
        "anchor",
        serde_json::json!({ "with": "peer" }),
    )
    .await;
    assert_eq!(reply["status"], "ok", "{reply}");
    let udp = &controller.dispatcher.udp;
    let offer = bridge_offer_to(udp, BROWSER).await;
    super::control_bridge_media_tests::accepts(
        state,
        BROWSER,
        &offer,
        &format!("sip:15550100001@{BROWSER}"),
    );
    caller_accepts(state, udp, &caller).await;
}

/// The browser as the anchor: a caller the engine answered itself does not
/// relay, so the pair would go to a fresh call and the browser with it.
#[tokio::test(flavor = "multi_thread")]
async fn a_browser_anchor_that_does_not_relay_is_refused_and_both_legs_are_left_untouched() {
    const DESK: &str = "198.51.100.182:5060";
    let engine = NativeTestEngine::start().await;
    let dispatcher = bridging_dispatcher(&engine);
    let browser = answered_caller(&dispatcher, "reanchor-anchor@192.0.2.10");
    let controller = controller_owning("reanchor-anchor", dispatcher, &browser, "anchor", "hangup");
    let desk = second_leg(
        &controller,
        "reanchor-anchor-desk@198.51.100.182",
        DESK,
        "peer",
    );
    let state = &controller.dispatcher.state;
    describe(state, &browser, &browser_sdp("192.0.2.10"));
    drain(&controller.dispatcher.udp);
    let sent_before = engine_commands(&engine);
    let before = [
        (&browser, leg_state(state, &browser)),
        (&desk, leg_state(state, &desk)),
    ];

    refused(&controller, ("anchor", &browser.call_id)).await;
    left_as_it_was(&controller, &engine, sent_before, before).await;
}

/// A bridging `dial` whose phone answers with a browser's description and was
/// not offered early: the phone's offer is answered on an engine session of
/// its own, and the join (the `bridge` verb's path) would move it onto the
/// pair's fresh call. The join is refused before anything moves, the failure
/// is reported with the reason, and the phone is released.
#[tokio::test(flavor = "multi_thread")]
async fn a_bridging_dial_answered_by_a_browser_phone_fails_the_join_and_releases_the_phone() {
    const BROWSER: &str = "198.51.100.183:5060";
    let aor = "sip:reanchor-dial@siphon.example.com";
    let contact = format!("sip:reanchor-dial@{BROWSER}");
    register(aor, &contact, 1.0);
    let engine = NativeTestEngine::start().await;
    let dispatcher = bridging_dispatcher(&engine);
    let caller = answered_caller(&dispatcher, "reanchor-dial@192.0.2.10");
    let controller = controller_owning("reanchor-dial", dispatcher, &caller, "dial", "hangup");
    let state = &controller.dispatcher.state;
    let udp = &controller.dispatcher.udp;
    let (reply, _) = dial(
        &controller,
        "dial",
        serde_json::json!({ "targets": [{ "aor": aor }], "on_answer": "bridge" }),
    )
    .await;
    assert_eq!(reply["status"], "ok", "{reply}");
    let invite = invite_to(&drain(udp), BROWSER);
    let caller_session =
        stored(state, &caller.call_id).map(|session| session.rtpengine_id().to_string());

    phone_sends(
        state,
        socket(BROWSER),
        &phone_response(
            &invite,
            200,
            "OK",
            "tag-browser",
            &contact,
            Some(&browser_sdp("198.51.100.183")),
        ),
    );

    let heard = events_through(&controller, "BridgeFailed").await;
    let failed = heard
        .iter()
        .find(|event| event.event == "BridgeFailed")
        .expect("the join's failure is reported");
    assert_eq!(failed.payload["stage"], "setup", "{:?}", failed.payload);
    let reason = failed.payload["reason"].as_str().unwrap_or_default();
    assert!(
        reason.starts_with("webrtc_peer_reanchor_unsupported"),
        "{reason}"
    );

    // The phone is released, never re-INVITEd from the pair's call.
    let sent = sent_until(udp, |sent| {
        sent.iter()
            .any(|frame| frame.destination == socket(BROWSER) && frame.is(Method::Bye))
    })
    .await;
    assert!(
        reinvites_to(&sent, BROWSER).is_empty(),
        "never offered from another call"
    );
    assert!(
        engine.commands("offer").is_empty(),
        "no pair was negotiated"
    );
    assert_eq!(
        stored(state, &caller.call_id).map(|session| session.rtpengine_id().to_string()),
        caller_session,
        "the caller keeps its own session"
    );
    assert!(eventually(|| state.dial_bridges.ringing_count() == 0).await);
    assert_drained(state);
}
