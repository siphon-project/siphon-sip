//! `adopt_peer`: the party on the other end of a consultation call moved onto
//! the call a REFER with `Replaces` came in on, driven as a controller's
//! commands reach it.
//!
//! A handset H holds call X with a caller C and has called a colleague K on a
//! second call Y. H REFERs C's call, with a `Replaces` naming its dialog on Y;
//! the application accepts the REFER in mode `controller`, runs `adopt_peer` on
//! X's channel naming H's dialog on Y, hears `PeerReplaced`, reports the
//! transfer and hangs up Y. Both calls are bridged pairs anchored on the
//! in-process native engine, which records every command it is sent, and every
//! frame siphon sends is read off the egress channel. `layout` puts the handset
//! on either side of each call.

use std::collections::HashMap;

use super::adopt_replaced_tests::{focus, held_call, End, Held};
use super::control_originate_tests::{controller_on, Controller};
use super::dial_bridge_test_harness::{
    command, events, events_through, in_dialog_response, names, reinvites_to,
};
use super::dialog_state_events_tests::{header, inbound};
use super::dialog_state_transfer_tests::respond;
use super::originate_test_harness::{drain, socket};
use super::*;
use crate::rtpengine::test_native_engine::{NativeTestEngine, NATIVE_ENGINE_ANSWER};
use crate::sip::headers::refer::Replaces;

const HANDSET: &str = "192.0.2.10:5060";
const CALLER: &str = "198.51.100.77:5060";
const COLLEAGUE: &str = "192.0.2.20:5060";
const HANDSET_URI: &str = "sip:15550100001@example.com";
const CALLER_URI: &str = "sip:15550100042@carrier.example.com";
const COLLEAGUE_URI: &str = "sip:15550100007@example.com";
const HANDSET_X_TAG: &str = "handset-x-tag";
const HANDSET_Y_TAG: &str = "handset-y-tag";
const CALLER_TAG: &str = "caller-tag";
const COLLEAGUE_TAG: &str = "colleague-tag";

fn end(address: &'static str, uri: &'static str, tag: &'static str) -> End {
    End { address, uri, tag }
}

fn sdp(host: &str, port: u16, direction: &str) -> String {
    format!(
        concat!(
            "v=0\r\n",
            "o=- 7 1 IN IP4 {host}\r\n",
            "s=-\r\n",
            "c=IN IP4 {host}\r\n",
            "t=0 0\r\n",
            "m=audio {port} RTP/AVP 0 101\r\n",
            "a=rtpmap:0 PCMU/8000\r\n",
            "a=rtpmap:101 telephone-event/8000\r\n",
            "{direction}",
        ),
        host = host,
        port = port,
        direction = direction,
    )
}

/// Where the handset sits: on X it placed the call (its leg is X's A-leg) or
/// was called (its leg is X's winning B-leg); on Y the colleague was called
/// (the handset is Y's A-leg) or called in.
#[derive(Clone, Copy)]
struct Layout {
    handset_placed_x: bool,
    colleague_placed_y: bool,
}

const COMMON: Layout = Layout {
    handset_placed_x: false,
    colleague_placed_y: false,
};

struct Scene {
    engine: NativeTestEngine,
    controller: Controller,
    x: Held,
    y: Held,
    layout: Layout,
    replaces: Replaces,
}

impl Scene {
    fn state(&self) -> &DispatcherState {
        &self.controller.dispatcher.state
    }

    /// The handset's dialog on X: its SIP Call-ID and siphon's tag on it.
    fn handset_on_x(&self) -> (&str, &str) {
        if self.layout.handset_placed_x {
            (&self.x.a_call_id, &self.x.a_local_tag)
        } else {
            (&self.x.b_call_id, &self.x.b_local_tag)
        }
    }

    /// The caller's dialog on X, and whether it is X's A-leg.
    fn caller_on_x(&self) -> (&str, &str, bool) {
        if self.layout.handset_placed_x {
            (&self.x.b_call_id, &self.x.b_local_tag, false)
        } else {
            (&self.x.a_call_id, &self.x.a_local_tag, true)
        }
    }

    /// The colleague's dialog on Y.
    fn colleague_on_y(&self) -> &str {
        if self.layout.colleague_placed_y {
            &self.y.a_call_id
        } else {
            &self.y.b_call_id
        }
    }

    /// The leg of Y that the handset's dialog is, as `replaces.local` says.
    fn handset_leg_on_y(&self) -> &'static str {
        if self.layout.colleague_placed_y {
            "b"
        } else {
            "a"
        }
    }

    async fn adopt(&self) -> (serde_json::Value, Vec<crate::control::EventFrame>) {
        command(
            &self.controller,
            "adopt_peer",
            "x",
            serde_json::json!({ "from": {
                "call_actor_id": self.y.internal_call_id,
                "leg": self.handset_leg_on_y(),
            } }),
        )
        .await
    }

    /// The re-INVITE the colleague was sent, among what siphon has sent.
    fn colleague_reinvite(&self) -> SipMessage {
        let sent = drain(&self.controller.dispatcher.udp);
        reinvites_to(&sent, COLLEAGUE)
            .into_iter()
            .next()
            .unwrap_or_else(|| panic!("no re-INVITE to the colleague among {}", sent.len()))
    }

    /// The colleague's answer to `reinvite`: `status`, with a description when
    /// it accepts.
    fn colleague_answers(&self, reinvite: &SipMessage, status: u16) {
        let body = sdp("192.0.2.20", 42000, "");
        let response = in_dialog_response(
            reinvite,
            status,
            if status == 200 {
                "OK"
            } else {
                "Not Acceptable Here"
            },
            "sip:colleague@192.0.2.20:5060",
            (status == 200).then_some(body.as_str()),
        );
        respond(
            &self.controller.dispatcher,
            &self.y.internal_call_id,
            COLLEAGUE,
            reinvite,
            response,
        );
    }
}

/// Two calls on one engine, owned by one app as channels `x` and `y`, and the
/// handset's REFER on X accepted in mode `controller`.
async fn new_scene(app: &str, layout: Layout) -> Scene {
    scene_with(app, layout, true).await
}

async fn scene_with(app: &str, layout: Layout, refer_accepted: bool) -> Scene {
    let engine = NativeTestEngine::start().await;
    let dispatcher = focus(&engine);
    let (x_caller, x_callee) = if layout.handset_placed_x {
        (
            end(HANDSET, HANDSET_URI, HANDSET_X_TAG),
            end(CALLER, CALLER_URI, CALLER_TAG),
        )
    } else {
        (
            end(CALLER, CALLER_URI, CALLER_TAG),
            end(HANDSET, HANDSET_URI, HANDSET_X_TAG),
        )
    };
    let x = held_call(
        &dispatcher,
        &engine,
        &format!("{app}-x"),
        x_caller,
        x_callee,
    );
    let (y_caller, y_callee) = if layout.colleague_placed_y {
        (
            end(COLLEAGUE, COLLEAGUE_URI, COLLEAGUE_TAG),
            end(HANDSET, HANDSET_URI, HANDSET_Y_TAG),
        )
    } else {
        (
            end(HANDSET, HANDSET_URI, HANDSET_Y_TAG),
            end(COLLEAGUE, COLLEAGUE_URI, COLLEAGUE_TAG),
        )
    };
    let y = held_call(
        &dispatcher,
        &engine,
        &format!("{app}-y"),
        y_caller,
        y_callee,
    );
    for held in [&x, &y] {
        dispatcher
            .state
            .call_actors
            .set_control_owner(&held.internal_call_id, app, Some("hangup"));
    }
    let replaces = if layout.colleague_placed_y {
        y.replaces_callee()
    } else {
        y.replaces_caller()
    };
    let controller = controller_on(app, dispatcher);
    for (channel, held) in [("x", &x), ("y", &y)] {
        controller.bus.register_channel(
            channel,
            &controller.connection,
            &held.internal_call_id,
            &held.a_call_id,
            "hangup",
            HashMap::new(),
        );
    }
    let scene = Scene {
        engine,
        controller,
        x,
        y,
        layout,
        replaces,
    };
    if refer_accepted {
        handset_refers(&scene, &scene.replaces.clone(), false);
    }
    scene
}

/// The handset REFERs X's other party, naming `replaces`; the application
/// accepts it in mode `controller`: a 202 and a NOTIFY, drained.
fn handset_refers(scene: &Scene, replaces: &Replaces, early_only: bool) {
    let state = scene.state();
    let (call_id, siphon_tag) = scene.handset_on_x();
    let raw = format!(
        concat!(
            "REFER sip:192.0.2.1:5060 SIP/2.0\r\n",
            "Via: SIP/2.0/UDP {address};branch=z9hG4bK-{call_id}-refer\r\n",
            "Max-Forwards: 70\r\n",
            "From: <{handset}>;tag={handset_tag}\r\n",
            "To: <{peer}>;tag={siphon_tag}\r\n",
            "Call-ID: {call_id}\r\n",
            "CSeq: 2 REFER\r\n",
            "Contact: <sip:15550100001@{address}>\r\n",
            "Refer-To: <{colleague}?Replaces={replaces_call_id}%3Bto-tag%3D{to_tag}%3Bfrom-tag%3D{from_tag}{early}>\r\n",
            "Content-Length: 0\r\n",
            "\r\n",
        ),
        address = HANDSET,
        call_id = call_id,
        handset = HANDSET_URI,
        handset_tag = HANDSET_X_TAG,
        peer = CALLER_URI,
        siphon_tag = siphon_tag,
        colleague = COLLEAGUE_URI,
        replaces_call_id = replaces.call_id,
        to_tag = replaces.to_tag,
        from_tag = replaces.from_tag,
        early = if early_only { "%3Bearly-only" } else { "" },
    );
    let message = parse_sip_message_bytes(raw.as_bytes()).expect("the REFER parses");
    assert!(state.pending_inbound_refer.insert(
        &scene.x.internal_call_id,
        PendingInboundRefer {
            inbound: inbound(HANDSET, &raw),
            message,
            refer_to: crate::sip::headers::refer::ReferTo {
                uri: COLLEAGUE_URI.to_string(),
                replaces: Some(Replaces {
                    early_only,
                    ..replaces.clone()
                }),
            },
            deadline: std::time::Instant::now() + std::time::Duration::from_secs(30),
            channel_sip_call_id: scene.x.a_call_id.clone(),
        },
    ));
    assert_eq!(
        b2bua_accept_refer_controller_with_state(state, &scene.x.a_call_id, None),
        Ok(60)
    );
    let sent = drain(&scene.controller.dispatcher.udp);
    assert_eq!(sent.len(), 2, "a 202 and the first NOTIFY");
}

fn assert_refused(reply: &serde_json::Value, code: &str, token: Option<&str>) {
    assert_eq!(reply["status"], "error", "{reply}");
    assert_eq!(reply["error"]["code"], code, "{reply}");
    if let Some(token) = token {
        assert_eq!(reply["error"]["details"]["token"], token, "{reply}");
    }
}

/// Nothing in flight, nothing parked, nothing claimed.
fn assert_quiet(scene: &Scene) {
    let state = scene.state();
    assert_eq!(state.peer_adoptions.len(), 0, "no adoption in flight");
    assert_eq!(state.released_referrers.len(), 0, "no referrer parked");
    for held in [&scene.x, &scene.y] {
        assert!(
            !state.call_actors.in_peer_adoption(&held.internal_call_id),
            "no claim is left"
        );
    }
}

/// X exactly as it was: the handset and the caller on it, nothing re-pointed.
fn assert_x_untouched(scene: &Scene) {
    let (handset, _) = scene.handset_on_x();
    let call = scene
        .state()
        .call_actors
        .get_call(&scene.x.internal_call_id)
        .expect("X is still here");
    let calls = [
        call.a_leg.dialog.call_id.clone(),
        call.winning_b_leg()
            .map(|leg| leg.dialog.call_id.clone())
            .unwrap_or_default(),
    ];
    assert!(calls.contains(&handset.to_string()), "{calls:?}");
    assert!(
        calls.contains(&scene.caller_on_x().0.to_string()),
        "{calls:?}"
    );
}

// ---------------------------------------------------------------------------
// 1-2: the colleague is re-INVITEd onto the caller's media; its answer moves it
// ---------------------------------------------------------------------------

/// The reply says the colleague's re-INVITE is on the wire, and that is all
/// that has happened to anyone: the engine re-offers the caller's media in
/// place, shaped for the colleague, and the colleague is sent the result.
#[tokio::test(flavor = "multi_thread")]
async fn reinvites_the_colleague_onto_the_callers_anchored_media() {
    let scene = new_scene("adopt-offer", COMMON).await;
    let (reply, _) = scene.adopt().await;
    assert_eq!(reply["status"], "ok", "{reply}");
    assert_eq!(reply["result"]["adoption"], "offering");
    assert_eq!(reply["result"]["channel"], "x");
    assert_eq!(reply["result"]["peer_sip_call_id"], scene.colleague_on_y());

    // The caller's own description, re-offered under the caller's tag.
    let reoffers = scene.engine.commands("reoffer");
    assert_eq!(reoffers.len(), 1, "{reoffers:?}");
    assert_eq!(reoffers[0].call_id, scene.x.a_call_id);
    assert_eq!(reoffers[0].from_tag, CALLER_TAG);

    let sent = drain(&scene.controller.dispatcher.udp);
    let reinvite = reinvites_to(&sent, COLLEAGUE)
        .into_iter()
        .next()
        .expect("a re-INVITE to the colleague");
    assert!(
        text(&reinvite).contains("m=audio 52000"),
        "it carries the engine's offer: {}",
        text(&reinvite)
    );
    assert_eq!(
        sent.len(),
        1,
        "nothing else goes to anyone: {:?}",
        sent.iter().map(|sent| sent.destination).collect::<Vec<_>>()
    );
    assert!(scene
        .state()
        .call_actors
        .in_peer_adoption(&scene.x.internal_call_id));
    assert!(scene
        .state()
        .call_actors
        .in_peer_adoption(&scene.y.internal_call_id));
    assert!(
        scene.engine.commands("delete").is_empty(),
        "the consultation call's media is untouched until the colleague has moved"
    );
}

fn text(message: &SipMessage) -> String {
    String::from_utf8_lossy(&message.body).into_owned()
}

/// The colleague's 2xx is what completes it: the engine takes the answer under
/// the tag the handset's dialog had, the colleague is in the handset's place
/// on X, Y keeps the handset alone, the handset's dialog is parked unended,
/// and the application hears `PeerReplaced`.
#[tokio::test(flavor = "multi_thread")]
async fn the_colleagues_answer_completes_the_swap_and_reports_peer_replaced() {
    let scene = new_scene("adopt-done", COMMON).await;
    scene.adopt().await;
    let reinvite = scene.colleague_reinvite();
    scene.colleague_answers(&reinvite, 200);

    let answers = scene.engine.commands("answer");
    assert_eq!(
        answers.len(),
        1,
        "the colleague's answer goes to the target's engine call and to no other: {answers:?}"
    );
    let answered = answers.last().expect("the engine was given the answer");
    assert_eq!(answered.call_id, scene.x.a_call_id);
    assert_eq!(answered.from_tag, CALLER_TAG);
    assert_eq!(answered.detail.as_deref(), Some(HANDSET_X_TAG));

    let sent = drain(&scene.controller.dispatcher.udp);
    assert!(
        sent.iter()
            .any(|frame| frame.destination == socket(COLLEAGUE) && frame.is(Method::Ack)),
        "the colleague's 2xx is ACKed"
    );
    assert!(
        sent.iter().all(|frame| !frame.is(Method::Bye)),
        "nobody is hung up on: {:?}",
        sent.iter()
            .map(|frame| frame.destination)
            .collect::<Vec<_>>()
    );

    let state = scene.state();
    {
        let x = state
            .call_actors
            .get_call(&scene.x.internal_call_id)
            .expect("X");
        assert_eq!(
            x.a_leg.dialog.call_id, scene.x.a_call_id,
            "the caller stays"
        );
        let winner = x.winning_b_leg().expect("a winner");
        assert_eq!(
            winner.dialog.call_id,
            scene.colleague_on_y(),
            "the colleague is X's peer"
        );
        assert_eq!(x.state, CallState::Answered);
    }
    {
        let y = state
            .call_actors
            .get_call(&scene.y.internal_call_id)
            .expect("Y");
        assert_eq!(
            y.a_leg.dialog.call_id, scene.y.a_call_id,
            "the handset stays on Y"
        );
        assert!(y.b_legs.is_empty());
        assert!(y.winner.is_none());
    }
    assert_eq!(
        state
            .call_actors
            .find_by_sip_call_id(scene.colleague_on_y()),
        Some(scene.x.internal_call_id.clone()),
        "the colleague's dialog is X's"
    );
    assert_eq!(
        state
            .call_actors
            .find_by_sip_call_id(scene.handset_on_x().0),
        None,
        "the handset's dialog on X is on no call"
    );
    assert_eq!(state.released_referrers.len(), 1, "and parked, unended");
    assert_eq!(state.peer_adoptions.len(), 0);
    assert!(!state
        .call_actors
        .in_peer_adoption(&scene.x.internal_call_id));
    assert!(!state
        .call_actors
        .in_peer_adoption(&scene.y.internal_call_id));
    assert_eq!(
        scene.engine.commands("delete").len(),
        1,
        "the consultation call's engine call is deleted"
    );
    assert_eq!(
        scene.engine.commands("delete")[0].call_id,
        scene.y.a_call_id
    );
    assert!(state
        .rtpengine_sessions
        .as_ref()
        .expect("sessions")
        .get(&scene.y.a_call_id)
        .is_none());

    let heard = events_through(&scene.controller, "PeerReplaced").await;
    let replaced = heard.last().expect("PeerReplaced");
    assert_eq!(replaced.payload["origin"], "adopt");
    assert_eq!(
        replaced.payload["target_sip_call_id"],
        scene.colleague_on_y()
    );
    assert_eq!(replaced.payload["replaced_leg_released"], false);
    assert_eq!(replaced.payload["streams_ended"], serde_json::json!([]));
    assert_eq!(
        replaced.payload["from"]["call_actor_id"],
        scene.y.internal_call_id
    );
    assert_eq!(replaced.payload["from"]["channel"], "y");
}

// ---------------------------------------------------------------------------
// 3-5: the referrer's dialog
// ---------------------------------------------------------------------------

/// After the move the handset still gets its final NOTIFY, on its own dialog,
/// not the colleague's.
#[tokio::test(flavor = "multi_thread")]
async fn complete_refer_after_adoption_notifies_the_referrer_not_the_colleague() {
    let scene = new_scene("adopt-notify", COMMON).await;
    scene.adopt().await;
    let reinvite = scene.colleague_reinvite();
    scene.colleague_answers(&reinvite, 200);
    let _ = drain(&scene.controller.dispatcher.udp);

    let (reply, _) = command(
        &scene.controller,
        "complete_refer",
        "x",
        serde_json::json!({ "code": 200 }),
    )
    .await;
    assert_eq!(reply["status"], "ok", "{reply}");
    let sent = drain(&scene.controller.dispatcher.udp);
    assert_eq!(sent.len(), 1, "exactly the terminating NOTIFY");
    assert_eq!(sent[0].destination, socket(HANDSET));
    assert!(sent[0].is(Method::Notify));
    assert_eq!(
        header(&sent[0].message, "Call-ID"),
        scene.handset_on_x().0,
        "on the handset's dialog on X"
    );
    assert!(header(&sent[0].message, "Subscription-State").starts_with("terminated"));
    assert_eq!(scene.state().controller_refers.len(), 0);
}

/// The handset ends its own dialog after the final NOTIFY: answered `200`,
/// touching neither call, and the colleague and the caller go on.
#[tokio::test(flavor = "multi_thread")]
async fn the_referrers_own_bye_is_answered_200_and_touches_neither_call() {
    let scene = new_scene("adopt-bye", COMMON).await;
    scene.adopt().await;
    let reinvite = scene.colleague_reinvite();
    scene.colleague_answers(&reinvite, 200);
    command(
        &scene.controller,
        "complete_refer",
        "x",
        serde_json::json!({ "code": 200 }),
    )
    .await;
    let _ = drain(&scene.controller.dispatcher.udp);

    let (call_id, siphon_tag) = scene.handset_on_x();
    let (raw, message) = super::dialog_state_transfer_tests::in_dialog(
        "BYE",
        HANDSET,
        &format!("<{HANDSET_URI}>;tag={HANDSET_X_TAG}"),
        &format!("<{CALLER_URI}>;tag={siphon_tag}"),
        call_id,
        3,
        "",
    );
    tokio::task::block_in_place(|| {
        handle_b2bua_bye(inbound(HANDSET, &raw), message, scene.state())
    });
    let sent = drain(&scene.controller.dispatcher.udp);
    assert_eq!(sent.len(), 1, "one 200: {sent:?}");
    assert_eq!(sent[0].message.status_code(), Some(200));
    assert_eq!(sent[0].destination, socket(HANDSET));
    assert_eq!(scene.state().released_referrers.len(), 0);
    let x = scene
        .state()
        .call_actors
        .get_call(&scene.x.internal_call_id)
        .expect("X goes on");
    assert_eq!(x.state, CallState::Answered);
    assert_eq!(
        x.winning_b_leg().map(|leg| leg.dialog.call_id.clone()),
        Some(scene.colleague_on_y().to_string())
    );
}

/// A handset that never BYEs is sent one, 32 s after the final NOTIFY.
#[tokio::test(flavor = "multi_thread")]
async fn a_parked_referrer_that_never_byes_gets_a_backstop_bye() {
    let scene = new_scene("adopt-backstop", COMMON).await;
    scene.adopt().await;
    let reinvite = scene.colleague_reinvite();
    scene.colleague_answers(&reinvite, 200);
    command(
        &scene.controller,
        "complete_refer",
        "x",
        serde_json::json!({ "code": 200 }),
    )
    .await;
    let _ = drain(&scene.controller.dispatcher.udp);
    let state = scene.state();

    tokio::task::block_in_place(|| check_released_referrers(state));
    assert!(
        drain(&scene.controller.dispatcher.udp).is_empty(),
        "the wait has not passed"
    );
    let (call_id, _) = scene.handset_on_x();
    state.released_referrers.arm_backstop(
        call_id,
        std::time::Instant::now() - std::time::Duration::from_secs(1),
    );
    tokio::task::block_in_place(|| check_released_referrers(state));
    let sent = drain(&scene.controller.dispatcher.udp);
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert!(sent[0].is(Method::Bye));
    assert_eq!(sent[0].destination, socket(HANDSET));
    assert_eq!(header(&sent[0].message, "Call-ID"), call_id);
    assert_eq!(state.released_referrers.len(), 0);
}

// ---------------------------------------------------------------------------
// 6: the consultation call is left with the handset alone
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn hanging_up_the_consultation_call_byes_only_its_own_handset_dialog() {
    let scene = new_scene("adopt-hangup", COMMON).await;
    scene.adopt().await;
    let reinvite = scene.colleague_reinvite();
    scene.colleague_answers(&reinvite, 200);
    let _ = drain(&scene.controller.dispatcher.udp);

    assert!(tokio::task::block_in_place(|| b2bua_terminate_call_inner(
        &scene.y.internal_call_id,
        None,
        "control",
        scene.state()
    )));
    let sent = drain(&scene.controller.dispatcher.udp);
    let byes: Vec<_> = sent.iter().filter(|frame| frame.is(Method::Bye)).collect();
    assert_eq!(byes.len(), 1, "{sent:?}");
    assert_eq!(byes[0].destination, socket(HANDSET));
    assert_eq!(header(&byes[0].message, "Call-ID"), scene.y.a_call_id);
    assert!(
        scene
            .state()
            .call_actors
            .get_call(&scene.x.internal_call_id)
            .is_some_and(|x| x.state == CallState::Answered),
        "X, with the colleague on it, goes on"
    );
}

// ---------------------------------------------------------------------------
// 7-8: a colleague that will not, or does not answer
// ---------------------------------------------------------------------------

fn assert_both_as_they_were(scene: &Scene) {
    assert_quiet(scene);
    assert_x_untouched(scene);
    let y = scene
        .state()
        .call_actors
        .get_call(&scene.y.internal_call_id)
        .expect("Y");
    let colleague = scene.colleague_on_y().to_string();
    let on_y: Vec<String> = std::iter::once(y.a_leg.dialog.call_id.clone())
        .chain(y.winning_b_leg().map(|leg| leg.dialog.call_id.clone()))
        .collect();
    assert!(
        on_y.contains(&colleague),
        "the colleague stays on Y: {on_y:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_reinvite_leaves_both_calls_as_they_were() {
    let scene = new_scene("adopt-488", COMMON).await;
    scene.adopt().await;
    let reinvite = scene.colleague_reinvite();
    scene.colleague_answers(&reinvite, 488);

    let sent = drain(&scene.controller.dispatcher.udp);
    assert!(sent.iter().all(|frame| !frame.is(Method::Bye)));
    // The caller's description put back: re-offered, then the handset's
    // answer given again.
    assert_eq!(scene.engine.commands("reoffer").len(), 2);
    assert_eq!(scene.engine.commands("answer").len(), 1);
    assert!(scene.engine.commands("delete").is_empty());
    assert_both_as_they_were(&scene);
    let heard = events_through(&scene.controller, "ReplaceFailed").await;
    let failed = heard.last().expect("ReplaceFailed");
    assert_eq!(failed.payload["origin"], "adopt");
    assert_eq!(failed.payload["status"], 488);
    assert_eq!(failed.payload["call_kept"], true);
    assert!(!names(&heard).contains(&"PeerReplaced"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reinvite_that_times_out_leaves_both_calls_as_they_were() {
    let scene = new_scene("adopt-timeout", COMMON).await;
    scene.adopt().await;
    let reinvite = scene.colleague_reinvite();
    let branch = header(&reinvite, "Via")
        .split("branch=")
        .nth(1)
        .and_then(|rest| rest.split(';').next())
        .expect("a branch")
        .to_string();
    reinvite_timed_out(
        &branch,
        &reinvite.to_bytes(),
        socket(COLLEAGUE),
        scene.state(),
    );
    let settled = super::dial_bridge_test_harness::eventually(|| {
        !scene
            .state()
            .call_actors
            .in_peer_adoption(&scene.x.internal_call_id)
    })
    .await;
    assert!(settled, "Timer B's 408 settles the adoption");
    assert_eq!(
        scene.engine.commands("reoffer").len(),
        2,
        "the engine is put back"
    );
    assert_both_as_they_were(&scene);
    let heard = events_through(&scene.controller, "ReplaceFailed").await;
    assert_eq!(heard.last().expect("ReplaceFailed").payload["status"], 408);
}

// ---------------------------------------------------------------------------
// 9: the caller
// ---------------------------------------------------------------------------

/// A caller the handset put on hold is taken off it, but only once the
/// colleague has answered.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_caller_is_resumed_only_after_the_colleague_answers() {
    let scene = new_scene("adopt-held", COMMON).await;
    scene.state().call_actors.set_leg_sent_sdp(
        &scene.x.internal_call_id,
        scene.caller_on_x().2,
        sdp("203.0.113.60", 51000, "a=sendonly\r\n").into_bytes(),
    );
    scene.adopt().await;
    let sent = drain(&scene.controller.dispatcher.udp);
    assert!(
        reinvites_to(&sent, CALLER).is_empty(),
        "the caller is not touched while the colleague has not answered"
    );
    let reinvite = reinvites_to(&sent, COLLEAGUE).remove(0);
    scene.colleague_answers(&reinvite, 200);
    let sent = drain(&scene.controller.dispatcher.udp);
    let to_caller = reinvites_to(&sent, CALLER);
    assert_eq!(to_caller.len(), 1, "{sent:?}");
    assert!(
        text(&to_caller[0]).contains("a=sendrecv"),
        "{}",
        text(&to_caller[0])
    );
}

/// A caller that is not held, whose media the engine kept where it was, is sent
/// nothing: the colleague took the handset's side of the relay, in place.
#[tokio::test(flavor = "multi_thread")]
async fn an_unheld_caller_whose_media_did_not_move_gets_nothing() {
    let scene = new_scene("adopt-unheld", COMMON).await;
    scene.state().call_actors.set_leg_sent_sdp(
        &scene.x.internal_call_id,
        scene.caller_on_x().2,
        NATIVE_ENGINE_ANSWER.as_bytes().to_vec(),
    );
    scene.adopt().await;
    let reinvite = scene.colleague_reinvite();
    scene.colleague_answers(&reinvite, 200);
    let sent = drain(&scene.controller.dispatcher.udp);
    assert!(
        reinvites_to(&sent, CALLER).is_empty(),
        "nothing to the caller: {sent:?}"
    );
    let heard = events_through(&scene.controller, "PeerReplaced").await;
    assert_eq!(
        heard.last().expect("PeerReplaced").payload["origin"],
        "adopt"
    );
}

// ---------------------------------------------------------------------------
// 10: refusals
// ---------------------------------------------------------------------------

async fn refused_with(scene: &Scene, code: &str, token: &str) {
    let (reply, _) = scene.adopt().await;
    assert_refused(&reply, code, Some(token));
    assert!(
        drain(&scene.controller.dispatcher.udp).is_empty(),
        "a refusal puts nothing on the wire"
    );
    assert!(
        scene.engine.commands("reoffer").is_empty(),
        "nor on the engine"
    );
    assert_quiet(scene);
    assert_x_untouched(scene);
}

#[tokio::test(flavor = "multi_thread")]
async fn adopt_peer_refuses_calls_it_cannot_act_on() {
    // Unknown call.
    let scene = new_scene("adopt-ref-unknown", COMMON).await;
    let (reply, _) = command(
        &scene.controller,
        "adopt_peer",
        "x",
        serde_json::json!({ "from": { "call_actor_id": "no-such-call", "leg": "a" } }),
    )
    .await;
    assert_refused(&reply, "not_found", None);

    // Another app's call.
    let scene = scene_named("adopt-ref-forbidden").await;
    scene.state().call_actors.set_control_owner(
        &scene.y.internal_call_id,
        "another-app",
        Some("hangup"),
    );
    let (reply, _) = scene.adopt().await;
    assert_refused(&reply, "forbidden", None);
    assert_quiet(&scene);
}

async fn scene_named(app: &str) -> Scene {
    new_scene(app, COMMON).await
}

#[tokio::test(flavor = "multi_thread")]
async fn adopt_peer_refuses_a_dialog_that_is_not_the_referrers() {
    // Different digest identities, on the call the handset placed.
    let layout = Layout {
        handset_placed_x: true,
        colleague_placed_y: false,
    };
    let scene = new_scene("adopt-ref-auth", layout).await;
    for (held, user) in [(&scene.x, "1001"), (&scene.y, "1002")] {
        scene
            .state()
            .call_actors
            .get_call_mut(&held.internal_call_id)
            .expect("a call")
            .auth_user = Some(user.to_string());
    }
    refused_with(&scene, "invalid_state", "replaces-not-referrers").await;

    // Two stream connections: not the same one.
    let scene = new_scene("adopt-ref-connection", COMMON).await;
    for (held, connection, on_a_leg) in [(&scene.x, 7, false), (&scene.y, 8, true)] {
        let mut call = scene
            .state()
            .call_actors
            .get_call_mut(&held.internal_call_id)
            .expect("a call");
        let leg = if on_a_leg {
            &mut call.a_leg
        } else {
            &mut call.b_legs[0]
        };
        leg.transport.transport = Transport::Tcp;
        leg.transport.connection_id = ConnectionId(connection);
    }
    refused_with(&scene, "invalid_state", "replaces-not-referrers").await;

    // The same identity from two sources: refused on the source.
    let scene = scene_named("adopt-ref-source").await;
    scene
        .state()
        .call_actors
        .get_call_mut(&scene.y.internal_call_id)
        .expect("Y")
        .a_leg
        .transport
        .remote_addr = socket("192.0.2.99:5060");
    refused_with(&scene, "invalid_state", "replaces-not-referrers").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn adopt_peer_honours_early_only_and_needs_an_accepted_controller_refer() {
    // Early-only on a confirmed dialog.
    let scene = scene_with("adopt-ref-early", COMMON, false).await;
    handset_refers(&scene, &scene.replaces.clone(), true);
    refused_with(&scene, "invalid_state", "early-only").await;

    // No REFER accepted at all.
    let scene = scene_with("adopt-ref-norefer", COMMON, false).await;
    refused_with(&scene, "invalid_state", "no-attended-transfer").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn adopt_peer_refuses_a_dialog_other_than_the_one_the_replaces_named() {
    let scene = new_scene("adopt-ref-other", COMMON).await;
    // The Replaces named the handset's A-leg on Y; this names the other leg.
    let (reply, _) = command(
        &scene.controller,
        "adopt_peer",
        "x",
        serde_json::json!({ "from": {
            "call_actor_id": scene.y.internal_call_id,
            "leg": "b",
        } }),
    )
    .await;
    assert_refused(&reply, "invalid_state", Some("not-the-replaced-dialog"));
    assert_quiet(&scene);

    // A call that is not the one named.
    let scene = new_scene("adopt-ref-othercall", COMMON).await;
    let (reply, _) = command(
        &scene.controller,
        "adopt_peer",
        "y",
        serde_json::json!({ "from": {
            "call_actor_id": scene.x.internal_call_id,
            "leg": "a",
        } }),
    )
    .await;
    assert_eq!(reply["status"], "error", "{reply}");
}

#[tokio::test(flavor = "multi_thread")]
async fn adopt_peer_refuses_calls_with_something_in_flight_and_unanchored_ones() {
    // A leg with an INVITE toward it in progress.
    let scene = new_scene("adopt-ref-busy", COMMON).await;
    scene
        .state()
        .call_actors
        .set_pending_reinvite(&scene.y.internal_call_id, true, true);
    refused_with(&scene, "invalid_state", "busy").await;

    // One call recorded and the other not.
    let scene = new_scene("adopt-ref-li", COMMON).await;
    scene
        .state()
        .call_actors
        .get_call_mut(&scene.x.internal_call_id)
        .expect("X")
        .li_record = true;
    refused_with(&scene, "invalid_state", "busy").await;

    // The consultation call has a transfer of its own open.
    let scene = new_scene("adopt-ref-yrefer", COMMON).await;
    assert!(scene.state().controller_refers.insert(
        &scene.y.internal_call_id,
        ControllerRefer {
            referrer_on_a_leg: true,
            referrer_leg_id: "someone".to_string(),
            referrer_sip_call_id: "someone@192.0.2.9".to_string(),
            replaces: None,
            event_id: 2,
            deadline: std::time::Instant::now() + std::time::Duration::from_secs(60),
        },
    ));
    refused_with(&scene, "invalid_state", "busy").await;
    scene
        .state()
        .controller_refers
        .take(&scene.y.internal_call_id);

    // A media session that is not there to re-point.
    let scene = new_scene("adopt-ref-unanchored", COMMON).await;
    scene
        .state()
        .rtpengine_sessions
        .as_ref()
        .expect("sessions")
        .remove(&scene.x.a_call_id);
    refused_with(&scene, "invalid_state", "unanchored").await;
}

// ---------------------------------------------------------------------------
// 11-12: the window
// ---------------------------------------------------------------------------

fn offer_reinvite(scene: &Scene, from_handset: bool) -> (InboundMessage, SipMessage) {
    let (call_id, siphon_tag, source, uri, tag) = if from_handset {
        let (call_id, tag) = scene.handset_on_x();
        (
            call_id.to_string(),
            tag.to_string(),
            HANDSET,
            HANDSET_URI,
            HANDSET_X_TAG,
        )
    } else {
        let (call_id, tag, _) = scene.caller_on_x();
        (
            call_id.to_string(),
            tag.to_string(),
            CALLER,
            CALLER_URI,
            CALLER_TAG,
        )
    };
    let body = sdp(source.split(':').next().unwrap_or(source), 40000, "");
    let raw = format!(
        concat!(
            "INVITE sip:192.0.2.1:5060 SIP/2.0\r\n",
            "Via: SIP/2.0/UDP {source};branch=z9hG4bK-cross-{tag}\r\n",
            "Max-Forwards: 70\r\n",
            "From: <{uri}>;tag={tag}\r\n",
            "To: <sip:siphon@192.0.2.1>;tag={siphon_tag}\r\n",
            "Call-ID: {call_id}\r\n",
            "CSeq: 9 INVITE\r\n",
            "Contact: <sip:far@{source}>\r\n",
            "Content-Type: application/sdp\r\n",
            "Content-Length: {length}\r\n",
            "\r\n",
            "{body}",
        ),
        source = source,
        tag = tag,
        uri = uri,
        siphon_tag = siphon_tag,
        call_id = call_id,
        length = body.len(),
        body = body,
    );
    let message = parse_sip_message_bytes(raw.as_bytes()).expect("the re-INVITE parses");
    (inbound(source, &raw), message)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_crossing_reinvite_from_the_caller_is_491_during_adoption() {
    let scene = new_scene("adopt-glare", COMMON).await;
    scene.adopt().await;
    let reinvite = scene.colleague_reinvite();
    let (crossing, message) = offer_reinvite(&scene, false);
    tokio::task::block_in_place(|| handle_b2bua_reinvite(crossing, message, scene.state()));
    let sent = drain(&scene.controller.dispatcher.udp);
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0].destination, socket(CALLER));
    assert_eq!(sent[0].message.status_code(), Some(491));
    // The adoption itself goes on and completes.
    scene.colleague_answers(&reinvite, 200);
    assert!(!scene
        .state()
        .call_actors
        .in_peer_adoption(&scene.x.internal_call_id));
    assert!(!events_through(&scene.controller, "PeerReplaced")
        .await
        .is_empty());
}

/// The handset hangs up X while the colleague's re-INVITE is out: X is gone,
/// so the colleague stays on its own call, offered Y's own media again.
#[tokio::test(flavor = "multi_thread")]
async fn the_referrer_hanging_up_mid_adoption_leaves_the_colleague_on_its_own_call() {
    let scene = new_scene("adopt-xgone", COMMON).await;
    scene.adopt().await;
    let reinvite = scene.colleague_reinvite();

    let (call_id, siphon_tag) = scene.handset_on_x();
    let (raw, message) = super::dialog_state_transfer_tests::in_dialog(
        "BYE",
        HANDSET,
        &format!("<{HANDSET_URI}>;tag={HANDSET_X_TAG}"),
        &format!("<{CALLER_URI}>;tag={siphon_tag}"),
        call_id,
        3,
        "",
    );
    tokio::task::block_in_place(|| {
        handle_b2bua_bye(inbound(HANDSET, &raw), message, scene.state())
    });
    let _ = drain(&scene.controller.dispatcher.udp);
    assert!(scene
        .state()
        .call_actors
        .get_call(&scene.x.internal_call_id)
        .is_none());

    scene.colleague_answers(&reinvite, 200);
    let sent = drain(&scene.controller.dispatcher.udp);
    let back = reinvites_to(&sent, COLLEAGUE);
    assert_eq!(
        back.len(),
        1,
        "the colleague is offered its own media again: {sent:?}"
    );
    assert!(
        text(&back[0]).contains("c=IN IP4 192.0.2.1"),
        "Y's own engine address: {}",
        text(&back[0])
    );
    assert!(
        !text(&back[0]).contains("203.0.113."),
        "not the dead call's"
    );
    let y = scene
        .state()
        .call_actors
        .get_call(&scene.y.internal_call_id)
        .expect("Y");
    assert!(y.winning_b_leg().is_some() || y.a_leg.dialog.call_id == scene.colleague_on_y());
    drop(y);
    assert_eq!(scene.state().peer_adoptions.len(), 0);
    assert_eq!(scene.state().released_referrers.len(), 0);
    assert!(!scene
        .state()
        .call_actors
        .in_peer_adoption(&scene.y.internal_call_id));
}

// ---------------------------------------------------------------------------
// 13-14: what follows the colleague
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn the_colleagues_dialog_watch_moves_without_a_terminated_report() {
    use crate::b2bua::actor::{DialogDirection, DialogState, DialogWatch};
    let scene = new_scene("adopt-watch", COMMON).await;
    let state = scene.state();
    let watch = |leg_id: String, call_id: &str| DialogWatch {
        leg_id,
        aor: "sip:colleague@example.com".to_string(),
        direction: DialogDirection::Recipient,
        call_id: call_id.to_string(),
        local_tag: Some(COLLEAGUE_TAG.to_string()),
        remote_tag: None,
        remote_uri: HANDSET_URI.to_string(),
        remote_display_name: None,
        state: DialogState::Confirmed,
        contact: None,
    };
    let colleague_leg_id = state
        .call_actors
        .clone_leg(&scene.y.internal_call_id, false)
        .expect("the colleague")
        .id
        .to_string();
    let handset_leg_id = state
        .call_actors
        .clone_leg(&scene.x.internal_call_id, false)
        .expect("the handset")
        .id
        .to_string();
    state
        .call_actors
        .get_call_mut(&scene.y.internal_call_id)
        .expect("Y")
        .dialog_watches
        .push(watch(colleague_leg_id.clone(), scene.colleague_on_y()));
    state
        .call_actors
        .get_call_mut(&scene.x.internal_call_id)
        .expect("X")
        .dialog_watches
        .push(watch(handset_leg_id.clone(), scene.handset_on_x().0));

    scene.adopt().await;
    let reinvite = scene.colleague_reinvite();
    scene.colleague_answers(&reinvite, 200);

    let y = state
        .call_actors
        .get_call(&scene.y.internal_call_id)
        .expect("Y");
    assert!(y.dialog_watches.is_empty(), "the watch left with its leg");
    drop(y);
    let x = state
        .call_actors
        .get_call(&scene.x.internal_call_id)
        .expect("X");
    let moved = x
        .dialog_watches
        .iter()
        .find(|watch| watch.leg_id == colleague_leg_id)
        .expect("the colleague's watch is X's now");
    assert_eq!(moved.state, DialogState::Confirmed, "not reported ended");
    let handset = x
        .dialog_watches
        .iter()
        .find(|watch| watch.leg_id == handset_leg_id)
        .expect("the handset's watch");
    assert_eq!(
        handset.state,
        DialogState::Terminated,
        "the handset's dialog is over on X"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_adopted_pair_keeps_a_session_refresher() {
    let scene = new_scene("adopt-timer", COMMON).await;
    let state = scene.state();
    {
        let mut y = state
            .call_actors
            .get_call_mut(&scene.y.internal_call_id)
            .expect("Y");
        let colleague = &mut y.b_legs[0];
        colleague.dialog.session_timer = Some(crate::b2bua::actor::SessionTimerState::new(
            1800,
            true,
            90,
            std::time::Instant::now(),
        ));
    }
    scene.adopt().await;
    let reinvite = scene.colleague_reinvite();
    scene.colleague_answers(&reinvite, 200);

    let x = state
        .call_actors
        .get_call(&scene.x.internal_call_id)
        .expect("X");
    let timer = x
        .winning_b_leg()
        .and_then(|leg| leg.dialog.session_timer.as_ref())
        .expect("the colleague's session timer went with it");
    assert!(timer.siphon_refreshes, "siphon still refreshes that dialog");
}

/// A refresh that falls due while the colleague's re-INVITE is out waits for
/// the move: a second re-INVITE on that dialog would cross the first (RFC 3261
/// §14.1) and offer the media the colleague is being moved off.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_refresh_waits_while_a_colleague_is_moved() {
    let scene = new_scene("adopt-refresh-due", COMMON).await;
    let state = scene.state();
    let long_ago = std::time::Instant::now()
        .checked_sub(std::time::Duration::from_secs(1000))
        .expect("the clock is past 1000 s");
    {
        let mut y = state
            .call_actors
            .get_call_mut(&scene.y.internal_call_id)
            .expect("Y");
        y.b_legs[0].dialog.session_timer = Some(crate::b2bua::actor::SessionTimerState::new(
            1800, true, 90, long_ago,
        ));
    }
    let due_on = |call: &str| {
        state
            .call_actors
            .session_timers_due(std::time::Instant::now())
            .into_iter()
            .any(|(due, _, what)| {
                due == call && what == crate::b2bua::session_timer::SessionTimerDue::Refresh
            })
    };
    assert!(due_on(&scene.y.internal_call_id), "the refresh is due");

    scene.adopt().await;
    let reinvite = scene.colleague_reinvite();
    assert!(
        !due_on(&scene.y.internal_call_id),
        "no refresh crosses the colleague's re-INVITE"
    );

    // The 2xx to the move's re-INVITE refreshed the session (RFC 4028 §10).
    scene.colleague_answers(&reinvite, 200);
    assert!(!due_on(&scene.x.internal_call_id));
    let x = state
        .call_actors
        .get_call(&scene.x.internal_call_id)
        .expect("X");
    let timer = x
        .winning_b_leg()
        .and_then(|leg| leg.dialog.session_timer.as_ref())
        .expect("the colleague's session timer went with it");
    assert_eq!(
        timer.due(std::time::Instant::now()),
        crate::b2bua::session_timer::SessionTimerDue::Nothing,
        "the move's 2xx restarted the session"
    );
}

// ---------------------------------------------------------------------------
// 15: the leak gate
// ---------------------------------------------------------------------------

/// Everything adopt_peer keeps drains back to where it began once both calls
/// are over: the plan, the claims, the parked referrer, the transfer record,
/// the media sessions and the registry.
#[tokio::test(flavor = "multi_thread")]
async fn adopt_peer_bookkeeping_drains_to_baseline() {
    let scene = new_scene("adopt-leak", COMMON).await;
    scene.adopt().await;
    let reinvite = scene.colleague_reinvite();
    scene.colleague_answers(&reinvite, 200);
    command(
        &scene.controller,
        "complete_refer",
        "x",
        serde_json::json!({ "code": 200 }),
    )
    .await;
    let state = scene.state();
    let (call_id, siphon_tag) = scene.handset_on_x();
    let (raw, message) = super::dialog_state_transfer_tests::in_dialog(
        "BYE",
        HANDSET,
        &format!("<{HANDSET_URI}>;tag={HANDSET_X_TAG}"),
        &format!("<{CALLER_URI}>;tag={siphon_tag}"),
        call_id,
        3,
        "",
    );
    tokio::task::block_in_place(|| handle_b2bua_bye(inbound(HANDSET, &raw), message, state));
    for held in [&scene.y, &scene.x] {
        assert!(tokio::task::block_in_place(|| b2bua_terminate_call_inner(
            &held.internal_call_id,
            None,
            "control",
            state
        )));
    }
    let _ = events(&scene.controller).await;

    assert_eq!(state.released_referrers.len(), 0);
    assert_eq!(state.peer_adoptions.len(), 0);
    assert_eq!(state.controller_refers.len(), 0);
    assert_eq!(state.pending_inbound_refer.len(), 0);
    for held in [&scene.x, &scene.y] {
        assert!(!state.call_actors.in_peer_adoption(&held.internal_call_id));
    }
    assert_eq!(
        state.rtpengine_sessions.as_ref().expect("sessions").len(),
        0,
        "no media session outlives the calls"
    );
    assert_eq!(
        state.call_actors.registry.call_count(),
        0,
        "no Call-ID still names a call"
    );
}

// ---------------------------------------------------------------------------
// 16: the handset placed X, so its dialog is X's A-leg
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn a_rotated_shape_puts_the_colleague_in_the_a_leg_slot() {
    let layout = Layout {
        handset_placed_x: true,
        colleague_placed_y: true,
    };
    let scene = new_scene("adopt-rotated", layout).await;
    let (reply, _) = scene.adopt().await;
    assert_eq!(reply["status"], "ok", "{reply}");
    let reinvite = scene.colleague_reinvite();
    scene.colleague_answers(&reinvite, 200);

    let state = scene.state();
    // The caller was offered under its own tag, the colleague under the one the
    // handset's dialog had.
    let reoffers = scene.engine.commands("reoffer");
    assert_eq!(reoffers[0].from_tag, CALLER_TAG);
    let answers = scene.engine.commands("answer");
    assert_eq!(
        answers.last().expect("an answer").detail.as_deref(),
        Some(HANDSET_X_TAG)
    );

    let colleague = scene.colleague_on_y().to_string();
    {
        let x = state
            .call_actors
            .get_call(&scene.x.internal_call_id)
            .expect("X");
        assert_eq!(
            x.a_leg.dialog.call_id, colleague,
            "the colleague is X's A-leg now"
        );
        assert_eq!(
            x.winning_b_leg().map(|leg| leg.dialog.call_id.clone()),
            Some(scene.x.b_call_id.clone()),
            "the caller stays where it was"
        );
    }
    {
        let y = state
            .call_actors
            .get_call(&scene.y.internal_call_id)
            .expect("Y");
        assert_eq!(
            y.a_leg.dialog.call_id, scene.y.b_call_id,
            "the handset's dialog takes Y's A-leg slot"
        );
        assert!(y.b_legs.is_empty());
    }
    // Both channels follow the A-leg that changed under them.
    assert_eq!(
        scene.controller.bus.channel_id_for_sip_call_id(&colleague),
        Some("x".to_string())
    );
    assert_eq!(
        scene
            .controller
            .bus
            .channel_id_for_sip_call_id(&scene.y.b_call_id),
        Some("y".to_string())
    );
    // The media session is keyed by the A-leg it has now.
    let sessions = state.rtpengine_sessions.as_ref().expect("sessions");
    assert!(sessions.get(&colleague).is_some());
    assert!(sessions.get(&scene.x.a_call_id).is_none());
    let heard = events_through(&scene.controller, "PeerReplaced").await;
    assert_eq!(
        heard.last().expect("PeerReplaced").payload["target_sip_call_id"],
        colleague
    );
}

// ---------------------------------------------------------------------------
// Review findings: the window between the colleague's answer and the move
// ---------------------------------------------------------------------------

use super::b2bua::settle_race;

/// The handset's BYE of its dialog on X, as the raw message.
fn handset_bye_raw(scene: &Scene, from_tag: &str) -> String {
    let (call_id, siphon_tag) = scene.handset_on_x();
    super::dialog_state_transfer_tests::in_dialog(
        "BYE",
        HANDSET,
        &format!("<{HANDSET_URI}>;tag={from_tag}"),
        &format!("<{CALLER_URI}>;tag={siphon_tag}"),
        call_id,
        3,
        "",
    )
    .0
}

fn handset_bye(scene: &Scene, from_tag: &str) {
    let raw = handset_bye_raw(scene, from_tag);
    let message = parse_sip_message_bytes(raw.as_bytes()).expect("the BYE parses");
    tokio::task::block_in_place(|| {
        handle_b2bua_bye(inbound(HANDSET, &raw), message, scene.state())
    });
}

/// An in-dialog request with an offer, as the party `source` sends it.
fn offer_request(
    method: &str,
    source: &str,
    uri: &str,
    tag: &str,
    siphon_tag: &str,
    call_id: &str,
) -> (InboundMessage, SipMessage) {
    let body = sdp(source.split(':').next().unwrap_or(source), 40000, "");
    let raw = format!(
        concat!(
            "{method} sip:192.0.2.1:5060 SIP/2.0\r\n",
            "Via: SIP/2.0/UDP {source};branch=z9hG4bK-cross-{tag}-{method}\r\n",
            "Max-Forwards: 70\r\n",
            "From: <{uri}>;tag={tag}\r\n",
            "To: <sip:siphon@192.0.2.1>;tag={siphon_tag}\r\n",
            "Call-ID: {call_id}\r\n",
            "CSeq: 9 {method}\r\n",
            "Contact: <sip:far@{source}>\r\n",
            "Content-Type: application/sdp\r\n",
            "Content-Length: {length}\r\n",
            "\r\n",
            "{body}",
        ),
        method = method,
        source = source,
        tag = tag,
        uri = uri,
        siphon_tag = siphon_tag,
        call_id = call_id,
        length = body.len(),
        body = body,
    );
    let message = parse_sip_message_bytes(raw.as_bytes()).expect("the request parses");
    (inbound(source, &raw), message)
}

/// 1: the 500 ms sweep must not drop an adoption whose colleague has not
/// answered, whatever has happened to a call: the colleague's answer is still
/// coming and has to be able to put it back.
#[tokio::test(flavor = "multi_thread")]
async fn the_sweep_leaves_an_adoption_alone_while_the_colleagues_reinvite_is_out() {
    let scene = new_scene("adopt-sweep", COMMON).await;
    scene.adopt().await;
    let reinvite = scene.colleague_reinvite();
    handset_bye(&scene, HANDSET_X_TAG);
    let _ = drain(&scene.controller.dispatcher.udp);
    assert!(scene
        .state()
        .call_actors
        .get_call(&scene.x.internal_call_id)
        .is_none());

    tokio::task::block_in_place(|| check_peer_adoptions(scene.state()));
    assert!(
        scene
            .state()
            .call_actors
            .in_peer_adoption(&scene.y.internal_call_id),
        "the colleague's re-INVITE is still out: its answer settles this"
    );

    scene.colleague_answers(&reinvite, 200);
    let sent = drain(&scene.controller.dispatcher.udp);
    assert_eq!(
        reinvites_to(&sent, COLLEAGUE).len(),
        1,
        "the colleague is offered its own call's media again: {sent:?}"
    );
    assert_eq!(scene.state().peer_adoptions.len(), 0);
    assert!(!scene
        .state()
        .call_actors
        .in_peer_adoption(&scene.y.internal_call_id));
}

/// 2: an UPDATE with an offer crossing the colleague's re-INVITE is glare, as
/// a re-INVITE is, and does not renegotiate the media under the adoption.
#[tokio::test(flavor = "multi_thread")]
async fn an_update_with_an_offer_is_491_during_adoption() {
    let scene = new_scene("adopt-update", COMMON).await;
    scene.adopt().await;
    let _reinvite = scene.colleague_reinvite();
    let (call_id, siphon_tag, _) = scene.caller_on_x();
    let (crossing, message) = offer_request(
        "UPDATE", CALLER, CALLER_URI, CALLER_TAG, siphon_tag, call_id,
    );
    tokio::task::block_in_place(|| handle_b2bua_update(crossing, message, scene.state()));
    let sent = drain(&scene.controller.dispatcher.udp);
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0].destination, socket(CALLER));
    assert_eq!(sent[0].message.status_code(), Some(491));
    assert_eq!(
        scene.engine.commands("reoffer").len(),
        1,
        "the engine saw only the adoption's offer"
    );
}

/// 2: an UPDATE already being relayed on a call makes it busy.
#[tokio::test(flavor = "multi_thread")]
async fn an_update_in_flight_makes_a_call_busy() {
    let scene = new_scene("adopt-update-busy", COMMON).await;
    {
        let mut x = scene
            .state()
            .call_actors
            .get_call_mut(&scene.x.internal_call_id)
            .expect("X");
        let mut tracker = x.winning_b_leg().expect("a winner").clone();
        tracker.dialog.target_uri = Some("update:tracked".to_string());
        tracker.branch = "z9hG4bK-update-tracker".to_string();
        x.b_legs.push(tracker);
    }
    refused_with(&scene, "invalid_state", "busy").await;
}

/// 3: a consultation call whose teardown has begun keeps its colleague: the
/// teardown has the colleague for its BYE, so it cannot also be moved.
#[tokio::test(flavor = "multi_thread")]
async fn a_consultation_call_being_torn_down_is_not_robbed_of_its_colleague() {
    let scene = new_scene("adopt-ytorn", COMMON).await;
    scene.adopt().await;
    let reinvite = scene.colleague_reinvite();
    assert!(scene
        .state()
        .call_actors
        .claim_teardown(&scene.y.internal_call_id));
    scene.colleague_answers(&reinvite, 200);

    let x = scene
        .state()
        .call_actors
        .get_call(&scene.x.internal_call_id)
        .expect("X");
    assert_eq!(
        x.winning_b_leg().map(|leg| leg.dialog.call_id.clone()),
        Some(scene.handset_on_x().0.to_string()),
        "the handset is still X's party: nothing moved"
    );
    drop(x);
    let heard = events_through(&scene.controller, "ReplaceFailed").await;
    assert_eq!(
        heard.last().expect("ReplaceFailed").payload["origin"],
        "adopt"
    );
    assert!(!names(&heard).contains(&"PeerReplaced"));
    assert!(!scene
        .state()
        .call_actors
        .in_peer_adoption(&scene.x.internal_call_id));
}

/// 3: the move itself looks at both calls under their locks, and moves nothing
/// when either is being torn down.
#[tokio::test(flavor = "multi_thread")]
async fn the_move_refuses_a_call_being_torn_down_and_moves_nothing() {
    for claimed_is_target in [true, false] {
        let scene = new_scene("adopt-commit-claim", COMMON).await;
        let state = scene.state();
        let (referrer_leg_id, _) = state
            .call_actors
            .leg_identity(&scene.x.internal_call_id, false)
            .expect("the handset's leg on X");
        let (colleague_leg_id, _) = state
            .call_actors
            .leg_identity(&scene.y.internal_call_id, false)
            .expect("the colleague's leg on Y");
        let claimed = if claimed_is_target {
            &scene.x.internal_call_id
        } else {
            &scene.y.internal_call_id
        };
        assert!(state.call_actors.claim_teardown(claimed));

        let moved = state.call_actors.complete_peer_adoption(
            &scene.x.internal_call_id,
            &scene.y.internal_call_id,
            &referrer_leg_id,
            &colleague_leg_id,
        );
        assert!(
            moved.is_err(),
            "a call being torn down is not moved onto or off (target: {claimed_is_target})"
        );
        let y = state
            .call_actors
            .get_call(&scene.y.internal_call_id)
            .expect("Y");
        assert_eq!(
            y.winning_b_leg().map(|leg| leg.dialog.call_id.clone()),
            Some(scene.colleague_on_y().to_string()),
            "the colleague is still Y's (target: {claimed_is_target})"
        );
        drop(y);
        assert_x_untouched(&scene);
    }
}

/// 8: the target ends after the colleague has answered and before the move:
/// the colleague is on the target's media, and goes back to its own call's.
#[tokio::test(flavor = "multi_thread")]
async fn a_target_that_ends_before_the_move_gives_the_colleague_back_its_own_call() {
    let scene = new_scene("adopt-xends", COMMON).await;
    scene.adopt().await;
    let reinvite = scene.colleague_reinvite();
    let x = scene.x.internal_call_id.clone();
    settle_race::run_during_settlement(move |stage, state| {
        if stage == "commit" {
            assert!(b2bua_terminate_call_inner(&x, None, "control", state));
        }
    });
    scene.colleague_answers(&reinvite, 200);

    let sent = drain(&scene.controller.dispatcher.udp);
    assert!(
        sent.iter()
            .filter(|frame| frame.is(Method::Bye))
            .all(|frame| frame.destination != socket(COLLEAGUE)),
        "the colleague's dialog is not ended: {sent:?}"
    );
    let back = reinvites_to(&sent, COLLEAGUE);
    assert_eq!(back.len(), 1, "offered its own media again: {sent:?}");
    assert!(
        text(&back[0]).contains("c=IN IP4 192.0.2.1"),
        "{}",
        text(&back[0])
    );
    let y = scene
        .state()
        .call_actors
        .get_call(&scene.y.internal_call_id)
        .expect("Y");
    assert_eq!(
        y.winning_b_leg().map(|leg| leg.dialog.call_id.clone()),
        Some(scene.colleague_on_y().to_string())
    );
    drop(y);
    assert_eq!(scene.state().peer_adoptions.len(), 0);
    assert_eq!(scene.state().released_referrers.len(), 0);
    assert!(!scene
        .state()
        .call_actors
        .in_peer_adoption(&scene.y.internal_call_id));
}

/// 6: the handset's re-INVITE on the consultation call while the engine takes
/// the colleague's answer is glare. Forwarded to the colleague it would be
/// tracked on a leg the move then drains.
#[tokio::test(flavor = "multi_thread")]
async fn a_reinvite_on_the_consultation_call_during_the_move_is_491() {
    let scene = new_scene("adopt-yglare", COMMON).await;
    scene.adopt().await;
    let reinvite = scene.colleague_reinvite();
    let y_call_id = scene.y.a_call_id.clone();
    let y_tag = scene.y.a_local_tag.clone();
    settle_race::run_during_settlement(move |stage, state| {
        if stage == "answer" {
            let (crossing, message) = offer_request(
                "INVITE",
                HANDSET,
                HANDSET_URI,
                HANDSET_Y_TAG,
                &y_tag,
                &y_call_id,
            );
            handle_b2bua_reinvite(crossing, message, state);
        }
    });
    scene.colleague_answers(&reinvite, 200);

    let sent = drain(&scene.controller.dispatcher.udp);
    assert!(
        reinvites_to(&sent, COLLEAGUE).is_empty(),
        "nothing is forwarded to the colleague: {sent:?}"
    );
    assert!(
        sent.iter().any(|frame| frame.destination == socket(HANDSET)
            && frame.message.status_code() == Some(491)),
        "the handset gets a 491: {sent:?}"
    );
}

/// The shape where the handset's dialog is the A-leg, so the move changes the
/// A-leg's Call-ID.
const ROTATED: Layout = Layout {
    handset_placed_x: true,
    colleague_placed_y: true,
};

/// 4: the caller's call ends while the consultation call's engine call is being
/// deleted. The move changed the A-leg's Call-ID, and the media session
/// followed it at once, so the teardown finds it.
#[tokio::test(flavor = "multi_thread")]
async fn a_target_ending_during_the_engine_delete_takes_its_media_session_with_it() {
    let scene = new_scene("adopt-window-media", ROTATED).await;
    scene.adopt().await;
    let reinvite = scene.colleague_reinvite();
    let x = scene.x.internal_call_id.clone();
    settle_race::run_during_settlement(move |stage, state| {
        if stage == "delete" {
            assert!(b2bua_terminate_call_inner(&x, None, "control", state));
        }
    });
    scene.colleague_answers(&reinvite, 200);
    assert_eq!(
        scene
            .state()
            .rtpengine_sessions
            .as_ref()
            .expect("sessions")
            .len(),
        0,
        "no media session outlives the call it belonged to"
    );
}

/// 5: the handset's own BYE of its parked dialog, arriving while the
/// consultation call's engine call is being deleted, is answered 200: the
/// dialog is routable from the moment it leaves the call.
#[tokio::test(flavor = "multi_thread")]
async fn the_parked_dialog_is_answered_while_the_engine_deletes() {
    let scene = new_scene("adopt-window-bye", ROTATED).await;
    scene.adopt().await;
    let reinvite = scene.colleague_reinvite();
    let bye = handset_bye_raw(&scene, HANDSET_X_TAG);
    settle_race::run_during_settlement(move |stage, state| {
        if stage == "delete" {
            let message = parse_sip_message_bytes(bye.as_bytes()).expect("the BYE parses");
            handle_b2bua_bye(inbound(HANDSET, &bye), message, state);
        }
    });
    scene.colleague_answers(&reinvite, 200);

    let sent = drain(&scene.controller.dispatcher.udp);
    let to_handset: Vec<_> = sent
        .iter()
        .filter(|frame| {
            frame.destination == socket(HANDSET) && frame.message.status_code().is_some()
        })
        .map(|frame| frame.message.status_code())
        .collect();
    assert_eq!(
        to_handset,
        vec![Some(200)],
        "the parked dialog's BYE is answered 200: {sent:?}"
    );
    assert_eq!(scene.state().released_referrers.len(), 0);
}

/// 7: a BYE that carries the parked dialog's Call-ID and not its tags is not
/// the dialog's: it neither ends it nor drops its record.
#[tokio::test(flavor = "multi_thread")]
async fn a_bye_with_the_parked_dialogs_call_id_and_another_tag_does_not_retire_it() {
    let scene = new_scene("adopt-stray-bye", COMMON).await;
    scene.adopt().await;
    let reinvite = scene.colleague_reinvite();
    scene.colleague_answers(&reinvite, 200);
    let _ = drain(&scene.controller.dispatcher.udp);

    handset_bye(&scene, "intruder-tag");
    let sent = drain(&scene.controller.dispatcher.udp);
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0].message.status_code(), Some(481), "{sent:?}");
    assert_eq!(
        scene.state().released_referrers.len(),
        1,
        "the dialog is still parked"
    );

    handset_bye(&scene, HANDSET_X_TAG);
    let sent = drain(&scene.controller.dispatcher.udp);
    assert_eq!(sent[0].message.status_code(), Some(200), "{sent:?}");
    assert_eq!(scene.state().released_referrers.len(), 0);
}

// ---------------------------------------------------------------------------
// Second review round: rollback against a call that is ending, and the
// registry between the two calls' locks
// ---------------------------------------------------------------------------

use crate::b2bua::actor::move_race;

fn terminate(state: &DispatcherState, call: &str) {
    tokio::task::block_in_place(|| {
        assert!(b2bua_terminate_call_inner(call, None, "control", state));
    });
}

/// The target ended while the colleague's re-INVITE was out, and the colleague
/// refuses: the target's engine call is gone with it and is not put back, which
/// on an engine whose re-offer is an offer would make a new one nobody owns.
#[tokio::test(flavor = "multi_thread")]
async fn a_target_that_ended_is_not_restored_when_the_colleague_refuses() {
    let scene = new_scene("adopt-r2-gone-refused", COMMON).await;
    scene.adopt().await;
    let reinvite = scene.colleague_reinvite();
    terminate(scene.state(), &scene.x.internal_call_id);
    let before = scene.engine.commands("reoffer").len();

    scene.colleague_answers(&reinvite, 488);
    assert_eq!(
        scene.engine.commands("reoffer").len(),
        before,
        "nothing is offered on the ended target's engine call"
    );
    assert_eq!(scene.state().peer_adoptions.len(), 0);
    assert!(!scene
        .state()
        .call_actors
        .in_peer_adoption(&scene.y.internal_call_id));
}

/// The target ends after the colleague's answer reached the engine and before
/// the move: it is not put back either.
#[tokio::test(flavor = "multi_thread")]
async fn a_target_that_ends_before_the_move_is_not_restored() {
    let scene = new_scene("adopt-r2-gone-commit", COMMON).await;
    scene.adopt().await;
    let reinvite = scene.colleague_reinvite();
    let x = scene.x.internal_call_id.clone();
    settle_race::run_during_settlement(move |stage, state| {
        if stage == "commit" {
            assert!(b2bua_terminate_call_inner(&x, None, "control", state));
        }
    });
    // Between the colleague's answer and the move the engine is only answered.
    let before = scene.engine.commands("reoffer").len();
    scene.colleague_answers(&reinvite, 200);
    assert_eq!(
        scene.engine.commands("reoffer").len(),
        before,
        "nothing is offered on the ended target's engine call"
    );
}

/// The colleague refuses and the target's engine call is being put back: a
/// re-INVITE from the caller crossing that is still glare, or the restore
/// would overwrite what it negotiated.
#[tokio::test(flavor = "multi_thread")]
async fn the_claim_holds_while_the_target_is_put_back() {
    let scene = new_scene("adopt-r2-restore-glare", COMMON).await;
    scene.adopt().await;
    let reinvite = scene.colleague_reinvite();
    let (call_id, siphon_tag, _) = scene.caller_on_x();
    let (call_id, siphon_tag) = (call_id.to_string(), siphon_tag.to_string());
    settle_race::run_during_settlement(move |stage, state| {
        if stage == "restore" {
            let (crossing, message) = offer_request(
                "INVITE",
                CALLER,
                CALLER_URI,
                CALLER_TAG,
                &siphon_tag,
                &call_id,
            );
            handle_b2bua_reinvite(crossing, message, state);
        }
    });
    scene.colleague_answers(&reinvite, 488);
    let sent = drain(&scene.controller.dispatcher.udp);
    assert!(
        sent.iter()
            .any(|frame| frame.destination == socket(CALLER)
                && frame.message.status_code() == Some(491)),
        "the caller's crossing re-INVITE is 491: {sent:?}"
    );
    assert!(!scene
        .state()
        .call_actors
        .in_peer_adoption(&scene.x.internal_call_id));
}

/// The consultation call is being torn down when the colleague answers: the
/// target, which is not, has its engine call put back.
#[tokio::test(flavor = "multi_thread")]
async fn a_source_teardown_still_puts_the_target_back() {
    let scene = new_scene("adopt-r2-source-ending", COMMON).await;
    scene.adopt().await;
    let reinvite = scene.colleague_reinvite();
    assert!(scene
        .state()
        .call_actors
        .claim_teardown(&scene.y.internal_call_id));
    let before = scene.engine.commands("reoffer").len();
    scene.colleague_answers(&reinvite, 200);
    assert_eq!(
        scene.engine.commands("reoffer").len(),
        before + 1,
        "the target's engine call is put back"
    );
}

/// Every owner a Call-ID is registered to is a call that is there.
fn registered_to_live_calls(scene: &Scene, sip_call_id: &str) -> bool {
    scene
        .state()
        .call_actors
        .registry
        .lookup_call_ids(sip_call_id)
        .iter()
        .all(|owner| scene.state().call_actors.get_call(owner).is_some())
}

/// The target is removed between the two locks: the colleague's Call-ID is not
/// left registered to it.
#[tokio::test(flavor = "multi_thread")]
async fn a_target_removed_between_the_locks_leaves_no_registry_entry() {
    let scene = new_scene("adopt-r2-registry-target", COMMON).await;
    scene.adopt().await;
    let reinvite = scene.colleague_reinvite();
    let x = scene.x.internal_call_id.clone();
    move_race::run_during_move(move |stage, store| {
        if stage == "target-taken" {
            assert!(store.claim_teardown(&x));
            store.remove_call(&x);
        }
    });
    scene.colleague_answers(&reinvite, 200);
    let colleague = scene.colleague_on_y().to_string();
    assert!(
        registered_to_live_calls(&scene, &colleague),
        "{:?}",
        scene
            .state()
            .call_actors
            .registry
            .lookup_call_ids(&colleague)
    );
}

/// The consultation call is removed right after it let the colleague go: the
/// Call-ID of the party left on it is not registered to it again.
#[tokio::test(flavor = "multi_thread")]
async fn a_source_removed_after_the_move_leaves_no_registry_entry() {
    let scene = new_scene("adopt-r2-registry-source", ROTATED).await;
    scene.adopt().await;
    let reinvite = scene.colleague_reinvite();
    let y = scene.y.internal_call_id.clone();
    move_race::run_during_move(move |stage, store| {
        if stage == "source-released" {
            assert!(store.claim_teardown(&y));
            store.remove_call(&y);
        }
    });
    scene.colleague_answers(&reinvite, 200);
    let handset_on_y = scene.y.b_call_id.clone();
    assert!(
        registered_to_live_calls(&scene, &handset_on_y),
        "{:?}",
        scene
            .state()
            .call_actors
            .registry
            .lookup_call_ids(&handset_on_y)
    );
}

// ---------------------------------------------------------------------------
// Third review round: the claim against other verbs, and an ending target on
// the offer and on a failed swap
// ---------------------------------------------------------------------------

/// Whether `call_id`'s engine call was deleted after the last time it was
/// re-offered: on an engine whose re-offer is an offer, a re-offer after the
/// call's teardown deleted it would have made it again. A re-offer the engine
/// refused made nothing.
fn deleted_after_last_reoffer(engine: &NativeTestEngine, call_id: &str) -> bool {
    let commands = engine.all_commands();
    let last_reoffer = commands.iter().rposition(|command| {
        command.name == "reoffer" && command.call_id == call_id && !command.refused
    });
    let last_delete = commands
        .iter()
        .rposition(|command| command.name == "delete" && command.call_id == call_id);
    match (last_reoffer, last_delete) {
        (Some(reoffer), Some(delete)) => delete > reoffer,
        (None, _) => true,
        (Some(_), None) => false,
    }
}

/// A `replace_peer` on a call a colleague is being moved off is refused: the
/// move would drain the replacement's leg without cancelling it.
#[tokio::test(flavor = "multi_thread")]
async fn replace_peer_is_refused_during_adoption() {
    let scene = new_scene("adopt-r3-replace", COMMON).await;
    scene.adopt().await;
    let _reinvite = scene.colleague_reinvite();
    let refused = tokio::task::block_in_place(|| {
        b2bua_replace_peer_with_state(
            scene.state(),
            &scene.y.a_call_id,
            "sip:other@192.0.2.30:5060",
            None,
            false,
            None,
            None,
            30,
            &ReplacementDial::default(),
        )
    });
    assert!(
        matches!(
            refused,
            Err(crate::b2bua::transfer::ReplaceError::ReplacementInFlight { .. })
        ),
        "{refused:?}"
    );
}

/// A script re-offer on a call a colleague is being moved onto waits, as a
/// crossing re-INVITE does, instead of renegotiating under the move.
#[tokio::test(flavor = "multi_thread")]
async fn a_script_reoffer_waits_during_adoption() {
    let scene = new_scene("adopt-r3-reoffer", COMMON).await;
    scene.adopt().await;
    let _reinvite = scene.colleague_reinvite();
    let (_, _, caller_on_a) = scene.caller_on_x();
    let outcome = tokio::task::block_in_place(|| {
        reoffer_leg(scene.state(), &scene.x.internal_call_id, caller_on_a, None)
    });
    assert!(
        matches!(outcome, Ok(Reoffered::Crossing)),
        "the re-offer is held off as crossing"
    );
    let sent = drain(&scene.controller.dispatcher.udp);
    assert!(
        reinvites_to(&sent, CALLER).is_empty(),
        "nothing is sent to the caller: {sent:?}"
    );
}

/// A bridge of a call a colleague is being moved onto is glare.
#[tokio::test(flavor = "multi_thread")]
async fn a_bridge_is_glare_during_adoption() {
    let scene = new_scene("adopt-r3-bridge", COMMON).await;
    scene.adopt().await;
    let _reinvite = scene.colleague_reinvite();
    let snapshot =
        bridge_leg_snapshot(scene.state(), &scene.x.a_call_id, "a").expect("the leg is there");
    assert!(
        matches!(
            bridge_leg_validate(&snapshot),
            Err(crate::b2bua::bridge::BridgeError::Glare { .. })
        ),
        "a bridge may not start while a colleague is moved onto the call"
    );
}

/// The target ends after both calls are claimed and before the engine is asked
/// for the colleague's offer: whatever that offer made on the engine is
/// deleted, and the adoption is refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_target_ending_before_the_offer_leaves_no_engine_call() {
    let scene = new_scene("adopt-r3-offer", COMMON).await;
    let x = scene.x.internal_call_id.clone();
    // The teardown has claimed the call and not yet reached the engine, so the
    // offer goes through: on rtpengine or rtpproxy it would also go through
    // after the teardown's delete, making the call again.
    settle_race::run_during_settlement(move |stage, state| {
        if stage == "offer" {
            assert!(state.call_actors.claim_teardown(&x));
        }
    });
    let request = AdoptPeerRequest {
        target_call_id: &scene.x.internal_call_id,
        app: "adopt-r3-offer",
        from_call_id: &scene.y.internal_call_id,
        from_on_a_leg: !scene.layout.colleague_placed_y,
    };
    let outcome = tokio::task::block_in_place(|| {
        b2bua_adopt_peer_with_state(scene.state(), &scene.controller.bus, &request)
    });
    assert!(outcome.is_err(), "{outcome:?}");
    let reoffered = scene
        .engine
        .commands("reoffer")
        .first()
        .map(|command| command.call_id.clone())
        .expect("the offer was asked for");
    assert!(
        deleted_after_last_reoffer(&scene.engine, &reoffered),
        "{:?}",
        scene.engine.all_commands()
    );
    let sent = drain(&scene.controller.dispatcher.udp);
    assert!(reinvites_to(&sent, COLLEAGUE).is_empty(), "{sent:?}");
    assert_eq!(scene.state().peer_adoptions.len(), 0);
    assert!(!scene
        .state()
        .call_actors
        .in_peer_adoption(&scene.y.internal_call_id));
}

/// Both calls end between the two locks of the move, the handset being the
/// target's A-leg: the swap is undone with nowhere to put the referrer back.
/// The target's media session and engine call do not outlive it, and the
/// referrer's dialog names no call.
#[tokio::test(flavor = "multi_thread")]
async fn both_calls_ending_mid_swap_leave_no_media_and_no_registry_entry() {
    let scene = new_scene("adopt-r3-both", ROTATED).await;
    scene.adopt().await;
    let reinvite = scene.colleague_reinvite();
    let reoffered = scene
        .engine
        .commands("reoffer")
        .first()
        .map(|command| command.call_id.clone())
        .expect("the offer");
    let dispatcher = scene.controller.dispatcher.clone();
    let (x, y) = (
        scene.x.internal_call_id.clone(),
        scene.y.internal_call_id.clone(),
    );
    move_race::run_during_move(move |stage, _| {
        if stage == "target-taken" {
            assert!(b2bua_terminate_call_inner(
                &x,
                None,
                "control",
                &dispatcher.state
            ));
            assert!(b2bua_terminate_call_inner(
                &y,
                None,
                "control",
                &dispatcher.state
            ));
        }
    });
    scene.colleague_answers(&reinvite, 200);

    assert_eq!(
        scene
            .state()
            .rtpengine_sessions
            .as_ref()
            .expect("sessions")
            .len(),
        0,
        "no media session outlives its call"
    );
    assert!(
        deleted_after_last_reoffer(&scene.engine, &reoffered),
        "{:?}",
        scene.engine.all_commands()
    );
    let referrer = scene.handset_on_x().0.to_string();
    assert!(
        registered_to_live_calls(&scene, &referrer),
        "{:?}",
        scene
            .state()
            .call_actors
            .registry
            .lookup_call_ids(&referrer)
    );
}

// ---------------------------------------------------------------------------
// Fourth review round: a late answer, the re-INVITE reservation, a failed
// offer and the re-ACK of the move's 2xx
// ---------------------------------------------------------------------------

/// The colleague said 100 Trying and answers after the deadline: the sweep
/// puts the target back, but keeps the consultation call's claim, so the
/// colleague's late answer is still the adoption's and puts it back on its own
/// call's media instead of being taken for an exchange of the consultation
/// call.
#[tokio::test(flavor = "multi_thread")]
async fn a_late_answer_after_the_deadline_puts_the_colleague_back() {
    let scene = new_scene("adopt-r4-late", COMMON).await;
    scene.adopt().await;
    let reinvite = scene.colleague_reinvite();
    scene.colleague_answers(&reinvite, 100);
    let offered = scene.engine.commands("reoffer").len();

    let later = std::time::Instant::now() + std::time::Duration::from_secs(60);
    tokio::task::block_in_place(|| check_peer_adoptions_at(scene.state(), later));
    assert_eq!(
        scene.engine.commands("reoffer").len(),
        offered + 1,
        "the target is put back"
    );
    let heard = events_through(&scene.controller, "ReplaceFailed").await;
    assert_eq!(
        heard.last().expect("ReplaceFailed").payload["origin"],
        "adopt"
    );
    assert!(!scene
        .state()
        .call_actors
        .in_peer_adoption(&scene.x.internal_call_id));
    assert!(
        scene
            .state()
            .call_actors
            .in_peer_adoption(&scene.y.internal_call_id),
        "the colleague's re-INVITE is still out: its answer is still the adoption's"
    );

    let answers = scene.engine.commands("answer").len();
    scene.colleague_answers(&reinvite, 200);
    let sent = drain(&scene.controller.dispatcher.udp);
    assert_eq!(
        reinvites_to(&sent, COLLEAGUE).len(),
        1,
        "the colleague is offered its own call's media again: {sent:?}"
    );
    assert_eq!(
        scene.engine.commands("answer").len(),
        answers,
        "the colleague's answer to the target's media is given to no engine call"
    );
    assert!(!scene
        .state()
        .call_actors
        .in_peer_adoption(&scene.y.internal_call_id));
    assert_eq!(scene.state().peer_adoptions.abandoned_len(), 0);
}

/// A colleague that never answers after its 100 Trying holds the consultation
/// call only for a bounded time past the deadline.
#[tokio::test(flavor = "multi_thread")]
async fn an_abandoned_claim_is_released_after_the_late_answer_wait() {
    let scene = new_scene("adopt-r4-late-never", COMMON).await;
    scene.adopt().await;
    let reinvite = scene.colleague_reinvite();
    scene.colleague_answers(&reinvite, 100);
    let later = std::time::Instant::now() + std::time::Duration::from_secs(60);
    tokio::task::block_in_place(|| check_peer_adoptions_at(scene.state(), later));
    assert!(scene
        .state()
        .call_actors
        .in_peer_adoption(&scene.y.internal_call_id));

    let much_later = later + std::time::Duration::from_secs(40);
    tokio::task::block_in_place(|| check_peer_adoptions_at(scene.state(), much_later));
    assert!(!scene
        .state()
        .call_actors
        .in_peer_adoption(&scene.y.internal_call_id));
    assert_eq!(scene.state().peer_adoptions.len(), 0);
    assert_eq!(scene.state().peer_adoptions.abandoned_len(), 0);
}

/// The re-INVITE reservation of a leg is refused on a claimed call under the
/// same lock as the claim is read, so a re-offer that checked before the claim
/// was taken cannot reserve the leg after it.
#[tokio::test(flavor = "multi_thread")]
async fn a_claimed_call_refuses_the_reinvite_reservation() {
    let scene = new_scene("adopt-r4-reserve", COMMON).await;
    scene.adopt().await;
    let _reinvite = scene.colleague_reinvite();
    let state = scene.state();
    let handset_on_a = !scene.layout.colleague_placed_y;
    assert!(
        state
            .call_actors
            .set_pending_reinvite(&scene.y.internal_call_id, handset_on_a, true),
        "the reservation is refused as glare"
    );
    let y = state
        .call_actors
        .get_call(&scene.y.internal_call_id)
        .expect("Y");
    let leg = if handset_on_a {
        Some(&y.a_leg)
    } else {
        y.winning_b_leg()
    };
    assert!(
        !leg.expect("the handset's leg").pending_reinvite,
        "nothing was reserved"
    );
}

/// The engine does not take the colleague's offer (or its answer is lost):
/// the target's engine call is put back, since a command whose answer did not
/// come may still have been carried out.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_offer_puts_the_target_back() {
    let scene = new_scene("adopt-r4-offer-failed", COMMON).await;
    let media_key = scene.x.a_call_id.clone();
    settle_race::run_during_settlement(move |stage, state| {
        if stage == "offer" {
            let session = state
                .rtpengine_sessions
                .as_ref()
                .and_then(|sessions| sessions.get(&media_key))
                .expect("X's media session");
            b2bua_transfer_rtpengine_delete(state, session.rtpengine_id(), &session.from_tag);
        }
    });
    let request = AdoptPeerRequest {
        target_call_id: &scene.x.internal_call_id,
        app: "adopt-r4-offer-failed",
        from_call_id: &scene.y.internal_call_id,
        from_on_a_leg: !scene.layout.colleague_placed_y,
    };
    let outcome = tokio::task::block_in_place(|| {
        b2bua_adopt_peer_with_state(scene.state(), &scene.controller.bus, &request)
    });
    assert!(outcome.is_err(), "{outcome:?}");
    assert_eq!(
        scene.engine.commands("reoffer").len(),
        2,
        "the offer, then the target put back: {:?}",
        scene.engine.all_commands()
    );
}

/// The colleague's 2xx to the move's re-INVITE is retransmitted after the
/// move (its ACK was lost): it is matched on the target, where the colleague
/// is now, and ACKed from the dialog it completed.
#[tokio::test(flavor = "multi_thread")]
async fn a_retransmitted_2xx_after_the_move_is_acked_from_the_target() {
    let scene = new_scene("adopt-r4-reack", COMMON).await;
    scene.adopt().await;
    let reinvite = scene.colleague_reinvite();
    scene.colleague_answers(&reinvite, 200);
    let _ = drain(&scene.controller.dispatcher.udp);
    let branch = super::lcr_ring_timeout_tests::top_via_branch(&reinvite);
    assert_eq!(
        scene.state().call_actors.registry.lookup_branch(&branch),
        Some(scene.x.internal_call_id.clone()),
        "the move's branch is the target's"
    );

    let body = sdp("192.0.2.20", 42000, "");
    let again = in_dialog_response(
        &reinvite,
        200,
        "OK",
        "sip:colleague@192.0.2.20:5060",
        Some(body.as_str()),
    );
    respond(
        &scene.controller.dispatcher,
        &scene.x.internal_call_id,
        COLLEAGUE,
        &reinvite,
        again,
    );
    let sent = drain(&scene.controller.dispatcher.udp);
    assert!(
        sent.iter()
            .any(|frame| frame.is(Method::Ack) && frame.destination == socket(COLLEAGUE)),
        "the retransmission is ACKed: {sent:?}"
    );
    assert!(
        reinvites_to(&sent, CALLER).is_empty() && reinvites_to(&sent, COLLEAGUE).is_empty(),
        "and nothing else is sent: {sent:?}"
    );
}

/// The colleague's late 2xx to an adoption the sweep gave up arrives after the
/// target took up a newer adoption from another consultation call: it settles
/// its own, and leaves the newer one's plan and claim alone.
#[tokio::test(flavor = "multi_thread")]
async fn a_late_answer_leaves_a_newer_adoption_of_the_target_alone() {
    const SECOND_COLLEAGUE: &str = "192.0.2.30:5060";
    let scene = new_scene("adopt-r5-newer", COMMON).await;
    scene.adopt().await;
    let late = scene.colleague_reinvite();
    scene.colleague_answers(&late, 100);
    let later = std::time::Instant::now() + std::time::Duration::from_secs(60);
    tokio::task::block_in_place(|| check_peer_adoptions_at(scene.state(), later));
    let (reply, _) = command(
        &scene.controller,
        "complete_refer",
        "x",
        serde_json::json!({ "code": 503 }),
    )
    .await;
    assert_eq!(reply["status"], "ok", "{reply}");
    let _ = drain(&scene.controller.dispatcher.udp);

    // The handset's second consultation call Z, and a REFER naming it.
    let z = held_call(
        &scene.controller.dispatcher,
        &scene.engine,
        "adopt-r5-newer-z",
        end(HANDSET, HANDSET_URI, "handset-z-tag"),
        end(
            SECOND_COLLEAGUE,
            "sip:15550100008@example.com",
            "colleague-z-tag",
        ),
    );
    scene.state().call_actors.set_control_owner(
        &z.internal_call_id,
        "adopt-r5-newer",
        Some("hangup"),
    );
    scene.controller.bus.register_channel(
        "z",
        &scene.controller.connection,
        &z.internal_call_id,
        &z.a_call_id,
        "hangup",
        HashMap::new(),
    );
    handset_refers(&scene, &z.replaces_caller(), false);
    let (reply, _) = command(
        &scene.controller,
        "adopt_peer",
        "x",
        serde_json::json!({ "from": { "call_actor_id": z.internal_call_id, "leg": "a" } }),
    )
    .await;
    assert_eq!(reply["status"], "ok", "the newer adoption starts: {reply}");
    let sent = drain(&scene.controller.dispatcher.udp);
    let newer = reinvites_to(&sent, SECOND_COLLEAGUE)
        .into_iter()
        .next()
        .expect("a re-INVITE to the second colleague");

    scene.colleague_answers(&late, 200);
    let _ = drain(&scene.controller.dispatcher.udp);
    assert_eq!(
        scene.state().peer_adoptions.len(),
        1,
        "the newer adoption's plan is still there"
    );
    assert!(
        scene
            .state()
            .call_actors
            .in_peer_adoption(&scene.x.internal_call_id),
        "the target is still claimed by the newer adoption"
    );
    assert!(scene
        .state()
        .call_actors
        .in_peer_adoption(&z.internal_call_id));
    assert!(!scene
        .state()
        .call_actors
        .in_peer_adoption(&scene.y.internal_call_id));

    let body = sdp("192.0.2.30", 43000, "");
    let answer = in_dialog_response(
        &newer,
        200,
        "OK",
        "sip:colleague-z@192.0.2.30:5060",
        Some(body.as_str()),
    );
    respond(
        &scene.controller.dispatcher,
        &z.internal_call_id,
        SECOND_COLLEAGUE,
        &newer,
        answer,
    );
    let heard = events_through(&scene.controller, "PeerReplaced").await;
    assert!(
        heard.iter().any(|event| event.event == "PeerReplaced"),
        "the newer adoption completes"
    );
}

/// The colleague's final response arrives while the sweep is still putting the
/// target's engine back: the target stays claimed until that is done.
#[tokio::test(flavor = "multi_thread")]
async fn a_late_answer_during_the_sweeps_restore_leaves_the_target_claimed() {
    let scene = new_scene("adopt-r5-sweep-restore", COMMON).await;
    scene.adopt().await;
    let late = scene.colleague_reinvite();
    scene.colleague_answers(&late, 100);
    let y = scene.y.internal_call_id.clone();
    let x = scene.x.internal_call_id.clone();
    let claimed_after = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen = claimed_after.clone();
    settle_race::run_during_settlement(move |stage, state| {
        if stage == "restore" {
            let mut refused = in_dialog_response(
                &late,
                488,
                "Not Acceptable Here",
                "sip:colleague@192.0.2.20:5060",
                None,
            );
            assert!(handle_b2bua_response(
                &y,
                &super::lcr_ring_timeout_tests::top_via_branch(&late),
                &mut refused,
                488,
                COLLEAGUE.parse().expect("a literal address"),
                state,
            ));
            seen.store(
                state.call_actors.in_peer_adoption(&x),
                std::sync::atomic::Ordering::SeqCst,
            );
        }
    });
    let later = std::time::Instant::now() + std::time::Duration::from_secs(60);
    tokio::task::block_in_place(|| check_peer_adoptions_at(scene.state(), later));
    assert!(
        claimed_after.load(std::sync::atomic::Ordering::SeqCst),
        "the late response did not release the target mid-restore"
    );
    assert!(!scene
        .state()
        .call_actors
        .in_peer_adoption(&scene.x.internal_call_id));
    assert!(!scene
        .state()
        .call_actors
        .in_peer_adoption(&scene.y.internal_call_id));
}

/// The colleague is put back on its own call's media after the move could not
/// be made: that re-INVITE holds the colleague's leg as pending, so nothing
/// else starts an INVITE on the dialog before it is answered.
#[tokio::test(flavor = "multi_thread")]
async fn putting_the_colleague_back_reserves_its_dialog() {
    let scene = new_scene("adopt-r5-putback", COMMON).await;
    scene.adopt().await;
    let reinvite = scene.colleague_reinvite();
    let x = scene.x.internal_call_id.clone();
    settle_race::run_during_settlement(move |stage, state| {
        if stage == "commit" {
            assert!(b2bua_terminate_call_inner(&x, None, "control", state));
        }
    });
    scene.colleague_answers(&reinvite, 200);
    let sent = drain(&scene.controller.dispatcher.udp);
    let back = reinvites_to(&sent, COLLEAGUE)
        .into_iter()
        .next()
        .expect("the colleague is put back");
    let colleague_on_a = scene.layout.colleague_placed_y;
    assert!(!scene
        .state()
        .call_actors
        .in_peer_adoption(&scene.y.internal_call_id));
    let outcome = tokio::task::block_in_place(|| {
        reoffer_leg(
            scene.state(),
            &scene.y.internal_call_id,
            colleague_on_a,
            None,
        )
    });
    assert!(
        matches!(outcome, Ok(Reoffered::Crossing)),
        "a re-offer waits for the put-back's answer"
    );
    assert!(
        reinvites_to(&drain(&scene.controller.dispatcher.udp), COLLEAGUE).is_empty(),
        "no second INVITE on the colleague's dialog"
    );

    scene.colleague_answers(&back, 200);
    let _ = drain(&scene.controller.dispatcher.udp);
    let y = scene
        .state()
        .call_actors
        .get_call(&scene.y.internal_call_id)
        .expect("Y");
    let leg = if colleague_on_a {
        Some(&y.a_leg)
    } else {
        y.winning_b_leg()
    };
    assert!(
        !leg.expect("the colleague's leg").pending_reinvite,
        "the reservation ends with the answer"
    );
}

// ---------------------------------------------------------------------------
// RFC 3264 §8.3.2: each engine command names what its receiver agreed
// ---------------------------------------------------------------------------

/// A party's two SDPs as they stand when it has agreed `telephone-event` on
/// `event`: what it sent and what siphon sent it.
fn agreed_sdp(direction: &str, event: u8) -> Vec<u8> {
    sdp("192.0.2.50", 41000, direction)
        .replace("101", &event.to_string())
        .into_bytes()
}

/// Put the party on one slot of `call` on `event`, or, with `None`, have
/// siphon having sent it nothing: a party that has agreed nothing.
fn set_agreement(
    scene: &Scene,
    internal_call_id: &str,
    on_a_leg: bool,
    event: Option<u8>,
    direction: &str,
) {
    let state = scene.state();
    match event {
        Some(event) => {
            state
                .call_actors
                .set_leg_last_sdp(internal_call_id, on_a_leg, &agreed_sdp("", event));
            state.call_actors.set_leg_sent_sdp(
                internal_call_id,
                on_a_leg,
                agreed_sdp(direction, event),
            );
        }
        None => {
            let mut call = state
                .call_actors
                .get_call_mut(internal_call_id)
                .expect("the call");
            let winner = call.winner;
            let leg = if on_a_leg {
                Some(&mut call.a_leg)
            } else {
                winner.and_then(|index| call.b_legs.get_mut(index))
            };
            leg.expect("the leg").dialog.last_sent_sdp = None;
        }
    }
}

fn events_of(body: &[u8]) -> Vec<u8> {
    super::receiver_formats_site_tests::event_numbers(body)
}

/// offer_for_colleague: the caller's media is re-offered for the colleague,
/// which keeps the number it agreed on its own call.
#[tokio::test(flavor = "multi_thread")]
async fn the_colleague_is_offered_the_numbers_it_agreed() {
    for (agreed, stamped, wire) in [(Some(96), vec![96], vec![96]), (None, vec![], vec![101])] {
        let scene = new_scene("adopt-formats-offer", COMMON).await;
        set_agreement(
            &scene,
            &scene.y.internal_call_id,
            scene.layout.colleague_placed_y,
            agreed,
            "",
        );
        scene.adopt().await;
        let reoffer = scene
            .engine
            .commands("reoffer")
            .pop()
            .expect("the caller's media is re-offered");
        let reinvite = scene.colleague_reinvite();
        assert_eq!(
            super::receiver_formats_site_tests::stamped_events(&reoffer),
            stamped,
            "agreement {agreed:?}: command"
        );
        assert_eq!(
            events_of(&reinvite.body),
            wire,
            "agreement {agreed:?}: wire"
        );
    }
}

/// answer_engine: the colleague's answer yields the caller's description, which
/// goes to the caller (here held, so it is sent) on the number it agreed.
#[tokio::test(flavor = "multi_thread")]
async fn the_caller_is_sent_the_numbers_it_agreed_when_the_colleague_answers() {
    for (agreed, stamped, wire) in [(Some(96), vec![96], vec![96]), (None, vec![], vec![101])] {
        let scene = new_scene("adopt-formats-answer", COMMON).await;
        let caller_in_a_slot = scene.caller_on_x().2;
        // Held, so the caller is re-INVITEd once the colleague has answered.
        set_agreement(
            &scene,
            &scene.x.internal_call_id,
            caller_in_a_slot,
            agreed.or(Some(101)),
            "a=sendonly\r\n",
        );
        if agreed.is_none() {
            // No agreement on the telephone-event: what the caller sent names
            // a number siphon's SDP does not.
            scene.state().call_actors.set_leg_last_sdp(
                &scene.x.internal_call_id,
                caller_in_a_slot,
                &agreed_sdp("", 97),
            );
        }
        scene.adopt().await;
        let reinvite = scene.colleague_reinvite();
        scene.colleague_answers(&reinvite, 200);
        let answer = scene
            .engine
            .commands("answer")
            .pop()
            .expect("the engine was given the colleague's answer");
        let sent = drain(&scene.controller.dispatcher.udp);
        let to_caller = reinvites_to(&sent, CALLER);
        assert_eq!(to_caller.len(), 1, "agreement {agreed:?}: {sent:?}");
        assert_eq!(
            super::receiver_formats_site_tests::stamped_events(&answer),
            stamped,
            "agreement {agreed:?}: command"
        );
        assert_eq!(
            events_of(&to_caller[0].body),
            wire,
            "agreement {agreed:?}: wire"
        );
    }
}

/// A transfer-created call: the colleague's dialog moves onto the call being
/// kept. Its capture carries on, in its own file, as a leg of that call: the
/// call it left ending does not take it away, and it closes with the call it
/// joined.
#[tokio::test(flavor = "multi_thread")]
async fn a_colleague_moved_onto_a_captured_call_carries_on_as_a_leg_of_its_capture() {
    use crate::pcap_spool::test_support::{files_for, install_global, message_texts};
    use crate::pcap_spool::CaptureMode;

    let spool = install_global();
    let scene = new_scene("adopt-capture", COMMON).await;
    for held in [&scene.x, &scene.y] {
        spool.begin(CaptureMode::B2bua, &held.a_call_id, None);
        spool.add_leg(&held.a_call_id, &held.b_call_id);
    }
    let colleague = scene.colleague_on_y().to_string();
    let on_y = spool.capture_of(&colleague).expect("captured with Y");
    assert_eq!(
        on_y.group_key(),
        spool
            .capture_of(&scene.y.a_call_id)
            .expect("Y's capture")
            .group_key()
    );

    scene.adopt().await;
    let reinvite = scene.colleague_reinvite();
    scene.colleague_answers(&reinvite, 200);
    let _ = drain(&scene.controller.dispatcher.udp);

    let moved = spool.capture_of(&colleague).expect("still captured");
    assert_eq!(
        moved.group_key(),
        spool
            .capture_of(&scene.x.a_call_id)
            .expect("X's capture")
            .group_key(),
        "the colleague is a leg of X's capture's call now"
    );
    assert_ne!(
        moved.group_key(),
        spool
            .capture_of(&scene.y.a_call_id)
            .expect("Y's capture")
            .group_key(),
        "and no longer a leg of the call it left"
    );
    assert!(Arc::ptr_eq(&moved, &on_y), "in the file it already had");

    // Y ends: the colleague stays with X. Its next message lands in X's file.
    scene
        .state()
        .call_actors
        .remove_call(&scene.y.internal_call_id);
    spool.flush();
    assert!(spool.is_capturing(&colleague));
    assert!(!spool.is_capturing(&scene.y.a_call_id));
    spool.record(
        &colleague,
        false,
        "192.0.2.20:5060".parse().expect("address"),
        None,
        Transport::Udp,
        &Bytes::from_static(b"BYE sip:x SIP/2.0\r\nCall-ID: moved\r\n\r\n"),
    );
    scene
        .state()
        .call_actors
        .remove_call(&scene.x.internal_call_id);
    spool.flush();
    assert!(!spool.is_capturing(&colleague));
    let x_files = files_for(&scene.x.a_call_id);
    assert_eq!(x_files.len(), 1, "{x_files:?}");
    assert!(
        message_texts(&x_files[0])
            .iter()
            .all(|text| !text.starts_with("BYE sip:x")),
        "X's own file does not hold the colleague's messages"
    );
    let colleague_files = files_for(&colleague);
    assert_eq!(colleague_files.len(), 1, "{colleague_files:?}");
    assert!(message_texts(&colleague_files[0])
        .iter()
        .any(|text| text.starts_with("BYE sip:x")));
    assert_eq!(
        files_for(&scene.y.a_call_id).len(),
        1,
        "Y's own file closed"
    );
}
