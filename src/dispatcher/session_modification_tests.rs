//! A leg that bars session modification (`session_modification: barred`): its
//! party fails the call on any re-INVITE or UPDATE, so siphon sends it none,
//! runs no session timer toward it, answers the other party's offers itself, and
//! moves a transfer target onto the leg's engine call in place.
//!
//! Every test drives the real send, response and sweep paths and reads what the
//! peers would have been sent off the UDP egress channel. Each barred case has
//! an unbarred control beside it, so a test cannot pass by siphon sending
//! nothing to anyone.

use super::dialog_state_events_tests::wire as transfer_wire;
use super::dialog_state_transfer_tests::{respond, sent_invite_to};
use super::sdp_strip_tests::{
    answered_call, caller_call, caller_invite, dial_callee, endpoint_sdp, in_dialog_request,
    inbound_from, request_to, response_to, CALLEE, CALLER,
};
use super::session_timer_tests::{
    age, callee_answers, lists_option_tag, requests, ringing_call_from, sweep, timer_dispatcher,
    wire,
};
use super::transfer_ingress_tests::{anchored, answer_naming_another_address, replaces_peer, OPEN};
use super::*;
use crate::b2bua::session_modification::{SessionModification, SESSION_MODIFICATION_BARRED};
use crate::rtpengine::test_native_engine::NativeTestEngine;

/// Bar session modification on the A-leg (`on_a_leg`) or the winning B-leg.
fn bar(state: &DispatcherState, call_id: &str, on_a_leg: bool) {
    let mut call = state.call_actors.get_call_mut(call_id).expect("the call");
    let winner = call.winner.unwrap_or(0);
    let leg = if on_a_leg {
        &mut call.a_leg
    } else {
        call.b_legs.get_mut(winner).expect("a B-leg")
    };
    leg.session_modification = Some(SessionModification::Barred);
}

/// The session modification requests (re-INVITE, UPDATE) sent to `destination`.
fn modifications(sent: &[(SocketAddr, SipMessage)], destination: &str) -> usize {
    requests(sent, destination, Method::Invite).len()
        + requests(sent, destination, Method::Update).len()
}

/// Whether a message asks for or grants an RFC 4028 session timer.
fn carries_a_session_timer(message: &SipMessage) -> bool {
    message.headers.get("Session-Expires").is_some()
        || message.headers.get("Min-SE").is_some()
        || lists_option_tag(message, "Supported", "timer")
        || lists_option_tag(message, "Require", "timer")
}

/// Issue item: no refresh on a barred leg across a long call, while the
/// unbarred leg of the same call is refreshed. The barred callee's dialog never
/// holds a session timer, whatever the callee's 2xx asked for, so no refresh of
/// it can ever fall due.
#[tokio::test(flavor = "multi_thread")]
async fn a_barred_callee_is_never_refreshed_while_the_caller_beside_it_is() {
    let dispatcher = timer_dispatcher(Some("session_expires: 90\nrefresher: b2bua\n"));
    let call_id = ringing_call_from(
        &dispatcher,
        &[("Supported", "timer"), ("Session-Expires", "90")],
    );
    bar(&dispatcher.state, &call_id, false);

    callee_answers(
        &dispatcher,
        &call_id,
        &[
            ("Supported", "timer"),
            ("Session-Expires", "90;refresher=uac"),
        ],
        &endpoint_sdp("198.51.100.20"),
    );

    let timers = &dispatcher.state.call_actors;
    assert!(
        timers.leg_session_timer(&call_id, false).is_none(),
        "the barred callee's dialog runs no session timer"
    );
    assert!(
        timers.leg_session_timer(&call_id, true).is_some(),
        "the caller's dialog runs one"
    );
    age(&dispatcher, &call_id, true, 46);
    let sent = sweep(&dispatcher);
    assert_eq!(
        modifications(&sent, CALLEE),
        0,
        "nothing toward the barred callee"
    );
    assert_eq!(modifications(&sent, CALLER), 1, "the caller is refreshed");
}

/// The INVITE siphon dials a barred callee with asks for no session timer, even
/// with one configured and the caller's INVITE carrying one; an unbarred callee
/// is asked for it.
#[tokio::test(flavor = "multi_thread")]
async fn the_invite_to_a_barred_callee_asks_for_no_session_timer() {
    for barred in [true, false] {
        let dispatcher = timer_dispatcher(Some("session_expires: 900\n"));
        let call_id = caller_call(&dispatcher);
        let mut invite = caller_invite(&endpoint_sdp("192.0.2.10"));
        invite
            .headers
            .set("Session-Expires", "1800;refresher=uac".to_string());
        invite.headers.set("Min-SE", "90".to_string());
        invite.headers.set("Supported", "timer, 100rel".to_string());
        let named = barred.then_some(SessionModification::Barred);
        dial_branch_with(&call_id, named, &dispatcher.state, || {
            dial_callee(&dispatcher, &call_id, &invite)
        });

        let to_callee = request_to(&wire(&dispatcher), CALLEE, Method::Invite);
        assert_eq!(
            carries_a_session_timer(&to_callee),
            !barred,
            "barred: {barred}"
        );
        assert!(lists_option_tag(&to_callee, "Supported", "100rel"));
        let leg = dispatcher
            .state
            .call_actors
            .get_call(&call_id)
            .and_then(|call| call.b_legs.first().cloned())
            .expect("the callee's leg");
        assert_eq!(
            leg.session_modification,
            Some(if barred {
                SessionModification::Barred
            } else {
                SessionModification::Allowed
            })
        );
    }
}

/// Issue item: a hold (or any re-offer) the caller relays toward a barred
/// callee is answered by siphon from the session in force; nothing reaches the
/// callee. Toward an unbarred callee it is relayed as ever.
#[tokio::test(flavor = "multi_thread")]
async fn an_offer_toward_a_barred_party_is_answered_by_siphon() {
    for method in ["INVITE", "UPDATE"] {
        for barred in [true, false] {
            let dispatcher = timer_dispatcher(None);
            let call_id = answered_call(&dispatcher);
            if let Some(mut call) = dispatcher.state.call_actors.get_call_mut(&call_id) {
                call.a_leg.last_sdp = Some(endpoint_sdp("192.0.2.10").into_bytes());
                call.a_leg.dialog.last_sent_sdp = Some(endpoint_sdp("192.0.2.1").into_bytes());
            }
            if barred {
                bar(&dispatcher.state, &call_id, false);
            }
            let hold = endpoint_sdp("192.0.2.10").replace("a=sendrecv", "a=sendonly");
            let request = in_dialog_request(method, true, &hold);
            if method == "INVITE" {
                handle_b2bua_reinvite(inbound_from(CALLER), request, &dispatcher.state);
            } else {
                handle_b2bua_update(inbound_from(CALLER), request, &dispatcher.state);
            }

            let sent = wire(&dispatcher);
            let what = format!("{method}, barred: {barred}");
            if barred {
                assert_eq!(modifications(&sent, CALLEE), 0, "{what}");
                let answer = response_to(&sent, CALLER, 200);
                assert!(!answer.body.is_empty(), "{what}: the caller is answered");
            } else {
                assert_eq!(modifications(&sent, CALLEE), 1, "{what}");
            }
        }
    }
}

/// Every re-INVITE and UPDATE siphon originates goes through one send, which
/// refuses it toward a barred leg; a BYE and an INFO still go out.
#[tokio::test(flavor = "multi_thread")]
async fn siphon_originates_no_session_modification_toward_a_barred_leg() {
    let dispatcher = timer_dispatcher(None);
    let call_id = answered_call(&dispatcher);
    bar(&dispatcher.state, &call_id, false);
    let send = |method: Method| {
        let request = InDialogRequest {
            method,
            body: None,
            extra_headers: &[],
            tracking_target: "test",
            requested_session_expires: None,
        };
        send_in_dialog_request(&call_id, false, request, |_| {}, &dispatcher.state)
    };

    assert!(!send(Method::Invite), "no re-INVITE");
    assert!(!send(Method::Update), "no UPDATE");
    assert!(send(Method::Info), "an INFO goes out");
    let sent = wire(&dispatcher);
    assert_eq!(modifications(&sent, CALLEE), 0);
    assert_eq!(requests(&sent, CALLEE, Method::Info).len(), 1);
    assert!(build_b2bua_bye(
        &dispatcher
            .state
            .call_actors
            .clone_leg(&call_id, false)
            .expect("the leg"),
        &dispatcher.state
    )
    .is_some());

    // The caller's leg is not barred: siphon may re-INVITE it.
    let request = InDialogRequest {
        method: Method::Invite,
        body: None,
        extra_headers: &[],
        tracking_target: "test",
        requested_session_expires: None,
    };
    assert!(send_in_dialog_request(
        &call_id,
        true,
        request,
        |_| {},
        &dispatcher.state
    ));
    assert_eq!(modifications(&wire(&dispatcher), CALLER), 1);
}

/// Issue item: `b2bua.reoffer()` toward a barred leg is refused with
/// `session_modification_barred`, and nothing goes out.
#[tokio::test(flavor = "multi_thread")]
async fn a_script_reoffer_toward_a_barred_leg_is_refused() {
    let dispatcher = timer_dispatcher(None);
    let call_id = answered_call(&dispatcher);
    bar(&dispatcher.state, &call_id, false);

    let refusal = reoffer_leg_with(
        &dispatcher.state,
        &call_id,
        false,
        None,
        &crate::b2bua::reoffer::AnswerExtras::default(),
    )
    .err()
    .expect("refused");
    assert!(
        refusal.to_string().starts_with(SESSION_MODIFICATION_BARRED),
        "{refusal}"
    );
    assert_eq!(modifications(&wire(&dispatcher), CALLEE), 0);
}

/// One gateway group, `peer`, admitting `member` and barring session
/// modification.
fn barring_gateway(member: &str) -> Arc<crate::gateway::DispatcherManager> {
    use crate::gateway::{Algorithm, Destination, DispatcherGroup, DispatcherManager};
    let manager = DispatcherManager::new();
    let destination = Destination::new(
        "sip:203.0.113.200:5060".to_string(),
        "203.0.113.200:5060".parse().expect("a literal address"),
        Transport::Udp,
        1,
        1,
    );
    manager.add_group(
        DispatcherGroup::new("peer".to_string(), Algorithm::Weighted, vec![destination])
            .with_source_networks(vec![member.parse().expect("a CIDR")])
            .with_session_modification(SessionModification::Barred),
    );
    Arc::new(manager)
}

/// Issue item: the gateway group's default applies to an inbound caller it
/// admits. siphon grants that caller no session timer and answers the callee's
/// re-offers toward it itself; a caller outside the group is treated as ever.
#[tokio::test(flavor = "multi_thread")]
async fn a_gateway_default_bars_an_inbound_caller_it_admits() {
    for (member, barred) in [("192.0.2.10/32", true), ("198.51.100.0/24", false)] {
        let mut dispatcher = timer_dispatcher(Some("session_expires: 900\n"));
        dispatcher.state.gateway = Some(barring_gateway(member));
        let call_id = answered_call(&dispatcher);
        if let Some(mut call) = dispatcher.state.call_actors.get_call_mut(&call_id) {
            call.b_legs[0].last_sdp = Some(endpoint_sdp("198.51.100.20").into_bytes());
            call.b_legs[0].dialog.last_sent_sdp = Some(endpoint_sdp("192.0.2.1").into_bytes());
        }
        assert_eq!(
            leg_session_modification_barred(&dispatcher.state, &call_id, true),
            barred
        );

        let mut answer = SipHeaders::new();
        answer.set("Session-Expires", "900;refresher=uas".to_string());
        let mut request = SipHeaders::new();
        request.set("Supported", "timer".to_string());
        request.set("Session-Expires", "1800".to_string());
        negotiate_uas_answer_session_timer(
            &call_id,
            Some(&request),
            &mut answer,
            &dispatcher.state,
        );
        assert_eq!(
            answer.get("Session-Expires").is_some(),
            !barred,
            "member {member}"
        );

        handle_b2bua_reinvite(
            inbound_from(CALLEE),
            in_dialog_request("INVITE", false, &endpoint_sdp("198.51.100.21")),
            &dispatcher.state,
        );
        let sent = wire(&dispatcher);
        assert_eq!(
            modifications(&sent, CALLER),
            usize::from(!barred),
            "member {member}"
        );
    }
}

/// Issue item: a transfer replacing the peer of a barred survivor sends the
/// survivor no re-INVITE. The target is offered the replaced party's ports on
/// the call's own engine call and its answer is given to that call under the
/// replaced party's tag, so the survivor's media keeps flowing on the ports it
/// has. An unbarred survivor is moved to a fresh engine call by a re-INVITE.
#[tokio::test(flavor = "multi_thread")]
async fn a_transfer_moves_the_target_onto_a_barred_survivors_engine_call_in_place() {
    for (index, barred) in [true, false].into_iter().enumerate() {
        let engine = NativeTestEngine::start().await;
        let call = anchored(47000 + 10 * index as u32, &engine, OPEN).await;
        let target = format!("203.0.113.{}:5060", 231 + index);
        if barred {
            bar(&call.dispatcher.state, &call.call_id(), true);
        }

        replaces_peer(&call, false, &target, None);
        let sent = transfer_wire(&call.dispatcher);
        let to_target = sent_invite_to(&sent, &target);
        let fresh_offers = engine
            .commands("offer")
            .into_iter()
            .filter(|command| command.call_id != call.a_call_id)
            .count();
        assert_eq!(fresh_offers, usize::from(!barred), "barred: {barred}");
        respond(
            &call.dispatcher,
            &call.call_id(),
            &target,
            &to_target,
            answer_naming_another_address(&to_target, &target, "target-tag"),
        );

        let after = transfer_wire(&call.dispatcher);
        let to_survivor = after
            .iter()
            .filter(|sent| {
                sent.destination == call.a.1
                    && matches!(
                        sent.message.method(),
                        Some(Method::Invite) | Some(Method::Update)
                    )
            })
            .count();
        assert_eq!(to_survivor, usize::from(!barred), "barred: {barred}");
        let sessions = call
            .dispatcher
            .state
            .rtpengine_sessions
            .as_ref()
            .expect("anchored");
        let session = sessions.get(&call.a_call_id).expect("the call's session");
        if barred {
            assert_eq!(
                session.rtpengine_id(),
                call.a_call_id,
                "the same engine call"
            );
            let in_place = engine
                .commands("answer")
                .into_iter()
                .filter(|command| {
                    command.call_id == call.a_call_id && command.detail.as_deref() == Some("b-tag")
                })
                .count();
            assert_eq!(
                in_place, 2,
                "the call's answer, then the target's under b-tag"
            );
            assert!(engine
                .commands("delete")
                .iter()
                .all(|command| command.call_id != call.a_call_id));
        } else {
            assert_ne!(
                session.rtpengine_id(),
                call.a_call_id,
                "a fresh engine call"
            );
        }
    }
}

/// `session_timer: "off"`: no session timer is asked of the callee, granted to
/// the caller or relayed, whatever the `session_timer:` block and the caller's
/// INVITE say. Without it the configured timer runs.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_timer_turned_off_runs_none_on_either_leg() {
    use crate::b2bua::session_timer::SessionTimerSetting;
    for off in [true, false] {
        let dispatcher = timer_dispatcher(Some("session_expires: 900\n"));
        let call_id = caller_call(&dispatcher);
        if off {
            if let Some(mut call) = dispatcher.state.call_actors.get_call_mut(&call_id) {
                call.session_timer_override = Some(SessionTimerSetting::Off);
            }
        }
        let mut invite = caller_invite(&endpoint_sdp("192.0.2.10"));
        invite.headers.set("Session-Expires", "1800".to_string());
        invite.headers.set("Supported", "timer".to_string());
        dial_callee(&dispatcher, &call_id, &invite);
        let to_callee = request_to(&wire(&dispatcher), CALLEE, Method::Invite);
        assert_eq!(carries_a_session_timer(&to_callee), !off, "off: {off}");

        let mut answer = SipHeaders::new();
        answer.set("Session-Expires", "1800;refresher=uac".to_string());
        negotiate_uas_answer_session_timer(
            &call_id,
            Some(&invite.headers),
            &mut answer,
            &dispatcher.state,
        );
        assert_eq!(answer.get("Session-Expires").is_some(), !off, "off: {off}");
    }
}

/// The `originate` verb's `session_modification`: a barred callee is asked for
/// no session timer and its leg is barred from the start; with none named the
/// callee's gateway group decides, here none, so it is allowed.
#[tokio::test(flavor = "multi_thread")]
async fn an_originated_callee_takes_the_session_modification_named_for_it() {
    for named in [Some(SessionModification::Barred), None] {
        let dispatcher = timer_dispatcher(Some("session_expires: 900\n"));
        let mut params =
            super::originate_test_harness::anchored_params("sip:callee@198.51.100.20:5060");
        params.media = OriginateMedia::Offer {
            body: endpoint_sdp("192.0.2.1").into_bytes(),
            content_type: "application/sdp".to_string(),
        };
        let prepared =
            prepare_originate_with_contact_host(&dispatcher.state, params, None, None, None, named)
                .expect("the originate stages");
        let barred = named.is_some();
        assert_eq!(
            carries_a_session_timer(&prepared.invite),
            !barred,
            "{named:?}"
        );
        assert_eq!(
            leg_session_modification_barred(&dispatcher.state, &prepared.internal_call_id, true),
            barred,
            "{named:?}"
        );
    }
}
