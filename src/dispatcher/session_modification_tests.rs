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
        dial_callee_named(&dispatcher, &call_id, &invite, named);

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
        let call = anchored(47047 + 10 * index as u32, &engine, OPEN).await;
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
        let prepared = prepare_originate_with_contact_host(
            &dispatcher.state,
            params,
            None,
            None,
            None,
            named,
            Default::default(),
        )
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

/// Dial the callee with `named` as the branch's session modification.
fn dial_callee_named(
    dispatcher: &super::test_dispatcher::TestDispatcher,
    call_id: &str,
    invite: &SipMessage,
    named: Option<SessionModification>,
) {
    assert!(b2bua_send_b_leg_invite(
        call_id,
        super::sdp_strip_tests::CALLEE_TARGET,
        Some("sip:198.51.100.20:5060"),
        None,
        &[],
        None,
        None,
        invite,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        named,
        &[],
        false,
        &crate::b2bua::leg_auth::LegAuth::default(),
        &dispatcher.state
    ));
}

/// A branch's session modification is its own: it is handed to the B-leg
/// builder with the branch, not left on the call where a second dial on the
/// same call (two dials overlapping, a fork) would read or clear it. Barred,
/// unnamed and barred branches of one call each keep what they were dialled
/// with.
#[tokio::test(flavor = "multi_thread")]
async fn a_branch_keeps_its_own_session_modification_when_dials_overlap() {
    let dispatcher = timer_dispatcher(None);
    let call_id = caller_call(&dispatcher);
    let invite = caller_invite(&endpoint_sdp("192.0.2.10"));
    let barred = Some(SessionModification::Barred);
    dial_callee_named(&dispatcher, &call_id, &invite, barred);
    dial_callee_named(&dispatcher, &call_id, &invite, None);
    dial_callee_named(&dispatcher, &call_id, &invite, barred);
    let legs: Vec<_> = dispatcher
        .state
        .call_actors
        .get_call(&call_id)
        .map(|call| {
            call.b_legs
                .iter()
                .map(|leg| leg.session_modification)
                .collect()
        })
        .expect("the call");
    assert_eq!(
        legs,
        vec![barred, Some(SessionModification::Allowed), barred]
    );
}

/// Issue item: `call.dial(uri, session_modification="barred")` from a script
/// bars the callee it dials: its leg is barred and its INVITE asks for no
/// session timer, with one configured. `"allowed"` dials as ever, and another
/// word is a `ValueError`.
#[tokio::test(flavor = "multi_thread")]
async fn a_script_dial_bars_the_callee_it_names_barred() {
    use crate::script::api::call::PyCall;
    use pyo3::types::PyDict;

    for (named, barred) in [("barred", true), ("allowed", false)] {
        let dispatcher = timer_dispatcher(Some("session_expires: 900\n"));
        let call_id = caller_call(&dispatcher);
        let invite = Arc::new(std::sync::Mutex::new(caller_invite(&endpoint_sdp(
            "192.0.2.10",
        ))));
        let action = Python::attach(|py| {
            let call = Bound::new(
                py,
                PyCall::new(
                    call_id.clone(),
                    Arc::clone(&invite),
                    "192.0.2.10".to_string(),
                    "udp".to_string(),
                ),
            )
            .expect("a call object");
            let globals = PyDict::new(py);
            globals.set_item("call", &call).expect("a global");
            globals.set_item("named", named).expect("a global");
            py.run(
                c"call.dial('sip:callee@198.51.100.20:5060', session_modification=named)",
                Some(&globals),
                None,
            )
            .expect("the dial is accepted");
            let refused = py.run(
                c"call.dial('sip:callee@198.51.100.20:5060', session_modification='never')",
                Some(&globals),
                None,
            );
            assert!(refused
                .is_err_and(|error| error.is_instance_of::<pyo3::exceptions::PyValueError>(py)));
            let action = call.borrow().action().clone();
            action
        });
        let reply_to = inbound_from(CALLER);
        tokio::task::block_in_place(|| {
            apply_routing_action(&call_id, action, &invite, &reply_to, &dispatcher.state)
        });

        let to_callee = request_to(&wire(&dispatcher), CALLEE, Method::Invite);
        assert_eq!(carries_a_session_timer(&to_callee), !barred, "{named}");
        let leg = dispatcher
            .state
            .call_actors
            .get_call(&call_id)
            .and_then(|call| call.b_legs.first().map(|leg| leg.session_modification))
            .expect("the callee's leg");
        assert_eq!(
            leg.is_some_and(SessionModification::is_barred),
            barred,
            "{named}"
        );
    }
}

/// What siphon sent, as `"<status> to <address>"` / `"<METHOD> to <address>"`.
fn summary_of(sent: &[(SocketAddr, SipMessage)]) -> Vec<String> {
    sent.iter()
        .map(|(destination, message)| match message.status_code() {
            Some(code) => format!("{code} to {destination}"),
            None => format!(
                "{} to {destination}",
                message.method().map(Method::as_str).unwrap_or("?")
            ),
        })
        .collect()
}

/// RFC 4028 with RFC 3261 §8.2.2.3: toward a barred leg siphon is a UA without
/// the session timer extension (it can never send the refresh the extension
/// may make it owe), so a barred caller whose INVITE `Require`s `timer` is
/// refused `420 Bad Extension` with `Unsupported: timer`, and nothing is
/// dialled. The same INVITE from outside the barring group is dialled, and a
/// barred caller that only lists `timer` in `Supported` is dialled too (it then
/// refreshes on its own, RFC 4028 §7.2).
#[tokio::test(flavor = "multi_thread")]
async fn a_barred_caller_requiring_the_session_timer_is_refused_420() {
    use super::bad_extension_tests::{caller_invite as requiring, routing_script};
    use super::test_dispatcher::test_dispatcher_with_script;

    let dial = "call.dial(\"sip:15550100042@198.51.100.7:5060\")";
    for (member, require, refused) in [
        ("192.0.2.10/32", "timer", true),
        ("198.51.100.0/24", "timer", false),
        ("192.0.2.10/32", "100rel", false),
    ] {
        let mut dispatcher = test_dispatcher_with_script(&routing_script(dial));
        dispatcher.state.gateway = Some(barring_gateway(member));
        let raw = requiring(require);
        let inbound = inbound_from(CALLER);
        let inbound = InboundMessage {
            local_addr: dispatcher.state.local_addr,
            data: Bytes::from(raw.clone().into_bytes()),
            ..inbound
        };
        let invite = parse_sip_message_bytes(raw.as_bytes()).expect("the INVITE parses");
        handle_b2bua_invite(inbound, invite, &dispatcher.state);
        let sent: Vec<_> = super::bad_extension_tests::wire(&dispatcher)
            .into_iter()
            .map(|sent| (sent.destination, sent.message))
            .collect();
        let what = format!("member {member}, Require: {require}");
        let dialled = !requests(&sent, "198.51.100.7:5060", Method::Invite).is_empty();
        assert_eq!(dialled, !refused, "{what}: {:?}", summary_of(&sent));
        if refused {
            let refusal = response_to(&sent, CALLER, 420);
            assert_eq!(
                refusal.headers.get("Unsupported").map(String::as_str),
                Some("timer"),
                "{what}"
            );
        }
    }
}

/// The same for a re-INVITE or UPDATE from a barred party that `Require`s
/// `timer`: `420` with `Unsupported: timer`, and nothing relayed. From an
/// unbarred party it is relayed as ever.
#[tokio::test(flavor = "multi_thread")]
async fn a_barred_party_requiring_the_session_timer_mid_call_is_refused_420() {
    for method in ["INVITE", "UPDATE"] {
        for barred in [true, false] {
            let dispatcher = timer_dispatcher(None);
            let call_id = answered_call(&dispatcher);
            if barred {
                bar(&dispatcher.state, &call_id, false);
            }
            let mut request = in_dialog_request(method, false, &endpoint_sdp("198.51.100.21"));
            request.headers.set("Supported", "timer".to_string());
            request.headers.set("Require", "timer".to_string());
            request
                .headers
                .set("Session-Expires", "1800;refresher=uas".to_string());
            if method == "INVITE" {
                handle_b2bua_reinvite(inbound_from(CALLEE), request, &dispatcher.state);
            } else {
                handle_b2bua_update(inbound_from(CALLEE), request, &dispatcher.state);
            }
            let sent = wire(&dispatcher);
            let what = format!("{method}, barred: {barred}: {:?}", summary_of(&sent));
            assert_eq!(modifications(&sent, CALLER), usize::from(!barred), "{what}");
            if barred {
                let refusal = response_to(&sent, CALLEE, 420);
                assert_eq!(
                    refusal.headers.get("Unsupported").map(String::as_str),
                    Some("timer"),
                    "{what}"
                );
            }
        }
    }
}

/// Bar the caller's leg of an established call (the survivor when the callee
/// is replaced or refers).
fn bar_caller(call: &super::dialog_state_transfer_tests::Established) {
    let internal = call.call_id();
    bar(&call.dispatcher.state, &internal, true);
}

/// The requests and responses `sent` holds, as `"<what> to <address>"`.
fn summary_of_events(sent: &[super::dialog_state_events_tests::Sent]) -> Vec<String> {
    sent.iter()
        .map(|sent| match sent.message.status_code() {
            Some(code) => format!("{code} to {}", sent.destination),
            None => format!(
                "{} to {}",
                sent.message.method().map(Method::as_str).unwrap_or("?"),
                sent.destination
            ),
        })
        .collect()
}

/// Issue item: `replace_peer` of a barred survivor's peer on a call whose
/// media is not anchored is refused when it is asked for, with
/// `session_modification_barred`, and nothing is dialled: the survivor's media
/// could follow the target only by a re-INVITE. Unbarred, it is dialled.
#[tokio::test(flavor = "multi_thread")]
async fn replace_peer_of_a_barred_survivor_on_an_unanchored_call_is_refused() {
    use super::dialog_state_events_tests::wire as events_wire;
    use super::dialog_state_transfer_tests::establish;
    for (prefix, barred) in [(7403, true), (7413, false)] {
        let call = establish(prefix, "terminate");
        if barred {
            bar_caller(&call);
        }
        let _ = events_wire(&call.dispatcher);
        let result = tokio::task::block_in_place(|| {
            b2bua_replace_peer_with_state(
                &call.dispatcher.state,
                &call.a_call_id,
                &call.c_uri(),
                None,
                false,
                None,
                None,
                30,
                &ReplacementDial::default(),
            )
        });
        let sent = events_wire(&call.dispatcher);
        if barred {
            let error = result.expect_err("refused");
            assert!(
                matches!(
                    error,
                    crate::b2bua::transfer::ReplaceError::SessionModificationBarred { .. }
                ),
                "{error}"
            );
            assert!(
                error.to_string().starts_with(SESSION_MODIFICATION_BARRED),
                "{error}"
            );
            assert!(
                sent.is_empty(),
                "nothing dialled: {:?}",
                summary_of_events(&sent)
            );
        } else {
            assert!(result.is_ok());
            assert_eq!(
                summary_of_events(&sent),
                [format!("INVITE to {}", call.c.1)]
            );
        }
    }
}

/// Issue item: a controller's `accept_refer` of a siphon-terminated transfer
/// that would replace a barred survivor's peer on an unanchored call is
/// refused with `session_modification_barred`, nothing is dialled, and the
/// REFER stays held for the controller to decide otherwise.
#[tokio::test(flavor = "multi_thread")]
async fn a_controller_accept_refer_toward_a_barred_survivor_is_refused() {
    use super::dialog_state_events_tests::wire as events_wire;
    use super::dialog_state_transfer_tests::establish;
    use super::transfer_route_tests::{accept_held, hold_refer};
    use crate::script::api::call::ReferMode;

    let call = establish(7423, "terminate");
    bar_caller(&call);
    hold_refer(&call);
    let refused = accept_held(
        &call,
        Some(ReferMode::Terminate),
        None,
        &ReplacementDial::default(),
    );
    assert!(
        matches!(
            refused,
            Err(AcceptReferRefusal::SessionModificationBarred(_))
        ),
        "{refused:?}"
    );
    let sent = events_wire(&call.dispatcher);
    assert!(
        sent.is_empty(),
        "nothing sent: {:?}",
        summary_of_events(&sent)
    );
    // Still held: a transparent transfer relays it to the survivor.
    assert_eq!(
        accept_held(
            &call,
            Some(ReferMode::Transparent),
            None,
            &ReplacementDial::default()
        ),
        Ok(true)
    );
}

/// Issue item: a script's siphon-terminated `accept_refer` toward a barred
/// survivor on an unanchored call dials nothing and answers the REFER `603`
/// rather than `202` and a transfer that fails later.
#[tokio::test(flavor = "multi_thread")]
async fn a_script_accept_refer_toward_a_barred_survivor_dials_nothing() {
    use super::dialog_state_events_tests::{header, inbound, wire as events_wire};
    use super::dialog_state_transfer_tests::{establish, in_dialog};

    let call = establish(7433, "terminate");
    bar_caller(&call);
    let _ = events_wire(&call.dispatcher);
    let (raw, message) = in_dialog(
        "REFER",
        call.b.1,
        &format!("{};tag=b-tag", header(&call.to_b, "To")),
        &header(&call.to_b, "From"),
        &header(&call.to_b, "Call-ID"),
        2,
        &format!("Refer-To: <{}>\r\n", call.c_uri()),
    );
    tokio::task::block_in_place(|| {
        handle_b2bua_refer_on(
            None,
            inbound(call.b.1, &raw),
            message,
            &call.dispatcher.state,
        )
    });
    let sent = events_wire(&call.dispatcher);
    assert_eq!(
        summary_of_events(&sent),
        [format!("603 to {}", call.b.1)],
        "the REFER refused, nothing dialled"
    );
}

/// Issue item: an INVITE with `Replaces` taking over the dialog of a barred
/// survivor's peer moves the newcomer in place on the call's own engine call.
/// The newcomer's offer goes to the engine under the replaced party's tag and
/// is answered there from the survivor's session, so the survivor's ports
/// never change and it is sent no re-INVITE; the engine call is kept, under
/// the newcomer's Call-ID. An unbarred survivor is moved to a fresh engine
/// call by a re-INVITE, as ever.
#[tokio::test(flavor = "multi_thread")]
async fn a_takeover_of_a_barred_survivors_peer_moves_the_newcomer_in_place() {
    use super::transfer_ingress_tests::takeover_sent;
    for (index, barred) in [true, false].into_iter().enumerate() {
        let prefix = 47605 + 10 * index as u32;
        let engine = NativeTestEngine::start().await;
        let call = anchored(prefix, &engine, OPEN).await;
        if barred {
            bar(&call.dispatcher.state, &call.call_id(), true);
        }
        let newcomer = format!("192.0.2.{}:5060", 231 + index);
        let (newcomer_call_id, sent) = takeover_sent(&call, prefix, &newcomer);
        let to_survivor = sent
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
        let session = sessions
            .get(&newcomer_call_id)
            .expect("the pair's session, under the newcomer's Call-ID");
        if barred {
            assert_eq!(
                session.rtpengine_id(),
                call.a_call_id,
                "the same engine call"
            );
            assert!(sessions.get(&call.a_call_id).is_none(), "re-keyed");
            let in_place = engine
                .commands("reoffer")
                .into_iter()
                .filter(|command| command.call_id == call.a_call_id && command.from_tag == "b-tag")
                .count();
            assert_eq!(
                in_place, 1,
                "the newcomer's offer under the replaced party's tag"
            );
            let fresh = engine
                .commands("offer")
                .into_iter()
                .filter(|command| command.call_id != call.a_call_id)
                .count();
            assert_eq!(fresh, 0, "no fresh engine call");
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

/// Issue item: siphon's offerless refresh of the unbarred callee draws the
/// callee's offer in its 2xx, and the ACK owes the answer (RFC 3261 §14.1, RFC
/// 3264 §4). The barred caller cannot be asked for it, so siphon answers from the
/// session in force toward the caller, rejecting the stream the caller never had,
/// and the call goes on. Unbarred, the offer is relayed to the caller as ever.
#[tokio::test(flavor = "multi_thread")]
async fn a_refresh_offer_beside_a_barred_party_is_answered_by_siphon() {
    use super::session_timer_tests::{
        call_with_offerless_refresh_out, callee_responds, CALLEE_REFRESH_OFFER,
    };
    for barred in [true, false] {
        let dispatcher = timer_dispatcher(Some("session_expires: 90\n"));
        let (call_id, refresh) = call_with_offerless_refresh_out(&dispatcher);
        if let Some(mut call) = dispatcher.state.call_actors.get_call_mut(&call_id) {
            call.a_leg.last_sdp = Some(endpoint_sdp("192.0.2.10").into_bytes());
        }
        if barred {
            bar(&dispatcher.state, &call_id, true);
        }

        let sent = callee_responds(&dispatcher, &call_id, &refresh, 200, CALLEE_REFRESH_OFFER);
        let what = format!("barred: {barred}");
        assert!(
            dispatcher.state.call_actors.get_call(&call_id).is_some(),
            "{what}: the call ended"
        );
        if !barred {
            assert_eq!(modifications(&sent, CALLER), 1, "{what}");
            continue;
        }
        assert_eq!(modifications(&sent, CALLER), 0, "{what}");
        assert!(
            requests(&sent, CALLER, Method::Bye).is_empty()
                && requests(&sent, CALLEE, Method::Bye).is_empty(),
            "{what}: a BYE went out"
        );
        let acks = requests(&sent, CALLEE, Method::Ack);
        assert_eq!(acks.len(), 1, "{what}: the callee's 2xx is ACKed");
        let answer = String::from_utf8_lossy(&acks[0].body).to_string();
        assert!(answer.contains("m=audio 40000 RTP/AVP 0"), "{answer}");
        assert!(answer.contains("c=IN IP4 192.0.2.10"), "{answer}");
        assert!(answer.contains("m=video 0 "), "{answer}");
        assert!(!answer.contains("o=endpoint"), "{answer}");

        let again = callee_responds(&dispatcher, &call_id, &refresh, 200, CALLEE_REFRESH_OFFER);
        let again = requests(&again, CALLEE, Method::Ack);
        assert_eq!(again.len(), 1, "a copy of the 2xx is ACKed again");
        assert_eq!(again[0].to_bytes(), acks[0].to_bytes());
    }
}

/// Issue item: an offerless refresh re-INVITE from the unbarred callee toward a
/// barred caller is answered by siphon with the session in force as its offer
/// (RFC 3261 §14.1), the engine's description toward the callee on an anchored
/// call. The callee's ACK answers it (RFC 3264 §4) and that answer goes to the
/// engine in place under the callee's tag, so the barred caller's ports hold.
/// Nothing reaches the caller and the call goes on. Unbarred, the re-INVITE is
/// relayed to the caller.
#[tokio::test(flavor = "multi_thread")]
async fn an_offerless_refresh_from_beside_a_barred_party_takes_its_answer_from_the_ack() {
    use super::dialog_state_events_tests::{header, inbound};
    use super::dialog_state_transfer_tests::in_dialog;
    use super::transfer_ingress_tests::sdp_naming;
    for (index, barred) in [true, false].into_iter().enumerate() {
        let engine = NativeTestEngine::start().await;
        let call = anchored(47689 + 10 * index as u32, &engine, OPEN).await;
        let state = &call.dispatcher.state;
        let engine_side = sdp_naming("192.0.2.1");
        if let Some(mut actor) = state.call_actors.get_call_mut(&call.call_id()) {
            // The caller has ACKed its 200: a re-INVITE toward it is no glare.
            actor.a_leg.initial_acked = true;
            let winner = actor.winner.unwrap_or(0);
            if let Some(leg) = actor.b_legs.get_mut(winner) {
                leg.dialog.last_sent_sdp = Some(engine_side.clone().into_bytes());
            }
        }
        if barred {
            bar(state, &call.call_id(), true);
        }
        let from = format!("{};tag=b-tag", header(&call.to_b, "To"));
        let to = header(&call.to_b, "From");
        let b_call_id = header(&call.to_b, "Call-ID");
        let (raw, reinvite) = in_dialog("INVITE", call.b.1, &from, &to, &b_call_id, 5, "");
        tokio::task::block_in_place(|| {
            handle_b2bua_reinvite(inbound(call.b.1, &raw), reinvite, state)
        });
        let sent = transfer_wire(&call.dispatcher);
        let to_caller = sent
            .iter()
            .filter(|sent| {
                sent.destination == call.a.1
                    && matches!(
                        sent.message.method(),
                        Some(Method::Invite) | Some(Method::Update)
                    )
            })
            .count();
        let summary: Vec<String> = sent
            .iter()
            .map(|sent| {
                format!(
                    "{} {:?} {:?}",
                    sent.destination,
                    sent.message.method(),
                    sent.message.status_code()
                )
            })
            .collect();
        assert_eq!(
            to_caller,
            usize::from(!barred),
            "barred: {barred}: {summary:?}"
        );
        if !barred {
            continue;
        }
        let ok = sent
            .iter()
            .find(|sent| sent.destination == call.b.1 && sent.message.status_code() == Some(200))
            .map(|sent| sent.message.clone())
            .expect("the callee's re-INVITE is answered 200");
        let offer = String::from_utf8_lossy(&ok.body).to_string();
        assert!(offer.contains("c=IN IP4 192.0.2.1\r\n"), "{offer}");

        let reoffers = engine.commands("reoffer").len();
        let moved = sdp_naming("198.51.100.77");
        let (ack_raw, _) = in_dialog("ACK", call.b.1, &from, &to, &b_call_id, 5, "");
        let ack_raw = ack_raw.replace(
            "Content-Length: 0\r\n\r\n",
            &format!(
                "Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{moved}",
                moved.len()
            ),
        );
        let ack = parse_sip_message_bytes(ack_raw.as_bytes()).expect("the ACK parses");
        assert!(tokio::task::block_in_place(|| absorb_b2bua_ack(
            &b_call_id, &ack, state
        )));
        let in_place: Vec<_> = engine
            .commands("reoffer")
            .into_iter()
            .skip(reoffers)
            .collect();
        assert_eq!(in_place.len(), 1, "the engine is told the callee's answer");
        assert_eq!(in_place[0].from_tag, "b-tag");
        assert_eq!(in_place[0].sip_call_id.as_deref(), Some(b_call_id.as_str()));
        let leg = state
            .call_actors
            .clone_leg(&call.call_id(), false)
            .expect("the callee's leg");
        assert_eq!(leg.last_sdp, Some(moved.clone().into_bytes()));
        let after = transfer_wire(&call.dispatcher);
        assert!(
            after.iter().all(|sent| sent.destination != call.a.1),
            "nothing reaches the barred caller"
        );
        assert!(state.call_actors.get_call(&call.call_id()).is_some());
    }
}
