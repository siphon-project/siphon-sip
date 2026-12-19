//! Session refreshes beside a party that bars session modification, on calls
//! the media engine anchors, and the per-call state they leave behind.
//!
//! siphon's own offerless refresh of the unbarred party can draw an offer in
//! that party's 2xx (RFC 3261 §14.1). The barred party cannot be asked for the
//! answer, so siphon takes the offer to the engine in place under the refreshed
//! party's tag and answers it from the session in force. An offerless refresh
//! from the unbarred party is answered `200` with the session in force, and its
//! ACK owes the answer (RFC 3264 §4): that exchange is held on the call until the
//! ACK, a BYE or 64×T1. Every way such a call ends has to drain the call store,
//! the leg registry, the held exchange, the 2xx retransmit and held-BYE stores,
//! and the engine's call.

use super::dialog_state_events_tests::{header, inbound, wire as transfer_wire, Sent};
use super::dialog_state_transfer_tests::{hang_up, in_dialog, Established};
use super::sdp_strip_tests::{
    address, caller_call, caller_invite, endpoint_sdp, CALLEE, CALLEE_TARGET, CALLER,
};
use super::session_timer_tests::{
    branch_of, call_with_offerless_refresh_out, callee_responds, caller_acks, requests,
    timer_dispatcher, wire, CALLEE_REFRESH_OFFER,
};
use super::srs_handshake_tests::eventually;
use super::test_dispatcher::TestDispatcher;
use super::transfer_ingress_tests::{anchored, profiles, sdp_naming, OPEN};
use super::*;
use crate::b2bua::session_modification::SessionModification;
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

/// Anchor `call_id`, a call of the session-timer harness, on `engine`: the
/// caller's offer under `a-tag`, the callee's answer under `b-tag`, the media
/// session keyed by the caller's Call-ID. siphon's last description toward the
/// callee names `192.0.2.1`, the engine's side. Returns the caller's Call-ID,
/// which is the engine's call.
async fn anchor(
    dispatcher: &mut TestDispatcher,
    call_id: &str,
    engine: &NativeTestEngine,
) -> String {
    let a_leg_call_id = dispatcher
        .state
        .call_actors
        .get_call(call_id)
        .map(|call| call.a_leg.dialog.call_id.clone())
        .expect("the call");
    let registry = profiles();
    let backend = engine.backend();
    let entry = registry.get(OPEN).expect("a known profile");
    backend
        .offer(
            &a_leg_call_id,
            "a-tag",
            sdp_naming("192.0.2.10").as_bytes(),
            &entry.offer,
        )
        .await
        .expect("the engine takes the caller's offer");
    backend
        .answer(
            &a_leg_call_id,
            "a-tag",
            "b-tag",
            sdp_naming("198.51.100.20").as_bytes(),
            &entry.answer,
        )
        .await
        .expect("the engine takes the callee's answer");
    let sessions = Arc::new(crate::rtpengine::MediaSessionStore::new());
    sessions.insert(crate::rtpengine::session::MediaSession {
        call_id: a_leg_call_id.clone(),
        rtpengine_call_id: a_leg_call_id.clone(),
        from_tag: "a-tag".to_string(),
        to_tag: Some("b-tag".to_string()),
        profile: OPEN.to_string(),
        ws_uri: None,
        ws_tee: None,
        ws_tee_streams: Default::default(),
        ws_bridge_attached: false,
        ws_split_attached: false,
        bridge_sides: None,
        created_at: std::time::Instant::now(),
    });
    dispatcher.state.rtpengine_set = Some(backend);
    dispatcher.state.rtpengine_profiles = Some(registry);
    dispatcher.state.rtpengine_sessions = Some(sessions);
    if let Some(mut call) = dispatcher.state.call_actors.get_call_mut(call_id) {
        let winner = call.winner.unwrap_or(0);
        if let Some(callee) = call.b_legs.get_mut(winner) {
            callee.dialog.last_sent_sdp = Some(sdp_naming("192.0.2.1").into_bytes());
        }
    }
    a_leg_call_id
}

/// Issue item, anchored: siphon's offerless refresh of the unbarred callee draws
/// the callee's offer in its 2xx. The engine takes that offer in place under the
/// callee's tag, the ACK carries siphon's answer from the session in force toward
/// the callee (the engine's side, rejecting the video the session never had),
/// nothing at all reaches the barred caller, and the call goes on.
#[tokio::test(flavor = "multi_thread")]
async fn an_anchored_refresh_offer_beside_a_barred_party_is_answered_through_the_engine() {
    let engine = NativeTestEngine::start().await;
    let mut dispatcher = timer_dispatcher(Some("session_expires: 90\n"));
    let (call_id, refresh) = call_with_offerless_refresh_out(&dispatcher);
    let engine_call = anchor(&mut dispatcher, &call_id, &engine).await;
    bar(&dispatcher.state, &call_id, true);
    let reoffers = engine.commands("reoffer").len();

    let sent = tokio::task::block_in_place(|| {
        callee_responds(&dispatcher, &call_id, &refresh, 200, CALLEE_REFRESH_OFFER)
    });
    assert!(
        dispatcher.state.call_actors.get_call(&call_id).is_some(),
        "the call ended"
    );
    assert!(
        sent.iter().all(|(to, _)| *to != address(CALLER)),
        "nothing reaches the barred caller: {sent:?}"
    );
    assert!(
        requests(&sent, CALLEE, Method::Bye).is_empty(),
        "a BYE went out"
    );
    let acks = requests(&sent, CALLEE, Method::Ack);
    assert_eq!(acks.len(), 1, "the callee's 2xx is ACKed");
    let answer = String::from_utf8_lossy(&acks[0].body).to_string();
    assert!(answer.contains("c=IN IP4 192.0.2.1\r\n"), "{answer}");
    assert!(answer.contains("m=audio 40000 RTP/AVP 0"), "{answer}");
    assert!(answer.contains("m=video 0 "), "{answer}");

    let in_place: Vec<_> = engine
        .commands("reoffer")
        .into_iter()
        .skip(reoffers)
        .collect();
    assert_eq!(in_place.len(), 1, "the engine is given the callee's offer");
    assert_eq!(in_place[0].call_id, engine_call);
    assert_eq!(in_place[0].from_tag, "b-tag", "under the callee's tag");
    assert!(engine.holds(&engine_call), "the engine call holds");
}

/// The same refresh, with the engine refusing the callee's offer in place: no
/// answer can be made beside the barred caller, so the callee's 2xx is ACKed with
/// every stream rejected and the call ends. The barred caller is sent the BYE and
/// nothing else.
#[tokio::test(flavor = "multi_thread")]
async fn an_anchored_refresh_offer_the_engine_refuses_ends_the_call() {
    let engine = NativeTestEngine::start().await;
    let mut dispatcher = timer_dispatcher(Some("session_expires: 90\n"));
    let (call_id, refresh) = call_with_offerless_refresh_out(&dispatcher);
    anchor(&mut dispatcher, &call_id, &engine).await;
    bar(&dispatcher.state, &call_id, true);
    engine.refuse_next("reoffer");

    let sent = tokio::task::block_in_place(|| {
        callee_responds(&dispatcher, &call_id, &refresh, 200, CALLEE_REFRESH_OFFER)
    });
    assert!(
        dispatcher.state.call_actors.get_call(&call_id).is_none(),
        "the call goes on"
    );
    assert_eq!(modifications(&sent, CALLER), 0);
    let to_caller: Vec<&SipMessage> = sent
        .iter()
        .filter(|(to, _)| *to == address(CALLER))
        .map(|(_, message)| message)
        .collect();
    assert_eq!(to_caller.len(), 1, "{to_caller:?}");
    assert_eq!(to_caller[0].method(), Some(&Method::Bye));

    let to_callee: Vec<&SipMessage> = sent
        .iter()
        .filter(|(to, _)| *to == address(CALLEE))
        .map(|(_, message)| message)
        .collect();
    let methods: Vec<_> = to_callee.iter().map(|message| message.method()).collect();
    assert_eq!(
        methods,
        vec![Some(&Method::Ack), Some(&Method::Bye)],
        "the 2xx is ACKed before the BYE"
    );
    let answer = String::from_utf8_lossy(&to_callee[0].body).to_string();
    assert!(answer.starts_with("v=0\r\n"), "the ACK carries an answer");
    assert!(answer.contains("m=audio 0 "), "{answer}");
    assert!(answer.contains("m=video 0 "), "{answer}");
}

/// How a call holding an offerless refresh's `200` ends.
#[derive(Clone, Copy, Debug)]
enum RefreshEnding {
    /// The callee's ACK brings the answer, then the caller hangs up.
    AckedThenCallerBye,
    /// The callee hangs up before its ACK.
    CalleeByeBeforeAck,
    /// The caller hangs up and the ACK never comes.
    CallerByeNoAck,
    /// The ACK never comes and siphon tears the call down (a script, the
    /// control plane, a timer).
    TornDownNoAck,
}

/// The callee's side of an anchored call: its From (with its tag), its To and
/// its dialog's Call-ID.
/// Put every 2xx still waiting for its ACK past its 64*T1 deadline, as if
/// 32 s had gone by.
fn run_out_the_ack_clock(state: &DispatcherState) {
    let waiting: Vec<(String, Arc<UnackedAnswer>)> = state
        .uas_2xx_retransmits
        .iter()
        .map(|entry| (entry.key().clone(), Arc::clone(entry.value())))
        .collect();
    for (dialog, unacked) in waiting {
        let expired = Arc::new(UnackedAnswer {
            cseq: unacked.cseq,
            cancel: tokio::sync::Notify::new(),
            deadline: tokio::time::Instant::now() - std::time::Duration::from_secs(1),
            internal_call_id: unacked.internal_call_id.clone(),
        });
        state.uas_2xx_retransmits.insert(dialog, expired);
        unacked.cancel.notify_one();
    }
}

fn callee_dialog(call: &Established) -> (String, String, String) {
    (
        format!("{};tag=b-tag", header(&call.to_b, "To")),
        header(&call.to_b, "From"),
        header(&call.to_b, "Call-ID"),
    )
}

/// Leak test: anchored calls with a barred caller, each answering an offerless
/// refresh from the callee `200` with the session in force, then ending every
/// way such a call can (ACKed, either party's BYE before the ACK, a teardown
/// with no ACK). Every store drains: calls, registry, the held exchange, the 2xx
/// retransmits and held BYEs, the engine's sessions and calls.
#[tokio::test(flavor = "multi_thread")]
async fn held_refresh_answers_drain_however_the_call_ends() {
    const ENDINGS: [RefreshEnding; 4] = [
        RefreshEnding::AckedThenCallerBye,
        RefreshEnding::CalleeByeBeforeAck,
        RefreshEnding::CallerByeNoAck,
        RefreshEnding::TornDownNoAck,
    ];
    const ROUNDS: usize = 3;
    let engine = NativeTestEngine::start().await;
    let mut engine_calls = Vec::new();
    for round in 0..ROUNDS {
        for (index, ending) in ENDINGS.into_iter().enumerate() {
            let what = format!("round {round}, {ending:?}");
            let prefix = 49000 + 10 * (round * ENDINGS.len() + index) as u32;
            let call = anchored(prefix, &engine, OPEN).await;
            let state = &call.dispatcher.state;
            let call_id = call.call_id();
            engine_calls.push(call.a_call_id.clone());
            if let Some(mut actor) = state.call_actors.get_call_mut(&call_id) {
                actor.a_leg.initial_acked = true;
                let winner = actor.winner.unwrap_or(0);
                if let Some(leg) = actor.b_legs.get_mut(winner) {
                    leg.dialog.last_sent_sdp = Some(sdp_naming("192.0.2.1").into_bytes());
                }
            }
            bar(state, &call_id, true);
            // The caller ACKs siphon's 200 to its INVITE.
            let (ack_raw, _) = in_dialog(
                "ACK",
                call.a.1,
                &header(&call.answer_to_a, "From"),
                &header(&call.answer_to_a, "To"),
                &call.a_call_id,
                1,
                "",
            );
            let ack = parse_sip_message_bytes(ack_raw.as_bytes()).expect("the ACK parses");
            assert!(absorb_b2bua_ack(&call.a_call_id, &ack, state), "{what}");
            assert_eq!(state.call_actors.count(), 1, "{what}");
            assert!(state.uas_2xx_retransmits.is_empty(), "{what}");
            assert!(
                engine.holds(&call.a_call_id),
                "{what}: the engine call is up"
            );

            let (from, to, b_call_id) = callee_dialog(&call);
            let (raw, reinvite) = in_dialog("INVITE", call.b.1, &from, &to, &b_call_id, 5, "");
            tokio::task::block_in_place(|| {
                handle_b2bua_reinvite(inbound(call.b.1, &raw), reinvite, state)
            });
            assert!(
                state.call_actors.refresh_in_progress(&call_id).is_some(),
                "{what}: the exchange is held for its ACK"
            );

            match ending {
                RefreshEnding::AckedThenCallerBye => {
                    let answer = sdp_naming("198.51.100.77");
                    let (ack_raw, _) = in_dialog("ACK", call.b.1, &from, &to, &b_call_id, 5, "");
                    let ack_raw = ack_raw.replace(
                        "Content-Length: 0\r\n\r\n",
                        &format!(
                            "Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{answer}",
                            answer.len()
                        ),
                    );
                    let ack = parse_sip_message_bytes(ack_raw.as_bytes()).expect("the ACK parses");
                    assert!(tokio::task::block_in_place(|| absorb_b2bua_ack(
                        &b_call_id, &ack, state
                    )));
                    assert!(
                        state.call_actors.refresh_in_progress(&call_id).is_none(),
                        "{what}: the ACK completes the exchange"
                    );
                    hang_up(
                        &call.dispatcher,
                        call.a.1,
                        &header(&call.answer_to_a, "From"),
                        &header(&call.answer_to_a, "To"),
                        &call.a_call_id,
                    );
                }
                RefreshEnding::CalleeByeBeforeAck => {
                    hang_up(&call.dispatcher, call.b.1, &from, &to, &b_call_id);
                }
                RefreshEnding::CallerByeNoAck => {
                    hang_up(
                        &call.dispatcher,
                        call.a.1,
                        &header(&call.answer_to_a, "From"),
                        &header(&call.answer_to_a, "To"),
                        &call.a_call_id,
                    );
                }
                RefreshEnding::TornDownNoAck => {
                    assert!(tokio::task::block_in_place(|| b2bua_terminate_call_inner(
                        &call_id, None, "b2bua", state
                    )));
                }
            }
            // The callee's 200 waits for its ACK (RFC 3261 §13.3.1.4). Once the
            // callee has hung up, the sweep's next tick drops it. Otherwise the
            // BYE to the callee is held for that ACK (§15), which never comes:
            // at 64*T1 the sweep sends it.
            let ack_owed = !matches!(
                ending,
                RefreshEnding::AckedThenCallerBye | RefreshEnding::CalleeByeBeforeAck
            );
            assert_eq!(
                state.held_byes.contains_key(&b_call_id),
                ack_owed,
                "{what}: the BYE to the callee waits for its ACK"
            );
            if ack_owed {
                run_out_the_ack_clock(state);
            }
            sweep_unacked_uas_2xx(state);

            let sent = transfer_wire(&call.dispatcher);
            let byes_to = |destination: &str| {
                sent.iter()
                    .filter(
                        |Sent {
                             destination: to,
                             message,
                         }| {
                            to == destination && message.method() == Some(&Method::Bye)
                        },
                    )
                    .count()
            };
            let caller_hung_up = matches!(
                ending,
                RefreshEnding::AckedThenCallerBye | RefreshEnding::CallerByeNoAck
            );
            let callee_hung_up = matches!(ending, RefreshEnding::CalleeByeBeforeAck);
            assert_eq!(byes_to(call.a.1), usize::from(!caller_hung_up), "{what}");
            assert_eq!(byes_to(call.b.1), usize::from(!callee_hung_up), "{what}");

            assert_eq!(state.call_actors.count(), 0, "{what}: a call is left");
            assert_eq!(
                state.call_actors.registry.call_count(),
                0,
                "{what}: the registry holds the call"
            );
            assert!(
                state.call_actors.refresh_in_progress(&call_id).is_none(),
                "{what}"
            );
            assert!(
                state.uas_2xx_retransmits.is_empty(),
                "{what}: a 2xx is still retransmitted"
            );
            assert!(state.held_byes.is_empty(), "{what}: a BYE is still held");
            assert!(
                state.pending_reinvite_acks.is_empty(),
                "{what}: an ACK is still owed"
            );
            let sessions = state.rtpengine_sessions.as_ref().expect("sessions");
            assert!(
                sessions.get(&call.a_call_id).is_none(),
                "{what}: the media session is left"
            );
        }
    }
    let engine_calls = &engine_calls;
    assert!(
        eventually(|| engine_calls.iter().all(|call_id| !engine.holds(call_id))).await,
        "the engine still holds a call: {:?}",
        engine_calls
            .iter()
            .filter(|call_id| engine.holds(call_id))
            .collect::<Vec<_>>()
    );
}

/// The `200` siphon answers the unbarred callee's offerless re-INVITE with,
/// beside a barred caller, is retransmitted until the callee's ACK, like every
/// 2xx siphon sends to an INVITE as UAS (RFC 3261 §13.3.1.4): a lost one would
/// otherwise leave the callee's re-INVITE unanswered and the exchange held for
/// an ACK that never comes. The ACK stops it and leaves nothing registered.
#[tokio::test(flavor = "multi_thread")]
async fn the_200_to_a_refresh_beside_a_barred_party_is_retransmitted_until_the_ack() {
    let engine = NativeTestEngine::start().await;
    let call = anchored(49900, &engine, OPEN).await;
    let state = &call.dispatcher.state;
    let call_id = call.call_id();
    if let Some(mut actor) = state.call_actors.get_call_mut(&call_id) {
        actor.a_leg.initial_acked = true;
        let winner = actor.winner.unwrap_or(0);
        if let Some(leg) = actor.b_legs.get_mut(winner) {
            leg.dialog.last_sent_sdp = Some(sdp_naming("192.0.2.1").into_bytes());
        }
    }
    bar(state, &call_id, true);
    let (ack_raw, _) = in_dialog(
        "ACK",
        call.a.1,
        &header(&call.answer_to_a, "From"),
        &header(&call.answer_to_a, "To"),
        &call.a_call_id,
        1,
        "",
    );
    let ack = parse_sip_message_bytes(ack_raw.as_bytes()).expect("the ACK parses");
    assert!(absorb_b2bua_ack(&call.a_call_id, &ack, state));
    transfer_wire(&call.dispatcher);

    let (from, to, b_call_id) = callee_dialog(&call);
    let (raw, reinvite) = in_dialog("INVITE", call.b.1, &from, &to, &b_call_id, 5, "");
    tokio::task::block_in_place(|| handle_b2bua_reinvite(inbound(call.b.1, &raw), reinvite, state));
    assert!(
        state.uas_2xx_retransmits.contains_key(&b_call_id),
        "the 200 waits for its ACK"
    );
    let oks_to_callee = |sent: &[Sent]| {
        sent.iter()
            .filter(|sent| sent.destination == call.b.1 && sent.message.status_code() == Some(200))
            .count()
    };
    assert_eq!(oks_to_callee(&transfer_wire(&call.dispatcher)), 1);
    // T1 is 500 ms: the first copy follows by then.
    tokio::time::sleep(std::time::Duration::from_millis(700)).await;
    assert!(
        oks_to_callee(&transfer_wire(&call.dispatcher)) >= 1,
        "the 200 is sent again while no ACK came"
    );

    let answer = sdp_naming("198.51.100.77");
    let (ack_raw, _) = in_dialog("ACK", call.b.1, &from, &to, &b_call_id, 5, "");
    let ack_raw = ack_raw.replace(
        "Content-Length: 0\r\n\r\n",
        &format!(
            "Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{answer}",
            answer.len()
        ),
    );
    let ack = parse_sip_message_bytes(ack_raw.as_bytes()).expect("the ACK parses");
    assert!(tokio::task::block_in_place(|| absorb_b2bua_ack(
        &b_call_id, &ack, state
    )));
    assert!(state.uas_2xx_retransmits.is_empty(), "the ACK took the 200");
    assert!(state.call_actors.refresh_in_progress(&call_id).is_none());
    transfer_wire(&call.dispatcher);
    tokio::time::sleep(std::time::Duration::from_millis(1_200)).await;
    assert_eq!(
        oks_to_callee(&transfer_wire(&call.dispatcher)),
        0,
        "the ACK stopped the retransmission"
    );
}

/// Dial the callee with `named` as the branch's session modification. Returns
/// the INVITE siphon sent.
fn dial_named(
    dispatcher: &TestDispatcher,
    call_id: &str,
    invite: &SipMessage,
    named: Option<SessionModification>,
) -> SipMessage {
    let _ = wire(dispatcher);
    assert!(b2bua_send_b_leg_invite(
        call_id,
        CALLEE_TARGET,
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
    let mut sent = requests(&wire(dispatcher), CALLEE, Method::Invite);
    assert_eq!(sent.len(), 1, "the branch's INVITE went out");
    sent.remove(0)
}

/// The callee answers the branch `invite` with `status_code`, tagged `to_tag`.
/// Returns what siphon sent.
fn branch_responds(
    dispatcher: &TestDispatcher,
    call_id: &str,
    invite: &SipMessage,
    status_code: u16,
    to_tag: &str,
) -> Vec<(SocketAddr, SipMessage)> {
    use super::a_leg_reliable_provisional_tests::callee_response;
    let body = (status_code == 200).then(|| endpoint_sdp("198.51.100.20"));
    let mut response = callee_response(
        invite,
        (CALLEE, to_tag),
        status_code,
        "Answer",
        &[],
        body.as_deref(),
    );
    let branch = branch_of(invite);
    tokio::task::block_in_place(|| {
        handle_b2bua_response(
            call_id,
            &branch,
            &mut response,
            status_code,
            address(CALLEE),
            &dispatcher.state,
        )
    });
    wire(dispatcher)
}

/// How the overlapping dials of one call end.
#[derive(Clone, Copy, Debug)]
enum BranchEnding {
    /// Every branch fails `486`.
    AllFail,
    /// The call is torn down while every branch rings: each is CANCELled and
    /// answers `487`.
    Cancelled,
    /// The unbarred branch answers, the others are CANCELled and answer `487`,
    /// the caller ACKs and the call is later torn down.
    OneAnswers,
}

/// Leak test: overlapping dials of one call with mixed per-branch session
/// modification (barred, unnamed, barred), ending in failure, cancellation and
/// an answer. The call, its registry entries and every branch's key drain.
#[tokio::test(flavor = "multi_thread")]
async fn overlapping_dials_with_mixed_session_modification_drain() {
    const ENDINGS: [BranchEnding; 3] = [
        BranchEnding::AllFail,
        BranchEnding::Cancelled,
        BranchEnding::OneAnswers,
    ];
    let barred = Some(SessionModification::Barred);
    for round in 0..3 {
        for ending in ENDINGS {
            let what = format!("round {round}, {ending:?}");
            let dispatcher = timer_dispatcher(None);
            let call_id = caller_call(&dispatcher);
            let invite = caller_invite(&endpoint_sdp("192.0.2.10"));
            let invites: Vec<SipMessage> = [barred, None, barred]
                .into_iter()
                .map(|named| dial_named(&dispatcher, &call_id, &invite, named))
                .collect();
            let branches: Vec<String> = invites.iter().map(branch_of).collect();
            let registry = &dispatcher.state.call_actors.registry;
            for branch in &branches {
                assert_eq!(
                    registry.lookup_branch(branch).as_deref(),
                    Some(call_id.as_str()),
                    "{what}: the branch is registered"
                );
            }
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
                vec![barred, Some(SessionModification::Allowed), barred],
                "{what}"
            );

            match ending {
                BranchEnding::AllFail => {
                    for (index, invite) in invites.iter().enumerate() {
                        branch_responds(
                            &dispatcher,
                            &call_id,
                            invite,
                            486,
                            &format!("busy-{index}"),
                        );
                    }
                }
                BranchEnding::Cancelled => {
                    assert!(tokio::task::block_in_place(|| b2bua_terminate_call_inner(
                        &call_id,
                        None,
                        "b2bua",
                        &dispatcher.state
                    )));
                    for (index, invite) in invites.iter().enumerate() {
                        branch_responds(
                            &dispatcher,
                            &call_id,
                            invite,
                            487,
                            &format!("gone-{index}"),
                        );
                    }
                }
                BranchEnding::OneAnswers => {
                    let sent = branch_responds(&dispatcher, &call_id, &invites[1], 200, "winner");
                    let relayed = sent
                        .iter()
                        .find(|(to, message)| {
                            *to == address(CALLER) && message.status_code() == Some(200)
                        })
                        .map(|(_, message)| message.clone())
                        .unwrap_or_else(|| panic!("{what}: the 200 is relayed to the caller"));
                    caller_acks(&dispatcher, &relayed);
                    for index in [0, 2] {
                        branch_responds(
                            &dispatcher,
                            &call_id,
                            &invites[index],
                            487,
                            &format!("gone-{index}"),
                        );
                    }
                    assert!(
                        dispatcher.state.call_actors.get_call(&call_id).is_some(),
                        "{what}: the answered call is up"
                    );
                    assert!(tokio::task::block_in_place(|| b2bua_terminate_call_inner(
                        &call_id,
                        None,
                        "b2bua",
                        &dispatcher.state
                    )));
                }
            }
            // The 100 ms tick drops the 2xx of a dialog that ended.
            tokio::task::block_in_place(|| sweep_unacked_uas_2xx(&dispatcher.state));

            let state = &dispatcher.state;
            assert_eq!(state.call_actors.count(), 0, "{what}: a call is left");
            assert_eq!(
                registry.call_count(),
                0,
                "{what}: the registry holds the call"
            );
            for branch in &branches {
                assert!(
                    registry.lookup_branch(branch).is_none(),
                    "{what}: branch {branch} is still registered"
                );
            }
            assert!(state.uas_2xx_retransmits.is_empty(), "{what}");
            assert!(state.held_byes.is_empty(), "{what}");
        }
    }
}
