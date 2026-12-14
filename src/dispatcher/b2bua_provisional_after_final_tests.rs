//! A B2BUA never sends the caller a provisional after its final response
//! (RFC 3261 §17.2.1), even when the callee's provisional and final are handled
//! on two workers at once and the final is decided while the provisional is
//! still on its way out.

use super::a_leg_reliable_provisional_tests::{
    callee_response, default_dial, is_reliable, only, statuses, Call, CALLEE, PLAIN, SUPPORTS,
};
use super::lcr_ring_timeout_tests::top_via_branch;
use super::*;
use std::time::Duration;

/// How long the hook gives the final, on its own worker, to go out ahead of the
/// provisional. With the order in place it cannot, so this is the time it waits.
const OVERTAKE_WINDOW: Duration = Duration::from_millis(300);

/// Arm the hook on this thread: once the next provisional for the caller is
/// decided, the callee's `status_code` is handled on another worker, given
/// [`OVERTAKE_WINDOW`] to reach the caller first. Returns that worker.
fn final_overtakes_next_provisional(
    call: &Call,
    status_code: u16,
    reason: &str,
    body: Option<&str>,
) -> tokio::task::JoinHandle<()> {
    let mut response = callee_response(
        &call.callee_invite,
        (CALLEE, "callee-tag"),
        status_code,
        reason,
        &[],
        body,
    );
    let (state, call_id) = (Arc::clone(&call.state), call.call_id.clone());
    let branch = top_via_branch(&call.callee_invite);
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let worker = tokio::task::spawn_blocking(move || {
        started_rx.recv().expect("the hook fired");
        let handled = handle_b2bua_response(
            &call_id,
            &branch,
            &mut response,
            status_code,
            CALLEE.parse().expect("a literal address"),
            &state,
        );
        assert!(handled, "the call was gone when the {status_code} arrived");
        let _ = done_tx.send(());
    });
    super::send_order_hook::arm(Box::new(move || {
        started_tx.send(()).expect("the worker waits");
        let _ = done_rx.recv_timeout(OVERTAKE_WINDOW);
    }));
    worker
}

fn invite_responses(messages: &[SipMessage]) -> Vec<u16> {
    let invite_only: Vec<SipMessage> = messages
        .iter()
        .filter(|message| super::a_leg_reliable_provisional_tests::cseq_method(message) == "INVITE")
        .cloned()
        .collect();
    statuses(&invite_only)
}

/// The callee's 200 is decided on another worker while its 180 is on its way to
/// the caller: the 180 still goes out first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_decided_while_a_provisional_is_sent_follows_it() {
    let call = Call::place(PLAIN, &default_dial());
    let worker = final_overtakes_next_provisional(
        &call,
        200,
        "OK",
        Some(super::a_leg_reliable_provisional_tests::CALLEE_SDP),
    );
    call.callee_sends(180, "Ringing", &[], None);
    worker.await.expect("the answer was handled");
    assert_eq!(invite_responses(&call.to_caller()), [180, 200]);
}

/// The same with a failure: the 486 follows the 180 that was already on its way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failure_decided_while_a_provisional_is_sent_follows_it() {
    let call = Call::place(PLAIN, &default_dial());
    let worker = final_overtakes_next_provisional(&call, 486, "Busy Here", None);
    call.callee_sends(180, "Ringing", &[], None);
    worker.await.expect("the failure was handled");
    assert_eq!(invite_responses(&call.to_caller()), [180, 486]);
}

/// A caller's PRACK releases a provisional that waited behind the reliable one it
/// acknowledges, and the callee's failure reaches the caller before that
/// provisional is sent: the provisional is not sent, the PRACK still gets its 200.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_provisional_a_prack_released_is_not_sent_after_the_final() {
    let call = Call::place(SUPPORTS, &default_dial());
    call.callee_sends(
        180,
        "Ringing",
        &[("Require", "100rel"), ("RSeq", "42")],
        None,
    );
    let ringing = only(call.to_caller(), 180);
    assert!(is_reliable(&ringing));
    call.callee_sends(
        180,
        "Ringing",
        &[("Require", "100rel"), ("RSeq", "43")],
        None,
    );
    assert_eq!(
        statuses(&call.to_caller()),
        Vec::<u16>::new(),
        "the second waits for the PRACK of the first"
    );

    let worker = final_overtakes_next_provisional(&call, 486, "Busy Here", None);
    call.caller_pracks(&ringing, 2);
    worker.await.expect("the failure was handled");

    let sent = call.to_caller();
    let invite = invite_responses(&sent);
    assert_eq!(invite, [486], "no provisional after the final: {invite:?}");
    let prack: Vec<SipMessage> = sent
        .into_iter()
        .filter(|message| super::a_leg_reliable_provisional_tests::cseq_method(message) == "PRACK")
        .collect();
    assert_eq!(statuses(&prack), [200], "the PRACK is still answered");
}

/// The callee's 180 and 200 handled on two workers at once, call after call: the
/// caller never gets a provisional after the final.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_racing_provisional_and_answer_never_reach_the_caller_out_of_order() {
    for round in 0..40usize {
        let call = Call::place(PLAIN, &default_dial());
        let ringing = callee_response(
            &call.callee_invite,
            (CALLEE, "callee-tag"),
            180,
            "Ringing",
            &[],
            None,
        );
        let answer = callee_response(
            &call.callee_invite,
            (CALLEE, "callee-tag"),
            200,
            "OK",
            &[],
            Some(super::a_leg_reliable_provisional_tests::CALLEE_SDP),
        );
        let branch = top_via_branch(&call.callee_invite);
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let sides = [(ringing, 180u16), (answer, 200u16)].map(|(mut response, status_code)| {
            let (state, call_id, branch) = (
                Arc::clone(&call.state),
                call.call_id.clone(),
                branch.clone(),
            );
            let barrier = Arc::clone(&barrier);
            tokio::task::spawn_blocking(move || {
                barrier.wait();
                handle_b2bua_response(
                    &call_id,
                    &branch,
                    &mut response,
                    status_code,
                    CALLEE.parse().expect("a literal address"),
                    &state,
                );
            })
        });
        for side in sides {
            side.await.expect("both sides ran");
        }
        let sent = invite_responses(&call.to_caller());
        let final_at = sent
            .iter()
            .position(|code| *code >= 200)
            .unwrap_or_else(|| panic!("round {round}: the 200 relayed: {sent:?}"));
        assert!(
            sent[final_at + 1..].iter().all(|code| *code >= 200),
            "round {round}: a provisional after the final: {sent:?}"
        );
    }
}
