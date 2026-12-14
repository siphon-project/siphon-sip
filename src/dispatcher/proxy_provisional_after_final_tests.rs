//! A proxy never relays a provisional response upstream once it has relayed a
//! final one for the same server transaction (RFC 3261 §17.2.1, RFC 6026 §7.1:
//! the INVITE server transaction sends provisionals only in Proceeding).
//!
//! The callee's 180 and 200 are often handled on two workers at once, and the
//! provisional's reply handler can still be running when the final has gone
//! out. Relaying it then puts a 180 after the 200 on the wire, which a strict
//! UAC answers by abandoning the call.

use super::proxy_cancel_awaits_provisional_tests::{
    answers, call, deliver, forking_proxy, race, relaying_proxy, responses_to_caller, DECIDING,
    RINGING,
};
use super::proxy_dialog_state_tests::{find, response_to};
use super::*;

#[tokio::test(flavor = "multi_thread")]
async fn a_provisional_after_a_relayed_2xx_is_not_relayed() {
    let proxy = relaying_proxy(RINGING, "");
    let (_, invites) = call(&proxy, "provisional-after-2xx@example.com");
    let to_callee = find(&invites, RINGING).clone();
    answers(&proxy, RINGING, &to_callee, 200, "OK");
    answers(&proxy, RINGING, &to_callee, 180, "Ringing");
    assert_eq!(responses_to_caller(&proxy.wire()), [200]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_provisional_after_a_relayed_failure_is_not_relayed() {
    let proxy = relaying_proxy(RINGING, "");
    let (_, invites) = call(&proxy, "provisional-after-486@example.com");
    let to_callee = find(&invites, RINGING).clone();
    answers(&proxy, RINGING, &to_callee, 486, "Busy Here");
    answers(&proxy, RINGING, &to_callee, 183, "Session Progress");
    assert_eq!(responses_to_caller(&proxy.wire()), [486]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_provisionals_before_the_final_are_all_relayed_in_order() {
    let proxy = relaying_proxy(RINGING, "");
    let (_, invites) = call(&proxy, "provisionals-then-final@example.com");
    let to_callee = find(&invites, RINGING).clone();
    answers(&proxy, RINGING, &to_callee, 180, "Ringing");
    answers(&proxy, RINGING, &to_callee, 183, "Session Progress");
    answers(&proxy, RINGING, &to_callee, 200, "OK");
    assert_eq!(responses_to_caller(&proxy.wire()), [180, 183, 200]);
}

/// A forked call answered on one branch: a provisional from a branch that lost
/// is not relayed after the answer.
#[tokio::test(flavor = "multi_thread")]
async fn a_losing_branchs_provisional_after_the_answer_is_not_relayed() {
    let proxy = forking_proxy(&[DECIDING, RINGING], "parallel", "");
    let (_, invites) = call(&proxy, "fork-provisional-after-2xx@example.com");
    let (to_deciding, to_ringing) = (
        find(&invites, DECIDING).clone(),
        find(&invites, RINGING).clone(),
    );
    answers(&proxy, DECIDING, &to_deciding, 200, "OK");
    answers(&proxy, RINGING, &to_ringing, 180, "Ringing");
    assert_eq!(responses_to_caller(&proxy.wire()), [200]);
}

/// The interleave exactly: the 180 is past its reply handler, about to go
/// upstream, when the 200 is handled to the end. The 180 then stays home.
#[tokio::test(flavor = "multi_thread")]
async fn a_provisional_overtaken_by_the_final_between_its_handler_and_its_send_stays_home() {
    let proxy = relaying_proxy(RINGING, "");
    let (_, invites) = call(&proxy, "overtaken-provisional@example.com");
    let to_callee = find(&invites, RINGING).clone();
    let final_response = response_to(&to_callee, 200, "OK", "tag-callee", "sip:callee@x", "");
    let state = Arc::clone(&proxy.state);
    super::send_order_hook::arm(Box::new(move || {
        deliver(&state, RINGING, final_response);
    }));
    answers(&proxy, RINGING, &to_callee, 180, "Ringing");
    assert_eq!(responses_to_caller(&proxy.wire()), [200]);
}

/// The 180 and the 200 handled on two workers at once, many times over: the
/// caller is never sent a provisional after the final.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_racing_provisional_and_final_never_reach_the_caller_out_of_order() {
    let proxy = relaying_proxy(RINGING, "");
    for round in 0..150usize {
        let (_, invites) = call(&proxy, &format!("racing-{round}@example.com"));
        let to_callee = find(&invites, RINGING).clone();
        let ringing = response_to(&to_callee, 180, "Ringing", "tag-callee", "sip:callee@x", "");
        let answer = response_to(&to_callee, 200, "OK", "tag-callee", "sip:callee@x", "");
        let (first, second) = (Arc::clone(&proxy.state), Arc::clone(&proxy.state));
        race(
            move || deliver(&first, RINGING, ringing),
            move || deliver(&second, RINGING, answer),
        )
        .await;
        let sent = responses_to_caller(&proxy.wire());
        let final_at = sent
            .iter()
            .position(|code| *code >= 200)
            .expect("the 200 relayed");
        assert!(
            sent[final_at + 1..].iter().all(|code| *code >= 200),
            "round {round}: a provisional after the final: {sent:?}"
        );
        assert_eq!(
            sent.iter().filter(|code| **code == 200).count(),
            1,
            "round {round}"
        );
    }
}

/// A late 18x between the 2xx and its retransmission: the retransmitted 2xx
/// is relayed (RFC 3261 §16.7 step 5), the 18x is not.
#[tokio::test(flavor = "multi_thread")]
async fn a_late_provisional_between_a_2xx_and_its_retransmission_is_not_relayed() {
    let proxy = relaying_proxy(RINGING, "");
    let (_, invites) = call(&proxy, "late-18x-between-2xx@example.com");
    let to_callee = find(&invites, RINGING).clone();
    answers(&proxy, RINGING, &to_callee, 200, "OK");
    answers(&proxy, RINGING, &to_callee, 183, "Session Progress");
    answers(&proxy, RINGING, &to_callee, 200, "OK");
    assert_eq!(responses_to_caller(&proxy.wire()), [200, 200]);
}

/// A forked call: one branch's 200 and another branch's 180 handled on two
/// workers at once, many times over. The 180 never follows the 200.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_losing_branchs_racing_provisional_never_follows_the_answer() {
    let proxy = forking_proxy(&[DECIDING, RINGING], "parallel", "");
    for round in 0..150usize {
        let (_, invites) = call(&proxy, &format!("fork-racing-{round}@example.com"));
        let (to_deciding, to_ringing) = (
            find(&invites, DECIDING).clone(),
            find(&invites, RINGING).clone(),
        );
        let answer = response_to(&to_deciding, 200, "OK", "tag-deciding", "sip:callee@x", "");
        let ringing = response_to(
            &to_ringing,
            180,
            "Ringing",
            "tag-ringing",
            "sip:callee@y",
            "",
        );
        let (first, second) = (Arc::clone(&proxy.state), Arc::clone(&proxy.state));
        race(
            move || deliver(&first, DECIDING, answer),
            move || deliver(&second, RINGING, ringing),
        )
        .await;
        let sent = responses_to_caller(&proxy.wire());
        let final_at = sent
            .iter()
            .position(|code| *code >= 200)
            .expect("the 200 relayed");
        assert!(
            sent[final_at + 1..].iter().all(|code| *code >= 200),
            "round {round}: a provisional after the final: {sent:?}"
        );
    }
}
