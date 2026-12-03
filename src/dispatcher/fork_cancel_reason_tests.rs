//! The CANCEL a fork's losing branch is sent says why, when the reason is
//! that another branch answered.
//!
//! RFC 3326 §2 gives the header field for it, and its example is exactly this
//! case: `Reason: SIP ;cause=200 ;text="Call completed elsewhere"`. A phone
//! that rang shows a missed call without it, and an endpoint that is not a
//! phone (an app woken to ring, a voicemail deposit) cannot tell an answer
//! elsewhere from a caller who gave up. A fork that ends because a branch
//! declined (6xx) or because the caller hung up says nothing of the sort.
//!
//! Both forking paths are held to it: the proxy's (RFC 3261 §16.7 step 10)
//! and the B2BUA's controller-issued `dial`. A branch that had drawn no
//! provisional is CANCELled only on its first one (RFC 3261 §9.1), and that
//! CANCEL carries the same Reason.

use super::control_dial_branch_events_tests::{park, FIRST_TARGET, SECOND_TARGET};
use super::lcr_ring_timeout_tests::Sent;
use super::proxy_cancel_awaits_provisional_tests::{
    answers, call, forking_proxy, the_cancel, DECIDING, RINGING, SILENT,
};
use super::proxy_dialog_state_tests::find;
use super::*;

const ANSWERED_ELSEWHERE: &str = "SIP;cause=200;text=\"Call completed elsewhere\"";

/// The Reason header field values a message carries, in order.
fn reasons(message: &SipMessage) -> Vec<String> {
    message
        .headers
        .get_all("Reason")
        .cloned()
        .unwrap_or_default()
}

/// The one CANCEL among `sent` that went to `address`.
fn cancel_to(sent: &[Sent], address: &str) -> SipMessage {
    let cancels: Vec<&SipMessage> = sent
        .iter()
        .filter(|sent| {
            sent.destination.to_string() == address
                && sent.message.method() == Some(&Method::Cancel)
        })
        .map(|sent| &sent.message)
        .collect();
    assert_eq!(cancels.len(), 1, "exactly one CANCEL to {address}");
    cancels[0].clone()
}

/// Proxy: a branch that rang and one that had sent nothing are both CANCELled
/// with the Reason when another branch answers, the second on its first
/// provisional.
#[tokio::test(flavor = "multi_thread")]
async fn a_proxy_fork_answered_elsewhere_says_so_in_every_cancel() {
    let proxy = forking_proxy(&[DECIDING, RINGING, SILENT], "parallel", "");
    let (_, invites) = call(&proxy, "answered-elsewhere-proxy@example.com");
    let (to_deciding, to_ringing, to_silent) = (
        find(&invites, DECIDING).clone(),
        find(&invites, RINGING).clone(),
        find(&invites, SILENT).clone(),
    );
    answers(&proxy, RINGING, &to_ringing, 180, "Ringing");
    let _ = proxy.wire();

    answers(&proxy, DECIDING, &to_deciding, 200, "OK");
    let cancel = the_cancel(&proxy.wire(), RINGING, &to_ringing);
    assert_eq!(reasons(&cancel), [ANSWERED_ELSEWHERE]);

    answers(&proxy, SILENT, &to_silent, 100, "Trying");
    let cancel = the_cancel(&proxy.wire(), SILENT, &to_silent);
    assert_eq!(
        reasons(&cancel),
        [ANSWERED_ELSEWHERE],
        "the CANCEL that waited for a provisional says the same"
    );
}

/// Proxy: a fork a branch declined (6xx) was not answered elsewhere, and the
/// CANCEL of the others does not claim it was.
#[tokio::test(flavor = "multi_thread")]
async fn a_proxy_fork_declined_elsewhere_claims_no_answer() {
    let proxy = forking_proxy(&[DECIDING, RINGING], "parallel", "");
    let (_, invites) = call(&proxy, "declined-elsewhere-proxy@example.com");
    let (to_deciding, to_ringing) = (
        find(&invites, DECIDING).clone(),
        find(&invites, RINGING).clone(),
    );
    answers(&proxy, RINGING, &to_ringing, 180, "Ringing");
    let _ = proxy.wire();

    answers(&proxy, DECIDING, &to_deciding, 603, "Decline");
    let cancel = the_cancel(&proxy.wire(), RINGING, &to_ringing);
    assert!(reasons(&cancel).is_empty(), "{:?}", reasons(&cancel));
}

/// B2BUA `dial`: the losing branch that rang is CANCELled with the Reason.
#[tokio::test(flavor = "multi_thread")]
async fn a_dial_answered_elsewhere_says_so_in_the_losers_cancel() {
    let parked = park("answered-elsewhere-dial@192.0.2.10");
    parked.dial(&[FIRST_TARGET, SECOND_TARGET], true);
    let invites = parked.invites();
    let invite_to = |target: &str| {
        invites
            .iter()
            .find(|(address, _)| address == target)
            .map(|(_, invite)| invite.clone())
            .unwrap_or_else(|| panic!("no INVITE to {target}"))
    };
    let (winner, loser) = (invite_to(SECOND_TARGET), invite_to(FIRST_TARGET));
    parked.responds(FIRST_TARGET, &loser, 180, "Ringing");
    let _ = parked.wire();

    parked.responds(SECOND_TARGET, &winner, 200, "OK");
    let cancel = cancel_to(&parked.wire(), FIRST_TARGET);
    assert_eq!(reasons(&cancel), [ANSWERED_ELSEWHERE]);
}

/// B2BUA `dial`: a losing branch that had sent nothing is CANCELled on its
/// first provisional, with the same Reason.
#[tokio::test(flavor = "multi_thread")]
async fn a_dial_losers_waiting_cancel_says_answered_elsewhere_too() {
    let parked = park("answered-elsewhere-waiting@192.0.2.10");
    parked.dial(&[FIRST_TARGET, SECOND_TARGET], true);
    let invites = parked.invites();
    let invite_to = |target: &str| {
        invites
            .iter()
            .find(|(address, _)| address == target)
            .map(|(_, invite)| invite.clone())
            .unwrap_or_else(|| panic!("no INVITE to {target}"))
    };
    let (winner, loser) = (invite_to(SECOND_TARGET), invite_to(FIRST_TARGET));

    parked.responds(SECOND_TARGET, &winner, 200, "OK");
    let sent = parked.wire();
    assert!(
        !sent
            .iter()
            .any(|sent| sent.message.method() == Some(&Method::Cancel)),
        "no CANCEL before a provisional (RFC 3261 §9.1)"
    );

    parked.responds(FIRST_TARGET, &loser, 100, "Trying");
    let cancel = cancel_to(&parked.wire(), FIRST_TARGET);
    assert_eq!(reasons(&cancel), [ANSWERED_ELSEWHERE]);
}

/// B2BUA `dial`: a branch that declined everywhere (6xx) ends the fork, and the
/// CANCEL of the other branch claims no answer.
#[tokio::test(flavor = "multi_thread")]
async fn a_dial_declined_elsewhere_claims_no_answer() {
    let parked = park("declined-elsewhere-dial@192.0.2.10");
    parked.dial(&[FIRST_TARGET, SECOND_TARGET], true);
    let invites = parked.invites();
    let invite_to = |target: &str| {
        invites
            .iter()
            .find(|(address, _)| address == target)
            .map(|(_, invite)| invite.clone())
            .unwrap_or_else(|| panic!("no INVITE to {target}"))
    };
    let (decliner, other) = (invite_to(SECOND_TARGET), invite_to(FIRST_TARGET));
    parked.responds(FIRST_TARGET, &other, 180, "Ringing");
    let _ = parked.wire();

    parked.responds(SECOND_TARGET, &decliner, 603, "Decline");
    let cancel = cancel_to(&parked.wire(), FIRST_TARGET);
    assert!(reasons(&cancel).is_empty(), "{:?}", reasons(&cancel));
}
