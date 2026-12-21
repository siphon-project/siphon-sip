//! A B-leg whose INVITE ended in a final failure finishes its pcap file then,
//! while the call goes on: a failed failover carrier and a fork branch that
//! lost to another one, not at the end of the call.

use super::lcr_ring_timeout_tests::{
    carrier, carrier_response, invite_to, summaries, top_via_branch, Sequence, FIRST_CARRIER,
    SECOND_CARRIER,
};
use super::*;
use crate::pcap_spool::test_support::install_global;
use crate::pcap_spool::CaptureMode;

/// The carrier at `address` answers `invite` with a final `status_code`.
fn carrier_fails(sequence: &Sequence, address: &str, invite: &SipMessage, status_code: u16) {
    let mut response = carrier_response(invite, status_code, "Failed");
    let handled = handle_b2bua_response(
        &sequence.call_id,
        &top_via_branch(invite),
        &mut response,
        status_code,
        address.parse().expect("a literal address"),
        &sequence.dispatcher.state,
    );
    assert!(handled, "the call was gone when the {status_code} arrived");
}

/// Both scenarios share the process-wide spool and one A-leg Call-ID of their
/// own (the other sequence tests end captures under the usual one), so they
/// run one after the other in one test.
#[tokio::test(flavor = "multi_thread")]
async fn a_leg_that_failed_finishes_its_file_while_the_call_goes_on() {
    let spool = install_global();
    let a_leg = "failed-leg-capture@192.0.2.10";

    // Sequential failover: the first carrier answers 503, the second is dialled.
    spool
        .begin(CaptureMode::B2bua, a_leg, None)
        .expect("the call is captured");
    let mut sequence = Sequence::new_call_as("", a_leg);
    let advance = sequence.start_routes(
        vec![
            carrier("carrier-a", FIRST_CARRIER, 5),
            carrier("carrier-b", SECOND_CARRIER, 5),
        ],
        5,
    );
    assert!(advance.dialed);
    let first_invite = invite_to(sequence.wire(), FIRST_CARRIER);
    let first_leg = sequence
        .dispatcher
        .state
        .call_actors
        .b_leg_sip_call_ids(a_leg);
    assert_eq!(first_leg.len(), 1);
    assert!(spool.is_capturing(&first_leg[0]), "a file of its own");
    carrier_fails(&sequence, FIRST_CARRIER, &first_invite, 503);
    spool.flush();
    assert!(
        !spool.is_capturing(&first_leg[0]),
        "the failed carrier's file is finished when its 503 is ACKed"
    );
    let legs = sequence
        .dispatcher
        .state
        .call_actors
        .b_leg_sip_call_ids(a_leg);
    assert_eq!(legs.len(), 2, "the second carrier was dialled");
    assert!(spool.is_capturing(&legs[1]), "the live leg carries on");
    assert!(spool.is_capturing(a_leg), "and so does the call");
    sequence
        .dispatcher
        .state
        .call_actors
        .remove_call(&sequence.call_id);
    spool.flush();
    assert!(!spool.is_capturing(a_leg));
    assert!(!spool.is_capturing(&legs[1]));

    // Parallel fork: one branch fails while the other is still ringing.
    spool
        .begin(CaptureMode::B2bua, a_leg, None)
        .expect("the call is captured");
    let sequence = Sequence::start_fork_as(&[FIRST_CARRIER, SECOND_CARRIER], "", a_leg);
    let invite = invite_to(sequence.wire(), FIRST_CARRIER);
    let legs = sequence
        .dispatcher
        .state
        .call_actors
        .b_leg_sip_call_ids(a_leg);
    assert_eq!(legs.len(), 2);
    carrier_fails(&sequence, FIRST_CARRIER, &invite, 486);
    spool.flush();
    assert!(
        !spool.is_capturing(&legs[0]),
        "the branch that failed has its file finished at once"
    );
    assert!(spool.is_capturing(&legs[1]), "the other branch carries on");
    assert!(spool.is_capturing(a_leg));
    sequence
        .dispatcher
        .state
        .call_actors
        .remove_call(&sequence.call_id);
    spool.flush();
}

/// A fork branch the winner's 2xx got CANCELled: its 487 arrives after the
/// call is answered, is ACKed, and ends that leg's file then, not with the call.
#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_fork_loser_finishes_its_file_when_its_487_is_acked() {
    let spool = install_global();
    let a_leg = "cancelled-loser-capture@192.0.2.10";
    spool
        .begin(CaptureMode::B2bua, a_leg, None)
        .expect("the call is captured");
    let sequence = Sequence::start_fork_as(&[FIRST_CARRIER, SECOND_CARRIER], "", a_leg);
    let sent = sequence.wire();
    let listed = summaries(&sent);
    let invite_of = |address: &str| {
        let index = listed
            .iter()
            .position(|line| *line == format!("INVITE to {address}"))
            .expect("an INVITE to the carrier");
        sent[index].message.clone()
    };
    let loser_invite = invite_of(FIRST_CARRIER);
    let winner_invite = invite_of(SECOND_CARRIER);
    let legs = sequence
        .dispatcher
        .state
        .call_actors
        .b_leg_sip_call_ids(a_leg);
    assert_eq!(legs.len(), 2);
    assert!(spool.is_capturing(&legs[0]) && spool.is_capturing(&legs[1]));

    sequence.carrier_answers(SECOND_CARRIER, &winner_invite, 200, "OK");
    carrier_fails(&sequence, FIRST_CARRIER, &loser_invite, 487);
    spool.flush();
    assert!(
        !spool.is_capturing(&legs[0]),
        "the loser's file is finished when its 487 is ACKed"
    );
    assert!(spool.is_capturing(&legs[1]), "the winner's carries on");
    assert!(spool.is_capturing(a_leg), "and so does the call's");
    sequence
        .dispatcher
        .state
        .call_actors
        .remove_call(&sequence.call_id);
    spool.flush();
}
