//! A challenge that beats the B-leg INVITE's own bookkeeping.
//!
//! A peer on a fast path (a carrier on the same host, a stub answering within
//! microseconds) can have its 401/407 handled on another thread the moment the
//! INVITE is on the wire. The leg has to be complete before it can be found:
//! the INVITE the retry is rebuilt from, and the CSeq it spent, on it before it
//! goes on the call. A challenge that found the leg without them was forwarded
//! as final instead of answered.
//!
//! Driven through the dispatcher's own dial, with the response handler run
//! inside the window between the leg going on its call and its INVITE leaving
//! (`b2bua::b_leg::before_send_hook`).

use super::b2bua::before_send_hook;
use super::control_dial_branch_events_tests::{park_with_gateway, Parked};
use super::gateway_credentials_by_route_tests::{
    challenge, digest_username, two_accounts, OWN_HOST,
};
use super::*;
use crate::auth::{StoredCredentials, StoredSecret};
use crate::b2bua::leg_auth::{CredentialSource, LegCredentials};
use crate::log_capture::LogBuffer;

fn leg_account(username: &str) -> Arc<LegCredentials> {
    Arc::new(LegCredentials {
        credentials: Arc::new(StoredCredentials {
            username: username.to_string(),
            secret: StoredSecret::Password("race-account-password".to_string()),
        }),
        realm: None,
        source: CredentialSource::Leg,
    })
}

fn target() -> DialTarget {
    DialTarget {
        uri: format!("sip:+15550100088@{OWN_HOST}"),
        credentials: Some(leg_account("org-race")),
        ..Default::default()
    }
}

fn via_branch(message: &SipMessage) -> String {
    super::inbound::top_via_branch(message)
        .expect("the INVITE carries a Via branch")
        .to_string()
}

/// The digest `nc` a request answers a challenge with.
fn digest_nc(message: &SipMessage) -> Option<String> {
    let header = message
        .headers
        .get("Authorization")
        .or_else(|| message.headers.get("Proxy-Authorization"))?;
    header.split(',').map(str::trim).find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        (key.trim() == "nc").then(|| value.trim().to_string())
    })
}

fn acks(parked_sent: &[(String, SipMessage)]) -> usize {
    parked_sent
        .iter()
        .filter(|(_, message)| {
            matches!(&message.start_line, StartLine::Request(request) if request.method == Method::Ack)
        })
        .count()
}

fn wire(parked: &Parked) -> Vec<(String, SipMessage)> {
    parked
        .wire()
        .into_iter()
        .map(|sent| (sent.destination.to_string(), sent.message))
        .collect()
}

/// A 401 handled after the leg is on the call but before its INVITE has left
/// is answered with the leg's credentials (nc=1), and the dial goes on.
#[tokio::test(flavor = "multi_thread")]
async fn a_challenge_handled_before_the_invite_leaves_is_still_answered() {
    for parallel in [false, true] {
        let parked =
            park_with_gateway(&format!("race-{parallel}@192.0.2.10"), Some(two_accounts()));
        let call_id = parked.call_id.clone();
        before_send_hook::set(move |invite, state| {
            let mut response = challenge(invite, 401, "race-nonce");
            let handled = handle_b2bua_response(
                &call_id,
                &via_branch(invite),
                &mut response,
                401,
                OWN_HOST.parse().expect("a literal address"),
                state,
            );
            assert!(handled, "the call was there for the 401");
        });
        parked
            .dial_targets(vec![target()], parallel)
            .expect("the dial runs");

        let sent = wire(&parked);
        let retries: Vec<&SipMessage> = sent
            .iter()
            .map(|(_, message)| message)
            .filter(|message| digest_username(message).is_some())
            .collect();
        assert_eq!(
            retries.len(),
            1,
            "parallel={parallel}: one credentialed retry: {sent:?}"
        );
        assert_eq!(
            digest_username(retries[0]).as_deref(),
            Some("org-race"),
            "parallel={parallel}"
        );
        assert_eq!(
            digest_nc(retries[0]).as_deref(),
            Some("00000001"),
            "parallel={parallel}"
        );
        assert!(
            retries[0]
                .headers
                .cseq()
                .is_some_and(|cseq| cseq.starts_with("2 ")),
            "parallel={parallel}: the retry spends CSeq 2: {:?}",
            retries[0].headers.cseq()
        );
        assert!(
            parked
                .dispatcher
                .state
                .call_actors
                .get_call(&parked.call_id)
                .is_some_and(|call| !call.b_legs.is_empty()),
            "parallel={parallel}: the dial goes on with the retried leg"
        );
    }
}

/// The leg is complete the moment it can be found: its INVITE and the CSeq it
/// spent are on it when it goes on the call, before the INVITE leaves.
#[tokio::test(flavor = "multi_thread")]
async fn a_b_leg_carries_its_invite_and_cseq_before_it_is_sent() {
    let parked = park_with_gateway("race-complete@192.0.2.10", Some(two_accounts()));
    let call_id = parked.call_id.clone();
    let seen = Arc::new(std::sync::Mutex::new(None));
    let record = Arc::clone(&seen);
    before_send_hook::set(move |invite, state| {
        let branch = via_branch(invite);
        let observed = state.call_actors.get_call(&call_id).and_then(|call| {
            call.b_legs
                .iter()
                .find(|leg| leg.branch == branch)
                .map(|leg| (leg.b_leg_invite.is_some(), leg.dialog.local_cseq))
        });
        *record.lock().expect("the record") = observed;
    });
    parked
        .dial_targets(vec![target()], false)
        .expect("the dial runs");
    assert_eq!(
        *seen.lock().expect("the record"),
        Some((true, 2)),
        "the leg on the call has its INVITE and CSeq 2 next before the send"
    );
}

/// A leg with credentials whose INVITE is not on it is never declined
/// silently: an error names the call, and the challenge takes the failure path,
/// which ACKs it once.
#[tokio::test(flavor = "multi_thread")]
async fn a_challenge_the_leg_cannot_answer_is_logged_and_acked_once() {
    let log = LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(log.clone())
        .finish();
    let parked = park_with_gateway("race-missing@192.0.2.10", Some(two_accounts()));
    parked
        .dial_targets(vec![target()], false)
        .expect("the dial runs");
    let invites = parked.invites();
    assert_eq!(invites.len(), 1, "{invites:?}");
    let invite = invites[0].1.clone();
    let branch = via_branch(&invite);
    {
        let mut call = parked
            .dispatcher
            .state
            .call_actors
            .get_call_mut(&parked.call_id)
            .expect("the call");
        let (_, leg) = call
            .find_b_leg_by_branch_mut(&branch)
            .expect("the dialled leg");
        leg.b_leg_invite = None;
    }
    tracing::subscriber::with_default(subscriber, || {
        parked.sends(OWN_HOST, &invite, challenge(&invite, 401, "lost-nonce"));
    });
    let sent = wire(&parked);
    assert!(
        sent.iter()
            .all(|(_, message)| digest_username(message).is_none()),
        "nothing to retry from, so no retry: {sent:?}"
    );
    assert_eq!(acks(&sent), 1, "the challenge is ACKed once: {sent:?}");
    let rendered = log.rendered();
    assert!(
        rendered.contains("cannot answer the 401 challenge") && rendered.contains(&parked.call_id),
        "{rendered}"
    );
}
