//! A peer that challenges the in-dialog requests siphon originates
//! (RFC 3261 §22.2): a trunk that digest-challenges every INVITE, re-INVITEs
//! included, with a fresh nonce each time.
//!
//! Each challenged request is sent again with credentials as a new transaction
//! in the same dialog, at the next CSeq and with the same offer, and the step it
//! belonged to (here a session refresh) carries on from the retry's response.
//! The cap on retries is per request, so a long call is never ended by its
//! third or fourth challenged refresh.

use super::sdp_strip_tests::{CALLEE, CALLER};
use super::session_timer_tests::{
    age, branch_of, call_with_refresh_out, callee_answers_reinvite, requests, sweep,
    timer_dispatcher,
};
use super::test_dispatcher::TestDispatcher;
use super::*;

const REALM: &str = "carrier.example";

fn give_credentials(dispatcher: &TestDispatcher, call_id: &str) {
    let mut call = dispatcher
        .state
        .call_actors
        .get_call_mut(call_id)
        .expect("the call exists");
    // The callee's leg holds them, as a leg dialled to a gateway with an
    // `auth:` block (or on a call the script gave credentials) does.
    let callee = call.winning_b_leg_mut().expect("the callee's leg");
    callee.credentials = Some(Arc::new(crate::b2bua::leg_auth::LegCredentials::new(
        Arc::new(crate::auth::StoredCredentials {
            username: "trunk1".to_string(),
            secret: crate::auth::StoredSecret::Password("secret123".to_string()),
        }),
        crate::b2bua::leg_auth::CredentialSource::Script,
    )));
}

fn challenge_header(status_code: u16, nonce: &str) -> (&'static str, String) {
    let name = if status_code == 401 {
        "WWW-Authenticate"
    } else {
        "Proxy-Authenticate"
    };
    (
        name,
        format!(r#"Digest realm="{REALM}", nonce="{nonce}", qop="auth", algorithm=MD5"#),
    )
}

/// The callee challenges `request` with `status_code` and `nonce`; returns what
/// siphon sent in reply.
fn callee_challenges(
    dispatcher: &TestDispatcher,
    call_id: &str,
    request: &SipMessage,
    status_code: u16,
    nonce: &str,
) -> Vec<(SocketAddr, SipMessage)> {
    let (name, value) = challenge_header(status_code, nonce);
    callee_answers_reinvite(
        dispatcher,
        call_id,
        request,
        status_code,
        &[(name, value.as_str())],
        "",
    )
}

fn cseq_number(message: &SipMessage) -> u32 {
    message
        .headers
        .cseq()
        .and_then(|cseq| cseq.split_whitespace().next())
        .and_then(|number| number.parse().ok())
        .expect("the request has a numeric CSeq")
}

fn request_uri(message: &SipMessage) -> String {
    match &message.start_line {
        StartLine::Request(line) => line.request_uri.to_string(),
        StartLine::Response(_) => panic!("not a request"),
    }
}

/// A digest parameter of a credentials header, unquoted.
fn digest_param(header: &str, name: &str) -> Option<String> {
    header
        .trim_start_matches("Digest")
        .split(',')
        .map(str::trim)
        .find_map(|pair| {
            let (key, value) = pair.split_once('=')?;
            (key.trim() == name).then(|| value.trim().trim_matches('"').to_string())
        })
}

fn acks_on(sent: &[(SocketAddr, SipMessage)], branch: &str) -> usize {
    requests(sent, CALLEE, Method::Ack)
        .iter()
        .filter(|ack| branch_of(ack) == branch)
        .count()
}

/// The 2xx that accepts a refresh, carrying its session interval back.
fn callee_accepts(
    dispatcher: &TestDispatcher,
    call_id: &str,
    request: &SipMessage,
) -> Vec<(SocketAddr, SipMessage)> {
    callee_answers_reinvite(
        dispatcher,
        call_id,
        request,
        200,
        &[("Session-Expires", "90;refresher=uac")],
        &super::sdp_strip_tests::endpoint_sdp("198.51.100.20"),
    )
}

/// The core case: a challenged refresh goes out again with credentials for the
/// challenged realm, at the next CSeq and with the same offer, the challenge is
/// ACKed on its own branch, and the retry's 2xx keeps the call up.
#[tokio::test(flavor = "multi_thread")]
async fn a_challenged_refresh_is_sent_again_with_credentials_and_keeps_the_call() {
    let dispatcher = timer_dispatcher(Some("session_expires: 90\n"));
    let (call_id, refresh) = call_with_refresh_out(&dispatcher);
    give_credentials(&dispatcher, &call_id);

    let sent = callee_challenges(&dispatcher, &call_id, &refresh, 401, "nonce-1");

    assert_eq!(
        acks_on(&sent, &branch_of(&refresh)),
        1,
        "the 401 was not ACKed on the challenged request's branch"
    );
    let retries = requests(&sent, CALLEE, Method::Invite);
    assert_eq!(
        retries.len(),
        1,
        "the challenged refresh was not sent again"
    );
    let retry = &retries[0];
    assert_eq!(cseq_number(retry), cseq_number(&refresh) + 1);
    assert_ne!(branch_of(retry), branch_of(&refresh));
    assert_eq!(
        retry.body, refresh.body,
        "the retry did not carry the same offer"
    );
    assert_eq!(
        retry.headers.get("Session-Expires"),
        refresh.headers.get("Session-Expires")
    );
    let authorization = retry
        .headers
        .get("Authorization")
        .expect("the retry carries Authorization for a 401");
    assert!(retry.headers.get("Proxy-Authorization").is_none());
    assert_eq!(
        digest_param(authorization, "username").as_deref(),
        Some("trunk1")
    );
    assert_eq!(digest_param(authorization, "realm").as_deref(), Some(REALM));
    assert_eq!(
        digest_param(authorization, "nonce").as_deref(),
        Some("nonce-1")
    );
    assert_eq!(
        digest_param(authorization, "nc").as_deref(),
        Some("00000001")
    );
    assert_eq!(
        digest_param(authorization, "uri"),
        Some(request_uri(retry)),
        "the digest uri is not the retry's Request-URI"
    );
    assert!(requests(&sent, CALLER, Method::Bye).is_empty());
    assert!(requests(&sent, CALLEE, Method::Bye).is_empty());

    // The refresh in flight is the retry now, so its 2xx refreshes the session.
    assert!(dispatcher
        .state
        .call_actors
        .leg_session_timer(&call_id, false)
        .is_some_and(|timer| timer.is_refresh(&branch_of(retry))));
    let sent = callee_accepts(&dispatcher, &call_id, retry);
    assert!(requests(&sent, CALLER, Method::Bye).is_empty());
    assert!(requests(&sent, CALLEE, Method::Bye).is_empty());
    let timer = dispatcher
        .state
        .call_actors
        .leg_session_timer(&call_id, false)
        .expect("the dialog keeps its session timer");
    assert!(
        timer.refresh_in_flight.is_none(),
        "the retry's 2xx did not settle the refresh"
    );
}

/// RFC 3261 §22.3: a 407 is answered in Proxy-Authorization.
#[tokio::test(flavor = "multi_thread")]
async fn a_407_is_answered_in_proxy_authorization() {
    let dispatcher = timer_dispatcher(Some("session_expires: 90\n"));
    let (call_id, refresh) = call_with_refresh_out(&dispatcher);
    give_credentials(&dispatcher, &call_id);

    let sent = callee_challenges(&dispatcher, &call_id, &refresh, 407, "nonce-p");

    let retries = requests(&sent, CALLEE, Method::Invite);
    assert_eq!(retries.len(), 1);
    let proxy_authorization = retries[0]
        .headers
        .get("Proxy-Authorization")
        .expect("the retry carries Proxy-Authorization for a 407");
    assert_eq!(
        digest_param(proxy_authorization, "nonce").as_deref(),
        Some("nonce-p")
    );
    assert!(retries[0].headers.get("Authorization").is_none());
}

/// A long call whose every refresh is challenged with a fresh nonce: each one is
/// answered, the CSeq only ever climbs, and the call ends with a BYE numbered
/// past all of them. A cap counted per call would end it at the third refresh.
#[tokio::test(flavor = "multi_thread")]
async fn every_challenged_refresh_of_a_long_call_is_answered_and_cseq_only_climbs() {
    let dispatcher = timer_dispatcher(Some("session_expires: 90\n"));
    let (call_id, mut refresh) = call_with_refresh_out(&dispatcher);
    give_credentials(&dispatcher, &call_id);

    let mut cseqs = vec![cseq_number(&refresh)];
    let rounds = MAX_B2BUA_AUTH_RETRIES as usize + 3;
    for round in 0..rounds {
        let sent = callee_challenges(
            &dispatcher,
            &call_id,
            &refresh,
            401,
            &format!("nonce-round-{round}"),
        );
        let retries = requests(&sent, CALLEE, Method::Invite);
        assert_eq!(retries.len(), 1, "refresh {round} was not answered");
        assert_eq!(
            digest_param(
                retries[0]
                    .headers
                    .get("Authorization")
                    .expect("credentials"),
                "nc"
            )
            .as_deref(),
            Some("00000001"),
            "a fresh nonce starts at nc=1"
        );
        cseqs.push(cseq_number(&retries[0]));
        let sent = callee_accepts(&dispatcher, &call_id, &retries[0]);
        assert!(
            requests(&sent, CALLER, Method::Bye).is_empty(),
            "refresh {round} ended the call"
        );

        age(&dispatcher, &call_id, false, 46);
        let mut next = requests(&sweep(&dispatcher), CALLEE, Method::Invite);
        assert_eq!(next.len(), 1, "no refresh after round {round}");
        refresh = next.remove(0);
        cseqs.push(cseq_number(&refresh));
    }

    // The last refresh goes unanswered, which ends the session (RFC 4028 §10):
    // the BYE toward the callee is numbered past every request before it.
    let timeout = dispatcher.state.b2bua_retransmits.transaction_timeout();
    assert!(dispatcher
        .state
        .call_actors
        .update_leg_session_timer(&call_id, false, |timer| {
            if let Some(in_flight) = timer.refresh_in_flight.as_mut() {
                in_flight.sent_at = std::time::Instant::now()
                    .checked_sub(timeout)
                    .expect("the clock reaches back that far");
            }
        }));
    let byes = requests(&sweep(&dispatcher), CALLEE, Method::Bye);
    assert_eq!(byes.len(), 1, "the unanswered refresh did not end the call");
    cseqs.push(cseq_number(&byes[0]));
    assert!(
        cseqs.windows(2).all(|pair| pair[0] < pair[1]),
        "the dialog's CSeqs did not strictly increase: {cseqs:?}"
    );
}

/// A peer that challenges a request every time, valid credentials or not, is
/// answered up to the cap and then refused as before: the refresh is retried
/// later, the call stays up, and no further INVITE goes out for this one.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_challenged_every_time_stops_at_the_retry_cap() {
    let dispatcher = timer_dispatcher(Some("session_expires: 90\n"));
    let (call_id, mut request) = call_with_refresh_out(&dispatcher);
    give_credentials(&dispatcher, &call_id);

    let mut retries = 0;
    for attempt in 0..(MAX_B2BUA_AUTH_RETRIES + 2) {
        let sent = callee_challenges(
            &dispatcher,
            &call_id,
            &request,
            401,
            &format!("nonce-{attempt}"),
        );
        let mut sent_invites = requests(&sent, CALLEE, Method::Invite);
        match sent_invites.pop() {
            Some(retry) => {
                retries += 1;
                request = retry;
            }
            None => break,
        }
    }
    assert_eq!(retries, MAX_B2BUA_AUTH_RETRIES as usize);
    assert!(dispatcher.state.call_actors.get_call(&call_id).is_some());
}

/// The same nonce challenged again (a `stale=true` re-challenge reuses the
/// realm, a peer may repeat the nonce) counts the nonce up rather than replaying
/// nc=1 (RFC 7616 §3.3).
#[tokio::test(flavor = "multi_thread")]
async fn a_repeated_nonce_counts_up() {
    let dispatcher = timer_dispatcher(Some("session_expires: 90\n"));
    let (call_id, refresh) = call_with_refresh_out(&dispatcher);
    give_credentials(&dispatcher, &call_id);

    let sent = callee_challenges(&dispatcher, &call_id, &refresh, 401, "same");
    let first = requests(&sent, CALLEE, Method::Invite).remove(0);
    let sent = callee_challenges(&dispatcher, &call_id, &first, 401, "same");
    let second = requests(&sent, CALLEE, Method::Invite).remove(0);
    assert_eq!(
        digest_param(
            second.headers.get("Authorization").expect("credentials"),
            "nc"
        )
        .as_deref(),
        Some("00000002")
    );
    assert!(cseq_number(&second) > cseq_number(&first));
}

/// Positive control for the retry: with no credentials anywhere the challenge
/// is handled exactly as before, a refused refresh, and nothing is sent again.
#[tokio::test(flavor = "multi_thread")]
async fn without_credentials_a_challenged_refresh_is_refused_as_before() {
    let dispatcher = timer_dispatcher(Some("session_expires: 90\n"));
    let (call_id, refresh) = call_with_refresh_out(&dispatcher);

    let sent = callee_challenges(&dispatcher, &call_id, &refresh, 401, "nonce-1");

    assert!(requests(&sent, CALLEE, Method::Invite).is_empty());
    assert_eq!(acks_on(&sent, &branch_of(&refresh)), 1);
    assert!(requests(&sent, CALLER, Method::Bye).is_empty());
    assert!(dispatcher
        .state
        .call_actors
        .leg_session_timer(&call_id, false)
        .is_some_and(|timer| timer.refresh_in_flight.is_none()));
}
