//! Which account answers a leg's digest challenge when several gateway groups
//! share one carrier host, each with its own account on it.
//!
//! The leg the call was routed through decides: its gateway group when it names
//! one, and the host alone only when every group on it holds the same
//! credentials. A host shared by groups with different credentials answers a
//! leg that names no group with none, rather than with whichever group a lookup
//! met first. Every leg carries its own credentials, so one call ringing two
//! groups answers each with its own, and a challenge from the caller's side is
//! never answered with the account of the trunk the callee leg went to.
//!
//! Driven through the dispatcher's own dial, response and in-dialog paths on a
//! test dispatcher whose gateways are supplied as `state.gateway`, reading what
//! siphon sent back off the UDP egress.

use super::control_dial_branch_events_tests::{named, park_with_gateway, text};
use super::lcr_number_policy_tests::a_leg_invite;
use super::lcr_ring_timeout_tests::{carrier_response, top_via_branch, Sent, Sequence};
use super::*;
use crate::b2bua::leg_auth::{CredentialSource, LegAuth, LegCredentials};
use crate::gateway::{Algorithm, Destination, DispatcherGroup, DispatcherManager};
use crate::log_capture::LogBuffer;

/// One carrier host two gateway groups route to.
pub(super) const SHARED_HOST: &str = "203.0.113.10:5060";
/// A host only `trunk-c` routes to.
pub(super) const OWN_HOST: &str = "203.0.113.20:5060";
const REALM: &str = "carrier.example";

fn account(username: &str) -> crate::auth::StoredCredentials {
    crate::auth::StoredCredentials {
        username: username.to_string(),
        secret: crate::auth::StoredSecret::Password(format!("{username}-secret")),
    }
}

pub(super) fn destination_at(address: &str, username: Option<&str>) -> Destination {
    let destination = Destination::new(
        format!("sip:{address}"),
        address.parse().expect("a literal address"),
        Transport::Udp,
        1,
        1,
    );
    match username {
        Some(username) => destination.with_credentials(account(username)),
        None => destination,
    }
}

/// `trunk-a` and `trunk-b` on [`SHARED_HOST`], with `first` and `second` as
/// their accounts, and `trunk-c` alone on [`OWN_HOST`] as `alice-c`.
pub(super) fn gateways(first: Option<&str>, second: Option<&str>) -> Arc<DispatcherManager> {
    let manager = DispatcherManager::new();
    for (name, address, username) in [
        ("trunk-a", SHARED_HOST, first),
        ("trunk-b", SHARED_HOST, second),
        ("trunk-c", OWN_HOST, Some("alice-c")),
    ] {
        manager.add_group(DispatcherGroup::new(
            name.to_string(),
            Algorithm::Weighted,
            vec![destination_at(address, username)],
        ));
    }
    Arc::new(manager)
}

/// The usual case under test: two accounts on one host.
pub(super) fn two_accounts() -> Arc<DispatcherManager> {
    gateways(Some("alice-a"), Some("alice-b"))
}

fn challenge_header(status_code: u16) -> &'static str {
    if status_code == 401 {
        "WWW-Authenticate"
    } else {
        "Proxy-Authenticate"
    }
}

pub(super) fn challenge_value(nonce: &str) -> String {
    format!(r#"Digest realm="{REALM}", nonce="{nonce}", qop="auth", algorithm=MD5"#)
}

/// The carrier's `status_code` challenge to `invite`.
pub(super) fn challenge(invite: &SipMessage, status_code: u16, nonce: &str) -> SipMessage {
    let mut response = carrier_response(invite, status_code, "Unauthorized");
    response
        .headers
        .set(challenge_header(status_code), challenge_value(nonce));
    response
}

/// The digest `username` a request answers a challenge with, from either
/// credentials header; `None` when it carries neither.
pub(super) fn digest_username(message: &SipMessage) -> Option<String> {
    let header = message
        .headers
        .get("Authorization")
        .or_else(|| message.headers.get("Proxy-Authorization"))?;
    header
        .trim_start_matches("Digest")
        .split(',')
        .map(str::trim)
        .find_map(|pair| {
            let (key, value) = pair.split_once('=')?;
            (key.trim() == "username").then(|| value.trim().trim_matches('"').to_string())
        })
}

fn invites(sent: &[Sent]) -> Vec<&SipMessage> {
    sent.iter()
        .map(|sent| &sent.message)
        .filter(|message| message.method() == Some(&Method::Invite))
        .collect()
}

fn only_invite(sent: &[Sent]) -> SipMessage {
    let found = invites(sent);
    assert_eq!(
        found.len(),
        1,
        "exactly one INVITE went out: {}",
        found.len()
    );
    found[0].clone()
}

/// The carrier at `address` sends `response` for `invite` on `call_id`.
fn carrier_sends(
    state: &DispatcherState,
    call_id: &str,
    address: &str,
    invite: &SipMessage,
    mut response: SipMessage,
) {
    let status_code = response.status_code().expect("a response");
    assert!(
        handle_b2bua_response(
            call_id,
            &top_via_branch(invite),
            &mut response,
            status_code,
            address.parse().expect("a literal address"),
            state,
        ),
        "the call was gone when the {status_code} arrived"
    );
}

fn routed_through(group: &str) -> crate::lcr::Route {
    crate::lcr::Route {
        carrier_id: group.to_string(),
        gateway_group: Some(group.to_string()),
        ..Default::default()
    }
}

/// A caller's call on a dispatcher whose gateways are `gateway`.
pub(super) fn call_on(gateway: Arc<DispatcherManager>) -> Sequence {
    let mut sequence = Sequence::new_call("");
    sequence.dispatcher.state.gateway = Some(gateway);
    sequence
}

/// Ring `legs` from `sequence`'s call in parallel, each to `address` through
/// its own [`LegAuth`]: the INVITEs, in the order they were sent.
pub(super) fn fork(sequence: &Sequence, legs: &[(&str, LegAuth)]) -> Vec<SipMessage> {
    {
        let guard = sequence.invite.lock().expect("the A-leg INVITE lock");
        for (address, leg_auth) in legs {
            let target = format!("sip:15550100042@{address}");
            let next_hop = format!("sip:{address}");
            assert!(
                b2bua_send_b_leg_invite(
                    &sequence.call_id,
                    &target,
                    Some(next_hop.as_str()),
                    None,
                    &[],
                    None,
                    None,
                    &guard,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    &[],
                    false,
                    leg_auth,
                    &sequence.dispatcher.state,
                ),
                "the branch to {address} was not dialled"
            );
        }
    }
    invites(&sequence.wire()).into_iter().cloned().collect()
}

// ---------------------------------------------------------------------------
// A leg routed through a gateway group
// ---------------------------------------------------------------------------

/// An LCR route through `trunk-b` answers the shared host's challenge as
/// `trunk-b`'s account, never as `trunk-a`'s.
#[tokio::test(flavor = "multi_thread")]
async fn an_lcr_leg_through_a_group_answers_with_that_groups_account() {
    let mut sequence = call_on(two_accounts());
    assert!(
        sequence
            .start_routes(vec![routed_through("trunk-b")], 30)
            .dialed
    );
    let invite = only_invite(&sequence.wire());

    let state = &sequence.dispatcher.state;
    carrier_sends(
        state,
        &sequence.call_id,
        SHARED_HOST,
        &invite,
        challenge(&invite, 401, "n-1"),
    );

    let retry = only_invite(&sequence.wire());
    assert_eq!(digest_username(&retry).as_deref(), Some("alice-b"));
}

/// A sequence that fails over from `trunk-a` to `trunk-b` on one host answers
/// each attempt with its own group's account.
#[tokio::test(flavor = "multi_thread")]
async fn a_sequence_answers_each_attempt_with_its_own_groups_account() {
    let mut sequence = call_on(two_accounts());
    assert!(
        sequence
            .start_routes(
                vec![routed_through("trunk-a"), routed_through("trunk-b")],
                30
            )
            .dialed
    );
    let state = &sequence.dispatcher.state;
    let first = only_invite(&sequence.wire());
    carrier_sends(
        state,
        &sequence.call_id,
        SHARED_HOST,
        &first,
        challenge(&first, 407, "n-a"),
    );
    let first_retry = only_invite(&sequence.wire());
    assert_eq!(digest_username(&first_retry).as_deref(), Some("alice-a"));

    carrier_sends(
        state,
        &sequence.call_id,
        SHARED_HOST,
        &first_retry,
        carrier_response(&first_retry, 503, "Service Unavailable"),
    );
    let second = only_invite(&sequence.wire());
    assert!(
        digest_username(&second).is_none(),
        "a fresh attempt carries no credentials of the last"
    );
    carrier_sends(
        state,
        &sequence.call_id,
        SHARED_HOST,
        &second,
        challenge(&second, 407, "n-b"),
    );
    let second_retry = only_invite(&sequence.wire());
    assert_eq!(digest_username(&second_retry).as_deref(), Some("alice-b"));
}

/// One call ringing `trunk-a` and `trunk-b` on the same host at once answers
/// each branch with its own account, whichever is challenged first.
#[tokio::test(flavor = "multi_thread")]
async fn parallel_legs_through_two_groups_each_answer_with_their_own() {
    let sequence = call_on(two_accounts());
    let legs = fork(
        &sequence,
        &[
            (SHARED_HOST, LegAuth::through_group("trunk-a")),
            (SHARED_HOST, LegAuth::through_group("trunk-b")),
        ],
    );
    assert_eq!(legs.len(), 2);
    let state = &sequence.dispatcher.state;
    for (invite, username) in legs.iter().rev().zip(["alice-b", "alice-a"]) {
        carrier_sends(
            state,
            &sequence.call_id,
            SHARED_HOST,
            invite,
            challenge(invite, 401, username),
        );
        let retry = only_invite(&sequence.wire());
        assert_eq!(digest_username(&retry).as_deref(), Some(username));
        assert_eq!(
            retry.headers.call_id(),
            invite.headers.call_id(),
            "the retry continues the branch that was challenged"
        );
    }
}

/// The credentialed-retry cap is per leg: a branch that exhausts it does not
/// spend its sibling's.
#[tokio::test(flavor = "multi_thread")]
async fn the_retry_cap_is_counted_per_leg() {
    let sequence = call_on(two_accounts());
    let legs = fork(
        &sequence,
        &[
            (SHARED_HOST, LegAuth::through_group("trunk-a")),
            (OWN_HOST, LegAuth::default()),
        ],
    );
    let state = &sequence.dispatcher.state;
    let mut current = legs[0].clone();
    for round in 0..MAX_B2BUA_AUTH_RETRIES {
        carrier_sends(
            state,
            &sequence.call_id,
            SHARED_HOST,
            &current,
            challenge(&current, 401, &format!("a-{round}")),
        );
        current = only_invite(&sequence.wire());
        assert_eq!(digest_username(&current).as_deref(), Some("alice-a"));
    }
    carrier_sends(
        state,
        &sequence.call_id,
        SHARED_HOST,
        &current,
        challenge(&current, 401, "a-last"),
    );
    assert!(
        invites(&sequence.wire()).is_empty(),
        "the challenged leg went past its cap"
    );

    let other = &legs[1];
    carrier_sends(
        state,
        &sequence.call_id,
        OWN_HOST,
        other,
        challenge(other, 401, "c-0"),
    );
    let retry = only_invite(&sequence.wire());
    assert_eq!(digest_username(&retry).as_deref(), Some("alice-c"));
}

// ---------------------------------------------------------------------------
// A leg that names no group
// ---------------------------------------------------------------------------

/// A controller's dial to a host two groups share with different accounts
/// answers its challenge with neither: no credentialed retry goes out, the
/// branch ends `unauthorized`, and an error names the groups.
#[tokio::test(flavor = "multi_thread")]
async fn an_ambiguous_host_is_answered_with_neither_account() {
    let log = LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::ERROR)
        .with_writer(log.clone())
        .finish();
    let parked = park_with_gateway("ambiguous-host@192.0.2.10", Some(two_accounts()));
    let invite = tracing::subscriber::with_default(subscriber, || {
        parked.dial(&[SHARED_HOST], false);
        let invites = parked.invites();
        assert_eq!(invites.len(), 1);
        invites[0].1.clone()
    });
    let rendered = log.rendered();
    assert!(
        rendered.contains("trunk-a") && rendered.contains("trunk-b"),
        "the refusal names both groups: {rendered}"
    );
    assert!(
        !rendered.contains("alice-a-secret") && !rendered.contains("alice-b-secret"),
        "{rendered}"
    );
    let _ = parked.events();

    parked.sends(SHARED_HOST, &invite, challenge(&invite, 401, "n-1"));

    let sent = parked.wire();
    assert!(
        invites(&sent).is_empty(),
        "a credentialed retry went out on an ambiguous host"
    );
    let events = parked.events();
    let failed = named(&events, "DialBranchFailed");
    assert_eq!(failed.len(), 1, "{events:?}");
    assert_eq!(text(failed[0], "cause"), "unauthorized");
    assert_eq!(failed[0]["code"], 401);
}

/// Groups that share a host and an account are no ambiguity: the leg answers
/// with it.
#[tokio::test(flavor = "multi_thread")]
async fn one_account_shared_by_two_groups_still_answers() {
    let parked = park_with_gateway(
        "shared-account@192.0.2.10",
        Some(gateways(Some("alice"), Some("alice"))),
    );
    parked.dial(&[SHARED_HOST], false);
    let invites_out = parked.invites();
    let invite = invites_out[0].1.clone();
    parked.sends(SHARED_HOST, &invite, challenge(&invite, 401, "n-1"));
    let retry = only_invite(&parked.wire());
    assert_eq!(digest_username(&retry).as_deref(), Some("alice"));
}

// ---------------------------------------------------------------------------
// A call siphon places
// ---------------------------------------------------------------------------

pub(super) fn originate_to(host: &str) -> OriginateParams {
    OriginateParams {
        to: format!("sip:+15550100042@{host}"),
        to_display: None,
        from: None,
        from_display: None,
        next_hop: None,
        p_asserted_identity: None,
        privacy: None,
        headers: Vec::new(),
        timeout_secs: 30,
        media: OriginateMedia::Offer {
            body: b"v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 40000 RTP/AVP 0\r\n".to_vec(),
            content_type: "application/sdp".to_string(),
        },
        session_timer: None,
    }
}

pub(super) fn originate_dispatcher(
    gateway: Arc<DispatcherManager>,
) -> super::test_dispatcher::TestDispatcher {
    let mut dispatcher = super::test_dispatcher::test_dispatcher();
    dispatcher.state.gateway = Some(gateway);
    dispatcher
}

/// The callee of a placed call challenges its INVITE: what siphon sent back.
pub(super) fn originate_challenged(
    dispatcher: &super::test_dispatcher::TestDispatcher,
    prepared: &PreparedOriginate,
    host: &str,
) -> Vec<(SocketAddr, SipMessage)> {
    let _ = super::session_timer_tests::wire(dispatcher);
    let mut response = build_response(
        &prepared.invite,
        407,
        "Proxy Authentication Required",
        None,
        &[],
    );
    response
        .headers
        .set("Proxy-Authenticate", challenge_value("o-1"));
    handle_originated_call_response(
        &prepared.internal_call_id,
        &response,
        407,
        host.parse().expect("a literal address"),
        &dispatcher.state,
    );
    super::session_timer_tests::wire(dispatcher)
}

pub(super) fn sent_invite(sent: &[(SocketAddr, SipMessage)]) -> Option<&SipMessage> {
    sent.iter()
        .map(|(_, message)| message)
        .find(|message| message.method() == Some(&Method::Invite))
}

/// A call placed through `trunk-b` answers the shared host's challenge as
/// `trunk-b`'s account.
#[tokio::test(flavor = "multi_thread")]
async fn an_originate_through_a_group_answers_with_that_groups_account() {
    let dispatcher = originate_dispatcher(two_accounts());
    let prepared = prepare_originate_routed(
        &dispatcher.state,
        originate_to(SHARED_HOST),
        &OriginateRoute {
            auth: LegAuth::through_group("trunk-b"),
            ..OriginateRoute::default()
        },
    )
    .expect("the originate stages");

    let sent = originate_challenged(&dispatcher, &prepared, SHARED_HOST);
    let retry = sent_invite(&sent).expect("a credentialed retry");
    assert_eq!(digest_username(retry).as_deref(), Some("alice-b"));
    // The account is the leg's, never the call's.
    assert!(dispatcher
        .state
        .call_actors
        .get_call(&prepared.internal_call_id)
        .is_some_and(|call| call.outbound_credentials.is_none()));
}

/// A call placed at a host two groups share with different accounts, naming no
/// group, answers its challenge with neither, and ends `unauthorized`.
#[tokio::test(flavor = "multi_thread")]
async fn an_originate_to_an_ambiguous_host_answers_with_neither() {
    let dispatcher = originate_dispatcher(two_accounts());
    let prepared = prepare_originate(&dispatcher.state, originate_to(SHARED_HOST))
        .expect("the originate stages");
    crate::control::channel_event_capture::watch(&prepared.sip_call_id);

    let sent = originate_challenged(&dispatcher, &prepared, SHARED_HOST);
    assert!(
        sent_invite(&sent).is_none(),
        "a credentialed retry went out"
    );
    let events = crate::control::channel_event_capture::take(&prepared.sip_call_id);
    let ended = named(&events, "StasisEnd");
    assert_eq!(ended.len(), 1, "{events:?}");
    assert_eq!(text(ended[0], "reason"), "unauthorized");
    assert_eq!(ended[0]["code"], 407);
}

/// A host one group alone routes to needs no group named.
#[tokio::test(flavor = "multi_thread")]
async fn an_originate_to_a_host_one_group_holds_answers_with_it() {
    let dispatcher = originate_dispatcher(two_accounts());
    let prepared =
        prepare_originate(&dispatcher.state, originate_to(OWN_HOST)).expect("the originate stages");

    let sent = originate_challenged(&dispatcher, &prepared, OWN_HOST);
    let retry = sent_invite(&sent).expect("a credentialed retry");
    assert_eq!(digest_username(retry).as_deref(), Some("alice-c"));
}

// ---------------------------------------------------------------------------
// Inside the dialog
// ---------------------------------------------------------------------------

use super::sdp_strip_tests::{caller_response, siphon_a_leg_tag, CALLEE, CALLER};
use super::session_timer_tests::{
    age, branch_of, call_with_refresh_out, callee_answers, callee_answers_reinvite, requests,
    ringing_call_from, sweep, timer_dispatcher, wire,
};

fn set_callee_leg(
    dispatcher: &super::test_dispatcher::TestDispatcher,
    call_id: &str,
    set: impl FnOnce(&mut Leg),
) {
    let mut call = dispatcher
        .state
        .call_actors
        .get_call_mut(call_id)
        .expect("the call exists");
    set(call.winning_b_leg_mut().expect("the callee's leg"));
}

fn give_call_credentials(
    dispatcher: &super::test_dispatcher::TestDispatcher,
    call_id: &str,
    username: &str,
) {
    dispatcher
        .state
        .call_actors
        .get_call_mut(call_id)
        .expect("the call exists")
        .outbound_credentials = Some(Arc::new(account(username)));
}

/// A refresh of the callee's dialog challenged by the callee is answered with
/// the callee leg's own account, not one set on the call.
#[tokio::test(flavor = "multi_thread")]
async fn a_challenged_refresh_answers_with_its_legs_own_account() {
    let dispatcher = timer_dispatcher(Some("session_expires: 90\n"));
    let (call_id, refresh) = call_with_refresh_out(&dispatcher);
    give_call_credentials(&dispatcher, &call_id, "call-account");
    set_callee_leg(&dispatcher, &call_id, |leg| {
        leg.credentials = Some(Arc::new(LegCredentials::new(
            Arc::new(account("alice-b")),
            CredentialSource::Gateway {
                group: "trunk-b".to_string(),
            },
        )));
    });

    let value = challenge_value("r-1");
    let sent = callee_answers_reinvite(
        &dispatcher,
        &call_id,
        &refresh,
        401,
        &[("WWW-Authenticate", value.as_str())],
        "",
    );
    let retries = requests(&sent, CALLEE, Method::Invite);
    assert_eq!(retries.len(), 1, "the refresh was not answered");
    assert_eq!(digest_username(&retries[0]).as_deref(), Some("alice-b"));
}

/// A callee leg holding no credentials of its own, routed through `trunk-b`,
/// answers its peer's in-dialog challenge with `trunk-b`'s account on a host
/// `trunk-a` shares.
#[tokio::test(flavor = "multi_thread")]
async fn a_challenging_peer_is_looked_up_within_its_legs_group() {
    let mut dispatcher = timer_dispatcher(Some("session_expires: 90\n"));
    let manager = DispatcherManager::new();
    for (name, username) in [("trunk-a", "alice-a"), ("trunk-b", "alice-b")] {
        manager.add_group(DispatcherGroup::new(
            name.to_string(),
            Algorithm::Weighted,
            vec![destination_at(CALLEE, Some(username))],
        ));
    }
    dispatcher.state.gateway = Some(Arc::new(manager));
    let (call_id, refresh) = call_with_refresh_out(&dispatcher);

    // Named no group: the peer's address is both groups', with different
    // accounts, so neither answers.
    let value = challenge_value("p-1");
    let sent = callee_answers_reinvite(
        &dispatcher,
        &call_id,
        &refresh,
        401,
        &[("WWW-Authenticate", value.as_str())],
        "",
    );
    assert!(requests(&sent, CALLEE, Method::Invite).is_empty());

    let (call_id, refresh) = call_with_refresh_out(&dispatcher);
    set_callee_leg(&dispatcher, &call_id, |leg| {
        leg.gateway_group = Some(Arc::from("trunk-b"));
    });
    let sent = callee_answers_reinvite(
        &dispatcher,
        &call_id,
        &refresh,
        401,
        &[("WWW-Authenticate", value.as_str())],
        "",
    );
    let retries = requests(&sent, CALLEE, Method::Invite);
    assert_eq!(retries.len(), 1, "the refresh was not answered");
    assert_eq!(digest_username(&retries[0]).as_deref(), Some("alice-b"));
}

/// The caller challenging siphon's refresh of the caller's dialog is never
/// handed the account the callee leg answers its trunk with, nor one the script
/// set for the call's outbound leg.
#[tokio::test(flavor = "multi_thread")]
async fn a_caller_challenge_never_gets_the_callee_legs_account() {
    let dispatcher = timer_dispatcher(Some("session_expires: 90\nrefresher: b2bua\n"));
    let call_id = ringing_call_from(&dispatcher, &[("Supported", "timer")]);
    callee_answers(
        &dispatcher,
        &call_id,
        &[
            ("Supported", "timer"),
            ("Session-Expires", "90;refresher=uas"),
        ],
        &super::sdp_strip_tests::endpoint_sdp("198.51.100.20"),
    );
    give_call_credentials(&dispatcher, &call_id, "alice-b");
    set_callee_leg(&dispatcher, &call_id, |leg| {
        leg.credentials = Some(Arc::new(LegCredentials::new(
            Arc::new(account("alice-b")),
            CredentialSource::Script,
        )));
    });
    age(&dispatcher, &call_id, true, 46);
    let refreshes = requests(&sweep(&dispatcher), CALLER, Method::Invite);
    assert_eq!(refreshes.len(), 1, "siphon did not refresh the caller");
    let refresh = &refreshes[0];

    let cseq = refresh.headers.cseq().cloned().expect("a CSeq");
    let mut response = caller_response(
        &branch_of(refresh),
        &cseq,
        &siphon_a_leg_tag(&dispatcher, &call_id),
        "",
    );
    let text = String::from_utf8(response.to_bytes())
        .expect("the response is text")
        .replacen("SIP/2.0 200 OK", "SIP/2.0 401 Unauthorized", 1);
    response = parse_sip_message_bytes(text.as_bytes()).expect("the challenge parses");
    response
        .headers
        .set("WWW-Authenticate", challenge_value("caller-1"));
    let _ = wire(&dispatcher);
    assert!(handle_b2bua_response(
        &call_id,
        &branch_of(refresh),
        &mut response,
        401,
        CALLER.parse().expect("a literal address"),
        &dispatcher.state,
    ));

    let sent = wire(&dispatcher);
    for retry in requests(&sent, CALLER, Method::Invite) {
        assert_ne!(
            digest_username(&retry).as_deref(),
            Some("alice-b"),
            "the caller was handed the callee leg's account"
        );
    }
    assert!(
        requests(&sent, CALLER, Method::Invite).is_empty(),
        "the caller's challenge was answered with credentials it has none of"
    );
}

// ---------------------------------------------------------------------------
// A transfer's new leg
// ---------------------------------------------------------------------------

use super::dialog_state_transfer_tests::{answer, establish, respond};
use super::transfer_route_tests::replace_callee;

/// A transfer target behind a gateway with an account answers its 407 with it,
/// and its answer completes the transfer on the retried leg.
#[tokio::test(flavor = "multi_thread")]
async fn a_transfer_target_answers_a_challenge_with_its_gateways_account() {
    let mut call = establish(9400, "terminate");
    let manager = DispatcherManager::new();
    manager.add_group(DispatcherGroup::new(
        "trunk-t".to_string(),
        Algorithm::Weighted,
        vec![destination_at(call.c.1, Some("alice-t"))],
    ));
    call.dispatcher.state.gateway = Some(Arc::new(manager));

    let to_c = replace_callee(&call, &ReplacementDial::default(), None).message;
    let mut response = carrier_response(&to_c, 407, "Proxy Authentication Required");
    response
        .headers
        .set("Proxy-Authenticate", challenge_value("t-1"));
    respond(&call.dispatcher, &call.call_id(), call.c.1, &to_c, response);

    let sent = super::dialog_state_events_tests::wire(&call.dispatcher);
    let retry = sent
        .iter()
        .map(|sent| &sent.message)
        .find(|message| message.method() == Some(&Method::Invite))
        .cloned()
        .expect("the target was sent the INVITE again with credentials");
    assert_eq!(digest_username(&retry).as_deref(), Some("alice-t"));

    respond(
        &call.dispatcher,
        &call.call_id(),
        call.c.1,
        &retry,
        answer(&retry, call.c.1, "c-tag"),
    );
    let winner = call
        .dispatcher
        .state
        .call_actors
        .get_call(&call.call_id())
        .and_then(|live| live.winning_b_leg().map(|leg| leg.branch.clone()));
    assert_eq!(
        winner.as_deref(),
        Some(top_via_branch(&retry).as_str()),
        "the retried target was brought in"
    );
}

/// Without credentials a challenged target fails the transfer as before: no
/// retry goes out.
#[tokio::test(flavor = "multi_thread")]
async fn a_transfer_target_without_credentials_fails_on_its_challenge() {
    let call = establish(9460, "terminate");
    let to_c = replace_callee(&call, &ReplacementDial::default(), None).message;
    let mut response = carrier_response(&to_c, 407, "Proxy Authentication Required");
    response
        .headers
        .set("Proxy-Authenticate", challenge_value("t-1"));
    respond(&call.dispatcher, &call.call_id(), call.c.1, &to_c, response);

    let sent = super::dialog_state_events_tests::wire(&call.dispatcher);
    assert!(
        !sent
            .iter()
            .any(|sent| sent.message.method() == Some(&Method::Invite)),
        "a target without credentials was retried"
    );
}

// ---------------------------------------------------------------------------
// Nothing outlives the call
// ---------------------------------------------------------------------------

/// Every leg's credentials are let go of with its call: after many challenged
/// calls on one dispatcher the configured account is held by the gateway alone
/// again, and no call is left behind.
#[tokio::test(flavor = "multi_thread")]
async fn per_leg_credentials_drain_with_their_calls() {
    let manager = two_accounts();
    let held = manager
        .destinations_of("trunk-b")
        .first()
        .and_then(|destination| destination.credentials.clone())
        .expect("trunk-b holds an account");
    let baseline = Arc::strong_count(&held);
    let sequence = call_on(Arc::clone(&manager));
    let state = &sequence.dispatcher.state;
    state.call_actors.remove_call(&sequence.call_id);
    assert_eq!(state.call_actors.count(), 0);

    for round in 0..200 {
        let call_id = state.call_actors.create_call(Leg::new_a_leg(
            format!("drain-{round}@192.0.2.10"),
            "caller-tag".to_string(),
            format!("z9hG4bK-drain-{round}"),
            LegTransport {
                remote_addr: "192.0.2.10:5060".parse().expect("a literal address"),
                connection_id: ConnectionId::default(),
                transport: Transport::Udp,
                local_addr: None,
            },
        ));
        let invite = Arc::new(Mutex::new(a_leg_invite("15550100042", "15550100001")));
        state
            .call_actors
            .set_a_leg_invite(&call_id, Arc::clone(&invite));
        state.call_actors.start_route_sequence(
            &call_id,
            crate::b2bua::actor::RouteSequenceState {
                pending: vec![routed_through("trunk-b")].into(),
                default_timeout: 30,
                ..Default::default()
            },
        );
        let advance = {
            let guard = invite.lock().expect("the A-leg INVITE lock");
            b2bua_advance_route(&call_id, &guard, state)
        };
        assert!(advance.dialed);
        let first = only_invite(&sequence.wire());
        carrier_sends(
            state,
            &call_id,
            SHARED_HOST,
            &first,
            challenge(&first, 401, &format!("d-{round}")),
        );
        let retry = only_invite(&sequence.wire());
        assert_eq!(digest_username(&retry).as_deref(), Some("alice-b"));
        assert!(
            Arc::strong_count(&held) > baseline,
            "the leg holds the account"
        );
        state.call_actors.remove_call(&call_id);
    }

    assert_eq!(state.call_actors.count(), 0, "a call was left behind");
    assert_eq!(
        Arc::strong_count(&held),
        baseline,
        "a leg's credentials outlived its call"
    );
}

/// A call siphon answered itself has no callee leg, so the account the script
/// set for it can only be meant for the one peer it has: a challenge to an
/// in-dialog request siphon sends that peer (a REFER moving the call away) is
/// answered with it. Once the call has a callee leg the script's account is that
/// leg's, and the caller is never handed it.
#[test]
fn a_call_without_a_callee_leg_answers_its_peer_with_the_scripts_account() {
    let dispatcher = super::test_dispatcher::test_dispatcher();
    let state = &dispatcher.state;
    let call_id = state.call_actors.create_call(Leg::new_a_leg(
        "answered-locally@192.0.2.10".to_string(),
        "caller-tag".to_string(),
        "z9hG4bK-answered-locally".to_string(),
        LegTransport {
            remote_addr: "192.0.2.10:5060".parse().expect("a literal address"),
            connection_id: ConnectionId::default(),
            transport: Transport::Udp,
            local_addr: None,
        },
    ));
    state
        .call_actors
        .get_call_mut(&call_id)
        .expect("the call exists")
        .outbound_credentials = Some(Arc::new(account("transfer-account")));

    let leg = state
        .call_actors
        .clone_leg(&call_id, true)
        .expect("the A-leg");
    let answer = crate::dispatcher::b2bua::dialog_leg_credentials(&call_id, true, &leg, state);
    assert_eq!(
        answer
            .as_ref()
            .map(|credentials| credentials.username.as_str()),
        Some("transfer-account"),
        "the only peer of a single-leg call was not answered with the script's account"
    );

    let mut callee = Leg::new_a_leg(
        "answered-locally@192.0.2.10".to_string(),
        "callee-tag".to_string(),
        "z9hG4bK-callee".to_string(),
        leg.transport.clone(),
    );
    callee.side = crate::b2bua::actor::LegSide::B;
    state
        .call_actors
        .get_call_mut(&call_id)
        .expect("the call exists")
        .b_legs
        .push(callee);
    let answer = crate::dispatcher::b2bua::dialog_leg_credentials(&call_id, true, &leg, state);
    assert!(
        answer.is_none(),
        "the caller was handed the account the script set for the callee leg"
    );
}
