//! Digest credentials a controller gives one leg.
//!
//! A leg given `credentials` of its own answers its challenges with them, ahead
//! of the gateway destination it goes to (even one holding other credentials
//! for the same host) and of any the script set on the call, and keeps them for
//! the challenges of its dialog. A `realm` on them limits them to challenges
//! naming that realm: a challenge naming another is not answered, and the leg
//! ends `unauthorized`. The password is in no log line.
//!
//! Driven through the dispatcher's own dial, originate, transfer and in-dialog
//! paths on a test dispatcher whose gateways are supplied as `state.gateway`.

use super::control_dial_branch_events_tests::{named, park_with_gateway, text, Parked};
use super::gateway_credentials_by_route_tests::{
    challenge, challenge_value, digest_username, originate_challenged, originate_dispatcher,
    originate_to, sent_invite, two_accounts, OWN_HOST, SHARED_HOST,
};
use super::*;
use crate::auth::{StoredCredentials, StoredSecret};
use crate::b2bua::leg_auth::{CredentialSource, LegAuth, LegCredentials};
use crate::log_capture::LogBuffer;

/// The realm [`challenge_value`] challenges with.
const REALM: &str = "carrier.example";
/// The password every leg account here holds: found in no log line.
const LEG_PASSWORD: &str = "leg-account-password";

fn leg_account(username: &str, realm: Option<&str>) -> Arc<LegCredentials> {
    Arc::new(LegCredentials {
        credentials: Arc::new(StoredCredentials {
            username: username.to_string(),
            secret: StoredSecret::Password(LEG_PASSWORD.to_string()),
        }),
        realm: realm.map(str::to_string),
        source: CredentialSource::Leg,
    })
}

/// A target dialled to `address`, carrying `credentials` of its own.
fn target_to(address: &str, credentials: Option<Arc<LegCredentials>>) -> DialTarget {
    DialTarget {
        uri: format!("sip:+15550100077@{address}"),
        credentials,
        ..Default::default()
    }
}

/// Dial one target to `trunk-c`'s host (whose gateway account is `alice-c`),
/// challenge it, and return the credentialed retries that went out.
fn dial_challenged(parked: &Parked, target: DialTarget, parallel: bool) -> Vec<SipMessage> {
    parked
        .dial_targets(vec![target], parallel)
        .expect("the dial runs");
    let invites = parked.invites();
    assert_eq!(invites.len(), 1, "one INVITE: {invites:?}");
    let (destination, invite) = &invites[0];
    assert_eq!(destination, OWN_HOST);
    parked.sends(OWN_HOST, invite, challenge(invite, 407, "l-1"));
    parked
        .invites()
        .into_iter()
        .map(|(_, invite)| invite)
        .collect()
}

// ---------------------------------------------------------------------------
// A dialled branch
// ---------------------------------------------------------------------------

/// A branch with credentials of its own answers its 407 with them, not with the
/// account the gateway at the same host holds.
#[tokio::test(flavor = "multi_thread")]
async fn a_dial_target_answers_with_its_own_credentials_over_the_gateways() {
    for parallel in [false, true] {
        let parked = park_with_gateway(
            &format!("leg-own-{parallel}@192.0.2.10"),
            Some(two_accounts()),
        );
        let retries = dial_challenged(
            &parked,
            target_to(OWN_HOST, Some(leg_account("org-7", None))),
            parallel,
        );
        assert_eq!(retries.len(), 1, "parallel={parallel}: {retries:?}");
        assert_eq!(
            digest_username(&retries[0]).as_deref(),
            Some("org-7"),
            "parallel={parallel}"
        );
    }
}

/// Positive control: the same branch without credentials of its own answers
/// with the gateway's account.
#[tokio::test(flavor = "multi_thread")]
async fn a_dial_target_without_its_own_credentials_answers_with_the_gateways() {
    for parallel in [false, true] {
        let parked = park_with_gateway(
            &format!("leg-gateway-{parallel}@192.0.2.10"),
            Some(two_accounts()),
        );
        let retries = dial_challenged(&parked, target_to(OWN_HOST, None), parallel);
        assert_eq!(retries.len(), 1, "parallel={parallel}");
        assert_eq!(digest_username(&retries[0]).as_deref(), Some("alice-c"));
    }
}

/// Credentials of its own answer on a host two groups share with different
/// accounts, where the gateway lookup answers with neither.
#[tokio::test(flavor = "multi_thread")]
async fn a_dial_target_answers_with_its_own_credentials_on_an_ambiguous_host() {
    let parked = park_with_gateway("leg-ambiguous@192.0.2.10", Some(two_accounts()));
    parked
        .dial_targets(
            vec![target_to(SHARED_HOST, Some(leg_account("org-7", None)))],
            false,
        )
        .expect("the dial runs");
    let invites = parked.invites();
    let invite = invites[0].1.clone();
    parked.sends(SHARED_HOST, &invite, challenge(&invite, 401, "l-2"));
    let retries = parked.invites();
    assert_eq!(retries.len(), 1, "{retries:?}");
    assert_eq!(digest_username(&retries[0].1).as_deref(), Some("org-7"));
}

/// A branch's own credentials outrank the account the script set on the call.
#[tokio::test(flavor = "multi_thread")]
async fn a_dial_targets_own_credentials_outrank_the_scripts() {
    let parked = park_with_gateway("leg-over-script@192.0.2.10", Some(two_accounts()));
    parked
        .dispatcher
        .state
        .call_actors
        .get_call_mut(&parked.call_id)
        .expect("the call exists")
        .outbound_credentials = Some(Arc::new(StoredCredentials {
        username: "script-account".to_string(),
        secret: StoredSecret::Password("script-password".to_string()),
    }));
    let retries = dial_challenged(
        &parked,
        target_to(OWN_HOST, Some(leg_account("org-7", None))),
        false,
    );
    assert_eq!(digest_username(&retries[0]).as_deref(), Some("org-7"));
}

/// Credentials bound to the challenge's realm answer it; bound to another,
/// they do not, and the branch ends `unauthorized` with the challenge's code.
#[tokio::test(flavor = "multi_thread")]
async fn a_dial_targets_realm_decides_whether_its_challenge_is_answered() {
    let parked = park_with_gateway("leg-realm-match@192.0.2.10", Some(two_accounts()));
    let retries = dial_challenged(
        &parked,
        target_to(OWN_HOST, Some(leg_account("org-7", Some(REALM)))),
        false,
    );
    assert_eq!(digest_username(&retries[0]).as_deref(), Some("org-7"));

    for parallel in [false, true] {
        let parked = park_with_gateway(
            &format!("leg-realm-other-{parallel}@192.0.2.10"),
            Some(two_accounts()),
        );
        let retries = dial_challenged(
            &parked,
            target_to(
                OWN_HOST,
                Some(leg_account("org-7", Some("elsewhere.example"))),
            ),
            parallel,
        );
        assert!(
            retries.is_empty(),
            "parallel={parallel}: a challenge for another realm was answered: {retries:?}"
        );
        let events = parked.events();
        let failed = named(&events, "DialBranchFailed");
        assert_eq!(failed.len(), 1, "parallel={parallel}: {events:?}");
        assert_eq!(text(failed[0], "cause"), "unauthorized");
        assert_eq!(failed[0]["code"], 407);
    }
}

/// Across a challenged, answered dial nothing logged at any level carries the
/// leg's password.
#[tokio::test(flavor = "multi_thread")]
async fn a_legs_password_is_in_no_log_line() {
    let log = LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .with_writer(log.clone())
        .finish();
    let parked = park_with_gateway("leg-no-log@192.0.2.10", Some(two_accounts()));
    let retries = tracing::subscriber::with_default(subscriber, || {
        dial_challenged(
            &parked,
            target_to(OWN_HOST, Some(leg_account("org-7", Some(REALM)))),
            false,
        )
    });
    assert_eq!(digest_username(&retries[0]).as_deref(), Some("org-7"));
    let rendered = log.rendered();
    assert!(
        rendered.contains("org-7") || rendered.contains("retrying with credentials"),
        "the capture saw the dial: {rendered}"
    );
    assert!(!rendered.contains(LEG_PASSWORD), "{rendered}");
}

// ---------------------------------------------------------------------------
// A call siphon places
// ---------------------------------------------------------------------------

fn originate_with(credentials: Arc<LegCredentials>) -> OriginateRoute {
    OriginateRoute {
        auth: LegAuth {
            gateway_group: None,
            credentials: Some(credentials),
        },
        ..OriginateRoute::default()
    }
}

/// An originate with credentials of its own answers its 407 with them, over the
/// gateway account at the same host; one bound to another realm does not.
#[tokio::test(flavor = "multi_thread")]
async fn an_originate_answers_with_its_own_credentials_within_their_realm() {
    let dispatcher = originate_dispatcher(two_accounts());
    let prepared = prepare_originate_routed(
        &dispatcher.state,
        originate_to(OWN_HOST),
        &originate_with(leg_account("org-7", Some(REALM))),
    )
    .expect("the originate stages");
    let sent = originate_challenged(&dispatcher, &prepared, OWN_HOST);
    let retry = sent_invite(&sent).expect("a credentialed retry");
    assert_eq!(digest_username(retry).as_deref(), Some("org-7"));

    let dispatcher = originate_dispatcher(two_accounts());
    let prepared = prepare_originate_routed(
        &dispatcher.state,
        originate_to(OWN_HOST),
        &originate_with(leg_account("org-7", Some("elsewhere.example"))),
    )
    .expect("the originate stages");
    let sent = originate_challenged(&dispatcher, &prepared, OWN_HOST);
    assert!(
        sent_invite(&sent).is_none(),
        "an originate answered a challenge for another realm"
    );
}

// ---------------------------------------------------------------------------
// A transfer's new leg
// ---------------------------------------------------------------------------

use super::dialog_state_events_tests::wire as transfer_wire;
use super::dialog_state_transfer_tests::{establish, respond, Established};
use super::lcr_ring_timeout_tests::carrier_response;
use super::transfer_route_tests::{accept_refer, replace_callee};

/// One way a transfer's new leg is placed: the INVITE it sends.
type Place =
    fn(&Established, &ReplacementDial, Option<&str>) -> super::dialog_state_events_tests::Sent;

/// `replace_peer` and a siphon-terminated `accept_refer` given credentials
/// answer the new leg's 407 with them, over the gateway account the target's
/// host holds.
#[tokio::test(flavor = "multi_thread")]
async fn a_transfer_answers_with_the_new_legs_own_credentials() {
    let places: [(&str, u32, Place); 2] = [
        ("replace_peer", 62000, replace_callee),
        ("accept_refer", 62020, accept_refer),
    ];
    for (verb, prefix, place) in places {
        let mut call = establish(prefix, "terminate");
        call.dispatcher.state.gateway = Some(two_accounts());
        let dial = ReplacementDial {
            credentials: Some(leg_account("org-7", None)),
            ..Default::default()
        };
        let sent = place(&call, &dial, None);
        let mut response = carrier_response(&sent.message, 407, "Proxy Authentication Required");
        response
            .headers
            .set("Proxy-Authenticate", challenge_value("t-1"));
        let destination = sent.destination.clone();
        respond(
            &call.dispatcher,
            &call.call_id(),
            &destination,
            &sent.message,
            response,
        );
        let retry = transfer_wire(&call.dispatcher)
            .into_iter()
            .map(|sent| sent.message)
            .find(|message| message.method() == Some(&Method::Invite))
            .unwrap_or_else(|| panic!("{verb}: a credentialed retry"));
        assert_eq!(digest_username(&retry).as_deref(), Some("org-7"), "{verb}");
    }
}

// ---------------------------------------------------------------------------
// The leg's dialog
// ---------------------------------------------------------------------------

use super::sdp_strip_tests::CALLEE;
use super::session_timer_tests::{
    call_with_refresh_out, callee_answers_reinvite, requests, timer_dispatcher,
};

/// A refresh of the callee's dialog challenged by the callee is answered with
/// the leg's own credentials within their realm, and not at all outside it.
#[tokio::test(flavor = "multi_thread")]
async fn a_legs_own_credentials_answer_its_dialogs_challenges_within_their_realm() {
    for (realm, answered) in [(REALM, true), ("elsewhere.example", false)] {
        let dispatcher = timer_dispatcher(Some("session_expires: 90\n"));
        let (call_id, refresh) = call_with_refresh_out(&dispatcher);
        dispatcher
            .state
            .call_actors
            .get_call_mut(&call_id)
            .expect("the call exists")
            .winning_b_leg_mut()
            .expect("the callee's leg")
            .credentials = Some(leg_account("org-7", Some(realm)));

        let value = challenge_value("d-1");
        let sent = callee_answers_reinvite(
            &dispatcher,
            &call_id,
            &refresh,
            401,
            &[("WWW-Authenticate", value.as_str())],
            "",
        );
        let retries = requests(&sent, CALLEE, Method::Invite);
        if answered {
            assert_eq!(retries.len(), 1, "the refresh was not answered");
            assert_eq!(digest_username(&retries[0]).as_deref(), Some("org-7"));
        } else {
            assert!(
                retries.is_empty(),
                "a dialog challenge for another realm was answered: {retries:?}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Leak
// ---------------------------------------------------------------------------

/// A leg's own credentials live and die with its call.
#[tokio::test(flavor = "multi_thread")]
async fn a_legs_own_credentials_drain_with_their_call() {
    let held = leg_account("org-7", None);
    let baseline = Arc::strong_count(&held);
    for round in 0..3 {
        let parked = park_with_gateway(
            &format!("leg-drain-{round}@192.0.2.10"),
            Some(two_accounts()),
        );
        let retries = dial_challenged(&parked, target_to(OWN_HOST, Some(Arc::clone(&held))), false);
        assert_eq!(digest_username(&retries[0]).as_deref(), Some("org-7"));
        assert!(Arc::strong_count(&held) > baseline, "the leg holds them");
        parked
            .dispatcher
            .state
            .call_actors
            .remove_call(&parked.call_id);
        assert_eq!(parked.dispatcher.state.call_actors.count(), 0);
    }
    assert_eq!(
        Arc::strong_count(&held),
        baseline,
        "a leg's credentials outlived its call"
    );
}

// ---------------------------------------------------------------------------
// A controller's originate, from the frame an SDK sends
// ---------------------------------------------------------------------------

use super::control_originate_tests::{controller_on, originate};

fn controller_originate_args(channel: &str, credentials: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "channel": channel,
        "to": format!("sip:+15550100042@{OWN_HOST}"),
        "sdp": "v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 40000 RTP/AVP 0\r\n",
        "credentials": credentials,
    })
}

/// A controller's `originate` with `credentials` answers its 407 with them over
/// the gateway's account, and its reply does not echo the password.
#[tokio::test(flavor = "multi_thread")]
async fn a_controller_originate_answers_with_the_credentials_it_names() {
    let controller = controller_on(
        "dialer-leg-credentials",
        originate_dispatcher(two_accounts()),
    );
    let args = controller_originate_args(
        "lc-1",
        serde_json::json!({"username": "org-7", "password": LEG_PASSWORD, "realm": REALM}),
    );
    let reply = originate(&controller, args).await;
    assert_eq!(reply["status"], "ok", "{reply}");
    assert!(!reply.to_string().contains(LEG_PASSWORD), "{reply}");
    let call_id = reply["result"]["call_id"]
        .as_str()
        .expect("the call id")
        .to_string();

    let sent = super::session_timer_tests::wire(&controller.dispatcher);
    let (destination, invite) = sent
        .iter()
        .find(|(_, message)| message.method() == Some(&Method::Invite))
        .expect("the INVITE went out");
    assert_eq!(destination.to_string(), OWN_HOST);
    let mut response = build_response(invite, 407, "Proxy Authentication Required", None, &[]);
    response
        .headers
        .set("Proxy-Authenticate", challenge_value("f-1"));
    handle_originated_call_response(
        &call_id,
        &response,
        407,
        OWN_HOST.parse().expect("a literal address"),
        &controller.dispatcher.state,
    );
    let sent = super::session_timer_tests::wire(&controller.dispatcher);
    let retry = sent_invite(&sent).expect("a credentialed retry");
    assert_eq!(digest_username(retry).as_deref(), Some("org-7"));
}

/// A controller's `originate` refuses credentials on `aor` and malformed ones,
/// naming the field and never the password, and places nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_controller_originate_refuses_credentials_it_cannot_use() {
    let controller = controller_on(
        "dialer-leg-credentials-refusals",
        originate_dispatcher(two_accounts()),
    );
    let on_aor = serde_json::json!({
        "channel": "lc-aor",
        "aor": "sip:3207@siphon.example.com",
        "media": true,
        "credentials": {"username": "org-7", "password": LEG_PASSWORD},
    });
    let no_username =
        controller_originate_args("lc-no-user", serde_json::json!({"password": LEG_PASSWORD}));
    let empty_password = controller_originate_args(
        "lc-empty",
        serde_json::json!({"username": "org-7", "password": ""}),
    );
    let as_string = controller_originate_args("lc-string", serde_json::json!(LEG_PASSWORD));
    for (args, named) in [
        (on_aor, "credentials"),
        (no_username, "credentials.username"),
        (empty_password, "credentials.password"),
        (as_string, "credentials"),
    ] {
        let reply = originate(&controller, args.clone()).await;
        assert_eq!(reply["status"], "error", "{args}: {reply}");
        assert_eq!(reply["error"]["code"], "bad_request", "{args}: {reply}");
        let message = reply["error"]["message"].as_str().unwrap_or_default();
        assert!(message.contains(named), "{args}: {message}");
        assert!(!reply.to_string().contains(LEG_PASSWORD), "{reply}");
    }
    assert_eq!(controller.dispatcher.state.call_actors.count(), 0);
}
