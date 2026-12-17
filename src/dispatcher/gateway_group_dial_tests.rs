//! A leg sent through the gateway group its placer names.
//!
//! A `dial` target, an `originate` or a transfer's new leg that names a
//! `gateway_group` goes to a member of that group, while the URI it dials stays
//! its Request-URI, and answers a challenge with that group's account alone,
//! even where two groups share one carrier host with different accounts. A
//! group that is not configured, or that has no member up, is refused rather
//! than falling back to the URI's host; in a dial with other targets that can
//! ring, a target whose group has no member is skipped instead.
//!
//! Driven through the dispatcher's own dial, originate and transfer paths on a
//! test dispatcher whose gateways are supplied as `state.gateway`.

use super::control_dial_branch_events_tests::{park_with_gateway, Parked};
use super::gateway_credentials_by_route_tests::{
    challenge, destination_at, digest_username, originate_challenged, originate_dispatcher,
    originate_to, sent_invite, two_accounts, OWN_HOST, SHARED_HOST,
};
use super::*;
use crate::b2bua::leg_auth::LegAuth;
use crate::gateway::group_member::GroupMemberRefusal;
use crate::gateway::{Algorithm, DispatcherGroup, DispatcherManager};

/// The URI a target dials: a number at the carrier's domain, which resolves
/// nowhere, so only a group member can take the leg.
const NUMBER_AT_CARRIER: &str = "sip:+15550100077@carrier.example";
/// The member of `trunk-down`, marked down.
const DOWN_HOST: &str = "203.0.113.30:5060";

/// [`two_accounts`] (`trunk-a`/`trunk-b` on [`SHARED_HOST`] as `alice-a` and
/// `alice-b`, `trunk-c` on [`OWN_HOST`] as `alice-c`) plus `trunk-down`, whose
/// one member is down.
fn gateways_with_one_down() -> Arc<DispatcherManager> {
    let manager = two_accounts();
    manager.add_group(DispatcherGroup::new(
        "trunk-down".to_string(),
        Algorithm::Weighted,
        vec![destination_at(DOWN_HOST, Some("alice-down"))],
    ));
    manager
        .get_group("trunk-down")
        .expect("the group was just added")
        .mark_down(&format!("sip:{DOWN_HOST}"));
    manager
}

fn through(uri: &str, group: &str) -> DialTarget {
    DialTarget {
        uri: uri.to_string(),
        gateway_group: Some(group.to_string()),
        ..Default::default()
    }
}

fn request_uri(message: &SipMessage) -> String {
    match &message.start_line {
        StartLine::Request(request) => request.request_uri.to_string(),
        StartLine::Response(_) => panic!("a request"),
    }
}

/// A target through `trunk-b` goes to `trunk-b`'s member with its own URI as
/// the Request-URI, and answers the shared host's 407 as `alice-b`.
fn dial_through_trunk_b_answers_as_its_account(parked: &Parked, parallel: bool) {
    let dialled = parked
        .dial_targets(vec![through(NUMBER_AT_CARRIER, "trunk-b")], parallel)
        .expect("the dial runs");
    assert!(dialled);
    let invites = parked.invites();
    assert_eq!(invites.len(), 1, "one INVITE: {invites:?}");
    let (destination, invite) = &invites[0];
    assert_eq!(
        destination, SHARED_HOST,
        "the group's member is the next hop"
    );
    assert_eq!(request_uri(invite), NUMBER_AT_CARRIER);

    parked.sends(SHARED_HOST, invite, challenge(invite, 407, "g-1"));
    let retries = parked.invites();
    assert_eq!(retries.len(), 1, "one credentialed retry: {retries:?}");
    assert_eq!(digest_username(&retries[0].1).as_deref(), Some("alice-b"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sequential_target_through_a_group_answers_as_that_groups_account() {
    let parked = park_with_gateway("group-sequential@192.0.2.10", Some(two_accounts()));
    dial_through_trunk_b_answers_as_its_account(&parked, false);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_parallel_target_through_a_group_answers_as_that_groups_account() {
    let parked = park_with_gateway("group-parallel@192.0.2.10", Some(two_accounts()));
    dial_through_trunk_b_answers_as_its_account(&parked, true);
}

/// A group that is not configured refuses the dial, naming it, and nothing is
/// sent: the leg never falls back to the URI's host.
#[tokio::test(flavor = "multi_thread")]
async fn a_target_through_an_unknown_group_refuses_the_dial() {
    let parked = park_with_gateway("group-unknown@192.0.2.10", Some(two_accounts()));
    for parallel in [false, true] {
        let refused = parked.dial_targets(
            vec![
                through(NUMBER_AT_CARRIER, "trunk-z"),
                through(NUMBER_AT_CARRIER, "trunk-c"),
            ],
            parallel,
        );
        assert!(
            matches!(
                &refused,
                Err(DialError::GatewayGroup(GroupMemberRefusal::Unknown(group))) if group == "trunk-z"
            ),
            "{refused:?}"
        );
        assert!(parked.invites().is_empty(), "nothing was sent");
    }
}

/// A dial none of whose targets could ring now, each naming a group with no
/// member up, is refused `unavailable`, naming the group.
#[tokio::test(flavor = "multi_thread")]
async fn a_dial_whose_every_group_is_down_is_refused_unavailable() {
    let parked = park_with_gateway("group-down@192.0.2.10", Some(gateways_with_one_down()));
    for parallel in [false, true] {
        let refused = parked.dial_targets(vec![through(NUMBER_AT_CARRIER, "trunk-down")], parallel);
        assert!(
            matches!(
                &refused,
                Err(DialError::GatewayGroup(GroupMemberRefusal::Unavailable(group)))
                    if group == "trunk-down"
            ),
            "{refused:?}"
        );
        assert!(parked.invites().is_empty(), "nothing was sent");
    }
}

/// With no gateways configured at all, a named group is unknown.
#[tokio::test(flavor = "multi_thread")]
async fn a_group_with_no_gateways_configured_is_unknown() {
    let parked = park_with_gateway("group-no-gateways@192.0.2.10", None);
    let refused = parked.dial_targets(vec![through(NUMBER_AT_CARRIER, "trunk-b")], false);
    assert!(
        matches!(
            &refused,
            Err(DialError::GatewayGroup(GroupMemberRefusal::Unknown(group))) if group == "trunk-b"
        ),
        "{refused:?}"
    );
    assert!(parked.invites().is_empty());
}

/// In a sequential dial a target whose group has no member up is skipped, as
/// an LCR carrier with none is, and the next target is tried at once.
#[tokio::test(flavor = "multi_thread")]
async fn a_sequential_target_whose_group_is_down_is_skipped() {
    let parked = park_with_gateway(
        "group-skip-sequential@192.0.2.10",
        Some(gateways_with_one_down()),
    );
    parked
        .dial_targets(
            vec![
                through(NUMBER_AT_CARRIER, "trunk-down"),
                through(NUMBER_AT_CARRIER, "trunk-c"),
            ],
            false,
        )
        .expect("the dial runs");
    let invites = parked.invites();
    assert_eq!(invites.len(), 1, "{invites:?}");
    assert_eq!(invites[0].0, OWN_HOST, "the next target was tried");
}

/// In a parallel dial the branch whose group has no member up is not sent; the
/// others ring.
#[tokio::test(flavor = "multi_thread")]
async fn a_parallel_branch_whose_group_is_down_is_not_sent() {
    let parked = park_with_gateway(
        "group-skip-parallel@192.0.2.10",
        Some(gateways_with_one_down()),
    );
    parked
        .dial_targets(
            vec![
                through(NUMBER_AT_CARRIER, "trunk-down"),
                through(NUMBER_AT_CARRIER, "trunk-c"),
            ],
            true,
        )
        .expect("the dial runs");
    let destinations: Vec<String> = parked
        .invites()
        .into_iter()
        .map(|(destination, _)| destination)
        .collect();
    assert_eq!(destinations, [OWN_HOST]);
}

// ---------------------------------------------------------------------------
// A call siphon places
// ---------------------------------------------------------------------------

fn originate_through(group: &str) -> OriginateRoute {
    OriginateRoute {
        auth: LegAuth::through_group(group),
        ..OriginateRoute::default()
    }
}

/// A call placed through `trunk-b` to a number at the carrier's domain goes to
/// `trunk-b`'s member and answers its 407 as `alice-b`.
#[tokio::test(flavor = "multi_thread")]
async fn an_originate_through_a_group_goes_to_its_member_and_answers_as_its_account() {
    let dispatcher = originate_dispatcher(two_accounts());
    let prepared = prepare_originate_routed(
        &dispatcher.state,
        originate_to("carrier.example"),
        &originate_through("trunk-b"),
    )
    .expect("the originate stages");
    assert_eq!(prepared.destination.to_string(), SHARED_HOST);
    assert_eq!(
        request_uri(&prepared.invite),
        "sip:+15550100042@carrier.example"
    );

    let sent = originate_challenged(&dispatcher, &prepared, SHARED_HOST);
    let retry = sent_invite(&sent).expect("a credentialed retry");
    assert_eq!(digest_username(retry).as_deref(), Some("alice-b"));
}

/// An originate through a group that is not configured is unroutable
/// (`not_found`), one through a group with no member up unavailable; neither
/// stages a call.
#[tokio::test(flavor = "multi_thread")]
async fn an_originate_through_an_unknown_or_down_group_is_refused() {
    let dispatcher = originate_dispatcher(gateways_with_one_down());
    let unknown = prepare_originate_routed(
        &dispatcher.state,
        originate_to("carrier.example"),
        &originate_through("trunk-z"),
    );
    assert!(
        matches!(&unknown, Err(OriginateError::Unroutable(detail)) if detail.contains("trunk-z")),
        "{:?}",
        unknown.err()
    );
    let down = prepare_originate_routed(
        &dispatcher.state,
        originate_to("carrier.example"),
        &originate_through("trunk-down"),
    );
    assert!(
        matches!(&down, Err(OriginateError::Unavailable(detail)) if detail.contains("trunk-down")),
        "{:?}",
        down.err()
    );
    assert_eq!(dispatcher.state.call_actors.count(), 0);
}

// ---------------------------------------------------------------------------
// A transfer's new leg
// ---------------------------------------------------------------------------

use super::dialog_state_events_tests::{wire, Sent};
use super::dialog_state_transfer_tests::{establish, respond, Established};
use super::gateway_credentials_by_route_tests::challenge_value;
use super::lcr_ring_timeout_tests::carrier_response;
use super::transfer_route_tests::{accept_held, accept_refer, hold_refer, replace_callee};
use crate::script::api::call::ReferMode;

/// One way a transfer's new leg is placed: the INVITE it sends.
type Place = fn(&Established, &ReplacementDial, Option<&str>) -> Sent;

/// `replace_peer` and a siphon-terminated `accept_refer` naming `trunk-b` send
/// the new leg to `trunk-b`'s member, keep the target as its Request-URI, and
/// answer its 407 as `alice-b`.
#[tokio::test(flavor = "multi_thread")]
async fn a_transfer_through_a_group_goes_to_its_member_and_answers_as_its_account() {
    let places: [(&str, u32, Place); 2] = [
        ("replace_peer", 61000, replace_callee),
        ("accept_refer", 61020, accept_refer),
    ];
    for (verb, prefix, place) in places {
        let mut call = establish(prefix, "terminate");
        call.dispatcher.state.gateway = Some(two_accounts());
        let dial = ReplacementDial {
            gateway_group: Some("trunk-b".to_string()),
            ..Default::default()
        };
        let sent = place(&call, &dial, None);
        assert_eq!(sent.destination, SHARED_HOST, "{verb}");
        assert_eq!(request_uri(&sent.message), call.c_uri(), "{verb}");

        let mut response = carrier_response(&sent.message, 407, "Proxy Authentication Required");
        response
            .headers
            .set("Proxy-Authenticate", challenge_value("t-1"));
        respond(
            &call.dispatcher,
            &call.call_id(),
            SHARED_HOST,
            &sent.message,
            response,
        );
        let retry = wire(&call.dispatcher)
            .into_iter()
            .map(|sent| sent.message)
            .find(|message| message.method() == Some(&Method::Invite))
            .unwrap_or_else(|| panic!("{verb}: a credentialed retry"));
        assert_eq!(
            digest_username(&retry).as_deref(),
            Some("alice-b"),
            "{verb}"
        );
    }
}

/// A transfer through a group that is not configured, or that has no member
/// up, is refused with the code naming why, and nothing is sent.
#[tokio::test(flavor = "multi_thread")]
async fn a_transfer_through_an_unknown_or_down_group_is_refused() {
    for (group, code) in [("trunk-z", "not_found"), ("trunk-down", "unavailable")] {
        let dial = ReplacementDial {
            gateway_group: Some(group.to_string()),
            ..Default::default()
        };

        let mut call = establish(if code == "not_found" { 61100 } else { 61140 }, "terminate");
        call.dispatcher.state.gateway = Some(gateways_with_one_down());
        let _ = wire(&call.dispatcher);
        let refused = tokio::task::block_in_place(|| {
            b2bua_replace_peer_with_state(
                &call.dispatcher.state,
                &call.a_call_id,
                &call.c_uri(),
                None,
                false,
                None,
                None,
                30,
                &dial,
            )
        });
        let error = refused.expect_err("replace_peer refuses the group");
        assert_eq!(error.code(), code, "replace_peer through {group}");
        assert!(error.to_string().contains(group), "{error}");
        assert!(
            wire(&call.dispatcher).is_empty(),
            "replace_peer sent nothing"
        );

        let mut call = establish(if code == "not_found" { 61120 } else { 61160 }, "terminate");
        call.dispatcher.state.gateway = Some(gateways_with_one_down());
        hold_refer(&call);
        let refused = accept_held(&call, Some(ReferMode::Terminate), None, &dial);
        assert!(
            matches!(
                &refused,
                Err(AcceptReferRefusal::GatewayGroup(refusal)) if refusal.group() == group
            ),
            "accept_refer through {group}: {refused:?}"
        );
        assert!(
            wire(&call.dispatcher).is_empty(),
            "accept_refer sent nothing"
        );
    }
}

// ---------------------------------------------------------------------------
// A controller's originate, from the frame an SDK sends
// ---------------------------------------------------------------------------

use super::control_originate_tests::{controller_on, originate};

fn controller_originate_args(channel: &str) -> serde_json::Value {
    serde_json::json!({
        "channel": channel,
        "to": "sip:+15550100042@carrier.example",
        "sdp": "v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 40000 RTP/AVP 0\r\n",
    })
}

/// A controller's `originate` with `gateway_group` goes to that group's member
/// and answers its 407 as that group's account.
#[tokio::test(flavor = "multi_thread")]
async fn a_controller_originate_through_a_group_answers_as_its_account() {
    let controller = controller_on("dialer-gateway-group", originate_dispatcher(two_accounts()));
    let mut args = controller_originate_args("gg-1");
    args["gateway_group"] = serde_json::json!("trunk-b");
    let reply = originate(&controller, args).await;
    assert_eq!(reply["status"], "ok", "{reply}");
    let call_id = reply["result"]["call_id"]
        .as_str()
        .expect("the call id")
        .to_string();

    let sent = super::session_timer_tests::wire(&controller.dispatcher);
    let (destination, invite) = sent
        .iter()
        .find(|(_, message)| message.method() == Some(&Method::Invite))
        .expect("the INVITE went out");
    assert_eq!(destination.to_string(), SHARED_HOST);
    assert_eq!(request_uri(invite), "sip:+15550100042@carrier.example");

    let mut response = build_response(invite, 407, "Proxy Authentication Required", None, &[]);
    response
        .headers
        .set("Proxy-Authenticate", challenge_value("c-1"));
    handle_originated_call_response(
        &call_id,
        &response,
        407,
        SHARED_HOST.parse().expect("a literal address"),
        &controller.dispatcher.state,
    );
    let sent = super::session_timer_tests::wire(&controller.dispatcher);
    let retry = sent_invite(&sent).expect("a credentialed retry");
    assert_eq!(digest_username(retry).as_deref(), Some("alice-b"));
}

/// A controller's `originate` refuses a group on `aor`, beside `next_hop`, one
/// that is not configured (`not_found`) and one with no member up
/// (`unavailable`), and places nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_controller_originate_refuses_a_group_it_cannot_use() {
    let controller = controller_on(
        "dialer-gateway-group-refusals",
        originate_dispatcher(gateways_with_one_down()),
    );
    let mut on_aor = serde_json::json!({
        "channel": "gg-aor",
        "aor": "sip:3207@siphon.example.com",
        "media": true,
        "gateway_group": "trunk-b",
    });
    let mut beside_next_hop = controller_originate_args("gg-next-hop");
    beside_next_hop["gateway_group"] = serde_json::json!("trunk-b");
    beside_next_hop["next_hop"] = serde_json::json!("sip:198.51.100.9");
    let mut unknown = controller_originate_args("gg-unknown");
    unknown["gateway_group"] = serde_json::json!("trunk-z");
    let mut down = controller_originate_args("gg-down");
    down["gateway_group"] = serde_json::json!("trunk-down");
    on_aor["gateway_group"] = serde_json::json!("trunk-b");
    for (args, code, named) in [
        (on_aor, "bad_request", "gateway_group"),
        (beside_next_hop, "bad_request", "gateway_group"),
        (unknown, "not_found", "trunk-z"),
        (down, "unavailable", "trunk-down"),
    ] {
        let reply = originate(&controller, args.clone()).await;
        assert_eq!(reply["status"], "error", "{args}: {reply}");
        assert_eq!(reply["error"]["code"], code, "{args}: {reply}");
        let message = reply["error"]["message"].as_str().unwrap_or_default();
        assert!(message.contains(named), "{args}: {message}");
    }
    assert_eq!(controller.dispatcher.state.call_actors.count(), 0);
    assert!(super::session_timer_tests::wire(&controller.dispatcher).is_empty());
}
