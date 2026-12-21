//! Which gateway group's settings a leg takes when several groups share one
//! carrier host, each configuring it differently.
//!
//! A leg routed through a group takes that group's listener, session
//! modification and server verification, never another group's on the same
//! host. A leg that names no group cannot say which it belongs to, so it takes
//! the safe answer for each: no group listener, session modification barred,
//! the strictest verification.
//!
//! Driven through the dispatcher's own B-leg dial and next-hop resolution on a
//! test dispatcher whose gateways are supplied as `state.gateway`.

use super::gateway_credentials_by_route_tests::{call_on, destination_at, fork, SHARED_HOST};
use super::*;
use crate::b2bua::leg_auth::LegAuth;
use crate::b2bua::session_modification::SessionModification;
use crate::gateway::{Algorithm, DispatcherGroup, DispatcherManager};

/// `trunk-a`'s listener toward [`SHARED_HOST`].
const LISTENER_A: &str = "192.0.2.10:15071";
/// `trunk-b`'s listener toward the same host.
const LISTENER_B: &str = "192.0.2.10:15072";

fn addr(text: &str) -> SocketAddr {
    text.parse().expect("a literal address")
}

/// `trunk-a` and `trunk-b` on [`SHARED_HOST`], each with its own account and
/// listener; `trunk-a` bars session modification and verifies servers,
/// `trunk-b` does neither.
fn shared_host() -> Arc<DispatcherManager> {
    let manager = DispatcherManager::new();
    for (name, username, listener, setting, verify_server) in [
        (
            "trunk-a",
            "alice-a",
            LISTENER_A,
            SessionModification::Barred,
            true,
        ),
        (
            "trunk-b",
            "alice-b",
            LISTENER_B,
            SessionModification::Allowed,
            false,
        ),
    ] {
        manager.add_group(
            DispatcherGroup::new(
                name.to_string(),
                Algorithm::Weighted,
                vec![destination_at(SHARED_HOST, Some(username))
                    .with_verify_server(Some(verify_server))],
            )
            .with_listener(Some(addr(listener)))
            .with_session_modification(setting),
        );
    }
    Arc::new(manager)
}

/// A caller's call on a node that listens on both groups' listeners.
fn call_on_shared_host() -> lcr_ring_timeout_tests::Sequence {
    let mut sequence = call_on(shared_host());
    let state = &mut sequence.dispatcher.state;
    state.listener_registry = crate::transport::ListenerRegistry::from_entries(vec![
        (Transport::Udp, state.local_addr, None),
        (Transport::Udp, addr(LISTENER_A), None),
        (Transport::Udp, addr(LISTENER_B), None),
    ]);
    sequence
}

fn top_via(message: &SipMessage) -> String {
    message
        .headers
        .get("Via")
        .expect("a Via")
        .split(',')
        .next()
        .expect("a value")
        .to_string()
}

/// The B-leg `invite` opened: its session modification and the listener it
/// keeps for its dialog.
fn leg_of(
    sequence: &lcr_ring_timeout_tests::Sequence,
    invite: &SipMessage,
) -> (Option<SessionModification>, Option<SocketAddr>) {
    let branch = lcr_ring_timeout_tests::top_via_branch(invite);
    let call = sequence
        .dispatcher
        .state
        .call_actors
        .get_call(&sequence.call_id)
        .expect("the call is up");
    let leg = call
        .b_legs
        .iter()
        .find(|leg| leg.branch == branch)
        .expect("the leg the INVITE opened");
    (leg.session_modification, leg.transport.local_addr)
}

/// Two legs of one call to the one host, one through each group: each leaves
/// from its own group's listener, keeps it for its dialog (so every request
/// siphon sends on it later, a re-INVITE included, leaves from it too), and
/// takes its own group's session modification.
#[tokio::test(flavor = "multi_thread")]
async fn legs_through_two_groups_on_one_host_each_take_their_own_groups_settings() {
    let sequence = call_on_shared_host();
    let legs = fork(
        &sequence,
        &[
            (SHARED_HOST, LegAuth::through_group("trunk-a")),
            (SHARED_HOST, LegAuth::through_group("trunk-b")),
        ],
    );
    assert_eq!(legs.len(), 2);
    for (invite, listener, setting) in [
        (&legs[0], LISTENER_A, SessionModification::Barred),
        (&legs[1], LISTENER_B, SessionModification::Allowed),
    ] {
        let via = top_via(invite);
        assert!(via.contains(listener), "leaves from {listener}: {via}");
        assert_eq!(
            leg_of(&sequence, invite),
            (Some(setting), Some(addr(listener))),
            "the leg through {listener}'s group"
        );
    }
}

/// A leg that names no group, to the host both share: it leaves the default
/// way, from no group's listener, and is barred from session modification as
/// one of the groups bars it.
#[tokio::test(flavor = "multi_thread")]
async fn a_leg_naming_no_group_on_a_shared_host_takes_the_safe_settings() {
    let sequence = call_on_shared_host();
    let legs = fork(&sequence, &[(SHARED_HOST, LegAuth::default())]);
    assert_eq!(legs.len(), 1);
    let via = top_via(&legs[0]);
    assert!(
        !via.contains(LISTENER_A) && !via.contains(LISTENER_B),
        "no group's listener: {via}"
    );
    assert_eq!(
        leg_of(&sequence, &legs[0]),
        (Some(SessionModification::Barred), None)
    );
}

/// Resolving the leg's next hop carries its own group's `verify_server`; with
/// no group, the strictest of the groups on the host.
#[tokio::test(flavor = "multi_thread")]
async fn a_legs_next_hop_resolves_with_its_own_groups_verification() {
    let manager = shared_host();
    let resolver = crate::dns::SipResolver::from_system().expect("a resolver");
    let uri = format!("sip:+15550100@{SHARED_HOST}");
    for (group, expected) in [
        (Some("trunk-a"), Some(true)),
        (Some("trunk-b"), Some(false)),
        (None, Some(true)),
    ] {
        let target = target::resolve_candidates_via_group(&uri, group, &resolver, Some(&manager))
            .into_iter()
            .next()
            .expect("the next hop resolves");
        assert_eq!(target.verify_server, expected, "through {group:?}");
        assert_eq!(target.address, addr(SHARED_HOST));
    }
}
