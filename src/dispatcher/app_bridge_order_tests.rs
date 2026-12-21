//! An app client's call joined to another call by a controller's `bridge`
//! verb, in either order. The pair runs on an engine call-id siphon mints, so
//! the app's data-call association has to reach it from the dialogs the pair
//! speaks for: the anchor's offer is stamped with the anchor's dialog and the
//! peer's answer with the peer's, and the app may be either.
//!
//! The binding is made as the app-client session makes it, under the call's
//! SIP Call-ID with the app's From tag, before the call is answered.

use super::control_bridge_media_tests::{accepts, bridge_offer_to, caller_accepts, last};
use super::dial_bridge_test_harness::{
    answered_caller_tagged, bridging_dispatcher, caller_sends, command, controller_owning,
    eventually, wait_drained, Caller, CALLER,
};
use super::originate_test_harness::drain;
use crate::rtpengine::siphon_rtp::AppAssociation;
use crate::rtpengine::test_native_engine::{NativeCommand, NativeTestEngine};
use siphon_rtp_proto::AssociationSide;

const PEER: &str = "198.51.100.166:5060";
const ANCHOR_TAG: &str = "anchor-tag";
const PEER_TAG: &str = "peer-tag";
/// A phone call bound to an app that is neither party to the bridge.
const UNRELATED: &str = "unrelated-app@192.0.2.99";

/// Which party of the bridge is the app's call.
#[derive(Clone, Copy, Debug)]
enum App {
    Anchor,
    Peer,
    Neither,
}

/// What a formed and ended bridge showed the engine and the binding store.
struct Outcome {
    offer: NativeCommand,
    answer: NativeCommand,
    /// The phone calls whose binding ended, in order.
    released: Vec<String>,
    /// Whether the unrelated binding was still there at the end.
    unrelated_kept: bool,
}

fn binding(app_tag: &str) -> AppAssociation {
    AppAssociation {
        data_call_id: "data-1".into(),
        data_from_tag: "data-tag".into(),
        app_tag: app_tag.into(),
    }
}

/// Bridge an answered anchor to an answered peer with `app` bound, let both
/// accept, then hang the anchor up.
async fn bridge_and_end(app: App, label: &str) -> Outcome {
    let engine = NativeTestEngine::start().await;
    let dispatcher = bridging_dispatcher(&engine);
    let backend = dispatcher
        .state
        .rtpengine_set
        .clone()
        .expect("a media backend");
    let anchor_id = format!("app-order-{label}@192.0.2.10");
    let peer_id = format!("app-order-{label}-peer@198.51.100.166");
    let (notice, released) = flume::unbounded();
    let (bound, app_tag) = match app {
        App::Anchor => (anchor_id.as_str(), ANCHOR_TAG),
        App::Peer => (peer_id.as_str(), PEER_TAG),
        App::Neither => (UNRELATED, "unrelated-tag"),
    };
    backend
        .bind_app_call(bound, binding(app_tag), Some(notice))
        .expect("bound");

    let anchor = answered_caller_tagged(
        &dispatcher,
        &anchor_id,
        CALLER,
        "rtp_passthrough",
        101,
        ANCHOR_TAG,
    );
    let controller = controller_owning(label, dispatcher, &anchor, "anchor", "hangup");
    let peer: Caller = answered_caller_tagged(
        &controller.dispatcher,
        &peer_id,
        PEER,
        "rtp_passthrough",
        101,
        PEER_TAG,
    );
    controller.bus.register_channel(
        "peer",
        &controller.connection,
        &peer.internal_call_id,
        &peer.call_id,
        "hangup",
        std::collections::HashMap::new(),
    );
    let state = &controller.dispatcher.state;
    let udp = &controller.dispatcher.udp;
    drain(udp);

    let (reply, _) = command(
        &controller,
        "bridge",
        "anchor",
        serde_json::json!({ "with": "peer" }),
    )
    .await;
    assert_eq!(reply["status"], "ok", "{app:?}: {reply}");
    let to_peer = bridge_offer_to(udp, PEER).await;
    let offer = last(&engine, "offer");
    assert!(
        offer.call_id != anchor_id && offer.call_id != peer_id,
        "{app:?}: the pair runs on an engine call-id of its own"
    );
    accepts(state, PEER, &to_peer, "sip:15550100002@198.51.100.166");
    caller_accepts(state, udp, &anchor).await;
    let answer = last(&engine, "answer");
    assert_eq!(answer.call_id, offer.call_id, "{app:?}: the pair's answer");
    assert!(
        eventually(|| engine.held_count() == 1 && engine.holds(&offer.call_id)).await,
        "{app:?}: the pair replaced both legs' own engine calls"
    );
    let mut ended = Vec::new();
    while let Ok(call_id) = released.try_recv() {
        ended.push(call_id);
    }
    assert!(
        ended.is_empty(),
        "{app:?}: retiring the legs' own engine calls ended {ended:?}"
    );

    caller_sends(state, &anchor, "BYE", "2 BYE");
    assert!(eventually(|| engine.held_count() == 0).await, "{app:?}");
    if !matches!(app, App::Neither) {
        assert!(eventually(|| !released.is_empty()).await, "{app:?}");
    }
    while let Ok(call_id) = released.try_recv() {
        ended.push(call_id);
    }
    let unrelated_kept = backend.unbind_app_call(UNRELATED);
    wait_drained(state).await;
    Outcome {
        offer,
        answer,
        released: ended,
        unrelated_kept,
    }
}

fn data_call_side(command: &NativeCommand) -> Option<(String, AssociationSide)> {
    command
        .association
        .as_ref()
        .map(|association| (association.call_id.clone(), association.side))
}

#[tokio::test(flavor = "multi_thread")]
async fn an_app_call_anchoring_a_bridge_rides_its_data_call_both_ways() {
    let outcome = bridge_and_end(App::Anchor, "anchor").await;
    let near = Some(("data-1".to_string(), AssociationSide::Near));
    assert_eq!(
        data_call_side(&outcome.offer),
        near,
        "the app's media offered to the peer"
    );
    assert_eq!(
        data_call_side(&outcome.answer),
        near,
        "the peer's media answered to the app"
    );
    assert_eq!(outcome.released, vec!["app-order-anchor@192.0.2.10"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_app_call_bridged_as_the_peer_rides_its_data_call_both_ways() {
    let outcome = bridge_and_end(App::Peer, "peer").await;
    let far = Some(("data-1".to_string(), AssociationSide::Far));
    assert_eq!(
        data_call_side(&outcome.offer),
        far,
        "the other party's media offered to the app"
    );
    assert_eq!(
        data_call_side(&outcome.answer),
        far,
        "the app's media answered to the other party"
    );
    assert_eq!(outcome.released, vec!["app-order-peer-peer@198.51.100.166"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bridge_of_two_calls_no_app_rides_carries_no_association() {
    let outcome = bridge_and_end(App::Neither, "neither").await;
    assert_eq!(data_call_side(&outcome.offer), None);
    assert_eq!(data_call_side(&outcome.answer), None);
    assert!(outcome.released.is_empty(), "{:?}", outcome.released);
    assert!(
        outcome.unrelated_kept,
        "another app's binding is left as it was"
    );
}
