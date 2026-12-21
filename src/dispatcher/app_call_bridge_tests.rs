//! An app client's call that a controller answered first, then `dial`led with
//! `on_answer: "bridge"`: the engine calls siphon mints for the dial carry the
//! app's data-call association, the binding outlives the caller's own engine
//! call when the pair replaces it, and it ends with the pair.
//!
//! The binding is made as the app-client session makes it, under the call's
//! SIP Call-ID with the app's From tag, before the INVITE reaches siphon.

use super::dial_bridge_test_harness::{
    answered_caller, bridging_dispatcher, caller_sends, controller_owning, dial, events_through,
    eventually, in_dialog_response, invite_to, reinvites_to, sent_until, wait_drained, CALLER,
};
use super::originate_test_harness::{drain, phone_offer, phone_response, phone_sends, socket};
use crate::rtpengine::test_native_engine::NativeTestEngine;
use siphon_rtp_proto::AssociationSide;

const TRUNK: &str = "198.51.100.181:5060";

#[tokio::test(flavor = "multi_thread")]
async fn an_answered_app_call_bridged_by_a_dial_keeps_its_data_call_until_the_pair_ends() {
    let engine = NativeTestEngine::start().await;
    let dispatcher = bridging_dispatcher(&engine);
    let backend = dispatcher
        .state
        .rtpengine_set
        .clone()
        .expect("a media backend");
    let call_id = "app-bridge@192.0.2.10";
    let (notice, released) = flume::unbounded();
    backend
        .bind_app_call(
            call_id,
            crate::rtpengine::siphon_rtp::AppAssociation {
                data_call_id: "data-1".into(),
                data_from_tag: "data-tag".into(),
                app_tag: "caller-tag".into(),
            },
            Some(notice),
        )
        .expect("bound");
    let caller = answered_caller(&dispatcher, call_id);
    assert!(engine.holds(call_id), "answered on its own engine call");
    let channel = "caller-app-bridge";
    let controller = controller_owning("app-bridge", dispatcher, &caller, channel, "hangup");
    let state = &controller.dispatcher.state;

    let (reply, _) = dial(
        &controller,
        channel,
        serde_json::json!({
            "on_answer": "bridge",
            "offer": "early",
            "targets": [{ "uri": format!("sip:+15550100@{TRUNK}"), "profile": "rtp_to_srtp" }],
        }),
    )
    .await;
    assert_eq!(reply["status"], "ok", "{reply}");
    let sent = drain(&controller.dispatcher.udp);
    let trunk = invite_to(&sent, TRUNK);
    let offer = engine.commands("offer").last().cloned().expect("an offer");
    assert_ne!(offer.call_id, call_id, "the leg's own allocation");
    assert_eq!(
        offer
            .association
            .as_ref()
            .map(|association| association.side),
        Some(AssociationSide::Near),
        "the app's media offered to the trunk rides the data call"
    );

    phone_sends(
        state,
        socket(TRUNK),
        &phone_response(
            &trunk,
            200,
            "OK",
            "trunk-tag",
            &format!("sip:+15550100@{TRUNK}"),
            Some(&phone_offer("198.51.100.181")),
        ),
    );
    let sent = sent_until(&controller.dispatcher.udp, |sent| {
        !reinvites_to(sent, CALLER).is_empty()
    })
    .await;
    let answer = engine
        .commands("answer")
        .last()
        .cloned()
        .expect("an answer");
    assert_eq!(answer.call_id, offer.call_id);
    assert_eq!(
        answer
            .association
            .as_ref()
            .map(|association| association.call_id.as_str()),
        Some("data-1"),
        "the trunk's answer on the pair rides the data call"
    );
    let to_caller = reinvites_to(&sent, CALLER).remove(0);
    phone_sends(
        state,
        socket(CALLER),
        &in_dialog_response(
            &to_caller,
            200,
            "OK",
            "sip:15550100001@192.0.2.10:5060",
            Some(&phone_offer("192.0.2.10")),
        ),
    );
    events_through(&controller, "DialAnswered").await;

    // The caller's own engine call is retired for the pair: the app still
    // rides its data call.
    assert!(eventually(|| !engine.holds(call_id)).await);
    assert!(
        released.try_recv().is_err(),
        "retiring the caller's own engine call must not end the app's binding"
    );

    caller_sends(state, &caller, "BYE", "2 BYE");
    assert!(eventually(|| !engine.holds(&offer.call_id)).await);
    assert!(eventually(|| !released.is_empty()).await);
    assert_eq!(released.try_recv().ok().as_deref(), Some(call_id));
    assert!(!backend.unbind_app_call(call_id), "nothing left bound");
    wait_drained(state).await;
}
