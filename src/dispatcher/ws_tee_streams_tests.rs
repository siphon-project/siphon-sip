//! Several WebSocket tees on one call, each named by a `stream_id`: a bridge
//! takes every one of them off its leg, each by its own name, before it
//! re-points the media. A detach without a name only reaches the default tee,
//! so a named tee the plan left out would keep streaming from a leg whose
//! media had moved.

use std::sync::Arc;

use super::*;
use crate::b2bua::bridge::{bridge_media_plan, AnchorOffer, MediaStep};
use crate::rtpengine::test_native_engine::NativeTestEngine;

#[tokio::test(flavor = "multi_thread")]
async fn a_bridge_detaches_every_tee_on_the_leg_by_its_stream_id() {
    use super::dial_bridge_test_harness::{answered_caller, bridging_dispatcher};

    let engine = NativeTestEngine::start_with_ws_tee_streams().await;
    let dispatcher = bridging_dispatcher(&engine);
    let caller = answered_caller(&dispatcher, "tee-streams@192.0.2.10");
    let state = Arc::new(dispatcher.state);
    let backend = engine.backend();
    let store = state
        .rtpengine_sessions
        .as_ref()
        .expect("a media session store");
    let session = store.get(&caller.call_id).expect("the caller's session");

    // The default tee and two named ones, attached on the engine and recorded
    // on the session as the control plane's `stream_start` records them.
    for stream_id in [None, Some("transcript"), Some("agent-assist")] {
        backend
            .attach_ws_tee_stream(
                session.rtpengine_id(),
                &session.from_tag,
                "wss://asr.example.net/t",
                (crate::rtpengine::profile::WsTeeDirection::Both, None, None),
                stream_id,
            )
            .await
            .expect("the engine took the tee");
        store.set_ws_tee_stream(
            &caller.call_id,
            stream_id,
            Some("wss://asr.example.net/t".to_string()),
        );
    }

    let media = bridge_leg_snapshot(&state, &caller.call_id, "target")
        .expect("the caller's leg")
        .media
        .expect("anchored");
    assert!(media.has_tee);
    assert_eq!(media.tee_streams, ["agent-assist", "transcript"]);

    let steps = bridge_media_plan(
        Some(&media),
        None,
        AnchorOffer {
            sdp: b"v=0\r\n",
            pair_profile: None,
            source: None,
            sip_call_id: &caller.call_id,
            receiver_formats: &[],
        },
        "fresh-call",
    );
    for step in steps
        .iter()
        .filter(|step| matches!(step, MediaStep::DetachTee { .. }))
    {
        bridge_run_media_step(&backend, state.rtpengine_profiles.as_ref(), step)
            .await
            .expect("the engine detached the tee");
    }

    let detached: Vec<(String, Option<String>)> = engine
        .commands("detach_ws_tee")
        .into_iter()
        .map(|command| (command.call_id, command.stream_id))
        .collect();
    let engine_call_id = session.rtpengine_id().to_string();
    assert_eq!(
        detached,
        vec![
            (engine_call_id.clone(), None),
            (engine_call_id.clone(), Some("agent-assist".to_string())),
            (engine_call_id, Some("transcript".to_string())),
        ],
        "every tee on the leg came off, each by its own name"
    );
}
