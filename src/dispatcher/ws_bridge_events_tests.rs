//! A WebSocket bridge's `ws_bridge_started` / `ws_bridge_ended` reach a
//! script's handlers with what the bridge was (`party`, `mode`,
//! `whisper_to`) as keywords, to a handler that takes them, and a handler
//! written before they existed is called exactly as it always was.

use std::sync::Arc;

use super::*;
use crate::rtpengine::events::{RtpEngineEvent, WsBridgeEndReason, WsBridgeEnded, WsBridgeStarted};
use crate::rtpengine::ws_bridge_shape::{TakeoverParty, WsBridgeMode};

const SCRIPT: &str = concat!(
    "import _siphon_registry\n",
    "SEEN = []\n",
    "def started(call_id, from_tag, stream_id, ws_uri, sample_rate, party=None, mode=None,\n",
    "            whisper_to=None):\n",
    "    SEEN.append(f'started {stream_id} {party} {mode} {whisper_to}')\n",
    "def ended(call_id, from_tag, stream_id, reason, **extra):\n",
    "    SEEN.append(f'ended {stream_id} {reason} {sorted(extra.items())}')\n",
    "def legacy(call_id, from_tag, stream_id, reason):\n",
    "    SEEN.append(f'legacy {stream_id} {reason}')\n",
    "_siphon_registry.register('rtpengine.on_ws_bridge_started', None, started, False,\n",
    "    {'call_id': None, 'from_tag': None})\n",
    "_siphon_registry.register('rtpengine.on_ws_bridge_ended', None, ended, False,\n",
    "    {'call_id': None, 'from_tag': None})\n",
    "_siphon_registry.register('rtpengine.on_ws_bridge_ended', None, legacy, False,\n",
    "    {'call_id': None, 'from_tag': None})\n",
);

fn started(
    stream_id: &str,
    party: Option<TakeoverParty>,
    mode: Option<WsBridgeMode>,
    whisper_to: Option<TakeoverParty>,
) -> RtpEngineEvent {
    RtpEngineEvent::WsBridgeStarted(WsBridgeStarted {
        call_id: "bridge-cid@example.com".to_string(),
        from_tag: "tag-a".to_string(),
        stream_id: stream_id.to_string(),
        ws_uri: "wss://bot.example.net/call".to_string(),
        sample_rate: 16_000,
        party,
        mode,
        whisper_to,
    })
}

fn ended(
    stream_id: &str,
    reason: WsBridgeEndReason,
    mode: Option<WsBridgeMode>,
    whisper_to: Option<TakeoverParty>,
) -> RtpEngineEvent {
    RtpEngineEvent::WsBridgeEnded(WsBridgeEnded {
        call_id: "bridge-cid@example.com".to_string(),
        from_tag: "tag-a".to_string(),
        stream_id: stream_id.to_string(),
        reason,
        party: None,
        mode,
        whisper_to,
    })
}

/// What the script's handlers recorded, once `count` entries are in.
async fn seen(state: &DispatcherState, count: usize) -> Vec<String> {
    for _ in 0..300 {
        let recorded = {
            let engine_state = state.engine.state();
            let handlers = engine_state.ws_bridge_started_handlers("any", "any");
            let handler = handlers
                .first()
                .expect("the script registered on_ws_bridge_started");
            Python::attach(|python| {
                handler
                    .callable
                    .bind(python)
                    .getattr("__globals__")
                    .and_then(|globals| globals.get_item("SEEN"))
                    .and_then(|seen| seen.extract::<Vec<String>>())
                    .expect("SEEN is a list of str")
            })
        };
        if recorded.len() >= count {
            return recorded;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("the handlers did not run");
}

#[tokio::test(flavor = "multi_thread")]
async fn bridge_handlers_get_party_mode_and_whisper_to_when_they_take_them() {
    let dispatcher = super::test_dispatcher::test_dispatcher_with_script(SCRIPT);
    let state = Arc::new(dispatcher.state);
    let (events, receiver) = tokio::sync::mpsc::channel(8);
    spawn_rtpengine_events(&state, receiver);

    for event in [
        // An engine that predates `party` took the offerer.
        started("takeover-1", None, None, None),
        started("takeover-2", Some(TakeoverParty::Answerer), None, None),
        started(
            "whisper-1",
            None,
            Some(WsBridgeMode::Whisper),
            Some(TakeoverParty::Answerer),
        ),
        ended(
            "whisper-1",
            WsBridgeEndReason::Restored,
            Some(WsBridgeMode::Whisper),
            Some(TakeoverParty::Answerer),
        ),
    ] {
        events.send(event).await.expect("the event loop is running");
    }
    assert_eq!(
        seen(&state, 5).await,
        [
            "started takeover-1 offerer None None",
            "started takeover-2 answerer None None",
            "started whisper-1 None whisper answerer",
            "ended whisper-1 restored [('mode', 'whisper'), ('whisper_to', 'answerer')]",
            "legacy whisper-1 restored",
        ]
    );
}
