//! What the test engine does with a WebSocket bridge's party and mode, as
//! siphon-rtp 1.11.0 and 1.12.0 do it: an attach naming the answerer of a call
//! with no answer yet is refused `ws-takeover-no-answerer`; a join that names
//! a party `ws-takeover-join-party`; while a takeover holds a party, a prompt
//! or a DTMF burst naming that party is refused `play-media-party-taken-over`
//! (`play-dtmf-party-taken-over`), and one naming the parked party plays. A
//! detach or a delete ends the takeover.
//!
//! It records every attach whole (the frame as the engine read it, in
//! `detail`), every detach and every DTMF burst, so a test proves what reached
//! the engine rather than what siphon meant to send.

use std::collections::HashMap;
use std::sync::Mutex;

use siphon_rtp_proto::{Command, TakeoverParty, WsBridgeMode};

use super::Recorded;

/// What `node_info` lists when the engine takes over the answerer.
pub(crate) const NATIVE_ENGINE_WS_TAKEOVER_PARTY: &str = "ws_takeover_party";

/// What `node_info` lists when a bot can join a call.
pub(crate) const NATIVE_ENGINE_WS_BRIDGE_JOIN: &str = "ws_bridge_join";

type CallKey = (Option<String>, String);

/// The answerers the engine knows and the parties its takeovers hold.
#[derive(Default)]
pub(super) struct TakeoverModel {
    /// The answerer's tag of each call answered, keyed `(scope, call_id)`.
    answerers: Mutex<HashMap<CallKey, String>>,
    /// The tag of the party each takeover holds.
    taken: Mutex<HashMap<CallKey, String>>,
}

impl TakeoverModel {
    /// What the engine records of a bridge or DTMF command.
    pub(super) fn record(command: &Command) -> Option<Recorded> {
        match command {
            Command::AttachWsBridge(attach) => Some(Recorded {
                detail: serde_json::to_string(attach).ok(),
                ..Recorded::new("attach_ws_bridge", &attach.call_id, &attach.from_tag)
            }),
            Command::DetachWsBridge { call_id, from_tag } => {
                Some(Recorded::new("detach_ws_bridge", call_id, from_tag))
            }
            Command::PlayDtmf {
                call_id,
                from_tag,
                code,
                to_tag,
                ..
            } => Some(Recorded {
                dtmf: Some(code.clone()),
                detail: to_tag.clone(),
                ..Recorded::new("play_dtmf", call_id, from_tag)
            }),
            _ => None,
        }
    }

    /// The engine's refusal of an attach or a prompt.
    pub(super) fn refusal(&self, command: &Command, scope: &Option<String>) -> Option<String> {
        match command {
            Command::AttachWsBridge(attach) => {
                let joins = !matches!(attach.mode(), WsBridgeMode::Takeover);
                if joins && attach.party.is_some() {
                    return Some(
                        "attach_ws_bridge: ws-takeover-join-party: a bot that joins takes no party"
                            .to_string(),
                    );
                }
                let key = (scope.clone(), attach.call_id.clone());
                let answered = self
                    .answerers
                    .lock()
                    .is_ok_and(|answerers| answerers.contains_key(&key));
                (attach.party == Some(TakeoverParty::Answerer) && !answered).then(|| {
                    "attach_ws_bridge: ws-takeover-no-answerer: the call has no answerer"
                        .to_string()
                })
            }
            Command::PlayMedia {
                call_id, from_tag, ..
            } => self.names_taken(scope, call_id, from_tag).then(|| {
                "play_media: play-media-party-taken-over: this party hears only the bot".to_string()
            }),
            Command::PlayDtmf {
                call_id, from_tag, ..
            } => self.names_taken(scope, call_id, from_tag).then(|| {
                "play_dtmf: play-dtmf-party-taken-over: this party hears only the bot".to_string()
            }),
            _ => None,
        }
    }

    fn names_taken(&self, scope: &Option<String>, call_id: &str, tag: &str) -> bool {
        self.taken.lock().is_ok_and(|taken| {
            taken
                .get(&(scope.clone(), call_id.to_string()))
                .is_some_and(|held| held == tag)
        })
    }

    /// Keep what an accepted command changed.
    pub(super) fn accepted(&self, command: &Command, scope: &Option<String>) {
        let (Ok(mut answerers), Ok(mut taken)) = (self.answerers.lock(), self.taken.lock()) else {
            return;
        };
        match command {
            Command::Answer {
                call_id, to_tag, ..
            } => {
                answerers.insert((scope.clone(), call_id.clone()), to_tag.clone());
            }
            Command::AttachWsBridge(attach) if attach.mode() == WsBridgeMode::Takeover => {
                let key = (scope.clone(), attach.call_id.clone());
                let tag = match attach.party {
                    Some(TakeoverParty::Answerer) => answerers.get(&key).cloned(),
                    _ => Some(attach.from_tag.clone()),
                };
                if let Some(tag) = tag {
                    taken.insert(key, tag);
                }
            }
            Command::DetachWsBridge { call_id, .. } => {
                taken.remove(&(scope.clone(), call_id.clone()));
            }
            Command::Delete {
                call_id,
                to_tag: None,
                ..
            } => {
                let key = (scope.clone(), call_id.clone());
                taken.remove(&key);
                answerers.remove(&key);
            }
            _ => {}
        }
    }
}

/// What the engine records of a split or a bridge command, each needing a
/// call the engine holds; `None` for any other command.
pub(super) fn stream_record(
    command: &Command,
) -> Option<(Option<Recorded>, Option<String>, bool, bool)> {
    match command {
        Command::AttachWsSplit(_) | Command::DetachWsSplit(_) => {
            Some((super::split::SplitModel::record(command), None, false, true))
        }
        Command::AttachWsBridge(_) | Command::DetachWsBridge { .. } | Command::PlayDtmf { .. } => {
            Some((TakeoverModel::record(command), None, false, true))
        }
        Command::JoinLeg { .. } | Command::UnjoinLeg { .. } => {
            Some((super::join::JoinModel::record(command), None, false, true))
        }
        _ => None,
    }
}

impl super::NativeTestEngine {
    /// An engine that takes over either party and lets a bot join a call:
    /// siphon-rtp 1.12.0's `ws_takeover_party` and `ws_bridge_join`.
    pub(crate) async fn start_with_ws_takeover() -> Self {
        let mut features = super::NATIVE_ENGINE_FEATURES.to_vec();
        features.extend([
            NATIVE_ENGINE_WS_TAKEOVER_PARTY,
            NATIVE_ENGINE_WS_BRIDGE_JOIN,
        ]);
        Self::start_with_features(&features).await
    }
}
