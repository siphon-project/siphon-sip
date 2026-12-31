//! What the test engine does with `join_leg` / `unjoin_leg`, as siphon-rtp
//! 1.14.0 does it: on an engine that lists `join_leg`, a join of a lender
//! into a host it holds is accepted with `ok` and no SDP; a join naming one
//! call twice is refused `join-leg-same-call`, one of a call already joined
//! `join-leg-busy`. While joined, `answer_local`, `offer_local`, `answer` and
//! `offer` on either call are refused `call-joined`, and `reoffer` is taken.
//! An `unjoin_leg` of the host ends the join `unjoined` for both calls, of any
//! other call is refused `join-leg-not-joined`; deleting either call ends the
//! join `peer_deleted` for the other.
//!
//! It sends no events itself. It keeps the `join_ended` the real engine would
//! have sent ([`super::NativeTestEngine::take_join_ends`]), and a test passes
//! them on.

use std::collections::HashMap;
use std::sync::Mutex;

use siphon_rtp_proto::Command;

use super::Recorded;
use crate::rtpengine::events::{JoinEndedEvent, RtpEngineEvent};

/// What `node_info` lists when the engine joins a leg into another call.
pub(crate) const NATIVE_ENGINE_JOIN_LEG: &str = "join_leg";

type CallKey = (Option<String>, String);

/// One call of a join, by its id and the tag the join named.
#[derive(Debug, Clone)]
struct JoinedCall {
    call_id: String,
    from_tag: String,
}

/// The joins the engine holds and the ends it would have reported.
#[derive(Default)]
pub(super) struct JoinModel {
    /// Each join's lender, keyed by its host `(scope, call_id)`.
    joins: Mutex<HashMap<CallKey, (JoinedCall, JoinedCall)>>,
    ends: Mutex<Vec<RtpEngineEvent>>,
    refuse_next: Mutex<Vec<String>>,
}

impl JoinModel {
    /// What the engine records of a join verb: the host call and tag, and the
    /// lender as `<call-id>/<tag>` in `detail`.
    pub(super) fn record(command: &Command) -> Option<Recorded> {
        match command {
            Command::JoinLeg {
                call_id,
                from_tag,
                leg,
            } => Some(Recorded {
                detail: Some(format!("{}/{}", leg.call_id, leg.from_tag)),
                ..Recorded::new("join_leg", call_id, from_tag)
            }),
            Command::UnjoinLeg { call_id, from_tag } => {
                Some(Recorded::new("unjoin_leg", call_id, from_tag))
            }
            _ => None,
        }
    }

    /// The peer call of `call_id` while it is joined, as host or lender.
    fn joined_with(&self, scope: &Option<String>, call_id: &str) -> Option<String> {
        let joins = self.joins.lock().ok()?;
        joins.iter().find_map(|((join_scope, _), (host, lender))| {
            if join_scope != scope {
                None
            } else if host.call_id == call_id {
                Some(lender.call_id.clone())
            } else if lender.call_id == call_id {
                Some(host.call_id.clone())
            } else {
                None
            }
        })
    }

    pub(super) fn refusal(&self, command: &Command, scope: &Option<String>) -> Option<String> {
        match command {
            Command::JoinLeg { call_id, leg, .. } => {
                if let Ok(mut tokens) = self.refuse_next.lock() {
                    if !tokens.is_empty() {
                        let token = tokens.remove(0);
                        return Some(format!("join_leg: {token}: refused for the test"));
                    }
                }
                if *call_id == leg.call_id {
                    return Some(
                        "join_leg: join-leg-same-call: host and lender are one call".to_string(),
                    );
                }
                (self.joined_with(scope, call_id).is_some()
                    || self.joined_with(scope, &leg.call_id).is_some())
                .then(|| "join_leg: join-leg-busy: a call is already joined".to_string())
            }
            Command::UnjoinLeg { call_id, .. } => {
                let hosts = self
                    .joins
                    .lock()
                    .is_ok_and(|joins| joins.contains_key(&(scope.clone(), call_id.clone())));
                (!hosts).then(|| {
                    "unjoin_leg: join-leg-not-joined: the call is not the host of a join"
                        .to_string()
                })
            }
            Command::AnswerLocal { call_id, .. }
            | Command::OfferLocal { call_id, .. }
            | Command::Answer { call_id, .. }
            | Command::Offer { call_id, .. } => {
                let peer = self.joined_with(scope, call_id)?;
                let verb = match command {
                    Command::AnswerLocal { .. } => "answer_local",
                    Command::OfferLocal { .. } => "offer_local",
                    Command::Answer { .. } => "answer",
                    _ => "offer",
                };
                Some(format!(
                    "{verb}: call-joined: the call is joined (joined with {peer})"
                ))
            }
            _ => None,
        }
    }

    pub(super) fn accepted(&self, command: &Command, scope: &Option<String>) {
        let (Ok(mut joins), Ok(mut ends)) = (self.joins.lock(), self.ends.lock()) else {
            return;
        };
        let ended = |call: &JoinedCall, peer: &JoinedCall, reason| {
            RtpEngineEvent::JoinEnded(JoinEndedEvent {
                call_id: call.call_id.clone(),
                from_tag: call.from_tag.clone(),
                peer_call_id: peer.call_id.clone(),
                reason,
            })
        };
        match command {
            Command::JoinLeg {
                call_id,
                from_tag,
                leg,
            } => {
                joins.insert(
                    (scope.clone(), call_id.clone()),
                    (
                        JoinedCall {
                            call_id: call_id.clone(),
                            from_tag: from_tag.clone(),
                        },
                        JoinedCall {
                            call_id: leg.call_id.clone(),
                            from_tag: leg.from_tag.clone(),
                        },
                    ),
                );
            }
            Command::UnjoinLeg { call_id, .. } => {
                if let Some((host, lender)) = joins.remove(&(scope.clone(), call_id.clone())) {
                    ends.push(ended(&host, &lender, "unjoined"));
                    ends.push(ended(&lender, &host, "unjoined"));
                }
            }
            Command::Delete {
                call_id,
                to_tag: None,
                ..
            } => {
                let key = joins.iter().find_map(|(key, (host, lender))| {
                    (key.0 == *scope && (host.call_id == *call_id || lender.call_id == *call_id))
                        .then(|| key.clone())
                });
                if let Some((host, lender)) = key.and_then(|key| joins.remove(&key)) {
                    if host.call_id == *call_id {
                        ends.push(ended(&lender, &host, "peer_deleted"));
                    } else {
                        ends.push(ended(&host, &lender, "peer_deleted"));
                    }
                }
            }
            _ => {}
        }
    }

    fn count(&self) -> usize {
        self.joins.lock().map(|joins| joins.len()).unwrap_or(0)
    }
}

impl super::NativeTestEngine {
    /// An engine that joins a leg into another call: siphon-rtp 1.14.0's
    /// `join_leg`.
    pub(crate) async fn start_with_join_leg() -> Self {
        let mut features = super::NATIVE_ENGINE_FEATURES.to_vec();
        features.push(NATIVE_ENGINE_JOIN_LEG);
        Self::start_with_features(&features).await
    }

    /// The `join_ended` the engine would have sent since this was last asked,
    /// oldest first.
    pub(crate) fn take_join_ends(&self) -> Vec<RtpEngineEvent> {
        self.split
            .join
            .ends
            .lock()
            .map(|mut ends| std::mem::take(&mut *ends))
            .unwrap_or_default()
    }

    /// Refuse the next `join_leg` with `token`, once.
    pub(crate) fn refuse_next_join(&self, token: &str) {
        if let Ok(mut tokens) = self.split.join.refuse_next.lock() {
            tokens.push(token.to_string());
        }
    }

    /// How many joins the engine holds.
    pub(crate) fn join_count(&self) -> usize {
        self.split.join.count()
    }
}
