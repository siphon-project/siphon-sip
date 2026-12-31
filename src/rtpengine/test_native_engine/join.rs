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
//! Which tag names which leg follows the engine's `join_leg` plan: the engine
//! keeps the legs each call was made with ([`CallLegs`]), read off the
//! `offer` / `answer` / `answer_local` / `offer_local` / `offer_far` it took.
//! A two-leg host is named by its offerer's from-tag (the offerer stays) or
//! the to-tag its `answer` recorded (the answerer stays), and the join
//! collapses it to that one leg, whose tag is then the call's from-tag. A
//! single-leg host and the lender are named by the from-tag they were made
//! with alone; a lender that is not single-leg is refused
//! `join-leg-not-single-leg`. `unjoin_leg`, and a `reoffer` of a joined call,
//! name the call by that from-tag too.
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

/// The legs one engine call holds, by the tags the engine keys them on.
#[derive(Debug, Clone, PartialEq, Eq)]
enum CallLegs {
    /// One leg (`answer_local`, or `offer_local` answered or not), made with
    /// this from-tag.
    Single(String),
    /// Two legs (`offer`, or `offer_far` on a single-leg call): the offerer's
    /// from-tag and, once `answer` recorded it, the answerer's to-tag.
    /// `grown` is an `offer_far` call, which a `delete` with a to-tag returns
    /// to its one leg.
    Relay {
        offerer: String,
        answerer: Option<String>,
        grown: bool,
    },
}

/// The joins the engine holds and the ends it would have reported.
#[derive(Default)]
pub(super) struct JoinModel {
    /// Each join's lender, keyed by its host `(scope, call_id)`.
    joins: Mutex<HashMap<CallKey, (JoinedCall, JoinedCall)>>,
    /// The legs of every call the engine was asked to make.
    legs: Mutex<HashMap<CallKey, CallLegs>>,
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
                if self.joined_with(scope, call_id).is_some()
                    || self.joined_with(scope, &leg.call_id).is_some()
                {
                    return Some("join_leg: join-leg-busy: a call is already joined".to_string());
                }
                self.leg_refusal(command, scope)
            }
            Command::UnjoinLeg { call_id, from_tag } => {
                let host = self.joins.lock().ok().and_then(|joins| {
                    joins
                        .get(&(scope.clone(), call_id.clone()))
                        .map(|(host, _)| host.from_tag.clone())
                });
                match host {
                    None => Some(
                        "unjoin_leg: join-leg-not-joined: the call is not the host of a join"
                            .to_string(),
                    ),
                    Some(kept) if kept != *from_tag => Some(
                        "unjoin_leg: join-leg-leg-unknown: from-tag is not the host's leg"
                            .to_string(),
                    ),
                    Some(_) => None,
                }
            }
            Command::Reoffer {
                call_id, from_tag, ..
            } => {
                // A joined call is the one leg it was joined by.
                let joins = self.joins.lock().ok()?;
                let named = joins.iter().find_map(|((join_scope, _), (host, lender))| {
                    [host, lender]
                        .into_iter()
                        .find(|call| join_scope == scope && call.call_id == *call_id)
                })?;
                (named.from_tag != *from_tag).then(|| format!("unknown call: {call_id}"))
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

    /// The engine's refusal of a `join_leg` whose tags do not name the legs
    /// it plans with (siphon-rtp 1.14.0 `join_leg/plan.rs`).
    fn leg_refusal(&self, command: &Command, scope: &Option<String>) -> Option<String> {
        let Command::JoinLeg {
            call_id,
            from_tag,
            leg,
        } = command
        else {
            return None;
        };
        let legs = self.legs.lock().ok()?;
        let unknown = |tag: &str, why: &str| {
            Some(format!(
                "join_leg: join-leg-leg-unknown: from-tag {tag} {why}"
            ))
        };
        match legs.get(&(scope.clone(), leg.call_id.clone())) {
            None => return Some(format!("unknown call: {}", leg.call_id)),
            Some(CallLegs::Relay { .. }) => {
                return Some(
                    "join_leg: join-leg-not-single-leg: the lent call must be a single-leg call"
                        .to_string(),
                )
            }
            Some(CallLegs::Single(tag)) if *tag != leg.from_tag => {
                return unknown(&leg.from_tag, "is not this call's leg")
            }
            Some(CallLegs::Single(_)) => {}
        }
        match legs.get(&(scope.clone(), call_id.clone())) {
            None => Some(format!("unknown call: {call_id}")),
            Some(CallLegs::Single(tag)) if tag != from_tag => {
                unknown(from_tag, "is not this call's leg")
            }
            Some(CallLegs::Relay {
                offerer, answerer, ..
            }) if offerer != from_tag && answerer.as_ref() != Some(from_tag) => {
                unknown(from_tag, "names neither leg of this call")
            }
            Some(_) => None,
        }
    }

    /// Keep the legs a call was made with, as the engine does.
    fn track_legs(&self, command: &Command, scope: &Option<String>) {
        let Ok(mut legs) = self.legs.lock() else {
            return;
        };
        let key = |call_id: &str| (scope.clone(), call_id.to_string());
        match command {
            Command::Offer {
                call_id, from_tag, ..
            } => {
                legs.insert(
                    key(call_id),
                    CallLegs::Relay {
                        offerer: from_tag.clone(),
                        answerer: None,
                        grown: false,
                    },
                );
            }
            Command::AnswerLocal {
                call_id, from_tag, ..
            }
            | Command::OfferLocal {
                call_id, from_tag, ..
            } => {
                legs.insert(key(call_id), CallLegs::Single(from_tag.clone()));
            }
            Command::OfferFar {
                call_id, from_tag, ..
            } => {
                legs.insert(
                    key(call_id),
                    CallLegs::Relay {
                        offerer: from_tag.clone(),
                        answerer: None,
                        grown: true,
                    },
                );
            }
            Command::Answer {
                call_id,
                from_tag,
                to_tag,
                ..
            } => {
                // An answer to the offer records the answerer; one to a
                // re-offer from the answerer (tags reversed) changes nothing,
                // and an `offer_local` call stays the one leg it was made with.
                if let Some(CallLegs::Relay {
                    offerer, answerer, ..
                }) = legs.get_mut(&key(call_id))
                {
                    if offerer == from_tag && answerer.is_none() {
                        *answerer = Some(to_tag.clone());
                    }
                }
            }
            Command::Delete {
                call_id,
                to_tag: Some(_),
                ..
            } => {
                if let Some(CallLegs::Relay {
                    offerer,
                    grown: true,
                    ..
                }) = legs.get(&key(call_id)).cloned()
                {
                    legs.insert(key(call_id), CallLegs::Single(offerer));
                } else {
                    legs.remove(&key(call_id));
                }
            }
            Command::Delete {
                call_id,
                to_tag: None,
                ..
            } => {
                legs.remove(&key(call_id));
            }
            // The join collapses a two-leg host to the leg it keeps.
            Command::JoinLeg {
                call_id, from_tag, ..
            } => {
                legs.insert(key(call_id), CallLegs::Single(from_tag.clone()));
            }
            _ => {}
        }
    }

    pub(super) fn accepted(&self, command: &Command, scope: &Option<String>) {
        self.track_legs(command, scope);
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

    /// [`Self::start_with_join_leg`] that also makes offers of its own
    /// (`offer_local`), for an early originate's leg.
    pub(crate) async fn start_with_offer_local_and_join_leg() -> Self {
        let mut features = super::NATIVE_ENGINE_FEATURES.to_vec();
        features.push(super::offer_local::NATIVE_ENGINE_OFFER_LOCAL);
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

#[cfg(test)]
mod tests {
    use super::*;
    use siphon_rtp_proto::{JoinedLeg, ProfileFlags};

    const SDP: &str = "v=0\r\n";

    fn offer(call_id: &str, from_tag: &str) -> Command {
        Command::Offer {
            call_id: call_id.to_string(),
            from_tag: from_tag.to_string(),
            sdp: SDP.to_string(),
            profile: ProfileFlags::default(),
            association: None,
        }
    }

    fn answer(call_id: &str, from_tag: &str, to_tag: &str) -> Command {
        Command::Answer {
            call_id: call_id.to_string(),
            from_tag: from_tag.to_string(),
            to_tag: to_tag.to_string(),
            sdp: SDP.to_string(),
            profile: ProfileFlags::default(),
            association: None,
        }
    }

    fn answer_local(call_id: &str, from_tag: &str) -> Command {
        Command::AnswerLocal {
            call_id: call_id.to_string(),
            from_tag: from_tag.to_string(),
            sdp: SDP.to_string(),
            profile: ProfileFlags::default(),
        }
    }

    fn offer_local(call_id: &str, from_tag: &str) -> Command {
        Command::OfferLocal {
            call_id: call_id.to_string(),
            from_tag: from_tag.to_string(),
            profile: ProfileFlags::default(),
        }
    }

    fn join(host: &str, host_tag: &str, lender: &str, lender_tag: &str) -> Command {
        Command::JoinLeg {
            call_id: host.to_string(),
            from_tag: host_tag.to_string(),
            leg: JoinedLeg {
                call_id: lender.to_string(),
                from_tag: lender_tag.to_string(),
            },
        }
    }

    /// The model after the engine took `commands`, and the browser lender
    /// made by `answer_local` with tag `browser-tag`.
    fn engine_with(commands: &[Command]) -> JoinModel {
        let model = JoinModel::default();
        for command in commands {
            model.accepted(command, &None);
        }
        model.accepted(&answer_local("browser", "browser-tag"), &None);
        model
    }

    #[test]
    fn a_two_leg_host_is_named_by_its_offerer_or_the_answerer_it_recorded() {
        let relay = [
            offer("host", "caller-tag"),
            answer("host", "caller-tag", "callee-tag"),
        ];
        for kept in ["caller-tag", "callee-tag"] {
            let model = engine_with(&relay);
            assert_eq!(
                model.refusal(&join("host", kept, "browser", "browser-tag"), &None),
                None,
                "{kept} names a leg"
            );
        }
        let model = engine_with(&relay);
        assert_eq!(
            model.refusal(&join("host", "other-tag", "browser", "browser-tag"), &None),
            Some(
                "join_leg: join-leg-leg-unknown: from-tag other-tag names neither leg of this call"
                    .to_string()
            )
        );
    }

    #[test]
    fn a_single_leg_host_is_named_by_its_creation_tag_alone() {
        for made in [
            answer_local("host", "caller-tag"),
            offer_local("host", "siphon-tag"),
        ] {
            let creation = match &made {
                Command::AnswerLocal { from_tag, .. } | Command::OfferLocal { from_tag, .. } => {
                    from_tag.clone()
                }
                _ => unreachable!(),
            };
            // The to-tag of the 2xx that carried an `offer_local` offer is no
            // leg of the call.
            let model = engine_with(&[made.clone(), answer("host", &creation, "callee-tag")]);
            assert_eq!(
                model.refusal(&join("host", "callee-tag", "browser", "browser-tag"), &None),
                Some(
                    "join_leg: join-leg-leg-unknown: from-tag callee-tag is not this call's leg"
                        .to_string()
                )
            );
            assert_eq!(
                model.refusal(&join("host", &creation, "browser", "browser-tag"), &None),
                None
            );
        }
    }

    #[test]
    fn the_lender_is_named_by_its_creation_tag_and_must_be_single_leg() {
        let model = engine_with(&[answer_local("host", "caller-tag")]);
        assert_eq!(
            model.refusal(&join("host", "caller-tag", "browser", "other-tag"), &None),
            Some(
                "join_leg: join-leg-leg-unknown: from-tag other-tag is not this call's leg"
                    .to_string()
            )
        );
        model.accepted(&offer("browser", "browser-tag"), &None);
        assert!(model
            .refusal(&join("host", "caller-tag", "browser", "browser-tag"), &None)
            .is_some_and(|refusal| refusal.starts_with("join_leg: join-leg-not-single-leg:")));
    }

    #[test]
    fn a_joined_host_is_its_kept_leg_for_unjoin_and_reoffer() {
        let model = engine_with(&[
            offer("host", "caller-tag"),
            answer("host", "caller-tag", "callee-tag"),
        ]);
        let joined = join("host", "callee-tag", "browser", "browser-tag");
        assert_eq!(model.refusal(&joined, &None), None);
        model.accepted(&joined, &None);
        let unjoin = |tag: &str| Command::UnjoinLeg {
            call_id: "host".to_string(),
            from_tag: tag.to_string(),
        };
        let reoffer = |tag: &str| Command::Reoffer {
            call_id: "host".to_string(),
            from_tag: tag.to_string(),
            sdp: SDP.to_string(),
            profile: ProfileFlags::default(),
        };
        assert_eq!(
            model.refusal(&unjoin("caller-tag"), &None),
            Some("unjoin_leg: join-leg-leg-unknown: from-tag is not the host's leg".to_string())
        );
        assert_eq!(
            model.refusal(&reoffer("caller-tag"), &None),
            Some("unknown call: host".to_string())
        );
        assert_eq!(model.refusal(&reoffer("callee-tag"), &None), None);
        assert_eq!(model.refusal(&unjoin("callee-tag"), &None), None);
        model.accepted(&unjoin("callee-tag"), &None);
        // The host stays the one leg it kept, as a second join names it.
        assert_eq!(
            model.refusal(&join("host", "caller-tag", "browser", "browser-tag"), &None),
            Some(
                "join_leg: join-leg-leg-unknown: from-tag caller-tag is not this call's leg"
                    .to_string()
            )
        );
        assert_eq!(
            model.refusal(&join("host", "callee-tag", "browser", "browser-tag"), &None),
            None
        );
    }
}
