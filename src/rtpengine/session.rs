//! Media session tracking — maps SIP Call-IDs to active RTPEngine sessions.

use std::time::Instant;

use dashmap::DashMap;

/// An active RTPEngine media session associated with a SIP dialog.
#[derive(Debug, Clone)]
pub struct MediaSession {
    /// SIP Call-ID header value. This is the **store key** — the dispatcher
    /// looks sessions up by the A-leg's SIP Call-ID.
    pub call_id: String,
    /// The opaque call-id used in rtpengine NG commands (`offer`/`answer`/
    /// `delete`). Normally equal to [`MediaSession::call_id`], but decoupled so
    /// a siphon-terminated transfer can re-anchor the surviving pair on a
    /// **fresh** rtpengine call-id while the store key stays the (post-promotion)
    /// SIP Call-ID that later re-INVITEs/teardown look up. Use
    /// [`MediaSession::rtpengine_id`] rather than reading this directly.
    pub rtpengine_call_id: String,
    /// SIP From-tag (A leg).
    pub from_tag: String,
    /// SIP To-tag (B leg) — set after the answer.
    pub to_tag: Option<String>,
    /// The media profile name used for this session.
    pub profile: String,
    /// The fully-expanded WebSocket bridge URI this session's media is attached
    /// to, when one was requested (`siphon-rtp` voice-AI bridge).
    ///
    /// Recorded at `offer` so a later `answer` on the same Call-ID reuses the
    /// same bridge without the script re-passing `ws_uri=` — the same reason
    /// [`MediaSession::profile`] is recorded.
    pub ws_uri: Option<String>,
    /// The WebSocket **tee** URI streaming a copy of this session's audio, when
    /// one is attached.
    ///
    /// Deliberately separate from [`MediaSession::ws_uri`]: a tee is additive
    /// (the call relays on and a copy goes out) while `ws_uri` is a takeover
    /// (the server *is* the far side). Conflating them makes a leg with a
    /// takeover look like a leg with a tee, which sends the wrong detach at
    /// bridge time — the wrong verb succeeds harmlessly and the media path the
    /// bridge was about to renegotiate is still owned by the WebSocket server.
    pub ws_tee: Option<String>,
    /// The **named** WebSocket tees on this session, by `stream_id`, each
    /// with the URI it streams to. A call can carry several tees at once (one
    /// transcribed, one sent to a second listener); [`MediaSession::ws_tee`]
    /// stays the call's default tee, the one attached without a name, which a
    /// named one never replaces. Bounded by the engine
    /// ([`siphon_rtp_proto::MAX_WS_TEES_PER_CALL`]), and dropped with the
    /// session.
    pub ws_tee_streams: std::collections::BTreeMap<String, String>,
    /// Whether a WebSocket **takeover bridge** was attached to this session
    /// *mid-call* (`attach_ws_bridge`) rather than negotiated through the
    /// profile's `ws_uri`.
    ///
    /// Only a mid-call attach can be detached — it took over a live relay, so
    /// there is a relay to give back. A `ws_uri`-negotiated bridge is the
    /// call's whole media path and the engine refuses to detach it, which is
    /// why the two are tracked apart rather than as one "has a bridge" flag.
    pub ws_bridge_attached: bool,
    /// Whether a **split bridge** (`attach_ws_split`) is on this session: both
    /// parties streamed to one duplex WebSocket and isolated from each other.
    ///
    /// Tracked apart from [`MediaSession::ws_bridge_attached`] because the two
    /// need different detaches and the wrong one does not undo the other. It
    /// stays set after a split that ended for any reason but `detached` and
    /// `call_deleted`: the engine leaves such a call isolated and silent until
    /// a detach, so a bridge plan still has to send one.
    pub ws_split_attached: bool,
    /// For a session whose two parties were paired by something other than
    /// one dial (a formed controller bridge, a leg replacement, a `Replaces`
    /// takeover), which flags shape the SDP the engine sends each party and
    /// whose policy pins each one's media ingress. `None` for every other
    /// session, which has one [`MediaSession::profile`] describing the pair
    /// the way a dial's profile does.
    pub bridge_sides: Option<BridgeSides>,
    /// When this session was created.
    pub created_at: Instant,
}

/// Which half of a media profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileHalf {
    /// The profile's `offer` flags.
    Offer,
    /// The profile's `answer` flags.
    Answer,
}

/// The flags that shape the SDP the engine sends one party: a profile and the
/// half of it the party was given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SideFlags {
    /// The media profile's name.
    pub profile: String,
    /// Which half of it.
    pub half: ProfileHalf,
}

impl SideFlags {
    /// The flags themselves, from `registry`; `None` for a profile it does
    /// not carry.
    pub fn resolve(
        &self,
        registry: &super::profile::ProfileRegistry,
    ) -> Option<super::profile::NgFlags> {
        registry.get(&self.profile).map(|entry| match self.half {
            ProfileHalf::Offer => entry.offer.clone(),
            ProfileHalf::Answer => entry.answer.clone(),
        })
    }

    /// Whether this half asks for a party's media ingress to be pinned to its
    /// signalling source (`received_from`). `false` for a profile `registry`
    /// does not carry: a policy that cannot be read pins nothing.
    pub fn pins_ingress(&self, registry: &super::profile::ProfileRegistry) -> bool {
        registry
            .get(&self.profile)
            .is_some_and(|entry| match self.half {
                ProfileHalf::Offer => entry.offer.carry_received_from,
                ProfileHalf::Answer => entry.answer.carry_received_from,
            })
    }

    /// Put this policy's `received_from` hint on `flags`, a command that
    /// carries the SDP of the party the policy belongs to: `source`, where
    /// that party signals from, when the policy asks for the pin, and no hint
    /// when it does not.
    ///
    /// It replaces whatever the flags' own half says. The half a command is
    /// shaped by is chosen for the party the result is sent to, so its policy
    /// is the other party's.
    pub fn stamp_ingress(
        &self,
        flags: &mut super::profile::NgFlags,
        registry: &super::profile::ProfileRegistry,
        source: std::net::IpAddr,
    ) {
        flags.carry_received_from = self.pins_ingress(registry);
        flags.received_from = None;
        flags.stamp_received_from(source);
    }
}

/// The two parties of a bridged pair's session and what shapes each.
///
/// A bridge offers its peer with one profile's `offer` half and re-INVITEs its
/// anchor with one profile's `answer` half — the pair profile's two halves, or
/// each party's own profile. Every SDP the engine later sends one of them, on
/// a relayed re-offer in either direction, is shaped by the same flags that
/// party was bridged with, so an SRTP phone keeps getting SRTP and a plain-RTP
/// caller plain RTP whichever of them re-offers.
///
/// Shaping and ingress are two questions with two answers. The flags that
/// shape the SDP sent to one party ride on the command that carries the
/// **other** party's SDP, and the `received_from` hint on that command names
/// where the other party's media comes from. So each party's ingress policy is
/// kept beside its shaping, and a command takes its shape from the party it is
/// for and its hint from the party whose SDP it carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeSides {
    /// The anchor: the party on [`MediaSession::from_tag`].
    pub anchor: SideFlags,
    /// The peer: the party on [`MediaSession::to_tag`].
    pub peer: SideFlags,
    /// Whose `received_from` policy pins the anchor's media ingress.
    pub anchor_ingress: SideFlags,
    /// Whose `received_from` policy pins the peer's.
    pub peer_ingress: SideFlags,
}

impl MediaSession {
    /// The call-id to address rtpengine with. Falls back to the SIP `call_id`
    /// when `rtpengine_call_id` was left empty (back-compat for sessions created
    /// before the decoupling), so all existing anchored calls talk to rtpengine
    /// on their SIP Call-ID exactly as before.
    pub fn rtpengine_id(&self) -> &str {
        if self.rtpengine_call_id.is_empty() {
            &self.call_id
        } else {
            &self.rtpengine_call_id
        }
    }

    /// The WebSocket streams running on this session's engine call, named as
    /// `stream_start` names their modes: `"bridge"`, `"tee"` and `"split"`.
    /// Deleting the engine call ends each of them.
    pub fn websocket_streams(&self) -> Vec<&'static str> {
        let mut streams = Vec::new();
        // A bridge negotiated at offer/answer (`ws_uri`) or taken over mid-call.
        if self.ws_bridge_attached || self.ws_uri.is_some() {
            streams.push("bridge");
        }
        if self.ws_tee.is_some() || !self.ws_tee_streams.is_empty() {
            streams.push("tee");
        }
        if self.ws_split_attached {
            streams.push("split");
        }
        streams
    }

    /// Whose `received_from` policy pins the media ingress of one party of
    /// this session: the one on [`MediaSession::from_tag`] when `on_from_tag`,
    /// the one on [`MediaSession::to_tag`] otherwise.
    ///
    /// What was recorded for the party when the pair was put together
    /// ([`MediaSession::bridge_sides`]), and without that the half of the
    /// session's profile the party was set up under: `offer` for the caller
    /// of a dial and `answer` for its callee, and `answer` for the one party
    /// of a session the engine answered itself.
    ///
    /// The half is the party's for the life of the call, whichever command
    /// its SDP rides later: a callee that re-offers is still the `answer`
    /// half's. A delayed offer (RFC 3264 §4) is no exception. Its callee
    /// offers and its caller answers, but the profile was chosen for the dial
    /// before either sent an SDP, and its session names the caller on
    /// [`MediaSession::from_tag`] once answered
    /// ([`MediaSessionStore::set_delayed_offer_answerer`]).
    #[must_use]
    pub fn party_ingress(&self, on_from_tag: bool) -> SideFlags {
        match (&self.bridge_sides, on_from_tag) {
            (Some(sides), true) => sides.anchor_ingress.clone(),
            (Some(sides), false) => sides.peer_ingress.clone(),
            (None, _) => SideFlags {
                profile: self.profile.clone(),
                half: if on_from_tag && self.to_tag.is_some() {
                    ProfileHalf::Offer
                } else {
                    ProfileHalf::Answer
                },
            },
        }
    }

    /// What shapes the SDP the engine sends one party of this session: the
    /// one on [`MediaSession::from_tag`] when `on_from_tag`, the one on
    /// [`MediaSession::to_tag`] otherwise.
    ///
    /// The flags on an engine command describe the party its result is sent
    /// to, not the party whose SDP it carries and not the command. A dial's
    /// profile says so once for the call: its `offer` half is what the callee
    /// is sent (the caller's offer, rewritten) and its `answer` half what the
    /// caller is sent. That holds for the life of the call whoever offers
    /// next, so a callee's re-offer is relayed to the caller under the
    /// `answer` half and answered to the callee under the `offer` half.
    /// Choosing the half by the command instead sends each party the other's
    /// side of a profile whose halves differ: the transport, the `direction`
    /// pair, the codec policy.
    ///
    /// A pair put together by something other than one dial reads what was
    /// recorded for each party ([`MediaSession::bridge_sides`]). The one party
    /// of a session the engine answered itself is on `from_tag` and was
    /// answered under the `answer` half.
    #[must_use]
    pub fn party_shape(&self, on_from_tag: bool) -> SideFlags {
        match (&self.bridge_sides, on_from_tag) {
            (Some(sides), true) => sides.anchor.clone(),
            (Some(sides), false) => sides.peer.clone(),
            (None, _) => SideFlags {
                profile: self.profile.clone(),
                half: if on_from_tag {
                    ProfileHalf::Answer
                } else {
                    ProfileHalf::Offer
                },
            },
        }
    }

    /// The tag naming the party that is **sending** an in-dialog offer, for the media engine's
    /// re-offer: the A-leg's `from_tag` when the offer came from A, the B-leg's `to_tag` when it came
    /// from B.
    ///
    /// `None` when B is offering on a session whose `to_tag` was never recorded. The engine resolves
    /// the re-offering party *by tag*, so substituting A's tag there does not name B — it claims to be
    /// A, and the engine then answers with the leg facing the wrong party and re-points that party's
    /// media. There is no safe guess, so the caller refuses the request instead.
    #[must_use]
    pub fn offer_tag(&self, from_a_leg: bool) -> Option<&str> {
        if from_a_leg {
            Some(self.from_tag.as_str())
        } else {
            self.to_tag.as_deref()
        }
    }

    /// The `(offerer, answerer)` tag pair naming both parties of an in-dialog **answer**; `is_a2b`
    /// says the A-leg made the offer.
    ///
    /// The B→A direction returns `None` on a session with no recorded `to_tag`, for the reason
    /// [`MediaSession::offer_tag`] gives — naming B is exactly what the pair is for. The A→B direction
    /// keeps an empty answerer tag rather than refusing: on a session whose `to_tag` was never
    /// recorded, that answer is the *first* one the engine sees for the original offer, and dropping
    /// it would leave the call unanchored.
    #[must_use]
    pub fn answer_tags(&self, is_a2b: bool) -> Option<(&str, &str)> {
        if is_a2b {
            Some((self.from_tag.as_str(), self.to_tag.as_deref().unwrap_or("")))
        } else {
            Some((self.to_tag.as_deref()?, self.from_tag.as_str()))
        }
    }
}

#[cfg(test)]
mod media_session_tests {
    use super::*;

    fn session(to_tag: Option<&str>) -> MediaSession {
        MediaSession {
            call_id: "call-1".to_string(),
            rtpengine_call_id: String::new(),
            from_tag: "tag-a".to_string(),
            to_tag: to_tag.map(str::to_string),
            profile: "default".to_string(),
            ws_uri: None,
            ws_tee: None,
            ws_tee_streams: Default::default(),
            ws_bridge_attached: false,
            ws_split_attached: false,
            bridge_sides: None,
            created_at: Instant::now(),
        }
    }

    #[test]
    fn a_partys_ingress_policy_is_the_half_its_sdp_reached_the_engine_under() {
        let half = |half| SideFlags {
            profile: "default".to_string(),
            half,
        };
        // A relay set up by one dial: the caller's `offer` half, the
        // callee's `answer` half.
        let relay = session(Some("tag-b"));
        assert_eq!(relay.party_ingress(true), half(ProfileHalf::Offer));
        assert_eq!(relay.party_ingress(false), half(ProfileHalf::Answer));
        // A session the engine answered itself has one party, anchored under
        // the `answer` half.
        assert_eq!(session(None).party_ingress(true), half(ProfileHalf::Answer));
    }

    #[test]
    fn a_partys_ingress_policy_is_what_was_recorded_when_the_pair_was_put_together() {
        let side = |profile: &str, half| SideFlags {
            profile: profile.to_string(),
            half,
        };
        let paired = MediaSession {
            bridge_sides: Some(BridgeSides {
                anchor: side("shapes_the_anchor", ProfileHalf::Answer),
                peer: side("shapes_the_peer", ProfileHalf::Offer),
                anchor_ingress: side("pins_the_anchor", ProfileHalf::Answer),
                peer_ingress: side("pins_the_peer", ProfileHalf::Offer),
            }),
            ..session(Some("tag-b"))
        };
        // Never the profile half its tag would name, nor the shaping.
        assert_eq!(
            paired.party_ingress(true),
            side("pins_the_anchor", ProfileHalf::Answer)
        );
        assert_eq!(
            paired.party_ingress(false),
            side("pins_the_peer", ProfileHalf::Offer)
        );
    }

    #[test]
    fn offer_tag_names_the_offering_party() {
        let answered = session(Some("tag-b"));
        assert_eq!(answered.offer_tag(true), Some("tag-a"));
        assert_eq!(answered.offer_tag(false), Some("tag-b"));
    }

    #[test]
    fn an_offer_from_b_without_a_recorded_answerer_tag_has_no_tag_to_use() {
        // The caller must refuse: A's tag would name the wrong party to the engine.
        let unanswered = session(None);
        assert_eq!(unanswered.offer_tag(true), Some("tag-a"));
        assert_eq!(unanswered.offer_tag(false), None);
    }

    #[test]
    fn answer_tags_put_the_offerer_first() {
        let answered = session(Some("tag-b"));
        assert_eq!(answered.answer_tags(true), Some(("tag-a", "tag-b")));
        assert_eq!(answered.answer_tags(false), Some(("tag-b", "tag-a")));
    }

    #[test]
    fn an_answer_to_b_without_a_recorded_answerer_tag_is_refused_only_in_the_b_to_a_direction() {
        let unanswered = session(None);
        // A→B keeps the empty answerer tag: this is the first answer the engine sees.
        assert_eq!(unanswered.answer_tags(true), Some(("tag-a", "")));
        // B→A cannot name the offerer at all.
        assert_eq!(unanswered.answer_tags(false), None);
    }
}

/// Thread-safe store of active media sessions, keyed by SIP Call-ID.
pub struct MediaSessionStore {
    sessions: DashMap<String, MediaSession>,
    /// Who an engine call's end-of-call summary belongs to, for each engine
    /// call not simply named by its own SIP Call-ID. See
    /// [`MediaSessionStore::summary_parties`].
    parties: std::sync::Arc<DashMap<String, EngineParties>>,
    /// What each call was first anchored with, once a bridge has retired its
    /// own session or made it a pair's. See [`own_media`].
    own_media: DashMap<String, own_media::Recorded>,
    /// The answer the media engine gave each call it answered itself
    /// (`answer_local`), until another session replaces it. An 18x carrying
    /// exactly this answer is early media the engine can still connect a
    /// callee behind (`offer_far`).
    local_answers: DashMap<String, String>,
    /// The allocations a controller `dial` made for the profiles its branches
    /// name beyond the call's own session's, by SIP Call-ID, until a branch
    /// answers. See [`dial_branches`].
    dial_branches: DashMap<String, Vec<MediaSession>>,
    /// The sessions a script anchored under a per-call scope, one store per
    /// scope. See [`scoped`].
    scopes: DashMap<crate::rtpengine::CallScope, std::sync::Arc<MediaSessionStore>>,
}

mod dial_branches;
mod scoped;
pub use dial_branches::SettledDialMedia;
mod own_media;
pub use own_media::OwnMedia;

/// The SIP Call-IDs an engine call carries media for, and until when they are
/// kept once no stored session is on it.
#[derive(Debug)]
struct EngineParties {
    parties: Vec<EngineParty>,
    /// `None` while a stored session is on the engine call; set when it
    /// leaves the store, since the engine's summary follows that delete.
    expires_at: Option<tokio::time::Instant>,
    /// The engine's summary was delivered: a repeat reaches nobody. The record
    /// itself stays for the stream ends that follow the summary.
    summarised: bool,
}

/// One party of an engine call: its SIP Call-ID, and the engine tag its
/// media is on, which is how the engine names the party in a per-party event
/// (a digit, a playback, a stream).
#[derive(Debug)]
struct EngineParty {
    sip_call_id: String,
    tag: Option<String>,
}

impl MediaSessionStore {
    pub fn new() -> Self {
        Self {
            sessions: DashMap::new(),
            parties: Default::default(),
            own_media: DashMap::new(),
            local_answers: DashMap::new(),
            dial_branches: DashMap::new(),
            scopes: DashMap::new(),
        }
    }

    /// Record that the engine answered `call_id` itself with `answer_sdp`.
    /// Called after the session is inserted, which clears any earlier one.
    pub fn record_local_answer(&self, call_id: &str, answer_sdp: &str) {
        self.local_answers
            .insert(call_id.to_string(), answer_sdp.to_string());
    }

    /// [`Self::record_local_answer`] for a session that is still stored, the
    /// check and the write made while the session is held, so a teardown that
    /// removes it meanwhile cannot leave the record behind. `false` when the
    /// session is gone.
    pub fn record_local_answer_if_held(&self, call_id: &str, answer_sdp: &str) -> bool {
        let Some(_held) = self.sessions.get(call_id) else {
            return false;
        };
        self.local_answers
            .insert(call_id.to_string(), answer_sdp.to_string());
        true
    }

    /// The answer the engine gave `call_id` itself, while that session lasts.
    pub fn local_answer(&self, call_id: &str) -> Option<String> {
        self.local_answers.get(call_id).map(|entry| entry.clone())
    }

    /// Insert or update a media session.
    ///
    /// A session on an engine call of its own (a bridged pair, a re-anchor) is
    /// recorded as that call's party, so the call's summary still finds the SIP
    /// Call-ID. A session it replaces on another engine call has its parties
    /// released, as [`MediaSessionStore::remove`] releases them.
    pub fn insert(&self, session: MediaSession) {
        let engine_call_id = session.rtpengine_id().to_string();
        let call_id = session.call_id.clone();
        self.local_answers.remove(&call_id);
        if engine_call_id != call_id {
            match self.parties.get_mut(&engine_call_id) {
                Some(mut parties) => parties.expires_at = None,
                None => {
                    self.parties.insert(
                        engine_call_id.clone(),
                        EngineParties {
                            parties: vec![EngineParty {
                                sip_call_id: call_id.clone(),
                                tag: Some(session.from_tag.clone()),
                            }],
                            expires_at: None,
                            summarised: false,
                        },
                    );
                }
            }
        }
        if let Some(replaced) = self.sessions.insert(call_id, session) {
            if replaced.rtpengine_id() != engine_call_id {
                self.release_parties(replaced.rtpengine_id());
            }
        }
    }

    /// Record that the engine call `engine_call_id`, which the session stored
    /// under `call_id` is on, carries the media of each `(SIP Call-ID, engine
    /// tag)` in `parties`: a bridged pair's anchor and peer. Replaces what was
    /// recorded, and keeps a Call-ID listed twice once. Nothing is recorded
    /// unless the stored session is on that engine call, so nothing is recorded
    /// that no removal would ever release.
    pub fn record_parties(
        &self,
        call_id: &str,
        engine_call_id: &str,
        parties: &[(&str, Option<&str>)],
    ) {
        let stored = self
            .sessions
            .get(call_id)
            .is_some_and(|session| session.rtpengine_id() == engine_call_id);
        if !stored {
            return;
        }
        #[cfg(test)]
        record_race::run();
        let mut unique: Vec<EngineParty> = Vec::with_capacity(parties.len());
        for (sip_call_id, tag) in parties {
            if !unique.iter().any(|kept| kept.sip_call_id == *sip_call_id) {
                unique.push(EngineParty {
                    sip_call_id: (*sip_call_id).to_string(),
                    tag: tag.map(str::to_string),
                });
            }
        }
        self.parties.insert(
            engine_call_id.to_string(),
            EngineParties {
                parties: unique,
                expires_at: None,
                summarised: false,
            },
        );
        // A teardown between the check above and this write released nothing
        // (the record was not there yet) and nothing will release it later:
        // release it here, so it expires as the teardown's own would have.
        let still_stored = self
            .sessions
            .get(call_id)
            .is_some_and(|session| session.rtpengine_id() == engine_call_id);
        if !still_stored {
            self.release_parties(engine_call_id);
        }
    }

    /// The SIP Call-ID a per-party engine event on `engine_call_id` belongs
    /// to — a digit, a playback, a recording, a stream — given the engine tag
    /// `tag` the event names.
    ///
    /// On an engine call with one party, that party. On a bridged pair, the
    /// party whose tag it is: a digit the peer pressed is the peer's alone.
    /// `None` when no party, or more than one, carries the tag, since
    /// guessing would hand one party's event to the other. On an engine call
    /// with nothing recorded, `engine_call_id` itself, which is then the SIP
    /// Call-ID. Unlike [`MediaSessionStore::summary_parties`] this spends
    /// nothing: a call reports many such events.
    pub fn event_party(&self, engine_call_id: &str, tag: &str) -> Option<String> {
        let Some(recorded) = self.parties.get(engine_call_id) else {
            return Some(engine_call_id.to_string());
        };
        if let [only] = recorded.parties.as_slice() {
            return Some(only.sip_call_id.clone());
        }
        let mut named = recorded
            .parties
            .iter()
            .filter(|party| party.tag.as_deref() == Some(tag));
        match (named.next(), named.next()) {
            (Some(party), None) => Some(party.sip_call_id.clone()),
            _ => None,
        }
    }

    /// Whether the dialog `sip_call_id` is recorded as a party of engine call
    /// `engine_call_id`: a bridged pair's anchor or peer. A pair parted by an
    /// `unbridge` stays recorded, since its session stays on the engine call,
    /// which is how a second bridge of the same two legs recognises the party
    /// that session already relays to. Spends nothing.
    pub fn is_party(&self, engine_call_id: &str, sip_call_id: &str) -> bool {
        self.parties.get(engine_call_id).is_some_and(|recorded| {
            recorded
                .parties
                .iter()
                .any(|party| party.sip_call_id == sip_call_id)
        })
    }

    /// The store key of the session on engine call `engine_call_id`: the SIP
    /// Call-ID it is stored under, which for a bridged pair or a re-anchor is
    /// not the engine id. `None` when no stored session is on that call.
    pub fn session_key_for_engine_call(&self, engine_call_id: &str) -> Option<String> {
        let on_call = |key: &str| {
            self.sessions
                .get(key)
                .is_some_and(|session| session.rtpengine_id() == engine_call_id)
        };
        if on_call(engine_call_id) {
            return Some(engine_call_id.to_string());
        }
        let recorded = self.parties.get(engine_call_id)?;
        recorded
            .parties
            .iter()
            .map(|party| party.sip_call_id.as_str())
            .find(|key| on_call(key))
            .map(str::to_string)
    }

    /// The SIP Call-IDs the engine's end-of-call summary for `engine_call_id`
    /// belongs to, each once: both parties of a bridged pair, the call a
    /// re-anchored session serves, and otherwise `engine_call_id` itself, which
    /// is then the SIP Call-ID.
    ///
    /// It is found while a stored session is on the call and for
    /// [`crate::control::CHANNEL_TOMBSTONE_GRACE`] after it left the store: the
    /// summary follows the engine delete a teardown issues, and the owners it
    /// goes to stay reachable for that same window.
    ///
    /// Reading the summary leaves the record in place. The engine reports a
    /// deleted call's stream ends (`ws_split_ended`, `ws_tee_ended`, a
    /// recording's end) beside its summary, in no fixed order, and
    /// [`Self::event_party`] needs the record for those: a record taken here
    /// sent them to the engine id, which on a re-anchored call is a dialog no
    /// channel is bound to. The record goes when its release expires, or with
    /// its session.
    pub fn summary_parties(&self, engine_call_id: &str) -> Vec<String> {
        match self.parties.get_mut(engine_call_id) {
            Some(mut parties)
                if !parties.summarised
                    && parties
                        .expires_at
                        .is_none_or(|expires_at| expires_at > tokio::time::Instant::now()) =>
            {
                parties.summarised = true;
                parties
                    .parties
                    .iter()
                    .map(|party| party.sip_call_id.clone())
                    .collect()
            }
            _ => vec![engine_call_id.to_string()],
        }
    }

    /// The call whose media was on `engine_call_id` is now known by the SIP
    /// Call-ID `current` instead of `previous`: a transfer replaced its A-leg
    /// and its channel followed to the new dialog. The engine call is being
    /// deleted, so its record is (re)written naming `current` and released:
    /// the stream ends and summary the delete draws reach the call where its
    /// channel now is, and the record expires like any other.
    pub fn follow_released_engine_call(&self, engine_call_id: &str, previous: &str, current: &str) {
        // Earlier engine calls of this call still within their grace (a
        // replacement before this one) follow too, so none is left naming a
        // Call-ID the channel has already left.
        for mut recorded in self.parties.iter_mut() {
            if recorded.expires_at.is_none() {
                continue;
            }
            for party in recorded.parties.iter_mut() {
                if party.sip_call_id == previous {
                    party.sip_call_id = current.to_string();
                }
            }
        }
        if !self.parties.contains_key(engine_call_id) {
            self.parties.insert(
                engine_call_id.to_string(),
                EngineParties {
                    parties: vec![EngineParty {
                        sip_call_id: current.to_string(),
                        tag: None,
                    }],
                    expires_at: None,
                    summarised: false,
                },
            );
        }
        self.release_parties(engine_call_id);
    }

    /// Remove the session under `old_key`, whose call is now keyed by
    /// `current` (a transfer replaced its A-leg and the channel followed), and
    /// let its engine call's late events follow the call there.
    pub fn remove_followed(&self, old_key: &str, current: &str) {
        if let Some(session) = self.remove(old_key) {
            self.follow_released_engine_call(session.rtpengine_id(), old_key, current);
        }
    }

    /// Number of engine calls with recorded parties (drains to baseline — leak
    /// gate).
    pub fn engine_parties_count(&self) -> usize {
        self.parties.len()
    }

    /// No stored session is on `engine_call_id` any more: keep its parties for
    /// the summary that follows the delete, then let them go. Expiry is a timer
    /// on the current runtime; with none (never the case in the running
    /// server) expired entries are swept here instead, so none is left behind.
    fn release_parties(&self, engine_call_id: &str) {
        let expires_at = tokio::time::Instant::now() + crate::control::CHANNEL_TOMBSTONE_GRACE;
        match self.parties.get_mut(engine_call_id) {
            Some(mut parties) if parties.expires_at.is_none() => {
                parties.expires_at = Some(expires_at);
            }
            _ => return,
        }
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                let parties = std::sync::Arc::clone(&self.parties);
                let engine_call_id = engine_call_id.to_string();
                runtime.spawn(async move {
                    tokio::time::sleep_until(expires_at).await;
                    // Only this release: an engine call stored again since
                    // keeps its entry.
                    parties.remove_if(&engine_call_id, |_, parties| {
                        parties
                            .expires_at
                            .is_some_and(|expiry| expiry <= expires_at)
                    });
                });
            }
            Err(_) => {
                let now = tokio::time::Instant::now();
                self.parties
                    .retain(|_, parties| parties.expires_at.is_none_or(|expiry| expiry > now));
            }
        }
    }

    /// Look up a session by Call-ID.
    pub fn get(&self, call_id: &str) -> Option<MediaSession> {
        self.sessions.get(call_id).map(|entry| entry.clone())
    }

    /// Remove a session by Call-ID. Returns the removed session, if any.
    ///
    /// This is what a call's teardown does, whether or not the call still has
    /// a session of its own, so it also drops what a bridge recorded for the
    /// call when it retired that session ([`own_media`]).
    pub fn remove(&self, call_id: &str) -> Option<MediaSession> {
        self.forget_dial_branches(call_id);
        self.forget_own_media(call_id);
        // The session first, then its record: [`Self::record_local_answer_if_held`]
        // writes while it holds the session, so a record made before this
        // takes the session is cleared below and none can follow it.
        let taken = self.take_session(call_id);
        self.local_answers.remove(call_id);
        taken
    }

    /// Take the session stored under `call_id` out of the store and release
    /// the parties of its engine call.
    fn take_session(&self, call_id: &str) -> Option<MediaSession> {
        let (_, session) = self.sessions.remove(call_id)?;
        self.release_parties(session.rtpengine_id());
        Some(session)
    }

    /// Record the tag of the party that answered the session's offer, the one
    /// on [`MediaSession::to_tag`].
    ///
    /// A tag names one party for the life of the session. The answerer of a
    /// later exchange can be the party already on
    /// [`MediaSession::from_tag`]: the caller answering a re-offer of the
    /// callee's, whose 2xx carries the caller's tag as its To-tag. Recording
    /// that as the `to_tag` would name the caller twice and the callee not
    /// at all, and every reader that finds a party by its leg (a re-offer's
    /// offerer, an answer's pair, whose policy pins whom) would take the
    /// caller for the callee from then on. So the offerer's own tag is never
    /// recorded here. Another tag replaces the one held: a forked INVITE's
    /// final answer may come from another branch than its early media did.
    pub fn set_to_tag(&self, call_id: &str, to_tag: String) {
        if let Some(mut entry) = self.sessions.get_mut(call_id) {
            if entry.from_tag != to_tag {
                entry.to_tag = Some(to_tag);
            }
        }
    }

    /// Forget the answering party of `call_id`'s session: the far leg it was on
    /// is gone and the engine holds the offerer alone again.
    pub fn clear_to_tag(&self, call_id: &str) {
        if let Some(mut entry) = self.sessions.get_mut(call_id) {
            entry.to_tag = None;
        }
    }

    /// Record that the media engine joined a leg into `call_id`'s engine call
    /// `engine_call_id` keeping the leg `kept_tag` names (siphon-rtp
    /// `join_leg`). The engine collapses a two-leg call to that one leg, whose
    /// tag is the call's from-tag from then on: a later re-offer, `unjoin_leg`
    /// or second join names it by that tag, and the released party is no
    /// longer on it. A session on another engine call is left alone.
    pub fn collapse_to_kept_leg(&self, call_id: &str, engine_call_id: &str, kept_tag: &str) {
        if let Some(mut entry) = self.sessions.get_mut(call_id) {
            if entry.rtpengine_id() == engine_call_id {
                entry.from_tag = kept_tag.to_string();
                entry.to_tag = None;
            }
        }
    }

    /// Record the caller's answer to a delayed offer (RFC 3264 §4) on the
    /// session the callee's offer created, and name the two parties in the
    /// order every other session does: the caller on
    /// [`MediaSession::from_tag`], the callee on [`MediaSession::to_tag`].
    ///
    /// Until the answer the session has only the callee, as its offerer.
    /// Left that way round once answered, every reader that names a party by
    /// the leg it is on would name the other one: a hold from the caller
    /// would reach the engine as the callee's re-offer, and the caller would
    /// be pinned by the callee's `received_from` policy.
    pub fn set_delayed_offer_answerer(&self, call_id: &str, caller_tag: String) {
        if let Some(mut entry) = self.sessions.get_mut(call_id) {
            if entry.to_tag.is_none() {
                let callee_tag = std::mem::replace(&mut entry.from_tag, caller_tag);
                entry.to_tag = Some(callee_tag);
            }
        }
    }

    /// Record the WebSocket **tee** attached to a session, or clear it on
    /// detach.
    ///
    /// Kept apart from the takeover bridge below: a bridge plan has to send
    /// `detach_ws_tee` for one and `detach_ws_bridge` for the other, and the
    /// wrong verb succeeds harmlessly rather than failing loudly — so a
    /// conflated flag leaves the media path still owned by the WebSocket
    /// server while the plan believes it was handed back.
    pub fn set_ws_tee(&self, call_id: &str, ws_tee: Option<String>) {
        self.set_ws_tee_stream(call_id, None, ws_tee);
    }

    /// Record a WebSocket tee attached to a session under `stream_id`, or
    /// clear it on detach (`ws_tee` `None`). `stream_id` `None` is the call's
    /// default tee ([`MediaSession::ws_tee`]); a named one is kept beside it in
    /// [`MediaSession::ws_tee_streams`], so a bridge plan detaches every tee
    /// the session carries.
    pub fn set_ws_tee_stream(
        &self,
        call_id: &str,
        stream_id: Option<&str>,
        ws_tee: Option<String>,
    ) {
        let Some(mut entry) = self.sessions.get_mut(call_id) else {
            return;
        };
        match (stream_id, ws_tee) {
            (None, ws_tee) => entry.ws_tee = ws_tee,
            (Some(stream_id), Some(ws_tee)) => {
                entry.ws_tee_streams.insert(stream_id.to_string(), ws_tee);
            }
            (Some(stream_id), None) => {
                entry.ws_tee_streams.remove(stream_id);
            }
        }
    }

    /// Record that a WebSocket **takeover bridge** was attached to a session
    /// mid-call, or that it was detached.
    ///
    /// Only mid-call attaches are tracked here. A bridge negotiated through the
    /// profile's `ws_uri` is not detachable, so flagging it would make a bridge
    /// plan emit a detach the engine refuses.
    pub fn set_ws_bridge_attached(&self, call_id: &str, attached: bool) {
        if let Some(mut entry) = self.sessions.get_mut(call_id) {
            entry.ws_bridge_attached = attached;
        }
    }

    /// Record that a **split bridge** is on a session, or that it was detached
    /// (or ended in a way that gave the parties their audio back).
    pub fn set_ws_split_attached(&self, call_id: &str, attached: bool) {
        if let Some(mut entry) = self.sessions.get_mut(call_id) {
            entry.ws_split_attached = attached;
        }
    }

    /// [`Self::set_ws_split_attached`] for an engine event: only while the
    /// session is still on `engine_call_id`. A late end from an engine call a
    /// transfer deleted reaches the call, but must not clear the flag of a
    /// split running on the call's new engine call.
    pub fn set_ws_split_attached_on(&self, call_id: &str, engine_call_id: &str, attached: bool) {
        if let Some(mut entry) = self.sessions.get_mut(call_id) {
            if entry.rtpengine_id() == engine_call_id {
                entry.ws_split_attached = attached;
            }
        }
    }

    /// The SIP Call-IDs of the two parties of engine call `engine_call_id`
    /// in the order a split's channels carry them: the offerer (the party
    /// whose engine tag is `from_tag`) first, the answerer second.
    ///
    /// A bridged pair records both parties. Any other engine call is the
    /// offerer's own dialog, and the answerer's dialog is not something the
    /// store knows, so it is `None` rather than a guess.
    pub fn split_channels(&self, engine_call_id: &str, from_tag: &str) -> (String, Option<String>) {
        let Some(recorded) = self.parties.get(engine_call_id) else {
            return (engine_call_id.to_string(), None);
        };
        let offerer = recorded
            .parties
            .iter()
            .find(|party| party.tag.as_deref() == Some(from_tag));
        match (offerer, recorded.parties.as_slice()) {
            (Some(offerer), parties) => (
                offerer.sip_call_id.clone(),
                parties
                    .iter()
                    .find(|party| party.sip_call_id != offerer.sip_call_id)
                    .map(|party| party.sip_call_id.clone()),
            ),
            (None, [only]) => (only.sip_call_id.clone(), None),
            (None, _) => (engine_call_id.to_string(), None),
        }
    }

    /// Remove sessions older than `max_age`.
    pub fn sweep_stale(&self, max_age: std::time::Duration) {
        let cutoff = Instant::now() - max_age;
        let mut swept = Vec::new();
        self.sessions.retain(|_, session| {
            let keep = session.created_at > cutoff;
            if !keep {
                swept.push(session.rtpengine_id().to_string());
            }
            keep
        });
        for engine_call_id in swept {
            self.release_parties(&engine_call_id);
        }
        self.sweep_dial_branches(cutoff);
        self.sweep_own_media(cutoff);
        self.sweep_scoped(max_age);
    }

    /// The engine-side call-ids of every session siphon currently holds.
    ///
    /// Engine-side, not SIP: the store is keyed by SIP Call-ID, but a media
    /// engine enumerates by the id siphon offered it, and a media re-anchor
    /// gives a call an engine id of its own. Comparing the wrong one would
    /// read every live call as an orphan.
    pub fn live_engine_call_ids(&self) -> std::collections::HashSet<String> {
        let mut live: std::collections::HashSet<String> = self
            .sessions
            .iter()
            .map(|entry| entry.value().rtpengine_id().to_string())
            .collect();
        live.extend(self.dial_branch_engine_call_ids());
        live.extend(self.scoped_engine_call_ids());
        live
    }

    /// Number of active sessions.
    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    /// Whether the store is empty.
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }
}

#[cfg(test)]
#[path = "session_parties_tests.rs"]
mod session_parties_tests;

impl Default for MediaSessionStore {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;

    fn make_session(call_id: &str) -> MediaSession {
        MediaSession {
            call_id: call_id.to_string(),
            rtpengine_call_id: call_id.to_string(),
            from_tag: "tag-a".to_string(),
            to_tag: None,
            profile: "srtp_to_rtp".to_string(),
            ws_uri: None,
            ws_tee: None,
            ws_tee_streams: Default::default(),
            ws_bridge_attached: false,
            ws_split_attached: false,
            bridge_sides: None,
            created_at: Instant::now(),
        }
    }

    #[test]
    fn a_side_pins_ingress_only_where_its_own_half_asks_for_it() {
        let half = |received_from: bool| crate::config::NgFlagsConfig {
            received_from,
            ..Default::default()
        };
        let mut custom = std::collections::HashMap::new();
        custom.insert(
            "pins_the_offerer".to_string(),
            crate::config::MediaProfileConfig {
                offer: half(true),
                answer: half(false),
            },
        );
        let registry = crate::rtpengine::ProfileRegistry::from_config(&custom);
        let side = |profile: &str, half| SideFlags {
            profile: profile.to_string(),
            half,
        };
        assert!(side("pins_the_offerer", ProfileHalf::Offer).pins_ingress(&registry));
        assert!(!side("pins_the_offerer", ProfileHalf::Answer).pins_ingress(&registry));
        // A profile the registry does not carry pins nothing.
        assert!(!side("no_such_profile", ProfileHalf::Offer).pins_ingress(&registry));
    }

    #[test]
    fn a_join_collapses_the_hosts_session_to_the_leg_it_kept() {
        let store = MediaSessionStore::new();
        let mut relay = make_session("call-1");
        relay.to_tag = Some("tag-b".to_string());
        store.insert(relay);
        // A join on another engine call changes nothing here.
        store.collapse_to_kept_leg("call-1", "other-engine-call", "tag-b");
        let unchanged = store.get("call-1").expect("the session");
        assert_eq!(
            (unchanged.from_tag.as_str(), unchanged.to_tag.as_deref()),
            ("tag-a", Some("tag-b"))
        );
        // Keeping the answerer: its tag is the call's from-tag from then on.
        store.collapse_to_kept_leg("call-1", "call-1", "tag-b");
        let kept = store.get("call-1").expect("the session");
        assert_eq!((kept.from_tag.as_str(), kept.to_tag), ("tag-b", None));
        // An unknown call is a no-op.
        store.collapse_to_kept_leg("call-2", "call-2", "tag-a");
        assert!(store.get("call-2").is_none());
    }

    #[test]
    fn insert_and_get() {
        let store = MediaSessionStore::new();
        store.insert(make_session("call-1"));
        let session = store.get("call-1").unwrap();
        assert_eq!(session.call_id, "call-1");
        assert_eq!(session.from_tag, "tag-a");
        assert!(session.to_tag.is_none());
    }

    #[test]
    fn get_missing_returns_none() {
        let store = MediaSessionStore::new();
        assert!(store.get("nonexistent").is_none());
    }

    #[test]
    fn remove_session() {
        let store = MediaSessionStore::new();
        store.insert(make_session("call-1"));
        assert_eq!(store.len(), 1);
        let removed = store.remove("call-1").unwrap();
        assert_eq!(removed.call_id, "call-1");
        assert!(store.is_empty());
    }

    #[test]
    fn remove_missing_returns_none() {
        let store = MediaSessionStore::new();
        assert!(store.remove("nonexistent").is_none());
    }

    /// The answerer's tag is the other party's. A later answer that comes
    /// from the offerer (it answers a re-offer of the answerer's) leaves both
    /// tags as they are, and a different answerer, as a fork's final answer
    /// can be, replaces the one held.
    #[test]
    fn set_to_tag_never_records_the_offerers_own_tag() {
        let store = MediaSessionStore::new();
        let offerer = make_session("call-1").from_tag;
        store.insert(make_session("call-1"));
        store.set_to_tag("call-1", offerer.clone());
        assert_eq!(store.get("call-1").unwrap().to_tag, None);

        store.set_to_tag("call-1", "tag-early".to_string());
        store.set_to_tag("call-1", offerer.clone());
        let session = store.get("call-1").unwrap();
        assert_eq!(session.from_tag, offerer);
        assert_eq!(session.to_tag.as_deref(), Some("tag-early"));

        store.set_to_tag("call-1", "tag-final".to_string());
        assert_eq!(
            store.get("call-1").unwrap().to_tag.as_deref(),
            Some("tag-final")
        );
    }

    #[test]
    fn set_to_tag() {
        let store = MediaSessionStore::new();
        store.insert(make_session("call-1"));
        store.set_to_tag("call-1", "tag-b".to_string());
        let session = store.get("call-1").unwrap();
        assert_eq!(session.to_tag.as_deref(), Some("tag-b"));
    }

    #[test]
    fn set_to_tag_missing_is_noop() {
        let store = MediaSessionStore::new();
        store.set_to_tag("nonexistent", "tag-b".to_string());
        assert!(store.is_empty());
    }

    #[test]
    fn sweep_stale_removes_old() {
        let store = MediaSessionStore::new();

        // Insert a session with a past created_at.
        let mut old_session = make_session("old-call");
        old_session.created_at = Instant::now() - std::time::Duration::from_secs(120);
        store.insert(old_session);

        // Insert a fresh session.
        store.insert(make_session("new-call"));

        assert_eq!(store.len(), 2);
        store.sweep_stale(std::time::Duration::from_secs(60));
        assert_eq!(store.len(), 1);
        assert!(store.get("old-call").is_none());
        assert!(store.get("new-call").is_some());
    }

    #[test]
    fn concurrent_access() {
        let store = Arc::new(MediaSessionStore::new());
        let mut handles = vec![];

        for index in 0..10 {
            let store = Arc::clone(&store);
            handles.push(thread::spawn(move || {
                let call_id = format!("call-{index}");
                store.insert(make_session(&call_id));
                assert!(store.get(&call_id).is_some());
            }));
        }

        for handle in handles {
            handle.join().unwrap();
        }

        assert_eq!(store.len(), 10);
    }

    #[test]
    fn insert_overwrites_existing() {
        let store = MediaSessionStore::new();
        store.insert(make_session("call-1"));
        let mut updated = make_session("call-1");
        updated.from_tag = "tag-updated".to_string();
        store.insert(updated);
        assert_eq!(store.len(), 1);
        assert_eq!(store.get("call-1").unwrap().from_tag, "tag-updated");
    }

    #[test]
    fn default_trait() {
        let store = MediaSessionStore::default();
        assert!(store.is_empty());
    }

    #[test]
    fn rtpengine_id_uses_field_then_falls_back_to_call_id() {
        // Normal session: rtpengine_call_id == call_id → both agree.
        let mut session = make_session("sip-cid");
        assert_eq!(session.rtpengine_id(), "sip-cid");

        // Decoupled (transfer re-anchor): store key stays the SIP Call-ID, but
        // rtpengine is addressed on the fresh id.
        session.rtpengine_call_id = "b2b-fresh-anchor".to_string();
        assert_eq!(session.call_id, "sip-cid");
        assert_eq!(session.rtpengine_id(), "b2b-fresh-anchor");

        // Back-compat: an empty rtpengine_call_id falls back to the SIP Call-ID.
        session.rtpengine_call_id = String::new();
        assert_eq!(session.rtpengine_id(), "sip-cid");
    }

    /// The takeover URI and the tee URI are independent state. Conflating them
    /// is what made a leg holding a `ws_uri` takeover look like a leg holding a
    /// tee, so the bridge plan sent the tee detach — which succeeds, being
    /// idempotent — and then renegotiated a path the WebSocket server owned.
    #[test]
    fn a_takeover_uri_and_a_tee_uri_are_tracked_apart() {
        let store = MediaSessionStore::new();
        store.insert(MediaSession {
            ws_uri: Some("wss://ai.invalid/takeover".to_string()),
            ..make_session("call-1")
        });

        // A leg with only a takeover has no tee.
        let session = store.get("call-1").expect("session");
        assert!(session.ws_uri.is_some());
        assert!(session.ws_tee.is_none(), "a takeover is not a tee");
        assert!(
            !session.ws_bridge_attached,
            "a profile takeover is not a mid-call attach"
        );

        // Attaching a tee leaves the takeover alone, and vice versa.
        store.set_ws_tee("call-1", Some("wss://asr.invalid/tee".to_string()));
        let session = store.get("call-1").expect("session");
        assert_eq!(session.ws_tee.as_deref(), Some("wss://asr.invalid/tee"));
        assert_eq!(session.ws_uri.as_deref(), Some("wss://ai.invalid/takeover"));

        store.set_ws_tee("call-1", None);
        assert!(store.get("call-1").expect("session").ws_tee.is_none());
        assert!(
            store.get("call-1").expect("session").ws_uri.is_some(),
            "detaching a tee must not disturb the takeover"
        );
    }

    /// A named tee sits beside the default one: setting or clearing either
    /// leaves the other alone, and the session reports a tee while any is on.
    #[test]
    fn named_tees_are_tracked_beside_the_default_tee() {
        let store = MediaSessionStore::new();
        store.insert(make_session("call-1"));

        store.set_ws_tee_stream(
            "call-1",
            Some("transcript"),
            Some("wss://asr.invalid/t".to_string()),
        );
        let session = store.get("call-1").expect("session");
        assert!(session.ws_tee.is_none(), "a named tee is not the default");
        assert_eq!(
            session.ws_tee_streams.get("transcript").map(String::as_str),
            Some("wss://asr.invalid/t")
        );
        assert!(session.websocket_streams().contains(&"tee"));

        store.set_ws_tee("call-1", Some("wss://asr.invalid/default".to_string()));
        store.set_ws_tee_stream(
            "call-1",
            Some("agent-assist"),
            Some("wss://assist.invalid/a".to_string()),
        );
        store.set_ws_tee_stream("call-1", Some("transcript"), None);
        let session = store.get("call-1").expect("session");
        assert_eq!(session.ws_tee.as_deref(), Some("wss://asr.invalid/default"));
        assert_eq!(
            session.ws_tee_streams.keys().collect::<Vec<_>>(),
            vec!["agent-assist"]
        );

        store.set_ws_tee("call-1", None);
        let session = store.get("call-1").expect("session");
        assert_eq!(
            session.ws_tee_streams.len(),
            1,
            "the default stop keeps named tees"
        );
        assert!(session.websocket_streams().contains(&"tee"));

        store.set_ws_tee_stream("call-1", Some("agent-assist"), None);
        let session = store.get("call-1").expect("session");
        assert!(session.ws_tee_streams.is_empty());
        assert!(!session.websocket_streams().contains(&"tee"));
    }

    /// Leak test: the per-call tee map goes with its session. After N calls
    /// each carrying named tees end, the store is back to empty and a new
    /// session on a reused call-id starts with no tee of a previous call.
    #[test]
    fn the_per_call_tee_map_drains_when_the_call_ends() {
        let store = MediaSessionStore::new();
        for index in 0..200 {
            let call_id = format!("call-{index}");
            store.insert(make_session(&call_id));
            for stream_id in ["transcript", "agent-assist", "archive"] {
                store.set_ws_tee_stream(
                    &call_id,
                    Some(stream_id),
                    Some("wss://asr.invalid/t".to_string()),
                );
            }
        }
        let named: usize = (0..200)
            .filter_map(|index| store.get(&format!("call-{index}")))
            .map(|session| session.ws_tee_streams.len())
            .sum();
        assert_eq!(named, 600);

        for index in 0..200 {
            let removed = store.remove(&format!("call-{index}")).expect("session");
            assert_eq!(removed.ws_tee_streams.len(), 3);
        }
        assert!(
            store.is_empty(),
            "every session drained, got {}",
            store.len()
        );

        store.insert(make_session("call-0"));
        assert!(
            store
                .get("call-0")
                .expect("session")
                .ws_tee_streams
                .is_empty(),
            "a reused call-id carries no tee of the call before it"
        );
        // A tee recorded for a call that is gone is not resurrected.
        store.set_ws_tee_stream("gone", Some("transcript"), Some("wss://x.invalid".into()));
        assert!(store.get("gone").is_none());
    }

    /// Only a mid-call attach is detachable, so it is tracked separately from
    /// the profile-negotiated `ws_uri`.
    #[test]
    fn a_mid_call_takeover_is_flagged_detachable_and_clears_on_detach() {
        let store = MediaSessionStore::new();
        store.insert(make_session("call-1"));
        assert!(!store.get("call-1").expect("session").ws_bridge_attached);

        store.set_ws_bridge_attached("call-1", true);
        assert!(store.get("call-1").expect("session").ws_bridge_attached);

        // A re-point stays attached; only a detach clears it.
        store.set_ws_bridge_attached("call-1", true);
        assert!(store.get("call-1").expect("session").ws_bridge_attached);

        store.set_ws_bridge_attached("call-1", false);
        assert!(!store.get("call-1").expect("session").ws_bridge_attached);
    }

    /// A split is tracked apart from a takeover, and goes with the session.
    #[test]
    fn a_split_is_flagged_apart_from_a_takeover_and_drains_with_its_session() {
        let store = MediaSessionStore::new();
        store.insert(make_session("call-1"));
        assert!(!store.get("call-1").expect("session").ws_split_attached);

        store.set_ws_split_attached("call-1", true);
        let session = store.get("call-1").expect("session");
        assert!(session.ws_split_attached);
        assert!(!session.ws_bridge_attached, "a split is not a takeover");

        store.set_ws_split_attached("call-1", false);
        assert!(!store.get("call-1").expect("session").ws_split_attached);

        // Per-call state: removing the session leaves nothing behind.
        store.set_ws_split_attached("call-1", true);
        store.remove("call-1");
        assert!(store.get("call-1").is_none());
        store.set_ws_split_attached("call-1", true);
        assert!(
            store.get("call-1").is_none(),
            "no flag outlives its session"
        );
    }

    #[test]
    fn websocket_streams_names_each_running_stream_by_its_mode() {
        let mut session = make_session("streams@example.test");
        assert!(session.websocket_streams().is_empty());
        session.ws_uri = Some("wss://bot.example.net/negotiated".to_string());
        assert_eq!(
            session.websocket_streams(),
            ["bridge"],
            "a bridge negotiated through ws_uri counts"
        );
        session.ws_uri = None;
        session.ws_bridge_attached = true;
        session.ws_tee = Some("wss://tap.example.net/".to_string());
        session.ws_split_attached = true;
        assert_eq!(session.websocket_streams(), ["bridge", "tee", "split"]);
    }

    /// Channel 0 is the offerer's dialog, channel 1 the answerer's.
    #[test]
    fn a_splits_channels_name_the_offerer_first() {
        let store = MediaSessionStore::new();
        let mut session = make_session("anchor");
        session.rtpengine_call_id = "pair-1".to_string();
        session.from_tag = "tag-a".to_string();
        store.insert(session);
        store.record_parties(
            "anchor",
            "pair-1",
            &[("anchor", Some("tag-a")), ("peer", Some("tag-b"))],
        );
        assert_eq!(
            store.split_channels("pair-1", "tag-a"),
            ("anchor".to_string(), Some("peer".to_string()))
        );
        // The other party's tag as offerer: channel 0 is that party.
        assert_eq!(
            store.split_channels("pair-1", "tag-b"),
            ("peer".to_string(), Some("anchor".to_string()))
        );
        // An engine call nothing paired is its own offerer's dialog.
        assert_eq!(
            store.split_channels("lone-call", "tag-a"),
            ("lone-call".to_string(), None)
        );
    }
}

/// A test hook run between [`MediaSessionStore::record_parties`]' check that
/// the session is stored and its write, where a teardown can land.
#[cfg(test)]
pub(crate) mod record_race {
    use std::cell::RefCell;

    thread_local! {
        static HOOK: RefCell<Option<Box<dyn FnOnce()>>> = RefCell::new(None);
    }

    pub(crate) fn set(hook: impl FnOnce() + 'static) {
        HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
    }

    pub(super) fn run() {
        if let Some(hook) = HOOK.with(|slot| slot.borrow_mut().take()) {
            hook();
        }
    }
}
