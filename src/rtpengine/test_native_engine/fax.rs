//! What the test engine does with a fax, as siphon-rtp 1.17.0 documents it
//! (docs/control/json.md, "Fax"): arming needs an answered call the engine
//! terminates; while a fax is armed the prompt, recording, join, seat and
//! WebSocket verbs are refused `fax-active`; the engine's T.38 offer, the
//! peer's answer to it and its withdrawal follow the one-offer-at-a-time
//! rules; and the peer's own switch (an image-only `answer_local`) is answered
//! with the engine's T.38 parameters on an armed call and refused
//! `fax-not-armed` on any other. A test holds a switch in progress with
//! [`FaxModel::hold_switch`] to see the `fax-t38-busy` glare.
//!
//! The engine here sends no events: a test injects the ones it would have.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use siphon_rtp_proto::Command;

use super::Recorded;

/// The engine's T.38 offer, the audio kept at port 0 (RFC 3264 §8.2).
pub(crate) const NATIVE_ENGINE_T38_OFFER: &str = concat!(
    "v=0\r\n",
    "o=- 7 8 IN IP4 203.0.113.60\r\n",
    "s=-\r\n",
    "c=IN IP4 203.0.113.60\r\n",
    "t=0 0\r\n",
    "m=audio 0 RTP/AVP 0\r\n",
    "m=image 54000 udptl t38\r\n",
    "a=T38FaxVersion:3\r\n",
    "a=T38MaxBitRate:14400\r\n",
    "a=T38FaxRateManagement:transferredTCF\r\n",
    "a=T38FaxMaxBuffer:1800\r\n",
    "a=T38FaxMaxDatagram:400\r\n",
    "a=T38FaxUdpEC:t38UDPRedundancy\r\n",
);

/// The engine's answer to the peer's switch to T.38.
pub(crate) const NATIVE_ENGINE_T38_ANSWER: &str = concat!(
    "v=0\r\n",
    "o=- 7 8 IN IP4 203.0.113.60\r\n",
    "s=-\r\n",
    "c=IN IP4 203.0.113.60\r\n",
    "t=0 0\r\n",
    "m=audio 0 RTP/AVP 0\r\n",
    "m=image 54000 udptl t38\r\n",
    "a=T38FaxVersion:3\r\n",
    "a=T38MaxBitRate:14400\r\n",
    "a=T38FaxRateManagement:transferredTCF\r\n",
    "a=T38FaxMaxBuffer:1800\r\n",
    "a=T38FaxMaxDatagram:400\r\n",
    "a=T38FaxUdpEC:t38UDPRedundancy\r\n",
);

/// The call's audio restated as an offer, after `fax_t38_cancel`.
pub(crate) const NATIVE_ENGINE_AUDIO_REOFFER: &str = concat!(
    "v=0\r\n",
    "o=- 7 9 IN IP4 203.0.113.60\r\n",
    "s=-\r\n",
    "c=IN IP4 203.0.113.60\r\n",
    "t=0 0\r\n",
    "m=audio 51000 RTP/AVP 0 101\r\n",
    "a=rtpmap:0 PCMU/8000\r\n",
    "a=rtpmap:101 telephone-event/8000\r\n",
    "a=sendrecv\r\n",
);

type CallKey = (Option<String>, String);

/// One armed fax.
#[derive(Default, Clone)]
struct ArmedFax {
    fax_id: String,
    /// The engine's T.38 offer is out.
    offer_out: bool,
    /// The call is on T.38.
    switched: bool,
    /// The audio `fax_t38_cancel` restated is out as an offer.
    audio_offer_out: bool,
    /// The party's answer to that audio, as the engine took it.
    audio_answer: Option<String>,
}

/// The faxes the engine holds, keyed `(scope, call_id)`.
#[derive(Default)]
pub(super) struct FaxModel {
    armed: Mutex<HashMap<CallKey, ArmedFax>>,
    /// Calls on which a switch to T.38 is in progress, held by a test.
    switching: Mutex<HashSet<String>>,
    next_fax: std::sync::atomic::AtomicU64,
    /// A refusal token a test forces on the next audio answer of a call.
    forced_audio_refusal: Mutex<HashMap<String, &'static str>>,
}

/// Why the engine refuses `sdp` as the party's answer to the audio
/// `fax_t38_cancel` offered (siphon-rtp 1.17.0, docs/control/json.md): the
/// audio kept at port 0, so the call has no media (`audio-refused`); keying
/// the offer did not state (`audio-transport`, modelled as any profile but
/// plain RTP/AVP); ICE (`audio-ice`, modelled as any ICE attribute, where the
/// engine refuses changed credentials or a move on an ICE call); or the
/// offered format not taken (`audio-codec`; the offer is
/// [`NATIVE_ENGINE_AUDIO_REOFFER`], PCMU and telephone-event). The engine's
/// other two, `audio-undelivered` (its media pipeline did not take the
/// answer) and `audio-no-offer` (the offer voided while the answer was
/// checked), have no SDP cause: a test forces them with
/// [`FaxModel::force_audio_refusal`].
fn audio_answer_refusal(sdp: &str) -> Option<&'static str> {
    let Some(audio) = sdp
        .lines()
        .find_map(|line| line.strip_prefix("m=audio "))
        .filter(|rest| !rest.starts_with("0 "))
    else {
        return Some("audio-refused");
    };
    let mut fields = audio.split_whitespace().skip(1);
    if fields.next() != Some("RTP/AVP") {
        return Some("audio-transport");
    }
    if sdp
        .lines()
        .any(|line| line.starts_with("a=ice-ufrag:") || line.starts_with("a=candidate:"))
    {
        return Some("audio-ice");
    }
    if !fields.any(|payload_type| payload_type == "0") {
        return Some("audio-codec");
    }
    None
}

/// Whether `sdp` accepts or offers an `m=image … udptl t38` stream on a port
/// other than 0.
fn has_image(sdp: &str) -> bool {
    sdp.lines().any(|line| {
        line.strip_prefix("m=image ")
            .is_some_and(|rest| !rest.starts_with("0 ") && rest.contains("udptl"))
    })
}

/// Whether `sdp` is a switch to T.38: an image stream, and no audio on a port
/// other than 0.
fn is_switch(sdp: &str) -> bool {
    has_image(sdp)
        && !sdp.lines().any(|line| {
            line.strip_prefix("m=audio ")
                .is_some_and(|rest| !rest.starts_with("0 "))
        })
}

fn refused_active(verb: &str) -> Option<String> {
    Some(format!("{verb}: fax-active: a fax is armed on the call"))
}

fn station_id_ok(station_id: &str) -> bool {
    station_id.len() <= 20
        && station_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'+' || byte == b' ')
}

impl FaxModel {
    /// What the engine records of a fax command.
    pub(super) fn record(
        command: &Command,
    ) -> Option<(Option<Recorded>, Option<String>, bool, bool)> {
        let (name, call_id, from_tag, detail, sdp) = match command {
            Command::FaxReceive {
                call_id,
                from_tag,
                path,
                ..
            } => ("fax_receive", call_id, from_tag, Some(path.clone()), None),
            Command::FaxSend {
                call_id,
                from_tag,
                path,
                ..
            } => ("fax_send", call_id, from_tag, Some(path.clone()), None),
            Command::FaxStop {
                call_id,
                from_tag,
                fax_id,
            } => ("fax_stop", call_id, from_tag, Some(fax_id.clone()), None),
            Command::FaxT38Offer { call_id, from_tag } => (
                "fax_t38_offer",
                call_id,
                from_tag,
                None,
                Some(NATIVE_ENGINE_T38_OFFER.to_string()),
            ),
            Command::FaxT38Answer {
                call_id,
                from_tag,
                sdp,
                ..
            } => ("fax_t38_answer", call_id, from_tag, Some(sdp.clone()), None),
            Command::FaxT38Cancel { call_id, from_tag } => (
                "fax_t38_cancel",
                call_id,
                from_tag,
                None,
                Some(NATIVE_ENGINE_AUDIO_REOFFER.to_string()),
            ),
            _ => return None,
        };
        Some((
            Some(Recorded {
                detail,
                ..Recorded::new(name, call_id, from_tag)
            }),
            sdp,
            false,
            true,
        ))
    }

    /// Hold a switch to T.38 in progress on `call_id`, or let it go.
    pub(super) fn hold_switch(&self, call_id: &str, held: bool) {
        if let Ok(mut switching) = self.switching.lock() {
            if held {
                switching.insert(call_id.to_string());
            } else {
                switching.remove(call_id);
            }
        }
    }

    /// The fax armed on `call_id`, in any scope.
    pub(super) fn armed_on(&self, call_id: &str) -> Option<String> {
        self.armed.lock().ok().and_then(|armed| {
            armed
                .iter()
                .find(|((_, armed_call), _)| armed_call == call_id)
                .map(|(_, fax)| fax.fax_id.clone())
        })
    }

    /// Whether the call is on T.38.
    pub(super) fn switched(&self, call_id: &str) -> bool {
        self.armed.lock().ok().is_some_and(|armed| {
            armed
                .iter()
                .any(|((_, armed_call), fax)| armed_call == call_id && fax.switched)
        })
    }

    /// The party's audio answer the engine took on `call_id`, in any scope.
    pub(super) fn audio_answer(&self, call_id: &str) -> Option<String> {
        self.armed.lock().ok().and_then(|armed| {
            armed
                .iter()
                .find(|((_, armed_call), _)| armed_call == call_id)
                .and_then(|(_, fax)| fax.audio_answer.clone())
        })
    }

    /// Refuse the next audio answer on `call_id` with `token`.
    pub(super) fn force_audio_refusal(&self, call_id: &str, token: &'static str) {
        if let Ok(mut forced) = self.forced_audio_refusal.lock() {
            forced.insert(call_id.to_string(), token);
        }
    }

    /// The SDP the engine answers an accepted `command` with, given the
    /// `sdp` it would answer outside a fax: none for the party's answer to
    /// a fax's audio, its own T.38 parameters for a peer's switch.
    pub(super) fn answer_sdp(
        &self,
        command: &Command,
        scope: &Option<String>,
        sdp: Option<String>,
    ) -> Option<String> {
        if self.answers_audio(command, scope) {
            return None;
        }
        self.switch_answer(command).or(sdp)
    }

    /// Whether `command` is the party's answer to the audio `fax_t38_cancel`
    /// offered, which the engine routes to the fax ahead of any other
    /// reading of an `answer` (an `offer_local` answered already included)
    /// and takes with no SDP of its own.
    pub(super) fn answers_audio(&self, command: &Command, scope: &Option<String>) -> bool {
        let Command::Answer { call_id, .. } = command else {
            return false;
        };
        self.armed.lock().ok().is_some_and(|armed| {
            armed
                .get(&(scope.clone(), call_id.clone()))
                .is_some_and(|fax| fax.audio_offer_out)
        })
    }

    fn busy(&self, call_id: &str) -> bool {
        self.switching
            .lock()
            .ok()
            .is_some_and(|switching| switching.contains(call_id))
    }

    /// The refusal the engine answers `command` with, if any. `local` holds the
    /// calls the engine terminates itself.
    pub(super) fn refusal(
        &self,
        command: &Command,
        scope: &Option<String>,
        local: &Mutex<HashSet<CallKey>>,
    ) -> Option<String> {
        let armed = self.armed.lock().ok()?;
        let fax = |call_id: &str| armed.get(&(scope.clone(), call_id.to_string()));
        let refused = |verb: &str, token: &str| Some(format!("{verb}: fax-{token}: refused"));
        match command {
            Command::FaxReceive {
                call_id,
                path,
                local_station_id,
                max_rate_bps,
                ..
            }
            | Command::FaxSend {
                call_id,
                path,
                local_station_id,
                max_rate_bps,
                ..
            } => {
                let verb = if matches!(command, Command::FaxReceive { .. }) {
                    "fax_receive"
                } else {
                    "fax_send"
                };
                let is_local = local
                    .lock()
                    .ok()
                    .is_some_and(|local| local.contains(&(scope.clone(), call_id.clone())));
                if !path.starts_with('/') {
                    refused(verb, "bad-path")
                } else if local_station_id
                    .as_deref()
                    .is_some_and(|station_id| !station_id_ok(station_id))
                {
                    refused(verb, "bad-station-id")
                } else if max_rate_bps.is_some_and(|rate| rate < siphon_rtp_proto::FAX_MIN_RATE_BPS)
                {
                    refused(verb, "bad-rate")
                } else if !is_local {
                    refused(verb, "not-single-leg")
                } else if fax(call_id).is_some() {
                    refused(verb, "already-armed")
                } else {
                    None
                }
            }
            Command::FaxStop {
                call_id, fax_id, ..
            } => match fax(call_id) {
                Some(armed) if armed.fax_id == *fax_id => None,
                _ => refused("fax_stop", "unknown-id"),
            },
            Command::FaxT38Offer { call_id, .. } => match fax(call_id) {
                None => refused("fax_t38_offer", "not-armed"),
                Some(_) if self.busy(call_id) => refused("fax_t38_offer", "t38-busy"),
                Some(armed) if armed.switched => refused("fax_t38_offer", "t38-switched"),
                Some(armed) if armed.offer_out => refused("fax_t38_offer", "t38-offer-pending"),
                Some(_) => None,
            },
            Command::FaxT38Answer { call_id, sdp, .. } => match fax(call_id) {
                _ if self.busy(call_id) => refused("fax_t38_answer", "t38-busy"),
                Some(armed) if armed.offer_out && !has_image(sdp) => {
                    refused("fax_t38_answer", "t38-no-image")
                }
                Some(armed) if armed.offer_out => None,
                _ => refused("fax_t38_answer", "t38-no-offer"),
            },
            Command::FaxT38Cancel { call_id, .. } => match fax(call_id) {
                _ if self.busy(call_id) => refused("fax_t38_cancel", "t38-busy"),
                Some(armed) if armed.switched => refused("fax_t38_cancel", "t38-switched"),
                _ => None,
            },
            // The party's answer to the audio `fax_t38_cancel` restated. Any
            // other answer is not the fax's. `audio-no-offer` (the offer
            // voided while the answer is checked) is a race a test forces.
            Command::Answer { call_id, sdp, .. } => match fax(call_id) {
                Some(armed) if !armed.audio_offer_out => None,
                None => None,
                Some(_) if self.busy(call_id) => refused("answer", "t38-busy"),
                Some(_) => self
                    .forced_audio_refusal
                    .lock()
                    .ok()
                    .and_then(|mut forced| forced.remove(call_id))
                    .or_else(|| audio_answer_refusal(sdp))
                    .and_then(|token| refused("answer", token)),
            },
            // The peer's switch.
            Command::AnswerLocal { call_id, sdp, .. } if is_switch(sdp) => match fax(call_id) {
                None => refused("answer_local", "not-armed"),
                Some(_) if self.busy(call_id) => refused("answer_local", "t38-busy"),
                Some(_) => None,
            },
            // What an armed fax keeps the call from.
            Command::PlayMedia { call_id, .. } if fax(call_id).is_some() => {
                refused_active("play_media")
            }
            Command::PlayDtmf { call_id, .. } if fax(call_id).is_some() => {
                refused_active("play_dtmf")
            }
            Command::StartRecording { call_id, .. } if fax(call_id).is_some() => {
                refused_active("start_recording")
            }
            Command::JoinLeg { call_id, .. } if fax(call_id).is_some() => {
                refused_active("join_leg")
            }
            Command::ConferenceSeat { call_id, .. } if fax(call_id).is_some() => {
                refused_active("conference_seat")
            }
            Command::AttachWsTee { call_id, .. } if fax(call_id).is_some() => {
                refused_active("attach_ws_tee")
            }
            Command::AttachWsSplit(attach) if fax(&attach.call_id).is_some() => {
                refused_active("attach_ws_split")
            }
            Command::AttachWsBridge(attach) if fax(&attach.call_id).is_some() => {
                refused_active("attach_ws_bridge")
            }
            _ => None,
        }
    }

    /// The engine's answer to the peer's switch on an armed call: its own
    /// T.38 parameters, in place of the audio answer.
    fn switch_answer(&self, command: &Command) -> Option<String> {
        match command {
            Command::AnswerLocal { sdp, .. } if is_switch(sdp) => {
                Some(NATIVE_ENGINE_T38_ANSWER.to_string())
            }
            _ => None,
        }
    }

    /// Act on an accepted command; the `fax_id` of an arming.
    pub(super) fn accepted(&self, command: &Command, scope: &Option<String>) -> Option<String> {
        let mut armed = self.armed.lock().ok()?;
        let key = |call_id: &str| (scope.clone(), call_id.to_string());
        match command {
            Command::FaxReceive { call_id, .. } | Command::FaxSend { call_id, .. } => {
                let number = self
                    .next_fax
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let fax_id = format!("fax-{}-{number}", call_id.len());
                armed.insert(
                    key(call_id),
                    ArmedFax {
                        fax_id: fax_id.clone(),
                        ..ArmedFax::default()
                    },
                );
                Some(fax_id)
            }
            Command::FaxStop { call_id, .. } | Command::Delete { call_id, .. } => {
                armed.remove(&key(call_id));
                None
            }
            Command::FaxT38Offer { call_id, .. } => {
                if let Some(fax) = armed.get_mut(&key(call_id)) {
                    fax.offer_out = true;
                    fax.audio_offer_out = false;
                }
                None
            }
            Command::FaxT38Cancel { call_id, .. } => {
                if let Some(fax) = armed.get_mut(&key(call_id)) {
                    fax.offer_out = false;
                    fax.audio_offer_out = true;
                }
                None
            }
            Command::Answer { call_id, sdp, .. } => {
                if let Some(fax) = armed
                    .get_mut(&key(call_id))
                    .filter(|fax| fax.audio_offer_out)
                {
                    fax.audio_offer_out = false;
                    fax.audio_answer = Some(sdp.clone());
                }
                None
            }
            Command::FaxT38Answer { call_id, .. } => {
                if let Some(fax) = armed.get_mut(&key(call_id)) {
                    fax.offer_out = false;
                    fax.switched = true;
                }
                None
            }
            Command::AnswerLocal { call_id, sdp, .. } if is_switch(sdp) => {
                if let Some(fax) = armed.get_mut(&key(call_id)) {
                    fax.offer_out = false;
                    fax.switched = true;
                }
                None
            }
            _ => None,
        }
    }
}

/// The fax knobs a test turns on the engine.
impl super::NativeTestEngine {
    /// Hold a switch to T.38 in progress on engine call `call_id` (the
    /// engine then refuses a peer switch, an offer, an answer and a cancel
    /// `fax-t38-busy`), or let it go.
    pub(crate) fn hold_fax_switch(&self, call_id: &str, held: bool) {
        self.fax.hold_switch(call_id, held);
    }

    /// The `fax_id` armed on engine call `call_id`, if a fax is.
    pub(crate) fn armed_fax(&self, call_id: &str) -> Option<String> {
        self.fax.armed_on(call_id)
    }

    /// The party's answer to the audio of the fax on engine call `call_id`,
    /// as the engine took it (`answer` after `fax_t38_cancel`).
    pub(crate) fn fax_audio_answer(&self, call_id: &str) -> Option<String> {
        self.fax.audio_answer(call_id)
    }

    /// Refuse the next audio answer on engine call `call_id` with `token`
    /// (`audio-undelivered`, which no SDP provokes).
    pub(crate) fn refuse_fax_audio_answer(&self, call_id: &str, token: &'static str) {
        self.fax.force_audio_refusal(call_id, token);
    }

    /// Whether the fax on engine call `call_id` is on T.38.
    pub(crate) fn fax_switched(&self, call_id: &str) -> bool {
        self.fax.switched(call_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_switch_is_an_image_stream_with_the_audio_declined() {
        assert!(is_switch(NATIVE_ENGINE_T38_OFFER));
        assert!(!is_switch(NATIVE_ENGINE_AUDIO_REOFFER));
        assert!(!is_switch(concat!(
            "v=0\r\n",
            "m=audio 4000 RTP/AVP 0\r\n",
            "m=image 4002 udptl t38\r\n"
        )));
        assert!(!has_image("v=0\r\nm=image 0 udptl t38\r\n"));
    }

    #[test]
    fn an_audio_answer_is_refused_with_the_token_naming_why() {
        let answer =
            |media: &str, extra: &str| format!("v=0\r\nc=IN IP4 192.0.2.10\r\n{media}\r\n{extra}");
        assert_eq!(
            audio_answer_refusal(&answer("m=audio 20000 RTP/AVP 0 101", "")),
            None
        );
        assert_eq!(
            audio_answer_refusal(&answer("m=audio 0 RTP/AVP 0", "")),
            Some("audio-refused")
        );
        assert_eq!(
            audio_answer_refusal(&answer("m=image 4000 udptl t38", "")),
            Some("audio-refused")
        );
        assert_eq!(
            audio_answer_refusal(&answer("m=audio 20000 RTP/SAVP 0", "")),
            Some("audio-transport")
        );
        assert_eq!(
            audio_answer_refusal(&answer("m=audio 20000 RTP/AVP 0", "a=ice-ufrag:abcd\r\n")),
            Some("audio-ice")
        );
        assert_eq!(
            audio_answer_refusal(&answer("m=audio 20000 RTP/AVP 8 101", "")),
            Some("audio-codec")
        );
    }

    #[test]
    fn an_audio_answer_is_the_faxs_only_while_its_offer_is_out() {
        let model = FaxModel::default();
        let local = Mutex::new(HashSet::new());
        let scope = None;
        let answer = Command::Answer {
            call_id: "c1".to_string(),
            from_tag: "a".to_string(),
            to_tag: String::new(),
            sdp: "v=0\r\nm=audio 20000 RTP/AVP 0\r\n".to_string(),
            profile: Default::default(),
            association: None,
        };
        // No fax armed, or armed with no audio offer out: an ordinary
        // answer, which the fax does not take or refuse.
        assert_eq!(model.refusal(&answer, &scope, &local), None);
        if let Ok(mut armed) = model.armed.lock() {
            armed.insert((None, "c1".to_string()), ArmedFax::default());
        }
        assert!(!model.answers_audio(&answer, &scope));
        assert_eq!(model.refusal(&answer, &scope, &local), None);
        let cancel = Command::FaxT38Cancel {
            call_id: "c1".to_string(),
            from_tag: "a".to_string(),
        };
        model.accepted(&cancel, &scope);
        assert!(model.answers_audio(&answer, &scope));
        model.hold_switch("c1", true);
        let refusal = model.refusal(&answer, &scope, &local).unwrap_or_default();
        assert!(refusal.starts_with("answer: fax-t38-busy:"), "{refusal}");
        model.hold_switch("c1", false);
        for token in [
            "audio-undelivered",
            // The offer voided while the answer was checked.
            "audio-no-offer",
        ] {
            model.force_audio_refusal("c1", token);
            let refusal = model.refusal(&answer, &scope, &local).unwrap_or_default();
            assert!(
                refusal.starts_with(&format!("answer: fax-{token}:")),
                "{refusal}"
            );
        }
        assert_eq!(model.refusal(&answer, &scope, &local), None);
        model.accepted(&answer, &scope);
        assert!(model.audio_answer("c1").is_some());
        // Taken once: the next answer is no longer the fax's.
        assert!(!model.answers_audio(&answer, &scope));
        assert_eq!(model.refusal(&answer, &scope, &local), None);
    }

    /// A call whose INVITE had no SDP: while the engine's `offer_local`
    /// waits for its answer every fax verb is refused `fax-not-answered`,
    /// and once answered the fax's audio answer is the fax's, not a second
    /// answer to the `offer_local`.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_delayed_offer_call_refuses_fax_until_answered_then_takes_the_audio_answer() {
        let engine = super::super::NativeTestEngine::start_with_features(&[
            "relay",
            "offer_local",
            "fax_t38",
        ])
        .await;
        let backend = engine.backend();
        let flags = crate::rtpengine::NgFlags::default();
        let request = crate::rtpengine::fax::FaxRequest::build(
            crate::rtpengine::fax::FaxDirection::Receive,
            "/var/spool/fax/in.tif",
            None,
            None,
            None,
        )
        .expect("a good request");
        let caller_answer = "v=0\r\no=caller 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0 101\r\n";

        backend
            .offer_local("c1", "a", &flags)
            .await
            .expect("the engine's offer");
        let refused = backend
            .fax_arm("c1", "a", &request)
            .await
            .expect_err("no fax before the answer");
        assert_eq!(
            refused.refusal_token(),
            Some("fax-not-answered"),
            "{refused}"
        );
        backend
            .complete_offer_local("c1", "a", "b", caller_answer.as_bytes(), &flags)
            .await
            .expect("the caller's answer");
        backend
            .fax_arm("c1", "a", &request)
            .await
            .expect("armed once answered");
        backend.fax_t38_offer("c1", "a").await.expect("an offer");
        backend
            .fax_t38_cancel("c1", "a")
            .await
            .expect("the audio back");
        backend
            .fax_audio_answer("c1", "a", caller_answer.as_bytes(), &flags)
            .await
            .expect("the fax's audio answer, not a second offer_local answer");
        assert!(engine.fax_audio_answer("c1").is_some());
    }
}
