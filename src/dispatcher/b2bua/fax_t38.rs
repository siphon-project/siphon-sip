//! Fax on a call the media engine terminates, and the re-INVITE to T.38 that
//! siphon owns in both directions.
//!
//! Arming (`fax_receive` / `fax_send`) is the engine's; the switch to T.38 is a
//! re-INVITE on the party's dialog, which only siphon can send or answer:
//!
//! * **The engine switches** (`t38: "prefer"`, right after arming): siphon
//!   asks the engine for its offer (`fax_t38_offer`), sends it as a re-INVITE,
//!   and hands the 2xx's answer back (`fax_t38_answer`). A refused re-INVITE
//!   (488, 606, any failure or no answer in time) withdraws the offer
//!   (`fax_t38_cancel`) and the call keeps its audio, which the dialog never
//!   left (RFC 3261 §14.1). A `491` withdraws it too, and the whole switch is
//!   tried again after the RFC 3261 §14.1 wait. A 2xx that accepts no image
//!   stream leaves the party with no media at all (every audio stream was
//!   offered at port 0), so the audio is offered back with the engine's
//!   cancel SDP (never offered to the engine as a T.38 answer) and the
//!   party's answer handed to the engine (`answer`). An answer that still
//!   keeps the audio at port 0 (`fax-audio-refused`), or a re-offer the party
//!   refuses or never answers, leaves the call with no media, so it is ended
//!   with a BYE. Any other refusal of the answer ends the fax and keeps the
//!   call.
//! * **The peer switches**: its image-only re-INVITE is answered by the
//!   engine like any one-legged re-offer (`answer_local`, or `reoffer` on a
//!   joined leg); on a call with no fax armed the engine refuses it
//!   (`fax-not-armed`, answered 488), and while the engine's own switch is in
//!   progress it refuses `fax-t38-busy`, answered 491 (glare).
//!
//! One INVITE toward the party at a time: the re-INVITE is sent by the same
//! test-and-set every re-offer takes, so a switch never overlaps another
//! re-INVITE on the dialog.

use crate::b2bua::reoffer::AnswerExtras;
use crate::dispatcher::*;
use crate::rtpengine::error::RtpEngineError;
use crate::rtpengine::fax::{FaxRecord, FaxRequest, T38Policy, FAX_AUDIO_FEATURE};
use crate::rtpengine::MediaBackend;

/// How long a fax re-INVITE may go without a final response: Timer B (64·T1)
/// with room to spare, after which the switch is given up.
const FAX_REINVITE_WAIT: std::time::Duration = std::time::Duration::from_secs(40);

/// The engine's refusal of an answer to the audio that keeps it at port 0
/// (siphon-rtp 1.17.0).
const AUDIO_REFUSED: &str = "fax-audio-refused";

/// How long the re-INVITE of the call `sip_call_id` is waited for. A test can
/// shorten it for one call, so the timeout path runs in a test without
/// shortening it for the tests running beside it.
fn reinvite_wait(sip_call_id: &str) -> std::time::Duration {
    #[cfg(test)]
    if let Some(wait) = test_reinvite_waits().get(sip_call_id) {
        return *wait;
    }
    let _ = sip_call_id;
    FAX_REINVITE_WAIT
}

#[cfg(test)]
pub(crate) fn test_reinvite_waits() -> &'static dashmap::DashMap<String, std::time::Duration> {
    static WAITS: std::sync::OnceLock<dashmap::DashMap<String, std::time::Duration>> =
        std::sync::OnceLock::new();
    WAITS.get_or_init(dashmap::DashMap::new)
}

/// Why a fax verb did nothing.
#[derive(Debug)]
pub enum FaxFailure {
    /// No call with that Call-ID has a media session siphon anchored.
    NoMedia,
    /// No fax is armed on the call (`fax_stop` without one).
    NotArmed,
    /// The media backend refused or could not run the verb.
    Engine(RtpEngineError),
}

impl std::fmt::Display for FaxFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoMedia => write!(formatter, "call has no anchored media session"),
            Self::NotArmed => write!(formatter, "no fax is armed on the call"),
            Self::Engine(error) => write!(formatter, "{error}"),
        }
    }
}

/// A 2xx's answer, and where the 2xx came from.
type FaxAnswer = (Vec<u8>, std::net::IpAddr);

/// The 2xx answers of fax re-INVITEs, by Via branch: `None` until the 2xx
/// arrives. An entry lives from the send to the settle of its re-INVITE, both
/// in [`switch_to_t38`], which always removes it.
fn fax_answers() -> &'static dashmap::DashMap<String, Option<FaxAnswer>> {
    static ANSWERS: std::sync::OnceLock<dashmap::DashMap<String, Option<FaxAnswer>>> =
        std::sync::OnceLock::new();
    ANSWERS.get_or_init(dashmap::DashMap::new)
}

/// Keep the answer a 2xx to a re-INVITE carried, when the re-INVITE is a
/// fax switch's. Called from the re-INVITE response path before the final
/// status is settled, so the switch finds it when it wakes.
pub fn note_fax_answer(branch: &str, answer: &[u8], answered_from: std::net::IpAddr) {
    if let Some(mut slot) = fax_answers().get_mut(branch) {
        *slot = Some((answer.to_vec(), answered_from));
    }
}

/// How many fax re-INVITEs have no final response yet, for the leak test.
#[cfg(test)]
pub fn fax_reinvites_in_flight() -> usize {
    fax_answers().len()
}

/// Identity of the media session store of `state`, for [`FaxRecord::owner`].
fn session_store_identity(state: &DispatcherState) -> usize {
    state
        .rtpengine_sessions
        .as_ref()
        .map(|store| Arc::as_ptr(store) as usize)
        .unwrap_or_default()
}

/// Drop the fax records of calls this dispatcher no longer has a media
/// session for. Run with the periodic sweeps.
pub fn sweep_ended_faxes(state: &DispatcherState) {
    let Some(sessions) = state.rtpengine_sessions.as_ref() else {
        return;
    };
    crate::rtpengine::fax::sweep_ended_faxes(session_store_identity(state), |sip_call_id| {
        sessions.get(sip_call_id).is_some()
    });
}

/// The backend and the engine call and tag of the media session of the call
/// whose SIP Call-ID is `sip_call_id`.
fn fax_target(
    state: &DispatcherState,
    sip_call_id: &str,
) -> Result<(Arc<MediaBackend>, String, String), FaxFailure> {
    let backend = state.rtpengine_set.clone().ok_or(FaxFailure::NoMedia)?;
    let session = state
        .rtpengine_sessions
        .as_ref()
        .and_then(|sessions| sessions.get(sip_call_id))
        .ok_or(FaxFailure::NoMedia)?;
    Ok((
        backend,
        session.rtpengine_id().to_string(),
        session.from_tag.clone(),
    ))
}

/// Arm a fax on the call `sip_call_id` of the running dispatcher.
pub async fn b2bua_arm_fax(
    sip_call_id: &str,
    request: FaxRequest,
    t38: T38Policy,
) -> Result<String, FaxFailure> {
    arm_fax_on(Arc::new(RunningDispatcher), sip_call_id, request, t38).await
}

/// Stop the fax armed on the call `sip_call_id` of the running dispatcher.
pub async fn b2bua_stop_fax(sip_call_id: &str, fax_id: Option<&str>) -> Result<String, FaxFailure> {
    let state = B2BUA_CONTROL
        .get()
        .map(|control| Arc::clone(&control.state))
        .ok_or(FaxFailure::NoMedia)?;
    stop_fax_on(&state, sip_call_id, fax_id).await
}

/// Arm the engine as fax receiver or sender on the call `sip_call_id`, keep
/// the fax's record, and, under `t38: "prefer"` on a call with a dialog,
/// start the switch to T.38. Returns the `fax_id`.
///
/// `t38: "never"` keeps the fax on audio, which needs an engine that runs a
/// fax modem on audio (it lists `fax_audio`); refused as unsupported before
/// anything is armed otherwise.
pub async fn arm_fax_on(
    dispatcher: Arc<dyn DispatcherHandle>,
    sip_call_id: &str,
    mut request: FaxRequest,
    t38: T38Policy,
) -> Result<String, FaxFailure> {
    let (backend, engine_call_id, from_tag, owner, internal_call_id) = {
        let state = dispatcher.state().ok_or(FaxFailure::NoMedia)?;
        let (backend, engine_call_id, from_tag) = fax_target(state, sip_call_id)?;
        (
            backend,
            engine_call_id,
            from_tag,
            session_store_identity(state),
            state.call_actors.find_by_sip_call_id(sip_call_id),
        )
    };
    if t38 == T38Policy::Never
        && !backend
            .lists_feature(&engine_call_id, FAX_AUDIO_FEATURE)
            .await
    {
        return Err(FaxFailure::Engine(RtpEngineError::Unsupported {
            operation: "fax (t38: never)",
            backend: "siphon-rtp (needs an engine that lists fax_audio)",
        }));
    }
    if request.sip_call_id.is_none() {
        request.sip_call_id = Some(sip_call_id.to_string());
    }
    let fax_id = backend
        .fax_arm(&engine_call_id, &from_tag, &request)
        .await
        .map_err(FaxFailure::Engine)?;
    crate::rtpengine::fax::record_armed(FaxRecord {
        fax_id: fax_id.clone(),
        engine_call_id: engine_call_id.clone(),
        from_tag: from_tag.clone(),
        sip_call_id: sip_call_id.to_string(),
        direction: request.direction,
        t38,
        transport: None,
        pages: 0,
        owner,
    });
    debug!(%sip_call_id, %fax_id, t38 = t38.as_str(), "armed a fax on the media engine");
    if t38 == T38Policy::Prefer {
        match internal_call_id {
            Some(internal_call_id) => {
                let switch = T38Switch {
                    dispatcher,
                    sip_call_id: sip_call_id.to_string(),
                    internal_call_id,
                    backend,
                    engine_call_id,
                    from_tag,
                    fax_id: fax_id.clone(),
                };
                tokio::spawn(switch_to_t38(switch));
            }
            None => debug!(
                %sip_call_id,
                "a fax armed on a call with no dialog siphon can re-INVITE: it waits for the peer's switch"
            ),
        }
    }
    Ok(fax_id)
}

/// Stop the fax `fax_id` (or whichever is armed) on the call `sip_call_id`.
/// Returns the `fax_id` stopped; `fax_failed` reason `stopped` follows.
pub async fn stop_fax_on(
    state: &DispatcherState,
    sip_call_id: &str,
    fax_id: Option<&str>,
) -> Result<String, FaxFailure> {
    let (backend, engine_call_id, from_tag) = fax_target(state, sip_call_id)?;
    let fax_id = match fax_id {
        Some(fax_id) => fax_id.to_string(),
        None => crate::rtpengine::fax::armed_on(sip_call_id)
            .map(|record| record.fax_id)
            .ok_or(FaxFailure::NotArmed)?,
    };
    backend
        .fax_stop(&engine_call_id, &from_tag, &fax_id)
        .await
        .map_err(FaxFailure::Engine)?;
    Ok(fax_id)
}

/// Everything the engine's switch to T.38 needs.
struct T38Switch {
    dispatcher: Arc<dyn DispatcherHandle>,
    sip_call_id: String,
    internal_call_id: String,
    backend: Arc<MediaBackend>,
    engine_call_id: String,
    from_tag: String,
    fax_id: String,
}

/// How a fax re-INVITE ended.
enum Settled {
    /// A 2xx, with the answer it carried.
    Accepted(Option<FaxAnswer>),
    /// `491 Request Pending`, or not sent because an INVITE toward the party
    /// was in progress.
    Glare,
    /// Any other final status, or none in time, or not sent at all.
    Refused(Option<u16>),
}

impl T38Switch {
    fn still_armed(&self) -> bool {
        crate::rtpengine::fax::fax_registry().contains_key(&self.fax_id)
    }

    /// Send `offer` as a re-INVITE to the party and wait for its end.
    async fn reinvite(&self, offer: Vec<u8>) -> Settled {
        let Some(state) = self.dispatcher.state() else {
            return Settled::Refused(None);
        };
        let sent = reoffer_leg_with(
            state,
            &self.internal_call_id,
            true,
            Some(offer),
            &AnswerExtras::default(),
        );
        match sent {
            Ok(Reoffered::Sent { branch, status }) => {
                fax_answers().insert(branch.clone(), None);
                let status = tokio::time::timeout(reinvite_wait(&self.sip_call_id), status).await;
                let answer = fax_answers().remove(&branch).and_then(|(_, answer)| answer);
                match status {
                    Ok(Ok(code)) if (200..300).contains(&code) => Settled::Accepted(answer),
                    Ok(Ok(491)) => Settled::Glare,
                    Ok(Ok(code)) => Settled::Refused(Some(code)),
                    _ => {
                        forget_reoffer(&branch);
                        Settled::Refused(None)
                    }
                }
            }
            Ok(Reoffered::Crossing) => Settled::Glare,
            Err(refusal) => {
                warn!(call_id = %self.sip_call_id, "fax: the re-INVITE to T.38 was not sent: {refusal}");
                Settled::Refused(None)
            }
        }
    }

    /// Withdraw the engine's offer; the call's audio as an offer.
    async fn cancel(&self) -> Option<Vec<u8>> {
        match self
            .backend
            .fax_t38_cancel(&self.engine_call_id, &self.from_tag)
            .await
        {
            Ok(audio) => Some(audio),
            Err(error) => {
                warn!(call_id = %self.sip_call_id, fax_id = %self.fax_id, "fax: the media engine did not withdraw its T.38 offer: {error}");
                None
            }
        }
    }

    /// The answer's profile flags: the profile's answer half, with the
    /// party's ingress pinned to where the 2xx came from.
    fn answer_flags(&self, answered_from: std::net::IpAddr) -> crate::rtpengine::NgFlags {
        let Some(state) = self.dispatcher.state() else {
            return crate::rtpengine::NgFlags::default();
        };
        let (Some(sessions), Some(profiles)) = (
            state.rtpengine_sessions.as_ref(),
            state.rtpengine_profiles.as_ref(),
        ) else {
            return crate::rtpengine::NgFlags::default();
        };
        let Some(session) = sessions.get(&self.sip_call_id) else {
            return crate::rtpengine::NgFlags::default();
        };
        let mut flags = profiles
            .get(&session.profile)
            .map(|profile| profile.answer.clone())
            .unwrap_or_default();
        session
            .party_ingress(true)
            .stamp_ingress(&mut flags, profiles, answered_from);
        flags.stamp_sip_call_id(&self.sip_call_id);
        flags
    }

    /// The party accepted no image stream and so has no media left: offer
    /// the audio back, as the engine restated it.
    async fn restore_audio(&self) {
        let Some(audio) = self.cancel().await else {
            error!(call_id = %self.sip_call_id, fax_id = %self.fax_id, "fax: the party took no image stream and the media engine has no audio to offer back; the call has no media");
            self.end_call();
            return;
        };
        match self.reinvite(audio).await {
            Settled::Accepted(Some((answer, answered_from))) => {
                let flags = self.answer_flags(answered_from);
                match self
                    .backend
                    .fax_audio_answer(&self.engine_call_id, &self.from_tag, &answer, &flags)
                    .await
                {
                    Ok(()) => {
                        debug!(call_id = %self.sip_call_id, fax_id = %self.fax_id, "fax: the party is back on audio after refusing T.38")
                    }
                    Err(error) => {
                        let token = error.refusal_token().unwrap_or("none");
                        error!(
                            call_id = %self.sip_call_id,
                            fax_id = %self.fax_id,
                            token = %token,
                            "fax: the media engine refused the party's answer to its audio: {error}"
                        );
                        // The audio is still at port 0: the call has no
                        // media left to keep it up for.
                        if token == AUDIO_REFUSED {
                            self.end_call();
                        } else {
                            self.end_fax().await;
                        }
                    }
                }
            }
            // The audio is still at port 0 in every case below: the call has
            // no media left to keep it up for.
            Settled::Accepted(None) => {
                error!(call_id = %self.sip_call_id, fax_id = %self.fax_id, "fax: the 2xx to the audio offered back carried no answer; the call has no media");
                self.end_call();
            }
            Settled::Glare => {
                error!(call_id = %self.sip_call_id, fax_id = %self.fax_id, status = 491, "fax: the party refused the audio offered back; the call has no media");
                self.end_call();
            }
            Settled::Refused(Some(status)) => {
                error!(call_id = %self.sip_call_id, fax_id = %self.fax_id, status, "fax: the party refused the audio offered back; the call has no media");
                self.end_call();
            }
            Settled::Refused(None) => {
                error!(call_id = %self.sip_call_id, fax_id = %self.fax_id, "fax: the audio offered back failed or went unanswered; the call has no media");
                self.end_call();
            }
        }
    }

    /// End the call, with a BYE to every leg: the teardown deletes the
    /// engine call, which ends the fax with it.
    fn end_call(&self) {
        let Some(state) = self.dispatcher.state() else {
            return;
        };
        if !b2bua_terminate_call_inner(
            &self.internal_call_id,
            Some(super::ack::MEDIA_ANCHOR_FAILED_REASON),
            "b2bua",
            state,
        ) {
            debug!(call_id = %self.sip_call_id, "fax: the call was already being torn down");
        }
    }

    /// End a fax that cannot go on, and keep the call: the engine's
    /// `fax_failed` (reason `stopped`) reports it.
    async fn end_fax(&self) {
        if let Err(error) = self
            .backend
            .fax_stop(&self.engine_call_id, &self.from_tag, &self.fax_id)
            .await
        {
            error!(call_id = %self.sip_call_id, fax_id = %self.fax_id, "fax: the media engine did not stop the fax: {error}");
        }
    }
}

/// Whether the answer `sdp` accepts an image stream (RFC 3264 §6: a port
/// other than 0).
fn accepts_image(sdp: &[u8]) -> bool {
    let Ok(sdp) = std::str::from_utf8(sdp) else {
        return false;
    };
    crate::media::sdp::SdpBody::parse(sdp)
        .media_sections
        .iter()
        .any(|section| section.media_type.eq_ignore_ascii_case("image") && section.port != 0)
}

/// The engine's switch to T.38 on an armed call, through glare.
async fn switch_to_t38(switch: T38Switch) {
    let owns_call_id = switch.dispatcher.state().is_some_and(|state| {
        state
            .call_actors
            .get_call(&switch.internal_call_id)
            .is_some_and(|call| call.originated)
    });
    for attempt in 0..=GLARE_RETRIES {
        if !switch.still_armed() {
            return;
        }
        let offer = match switch
            .backend
            .fax_t38_offer(&switch.engine_call_id, &switch.from_tag)
            .await
        {
            Ok(offer) => offer,
            Err(error) => {
                warn!(call_id = %switch.sip_call_id, fax_id = %switch.fax_id, "fax: the media engine made no T.38 offer: {error}");
                return;
            }
        };
        match switch.reinvite(offer).await {
            // No image stream accepted: the engine would refuse it as a T.38
            // answer (`fax-t38-no-image`), so the audio is offered back.
            Settled::Accepted(Some((answer, _))) if !accepts_image(&answer) => {
                warn!(call_id = %switch.sip_call_id, fax_id = %switch.fax_id, "fax: the party took no image stream in its 2xx");
                switch.restore_audio().await;
                return;
            }
            Settled::Accepted(Some((answer, answered_from))) => {
                let flags = switch.answer_flags(answered_from);
                match switch
                    .backend
                    .fax_t38_answer(&switch.engine_call_id, &switch.from_tag, &answer, &flags)
                    .await
                {
                    Ok(()) => {
                        debug!(call_id = %switch.sip_call_id, fax_id = %switch.fax_id, "fax: switched to T.38");
                    }
                    // A 2xx cannot be refused (RFC 3261 §13.2.2.4): the party
                    // holds an answer the engine will not run, so the audio
                    // is offered back.
                    Err(error) => {
                        warn!(call_id = %switch.sip_call_id, fax_id = %switch.fax_id, "fax: the media engine refused the party's T.38 answer: {error}");
                        switch.restore_audio().await;
                    }
                }
                return;
            }
            Settled::Accepted(None) => {
                warn!(call_id = %switch.sip_call_id, "fax: the 2xx to the re-INVITE to T.38 carried no answer");
                switch.restore_audio().await;
                return;
            }
            Settled::Glare => {
                switch.cancel().await;
                if attempt == GLARE_RETRIES {
                    warn!(call_id = %switch.sip_call_id, "fax: the re-INVITE to T.38 met glare on every try; the call stays on audio");
                    return;
                }
                tokio::time::sleep(glare_retry_delay(owns_call_id)).await;
            }
            Settled::Refused(status) => {
                debug!(call_id = %switch.sip_call_id, ?status, "fax: the party refused T.38; the call stays on audio");
                switch.cancel().await;
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::accepts_image;

    #[test]
    fn an_answer_accepts_an_image_stream_only_on_a_port_other_than_0() {
        let answer = |media: &str| format!("v=0\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\n{media}");
        assert!(accepts_image(
            answer("m=audio 0 RTP/AVP 0\r\nm=image 40000 udptl t38\r\n").as_bytes()
        ));
        assert!(!accepts_image(
            answer("m=audio 0 RTP/AVP 0\r\nm=image 0 udptl t38\r\n").as_bytes()
        ));
        assert!(!accepts_image(
            answer("m=audio 20000 RTP/AVP 0\r\n").as_bytes()
        ));
        assert!(!accepts_image(b"\xff\xfe not sdp"));
    }
}
