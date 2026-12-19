//! An anchored originate that offers early with no caller to offer from: the
//! media engine makes the INVITE's offer itself (`offer_local`), and the
//! callee's answer, in its 2xx or a reliable provisional before it (RFC 3264
//! §5, RFC 3262 §5), completes it with `answer`.
//!
//! For a peer that refuses an INVITE without SDP. Once answered the leg is
//! what an offerless anchored originate is: one engine call, keyed on the
//! leg's own SIP Call-ID, which every media verb and a later bridge resolve.
//!
//! The engine call is keyed on siphon's own From-tag: the callee's tag is not
//! known while the offer is made. Its media session is stored with the
//! INVITE, so every teardown of the leg, a declined or cancelled one
//! included, deletes it.

use crate::b2bua::actor::OriginateEngineOffer;
use crate::dispatcher::*;

/// Refuse an early offer the deployment cannot make before anything else of
/// the originate is checked: no media backend, or one that is not siphon-rtp.
/// An engine that does not list `offer_local` is refused when asked
/// ([`make_engine_offer`]).
pub(super) fn check_engine_offer(state: &DispatcherState) -> Result<(), OriginateError> {
    let Some(backend) = state.rtpengine_set.as_ref() else {
        return Err(OriginateError::OfferLocalUnsupported(
            "offer \"early\" on an originate has the media engine make the offer, and no media \
             backend (media.backend) is configured"
                .to_string(),
        ));
    };
    if !matches!(backend.kind(), crate::config::MediaBackendKind::SiphonRtp) {
        return Err(OriginateError::OfferLocalUnsupported(format!(
            "offer \"early\" on an originate needs the siphon-rtp media backend's offer_local; \
             media.backend is {}",
            backend.kind().as_str()
        )));
    }
    Ok(())
}

/// Have the engine make the offer `invite` carries, put it in the INVITE and
/// store the leg's media session. `profile`'s answer half shapes it, under the
/// call's `media_flags`, with `ws_uri` over the profile's bridge, as it shapes
/// the local answer of an offerless originate.
///
/// The last step that can refuse the originate, so a refusal after it never
/// leaves an engine call behind.
#[allow(clippy::too_many_arguments)]
pub(super) fn make_engine_offer(
    state: &DispatcherState,
    invite: &mut SipMessage,
    sip_call_id: &str,
    from_tag: &str,
    profile: &str,
    ws_uri: Option<&str>,
    media_flags: Option<&crate::rtpengine::media_flags::MediaFlags>,
) -> Result<OriginateEngineOffer, OriginateError> {
    check_engine_offer(state)?;
    let (Some(backend), Some(registry)) = (
        state.rtpengine_set.as_ref(),
        state.rtpengine_profiles.as_ref(),
    ) else {
        return Err(OriginateError::Unsupported(
            "originate media anchoring requires media profiles, none configured".to_string(),
        ));
    };
    let entry = registry.get(profile).ok_or_else(|| {
        OriginateError::Unsupported(format!("unknown media profile '{profile}' for originate"))
    })?;
    let mut flags = match media_flags {
        None => entry.answer.clone(),
        Some(media_flags) => media_flags
            .applied_to(&entry.answer)
            .map_err(|refusal| OriginateError::Unsupported(refusal.message))?,
    };
    if let Some(template) = ws_uri {
        flags.ws_uri = Some(template.to_string());
    }
    let (from_user, to_user) = crate::rtpengine::ws_uri::dialog_users(invite);
    crate::rtpengine::ws_uri::expand_flag_uris(
        &mut flags,
        &crate::rtpengine::ws_uri::WsUriContext {
            call_id: sip_call_id,
            from_tag,
            from_user: from_user.as_deref(),
            to_user: to_user.as_deref(),
        },
    )
    .map_err(|error| OriginateError::Unsupported(format!("ws_uri templating failed: {error}")))?;
    flags.stamp_sip_call_id(sip_call_id);
    let unsupported = backend.unsupported_flags(&flags);
    if !unsupported.is_empty() {
        return Err(OriginateError::Unsupported(format!(
            "media profile '{profile}' sets {} which the {} backend cannot honour",
            unsupported.join(", "),
            backend.kind().as_str()
        )));
    }

    let offer = crate::script::blocking::block_on_released(backend.offer_local(
        sip_call_id,
        from_tag,
        &flags,
    ))
    .map_err(|error| match error {
        crate::rtpengine::RtpEngineError::Unsupported { .. } => {
            OriginateError::OfferLocalUnsupported(
                "offer \"early\" on an originate needs a media engine that lists offer_local \
                 (siphon-rtp 0.30 or later)"
                    .to_string(),
            )
        }
        other => OriginateError::Unavailable(format!(
            "the media engine could not make the originate's offer: {other}"
        )),
    })?;

    invite
        .headers
        .set("Content-Type", "application/sdp".to_string());
    invite
        .headers
        .set("Content-Length", offer.len().to_string());
    invite.body = offer.into_bytes();
    if let Some(sessions) = state.rtpengine_sessions.as_ref() {
        sessions.insert(crate::rtpengine::session::MediaSession {
            rtpengine_call_id: sip_call_id.to_string(),
            call_id: sip_call_id.to_string(),
            from_tag: from_tag.to_string(),
            to_tag: None,
            profile: profile.to_string(),
            ws_uri: flags.ws_uri.clone(),
            ws_tee: flags.ws_tee.clone(),
            ws_tee_streams: Default::default(),
            ws_bridge_attached: false,
            ws_split_attached: false,
            bridge_sides: None,
            created_at: std::time::Instant::now(),
        });
    }
    Ok(OriginateEngineOffer {
        engine_tag: from_tag.to_string(),
        flags,
    })
}

/// Complete the engine's offer with the callee's `answer`, the callee being
/// the dialog `remote_tag` names. Its media ingress is pinned to
/// `response_source` where the profile asks for it, the signalling peer
/// siphon heard from, as an offerless originate's answer is.
pub(super) fn complete_engine_offer(
    sip_call_id: &str,
    remote_tag: &str,
    answer: &[u8],
    offer: &OriginateEngineOffer,
    response_source: SocketAddr,
    state: &DispatcherState,
) -> Result<(), String> {
    let backend = state
        .rtpengine_set
        .as_ref()
        .ok_or_else(|| "no media backend configured".to_string())?;
    let mut flags = offer.flags.clone();
    flags.stamp_received_from(response_source.ip());
    crate::script::blocking::block_on_released(backend.complete_offer_local(
        sip_call_id,
        &offer.engine_tag,
        remote_tag,
        answer,
        &flags,
    ))
    .map_err(|error| format!("the media engine refused the callee's answer to its offer: {error}"))
}

/// The callee's answer to the offer siphon's INVITE carried: in the 2xx, else
/// the one a reliable provisional brought before it (RFC 3262 §5). An offer
/// the engine made (`offer: "early"`) is completed with it on the engine, so
/// a failure there releases the leg like a failed anchor.
pub(super) fn offered_leg_answer_completed(
    internal_call_id: &str,
    sip_call_id: &str,
    message: &SipMessage,
    remote_tag: Option<&str>,
    engine_offer: Option<&OriginateEngineOffer>,
    (status_code, response_source): (u16, SocketAddr),
    state: &DispatcherState,
) -> Result<Vec<u8>, (u16, String)> {
    let answer = offered_leg_answer(message)
        .or_else(|reason| {
            super::originate_progress::callee_answer(internal_call_id, remote_tag, state)
                .ok_or(reason)
        })
        .map_err(|reason| (NO_ANSWER_STATUS, reason))?;
    if let Some(offer) = engine_offer {
        complete_engine_offer(
            sip_call_id,
            remote_tag.unwrap_or_default(),
            &answer,
            offer,
            response_source,
            state,
        )
        .map_err(|reason| (status_code, reason))?;
    }
    Ok(answer)
}
