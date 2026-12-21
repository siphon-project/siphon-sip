//! Anchoring the media of a call siphon placed with an offerless INVITE:
//! answering the callee's 2xx offer on the media engine, and releasing the
//! session when the call fails before its ordinary teardown.
use crate::dispatcher::*;

/// Answer the callee's 2xx offer locally on the media backend and record the
/// media session under this leg's SIP Call-ID, so every media verb resolves
/// against it through [`b2bua_media_target`].
///
/// `response_source` is where the 2xx arrived from. It is what a profile that
/// carries `received_from` pins the leg's media ingress to, the same source
/// every other B-leg answer is pinned by: the signalling peer siphon actually
/// heard from, not the address the callee's SDP names (wrong behind NAT).
///
/// Returns the answer SDP for the ACK, or a short human reason on failure —
/// never a silent no-op, because an offerless INVITE with no answer is a
/// connected call with no audio.
pub fn originate_anchor_2xx(
    sip_call_id: &str,
    remote_tag: &str,
    response: &SipMessage,
    anchor: &crate::b2bua::actor::OriginateAnchor,
    response_source: SocketAddr,
    state: &DispatcherState,
) -> Result<String, String> {
    let backend = state
        .rtpengine_set
        .as_ref()
        .ok_or_else(|| "no media backend configured".to_string())?;
    let registry = state
        .rtpengine_profiles
        .as_ref()
        .ok_or_else(|| "no media profiles configured".to_string())?;
    let entry = registry
        .get(&anchor.profile)
        .ok_or_else(|| format!("unknown media profile '{}'", anchor.profile))?;
    // The call's own `media_flags` over the profile's answer half, on a copy:
    // the registry entry is what every other call naming the profile reads.
    // They were checked against this profile when the originate was placed,
    // and profiles do not change at runtime, so this cannot refuse what the
    // verb accepted; it is checked again so the answer never runs on flags
    // boot would refuse.
    let mut flags = match &anchor.media_flags {
        None => entry.answer.clone(),
        Some(media_flags) => media_flags
            .applied_to(&entry.answer)
            .map_err(|refusal| refusal.message)?,
    };

    let offer_sdp = std::str::from_utf8(&response.body)
        .map_err(|_| "the callee's 2xx body is not valid UTF-8 SDP".to_string())?
        .to_string();
    if offer_sdp.trim().is_empty() {
        return Err("the callee answered with no SDP offer — nothing to anchor".to_string());
    }

    // ws_uri precedence: explicit per-call arg → the profile's own → none. The
    // bridge and the profile's tee are templated with the originated leg's own
    // SIP Call-ID and the tag the engine keys it on (the callee's).
    if let Some(template) = anchor.ws_uri.clone() {
        flags.ws_uri = Some(template);
    }
    let (from_user, to_user) = crate::rtpengine::ws_uri::dialog_users(response);
    crate::rtpengine::ws_uri::expand_flag_uris(
        &mut flags,
        &crate::rtpengine::ws_uri::WsUriContext {
            call_id: sip_call_id,
            from_tag: remote_tag,
            from_user: from_user.as_deref(),
            to_user: to_user.as_deref(),
        },
    )
    .map_err(|error| format!("ws_uri templating failed: {error}"))?;
    flags.stamp_received_from(response_source.ip());
    flags.stamp_sip_call_id(sip_call_id);
    let unsupported = backend.unsupported_flags(&flags);
    if !unsupported.is_empty() {
        return Err(format!(
            "media profile '{}' sets {} which the {} backend cannot honour",
            anchor.profile,
            unsupported.join(", "),
            backend.kind().as_str()
        ));
    }

    // The offerer here is the *callee* (it offered in its 2xx), so the engine's
    // monologue is keyed on the callee's tag — the same "key on the offerer's
    // tag" convention the inbound answer-first anchor uses.
    let answer = crate::script::blocking::block_on_released(backend.answer_local(
        sip_call_id,
        remote_tag,
        &offer_sdp,
        &flags,
    ))
    .map_err(|error| format!("answer_local failed: {error}"))?;

    if let Some(sessions) = state.rtpengine_sessions.as_ref() {
        sessions.insert(crate::rtpengine::session::MediaSession {
            rtpengine_call_id: sip_call_id.to_string(),
            call_id: sip_call_id.to_string(),
            from_tag: remote_tag.to_string(),
            to_tag: None,
            profile: anchor.profile.clone(),
            ws_uri: flags.ws_uri.clone(),
            ws_tee: flags.ws_tee.clone(),
            ws_tee_streams: Default::default(),
            ws_bridge_attached: false,
            ws_split_attached: false,
            bridge_sides: None,
            created_at: std::time::Instant::now(),
        });
    }
    Ok(answer)
}

/// Drop any media session anchored for an originated call that failed before it
/// could be torn down the ordinary way.
pub fn originate_delete_media(sip_call_id: &str, state: &DispatcherState) {
    if let (Some(backend), Some(sessions)) = (&state.rtpengine_set, &state.rtpengine_sessions) {
        if let Some(session) = sessions.remove(sip_call_id) {
            let backend = Arc::clone(backend);
            tokio::spawn(async move {
                if let Err(error) = backend
                    .delete(session.rtpengine_id(), &session.from_tag)
                    .await
                {
                    if !error.is_call_not_found() {
                        warn!(call_id = %session.call_id, "originate: media delete failed: {error}");
                    }
                }
            });
        }
    }
}
