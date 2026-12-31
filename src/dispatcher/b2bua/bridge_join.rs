//! Bridging a browser's WebRTC leg by joining it into the other leg's engine
//! call in place (siphon-rtp `join_leg`).
//!
//! A bridge that re-INVITEs a browser from another engine call leaves it
//! silent (see `bridge_reanchor`). On an engine whose `node_info` lists
//! `join_leg` the browser's leg (the lender) is joined into the other leg's
//! call (the host) instead: no SDP, no re-INVITE to either party, and each
//! leg keeps its own dialog and its own engine call
//! ([`crate::b2bua::bridge::JoinedMedia`]). The engine answers the join, or
//! refuses it before anything changes, so the bridge has formed or failed by
//! the time the verb replies: `ChannelBridged` is sent before the reply, and a
//! refusal is the verb's own error (a bridging dial reports it as
//! `BridgeFailed`), both legs as they were.
//!
//! Parting a joined pair is an `unjoin_leg`, with no hold re-INVITE: the join
//! signalled neither party, so parting it signals neither either, and each
//! leg goes back to its own engine call, which sends it nothing. A leg that
//! hangs up has its engine call deleted, which ends the join on the engine;
//! the survivor's half is handled by the bridge's peer-hangup policy, as for
//! any bridge. A re-INVITE on a joined leg is answered by its own engine call
//! (`reoffer`), never relayed to the other party (see
//! `reinvite_in::one_legged_engine_answer`).

use crate::b2bua::bridge::{
    BridgeContext, BridgeError, BridgeRefusal, BridgeRole, BridgeStage, JoinedMedia, MediaStep,
    PeerHangupPolicy,
};
use crate::dispatcher::*;

/// The two legs of a join, each as `(internal call id, SIP Call-ID)`, in
/// bridge order (anchor first), with the survivor policy both halves carry.
pub(super) struct JoinLegs<'a> {
    pub(super) anchor: (&'a str, &'a str),
    pub(super) peer: (&'a str, &'a str),
    pub(super) on_peer_hangup: PeerHangupPolicy,
}

/// Bridge `anchor` and `peer` when [`super::bridge_reanchor::reanchor_refusal`]
/// named `lender_sip_call_id`: join that leg into the other leg's call where
/// the engine can, and refuse the bridge as before where it cannot (a backend
/// or engine without `join_leg`, or legs the engine cannot join), with nothing
/// moved either way.
///
/// A pair profile names how the SDP of a re-INVITEd bridge is shaped. A join
/// re-offers nothing, so it shapes nothing here: each leg keeps the media it
/// negotiated, and the engine transcodes between the two.
pub(super) async fn bridge_by_joining(
    state: &DispatcherState,
    anchor: &BridgeLegSnapshot,
    peer: &BridgeLegSnapshot,
    lender_sip_call_id: &str,
    params: &BridgeParams,
) -> Result<BridgeAccepted, BridgeRefusal> {
    let refused = || BridgeRefusal::WebrtcPeerReanchor {
        id: lender_sip_call_id.to_string(),
    };
    let Some(plan) = super::bridge_reanchor::join_plan(anchor, peer, lender_sip_call_id) else {
        return Err(refused());
    };
    let Some(backend) = state.rtpengine_set.clone() else {
        return Err(refused());
    };
    if !backend.supports_join_leg(&plan.host_media_call_id).await {
        return Err(refused());
    }

    // Both legs' re-INVITE slots, as any bridge claims them (RFC 3261
    // §14.1): an offer on either leg must not cross the join.
    if state
        .call_actors
        .set_pending_reinvite(&anchor.internal_call_id, true, true)
    {
        return Err(BridgeRefusal::from(BridgeError::Glare {
            id: anchor.sip_call_id.clone(),
        }));
    }
    if state
        .call_actors
        .set_pending_reinvite(&peer.internal_call_id, true, true)
    {
        state
            .call_actors
            .set_pending_reinvite(&anchor.internal_call_id, true, false);
        return Err(BridgeRefusal::from(BridgeError::Glare {
            id: peer.sip_call_id.clone(),
        }));
    }
    let release_claims = || {
        state
            .call_actors
            .set_pending_reinvite(&anchor.internal_call_id, true, false);
        state
            .call_actors
            .set_pending_reinvite(&peer.internal_call_id, true, false);
    };

    // A bot that holds either leg comes off first, as for any bridge: the
    // engine refuses to join a call a WebSocket bridge or split holds, and
    // the parties are to hear each other, not a bot. Tees, recordings, SIPREC,
    // captures, a DTMF block and lawful interception are carried across a
    // join by the engine, so they stay.
    for step in join_teardown(anchor, peer) {
        if let Err(error) =
            bridge_run_media_step(&backend, state.rtpengine_profiles.as_ref(), &step).await
        {
            release_claims();
            return Err(BridgeRefusal::from(error));
        }
    }

    let legs = JoinLegs {
        anchor: (&anchor.internal_call_id, &anchor.sip_call_id),
        peer: (&peer.internal_call_id, &peer.sip_call_id),
        on_peer_hangup: params.on_peer_hangup,
    };
    join_now(state, &backend, plan, legs, release_claims).await
}

/// What comes off both legs before a join: a prompt siphon started, and a
/// WebSocket takeover or split. Not a tee: the engine carries a tee across.
fn join_teardown(anchor: &BridgeLegSnapshot, peer: &BridgeLegSnapshot) -> Vec<MediaStep> {
    let mut steps = Vec::new();
    for media in [&anchor.media, &peer.media].into_iter().flatten() {
        if media.media_call_id.is_empty() {
            continue;
        }
        let at = || (media.media_call_id.clone(), media.from_tag.clone());
        if media.has_playback {
            let (media_call_id, from_tag) = at();
            steps.push(MediaStep::StopPlayback {
                media_call_id,
                from_tag,
            });
        }
        if media.has_ws_bridge {
            let (media_call_id, from_tag) = at();
            steps.push(MediaStep::DetachBridge {
                media_call_id,
                from_tag,
            });
        }
        if media.has_ws_split {
            let (media_call_id, from_tag) = at();
            steps.push(MediaStep::DetachSplit {
                media_call_id,
                from_tag,
            });
        }
    }
    steps
}

/// Join `plan`'s lender into its host and form the bridge: both halves at
/// [`BridgeStage::Bridged`], the re-INVITE claims released (`release`), a
/// phone a bridging dial rang kept, and `ChannelBridged` on both channels.
///
/// The engine's refusal is [`BridgeRefusal::JoinLegRefused`] (its token
/// kept), and an engine that turned out not to join at all the re-anchor
/// refusal; both leave everything as it was.
pub(super) async fn join_now(
    state: &DispatcherState,
    backend: &crate::rtpengine::MediaBackend,
    plan: JoinedMedia,
    legs: JoinLegs<'_>,
    release: impl Fn(),
) -> Result<BridgeAccepted, BridgeRefusal> {
    let joined = backend
        .join_leg(
            &plan.host_media_call_id,
            &plan.host_from_tag,
            &plan.lender_media_call_id,
            &plan.lender_from_tag,
        )
        .await;
    if let Err(error) = joined {
        release();
        let id = plan.lender_sip_call_id.clone();
        if matches!(error, crate::rtpengine::RtpEngineError::Unsupported { .. }) {
            return Err(BridgeRefusal::WebrtcPeerReanchor { id });
        }
        warn!(
            lender = %plan.lender_sip_call_id,
            host = %plan.host_sip_call_id,
            %error,
            "B2BUA bridge: the media engine refused to join the browser leg, both legs left as they were"
        );
        return Err(BridgeRefusal::JoinLegRefused {
            id,
            token: error.refusal_token().map(str::to_string),
            detail: error.to_string(),
        });
    }

    // The engine kept the host leg the join named and released the other
    // leg of a two-leg host: the host's session says so, so a later verb
    // names the call by the tag the engine knows it by.
    if let Some(sessions) = state.rtpengine_sessions.as_ref() {
        sessions.collapse_to_kept_leg(
            &plan.host_sip_call_id,
            &plan.host_media_call_id,
            &plan.host_from_tag,
        );
    }
    let (anchor_call_id, anchor_sip_call_id) = legs.anchor;
    let (peer_call_id, peer_sip_call_id) = legs.peer;
    let half = |other_call_id: &str, other_sip_call_id: &str, role| BridgeContext {
        peer_call_id: other_call_id.to_string(),
        peer_sip_call_id: other_sip_call_id.to_string(),
        role,
        stage: BridgeStage::Bridged,
        on_peer_hangup: legs.on_peer_hangup,
        media_call_id: Some(plan.host_media_call_id.clone()),
        media_from_tag: Some(plan.host_from_tag.clone()),
        media_profile: None,
        media_peer_profile: None,
        media_anchor_ingress: None,
        media_peer_ingress: None,
        media_pending_adoption: false,
        last_local_offer: Vec::new(),
        release_reason: None,
        joined: Some(plan.clone()),
    };
    state.call_actors.set_bridge(
        anchor_call_id,
        half(peer_call_id, peer_sip_call_id, BridgeRole::Anchor),
    );
    state.call_actors.set_bridge(
        peer_call_id,
        half(anchor_call_id, anchor_sip_call_id, BridgeRole::Peer),
    );
    release();
    // A phone a bridging dial rang is kept now, and given its channel before
    // the ChannelBridged below, so that channel receives it.
    dial_bridge_settled(state, anchor_call_id, peer_call_id, None);
    for (sip_call_id, other_call_id, other_sip_call_id, role) in [
        (anchor_sip_call_id, peer_call_id, peer_sip_call_id, "anchor"),
        (peer_sip_call_id, anchor_call_id, anchor_sip_call_id, "peer"),
    ] {
        control_notify_channel_event(
            sip_call_id,
            "ChannelBridged",
            serde_json::json!({
                "peer_call_id": other_call_id,
                "peer_sip_call_id": other_sip_call_id,
                "role": role,
                "anchored": true,
                "joined": true,
            }),
        );
    }
    info!(
        %anchor_call_id,
        %peer_call_id,
        lender = %plan.lender_sip_call_id,
        host = %plan.host_sip_call_id,
        "B2BUA bridge: formed by joining the browser leg into the other leg's media"
    );
    Ok(BridgeAccepted {
        anchor_call_id: anchor_call_id.to_string(),
        anchor_sip_call_id: anchor_sip_call_id.to_string(),
        peer_call_id: peer_call_id.to_string(),
        anchored: true,
        joined: true,
    })
}

/// End the engine's join before an `unbridge` parts a joined pair; nothing
/// for a bridge formed by re-INVITEs. `join-leg-busy` (another verb holds a
/// call) is glare, and the halves stay for a retry. A join the engine no
/// longer has (`join-leg-not-joined`, a call it does not know) is parted all
/// the same. Any other failure is logged as an error and the pair is parted:
/// the engine then reports the call it could not put back with a
/// `join_ended` of reason `error`.
pub(crate) async fn unjoin_before_release(
    state: &DispatcherState,
    context: &BridgeContext,
    sip_call_id: &str,
) -> Result<(), BridgeError> {
    let (Some(joined), Some(backend)) = (context.joined.as_ref(), state.rtpengine_set.as_ref())
    else {
        return Ok(());
    };
    let Err(error) = backend
        .unjoin_leg(&joined.host_media_call_id, &joined.host_from_tag)
        .await
    else {
        return Ok(());
    };
    match error.refusal_token() {
        Some("join-leg-busy") => Err(BridgeError::Glare {
            id: sip_call_id.to_string(),
        }),
        Some("join-leg-not-joined") => Ok(()),
        _ if error.is_call_not_found() => Ok(()),
        _ => {
            error!(
                host = %joined.host_sip_call_id,
                lender = %joined.lender_sip_call_id,
                %error,
                "B2BUA bridge: the media engine failed to end the join; parting the pair"
            );
            Ok(())
        }
    }
}

/// The engine reported that a join ended for one of its two calls.
///
/// - `unjoined`: siphon's own `unbridge` asked for it and has parted the
///   pair; a half still left is parted now.
/// - `peer_deleted`, `peer_media_timeout`: the other leg lost its engine
///   call. Its own teardown applies the bridge's peer-hangup policy to this
///   one, as for any bridge, so the halves are left to it.
/// - `error`: this leg could not be put back on a media path of its own and
///   carries nothing until it is deleted. The pair is parted
///   (`ChannelUnbridged`, reason `join_error`) so its controller can end it.
/// - a reason this build does not know: the join ended all the same, and the
///   pair is parted (reason `join_ended`).
pub(crate) fn on_join_ended(
    state: &DispatcherState,
    ended: &crate::rtpengine::events::JoinEndedEvent,
) {
    let legs: Vec<(String, String)> = state
        .call_actors
        .iter_calls()
        .filter_map(|entry| {
            let call = entry.value();
            let joined = call.bridge.as_ref()?.joined.as_ref()?;
            let (engine_call_id, tag) = joined.engine_leg_of(&call.a_leg.dialog.call_id)?;
            (engine_call_id == ended.call_id && tag == ended.from_tag)
                .then(|| (entry.key().clone(), call.a_leg.dialog.call_id.clone()))
        })
        .collect();
    if legs.is_empty() {
        debug!(
            call_id = %ended.call_id,
            peer_call_id = %ended.peer_call_id,
            reason = ended.reason,
            "B2BUA bridge: a join ended on a leg siphon no longer holds joined"
        );
        return;
    }
    for (internal_call_id, sip_call_id) in legs {
        let parted_as = match ended.reason {
            "peer_deleted" | "peer_media_timeout" => {
                info!(
                    %sip_call_id,
                    peer_call_id = %ended.peer_call_id,
                    reason = ended.reason,
                    "B2BUA bridge: the joined peer lost its media; its teardown decides this leg"
                );
                continue;
            }
            "unjoined" => "unjoined",
            "error" => {
                error!(
                    %sip_call_id,
                    peer_call_id = %ended.peer_call_id,
                    "B2BUA bridge: the media engine could not put this leg back on its own \
                     media after a join; it carries no audio until it is ended"
                );
                "join_error"
            }
            _ => "join_ended",
        };
        let peer_call_id = state
            .call_actors
            .bridge(&internal_call_id)
            .map(|context| context.peer_call_id);
        b2bua_bridge_finish_release(&internal_call_id, parted_as, state);
        if let Some(peer_call_id) = peer_call_id {
            b2bua_bridge_finish_release(&peer_call_id, parted_as, state);
        }
    }
}
