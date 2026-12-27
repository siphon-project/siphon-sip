//! Which party a `stream_start` bridge takes over, a bot that joins the call
//! instead (`mode: "join"`, a whisper with `whisper_to`), and a prompt played
//! to one party of a takeover (`play`, `dtmf` and `stop` with `party`).
//!
//! Parties are named as the engine names them: the `offerer` is the call's
//! `from_tag` (the A leg, the caller of a B2BUA call), the `answerer` the
//! `to_tag` leg. Every argument is read, never dropped: a `party` that went
//! unread would hand a controller asking for the callee a takeover of the
//! caller, and the reply would say `bridged` either way.

use super::media::{media_error, media_target, StreamMode};
use crate::control::protocol::{ControlErrorCode, ControlResult};
use crate::control::registry::ChannelRef;
use crate::rtpengine::error::RtpEngineError;
use crate::rtpengine::ws_bridge_shape::{
    parse_party, TakeoverParty, WsBridgeMode, WsBridgeShape, WsBridgeShapeRefusal,
};

/// A present, non-null argument.
fn present<'a>(args: &'a serde_json::Value, name: &str) -> Option<&'a serde_json::Value> {
    args.get(name).filter(|value| !value.is_null())
}

/// `bad_request` naming `argument`, with `reason` for a controller to branch on.
fn argument_refusal(verb: &str, argument: &str, reason: &str, message: String) -> ControlResult {
    ControlResult::error_with_details(
        ControlErrorCode::BadRequest,
        message,
        serde_json::json!({ "verb": verb, "argument": argument, "reason": reason }),
    )
}

/// Read a `party` / `whisper_to` argument: absent is `None`, anything but
/// `offerer` or `answerer` is refused, never read as the default.
pub(super) fn parse_party_arg(
    args: &serde_json::Value,
    verb: &str,
    argument: &str,
) -> Result<Option<TakeoverParty>, ControlResult> {
    let Some(value) = present(args, argument) else {
        return Ok(None);
    };
    match value.as_str().and_then(parse_party) {
        Some(party) => Ok(Some(party)),
        None => Err(argument_refusal(
            verb,
            argument,
            "invalid_value",
            format!("{verb} args.{argument} must be \"offerer\" or \"answerer\", got {value}"),
        )),
    }
}

/// The shape of a `stream_start` in mode `bridge` or `join`, refused when the
/// engine would refuse it; `party` and `whisper_to` refused on every other
/// mode, where they would go unread.
pub(super) fn parse_shape(
    args: &serde_json::Value,
    mode: StreamMode,
) -> Result<WsBridgeShape, ControlResult> {
    let party = parse_party_arg(args, "stream_start", "party")?;
    let whisper_to = parse_party_arg(args, "stream_start", "whisper_to")?;
    let shape = match mode {
        StreamMode::Bridge => WsBridgeShape {
            party,
            mode: None,
            whisper_to,
        },
        StreamMode::Join => WsBridgeShape {
            party,
            mode: Some(if whisper_to.is_some() {
                WsBridgeMode::Whisper
            } else {
                WsBridgeMode::Join
            }),
            whisper_to,
        },
        StreamMode::Tee | StreamMode::Split => {
            for (argument, value) in [("party", party), ("whisper_to", whisper_to)] {
                if value.is_some() {
                    return Err(argument_refusal(
                        "stream_start",
                        argument,
                        "mode",
                        format!(
                            "stream_start args.{argument} applies to mode=bridge (party) and \
                             mode=join (whisper_to) only"
                        ),
                    ));
                }
            }
            return Ok(WsBridgeShape::default());
        }
    };
    shape.validate().map_err(shape_refusal)?;
    Ok(shape)
}

/// Everything a bridge or a join attaches with, checked.
pub(super) struct BridgeRequest {
    /// The bot's URI, its placeholders expanded.
    pub(super) ws_uri: String,
    /// The bridge's wire rate and uplink processing (a profile and its
    /// `media_flags`).
    pub(super) profile: Option<crate::rtpengine::NgFlags>,
    /// What the bot reads in its `start` frame.
    pub(super) metadata: Option<serde_json::Value>,
    /// The party a takeover takes, or how the bot joins.
    pub(super) shape: WsBridgeShape,
}

/// Attach the bot to the call as `request` says, and answer the controller:
/// the reply names what the engine was asked to do, and a refusal is typed
/// ([`attach_error`]). A landed attach marks the session as carrying a bridge,
/// so a `stream_stop` and a teardown know to detach it.
pub(super) async fn attach_bridge(
    backend: &crate::rtpengine::MediaBackend,
    call_id: &str,
    from_tag: &str,
    channel: &ChannelRef,
    request: &BridgeRequest,
) -> ControlResult {
    match backend
        .attach_ws_bridge_shaped(
            call_id,
            from_tag,
            &request.ws_uri,
            request.profile.as_ref(),
            request.metadata.as_ref(),
            &request.shape,
        )
        .await
    {
        Ok(()) => {
            crate::dispatcher::b2bua_media_set_ws_bridge_attached(&channel.sip_call_id, true);
            ControlResult::Ok(attached_reply(&channel.channel_id, &request.shape))
        }
        Err(error) => attach_error(error),
    }
}

/// The reply to an attach that landed: `bridged` for a takeover, naming the
/// party it took (the offerer when none was asked for), `joined` for a bot
/// that joined the call, naming who hears a whisper.
pub(super) fn attached_reply(channel_id: &str, shape: &WsBridgeShape) -> serde_json::Value {
    use crate::rtpengine::ws_bridge_shape::{mode_name, party_name};
    if shape.joins() {
        let mut reply = serde_json::json!({
            "channel": channel_id,
            "state": "joined",
            "mode": mode_name(shape.mode()),
        });
        if let Some(whisper_to) = shape.whisper_to {
            reply["whisper_to"] = serde_json::json!(party_name(whisper_to));
        }
        reply
    } else {
        serde_json::json!({
            "channel": channel_id,
            "state": "bridged",
            "party": party_name(shape.party.unwrap_or_default()),
        })
    }
}

/// A shape refused before anything was sent, with the token the engine would
/// have used.
fn shape_refusal(refusal: WsBridgeShapeRefusal) -> ControlResult {
    ControlResult::error_with_details(
        ControlErrorCode::BadRequest,
        format!("stream_start args.{}: {refusal}", refusal.argument()),
        serde_json::json!({
            "verb": "stream_start",
            "argument": refusal.argument(),
            "token": refusal.token(),
        }),
    )
}

/// The engine tokens of an attach that name an argument rather than the
/// call's state, and the argument each names.
fn token_argument(token: &str) -> Option<&'static str> {
    match token {
        "ws-takeover-whisper-to-missing" | "ws-takeover-whisper-to-unexpected" => {
            Some("whisper_to")
        }
        "ws-takeover-join-party" => Some("party"),
        "ws-takeover-join-profile" | "ws-takeover-sample-rate" => Some("profile"),
        _ => None,
    }
}

/// An attach failure as a typed reply.
///
/// - An engine that lacks the feature the shape needs: `unsupported_verb`,
///   naming the argument and the feature, since a retry fails the same way.
/// - A `ws-takeover-` refusal: `bad_request` for a token that names an
///   argument, `invalid_state` for the call's state (`no-answerer`,
///   `party-mismatch`, `mode-mismatch`, `already-bridged`, ...), the token in
///   `details` either way.
/// - A metadata refusal: as [`super::stream_metadata::attach_error`].
pub(super) fn attach_error(error: RtpEngineError) -> ControlResult {
    if let RtpEngineError::Unsupported { operation, .. } = &error {
        let (argument, feature) = match *operation {
            "attach_ws_bridge party" => ("party", "ws_takeover_party"),
            "attach_ws_bridge mode" => ("mode", "ws_bridge_join"),
            _ => return super::stream_metadata::attach_error(error),
        };
        return ControlResult::error_with_details(
            ControlErrorCode::UnsupportedVerb,
            format!("stream_start args.{argument} needs a media engine that lists '{feature}'"),
            serde_json::json!({
                "verb": "stream_start",
                "argument": argument,
                "reason": "engine_feature",
                "feature": feature,
            }),
        );
    }
    let Some(token) = error
        .refusal_token()
        .filter(|token| token.starts_with("ws-takeover-"))
    else {
        return super::stream_metadata::attach_error(error);
    };
    let mut details = serde_json::json!({ "verb": "stream_start", "token": token });
    let code = match token_argument(token) {
        Some(argument) => {
            details["argument"] = serde_json::json!(argument);
            ControlErrorCode::BadRequest
        }
        None => ControlErrorCode::InvalidState,
    };
    ControlResult::error_with_details(code, error.to_string(), details)
}

/// The media target of a prompt verb: the backend, the engine call and the
/// tag of the party that hears it. `party` absent is the offerer, as a prompt
/// always was; `answerer` is the to-tag leg, refused while the call has none.
pub(super) fn party_target(
    channel: &ChannelRef,
    args: &serde_json::Value,
    verb: &str,
) -> Result<
    (
        std::sync::Arc<crate::rtpengine::MediaBackend>,
        String,
        String,
    ),
    ControlResult,
> {
    let party = parse_party_arg(args, verb, "party")?;
    let (backend, call_id, from_tag) = media_target(channel)?;
    let answerer = match party {
        Some(TakeoverParty::Answerer) => {
            crate::dispatcher::b2bua_media_party_tags(&channel.sip_call_id)
                .and_then(|(_, to_tag)| to_tag)
        }
        None | Some(TakeoverParty::Offerer) => None,
    };
    let tag = party_tag(party, from_tag, answerer, verb)?;
    Ok((backend, call_id, tag))
}

/// The engine tag of the party a prompt verb names: the offerer's
/// (`from_tag`) when it names none or the offerer, the answerer's when it
/// names the answerer, refused while the call has none.
pub(super) fn party_tag(
    party: Option<TakeoverParty>,
    from_tag: String,
    answerer: Option<String>,
    verb: &str,
) -> Result<String, ControlResult> {
    match party {
        None | Some(TakeoverParty::Offerer) => Ok(from_tag),
        Some(TakeoverParty::Answerer) => answerer.ok_or_else(|| {
            ControlResult::error_with_details(
                ControlErrorCode::InvalidState,
                format!("{verb} args.party=answerer: the call has no answerer yet"),
                serde_json::json!({
                    "verb": verb,
                    "argument": "party",
                    "reason": "no_answerer",
                }),
            )
        }),
    }
}

/// A prompt verb's failure: a prompt toward the party a bot has taken over is
/// the call's state refusing it (`invalid_state`, the token in `details`),
/// since that party hears only the bot. Anything else is mapped as every
/// media verb's is.
pub(super) fn prompt_error(error: RtpEngineError, verb: &str) -> ControlResult {
    match error
        .refusal_token()
        .filter(|token| token.starts_with("play-media-") || token.starts_with("play-dtmf-"))
    {
        Some(token) => {
            let details = serde_json::json!({ "verb": verb, "argument": "party", "token": token });
            ControlResult::error_with_details(
                ControlErrorCode::InvalidState,
                error.to_string(),
                details,
            )
        }
        None => media_error(error),
    }
}

#[cfg(test)]
#[path = "bridge_party_tests.rs"]
mod tests;
