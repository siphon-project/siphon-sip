//! `stream_start` / `stream_stop` with `mode: "tee"`: a copy of the call's
//! decoded audio streamed to a WebSocket while the call keeps relaying
//! (siphon-rtp's `attach_ws_tee`).
//!
//! A call can carry several tees, each named by a `stream_id` (one
//! transcribed, one sent to a second listener). Without a `stream_id` the tee
//! is the call's default tee, exactly as before named tees existed, and a
//! named one never replaces it. A `stream_id` is refused up front when it is
//! not one the engine takes, refused `unsupported_verb` on an engine that does
//! not list `ws_tee_streams` (nothing sent, never folded into the default
//! tee), and an engine refusal (`ws-tee-stream-id`, `ws-tee-limit`) comes back
//! with its token as typed details.

use super::media::StreamMode;
use crate::control::protocol::{ControlErrorCode, ControlResult};
use crate::control::registry::ChannelRef;
use crate::rtpengine::profile::WsTeeDirection;
use crate::rtpengine::{MediaBackend, RtpEngineError};

/// A `stream_start {mode: "tee"}`, read and checked, before the call's media
/// is looked up.
#[derive(Debug, Clone)]
pub(super) struct TeeRequest {
    pub(super) ws_uri: String,
    pub(super) direction: WsTeeDirection,
    pub(super) channels: Option<u8>,
    pub(super) sample_rate: Option<u32>,
    /// The tee's name; `None` is the call's default tee.
    pub(super) stream_id: Option<String>,
}

/// The optional `stream_id` of `verb` in `mode`: a tee's name, 1 to 64 bytes
/// of `[A-Za-z0-9._:-]` as the engine takes it. Refused on a bridge or a split,
/// which have no second instance to name, rather than silently ignored.
pub(super) fn parse_stream_id(
    args: &serde_json::Value,
    verb: &str,
    mode: StreamMode,
) -> Result<Option<String>, ControlResult> {
    let stream_id = match args.get("stream_id") {
        None => return Ok(None),
        Some(value) if value.is_null() => return Ok(None),
        Some(serde_json::Value::String(stream_id)) => stream_id,
        Some(_) => return Err(bad(format!("{verb} args.stream_id must be a string"))),
    };
    if mode != StreamMode::Tee {
        return Err(bad(format!(
            "{verb} args.stream_id applies to mode=tee only; a call has one takeover \
             bridge and one split"
        )));
    }
    // The engine's own rule, so the controller gets it before the call is
    // touched. The reason names the rule, never echoes the value.
    siphon_rtp_proto::validate_ws_tee_stream_id(stream_id)
        .map_err(|reason| bad(format!("{verb} args.stream_id is invalid ({reason})")))?;
    Ok(Some(stream_id.clone()))
}

/// `stream_start {mode: "tee"}` on a call whose media is on `backend` under
/// `call_id` / `from_tag`.
pub(super) async fn attach_tee(
    backend: &MediaBackend,
    call_id: &str,
    from_tag: &str,
    channel: &ChannelRef,
    request: &TeeRequest,
) -> ControlResult {
    match backend
        .attach_ws_tee_stream(
            call_id,
            from_tag,
            &request.ws_uri,
            (request.direction, request.channels, request.sample_rate),
            request.stream_id.as_deref(),
        )
        .await
    {
        Ok(()) => {
            // Recorded only on acceptance, so a refused attach never leaves a
            // later bridge plan detaching a tee that is not there.
            crate::dispatcher::b2bua::b2bua_media_set_ws_tee_stream(
                &channel.sip_call_id,
                request.stream_id.as_deref(),
                Some(request.ws_uri.clone()),
            );
            ControlResult::Ok(reply(channel, "streaming", request.stream_id.as_deref()))
        }
        Err(error) => tee_error("stream_start", error),
    }
}

/// `stream_stop {mode: "tee"}`: detach the tee named `stream_id`, or the
/// call's default tee, leaving every other tee running. Idempotent on the
/// engine.
pub(super) async fn detach_tee(
    backend: &MediaBackend,
    call_id: &str,
    from_tag: &str,
    channel: &ChannelRef,
    stream_id: Option<&str>,
) -> ControlResult {
    match backend
        .detach_ws_tee_stream(call_id, from_tag, stream_id)
        .await
    {
        Ok(()) => {
            crate::dispatcher::b2bua::b2bua_media_set_ws_tee_stream(
                &channel.sip_call_id,
                stream_id,
                None,
            );
            ControlResult::Ok(reply(channel, "detached", stream_id))
        }
        Err(error) => tee_error("stream_stop", error),
    }
}

/// The reply to a tee verb: the channel, its state, and the tee's name when it
/// has one.
fn reply(channel: &ChannelRef, state: &str, stream_id: Option<&str>) -> serde_json::Value {
    let mut reply = serde_json::json!({ "channel": channel.channel_id, "state": state });
    if let Some(stream_id) = stream_id {
        reply["stream_id"] = serde_json::json!(stream_id);
    }
    reply
}

/// An engine refusal with a tee token: `ws-tee-stream-id` names the
/// controller's argument (`bad_request`), `ws-tee-limit` the call already
/// carrying as many tees as it can (`invalid_state`). Both keep the engine's
/// text whole and the token in `details`. Any other failure is mapped as
/// every media verb's is.
pub(super) fn tee_error(verb: &str, error: RtpEngineError) -> ControlResult {
    let Some(token) = error
        .refusal_token()
        .filter(|token| token.starts_with("ws-tee-"))
    else {
        return super::media::media_error(error);
    };
    let code = match token {
        "ws-tee-stream-id" => ControlErrorCode::BadRequest,
        _ => ControlErrorCode::InvalidState,
    };
    let details = serde_json::json!({ "verb": verb, "token": token });
    ControlResult::error_with_details(code, error.to_string(), details)
}

fn bad(message: String) -> ControlResult {
    ControlResult::error(ControlErrorCode::BadRequest, message)
}
