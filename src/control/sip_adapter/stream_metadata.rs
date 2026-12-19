//! `stream_start` `metadata`: an opaque JSON object a takeover bridge hands the
//! bot in the `start` frame its socket opens with (siphon-rtp 1.8.0), for
//! instance why a caller is handed back to it.
//!
//! The object is the controller's and may carry identifiers, so it is never
//! logged and never repeated back: a refusal names the field and the engine's
//! token, with the size when it is too large.

use super::media::media_error;
use crate::control::protocol::{ControlErrorCode, ControlResult};
use crate::rtpengine::error::RtpEngineError;

/// The takeover's `metadata`: `None` when absent or `null`, else the object
/// once it is checked to be one of at most
/// [`siphon_rtp_proto::MAX_WS_METADATA_BYTES`] serialized bytes, the engine's
/// own bound, so a value the engine would refuse never reaches it.
pub(super) fn parse(args: &serde_json::Value) -> Result<Option<serde_json::Value>, ControlResult> {
    let Some(value) = args.get("metadata").filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    match siphon_rtp_proto::validate_ws_metadata(value) {
        Ok(_) => Ok(Some(value.clone())),
        Err(error) => Err(refused(&error.to_string())),
    }
}

/// `metadata` on a tee or a split, which have no takeover `start` frame to
/// carry it: refused rather than dropped.
pub(super) fn out_of_place(args: &serde_json::Value) -> Option<ControlResult> {
    args.get("metadata")
        .is_some_and(|value| !value.is_null())
        .then(|| {
            ControlResult::error_with_details(
                ControlErrorCode::BadRequest,
                "stream_start args.metadata applies to mode=bridge only; it is handed to the \
                 bot a takeover connects, in its start frame",
                serde_json::json!({ "argument": "metadata", "reason": "mode" }),
            )
        })
}

/// A takeover attach that failed: the engine's `ws-metadata-` refusal is the
/// controller's to fix, so it is `bad_request` with its token; anything else is
/// answered as every media verb answers it.
pub(super) fn attach_error(error: RtpEngineError) -> ControlResult {
    match &error {
        RtpEngineError::EngineError(reason) if reason.starts_with("ws-metadata-") => {
            refused(reason)
        }
        _ => media_error(error),
    }
}

/// A refused `metadata`, by the reason text that starts with its stable token
/// (`ws-metadata-not-an-object`, `ws-metadata-too-large`); the text carries
/// sizes, never the value.
fn refused(reason: &str) -> ControlResult {
    let token = reason.split(':').next().unwrap_or(reason).trim();
    ControlResult::error_with_details(
        ControlErrorCode::BadRequest,
        format!("stream_start args.metadata: {reason}"),
        serde_json::json!({ "argument": "metadata", "token": token }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The engine's refusal of the object is the controller's to fix, with its
    /// token; any other engine error keeps the media verbs' mapping.
    #[test]
    fn an_engine_metadata_refusal_is_bad_request_with_its_token() {
        let result = attach_error(RtpEngineError::EngineError(
            "ws-metadata-not-an-object: metadata must be a JSON object".to_string(),
        ));
        match result {
            ControlResult::Error {
                code: ControlErrorCode::BadRequest,
                details: Some(details),
                ..
            } => assert_eq!(details["token"], "ws-metadata-not-an-object"),
            other => panic!("expected bad_request, got {other:?}"),
        }
        let other = attach_error(RtpEngineError::EngineError(
            "ws-bridge-dial: refused".to_string(),
        ));
        assert!(matches!(
            other,
            ControlResult::Error {
                code: ControlErrorCode::Unavailable,
                ..
            }
        ));
    }
}
