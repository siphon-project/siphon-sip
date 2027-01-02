//! `fax_receive`, `fax_send` and `fax_stop`: the media engine as the fax
//! terminal of a call it answered itself (siphon-rtp, on an engine that lists
//! `fax_t38`).
//!
//! The reply is the arming; the fax itself is reported as events on the
//! channel: `FaxTransportChanged` when the call is on T.38, `FaxPage` per page,
//! then exactly one `FaxCompleted` (sent only once a received file is closed)
//! or `FaxFailed`. Under `t38: "prefer"` (the default) siphon re-INVITEs the
//! caller to T.38 itself right after arming, and still takes the peer's own
//! switch.

use super::media::media_error;
use crate::control::protocol::{ControlErrorCode, ControlResult};
use crate::control::registry::ChannelRef;
use crate::dispatcher::FaxFailure;
use crate::rtpengine::error::RtpEngineError;
use crate::rtpengine::fax::{FaxDirection, FaxRequest, T38Policy};

/// Read a fax arming's arguments: `path` (absolute), `t38` (`prefer` or
/// `never`), `station_id`, `ecm` and `max_rate` (bit/s).
pub(super) fn parse_fax_args(
    direction: FaxDirection,
    args: &serde_json::Value,
) -> Result<(FaxRequest, T38Policy), String> {
    let verb = match direction {
        FaxDirection::Receive => "fax_receive",
        FaxDirection::Send => "fax_send",
    };
    let path = args
        .get("path")
        .and_then(|value| value.as_str())
        .ok_or_else(|| format!("{verb} requires args.path, the TIFF file's absolute path"))?;
    let text = |name: &str| -> Result<Option<String>, String> {
        match args.get(name) {
            None => Ok(None),
            Some(value) if value.is_null() => Ok(None),
            Some(value) => value
                .as_str()
                .map(|text| Some(text.to_string()))
                .ok_or_else(|| format!("{verb} args.{name} must be a string")),
        }
    };
    let t38 = T38Policy::parse(text("t38")?.as_deref()).map_err(|why| format!("{verb}: {why}"))?;
    let station_id = text("station_id")?;
    let ecm = match args.get("ecm") {
        None => None,
        Some(value) if value.is_null() => None,
        Some(value) => Some(
            value
                .as_bool()
                .ok_or_else(|| format!("{verb} args.ecm must be a boolean"))?,
        ),
    };
    let max_rate = match args.get("max_rate") {
        None => None,
        Some(value) if value.is_null() => None,
        Some(value) => Some(
            value
                .as_u64()
                .and_then(|rate| u32::try_from(rate).ok())
                .ok_or_else(|| format!("{verb} args.max_rate must be a rate in bit/s"))?,
        ),
    };
    let request = FaxRequest::build(direction, path, station_id, ecm, max_rate)
        .map_err(|why| format!("{verb}: {why}"))?;
    Ok((request, t38))
}

/// A fax failure as a typed result. An engine refusal carries its `fax-`
/// token in `details`, so a controller branches on it without parsing the
/// text: an argument the engine read (`fax-bad-*`) is `bad_request`, an
/// unknown `fax_id` is `not_found`, anything else the call's state.
pub(super) fn fax_error(verb: &str, failure: FaxFailure) -> ControlResult {
    match failure {
        FaxFailure::NoMedia => ControlResult::error(
            ControlErrorCode::NotFound,
            "call has no anchored media session",
        ),
        FaxFailure::NotArmed => ControlResult::error_with_details(
            ControlErrorCode::InvalidState,
            format!("{verb}: no fax is armed on the call"),
            serde_json::json!({ "verb": verb, "token": "fax-not-armed" }),
        ),
        FaxFailure::Engine(error) => engine_fax_error(verb, error),
    }
}

fn engine_fax_error(verb: &str, error: RtpEngineError) -> ControlResult {
    let Some(token) = error
        .refusal_token()
        .filter(|token| token.starts_with("fax-"))
    else {
        return media_error(error);
    };
    let code = if token.starts_with("fax-bad-") {
        ControlErrorCode::BadRequest
    } else if token == "fax-unknown-id" {
        ControlErrorCode::NotFound
    } else {
        ControlErrorCode::InvalidState
    };
    let details = serde_json::json!({ "verb": verb, "token": token });
    ControlResult::error_with_details(code, error.to_string(), details)
}

/// `fax_receive` / `fax_send`: arm the fax; replies with its `fax_id`.
pub(super) async fn fax_arm(
    channel: &ChannelRef,
    direction: FaxDirection,
    args: &serde_json::Value,
) -> ControlResult {
    let verb = match direction {
        FaxDirection::Receive => "fax_receive",
        FaxDirection::Send => "fax_send",
    };
    let (request, t38) = match parse_fax_args(direction, args) {
        Ok(parsed) => parsed,
        Err(why) => return ControlResult::error(ControlErrorCode::BadRequest, why),
    };
    match crate::dispatcher::b2bua_arm_fax(&channel.sip_call_id, request, t38).await {
        Ok(fax_id) => ControlResult::Ok(serde_json::json!({
            "channel": channel.channel_id,
            "state": "armed",
            "fax_id": fax_id,
            "direction": direction.as_str(),
            "t38": t38.as_str(),
        })),
        Err(failure) => fax_error(verb, failure),
    }
}

/// `fax_stop`: stop the fax `fax_id`, or the one armed on the call.
pub(super) async fn fax_stop(channel: &ChannelRef, args: &serde_json::Value) -> ControlResult {
    let fax_id = match args.get("fax_id") {
        None => None,
        Some(value) if value.is_null() => None,
        Some(value) => match value.as_str() {
            Some(fax_id) => Some(fax_id.to_string()),
            None => {
                return ControlResult::error(
                    ControlErrorCode::BadRequest,
                    "fax_stop args.fax_id must be a string",
                )
            }
        },
    };
    match crate::dispatcher::b2bua_stop_fax(&channel.sip_call_id, fax_id.as_deref()).await {
        // "stopping" is the accept: `FaxFailed` reason `stopped` says it ended.
        Ok(fax_id) => ControlResult::Ok(serde_json::json!({
            "channel": channel.channel_id,
            "state": "stopping",
            "fax_id": fax_id,
        })),
        Err(failure) => fax_error("fax_stop", failure),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn refused(result: ControlResult) -> (ControlErrorCode, String, Option<serde_json::Value>) {
        match result {
            ControlResult::Error {
                code,
                message,
                details,
            } => (code, message, details),
            ControlResult::Ok(value) => panic!("not refused: {value}"),
        }
    }

    #[test]
    fn arguments_read_into_the_request_and_the_policy() {
        let (request, t38) = parse_fax_args(
            FaxDirection::Receive,
            &json!({"path": "/var/spool/fax/in.tif", "station_id": "+1 555 0100", "ecm": false, "max_rate": 9600}),
        )
        .expect("good arguments");
        assert_eq!(t38, T38Policy::Prefer);
        assert_eq!(request.local_station_id.as_deref(), Some("+1 555 0100"));
        assert_eq!(request.ecm, Some(false));
        assert_eq!(request.max_rate_bps, Some(9600));

        let (_, t38) = parse_fax_args(
            FaxDirection::Send,
            &json!({"path": "/var/spool/fax/out.tif", "t38": "never"}),
        )
        .expect("good arguments");
        assert_eq!(t38, T38Policy::Never);
    }

    #[test]
    fn bad_arguments_are_refused_naming_the_verb() {
        for (args, expected) in [
            (json!({}), "requires args.path"),
            (json!({"path": "in.tif"}), "absolute"),
            (json!({"path": "/in.tif", "t38": "always"}), "t38"),
            (
                json!({"path": "/in.tif", "station_id": 5}),
                "station_id must be a string",
            ),
            (
                json!({"path": "/in.tif", "station_id": "fax!"}),
                "station_id",
            ),
            (
                json!({"path": "/in.tif", "ecm": "yes"}),
                "ecm must be a boolean",
            ),
            (json!({"path": "/in.tif", "max_rate": 1200}), "2400"),
            (json!({"path": "/in.tif", "max_rate": -1}), "max_rate"),
        ] {
            let why = parse_fax_args(FaxDirection::Receive, &args).expect_err("refused");
            assert!(why.contains(expected), "{args}: {why}");
            assert!(why.starts_with("fax_receive"), "{why}");
        }
    }

    #[test]
    fn an_engine_refusal_is_typed_with_its_token() {
        let engine =
            |reason: &str| FaxFailure::Engine(RtpEngineError::EngineError(reason.to_string()));
        let (code, _, details) = refused(fax_error(
            "fax_receive",
            engine("fax_receive: fax-bad-path: no such directory"),
        ));
        assert_eq!(code, ControlErrorCode::BadRequest);
        assert_eq!(
            details,
            Some(json!({"verb": "fax_receive", "token": "fax-bad-path"}))
        );
        let (code, _, details) = refused(fax_error(
            "fax_receive",
            engine("fax_receive: fax-not-single-leg: relayed"),
        ));
        assert_eq!(code, ControlErrorCode::InvalidState);
        assert_eq!(details.expect("details")["token"], "fax-not-single-leg");
        let (code, _, _) = refused(fax_error(
            "fax_stop",
            engine("fax_stop: fax-unknown-id: no such fax"),
        ));
        assert_eq!(code, ControlErrorCode::NotFound);
        let (code, _, details) = refused(fax_error(
            "fax_receive",
            FaxFailure::Engine(RtpEngineError::Unsupported {
                operation: "fax",
                backend: "rtpengine",
            }),
        ));
        assert_eq!(code, ControlErrorCode::UnsupportedVerb);
        assert_eq!(details, None);
        let (code, _, _) = refused(fax_error("fax_stop", FaxFailure::NoMedia));
        assert_eq!(code, ControlErrorCode::NotFound);
        let (code, _, details) = refused(fax_error("fax_stop", FaxFailure::NotArmed));
        assert_eq!(code, ControlErrorCode::InvalidState);
        assert_eq!(details.expect("details")["token"], "fax-not-armed");
    }
}
