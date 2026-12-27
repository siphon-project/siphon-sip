//! The shape arguments of `rtpengine.attach_ws_bridge` (`party`, `mode`,
//! `whisper_to`): read and checked before the engine is touched, so a value
//! the engine would refuse, or one siphon does not know, raises rather than
//! being dropped (an unread `party` would take the offerer over while the
//! script asked for the answerer).
//!
//! The verb itself is a method of [`super::PyRtpEngine`]; this holds its
//! argument checks.

use pyo3::prelude::*;

use crate::rtpengine::ws_bridge_shape::{parse_mode, parse_party, TakeoverParty, WsBridgeShape};

fn named_party(argument: &str, value: Option<&str>) -> PyResult<Option<TakeoverParty>> {
    value
        .map(|name| {
            parse_party(name).ok_or_else(|| {
                pyo3::exceptions::PyValueError::new_err(format!(
                    "{argument}: must be 'offerer' or 'answerer', got '{name}'"
                ))
            })
        })
        .transpose()
}

/// The shape a script asked for: `ValueError` naming the argument for a name
/// that is not a party or a mode, and for a combination the engine refuses
/// (the engine's token in the message).
pub(super) fn bridge_shape(
    party: Option<&str>,
    mode: Option<&str>,
    whisper_to: Option<&str>,
) -> PyResult<WsBridgeShape> {
    let mode = mode
        .map(|name| {
            parse_mode(name).ok_or_else(|| {
                pyo3::exceptions::PyValueError::new_err(format!(
                    "mode: must be 'takeover', 'join' or 'whisper', got '{name}'"
                ))
            })
        })
        .transpose()?;
    let shape = WsBridgeShape {
        party: named_party("party", party)?,
        mode,
        whisper_to: named_party("whisper_to", whisper_to)?,
    };
    shape.validate().map_err(|refusal| {
        pyo3::exceptions::PyValueError::new_err(format!(
            "{}: {}: {refusal}",
            refusal.argument(),
            refusal.token()
        ))
    })?;
    Ok(shape)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rtpengine::ws_bridge_shape::WsBridgeMode;

    fn refusal(party: Option<&str>, mode: Option<&str>, whisper_to: Option<&str>) -> String {
        Python::initialize();
        bridge_shape(party, mode, whisper_to)
            .expect_err("refused")
            .to_string()
    }

    #[test]
    fn a_shape_reads_each_argument() {
        assert_eq!(
            bridge_shape(None, None, None).expect("default"),
            WsBridgeShape::default()
        );
        let answerer = bridge_shape(Some("answerer"), None, None).expect("answerer");
        assert_eq!(answerer.party, Some(TakeoverParty::Answerer));
        let whisper = bridge_shape(None, Some("whisper"), Some("offerer")).expect("whisper");
        assert_eq!(whisper.mode, Some(WsBridgeMode::Whisper));
        assert_eq!(whisper.whisper_to, Some(TakeoverParty::Offerer));
        let join = bridge_shape(None, Some("join"), None).expect("join");
        assert_eq!(join.mode(), WsBridgeMode::Join);
    }

    #[test]
    fn an_unknown_name_is_refused_naming_its_argument() {
        assert!(refusal(Some("callee"), None, None).contains("party: "));
        assert!(refusal(None, Some("barge"), None).contains("mode: "));
        assert!(refusal(None, Some("whisper"), Some("both")).contains("whisper_to: "));
    }

    #[test]
    fn what_the_engine_refuses_is_refused_with_its_token() {
        let missing = refusal(None, Some("whisper"), None);
        assert!(missing.contains("whisper_to"), "{missing}");
        assert!(
            missing.contains("ws-takeover-whisper-to-missing"),
            "{missing}"
        );
        let unexpected = refusal(None, Some("join"), Some("offerer"));
        assert!(
            unexpected.contains("ws-takeover-whisper-to-unexpected"),
            "{unexpected}"
        );
        let party = refusal(Some("offerer"), Some("join"), None);
        assert!(party.contains("ws-takeover-join-party"), "{party}");
    }
}
