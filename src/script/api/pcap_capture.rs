//! The argument checks `call.capture()`, `request.capture()` and
//! `call.capture_start()` share.
//!
//! Capturing a call to the pcap spool is decided here and enforced in
//! [`crate::pcap_spool`]. What cannot work is refused at the call, naming the
//! cause, rather than accepted and ignored: no spool configured, media asked
//! for on a node whose media backend cannot capture it, a payload kind that
//! does not exist.

use pyo3::prelude::*;
use pyo3::types::PyDict;

use crate::pcap_spool::{CaptureDecision, CapturePayload, PayloadOverride};

fn parse_mode(method: &str, kind: &str, value: &Bound<'_, PyAny>) -> PyResult<CapturePayload> {
    let text: String = value.extract().map_err(|_| {
        pyo3::exceptions::PyValueError::new_err(format!(
            "{method}(payload={{{kind:?}: …}}): the value must be the string \"full\" or \
             \"header_only\""
        ))
    })?;
    match text.as_str() {
        "full" => Ok(CapturePayload::Full),
        "header_only" => Ok(CapturePayload::HeaderOnly),
        other => Err(pyo3::exceptions::PyValueError::new_err(format!(
            "{method}(payload={{{kind:?}: {other:?}}}): the value must be \"full\" or \
             \"header_only\""
        ))),
    }
}

/// The `payload` dict of a script, as the override it names. A kind it leaves
/// out keeps the configured value; a key that is not a kind is refused, so a
/// misspelling does not quietly capture the default.
pub(crate) fn parse_payload(
    method: &str,
    payload: Option<&Bound<'_, PyAny>>,
) -> PyResult<PayloadOverride> {
    let Some(payload) = payload else {
        return Ok(PayloadOverride::default());
    };
    let dict = payload.cast::<PyDict>().map_err(|_| {
        pyo3::exceptions::PyTypeError::new_err(format!(
            "{method}(payload=…) takes a dict such as {{\"audio\": \"full\"}}"
        ))
    })?;
    let mut parsed = PayloadOverride::default();
    for (key, value) in dict.iter() {
        let key: String = key.extract().map_err(|_| {
            pyo3::exceptions::PyTypeError::new_err(format!(
                "{method}(payload=…) keys are the strings audio, dtmf and text"
            ))
        })?;
        let mode = parse_mode(method, &key, &value)?;
        match key.as_str() {
            "audio" => parsed.audio = Some(mode),
            "dtmf" => parsed.dtmf = Some(mode),
            "text" => parsed.text = Some(mode),
            "video" => {
                return Err(pyo3::exceptions::PyValueError::new_err(format!(
                    "{method}(payload={{\"video\": …}}): video is not captured"
                )))
            }
            other => {
                return Err(pyo3::exceptions::PyValueError::new_err(format!(
                    "{method}(payload={{{other:?}: …}}): not a media kind; use audio, dtmf or text"
                )))
            }
        }
    }
    Ok(parsed)
}

fn refuse_media_here(method: &str, media_available: bool) -> PyResult<()> {
    if media_available {
        return Ok(());
    }
    Err(pyo3::exceptions::PyRuntimeError::new_err(format!(
        "{method}(media=True): media capture needs `media.backend: siphon-rtp`, and this node \
         drives another media engine (or none). Capture the SIP signalling alone, or switch \
         the media backend."
    )))
}

/// What `call.capture(...)` / `request.capture(...)` decided, or why it cannot.
/// `enabled=False` is always allowed: a script may opt a call out without
/// caring whether the node captures at all. `media=None` takes the configured
/// default (`capture.pcap.default: sip_and_media`); an explicit value wins
/// either way.
pub(crate) fn decide(
    method: &str,
    enabled: bool,
    media: Option<bool>,
    payload: Option<&Bound<'_, PyAny>>,
) -> PyResult<CaptureDecision> {
    decide_with(
        method,
        enabled,
        media,
        payload,
        Node {
            configured: crate::pcap_spool::is_configured(),
            media_available: crate::pcap_spool::media_available(),
            default_media: crate::pcap_spool::default_media(),
        },
    )
}

/// What the node says of capturing: whether a spool is configured, whether its
/// media backend can capture media, and whether media is captured by default.
#[derive(Clone, Copy)]
struct Node {
    configured: bool,
    media_available: bool,
    default_media: bool,
}

/// [`decide`] with the node's facts given.
fn decide_with(
    method: &str,
    enabled: bool,
    media: Option<bool>,
    payload: Option<&Bound<'_, PyAny>>,
    node: Node,
) -> PyResult<CaptureDecision> {
    let payload = parse_payload(method, payload)?;
    if media == Some(true) && !enabled {
        return Err(pyo3::exceptions::PyValueError::new_err(format!(
            "{method}(False, media=True) contradicts itself: a call that is not captured has \
             no media capture"
        )));
    }
    let media = match media {
        Some(explicit) => explicit,
        None => enabled && node.default_media && node.media_available,
    };
    if !media && !payload.is_empty() {
        return Err(pyo3::exceptions::PyValueError::new_err(format!(
            "{method}(payload=…) says what a media capture keeps; pass media=True with it \
             (or capture.pcap.default: sip_and_media, with media left out)"
        )));
    }
    if enabled && !node.configured {
        return Err(pyo3::exceptions::PyRuntimeError::new_err(format!(
            "{method}(): capture.pcap is not configured on this node, so there is nowhere to \
             write the capture. Add a capture.pcap block to siphon.yaml."
        )));
    }
    if media {
        refuse_media_here(method, node.media_available)?;
    }
    Ok(CaptureDecision {
        enabled,
        media,
        payload,
        per_leg: false,
    })
}

/// [`decide`] for a B2BUA call: its engine capture is one file per leg.
pub(crate) fn decide_for_call(
    method: &str,
    enabled: bool,
    media: Option<bool>,
    payload: Option<&Bound<'_, PyAny>>,
) -> PyResult<CaptureDecision> {
    decide(method, enabled, media, payload).map(CaptureDecision::per_leg)
}

/// What `call.capture_start(media=…, payload=…)` asks of the media: `None` for
/// the SIP signalling alone. `media=None` takes the configured default.
pub(crate) fn decide_start(
    method: &str,
    media: Option<bool>,
    payload: Option<&Bound<'_, PyAny>>,
) -> PyResult<Option<PayloadOverride>> {
    let decision = decide(method, true, media, payload)?;
    Ok(decision.media.then_some(decision.payload))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_calls_decision_is_per_leg_and_a_requests_is_not() {
        let call = decide_for_call("call.capture", false, None, None).expect("decides");
        assert!(
            call.per_leg,
            "a B2BUA call's engine capture is one file per leg"
        );
        let request = decide("request.capture", false, None, None).expect("decides");
        assert!(
            !request.per_leg,
            "a proxied call's is one file for the call"
        );
    }

    fn node(configured: bool, media_available: bool, default_media: bool) -> Node {
        Node {
            configured,
            media_available,
            default_media,
        }
    }

    fn payload<'py>(py: Python<'py>, pairs: &[(&str, &str)]) -> Bound<'py, PyAny> {
        let dict = PyDict::new(py);
        for (key, value) in pairs {
            dict.set_item(key, value).expect("item");
        }
        dict.into_any()
    }

    #[test]
    fn media_is_refused_when_the_node_cannot_capture_it() {
        Python::attach(|py| {
            let error = decide_with("capture", true, Some(true), None, node(true, false, false))
                .expect_err("not a siphon-rtp node");
            assert!(error.is_instance_of::<pyo3::exceptions::PyRuntimeError>(py));
            assert!(error.to_string().contains("siphon-rtp"), "{error}");
            let decision = decide_with("capture", true, Some(true), None, node(true, true, false))
                .expect("allowed");
            assert!(decision.wants_media());
        });
    }

    #[test]
    fn opting_out_needs_neither_a_spool_nor_media() {
        let decision =
            decide_with("capture", false, None, None, node(false, false, false)).expect("allowed");
        assert_eq!(decision, CaptureDecision::sip(false));
    }

    #[test]
    fn capture_without_a_spool_is_refused() {
        let error = decide_with(
            "capture",
            true,
            Some(false),
            None,
            node(false, false, false),
        )
        .expect_err("no spool");
        assert!(error.to_string().contains("capture.pcap"), "{error}");
    }

    #[test]
    fn a_payload_without_media_and_media_without_capture_are_contradictions() {
        Python::attach(|py| {
            let kinds = payload(py, &[("audio", "full")]);
            let error = decide_with(
                "capture",
                true,
                Some(false),
                Some(&kinds),
                node(true, true, false),
            )
            .expect_err("payload needs media");
            assert!(error.is_instance_of::<pyo3::exceptions::PyValueError>(py));
            let error = decide_with("capture", false, Some(true), None, node(true, true, false))
                .expect_err("media on an uncaptured call");
            assert!(error.is_instance_of::<pyo3::exceptions::PyValueError>(py));
        });
    }

    #[test]
    fn payload_names_the_kinds_it_changes() {
        Python::attach(|py| {
            let kinds = payload(py, &[("audio", "full"), ("text", "header_only")]);
            let decision = decide_with(
                "capture",
                true,
                Some(true),
                Some(&kinds),
                node(true, true, false),
            )
            .expect("allowed");
            assert_eq!(decision.payload.audio, Some(CapturePayload::Full));
            assert_eq!(decision.payload.text, Some(CapturePayload::HeaderOnly));
            assert_eq!(decision.payload.dtmf, None);
        });
    }

    #[test]
    fn video_an_unknown_kind_and_a_bad_value_are_refused() {
        Python::attach(|py| {
            for pairs in [
                vec![("video", "full")],
                vec![("audoi", "full")],
                vec![("audio", "all")],
            ] {
                let kinds = payload(py, &pairs);
                parse_payload("capture", Some(&kinds)).expect_err("refused");
            }
            parse_payload("capture", Some(&py.None().into_bound(py))).expect_err("not a dict");
        });
    }

    #[test]
    fn media_left_out_takes_the_configured_default() {
        let on = node(true, true, true);
        let off = node(true, true, false);
        let decision = decide_with("capture", true, None, None, on).expect("allowed");
        assert!(decision.wants_media(), "sip_and_media captures media");
        let decision = decide_with("capture", true, None, None, off).expect("allowed");
        assert!(!decision.wants_media(), "default sip captures SIP only");
        let decision = decide_with("capture", true, Some(false), None, on).expect("allowed");
        assert!(!decision.wants_media(), "media=False forces SIP only");
        let decision = decide_with("capture", true, Some(true), None, off).expect("allowed");
        assert!(decision.wants_media(), "media=True forces media");
        let decision = decide_with("capture", false, None, None, on).expect("allowed");
        assert_eq!(decision, CaptureDecision::sip(false));
    }

    #[test]
    fn a_payload_is_fine_when_the_default_resolves_media_and_not_otherwise() {
        Python::attach(|py| {
            let kinds = payload(py, &[("audio", "full")]);
            let on = node(true, true, true);
            let decision = decide_with("capture", true, None, Some(&kinds), on).expect("allowed");
            assert!(decision.wants_media());
            assert_eq!(decision.payload.audio, Some(CapturePayload::Full));
            let off = node(true, true, false);
            decide_with("capture", true, None, Some(&kinds), off)
                .expect_err("no media resolved, payload has nothing to say");
            decide_with("capture", true, Some(false), Some(&kinds), on)
                .expect_err("media=False with a payload contradicts itself");
        });
    }

    #[test]
    fn a_node_that_cannot_capture_media_never_defaults_to_it() {
        let decision =
            decide_with("capture", true, None, None, node(true, false, true)).expect("allowed");
        assert!(!decision.wants_media());
    }
}
