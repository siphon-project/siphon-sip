//! `rtpengine.fax_receive`, `fax_send` and `fax_stop`: the script side of the
//! fax verbs, over the same dispatcher path the control plane takes (arming,
//! the fax record and siphon's re-INVITE to T.38 under `t38="prefer"`).

use pyo3::prelude::*;

use crate::dispatcher::FaxFailure;
use crate::rtpengine::fax::{FaxDirection, FaxRequest, T38Policy};

/// What a fax verb's failure is to the script: a `RuntimeError` carrying the
/// refusal token (`fax-not-single-leg`, `fax-not-armed`, ...) as its `token`
/// attribute, `None` for a failure with none.
fn fax_failure(verb: &str, failure: FaxFailure) -> PyErr {
    match failure {
        FaxFailure::Engine(error) => super::split::verb_failure(verb, &error),
        other => {
            let token = matches!(other, FaxFailure::NotArmed).then_some("fax-not-armed");
            let failure = pyo3::exceptions::PyRuntimeError::new_err(format!(
                "rtpengine.{verb} failed: {other}"
            ));
            Python::attach(|python| {
                if let Err(attribute) = failure.value(python).setattr("token", token) {
                    tracing::error!(error = %attribute, verb, "could not expose the refusal token on the exception");
                }
            });
            failure
        }
    }
}

/// Arm a fax on the call `target` names; the awaitable resolves to the
/// `fax_id`.
#[allow(clippy::too_many_arguments)]
pub(super) fn arm<'py>(
    python: Python<'py>,
    target: &Bound<'py, PyAny>,
    direction: FaxDirection,
    path: &str,
    t38: &str,
    station_id: Option<String>,
    ecm: Option<bool>,
    max_rate: Option<u32>,
) -> PyResult<Bound<'py, PyAny>> {
    let verb = match direction {
        FaxDirection::Receive => "fax_receive",
        FaxDirection::Send => "fax_send",
    };
    let t38 = T38Policy::parse(Some(t38)).map_err(|why| {
        pyo3::exceptions::PyValueError::new_err(format!("rtpengine.{verb}: {why}"))
    })?;
    let request = FaxRequest::build(direction, path, station_id, ecm, max_rate).map_err(|why| {
        pyo3::exceptions::PyValueError::new_err(format!("rtpengine.{verb}: {why}"))
    })?;
    let (call_id, _) = super::resolve_call_from_tag(target)?;
    crate::script::awaitable(python, async move {
        crate::dispatcher::b2bua_arm_fax(&call_id, request, t38)
            .await
            .map_err(|failure| fax_failure(verb, failure))
    })
}

/// Stop the fax `fax_id`, or the one armed on the call; resolves to the
/// `fax_id` stopped.
pub(super) fn stop<'py>(
    python: Python<'py>,
    target: &Bound<'py, PyAny>,
    fax_id: Option<String>,
) -> PyResult<Bound<'py, PyAny>> {
    let (call_id, _) = super::resolve_call_from_tag(target)?;
    crate::script::awaitable(python, async move {
        crate::dispatcher::b2bua_stop_fax(&call_id, fax_id.as_deref())
            .await
            .map_err(|failure| fax_failure("fax_stop", failure))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failure_carries_its_token() {
        pyo3::Python::initialize();
        let engine = fax_failure(
            "fax_receive",
            FaxFailure::Engine(crate::rtpengine::error::RtpEngineError::EngineError(
                "fax_receive: fax-not-single-leg: the call relays two parties".to_string(),
            )),
        );
        let not_armed = fax_failure("fax_stop", FaxFailure::NotArmed);
        let no_media = fax_failure("fax_stop", FaxFailure::NoMedia);
        Python::attach(|python| {
            let token = |error: &PyErr| -> Option<String> {
                error
                    .value(python)
                    .getattr("token")
                    .and_then(|token| token.extract())
                    .expect("a token attribute")
            };
            assert_eq!(token(&engine).as_deref(), Some("fax-not-single-leg"));
            assert_eq!(token(&not_armed).as_deref(), Some("fax-not-armed"));
            assert_eq!(token(&no_media), None);
            assert!(no_media.to_string().contains("rtpengine.fax_stop failed"));
        });
    }
}
