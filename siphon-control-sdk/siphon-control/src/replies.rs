//! Client replies turned into the Python values a verb resolves to.

use pyo3::prelude::*;
use siphon_control_client::sip::{Dialing, Ringback};

/// The dict `dial` resolves to. The bridge fields are added only for a bridge
/// dial, so a connecting dial's dict keeps the four keys it always had.
pub(crate) fn dialing_to_json(dialing: &Dialing) -> serde_json::Value {
    let mut value = serde_json::json!({
        "channel": dialing.channel,
        "targets": dialing.targets,
        "strategy": dialing.strategy,
        "timeout": dialing.timeout_secs,
    });
    if let (Some(on_answer), Some(fields)) = (&dialing.on_answer, value.as_object_mut()) {
        fields.insert("on_answer".into(), serde_json::json!(on_answer));
        fields.insert("group_id".into(), serde_json::json!(dialing.group_id));
        fields.insert(
            "total_timeout".into(),
            serde_json::json!(dialing.total_timeout_secs),
        );
        let ringback = match &dialing.ringback {
            Some(Ringback::Default) => serde_json::json!(true),
            Some(Ringback::Silent) => serde_json::json!(false),
            Some(Ringback::Tone(tone)) => serde_json::json!(tone),
            None => serde_json::Value::Null,
        };
        fields.insert("ringback".into(), ringback);
        // Only when the server named one, so an older server's reply keeps the
        // keys it always had.
        if let Some(offer) = dialing.offer {
            fields.insert("offer".into(), serde_json::json!(offer.as_str()));
        }
        fields.insert("branches".into(), serde_json::json!(dialing.branches));
    }
    value
}

/// `fax_receive` / `fax_send` (`send`): arm the fax and resolve to
/// `{"channel", "fax_id"}`. One body for both, outside the one `#[pymethods]`
/// block of `Call`.
pub(crate) fn fax_arm(
    py: Python<'_>,
    call: siphon_control_client::sip::Call,
    send: bool,
    options: siphon_control_client::FaxOptions,
) -> PyResult<Bound<'_, PyAny>> {
    pyo3_async_runtimes::tokio::future_into_py(py, async move {
        let armed = if send {
            call.fax_send(options).await
        } else {
            call.fax_receive(options).await
        };
        let fax = armed.map_err(crate::to_pyerr)?;
        let value = serde_json::json!({ "channel": fax.channel, "fax_id": fax.fax_id });
        crate::attach_if_running(|py| crate::json_to_py(py, &value))
            .unwrap_or_else(|| Err(crate::interpreter_gone()))
    })
}
