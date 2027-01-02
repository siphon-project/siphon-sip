//! The media engine's fax events, to the siphon-side fax record, the control
//! rail and the script's `@rtpengine.on_fax` handlers.
//!
//! The engine names the call by its engine call-id and the armed party's tag.
//! A fax siphon armed is known by its `fax_id`, with the SIP Call-ID of the
//! channel it was armed for; a tone on a leg nothing armed yet (`fax_detected`)
//! is mapped to its party the way every per-party event is.

use super::*;
use crate::rtpengine::fax::FaxEvent;
use crate::rtpengine::CallScope;

/// The SIP Call-ID the fax event is about, updating the fax record on the way
/// (a fax that ended leaves it here).
fn fax_channel(state: &DispatcherState, event: &FaxEvent) -> Option<String> {
    crate::rtpengine::fax::apply_event(event)
        .or_else(|| engine_event_channel(state, &event.call_id, &event.from_tag))
        .or_else(|| event.sip_call_id.clone())
}

pub(super) async fn on_fax(
    state: &Arc<DispatcherState>,
    event: FaxEvent,
    scope: Option<CallScope>,
) {
    tracing::debug!(
        call_id = %event.call_id,
        from_tag = %event.from_tag,
        fax_id = ?event.fax_id,
        event = event.kind.control_name(),
        "media engine reported a fax event"
    );
    let Some(sip_call_id) = fax_channel(state, &event) else {
        tracing::debug!(
            call_id = %event.call_id,
            from_tag = %event.from_tag,
            "a fax event on an engine call whose tag names no single party, dropped"
        );
        return;
    };
    // A scoped leg is a proxy's, which has no channel on the control rail.
    if scope.is_none() {
        crate::control::notify_channel_event(
            &sip_call_id,
            event.kind.control_name(),
            event.payload(),
        );
    }
    let engine = Arc::clone(&state.engine);
    if engine.state().fax_handlers(&sip_call_id).is_empty() {
        return;
    }
    run_event_handler("rtpengine.on_fax", move || {
        let engine_state = engine.state();
        let handlers = engine_state.fax_handlers(&sip_call_id);
        // Python's own parser hands a handler the engine's JSON as sent (keys
        // untouched, numbers as numbers); a fax event is too rare for the
        // round trip through text to matter.
        let payload = event.payload().to_string();
        pyo3::Python::attach(|python| {
            let details = match python
                .import("json")
                .and_then(|json| json.call_method1("loads", (payload.as_str(),)))
            {
                Ok(details) => details.unbind(),
                Err(error) => {
                    tracing::error!(
                        error = %crate::script::error_report::describe(python, &error),
                        "rtpengine.on_fax: the event's details could not be handed to Python"
                    );
                    return;
                }
            };
            for handler in handlers {
                let callable = handler.callable.bind(python);
                let arguments = (
                    sip_call_id.as_str(),
                    event.kind.script_name(),
                    details.clone_ref(python),
                );
                match callable.call1(arguments) {
                    Ok(returned) => {
                        if handler.is_async {
                            if let Err(error) = run_coroutine(python, &returned) {
                                tracing::error!(
                                    error = %crate::script::error_report::describe(python, &error),
                                    "async rtpengine.on_fax handler error"
                                );
                            }
                        }
                    }
                    Err(error) => {
                        tracing::error!(
                            error = %crate::script::error_report::describe(python, &error),
                            "rtpengine.on_fax handler failed"
                        );
                    }
                }
            }
        });
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rtpengine::events::RtpEngineEvent;
    use crate::rtpengine::fax::{FaxDirection, FaxEventKind, FaxRecord, T38Policy};

    const SCRIPT: &str = concat!(
        "import _siphon_registry\n",
        "SEEN = []\n",
        "def fax(call_id, event, details):\n",
        "    SEEN.append(f\"{call_id} {event} {details.get('fax_id')} {details.get('transport')}\")\n",
        "def other(call_id, event, details):\n",
        "    SEEN.append(f'other {call_id}')\n",
        "_siphon_registry.register('rtpengine.on_fax', None, fax, False,\n",
        "    {'call_id': None, 'from_tag': None})\n",
        "_siphon_registry.register('rtpengine.on_fax', None, other, False,\n",
        "    {'call_id': 'another-call@example.com', 'from_tag': None})\n",
    );

    fn event(kind: FaxEventKind, fax_id: &str, details: serde_json::Value) -> FaxEvent {
        FaxEvent {
            call_id: format!("engine-{fax_id}"),
            from_tag: "tag-1".to_string(),
            kind,
            fax_id: Some(fax_id.to_string()),
            sip_call_id: None,
            details,
        }
    }

    fn armed(fax_id: &str, sip_call_id: &str) {
        crate::rtpengine::fax::record_armed(FaxRecord {
            fax_id: fax_id.to_string(),
            engine_call_id: format!("engine-{fax_id}"),
            from_tag: "tag-1".to_string(),
            sip_call_id: sip_call_id.to_string(),
            direction: FaxDirection::Receive,
            t38: T38Policy::Prefer,
            transport: None,
            pages: 0,
            owner: 0,
        });
    }

    async fn seen(state: &DispatcherState, count: usize) -> Vec<String> {
        for _ in 0..200 {
            let recorded = {
                let engine_state = state.engine.state();
                let handlers = engine_state.fax_handlers("any");
                let handler = handlers.first().expect("the script registered on_fax");
                pyo3::Python::attach(|python| {
                    handler
                        .callable
                        .bind(python)
                        .getattr("__globals__")
                        .and_then(|globals| globals.get_item("SEEN"))
                        .and_then(|seen| seen.extract::<Vec<String>>())
                        .expect("SEEN is a list of str")
                })
            };
            if recorded.len() >= count {
                return recorded;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("the handlers did not run");
    }

    /// An armed fax's events reach the channel it was armed for and the
    /// script's handlers, whatever engine call they name, and the last one
    /// leaves no record behind.
    #[tokio::test]
    async fn an_armed_fax_reports_on_its_channel_until_it_ends() {
        let state =
            Arc::new(super::super::test_dispatcher::test_dispatcher_with_script(SCRIPT).state);
        let (events, receiver) = tokio::sync::mpsc::channel(8);
        spawn_rtpengine_events(&state, receiver);
        let sip_call_id = "fax-events-armed@198.51.100.7";
        armed("fax-events-1", sip_call_id);
        crate::control::channel_event_capture::watch(sip_call_id);

        for fax_event in [
            event(
                FaxEventKind::TransportChanged,
                "fax-events-1",
                serde_json::json!({"transport": "t38"}),
            ),
            event(
                FaxEventKind::Completed,
                "fax-events-1",
                serde_json::json!({"pages": [], "transport": "t38"}),
            ),
        ] {
            events
                .send(RtpEngineEvent::Fax(fax_event))
                .await
                .expect("the event loop is running");
        }

        assert_eq!(
            seen(&state, 2).await,
            vec![
                format!("{sip_call_id} transport_changed fax-events-1 t38"),
                format!("{sip_call_id} completed fax-events-1 t38"),
            ],
            "the filtered handler for another call never ran"
        );
        let published = crate::control::channel_event_capture::take(sip_call_id);
        let names: Vec<&str> = published.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["FaxTransportChanged", "FaxCompleted"]);
        assert_eq!(published[0].1["fax_id"], "fax-events-1");
        assert_eq!(published[0].1["transport"], "t38");
        assert!(crate::rtpengine::fax::armed_on(sip_call_id).is_none());
    }
}
