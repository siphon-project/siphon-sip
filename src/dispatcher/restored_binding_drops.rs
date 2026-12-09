//! The bindings a restart dropped for want of their security associations
//! ([`crate::ipsec::IpsecManager::drop_restored_bindings_without_sa`]), handed
//! to the script's `@ipsec.on_restored_binding_dropped`.
//!
//! The drop runs before the script engine exists, so its own de-registration
//! events reach no handler; this hands the list over once the dispatcher (and
//! so the script) is up. A P-CSCF uses it to start P-CSCF restoration
//! (TS 23.380 clause 5) for each UE at once, instead of each UE staying
//! unreachable for terminating requests until its next refresh.

use std::sync::Arc;

use pyo3::types::PyAnyMethods;

use tracing::{error, info};

use super::state::run_event_handler;
use super::DispatcherState;
use crate::registrar::restore_eviction::EvictedBinding;
use crate::script::engine::HandlerKind;

/// Take what the process-wide IPsec manager dropped at startup and hand it to
/// the script, in the background. Nothing happens without IPsec, without a
/// dropped binding, or without a handler (the drop itself is logged at WARN
/// either way).
pub(super) fn spawn(state: &Arc<DispatcherState>) {
    let Some(manager) = crate::ipsec::global_manager() else {
        return;
    };
    let bindings = manager.take_dropped_at_startup();
    if bindings.is_empty() {
        return;
    }
    tokio::spawn(deliver(Arc::clone(state), bindings));
}

/// Hand `bindings` to every `@ipsec.on_restored_binding_dropped` handler, one
/// call per binding: `handler(aor, contact, owned_elsewhere)`.
pub(super) async fn deliver(state: Arc<DispatcherState>, bindings: Vec<EvictedBinding>) {
    if state
        .engine
        .state()
        .handlers_for(&HandlerKind::IpsecOnRestoredBindingDropped)
        .is_empty()
    {
        info!(
            dropped = bindings.len(),
            "IPsec: no @ipsec.on_restored_binding_dropped handler; the dropped UEs \
             re-register at their next refresh"
        );
        return;
    }
    run_event_handler("ipsec.on_restored_binding_dropped", move || {
        let engine_state = state.engine.state();
        let handlers = engine_state.handlers_for(&HandlerKind::IpsecOnRestoredBindingDropped);
        pyo3::Python::attach(|python| {
            for binding in &bindings {
                let contact = match pyo3::Py::new(
                    python,
                    crate::script::api::registrar::PyContact::from_rust_contact(&binding.contact),
                ) {
                    Ok(contact) => contact,
                    Err(error) => {
                        error!(aor = %binding.aor.escape_debug(), "PyContact creation failed: {error}");
                        continue;
                    }
                };
                for handler in handlers.iter() {
                    let callable = handler.callable.bind(python);
                    match callable.call1((binding.aor.as_str(), contact.bind(python), binding.owned_elsewhere)) {
                        Ok(returned) => {
                            if handler.is_async {
                                if let Err(error) = crate::script::inline_dispatch::run_coroutine(python, &returned) {
                                    error!(
                                        error = %crate::script::error_report::describe(python, &error),
                                        "async ipsec.on_restored_binding_dropped handler error"
                                    );
                                }
                            }
                        }
                        Err(error) => {
                            error!(
                                error = %crate::script::error_report::describe(python, &error),
                                "ipsec.on_restored_binding_dropped handler failed"
                            );
                        }
                    }
                }
            }
        });
    })
    .await;
}
