//! The bindings a restart dropped for want of their security associations,
//! handed to the script's `@ipsec.on_restored_binding_dropped`.

use std::sync::Arc;

use crate::registrar::Registrar;
use crate::sip::uri::SipUri;

fn evicted(
    registrar: &Registrar,
    aor: &str,
    user: &str,
    host: &str,
) -> crate::registrar::restore_eviction::EvictedBinding {
    registrar
        .save_with_source(
            aor,
            SipUri::new(host.to_string()).with_user(user.to_string()),
            3600,
            1.0,
            format!("call-{user}"),
            1,
            Some(std::net::SocketAddr::new(
                host.parse().expect("an address"),
                6100,
            )),
            Some(crate::transport::Transport::Udp),
        )
        .expect("saved");
    let mut dropped =
        registrar.evict_restored(|contact| *contact.call_id == *format!("call-{user}"));
    assert_eq!(dropped.len(), 1);
    dropped.remove(0)
}

fn seen(state: &crate::dispatcher::DispatcherState) -> Vec<String> {
    use pyo3::types::PyAnyMethods;
    let engine_state = state.engine.state();
    let handlers = engine_state
        .handlers_for(&crate::script::engine::HandlerKind::IpsecOnRestoredBindingDropped);
    let handler = handlers.first().expect("the script registered the handler");
    pyo3::Python::attach(|python| {
        handler
            .callable
            .bind(python)
            .getattr("__globals__")
            .and_then(|globals| globals.get_item("SEEN"))
            .and_then(|seen| seen.extract::<Vec<String>>())
            .expect("SEEN is a list of str")
    })
}

#[tokio::test]
async fn every_dropped_binding_reaches_the_handler() {
    let dispatcher = super::test_dispatcher::test_dispatcher_with_script(concat!(
        "import _siphon_registry\n",
        "SEEN = []\n",
        "def dropped(aor, contact, owned_elsewhere):\n",
        "    SEEN.append(f\"{aor} {contact.uri} {contact.received} {owned_elsewhere}\")\n",
        "_siphon_registry.register('ipsec.on_restored_binding_dropped', None, dropped, False)\n",
    ));
    let state = Arc::new(dispatcher.state);
    let registrar = Registrar::default();
    let bindings = vec![
        evicted(
            &registrar,
            "sip:001010000000001@ims.example.com",
            "001010000000001",
            "198.51.100.1",
        ),
        evicted(
            &registrar,
            "sip:001010000000002@ims.example.com",
            "001010000000002",
            "198.51.100.2",
        ),
    ];

    super::restored_binding_drops::deliver(Arc::clone(&state), bindings).await;

    assert_eq!(
        seen(&state),
        vec![
            "sip:001010000000001@ims.example.com sip:001010000000001@198.51.100.1 sip:198.51.100.1:6100;transport=udp False",
            "sip:001010000000002@ims.example.com sip:001010000000002@198.51.100.2 sip:198.51.100.2:6100;transport=udp False",
        ]
    );
}

#[tokio::test]
async fn an_async_handler_is_run_to_its_end() {
    let dispatcher = super::test_dispatcher::test_dispatcher_with_script(concat!(
        "import _siphon_registry\n",
        "SEEN = []\n",
        "async def dropped(aor, contact, owned_elsewhere):\n",
        "    SEEN.append(aor)\n",
        "_siphon_registry.register('ipsec.on_restored_binding_dropped', None, dropped, True)\n",
    ));
    let state = Arc::new(dispatcher.state);
    let registrar = Registrar::default();
    let bindings = vec![evicted(
        &registrar,
        "sip:001010000000003@ims.example.com",
        "001010000000003",
        "198.51.100.3",
    )];

    super::restored_binding_drops::deliver(Arc::clone(&state), bindings).await;

    assert_eq!(seen(&state), vec!["sip:001010000000003@ims.example.com"]);
}

/// The decorator files the handler under the kind the delivery reads, and
/// tells a coroutine function from a plain one.
#[tokio::test]
async fn the_decorator_registers_the_handler_kind() {
    use pyo3::types::PyAnyMethods;
    let _dispatcher = super::test_dispatcher::test_dispatcher_with_script("SEEN = []\n");
    // The registry is one global list that every script compile clears.
    let _registry = crate::script::engine::REGISTRY_COMPILE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    pyo3::Python::attach(|python| {
        let namespace = pyo3::types::PyDict::new(python);
        python
            .run(
                c"def plain(aor, contact, owned_elsewhere):\n    pass\nasync def coroutine(aor, contact, owned_elsewhere):\n    pass\n",
                Some(&namespace),
                None,
            )
            .expect("defined");
        let registry = python.import("_siphon_registry").expect("the registry");
        registry.call_method0("clear").expect("cleared");
        let ipsec = python.get_type::<crate::script::api::ipsec::PyIpsec>();
        for name in ["plain", "coroutine"] {
            let handler = namespace.get_item(name).expect("defined");
            ipsec
                .call_method1("on_restored_binding_dropped", (handler,))
                .expect("registered");
        }
        let entries: Vec<(String, bool)> = registry
            .call_method0("entries")
            .expect("entries")
            .extract::<Vec<(
                String,
                pyo3::Py<pyo3::PyAny>,
                pyo3::Py<pyo3::PyAny>,
                bool,
                pyo3::Py<pyo3::PyAny>,
            )>>()
            .expect("tuples")
            .into_iter()
            .map(|(kind, _, _, is_async, _)| (kind, is_async))
            .collect();
        registry.call_method0("clear").expect("cleared");
        assert_eq!(
            entries,
            vec![
                ("ipsec.on_restored_binding_dropped".to_string(), false),
                ("ipsec.on_restored_binding_dropped".to_string(), true),
            ]
        );
    });
}
