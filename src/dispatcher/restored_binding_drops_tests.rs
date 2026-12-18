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

const SERVICE_ROUTE: &str = "<sip:orig@192.0.2.20:6060;lr>";

/// A binding as a P-CSCF caches it (a flow token, the IMPI that registered
/// it) and as a restart drops it, with the AoR's Service-Route.
fn dropped_proxy_binding(
    aor: &str,
    host: &str,
    owned_elsewhere: bool,
    proxy: bool,
) -> crate::registrar::restore_eviction::EvictedBinding {
    let registrar = Registrar::default();
    registrar
        .save_full(
            aor,
            SipUri::new(host.to_string())
                .with_user("001010000000009".to_string())
                .with_port(6101),
            3600,
            1.0,
            format!("call-{host}"),
            1,
            Some(std::net::SocketAddr::new(
                host.parse().expect("an address"),
                6100,
            )),
            Some(crate::transport::Transport::Udp),
            None,
            None,
            vec![],
            crate::registrar::FlowCapture {
                client_transport: None,
                flow_token: proxy.then(|| "tok-restart".into()),
                inbound_local_addr: None,
                inbound_connection_id: None,
            },
            Vec::new(),
        )
        .expect("saved");
    let mut contact = registrar.lookup(aor).into_iter().next().expect("bound");
    contact.auth = crate::registrar::BindingAuth::new(
        Some("001010000000009@ims.example.com".to_string()),
        None,
    );
    crate::registrar::restore_eviction::EvictedBinding {
        aor: aor.to_string(),
        contact,
        owned_elsewhere,
        service_routes: vec![SERVICE_ROUTE.to_string()],
    }
}

/// The REGISTERs the dispatcher sent, as text, within a short wait.
async fn registers_sent(udp: &flume::Receiver<crate::transport::OutboundMessage>) -> Vec<String> {
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    udp.try_iter()
        .map(|message| String::from_utf8_lossy(&message.data).into_owned())
        .filter(|text| text.starts_with("REGISTER "))
        .collect()
}

/// A restart dropped a binding this P-CSCF accepted: the UE's access is
/// gone with its security associations, so the registration of record at
/// the S-CSCF is ended too (TS 24.229 clause 5.2.8), over the Service-Route
/// the AoR had, as liveness does for a binding it gives up on. Before, the
/// S-CSCF kept it until it expired, which with long registrations is days.
#[tokio::test]
async fn a_dropped_binding_of_this_node_is_de_registered_at_the_s_cscf() {
    let dispatcher = super::test_dispatcher::test_dispatcher_with_script(concat!(
        "import _siphon_registry\n",
        "SEEN = []\n",
        "def dropped(aor, contact, owned_elsewhere):\n",
        "    SEEN.append(aor)\n",
        "_siphon_registry.register('ipsec.on_restored_binding_dropped', None, dropped, False)\n",
    ));
    let udp = dispatcher.udp.clone();
    let state = Arc::new(dispatcher.state);
    let aor = "sip:001010000000009@ims.example.com";

    super::restored_binding_drops::deliver(
        Arc::clone(&state),
        vec![dropped_proxy_binding(aor, "198.51.100.9", false, true)],
    )
    .await;

    let sent = registers_sent(&udp).await;
    assert_eq!(sent.len(), 1, "{sent:?}");
    let register = &sent[0];
    assert!(
        register.starts_with("REGISTER sip:ims.example.com SIP/2.0\r\n"),
        "{register}"
    );
    assert!(register.contains("Expires: 0\r\n"), "{register}");
    assert!(
        register.contains("Contact: <sip:001010000000009@198.51.100.9:6101>;expires=0"),
        "{register}"
    );
    assert!(
        register.contains(&format!("Route: {SERVICE_ROUTE}")),
        "{register}"
    );
    assert!(
        register.contains("username=\"001010000000009@ims.example.com\""),
        "{register}"
    );
    assert!(
        register.contains("integrity-protected=\"yes\""),
        "{register}"
    );
    assert_eq!(seen(&state), vec![aor], "the script still hears of it");
}

/// Without a script handler the de-REGISTER still goes: it is the
/// registrar's own consequence of the drop, not the script's.
#[tokio::test]
async fn the_de_registration_does_not_wait_for_a_handler() {
    let dispatcher = super::test_dispatcher::test_dispatcher_with_script("SEEN = []\n");
    let udp = dispatcher.udp.clone();
    let state = Arc::new(dispatcher.state);

    super::restored_binding_drops::deliver(
        Arc::clone(&state),
        vec![dropped_proxy_binding(
            "sip:001010000000010@ims.example.com",
            "198.51.100.10",
            false,
            true,
        )],
    )
    .await;

    assert_eq!(registers_sent(&udp).await.len(), 1);
}

/// A binding another instance accepted is that instance's to end (it still
/// serves the UE); a binding that is no P-CSCF cache binding has no
/// registrar upstream; under `local_only` nothing goes upstream at all.
#[tokio::test]
async fn nothing_goes_upstream_for_another_instance_a_registrar_binding_or_local_only() {
    for (owned_elsewhere, proxy, mode) in [
        (true, true, crate::config::LivenessDeregMode::NetworkDereg),
        (false, false, crate::config::LivenessDeregMode::NetworkDereg),
        (false, true, crate::config::LivenessDeregMode::LocalOnly),
    ] {
        let mut dispatcher = super::test_dispatcher::test_dispatcher_with_script("SEEN = []\n");
        dispatcher.state.registrar_liveness.dereg_mode = mode;
        let udp = dispatcher.udp.clone();
        let state = Arc::new(dispatcher.state);

        super::restored_binding_drops::deliver(
            Arc::clone(&state),
            vec![dropped_proxy_binding(
                "sip:001010000000011@ims.example.com",
                "198.51.100.11",
                owned_elsewhere,
                proxy,
            )],
        )
        .await;

        assert!(
            registers_sent(&udp).await.is_empty(),
            "owned_elsewhere={owned_elsewhere} proxy={proxy} mode={mode:?}"
        );
    }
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
