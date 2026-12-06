//! A [`DispatcherState`] for tests that drive the dispatcher's own send paths
//! and read back what went on the wire.
//!
//! Configured with no more than a B2BUA call needs: no script handlers unless the test passes a script, no media
//! engine, no charging. Its UDP egress is a channel the test reads, so a test
//! asserts on the bytes a peer would have been sent rather than on an
//! intermediate value.

use super::*;
use std::collections::HashMap;

/// A dispatcher under test and the receiving end of its UDP egress.
pub(super) struct TestDispatcher {
    pub(super) state: DispatcherState,
    pub(super) udp: flume::Receiver<OutboundMessage>,
}

/// A test's dispatcher, reached by a task that outlives the command that
/// started it — a bridge dial's coordinator — on the runtime the test runs on.
impl DispatcherHandle for TestDispatcher {
    fn state(&self) -> Option<&DispatcherState> {
        Some(&self.state)
    }

    fn runtime(&self) -> Option<tokio::runtime::Handle> {
        tokio::runtime::Handle::try_current().ok()
    }
}

/// Build a [`TestDispatcher`] bound to `192.0.2.1:5060`.
pub(super) fn test_dispatcher() -> TestDispatcher {
    test_dispatcher_with_script("")
}

/// [`test_dispatcher`] running `source` as its script, for a test that needs a
/// handler (`@b2bua.on_failure`, say) to run.
pub(super) fn test_dispatcher_with_script(source: &str) -> TestDispatcher {
    test_dispatcher_with_uac_mtu(source, None).0
}

/// [`test_dispatcher_with_script`] whose UAC sender has `listen.mtu` set to
/// `mtu`, with the receiving end of the TCP egress a request it moves off UDP
/// (RFC 3261 §18.1.1) is handed to.
pub(super) fn test_dispatcher_with_uac_mtu(
    source: &str,
    mtu: Option<u16>,
) -> (TestDispatcher, flume::Receiver<OutboundMessage>) {
    build(source, mtu, None)
}

/// [`test_dispatcher`] whose router has the in-process app lane, with its
/// receiving end: what siphon sends an app-client session.
pub(super) fn test_dispatcher_with_app_lane() -> (TestDispatcher, flume::Receiver<OutboundMessage>)
{
    let (app, lane) = flume::unbounded();
    (build("", None, Some(app)).0, lane)
}

fn build(
    source: &str,
    mtu: Option<u16>,
    app: Option<flume::Sender<OutboundMessage>>,
) -> (TestDispatcher, flume::Receiver<OutboundMessage>) {
    // The connection pool's TLS client config needs a process-wide provider.
    let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();

    let local_addr: SocketAddr = "192.0.2.1:5060".parse().expect("a literal address");
    let (udp_sender, udp) = flume::unbounded();
    let (tcp_sender, tcp) = flume::unbounded();
    let (stream_sender, _) = flume::unbounded();
    let outbound = Arc::new(OutboundRouter {
        udp: udp_sender.into(),
        udp_by_local: HashMap::new(),
        udp_dynamic: None,
        tcp: tcp_sender,
        tls: stream_sender.clone(),
        ws: stream_sender.clone(),
        wss: stream_sender.clone(),
        sctp: Some(stream_sender),
        app,
    });
    let timer_config = TimerConfig::default();
    let connection_pool = Arc::new(ConnectionPool::new(
        Arc::new(DashMap::new()),
        flume::unbounded().0,
        local_addr,
        None,
        None,
        None,
        crate::transport::pool::build_outbound_tls_config(
            None,
            crate::config::TlsMethod::default(),
        )
        .expect("an outbound TLS config"),
    ));
    // Shared with the UAC sender, as the server wires it.
    let identity = crate::config::IdentityHeaders::default().shared();
    let state = DispatcherState {
        engine: Arc::new(ScriptEngine::new_embedded(source).expect("the test script compiles")),
        outbound: Arc::clone(&outbound),
        local_domains: Arc::new(vec!["siphon.example.com".to_string()]),
        self_identity: Arc::new(crate::proxy::core::SelfIdentity::new()),
        local_addr,
        advertised_addrs: HashMap::new(),
        advertised_ports: HashMap::new(),
        listen_addrs: HashMap::new(),
        listener_registry: crate::transport::ListenerRegistry::from_entries(Vec::new()),
        mtu: None,
        identity: Arc::clone(&identity),
        auto_options: true,
        transaction_timeout: std::time::Duration::from_secs(34),
        call_actors: Arc::new(CallActorStore::new()),
        transaction_manager: Arc::new(TransactionManager::new(timer_config)),
        timer_wheel: Arc::new(DashMap::new()),
        b2bua_retransmits: Arc::new(crate::b2bua::retransmit::B2buaRetransmits::new(
            timer_config,
        )),
        session_store: Arc::new(ProxySessionStore::new()),
        dns_resolver: Arc::new(SipResolver::from_system().expect("a system resolver")),
        hep_sender: None,
        uac_sender: Arc::new(
            UacSender::new(
                outbound,
                local_addr,
                HashMap::new(),
                HashMap::new(),
                None,
                None,
                identity,
            )
            .with_over_mtu(Arc::clone(&connection_pool), mtu),
        ),
        rtpengine_set: None,
        rtpengine_sessions: None,
        rtpengine_profiles: None,
        control_inbound: None,
        dialog_state_config: crate::config::DialogStateConfig::default(),
        proxy_release: false,
        proxy_dialogs: Arc::new(crate::proxy::dialog_state::ProxyDialogStore::new()),
        session_timer_config: None,
        header_policy_registry: Arc::new(crate::b2bua::header_policy::builtin_presets()),
        default_header_policy: crate::b2bua::header_policy::default_preset(),
        default_refer_mode: crate::script::api::call::ReferMode::Terminate,
        accept_replaces: false,
        log_dial: false,
        default_max_call_duration_secs: None,
        // The production default, so a test that does not care about identity
        // still exercises the shape a deployment runs.
        assert_identity: true,
        admission: Arc::new(crate::admission::AdmissionController::unlimited()),
        refused_invites: Arc::new(crate::admission::refused::RefusedInvites::default()),
        stale_request_budget: super::stale_shed::STALE_REQUEST_BUDGET,
        gateway: None,
        registrant_manager: None,
        recording_manager: Arc::new(crate::siprec::RecordingManager::new("siphon", "test")),
        li_siprec_target: None,
        li_siprec_rtpengine_profile: None,
        srs_manager: None,
        ipsec_manager: None,
        ipsec_config: None,
        registrar_liveness: crate::config::RegistrarLivenessConfig::default(),
        liveness_last_seen: Arc::new(DashMap::new()),
        liveness_misses: Arc::new(DashMap::new()),
        connection_pool,
        stream_connections: StreamConnections::new(),
        nat_fix_contact: false,
        sdp_name: "siphon".to_string(),
        sdp_keep_session_name: false,
        sdp_strip_attributes: Vec::new(),
        call_event_receivers: Arc::new(DashMap::new()),
        reliable_provisionals: Arc::new(DashMap::new()),
        uas_2xx_retransmits: Arc::new(DashMap::new()),
        held_byes: Arc::new(DashMap::new()),
        pending_reinvite_acks: Arc::new(DashMap::new()),
        cancelled_invites: Arc::new(DashMap::new()),
        scripted_invites: Arc::new(DashMap::new()),
        inflight_invites: Arc::new(InflightInviteStore::default()),
        completed_invites: crate::dispatcher::completed_invite::CompletedInvites::default(),
        originate_groups: Arc::new(crate::dispatcher::b2bua::OriginateGroupStore::new()),
        dial_bridges: Arc::new(crate::dispatcher::b2bua::DialBridgeStore::new()),
        bridge_relays: Arc::new(crate::dispatcher::b2bua::BridgeRelayStore::new()),
        is_draining: Arc::new(DrainState::new()),
        rf_charger: None,
        rf_sessions: Arc::new(DashMap::new()),
        rf_pending_starts: Arc::new(DashMap::new()),
        ro_charger: None,
        ro_sessions: Arc::new(DashMap::new()),
        cdr_sessions: Arc::new(DashMap::new()),
        pending_inbound_refer: Arc::new(PendingInboundReferStore::default()),
        answered_refers: Arc::new(AnsweredReferStore::default()),
        answered_byes: Arc::new(AnsweredByeStore::default()),
        controller_refers: Arc::new(ControllerReferStore::default()),
        released_referrers: Arc::new(ReleasedReferrerStore::default()),
        peer_adoptions: Arc::new(PeerAdoptionStore::default()),
        deferred_referrer_bye: Arc::new(DeferredReferrerByeStore::default()),
        parse_error_log: Arc::new(ParseErrorLimiter::default()),
        li_manager: None,
    };
    (TestDispatcher { state, udp }, tcp)
}
