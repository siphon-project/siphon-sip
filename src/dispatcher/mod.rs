//! Core request dispatcher — glue between transport and script engine.
//!
//! Receives raw SIP bytes from the transport layer, parses them, invokes
//! Python script handlers, and sends responses back through the transport.
//! Implements stateless proxy relay with Via-based response routing.

use std::borrow::Cow;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};

use bytes::Bytes;
use dashmap::DashMap;
use pyo3::prelude::*;
use tracing::{debug, error, info, trace, warn};

use crate::b2bua::actor::{
    CallActorStore, CallEvent, CallState, Leg, LegActor, TransportInfo as LegTransport,
};
use crate::config::Config;
use crate::dns::SipResolver;
use crate::hep::HepSender;
use crate::proxy::core;
use crate::proxy::session::{ClientBranch, ProxySession, ProxySessionStore};
use crate::registrar::{Registrar, RegistrarConfig};
use crate::script::api::auth::PyAuth;
use crate::script::api::call::{CallAction, PyByeInitiator, PyCall};
use crate::script::api::log::PyLogNamespace;
use crate::script::api::registrar::PyRegistrar;
use crate::script::api::reply::PyReply;
use crate::script::api::request::{LocalDomains, PyRequest, RequestAction};
use crate::script::engine::{run_coroutine, HandlerKind, ScriptEngine};
use crate::sip::builder::SipMessageBuilder;
use crate::sip::headers::via::Via;
use crate::sip::headers::SipHeaders;
use crate::sip::message::{Method, RequestLine, SipMessage, StartLine, StatusLine, Version};
use crate::sip::parser::{parse_sip_message_bytes, parse_uri_standalone};
use crate::sip::uri::SipUri;
use crate::sip::uri::{format_sip_host, split_host_port, strip_ipv6_brackets};
use crate::transaction::key::TransactionKey;
use crate::transaction::state::{Action, IctEvent, IstEvent, NictEvent, NistEvent, TimerName};
use crate::transaction::timer::TimerConfig;
use crate::transaction::{ClientEvent, ServerEvent, TransactionManager};
use crate::transport::pool::ConnectionPool;
use crate::transport::{
    ConnectionId, InboundMessage, OutboundMessage, OutboundRouter, StreamConnections, Transport,
};
use crate::uac::UacSender;

// Leaf helpers extracted from this file. Private modules: the split must not
// add public paths. `init_rtpengine` and `spawn_rtpengine_health_check` are
// re-exported because `server.rs` and the Python bindings reach them as
// `siphon::dispatcher::…`.
pub(crate) mod b2bua;
mod cancel_ack;
mod cdr;
mod charging;
mod completed_invite;
mod conference_events;
#[cfg(test)]
mod egress_refusal_tests;
mod engine_channel_events;
mod failure;
mod fax_events;
#[cfg(test)]
mod fax_t38_tests;
#[cfg(test)]
mod flow_over_mtu_tests;
mod gateway_egress;
mod identity;
mod in_dialog;
mod inbound;
mod inbound_filter;
mod inflight_invite;
mod intercept;
#[cfg(test)]
mod ipsec_dereg_tests;
mod ipsec_lifecycle;
#[cfg(test)]
mod ipsec_lifecycle_tests;
#[cfg(test)]
mod ipsec_request_flow_tests;
#[cfg(test)]
mod ipsec_response_flow_tests;
mod late_answer;
mod liveness;
#[cfg(test)]
mod liveness_network_dereg_tests;
#[cfg(test)]
mod liveness_ownership_tests;
mod media_init;
mod proxy_dialog_state;
mod proxy_release;
mod registrant;
mod registration_events;
mod relay;
mod relay_upstream;
mod request;
mod request_script;
mod response;
mod response_builder;
mod restored_binding_drops;
#[cfg(test)]
mod restored_binding_drops_tests;
mod rtpengine_events;
mod sanitize;
mod send;
pub(crate) mod srs;
mod stale_shed;
mod state;
mod sweep;
mod target;
mod tasks;
mod timers;
mod uac_transactions;
#[cfg(test)]
mod unprotected_response_tests;
mod ws_split_events;
pub(crate) mod x2_outbound;
mod x3_delivery;

#[cfg(test)]
mod a_leg_reliable_provisional_tests;
#[cfg(test)]
mod admission_tests;
#[cfg(test)]
mod adopt_replaced_tests;
#[cfg(test)]
mod advertised_port_tests;
#[cfg(test)]
mod answer_after_preview_tests;
#[cfg(test)]
mod app_bridge_order_tests;
#[cfg(test)]
mod app_call_bridge_tests;
#[cfg(test)]
mod app_client_control_tests;
#[cfg(test)]
mod app_client_wake_tests;
#[cfg(test)]
mod app_transport_send_tests;
#[cfg(test)]
mod async_request_handler_tests;
#[cfg(test)]
mod b2bua_bye_retransmission_tests;
#[cfg(test)]
mod b2bua_conclude_once_tests;
#[cfg(test)]
mod b2bua_invite_filter_tests;
#[cfg(test)]
mod b2bua_invite_retransmission_tests;
#[cfg(test)]
mod b2bua_provisional_after_final_tests;
#[cfg(test)]
mod b_leg_2xx_ack_tests;
#[cfg(test)]
mod b_leg_asserted_identity_tests;
#[cfg(test)]
mod b_leg_capability_tests;
#[cfg(test)]
mod b_leg_challenge_race_tests;
#[cfg(test)]
mod b_leg_non_sip_target_tests;
#[cfg(test)]
mod b_leg_position_tests;
#[cfg(test)]
mod b_leg_request_uri_tests;
#[cfg(test)]
mod b_leg_route_entry_tests;
#[cfg(test)]
mod bad_extension_tests;
#[cfg(test)]
mod bridge_glare_tests;
#[cfg(test)]
mod bridged_pair_media_events_tests;
#[cfg(test)]
mod cancel_awaits_provisional_tests;
#[cfg(test)]
mod carrier_attribution_tests;
#[cfg(test)]
mod charging_role_of_node_tests;
#[cfg(test)]
mod conference_roster_tests;
#[cfg(test)]
mod config_reload_security_tests;
#[cfg(test)]
mod config_reload_tests;
#[cfg(test)]
mod control_adopt_peer_tests;
#[cfg(test)]
mod control_bridge_elsewhere_tests;
#[cfg(test)]
mod control_bridge_ingress_tests;
#[cfg(test)]
mod control_bridge_join_tests;
#[cfg(test)]
mod control_bridge_media_tests;
#[cfg(test)]
mod control_bridge_relay_tests;
#[cfg(test)]
mod control_bridge_webrtc_reanchor_tests;
#[cfg(test)]
mod control_caller_contact_host_tests;
#[cfg(test)]
mod control_caller_contact_user_tests;
#[cfg(test)]
mod control_cancel_dial_tests;
#[cfg(test)]
mod control_contact_user_tests;
#[cfg(test)]
mod control_dial_branch_events_tests;
#[cfg(test)]
mod control_dial_bridge_args_tests;
#[cfg(test)]
mod control_dial_bridge_fallback_tests;
#[cfg(test)]
mod control_dial_bridge_fast_answer_tests;
#[cfg(test)]
mod control_dial_bridge_from_host_tests;
#[cfg(test)]
mod control_dial_bridge_hunt_progress_tests;
#[cfg(test)]
mod control_dial_bridge_offer_tests;
#[cfg(test)]
mod control_dial_bridge_tests;
#[cfg(test)]
mod control_dial_contact_host_tests;
#[cfg(test)]
mod control_dial_delayed_offer_tests;
#[cfg(test)]
mod control_dial_identity_tests;
#[cfg(test)]
mod control_dial_reroute_after_progress_tests;
#[cfg(test)]
mod control_dial_route_tests;
#[cfg(test)]
mod control_dial_rpid_tests;
#[cfg(test)]
mod control_dial_to_tests;
#[cfg(test)]
mod control_drop_tests;
#[cfg(test)]
mod control_inbound_cancel_tests;
#[cfg(test)]
mod control_originate_aor_tests;
#[cfg(test)]
mod control_originate_engine_offer_tests;
#[cfg(test)]
mod control_originate_tests;
#[cfg(test)]
mod control_rebridge_tests;
#[cfg(test)]
mod control_refer_controller_tests;
#[cfg(test)]
mod control_unbridge_reoffer_tests;
#[cfg(test)]
mod delayed_offer_ack_tests;
#[cfg(test)]
mod delayed_offer_answer_tests;
#[cfg(test)]
mod delayed_offer_ingress_tests;
#[cfg(test)]
mod delayed_offer_race_tests;
#[cfg(test)]
mod dial_bridge_test_harness;
#[cfg(test)]
mod dialog_state_events_tests;
#[cfg(test)]
mod dialog_state_transfer_tests;
#[cfg(test)]
mod direct_request_handler_tests;
#[cfg(test)]
mod early_dial_tests;
#[cfg(test)]
mod early_dialog_route_set_tests;
#[cfg(test)]
mod early_update_answer_tests;
#[cfg(test)]
mod early_update_bridge_tests;
#[cfg(test)]
mod early_update_tests;
#[cfg(test)]
mod failed_leg_capture_tests;
#[cfg(test)]
mod failure_response_tests;
#[cfg(test)]
mod fork_cancel_reason_tests;
#[cfg(test)]
mod gateway_allow_methods_tests;
#[cfg(test)]
mod gateway_call_listener_tests;
#[cfg(test)]
mod gateway_credentials_by_route_tests;
#[cfg(test)]
mod gateway_group_dial_tests;
#[cfg(test)]
mod gateway_proxy_listener_tests;
#[cfg(test)]
mod gateway_shared_host_tests;
#[cfg(test)]
mod handover_no_controller_tests;
#[cfg(test)]
mod held_bye_tests;
#[cfg(test)]
mod hunt_path_tests;
#[cfg(test)]
mod in_dialog_auth_tests;
#[cfg(test)]
mod inbound_drop_tests;
#[cfg(test)]
mod inflight_invite_tests;
#[cfg(test)]
mod info_package_flow_tests;
#[cfg(test)]
mod invite_response_path_tests;
#[cfg(test)]
mod late_provisional_tests;
#[cfg(test)]
mod lcr_number_policy_tests;
#[cfg(test)]
mod lcr_ring_timeout_tests;
#[cfg(test)]
mod lcr_route_bookkeeping_tests;
#[cfg(test)]
mod leg_credentials_tests;
#[cfg(test)]
mod li_conference_tests;
#[cfg(test)]
mod li_mid_call_relay_tests;
#[cfg(test)]
mod li_mid_call_tests;
#[cfg(test)]
mod li_multi_delivery_tests;
#[cfg(test)]
mod li_outbound_tests;
#[cfg(test)]
mod li_session_tests;
#[cfg(test)]
mod li_ws_takeover_tests;
#[cfg(test)]
mod listener_identity_tests;
#[cfg(test)]
mod local_answer_contact_tests;
#[cfg(test)]
mod media_flags_tests;
#[cfg(test)]
mod media_started_event_tests;
#[cfg(test)]
mod media_summary_bridge_tests;
#[cfg(test)]
mod media_summary_event_tests;
#[cfg(test)]
mod notify_headers_tests;
#[cfg(test)]
mod on_provisional_tests;
#[cfg(test)]
mod originate_ack_retransmit_tests;
#[cfg(test)]
mod originate_auth_tests;
#[cfg(test)]
mod originate_engine_offer_tests;
#[cfg(test)]
mod originate_group_tests;
#[cfg(test)]
mod originate_media_source_tests;
#[cfg(test)]
mod originate_only_in_dialog_tests;
#[cfg(test)]
mod originate_progress_tests;
#[cfg(test)]
mod originate_route_tests;
#[cfg(test)]
mod originate_test_harness;
#[cfg(test)]
mod originate_tests;
#[cfg(test)]
mod originated_cancel_awaits_provisional_tests;
#[cfg(test)]
mod originated_reoffer_tests;
#[cfg(test)]
mod originated_terminate_tests;
#[cfg(test)]
mod own_process_test;
#[cfg(test)]
mod pcap_spool_paths_tests;
#[cfg(test)]
mod prack_offer_answer_tests;
#[cfg(test)]
mod provisional_presentation_tests;
#[cfg(test)]
mod proxy_2xx_retransmission_tests;
#[cfg(test)]
mod proxy_ack_egress_tests;
#[cfg(test)]
mod proxy_branch_final_tests;
#[cfg(test)]
mod proxy_cancel_awaits_provisional_tests;
#[cfg(test)]
mod proxy_cancel_upstream_tests;
#[cfg(test)]
mod proxy_cancel_while_scripted_tests;
#[cfg(test)]
mod proxy_cancel_wire_tests;
#[cfg(test)]
mod proxy_dialog_state_tests;
#[cfg(test)]
mod proxy_failure_reply_tests;
#[cfg(test)]
mod proxy_first_target_tests;
#[cfg(test)]
mod proxy_flow_ack_tests;
#[cfg(test)]
mod proxy_generated_locally_tests;
#[cfg(test)]
mod proxy_late_answer_tests;
#[cfg(test)]
mod proxy_no_response_tests;
#[cfg(test)]
mod proxy_non_invite_timeout_tests;
#[cfg(test)]
mod proxy_protocol_tests;
#[cfg(test)]
mod proxy_provisional_after_final_tests;
#[cfg(test)]
mod proxy_release_tests;
#[cfg(test)]
mod proxy_reply_filter_tests;
#[cfg(test)]
mod proxy_stateless_2xx_tests;
#[cfg(test)]
mod proxy_timer_c_tests;
#[cfg(test)]
mod public_api_surface;
#[cfg(test)]
mod reanchor_answer_tests;
#[cfg(test)]
mod receiver_formats_bridge_tests;
#[cfg(test)]
mod receiver_formats_site_tests;
#[cfg(test)]
mod recording_finished_event_tests;
#[cfg(test)]
mod recording_source_removed_tests;
#[cfg(test)]
mod refer_answer_tests;
#[cfg(test)]
mod refresh_codec_change_tests;
#[cfg(test)]
mod refresh_glare_tests;
#[cfg(test)]
mod refresh_retransmit_tests;
#[cfg(test)]
mod register_exchange_tests;
#[cfg(test)]
mod relay_connection_hold_tests;
#[cfg(test)]
mod relay_strip_tests;
#[cfg(test)]
mod relayed_cancel_awaits_provisional_tests;
#[cfg(test)]
mod relayed_identity_tests;
#[cfg(test)]
mod reoffer_hook_tests;
#[cfg(test)]
mod reoffer_ingress_tests;
#[cfg(test)]
mod replacement_fork_tests;
#[cfg(test)]
mod replacement_prack_tests;
#[cfg(test)]
mod reply_script_header_tests;
#[cfg(test)]
mod reply_wire_tests;
#[cfg(test)]
mod retransmit_capture_tests;
#[cfg(test)]
mod rf_reinvite_tests;
#[cfg(test)]
mod rf_unsuccessful_attempt_tests;
#[cfg(test)]
mod ro_orphan_backstop_tests;
#[cfg(test)]
mod scoped_media_event_tests;
#[cfg(test)]
mod script_header_precedence_tests;
#[cfg(test)]
mod script_info_far_leg_tests;
#[cfg(test)]
mod script_info_tests;
#[cfg(test)]
mod script_refer_tests;
#[cfg(test)]
mod script_reoffer_body_tests;
#[cfg(test)]
mod sdp_origin_continuity_tests;
#[cfg(test)]
mod sdp_strip_tests;
#[cfg(test)]
mod seat_reoffer_tests;
#[cfg(test)]
mod sec_agree_tests;
#[cfg(test)]
mod send_order_hook;
#[cfg(test)]
mod session_modification_refresh_tests;
#[cfg(test)]
mod session_modification_tests;
#[cfg(test)]
mod session_refresh_tests;
#[cfg(test)]
mod session_timer_legs_tests;
#[cfg(test)]
mod session_timer_min_se_tests;
#[cfg(test)]
mod session_timer_tests;
#[cfg(test)]
mod shutdown_teardown_tests;
#[cfg(test)]
mod single_leg_warning_tests;
#[cfg(test)]
mod single_listener_snapshot_tests;
#[cfg(test)]
mod siprec_src_tests;
#[cfg(test)]
mod spiral_invite_tests;
#[cfg(test)]
mod srs_control_tests;
#[cfg(test)]
mod srs_events_tests;
#[cfg(test)]
mod srs_handshake_tests;
#[cfg(test)]
mod srs_stereo_tests;
#[cfg(test)]
mod srs_tee_tests;
#[cfg(test)]
mod stale_in_dialog_request_tests;
#[cfg(test)]
mod stale_shed_tests;
#[cfg(test)]
mod stasis_end_initiator_tests;
#[cfg(test)]
mod stop_the_world_tests;
#[cfg(test)]
mod subscribe_notify_before_2xx_tests;
#[cfg(test)]
mod subscribe_notify_over_mtu_tests;
#[cfg(test)]
mod subscribe_notify_response_tests;
#[cfg(test)]
mod subscribe_reply_order_tests;
#[cfg(test)]
mod subscribe_test_harness;
#[cfg(test)]
mod sweep_backlog_tests;
#[cfg(test)]
mod sweep_executor_tests;
#[cfg(test)]
mod take_over_tests;
#[cfg(test)]
mod takeover_media_tests;
#[cfg(test)]
mod teardown_race_tests;
#[cfg(test)]
mod test_dispatcher;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tls_verify_server_tests;
#[cfg(test)]
mod transfer_bye_tests;
#[cfg(test)]
mod transfer_contact_tests;
#[cfg(test)]
mod transfer_ingress_tests;
#[cfg(test)]
mod transfer_route_tests;
#[cfg(test)]
mod uas_answer_session_timer_tests;
#[cfg(test)]
mod uas_bad_extension_tests;
#[cfg(test)]
mod uas_contact_tests;
#[cfg(test)]
mod uas_response_headers_tests;
#[cfg(test)]
mod unacked_answer_tests;
#[cfg(test)]
mod undialled_replacement_tests;
#[cfg(test)]
mod ws_bridge_events_tests;
#[cfg(test)]
mod ws_split_events_tests;
#[cfg(test)]
mod ws_tee_streams_tests;
#[cfg(test)]
mod ws_uri_expansion_tests;

// The imperative call-control surface the scripting, admin and control-plane
// layers reach as `siphon::dispatcher::…`. It lives in `b2bua/` now, so each
// name is re-exported here rather than declared here — the paths are frozen
// for 1.9.0 and `public_api_surface` pins them.
pub use b2bua::{
    b2bua_accept_refer_call, b2bua_answer_call, b2bua_answer_call_anchored, b2bua_bridge_calls,
    b2bua_cancel_originated_call, b2bua_early_media_sdp, b2bua_local_tag,
    b2bua_media_set_ws_bridge_attached, b2bua_media_set_ws_split_attached, b2bua_media_set_ws_tee,
    b2bua_media_target, b2bua_originate, b2bua_originate_dial, b2bua_originate_prepare,
    b2bua_progress_call, b2bua_progress_call_anchored, b2bua_refer_call, b2bua_reject_call,
    b2bua_reject_refer_call, b2bua_replace_peer, b2bua_route_call, b2bua_terminate_call,
    b2bua_unbridge_call, BridgeAccepted, BridgeParams, OriginateError, OriginateMedia,
    OriginateParams, PreparedOriginate, RouteError, RouteTarget,
};
// Crate-internal, not published: only the SIP control adapter calls these, so
// they are deliberately not part of `siphon::dispatcher`'s API. Counted by
// `public_api_surface` all the same — the point of the count is that the module
// does not grow a surface by accident, published or not.
pub(crate) use b2bua::{
    any_early_offer, b2bua_accept_refer_call_dialling, b2bua_accept_refer_controller_with_state,
    b2bua_accept_refer_refusal, b2bua_accept_refer_script, b2bua_adopt_peer_with_state,
    b2bua_adopt_replaced, b2bua_answer_call_anchored_with_flags, b2bua_cancel_dial_with_state,
    b2bua_complete_refer, b2bua_complete_refer_with_state, b2bua_dial_call, b2bua_drop_call,
    b2bua_media_profile, b2bua_originate_group_create, b2bua_originate_group_start,
    b2bua_originate_prepare_with_contact_host, b2bua_originate_with_route,
    b2bua_reject_call_with_headers, b2bua_reoffer, b2bua_replace_peer_dialling, b2bua_send_info,
    b2bua_session_sdp, b2bua_set_local_contact, b2bua_set_session_timer,
    b2bua_take_over_is_anchored, bridge_calls_with_state, check_reoffer_headers,
    checked_contact_host, checked_contact_user, dial_answered_payload, dial_branch_identity,
    dial_branch_summary, dial_bridge_caller, dial_bridge_join, dial_bridge_refuse_phone,
    dial_bridge_spec, dial_bridge_start, dial_targets_for_aor, forget_sent_info,
    set_caller_contact_host, set_caller_contact_user, AcceptReferRefusal, AdoptPeerRequest,
    AdoptRequest, BindingSelector, CallerContactHostRefusal, ControllerReferRefusal,
    DialBridgeCaller, DialBridgeListener, DialBridgePlan, DialBridgeRefusal, DialBridgeSender,
    DialBridgeSignal, DialBridgeStartError, DialCancelRefusal, DialError, DialOffer, DialShaping,
    DialTarget, DispatcherHandle, DropOutcome, OriginateGroupAnswers, OriginateGroupFailure,
    OriginateGroupSink, OriginateGroupSpec, OriginateGroupStrategy, OriginateGroupWinner,
    OriginateLegProgress, PeerAdoptionRefusal, ReplacementDial, RunningDispatcher,
    DIAL_BRIDGE_CALLER_GONE, DIAL_CANCELLED, DIAL_RINGBACK_ORIGIN,
};
pub(crate) use b2bua::{b2bua_arm_fax, b2bua_stop_fax, FaxFailure};
pub(crate) use b2bua::{
    b2bua_capture_media_start, b2bua_capture_media_stop, b2bua_media_party_tags,
};
pub(crate) use b2bua::{
    b2bua_dial_refusal, b2bua_progress_call_anchored_from, b2bua_progress_call_anchored_with_flags,
};
pub(crate) use charging::{ro_answer_ocs_request, ro_bind_call, RO_CONTROL};
pub use charging::{ro_authorize_b2bua, RoAuthorizeOutcome};
pub(crate) use liveness::network_deregister;
pub(crate) use liveness::{liveness_on_flow_close, push_on_flow_close};
pub use media_init::{init_rtpengine, spawn_rtpengine_health_check};
pub(crate) use proxy_release::proxy_release_call;
pub(crate) use state::ProxyRfState;
pub use state::{publish_store_gauges, DrainState, ReliableProvisional};
#[cfg(test)]
pub(crate) use target::forget_tcp_probe;
pub(crate) use target::{OriginatedOverMtu, OriginatedTcp};

use b2bua::*;
use cancel_ack::*;
use cdr::*;
use charging::*;
use completed_invite::*;
use conference_events::*;
use engine_channel_events::*;
use failure::*;
use identity::*;
use in_dialog::*;
use inbound::*;
use inbound_filter::*;
use inflight_invite::*;
use intercept::*;
use late_answer::*;
use liveness::*;
use media_init::*;
use proxy_dialog_state::*;
use proxy_release::*;
use registrant::*;
use relay::*;
use relay_upstream::relay_upstream;
use request::*;
use request_script::*;
use response::*;
use response_builder::*;
use rtpengine_events::*;
use sanitize::*;
use send::*;
use srs::*;
use state::*;
use sweep::*;
use target::*;
use tasks::*;
use timers::*;
use uac_transactions::*;
use ws_split_events::*;

/// RTPEngine wiring produced by [`init_rtpengine`]: the media-control backend
/// (rtpengine NG or native siphon-rtp), the media session store, and the
/// profile registry. Each component is present only when `media` is configured
/// (otherwise all three are `None`).
pub type RtpEngineComponents = (
    Option<Arc<crate::rtpengine::MediaBackend>>,
    Option<Arc<crate::rtpengine::session::MediaSessionStore>>,
    Option<Arc<crate::rtpengine::ProfileRegistry>>,
);

/// Run the core dispatcher loop.
///
/// Reads inbound messages from transport, parses, invokes Python handlers,
/// and sends responses back via the outbound channel.
// Wide by necessity: the dispatcher loop is wired to every transport channel,
// store, and engine handle at startup, exceeding the configured threshold.
#[allow(clippy::too_many_arguments)]
pub async fn run(
    inbound_rx: flume::Receiver<InboundMessage>,
    outbound: Arc<OutboundRouter>,
    engine: Arc<ScriptEngine>,
    config: Arc<Config>,
    local_addr: SocketAddr,
    listen_addrs: std::collections::HashMap<Transport, SocketAddr>,
    advertised_addrs: std::collections::HashMap<Transport, String>,
    advertised_ports: std::collections::HashMap<Transport, u16>,
    listener_registry: crate::transport::ListenerRegistry,
    hep_sender: Option<Arc<HepSender>>,
    uac_sender: Arc<UacSender>,
    connection_pool: Arc<ConnectionPool>,
    pre_rtpengine: RtpEngineComponents,
    registrant_manager: Option<Arc<crate::registrant::RegistrantManager>>,
    ipsec_manager: Option<Arc<crate::ipsec::IpsecManager>>,
    ipsec_config: Option<crate::config::IpsecConfig>,
    stream_connections: StreamConnections,
    registrar_event_rx: Option<
        tokio::sync::broadcast::Receiver<crate::registrar::RegistrationEvent>,
    >,
    diameter_incoming_rx: tokio::sync::mpsc::Receiver<(
        crate::diameter::peer::IncomingRequest,
        std::sync::Arc<crate::diameter::peer::DiameterPeer>,
    )>,
    rtpengine_events_rx: tokio::sync::mpsc::Receiver<crate::rtpengine::events::RtpEngineEvent>,
    rf_charger: Option<Arc<crate::diameter::rf_service::RfChargingService>>,
    ro_charger: Option<Arc<crate::diameter::ro_service::RoChargingService>>,
    drain: Arc<DrainState>,
    identity: crate::config::SharedIdentityHeaders,
    product_name: &'static str,
    product_version: &'static str,
) {
    // Resolve the generic local address for Via insertion. When bound to a
    // wildcard (0.0.0.0 / [::]), the shared resolver prefers an explicit global
    // `advertised_address`, else the host's auto-detected routable IP, else
    // loopback. Pass an empty per-transport map: this is the transport-agnostic
    // fallback (`state.local_addr`); `via_host` layers per-transport advertised
    // addresses on top of it. The transport arg is therefore a throwaway.
    let via_addr = crate::uac::resolve_via_addr(
        local_addr,
        &Transport::Udp,
        &std::collections::HashMap::new(),
        config.advertised_address.as_deref(),
    );
    if local_addr.ip().is_unspecified() && config.advertised_address.is_none() {
        if via_addr.ip().is_loopback() {
            warn!(
                bind = %local_addr,
                "bound to an unspecified address with no `advertised_address` and no routable \
                 local IP detected — Via/Contact will use loopback; remote peers cannot reach \
                 this instance. Set `advertised_address`."
            );
        } else {
            warn!(
                bind = %local_addr,
                advertised = %via_addr.ip(),
                "bound to an unspecified address with no `advertised_address` — using the \
                 auto-detected local IP for Via/Contact. Behind NAT, set `advertised_address` \
                 to the public address."
            );
        }
    }

    // RFC 3261 §18.1.1 MTU floor sanity check.  Below the 576-byte IPv4 minimum
    // (mtu-200 ≈ 376), almost every request crosses the threshold and switches
    // to TCP — very likely a typo (e.g. `mtu: 128`).
    if let Some(mtu) = config.listen.mtu {
        if mtu < 576 {
            warn!(
                mtu,
                "listen.mtu is below the 576-byte IPv4 minimum — nearly every request will \
                 exceed mtu-200 and be relayed over TCP; is this intended?"
            );
        }
    }

    // `map_or(true, …)` not `is_none_or` — the latter is stable since 1.82 and
    // the crate's MSRV is 1.80 (clippy::incompatible_msrv gates on it).
    #[allow(clippy::unnecessary_map_or)]
    let auto_options = config.server.as_ref().map_or(true, |s| s.auto_options);

    let tx_config = config.transaction.as_ref();
    let transaction_timeout = std::time::Duration::from_secs(
        tx_config
            .map(|t| t.invite_timeout_secs as u64)
            .unwrap_or(30)
            + 2,
    );
    if tx_config
        .and_then(|t| t.timeout_secs)
        .is_some_and(|secs| secs > u32::from(u16::MAX))
    {
        warn!(
            "transaction.timeout_secs is over {} s: non-INVITE transactions time out at {} s",
            u16::MAX,
            u16::MAX
        );
    }
    if tx_config.and_then(|t| t.timeout_secs) == Some(0) {
        warn!("transaction.timeout_secs is 0: ignored, non-INVITE transactions time out at Timer F's 64*T1 (32 s)");
    }

    let timer_config = transaction_timers(tx_config);
    if timer_c_is_below_the_rfc_minimum(timer_config.timer_c_secs) {
        warn!(
            timer_c_secs = timer_config.timer_c_secs,
            "transaction.timer_c_secs is 180 or less: RFC 3261 §16.6 step 11 requires Timer C to be larger than 3 minutes; every proxied INVITE still ringing after this long is CANCELled"
        );
    }
    let transaction_manager = Arc::new(TransactionManager::new(timer_config));

    let dns_resolver = Arc::new(match SipResolver::from_system() {
        Ok(resolver) => resolver,
        Err(error) => {
            error!("failed to initialize DNS resolver: {error}");
            return;
        }
    });

    let (rtpengine_set, rtpengine_sessions, rtpengine_profiles) = pre_rtpengine;

    // Merge per-transport advertised addresses with global advertised_address fallback.
    // Per-transport takes precedence; global fills in any transport that lacks one.
    let mut merged_advertised = advertised_addrs;
    if let Some(ref global_adv) = config.advertised_address {
        for &transport in listen_addrs.keys() {
            merged_advertised
                .entry(transport)
                .or_insert_with(|| global_adv.clone());
        }
    }

    // A TLS or WSS listener advertising an IP literal its certificate does not
    // carry fails every peer that reconnects to it, and siphon never sees the
    // failure. Say so once, here, where the advertised hosts and the listener set
    // are final. TLS/WSS listeners only start when a `tls:` block is configured.
    if let Some(ref tls) = config.tls {
        warn_secure_listeners_advertising_ip_literals(
            &tls.certificate,
            &listener_registry,
            &merged_advertised,
            &listen_addrs,
            via_addr.ip(),
        );
    }

    // B2BUA header policy library: the built-in presets plus every
    // operator-defined policy from `header_policies:`.  Both were already
    // resolved and validated at config load, so neither arm below should be
    // reachable on a config that parsed — they exist so a future caller that
    // builds a DispatcherState from a hand-made Config cannot panic.
    let header_policy_registry = Arc::new(
        match crate::b2bua::header_policy::build_registry(&config.header_policies) {
            Ok(registry) => registry,
            Err(error) => {
                error!(
                    %error,
                    "header_policies failed to resolve — continuing with built-in presets only"
                );
                crate::b2bua::header_policy::builtin_presets()
            }
        },
    );
    let default_policy_name = config.b2bua.resolved_default_header_policy();
    let default_header_policy = header_policy_registry
        .get(default_policy_name)
        .cloned()
        .unwrap_or_else(|| {
            warn!(
                requested = %default_policy_name,
                fallback = %crate::b2bua::header_policy::DEFAULT_PRESET_NAME,
                "b2bua.default_header_policy unknown — falling back"
            );
            crate::b2bua::header_policy::default_preset()
        });

    // Publish the call store for read-only observability (admin `/admin/calls`)
    // before it's moved into the dispatcher state.
    let call_actors = Arc::new(CallActorStore::new());
    crate::b2bua::actor::set_global_call_store(Arc::clone(&call_actors));

    let self_identity = Arc::new(build_self_identity(
        &config.domain.local,
        config
            .ipsec
            .as_ref()
            .map(|ipsec| (ipsec.pcscf_port_c.as_slice(), ipsec.pcscf_port_s)),
        config
            .ipsec
            .as_ref()
            .and_then(|ipsec| ipsec.path_host.as_deref()),
        &listener_registry,
        &merged_advertised,
        &listen_addrs,
        via_addr,
    ));
    debug!(entries = ?self_identity.entries(), "route self-identity");

    let state = Arc::new(DispatcherState {
        engine,
        outbound,
        local_domains: Arc::new(config.domain.local.clone()),
        self_identity,
        local_addr: via_addr,
        advertised_addrs: merged_advertised,
        advertised_ports,
        listen_addrs,
        listener_registry,
        identity,
        auto_options,
        transaction_timeout,
        call_actors,
        transaction_manager,
        timer_wheel: Arc::new(DashMap::new()),
        b2bua_retransmits: Arc::new(crate::b2bua::retransmit::B2buaRetransmits::new(
            timer_config,
        )),
        session_store: Arc::new(ProxySessionStore::new()),
        dns_resolver,
        hep_sender,
        uac_sender,
        rtpengine_set,
        rtpengine_sessions,
        rtpengine_profiles,
        control_inbound: config
            .control
            .as_ref()
            .and_then(|control| control.inbound.clone()),
        dialog_state_config: config
            .control
            .as_ref()
            .map(|control| control.dialog_state.clone())
            .unwrap_or_default(),
        proxy_dialogs: Arc::new(crate::proxy::dialog_state::ProxyDialogStore::new()),
        proxy_release: config
            .dialog
            .as_ref()
            .is_some_and(|dialog| dialog.proxy_release),
        session_timer_config: config.session_timer.clone(),
        mtu: config.listen.mtu,
        header_policy_registry,
        default_header_policy,
        default_refer_mode: config.b2bua.resolved_default_refer_mode(),
        accept_replaces: config.b2bua.replaces_takeover_enabled(),
        log_dial: config.b2bua.log_dial_enabled(),
        default_max_call_duration_secs: config.b2bua.resolved_max_call_duration_secs(),
        assert_identity: config.b2bua.assert_identity_enabled(),
        admission: Arc::new(crate::admission::AdmissionController::new(
            config.b2bua.resolved_inbound_limits(),
        )),
        refused_invites: Arc::new(crate::admission::refused::RefusedInvites::default()),
        stale_request_budget: stale_shed::STALE_REQUEST_BUDGET,
        // `init_gateway` runs before the dispatcher is built.
        gateway: crate::script::api::gateway_manager().cloned(),
        registrant_manager,
        recording_manager: Arc::new(crate::siprec::RecordingManager::new(
            product_name,
            product_version,
        )),
        // Config load refuses an unusable srs_uri on an enabled block; one on
        // a disabled block records nothing, as li.record() is off there.
        li_siprec_target: config
            .lawful_intercept
            .as_ref()
            .and_then(|li| li.siprec.as_ref())
            .and_then(|siprec| {
                siprec
                    .target()
                    .map_err(|error| error!(%error, "lawful_intercept.siprec: no SRS"))
                    .ok()
            }),
        li_siprec_rtpengine_profile: config
            .lawful_intercept
            .as_ref()
            .and_then(|li| li.siprec.as_ref())
            .map(|siprec| siprec.rtpengine_profile.clone()),
        srs_manager: config
            .srs
            .as_ref()
            .filter(|srs_config| srs_config.enabled)
            .map(|srs_config| Arc::new(crate::srs::SrsManager::new(srs_config.clone()))),
        ipsec_manager,
        ipsec_config,
        registrar_liveness: config.registrar.liveness.clone(),
        liveness_last_seen: Arc::new(DashMap::new()),
        liveness_misses: Arc::new(DashMap::new()),
        connection_pool,
        stream_connections,
        nat_fix_contact: config.nat.as_ref().map(|n| n.fix_contact).unwrap_or(false),
        sdp_name: config
            .media
            .as_ref()
            .and_then(|m| m.sdp_name.clone())
            .unwrap_or_else(|| product_name.to_string()),
        sdp_keep_session_name: config
            .media
            .as_ref()
            .is_some_and(|m| m.sdp_keep_session_name),
        sdp_strip_attributes: config
            .media
            .as_ref()
            .map(|media| media.sdp_strip_attributes.clone())
            .unwrap_or_default(),
        call_event_receivers: Arc::new(DashMap::new()),
        reliable_provisionals: Arc::new(DashMap::new()),
        uas_2xx_retransmits: Arc::new(DashMap::new()),
        held_byes: Arc::new(DashMap::new()),
        pending_reinvite_acks: Arc::new(DashMap::new()),
        cancelled_invites: Arc::new(DashMap::new()),
        scripted_invites: Arc::new(DashMap::new()),
        inflight_invites: Arc::new(InflightInviteStore::default()),
        completed_invites: CompletedInvites::default(),
        originate_groups: Arc::new(crate::dispatcher::b2bua::OriginateGroupStore::new()),
        dial_bridges: Arc::new(crate::dispatcher::b2bua::DialBridgeStore::new()),
        bridge_relays: Arc::new(crate::dispatcher::b2bua::BridgeRelayStore::new()),
        is_draining: drain.clone(),
        rf_charger,
        rf_sessions: Arc::new(DashMap::new()),
        rf_pending_starts: Arc::new(DashMap::new()),
        ro_charger,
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
        // Interception is enforced here, not in the script. `LI_MANAGER` is
        // set by `init_li` before the dispatcher is built when
        // `lawful_intercept.enabled` is true.
        li_manager: crate::server::li_manager(),
    });

    // Hand the freshly-constructed manager handles to the drain coordinator
    // so the server's drain loop can poll active counts on shutdown.
    let _ = drain
        .transaction_manager
        .set(Arc::clone(&state.transaction_manager));
    let _ = drain.call_actors.set(Arc::clone(&state.call_actors));

    install_charging_hooks(&state);

    // Every REGISTER the registrant sends goes under a client transaction of
    // this layer, so it is retransmitted and timed out like any other request.
    if let Some(registrant) = state.registrant_manager.as_ref() {
        registrant.attach_transactions(Arc::new(RegisterTransactionLayer::of(&state)));
    }
    // So does every other non-INVITE request siphon originates as a UAC, for a
    // script or for itself (RFC 3261 §17.1.2.2).
    attach_uac_transactions(&state);

    // Published now as well as on the sweep, so the limit gauges are right
    // from the first scrape rather than thirty seconds in.
    crate::metrics::admission::publish_limits(state.admission.limits());

    spawn_timer_sweep(&state);

    spawn_session_timer_refresh(&state);
    spawn_dialog_state_sweep(&state);

    spawn_registrar_events(&state, registrar_event_rx);
    restored_binding_drops::spawn(&state);

    spawn_registrant_events(&state);

    spawn_diameter_incoming(&state, diameter_incoming_rx);

    spawn_rtpengine_events(&state, rtpengine_events_rx);
    intercept::watch_engine_calls(&state);
    intercept::watch_warrants(&state);

    spawn_conference_change_events(Arc::new(RunningDispatcher));

    info!("dispatcher started");

    while let Ok(inbound) = inbound_rx.recv_async().await {
        let state = Arc::clone(&state);

        // An initial INVITE is registered here, in arrival order and before any
        // worker has it, so a CANCEL that another worker takes right behind it
        // finds it whatever the workers' pace (see `b2bua::inflight`). The guard
        // goes with the job and ends the registration when the job does.
        let inflight_invite = inflight_invite::register_inbound(&inbound, &state);

        // Both requests and responses may invoke Python handlers
        // (on_request and on_reply), so dispatch on the fixed Python executor
        // pool rather than tokio's elastic blocking pool — the latter reaps
        // idle threads mid-process and orphans their pinned free-threaded
        // CPython mimalloc heap (~2 MB each).  See `script::py_executor`.
        //
        // The job learns how long it queued, so an initial request that
        // waited past `stale_request_budget` is answered 503 instead of
        // running the script for an answer that would arrive too late
        // (see `stale_shed`).
        crate::script::py_executor::spawn_with_queue_wait(move |queue_wait| {
            let _inflight_invite = inflight_invite;
            inbound::handle_inbound_after_queue(inbound, queue_wait, &state);
        });
    }

    info!("dispatcher shutting down (inbound channel closed)");
}

/// Create Rust-backed auth, registrar, log, and proxy utility singletons
/// and inject them into the Python `siphon` module, replacing the Python stubs.
///
/// The `cache` namespace gets a cache manager of its own, which nothing
/// probes: it finds a lost Redis again through its own commands. The server
/// shares one manager between the namespace and its other users and watches
/// it ([`crate::cache::CacheManager::watch_backends`]).
pub fn inject_python_singletons(config: &Config) {
    let cache_manager = Arc::new(crate::cache::CacheManager::new(
        config.cache.as_deref().unwrap_or(&[]),
    ));
    inject_python_singletons_with_cache(config, cache_manager);
}

/// [`inject_python_singletons`] with the cache manager (local LRU + optional
/// Redis) the `cache` namespace reads and writes through.
pub(crate) fn inject_python_singletons_with_cache(
    config: &Config,
    cache_manager: Arc<crate::cache::CacheManager>,
) {
    let dns_resolver = Arc::new(match SipResolver::from_system() {
        Ok(resolver) => resolver,
        Err(error) => {
            error!("failed to initialize DNS resolver for proxy utils: {error}");
            return;
        }
    });
    // Build Registrar from config
    let registrar_config = RegistrarConfig {
        default_expires: config.registrar.default_expires,
        max_expires: config.registrar.max_expires,
        min_expires: config.registrar.min_expires.unwrap_or(60),
        max_contacts: config.registrar.max_contacts.unwrap_or(10) as usize,
        enforce_auth_aor_match: config.registrar.enforce_auth_aor_match,
    };
    let registrar = Arc::new(
        Registrar::new(registrar_config)
            .with_event_capacity(config.registrar.effective_event_capacity()),
    );
    if let Some(push) = &config.registrar.push {
        registrar.set_push_policy(crate::registrar::PushPolicy {
            providers: push
                .providers
                .iter()
                .map(|provider| provider.to_ascii_lowercase())
                .collect(),
            max_expires: push.max_expires,
        });
    }
    let py_registrar = PyRegistrar::new(Arc::clone(&registrar));

    // Build PyAuth from config
    let mut realm_users = std::collections::HashMap::new();
    realm_users.insert(config.auth.realm.clone(), config.auth.users.clone());
    let mut py_auth = PyAuth::new(realm_users, config.auth.realm.clone());
    py_auth.set_backend_type(config.auth.backend.clone());
    // The same registrar scripts save into: `auth.verify_integrity_protected`
    // trusts a protected REGISTER only from the identity that saved the binding.
    py_auth.set_registrar(registrar);

    // Digest-nonce anti-replay policy (RFC 7616 §3.3). The shared secret, when
    // set, MUST be identical across instances behind the same SIP domain.
    py_auth.set_nonce_policy(
        config
            .auth
            .nonce_secret
            .as_ref()
            .map(|secret| secret.as_bytes().to_vec()),
        config.auth.nonce_ttl_secs.unwrap_or(0),
    );
    if config.auth.nonce_secret.is_none() {
        tracing::info!(
            "digest nonce: timestamp-only (no auth.nonce_secret set); set a shared \
             secret on all instances to reject foreign nonces"
        );
    }

    // Which algorithms a 401/407 offers (RFC 7616 §3.7). Every name here parsed
    // and was accepted by `validate_auth_algorithms` at config load, so an
    // unparseable one cannot reach this point and be silently dropped.
    py_auth.set_challenge_algorithms(
        config
            .auth
            .algorithms
            .iter()
            .filter_map(|name| crate::auth::DigestAlgorithm::parse(name))
            .collect(),
    );

    // Wire HTTP auth backend if configured
    if let Some(http_config) = &config.auth.http {
        if let Err(error) = py_auth.set_http_config(http_config.clone()) {
            tracing::error!(%error, "failed to configure HTTP auth backend");
        }
        info!(
            url = %http_config.url,
            ha1 = http_config.ha1,
            "HTTP auth backend configured"
        );
    }

    // Wire the SQL auth backend if configured. Config load refuses
    // `backend: database` without this block, so a missing one here means the
    // operator selected another backend and left the block behind.
    if let Some(database_config) = &config.auth.database {
        py_auth.set_database_config(database_config.clone());
        info!(
            query = %database_config.query,
            ha1 = database_config.ha1,
            cache_ttl_secs = database_config.cache_ttl_secs,
            "database auth backend configured"
        );
    }

    // Register the credential cache so `POST /admin/auth/cache/invalidate`
    // can flush it. Absent when caching is off, which the route reports.
    if let Some(cache) = py_auth.credential_cache() {
        crate::auth::credential_cache::install(cache);
    }

    // Wire AKA credentials for local Milenage auth (IMS P-CSCF)
    if !config.auth.aka_credentials.is_empty() {
        py_auth.set_aka_credentials(config.auth.aka_credentials.clone());
        info!(
            count = config.auth.aka_credentials.len(),
            "AKA credentials loaded for local Milenage auth"
        );
    }

    // Log namespace
    let py_log = PyLogNamespace::new();

    // Proxy utilities (rate limiter, sanity check, ENUM lookup, memory stats)
    let enum_servers = std::sync::Arc::new(crate::dns::enum_servers::EnumServers::new(
        std::time::Duration::from_secs(
            config
                .enum_client
                .as_ref()
                .map(|enum_client| enum_client.server_hold_down_secs)
                .unwrap_or_else(|| crate::config::EnumConfig::default().server_hold_down_secs),
        ),
    ));
    let py_proxy_utils = crate::script::api::proxy_utils::PyProxyUtils::new(dns_resolver)
        .with_enum_servers(enum_servers);

    let py_cache = crate::script::api::cache::PyCacheNamespace::new(cache_manager);

    // Store singletons in the global so install_siphon_module() will inject
    // them each time it (re-)creates the module.
    Python::attach(|python| {
        if let Err(error) = crate::script::api::set_rust_singletons(
            python,
            py_auth,
            py_registrar,
            py_log,
            py_proxy_utils,
            py_cache,
        ) {
            error!("failed to store Rust singletons: {error}");
        } else {
            info!(
                "Rust-backed auth, registrar, log, proxy utils, and cache registered for injection"
            );
        }
    });

    // RTPEngine Python singleton is now initialized in init_rtpengine() above.
}

/// Maximum credentialed outbound INVITEs the B2BUA will send on the 401/407
/// digest auto-retry path per call before treating further challenges as a
/// persistent auth failure and surfacing the response upstream. RFC has no
/// fixed number; 2 covers the normal single-challenge (and one stale-nonce
/// re-challenge) case while bounding a misconfigured-credentials loop.
const MAX_B2BUA_AUTH_RETRIES: u32 = 2;

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------
