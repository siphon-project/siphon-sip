//! The B2BUA half of the dispatcher.
//!
//! This is orchestration, not call state. `crate::b2bua` owns the per-call
//! state and the pure protocol logic; everything here drives it — building
//! messages, sending them, arming timers, and reacting to what comes back.
//!
//! It lives under `dispatcher` rather than in `crate::b2bua` because it is
//! bound to `DispatcherState` and to the dispatcher's private helpers on both
//! sides. Moving it into `crate::b2bua` would mean making ~100 private items
//! crate-visible and making the call-state layer depend on transport, script,
//! rtpengine, diameter, cdr and li. `tests/integration/module_boundary_tests.rs`
//! enforces that direction.

mod ack;
mod adopt_peer;
mod adopt_replaced;
mod adopt_resume;
mod b_leg;
#[cfg(test)]
pub(crate) use b_leg::before_send_hook;
mod barred_offer;
mod barred_transfer;
mod binding_selector;
mod bridge;
mod bridge_join;
pub(crate) use bridge_join::on_join_ended;
mod bridge_offered;
mod bridge_reanchor;
mod bridge_relay;
mod builders;
mod bye;
mod bye_answered;
mod cancel;
mod capture;
mod capture_media;
pub(in crate::dispatcher) use capture::open_on_receipt;
pub(crate) use capture_media::{
    b2bua_capture_media_start, b2bua_capture_media_stop, b2bua_media_party_tags,
};
mod contact_host;
mod contact_user;
mod control;
mod control_media;
mod control_split;
mod dial_branches;
mod dial_bridge;
mod dial_cancel;
mod dial_gateway_group;
mod dial_media;
mod dial_target;
mod dialog_state;
mod early_dial;
mod early_update;
mod early_update_answer;
mod fax_t38;
mod forward;
mod gateway_listener;
mod handover;
mod held_bye;
mod inbound_admission;
mod info;
mod info_outbound;
mod invite;
mod late_prack_offer;
mod leg_offer;
mod local_offer;
mod on_failure;
mod originate;
mod originate_auth;
mod originate_cancel;
mod originate_engine_offer;
mod originate_framing;
mod originate_group;
mod originate_media;
mod originate_progress;
mod outbound;
mod prack_bridge;
mod refer;
mod refer_answered;
mod refer_controller;
mod refer_outbound;
mod refresh_answer;
mod released_referrer;
#[cfg(test)]
pub(crate) use refresh_answer::on_marker_published;
/// RFC 3261 §14.1 on a bridge: a bridge re-INVITE answered 491 is sent again,
/// and a re-INVITE waiting only for siphon's ACK is held for it.
mod glare_wait;
mod refresh_offer_relay;
mod reinvite_auth;
mod reinvite_in;
mod reinvite_out;
mod reinvite_timeout;
mod reliable;
mod reoffer_hook;
mod response;
mod route_target;
mod routing;
mod script_reoffer;
mod session_modification_bar;
mod session_timer;
pub mod shutdown;
mod terminate;
mod timeouts;
mod transfer;
mod transfer_dial;
mod transfer_fork;
mod transfer_media;
mod unanchored_reoffer;
mod unbridge;
mod update;
mod update_media;

pub use ack::*;
pub use adopt_peer::*;
pub use adopt_replaced::*;
pub use adopt_resume::*;
pub use b_leg::*;
pub use barred_offer::*;
pub(crate) use barred_transfer::b2bua_accept_refer_refusal;
pub use binding_selector::BindingSelector;
pub use bridge::*;
pub use bridge_relay::*;
pub use builders::*;
pub use bye::*;
pub use bye_answered::*;
pub use cancel::*;
pub(crate) use contact_host::*;
pub(crate) use contact_user::*;
pub use control::*;
pub use control_media::*;
pub use control_split::*;
pub use dial_branches::*;
pub use dial_bridge::*;
pub use dial_cancel::*;
pub(crate) use dial_media::route_media_request;
pub use dial_media::{release_dial_branch_media, settle_control_dial_media};
pub use dial_target::*;
pub use dialog_state::*;
pub use early_dial::*;
pub use early_update::*;
pub use early_update_answer::*;
pub use fax_t38::*;
pub use forward::*;
pub use glare_wait::*;
pub use handover::*;
pub use held_bye::*;
pub(in crate::dispatcher) use inbound_admission::forget_refused_invite;
pub use info::*;
pub use info_outbound::*;
pub use invite::*;
pub use late_prack_offer::*;
pub(crate) use leg_offer::{
    allocate_leg_offer, leg_offer_session, offered_leg_answer, NO_ANSWER_STATUS,
};
pub use leg_offer::{any_early_offer, LegOfferCaller};
pub use on_failure::*;
pub use originate::*;
pub use originate_cancel::*;
pub use originate_framing::*;
pub use originate_group::*;
pub use originate_media::*;
pub use outbound::*;
pub use prack_bridge::*;
pub use refer::*;
pub use refer_answered::*;
pub use refer_controller::*;
pub use refer_outbound::*;
pub use refresh_offer_relay::*;
pub use reinvite_auth::*;
pub use reinvite_in::*;
pub use reinvite_out::*;
pub use reinvite_timeout::*;
pub use released_referrer::*;
pub use reliable::*;
pub use reoffer_hook::*;
pub use response::*;
pub use route_target::RouteTarget;
pub use routing::*;
pub use script_reoffer::*;
pub use session_modification_bar::*;
pub use session_timer::*;
pub use terminate::*;
pub use timeouts::*;
pub use transfer::*;
pub use transfer_dial::*;
pub use transfer_fork::*;
pub use transfer_media::*;
pub use unanchored_reoffer::*;
pub use unbridge::*;
pub use update::*;
pub use update_media::*;

/// Whether B2BUA mode handles this call.
///
/// A registered `@b2bua.*` Python handler turns it on, and so does
/// `control.inbound`: a deployment whose policy lives in its controller should
/// not have to ship a routing script that exists only to forward every call.
pub fn b2bua_mode_active(
    engine_state: &crate::script::engine::ScriptState,
    state: &crate::dispatcher::DispatcherState,
) -> bool {
    engine_state.has_b2bua_handlers() || state.control_inbound.is_some()
}

/// Whether B2BUA mode takes `invite`, an INVITE that matches no B2BUA call,
/// as a new call. One it does not take goes down the proxy path, exactly as in
/// a script with no B2BUA handlers.
///
/// `control.inbound` takes every one. Otherwise the script decides
/// ([`ScriptState::b2bua_claims_invite`]): every one, unless all its
/// `@b2bua.on_invite` handlers carry a `request_uri` filter, which then pick
/// the initial INVITEs it takes.
///
/// [`ScriptState::b2bua_claims_invite`]: crate::script::engine::ScriptState::b2bua_claims_invite
pub fn b2bua_takes_invite(
    engine_state: &crate::script::engine::ScriptState,
    state: &crate::dispatcher::DispatcherState,
    invite: &crate::sip::message::SipMessage,
) -> bool {
    state.control_inbound.is_some() || engine_state.b2bua_claims_invite(invite)
}
