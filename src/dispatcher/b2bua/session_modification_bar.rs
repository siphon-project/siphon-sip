//! A leg whose session siphon may not modify: its party fails the call on any
//! in-dialog re-INVITE or UPDATE, so siphon never sends one on its dialog.
//!
//! A leg is barred when a controller says so ([`Leg::session_modification`]),
//! or, left unset, when the gateway group that admits its party does
//! (`gateway.groups[].session_modification: barred`), by the membership
//! `call.from_gateway()` answers from. On a barred leg:
//!
//! - no RFC 4028 session timer runs ([`session_timer_policy_on_leg`]): the
//!   INVITE siphon sends it and the 2xx siphon answers it with carry no
//!   `Session-Expires`, `Min-SE` or `timer` option tag ([`withdraw_session_timer`]),
//!   whatever the other party asked for, so no refresh is ever due;
//! - no re-INVITE or UPDATE siphon originates goes out
//!   ([`refuse_barred_session_modification`], checked where every one is sent);
//! - an offer the other party sends is answered by siphon and not relayed.

use crate::b2bua::session_modification::SessionModification;
use crate::dispatcher::*;
use crate::sip::headers::SipHeaders;

/// Whether siphon may not modify the session on `leg`.
pub fn bars_session_modification(state: &DispatcherState, leg: &Leg) -> bool {
    match leg.session_modification {
        Some(setting) => setting.is_barred(),
        None => state.gateway.as_ref().is_some_and(|gateway| {
            gateway.bars_session_modification(leg.transport.remote_addr.ip())
        }),
    }
}

/// The session modification of a B-leg siphon is about to dial toward
/// `routing_uri` at `destination`: what a controller named for the branch,
/// else barred where the gateway group the leg faces bars it (`group`, the one
/// the leg was routed through, when it is known).
pub fn branch_session_modification_for(
    state: &DispatcherState,
    named: Option<SessionModification>,
    group: Option<&str>,
    (routing_uri, destination): (&str, std::net::SocketAddr),
) -> SessionModification {
    if let Some(named) = named {
        return named;
    }
    let barred = state.gateway.as_ref().is_some_and(|gateway| {
        gateway.bars_session_modification_via_group(group, routing_uri, destination)
    });
    if barred {
        SessionModification::Barred
    } else {
        SessionModification::Allowed
    }
}

/// The session modification of a call siphon places toward `routing_uri` at
/// `destination` ([`branch_session_modification_for`]), and whether its INVITE
/// asks for no session timer: none toward a barred callee, nor on a call whose
/// timer is `"off"`, so no refresh is ever due.
pub fn originated_session_modification(
    state: &DispatcherState,
    named: Option<SessionModification>,
    group: Option<&str>,
    next_hop: (&str, std::net::SocketAddr),
    session_timer: Option<&crate::b2bua::session_timer::SessionTimerSetting>,
) -> (SessionModification, bool) {
    let setting = branch_session_modification_for(state, named, group, next_hop);
    let timer_off = setting.is_barred() || session_timer.is_some_and(|timer| timer.is_off());
    (setting, timer_off)
}

/// [`bars_session_modification`] for the A-leg (`on_a_leg`) or the winning
/// B-leg of `call_id`. `false` for a call or leg that is gone.
pub fn leg_session_modification_barred(
    state: &DispatcherState,
    call_id: &str,
    on_a_leg: bool,
) -> bool {
    let Some(call) = state.call_actors.get_call(call_id) else {
        return false;
    };
    let leg = if on_a_leg {
        Some(&call.a_leg)
    } else {
        call.winner.and_then(|index| call.b_legs.get(index))
    };
    leg.is_some_and(|leg| bars_session_modification(state, leg))
}

/// What siphon wants from the session timer of one leg's dialog: none on a
/// barred leg, else the call's ([`session_timer_policy`]).
pub fn session_timer_policy_on_leg(
    state: &DispatcherState,
    call_id: &str,
    on_a_leg: bool,
) -> Option<crate::b2bua::session_timer::SessionTimerPolicy> {
    if leg_session_modification_barred(state, call_id, on_a_leg) {
        return None;
    }
    session_timer_policy(state, call_id)
}

/// Take every RFC 4028 session timer header off a request or 2xx going to a
/// barred leg: `Session-Expires`, `Min-SE`, and `timer` in
/// `Supported` and `Require`. A header left with no option tag goes.
pub fn withdraw_session_timer(headers: &mut SipHeaders) {
    headers.remove("Session-Expires");
    headers.remove("Min-SE");
    for name in ["Supported", "Require"] {
        let Some(value) = headers.get(name).cloned() else {
            continue;
        };
        let kept: Vec<&str> = value
            .split(',')
            .map(str::trim)
            .filter(|tag| !tag.is_empty() && !tag.eq_ignore_ascii_case("timer"))
            .collect();
        headers.remove(name);
        if !kept.is_empty() {
            headers.set(name, kept.join(", "));
        }
    }
}

/// Refuse an in-dialog INVITE or UPDATE siphon is about to send on the A-leg
/// (`on_a_leg`) or the winning B-leg of `call_id` when that leg is barred.
/// `true` means it must not go out; the refusal is logged with what the
/// request was for (`tracking_target`). Every siphon-originated in-dialog
/// request is sent through the one function that asks this, so no caller can
/// get one onto the wire. BYE, ACK and INFO are not session modifications and
/// pass.
pub fn refuse_barred_session_modification(
    state: &DispatcherState,
    call_id: &str,
    on_a_leg: bool,
    method: &Method,
    tracking_target: &str,
) -> bool {
    if !matches!(method, Method::Invite | Method::Update) {
        return false;
    }
    if !leg_session_modification_barred(state, call_id, on_a_leg) {
        return false;
    }
    error!(
        call_id = %call_id,
        on_a_leg,
        method = method.as_str(),
        tracking_target,
        "B2BUA: not modifying the session of a barred leg"
    );
    true
}

/// Refuse `message`, a request from a barred party (`barred`), that `Require`s
/// the session timer: `420 Bad Extension` with `Unsupported: timer`. `true`
/// means it was refused and goes no further.
///
/// RFC 4028 §9 Table 2 lets a UAS that takes a session timer neither override
/// a refresher the UAC named nor drop the timer from its 2xx, so a UAC naming
/// `refresher=uas` would make siphon owe the barred party a refresh, the one
/// request the bar forbids. Toward a barred leg siphon is therefore a UA
/// without the extension: it lists no `timer` in its own `Supported`
/// ([`withdraw_session_timer`]), answers a request that only supports the
/// timer with no `Session-Expires` (the party then refreshes on its own if it
/// wants one, RFC 4028 §7.2), and refuses one that requires it as RFC 3261
/// §8.2.2.3 says a UAS refuses a `Require` it does not support. Taking the
/// refresher role is the alternative §9 offers, and is exactly what the bar
/// rules out.
pub fn refuse_required_timer_from_barred_party(
    inbound: &InboundMessage,
    message: &SipMessage,
    barred: bool,
    state: &DispatcherState,
) -> bool {
    let requires_timer = crate::dispatcher::identity::required_option_tags(&message.headers)
        .iter()
        .any(|tag| tag.eq_ignore_ascii_case("timer"));
    if !barred || !requires_timer {
        return false;
    }
    info!(
        method = message.method().map(Method::as_str).unwrap_or_default(),
        "B2BUA: a barred party requires the session timer: 420"
    );
    let server = state.identity.load().server.as_deref().map(str::to_string);
    let mut response = build_response(message, 420, "Bad Extension", server.as_deref(), &[]);
    response.headers.set("Unsupported", "timer".to_string());
    stamp_uas_to_tag(&mut response, &crate::b2bua::actor::generate_tag());
    send_message_from(
        response,
        inbound.transport,
        inbound.remote_addr,
        inbound.connection_id,
        Some(inbound.local_addr),
        state,
    );
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> SipHeaders {
        let mut headers = SipHeaders::new();
        for (name, value) in pairs {
            headers.add(name, value.to_string());
        }
        headers
    }

    #[test]
    fn withdrawing_the_session_timer_leaves_the_other_option_tags() {
        let mut request = headers(&[
            ("Session-Expires", "1800;refresher=uac"),
            ("Min-SE", "90"),
            ("Supported", "replaces, timer, 100rel"),
            ("Require", "timer"),
        ]);
        withdraw_session_timer(&mut request);
        assert_eq!(request.get("Session-Expires"), None);
        assert_eq!(request.get("Min-SE"), None);
        assert_eq!(
            request.get("Supported").map(String::as_str),
            Some("replaces, 100rel")
        );
        assert_eq!(request.get("Require"), None);
    }

    #[test]
    fn withdrawing_from_headers_without_a_timer_changes_nothing() {
        let mut request = headers(&[("Supported", "replaces")]);
        withdraw_session_timer(&mut request);
        assert_eq!(
            request.get("Supported").map(String::as_str),
            Some("replaces")
        );
    }

    #[test]
    fn the_option_tag_is_matched_in_any_case() {
        let mut request = headers(&[("Supported", "Timer,replaces")]);
        withdraw_session_timer(&mut request);
        assert_eq!(
            request.get("Supported").map(String::as_str),
            Some("replaces")
        );
    }
}
