//! The IPsec side of a REGISTER: the UE flow its SA pair is bound to, and the
//! SA hard lifetime re-pinned to the granted binding lifetime.
//!
//! The flow also decides the grant itself: a REGISTER that arrived over an SA
//! (sec-agree, TS 33.203) is capped at `registrar.max_expires` even when its
//! Contact is an RFC 8599 push binding. The SA's hard lifetime follows the
//! grant, so `push.max_expires` would hold the pair, and the binding, for days.
//! An IMS UE does not need it: its binding outlives a closed flow through the
//! SA, and woken by a push it registers again with fresh SAs.
//!
//! At an S-CSCF the SA is the P-CSCF's, so the REGISTER itself says it rode
//! one: [`forwarded_over_ipsec`].

use std::net::IpAddr;

use super::PROXY_BINDING_GRACE_SECS;
use crate::script::api::ipsec::auth_header_param;
use crate::script::api::request::PyRequest;
use crate::sip::message::SipMessage;

/// `(ue_addr, ue_port_c)` of the SA pair `request` arrived over, else `None`.
pub(super) fn protected_flow(request: &PyRequest) -> Option<(IpAddr, u16)> {
    #[cfg(test)]
    if let Some(flow) = test_hooks::PROTECTED_FLOW.with(std::cell::Cell::get) {
        return Some(flow);
    }
    request.protected_ue_flow()
}

/// Whether a P-CSCF forwarded `message` as received over its sec-agree IPsec
/// SA: an `Authorization` with `integrity-protected="yes"` (TS 24.229
/// §5.4.1.2.2, §5.2.2.1). That P-CSCF re-pins the SA to the grant this
/// registrar answers, so the grant is capped as for a locally protected flow.
///
/// Only `"yes"`. `"no"` is the unprotected initial REGISTER, and `tls-yes`,
/// `tls-pending`, `ip-assoc-yes`, `ip-assoc-pending` and `auth-done` are not
/// that SA. A UE that forges the mark only shortens its own binding.
pub(super) fn forwarded_over_ipsec(message: &SipMessage) -> bool {
    message
        .headers
        .get_all("Authorization")
        .is_some_and(|values| {
            values.iter().any(|value| {
                auth_header_param(value, "integrity-protected").as_deref() == Some("yes")
            })
        })
}

/// Re-pin the IPsec SA pair bound to a REGISTER's UE flow to the granted
/// binding lifetime (`granted_expires + PROXY_BINDING_GRACE_SECS`), so an
/// IPsec-protected registration's SA tracks its binding across no-AKA
/// refreshes (3GPP TS 33.203 §7.4). Shared by `save` and `save_proxy`.
///
/// No-op when the request did not arrive on a protected port or no SA
/// matches (`flow` is `None`), i.e. every non-IMS, non-IPsec deployment. The
/// underlying `ipsec::repin_sa_for_ue` is itself fire-and-forget and guards
/// against a missing IPsec manager / Tokio runtime, so this is safe to call
/// unconditionally on the REGISTER path.
pub(super) fn repin(flow: Option<(IpAddr, u16)>, granted_expires: u32) {
    if let Some((ue_addr, ue_port_c)) = flow {
        let hard_lifetime = u64::from(granted_expires) + u64::from(PROXY_BINDING_GRACE_SECS);
        #[cfg(test)]
        test_hooks::REPINNED.with(|repinned| repinned.set(Some(hard_lifetime)));
        crate::script::api::ipsec::repin_sa_for_ue(&ue_addr, ue_port_c, hard_lifetime);
    }
}

/// [`repin`] for the flow `request` arrived over.
pub(super) fn repin_protected_sa(request: &PyRequest, granted_expires: u32) {
    repin(protected_flow(request), granted_expires);
}

/// Per-thread stand-ins for the process-wide IPsec runtime, which a test
/// cannot install without changing every other test in the binary.
#[cfg(test)]
pub(super) mod test_hooks {
    use std::cell::Cell;
    use std::net::IpAddr;

    thread_local! {
        /// Treat every REGISTER on this thread as arriving over this SA flow.
        pub static PROTECTED_FLOW: Cell<Option<(IpAddr, u16)>> = const { Cell::new(None) };
        /// The last SA hard lifetime [`super::repin`] asked for on this thread.
        pub static REPINNED: Cell<Option<u64>> = const { Cell::new(None) };
    }
}
