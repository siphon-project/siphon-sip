//! The pcap spool decision of a B2BUA call: what `call.capture()` said, acted
//! on where the INVITE is in hand to be written first.

use crate::dispatcher::*;

/// An initial INVITE is about to reach its script, every refusal ahead of the
/// script behind it: with `capture.pcap.default` on, open the call's capture
/// now (see [`crate::pcap_spool::begin_on_receipt`]). Used by the B2BUA path
/// and the proxy path alike, each saying which it is: the capture is of that
/// kind of call from receipt.
pub(in crate::dispatcher) fn open_on_receipt(
    mode: crate::pcap_spool::CaptureMode,
    inbound: &InboundMessage,
    message: &SipMessage,
) {
    if !crate::pcap_spool::captures_by_default()
        || message.method() != Some(&Method::Invite)
        || crate::dispatcher::request::to_has_tag(message)
    {
        return;
    }
    if let Some(call_id) = message.headers.call_id() {
        crate::pcap_spool::begin_on_receipt(
            mode,
            call_id,
            message
                .headers
                .cseq()
                .and_then(|cseq| crate::pcap_spool::cseq_number(cseq)),
            crate::pcap_spool::Wire {
                peer: inbound.remote_addr,
                local: Some(inbound.local_addr),
                transport: inbound.transport,
            },
            &inbound.data,
        );
    }
}

/// Open the call's capture when the script's decision (else
/// `capture.pcap.default`) asks for one, writing the INVITE as its first
/// message. `sip_call_id` is the A-leg's, which names the file.
pub(super) fn begin_a_leg_capture(
    sip_call_id: &str,
    decision: Option<crate::pcap_spool::CaptureDecision>,
    inbound: &InboundMessage,
) {
    crate::pcap_spool::begin_invite_capture(
        crate::pcap_spool::CaptureMode::B2bua,
        decision,
        sip_call_id,
        None,
        crate::pcap_spool::Wire {
            peer: inbound.remote_addr,
            local: Some(inbound.local_addr),
            transport: inbound.transport,
        },
        &inbound.data,
    );
}

/// Start or stop the capture of the call `call_id` (the internal id), as a
/// handler asked after the INVITE was handled (`@b2bua.on_failure`). Both are
/// idempotent: the INVITE-time decision has already been applied. The media
/// engine is told the same: a call already anchored there starts or ends its
/// media capture now, one that is not yet carries it on its offer.
pub(super) fn apply_capture_decision(
    call_id: &str,
    decision: crate::pcap_spool::CaptureDecision,
    state: &DispatcherState,
) {
    let Some(a_leg_call_id) = state
        .call_actors
        .get_call(call_id)
        .map(|call| call.a_leg.dialog.call_id.clone())
    else {
        return;
    };
    if decision.enabled {
        let media = decision.wants_media().then_some(decision.payload);
        match crate::pcap_spool::start_b2bua_capture(&a_leg_call_id, media) {
            Ok(()) if media.is_some() => {
                crate::dispatcher::b2bua_capture_media_start(&a_leg_call_id);
            }
            Ok(()) => {}
            Err(error) => warn!(call_id = %a_leg_call_id, "call.capture(): {error}"),
        }
    } else if crate::pcap_spool::stop_capture(&a_leg_call_id) {
        crate::dispatcher::b2bua_capture_media_stop(&a_leg_call_id);
    }
}
