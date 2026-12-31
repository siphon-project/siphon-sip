//! `unbridge`: part a formed bridge, leaving both legs answered and held,
//! or, for a joined pair, ending the engine's join first.

use crate::dispatcher::*;

/// Break a bridge, leaving both legs answered and held.
///
/// Each leg falls back to exactly the state a freshly answered, unbridged leg
/// is in: up, owned by its controller, addressable, and held — siphon re-offers
/// it `a=sendonly` (RFC 3264 §8.4; RFC 6337 §3.1 prefers that over the
/// `c=0.0.0.0` of RFC 2543, and §5.1 warns against it), so the endpoint stops
/// sending and hears nothing. Neither leg is hung up: that would make
/// `unbridge` indistinguishable from two hangups and throw away the very state
/// the controller wanted to keep. A later `bridge` re-offers `sendrecv`.
pub async fn b2bua_unbridge_call(
    sip_call_id: &str,
    reason: &str,
) -> Result<(String, String), crate::b2bua::bridge::BridgeError> {
    let Some(control) = B2BUA_CONTROL.get() else {
        return Err(crate::b2bua::bridge::BridgeError::Unavailable(
            "b2bua is not running — nothing to unbridge".to_string(),
        ));
    };
    b2bua_unbridge_with_state(&control.state, sip_call_id, reason).await
}

/// [`b2bua_unbridge_call`] against a given dispatcher state.
pub(crate) async fn b2bua_unbridge_with_state(
    state: &DispatcherState,
    sip_call_id: &str,
    reason: &str,
) -> Result<(String, String), crate::b2bua::bridge::BridgeError> {
    use crate::b2bua::bridge::BridgeError;

    let internal_call_id = state
        .call_actors
        .find_by_sip_call_id(sip_call_id)
        .ok_or_else(|| BridgeError::UnknownLeg {
            which: "target",
            id: sip_call_id.to_string(),
        })?;
    let context =
        state
            .call_actors
            .bridge(&internal_call_id)
            .ok_or_else(|| BridgeError::NotBridged {
                id: sip_call_id.to_string(),
            })?;
    if context.stage.is_pending() {
        // The bridge is still forming — a re-INVITE is outstanding on both legs
        // and a hold offer now would collide with it (RFC 3261 §14.1).
        return Err(BridgeError::Glare {
            id: sip_call_id.to_string(),
        });
    }
    // A joined pair: the engine's join ends first (see `bridge_join`).
    super::bridge_join::unjoin_before_release(state, &context, sip_call_id).await?;
    let peer_call_id = context.peer_call_id.clone();
    let peer_sip_call_id = context.peer_sip_call_id.clone();
    b2bua_bridge_release(&internal_call_id, &peer_call_id, reason, state);
    Ok((peer_call_id, peer_sip_call_id))
}
