//! The listener a B-leg leaves from and keeps for its dialog.
//!
//! A call dialled to a destination of a gateway group with a `listener`
//! (`gateway.groups[].listener`) leaves from that listener, as a script's
//! `send_socket=` makes it. The leg then keeps the socket it was pinned to, so
//! the ACK of its 2xx and every request siphon sends on the dialog afterwards
//! leave from it and name it too, a new connection to the callee's Contact
//! included: a peer that admits only one of siphon's identities refuses a
//! request naming another (RFC 3261 §12.2.1.1 sends them to the Contact, which
//! is often not where the INVITE went).

use crate::dispatcher::*;

/// The listener a B-leg to `destination` (reached through `routing_uri`) leaves
/// from because it is a destination of a gateway group with a `listener`, as a
/// send pin on the leg's `transport`: the listener of `group`, the group the
/// leg was routed through, when it is known. `None` when no such group has it,
/// or the listener is not one of that transport (an over-MTU UDP leg moved to
/// TCP): the leg then leaves the way it would have.
pub(super) fn gateway_group_socket(
    call_id: &str,
    routing_uri: &str,
    destination: SocketAddr,
    transport: Transport,
    group: Option<&str>,
    state: &DispatcherState,
) -> Option<crate::transport::SendSocket> {
    let socket = crate::dispatcher::gateway_egress::group_socket_via_group(
        state,
        routing_uri,
        destination,
        transport,
        group,
    );
    if socket.is_none() && state.gateway.is_some() {
        debug!(call_id = %call_id, %destination, %transport,
            "B2BUA: no gateway group listener of this leg's transport; the leg leaves the default way");
    }
    socket
}

/// The socket a B-leg pinned to `pin` keeps for the requests it sends after its
/// INVITE, as the leg's local address. Only when a request computing its
/// identity from that socket names what the INVITE named: on a stream transport
/// that is the listener's identity, its `advertise` included, either way, and
/// so it is on a UDP socket that is a gateway group's `listener` (see
/// `b_leg_sent_by`). Any other UDP socket names its own address in a Via, so
/// one whose listener advertises another (a NAT front) is not kept, and its
/// dialog's later requests leave the way they always have rather than under a
/// second identity.
pub(super) fn dialog_socket(
    pin: &crate::transport::SendSocket,
    destination: SocketAddr,
    transport: Transport,
    state: &DispatcherState,
) -> Option<SocketAddr> {
    let later = b_leg_sent_by(Some(pin.addr), destination, state, &transport);
    (later == state.pin_sent_by(pin)).then_some(pin.addr)
}
