//! A relayed response's way upstream: through its server transaction, which
//! caches it and sends it, or straight to the previous hop when the transaction
//! does not, ordered against the call's other responses.

use super::*;

/// Hand `message`, a response the proxy relays for `server_key`, to the server
/// transaction, and send it upstream over `flow` when the transaction does not.
///
/// From the transaction's verdict to the outbound queue this holds the call's
/// `upstream_order`, so a final response decided on one worker reaches the
/// queue before a provisional decided after it on another, and that
/// provisional, which the transaction no longer sends, is not relayed either.
pub(super) fn relay_upstream(
    message: SipMessage,
    status_code: u16,
    server_key: &TransactionKey,
    branch: &str,
    flow: (SocketAddr, Transport, ConnectionId, SocketAddr),
    upstream_order: &std::sync::Mutex<()>,
    state: &DispatcherState,
) {
    let (source_addr, transport, connection_id, inbound_local_addr) = flow;
    #[cfg(test)]
    super::send_order_hook::run();
    let _upstream = upstream_order
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let invite = server_key.method == Method::Invite;
    let event = match (status_code, invite) {
        (..200, true) => ServerEvent::Ist(IstEvent::TuProvisional(message.clone())),
        (..200, false) => ServerEvent::Nist(NistEvent::TuProvisional(message.clone())),
        (200..300, true) => ServerEvent::Ist(IstEvent::Tu2xx(message.clone())),
        (_, true) => ServerEvent::Ist(IstEvent::TuNon2xxFinal(message.clone())),
        (_, false) => ServerEvent::Nist(NistEvent::TuFinal(message.clone())),
    };
    // A transaction that emits SendMessage delivers it; it is not sent again.
    let mut sent_by_transaction = false;
    if let Ok(actions) = state
        .transaction_manager
        .process_server_event(server_key, event)
    {
        sent_by_transaction = actions
            .iter()
            .any(|action| matches!(action, Action::SendMessage(_)));
        process_relayed_timer_actions(
            &actions,
            server_key,
            Some(source_addr),
            Some(transport),
            Some(connection_id),
            Some(inbound_local_addr),
            state,
        );
    }

    // A retransmission of this 2xx goes out as this copy does.
    remember_forwarded_answer(&message, status_code, server_key, branch, flow, state);

    if sent_by_transaction {
        return;
    }
    // A provisional goes upstream only through its server transaction, which
    // sends one only while Proceeding (RFC 3261 §17.2.1, RFC 6026 §7.1). One it
    // did not send arrived after the final response went upstream, its handler
    // still running while the final was relayed, and relaying it now would put
    // it after the final on the wire.
    if status_code < 200 {
        debug!(status = status_code, branch = %branch,
            "not relaying a provisional: the final response went upstream first");
        return;
    }
    debug!(status = status_code, destination = %source_addr, branch = %branch,
        "forwarding response via session");
    send_relayed_message_from(
        message,
        transport,
        source_addr,
        connection_id,
        Some(inbound_local_addr),
        state,
    );
    // Dropping the order here, once queued: what follows (IPsec's kernel calls
    // for a REGISTER 2xx) must not hold up this call's next response.
}
