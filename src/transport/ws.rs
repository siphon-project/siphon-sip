//! WebSocket (WS) and WebSocket Secure (WSS) transport — RFC 7118.
//!
//! Both WS and WSS share a generic `handle_connection` that operates on any
//! `AsyncRead + AsyncWrite` stream after the WebSocket upgrade. The only
//! difference is whether TLS wraps the TCP connection before the upgrade.
//!
//! WSS reuses `transport::tls::build_tls_acceptor` for cert/key loading.

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use dashmap::DashMap;
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_tungstenite::tungstenite::Message;
use tracing::{debug, error, info, warn};

use crate::config::TlsServerConfig;
use crate::transport::acl::TransportAcl;
use crate::transport::proxy_protocol::{accept_proxied, ProxyProtocolAcl};
use crate::transport::send_queue::SendQueue;
use crate::transport::stream::{bind_tcp_listener, spawn_outbound_distributor, PrefixedStream};
use crate::transport::{
    configure_tcp_socket, next_connection_id, ConnectionId, InboundMessage, OutboundMessage,
    StreamConnections, Transport, CONNECTION_IDLE_TIMEOUT,
};

/// Handle a single WebSocket connection after the upgrade handshake.
/// Generic over the underlying stream (plain TCP for WS, TLS for WSS).
// The `accept_hdr_async` upgrade callback below must return the
// tungstenite-dictated `Result<Response, ErrorResponse>`. Its Err variant
// (`http::Response<Option<String>>`) is large, but the type is fixed by the
// callback contract — it can't be boxed — so allow the lint here.
#[allow(clippy::result_large_err)]
pub(crate) async fn handle_connection<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    transport_variant: Transport,
    // What the client spoke, when a front's PROXY header declared a transport
    // different from this hop. Stamped on every message alongside
    // `transport_variant`, never in place of it.
    client_transport: Option<Transport>,
    connection_id: ConnectionId,
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
    // Connection slot taken at accept. Released when this function returns,
    // so it covers the upgrade and then the whole connection.
    mut permit: crate::security::AcceptPermit,
    inbound_tx: flume::Sender<InboundMessage>,
    connection_map: Arc<DashMap<ConnectionId, SendQueue>>,
    stream_connections: StreamConnections,
    close_tx: Option<flume::Sender<u64>>,
) {
    use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
    use tokio_tungstenite::tungstenite::http::HeaderValue;

    // The ACL cleared this source at accept; for WSS the TLS handshake has run
    // since, which is long enough for a sibling connection from the same burst
    // to have banned it. Re-check before spending an upgrade on the peer.
    if crate::security::is_source_banned(remote_addr.ip()) {
        debug!("{transport_variant} dropping {remote_addr}: source banned during its handshake");
        return;
    }

    // RFC 7118 §4: a SIP-over-WebSocket server MUST confirm the "sip"
    // subprotocol the UA offers in `Sec-WebSocket-Protocol`.  Without it,
    // browser / JS WebSocket clients (sip.js, JsSIP) abort the connection
    // immediately after the handshake (close 1006).  `accept_async` ignores
    // subprotocols entirely, so negotiate it here.
    let ws_stream = match tokio_tungstenite::accept_hdr_async(
        stream,
        |request: &Request, mut response: Response| {
            let offers_sip = request
                .headers()
                .get("Sec-WebSocket-Protocol")
                .and_then(|value| value.to_str().ok())
                .map(|value| {
                    value
                        .split(',')
                        .any(|proto| proto.trim().eq_ignore_ascii_case("sip"))
                })
                .unwrap_or(false);
            if offers_sip {
                response
                    .headers_mut()
                    .insert("Sec-WebSocket-Protocol", HeaderValue::from_static("sip"));
            }
            Ok(response)
        },
    )
    .await
    {
        Ok(stream) => stream,
        Err(error) => {
            warn!("WebSocket upgrade failed from {}: {}", remote_addr, error);
            // Strong signal, unlike a failed *transport* handshake: the peer got
            // this far, so it completed TLS/TCP on a SIP-over-WebSocket port and
            // then sent something that is not an upgrade. RFC 7118 §5 leaves a
            // conforming client no way to do that.
            crate::security::record_upgrade_failure(
                remote_addr.ip(),
                &transport_variant.to_string(),
            );
            return;
        }
    };
    // Upgrade complete: give the handshake slot back, keep the connection slot
    // for the life of this function.
    permit.handshake_done();

    let (mut ws_sink, mut ws_source) = ws_stream.split();

    // Counts this connection in `siphon_connections_active{transport}` until the
    // guard drops at the end of this function (cancellation included).
    let _connection_gauge = crate::transport::ConnectionGauge::register(transport_variant);

    // Registered before this connection owns anything else, and the ban re-read
    // immediately after: either a ban raised from here on finds this connection,
    // or this check finds the ban. The upgrade above is long enough for a sibling
    // connection to have banned the source since the check at the top, and a
    // WebSocket is where it matters most — it is client-initiated and long-lived
    // (RFC 7118 §5), so a banned UE that never reconnects is never re-checked
    // again (see [`crate::transport::disconnect`]).
    let closer = crate::transport::disconnect::ConnectionCloser::register(
        connection_id,
        remote_addr,
        transport_variant,
    );
    if crate::security::is_source_banned(remote_addr.ip()) {
        debug!("{transport_variant} dropping {remote_addr}: source banned during its upgrade");
        return;
    }

    // Per-connection outbound channel
    let (outbound_tx, mut outbound_rx) =
        crate::transport::send_queue::channel(transport_variant, connection_id);
    outbound_tx.set_endpoints(local_addr, remote_addr);
    connection_map.insert(connection_id, outbound_tx);
    // Register in the unified stream registry so the relay path can reach this
    // UE — for WebSocket this is the *only* way back (client-initiated; RFC 7118
    // §5 / RFC 5626 §5.3).  Keyed by the UE source address, tagged with the
    // WS/WSS transport so a TLS relay never picks it up.
    stream_connections.register_on_listener(
        remote_addr,
        transport_variant,
        connection_id,
        local_addr,
    );

    // Read task: WebSocket frames → InboundMessage (with idle timeout)
    let inbound_tx_clone = inbound_tx.clone();
    let mut read_task = tokio::spawn(async move {
        loop {
            match tokio::time::timeout(CONNECTION_IDLE_TIMEOUT, ws_source.next()).await {
                Ok(Some(Ok(Message::Text(text)))) => {
                    let data = Bytes::from(text);
                    let message = InboundMessage {
                        connection_id,
                        transport: transport_variant,
                        client_transport,
                        local_addr,
                        remote_addr,
                        data,
                    };
                    if let Err(error) = inbound_tx_clone.send_async(message).await {
                        error!("WS inbound enqueue failed: {}", error);
                        break;
                    }
                }
                Ok(Some(Ok(Message::Binary(data)))) => {
                    let message = InboundMessage {
                        connection_id,
                        transport: transport_variant,
                        client_transport,
                        local_addr,
                        remote_addr,
                        data,
                    };
                    if let Err(error) = inbound_tx_clone.send_async(message).await {
                        error!("WS inbound enqueue failed: {}", error);
                        break;
                    }
                }
                Ok(Some(Ok(Message::Close(_)))) => {
                    info!("WS connection {:?} closed by peer", connection_id);
                    break;
                }
                Ok(Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_)))) => {
                    // Ping/Pong handled automatically by tungstenite; resets idle timer
                }
                Ok(Some(Err(error))) => {
                    warn!("WS read error on {:?}: {}", connection_id, error);
                    break;
                }
                Ok(None) => {
                    info!("WS connection {:?} stream ended", connection_id);
                    break;
                }
                Err(_) => {
                    info!(
                        "WS connection {:?} idle timeout ({}s)",
                        connection_id,
                        CONNECTION_IDLE_TIMEOUT.as_secs()
                    );
                    break;
                }
            }
        }
    });

    // Write task: per-connection channel → WebSocket text frames
    let write_timeout = crate::transport::send_queue::write_timeout();
    let mut write_task = tokio::spawn(async move {
        while let Some(data) = outbound_rx.recv().await {
            // RFC 6455 §5.6: a text frame must be valid UTF-8. A SIP body may be
            // binary (RFC 7118 §5 allows both frame types), so a message that is
            // not valid UTF-8 goes out as a binary frame, never lossy-converted.
            let frame = match std::str::from_utf8(&data) {
                Ok(text) => Message::text(text),
                Err(_) => Message::Binary(data),
            };
            // Bounded: a browser or gateway that stops reading its socket leaves
            // this send blocked forever, pinning the connection and its
            // `connection_map` entry for the life of the process.
            match tokio::time::timeout(write_timeout, ws_sink.send(frame)).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    warn!("WS write error on {:?}: {}", connection_id, error);
                    break;
                }
                // The peer is not draining the connection: close it as stuck.
                Err(_) => {
                    outbound_rx.stalled(remote_addr);
                    break;
                }
            }
        }
    });

    // Wait for either half to close — or for the UE's source to be banned —
    // then clean up.
    tokio::select! {
        _ = &mut read_task => {}
        _ = &mut write_task => {}
        // The source was banned while this connection was established. Nothing
        // is sent to it, not even a close frame: the ban is the answer.
        // `close_banned_source` already logged the connection and why.
        _ = closer.closed() => {}
    }

    // Both halves go, whichever arm ran. The split halves share the stream, so
    // the socket lives until the last of them drops — leaving one detached, as
    // dropping its `JoinHandle` here does, leaves a connection open that
    // everything below has already forgotten: on the ban arm the very connection
    // the ban exists to end, and on the write arm a reader holding the socket
    // until the 300 s idle timeout.
    read_task.abort();
    write_task.abort();

    connection_map.remove(&connection_id);
    stream_connections.unregister(&remote_addr, transport_variant, connection_id);
    // RFC 5626 §4.2.2 flow failure: notify the registrar so it can deregister
    // any binding that arrived on this WS/WSS connection.  Best-effort.
    if let Some(close_tx) = &close_tx {
        let _ = close_tx.send(connection_id.0);
    }
    info!("WS connection {:?} cleaned up", connection_id);
}

/// Spawn a plain WebSocket (WS) listener.
///
/// Returns the address the listener bound, which carries the port the kernel
/// picked when `local_addr` asks for port 0.
pub async fn listen(
    local_addr: SocketAddr,
    inbound_tx: flume::Sender<InboundMessage>,
    outbound_rx: flume::Receiver<OutboundMessage>,
    connection_map: Arc<DashMap<ConnectionId, SendQueue>>,
    acl: Arc<TransportAcl>,
    stream_connections: StreamConnections,
    tos: Option<u32>,
    close_tx: Option<flume::Sender<u64>>,
    // When set, this listener sits behind a connection-terminating front and
    // every connection must open with a PROXY header from one of these senders.
    proxy_protocol: Option<Arc<ProxyProtocolAcl>>,
) -> std::io::Result<SocketAddr> {
    // Bind before spawning, so that awaiting `listen` means the socket is
    // already accepting. With the bind inside the task, the caller returned
    // first and the listener appeared whenever the runtime got round to it —
    // a peer (or a test) could connect in between and be refused. It also
    // means a bind failure is ordered before the caller continues instead of
    // surfacing as a listener that silently never exists, and before any task
    // is spawned that a failed listener would leave behind.
    let listener = bind_tcp_listener(local_addr, tos)?;
    let bound = listener.local_addr()?;
    info!("WS listener on {}", bound);

    spawn_outbound_distributor(
        outbound_rx,
        connection_map.clone(),
        Transport::WebSocket,
        None,
    );

    let mut accept_backoff = crate::transport::accept_backoff::AcceptBackoff::new("ws", bound);
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((mut tcp_stream, remote_addr)) => {
                    accept_backoff.on_success();
                    if !acl.is_allowed(remote_addr.ip()) {
                        continue;
                    }
                    // A listener behind a front talks to the front and nobody
                    // else. Refused before the spawn; not a ban signal, since
                    // the likeliest cause is a second front never added.
                    if let Some(allowlist) = &proxy_protocol {
                        if !allowlist.allows(remote_addr.ip()) {
                            warn!(
                                "WS refusing {remote_addr} on the proxy_protocol listener \
                                 {bound}: not in proxy_protocol.from"
                            );
                            continue;
                        }
                    }
                    // See the TLS listener for why this is taken here, before
                    // the spawn, and dropped silently rather than banned.
                    let permit = match crate::security::try_accept_connection(remote_addr.ip()) {
                        Ok(permit) => permit,
                        Err(reason) => {
                            debug!("WS refused {remote_addr} by connection limit: {reason}");
                            crate::security::record_connection_refused(reason);
                            continue;
                        }
                    };
                    let connection_id = next_connection_id();
                    let inbound_tx = inbound_tx.clone();
                    let connection_map = connection_map.clone();
                    let stream_connections = stream_connections.clone();
                    let close_tx = close_tx.clone();
                    let proxy_protocol = proxy_protocol.clone();
                    let acl = Arc::clone(&acl);

                    configure_tcp_socket(&tcp_stream, tos);

                    tokio::spawn(async move {
                        let local = tcp_stream.local_addr().unwrap_or(bound);
                        // Before the upgrade: the header precedes the GET, and
                        // the client address it carries is what every consumer
                        // downstream keys on.
                        let (remote_addr, edge_tls, replay) = if proxy_protocol.is_some() {
                            match accept_proxied(
                                &mut tcp_stream,
                                remote_addr,
                                Transport::WebSocket,
                                &bound.to_string(),
                            )
                            .await
                            {
                                Some(accepted) => accepted,
                                None => return,
                            }
                        } else {
                            (remote_addr, None, bytes::BytesMut::new())
                        };
                        // Re-check the client the header named, before an upgrade
                        // is spent on it: the accept loop could only test the
                        // front, where the ceiling never trips and a ban never
                        // matches.
                        let mut permit = permit;
                        if proxy_protocol.is_some() {
                            match crate::transport::proxy_protocol::admit_proxied_client(
                                remote_addr,
                                &acl,
                                Transport::WebSocket,
                            ) {
                                Some(client_permit) => permit = client_permit,
                                None => return,
                            }
                        }
                        // A browser that reached the front over WSS arrives here
                        // as plain WS; the TLV is the only record of that.
                        let client_transport = crate::transport::proxy_protocol::client_transport(
                            edge_tls.as_ref(),
                            Transport::WebSocket,
                        );
                        info!("WS accepted {} as {:?}", remote_addr, connection_id);
                        handle_connection(
                            PrefixedStream::new(tcp_stream, replay),
                            Transport::WebSocket,
                            client_transport,
                            connection_id,
                            local,
                            remote_addr,
                            permit,
                            inbound_tx,
                            connection_map,
                            stream_connections,
                            close_tx,
                        )
                        .await;
                    });
                }
                Err(error) => accept_backoff.on_error(&error).await,
            }
        }
    });

    Ok(bound)
}

/// Spawn a secure WebSocket (WSS) listener. Reuses the TLS cert from
/// the top-level `tls:` config block via `transport::tls::build_tls_acceptor`.
///
/// Returns the address the listener bound, which carries the port the kernel
/// picked when `local_addr` asks for port 0.
pub async fn listen_secure(
    local_addr: SocketAddr,
    tls_config: &TlsServerConfig,
    inbound_tx: flume::Sender<InboundMessage>,
    outbound_rx: flume::Receiver<OutboundMessage>,
    connection_map: Arc<DashMap<ConnectionId, SendQueue>>,
    acl: Arc<TransportAcl>,
    stream_connections: StreamConnections,
    tos: Option<u32>,
    close_tx: Option<flume::Sender<u64>>,
    // When set, this listener sits behind a connection-terminating front and
    // every connection must open with a PROXY header from one of these senders.
    proxy_protocol: Option<Arc<ProxyProtocolAcl>>,
) -> std::io::Result<SocketAddr> {
    let acceptor =
        crate::transport::tls::build_hot_reload_acceptor(tls_config).unwrap_or_else(|error| {
            eprintln!("Failed to build TLS acceptor for WSS: {error}");
            std::process::exit(1);
        });

    // Bind before spawning, so that awaiting `listen` means the socket is
    // already accepting. With the bind inside the task, the caller returned
    // first and the listener appeared whenever the runtime got round to it —
    // a peer (or a test) could connect in between and be refused. It also
    // means a bind failure is ordered before the caller continues instead of
    // surfacing as a listener that silently never exists, and before any task
    // is spawned that a failed listener would leave behind.
    let listener = bind_tcp_listener(local_addr, tos)?;
    let bound = listener.local_addr()?;
    info!("WSS listener on {}", bound);

    spawn_outbound_distributor(
        outbound_rx,
        connection_map.clone(),
        Transport::WebSocketSecure,
        None,
    );

    let mut accept_backoff = crate::transport::accept_backoff::AcceptBackoff::new("wss", bound);
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((mut tcp_stream, remote_addr)) => {
                    accept_backoff.on_success();
                    if !acl.is_allowed(remote_addr.ip()) {
                        continue;
                    }
                    // A listener behind a front talks to the front and nobody
                    // else. Refused before the spawn; not a ban signal, since
                    // the likeliest cause is a second front never added.
                    if let Some(allowlist) = &proxy_protocol {
                        if !allowlist.allows(remote_addr.ip()) {
                            warn!(
                                "WSS refusing {remote_addr} on the proxy_protocol listener \
                                 {bound}: not in proxy_protocol.from"
                            );
                            continue;
                        }
                    }
                    // See the TLS listener for why this is taken here, before
                    // the spawn, and dropped silently rather than banned.
                    let permit = match crate::security::try_accept_connection(remote_addr.ip()) {
                        Ok(permit) => permit,
                        Err(reason) => {
                            debug!("WSS refused {remote_addr} by connection limit: {reason}");
                            crate::security::record_connection_refused(reason);
                            continue;
                        }
                    };
                    // Hot-reloadable acceptor — read the live one each accept.
                    let acceptor = (**acceptor.load()).clone();
                    let inbound_tx = inbound_tx.clone();
                    let connection_map = connection_map.clone();
                    let stream_connections = stream_connections.clone();
                    let close_tx = close_tx.clone();
                    let proxy_protocol = proxy_protocol.clone();
                    let acl = Arc::clone(&acl);

                    configure_tcp_socket(&tcp_stream, tos);

                    tokio::spawn(async move {
                        // Captured before wrapping: `get_ref().0` stops being
                        // the `TcpStream` once a `PrefixedStream` is inside.
                        let local = tcp_stream.local_addr().unwrap_or(bound);
                        // Cleartext, ahead of the ClientHello — the ordering
                        // that lets a front re-encrypt and still convey the
                        // phone's address.
                        let (remote_addr, edge_tls, replay) = if proxy_protocol.is_some() {
                            match accept_proxied(
                                &mut tcp_stream,
                                remote_addr,
                                Transport::WebSocketSecure,
                                &bound.to_string(),
                            )
                            .await
                            {
                                Some(accepted) => accepted,
                                None => return,
                            }
                        } else {
                            (remote_addr, None, bytes::BytesMut::new())
                        };
                        // Re-check the client the header named, before the
                        // handshake: the accept loop could only test the front,
                        // where the per-source ceiling never trips and a ban
                        // never matches, so a banned client costs no TLS here.
                        let mut permit = permit;
                        if proxy_protocol.is_some() {
                            match crate::transport::proxy_protocol::admit_proxied_client(
                                remote_addr,
                                &acl,
                                Transport::WebSocketSecure,
                            ) {
                                Some(client_permit) => permit = client_permit,
                                None => return,
                            }
                        }
                        let client_transport = crate::transport::proxy_protocol::client_transport(
                            edge_tls.as_ref(),
                            Transport::WebSocketSecure,
                        );
                        let tcp_stream = PrefixedStream::new(tcp_stream, replay);
                        // TLS handshake first, bounded the same way the TLS and
                        // mux listeners bound theirs — a peer that connects and
                        // then stalls mid-handshake (slowloris) must not be able
                        // to pin a task and a socket with nothing to reap it.
                        let tls_stream = match tokio::time::timeout(
                            crate::transport::tls::TLS_HANDSHAKE_TIMEOUT,
                            acceptor.accept(tcp_stream),
                        )
                        .await
                        {
                            Ok(Ok(stream)) => stream,
                            Ok(Err(error)) => {
                                warn!("WSS TLS handshake failed from {}: {}", remote_addr, error);
                                crate::security::record_handshake_failure(remote_addr.ip(), "WSS");
                                return;
                            }
                            Err(_) => {
                                warn!("WSS TLS handshake timed out from {remote_addr}");
                                crate::security::record_handshake_failure(remote_addr.ip(), "WSS");
                                return;
                            }
                        };

                        let connection_id = next_connection_id();
                        info!("WSS accepted {} as {:?}", remote_addr, connection_id);

                        handle_connection(
                            tls_stream,
                            Transport::WebSocketSecure,
                            client_transport,
                            connection_id,
                            local,
                            remote_addr,
                            permit,
                            inbound_tx,
                            connection_map,
                            stream_connections,
                            close_tx,
                        )
                        .await;
                    });
                }
                Err(error) => accept_backoff.on_error(&error).await,
            }
        }
    });

    Ok(bound)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn test_acl() -> Arc<TransportAcl> {
        Arc::new(TransportAcl::new(vec![], vec![]))
    }

    /// Loopback, port 0: the kernel picks the port and `listen` returns it.
    fn any_loopback_port() -> SocketAddr {
        "127.0.0.1:0".parse().unwrap()
    }

    /// A WebSocket connection's cleanup removes its own registry entry, never
    /// one a later connection from the same address put there.
    ///
    /// The registry is the only way back to a WebSocket UE (RFC 7118 §5), and it
    /// holds one connection per source address. A UE that reconnects before the
    /// old connection is torn down, or reaches a WS and a WSS listener from one
    /// source address, has the newer connection take the slot over; when the
    /// older one then closed, removing by address alone left the UE with a live
    /// connection that nothing routed to.
    #[tokio::test]
    async fn a_closing_websocket_does_not_unregister_the_one_that_replaced_it() {
        let registry = StreamConnections::new();
        let connection_map: Arc<DashMap<ConnectionId, SendQueue>> = Arc::new(DashMap::new());
        let (inbound_tx, _inbound_rx) = flume::unbounded();
        let local_addr: SocketAddr = "127.0.0.1:5062".parse().unwrap();
        let remote_addr: SocketAddr = "198.51.100.231:50462".parse().unwrap();

        let connect = |connection_id: ConnectionId| {
            let (client, server) = tokio::io::duplex(16 * 1024);
            let permit = crate::security::try_accept_connection(remote_addr.ip())
                .expect("no connection limit applies to this test");
            let served = tokio::spawn(handle_connection(
                server,
                Transport::WebSocket,
                None,
                connection_id,
                local_addr,
                remote_addr,
                permit,
                inbound_tx.clone(),
                Arc::clone(&connection_map),
                registry.clone(),
                None,
            ));
            let registry = registry.clone();
            async move {
                let (websocket, _) =
                    tokio_tungstenite::client_async("ws://127.0.0.1:5062/", client)
                        .await
                        .expect("the WebSocket upgrade must succeed");
                tokio::time::timeout(std::time::Duration::from_secs(10), async {
                    while registry.get(&remote_addr, Transport::WebSocket) != Some(connection_id) {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .expect("the connection must register");
                (websocket, served)
            }
        };

        let (old_websocket, old_served) = connect(ConnectionId(501)).await;
        let (_replacement_websocket, _replacement_served) = connect(ConnectionId(502)).await;

        drop(old_websocket);
        tokio::time::timeout(std::time::Duration::from_secs(10), old_served)
            .await
            .expect("the old connection must end once its peer closes")
            .expect("the old connection's task must not panic");

        assert_eq!(
            registry.get(&remote_addr, Transport::WebSocket),
            Some(ConnectionId(502)),
            "the old connection's cleanup unregistered the live connection that replaced it"
        );
    }

    /// The WebSocket half of the ban close: a ban raised while a UE is holding
    /// its connection open closes it, rather than leaving it to keep trying
    /// passwords on a connection nothing re-checks.
    ///
    /// Drives `handle_connection` directly, which is also what the WSS listener
    /// and the mux's WebSocket arm run, so all three are covered here; the raw
    /// SIP transports go through `serve_sip_stream` and are covered in
    /// [`crate::transport::stream`].
    #[tokio::test]
    async fn a_ban_closes_a_websocket_the_banned_ue_is_holding_open() {
        // Threshold 1: the first rejected credential bans.
        let store = Arc::new(crate::security::AutoBanStore::new(
            1,
            600,
            300,
            &[],
            1,
            0,
            3600,
        ));
        let registry = StreamConnections::new();
        let connection_map: Arc<DashMap<ConnectionId, SendQueue>> = Arc::new(DashMap::new());
        let (inbound_tx, _inbound_rx) = flume::unbounded();
        let local_addr: SocketAddr = "127.0.0.1:5062".parse().expect("a test address");
        let remote_addr: SocketAddr = "203.0.113.24:50462".parse().expect("a test address");
        let connection_id = ConnectionId(601);

        let (client, server) = tokio::io::duplex(16 * 1024);
        let permit = crate::security::try_accept_connection(remote_addr.ip())
            .expect("no connection limit applies to this test");
        let served = tokio::spawn(handle_connection(
            server,
            Transport::WebSocket,
            None,
            connection_id,
            local_addr,
            remote_addr,
            permit,
            inbound_tx,
            Arc::clone(&connection_map),
            registry.clone(),
            None,
        ));
        let (mut websocket, _) = tokio_tungstenite::client_async("ws://127.0.0.1:5062/", client)
            .await
            .expect("the WebSocket upgrade must succeed");
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while registry.get(&remote_addr, Transport::WebSocket) != Some(connection_id) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the connection must register");

        assert!(
            store.record_strong_failure(remote_addr.ip()),
            "one high-confidence signal against a threshold of 1 must ban"
        );

        tokio::time::timeout(std::time::Duration::from_secs(10), served)
            .await
            .expect("the banned UE's open connection must be closed")
            .expect("the connection task must not panic");
        assert!(!connection_map.contains_key(&connection_id));
        assert!(registry.get(&remote_addr, Transport::WebSocket).is_none());
        let ended = tokio::time::timeout(std::time::Duration::from_secs(10), websocket.next())
            .await
            .expect("the UE's end of the connection must not be left hanging");
        assert!(
            !matches!(ended, Some(Ok(_))),
            "the UE must see its connection end, got {ended:?}"
        );
    }

    #[tokio::test]
    async fn ws_connection_lifecycle() {
        let (inbound_tx, inbound_rx) = flume::unbounded();
        let (_outbound_tx, outbound_rx) = flume::unbounded::<OutboundMessage>();
        let connection_map: Arc<DashMap<ConnectionId, SendQueue>> = Arc::new(DashMap::new());

        let addr = listen(
            any_loopback_port(),
            inbound_tx,
            outbound_rx,
            Arc::clone(&connection_map),
            test_acl(),
            StreamConnections::new(),
            None,
            None,
            None,
        )
        .await
        .expect("ws listener must bind");
        assert_ne!(addr.port(), 0, "listen must return the port it bound");

        // Connect as a WebSocket client
        let url = format!("ws://127.0.0.1:{}", addr.port());
        let (mut ws_stream, _response) = tokio_tungstenite::connect_async(&url)
            .await
            .expect("WS connect failed");

        // Send a SIP REGISTER as a text frame
        let sip_message = concat!(
            "REGISTER sip:example.com SIP/2.0\r\n",
            "Via: SIP/2.0/WS 10.0.0.1:5060;branch=z9hG4bK776\r\n",
            "From: <sip:alice@example.com>;tag=abc123\r\n",
            "To: <sip:alice@example.com>\r\n",
            "Call-ID: test-ws-lifecycle@example.com\r\n",
            "CSeq: 1 REGISTER\r\n",
            "Content-Length: 0\r\n",
            "\r\n",
        );
        ws_stream.send(Message::text(sip_message)).await.unwrap();

        // Receive the inbound message
        let message =
            tokio::time::timeout(std::time::Duration::from_secs(2), inbound_rx.recv_async())
                .await
                .expect("timed out waiting for inbound message")
                .expect("inbound channel closed");

        assert_eq!(message.transport, Transport::WebSocket);
        assert_eq!(message.local_addr, addr);
        assert!(!message.data.is_empty());
        let data_str = String::from_utf8_lossy(&message.data);
        assert!(
            data_str.contains("REGISTER"),
            "expected REGISTER in data: {}",
            data_str
        );

        // Verify connection is tracked
        assert!(connection_map.contains_key(&message.connection_id));
    }

    #[tokio::test]
    async fn ws_registers_in_stream_connections_and_clears_on_close() {
        // RFC 7118 §5 / RFC 5626 §5.3: a WS connection must appear in the
        // unified stream registry (keyed by UE source address, tagged WS) so
        // the relay path can reach the UE — the only way back over WebSocket —
        // and must clear on close so a stale flow reports dead.
        let (inbound_tx, inbound_rx) = flume::unbounded();
        let (_outbound_tx, outbound_rx) = flume::unbounded::<OutboundMessage>();
        let connection_map: Arc<DashMap<ConnectionId, SendQueue>> = Arc::new(DashMap::new());
        let registry = StreamConnections::new();

        let addr = listen(
            any_loopback_port(),
            inbound_tx,
            outbound_rx,
            Arc::clone(&connection_map),
            test_acl(),
            registry.clone(),
            None,
            None,
            None,
        )
        .await
        .expect("ws listener must bind");

        let url = format!("ws://127.0.0.1:{}", addr.port());
        let (mut ws_stream, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        ws_stream
            .send(Message::text("REGISTER sip:test SIP/2.0\r\n\r\n"))
            .await
            .unwrap();
        let message =
            tokio::time::timeout(std::time::Duration::from_secs(2), inbound_rx.recv_async())
                .await
                .unwrap()
                .unwrap();

        // The UE source address is the registry key; the relay path reuses it.
        assert_eq!(
            registry.reuse(message.remote_addr, Transport::WebSocket),
            Some(message.connection_id),
            "WS connection must be registered for MT routing"
        );
        assert!(registry.is_alive(
            message.remote_addr,
            Transport::WebSocket,
            message.connection_id
        ));
        // Must never be handed back for a TLS relay.
        assert_eq!(registry.reuse(message.remote_addr, Transport::Tls), None);

        // Close → registry entry must clear (RFC 5626 §4.2.2 flow failure).
        ws_stream.close(None).await.ok();
        drop(ws_stream);
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        assert_eq!(
            registry.reuse(message.remote_addr, Transport::WebSocket),
            None,
            "registry entry must clear on connection close"
        );
    }

    #[tokio::test]
    async fn ws_echoes_sip_subprotocol() {
        // RFC 7118 §4: a UA that offers the "sip" subprotocol must get it back
        // in the handshake response, or browser/JS WebSocket clients (sip.js,
        // JsSIP) abort the connection right after the upgrade (close 1006).
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        use tokio_tungstenite::tungstenite::http::HeaderValue;

        let (inbound_tx, _inbound_rx) = flume::unbounded();
        let (_outbound_tx, outbound_rx) = flume::unbounded::<OutboundMessage>();
        let connection_map: Arc<DashMap<ConnectionId, SendQueue>> = Arc::new(DashMap::new());

        let addr = listen(
            any_loopback_port(),
            inbound_tx,
            outbound_rx,
            Arc::clone(&connection_map),
            test_acl(),
            StreamConnections::new(),
            None,
            None,
            None,
        )
        .await
        .expect("ws listener must bind");

        let mut request = format!("ws://127.0.0.1:{}", addr.port())
            .into_client_request()
            .unwrap();
        request
            .headers_mut()
            .insert("Sec-WebSocket-Protocol", HeaderValue::from_static("sip"));
        let (_ws_stream, response) = tokio_tungstenite::connect_async(request)
            .await
            .expect("WS connect offering the sip subprotocol failed");
        assert_eq!(
            response
                .headers()
                .get("Sec-WebSocket-Protocol")
                .and_then(|value| value.to_str().ok()),
            Some("sip"),
            "server must echo the sip subprotocol (RFC 7118 §4)"
        );
    }

    #[tokio::test]
    async fn ws_connection_cleanup() {
        let (inbound_tx, inbound_rx) = flume::unbounded();
        let (_outbound_tx, outbound_rx) = flume::unbounded::<OutboundMessage>();
        let connection_map: Arc<DashMap<ConnectionId, SendQueue>> = Arc::new(DashMap::new());

        let addr = listen(
            any_loopback_port(),
            inbound_tx,
            outbound_rx,
            Arc::clone(&connection_map),
            test_acl(),
            StreamConnections::new(),
            None,
            None,
            None,
        )
        .await
        .expect("ws listener must bind");

        let url = format!("ws://127.0.0.1:{}", addr.port());
        let (mut ws_stream, _) = tokio_tungstenite::connect_async(&url).await.unwrap();

        // Send data so the connection gets an ID
        ws_stream
            .send(Message::text("REGISTER sip:test SIP/2.0\r\n\r\n"))
            .await
            .unwrap();
        let message =
            tokio::time::timeout(std::time::Duration::from_secs(2), inbound_rx.recv_async())
                .await
                .unwrap()
                .unwrap();

        let connection_id = message.connection_id;
        assert!(connection_map.contains_key(&connection_id));

        // Close the WebSocket
        ws_stream.close(None).await.ok();
        drop(ws_stream);

        // Wait for cleanup
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;

        assert!(
            !connection_map.contains_key(&connection_id),
            "connection should have been cleaned up after client close"
        );
    }

    #[tokio::test]
    async fn ws_binary_frame_accepted() {
        let (inbound_tx, inbound_rx) = flume::unbounded();
        let (_outbound_tx, outbound_rx) = flume::unbounded::<OutboundMessage>();
        let connection_map: Arc<DashMap<ConnectionId, SendQueue>> = Arc::new(DashMap::new());

        let addr = listen(
            any_loopback_port(),
            inbound_tx,
            outbound_rx,
            Arc::clone(&connection_map),
            test_acl(),
            StreamConnections::new(),
            None,
            None,
            None,
        )
        .await
        .expect("ws listener must bind");

        let url = format!("ws://127.0.0.1:{}", addr.port());
        let (mut ws_stream, _) = tokio_tungstenite::connect_async(&url).await.unwrap();

        // Send as binary frame (some WebRTC UAs do this)
        ws_stream
            .send(Message::binary(&b"OPTIONS sip:test SIP/2.0\r\n\r\n"[..]))
            .await
            .unwrap();

        let message =
            tokio::time::timeout(std::time::Duration::from_secs(2), inbound_rx.recv_async())
                .await
                .unwrap()
                .unwrap();

        assert_eq!(message.transport, Transport::WebSocket);
        let data_str = String::from_utf8_lossy(&message.data);
        assert!(data_str.contains("OPTIONS"));
    }

    /// Connects a client, sends one inbound frame so the server registers the
    /// connection, and returns the client plus the server's send queue for it.
    async fn connected_client_with_queue() -> (
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        SendQueue,
        flume::Receiver<InboundMessage>,
    ) {
        let (inbound_tx, inbound_rx) = flume::unbounded();
        let (_outbound_tx, outbound_rx) = flume::unbounded::<OutboundMessage>();
        let connection_map: Arc<DashMap<ConnectionId, SendQueue>> = Arc::new(DashMap::new());
        let addr = listen(
            any_loopback_port(),
            inbound_tx,
            outbound_rx,
            Arc::clone(&connection_map),
            test_acl(),
            StreamConnections::new(),
            None,
            None,
            None,
        )
        .await
        .expect("ws listener must bind");
        let url = format!("ws://127.0.0.1:{}", addr.port());
        let (mut ws_stream, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        ws_stream
            .send(Message::text("REGISTER sip:test SIP/2.0\r\n\r\n"))
            .await
            .unwrap();
        let message =
            tokio::time::timeout(std::time::Duration::from_secs(2), inbound_rx.recv_async())
                .await
                .unwrap()
                .unwrap();
        let queue = connection_map
            .get(&message.connection_id)
            .expect("connection registered")
            .value()
            .clone();
        (ws_stream, queue, inbound_rx)
    }

    fn message_with_body(body: &[u8]) -> Vec<u8> {
        let mut wire = format!(
            concat!(
                "MESSAGE sip:bob@example.com SIP/2.0\r\n",
                "Via: SIP/2.0/WS 192.0.2.1:5060;branch=z9hG4bK1\r\n",
                "From: <sip:alice@example.com>;tag=a\r\n",
                "To: <sip:bob@example.com>\r\n",
                "Call-ID: binary-body@example.com\r\n",
                "CSeq: 1 MESSAGE\r\n",
                "Content-Type: application/octet-stream\r\n",
                "Content-Length: {}\r\n",
                "\r\n",
            ),
            body.len()
        )
        .into_bytes();
        wire.extend_from_slice(body);
        wire
    }

    #[tokio::test]
    async fn ws_non_utf8_body_is_sent_as_binary_frame_unchanged() {
        // RFC 7118 §5 allows text or binary frames; RFC 6455 §5.6 requires a
        // text frame to be valid UTF-8, so octets like 0xC0 0xFF must go in a
        // binary frame, never lossy-converted to U+FFFD.
        let (mut client, queue, _inbound_rx) = connected_client_with_queue().await;
        let body = [0x01, 0xC0, 0xFF, 0x80, 0x00, 0x7F];
        let wire = message_with_body(&body);
        queue.try_send(Bytes::from(wire.clone())).unwrap();
        let frame = tokio::time::timeout(std::time::Duration::from_secs(2), client.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        match frame {
            Message::Binary(data) => {
                assert_eq!(data.as_ref(), wire.as_slice());
                assert!(data.ends_with(&body));
                let head = String::from_utf8_lossy(&data[..data.len() - body.len()]).into_owned();
                assert!(head.contains("Content-Length: 6\r\n"));
            }
            other => panic!("expected a binary frame, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn ws_utf8_message_is_still_sent_as_text_frame() {
        let (mut client, queue, _inbound_rx) = connected_client_with_queue().await;
        let wire = message_with_body("h\u{e9}llo".as_bytes());
        queue.try_send(Bytes::from(wire.clone())).unwrap();
        let frame = tokio::time::timeout(std::time::Duration::from_secs(2), client.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        match frame {
            Message::Text(text) => assert_eq!(text.as_bytes(), wire.as_slice()),
            other => panic!("expected a text frame, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn ws_inbound_binary_frame_with_non_utf8_body_is_delivered_unchanged() {
        let (mut client, _queue, inbound_rx) = connected_client_with_queue().await;
        let wire = message_with_body(&[0xC0, 0xFF, 0xFE, 0x00]);
        client
            .send(Message::binary(Bytes::from(wire.clone())))
            .await
            .unwrap();
        let message =
            tokio::time::timeout(std::time::Duration::from_secs(2), inbound_rx.recv_async())
                .await
                .unwrap()
                .unwrap();
        assert_eq!(message.data.as_ref(), wire.as_slice());
    }

    #[tokio::test]
    async fn wss_connection_lifecycle() {
        let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
        use tokio_rustls::rustls;
        use tokio_rustls::TlsConnector;

        let directory = tempfile::tempdir().unwrap();
        let tls_config = write_test_cert(&directory);

        let (inbound_tx, inbound_rx) = flume::unbounded();
        let (_outbound_tx, outbound_rx) = flume::unbounded::<OutboundMessage>();
        let connection_map: Arc<DashMap<ConnectionId, SendQueue>> = Arc::new(DashMap::new());

        let addr = listen_secure(
            any_loopback_port(),
            &tls_config,
            inbound_tx,
            outbound_rx,
            Arc::clone(&connection_map),
            test_acl(),
            StreamConnections::new(),
            None,
            None,
            None,
        )
        .await
        .expect("ws listener must bind");
        assert_ne!(addr.port(), 0, "listen must return the port it bound");

        // Build a TLS client config that trusts our self-signed cert
        let cert_pem = std::fs::read(&tls_config.certificate).unwrap();
        let mut cursor = std::io::Cursor::new(cert_pem);
        use rustls_pki_types::pem::PemObject;
        let certs: Vec<_> = rustls_pki_types::CertificateDer::pem_reader_iter(&mut cursor)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let mut root_store = rustls::RootCertStore::empty();
        for cert in &certs {
            root_store.add(cert.clone()).unwrap();
        }
        let client_config = rustls::ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let tls_connector = TlsConnector::from(Arc::new(client_config));

        // Manual TLS connect then WebSocket upgrade
        let tcp_stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let tls_stream = tls_connector
            .connect(server_name, tcp_stream)
            .await
            .unwrap();

        let url = format!("wss://localhost:{}", addr.port());
        let request = url.parse::<http::Uri>().unwrap();
        let (mut ws_stream, _) = tokio_tungstenite::client_async(request, tls_stream)
            .await
            .expect("WSS WebSocket upgrade failed");

        // Send SIP REGISTER
        let sip_message = concat!(
            "REGISTER sip:example.com SIP/2.0\r\n",
            "Via: SIP/2.0/WSS 10.0.0.1:5061;branch=z9hG4bK777\r\n",
            "From: <sip:bob@example.com>;tag=def456\r\n",
            "To: <sip:bob@example.com>\r\n",
            "Call-ID: test-wss-lifecycle@example.com\r\n",
            "CSeq: 1 REGISTER\r\n",
            "Content-Length: 0\r\n",
            "\r\n",
        );
        ws_stream.send(Message::text(sip_message)).await.unwrap();

        let message =
            tokio::time::timeout(std::time::Duration::from_secs(2), inbound_rx.recv_async())
                .await
                .expect("timed out")
                .expect("channel closed");

        assert_eq!(message.transport, Transport::WebSocketSecure);
        let data_str = String::from_utf8_lossy(&message.data);
        assert!(data_str.contains("REGISTER"));
        assert!(connection_map.contains_key(&message.connection_id));
    }

    fn generate_test_cert() -> (String, String) {
        let key_pair = rcgen::KeyPair::generate().expect("keygen");
        let certificate_params = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .expect("failed to create cert params");
        let certificate = certificate_params
            .self_signed(&key_pair)
            .expect("self-sign");
        (certificate.pem(), key_pair.serialize_pem())
    }

    fn write_test_cert(directory: &tempfile::TempDir) -> TlsServerConfig {
        let (cert_pem, key_pem) = generate_test_cert();
        let cert_path = directory.path().join("cert.pem");
        let key_path = directory.path().join("key.pem");
        std::fs::write(&cert_path, &cert_pem).unwrap();
        std::fs::write(&key_path, &key_pem).unwrap();
        TlsServerConfig {
            certificate: cert_path.to_str().unwrap().to_string(),
            private_key: key_path.to_str().unwrap().to_string(),
            certificates: vec![],
            method: crate::config::TlsMethod::default(),
            verify_client: false,
            client_ca: None,
            client_subject: Vec::new(),
            client_certificate: None,
            client_private_key: None,
            verify_server: false,
            server_ca: None,
        }
    }
}
