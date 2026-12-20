//! Shared plumbing for the connection-oriented (stream) transports: TCP, TLS,
//! WS and WSS.
//!
//! Three pieces live here, all of them previously duplicated between
//! [`super::tcp`], [`super::tls`] and [`super::ws`]:
//!
//! * [`spawn_outbound_distributor`] — the single task per listener that fans
//!   outbound messages out to per-connection senders (with the optional
//!   [`ConnectionPool`] fallback when no inbound connection matches).
//! * [`serve_sip_stream`] — the per-connection read/write pair that frames
//!   inbound bytes into SIP messages (RFC 3261 §18.3), answers RFC 5626 §4.4.1
//!   CRLF keepalives, and cleans up both registries on close.
//! * [`sniff_stream`] / [`PrefixedStream`] — first-line protocol detection, so
//!   one listening socket can carry raw SIP *and* SIP-over-WebSocket
//!   (RFC 7118). See [`super::mux`] for the listener that uses them.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use dashmap::DashMap;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;
use tracing::{debug, error, warn};

use crate::transport::crlf_keepalive::{drain_leading_crlf_keepalives, CrlfPongTracker};
use crate::transport::pool::ConnectionPool;
use crate::transport::response_route;
use crate::transport::send_queue::{self, SendQueue, TrySendError};
use crate::transport::tcp::{frame_sip_message, FrameVerdict};
use crate::transport::{
    ConnectionId, InboundMessage, OutboundMessage, StreamConnections, Transport,
    CONNECTION_IDLE_TIMEOUT,
};

/// Create a listening TCP socket with `SO_REUSEADDR`/`SO_REUSEPORT` and the
/// optional DSCP marking applied *before* bind.
///
/// `SO_REUSEPORT` lets the outbound connection pool bind the same address, so
/// siphon can originate connections from its well-known SIP port. Note that it
/// also means two listeners on one address both bind successfully and the
/// kernel load-balances accepts between them — which is why sharing a port
/// between protocols goes through [`super::mux`] rather than two listeners.
pub(crate) fn bind_tcp_listener(
    local_addr: SocketAddr,
    tos: Option<u32>,
) -> io::Result<tokio::net::TcpListener> {
    let socket = if local_addr.is_ipv6() {
        tokio::net::TcpSocket::new_v6()?
    } else {
        tokio::net::TcpSocket::new_v4()?
    };
    socket.set_reuseaddr(true)?;
    #[cfg(unix)]
    socket.set_reuseport(true)?;
    // DSCP / DiffServ marking (RFC 4594) — family-aware (IP_TOS on v4,
    // IPV6_TCLASS on v6), best-effort so it never fails the listener.
    if let Some(tos) = tos {
        super::apply_tos(&socket2::SockRef::from(&socket), tos);
    }
    socket.bind(local_addr)?;
    socket.listen(1024)
}

/// Per-connection coordinates carried through the stream helpers.
#[derive(Debug, Clone, Copy)]
pub(crate) struct StreamContext {
    /// Transport this connection speaks — stamped on every `InboundMessage`
    /// and used to key the [`StreamConnections`] registry.
    pub transport: Transport,
    /// What the client spoke, when a front's PROXY header said so and it
    /// differs from `transport`. Carried alongside the hop, never over it —
    /// see [`InboundMessage::client_transport`](super::InboundMessage).
    pub client_transport: Option<Transport>,
    pub connection_id: ConnectionId,
    /// Local (listener) address the connection arrived on.
    pub local_addr: SocketAddr,
    /// Peer address.
    pub remote_addr: SocketAddr,
}

/// The source a pool-fallback TCP connect must bind, if any.
///
/// Only an IPsec-protected P-CSCF port.  An ESP-over-TCP SA selector keys on
/// the P-CSCF's exact source port, so a connect toward a UE whose captured flow
/// has closed has to leave from that port, or it matches no SA and never
/// arrives (3GPP TS 33.203).  Everything else stays ephemeral, as the pool has
/// always bound it: `source_local_addr` is stamped on responses too (the
/// listener they arrived on), and a reconnect from a listen port fails with
/// EADDRNOTAVAIL while an earlier connection to a peer that negotiated no TCP
/// timestamps sits in TIME_WAIT on the same 4-tuple (see
/// `ConnectionPool::establish_tcp_connection`).  A source of the other address
/// family can never be bound for the connect.
fn pool_tcp_source(
    source_local_addr: Option<SocketAddr>,
    destination: SocketAddr,
    is_protected: fn(u16) -> bool,
) -> Option<SocketAddr> {
    source_local_addr
        .filter(|source| source.is_ipv4() == destination.is_ipv4() && is_protected(source.port()))
}

/// A pool-fallback send: carries one [`OutboundMessage`] that has no live
/// connection out through the [`ConnectionPool`], connecting if it must.
/// Injected so tests can stand in a destination whose connect never completes.
type FallbackSend =
    Arc<dyn Fn(OutboundMessage) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// The production [`FallbackSend`]: [`send_via_pool`] for `transport`.
fn pool_fallback_send(
    pool: Arc<ConnectionPool>,
    transport: Transport,
    is_protected: fn(u16) -> bool,
) -> FallbackSend {
    Arc::new(move |outbound: OutboundMessage| {
        let pool = Arc::clone(&pool);
        Box::pin(async move { send_via_pool(&pool, transport, is_protected, outbound).await })
    })
}

/// Send one message through the pool, its frames in order on the one
/// connection the pool coalesces to for the destination.  TCP binds the
/// protected source where [`pool_tcp_source`] requires one.
async fn send_via_pool(
    pool: &ConnectionPool,
    transport: Transport,
    is_protected: fn(u16) -> bool,
    outbound: OutboundMessage,
) {
    let destination = outbound.destination;
    let server_name = outbound.server_name.clone();
    let verify_server = outbound.verify_server;
    let requested_connection_id = outbound.connection_id;
    // A registrant UE's own source is bound too: its connection to the P-CSCF
    // leaves from its protected client port (TS 24.229 5.1.1.2.2), see
    // `pool::pinned`.
    let source =
        pool_tcp_source(outbound.source_local_addr, destination, is_protected).or_else(|| {
            outbound.source_local_addr.filter(|source| {
                source.is_ipv4() == destination.is_ipv4() && pool.binds_source(*source)
            })
        });
    let tls_listener = outbound
        .source_local_addr
        .filter(|listener| listener.is_ipv4() == destination.is_ipv4());
    for frame in outbound.into_frames() {
        // Kept for the log line of a failure: a refcount, not a copy.
        let attempted = frame.clone();
        let sent = match transport {
            // A send pinned to a listener (a probe's `probe_listener`, a
            // response to a connection that has since closed) reconnects from
            // that listener, so the peer sees the address it is advertised.
            Transport::Tls => match tls_listener {
                Some(listener) => {
                    pool.send_tls_from(
                        listener,
                        destination,
                        server_name.as_deref(),
                        verify_server,
                        frame,
                    )
                    .await
                }
                None => {
                    pool.send_tls_with_policy(
                        destination,
                        server_name.as_deref(),
                        verify_server,
                        frame,
                    )
                    .await
                }
            },
            Transport::Tcp => match source {
                Some(source) => pool.send_tcp_from(source, destination, frame).await,
                None => pool.send_tcp(destination, frame).await,
            },
            // WS/WSS are client-initiated (RFC 7118 §5): there is no
            // outbound-connect path, so a miss here is a dead UE.
            other => {
                warn!(
                    destination = %destination,
                    connection_id = ?requested_connection_id,
                    "{other} outbound dropped: no live connection and no outbound-connect path for this transport"
                );
                return;
            }
        };
        match sent {
            Ok(connection_id) => {
                debug!(
                    destination = %destination,
                    connection_id = ?connection_id,
                    "{transport} outbound: sent via pool"
                );
            }
            // The pool counted and logged it, once per window, and every
            // frame after it would fail the same way.
            Err(error) if crate::transport::pool::is_destination_down(&error) => {
                debug!(destination = %destination, "{transport} outbound dropped: {error}");
                return;
            }
            Err(error) => {
                // A response has no retransmission of its own on a stream
                // transport, so name the transaction that just lost it.
                match response_route::describe_transaction(&attempted) {
                    Some(transaction) => warn!(
                        destination = %destination,
                        connection_id = ?requested_connection_id,
                        transaction = %transaction,
                        "{transport} outbound pool connect failed, response not delivered: {error}"
                    ),
                    None => warn!(
                        destination = %destination,
                        connection_id = ?requested_connection_id,
                        "{transport} outbound pool connect failed: {error}"
                    ),
                }
                return;
            }
        }
    }
}

/// Readdress a response that has lost its connection to where its sender
/// listens (RFC 3261 §18.2.2, [`response_route`]).
///
/// A response is handed down addressed to where its request came from, which
/// on a stream transport ends in the peer's ephemeral source port. That is
/// right for as long as the connection lives, because the connection is found
/// by its id and the address goes unused. Once the connection is gone the
/// address is all that is left, and a connect to an ephemeral port is refused:
/// the peer listens on the port in the sent-by of its Via. Requests, and
/// anything that travels with one, keep the address they were given.
fn readdress_response(mut outbound: OutboundMessage, transport: Transport) -> OutboundMessage {
    if let Some(target) =
        response_route::reconnect_target(&outbound.data, transport, outbound.destination)
    {
        if target != outbound.destination {
            debug!(
                connection_id = ?outbound.connection_id,
                received_from = %outbound.destination,
                target = %target,
                "{transport} response has no live connection: reconnecting to the sent-by port"
            );
            outbound.destination = target;
        }
    }
    outbound
}

/// Queue depth of one fallback lane: the same bound a live connection's
/// channel has, and shed the same way when a peer cannot keep up.
const FALLBACK_LANE_CAPACITY: usize = 64;

/// How long an empty fallback lane waits for another message before it retires.
const FALLBACK_LANE_IDLE: Duration = Duration::from_secs(1);

/// Pool-fallback sends, each destination on its own serial lane, so the
/// distributor never waits on a connect.
///
/// A fallback send may have to connect, and a connect to a UE that died with its
/// SA still installed gets neither SYN-ACK nor RST, so it runs the pool's full
/// connect timeout.  Awaited on the distributor, that parked every other send
/// the distributor carries — live connections included — behind one dead peer,
/// and the registrar-liveness sweep sends to likely-dead peers by design.  A
/// lane is a task that sends one destination's messages in arrival order, so a
/// dead peer stalls only its own lane.
///
/// Lanes retire once idle.  A lane removes itself from the map only while it
/// holds the map lock and has seen its queue empty, and [`dispatch`] enqueues
/// under the same lock, so no message can land in a lane that is leaving: the
/// store drains to empty, and a destination never has two lanes running at once
/// (which could reorder its messages).
///
/// [`dispatch`]: FallbackLanes::dispatch
struct FallbackLanes {
    lanes: Arc<std::sync::Mutex<HashMap<SocketAddr, FallbackLane>>>,
    send: FallbackSend,
    idle: Duration,
    next_id: u64,
}

struct FallbackLane {
    /// Tells this lane apart from a later one for the same destination, so a
    /// retiring lane only ever removes itself.
    id: u64,
    sender: mpsc::Sender<OutboundMessage>,
}

impl FallbackLanes {
    fn new(send: FallbackSend, idle: Duration) -> Self {
        Self {
            lanes: Arc::new(std::sync::Mutex::new(HashMap::new())),
            send,
            idle,
            next_id: 0,
        }
    }

    /// Queue `outbound` behind any earlier fallback send to the same
    /// destination.  Never awaits.  Returns `false` when the message was shed
    /// because that destination already has a full lane.
    fn dispatch(&mut self, outbound: OutboundMessage) -> bool {
        let destination = outbound.destination;
        let mut lanes = lock_lanes(&self.lanes);
        let outbound = match lanes.get(&destination) {
            Some(lane) => match lane.sender.try_send(outbound) {
                Ok(()) => return true,
                Err(mpsc::error::TrySendError::Full(outbound)) => {
                    warn!(
                        destination = %destination,
                        connection_id = ?outbound.connection_id,
                        "outbound dropped: {FALLBACK_LANE_CAPACITY} sends already queued behind a pool connect to this destination (slow/stuck peer)"
                    );
                    return false;
                }
                // The lane's task ended without retiring, which only a panic
                // can do: replace it.
                Err(mpsc::error::TrySendError::Closed(outbound)) => outbound,
            },
            None => outbound,
        };
        let (sender, receiver) = mpsc::channel(FALLBACK_LANE_CAPACITY);
        if sender.try_send(outbound).is_err() {
            error!(
                destination = %destination,
                "outbound dropped: a new pool-fallback lane refused its first send"
            );
            return false;
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        lanes.insert(destination, FallbackLane { id, sender });
        drop(lanes);
        tokio::spawn(run_fallback_lane(
            Arc::clone(&self.lanes),
            destination,
            id,
            receiver,
            Arc::clone(&self.send),
            self.idle,
        ));
        true
    }

    /// Lanes currently running, for the drain-to-empty leak test.
    #[cfg(test)]
    fn len(&self) -> usize {
        lock_lanes(&self.lanes).len()
    }
}

/// Lock the lane map.  Nothing panics while holding it, and a poisoned lock
/// still guards a consistent map, so recover it rather than lose every lane.
fn lock_lanes(
    lanes: &std::sync::Mutex<HashMap<SocketAddr, FallbackLane>>,
) -> std::sync::MutexGuard<'_, HashMap<SocketAddr, FallbackLane>> {
    lanes
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// One destination's lane: send its messages in arrival order, and retire once
/// it has sat empty for `idle`.  [`FallbackLanes`] explains why retiring can
/// neither lose nor reorder a message.
async fn run_fallback_lane(
    lanes: Arc<std::sync::Mutex<HashMap<SocketAddr, FallbackLane>>>,
    destination: SocketAddr,
    id: u64,
    mut receiver: mpsc::Receiver<OutboundMessage>,
    send: FallbackSend,
    idle: Duration,
) {
    loop {
        match tokio::time::timeout(idle, receiver.recv()).await {
            Ok(Some(outbound)) => send(outbound).await,
            // Every sender is gone, so nothing more can arrive.
            Ok(None) => return,
            Err(_) => {
                if retire_fallback_lane(&lanes, destination, id, &receiver) {
                    return;
                }
                // A send landed as the idle timer fired: keep going.
            }
        }
    }
}

/// Remove lane `id` from the map if its queue is empty, under the map lock that
/// [`FallbackLanes::dispatch`] enqueues under.  `true` once it has retired.
fn retire_fallback_lane(
    lanes: &std::sync::Mutex<HashMap<SocketAddr, FallbackLane>>,
    destination: SocketAddr,
    id: u64,
    receiver: &mpsc::Receiver<OutboundMessage>,
) -> bool {
    let mut lanes = lock_lanes(lanes);
    if !receiver.is_empty() {
        return false;
    }
    if lanes.get(&destination).is_some_and(|lane| lane.id == id) {
        lanes.remove(&destination);
    }
    true
}

/// Whether a node with no `listen.tcp` still sends over TCP, and so needs an
/// outbound distributor no TCP listener spawns for it: one that registers UEs
/// from addresses of their own, over TCP or with their TCP half, and one with
/// `listen.mtu`, where a request the UAC sender originates over UDP moves to
/// TCP when it is over the MTU (RFC 3261 §18.1.1). Without a distributor such
/// a request would sit in the channel unread.
pub(crate) fn listenerless_tcp_egress(
    listen: &crate::config::ListenConfig,
    registrant_sockets: bool,
) -> bool {
    listen.tcp.is_empty() && (registrant_sockets || listen.mtu.is_some())
}

/// Spawn the outbound distributor for one stream listener.
///
/// Routes each [`OutboundMessage`] to its connection's bounded sender; when no
/// live connection matches (a fire-and-forget send with
/// `ConnectionId::default()`, or a connection that has since closed) it falls
/// back to the outbound [`ConnectionPool`] where one is supplied, on a lane per
/// destination ([`FallbackLanes`]) so a connect never stalls the distributor.
/// A response that falls back is first readdressed to the port its sender
/// listens on ([`readdress_response`]).
pub(crate) fn spawn_outbound_distributor(
    outbound_rx: flume::Receiver<OutboundMessage>,
    connection_map: Arc<DashMap<ConnectionId, SendQueue>>,
    transport: Transport,
    pool: Option<Arc<ConnectionPool>>,
) {
    let fallback = pool.map(|pool| {
        pool_fallback_send(
            pool,
            transport,
            crate::ipsec::runtime::is_protected_local_port,
        )
    });
    spawn_outbound_distributor_with(outbound_rx, connection_map, transport, fallback);
}

/// [`spawn_outbound_distributor`] with the pool fallback injected, so tests do
/// not depend on a real pool or the process-wide IPsec config.
fn spawn_outbound_distributor_with(
    outbound_rx: flume::Receiver<OutboundMessage>,
    connection_map: Arc<DashMap<ConnectionId, SendQueue>>,
    transport: Transport,
    fallback: Option<FallbackSend>,
) {
    let mut lanes = fallback.map(|send| FallbackLanes::new(send, FALLBACK_LANE_IDLE));
    tokio::spawn(async move {
        while let Ok(outbound) = outbound_rx.recv_async().await {
            // A sender whose receiver is gone belongs to a connection that has
            // closed and not yet left the map: the same as no connection.
            let live = connection_map
                .get(&outbound.connection_id)
                .filter(|sender| !sender.is_closed());
            if let Some(sender) = live {
                // Non-blocking: NEVER await here. This task is the single
                // outbound distributor and it holds the `connection_map` shard
                // read guard for the whole `if let`; an awaiting send would park
                // holding it, stalling outbound for every connection
                // (head-of-line) and blocking the accept loop's `insert` on the
                // same shard. `try_send` cannot park: the queue is bounded by
                // bytes, not messages, so a burst to a peer that is reading is
                // queued whole, and only a peer that has fallen a full
                // `listen.stream_send_queue_bytes` behind sees a refusal. A peer
                // that stops reading altogether is closed by its writer.
                let connection_id = outbound.connection_id;
                // Frames of one message keep their relative order: they enter
                // the same per-connection queue back to back, and this is the
                // only distributor task feeding it.
                for frame in outbound.into_frames() {
                    match sender.try_send(frame) {
                        Ok(()) => {}
                        Err(TrySendError::Full(_)) => {
                            sender.log_refused(&format!("{transport} outbound"));
                            break;
                        }
                        Err(TrySendError::Closed(_)) => {
                            warn!(
                                "{transport} outbound dropped: connection {connection_id:?} closed"
                            );
                            break;
                        }
                    }
                }
            } else if let Some(lanes) = lanes.as_mut() {
                // Never awaited here: a connect can run the pool's full timeout,
                // and this task carries every other send too.
                lanes.dispatch(readdress_response(outbound, transport));
            } else {
                debug!(
                    "{transport} outbound: connection {:?} not found (may have closed)",
                    outbound.connection_id
                );
            }
        }
    });
}

/// Drive one accepted stream connection for its whole lifetime: frame inbound
/// SIP messages out of the byte stream, write outbound frames back, and clean
/// up both registries when either half ends.
///
/// `seed` carries bytes already consumed from the stream (the protocol sniff in
/// [`super::mux`]); it is framed before the first read, so a complete message
/// that arrived inside the sniff window is never lost. Callers with nothing
/// pre-read pass an empty buffer.
///
/// `stream_connections` is the registry the connection is entered in for its
/// lifetime, so a flow-routed send can reach the peer over the connection it
/// opened (RFC 5923 / RFC 5626 §5.3). Every listener passes it; `None` is for
/// tests and callers that serve a stream nobody routes back over.
pub(crate) async fn serve_sip_stream<R, W>(
    reader: R,
    writer: W,
    context: StreamContext,
    seed: BytesMut,
    inbound_tx: flume::Sender<InboundMessage>,
    connection_map: Arc<DashMap<ConnectionId, SendQueue>>,
    stream_connections: Option<StreamConnections>,
    crlf_pong_tracker: Option<Arc<CrlfPongTracker>>,
    close_tx: Option<flume::Sender<u64>>,
) where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let closer = crate::transport::disconnect::ConnectionCloser::register(
        context.connection_id,
        context.remote_addr,
        context.transport,
    );
    serve_registered_sip_stream(
        reader,
        writer,
        context,
        closer,
        seed,
        inbound_tx,
        connection_map,
        stream_connections,
        crlf_pong_tracker,
        close_tx,
    )
    .await;
}

/// [`serve_sip_stream`] for a connection whose closer the caller registered
/// already: one that has to be closable from the instant it is accepted, before
/// its task first runs (a per-UE listener torn down right after an accept, see
/// [`super::ue_streams`]). A close signalled through `closer` before this runs
/// is kept and ends the connection as soon as it is served.
pub(crate) async fn serve_registered_sip_stream<R, W>(
    reader: R,
    mut writer: W,
    context: StreamContext,
    closer: crate::transport::disconnect::ConnectionCloser,
    seed: BytesMut,
    inbound_tx: flume::Sender<InboundMessage>,
    connection_map: Arc<DashMap<ConnectionId, SendQueue>>,
    stream_connections: Option<StreamConnections>,
    crlf_pong_tracker: Option<Arc<CrlfPongTracker>>,
    close_tx: Option<flume::Sender<u64>>,
) where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let StreamContext {
        transport,
        client_transport,
        connection_id,
        local_addr,
        remote_addr,
    } = context;

    // Counts this connection in `siphon_connections_active{transport}` until the
    // guard drops at the end of this function — which covers the cancellation
    // path too, unlike a decrement written next to the cleanup below.
    //
    // Taken here rather than off `connection_map`/`StreamConnections`: the TCP
    // and TLS maps are shared with the outbound pool so their length mixes both
    // directions, and the registry also holds the pool's outbound TLS entries.
    let _connection_gauge = crate::transport::ConnectionGauge::register(transport);

    // Registered before this connection owns anything else, and the ban re-read
    // immediately after: either a ban raised from here on finds this connection,
    // or this check finds the ban. Without that ordering a ban raised between the
    // accept-path check and the registration would miss the connection entirely
    // — and it is the connection a banned source keeps that the ban has to end
    // (see [`crate::transport::disconnect`]).
    if crate::security::is_source_banned(remote_addr.ip()) {
        debug!("{transport} dropping {remote_addr}: source banned before it was served");
        return;
    }

    // Per-connection outbound channel. Cloned for the read task so it can write
    // RFC 5626 §4.4.1 pong (`\r\n`) responses back over the same connection.
    let (outbound_tx, mut outbound_rx) = send_queue::channel(transport, connection_id);
    outbound_tx.set_endpoints(local_addr, remote_addr);
    connection_map.insert(connection_id, outbound_tx.clone());
    if let Some(registry) = stream_connections.as_ref() {
        registry.register_on_listener(remote_addr, transport, connection_id, local_addr);
    }
    let keepalive_writer = outbound_tx;

    // Read task: SIP stream framing (RFC 3261 §18.3) with an idle timeout.
    let mut read_task = tokio::spawn(async move {
        let mut reader = reader;
        let mut accumulator = seed;
        let mut read_buf = [0u8; 8192];
        loop {
            // Extract every complete message currently buffered. Runs before
            // the first read so a seeded buffer is framed immediately.
            loop {
                // RFC 5626 §4.4.1 keepalive handling + RFC 3261 §7.5
                // stray-CRLF stripping in one pass.
                drain_leading_crlf_keepalives(
                    &mut accumulator,
                    connection_id,
                    &keepalive_writer,
                    crlf_pong_tracker.as_ref(),
                );
                if accumulator.is_empty() {
                    break;
                }
                let message_len = match frame_sip_message(
                    &accumulator,
                    crate::security::max_message_bytes(),
                ) {
                    FrameVerdict::Complete { len } => len,
                    // Still arriving (or header block done, body in flight).
                    FrameVerdict::NeedMore => break,
                    // RFC 3261 §21.4.11 — the peer declared more than we will
                    // buffer. The header block is already complete, so answer
                    // 513 rather than resetting the connection out from under
                    // a peer that would otherwise have no idea why: a legit
                    // oversized body (large SIPREC metadata, say) is then an
                    // obvious configuration problem instead of a mystery RST.
                    // The connection still closes, because the body we refuse
                    // to buffer is exactly what we would have to read to find
                    // the next message boundary.
                    FrameVerdict::Oversized {
                        declared,
                        header_len,
                    } => {
                        warn!(
                            declared,
                            limit = crate::security::max_message_bytes(),
                            "message from {remote_addr} on {transport} {connection_id:?} exceeds \
                             security.max_message_bytes; answering 513 and dropping connection"
                        );
                        if let Ok(request) =
                            crate::sip::parser::parse_sip_headers_only(&accumulator[..header_len])
                        {
                            if request.is_request() {
                                let reject = crate::sip::builder::build_response_skeleton(
                                    &request,
                                    513,
                                    "Message Too Large",
                                );
                                let _ = keepalive_writer.try_send(Bytes::from(reject.to_bytes()));
                            }
                        }
                        crate::security::record_malformed_message(
                            remote_addr.ip(),
                            &transport.to_string(),
                        );
                        return; // close the connection
                    }
                    FrameVerdict::Garbage => {
                        warn!("non-SIP bytes from {remote_addr} on {transport} {connection_id:?}; dropping connection");
                        crate::security::record_malformed_message(
                            remote_addr.ip(),
                            &transport.to_string(),
                        );
                        return; // close the connection
                    }
                };
                let data = accumulator.split_to(message_len).freeze();
                let message = InboundMessage {
                    connection_id,
                    transport,
                    client_transport,
                    local_addr,
                    remote_addr,
                    data,
                };
                if let Err(error) = inbound_tx.send_async(message).await {
                    error!("{transport} inbound enqueue failed: {error}");
                    return;
                }
            }

            match tokio::time::timeout(CONNECTION_IDLE_TIMEOUT, reader.read(&mut read_buf)).await {
                Ok(Ok(0)) => {
                    debug!("{transport} connection {connection_id:?} closed by peer");
                    break;
                }
                Ok(Ok(size)) => accumulator.extend_from_slice(&read_buf[..size]),
                // A peer that disappears without a TLS close_notify (rustls
                // reports it as `UnexpectedEof`) is ordinary internet
                // behaviour — scanners and browsers do it constantly, and it
                // says nothing an operator can act on. Every other read error
                // still warns.
                Ok(Err(error)) if error.kind() == io::ErrorKind::UnexpectedEof => {
                    debug!(
                        "{transport} connection {connection_id:?} from {remote_addr} closed without close_notify"
                    );
                    break;
                }
                Ok(Err(error)) => {
                    warn!(
                        "{transport} read error on {connection_id:?} from {remote_addr}: {error}"
                    );
                    break;
                }
                Err(_) => {
                    debug!(
                        "{transport} connection {connection_id:?} idle timeout ({}s)",
                        CONNECTION_IDLE_TIMEOUT.as_secs()
                    );
                    break;
                }
            }
        }
    });

    // Write task.
    let write_timeout = send_queue::write_timeout();
    let mut write_task = tokio::spawn(async move {
        while let Some(data) = outbound_rx.recv().await {
            match tokio::time::timeout(write_timeout, writer.write_all(&data)).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    warn!("{transport} write error on {connection_id:?}: {error}");
                    break;
                }
                // The peer is not draining the connection (zero receive
                // window): close it as stuck.
                Err(_) => {
                    outbound_rx.stalled(remote_addr);
                    break;
                }
            }
        }
    });

    // Wait for either half to close — or for the peer's source to be banned —
    // then clean up.
    tokio::select! {
        _ = &mut read_task => {
            // The read half can queue a final response on its way out — a 513
            // for an oversized declaration, say. Dropping the write half here
            // would discard it and the peer would see a bare connection reset
            // with no idea why, so instead close the channel (the read half's
            // sender went with the task; this drops the map's copy) and give
            // the writer a bounded window to flush what is already queued.
            connection_map.remove(&connection_id);
            let _ = tokio::time::timeout(FINAL_WRITE_GRACE, &mut write_task).await;
        }
        _ = &mut write_task => {}
        // The source was banned while this connection was established, or its
        // peer stopped answering CRLF keep-alives. Nothing is flushed to it:
        // `close_banned_source` / `close_connection` already logged the
        // connection they are closing and why.
        _ = closer.closed() => {}
    }

    // Both halves go, whichever arm ran. The socket lives until the last of them
    // drops, so leaving one detached — as dropping its `JoinHandle` here does —
    // leaves a connection open that every registry below has already forgotten:
    // on the ban arm the very connection the ban exists to end, and on the write
    // arm a reader holding the socket until the 300 s idle timeout.
    read_task.abort();
    write_task.abort();
    // Aborting only asks: the socket closes when each half's task is dropped.
    // Wait for that, so this connection leaves the closer registry (with
    // `closer`, at the end of this function) only once its socket is closed;
    // `disconnect::peer_closed_within` orders a P-CSCF's SA deletion after it.
    if !read_task.is_finished() {
        let _ = (&mut read_task).await;
    }
    if !write_task.is_finished() {
        let _ = (&mut write_task).await;
    }

    connection_map.remove(&connection_id);
    if let Some(registry) = stream_connections.as_ref() {
        registry.unregister(&remote_addr, transport, connection_id);
    }
    // RFC 5626 §4.2.2 flow failure: notify the registrar so it can deregister
    // any binding that arrived on this connection. Best-effort.
    if let Some(close_tx) = &close_tx {
        let _ = close_tx.send(connection_id.0);
    }
    debug!("{transport} connection {connection_id:?} cleaned up");
}

// ---------------------------------------------------------------------------
// Protocol sniffing — raw SIP vs SIP-over-WebSocket on one socket
// ---------------------------------------------------------------------------

/// How long the write half may take to flush a response the read half queued
/// immediately before closing the connection. Bounded so a peer that has
/// stopped reading cannot pin the task open, but generous enough for one small
/// response on a live socket.
const FINAL_WRITE_GRACE: Duration = Duration::from_secs(1);

/// How long a freshly accepted connection may stay silent before it is assumed
/// to be raw SIP.
///
/// A WebSocket client always sends its `GET` immediately (the upgrade is
/// client-driven, RFC 6455 §4.1), so only a raw-SIP peer holding a connection
/// open for reuse (RFC 5923) ever reaches this timeout. Until the sniff
/// resolves the connection is not yet in the connection map, so a short budget
/// keeps the window in which siphon would open a second connection to that
/// peer instead of reusing this one.
pub(crate) const SNIFF_TIMEOUT: Duration = Duration::from_secs(2);

/// Bytes of first line tolerated before the sniff gives up. A SIP request line
/// and a WebSocket `GET` line are both far shorter; anything longer is a probe.
const MAX_SNIFF_BYTES: usize = 4096;

/// What a listening socket found on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StreamProtocol {
    /// Raw SIP over the stream (RFC 3261 §18.3 framing).
    Sip,
    /// An HTTP request line — a SIP-over-WebSocket upgrade (RFC 7118 §5).
    WebSocket,
}

/// Verdict of [`sniff_first_line`] on the bytes seen so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Sniff {
    /// First line not complete yet — read more.
    NeedMore,
    /// Protocol determined.
    Decided(StreamProtocol),
    /// Neither SIP nor HTTP — a scanner probe or binary garbage.
    Garbage,
    /// A PROXY header on a listener that does not have `proxy_protocol` set.
    ///
    /// Held apart from [`Sniff::Garbage`] because the cause is almost always a
    /// front pointed at the wrong listener, and the old behaviour was to score
    /// it as a malformed message — siphon banning its own load balancer, with
    /// nothing in the log saying why. The connection still closes; it just
    /// closes loudly and costs the sender no ban credit.
    ProxyHeaderNotEnabled,
}

/// Classify a connection from its first line.
///
/// SIP and the WebSocket upgrade are unambiguous at the first line: a SIP
/// request line ends with ` SIP/2.0` and a status line starts with `SIP/2.0 `
/// (RFC 3261 §7.1/§7.2), while the upgrade is an HTTP request line ending in
/// ` HTTP/1.1` (RFC 6455 §4.1). No SIP method is a valid HTTP method and vice
/// versa, so no message is ever ambiguous.
///
/// Leading CRLFs (RFC 5626 §4.4.1 keepalives, RFC 3261 §7.5 stray CRLF) are
/// skipped for the decision but left in the buffer — the SIP read loop still
/// sees them and answers the ping.
pub(crate) fn sniff_first_line(buffer: &[u8]) -> Sniff {
    // Checked first, and deliberately ahead of the control-byte scan below: the
    // v2 signature's fifth byte is 0x00, so the garbage check would claim it and
    // this arm would never fire. The v1 line is plain ASCII and would instead
    // fall through to the start-line test and be called garbage. Either way the
    // operator gets "non-SIP bytes" for a misconfigured front.
    //
    // A *complete* signature is required, never a prefix. This buffer may hold
    // one short segment of a first line that is still arriving, and the v2
    // signature opens with `\r\n` — so prefix-matching here would claim every
    // RFC 5626 §4.4.1 CRLF keepalive and drop the connection answering it, and
    // would claim a partial `PRACK`/`PUBLISH` line as well. A viable prefix
    // falls through instead and the logic below answers `NeedMore`.
    if buffer.starts_with(crate::transport::proxy_protocol::V1_PREFIX)
        || buffer.starts_with(crate::transport::proxy_protocol::V2_SIGNATURE)
    {
        return Sniff::ProxyHeaderNotEnabled;
    }
    // A C0 control byte (other than CR/LF/HT) never appears in a SIP start-line
    // or an HTTP request line — catches binary probes (a TLS ClientHello on the
    // plaintext port, random bytes) before a CRLF is even seen.
    let head = &buffer[..buffer.len().min(512)];
    if head
        .iter()
        .any(|&byte| byte < 0x20 && byte != b'\r' && byte != b'\n' && byte != b'\t')
    {
        return Sniff::Garbage;
    }
    // Skip leading CRLF keepalives to find the start of the first real line.
    let start = buffer
        .iter()
        .position(|&byte| byte != b'\r' && byte != b'\n')
        .unwrap_or(buffer.len());
    let rest = &buffer[start..];
    let Some(line_end) = rest.windows(2).position(|window| window == b"\r\n") else {
        // First line still arriving. Bound it so a peer that never sends a CRLF
        // cannot pin the connection (the sniff timeout also covers this).
        return if buffer.len() > MAX_SNIFF_BYTES {
            Sniff::Garbage
        } else {
            Sniff::NeedMore
        };
    };
    let line = &rest[..line_end];
    if line.starts_with(b"SIP/2.0 ") || line.ends_with(b" SIP/2.0") {
        Sniff::Decided(StreamProtocol::Sip)
    } else if line.ends_with(b" HTTP/1.1") || line.ends_with(b" HTTP/1.0") {
        // Any HTTP request line, not just GET: tungstenite answers a non-GET
        // or a non-upgrade request with a proper HTTP error, which is a better
        // diagnostic for an operator who points a browser at the port than a
        // silent connection reset.
        Sniff::Decided(StreamProtocol::WebSocket)
    } else {
        Sniff::Garbage
    }
}

/// Read from `stream` until its protocol is known.
///
/// Returns the verdict plus every byte consumed while deciding, which the
/// caller must replay: seed it into [`serve_sip_stream`] for SIP, or wrap the
/// stream in [`PrefixedStream`] for WebSocket.
///
/// A peer that sends nothing within [`SNIFF_TIMEOUT`] is taken to be raw SIP
/// (a WebSocket client always sends its upgrade immediately), so a silent
/// connection held open for reuse is never dropped.
pub(crate) async fn sniff_stream<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> io::Result<(StreamProtocol, BytesMut)> {
    let mut buffer = BytesMut::with_capacity(1024);
    let mut read_buf = [0u8; 1024];
    let deadline = tokio::time::Instant::now() + SNIFF_TIMEOUT;

    loop {
        match sniff_first_line(&buffer) {
            Sniff::Decided(protocol) => return Ok((protocol, buffer)),
            Sniff::Garbage => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "neither SIP nor an HTTP upgrade",
                ))
            }
            // A distinct kind, so the callers can close the connection without
            // crediting abuse — `InvalidData` is the arm that feeds the ban
            // store.
            Sniff::ProxyHeaderNotEnabled => {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "a PROXY header arrived on a listener without proxy_protocol",
                ))
            }
            Sniff::NeedMore => {}
        }
        match tokio::time::timeout_at(deadline, stream.read(&mut read_buf)).await {
            Ok(Ok(0)) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "peer closed before sending a first line",
                ))
            }
            Ok(Ok(size)) => buffer.extend_from_slice(&read_buf[..size]),
            Ok(Err(error)) => return Err(error),
            // Silent (or still mid-line) peer: assume raw SIP and let the SIP
            // read loop apply its own framing, garbage and idle rules.
            Err(_) => return Ok((StreamProtocol::Sip, buffer)),
        }
    }
}

/// What a raw-SIP-only listener should do with a freshly accepted connection.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SipOnlyVerdict {
    /// Speaks SIP. The bytes the decision consumed seed the framer.
    Serve(BytesMut),
    /// Not SIP, and the peer chose to send it: drop the connection and count a
    /// strong auto-ban signal. The string names the shape for the log.
    Abuse(&'static str),
    /// Ended before a first line arrived. Drop, but count nothing: an L4 health
    /// check (connect, then close, no data) is indistinguishable from this.
    Gone,
    /// A PROXY header on a listener without `proxy_protocol`. Drop, log the
    /// listener, and count nothing — this is a misconfigured front, not abuse.
    ProxyHeaderNotEnabled,
}

/// Classify a connection accepted on a listener that speaks only raw SIP.
///
/// A listener that is not half of a mux has no WebSocket side to hand an HTTP
/// request line to, so an upgrade line is as much "not SIP" here as random
/// bytes are — both are [`SipOnlyVerdict::Abuse`].
///
/// Framing alone never catches the HTTP case. A complete HTTP header block
/// satisfies [`extract_sip_message_length`] — it looks for `\r\n\r\n` and a
/// `Content-Length`, and an HTTP request has the first and defaults the second
/// to zero — so the probe frames as a "message", reaches the dispatcher, and is
/// rejected only by the parser, which has no connection to close and no source
/// to record. A vulnerability scanner walking `/phpinfo.php`, `/info.php`, …
/// over TLS on the SIP port could therefore probe indefinitely. Deciding here,
/// from the first line, closes the connection on the first probe and bans the
/// source on the fourth (weight 3 against the default threshold of 10).
pub(crate) async fn classify_sip_only<S: AsyncRead + Unpin>(stream: &mut S) -> SipOnlyVerdict {
    match sniff_stream(stream).await {
        Ok((StreamProtocol::Sip, prefix)) => SipOnlyVerdict::Serve(prefix),
        Ok((StreamProtocol::WebSocket, _)) => SipOnlyVerdict::Abuse("an HTTP request line"),
        Err(error) if error.kind() == io::ErrorKind::InvalidData => {
            SipOnlyVerdict::Abuse("non-SIP bytes")
        }
        Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
            SipOnlyVerdict::ProxyHeaderNotEnabled
        }
        Err(_) => SipOnlyVerdict::Gone,
    }
}

/// Run [`classify_sip_only`] and act on it: log, feed the auto-ban store, and
/// return the framer seed only when the connection may proceed.
///
/// `None` means the caller must stop. An abusive connection is dropped without
/// a reply — a SIP port that answers a probe fingerprints itself, which is why
/// every other drop on this path is silent too.
///
/// Cost is one classification per *connection*, on the first read the framer
/// would have made anyway. Nothing is added to the per-message path.
pub(crate) async fn sniff_sip_or_drop<S: AsyncRead + Unpin>(
    stream: &mut S,
    remote_addr: SocketAddr,
    transport: Transport,
) -> Option<BytesMut> {
    match classify_sip_only(stream).await {
        SipOnlyVerdict::Serve(prefix) => Some(prefix),
        SipOnlyVerdict::Abuse(shape) => {
            warn!("{shape} from {remote_addr} on the SIP-only {transport} listener; dropping connection");
            crate::security::record_malformed_message(remote_addr.ip(), &transport.to_string());
            None
        }
        SipOnlyVerdict::Gone => {
            debug!("{transport} connection from {remote_addr} ended before its first line");
            None
        }
        SipOnlyVerdict::ProxyHeaderNotEnabled => {
            warn!(
                "a PROXY header arrived from {remote_addr} on the {transport} listener, which \
                 does not have proxy_protocol set; dropping the connection. Set \
                 proxy_protocol.from on this listener, or stop the front sending the header."
            );
            None
        }
    }
}

/// A stream with bytes already read from it pushed back in front.
///
/// Wraps the socket after [`sniff_stream`] so the WebSocket handshake sees the
/// `GET` line the sniff consumed. Reads drain the prefix first, then delegate;
/// writes always delegate.
pub(crate) struct PrefixedStream<S> {
    inner: S,
    prefix: BytesMut,
}

impl<S> PrefixedStream<S> {
    pub(crate) fn new(inner: S, prefix: BytesMut) -> Self {
        Self { inner, prefix }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.prefix.is_empty() {
            let take = this.prefix.len().min(buf.remaining());
            buf.put_slice(&this.prefix.split_to(take));
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::tcp::extract_sip_message_length;

    // --- pool fallback: protected source binding ---------------------------

    fn ensure_crypto_provider() {
        let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
    }

    #[test]
    fn pool_tcp_source_binds_only_a_protected_same_family_source() {
        let protected: fn(u16) -> bool = |port| port == 5064;
        let destination: SocketAddr = "198.51.100.20:50002".parse().unwrap();
        // An IPsec SA's own port: the only source its selector matches.
        let pcscf_port_c: SocketAddr = "192.0.2.10:5064".parse().unwrap();
        assert_eq!(
            pool_tcp_source(Some(pcscf_port_c), destination, protected),
            Some(pcscf_port_c)
        );
        // Any other listener stays ephemeral, as the pool always bound it, so a
        // reconnect to a peer without TCP timestamps never lands on our
        // TIME_WAIT 4-tuple on the listen port.
        let plain: SocketAddr = "192.0.2.10:5060".parse().unwrap();
        assert_eq!(pool_tcp_source(Some(plain), destination, protected), None);
        // A v6 listener cannot be bound for a v4 connect.
        let v6: SocketAddr = "[2001:db8::10]:5064".parse().unwrap();
        assert_eq!(pool_tcp_source(Some(v6), destination, protected), None);
        assert_eq!(pool_tcp_source(None, destination, protected), None);
    }

    #[tokio::test]
    async fn tcp_pool_fallback_leaves_from_a_protected_source() {
        // What a closed flow leaves behind: a send with no live connection (the
        // default id) that names the protected port it has to leave from.
        ensure_crypto_provider();
        // Reserve a port to stand in for pcscf_port_c; SO_REUSEADDR lets the
        // pool rebind it once it is released.
        let reserve = tokio::net::TcpSocket::new_v4().unwrap();
        reserve.set_reuseaddr(true).unwrap();
        reserve.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let source = reserve.local_addr().unwrap();
        drop(reserve);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = listener.local_addr().unwrap();
        let accepted = tokio::spawn(async move {
            let (socket, peer) = listener.accept().await.unwrap();
            // Hold the socket so the pool's reader sees no EOF mid-send.
            tokio::time::sleep(Duration::from_millis(50)).await;
            drop(socket);
            peer
        });

        let pool = Arc::new(ConnectionPool::new(
            Arc::new(DashMap::new()),
            flume::unbounded().0,
            "127.0.0.1:5060".parse().unwrap(),
            None,
            None,
            None,
            crate::transport::pool::build_outbound_tls_config(
                None,
                crate::config::TlsMethod::default(),
            )
            .expect("outbound tls config"),
        ));
        let (outbound_tx, outbound_rx) = flume::unbounded();
        spawn_outbound_distributor_with(
            outbound_rx,
            Arc::new(DashMap::new()),
            Transport::Tcp,
            Some(pool_fallback_send(pool, Transport::Tcp, |_| true)),
        );
        outbound_tx
            .send(OutboundMessage {
                relayed: false,
                connection_id: ConnectionId::default(),
                transport: Transport::Tcp,
                destination: server,
                data: Bytes::from_static(b"OPTIONS sip:ue.example.invalid SIP/2.0\r\n\r\n"),
                source_local_addr: Some(source),
                server_name: None,
                verify_server: None,
                followups: None,
            })
            .unwrap();

        let peer = tokio::time::timeout(Duration::from_secs(2), accepted)
            .await
            .expect("the pool fallback must connect within 2 s")
            .unwrap();
        assert_eq!(
            peer, source,
            "the pool fallback must leave from the protected source, not an ephemeral port"
        );
    }

    /// Where a fallback send naming `source` connects from, through a pool
    /// that pins `pinned`, with no P-CSCF protected port configured.
    async fn fallback_peer(
        source: SocketAddr,
        pinned: std::collections::HashSet<SocketAddr>,
    ) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = listener.local_addr().unwrap();
        let pool = Arc::new(ConnectionPool::for_tests(
            Arc::new(DashMap::new()),
            flume::unbounded().0,
        ));
        pool.reconcile_pinned_sources(pinned.clone(), &pinned);
        let (outbound_tx, outbound_rx) = flume::unbounded();
        spawn_outbound_distributor_with(
            outbound_rx,
            Arc::new(DashMap::new()),
            Transport::Tcp,
            Some(pool_fallback_send(
                Arc::clone(&pool),
                Transport::Tcp,
                |_| false,
            )),
        );
        let mut message = fallback_message(server);
        message.source_local_addr = Some(source);
        outbound_tx.send(message).unwrap();
        let (_socket, peer) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .expect("the pool fallback must connect within 2 s")
            .unwrap();
        peer
    }

    /// A registrant UE's REGISTER names the UE's own source (its plain port,
    /// or its protected client port, TS 24.229 5.1.1.2.2): the pool connects
    /// from exactly it once the registration loop pinned it, and from an
    /// ephemeral port otherwise.
    #[tokio::test]
    async fn tcp_pool_fallback_binds_a_pinned_registrant_source() {
        let reserve = tokio::net::TcpSocket::new_v4().unwrap();
        reserve.set_reuseaddr(true).unwrap();
        reserve.bind("127.0.0.2:0".parse().unwrap()).unwrap();
        let source = reserve.local_addr().unwrap();
        drop(reserve);

        let pinned = fallback_peer(source, [source].into_iter().collect()).await;
        assert_eq!(pinned, source);

        let unpinned = fallback_peer(source, std::collections::HashSet::new()).await;
        assert_ne!(unpinned.port(), source.port(), "not pinned: ephemeral");
    }

    /// A send with no live connection, bound for `destination`.
    fn fallback_message(destination: SocketAddr) -> OutboundMessage {
        OutboundMessage {
            relayed: false,
            connection_id: ConnectionId::default(),
            transport: Transport::Tcp,
            destination,
            data: Bytes::from_static(b"OPTIONS sip:ue.example.invalid SIP/2.0\r\n\r\n"),
            source_local_addr: None,
            server_name: None,
            verify_server: None,
            followups: None,
        }
    }

    #[tokio::test]
    async fn a_hung_pool_fallback_does_not_stall_the_distributor() {
        // A UE that died with its SA still installed answers neither SYN nor
        // RST, so a fallback connect to it runs the full connect timeout.  The
        // registrar-liveness sweep sends exactly those.  It must hold up
        // neither a live connection's traffic nor a fallback send to anyone
        // else.
        let hung: SocketAddr = "198.51.100.1:5060".parse().unwrap();
        let other: SocketAddr = "198.51.100.2:5060".parse().unwrap();
        let (sent_tx, mut sent_rx) = mpsc::unbounded_channel::<SocketAddr>();
        let fallback: FallbackSend = Arc::new(move |outbound: OutboundMessage| {
            let sent_tx = sent_tx.clone();
            Box::pin(async move {
                if outbound.destination == hung {
                    std::future::pending::<()>().await;
                }
                let _ = sent_tx.send(outbound.destination);
            })
        });
        let connection_map = Arc::new(DashMap::new());
        let live = ConnectionId(42);
        let (live_tx, mut live_rx) = send_queue::channel(Transport::Tcp, live);
        connection_map.insert(live, live_tx);
        let (outbound_tx, outbound_rx) = flume::unbounded();
        spawn_outbound_distributor_with(
            outbound_rx,
            connection_map,
            Transport::Tcp,
            Some(fallback),
        );

        outbound_tx.send(fallback_message(hung)).unwrap();
        outbound_tx
            .send(OutboundMessage {
                relayed: false,
                connection_id: live,
                ..fallback_message(other)
            })
            .unwrap();
        outbound_tx.send(fallback_message(other)).unwrap();

        tokio::time::timeout(Duration::from_secs(2), live_rx.recv())
            .await
            .expect("a live connection's frame must not wait behind a hung fallback connect")
            .expect("the live frame is delivered");
        let reached = tokio::time::timeout(Duration::from_secs(2), sent_rx.recv())
            .await
            .expect("a fallback send to another destination must not wait behind a hung one");
        assert_eq!(reached, Some(other));
    }

    /// A fallback send that records each message's body, in the order sent.
    fn recording_send(
        delay_first: Option<Duration>,
    ) -> (FallbackSend, mpsc::UnboundedReceiver<(SocketAddr, Bytes)>) {
        let (sent_tx, sent_rx) = mpsc::unbounded_channel();
        let first = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let send: FallbackSend = Arc::new(move |outbound: OutboundMessage| {
            let sent_tx = sent_tx.clone();
            let is_first = first.swap(false, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async move {
                if let (true, Some(delay)) = (is_first, delay_first) {
                    tokio::time::sleep(delay).await;
                }
                let _ = sent_tx.send((outbound.destination, outbound.data.clone()));
            })
        });
        (send, sent_rx)
    }

    fn message_with_body(destination: SocketAddr, body: &'static [u8]) -> OutboundMessage {
        OutboundMessage {
            relayed: false,
            data: Bytes::from_static(body),
            ..fallback_message(destination)
        }
    }

    #[tokio::test]
    async fn a_fallback_lane_keeps_one_destinations_messages_in_order() {
        // The first send is slow (a connect in flight); the second must still
        // go after it, since reordering, say, a 180 behind a 200 breaks the call.
        let destination: SocketAddr = "198.51.100.3:5060".parse().unwrap();
        let (send, mut sent_rx) = recording_send(Some(Duration::from_millis(200)));
        let mut lanes = FallbackLanes::new(send, Duration::from_millis(50));
        assert!(lanes.dispatch(message_with_body(destination, b"first")));
        assert!(lanes.dispatch(message_with_body(destination, b"second")));

        let mut order = Vec::new();
        for _ in 0..2 {
            let (_, body) = tokio::time::timeout(Duration::from_secs(2), sent_rx.recv())
                .await
                .expect("both sends complete")
                .expect("the recorder stays open");
            order.push(body);
        }
        assert_eq!(
            order,
            vec![Bytes::from_static(b"first"), Bytes::from_static(b"second")]
        );
    }

    #[tokio::test]
    async fn fallback_lanes_drain_to_empty_once_idle() {
        // Per-module leak gate: a lane exists per destination while it has work
        // and must be gone once that work is done, or the store grows by one
        // entry per peer the pool ever had to connect to.
        let (send, mut sent_rx) = recording_send(None);
        let mut lanes = FallbackLanes::new(send, Duration::from_millis(50));
        for batch in 0..2 {
            for index in 0..200u16 {
                let destination =
                    SocketAddr::new("198.51.100.10".parse().unwrap(), 5060 + index % 20);
                assert!(lanes.dispatch(fallback_message(destination)));
            }
            for _ in 0..200 {
                tokio::time::timeout(Duration::from_secs(2), sent_rx.recv())
                    .await
                    .expect("every send completes")
                    .expect("the recorder stays open");
            }
            let drained = tokio::time::timeout(Duration::from_secs(2), async {
                while lanes.len() != 0 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await;
            assert!(
                drained.is_ok(),
                "batch {batch}: {} lane(s) still held after every send completed",
                lanes.len()
            );
        }
    }

    #[tokio::test]
    async fn a_full_fallback_lane_sheds_rather_than_grows() {
        // A dead peer keeps its lane busy on the first connect; everything
        // behind it queues, up to the same bound a live connection has, and
        // the next send is shed rather than held without limit.
        let destination: SocketAddr = "198.51.100.4:5060".parse().unwrap();
        let started = Arc::new(tokio::sync::Notify::new());
        let send: FallbackSend = {
            let started = Arc::clone(&started);
            Arc::new(move |_outbound: OutboundMessage| {
                let started = Arc::clone(&started);
                Box::pin(async move {
                    started.notify_one();
                    std::future::pending::<()>().await;
                })
            })
        };
        let mut lanes = FallbackLanes::new(send, Duration::from_millis(50));
        assert!(lanes.dispatch(fallback_message(destination)));
        tokio::time::timeout(Duration::from_secs(2), started.notified())
            .await
            .expect("the lane picks up its first send");
        for _ in 0..FALLBACK_LANE_CAPACITY {
            assert!(lanes.dispatch(fallback_message(destination)));
        }
        assert!(
            !lanes.dispatch(fallback_message(destination)),
            "a send past the lane's bound must be shed"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_full_lane_behind_a_blackholed_peer_drains_in_about_one_connect_timeout() {
        // The field failure: a peer slow to accept, a full lane of responses
        // behind its connect. Each queued response used to run its own
        // connect timeout, so the lane took 64 timeouts to drain and shed
        // everything new meanwhile. Now the first pays the timeout, the rest
        // fail at once, and a send after the backoff window connects again.
        use crate::transport::pool::fail_fast_tests::{
            blackholed_peer, pool, start_accepting, watchdog, CONNECT_TIMEOUT,
        };
        let _watchdog =
            watchdog("a_full_lane_behind_a_blackholed_peer_drains_in_about_one_connect_timeout");
        let Some((peer, _held, listener)) = blackholed_peer() else {
            eprintln!("kernel completes connects past a full accept queue; nothing to show");
            return;
        };
        let pool = Arc::new(pool());
        let send = pool_fallback_send(Arc::clone(&pool), Transport::Tcp, |_| false);
        let mut lanes = FallbackLanes::new(send, Duration::from_millis(50));
        let started = std::time::Instant::now();
        for _ in 0..FALLBACK_LANE_CAPACITY {
            assert!(lanes.dispatch(fallback_message(peer)));
        }
        let drained = tokio::time::timeout(Duration::from_secs(3), async {
            while lanes.len() != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        let elapsed = started.elapsed();
        eprintln!("a full lane to a blackholed peer drained in {elapsed:?}");
        assert!(
            drained.is_ok() && elapsed < CONNECT_TIMEOUT * 3,
            "a lane of {FALLBACK_LANE_CAPACITY} sends to a blackholed peer took {elapsed:?} \
             (or more than 3 s) to drain, one connect timeout is {CONNECT_TIMEOUT:?}"
        );

        // The peer catches up; once the window has passed a send connects.
        let accepted = start_accepting(listener);
        tokio::time::sleep(Duration::from_millis(1_200)).await;
        assert!(lanes.dispatch(fallback_message(peer)));
        let connected = tokio::time::timeout(Duration::from_secs(3), async {
            while !pool.has_live(peer, Transport::Tcp) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(connected.is_ok(), "the send after the window must connect");
        assert!(accepted.load(std::sync::atomic::Ordering::SeqCst) >= 1);
    }

    const INVITE: &[u8] = concat!(
        "INVITE sip:bob@biloxi.com SIP/2.0\r\n",
        "Via: SIP/2.0/TCP pc33.atlanta.com;branch=z9hG4bK776\r\n",
        "From: <sip:alice@atlanta.com>;tag=1928301774\r\n",
        "To: <sip:bob@biloxi.com>\r\n",
        "Call-ID: a84b4c76e66710\r\n",
        "CSeq: 314159 INVITE\r\n",
        "Content-Length: 0\r\n",
        "\r\n",
    )
    .as_bytes();

    const UPGRADE: &[u8] = concat!(
        "GET / HTTP/1.1\r\n",
        "Host: proxy.example.com\r\n",
        "Upgrade: websocket\r\n",
        "Connection: Upgrade\r\n",
        "Sec-WebSocket-Protocol: sip\r\n",
        "\r\n",
    )
    .as_bytes();

    fn context() -> StreamContext {
        StreamContext {
            transport: Transport::Tcp,
            client_transport: None,
            connection_id: ConnectionId(42),
            local_addr: "127.0.0.1:5060".parse().unwrap(),
            remote_addr: "127.0.0.1:41234".parse().unwrap(),
        }
    }

    // --- a peer that stops reading ------------------------------------------

    /// A write half that never completes a write — what a peer whose receive
    /// window has closed looks like from up here. Not an error, not a close:
    /// simply no progress, ever.
    struct NeverDrains;

    impl tokio::io::AsyncWrite for NeverDrains {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            std::task::Poll::Pending
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Pending
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Pending
        }
    }

    /// A read half that never delivers anything, so the *write* half is the only
    /// thing that can end the connection.
    struct NeverSpeaks;

    impl tokio::io::AsyncRead for NeverSpeaks {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Pending
        }
    }

    /// An unbounded write to a peer that has stopped reading pins the writer
    /// task, the connection and its `connection_map` entry for the life of the
    /// process — the peer never errors and never closes, so nothing else ever
    /// ends it.
    ///
    /// Time is paused, so this asserts the *write* timeout fired: it completes
    /// long before `CONNECTION_IDLE_TIMEOUT` would have reaped the connection
    /// from the read side, which would otherwise let the test pass for the wrong
    /// reason.
    #[tokio::test(start_paused = true)]
    async fn a_peer_that_stops_reading_is_disconnected_rather_than_pinned_forever() {
        let connection_map: Arc<DashMap<ConnectionId, SendQueue>> = Arc::new(DashMap::new());
        let (inbound_tx, _inbound_rx) = flume::unbounded();

        let served = tokio::spawn(serve_sip_stream(
            NeverSpeaks,
            NeverDrains,
            context(),
            BytesMut::new(),
            inbound_tx,
            Arc::clone(&connection_map),
            None,
            None,
            None,
        ));

        // Queue one response for the peer that will never read it.
        let sender = loop {
            if let Some(entry) = connection_map.get(&ConnectionId(42)) {
                break entry.clone();
            }
            tokio::task::yield_now().await;
        };
        sender
            .try_send(Bytes::from_static(b"SIP/2.0 200 OK\r\n\r\n"))
            .expect("the writer task is live");

        let started = tokio::time::Instant::now();
        tokio::time::timeout(CONNECTION_IDLE_TIMEOUT * 2, served)
            .await
            .expect(
                "serve_sip_stream never returned — an unbounded write to a peer \
                 that stopped reading pins the writer task, the connection and \
                 its connection_map entry for the life of the process",
            )
            .expect("the connection task did not panic");

        assert!(
            started.elapsed() < CONNECTION_IDLE_TIMEOUT,
            "the connection outlived the write timeout and was reaped by the \
             read-side idle timer instead — the write half is not bounded"
        );
        assert!(
            connection_map.is_empty(),
            "cleanup must drop the connection_map entry so nothing routes to a \
             connection that is gone"
        );
    }

    // --- sniff_first_line ---------------------------------------------------

    #[test]
    fn sniffs_sip_request_line() {
        assert_eq!(
            sniff_first_line(INVITE),
            Sniff::Decided(StreamProtocol::Sip)
        );
    }

    #[test]
    fn sniffs_sip_status_line() {
        assert_eq!(
            sniff_first_line(b"SIP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n"),
            Sniff::Decided(StreamProtocol::Sip)
        );
    }

    #[test]
    fn sniffs_extension_method_as_sip() {
        // RFC 3261 §7.1 permits extension methods — the sniff keys on the
        // ` SIP/2.0` tail, never on a known-method list.
        assert_eq!(
            sniff_first_line(b"FROBNICATE sip:bob@biloxi.com SIP/2.0\r\n\r\n"),
            Sniff::Decided(StreamProtocol::Sip)
        );
    }

    #[test]
    fn sniffs_websocket_upgrade() {
        assert_eq!(
            sniff_first_line(UPGRADE),
            Sniff::Decided(StreamProtocol::WebSocket)
        );
    }

    #[test]
    fn sniffs_http_1_0_request_line() {
        assert_eq!(
            sniff_first_line(b"GET /health HTTP/1.0\r\n\r\n"),
            Sniff::Decided(StreamProtocol::WebSocket)
        );
    }

    #[test]
    fn sniffs_sip_behind_leading_crlf_keepalives() {
        // RFC 5626 §4.4.1 ping before the first request must not confuse the
        // decision, and must stay in the buffer for the pong.
        let mut buffer = Vec::from(&b"\r\n\r\n"[..]);
        buffer.extend_from_slice(INVITE);
        assert_eq!(
            sniff_first_line(&buffer),
            Sniff::Decided(StreamProtocol::Sip)
        );
    }

    #[test]
    fn sniff_needs_more_on_partial_first_line() {
        assert_eq!(sniff_first_line(b""), Sniff::NeedMore);
        assert_eq!(sniff_first_line(b"\r\n"), Sniff::NeedMore);
        assert_eq!(sniff_first_line(b"INVITE sip:bob@bilo"), Sniff::NeedMore);
        assert_eq!(sniff_first_line(b"GET / HTT"), Sniff::NeedMore);
    }

    #[test]
    fn sniff_rejects_binary_probe() {
        // A TLS ClientHello arriving on a plaintext port.
        assert_eq!(
            sniff_first_line(&[0x16, 0x03, 0x01, 0x00, 0x9c]),
            Sniff::Garbage
        );
    }

    #[test]
    fn sniff_rejects_complete_non_sip_non_http_line() {
        assert_eq!(sniff_first_line(b"HELO example.com\r\n"), Sniff::Garbage);
    }

    #[test]
    fn sniff_rejects_overlong_first_line() {
        let flood = vec![b'A'; MAX_SNIFF_BYTES + 1];
        assert_eq!(sniff_first_line(&flood), Sniff::Garbage);
    }

    // --- sniff_stream -------------------------------------------------------

    #[tokio::test]
    async fn sniff_stream_returns_sip_and_consumed_prefix() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        client.write_all(INVITE).await.unwrap();
        let (protocol, prefix) = sniff_stream(&mut server).await.unwrap();
        assert_eq!(protocol, StreamProtocol::Sip);
        assert_eq!(
            &prefix[..],
            INVITE,
            "every consumed byte must be returned for replay"
        );
    }

    #[tokio::test]
    async fn sniff_stream_returns_websocket_and_consumed_prefix() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        client.write_all(UPGRADE).await.unwrap();
        let (protocol, prefix) = sniff_stream(&mut server).await.unwrap();
        assert_eq!(protocol, StreamProtocol::WebSocket);
        assert_eq!(&prefix[..], UPGRADE);
    }

    #[tokio::test]
    async fn sniff_stream_reassembles_a_split_first_line() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let sniff = tokio::spawn(async move { sniff_stream(&mut server).await.map(|(p, _)| p) });
        client.write_all(b"GET / HT").await.unwrap();
        client
            .write_all(b"TP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        assert_eq!(sniff.await.unwrap().unwrap(), StreamProtocol::WebSocket);
    }

    #[tokio::test(start_paused = true)]
    async fn sniff_stream_defaults_to_sip_when_peer_stays_silent() {
        // RFC 5923 connection reuse: a peer may open a connection and wait for
        // siphon to send the first request. It must not be dropped.
        let (_client, mut server) = tokio::io::duplex(4096);
        let (protocol, prefix) = sniff_stream(&mut server).await.unwrap();
        assert_eq!(protocol, StreamProtocol::Sip);
        assert!(prefix.is_empty());
    }

    #[test]
    fn a_proxy_header_on_a_listener_without_the_option_is_held_apart_from_garbage() {
        // Both signatures, and a partial one, because a front's first segment
        // can be short. The v2 case is the one that would otherwise be caught
        // by the control-byte scan (its fifth byte is 0x00) and the v1 case by
        // the start-line test — both landing on `Garbage`, which credits the
        // ban store against siphon's own front.
        assert_eq!(
            sniff_first_line(b"PROXY TCP4 192.0.2.10 198.51.100.7 51234 5061\r\n"),
            Sniff::ProxyHeaderNotEnabled
        );
        let v2 = [
            0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
        ];
        assert_eq!(sniff_first_line(&v2), Sniff::ProxyHeaderNotEnabled);
        // A partial signature must NOT claim this arm. `\r\n\r\n` is also the
        // opening of an RFC 5626 §4.4.1 keepalive burst, and four bytes cannot
        // tell the two apart — deciding here dropped every keepalive.
        assert_eq!(sniff_first_line(&v2[..4]), Sniff::NeedMore);
        // Still garbage, so the ban store keeps working for real probes.
        assert_eq!(sniff_first_line(b"\x00\x01\x02binary"), Sniff::Garbage);
    }

    #[tokio::test]
    async fn sniff_stream_reports_a_proxy_header_without_crediting_abuse() {
        use tokio::io::AsyncWriteExt;
        let (mut client, mut server) = tokio::io::duplex(4096);
        client
            .write_all(b"PROXY TCP4 192.0.2.10 198.51.100.7 51234 5061\r\n")
            .await
            .unwrap();
        let error = sniff_stream(&mut server).await.unwrap_err();
        assert_eq!(
            error.kind(),
            io::ErrorKind::ConnectionRefused,
            "must not be InvalidData — that is the arm that feeds the ban store"
        );
    }

    #[tokio::test]
    async fn sniff_stream_rejects_garbage() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        client.write_all(b"\x16\x03\x01hello").await.unwrap();
        let error = sniff_stream(&mut server).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn sniff_stream_reports_eof() {
        let (client, mut server) = tokio::io::duplex(4096);
        drop(client);
        let error = sniff_stream(&mut server).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    // --- PrefixedStream -----------------------------------------------------

    #[tokio::test]
    async fn prefixed_stream_replays_prefix_then_inner() {
        let (mut client, server) = tokio::io::duplex(4096);
        client.write_all(b"world").await.unwrap();
        let mut stream = PrefixedStream::new(server, BytesMut::from(&b"hello "[..]));
        let mut out = [0u8; 11];
        stream.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"hello world");
    }

    #[tokio::test]
    async fn prefixed_stream_writes_pass_through() {
        let (mut client, server) = tokio::io::duplex(4096);
        let mut stream = PrefixedStream::new(server, BytesMut::from(&b"unread"[..]));
        stream.write_all(b"pong").await.unwrap();
        let mut out = [0u8; 4];
        client.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"pong");
    }

    #[tokio::test]
    async fn prefixed_stream_handles_short_reads_of_the_prefix() {
        let (_client, server) = tokio::io::duplex(4096);
        let mut stream = PrefixedStream::new(server, BytesMut::from(&b"abcdef"[..]));
        let mut out = [0u8; 2];
        stream.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"ab");
        stream.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"cd");
    }

    // --- serve_sip_stream ---------------------------------------------------

    #[tokio::test]
    async fn serve_frames_a_seeded_message_before_reading() {
        let (_client, server) = tokio::io::duplex(4096);
        let (reader, writer) = tokio::io::split(server);
        let (inbound_tx, inbound_rx) = flume::unbounded();
        let connection_map = Arc::new(DashMap::new());
        tokio::spawn(serve_sip_stream(
            reader,
            writer,
            context(),
            BytesMut::from(INVITE),
            inbound_tx,
            connection_map,
            None,
            None,
            None,
        ));
        let message = inbound_rx.recv_async().await.unwrap();
        assert_eq!(&message.data[..], INVITE);
        assert_eq!(message.transport, Transport::Tcp);
        assert_eq!(message.connection_id, ConnectionId(42));
    }

    #[tokio::test]
    async fn serve_frames_two_messages_coalesced_in_one_segment() {
        let (mut client, server) = tokio::io::duplex(8192);
        let (reader, writer) = tokio::io::split(server);
        let (inbound_tx, inbound_rx) = flume::unbounded();
        let connection_map = Arc::new(DashMap::new());
        tokio::spawn(serve_sip_stream(
            reader,
            writer,
            context(),
            BytesMut::new(),
            inbound_tx,
            connection_map,
            None,
            None,
            None,
        ));
        let mut both = Vec::from(INVITE);
        both.extend_from_slice(INVITE);
        client.write_all(&both).await.unwrap();
        assert_eq!(&inbound_rx.recv_async().await.unwrap().data[..], INVITE);
        assert_eq!(&inbound_rx.recv_async().await.unwrap().data[..], INVITE);
    }

    #[tokio::test]
    async fn serve_registers_and_deregisters_the_flow_registry() {
        let (client, server) = tokio::io::duplex(4096);
        let (reader, writer) = tokio::io::split(server);
        let (inbound_tx, _inbound_rx) = flume::unbounded();
        let connection_map = Arc::new(DashMap::new());
        let registry = StreamConnections::new();
        let context = StreamContext {
            transport: Transport::Tls,
            ..context()
        };
        let (close_tx, close_rx) = flume::unbounded();
        let served = tokio::spawn(serve_sip_stream(
            reader,
            writer,
            context,
            BytesMut::new(),
            inbound_tx,
            connection_map.clone(),
            Some(registry.clone()),
            None,
            Some(close_tx),
        ));
        // Wait for registration to land, then close the peer.
        while registry.get(&context.remote_addr, Transport::Tls).is_none() {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            registry.get(&context.remote_addr, Transport::Tls),
            Some(ConnectionId(42))
        );
        assert!(connection_map.contains_key(&ConnectionId(42)));

        drop(client);
        served.await.unwrap();
        assert!(
            registry.get(&context.remote_addr, Transport::Tls).is_none(),
            "flow must be unregistered on close"
        );
        assert!(!connection_map.contains_key(&ConnectionId(42)));
        // RFC 5626 §4.2.2 flow failure is reported to the registrar.
        assert_eq!(close_rx.recv_async().await.unwrap(), 42);
    }

    /// RFC 5626 §4.4.1: a peer that answered a CRLF ping and then stops
    /// answering is closed after `failure_threshold` misses. Closed means the
    /// socket goes and the flow failure reaches the registrar (§4.2.2), not
    /// only that the keepalive forgets the connection: the read half holds a
    /// sender of its own (for the pongs it writes), so taking the entry out of
    /// the connection map left the connection up until the 300 s idle timeout.
    #[tokio::test]
    async fn a_peer_that_stops_answering_crlf_pings_is_closed() {
        let (mut client, server) = tokio::io::duplex(4096);
        let (reader, writer) = tokio::io::split(server);
        let (inbound_tx, _inbound_rx) = flume::unbounded();
        let connection_map: Arc<DashMap<ConnectionId, SendQueue>> = Arc::new(DashMap::new());
        let tracker = Arc::new(crate::transport::crlf_keepalive::CrlfPongTracker::new());
        let (close_tx, close_rx) = flume::unbounded();
        // An id no other test uses: the closer registry is process-wide.
        let connection_id = ConnectionId(5626);
        let served = tokio::spawn(serve_sip_stream(
            reader,
            writer,
            StreamContext {
                connection_id,
                ..context()
            },
            BytesMut::new(),
            inbound_tx,
            connection_map.clone(),
            None,
            Some(tracker.clone()),
            Some(close_tx),
        ));
        while !connection_map.contains_key(&connection_id) {
            tokio::task::yield_now().await;
        }
        crate::transport::crlf_keepalive::spawn(
            crate::config::CrlfKeepaliveConfig {
                enabled: true,
                interval_secs: 1,
                failure_threshold: 1,
            },
            vec![connection_map.clone()],
            tracker,
        );

        // The first ping is answered, which shows the peer does keep-alives.
        let mut ping = [0u8; 4];
        client.read_exact(&mut ping).await.unwrap();
        assert_eq!(&ping, b"\r\n\r\n");
        client.write_all(b"\r\n").await.unwrap();

        // Then silence. The peer reads what it is sent (so nothing blocks on
        // a full pipe) until the connection ends.
        let drained = tokio::spawn(async move {
            let mut sink = [0u8; 64];
            while client
                .read(&mut sink)
                .await
                .map(|read| read > 0)
                .unwrap_or(false)
            {}
        });
        tokio::time::timeout(Duration::from_secs(10), served)
            .await
            .expect("the connection must be closed once its peer stops answering pings")
            .expect("the connection's task must not panic");
        tokio::time::timeout(Duration::from_secs(5), drained)
            .await
            .expect("the peer must see its connection end")
            .unwrap();
        assert_eq!(close_rx.recv_async().await.unwrap(), connection_id.0);
        assert!(!connection_map.contains_key(&connection_id));
    }

    /// The registry holds one connection per peer address, and a later
    /// connection from the same address takes the slot over. When the earlier
    /// one then closes, its cleanup must leave the slot alone.
    ///
    /// Two live connections from one address are ordinary for a trunk: SIP
    /// peers commonly send from their listening port, so the peer's inbound
    /// connection to siphon and siphon's outbound connection to that peer land
    /// on one key, and so do connections from that port to two siphon
    /// listeners. Removing by address alone dropped the survivor, leaving a
    /// live connection that relays could no longer reuse and a flow that
    /// reported dead.
    #[tokio::test]
    async fn a_closing_flow_does_not_unregister_the_flow_that_replaced_it() {
        let registry = StreamConnections::new();
        let connection_map = Arc::new(DashMap::new());
        let (inbound_tx, _inbound_rx) = flume::unbounded();
        let serve = |server: tokio::io::DuplexStream, connection_id: ConnectionId| {
            let (reader, writer) = tokio::io::split(server);
            tokio::spawn(serve_sip_stream(
                reader,
                writer,
                StreamContext {
                    transport: Transport::Tls,
                    connection_id,
                    ..context()
                },
                BytesMut::new(),
                inbound_tx.clone(),
                connection_map.clone(),
                Some(registry.clone()),
                None,
                None,
            ))
        };
        let remote_addr = context().remote_addr;
        let registered = |connection_id: ConnectionId| {
            let registry = registry.clone();
            async move {
                tokio::time::timeout(Duration::from_secs(10), async {
                    while registry.get(&remote_addr, Transport::Tls) != Some(connection_id) {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .expect("the connection must register");
            }
        };

        let (old_client, old_server) = tokio::io::duplex(4096);
        let old_served = serve(old_server, ConnectionId(42));
        registered(ConnectionId(42)).await;

        let (_replacement_client, replacement_server) = tokio::io::duplex(4096);
        let _replacement_served = serve(replacement_server, ConnectionId(43));
        registered(ConnectionId(43)).await;

        drop(old_client);
        tokio::time::timeout(Duration::from_secs(10), old_served)
            .await
            .expect("the old connection must end once its peer closes")
            .expect("the old connection's task must not panic");

        assert_eq!(
            registry.get(&remote_addr, Transport::Tls),
            Some(ConnectionId(43)),
            "the old connection's cleanup unregistered the live connection that replaced it"
        );
    }

    #[tokio::test]
    async fn serve_writes_outbound_frames_to_the_peer() {
        let (mut client, server) = tokio::io::duplex(4096);
        let (reader, writer) = tokio::io::split(server);
        let (inbound_tx, _inbound_rx) = flume::unbounded();
        let connection_map: Arc<DashMap<ConnectionId, SendQueue>> = Arc::new(DashMap::new());
        tokio::spawn(serve_sip_stream(
            reader,
            writer,
            context(),
            BytesMut::new(),
            inbound_tx,
            connection_map.clone(),
            None,
            None,
            None,
        ));
        let sender = loop {
            if let Some(entry) = connection_map.get(&ConnectionId(42)) {
                break entry.value().clone();
            }
            tokio::task::yield_now().await;
        };
        sender
            .try_send(Bytes::from_static(b"SIP/2.0 200 OK\r\n\r\n"))
            .unwrap();
        let mut out = vec![0u8; 18];
        client.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"SIP/2.0 200 OK\r\n\r\n");
    }

    #[tokio::test]
    async fn serve_drops_the_connection_on_non_sip_bytes() {
        let (mut client, server) = tokio::io::duplex(4096);
        let (reader, writer) = tokio::io::split(server);
        let (inbound_tx, _inbound_rx) = flume::unbounded();
        let connection_map = Arc::new(DashMap::new());
        let served = tokio::spawn(serve_sip_stream(
            reader,
            writer,
            context(),
            BytesMut::new(),
            inbound_tx,
            connection_map.clone(),
            None,
            None,
            None,
        ));
        client.write_all(b"HELO example.com\r\n").await.unwrap();
        served.await.unwrap();
        assert!(!connection_map.contains_key(&ConnectionId(42)));
    }

    const REGISTER: &[u8] = concat!(
        "REGISTER sip:ims.example.com SIP/2.0\r\n",
        "Via: SIP/2.0/TLS 203.0.113.9:51000;branch=z9hG4bK4021\r\n",
        "From: <sip:001010000000001@ims.example.com>;tag=99a1\r\n",
        "To: <sip:001010000000001@ims.example.com>\r\n",
        "Call-ID: 7f2c1d40a8@203.0.113.9\r\n",
        "CSeq: 1 REGISTER\r\n",
        "Content-Length: 0\r\n",
        "\r\n",
    )
    .as_bytes();

    /// A ban raised while its source is holding a connection open closes that
    /// connection, and the reconnect the source then has to make is refused at
    /// accept for as long as the ban lasts.
    ///
    /// The ACL runs at accept and the re-check runs once the handshake
    /// completes, so a source that never reconnects meets neither again.
    /// Observed in production over TLS: REGISTERs with rejected credentials kept
    /// reaching the script for two minutes after the ban was raised, each one
    /// sliding its expiry further out, while every other client behind the same
    /// address was refused at accept for the whole time; eight minutes in, a
    /// REGISTER carrying the *right* password came up that same connection and
    /// its binding was stored, with the source still banned.
    ///
    /// Runs in a process of its own: it installs the process-wide ban store, and
    /// so does another test in this binary.
    #[test]
    fn a_ban_closes_the_connection_its_source_already_holds_open() {
        crate::own_process::run(
            concat!(
                module_path!(),
                "::a_ban_closes_the_connection_its_source_already_holds_open"
            ),
            || {
                let runtime = tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()
                    .expect("a tokio runtime for the connection under test");
                runtime.block_on(a_banned_source_loses_the_connection_it_holds());
            },
        );
    }

    async fn a_banned_source_loses_the_connection_it_holds() {
        // Three rejected credentials inside the window ban for 300 s, at weight
        // 1 per signal so the count is exactly the number of REGISTERs sent.
        let store = Arc::new(crate::security::AutoBanStore::new(
            3,
            600,
            300,
            &[],
            1,
            0,
            3600,
        ));
        crate::security::set_auto_ban(Arc::clone(&store));

        let source: SocketAddr = "203.0.113.9:51000".parse().expect("a test address");
        let context = StreamContext {
            transport: Transport::Tls,
            remote_addr: source,
            ..context()
        };
        let (mut client, server) = tokio::io::duplex(8192);
        let (reader, writer) = tokio::io::split(server);
        let (inbound_tx, inbound_rx) = flume::unbounded();
        let connection_map: Arc<DashMap<ConnectionId, SendQueue>> = Arc::new(DashMap::new());
        let registry = StreamConnections::new();
        let (close_tx, close_rx) = flume::unbounded();
        let served = tokio::spawn(serve_sip_stream(
            reader,
            writer,
            context,
            BytesMut::new(),
            inbound_tx,
            Arc::clone(&connection_map),
            Some(registry.clone()),
            None,
            Some(close_tx),
        ));

        // One connection, three REGISTERs, each answered with a challenge the
        // peer gets wrong — what the auth path reports per rejected credential.
        for attempt in 1..=3 {
            client
                .write_all(REGISTER)
                .await
                .expect("the connection is still live");
            let message = tokio::time::timeout(Duration::from_secs(10), inbound_rx.recv_async())
                .await
                .expect("the REGISTER must reach the dispatcher")
                .expect("the inbound channel must stay open");
            assert_eq!(&message.data[..], REGISTER);
            assert_eq!(
                store.record_strong_failure(source.ip()),
                attempt == 3,
                "attempt {attempt} of 3 against a threshold of 3",
            );
        }

        // The connection is gone: the task returned, the peer sees the close,
        // and both registries are clear.
        tokio::time::timeout(Duration::from_secs(10), served)
            .await
            .expect("the banned source's open connection must be closed")
            .expect("the connection task must not panic");
        let mut after_the_ban = [0u8; 1];
        assert_eq!(
            client
                .read(&mut after_the_ban)
                .await
                .expect("reading a closed connection is EOF, not an error"),
            0,
            "the peer must see its connection close"
        );
        assert!(!connection_map.contains_key(&ConnectionId(42)));
        assert!(registry.get(&source, Transport::Tls).is_none());
        // RFC 5626 §4.2.2 flow failure: a binding that arrived over it goes too.
        assert_eq!(
            close_rx
                .recv_async()
                .await
                .expect("the registrar must hear the flow fail"),
            42
        );

        // What the peer does next is reconnect, and that is refused at accept
        // for as long as the ban holds — the attempt carrying the right password
        // included, which is the one that used to be accepted and stored.
        let acl = crate::transport::acl::TransportAcl::new(vec![], vec![]);
        assert!(!acl.is_allowed(source.ip()));
        store.record_success(source.ip());
        assert!(
            !acl.is_allowed(source.ip()),
            "valid credentials clear the failure count; they do not lift a ban"
        );
        let now = std::time::Instant::now();
        assert!(store.is_banned_at(source.ip(), now + Duration::from_secs(290)));
        assert!(
            !store.is_banned_at(source.ip(), now + Duration::from_secs(310)),
            "the ban must still lapse at its expiry"
        );
    }

    // --- classify_sip_only (listeners that are not half of a mux) -----------

    /// The probe that motivated the classifier: a complete, well-formed HTTP
    /// request, as a vulnerability scanner sends it to a TLS SIP port.
    const HTTP_PROBE: &[u8] = concat!(
        "GET /phpinfo.php HTTP/1.1\r\n",
        "Host: proxy.example.com\r\n",
        "User-Agent: Mozilla/5.0\r\n",
        "\r\n",
    )
    .as_bytes();

    #[tokio::test]
    async fn classify_sip_only_serves_sip_and_keeps_the_consumed_prefix() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        client.write_all(INVITE).await.unwrap();
        match classify_sip_only(&mut server).await {
            SipOnlyVerdict::Serve(prefix) => assert_eq!(
                &prefix[..],
                INVITE,
                "consumed bytes must be handed back to seed the framer"
            ),
            other => panic!("expected Serve, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn classify_sip_only_rejects_a_complete_http_probe() {
        // Why the classifier has to exist: framing alone reports this probe as
        // a complete message (an HTTP header block ends in \r\n\r\n and has no
        // Content-Length, so the length is the header block), which is how it
        // used to reach the parser with the connection still open and the
        // source never counted.
        assert_eq!(
            extract_sip_message_length(HTTP_PROBE),
            Some(HTTP_PROBE.len()),
            "precondition: framing cannot tell this from a SIP message"
        );

        let (mut client, mut server) = tokio::io::duplex(4096);
        client.write_all(HTTP_PROBE).await.unwrap();
        assert_eq!(
            classify_sip_only(&mut server).await,
            SipOnlyVerdict::Abuse("an HTTP request line")
        );
    }

    #[tokio::test]
    async fn classify_sip_only_rejects_a_websocket_upgrade() {
        // Valid on a wss listener or a tls+wss mux, abuse on a SIP-only one:
        // there is no WebSocket half here to hand it to.
        let (mut client, mut server) = tokio::io::duplex(4096);
        client.write_all(UPGRADE).await.unwrap();
        assert_eq!(
            classify_sip_only(&mut server).await,
            SipOnlyVerdict::Abuse("an HTTP request line")
        );
    }

    #[tokio::test]
    async fn classify_sip_only_rejects_binary_garbage() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        client.write_all(b"\x16\x03\x01\x00\x9c").await.unwrap();
        assert_eq!(
            classify_sip_only(&mut server).await,
            SipOnlyVerdict::Abuse("non-SIP bytes")
        );
    }

    #[tokio::test(start_paused = true)]
    async fn classify_sip_only_keeps_a_silent_peer() {
        // RFC 5923 connection reuse: a peer may open a connection and wait for
        // siphon to send the first request. Never mistaken for a probe.
        let (_client, mut server) = tokio::io::duplex(4096);
        assert_eq!(
            classify_sip_only(&mut server).await,
            SipOnlyVerdict::Serve(BytesMut::new())
        );
    }

    #[tokio::test]
    async fn classify_sip_only_does_not_count_a_connect_and_close() {
        // An L4 health check (an AWS NLB target check, say) connects and closes
        // without sending anything. Dropped, but never an auto-ban signal —
        // banning it would take siphon out of its own load balancer.
        let (client, mut server) = tokio::io::duplex(4096);
        drop(client);
        assert_eq!(classify_sip_only(&mut server).await, SipOnlyVerdict::Gone);
    }

    #[tokio::test]
    async fn sniff_sip_or_drop_returns_a_seed_only_for_sip() {
        let scanner = "203.0.113.9:41000".parse().unwrap();

        let (mut client, mut server) = tokio::io::duplex(4096);
        client.write_all(INVITE).await.unwrap();
        let seed = sniff_sip_or_drop(&mut server, scanner, Transport::Tls)
            .await
            .expect("SIP must be served");
        assert_eq!(&seed[..], INVITE);

        let (mut client, mut server) = tokio::io::duplex(4096);
        client.write_all(HTTP_PROBE).await.unwrap();
        assert!(
            sniff_sip_or_drop(&mut server, scanner, Transport::Tls)
                .await
                .is_none(),
            "an HTTP probe must not reach the framer"
        );
    }
}
