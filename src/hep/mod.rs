//! HEP v3 (Homer Encapsulation Protocol) capture and sender.
//!
//! Captures the SIP messages flowing through the proxy and forwards them as
//! HEP v3 packets to a Homer/heplify-server collector for call flow
//! visualization. With `tracing.hep.diameter` and `tracing.hep.sbi` it also
//! sends every Diameter message (type 0x38) and every SBI request and
//! response (type 0x68) as JSON documents ([`signalling`]), tied to the call
//! they are run for when siphon knows it ([`correlation`]).

pub mod correlation;
pub mod diameter;
pub mod encoder;
pub mod sbi;
pub mod signalling;

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpStream, UdpSocket};
use tracing::{debug, error, info, warn};

use crate::config::{HepConfig, HepTransport};
use crate::transport::Transport;
use correlation::Correlations;
use encoder::{encode_hep3, extract_call_id, CaptureInfo, IpProtocol, ProtocolType};

pub use signalling::{bind_diameter, bind_sbi, tap_diameter};

/// Bound on one HEP packet write.
///
/// A capture server that accepts the connection and then stops reading it
/// stalls this single sender task, and every packet after that is dropped at the
/// producer's `try_send` — capture goes silently dead with the connection still
/// showing as established. Bounding it turns that into a reconnect.
const HEP_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// The sender the Diameter and SBI taps reach, set once at start.
static INSTALLED: OnceLock<Arc<HepSender>> = OnceLock::new();

/// Make `sender` the one the Diameter and SBI taps use, and start the sweep
/// of its correlation entries. A second install is ignored.
pub fn install(sender: Arc<HepSender>) {
    if sender.signalling_enabled() {
        let sweeper = Arc::clone(&sender);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(correlation::SWEEP_INTERVAL);
            loop {
                interval.tick().await;
                sweeper
                    .correlations
                    .sweep(Instant::now(), correlation::MAX_AGE);
            }
        });
    }
    let _ = INSTALLED.set(sender);
}

/// The installed sender, if HEP capture is configured.
#[inline]
pub fn installed() -> Option<&'static Arc<HepSender>> {
    INSTALLED.get()
}

/// Packets dropped instead of sent, reported at most once per interval.
struct Drops {
    interval: Duration,
    epoch: Instant,
    /// Milliseconds since `epoch` of the last report, plus one (0: never).
    last_report: AtomicU64,
    queue_full: AtomicU64,
    oversize: AtomicU64,
}

impl Drops {
    fn new(interval: Duration) -> Self {
        Self {
            interval,
            epoch: Instant::now(),
            last_report: AtomicU64::new(0),
            queue_full: AtomicU64::new(0),
            oversize: AtomicU64::new(0),
        }
    }

    fn record(&self, counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
        let now = u64::try_from(self.epoch.elapsed().as_millis())
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        let last = self.last_report.load(Ordering::Relaxed);
        let due = last == 0
            || now.saturating_sub(last)
                >= u64::try_from(self.interval.as_millis()).unwrap_or(u64::MAX);
        if due
            && self
                .last_report
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            let queue_full = self.queue_full.swap(0, Ordering::Relaxed);
            let oversize = self.oversize.swap(0, Ordering::Relaxed);
            warn!(
                queue_full,
                oversize,
                "HEP capture dropped packets: the send queue was full, or a packet was \
                 longer than the 65535 octets a HEP3 length can state"
            );
        }
    }
}

/// Asynchronous HEP sender — captures messages and ships them to a collector.
///
/// Capture calls are non-blocking: they encode HEP packets and enqueue them on a
/// channel. A background tokio task drains the channel and sends packets over
/// UDP, TCP, or TLS to the configured collector.
pub struct HepSender {
    sender: flume::Sender<Bytes>,
    agent_id: u32,
    /// The configured `agent_id` as written, sent as the node name (0x0013).
    node_name: Option<Box<str>>,
    /// Send Diameter messages (type 0x38).
    diameter: bool,
    /// Send SBI requests and responses (type 0x68).
    sbi: bool,
    correlations: Correlations,
    drops: Drops,
}

impl HepSender {
    /// Create a new `HepSender` and spawn the background sender task.
    ///
    /// Returns an error if the collector endpoint address cannot be resolved.
    pub async fn new(config: &HepConfig) -> io::Result<Self> {
        let endpoint: SocketAddr = config
            .endpoint
            .parse()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;

        let agent_id = parse_agent_id(config.agent_id.as_deref());

        let (sender, receiver) = flume::bounded(4096);

        match config.transport {
            HepTransport::Udp => {
                spawn_udp_sender(endpoint, receiver, config.error_log_interval);
            }
            HepTransport::Tcp => {
                spawn_tcp_sender(endpoint, receiver);
            }
            HepTransport::Tls => {
                let server_name = config.tls_server_name.clone().unwrap_or_else(|| {
                    config
                        .endpoint
                        .split(':')
                        .next()
                        .unwrap_or("localhost")
                        .to_string()
                });
                let ca_cert = config.ca_cert.clone();
                spawn_tls_sender(endpoint, receiver, server_name, ca_cert);
            }
        }

        info!(
            endpoint = %endpoint,
            transport = ?config.transport,
            agent_id = agent_id,
            diameter = config.diameter,
            sbi = config.sbi,
            "HEP capture started"
        );

        Ok(Self {
            sender,
            agent_id,
            node_name: config.agent_id.as_deref().map(Box::from),
            diameter: config.diameter,
            sbi: config.sbi,
            correlations: Correlations::default(),
            drops: Drops::new(Duration::from_secs(config.error_log_interval)),
        })
    }

    /// Capture an inbound SIP message (received from the network).
    pub fn capture_inbound(
        &self,
        source: SocketAddr,
        local_addr: SocketAddr,
        transport: Transport,
        raw: &[u8],
    ) {
        self.capture(source, local_addr, transport, raw);
    }

    /// Capture an outbound SIP message (sent to the network).
    pub fn capture_outbound(
        &self,
        local_addr: SocketAddr,
        destination: SocketAddr,
        transport: Transport,
        raw: &[u8],
    ) {
        self.capture(local_addr, destination, transport, raw);
    }

    fn capture(
        &self,
        source: SocketAddr,
        destination: SocketAddr,
        transport: Transport,
        raw: &[u8],
    ) {
        self.send(Packet {
            source,
            destination,
            ip_protocol: IpProtocol::from(transport),
            protocol_type: ProtocolType::Sip,
            at: SystemTime::now(),
            payload: raw,
            correlation_id: extract_call_id(raw).map(str::as_bytes),
        });
    }

    /// Sessions currently tied to a SIP call, Diameter and SBI together.
    pub fn correlations_held(&self) -> usize {
        self.correlations.len()
    }

    /// Whether Diameter or SBI is sent, so correlation entries are kept.
    fn signalling_enabled(&self) -> bool {
        self.diameter || self.sbi
    }

    /// Encode and queue one packet. Fire-and-forget: a full queue or a packet
    /// too long for HEP3 drops it, counted and reported at most once per
    /// `error_log_interval`.
    fn send(&self, packet: Packet<'_>) {
        let (timestamp_secs, timestamp_usecs) = timestamp(packet.at);
        let info = CaptureInfo {
            source: packet.source,
            destination: packet.destination,
            ip_protocol: packet.ip_protocol,
            protocol_type: packet.protocol_type,
            timestamp_secs,
            timestamp_usecs,
            agent_id: self.agent_id,
            node_name: self.node_name.as_deref().map(str::as_bytes),
            payload: packet.payload,
            correlation_id: packet.correlation_id,
        };
        let Some(encoded) = encode_hep3(&info) else {
            self.drops.record(&self.drops.oversize);
            return;
        };
        if self.sender.try_send(encoded.freeze()).is_err() {
            self.drops.record(&self.drops.queue_full);
        }
    }
}

/// One packet for [`HepSender::send`].
struct Packet<'a> {
    source: SocketAddr,
    destination: SocketAddr,
    ip_protocol: IpProtocol,
    protocol_type: ProtocolType,
    at: SystemTime,
    payload: &'a [u8],
    correlation_id: Option<&'a [u8]>,
}

/// Parse the agent_id config string into a u32.
/// If numeric, use directly. Otherwise hash the string.
fn parse_agent_id(agent_id: Option<&str>) -> u32 {
    match agent_id {
        Some(id) => id.parse::<u32>().unwrap_or_else(|_| {
            // Simple FNV-1a hash for string agent IDs
            let mut hash: u32 = 2166136261;
            for byte in id.bytes() {
                hash ^= byte as u32;
                hash = hash.wrapping_mul(16777619);
            }
            hash
        }),
        None => 1,
    }
}

/// Get current wall-clock time as (seconds, microseconds) since UNIX epoch.
#[cfg(test)]
fn now_timestamp() -> (u32, u32) {
    timestamp(SystemTime::now())
}

/// `at` as (seconds, microseconds) since the UNIX epoch.
fn timestamp(at: SystemTime) -> (u32, u32) {
    let duration = at.duration_since(UNIX_EPOCH).unwrap_or_default();
    (duration.as_secs() as u32, duration.subsec_micros())
}

// ---------------------------------------------------------------------------
// Background sender tasks
// ---------------------------------------------------------------------------

fn spawn_udp_sender(
    endpoint: SocketAddr,
    receiver: flume::Receiver<Bytes>,
    error_log_interval: u64,
) {
    tokio::spawn(async move {
        // Bind to any available port
        let bind_addr = if endpoint.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let socket = match UdpSocket::bind(bind_addr).await {
            Ok(socket) => socket,
            Err(error) => {
                error!(endpoint = %endpoint, "failed to bind HEP UDP socket: {error}");
                return;
            }
        };
        if let Err(error) = socket.connect(endpoint).await {
            error!(endpoint = %endpoint, "failed to connect HEP UDP socket: {error}");
            return;
        }

        debug!(endpoint = %endpoint, "HEP UDP sender connected");

        let interval = std::time::Duration::from_secs(error_log_interval);
        let mut last_error_log = Instant::now() - interval - std::time::Duration::from_secs(1);
        let mut suppressed: u64 = 0;

        while let Ok(packet) = receiver.recv_async().await {
            if let Err(error) = socket.send(&packet).await {
                if last_error_log.elapsed() >= interval {
                    if suppressed > 0 {
                        warn!(endpoint = %endpoint, suppressed, "HEP UDP send failed: {error}");
                    } else {
                        warn!(endpoint = %endpoint, "HEP UDP send failed: {error}");
                    }
                    suppressed = 0;
                    last_error_log = Instant::now();
                } else {
                    suppressed += 1;
                }
            }
        }
    });
}

fn spawn_tcp_sender(endpoint: SocketAddr, receiver: flume::Receiver<Bytes>) {
    tokio::spawn(async move {
        tcp_sender_loop(endpoint, &receiver).await;
    });
}

/// TCP sender loop with reconnection on failure.
async fn tcp_sender_loop(endpoint: SocketAddr, receiver: &flume::Receiver<Bytes>) {
    loop {
        let mut stream = match TcpStream::connect(endpoint).await {
            Ok(stream) => {
                debug!(endpoint = %endpoint, "HEP TCP sender connected");
                stream
            }
            Err(error) => {
                warn!(endpoint = %endpoint, "HEP TCP connect failed: {error}, retrying in 5s");
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                continue;
            }
        };

        // Drain the channel, writing each packet to the TCP stream.
        while let Ok(packet) = receiver.recv_async().await {
            match tokio::time::timeout(HEP_WRITE_TIMEOUT, stream.write_all(&packet)).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    warn!(endpoint = %endpoint, "HEP TCP write failed: {error}, reconnecting");
                    break;
                }
                Err(_) => {
                    warn!(
                        endpoint = %endpoint,
                        timeout = ?HEP_WRITE_TIMEOUT,
                        "HEP TCP write stalled — capture server is not draining its \
                         socket; reconnecting"
                    );
                    break;
                }
            }
        }

        // If recv_async returns Err, the channel is closed — exit.
        if receiver.is_disconnected() {
            break;
        }
    }
}

fn spawn_tls_sender(
    endpoint: SocketAddr,
    receiver: flume::Receiver<Bytes>,
    server_name: String,
    ca_cert: Option<String>,
) {
    tokio::spawn(async move {
        tls_sender_loop(endpoint, &receiver, &server_name, ca_cert.as_deref()).await;
    });
}

/// TLS sender loop with reconnection on failure.
async fn tls_sender_loop(
    endpoint: SocketAddr,
    receiver: &flume::Receiver<Bytes>,
    server_name: &str,
    ca_cert: Option<&str>,
) {
    use tokio_rustls::rustls;
    use tokio_rustls::TlsConnector;

    let tls_config = match crate::transport::client_tls::client_config(ca_cert) {
        Ok(config) => config,
        Err(error) => {
            error!("failed to build HEP TLS config: {error}");
            return;
        }
    };
    let connector = TlsConnector::from(Arc::new(tls_config));

    let sni = match rustls::pki_types::ServerName::try_from(server_name.to_string()) {
        Ok(name) => name,
        Err(error) => {
            error!(server_name = %server_name, "invalid HEP TLS server name: {error}");
            return;
        }
    };

    loop {
        let tcp_stream = match TcpStream::connect(endpoint).await {
            Ok(stream) => stream,
            Err(error) => {
                warn!(endpoint = %endpoint, "HEP TLS connect failed: {error}, retrying in 5s");
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                continue;
            }
        };

        let mut tls_stream = match connector.connect(sni.clone(), tcp_stream).await {
            Ok(stream) => {
                debug!(endpoint = %endpoint, "HEP TLS sender connected");
                stream
            }
            Err(error) => {
                warn!(endpoint = %endpoint, "HEP TLS handshake failed: {error}, retrying in 5s");
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                continue;
            }
        };

        while let Ok(packet) = receiver.recv_async().await {
            match tokio::time::timeout(HEP_WRITE_TIMEOUT, tls_stream.write_all(&packet)).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    warn!(endpoint = %endpoint, "HEP TLS write failed: {error}, reconnecting");
                    break;
                }
                Err(_) => {
                    warn!(
                        endpoint = %endpoint,
                        timeout = ?HEP_WRITE_TIMEOUT,
                        "HEP TLS write stalled — capture server is not draining its \
                         socket; reconnecting"
                    );
                    break;
                }
            }
        }

        if receiver.is_disconnected() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn parse_agent_id_numeric() {
        assert_eq!(parse_agent_id(Some("42")), 42);
        assert_eq!(parse_agent_id(Some("0")), 0);
        assert_eq!(parse_agent_id(Some("100")), 100);
    }

    #[test]
    fn parse_agent_id_string_hash() {
        let id = parse_agent_id(Some("siphon-registrar"));
        assert_ne!(id, 0);
        // Same input produces same hash
        assert_eq!(id, parse_agent_id(Some("siphon-registrar")));
        // Different input produces different hash
        assert_ne!(id, parse_agent_id(Some("siphon-proxy")));
    }

    #[test]
    fn parse_agent_id_default() {
        assert_eq!(parse_agent_id(None), 1);
    }

    #[test]
    fn now_timestamp_reasonable() {
        let (secs, usecs) = now_timestamp();
        // Should be after 2020-01-01
        assert!(secs > 1577836800);
        // Microseconds should be less than 1 second
        assert!(usecs < 1_000_000);
    }

    #[tokio::test]
    async fn hep_sender_udp_roundtrip() {
        // Bind a mock collector socket
        let collector = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let collector_addr = collector.local_addr().unwrap();

        let config = HepConfig {
            endpoint: collector_addr.to_string(),
            version: 3,
            transport: HepTransport::Udp,
            agent_id: Some("99".to_string()),
            ca_cert: None,
            tls_server_name: None,
            error_log_interval: 60,
            diameter: false,
            sbi: false,
        };

        let sender = HepSender::new(&config).await.unwrap();

        let sip_payload = concat!(
            "INVITE sip:bob@biloxi.com SIP/2.0\r\n",
            "Call-ID: test-roundtrip@host\r\n",
            "Content-Length: 0\r\n",
            "\r\n",
        );

        let source = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 5060);
        let destination = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 5060);

        sender.capture_inbound(source, destination, Transport::Udp, sip_payload.as_bytes());

        // Give the background sender task time to pick up and send the packet
        tokio::task::yield_now().await;

        // Receive the HEP packet on the mock collector
        let mut buffer = vec![0u8; 4096];
        let timeout = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            collector.recv(&mut buffer),
        )
        .await
        .expect("timeout waiting for HEP packet");

        let length = timeout.unwrap();
        let packet = &buffer[..length];

        // Verify HEP v3 magic
        assert_eq!(&packet[0..4], b"HEP3");

        // Verify total length matches
        let total_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
        assert_eq!(total_len, length);

        // Verify the SIP payload is embedded in the packet (search for bytes, not string,
        // since the HEP envelope contains binary data)
        let needle = b"INVITE sip:bob@biloxi.com";
        assert!(
            packet.windows(needle.len()).any(|window| window == needle),
            "SIP payload not found in HEP packet"
        );
    }

    /// A named agent reaches the collector as its name (0x0013) and as the
    /// number derived from it (0x000c and 0x003e); an unnamed one sends no
    /// name.
    #[tokio::test]
    async fn a_named_agent_is_sent_by_name_and_number() {
        use std::collections::HashMap;

        async fn chunks_received(agent_id: Option<&str>) -> HashMap<u16, Vec<u8>> {
            let collector = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let config = HepConfig {
                endpoint: collector.local_addr().unwrap().to_string(),
                version: 3,
                transport: HepTransport::Udp,
                agent_id: agent_id.map(String::from),
                ca_cert: None,
                tls_server_name: None,
                error_log_interval: 60,
                diameter: false,
                sbi: false,
            };
            let sender = HepSender::new(&config).await.unwrap();
            let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 5060);
            sender.capture_inbound(
                address,
                address,
                Transport::Udp,
                b"OPTIONS sip:a SIP/2.0\r\n\r\n",
            );
            let mut buffer = vec![0u8; 4096];
            let length = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                collector.recv(&mut buffer),
            )
            .await
            .expect("a HEP packet")
            .unwrap();
            let mut chunks = HashMap::new();
            let mut offset = 6;
            while offset + 6 <= length {
                let kind = u16::from_be_bytes([buffer[offset + 2], buffer[offset + 3]]);
                let size =
                    usize::from(u16::from_be_bytes([buffer[offset + 4], buffer[offset + 5]]));
                chunks.insert(kind, buffer[offset + 6..offset + size].to_vec());
                offset += size;
            }
            chunks
        }

        let named = chunks_received(Some("siphon-sbc")).await;
        let number = parse_agent_id(Some("siphon-sbc")).to_be_bytes();
        assert_eq!(named[&0x0013], b"siphon-sbc");
        assert_eq!(named[&0x000c], number);
        assert_eq!(named[&0x003e], number);

        let unnamed = chunks_received(None).await;
        assert!(!unnamed.contains_key(&0x0013));
        assert_eq!(unnamed[&0x003e], 1u32.to_be_bytes());
    }

    #[tokio::test]
    async fn hep_sender_tcp_roundtrip() {
        use tokio::net::TcpListener;

        // Bind a mock TCP collector
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let collector_addr = listener.local_addr().unwrap();

        let config = HepConfig {
            endpoint: collector_addr.to_string(),
            version: 3,
            transport: HepTransport::Tcp,
            agent_id: Some("77".to_string()),
            ca_cert: None,
            tls_server_name: None,
            error_log_interval: 60,
            diameter: false,
            sbi: false,
        };

        let sender = HepSender::new(&config).await.unwrap();

        let sip_payload = concat!(
            "REGISTER sip:atlanta.com SIP/2.0\r\n",
            "Call-ID: tcp-test@host\r\n",
            "Content-Length: 0\r\n",
            "\r\n",
        );

        let source = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5060);
        let destination = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5060);

        sender.capture_outbound(source, destination, Transport::Tcp, sip_payload.as_bytes());

        // Accept connection and read data
        let timeout = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buffer = vec![0u8; 4096];
            let mut total = 0;
            // Read until we get a complete HEP packet
            loop {
                use tokio::io::AsyncReadExt;
                let n = stream.read(&mut buffer[total..]).await.unwrap();
                if n == 0 {
                    break;
                }
                total += n;
                // Check if we have a complete packet (HEP3 magic + length)
                if total >= 6 {
                    let expected = u16::from_be_bytes([buffer[4], buffer[5]]) as usize;
                    if total >= expected {
                        break;
                    }
                }
            }
            buffer.truncate(total);
            buffer
        })
        .await
        .expect("timeout waiting for HEP TCP packet");

        let packet = timeout;
        assert_eq!(&packet[0..4], b"HEP3");

        let total_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
        assert_eq!(total_len, packet.len());
    }

    #[tokio::test]
    async fn hep_sender_channel_backpressure() {
        // Use a non-existent endpoint — we just test the channel behavior
        let config = HepConfig {
            endpoint: "127.0.0.1:1".to_string(),
            version: 3,
            transport: HepTransport::Udp,
            agent_id: None,
            ca_cert: None,
            tls_server_name: None,
            error_log_interval: 60,
            diameter: false,
            sbi: false,
        };

        let sender = HepSender::new(&config).await.unwrap();

        // Sending should not block even if the collector is unreachable
        let source = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5060);
        let destination = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5060);

        for _ in 0..100 {
            sender.capture_inbound(
                source,
                destination,
                Transport::Udp,
                b"SIP/2.0 200 OK\r\nCall-ID: test\r\n\r\n",
            );
        }
        // If we get here without blocking, the test passes
    }
}
