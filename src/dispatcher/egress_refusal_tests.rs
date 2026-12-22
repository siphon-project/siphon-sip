//! A relayed request whose retransmission is refused at egress.
//!
//! The P-CSCF relays a request to a UE's protected server port, and the UE's
//! security association pair is deleted before the request is answered: a
//! reg-event NOTIFY after a network-initiated de-registration, whose pair
//! lives only for the NOTIFY's grace. The next retransmission (Timer E) would
//! leave in clear and is refused (TS 33.203 clause 7.1). That refusal is a
//! transport error: the client transaction ends there (RFC 3261 §17.1.4) and
//! the branch is answered as if a 503 had been received (§16.9), which the
//! proxy forwards upstream as a 500 (§16.7 step 6).
//!
//! Before: the refusal was reported as a closed outbound channel at ERROR,
//! every later retransmission was refused and reported again, and the branch
//! was answered 408 only when Timer F fired.

use std::net::SocketAddr;
use std::time::Instant;

use super::ipsec_lifecycle_tests::{install, p_cscf, p_cscf_capturing};
use super::proxy_dialog_state_tests::{Proxy, Sent};
use super::*;

/// Relays every request to the UE's protected server port.
const TO_THE_UE: &str = concat!(
    "from siphon import proxy\n",
    "\n",
    "@proxy.on_request\n",
    "def route(request):\n",
    "    request.relay(\"sip:ue@198.51.100.140:6101\")\n",
);

/// The serving CSCF the NOTIFY comes from.
const NOTIFIER: &str = "198.51.100.12:5060";

fn notify() -> String {
    format!(
        concat!(
            "NOTIFY sip:ue@198.51.100.140:6101 SIP/2.0\r\n",
            "Via: SIP/2.0/UDP {notifier};branch=z9hG4bK-reg-notify-1\r\n",
            "Max-Forwards: 70\r\n",
            "From: <sip:+15550100@ims.example.invalid>;tag=notifier-tag\r\n",
            "To: <sip:+15550100@ims.example.invalid>;tag=ue-tag\r\n",
            "Call-ID: reg-subscription@ims.example.invalid\r\n",
            "CSeq: 2 NOTIFY\r\n",
            "Event: reg\r\n",
            "Subscription-State: terminated;reason=noresource\r\n",
            "Content-Length: 0\r\n",
            "\r\n",
        ),
        notifier = NOTIFIER,
    )
}

/// Where each sent message went, and what it was, for an assertion message.
fn summary(sent: &[Sent]) -> Vec<String> {
    sent.iter()
        .map(|sent| {
            let what = match sent.message.status_code() {
                Some(status) => status.to_string(),
                None => sent
                    .message
                    .method()
                    .map(|method| method.as_str().to_string())
                    .unwrap_or_default(),
            };
            format!("{what} -> {}", sent.destination)
        })
        .collect()
}

fn fires_at(proxy: &Proxy, request: &SipMessage, name: TimerName) -> Option<Instant> {
    let key = TransactionManager::key_from_message(request).expect("a transaction key");
    proxy
        .state
        .timer_wheel
        .get(&format!("{}:{:?}", key, name))
        .map(|entry| entry.fires_at)
}

fn advance_to(proxy: &Proxy, now: Instant) {
    tokio::task::block_in_place(|| fire_expired_timers_at(&proxy.state, now));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_retransmission_refused_at_egress_ends_the_branch_at_once() {
    let (proxy, manager) = p_cscf(TO_THE_UE);
    let ue: SocketAddr = "198.51.100.140:6100".parse().expect("a literal address");
    install(&manager, ue).await;

    proxy.request(NOTIFIER, &notify());
    let sent = proxy.wire();
    let relayed: Vec<SipMessage> = sent
        .iter()
        .filter(|sent| sent.destination == "198.51.100.140:6101")
        .map(|sent| sent.message.clone())
        .collect();
    assert_eq!(
        relayed.len(),
        1,
        "relayed over the live pair: {:?}",
        summary(&sent)
    );
    let relayed = &relayed[0];

    manager
        .delete_sa_pair(&ue.ip(), ue.port())
        .await
        .expect("deleted");
    let due = fires_at(&proxy, relayed, TimerName::E).expect("Timer E runs");
    let timeout_at = fires_at(&proxy, relayed, TimerName::F).expect("Timer F runs");

    let log = crate::log_capture::LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .with_writer(log.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        advance_to(&proxy, due);
    });
    let log = log.rendered();

    let sent = proxy.wire();
    assert!(
        sent.iter()
            .all(|sent| sent.destination != "198.51.100.140:6101"),
        "nothing leaves toward the UE in clear: {:?}",
        summary(&sent)
    );
    let answers: Vec<u16> = sent
        .iter()
        .filter(|sent| sent.destination == NOTIFIER)
        .filter_map(|sent| sent.message.status_code())
        .filter(|status| *status >= 200)
        .collect();
    assert_eq!(
        answers,
        vec![500],
        "the branch is answered at once, as a 503 forwarded upstream as 500"
    );
    assert!(
        !log.contains("closed channel") && !log.contains("ERROR"),
        "a refusal is not reported as a closed channel: {log}"
    );
    assert!(
        fires_at(&proxy, relayed, TimerName::E).is_none(),
        "the client transaction is over (RFC 3261 §17.1.4)"
    );

    // Nothing more when Timer F would have fired.
    advance_to(&proxy, timeout_at);
    let sent = proxy.wire();
    assert!(
        sent.is_empty(),
        "no late 408 or retransmission: {:?}",
        summary(&sent)
    );
}

/// HEP capture shows what left: the relayed NOTIFY once, not the retransmission
/// egress refused. Before, capture ran ahead of the egress guard and recorded
/// every refused retransmission as sent.
#[tokio::test(flavor = "multi_thread")]
async fn a_retransmission_refused_at_egress_is_not_captured() {
    let collector = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("a collector socket");
    let endpoint = collector.local_addr().expect("the collector's address");
    let hep = HepSender::new(&crate::config::HepConfig {
        endpoint: endpoint.to_string(),
        version: 3,
        transport: crate::config::HepTransport::Udp,
        agent_id: None,
        ca_cert: None,
        tls_server_name: None,
        error_log_interval: 60,
        diameter: false,
        sbi: false,
    })
    .await
    .expect("a HEP sender");
    let (proxy, manager) = p_cscf_capturing(TO_THE_UE, hep);
    let ue: SocketAddr = "198.51.100.140:6100".parse().expect("a literal address");
    install(&manager, ue).await;

    proxy.request(NOTIFIER, &notify());
    let relayed: Vec<SipMessage> = proxy
        .wire()
        .into_iter()
        .filter(|sent| sent.destination == "198.51.100.140:6101")
        .map(|sent| sent.message)
        .collect();
    assert_eq!(relayed.len(), 1, "relayed over the live pair");
    let relayed = &relayed[0];
    let bytes = relayed.to_bytes();

    manager
        .delete_sa_pair(&ue.ip(), ue.port())
        .await
        .expect("deleted");
    let due = fires_at(&proxy, relayed, TimerName::E).expect("Timer E runs");
    advance_to(&proxy, due);
    let _ = proxy.wire();

    let mut packets = Vec::new();
    let mut buffer = vec![0u8; 65_536];
    while let Ok(Ok(length)) = tokio::time::timeout(
        std::time::Duration::from_millis(300),
        collector.recv(&mut buffer),
    )
    .await
    {
        packets.push(buffer[..length].to_vec());
    }
    let notify_captures = packets
        .iter()
        .filter(|packet| packet.windows(bytes.len()).any(|window| window == bytes))
        .count();
    assert_eq!(
        notify_captures, 1,
        "the NOTIFY that left is captured, the refused retransmission is not"
    );
}
