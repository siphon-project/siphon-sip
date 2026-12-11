//! The standalone Prometheus endpoint (`metrics.prometheus`) answers what the
//! admin `/metrics` answers for the registrations gauge: the registrar's count
//! when it is read. Since the gauge stopped being a running sum, a node that
//! serves Prometheus without the admin API read 0 however many were registered.

use super::prometheus_scrape;
use crate::registrar::{Registrar, RegistrarConfig};
use crate::sip::uri::SipUri;

fn registrations_line(text: &str) -> String {
    text.lines()
        .find(|line| line.starts_with("siphon_registrations_active "))
        .expect("the gauge")
        .to_string()
}

#[tokio::test]
async fn the_standalone_scrape_reports_the_registrations_held() {
    let _guard = crate::metrics::REGISTRATIONS_GAUGE_TEST_LOCK.lock().await;
    crate::metrics::init().ok();
    let registrar = Registrar::new(RegistrarConfig::default());
    for (user, host) in [("alice", "192.0.2.1"), ("bob", "192.0.2.2")] {
        registrar
            .save(
                &format!("sip:{user}@example.com"),
                SipUri::new(host.to_string()).with_user(user.to_string()),
                3600,
                1.0,
                format!("call-{user}"),
                1,
            )
            .unwrap();
    }
    crate::metrics::try_metrics()
        .expect("metrics")
        .registrations_active
        .set(-38);

    let text = prometheus_scrape(Some(&registrar)).await;
    assert_eq!(registrations_line(&text), "siphon_registrations_active 2");
}

#[tokio::test]
async fn a_scrape_without_a_registrar_still_answers() {
    let _guard = crate::metrics::REGISTRATIONS_GAUGE_TEST_LOCK.lock().await;
    crate::metrics::init().ok();
    assert!(prometheus_scrape(None).await.contains("siphon_"));
}

/// Behind a shared store the scrape reports the store's count: the local map
/// holds read-through copies of AoRs other nodes serve, so its size is not it.
#[tokio::test]
async fn the_scrape_reports_the_store_count_with_a_backend() {
    use crate::registrar::backend::{spawn_backend_writer, MemoryBackend, RegistrarBackend};
    let _guard = crate::metrics::REGISTRATIONS_GAUGE_TEST_LOCK.lock().await;
    crate::metrics::init().ok();
    let backend = MemoryBackend::new();
    let stored = crate::registrar::backend::tests::sample_stored_contact();
    for aor in [
        "sip:a@example.com",
        "sip:b@example.com",
        "sip:c@example.com",
    ] {
        backend
            .save(aor, std::slice::from_ref(&stored))
            .await
            .unwrap();
    }
    let registrar = Registrar::new(RegistrarConfig::default());
    registrar.set_backend_writer(spawn_backend_writer(backend));
    assert_eq!(registrar.aor_count(), 0);

    let text = prometheus_scrape(Some(&registrar)).await;
    assert_eq!(registrations_line(&text), "siphon_registrations_active 3");
}
