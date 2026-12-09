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

#[test]
fn the_standalone_scrape_reports_the_registrations_held() {
    let _guard = crate::metrics::REGISTRATIONS_GAUGE_TEST_LOCK.blocking_lock();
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

    let text = prometheus_scrape(Some(&registrar));
    assert_eq!(registrations_line(&text), "siphon_registrations_active 2");
}

#[test]
fn a_scrape_without_a_registrar_still_answers() {
    let _guard = crate::metrics::REGISTRATIONS_GAUGE_TEST_LOCK.blocking_lock();
    crate::metrics::init().ok();
    assert!(prometheus_scrape(None).contains("siphon_"));
}
