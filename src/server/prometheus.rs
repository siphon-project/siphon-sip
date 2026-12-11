//! The standalone Prometheus endpoint (`metrics.prometheus`): the registry in
//! text format on its own listener, for a node that does not run the admin API.

use tracing::{error, info};

use crate::config::PrometheusConfig;

/// What the endpoint answers. `siphon_registrations_active` is the registrar's
/// count when it is read, as on the admin `/metrics`: the gauge is no longer a
/// running sum, so without this a node serving Prometheus without the admin API
/// read 0 however many were registered.
pub(super) async fn prometheus_scrape(registrar: Option<&crate::registrar::Registrar>) -> String {
    if let Some(registrar) = registrar {
        registrar.publish_registration_count().await;
    }
    crate::metrics::encode_metrics()
}

/// Serve the endpoint on its listener, in the background.
pub(super) fn spawn(prom_config: &PrometheusConfig) {
    let listen_addr: std::net::SocketAddr = prom_config.listen.parse().unwrap_or_else(|error| {
        eprintln!(
            "Invalid metrics listen address '{}': {error}",
            prom_config.listen
        );
        std::process::exit(1);
    });
    let path = prom_config.path.clone();
    let cors = prom_config.cors.clone();
    tokio::spawn(async move {
        use axum::{routing::get, Router};
        let mut app = Router::new().route(
            &path,
            get(|| async {
                prometheus_scrape(
                    crate::script::api::registrar_arc().map(|registrar| registrar.as_ref()),
                )
                .await
            }),
        );
        if let Some(layer) = cors.as_ref().and_then(crate::cors::build_cors_layer) {
            app = app.layer(layer);
        }
        info!(addr = %listen_addr, path = %path, "Prometheus metrics endpoint started");
        match tokio::net::TcpListener::bind(listen_addr).await {
            Ok(listener) => {
                if let Err(error) = axum::serve(listener, app).await {
                    error!("metrics HTTP server failed: {error}");
                }
            }
            Err(error) => {
                error!(addr = %listen_addr, "failed to bind metrics listener: {error}");
            }
        }
    });
}

#[cfg(test)]
#[path = "prometheus_scrape_tests.rs"]
mod tests;
