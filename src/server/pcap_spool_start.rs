//! Startup of the per-call pcap spool (`capture.pcap`).
//!
//! Split out of `server/mod.rs` to keep that file inside its size budget. A
//! spool that was asked for and cannot start ends the process: running
//! without the captures an operator configured, and reporting healthy, is the
//! failure this refuses.

use std::collections::HashMap;
use std::net::SocketAddr;

use tracing::error;

use crate::pcap_spool::{self, LocalAddresses};
use crate::transport::Transport;

/// Install the spool and its retention task when `capture.pcap` is configured.
pub(super) fn start_pcap_spool(
    config: &crate::config::Config,
    local_addr: SocketAddr,
    listen_addrs: &HashMap<Transport, SocketAddr>,
    advertised_addrs: &HashMap<Transport, String>,
) {
    let Some(pcap) = config.capture.pcap.as_ref() else {
        return;
    };
    let locals = LocalAddresses::new(
        local_addr,
        listen_addrs.clone(),
        advertised_addrs.clone(),
        config.advertised_address.clone(),
    );
    let settings = pcap_spool::settings_from_config(pcap, config.media_backend_is_siphon_rtp());
    if let Err(error) = pcap_spool::install(settings, locals) {
        error!("capture.pcap could not start: {error}; exiting");
        std::process::exit(1);
    }
    pcap_spool::spawn_retention(
        std::path::PathBuf::from(&pcap.directory),
        pcap_spool::bounds_from_config(pcap),
        std::time::Duration::from_secs(pcap.retention.sweep_interval_secs),
    );
    pcap_spool::log_started(pcap);
}
