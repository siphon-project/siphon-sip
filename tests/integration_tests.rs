//! Top-level integration test harness.
//!
//! Includes cross-module integration tests that verify interactions between
//! the SIP parser, builder, config, registrar, dialog store, and transaction layers.
#![allow(clippy::disallowed_methods)] // test, bench and example code may block

#[path = "integration/auth_tests.rs"]
mod auth_tests;

// The released-wait helpers extensions use.
#[path = "integration/blocking_api_tests.rs"]
mod blocking_api_tests;

#[path = "integration/security_tests.rs"]
mod security_tests;

#[path = "integration/b2bua_tests.rs"]
mod b2bua_tests;

#[path = "integration/cache_tests.rs"]
mod cache_tests;

// The per-call pcap spool: decision, outbound tap, and every teardown path.
#[path = "integration/pcap_spool_tests.rs"]
mod pcap_spool_tests;

#[path = "integration/proxy_tests.rs"]
mod proxy_tests;

// registrar.save() answering refused REGISTERs, and the counters a refusal moves.
#[path = "integration/registrar_tests.rs"]
mod registrar_tests;

#[path = "integration/rtpengine_tests.rs"]
mod rtpengine_tests;

#[path = "integration/siphon_rtp_tests.rs"]
mod siphon_rtp_tests;

#[path = "integration/rtpproxy_tests.rs"]
mod rtpproxy_tests;

#[path = "integration/diameter_tests.rs"]
mod diameter_tests;

#[path = "integration/transport_tests.rs"]
mod transport_tests;

#[path = "integration/tls_client_auth_tests.rs"]
mod tls_client_auth_tests;

#[path = "integration/li_tests.rs"]
mod li_tests;

// Independent XSD validation of what X1 emits, via xmllint. Separate from
// li_tests because it shells out to a third-party tool and skips when it is
// absent.
#[path = "integration/li_xmllint_tests.rs"]
mod li_xmllint_tests;

// The network-element-to-ADMF direction against a mock ADMF that captures what
// siphon actually sends.
#[path = "integration/li_admf_client_tests.rs"]
mod li_admf_client_tests;

#[path = "integration/admin_tests.rs"]
mod admin_tests;

#[path = "integration/packaging_tests.rs"]
mod packaging_tests;

// Layering rules the 1.9.0 module split rests on, read out of the source
// because Rust cannot express "this module may not depend on that one".
#[path = "integration/module_boundary_tests.rs"]
mod module_boundary_tests;

#[path = "integration/nat_tests.rs"]
mod nat_tests;

#[path = "integration/dns_tests.rs"]
mod dns_tests;

#[path = "integration/gateway_tests.rs"]
mod gateway_tests;

#[path = "integration/cdr_tests.rs"]
mod cdr_tests;

#[path = "integration/presence_tests.rs"]
mod presence_tests;

#[path = "integration/media_tests.rs"]
mod media_tests;

#[path = "integration/srs_tests.rs"]
mod srs_tests;

#[path = "integration/ipsec_tests.rs"]
mod ipsec_tests;

#[path = "integration/stir_tests.rs"]
mod stir_tests;

// One process registering many IMS UEs, each from its own address: YAML to
// entries to REGISTERs, sources and the address lifecycle, on mock transports.
#[path = "integration/registrant_multi_ue_tests.rs"]
mod registrant_multi_ue_tests;

// A registrant entry's and a gateway destination's outbound `proxy`.
#[path = "integration/outbound_proxy_tests.rs"]
mod outbound_proxy_tests;

#[path = "integration/redis_target_tests.rs"]
mod redis_target_tests;

#[cfg(feature = "redis-backend")]
#[path = "integration/redis_sentinel_tests.rs"]
mod redis_sentinel_tests;
