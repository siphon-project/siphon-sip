//! RTPEngine NG protocol client — media proxy integration.
//!
//! RTPEngine is a media relay that rewrites SDP to anchor RTP/SRTP/DTLS-SRTP
//! streams through itself.  Communication uses the NG (next generation)
//! protocol: bencode-encoded dictionaries over UDP, with a random cookie
//! prefix for request/response correlation.
//!
//! This module is Rust-only (transport is never exposed to Python).
//! Python scripts interact via `from siphon import rtpengine` or
//! `call.media.anchor()`.

pub mod backend;
pub mod bencode;
#[cfg(test)]
mod capture_stamp_tests;
pub mod client;
pub mod conference_roster;
pub mod data_channel;
pub mod error;
pub mod events;
pub mod fax;
pub mod media_flags;
pub mod profile;
pub mod rtpproxy;
pub mod session;
pub mod siphon_rtp;
#[cfg(test)]
pub(crate) mod test_conference_engine;
#[cfg(test)]
pub(crate) mod test_engine;
#[cfg(test)]
pub(crate) mod test_native_engine;
pub mod webrtc_auto;
pub mod ws_bridge_shape;
pub mod ws_uri;

pub use backend::{reap_orphaned_sessions, MediaBackend};
pub use client::{RtpEngineClient, RtpEngineSet};
pub use error::RtpEngineError;
pub use profile::{NgFlags, ProfileEntry, ProfileRegistry, WsTeeDirection};
pub use rtpproxy::{RtpProxyClient, RtpProxyClientSet};
pub use session::{MediaSession, MediaSessionStore};
pub use siphon_rtp::{set_controller_id, CallScope, SiphonRtpClient, SiphonRtpClientSet};
