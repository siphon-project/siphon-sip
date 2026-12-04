//! App clients: WebRTC apps that call through siphon over HTTPS signalling
//! and a data channel, instead of SIP.
//!
//! An app posts its offer to `/notify`; siphon authenticates it with the
//! operator's auth service, answers the data-only session through the media
//! engine, and from then on the app signals over its data channel. Inside
//! siphon each app session is a SIP UA on an in-process transport, so its
//! calls reach the B2BUA and the control plane exactly as SIP calls do.

pub mod auth;
pub mod channel;
pub mod channels;
pub mod driver;
pub mod envelope;
pub mod freshness;
pub mod listener;
pub mod session;
pub mod ua;
