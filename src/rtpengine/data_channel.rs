//! WebRTC data channels on a native-engine call (RFC 8831, RFC 8832): what
//! the engine reports about them, for the app-client adapter, which is their
//! only consumer.

pub use siphon_rtp_proto::DataChannelCloseReason;

/// One data-channel event, keyed like every engine call: `call_id` and
/// `from_tag`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataChannelEvent {
    /// The engine call the channel is on.
    pub call_id: String,
    /// The `from_tag` the call was made with.
    pub from_tag: String,
    /// The channel's label (RFC 8832 §5.1).
    pub label: String,
    /// Its SCTP stream identifier.
    pub stream_id: u16,
    /// What happened.
    pub kind: DataChannelEventKind,
}

/// What happened on a data channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DataChannelEventKind {
    /// The channel is open.
    Open {
        /// Its sub-protocol, empty when none.
        protocol: String,
    },
    /// A message arrived, in order.
    Message {
        /// Whether it was a binary message (RFC 8831 §8).
        binary: bool,
        /// Its octets: the UTF-8 of a string message, the bytes of a binary one.
        payload: Vec<u8>,
    },
    /// The channel closed, once.
    Closed {
        /// Why.
        reason: DataChannelCloseReason,
    },
}
