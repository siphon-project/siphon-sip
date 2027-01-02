//! Inbound listener for rtpengine async event notifications (DTMF, etc.).
//!
//! When rtpengine is started with ``dtmf-log-ng-tcp-uri=tcp://<siphon>:<port>``,
//! it establishes a TCP connection to that endpoint and streams bencoded
//! event dictionaries.  This module binds the listener, parses the
//! bencode-framed messages, and converts recognised events to typed
//! [`RtpEngineEvent`] values for downstream dispatch.
//!
//! Message framing on the stream is the native bencode self-delimiting
//! format — each dict ends with ``e`` and the next one starts immediately.
//! [`crate::rtpengine::bencode::decode`] consumes one value and returns
//! the remaining bytes, which makes streaming parse straightforward.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use super::bencode::{self, BencodeValue};
use super::error::RtpEngineError;
use super::profile::WsTeeDirection;

/// One decoded media-engine event.
#[derive(Debug, Clone)]
pub enum RtpEngineEvent {
    /// DTMF digit detected on a call leg.
    Dtmf(DtmfEvent),
    /// A call's media went silent past the timeout and the engine tore it down
    /// (dead-path detection).  Emitted by the `siphon-rtp` native backend; the
    /// rtpengine NG backend does not currently surface this.
    /// A runtime recording finished and its file is closed.
    RecordingFinished(RecordingFinished),
    /// A call's media capture file is closed and has its final name
    /// (`pcap_finalized`): the engine's half of a per-call pcap capture.
    /// `siphon-rtp` native backend only.
    PcapFinalized(PcapFinalized),
    /// A call added to a running recording (`record_add_source`) came off it;
    /// the recording goes on. `siphon-rtp` native backend only.
    RecordingSourceRemoved(RecordingSourceRemoved),
    MediaTimeout {
        call_id: String,
        from_tag: String,
        /// Why the engine gave up: `no_media` (the path died or never formed)
        /// or `held_too_long` (every leg held past the held-media timeout —
        /// nobody came back to it). Carried because the two are different
        /// operational events and the teardown this causes should say which.
        reason: &'static str,
    },
    /// End-of-call media summary (the structured twin of the `siphon_rtp::cdr`
    /// log block), emitted once when the engine tears a call down.  Carries the
    /// per-leg byte/packet counters and, when a userspace media actor measured
    /// them, the RFC 3550 loss/jitter and ITU-T G.107 MOS shape — so siphon
    /// writes a media CDR (correlated to the SIP CDR by Call-ID) instead of
    /// scraping logs.  Emitted by the `siphon-rtp` native backend only; the
    /// rtpengine NG backend does not surface it.
    CallSummary(CallSummary),
    /// Newly-recovered RFC 4103 real-time text (T.140) on a call's `m=text`
    /// stream.  Emitted per recovered increment by the engine's userspace text
    /// processor, which only runs when the profile set `text_events` and the
    /// call actually negotiated a plaintext text stream.  `siphon-rtp` native
    /// backend only.
    Text(TextEvent),
    /// A WebSocket tee started streaming — the engine dialled the server, sent
    /// `start`, and the call's decoded audio is now flowing.  Emitted by the
    /// `siphon-rtp` native backend only.
    WsTeeStarted(WsTeeStarted),
    /// A WebSocket tee stopped, for any reason including the *server* ending it.
    /// Emitted exactly once per started tee, so a script learns the stream died
    /// rather than silently losing audio.  `siphon-rtp` native backend only.
    WsTeeEnded(WsTeeEnded),
    /// A playback the engine accepted has ended, for any reason. Emitted for
    /// every play including a fire-and-forget one, so an app that acts when a
    /// prompt ends has something to wait on. `siphon-rtp` native backend only.
    PlayFinished(PlayFinishedEvent),
    /// A WebSocket **takeover** bridge started on a live call — the engine
    /// dialled the server and the leg's far side is now the WebSocket rather
    /// than the other party.  Unlike [`Self::WsTeeStarted`] this *replaces* the
    /// call's audio path rather than copying it.  `siphon-rtp` native backend
    /// only.
    WsBridgeStarted(WsBridgeStarted),
    /// A WebSocket takeover bridge ended, for any reason including the *server*
    /// ending it.  Emitted exactly once per started bridge.  An unexpected end
    /// leaves a live call with no far side, so this is the event that lets a
    /// script re-point or tear down rather than strand the parties in silence.
    /// `siphon-rtp` native backend only.
    WsBridgeEnded(WsBridgeEnded),
    /// A split bridge started: the engine dialled the server and both parties
    /// of the call are now isolated from each other, each on one channel of
    /// the stream.  `siphon-rtp` native backend only.
    WsSplitStarted(WsSplitStarted),
    /// A split bridge ended, for any reason.  Emitted exactly once per started
    /// split.  After any end but `detached` and `call_deleted` the call is
    /// still isolated and silent until the script detaches it
    /// ([`WsSplitEnded::restores_direct_audio`]).  `siphon-rtp` native backend
    /// only.
    WsSplitEnded(WsSplitEnded),
    /// A record tone (the "voicemail beep") was detected on a leg armed with
    /// `beep_detection` — the media half of answering-machine detection.
    /// Emitted once per leg per call.  `siphon-rtp` native backend only.
    BeepDetected(BeepDetectedEvent),
    /// ETSI TS 103 221-2 X3 content delivery started for an intercepted call:
    /// the engine reached the Mediation Function and warranted media is now
    /// being framed and shipped.  `siphon-rtp` native backend only.
    X3Started(X3StartedEvent),
    /// Warranted content was **dropped** rather than delivered, because the
    /// delivery buffer filled — the Mediation Function was unreachable or too
    /// slow for longer than the buffer covers.
    ///
    /// This is a reportable compliance failure, not a degraded recording: a
    /// destination-level report is owed to the Administration Function.
    /// `siphon-rtp` native backend only.
    X3Loss(X3LossEvent),
    /// X3 content delivery ended, with the counts for the compliance record.
    /// A non-zero `dropped` means warranted content did not reach the agency.
    /// `siphon-rtp` native backend only.
    X3Ended(X3EndedEvent),
    /// The first packet arrived on one of a call's engine legs and cleared the
    /// source gate: media is flowing toward the engine on that leg. Emitted
    /// once per leg, so a two-party call raises two, and not again on a
    /// re-latch or a re-offer.  `siphon-rtp` native backend only.
    MediaStarted(MediaStartedEvent),
    /// The dominant speaker of a conference room changed, or the floor went
    /// silent.  `siphon-rtp` native backend only.
    ActiveSpeaker(ActiveSpeakerEvent),
    /// A join made by `join_leg` ended, reported once to each call's owner:
    /// the host call and the lender call each name the other. `siphon-rtp`
    /// native backend only.
    JoinEnded(JoinEndedEvent),
    /// A fax tone was heard, or an armed fax switched transport, had a page
    /// answered, completed or failed (siphon-rtp 1.17.0 `fax_*`).
    /// `siphon-rtp` native backend only.
    Fax(super::fax::FaxEvent),
    /// An event we didn't recognise — passed through for logging.
    Unknown {
        event: String,
        call_id: Option<String>,
        from_tag: Option<String>,
    },
    /// A data channel opened, carried a message or closed on a native-engine
    /// call: an app client's session.
    DataChannel(super::data_channel::DataChannelEvent),
}

impl RtpEngineEvent {
    /// The engine call-id the event names, for the one place that rewrites it:
    /// a leg anchored under a per-call scope is reported under its engine
    /// call-id (`<call-id>;<scope>`, see
    /// [`crate::rtpengine::backend::engine_call_id`]) and the dispatcher splits
    /// that back into the SIP Call-ID and the scope. `None` for an event that
    /// names a conference room rather than a call.
    pub fn call_id_mut(&mut self) -> Option<&mut String> {
        match self {
            Self::Dtmf(event) => Some(&mut event.call_id),
            Self::RecordingFinished(event) => Some(&mut event.call_id),
            Self::RecordingSourceRemoved(event) => Some(&mut event.call_id),
            Self::PcapFinalized(event) => Some(&mut event.call_id),
            Self::MediaTimeout { call_id, .. } => Some(call_id),
            Self::CallSummary(event) => Some(&mut event.call_id),
            Self::Text(event) => Some(&mut event.call_id),
            Self::WsTeeStarted(event) => Some(&mut event.call_id),
            Self::WsTeeEnded(event) => Some(&mut event.call_id),
            Self::PlayFinished(event) => Some(&mut event.call_id),
            Self::WsBridgeStarted(event) => Some(&mut event.call_id),
            Self::WsBridgeEnded(event) => Some(&mut event.call_id),
            Self::WsSplitStarted(event) => Some(&mut event.call_id),
            Self::WsSplitEnded(event) => Some(&mut event.call_id),
            Self::BeepDetected(event) => Some(&mut event.call_id),
            Self::X3Started(event) => Some(&mut event.call_id),
            Self::X3Loss(event) => Some(&mut event.call_id),
            Self::X3Ended(event) => Some(&mut event.call_id),
            Self::MediaStarted(event) => Some(&mut event.call_id),
            Self::ActiveSpeaker(_) => None,
            Self::JoinEnded(event) => Some(&mut event.call_id),
            Self::Fax(event) => Some(&mut event.call_id),
            Self::Unknown { call_id, .. } => call_id.as_mut(),
            Self::DataChannel(event) => Some(&mut event.call_id),
        }
    }
}

/// A call's media capture file was closed, carried by
/// [`RtpEngineEvent::PcapFinalized`].
#[derive(Debug, Clone)]
pub struct PcapFinalized {
    /// The engine call-id the capture ran on.
    pub call_id: String,
    pub from_tag: String,
    /// The capture name siphon started the capture with: the key the SIP file
    /// of the call carries too.
    pub name: String,
    /// The finished file, as the engine's host sees it.
    pub path: String,
    /// Packets written.
    pub packets: u64,
    /// Packets lost to a full writer queue; non-zero means the file has gaps.
    pub dropped: u64,
    /// `stopped`, `call_deleted`, `write_error`, or `unknown` for a reason this
    /// build does not know (the file is finished all the same).
    pub reason: &'static str,
}

/// The dominant speaker of a conference room, carried by
/// [`RtpEngineEvent::ActiveSpeaker`].
///
/// Keyed by the room, not a call: a room is named by the id its controller
/// chose and is no call's. The engine ranks seats by frame energy and reports
/// the loudest one when it changes, which is what floor control and a roster's
/// speaking indicator read.
#[derive(Debug, Clone)]
pub struct ActiveSpeakerEvent {
    /// The room the floor changed in.
    pub conference_id: String,
    /// The seat now holding the floor (its participant's from-tag), or `None`
    /// when nobody is speaking.
    pub from_tag: Option<String>,
}

/// Decoded DTMF event.  Matches the payload rtpengine emits via
/// ``dtmf-log-ng-tcp-uri`` (TS 101 362, TS 24.229 §16 — DTMF telephony events).
#[derive(Debug, Clone)]
pub struct DtmfEvent {
    pub call_id: String,
    pub from_tag: String,
    /// Optional peer tag in MPTY / conference cases.
    pub to_tag: Option<String>,
    /// Digit as a single character ("0"–"9", "*", "#", "A"–"D").
    pub digit: String,
    /// Tone duration in milliseconds.
    pub duration_ms: u32,
    /// Volume in dBm0 (rtpengine reports negative values).
    pub volume: i32,
    /// rtpengine's view of the media source (IP:port) — informational.
    pub source: Option<String>,
}

/// End-of-call media summary for one call, carried by
/// [`RtpEngineEvent::CallSummary`].  A siphon-sip-owned mirror of the native
/// backend's `siphon_rtp_proto::Event::CallSummary` payload, so this generic
/// event enum stays free of the proto type (same posture as `MediaTimeout`
/// being native-only).
#[derive(Debug, Clone)]
pub struct CallSummary {
    /// The engine call-id siphon addressed the session by: the SIP Call-ID,
    /// except for a bridged pair or a re-anchored session, which have one of
    /// their own ([`crate::rtpengine::MediaSessionStore::summary_parties`]
    /// resolves it).
    pub call_id: String,
    /// Why the call ended: `"delete"` (controller teardown) or `"media_timeout"`
    /// (dead-path reap).
    pub reason: String,
    /// Call lifetime in milliseconds (logical-clock resolution, ~1 s grain).
    pub duration_ms: u64,
    /// One entry per leg — index 0 is the near (offerer) leg, index 1 the far
    /// (answerer) leg.
    pub legs: Vec<CallLegSummary>,
}

/// One leg's end-of-call figures in a [`CallSummary`].  The quality fields are
/// `None` on a leg with no userspace actor (a plain in-kernel relay) or one that
/// never received media, so a consumer can tell "counters only" from "measured".
///
/// Serialised as the `legs` of the control plane's `MediaSummary` event: a
/// figure the engine did not measure is omitted, never sent as zero.
#[derive(Debug, Clone, serde::Serialize)]
pub struct CallLegSummary {
    /// The leg's tag: the offerer's `from_tag` (near) or the answerer's `to_tag`
    /// (far).
    pub tag: String,
    /// The leg's negotiated audio codec name, if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub codec: Option<String>,
    pub packets_in: u64,
    pub bytes_in: u64,
    pub packets_out: u64,
    pub bytes_out: u64,
    /// Packets dropped on the engine's side of this leg (source-gate / latch /
    /// jitter overflow), not network loss.
    pub packets_dropped: u64,
    /// The inbound stream's SSRC (RFC 3550), when measured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssrc: Option<u32>,
    /// Cumulative network packets lost on the inbound stream (RFC 3550 §6.4.1),
    /// when measured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub packets_lost: Option<u32>,
    /// Inbound network packet loss as a percentage, when measured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub loss_percent: Option<f64>,
    /// Inbound interarrival jitter in milliseconds (RFC 3550 §6.4.1), when measured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jitter_ms: Option<f64>,
    /// Engine↔peer round-trip time in milliseconds, when a reception report
    /// yielded one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<f64>,
    /// Mean / lowest / highest ITU-T G.107 MOS across the call, when measured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mos_average: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mos_min: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mos_max: Option<f64>,
    /// `"full"` (MOS includes the G.107 delay term) or `"loss+jitter"` — how the
    /// MOS was derived.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mos_basis: Option<String>,
    /// RFC 4103 reception counters for this leg's inbound text stream, present
    /// only when the call negotiated a plaintext `m=text` stream *and* a text
    /// observability feature (recording, or `text_events`) promoted it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<TextStreamStats>,
    /// The engine's media address toward this party — the advertised IP and the
    /// RTP port it received on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_address: Option<SocketAddr>,
    /// Where this party's media actually came from: the source the datapath
    /// latched, else its signalled address.
    ///
    /// The media-plane peer for this leg, which is the only egress address a
    /// record carries — the SIP-side `destination_ip` is the signalling next
    /// hop and a call anchored through a media engine need not share it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_address: Option<SocketAddr>,
    /// The SSRC of the stream the engine *sent* this party (RFC 3550), when a
    /// userspace actor originated it. `ssrc` is the inbound counterpart.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub egress_ssrc: Option<u32>,
    /// The RTP payload type of the leg's negotiated codec — the number on the
    /// wire, where `codec` is the name it was negotiated under.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_type: Option<u8>,
    /// When this party's first packet cleared the engine's source gate, as
    /// Unix milliseconds. `None` when none ever did: a leg that never carried
    /// media, told apart from one that carried silence.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub media_started_at_unix_ms: Option<u64>,
}

/// One increment of RFC 4103 real-time text (T.140), carried by
/// [`RtpEngineEvent::Text`].
///
/// The engine emits only *non-empty* increments — a duplicate, a reordered
/// packet or an idle keepalive produces no event — so a handler firing always
/// means new characters arrived.  Any U+FFFD marker is left in `text` so a
/// consumer sees where loss occurred (RFC 4103 §5.3) rather than silently
/// receiving a shorter message.
#[derive(Debug, Clone)]
pub struct TextEvent {
    /// SIP Call-ID the media session is keyed on.
    pub call_id: String,
    /// The leg that *sent* the text.
    pub from_tag: String,
    /// The peer leg's tag, when the engine reported one.
    pub to_tag: Option<String>,
    /// The UTF-8 increment this packet newly delivered.
    pub text: String,
    /// The observed direction, `"a_to_b"` or `"b_to_a"`, when reported.
    pub direction: Option<String>,
}

/// RFC 4103 reception counters for one leg's inbound T.140 stream, measured by
/// the engine's userspace text processor.  A content-level QoS surface distinct
/// from the datapath's packet/byte counters: it reports what the receiver
/// actually recovered, including redundancy repair and unrecoverable-loss
/// markers.  `None` on a call with no observed text stream.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct TextStreamStats {
    /// RTP packets accepted on this leg's inbound text stream.
    pub packets: u64,
    /// UTF-8 characters delivered after reassembly, including those recovered
    /// from RED redundancy and the U+FFFD markers.
    pub characters: u64,
    /// U+FFFD markers inserted for gaps redundancy could not recover.
    pub missing_markers: u64,
    /// Generations recovered from RFC 2198 RED redundancy — loss the redundant
    /// copies repaired before it reached the receiver.
    pub recovered_from_redundancy: u64,
}

/// A WebSocket tee started streaming, carried by
/// [`RtpEngineEvent::WsTeeStarted`].  Carries the negotiated wire shape so a
/// consumer can decode the binary frames without guessing.
#[derive(Debug, Clone)]
pub struct WsTeeStarted {
    /// SIP Call-ID the media session is keyed on.
    pub call_id: String,
    /// The teed leg's from-tag.
    pub from_tag: String,
    /// The tee's stream id, matching the `start` frame on the WebSocket — the
    /// correlator between this control event and the media stream itself.
    pub stream_id: String,
    /// The URI the engine dialled.
    pub ws_uri: String,
    /// Which leg(s) are being streamed.
    pub direction: WsTeeDirection,
    /// Wire channels: 1 = mono/mixed, 2 = caller/callee interleaved.
    pub channels: u8,
    /// Wire sample rate in Hz (L16, little-endian).
    pub sample_rate: u32,
}

/// A record tone was detected on a leg, carried by
/// [`RtpEngineEvent::BeepDetected`].  A siphon-side mirror of the native
/// backend's `siphon_rtp_proto::Event::BeepDetected` payload, keeping this
/// generic event enum free of the proto type.
///
/// The engine drops the detector after the first tone, so this arrives **once
/// per leg per call** and a consumer never has to de-duplicate.
#[derive(Debug, Clone)]
pub struct BeepDetectedEvent {
    /// SIP Call-ID the media session is keyed on.
    pub call_id: String,
    /// The leg the tone was heard *on* — arming `beep_detection` on the profile
    /// used toward the callee is what watches the party that might be a machine.
    pub from_tag: String,
    /// Optional peer tag, matching the `Dtmf` event's triple.
    pub to_tag: Option<String>,
    /// Measured tone frequency in Hz (sub-bin accurate, typically within a few Hz).
    pub frequency_hz: f32,
    /// Measured tone length in milliseconds, accurate to about one analysis
    /// window (±32 ms).
    pub duration_ms: u32,
    /// Milliseconds of decoded audio seen on this leg before the tone
    /// **started** — the offset of the tone itself, *not* of the event.  The
    /// event is emitted after the detector's cadence guard has elapsed, so it
    /// always trails this by roughly `beep_cadence_guard_ms`.
    pub offset_ms: u64,
}

/// Which of a call's two engine legs a [`MediaStartedEvent`] is about.
///
/// The engine names the leg rather than a party because on a call nobody has
/// answered yet it cannot always tell who is sending: the far leg carries the
/// callee's early media on a relayed call and the caller's own media on an
/// offer-only one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaLeg {
    /// The leg facing the offerer, the engine call's `from_tag` side.
    Near,
    /// The leg facing the answerer, the engine call's `to_tag` side.
    Far,
}

impl MediaLeg {
    /// The wire and script form: `near` or `far`.
    pub fn as_str(self) -> &'static str {
        match self {
            MediaLeg::Near => "near",
            MediaLeg::Far => "far",
        }
    }
}

/// Media started flowing on one engine leg, carried by
/// [`RtpEngineEvent::MediaStarted`].  A siphon-side mirror of the native
/// backend's `siphon_rtp_proto::Event::MediaStarted` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaStartedEvent {
    /// The engine call-id: the SIP Call-ID, except on a bridged pair or a
    /// re-anchored session.
    pub call_id: String,
    /// The engine call's offerer tag. Names the near leg's party whichever
    /// leg this event is about.
    pub from_tag: String,
    /// The engine call's answerer tag, once there is one.
    pub to_tag: Option<String>,
    /// The leg the first packet arrived on.
    pub leg: MediaLeg,
    /// Where the first packet came from, when the engine latched one.
    pub source: Option<SocketAddr>,
    /// The address the SDP signalled for this leg's party.
    pub signalled: Option<SocketAddr>,
}

impl MediaStartedEvent {
    /// The engine tag of the party whose leg this is: `from_tag` on the near
    /// leg, `to_tag` on the far one (`None` before anyone answered).
    pub fn leg_tag(&self) -> Option<&str> {
        match self.leg {
            MediaLeg::Near => Some(self.from_tag.as_str()),
            MediaLeg::Far => self.to_tag.as_deref(),
        }
    }

    /// Whether the media arrived from somewhere other than where the SDP said
    /// it would: a NAT between the party and the engine. `None` unless the
    /// engine reported both addresses.
    pub fn nat_rewritten(&self) -> Option<bool> {
        match (self.source, self.signalled) {
            (Some(source), Some(signalled)) => Some(source != signalled),
            _ => None,
        }
    }
}

/// A WebSocket tee stopped, carried by [`RtpEngineEvent::WsTeeEnded`].
#[derive(Debug, Clone)]
pub struct WsTeeEnded {
    pub call_id: String,
    pub from_tag: String,
    /// The stream id from the matching [`WsTeeStarted`].
    pub stream_id: String,
    /// Why the stream ended.
    pub reason: WsTeeEndReason,
    /// Wire frames handed to the transport over the tee's lifetime.
    pub frames_sent: Option<u64>,
    /// Frames dropped because the server stalled (bounded queue full) or a
    /// channel ring overflowed.  Non-zero means the consumer could not keep up;
    /// the call itself was never affected.
    pub frames_dropped: Option<u64>,
}

/// Why a WebSocket tee stream ended.  A siphon-side mirror of the native
/// backend's `siphon_rtp_proto::WsTeeEndReason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsTeeEndReason {
    /// The script detached it, or the call was torn down.
    Detached,
    /// The WebSocket server closed the connection.
    ServerClosed,
    /// The WebSocket server sent a `stop` control frame.
    ServerStopped,
    /// The call's media path went away, so no further audio can be teed.  An
    /// orderly end: the call ended.
    CallEnded,
    /// A WebSocket/transport error ended the stream.
    TransportError,
    /// A reason this build of siphon does not know — a newer engine.  Carries
    /// the wire spelling so a script can still act on it rather than seeing the
    /// tee end for no stated reason.
    Other(&'static str),
}

impl WsTeeEndReason {
    /// The wire spelling, as handed to Python handlers.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Detached => "detached",
            Self::ServerClosed => "server_closed",
            Self::ServerStopped => "server_stopped",
            Self::CallEnded => "call_ended",
            Self::TransportError => "transport_error",
            Self::Other(reason) => reason,
        }
    }

    /// Whether the tee ended while its call was still up, for a reason neither
    /// the script nor the call's teardown asked for.
    ///
    /// Two ends are orderly. `detached` is an explicit detach (and what the
    /// engine reports for a tee it stops while tearing the call down).
    /// `call_ended` is the tee's media source going away because the call did:
    /// an ordinary hang-up, not a failure, and counting it as one would record
    /// every normal call as a lost stream. `server_closed`, `server_stopped`
    /// and `transport_error` mean audio stopped reaching the consumer while the
    /// call carried on, which is the silent-failure case a handler exists to
    /// catch. A reason this build does not know stays unexpected: guessing
    /// "orderly" would hide exactly that case.
    pub fn is_unexpected(self) -> bool {
        !matches!(self, Self::Detached | Self::CallEnded)
    }
}

/// A playback finished, carried by [`RtpEngineEvent::PlayFinished`].
///
/// Emitted for **every** play the engine accepted, including a fire-and-forget
/// one. That is the point of it: a blocking `play_media` learns the outcome as
/// its return value, but a `play` issued over the control rail — or with
/// `wait=False` — otherwise has no completion signal at all, and an app whose
/// next step is "when the prompt ends" has nothing to wait on.
#[derive(Debug, Clone)]
pub struct PlayFinishedEvent {
    /// SIP Call-ID the media session is keyed on.
    pub call_id: String,
    /// The leg the prompt was playing toward.
    pub from_tag: String,
    /// Optional peer tag, for a playback scoped to one peer of a bridge.
    pub to_tag: Option<String>,
    /// The `play_id` from the matching accept — the correlator, and what a
    /// targeted stop or gain change addresses.
    pub play_id: u64,
    /// Why it ended.
    pub reason: PlayEndReason,
    /// Actual played duration in milliseconds, when the engine tracked it.
    pub played_ms: Option<u64>,
}

/// Why a playback ended.  A siphon-side mirror of the native backend's
/// `siphon_rtp_proto::PlayEndReason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlayEndReason {
    /// The prompt drained naturally — all repeats done, or the `duration_ms`
    /// cap was hit.
    Completed,
    /// Ended by an explicit stop.
    Stopped,
    /// A newer play replaced this one on the same leg.
    Superseded,
    /// Aborted — a decode or source error, or the leg was torn down mid-play.
    Error,
    /// A reason this build of siphon does not know — a newer engine.
    Other(&'static str),
}

impl PlayEndReason {
    /// The wire spelling, as handed to Python handlers.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Stopped => "stopped",
            Self::Superseded => "superseded",
            Self::Error => "error",
            Self::Other(reason) => reason,
        }
    }

    /// Whether the prompt actually played to its end.
    ///
    /// Only `completed` did. An app that queues the next step on a prompt
    /// finishing has to tell that from a stop, a supersede or an error — all
    /// three of which end the playback without it having been heard in full.
    pub fn is_completed(self) -> bool {
        matches!(self, Self::Completed)
    }
}

/// A WebSocket **takeover** bridge started on a live call, carried by
/// [`RtpEngineEvent::WsBridgeStarted`].
///
/// Distinct from [`WsTeeStarted`] in what it does to the call, not just in
/// name: a tee is *additive* (the call keeps relaying and a copy is streamed
/// out), while a bridge is a *takeover* — the WebSocket server becomes the
/// leg's far side and A↔B is unwired for the bridge's lifetime.  A consumer
/// that treats the two alike will happily report a call as relaying while both
/// parties are actually talking to the media server.
#[derive(Debug, Clone)]
pub struct WsBridgeStarted {
    /// SIP Call-ID the media session is keyed on.
    pub call_id: String,
    /// The bridged leg's from-tag.
    pub from_tag: String,
    /// The bridge's stream id, matching the `start` frame on the WebSocket —
    /// the correlator between this control event and the media stream.
    pub stream_id: String,
    /// The URI the engine dialled.
    pub ws_uri: String,
    /// Wire sample rate in Hz (L16, little-endian).
    pub sample_rate: u32,
    /// The party a takeover took (`None` from an engine that does not say,
    /// which took the offerer); `None` on a join or a whisper.
    pub party: Option<crate::rtpengine::ws_bridge_shape::TakeoverParty>,
    /// `Join` or `Whisper` when the bot joined the call; `None` for a takeover.
    pub mode: Option<crate::rtpengine::ws_bridge_shape::WsBridgeMode>,
    /// The party that hears a whispering bot; `None` unless `mode` is a whisper.
    pub whisper_to: Option<crate::rtpengine::ws_bridge_shape::TakeoverParty>,
}

/// A WebSocket takeover bridge ended, carried by
/// [`RtpEngineEvent::WsBridgeEnded`].
///
/// Emitted exactly once per started bridge, including when the *server* ends
/// it.  On a bridge this matters more than on a tee: a dead tee costs a
/// consumer its copy of the audio, whereas a dead bridge costs the *call* its
/// far side, so an unexpected end here is a live call with no audio path.
#[derive(Debug, Clone)]
pub struct WsBridgeEnded {
    pub call_id: String,
    pub from_tag: String,
    /// The stream id from the matching [`WsBridgeStarted`].
    pub stream_id: String,
    /// Why the bridge ended.
    pub reason: WsBridgeEndReason,
    /// As on [`WsBridgeStarted::party`].
    pub party: Option<crate::rtpengine::ws_bridge_shape::TakeoverParty>,
    /// As on [`WsBridgeStarted::mode`].
    pub mode: Option<crate::rtpengine::ws_bridge_shape::WsBridgeMode>,
    /// As on [`WsBridgeStarted::whisper_to`].
    pub whisper_to: Option<crate::rtpengine::ws_bridge_shape::TakeoverParty>,
}

impl WsBridgeEnded {
    /// Whether the end left a live call with no media far side: an
    /// unexpected end of a takeover. A bot that joined or whispered was never
    /// either party's far side, and the engine puts the two parties back on
    /// their relay however it ends.
    pub fn strands_call(&self) -> bool {
        self.reason.is_unexpected() && self.mode.is_none()
    }
}

/// Why a WebSocket takeover bridge ended.  A siphon-side mirror of the native
/// backend's `siphon_rtp_proto::WsBridgeEndReason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsBridgeEndReason {
    /// The script detached it, or re-pointed it at a different server.  An
    /// orderly end.
    Detached,
    /// The WebSocket server closed the connection.
    ServerClosed,
    /// The WebSocket server sent a `stop` control frame.
    ServerStopped,
    /// The call was torn down, so the bridge went with it.  An orderly end.
    CallEnded,
    /// A WebSocket/transport error ended it.
    TransportError,
    /// A standby restored the call after a failover without the bot that had
    /// joined it: the two parties talk on, the bot is gone. Only a join or a
    /// whisper ends this way.
    Restored,
    /// A reason this build of siphon does not know — a newer engine.  Carries
    /// the wire spelling so a script can still act on it.
    Other(&'static str),
}

impl WsBridgeEndReason {
    /// The wire spelling, as handed to Python handlers.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Detached => "detached",
            Self::ServerClosed => "server_closed",
            Self::ServerStopped => "server_stopped",
            Self::CallEnded => "call_ended",
            Self::TransportError => "transport_error",
            Self::Restored => "restored",
            Self::Other(reason) => reason,
        }
    }

    /// Whether the bridge ended while its call was still up, for a reason
    /// neither the script nor the call's teardown asked for.
    ///
    /// Two ends are orderly: `detached` (an explicit detach or re-point) and
    /// `call_ended` (the engine tearing the call down took the bridge with it,
    /// an ordinary hang-up). Every other reason leaves a live call whose far
    /// side has gone away, so a handler that does nothing here strands both
    /// parties in silence. A reason this build does not know stays unexpected.
    pub fn is_unexpected(self) -> bool {
        !matches!(self, Self::Detached | Self::CallEnded)
    }
}

/// A split bridge started, carried by [`RtpEngineEvent::WsSplitStarted`].
///
/// The engine dialled the server, sent `start` (`direction: duplex`,
/// `channels: 2`) and isolated the parties: channel 0 is the offerer, the party
/// whose tag is `from_tag`, and channel 1 the answerer.
#[derive(Debug, Clone)]
pub struct WsSplitStarted {
    pub call_id: String,
    /// The offerer's tag: channel 0.
    pub from_tag: String,
    /// The `streamId` of the `start` frame: `split-` and the engine call id.
    pub stream_id: String,
    /// The URI the engine dialled.
    pub ws_uri: String,
    /// The negotiated L16 wire rate in Hz.
    pub sample_rate: u32,
}

/// A split bridge ended, carried by [`RtpEngineEvent::WsSplitEnded`].
///
/// Emitted exactly once per started split, and only after its
/// [`WsSplitStarted`].
#[derive(Debug, Clone)]
pub struct WsSplitEnded {
    pub call_id: String,
    pub from_tag: String,
    /// The stream id from the matching [`WsSplitStarted`].
    pub stream_id: String,
    /// Why it ended, as the engine spells it: `detached`, `ws_closed`,
    /// `ws_stopped`, `ws_error`, `call_deleted`, `renegotiated` or `restored`.
    /// The reason is kept as a string so a controller sees the engine's own
    /// spelling. With siphon-rtp-proto 0.29 the reason enum is closed on the
    /// wire: an end whose reason is not one of these fails to decode and is
    /// not delivered at all (see `unknown_split_end_reason_is_not_delivered`).
    pub reason: String,
}

impl WsSplitEnded {
    /// Whether the parties have their direct audio back.
    ///
    /// Only two ends do: `detached` (the controller detached it) and
    /// `call_deleted` (the call went). After **any other** end, whatever the
    /// reason, the call is still isolated and silent in both directions: the
    /// engine lifts a split's isolation on a detach the controller sent and
    /// nothing else, not the server going away, a re-offer, a failure or a
    /// failover. A reason this build does not know counts as one of those.
    pub fn restores_direct_audio(&self) -> bool {
        matches!(self.reason.as_str(), "detached" | "call_deleted")
    }
}

/// Helpers for extracting values from a bencoded event dict.
fn dict_str(dict: &BencodeValue, key: &str) -> Option<String> {
    dict.dict_get_str(key).map(String::from)
}

fn dict_u32(dict: &BencodeValue, key: &str) -> Option<u32> {
    match dict.dict_get(key) {
        Some(BencodeValue::Integer(n)) => u32::try_from(*n).ok(),
        _ => None,
    }
}

fn dict_i32(dict: &BencodeValue, key: &str) -> Option<i32> {
    match dict.dict_get(key) {
        Some(BencodeValue::Integer(n)) => i32::try_from(*n).ok(),
        _ => None,
    }
}

/// Convert a decoded bencode dict into an [`RtpEngineEvent`].
///
/// Unrecognised events are returned as [`RtpEngineEvent::Unknown`] so callers
/// can log them rather than silently dropping.
pub fn classify_event(dict: &BencodeValue) -> Result<RtpEngineEvent, RtpEngineError> {
    let event_name = dict_str(dict, "event")
        .ok_or_else(|| RtpEngineError::Decode("event dict missing 'event' key".to_string()))?;

    // rtpengine's current build emits "DTMF" (daemon/dtmf.c); older or
    // alternative builds emit "DTMF-receive", "DTMF-end".  Accept the set.
    let is_dtmf = matches!(
        event_name.as_str(),
        "DTMF" | "DTMF-receive" | "DTMF-end" | "dtmf" | "send-dtmf"
    );

    if is_dtmf {
        let call_id = dict_str(dict, "call-id")
            .ok_or_else(|| RtpEngineError::Decode("DTMF event missing 'call-id'".to_string()))?;
        let from_tag = dict_str(dict, "from-tag")
            .ok_or_else(|| RtpEngineError::Decode("DTMF event missing 'from-tag'".to_string()))?;
        // rtpengine uses "code" on some builds, "digit" on others.
        let digit = dict_str(dict, "code")
            .or_else(|| dict_str(dict, "digit"))
            .ok_or_else(|| {
                RtpEngineError::Decode("DTMF event missing 'code'/'digit'".to_string())
            })?;
        let duration_ms = dict_u32(dict, "duration").unwrap_or(0);
        let volume = dict_i32(dict, "volume").unwrap_or(0);

        return Ok(RtpEngineEvent::Dtmf(DtmfEvent {
            call_id,
            from_tag,
            to_tag: dict_str(dict, "to-tag"),
            digit,
            duration_ms,
            volume,
            source: dict_str(dict, "source"),
        }));
    }

    Ok(RtpEngineEvent::Unknown {
        event: event_name,
        call_id: dict_str(dict, "call-id"),
        from_tag: dict_str(dict, "from-tag"),
    })
}

/// Spawn a TCP listener that accepts rtpengine event connections.
///
/// Each accepted connection runs a streaming bencode parser in its own
/// task.  Decoded events are sent on ``event_tx``.  The task exits on
/// I/O error or when the sender is dropped.
pub async fn spawn_event_listener(
    listen_addr: SocketAddr,
    event_tx: mpsc::Sender<RtpEngineEvent>,
) -> Result<(), RtpEngineError> {
    let listener = TcpListener::bind(listen_addr)
        .await
        .map_err(RtpEngineError::from)?;

    info!(%listen_addr, "rtpengine event listener bound");

    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, peer)) => {
                    info!(%peer, "rtpengine event connection accepted");
                    let sender = event_tx.clone();
                    tokio::spawn(async move {
                        if let Err(error) = read_event_stream(stream, sender).await {
                            warn!(%peer, %error, "rtpengine event stream closed");
                        }
                    });
                }
                Err(error) => {
                    warn!(%error, "rtpengine event accept failed; retry in 1s");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        }
    });

    Ok(())
}

/// Drive one TCP stream: read bytes into a buffer and emit every complete
/// bencode dict as an [`RtpEngineEvent`].
async fn read_event_stream(
    mut stream: TcpStream,
    event_tx: mpsc::Sender<RtpEngineEvent>,
) -> Result<(), RtpEngineError> {
    let mut buffer: Vec<u8> = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];

    loop {
        let n = stream.read(&mut tmp).await.map_err(RtpEngineError::from)?;
        if n == 0 {
            return Ok(());
        }
        buffer.extend_from_slice(&tmp[..n]);

        // Consume as many complete bencode dicts as we can from the buffer.
        loop {
            match bencode::decode(&buffer) {
                Ok((value, remaining)) => {
                    let consumed = buffer.len() - remaining.len();
                    match classify_event(&value) {
                        Ok(event) => {
                            debug!(?event, "rtpengine event decoded");
                            // Never park here: this is the event connection's
                            // read loop, so waiting on a slow consumer stops
                            // reading the socket entirely. Dropping one event is
                            // recoverable; a stalled reader is not.
                            match event_tx.try_send(event) {
                                Ok(()) => {}
                                Err(mpsc::error::TrySendError::Full(_)) => {
                                    warn!(
                                        "rtpengine event dropped: dispatcher event queue \
                                         full (slow event consumer)"
                                    );
                                }
                                Err(mpsc::error::TrySendError::Closed(_)) => {
                                    // Dispatcher dropped the receiver — shut down.
                                    return Ok(());
                                }
                            }
                        }
                        Err(error) => {
                            warn!(%error, "rtpengine event decode failed; skipping");
                        }
                    }
                    buffer.drain(..consumed);
                    if buffer.is_empty() {
                        break;
                    }
                }
                Err(_) => {
                    // Incomplete or malformed — wait for more bytes.  If the
                    // buffer grows unboundedly we'll leak; cap at 1 MiB.
                    if buffer.len() > 1_048_576 {
                        return Err(RtpEngineError::Decode(
                            "rtpengine event buffer exceeded 1 MiB without a valid frame"
                                .to_string(),
                        ));
                    }
                    break;
                }
            }
        }
    }
}

// Shared Arc wrapper, used by callers that want to stash the event sender
// alongside other rtpengine state.
pub type EventSender = Arc<mpsc::Sender<RtpEngineEvent>>;

/// Payload of [`RtpEngineEvent::X3Started`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X3StartedEvent {
    /// The engine's call identifier.
    pub call_id: String,
    /// The leg's `from_tag`.
    pub from_tag: String,
    /// Where the Mediation Function was dialled, as `host:port`.
    pub delivery: String,
    /// The 16-byte interception task identifier, echoed from the attach.
    pub xid: [u8; 16],
    /// The session correlation, echoed. Matches this session's X2 records.
    pub correlation_id: u64,
}

/// Which of a call's content deliveries an engine event is about: the three
/// values the `attach_x3` that started it carried.
///
/// An engine call carries one delivery per warrant, destination and
/// Correlation ID on a siphon-rtp that lists `x3_multi_delivery` (0.26.0 and
/// later), and that engine names the one on every loss and end it reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X3Delivery {
    /// The 16-byte interception task identifier.
    pub xid: [u8; 16],
    /// Where the Mediation Function is dialled, as given on the attach.
    pub address: String,
    /// The session's Correlation ID.
    pub correlation_id: u64,
}

/// Payload of [`RtpEngineEvent::X3Loss`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X3LossEvent {
    /// The engine's call identifier.
    pub call_id: String,
    /// The leg's `from_tag`.
    pub from_tag: String,
    /// The delivery that lost content. `None` from an engine before
    /// siphon-rtp 0.26.0, which held one delivery per call and named none.
    pub delivery: Option<X3Delivery>,
    /// Packets dropped on this interception so far.
    pub dropped: u64,
    /// Packets successfully handed to the delivery transport so far.
    pub delivered: u64,
    /// Milliseconds since the interception started, at the first drop of the
    /// current gap.
    pub dropped_since_ms: u64,
}

/// Payload of [`RtpEngineEvent::JoinEnded`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinEndedEvent {
    /// The engine call this end is reported for.
    pub call_id: String,
    /// That call's leg tag.
    pub from_tag: String,
    /// The engine call it was joined with.
    pub peer_call_id: String,
    /// Why the join ended: `unjoined` (an `unjoin_leg`), `peer_deleted`
    /// (the other call was deleted), `peer_media_timeout` (the other call's
    /// media was reaped), `error` (this call could not be put back on a
    /// pipeline of its own and carries no media until deleted), or `unknown`
    /// for a reason this build does not know (the join ended all the same).
    pub reason: &'static str,
}

impl JoinEndedEvent {
    /// Whether this call was left with no media path of its own (`error`):
    /// it carries nothing until it is deleted.
    pub fn left_without_media(&self) -> bool {
        self.reason == "error"
    }
}

/// Payload of [`RtpEngineEvent::X3Ended`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X3EndedEvent {
    /// The engine's call identifier.
    pub call_id: String,
    /// The leg's `from_tag`.
    pub from_tag: String,
    /// The delivery that ended. `None` from an engine before siphon-rtp
    /// 0.26.0, which held one delivery per call and named none.
    pub delivery: Option<X3Delivery>,
    /// Why delivery stopped, as the engine described it.
    pub reason: String,
    /// Whether the engine called this an orderly end.
    ///
    /// Only a controller-driven detach is orderly. Anything else — the call
    /// ending mid-interception, the Mediation Function closing the connection,
    /// a transport failure — means delivery stopped for a reason the
    /// Administration Function should hear about.
    pub orderly: bool,
    /// Packets handed to the delivery transport over the interception's life.
    pub delivered: u64,
    /// Packets dropped because the buffer filled. Non-zero means warranted
    /// content did not reach the agency.
    pub dropped: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stream is orderly when siphon or its call ended it: a detach, or the
    /// call being torn down under it. Anything the far end or the transport did
    /// while the call was still up, and any reason this build does not know, is
    /// unexpected.
    #[test]
    fn a_tee_ending_with_its_call_is_orderly() {
        assert!(!WsTeeEndReason::Detached.is_unexpected());
        assert!(!WsTeeEndReason::CallEnded.is_unexpected());
        for reason in [
            WsTeeEndReason::ServerClosed,
            WsTeeEndReason::ServerStopped,
            WsTeeEndReason::TransportError,
            WsTeeEndReason::Other("newer_reason"),
        ] {
            assert!(reason.is_unexpected(), "{}", reason.as_str());
        }
    }

    #[test]
    fn a_bridge_ending_with_its_call_is_orderly() {
        assert!(!WsBridgeEndReason::Detached.is_unexpected());
        assert!(!WsBridgeEndReason::CallEnded.is_unexpected());
        for reason in [
            WsBridgeEndReason::ServerClosed,
            WsBridgeEndReason::ServerStopped,
            WsBridgeEndReason::TransportError,
            WsBridgeEndReason::Restored,
            WsBridgeEndReason::Other("newer_reason"),
        ] {
            assert!(reason.is_unexpected(), "{}", reason.as_str());
        }
        assert_eq!(WsBridgeEndReason::Restored.as_str(), "restored");
    }

    #[test]
    fn only_an_unexpected_end_of_a_takeover_strands_the_call() {
        use crate::rtpengine::ws_bridge_shape::{TakeoverParty, WsBridgeMode};
        let ended = |reason, mode, whisper_to| WsBridgeEnded {
            call_id: "c".to_string(),
            from_tag: "f".to_string(),
            stream_id: "s".to_string(),
            reason,
            party: None,
            mode,
            whisper_to,
        };
        assert!(ended(WsBridgeEndReason::ServerClosed, None, None).strands_call());
        assert!(!ended(WsBridgeEndReason::Detached, None, None).strands_call());
        assert!(!ended(
            WsBridgeEndReason::ServerClosed,
            Some(WsBridgeMode::Join),
            None
        )
        .strands_call());
        assert!(!ended(
            WsBridgeEndReason::Restored,
            Some(WsBridgeMode::Whisper),
            Some(TakeoverParty::Answerer)
        )
        .strands_call());
    }

    fn make_dtmf_dict(digit: &str) -> Vec<u8> {
        // d
        //   5:event 4:DTMF
        //   7:call-id 7:call-42
        //   8:from-tag 5:ftag1
        //   4:code 1:<digit>
        //   8:duration i120e
        //   6:volume i-8e
        // e
        format!(
            "d5:event4:DTMF7:call-id7:call-428:from-tag5:ftag14:code1:{digit}8:durationi120e6:volumei-8ee"
        )
        .into_bytes()
    }

    #[test]
    fn classify_dtmf_basic() {
        let bytes = make_dtmf_dict("5");
        let dict = bencode::decode_full_dict(&bytes).unwrap();
        let event = classify_event(&dict).unwrap();
        match event {
            RtpEngineEvent::Dtmf(dtmf) => {
                assert_eq!(dtmf.call_id, "call-42");
                assert_eq!(dtmf.from_tag, "ftag1");
                assert_eq!(dtmf.digit, "5");
                assert_eq!(dtmf.duration_ms, 120);
                assert_eq!(dtmf.volume, -8);
            }
            other => panic!("expected Dtmf, got {other:?}"),
        }
    }

    #[test]
    fn classify_event_accepts_digit_key() {
        // "digit" instead of "code"
        let bytes =
            b"d5:event4:DTMF7:call-id3:abc8:from-tag3:xyz5:digit1:78:durationi50e6:volumei0ee"
                .to_vec();
        let dict = bencode::decode_full_dict(&bytes).unwrap();
        let event = classify_event(&dict).unwrap();
        match event {
            RtpEngineEvent::Dtmf(dtmf) => assert_eq!(dtmf.digit, "7"),
            other => panic!("expected Dtmf, got {other:?}"),
        }
    }

    #[test]
    fn classify_event_unknown() {
        let bytes = b"d5:event5:hello7:call-id3:xyze".to_vec();
        let dict = bencode::decode_full_dict(&bytes).unwrap();
        let event = classify_event(&dict).unwrap();
        match event {
            RtpEngineEvent::Unknown { event, call_id, .. } => {
                assert_eq!(event, "hello");
                assert_eq!(call_id.as_deref(), Some("xyz"));
            }
            other => panic!("expected Unknown, got {other:?}"),
        }
    }

    #[test]
    fn classify_event_missing_event_key() {
        let bytes = b"d7:call-id3:abce".to_vec();
        let dict = bencode::decode_full_dict(&bytes).unwrap();
        assert!(classify_event(&dict).is_err());
    }

    #[test]
    fn streaming_decode_handles_two_concatenated_dicts() {
        let first = make_dtmf_dict("1");
        let second = make_dtmf_dict("2");
        let mut combined = first.clone();
        combined.extend_from_slice(&second);

        let mut digits = Vec::new();
        let mut remaining: &[u8] = &combined;
        while !remaining.is_empty() {
            let (value, rest) = bencode::decode(remaining).unwrap();
            let event = classify_event(&value).unwrap();
            if let RtpEngineEvent::Dtmf(dtmf) = event {
                digits.push(dtmf.digit);
            }
            remaining = rest;
        }
        assert_eq!(digits, vec!["1".to_string(), "2".to_string()]);
    }
}

/// A runtime recording finished and its file is closed
/// ([`RtpEngineEvent::RecordingFinished`]).
///
/// The point of the event is the *closed* file: a controller that attached the
/// audio to an email on the `stop` reply would race a half-written one. siphon
/// learns about it only when the engine says the write is done.
#[derive(Debug, Clone)]
pub struct RecordingFinished {
    pub call_id: String,
    pub from_tag: String,
    /// Correlates with the id the `record_start` accept returned.
    pub recording_id: String,
    /// The finished file. `None` only when the recording aborted before one
    /// existed, which is why it is not a bare `String`.
    pub path: Option<String>,
    /// Why it ended: `stopped`, `max_duration`, `silence`, `call_ended` or
    /// `error`. A voicemail box reads these differently — `silence` is a caller
    /// who stopped talking, `error` is a message that may be unusable.
    pub reason: &'static str,
    /// Audio actually written, in milliseconds. Zero for a recording that
    /// aborted before anything reached the file.
    pub duration_ms: u64,
}

/// A call added to a running recording came off it, and the recording goes on
/// ([`RtpEngineEvent::RecordingSourceRemoved`]). Not sent when the recording
/// itself ends: [`RecordingFinished`] covers its sources.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordingSourceRemoved {
    /// The recording's own engine call.
    pub call_id: String,
    pub from_tag: String,
    pub recording_id: String,
    /// The engine call of the source that came off.
    pub source_call_id: String,
    /// What the add labelled the source with: siphon puts the source's control
    /// channel id there, so the event names it without a map of its own.
    pub label: Option<String>,
    /// `requested`, `source_ended`, `source_released`, or `unknown` for a
    /// reason this build does not know.
    pub reason: &'static str,
}

/// Which audio a recording captures.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RecordingDirection {
    /// What the parties sent — a voicemail message is this.
    #[default]
    Ingress,
    /// What they were sent.
    Egress,
    /// Both.
    Both,
}

/// One mixed track or two separated ones.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RecordingChannels {
    #[default]
    Mono,
    Stereo,
}

/// The file a recording is written as.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RecordingFormat {
    /// 16-bit linear PCM. What a voicemail box plays back.
    #[default]
    Wav,
    /// Opus in Ogg (RFC 7845): about a seventh of the size, for a recording
    /// that leaves the node. Needs an engine that lists `record_ogg_opus`.
    OggOpus,
}

impl RecordingFormat {
    /// The name the script and the control plane use.
    pub fn parse(name: &str) -> Result<Self, String> {
        match name {
            "wav" => Ok(Self::Wav),
            "ogg_opus" => Ok(Self::OggOpus),
            other => Err(format!("format {other:?} is wav or ogg_opus")),
        }
    }
}

/// Check a format and the bitrate asked for with it.
///
/// A bitrate means something to Opus only, so it is refused with any other
/// format rather than ignored, and outside Opus' own range (RFC 6716 §2.1.1)
/// rather than clamped: either way the caller would not get the file it asked
/// for. The engine refuses both too; checking here keeps the error in the
/// caller's words and the request off the wire.
pub fn check_recording_bitrate(
    format: RecordingFormat,
    bitrate_bps: Option<u32>,
) -> Result<(), String> {
    let Some(bitrate_bps) = bitrate_bps else {
        return Ok(());
    };
    if format != RecordingFormat::OggOpus {
        return Err("bitrate_bps is an ogg_opus setting".to_string());
    }
    let range = siphon_rtp_proto::RECORDING_OPUS_BITRATE_BPS_MIN
        ..=siphon_rtp_proto::RECORDING_OPUS_BITRATE_BPS_MAX;
    if !range.contains(&bitrate_bps) {
        return Err(format!(
            "bitrate_bps {bitrate_bps} is outside {} to {}",
            range.start(),
            range.end()
        ));
    }
    Ok(())
}

/// A further call a recording or a tee takes audio from, beside the one it is
/// started on: one channel each, in order after that call's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaSource {
    pub call_id: String,
    pub from_tag: String,
}

/// What to record, and when to stop by itself.
#[derive(Debug, Clone, Copy, Default)]
pub struct RecordingRequest<'a> {
    pub format: RecordingFormat,
    /// Opus target bitrate; `None` is the engine's per-channel default.
    pub bitrate_bps: Option<u32>,
    pub direction: RecordingDirection,
    pub channels: RecordingChannels,
    /// Stop after this much audio. The limit a voicemail greeting announces.
    pub max_duration_ms: Option<u64>,
    /// Stop after this long without speech — the caller stopped talking, or
    /// never spoke. Evaluated in the engine, where the decoded audio already is.
    pub silence_ms: Option<u64>,
    /// Explicit output path. The directory must already exist.
    pub path: Option<&'a str>,
    /// Further calls recorded into the same file, one channel each after the
    /// call the recording is started on (`record_multi_source` engines).
    pub additional_sources: &'a [MediaSource],
}

#[cfg(test)]
mod recording_format_tests {
    use super::{check_recording_bitrate, RecordingFormat};

    #[test]
    fn a_format_is_named_wav_or_ogg_opus() {
        assert_eq!(RecordingFormat::parse("wav"), Ok(RecordingFormat::Wav));
        assert_eq!(
            RecordingFormat::parse("ogg_opus"),
            Ok(RecordingFormat::OggOpus)
        );
        assert!(RecordingFormat::parse("opus").is_err());
        assert!(RecordingFormat::parse("pcap").is_err());
        assert_eq!(RecordingFormat::default(), RecordingFormat::Wav);
    }

    #[test]
    fn a_bitrate_is_refused_outside_ogg_opus_and_outside_the_opus_range() {
        assert!(check_recording_bitrate(RecordingFormat::Wav, None).is_ok());
        assert!(check_recording_bitrate(RecordingFormat::OggOpus, None).is_ok());
        assert!(check_recording_bitrate(RecordingFormat::OggOpus, Some(6_000)).is_ok());
        assert!(check_recording_bitrate(RecordingFormat::OggOpus, Some(510_000)).is_ok());
        let wav = check_recording_bitrate(RecordingFormat::Wav, Some(16_000)).unwrap_err();
        assert!(wav.contains("ogg_opus"), "{wav}");
        assert!(check_recording_bitrate(RecordingFormat::OggOpus, Some(5_999)).is_err());
        assert!(check_recording_bitrate(RecordingFormat::OggOpus, Some(510_001)).is_err());
    }
}
