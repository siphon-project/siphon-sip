//! SIP-adapter (`module = "sip"`) verb + event helper types.
//!
//! These are **additive** over the generic frame envelope: the core
//! [`CommandFrame`](crate::CommandFrame) still carries `module`/`verb`/opaque
//! `args`, and this module just gives compile-time names for the SIP adapter's
//! verbs and the events it emits. A future `smpp` / `ss7` submodule sits beside
//! this one without touching the core.

use serde::{Deserialize, Serialize};

pub use crate::split::{WsSplitChannel, WsSplitEndedPayload, WsSplitStartedPayload};

pub use crate::ws_bridge::{
    BridgeJoinMode, BridgeParty, WsBridgeEndedPayload, WsBridgeStartedPayload,
};

pub use crate::app_event::{
    DialogDirection, DialogIdentity, DialogState, DialogStateChangedPayload, OutboundRegistration,
    OutboundRegistrationsReply, RegistrantChangedPayload, Registration, RegistrationChangedPayload,
    RegistrationContact, RegistrationPush, RegistrationsReply,
};

/// A verb the built-in SIP adapter (`module = "sip"`) accepts.
///
/// `as_str()` yields the exact wire token. The media verbs
/// (`play`/`stop`/`dtmf`/`hold`/`unhold`/`stream_start`/`stream_stop`) are
/// dispatched against the configured media backend; the WebSocket-tee pair is
/// siphon-rtp-only, so a non-siphon-rtp backend answers them `unsupported_verb`.
///
/// `#[non_exhaustive]`: the server's verb set grows (this release adds `ring`),
/// and without it every addition breaks any downstream `match` with one arm per
/// variant. With it, a wildcard arm is written once and every future verb is
/// purely additive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SipVerb {
    /// Place an outbound call under a caller-supplied channel id. Returns as
    /// soon as the INVITE is on the wire; ringing/answer/hangup arrive as
    /// events on that id.
    Originate,
    /// Send a UAS 2xx to the parked A-leg.
    Answer,
    /// Send `180 Ringing` — alerting only, no early media (RFC 3261 §13.2.1).
    /// A body is refused: SDP on an 18x is early media (RFC 3960 §3.1), which is
    /// [`SipVerb::Progress`]'s job.
    Ring,
    /// Send a UAS 1xx, optionally opening an early-media path with SDP.
    /// Defaults to `183 Session Progress`.
    Progress,
    /// Send a final non-2xx and tear the call down.
    Reject,
    /// BYE an answered call, or reject an unanswered one.
    Hangup,
    /// Abandon an **un-answered** call with nothing on the wire: no final
    /// response, no CANCEL, and the call released so the stack stops tracking
    /// it.
    ///
    /// The third way out of a parked call, and the only silent one.
    /// [`SipVerb::Reject`] and an un-answered [`SipVerb::Hangup`] both answer,
    /// and on a publicly reachable SIP port that answer is the prize: a `404`
    /// to an INVITE for a number nobody claims confirms the number to an
    /// enumeration sweep, where silence leaves it unable to tell a missing
    /// extension from a filtered one.
    ///
    /// Refused (`invalid_state`) on an answered call, whose dialog is owed a BYE
    /// (RFC 3261 §15) — that is [`SipVerb::Hangup`]'s job.
    Drop,
    /// Send an in-dialog REFER on the A-leg.
    Refer,
    /// Accept a pending inbound REFER (from a `TransferRequested` event).
    AcceptRefer,
    /// Reject a pending inbound REFER with a final non-2xx.
    RejectRefer,
    /// Report how a transfer accepted with [`SipVerb::AcceptRefer`] in mode
    /// `controller` went. The server answered that REFER `202`, dialled
    /// nothing and left the transfer to the application; this sends the
    /// referrer the sipfrag NOTIFY that ends its subscription, a 2xx for a
    /// transfer that succeeded.
    ///
    /// Refused (`invalid_state`, `details.reason == "no_transfer_pending"`)
    /// when the call has no such transfer open.
    CompleteRefer,
    /// Join this channel to another the app owns, so the two parties hear each
    /// other. The reply reports the local action only (the media is re-pointed
    /// and the first re-INVITE is on the wire); the outcome arrives as
    /// `ChannelBridged` / `BridgeFailed`.
    Bridge,
    /// Break a bridge. Both legs stay answered, owned and held — neither is
    /// hung up.
    Unbridge,
    /// Replace one leg of an answered call with a freshly dialed target, with
    /// no REFER involved. The replaced leg stays up while the target rings and
    /// is BYE'd only once it answers, so a refusal leaves the call untouched.
    /// The reply says the INVITE is on the wire; the outcome arrives as
    /// [`SipEvent::PeerReplaced`] / [`SipEvent::ReplaceFailed`].
    ReplacePeer,
    /// Finish an attended transfer a handset started with a REFER whose
    /// `Replaces` names its consultation call, on a channel whose REFER was
    /// accepted with [`SipVerb::AcceptRefer`] in mode `controller`.
    ///
    /// `from` is the `replaces.local` of `TransferRequested`: the handset's own
    /// dialog on the consultation call. The server takes the *other* party of
    /// that call (the colleague), re-INVITEs it onto the media this channel's
    /// caller is anchored on and, once it answers, puts it in the handset's
    /// place here. The consultation call is left with the handset alone, which
    /// the application hangs up; the handset is sent no BYE (it ends its own
    /// dialog after the final NOTIFY, and the server BYEs it 32 s after that
    /// NOTIFY if it does not). The reply says the colleague's re-INVITE is on
    /// the wire; the outcome arrives as [`SipEvent::PeerReplaced`] (`origin`
    /// `"adopt"`) or [`SipEvent::ReplaceFailed`], and the application then
    /// reports with [`SipVerb::CompleteRefer`].
    ///
    /// Refused `invalid_state` with `details.token` `replaces-not-referrers`,
    /// `early-only`, `no-attended-transfer`, `not-the-replaced-dialog`,
    /// `not-answered`, `busy`, `media-refused` or `unanchored`; `not_found` and
    /// `forbidden` for a call that is not there or another app's.
    AdoptPeer,
    /// Un-park the call and dial the B-leg via LCR sequential failover.
    Route,
    /// Ring one or more targets as B-legs while the caller stays **unanswered**
    /// and this application keeps the channel. Channel-addressed, unlike
    /// [`SipVerb::Originate`], which creates the channel it places a call on.
    ///
    /// The first 2xx answers the caller and the pair becomes an ordinary two-leg
    /// call; a failure or timeout arrives as `DialFailed` with the caller still
    /// ringing and still parked, so the application decides what happens next.
    /// Every branch is named as it is created (`DialBranch`) and as it ends
    /// (`DialBranchFailed` / `DialAnswered`), by its leg id and SIP Call-ID.
    Dial,
    /// Give up on the dial ringing for this channel's caller and leave the
    /// caller alone: every phone still ringing is CANCELled and the dial ends
    /// in `DialFailed` with code 487, the caller as the dial found it and free
    /// to be dialled for again. [`SipVerb::Hangup`] ends the caller as well.
    ///
    /// Refused (`invalid_state`) when nothing is ringing, and once a phone has
    /// answered and is being bridged.
    CancelDial,
    /// Set a header on the stored A-leg INVITE.
    SetHeader,
    /// Remove a header from the stored A-leg INVITE.
    RemoveHeader,
    /// Read a header from the stored A-leg INVITE.
    GetHeader,
    /// Play an announcement on the A-leg media (fire-and-forget).
    Play,
    /// Stop the announcement currently playing on the A-leg media.
    Stop,
    /// Inject DTMF digits toward the A-leg.
    Dtmf,
    /// Silence the call's media in both directions on the media engine. A
    /// media gate, not a SIP hold: nothing is sent on either dialog, and it is
    /// refused (`invalid_state`) on a call the engine only relays. Holding one
    /// party of a bridge is [`SipVerb::Unbridge`].
    Hold,
    /// Restore the call's media after a hold.
    Unhold,
    /// Attach a WebSocket audio tee (siphon-rtp backend only).
    StreamStart,
    /// Detach the WebSocket audio tee.
    StreamStop,
    /// Record the call's decoded audio to a wav file, replying with the
    /// `recording_id` that a later [`SipVerb::RecordStop`] and the
    /// `RecordingFinished` event carry (siphon-rtp backend only).
    ///
    /// Not SIPREC: this writes a file, which is what a voicemail box is, and it
    /// works on a single-leg engine-terminated call.
    RecordStart,
    /// Stop one recording by id, or every recording on the call when none is
    /// named. The reply is the accept; `RecordingFinished` is what says the file
    /// is closed and names its path.
    RecordStop,
    /// Sum another channel of this app into a recording running on this one
    /// (`recording_id`, `source_channel`, and where its `ingress` / `egress`
    /// go: `left`, `right` or `none`). A warm transfer's consult in the
    /// caller's recording. The recording never ends because of the source;
    /// `RecordingSourceRemoved` says when it comes off (siphon-rtp 1.4.0+).
    RecordAddSource,
    /// Take a source [`SipVerb::RecordAddSource`] added off its recording,
    /// which goes on. The reply is the accept; `RecordingSourceRemoved`
    /// follows with reason `requested`.
    RecordRemoveSource,
    /// Arm the media engine as the fax receiver of a call it answered itself,
    /// replying with the `fax_id` every fax event carries (`path`, `t38`,
    /// `station_id`, `ecm`, `max_rate`; siphon-rtp on an engine that lists
    /// `fax_t38`). See [`crate::fax`].
    FaxReceive,
    /// Arm the media engine as the fax sender of a call it answered or placed
    /// itself, replying with the `fax_id`.
    FaxSend,
    /// Stop the armed or running fax (`fax_id`, or the one on the call);
    /// `FaxFailed` reason `stopped` follows.
    FaxStop,
    /// Accept a recording session (`StasisStart` with `kind: "siprec"`): siphon
    /// answers the SRC 200 and records each stream. Its arguments set how
    /// (`profile`, `format`, `bitrate_bps`, `path`). [`SipVerb::Reject`] refuses
    /// one; neither within the handoff deadline refuses it `503`.
    Accept,
}

impl SipVerb {
    /// The exact wire token for this verb.
    pub const fn as_str(self) -> &'static str {
        match self {
            SipVerb::Originate => "originate",
            SipVerb::Answer => "answer",
            SipVerb::Ring => "ring",
            SipVerb::Progress => "progress",
            SipVerb::Reject => "reject",
            SipVerb::Hangup => "hangup",
            SipVerb::Drop => "drop",
            SipVerb::Refer => "refer",
            SipVerb::AcceptRefer => "accept_refer",
            SipVerb::RejectRefer => "reject_refer",
            SipVerb::CompleteRefer => "complete_refer",
            SipVerb::Bridge => "bridge",
            SipVerb::Unbridge => "unbridge",
            SipVerb::ReplacePeer => "replace_peer",
            SipVerb::AdoptPeer => "adopt_peer",
            SipVerb::Route => "route",
            SipVerb::Dial => "dial",
            SipVerb::CancelDial => "cancel_dial",
            SipVerb::SetHeader => "set_header",
            SipVerb::RemoveHeader => "remove_header",
            SipVerb::GetHeader => "get_header",
            SipVerb::Play => "play",
            SipVerb::Stop => "stop",
            SipVerb::Dtmf => "dtmf",
            SipVerb::Hold => "hold",
            SipVerb::Unhold => "unhold",
            SipVerb::StreamStart => "stream_start",
            SipVerb::StreamStop => "stream_stop",
            SipVerb::RecordStart => "record_start",
            SipVerb::RecordStop => "record_stop",
            SipVerb::RecordAddSource => "record_add_source",
            SipVerb::RecordRemoveSource => "record_remove_source",
            SipVerb::FaxReceive => "fax_receive",
            SipVerb::FaxSend => "fax_send",
            SipVerb::FaxStop => "fax_stop",
            SipVerb::Accept => "accept",
        }
    }
}

impl std::fmt::Display for SipVerb {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A pushed event the SIP adapter emits (the ARI *Stasis* model).
///
/// Deserializes from the wire event name; an unrecognised name maps to
/// [`SipEvent::Other`] rather than failing, so a newer server that adds events
/// never breaks an older client.
/// `#[non_exhaustive]`: the server's event set grows (this release adds the
/// three bridge verdicts on top of the three outbound-REFER ones), and every
/// such addition would otherwise break any downstream `match` that had an arm
/// per variant. With it, a wildcard arm is required once and every future event
/// is purely additive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "String", into = "String")]
#[non_exhaustive]
pub enum SipEvent {
    /// A call was handed to this application — the first frame it sees.
    StasisStart,
    /// The call left the application's control (teardown / handback).
    StasisEnd,
    /// The call's state changed (`calling`→`ringing`→`answered`→…).
    ChannelStateChange,
    /// The far end asked to hang up (a BYE arrived).
    ChannelHangupRequest,
    /// An in-band DTMF digit was detected on the call's media
    /// ([`ChannelDtmfPayload`]).
    ChannelDtmfReceived,
    /// A `play` was accepted and the playback started ([`PlayStartedPayload`]).
    ///
    /// The media contract answers `play` **accept-on-start**, so this event is
    /// the playback beginning — not a claim that audio has reached the wire. A
    /// fetched source (`source: "url"`) accepts before its body has arrived,
    /// which is why `duration_ms` can be absent.
    PlayStarted,
    /// An inbound REFER on a controlled call is asking the app to own the
    /// transfer decision ([`TransferRequestedPayload`]).
    TransferRequested,
    /// A transfer this app accepted to carry out itself (`accept_refer` in mode
    /// `controller`) passed its deadline with no `complete_refer`
    /// ([`TransferTimedOutPayload`]). siphon has ended the referrer's
    /// subscription for the app, so a `complete_refer` now is refused.
    TransferTimedOut,
    /// A transfer this app asked for (the `refer` verb) moved forward but is not
    /// finished ([`TransferOutcomePayload`]). Never a success: RFC 3515 §2.4.4
    /// makes a `2xx` to a REFER mean "accepted for processing", with the real
    /// outcome arriving afterwards on the implicit subscription.
    TransferProgress,
    /// A transfer this app asked for succeeded ([`TransferOutcomePayload`]).
    TransferCompleted,
    /// A transfer this app asked for failed — refused, rejected, unauthorized,
    /// or ended without an outcome ([`TransferOutcomePayload`]).
    TransferFailed,
    /// A bridge this app asked for formed: both legs renegotiated and the audio
    /// meets ([`ChannelBridgedPayload`]). Pushed on **both** bridged channels,
    /// each naming the other.
    ChannelBridged,
    /// A bridge this app asked for was refused at one of its two re-INVITEs
    /// ([`BridgeFailedPayload`]). Both legs are left exactly as they were.
    /// Pushed on both channels.
    BridgeFailed,
    /// A bridge was broken ([`ChannelUnbridgedPayload`]). Both legs stay
    /// answered, owned and held — neither was hung up. Pushed on both channels.
    ChannelUnbridged,
    /// A leg replacement completed ([`PeerReplacedPayload`]): the target
    /// answered, was promoted into the surviving pair, and the leg it replaced
    /// was released. The verb's reply reported only that the INVITE had left
    /// the box, so this is when the call actually changed shape.
    PeerReplaced,
    /// A leg replacement did not happen ([`ReplaceFailedPayload`]) — the target
    /// refused, or never answered. The original call is intact and still has
    /// both its parties, unless the leg being replaced had already hung up.
    ReplaceFailed,
    /// A playback on this channel ended ([`PlayFinishedPayload`]). Emitted for
    /// every accepted `play`, which over this rail is always fire-and-forget —
    /// so this, not the accept's estimated duration, is when the prompt is
    /// actually over.
    PlayFinished,
    /// A source `record_add_source` added came off a recording that goes on
    /// ([`RecordingSourceRemovedPayload`]).
    RecordingSourceRemoved,
    /// A fax tone on a call with `fax_detection` ([`crate::fax::FaxDetectedPayload`]):
    /// CNG, a fax calling, or CED, a fax answering. Sent before anything is armed.
    FaxDetected,
    /// An armed fax moved to T.38 ([`crate::fax::FaxTransportChangedPayload`]).
    FaxTransportChanged,
    /// A page was received or sent ([`crate::fax::FaxPageReport`]).
    FaxPage,
    /// The fax ended well ([`crate::fax::FaxCompletedPayload`]); a received
    /// file is closed before this is sent.
    FaxCompleted,
    /// The fax ended without completing ([`crate::fax::FaxFailedPayload`]).
    FaxFailed,
    /// A WebSocket audio **tee** started streaming a copy of this channel's
    /// audio ([`WsTeeStartedPayload`]). The call relays on regardless — a tee
    /// is additive.
    WsTeeStarted,
    /// A WebSocket audio tee stopped ([`WsTeeEndedPayload`]). Exactly one per
    /// `WsTeeStarted`, including when the *server* ends it, so a consumer
    /// learns the stream died rather than silently losing the audio.
    WsTeeEnded,
    /// A WebSocket **takeover bridge** started on this channel
    /// ([`WsBridgeStartedPayload`]). Unlike a tee this *replaced* the call's
    /// audio path: the WebSocket server is now the leg's far side.
    WsBridgeStarted,
    /// A WebSocket takeover bridge ended ([`WsBridgeEndedPayload`]). Exactly
    /// one per `WsBridgeStarted`; a re-point arrives as an ended (reason
    /// `detached`) followed by a fresh started. On a takeover any reason other
    /// than `detached` or `call_ended` leaves a live call with no media far
    /// side; a bot that joined leaves the call relaying however it ends.
    WsBridgeEnded,
    /// A **split bridge** started on this channel
    /// ([`WsSplitStartedPayload`]): both legs of the call stream to one duplex
    /// stereo WebSocket and the parties are isolated from each other. Goes to
    /// the channel of the offerer (channel 0 of the stream); the payload names
    /// the SIP party on each channel.
    WsSplitStarted,
    /// A split bridge ended ([`WsSplitEndedPayload`]). Exactly one per
    /// `WsSplitStarted`. After any reason but `detached` and `call_deleted`
    /// the call is **still isolated and silent** until the app sends
    /// `stream_stop` with mode `split`.
    WsSplitEnded,
    /// The media engine's summary of a media session it ended on this channel
    /// ([`MediaSummaryPayload`]): per-leg counters and measured quality. On an
    /// ordinary hang-up it arrives **after** `StasisEnd`, within 30 s, under the
    /// channel id the call had; it is the only event that can follow
    /// `StasisEnd`, so accept it for a channel already ended. A bridged pair's
    /// session carries both legs: its summary goes to both channels, once each.
    MediaSummary,
    /// The first packet on one of the channel's media legs reached the media
    /// engine ([`MediaStartedPayload`]): media is flowing toward the engine on
    /// that leg. Once per leg, not again on a re-latch or re-INVITE. On a
    /// bridged pair each leg's report goes to that leg's channel only.
    MediaStarted,
    /// A branch of a `dial` was created ([`DialBranchPayload`]): its INVITE is
    /// about to go out. Every fork branch, and each attempt of a sequential
    /// hunt when the hunt places it.
    DialBranch,
    /// A branch of a `dial` ended without answering ([`DialBranchOutcome`]).
    DialBranchFailed,
    /// A branch of a `dial` answered ([`DialAnsweredPayload`]); the caller is
    /// answered with it.
    DialAnswered,
    /// A `dial` ended with nobody answering ([`DialFailedPayload`]). The caller
    /// is still ringing and still owned.
    DialFailed,
    /// Application-level, behind `control.apps[].events: [dialog]`: the RFC 4235
    /// state of a registered AoR's dialog changed ([`DialogStateChangedPayload`]).
    /// Not about a channel the app owns, so the frame carries no channel.
    DialogStateChanged,
    /// Application-level, behind `control.apps[].events: [registration]`: an
    /// AoR's bindings changed or were re-reported
    /// ([`RegistrationChangedPayload`]). No channel.
    RegistrationChanged,
    /// Application-level, behind `events: [outbound_registration]`: one of the
    /// server's own upstream registrations changed or was re-reported
    /// ([`RegistrantChangedPayload`]). No channel.
    RegistrantChanged,
    /// Any other event name (forward-compatible catch-all).
    Other(String),
}

impl SipEvent {
    /// The exact wire event name.
    pub fn as_str(&self) -> &str {
        match self {
            SipEvent::StasisStart => "StasisStart",
            SipEvent::StasisEnd => "StasisEnd",
            SipEvent::ChannelStateChange => "ChannelStateChange",
            SipEvent::ChannelHangupRequest => "ChannelHangupRequest",
            SipEvent::ChannelDtmfReceived => "ChannelDtmfReceived",
            SipEvent::PlayStarted => "PlayStarted",
            SipEvent::TransferRequested => "TransferRequested",
            SipEvent::TransferTimedOut => "TransferTimedOut",
            SipEvent::TransferProgress => "TransferProgress",
            SipEvent::TransferCompleted => "TransferCompleted",
            SipEvent::TransferFailed => "TransferFailed",
            SipEvent::ChannelBridged => "ChannelBridged",
            SipEvent::BridgeFailed => "BridgeFailed",
            SipEvent::ChannelUnbridged => "ChannelUnbridged",
            SipEvent::PeerReplaced => "PeerReplaced",
            SipEvent::ReplaceFailed => "ReplaceFailed",
            SipEvent::PlayFinished => "PlayFinished",
            SipEvent::RecordingSourceRemoved => "RecordingSourceRemoved",
            SipEvent::FaxDetected => "FaxDetected",
            SipEvent::FaxTransportChanged => "FaxTransportChanged",
            SipEvent::FaxPage => "FaxPage",
            SipEvent::FaxCompleted => "FaxCompleted",
            SipEvent::FaxFailed => "FaxFailed",
            SipEvent::WsTeeStarted => "WsTeeStarted",
            SipEvent::WsTeeEnded => "WsTeeEnded",
            SipEvent::WsBridgeStarted => "WsBridgeStarted",
            SipEvent::WsBridgeEnded => "WsBridgeEnded",
            SipEvent::WsSplitStarted => "WsSplitStarted",
            SipEvent::WsSplitEnded => "WsSplitEnded",
            SipEvent::MediaSummary => "MediaSummary",
            SipEvent::MediaStarted => "MediaStarted",
            SipEvent::DialBranch => "DialBranch",
            SipEvent::DialBranchFailed => "DialBranchFailed",
            SipEvent::DialAnswered => "DialAnswered",
            SipEvent::DialFailed => "DialFailed",
            SipEvent::DialogStateChanged => "DialogStateChanged",
            SipEvent::RegistrationChanged => "RegistrationChanged",
            SipEvent::RegistrantChanged => "RegistrantChanged",
            SipEvent::Other(name) => name.as_str(),
        }
    }
}

impl From<&str> for SipEvent {
    fn from(name: &str) -> Self {
        match name {
            "StasisStart" => SipEvent::StasisStart,
            "StasisEnd" => SipEvent::StasisEnd,
            "ChannelStateChange" => SipEvent::ChannelStateChange,
            "ChannelHangupRequest" => SipEvent::ChannelHangupRequest,
            "ChannelDtmfReceived" => SipEvent::ChannelDtmfReceived,
            "PlayStarted" => SipEvent::PlayStarted,
            "TransferRequested" => SipEvent::TransferRequested,
            "TransferTimedOut" => SipEvent::TransferTimedOut,
            "TransferProgress" => SipEvent::TransferProgress,
            "TransferCompleted" => SipEvent::TransferCompleted,
            "TransferFailed" => SipEvent::TransferFailed,
            "ChannelBridged" => SipEvent::ChannelBridged,
            "BridgeFailed" => SipEvent::BridgeFailed,
            "ChannelUnbridged" => SipEvent::ChannelUnbridged,
            "PeerReplaced" => SipEvent::PeerReplaced,
            "ReplaceFailed" => SipEvent::ReplaceFailed,
            "PlayFinished" => SipEvent::PlayFinished,
            "RecordingSourceRemoved" => SipEvent::RecordingSourceRemoved,
            "FaxDetected" => SipEvent::FaxDetected,
            "FaxTransportChanged" => SipEvent::FaxTransportChanged,
            "FaxPage" => SipEvent::FaxPage,
            "FaxCompleted" => SipEvent::FaxCompleted,
            "FaxFailed" => SipEvent::FaxFailed,
            "WsTeeStarted" => SipEvent::WsTeeStarted,
            "WsTeeEnded" => SipEvent::WsTeeEnded,
            "WsBridgeStarted" => SipEvent::WsBridgeStarted,
            "WsBridgeEnded" => SipEvent::WsBridgeEnded,
            "WsSplitStarted" => SipEvent::WsSplitStarted,
            "WsSplitEnded" => SipEvent::WsSplitEnded,
            "MediaSummary" => SipEvent::MediaSummary,
            "MediaStarted" => SipEvent::MediaStarted,
            "DialBranch" => SipEvent::DialBranch,
            "DialBranchFailed" => SipEvent::DialBranchFailed,
            "DialAnswered" => SipEvent::DialAnswered,
            "DialFailed" => SipEvent::DialFailed,
            "DialogStateChanged" => SipEvent::DialogStateChanged,
            "RegistrationChanged" => SipEvent::RegistrationChanged,
            "RegistrantChanged" => SipEvent::RegistrantChanged,
            other => SipEvent::Other(other.to_string()),
        }
    }
}

impl From<String> for SipEvent {
    fn from(name: String) -> Self {
        SipEvent::from(name.as_str())
    }
}

impl From<SipEvent> for String {
    fn from(event: SipEvent) -> Self {
        event.as_str().to_string()
    }
}

impl std::fmt::Display for SipEvent {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

// ---------------------------------------------------------------------------
// Additive typed views over well-known SIP-adapter event payloads. The server
// emits these shapes as the `payload` object of an [`crate::EventFrame`]; a
// client deserializes them for ergonomics. Purely additive (the server need not
// adopt them for the wire to stay identical).
// ---------------------------------------------------------------------------

/// The `payload` of a [`SipEvent::ChannelDtmfReceived`] event: an in-band DTMF
/// digit the media engine detected on a controlled call's leg.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelDtmfPayload {
    /// The single detected digit (`0`–`9`, `*`, `#`, `A`–`D`).
    pub digit: String,
    /// The tone duration in milliseconds.
    #[serde(default)]
    pub duration_ms: u32,
    /// The tone volume in dBm0 (negative).
    #[serde(default)]
    pub volume: i32,
    /// The From-tag of the leg the digit came from.
    #[serde(default)]
    pub from_tag: String,
}

/// The `payload` of a [`SipEvent::PlayStarted`] event: a `play` the media
/// backend accepted and started.
///
/// `play_id` is the engine's handle on that one playback — what a targeted
/// `stop` ends and what a gain change addresses — and it is the same value the
/// `play` command reply carried, which is how an application correlates the
/// event with the command that produced it. It is absent on backends that
/// assign no handles (rtpengine / rtpproxy), omitted rather than defaulted to a
/// value a later `stop` would aim at the wrong playback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlayStartedPayload {
    /// Which source the playback was started from: `file`, `blob`, `db_id`,
    /// `tone` or `url`.
    pub source: String,
    /// The engine's handle on this playback, when it assigned one.
    #[serde(default)]
    pub play_id: Option<u64>,
    /// The playback's length in milliseconds, when the engine knew it at accept
    /// time. Always absent for a `url` source — the length is not known until
    /// the fetched body has arrived.
    #[serde(default)]
    pub duration_ms: Option<u64>,
    /// Who started the playback, when it was not the app's own `play`:
    /// `"ringback"` for the tone a `dial {on_answer: "bridge"}` plays while its
    /// phones alert. Absent for a playback the app started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
}

/// The RFC 3891 `Replaces` triple embedded in a [`TransferRequestedPayload`]
/// (an attended-transfer REFER).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferReplaces {
    /// The Call-ID of the dialog being replaced.
    pub call_id: String,
    /// The From-tag of the dialog being replaced.
    pub from_tag: String,
    /// The To-tag of the dialog being replaced.
    pub to_tag: String,
    /// Whether the REFER was `early-only`.
    #[serde(default)]
    pub early_only: bool,
    /// The dialog named, when the server hosts it — which is what lets an
    /// application act on a `Replaces` at all, since it addresses calls by
    /// channel and never sees a Call-ID or a tag. `None` for a dialog hosted
    /// elsewhere, and from a server that predates it.
    #[serde(default)]
    pub local: Option<HostedDialog>,
}

/// A dialog the server hosts, as a `Replaces` named it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostedDialog {
    /// The call the dialog belongs to.
    pub call_actor_id: String,
    /// The channel controlling that call, when an application owns it.
    #[serde(default)]
    pub channel: Option<String>,
    /// Which leg of the call the dialog is: `"a"` or `"b"`.
    pub leg: String,
    /// The channel that call is bridged with — the party that stays when the
    /// named one is replaced. `None` when it is not a bridge.
    #[serde(default)]
    pub bridged_with: Option<String>,
    /// The party that stays when the named dialog is replaced, on any hosted
    /// dialog and not only a bridged one: the other leg of the call, or the
    /// bridge peer's caller. `None` for a dialog nobody is connected to (a
    /// fork loser) and from a server that predates it.
    #[serde(default)]
    pub peer: Option<HostedPeer>,
}

/// The party on the other end of a [`HostedDialog`]: a leg of the hosted call,
/// or of the call it is bridged with. [`SipVerb::AdoptPeer`] moves it onto
/// another call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostedPeer {
    /// `"a"` or `"b"`: which leg of its call the party is.
    pub leg: String,
    /// The SIP `Call-ID` of its dialog.
    pub sip_call_id: String,
    /// Its leg id, the one a `dial` branch (`DialBranch.leg_id`) names it by.
    pub leg_id: String,
    /// The channel controlling it, when it has one: `None` for a leg a
    /// connecting `dial` rang. Equal to [`HostedDialog::bridged_with`] when the
    /// call is bridged.
    #[serde(default)]
    pub channel: Option<String>,
}

/// The `payload` of a [`SipEvent::TransferRequested`] event: an inbound REFER on
/// a controlled call, handed to the app to accept / reject.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferRequestedPayload {
    /// The Refer-To URI (the transfer target).
    pub refer_to: String,
    /// The embedded `Replaces` triple for an attended transfer, if present.
    #[serde(default)]
    pub replaces: Option<TransferReplaces>,
    /// The From-tag of the referring party, if known.
    #[serde(default)]
    pub from_tag: Option<String>,
    /// Which party of the channel's call sent the REFER: `"a"` for the party
    /// the call came from, `"b"` for the party it was connected to. Absent from
    /// a server that predates it.
    #[serde(default)]
    pub referrer_leg: Option<String>,
    /// The SIP Call-ID of the dialog the REFER arrived on. For a `"b"` referrer
    /// this is the `leg_sip_call_id` its `DialBranch` named, not the channel's.
    #[serde(default)]
    pub referrer_sip_call_id: Option<String>,
}

/// The `payload` of a [`SipEvent::TransferTimedOut`] event: a transfer accepted
/// with `accept_refer` in mode `controller` passed its deadline unreported.
///
/// siphon ended the referrer's subscription for the app, with a sipfrag NOTIFY
/// of its own (RFC 3515 §2.4.5). The parties are wherever the app's verbs left
/// them; only the report is over, and a `complete_refer` now is refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferTimedOutPayload {
    /// Why the transfer ended: `"timeout"`.
    #[serde(default)]
    pub reason: String,
    /// The sipfrag status siphon reported to the referrer (`503`). `None` when
    /// the referrer's leg had already left the call and nothing could be sent.
    #[serde(default)]
    pub code: Option<u16>,
    /// Which party of the channel's call had referred: `"a"` or `"b"`, as on
    /// [`TransferRequestedPayload`].
    #[serde(default)]
    pub referrer_leg: Option<String>,
}

/// The `stage` of a [`TransferOutcomePayload`] — where the verdict on an
/// outbound REFER came from.
///
/// Unrecognised tokens map to [`TransferStage::Other`] rather than failing, so a
/// newer server never breaks an older client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "String", into = "String")]
#[non_exhaustive]
pub enum TransferStage {
    /// The referee returned a `2xx` to the REFER: accepted for processing only
    /// (RFC 3515 §2.4.4), *not* an outcome.
    Accepted,
    /// The referee challenged the REFER (`401`/`407`) and siphon answered with
    /// the call's credentials; the retry is on the wire. `attempt` says which
    /// try this was — the signal that separates "challenged and answered" from
    /// "refused", since both carry the same status.
    Challenged,
    /// A non-terminating `message/sipfrag` NOTIFY reported progress.
    Notify,
    /// A terminating sipfrag NOTIFY reported a `2xx`: the transfer completed.
    Transferred,
    /// A terminating sipfrag NOTIFY reported a `3xx`+ status: the referee tried
    /// the target and it failed.
    Refused,
    /// The referee answered the REFER itself with a final non-2xx: the transfer
    /// never started.
    Rejected,
    /// The REFER was challenged and the challenge could not be answered (no
    /// credentials, an unparseable challenge, or the retry cap).
    Unauthorized,
    /// The subscription ended with no usable sipfrag status — terminal, and
    /// never to be read as success.
    NoOutcome,
    /// The call ended with the transfer still outstanding, so its subscription
    /// can never report.
    CallEnded,
    /// Any other stage token (forward-compatible catch-all).
    Other(String),
}

impl TransferStage {
    /// The exact wire token.
    pub fn as_str(&self) -> &str {
        match self {
            TransferStage::Accepted => "accepted",
            TransferStage::Challenged => "challenged",
            TransferStage::Notify => "notify",
            TransferStage::Transferred => "transferred",
            TransferStage::Refused => "refused",
            TransferStage::Rejected => "rejected",
            TransferStage::Unauthorized => "unauthorized",
            TransferStage::NoOutcome => "no_outcome",
            TransferStage::CallEnded => "call_ended",
            TransferStage::Other(token) => token.as_str(),
        }
    }
}

impl From<&str> for TransferStage {
    fn from(token: &str) -> Self {
        match token {
            "accepted" => TransferStage::Accepted,
            "challenged" => TransferStage::Challenged,
            "notify" => TransferStage::Notify,
            "transferred" => TransferStage::Transferred,
            "refused" => TransferStage::Refused,
            "rejected" => TransferStage::Rejected,
            "unauthorized" => TransferStage::Unauthorized,
            "no_outcome" => TransferStage::NoOutcome,
            "call_ended" => TransferStage::CallEnded,
            other => TransferStage::Other(other.to_string()),
        }
    }
}

impl From<String> for TransferStage {
    fn from(token: String) -> Self {
        TransferStage::from(token.as_str())
    }
}

impl From<TransferStage> for String {
    fn from(stage: TransferStage) -> Self {
        stage.as_str().to_string()
    }
}

impl std::fmt::Display for TransferStage {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// The `payload` shared by [`SipEvent::TransferProgress`],
/// [`SipEvent::TransferCompleted`] and [`SipEvent::TransferFailed`]: one verdict
/// on a transfer this app asked for with the `refer` verb.
///
/// The `refer` command reply reports only that the REFER was sent. RFC 3515
/// §2.4.4 puts the real outcome on the implicit subscription that follows, as a
/// `message/sipfrag` NOTIFY — these events carry it. Expect zero or more
/// `TransferProgress` and then exactly one `TransferCompleted` /
/// `TransferFailed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferOutcomePayload {
    /// Where this verdict came from.
    pub stage: TransferStage,
    /// The `Refer-To` URI the REFER carried, when known.
    #[serde(default)]
    pub refer_to: Option<String>,
    /// The SIP status this verdict rests on: the REFER's own response status for
    /// `accepted` / `challenged` / `rejected` / `unauthorized`, the sipfrag
    /// status for the NOTIFY-driven stages.
    #[serde(default)]
    pub code: Option<u16>,
    /// That status's reason phrase, when the peer supplied one.
    #[serde(default)]
    pub reason: Option<String>,
    /// Which REFER attempt this verdict is about, 1-based. `None` once the REFER
    /// transaction is over (the NOTIFY-driven stages).
    #[serde(default)]
    pub attempt: Option<u32>,
}

/// What happens to the surviving leg when its bridge partner hangs up — the
/// `on_peer_hangup` argument of the `bridge` verb.
///
/// A closed set, deliberately: an unrecognised token is refused by the server
/// with `bad_request` rather than defaulted, because guessing at a teardown
/// policy is how calls get stranded.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerHangupPolicy {
    /// Tear the survivor down too (the default): a bridged pair behaves like one
    /// call, so when one party leaves the other has nobody to talk to.
    #[default]
    Hangup,
    /// Keep the survivor up and held (RFC 3264 §8.4), still owned and still
    /// addressable, so the app can bridge it to somebody else. The supervisor /
    /// attended-hand-off case.
    Hold,
}

impl PeerHangupPolicy {
    /// The exact wire token.
    pub const fn as_str(self) -> &'static str {
        match self {
            PeerHangupPolicy::Hangup => "hangup",
            PeerHangupPolicy::Hold => "hold",
        }
    }

    /// Parse a wire token. `None` for anything else — never a silent default.
    pub fn parse(token: &str) -> Option<Self> {
        match token {
            "hangup" => Some(PeerHangupPolicy::Hangup),
            "hold" => Some(PeerHangupPolicy::Hold),
            _ => None,
        }
    }
}

impl std::fmt::Display for PeerHangupPolicy {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// How many times a `play` plays its source — the `repeat` argument.
///
/// A total play count, or [`PlayRepeat::Forever`] (`"inf"` on the wire) to play
/// until stopped, which is what music on hold is. The server refuses any other
/// value with `bad_request` rather than playing once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlayRepeat {
    /// Play this many times in total; `0` and `1` both mean once.
    Times(u64),
    /// Play until stopped.
    Forever,
}

impl From<u64> for PlayRepeat {
    fn from(times: u64) -> Self {
        PlayRepeat::Times(times)
    }
}

impl Serialize for PlayRepeat {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            PlayRepeat::Times(times) => serializer.serialize_u64(*times),
            PlayRepeat::Forever => serializer.serialize_str("inf"),
        }
    }
}

/// Which side of a bridge a leg is — the `role` of a [`ChannelBridgedPayload`].
///
/// Unrecognised tokens map to [`BridgeRole::Other`] rather than failing, so a
/// newer server never breaks an older client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "String", into = "String")]
#[non_exhaustive]
pub enum BridgeRole {
    /// The leg the `bridge` was addressed to. It keeps its media session — its
    /// ports and everything attached to them survive the bridge.
    Anchor,
    /// The leg named by `with`. Its own media session was deleted; it joined the
    /// anchor's as the second party.
    Peer,
    /// Any other role token (forward-compatible catch-all).
    Other(String),
}

impl BridgeRole {
    /// The exact wire token.
    pub fn as_str(&self) -> &str {
        match self {
            BridgeRole::Anchor => "anchor",
            BridgeRole::Peer => "peer",
            BridgeRole::Other(token) => token.as_str(),
        }
    }
}

impl From<&str> for BridgeRole {
    fn from(token: &str) -> Self {
        match token {
            "anchor" => BridgeRole::Anchor,
            "peer" => BridgeRole::Peer,
            other => BridgeRole::Other(other.to_string()),
        }
    }
}

impl From<String> for BridgeRole {
    fn from(token: String) -> Self {
        BridgeRole::from(token.as_str())
    }
}

impl From<BridgeRole> for String {
    fn from(role: BridgeRole) -> Self {
        role.as_str().to_string()
    }
}

impl std::fmt::Display for BridgeRole {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Which of a bridge's two re-INVITEs was refused — the `stage` of a
/// [`BridgeFailedPayload`].
///
/// Unrecognised tokens map to [`BridgeStage::Other`] rather than failing, so a
/// newer server never breaks an older client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "String", into = "String")]
#[non_exhaustive]
pub enum BridgeStage {
    /// The `with` leg refused the anchor's media. The anchor was never touched,
    /// so both calls are exactly as they were.
    OfferingPeer,
    /// The peer answered, but the anchor refused the answer it was re-offered.
    /// Both halves are dropped and neither leg is torn down.
    OfferingAnchor,
    /// Any other stage token (forward-compatible catch-all).
    Other(String),
}

impl BridgeStage {
    /// The exact wire token.
    pub fn as_str(&self) -> &str {
        match self {
            BridgeStage::OfferingPeer => "offering_peer",
            BridgeStage::OfferingAnchor => "offering_anchor",
            BridgeStage::Other(token) => token.as_str(),
        }
    }
}

impl From<&str> for BridgeStage {
    fn from(token: &str) -> Self {
        match token {
            "offering_peer" => BridgeStage::OfferingPeer,
            "offering_anchor" => BridgeStage::OfferingAnchor,
            other => BridgeStage::Other(other.to_string()),
        }
    }
}

impl From<String> for BridgeStage {
    fn from(token: String) -> Self {
        BridgeStage::from(token.as_str())
    }
}

impl From<BridgeStage> for String {
    fn from(stage: BridgeStage) -> Self {
        stage.as_str().to_string()
    }
}

impl std::fmt::Display for BridgeStage {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// The `payload` of a [`SipEvent::ChannelBridged`] event: the bridge formed and
/// the two parties can hear each other.
///
/// A bridge is two RFC 3261 §14 re-INVITEs across two dialogs, so the `bridge`
/// command reply reports only the local action (the media re-pointed, the first
/// re-INVITE on the wire). This event is the outcome, and it is pushed on
/// **both** bridged channels — each copy names the other leg.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelBridgedPayload {
    /// The internal `CallActor` id of the leg on the other side.
    pub peer_call_id: String,
    /// That leg's SIP `Call-ID` — the CDR / HEP join key for the other party.
    #[serde(default)]
    pub peer_sip_call_id: String,
    /// Which side *this* channel is: the anchor keeps its media session, the
    /// peer joined it.
    pub role: BridgeRole,
    /// Whether the bridged pair lives on the media engine (the anchor's session)
    /// rather than being a raw SDP crossing.
    #[serde(default)]
    pub anchored: bool,
}

/// The `payload` of a [`SipEvent::BridgeFailed`] event: one of the bridge's two
/// re-INVITEs was refused, and both legs were left exactly as they were.
///
/// Never a teardown — the app still owns both calls and can retry, bridge
/// elsewhere, or hang up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeFailedPayload {
    /// Which re-INVITE was refused.
    pub stage: BridgeStage,
    /// The SIP status the refusing leg answered with (`488`, `491`, `500`, …).
    #[serde(default)]
    pub code: Option<u16>,
    /// The SIP `Call-ID` of the other leg in the attempt.
    #[serde(default)]
    pub peer_sip_call_id: Option<String>,
}

/// The `payload` of a [`SipEvent::ChannelUnbridged`] event: the bridge was
/// broken.
///
/// Both legs stay answered, owned and held (RFC 3264 §8.4 `a=sendonly`) —
/// neither is hung up, because that would be indistinguishable from two
/// hangups. Pushed on both channels.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelUnbridgedPayload {
    /// The internal `CallActor` id of the leg that was on the other side.
    pub peer_call_id: String,
    /// That leg's SIP `Call-ID`.
    #[serde(default)]
    pub peer_sip_call_id: String,
    /// The reason the `unbridge` carried (default `"unbridged"`).
    #[serde(default)]
    pub reason: String,
}

/// The `payload` of a [`SipEvent::DialBranch`] event: a B-leg a `dial` rings.
///
/// Each branch is its own SIP dialog, on a Call-ID the server generated, so
/// this is what ties it to the channel. The pair follows
/// [`ChannelBridgedPayload`]'s `peer_call_id` / `peer_sip_call_id`; the frame's
/// own `sip_call_id` stays the caller's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DialBranchPayload {
    /// The server's id for the B-leg, stable across a 401/407 or 422 retry of
    /// it. The key the branch's later events carry.
    pub leg_id: String,
    /// The SIP `Call-ID` the branch's INVITE carries — the CDR / HEP join key
    /// for this leg.
    #[serde(default)]
    pub leg_sip_call_id: String,
    /// The target the branch was dialled at.
    #[serde(default)]
    pub target: String,
    /// The registered AoR the branch was dialled for, when the target was one of
    /// the contacts an `{aor}` target resolved to; `None` for a raw URI, and from
    /// a server that predates it. Answers "which phone rang / picked up".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aor: Option<String>,
}

/// How a `dial` branch ended without answering — the `cause` of a
/// [`DialBranchOutcome`].
///
/// Unrecognised tokens map to [`DialBranchCause::Other`] rather than failing,
/// so a newer server never breaks an older client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "String", into = "String")]
#[non_exhaustive]
pub enum DialBranchCause {
    /// The far end sent a final non-2xx; `code` / `reason` are its own.
    Rejected,
    /// It ended on a final `401` / `407` that went unanswered: the leg had no
    /// credentials for the challenge, or the ones it had were refused.
    Unauthorized,
    /// It rang out (`408`).
    Timeout,
    /// The server CANCELled it (`487`): another branch answered, a 6xx ended
    /// the fork, or the caller hung up.
    Cancelled,
    /// The INVITE never reached the transport (`503`).
    Unsent,
    /// It answered a `dial {on_answer: "bridge"}`, but the bridge to it failed,
    /// so it was hung up and the dial went on without it.
    BridgeFailed,
    /// Any other cause token (forward-compatible catch-all).
    Other(String),
}

impl DialBranchCause {
    /// The exact wire token.
    pub fn as_str(&self) -> &str {
        match self {
            DialBranchCause::Rejected => "rejected",
            DialBranchCause::Unauthorized => "unauthorized",
            DialBranchCause::Timeout => "timeout",
            DialBranchCause::Cancelled => "cancelled",
            DialBranchCause::Unsent => "unsent",
            DialBranchCause::BridgeFailed => "bridge_failed",
            DialBranchCause::Other(token) => token.as_str(),
        }
    }
}

impl From<&str> for DialBranchCause {
    fn from(token: &str) -> Self {
        match token {
            "rejected" => DialBranchCause::Rejected,
            "unauthorized" => DialBranchCause::Unauthorized,
            "timeout" => DialBranchCause::Timeout,
            "cancelled" => DialBranchCause::Cancelled,
            "unsent" => DialBranchCause::Unsent,
            "bridge_failed" => DialBranchCause::BridgeFailed,
            other => DialBranchCause::Other(other.to_string()),
        }
    }
}

impl From<String> for DialBranchCause {
    fn from(token: String) -> Self {
        DialBranchCause::from(token.as_str())
    }
}

impl From<DialBranchCause> for String {
    fn from(cause: DialBranchCause) -> Self {
        cause.as_str().to_string()
    }
}

impl std::fmt::Display for DialBranchCause {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A `dial` branch and how it ended: the `payload` of a
/// [`SipEvent::DialBranchFailed`] event, and each entry of
/// [`DialFailedPayload::branches`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DialBranchOutcome {
    /// The branch's leg id, as its [`DialBranchPayload`] named it.
    pub leg_id: String,
    /// The branch's SIP `Call-ID`.
    #[serde(default)]
    pub leg_sip_call_id: String,
    /// The target the branch was dialled at.
    #[serde(default)]
    pub target: String,
    /// The registered AoR the branch was dialled for, as its
    /// [`DialBranchPayload::aor`] named it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aor: Option<String>,
    /// The status it ended on.
    pub code: u16,
    /// The reason phrase that goes with `code`.
    #[serde(default)]
    pub reason: String,
    /// Why it ended.
    pub cause: DialBranchCause,
}

/// The `payload` of a [`SipEvent::DialAnswered`] event: the branch that
/// answered the `dial`, named as its [`DialBranchPayload`] was.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DialAnsweredPayload {
    /// The branch's leg id.
    pub leg_id: String,
    /// The branch's SIP `Call-ID`.
    #[serde(default)]
    pub leg_sip_call_id: String,
    /// The target the branch was dialled at.
    #[serde(default)]
    pub target: String,
    /// The registered AoR the branch was dialled for — the phone that picked
    /// up, when the dial rang `{aor}` targets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aor: Option<String>,
    /// The 2xx it answered with.
    pub code: u16,
    /// On a `dial {on_answer: "bridge"}`, the channel siphon minted for the
    /// phone that was bridged, registered to this app; the phone's own events
    /// follow on it. `None` on a connecting dial, and when that channel has no
    /// live owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
}

/// The `payload` of a [`SipEvent::DialFailed`] event: nobody answered the
/// `dial`, and the caller is still ringing and still owned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DialFailedPayload {
    /// The status the dial ended on.
    pub code: u16,
    /// The reason phrase that goes with `code`.
    #[serde(default)]
    pub reason: String,
    /// How the dial ended, on a `dial {on_answer: "bridge"}`: `rejected`,
    /// `ring timeout`, `unsent`, `bridge_failed` or `caller_hangup`. `None` on
    /// a connecting dial.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cause: Option<String>,
    /// Whether it ended at the ring timeout.
    #[serde(default)]
    pub timed_out: bool,
    /// Every branch the dial rang, each with its outcome. Empty from a server
    /// that predates branch reporting.
    #[serde(default)]
    pub branches: Vec<DialBranchOutcome>,
}

/// The `payload` of a [`SipEvent::PeerReplaced`] event: a leg replacement
/// completed.
///
/// The target answered, was promoted into the surviving pair, and the leg it
/// replaced was released. The `replace_peer` reply reported only that the
/// INVITE had left the box — this is when the call actually changed shape, so
/// it is what a controller tracking who is on the call should act on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerReplacedPayload {
    /// The SIP `Call-ID` of the leg that took the replaced party's place.
    #[serde(default)]
    pub target_sip_call_id: String,
    /// Whether the replaced leg was actually BYE'd. `false` when it had already
    /// hung up while the target was still ringing — the replacement completed
    /// regardless, there was simply nothing left to release.
    #[serde(default)]
    pub replaced_leg_released: bool,
    /// `"refer"` when a remote party asked for this (an inbound REFER siphon
    /// terminated), `"siphon"` when a script or a controller decided, and
    /// `"adopt"` when [`SipVerb::AdoptPeer`] moved a party over from another
    /// call (`replaced_leg_released` is `false` then: the referrer's dialog is
    /// parked until it BYEs it itself).
    #[serde(default)]
    pub origin: String,
    /// For `origin` `"adopt"`: the call the party came from, and its channel
    /// once it has one. `None` for every other origin.
    #[serde(default)]
    pub from: Option<AdoptedFrom>,
    /// The WebSocket streams (`"bridge"`, `"tee"`, `"split"`, as
    /// `stream_start` names their modes) attached to the engine call siphon
    /// released with the replaced leg and asked the engine to delete. An end
    /// event follows for each one that had not already ended; none needs a
    /// `stream_stop`. Empty when no such engine call was deleted, and from an
    /// older siphon that does not send it.
    #[serde(default)]
    pub streams_ended: Vec<String>,
}

/// Where the party of a `PeerReplaced` with `origin` `"adopt"` came from: the
/// consultation call, which the application now hangs up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdoptedFrom {
    /// The consultation call.
    pub call_actor_id: String,
    /// The channel controlling it, when one does.
    #[serde(default)]
    pub channel: Option<String>,
}

/// The `payload` of a [`SipEvent::ReplaceFailed`] event: a leg replacement did
/// not happen.
///
/// Branch on `call_kept`: normally the original call is intact and still has
/// both its parties, so the right response is to leave it alone or try another
/// target. It is `false` only when the leg being replaced had already hung up,
/// which leaves the survivor with nobody and the call released.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplaceFailedPayload {
    /// The SIP status the target refused with, or `408` when it never answered
    /// at all and the replacement timed out.
    #[serde(default)]
    pub status: u16,
    /// Whether the original call survives.
    #[serde(default)]
    pub call_kept: bool,
    /// `"refer"`, `"siphon"` or `"adopt"`, as on [`PeerReplacedPayload`].
    #[serde(default)]
    pub origin: String,
}

/// Payload of [`SipEvent::PlayFinished`] — a playback ended.
///
/// `completed` is the field to branch on: a stop, a supersede and an error all
/// end a playback without the prompt having been heard in full, and the accept's
/// estimated duration says nothing about which happened.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PlayFinishedPayload {
    /// The leg the prompt was playing toward.
    #[serde(default)]
    pub from_tag: String,
    /// Peer tag, for a playback scoped to one peer of a bridge.
    #[serde(default)]
    pub to_tag: Option<String>,
    /// Correlates with the `play` accept and the `PlayStarted` event.
    #[serde(default)]
    pub play_id: u64,
    /// `completed`, `stopped`, `superseded` or `error`.
    #[serde(default)]
    pub reason: String,
    /// Whether the prompt drained naturally — the only reason it was heard in
    /// full.
    #[serde(default)]
    pub completed: bool,
    /// Actual played duration in milliseconds, when the engine tracked it.
    #[serde(default)]
    pub played_ms: Option<u64>,
}

/// Payload of [`SipEvent::RecordingSourceRemoved`]: a source came off a
/// recording that goes on.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RecordingSourceRemovedPayload {
    /// The recording the source was summed into.
    #[serde(default)]
    pub recording_id: String,
    /// The channel `record_add_source` named as the source.
    #[serde(default)]
    pub source_channel: Option<String>,
    /// `requested` (`record_remove_source`), `source_ended` (the source's call
    /// ended), `source_released` (its media moved where the recording cannot
    /// follow: a bridge, a takeover, a conference seat), or `unknown`.
    #[serde(default)]
    pub reason: String,
}

/// Payload of [`SipEvent::WsTeeStarted`] — the negotiated wire shape, so a
/// consumer can decode the binary frames without guessing.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WsTeeStartedPayload {
    /// The teed leg's from-tag.
    #[serde(default)]
    pub from_tag: String,
    /// Correlator between this event and the `start` frame on the socket,
    /// and the tee's name: the `stream_id` it was started with, or
    /// `tee-<call_id>` for the call's default tee.
    #[serde(default)]
    pub stream_id: String,
    /// The URI the engine dialled.
    #[serde(default)]
    pub ws_uri: String,
    /// `both`, `caller` or `callee`.
    #[serde(default)]
    pub direction: String,
    /// 1 = mono/mixed, 2 = caller/callee interleaved.
    #[serde(default)]
    pub channels: u8,
    /// Wire sample rate in Hz (L16, little-endian).
    #[serde(default)]
    pub sample_rate: u32,
}

/// Payload of [`SipEvent::WsTeeEnded`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WsTeeEndedPayload {
    #[serde(default)]
    pub from_tag: String,
    /// The stream id from the matching `WsTeeStarted`: which of the call's
    /// tees ended.
    #[serde(default)]
    pub stream_id: String,
    /// `detached`, `server_closed`, `server_stopped`, `call_ended` or
    /// `transport_error`.
    #[serde(default)]
    pub reason: String,
    /// Whether the tee ended for a reason the app did not ask for. `detached`
    /// and `call_ended` (an ordinary hang-up) are the orderly ends; anything
    /// else means audio stopped reaching the consumer while the call was still
    /// up.
    #[serde(default)]
    pub unexpected: bool,
    /// Wire frames handed to the transport over the tee's lifetime.
    #[serde(default)]
    pub frames_sent: Option<u64>,
    /// Frames dropped because the consumer stalled. Non-zero means the
    /// consumer could not keep up; the call itself was never affected.
    #[serde(default)]
    pub frames_dropped: Option<u64>,
}

/// Payload of [`SipEvent::MediaSummary`].
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct MediaSummaryPayload {
    /// Why the engine ended the session: `delete` or `media_timeout`.
    #[serde(default)]
    pub reason: String,
    /// How long the session lived, in milliseconds (about one-second grain).
    #[serde(default)]
    pub duration_ms: u64,
    /// One entry per party, matched on `tag`; iterate rather than index.
    #[serde(default)]
    pub legs: Vec<MediaLegSummary>,
}

/// One party's figures in a [`MediaSummaryPayload`]. The quality fields are
/// `None` when the engine did not measure them (an in-kernel relay, or a leg
/// that never received media), which is not the same as perfect.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct MediaLegSummary {
    /// The leg's tag: the offerer's From-tag or the answerer's To-tag.
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub codec: Option<String>,
    #[serde(default)]
    pub packets_in: u64,
    #[serde(default)]
    pub bytes_in: u64,
    #[serde(default)]
    pub packets_out: u64,
    #[serde(default)]
    pub bytes_out: u64,
    /// Dropped on the engine's side of the leg, not network loss.
    #[serde(default)]
    pub packets_dropped: u64,
    #[serde(default)]
    pub ssrc: Option<u32>,
    /// RFC 3550 cumulative network loss on the inbound stream.
    #[serde(default)]
    pub packets_lost: Option<u32>,
    #[serde(default)]
    pub loss_percent: Option<f64>,
    #[serde(default)]
    pub jitter_ms: Option<f64>,
    #[serde(default)]
    pub rtt_ms: Option<f64>,
    /// ITU-T G.107 MOS across the session.
    #[serde(default)]
    pub mos_average: Option<f64>,
    #[serde(default)]
    pub mos_min: Option<f64>,
    #[serde(default)]
    pub mos_max: Option<f64>,
    /// `full` or `loss+jitter`: how the MOS was derived.
    #[serde(default)]
    pub mos_basis: Option<String>,
    /// RFC 4103 real-time text counters, when a text stream was observed.
    #[serde(default)]
    pub text: Option<serde_json::Value>,
    #[serde(default)]
    pub local_address: Option<String>,
    #[serde(default)]
    pub remote_address: Option<String>,
    #[serde(default)]
    pub egress_ssrc: Option<u32>,
    #[serde(default)]
    pub payload_type: Option<u8>,
    /// When this party's first packet reached the engine, as Unix
    /// milliseconds. `None` for a leg that never carried media, which is not
    /// the same as one that carried silence.
    #[serde(default)]
    pub media_started_at_unix_ms: Option<u64>,
}

/// Payload of [`SipEvent::MediaStarted`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MediaStartedPayload {
    /// `near` (the leg facing the offerer, `from_tag`) or `far` (the leg facing
    /// the answerer, `to_tag`). Names the engine leg, not a party: before an
    /// answer the far leg carries the callee's early media.
    #[serde(default)]
    pub leg: String,
    /// The engine session's offerer tag, whichever leg this is about.
    #[serde(default)]
    pub from_tag: String,
    /// The engine session's answerer tag, once there is one.
    #[serde(default)]
    pub to_tag: Option<String>,
    /// Where the first packet came from (`ip:port`), when the engine latched
    /// one.
    #[serde(default)]
    pub source: Option<String>,
    /// The address the SDP signalled for this leg (`ip:port`).
    #[serde(default)]
    pub signalled: Option<String>,
    /// Whether `source` differs from `signalled`: a NAT between the party and
    /// the engine. `None` unless both were reported.
    #[serde(default)]
    pub nat_rewritten: Option<bool>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sip_verb_wire_tokens() {
        assert_eq!(SipVerb::Originate.as_str(), "originate");
        assert_eq!(SipVerb::Answer.as_str(), "answer");
        assert_eq!(SipVerb::Route.as_str(), "route");
        assert_eq!(SipVerb::SetHeader.as_str(), "set_header");
        assert_eq!(SipVerb::GetHeader.to_string(), "get_header");
        // The media / header / REFER verbs that shipped server-side.
        assert_eq!(SipVerb::RemoveHeader.as_str(), "remove_header");
        assert_eq!(SipVerb::AcceptRefer.as_str(), "accept_refer");
        assert_eq!(SipVerb::RejectRefer.as_str(), "reject_refer");
        assert_eq!(SipVerb::CompleteRefer.as_str(), "complete_refer");
        assert_eq!(SipVerb::Ring.as_str(), "ring");
        assert_eq!(SipVerb::Progress.as_str(), "progress");
        assert_eq!(SipVerb::Bridge.as_str(), "bridge");
        assert_eq!(SipVerb::Unbridge.to_string(), "unbridge");
        assert_eq!(SipVerb::ReplacePeer.as_str(), "replace_peer");
        assert_eq!(SipVerb::AdoptPeer.as_str(), "adopt_peer");
        assert_eq!(SipVerb::Play.as_str(), "play");
        assert_eq!(SipVerb::Stop.as_str(), "stop");
        assert_eq!(SipVerb::Dtmf.as_str(), "dtmf");
        assert_eq!(SipVerb::Hold.as_str(), "hold");
        assert_eq!(SipVerb::Unhold.as_str(), "unhold");
        assert_eq!(SipVerb::StreamStart.as_str(), "stream_start");
        assert_eq!(SipVerb::StreamStop.to_string(), "stream_stop");
        // Channel-addressed, unlike the module-level `originate`: `dial` rings
        // B-legs of a call this app already holds.
        assert_eq!(SipVerb::Dial.as_str(), "dial");
        assert_eq!(SipVerb::RecordStart.as_str(), "record_start");
        assert_eq!(SipVerb::RecordStop.to_string(), "record_stop");
        assert_eq!(SipVerb::RecordAddSource.as_str(), "record_add_source");
        assert_eq!(
            SipVerb::RecordRemoveSource.to_string(),
            "record_remove_source"
        );
        assert_eq!(SipVerb::FaxReceive.as_str(), "fax_receive");
        assert_eq!(SipVerb::FaxSend.as_str(), "fax_send");
        assert_eq!(SipVerb::FaxStop.to_string(), "fax_stop");
        // The silent teardown, distinct from `reject` and `hangup` — both of
        // those put a final response on the wire.
        assert_eq!(SipVerb::Accept.as_str(), "accept");
        assert_eq!(SipVerb::Reject.as_str(), "reject");
        assert_eq!(SipVerb::Hangup.as_str(), "hangup");
        assert_eq!(SipVerb::Drop.to_string(), "drop");
        assert_eq!(SipVerb::CancelDial.as_str(), "cancel_dial");
    }

    #[test]
    fn sip_event_round_trip_known_and_unknown() {
        assert_eq!(SipEvent::from("StasisStart"), SipEvent::StasisStart);
        assert_eq!(
            SipEvent::from("ChannelHangupRequest"),
            SipEvent::ChannelHangupRequest
        );
        assert_eq!(
            SipEvent::from("ChannelDtmfReceived"),
            SipEvent::ChannelDtmfReceived
        );
        assert_eq!(
            SipEvent::from("TransferRequested"),
            SipEvent::TransferRequested
        );
        for name in ["TransferProgress", "TransferCompleted", "TransferFailed"] {
            let parsed = SipEvent::from(name);
            assert_eq!(parsed.as_str(), name);
            assert_eq!(
                serde_json::to_string(&parsed).unwrap(),
                format!("\"{name}\"")
            );
        }
        assert_eq!(
            SipEvent::from("TransferProgress"),
            SipEvent::TransferProgress
        );
        assert_eq!(
            SipEvent::from("TransferCompleted"),
            SipEvent::TransferCompleted
        );
        assert_eq!(SipEvent::from("TransferFailed"), SipEvent::TransferFailed);
        for name in ["ChannelBridged", "BridgeFailed", "ChannelUnbridged"] {
            let parsed = SipEvent::from(name);
            assert_eq!(parsed.as_str(), name);
            assert_eq!(
                serde_json::to_string(&parsed).unwrap(),
                format!("\"{name}\"")
            );
        }
        assert_eq!(SipEvent::from("ChannelBridged"), SipEvent::ChannelBridged);
        assert_eq!(SipEvent::from("BridgeFailed"), SipEvent::BridgeFailed);
        assert_eq!(
            SipEvent::from("ChannelUnbridged"),
            SipEvent::ChannelUnbridged
        );
        assert_eq!(
            SipEvent::from("SomethingNew"),
            SipEvent::Other("SomethingNew".to_string())
        );
        let json = serde_json::to_string(&SipEvent::StasisEnd).unwrap();
        assert_eq!(json, "\"StasisEnd\"");
        assert_eq!(
            serde_json::to_string(&SipEvent::ChannelDtmfReceived).unwrap(),
            "\"ChannelDtmfReceived\""
        );
        let parsed: SipEvent = serde_json::from_str("\"NovelEvent\"").unwrap();
        assert_eq!(parsed, SipEvent::Other("NovelEvent".to_string()));
    }

    #[test]
    fn play_started_round_trips_and_carries_the_correlation_handle() {
        assert_eq!(SipEvent::from("PlayStarted"), SipEvent::PlayStarted);
        assert_eq!(SipEvent::PlayStarted.as_str(), "PlayStarted");
        assert_eq!(
            serde_json::to_string(&SipEvent::PlayStarted).unwrap(),
            "\"PlayStarted\""
        );

        let parsed: PlayStartedPayload = serde_json::from_value(serde_json::json!({
            "source": "file", "play_id": 7, "duration_ms": 1500
        }))
        .unwrap();
        assert_eq!(parsed.source, "file");
        assert_eq!(parsed.play_id, Some(7));
        assert_eq!(parsed.duration_ms, Some(1500));

        // A backend that assigns no handle, and a fetched source whose length is
        // not known at accept time, both omit the field entirely — the payload
        // must parse rather than fail, and must not invent a zero.
        let sparse: PlayStartedPayload =
            serde_json::from_value(serde_json::json!({ "source": "url" })).unwrap();
        assert_eq!(sparse.play_id, None);
        assert_eq!(sparse.duration_ms, None);
    }

    #[test]
    fn channel_dtmf_payload_parses() {
        // Byte-identical to the server's ChannelDtmfReceived payload.
        let value = serde_json::json!({
            "digit": "5", "duration_ms": 100, "volume": -8, "from_tag": "alice-tag"
        });
        let parsed: ChannelDtmfPayload = serde_json::from_value(value).unwrap();
        assert_eq!(parsed.digit, "5");
        assert_eq!(parsed.duration_ms, 100);
        assert_eq!(parsed.volume, -8);
        assert_eq!(parsed.from_tag, "alice-tag");
    }

    #[test]
    fn transfer_outcome_payload_parses_every_server_shape() {
        // Byte-identical to the server's TransferProgress / TransferCompleted /
        // TransferFailed payloads.
        let challenged: TransferOutcomePayload = serde_json::from_value(serde_json::json!({
            "stage": "challenged",
            "refer_to": "sip:carol@example.net",
            "code": 407,
            "reason": "Proxy Authentication Required",
            "attempt": 1,
        }))
        .unwrap();
        assert_eq!(challenged.stage, TransferStage::Challenged);
        assert_eq!(challenged.code, Some(407));
        assert_eq!(challenged.attempt, Some(1));

        // The NOTIFY-driven stages carry no attempt and no Refer-To.
        let completed: TransferOutcomePayload = serde_json::from_value(serde_json::json!({
            "stage": "transferred",
            "refer_to": null,
            "code": 200,
            "reason": "OK",
            "attempt": null,
        }))
        .unwrap();
        assert_eq!(completed.stage, TransferStage::Transferred);
        assert_eq!(completed.attempt, None);
        assert_eq!(completed.refer_to, None);

        // Terminal with nothing else known at all.
        let ended: TransferOutcomePayload =
            serde_json::from_value(serde_json::json!({ "stage": "call_ended" })).unwrap();
        assert_eq!(ended.stage, TransferStage::CallEnded);
        assert_eq!(ended.code, None);
    }

    #[test]
    fn transfer_stage_round_trips_known_and_unknown() {
        for (token, stage) in [
            ("accepted", TransferStage::Accepted),
            ("challenged", TransferStage::Challenged),
            ("notify", TransferStage::Notify),
            ("transferred", TransferStage::Transferred),
            ("refused", TransferStage::Refused),
            ("rejected", TransferStage::Rejected),
            ("unauthorized", TransferStage::Unauthorized),
            ("no_outcome", TransferStage::NoOutcome),
            ("call_ended", TransferStage::CallEnded),
        ] {
            assert_eq!(TransferStage::from(token), stage);
            assert_eq!(stage.as_str(), token);
            assert_eq!(stage.to_string(), token);
            assert_eq!(
                serde_json::to_string(&stage).unwrap(),
                format!("\"{token}\"")
            );
        }
        // A stage a newer server invents must not break decoding.
        let novel: TransferStage = serde_json::from_str("\"something_new\"").unwrap();
        assert_eq!(novel, TransferStage::Other("something_new".to_string()));
    }

    #[test]
    fn transfer_requested_payload_parses_with_and_without_replaces() {
        // Blind transfer: replaces + from_tag null.
        let blind = serde_json::json!({
            "refer_to": "sip:carol@example.com", "replaces": null, "from_tag": null
        });
        let parsed: TransferRequestedPayload = serde_json::from_value(blind).unwrap();
        assert_eq!(parsed.refer_to, "sip:carol@example.com");
        assert!(parsed.replaces.is_none());
        assert!(parsed.from_tag.is_none());
        // A server that predates the referrer fields still parses.
        assert!(parsed.referrer_leg.is_none());
        assert!(parsed.referrer_sip_call_id.is_none());

        // The callee of a controlled call refers: the leg and its own dialog.
        let from_callee = serde_json::json!({
            "refer_to": "sip:carol@example.com",
            "replaces": null,
            "from_tag": "callee-tag",
            "referrer_leg": "b",
            "referrer_sip_call_id": "leg-1@siphon"
        });
        let parsed: TransferRequestedPayload = serde_json::from_value(from_callee).unwrap();
        assert_eq!(parsed.referrer_leg.as_deref(), Some("b"));
        assert_eq!(parsed.referrer_sip_call_id.as_deref(), Some("leg-1@siphon"));

        // Attended transfer: an embedded Replaces triple + a referrer from_tag.
        let attended = serde_json::json!({
            "refer_to": "sip:dave@example.com",
            "replaces": { "call_id": "abc", "from_tag": "ft", "to_tag": "tt", "early_only": true },
            "from_tag": "referrer-tag"
        });
        let parsed: TransferRequestedPayload = serde_json::from_value(attended).unwrap();
        let replaces = parsed.replaces.expect("replaces present");
        assert_eq!(replaces.call_id, "abc");
        assert!(replaces.early_only);
        assert!(
            replaces.local.is_none(),
            "not hosted here, or an older server"
        );

        // The same, naming a dialog the server hosts.
        let hosted = serde_json::json!({
            "refer_to": "sip:dave@example.com",
            "replaces": {
                "call_id": "abc", "from_tag": "ft", "to_tag": "tt", "early_only": false,
                "local": { "call_actor_id": "call-2", "channel": "ch2", "leg": "a",
                           "bridged_with": "ch3",
                           "peer": { "leg": "b", "sip_call_id": "peer-cid",
                                     "leg_id": "leg-9", "channel": null } }
            }
        });
        let hosted: TransferRequestedPayload = serde_json::from_value(hosted).unwrap();
        let local = hosted
            .replaces
            .and_then(|replaces| replaces.local)
            .expect("the hosted dialog");
        assert_eq!(local.call_actor_id, "call-2");
        assert_eq!(local.channel.as_deref(), Some("ch2"));
        assert_eq!(local.leg, "a");
        assert_eq!(local.bridged_with.as_deref(), Some("ch3"));
        let peer = local.peer.expect("the surviving party");
        assert_eq!(peer.leg, "b");
        assert_eq!(peer.sip_call_id, "peer-cid");
        assert_eq!(peer.leg_id, "leg-9");
        assert_eq!(peer.channel, None, "a dialled leg has no channel");
        assert_eq!(parsed.from_tag.as_deref(), Some("referrer-tag"));

        // An older server names no peer, and a fork loser has none.
        let older = serde_json::json!({
            "call_actor_id": "call-2", "leg": "a", "bridged_with": null
        });
        let older: HostedDialog = serde_json::from_value(older).unwrap();
        assert!(older.peer.is_none());
    }

    #[test]
    fn a_play_repeat_is_a_count_or_inf_on_the_wire() {
        assert_eq!(
            serde_json::json!(PlayRepeat::Times(2)),
            serde_json::json!(2)
        );
        assert_eq!(serde_json::json!(PlayRepeat::from(0)), serde_json::json!(0));
        assert_eq!(
            serde_json::json!(PlayRepeat::Forever),
            serde_json::json!("inf")
        );
    }

    #[test]
    fn peer_hangup_policy_round_trips_and_refuses_an_unknown_token() {
        for (token, policy) in [
            ("hangup", PeerHangupPolicy::Hangup),
            ("hold", PeerHangupPolicy::Hold),
        ] {
            assert_eq!(PeerHangupPolicy::parse(token), Some(policy));
            assert_eq!(policy.as_str(), token);
            assert_eq!(policy.to_string(), token);
            assert_eq!(
                serde_json::to_string(&policy).unwrap(),
                format!("\"{token}\"")
            );
        }
        // Never a silent default — the server refuses the same token.
        assert_eq!(PeerHangupPolicy::parse("park"), None);
        // Omitting the argument is what selects the default.
        assert_eq!(PeerHangupPolicy::default(), PeerHangupPolicy::Hangup);
    }

    #[test]
    fn bridge_role_and_stage_round_trip_known_and_unknown() {
        for (token, role) in [("anchor", BridgeRole::Anchor), ("peer", BridgeRole::Peer)] {
            assert_eq!(BridgeRole::from(token), role);
            assert_eq!(role.as_str(), token);
            assert_eq!(role.to_string(), token);
            assert_eq!(
                serde_json::to_string(&role).unwrap(),
                format!("\"{token}\"")
            );
        }
        let novel: BridgeRole = serde_json::from_str("\"observer\"").unwrap();
        assert_eq!(novel, BridgeRole::Other("observer".to_string()));

        for (token, stage) in [
            ("offering_peer", BridgeStage::OfferingPeer),
            ("offering_anchor", BridgeStage::OfferingAnchor),
        ] {
            assert_eq!(BridgeStage::from(token), stage);
            assert_eq!(stage.as_str(), token);
            assert_eq!(stage.to_string(), token);
            assert_eq!(
                serde_json::to_string(&stage).unwrap(),
                format!("\"{token}\"")
            );
        }
        let novel: BridgeStage = serde_json::from_str("\"something_new\"").unwrap();
        assert_eq!(novel, BridgeStage::Other("something_new".to_string()));
    }

    #[test]
    fn bridge_payloads_parse_every_server_shape() {
        // ChannelBridged is pushed on both channels; each copy names the other
        // leg and says which side this one is.
        let anchor: ChannelBridgedPayload = serde_json::from_value(serde_json::json!({
            "peer_call_id": "call-b",
            "peer_sip_call_id": "b@host",
            "role": "anchor",
            "anchored": true,
        }))
        .unwrap();
        assert_eq!(anchor.peer_call_id, "call-b");
        assert_eq!(anchor.role, BridgeRole::Anchor);
        assert!(anchor.anchored);

        let peer: ChannelBridgedPayload = serde_json::from_value(serde_json::json!({
            "peer_call_id": "call-a",
            "peer_sip_call_id": "a@host",
            "role": "peer",
            "anchored": false,
        }))
        .unwrap();
        assert_eq!(peer.role, BridgeRole::Peer);
        assert!(!peer.anchored);

        // The peer refused the anchor's media: the anchor was never touched.
        let failed: BridgeFailedPayload = serde_json::from_value(serde_json::json!({
            "stage": "offering_peer",
            "code": 488,
            "peer_sip_call_id": "b@host",
        }))
        .unwrap();
        assert_eq!(failed.stage, BridgeStage::OfferingPeer);
        assert_eq!(failed.code, Some(488));
        assert_eq!(failed.peer_sip_call_id.as_deref(), Some("b@host"));

        let glare: BridgeFailedPayload =
            serde_json::from_value(serde_json::json!({ "stage": "offering_anchor" })).unwrap();
        assert_eq!(glare.stage, BridgeStage::OfferingAnchor);
        assert_eq!(glare.code, None);

        let unbridged: ChannelUnbridgedPayload = serde_json::from_value(serde_json::json!({
            "peer_call_id": "call-b",
            "peer_sip_call_id": "b@host",
            "reason": "supervisor took over",
        }))
        .unwrap();
        assert_eq!(unbridged.peer_call_id, "call-b");
        assert_eq!(unbridged.reason, "supervisor took over");
    }

    #[test]
    fn dial_events_round_trip_as_typed_variants() {
        for (wire, expected) in [
            ("DialBranch", SipEvent::DialBranch),
            ("DialBranchFailed", SipEvent::DialBranchFailed),
            ("DialAnswered", SipEvent::DialAnswered),
            ("DialFailed", SipEvent::DialFailed),
        ] {
            let parsed = SipEvent::from(wire);
            assert_eq!(parsed, expected);
            assert_eq!(parsed.as_str(), wire);
            assert_eq!(
                serde_json::to_string(&parsed).unwrap(),
                format!("\"{wire}\"")
            );
        }
    }

    #[test]
    fn dial_payloads_parse_every_server_shape() {
        let branch: DialBranchPayload = serde_json::from_value(serde_json::json!({
            "leg_id": "leg-1",
            "leg_sip_call_id": "b1@host",
            "target": "sip:204@example.com",
        }))
        .unwrap();
        assert_eq!(branch.leg_id, "leg-1");
        assert_eq!(branch.leg_sip_call_id, "b1@host");
        assert_eq!(branch.target, "sip:204@example.com");

        let busy: DialBranchOutcome = serde_json::from_value(serde_json::json!({
            "leg_id": "leg-1",
            "leg_sip_call_id": "b1@host",
            "target": "sip:204@example.com",
            "code": 486,
            "reason": "Busy Here",
            "cause": "rejected",
        }))
        .unwrap();
        assert_eq!(busy.code, 486);
        assert_eq!(busy.cause, DialBranchCause::Rejected);

        let answered: DialAnsweredPayload = serde_json::from_value(serde_json::json!({
            "leg_id": "leg-2",
            "leg_sip_call_id": "b2@host",
            "target": "sip:205@example.com",
            "code": 200,
        }))
        .unwrap();
        assert_eq!(answered.leg_sip_call_id, "b2@host");
        assert_eq!(answered.code, 200);

        let failed: DialFailedPayload = serde_json::from_value(serde_json::json!({
            "code": 408,
            "reason": "Request Timeout",
            "timed_out": true,
            "branches": [
                {"leg_id": "leg-1", "leg_sip_call_id": "b1@host", "target": "sip:204@example.com",
                 "code": 408, "reason": "Request Timeout", "cause": "timeout"},
                {"leg_id": "leg-2", "leg_sip_call_id": "b2@host", "target": "sip:205@example.com",
                 "code": 487, "reason": "Request Terminated", "cause": "cancelled"},
            ],
        }))
        .unwrap();
        assert!(failed.timed_out);
        assert_eq!(failed.branches.len(), 2);
        assert_eq!(failed.branches[1].cause, DialBranchCause::Cancelled);

        // A server that predates branch reporting sends no list.
        let older: DialFailedPayload = serde_json::from_value(serde_json::json!({
            "code": 486, "reason": "Busy Here", "timed_out": false,
        }))
        .unwrap();
        assert!(older.branches.is_empty());

        for token in [
            "rejected",
            "unauthorized",
            "timeout",
            "cancelled",
            "unsent",
            "bridge_failed",
        ] {
            assert_eq!(DialBranchCause::from(token).as_str(), token);
        }
        assert_eq!(
            DialBranchCause::from("something_new"),
            DialBranchCause::Other("something_new".to_string())
        );
    }

    #[test]
    fn dialog_state_changed_round_trips_and_parses() {
        let parsed = SipEvent::from("DialogStateChanged");
        assert_eq!(parsed, SipEvent::DialogStateChanged);
        assert_eq!(parsed.as_str(), "DialogStateChanged");

        let payload: DialogStateChangedPayload = serde_json::from_value(serde_json::json!({
            "aor": "sip:201@example.com",
            "state": "early",
            "direction": "recipient",
            "leg_id": "leg-1",
            "call_id": "b1@host",
            "local_tag": "phone-tag",
            "remote_tag": "server-tag",
            "remote_identity": {"uri": "sip:15550100042@example.com", "display_name": "Front Desk"},
        }))
        .unwrap();
        assert_eq!(payload.aor, "sip:201@example.com");
        assert_eq!(payload.state, DialogState::Early);
        assert_eq!(payload.direction, DialogDirection::Recipient);
        assert_eq!(payload.local_tag.as_deref(), Some("phone-tag"));
        assert_eq!(
            payload.remote_identity.display_name.as_deref(),
            Some("Front Desk")
        );

        // Tags are null until known.
        let trying: DialogStateChangedPayload = serde_json::from_value(serde_json::json!({
            "aor": "sip:202@example.com",
            "state": "trying",
            "direction": "initiator",
            "leg_id": "leg-2",
            "call_id": "a1@host",
            "local_tag": "phone-tag",
            "remote_tag": null,
            "remote_identity": {"uri": "sip:15550100077@example.com", "display_name": null},
        }))
        .unwrap();
        assert!(trying.remote_tag.is_none());
        assert_eq!(trying.direction, DialogDirection::Initiator);

        for token in ["trying", "proceeding", "early", "confirmed", "terminated"] {
            assert_eq!(DialogState::from(token).as_str(), token);
        }
        assert_eq!(
            DialogState::from("something_new"),
            DialogState::Other("something_new".to_string())
        );
        assert_eq!(
            DialogDirection::from("sideways"),
            DialogDirection::Other("sideways".to_string())
        );
    }

    /// A branch dialled for a registered AoR names it; one dialled at a raw URI,
    /// or reported by an older server, has none and serialises without it.
    #[test]
    fn dial_branch_payloads_carry_the_aor_when_there_is_one() {
        let named: DialAnsweredPayload = serde_json::from_value(serde_json::json!({
            "leg_id": "leg-2",
            "leg_sip_call_id": "b2@host",
            "target": "sip:202@198.51.100.22:5060",
            "aor": "sip:202@example.com",
            "code": 200,
        }))
        .unwrap();
        assert_eq!(named.aor.as_deref(), Some("sip:202@example.com"));

        let raw: DialBranchPayload = serde_json::from_value(serde_json::json!({
            "leg_id": "leg-1",
            "leg_sip_call_id": "b1@host",
            "target": "sip:15550100077@198.51.100.7",
        }))
        .unwrap();
        assert!(raw.aor.is_none());
        assert!(serde_json::to_value(&raw).unwrap().get("aor").is_none());

        let outcome: DialBranchOutcome = serde_json::from_value(serde_json::json!({
            "leg_id": "leg-3", "leg_sip_call_id": "b3@host", "target": "sip:203@198.51.100.23",
            "aor": "sip:203@example.com", "code": 487, "reason": "Request Terminated",
            "cause": "cancelled",
        }))
        .unwrap();
        assert_eq!(outcome.aor.as_deref(), Some("sip:203@example.com"));
    }

    /// Every stream event name must survive the wire round trip as a typed
    /// variant rather than falling into `Other`. The bridge pair shipped with
    /// the verbs but was never added here, so an app matching on
    /// `SipEvent::WsBridgeEnded` silently never fired.
    #[test]
    fn stream_lifecycle_events_round_trip_as_typed_variants() {
        for (wire, expected) in [
            ("PlayFinished", SipEvent::PlayFinished),
            ("RecordingSourceRemoved", SipEvent::RecordingSourceRemoved),
            ("FaxDetected", SipEvent::FaxDetected),
            ("FaxTransportChanged", SipEvent::FaxTransportChanged),
            ("FaxPage", SipEvent::FaxPage),
            ("FaxCompleted", SipEvent::FaxCompleted),
            ("FaxFailed", SipEvent::FaxFailed),
            ("WsTeeStarted", SipEvent::WsTeeStarted),
            ("WsTeeEnded", SipEvent::WsTeeEnded),
            ("WsBridgeStarted", SipEvent::WsBridgeStarted),
            ("WsBridgeEnded", SipEvent::WsBridgeEnded),
            ("WsSplitStarted", SipEvent::WsSplitStarted),
            ("WsSplitEnded", SipEvent::WsSplitEnded),
            ("MediaSummary", SipEvent::MediaSummary),
            ("MediaStarted", SipEvent::MediaStarted),
        ] {
            let parsed = SipEvent::from(wire);
            assert_eq!(parsed, expected, "{wire} must parse to its own variant");
            assert_eq!(
                parsed.as_str(),
                wire,
                "{wire} must serialise back unchanged"
            );
            assert!(
                !matches!(parsed, SipEvent::Other(_)),
                "{wire} fell through to Other"
            );
        }
    }

    #[test]
    fn recording_source_removed_payload_reads_the_source_and_why() {
        let payload: RecordingSourceRemovedPayload = serde_json::from_value(serde_json::json!({
            "recording_id": "rec-4", "source_channel": "consult", "reason": "source_released"
        }))
        .unwrap();
        assert_eq!(payload.recording_id, "rec-4");
        assert_eq!(payload.source_channel.as_deref(), Some("consult"));
        assert_eq!(payload.reason, "source_released");
    }

    /// A leg behind a NAT reports both addresses and says they differ; a bare
    /// report leaves every optional field `None`, not empty.
    #[test]
    fn media_started_payload_reads_the_leg_and_the_nat() {
        let behind_nat: MediaStartedPayload = serde_json::from_value(serde_json::json!({
            "leg": "far", "from_tag": "a", "to_tag": "b",
            "source": "203.0.113.7:40000", "signalled": "192.0.2.10:4000",
            "nat_rewritten": true
        }))
        .unwrap();
        assert_eq!(behind_nat.leg, "far");
        assert_eq!(behind_nat.to_tag.as_deref(), Some("b"));
        assert_eq!(behind_nat.nat_rewritten, Some(true));
        let bare: MediaStartedPayload =
            serde_json::from_value(serde_json::json!({ "leg": "near", "from_tag": "a" })).unwrap();
        assert_eq!(bare.source, None);
        assert_eq!(bare.nat_rewritten, None);
    }

    /// A counters-only leg omits what the engine did not measure; it must read
    /// as `None`, not as a perfect zero.
    #[test]
    fn media_summary_payload_keeps_unmeasured_quality_absent() {
        let summary: MediaSummaryPayload = serde_json::from_value(serde_json::json!({
            "reason": "media_timeout", "duration_ms": 42000,
            "legs": [
                {"tag": "a", "codec": "PCMU", "packets_in": 10, "bytes_in": 1600,
                 "packets_out": 9, "bytes_out": 1440, "packets_dropped": 1,
                 "mos_average": 4.25, "remote_address": "198.51.100.20:40000"},
                {"tag": "b", "packets_in": 9, "bytes_in": 1440, "packets_out": 10,
                 "bytes_out": 1600, "packets_dropped": 0}
            ]
        }))
        .unwrap();
        assert_eq!(summary.reason, "media_timeout");
        assert_eq!(summary.legs[0].mos_average, Some(4.25));
        assert_eq!(
            summary.legs[0].remote_address.as_deref(),
            Some("198.51.100.20:40000")
        );
        assert_eq!(summary.legs[1].mos_average, None);
        assert_eq!(summary.legs[1].codec, None);
    }

    /// The end payloads carry `unexpected` because `detached` and `call_ended`
    /// are the only orderly ends of either stream — an app that branches on nothing else
    /// still has to be able to see that one.
    #[test]
    fn stream_end_payloads_carry_the_unexpected_flag() {
        let tee: WsTeeEndedPayload = serde_json::from_value(serde_json::json!({
            "from_tag": "tag-a",
            "stream_id": "s-1",
            "reason": "server_closed",
            "unexpected": true,
            "frames_sent": 1200,
            "frames_dropped": 3
        }))
        .expect("tee end payload");
        assert!(tee.unexpected);
        assert_eq!(tee.frames_dropped, Some(3));

        let bridge: WsBridgeEndedPayload = serde_json::from_value(serde_json::json!({
            "from_tag": "tag-a",
            "stream_id": "s-2",
            "reason": "detached",
            "unexpected": false
        }))
        .expect("bridge end payload");
        assert!(!bridge.unexpected);
        assert_eq!(bridge.reason, "detached");
    }

    /// Both halves of the mapping, because an event whose name parses but does
    /// not render (or vice versa) is invisible until a controller misses one.
    #[test]
    fn replacement_events_round_trip() {
        for (event, name) in [
            (SipEvent::PeerReplaced, "PeerReplaced"),
            (SipEvent::ReplaceFailed, "ReplaceFailed"),
        ] {
            assert_eq!(event.as_str(), name);
            assert_eq!(SipEvent::from(name), event);
        }
        // An unknown name must still fall through to Other rather than being
        // silently mapped onto one of these.
        assert_eq!(
            SipEvent::from("PeerReplacedSomeday"),
            SipEvent::Other("PeerReplacedSomeday".to_string())
        );
    }

    /// The event a controller-mode transfer ends in when its report is late:
    /// the name maps both ways, and the payload parses as the server sends it,
    /// with and without a status reported to the referrer.
    #[test]
    fn transfer_timed_out_round_trips_and_parses_from_the_wire_shape() {
        assert_eq!(SipEvent::TransferTimedOut.as_str(), "TransferTimedOut");
        assert_eq!(
            SipEvent::from("TransferTimedOut"),
            SipEvent::TransferTimedOut
        );
        assert_eq!(
            serde_json::to_string(&SipEvent::TransferTimedOut).unwrap(),
            "\"TransferTimedOut\""
        );

        // Byte-identical to the server's payload.
        let timed_out: TransferTimedOutPayload = serde_json::from_value(serde_json::json!({
            "reason": "timeout",
            "code": 503,
            "referrer_leg": "a",
        }))
        .expect("TransferTimedOut payload");
        assert_eq!(timed_out.reason, "timeout");
        assert_eq!(timed_out.code, Some(503));
        assert_eq!(timed_out.referrer_leg.as_deref(), Some("a"));

        let unsent: TransferTimedOutPayload = serde_json::from_value(serde_json::json!({
            "reason": "timeout",
            "code": null,
            "referrer_leg": "b",
        }))
        .expect("TransferTimedOut payload with nothing reported");
        assert_eq!(unsent.code, None);

        let sparse: TransferTimedOutPayload =
            serde_json::from_value(serde_json::json!({})).expect("sparse payload");
        assert_eq!(sparse.reason, "");
        assert_eq!(sparse.referrer_leg, None);
    }

    #[test]
    fn replacement_payloads_parse_from_the_wire_shape() {
        let replaced: PeerReplacedPayload = serde_json::from_value(serde_json::json!({
            "target_sip_call_id": "target@host",
            "replaced_leg_released": true,
            "origin": "siphon",
        }))
        .expect("PeerReplaced payload");
        assert_eq!(replaced.target_sip_call_id, "target@host");
        assert!(replaced.replaced_leg_released);
        assert_eq!(replaced.origin, "siphon");

        let failed: ReplaceFailedPayload = serde_json::from_value(serde_json::json!({
            "status": 486,
            "call_kept": true,
            "origin": "refer",
        }))
        .expect("ReplaceFailed payload");
        assert_eq!(failed.status, 486);
        assert!(failed.call_kept);

        // An adoption names the call the party came from.
        let adopted: PeerReplacedPayload = serde_json::from_value(serde_json::json!({
            "target_sip_call_id": "colleague@host",
            "replaced_leg_released": false,
            "origin": "adopt",
            "from": { "call_actor_id": "call-9", "channel": "y" },
        }))
        .expect("PeerReplaced adopt payload");
        assert_eq!(adopted.origin, "adopt");
        let from = adopted.from.expect("where it came from");
        assert_eq!(from.call_actor_id, "call-9");
        assert_eq!(from.channel.as_deref(), Some("y"));
        assert!(replaced.from.is_none(), "no `from` unless it was adopted");
        assert!(
            replaced.streams_ended.is_empty(),
            "an older siphon sends no streams_ended"
        );
        let ended: PeerReplacedPayload = serde_json::from_value(serde_json::json!({
            "target_sip_call_id": "target@host",
            "replaced_leg_released": true,
            "origin": "refer",
            "streams_ended": ["split", "tee"],
        }))
        .expect("PeerReplaced with streams_ended");
        assert_eq!(ended.streams_ended, ["split", "tee"]);

        // Every field defaults, so an older siphon that omits one does not make
        // the whole event unreadable to a newer client.
        let sparse: ReplaceFailedPayload =
            serde_json::from_value(serde_json::json!({})).expect("sparse payload");
        assert_eq!(sparse.status, 0);
        assert!(!sparse.call_kept);
    }

    /// A bridge dial names the channel it minted for the bridged phone, says how
    /// it ended, and marks its ringback; a connecting dial's payloads, which
    /// carry none of that, still parse.
    #[test]
    fn bridge_dial_payloads_parse_from_the_wire_shape() {
        let answered: DialAnsweredPayload = serde_json::from_value(serde_json::json!({
            "leg_id": "leg-2", "leg_sip_call_id": "b2@host", "target": "sip:204@203.0.113.7",
            "aor": "sip:204@example.com", "code": 200, "channel": "dial-abc",
        }))
        .expect("DialAnswered payload");
        assert_eq!(answered.channel.as_deref(), Some("dial-abc"));

        let unowned: DialAnsweredPayload = serde_json::from_value(serde_json::json!({
            "leg_id": "leg-2", "code": 200, "channel": null,
        }))
        .expect("DialAnswered payload without an owner");
        assert!(unowned.channel.is_none());

        let failed: DialFailedPayload = serde_json::from_value(serde_json::json!({
            "code": 408, "reason": "Request Timeout", "cause": "ring timeout",
            "timed_out": true,
            "branches": [{
                "leg_id": "leg-1", "leg_sip_call_id": "b1@host", "target": "sip:204@203.0.113.7",
                "code": 480, "reason": "Temporarily Unavailable", "cause": "bridge_failed",
            }],
        }))
        .expect("DialFailed payload");
        assert_eq!(failed.cause.as_deref(), Some("ring timeout"));
        assert_eq!(failed.branches[0].cause, DialBranchCause::BridgeFailed);
        assert_eq!(DialBranchCause::BridgeFailed.as_str(), "bridge_failed");

        let connecting: DialFailedPayload =
            serde_json::from_value(serde_json::json!({ "code": 486 })).expect("older payload");
        assert!(connecting.cause.is_none());

        let ringback: PlayStartedPayload = serde_json::from_value(serde_json::json!({
            "source": "tone", "play_id": 7, "origin": "ringback",
        }))
        .expect("PlayStarted payload");
        assert_eq!(ringback.origin.as_deref(), Some("ringback"));
        let own: PlayStartedPayload =
            serde_json::from_value(serde_json::json!({ "source": "file" })).expect("own play");
        assert!(own.origin.is_none());
    }
}
