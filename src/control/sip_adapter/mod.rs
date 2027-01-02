//! The SIP control adapter — binds generic control verbs onto siphon's shipped
//! imperative B2BUA rail (`b2bua_answer_call` / `b2bua_progress_call` /
//! `b2bua_terminate_call` / `b2bua_refer_call`).
//!
//! Every verb is a **synchronous decision core over the call store** — it
//! performs the one bounded local action (send a SIP message / mark the store)
//! and returns "accepted" in microseconds. It **never** waits for the far end;
//! the callee's answer / ACK / BYE-200 arrive later as events. A command against
//! a dead/unknown call returns a typed `not_found`, never hangs.

use futures_util::future::BoxFuture;

use super::protocol::{ControlErrorCode, ControlResult};
use super::registry::ChannelRef;
use super::{AdapterCommand, AdapterSchema, ControlAdapter, ResolvedTarget, VerbSchema};

mod binding;
#[cfg(test)]
mod binding_tests;
mod bridge;
mod bridge_party;
mod call;
mod caller_contact;
mod credentials;
mod dial_bridge;
mod fax;
mod media;
#[cfg(test)]
pub(crate) use media::{recording_stream_start_on, recording_stream_stop_on};
mod media_flags;
#[cfg(test)]
mod media_flags_tests;
mod originate;
mod record_source;
mod routing;
mod session_modification;
mod split;
#[cfg(test)]
mod split_tests;
mod stream_metadata;
#[cfg(test)]
mod stream_metadata_tests;
mod tee_stream;
#[cfg(test)]
mod tee_stream_tests;
#[cfg(test)]
mod tests;
mod transfer;
#[cfg(test)]
mod transfer_route_tests;

use bridge::apply_bridge_verb;
use call::{answer, drop_call, get_header, hangup, reject, remove_header, ring, set_header};
use media::apply_media_verb;
/// The media-error mapping and the `play` argument gate, reachable from the
/// control plane's own tests: both are contract surface (which code a controller
/// gets, and which argument a refusal names), not media internals.
#[cfg(test)]
pub(in crate::control) use media::{media_error, play_blob_refusal};
use originate::originate;
#[cfg(test)]
pub(crate) use originate::staged;
use routing::{cancel_dial, dial, dial_concluded, route_unless_dialling, watch_dial_to_cancel};
use transfer::{
    accept_refer_command, adopt_peer, complete_refer, refer, reject_refer, replace_peer,
};

/// Run a synchronous verb on the Python executor rather than this tokio
/// worker.
///
/// These verbs act on the B2BUA rail, and the rail runs script hooks (a
/// teardown's `on_bye`, a refused route's `on_failure`), so they attach to the
/// interpreter. Attached on a tokio worker, every garbage collection's
/// stop-the-world parks the worker and whatever it was driving; once all of
/// them are parked nothing polls the reactor. Queued rather than shed: a
/// controller is owed an answer for every command.
async fn on_python_executor<F>(verb: F) -> ControlResult
where
    F: FnOnce() -> ControlResult + Send + 'static,
{
    match crate::script::py_executor::run_queued(verb).await {
        Ok(result) => result,
        Err(_) => ControlResult::error(
            ControlErrorCode::Unavailable,
            "the command did not complete: the script executor is shut down or the verb panicked"
                .to_string(),
        ),
    }
}

/// The SIP adapter (`module() == "sip"`).
#[derive(Debug, Default)]
pub struct SipControlAdapter;

impl SipControlAdapter {
    /// Construct the SIP adapter.
    pub fn new() -> Self {
        Self
    }
}

impl ControlAdapter for SipControlAdapter {
    fn module(&self) -> &str {
        "sip"
    }

    fn apply<'a>(&'a self, command: AdapterCommand) -> BoxFuture<'a, ControlResult> {
        // Media verbs bind to the async MediaBackend, so they run on the async
        // path; every other verb is a synchronous decision over the B2BUA rail.
        Box::pin(async move {
            if let Some(refusal) = hold_for_delayed_answer(&command).await {
                return refusal;
            }
            if command.verb == MODULE_VERB {
                // Module-level: it creates the channel rather than addressing one.
                on_python_executor(move || originate(command)).await
            } else if is_bridge_verb(&command.verb) {
                // Addresses two channels and confirms the media teardown with
                // the backend before it answers, so it runs on the async path.
                apply_bridge_verb(command).await
            } else if is_media_verb(&command.verb) {
                apply_media_verb(command).await
            } else if is_sip_verb(&command.verb) {
                // `cancel_dial` answers once the dial it ended has let go of
                // the caller; every other verb here answers at once.
                let cancelled_dial = watch_dial_to_cancel(&command);
                let result = on_python_executor(move || apply_sip(command)).await;
                dial_concluded(cancelled_dial, &result).await;
                result
            } else {
                // Refused at the door rather than by falling through into the
                // SIP table. A verb that reaches the wrong table is answered
                // `unsupported_verb` by accident, which reads exactly like this
                // and is how `record_start` shipped dispatching nowhere.
                ControlResult::error(
                    ControlErrorCode::UnsupportedVerb,
                    format!(
                        "sip adapter does not implement verb '{}' in this build",
                        command.verb
                    ),
                )
            }
        })
    }

    fn describe(&self) -> AdapterSchema {
        AdapterSchema {
            module: "sip".to_string(),
            verbs: vec![
                verb("originate", "Place an outbound call under a caller-supplied channel id and return as soon as the INVITE is on the wire (args: channel, to | aor, from, from_display, to_display, next_hop, p_asserted_identity, privacy, headers, sdp | media, profile, ws_uri, timeout, on_lost, vars, session_timer {expires, min_se, refresher}, contact_host, contact_user, gateway_group, credentials; with aor: strategy, total_timeout). gateway_group and credentials go with to, never aor; credentials {username, password, realm} are digest credentials the leg answers its 401/407 challenges with, and its dialog's later ones, ahead of its gateway group's and a script's set_credentials; with a realm a challenge naming another is not answered and the leg ends unauthorized; never logged nor echoed, and a bad_request names the field alone. gateway_group gateway_group names a configured gateway group the leg goes through: a member of it (lowest priority tier first, as an LCR route) is the next hop while the URI stays the Request-URI, and the leg answers its challenges with that group's credentials alone; not with next_hop (bad_request), an unknown group is not_found and one with no member up unavailable, each naming the group, and the leg never falls back to the URI's host. contact_host is the host siphon presents in its own Contact on the call (every leg of an aor), in place of the advertised one, for a peer that identifies the tenant by that host: only the host changes, and every in-dialog request on the leg presents it too. contact_user adds a user part (an RFC 3261 user) to that otherwise userless Contact, for a peer that keys the account on the Contact user, and sticks the same way. to is one URI; aor rings every phone registered at it, each over the flow it registered on and the Path its binding carries, which is the only way to reach one on TCP, TLS or WSS behind NAT. Each leg is named by DialBranch and ends by DialBranchFailed, the first to answer gets DialAnswered and becomes the channel's call, the rest are CANCELled, and a group nobody answers ends in StasisEnd with the best status. An AoR with no registered phone is not_found with nothing on the wire"),
                verb("answer", "Send a UAS 2xx to the parked A-leg; with anchor (or a profile / ws_uri, which imply it) the SDP answer is synthesized and the media anchored to the media engine in the same act — the verb form of call.handover(answer=True). Without a ws_uri the leg is anchored on the engine with no bridge, which is what play / DTMF / recording need for an IVR, a queue or a voicemail box (args: code, reason, body, content_type, anchor, profile, ws_uri, contact_host, contact_user). contact_host is the host siphon presents in its own Contact toward the caller, on this response and every later one and every request it sends the caller, for a peer that identifies the tenant by that host; fixed once an 18x or 2xx went out, when another host is invalid_state. contact_user is the user part of that Contact (an RFC 3261 user; userless by default), fixed the same way"),
                verb("ring", "Send 180 Ringing to the parked A-leg — alerting only, no early media (RFC 3261 §13.2.1); a body is refused, use progress for that (args: reason, contact_host, contact_user, as for answer)"),
                verb("progress", "Send a UAS 1xx, optionally opening an early-media path with SDP (RFC 3960 §3.1); defaults to 183 Session Progress. With anchor (or a profile / ws_uri, which imply it) the SDP is the media engine's and a later answer repeats it — how ringback or an announcement plays before answering (args: code, reason, body, content_type, anchor, profile, ws_uri, contact_host, contact_user, as for answer)"),
                verb("reject", "Send a final non-2xx and tear the call down (args: code, reason). On a recording session (StasisStart kind: siprec), refuse it before anything is anchored"),
                verb("accept", "Accept a recording session (StasisStart kind: siprec): answer 200 and record each stream (args: profile, format=wav|ogg_opus, bitrate_bps (ogg_opus only), channels=mono, path: an absolute directory siphon names the files in). No accept or reject within the handoff deadline refuses it 503"),
                verb("hangup", "BYE an answered call, or reject an unanswered one (args: reason)"),
                verb("drop", "Abandon an unanswered call with NOTHING on the wire — no final response, no CANCEL (the 100 Trying siphon sent when the INVITE arrived has already gone) — and release it, so an unsolicited INVITE costs a scanner silence instead of a 404 that confirms the number it probed (args: reason, ban). Refused on an answered call, whose dialog is owed a BYE (RFC 3261 §15) — that is hangup. The reason reaches the log and the CDR, which records disconnect_initiator=control with no response code. With ban=true the caller's source is also scored in the auto-ban store (needs security.failed_auth_ban; strong weight over a stream transport, weight 1 over UDP where the source can be forged; trusted_cidrs never), so a source that keeps sending unwanted calls is banned"),
                verb("refer", "Send an in-dialog REFER on the A-leg; the reply reports only that it was sent, the far end's verdict arrives as TransferProgress then TransferCompleted / TransferFailed (args: to, replaces)"),
                verb("accept_refer", "Accept a pending inbound REFER (from a TransferRequested event) and run the transfer (args: target, next_hop, gateway_group, credentials, mode, timeout, profile, number_policy, format, from, from_display, p_asserted_identity, privacy, headers). gateway_group and credentials, on the verb or a {uri} target (the target's wins), send the new leg through that group and answer its challenges as on a dial target, terminate mode only. mode is terminate (siphon dials the target), transparent (siphon relays the REFER) or controller: siphon answers 202, sends the first sipfrag NOTIFY (100 Trying) and dials nothing, and this app carries the transfer out with its other verbs, then reports with complete_refer within timeout seconds (default 60, at most 180), past which siphon reports 503 to the referrer itself; a further REFER on the call is answered 491 until then. controller takes timeout only and refuses every argument that describes a leg to dial; the other modes refuse timeout. target is a URI string, {uri, route} or {aor}: route is the route set the transfer's new leg carries on its first INVITE, topmost first, which it is sent to unless next_hop pins it, as for dial (an application server sending the leg back through the S-CSCF that gave it the Route); the leg's dialog route set is still the 2xx's Record-Route, and route is refused beside an {aor}. An AoR is dialled over the flow its phone registered on and through the Path of its binding, the only way to reach one on TCP, TLS or WSS; nobody registered is not_found, and an AoR with several registered contacts rings them all: the first to answer is brought into the call and the rest are CANCELled. The identity arguments are the ones dial takes and shape the leg the transfer dials. They, route and {aor} apply to mode terminate; transparent relays the REFER, dials nothing and refuses them"),
                verb("reject_refer", "Reject a pending inbound REFER with a final non-2xx (args: code, reason)"),
                verb("complete_refer", "Report how a transfer accepted with accept_refer mode controller went: siphon sends the referrer the sipfrag NOTIFY that ends its subscription, with this status (a 2xx says the transfer succeeded) and reason phrase, and touches nothing else (args: code 200-699, reason). Report before releasing the referrer's leg, since the NOTIFY travels on its dialog: afterwards the answer is not_found. Refused invalid_state with reason no_transfer_pending when no such transfer is open on the call — already reported, past its deadline, or its referrer hung up"),
                verb("replace_peer", "Replace one leg of this answered call with a freshly dialed target, with no REFER involved: the replaced leg stays up while the target rings and is BYE'd only once it answers. The reply says the INVITE is on the wire, PeerReplaced says the new party is bridged and the old one released (args: target, next_hop, gateway_group, credentials, replace_a_leg, profile, number_policy, format, timeout, from, from_display, p_asserted_identity, privacy, headers). gateway_group and credentials shape the new leg, as for accept_refer. target is a URI string, {uri, route} or {aor}, and the identity arguments shape the new leg, both as for accept_refer (route is the route set the new leg's INVITE carries, as for dial)"),
                verb("adopt_peer", "Finish an attended transfer a handset started with a REFER whose Replaces names its consultation call, on a channel whose REFER was accepted with accept_refer mode controller (args: from {call_actor_id, leg}). from is replaces.local as TransferRequested reported it: the handset's own dialog on the consultation call. siphon takes the other party of that call (the colleague), re-INVITEs it onto the media this channel's caller is anchored on and, once it answers, puts it in the handset's place on this call; the consultation call is left with the handset alone, which the application hangs up, and the handset is sent no BYE (it ends its own dialog after the final NOTIFY, and siphon BYEs it 32 s after that NOTIFY if it does not). Report the transfer with complete_refer once PeerReplaced arrives. The reply says the colleague's re-INVITE is on the wire (adoption offering, peer_sip_call_id); PeerReplaced (origin adopt, from {call_actor_id, channel}) says the move happened, ReplaceFailed (origin adopt) that nothing did. Refused invalid_state with details.token replaces-not-referrers (the named dialog is not the referrer's, RFC 3891 section 3), early-only, no-attended-transfer (no controller REFER with a Replaces is open here), not-the-replaced-dialog, not-answered, busy, media-refused or unanchored (this call's media is not anchored); not_found for a call that does not exist and forbidden for one another app owns"),
                verb("bridge", "Join this channel to another the app owns, so the two parties hear each other; the reply says the media was re-pointed and the first re-INVITE is on the wire, ChannelBridged says the audio meets; a browser leg the engine ends DTLS for is joined into the other leg's engine call instead, with no re-INVITE, and that reply says state bridged, joined true (args: with, on_peer_hangup)"),
                verb("unbridge", "Break a bridge — both legs stay answered, owned and held; the reply says the hold offers went out, ChannelUnbridged on each leg says it is parted and safe to bridge again (args: reason)"),
                verb("route", "Return control to siphon with a routing decision: un-park the call and dial the B-leg via LCR sequential failover (args: targets, strategy, headers, caller_contact_host, caller_contact_user). caller_contact_host and caller_contact_user are the host and user part of siphon's Contact toward the caller, as contact_host and contact_user are on answer. A target is a URI string or {uri, next_hop, headers, timeout, reroute_after_progress, route, contact_host, contact_user}; contact_host and contact_user are the host and user part siphon presents in its own Contact on the attempt, as for dial; route is the route set the attempt carries, topmost first, and the attempt goes to its topmost entry unless next_hop pins it. Refused invalid_state with reason dial_in_progress while a dial is still ringing for the call: cancel_dial first"),
                verb("dial", "Ring one or more targets as B-legs while the caller stays unanswered and this app keeps the channel: each branch is named as it is created by DialBranch (leg_id, leg_sip_call_id, target) and as it ends by DialBranchFailed or DialAnswered, the first 2xx answers the caller and the pair becomes an ordinary two-leg call, and a failure or timeout arrives as DialFailed, listing every branch, with the caller still ringing (args: targets, strategy, timeout, headers, profile, from, from_display, p_asserted_identity, privacy, caller_contact_host, caller_contact_user, gateway_group, credentials). caller_contact_host and caller_contact_user are the host and user part of siphon's Contact toward the caller, as contact_host and contact_user are on answer; on a bridging dial, whose caller is answered already, they can only repeat the ones its answer carried. A target is a URI string, {uri, next_hop, gateway_group, credentials, headers, route, contact_host, contact_user, reroute_after_progress} or {aor, contact_host, contact_user, reroute_after_progress}. A {uri} target's gateway_group names a configured gateway group the leg goes through: a member of it (lowest priority tier first, as an LCR route) is the next hop while the URI stays the Request-URI, and the leg answers its challenges with that group's credentials alone; not with next_hop (bad_request), an unknown group is not_found and one with no member up unavailable, each naming the group, and the leg never falls back to the URI's host; the dial-level gateway_group is the group of every {uri} target naming neither a group nor a next_hop of its own. A {uri} target's credentials {username, password, realm} answer its challenges, and its dialog's later ones, ahead of its group's and a script's set_credentials; with a realm a challenge naming another is not answered and the branch ends unauthorized; the dial-level credentials are those of every {uri} target with none of its own, an {aor} target takes none (bad_request), and they are never logged nor echoed. A target whose group has no member up when it is tried is skipped, as an LCR carrier with none is, and the dial is refused unavailable only when no target could ring. reroute_after_progress (default true) false makes a sequential dial end on that target once it has sent a 101-199: its ring timeout, busy or other failure is the dial's and no later target is tried, for a hunt across routes to one destination; a 6xx ends a sequential dial whatever the target says. contact_host is the host siphon presents in its own Contact on the branch in place of the advertised one (port, transport and user part stay siphon's, and every in-dialog request on the leg presents it too), for a peer that identifies the tenant by that host; contact_user adds a user part (an RFC 3261 user) to that otherwise userless Contact, for a peer that keys the account on the Contact user, kept the same way and over a script's set_contact_user(); route is the route set the branch carries, topmost first, which it is sent to unless next_hop pins it (a routing B2BUA continuing a request through the proxy that sent it); an AoR forks to every registered contact over its own flow, which is the only way to reach a phone registered on TCP, TLS or WSS. The identity arguments present a From of the controller's choosing instead of the caller's own, which on a call out to a trunk is the internal extension. on_answer is connect (the default, just described, refused on an answered call) or bridge, which rings phones for a caller this app already answered and anchored (after its prompts): each phone is its own outbound leg, the caller hears ringback (args: ringback, a tone preset or cadence, default ringback_eu, or false) from the first 180-183 on, and the phone that answers is bridged to the caller while the others ring on; a failed bridge (BridgeFailed, DialBranchFailed cause bridge_failed) hangs that phone up and the next phone to answer is tried, and only the bridged phone gets DialAnswered, with a channel of its own, just before ChannelBridged; DialFailed leaves the caller answered and owned. A phone's early media is not relayed"),
                verb("cancel_dial", "Give up on the dial ringing for this channel's caller and leave the caller alone: every phone still ringing is CANCELled (RFC 3261 §9.1), each reported by DialBranchFailed with cause cancelled, and the dial ends in DialFailed with code 487 — for a bridging dial with cause set to the reason given here (default cancelled) and the caller still answered and anchored, for a connecting dial with the caller still unanswered and parked. Either way the channel keeps the call, and the reply follows the dial's DialFailed: a dial or route sent on reading it is taken (args: reason). Refused invalid_state with reason no_dial_in_progress when nothing is ringing, and dial_answered once a phone has answered and is being bridged, whose outcome arrives as DialAnswered or BridgeFailed. hangup ends the caller as well"),
                verb("set_header", "Set a header on the stored A-leg INVITE (args: name, value)"),
                verb("remove_header", "Remove a header from the stored A-leg INVITE (args: name)"),
                verb("get_header", "Read a header from the stored A-leg INVITE (args: name)"),
                verb("play", "Play an announcement on the A-leg media, fire-and-forget; the reply and a PlayStarted event carry the play_id a later stop addresses (args: one of file|db_id|blob|tone|url, repeat, start_ms, duration_ms, gain_decibels, to_tag, party). party=offerer|answerer plays to that party, the parked one of a takeover; toward the party a bot holds it is invalid_state with the engine token"),
                verb("stop", "Stop the announcement currently playing on the A-leg media, or toward party=offerer|answerer"),
                verb("dtmf", "Inject DTMF digits toward the A-leg, or toward party=offerer|answerer (args: digits, duration_ms, volume_dbm0, pause_ms, to_tag, party)"),
                verb("hold", "Silence the call's media in both directions on the media engine. A media gate, not a SIP hold: nothing is sent on either dialog, so no phone shows a held call, and it is refused invalid_state with reason media_not_processed on a call the engine only relays (it applies to one it transcodes, records or streams). To hold one party of a bridge with a sendonly re-offer, use unbridge"),
                verb("unhold", "Restore the call's media after a hold"),
                verb("stream_start", "Stream the call's audio to a WebSocket server — siphon-rtp backend only (args: ws_uri, mode=tee|bridge|split|join, and for tee: direction, channels, sample_rate, stream_id). mode=tee streams a copy while the call keeps relaying; a call carries up to 4 tees, the default one and others each named by stream_id (1-64 of [A-Za-z0-9._:-]; a name needs an engine that lists ws_tee_streams, unsupported_verb otherwise; ws-tee-limit and ws-tee-stream-id refusals come back in details.token); mode=bridge is a takeover that makes the server the far side of the party it names, and re-points in place if one is already attached (args: party=offerer|answerer, default offerer, the answerer needing an engine that lists ws_takeover_party; profile, media_flags, metadata, a JSON object of at most 4096 bytes handed unchanged to the bot in its start frame, needing an engine that lists ws_bridge_metadata); mode=split streams both legs of an answered two-party call to one duplex stereo socket and isolates the parties from each other (args: sample_rate 8000, 16000, 24000 or 48000, offerer_profile, answerer_profile, each the name of a media profile whose noise_suppression runs on that party's uplink). Channel 0 is the offerer, channel 1 the answerer, and WsSplitStarted names the SIP party on each. mode=split needs an engine that lists ws_split (unsupported_verb otherwise) and an engine refusal comes back with its token (ws-split-not-answered, ws-split-answer-local, ws-split-seated, ws-split-already-bridged, ...) in details.token. After a WsSplitEnded that is not detached or call_deleted the call stays isolated and silent until stream_stop mode=split. mode=join adds a bot both parties hear, or only whisper_to=offerer|answerer (a whisper), needing an engine that lists ws_bridge_join; an unknown party or whisper_to is bad_request, never read as the default"),
                verb("record_start", "Record the call's decoded audio to a file, replying with the recording_id a later record_stop and the RecordingFinished event carry (args: format=wav|ogg_opus, bitrate_bps (ogg_opus only), direction=ingress|egress|both, channels=mono|stereo, max_duration_ms, silence_ms, path). max_duration_ms and silence_ms are the two stop conditions a voicemail greeting announces, and RecordingFinished fires only once the file is closed — so an app can attach it to an email without racing a half-written one. siphon-rtp only"),
                verb("record_stop", "Stop a recording (args: recording_id; absent stops every recording on the call)"),
                verb("fax_receive", "Arm the media engine as the fax receiver of a call it answered itself, replying with the fax_id every fax event carries (args: path, the absolute path of the TIFF Class F file to write; t38=prefer|never; station_id, the CSI: digits, + and space, at most 20; ecm, default true; max_rate, bit/s, at least 2400). With t38 prefer (the default) siphon re-INVITEs the caller to T.38 right after arming and falls back to audio when the caller refuses; the caller's own switch is taken either way. never keeps the fax on audio and needs an engine that lists fax_audio. FaxCompleted is sent only once the file is closed. siphon-rtp only, on an engine that lists fax_t38; an engine refusal carries its fax- token in details"),
                verb("fax_send", "Arm the media engine as the fax sender of a call it answered or placed itself, replying with the fax_id (args: path, the absolute path of the TIFF Class F file to send; t38=prefer|never; station_id, the TSI; ecm; max_rate). The engine calls with CNG until the call is on T.38; the switch is as for fax_receive. siphon-rtp only, on an engine that lists fax_t38"),
                verb("fax_stop", "Stop the armed or running fax; FaxFailed reason stopped follows with the pages kept (args: fax_id; absent stops the fax armed on the call)"),
                verb("record_add_source", "Sum another channel of this app into a recording running on this channel, from now on, until record_remove_source, the source's call ending, or its media moving where the recording cannot follow; each of those sends RecordingSourceRemoved here and the recording goes on (args: recording_id, source_channel, ingress=left|right|none, egress=left|right|none, owner_egress=record|mute). ingress is what the source's party says, egress what it is sent; at least one goes to a channel. owner_egress mute records silence in place of what this channel is sent while the source is on (a hold prompt under a consult); it needs a direction both, channels stereo recording. Both calls must be on one siphon-rtp instance. siphon-rtp 1.4.0+ only"),
                verb("record_remove_source", "Take a source added with record_add_source off the recording; the recording goes on and RecordingSourceRemoved (reason requested) follows (args: recording_id, source_channel)"),
                verb("stream_stop", "Stop streaming the call's audio (args: mode=tee|bridge|split|join, stream_id for a named tee). A tee stop is idempotent and stops only the tee it names, the default tee without a stream_id; a bridge stop is refused where there is no relay to return the call to; a split stop puts the direct path back between the parties without a re-INVITE and is idempotent"),
            ],
            events: vec![
                "StasisStart".to_string(),
                "StasisEnd".to_string(),
                "ChannelStateChange".to_string(),
                // No `ChannelHangupRequest`: it was advertised here and never
                // emitted, so an app could wait on it for a teardown that
                // announces itself as `StasisEnd` instead — which already
                // carries the hangup cause and the SIP status. `describe` is
                // the only place an app can discover the surface, so a name in
                // it that nothing sends is worse than an absent one.
                "ChannelDtmfReceived".to_string(),
                // Application-level, not channel-level: it concerns the
                // deployment rather than a call, and only reaches an app that
                // opted in with `control.apps[].events: [registration]`.
                "RegistrationChanged".to_string(),
                // The same for the REGISTERs siphon sends upstream, behind
                // `events: [outbound_registration]`.
                "RegistrantChanged".to_string(),
                // Application-level too, behind `events: [dialog]`: the RFC
                // 4235 state of each dialog of a registered AoR through siphon,
                // B2BUA or proxy, as siphon observed it on the wire.
                "DialogStateChanged".to_string(),
                // Fired when the recording's file is CLOSED, which is the
                // thing an app can act on — the `record_stop` reply would
                // race a half-written file.
                "RecordingFinished".to_string(),
                // A source added with `record_add_source` came off a recording
                // that goes on: removed, its call ended, or its media moved
                // where the recording cannot follow. Not sent when the
                // recording itself ends; RecordingFinished covers it.
                "RecordingSourceRemoved".to_string(),
                // The fax lifecycle (fax_receive / fax_send): a fax tone heard
                // on a call with fax_detection (CNG or CED, before anything is
                // armed), the call moving to T.38, one event per page, then
                // exactly one FaxCompleted (sent once a received file is
                // closed) or FaxFailed.
                "FaxDetected".to_string(),
                "FaxTransportChanged".to_string(),
                "FaxPage".to_string(),
                "FaxCompleted".to_string(),
                "FaxFailed".to_string(),
                // The accept of a `play`, on the event stream rather than only
                // in the command reply, carrying the `play_id` a later `stop` /
                // gain change addresses. "Started" is the media contract's
                // accept-on-start, not a claim that audio is already on the
                // wire — a fetched source accepts before its body arrives.
                "PlayStarted".to_string(),
                // The other half of a play's lifecycle. `play` over this rail is
                // always fire-and-forget — the blocking form is in-process only —
                // so without this an app that acts when a prompt ends has to
                // guess from the accept's duration, which a stop, a supersede or
                // a decode error all make wrong.
                "PlayFinished".to_string(),
                "TransferRequested".to_string(),
                // The end of a transfer accepted with `accept_refer` in mode
                // `controller` and never reported: at its deadline siphon
                // tells the referrer 503 for the app, and this is how the app
                // learns it did.
                "TransferTimedOut".to_string(),
                // The verdict on an *outbound* REFER (the `refer` verb). Three
                // names, because RFC 3515 §2.4.4 splits "accepted for
                // processing" (the 2xx to the REFER) from the real outcome (the
                // message/sipfrag NOTIFY that follows): TransferProgress while
                // it moves, then exactly one TransferCompleted / TransferFailed.
                "TransferProgress".to_string(),
                "TransferCompleted".to_string(),
                "TransferFailed".to_string(),
                // The verdict on a `bridge`. The reply to the verb reports only
                // that the media was re-pointed and the first re-INVITE went
                // out; a bridge is two RFC 3261 §14 re-INVITEs and is not formed
                // until both are answered, so the outcome is an event on both
                // channels — exactly one ChannelBridged / BridgeFailed.
                "ChannelBridged".to_string(),
                "BridgeFailed".to_string(),
                "ChannelUnbridged".to_string(),
                // The verdict on a `dial`, per branch and for the dial. Each
                // B-leg it rings is its own SIP dialog on a Call-ID siphon
                // generated, so every branch is named when it is created
                // (DialBranch, the later attempts of a sequential hunt
                // included), once more when it ends without answering
                // (DialBranchFailed), and the winner as DialAnswered. A dial
                // nobody answered is one DialFailed listing every branch.
                "DialBranch".to_string(),
                "DialBranchFailed".to_string(),
                "DialAnswered".to_string(),
                "DialFailed".to_string(),
                // The verdict on a `replace_peer`, for the same reason: the
                // reply says only that the INVITE to the target left the box.
                // Whether the target answered, whether the survivor took the
                // re-INVITE and whether the replaced leg was released all
                // happen afterwards, so a controller that acts on the reply
                // alone would tear down a call whose replacement is still
                // ringing. Exactly one PeerReplaced / ReplaceFailed. An
                // `adopt_peer` reports the same way, with origin "adopt".
                "PeerReplaced".to_string(),
                "ReplaceFailed".to_string(),
                // The lifecycle of a `stream_start` with `mode: bridge`. A
                // *tee* dying costs a consumer its copy of the audio; a
                // *bridge* dying costs the call its far side, so a controller
                // that can start one over this rail has to be able to learn it
                // died over the same rail rather than inferring it from both
                // parties going quiet. Exactly one WsBridgeEnded per
                // WsBridgeStarted, and a re-point is an ended+started pair.
                "WsBridgeStarted".to_string(),
                "WsBridgeEnded".to_string(),
                // The lifecycle of a `stream_start` with `mode: split`:
                // exactly one WsSplitEnded per WsSplitStarted. After an end
                // that is not `detached` or `call_deleted` the call is still
                // isolated and silent until a `stream_stop`, so a controller
                // that is not told of it leaves two people on a dead line.
                "WsSplitStarted".to_string(),
                "WsSplitEnded".to_string(),
                // The tee's lifecycle, on the same rail and for the same
                // reason. A dead tee is less severe than a dead bridge — the
                // call keeps relaying and only the consumer loses its copy —
                // but a controller that started the stream over this rail still
                // cannot otherwise tell that it stopped, and silently losing
                // the audio is exactly what these exist to prevent.
                "WsTeeStarted".to_string(),
                "WsTeeEnded".to_string(),
                // The media engine's summary of a media session it ended:
                // per-leg counters and measured quality. The only event that
                // can follow `StasisEnd`: a hung-up call's summary comes from
                // the engine after it, and reaches the owner that had the
                // channel for CHANNEL_TOMBSTONE_GRACE.
                "MediaSummary".to_string(),
            ],
        }
    }
}

fn verb(name: &str, summary: &str) -> VerbSchema {
    VerbSchema {
        verb: name.to_string(),
        summary: summary.to_string(),
    }
}

/// The media-control verbs the SIP adapter dispatches asynchronously against the
/// configured [`crate::rtpengine::MediaBackend`] (rather than the synchronous
/// B2BUA rail). Kept in one place so `apply` and the tests agree on the split.
const MEDIA_VERBS: [&str; 14] = [
    "play",
    "stop",
    "dtmf",
    "hold",
    "unhold",
    "stream_start",
    "stream_stop",
    "record_start",
    "record_stop",
    "record_add_source",
    "record_remove_source",
    "fax_receive",
    "fax_send",
    "fax_stop",
];

fn is_media_verb(verb: &str) -> bool {
    MEDIA_VERBS.contains(&verb)
}

/// The verbs that join or part two channels. Split out so `apply` and the tests
/// agree on which verbs take the async path (they confirm the media teardown
/// with the backend before answering).
const BRIDGE_VERBS: [&str; 2] = ["bridge", "unbridge"];

fn is_bridge_verb(verb: &str) -> bool {
    BRIDGE_VERBS.contains(&verb)
}

/// The one verb that addresses the module rather than a channel: it creates
/// the channel it answers for.
const MODULE_VERB: &str = "originate";

/// The verbs [`apply_sip`] dispatches synchronously over the B2BUA rail — the
/// arms of its own `match`, restated so the schema guard in the tests can prove
/// every advertised verb is claimed by exactly one dispatch table.
///
/// That guard exists because of a failure mode that is invisible everywhere
/// else: a verb added to `describe()` and to one dispatch table, but not to the
/// classifier in [`ControlAdapter::apply`] that routes to it, falls through to
/// the wrong table and answers `unsupported_verb` on the wire — while every unit
/// test that calls the handler function directly still passes.
///
/// The guard reads these tables rather than a list of its own, and sends every
/// verb in them through `apply`: a name here with no arm in [`apply_sip`], or an
/// arm there with no name here, is answered `unsupported_verb` and fails it.
const SIP_VERBS: [&str; 19] = [
    "accept",
    "answer",
    "ring",
    "progress",
    "reject",
    "hangup",
    "drop",
    "refer",
    "accept_refer",
    "reject_refer",
    "complete_refer",
    "replace_peer",
    "adopt_peer",
    "route",
    "dial",
    "cancel_dial",
    "set_header",
    "remove_header",
    "get_header",
];

fn is_sip_verb(verb: &str) -> bool {
    SIP_VERBS.contains(&verb)
}

/// Resolve the command's channel target and mark the controller as having acted
/// (clearing the answer-timeout handoff default). Shared by the synchronous SIP
/// verbs and the asynchronous media verbs. Returns the typed error result to
/// send back when the command carries no channel target.
fn controlled_channel(command: &AdapterCommand) -> Result<ChannelRef, ControlResult> {
    let channel = match &command.target {
        ResolvedTarget::Channel(channel) => channel.clone(),
        ResolvedTarget::None => {
            return Err(ControlResult::error(
                ControlErrorCode::BadRequest,
                format!("verb '{}' requires a channel target", command.verb),
            ));
        }
    };
    // The controller has acted: clear the handoff deadline so the answer-timeout
    // sweep no longer applies the parked default action to this call.
    if let Some(store) = crate::b2bua::actor::global_call_store() {
        store.mark_controller_acted(&channel.call_actor_id);
    }
    Ok(channel)
}

/// How long a verb waits for the caller's answer to the engine's offer: the
/// 64*T1 the 2xx is retransmitted for (RFC 3261 §17.1.1.1), plus a second.
const DELAYED_ANSWER_WAIT: std::time::Duration = std::time::Duration::from_secs(33);

/// Hold a verb that needs the call's engine call until the caller has answered
/// the offer the engine made for its 2xx (an `answer` on an INVITE with no SDP,
/// RFC 3261 §13.2.1). The engine takes nothing but the answer and a delete
/// before that (`offer-local-pending`), so a controller that answers and then
/// plays, records or dials is sequenced after the ACK instead of refused.
/// `None` when it need not wait, or the wait is over: the call is then answered
/// or gone, and the verb finds out which.
async fn hold_for_delayed_answer(command: &AdapterCommand) -> Option<ControlResult> {
    if !(is_media_verb(&command.verb) || command.verb == "dial") {
        return None;
    }
    let ResolvedTarget::Channel(channel) = &command.target else {
        return None;
    };
    let mut answered = crate::b2bua::actor::global_call_store()?
        .pending_local_offer_wait(&channel.call_actor_id)?;
    // The sender is dropped when the answer is applied or the call ends, which
    // is what ends the wait; nothing is ever sent on it.
    match tokio::time::timeout(DELAYED_ANSWER_WAIT, answered.changed()).await {
        Ok(_) => None,
        Err(_) => Some(ControlResult::error(
            ControlErrorCode::InvalidState,
            "the caller has not answered the media engine's offer (its INVITE carried no SDP, \
             and its ACK has not brought the answer)"
                .to_string(),
        )),
    }
}

/// Dispatch one synchronous SIP verb (the imperative B2BUA rail is non-blocking)
/// — returns the local result immediately.
fn apply_sip(command: AdapterCommand) -> ControlResult {
    let channel = match controlled_channel(&command) {
        Ok(channel) => channel,
        Err(result) => return result,
    };

    // A recording session (the SRS role) has a verb set of its own.
    if let Some(recording_call_id) = channel
        .call_actor_id
        .strip_prefix(crate::dispatcher::srs::SRS_ACTOR_PREFIX)
    {
        return crate::dispatcher::srs::srs_control_verb(
            recording_call_id,
            &command.verb,
            &command.args,
        );
    }

    match command.verb.as_str() {
        "accept" => ControlResult::error(
            ControlErrorCode::InvalidState,
            "accept applies to a recording session (kind: siprec); answer a call with answer",
        ),
        "answer" => answer(&channel, &command.args, true),
        "ring" => ring(&channel, &command.args),
        "progress" => answer(&channel, &command.args, false),
        "reject" => reject(&channel, &command.args),
        "hangup" => hangup(&channel, &command.args),
        "drop" => drop_call(&channel, &command.args),
        "refer" => refer(&channel, &command.args),
        "accept_refer" => accept_refer_command(&channel, &command),
        "reject_refer" => reject_refer(&channel, &command.args),
        "complete_refer" => complete_refer(&channel, &command),
        "replace_peer" => replace_peer(&channel, &command.args),
        "adopt_peer" => adopt_peer(&channel, &command),
        "route" => route_unless_dialling(&channel, &command),
        "dial" => dial(&channel, &command),
        "cancel_dial" => cancel_dial(&channel, &command),
        "set_header" => set_header(&channel, &command.args),
        "remove_header" => remove_header(&channel, &command.args),
        "get_header" => get_header(&channel, &command.args),
        other => ControlResult::error(
            ControlErrorCode::UnsupportedVerb,
            format!("sip adapter does not implement verb '{other}' in this build"),
        ),
    }
}

/// Read an optional non-empty string argument.
fn string_arg(args: &serde_json::Value, name: &str) -> Option<String> {
    args.get(name)
        .and_then(|value| value.as_str())
        .filter(|value| !value.is_empty())
        .map(|value| value.to_string())
}
