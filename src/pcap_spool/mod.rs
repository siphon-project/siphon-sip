//! Per-call SIP capture into a spool directory.
//!
//! A call chosen for capture (the `capture.pcap.default`, or a script's
//! `call.capture(True)`) gets libpcap files, `<spool>/<layout>/<name>.pcap`: a
//! proxied call one, a B2BUA call one per leg, each named after its own
//! Call-ID and tied to the others by a group keyed by the A-leg's Call-ID
//! ([`group`]). Beside each is a JSON sidecar ([`sidecar`]). A file is written
//! as `<name>.part` and renamed when its leg ends, so anything that picks files
//! up never reads a half-written one.
//!
//! # Where the disk is touched
//!
//! Never by the writer thread. It holds a capture's packets in memory
//! ([`buffered`]) and a small pool ([`finisher`]) does every disk operation:
//! creating the file, appending, the batched `fsync`, the rename and the
//! sidecar. A capture has no file at all until the pool writes it: when the
//! leg ends, or earlier for a call that goes on (past ten seconds, or 64 KiB of
//! packets), whose `.part` then grows as it is appended to. So after a crash a
//! call that never got that far leaves nothing to salvage, and one that did
//! leaves a `.part` that [`recover_partial_files`] finishes at the next start.
//! A stalled journal therefore costs memory, bounded by admission (a new
//! capture is refused while the queue is past three quarters full or the pool
//! is behind), and never the writer's frames.
//!
//! # Cost
//!
//! One relaxed atomic load per message while no call is being captured
//! ([`is_live`]). While one is, a lookup by Call-ID and a push on a bounded
//! queue; the packets are held in memory by the writer thread and the files
//! are written by a pool of their own. A full queue drops the frame and counts
//! it (`siphon_pcap_spool_dropped_total`); SIP is never blocked.
//!
//! # Where it taps
//!
//! The two points every SIP message passes: inbound after parsing
//! (`dispatcher::inbound`) and [`OutboundRouter::deliver`](crate::transport::OutboundRouter),
//! which is also where a retransmission leaves from. Diameter is tapped where
//! every message of a connection passes, its reader and writer tasks
//! ([`tap_diameter`]), and lands in a call's file once its session is bound to
//! the call ([`bind_diameter`]).
//!
//! # What the file is not
//!
//! The messages are re-framed (Ethernet, IP, UDP or TCP), not the packets as
//! they were on the wire; see [`frame`]. It is a debugging and QA record, not
//! lawful intercept ([`crate::li`] is that).

mod buffered;
mod file;
mod finisher;
pub mod frame;
mod group;
pub mod http;
pub mod media;
mod media_merge;
pub mod merge;
pub mod naming;
pub mod retention;
pub mod sidecar;
mod spool;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use tracing::{debug, error, warn};

pub use file::{create_directories, recover_partial_files, FileModes};
pub use media::{
    CaptureDecision, CapturePayload, CapturePayloadPolicy, CaptureRequest, MediaFinalized,
    MediaSettings, PayloadOverride,
};
pub use spool::{CallPcap, CaptureMode, LocalAddresses, SbiTarget, Spool, SpoolSettings};

use crate::transport::Transport;

/// Errors starting or using the spool.
#[derive(Debug, thiserror::Error)]
pub enum PcapSpoolError {
    #[error("capture.pcap is not configured")]
    NotConfigured,
    #[error("a pcap spool is already installed in this process")]
    AlreadyInstalled,
    #[error("could not start the pcap spool writer: {0}")]
    Io(#[from] std::io::Error),
    #[error(
        "media capture is not available: it needs `media.backend: siphon-rtp`, and this node \
         drives another engine"
    )]
    MediaUnavailable,
}

static SPOOL: OnceLock<Arc<Spool>> = OnceLock::new();

/// The retention task, kept so shutdown stops it rather than leaving it to
/// die with the runtime in the middle of a sweep.
static RETENTION: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>> =
    std::sync::Mutex::new(None);

/// Captures open in this process, across every [`Spool`]. The gate the SIP path
/// reads: zero means nothing is being captured and a message costs one load.
static LIVE: AtomicUsize = AtomicUsize::new(0);

pub(super) fn note_opened() {
    LIVE.fetch_add(1, Ordering::Relaxed);
    if let Some(metrics) = crate::metrics::try_metrics() {
        metrics.pcap_spool_open_calls.inc();
    }
}

pub(super) fn note_closed() {
    LIVE.fetch_sub(1, Ordering::Relaxed);
    if let Some(metrics) = crate::metrics::try_metrics() {
        metrics.pcap_spool_open_calls.dec();
    }
}

pub(super) fn live_count() -> usize {
    LIVE.load(Ordering::Relaxed)
}

/// Whether any call is being captured. The one check the SIP path makes when
/// nothing is.
#[inline]
pub fn is_live() -> bool {
    LIVE.load(Ordering::Relaxed) != 0
}

/// Install the process-wide spool. Once only.
pub fn install(
    settings: SpoolSettings,
    locals: LocalAddresses,
) -> Result<Arc<Spool>, PcapSpoolError> {
    if SPOOL.get().is_some() {
        return Err(PcapSpoolError::AlreadyInstalled);
    }
    let spool = Spool::start(settings, locals)?;
    SPOOL
        .set(Arc::clone(&spool))
        .map_err(|_| PcapSpoolError::AlreadyInstalled)?;
    Ok(spool)
}

/// The process-wide spool, when `capture.pcap` is configured.
pub fn global() -> Option<&'static Arc<Spool>> {
    SPOOL.get()
}

/// Whether `capture.pcap` is configured on this node.
pub fn is_configured() -> bool {
    SPOOL.get().is_some()
}

/// Finish every open capture and stop the writer. Called at shutdown.
pub fn shutdown() {
    stop_retention();
    if let Some(spool) = SPOOL.get() {
        spool.shutdown();
    }
}

/// Where a message was received or is sent: the peer, and siphon's own socket.
#[derive(Debug, Clone, Copy)]
pub struct Wire {
    pub peer: SocketAddr,
    pub local: Option<SocketAddr>,
    pub transport: Transport,
}

/// The inbound tap: record a received message of `call_id`, if it is captured.
#[inline]
pub fn tap_inbound(call_id: &str, wire: Wire, data: &Bytes) {
    if !is_live() {
        return;
    }
    if let Some(spool) = SPOOL.get() {
        spool.record(call_id, false, wire.peer, wire.local, wire.transport, data);
    }
}

/// The outbound tap: record a frame the transport is about to send, if its
/// call is captured. The Call-ID comes from a header scan of the bytes.
#[inline]
pub fn tap_outbound(frame: &Bytes, wire: Wire) {
    if !is_live() {
        return;
    }
    let Some(spool) = SPOOL.get() else {
        return;
    };
    if let Some(call_id) = crate::capture::call_id_ref_from_bytes(frame) {
        spool.record(call_id, true, wire.peer, wire.local, wire.transport, frame);
    }
}

/// The Diameter tap: write a message that crossed a Diameter connection into
/// the capture its session is bound to, if any. One relaxed load while no
/// call is captured, a second while no session is bound.
#[inline]
pub fn tap_diameter(outbound: bool, endpoints: &crate::diameter::wire::Endpoints, message: &[u8]) {
    if !is_live() {
        return;
    }
    if let Some(spool) = SPOOL.get() {
        spool.record_diameter(outbound, endpoints, message);
    }
}

/// Bind the Diameter session `session_id` to the capture of the call
/// `sip_call_id`, so its messages are written into that call's file. Returns
/// whether it was bound (the call is captured and Diameter is included).
pub fn bind_diameter(session_id: &str, sip_call_id: &str) -> bool {
    if !is_live() {
        return false;
    }
    SPOOL
        .get()
        .is_some_and(|spool| spool.bind_diameter(session_id, sip_call_id))
}

/// The SBI tap's first half: the capture an exchange goes to, named by the
/// SIP Call-ID it is run for or by the app session it addresses. `None` (one
/// relaxed load while no call is captured) means nothing to copy.
#[inline]
pub fn sbi_target(sip_call_id: Option<&str>, app_session_id: Option<&str>) -> Option<SbiTarget> {
    if !is_live() {
        return None;
    }
    SPOOL
        .get()
        .and_then(|spool| spool.sbi_target(sip_call_id, app_session_id))
}

/// The SBI tap's second half: queue the exchange for `target`'s file.
pub fn record_sbi(target: &SbiTarget, exchange: http::Exchange) {
    if let Some(spool) = SPOOL.get() {
        spool.record_sbi(target, exchange);
    }
}

/// Bind the SBI app session `app_session_id` to the capture of the call
/// `sip_call_id`, so the session's later exchanges and the PCF's
/// notifications land in that call's file. Returns whether it was bound.
pub fn bind_sbi(app_session_id: &str, sip_call_id: &str) -> bool {
    if !is_live() {
        return false;
    }
    SPOOL
        .get()
        .is_some_and(|spool| spool.bind_sbi(app_session_id, sip_call_id))
}

/// What the script decided for a call, when it decided.
pub type Decision = Option<CaptureDecision>;

/// The script's decision wins in either direction; without one the configured
/// default decides, and a capture the script already started in its handler
/// stays.
fn capture_wanted(decision: Option<bool>, default_on: bool, already_capturing: bool) -> bool {
    match decision {
        Some(wanted) => wanted,
        None => default_on || already_capturing,
    }
}

/// Whether calls are captured without their script asking: the one check the
/// INVITE path makes before [`begin_on_receipt`].
#[inline]
pub fn captures_by_default() -> bool {
    SPOOL.get().is_some_and(|spool| spool.default_on())
}

/// The `branch` parameter of the topmost `Via` of a message, which names one
/// INVITE instance: a retransmission reuses it, a spiral's next pass has its own.
pub fn top_via_branch(message: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(message).ok()?;
    for line in text.lines() {
        if line.is_empty() {
            return None;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if name.eq_ignore_ascii_case("Via") || name.eq_ignore_ascii_case("v") {
            let topmost = value.split(',').next().unwrap_or(value);
            return topmost
                .split(';')
                .skip(1)
                .filter_map(|parameter| parameter.trim().split_once('='))
                .find(|(key, _)| key.trim().eq_ignore_ascii_case("branch"))
                .map(|(_, branch)| branch.trim().to_string());
        }
    }
    None
}

/// The sequence number of a `CSeq` header value, which tells an INVITE's own
/// transaction from a later one's.
pub fn cseq_number(cseq: &str) -> Option<u32> {
    cseq.split_whitespace().next()?.parse().ok()
}

/// An initial INVITE is about to reach its script: with `capture.pcap.default`
/// on, open the call's capture now and write that INVITE as its first message,
/// so what siphon sends before the script has decided (a `100 Trying`) is in
/// the file after it. The capture is provisional until [`begin_invite_capture`]
/// confirms it, or the script's decline, a dropped INVITE, or a refusal siphon
/// sends before the script has decided removes it with no file left. Called
/// after every refusal that comes ahead of the script, so a refused INVITE
/// never opens one. Nothing happens with the default off, or when the call
/// already has a capture.
pub fn begin_on_receipt(
    mode: CaptureMode,
    sip_call_id: &str,
    initial_cseq: Option<u32>,
    wire: Wire,
    invite: &Bytes,
) {
    let Some(spool) = SPOOL.get() else {
        return;
    };
    if spool.default_on()
        && spool.begin_provisional(
            mode,
            sip_call_id,
            initial_cseq,
            top_via_branch(invite).as_deref(),
        )
    {
        spool.record(
            sip_call_id,
            false,
            wire.peer,
            wire.local,
            wire.transport,
            invite,
        );
    }
}

/// The INVITE was dropped before any capture decision (a script that took no
/// action): an unconfirmed capture opened on receipt goes with it.
#[inline]
pub fn discard_pending(sip_call_id: &str) {
    if !is_live() {
        return;
    }
    if let Some(spool) = SPOOL.get() {
        discard_declined(spool, sip_call_id);
    }
}

/// Decide whether the initial INVITE of a call opens a capture, and if so open
/// it (or confirm the one opened on receipt) and write that INVITE as its
/// first message.
///
/// `decision` is the script's (`call.capture(...)` / `request.capture(...)`),
/// which wins in either direction; without one the configured default decides.
/// A script that declines removes a capture opened on receipt, file and all.
/// Returns whether the call is being captured.
pub fn begin_invite_capture(
    mode: CaptureMode,
    decision: Decision,
    sip_call_id: &str,
    initial_cseq: Option<u32>,
    wire: Wire,
    invite: &Bytes,
) -> bool {
    let Some(spool) = SPOOL.get() else {
        return false;
    };
    // A script that started the capture itself (`call.capture_start()` in the
    // handler) has one already, and still wants the INVITE in it.
    let wanted = capture_wanted(
        decision.map(|decision| decision.enabled),
        spool.default_on(),
        spool.is_capturing(sip_call_id),
    );
    if !wanted {
        discard_declined(spool, sip_call_id);
        return false;
    }
    let Some(call) = spool.begin_for_branch(
        mode,
        sip_call_id,
        initial_cseq,
        top_via_branch(invite).as_deref(),
    ) else {
        return false;
    };
    if spool.apply_media_decision(&call, decision) {
        crate::dispatcher::b2bua_capture_media_stop(sip_call_id);
    }
    // Written here, ahead of the answers the script's action sends, because
    // the INVITE is already in hand and was received before any of them.
    if spool.take_initial_pending(sip_call_id) {
        spool.record(
            sip_call_id,
            false,
            wire.peer,
            wire.local,
            wire.transport,
            invite,
        );
    }
    true
}

/// Start capturing a B2BUA call mid-call (`call.capture_start()`), from now on.
/// The A-leg's Call-ID names the file; every B-leg the call has is mapped to it.
///
/// With `media`, the call's media is captured too: the engine is asked by the
/// caller ([`crate::dispatcher::b2bua_capture_media_start`]) when the call is
/// anchored there, and every later offer or answer of the call carries the
/// request.
pub fn start_b2bua_capture(
    a_leg_sip_call_id: &str,
    media: Option<PayloadOverride>,
) -> Result<(), PcapSpoolError> {
    let spool = SPOOL.get().ok_or(PcapSpoolError::NotConfigured)?;
    if media.is_some() && !spool.media_available() {
        return Err(PcapSpoolError::MediaUnavailable);
    }
    let Some(call) = spool.begin(CaptureMode::B2bua, a_leg_sip_call_id, None) else {
        return Ok(());
    };
    if let Some(payload) = media {
        spool.start_media(&call, payload);
    }
    if let Some(store) = crate::b2bua::actor::global_call_store() {
        // Only the B-leg Call-IDs are read, off a guard that is gone before the
        // spool's own locks are taken: this runs attached to Python.
        for b_leg_id in store.b_leg_sip_call_ids(a_leg_sip_call_id) {
            spool.add_leg(a_leg_sip_call_id, &b_leg_id);
        }
    }
    Ok(())
}

/// Stop capturing the call `sip_call_id` (a script's `call.capture_stop()`, or
/// `capture(False)` from a later handler): its SIP file is finished, and the
/// result says whether its media was being captured, so the caller tells the
/// engine to end that too.
pub fn stop_capture(sip_call_id: &str) -> bool {
    let media = SPOOL
        .get()
        .and_then(|spool| spool.capture_of(sip_call_id))
        .is_some_and(|call| call.any_leg_requested_media());
    if let Some(spool) = SPOOL.get() {
        spool.stop(sip_call_id);
    }
    media
}

/// The capture request a command to the media engine carries for the dialog
/// `sip_call_id`: what its capture was started with, else what a script's
/// decision in the handler still running says (the call's capture does not
/// exist until the handler returns). `None` for a call captured SIP only, or
/// not at all.
///
/// A decision wins over the call's capture, as it does when the capture is
/// confirmed. One relaxed load when nothing is being captured and no handler
/// decided.
pub fn media_request(sip_call_id: &str, pending: Decision) -> Option<CaptureRequest> {
    if pending.is_none() && !is_live() {
        return None;
    }
    let spool = SPOOL.get()?;
    if let Some(decision) = pending {
        if !spool.media_available() || !decision.wants_media() {
            return None;
        }
        let name = naming::capture_file_name(sip_call_id);
        // A call the engine already refused is not asked again.
        if spool.refused_early_for(&name) {
            return None;
        }
        // The call's capture, when it exists already, is the one that waits for
        // the engine's report.
        if let Some(call) = spool.capture_of(sip_call_id) {
            if call.media_was_refused() {
                return None;
            }
            call.set_media(Some(decision.payload.apply(spool.media_payload())));
            return call.media_request();
        }
        // The call's capture opens once the handler has returned: leave a note
        // for it, or for the decline that may end the decision first.
        spool.note_offer_carried_early(&name);
        return Some(CaptureRequest {
            name,
            payload: decision.payload.apply(spool.media_payload()),
            coverage: if decision.per_leg {
                siphon_rtp_proto::CaptureCoverage::Leg
            } else {
                siphon_rtp_proto::CaptureCoverage::Call
            },
        });
    }
    spool.capture_of(sip_call_id)?.media_request()
}

/// Whether the engine has been handed the media capture request of the call
/// `sip_call_id` already, on an offer or an answer.
pub fn media_already_requested(sip_call_id: &str) -> bool {
    SPOOL
        .get()
        .and_then(|spool| spool.capture_of(sip_call_id))
        .is_some_and(|call| call.media_requested())
}

/// The engine could not take the capture request: the call is SIP only from
/// here, so its SIP capture need not wait for a media file and later commands
/// carry no request. Counted as `engine_refused` when media was lost by it.
/// A proxied call's capture may not exist yet (the handler's offer comes
/// first): the refusal is held for the capture that opens.
pub fn media_refused(sip_call_id: &str) -> bool {
    let Some(spool) = SPOOL.get() else {
        return false;
    };
    let lost = spool.media_refused_for(sip_call_id);
    if lost {
        note_media_start_failed();
    }
    lost
}

/// [`media_refused`] for an engine `node` that does not offer capture at all
/// (`why` says what is missing): the same, and one warning per engine node
/// rather than one per call.
pub fn media_unavailable_at(sip_call_id: &str, node: &str, why: &str) {
    let first = SPOOL
        .get()
        .is_some_and(|spool| spool.first_for_node("capture_unavailable", node));
    if first {
        tracing::warn!(
            node = %node,
            "the media engine does not take this capture ({why}); calls are captured SIP only \
             and carry on (logged once per engine node)"
        );
    }
    media_refused(sip_call_id);
}

/// A script declined a capture opened on receipt (or the call was dropped
/// before any decision): its file is removed, and when an offer had carried a
/// media capture request the engine is told to stop it, its file deleted when
/// reported.
fn discard_declined(spool: &Spool, sip_call_id: &str) {
    if spool.discard_declined(sip_call_id) == Some(true) || spool.decline_offered(sip_call_id) {
        crate::dispatcher::b2bua_capture_media_stop(sip_call_id);
    }
}

/// The engine refused a media capture the script asked for mid-call, or could
/// not end one.
pub fn note_media_start_failed() {
    if let Some(metrics) = crate::metrics::try_metrics() {
        metrics
            .pcap_spool_media_total
            .with_label_values(&["engine_refused"])
            .inc();
    }
}

/// Whether a call whose script leaves `media` out is captured with its media
/// (`capture.pcap.default: sip_and_media`).
pub fn default_media() -> bool {
    SPOOL.get().is_some_and(|spool| spool.default_media())
}

/// Whether a script may ask for media capture: the node has a spool and its
/// media backend is siphon-rtp.
pub fn media_available() -> bool {
    SPOOL.get().is_some_and(|spool| spool.media_available())
}

/// The media engine closed a call's capture file (`pcap_finalized`): when the
/// SIP side is complete the two are merged, else whichever comes first waits for
/// the other. Without a spool nothing is waiting for it.
pub fn media_finalized(report: MediaFinalized) {
    match SPOOL.get() {
        Some(spool) => spool.media_finalized(report),
        None => tracing::debug!(
            name = %report.name,
            "media capture file reported with no pcap spool configured; left as it is"
        ),
    }
}

/// A call siphon places itself (`originate`) has no script to decide: with
/// `capture.pcap.default` on it is captured from the INVITE it sends, which
/// the outbound tap writes. Ends with the call, like any other.
pub fn begin_originated(sip_call_id: &str) {
    let Some(spool) = SPOOL.get() else {
        return;
    };
    if spool.default_on() {
        if let Some(call) = spool.begin(CaptureMode::B2bua, sip_call_id, None) {
            spool.apply_media_decision(&call, None);
        }
        // The INVITE is not in hand here, and goes out through the tap.
        spool.take_initial_pending(sip_call_id);
    }
}

/// A leg moved from one call to another (an attended transfer's colleague):
/// its Call-ID follows it into the capture of the call it joined, when that
/// call has one. `target_call_ids` are the Call-IDs the joined call is known by.
pub fn adopt_leg(target_call_ids: &[&str], moved_call_id: &str) {
    if !is_live() {
        return;
    }
    if let Some(spool) = SPOOL.get() {
        spool.rehome(target_call_ids, moved_call_id);
    }
}

/// A new leg of a captured call (a B-leg): it gets its own capture, in its own
/// file named after its Call-ID, grouped with the call's. A no-op, at the cost
/// of the gate, when nothing is being captured.
#[inline]
pub fn add_leg(a_leg_sip_call_id: &str, leg_sip_call_id: &str) {
    if !is_live() {
        return;
    }
    if let Some(spool) = SPOOL.get() {
        spool.add_leg(a_leg_sip_call_id, leg_sip_call_id);
    }
}

/// One leg of a captured call ended while the call carries on (a failed
/// failover leg, a fork's loser, a party a replace sent away): its file is
/// finished now.
#[inline]
pub fn end_leg(leg_sip_call_id: &str) {
    if !is_live() {
        return;
    }
    if let Some(spool) = SPOOL.get() {
        spool.end_leg(leg_sip_call_id);
    }
}

/// The call ended (or the script stopped the capture): finish its file.
#[inline]
pub fn end_call(sip_call_id: &str) {
    if !is_live() {
        return;
    }
    if let Some(spool) = SPOOL.get() {
        spool.end(sip_call_id);
    }
}

/// Run retention over the spool until the process ends: a sweep every
/// `interval`, each on the blocking pool because it walks the directory tree.
pub fn spawn_retention(root: std::path::PathBuf, bounds: retention::Bounds, interval: Duration) {
    let handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let sweep_root = root.clone();
            let swept = tokio::task::spawn_blocking(move || {
                retention::sweep(&sweep_root, std::time::SystemTime::now(), bounds)
            })
            .await;
            match swept {
                Ok(report) if report.files_removed > 0 => debug!(
                    files = report.files_removed,
                    bytes = report.bytes_removed,
                    "pcap spool retention removed finished files"
                ),
                Ok(_) => {}
                Err(error) => error!("pcap spool retention sweep failed: {error}"),
            }
        }
    });
    store_retention(handle);
}

fn store_retention(handle: tokio::task::JoinHandle<()>) {
    let mut slot = match RETENTION.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    if let Some(previous) = slot.replace(handle) {
        previous.abort();
    }
}

/// Stop the retention task. Idempotent.
pub fn stop_retention() {
    let handle = match RETENTION.lock() {
        Ok(mut guard) => guard.take(),
        Err(poisoned) => poisoned.into_inner().take(),
    };
    if let Some(handle) = handle {
        handle.abort();
    }
}

/// Build the spool settings from the validated configuration.
///
/// `media_backend_is_siphon_rtp` is whether the node's media backend is the
/// one that can capture media; the configuration refuses `sip_and_media`
/// without it, and a script's `media=True` is refused at the call.
pub fn settings_from_config(
    config: &crate::config::PcapCaptureConfig,
    media_backend_is_siphon_rtp: bool,
) -> SpoolSettings {
    SpoolSettings {
        directory: std::path::PathBuf::from(&config.directory),
        layout: config.layout.clone(),
        default_on: config.default != crate::config::PcapDefaultMode::Off,
        open_call_max: Duration::from_secs(config.open_call_max_secs),
        queue_messages: config.queue_messages,
        close_linger: Duration::from_secs(2),
        include_diameter: config.includes(crate::config::PcapSignalling::Diameter),
        include_sbi: config.includes(crate::config::PcapSignalling::Sbi),
        modes: FileModes {
            file: config.file_mode_bits(),
            directory: config.directory_mode_bits(),
        },
        media: MediaSettings {
            default_media: config.default == crate::config::PcapDefaultMode::SipAndMedia,
            payload: config.media_payload_policy(),
            merge: config.merge_enabled(),
            wait: config.media_wait(),
            available: media_backend_is_siphon_rtp,
        },
    }
}

/// The retention bounds the configuration asks for.
pub fn bounds_from_config(config: &crate::config::PcapCaptureConfig) -> retention::Bounds {
    let retention = &config.retention;
    retention::Bounds {
        max_age: (retention.max_age_hours > 0)
            .then(|| Duration::from_secs(retention.max_age_hours.saturating_mul(3600))),
        max_total_bytes: (retention.max_total_size_mb > 0)
            .then(|| retention.max_total_size_mb.saturating_mul(1024 * 1024)),
        // No capture is open longer than the orphan guard, and a finished one
        // waits at most for the media engine: past both, plus a margin for a
        // slow disk, a part is nobody's.
        stale_part_after: Some(
            Duration::from_secs(config.open_call_max_secs)
                + config.media_wait()
                + Duration::from_secs(600),
        ),
    }
}

/// Log which capture is warned about at startup.
pub fn log_started(config: &crate::config::PcapCaptureConfig) {
    warn!(
        directory = %config.directory,
        default = ?config.default,
        "per-call pcap capture enabled: signalling is written to files in the spool \
         directory. This is a debugging and QA record, not lawful intercept"
    );
    if config.default == crate::config::PcapDefaultMode::SipAndMedia {
        warn!(
            "capture.pcap.default is sip_and_media: the media of every call is captured, \
             which takes every call off the in-kernel/XDP fast path for its whole duration. \
             Size the media engine for all calls being relayed in userspace"
        );
    }
}

#[cfg(test)]
mod media_tests;
#[cfg(test)]
mod tests;

/// A spool installed once for the unit tests that reach it through the script
/// API, which only knows the process-wide one.
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    pub(crate) fn install_global() -> &'static Arc<Spool> {
        static DIRECTORY: OnceLock<tempfile::TempDir> = OnceLock::new();
        if let Some(spool) = global() {
            return spool;
        }
        let directory = DIRECTORY.get_or_init(|| tempfile::tempdir().expect("tempdir"));
        let settings = SpoolSettings {
            directory: directory.path().to_path_buf(),
            layout: "%Y-%m-%d/%H".to_string(),
            default_on: false,
            open_call_max: Duration::from_secs(3600),
            queue_messages: 1024,
            close_linger: Duration::ZERO,
            include_diameter: true,
            include_sbi: true,
            modes: Default::default(),
            // A node whose media backend is siphon-rtp, so `media=True` works.
            media: MediaSettings {
                available: true,
                ..MediaSettings::default()
            },
        };
        let locals = LocalAddresses::new(
            "192.0.2.1:5060".parse().expect("address"),
            std::collections::HashMap::new(),
            std::collections::HashMap::new(),
            None,
        );
        // Another test may install between the check and here; either way the
        // global is set afterwards.
        let _ = install(settings, locals);
        global().expect("installed")
    }

    /// `capture.pcap.default` switched on for the life of the guard, for a
    /// test of what happens when the script says nothing. Tests that switch
    /// it run one at a time and put it back off.
    pub(crate) struct DefaultOn {
        _serial: std::sync::MutexGuard<'static, ()>,
    }

    impl DefaultOn {
        pub(crate) fn switch(on: bool) -> Self {
            static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
            let serial = match LOCK.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            install_global().set_default_on(on);
            Self { _serial: serial }
        }
    }

    impl Drop for DefaultOn {
        fn drop(&mut self) {
            install_global().set_default_on(false);
        }
    }

    /// The finished or still-open capture files whose name starts with the
    /// capture name of `call_id`.
    pub(crate) fn files_for(call_id: &str) -> Vec<std::path::PathBuf> {
        fn walk(root: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            let Ok(entries) = std::fs::read_dir(root) else {
                return;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(&path, out);
                } else {
                    out.push(path);
                }
            }
        }
        let mut all = Vec::new();
        walk(&install_global().settings().directory, &mut all);
        let stem = naming::capture_file_name(call_id);
        all.retain(|path| {
            path.extension().is_none_or(|extension| extension != "json")
                && path
                    .file_name()
                    .is_some_and(|name| name.to_string_lossy().starts_with(&stem))
        });
        all
    }

    /// The SIP text of each packet of a capture file, whatever the framing.
    pub(crate) fn message_texts(path: &std::path::Path) -> Vec<String> {
        let bytes = std::fs::read(path).unwrap_or_default();
        let mut at = 24;
        let mut texts = Vec::new();
        while at + 16 <= bytes.len() {
            let included =
                u32::from_ne_bytes([bytes[at + 8], bytes[at + 9], bytes[at + 10], bytes[at + 11]])
                    as usize;
            let packet = &bytes[at + 16..(at + 16 + included).min(bytes.len())];
            texts.push(String::from_utf8_lossy(packet.get(42..).unwrap_or_default()).into_owned());
            at += 16 + included;
        }
        texts
    }
}
