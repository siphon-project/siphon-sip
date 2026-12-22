//! The capture registry and its writer thread.
//!
//! The SIP path does three cheap things per message: a relaxed load (the
//! [`gate`](super::is_live)), a lookup by Call-ID, and a push on a bounded
//! queue. A dedicated writer thread holds each capture's packets in memory and
//! hands every disk operation (create, append, fsync, rename) to the finisher
//! pool, so a slow disk costs memory and then refused (counted) new captures,
//! never SIP latency and, for a capture already open, no frames.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use dashmap::mapref::entry::Entry;
use dashmap::DashMap;
use tracing::{debug, error, info, warn};

use super::buffered::SPILL_AGE;
use super::finisher::Backlog;
use super::group::Group;
use super::media::{
    CaptureDecision, CapturePayloadPolicy, CaptureRequest, MediaFinalized, MediaSettings,
};
use super::naming::capture_file_name;
use crate::transport::Transport;

mod signalling;
pub use signalling::SbiTarget;
mod writer;
use writer::Worker;

/// Room above `queue_messages` kept for the commands that must not be lost
/// (end, discard, declined, media report, barrier) when the queue of data
/// (frames and opens, which are counted against `queue_messages`) is full.
const CONTROL_HEADROOM: usize = 4096;

/// Packet bytes the spool may hold in memory (open captures and jobs the pool
/// has not written), per `queue_messages`: the default queue of 65,536 allows a
/// gigabyte, which is 40,000 captures of 25 kB, more than a ten-thousand
/// call-a-second B2BUA holds open through the linger.
const BUFFERED_BYTES_PER_MESSAGE: usize = 16 * 1024;

/// How long a must-not-lose command that found even the headroom full waits
/// for the writer's next tick to be taken in, for an end whose capture is not
/// open yet.
const OVERFLOW_PATIENCE: Duration = Duration::from_secs(10);

/// How often the writer thread wakes to flush files and run its timers when
/// nothing arrives.
const TICK: Duration = Duration::from_millis(100);

/// How a capture ends, which decides what the tap watches for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureMode {
    /// A B2BUA call: it ends when the call actor is removed.
    B2bua,
    /// A proxied call: nothing holds call state to the end, so a final answer
    /// to the BYE, or to the initial INVITE with a failure, ends it too.
    Proxy,
}

/// Fixed settings of one spool.
#[derive(Debug, Clone)]
pub struct SpoolSettings {
    pub directory: PathBuf,
    pub layout: String,
    /// Whether a call is captured when its script says nothing.
    pub default_on: bool,
    /// Orphan guard: a capture older than this is closed.
    pub open_call_max: Duration,
    pub queue_messages: usize,
    /// How long a capture stays open after its call ended, so the last
    /// retransmissions and the far leg's answer to the BYE are in the file.
    pub close_linger: Duration,
    /// Permissions of the files and folders the spool creates.
    pub modes: super::file::FileModes,
    /// The media half: defaults, per-kind policy, merge.
    pub media: MediaSettings,
    /// Whether the Diameter sessions bound to a captured call are written
    /// into its file (`capture.pcap.include`).
    pub include_diameter: bool,
    /// Whether the SBI exchanges siphon runs for a captured call (Npcf app
    /// session, Nbsf discovery, the PCF's notifications) are written into its
    /// file (`capture.pcap.include`).
    pub include_sbi: bool,
}

/// Where siphon's own end of a message is, for the synthetic headers.
#[derive(Debug, Clone)]
pub struct LocalAddresses {
    listen: HashMap<Transport, SocketAddr>,
    advertised: HashMap<Transport, String>,
    advertised_address: Option<String>,
    default: SocketAddr,
}

impl LocalAddresses {
    pub fn new(
        default: SocketAddr,
        listen: HashMap<Transport, SocketAddr>,
        advertised: HashMap<Transport, String>,
        advertised_address: Option<String>,
    ) -> Self {
        Self {
            listen,
            advertised,
            advertised_address,
            default,
        }
    }

    /// siphon's endpoint for a message on `transport`: the socket it was pinned
    /// to, else the transport's listener, else the default, a wildcard bind
    /// replaced by the advertised address (the resolution Via and HEP use).
    pub fn resolve(&self, transport: Transport, pinned: Option<SocketAddr>) -> SocketAddr {
        let base = pinned
            .or_else(|| self.listen.get(&transport).copied())
            .unwrap_or(self.default);
        crate::uac::resolve_via_addr(
            base,
            &transport,
            &self.advertised,
            self.advertised_address.as_deref(),
        )
    }
}

/// What holds a proxied call's capture open.
#[derive(Debug, Default)]
struct Holds {
    /// INVITE instances, by top Via branch.
    branches: std::collections::HashSet<String>,
    /// Holds taken with no branch to name them.
    unnamed: usize,
}

/// One call's capture, shared by every Call-ID that maps to it.
#[derive(Debug)]
pub struct CallPcap {
    id: u64,
    /// `true` for [`CaptureMode::B2bua`]. Set when the capture is confirmed: a
    /// capture opened on receipt of the INVITE does not know yet.
    b2bua: AtomicBool,
    name: String,
    /// The Call-ID this capture is of: the leg's own.
    sip_call_id: String,
    /// The call this capture belongs to, which a leg that moves to another call
    /// changes.
    group: Mutex<Arc<Group>>,
    /// Messages of this leg the writer queue had no room for.
    dropped: AtomicU64,
    /// CSeq number of the INVITE that opened a proxied call, so only that
    /// transaction's failure ends the capture, not a later re-INVITE's. `-1`
    /// when unknown.
    initial_cseq: AtomicI64,
    /// Every Call-ID this capture is registered under, the first being the
    /// one the file is named after.
    call_ids: Mutex<Vec<String>>,
    /// Opened when the INVITE arrived, before the script ran: the script's
    /// decision has not confirmed it yet, and it may still be discarded.
    provisional: AtomicBool,
    /// The dialogs of a proxied call that hold this capture (a spiral is two:
    /// the same Call-ID passes through siphon twice), each named by the top
    /// Via branch of its INVITE, so a retransmission of one INVITE is the same
    /// hold. It ends when the last lets go; a B2BUA call has one owner, the
    /// call.
    holds: Mutex<Holds>,
    ended: AtomicBool,
    initial_written: AtomicBool,
    /// Whether the engine has been handed a capture request for this call, so
    /// it will report a file the SIP side waits for.
    media_requested: AtomicBool,
    /// The engine refused this call's media capture: later commands of the
    /// call stamp no request again, and the refusal counts once.
    media_refused: AtomicBool,
    /// A script's `capture_stop()`: nothing more is taken, in flight or not.
    stopped: AtomicBool,
    /// The Diameter sessions and SBI app sessions bound to this capture, so
    /// they are unbound when it closes. `None` once it has: a late bind is
    /// refused.
    bindings: Mutex<Option<Vec<signalling::Binding>>>,
}

impl CallPcap {
    /// The file-name stem, which the media side is told as well.
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn mode(&self) -> CaptureMode {
        if self.b2bua.load(Ordering::Relaxed) {
            CaptureMode::B2bua
        } else {
            CaptureMode::Proxy
        }
    }

    fn set_mode(&self, mode: CaptureMode, initial_cseq: Option<u32>) {
        self.b2bua
            .store(mode == CaptureMode::B2bua, Ordering::Relaxed);
        if let Some(number) = initial_cseq {
            self.initial_cseq
                .store(i64::from(number), Ordering::Relaxed);
        }
    }

    /// The initial INVITE was challenged: its retry carries `next_cseq`, and
    /// that is the transaction whose failure ends the call now.
    fn expect_retry(&self, next_cseq: u32) {
        self.initial_cseq
            .store(i64::from(next_cseq), Ordering::Relaxed);
    }

    fn initial_cseq(&self) -> Option<u32> {
        u32::try_from(self.initial_cseq.load(Ordering::Relaxed)).ok()
    }

    /// Take a hold named `branch`; the same branch again is the same hold.
    fn take_hold(&self, branch: Option<&str>) {
        let mut holds = self.lock_holds();
        match branch {
            Some(branch) => {
                holds.branches.insert(branch.to_string());
            }
            None => holds.unnamed += 1,
        }
    }

    /// Let go of one of several holds. `false` when this was the last.
    fn release_hold(&self) -> bool {
        let mut holds = self.lock_holds();
        if holds.unnamed + holds.branches.len() <= 1 {
            return false;
        }
        if holds.unnamed > 0 {
            holds.unnamed -= 1;
        } else if let Some(branch) = holds.branches.iter().next().cloned() {
            holds.branches.remove(&branch);
        }
        true
    }

    fn lock_holds(&self) -> std::sync::MutexGuard<'_, Holds> {
        match self.holds.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// What the engine is asked to keep, when this call's capture includes
    /// media.
    pub fn media_policy(&self) -> Option<CapturePayloadPolicy> {
        self.group().media_policy()
    }

    pub(super) fn set_media(&self, policy: Option<CapturePayloadPolicy>) {
        self.group().set_media(policy);
    }

    pub(super) fn group(&self) -> Arc<Group> {
        match self.group.lock() {
            Ok(guard) => Arc::clone(&guard),
            Err(poisoned) => Arc::clone(&poisoned.into_inner()),
        }
    }

    fn set_group(&self, group: Arc<Group>) {
        match self.group.lock() {
            Ok(mut guard) => *guard = group,
            Err(poisoned) => *poisoned.into_inner() = group,
        }
    }

    /// The key of the call this capture is a leg of: its A-leg's Call-ID.
    pub fn group_key(&self) -> String {
        self.group().key().to_string()
    }

    /// The Call-ID of the leg this capture is of.
    pub fn sip_call_id(&self) -> &str {
        &self.sip_call_id
    }

    /// The request that puts this call's media capture on a command to the
    /// engine, or `None` when the call's capture is SIP only. Handing it out
    /// is what makes the SIP side wait for the engine's file when the call
    /// ends.
    pub fn media_request(&self) -> Option<CaptureRequest> {
        let payload = self.media_policy()?;
        self.media_requested.store(true, Ordering::Release);
        Some(CaptureRequest {
            name: self.name.clone(),
            payload,
            coverage: self.coverage(),
        })
    }

    /// A B2BUA call's engine capture is one file per leg; a proxied call's, one
    /// dialog, is one file for the call.
    pub(super) fn coverage(&self) -> siphon_rtp_proto::CaptureCoverage {
        match self.mode() {
            CaptureMode::B2bua => siphon_rtp_proto::CaptureCoverage::Leg,
            CaptureMode::Proxy => siphon_rtp_proto::CaptureCoverage::Call,
        }
    }

    /// Whether the engine refused this call's media capture.
    pub fn media_was_refused(&self) -> bool {
        self.media_refused.load(Ordering::Acquire)
    }

    /// Whether a capture request has been handed to the engine.
    pub fn media_requested(&self) -> bool {
        self.media_requested.load(Ordering::Acquire)
    }

    /// Whether any leg of this call has had its media capture requested.
    pub fn any_leg_requested_media(&self) -> bool {
        self.media_requested()
            || self
                .group()
                .live_legs()
                .iter()
                .any(|leg| leg.media_requested())
    }

    /// The engine could not take the request: nothing will be reported, so the
    /// SIP side need not wait.
    ///
    /// The call is SIP only from here: later commands stamp no request. Returns
    /// whether it had media to lose.
    pub fn media_refused(&self) -> bool {
        self.media_requested.store(false, Ordering::Release);
        let first = !self.media_refused.swap(true, Ordering::AcqRel);
        let had = first && self.media_policy().is_some();
        self.set_media(None);
        // The engine took no capture of the call: its other legs have no
        // media to wait for either, and say so in their sidecars.
        for leg in self.group().live_legs() {
            if !std::ptr::eq(Arc::as_ptr(&leg), self) {
                leg.media_requested.store(false, Ordering::Release);
                leg.media_refused.store(true, Ordering::Release);
            }
        }
        had
    }

    fn lock_ids(&self) -> std::sync::MutexGuard<'_, Vec<String>> {
        match self.call_ids.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

/// What the SIP path hands the writer thread.
enum Command {
    Open {
        call: Arc<CallPcap>,
        started: SystemTime,
    },
    Frame {
        call_id: u64,
        timestamp: SystemTime,
        source: SocketAddr,
        destination: SocketAddr,
        transport: Transport,
        payload: Bytes,
        /// A Diameter message rather than SIP: framed as its connection is
        /// and counted apart in the sidecar.
        diameter: bool,
    },
    /// One SBI exchange of a captured call, framed by the writer, which keeps
    /// the file's HTTP/2 connection state.
    Sbi {
        call_id: u64,
        exchange: Box<crate::pcap_spool::http::Exchange>,
    },
    End {
        call_id: u64,
        /// Keep taking messages for `close_linger` (a call that ended), or
        /// not (a script stopped the capture).
        linger: bool,
    },
    /// The script said no to a capture opened on receipt: remove its file.
    Discard {
        call_id: u64,
        /// An offer had carried the call's media capture request.
        media_requested: bool,
    },
    /// The engine's file of `name` is not wanted: the script said no after an
    /// offer carried the request.
    Declined {
        name: String,
    },
    /// A finisher thread closed the part file of the capture `name`, which waits
    /// for the media engine's file; or failed to.
    PartClosed(super::finisher::PartOutcome),
    /// The finisher pool went idle while a barrier waited for it.
    PoolIdle,
    /// The media engine closed a call's capture file.
    Media(MediaFinalized),
    /// Answered once everything queued before it is processed.
    Barrier(flume::Sender<()>),
    Shutdown,
}

/// State shared by the SIP path and the writer thread.
pub(super) struct Shared {
    calls: DashMap<String, Arc<CallPcap>>,
    /// Diameter Session-Id to the capture its messages go to.
    diameter: signalling::Bindings,
    /// SBI app-session id to the capture its exchanges go to.
    sbi: signalling::Bindings,
    pub(super) settings: SpoolSettings,
    /// `settings.default_on`, switchable so a test can run both defaults in
    /// one process.
    default_on: AtomicBool,
    locals: LocalAddresses,
    next_id: AtomicU64,
    dropped: AtomicU64,
    /// `settings.media.default_media`, switchable like `default_on`.
    default_media: AtomicBool,
    /// Captures waiting on the engine's file: finished SIP files waiting for
    /// its report, and reports waiting for their SIP file to finish.
    pending_media: AtomicUsize,
    /// Media captures a script withdrew, counted once each (the metric's
    /// `discarded`), readable by the unit tests, which share the metric.
    pub(super) media_discarded: AtomicU64,
    /// What has been logged once per engine node.
    logged: Mutex<std::collections::HashSet<(&'static str, String)>>,
    /// Capture names the engine refused media for before their capture opened
    /// (a proxied call's handler makes its offer first), so the capture opens
    /// SIP only. Entries older than a minute are dropped as new ones come.
    refused_early: Mutex<HashMap<String, Instant>>,
    /// Capture names an offer carried a media request for before the call's
    /// capture existed (a handler decides, offers, and the capture opens when
    /// it returns). The capture that opens, or the decline that ends the
    /// decision, finds the request here. Entries older than an hour are dropped
    /// as new ones come.
    offered_early: Mutex<HashMap<String, Instant>>,
    /// Frames and opens in the queue: what `queue_messages` bounds, exactly,
    /// so nothing but a control command can ever take the headroom.
    data_queued: AtomicUsize,
    /// What the finisher pool holds: jobs not yet complete, and the packet
    /// bytes in memory, in open captures and in jobs. Admission reads it.
    pub(super) backlog: Arc<Backlog>,
    /// How long a capture with data in memory goes without reaching a file
    /// before it is written out, in milliseconds. [`buffered::SPILL_AGE`]
    /// unless a test shortens it.
    spill_age_millis: AtomicU64,
    /// Control commands that found the queue full even of its headroom, with
    /// when they were set aside: the writer takes them in at its next tick, so
    /// an end is never lost.
    overflow: Mutex<Vec<(Instant, Command)>>,
    /// A test makes every control send fail, as a full queue does.
    #[cfg(test)]
    fail_control_sends: AtomicBool,
    /// A test holds the writer, so the queue can be filled.
    #[cfg(test)]
    writer_paused: super::finisher::Gate,
    /// Calls that could not be captured, and when that was last warned about.
    uncaptured: AtomicU64,
    uncaptured_warned: Mutex<Option<Instant>>,
}

impl Shared {
    /// `true` the first time `kind` is asked about for `node`, so a condition
    /// that repeats on every call is logged once per engine.
    pub(super) fn first_for_node(&self, kind: &'static str, node: &str) -> bool {
        let mut logged = match self.logged.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        logged.insert((kind, node.to_string()))
    }

    /// Note that the engine took no media capture for the call whose capture is
    /// named `name`, and has none open yet.
    pub(super) fn refuse_early(&self, name: &str) -> bool {
        let mut refused = match self.refused_early.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let now = Instant::now();
        refused.retain(|_, at| now.duration_since(*at) < Duration::from_secs(60));
        refused.insert(name.to_string(), now).is_none()
    }

    /// Whether `name` was refused media before its capture opened, leaving the
    /// note in place.
    pub(super) fn refused_early_for(&self, name: &str) -> bool {
        match self.refused_early.lock() {
            Ok(guard) => guard.contains_key(name),
            Err(poisoned) => poisoned.into_inner().contains_key(name),
        }
    }

    /// Whether the capture `name` was refused media before it opened; consumes
    /// the note.
    pub(super) fn take_refused_early(&self, name: &str) -> bool {
        let mut refused = match self.refused_early.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        refused.remove(name).is_some()
    }

    /// Note that an offer carried the media capture request of `name`, whose
    /// capture does not exist yet.
    pub(super) fn offer_carried_early(&self, name: &str) {
        let mut offered = match self.offered_early.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let now = Instant::now();
        offered.retain(|_, at| now.duration_since(*at) < Duration::from_secs(3600));
        offered.insert(name.to_string(), now);
    }

    /// Whether an offer carried the media capture request of `name` ahead of
    /// its capture; consumes the note.
    pub(super) fn take_offered_early(&self, name: &str) -> bool {
        let mut offered = match self.offered_early.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        offered.remove(name).is_some()
    }

    pub(super) fn offered_early_count(&self) -> usize {
        match self.offered_early.lock() {
            Ok(guard) => guard.len(),
            Err(poisoned) => poisoned.into_inner().len(),
        }
    }

    pub(super) fn refused_early_count(&self) -> usize {
        match self.refused_early.lock() {
            Ok(guard) => guard.len(),
            Err(poisoned) => poisoned.into_inner().len(),
        }
    }

    pub(super) fn set_pending_media(&self, count: usize) {
        self.pending_media.store(count, Ordering::Relaxed);
    }
}

/// A per-call capture registry with its writer thread.
pub struct Spool {
    shared: Arc<Shared>,
    sender: flume::Sender<Command>,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl std::fmt::Debug for Spool {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Spool")
            .field("directory", &self.shared.settings.directory)
            .field("open_calls", &super::live_count())
            .finish()
    }
}

fn unix_seconds(moment: SystemTime) -> i64 {
    moment
        .duration_since(UNIX_EPOCH)
        .map(|since| since.as_secs() as i64)
        .unwrap_or(0)
}

impl Spool {
    /// Start the writer thread. Leftover `.part` files of an earlier process
    /// are finished first (see [`super::recover_partial_files`]).
    pub fn start(settings: SpoolSettings, locals: LocalAddresses) -> std::io::Result<Arc<Self>> {
        let recovered = super::recover_partial_files(&settings.directory);
        if recovered > 0 {
            info!(
                files = recovered,
                "pcap spool: finished capture files a previous process left unfinished"
            );
        }
        let (sender, receiver) = flume::bounded(settings.queue_messages + CONTROL_HEADROOM);
        let shared = Arc::new(Shared {
            calls: DashMap::new(),
            diameter: signalling::Bindings::default(),
            sbi: signalling::Bindings::default(),
            default_on: AtomicBool::new(settings.default_on),
            default_media: AtomicBool::new(settings.media.default_media),
            settings,
            locals,
            next_id: AtomicU64::new(1),
            dropped: AtomicU64::new(0),
            pending_media: AtomicUsize::new(0),
            media_discarded: AtomicU64::new(0),
            logged: Mutex::new(std::collections::HashSet::new()),
            refused_early: Mutex::new(HashMap::new()),
            offered_early: Mutex::new(HashMap::new()),
            data_queued: AtomicUsize::new(0),
            backlog: Arc::new(Backlog::default()),
            spill_age_millis: AtomicU64::new(SPILL_AGE.as_millis() as u64),
            overflow: Mutex::new(Vec::new()),
            #[cfg(test)]
            fail_control_sends: AtomicBool::new(false),
            #[cfg(test)]
            writer_paused: super::finisher::Gate::default(),
            uncaptured: AtomicU64::new(0),
            uncaptured_warned: Mutex::new(None),
        });
        let worker = Worker::new(Arc::clone(&shared), sender.clone())?;
        let thread = std::thread::Builder::new()
            .name("pcap-spool".to_string())
            .spawn(move || worker.run(&receiver))?;
        Ok(Arc::new(Self {
            shared,
            sender,
            thread: Mutex::new(Some(thread)),
        }))
    }

    pub fn settings(&self) -> &SpoolSettings {
        &self.shared.settings
    }

    /// Captures currently registered (each counted once, however many Call-IDs
    /// map to it).
    pub fn open_calls(&self) -> usize {
        let mut seen = std::collections::HashSet::new();
        for entry in &self.shared.calls {
            seen.insert(entry.value().id);
        }
        seen.len()
    }

    /// Call-ID keys currently mapped, aliases included.
    pub fn mapped_call_ids(&self) -> usize {
        self.shared.calls.len()
    }

    /// Messages not recorded because the queue was full or closed.
    pub fn dropped(&self) -> u64 {
        self.shared.dropped.load(Ordering::Relaxed)
    }

    /// A call that was to be captured could not be: counted, and warned about
    /// at most once every ten seconds with how many there were since, so an
    /// overloaded writer is loud without flooding the log at call rate.
    pub(super) fn note_uncaptured(&self, sip_call_id: &str) {
        self.note_dropped();
        if let Some(metrics) = crate::metrics::try_metrics() {
            metrics.pcap_spool_uncaptured_calls_total.inc();
        }
        let missed = self.shared.uncaptured.fetch_add(1, Ordering::Relaxed) + 1;
        let mut last = match self.shared.uncaptured_warned.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if last.is_none_or(|at| at.elapsed() >= Duration::from_secs(10)) {
            *last = Some(Instant::now());
            warn!(
                call_id = sip_call_id,
                calls_since_start = missed,
                "pcap spool: the writer cannot keep up (its queue or the finisher backlog is \
                 full), calls are not being captured (logged at most every ten seconds; \
                 siphon_pcap_spool_uncaptured_calls_total counts them)"
            );
        }
    }

    /// Queue a frame or an open, if the data queue has room: past
    /// `queue_messages` it is refused, so these can never use the headroom
    /// that ends and the like depend on.
    fn send_data(&self, command: Command) -> bool {
        if self.shared.data_queued.fetch_add(1, Ordering::AcqRel)
            >= self.shared.settings.queue_messages
        {
            self.shared.data_queued.fetch_sub(1, Ordering::AcqRel);
            return false;
        }
        if self.sender.try_send(command).is_err() {
            self.shared.data_queued.fetch_sub(1, Ordering::AcqRel);
            return false;
        }
        true
    }

    /// Queue the open of a capture, if the writer has room to take it and keep
    /// every frame of what it already has open.
    ///
    /// A frame is only ever lost to a full queue, and a capture whose frames
    /// are lost is half a record. So a new capture is admitted only while there
    /// is headroom: the queue under three quarters of `queue_messages` (the
    /// rest is for the frames of the captures already open), the finisher pool
    /// with fewer than `queue_messages` jobs, and the packets held in memory
    /// under [`BUFFERED_BYTES_PER_MESSAGE`] for each of them. Past any of
    /// those the call is not captured, counted, and nothing already open
    /// loses a frame for it.
    fn send_open(&self, command: Command) -> bool {
        let limit = self.shared.settings.queue_messages;
        let queued = self.shared.data_queued.load(Ordering::Acquire);
        let backlog = &self.shared.backlog;
        if queued >= limit - limit / 4
            || backlog.jobs.load(Ordering::Acquire) >= limit
            || backlog.bytes.load(Ordering::Acquire)
                >= limit.saturating_mul(BUFFERED_BYTES_PER_MESSAGE)
        {
            return false;
        }
        self.send_data(command)
    }

    /// Queue a command that must not be lost. When even the headroom is full it
    /// is set aside for the writer's next tick; `false` only when that too is
    /// full (a bounded amount of memory), and the caller then has its own
    /// fallback.
    fn send_control(&self, command: Command) -> bool {
        #[cfg(test)]
        let refused = self.shared.fail_control_sends.load(Ordering::Acquire);
        #[cfg(not(test))]
        let refused = false;
        let command = if refused {
            command
        } else {
            match self.sender.try_send(command) {
                Ok(()) => return true,
                Err(error) => error.into_inner(),
            }
        };
        let mut overflow = match self.shared.overflow.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if overflow.len() >= CONTROL_HEADROOM {
            return false;
        }
        overflow.push((Instant::now(), command));
        true
    }

    /// Hold the writer thread (or let it go), so a test can fill the queue.
    #[cfg(test)]
    pub(crate) fn hold_writer(&self, held: bool) {
        self.shared.writer_paused.set_closed(held);
    }

    /// Make every control send fail as a full queue does (or stop doing so).
    #[cfg(test)]
    pub(crate) fn fail_control_sends(&self, failing: bool) {
        self.shared
            .fail_control_sends
            .store(failing, Ordering::Release);
    }

    /// Keep the finisher pool from writing (or let it): the window in which a
    /// capture is closed and not yet on disk.
    #[cfg(test)]
    pub(crate) fn hold_finisher(&self, held: bool) {
        self.shared.backlog.held.set_closed(held);
    }

    /// Write out a capture's packets after `age` instead of the default.
    #[cfg(test)]
    pub(crate) fn set_spill_age(&self, age: Duration) {
        self.shared
            .spill_age_millis
            .store(age.as_millis() as u64, Ordering::Release);
    }

    /// Jobs the finisher pool has been handed and not completed.
    #[cfg(test)]
    pub(crate) fn backlog_jobs(&self) -> usize {
        self.shared.backlog.jobs.load(Ordering::Acquire)
    }

    /// Packet bytes held in memory, in open captures and in the pool.
    #[cfg(test)]
    pub(crate) fn backlog_bytes(&self) -> usize {
        self.shared.backlog.bytes.load(Ordering::Acquire)
    }

    /// Frames and opens queued and not yet taken in by the writer.
    #[cfg(test)]
    pub(crate) fn data_queued(&self) -> usize {
        self.shared.data_queued.load(Ordering::Acquire)
    }

    /// Control commands set aside and not yet taken in by the writer.
    pub fn overflow_held(&self) -> usize {
        match self.shared.overflow.lock() {
            Ok(guard) => guard.len(),
            Err(poisoned) => poisoned.into_inner().len(),
        }
    }

    /// Calls that could not be captured since start.
    pub fn uncaptured(&self) -> u64 {
        self.shared.uncaptured.load(Ordering::Relaxed)
    }

    fn note_dropped(&self) {
        self.shared.dropped.fetch_add(1, Ordering::Relaxed);
        if let Some(metrics) = crate::metrics::try_metrics() {
            metrics.pcap_spool_dropped_total.inc();
        }
    }

    /// The capture `call_id` maps to, whichever of its Call-IDs that is.
    pub fn capture_of(&self, call_id: &str) -> Option<Arc<CallPcap>> {
        self.shared
            .calls
            .get(call_id)
            .map(|entry| Arc::clone(&entry))
    }

    /// Whether `call_id` has a capture.
    pub fn is_capturing(&self, call_id: &str) -> bool {
        self.shared.calls.contains_key(call_id)
    }

    /// Whether a call with no decision from its script is captured.
    pub fn default_on(&self) -> bool {
        self.shared.default_on.load(Ordering::Relaxed)
    }

    /// Switch the default (tests run both in one process).
    #[cfg(test)]
    pub(crate) fn set_default_on(&self, on: bool) {
        self.shared.default_on.store(on, Ordering::Relaxed);
    }

    /// Whether a call with no decision from its script is captured with its
    /// media (`default: sip_and_media`).
    pub fn default_media(&self) -> bool {
        self.shared.default_media.load(Ordering::Relaxed)
    }

    /// The engine took no media capture for `sip_call_id`: its capture, or the
    /// one about to open, is SIP only. Returns whether media was lost by it.
    pub fn media_refused_for(&self, sip_call_id: &str) -> bool {
        match self.capture_of(sip_call_id) {
            Some(call) => call.media_refused(),
            // The first refusal loses the media; the same call's next command
            // (its answer) refused again loses nothing more.
            None => self.shared.refuse_early(&capture_file_name(sip_call_id)),
        }
    }

    /// `true` the first time `kind` is asked about for the engine `node`.
    pub fn first_for_node(&self, kind: &'static str, node: &str) -> bool {
        self.shared.first_for_node(kind, node)
    }

    /// Make the appends to the file of the capture of `call_id` fail from now
    /// on, as a full disk does (only a capture that has spilled has a file to
    /// append to).
    #[cfg(test)]
    pub(crate) fn fail_writes(&self, call_id: &str) {
        if let Some(call) = self.capture_of(call_id) {
            self.shared
                .backlog
                .fail_appends_of
                .store(call.id, Ordering::Release);
        }
    }

    /// How many early refusals are held (drains as captures open or age out).
    pub fn refused_early_held(&self) -> usize {
        self.shared.refused_early_count()
    }

    pub(super) fn refused_early_for(&self, name: &str) -> bool {
        self.shared.refused_early_for(name)
    }

    pub(super) fn note_offer_carried_early(&self, name: &str) {
        self.shared.offer_carried_early(name);
    }

    /// How many offers are held that carried a media request ahead of their
    /// capture.
    pub fn offered_early_held(&self) -> usize {
        self.shared.offered_early_count()
    }

    /// A script declined the capture of the call `sip_call_id` after an offer
    /// had carried its media request ahead of any capture: the engine's file
    /// is not wanted, and is deleted when reported. `true` when an offer had.
    pub fn decline_offered(&self, sip_call_id: &str) -> bool {
        let name = super::naming::capture_file_name(sip_call_id);
        if !self.shared.take_offered_early(&name) {
            return false;
        }
        self.send_declined(name);
        true
    }

    fn send_declined(&self, name: String) {
        if !self.send_control(Command::Declined { name: name.clone() }) {
            error!(
                call = name,
                "pcap spool: could not queue the decline of a media capture; the engine's \
                 file is left for its retention"
            );
        }
    }

    /// Whether this node can capture media: its media backend is siphon-rtp.
    pub fn media_available(&self) -> bool {
        self.shared.settings.media.available
    }

    /// The configured per-kind media policy, before a script overrides it.
    pub fn media_payload(&self) -> CapturePayloadPolicy {
        self.shared.settings.media.payload
    }

    /// Captures waiting on the media engine's file: finished SIP files waiting
    /// for its report, and reports waiting for their SIP file. Drains to zero
    /// when every call's capture has been published.
    /// Media captures a script withdrew that this spool has disposed of.
    pub fn media_discarded(&self) -> u64 {
        self.shared.media_discarded.load(Ordering::Relaxed)
    }

    pub fn pending_media(&self) -> usize {
        self.shared.pending_media.load(Ordering::Relaxed)
    }

    /// The media engine closed a call's capture file. Cheap and non-blocking:
    /// the merge, when there is one, happens off the caller's thread.
    pub fn media_finalized(&self, report: MediaFinalized) {
        if !self.send_control(Command::Media(report)) {
            error!("pcap spool: could not queue a media capture report; the media file is left as it is");
            if let Some(metrics) = crate::metrics::try_metrics() {
                metrics
                    .pcap_spool_media_total
                    .with_label_values(&["unmatched"])
                    .inc();
            }
        }
    }

    /// Settle the media half of a call's capture to what its script decided at
    /// the INVITE: with a decision, exactly that; without one, the configured
    /// default, and whatever the call already had stays. A call on a node that
    /// cannot capture media never gets any.
    pub(super) fn apply_media_decision(
        &self,
        call: &CallPcap,
        decision: Option<CaptureDecision>,
    ) -> bool {
        if !self.media_available() {
            return false;
        }
        // Whether an offer already carried the engine a request for this call,
        // before the call's capture existed (the note) or after (the flag).
        let offered = self.shared.take_offered_early(&call.name);
        match decision {
            Some(decision) if decision.wants_media() => {
                if call.media_was_refused() || self.shared.take_refused_early(&call.name) {
                    // The engine took no capture on this call's offer: the
                    // call is marked refused (its sidecar says so, and its
                    // other legs know), not merely SIP only. The refusal was
                    // counted when it arrived.
                    call.media_refused();
                    return false;
                }
                call.set_media(Some(decision.payload.apply(self.media_payload())));
                // A handler makes its offer before the call's capture exists
                // (the capture opens once the handler has returned), so the
                // offer could not mark the capture as one the engine will
                // report; the note it left is the evidence. A proxied call's
                // decision is evidence enough.
                if offered || call.mode() == CaptureMode::Proxy {
                    call.media_requested.store(true, Ordering::Release);
                }
                false
            }
            Some(_) => {
                call.set_media(None);
                // The decision is SIP only, yet an offer carried the request
                // (the node default, or a handler that said otherwise
                // earlier): the engine's file is not wanted and it is told to
                // stop.
                let carried = offered || call.media_requested.swap(false, Ordering::AcqRel);
                if carried {
                    self.send_declined(call.name.clone());
                }
                carried
            }
            None if self.default_media() && call.media_policy().is_none() => {
                call.set_media(Some(self.media_payload()));
                false
            }
            None => false,
        }
    }

    /// Put media in the capture of a call whose SIP capture exists: from a
    /// script's `call.capture_start(media=True)`. The engine is asked once the
    /// call is anchored there (see [`CallPcap::media_request`]).
    pub fn start_media(&self, call: &CallPcap, payload: super::media::PayloadOverride) {
        call.set_media(Some(payload.apply(self.media_payload())));
    }

    /// Start capturing the call `sip_call_id`, or join the capture it already
    /// has: a capture opened on receipt of the INVITE is confirmed, and a
    /// proxied call that comes through again (a spiral) takes one more hold on
    /// it. `None` when the open command cannot be queued (the writer is gone
    /// or hopelessly behind), which is counted.
    pub fn begin(
        &self,
        mode: CaptureMode,
        sip_call_id: &str,
        initial_cseq: Option<u32>,
    ) -> Option<Arc<CallPcap>> {
        self.open(mode, sip_call_id, initial_cseq, None, false)
    }

    /// [`begin`](Self::begin) for the INVITE whose top Via branch is `branch`:
    /// a proxied call's hold is named by it, so the same INVITE joining twice
    /// (a retransmission) is one hold and a spiral's second pass, which has a
    /// branch of its own, is another.
    pub fn begin_for_branch(
        &self,
        mode: CaptureMode,
        sip_call_id: &str,
        initial_cseq: Option<u32>,
        branch: Option<&str>,
    ) -> Option<Arc<CallPcap>> {
        self.open(mode, sip_call_id, initial_cseq, branch, false)
    }

    /// Open a capture the moment an INVITE is received, before its script has
    /// decided, so the messages siphon answers with first are in the file. It
    /// stays provisional until [`begin`](Self::begin) confirms it or
    /// [`discard`](Self::discard) removes it. Does nothing when the call
    /// already has a capture. Returns whether one was opened.
    ///
    /// `mode` is the kind of call the capture is of, from receipt: what the
    /// handler's own offer asks of the media engine (a B2BUA call's capture is
    /// one file per leg, a proxied call's one for the call) is read from it.
    pub fn begin_provisional(
        &self,
        mode: CaptureMode,
        sip_call_id: &str,
        initial_cseq: Option<u32>,
        branch: Option<&str>,
    ) -> bool {
        if self.shared.calls.contains_key(sip_call_id) {
            return false;
        }
        match self.open(mode, sip_call_id, initial_cseq, branch, true) {
            Some(call) => {
                // The INVITE is written by the inbound tap that follows.
                call.initial_written.store(true, Ordering::Release);
                // With `default: sip_and_media`, the media is part of what the
                // call is captured with before its script has said anything,
                // so an offer the handler makes carries the capture.
                self.apply_media_decision(&call, None);
                true
            }
            None => false,
        }
    }

    /// Whether the capture of `call_id` is still waiting for its script.
    pub fn is_provisional(&self, call_id: &str) -> bool {
        self.shared
            .calls
            .get(call_id)
            .is_some_and(|call| call.provisional.load(Ordering::Acquire))
    }

    /// The script declined a capture opened on receipt: drop it and delete its
    /// file, leaving no finished file and no count behind. Does nothing for a
    /// capture that was confirmed. Returns whether one was discarded.
    pub fn discard(&self, call_id: &str) -> bool {
        self.discard_declined(call_id).is_some()
    }

    /// [`discard`](Self::discard), saying whether an offer had carried the
    /// call's media capture request: `Some(true)` means the engine is capturing
    /// a file nobody wants and is to be told to stop.
    pub fn discard_declined(&self, call_id: &str) -> Option<bool> {
        let call = self
            .shared
            .calls
            .get(call_id)
            .map(|entry| Arc::clone(&entry))?;
        self.discard_call(&call)
    }

    fn discard_call(&self, call: &Arc<CallPcap>) -> Option<bool> {
        if !call.provisional.load(Ordering::Acquire) || call.ended.swap(true, Ordering::AcqRel) {
            return None;
        }
        let media_requested = call.media_requested();
        if !self.send_control(Command::Discard {
            call_id: call.id,
            media_requested,
        }) {
            // Kept rather than lost: finished like any ended capture.
            error!(
                call = call.name,
                "pcap spool: could not queue the discard of a capture; its file is kept"
            );
            call.ended.store(false, Ordering::Release);
            call.provisional.store(false, Ordering::Release);
            self.finish(call);
            return None;
        }
        Some(media_requested)
    }

    fn open(
        &self,
        mode: CaptureMode,
        sip_call_id: &str,
        initial_cseq: Option<u32>,
        branch: Option<&str>,
        provisional: bool,
    ) -> Option<Arc<CallPcap>> {
        if sip_call_id.is_empty() {
            return None;
        }
        match self.shared.calls.entry(sip_call_id.to_string()) {
            Entry::Occupied(occupied) if !occupied.get().ended.load(Ordering::Relaxed) => {
                let call = occupied.get();
                if call.provisional.swap(false, Ordering::AcqRel) {
                    // Confirmed: the hold it was opened with is the call's.
                    call.set_mode(mode, initial_cseq);
                } else if mode == CaptureMode::Proxy && call.mode() == CaptureMode::Proxy {
                    call.take_hold(branch);
                }
                Some(Arc::clone(call))
            }
            entry => {
                let call = Arc::new(CallPcap {
                    id: self.shared.next_id.fetch_add(1, Ordering::Relaxed),
                    b2bua: AtomicBool::new(mode == CaptureMode::B2bua),
                    name: capture_file_name(sip_call_id),
                    sip_call_id: sip_call_id.to_string(),
                    group: Mutex::new(Group::new(sip_call_id)),
                    dropped: AtomicU64::new(0),
                    initial_cseq: AtomicI64::new(initial_cseq.map_or(-1, i64::from)),
                    call_ids: Mutex::new(vec![sip_call_id.to_string()]),
                    provisional: AtomicBool::new(provisional),
                    holds: Mutex::new(Holds::default()),
                    ended: AtomicBool::new(false),
                    initial_written: AtomicBool::new(false),
                    media_requested: AtomicBool::new(false),
                    media_refused: AtomicBool::new(false),
                    stopped: AtomicBool::new(false),
                    bindings: Mutex::new(Some(Vec::new())),
                });
                call.take_hold(branch);
                call.group().add(&call);
                // Queued while the entry is held, so no frame of this call can
                // reach the queue ahead of its open.
                let queued = self.send_open(Command::Open {
                    call: Arc::clone(&call),
                    started: SystemTime::now(),
                });
                if !queued {
                    self.note_uncaptured(sip_call_id);
                    return None;
                }
                match entry {
                    Entry::Occupied(mut occupied) => {
                        occupied.insert(Arc::clone(&call));
                    }
                    Entry::Vacant(vacant) => {
                        vacant.insert(Arc::clone(&call));
                    }
                }
                super::note_opened();
                Some(call)
            }
        }
    }

    /// Add a leg to the call `primary` belongs to: `leg_call_id` (a B-leg of a
    /// B2BUA call) gets a capture of its own, in its own file named after it,
    /// and is a member of the call's group. Nothing happens when `primary` has
    /// no capture, when the call is ending, or when `leg_call_id` already has a
    /// capture (it is left where it is).
    pub fn add_leg(&self, primary: &str, leg_call_id: &str) {
        if leg_call_id.is_empty() || leg_call_id == primary {
            return;
        }
        let Some(call) = self.capture_of(primary) else {
            return;
        };
        if call.ended.load(Ordering::Relaxed) {
            return;
        }
        let group = call.group();
        match self.shared.calls.entry(leg_call_id.to_string()) {
            Entry::Vacant(vacant) => {
                let leg = Arc::new(CallPcap {
                    id: self.shared.next_id.fetch_add(1, Ordering::Relaxed),
                    b2bua: AtomicBool::new(true),
                    name: capture_file_name(leg_call_id),
                    sip_call_id: leg_call_id.to_string(),
                    group: Mutex::new(Arc::clone(&group)),
                    dropped: AtomicU64::new(0),
                    initial_cseq: AtomicI64::new(-1),
                    call_ids: Mutex::new(vec![leg_call_id.to_string()]),
                    provisional: AtomicBool::new(false),
                    holds: Mutex::new(Holds::default()),
                    ended: AtomicBool::new(false),
                    initial_written: AtomicBool::new(true),
                    media_requested: AtomicBool::new(false),
                    media_refused: AtomicBool::new(false),
                    stopped: AtomicBool::new(false),
                    bindings: Mutex::new(Some(Vec::new())),
                });
                leg.take_hold(None);
                group.add(&leg);
                let queued = self.send_open(Command::Open {
                    call: Arc::clone(&leg),
                    started: SystemTime::now(),
                });
                if !queued {
                    group.remove(leg_call_id);
                    self.note_uncaptured(leg_call_id);
                    return;
                }
                vacant.insert(leg);
                super::note_opened();
            }
            Entry::Occupied(occupied) => {
                if !Arc::ptr_eq(&occupied.get().group(), &group) {
                    debug!(
                        call_id = leg_call_id,
                        "pcap spool: Call-ID already has a capture of another call, not added"
                    );
                }
            }
        }
    }

    /// Move `moved` (the Call-ID of a leg another call had) into the call that
    /// any of `target_call_ids` belongs to: its own capture carries on, in its
    /// own file, as a leg of the call it joined. A Call-ID with no capture of
    /// its own gets one. Nothing changes when the target has no capture, or is
    /// ending.
    pub fn rehome(&self, target_call_ids: &[&str], moved: &str) {
        if moved.is_empty() {
            return;
        }
        let Some(target) = target_call_ids
            .iter()
            .find_map(|call_id| self.capture_of(call_id))
        else {
            return;
        };
        if target.ended.load(Ordering::Relaxed) {
            return;
        }
        match self.capture_of(moved) {
            None => self.add_leg(target.sip_call_id(), moved),
            Some(leg) => {
                let joined = target.group();
                let previous = leg.group();
                if Arc::ptr_eq(&previous, &joined) {
                    return;
                }
                previous.remove(moved);
                leg.set_group(Arc::clone(&joined));
                joined.add(&leg);
            }
        }
    }

    /// Let go of the capture `call_id` maps to. A proxied call that came
    /// through siphon more than once keeps it until the last of its dialogs
    /// lets go; otherwise the file stays open for `close_linger`, then is
    /// finished. Returns whether a capture was found.
    pub fn end(&self, call_id: &str) -> bool {
        let Some(call) = self
            .shared
            .calls
            .get(call_id)
            .map(|entry| Arc::clone(&entry))
        else {
            return false;
        };
        if call.mode() == CaptureMode::Proxy && call.release_hold() {
            return true;
        }
        self.finish_call(&call);
        true
    }

    /// End every leg of a B2BUA call, or the one capture of a proxied one.
    fn finish_call(&self, call: &Arc<CallPcap>) {
        if call.mode() == CaptureMode::B2bua {
            for leg in call.group().live_legs() {
                self.finish(&leg);
            }
        }
        self.finish(call);
    }

    /// End one leg of a call on its own (a failover's failed leg, a fork's
    /// loser, a party a replace sent away): its file is finished while the
    /// call and its other legs carry on.
    pub fn end_leg(&self, leg_call_id: &str) -> bool {
        let Some(leg) = self.capture_of(leg_call_id) else {
            return false;
        };
        self.finish(&leg);
        true
    }

    fn finish(&self, call: &Arc<CallPcap>) {
        self.finish_with(call, true);
    }

    /// Stop the capture of `call_id` at a script's request: unlike the end of a
    /// call it does not linger for the messages that follow, so a BYE a second
    /// later is not in the file. Only what was queued before is written.
    pub fn stop(&self, call_id: &str) -> bool {
        let Some(call) = self
            .shared
            .calls
            .get(call_id)
            .map(|entry| Arc::clone(&entry))
        else {
            return false;
        };
        let legs = if call.mode() == CaptureMode::B2bua {
            call.group().live_legs()
        } else {
            Vec::new()
        };
        for leg in legs.iter().chain(std::iter::once(&call)) {
            leg.stopped.store(true, Ordering::Release);
            self.finish_with(leg, false);
        }
        true
    }

    fn finish_with(&self, call: &Arc<CallPcap>, linger: bool) {
        if call.ended.swap(true, Ordering::AcqRel) {
            return;
        }
        if !self.send_control(Command::End {
            call_id: call.id,
            linger,
        }) {
            // Not even set aside for the writer's next tick: the orphan guard
            // finishes it, `open_call_max` late. The queue and the set-aside
            // list are both past their bounds only when the writer is stuck.
            error!(
                call = call.name,
                "pcap spool: could not queue or set aside the end of a capture; the orphan \
                 guard will close it"
            );
            call.ended.store(false, Ordering::Release);
        }
    }

    /// Whether the INVITE that opened this capture still has to be written.
    pub fn take_initial_pending(&self, call_id: &str) -> bool {
        self.shared
            .calls
            .get(call_id)
            .is_some_and(|call| !call.initial_written.swap(true, Ordering::AcqRel))
    }

    /// Record one message of the call `call_id`, if it has a capture.
    ///
    /// `peer` is the other end; `local` is siphon's socket when known. Cheap
    /// and non-blocking: a refcount bump on the payload and a queue push.
    pub fn record(
        &self,
        call_id: &str,
        outbound: bool,
        peer: SocketAddr,
        local: Option<SocketAddr>,
        transport: Transport,
        payload: &Bytes,
    ) {
        let Some(call) = self
            .shared
            .calls
            .get(call_id)
            .map(|entry| Arc::clone(&entry))
        else {
            return;
        };
        if call.stopped.load(Ordering::Acquire) {
            return;
        }
        self.push_frame(&call, outbound, peer, local, transport, payload);
        // The end of the call is looked for whether or not the frame fitted in
        // the queue: a full queue must not leave the capture open for hours.
        // A capture still waiting for its script is looked at whatever it will
        // turn out to be: a refusal siphon sent ahead of the script ends it.
        if call.mode() != CaptureMode::Proxy && !call.provisional.load(Ordering::Acquire) {
            return;
        }
        match proxy_end(payload, call.initial_cseq(), outbound) {
            ProxyEnd::Nothing => {}
            ProxyEnd::Retry { next_cseq } => call.expect_retry(next_cseq),
            ProxyEnd::Ends => {
                // A refusal siphon sent before its script had decided anything
                // is not a call worth a file: the capture goes with it.
                if self.discard_call(&call).is_none() {
                    self.finish(&call);
                }
            }
        }
    }

    fn push_frame(
        &self,
        call: &CallPcap,
        outbound: bool,
        peer: SocketAddr,
        local: Option<SocketAddr>,
        transport: Transport,
        payload: &Bytes,
    ) {
        let local = self.shared.locals.resolve(transport, local);
        let (source, destination) = if outbound {
            (local, peer)
        } else {
            (peer, local)
        };
        let queued = self.send_data(Command::Frame {
            call_id: call.id,
            timestamp: SystemTime::now(),
            source,
            destination,
            transport,
            payload: payload.clone(),
            diameter: false,
        });
        if !queued {
            call.dropped.fetch_add(1, Ordering::Relaxed);
            self.note_dropped();
        }
    }

    /// Wait until everything queued so far has been written. For shutdown and
    /// for tests; never called on the SIP path.
    pub fn flush(&self) {
        let (reply, wait) = flume::bounded(1);
        if self.sender.send(Command::Barrier(reply)).is_ok() {
            let _ = wait.recv_timeout(Duration::from_secs(10));
        }
    }

    /// Finish every capture now and stop the writer thread.
    pub fn shutdown(&self) {
        let _ = self.sender.send(Command::Shutdown);
        let handle = match self.thread.lock() {
            Ok(mut guard) => guard.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        };
        if let Some(handle) = handle {
            let _ = handle.join();
        }
    }
}

/// What a message means for the end of a proxied call's capture.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum ProxyEnd {
    Nothing,
    /// The call is over: a final answer to its BYE, or the final failure the
    /// proxy sends the caller for the INVITE that opened it.
    Ends,
    /// The initial INVITE was challenged (401, 407, 491): the caller retries
    /// it in the same dialog with a higher CSeq, and that retry continues the
    /// same file.
    Retry {
        next_cseq: u32,
    },
}

/// Classify `payload`. Only the start line and the headers are looked at (never
/// the body, never as a whole string): this runs on the SIP thread for every
/// message of a captured proxied call.
pub(super) fn proxy_end(payload: &Bytes, initial_cseq: Option<u32>, outbound: bool) -> ProxyEnd {
    let mut lines = payload.split(|byte| *byte == b'\n');
    let Some(status) = lines
        .next()
        .and_then(|line| line.strip_prefix(b"SIP/2.0 "))
        .and_then(|rest| rest.split(|byte| byte.is_ascii_whitespace()).next())
        .and_then(|code| std::str::from_utf8(code).ok())
        .and_then(|code| code.parse::<u16>().ok())
    else {
        return ProxyEnd::Nothing;
    };
    if status < 200 {
        return ProxyEnd::Nothing;
    }
    for line in lines {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            break;
        }
        let Some(colon) = line.iter().position(|byte| *byte == b':') else {
            continue;
        };
        if !line[..colon].trim_ascii().eq_ignore_ascii_case(b"CSeq") {
            continue;
        }
        let Ok(value) = std::str::from_utf8(&line[colon + 1..]) else {
            return ProxyEnd::Nothing;
        };
        let mut parts = value.split_whitespace();
        let number = parts.next().and_then(|number| number.parse::<u32>().ok());
        return match parts.next() {
            // A challenged BYE is retried with credentials: not the end. The
            // answers that are final are a success, a timeout, or the dialog
            // being gone already.
            Some(method) if method.eq_ignore_ascii_case("BYE") => {
                if (200..300).contains(&status) || status == 408 || status == 481 {
                    ProxyEnd::Ends
                } else if status == 401 || status == 407 || status == 491 {
                    ProxyEnd::Nothing
                } else {
                    ProxyEnd::Ends
                }
            }
            Some(method) if method.eq_ignore_ascii_case("INVITE") => {
                if !(outbound && status >= 300 && number.is_some() && number == initial_cseq) {
                    ProxyEnd::Nothing
                } else if matches!(status, 401 | 407 | 491) {
                    ProxyEnd::Retry {
                        next_cseq: number.map_or(0, |number| number.saturating_add(1)),
                    }
                } else {
                    ProxyEnd::Ends
                }
            }
            _ => ProxyEnd::Nothing,
        };
    }
    ProxyEnd::Nothing
}
