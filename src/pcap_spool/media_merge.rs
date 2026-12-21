//! A call's capture has two files, the SIP side siphon writes and the media
//! side the engine writes, and this is where they meet.
//!
//! The writer thread hands a finished SIP file here instead of publishing it
//! when the call's media was captured and `merge` is on. It waits, bounded, for
//! the engine's report that its file is closed (`pcap_finalized`), in either
//! order the two ends arrive in. When both are in, a dedicated merge thread (a
//! multi-hundred-megabyte merge must not stall the SIP writer) folds the media
//! file into the SIP file when this host can read it, publishes the result as
//! `<name>.pcap`, and removes the media file. In every other case (the engine is
//! on another host, `merge` is off, the engine never reports, the media file is
//! unusable) the SIP file is published as it is and the media file stays where
//! the engine wrote it, keyed by the same name.
//!
//! A report that arrives for a capture that was already published, however late,
//! finds nothing waiting for it: it is counted and logged, never merged into a
//! file that has gone, and never publishes a second copy.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tracing::{debug, error, info, warn};

use super::file::{discard_merge_output, ClosedPart, PcapFile};
use super::media::{is_media_file_of, node_of, MediaFinalized};
use super::merge::{merge, MergeError};
use super::sidecar::{self, MediaState, SidecarSeed};
use super::spool::Shared;

/// Merges queued behind the one in progress. A burst of calls ending together
/// is absorbed; past it a call's SIP file is published alone, loudly.
const MERGE_QUEUE: usize = 1024;

#[derive(Clone, Copy)]
enum Outcome {
    Merged,
    LeftSeparate,
    Missing,
    MergeFailed,
    Unmatched,
    EngineError,
    Discarded,
}

impl Outcome {
    fn label(self) -> &'static str {
        match self {
            Self::Merged => "merged",
            Self::LeftSeparate => "left_separate",
            Self::Missing => "missing",
            Self::MergeFailed => "merge_failed",
            Self::Unmatched => "unmatched",
            Self::EngineError => "engine_error",
            Self::Discarded => "discarded",
        }
    }
}

fn count(outcome: Outcome) {
    if let Some(metrics) = crate::metrics::try_metrics() {
        metrics
            .pcap_spool_media_total
            .with_label_values(&[outcome.label()])
            .inc();
    }
}

/// A media capture the script withdrew was disposed of: counted once.
fn count_discarded(shared: &Shared) {
    shared
        .media_discarded
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    count(Outcome::Discarded);
}

fn count_published() {
    if let Some(metrics) = crate::metrics::try_metrics() {
        metrics.pcap_spool_files_total.inc();
    }
}

fn count_write_error() {
    if let Some(metrics) = crate::metrics::try_metrics() {
        metrics.pcap_spool_write_errors_total.inc();
    }
}

/// The sidecar's account of a media file that is not merged into the capture.
fn left_state(media: &MediaFinalized) -> MediaState {
    MediaState::LeftSeparate {
        node: node_of(&media.name, &media.path),
        media_file: Some(media.path.clone()),
    }
}

/// Write the sidecar of a published capture, after its pcap is in place.
fn write_sidecar(
    shared: &Shared,
    seed: Option<Box<SidecarSeed>>,
    media: &MediaState,
    path: &std::path::Path,
    name: &str,
) {
    let Some(seed) = seed else {
        return;
    };
    if let Err(error) = sidecar::write(&seed, media, path, shared.settings.modes.file, true) {
        error!(
            call = name,
            "pcap spool: could not write a capture's sidecar: {error}"
        );
        count_write_error();
    }
}

/// Publish a SIP file with no media in it, and say in its sidecar what became
/// of the media.
fn publish_alone(shared: &Shared, mut closed: ClosedPart, name: &str, media: MediaState) {
    let seed = closed.sidecar.take();
    match closed.publish() {
        Ok(path) => {
            debug!(path = %path.display(), "pcap spool: capture finished");
            count_published();
            write_sidecar(shared, seed, &media, &path, name);
        }
        Err(error) => {
            error!(
                call = name,
                "pcap spool: could not finish a capture file: {error}"
            );
            count_write_error();
        }
    }
}

struct MergeJob {
    name: String,
    closed: ClosedPart,
    media: MediaFinalized,
}

enum MergeCommand {
    Job(MergeJob),
    /// Answered once every job queued before it is done.
    Barrier(flume::Sender<()>),
}

/// The thread that merges.
struct MergeThread {
    sender: Option<flume::Sender<MergeCommand>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl MergeThread {
    fn start(shared: Arc<Shared>) -> std::io::Result<Self> {
        let (sender, receiver) = flume::bounded(MERGE_QUEUE);
        let thread = std::thread::Builder::new()
            .name("pcap-merge".to_string())
            .spawn(move || {
                while let Ok(command) = receiver.recv() {
                    match command {
                        MergeCommand::Job(job) => run_job(&shared, job),
                        MergeCommand::Barrier(reply) => {
                            let _ = reply.send(());
                        }
                    }
                }
            })?;
        Ok(Self {
            sender: Some(sender),
            thread: Some(thread),
        })
    }
}

struct Awaiting {
    closed: ClosedPart,
    deadline: Instant,
}

/// The media half of the writer thread's state.
pub(super) struct MediaPending {
    shared: Arc<Shared>,
    /// Finished SIP files waiting for the engine's report, by capture name.
    awaiting: HashMap<String, Awaiting>,
    /// Reports that came before their SIP file finished, by capture name.
    early: HashMap<String, MediaFinalized>,
    /// Captures closed and handed to the finisher whose SIP file is not back
    /// yet: the engine's report for one is held like one for an open capture.
    closing: std::collections::HashSet<String>,
    /// Captures a script declined after an offer had carried them: the engine
    /// will report a file nobody wants, to be deleted when it does. By capture
    /// name, with the time past which it is no longer expected.
    strays: HashMap<String, Instant>,
    merger: Option<MergeThread>,
}

impl MediaPending {
    pub(super) fn new(shared: Arc<Shared>) -> Self {
        let merger = match MergeThread::start(Arc::clone(&shared)) {
            Ok(merger) => Some(merger),
            Err(error) => {
                error!(
                    "pcap spool: could not start the merge thread ({error}); media capture \
                     files are left beside the SIP files"
                );
                None
            }
        };
        Self {
            shared,
            awaiting: HashMap::new(),
            early: HashMap::new(),
            closing: std::collections::HashSet::new(),
            strays: HashMap::new(),
            merger,
        }
    }

    fn publish_gauge(&self) {
        self.shared
            .set_pending_media(self.awaiting.len() + self.early.len() + self.strays.len());
    }

    /// The engine reported a closed capture file. `capture_open` is whether the
    /// SIP side of that capture is still being written.
    pub(super) fn report(&mut self, report: MediaFinalized, capture_open: bool) {
        let node = report.node().unwrap_or_else(|| "unknown".to_string());
        if !report.is_clean() {
            warn!(
                call = %report.name,
                reason = report.reason,
                packets = report.packets,
                dropped = report.dropped,
                "pcap spool: the media engine's capture file is incomplete: its writer \
                 failed or fell behind, so it has gaps"
            );
            count(Outcome::EngineError);
        }
        // A file the script said no to, whether its SIP capture is gone (the
        // call was declined) or still running (media turned off by a later
        // decision).
        if self.strays.remove(&report.name).is_some() {
            self.publish_gauge();
            // Counted when the capture was withdrawn.
            discard_stray(&self.shared, &node, &report, true);
            return;
        }
        if let Some(waiting) = self.awaiting.remove(&report.name) {
            self.settle(report.name.clone(), waiting.closed, report);
            self.publish_gauge();
        } else if capture_open || self.closing.contains(&report.name) {
            self.early.insert(report.name.clone(), report);
            self.publish_gauge();
        } else if !self.shared.settings.media.merge {
            self.note_left_separate(&node, &report);
        } else {
            count(Outcome::Unmatched);
            if self.shared.first_for_node("unmatched", &node) {
                warn!(
                    node = %node,
                    call = %report.name,
                    path = %report.path.display(),
                    "pcap spool: a media capture file was reported for a call whose SIP \
                     capture is already published or never existed; it is left as it is \
                     (logged once per engine node)"
                );
            }
        }
    }

    /// The SIP file of `name` has been handed to the finisher and will be
    /// reported back through [`capture_closed`](Self::capture_closed) or
    /// [`capture_dropped`](Self::capture_dropped).
    pub(super) fn capture_closing(&mut self, name: &str) {
        self.closing.insert(name.to_string());
    }

    /// The SIP side of `name` is finished and complete on disk, and the call's
    /// media was captured: publish it with the media merged in, once the engine
    /// has reported its file.
    pub(super) fn capture_closed(&mut self, name: &str, closed: ClosedPart, now: Instant) {
        self.closing.remove(name);
        if let Some(report) = self.early.remove(name) {
            self.settle(name.to_string(), closed, report);
        } else {
            let deadline = now + self.shared.settings.media.wait;
            self.awaiting
                .insert(name.to_string(), Awaiting { closed, deadline });
        }
        self.publish_gauge();
    }

    /// The SIP side of `name` ended with no file to merge into, or is published
    /// on its own: a report that arrived early has nowhere to go.
    pub(super) fn capture_dropped(&mut self, name: &str) {
        self.closing.remove(name);
        if let Some(report) = self.early.remove(name) {
            count(Outcome::LeftSeparate);
            debug!(
                call = name,
                path = %report.path.display(),
                "pcap spool: a media file was reported for a capture that has no SIP file; left as it is"
            );
            self.publish_gauge();
        }
    }

    /// The script declined the capture, file and all. When an offer had carried
    /// the media request, the engine's file is not wanted either: deleted now
    /// if its report is already in, else when it arrives (`until` bounds the
    /// wait, which is as long as a call may stay open).
    pub(super) fn capture_declined(&mut self, name: &str, media_requested: bool, until: Instant) {
        if let Some(report) = self.early.remove(name) {
            let node = report.node().unwrap_or_else(|| "unknown".to_string());
            discard_stray(&self.shared, &node, &report, false);
        } else if media_requested {
            // The engine may never report a capture withdrawn before it began
            // (the decline came ahead of the answer), so the withdrawal is
            // counted here, once, and the file a report may still bring is
            // deleted without a second count.
            count_discarded(&self.shared);
            self.strays.insert(name.to_string(), until);
        }
        self.publish_gauge();
    }

    /// Publish the SIP files whose engine report never came.
    pub(super) fn expire(&mut self, now: Instant) {
        self.strays.retain(|_, until| *until > now);
        let due: Vec<String> = self
            .awaiting
            .iter()
            .filter(|(_, waiting)| waiting.deadline <= now)
            .map(|(name, _)| name.clone())
            .collect();
        for name in due {
            if let Some(waiting) = self.awaiting.remove(&name) {
                self.publish_missing(&name, waiting.closed);
            }
        }
        self.publish_gauge();
    }

    fn publish_missing(&self, name: &str, closed: ClosedPart) {
        warn!(
            call = name,
            wait_secs = self.shared.settings.media.wait.as_secs(),
            "pcap spool: the media engine did not report this call's capture file in \
             time; the SIP capture is published without media"
        );
        count(Outcome::Missing);
        publish_alone(&self.shared, closed, name, MediaState::Missing);
    }

    /// Shutdown: nothing more will arrive, so everything waiting is published
    /// as it is.
    pub(super) fn drain(&mut self) {
        let waiting: Vec<(String, Awaiting)> = self.awaiting.drain().collect();
        for (name, waiting) in waiting {
            self.publish_missing(&name, waiting.closed);
        }
        self.early.clear();
        self.closing.clear();
        self.strays.clear();
        self.publish_gauge();
    }

    /// The engine's file and the SIP file of one capture are both in hand:
    /// merge them, or, with merging off, publish the SIP file and leave the
    /// engine's beside it.
    fn settle(&mut self, name: String, closed: ClosedPart, report: MediaFinalized) {
        if self.shared.settings.media.merge {
            self.start_merge(name, closed, report);
            return;
        }
        let node = report.node().unwrap_or_else(|| "unknown".to_string());
        self.note_left_separate(&node, &report);
        let media = left_state(&report);
        publish_alone(&self.shared, closed, &name, media);
    }

    fn note_left_separate(&self, node: &str, report: &MediaFinalized) {
        count(Outcome::LeftSeparate);
        if self.shared.first_for_node("separate", node) {
            info!(
                node = %node,
                path = %report.path.display(),
                "pcap spool: media capture files are left beside the SIP files \
                 (capture.pcap.merge is off); this is logged once per engine node"
            );
        }
    }

    fn start_merge(&mut self, name: String, closed: ClosedPart, media: MediaFinalized) {
        let Some(sender) = self
            .merger
            .as_ref()
            .and_then(|merger| merger.sender.as_ref())
        else {
            error!(call = %name, "pcap spool: no merge thread; the SIP capture is published without media");
            count(Outcome::MergeFailed);
            let media = left_state(&media);
            publish_alone(&self.shared, closed, &name, media);
            return;
        };
        match sender.try_send(MergeCommand::Job(MergeJob {
            name: name.clone(),
            closed,
            media,
        })) {
            Ok(()) => {}
            Err(
                flume::TrySendError::Full(command) | flume::TrySendError::Disconnected(command),
            ) => {
                error!(call = %name, "pcap spool: the merge queue is full; the SIP capture is published without media");
                count(Outcome::MergeFailed);
                if let MergeCommand::Job(job) = command {
                    let media = left_state(&job.media);
                    publish_alone(&self.shared, job.closed, &name, media);
                }
            }
        }
    }

    /// Wait until every merge queued so far is done. For shutdown and tests.
    pub(super) fn barrier(&self) {
        let Some(sender) = self
            .merger
            .as_ref()
            .and_then(|merger| merger.sender.as_ref())
        else {
            return;
        };
        let (reply, wait) = flume::bounded(1);
        if sender.send(MergeCommand::Barrier(reply)).is_ok() {
            let _ = wait.recv_timeout(Duration::from_secs(30));
        }
    }

    /// Finish the merges in progress and stop the merge thread.
    pub(super) fn stop(&mut self) {
        if let Some(mut merger) = self.merger.take() {
            drop(merger.sender.take());
            if let Some(thread) = merger.thread.take() {
                let _ = thread.join();
            }
        }
    }
}

/// One merge, on the merge thread.
fn run_job(shared: &Shared, job: MergeJob) {
    let MergeJob {
        name,
        mut closed,
        media,
    } = job;
    let left = left_state(&media);
    // The engine names the file; this process deletes it after the merge. Only
    // the engine's own file shape is taken.
    if !is_media_file_of(&name, &media.path) {
        warn!(
            call = %name,
            path = %media.path.display(),
            "pcap spool: the media engine reported a path that is not its capture file \
             for this call; it is not touched and the SIP capture is published without media"
        );
        count(Outcome::MergeFailed);
        publish_alone(shared, closed, &name, left);
        return;
    }
    let node = node_of(&name, &media.path).unwrap_or_else(|| "unknown".to_string());
    let media_file = match std::fs::symlink_metadata(&media.path) {
        Ok(metadata) if metadata.is_file() => match std::fs::File::open(&media.path) {
            Ok(file) => file,
            Err(error) => {
                left_separate(shared, &node, &name, &media, &error.to_string());
                publish_alone(shared, closed, &name, left);
                return;
            }
        },
        Ok(_) => {
            warn!(
                call = %name,
                path = %media.path.display(),
                "pcap spool: the media engine's capture path is not a regular file; \
                 it is not touched and the SIP capture is published without media"
            );
            count(Outcome::MergeFailed);
            publish_alone(shared, closed, &name, left);
            return;
        }
        Err(error) => {
            left_separate(shared, &node, &name, &media, &error.to_string());
            publish_alone(shared, closed, &name, left);
            return;
        }
    };

    let seed = closed.sidecar.take();
    match merge_into_publication(closed, media_file, shared.settings.modes.file) {
        Ok((path, report)) => {
            count(Outcome::Merged);
            count_published();
            write_sidecar(
                shared,
                seed,
                &MediaState::Merged {
                    node: node.clone(),
                    packets: media.packets,
                },
                &path,
                &name,
            );
            if report.media_torn_tail_bytes > 0 {
                warn!(
                    call = %name,
                    bytes = report.media_torn_tail_bytes,
                    "pcap spool: the media capture file ends in a record the engine did not \
                     finish; that record is not in the merged file"
                );
            }
            if let Err(error) = std::fs::remove_file(&media.path) {
                warn!(
                    path = %media.path.display(),
                    "pcap spool: could not remove the media file after merging it: {error}"
                );
            }
            info!(
                path = %path.display(),
                sip_records = report.sip_records,
                media_records = report.media_records,
                engine_packets = media.packets,
                "pcap spool: capture finished with media merged"
            );
        }
        Err((mut closed, error)) => {
            closed.sidecar = seed;
            warn!(
                call = %name,
                path = %media.path.display(),
                "pcap spool: the media capture file could not be merged ({error}); the SIP \
                 capture is published without media and the media file is left as it is"
            );
            count(Outcome::MergeFailed);
            if matches!(error, MergeError::Io(_)) {
                count_write_error();
            }
            publish_alone(shared, closed, &name, left);
        }
    }
}

/// Delete the engine's file of a capture the script declined, when this host
/// can read it and it is the engine's own file: absolute, named
/// `<name>.<node>.media.pcap`, a regular file (a link is never followed). Any
/// other case leaves it for the engine's retention and counts it `unmatched`.
///
/// `counted` says the withdrawal was already counted `discarded` when the script
/// declined, so a deleted file adds nothing.
fn discard_stray(shared: &Shared, node: &str, report: &MediaFinalized, counted: bool) {
    let engine_file = is_media_file_of(&report.name, &report.path)
        && std::fs::symlink_metadata(&report.path).is_ok_and(|metadata| metadata.is_file());
    if engine_file {
        match std::fs::remove_file(&report.path) {
            Ok(()) => {
                if !counted {
                    count_discarded(shared);
                }
                debug!(
                    call = %report.name,
                    path = %report.path.display(),
                    "pcap spool: removed the media file of a capture the script declined"
                );
                return;
            }
            Err(error) => warn!(
                path = %report.path.display(),
                "pcap spool: could not remove the media file of a declined capture: {error}"
            ),
        }
    }
    count(Outcome::Unmatched);
    if shared.first_for_node("stray", node) {
        warn!(
            node = %node,
            call = %report.name,
            path = %report.path.display(),
            "pcap spool: the media engine kept a file for a capture the script declined and \
             it is not readable here; it is left for the engine's retention (logged once \
             per engine node)"
        );
    }
}

fn left_separate(shared: &Shared, node: &str, name: &str, media: &MediaFinalized, why: &str) {
    count(Outcome::LeftSeparate);
    if shared.first_for_node("unreadable", node) {
        info!(
            node = %node,
            path = %media.path.display(),
            "pcap spool: the media engine's capture file is not readable from this host \
             ({why}); both files are left, named alike. Logged once per engine node; share \
             the engine's spool with this host to have them merged"
        );
    } else {
        debug!(call = name, path = %media.path.display(), "media capture file not readable here");
    }
}

/// Merge `media_file` into the SIP file `closed` and publish the result as the
/// capture. The error carries `closed` back, untouched, so the caller can
/// publish it alone.
fn merge_into_publication(
    closed: ClosedPart,
    media_file: std::fs::File,
    file_mode: u32,
) -> Result<(std::path::PathBuf, super::merge::MergeReport), (ClosedPart, MergeError)> {
    let sip_file = match std::fs::File::open(&closed.part_path) {
        Ok(file) => file,
        Err(error) => return Err((closed, MergeError::Io(error))),
    };
    let mut output = match PcapFile::create_merge_output(&closed.final_path, file_mode) {
        Ok(output) => output,
        Err(error) => return Err((closed, MergeError::Io(error))),
    };
    let report = match merge(sip_file, media_file, &mut output) {
        Ok(report) => report,
        Err(error) => {
            drop(output);
            discard_merge_output(&closed.final_path);
            return Err((closed, error));
        }
    };
    let merged = match output.close_part() {
        Ok(merged) => merged,
        Err(error) => {
            discard_merge_output(&closed.final_path);
            return Err((closed, MergeError::Io(error)));
        }
    };
    match closed.replace_with(merged) {
        Ok(path) => Ok((path, report)),
        Err(error) => {
            discard_merge_output(&closed.final_path);
            Err((closed, MergeError::Io(error)))
        }
    }
}
