//! Every disk operation of a capture, off the thread that writes frames.
//!
//! The writer holds a capture's packets in memory ([`super::buffered`]); this
//! pool creates the file, appends to it, makes it durable and renames it. A
//! file is milliseconds on a real disk (it measured under 250 files a second
//! when finished in line with the frame writes, and the journal stalls a
//! plain `create` or `write` just the same), so at the call rates siphon is
//! built for any of it on the writer backs the queue up until calls go
//! uncaptured. The writer hands work over and goes on taking frames.
//!
//! Work for one capture always runs on the same pool thread, in the order it
//! was handed over: a long call's appends, its last job and its removal never
//! pass one another.

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use tracing::{debug, error};

use super::buffered::Pending;
use super::file::{sync_filesystem, ClosedPart, PcapFile};
use super::sidecar::{self, MediaState, SidecarSeed};

/// Threads finishing files. Their work is `fsync`-bound, not CPU-bound, so a
/// few in parallel keep the disk's queue full without a thread per call.
const THREADS: usize = 4;

/// The most files one batch syncs together, and the longest a batch waits for
/// more to arrive.
const BATCH_MAX: usize = 512;
const BATCH_WAIT: Duration = Duration::from_millis(20);

/// A switch a test closes to hold a thread at a point, and opens to release
/// it: the thread blocks on a condition variable the release wakes.
#[cfg(test)]
#[derive(Debug, Default)]
pub(super) struct Gate {
    closed: std::sync::Mutex<bool>,
    changed: std::sync::Condvar,
}

#[cfg(test)]
impl Gate {
    pub(super) fn set_closed(&self, closed: bool) {
        let mut state = self
            .closed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *state = closed;
        self.changed.notify_all();
    }

    /// Return once the gate is open.
    pub(super) fn wait_open(&self) {
        let mut state = self
            .closed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while *state {
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }
}

/// What the pool has been handed and not finished, which is what admission
/// reads: a pool that falls behind refuses new captures rather than hold
/// without bound what it is yet to write.
#[derive(Debug, Default)]
pub(super) struct Backlog {
    /// Jobs handed over and not yet complete: a published file is complete
    /// once it is renamed, a part once its report has been taken in
    /// ([`Finisher::reported`]), so a barrier that waits for zero has seen it.
    pub(super) jobs: AtomicUsize,
    /// Packet bytes held in memory anywhere: in open captures and in jobs not
    /// yet written.
    pub(super) bytes: AtomicUsize,
    /// Set by a test to the id of a capture whose appends fail from then on, as
    /// a full disk does. Ids start at 1, so zero is no capture.
    #[cfg(test)]
    pub(super) fail_appends_of: std::sync::atomic::AtomicU64,
    /// Closed by a test to keep this pool's files in the pool: the window in
    /// which a capture is closed and not yet written.
    #[cfg(test)]
    pub(super) held: Gate,
    /// A barrier waits for the pool to go idle: the pool thread that takes the
    /// backlog to zero wakes the writer, once.
    pub(super) barrier_waiting: std::sync::atomic::AtomicBool,
}

impl Backlog {
    pub(super) fn add_bytes(&self, count: usize) {
        self.bytes.fetch_add(count, Ordering::AcqRel);
    }

    pub(super) fn sub_bytes(&self, count: usize) {
        self.bytes.fetch_sub(count, Ordering::AcqRel);
    }
}

/// What to do for a capture, in the order the writer hands it over.
pub(super) enum Job {
    /// Append what a long call has buffered to its file, creating the file
    /// the first time, so a crash leaves a `.part` to salvage.
    Spill { id: u64, pending: Pending },
    /// Write out what is left, fsync, rename to the final name, then write the
    /// sidecar.
    Publish {
        id: u64,
        pending: Pending,
        sidecar: Option<Box<(SidecarSeed, MediaState)>>,
    },
    /// Write out what is left and fsync, leave it a `.part` and report it
    /// back: the media engine's file is merged into it before it is published.
    /// The sidecar seed travels with the closed part for the merge to
    /// complete.
    Part {
        id: u64,
        pending: Pending,
        sidecar: Option<Box<SidecarSeed>>,
    },
    /// The capture was declined: remove its file, if a spill created one.
    Remove { id: u64 },
}

impl Job {
    fn id(&self) -> u64 {
        match self {
            Self::Spill { id, .. }
            | Self::Publish { id, .. }
            | Self::Part { id, .. }
            | Self::Remove { id } => *id,
        }
    }

    /// Bytes this job holds in memory until it is written.
    fn bytes(&self) -> usize {
        match self {
            Self::Spill { pending, .. }
            | Self::Publish { pending, .. }
            | Self::Part { pending, .. } => pending.records.len(),
            Self::Remove { .. } => 0,
        }
    }
}

/// A [`Job::Part`] that has been closed, or has failed to be.
pub(super) struct PartOutcome {
    pub(super) name: String,
    pub(super) result: io::Result<ClosedPart>,
}

/// What a pool thread knows of a capture it has spilled.
enum Spilled {
    File(PcapFile),
    /// A write failed: what reached the file was kept, and the rest of the
    /// capture is not recorded.
    Failed,
}

pub(super) struct Finisher {
    /// One queue per thread, so everything for one capture meets in one place
    /// and runs in order.
    queues: Vec<flume::Sender<Job>>,
    threads: Vec<JoinHandle<()>>,
    backlog: Arc<Backlog>,
}

impl Finisher {
    /// Start the pool. `report` is called, on a pool thread, with each closed
    /// part, before the job counts as complete.
    pub(super) fn start(
        file_mode: u32,
        backlog: Arc<Backlog>,
        report: impl Fn(PartOutcome) + Send + Sync + 'static,
        idle: impl Fn() + Send + Sync + 'static,
    ) -> io::Result<Self> {
        let report = Arc::new(report);
        let idle = Arc::new(idle);
        let mut queues = Vec::with_capacity(THREADS);
        let mut threads = Vec::with_capacity(THREADS);
        for index in 0..THREADS {
            let (sender, receiver) = flume::unbounded::<Job>();
            queues.push(sender);
            let backlog = Arc::clone(&backlog);
            let report = Arc::clone(&report);
            let idle = Arc::clone(&idle);
            threads.push(
                std::thread::Builder::new()
                    .name(format!("pcap-finish-{index}"))
                    .spawn(move || {
                        let mut spilled = HashMap::new();
                        while let Ok(first) = receiver.recv() {
                            // Whatever else is waiting goes in the same batch:
                            // the busier the pool, the more one sync covers.
                            let mut batch = vec![first];
                            let gathered = Instant::now();
                            while batch.len() < BATCH_MAX && gathered.elapsed() < BATCH_WAIT {
                                match receiver.recv_timeout(Duration::from_millis(1)) {
                                    Ok(job) => batch.push(job),
                                    Err(_) => break,
                                }
                            }
                            #[cfg(test)]
                            backlog.held.wait_open();
                            let held: usize = batch.iter().map(Job::bytes).sum();
                            let completed = run_batch(
                                batch,
                                &mut spilled,
                                report.as_ref(),
                                &backlog,
                                file_mode,
                            );
                            backlog.sub_bytes(held);
                            let before = backlog.jobs.fetch_sub(completed, Ordering::AcqRel);
                            if before == completed
                                && backlog.barrier_waiting.swap(false, Ordering::AcqRel)
                            {
                                idle();
                            }
                        }
                    })?,
            );
        }
        Ok(Self {
            queues,
            threads,
            backlog,
        })
    }

    /// Hand `job` over. Gives it back when the pool is gone, so the caller can
    /// finish it in line rather than lose the file.
    pub(super) fn submit(&self, job: Job) -> Result<(), Box<Job>> {
        let Some(queue) = usize::try_from(job.id())
            .ok()
            .and_then(|id| self.queues.get(id % self.queues.len().max(1)))
        else {
            return Err(Box::new(job));
        };
        self.backlog.jobs.fetch_add(1, Ordering::AcqRel);
        queue.send(job).map_err(|error| {
            self.backlog.jobs.fetch_sub(1, Ordering::AcqRel);
            Box::new(error.into_inner())
        })
    }

    /// The report of a closed part has been taken in: its job is complete.
    pub(super) fn reported(&self) {
        self.backlog.jobs.fetch_sub(1, Ordering::AcqRel);
    }

    /// Jobs not yet complete.
    pub(super) fn busy(&self) -> usize {
        self.backlog.jobs.load(Ordering::Acquire)
    }

    /// Wait, up to `limit`, until every job handed over has completed.
    #[cfg(test)]
    pub(super) fn wait_idle(&self, limit: Duration) -> bool {
        let deadline = Instant::now() + limit;
        while self.busy() > 0 {
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        true
    }

    /// Finish what was handed over and stop the threads.
    pub(super) fn stop(&mut self) {
        self.queues.clear();
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

/// Everything of one capture that is to be finished in this batch.
struct Finishing {
    part: super::file::FlushedPart,
    name: String,
    publish: bool,
    seed: Option<Box<(SidecarSeed, MediaState)>>,
}

/// Run a batch: spills and removals as they come, in order; every file to be
/// finished is flushed, made durable with one sync of the file system,
/// renamed, and the renames made durable with one more. A file system that
/// cannot be synced as a whole (the call is refused) is synced file by file
/// instead. Returns how many jobs are complete: a published file is, a part is
/// once its report is taken in.
fn run_batch(
    batch: Vec<Job>,
    spilled: &mut HashMap<u64, Spilled>,
    report: &(impl Fn(PartOutcome) + ?Sized),
    backlog: &Backlog,
    file_mode: u32,
) -> usize {
    let mut flushed = Vec::with_capacity(batch.len());
    let mut completed = 0;
    for job in batch {
        match job {
            Job::Spill { id, pending } => {
                completed += 1;
                spill(spilled, backlog, id, pending);
            }
            Job::Remove { id } => {
                completed += 1;
                if let Some(Spilled::File(file)) = spilled.remove(&id) {
                    if let Err(error) = file.discard() {
                        error!("pcap spool: could not remove a discarded capture file: {error}");
                        count_write_error();
                    }
                }
            }
            Job::Publish {
                id,
                pending,
                sidecar,
            } => match last_write(spilled, backlog, id, pending) {
                Ok((part, name)) => flushed.push(Finishing {
                    part,
                    name,
                    publish: true,
                    seed: sidecar,
                }),
                // Logged where it failed; nothing is left to report on.
                Err(_) => completed += 1,
            },
            Job::Part {
                id,
                pending,
                sidecar,
            } => {
                let name = pending.name.clone();
                match last_write(spilled, backlog, id, pending) {
                    Ok((part, name)) => flushed.push(Finishing {
                        part,
                        name,
                        publish: false,
                        seed: sidecar.map(|seed| Box::new((*seed, MediaState::SipOnly))),
                    }),
                    Err(error) => report(PartOutcome {
                        name,
                        result: Err(error),
                    }),
                }
            }
        }
    }
    let Some(any) = flushed.first().map(|first| first.part.handle().try_clone()) else {
        return completed;
    };
    let whole = any.and_then(|handle| sync_filesystem(&handle));
    let mut renamed_in = None;
    for Finishing {
        part,
        name,
        publish,
        seed,
    } in flushed
    {
        let synced = match &whole {
            Ok(()) => Ok(part.closed),
            Err(_) => part.sync(),
        };
        let mut closed = match synced {
            Ok(closed) => closed,
            Err(error) => {
                fail(&name, &error);
                if publish {
                    completed += 1;
                } else {
                    report(PartOutcome {
                        name,
                        result: Err(error),
                    });
                }
                continue;
            }
        };
        if publish {
            let packets = closed.packets;
            match closed.rename_only() {
                Ok(path) => {
                    renamed_in = path.parent().map(std::path::Path::to_path_buf);
                    debug!(path = %path.display(), packets, "pcap spool: capture finished");
                    if let Some((seed, media)) = seed.map(|pair| *pair) {
                        // Written after the rename and made durable by the
                        // sync below, so a sidecar never names a pcap that
                        // is not there.
                        if let Err(error) = sidecar::write(&seed, &media, &path, file_mode, false) {
                            fail(&name, &error);
                        }
                    }
                    if let Some(metrics) = crate::metrics::try_metrics() {
                        metrics.pcap_spool_files_total.inc();
                    }
                }
                Err(error) => fail(&name, &error),
            }
            completed += 1;
        } else {
            closed.sidecar = seed.map(|pair| Box::new(pair.0));
            report(PartOutcome {
                name,
                result: Ok(closed),
            });
        }
    }
    if let Some(directory) = renamed_in {
        // The renames, made durable together. Best effort, like the directory
        // sync it replaces: the files are complete either way.
        if let Ok(directory) = std::fs::File::open(directory) {
            let _ = sync_filesystem(&directory);
        }
    }
    completed
}

/// Append a long call's buffered packets to its file, creating the file the
/// first time. A failure keeps what reached the file and stops recording the
/// capture.
fn spill(spilled: &mut HashMap<u64, Spilled>, backlog: &Backlog, id: u64, pending: Pending) {
    let existing = match spilled.remove(&id) {
        Some(Spilled::Failed) => {
            spilled.insert(id, Spilled::Failed);
            return;
        }
        Some(Spilled::File(file)) => Some(file),
        None => None,
    };
    let name = pending.name.clone();
    match write_pending(backlog, id, pending, existing) {
        Ok(file) => {
            spilled.insert(id, Spilled::File(file));
        }
        Err(error) => {
            fail(&name, &error);
            spilled.insert(id, Spilled::Failed);
        }
    }
}

/// Write the last of a capture and push it to its file: the flushed file, to be
/// made durable, and its name.
fn last_write(
    spilled: &mut HashMap<u64, Spilled>,
    backlog: &Backlog,
    id: u64,
    pending: Pending,
) -> io::Result<(super::file::FlushedPart, String)> {
    let existing = match spilled.remove(&id) {
        Some(Spilled::Failed) => {
            return Err(io::Error::other(
                "an earlier write of this capture failed; what was written is kept",
            ));
        }
        Some(Spilled::File(file)) => Some(file),
        None => None,
    };
    let name = pending.name.clone();
    let file =
        write_pending(backlog, id, pending, existing).inspect_err(|error| fail(&name, error))?;
    let part = file.flush_part().inspect_err(|error| fail(&name, error))?;
    Ok((part, name))
}

fn write_pending(
    backlog: &Backlog,
    id: u64,
    pending: Pending,
    existing: Option<PcapFile>,
) -> io::Result<PcapFile> {
    #[cfg(test)]
    if existing.is_some() && backlog.fail_appends_of.load(Ordering::Acquire) == id {
        if let Some(file) = existing {
            let _ = file.salvage();
        }
        return Err(io::Error::other("a test made this append fail"));
    }
    #[cfg(not(test))]
    let _ = (backlog, id);
    pending.write_into(existing)
}

fn count_write_error() {
    if let Some(metrics) = crate::metrics::try_metrics() {
        metrics.pcap_spool_write_errors_total.inc();
    }
}

fn fail(name: &str, error: &io::Error) {
    error!(
        call = name,
        "pcap spool: could not finish a capture file: {error}"
    );
    if let Some(metrics) = crate::metrics::try_metrics() {
        metrics.pcap_spool_write_errors_total.inc();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pcap_spool::buffered::Buffered;
    use crate::pcap_spool::file::FileModes;
    use std::sync::Mutex;
    use std::time::SystemTime;

    fn buffered(directory: &std::path::Path, name: &str) -> Buffered {
        let mut capture = Buffered::new(
            directory.to_path_buf(),
            name.to_string(),
            FileModes::default(),
        );
        capture.push(SystemTime::now(), &[1u8; 60]);
        capture
    }

    fn pending(directory: &std::path::Path, name: &str) -> Pending {
        buffered(directory, name).into_pending()
    }

    fn start(report: impl Fn(PartOutcome) + Send + Sync + 'static) -> (Finisher, Arc<Backlog>) {
        let backlog = Arc::new(Backlog::default());
        let finisher = Finisher::start(0o600, Arc::clone(&backlog), report, || {}).expect("starts");
        (finisher, backlog)
    }

    fn count(directory: &std::path::Path, extension: &str) -> usize {
        std::fs::read_dir(directory)
            .expect("read")
            .flatten()
            .filter(|entry| entry.path().extension().is_some_and(|ext| ext == extension))
            .count()
    }

    fn packets_in(path: &std::path::Path) -> usize {
        let bytes = std::fs::read(path).expect("read");
        let mut at = 24;
        let mut packets = 0;
        while at + 16 <= bytes.len() {
            let length =
                u32::from_ne_bytes([bytes[at + 8], bytes[at + 9], bytes[at + 10], bytes[at + 11]])
                    as usize;
            at += 16 + length;
            packets += 1;
        }
        assert_eq!(at, bytes.len(), "no torn record");
        packets
    }

    #[test]
    fn published_files_appear_and_the_pool_goes_idle() {
        let directory = tempfile::tempdir().expect("tempdir");
        let (mut finisher, backlog) = start(|_| {});
        for index in 0..20u64 {
            let name = format!("c{index}");
            let pending = pending(directory.path(), &name);
            backlog.add_bytes(pending.records.len());
            assert!(finisher
                .submit(Job::Publish {
                    id: index,
                    pending,
                    sidecar: None,
                })
                .is_ok());
        }
        assert!(finisher.wait_idle(Duration::from_secs(10)));
        finisher.stop();
        assert_eq!(finisher.busy(), 0);
        assert_eq!(backlog.bytes.load(Ordering::Acquire), 0, "memory released");
        assert_eq!(count(directory.path(), "pcap"), 20);
        assert_eq!(count(directory.path(), "part"), 0);
    }

    #[test]
    fn a_closed_part_is_reported_before_the_job_counts_as_done() {
        let directory = tempfile::tempdir().expect("tempdir");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        let (mut finisher, _) = start(move |outcome| {
            sink.lock().expect("lock").push((
                outcome.name.clone(),
                outcome.result.as_ref().map(|part| part.packets).ok(),
            ));
        });
        assert!(finisher
            .submit(Job::Part {
                id: 1,
                pending: pending(directory.path(), "held"),
                sidecar: None,
            })
            .is_ok());
        let started = Instant::now();
        while seen.lock().expect("lock").is_empty() && started.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(
            *seen.lock().expect("lock"),
            vec![("held".to_string(), Some(1))]
        );
        assert_eq!(
            finisher.busy(),
            1,
            "complete only once the report is taken in"
        );
        finisher.reported();
        assert_eq!(finisher.busy(), 0);
        assert!(directory.path().join("held.part").exists(), "left a part");
        finisher.stop();
    }

    #[test]
    fn a_stopped_pool_hands_the_job_back() {
        let directory = tempfile::tempdir().expect("tempdir");
        let (mut finisher, _) = start(|_| {});
        finisher.stop();
        let job = Job::Publish {
            id: 1,
            pending: pending(directory.path(), "late"),
            sidecar: None,
        };
        let Err(Job::Publish { pending, .. }) = finisher.submit(job).map_err(|job| *job) else {
            panic!("the job comes back");
        };
        let file = pending.write_into(None).expect("written in line");
        assert!(file.finish().is_ok(), "so the caller can finish it in line");
        assert_eq!(finisher.busy(), 0);
    }

    #[test]
    fn a_published_file_gets_its_sidecar_after_the_rename_and_a_part_gets_none() {
        let directory = tempfile::tempdir().expect("tempdir");
        let (mut finisher, _) = start(|_| {});
        let seed = |name: &str| SidecarSeed {
            call_id: "call@example.test".to_string(),
            leg: "a".to_string(),
            sip_call_id: "call@example.test".to_string(),
            file: format!("{name}.pcap"),
            legs: Vec::new(),
            started: SystemTime::now(),
            ended: SystemTime::now(),
            packets: 1,
            diameter_messages: 0,
            sbi_messages: 0,
            dropped: 0,
        };
        assert!(finisher
            .submit(Job::Publish {
                id: 1,
                pending: pending(directory.path(), "done"),
                sidecar: Some(Box::new((seed("done"), MediaState::SipOnly))),
            })
            .is_ok());
        assert!(finisher.wait_idle(Duration::from_secs(10)));
        finisher.stop();
        assert!(directory.path().join("done.pcap").exists());
        let text = std::fs::read_to_string(directory.path().join("done.json")).expect("sidecar");
        assert!(text.contains("\"media\": \"sip_only\""), "{text}");
        assert!(!directory.path().join("done.json.part").exists());
    }

    #[test]
    fn no_file_exists_until_a_job_for_the_capture_is_run() {
        let directory = tempfile::tempdir().expect("tempdir");
        let (mut finisher, _) = start(|_| {});
        let _held = buffered(directory.path(), "quiet");
        assert_eq!(
            std::fs::read_dir(directory.path()).expect("read").count(),
            0,
            "a capture in memory leaves nothing on disk"
        );
        finisher.stop();
    }

    #[test]
    fn spills_append_in_order_and_the_last_job_finishes_the_same_file() {
        let directory = tempfile::tempdir().expect("tempdir");
        let (mut finisher, _) = start(|_| {});
        let mut capture = buffered(directory.path(), "long");
        let first = capture.take_spill(Instant::now());
        assert!(finisher
            .submit(Job::Spill {
                id: 6,
                pending: first
            })
            .is_ok());
        capture.push(SystemTime::now(), &[2u8; 60]);
        let second = capture.take_spill(Instant::now());
        assert!(finisher
            .submit(Job::Spill {
                id: 6,
                pending: second
            })
            .is_ok());
        capture.push(SystemTime::now(), &[3u8; 60]);
        assert!(finisher
            .submit(Job::Publish {
                id: 6,
                pending: capture.into_pending(),
                sidecar: None,
            })
            .is_ok());
        assert!(finisher.wait_idle(Duration::from_secs(10)));
        finisher.stop();
        assert_eq!(count(directory.path(), "part"), 0);
        assert_eq!(count(directory.path(), "pcap"), 1);
        assert_eq!(packets_in(&directory.path().join("long.pcap")), 3);
    }

    #[test]
    fn a_spilled_part_is_on_disk_with_what_was_handed_over() {
        let directory = tempfile::tempdir().expect("tempdir");
        let (mut finisher, _) = start(|_| {});
        let mut capture = buffered(directory.path(), "going");
        assert!(finisher
            .submit(Job::Spill {
                id: 2,
                pending: capture.take_spill(Instant::now())
            })
            .is_ok());
        assert!(finisher.wait_idle(Duration::from_secs(10)));
        assert_eq!(packets_in(&directory.path().join("going.part")), 1);
        finisher.stop();
    }

    #[test]
    fn removing_a_spilled_capture_deletes_its_part_and_one_never_spilled_has_none() {
        let directory = tempfile::tempdir().expect("tempdir");
        let (mut finisher, _) = start(|_| {});
        let mut capture = buffered(directory.path(), "declined");
        assert!(finisher
            .submit(Job::Spill {
                id: 4,
                pending: capture.take_spill(Instant::now())
            })
            .is_ok());
        assert!(finisher.submit(Job::Remove { id: 4 }).is_ok());
        assert!(finisher.submit(Job::Remove { id: 8 }).is_ok());
        assert!(finisher.wait_idle(Duration::from_secs(10)));
        finisher.stop();
        assert_eq!(
            std::fs::read_dir(directory.path()).expect("read").count(),
            0
        );
    }

    #[test]
    fn a_spilled_capture_whose_appends_fail_keeps_what_reached_its_file() {
        let directory = tempfile::tempdir().expect("tempdir");
        let (mut finisher, backlog) = start(|_| {});
        let id = 0x5eed_0001;
        let mut capture = buffered(directory.path(), "failing");
        assert!(finisher
            .submit(Job::Spill {
                id,
                pending: capture.take_spill(Instant::now())
            })
            .is_ok());
        assert!(finisher.wait_idle(Duration::from_secs(10)));
        backlog.fail_appends_of.store(id, Ordering::Release);
        capture.push(SystemTime::now(), &[2u8; 60]);
        assert!(finisher
            .submit(Job::Spill {
                id,
                pending: capture.take_spill(Instant::now())
            })
            .is_ok());
        capture.push(SystemTime::now(), &[3u8; 60]);
        assert!(finisher
            .submit(Job::Publish {
                id,
                pending: capture.into_pending(),
                sidecar: None,
            })
            .is_ok());
        assert!(finisher.wait_idle(Duration::from_secs(10)));
        backlog.fail_appends_of.store(0, Ordering::Release);
        finisher.stop();
        assert_eq!(count(directory.path(), "part"), 0, "no orphan part");
        assert_eq!(count(directory.path(), "pcap"), 1);
        assert_eq!(
            packets_in(&directory.path().join("failing.pcap")),
            1,
            "the packet that reached the file, and nothing after the failure"
        );
    }

    #[test]
    fn a_capture_that_cannot_be_created_is_counted_not_left_behind() {
        let directory = tempfile::tempdir().expect("tempdir");
        // A file where the capture's folder should be.
        let blocked = directory.path().join("blocked");
        std::fs::write(&blocked, b"x").expect("write");
        let (mut finisher, _) = start(|_| {});
        let pending = pending(&blocked.join("sub"), "nothing");
        assert!(finisher
            .submit(Job::Publish {
                id: 3,
                pending,
                sidecar: None,
            })
            .is_ok());
        assert!(
            finisher.wait_idle(Duration::from_secs(10)),
            "still completes"
        );
        finisher.stop();
        assert_eq!(count(directory.path(), "part"), 0);
        assert_eq!(count(directory.path(), "pcap"), 0);
    }
}
