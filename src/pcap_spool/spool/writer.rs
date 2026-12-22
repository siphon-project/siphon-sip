//! The writer thread: frames into memory, every disk operation handed to the
//! finisher pool.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use tracing::{debug, error, warn};

use super::{unix_seconds, CallPcap, Command, Shared, OVERFLOW_PATIENCE, TICK};
use crate::pcap_spool::buffered::{Buffered, SPILL_BYTES};
use crate::pcap_spool::file::PcapFile;
use crate::pcap_spool::finisher::{Finisher, Job};
use crate::pcap_spool::frame::FrameBuilder;
use crate::pcap_spool::http::{Exchange, Http2Connections};
use crate::pcap_spool::media_merge::MediaPending;
use crate::pcap_spool::naming::render_layout;
use crate::pcap_spool::sidecar::{MediaState, SidecarSeed};
use crate::transport::Transport;

pub(super) struct OpenCapture {
    call: Arc<CallPcap>,
    /// The capture's packets, in memory until the pool writes them. No file
    /// exists for a capture until the pool creates it.
    buffer: Buffered,
    builder: FrameBuilder,
    opened: Instant,
    /// When the capture was opened, for the sidecar.
    started: SystemTime,
    end_at: Option<Instant>,
    /// Frames written while the capture was provisional. They reach the frame
    /// counter once the capture is confirmed, so a discarded one counts none.
    unreported_frames: u64,
    /// Diameter messages in the file, and the frames that carry them, which
    /// the sidecar's `packets` (the SIP count) leaves out.
    diameter_messages: u64,
    diameter_frames: u64,
    /// The file's HTTP/2 connections (stream ids, prefaces) for SBI.
    http: Http2Connections,
    /// SBI messages (requests and responses) in the file, and their frames.
    sbi_messages: u64,
    sbi_frames: u64,
    /// The latest time written on an SBI flow, either direction. An exchange
    /// is queued when its response is read, so two overlapping ones on one
    /// flow can arrive with the later-sent first; its halves are stamped no
    /// earlier than what the flow already carries, so the file keeps the
    /// order the halves were framed in and no sequence or acknowledgement
    /// runs backwards in time.
    sbi_clock: HashMap<(SocketAddr, SocketAddr), SystemTime>,
}

/// One message's place on the wire, as the tap queued it.
struct Frame {
    timestamp: SystemTime,
    source: SocketAddr,
    destination: SocketAddr,
    transport: Transport,
    diameter: bool,
}

pub(super) struct Worker {
    shared: Arc<Shared>,
    open: HashMap<u64, OpenCapture>,
    /// Open captures by name, which is how the media engine's report finds one.
    by_name: HashMap<String, u64>,
    media: MediaPending,
    /// Does the `fsync` and rename of every finished file, off this thread.
    finisher: Finisher,
    /// Barriers waiting for the finisher pool to have written everything.
    barriers: Vec<flume::Sender<()>>,
}

impl Worker {
    pub(super) fn new(
        shared: Arc<Shared>,
        sender: flume::Sender<Command>,
    ) -> std::io::Result<Self> {
        let reports = sender.clone();
        let wake = sender;
        let finisher = Finisher::start(
            shared.settings.modes.file,
            Arc::clone(&shared.backlog),
            move |outcome| {
                // Blocking is fine on a finisher thread; the writer never waits on
                // a finisher, so this cannot deadlock on a full queue.
                let _ = reports.send(Command::PartClosed(outcome));
            },
            move || {
                let _ = wake.send(Command::PoolIdle);
            },
        )?;
        Ok(Self {
            media: MediaPending::new(Arc::clone(&shared)),
            shared,
            open: HashMap::new(),
            by_name: HashMap::new(),
            finisher,
            barriers: Vec::new(),
        })
    }

    pub(super) fn run(mut self, receiver: &flume::Receiver<Command>) {
        let mut last_housekeeping = Instant::now();
        loop {
            #[cfg(test)]
            self.shared.writer_paused.wait_open();
            match receiver.recv_timeout(TICK) {
                Ok(Command::Shutdown) => {
                    self.finish_everything(receiver);
                    return;
                }
                Ok(command) => self.handle(command),
                Err(flume::RecvTimeoutError::Timeout) => {}
                Err(flume::RecvTimeoutError::Disconnected) => {
                    self.finish_everything(receiver);
                    return;
                }
            }
            self.answer_barriers();
            if last_housekeeping.elapsed() >= TICK {
                last_housekeeping = Instant::now();
                self.housekeeping(Instant::now());
            }
        }
    }

    /// Shutdown: close every capture, let the finishers complete, take the
    /// parts they report, and publish what still waits for the engine.
    fn finish_everything(&mut self, receiver: &flume::Receiver<Command>) {
        let ids: Vec<u64> = self.open.keys().copied().collect();
        for id in ids {
            self.close(id);
        }
        // Take in the parts the finishers report until none is outstanding.
        let deadline = Instant::now() + Duration::from_secs(60);
        while self.finisher.busy() > 0 {
            match receiver.recv_timeout(Duration::from_millis(10)) {
                Ok(command @ Command::PartClosed(_)) => self.handle(command),
                Ok(_) | Err(flume::RecvTimeoutError::Timeout) => {}
                Err(flume::RecvTimeoutError::Disconnected) => break,
            }
            if Instant::now() >= deadline {
                error!("pcap spool: capture files were still being finished at shutdown");
                break;
            }
        }
        self.media.drain();
        self.media.stop();
        self.finisher.stop();
    }

    fn handle(&mut self, command: Command) {
        match command {
            Command::Open { call, started } => {
                self.shared.data_queued.fetch_sub(1, Ordering::AcqRel);
                self.open_capture(call, started);
            }
            Command::Frame {
                call_id,
                timestamp,
                source,
                destination,
                transport,
                payload,
                diameter,
            } => {
                self.shared.data_queued.fetch_sub(1, Ordering::AcqRel);
                let frame = Frame {
                    timestamp,
                    source,
                    destination,
                    transport,
                    diameter,
                };
                self.write_frame(call_id, &frame, &payload);
            }
            Command::Sbi { call_id, exchange } => {
                self.shared.data_queued.fetch_sub(1, Ordering::AcqRel);
                self.write_exchange(call_id, &exchange);
            }
            Command::End { call_id, linger } => {
                if let Some(capture) = self.open.get_mut(&call_id) {
                    let wait = if linger {
                        self.shared.settings.close_linger
                    } else {
                        Duration::ZERO
                    };
                    capture.end_at = Some(Instant::now() + wait);
                }
            }
            Command::Discard {
                call_id,
                media_requested,
            } => self.discard(call_id, media_requested),
            Command::Declined { name } => {
                let until = Instant::now()
                    + self.shared.settings.open_call_max
                    + self.shared.settings.media.wait;
                self.media.capture_declined(&name, true, until);
            }
            Command::Media(report) => {
                let capture_open = self.by_name.contains_key(&report.name);
                self.media.report(report, capture_open);
            }
            Command::PartClosed(outcome) => {
                self.finisher.reported();
                match outcome.result {
                    Ok(closed) => {
                        debug!(
                            path = %closed.part_path.display(),
                            packets = closed.packets,
                            "pcap spool: SIP capture complete, waiting for the media file"
                        );
                        self.media
                            .capture_closed(&outcome.name, closed, Instant::now());
                    }
                    Err(_) => self.media.capture_dropped(&outcome.name),
                }
            }
            Command::Barrier(reply) => {
                self.housekeeping(Instant::now());
                // Whatever the open captures hold in memory goes to the pool
                // too, so what a barrier waited for can be read from disk.
                let ids: Vec<u64> = self.open.keys().copied().collect();
                for id in ids {
                    self.spill(id, Instant::now());
                }
                // Files still being finished: the barrier is answered once
                // they have been, so what it waited for is on disk.
                self.barriers.push(reply);
                self.answer_barriers();
            }
            Command::PoolIdle | Command::Shutdown => {}
        }
    }

    /// Answer the barriers waiting for the pool, if it has nothing left to
    /// write or report. When it has, the pool thread that finishes the last
    /// job wakes this thread ([`Command::PoolIdle`]); a part still to be
    /// reported arrives as its own command.
    fn answer_barriers(&mut self) {
        if self.barriers.is_empty() {
            return;
        }
        // Raised before the look, so a pool that goes idle after it is seen
        // and one that went idle before it is not waited for.
        self.shared
            .backlog
            .barrier_waiting
            .store(true, Ordering::Release);
        if self.finisher.busy() > 0 {
            return;
        }
        self.shared
            .backlog
            .barrier_waiting
            .store(false, Ordering::Release);
        self.media.barrier();
        for reply in self.barriers.drain(..) {
            let _ = reply.send(());
        }
    }

    fn open_capture(&mut self, call: Arc<CallPcap>, started: SystemTime) {
        let settings = &self.shared.settings;
        let directory = settings
            .directory
            .join(render_layout(&settings.layout, unix_seconds(started)));
        let buffer = Buffered::new(directory, call.name.clone(), settings.modes);
        self.by_name.insert(call.name.clone(), call.id);
        self.open.insert(
            call.id,
            OpenCapture {
                call,
                buffer,
                builder: FrameBuilder::new(),
                opened: Instant::now(),
                started,
                end_at: None,
                unreported_frames: 0,
                diameter_messages: 0,
                diameter_frames: 0,
                http: Http2Connections::default(),
                sbi_messages: 0,
                sbi_frames: 0,
                sbi_clock: HashMap::new(),
            },
        );
    }

    /// An SBI exchange: the request at the time it was sent, the response at
    /// the time it was read, each on its own direction of the flow.
    fn write_exchange(&mut self, call_id: u64, exchange: &Exchange) {
        let Some(capture) = self.open.get_mut(&call_id) else {
            return;
        };
        capture.sbi_messages += exchange.messages();
        let (request, response) = capture.http.encode(exchange);
        let mut halves = vec![(
            exchange.requested_at,
            exchange.client,
            exchange.server,
            request,
        )];
        if let (Some((_, answered_at)), Some(response)) = (&exchange.response, response) {
            halves.push((*answered_at, exchange.server, exchange.client, response));
        }
        for (timestamp, source, destination, bytes) in halves {
            let flow = if source <= destination {
                (source, destination)
            } else {
                (destination, source)
            };
            let clock = capture.sbi_clock.entry(flow).or_insert(timestamp);
            *clock = (*clock).max(timestamp);
            let timestamp = *clock;
            for frame in capture.builder.stream_frames(source, destination, &bytes) {
                let taken = capture.buffer.push(timestamp, &frame);
                self.shared.backlog.add_bytes(taken);
                capture.unreported_frames += 1;
                capture.sbi_frames += 1;
            }
        }
        if !capture.call.provisional.load(Ordering::Acquire) {
            report_frames(capture);
        }
        if capture.buffer.memory() >= SPILL_BYTES {
            self.spill(call_id, Instant::now());
        }
    }

    fn write_frame(&mut self, call_id: u64, frame: &Frame, payload: &Bytes) {
        let Some(capture) = self.open.get_mut(&call_id) else {
            // The capture was finished after the tap found it.
            return;
        };
        let frames = if frame.diameter {
            capture.diameter_messages += 1;
            capture.builder.diameter_frames(
                frame.source,
                frame.destination,
                frame.transport == Transport::Sctp,
                payload,
            )
        } else {
            capture
                .builder
                .frames(frame.source, frame.destination, frame.transport, payload)
        };
        for bytes in frames {
            let taken = capture.buffer.push(frame.timestamp, &bytes);
            self.shared.backlog.add_bytes(taken);
            capture.unreported_frames += 1;
            if frame.diameter {
                capture.diameter_frames += 1;
            }
        }
        if !capture.call.provisional.load(Ordering::Acquire) {
            report_frames(capture);
        }
        if capture.buffer.memory() >= SPILL_BYTES {
            self.spill(call_id, Instant::now());
        }
    }

    /// Hand what a capture holds in memory to the pool, to be appended to its
    /// file (created the first time): a long call's packets reach disk while
    /// it goes on, so a crash leaves a `.part` to salvage.
    fn spill(&mut self, id: u64, now: Instant) {
        let Some(capture) = self.open.get_mut(&id) else {
            return;
        };
        if capture.buffer.memory() == 0 {
            return;
        }
        let pending = capture.buffer.take_spill(now);
        if let Err(Job::Spill { pending, .. }) = self
            .finisher
            .submit(Job::Spill { id, pending })
            .map_err(|job| *job)
        {
            // No pool to hand it to: keep it in memory for the capture's end.
            capture.buffer.restore(pending);
        }
    }

    /// Take in the control commands that found the queue full: an end must not
    /// be lost, so it takes effect at this tick. One whose capture is not open
    /// yet (its open is still queued) waits for the next tick.
    fn take_overflow(&mut self, now: Instant) {
        let set_aside = {
            let mut overflow = match self.shared.overflow.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            std::mem::take(&mut *overflow)
        };
        let mut waiting = Vec::new();
        for (since, command) in set_aside {
            let not_open_yet = match &command {
                Command::End { call_id, .. } | Command::Discard { call_id, .. } => {
                    !self.open.contains_key(call_id)
                }
                _ => false,
            };
            if not_open_yet && now.duration_since(since) < OVERFLOW_PATIENCE {
                waiting.push((since, command));
            } else {
                self.handle(command);
            }
        }
        if !waiting.is_empty() {
            let mut overflow = match self.shared.overflow.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            overflow.extend(waiting);
        }
    }

    fn housekeeping(&mut self, now: Instant) {
        self.take_overflow(now);
        let orphan_after = self.shared.settings.open_call_max;
        let spill_age = Duration::from_millis(self.shared.spill_age_millis.load(Ordering::Acquire));
        let mut due = Vec::new();
        let mut spill_due = Vec::new();
        for (id, capture) in &mut self.open {
            let closing = match capture.end_at {
                Some(end_at) => end_at <= now,
                None => now.duration_since(capture.opened) >= orphan_after,
            };
            if closing {
                if capture.end_at.is_none() {
                    warn!(
                        call = capture.call.name,
                        max_secs = orphan_after.as_secs(),
                        "pcap spool: closing a capture whose call never ended"
                    );
                }
                due.push(*id);
            } else if capture.buffer.due_for_spill(now, spill_age) {
                // A capture about to be closed hands its last packets over
                // with the close, not twice.
                spill_due.push(*id);
            }
        }
        for id in spill_due {
            self.spill(id, now);
        }
        // Later legs first: the A-leg's sidecar lists the call's files, so
        // the legs that turn out to have none are known before it is written.
        due.sort_unstable_by(|first, second| second.cmp(first));
        for id in due {
            self.close(id);
        }
        self.media.expire(now);
    }

    /// Remove the call's Call-IDs from the registry.
    fn unmap(&self, call: &Arc<CallPcap>) {
        call.ended.store(true, Ordering::Release);
        super::signalling::unbind(&self.shared, call);
        let ids: Vec<String> = call.lock_ids().drain(..).collect();
        for call_id in ids {
            self.shared
                .calls
                .remove_if(&call_id, |_, mapped| Arc::ptr_eq(mapped, call));
        }
        crate::pcap_spool::note_closed();
    }

    /// The script declined the capture opened on receipt: unmap it and delete
    /// its file. Nothing finished, nothing counted.
    fn discard(&mut self, id: u64, media_requested: bool) {
        let Some(capture) = self.open.remove(&id) else {
            return;
        };
        self.forget_name(&capture.call);
        let until =
            Instant::now() + self.shared.settings.open_call_max + self.shared.settings.media.wait;
        self.media
            .capture_declined(&capture.call.name, media_requested, until);
        self.unmap(&capture.call);
        // Nothing of a capture that never reached a file is on disk to remove.
        self.shared.backlog.sub_bytes(capture.buffer.memory());
        if capture.buffer.spilled() {
            let id = capture.call.id;
            if self.finisher.submit(Job::Remove { id }).is_err() {
                error!(
                    call = capture.call.name,
                    "pcap spool: could not remove a discarded capture file, the pool is gone"
                );
            }
        }
    }

    /// Drop the name of a closing capture, unless a newer capture of the same
    /// name (a Call-ID reused inside the linger) has taken it over: its media
    /// report must still find that one.
    fn forget_name(&mut self, call: &CallPcap) {
        if self.by_name.get(&call.name) == Some(&call.id) {
            self.by_name.remove(&call.name);
        }
    }

    /// Unmap the capture, then hand its file to the pool to be written out
    /// and finished.
    fn close(&mut self, id: u64) {
        let Some(mut capture) = self.open.remove(&id) else {
            return;
        };
        self.forget_name(&capture.call);
        self.unmap(&capture.call);
        // An unconfirmed capture that ends keeps its file, so its frames count.
        report_frames(&mut capture);
        // A call whose media the engine was asked to capture is published once
        // the engine has reported its file, so the two can be merged.
        let waits_for_media = capture.call.media_requested();
        if !waits_for_media {
            self.media.capture_dropped(&capture.call.name);
        }
        let name = capture.call.name.clone();
        let seed = capture_seed(&capture, capture.buffer.packets());
        let call = Arc::clone(&capture.call);
        let pending = capture.buffer.into_pending();
        let job = if waits_for_media {
            self.media.capture_closing(&name);
            Job::Part {
                id,
                pending,
                sidecar: Some(Box::new(seed)),
            }
        } else {
            let media = if call.media_was_refused() {
                MediaState::EngineRefused
            } else {
                MediaState::SipOnly
            };
            Job::Publish {
                id,
                pending,
                sidecar: Some(Box::new((seed, media))),
            }
        };
        // The disk work is done by the finisher threads; this one goes on
        // taking frames.
        if let Err(job) = self.finisher.submit(job).map_err(|job| *job) {
            self.finish_in_line(job);
        }
    }

    /// No pool to hand a job to: finish it here rather than lose the file.
    fn finish_in_line(&mut self, job: Job) {
        let modes = self.shared.settings.modes;
        match job {
            Job::Publish {
                pending, sidecar, ..
            } => {
                let name = pending.name.clone();
                let held = pending.records.len();
                let finished = pending.write_into(None).and_then(PcapFile::finish);
                self.shared.backlog.sub_bytes(held);
                match finished {
                    Ok(path) => {
                        if let Some((seed, media)) = sidecar.map(|pair| *pair) {
                            if let Err(error) = crate::pcap_spool::sidecar::write(
                                &seed, &media, &path, modes.file, true,
                            ) {
                                error!(
                                    call = name,
                                    "pcap spool: could not write a capture's sidecar: {error}"
                                );
                            }
                        }
                    }
                    Err(error) => error!(
                        call = name,
                        "pcap spool: could not finish a capture file: {error}"
                    ),
                }
            }
            Job::Part {
                pending, sidecar, ..
            } => {
                let name = pending.name.clone();
                let held = pending.records.len();
                let closed = pending.write_into(None).and_then(PcapFile::close_part);
                self.shared.backlog.sub_bytes(held);
                match closed {
                    Ok(mut closed) => {
                        closed.sidecar = sidecar;
                        self.media.capture_closed(&name, closed, Instant::now());
                    }
                    Err(error) => {
                        error!(
                            call = name,
                            "pcap spool: could not finish a capture file: {error}"
                        );
                        self.media.capture_dropped(&name);
                    }
                }
            }
            Job::Spill { .. } | Job::Remove { .. } => {}
        }
    }
}

/// What the sidecar of a closing capture says about it, from the group it
/// belongs to.
fn capture_seed(capture: &OpenCapture, packets: u64) -> SidecarSeed {
    let call = &capture.call;
    let group = call.group();
    let mode = call.mode();
    SidecarSeed {
        call_id: group.key().to_string(),
        leg: group.label_of(call.sip_call_id(), mode),
        sip_call_id: call.sip_call_id().to_string(),
        file: format!("{}.pcap", call.name),
        legs: group.summaries(mode),
        started: capture.started,
        ended: SystemTime::now(),
        packets: packets.saturating_sub(capture.diameter_frames + capture.sbi_frames),
        diameter_messages: capture.diameter_messages,
        sbi_messages: capture.sbi_messages,
        dropped: call.dropped.load(Ordering::Relaxed),
    }
}

fn report_frames(capture: &mut OpenCapture) {
    if capture.unreported_frames > 0 {
        if let Some(metrics) = crate::metrics::try_metrics() {
            metrics
                .pcap_spool_frames_total
                .inc_by(capture.unreported_frames);
        }
        capture.unreported_frames = 0;
    }
}
