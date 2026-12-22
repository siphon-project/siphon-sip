//! A capture held in memory until the finisher pool writes it.
//!
//! The writer thread must never wait on a disk: at the call rates siphon is
//! built for, one `create` or `write` that stalls on the journal backs the
//! queue up and calls go uncaptured. So a capture's packets are appended to a
//! buffer here, and the file does not exist until the pool, which owns every
//! disk operation, creates it: when the capture is finished, or earlier for a
//! long call (a [`Pending`] handed over to be written as it is, so a crash
//! still leaves a `.part` to salvage).

use std::io;
use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use super::file::{record_header, FileModes, PcapFile};

/// Buffered data that makes a capture worth writing out before it ends.
pub(super) const SPILL_BYTES: usize = 64 * 1024;

/// How long a capture goes without reaching a file while it has data to lose.
/// Well beyond the linger of a short call, so only a call still going gets a
/// `.part` of its own.
pub(super) const SPILL_AGE: std::time::Duration = std::time::Duration::from_secs(10);

/// Packets of one capture, encoded as libpcap records, and where they are to
/// be written. Owned by the pool once handed over.
#[derive(Debug)]
pub(super) struct Pending {
    pub(super) directory: PathBuf,
    /// The name the file is created under (made unique when taken).
    pub(super) name: String,
    pub(super) modes: FileModes,
    /// Records only: the file's global header is written when it is created.
    pub(super) records: Vec<u8>,
    /// How many records `records` holds.
    pub(super) packets: u64,
}

impl Pending {
    /// Write these records into `existing`, or into a file created for them,
    /// and push them to it. A failure leaves the file finished with what is in
    /// it (cut to its last whole packet), not an orphan `.part`.
    pub(super) fn write_into(self, existing: Option<PcapFile>) -> io::Result<PcapFile> {
        let mut file = match existing {
            Some(file) => file,
            None => PcapFile::create_with(&self.directory, &self.name, self.modes)?,
        };
        let written = file
            .append_raw(&self.records, self.packets)
            .and_then(|()| file.flush());
        match written {
            Ok(()) => Ok(file),
            Err(error) => {
                // What reached the file stays, as a recovered capture does.
                let _ = file.salvage();
                Err(error)
            }
        }
    }
}

/// One capture's packets, in memory.
#[derive(Debug)]
pub(super) struct Buffered {
    directory: PathBuf,
    name: String,
    modes: FileModes,
    records: Vec<u8>,
    /// Records in `records`.
    in_memory: u64,
    /// Records of the capture so far, written out or not.
    packets: u64,
    /// A [`Pending`] of this capture has been handed to the pool: a file
    /// exists, or soon will, and the capture's end must go to the same pool
    /// thread behind it.
    spilled: bool,
    /// When the buffer last had nothing to lose: the open, or the last spill.
    clean_since: Instant,
    /// The latest timestamp pushed, in microseconds since the epoch.
    latest: u64,
    /// A packet was pushed older than one before it: taps on several threads
    /// (SIP, a Diameter connection) stamp, then queue, and can cross. The
    /// records are put back in time order when they are taken.
    out_of_order: bool,
}

impl Buffered {
    pub(super) fn new(directory: PathBuf, name: String, modes: FileModes) -> Self {
        Self {
            directory,
            name,
            modes,
            records: Vec::new(),
            in_memory: 0,
            packets: 0,
            spilled: false,
            clean_since: Instant::now(),
            latest: 0,
            out_of_order: false,
        }
    }

    /// Append one packet stamped `timestamp`. Returns the bytes it took.
    pub(super) fn push(&mut self, timestamp: SystemTime, frame: &[u8]) -> usize {
        let since_epoch = timestamp.duration_since(UNIX_EPOCH).unwrap_or_default();
        let stamp = since_epoch.as_secs() * 1_000_000 + u64::from(since_epoch.subsec_micros());
        if stamp < self.latest {
            self.out_of_order = true;
        } else {
            self.latest = stamp;
        }
        let length = frame.len() as u32;
        let header = record_header(
            since_epoch.as_secs() as u32,
            since_epoch.subsec_micros(),
            length,
            length,
        );
        self.records.extend_from_slice(&header);
        self.records.extend_from_slice(frame);
        self.in_memory += 1;
        self.packets += 1;
        header.len() + frame.len()
    }

    /// Packets in the capture so far, written out or not.
    pub(super) fn packets(&self) -> u64 {
        self.packets
    }

    /// Bytes held in memory.
    pub(super) fn memory(&self) -> usize {
        self.records.len()
    }

    /// Whether a part of this capture has been handed to the pool.
    pub(super) fn spilled(&self) -> bool {
        self.spilled
    }

    /// Whether the data in memory should reach a file now: a lot of it, or
    /// some of it for long enough that a crash would lose a call still going.
    pub(super) fn due_for_spill(&self, now: Instant, age: std::time::Duration) -> bool {
        !self.records.is_empty()
            && (self.records.len() >= SPILL_BYTES || now.duration_since(self.clean_since) >= age)
    }

    /// Hand over what is in memory, to be appended to the capture's file.
    pub(super) fn take_spill(&mut self, now: Instant) -> Pending {
        self.spilled = true;
        self.clean_since = now;
        self.take()
    }

    /// Take back a spill the pool could not accept.
    pub(super) fn restore(&mut self, pending: Pending) {
        self.in_memory += pending.packets;
        let newer = std::mem::replace(&mut self.records, pending.records);
        self.records.extend_from_slice(&newer);
    }

    /// Everything still in memory, for the capture's last job.
    pub(super) fn into_pending(mut self) -> Pending {
        self.take()
    }

    fn take(&mut self) -> Pending {
        if std::mem::take(&mut self.out_of_order) {
            self.records = in_time_order(&self.records);
        }
        let packets = std::mem::take(&mut self.in_memory);
        Pending {
            directory: self.directory.clone(),
            name: self.name.clone(),
            modes: self.modes,
            records: std::mem::take(&mut self.records),
            packets,
        }
    }
}

/// `records` (libpcap records, native byte order) sorted by timestamp, equal
/// ones in the order they came. A record cut short is kept, last.
fn in_time_order(records: &[u8]) -> Vec<u8> {
    let field = |at: usize| {
        records.get(at..at + 4).map_or(0, |bytes| {
            u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
        })
    };
    let mut spans = Vec::new();
    let mut at = 0;
    while at + 16 <= records.len() {
        let end = (at + 16 + field(at + 8) as usize).min(records.len());
        let stamp = u64::from(field(at)) * 1_000_000 + u64::from(field(at + 4));
        spans.push((stamp, at, end));
        at = end;
    }
    spans.sort_by_key(|(stamp, _, _)| *stamp);
    let mut sorted = Vec::with_capacity(records.len());
    for (_, start, end) in spans {
        sorted.extend_from_slice(&records[start..end]);
    }
    sorted.extend_from_slice(&records[at..]);
    sorted
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn packets_pushed_out_of_time_order_are_taken_in_it() {
        let directory = tempfile::tempdir().expect("tempdir");
        let mut capture = buffered(directory.path());
        let at = |micros: u64| SystemTime::UNIX_EPOCH + Duration::from_micros(micros);
        capture.push(at(1_000_002), &[2u8; 5]);
        capture.push(at(1_000_001), &[1u8; 3]);
        capture.push(at(2_000_000), &[3u8; 7]);
        capture.push(at(1_000_002), &[4u8; 2]);
        let pending = capture.into_pending();
        let firsts: Vec<u8> = {
            let mut found = Vec::new();
            let mut offset = 0;
            while offset < pending.records.len() {
                let length = u32::from_ne_bytes(
                    pending.records[offset + 8..offset + 12]
                        .try_into()
                        .expect("four bytes"),
                ) as usize;
                found.push(pending.records[offset + 16]);
                offset += 16 + length;
            }
            found
        };
        assert_eq!(firsts, vec![1, 2, 4, 3], "by time, ties as they came");
        assert_eq!(pending.packets, 4);
    }

    #[test]
    fn packets_in_order_are_left_as_they_are() {
        let records = {
            let directory = tempfile::tempdir().expect("tempdir");
            let mut capture = buffered(directory.path());
            capture.push(SystemTime::UNIX_EPOCH + Duration::from_secs(1), &[1u8; 4]);
            capture.push(SystemTime::UNIX_EPOCH + Duration::from_secs(2), &[2u8; 4]);
            capture.into_pending().records
        };
        assert_eq!(in_time_order(&records), records);
    }

    fn buffered(directory: &std::path::Path) -> Buffered {
        Buffered::new(
            directory.to_path_buf(),
            "call".to_string(),
            FileModes::default(),
        )
    }

    #[test]
    fn pushing_touches_no_file_and_counts_what_it_holds() {
        let directory = tempfile::tempdir().expect("tempdir");
        let mut capture = buffered(directory.path());
        let taken = capture.push(SystemTime::now(), &[7u8; 60]);
        assert_eq!(taken, 16 + 60);
        assert_eq!(capture.memory(), 76);
        assert_eq!(capture.packets(), 1);
        assert_eq!(
            std::fs::read_dir(directory.path()).expect("read").count(),
            0
        );
    }

    #[test]
    fn its_records_are_the_ones_a_file_writes() {
        let directory = tempfile::tempdir().expect("tempdir");
        let at = SystemTime::UNIX_EPOCH + Duration::new(1_700_000_000, 123_000);
        let mut capture = buffered(directory.path());
        capture.push(at, &[1, 2, 3, 4]);
        let mut direct = PcapFile::create(directory.path(), "direct").expect("create");
        direct.write_packet(at, &[1, 2, 3, 4]).expect("write");
        direct.finish().expect("finish");
        let written = capture
            .into_pending()
            .write_into(None)
            .expect("written")
            .finish()
            .expect("finish");
        assert_eq!(
            std::fs::read(written).expect("read"),
            std::fs::read(directory.path().join("direct.pcap")).expect("read")
        );
    }

    #[test]
    fn it_is_due_for_a_spill_by_size_or_by_age_and_not_when_empty() {
        let directory = tempfile::tempdir().expect("tempdir");
        let mut capture = buffered(directory.path());
        let later = Instant::now() + SPILL_AGE + Duration::from_secs(1);
        assert!(
            !capture.due_for_spill(later, SPILL_AGE),
            "nothing to lose, nothing to write"
        );
        capture.push(SystemTime::now(), &[0u8; 100]);
        assert!(!capture.due_for_spill(Instant::now(), SPILL_AGE));
        assert!(capture.due_for_spill(later, SPILL_AGE));
        capture.push(SystemTime::now(), &vec![0u8; SPILL_BYTES]);
        assert!(capture.due_for_spill(Instant::now(), SPILL_AGE));
    }

    #[test]
    fn a_spill_empties_the_buffer_and_keeps_the_count() {
        let directory = tempfile::tempdir().expect("tempdir");
        let mut capture = buffered(directory.path());
        capture.push(SystemTime::now(), &[0u8; 10]);
        let pending = capture.take_spill(Instant::now());
        assert_eq!(pending.packets, 1);
        assert_eq!(capture.memory(), 0);
        assert_eq!(capture.packets(), 1);
        assert!(capture.spilled());
        capture.push(SystemTime::now(), &[0u8; 10]);
        assert_eq!(capture.packets(), 2);
        assert_eq!(capture.into_pending().packets, 1);
    }

    #[test]
    fn a_refused_spill_is_taken_back_in_order() {
        let directory = tempfile::tempdir().expect("tempdir");
        let mut capture = buffered(directory.path());
        capture.push(SystemTime::UNIX_EPOCH, &[1u8; 10]);
        let pending = capture.take_spill(Instant::now());
        capture.push(SystemTime::UNIX_EPOCH, &[2u8; 10]);
        capture.restore(pending);
        let pending = capture.into_pending();
        assert_eq!(pending.packets, 2);
        assert_eq!(pending.records[16], 1, "the earlier packet first");
        assert_eq!(pending.records[16 + 10 + 16], 2);
    }

    #[test]
    fn writing_pending_records_creates_the_file_and_continues_it() {
        let directory = tempfile::tempdir().expect("tempdir");
        let mut capture = buffered(directory.path());
        capture.push(SystemTime::now(), &[1u8; 30]);
        let file = capture
            .take_spill(Instant::now())
            .write_into(None)
            .expect("created");
        assert!(directory.path().join("call.part").exists());
        capture.push(SystemTime::now(), &[2u8; 30]);
        let file = capture
            .into_pending()
            .write_into(Some(file))
            .expect("continued");
        assert_eq!(file.packets(), 2);
        file.finish().expect("finish");
        let bytes = std::fs::read(directory.path().join("call.pcap")).expect("read");
        assert_eq!(bytes.len(), 24 + 2 * (16 + 30));
    }
}
