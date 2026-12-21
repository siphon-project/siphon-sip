//! Folding the media engine's capture file into a call's SIP file.
//!
//! Both files are libpcap, `LINKTYPE_ETHERNET`, so merging is a timestamp merge
//! of whole records: a record's captured length and original length are carried
//! over as they are, which keeps a header-only audio packet (captured length
//! below original length) the way the engine wrote it. Each input is read in its
//! own byte order and either timestamp resolution; the output is written the way
//! [`PcapFile`] writes.
//!
//! The merge is streaming (a record from each side is in memory at a time), and
//! assumes each input is in time order, which both writers produce: a record that
//! is out of order inside its own file stays out of order in the output.

use std::io::{self, BufReader, Read};

use super::file::PcapFile;

const LINKTYPE_ETHERNET: u32 = 1;
/// The largest captured length accepted from either input. The SIP file's own
/// snapshot length is 262144 and the engine's 65535; a record claiming more is
/// not from either.
const MAX_CAPTURED_LENGTH: u32 = 262_144;

/// Why two files could not be merged.
#[derive(Debug, thiserror::Error)]
pub enum MergeError {
    #[error("the {file} file is not a usable pcap: {reason}")]
    Invalid { file: &'static str, reason: String },
    #[error("i/o error while merging: {0}")]
    Io(#[from] io::Error),
}

/// What a merge wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MergeReport {
    pub sip_records: u64,
    pub media_records: u64,
    /// Bytes at the end of the media file that were not a whole record (a file
    /// the engine could not finish writing); dropped.
    pub media_torn_tail_bytes: u64,
}

struct Record {
    seconds: u32,
    micros: u32,
    original_length: u32,
    data: Vec<u8>,
}

impl Record {
    fn time(&self) -> (u32, u32) {
        (self.seconds, self.micros)
    }
}

struct Reader<R: Read> {
    source: BufReader<R>,
    file: &'static str,
    big_endian: bool,
    nanoseconds: bool,
    snapshot_length: u32,
    torn_tail_bytes: u64,
}

fn invalid(file: &'static str, reason: impl Into<String>) -> MergeError {
    MergeError::Invalid {
        file,
        reason: reason.into(),
    }
}

/// Read up to `buffer.len()` bytes; the number read is below it only at the end
/// of the input.
fn read_up_to(source: &mut impl Read, buffer: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        match source.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(count) => filled += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

impl<R: Read> Reader<R> {
    fn open(source: R, file: &'static str) -> Result<Self, MergeError> {
        let mut source = BufReader::with_capacity(64 * 1024, source);
        let mut header = [0u8; 24];
        if read_up_to(&mut source, &mut header)? < header.len() {
            return Err(invalid(file, "shorter than a pcap global header"));
        }
        let magic = [header[0], header[1], header[2], header[3]];
        let (big_endian, nanoseconds) = match u32::from_le_bytes(magic) {
            0xa1b2_c3d4 => (false, false),
            0xa1b2_3c4d => (false, true),
            0xd4c3_b2a1 => (true, false),
            0x4d3c_b2a1 => (true, true),
            other => return Err(invalid(file, format!("unknown magic {other:#010x}"))),
        };
        let read_u16 = |at: usize| {
            let bytes = [header[at], header[at + 1]];
            if big_endian {
                u16::from_be_bytes(bytes)
            } else {
                u16::from_le_bytes(bytes)
            }
        };
        let read_u32 = |at: usize| {
            let bytes = [header[at], header[at + 1], header[at + 2], header[at + 3]];
            if big_endian {
                u32::from_be_bytes(bytes)
            } else {
                u32::from_le_bytes(bytes)
            }
        };
        if read_u16(4) != 2 {
            return Err(invalid(
                file,
                format!("pcap major version {}, expected 2", read_u16(4)),
            ));
        }
        let linktype = read_u32(20);
        if linktype != LINKTYPE_ETHERNET {
            return Err(invalid(
                file,
                format!("link type {linktype}, expected {LINKTYPE_ETHERNET} (Ethernet)"),
            ));
        }
        let snapshot_length = read_u32(16);
        if snapshot_length == 0 {
            return Err(invalid(file, "snapshot length 0"));
        }
        Ok(Self {
            source,
            file,
            big_endian,
            nanoseconds,
            snapshot_length: snapshot_length.min(MAX_CAPTURED_LENGTH),
            torn_tail_bytes: 0,
        })
    }

    fn u32_at(&self, header: &[u8; 16], at: usize) -> u32 {
        let bytes = [header[at], header[at + 1], header[at + 2], header[at + 3]];
        if self.big_endian {
            u32::from_be_bytes(bytes)
        } else {
            u32::from_le_bytes(bytes)
        }
    }

    /// The next whole record. A record the file ends in the middle of is not
    /// one: it is counted in `torn_tail_bytes` and reading stops.
    fn next(&mut self) -> Result<Option<Record>, MergeError> {
        let mut header = [0u8; 16];
        let read = read_up_to(&mut self.source, &mut header)?;
        if read == 0 {
            return Ok(None);
        }
        if read < header.len() {
            self.torn_tail_bytes += read as u64;
            return Ok(None);
        }
        let seconds = self.u32_at(&header, 0);
        let fraction = self.u32_at(&header, 4);
        let captured = self.u32_at(&header, 8);
        let original = self.u32_at(&header, 12);
        let micros = if self.nanoseconds {
            fraction / 1000
        } else {
            fraction
        };
        if micros >= 1_000_000 {
            return Err(invalid(
                self.file,
                format!("a record's timestamp fraction is {fraction}"),
            ));
        }
        if captured > self.snapshot_length {
            return Err(invalid(
                self.file,
                format!(
                    "a record captures {captured} bytes, above the snapshot length {}",
                    self.snapshot_length
                ),
            ));
        }
        if original < captured {
            return Err(invalid(
                self.file,
                format!("a record captures {captured} bytes of an original {original}"),
            ));
        }
        let mut data = vec![0u8; captured as usize];
        let got = read_up_to(&mut self.source, &mut data)?;
        if got < data.len() {
            self.torn_tail_bytes += (header.len() + got) as u64;
            return Ok(None);
        }
        Ok(Some(Record {
            seconds,
            micros,
            original_length: original,
            data,
        }))
    }
}

fn write(output: &mut PcapFile, record: &Record) -> io::Result<()> {
    output.write_record(
        record.seconds,
        record.micros,
        record.original_length,
        &record.data,
    )
}

/// Merge `sip` and `media` into `output` by record timestamp. On equal
/// timestamps the SIP record goes first: the signalling that set a stream up
/// precedes the first packet it carries.
///
/// An error leaves `output` partly written; the caller discards it.
pub fn merge(
    sip: impl Read,
    media: impl Read,
    output: &mut PcapFile,
) -> Result<MergeReport, MergeError> {
    let mut sip = Reader::open(sip, "SIP")?;
    let mut media = Reader::open(media, "media")?;
    let mut report = MergeReport::default();
    let mut next_sip = sip.next()?;
    let mut next_media = media.next()?;
    loop {
        let take_sip = match (&next_sip, &next_media) {
            (None, None) => break,
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (Some(from_sip), Some(from_media)) => from_sip.time() <= from_media.time(),
        };
        if take_sip {
            if let Some(record) = next_sip.take() {
                write(output, &record)?;
                report.sip_records += 1;
            }
            next_sip = sip.next()?;
        } else {
            if let Some(record) = next_media.take() {
                write(output, &record)?;
                report.media_records += 1;
            }
            next_media = media.next()?;
        }
    }
    report.media_torn_tail_bytes = media.torn_tail_bytes;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    /// A pcap file image with the given global-header parameters and records
    /// `(seconds, fraction, original_length, data)`.
    fn image(
        big_endian: bool,
        nanoseconds: bool,
        linktype: u32,
        records: &[(u32, u32, u32, &[u8])],
    ) -> Vec<u8> {
        let word = |value: u32| {
            if big_endian {
                value.to_be_bytes()
            } else {
                value.to_le_bytes()
            }
        };
        let half = |value: u16| {
            if big_endian {
                value.to_be_bytes()
            } else {
                value.to_le_bytes()
            }
        };
        let magic: u32 = if nanoseconds {
            0xa1b2_3c4d
        } else {
            0xa1b2_c3d4
        };
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&word(magic));
        bytes.extend_from_slice(&half(2));
        bytes.extend_from_slice(&half(4));
        bytes.extend_from_slice(&[0; 8]);
        bytes.extend_from_slice(&word(65_535));
        bytes.extend_from_slice(&word(linktype));
        for (seconds, fraction, original, data) in records {
            bytes.extend_from_slice(&word(*seconds));
            bytes.extend_from_slice(&word(*fraction));
            bytes.extend_from_slice(&word(data.len() as u32));
            bytes.extend_from_slice(&word(*original));
            bytes.extend_from_slice(data);
        }
        bytes
    }

    fn little(records: &[(u32, u32, u32, &[u8])]) -> Vec<u8> {
        image(false, false, 1, records)
    }

    /// Read the records back out of a finished output: `(seconds, micros,
    /// captured, original, data)`. The output is written in this machine's
    /// byte order.
    /// (seconds, micros, captured length, original length, bytes).
    type ReadBack = (u32, u32, u32, u32, Vec<u8>);

    fn read_back(path: &std::path::Path) -> Vec<ReadBack> {
        let bytes = std::fs::read(path).expect("read");
        let word = |at: usize| u32::from_ne_bytes(bytes[at..at + 4].try_into().expect("four"));
        let mut at = 24;
        let mut out = Vec::new();
        while at + 16 <= bytes.len() {
            let captured = word(at + 8) as usize;
            out.push((
                word(at),
                word(at + 4),
                word(at + 8),
                word(at + 12),
                bytes[at + 16..at + 16 + captured].to_vec(),
            ));
            at += 16 + captured;
        }
        out
    }

    fn run(sip: &[u8], media: &[u8]) -> Result<(MergeReport, Vec<ReadBack>), MergeError> {
        let directory = tempfile::tempdir().expect("tempdir");
        let mut output = PcapFile::create(directory.path(), "out").expect("create");
        let report = merge(sip, media, &mut output)?;
        let path = output.finish().expect("finish");
        Ok((report, read_back(&path)))
    }

    #[test]
    fn records_come_out_in_timestamp_order_across_both_files() {
        let sip = little(&[
            (10, 0, 3, b"inv"),
            (10, 500_000, 3, b"ack"),
            (12, 0, 3, b"bye"),
        ]);
        let media = little(&[
            (10, 100_000, 2, b"m1"),
            (10, 600_000, 2, b"m2"),
            (11, 0, 2, b"m3"),
        ]);
        let (report, records) = run(&sip, &media).expect("merges");
        let order: Vec<&[u8]> = records.iter().map(|record| record.4.as_slice()).collect();
        assert_eq!(
            order,
            [b"inv" as &[u8], b"m1", b"ack", b"m2", b"m3", b"bye"]
        );
        assert_eq!(report.sip_records, 3);
        assert_eq!(report.media_records, 3);
    }

    #[test]
    fn on_equal_timestamps_the_signalling_goes_first() {
        let sip = little(&[(5, 7, 3, b"sip")]);
        let media = little(&[(5, 7, 3, b"rtp")]);
        let (_, records) = run(&sip, &media).expect("merges");
        assert_eq!(records[0].4, b"sip");
        assert_eq!(records[1].4, b"rtp");
        // And the other way round: a SIP record is not pushed behind several
        // equal-timestamp media records.
        let media = little(&[(5, 7, 3, b"r1"), (5, 7, 3, b"r2")]);
        let (_, records) = run(&sip, &media).expect("merges");
        assert_eq!(records[0].4, b"sip");
    }

    #[test]
    fn an_empty_media_file_leaves_the_signalling_as_it_was() {
        let sip = little(&[(1, 0, 3, b"abc"), (2, 0, 3, b"def")]);
        let (report, records) = run(&sip, &little(&[])).expect("merges");
        assert_eq!(report.media_records, 0);
        assert_eq!(records.len(), 2);
        // And the reverse: no signalling, only media.
        let (report, records) = run(&little(&[]), &little(&[(1, 0, 3, b"abc")])).expect("merges");
        assert_eq!((report.sip_records, report.media_records), (0, 1));
        assert_eq!(records.len(), 1);
    }

    #[test]
    fn a_header_only_record_keeps_its_captured_and_original_lengths() {
        // The engine keeps 4 bytes of a 200-byte packet.
        let media = little(&[(3, 0, 200, b"head")]);
        let (_, records) = run(&little(&[]), &media).expect("merges");
        assert_eq!(records[0].2, 4, "captured length");
        assert_eq!(records[0].3, 200, "original length");
    }

    #[test]
    fn a_big_endian_and_a_nanosecond_media_file_are_read() {
        let media = image(true, true, 1, &[(9, 250_000_000, 2, b"ns")]);
        let sip = little(&[(9, 100_000, 3, b"sip")]);
        let (_, records) = run(&sip, &media).expect("merges");
        assert_eq!(records[1].4, b"ns");
        assert_eq!(
            (records[1].0, records[1].1),
            (9, 250_000),
            "nanoseconds become microseconds"
        );
    }

    #[test]
    fn a_torn_final_record_is_dropped_and_counted() {
        let mut media = little(&[(1, 0, 3, b"one"), (2, 0, 3, b"two")]);
        // Cut the last record's data short, as a failed write leaves it.
        media.truncate(media.len() - 2);
        let (report, records) = run(&little(&[]), &media).expect("merges");
        assert_eq!(records.len(), 1);
        assert_eq!(report.media_torn_tail_bytes, 16 + 1);
        // A torn record header is the same.
        let mut media = little(&[(1, 0, 3, b"one")]);
        media.extend_from_slice(&[1, 2, 3, 4, 5]);
        let (report, records) = run(&little(&[]), &media).expect("merges");
        assert_eq!(records.len(), 1);
        assert_eq!(report.media_torn_tail_bytes, 5);
    }

    #[test]
    fn a_file_that_is_not_a_usable_pcap_is_refused_whole() {
        for (what, bytes) in [
            ("a short file", vec![0xd4, 0xc3]),
            ("garbage", vec![0x55; 64]),
            ("another link type", image(false, false, 113, &[])),
        ] {
            let error = run(&little(&[(1, 0, 3, b"sip")]), &bytes)
                .map(|_| ())
                .expect_err(what);
            assert!(
                matches!(error, MergeError::Invalid { file: "media", .. }),
                "{what}: {error}"
            );
        }
        // The SIP side is checked the same way.
        let error = run(&[0u8; 30], &little(&[]))
            .map(|_| ())
            .expect_err("zeros");
        assert!(
            matches!(error, MergeError::Invalid { file: "SIP", .. }),
            "{error}"
        );
    }

    #[test]
    fn a_corrupt_record_refuses_the_file_instead_of_guessing() {
        // Captures more than the file's own snapshot length.
        let mut corrupt = little(&[(1, 0, 3, b"abc")]);
        corrupt[24 + 8..24 + 12].copy_from_slice(&70_000u32.to_le_bytes());
        corrupt[24 + 12..24 + 16].copy_from_slice(&70_000u32.to_le_bytes());
        run(&little(&[]), &corrupt)
            .map(|_| ())
            .expect_err("a record above the snapshot length");
        // Captures more than the original length.
        let mut inverted = little(&[(1, 0, 3, b"abc")]);
        inverted[24 + 12..24 + 16].copy_from_slice(&1u32.to_le_bytes());
        run(&little(&[]), &inverted)
            .map(|_| ())
            .expect_err("captured above original");
        // A fraction of a second above a second.
        let bad_time = little(&[(1, 2_000_000, 3, b"abc")]);
        run(&little(&[]), &bad_time)
            .map(|_| ())
            .expect_err("a fraction of 2 s");
    }

    #[test]
    fn what_this_module_writes_it_reads_back() {
        // A file `PcapFile` wrote, as the SIP side of a merge.
        let directory = tempfile::tempdir().expect("tempdir");
        let mut sip = PcapFile::create(directory.path(), "sip").expect("create");
        sip.write_packet(UNIX_EPOCH + Duration::new(100, 5_000_000), b"frame")
            .expect("write");
        let sip_path = sip.finish().expect("finish");
        let media = little(&[(100, 4_000, 2, b"m")]);
        let file = std::fs::File::open(&sip_path).expect("open");
        let mut output = PcapFile::create(directory.path(), "merged").expect("create");
        let report = merge(file, media.as_slice(), &mut output).expect("merges");
        assert_eq!((report.sip_records, report.media_records), (1, 1));
        let path = output.finish().expect("finish");
        let records = read_back(&path);
        assert_eq!(records[0].4, b"m", "the earlier media record first");
        assert_eq!(records[1].4, b"frame");
    }
}
