//! One capture file: libpcap, `LINKTYPE_ETHERNET`, written as `<name>.part`
//! and renamed to `<name>.pcap` once it is complete and on disk.
//!
//! The `.part` suffix is the contract with whatever picks files up: a `.pcap`
//! in the spool is finished, so it is never read half-written.
//!
//! The spool's writer thread never creates or writes one of these: it holds a
//! capture's packets in memory ([`super::buffered`]) and the finisher pool
//! writes them out ([`PcapFile::append_raw`]).

use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// libpcap magic, microsecond timestamps, written in the host's byte order as
/// the format specifies (readers detect the order from this field).
const MAGIC: u32 = 0xa1b2_c3d4;
const SNAPSHOT_LENGTH: u32 = 262_144;
const LINKTYPE_ETHERNET: u32 = 1;

/// Suffix of a file still being written.
pub const PART_SUFFIX: &str = "part";
/// Suffix of a finished file.
pub const FINISHED_SUFFIX: &str = "pcap";

/// The permissions of what the spool creates. A capture holds credentials
/// (`Authorization`), identities and SDP, and possibly voice, so the default is
/// owner only; a pickup job that runs as another user in a shared group needs
/// `capture.pcap.file_mode` / `directory_mode` opened up on purpose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileModes {
    /// Mode of every capture file (`.part`, merge output, finished `.pcap`).
    pub file: u32,
    /// Mode of the folders the layout creates.
    pub directory: u32,
}

impl Default for FileModes {
    fn default() -> Self {
        Self {
            file: 0o600,
            directory: 0o700,
        }
    }
}

/// Create `directory` and the folders above it that are missing, each with
/// exactly `mode` (not narrowed by the umask: the mode is the operator's
/// choice, or the private default).
pub fn create_directories(directory: &Path, mode: u32) -> io::Result<()> {
    let mut missing = Vec::new();
    let mut at = Some(directory);
    while let Some(path) = at {
        if path.as_os_str().is_empty() || path.exists() {
            break;
        }
        missing.push(path);
        at = path.parent();
    }
    for path in missing.into_iter().rev() {
        match std::fs::DirBuilder::new().mode(mode).create(path) {
            Ok(()) => std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?,
            // Another thread (the retention sweep, a second call) got there.
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Create a new file with exactly `mode`.
pub(super) fn create_new_file(path: &Path, mode: u32) -> io::Result<File> {
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)?;
    file.set_permissions(std::fs::Permissions::from_mode(mode))?;
    Ok(file)
}

/// The 16-byte header of one libpcap record, in the host's byte order like the
/// global header.
pub(super) fn record_header(
    seconds: u32,
    micros: u32,
    captured_length: u32,
    original_length: u32,
) -> [u8; 16] {
    let mut header = [0u8; 16];
    header[0..4].copy_from_slice(&seconds.to_ne_bytes());
    header[4..8].copy_from_slice(&micros.to_ne_bytes());
    header[8..12].copy_from_slice(&captured_length.to_ne_bytes());
    header[12..16].copy_from_slice(&original_length.to_ne_bytes());
    header
}

/// An open capture file.
#[derive(Debug)]
pub struct PcapFile {
    writer: BufWriter<File>,
    part_path: PathBuf,
    final_path: PathBuf,
    packets: u64,
    bytes: u64,
}

fn path_with_suffix(directory: &Path, name: &str, suffix: &str) -> PathBuf {
    directory.join(format!("{name}.{suffix}"))
}

impl PcapFile {
    /// Create `<directory>/<name>.part`, making the directory when missing.
    ///
    /// A name already taken (a finished file or a live part with it) gets a
    /// numeric suffix, so a Call-ID reused after its first call ended never
    /// overwrites that call's file. The retry covers the retention sweep
    /// removing the (empty) directory between the create and the open.
    pub fn create(directory: &Path, name: &str) -> io::Result<Self> {
        Self::create_with(directory, name, FileModes::default())
    }

    /// [`create`](Self::create) with the permissions the operator chose.
    pub fn create_with(directory: &Path, name: &str, modes: FileModes) -> io::Result<Self> {
        let mut last_error = None;
        for attempt in 0..3 {
            if let Err(error) = create_directories(directory, modes.directory) {
                last_error = Some(error);
                continue;
            }
            match Self::create_unique(directory, name, modes.file) {
                Ok(file) => return Ok(file),
                Err(error) if error.kind() == io::ErrorKind::NotFound && attempt < 2 => {
                    last_error = Some(error);
                }
                Err(error) => return Err(error),
            }
        }
        Err(last_error.unwrap_or_else(|| io::Error::other("capture file could not be created")))
    }

    fn create_unique(directory: &Path, name: &str, mode: u32) -> io::Result<Self> {
        let mut candidate = name.to_string();
        let mut counter = 1u32;
        loop {
            let final_path = path_with_suffix(directory, &candidate, FINISHED_SUFFIX);
            let part_path = path_with_suffix(directory, &candidate, PART_SUFFIX);
            if !final_path.exists() {
                match create_new_file(&part_path, mode) {
                    Ok(file) => {
                        let mut writer = BufWriter::with_capacity(64 * 1024, file);
                        write_global_header(&mut writer)?;
                        return Ok(Self {
                            writer,
                            part_path,
                            final_path,
                            packets: 0,
                            bytes: 0,
                        });
                    }
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(error) => return Err(error),
                }
            }
            counter += 1;
            if counter > 10_000 {
                return Err(io::Error::other("no free capture file name"));
            }
            candidate = format!("{name}-{counter}");
        }
    }

    /// Append one packet stamped `timestamp`.
    pub fn write_packet(&mut self, timestamp: SystemTime, frame: &[u8]) -> io::Result<()> {
        let since_epoch = timestamp.duration_since(UNIX_EPOCH).unwrap_or_default();
        self.write_record(
            since_epoch.as_secs() as u32,
            since_epoch.subsec_micros(),
            frame.len() as u32,
            frame,
        )
    }

    /// Append one record as it is: `captured` is `data` (at most the file's
    /// snapshot length), `original_length` what it was on the wire before it
    /// was cut. A merge carries a header-only packet over with both.
    pub fn write_record(
        &mut self,
        seconds: u32,
        micros: u32,
        original_length: u32,
        data: &[u8],
    ) -> io::Result<()> {
        let length = data.len() as u32;
        let header = record_header(seconds, micros, length, original_length);
        self.writer.write_all(&header)?;
        self.writer.write_all(data)?;
        self.packets += 1;
        self.bytes += u64::from(length);
        Ok(())
    }

    /// Append `records`, packets already encoded as [`record_header`] and
    /// their data (`packets` of them): what a capture held in memory hands over
    /// when its file is created or grown.
    pub(super) fn append_raw(&mut self, records: &[u8], packets: u64) -> io::Result<()> {
        self.writer.write_all(records)?;
        self.packets += packets;
        self.bytes += records.len() as u64;
        Ok(())
    }

    /// Push buffered packets to the file, so a reader of the `.part` sees them.
    pub fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }

    /// Close the file and delete it: the capture was declined.
    pub fn discard(self) -> io::Result<()> {
        let Self {
            writer, part_path, ..
        } = self;
        drop(writer);
        std::fs::remove_file(part_path)
    }

    pub fn packets(&self) -> u64 {
        self.packets
    }

    /// Flush, fsync, and rename the part file to its final name, returning
    /// where it ended up.
    pub fn finish(self) -> io::Result<PathBuf> {
        self.close_part()?.publish()
    }

    /// Flush and fsync the part file and close it, but leave it a `.part`: a
    /// capture that waits for the media engine's file is complete on disk and
    /// not yet published.
    ///
    /// When the flush or the fsync fails (a full disk), the file is not left
    /// as an orphan `.part`: what reached the disk is finished like a recovered
    /// capture, and the error is still returned.
    pub fn close_part(mut self) -> io::Result<ClosedPart> {
        let part_path = self.part_path.clone();
        let outcome = (|| {
            self.writer.flush()?;
            let file = self
                .writer
                .into_inner()
                .map_err(|error| error.into_error())?;
            file.sync_all()?;
            Ok(ClosedPart {
                part_path: self.part_path,
                final_path: self.final_path,
                packets: self.packets,
                sidecar: None,
            })
        })();
        if outcome.is_err() {
            salvage_part(&part_path);
        }
        outcome
    }

    /// Flush the buffer to the file and stop writing it, without syncing: the
    /// caller makes a batch of these durable together ([`sync_filesystem`]).
    /// A failed flush salvages the file as [`close_part`](Self::close_part)
    /// does.
    pub fn flush_part(mut self) -> io::Result<FlushedPart> {
        let part_path = self.part_path.clone();
        let outcome = (|| {
            self.writer.flush()?;
            let file = self
                .writer
                .into_inner()
                .map_err(|error| error.into_error())?;
            Ok(FlushedPart {
                closed: ClosedPart {
                    part_path: self.part_path,
                    final_path: self.final_path,
                    packets: self.packets,
                    sidecar: None,
                },
                file,
            })
        })();
        if outcome.is_err() {
            salvage_part(&part_path);
        }
        outcome
    }

    /// Stop writing a file that cannot be written (a full disk, a failed
    /// flush) and finish what is already in it: cut back to the last whole
    /// packet and renamed like a recovered capture, or removed when nothing
    /// whole is there. Buffered packets that never reached the file are lost.
    /// Returns where it ended up, `None` when nothing was kept.
    pub fn salvage(self) -> io::Result<Option<PathBuf>> {
        let Self {
            writer, part_path, ..
        } = self;
        // Dropping the writer's file and buffer without flushing: the buffer
        // is what failed to be written.
        let _ = writer.into_parts();
        let kept = recover_one(&part_path);
        match kept {
            Ok(Some(path)) => Ok(Some(path)),
            Ok(None) => Ok(None),
            Err(error) => {
                let _ = std::fs::remove_file(&part_path);
                Err(error)
            }
        }
    }

    /// The name this file is published under.
    pub fn final_path(&self) -> &Path {
        &self.final_path
    }

    /// Create the output of a merge: `<final>.merge.part`, published as the
    /// capture's final name. Never an existing file.
    pub fn create_merge_output(final_path: &Path, mode: u32) -> io::Result<Self> {
        let part_path = merge_part_path(final_path);
        let file = create_new_file(&part_path, mode)?;
        let mut writer = BufWriter::with_capacity(64 * 1024, file);
        write_global_header(&mut writer)?;
        Ok(Self {
            writer,
            part_path,
            final_path: final_path.to_path_buf(),
            packets: 0,
            bytes: 0,
        })
    }
}

/// `<stem>.merge.part` beside `final_path`: the file a merge writes before it
/// replaces the capture's own part.
fn merge_part_path(final_path: &Path) -> PathBuf {
    let mut name = final_path
        .file_stem()
        .map(|stem| stem.to_os_string())
        .unwrap_or_default();
    name.push(".merge.");
    name.push(PART_SUFFIX);
    final_path.with_file_name(name)
}

/// A capture file whose buffer is in the file but not yet synced.
#[derive(Debug)]
pub struct FlushedPart {
    pub closed: ClosedPart,
    file: File,
}

impl FlushedPart {
    /// Sync this file alone: what a batch falls back to when the file system
    /// cannot be synced as a whole.
    pub fn sync(self) -> io::Result<ClosedPart> {
        self.file.sync_all()?;
        Ok(self.closed)
    }

    /// The open file, to name the file system a batch is synced on.
    pub fn handle(&self) -> &File {
        &self.file
    }
}

/// Make everything written to the file system `file` is on durable: one journal
/// commit for a whole batch of captures instead of one per file, which on a
/// real disk is the difference between a few hundred finished captures a second
/// and thousands.
pub fn sync_filesystem(file: &File) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: `syncfs` takes a descriptor and reads nothing else of ours; the
    // descriptor is open for the duration of the call.
    let result = unsafe { libc::syncfs(file.as_raw_fd()) };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// A capture file that is complete on disk and still a `.part`.
#[derive(Debug)]
pub struct ClosedPart {
    pub part_path: PathBuf,
    pub final_path: PathBuf,
    pub packets: u64,
    /// What the sidecar of this capture says, once it is published.
    pub sidecar: Option<Box<super::sidecar::SidecarSeed>>,
}

impl ClosedPart {
    /// Rename to the final name without syncing the directory, which a batch
    /// does once for all of them ([`sync_filesystem`]).
    pub fn rename_only(self) -> io::Result<PathBuf> {
        std::fs::rename(&self.part_path, &self.final_path)?;
        Ok(self.final_path)
    }

    /// Rename to the final name, returning it.
    pub fn publish(self) -> io::Result<PathBuf> {
        std::fs::rename(&self.part_path, &self.final_path)?;
        sync_parent(&self.final_path);
        Ok(self.final_path)
    }

    /// Replace the part with `merged`, an output of
    /// [`PcapFile::create_merge_output`] finished with
    /// [`PcapFile::close_part`]: it takes the final name and the capture's own
    /// part goes. Returns the final path. An error means nothing changed: the
    /// part is still there to be published as it is.
    pub fn replace_with(&self, merged: ClosedPart) -> io::Result<PathBuf> {
        std::fs::rename(&merged.part_path, &self.final_path)?;
        sync_parent(&self.final_path);
        // The merged file is the capture now: a part left behind would be
        // recovered as a second, SIP-only copy.
        if let Err(error) = std::fs::remove_file(&self.part_path) {
            if error.kind() != io::ErrorKind::NotFound {
                tracing::warn!(
                    path = %self.part_path.display(),
                    "pcap spool: could not remove the SIP part after merging it: {error}"
                );
            }
        }
        Ok(self.final_path.clone())
    }
}

/// The rename is only durable once the directory entry is. Best effort: some
/// filesystems refuse a directory fsync, and the file is complete.
fn sync_parent(path: &Path) {
    if let Some(parent) = path.parent() {
        if let Ok(directory) = File::open(parent) {
            let _ = directory.sync_all();
        }
    }
}

/// Remove the unfinished output of a merge that failed.
pub fn discard_merge_output(final_path: &Path) {
    let _ = std::fs::remove_file(merge_part_path(final_path));
}

/// Finish every `.part` file under `root` that no live capture owns, which at
/// start-up is all of them: a previous process ended before it could. Each is
/// cut back to its last whole packet and renamed, so it reads in Wireshark and
/// the retention sweep can eventually remove it. A file with no packets at all
/// is deleted. Returns how many were finished.
pub fn recover_partial_files(root: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(root) else {
        return 0;
    };
    let mut recovered = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        if metadata.is_dir() {
            recovered += recover_partial_files(&path);
        } else if path
            .file_name()
            .is_some_and(|name| name.to_string_lossy().ends_with(".merge.part"))
        {
            // The half-written output of a merge: the capture's own part, which
            // the merge replaces only once this one is complete, is still there
            // and is what gets recovered.
            let _ = std::fs::remove_file(&path);
        } else if path
            .file_name()
            .is_some_and(|name| name.to_string_lossy().ends_with(".json.part"))
        {
            // A sidecar that was never renamed into place: the capture it
            // describes is recovered without one.
            let _ = std::fs::remove_file(&path);
        } else if path
            .extension()
            .is_some_and(|extension| extension == PART_SUFFIX)
            && recover_one(&path).is_ok_and(|kept| kept.is_some())
        {
            recovered += 1;
        }
    }
    recovered
}

/// Cut one `.part` back to whole packets and rename it, returning the new
/// name. `Ok(None)` when it held none and was removed.
fn recover_one(part_path: &Path) -> io::Result<Option<PathBuf>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    File::open(part_path)?.read_to_end(&mut bytes)?;
    let valid_header = bytes.len() >= 24 && bytes[0..4] == MAGIC.to_ne_bytes();
    let mut end = 24;
    if valid_header {
        while end + 16 <= bytes.len() {
            let included = u32::from_ne_bytes([
                bytes[end + 8],
                bytes[end + 9],
                bytes[end + 10],
                bytes[end + 11],
            ]) as usize;
            if end + 16 + included > bytes.len() {
                break;
            }
            end += 16 + included;
        }
    }
    if !valid_header || end == 24 {
        std::fs::remove_file(part_path)?;
        return Ok(None);
    }
    std::fs::OpenOptions::new()
        .write(true)
        .open(part_path)?
        .set_len(end as u64)?;
    let mut target = part_path.with_extension(FINISHED_SUFFIX);
    let mut counter = 1u32;
    while target.exists() {
        counter += 1;
        let stem = part_path
            .file_stem()
            .map(|stem| stem.to_string_lossy().into_owned())
            .unwrap_or_default();
        target = part_path.with_file_name(format!("{stem}-{counter}.{FINISHED_SUFFIX}"));
    }
    std::fs::rename(part_path, &target)?;
    Ok(Some(target))
}

/// [`PcapFile::salvage`] for a part nobody holds open: best effort, logged.
fn salvage_part(part_path: &Path) {
    match recover_one(part_path) {
        Ok(Some(path)) => tracing::warn!(
            path = %path.display(),
            "pcap spool: a capture file that could not be finished was kept as far as it was written"
        ),
        Ok(None) => {}
        Err(error) => {
            let _ = std::fs::remove_file(part_path);
            tracing::error!(
                path = %part_path.display(),
                "pcap spool: a capture file that could not be finished was removed: {error}"
            );
        }
    }
}

/// Finish one `.part` no capture owns (a crash, a failed finish): the retention
/// sweep's. Whole packets are kept and renamed, so the age and size bounds
/// apply to it from then on; a part with none is removed. Returns whether a
/// capture was kept.
pub fn recover_part(part_path: &Path) -> io::Result<bool> {
    recover_one(part_path).map(|kept| kept.is_some())
}

fn write_global_header(writer: &mut impl Write) -> io::Result<()> {
    let mut header = [0u8; 24];
    header[0..4].copy_from_slice(&MAGIC.to_ne_bytes());
    header[4..6].copy_from_slice(&2u16.to_ne_bytes());
    header[6..8].copy_from_slice(&4u16.to_ne_bytes());
    // thiszone and sigfigs stay zero.
    header[16..20].copy_from_slice(&SNAPSHOT_LENGTH.to_ne_bytes());
    header[20..24].copy_from_slice(&LINKTYPE_ETHERNET.to_ne_bytes());
    writer.write_all(&header)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    #[test]
    fn a_file_is_a_part_until_it_is_finished() {
        let directory = tempfile::tempdir().expect("tempdir");
        let mut file = PcapFile::create(directory.path(), "call").expect("create");
        assert!(directory.path().join("call.part").exists());
        assert!(!directory.path().join("call.pcap").exists());
        file.write_packet(UNIX_EPOCH + Duration::from_secs(10), b"frame")
            .expect("write");
        let finished = file.finish().expect("finish");
        assert_eq!(finished, directory.path().join("call.pcap"));
        assert!(!directory.path().join("call.part").exists());
    }

    #[test]
    fn the_global_and_record_headers_follow_libpcap() {
        let directory = tempfile::tempdir().expect("tempdir");
        let mut file = PcapFile::create(directory.path(), "call").expect("create");
        file.write_packet(
            UNIX_EPOCH + Duration::new(1_700_000_000, 123_456_000),
            b"abc",
        )
        .expect("write");
        let path = file.finish().expect("finish");
        let bytes = std::fs::read(path).expect("read");
        assert_eq!(&bytes[0..4], &MAGIC.to_ne_bytes());
        assert_eq!(u16::from_ne_bytes([bytes[4], bytes[5]]), 2);
        assert_eq!(u16::from_ne_bytes([bytes[6], bytes[7]]), 4);
        assert_eq!(
            u32::from_ne_bytes(bytes[20..24].try_into().expect("four")),
            1
        );
        let seconds = u32::from_ne_bytes(bytes[24..28].try_into().expect("four"));
        let micros = u32::from_ne_bytes(bytes[28..32].try_into().expect("four"));
        assert_eq!((seconds, micros), (1_700_000_000, 123_456));
        assert_eq!(
            u32::from_ne_bytes(bytes[32..36].try_into().expect("four")),
            3
        );
        assert_eq!(
            u32::from_ne_bytes(bytes[36..40].try_into().expect("four")),
            3
        );
        assert_eq!(&bytes[40..], b"abc");
    }

    #[test]
    fn a_name_in_use_is_never_overwritten() {
        let directory = tempfile::tempdir().expect("tempdir");
        let first = PcapFile::create(directory.path(), "call").expect("first");
        let first_path = first.finish().expect("finish");
        let second = PcapFile::create(directory.path(), "call").expect("second");
        let third = PcapFile::create(directory.path(), "call").expect("third");
        let second_path = second.finish().expect("finish");
        let third_path = third.finish().expect("finish");
        assert_eq!(first_path, directory.path().join("call.pcap"));
        assert_eq!(second_path, directory.path().join("call-2.pcap"));
        assert_eq!(third_path, directory.path().join("call-3.pcap"));
    }

    #[test]
    fn a_leftover_part_is_cut_to_whole_packets_and_finished() {
        let directory = tempfile::tempdir().expect("tempdir");
        let mut file = PcapFile::create(directory.path(), "dead").expect("create");
        file.write_packet(UNIX_EPOCH + Duration::from_secs(1), b"first")
            .expect("write");
        file.write_packet(UNIX_EPOCH + Duration::from_secs(2), b"second")
            .expect("write");
        file.flush().expect("flush");
        // A torn trailing record, as a crash mid-write leaves.
        let part = directory.path().join("dead.part");
        let mut torn = std::fs::read(&part).expect("read");
        torn.extend_from_slice(&[0, 0, 0, 1, 0, 0]);
        std::fs::write(&part, &torn).expect("write torn");
        std::mem::forget(file);
        // An empty one is removed, not kept.
        let empty = PcapFile::create(directory.path(), "empty").expect("create");
        let mut empty_file = empty;
        empty_file.flush().expect("flush");
        std::mem::forget(empty_file);

        assert_eq!(recover_partial_files(directory.path()), 1);
        assert!(!part.exists());
        assert!(!directory.path().join("empty.part").exists());
        assert!(!directory.path().join("empty.pcap").exists());
        let bytes = std::fs::read(directory.path().join("dead.pcap")).expect("read");
        assert_eq!(bytes.len(), 24 + 16 + 5 + 16 + 6);
    }

    #[test]
    fn the_directory_is_created_when_missing() {
        let directory = tempfile::tempdir().expect("tempdir");
        let nested = directory.path().join("2026-01-01").join("05");
        let file = PcapFile::create(&nested, "call").expect("create");
        assert!(nested.join("call.part").exists());
        file.finish().expect("finish");
    }

    fn mode_of(path: &Path) -> u32 {
        std::fs::metadata(path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o7777
    }

    #[test]
    fn a_capture_is_private_to_its_owner_whatever_the_umask() {
        // Authorization headers, identities and voice: not world readable. The
        // default open of a file is 0666 minus the umask, which is 0644 here.
        let directory = tempfile::tempdir().expect("tempdir");
        let nested = directory.path().join("2026-12-19").join("14");
        let mut file = PcapFile::create(&nested, "call").expect("create");
        file.write_packet(SystemTime::now(), &[0u8; 60])
            .expect("write");
        let part = nested.join("call.part");
        assert_eq!(mode_of(&part), 0o600, "the part file");
        assert_eq!(mode_of(&nested), 0o700, "the hour folder");
        assert_eq!(
            mode_of(nested.parent().expect("day")),
            0o700,
            "the day folder"
        );
        let finished = file.finish().expect("finish");
        assert_eq!(mode_of(&finished), 0o600, "the finished file");
    }

    #[test]
    fn the_modes_the_operator_chose_are_exact() {
        let directory = tempfile::tempdir().expect("tempdir");
        let nested = directory.path().join("a").join("b");
        let modes = FileModes {
            file: 0o640,
            directory: 0o750,
        };
        let file = PcapFile::create_with(&nested, "call", modes).expect("create");
        assert_eq!(mode_of(&nested.join("call.part")), 0o640);
        assert_eq!(mode_of(&nested), 0o750);
        assert_eq!(mode_of(nested.parent().expect("parent")), 0o750);
        file.discard().expect("discard");
    }

    #[test]
    fn a_merge_output_has_the_capture_file_mode() {
        let directory = tempfile::tempdir().expect("tempdir");
        let final_path = directory.path().join("call.pcap");
        let output = PcapFile::create_merge_output(&final_path, 0o640).expect("create");
        assert_eq!(mode_of(&merge_part_path(&final_path)), 0o640);
        drop(output);
    }
}
