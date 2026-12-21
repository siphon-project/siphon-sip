//! Keeping the spool inside its bounds.
//!
//! One sweep removes finished `.pcap` files older than `max_age`, then the
//! oldest ones while the spool is over `max_total_bytes`, then any directory
//! the removals left empty. A `.part` file belongs to a capture still being
//! written and is left alone, until it is older than a capture can be open
//! (`stale_part_after`): then nothing owns it (a failed finish, a crash while
//! the process kept running), so it is finished like a recovered capture and
//! ages out like any other, and a `.merge.part` is removed.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use super::file::{recover_part, FINISHED_SUFFIX, PART_SUFFIX};

/// What one sweep removed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SweepReport {
    pub files_removed: u64,
    pub bytes_removed: u64,
    pub directories_removed: u64,
    /// Stale `.part` files finished (kept as `.pcap`) or, with nothing whole in
    /// them, removed; and stale `.merge.part` files removed.
    pub parts_finished: u64,
    pub parts_removed: u64,
}

#[derive(Debug)]
struct Candidate {
    path: PathBuf,
    size: u64,
    modified: SystemTime,
}

/// Bounds a sweep enforces. `None` is no bound of that kind.
#[derive(Debug, Clone, Copy)]
pub struct Bounds {
    pub max_age: Option<Duration>,
    pub max_total_bytes: Option<u64>,
    /// A `.part` or `.merge.part` not written for this long is nobody's: no
    /// capture stays open past `open_call_max_secs`, plus the wait for the
    /// media engine. `None` leaves every part alone.
    pub stale_part_after: Option<Duration>,
}

/// Run one sweep over `root` as of `now`.
pub fn sweep(root: &Path, now: SystemTime, bounds: Bounds) -> SweepReport {
    let mut report = SweepReport::default();
    if let Some(stale_after) = bounds.stale_part_after {
        settle_stale_parts(root, now, stale_after, &mut report);
    }
    let mut finished = Vec::new();
    let mut total_bytes = 0u64;
    collect(root, &mut finished, &mut total_bytes);
    finished.sort_by_key(|candidate| candidate.modified);

    let mut survivors = Vec::with_capacity(finished.len());
    for candidate in finished {
        let too_old = bounds.max_age.is_some_and(|max_age| {
            now.duration_since(candidate.modified)
                .is_ok_and(|age| age > max_age)
        });
        if too_old && remove(&candidate, &mut total_bytes, &mut report) {
            continue;
        }
        survivors.push(candidate);
    }
    if let Some(limit) = bounds.max_total_bytes {
        // Oldest first: `survivors` is already in that order.
        for candidate in survivors {
            if total_bytes <= limit {
                break;
            }
            remove(&candidate, &mut total_bytes, &mut report);
        }
    }
    report.directories_removed = prune_empty_directories(root);
    report
}

/// Finish or remove the parts under `directory` that nothing has written for
/// `stale_after`.
fn settle_stale_parts(
    directory: &Path,
    now: SystemTime,
    stale_after: Duration,
    report: &mut SweepReport,
) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        let path = entry.path();
        if metadata.is_dir() {
            settle_stale_parts(&path, now, stale_after, report);
            continue;
        }
        let is_part = metadata.is_file()
            && path
                .extension()
                .is_some_and(|extension| extension == PART_SUFFIX);
        let stale = metadata
            .modified()
            .ok()
            .and_then(|modified| now.duration_since(modified).ok())
            .is_some_and(|age| age > stale_after);
        if !is_part || !stale {
            continue;
        }
        // Neither is a capture: the half-written output of a merge, and a
        // sidecar that was never renamed into place.
        let merge_output = path.file_name().is_some_and(|name| {
            let name = name.to_string_lossy();
            name.ends_with(".merge.part") || name.ends_with(".json.part")
        });
        if merge_output {
            if std::fs::remove_file(&path).is_ok() {
                report.parts_removed += 1;
            }
            continue;
        }
        match recover_part(&path) {
            Ok(true) => {
                report.parts_finished += 1;
                tracing::warn!(
                    path = %path.display(),
                    "pcap spool retention finished a capture file nothing was writing"
                );
            }
            Ok(false) => report.parts_removed += 1,
            Err(error) => tracing::warn!(
                path = %path.display(),
                "pcap spool retention could not settle a stale part: {error}"
            ),
        }
    }
}

/// The sidecar that goes with a finished capture, when there is one.
fn sidecar_of(pcap: &Path) -> Option<PathBuf> {
    let path = super::sidecar::sidecar_path(pcap);
    path.is_file().then_some(path)
}

fn remove(candidate: &Candidate, total_bytes: &mut u64, report: &mut SweepReport) -> bool {
    match std::fs::remove_file(&candidate.path) {
        Ok(()) => {
            // The capture's sidecar goes with it: one describes the other.
            if candidate
                .path
                .extension()
                .is_some_and(|extension| extension == FINISHED_SUFFIX)
            {
                if let Some(sidecar) = sidecar_of(&candidate.path) {
                    let size = std::fs::metadata(&sidecar).map_or(0, |metadata| metadata.len());
                    if std::fs::remove_file(&sidecar).is_ok() {
                        *total_bytes = total_bytes.saturating_sub(size);
                        report.bytes_removed += size;
                    }
                }
            }
            *total_bytes = total_bytes.saturating_sub(candidate.size);
            report.files_removed += 1;
            report.bytes_removed += candidate.size;
            true
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // Picked up and removed by whatever consumes the spool.
            *total_bytes = total_bytes.saturating_sub(candidate.size);
            true
        }
        Err(error) => {
            tracing::warn!(
                path = %candidate.path.display(),
                "pcap spool retention could not remove a file: {error}"
            );
            false
        }
    }
}

/// Every regular file under `root`: finished ones into `finished`, all of them
/// into `total_bytes`. Files that are neither (a probe, a stray) count toward
/// the total and are left alone.
fn collect(directory: &Path, finished: &mut Vec<Candidate>, total_bytes: &mut u64) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        let path = entry.path();
        if metadata.is_dir() {
            collect(&path, finished, total_bytes);
        } else if metadata.is_file() {
            *total_bytes += metadata.len();
            // A sidecar whose capture is gone (taken by whatever consumes the
            // spool) ages out like a capture; one beside its capture goes
            // with it.
            let orphan_sidecar = path
                .extension()
                .is_some_and(|extension| extension == "json")
                && !path.with_extension(FINISHED_SUFFIX).exists();
            let is_finished = orphan_sidecar
                || path
                    .extension()
                    .is_some_and(|extension| extension == FINISHED_SUFFIX);
            if is_finished {
                finished.push(Candidate {
                    path,
                    size: metadata.len(),
                    modified: metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH),
                });
            }
        }
    }
}

/// Remove directories under `root` that hold nothing, deepest first. The root
/// itself stays.
fn prune_empty_directories(root: &Path) -> u64 {
    fn prune(directory: &Path, is_root: bool) -> u64 {
        let Ok(entries) = std::fs::read_dir(directory) else {
            return 0;
        };
        let mut removed = 0;
        for entry in entries.flatten() {
            if entry.metadata().is_ok_and(|metadata| metadata.is_dir()) {
                removed += prune(&entry.path(), false);
            }
        }
        if !is_root && std::fs::remove_dir(directory).is_ok() {
            removed += 1;
        }
        removed
    }
    prune(root, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;

    fn write_file(path: &Path, size: usize, modified: SystemTime) {
        std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        let file = File::create(path).expect("create");
        file.set_len(size as u64).expect("size");
        file.set_modified(modified).expect("mtime");
    }

    fn at(seconds: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
    }

    const HOUR: u64 = 3600;

    #[test]
    fn files_past_max_age_go_and_younger_stay() {
        let root = tempfile::tempdir().expect("tempdir");
        write_file(&root.path().join("d1/h1/old.pcap"), 10, at(0));
        write_file(&root.path().join("d1/h2/new.pcap"), 10, at(10 * HOUR));
        let report = sweep(
            root.path(),
            at(12 * HOUR),
            Bounds {
                max_age: Some(Duration::from_secs(5 * HOUR)),
                max_total_bytes: None,
                stale_part_after: None,
            },
        );
        assert_eq!(report.files_removed, 1);
        assert!(!root.path().join("d1/h1/old.pcap").exists());
        assert!(root.path().join("d1/h2/new.pcap").exists());
        assert!(
            !root.path().join("d1/h1").exists(),
            "the emptied hour folder goes"
        );
        assert!(root.path().join("d1/h2").exists());
    }

    #[test]
    fn the_oldest_files_go_first_when_over_the_size_bound() {
        let root = tempfile::tempdir().expect("tempdir");
        write_file(&root.path().join("a/oldest.pcap"), 400, at(100));
        write_file(&root.path().join("a/middle.pcap"), 400, at(200));
        write_file(&root.path().join("b/newest.pcap"), 400, at(300));
        let report = sweep(
            root.path(),
            at(400),
            Bounds {
                max_age: None,
                max_total_bytes: Some(900),
                stale_part_after: None,
            },
        );
        assert_eq!(report.files_removed, 1);
        assert_eq!(report.bytes_removed, 400);
        assert!(!root.path().join("a/oldest.pcap").exists());
        assert!(root.path().join("a/middle.pcap").exists());
        assert!(root.path().join("b/newest.pcap").exists());
    }

    #[test]
    fn a_part_file_is_never_removed_even_when_old_and_over_budget() {
        let root = tempfile::tempdir().expect("tempdir");
        write_file(&root.path().join("h/live.part"), 10_000, at(0));
        write_file(&root.path().join("h/done.pcap"), 100, at(1));
        let report = sweep(
            root.path(),
            at(100 * HOUR),
            Bounds {
                max_age: Some(Duration::from_secs(HOUR)),
                max_total_bytes: Some(1),
                stale_part_after: None,
            },
        );
        assert!(root.path().join("h/live.part").exists());
        assert!(!root.path().join("h/done.pcap").exists());
        assert_eq!(report.files_removed, 1);
        assert!(
            root.path().join("h").exists(),
            "a folder holding a live capture stays"
        );
    }

    #[test]
    fn files_that_are_not_captures_are_left_alone() {
        let root = tempfile::tempdir().expect("tempdir");
        write_file(&root.path().join("h/notes.txt"), 10, at(0));
        sweep(
            root.path(),
            at(100 * HOUR),
            Bounds {
                max_age: Some(Duration::from_secs(HOUR)),
                max_total_bytes: Some(0),
                stale_part_after: None,
            },
        );
        assert!(root.path().join("h/notes.txt").exists());
    }

    #[test]
    fn no_bounds_removes_nothing_and_keeps_the_root() {
        let root = tempfile::tempdir().expect("tempdir");
        write_file(&root.path().join("h/a.pcap"), 10, at(0));
        let report = sweep(
            root.path(),
            at(1000 * HOUR),
            Bounds {
                max_age: None,
                max_total_bytes: None,
                stale_part_after: None,
            },
        );
        assert_eq!(report, SweepReport::default());
        assert!(root.path().join("h/a.pcap").exists());
        sweep(
            root.path(),
            at(1000 * HOUR),
            Bounds {
                max_age: Some(Duration::from_secs(1)),
                max_total_bytes: None,
                stale_part_after: None,
            },
        );
        assert!(
            root.path().exists(),
            "the spool root itself is never removed"
        );
    }

    /// A part with `packets` whole packets, last written at `modified`.
    fn part_with_packets(path: &Path, packets: usize, modified: SystemTime) {
        use super::super::file::PcapFile;
        let directory = path.parent().expect("parent");
        let name = path
            .file_stem()
            .expect("stem")
            .to_string_lossy()
            .into_owned();
        let mut file = PcapFile::create(directory, &name).expect("create");
        for _ in 0..packets {
            file.write_packet(SystemTime::now(), &[0u8; 60])
                .expect("write");
        }
        file.flush().expect("flush");
        // Abandoned the way a failed finish leaves it: the part stays.
        std::mem::forget(file);
        File::options()
            .write(true)
            .open(path)
            .expect("open")
            .set_modified(modified)
            .expect("mtime");
    }

    fn stale_after(hours: u64) -> Bounds {
        Bounds {
            max_age: None,
            max_total_bytes: None,
            stale_part_after: Some(Duration::from_secs(hours * HOUR)),
        }
    }

    #[test]
    fn a_part_nothing_has_written_for_longer_than_a_capture_can_be_open_is_finished() {
        let root = tempfile::tempdir().expect("tempdir");
        let part = root.path().join("h/orphan.part");
        part_with_packets(&part, 3, at(0));
        let report = sweep(root.path(), at(10 * HOUR), stale_after(5));
        assert_eq!(report.parts_finished, 1);
        assert!(!part.exists(), "no orphan part is left");
        assert!(
            root.path().join("h/orphan.pcap").exists(),
            "what was written is kept"
        );
        // Finished, it ages out like any capture.
        let later = sweep(
            root.path(),
            SystemTime::now() + Duration::from_secs(2 * HOUR),
            Bounds {
                max_age: Some(Duration::from_secs(HOUR)),
                max_total_bytes: None,
                stale_part_after: Some(Duration::from_secs(5 * HOUR)),
            },
        );
        assert_eq!(later.files_removed, 1);
    }

    #[test]
    fn a_stale_part_with_nothing_whole_in_it_and_a_stale_merge_part_are_removed() {
        let root = tempfile::tempdir().expect("tempdir");
        let empty = root.path().join("h/empty.part");
        part_with_packets(&empty, 0, at(0));
        let merge = root.path().join("h/half.merge.part");
        write_file(&merge, 500, at(0));
        let report = sweep(root.path(), at(10 * HOUR), stale_after(5));
        assert_eq!(report.parts_removed, 2);
        assert!(!empty.exists());
        assert!(!merge.exists());
    }

    #[test]
    fn a_part_that_may_still_be_live_is_left_alone() {
        let root = tempfile::tempdir().expect("tempdir");
        let live = root.path().join("h/live.part");
        part_with_packets(&live, 2, at(8 * HOUR));
        let merging = root.path().join("h/live.merge.part");
        write_file(&merging, 50, at(9 * HOUR));
        let report = sweep(root.path(), at(10 * HOUR), stale_after(5));
        assert_eq!(report, SweepReport::default());
        assert!(live.exists());
        assert!(merging.exists());
        // And with no stale bound configured nothing is ever touched.
        let old = root.path().join("h/old.part");
        part_with_packets(&old, 2, at(0));
        sweep(
            root.path(),
            at(1000 * HOUR),
            Bounds {
                max_age: None,
                max_total_bytes: None,
                stale_part_after: None,
            },
        );
        assert!(old.exists());
    }
    fn age_bound(hours: u64) -> Bounds {
        Bounds {
            max_age: Some(Duration::from_secs(hours * HOUR)),
            max_total_bytes: None,
            stale_part_after: None,
        }
    }

    #[test]
    fn a_capture_goes_with_its_sidecar_and_the_bytes_count_both() {
        let root = tempfile::tempdir().expect("tempdir");
        write_file(&root.path().join("h/old.pcap"), 100, at(0));
        write_file(&root.path().join("h/old.json"), 30, at(0));
        write_file(&root.path().join("h/new.pcap"), 100, at(10 * HOUR));
        write_file(&root.path().join("h/new.json"), 30, at(10 * HOUR));
        let report = sweep(root.path(), at(12 * HOUR), age_bound(5));
        assert_eq!(report.files_removed, 1);
        assert_eq!(report.bytes_removed, 130);
        assert!(!root.path().join("h/old.pcap").exists());
        assert!(!root.path().join("h/old.json").exists());
        assert!(root.path().join("h/new.pcap").exists());
        assert!(root.path().join("h/new.json").exists());
    }

    #[test]
    fn the_size_bound_counts_a_sidecar_with_its_capture() {
        let root = tempfile::tempdir().expect("tempdir");
        write_file(&root.path().join("h/oldest.pcap"), 300, at(100));
        write_file(&root.path().join("h/oldest.json"), 100, at(100));
        write_file(&root.path().join("h/newest.pcap"), 300, at(200));
        write_file(&root.path().join("h/newest.json"), 100, at(200));
        let report = sweep(
            root.path(),
            at(300),
            Bounds {
                max_age: None,
                max_total_bytes: Some(500),
                stale_part_after: None,
            },
        );
        assert_eq!(report.files_removed, 1);
        assert!(!root.path().join("h/oldest.json").exists());
        assert!(root.path().join("h/newest.json").exists());
    }

    #[test]
    fn a_sidecar_whose_capture_is_gone_ages_out_like_a_capture() {
        let root = tempfile::tempdir().expect("tempdir");
        write_file(&root.path().join("h/taken.json"), 30, at(0));
        write_file(&root.path().join("h/fresh.json"), 30, at(11 * HOUR));
        let report = sweep(root.path(), at(12 * HOUR), age_bound(5));
        assert_eq!(report.files_removed, 1);
        assert!(!root.path().join("h/taken.json").exists());
        assert!(root.path().join("h/fresh.json").exists());
    }

    #[test]
    fn a_stale_sidecar_part_is_removed_never_finished_as_a_capture() {
        let root = tempfile::tempdir().expect("tempdir");
        let part = root.path().join("h/call.json.part");
        write_file(&part, 30, at(0));
        let report = sweep(root.path(), at(10 * HOUR), stale_after(5));
        assert_eq!(report.parts_removed, 1);
        assert_eq!(report.parts_finished, 0);
        assert!(!part.exists());
        assert!(
            !root.path().join("h/call.json.pcap").exists(),
            "not mistaken for a capture part"
        );
    }
}
