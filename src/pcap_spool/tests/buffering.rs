//! The writer thread never touches the disk for a capture: packets are held in
//! memory and the finisher pool creates, appends to and publishes the file.

use super::*;

/// Every entry under `root`, files and folders: what a test sees of the disk.
fn entries_under(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            found.push(entry.path());
            if entry.path().is_dir() {
                pending.push(entry.path());
            }
        }
    }
    found
}

/// A spool whose writer wakes often and writes a long call's packets out after
/// 200 ms, so a test does not wait out the ten seconds of a real one.
fn quick_spill_spool(directory: &Path) -> Arc<Spool> {
    let spool = spool_in(directory);
    spool.set_spill_age(Duration::from_millis(200));
    spool
}

fn message_of(size: usize) -> String {
    let body = "x".repeat(size);
    format!(
        "MESSAGE sip:bob@example.test SIP/2.0\r\nCall-ID: {CALL_ID}\r\nContent-Length: {size}\r\n\r\n{body}"
    )
}

/// The writer has taken in everything sent and a few ticks have passed, so
/// whatever it was going to write to disk for it has been handed over.
fn settled(spool: &Spool) {
    assert!(wait_until(|| spool.data_queued() == 0));
    std::thread::sleep(Duration::from_millis(350));
}

#[test]
fn a_short_capture_leaves_nothing_on_disk_while_it_is_open() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    spool
        .begin(CaptureMode::B2bua, CALL_ID, None)
        .expect("begins");
    feed_in(&spool, CALL_ID, &invite(CALL_ID));
    feed_out(&spool, CALL_ID, &response(CALL_ID, 200, "OK", "1 INVITE"));
    settled(&spool);
    assert_eq!(
        entries_under(directory.path()),
        Vec::<PathBuf>::new(),
        "no file, not even a folder, until the pool writes the capture"
    );
    assert_eq!(spool.open_calls(), 1);
    assert!(spool.backlog_bytes() > 0, "held in memory");

    feed_in(&spool, CALL_ID, &bye(CALL_ID));
    assert!(spool.end(CALL_ID));
    assert!(wait_until(|| is_finished(directory.path(), CALL_ID)));
    let finished = files_with_extension(directory.path(), "pcap");
    assert_eq!(finished.len(), 1);
    assert_eq!(read_packets(&finished[0]).len(), 3);
    assert!(files_with_extension(directory.path(), "part").is_empty());
    assert!(wait_until(|| spool.backlog_bytes() == 0));
    spool.shutdown();
}

#[test]
fn a_declined_capture_that_never_spilled_touches_no_disk_at_all() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    assert!(spool.begin_provisional(CaptureMode::B2bua, CALL_ID, None, Some("z9hG4bK-d")));
    feed_in(&spool, CALL_ID, &invite(CALL_ID));
    assert!(spool.discard(CALL_ID));
    settled(&spool);
    assert!(entries_under(directory.path()).is_empty());
    assert_eq!(spool.backlog_bytes(), 0, "its memory is released");
    assert_eq!(spool.backlog_jobs(), 0, "and no job was needed");
    spool.shutdown();
}

#[test]
fn a_capture_still_going_after_the_spill_age_leaves_a_part_a_crash_can_salvage() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = quick_spill_spool(directory.path());
    spool
        .begin(CaptureMode::B2bua, CALL_ID, None)
        .expect("begins");
    feed_in(&spool, CALL_ID, &invite(CALL_ID));
    assert!(
        wait_until(|| !files_with_extension(directory.path(), "part").is_empty()),
        "a call that goes on gets its file"
    );
    let parts = files_with_extension(directory.path(), "part");
    assert_eq!(parts.len(), 1);
    assert_eq!(read_packets(&parts[0]).len(), 1);

    // What a crash leaves: the part, copied away from the live spool, is
    // finished by the recovery a restart runs.
    let after_crash = tempfile::tempdir().expect("tempdir");
    std::fs::copy(&parts[0], after_crash.path().join("crashed.part")).expect("copy");
    assert_eq!(recover_partial_files(after_crash.path()), 1);
    assert_eq!(
        read_packets(&after_crash.path().join("crashed.pcap")).len(),
        1
    );

    // The call goes on: later packets follow the first in the same file.
    feed_out(&spool, CALL_ID, &response(CALL_ID, 200, "OK", "1 INVITE"));
    assert!(wait_until(|| { read_packets(&parts[0]).len() == 2 }));
    feed_in(&spool, CALL_ID, &bye(CALL_ID));
    assert!(spool.end(CALL_ID));
    assert!(wait_until(|| is_finished(directory.path(), CALL_ID)));
    let finished = files_with_extension(directory.path(), "pcap");
    assert_eq!(finished.len(), 1, "one file, not one per spill");
    let packets = read_packets(&finished[0]);
    assert_eq!(packets.len(), 3);
    assert!(packets[0][42..].starts_with(b"INVITE "), "in order");
    assert!(packets[1][42..].starts_with(b"SIP/2.0 200"));
    assert!(packets[2][42..].starts_with(b"BYE "));
    spool.shutdown();
}

#[test]
fn a_capture_past_sixty_four_kilobytes_is_written_out_without_waiting_for_the_age() {
    let directory = tempfile::tempdir().expect("tempdir");
    // The default age: ten seconds is far past this test.
    let spool = spool_in(directory.path());
    spool
        .begin(CaptureMode::B2bua, CALL_ID, None)
        .expect("begins");
    let message = Bytes::from(message_of(1_000));
    for _ in 0..100 {
        spool.record(CALL_ID, false, peer(), None, Transport::Udp, &message);
    }
    assert!(
        wait_until(|| !files_with_extension(directory.path(), "part").is_empty()),
        "100 kB of packets are not held back for ten seconds"
    );
    assert!(
        spool.backlog_bytes() < 64 * 1024 + 2_048,
        "memory is bounded"
    );
    assert!(spool.end(CALL_ID));
    assert!(wait_until(|| is_finished(directory.path(), CALL_ID)));
    let finished = files_with_extension(directory.path(), "pcap");
    assert_eq!(read_packets(&finished[0]).len(), 100);
    assert_eq!(spool.dropped(), 0);
    spool.shutdown();
}

#[test]
fn a_declined_capture_that_spilled_has_its_part_removed() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = quick_spill_spool(directory.path());
    assert!(spool.begin_provisional(CaptureMode::B2bua, CALL_ID, None, Some("z9hG4bK-d")));
    feed_in(&spool, CALL_ID, &invite(CALL_ID));
    assert!(wait_until(|| !files_with_extension(
        directory.path(),
        "part"
    )
    .is_empty()));
    assert!(spool.discard(CALL_ID));
    assert!(
        wait_until(|| files_with_extension(directory.path(), "part").is_empty()),
        "removed by the pool, behind the spill that made it"
    );
    assert!(files_with_extension(directory.path(), "pcap").is_empty());
    assert!(wait_until(|| spool.backlog_jobs() == 0));
    spool.shutdown();
}

#[test]
fn shutdown_publishes_a_spilled_capture_and_one_still_in_memory() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = quick_spill_spool(directory.path());
    spool
        .begin(CaptureMode::B2bua, CALL_ID, None)
        .expect("begins");
    feed_in(&spool, CALL_ID, &invite(CALL_ID));
    assert!(wait_until(|| !files_with_extension(
        directory.path(),
        "part"
    )
    .is_empty()));
    spool.set_spill_age(Duration::from_secs(3600));
    spool
        .begin(CaptureMode::B2bua, "second@example.test", None)
        .expect("begins");
    feed_in(
        &spool,
        "second@example.test",
        &invite("second@example.test"),
    );
    feed_out(&spool, CALL_ID, &response(CALL_ID, 200, "OK", "1 INVITE"));
    spool.shutdown();
    assert!(files_with_extension(directory.path(), "part").is_empty());
    assert_eq!(files_with_extension(directory.path(), "pcap").len(), 2);
}

/// A frame is lost only to a full queue, so a new capture is refused while
/// there is room left for the frames of those already open.
#[test]
fn a_new_capture_is_refused_before_a_frame_of_an_open_one_is_dropped() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = small_queue_spool(directory.path(), 64);
    spool
        .begin(CaptureMode::B2bua, CALL_ID, None)
        .expect("begins");
    spool.flush();
    spool.hold_writer(true);
    // Up to three quarters of the queue (48 messages), with frames of the
    // open capture.
    let message = Bytes::from(invite(CALL_ID));
    let mut recorded = 0usize;
    let mut fill_to = |target: usize| {
        while spool.data_queued() < target {
            spool.record(CALL_ID, false, peer(), None, Transport::Udp, &message);
            recorded += 1;
        }
    };
    fill_to(47);
    assert_eq!(spool.data_queued(), 47);
    assert!(
        spool
            .begin(CaptureMode::B2bua, "late@example.test", None)
            .is_some(),
        "still under three quarters"
    );
    assert_eq!(spool.data_queued(), 48);
    let before = spool.dropped();
    assert!(
        spool
            .begin(CaptureMode::B2bua, "refused@example.test", None)
            .is_none(),
        "refused with a quarter of the queue still free"
    );
    assert_eq!(spool.uncaptured(), 1);
    assert_eq!(spool.dropped(), before + 1, "the refusal, counted once");
    // The room is for the frames of what is open: none of them is dropped.
    fill_to(64);
    assert_eq!(spool.dropped(), before + 1, "no frame lost to the refusal");
    assert_eq!(spool.data_queued(), 64);
    spool.hold_writer(false);
    assert!(spool.end(CALL_ID));
    assert!(spool.end("late@example.test"));
    assert!(wait_until(|| spool.open_calls() == 0));
    assert!(wait_until(|| is_finished(directory.path(), CALL_ID)));
    let first = files_with_extension(directory.path(), "pcap")
        .into_iter()
        .find(|path| file_name_starts_with(path, "call-a"))
        .expect("the open capture's file");
    assert_eq!(read_packets(&first).len(), recorded);
    spool.shutdown();
}

/// A pool that falls behind refuses new captures, and what it holds is
/// written once it catches up: nothing already open loses a frame to it.
#[test]
fn a_finisher_backlog_refuses_new_captures_and_never_drops_an_open_ones_frames() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = small_queue_spool(directory.path(), 16);
    spool
        .begin(CaptureMode::B2bua, CALL_ID, None)
        .expect("begins");
    spool.hold_finisher(true);
    for index in 0..16 {
        let done = format!("done-{index}@example.test");
        spool
            .begin(CaptureMode::B2bua, &done, None)
            .expect("begins");
        feed_in(&spool, &done, &invite(&done));
        spool.end(&done);
        // One at a time, so the writer's queue is never what refuses.
        assert!(wait_until(|| spool.backlog_jobs() == index + 1));
    }
    assert!(wait_until(|| spool.open_calls() == 1));
    let before = spool.dropped();
    assert!(
        spool
            .begin(CaptureMode::B2bua, "late@example.test", None)
            .is_none(),
        "the pool holds as many jobs as the queue allows messages"
    );
    assert_eq!(spool.dropped(), before + 1);
    let message = Bytes::from(invite(CALL_ID));
    for _ in 0..8 {
        spool.record(CALL_ID, false, peer(), None, Transport::Udp, &message);
    }
    assert_eq!(spool.dropped(), before + 1, "the open capture lost nothing");

    spool.hold_finisher(false);
    assert!(wait_until(|| spool.backlog_jobs() == 0));
    assert!(
        spool
            .begin(CaptureMode::B2bua, "after@example.test", None)
            .is_some(),
        "admitted again once the pool has caught up"
    );
    assert!(spool.end(CALL_ID));
    assert!(spool.end("after@example.test"));
    assert!(wait_until(|| spool.open_calls() == 0));
    assert!(wait_until(|| is_finished(directory.path(), CALL_ID)));
    let first = files_with_extension(directory.path(), "pcap")
        .into_iter()
        .find(|path| file_name_starts_with(path, "call-a"))
        .expect("the open capture's file");
    assert_eq!(read_packets(&first).len(), 8);
    spool.shutdown();
}

/// Packets held in memory are bounded too: the pool holds them until it has
/// written them.
#[test]
fn memory_held_for_the_pool_bounds_new_captures() {
    let directory = tempfile::tempdir().expect("tempdir");
    // 64 messages of queue allow a megabyte.
    let spool = small_queue_spool(directory.path(), 64);
    spool
        .begin(CaptureMode::B2bua, CALL_ID, None)
        .expect("begins");
    spool.hold_finisher(true);
    let message = Bytes::from(message_of(40_000));
    for _ in 0..30 {
        spool.record(CALL_ID, false, peer(), None, Transport::Udp, &message);
        assert!(wait_until(|| spool.data_queued() == 0));
    }
    assert!(spool.backlog_bytes() >= 1_048_576);
    assert!(
        spool
            .begin(CaptureMode::B2bua, "late@example.test", None)
            .is_none(),
        "a megabyte of packets is waiting for the disk"
    );
    spool.hold_finisher(false);
    assert!(wait_until(|| spool.backlog_jobs() == 0));
    assert!(spool.end(CALL_ID));
    assert!(wait_until(|| is_finished(directory.path(), CALL_ID)));
    assert!(wait_until(|| spool.backlog_bytes() == 0));
    assert!(
        spool
            .begin(CaptureMode::B2bua, "after@example.test", None)
            .is_some(),
        "admitted again once the memory is released"
    );
    spool.shutdown();
}

/// Completed, declined, spilled and refused captures all leave the stores and
/// the pool's backlog at nothing.
#[test]
fn the_stores_and_the_finisher_backlog_drain_after_every_kind_of_call() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = quick_spill_spool(directory.path());
    for index in 0..30 {
        let done = format!("done-{index}@example.test");
        spool
            .begin(CaptureMode::B2bua, &done, None)
            .expect("begins");
        feed_in(&spool, &done, &invite(&done));
        if index % 3 == 0 {
            // Long enough to be written out while it goes on.
            std::thread::sleep(Duration::from_millis(250));
        }
        spool.end(&done);

        let declined = format!("declined-{index}@example.test");
        assert!(spool.begin_provisional(CaptureMode::B2bua, &declined, None, Some("z9hG4bK-x")));
        feed_in(&spool, &declined, &invite(&declined));
        if index % 3 == 0 {
            std::thread::sleep(Duration::from_millis(250));
        }
        assert!(spool.discard(&declined));
    }
    assert!(wait_until(|| {
        spool.flush();
        spool.open_calls() == 0
    }));
    assert!(wait_until(|| spool.backlog_jobs() == 0));
    assert_eq!(spool.mapped_call_ids(), 0);
    assert_eq!(spool.backlog_bytes(), 0, "every buffer released");
    assert_eq!(spool.data_queued(), 0);
    assert!(files_with_extension(directory.path(), "part").is_empty());
    assert_eq!(files_with_extension(directory.path(), "pcap").len(), 30);
    spool.shutdown();
}

/// A B-leg siphon had no room to capture is not in the A-leg's sidecar, and is
/// counted as uncaptured.
fn assert_refused_leg_is_not_listed(spool: &Spool, directory: &Path, refuse: impl FnOnce()) {
    const REFUSED_LEG: &str = "refused-b@example.test";
    spool
        .begin(CaptureMode::B2bua, CALL_ID, None)
        .expect("begins");
    feed_in(spool, CALL_ID, &invite(CALL_ID));
    let before = spool.uncaptured();
    refuse();
    spool.add_leg(CALL_ID, REFUSED_LEG);
    assert_eq!(spool.uncaptured(), before + 1, "counted as uncaptured");
    assert!(!spool.is_capturing(REFUSED_LEG));
    spool.hold_writer(false);
    spool.hold_finisher(false);
    assert!(spool.end(CALL_ID));
    assert!(wait_until(|| is_finished(directory, CALL_ID)));
    let a_leg: Vec<PathBuf> = files_with_extension(directory, "pcap")
        .into_iter()
        .filter(|path| file_name_starts_with(path, "call-a"))
        .collect();
    assert_eq!(a_leg.len(), 1, "{a_leg:?}");
    assert!(
        !files_with_extension(directory, "pcap")
            .iter()
            .any(|path| file_name_starts_with(path, "refused-b")),
        "the refused leg has no file"
    );
    let sidecar: serde_json::Value = serde_json::from_slice(
        &std::fs::read(a_leg[0].with_extension("json")).expect("the A-leg's sidecar"),
    )
    .expect("json");
    let listed = sidecar["legs"].as_array().expect("legs");
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert_eq!(listed[0]["sip_call_id"], CALL_ID);
}

#[test]
fn a_leg_refused_at_three_quarters_of_the_queue_is_not_in_the_a_leg_sidecar() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = small_queue_spool(directory.path(), 64);
    assert_refused_leg_is_not_listed(&spool, directory.path(), || {
        spool.hold_writer(true);
        let message = Bytes::from(invite(CALL_ID));
        while spool.data_queued() < 48 {
            spool.record(CALL_ID, false, peer(), None, Transport::Udp, &message);
        }
    });
    spool.shutdown();
}

#[test]
fn a_leg_refused_by_the_finisher_backlog_is_not_in_the_a_leg_sidecar() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = small_queue_spool(directory.path(), 16);
    assert_refused_leg_is_not_listed(&spool, directory.path(), || {
        spool.hold_finisher(true);
        for index in 0..16 {
            let done = format!("done-{index}@example.test");
            spool
                .begin(CaptureMode::B2bua, &done, None)
                .expect("begins");
            feed_in(&spool, &done, &invite(&done));
            spool.end(&done);
            assert!(wait_until(|| spool.backlog_jobs() == index + 1));
        }
    });
    spool.shutdown();
}

/// A barrier is answered once the pool has written what it was handed, not
/// before and not by polling: what a flush waited for is on disk.
#[test]
fn a_barrier_waits_for_the_finisher_and_is_answered_when_it_goes_idle() {
    let directory = tempfile::tempdir().expect("tempdir");
    let spool = spool_in(directory.path());
    spool
        .begin(CaptureMode::B2bua, CALL_ID, None)
        .expect("begins");
    feed_in(&spool, CALL_ID, &invite(CALL_ID));
    spool.hold_finisher(true);
    assert!(spool.end(CALL_ID));
    assert!(wait_until(|| spool.backlog_jobs() == 1));

    let (done, answered) = flume::bounded(1);
    let flusher = {
        let spool = Arc::clone(&spool);
        std::thread::spawn(move || {
            spool.flush();
            let _ = done.send(());
        })
    };
    assert!(
        answered.recv_timeout(Duration::from_millis(500)).is_err(),
        "the pool still holds the file: the barrier waits"
    );
    assert!(files_with_extension(directory.path(), "pcap").is_empty());
    spool.hold_finisher(false);
    assert!(
        answered.recv_timeout(Duration::from_secs(5)).is_ok(),
        "answered when the pool goes idle"
    );
    assert!(
        is_finished(directory.path(), CALL_ID),
        "and what it waited for is on disk"
    );
    flusher.join().expect("joins");
    spool.shutdown();
}
