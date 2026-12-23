//! A hold shorter than the poll: a refresh that falls due once the hold has
//! passed since the last good read waits for a read of the source, and only
//! that read decides whether it goes.

use std::sync::Arc;
use std::time::Duration;

use super::tests::{held, list, nothing_is_left_behind, running, sent, switchable, tick, AOR};
use crate::registrant::source::{reconcile_loop, HttpSource, RegistrantSource};
use crate::registrant::test_support;

/// The poll runs every 60 s and the hold is 18 s, as a controller that leases
/// trunks for less than its poll serves them.
const HOLD: u32 = 18;

/// Past the hold, a good read at t=0 and the next poll still 15 s away.
async fn between_polls(manager: &crate::registrant::RegistrantManager) {
    manager.record_source_read();
    tokio::time::advance(Duration::from_secs(45)).await;
}

#[tokio::test(start_paused = true)]
async fn a_refresh_past_the_hold_waits_for_a_read_and_goes_once_it_succeeds() {
    let (manager, context, receiver) = running();
    manager.add(held(AOR, Some(HOLD)));
    between_polls(&manager).await;

    test_support::make_due(&manager, AOR);
    tick(&manager, &context);
    assert_eq!(sent(&receiver), 0, "no REGISTER before the source is read");
    assert_eq!(manager.len(), 1, "held back, not stood down");
    assert_eq!(manager.source_confirmations_requested(), 1);

    // The read the loop runs at once comes back good.
    manager.record_source_fetch_started();
    manager.record_source_read();
    tick(&manager, &context);
    assert_eq!(sent(&receiver), 1, "the refresh goes after the good read");
    assert_eq!(manager.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_refresh_past_the_hold_stands_down_when_the_read_fails() {
    let (manager, context, receiver) = running();
    manager.add(held(AOR, Some(HOLD)));
    between_polls(&manager).await;

    test_support::make_due(&manager, AOR);
    tick(&manager, &context);
    assert_eq!(sent(&receiver), 0);

    manager.record_source_fetch_started();
    assert_eq!(manager.record_source_unreadable(), 1, "stood down at once");
    tick(&manager, &context);
    assert_eq!(sent(&receiver), 0, "nothing goes, not even a de-REGISTER");
    nothing_is_left_behind(&manager);
}

/// A read still out when the hold passes is not a good read: the entry stays
/// held back, and no second read is asked for while it is out.
#[tokio::test(start_paused = true)]
async fn a_read_hung_across_the_hold_holds_the_refresh_back() {
    let (manager, context, receiver) = running();
    manager.add(held(AOR, Some(HOLD)));
    manager.record_source_read();
    tokio::time::advance(Duration::from_secs(10)).await;
    manager.record_source_fetch_started();
    tokio::time::advance(Duration::from_secs(35)).await;

    for _ in 0..3 {
        test_support::make_due(&manager, AOR);
        tick(&manager, &context);
    }
    assert_eq!(sent(&receiver), 0);
    assert_eq!(manager.len(), 1);
    assert_eq!(
        manager.source_confirmations_requested(),
        0,
        "the read already out answers it"
    );
}

#[tokio::test(start_paused = true)]
async fn entries_due_together_share_one_read() {
    let (manager, context, receiver) = running();
    let aors: Vec<String> = (0..5)
        .map(|index| format!("sip:trunk{index}@carrier.example"))
        .collect();
    for aor in &aors {
        manager.add(held(aor, Some(HOLD)));
    }
    between_polls(&manager).await;

    for _ in 0..4 {
        for aor in &aors {
            test_support::make_due(&manager, aor);
        }
        tick(&manager, &context);
    }
    assert_eq!(sent(&receiver), 0);
    assert_eq!(manager.source_confirmations_requested(), 1);

    manager.record_source_fetch_started();
    manager.record_source_read();
    tick(&manager, &context);
    assert_eq!(sent(&receiver), aors.len());
}

/// A hold shorter than the tick: by the time the loop looks, the hold has
/// passed again since the read it asked for. That read still lets it go.
#[tokio::test(start_paused = true)]
async fn a_hold_shorter_than_the_tick_still_refreshes_after_the_read() {
    let (manager, context, receiver) = running();
    manager.add(held(AOR, Some(0)));
    manager.record_source_read();
    tokio::time::advance(Duration::from_secs(5)).await;

    test_support::make_due(&manager, AOR);
    tick(&manager, &context);
    assert_eq!(sent(&receiver), 0);

    tokio::time::advance(Duration::from_millis(300)).await;
    manager.record_source_fetch_started();
    manager.record_source_read();
    tokio::time::advance(Duration::from_secs(5)).await;
    tick(&manager, &context);
    assert_eq!(sent(&receiver), 1);
}

/// A read only answers the refresh that asked for it: the next one, past the
/// hold again, asks for a read of its own.
#[tokio::test(start_paused = true)]
async fn the_next_refresh_asks_for_a_read_of_its_own() {
    let (manager, context, receiver) = running();
    manager.add(held(AOR, Some(HOLD)));
    between_polls(&manager).await;
    test_support::make_due(&manager, AOR);
    tick(&manager, &context);
    manager.record_source_fetch_started();
    manager.record_source_read();
    tick(&manager, &context);
    assert_eq!(sent(&receiver), 1);
    manager.handle_success(AOR, 3600);

    tokio::time::advance(Duration::from_secs(1800)).await;
    test_support::make_due(&manager, AOR);
    tick(&manager, &context);
    assert_eq!(
        sent(&receiver),
        0,
        "an old read does not answer a new refresh"
    );
    assert_eq!(manager.source_confirmations_requested(), 2);
}

/// Within the hold nothing waits and nothing extra is read.
#[tokio::test(start_paused = true)]
async fn a_refresh_within_the_hold_goes_without_a_read() {
    let (manager, context, receiver) = running();
    manager.add(held(AOR, Some(HOLD)));
    manager.record_source_read();
    tokio::time::advance(Duration::from_secs(u64::from(HOLD) - 1)).await;

    test_support::make_due(&manager, AOR);
    tick(&manager, &context);
    assert_eq!(sent(&receiver), 1);
    assert_eq!(manager.source_confirmations_requested(), 0);
}

/// Entries without a hold, and YAML or script entries, never wait for a read.
#[tokio::test(start_paused = true)]
async fn entries_without_a_source_hold_never_wait() {
    let (manager, context, receiver) = running();
    manager.add(held(AOR, None));
    manager.add(test_support::trunk("sip:yaml@carrier.example"));
    between_polls(&manager).await;
    tokio::time::advance(Duration::from_secs(3600)).await;

    test_support::make_due(&manager, AOR);
    test_support::make_due(&manager, "sip:yaml@carrier.example");
    tick(&manager, &context);
    assert_eq!(sent(&receiver), 2);
    assert_eq!(manager.source_confirmations_requested(), 0);
}

// ---------------------------------------------------------------------------
// Through the poll loop, against a real endpoint
// ---------------------------------------------------------------------------

fn polled_every_minute(base: &str) -> Arc<RegistrantSource> {
    Arc::new(RegistrantSource::Http(
        HttpSource::new(crate::config::RegistrantHttpConfig {
            url: format!("{base}/trunks"),
            refresh_secs: 60,
            timeout_ms: 1000,
            auth_header: None,
            lookup_url: None,
            oauth2: None,
        })
        .expect("the HTTP client builds"),
    ))
}

async fn eventually(what: &str, condition: impl Fn() -> bool) {
    for _ in 0..200 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("timed out waiting for {what}");
}

/// The run the CR describes: poll 60 s, a short hold, the source down after
/// the first read. The refresh due after the hold sends nothing, and the read
/// the refresh asks for stands the entry down long before the next poll.
#[tokio::test]
async fn the_loop_reads_at_once_when_a_refresh_past_the_hold_asks_and_the_source_is_down() {
    let endpoint = switchable(Some(&list(r#","hold_secs":1"#))).await;
    let (manager, context, receiver) = running();
    let loop_task = tokio::spawn(reconcile_loop(
        Arc::clone(&manager),
        polled_every_minute(&endpoint.base),
    ));
    eventually("the first read", || manager.len() == 1).await;
    endpoint.serve(None);
    tokio::time::sleep(Duration::from_millis(1100)).await;

    test_support::make_due(&manager, AOR);
    tick(&manager, &context);
    assert_eq!(
        sent(&receiver),
        0,
        "no refresh past the hold without a read"
    );

    eventually("the stand-down", || manager.is_empty()).await;
    tick(&manager, &context);
    assert_eq!(sent(&receiver), 0);
    nothing_is_left_behind(&manager);
    loop_task.abort();
}

/// The same with the source healthy: the read the refresh asks for comes back
/// good and the refresh goes, long before the next poll.
#[tokio::test]
async fn the_loop_reads_at_once_and_the_refresh_goes_when_the_source_is_healthy() {
    let endpoint = switchable(Some(&list(r#","hold_secs":1"#))).await;
    let (manager, context, receiver) = running();
    let loop_task = tokio::spawn(reconcile_loop(
        Arc::clone(&manager),
        polled_every_minute(&endpoint.base),
    ));
    eventually("the first read", || manager.len() == 1).await;
    tokio::time::sleep(Duration::from_millis(1100)).await;

    test_support::make_due(&manager, AOR);
    tick(&manager, &context);
    assert_eq!(sent(&receiver), 0, "held back until the source is read");

    let mut delivered = 0;
    for _ in 0..200 {
        tick(&manager, &context);
        delivered += sent(&receiver);
        if delivered > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(delivered, 1, "the refresh goes after the good read");
    assert_eq!(manager.len(), 1, "never stood down");
    loop_task.abort();
}
