use super::*;
use std::sync::Arc;

const NOW: u64 = 1_764_600_000_000;
const ID: &str = "0F8E2C1A-7B3D-4E5F-9A6B-1C2D3E4F5A6B";

/// Ron's window: five minutes back, thirty seconds ahead.
fn window() -> Window {
    Window {
        max_age: Duration::from_secs(300),
        max_future: Duration::from_secs(30),
    }
}

fn x_data(signed_at_ms: u64) -> XData {
    parse_x_data(&format!("{ID}:{signed_at_ms}")).expect("parses")
}

#[test]
fn x_data_is_an_id_and_a_millisecond_timestamp() {
    let parsed = parse_x_data(&format!("{ID}:{NOW}")).expect("parses");
    // Ids compare case-insensitively: the same UUID upper- or lower-cased is
    // the same request.
    assert_eq!(parsed.id, ID.to_ascii_lowercase());
    assert_eq!(parsed.signed_at_ms, NOW);
    // An id that itself holds a colon splits at the last one.
    let parsed = parse_x_data("a:b:42").expect("parses");
    assert_eq!(parsed.id, "a:b");
    assert_eq!(parsed.signed_at_ms, 42);
}

#[test]
fn malformed_x_data_is_refused() {
    for bad in [
        "",
        "no-colon",
        ":123",
        "id:",
        "id:12a",
        "id:-5",
        "id: 5",
        "id:99999999999999999999999",
    ] {
        assert_eq!(parse_x_data(bad), Err(FreshnessError::Malformed), "{bad:?}");
    }
}

#[test]
fn the_window_reaches_five_minutes_back_and_thirty_seconds_ahead() {
    let window = window();
    for signed_at in [NOW, NOW - 300_000, NOW + 30_000, NOW - 1, NOW + 1] {
        assert_eq!(window.check(&x_data(signed_at), NOW), Ok(()), "{signed_at}");
    }
    assert_eq!(
        window.check(&x_data(NOW - 300_001), NOW),
        Err(FreshnessError::TooOld {
            age_ms: 300_001,
            max_age_ms: 300_000
        })
    );
    assert_eq!(
        window.check(&x_data(NOW + 30_001), NOW),
        Err(FreshnessError::InTheFuture {
            ahead_ms: 30_001,
            max_future_ms: 30_000
        })
    );
}

#[test]
fn an_id_is_accepted_once() {
    let guard = ReplayGuard::new(window());
    let request = x_data(NOW);
    assert_eq!(guard.precheck(&request, NOW), Ok(()));
    assert_eq!(guard.accept(&request, NOW), Ok(()));
    assert_eq!(
        guard.precheck(&request, NOW + 1),
        Err(FreshnessError::Replayed)
    );
    assert_eq!(
        guard.accept(&request, NOW + 1),
        Err(FreshnessError::Replayed)
    );
    // A different id signed at the same moment is a different request.
    let other = parse_x_data(&format!("other:{NOW}")).expect("parses");
    assert_eq!(guard.accept(&other, NOW), Ok(()));
}

#[test]
fn a_precheck_records_nothing() {
    let guard = ReplayGuard::new(window());
    assert_eq!(guard.precheck(&x_data(NOW), NOW), Ok(()));
    assert!(guard.is_empty());
    assert_eq!(guard.accept(&x_data(NOW), NOW), Ok(()));
}

#[test]
fn a_replay_is_caught_for_as_long_as_its_timestamp_stays_inside_the_window() {
    // Signed 30 s in the future, the most a client may: it stays inside the
    // window until it is five minutes old, 5.5 minutes from now. The record
    // must outlive that, or the last replays get through.
    let guard = ReplayGuard::new(window());
    let request = x_data(NOW + 30_000);
    assert_eq!(guard.accept(&request, NOW), Ok(()));
    let last_moment_in_window = NOW + 30_000 + 300_000;
    assert_eq!(
        guard.window().check(&request, last_moment_in_window),
        Ok(())
    );
    guard.sweep(last_moment_in_window);
    assert_eq!(
        guard.accept(&request, last_moment_in_window),
        Err(FreshnessError::Replayed)
    );
    // One millisecond later the window itself refuses it.
    assert!(matches!(
        guard.accept(&request, last_moment_in_window + 1),
        Err(FreshnessError::TooOld { .. })
    ));
}

#[test]
fn a_request_outside_the_window_is_never_recorded() {
    let guard = ReplayGuard::new(window());
    assert!(guard.accept(&x_data(NOW - 400_000), NOW).is_err());
    assert!(guard.accept(&x_data(NOW + 40_000), NOW).is_err());
    assert!(guard.is_empty());
}

#[test]
fn the_store_drains_to_empty_once_every_id_has_left_the_window() {
    let guard = ReplayGuard::new(window());
    for index in 0..1_000u64 {
        let request = parse_x_data(&format!("id-{index}:{}", NOW - index)).expect("parses");
        assert_eq!(guard.accept(&request, NOW), Ok(()));
    }
    assert_eq!(guard.len(), 1_000);
    assert_eq!(guard.sweep(NOW + 1), 0, "nothing expires early");
    let retention = u64::try_from(window().retention().as_millis()).expect("fits");
    assert_eq!(guard.sweep(NOW + retention), 1_000);
    assert!(guard.is_empty());
}

#[test]
fn of_two_racing_requests_with_one_id_exactly_one_is_accepted() {
    for _ in 0..50 {
        let guard = Arc::new(ReplayGuard::new(window()));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let guard = Arc::clone(&guard);
                std::thread::spawn(move || guard.accept(&x_data(NOW), NOW).is_ok())
            })
            .collect();
        let accepted = threads
            .into_iter()
            .map(|thread| thread.join().expect("joins"))
            .filter(|accepted| *accepted)
            .count();
        assert_eq!(accepted, 1);
    }
}

#[test]
fn each_refusal_has_its_own_counter_label() {
    let labels = [
        FreshnessError::Malformed.reason(),
        FreshnessError::TooOld {
            age_ms: 0,
            max_age_ms: 0,
        }
        .reason(),
        FreshnessError::InTheFuture {
            ahead_ms: 0,
            max_future_ms: 0,
        }
        .reason(),
        FreshnessError::Replayed.reason(),
    ];
    let unique: std::collections::HashSet<_> = labels.iter().collect();
    assert_eq!(unique.len(), labels.len());
}
