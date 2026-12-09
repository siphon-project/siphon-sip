//! ICE an app trickles before its offer is answered.
//!
//! An app starts trickling candidates as soon as it has posted its offer, and
//! the offer is not answered until the auth service has verified it (seconds,
//! on a slow service). A batch that arrives in that gap names an attempt that
//! does not exist yet. Dropping it can leave the engine with none of the app's
//! candidates, so the batch is held for the attempt it names and applied once
//! the attempt exists, after its own signature has verified as the attempt's
//! identity. A batch is held only while it is young, and an attempt that never
//! comes is forgotten.
//!
//! Nothing here is verified when it is held, so the store is bounded on every
//! axis: candidates per attempt, attempts in all, and age.

use std::time::Duration;

use dashmap::mapref::entry::Entry;
use dashmap::DashMap;

/// How long a batch is held for its attempt.
pub const HELD_FOR: Duration = Duration::from_secs(45);
/// The most candidates held for one attempt.
pub const MAX_CANDIDATES: usize = 32;
/// The most attempts held for at once.
pub const MAX_ATTEMPTS: usize = 1_024;

/// One early batch, kept with the signature it came with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldBatch {
    /// `candidate:` lines.
    pub lines: Vec<String>,
    /// The app said no more are coming.
    pub end_of_candidates: bool,
    pub x_sign: String,
    pub x_data: String,
    pub service_provider: Option<String>,
}

#[derive(Debug)]
struct Held {
    /// When the first batch for the attempt arrived, in ms since the epoch.
    since_ms: u64,
    batches: Vec<HeldBatch>,
    candidates: usize,
}

/// Why a batch was not held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotHeld {
    /// As many attempts are held as the store takes.
    Full,
}

/// Early batches by (`sessionId`, attempt id).
#[derive(Debug, Default)]
pub struct EarlyIce {
    held: DashMap<(String, String), Held>,
}

impl EarlyIce {
    /// Hold `batch` for `attempt`. Candidates past [`MAX_CANDIDATES`] for the
    /// attempt are dropped; an end-of-candidates is kept.
    pub fn hold(
        &self,
        attempt: (String, String),
        mut batch: HeldBatch,
        now_ms: u64,
    ) -> Result<(), NotHeld> {
        if self.held.len() >= MAX_ATTEMPTS && !self.held.contains_key(&attempt) {
            return Err(NotHeld::Full);
        }
        match self.held.entry(attempt) {
            Entry::Occupied(mut entry) => {
                let held = entry.get_mut();
                let room = MAX_CANDIDATES.saturating_sub(held.candidates);
                batch.lines.truncate(room);
                held.candidates += batch.lines.len();
                held.batches.push(batch);
            }
            Entry::Vacant(entry) => {
                batch.lines.truncate(MAX_CANDIDATES);
                entry.insert(Held {
                    since_ms: now_ms,
                    candidates: batch.lines.len(),
                    batches: vec![batch],
                });
            }
        }
        Ok(())
    }

    /// The batches held for `attempt`, in arrival order, unless they are past
    /// [`HELD_FOR`]. They are no longer held either way.
    pub fn take(&self, attempt: &(String, String), now_ms: u64) -> Vec<HeldBatch> {
        self.held
            .remove(attempt)
            .filter(|(_, held)| !expired(held, now_ms))
            .map(|(_, held)| held.batches)
            .unwrap_or_default()
    }

    /// Forget batches past [`HELD_FOR`].
    pub fn sweep(&self, now_ms: u64) {
        self.held.retain(|_, held| !expired(held, now_ms));
    }

    /// How many attempts are held for.
    pub fn len(&self) -> usize {
        self.held.len()
    }

    /// Whether nothing is held.
    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }
}

fn expired(held: &Held, now_ms: u64) -> bool {
    let held_for = u64::try_from(HELD_FOR.as_millis()).unwrap_or(u64::MAX);
    now_ms.saturating_sub(held.since_ms) > held_for
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_764_600_000_000;

    fn key(nonce: &str) -> (String, String) {
        ("+15550100|h:aaaa".to_owned(), nonce.to_owned())
    }

    fn batch(lines: usize, x_data: &str) -> HeldBatch {
        HeldBatch {
            lines: (0..lines)
                .map(|index| {
                    format!(
                        "candidate:{index} 1 udp 2122260223 192.0.2.40 {} typ host",
                        50_000 + index
                    )
                })
                .collect(),
            end_of_candidates: false,
            x_sign: "cd34".to_owned(),
            x_data: x_data.to_owned(),
            service_provider: None,
        }
    }

    #[test]
    fn batches_come_back_in_order_once() {
        let store = EarlyIce::default();
        store.hold(key("n-1"), batch(2, "a"), NOW).unwrap();
        store.hold(key("n-1"), batch(1, "b"), NOW + 100).unwrap();
        let taken = store.take(&key("n-1"), NOW + 3_000);
        assert_eq!(
            taken
                .iter()
                .map(|batch| batch.x_data.as_str())
                .collect::<Vec<_>>(),
            ["a", "b"]
        );
        assert!(store.take(&key("n-1"), NOW + 3_000).is_empty());
        assert!(store.is_empty());
    }

    #[test]
    fn an_attempt_holds_at_most_thirty_two_candidates() {
        let store = EarlyIce::default();
        store.hold(key("n-1"), batch(30, "a"), NOW).unwrap();
        let mut last = batch(5, "b");
        last.end_of_candidates = true;
        store.hold(key("n-1"), last, NOW).unwrap();
        let taken = store.take(&key("n-1"), NOW);
        assert_eq!(taken[0].lines.len(), 30);
        assert_eq!(taken[1].lines.len(), 2, "cut at the cap");
        assert!(taken[1].end_of_candidates, "the end is still said");
    }

    #[test]
    fn a_batch_older_than_the_hold_is_not_given_back_and_a_sweep_forgets_it() {
        let store = EarlyIce::default();
        store.hold(key("n-1"), batch(1, "a"), NOW).unwrap();
        store.hold(key("n-2"), batch(1, "b"), NOW).unwrap();
        let later = NOW + 45_001;
        assert!(store.take(&key("n-1"), later).is_empty());
        store.sweep(later);
        assert!(store.is_empty());
    }

    #[test]
    fn the_store_holds_a_bounded_number_of_attempts() {
        let store = EarlyIce::default();
        for index in 0..MAX_ATTEMPTS {
            store
                .hold(key(&format!("n-{index}")), batch(1, "a"), NOW)
                .unwrap();
        }
        assert_eq!(
            store.hold(key("one-more"), batch(1, "a"), NOW),
            Err(NotHeld::Full)
        );
        store
            .hold(key("n-0"), batch(1, "b"), NOW)
            .expect("an attempt already held takes more");
        assert_eq!(store.len(), MAX_ATTEMPTS);
    }

    #[test]
    fn holding_is_safe_from_many_threads() {
        let store = std::sync::Arc::new(EarlyIce::default());
        let threads: Vec<_> = (0..8)
            .map(|thread| {
                let store = std::sync::Arc::clone(&store);
                std::thread::spawn(move || {
                    for index in 0..10 {
                        store
                            .hold(key(&format!("n-{thread}-{index}")), batch(1, "a"), NOW)
                            .unwrap();
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        assert_eq!(store.len(), 80);
    }
}
