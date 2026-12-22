//! Which SIP call a Diameter session or an SBI app session is run for, so
//! its HEP packets carry that call's Call-ID as their correlation ID (chunk
//! 0x0011) and a collector shows them with the call.
//!
//! An entry is made where siphon learns the pair (the `call_id=` of a script
//! request, the User-Session-Id of Ro and Rf, an app session created for a
//! call) and ends with the session: the answer that closes a Diameter session
//! (STA, the CCA to a TERMINATION_REQUEST, the ACA to a STOP or EVENT record)
//! or the answer to an app session's delete. A session whose end siphon never
//! sees is dropped [`MAX_AGE`] after it was bound, by the sweep the installed
//! sender runs.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;

/// How long an entry outlives a session whose end siphon never saw.
pub const MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);

/// How often the installed sender sweeps entries older than [`MAX_AGE`].
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// What kind of session a key names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A Diameter Session-Id.
    Diameter,
    /// An SBI app session id.
    Sbi,
}

struct Entry {
    sip_call_id: Arc<str>,
    bound_at: Instant,
}

/// Session to SIP Call-ID, one map per kind, with a live count so a lookup
/// while nothing is bound is one relaxed load.
#[derive(Default)]
pub struct Correlations {
    diameter: DashMap<Box<str>, Entry>,
    sbi: DashMap<Box<str>, Entry>,
    count: AtomicUsize,
}

impl Correlations {
    fn map(&self, kind: Kind) -> &DashMap<Box<str>, Entry> {
        match kind {
            Kind::Diameter => &self.diameter,
            Kind::Sbi => &self.sbi,
        }
    }

    /// Record that `session` is run for the SIP call `sip_call_id`. A second
    /// bind of the same session replaces the first.
    pub fn bind(&self, kind: Kind, session: &str, sip_call_id: &str) {
        self.bind_at(kind, session, sip_call_id, Instant::now());
    }

    fn bind_at(&self, kind: Kind, session: &str, sip_call_id: &str, now: Instant) {
        if session.is_empty() || sip_call_id.is_empty() {
            return;
        }
        let entry = Entry {
            sip_call_id: Arc::from(sip_call_id),
            bound_at: now,
        };
        if self.map(kind).insert(Box::from(session), entry).is_none() {
            self.count.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The SIP Call-ID `session` is run for, if bound.
    pub fn get(&self, kind: Kind, session: &str) -> Option<Arc<str>> {
        if self.count.load(Ordering::Relaxed) == 0 {
            return None;
        }
        self.map(kind)
            .get(session)
            .map(|entry| Arc::clone(&entry.sip_call_id))
    }

    /// The session ended: forget it.
    pub fn end(&self, kind: Kind, session: &str) {
        if self.count.load(Ordering::Relaxed) == 0 {
            return;
        }
        if self.map(kind).remove(session).is_some() {
            self.count.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Drop every entry bound more than `max_age` before `now`. Returns how
    /// many went.
    pub fn sweep(&self, now: Instant, max_age: Duration) -> usize {
        let mut removed = 0;
        for map in [&self.diameter, &self.sbi] {
            map.retain(|_, entry| {
                let keep = now.saturating_duration_since(entry.bound_at) <= max_age;
                if !keep {
                    removed += 1;
                }
                keep
            });
        }
        self.count.fetch_sub(removed, Ordering::Relaxed);
        removed
    }

    /// Entries held, both kinds.
    pub fn len(&self) -> usize {
        self.count.load(Ordering::Relaxed)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bind_get_and_end() {
        let correlations = Correlations::default();
        assert!(correlations.get(Kind::Diameter, "s;1").is_none());
        correlations.bind(Kind::Diameter, "s;1", "call-1@example.org");
        assert_eq!(
            correlations.get(Kind::Diameter, "s;1").as_deref(),
            Some("call-1@example.org")
        );
        // The kinds are separate key spaces.
        assert!(correlations.get(Kind::Sbi, "s;1").is_none());
        correlations.end(Kind::Diameter, "s;1");
        assert!(correlations.get(Kind::Diameter, "s;1").is_none());
        assert!(correlations.is_empty());
    }

    #[test]
    fn rebinding_replaces_and_counts_once() {
        let correlations = Correlations::default();
        correlations.bind(Kind::Sbi, "app-1", "call-1@example.org");
        correlations.bind(Kind::Sbi, "app-1", "call-2@example.org");
        assert_eq!(correlations.len(), 1);
        assert_eq!(
            correlations.get(Kind::Sbi, "app-1").as_deref(),
            Some("call-2@example.org")
        );
    }

    #[test]
    fn empty_keys_are_not_bound_and_unknown_ends_are_ignored() {
        let correlations = Correlations::default();
        correlations.bind(Kind::Diameter, "", "call-1@example.org");
        correlations.bind(Kind::Diameter, "s;1", "");
        assert!(correlations.is_empty());
        correlations.bind(Kind::Diameter, "s;1", "call-1@example.org");
        correlations.end(Kind::Diameter, "s;unknown");
        correlations.end(Kind::Sbi, "s;1");
        assert_eq!(correlations.len(), 1);
    }

    #[test]
    fn sweep_drops_only_entries_past_the_age() {
        let correlations = Correlations::default();
        let start = Instant::now();
        correlations.bind_at(Kind::Diameter, "old", "call-1@example.org", start);
        correlations.bind_at(
            Kind::Sbi,
            "young",
            "call-2@example.org",
            start + Duration::from_secs(100),
        );
        let removed = correlations.sweep(start + Duration::from_secs(150), Duration::from_secs(60));
        assert_eq!(removed, 1);
        assert!(correlations.get(Kind::Diameter, "old").is_none());
        assert!(correlations.get(Kind::Sbi, "young").is_some());
        assert_eq!(correlations.len(), 1);
    }

    /// Leak check: N sessions ended, N abandoned and swept, N bound and ended
    /// from other threads: the maps and the count drain to zero.
    #[test]
    fn drains_to_zero_after_ended_and_abandoned_sessions() {
        let correlations = Arc::new(Correlations::default());
        let threads: Vec<_> = (0..4)
            .map(|thread| {
                let correlations = Arc::clone(&correlations);
                std::thread::spawn(move || {
                    for index in 0..500 {
                        let session = format!("s;{thread};{index}");
                        correlations.bind(Kind::Diameter, &session, "call@example.org");
                        correlations.bind(Kind::Sbi, &session, "call@example.org");
                        correlations.end(Kind::Diameter, &session);
                        if index % 2 == 0 {
                            correlations.end(Kind::Sbi, &session);
                        }
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        assert_eq!(correlations.len(), 1000, "the abandoned half is still held");
        let removed = correlations.sweep(Instant::now() + MAX_AGE * 2, MAX_AGE);
        assert_eq!(removed, 1000);
        assert!(correlations.is_empty());
        assert!(correlations.diameter.is_empty());
        assert!(correlations.sbi.is_empty());
    }
}
