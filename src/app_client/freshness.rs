//! Freshness and replay protection for the signed `x-data` an app client
//! sends with every request.
//!
//! `x-data` is `<UUID>:<ms since the epoch>`, signed by the client's key into
//! `x-sign`. A signature alone proves only that the key once signed this
//! value, so without these checks a captured request could be posted again for
//! as long as anyone liked. Two checks close that:
//! - the timestamp must sit inside an asymmetric window, at most `max_age`
//!   in the past and `max_future` ahead (clients' clocks run slow more often
//!   than fast, and a request can wait in a phone's queue);
//! - each UUID is accepted once. Every legitimate request carries a new one,
//!   so a repeat inside the window is a replay. A UUID is remembered for
//!   `max_age + max_future`: the longest it can stay inside the window, so a
//!   replay can never outlive its record.
//!
//! A UUID is recorded only once the auth service has verified the signature
//! ([`ReplayGuard::accept`]), so unsigned junk cannot fill the store.

use std::time::Duration;

use dashmap::mapref::entry::Entry;
use dashmap::DashMap;

/// A parsed `x-data`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XData {
    /// The request's unique id, lower-cased.
    pub id: String,
    /// When the client signed it, in ms since the Unix epoch.
    pub signed_at_ms: u64,
}

/// Why an `x-data` is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FreshnessError {
    #[error("x-data is not <id>:<ms timestamp>")]
    Malformed,
    #[error("x-data is {age_ms} ms old, over the {max_age_ms} ms limit")]
    TooOld { age_ms: u64, max_age_ms: u64 },
    #[error("x-data is {ahead_ms} ms in the future, over the {max_future_ms} ms limit")]
    InTheFuture { ahead_ms: u64, max_future_ms: u64 },
    #[error("x-data was already used")]
    Replayed,
}

impl FreshnessError {
    /// The counter label for this refusal.
    pub fn reason(&self) -> &'static str {
        match self {
            FreshnessError::Malformed => "x_data_malformed",
            FreshnessError::TooOld { .. } => "x_data_too_old",
            FreshnessError::InTheFuture { .. } => "x_data_in_the_future",
            FreshnessError::Replayed => "x_data_replayed",
        }
    }
}

/// Parse `<id>:<ms timestamp>`. The id is everything before the last `:`,
/// and must be non-empty; the timestamp is decimal milliseconds.
pub fn parse_x_data(x_data: &str) -> Result<XData, FreshnessError> {
    let (id, timestamp) = x_data
        .trim()
        .rsplit_once(':')
        .ok_or(FreshnessError::Malformed)?;
    let id = id.trim();
    if id.is_empty() || !timestamp.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(FreshnessError::Malformed);
    }
    let signed_at_ms = timestamp
        .parse::<u64>()
        .map_err(|_| FreshnessError::Malformed)?;
    Ok(XData {
        id: id.to_ascii_lowercase(),
        signed_at_ms,
    })
}

/// The window a signed timestamp must fall in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    pub max_age: Duration,
    pub max_future: Duration,
}

impl Window {
    /// Whether `x_data`, signed at its timestamp, is inside the window at `now_ms`.
    pub fn check(&self, x_data: &XData, now_ms: u64) -> Result<(), FreshnessError> {
        let max_age_ms = duration_ms(self.max_age);
        let max_future_ms = duration_ms(self.max_future);
        if x_data.signed_at_ms <= now_ms {
            let age_ms = now_ms - x_data.signed_at_ms;
            if age_ms > max_age_ms {
                return Err(FreshnessError::TooOld { age_ms, max_age_ms });
            }
        } else {
            let ahead_ms = x_data.signed_at_ms - now_ms;
            if ahead_ms > max_future_ms {
                return Err(FreshnessError::InTheFuture {
                    ahead_ms,
                    max_future_ms,
                });
            }
        }
        Ok(())
    }

    /// How long a used id must be remembered: the whole width of the window.
    pub fn retention(&self) -> Duration {
        self.max_age + self.max_future
    }
}

fn duration_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// The ids already used, each kept until it can no longer be inside the window.
#[derive(Debug)]
pub struct ReplayGuard {
    window: Window,
    /// id -> the time (ms since the epoch) after which it may be forgotten.
    used: DashMap<String, u64>,
}

impl ReplayGuard {
    pub fn new(window: Window) -> Self {
        ReplayGuard {
            window,
            used: DashMap::new(),
        }
    }

    pub fn window(&self) -> Window {
        self.window
    }

    /// The cheap check before the auth round trip: inside the window, and not
    /// used yet. Records nothing.
    pub fn precheck(&self, x_data: &XData, now_ms: u64) -> Result<(), FreshnessError> {
        self.window.check(x_data, now_ms)?;
        match self.used.get(&x_data.id) {
            Some(forget_at) if *forget_at > now_ms => Err(FreshnessError::Replayed),
            _ => Ok(()),
        }
    }

    /// Record `x_data` as used, once the auth service verified its signature.
    /// Atomic: of two requests racing with the same id, exactly one is accepted.
    pub fn accept(&self, x_data: &XData, now_ms: u64) -> Result<(), FreshnessError> {
        self.window.check(x_data, now_ms)?;
        // Kept until the signed time has left the window on the far side,
        // measured from whichever is later, now or the signed time.
        let forget_at = x_data
            .signed_at_ms
            .max(now_ms)
            .saturating_add(duration_ms(self.window.retention()));
        match self.used.entry(x_data.id.clone()) {
            Entry::Occupied(mut entry) => {
                if *entry.get() > now_ms {
                    return Err(FreshnessError::Replayed);
                }
                entry.insert(forget_at);
                Ok(())
            }
            Entry::Vacant(entry) => {
                entry.insert(forget_at);
                Ok(())
            }
        }
    }

    /// Forget every id whose time has passed. Returns how many were dropped.
    pub fn sweep(&self, now_ms: u64) -> usize {
        let before = self.used.len();
        self.used.retain(|_, forget_at| *forget_at > now_ms);
        before - self.used.len()
    }

    /// How many ids are remembered.
    pub fn len(&self) -> usize {
        self.used.len()
    }

    pub fn is_empty(&self) -> bool {
        self.used.is_empty()
    }
}

#[cfg(test)]
#[path = "freshness_tests.rs"]
mod tests;
