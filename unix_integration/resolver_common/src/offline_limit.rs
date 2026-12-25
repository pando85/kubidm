//! Slows down password guesses while the server, which has its own limit, can't be reached.
//!
//! Wrong passwords are counted for each account and source, so that guesses from one address don't
//! keep the person out who signs in from another one. The delay is short for the same reason.

use lru::LruCache;
use std::{
    num::NonZeroUsize,
    time::{Duration, Instant},
};
use uuid::Uuid;

const SOURCES: NonZeroUsize =
    NonZeroUsize::new(1024).expect("Invalid SOURCES constant at compile time");
/// Wrong passwords are forgotten when there was no other one for this long.
const FORGET_AFTER: Duration = Duration::from_secs(15 * 60);

struct Failures {
    count: u32,
    last: Instant,
}

impl Failures {
    fn delay(&self) -> Duration {
        Duration::from_secs(match self.count {
            0..3 => 0,
            3..10 => 3,
            _ => 10,
        })
    }
}

pub struct OfflineLimit {
    failures: LruCache<(Uuid, String), Failures>,
}

impl Default for OfflineLimit {
    fn default() -> Self {
        OfflineLimit {
            failures: LruCache::new(SOURCES),
        }
    }
}

impl OfflineLimit {
    /// Whether this source must wait before it can try a password for this account.
    pub fn must_wait(&mut self, account: Uuid, source: &str, now: Instant) -> bool {
        self.failures
            .get(&(account, source.to_string()))
            .is_some_and(|failures| now.saturating_duration_since(failures.last) < failures.delay())
    }

    pub fn wrong_password(&mut self, account: Uuid, source: &str, now: Instant) {
        let failures = self
            .failures
            .get_or_insert_mut((account, source.to_string()), || Failures {
                count: 0,
                last: now,
            });
        if now.saturating_duration_since(failures.last) >= FORGET_AFTER {
            failures.count = 0;
        }
        failures.count = failures.count.saturating_add(1);
        failures.last = now;
    }

    pub fn right_password(&mut self, account: Uuid, source: &str) {
        self.failures.pop(&(account, source.to_string()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_offline_limit() {
        let mut limit = OfflineLimit::default();
        let (account, other) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let mut now = Instant::now();
        let second = Duration::from_secs(1);

        // Somebody who mistypes the password twice does not notice it.
        for _ in 0..2 {
            limit.wrong_password(account, "a", now);
            assert!(!limit.must_wait(account, "a", now));
        }

        limit.wrong_password(account, "a", now);
        assert!(limit.must_wait(account, "a", now));
        assert!(limit.must_wait(account, "a", now + 2 * second));
        assert!(!limit.must_wait(account, "a", now + 3 * second));
        // Nobody else has to wait.
        assert!(!limit.must_wait(account, "b", now));
        assert!(!limit.must_wait(other, "a", now));

        // The delay does not grow forever.
        for _ in 0..100 {
            now += 10 * second;
            assert!(!limit.must_wait(account, "a", now));
            limit.wrong_password(account, "a", now);
        }
        assert!(limit.must_wait(account, "a", now + 9 * second));
        assert!(!limit.must_wait(account, "a", now + 10 * second));

        // It starts again after a while, or with the right password.
        now += FORGET_AFTER;
        limit.wrong_password(account, "a", now);
        assert!(!limit.must_wait(account, "a", now));
        limit.wrong_password(account, "a", now);
        limit.wrong_password(account, "a", now);
        assert!(limit.must_wait(account, "a", now));
        limit.right_password(account, "a");
        assert!(!limit.must_wait(account, "a", now));
    }
}
