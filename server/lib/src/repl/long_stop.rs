//! Kubidm: the automatic repair of a server that was off for longer than the changelog age.
//!
//! Such a server has missed deletions and revocations, and has to be refreshed. After its first
//! purge it has nothing in common with the other servers, so they refuse it, and it refuses them.
//! Nobody can tell then which of them is outdated. But when a server starts, its own database still
//! says when it last ran and what it knew at that time. This is recorded in memory before anything
//! is changed, see [`LongStop`]. With that, the server can check a refresh before it applies it:
//! the supplier has to know all that this server knew, and must have been running without a break.
//! And this server must not have made changes of its own since its start, as they would be lost.
//!
//! In any doubt nothing is changed, and a person has to decide. A refresh that is started by hand
//! is not checked. See "Repair After a Long Stop" in
//! book/src/developers/designs/replication_design_and_notes.md.

use super::proto::{ReplAnchoredCidRange, ReplRefreshContext};
use super::ruv::ReplicationUpdateVectorTransaction;
use crate::be::BackendTransaction;
use crate::prelude::*;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use time::OffsetDateTime;

/// How long, in seconds, a supplier may have been without any change and still count as running all
/// the time. A running server makes one with each purge.
const MAX_GAP_IN_PRODUCTION: u64 = 86400;
#[cfg(not(test))]
const MAX_GAP: u64 = MAX_GAP_IN_PRODUCTION;
/// The tests have a shorter changelog age too.
#[cfg(test)]
const MAX_GAP: u64 = 2 * PURGE_FREQUENCY;

/// This server was off for longer than the changelog age when it started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LongStop {
    /// The last time that this server wrote to its database before it stopped.
    off_since: Duration,
    /// When it started again.
    started: Duration,
    /// The last change of each server that this server knew when it stopped.
    known: BTreeMap<Uuid, Duration>,
    /// This server has changed entries itself since it started, see `LongStopRecord::own_change`.
    own_changes: bool,
}

/// What became of a refresh after a long stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LongStopRefresh {
    /// It was applied, and has to be committed.
    Applied,
    /// The supplier did not pass the check. Nothing was changed.
    Refused,
    /// This server was already refreshed since its start. Nothing was changed.
    NotNeeded,
}

/// Why this server is not refreshed from a supplier.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Refusal {
    /// It is in another domain.
    OtherDomain,
    /// This server has made changes since its start, and a refresh would delete them.
    OwnChanges,
    /// It misses changes that this server knew: of which server, the last one that this server
    /// knew, and the last one that the supplier has.
    MissingChanges(Vec<(Uuid, Duration, Option<Duration>)>),
    /// It has no change of the last time. It has just started, or one of the clocks is wrong.
    NotRecent(Option<Duration>),
    /// Its last change is not that much newer than the stop of this server.
    NotOffForLong(Duration),
    /// It has no server that made changes all the time, so it can have been off or cut off too.
    Interrupted,
}

/// A time for the log. The times of a supplier can be anything.
fn log_time(ts: Duration) -> String {
    time::Duration::try_from(ts)
        .ok()
        .and_then(|ts| OffsetDateTime::UNIX_EPOCH.checked_add(ts))
        .and_then(|at| at.format(&Rfc3339).ok())
        .unwrap_or_else(|| format!("{}s", ts.as_secs()))
}

/// Whether a server made changes from `from` to `until`, without a gap longer than `max_gap`.
fn has_no_gap(
    range: &ReplAnchoredCidRange,
    from: Duration,
    until: Duration,
    max_gap: Duration,
) -> bool {
    let mut last = from;
    for ts in std::iter::once(range.ts_min)
        .chain(range.anchors.iter().copied())
        .chain(std::iter::once(range.ts_max))
    {
        if ts.saturating_sub(last) > max_gap {
            return false;
        }
        last = last.max(ts);
    }
    until.saturating_sub(last) <= max_gap
}

impl LongStop {
    /// `None` if this server was not off for too long. `off_since` is the stored time of its last
    /// commit, and `ruv` is as it was then.
    pub(crate) fn new(
        ruv: &impl ReplicationUpdateVectorTransaction,
        off_since: Duration,
        started: Duration,
    ) -> Option<Self> {
        if started.checked_sub(off_since)? <= Duration::from_secs(CHANGELOG_MAX_AGE) {
            return None;
        }

        let mut known: BTreeMap<Uuid, Duration> = BTreeMap::new();
        let mut add = |s_uuid: Uuid, ts: Duration| {
            let last = known.entry(s_uuid).or_insert(ts);
            *last = ts.max(*last);
        };
        // The last change that an entry still has. The empty ones after it are from purges. The
        // last of them is often one that no other server has seen, and nothing is lost with it.
        for (cid, idl) in ruv.ruv_snapshot().iter() {
            if !idl.is_empty() {
                add(cid.s_uuid, cid.ts);
            }
        }
        // Entries can also have older changes, which are trimmed. All of them are from before this.
        for (s_uuid, range) in ruv.range_snapshot().iter() {
            if let Some(first) = range.first() {
                add(*s_uuid, *first);
            }
        }
        for (s_uuid, ts) in ruv.expired_snapshot().iter() {
            add(*s_uuid, *ts);
        }

        Some(LongStop {
            off_since,
            started,
            known,
            own_changes: false,
        })
    }

    /// Whether this server can be refreshed from a supplier with these ranges.
    pub(super) fn check(
        &self,
        ranges: &BTreeMap<Uuid, ReplAnchoredCidRange>,
        now: Duration,
    ) -> Result<(), Refusal> {
        self.check_with(
            ranges,
            now,
            Duration::from_secs(MAX_GAP),
            Duration::from_secs(CHANGELOG_MAX_AGE),
        )
    }

    fn check_with(
        &self,
        ranges: &BTreeMap<Uuid, ReplAnchoredCidRange>,
        now: Duration,
        max_gap: Duration,
        changelog_age: Duration,
    ) -> Result<(), Refusal> {
        if self.own_changes {
            return Err(Refusal::OwnChanges);
        }

        let Some(newest) = ranges.values().map(|range| range.ts_max).max() else {
            return Err(Refusal::NotRecent(None));
        };

        let missing: Vec<_> = self
            .known
            .iter()
            .filter_map(|(s_uuid, known)| {
                let has = ranges.get(s_uuid).map(|range| range.ts_max);
                has.is_none_or(|has| has < *known)
                    .then_some((*s_uuid, *known, has))
            })
            .collect();
        if !missing.is_empty() {
            return Err(Refusal::MissingChanges(missing));
        }

        // The supplier is running, so its last purge can't be long ago. Before its first purge it
        // still has the ranges from before its own stop, or none.
        if newest.abs_diff(now) > max_gap {
            return Err(Refusal::NotRecent(Some(newest)));
        }

        // Our clock alone doesn't count, it could have been wrong at the start.
        if newest.saturating_sub(self.off_since) <= changelog_age {
            return Err(Refusal::NotOffForLong(newest));
        }

        // A supplier that was off or cut off itself can have missed what the others did.
        let from = newest.saturating_sub(changelog_age);
        if !ranges
            .values()
            .any(|range| has_no_gap(range, from, newest, max_gap))
        {
            return Err(Refusal::Interrupted);
        }

        Ok(())
    }

    /// For the start of a server. Not for offline commands: after the restore of an old backup, a
    /// refresh would delete what was just restored.
    pub fn log_start(&self) {
        warn!(
            off_since = %log_time(self.off_since),
            "This server was off for more than 7 days, or its clock is wrong. If it replicates, it probably missed changes of the other servers, and has to be refreshed."
        );
    }

    /// Say why, with server ids and times only.
    fn log_refusal(&self, refusal: &Refusal) {
        let off_since = log_time(self.off_since);
        match refusal {
            Refusal::OtherDomain => {
                error!("This server is not refreshed: the supplier is in another domain.");
            }
            Refusal::OwnChanges => {
                error!("This server is not refreshed: it has made changes since it started, and they would be lost. A login is such a change too. This server does not repair itself any more.");
            }
            Refusal::MissingChanges(missing) => {
                for (s_uuid, known, has) in missing {
                    error!(
                        ?s_uuid,
                        known_until = %log_time(*known),
                        supplier_has_until = %has.map_or_else(|| "none".to_string(), log_time),
                        "The supplier misses changes that this server knew when it stopped."
                    );
                }
                error!("This server is not refreshed: the changes that the supplier misses would be lost. They can be deletions, logouts or revoked sessions.");
            }
            Refusal::NotRecent(newest) => {
                error!(
                    supplier_has_until = %newest.map_or_else(|| "none".to_string(), log_time),
                    "This server is not refreshed: the supplier has no recent changes. It has just started, it was off too, or one of the two clocks is wrong."
                );
            }
            Refusal::NotOffForLong(newest) => {
                error!(
                    %off_since,
                    supplier_has_until = %log_time(*newest),
                    "This server is not refreshed: compared to the supplier it was not off for more than 7 days. One of the two clocks is or was wrong."
                );
            }
            Refusal::Interrupted => {
                error!("This server is not refreshed: in the last 7 days there was more than a day without any change on the supplier. It can have been off or cut off too, and miss changes itself.");
            }
        }
        error!(
            %off_since,
            "Nothing was changed, and this server still has its old data. If no other supplier can be used, find out which server is outdated, and refresh that one by hand. See https://pando85.github.io/kubidm/master/runbooks/replication.html#the-server-does-not-repair-itself"
        );
    }
}

/// The [`LongStop`] of a running server. It is gone after a refresh, and after a restart.
#[derive(Debug, Clone, Default)]
pub(crate) struct LongStopRecord(Arc<Mutex<Option<LongStop>>>);

impl LongStopRecord {
    pub(crate) fn new(long_stop: Option<LongStop>) -> Self {
        LongStopRecord(Arc::new(Mutex::new(long_stop)))
    }

    pub(crate) fn get(&self) -> Option<LongStop> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// This server has committed a change of an entry that it made itself. A refresh would delete
    /// it, so from now on only a person can start one.
    ///
    /// What counts is decided in one place, the commit of the write transaction: every change
    /// that has the change id of the transaction. Only transactions that call
    /// [`QueryServerWriteTransaction::set_no_own_changes`] are left out.
    pub(crate) fn own_change(&self) {
        let mut long_stop = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(long_stop) = long_stop.as_mut() {
            if !std::mem::replace(&mut long_stop.own_changes, true) {
                warn!("This server was off for more than 7 days, and has now changed an entry itself. A login does that too. If this server replicates, it does not refresh itself any more, because that would delete the change. If its suppliers refuse it, refresh it by hand. See https://pando85.github.io/kubidm/master/runbooks/replication.html#the-server-does-not-repair-itself");
            }
        }
    }

    /// The content was replaced by that of another server.
    pub(crate) fn clear(&self) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }
}

impl QueryServerWriteTransaction<'_> {
    /// The changes of this transaction are not lost if this server is refreshed after a long stop,
    /// because every server does the same work, or has them already. This counts for the whole
    /// transaction, so it must not do anything else.
    ///
    /// Everything that does not call this counts as a change that nobody else has, and ends the
    /// automatic repair. So only add a call if you are sure.
    pub(crate) fn set_no_own_changes(&mut self) {
        self.no_own_changes = true;
    }

    /// Whether this transaction has changed an entry, so that other servers would get the change.
    /// The empty change of a purge does not count, nor does an attribute that is not replicated.
    pub(crate) fn has_own_changes(&mut self) -> bool {
        if self.no_own_changes {
            return false;
        }
        let cid = *self.get_txn_cid();
        self.be_txn
            .get_ruv()
            .ruv_snapshot()
            .get(&cid)
            .is_some_and(|idl| !idl.is_empty())
    }

    /// Apply this refresh if this server was off for too long, and the supplier passes the check.
    /// Only commit if the result is [`LongStopRefresh::Applied`].
    pub fn consumer_apply_refresh_after_long_stop(
        &mut self,
        ctx: ReplRefreshContext,
    ) -> Result<LongStopRefresh, OperationError> {
        // This transaction holds the write lock, so no change can be committed between this and
        // the end of the refresh.
        let Some(long_stop) = self.long_stop.get() else {
            info!(
                "This server was already refreshed since it started, so it is not refreshed again."
            );
            return Ok(LongStopRefresh::NotNeeded);
        };

        let now = self.get_curtime();
        let ReplRefreshContext::V1 {
            domain_uuid,
            ranges,
            ..
        } = &ctx;
        let result = if *domain_uuid == self.get_domain_uuid() {
            long_stop.check(ranges, now)
        } else {
            Err(Refusal::OtherDomain)
        };
        if let Err(refusal) = result {
            long_stop.log_refusal(&refusal);
            return Ok(LongStopRefresh::Refused);
        }

        warn!(
            off_since = %log_time(long_stop.off_since),
            started = %log_time(long_stop.started),
            "The supplier has all changes that this server knew when it stopped, and this server has made none since it started. It is refreshed from the supplier now."
        );
        self.consumer_apply_refresh(ctx)
            .map(|()| LongStopRefresh::Applied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OLD: Duration = Duration::from_secs(1_000_000);
    const NOW: Duration = Duration::from_secs(1_000_000 + 3 * CHANGELOG_MAX_AGE);
    const THIS: Uuid = uuid!("7c1a6a52-6d5f-4b0e-9d53-0a3f1d6b2c01");
    const GOOD: Uuid = uuid!("7c1a6a52-6d5f-4b0e-9d53-0a3f1d6b2c02");
    const GONE: Uuid = uuid!("7c1a6a52-6d5f-4b0e-9d53-0a3f1d6b2c03");

    fn secs(secs: u64) -> Duration {
        Duration::from_secs(secs)
    }

    /// This server stopped at `OLD`, and knew these changes.
    fn stopped() -> LongStop {
        LongStop {
            off_since: OLD,
            started: NOW - secs(5),
            known: BTreeMap::from([
                (THIS, OLD - secs(10)),
                (GOOD, OLD - secs(20)),
                (GONE, OLD - secs(5000)),
            ]),
            own_changes: false,
        }
    }

    fn range(times: impl IntoIterator<Item = Duration>) -> ReplAnchoredCidRange {
        let times: Vec<_> = times.into_iter().collect();
        let (first, last) = (times[0], times[times.len() - 1]);
        ReplAnchoredCidRange {
            ts_min: first,
            anchors: times
                .into_iter()
                .filter(|ts| *ts > first && *ts < last)
                .collect(),
            ts_max: last,
        }
    }

    /// One change with each purge, from the changelog age before `NOW` until `NOW`.
    fn all_the_time() -> Vec<Duration> {
        (0..=CHANGELOG_MAX_AGE / PURGE_FREQUENCY)
            .rev()
            .map(|step| NOW - secs(step * PURGE_FREQUENCY))
            .collect()
    }

    /// What a server sends that ran all the time, and knows all that this server knew.
    fn good() -> BTreeMap<Uuid, ReplAnchoredCidRange> {
        BTreeMap::from([
            (THIS, range([OLD - secs(10)])),
            (GOOD, range(all_the_time())),
            (GONE, range([OLD - secs(5000)])),
        ])
    }

    /// The same, but the server that ran only has the changes that `keep` keeps.
    fn good_with(keep: impl Fn(Duration) -> bool) -> BTreeMap<Uuid, ReplAnchoredCidRange> {
        let mut ranges = good();
        ranges.insert(
            GOOD,
            range(all_the_time().into_iter().filter(|ts| keep(*ts))),
        );
        ranges
    }

    #[test]
    fn test_long_stop_check_good_supplier() {
        assert_eq!(stopped().check(&good(), NOW), Ok(()));

        // It has more changes of the server that stopped, and knows another server.
        let mut ranges = good();
        ranges.insert(THIS, range([OLD - secs(10), OLD]));
        ranges.insert(Uuid::from_u128(1), range([NOW - secs(1)]));
        assert_eq!(stopped().check(&ranges, NOW), Ok(()));
    }

    #[test]
    fn test_long_stop_check_missing_changes() {
        // One change is enough, also one of a server that is gone.
        for s_uuid in [THIS, GOOD, GONE] {
            let mut stopped = stopped();
            let known = stopped.known[&s_uuid];

            let mut ranges = good();
            ranges.remove(&s_uuid);
            if s_uuid == GOOD {
                // Another server ran all the time.
                ranges.insert(Uuid::from_u128(1), range(all_the_time()));
            }
            assert_eq!(
                stopped.check(&ranges, NOW),
                Err(Refusal::MissingChanges(vec![(s_uuid, known, None)]))
            );

            // There is no tolerance.
            let has = good()[&s_uuid].ts_max;
            stopped.known.insert(s_uuid, has);
            assert_eq!(stopped.check(&good(), NOW), Ok(()));
            let known = has + Duration::from_nanos(1);
            stopped.known.insert(s_uuid, known);
            assert_eq!(
                stopped.check(&good(), NOW),
                Err(Refusal::MissingChanges(vec![(s_uuid, known, Some(has))]))
            );
        }

        // All of them are in the log.
        let mut ranges = good();
        ranges.remove(&THIS);
        ranges.remove(&GONE);
        let Err(Refusal::MissingChanges(missing)) = stopped().check(&ranges, NOW) else {
            panic!("changes are missing");
        };
        let missing: Vec<_> = missing.into_iter().map(|(s_uuid, ..)| s_uuid).collect();
        assert_eq!(missing, vec![THIS, GONE]);
    }

    #[test]
    fn test_long_stop_check_supplier_was_interrupted() {
        let started = NOW - secs(CHANGELOG_MAX_AGE);
        let middle = NOW - secs(CHANGELOG_MAX_AGE / 2);

        // The longest gap that is accepted, and one purge more.
        let gap = |length: u64| good_with(move |ts| ts <= middle || ts >= middle + secs(length));
        assert_eq!(stopped().check(&gap(MAX_GAP), NOW), Ok(()));
        assert_eq!(
            stopped().check(&gap(MAX_GAP + PURGE_FREQUENCY), NOW),
            Err(Refusal::Interrupted)
        );

        // The start or the end is missing. Another server was running at the end.
        assert_eq!(
            stopped().check(&good_with(|ts| ts > started + secs(MAX_GAP)), NOW),
            Err(Refusal::Interrupted)
        );
        let mut ranges = good_with(|ts| ts < NOW - secs(MAX_GAP));
        let other = Uuid::from_u128(1);
        ranges.insert(other, range([NOW]));
        assert_eq!(stopped().check(&ranges, NOW), Err(Refusal::Interrupted));

        // Two servers with one half each don't count: nobody knows if they saw each other.
        ranges.insert(
            GOOD,
            range(all_the_time().into_iter().filter(|ts| *ts <= middle)),
        );
        ranges.insert(
            other,
            range(all_the_time().into_iter().filter(|ts| *ts >= middle)),
        );
        assert_eq!(stopped().check(&ranges, NOW), Err(Refusal::Interrupted));

        // One server that ran all the time is enough.
        ranges.insert(Uuid::from_u128(2), range(all_the_time()));
        assert_eq!(stopped().check(&ranges, NOW), Ok(()));
    }

    #[test]
    fn test_long_stop_check_times() {
        let stopped = stopped();
        assert_eq!(
            stopped.check(&BTreeMap::new(), NOW),
            Err(Refusal::NotRecent(None))
        );

        // The supplier has not purged since it was off itself, or a clock is wrong.
        let late = secs(MAX_GAP);
        assert_eq!(stopped.check(&good(), NOW + late), Ok(()));
        assert_eq!(stopped.check(&good(), NOW - late), Ok(()));
        let too_late = late + secs(1);
        for now in [NOW + too_late, NOW - too_late] {
            assert_eq!(
                stopped.check(&good(), now),
                Err(Refusal::NotRecent(Some(NOW)))
            );
        }

        // By the clock of the supplier the server was not off for so long.
        let limit = NOW - secs(CHANGELOG_MAX_AGE);
        let mut stopped = stopped;
        stopped.off_since = limit;
        assert_eq!(
            stopped.check(&good(), NOW),
            Err(Refusal::NotOffForLong(NOW))
        );
        stopped.off_since = limit - secs(1);
        assert_eq!(stopped.check(&good(), NOW), Ok(()));
    }

    /// A change of this server refuses the best supplier. It does not go away.
    #[test]
    fn test_long_stop_check_own_changes() {
        let record = LongStopRecord::new(Some(stopped()));
        let check = |now| record.get().map(|stopped| stopped.check(&good(), now));
        assert_eq!(check(NOW), Some(Ok(())));
        record.own_change();
        assert_eq!(check(NOW), Some(Err(Refusal::OwnChanges)));
        record.own_change();
        assert_eq!(check(NOW + secs(1)), Some(Err(Refusal::OwnChanges)));

        // After a refresh there is nothing to refuse.
        record.clear();
        record.own_change();
        assert_eq!(record.get(), None);
    }

    /// The same check with the limits of a real server: 7 days, and a gap of one day.
    #[test]
    fn test_long_stop_check_production_limits() {
        const DAY: u64 = 86400;
        let max_gap = secs(MAX_GAP_IN_PRODUCTION);
        assert_eq!(max_gap, secs(DAY));
        let off_since = secs(100 * DAY);
        let now = off_since + secs(30 * DAY);
        let stopped = LongStop {
            off_since,
            started: now,
            known: BTreeMap::from([(GOOD, off_since)]),
            own_changes: false,
        };
        // A purge every 10 minutes, but none in this many seconds, three days ago.
        let supplier = |gap: u64| {
            let gap_end = now - secs(3 * DAY);
            let times = (0..=7 * DAY / 600)
                .rev()
                .map(|step| now - secs(step * 600))
                .filter(|ts| *ts >= gap_end || *ts <= gap_end - secs(gap));
            BTreeMap::from([(GOOD, range(times))])
        };
        let check = |ranges, now| stopped.check_with(&ranges, now, max_gap, secs(7 * DAY));

        assert_eq!(check(supplier(0), now), Ok(()));
        assert_eq!(check(supplier(DAY), now), Ok(()));
        assert_eq!(
            check(supplier(DAY + 1), now),
            Err(Refusal::Interrupted),
            "the next purge is 10 minutes earlier"
        );
        assert_eq!(check(supplier(0), now + max_gap), Ok(()));
        assert_eq!(
            check(supplier(0), now + max_gap + secs(1)),
            Err(Refusal::NotRecent(Some(now)))
        );
    }

    /// Upstream servers and old release candidates don't send the last change of a server whose
    /// changes are all trimmed. Such a supplier can't show that it knew them.
    #[test]
    fn test_long_stop_check_supplier_without_expired() {
        let mut ranges = good();
        ranges.remove(&GONE);
        assert_eq!(
            stopped().check(&ranges, NOW),
            Err(Refusal::MissingChanges(vec![(
                GONE,
                OLD - secs(5000),
                None
            )]))
        );
    }

    /// The ranges of another server can have any time.
    #[test]
    fn test_long_stop_log_time() {
        assert_eq!(log_time(secs(86400)), "1970-01-02T00:00:00Z");
        assert_eq!(log_time(Duration::MAX), format!("{}s", u64::MAX));
    }
}
