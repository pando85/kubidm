use crate::be::dbrepl::DbReplMeta;
use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
    ops::Bound::*,
    sync::Arc,
    time::Duration,
};

use concread::bptree::{BptreeMap, BptreeMapReadSnapshot, BptreeMapReadTxn, BptreeMapWriteTxn};

use idlset::{v2::IDLBitRange, AndNot};

use crate::{
    prelude::*,
    repl::{
        cid::Cid,
        proto::{ReplAnchoredCidRange, ReplCidRange},
    },
};
use std::fmt;

#[derive(Default)]
pub struct ReplicationUpdateVector {
    // This sorts by time. We store the set of entry id's that are affected in an operation.
    // Due to how replication state works, it is possibly that id's in these sets *may* not
    // exist anymore, so these bit ranges likely need intersection with allids before use.
    data: BptreeMap<Cid, IDLBitRange>,
    // This sorts by Server ID. It's used for the RUV to build ranges for you ... guessed it
    // range queries. These are used to build the set of differences that need to be sent in
    // a replication operation.
    //
    // we need a way to invert the cid, but without duplication? Maybe an invert cid type?
    // This way it still orders things in the right order by time stamp just searches by cid
    // first.
    ranged: BptreeMap<Uuid, BTreeSet<Duration>>,
    // Kubidm: the last change of each server whose whole range was trimmed. It has no entries, it
    // is in none of the maps above, and no pull sends or supplies it. Only a refresh does. It tells
    // that we knew that server, so that we don't take a part of its changes for all of them. See
    // incremental_validate_expired and expired_ruv_range.
    //
    // It is stored in the db ruv and in backups like any other cid, see restore.
    expired: BptreeMap<Uuid, Duration>,
}

/// Kubidm: a purge at the newest change that is known has trimmed all changes before this.
fn expired_before(newest: Option<Duration>) -> Duration {
    newest
        .and_then(|ts| ts.checked_sub(Duration::from_secs(CHANGELOG_MAX_AGE)))
        .unwrap_or_default()
}

/// The status of replication after investigating the RUV states.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RangeDiffStatus {
    /// Ok - can proceed with replication, supplying the following
    /// ranges of changes to the consumer.
    Ok(BTreeMap<Uuid, ReplCidRange>),
    /// Refresh - The consumer is lagging and is missing a set of changes
    /// that are required to proceed. The consumer *MUST* be refreshed
    /// immediately.
    Refresh {
        lag_range: BTreeMap<Uuid, ReplCidRange>,
    },
    /// Unwilling - The consumer is advanced beyond our state, and supplying
    /// changes to them may introduce inconsistency in replication. This
    /// server should be investigated immediately.
    Unwilling {
        adv_range: BTreeMap<Uuid, ReplCidRange>,
    },
    /// Critical - The consumer is lagging and missing changes, but also is
    /// in possession of changes advancing it beyond our current state. This
    /// is a critical fault in replication and the topology must be
    /// investigated immediately.
    Critical {
        lag_range: BTreeMap<Uuid, ReplCidRange>,
        adv_range: BTreeMap<Uuid, ReplCidRange>,
    },
    /// No RUV Overlap - The consumer has likely desynchronised and no longer has
    /// common overlap with it's RUV to ours. This can indicate it has trimmed
    /// content we may have, or may have become part of a split brain situation.
    /// For replication to proceed, there must be *at least* one common overlapping
    /// point in the RUV.
    NoRUVOverlap,
}

impl ReplicationUpdateVector {
    pub fn write(&self) -> ReplicationUpdateVectorWriteTransaction<'_> {
        ReplicationUpdateVectorWriteTransaction {
            // Need to take the write first, then the read to guarantee ordering.
            added: Some(BTreeSet::default()),
            data: self.data.write(),
            data_pre: self.data.read(),
            ranged: self.ranged.write(),
            expired: self.expired.write(),
            expired_pre: self.expired.read(),
        }
    }

    pub fn read(&self) -> ReplicationUpdateVectorReadTransaction<'_> {
        ReplicationUpdateVectorReadTransaction {
            data: self.data.read(),
            ranged: self.ranged.read(),
            expired: self.expired.read(),
        }
    }

    pub(crate) fn range_diff(
        consumer_range: &BTreeMap<Uuid, ReplCidRange>,
        supplier_range: &BTreeMap<Uuid, ReplCidRange>,
    ) -> RangeDiffStatus {
        // We need to build a new set of ranges that express the difference between
        // these two states.
        let mut diff_range = BTreeMap::default();
        let mut lag_range = BTreeMap::default();
        let mut adv_range = BTreeMap::default();

        let mut consumer_lagging = false;
        let mut supplier_lagging = false;
        let mut valid_content_overlap = false;

        // We need to look at each uuid in the *supplier* and assert if they are present
        // on the *consumer*.
        //
        // If there are s_uuids with the same max, we don't add it to the
        // diff

        for (supplier_s_uuid, supplier_cid_range) in supplier_range.iter() {
            match consumer_range.get(supplier_s_uuid) {
                Some(consumer_cid_range) => {
                    // We have the same server uuid in our RUV's so some content overlap
                    // must exist (or has existed);
                    valid_content_overlap = true;

                    // The two windows just have to overlap. If they over lap
                    // meaning that consumer max > supplier min, then if supplier
                    // max > consumer max, then the range between consumer max
                    // and supplier max must be supplied.
                    //
                    //   [ consumer min ... consumer max ]
                    //      <-- [ supplier min .. supplier max ] -->
                    //
                    // In other words if we have:
                    //
                    //   [ consumer min ... consumer max ]
                    //                                      [ supplier min ... supplier max ]
                    //                                     ^
                    //                                     \-- no overlap of the range windows!
                    //
                    // then because there has been too much lag between consumer and
                    // the supplier then there is a risk of changes being dropped or
                    // missing. In the future we could alter this to force the resend
                    // of zero -> supplier max, but I think thought is needed to
                    // ensure no corruption in this case.
                    if consumer_cid_range.ts_max < supplier_cid_range.ts_min {
                        //
                        //   [ consumer min ... consumer max ]
                        //                                      [ supplier min ... supplier max ]
                        //                                     ^
                        //                                     \-- no overlap of the range windows!
                        //
                        consumer_lagging = true;
                        lag_range.insert(
                            *supplier_s_uuid,
                            ReplCidRange {
                                ts_min: supplier_cid_range.ts_min,
                                ts_max: consumer_cid_range.ts_max,
                            },
                        );
                    } else if supplier_cid_range.ts_max < consumer_cid_range.ts_min {
                        //
                        //                                      [ consumer min ... consumer max ]
                        //   [ supplier min ... supplier max ]
                        //                                     ^
                        //                                     \-- no overlap of the range windows!
                        //
                        // This means we can't supply because we are missing changes that the consumer
                        // has. *we* are lagging.
                        supplier_lagging = true;
                        adv_range.insert(
                            *supplier_s_uuid,
                            ReplCidRange {
                                ts_min: supplier_cid_range.ts_max,
                                ts_max: consumer_cid_range.ts_min,
                            },
                        );
                    } else if consumer_cid_range.ts_max < supplier_cid_range.ts_max {
                        //
                        //                                         /-- consumer needs these changes
                        //                                         v
                        //   [ consumer min ... consumer max ] -->                   ]
                        //                           [ supplier min ... supplier max ]
                        //                              ^
                        //                              \-- overlap of the range windows
                        //
                        // We require the changes from consumer max -> supplier max.
                        diff_range.insert(
                            *supplier_s_uuid,
                            ReplCidRange {
                                ts_min: consumer_cid_range.ts_max,
                                ts_max: supplier_cid_range.ts_max,
                            },
                        );
                    }
                    //
                    //                                       /-- The consumer has changes we don't have.
                    //                                       |   So we don't need to supply
                    //                                       v
                    //                             [ consumer min ... consumer max ]
                    //   [ supplier min ... supplier max ]
                    //                              ^
                    //                              \-- overlap of the range windows
                    //
                    //  OR
                    //
                    //   [ consumer min ... consumer max ]
                    //   [ supplier min ... supplier max ]
                    //                              ^
                    //                              \-- the windows max is identical
                    //                                  no actions needed
                    //
                    // In this case there is no action required since consumer_cid_range.ts_max
                    // must be greater than or equal to supplier max.
                }
                None => {
                    // The consumer does not have any content from this
                    // server. Select from Zero -> max of the supplier.
                    diff_range.insert(
                        *supplier_s_uuid,
                        ReplCidRange {
                            ts_min: Duration::ZERO,
                            ts_max: supplier_cid_range.ts_max,
                        },
                    );
                }
            }
        }

        if !valid_content_overlap {
            return RangeDiffStatus::NoRUVOverlap;
        }

        match (consumer_lagging, supplier_lagging) {
            (false, false) => RangeDiffStatus::Ok(diff_range),
            (true, false) => RangeDiffStatus::Refresh { lag_range },
            (false, true) => RangeDiffStatus::Unwilling { adv_range },
            (true, true) => RangeDiffStatus::Critical {
                lag_range,
                adv_range,
            },
        }
    }
}

pub struct ReplicationUpdateVectorWriteTransaction<'a> {
    added: Option<BTreeSet<Cid>>,
    data: BptreeMapWriteTxn<'a, Cid, IDLBitRange>,
    data_pre: BptreeMapReadTxn<'a, Cid, IDLBitRange>,
    ranged: BptreeMapWriteTxn<'a, Uuid, BTreeSet<Duration>>,
    expired: BptreeMapWriteTxn<'a, Uuid, Duration>,
    expired_pre: BptreeMapReadTxn<'a, Uuid, Duration>,
}

impl fmt::Debug for ReplicationUpdateVectorWriteTransaction<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "RUV DATA DUMP")?;
        self.data
            .iter()
            .try_for_each(|(cid, idl)| writeln!(f, "* [{cid} {idl:?}]"))?;
        writeln!(f, "RUV RANGE DUMP")?;
        self.ranged
            .iter()
            .flat_map(|(s_uuid, ts_set)| ts_set.iter().map(|ts| Cid::new(*s_uuid, *ts)))
            .try_for_each(|cid| writeln!(f, "[{cid}]"))
    }
}

pub struct ReplicationUpdateVectorReadTransaction<'a> {
    data: BptreeMapReadTxn<'a, Cid, IDLBitRange>,
    ranged: BptreeMapReadTxn<'a, Uuid, BTreeSet<Duration>>,
    expired: BptreeMapReadTxn<'a, Uuid, Duration>,
}

impl fmt::Debug for ReplicationUpdateVectorReadTransaction<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "RUV DATA DUMP")?;
        self.data
            .iter()
            .try_for_each(|(cid, idl)| writeln!(f, "* [{cid} {idl:?}]"))?;
        writeln!(f, "RUV RANGE DUMP")?;
        self.ranged
            .iter()
            .try_for_each(|(s_uuid, ts)| writeln!(f, "* [{s_uuid} {ts:?}]"))
    }
}

pub trait ReplicationUpdateVectorTransaction {
    fn ruv_snapshot(&self) -> BptreeMapReadSnapshot<'_, Cid, IDLBitRange>;

    fn range_snapshot(&self) -> BptreeMapReadSnapshot<'_, Uuid, BTreeSet<Duration>>;

    /// The last change of each server whose whole range was trimmed.
    fn expired_snapshot(&self) -> BptreeMapReadSnapshot<'_, Uuid, Duration>;

    fn to_db_backup_ruv(&self) -> DbReplMeta {
        let data = self.ruv_snapshot();
        let expired = self.expired_snapshot();
        let ruv = data
            .keys()
            .copied()
            .chain(expired.iter().map(|(s_uuid, ts)| Cid::new(*s_uuid, *ts)))
            .map(|cid| cid.into())
            .collect();

        DbReplMeta::V1 { ruv }
    }

    /// Return a filtered view of our RUV ranges. This acts similar to "trim" where any s_uuid
    /// where the max cid is less than trim_cid will be excluded from the view.
    fn filter_ruv_range(
        &self,
        trim_cid: &Cid,
    ) -> Result<BTreeMap<Uuid, ReplCidRange>, OperationError> {
        self.range_snapshot()
            .iter()
            .filter_map(|(s_uuid, range)| match (range.first(), range.last()) {
                (Some(first), Some(last)) => {
                    if last < &trim_cid.ts {
                        None
                    } else {
                        Some(Ok((
                            *s_uuid,
                            ReplCidRange {
                                ts_min: *first,
                                ts_max: *last,
                            },
                        )))
                    }
                }
                _ => {
                    error!(
                        "invalid state for server uuid {:?}, no ranges present",
                        s_uuid
                    );
                    Some(Err(OperationError::InvalidState))
                }
            })
            .collect::<Result<BTreeMap<_, _>, _>>()
    }

    /// Kubidm: the last change of each server that `filter_ruv_range` leaves out, as a range with
    /// only that change. A refresh sends them next to the real ranges, so that the refreshed server
    /// also refuses a part of the changes of these servers. See `refresh_restore_ruv`.
    fn expired_ruv_range(&self, trim_cid: &Cid) -> BTreeMap<Uuid, ReplAnchoredCidRange> {
        let mut last_known: BTreeMap<Uuid, Duration> = self
            .expired_snapshot()
            .iter()
            .map(|(s_uuid, ts)| (*s_uuid, *ts))
            .collect();

        // The next purge trims these.
        for (s_uuid, range) in self.range_snapshot().iter() {
            if let Some(last) = range.last().filter(|last| **last < trim_cid.ts) {
                let known = last_known.entry(*s_uuid).or_insert(*last);
                *known = (*known).max(*last);
            }
        }

        last_known
            .into_iter()
            .map(|(s_uuid, ts)| {
                (
                    s_uuid,
                    ReplAnchoredCidRange {
                        ts_min: ts,
                        anchors: Vec::with_capacity(0),
                        ts_max: ts,
                    },
                )
            })
            .collect()
    }

    /// Return the complete set of RUV ranges present on this replica
    fn current_ruv_range(&self) -> Result<BTreeMap<Uuid, ReplCidRange>, OperationError> {
        self.range_snapshot()
            .iter()
            .map(|(s_uuid, range)| match (range.first(), range.last()) {
                (Some(first), Some(last)) => Ok((
                    *s_uuid,
                    ReplCidRange {
                        ts_min: *first,
                        ts_max: *last,
                    },
                )),
                _ => {
                    error!(
                        "invalid state for server uuid {:?}, no ranges present",
                        s_uuid
                    );
                    Err(OperationError::InvalidState)
                }
            })
            .collect::<Result<BTreeMap<_, _>, _>>()
    }

    fn range_to_idl(&self, ctx_ranges: &BTreeMap<Uuid, ReplCidRange>) -> IDLBitRange {
        let mut idl = IDLBitRange::new();
        // Force the set to be compressed, saves on seeks during inserts.
        idl.compress();
        let range = self.range_snapshot();
        let ruv = self.ruv_snapshot();

        // The range we have has a collection of s_uuid containing low -> high ranges.
        // We need to convert this to absolute ranges of all the idlbitranges that
        // relate to the entries we have.

        for (s_uuid, ctx_range) in ctx_ranges {
            // For each server and range low to high, iterate over
            // the list of CID's in the main RUV.

            let Some(ruv_range) = range.get(s_uuid) else {
                // This is valid because if we clean up a server range on
                // this node, but the other server isn't aware yet, so we
                // just no-op this. The changes we have will still be
                // correctly found and sent.
                debug!(?s_uuid, "range not found in ruv.");
                continue;
            };

            // Get from the min to the max. Unbounded and
            // Included(ctx_range.ts_max) are the same in
            // this context.
            for ts in ruv_range.range((Excluded(ctx_range.ts_min), Unbounded)) {
                let cid = Cid {
                    ts: *ts,
                    s_uuid: *s_uuid,
                };

                if let Some(ruv_idl) = ruv.get(&cid) {
                    ruv_idl.into_iter().for_each(|id| idl.insert_id(id))
                }
                // If the cid isn't found, it may have been trimmed, but that's okay. A cid in
                // a range can be trimmed if all entries of that cid have since tombstoned so
                // no longer need to be applied in change ranges.
            }
        }

        idl
    }

    fn verify(
        &self,
        entries: &[Arc<EntrySealedCommitted>],
        results: &mut Vec<Result<(), ConsistencyError>>,
    ) {
        // Okay rebuild the RUV in parallel.
        let mut check_ruv: BTreeMap<Cid, IDLBitRange> = BTreeMap::default();
        for entry in entries {
            // The DB id we need.
            let eid = entry.get_id();
            let ecstate = entry.get_changestate();
            // We don't need the details of the change - only the cid of the
            // change that this entry was involved in.
            for cid in ecstate.cid_iter() {
                // Add to the main ruv data.
                if let Some(idl) = check_ruv.get_mut(cid) {
                    // We can't guarantee id order, so we have to do this properly.
                    idl.insert_id(eid);
                } else {
                    let mut idl = IDLBitRange::new();
                    idl.insert_id(eid);
                    check_ruv.insert(*cid, idl);
                }
            }
        }

        trace!(?check_ruv);
        // Get the current state
        let snapshot_ruv = self.ruv_snapshot();

        // Now compare. We want to do this checking for each CID in each, and then asserting
        // the content is the same.

        let mut check_iter = check_ruv.iter();
        let mut snap_iter = snapshot_ruv.iter();

        let mut check_next = check_iter.next();
        let mut snap_next = snap_iter.next();

        while let (Some((ck, cv)), Some((sk, sv))) = (&check_next, &snap_next) {
            match ck.cmp(sk) {
                Ordering::Equal => {
                    // Counter intuitive, but here we check that the check set is a *subset*
                    // of the ruv snapshot. This is because when we have an entry that is
                    // tombstoned, all it's CID interactions are "lost" and it's cid becomes
                    // that of when it was tombstoned. So the "rebuilt" ruv will miss that
                    // entry.
                    //
                    // In the future the RUV concept may be ditched entirely anyway, thoughts needed.
                    let intersect = *cv & *sv;
                    if *cv == &intersect {
                        trace!("{:?} is consistent!", ck);
                    } else {
                        error!("{:?} is NOT consistent! IDL's differ", ck);
                        debug_assert!(false);
                        results.push(Err(ConsistencyError::RuvInconsistent(ck.to_string())));
                    }
                    check_next = check_iter.next();
                    snap_next = snap_iter.next();
                }
                // Because we are zipping between these two sets, we only need to compare when
                // the CID's are equal. Otherwise we need the other iter to "catch up"
                Ordering::Less => {
                    check_next = check_iter.next();
                }
                Ordering::Greater => {
                    snap_next = snap_iter.next();
                }
            }
        }

        while let Some((ck, _cv)) = &check_next {
            debug!("{:?} may not be consistent! CID missing from RUV", ck);
            // debug_assert!(false);
            // results.push(Err(ConsistencyError::RuvInconsistent(ck.to_string())));
            check_next = check_iter.next();
        }

        while let Some((sk, _sv)) = &snap_next {
            debug!(
                "{:?} may not be consistent! CID should not exist in RUV",
                sk
            );
            // debug_assert!(false);
            // results.push(Err(ConsistencyError::RuvInconsistent(sk.to_string())));
            snap_next = snap_iter.next();
        }

        // Assert that the content of the ranged set matches the data set and has the
        // correct set of values.
        let snapshot_range = self.range_snapshot();

        for cid in snapshot_ruv.keys() {
            if let Some(server_range) = snapshot_range.get(&cid.s_uuid) {
                if !server_range.contains(&cid.ts) {
                    warn!(
                        "{:?} is NOT consistent! server range is missing cid in index",
                        cid
                    );
                    debug_assert!(false);
                    results.push(Err(ConsistencyError::RuvInconsistent(
                        cid.s_uuid.to_string(),
                    )));
                }
            } else {
                warn!(
                    "{:?} is NOT consistent! server range is not present",
                    cid.s_uuid
                );
                debug_assert!(false);
                results.push(Err(ConsistencyError::RuvInconsistent(
                    cid.s_uuid.to_string(),
                )));
            }
        }

        // Done!
    }

    fn get_anchored_ranges(
        &self,
        ranges: BTreeMap<Uuid, ReplCidRange>,
    ) -> Result<BTreeMap<Uuid, ReplAnchoredCidRange>, OperationError> {
        let self_range_snapshot = self.range_snapshot();

        ranges
            .into_iter()
            .map(|(s_uuid, ReplCidRange { ts_min, ts_max })| {
                let ts_range = self_range_snapshot.get(&s_uuid).ok_or_else(|| {
                    error!(
                        ?s_uuid,
                        "expected cid range for server in ruv, was not present"
                    );
                    OperationError::InvalidState
                })?;

                // If these are equal and excluded, btreeset panics
                let anchors = if ts_max > ts_min {
                    // We exclude the ends because these are already in the ts_min/max
                    ts_range
                        .range((Excluded(ts_min), Excluded(ts_max)))
                        .copied()
                        .collect::<Vec<_>>()
                } else {
                    Vec::with_capacity(0)
                };

                Ok((
                    s_uuid,
                    ReplAnchoredCidRange {
                        ts_min,
                        anchors,
                        ts_max,
                    },
                ))
            })
            .collect()
    }
}

impl ReplicationUpdateVectorTransaction for ReplicationUpdateVectorWriteTransaction<'_> {
    fn ruv_snapshot(&self) -> BptreeMapReadSnapshot<'_, Cid, IDLBitRange> {
        self.data.to_snapshot()
    }

    fn range_snapshot(&self) -> BptreeMapReadSnapshot<'_, Uuid, BTreeSet<Duration>> {
        self.ranged.to_snapshot()
    }

    fn expired_snapshot(&self) -> BptreeMapReadSnapshot<'_, Uuid, Duration> {
        self.expired.to_snapshot()
    }
}

impl ReplicationUpdateVectorTransaction for ReplicationUpdateVectorReadTransaction<'_> {
    fn ruv_snapshot(&self) -> BptreeMapReadSnapshot<'_, Cid, IDLBitRange> {
        self.data.to_snapshot()
    }

    fn range_snapshot(&self) -> BptreeMapReadSnapshot<'_, Uuid, BTreeSet<Duration>> {
        self.ranged.to_snapshot()
    }

    fn expired_snapshot(&self) -> BptreeMapReadSnapshot<'_, Uuid, Duration> {
        self.expired.to_snapshot()
    }
}

impl ReplicationUpdateVectorWriteTransaction<'_> {
    pub fn clear(&mut self) {
        self.added = None;
        self.data.clear();
        self.ranged.clear();
        self.expired.clear();
    }

    pub(crate) fn incremental_preflight_validate_ruv(
        &self,
        ctx_ranges: &BTreeMap<Uuid, ReplAnchoredCidRange>,
        txn_cid: &Cid,
        curtime: Duration,
    ) -> Result<(), OperationError> {
        // Check that the incoming ranges, for our servers id, do not exceed
        // our servers max state. This can occur if we restore from a backup
        // where the replication state is older than what our partners have,
        // meaning that the context may have diverged in a way we can't then
        // resolve.

        if let Some(our_cid_range_max) = self
            .ranged
            .get(&txn_cid.s_uuid)
            .and_then(|range| range.last().copied())
        {
            if let Some(incoming_cid_range) = ctx_ranges.get(&txn_cid.s_uuid) {
                if incoming_cid_range.ts_max > our_cid_range_max {
                    error!("The incoming data contains changes matching this server's UUID, and those changes are newer than the local version. This can occur if the server was restored from a backup which was taken before sending out changes. Replication is unable to proceed as data corruption may occur. You must refresh this consumer immediately to continue.");
                    return Err(OperationError::ReplServerUuidSplitDataState);
                }
            }
        }

        // Kubidm: this counts from our clock. Our change id can be ahead of it, see
        // `consumer_apply_changes_v1`, and would hide this for longer.
        let warn_time = curtime + REPL_SUPPLIER_ADVANCE_WINDOW;
        for (s_uuid, incoming_cid_range) in ctx_ranges.iter() {
            if incoming_cid_range.ts_max > warn_time {
                // TODO: This would be a great place for fault management to pick up this warning
                warn!(
                    "Incoming changes from {:?} are further than {} seconds in the future. The clock of that server or of this one is wrong, and access that was removed can remain on one of them. Correct the clock, and compare them: https://pando85.github.io/kubidm/master/runbooks/replication.html#clocks-that-are-far-apart",
                    s_uuid,
                    REPL_SUPPLIER_ADVANCE_WINDOW.as_secs()
                );
            }
        }

        Ok(())
    }

    /// Kubidm: check that we do not miss changes of a server that we knew.
    ///
    /// If we have no range of a server, a supplier sends all that it has of it. That is complete
    /// for a server that we never knew. But if we got nothing of that server for longer than the
    /// changelog age, our purge has trimmed its range. The supplier has trimmed old changes too,
    /// so deletions and revocations can be missing between our last change and its oldest one.
    ///
    /// This is an error, and never "refresh required". The ranges don't tell which of the two was
    /// away, and an automatic refresh could replace the right content with the old one.
    /// It has its own error, because this server stays in service, see
    /// `ReplicationStateTracker::notify_replication_not_applied`.
    ///
    /// If nothing is missing in that range, the supplier can still be outdated: it was cut off, but
    /// kept running, and its purge dropped the range of a server that it missed. Then it sends
    /// entries that we have deleted, and nothing in its ranges shows that. So `known`, the newest
    /// change of each server that the supplier has, must reach the start of each of our ranges.
    /// `trim_cid` is where our next purge trims. Ranges that it drops are not compared, because the
    /// supplier can have dropped them already.
    pub(crate) fn incremental_validate_expired(
        &self,
        ctx_ranges: &BTreeMap<Uuid, ReplAnchoredCidRange>,
        known: Option<&BTreeMap<Uuid, Duration>>,
        trim_cid: &Cid,
    ) -> Result<(), OperationError> {
        let mut valid = true;
        // The servers that we had trimmed, and that the supplier has newer changes of.
        let mut returned = Vec::with_capacity(0);

        for (s_uuid, ctx_range) in ctx_ranges.iter() {
            // Otherwise the supplier has compared this range with ours.
            if !ctx_range.ts_min.is_zero() {
                continue;
            }

            let Some(last_known) = self.expired.get(s_uuid) else {
                continue;
            };

            let oldest = ctx_range
                .anchors
                .iter()
                .chain(std::iter::once(&ctx_range.ts_max))
                .filter(|ts| !ts.is_zero())
                .min();

            if oldest.is_some_and(|oldest| oldest > last_known) {
                valid = false;
                // The runbook tells operators to alert on this text.
                error!(?s_uuid, ?last_known, ?oldest, "Unable to proceed with consumer incremental - this server has missed changes of another server for too long.");
            } else if ctx_range.ts_max > *last_known {
                returned.push(*s_uuid);
            }
        }

        if valid {
            self.incremental_validate_returned(&returned, known, trim_cid)
        } else {
            error!("Deletions, logouts and revocations may be missing, and the supplier no longer has them. Nothing was changed, and this server takes no more changes from this supplier until one of them is refreshed by hand with `kubidmd refresh-replication-consumer`. If this server could not pull for more than 7 days, refresh this server. If the supplier was away, refresh the supplier. A refresh loses all changes that only the refreshed server has. So first let the other servers pull from it, and check that they did.");
            Err(OperationError::ReplChangesMissed)
        }
    }

    /// Kubidm: the second part of `incremental_validate_expired`. A supplier that does not send
    /// `known` is accepted, as before.
    ///
    /// The error is not that of the first part, as here the supplier is most likely the outdated one.
    fn incremental_validate_returned(
        &self,
        returned: &[Uuid],
        known: Option<&BTreeMap<Uuid, Duration>>,
        trim_cid: &Cid,
    ) -> Result<(), OperationError> {
        let Some(known) = known.filter(|_| !returned.is_empty()) else {
            return Ok(());
        };

        let mut valid = true;
        for (s_uuid, range) in self.filter_ruv_range(trim_cid)? {
            let supplier_has_until = known.get(&s_uuid);
            if supplier_has_until.is_none_or(|newest| *newest < range.ts_min) {
                valid = false;
                // The runbook tells operators to alert on this text.
                error!(?s_uuid, ?supplier_has_until, needed_from = ?range.ts_min, ?returned, "Unable to proceed with consumer incremental - the supplier has missed changes of another server for too long.");
            }
        }

        if valid {
            Ok(())
        } else {
            error!("The supplier can still have entries and sessions that were deleted on this server. Its address is in the next error. Nothing was changed, and this server takes no changes from this supplier for now. Most likely the supplier was cut off for too long. But it can also be the good one, if it never gets the changes of this server, or if another server joined or was refreshed since the supplier was cut off. So find out first which of the two is outdated: refreshing the wrong one loses its changes and can bring deleted entries back. See https://pando85.github.io/kubidm/master/runbooks/replication.html#the-supplier-has-missed-changes");
            Err(OperationError::ReplSupplierOutdated)
        }
    }

    pub(crate) fn refresh_validate_ruv(
        &self,
        ctx_ranges: &BTreeMap<Uuid, ReplAnchoredCidRange>,
    ) -> Result<(), OperationError> {
        // Assert that the ruv that currently exists, is a valid data set of
        // the supplied consumer range - especially check that when a uuid exists in
        // our ruv, that it's maximum matches the ctx ruv.
        //
        // Since the ctx range comes from the supplier, when we rebuild due to the
        // state machine then some values may not exist since they were replaced
        // or updated. It's also possible that the imported range maximums *may not*
        // exist especially in three way replication scenarios where S1:A was the S1
        // maximum but is replaced by S2:B. This would make S1:A still it's valid
        // maximum but no entry reflects that in it's change state.
        let mut valid = true;

        for (ctx_server_uuid, ctx_server_range) in ctx_ranges.iter() {
            match self.ranged.get(ctx_server_uuid) {
                Some(server_range) => {
                    let ctx_ts = &ctx_server_range.ts_max;
                    match server_range.last() {
                        Some(s_ts) if s_ts <= ctx_ts => {
                            // Ok - our entries reflect maximum or earlier.
                            trace!(?ctx_server_uuid, ?ctx_ts, ?s_ts, "valid");
                        }
                        Some(s_ts) => {
                            valid = false;
                            warn!(?ctx_server_uuid, ?ctx_ts, ?s_ts, "inconsistent s_uuid in ruv, consumer ruv is advanced past supplier");
                        }
                        None => {
                            valid = false;
                            warn!(
                                ?ctx_server_uuid,
                                ?ctx_ts,
                                "inconsistent server range in ruv, no maximum ts found for s_uuid"
                            );
                        }
                    }
                }
                None => {
                    // valid = false;
                    trace!(
                        ?ctx_server_uuid,
                        "s_uuid absent from ranged ruv, possible that changes have been expired"
                    );
                }
            }
        }

        if valid {
            Ok(())
        } else {
            Err(OperationError::ReplInvalidRUVState)
        }
    }

    #[instrument(level = "trace", name = "ruv::refresh_update_ruv", skip_all)]
    pub(crate) fn refresh_update_ruv(
        &mut self,
        ctx_ranges: &BTreeMap<Uuid, ReplAnchoredCidRange>,
    ) -> Result<(), OperationError> {
        // Previously this would just add in the ranges, and then the actual entries
        // from the changestate would populate the data/ranges. Now we add empty idls
        // to each of these so that they are db persisted allowing ruv reload.
        //
        // Kubidm: a supplier sends a range from zero if this server had nothing of that s_uuid.
        // Zero is not a change id. As the start of our range it would say that we know all changes
        // since ever, and hide a consumer that was away for too long. The anchors have the real
        // start.
        for (ctx_s_uuid, ctx_range) in ctx_ranges.iter() {
            self.insert_ctx_range(ctx_s_uuid, ctx_range)?;
        }

        Ok(())
    }

    /// Kubidm: like `refresh_update_ruv`, but for a refresh. The supplier also sends the last change
    /// of each server whose range it has trimmed, see `expired_ruv_range`.
    #[instrument(level = "trace", name = "ruv::refresh_restore_ruv", skip_all)]
    pub(crate) fn refresh_restore_ruv(
        &mut self,
        ctx_ranges: &BTreeMap<Uuid, ReplAnchoredCidRange>,
    ) -> Result<(), OperationError> {
        let expired_before = expired_before(ctx_ranges.values().map(|range| range.ts_max).max());

        for (ctx_s_uuid, ctx_range) in ctx_ranges.iter() {
            if ctx_range.ts_min == ctx_range.ts_max && ctx_range.ts_max < expired_before {
                self.expired.insert(*ctx_s_uuid, ctx_range.ts_max);
            } else {
                self.insert_ctx_range(ctx_s_uuid, ctx_range)?;
            }
        }

        Ok(())
    }

    fn insert_ctx_range(
        &mut self,
        ctx_s_uuid: &Uuid,
        ctx_range: &ReplAnchoredCidRange,
    ) -> Result<(), OperationError> {
        let cid_iter = std::iter::once(&ctx_range.ts_min)
            .chain(ctx_range.anchors.iter())
            .chain(std::iter::once(&ctx_range.ts_max))
            .filter(|ts| !ts.is_zero())
            .map(|ts| Cid::new(*ctx_s_uuid, *ts));

        for cid in cid_iter {
            self.insert_change(&cid, IDLBitRange::default())?;
        }

        // Its range is known again.
        self.expired.remove(ctx_s_uuid);

        Ok(())
    }

    /// Restore the ruv from a DB backup. It's important to note here that
    /// we don't actually need to restore and of the IDL's in the process. we only
    /// needs the CID's of the changes/points in time. This is because when the
    /// db entries are restored, their changesets will re-populate the data that we
    /// need in the RUV at these points. The reason we need these ranges without IDL
    /// is so that trim and replication works properly.
    #[instrument(level = "debug", name = "ruv::restore", skip_all)]
    pub(crate) fn restore<I>(&mut self, iter: I) -> Result<(), OperationError>
    where
        I: IntoIterator<Item = Cid>,
    {
        let mut rebuild_ruv: BTreeMap<Cid, IDLBitRange> = BTreeMap::new();
        let mut rebuild_range: BTreeMap<Uuid, BTreeSet<Duration>> = BTreeMap::default();

        for cid in iter {
            rebuild_ruv.entry(cid).or_default();

            if let Some(server_range) = rebuild_range.get_mut(&cid.s_uuid) {
                server_range.insert(cid.ts);
            } else {
                let mut ts_range = BTreeSet::default();
                ts_range.insert(cid.ts);
                rebuild_range.insert(cid.s_uuid, ts_range);
            }
        }

        // Kubidm: find the changes that trim_up_to kept in `expired`. They are alone, and older
        // than what a purge at the last change that we know leaves. All other old changes are left
        // for the next purge. The clock does not matter here: if this server was off for a long
        // time, its ranges are still what they were.
        let expired_before = expired_before(rebuild_ruv.last_key_value().map(|(cid, _)| cid.ts));

        let expired: Vec<Cid> = rebuild_range
            .iter()
            .filter(|(_, ts_set)| ts_set.len() == 1)
            .filter_map(|(s_uuid, ts_set)| ts_set.last().map(|ts| Cid::new(*s_uuid, *ts)))
            .filter(|cid| cid.ts < expired_before)
            .collect();

        for cid in expired {
            rebuild_ruv.remove(&cid);
            rebuild_range.remove(&cid.s_uuid);
            self.expired.insert(cid.s_uuid, cid.ts);
        }

        self.data.extend(rebuild_ruv);
        self.ranged.extend(rebuild_range);

        Ok(())
    }

    #[instrument(level = "debug", name = "ruv::rebuild", skip_all)]
    pub fn rebuild(&mut self, entries: &[Arc<EntrySealedCommitted>]) -> Result<(), OperationError> {
        // Entries and their internal changestates are the "source of truth" for all changes
        // that have ever occurred and are stored on this server. So we use them to rebuild our RUV
        // here!
        //
        // We only update RUV items where an anchor exists.

        // let mut rebuild_ruv: BTreeMap<Cid, IDLBitRange> = BTreeMap::new();
        // let mut rebuild_range: BTreeMap<Uuid, BTreeSet<Duration>> = BTreeMap::default();

        for entry in entries {
            // The DB id we need.
            let eid = entry.get_id();
            let ecstate = entry.get_changestate();
            // We don't need the details of the change - only the cid of the
            // change that this entry was involved in.
            for cid in ecstate.cid_iter() {
                // if let Some(idl) = rebuild_ruv.get_mut(cid) {
                if let Some(idl) = self.data.get_mut(cid) {
                    // We can't guarantee id order, so we have to do this properly.
                    idl.insert_id(eid);
                    continue;
                    /*
                    } else {
                        let mut idl = IDLBitRange::new();
                        idl.insert_id(eid);
                        rebuild_ruv.insert(cid.clone(), idl);
                    */
                }

                // Kubidm: restore can't tell the change id of a tombstone, which
                // update_entry_changestate added without a range, from one that trim_up_to kept.
                // Without it a purge would never find the tombstone.
                if !ecstate.is_live() && self.expired.get(&cid.s_uuid) == Some(&cid.ts) {
                    let mut idl = IDLBitRange::new();
                    idl.insert_id(eid);
                    self.insert_change(cid, idl)?;
                }

                /*
                if let Some(server_range) = rebuild_range.get_mut(&cid.s_uuid) {
                    server_range.insert(cid.ts);
                } else {
                    let mut ts_range = BTreeSet::default();
                    ts_range.insert(cid.ts);
                    rebuild_range.insert(cid.s_uuid, ts_range);
                }
                */
            }
        }

        // Finally, we need to do a cleanup/compact of the IDL's if possible.
        self.data.range_mut(..).for_each(|(_k, idl)| {
            idl.maybe_compress();
        });

        // self.data.extend(rebuild_ruv);

        // Warning - you can't extend here because this is keyed by UUID. You need
        // to go through each key and then merge the sets.

        /*
        rebuild_range.into_iter().for_each(|(s_uuid, ts_set)| {
            if let Some(ex_ts_set) = self.ranged.get_mut(&s_uuid) {
                ex_ts_set.extend(ts_set)
            } else {
                self.ranged.insert(s_uuid, ts_set);
            }
        });
        */

        Ok(())
    }

    pub fn insert_change(&mut self, cid: &Cid, idl: IDLBitRange) -> Result<(), OperationError> {
        // Remember, in a transaction the changes can be updated multiple times.
        if let Some(ex_idl) = self.data.get_mut(cid) {
            // This ensures both sets have all the available ids.
            let idl = ex_idl as &_ | &idl;
            *ex_idl = idl;
        } else {
            self.data.insert(*cid, idl);
        }

        if let Some(server_range) = self.ranged.get_mut(&cid.s_uuid) {
            server_range.insert(cid.ts);
        } else {
            let mut range = BTreeSet::default();
            range.insert(cid.ts);
            self.ranged.insert(cid.s_uuid, range);
        }

        if let Some(added) = &mut self.added {
            added.insert(*cid);
        }

        Ok(())
    }

    /// Add an entry that was stored by replication to the RUV, at each of its change ids that the
    /// RUV has. The anchors of the supplier have to be in the RUV before this.
    ///
    /// Kubidm: an entry keeps the change ids of its attributes after they were trimmed. Those must
    /// not be added again. The start of a range says since when this server knows all changes, and
    /// that is how a supplier sees that a consumer was away for too long. Keep this on an upstream
    /// sync, see "Trimmed Change Identifiers" in replication_design_and_notes.md.
    pub fn update_entry_changestate(
        &mut self,
        entry: &EntrySealedCommitted,
    ) -> Result<(), OperationError> {
        let eid = entry.get_id();
        let ecstate = entry.get_changestate();

        trace!("Updating ruv state from entry {}", eid);
        trace!(?ecstate);

        for cid in ecstate.cid_iter() {
            if let Some(idl) = self.data.get_mut(cid) {
                // We can't guarantee id order, so we have to do this properly.
                idl.insert_id(eid);
                continue;
            }

            // A trimmed change id is older than all that the RUV still has of that server. A newer
            // one must stay visible, so that refresh_validate_ruv can refuse it.
            let is_newest = self
                .ranged
                .get(&cid.s_uuid)
                .and_then(|server_range| server_range.last())
                .is_some_and(|last| *last < cid.ts);

            // A purge finds the tombstones to delete by their change id in the RUV. A refresh can
            // bring one whose server is no longer in the ranges of the supplier. Without its
            // change id it would stay for ever.
            let is_tombstone = !ecstate.is_live();

            if is_newest || is_tombstone {
                let mut idl = IDLBitRange::new();
                idl.insert_id(eid);
                self.insert_change(cid, idl)?;
            } else {
                trace!(?cid, "change id was trimmed, not added to the RUV");
            }
        }

        Ok(())
    }

    pub fn ruv_idls(&self) -> IDLBitRange {
        let mut idl = IDLBitRange::new();
        self.data.iter().for_each(|(_cid, ex_idl)| {
            idl = ex_idl as &_ | &idl;
        });
        idl
    }

    /*
        How to handle changelog trimming? If we trim a server out from the RUV as a whole, we
        need to be sure we don't oversupply changes the consumer already has. How can we do
        this cleanly? Or do we just deal with it because our own local trim will occur soon after?

        The situation would be

        A:   1    ->    3
        B:   1    ->    3

        Assuming A trims first:

        A:
        B:   1    ->    3

        Then on A <- B, B would try to supply 1->3 to A assuming it is not present. However,
        the trim would occur soon after on B causing:

        A:
        B:

        And then the supply would stop. So either A needs to retain the max/min in it's range
        to allow the comparison here to continue even if it's ruv is cleaned. Or, we need to
        have a delayed trim on the range that is 2x the normal trim range to give a buffer?

        Mostly longer ruv/cid ranges aren't an issue for us, so could we just make these ranges
        really large?

        NOTE: For now we do NOT trim out max CID's of any s_uuid so that we don't have to confront
        this edge case yet.

        // == RESOLVED: Previously this was a problem as the CID ranges of any node may not be a
        // complete view of all CID's that existed on any other node. Now with anchors in replication
        // this changes and we have not only a complete view of all CID's that were created, but
        // tombstone purge always create an empty anchor so the RUV always advances. This way we
        // have a stronger assurance about which servers are live and which are not.
    */

    // Problem Cases

    /*
       What about generations? There is a "live" generation which can be replicated and a
       former generation of ranges that previously existed. To replicate:
           // The consumer must have content within the current live range.
           consumer.live_max < supplier.live_max
           consumer.live_max >= supplier.live_min
           // The consumer must have all content that was formerly known.
           consumer.live_min >= supplier.former_max
           // I don't think we care what


        // == RESOLVED: Anchors give us the generations that existed previously without us
        // needing to worry about this.
    */

    pub fn trim_up_to(&mut self, cid: &Cid) -> Result<IDLBitRange, OperationError> {
        trace!(trim_up_to_cid = ?cid);
        let mut idl = IDLBitRange::new();
        let mut remove_suuid = Vec::with_capacity(0);

        // Here we can use the for_each here to be trimming the
        // range set since that is not ordered by time, we need
        // to do fragmented searches over this no matter what we
        // try to do.

        for (cid, ex_idl) in self.data.range((Unbounded, Excluded(cid))) {
            trace!(?cid, "examining for RUV removal");
            idl = ex_idl as &_ | &idl;

            // Remove the reverse version of the cid from the ranged index.
            match self.ranged.get_mut(&cid.s_uuid) {
                Some(server_range) => {
                    // Remove returns a bool if the element WAS present.
                    if !server_range.remove(&cid.ts) {
                        error!("Impossible State - The RUV is corrupted due to missing sid:ts pair in ranged index");
                        error!(ruv = ?self);
                        error!(?cid);
                        return Err(OperationError::InvalidState);
                    }

                    if server_range.is_empty() {
                        // This is the last one, because we go through them by time.
                        remove_suuid.push(*cid);
                        warn!(s_uuid = ?cid.s_uuid, "disconnected server detected - this will be removed!");
                    } else {
                        trace!(?server_range, "retaining server");
                    }
                }
                None => {
                    error!("Impossible State - The RUV is corrupted due to missing sid in ranged index");
                    error!(ruv = ?self);
                    error!(?cid);
                    return Err(OperationError::InvalidState);
                }
            }
        }

        // We can now remove old server id's because we have a reliable liveness check in the
        // method of anchors being transmissed during replication. If a server is offline for
        // an extended period, it will not have created any anchors, and it will eventually become
        // empty in the data range. This allow it to be trimmed out.
        //
        // Kubidm: but remember its last change, see incremental_validate_expired.
        for Cid { s_uuid, ts } in remove_suuid {
            let x = self.ranged.remove(&s_uuid);
            assert!(x.map(|y| y.is_empty()).unwrap_or(false));

            let last = self.expired.get(&s_uuid).map_or(ts, |known| ts.max(*known));
            self.expired.insert(s_uuid, last);
        }

        // Trim all cid's up to this value, and return the range of IDs
        // that are affected.
        self.data.split_off_lt(cid);

        Ok(idl)
    }

    /// Kubidm: take entries that are about to be deleted for good out of the list of each change id.
    ///
    /// The change ids and the ranges stay, also if a list is empty after this. Another server needs
    /// them to see whether it has missed something. The lists are not stored: a restart builds them
    /// from the entries, so it gives the same result.
    ///
    /// Only for tombstones that `can_delete` at the change id that this transaction has trimmed up
    /// to. See "Two Deletions of the Same Entry" in replication_design_and_notes.md.
    pub(crate) fn forget_entries(&mut self, ids: &IDLBitRange) {
        let listed: Vec<Cid> = self
            .data
            .iter()
            .filter(|(_, idl)| !(*idl & ids).is_empty())
            .map(|(cid, _)| *cid)
            .collect();

        for cid in listed {
            info!(
                ?cid,
                "Purging a tombstone that also has this later change. Two servers deleted or changed the entry at different times."
            );
            if let Some(idl) = self.data.get_mut(&cid) {
                let kept = (idl as &IDLBitRange).andnot(ids);
                *idl = kept;
            }
        }
    }

    /// Kubidm: the changes in `expired` that have to be written to the db. When a range is trimmed,
    /// `removed` has all of its changes, also the last one. What is added is written after that.
    fn expired_added(&self) -> Vec<Cid> {
        self.expired
            .iter()
            .map(|(s_uuid, ts)| Cid::new(*s_uuid, *ts))
            .filter(|cid| {
                self.expired_pre.get(&cid.s_uuid) != Some(&cid.ts)
                    || self.data_pre.contains_key(cid)
            })
            .collect()
    }

    /// Kubidm: the changes that were in `expired` before this txn, and are not any more.
    fn expired_removed(&self) -> Vec<Cid> {
        self.expired_pre
            .iter()
            .map(|(s_uuid, ts)| Cid::new(*s_uuid, *ts))
            .filter(|cid| {
                self.expired.get(&cid.s_uuid) != Some(&cid.ts) && !self.data.contains_key(cid)
            })
            .collect()
    }

    pub fn added(&self) -> Box<dyn Iterator<Item = Cid> + '_> {
        if let Some(added) = self.added.as_ref() {
            // return what was added this txn. We previously would iterate
            // from data_pre.max() with data, but if an anchor was added that
            // pre-dated data_pre.max() it wouldn't be committed to the db ruv
            // (even though it was in the in memory ruv).
            Box::new(
                added
                    .iter()
                    .copied()
                    .chain(self.expired_added())
                    .inspect(|cid| {
                        debug!(added_cid = ?cid);
                    }),
            )
        } else {
            // We have been cleared during this txn, so everything in data is
            // added.
            Box::new(
                self.data
                    .iter()
                    .map(|(cid, _)| *cid)
                    .chain(self.expired_added())
                    .inspect(|cid| {
                        debug!(added_cid = ?cid);
                    }),
            )
        }
    }

    pub fn removed(&self) -> impl Iterator<Item = Cid> + '_ {
        let prev_bound = if self.added.is_none() {
            // We have been cleared during this txn, so everything in pre is
            // removed.
            Unbounded
        } else if let Some((min, _)) = self.data.first_key_value() {
            Excluded(*min)
        } else {
            // If empty, assume everything is removed.
            Unbounded
        };

        // iterate through our previous data to find what has been removed given
        // the ranges determined above.
        self.data_pre
            .range((Unbounded, prev_bound))
            .map(|(cid, _)| *cid)
            .chain(self.expired_removed())
            .inspect(|cid| {
                debug!(removed_cid = ?cid);
            })
    }

    pub fn commit(self) {
        self.data.commit();
        self.ranged.commit();
        self.expired.commit();
    }
}

#[cfg(test)]
mod tests {
    use super::{
        RangeDiffStatus, ReplAnchoredCidRange, ReplCidRange, ReplicationUpdateVector,
        ReplicationUpdateVectorTransaction,
    };
    use crate::{
        be::dbrepl::DbReplMeta,
        prelude::{OperationError, CHANGELOG_MAX_AGE},
        repl::cid::Cid,
    };
    use idlset::v2::IDLBitRange;
    use std::{
        collections::{BTreeMap, BTreeSet},
        time::Duration,
    };

    const UUID_A: uuid::Uuid = uuid::uuid!("13b530b0-efdd-4934-8fb7-9c35c8aab79e");
    const UUID_B: uuid::Uuid = uuid::uuid!("16327cf8-6a34-4a17-982c-b2eaa6d02d00");
    const UUID_C: uuid::Uuid = uuid::uuid!("2ed717e3-15be-41e6-b966-10a1f6d7ea1c");

    /// Kubidm: only the entries leave the lists. All change ids and ranges stay.
    #[test]
    fn test_ruv_forget_entries() {
        let sec = Duration::from_secs(1);
        let first = Cid::new(UUID_A, sec);
        let second = Cid::new(UUID_B, sec * 2);
        let third = Cid::new(UUID_A, sec * 3);
        let list = |ids: &[u64]| ids.iter().copied().collect::<IDLBitRange>();

        // Long enough lists are compressed.
        let many: IDLBitRange = (1..2000).collect();
        let many_kept: IDLBitRange = (1..2000).filter(|id| *id != 5 && *id != 700).collect();

        let ruv = ReplicationUpdateVector::default();
        let mut txn = ruv.write();
        for (cid, ids) in [
            (&first, list(&[1, 5, 9])),
            (&second, list(&[5])),
            (&third, many.clone()),
        ] {
            txn.insert_change(cid, ids).expect("Failed to insert");
        }
        txn.commit();
        let ranges = ruv.read().current_ruv_range();

        // A transaction that is aborted changes nothing.
        let mut txn = ruv.write();
        txn.forget_entries(&list(&[5, 700, 5000]));
        drop(txn);
        assert_eq!(ruv.read().ruv_snapshot().get(&third), Some(&many));

        let mut txn = ruv.write();
        txn.forget_entries(&list(&[5, 700, 5000]));
        assert_eq!(txn.added().count(), 0);
        assert_eq!(txn.removed().count(), 0);
        txn.commit();

        let txn = ruv.read();
        let snapshot = txn.ruv_snapshot();
        assert_eq!(snapshot.get(&first), Some(&list(&[1, 9])));
        assert_eq!(snapshot.get(&second), Some(&list(&[])));
        assert_eq!(snapshot.get(&third), Some(&many_kept));
        assert_eq!(txn.current_ruv_range(), ranges);
    }

    /// Kubidm: the last change of a server stays known after its range was trimmed: in memory, in
    /// the db, in a backup and after a restart.
    #[test]
    fn test_ruv_expired_server() {
        let age = Duration::from_secs(CHANGELOG_MAX_AGE);
        let sec = Duration::from_secs(1);
        let start = age * 10;
        let a_first = Cid::new(UUID_A, start);
        let a_last = Cid::new(UUID_A, start + sec);
        let b_now = Cid::new(UUID_B, start + sec * 2 + age);
        let trim_cid = Cid::new(UUID_C, start + sec * 2);

        let supply = |oldest: Duration| {
            btreemap!((
                UUID_A,
                ReplAnchoredCidRange {
                    ts_min: Duration::ZERO,
                    anchors: vec![oldest],
                    ts_max: b_now.ts,
                }
            ))
        };

        let ruv = ReplicationUpdateVector::default();
        let mut txn = ruv.write();
        for cid in [&a_first, &a_last] {
            txn.insert_change(cid, IDLBitRange::default())
                .expect("Failed to insert");
        }
        txn.commit();

        let mut txn = ruv.write();
        txn.insert_change(&b_now, IDLBitRange::default())
            .expect("Failed to insert");
        txn.trim_up_to(&trim_cid).expect("Failed to trim");
        // The db has all that was removed deleted, and then all that was added written.
        let mut db: BTreeSet<Cid> = [a_first, a_last].into_iter().collect();
        for cid in txn.removed() {
            db.remove(&cid);
        }
        db.extend(txn.added());
        txn.commit();
        assert_eq!(db, [a_last, b_now].into_iter().collect());

        // It is not a range, so it is not sent or supplied.
        let ranges = ruv.read().current_ruv_range().expect("Invalid ranges");
        assert!(!ranges.contains_key(&UUID_A));
        assert!(ranges.contains_key(&UUID_B));

        // Later transactions leave it alone.
        let txn = ruv.write();
        assert_eq!(txn.added().count(), 0);
        assert!(!txn.removed().any(|cid| cid == a_last));
        drop(txn);

        let DbReplMeta::V1 { ruv: backup } = ruv.read().to_db_backup_ruv();
        let backup: BTreeSet<Cid> = backup.into_iter().map(|cid| cid.into()).collect();
        assert_eq!(backup, db);

        let restarted = ReplicationUpdateVector::default();
        let mut txn = restarted.write();
        txn.restore(db).expect("Failed to restore");
        txn.commit();

        for ruv in [&ruv, &restarted] {
            assert_eq!(ruv.read().current_ruv_range().as_ref(), Ok(&ranges));

            let mut txn = ruv.write();
            assert_eq!(
                txn.incremental_validate_expired(&supply(a_last.ts + sec), None, &trim_cid),
                Err(OperationError::ReplChangesMissed)
            );
            // Nothing is missing if the supplier still has the change.
            let complete = supply(a_last.ts);
            assert_eq!(
                txn.incremental_validate_expired(&complete, None, &trim_cid),
                Ok(())
            );

            // But the supplier must know the other servers that we know.
            let next_trim = Cid::new(UUID_C, b_now.ts + sec);
            for (known, trim_cid, accepted) in [
                (btreemap!((UUID_B, b_now.ts)), trim_cid, true),
                (btreemap!((UUID_B, b_now.ts + sec)), trim_cid, true),
                (btreemap!((UUID_B, b_now.ts - sec)), trim_cid, false),
                (btreemap!((UUID_A, b_now.ts)), trim_cid, false),
                // Our next purge drops the range of B.
                (btreemap!((UUID_A, b_now.ts)), next_trim, true),
            ] {
                let expect = if accepted {
                    Ok(())
                } else {
                    Err(OperationError::ReplSupplierOutdated)
                };
                assert_eq!(
                    txn.incremental_validate_expired(&complete, Some(&known), &trim_cid),
                    expect,
                    "{known:?} {trim_cid:?}"
                );
            }
            // The supplier has nothing new of A, or it sends a server that we never knew.
            let unaware = btreemap!((UUID_A, b_now.ts));
            for (s_uuid, ts_max) in [(UUID_A, a_last.ts), (UUID_C, b_now.ts)] {
                let ranges = btreemap!((
                    s_uuid,
                    ReplAnchoredCidRange {
                        ts_min: Duration::ZERO,
                        anchors: vec![a_last.ts],
                        ts_max,
                    }
                ));
                assert_eq!(
                    txn.incremental_validate_expired(&ranges, Some(&unaware), &trim_cid),
                    Ok(())
                );
            }

            txn.refresh_update_ruv(&complete).expect("Failed to update");
            assert_eq!(
                txn.incremental_validate_expired(&supply(a_last.ts + sec), None, &trim_cid),
                Ok(())
            );
            assert!(txn.added().any(|cid| cid == a_last));
        }
    }

    #[test]
    fn test_ruv_range_diff_1() {
        let ctx_a = BTreeMap::default();
        let ctx_b = BTreeMap::default();

        let result = ReplicationUpdateVector::range_diff(&ctx_a, &ctx_b);
        let expect = RangeDiffStatus::NoRUVOverlap;
        assert_eq!(result, expect);

        // Test the inverse.
        let result = ReplicationUpdateVector::range_diff(&ctx_b, &ctx_a);
        let expect = RangeDiffStatus::NoRUVOverlap;
        assert_eq!(result, expect);
    }

    #[test]
    fn test_ruv_range_diff_2() {
        let ctx_a = btreemap!((
            UUID_A,
            ReplCidRange {
                ts_min: Duration::from_secs(1),
                ts_max: Duration::from_secs(3),
            }
        ));
        let ctx_b = BTreeMap::default();

        let result = ReplicationUpdateVector::range_diff(&ctx_a, &ctx_b);
        let expect = RangeDiffStatus::NoRUVOverlap;
        assert_eq!(result, expect);

        let result = ReplicationUpdateVector::range_diff(&ctx_b, &ctx_a);
        let expect = RangeDiffStatus::NoRUVOverlap;
        assert_eq!(result, expect);
    }

    #[test]
    fn test_ruv_range_diff_3() {
        let ctx_a = btreemap!((
            UUID_A,
            ReplCidRange {
                ts_min: Duration::from_secs(1),
                ts_max: Duration::from_secs(3),
            }
        ));
        let ctx_b = btreemap!((
            UUID_A,
            ReplCidRange {
                ts_min: Duration::from_secs(1),
                ts_max: Duration::from_secs(3),
            }
        ));

        let result = ReplicationUpdateVector::range_diff(&ctx_a, &ctx_b);
        let expect = RangeDiffStatus::Ok(BTreeMap::default());
        assert_eq!(result, expect);

        let result = ReplicationUpdateVector::range_diff(&ctx_b, &ctx_a);
        let expect = RangeDiffStatus::Ok(BTreeMap::default());
        assert_eq!(result, expect);
    }

    #[test]
    fn test_ruv_range_diff_4() {
        let ctx_a = btreemap!((
            UUID_A,
            ReplCidRange {
                ts_min: Duration::from_secs(1),
                ts_max: Duration::from_secs(3),
            }
        ));
        let ctx_b = btreemap!((
            UUID_A,
            ReplCidRange {
                ts_min: Duration::from_secs(1),
                ts_max: Duration::from_secs(4),
            }
        ));

        let result = ReplicationUpdateVector::range_diff(&ctx_a, &ctx_b);
        let expect = RangeDiffStatus::Ok(btreemap!((
            UUID_A,
            ReplCidRange {
                ts_min: Duration::from_secs(3),
                ts_max: Duration::from_secs(4),
            }
        )));
        assert_eq!(result, expect);

        let result = ReplicationUpdateVector::range_diff(&ctx_b, &ctx_a);
        let expect = RangeDiffStatus::Ok(BTreeMap::default());
        assert_eq!(result, expect);
    }

    #[test]
    fn test_ruv_range_diff_5() {
        let ctx_a = btreemap!((
            UUID_A,
            ReplCidRange {
                ts_min: Duration::from_secs(5),
                ts_max: Duration::from_secs(7),
            }
        ));
        let ctx_b = btreemap!((
            UUID_A,
            ReplCidRange {
                ts_min: Duration::from_secs(1),
                ts_max: Duration::from_secs(4),
            }
        ));

        let result = ReplicationUpdateVector::range_diff(&ctx_a, &ctx_b);
        let expect = RangeDiffStatus::Unwilling {
            adv_range: btreemap!((
                UUID_A,
                ReplCidRange {
                    ts_min: Duration::from_secs(4),
                    ts_max: Duration::from_secs(5),
                }
            )),
        };
        assert_eq!(result, expect);

        let result = ReplicationUpdateVector::range_diff(&ctx_b, &ctx_a);
        let expect = RangeDiffStatus::Refresh {
            lag_range: btreemap!((
                UUID_A,
                ReplCidRange {
                    ts_min: Duration::from_secs(5),
                    ts_max: Duration::from_secs(4),
                }
            )),
        };
        assert_eq!(result, expect);
    }

    #[test]
    fn test_ruv_range_diff_6() {
        let ctx_a = btreemap!((
            UUID_A,
            ReplCidRange {
                ts_min: Duration::from_secs(1),
                ts_max: Duration::from_secs(4),
            }
        ));
        let ctx_b = btreemap!(
            (
                UUID_A,
                ReplCidRange {
                    ts_min: Duration::from_secs(1),
                    ts_max: Duration::from_secs(3),
                }
            ),
            (
                UUID_B,
                ReplCidRange {
                    ts_min: Duration::from_secs(2),
                    ts_max: Duration::from_secs(4),
                }
            )
        );

        let result = ReplicationUpdateVector::range_diff(&ctx_a, &ctx_b);
        let expect = RangeDiffStatus::Ok(btreemap!((
            UUID_B,
            ReplCidRange {
                ts_min: Duration::ZERO,
                ts_max: Duration::from_secs(4),
            }
        )));
        assert_eq!(result, expect);

        let result = ReplicationUpdateVector::range_diff(&ctx_b, &ctx_a);
        let expect = RangeDiffStatus::Ok(btreemap!((
            UUID_A,
            ReplCidRange {
                ts_min: Duration::from_secs(3),
                ts_max: Duration::from_secs(4),
            }
        )));
        assert_eq!(result, expect);
    }

    #[test]
    fn test_ruv_range_diff_7() {
        let ctx_a = btreemap!(
            (
                UUID_A,
                ReplCidRange {
                    ts_min: Duration::from_secs(1),
                    ts_max: Duration::from_secs(4),
                }
            ),
            (
                UUID_C,
                ReplCidRange {
                    ts_min: Duration::from_secs(2),
                    ts_max: Duration::from_secs(5),
                }
            )
        );
        let ctx_b = btreemap!(
            (
                UUID_A,
                ReplCidRange {
                    ts_min: Duration::from_secs(1),
                    ts_max: Duration::from_secs(3),
                }
            ),
            (
                UUID_B,
                ReplCidRange {
                    ts_min: Duration::from_secs(2),
                    ts_max: Duration::from_secs(4),
                }
            ),
            (
                UUID_C,
                ReplCidRange {
                    ts_min: Duration::from_secs(3),
                    ts_max: Duration::from_secs(4),
                }
            )
        );

        let result = ReplicationUpdateVector::range_diff(&ctx_a, &ctx_b);
        let expect = RangeDiffStatus::Ok(btreemap!((
            UUID_B,
            ReplCidRange {
                ts_min: Duration::ZERO,
                ts_max: Duration::from_secs(4),
            }
        )));
        assert_eq!(result, expect);

        let result = ReplicationUpdateVector::range_diff(&ctx_b, &ctx_a);
        let expect = RangeDiffStatus::Ok(btreemap!(
            (
                UUID_A,
                ReplCidRange {
                    ts_min: Duration::from_secs(3),
                    ts_max: Duration::from_secs(4),
                }
            ),
            (
                UUID_C,
                ReplCidRange {
                    ts_min: Duration::from_secs(4),
                    ts_max: Duration::from_secs(5),
                }
            )
        ));
        assert_eq!(result, expect);
    }

    #[test]
    fn test_ruv_range_diff_8() {
        let ctx_a = btreemap!(
            (
                UUID_A,
                ReplCidRange {
                    ts_min: Duration::from_secs(4),
                    ts_max: Duration::from_secs(6),
                }
            ),
            (
                UUID_B,
                ReplCidRange {
                    ts_min: Duration::from_secs(1),
                    ts_max: Duration::from_secs(2),
                }
            )
        );
        let ctx_b = btreemap!(
            (
                UUID_A,
                ReplCidRange {
                    ts_min: Duration::from_secs(1),
                    ts_max: Duration::from_secs(2),
                }
            ),
            (
                UUID_B,
                ReplCidRange {
                    ts_min: Duration::from_secs(4),
                    ts_max: Duration::from_secs(6),
                }
            )
        );

        let result = ReplicationUpdateVector::range_diff(&ctx_a, &ctx_b);
        let expect = RangeDiffStatus::Critical {
            adv_range: btreemap!((
                UUID_A,
                ReplCidRange {
                    ts_min: Duration::from_secs(2),
                    ts_max: Duration::from_secs(4),
                }
            )),
            lag_range: btreemap!((
                UUID_B,
                ReplCidRange {
                    ts_min: Duration::from_secs(4),
                    ts_max: Duration::from_secs(2),
                }
            )),
        };
        assert_eq!(result, expect);

        let result = ReplicationUpdateVector::range_diff(&ctx_b, &ctx_a);
        let expect = RangeDiffStatus::Critical {
            adv_range: btreemap!((
                UUID_B,
                ReplCidRange {
                    ts_min: Duration::from_secs(2),
                    ts_max: Duration::from_secs(4),
                }
            )),
            lag_range: btreemap!((
                UUID_A,
                ReplCidRange {
                    ts_min: Duration::from_secs(4),
                    ts_max: Duration::from_secs(2),
                }
            )),
        };
        assert_eq!(result, expect);
    }
}
