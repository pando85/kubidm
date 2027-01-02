//! Recovery: planning, reading the archive, and the `pitr-list` and `recover` commands.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;
use std::time::Duration;

use kubidm_proto::backup::{
    is_encrypted_backup_name, BackupEncryptionConfig, PitrBaseBackup, PitrManifest,
    PitrServerUuidChange, PitrTimelineBreak, WalSegment, PITR_MANIFEST_KEY,
};
use kubidm_proto::internal::OperationError;
use kubidmd_lib::be::WalApplyReport;
use kubidmd_lib::prelude::duration_from_epoch_now;
use kubidmd_lib::repl::wal::{
    clear_local_events, close_left_segments_offline, defer_restore, format_ts_rfc3339,
    list_segments, note_database_replaced, parse_recovery_target_cid, parse_recovery_target_time,
    parse_segment, read_left_segments, read_local_events, scan_segments, try_lock_wal_dir,
    WalDirLock, WalEntryRecord, WalOperationRecord, WalPendingEvents, WalRestore,
};
use uuid::Uuid;

use super::archive::{manifest_gap, manifest_uuid_change};
use super::manifest_auth::{ManifestAuth, ManifestState};
use super::offline::{adopt_handed_over_bases, read_handed_over_bases};
use super::settings::BaseLocation;
use super::store::{PitrStore, SegmentKeys};
use super::{blocking, PitrError, PitrLocation, PitrSettings};
use crate::backup::artifact::{check_listed_base, ListedBase};
use crate::backup::cli::RestoreStatus;
use crate::backup::encryption::{is_encrypted_artifact, read_encryption_header, MAX_HEADER_LEN};
use crate::backup::restore::{RestoreError, RestoreOutcome};
use crate::backup::BackupOpenError;
use crate::config::Configuration;

/// What the operator asked `recover` to reach.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryTargetSpec {
    /// An RFC3339 timestamp.
    Time(String),
    /// A CID as the server prints it.
    Cid(String),
    Latest,
}

impl fmt::Display for RecoveryTargetSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RecoveryTargetSpec::Time(t) => write!(f, "time {t}"),
            RecoveryTargetSpec::Cid(c) => write!(f, "transaction {c}"),
            RecoveryTargetSpec::Latest => write!(f, "latest"),
        }
    }
}

/// What the operator lets `recover` use although the current backup encryption key does not
/// vouch for it. A base backup or segment with another checksum than the listed one is always
/// refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryAllow {
    /// A plain base backup or segment, and a manifest that is not sealed with that key.
    pub unencrypted: bool,
    /// A base backup that only a previous key opens and that the manifest has no checksum of.
    /// The manifest itself still has to be authentic.
    pub previous_key_base: bool,
}

impl RecoveryAllow {
    /// What a recovery allows unless the operator says otherwise.
    pub const NOTHING: Self = Self {
        unencrypted: false,
        previous_key_base: false,
    };
}

/// The CID timestamp a target resolves to against a manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedTarget {
    pub ts: Duration,
    /// Set when the target lies after the last archived record, so that the result is the
    /// latest recoverable state rather than the exact point asked for.
    pub clamped_to_latest: bool,
}

pub fn resolve_target(
    manifest: &PitrManifest,
    target: &RecoveryTargetSpec,
) -> Result<ResolvedTarget, PitrError> {
    let (earliest, latest) = manifest.recoverable_window().ok_or_else(|| {
        PitrError::NotRecoverable(
            "the archive holds no base backup; recovery becomes possible after the first \
             online backup taken with WAL archiving enabled"
                .to_string(),
        )
    })?;

    let ts = match target {
        RecoveryTargetSpec::Time(timestamp) => parse_recovery_target_time(timestamp)
            .map_err(|err| PitrError::Target(err.to_string()))?,
        RecoveryTargetSpec::Cid(cid) => {
            let cid =
                parse_recovery_target_cid(cid).map_err(|err| PitrError::Target(err.to_string()))?;
            if !manifest.knows_server(cid.s_uuid) {
                return Err(PitrError::Target(format!(
                    "CID belongs to server {}, the archive belongs to server {}",
                    cid.s_uuid, manifest.server_uuid
                )));
            }
            cid.ts
        }
        RecoveryTargetSpec::Latest => latest,
    };

    if ts < earliest {
        return Err(PitrError::NotRecoverable(format!(
            "target {} is before the oldest base backup ({})",
            format_ts_rfc3339(ts),
            format_ts_rfc3339(earliest)
        )));
    }

    Ok(ResolvedTarget {
        ts,
        clamped_to_latest: ts > latest,
    })
}

/// The base backup and segments a recovery to `target` uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryPlan {
    pub target: ResolvedTarget,
    pub base: PitrBaseBackup,
    pub segments: Vec<WalSegment>,
}

pub fn plan_recovery(
    manifest: &PitrManifest,
    target: &RecoveryTargetSpec,
) -> Result<RecoveryPlan, PitrError> {
    plan_recovery_for_version(manifest, target, env!("KUBIDM_PKG_SERIES"))
}

/// [`plan_recovery`] for a server of the version series `server_version`, which only
/// restores the base backups and replays the segments of its own series: after an upgrade,
/// the newest base at or before the target may be one it can not restore, and an older one
/// of its series (if any) is used instead. A plan this version could not carry out (no base
/// of its series, or a segment of another series to replay) is refused here, before the
/// recovery changes anything, with the targets and the version that can recover it.
pub fn plan_recovery_for_version(
    manifest: &PitrManifest,
    target: &RecoveryTargetSpec,
    server_version: &str,
) -> Result<RecoveryPlan, PitrError> {
    let resolved = resolve_target(manifest, target)?;
    // Where this version can recover from, for the advice of the errors below.
    let own_targets = || {
        first_base_of_version(manifest, server_version)
            .map(|base| {
                format!(
                    "choose a target at or after {}, the watermark of {}, the first base backup \
                     taken by version {server_version}",
                    format_ts_rfc3339(base.watermark_ts),
                    base.key
                )
            })
            .unwrap_or_else(|| {
                format!(
                    "take an online backup with version {server_version}: the archive holds no \
                     base backup of it yet"
                )
            })
    };
    // The version that wrote every base and segment a replay from `base` up to the target
    // needs, when there is one.
    let single_version = |base: &PitrBaseBackup| {
        let version = &base.server_version;
        manifest
            .segments_between(base.watermark_ts, resolved.ts)
            .iter()
            .all(|segment| &segment.server_version == version)
            .then(|| version.clone())
    };
    let base = match manifest.base_backup_for_version(resolved.ts, server_version) {
        Some(base) => base.clone(),
        None => {
            return Err(PitrError::NotRecoverable(
                match manifest.base_backup_for(resolved.ts) {
                    Some(newest) => format!(
                        "no base backup at or before {} was written by server version \
                         {server_version}: the newest, {}, was written by version {}, which this \
                         version can not restore. {}; {}",
                        format_ts_rfc3339(resolved.ts),
                        newest.key,
                        newest.server_version,
                        match single_version(newest) {
                            Some(version) =>
                                format!("Recover it with a server of version {version}"),
                            None => "No single version can recover this target: the base and the \
                                     segments after it were written by different versions"
                                .to_string(),
                        },
                        own_targets(),
                    ),
                    None => format!(
                        "no base backup at or before {}",
                        format_ts_rfc3339(resolved.ts)
                    ),
                },
            ));
        }
    };
    if let Some(segment) = manifest
        .segments_between(base.watermark_ts, resolved.ts)
        .into_iter()
        .find(|segment| segment.server_version != server_version)
    {
        return Err(PitrError::NotRecoverable(format!(
            "segment {} was written by server version {} and can not be replayed by version \
             {server_version}, which a recovery from base backup {} up to {} needs. Choose a \
             target before {}, or {}",
            segment.segment_id,
            segment.server_version,
            base.key,
            format_ts_rfc3339(resolved.ts),
            format_ts_rfc3339(segment.start_ts),
            own_targets(),
        )));
    }
    if let Some(gap) = manifest.gap_blocking(base.watermark_ts, resolved.ts) {
        let latest = manifest
            .latest_recoverable_ts()
            .map(format_ts_rfc3339)
            .unwrap_or_else(|| "none".to_string());
        return Err(PitrError::NotRecoverable(format!(
            "the archive is missing the transactions from {} to {} ({}); replaying base backup \
             {} up to {} would skip them. Choose a target before the gap (the latest \
             recoverable point is {latest}), or one after a base backup taken after the gap",
            format_ts_rfc3339(gap.from_ts),
            format_ts_rfc3339(gap.until_ts),
            gap.reason,
            base.key,
            format_ts_rfc3339(resolved.ts),
        )));
    }
    if let Some(change) = manifest.identity_change_blocking(&base, resolved.ts) {
        let latest = manifest
            .latest_recoverable_ts()
            .map(format_ts_rfc3339)
            .unwrap_or_else(|| "none".to_string());
        return Err(PitrError::NotRecoverable(format!(
            "the server changed its identity from {} to {} at {} ({}); the state after it \
             does not follow from base backup {} and the history before it. Choose a target \
             before the change (the latest recoverable point is {latest}), or one after a base \
             backup taken after it",
            change.from_server_uuid,
            change.to_server_uuid,
            format_ts_rfc3339(change.at_ts),
            change.reason,
            base.key,
        )));
    }
    let segments = manifest
        .segments_between(base.watermark_ts, resolved.ts)
        .into_iter()
        .cloned()
        .collect();
    Ok(RecoveryPlan {
        target: resolved,
        base,
        segments,
    })
}

/// The oldest base backup of `manifest` written by `server_version` that does not belong to
/// abandoned history.
fn first_base_of_version<'a>(
    manifest: &'a PitrManifest,
    server_version: &str,
) -> Option<&'a PitrBaseBackup> {
    manifest.base_backups.iter().find(|base| {
        base.server_version == server_version && !manifest.is_abandoned(base.watermark_ts)
    })
}

/// Take the lock of the WAL directory `config` archives into, for a command about to
/// replace the database (`recover`, `restore`, `restore-s3`): it fails while a server, or
/// an offline command that archives, runs on that directory, since replacing the database
/// under it, or taking over its journals, would corrupt both. Hold it until the command is
/// done. None without WAL archiving, or when the directory does not exist.
pub(crate) async fn lock_wal_dir(config: &Configuration) -> Result<Option<WalDirLock>, PitrError> {
    let Some(settings) = PitrSettings::from_config(config)? else {
        return Ok(None);
    };
    let dir = settings.local_dir;
    blocking(move || Ok(try_lock_wal_dir(&dir)?)).await
}

/// After a restore or recovery is done with the database (`archive` says whether the
/// history it abandoned was recorded or handed over): record in the WAL directory that it
/// accounts for the database as it is now, so that the next start does not report what
/// the command itself committed (the reindex and the verification boot the database) as
/// history the archive never saw. When the abandoned history was recorded nowhere, the
/// next start reports it as such a gap instead, which is the only record of it left.
pub(crate) async fn note_database_replaced_in_wal(config: &Configuration, archive: RestoreStatus) {
    if archive == RestoreStatus::AbandonedHistoryNotRecorded {
        return;
    }
    let settings = match PitrSettings::from_config(config) {
        Ok(Some(settings)) => settings,
        Ok(None) => return,
        Err(err) => {
            warn!(%err, "Unable to read the WAL archive settings");
            return;
        }
    };
    // The database as the command leaves it, after its reindex and verification.
    let (db_ts_max, server_uuid) =
        match crate::backup::restore::read_database_identity(config).await {
            Ok(identity) => identity,
            Err(err) => {
                warn!(
                    ?err,
                    "Unable to read the replaced database; the next start reports the \
                     transactions of this command as a gap in the archive"
                );
                return;
            }
        };
    let dir = settings.local_dir;
    if let Err(err) =
        blocking(move || Ok(note_database_replaced(&dir, db_ts_max, server_uuid)?)).await
    {
        warn!(
            %err,
            "Unable to record the replaced database in the WAL directory; the next start \
             reports the transactions of this command as a gap in the archive"
        );
    }
}

/// Whether a recovery to `plan` replays `record`: it lies after the base watermark, at or
/// before the target, and not in history a restore or recovery abandoned.
pub fn is_replayed(manifest: &PitrManifest, plan: &RecoveryPlan, record: &WalEntryRecord) -> bool {
    record.ts() > plan.base.watermark_ts
        && record.ts() <= plan.target.ts
        && !manifest.is_abandoned(record.ts())
}

/// The outcome of `recover`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryOutcome {
    pub plan: RecoveryPlan,
    pub records: usize,
    /// The CID timestamp the database represents after recovery: the last record applied,
    /// or the base watermark when no record followed it.
    pub recovered_ts: Duration,
    /// `recovered_ts` as a CID that `--target-cid` accepts.
    pub recovered_cid: String,
    pub dry_run: bool,
    pub apply: Option<WalApplyReport>,
    /// Whether the WAL archive records the history the recovery abandoned. When it does
    /// not, the database was still recovered, and the server records it once it reaches
    /// the archive, when the recovery could hand it over. Complete for a dry run, which
    /// abandons nothing.
    pub archive: RestoreStatus,
}

/// The archive as recovery sees it: the manifest, plus the closed segments of the same
/// server still in the local WAL directory that were never archived (the server stopped
/// before its next synchronisation, or their upload failed).
struct OpenedArchive {
    /// The settings the archive is read with: those of the configuration, or those of the
    /// replication region it is read from.
    settings: PitrSettings,
    /// The settings of the primary archive, when the archive is read from a region.
    primary: Option<PitrSettings>,
    store: PitrStore,
    manifest: PitrManifest,
    /// Whether the manifest is authentic, or why that could not be checked.
    manifest_state: Result<ManifestState, PitrError>,
    /// Ids of the segments that are only in the local WAL directory.
    local_only: BTreeSet<String>,
    /// The compressed content of the segments only the journals in the local WAL
    /// directory hold, by id, when they were read without being closed.
    journaled: BTreeMap<String, Vec<u8>>,
}

/// Open the archive described by `config`, or its copy in the replication region `region`,
/// and load its manifest.
///
/// What the local WAL directory holds and the archive does not is added: segments not
/// archived yet, the segments the journals of a server that stopped uncleanly hold, and
/// the gaps no manifest records yet. Nothing in the WAL directory is changed: the server
/// may still be running, and a recovery that is then refused must leave it as it was. A
/// recovery closes the journals only once it restores, see [`prepare_restore`].
async fn open_archive(
    config: &Configuration,
    region: Option<&str>,
) -> Result<OpenedArchive, PitrError> {
    let configured = PitrSettings::from_config(config)?.ok_or_else(|| {
        PitrError::Config(
            "online_backup.wal_archive is not enabled; it tells the command where the archive is"
                .to_string(),
        )
    })?;
    let (settings, primary) = match region {
        Some(name) => (configured.for_region(name)?, Some(configured)),
        None => (configured, None),
    };
    let store = PitrStore::open(&settings.location).await?;
    let stored = store.load().await?.ok_or_else(|| {
        PitrError::NotRecoverable(format!(
            "no {PITR_MANIFEST_KEY} at {}; nothing has been archived",
            settings.location
        ))
    })?;
    let manifest_state = ManifestAuth::new(&settings).check(&store, &stored).await;
    let mut manifest = stored.manifest;

    // Manual backups handed over as bases that the server did not index yet.
    let handed_over = {
        let local_dir = settings.local_dir.clone();
        blocking(move || Ok(read_handed_over_bases(&local_dir))).await?
    };
    adopt_handed_over_bases(&mut manifest, handed_over, None);

    // Recovery can only start from the base backups the location actually holds: a region
    // prunes its copies on its own, and a base may have been deleted, or lost its sidecar,
    // since it was indexed. When they can not be listed, the index is used as it is and
    // fetching a missing base fails the recovery.
    match settings.bases.list_keys().await {
        Ok(held) => {
            let indexed = manifest.base_backups.len();
            manifest.retain_base_backups(&held);
            if manifest.base_backups.len() != indexed {
                warn!(
                    missing = indexed - manifest.base_backups.len(),
                    bases = %settings.bases,
                    "Base backups indexed by the archive are missing or incomplete and are not \
                     used"
                );
            }
        }
        Err(err) => warn!(
            %err,
            bases = %settings.bases,
            "Unable to list the base backups; using every base the archive indexes"
        ),
    }

    // What an unclean stop left in the journals is part of the history: without it,
    // recovery would stop where the open segment of the stopped server started. Gaps and
    // changes of identity the server noticed and no manifest records yet still bound what
    // can be recovered.
    let (local_events, journaled, local_segments) = {
        let local_dir = settings.local_dir.clone();
        blocking(move || {
            let left = read_left_segments(&local_dir)?;
            let (events, journaled) = (left.events, left.segments);
            Ok((events, journaled, list_segments(&local_dir)?))
        })
        .await?
    };
    fold_local_events(&mut manifest, &local_events, duration_from_epoch_now());

    let mut local_only = BTreeSet::new();
    let mut journaled_data = BTreeMap::new();
    let journaled = journaled
        .into_iter()
        .map(|(segment, data)| (segment, Some(data)));
    for (segment, data) in local_segments
        .into_iter()
        .map(|segment| (segment, None))
        .chain(journaled)
    {
        if !manifest.knows_server(segment.server_uuid) || manifest.has_segment(&segment.segment_id)
        {
            continue;
        }
        local_only.insert(segment.segment_id.clone());
        if let Some(data) = data {
            journaled_data.insert(segment.segment_id.clone(), data);
        }
        manifest.add_segment(segment);
    }

    Ok(OpenedArchive {
        settings,
        primary,
        store,
        manifest,
        manifest_state,
        local_only,
        journaled: journaled_data,
    })
}

/// Add the events a server left in its WAL directory to `manifest`: the restores the
/// archive did not record yet first, since everything else happened after them. A gap
/// whose end is unknown ends at `now`. A change of identity that does not follow from the
/// manifest's is kept as a boundary only.
pub(super) fn fold_local_events(
    manifest: &mut PitrManifest,
    events: &WalPendingEvents,
    now: Duration,
) {
    for restore in &events.restores {
        apply_restore(manifest, restore);
    }
    for gap in &events.gaps {
        manifest.add_gap(manifest_gap(gap, now));
    }
    let changes = PitrManifest {
        server_uuid_changes: events
            .server_uuid_changes
            .iter()
            .map(manifest_uuid_change)
            .collect(),
        ..PitrManifest::new(manifest.server_uuid)
    };
    manifest.merge_markers(&changes);
}

/// What [`apply_restore`] did to a manifest.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum RestoreRecord {
    /// The manifest already recorded the restore, and is unchanged.
    AlreadyRecorded,
    /// The restore was recorded, with the change of identity it brought.
    Applied,
}

/// Record `restore` in `manifest`: what the stopped server left behind, the abandoned
/// history, and the change of identity to the restored database's server uuid. Recording a
/// restore the manifest already records changes nothing.
pub(super) fn apply_restore(manifest: &mut PitrManifest, restore: &WalRestore) -> RestoreRecord {
    let at = format_ts_rfc3339(restore.at);
    if manifest
        .timeline_breaks
        .iter()
        .any(|known| known.after_ts == restore.after_ts && known.at == at)
    {
        return RestoreRecord::AlreadyRecorded;
    }

    // What the stopped server left in the WAL directory and no manifest records yet: the
    // gaps (its unclosed segment included, which ends at the restore, inside the abandoned
    // history) and its changes of identity. They belong to the history before the restore,
    // and the server started on the restored database must not report them as its own.
    fold_local_events(manifest, &restore.abandoned, restore.at);

    // The abandoned history also covers any CID the archive holds, in case the clock of
    // the old server was ahead.
    let until_ts = manifest
        .segments
        .iter()
        .map(|s| s.end_ts)
        .chain(manifest.base_backups.iter().map(|b| b.watermark_ts))
        .fold(restore.until_ts, Duration::max);
    manifest.add_timeline_break(PitrTimelineBreak {
        after_ts: restore.after_ts,
        until_ts,
        at,
        reason: restore.reason.clone(),
    });
    if restore.server_uuid == manifest.server_uuid {
        return RestoreRecord::Applied;
    }
    let change = PitrServerUuidChange {
        from_server_uuid: manifest.server_uuid,
        to_server_uuid: restore.server_uuid,
        at_ts: until_ts + Duration::from_nanos(1),
        reason: restore.reason.clone(),
    };
    // It starts from the manifest's identity, so it always applies.
    if let Err(err) = manifest.apply_server_uuid_change(&change) {
        error!(%err, "Unable to record the change of server uuid of the restore");
        return RestoreRecord::Applied;
    }
    warn!(
        from = %change.from_server_uuid,
        to = %change.to_server_uuid,
        "The database carries another server uuid than the archive; the archive continues \
         under it"
    );
    RestoreRecord::Applied
}

/// `kubidmd database pitr-list`: print the base backups, segments and the recoverable
/// window. Returns false when nothing is recoverable or the archive could not be read.
pub async fn pitr_list_server_core(config: &Configuration, region: Option<&str>) -> bool {
    let OpenedArchive {
        settings,
        manifest,
        manifest_state,
        local_only,
        journaled,
        ..
    } = match open_archive(config, region).await {
        Ok(opened) => opened,
        Err(err) => {
            error!(%err, "Unable to read the PITR archive");
            println!("PITR archive: unavailable ({err})");
            return false;
        }
    };

    match region {
        Some(region) => println!("PITR archive at {} (region {region}):", settings.location),
        None => println!("PITR archive at {}:", settings.location),
    }
    println!("  Server:       {}", manifest.server_uuid);
    println!("  Base backups: {}", settings.bases);
    if !manifest.updated_at.is_empty() {
        println!("  Updated:      {}", manifest.updated_at);
    }
    match manifest_state {
        Ok(ManifestState::Authentic) if settings.encryption.enabled => {
            println!("  Manifest:     authenticated with the backup key")
        }
        Ok(ManifestState::Authentic) => {}
        Ok(ManifestState::NoSeal) => println!("  Manifest:     NOT authenticated: it has no seal"),
        Ok(ManifestState::Rejected(err)) | Err(err) => {
            println!("  Manifest:     NOT authenticated: {err}")
        }
    }

    println!();
    if manifest.base_backups.is_empty() {
        println!("Base backups: (none)");
    } else {
        let key_width = manifest
            .base_backups
            .iter()
            .map(|b| b.key.len())
            .max()
            .unwrap_or(0)
            .max("KEY".len());
        println!("Base backups:");
        println!(
            "  {:<key_width$}  {:<35}  {:<35}  VERSION",
            "KEY", "TAKEN", "WATERMARK"
        );
        for base in &manifest.base_backups {
            println!(
                "  {:<key_width$}  {:<35}  {:<35}  {}{}{}",
                base.key,
                base.timestamp,
                format_ts_rfc3339(base.watermark_ts),
                base.server_version,
                match (is_encrypted_backup_name(&base.key), &base.checksum_sha256) {
                    (true, Some(_)) => "  (encrypted)",
                    (true, None) => "  (encrypted, no checksum)",
                    (false, _) => "",
                },
                if base.server_version != env!("KUBIDM_PKG_SERIES") {
                    "  (another version, not restorable by this one)"
                } else {
                    ""
                }
            );
        }
    }

    println!();
    if manifest.segments.is_empty() {
        println!("WAL segments: (none)");
    } else {
        let key_width = manifest
            .segments
            .iter()
            .map(|s| s.segment_id.len())
            .max()
            .unwrap_or(0)
            .max("SEGMENT".len());
        println!("WAL segments:");
        println!(
            "  {:<key_width$}  {:<35}  {:<35}  {:>8}  {:>12}",
            "SEGMENT", "FROM", "TO", "RECORDS", "SIZE_BYTES"
        );
        for segment in &manifest.segments {
            let note = if journaled.contains_key(&segment.segment_id) {
                "  (in the journal of a stopped server, not archived yet)".to_string()
            } else if local_only.contains(&segment.segment_id) {
                "  (local, not archived yet)".to_string()
            } else if let Some(key) = &segment.encryption_key {
                format!("  (encrypted, key '{key}')")
            } else {
                String::new()
            };
            println!(
                "  {:<key_width$}  {:<35}  {:<35}  {:>8}  {:>12}{note}",
                segment.segment_id,
                format_ts_rfc3339(segment.start_ts),
                format_ts_rfc3339(segment.end_ts),
                segment.entry_count,
                segment.size_bytes,
            );
        }
    }

    if !manifest.gaps.is_empty() {
        println!();
        println!("Gaps (recovery can not replay across them):");
        for gap in &manifest.gaps {
            println!(
                "  {} to {} ({})",
                format_ts_rfc3339(gap.from_ts),
                format_ts_rfc3339(gap.until_ts),
                gap.reason
            );
        }
    }

    if !manifest.timeline_breaks.is_empty() {
        println!();
        println!("Abandoned history (never replayed):");
        for timeline_break in &manifest.timeline_breaks {
            println!(
                "  after {} up to {} ({} at {})",
                format_ts_rfc3339(timeline_break.after_ts),
                format_ts_rfc3339(timeline_break.until_ts),
                timeline_break.reason,
                timeline_break.at
            );
        }
    }

    println!();
    match manifest.recoverable_window() {
        Some((earliest, latest)) => {
            println!(
                "Recoverable window: {} to {}",
                format_ts_rfc3339(earliest),
                format_ts_rfc3339(latest)
            );
            println!(
                "  As --target-cid: {} to {}",
                target_cid(&manifest, earliest),
                target_cid(&manifest, latest)
            );
            let series = env!("KUBIDM_PKG_SERIES");
            if let Some(other) = manifest
                .base_backups
                .iter()
                .find(|base| base.server_version != series)
            {
                match first_base_of_version(&manifest, series) {
                    Some(own) => println!(
                        "  This server (version {series}) only restores the base backups and \
                         replays the segments of its own version: it recovers targets at or \
                         after {}. An earlier target needs a server of the version that wrote \
                         the base backup and the segments up to it (such as {})",
                        format_ts_rfc3339(own.watermark_ts.max(earliest)),
                        other.server_version
                    ),
                    None => println!(
                        "  This server (version {series}) only restores the base backups and \
                         replays the segments of its own version, and the archive holds no base \
                         backup of it yet: take an online backup with this version. Earlier \
                         targets need a server of the version that wrote the base backup and \
                         the segments up to them (such as {})",
                        other.server_version
                    ),
                }
            }
            true
        }
        None => {
            println!("Recoverable window: none (no base backup has been indexed)");
            false
        }
    }
}

/// The records a recovery replays, reduced while the segments are read, one at a time:
/// replay overwrites every entry with its latest state by uuid, so only that state is
/// kept, and memory follows the number of entries changed rather than the size of the
/// archive.
#[derive(Debug, Default)]
struct ReplaySet {
    latest: BTreeMap<Uuid, WalEntryRecord>,
    /// The records in the replay range, before the reduction.
    total: usize,
    /// The records of the segments read that are outside the replay range.
    skipped: usize,
    /// The CID timestamp of the last of them.
    last_ts: Option<Duration>,
}

impl ReplaySet {
    fn add(&mut self, record: WalEntryRecord) -> Result<(), PitrError> {
        if record.operation == WalOperationRecord::Truncate {
            return Err(PitrError::NotRecoverable(format!(
                "the archive holds a replication refresh at {} in the range to replay; the \
                 refresh also replaced the identity of the database, which the archive does not \
                 hold. Recover from a base backup taken after it.",
                format_ts_rfc3339(record.ts())
            )));
        }
        self.total += 1;
        self.last_ts = self.last_ts.max(Some(record.ts()));
        let key = |record: &WalEntryRecord| (record.cid_ts, record.entry_id);
        let merged = match self.latest.remove(&record.entry_uuid) {
            None => record,
            Some(known) if key(&known) <= key(&record) => Self::merge(known, record),
            Some(known) => Self::merge(record, known),
        };
        self.latest.insert(merged.entry_uuid, merged);
        Ok(())
    }

    /// The state `older` then `newer` leave an entry in. An entry created after the base
    /// backup stays a create when it is changed again.
    fn merge(older: WalEntryRecord, newer: WalEntryRecord) -> WalEntryRecord {
        match (older.operation, newer.operation) {
            (
                WalOperationRecord::Create { .. },
                WalOperationRecord::Modify { entry_data }
                | WalOperationRecord::Create { entry_data },
            ) => WalEntryRecord {
                operation: WalOperationRecord::Create { entry_data },
                ..newer
            },
            (_, operation) => WalEntryRecord { operation, ..newer },
        }
    }

    /// The `Records` and `Entries` lines of the recovery plan.
    fn summary(&self) -> String {
        format!(
            "  Records:      {} to replay, {} skipped (in the base backup already, after the \
             target, or abandoned)\n  \
             Entries:      {} to write or remove (the last state those records give each one)",
            self.total,
            self.skipped,
            self.latest.len()
        )
    }

    /// The records to apply, in CID order.
    fn into_records(self) -> Vec<WalEntryRecord> {
        let mut records: Vec<WalEntryRecord> = self.latest.into_values().collect();
        records.sort_by_key(|record| (record.cid_ts, record.entry_id));
        records
    }
}

/// Fetch and parse the segments of `plan`, one at a time, and collect the records to
/// replay. With encryption enabled, a plain segment is refused unless `allow_unencrypted`
/// is set.
async fn load_records(
    opened: &OpenedArchive,
    plan: &RecoveryPlan,
    allow_unencrypted: bool,
) -> Result<ReplaySet, PitrError> {
    let mut records = ReplaySet::default();
    let mut keys = SegmentKeys::new(&opened.settings.encryption, allow_unencrypted);
    for segment in &plan.segments {
        if segment.server_version != env!("KUBIDM_PKG_SERIES") {
            return Err(PitrError::NotRecoverable(format!(
                "segment {} was written by server version {} and can not be replayed by version {}",
                segment.segment_id,
                segment.server_version,
                env!("KUBIDM_PKG_SERIES")
            )));
        }
        let data = match opened.journaled.get(&segment.segment_id) {
            Some(data) => data.clone(),
            None => {
                opened
                    .store
                    .fetch_segment(
                        &opened.settings.local_dir,
                        segment,
                        opened.local_only.contains(&segment.segment_id),
                        &mut keys,
                    )
                    .await?
            }
        };
        let compression = segment.compression;
        let file = blocking(move || Ok(parse_segment(&data, compression)?)).await?;
        if !opened.manifest.knows_server(file.server_uuid) {
            return Err(PitrError::NotRecoverable(format!(
                "segment {} belongs to server {}, the archive belongs to {}",
                segment.segment_id, file.server_uuid, opened.manifest.server_uuid
            )));
        }
        for record in file.entries {
            if is_replayed(&opened.manifest, plan, &record) {
                records.add(record)?;
            } else {
                records.skipped += 1;
            }
        }
    }
    Ok(records)
}

/// The key identifier in the header of the base backup at `path`, None when the base is
/// not encrypted or not there (fetching it reports that). Only the header is read.
async fn base_key_identifier(path: &Path) -> Result<Option<String>, PitrError> {
    let path = path.to_path_buf();
    blocking(move || {
        use std::io::Read;
        let file = match std::fs::File::open(&path) {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        // The magic and the header length come before the header.
        let mut head = Vec::new();
        file.take(MAX_HEADER_LEN as u64 + 64)
            .read_to_end(&mut head)?;
        if !is_encrypted_artifact(&head) {
            return Ok(None);
        }
        let (header, _) = read_encryption_header(&head).map_err(|err| {
            PitrError::Encryption(format!(
                "base backup {} has no valid encryption header: {err}",
                path.display()
            ))
        })?;
        Ok(Some(header.key_identifier))
    })
    .await
}

/// Refuse a plan that needs a key which is not configured, before anything is changed. A key
/// changed after the base backup was taken leaves segments sealed with the new key on top of
/// a base or segments sealed with the old one, and recovery needs every one of them, from
/// `[online_backup.encryption]` and its `previous_keys`. `base_key` is the key of the base
/// backup when it is known and encrypted.
///
/// Only what the identifiers tell is checked: a configured key without one may be any key,
/// so it stands for one unknown identifier. Whether the keys really fit shows when the
/// segments are decrypted, which changes nothing either.
fn refuse_missing_keys(
    plan: &RecoveryPlan,
    base_key: Option<&str>,
    encryption: &BackupEncryptionConfig,
) -> Result<(), PitrError> {
    let base = base_key.map(|key| (key, format!("base backup {}", plan.base.key)));
    let sealed: Vec<(&str, String)> = base
        .into_iter()
        .chain(plan.segments.iter().filter_map(|segment| {
            segment.encryption_key.as_deref().map(|key| {
                (
                    key,
                    format!(
                        "segment {} (from {})",
                        segment.segment_id,
                        format_ts_rfc3339(segment.start_ts)
                    ),
                )
            })
        }))
        .collect();
    let Some((first_key, first)) = sealed.first() else {
        return Ok(());
    };
    // With a single key, decrypting says more than the identifiers do.
    let Some((other_key, other)) = sealed.iter().find(|(key, _)| key != first_key) else {
        return Ok(());
    };

    let configured: Vec<Option<&str>> = std::iter::once(encryption.key_identifier.as_deref())
        .chain(
            encryption
                .previous_keys
                .iter()
                .map(|key| key.key_identifier.as_deref()),
        )
        .collect();
    let unnamed: BTreeSet<&str> = sealed
        .iter()
        .map(|(key, _)| *key)
        .filter(|key| !configured.contains(&Some(*key)))
        .collect();
    let without_identifier = configured.iter().filter(|id| id.is_none()).count();
    if unnamed.len() <= without_identifier {
        return Ok(());
    }

    let rotated_at = plan
        .segments
        .iter()
        .find(|segment| segment.encryption_key.as_deref() == Some(*other_key))
        .map(|segment| format_ts_rfc3339(segment.start_ts))
        .unwrap_or_else(|| "the rotation".to_string());
    let unnamed: Vec<String> = unnamed.iter().map(|key| format!("'{key}'")).collect();
    Err(PitrError::Encryption(format!(
        "recovering to {} needs more than one encryption key: {first} is sealed with key \
         '{first_key}' and {other} with key '{other_key}', because the key was changed after \
         base backup {} was taken. Not all of them are configured: no configured \
         key_identifier is {}, and {without_identifier} of the configured keys have no \
         key_identifier. Add each missing key to [[online_backup.encryption.previous_keys]]. \
         Without them, recover with key '{first_key}' to a target before {rotated_at}, or with \
         key '{other_key}' to a target at or after the watermark of a base backup taken with it",
        format_ts_rfc3339(plan.target.ts),
        plan.base.key,
        unnamed.join(" or "),
    )))
}

fn print_plan(
    opened: &OpenedArchive,
    plan: &RecoveryPlan,
    replay: &ReplaySet,
    recovered_ts: Duration,
) {
    eprintln!("Recovery plan:");
    eprintln!("  Archive:      {}", opened.settings.location);
    eprintln!("  Target:       {}", format_ts_rfc3339(plan.target.ts));
    if plan.target.clamped_to_latest {
        eprintln!(
            "                (after the last archived record; the result is the latest recoverable state)"
        );
    }
    if opened.manifest.is_abandoned(plan.target.ts) {
        eprintln!(
            "                (inside history an earlier restore or recovery abandoned; the result is the state it restored)"
        );
    }
    eprintln!(
        "  Base backup:  {} at {} (watermark {})",
        plan.base.key,
        opened.settings.bases,
        format_ts_rfc3339(plan.base.watermark_ts)
    );
    if plan.segments.is_empty() {
        eprintln!("  Segments:     none (the base backup already represents the target)");
    } else {
        eprintln!("  Segments:     {}", plan.segments.len());
        for segment in &plan.segments {
            eprintln!(
                "    {} ({} to {}, {} records){}",
                segment.segment_id,
                format_ts_rfc3339(segment.start_ts),
                format_ts_rfc3339(segment.end_ts),
                segment.entry_count,
                if opened.journaled.contains_key(&segment.segment_id) {
                    ", in a journal"
                } else if opened.local_only.contains(&segment.segment_id) {
                    ", local"
                } else if segment.encryption_key.is_some() {
                    ", encrypted"
                } else {
                    ""
                }
            );
        }
    }
    eprintln!("{}", replay.summary());
    eprintln!("  Result:       {}", format_ts_rfc3339(recovered_ts));
    eprintln!(
        "  Result CID:   {} (for --target-cid)",
        target_cid(&opened.manifest, recovered_ts)
    );
}

/// Whether the recovery may refuse `base` for having no checksum, see
/// [`BackupOpenError::PreviousKeyWithoutChecksum`]. Only decrypting it tells which key opens it.
fn may_need_previous_key_base(base: &PitrBaseBackup, encryption: &BackupEncryptionConfig) -> bool {
    encryption.enabled
        && !encryption.previous_keys.is_empty()
        && base.checksum_sha256.is_none()
        && is_encrypted_backup_name(&base.key)
}

/// `ts` as a CID that `--target-cid` accepts (`<nanoseconds>-<server uuid>`), on the
/// server the archive belongs to.
pub fn target_cid(manifest: &PitrManifest, ts: Duration) -> String {
    format!("{}-{}", ts.as_nanos(), manifest.server_uuid)
}

/// `kubidmd database recover`: recover the database described by `config` to `target`.
///
/// Offline only, like `restore`. The newest base backup at or before the target is
/// restored into the configured database and the WAL records between its watermark and
/// the target are applied in the same database transaction, so a failure leaves the
/// database untouched. The database is then reindexed, booted and verified exactly as
/// `verify-backup --level full` does, and the history after the recovered point is
/// recorded as abandoned in the manifest. `dry_run` prints the plan and changes nothing.
///
/// With encryption enabled, what the current key does not vouch for is refused unless `allow`
/// says otherwise, see [`RecoveryAllow`].
pub async fn pitr_recover_server_core(
    config: &Configuration,
    target: &RecoveryTargetSpec,
    dry_run: bool,
    region: Option<&str>,
    allow: RecoveryAllow,
) -> Result<RecoveryOutcome, PitrError> {
    // A recovery replaces the database and takes over the journals of the WAL directory: it
    // never runs next to a server archiving into it, and nothing archives into it while it
    // reads the archive. A dry run changes nothing and does not need the lock.
    let _wal_lock = if dry_run {
        None
    } else {
        lock_wal_dir(config).await?
    };

    // Planning changes nothing: a dry run may run next to the server, and a recovery that
    // is refused leaves the WAL directory as it was.
    let mut opened = open_archive(config, region).await?;
    let manifest_state =
        std::mem::replace(&mut opened.manifest_state, Ok(ManifestState::Authentic))?;
    let trust_manifest = accept_manifest(manifest_state, allow.unencrypted)?;
    let plan = plan_recovery(&opened.manifest, target)?;

    if plan.base.server_version != env!("KUBIDM_PKG_SERIES") {
        return Err(PitrError::NotRecoverable(format!(
            "base backup {} was written by server version {} and can not be restored by version {}",
            plan.base.key,
            plan.base.server_version,
            env!("KUBIDM_PKG_SERIES")
        )));
    }

    // A base that is not the one the manifest lists is refused, whatever key it has. Restoring
    // it checks the bytes that are read then; this tells it before any other work, and a dry
    // run too.
    if let BaseLocation::Local(dir) = &opened.settings.bases {
        check_local_base(&dir.join(&plan.base.key), &plan.base).await?;
    }

    // Before any segment is read: after a key rotation, the plan may need a key that is not
    // configured. A local base is checked here, so that a dry run reports it too; an S3 base
    // once it is downloaded.
    let local_base_key = match &opened.settings.bases {
        BaseLocation::Local(dir) => base_key_identifier(&dir.join(&plan.base.key)).await?,
        BaseLocation::S3(_) => None,
    };
    refuse_missing_keys(
        &plan,
        local_base_key.as_deref(),
        &opened.settings.encryption,
    )?;

    // Reading segments changes nothing, so the dry run can report the exact record count.
    let replay = load_records(&opened, &plan, allow.unencrypted).await?;
    let record_count = replay.total;
    let recovered_ts = replay.last_ts.unwrap_or(plan.base.watermark_ts);
    let recovered_cid = target_cid(&opened.manifest, recovered_ts);
    print_plan(&opened, &plan, &replay, recovered_ts);
    if !allow.previous_key_base
        && may_need_previous_key_base(&plan.base, &opened.settings.encryption)
    {
        eprintln!(
            "  Note:         the manifest has no checksum of the base backup. If only a previous \
             key opens it, the recovery refuses it without --allow-previous-key-base"
        );
    }

    if dry_run {
        eprintln!("Dry run: no changes were made.");
        return Ok(RecoveryOutcome {
            plan,
            records: record_count,
            recovered_ts,
            recovered_cid,
            dry_run: true,
            apply: None,
            archive: RestoreStatus::Complete,
        });
    }

    let db_path = config
        .db_path
        .as_ref()
        .map(|path| path.display().to_string())
        .unwrap_or_else(|| "(in memory)".to_string());

    let base = opened.settings.bases.fetch(&plan.base).await?;
    if matches!(opened.settings.bases, BaseLocation::S3(_)) {
        refuse_missing_keys(
            &plan,
            base_key_identifier(base.path()).await?.as_deref(),
            &opened.settings.encryption,
        )?;
    }

    let entry_count = replay.latest.len();
    info!(
        "Restoring base backup {} and replaying {record_count} WAL records of {entry_count} \
         entries into {db_path}",
        plan.base.key
    );
    let committed = crate::backup::restore::restore_and_replay_commit(
        config,
        base.path(),
        Some(ListedBase {
            base: &plan.base,
            allow_previous_key: allow.previous_key_base,
        }),
        replay.into_records(),
        allow.unencrypted,
    )
    .await
    .map_err(|err| {
        error!(
            ?err,
            "Recovery failed; the database at {db_path} was not changed"
        );
        base_restore_error(&plan.base.key, err)
    })?;
    drop(base);
    let apply = committed.outcome.apply.clone();
    if let Some(report) = &apply {
        info!(
            applied = report.applied,
            created = report.created,
            modified = report.modified,
            deleted = report.deleted,
            "Entries written or removed from the WAL records"
        );
    }

    // The database holds the recovered state from here on: the history after it is
    // abandoned whether or not the steps that follow succeed, so it is recorded first.
    let restored = RestoredDatabase {
        after_ts: recovered_ts,
        server_uuid: committed.outcome.server_uuid,
        reason: "recover",
        now: committed.outcome.committed_at,
    };
    let archive = match record_abandoned_history(&opened, &restored, trust_manifest).await {
        Ok(AbandonedHistory::Recorded | AbandonedHistory::NotConfigured) => RestoreStatus::Complete,
        Ok(AbandonedHistory::Deferred(err)) => {
            warn!(
                %err,
                "The database at {db_path} WAS recovered, but the WAL archive could not be \
                 updated; do not recover it again. The server records the abandoned history in \
                 the archive at its first synchronisation that reaches it."
            );
            RestoreStatus::WalArchiveNotUpdated
        }
        Err(err) => {
            error!(
                %err,
                "The database at {db_path} WAS recovered, but the abandoned history could not \
                 be recorded in the WAL archive nor handed to the server; do not recover it \
                 again. A later recovery past this point could replay it: take a new online \
                 backup right after starting the server, and recover only to points after it."
            );
            RestoreStatus::AbandonedHistoryNotRecorded
        }
    };

    finish_recovery(config, committed, &db_path, recovered_ts).await?;
    note_database_replaced_in_wal(config, archive).await;

    eprintln!(
        "Recovered {db_path} to {} ({} records of {} entries replayed on {})",
        format_ts_rfc3339(recovered_ts),
        record_count,
        entry_count,
        plan.base.key
    );

    Ok(RecoveryOutcome {
        plan,
        records: record_count,
        recovered_ts,
        recovered_cid,
        dry_run: false,
        apply,
        archive,
    })
}

/// Whether a recovery may use a manifest in this state. One that is not authentic is
/// refused unless `allow_unencrypted` is set, like a plain segment. Returns whether it is
/// used only because of that.
fn accept_manifest(state: ManifestState, allow_unencrypted: bool) -> Result<bool, PitrError> {
    let err = match state {
        ManifestState::Authentic => return Ok(false),
        ManifestState::NoSeal => PitrError::NotRecoverable(format!(
            "{PITR_MANIFEST_KEY} is not sealed with the backup key although backup encryption \
             is enabled. That is expected when the server that wrote it did not encrypt its \
             backups, or did not seal the manifest yet (before 1.13.0-rc.2). If that is so and \
             you trust the archive, run the recovery again with --allow-unencrypted"
        )),
        ManifestState::Rejected(err) => err,
    };
    if allow_unencrypted {
        warn!(%err, "The PITR manifest is not authenticated; it is used because of --allow-unencrypted");
        return Ok(true);
    }
    error!(
        "The PITR manifest is not authenticated, so what it lists may have been changed. Use \
         the key it was sealed with, the last version of the manifest the server wrote, or a \
         region. The seal is only checked with the current key of [online_backup.encryption], \
         never with previous_keys: if the server changed the archive last before the key was \
         changed, configure the key of that time as the current one for this recovery, and the \
         other keys as previous_keys. Never do that with a key that may have leaked, unless you \
         know that nobody changed the archive: whoever has the key can seal another manifest. \
         --allow-unencrypted uses the manifest as it is, without any check of the seal"
    );
    Err(err)
}

/// Refuse a local base backup whose content is not what the manifest lists. Fetching it
/// reports one that is not there.
async fn check_local_base(path: &Path, base: &PitrBaseBackup) -> Result<(), PitrError> {
    let path = path.to_path_buf();
    let listed = base.clone();
    let checked = blocking(move || Ok(check_listed_base(&path, &listed))).await?;
    match checked {
        Err(BackupOpenError::Io { source, .. })
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            Ok(())
        }
        checked => checked.map_err(|err| base_restore_error(&base.key, RestoreError::Open(err))),
    }
}

/// Why the base backup `key` could not be restored: a base that the configured key does not
/// open is an encryption error, like a segment is, and not a problem of the database.
fn base_restore_error(key: &str, err: RestoreError) -> PitrError {
    match err {
        RestoreError::Operation(err) => PitrError::Operation(err),
        RestoreError::Open(BackupOpenError::Io { path, source }) => {
            PitrError::Io(std::io::Error::new(
                source.kind(),
                format!("base backup {key} at {path}: {source}"),
            ))
        }
        RestoreError::Open(
            err @ (BackupOpenError::EncryptedWithoutKey { .. }
            | BackupOpenError::KeyUnavailable { .. }
            | BackupOpenError::Decrypt(_)),
        ) => PitrError::Encryption(format!("base backup {key}: {err}")),
        RestoreError::Open(err @ BackupOpenError::NotEncrypted) => {
            PitrError::NotRecoverable(format!(
                "base backup {key}: {err}. If you trust where it comes from, run the command \
                 again with --allow-unencrypted"
            ))
        }
        RestoreError::Open(err @ BackupOpenError::PlainUnderEncryptedName { .. }) => {
            PitrError::NotRecoverable(format!("base backup {key}: {err}"))
        }
        RestoreError::Open(err @ BackupOpenError::ChecksumMismatch { .. }) => {
            PitrError::NotRecoverable(format!(
                "base backup {key}: {err}. Use another copy of it (--region), or an earlier \
                 base backup with an earlier target"
            ))
        }
        RestoreError::Open(err @ BackupOpenError::PreviousKeyWithoutChecksum { .. }) => {
            PitrError::NotRecoverable(format!(
                "base backup {key}: {err}. If you know that nobody did, run the command again \
                 with --allow-previous-key-base"
            ))
        }
    }
}

/// The steps of a recovery after its commit: reindex, boot and verify the database
/// recovered to `recovered_ts` at `db_path`.
async fn finish_recovery(
    config: &Configuration,
    committed: crate::backup::restore::CommittedRestore,
    db_path: &str,
    recovered_ts: Duration,
) -> Result<(), PitrError> {
    let recovered_ts = format_ts_rfc3339(recovered_ts);
    committed.reindex(config).await.inspect_err(|err| {
        error!(
            ?err,
            "RECOVERY INCOMPLETE: the database at {db_path} WAS recovered to {recovered_ts}, but \
             reindexing it failed; run `kubidmd database reindex` before starting the server."
        );
    })?;
    info!("Verifying the recovered database ...");
    let consistency_errors = crate::backup::restore::verify_booted_database_on_thread(config)
        .await
        .inspect_err(|err| {
            error!(
                ?err,
                "RECOVERY INCOMPLETE: the database at {db_path} WAS recovered to \
                 {recovered_ts}, but it could not be verified. Do not start the server on it; \
                 recover to another point or restore a backup."
            );
        })?;
    if consistency_errors.is_empty() {
        return Ok(());
    }
    for err in &consistency_errors {
        error!(?err, "Recovered database consistency error");
    }
    error!(
        "RECOVERY INCOMPLETE: the database at {db_path} WAS recovered to {recovered_ts}, but it \
         failed its verification. Do not start the server on it; recover to another point or \
         restore a backup."
    );
    Err(PitrError::Operation(OperationError::ConsistencyError(
        consistency_errors,
    )))
}

/// Record the history a recovery abandoned in the archive the recovered server archives
/// into and, when the recovery read a replication region, in that region too.
///
/// With `trust_manifest` the manifest that was read is sealed again although it is not
/// authentic, because the operator allowed it. That says nothing about the primary's when
/// a region was read.
async fn record_abandoned_history(
    opened: &OpenedArchive,
    restored: &RestoredDatabase<'_>,
    trust_manifest: bool,
) -> Result<AbandonedHistory, PitrError> {
    let archive = opened.primary.as_ref().unwrap_or(&opened.settings);
    let restore = prepare_restore(&archive.local_dir, restored).await?;
    let auth = ManifestAuth::new(archive);

    // The region the recovery read from. The server mirrors the primary's record to it at
    // its first synchronisation as well; recording it here keeps the region right while
    // the primary is unreachable.
    if opened.primary.is_some() {
        if let Err(err) =
            record_restore(&auth, &opened.settings.location, &restore, trust_manifest).await
        {
            warn!(
                %err,
                region = %opened.settings.location,
                "The abandoned history could not be recorded in the region; the server \
                 mirrors it there once it reaches it"
            );
        }
    }

    let recorded = record_restore(
        &auth,
        &archive.location,
        &restore,
        trust_manifest && opened.primary.is_none(),
    )
    .await;
    settle_restore(&archive.local_dir, restore, recorded).await
}

/// What a restore or recovery did to the database, for the archive.
pub(super) struct RestoredDatabase<'a> {
    /// The CID timestamp the database was restored or recovered to.
    pub after_ts: Duration,
    /// The server uuid the database carries now.
    pub server_uuid: Uuid,
    /// The command, for display.
    pub reason: &'a str,
    /// When the restored content was committed, which ends the abandoned history.
    pub now: Duration,
}

/// Where the history a restore or recovery abandoned was recorded.
#[derive(Debug)]
pub enum AbandonedHistory {
    /// In the archive.
    Recorded,
    /// Nowhere: WAL archiving is not configured.
    NotConfigured,
    /// The archive could not be updated, for the reason given. The restore was handed to
    /// the server through its WAL directory instead: its first synchronisation that
    /// reaches the archive records it, before archiving anything else.
    Deferred(PitrError),
}

/// The restore described by `restored`, with what the stopped server left in `local_dir`:
/// the events no manifest records yet, and the end of its last unarchived segment.
///
/// A segment whose sidecar can not be read does not stop the restore from being recorded:
/// the abandoned history already reaches to the time of the restore, past anything the
/// stopped server wrote, and the server's next synchronisation rebuilds the sidecar or
/// sets the segment aside.
async fn prepare_restore(
    local_dir: &Path,
    restored: &RestoredDatabase<'_>,
) -> Result<WalRestore, PitrError> {
    let local_dir = local_dir.to_path_buf();
    // The segments the journals of the stopped server hold belong to the history before
    // the restore: they are closed first, so that the restore accounts for them and the
    // next start does not take them for history of the restored database.
    let (abandoned, scan) = blocking(move || {
        close_left_segments_offline(&local_dir)?;
        Ok((read_local_events(&local_dir), scan_segments(&local_dir)?))
    })
    .await?;
    if !scan.unreadable.is_empty() {
        warn!(
            segments = %scan.unreadable.join(", "),
            "The sidecars of these WAL segments are not readable; the restore abandons \
             them with the rest of the history, and the server rebuilds the sidecars or sets \
             the segments aside"
        );
    }
    let local_segments = scan.segments;
    // The identity the history in the WAL directory starts with: the one before the first
    // restore or change of identity it records, or else the one of its oldest segment.
    let local_server_uuid = local_segments.first().map(|oldest| {
        abandoned
            .restores
            .first()
            .and_then(|restore| restore.local_server_uuid)
            .or_else(|| {
                abandoned
                    .server_uuid_changes
                    .first()
                    .map(|change| change.from)
            })
            .unwrap_or(oldest.server_uuid)
    });
    Ok(WalRestore {
        after_ts: restored.after_ts,
        until_ts: local_segments
            .iter()
            .map(|s| s.end_ts)
            .fold(restored.now, Duration::max),
        server_uuid: restored.server_uuid,
        local_server_uuid,
        at: restored.now,
        reason: restored.reason.to_string(),
        abandoned,
    })
}

/// Record `restore` in the archive at `location`. An archive with no manifest yet archived
/// no history, but the stopped server may have left some in its WAL directory: the
/// archive then starts with the restore, under the identity of that history, so that it
/// is archived as abandoned. When it left none, nothing is recorded.
async fn record_restore(
    auth: &ManifestAuth,
    location: &PitrLocation,
    restore: &WalRestore,
    trust_manifest: bool,
) -> Result<(), PitrError> {
    let store = PitrStore::open(location).await?;
    let (mut manifest, unsealed) = match auth.load(&store, trust_manifest).await? {
        Some(loaded) => loaded,
        None => match restore.local_server_uuid {
            Some(server_uuid) => (PitrManifest::new(server_uuid), true),
            None => return Ok(()),
        },
    };
    if apply_restore(&mut manifest, restore) == RestoreRecord::AlreadyRecorded && !unsealed {
        return Ok(());
    }
    auth.save(&store, &mut manifest, restore.at).await?;
    info!(
        after = %format_ts_rfc3339(restore.after_ts),
        archive = %location,
        "Abandoned history recorded in the PITR archive"
    );
    Ok(())
}

/// After `restore` was `recorded` in the archive the server archives into (or not):
/// forget the events of the stopped server it took over, or hand it to the server's first
/// synchronisation through `local_dir`. Fails only when neither worked.
async fn settle_restore(
    local_dir: &Path,
    restore: WalRestore,
    recorded: Result<(), PitrError>,
) -> Result<AbandonedHistory, PitrError> {
    let local_dir = local_dir.to_path_buf();
    match recorded {
        Ok(()) => {
            if !restore.abandoned.is_empty() {
                blocking(move || Ok(clear_local_events(&local_dir)?)).await?;
            }
            Ok(AbandonedHistory::Recorded)
        }
        Err(err) => match blocking(move || Ok(defer_restore(&local_dir, restore)?)).await {
            Ok(()) => Ok(AbandonedHistory::Deferred(err)),
            Err(defer_err) => {
                error!(
                    %defer_err,
                    "Unable to hand the abandoned history to the server through its WAL \
                     directory"
                );
                Err(err)
            }
        },
    }
}

/// Record in the archive at `settings` that the database was restored or recovered to
/// `restored.after_ts`, so that everything archived after that point up to now is never
/// replayed again. When the database now carries another server uuid than the archive (a
/// backup taken before a replication refresh, or one of another server), the archive
/// continues under that identity from the end of the abandoned history on, and the change
/// is a boundary no base backup of another identity replays across.
///
/// When the archive can not be updated, the restore is handed to the server instead, see
/// [`AbandonedHistory::Deferred`]. Fails only when that did not work either.
pub(super) async fn record_timeline_break(
    settings: &PitrSettings,
    restored: &RestoredDatabase<'_>,
) -> Result<AbandonedHistory, PitrError> {
    let restore = prepare_restore(&settings.local_dir, restored).await?;
    let auth = ManifestAuth::new(settings);
    let recorded = record_restore(&auth, &settings.location, &restore, false).await;
    settle_restore(&settings.local_dir, restore, recorded).await
}

/// After `kubidmd database restore` or `restore-s3`: when WAL archiving is configured,
/// record that the history after the watermark of the restored backup was abandoned.
/// Without WAL archiving this does nothing.
pub(crate) async fn note_restore(
    config: &Configuration,
    outcome: &RestoreOutcome,
) -> Result<AbandonedHistory, PitrError> {
    let Some(settings) = PitrSettings::from_config(config)? else {
        return Ok(AbandonedHistory::NotConfigured);
    };
    let restored = RestoredDatabase {
        after_ts: outcome.watermark,
        server_uuid: outcome.server_uuid,
        reason: "restore",
        now: outcome.committed_at,
    };
    record_timeline_break(&settings, &restored).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::{Arc, Mutex};

    use kubidm_proto::backup::{PreviousBackupKey, WalArchiveConfig};
    use kubidmd_lib::be::SharedWalArchiver;
    use kubidmd_lib::repl::cid::Cid;
    use kubidmd_lib::repl::wal::{WalArchiver, WalOperationRecord};
    use uuid::Uuid;

    use super::super::test_util::*;
    use super::super::{BaseLocation, PitrArchive, PitrLocation};
    use crate::backup::{is_encrypted_artifact, read_encryption_header};

    /// A plan that needs a key which is not configured, because the key was rotated after the
    /// base backup, is refused naming the keys. A single key, plain data next to it, and a
    /// plan whose keys are all configured are not.
    #[test]
    fn test_plans_needing_a_key_that_is_not_configured_are_refused() {
        let keys = |current: Option<&str>, previous: &[Option<&str>]| BackupEncryptionConfig {
            enabled: true,
            key_identifier: current.map(str::to_string),
            previous_keys: previous
                .iter()
                .map(|id| PreviousBackupKey {
                    key_identifier: id.map(str::to_string),
                    ..PreviousBackupKey::default()
                })
                .collect(),
            ..BackupEncryptionConfig::default()
        };
        let only_a = keys(Some("key-a"), &[]);
        let sealed = |key: Option<&str>, mut segment: WalSegment| {
            segment.encryption_key = key.map(str::to_string);
            segment
        };
        let plan = |segments: Vec<WalSegment>| RecoveryPlan {
            target: ResolvedTarget {
                ts: Duration::from_secs(600),
                clamped_to_latest: false,
            },
            base: base("backup-1", 100),
            segments,
        };

        let one_key = plan(vec![
            segment("s1", 110, 200),
            sealed(Some("key-a"), segment("s2", 210, 300)),
            sealed(Some("key-a"), segment("s3", 310, 400)),
        ]);
        assert!(refuse_missing_keys(&one_key, None, &only_a).is_ok());
        assert!(refuse_missing_keys(&one_key, Some("key-a"), &only_a).is_ok());
        assert!(refuse_missing_keys(&plan(Vec::new()), Some("key-a"), &only_a).is_ok());

        // The base was sealed with the previous key.
        match refuse_missing_keys(&one_key, Some("key-0"), &only_a) {
            Err(PitrError::Encryption(msg)) => {
                assert!(
                    msg.contains("base backup backup-1 is sealed with key 'key-0'"),
                    "{msg}"
                );
                assert!(msg.contains("segment s2"), "{msg}");
                assert!(msg.contains("with key 'key-a'"), "{msg}");
                assert!(
                    msg.contains("no configured key_identifier is 'key-0',"),
                    "{msg}"
                );
                assert!(
                    msg.contains("[[online_backup.encryption.previous_keys]]"),
                    "{msg}"
                );
                assert!(
                    msg.contains(&format!(
                        "to a target before {}",
                        format_ts_rfc3339(Duration::from_secs(210))
                    )),
                    "{msg}"
                );
            }
            other => panic!("expected an encryption error, got {other:?}"),
        }

        // The key was rotated between two segments of a plain base.
        let rotated = plan(vec![
            sealed(Some("key-a"), segment("s1", 110, 200)),
            segment("s2", 210, 300),
            sealed(Some("key-b"), segment("s3", 310, 400)),
        ]);
        match refuse_missing_keys(&rotated, None, &keys(None, &[])) {
            Err(PitrError::Encryption(msg)) => {
                assert!(msg.contains("segment s1"), "{msg}");
                assert!(msg.contains("segment s3"), "{msg}");
                assert!(
                    msg.contains("key 'key-a'") && msg.contains("key 'key-b'"),
                    "{msg}"
                );
            }
            other => panic!("expected an encryption error, got {other:?}"),
        }

        // Three keys: every one has to be configured. A key without an identifier may be one
        // of them, but not two.
        for (encryption, accepted) in [
            (keys(Some("key-b"), &[Some("key-a"), Some("key-0")]), true),
            (keys(Some("key-b"), &[Some("key-0")]), false),
            (keys(Some("key-c"), &[Some("key-a"), Some("key-0")]), false),
            (keys(Some("key-b"), &[None, Some("key-0")]), true),
            (keys(Some("key-b"), &[None, None]), true),
            (keys(Some("key-b"), &[None]), false),
            (keys(None, &[Some("key-a"), Some("key-0")]), true),
        ] {
            let result = refuse_missing_keys(&rotated, Some("key-0"), &encryption);
            assert_eq!(result.is_ok(), accepted, "{encryption}: {result:?}");
        }
    }

    /// After an upgrade to another version series, the bases taken before it can not be
    /// restored: the planner uses the newest base of this series, and says so clearly when
    /// there is none, rather than planning a recovery that fails once it runs.
    #[test]
    fn test_plan_recovery_skips_bases_of_another_version() {
        // Version "old" took backup-1 and wrote s1 and s2; then the server was upgraded to
        // "new", which wrote s3, took backup-2 and wrote s4.
        let of = |version: &str, mut segment: WalSegment| {
            segment.server_version = version.to_string();
            segment
        };
        let mut m = PitrManifest::new(Uuid::nil());
        m.add_base_backup(PitrBaseBackup {
            server_version: "old".to_string(),
            ..base("backup-1", 100)
        });
        m.add_segment(of("old", segment("s1", 110, 200)));
        m.add_segment(of("old", segment("s2", 210, 300)));
        m.add_segment(of("new", segment("s3", 310, 400)));
        m.add_base_backup(PitrBaseBackup {
            server_version: "new".to_string(),
            ..base("backup-2", 450)
        });
        m.add_segment(of("new", segment("s4", 460, 600)));
        let at = |secs: u64| RecoveryTargetSpec::Time(format_ts_rfc3339(Duration::from_secs(secs)));

        // The new version recovers from its own base.
        let plan = plan_recovery_for_version(&m, &at(500), "new").unwrap();
        assert_eq!(plan.base.key, "backup-2");
        // Before it, nothing it can restore: the advice names the targets it can recover,
        // and the version that can recover this one.
        let msg = plan_recovery_for_version(&m, &at(250), "new")
            .unwrap_err()
            .to_string();
        assert!(msg.contains("backup-1"), "{msg}");
        assert!(
            msg.contains("Recover it with a server of version old"),
            "{msg}"
        );
        assert!(
            msg.contains(&format!(
                "at or after {}",
                format_ts_rfc3339(Duration::from_secs(450))
            )),
            "{msg}"
        );
        // Between the upgrade and the first new base no single version can.
        let msg = plan_recovery_for_version(&m, &at(350), "new")
            .unwrap_err()
            .to_string();
        assert!(msg.contains("No single version"), "{msg}");

        // The old version restores backup-1, but refuses to replay what the new one wrote,
        // while planning.
        let plan = plan_recovery_for_version(&m, &at(250), "old").unwrap();
        assert_eq!(plan.base.key, "backup-1");
        let msg = plan_recovery_for_version(&m, &at(350), "old")
            .unwrap_err()
            .to_string();
        assert!(
            msg.contains("segment s3") && msg.contains("version new"),
            "{msg}"
        );
        assert!(
            msg.contains(&format!(
                "before {}",
                format_ts_rfc3339(Duration::from_secs(310))
            )),
            "{msg}"
        );

        // No base of this series at all.
        let msg = plan_recovery_for_version(&m, &at(500), "9.9-newer")
            .unwrap_err()
            .to_string();
        assert!(
            msg.contains("take an online backup with version 9.9-newer"),
            "{msg}"
        );
    }

    /// `recover` and `restore` replace the database: they refuse while a server archives
    /// into the WAL directory, whose lock it holds. The dry run and `pitr-list` change
    /// nothing and run next to it.
    #[tokio::test]
    async fn test_recover_and_restore_refuse_while_a_server_archives() {
        let dir = tempfile::tempdir().unwrap();
        let wal_dir = dir.path().join("wal");
        let backup_dir = dir.path().join("backups");
        fs::create_dir_all(&wal_dir).unwrap();
        fs::create_dir_all(&backup_dir).unwrap();
        let db_path = dir.path().join("recovered.db");
        let wal_cfg = WalArchiveConfig {
            enabled: true,
            local_path: Some(wal_dir.clone()),
            ..WalArchiveConfig::default()
        };
        let mut config = Configuration::new_for_test();
        config.db_path = Some(db_path.clone());
        config.online_backup = Some(crate::config::OnlineBackup {
            path: Some(backup_dir.clone()),
            enabled: true,
            wal_archive: Some(wal_cfg.clone()),
            ..crate::config::OnlineBackup::default()
        });

        // An archive with one base and nothing to replay after it. The base is not a
        // backup: a recovery that gets as far as restoring it fails there.
        let key = "backup-2024-01-01T00:00:00Z.json";
        fs::write(backup_dir.join(key), b"{}").unwrap();
        let mut archived = PitrManifest::new(Uuid::nil());
        archived.add_base_backup(base(key, 100));
        PitrStore::open(&PitrLocation::Local(wal_dir.clone()))
            .await
            .unwrap()
            .save_manifest(&mut archived, Duration::from_secs(200))
            .await
            .unwrap();

        let server = WalArchiver::open(wal_cfg, Uuid::nil(), wal_dir.clone(), None).unwrap();
        assert!(matches!(
            lock_wal_dir(&config).await,
            Err(PitrError::Wal(kubidmd_lib::repl::wal::WalError::Locked(_)))
        ));
        let dry = pitr_recover_server_core(
            &config,
            &RecoveryTargetSpec::Latest,
            true,
            None,
            RecoveryAllow::NOTHING,
        )
        .await
        .unwrap();
        assert!(dry.dry_run);
        assert!(pitr_list_server_core(&config, None).await);

        let refused = pitr_recover_server_core(
            &config,
            &RecoveryTargetSpec::Latest,
            false,
            None,
            RecoveryAllow::NOTHING,
        )
        .await;
        assert!(
            matches!(&refused, Err(PitrError::Wal(err)) if err.to_string().contains("Stop the server")),
            "{refused:?}"
        );
        assert!(!db_path.exists());
        let refused =
            crate::backup::cli::restore_server_core(&config, &backup_dir.join(key), false).await;
        assert_eq!(refused, Err(OperationError::InvalidState));
        assert!(!db_path.exists());

        // Once the server stopped, the recovery runs, up to the base that is not one.
        drop(server);
        let failed = pitr_recover_server_core(
            &config,
            &RecoveryTargetSpec::Latest,
            false,
            None,
            RecoveryAllow::NOTHING,
        )
        .await;
        assert!(
            matches!(&failed, Err(err) if !matches!(err, PitrError::Wal(_))),
            "{failed:?}"
        );
        // It held the lock while it ran, and released it.
        assert!(lock_wal_dir(&config).await.unwrap().is_some());
    }

    #[test]
    fn test_resolve_target() {
        let m = manifest();

        let latest = resolve_target(&m, &RecoveryTargetSpec::Latest).unwrap();
        assert_eq!(latest.ts, Duration::from_secs(600));
        assert!(!latest.clamped_to_latest);

        let t = resolve_target(
            &m,
            &RecoveryTargetSpec::Time(format_ts_rfc3339(Duration::from_secs(250))),
        )
        .unwrap();
        assert_eq!(t.ts, Duration::from_secs(250));
        assert!(!t.clamped_to_latest);

        // After the last record: allowed, flagged.
        let t = resolve_target(
            &m,
            &RecoveryTargetSpec::Time(format_ts_rfc3339(Duration::from_secs(700))),
        )
        .unwrap();
        assert!(t.clamped_to_latest);

        // Before the oldest base: refused.
        assert!(matches!(
            resolve_target(
                &m,
                &RecoveryTargetSpec::Time(format_ts_rfc3339(Duration::from_secs(50)))
            ),
            Err(PitrError::NotRecoverable(_))
        ));

        // Garbage: refused.
        assert!(matches!(
            resolve_target(&m, &RecoveryTargetSpec::Time("yesterday".to_string())),
            Err(PitrError::Target(_))
        ));

        // A CID of this server resolves to its timestamp; another server's is refused.
        let cid = Cid {
            ts: Duration::from_secs(300),
            s_uuid: Uuid::nil(),
        };
        let t = resolve_target(&m, &RecoveryTargetSpec::Cid(cid.to_string())).unwrap();
        assert_eq!(t.ts, Duration::from_secs(300));
        let foreign = Cid {
            ts: Duration::from_secs(300),
            s_uuid: Uuid::new_v4(),
        };
        assert!(matches!(
            resolve_target(&m, &RecoveryTargetSpec::Cid(foreign.to_string())),
            Err(PitrError::Target(_))
        ));

        // No base backup at all: nothing is recoverable.
        let empty = PitrManifest::new(Uuid::nil());
        assert!(matches!(
            resolve_target(&empty, &RecoveryTargetSpec::Latest),
            Err(PitrError::NotRecoverable(_))
        ));
    }

    #[test]
    fn test_recovery_honours_gaps_only_the_wal_directory_records() {
        use kubidmd_lib::repl::wal::{WalGap, WalGapReason};
        // The server noticed a hole at 300 but could not record it before it stopped.
        let mut m = manifest();
        let events = WalPendingEvents {
            gaps: vec![WalGap {
                from_ts: Duration::from_secs(300),
                until_ts: None,
                reason: WalGapReason::UnclosedSegment,
            }],
            ..WalPendingEvents::default()
        };
        fold_local_events(&mut m, &events, Duration::from_secs(350));
        assert!(plan_recovery(
            &m,
            &RecoveryTargetSpec::Time(format_ts_rfc3339(Duration::from_secs(320)))
        )
        .is_err());
        plan_recovery(
            &m,
            &RecoveryTargetSpec::Time(format_ts_rfc3339(Duration::from_secs(250))),
        )
        .unwrap();
    }

    #[test]
    fn test_replay_set_keeps_only_the_latest_state_of_each_entry() {
        let created = Uuid::new_v4();
        let changed = Uuid::new_v4();
        let removed = Uuid::new_v4();
        let record = |secs: u64, entry_uuid: Uuid, operation: WalOperationRecord| WalEntryRecord {
            cid_ts: Duration::from_secs(secs).as_nanos() as u64,
            cid_server: Uuid::nil(),
            entry_id: 1,
            entry_uuid,
            operation,
        };
        let data = |bytes: &[u8]| bytes.to_vec();
        let mut replay = ReplaySet::default();
        for added in [
            record(
                10,
                created,
                WalOperationRecord::Create {
                    entry_data: data(b"c1"),
                },
            ),
            // Out of order: an older state never replaces a newer one.
            record(
                30,
                changed,
                WalOperationRecord::Modify {
                    entry_data: data(b"m3"),
                },
            ),
            record(
                20,
                changed,
                WalOperationRecord::Modify {
                    entry_data: data(b"m2"),
                },
            ),
            record(
                40,
                created,
                WalOperationRecord::Modify {
                    entry_data: data(b"c4"),
                },
            ),
            record(
                50,
                removed,
                WalOperationRecord::Modify {
                    entry_data: data(b"r5"),
                },
            ),
            record(60, removed, WalOperationRecord::Delete),
        ] {
            replay.add(added).unwrap();
        }
        assert_eq!(replay.total, 6);
        replay.skipped = 2;
        let summary = replay.summary();
        assert!(
            summary.contains("Records:      6 to replay, 2 skipped"),
            "{summary}"
        );
        assert!(
            summary.contains(&format!("Entries:      {} to write", replay.latest.len())),
            "{summary}"
        );
        assert_eq!(replay.last_ts, Some(Duration::from_secs(60)));
        let records = replay.into_records();
        let states: Vec<(Uuid, u64, WalOperationRecord)> = records
            .into_iter()
            .map(|r| (r.entry_uuid, r.ts().as_secs(), r.operation))
            .collect();
        assert_eq!(
            states,
            vec![
                (
                    changed,
                    30,
                    WalOperationRecord::Modify {
                        entry_data: data(b"m3")
                    }
                ),
                // Created after the base backup and changed since: still a create.
                (
                    created,
                    40,
                    WalOperationRecord::Create {
                        entry_data: data(b"c4")
                    }
                ),
                (removed, 60, WalOperationRecord::Delete),
            ]
        );

        // A replication refresh is refused with a message saying what to do.
        let mut replay = ReplaySet::default();
        let err = replay
            .add(record(70, Uuid::nil(), WalOperationRecord::Truncate))
            .unwrap_err();
        assert!(err.to_string().contains("replication refresh"), "{err}");
    }

    #[test]
    fn test_plan_recovery_selects_base_and_segments() {
        let m = manifest();

        let plan = plan_recovery(
            &m,
            &RecoveryTargetSpec::Time(format_ts_rfc3339(Duration::from_secs(250))),
        )
        .unwrap();
        assert_eq!(plan.base.key, "backup-1");
        let ids: Vec<&str> = plan
            .segments
            .iter()
            .map(|s| s.segment_id.as_str())
            .collect();
        assert_eq!(ids, vec!["s1", "s2"]);

        // At exactly the watermark of backup-2 that base is used; s2 straddles the
        // watermark and is read, its records filtered.
        let plan = plan_recovery(
            &m,
            &RecoveryTargetSpec::Time(format_ts_rfc3339(Duration::from_secs(400))),
        )
        .unwrap();
        assert_eq!(plan.base.key, "backup-2");
        let ids: Vec<&str> = plan
            .segments
            .iter()
            .map(|s| s.segment_id.as_str())
            .collect();
        assert_eq!(ids, vec!["s2"]);

        let plan = plan_recovery(&m, &RecoveryTargetSpec::Latest).unwrap();
        assert_eq!(plan.base.key, "backup-2");
        let ids: Vec<&str> = plan
            .segments
            .iter()
            .map(|s| s.segment_id.as_str())
            .collect();
        assert_eq!(ids, vec!["s2", "s3"]);
    }

    #[test]
    fn test_replay_skips_watermark_target_and_abandoned_history() {
        let mut m = manifest();
        let record = |secs: u64| WalEntryRecord {
            cid_ts: Duration::from_secs(secs).as_nanos() as u64,
            cid_server: Uuid::nil(),
            entry_id: secs,
            entry_uuid: Uuid::new_v4(),
            operation: WalOperationRecord::Delete,
        };
        let entries: Vec<WalEntryRecord> = [90, 100, 150, 250, 350, 500]
            .into_iter()
            .map(record)
            .collect();

        let plan = plan_recovery(
            &m,
            &RecoveryTargetSpec::Time(format_ts_rfc3339(Duration::from_secs(350))),
        )
        .unwrap();
        let ids: Vec<u64> = entries
            .iter()
            .filter(|record| is_replayed(&m, &plan, record))
            .map(|r| r.entry_id)
            .collect();
        assert_eq!(ids, vec![150, 250, 350]);

        // A recovery to 160 abandoned (160, 300]: the record at 250 is never replayed and
        // backup-2 (400) is untouched since it lies after the abandoned range.
        m.add_timeline_break(PitrTimelineBreak {
            after_ts: Duration::from_secs(160),
            until_ts: Duration::from_secs(300),
            at: String::new(),
            reason: "recover".to_string(),
        });
        let plan = plan_recovery(
            &m,
            &RecoveryTargetSpec::Time(format_ts_rfc3339(Duration::from_secs(350))),
        )
        .unwrap();
        assert_eq!(plan.base.key, "backup-1");
        let ids: Vec<u64> = entries
            .iter()
            .filter(|record| is_replayed(&m, &plan, record))
            .map(|r| r.entry_id)
            .collect();
        assert_eq!(ids, vec![150, 350]);
    }

    #[test]
    fn test_a_manifest_that_is_not_authentic_needs_the_flag() {
        for allow in [false, true] {
            let used = accept_manifest(ManifestState::Authentic, allow);
            assert!(matches!(used, Ok(false)), "{used:?}");
        }
        let rejected =
            || ManifestState::Rejected(PitrError::Manifest("changed after it was sealed".into()));
        match accept_manifest(ManifestState::NoSeal, false) {
            Err(PitrError::NotRecoverable(msg)) => {
                assert!(msg.contains("--allow-unencrypted"), "{msg}")
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
        assert!(matches!(
            accept_manifest(rejected(), false),
            Err(PitrError::Manifest(_))
        ));
        for state in [ManifestState::NoSeal, rejected()] {
            assert!(matches!(accept_manifest(state, true), Ok(true)));
        }
    }

    #[test]
    fn test_a_plan_tells_that_its_base_may_need_the_flag() {
        let named = |key: &str, checksum: Option<&str>| PitrBaseBackup {
            checksum_sha256: checksum.map(str::to_string),
            ..base(key, 100)
        };
        let encrypted = "backup-2024-01-01T00:00:00Z.json.gz.enc";
        let plain = "backup-2024-01-01T00:00:00Z.json.gz";
        let one_key = fast_encryption(Path::new("/passphrase"));
        let two_keys = BackupEncryptionConfig {
            previous_keys: vec![Default::default()],
            ..one_key.clone()
        };
        let disabled = BackupEncryptionConfig {
            enabled: false,
            ..two_keys.clone()
        };
        for (base, encryption, expected) in [
            (named(encrypted, None), &two_keys, true),
            (named(encrypted, Some(BASE_CHECKSUM)), &two_keys, false),
            (named(plain, None), &two_keys, false),
            (named(encrypted, None), &one_key, false),
            (named(encrypted, None), &disabled, false),
        ] {
            assert_eq!(
                may_need_previous_key_base(&base, encryption),
                expected,
                "{base:?}"
            );
        }
    }

    #[test]
    fn test_base_restore_error_names_the_base_and_the_cause() {
        use crate::backup::BackupEncryptionError;

        let key = "backup-2024-01-01T00:00:00Z.json.gz.enc";
        let encryption_errors = [
            BackupOpenError::EncryptedWithoutKey {
                key_identifier: "old-key".to_string(),
            },
            BackupOpenError::KeyUnavailable {
                key_identifier: "old-key".to_string(),
                source: BackupEncryptionError::KeySourceError("no file".to_string()),
            },
            BackupOpenError::Decrypt(BackupEncryptionError::DecryptionFailed {
                artifact_key: "old-key".to_string(),
                configured_key: "new-key".to_string(),
            }),
        ];
        for err in encryption_errors {
            match base_restore_error(key, RestoreError::Open(err)) {
                PitrError::Encryption(msg) => {
                    assert!(msg.contains(key) && msg.contains("old-key"), "{msg}")
                }
                other => panic!("expected an encryption error, got {other:?}"),
            }
        }

        match base_restore_error(key, RestoreError::Open(BackupOpenError::NotEncrypted)) {
            PitrError::NotRecoverable(msg) => {
                assert!(
                    msg.contains(key) && msg.contains("--allow-unencrypted"),
                    "{msg}"
                )
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
        // A replaced artifact is not something to allow.
        let replaced = BackupOpenError::PlainUnderEncryptedName {
            name: key.to_string(),
        };
        match base_restore_error(key, RestoreError::Open(replaced)) {
            PitrError::NotRecoverable(msg) => assert!(!msg.contains("--allow"), "{msg}"),
            other => panic!("expected a refusal, got {other:?}"),
        }
        let mismatch = BackupOpenError::ChecksumMismatch {
            name: key.to_string(),
            expected: "aa".to_string(),
            actual: "bb".to_string(),
        };
        match base_restore_error(key, RestoreError::Open(mismatch)) {
            PitrError::NotRecoverable(msg) => assert!(!msg.contains("--allow"), "{msg}"),
            other => panic!("expected a refusal, got {other:?}"),
        }
        // An older manifest can't tell whether it was replaced.
        let unlisted = BackupOpenError::PreviousKeyWithoutChecksum {
            key_identifier: "old-key".to_string(),
        };
        match base_restore_error(key, RestoreError::Open(unlisted)) {
            PitrError::NotRecoverable(msg) => assert!(
                msg.contains("old-key")
                    && msg.contains("--allow-previous-key-base")
                    && !msg.contains("--allow-unencrypted"),
                "{msg}"
            ),
            other => panic!("expected a refusal, got {other:?}"),
        }
        let missing = BackupOpenError::Io {
            path: "/backups/base".to_string(),
            source: std::io::ErrorKind::NotFound.into(),
        };
        assert!(matches!(
            base_restore_error(key, RestoreError::Open(missing)),
            PitrError::Io(err) if err.kind() == std::io::ErrorKind::NotFound
        ));
        // Errors of the database stay what they are, and other callers see what they saw.
        assert!(matches!(
            base_restore_error(key, OperationError::SerdeJsonError.into()),
            PitrError::Operation(OperationError::SerdeJsonError)
        ));
        assert_eq!(
            OperationError::from(RestoreError::Open(BackupOpenError::NotEncrypted)),
            OperationError::FsError
        );
    }

    fn opened(settings: &PitrSettings, manifest: PitrManifest) -> OpenedArchive {
        let PitrLocation::Local(dir) = &settings.location else {
            panic!("local settings expected");
        };
        OpenedArchive {
            settings: settings.clone(),
            primary: None,
            store: PitrStore::Local { dir: dir.clone() },
            manifest,
            manifest_state: Ok(ManifestState::Authentic),
            local_only: BTreeSet::new(),
            journaled: BTreeMap::new(),
        }
    }

    #[tokio::test]
    async fn test_local_archive_encrypts_segments_and_recovery_decrypts_them() {
        let dir = tempfile::tempdir().unwrap();
        let wal_dir = dir.path().join("wal");
        let backup_dir = dir.path().join("backups");
        fs::create_dir_all(&backup_dir).unwrap();
        let passphrase = dir.path().join("passphrase");
        fs::write(&passphrase, "unit test wal passphrase\n").unwrap();
        let wrong_passphrase = dir.path().join("wrong-passphrase");
        fs::write(&wrong_passphrase, "another passphrase\n").unwrap();

        let server = Uuid::new_v4();
        let wal_cfg = WalArchiveConfig {
            enabled: true,
            s3: None,
            retention_days: 1,
            segment_size_bytes: 1024 * 1024,
            segment_interval_seconds: 60,
            local_path: Some(wal_dir.clone()),
            ..WalArchiveConfig::default()
        };
        let archiver: SharedWalArchiver = Arc::new(Mutex::new(
            WalArchiver::open(wal_cfg.clone(), server, wal_dir.clone(), None).unwrap(),
        ));
        let bases = BaseLocation::Local(backup_dir.clone());
        let plain_settings = PitrSettings {
            wal: wal_cfg,
            local_dir: wal_dir.clone(),
            location: PitrLocation::Local(wal_dir.clone()),
            bases: bases.clone(),
            encryption: BackupEncryptionConfig::default(),
        };
        let encrypted_settings = PitrSettings {
            encryption: fast_encryption(&passphrase),
            ..plain_settings.clone()
        };
        let store = PitrStore::open(&plain_settings.location).await.unwrap();

        // Before encryption is enabled: a base and a plain segment, kept as it is.
        let plain_archive = PitrArchive::new(plain_settings.clone(), archiver.clone());
        let key = "backup-2024-01-01T00:00:00Z.json.gz.enc";
        fs::write(backup_dir.join(key), b"{}").unwrap();
        plain_archive
            .register_base_backup_at(
                Duration::from_secs(1000),
                &bases,
                key,
                "2024-01-01T00:00:00Z",
                BASE_CHECKSUM,
                &report(1000, server),
            )
            .await
            .unwrap();
        append_create(&archiver, server, 1100, b"credential before encryption");
        plain_archive
            .sync(Duration::from_secs(1100), true)
            .await
            .unwrap();
        let manifest = store.load_manifest().await.unwrap().unwrap();
        assert_eq!(manifest.segments.len(), 1);
        assert!(manifest.segments[0].encryption_key.is_none());
        assert_eq!(list_segments(&wal_dir).unwrap().len(), 1);

        // With encryption enabled, recovery refuses the plain segment unless the operator
        // allows it: neither the segment nor the manifest listing it is authenticated.
        let plain_plan = plan_recovery(&manifest, &RecoveryTargetSpec::Latest).unwrap();
        assert_eq!(plain_plan.segments.len(), 1);
        match load_records(
            &opened(&encrypted_settings, manifest.clone()),
            &plain_plan,
            false,
        )
        .await
        {
            Err(PitrError::NotRecoverable(msg)) => {
                assert!(msg.contains("--allow-unencrypted"), "{msg}")
            }
            other => panic!("expected the plain segment to be refused, got {other:?}"),
        }
        let allowed = load_records(
            &opened(&encrypted_settings, manifest.clone()),
            &plain_plan,
            true,
        )
        .await
        .unwrap()
        .into_records();
        assert_eq!(allowed.len(), 1);
        // Without encryption a plain segment is what is expected.
        assert_eq!(
            load_records(
                &opened(&plain_settings, manifest.clone()),
                &plain_plan,
                false
            )
            .await
            .unwrap()
            .into_records()
            .len(),
            1
        );

        // The key source is unavailable: nothing is archived in plaintext, the new segment
        // stays where the backend wrote it, and the run fails.
        let unavailable = PitrArchive::new(
            PitrSettings {
                encryption: fast_encryption(&dir.path().join("missing-passphrase")),
                ..plain_settings.clone()
            },
            archiver.clone(),
        );
        append_create(&archiver, server, 1200, b"credential after encryption");
        assert!(matches!(
            unavailable.sync(Duration::from_secs(1200), true).await,
            Err(PitrError::Encryption(_))
        ));
        assert_eq!(list_segments(&wal_dir).unwrap().len(), 2);
        assert_eq!(
            store.load_manifest().await.unwrap().unwrap().segments.len(),
            1
        );

        // With the key: both segments, the one archived before encryption was enabled
        // included, are sealed into `<segment>.enc` and their plaintext copies removed.
        let archive = PitrArchive::new(encrypted_settings.clone(), archiver.clone());
        let report_sync = archive
            .sync(Duration::from_secs(1300), false)
            .await
            .unwrap();
        assert_eq!(report_sync.archived, 2);
        let manifest = store.load_manifest().await.unwrap().unwrap();
        assert_eq!(manifest.segments.len(), 2);
        for segment in &manifest.segments {
            assert_eq!(segment.encryption_key.as_deref(), Some("unit-wal-key"));
            let stored = wal_dir.join(segment.stored_name());
            assert!(stored.to_string_lossy().ends_with(".json.gz.enc"));
            assert!(is_encrypted_artifact(&fs::read(&stored).unwrap()));
            assert!(!wal_dir.join(&segment.segment_id).exists());
        }
        assert!(list_segments(&wal_dir).unwrap().is_empty());
        // A further run has nothing to do.
        let report_sync = archive
            .sync(Duration::from_secs(1400), false)
            .await
            .unwrap();
        assert_eq!(report_sync.archived, 0);

        // A later run seals in the same encryption session: every segment the server
        // archived since it started shares one salt, so one key derivation opens them all.
        append_create(&archiver, server, 1500, b"credential of a later run");
        let report_sync = archive.sync(Duration::from_secs(1500), true).await.unwrap();
        assert_eq!(report_sync.archived, 1);
        let salts: BTreeSet<Vec<u8>> = store
            .load_manifest()
            .await
            .unwrap()
            .unwrap()
            .segments
            .iter()
            .map(|segment| {
                let stored = fs::read(wal_dir.join(segment.stored_name())).unwrap();
                read_encryption_header(&stored).unwrap().0.salt
            })
            .collect();
        assert_eq!(salts.len(), 1, "{salts:?}");

        // Recovery decrypts the segments and checks them against the plaintext checksums.
        let plan = plan_recovery(&manifest, &RecoveryTargetSpec::Latest).unwrap();
        assert_eq!(plan.segments.len(), 2);
        let records = load_records(&opened(&encrypted_settings, manifest.clone()), &plan, false)
            .await
            .unwrap()
            .into_records();
        let payloads: Vec<&[u8]> = records
            .iter()
            .map(|record| match &record.operation {
                WalOperationRecord::Create { entry_data } => entry_data.as_slice(),
                other => panic!("unexpected record {other:?}"),
            })
            .collect();
        assert_eq!(
            payloads,
            vec![
                b"credential before encryption".as_slice(),
                b"credential after encryption".as_slice()
            ]
        );

        // Without encryption enabled, or with another key, recovery refuses with a message
        // naming the key the segment needs.
        match load_records(&opened(&plain_settings, manifest.clone()), &plan, false).await {
            Err(PitrError::Encryption(msg)) => {
                assert!(
                    msg.contains("unit-wal-key") && msg.contains("not enabled"),
                    "{msg}"
                )
            }
            other => panic!("expected an encryption error, got {other:?}"),
        }
        let wrong_key = PitrSettings {
            encryption: fast_encryption(&wrong_passphrase),
            ..plain_settings.clone()
        };
        assert!(matches!(
            load_records(&opened(&wrong_key, manifest.clone()), &plan, false).await,
            Err(PitrError::Encryption(_))
        ));

        // A plain file in place of an encrypted segment is refused.
        let swapped = wal_dir.join(manifest.segments[0].stored_name());
        let original = fs::read(&swapped).unwrap();
        fs::write(&swapped, b"not encrypted").unwrap();
        assert!(matches!(
            load_records(&opened(&encrypted_settings, manifest.clone()), &plan, false).await,
            Err(PitrError::NotRecoverable(msg)) if msg.contains("not an encrypted container")
        ));
        fs::write(&swapped, original).unwrap();

        // Retention deletes the encrypted copy.
        store
            .delete_segment(&wal_dir, &manifest.segments[0])
            .await
            .unwrap();
        assert!(!swapped.exists());
    }
}
