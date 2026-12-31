use crate::prelude::*;

use crate::migration_data;
use crate::plugins::memberof;
use kubidm_proto::internal::{
    // DomainUpgradeCheckItem as ProtoDomainUpgradeCheckItem,
    DomainUpgradeCheckReport as ProtoDomainUpgradeCheckReport,
    // DomainUpgradeCheckStatus as ProtoDomainUpgradeCheckStatus,
};

use super::builtin_acp_repair::KUBIDM_CHANGED_BUILTIN_ACPS;
use super::ServerPhase;
use std::collections::{BTreeMap, BTreeSet};

/// Kubidm: the attributes of a group that keep their change id in an upgrade to a new domain
/// level, see `kubidm_migrate_modify`. Replicas of different levels don't replicate, so each one
/// makes the same changes.
const LEVEL_UPGRADE_KEEPS: &[Attribute] = &[Attribute::Member, Attribute::Class];
/// Kubidm: the same for the first start on an upstream database that has the target domain level.
/// Not the class: replicas of this level can replicate with each other, and nothing repairs a class
/// that differs under one change id.
const UPSTREAM_CONVERSION_KEEPS: &[Attribute] = &[Attribute::Member];

/// Kubidm: the shipped values that an administrator can change in a built-in entry, see
/// `modify_protected_entry_attrs`. `CredentialTypeMinimum` is one as well, but no migration
/// changes it. `test_shipped_values_that_an_admin_can_change` checks this list. See
/// `release_repeats_migration`.
pub(crate) const ADMIN_CHANGES: &[Attribute] = &[Attribute::Member, Attribute::BadlistPassword];

#[cfg(test)]
thread_local! {
    /// Kubidm: start up as a release, also if the tests are built as a pre-release. That is a
    /// constant of the build, and repeats the last domain migration at every start.
    pub(crate) static START_AS_RELEASE: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

impl QueryServer {
    #[instrument(level = "info", name = "system_initialisation", skip_all)]
    pub async fn initialise_helper(
        &self,
        ts: Duration,
        domain_target_level: DomainVersion,
    ) -> Result<(), OperationError> {
        // We need to perform this in a single transaction pass to prevent tainting
        // databases during upgrades.
        let mut write_txn = self.write(ts).await?;
        // Kubidm: the work of a start. The other servers do the same, or have done it.
        write_txn.set_no_own_changes();

        // Because we init the schema here, and commit, this reloads meaning
        // that the on-disk index meta has been loaded, so our subsequent
        // migrations will be correctly indexed.
        //
        // Remember, that this would normally mean that it's possible for schema
        // to be mis-indexed (IE we index the new schemas here before we read
        // the schema to tell us what's indexed), but because we have the in
        // mem schema that defines how schema is structured, and this is all
        // marked "system", then we won't have an issue here.
        if domain_target_level < DOMAIN_LEVEL_1_11 {
            // Check our database version - attempt to do an initial indexing
            // based on the in memory configuration. This ONLY triggers ONCE on
            // the very first run of the instance when the DB in newely created.
            //
            // NOTE: After DL_1_11 this is no longer needed since all the schema
            // is in memory, and we don't need these initial indexes in order
            // to speed up index loading.
            write_txn.upgrade_reindex(SYSTEM_INDEX_VERSION)?;

            // We don't create these in the DB after 1_11
            write_txn
                .initialise_schema_core()
                .and_then(|_| write_txn.reload())?;
        }

        // This is what tells us if the domain entry existed before or not. This
        // is now the primary method of migrations and version detection.
        //
        // Kubidm: the mark of a pre-release is read here, as the one in the domain info in memory
        // is always set by a pre-release.
        let (db_domain_version, db_pre_release_mark) =
            match write_txn.internal_search_uuid(UUID_DOMAIN_INFO) {
                Ok(e) => Ok((
                    e.get_ava_single_uint32(Attribute::Version).unwrap_or(0),
                    e.get_ava_single_bool(Attribute::DomainDevelopmentTaint),
                )),
                Err(OperationError::NoMatchingEntries) => Ok((0, None)),
                Err(r) => Err(r),
            }?;

        debug!(?db_domain_version, "Before setting internal domain info");

        // Check the persisted version before loading a schema or applying any
        // migration. Future/unsupported databases may not have a usable schema.
        if db_domain_version > domain_target_level {
            error!("UNABLE TO PROCEED. You are attempting a downgrade which is NOT SUPPORTED.");
            return Err(OperationError::MG0010DowngradeNotAllowed);
        }
        if db_domain_version != DOMAIN_LEVEL_0
            && db_domain_version < domain_target_level
            && db_domain_version < DOMAIN_MIGRATION_FROM_MIN
        {
            error!("UNABLE TO PROCEED. You are attempting a skip update which is NOT SUPPORTED.");
            return Err(OperationError::MG0008SkipUpgradeAttempted);
        }

        // Kubidm: likewise refuse a database written by a newer Kubidm extension level
        // before any migration runs. The level is independent of the domain level.
        let db_extension_level = write_txn.kubidm_extension_level()?;
        debug!(
            ?db_extension_level,
            "Kubidm extension level before migrations"
        );
        if db_extension_level > KUBIDM_EXTENSION_TGT_LEVEL {
            error!(
                db_extension_level,
                target_extension_level = KUBIDM_EXTENSION_TGT_LEVEL,
                "UNABLE TO PROCEED. The database was migrated by a newer Kubidm release, a downgrade is NOT SUPPORTED."
            );
            return Err(OperationError::MG0010DowngradeNotAllowed);
        }

        // Kubidm: a deleted domain info also reads as level 0, and is not a new database.
        write_txn.kubidm_check_required_builtins()?;

        let is_pre_release = option_env!("KUBIDM_PRE_RELEASE").is_some();
        #[cfg(test)]
        let is_pre_release = is_pre_release && !START_AS_RELEASE.get();

        // Kubidm: without the marker, this is the first start on an upstream database.
        let has_extension_marker = write_txn
            .kubidm_stored_builtin(UUID_KUBIDM_EXTENSION_INFO)?
            .is_some();

        // Kubidm: the first start of a release on the database of a pre-release repeats the
        // migration of the current level once, as that can have changed since. Up to 1.13.0-rc.4,
        // no version stored the mark. But only those pre-releases leave a database that has the
        // marker of the extension level and no mark: a release always stores that it is none.
        let release_repeats_migration = !is_pre_release
            && db_domain_version == domain_target_level
            && db_pre_release_mark.unwrap_or(has_extension_marker);

        // Kubidm: every replica runs these migrations on its own, those of the extension levels
        // included.
        if db_domain_version != DOMAIN_LEVEL_0 {
            if db_domain_version < domain_target_level {
                write_txn.upgrade_keeps = LEVEL_UPGRADE_KEEPS;
            } else if !has_extension_marker {
                write_txn.upgrade_keeps = UPSTREAM_CONVERSION_KEEPS;
            } else if release_repeats_migration {
                // A pre-release and a release don't replicate with each other either.
                write_txn.upgrade_keeps = LEVEL_UPGRADE_KEEPS;
            }
        }

        if db_domain_version == DOMAIN_LEVEL_0 {
            // This is here to catch when we increase domain levels but didn't create the migration
            // hooks. If this fails it probably means you need to add another migration hook
            // in the above.
            debug_assert!(domain_target_level <= DOMAIN_MAX_LEVEL);

            // Assert that we have a minimum creation level that is valid.
            const { assert!(DOMAIN_MIN_CREATION_LEVEL == DOMAIN_LEVEL_12) };

            // No domain info was present, so neither was the rest of the IDM. Bring up the
            // full IDM here.

            match domain_target_level {
                DOMAIN_LEVEL_12 => write_txn.migrate_domain_11_to_12()?,
                DOMAIN_LEVEL_13 => write_txn.migrate_domain_12_to_13()?,
                DOMAIN_LEVEL_14 => write_txn.migrate_domain_13_to_14()?,
                DOMAIN_LEVEL_1_11 => write_txn.migrate_domain_1_10_to_1_11()?,
                DOMAIN_LEVEL_1_12 => write_txn.migrate_domain_1_11_to_1_12()?,
                DOMAIN_LEVEL_1_13 => write_txn.migrate_domain_1_12_to_1_13()?,
                DOMAIN_LEVEL_1_14 => write_txn.migrate_domain_1_13_to_1_14()?,
                _ => {
                    error!("Invalid requested domain target level for server bootstrap");
                    debug_assert!(false);
                    return Err(OperationError::MG0009InvalidTargetLevelForBootstrap);
                }
            }

            write_txn
                .internal_apply_domain_migration(domain_target_level)
                .map(|()| {
                    warn!(
                        "Domain level has been bootstrapped to {}",
                        domain_target_level
                    );
                })?;
        }

        // These steps apply both to bootstrapping and normal startup, since we now have
        // a DB with data populated in either path.

        // Domain info is now present, so we need to reflect that in our server
        // domain structures. If we don't do this, the in memory domain level
        // is stuck at 0 which can confuse init domain info below.
        //
        // This also is where the former domain taint flag will be loaded to
        // d_info so that if the *previous* execution of the database was
        // a devel version, we'll still trigger the forced remigration in
        // in the case that we are moving from dev -> stable.
        write_txn.force_domain_reload();

        write_txn.reload()?;

        assert!(write_txn.get_domain_version() > DOMAIN_LEVEL_0);

        // Indicate the schema is now ready, which allows dyngroups to work when they
        // are created in the next phase of migrations.
        write_txn.set_phase(ServerPhase::SchemaReady);

        // Kubidm: the first start on an upstream database corrects its memberships. One of a later
        // 1.13 is at the target domain level already, but has no extension level. The reload below
        // corrects some dynamic groups, so keep what was stored before it, to log who is affected.
        let memberships_before = if db_domain_version != DOMAIN_LEVEL_0
            && (db_domain_version < domain_target_level
                || db_extension_level == KUBIDM_EXTENSION_LEVEL_0)
        {
            Some(memberof::live_entries(&mut write_txn)?)
        } else {
            None
        };

        // #2756 - if we *aren't* creating the base IDM entries, then we
        // need to force dyn groups to reload since we're now at schema
        // ready. This is done indirectly by ... reloading the schema again.
        //
        // This is because dyngroups don't load until server phase >= schemaready
        // and the reload path for these is either a change in the dyngroup entry
        // itself or a change to schema reloading. Since we aren't changing the
        // dyngroup here, we have to go via the schema reload path.
        write_txn.force_schema_reload();

        // Reload as init idm affects access controls.
        write_txn.reload()?;

        // Domain info is now ready and reloaded, we can proceed.
        write_txn.set_phase(ServerPhase::DomainInfoReady);

        // This is the start of domain info related migrations which we will need in future
        // to handle replication. Due to the access control rework, and the addition of "managed by"
        // syntax, we need to ensure both nodes "fence" replication from each other. We do this
        // by changing domain infos to be incompatible during this phase.

        // The reloads will have populated this structure now.
        let domain_info_version = write_txn.get_domain_version();
        let domain_patch_level = write_txn.get_domain_patch_level();
        let repeat_migration = is_pre_release || release_repeats_migration;
        debug!(
            ?db_domain_version,
            ?domain_patch_level,
            ?db_pre_release_mark,
            ?repeat_migration,
            "After setting internal domain info"
        );

        let mut reload_required = false;

        // Kubidm: this is before the migrations, because they compute some memberships again, and
        // the log would not name those.
        if let Some(before) = memberships_before {
            memberof::correct_memberships(&mut write_txn, &before)?;
        }

        // If the database domain info is a lower version than our target level, we reload.
        if domain_info_version < domain_target_level {
            // if (domain_target_level - domain_info_version) > DOMAIN_MIGRATION_SKIPS {
            if domain_info_version < DOMAIN_MIGRATION_FROM_MIN {
                error!(
                    "UNABLE TO PROCEED. You are attempting a skip update which is NOT SUPPORTED."
                );
                error!(
                    "For more see: https://pando85.github.io/kubidm/master/support.html#upgrade-policy and https://pando85.github.io/kubidm/master/server_updates.html"
                );
                error!(domain_previous_version = ?domain_info_version, domain_target_version = ?domain_target_level, domain_migration_minimum_limit = ?DOMAIN_MIGRATION_FROM_MIN);
                return Err(OperationError::MG0008SkipUpgradeAttempted);
            }

            // Apply each step in order.
            for domain_target_level_step in domain_info_version..domain_target_level {
                // Rust has no way to do a range with the minimum excluded and the maximum
                // included, so we have to do min -> max which includes min and excludes max,
                // and by adding 1 we gett the same result.
                let domain_target_level_step = domain_target_level_step + 1;

                // Note that this triggers a reload for us, we don't need to manually determine if
                // one is needed or not.
                write_txn
                    .internal_apply_domain_migration(domain_target_level_step)
                    .map(|()| {
                        warn!(
                            "Domain level has been raised to {}",
                            domain_target_level_step
                        );
                    })?;
            }
        } else if domain_info_version > domain_target_level {
            // This is a DOWNGRADE which may not proceed.
            error!("UNABLE TO PROCEED. You are attempting a downgrade which is NOT SUPPORTED.");
            error!(
                "For more see: https://pando85.github.io/kubidm/master/support.html#upgrade-policy and https://pando85.github.io/kubidm/master/server_updates.html"
            );
            error!(domain_previous_version = ?domain_info_version, domain_target_version = ?domain_target_level);
            return Err(OperationError::MG0010DowngradeNotAllowed);
        } else if repeat_migration {
            // This forces pre-release versions to re-migrate each start up. This solves
            // the domain-version-sprawl issue so that during a development cycle we can
            // do a single domain version bump, and continue to extend the migrations
            // within that release cycle to contain what we require.
            //
            // If this is a pre-release build
            // AND
            // we are NOT in a test environment
            // AND
            // We did not already need a version migration as above
            //
            // Kubidm: a release does it once, on the database of a pre-release. It does not
            // undo what an administrator changed since the last start of that.
            if release_repeats_migration {
                warn!("This database was used by a pre-release. Repeating the migration of the current domain level once");
                write_txn.migration_leaves = ADMIN_CHANGES;
            }
            write_txn.domain_remigrate(DOMAIN_PREVIOUS_TGT_LEVEL)?;

            reload_required = true;
        }

        // If we are new enough to support patches, and we are lower than the target patch level
        // then a reload will be applied after we raise the patch level.
        if domain_patch_level < DOMAIN_TGT_PATCH_LEVEL {
            write_txn
                .internal_modify_uuid(
                    UUID_DOMAIN_INFO,
                    &ModifyList::new_purge_and_set(
                        Attribute::PatchLevel,
                        Value::new_uint32(DOMAIN_TGT_PATCH_LEVEL),
                    ),
                )
                .map(|()| {
                    warn!(
                        "Domain patch level has been raised to {}",
                        DOMAIN_TGT_PATCH_LEVEL
                    );
                })?;

            reload_required = true;
        };

        // Execute whatever operations we have batched up and ready to go. This is needed
        // to preserve ordering of the operations - if we reloaded after a remigrate then
        // we would have skipped the patch level fix which needs to have occurred *first*.
        if reload_required {
            write_txn.reload()?;
        }

        // Kubidm: the fork's schema is in memory, so a new version can index an attribute
        // that this database has no index table for, without any domain migration that
        // would reindex. Writing the attribute would then fail. This does not depend on
        // the extension level, as another replica may already have raised that. Replication
        // relies on this too: a pull does not rebuild the indexes.
        write_txn.reindex_if_outdated()?;

        // Kubidm: apply the fork's persistent extensions. They are versioned by their own
        // marker, never by the upstream domain or patch level: a database converted from
        // upstream at the target domain level runs no domain migration, but must still
        // receive them, and later extension levels must reach databases that already
        // have earlier ones. Only tests bootstrap below the target domain level, whose
        // schema and built-ins the extension levels rely on.
        if write_txn.get_domain_version() == DOMAIN_TGT_LEVEL {
            // The domain migrations, if any ran above, create a missing `idm_high_privilege`
            // again, without the members that the extension levels added.
            if db_domain_version < domain_target_level || repeat_migration {
                write_txn.kubidm_restore_extension_entries(db_extension_level)?;
            }
            // The domain migrations don't have the profiles of the extension levels.
            if release_repeats_migration {
                write_txn.kubidm_migrate_builtin_acp_batch(
                    "built-in access controls of the Kubidm extension levels",
                    kubidm_extension_access_control_profiles(db_extension_level),
                )?;
            }
            // New extension levels can add members.
            write_txn.migration_leaves = &[];
            write_txn.kubidm_apply_extension_migrations(db_extension_level)?;
            // Built-in access rules that a patch release changed: no level changes there,
            // so nothing above rewrites them.
            write_txn.kubidm_repair_builtin_acps(KUBIDM_CHANGED_BUILTIN_ACPS)?;
            write_txn.kubidm_complete_member_lists()?;
        } else {
            debug!("Skipping Kubidm extension migrations below the target domain level");
        }
        write_txn.upgrade_keeps = &[];
        write_txn.migration_leaves = &[];

        // Now set the db/domain devel taint flag to match our current release status
        // if it changes. This is what breaks the cycle of db taint from dev -> stable
        //
        // Kubidm: compare with what is stored. A release also stores that it is none, see
        // `release_repeats_migration`.
        if is_pre_release {
            warn!("Domain Development Taint mode is enabled");
        }
        if db_pre_release_mark != Some(is_pre_release) {
            write_txn.internal_modify_uuid(
                UUID_DOMAIN_INFO,
                &ModifyList::new_purge_and_set(
                    Attribute::DomainDevelopmentTaint,
                    Value::Bool(is_pre_release),
                ),
            )?;
        }

        // Kubidm: apply any pending reloads while still in the start up phase, where an
        // invalid stored access control profile is skipped rather than failing start up,
        // unless it is a built-in that was valid before the migrations above rewrote it,
        // see `acp_reload_rejects_invalid`. From `Running` on, every profile changed in a
        // transaction is validated strictly.
        write_txn.reload()?;

        // Kubidm: the stored profiles that start up skipped because they are invalid, to
        // report once start up succeeded. This is the only report of them at start up
        // (reloads report newly skipped profiles only once the server is running). A
        // skipped built-in profile is an error: the server is missing access it ships
        // with, until the profile is fixed.
        let (skipped_builtin, skipped_acps) =
            super::acp_skipped_report(&write_txn.get_accesscontrols().get_skipped_profiles());

        write_txn.kubidm_report_local_conflicts()?;
        write_txn.approval_gate_report_unapproved()?;

        // We are ready to run
        write_txn.set_phase(ServerPhase::Running);

        // Commit all changes, this also triggers the final reload, this should be a no-op
        // since we already did all the needed loads above.
        write_txn.commit()?;

        if skipped_builtin {
            error!(
                count = skipped_acps.len(),
                profiles = ?skipped_acps,
                "Some access control profiles, including built-in ones, are invalid and were skipped, they grant nothing until they are fixed or disabled"
            );
            // Kubidm: a re-migration repairs built-ins (see `kubidm_migrate_builtin_acp_batch`
            // and `kubidm_remigrate_extension_builtins`). Start up doesn't replace it:
            // release builds only migrate when the domain level changes (apart from the few
            // profiles in `KUBIDM_CHANGED_BUILTIN_ACPS`), and pre-release
            // builds re-run the domain migration of the current level on every start, which
            // leaves the profiles of the extension levels as they are.
            error!(
                "To repair the built-in access control profiles, run `kubidmd domain remigrate` on this server"
            );
        } else if !skipped_acps.is_empty() {
            warn!(
                count = skipped_acps.len(),
                profiles = ?skipped_acps,
                "Some access control profiles are invalid and were skipped, they grant nothing until they are fixed or disabled"
            );
        }

        debug!("Database version check and migrations success! ☀️  ");
        Ok(())
    }
}

/// Kubidm: the built-in access control profiles that only the extension levels up to
/// `level` install.
pub(crate) fn kubidm_extension_access_control_profiles(
    level: KubidmExtensionLevel,
) -> Vec<EntryInitNew> {
    let mut profiles = Vec::new();
    if level >= KUBIDM_EXTENSION_LEVEL_3 {
        profiles.extend(migration_data::dl14::kubidm_scim_provisioning_access_control_profiles());
    }
    if level >= KUBIDM_EXTENSION_LEVEL_4 {
        profiles.extend(migration_data::dl14::kubidm_extension_level_4_access_control_profiles());
    }
    if level >= KUBIDM_EXTENSION_LEVEL_5 {
        profiles.extend(migration_data::dl14::kubidm_extension_level_5_access_control_profiles());
    }
    if level >= KUBIDM_EXTENSION_LEVEL_7 {
        profiles.extend(migration_data::dl14::kubidm_extension_level_7_access_control_profiles());
    }
    profiles
}

/// Kubidm: the built-in accounts and groups at the target domain and extension level. A group
/// can be listed again to add members to it.
#[cfg(test)]
pub(super) fn kubidm_shipped_entries() -> Result<Vec<EntryInitNew>, OperationError> {
    // An upstream sync that raises the target must switch to the new level's migration data.
    const { assert!(DOMAIN_TGT_LEVEL == DOMAIN_LEVEL_1_13) };
    use migration_data::dl_1_13 as dl_target;

    let mut entries = dl_target::phase_5_builtin_admin_entries()?;
    entries.extend(dl_target::phase_6_builtin_non_admin_entries()?);
    entries.extend(kubidm_own_entries()?);
    Ok(entries)
}

/// Kubidm: the built-in accounts and groups that upstream does not ship, and the members that
/// Kubidm adds to a group of upstream.
fn kubidm_own_entries() -> Result<Vec<EntryInitNew>, OperationError> {
    let mut entries = migration_data::dl14::kubidm_builtin_entries()?;
    entries.extend(kubidm_extension_entries(KUBIDM_EXTENSION_TGT_LEVEL)?);
    Ok(entries)
}

/// Kubidm: the members of the [kubidm_own_entries], by group.
fn kubidm_own_members() -> Result<BTreeMap<Uuid, BTreeSet<Uuid>>, OperationError> {
    let mut shipped: BTreeMap<Uuid, BTreeSet<Uuid>> = BTreeMap::new();
    for entry in kubidm_own_entries()? {
        if let (Some(group), Some(members)) = (
            entry.get_uuid(),
            entry.get_ava_as_refuuid(Attribute::Member),
        ) {
            shipped.entry(group).or_default().extend(members);
        }
    }
    Ok(shipped)
}

/// Kubidm: the other built-in entries that only the extension levels up to `level` install.
pub(crate) fn kubidm_extension_entries(
    level: KubidmExtensionLevel,
) -> Result<Vec<EntryInitNew>, OperationError> {
    let mut entries = Vec::new();
    if level >= KUBIDM_EXTENSION_LEVEL_3 {
        entries.extend(migration_data::dl14::kubidm_scim_provisioning_entries()?);
    }
    if level >= KUBIDM_EXTENSION_LEVEL_5 {
        entries.extend(migration_data::dl14::kubidm_extension_level_5_entries()?);
    }
    if level >= KUBIDM_EXTENSION_LEVEL_6 {
        entries.extend(migration_data::dl14::kubidm_extension_level_6_entries()?);
    }
    Ok(entries)
}

impl QueryServerWriteTransaction<'_> {
    /// Kubidm: the extension level stored in the database, [KUBIDM_EXTENSION_LEVEL_0] if
    /// the marker entry does not exist, or is a tombstone. One in the recycle bin still has
    /// the level.
    pub(crate) fn kubidm_extension_level(
        &mut self,
    ) -> Result<KubidmExtensionLevel, OperationError> {
        match self.internal_search_all_uuid(UUID_KUBIDM_EXTENSION_INFO) {
            Ok(entry) => match entry.get_ava_single_uint32(Attribute::KubidmExtensionLevel) {
                Some(level) => Ok(level),
                None if entry.mask_tombstone().is_none() => {
                    error!(
                        "The Kubidm extension marker was deleted, so nothing stops an older Kubidm version from starting on this database. Don't start one. This ends at the first start after the tombstone of the marker is gone, about a week after it became one"
                    );
                    Ok(KUBIDM_EXTENSION_LEVEL_0)
                }
                None => {
                    // Schema requires the level, so this is damage. Re-running every
                    // (idempotent) level is the safe repair.
                    warn!("Kubidm extension marker has no level, treating it as level 0");
                    Ok(KUBIDM_EXTENSION_LEVEL_0)
                }
            },
            Err(OperationError::NoMatchingEntries) => Ok(KUBIDM_EXTENSION_LEVEL_0),
            Err(err) => Err(err),
        }
    }

    /// Kubidm: run, in order, every extension migration above `from_level` up to
    /// [KUBIDM_EXTENSION_TGT_LEVEL], then record the target level in the marker entry.
    /// Must run once the domain is at [DOMAIN_TGT_LEVEL], since the levels rely on its
    /// schema and built-ins. Each level is idempotent: a fresh database, or one that was
    /// converted before the marker existed, already has some or all of what it adds.
    #[instrument(level = "info", skip(self))]
    pub(crate) fn kubidm_apply_extension_migrations(
        &mut self,
        from_level: KubidmExtensionLevel,
    ) -> Result<(), OperationError> {
        if from_level > KUBIDM_EXTENSION_TGT_LEVEL {
            error!(
                from_level,
                "Refusing to downgrade the Kubidm extension level"
            );
            return Err(OperationError::MG0010DowngradeNotAllowed);
        }
        if from_level == KUBIDM_EXTENSION_TGT_LEVEL {
            return Ok(());
        }
        if self.get_domain_version() != DOMAIN_TGT_LEVEL {
            error!(
                domain_level = self.get_domain_version(),
                "Kubidm extension migrations require the target domain level"
            );
            return Err(OperationError::MG0009InvalidTargetLevelForBootstrap);
        }

        for level in (from_level + 1)..=KUBIDM_EXTENSION_TGT_LEVEL {
            match level {
                KUBIDM_EXTENSION_LEVEL_1 => self.kubidm_migrate_extension_level_1()?,
                KUBIDM_EXTENSION_LEVEL_2 => self.kubidm_migrate_extension_level_2()?,
                KUBIDM_EXTENSION_LEVEL_3 => self.kubidm_migrate_extension_level_3()?,
                KUBIDM_EXTENSION_LEVEL_4 => self.kubidm_migrate_extension_level_4()?,
                KUBIDM_EXTENSION_LEVEL_5 => self.kubidm_migrate_extension_level_5()?,
                KUBIDM_EXTENSION_LEVEL_6 => self.kubidm_migrate_extension_level_6()?,
                KUBIDM_EXTENSION_LEVEL_7 => self.kubidm_migrate_extension_level_7()?,
                // Only schema, which is in memory, and a value that is read either way.
                KUBIDM_EXTENSION_LEVEL_8 => {}
                _ => {
                    error!(
                        level,
                        "No migration is defined for this Kubidm extension level"
                    );
                    debug_assert!(false);
                    return Err(OperationError::MG0009InvalidTargetLevelForBootstrap);
                }
            }
            self.kubidm_set_extension_level(level)?;
            warn!("Kubidm extension level has been raised to {}", level);
        }
        self.reload()
    }

    /// Record `level` in the extension marker entry, creating it if needed. A tombstone can't
    /// record it: every start up then runs all levels, until the tombstone is purged.
    fn kubidm_set_extension_level(
        &mut self,
        level: KubidmExtensionLevel,
    ) -> Result<(), OperationError> {
        if let Some(marker) = self.kubidm_stored_builtin(UUID_KUBIDM_EXTENSION_INFO)? {
            if marker.mask_tombstone().is_none() {
                // Reading the level has logged the error.
                debug!(level, "Not recording the level in a tombstone");
                return Ok(());
            }
            // Also in the recycle bin.
            self.internal_modify(
                &filter_all!(f_eq(
                    Attribute::Uuid,
                    PartialValue::Uuid(UUID_KUBIDM_EXTENSION_INFO)
                )),
                &ModifyList::new_purge_and_set(
                    Attribute::KubidmExtensionLevel,
                    Value::new_uint32(level),
                ),
            )
        } else {
            self.internal_create(vec![entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::System.to_value()),
                (Attribute::Class, EntryClass::KubidmExtensionInfo.to_value()),
                (Attribute::Uuid, Value::Uuid(UUID_KUBIDM_EXTENSION_INFO)),
                (
                    Attribute::Description,
                    Value::new_utf8s("Kubidm extension migration level.")
                ),
                (Attribute::KubidmExtensionLevel, Value::new_uint32(level))
            )])
        }
    }

    /// Kubidm extension level 1: the initial fork built-ins. Domain migrations to 1.11,
    /// 1.12 and 1.13 install the same set, so this is a no-op for databases that ran one
    /// of them, and installs it on a database converted from upstream at the target
    /// domain level.
    fn kubidm_migrate_extension_level_1(&mut self) -> Result<(), OperationError> {
        self.internal_migrate_or_create_batch(
            "kubidm extension level 1 - built-in entries",
            migration_data::dl14::kubidm_builtin_entries()?,
        )?;
        self.kubidm_migrate_builtin_acp_batch(
            "kubidm extension level 1 - built-in access controls",
            migration_data::dl14::kubidm_builtin_access_control_profiles(),
        )?;
        self.kubidm_migrate_acp_manage_extension(
            "kubidm extension level 1 - access control management extension",
        )?;
        self.reload()
    }

    /// Apply the one upstream ACP that Kubidm extends, `idm_acp_acp_manage`, with the
    /// fork's extension of it, without rewriting all upstream built-ins or user-defined
    /// profiles.
    fn kubidm_migrate_acp_manage_extension(&mut self, msg: &str) -> Result<(), OperationError> {
        // Use the definition of the target domain level: an upstream sync that raises the
        // target must switch this to the new level's migration data.
        const { assert!(DOMAIN_TGT_LEVEL == DOMAIN_LEVEL_1_13) };
        let acps = migration_data::dl_1_13::phase_7_builtin_access_control_profiles()
            .into_iter()
            .filter(|entry| entry.get_uuid() == Some(UUID_IDM_ACP_ACP_MANAGE_V1))
            .collect();
        self.kubidm_migrate_builtin_acp_batch(msg, acps)
    }

    /// Kubidm extension level 2: the policy engine rework and step-up/time restriction management.
    ///
    /// - `idm_acp_acp_manage` also manages the step-up and time restriction attributes
    ///   of access control profiles (see `kubidm_patch_builtin_acp`).
    /// - The Policy Information Point framework is removed. A profile with an
    ///   `acp_receiver_pip_condition` only granted access to receivers whose external
    ///   attributes matched; without PIP no receiver can match, so it is disabled (it
    ///   granted nothing without a configured PIP either) and the condition is removed.
    ///   Removing only the condition would widen the profile to every receiver.
    /// - Grants of the retired attribute are removed from every profile, which includes
    ///   the fork's former extension of `idm_acp_acp_manage`.
    ///
    /// Idempotent, and a no-op on a database without PIP data (a fresh one, or one
    /// converted from upstream Kanidm).
    fn kubidm_migrate_extension_level_2(&mut self) -> Result<(), OperationError> {
        // First, extend idm_acp_acp_manage to manage step-up and time restriction attributes
        self.kubidm_migrate_acp_manage_extension(
            "kubidm extension level 2 - access control step-up and time restriction management",
        )?;

        // Then, handle PIP framework removal
        let retired = Attribute::AcpReceiverPipCondition;

        let with_condition = filter!(f_pres(retired.clone()));
        let disabled: Vec<String> = self
            .internal_search(with_condition.clone())?
            .iter()
            .map(|entry| {
                entry
                    .get_ava_single_iname(Attribute::Name)
                    .map(str::to_string)
                    .unwrap_or_else(|| entry.get_uuid().to_string())
            })
            .collect();
        if !disabled.is_empty() {
            warn!(
                profiles = ?disabled,
                "Kubidm extension level 2: disabling access control profiles with a retired PIP condition. Review them, remove the condition's intent from their receiver and re-enable them"
            );
            self.internal_modify(
                &with_condition,
                &ModifyList::new_list(vec![
                    Modify::Purged(retired.clone()),
                    Modify::Purged(Attribute::AcpEnable),
                    Modify::Present(Attribute::AcpEnable, Value::new_bool(false)),
                ]),
            )?;
        }

        let grant = PartialValue::new_iutf8(retired.as_str());
        for grant_attr in [
            Attribute::AcpSearchAttr,
            Attribute::AcpModifyRemovedAttr,
            Attribute::AcpModifyPresentAttr,
            Attribute::AcpCreateAttr,
        ] {
            self.internal_modify(
                &filter!(f_eq(grant_attr.clone(), grant.clone())),
                &ModifyList::new_remove(grant_attr, grant.clone()),
            )?;
        }

        self.reload()
    }

    /// Kubidm extension level 3: outbound SCIM provisioning. Creates the
    /// `idm_scim_provisioning_admins` group, adds it to `idm_high_privilege`, and creates
    /// the profile that lets it manage provisioning targets. Idempotent.
    fn kubidm_migrate_extension_level_3(&mut self) -> Result<(), OperationError> {
        self.internal_migrate_or_create_batch(
            "kubidm extension level 3 - outbound SCIM provisioning entries",
            migration_data::dl14::kubidm_scim_provisioning_entries()?,
        )?;
        self.kubidm_migrate_builtin_acp_batch(
            "kubidm extension level 3 - outbound SCIM provisioning access controls",
            migration_data::dl14::kubidm_scim_provisioning_access_control_profiles(),
        )?;
        self.reload()
    }

    /// Kubidm: after a domain migration, create the entries of the extension levels up to
    /// `level` that are gone, and add the privileged groups of these levels to
    /// `idm_high_privilege`, as the domain migrations do with its other members. Entries
    /// that exist are not changed.
    fn kubidm_restore_extension_entries(
        &mut self,
        level: KubidmExtensionLevel,
    ) -> Result<(), OperationError> {
        let mut entries = Vec::new();
        for entry in kubidm_extension_entries(level)? {
            // Without a class, it only adds members.
            let is_wanted = match entry.get_uuid() {
                Some(uuid) if entry.attribute_pres(Attribute::Class) => {
                    self.kubidm_stored_builtin(uuid)?.is_none()
                }
                _ => true,
            };
            if is_wanted {
                entries.push(entry);
            }
        }
        self.internal_migrate_or_create_batch(
            "built-in entries of the Kubidm extension levels",
            entries,
        )
    }

    /// Kubidm: restore the entries that only extension levels install, and rewrite their
    /// built-in access control profiles. The domain migrations don't have them, so without
    /// this `kubidmd domain remigrate` could not repair one, and would be refused for as long
    /// as a profile is invalid.
    pub(crate) fn kubidm_remigrate_extension_builtins(&mut self) -> Result<(), OperationError> {
        // They rely on the schema of the target level.
        if self.get_domain_version() != DOMAIN_TGT_LEVEL {
            return Ok(());
        }
        // A running server has applied all levels. A tombstone doesn't record that.
        let level = match self.kubidm_stored_builtin(UUID_KUBIDM_EXTENSION_INFO)? {
            Some(marker) if marker.mask_tombstone().is_none() => KUBIDM_EXTENSION_TGT_LEVEL,
            _ => self.kubidm_extension_level()?,
        };
        self.kubidm_restore_extension_entries(level)?;
        self.kubidm_migrate_builtin_acp_batch(
            "built-in access controls of the Kubidm extension levels",
            kubidm_extension_access_control_profiles(level),
        )
    }

    /// Apply a domain migration `to_level`. Errors if `to_level` is not greater than or equal to
    /// the active level.
    #[instrument(level = "debug", skip(self))]
    pub(crate) fn internal_apply_domain_migration(
        &mut self,
        to_level: u32,
    ) -> Result<(), OperationError> {
        self.internal_modify_uuid(
            UUID_DOMAIN_INFO,
            &ModifyList::new_purge_and_set(Attribute::Version, Value::new_uint32(to_level)),
        )
        .and_then(|()| self.reload())
    }

    fn internal_migrate_or_create_batch(
        &mut self,
        msg: &str,
        entries: Vec<EntryInitNew>,
    ) -> Result<(), OperationError> {
        let r: Result<(), _> = entries
            .into_iter()
            .try_for_each(|entry| self.internal_migrate_or_create(entry));

        if let Err(err) = r {
            error!(?err, msg);
            return Err(err);
        }

        Ok(())
    }

    /// Kubidm extension level 4: per-OAuth2-client sign-in policies. Their schema is in
    /// memory; this installs the access control profile that lets `idm_oauth2_admins`
    /// manage them. Idempotent.
    fn kubidm_migrate_extension_level_4(&mut self) -> Result<(), OperationError> {
        self.kubidm_migrate_builtin_acp_batch(
            "kubidm extension level 4 - sign-in policy access controls",
            migration_data::dl14::kubidm_extension_level_4_access_control_profiles(),
        )?;
        self.reload()
    }

    /// Kubidm extension level 5: administrator-managed rule-based (dynamic) groups.
    /// Installs `idm_dyngroup_admins`, adds it to `idm_high_privilege`, and installs the
    /// access control profile that lets it manage dynamic groups. Idempotent.
    fn kubidm_migrate_extension_level_5(&mut self) -> Result<(), OperationError> {
        self.internal_migrate_or_create_batch(
            "kubidm extension level 5 - dynamic group administrators",
            migration_data::dl14::kubidm_extension_level_5_entries()?,
        )?;
        self.kubidm_migrate_builtin_acp_batch(
            "kubidm extension level 5 - dynamic group access controls",
            migration_data::dl14::kubidm_extension_level_5_access_control_profiles(),
        )?;
        self.reload()
    }

    /// Kubidm extension level 6: access reviews. Installs `idm_access_review_admins` and adds
    /// it to `idm_high_privilege`. Idempotent.
    fn kubidm_migrate_extension_level_6(&mut self) -> Result<(), OperationError> {
        self.internal_migrate_or_create_batch(
            "kubidm extension level 6 - access review administrators",
            migration_data::dl14::kubidm_extension_level_6_entries()?,
        )?;
        self.reload()
    }

    /// Kubidm extension level 7: just-in-time privileged access. Its schema is in memory;
    /// this installs the access control profile that lets the entry managers of a high
    /// privilege group set its maximum grant duration. Idempotent.
    fn kubidm_migrate_extension_level_7(&mut self) -> Result<(), OperationError> {
        self.kubidm_migrate_builtin_acp_batch(
            "kubidm extension level 7 - just-in-time privileged access controls",
            migration_data::dl14::kubidm_extension_level_7_access_control_profiles(),
        )?;
        self.reload()
    }

    /// Kubidm: [Self::internal_migrate_or_create_batch] for built-in access control
    /// profiles. Before each profile is rewritten, the values of its stored entry that
    /// the current parser always rejects are removed, see
    /// [Self::kubidm_purge_unsupported_builtin_acp_values]. The generic rewrite keeps
    /// extra stored values, so without this a built-in made invalid by such a value (say,
    /// through replication) would stay skipped, and the values can not be removed in band
    /// (`idm_acp_acp_manage` does not grant them).
    fn kubidm_migrate_builtin_acp_batch(
        &mut self,
        msg: &str,
        entries: Vec<EntryInitNew>,
    ) -> Result<(), OperationError> {
        let r: Result<(), OperationError> = entries.into_iter().try_for_each(|mut entry| {
            migration_data::dl14::kubidm_patch_builtin_acp(&mut entry);
            // Before anything of the stored profile is removed.
            if !self.kubidm_prepare_builtin(&mut entry)? {
                return Ok(());
            }
            self.kubidm_purge_unsupported_builtin_acp_values(&entry)
                .and_then(|()| self.internal_migrate_or_create(entry))
        });

        if let Err(err) = r {
            error!(?err, msg);
            return Err(err);
        }

        Ok(())
    }

    /// Kubidm: before the shipped definition `builtin` of a built-in (system uuid range)
    /// access control profile is rewritten over its stored entry, remove from the stored
    /// entry the values (absent from the shipped definition) that would break that rewrite
    /// or the parse of the result. A value the shipped definition has is never removed: a
    /// shipped definition that the parser rejects must still fail loudly. The values are:
    ///
    /// - values that `AccessControlProfile::try_from` and the per kind parsers
    ///   (`access/profiles.rs`) always reject, so they can never be a working
    ///   customisation:
    ///   - the `access_control_receiver_delegated` class, which is unsupported, with
    ///     `acp_receiver_delegated`. The class also excludes the group receiver of the
    ///     shipped definition, so the rewrite would otherwise fail;
    ///   - `memberof` and `directmemberof` in `acp_create_attr`, which are server
    ///     maintained (the rewrite also replaces `acp_create_attr` outright when the
    ///     shipped definition has it);
    /// - values that DO parse, and so may be a deliberate administrator customisation, but
    ///   exclude what the shipped definition restores. Removing them reverts that
    ///   customisation to the shipped definition: the shipped values win, and the removal
    ///   is logged at error level so that it is not silent:
    ///   - on a built-in that receives through a group, the
    ///     `access_control_receiver_entry_manager` class (an entry manager receiver),
    ///     which excludes the group receiver;
    ///   - on a built-in that receives through an entry manager, the
    ///     `access_control_receiver_group` class (a group receiver) with its receivers,
    ///     which excludes the entry manager receiver;
    ///   - on a built-in that targets a scope, the `access_control_target_delegated_scope`
    ///     class (a delegated target scope), which excludes the target scope;
    /// - with either delegated class removed, the delegated scope, template and grantor
    ///   attributes, unless a delegated class remains (only those classes allow them).
    ///
    /// Any other stored value, valid or not, is left to the upstream rewrite, which keeps
    /// administrator customisations of built-ins that do not conflict with the shipped
    /// definition. The other parser rejections of a built-in (a missing receiver group,
    /// target scope or name, or a target scope that does not validate) are repaired by the
    /// rewrite of the shipped values.
    fn kubidm_purge_unsupported_builtin_acp_values(
        &mut self,
        builtin: &EntryInitNew,
    ) -> Result<(), OperationError> {
        let Some(uuid) = builtin.get_uuid() else {
            return Ok(());
        };
        if uuid >= DYNAMIC_RANGE_MINIMUM_UUID
            || !builtin
                .attribute_equality(Attribute::Class, &EntryClass::AccessControlProfile.into())
        {
            return Ok(());
        }

        let stored = match self.internal_search_uuid(uuid) {
            Ok(stored) => stored,
            Err(OperationError::NoMatchingEntries) => return Ok(()),
            Err(err) => return Err(err),
        };

        let stored_only = |attr: &Attribute, pv: &PartialValue| {
            stored.attribute_equality(attr, pv) && !builtin.attribute_equality(attr, pv)
        };
        let stored_only_attr =
            |attr: &Attribute| stored.attribute_pres(attr) && !builtin.attribute_pres(attr);
        let has_class = |class: EntryClass| {
            let class = PartialValue::from(class);
            stored.attribute_equality(Attribute::Class, &class)
                || builtin.attribute_equality(Attribute::Class, &class)
        };

        let builtin_has_class = |class: EntryClass| {
            builtin.attribute_equality(Attribute::Class, &PartialValue::from(class))
        };

        let mut mods = Vec::new();
        let receiver_delegated = PartialValue::from(EntryClass::AccessControlReceiverDelegated);
        let remove_receiver_delegated = stored_only(&Attribute::Class, &receiver_delegated);
        if remove_receiver_delegated {
            mods.push(Modify::Removed(Attribute::Class, receiver_delegated));
        }
        // An entry manager receiver excludes the group receiver the rewrite restores.
        let receiver_entry_manager =
            PartialValue::from(EntryClass::AccessControlReceiverEntryManager);
        if builtin_has_class(EntryClass::AccessControlReceiverGroup)
            && stored_only(&Attribute::Class, &receiver_entry_manager)
        {
            mods.push(Modify::Removed(Attribute::Class, receiver_entry_manager));
        }
        // And a group receiver excludes the entry manager receiver.
        let receiver_group = PartialValue::from(EntryClass::AccessControlReceiverGroup);
        if builtin_has_class(EntryClass::AccessControlReceiverEntryManager)
            && stored_only(&Attribute::Class, &receiver_group)
        {
            mods.push(Modify::Removed(Attribute::Class, receiver_group));
            // Only the group receiver class allows these.
            for attr in [Attribute::AcpReceiverGroup, Attribute::AcpReceiver] {
                if stored_only_attr(&attr) {
                    mods.push(Modify::Purged(attr));
                }
            }
        }
        // A delegated target excludes the target scope the rewrite restores.
        let target_delegated = PartialValue::from(EntryClass::AccessControlTargetDelegatedScope);
        let remove_target_delegated = builtin_has_class(EntryClass::AccessControlTargetScope)
            && stored_only(&Attribute::Class, &target_delegated);
        if remove_target_delegated {
            mods.push(Modify::Removed(Attribute::Class, target_delegated));
        }
        // The delegated scope attributes are only allowed by the two delegated classes:
        // once neither remains, remove them as well.
        let delegated_class_remains = (has_class(EntryClass::AccessControlReceiverDelegated)
            && !remove_receiver_delegated)
            || (has_class(EntryClass::AccessControlTargetDelegatedScope)
                && !remove_target_delegated);
        if (remove_receiver_delegated || remove_target_delegated) && !delegated_class_remains {
            for attr in [
                Attribute::DelegatedScopeGroup,
                Attribute::DelegatedScopeFilter,
                Attribute::DelegatedRoleTemplate,
                Attribute::DelegatedBy,
            ] {
                if stored_only_attr(&attr) {
                    mods.push(Modify::Purged(attr));
                }
            }
        }
        if stored_only_attr(&Attribute::AcpReceiverDelegated) {
            mods.push(Modify::Purged(Attribute::AcpReceiverDelegated));
        }
        for attr in [Attribute::MemberOf, Attribute::DirectMemberOf] {
            let attr = PartialValue::new_iutf8(attr.as_str());
            if stored_only(&Attribute::AcpCreateAttr, &attr) {
                mods.push(Modify::Removed(Attribute::AcpCreateAttr, attr));
            }
        }

        if mods.is_empty() {
            return Ok(());
        }

        error!(
            %uuid,
            name = ?stored.get_ava_single_iname(Attribute::Name),
            ?mods,
            "Removing values that are never valid, or that conflict with the shipped \
             definition (reverting an administrator customisation), from a built-in access \
             control profile"
        );
        self.internal_modify_uuid(uuid, &ModifyList::new_list(mods))
    }

    #[instrument(level = "debug", skip_all)]
    /// - If the thing exists:
    ///   - Ensure the set of attributes match and are present
    ///     (but don't delete multivalue, or extended attributes in the situation.
    /// - If not:
    ///   - Create the entry
    ///
    /// This will extra classes an attributes alone!
    ///
    /// NOTE: `gen_modlist*` IS schema aware and will handle multivalue correctly!
    fn internal_migrate_or_create(
        &mut self,
        e: Entry<EntryInit, EntryNew>,
    ) -> Result<(), OperationError> {
        // NOTE: Ignoring an attribute only affects the migration phase, not create.
        self.internal_migrate_or_create_ignore_attrs(
            e,
            &[
                // If the credential type is present, we don't want to touch it.
                Attribute::CredentialTypeMinimum,
            ],
        )
    }

    #[instrument(level = "debug", skip_all)]
    fn internal_delete_batch(
        &mut self,
        msg: &str,
        entries: Vec<Uuid>,
    ) -> Result<(), OperationError> {
        let filter = entries
            .into_iter()
            .map(|uuid| f_eq(Attribute::Uuid, PartialValue::Uuid(uuid)))
            .collect();

        // Don't attempt to delete already removed entries that are in the recycle bin.
        let filter = filter!(f_or(filter));

        let result = self.internal_delete(&filter);

        match result {
            Ok(_) | Err(OperationError::NoMatchingEntries) => Ok(()),
            Err(err) => {
                error!(?err, msg);
                Err(err)
            }
        }
    }

    /// Kubidm: [QueryServerWriteTransaction::internal_modify] for a migration that runs more
    /// than once: on every replica, and at every start of a pre-release. Only attributes whose
    /// value it really changes get a new change id. Otherwise the unchanged value would be the
    /// newest one, and replace what was changed on another replica in the meantime, such as
    /// the members of a built-in group. Keep this on an upstream sync, see "Migrations and
    /// Change Identifiers" in replication_design_and_notes.md.
    ///
    /// The attributes of a group in `upgrade_keeps` keep their change id even if the migration
    /// changes them, such as a member list that it extends. That is for an upgrade to a new
    /// domain level and for the first start on an upstream database, which every replica runs on
    /// its own: they all add the same shipped members. With a new change id, the last replica
    /// would replace what an administrator changed on those that were upgraded before it. The
    /// other migrations can run on a single replica: there the change has to replicate. See
    /// also `kubidm_complete_member_lists`.
    ///
    /// The entries still pass all plugins, and are written and reloaded as before.
    fn kubidm_migrate_modify(
        &mut self,
        filter: &Filter<FilterInvalid>,
        modlist: &ModifyList<ModifyInvalid>,
    ) -> Result<(), OperationError> {
        let filter = filter
            .validate(self.get_schema())
            .map_err(OperationError::SchemaViolation)?;
        let modlist = modlist
            .validate(self.get_schema())
            .map_err(OperationError::SchemaViolation)?;
        let me = ModifyEvent::new_internal(filter, modlist);
        let Some(mut partial) = self.modify_pre_apply(&me)? else {
            return Ok(());
        };
        for (pre, post) in partial
            .pre_candidates
            .iter()
            .zip(partial.norm_cand.iter_mut())
        {
            let is_group = post.attribute_equality(Attribute::Class, &EntryClass::Group.into());
            let also = if is_group { self.upgrade_keeps } else { &[] };
            post.keep_change_ids_of_unchanged(pre, also);
        }
        self.modify_apply(partial)
    }

    /// Add the members that Kubidm ships and that a list lacks although it went through an
    /// upgrade, and keep its change id. As the upgrade does the same (see
    /// `kubidm_migrate_modify`), the lists of two replicas can differ under one change id, which
    /// replication does not repair:
    ///
    /// - The other replica was upgraded with a version that ships more members.
    /// - The other replica was the first one on Kubidm, and this one received the marker of the
    ///   extension level from it while it still ran upstream. So it skips those migrations.
    ///
    /// A list that is older than the marker had all these members after the upgrade, and a member
    /// that an administrator removed since then makes the list newer.
    ///
    /// Never add a member that upstream ships: an administrator can have removed it before the
    /// first start of Kubidm. That list is older than the marker too, so this would give back
    /// access that was removed.
    pub(crate) fn kubidm_complete_member_lists(&mut self) -> Result<(), OperationError> {
        let Some(marker) = self.kubidm_stored_builtin(UUID_KUBIDM_EXTENSION_INFO)? else {
            return Ok(());
        };
        if marker.mask_tombstone().is_none() {
            return Ok(());
        }
        let upgraded_at = *marker.get_changestate().at();

        let keep_before = std::mem::replace(&mut self.upgrade_keeps, &[Attribute::Member]);
        for (group, members) in kubidm_own_members()? {
            let stored = match self.internal_search_uuid(group) {
                Ok(stored) => stored,
                // Deleted.
                Err(OperationError::NoMatchingEntries) => continue,
                Err(err) => return Err(err),
            };
            let is_older = stored
                .get_changestate()
                .get_attr_cid(&Attribute::Member)
                .is_some_and(|cid| *cid < upgraded_at);
            if !is_older {
                continue;
            }
            let mut mods = Vec::new();
            for member in members {
                if !stored.attribute_equality(Attribute::Member, &PartialValue::Refer(member))
                    && self.internal_exists_uuid(member)?
                {
                    mods.push(Modify::Present(Attribute::Member, Value::ReferN(member)));
                }
            }
            if !mods.is_empty() {
                warn!(
                    %group,
                    count = mods.len(),
                    "A built-in group lacked members that Kubidm ships since the upgrade, adding them"
                );
                self.kubidm_migrate_modify(
                    &filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(group))),
                    &ModifyList::new_list(mods),
                )?;
            }
        }
        self.upgrade_keeps = keep_before;
        Ok(())
    }

    /// Apply changes as a plugin does in an upgrade to a new domain level.
    #[cfg(test)]
    pub(crate) fn kubidm_apply_as_upgrade(
        &mut self,
        changes: Vec<(std::sync::Arc<EntrySealedCommitted>, EntryInvalidCommitted)>,
    ) {
        self.upgrade_keeps = LEVEL_UPGRADE_KEEPS;
        self.internal_apply_writable(changes).expect("apply");
        self.upgrade_keeps = &[];
    }

    /// Change an entry as an upgrade to a new domain level does it.
    #[cfg(test)]
    pub(crate) fn kubidm_modify_as_upgrade(&mut self, uuid: Uuid, modify: Vec<Modify>) {
        self.upgrade_keeps = LEVEL_UPGRADE_KEEPS;
        self.kubidm_migrate_modify(
            &filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(uuid))),
            &ModifyList::new_list(modify),
        )
        .expect("modify");
        self.upgrade_keeps = &[];
    }

    /// This is the same as [QueryServerWriteTransaction::internal_migrate_or_create]
    /// but it will ignore the specified list of attributes, so that if an admin has
    /// modified those values then we don't stomp them.
    #[instrument(level = "trace", skip_all)]
    fn internal_migrate_or_create_ignore_attrs(
        &mut self,
        mut e: Entry<EntryInit, EntryNew>,
        attrs: &[Attribute],
    ) -> Result<(), OperationError> {
        debug!("operating on {:?}", e.get_display_id());
        trace!(?e, ?attrs);

        // Kubidm: a deleted built-in entry must not stop the migration.
        if !self.kubidm_prepare_builtin(&mut e)? {
            return Ok(());
        }

        let Some(filt) = e.filter_from_attrs(&[Attribute::Uuid]) else {
            return Err(OperationError::FilterGeneration);
        };

        trace!("search {:?}", filt);

        let results = self.internal_search(filt.clone())?;

        if results.is_empty() {
            // The entry does not exist. Create it.

            // If there are create-once members, set them up now.
            if let Some(members_create_once) = e.pop_ava(Attribute::MemberCreateOnce) {
                if let Some(members) = e.get_ava_mut(Attribute::Member) {
                    // Merge
                    members.merge(&members_create_once).inspect_err(|err| {
                        error!(?err, "Unable to merge member sets, mismatched types?");
                    })?;
                } else {
                    // Just push
                    e.set_ava_set(&Attribute::Member, members_create_once);
                }
            };

            self.internal_create(vec![e])
        } else if results.len() == 1 {
            // Kubidm: it may be in the recycle bin, and stays there. A definition without a
            // class only adds values to an entry that has its own definition.
            if e.attribute_pres(Attribute::Class) {
                super::builtin_missing::report_recycled_builtins(&results);
            }

            // This is always ignored during migration.
            e.remove_ava(&Attribute::MemberCreateOnce);

            // For each ignored attr, we remove it from entry.
            for attr in attrs.iter() {
                e.remove_ava(attr);
            }

            // Kubidm: but complete an entry that this migration has just created.
            if results
                .iter()
                .all(|stored| stored.get_changestate().at() != self.get_cid())
            {
                for attr in self.migration_leaves {
                    e.remove_ava(attr);
                }
            }

            // If the thing is subset, pass
            match e.gen_modlist_assert(&self.schema) {
                // Kubidm: it only added what was removed above.
                Ok(modlist) if modlist.is_empty() => Ok(()),
                Ok(modlist) => {
                    // Apply to &results[0]
                    trace!(?modlist);
                    self.kubidm_migrate_modify(&filt, &modlist)
                }
                Err(e) => Err(OperationError::SchemaViolation(e)),
            }
        } else {
            admin_error!(
                "Invalid Result Set - Expected One Entry for {:?} - {:?}",
                filt,
                results
            );
            Err(OperationError::InvalidDbState)
        }
    }

    // Commented as an example of patch application
    /*
    /// Patch Application - This triggers a one-shot fixup task for issue #3178
    /// to force access controls to re-migrate in existing databases so that they're
    /// content matches expected values.
    #[instrument(level = "info", skip_all)]
    pub(crate) fn migrate_domain_patch_level_2(&mut self) -> Result<(), OperationError> {
        admin_warn!("applying domain patch 2.");

        debug_assert!(*self.phase >= ServerPhase::SchemaReady);

        let idm_data = migration_data::dl9::phase_7_builtin_access_control_profiles();

        idm_data
            .into_iter()
            .try_for_each(|entry| self.internal_migrate_or_create(entry))
            .map_err(|err| {
                error!(?err, "migrate_domain_patch_level_2 -> Error");
                err
            })?;

        self.reload()?;

        Ok(())
    }
    */

    /// Migration domain level 11 to 12 (1.8.0)
    #[instrument(level = "info", skip_all)]
    pub(crate) fn migrate_domain_11_to_12(&mut self) -> Result<(), OperationError> {
        if !cfg!(test) && DOMAIN_TGT_LEVEL < DOMAIN_LEVEL_11 {
            error!("Unable to raise domain level from 11 to 12.");
            return Err(OperationError::MG0004DomainLevelInDevelopment);
        }

        // =========== Apply changes ==============
        self.internal_migrate_or_create_batch(
            "phase 1 - schema attrs",
            migration_data::dl12::phase_1_schema_attrs(),
        )?;

        self.internal_migrate_or_create_batch(
            "phase 2 - schema classes",
            migration_data::dl12::phase_2_schema_classes(),
        )?;

        // Reload for the new schema.
        self.reload()?;

        // Since we just loaded in a ton of schema, lets reindex it in case we added
        // new indexes, or this is a bootstrap and we have no indexes yet.
        self.reindex(false)?;

        // Set Phase
        // Indicate the schema is now ready, which allows dyngroups to work when they
        // are created in the next phase of migrations.
        self.set_phase(ServerPhase::SchemaReady);

        self.internal_migrate_or_create_batch(
            "phase 3 - key provider",
            migration_data::dl12::phase_3_key_provider(),
        )?;

        // Reload for the new key providers
        self.reload()?;

        self.internal_migrate_or_create_batch(
            "phase 4 - system entries",
            migration_data::dl12::phase_4_system_entries(),
        )?;

        // Reload for the new system entries
        self.reload()?;

        // Domain info is now ready and reloaded, we can proceed.
        self.set_phase(ServerPhase::DomainInfoReady);

        // Bring up the IDM entries.
        self.internal_migrate_or_create_batch(
            "phase 5 - builtin admin entries",
            migration_data::dl12::phase_5_builtin_admin_entries()?,
        )?;

        self.internal_migrate_or_create_batch(
            "phase 6 - builtin not admin entries",
            migration_data::dl12::phase_6_builtin_non_admin_entries()?,
        )?;

        self.internal_migrate_or_create_batch(
            "phase 7 - builtin access control profiles",
            migration_data::dl12::phase_7_builtin_access_control_profiles(),
        )?;

        self.reload()?;

        // Cleanup any leftover id keys
        let modlist = ModifyList::new_purge(Attribute::IdVerificationEcKey);
        let filter = filter_all!(f_pres(Attribute::IdVerificationEcKey));

        self.internal_modify(&filter, &modlist)?;

        Ok(())
    }

    /// Migration domain level 12 to 13 (1.9.0)
    #[instrument(level = "info", skip_all)]
    pub(crate) fn migrate_domain_12_to_13(&mut self) -> Result<(), OperationError> {
        if !cfg!(test) && DOMAIN_TGT_LEVEL < DOMAIN_LEVEL_12 {
            error!("Unable to raise domain level from 12 to 13.");
            return Err(OperationError::MG0004DomainLevelInDevelopment);
        }

        // =========== Apply changes ==============
        self.internal_migrate_or_create_batch(
            "phase 1 - schema attrs",
            migration_data::dl13::phase_1_schema_attrs(),
        )?;

        self.internal_migrate_or_create_batch(
            "phase 2 - schema classes",
            migration_data::dl13::phase_2_schema_classes(),
        )?;

        // Reload for the new schema.
        self.reload()?;

        // Since we just loaded in a ton of schema, lets reindex it in case we added
        // new indexes, or this is a bootstrap and we have no indexes yet.
        self.reindex(false)?;

        // Set Phase
        // Indicate the schema is now ready, which allows dyngroups to work when they
        // are created in the next phase of migrations.
        self.set_phase(ServerPhase::SchemaReady);

        self.internal_migrate_or_create_batch(
            "phase 3 - key provider",
            migration_data::dl13::phase_3_key_provider(),
        )?;

        // Reload for the new key providers
        self.reload()?;

        self.internal_migrate_or_create_batch(
            "phase 4 - system entries",
            migration_data::dl13::phase_4_system_entries(),
        )?;

        // Reload for the new system entries
        self.reload()?;

        // Domain info is now ready and reloaded, we can proceed.
        self.set_phase(ServerPhase::DomainInfoReady);

        // Bring up the IDM entries.
        self.internal_migrate_or_create_batch(
            "phase 5 - builtin admin entries",
            migration_data::dl13::phase_5_builtin_admin_entries()?,
        )?;

        self.internal_migrate_or_create_batch(
            "phase 6 - builtin not admin entries",
            migration_data::dl13::phase_6_builtin_non_admin_entries()?,
        )?;

        self.internal_migrate_or_create_batch(
            "phase 7 - builtin access control profiles",
            migration_data::dl13::phase_7_builtin_access_control_profiles(),
        )?;

        self.internal_delete_batch(
            "phase 8 - delete UUIDS",
            migration_data::dl13::phase_8_delete_uuids(),
        )?;

        self.reload()?;

        Ok(())
    }

    /// Migration domain level 13 to 14 (1.10.0)
    #[instrument(level = "info", skip_all)]
    pub(crate) fn migrate_domain_13_to_14(&mut self) -> Result<(), OperationError> {
        if !cfg!(test) && DOMAIN_TGT_LEVEL < DOMAIN_LEVEL_13 {
            error!("Unable to raise domain level from 13 to 14.");
            return Err(OperationError::MG0004DomainLevelInDevelopment);
        }

        // =========== Apply changes ==============
        self.internal_migrate_or_create_batch(
            &format!("phase 1 - schema attrs target {}", DOMAIN_TGT_LEVEL),
            migration_data::dl14::phase_1_schema_attrs(),
        )?;

        self.internal_migrate_or_create_batch(
            "phase 2 - schema classes",
            migration_data::dl14::phase_2_schema_classes(),
        )?;

        // Reload for the new schema.
        self.reload()?;

        // Since we just loaded in a ton of schema, lets reindex it in case we added
        // new indexes, or this is a bootstrap and we have no indexes yet.
        self.reindex(false)?;

        // Set Phase
        // Indicate the schema is now ready, which allows dyngroups to work when they
        // are created in the next phase of migrations.
        self.set_phase(ServerPhase::SchemaReady);

        self.internal_migrate_or_create_batch(
            "phase 3 - key provider",
            migration_data::dl14::phase_3_key_provider(),
        )?;

        // Reload for the new key providers
        self.reload()?;

        self.internal_migrate_or_create_batch(
            "phase 4 - dl14 system entries",
            migration_data::dl14::phase_4_system_entries(),
        )?;

        // Reload for the new system entries
        self.reload()?;

        // Domain info is now ready and reloaded, we can proceed.
        self.set_phase(ServerPhase::DomainInfoReady);

        // Bring up the IDM entries.
        self.internal_migrate_or_create_batch(
            "phase 5 - builtin admin entries",
            migration_data::dl14::phase_5_builtin_admin_entries()?,
        )?;

        self.internal_migrate_or_create_batch(
            "phase 6 - builtin not admin entries",
            migration_data::dl14::phase_6_builtin_non_admin_entries()?,
        )?;

        self.internal_migrate_or_create_batch(
            "phase 7 - builtin access control profiles",
            migration_data::dl14::phase_7_builtin_access_control_profiles(),
        )?;

        self.internal_delete_batch(
            "phase 8 - delete UUIDS",
            migration_data::dl14::phase_8_delete_uuids(),
        )?;

        self.reload()?;

        // Default PasswordChangedTime to UNIX_EPOCH
        let filter = filter_all!(f_and!([
            f_eq(Attribute::Class, EntryClass::Person.into()),
            f_andnot(f_pres(Attribute::PasswordChangedTime)),
        ]));
        let modlist = ModifyList::new_purge_and_set(
            Attribute::PasswordChangedTime,
            Value::DateTime(time::OffsetDateTime::UNIX_EPOCH),
        );
        self.internal_modify(&filter, &modlist)?;

        Ok(())
    }

    pub(crate) fn migrate_schema_1_11(&mut self) -> Result<(), OperationError> {
        // Flag that the schema changes - this is important because now that the
        // schema is in memory only, the on-disk triggers won't fire now.
        self.force_schema_reload();

        let mut all_attrs = migration_data::dl15::phase_1_schema_attrs();
        let mut all_classes = migration_data::dl15::phase_2_schema_classes();

        // Kubidm fork-only schema (delegation, step-up reauth, ACP time restrictions,
        // time-bounded grants, OAuth2 federation, approvals). Chained last so the fork's
        // overrides win.
        all_attrs.extend(crate::schema::kubidm_schema_attributes());
        all_classes.extend(crate::schema::kubidm_schema_classes());
        crate::schema::kubidm_extend_upstream_classes(&mut all_classes);

        self.schema.extend_in_memory(all_attrs, all_classes)
    }

    /// Migration domain level 14 to 15 (1.11.0)
    #[instrument(level = "info", skip_all)]
    pub(crate) fn migrate_domain_1_10_to_1_11(&mut self) -> Result<(), OperationError> {
        if !cfg!(test) && DOMAIN_TGT_LEVEL < DOMAIN_LEVEL_14 {
            error!(
                "Unable to raise domain level from {} to {}.",
                DOMAIN_LEVEL_14, DOMAIN_LEVEL_1_11
            );
            return Err(OperationError::MG0004DomainLevelInDevelopment);
        }

        // =========== Apply changes ==============
        self.migrate_schema_1_11()?;

        // Reload for the new schema.
        self.reload()?;

        // Since we just loaded in a ton of schema, lets reindex it in case we added
        // new indexes, or this is a bootstrap and we have no indexes yet.
        self.reindex(false)?;

        self.delete_db_stored_schema()?;

        // Set Phase
        // Indicate the schema is now ready, which allows dyngroups to work when they
        // are created in the next phase of migrations.
        self.set_phase(ServerPhase::SchemaReady);

        self.internal_migrate_or_create_batch(
            "phase 3 - key provider",
            migration_data::dl15::phase_3_key_provider(),
        )?;

        // Reload for the new key providers
        self.reload()?;

        self.internal_migrate_or_create_batch(
            "phase 4 - dl15 system entries",
            migration_data::dl15::phase_4_system_entries(),
        )?;

        // Reload for the new system entries
        self.reload()?;

        // Domain info is now ready and reloaded, we can proceed.
        self.set_phase(ServerPhase::DomainInfoReady);

        // Bring up the IDM entries.
        self.internal_migrate_or_create_batch(
            "phase 5 - builtin admin entries",
            migration_data::dl15::phase_5_builtin_admin_entries()?,
        )?;

        self.internal_migrate_or_create_batch(
            "phase 6 - builtin not admin entries",
            migration_data::dl15::phase_6_builtin_non_admin_entries()?,
        )?;

        // Kubidm fork builtin entries (delegated roles, approval admins group). The
        // upstream entry lists for this level do not contain them.
        //
        // Kubidm: this domain migration is the only place that creates them (and the
        // idm_high_privilege membership) in an existing database. That is enough because no
        // released fork version targets DL 1.12 (released databases reach it through the
        // 1.11 -> 1.12 migration), and pre-release builds re-run the migrations of the
        // current level on every start (development taint). Once a release targets 1.12,
        // fork builtins added later need a migration of their own.
        self.internal_migrate_or_create_batch(
            "phase 6 - kubidm builtin entries",
            migration_data::dl14::kubidm_builtin_entries()?,
        )?;

        self.kubidm_migrate_builtin_acp_batch(
            "phase 7 - builtin access control profiles",
            migration_data::dl15::phase_7_builtin_access_control_profiles(),
        )?;

        self.kubidm_migrate_builtin_acp_batch(
            "phase 7 - kubidm builtin access control profiles",
            migration_data::dl14::kubidm_builtin_access_control_profiles(),
        )?;

        self.internal_delete_batch(
            "phase 8 - delete UUIDS",
            migration_data::dl15::phase_8_delete_uuids(),
        )?;

        self.reload()?;

        // Default PasswordChangedTime to UNIX_EPOCH
        let filter = filter_all!(f_and!([
            f_eq(Attribute::Class, EntryClass::Person.into()),
            f_andnot(f_pres(Attribute::PasswordChangedTime)),
        ]));
        let modlist = ModifyList::new_purge_and_set(
            Attribute::PasswordChangedTime,
            Value::DateTime(time::OffsetDateTime::UNIX_EPOCH),
        );
        self.internal_modify(&filter, &modlist)?;

        Ok(())
    }

    /// Delete every `attributetype` and `classtype` entry stored in the database.
    ///
    /// From 1.11 the schema lives in memory and `reload_schema` never reads these
    /// entries, so they are inert. A fresh 1.11+ database has none, and removing
    /// them makes upgraded databases match. This includes custom schema created
    /// before 1.11, which is equally ignored from 1.11 onwards.
    ///
    /// 1.11.x releases matched these with `f_and` (no entry carries both classes),
    /// so they were never removed there. The 1.11 -> 1.12 migration calls this
    /// again to clean up databases upgraded by those releases.
    fn delete_db_stored_schema(&mut self) -> Result<(), OperationError> {
        let filter = filter!(f_or(vec![
            f_eq(Attribute::Class, EntryClass::ClassType.into()),
            f_eq(Attribute::Class, EntryClass::AttributeType.into()),
        ]));

        self.internal_delete_if_exists(&filter)
    }

    pub(crate) fn migrate_schema_1_12(&mut self) -> Result<(), OperationError> {
        // Flag that the schema changes - this is important because now that the
        // schema is in memory only, the on-disk triggers won't fire now.
        self.force_schema_reload();

        let mut all_attrs = migration_data::dl_1_12::phase_1_schema_attrs();
        let mut all_classes = migration_data::dl_1_12::phase_2_schema_classes();

        // Kubidm fork-only schema (delegation, step-up reauth, ACP time restrictions,
        // time-bounded grants, OAuth2 federation, approvals). Chained last so the fork's
        // overrides win.
        all_attrs.extend(crate::schema::kubidm_schema_attributes());
        all_classes.extend(crate::schema::kubidm_schema_classes());
        crate::schema::kubidm_extend_upstream_classes(&mut all_classes);

        self.schema.extend_in_memory(all_attrs, all_classes)
    }

    /// Migration domain level 1.11 to 1.12
    #[instrument(level = "info", skip_all)]
    pub(crate) fn migrate_domain_1_11_to_1_12(&mut self) -> Result<(), OperationError> {
        if !cfg!(test) && DOMAIN_TGT_LEVEL < DOMAIN_LEVEL_1_12 {
            error!("Unable to raise domain level from 1_11 to 1_12.");
            return Err(OperationError::MG0004DomainLevelInDevelopment);
        }

        use migration_data::dl_1_12 as dl_target;

        if self.get_phase() >= ServerPhase::DomainInfoReady {
            // Rewrite all entries in place to cause them to re-write their on disk format.
            let filter = filter_all!(f_or!([
                // Uuid
                f_pres(Attribute::DomainUuid),
                f_pres(Attribute::InMemoriam),
                f_pres(Attribute::OAuth2AccountCredentialUuid),
                f_pres(Attribute::Uuid),
                f_pres(Attribute::CascadeDeleted),
                // Refer
                f_pres(Attribute::KeyProvider),
                f_pres(Attribute::LinkedGroup),
                f_pres(Attribute::SyncParentUuid),
                f_pres(Attribute::Refers),
                f_pres(Attribute::OAuth2AccountProvider),
                f_pres(Attribute::EntryManagedBy),
                // kubidm refer
                f_pres(Attribute::AcpReceiverDelegated),
                f_pres(Attribute::DelegatedScopeGroup),
                f_pres(Attribute::DelegatedBy),
                f_pres(Attribute::DelegatedRoleTemplate),
                // kubidm single value Url / Iutf8 / Iname (OAuth2 federation, DL14)
                f_pres(Attribute::OAuth2Issuer),
                f_pres(Attribute::OAuth2JwksUri),
                f_pres(Attribute::OAuth2UserinfoEndpoint),
                f_pres(Attribute::OAuth2LinkPolicy),
                f_pres(Attribute::OAuth2FederationId),
                // Iutf8
                f_pres(Attribute::LoginShell),
                f_pres(Attribute::DomainLdapBasedn),
                f_pres(Attribute::AttributeName),
                f_pres(Attribute::ClassName),
                f_pres(Attribute::SyncExternalId),
                // Iname
                f_pres(Attribute::DomainName),
                f_pres(Attribute::OAuth2RsName),
                f_pres(Attribute::Name),
                // Url
                f_pres(Attribute::ApplicationUrl),
                f_pres(Attribute::OAuth2RsOriginLanding),
                f_pres(Attribute::OAuth2TokenEndpoint),
                f_pres(Attribute::SyncCredentialPortal),
                f_pres(Attribute::OAuth2AuthorisationEndpoint),
                f_pres(Attribute::OAuth2TokenIntrospectEndpoint),
            ]));

            let mut entries = self.internal_search_writeable(&filter)?;

            // Migrate the formerly multivalue types to single value types.
            for (_, entry) in entries.iter_mut() {
                for attr in [
                    // Uuid
                    Attribute::DomainUuid,
                    Attribute::InMemoriam,
                    Attribute::OAuth2AccountCredentialUuid,
                    Attribute::Uuid,
                    Attribute::CascadeDeleted,
                    // Refer
                    Attribute::KeyProvider,
                    Attribute::LinkedGroup,
                    Attribute::SyncParentUuid,
                    Attribute::Refers,
                    Attribute::OAuth2AccountProvider,
                    Attribute::EntryManagedBy,
                    // kubidm refer
                    Attribute::AcpReceiverDelegated,
                    Attribute::DelegatedScopeGroup,
                    Attribute::DelegatedBy,
                    Attribute::DelegatedRoleTemplate,
                    // kubidm single value Url / Iutf8 / Iname (OAuth2 federation, DL14)
                    Attribute::OAuth2Issuer,
                    Attribute::OAuth2JwksUri,
                    Attribute::OAuth2UserinfoEndpoint,
                    Attribute::OAuth2LinkPolicy,
                    Attribute::OAuth2FederationId,
                    // Iutf8
                    Attribute::LoginShell,
                    Attribute::DomainLdapBasedn,
                    Attribute::AttributeName,
                    Attribute::ClassName,
                    Attribute::SyncExternalId,
                    // Iname
                    Attribute::DomainName,
                    Attribute::OAuth2RsName,
                    Attribute::Name,
                    // Url
                    Attribute::ApplicationUrl,
                    Attribute::OAuth2RsOriginLanding,
                    Attribute::OAuth2TokenEndpoint,
                    Attribute::SyncCredentialPortal,
                    Attribute::OAuth2AuthorisationEndpoint,
                    Attribute::OAuth2TokenIntrospectEndpoint,
                ] {
                    entry.migrate_ava(attr)?;
                }
            }

            let count = entries.len();

            self.internal_apply_writable(entries)?;

            debug!("Updated DB format for {} entries", count);
        }

        // =========== Apply changes ==============
        self.migrate_schema_1_12()?;

        // Reload for the new schema.
        self.reload()?;

        // Since we just loaded in a ton of schema, lets reindex it in case we added
        // new indexes, or this is a bootstrap and we have no indexes yet.
        self.reindex(false)?;

        self.delete_db_stored_schema()?;

        // Set Phase
        // Indicate the schema is now ready, which allows dyngroups to work when they
        // are created in the next phase of migrations.
        self.set_phase(ServerPhase::SchemaReady);

        self.internal_migrate_or_create_batch(
            "phase 3 - key provider",
            dl_target::phase_3_key_provider(),
        )?;

        // Reload for the new key providers
        self.reload()?;

        self.internal_migrate_or_create_batch(
            "phase 4 - system entries",
            dl_target::phase_4_system_entries(),
        )?;

        // Reload for the new system entries
        self.reload()?;

        // Domain info is now ready and reloaded, we can proceed.
        self.set_phase(ServerPhase::DomainInfoReady);

        // Bring up the IDM entries.
        self.internal_migrate_or_create_batch(
            "phase 5 - builtin admin entries",
            dl_target::phase_5_builtin_admin_entries()?,
        )?;

        self.internal_migrate_or_create_batch(
            "phase 6 - builtin not admin entries",
            dl_target::phase_6_builtin_non_admin_entries()?,
        )?;

        // Kubidm fork builtin entries (delegated roles, approval admins group). The
        // upstream entry lists for this level do not contain them.
        //
        // Kubidm: this domain migration is the only place that creates them (and the
        // idm_high_privilege membership) in an existing database. That is enough because no
        // released fork version targets DL 1.12 (released databases reach it through the
        // 1.11 -> 1.12 migration), and pre-release builds re-run the migrations of the
        // current level on every start (development taint). Once a release targets 1.12,
        // fork builtins added later need a migration of their own.
        self.internal_migrate_or_create_batch(
            "phase 6 - kubidm builtin entries",
            migration_data::dl14::kubidm_builtin_entries()?,
        )?;

        self.kubidm_migrate_builtin_acp_batch(
            "phase 7 - builtin access control profiles",
            dl_target::phase_7_builtin_access_control_profiles(),
        )?;

        self.kubidm_migrate_builtin_acp_batch(
            "phase 7 - kubidm builtin access control profiles",
            migration_data::dl14::kubidm_builtin_access_control_profiles(),
        )?;

        self.internal_delete_batch("phase 8 - delete UUIDS", dl_target::phase_8_delete_uuids())?;

        self.reload()?;

        let filter = filter_all!(f_and!([f_eq(
            Attribute::Class,
            EntryClass::OAuth2ResourceServer.into()
        ),]));
        let modlist =
            ModifyList::new_append(Attribute::Class, EntryClass::KeyObjectJweA256GCM.into());
        self.kubidm_migrate_modify(&filter, &modlist)?;

        Ok(())
    }

    pub(crate) fn migrate_schema_1_13(&mut self) -> Result<(), OperationError> {
        // Flag that the schema changes - this is important because now that the
        // schema is in memory only, the on-disk triggers won't fire now.
        self.force_schema_reload();

        let mut all_attrs = migration_data::dl_1_13::phase_1_schema_attrs();
        let mut all_classes = migration_data::dl_1_13::phase_2_schema_classes();

        // Kubidm fork-only schema (delegation, step-up reauth, ACP time restrictions,
        // time-bounded grants, OAuth2 federation, approvals). Chained last so the fork's
        // overrides win.
        all_attrs.extend(crate::schema::kubidm_schema_attributes());
        all_classes.extend(crate::schema::kubidm_schema_classes());
        crate::schema::kubidm_extend_upstream_classes(&mut all_classes);

        self.schema.extend_in_memory(all_attrs, all_classes)
    }

    /// Migration domain level 1.12 to 1.13
    #[instrument(level = "info", skip_all)]
    pub(crate) fn migrate_domain_1_12_to_1_13(&mut self) -> Result<(), OperationError> {
        if !cfg!(test) && DOMAIN_TGT_LEVEL < DOMAIN_LEVEL_1_13 {
            error!("Unable to raise domain level from 1_12 to 1_13.");
            return Err(OperationError::MG0004DomainLevelInDevelopment);
        }

        use migration_data::dl_1_13 as dl_target;

        // =========== Apply changes ==============
        self.migrate_schema_1_13()?;

        // Reload for the new schema.
        self.reload()?;

        // Since we just loaded in a ton of schema, lets reindex it in case we added
        // new indexes, or this is a bootstrap and we have no indexes yet.
        self.reindex(false)?;

        // Set Phase
        // Indicate the schema is now ready, which allows dyngroups to work when they
        // are created in the next phase of migrations.
        self.set_phase(ServerPhase::SchemaReady);

        self.internal_migrate_or_create_batch(
            "phase 3 - key provider",
            dl_target::phase_3_key_provider(),
        )?;

        // Reload for the new key providers
        self.reload()?;

        self.internal_migrate_or_create_batch(
            "phase 4 - system entries",
            dl_target::phase_4_system_entries(),
        )?;

        // Reload for the new system entries
        self.reload()?;

        // Domain info is now ready and reloaded, we can proceed.
        self.set_phase(ServerPhase::DomainInfoReady);

        // Bring up the IDM entries.
        self.internal_migrate_or_create_batch(
            "phase 5 - builtin admin entries",
            dl_target::phase_5_builtin_admin_entries()?,
        )?;

        self.internal_migrate_or_create_batch(
            "phase 6 - builtin not admin entries",
            dl_target::phase_6_builtin_non_admin_entries()?,
        )?;

        // Kubidm fork builtin entries (delegated roles, approval admins group). The
        // upstream entry lists for this level do not contain them, and a database
        // bootstrapped at this level never ran the earlier ones.
        self.internal_migrate_or_create_batch(
            "phase 6 - kubidm builtin entries",
            migration_data::dl14::kubidm_builtin_entries()?,
        )?;

        self.kubidm_migrate_builtin_acp_batch(
            "phase 7 - builtin access control profiles",
            dl_target::phase_7_builtin_access_control_profiles(),
        )?;

        self.kubidm_migrate_builtin_acp_batch(
            "phase 7 - kubidm builtin access control profiles",
            migration_data::dl14::kubidm_builtin_access_control_profiles(),
        )?;

        self.internal_delete_batch("phase 8 - delete UUIDS", dl_target::phase_8_delete_uuids())?;

        self.reload()?;

        // Update any holder of the Legacy Crypto Enable flag to have RS256 enabled in their
        // algorithm selection.
        let filter = filter_all!(f_and!([
            f_eq(Attribute::Class, EntryClass::OAuth2ResourceServer.into()),
            f_eq(
                Attribute::OAuth2JwtLegacyCryptoEnable,
                PartialValue::Bool(true)
            )
        ]));

        let modlist = ModifyList::new_set(
            Attribute::OAuth2IdTokenAlgorithm,
            ValueSetAsymmetricAlg::new(AsymmetricAlg::RS256),
        );

        self.kubidm_migrate_modify(&filter, &modlist)?;

        // Purge the legacy flag now.
        let filter = filter_all!(f_eq(
            Attribute::Class,
            EntryClass::OAuth2ResourceServer.into()
        ));

        let modlist = ModifyList::new_purge(Attribute::OAuth2JwtLegacyCryptoEnable);

        self.kubidm_migrate_modify(&filter, &modlist)?;

        Ok(())
    }

    /// Migration domain level 1.12 to 1.13
    #[instrument(level = "info", skip_all)]
    pub(crate) fn migrate_domain_1_13_to_1_14(&mut self) -> Result<(), OperationError> {
        if !cfg!(test) && DOMAIN_TGT_LEVEL < DOMAIN_LEVEL_1_14 {
            error!("Unable to raise domain level from 1_13 to 1_14.");
            return Err(OperationError::MG0004DomainLevelInDevelopment);
        }

        Ok(())
    }

    #[instrument(level = "info", skip_all)]
    pub(crate) fn initialise_schema_core(&mut self) -> Result<(), OperationError> {
        debug!("initialise_schema_core -> start ...");
        // Load in all the "core" schema, that we already have in "memory".
        let entries = self.schema.to_entries();

        // admin_debug!("Dumping schemas: {:?}", entries);

        // internal_migrate_or_create.
        let r: Result<_, _> = entries.into_iter().try_for_each(|e| {
            trace!(?e, "init schema entry");
            self.internal_migrate_or_create(e)
        });
        if r.is_ok() {
            debug!("initialise_schema_core -> Ok!");
        } else {
            error!(?r, "initialise_schema_core -> Error");
        }
        // why do we have error handling if it's always supposed to be `Ok`?
        debug_assert!(r.is_ok());
        r
    }
}

impl QueryServerReadTransaction<'_> {
    /// Retrieve the domain info of this server
    pub fn domain_upgrade_check(
        &mut self,
    ) -> Result<ProtoDomainUpgradeCheckReport, OperationError> {
        let d_info = &self.d_info;

        let name = d_info.d_name.clone();
        let uuid = d_info.d_uuid;
        let current_level = d_info.d_vers;
        let upgrade_level = DOMAIN_TGT_NEXT_LEVEL;

        let report_items = Vec::with_capacity(1);

        // Intentionally left commented to serve as a future check template.
        /*
        if current_level <= DOMAIN_LEVEL_7 && upgrade_level >= DOMAIN_LEVEL_8 {
            let item = self
                .domain_upgrade_check_7_to_8_oauth2_strict_redirect_uri()
                .map_err(|err| {
                    error!(
                        ?err,
                        "Failed to perform domain upgrade check 7 to 8 - oauth2-strict-redirect_uri"
                    );
                    err
                })?;
            report_items.push(item);
        }
        */

        Ok(ProtoDomainUpgradeCheckReport {
            name,
            uuid,
            current_level,
            upgrade_level,
            report_items,
        })
    }

    // Intentionally left commented to serve as a future check template.
    /*
    pub(crate) fn domain_upgrade_check_7_to_8_oauth2_strict_redirect_uri(
        &mut self,
    ) -> Result<ProtoDomainUpgradeCheckItem, OperationError> {
        let filter = filter!(f_and!([
            f_eq(Attribute::Class, EntryClass::OAuth2ResourceServer.into()),
            f_andnot(f_pres(Attribute::OAuth2StrictRedirectUri)),
        ]));

        let results = self.internal_search(filter)?;

        let affected_entries = results
            .into_iter()
            .map(|entry| entry.get_display_id())
            .collect::<Vec<_>>();

        let status = if affected_entries.is_empty() {
            ProtoDomainUpgradeCheckStatus::Pass7To8Oauth2StrictRedirectUri
        } else {
            ProtoDomainUpgradeCheckStatus::Fail7To8Oauth2StrictRedirectUri
        };

        Ok(ProtoDomainUpgradeCheckItem {
            status,
            from_level: DOMAIN_LEVEL_7,
            to_level: DOMAIN_LEVEL_8,
            affected_entries,
        })
    }
    */
}

#[cfg(test)]
mod tests {
    // use super::{ProtoDomainUpgradeCheckItem, ProtoDomainUpgradeCheckStatus};
    use kubidm_proto::internal::Filter as ProtoFilter;
    use std::collections::BTreeSet;

    use crate::{
        be::{BackendTransaction, REINDEX_COUNT},
        prelude::*,
        server::migrations::START_AS_RELEASE,
        testkit::assert_indexes_match_entries,
        value::{CredUpdateSessionPerms, CredentialType, IntentTokenState},
        valueset::ValueSetCredentialType,
    };

    /// A migration error must fail startup in release builds as well as debug builds.
    /// In particular, a failed ACP patch must never be mistaken for a completed upgrade.
    #[qs_test]
    async fn test_migration_batch_failures_propagate(server: &QueryServer) {
        let mut txn = server.write(duration_from_epoch_now()).await.unwrap();
        assert_eq!(
            txn.internal_migrate_or_create_batch(
                "invalid generic entry",
                vec![EntryInitNew::new()]
            ),
            Err(OperationError::FilterGeneration)
        );
        assert_eq!(
            txn.kubidm_migrate_builtin_acp_batch("invalid ACP entry", vec![EntryInitNew::new()]),
            Err(OperationError::FilterGeneration)
        );
    }

    /// Patch 3 rewrites the message-management ACP on existing 1.12 databases without
    /// requiring a domain-level upgrade, and the rewrite must retain Kubidm built-ins.
    #[qs_test(domain_level=DOMAIN_LEVEL_1_12)]
    async fn test_migrations_patch_level_3_at_dl_1_12(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        let message_create_uuid = |txn: &mut QueryServerWriteTransaction<'_>| {
            txn.internal_search_uuid(UUID_IDM_ACP_MESSAGE_MANAGE)
                .expect("message management ACP missing")
                .attribute_equality(
                    Attribute::AcpCreateAttr,
                    &PartialValue::new_iutf8(Attribute::Uuid.as_str()),
                )
        };
        let approval_admins_high_privilege = |txn: &mut QueryServerWriteTransaction<'_>| {
            txn.internal_search_uuid(UUID_IDM_HIGH_PRIVILEGE)
                .expect("idm_high_privilege missing")
                .attribute_equality(
                    Attribute::Member,
                    &PartialValue::Refer(UUID_IDM_APPROVAL_ADMINS),
                )
        };

        let mut txn = server.write(ct).await.unwrap();
        assert!(message_create_uuid(&mut txn));
        assert!(approval_admins_high_privilege(&mut txn));

        // Simulate the old database on startup: patch 2 lacked the UUID create grant.
        txn.set_phase_bootstrap();
        txn.internal_modify_uuid(
            UUID_DOMAIN_INFO,
            &ModifyList::new_purge_and_set(Attribute::PatchLevel, Value::Uint32(PATCH_LEVEL_2)),
        )
        .expect("set patch level 2");
        txn.internal_modify_uuid(
            UUID_IDM_ACP_MESSAGE_MANAGE,
            &ModifyList::new_remove(
                Attribute::AcpCreateAttr,
                PartialValue::new_iutf8(Attribute::Uuid.as_str()),
            ),
        )
        .expect("remove UUID create grant");
        txn.internal_modify_uuid(
            UUID_IDM_HIGH_PRIVILEGE,
            &ModifyList::new_remove(
                Attribute::Member,
                PartialValue::Refer(UUID_IDM_APPROVAL_ADMINS),
            ),
        )
        .expect("remove fork high privilege membership");
        assert!(!message_create_uuid(&mut txn));
        assert!(!approval_admins_high_privilege(&mut txn));
        txn.commit().expect("commit patch level 2 state");

        server
            .initialise_helper(ct, DOMAIN_LEVEL_1_12)
            .await
            .expect("apply patch level 3 at DL 1.12");

        let mut txn = server.write(ct).await.unwrap();
        assert_eq!(txn.get_domain_version(), DOMAIN_LEVEL_1_12);
        assert!(txn.get_domain_patch_level() >= PATCH_LEVEL_3);
        assert!(message_create_uuid(&mut txn));
        assert!(approval_admins_high_privilege(&mut txn));
        assert!(txn
            .get_accesscontrols()
            .get_create()
            .iter()
            .any(|acp| acp.acp.uuid() == UUID_IDM_ACP_MESSAGE_MANAGE));
    }

    /// Kubidm guard: the fork-only builtin entries (delegated roles, approval admins, the
    /// high privilege membership) are not part of the upstream phase 6 lists, so every
    /// domain level migration has to chain `kubidm_builtin_entries`. After a bootstrap at
    /// `DOMAIN_TGT_LEVEL` every one of them must exist.
    #[qs_test]
    async fn test_migrations_kubidm_builtin_entries_exist(server: &QueryServer) {
        let mut read_txn = server
            .read()
            .await
            .expect("Failed to start read transaction");

        let entries = crate::migration_data::dl14::kubidm_builtin_entries()
            .expect("failed to build the kubidm builtin entries");
        assert!(!entries.is_empty());

        let mut missing = Vec::new();
        for entry in entries {
            let uuid = entry.get_uuid().expect("builtin entry without a uuid");
            if !read_txn
                .internal_exists_uuid(uuid)
                .expect("failed to search for a builtin entry")
            {
                missing.push(uuid);
            }
        }

        assert!(
            missing.is_empty(),
            "kubidm builtin entries missing at DOMAIN_TGT_LEVEL ({DOMAIN_TGT_LEVEL}): {missing:?}"
        );

        // `idm_high_privilege` exists upstream, so the existence check above passes even
        // when the fork's partial membership entry was never applied. Check the member.
        let high_privilege = read_txn
            .internal_search_uuid(UUID_IDM_HIGH_PRIVILEGE)
            .expect("idm_high_privilege missing");
        assert!(
            high_privilege.attribute_equality(
                Attribute::Member,
                &PartialValue::Refer(UUID_IDM_APPROVAL_ADMINS)
            ),
            "idm_high_privilege does not have idm_approval_admins as a member"
        );
    }

    /// Kubidm: the migrations rewrite the built-in access control profiles in the start up
    /// transaction, which marks them changed, so a rewrite that leaves a valid built-in
    /// invalid (a shipped definition or parser bug) fails strictly, even before the server
    /// is `Running`. A stored built-in that was already invalid before the rewrite (say,
    /// from replication) is skipped instead, through the rewrite too, so the node starts.
    /// The rewrite of the built-in migrations then repairs a value that is never valid: on
    /// the next start up of a pre-release build, on `domain remigrate` otherwise.
    #[qs_test]
    async fn test_migrations_builtin_acp_rewrite_strict(server: &QueryServer) {
        use crate::server::{ChangeFlag, ServerPhase};

        let ct = duration_from_epoch_now();
        let builtin = || {
            crate::migration_data::latest::phase_7_builtin_access_control_profiles()
                .into_iter()
                .find(|entry| entry.get_uuid() == Some(UUID_IDM_ACP_PEOPLE_READ_V1))
                .expect("builtin acp")
        };
        // Granting the server maintained memberof on create is always rejected, and the
        // rewrite keeps it: the built-in only searches, so it does not reset the create
        // kind this adds.
        let memberof = || Value::new_iutf8n(Attribute::MemberOf.as_str());
        let mut invalid_builtin = builtin();
        invalid_builtin.add_ava(Attribute::Class, EntryClass::AccessControlCreate.to_value());
        invalid_builtin.add_ava(Attribute::AcpCreateAttr, memberof());
        let is_skipped = |write_txn: &QueryServerWriteTransaction<'_>| {
            write_txn
                .get_accesscontrols()
                .get_skipped_profiles()
                .contains_key(&UUID_IDM_ACP_PEOPLE_READ_V1)
        };

        // Mid migration (before `Running`), the phase 7 rewrite of a valid built-in with
        // invalid content is refused.
        let mut write_txn = server.write(ct).await.unwrap();
        write_txn.set_phase_bootstrap();
        write_txn.set_phase(ServerPhase::SchemaReady);
        write_txn
            .internal_migrate_or_create(invalid_builtin)
            .expect("migrate");
        assert!(write_txn.is_changed_uuid(&UUID_IDM_ACP_PEOPLE_READ_V1));
        assert!(matches!(
            write_txn.reload(),
            Err(OperationError::InvalidAcpState(err))
                if err.starts_with("acp_create_attr may not contain")
        ));
        drop(write_txn);

        // Stored invalid content (from replication) ...
        let mut write_txn = server.write(ct).await.unwrap();
        write_txn.replication_apply = true;
        write_txn
            .internal_modify_uuid(
                UUID_IDM_ACP_PEOPLE_READ_V1,
                &ModifyList::new_list(vec![
                    Modify::Present(Attribute::Class, EntryClass::AccessControlCreate.into()),
                    Modify::Present(Attribute::AcpCreateAttr, memberof()),
                ]),
            )
            .expect("modify");
        write_txn.commit().expect("commit");

        // ... is skipped by a mid migration reload before the rewrite, and by the reload
        // after the generic rewrite, which keeps the extra attribute.
        let mut write_txn = server.write(ct).await.unwrap();
        write_txn.set_phase_bootstrap();
        write_txn.set_phase(ServerPhase::SchemaReady);
        write_txn.changed_flags.insert(ChangeFlag::ACP);
        write_txn.reload().expect("reload");
        assert!(is_skipped(&write_txn));
        write_txn
            .internal_migrate_or_create(builtin())
            .expect("migrate");
        assert!(write_txn.is_changed_uuid(&UUID_IDM_ACP_PEOPLE_READ_V1));
        write_txn.reload().expect("reload");
        assert!(is_skipped(&write_txn));
        drop(write_txn);

        // A start up succeeds, and the built-in profile migrations remove the grant, which
        // is never valid (see `kubidm_purge_unsupported_builtin_acp_values`), so it loads
        // again.
        crate::server::access::start_up_and_repair(server, UUID_IDM_ACP_PEOPLE_READ_V1).await;
        let write_txn = server.write(ct).await.unwrap();
        assert!(!is_skipped(&write_txn));
    }

    /// Kubidm: a built-in access control profile made invalid by values that the parser
    /// always rejects (here through replication, which is lenient) is skipped, and can not
    /// be repaired in band. The built-in profile migrations remove those values when they
    /// rewrite it, so a (re)migration loads it again, while other customisations of the
    /// built-in are kept.
    #[qs_test]
    async fn test_migrations_builtin_acp_unsupported_values_repaired(server: &QueryServer) {
        use crate::server::ServerPhase;

        let ct = duration_from_epoch_now();
        let iutf8 = |attr: Attribute| Value::new_iutf8n(attr.as_str());
        let builtins = [UUID_IDM_ACP_PEOPLE_CREATE_V1, UUID_IDM_ACP_PEOPLE_MANAGE_V1];

        let mut write_txn = server.write(ct).await.unwrap();
        write_txn.replication_apply = true;
        // Valid customisations, which are kept: a step-up maximum age and a time
        // restriction.
        write_txn
            .internal_modify_uuid(
                UUID_IDM_ACP_PEOPLE_READ_V1,
                &ModifyList::new_list(vec![
                    Modify::Present(Attribute::AcpReauthMaxAge, Value::Uint32(300)),
                    Modify::Present(
                        Attribute::AcpTimeRestrictionEnd,
                        Value::DateTime(
                            time::OffsetDateTime::UNIX_EPOCH + time::Duration::days(36500),
                        ),
                    ),
                ]),
            )
            .expect("modify");
        // The server maintained memberof granted on create.
        write_txn
            .internal_modify_uuid(
                UUID_IDM_ACP_PEOPLE_CREATE_V1,
                &ModifyList::new_list(vec![
                    Modify::Present(Attribute::AcpCreateAttr, iutf8(Attribute::MemberOf)),
                    Modify::Present(Attribute::AcpCreateAttr, iutf8(Attribute::DirectMemberOf)),
                ]),
            )
            .expect("modify");
        // An unsupported delegated receiver, instead of the group receiver.
        write_txn
            .internal_modify_uuid(
                UUID_IDM_ACP_PEOPLE_MANAGE_V1,
                &ModifyList::new_list(vec![
                    Modify::Removed(
                        Attribute::Class,
                        EntryClass::AccessControlReceiverGroup.into(),
                    ),
                    Modify::Purged(Attribute::AcpReceiverGroup),
                    Modify::Present(
                        Attribute::Class,
                        EntryClass::AccessControlReceiverDelegated.to_value(),
                    ),
                    Modify::Present(
                        Attribute::AcpReceiverDelegated,
                        Value::Refer(UUID_IDM_ADMINS),
                    ),
                ]),
            )
            .expect("modify");
        // An entry manager receiver instead of the group receiver, and a delegated target
        // instead of the target scope. Both parse, but exclude the receiver and target
        // that the rewrite restores, so the rewrite would fail.
        write_txn
            .internal_modify_uuid(
                UUID_IDM_ACP_GROUP_MANAGE_V1,
                &ModifyList::new_list(vec![
                    Modify::Removed(
                        Attribute::Class,
                        EntryClass::AccessControlReceiverGroup.into(),
                    ),
                    Modify::Purged(Attribute::AcpReceiverGroup),
                    Modify::Present(
                        Attribute::Class,
                        EntryClass::AccessControlReceiverEntryManager.to_value(),
                    ),
                ]),
            )
            .expect("modify");
        write_txn
            .internal_modify_uuid(
                UUID_IDM_ACP_PEOPLE_DELETE_V1,
                &ModifyList::new_list(vec![
                    Modify::Removed(
                        Attribute::Class,
                        EntryClass::AccessControlTargetScope.into(),
                    ),
                    Modify::Purged(Attribute::AcpTargetScope),
                    Modify::Present(
                        Attribute::Class,
                        EntryClass::AccessControlTargetDelegatedScope.to_value(),
                    ),
                    Modify::Present(
                        Attribute::DelegatedScopeGroup,
                        Value::Refer(UUID_IDM_PEOPLE_ADMINS),
                    ),
                    // A delegated target parses only with a known template.
                    Modify::Present(
                        Attribute::DelegatedRoleTemplate,
                        Value::Refer(UUID_IDM_DELEGATED_USER_ADMIN),
                    ),
                    Modify::Present(
                        Attribute::DelegatedScopeFilter,
                        Value::JsonFilt(ProtoFilter::Eq(
                            Attribute::Class.to_string(),
                            EntryClass::Person.to_string(),
                        )),
                    ),
                ]),
            )
            .expect("modify");
        write_txn.commit().expect("commit");

        // They are skipped.
        let write_txn = server.write(ct).await.unwrap();
        let skipped: BTreeSet<Uuid> = write_txn
            .get_accesscontrols()
            .get_skipped_profiles()
            .into_keys()
            .collect();
        assert_eq!(skipped, BTreeSet::from(builtins));
        drop(write_txn);

        // A re-migration of the current level, as a pre-release build runs on start up,
        // removes the unsupported values and loads them again.
        let mut write_txn = server.write(ct).await.unwrap();
        write_txn.set_phase_bootstrap();
        write_txn.set_phase(ServerPhase::DomainInfoReady);
        write_txn
            .domain_remigrate(DOMAIN_PREVIOUS_TGT_LEVEL)
            .expect("remigrate");
        write_txn.reload().expect("re-migrate");
        write_txn.set_phase(ServerPhase::Running);
        write_txn.commit().expect("commit");

        let mut write_txn = server.write(ct).await.unwrap();
        crate::server::access::assert_builtin_acps_all_loaded(&mut write_txn);

        let read = write_txn
            .internal_search_uuid(UUID_IDM_ACP_PEOPLE_READ_V1)
            .expect("acp");
        assert_eq!(
            read.get_ava_single_uint32(Attribute::AcpReauthMaxAge),
            Some(300)
        );
        assert!(read.attribute_pres(Attribute::AcpTimeRestrictionEnd));

        let create = write_txn
            .internal_search_uuid(UUID_IDM_ACP_PEOPLE_CREATE_V1)
            .expect("acp");
        let create_attrs: BTreeSet<&str> = create
            .get_ava_iter_iutf8(Attribute::AcpCreateAttr)
            .expect("create attrs")
            .collect();
        assert!(!create_attrs.contains(Attribute::MemberOf.as_str()));
        assert!(!create_attrs.contains(Attribute::DirectMemberOf.as_str()));
        assert!(create_attrs.contains(Attribute::DisplayName.as_str()));

        let manage = write_txn
            .internal_search_uuid(UUID_IDM_ACP_PEOPLE_MANAGE_V1)
            .expect("acp");
        assert!(!manage.attribute_equality(
            Attribute::Class,
            &EntryClass::AccessControlReceiverDelegated.into()
        ));
        assert!(!manage.attribute_pres(Attribute::AcpReceiverDelegated));
        assert!(manage.attribute_equality(
            Attribute::AcpReceiverGroup,
            &PartialValue::Refer(UUID_IDM_PEOPLE_ADMINS)
        ));

        let group_manage = write_txn
            .internal_search_uuid(UUID_IDM_ACP_GROUP_MANAGE_V1)
            .expect("acp");
        assert!(!group_manage.attribute_equality(
            Attribute::Class,
            &EntryClass::AccessControlReceiverEntryManager.into()
        ));
        assert!(group_manage.attribute_equality(
            Attribute::Class,
            &EntryClass::AccessControlReceiverGroup.into()
        ));
        assert!(group_manage.attribute_equality(
            Attribute::AcpReceiverGroup,
            &PartialValue::Refer(UUID_IDM_GROUP_ADMINS)
        ));

        let people_delete = write_txn
            .internal_search_uuid(UUID_IDM_ACP_PEOPLE_DELETE_V1)
            .expect("acp");
        assert!(!people_delete.attribute_equality(
            Attribute::Class,
            &EntryClass::AccessControlTargetDelegatedScope.into()
        ));
        assert!(!people_delete.attribute_pres(Attribute::DelegatedScopeGroup));
        assert!(!people_delete.attribute_pres(Attribute::DelegatedScopeFilter));
        assert!(!people_delete.attribute_pres(Attribute::DelegatedRoleTemplate));
        assert!(people_delete.attribute_equality(
            Attribute::Class,
            &EntryClass::AccessControlTargetScope.into()
        ));
        assert!(people_delete.attribute_pres(Attribute::AcpTargetScope));
    }

    #[qs_test]
    async fn test_init_idempotent_schema_core(server: &QueryServer) {
        {
            // Setup and abort.
            let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
            assert!(server_txn.initialise_schema_core().is_ok());
        }
        {
            let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
            assert!(server_txn.initialise_schema_core().is_ok());
            assert!(server_txn.initialise_schema_core().is_ok());
            assert!(server_txn.commit().is_ok());
        }
        {
            // Now do it again in a new txn, but abort
            let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
            assert!(server_txn.initialise_schema_core().is_ok());
        }
        {
            // Now do it again in a new txn.
            let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
            assert!(server_txn.initialise_schema_core().is_ok());
            assert!(server_txn.commit().is_ok());
        }
    }

    /// This test is for ongoing/longterm checks over the previous to current version.
    /// This is in contrast to the specific version checks below that are often to
    /// test a version to version migration.
    #[qs_test(domain_level=DOMAIN_PREVIOUS_TGT_LEVEL)]
    async fn test_migrations_dl_previous_to_dl_target(server: &QueryServer) {
        let mut write_txn = server.write(duration_from_epoch_now()).await.unwrap();

        let db_domain_version = write_txn
            .internal_search_uuid(UUID_DOMAIN_INFO)
            .expect("unable to access domain entry")
            .get_ava_single_uint32(Attribute::Version)
            .expect("Attribute Version not present");

        assert_eq!(db_domain_version, DOMAIN_PREVIOUS_TGT_LEVEL);

        // == SETUP ==

        // Add a member to a group - it should not be removed.
        // Remove a default member from a group - it should be returned.
        let modlist = ModifyList::new_set(
            Attribute::Member,
            // This achieves both because this removes IDM_ADMIN from the group
            // while setting only anon as a member.
            ValueSetReferN::new(UUID_ANONYMOUS),
        );
        write_txn
            .internal_modify_uuid(UUID_IDM_ADMINS, &modlist)
            .expect("Unable to modify CredentialTypeMinimum");

        // Remove a group from an object that is "create once".  It should not
        // be re-added.
        let modlist = ModifyList::new_purge(Attribute::Member);
        write_txn
            .internal_modify_uuid(UUID_IDM_PEOPLE_SELF_NAME_WRITE, &modlist)
            .expect("Unable to remove idm_all_persons from self-write");

        // Change default account policy - it should not be reverted.
        let modlist = ModifyList::new_set(
            Attribute::CredentialTypeMinimum,
            ValueSetCredentialType::new(CredentialType::Any),
        );
        write_txn
            .internal_modify_uuid(UUID_IDM_ALL_PERSONS, &modlist)
            .expect("Unable to modify CredentialTypeMinimum");

        write_txn.commit().expect("Unable to commit");

        let mut write_txn = server.write(duration_from_epoch_now()).await.unwrap();

        // == Increase the version ==
        write_txn
            .internal_apply_domain_migration(DOMAIN_TGT_LEVEL)
            .expect("Unable to set domain level");

        // post migration verification.
        // Check that our group is as we left it
        let idm_admins_entry = write_txn
            .internal_search_uuid(UUID_IDM_ADMINS)
            .expect("Unable to retrieve all persons");

        debug!(?idm_admins_entry);

        let members = idm_admins_entry
            .get_ava_refer(Attribute::Member)
            .expect("No members present");

        // Still present
        assert!(members.contains(&UUID_ANONYMOUS));
        // Was reverted
        assert!(members.contains(&UUID_IDM_ADMIN));

        // Check that self-write still doesn't have all persons.
        let idm_people_self_name_write_entry = write_txn
            .internal_search_uuid(UUID_IDM_PEOPLE_SELF_NAME_WRITE)
            .expect("Unable to retrieve all persons");

        let members = idm_people_self_name_write_entry.get_ava_refer(Attribute::Member);

        // There are no members!
        assert!(members.is_none());

        // Check that the account policy did not revert.
        let all_persons_entry = write_txn
            .internal_search_uuid(UUID_IDM_ALL_PERSONS)
            .expect("Unable to retrieve all persons");

        assert_eq!(
            all_persons_entry.get_ava_single_credential_type(Attribute::CredentialTypeMinimum),
            Some(CredentialType::Any)
        );

        // Kubidm: nothing is skipped, every built-in access control profile is loaded.
        crate::server::access::assert_builtin_acps_all_loaded(&mut write_txn);

        write_txn.commit().expect("Unable to commit");
    }

    /// Kubidm: fork schema and builtin entries survive the previous -> target domain
    /// migration. The 1.11 -> 1.12 on-disk rewrite filters on fork attributes, which must
    /// therefore exist in the 1.11 schema, and the fork builtin entries are created by the
    /// migration although they are not in the upstream entry lists.
    #[qs_test(domain_level=DOMAIN_PREVIOUS_TGT_LEVEL)]
    async fn test_migrations_dl_previous_to_dl_target_kubidm(server: &QueryServer) {
        let mut write_txn = server.write(duration_from_epoch_now()).await.unwrap();

        let fed_uuid = Uuid::new_v4();
        write_txn
            .internal_create(vec![entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::OAuth2Federation.to_value()),
                (Attribute::Uuid, Value::Uuid(fed_uuid)),
                (Attribute::Name, Value::new_iname("migrated_federation")),
                (Attribute::OAuth2ClientId, Value::new_utf8s("client_id")),
                (Attribute::OAuth2ClientSecret, Value::new_utf8s("secret")),
                (
                    Attribute::OAuth2Issuer,
                    Value::Url(Url::parse("https://idp.example.com").unwrap())
                ),
                (Attribute::OAuth2LinkPolicy, Value::new_iutf8("manual")),
                (
                    Attribute::OAuth2FederationId,
                    Value::new_iname("migrated_fed")
                )
            )])
            .expect("oauth2 federation must be valid at the previous domain level");
        write_txn.commit().expect("Unable to commit");

        let mut write_txn = server.write(duration_from_epoch_now()).await.unwrap();
        // idm_approval_admins is high privilege at the previous level too. Remove that to
        // check that the migration restores it.
        let is_high_privilege = |txn: &mut QueryServerWriteTransaction<'_>| {
            txn.internal_search_uuid(UUID_IDM_HIGH_PRIVILEGE)
                .expect("idm_high_privilege missing")
                .attribute_equality(
                    Attribute::Member,
                    &PartialValue::Refer(UUID_IDM_APPROVAL_ADMINS),
                )
        };
        assert!(is_high_privilege(&mut write_txn));
        write_txn
            .internal_modify_uuid(
                UUID_IDM_HIGH_PRIVILEGE,
                &ModifyList::new_remove(
                    Attribute::Member,
                    PartialValue::Refer(UUID_IDM_APPROVAL_ADMINS),
                ),
            )
            .expect("failed to remove high privilege membership");
        assert!(!is_high_privilege(&mut write_txn));

        write_txn
            .internal_apply_domain_migration(DOMAIN_TGT_LEVEL)
            .expect("Unable to set domain level");

        assert!(is_high_privilege(&mut write_txn));

        let fed = write_txn
            .internal_search_uuid(fed_uuid)
            .expect("federation entry lost");
        assert_eq!(
            fed.get_ava_single_url(Attribute::OAuth2Issuer)
                .map(Url::as_str),
            Some("https://idp.example.com/")
        );
        assert_eq!(
            fed.get_ava_single_iutf8(Attribute::OAuth2LinkPolicy),
            Some("manual")
        );
        assert_eq!(
            fed.get_ava_single_iname(Attribute::OAuth2FederationId),
            Some("migrated_fed")
        );

        for uuid in [
            UUID_IDM_APPROVAL_ADMINS,
            UUID_IDM_DELEGATED_HELPDESK,
            UUID_IDM_DELEGATED_USER_ADMIN,
            UUID_IDM_DELEGATED_GROUP_ADMIN,
            UUID_IDM_ACP_OAUTH2_FEDERATION_ADMIN,
            UUID_IDM_ACP_DELEGATED_ROLE_READ,
        ] {
            write_txn
                .internal_search_uuid(uuid)
                .unwrap_or_else(|err| panic!("kubidm builtin entry {uuid} missing: {err:?}"));
        }

        crate::server::access::assert_builtin_acps_all_loaded(&mut write_txn);

        write_txn.commit().expect("Unable to commit");
    }

    #[qs_test(domain_level=DOMAIN_TGT_LEVEL)]
    async fn test_migrations_prevent_downgrades(server: &QueryServer) {
        let curtime = duration_from_epoch_now();

        let mut write_txn = server.write(curtime).await.unwrap();

        let db_domain_version = write_txn
            .internal_search_uuid(UUID_DOMAIN_INFO)
            .expect("unable to access domain entry")
            .get_ava_single_uint32(Attribute::Version)
            .expect("Attribute Version not present");

        assert_eq!(db_domain_version, DOMAIN_TGT_LEVEL);

        drop(write_txn);

        // MUST NOT SUCCEED.
        let err = server
            .initialise_helper(curtime, DOMAIN_PREVIOUS_TGT_LEVEL)
            .await
            .expect_err("Domain level was lowered!!!!");

        assert_eq!(err, OperationError::MG0010DowngradeNotAllowed);
    }

    #[qs_test(domain_level=DOMAIN_MIGRATION_FROM_INVALID)]
    async fn test_migrations_prevent_skips(server: &QueryServer) {
        let curtime = duration_from_epoch_now();

        let mut write_txn = server.write(curtime).await.unwrap();

        let db_domain_version = write_txn
            .internal_search_uuid(UUID_DOMAIN_INFO)
            .expect("unable to access domain entry")
            .get_ava_single_uint32(Attribute::Version)
            .expect("Attribute Version not present");

        assert_eq!(db_domain_version, DOMAIN_MIGRATION_FROM_INVALID);

        drop(write_txn);

        // MUST NOT SUCCEED.
        let err = server
            .initialise_helper(curtime, DOMAIN_TGT_LEVEL)
            .await
            .expect_err("Migration went ahead!!!!");

        assert_eq!(err, OperationError::MG0008SkipUpgradeAttempted);
    }

    #[qs_test(domain_level=DOMAIN_MIGRATION_FROM_MIN)]
    async fn test_migrations_skip_valid(server: &QueryServer) {
        let curtime = duration_from_epoch_now();
        // This is a smoke test that X -> Z migrations work for some range. This doesn't
        // absolve us of the need to write more detailed migration tests.
        let mut write_txn = server.write(curtime).await.unwrap();

        let db_domain_version = write_txn
            .internal_search_uuid(UUID_DOMAIN_INFO)
            .expect("unable to access domain entry")
            .get_ava_single_uint32(Attribute::Version)
            .expect("Attribute Version not present");

        assert_eq!(db_domain_version, DOMAIN_MIGRATION_FROM_MIN);

        drop(write_txn);

        // MUST SUCCEED.
        server
            .initialise_helper(curtime, DOMAIN_TGT_LEVEL)
            .await
            .expect("Migration failed!!!!");

        // Kubidm: and nothing is skipped, every built-in access control profile is loaded.
        let mut write_txn = server.write(curtime).await.unwrap();
        crate::server::access::assert_builtin_acps_all_loaded(&mut write_txn);
    }

    #[qs_test(domain_level=DOMAIN_LEVEL_12)]
    async fn test_migrations_dl12_dl13(server: &QueryServer) {
        let mut write_txn = server.write(duration_from_epoch_now()).await.unwrap();

        let db_domain_version = write_txn
            .internal_search_uuid(UUID_DOMAIN_INFO)
            .expect("unable to access domain entry")
            .get_ava_single_uint32(Attribute::Version)
            .expect("Attribute Version not present");

        assert_eq!(db_domain_version, DOMAIN_LEVEL_12);

        write_txn.commit().expect("Unable to commit");

        // == pre migration verification. ==
        // check we currently would fail a migration.

        // let mut read_txn = server.read().await.unwrap();
        // drop(read_txn);

        let mut write_txn = server.write(duration_from_epoch_now()).await.unwrap();

        // Fix any issues

        // == Increase the version ==
        write_txn
            .internal_apply_domain_migration(DOMAIN_LEVEL_13)
            .expect("Unable to set domain level to version 13");

        // post migration verification.

        write_txn.commit().expect("Unable to commit");
    }

    #[qs_test(domain_level=DOMAIN_LEVEL_13)]
    async fn test_migrations_dl13_dl14(server: &QueryServer) {
        let mut write_txn = server.write(duration_from_epoch_now()).await.unwrap();

        let db_domain_version = write_txn
            .internal_search_uuid(UUID_DOMAIN_INFO)
            .expect("unable to access domain entry")
            .get_ava_single_uint32(Attribute::Version)
            .expect("Attribute Version not present");

        assert_eq!(db_domain_version, DOMAIN_LEVEL_13);

        // Create a person without pwd_changed_time
        let tuuid = Uuid::new_v4();
        let e1 = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(tuuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        );

        write_txn
            .internal_create(vec![e1])
            .expect("Unable to create test person");

        let user = write_txn
            .internal_search_uuid(tuuid)
            .expect("Unable to load test person");

        // sanity check
        assert!(user
            .get_ava_single_datetime(Attribute::PasswordChangedTime)
            .is_none());

        write_txn.commit().expect("Unable to commit");

        // == pre migration verification. ==
        // check we currently would fail a migration.

        // let mut read_txn = server.read().await.unwrap();
        // drop(read_txn);

        let mut write_txn = server.write(duration_from_epoch_now()).await.unwrap();

        // Fix any issues

        // == Increase the version ==
        write_txn
            .internal_apply_domain_migration(DOMAIN_LEVEL_14)
            .expect("Unable to set domain level to version 14");

        // post migration verification.
        // pwd_changed_time should be defaulted to UNIX_EPOCH
        let user = write_txn
            .internal_search_uuid(tuuid)
            .expect("Unable to load test person after migration");

        let pwd_changed = user
            .get_ava_single_datetime(Attribute::PasswordChangedTime)
            .expect("PasswordChangedTime should be set after DL13->DL14 migration");

        assert_eq!(pwd_changed, time::OffsetDateTime::UNIX_EPOCH);

        write_txn.commit().expect("Unable to commit");
    }

    /// Assert whether the database holds `attributetype` and `classtype` entries,
    /// checking each class on its own so that neither can hide behind the other.
    fn assert_db_stored_schema(write_txn: &mut QueryServerWriteTransaction<'_>, present: bool) {
        for class in [EntryClass::AttributeType, EntryClass::ClassType] {
            let filter = filter!(f_eq(Attribute::Class, class.into()));
            let exists = write_txn.internal_exists(&filter).unwrap();
            assert_eq!(exists, present, "db stored {class:?} entries present");
        }
    }

    /// Create a person after a migration, proving the server still accepts writes
    /// and can read them back.
    fn assert_person_create_works(write_txn: &mut QueryServerWriteTransaction<'_>) {
        let tuuid = Uuid::new_v4();
        let e1 = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(tuuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        );

        write_txn
            .internal_create(vec![e1])
            .expect("Unable to create test person");

        write_txn
            .internal_search_uuid(tuuid)
            .expect("Unable to load test person");
    }

    #[qs_test(domain_level=DOMAIN_LEVEL_14)]
    async fn test_migrations_dl14_dl1_11(server: &QueryServer) {
        let mut write_txn = server.write(duration_from_epoch_now()).await.unwrap();

        let db_domain_version = write_txn
            .internal_search_uuid(UUID_DOMAIN_INFO)
            .expect("unable to access domain entry")
            .get_ava_single_uint32(Attribute::Version)
            .expect("Attribute Version not present");

        assert_eq!(db_domain_version, DOMAIN_LEVEL_14);

        // Before 1.11 schema is stored in the database. Add custom schema on top of
        // the system schema, as a schema admin could have done.
        let custom_attr_uuid = Uuid::new_v4();
        let custom_attr = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::AttributeType.to_value()),
            (Attribute::Uuid, Value::Uuid(custom_attr_uuid)),
            (
                Attribute::AttributeName,
                Value::new_iutf8(Attribute::TestAttr.as_str())
            ),
            (Attribute::Description, Value::new_utf8s("Test Attribute")),
            (Attribute::MultiValue, Value::new_bool(false)),
            (Attribute::Unique, Value::new_bool(false)),
            (
                Attribute::Syntax,
                Value::new_syntaxs("UTF8STRING").expect("syntax")
            )
        );

        let custom_class_uuid = Uuid::new_v4();
        let custom_class = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::ClassType.to_value()),
            (Attribute::Uuid, Value::Uuid(custom_class_uuid)),
            (
                Attribute::ClassName,
                Value::new_iutf8(EntryClass::TestClass.as_str())
            ),
            (Attribute::Description, Value::new_utf8s("Test Class")),
            (
                Attribute::May,
                Value::new_iutf8n(Attribute::TestAttr.as_str())
            )
        );

        write_txn
            .internal_create(vec![custom_attr, custom_class])
            .expect("Unable to create custom schema");

        assert_db_stored_schema(&mut write_txn, true);

        write_txn.commit().expect("Unable to commit");

        let mut write_txn = server.write(duration_from_epoch_now()).await.unwrap();

        // == Increase the version ==
        write_txn
            .internal_apply_domain_migration(DOMAIN_LEVEL_1_11)
            .expect("Unable to set domain level to version 1_11");

        // post migration verification.

        // Assert all lingering schema db entries are removed, both system and custom.
        assert_db_stored_schema(&mut write_txn, false);
        assert!(!write_txn.internal_exists_uuid(custom_attr_uuid).unwrap());
        assert!(!write_txn.internal_exists_uuid(custom_class_uuid).unwrap());

        // The in memory schema still serves the server.
        assert_person_create_works(&mut write_txn);

        // Kubidm: no access control profile is skipped.
        assert!(write_txn.get_accesscontrols().get_skipped().is_empty());

        write_txn.commit().expect("Unable to commit");
    }

    /// 1.11.x releases never removed the database stored schema, so a database at
    /// 1.11 can still hold it. The 1.11 -> 1.12 migration must remove it.
    #[qs_test(domain_level=DOMAIN_LEVEL_1_11)]
    async fn test_migrations_dl1_11_to_dl_1_12_removes_db_stored_schema(server: &QueryServer) {
        let mut write_txn = server.write(duration_from_epoch_now()).await.unwrap();

        let db_domain_version = write_txn
            .internal_search_uuid(UUID_DOMAIN_INFO)
            .expect("unable to access domain entry")
            .get_ava_single_uint32(Attribute::Version)
            .expect("Attribute Version not present");

        assert_eq!(db_domain_version, DOMAIN_LEVEL_1_11);

        // A database created at 1.11 has no stored schema.
        assert_db_stored_schema(&mut write_txn, false);

        // Store the schema in the database, as an upgrade from 1.10 by a 1.11.x
        // release left it.
        write_txn
            .initialise_schema_core()
            .expect("Unable to store schema in the database");

        assert_db_stored_schema(&mut write_txn, true);

        write_txn.commit().expect("Unable to commit");

        let mut write_txn = server.write(duration_from_epoch_now()).await.unwrap();

        // == Increase the version ==
        write_txn
            .internal_apply_domain_migration(DOMAIN_LEVEL_1_12)
            .expect("Unable to set domain level to version 1_12");

        // post migration verification.
        assert_db_stored_schema(&mut write_txn, false);

        assert_person_create_works(&mut write_txn);

        crate::server::access::assert_builtin_acps_all_loaded(&mut write_txn);

        write_txn.commit().expect("Unable to commit");
    }

    #[qs_test(domain_level=DOMAIN_LEVEL_1_11)]
    async fn test_migrations_dl1_11_to_dl_1_12(server: &QueryServer) {
        let mut write_txn = server.write(duration_from_epoch_now()).await.unwrap();

        let db_domain_version = write_txn
            .internal_search_uuid(UUID_DOMAIN_INFO)
            .expect("unable to access domain entry")
            .get_ava_single_uint32(Attribute::Version)
            .expect("Attribute Version not present");

        assert_eq!(db_domain_version, DOMAIN_LEVEL_1_11);

        // Create an OAuth2 Client

        let oauth2_client_uuid = Uuid::new_v4();
        let oauth2_client_entry = EntryInitNew::from_iter([
            (
                Attribute::Class,
                ValueSetIutf8N::from_iter([
                    EntryClass::Object.into(),
                    EntryClass::Account.into(),
                    EntryClass::OAuth2ResourceServer.into(),
                    EntryClass::OAuth2ResourceServerBasic.into(),
                ])
                .unwrap() as _,
            ),
            (Attribute::Name, ValueSetIname::new("test_oauth2_client")),
            (
                Attribute::DisplayName,
                vs_utf8!("test_oauth2_client".to_string()),
            ),
            (Attribute::Uuid, vs_uuid!(oauth2_client_uuid)),
            (
                Attribute::OAuth2RsOriginLanding,
                ValueSetUrl::new(Url::parse("https://demo.example.com").unwrap()) as ValueSet,
            ),
        ]);

        write_txn
            .internal_create(vec![oauth2_client_entry])
            .expect("Unable to create entries");

        let oauth2_client_entry_pre = write_txn
            .internal_search_uuid(oauth2_client_uuid)
            .expect("Unable to load oauth2 client");

        // sanity check
        assert!(!oauth2_client_entry_pre.has_class(&EntryClass::KeyObjectJweA256GCM));

        write_txn.commit().expect("Unable to commit");

        // == pre migration verification. ==
        // check we currently would fail a migration.

        // let mut read_txn = server.read().await.unwrap();
        // drop(read_txn);

        let mut write_txn = server.write(duration_from_epoch_now()).await.unwrap();

        // Fix any issues

        // == Increase the version ==
        write_txn
            .internal_apply_domain_migration(DOMAIN_LEVEL_1_12)
            .expect("Unable to set domain level to version 1_12");

        // post migration verification.
        let oauth2_client_entry_pre = write_txn
            .internal_search_uuid(oauth2_client_uuid)
            .expect("Unable to load oauth2 client");

        // Must now have the A256GCM class
        assert!(oauth2_client_entry_pre.has_class(&EntryClass::KeyObjectJweA256GCM));

        // Kubidm: nothing is skipped, every built-in access control profile is loaded.
        crate::server::access::assert_builtin_acps_all_loaded(&mut write_txn);

        write_txn.commit().expect("Unable to commit");
    }

    #[qs_test(domain_level=DOMAIN_LEVEL_1_12)]
    async fn test_migrations_dl1_12_to_dl_1_13(server: &QueryServer) {
        let mut write_txn = server.write(duration_from_epoch_now()).await.unwrap();

        let db_domain_version = write_txn
            .internal_search_uuid(UUID_DOMAIN_INFO)
            .expect("unable to access domain entry")
            .get_ava_single_uint32(Attribute::Version)
            .expect("Attribute Version not present");

        assert_eq!(db_domain_version, DOMAIN_LEVEL_1_12);

        // Setup an OAuth2 Client
        let oauth2_client_uuid = Uuid::new_v4();
        let oauth2_client_entry = EntryInitNew::from_iter([
            (
                Attribute::Class,
                ValueSetIutf8N::from_iter([
                    EntryClass::Object.into(),
                    EntryClass::Account.into(),
                    EntryClass::OAuth2ResourceServer.into(),
                    EntryClass::OAuth2ResourceServerBasic.into(),
                ])
                .unwrap() as _,
            ),
            (Attribute::Name, ValueSetIname::new("test_oauth2_client")),
            (
                Attribute::DisplayName,
                vs_utf8!("test_oauth2_client".to_string()),
            ),
            (Attribute::Uuid, vs_uuid!(oauth2_client_uuid)),
            (
                Attribute::OAuth2RsOriginLanding,
                ValueSetUrl::new(Url::parse("https://demo.example.com").unwrap()) as ValueSet,
            ),
            (
                Attribute::OAuth2JwtLegacyCryptoEnable,
                ValueSetBool::new(true),
            ),
        ]);

        write_txn
            .internal_create(vec![oauth2_client_entry])
            .expect("Unable to create entries");

        let oauth2_client_entry_pre = write_txn
            .internal_search_uuid(oauth2_client_uuid)
            .expect("Unable to load oauth2 client");

        assert!(oauth2_client_entry_pre
            .get_ava_set(Attribute::OAuth2JwtLegacyCryptoEnable)
            .is_some());

        assert!(oauth2_client_entry_pre
            .get_ava_set(Attribute::OAuth2IdTokenAlgorithm)
            .is_none());

        write_txn.commit().expect("Unable to commit");

        // == pre migration verification. ==
        // check we currently would fail a migration.

        // let mut read_txn = server.read().await.unwrap();
        // drop(read_txn);

        let mut write_txn = server.write(duration_from_epoch_now()).await.unwrap();

        // Fix any issues

        // == Increase the version ==
        write_txn
            .internal_apply_domain_migration(DOMAIN_LEVEL_1_13)
            .expect("Unable to set domain level to version 1_13");

        // post migration verification.

        let oauth2_client_entry_post = write_txn
            .internal_search_uuid(oauth2_client_uuid)
            .expect("Unable to load oauth2 client");

        // Must now have the A256GCM class
        assert!(oauth2_client_entry_post
            .get_ava_set(Attribute::OAuth2JwtLegacyCryptoEnable)
            .is_none());

        assert_eq!(
            oauth2_client_entry_post
                .get_ava_single_asymmetric_alg(Attribute::OAuth2IdTokenAlgorithm),
            Some(AsymmetricAlg::RS256)
        );

        write_txn.commit().expect("Unable to commit");
    }

    // ===== Kubidm extension migration marker =====

    /// Restart the server: return to the bootstrap phase, as a fresh process would be,
    /// and run start up.
    async fn kubidm_restart(server: &QueryServer, ct: Duration) -> Result<(), OperationError> {
        let mut write_txn = server.write(ct).await?;
        write_txn.set_phase_bootstrap();
        write_txn.commit()?;
        server.initialise_helper(ct, DOMAIN_TGT_LEVEL).await
    }

    /// Restart the server as a release, and return how often that rebuilt the indexes. The first
    /// such start on the database of a pre-release repeats the last domain migration, which
    /// rebuilds them. A pre-release does that at every start.
    async fn kubidm_restart_as_release(server: &QueryServer, ct: Duration) -> usize {
        let before = REINDEX_COUNT.get();
        START_AS_RELEASE.set(true);
        let result = kubidm_restart(server, ct).await;
        START_AS_RELEASE.set(false);
        result.expect("start up failed");
        REINDEX_COUNT.get() - before
    }

    /// Remove `uuids` permanently (delete, purge the recycle bin, then reap the
    /// tombstones), as if the database never had them. Returns a time after the purge.
    async fn kubidm_purge_entries(server: &QueryServer, ct: Duration, uuids: &[Uuid]) -> Duration {
        let mut write_txn = server.write(ct).await.unwrap();
        // In one operation, so that a profile is deleted with the group it refers to.
        write_txn
            .internal_delete(&filter!(f_or(
                uuids
                    .iter()
                    .map(|uuid| f_eq(Attribute::Uuid, PartialValue::Uuid(*uuid)))
                    .collect()
            )))
            .unwrap_or_else(|err| panic!("failed to delete {uuids:?}: {err:?}"));
        write_txn.commit().expect("Unable to commit");

        let ct = ct + Duration::from_secs(RECYCLEBIN_MAX_AGE + 1);
        let mut write_txn = server.write(ct).await.unwrap();
        write_txn
            .purge_recycled()
            .expect("failed to purge recycled");
        write_txn.commit().expect("Unable to commit");

        let ct = ct + Duration::from_secs(CHANGELOG_MAX_AGE + 1);
        let mut write_txn = server.write(ct).await.unwrap();
        write_txn
            .purge_tombstones()
            .expect("failed to purge tombstones");
        for uuid in uuids {
            assert!(
                write_txn
                    .internal_search(filter_all!(f_eq(
                        Attribute::Uuid,
                        PartialValue::Uuid(*uuid)
                    )))
                    .expect("search failed")
                    .is_empty(),
                "{uuid} still present after purge"
            );
        }
        write_txn.commit().expect("Unable to commit");
        ct + Duration::from_secs(1)
    }

    /// Every fork entry the extension levels own (not the upstream entries they extend).
    fn kubidm_owned_builtin_uuids() -> Vec<Uuid> {
        crate::migration_data::dl14::kubidm_builtin_entries()
            .expect("failed to build the kubidm builtin entries")
            .into_iter()
            .chain(crate::migration_data::dl14::kubidm_builtin_access_control_profiles())
            .chain(
                crate::migration_data::dl14::kubidm_scim_provisioning_entries()
                    .expect("failed to build the kubidm scim provisioning entries"),
            )
            .chain(crate::migration_data::dl14::kubidm_scim_provisioning_access_control_profiles())
            .chain(crate::migration_data::dl14::kubidm_extension_level_4_access_control_profiles())
            // The profile before its receiver group: purging the group first would leave
            // the profile without a receiver.
            .chain(crate::migration_data::dl14::kubidm_extension_level_5_access_control_profiles())
            .chain(
                crate::migration_data::dl14::kubidm_extension_level_5_entries()
                    .expect("failed to build the kubidm extension level 5 entries"),
            )
            .chain(
                crate::migration_data::dl14::kubidm_extension_level_6_entries()
                    .expect("failed to build the kubidm extension level 6 entries"),
            )
            .chain(crate::migration_data::dl14::kubidm_extension_level_7_access_control_profiles())
            .filter_map(|entry| entry.get_uuid())
            .filter(|uuid| *uuid != UUID_IDM_HIGH_PRIVILEGE)
            .collect()
    }

    /// The fork's patched target scope of `idm_acp_acp_manage` (delegations excluded).
    fn kubidm_acp_manage_patched_target() -> ProtoFilter {
        let mut entry = crate::migration_data::dl_1_13::phase_7_builtin_access_control_profiles()
            .into_iter()
            .find(|entry| entry.get_uuid() == Some(UUID_IDM_ACP_ACP_MANAGE_V1))
            .expect("idm_acp_acp_manage not shipped");
        crate::migration_data::dl14::kubidm_patch_builtin_acp(&mut entry);
        entry
            .get_ava_single_protofilter(Attribute::AcpTargetScope)
            .cloned()
            .expect("idm_acp_acp_manage has no target scope")
    }

    fn kubidm_acp_manage_extended(write_txn: &mut QueryServerWriteTransaction<'_>) -> bool {
        let acp = write_txn
            .internal_search_uuid(UUID_IDM_ACP_ACP_MANAGE_V1)
            .expect("idm_acp_acp_manage missing");
        // Check the extra attributes (step-up and time restriction)
        let attrs_ok = crate::migration_data::dl14::KUBIDM_ACP_MANAGE_EXTRA_ATTRS
            .iter()
            .all(|attr| {
                [
                    Attribute::AcpSearchAttr,
                    Attribute::AcpModifyRemovedAttr,
                    Attribute::AcpModifyPresentAttr,
                    Attribute::AcpCreateAttr,
                ]
                .into_iter()
                .all(|grant| acp.attribute_equality(grant, &PartialValue::new_iutf8(attr.as_str())))
            });
        // Check the target scope patch
        let target_ok = acp.get_ava_single_protofilter(Attribute::AcpTargetScope)
            == Some(&kubidm_acp_manage_patched_target());
        attrs_ok && target_ok
    }

    /// No profile grants the retired PIP condition attribute any more.
    fn kubidm_pip_grants_absent(write_txn: &mut QueryServerWriteTransaction<'_>) -> bool {
        let grant = PartialValue::new_iutf8(Attribute::AcpReceiverPipCondition.as_str());
        [
            Attribute::AcpSearchAttr,
            Attribute::AcpModifyRemovedAttr,
            Attribute::AcpModifyPresentAttr,
            Attribute::AcpCreateAttr,
        ]
        .into_iter()
        .all(|attr| {
            write_txn
                .internal_search(filter_all!(f_eq(attr, grant.clone())))
                .expect("search failed")
                .is_empty()
        }) && write_txn
            .internal_search(filter_all!(f_pres(Attribute::AcpReceiverPipCondition)))
            .expect("search failed")
            .is_empty()
    }

    /// Assert the complete extension state: the marker at the target level and every
    /// fork built-in present, loaded and wired in.
    fn kubidm_assert_extensions_complete(write_txn: &mut QueryServerWriteTransaction<'_>) {
        assert_eq!(
            write_txn.kubidm_extension_level(),
            Ok(KUBIDM_EXTENSION_TGT_LEVEL)
        );
        let marker = write_txn
            .internal_search_uuid(UUID_KUBIDM_EXTENSION_INFO)
            .expect("extension marker missing");
        assert!(
            marker.attribute_equality(Attribute::Class, &EntryClass::KubidmExtensionInfo.into())
        );
        for uuid in kubidm_owned_builtin_uuids() {
            assert!(
                write_txn.internal_exists_uuid(uuid).expect("search failed"),
                "kubidm builtin {uuid} missing"
            );
        }
        let high_privilege = write_txn
            .internal_search_uuid(UUID_IDM_HIGH_PRIVILEGE)
            .expect("idm_high_privilege missing");
        assert!(high_privilege.attribute_equality(
            Attribute::Member,
            &PartialValue::Refer(UUID_IDM_APPROVAL_ADMINS)
        ));
        assert!(high_privilege.attribute_equality(
            Attribute::Member,
            &PartialValue::Refer(UUID_IDM_SCIM_PROVISIONING_ADMINS)
        ));
        assert!(high_privilege.attribute_equality(
            Attribute::Member,
            &PartialValue::Refer(UUID_IDM_DYNGROUP_ADMINS)
        ));
        assert!(high_privilege.attribute_equality(
            Attribute::Member,
            &PartialValue::Refer(UUID_IDM_ACCESS_REVIEW_ADMINS)
        ));
        assert!(kubidm_acp_manage_extended(write_txn));
        assert!(kubidm_pip_grants_absent(write_txn));
        crate::server::access::assert_builtin_acps_all_loaded(write_txn);
    }

    /// A fresh database is bootstrapped with the marker at the target level, and a
    /// restart with a current marker runs no extension migration (the marker is not
    /// rewritten; pre-release builds still re-run the domain migrations).
    #[qs_test]
    async fn test_kubidm_extension_marker_fresh_database(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        let mut write_txn = server.write(ct).await.unwrap();
        kubidm_assert_extensions_complete(&mut write_txn);
        let changed = |write_txn: &mut QueryServerWriteTransaction<'_>| {
            write_txn
                .internal_search_uuid(UUID_KUBIDM_EXTENSION_INFO)
                .expect("marker missing")
                .get_last_changed()
        };
        let before = changed(&mut write_txn);
        drop(write_txn);

        for offset in [1, 2] {
            kubidm_restart(server, ct + Duration::from_secs(offset))
                .await
                .expect("restart failed");
        }

        let mut write_txn = server.write(ct + Duration::from_secs(3)).await.unwrap();
        kubidm_assert_extensions_complete(&mut write_txn);
        assert_eq!(changed(&mut write_txn), before);
    }

    /// A database converted from upstream at the target domain level has neither the
    /// marker nor any fork built-in, and runs no domain migration. Start up installs the
    /// whole extension set and records the level.
    #[qs_test]
    async fn test_kubidm_extension_marker_upstream_database(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        let mut uuids = kubidm_owned_builtin_uuids();
        uuids.push(UUID_KUBIDM_EXTENSION_INFO);
        let ct = kubidm_purge_entries(server, ct, &uuids).await;

        // Revert the fork's extension of the upstream ACP management profile.
        let upstream_target =
            crate::migration_data::dl_1_13::phase_7_builtin_access_control_profiles()
                .into_iter()
                .find(|entry| entry.get_uuid() == Some(UUID_IDM_ACP_ACP_MANAGE_V1))
                .and_then(|entry| {
                    entry
                        .get_ava_single_protofilter(Attribute::AcpTargetScope)
                        .cloned()
                })
                .expect("idm_acp_acp_manage not shipped");
        let mut write_txn = server.write(ct).await.unwrap();
        write_txn
            .internal_modify_uuid(
                UUID_IDM_ACP_ACP_MANAGE_V1,
                &ModifyList::new_purge_and_set(
                    Attribute::AcpTargetScope,
                    Value::JsonFilt(upstream_target),
                ),
            )
            .expect("failed to revert the acp manage extension");
        assert!(!kubidm_acp_manage_extended(&mut write_txn));
        assert_eq!(
            write_txn.kubidm_extension_level(),
            Ok(KUBIDM_EXTENSION_LEVEL_0)
        );
        // Referential integrity removed the membership with the group.
        assert!(!write_txn
            .internal_search_uuid(UUID_IDM_HIGH_PRIVILEGE)
            .expect("idm_high_privilege missing")
            .attribute_equality(
                Attribute::Member,
                &PartialValue::Refer(UUID_IDM_APPROVAL_ADMINS)
            ));
        assert_eq!(write_txn.get_domain_version(), DOMAIN_TGT_LEVEL);
        write_txn.commit().expect("Unable to commit");

        kubidm_restart(server, ct + Duration::from_secs(1))
            .await
            .expect("conversion failed");
        let mut write_txn = server.write(ct + Duration::from_secs(2)).await.unwrap();
        kubidm_assert_extensions_complete(&mut write_txn);
        drop(write_txn);

        // And it is stable across a further restart.
        kubidm_restart(server, ct + Duration::from_secs(3))
            .await
            .expect("restart failed");
        let mut write_txn = server.write(ct + Duration::from_secs(4)).await.unwrap();
        kubidm_assert_extensions_complete(&mut write_txn);
    }

    /// A database at extension level 1 has an `idm_acp_acp_manage` that can not manage the
    /// step-up and time restriction attributes of access control profiles. Start up
    /// raises it to the target level, which adds them, and keeps the level 1 extension.
    #[qs_test]
    async fn test_kubidm_extension_level_1_to_2(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        let mut write_txn = server.write(ct).await.unwrap();
        let level_2_attrs = [
            Attribute::AcpRequireReauth,
            Attribute::AcpReauthMaxAge,
            Attribute::AcpTimeRestrictionStart,
            Attribute::AcpTimeRestrictionEnd,
        ];
        let mods = level_2_attrs
            .iter()
            .flat_map(|attr| {
                [
                    Attribute::AcpSearchAttr,
                    Attribute::AcpModifyRemovedAttr,
                    Attribute::AcpModifyPresentAttr,
                    Attribute::AcpCreateAttr,
                ]
                .into_iter()
                .map(|grant| Modify::Removed(grant, PartialValue::new_iutf8(attr.as_str())))
            })
            .collect();
        write_txn
            .internal_modify_uuid(UUID_IDM_ACP_ACP_MANAGE_V1, &ModifyList::new_list(mods))
            .expect("failed to revert the level 2 extension");
        write_txn
            .internal_modify_uuid(
                UUID_KUBIDM_EXTENSION_INFO,
                &ModifyList::new_purge_and_set(
                    Attribute::KubidmExtensionLevel,
                    Value::new_uint32(KUBIDM_EXTENSION_LEVEL_1),
                ),
            )
            .expect("failed to lower the marker");
        assert!(!kubidm_acp_manage_extended(&mut write_txn));
        write_txn.commit().expect("Unable to commit");

        kubidm_restart(server, ct + Duration::from_secs(1))
            .await
            .expect("migration failed");
        let mut write_txn = server.write(ct + Duration::from_secs(2)).await.unwrap();
        kubidm_assert_extensions_complete(&mut write_txn);
        assert_eq!(
            write_txn.kubidm_extension_level(),
            Ok(KUBIDM_EXTENSION_TGT_LEVEL)
        );
    }

    /// Kubidm: write what upstream can leave behind: a person who still counts as a member of
    /// `idm_people_admins`, two groups that keep it for each other, and a person who misses the
    /// membership of a group that lists them. The members of a dynamic group are wrong too: it lists
    /// a person who doesn't match its rule, and one in the recycle bin, but not the one who matches.
    async fn kubidm_break_memberships(server: &QueryServer, ct: Duration) -> [Uuid; 6] {
        let [left, missing, first, second, dynamic, deleted] = [(); 6].map(|()| Uuid::new_v4());
        let mut txn = server.write(ct).await.unwrap();
        let person = |uuid: Uuid, name: &str| {
            entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Account.to_value()),
                (Attribute::Class, EntryClass::Person.to_value()),
                (Attribute::Name, Value::new_iname(name)),
                (Attribute::Uuid, Value::Uuid(uuid)),
                (Attribute::DisplayName, Value::new_utf8s(name))
            )
        };
        let group = |uuid: Uuid, name: &str, members: [Uuid; 2]| {
            entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Group.to_value()),
                (Attribute::Name, Value::new_iname(name)),
                (Attribute::Uuid, Value::Uuid(uuid)),
                (Attribute::Member, Value::ReferN(members[0])),
                (Attribute::Member, Value::ReferN(members[1]))
            )
        };
        txn.internal_create(vec![
            person(left, "left"),
            person(missing, "missing"),
            person(deleted, "deleted"),
            entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Group.to_value()),
                (Attribute::Class, EntryClass::DynGroup.to_value()),
                (Attribute::Name, Value::new_iname("dynamic")),
                (Attribute::Uuid, Value::Uuid(dynamic)),
                (
                    Attribute::DynGroupFilter,
                    Value::JsonFilt(ProtoFilter::Eq(
                        Attribute::Name.to_string(),
                        "missing".to_string()
                    ))
                )
            ),
            group(first, "first", [second, left]),
            group(second, "second", [first, missing]),
        ])
        .expect("failed to create the entries");
        txn.internal_delete_uuid(deleted)
            .expect("failed to delete the person");
        let filt = filter!(f_or!([
            f_eq(Attribute::Uuid, PartialValue::Uuid(dynamic)),
            f_eq(Attribute::Uuid, PartialValue::Uuid(left)),
            f_eq(Attribute::Uuid, PartialValue::Uuid(missing)),
            f_eq(Attribute::Uuid, PartialValue::Uuid(first)),
            f_eq(Attribute::Uuid, PartialValue::Uuid(second))
        ]));
        let mut work_set = txn.internal_search_writeable(&filt).unwrap();
        for (_, entry) in work_set.iter_mut() {
            if entry.get_uuid() == Some(missing) {
                entry.purge_ava(Attribute::MemberOf);
                entry.purge_ava(Attribute::DirectMemberOf);
            } else if entry.get_uuid() == Some(dynamic) {
                entry.purge_ava(Attribute::DynMember);
                entry.add_ava(Attribute::DynMember, Value::ReferN(left));
                entry.add_ava(Attribute::DynMember, Value::ReferN(deleted));
            } else {
                entry.add_ava(Attribute::MemberOf, Value::ReferN(UUID_IDM_PEOPLE_ADMINS));
            }
        }
        txn.internal_apply_writable(work_set).unwrap();
        txn.commit().expect("Unable to commit");

        let wrong = server.verify().await;
        assert_eq!(
            wrong
                .iter()
                .filter(|r| matches!(r, Err(ConsistencyError::MemberOfInvalid(_))))
                .count(),
            // Two for the first person: directmemberof is wrong too.
            5
        );
        [left, missing, first, second, dynamic, deleted]
    }

    async fn kubidm_assert_memberships(server: &QueryServer, uuids: [Uuid; 6]) {
        let mut txn = server.read().await.unwrap();
        let [left, missing, first, second, dynamic, _] = uuids;
        let group = txn.internal_search_uuid(dynamic).unwrap();
        assert_eq!(
            group.get_ava_refer(Attribute::DynMember),
            Some(&BTreeSet::from([missing]))
        );
        for (uuid, is_in) in [(left, false), (missing, true)] {
            let entry = txn.internal_search_uuid(uuid).unwrap();
            assert_eq!(
                entry.attribute_equality(Attribute::MemberOf, &PartialValue::Refer(dynamic)),
                is_in
            );
        }
        for uuid in [left, missing, first, second] {
            let entry = txn.internal_search_uuid(uuid).unwrap();
            for group in [first, second] {
                assert!(entry.attribute_equality(Attribute::MemberOf, &PartialValue::Refer(group)));
            }
            assert!(!entry.attribute_equality(
                Attribute::MemberOf,
                &PartialValue::Refer(UUID_IDM_PEOPLE_ADMINS)
            ));
        }
    }

    /// A database of Kanidm 1.13 is at the target domain level already.
    #[qs_test]
    async fn test_kubidm_corrects_memberships_upstream_database(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        let ct = kubidm_purge_entries(server, ct, &[UUID_KUBIDM_EXTENSION_INFO]).await;
        let uuids = kubidm_break_memberships(server, ct).await;
        kubidm_restart(server, ct + Duration::from_secs(1))
            .await
            .expect("conversion failed");
        kubidm_assert_memberships(server, uuids).await;
    }

    /// A database of Kanidm 1.12 also gets the domain migration.
    #[qs_test(domain_level=DOMAIN_PREVIOUS_TGT_LEVEL)]
    async fn test_kubidm_corrects_memberships_domain_migration(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        let uuids = kubidm_break_memberships(server, ct).await;
        kubidm_restart(server, ct + Duration::from_secs(1))
            .await
            .expect("conversion failed");
        kubidm_assert_memberships(server, uuids).await;
    }

    /// A database converted before the marker existed has the fork built-ins but no
    /// marker. Start up records the level without losing local changes to them.
    #[qs_test]
    async fn test_kubidm_extension_marker_pre_marker_database(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        let ct = kubidm_purge_entries(server, ct, &[UUID_KUBIDM_EXTENSION_INFO]).await;

        let member = Uuid::new_v4();
        let mut write_txn = server.write(ct).await.unwrap();
        write_txn
            .internal_create(vec![entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Account.to_value()),
                (Attribute::Class, EntryClass::Person.to_value()),
                (Attribute::Name, Value::new_iname("approval_admin")),
                (Attribute::Uuid, Value::Uuid(member)),
                (Attribute::DisplayName, Value::new_utf8s("Approval Admin"))
            )])
            .expect("failed to create person");
        write_txn
            .internal_modify_uuid(
                UUID_IDM_APPROVAL_ADMINS,
                &ModifyList::new_append(Attribute::Member, Value::ReferN(member)),
            )
            .expect("failed to add member");
        assert_eq!(
            write_txn.kubidm_extension_level(),
            Ok(KUBIDM_EXTENSION_LEVEL_0)
        );
        write_txn.commit().expect("Unable to commit");

        kubidm_restart(server, ct + Duration::from_secs(1))
            .await
            .expect("migration failed");
        let mut write_txn = server.write(ct + Duration::from_secs(2)).await.unwrap();
        kubidm_assert_extensions_complete(&mut write_txn);
        assert!(write_txn
            .internal_search_uuid(UUID_IDM_APPROVAL_ADMINS)
            .expect("idm_approval_admins missing")
            .attribute_equality(Attribute::Member, &PartialValue::Refer(member)));
    }

    /// A marker from a newer Kubidm release fails start up closed, before any migration
    /// and without changing the database.
    #[qs_test]
    async fn test_kubidm_extension_marker_future_level_rejected(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        let future = KUBIDM_EXTENSION_TGT_LEVEL + 1;
        let mut write_txn = server.write(ct).await.unwrap();
        write_txn
            .internal_modify_uuid(
                UUID_KUBIDM_EXTENSION_INFO,
                &ModifyList::new_purge_and_set(
                    Attribute::KubidmExtensionLevel,
                    Value::new_uint32(future),
                ),
            )
            .expect("failed to raise the marker");
        let before = write_txn
            .internal_search_uuid(UUID_KUBIDM_EXTENSION_INFO)
            .expect("marker missing")
            .get_last_changed();
        write_txn.commit().expect("Unable to commit");

        assert_eq!(
            kubidm_restart(server, ct + Duration::from_secs(1)).await,
            Err(OperationError::MG0010DowngradeNotAllowed)
        );

        let mut write_txn = server.write(ct + Duration::from_secs(2)).await.unwrap();
        assert_eq!(write_txn.kubidm_extension_level(), Ok(future));
        assert_eq!(
            write_txn
                .internal_search_uuid(UUID_KUBIDM_EXTENSION_INFO)
                .expect("marker missing")
                .get_last_changed(),
            before
        );
        assert_eq!(
            write_txn.kubidm_apply_extension_migrations(future),
            Err(OperationError::MG0010DowngradeNotAllowed)
        );
    }

    /// A database at extension level 1 (with the Policy Information Point framework):
    /// level 2 disables and clears every PIP-conditioned profile instead of widening it,
    /// and removes the retired attribute's grants (from the fork's former extension of
    /// `idm_acp_acp_manage` and from local profiles).
    #[qs_test]
    async fn test_kubidm_extension_level_2_from_level_1(server: &QueryServer) {
        let ct = duration_from_epoch_now();

        let retired = Attribute::AcpReceiverPipCondition;
        let grant = || Value::new_iutf8n(retired.as_str());
        let pip_acp = Uuid::new_v4();
        let plain_acp = Uuid::new_v4();
        let local_grant_acp = Uuid::new_v4();
        let acp = |uuid: Uuid, name: &str| {
            entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (
                    Attribute::Class,
                    EntryClass::AccessControlProfile.to_value()
                ),
                (
                    Attribute::Class,
                    EntryClass::AccessControlReceiverGroup.to_value()
                ),
                (
                    Attribute::Class,
                    EntryClass::AccessControlTargetScope.to_value()
                ),
                (Attribute::Class, EntryClass::AccessControlSearch.to_value()),
                (Attribute::Name, Value::new_iname(name)),
                (Attribute::Uuid, Value::Uuid(uuid)),
                (
                    Attribute::AcpReceiverGroup,
                    Value::ReferN(UUID_IDM_ALL_PERSONS)
                ),
                (
                    Attribute::AcpTargetScope,
                    Value::new_json_filter_s("{\"eq\":[\"class\",\"person\"]}").expect("filter")
                ),
                (
                    Attribute::AcpSearchAttr,
                    Value::new_iutf8n(Attribute::Name.as_str())
                )
            )
        };

        let mut write_txn = server.write(ct).await.unwrap();
        // Back to the level 1 state: the PIP grants in idm_acp_acp_manage.
        write_txn
            .internal_modify_uuid(
                UUID_IDM_ACP_ACP_MANAGE_V1,
                &ModifyList::new_list(
                    [
                        Attribute::AcpSearchAttr,
                        Attribute::AcpModifyRemovedAttr,
                        Attribute::AcpModifyPresentAttr,
                        Attribute::AcpCreateAttr,
                    ]
                    .into_iter()
                    .map(|attr| Modify::Present(attr, grant()))
                    .collect(),
                ),
            )
            .expect("failed to restore the level 1 grants");
        write_txn
            .internal_modify_uuid(
                UUID_KUBIDM_EXTENSION_INFO,
                &ModifyList::new_purge_and_set(
                    Attribute::KubidmExtensionLevel,
                    Value::new_uint32(KUBIDM_EXTENSION_LEVEL_1),
                ),
            )
            .expect("failed to lower the marker");

        // The level 1 schema allowed the condition on profiles; the current one only
        // keeps the attribute, so the stored state is reproduced with an extensible
        // object. The bootstrap phase stores the profile the current parser refuses
        // (skipped, as start up does), as a level 1 database has it.
        let mut conditioned = acp(pip_acp, "pip_conditioned");
        conditioned.add_ava(Attribute::Class, EntryClass::ExtensibleObject.to_value());
        conditioned.add_ava(
            retired.clone(),
            Value::new_iutf8n("{\"source\":\"hr\",\"attribute\":\"department\",\"equals\":\"it\"}"),
        );
        let mut local_grant = acp(local_grant_acp, "local_pip_grant");
        local_grant.add_ava(Attribute::AcpSearchAttr, grant());
        write_txn.set_phase_bootstrap();
        write_txn
            .internal_create(vec![acp(plain_acp, "plain"), local_grant, conditioned])
            .expect("failed to create profiles");
        write_txn.commit().expect("Unable to commit");

        kubidm_restart(server, ct + Duration::from_secs(1))
            .await
            .expect("migration failed");

        let mut write_txn = server.write(ct + Duration::from_secs(2)).await.unwrap();
        kubidm_assert_extensions_complete(&mut write_txn);
        let disabled = write_txn
            .internal_search_uuid(pip_acp)
            .expect("conditioned profile missing");
        assert!(disabled.attribute_equality(Attribute::AcpEnable, &PartialValue::new_bool(false)));
        assert!(disabled
            .get_ava_set(Attribute::AcpReceiverPipCondition)
            .is_none());
        assert!(!write_txn
            .get_accesscontrols()
            .get_search()
            .iter()
            .any(|acs| acs.acp.uuid() == pip_acp));
        // Untouched otherwise.
        let plain = write_txn
            .internal_search_uuid(plain_acp)
            .expect("plain profile missing");
        assert!(plain.get_ava_set(Attribute::AcpEnable).is_none());
        let local = write_txn
            .internal_search_uuid(local_grant_acp)
            .expect("local profile missing");
        assert!(local.get_ava_set(Attribute::AcpEnable).is_none());
        assert!(local.attribute_equality(
            Attribute::AcpSearchAttr,
            &PartialValue::new_iutf8(Attribute::Name.as_str())
        ));
    }

    /// A database at extension level 2 has no outbound SCIM provisioning built-ins. Level 3
    /// creates the admin group (high privilege) and its profile, and keeps the rest.
    #[qs_test]
    async fn test_kubidm_extension_level_3_from_level_2(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        let ct = kubidm_purge_entries(
            server,
            ct,
            &[
                UUID_IDM_SCIM_PROVISIONING_ADMINS,
                UUID_IDM_ACP_SCIM_PROVISIONING_TARGET_MANAGE,
            ],
        )
        .await;

        let mut write_txn = server.write(ct).await.unwrap();
        write_txn
            .internal_modify_uuid(
                UUID_KUBIDM_EXTENSION_INFO,
                &ModifyList::new_purge_and_set(
                    Attribute::KubidmExtensionLevel,
                    Value::new_uint32(KUBIDM_EXTENSION_LEVEL_2),
                ),
            )
            .expect("failed to lower the marker");
        // Referential integrity removed the membership with the group.
        assert!(!write_txn
            .internal_search_uuid(UUID_IDM_HIGH_PRIVILEGE)
            .expect("idm_high_privilege missing")
            .attribute_equality(
                Attribute::Member,
                &PartialValue::Refer(UUID_IDM_SCIM_PROVISIONING_ADMINS)
            ));
        write_txn.commit().expect("Unable to commit");

        kubidm_restart(server, ct + Duration::from_secs(1))
            .await
            .expect("migration failed");

        let mut write_txn = server.write(ct + Duration::from_secs(2)).await.unwrap();
        kubidm_assert_extensions_complete(&mut write_txn);
        let group = write_txn
            .internal_search_uuid(UUID_IDM_SCIM_PROVISIONING_ADMINS)
            .expect("idm_scim_provisioning_admins missing");
        assert!(
            group.attribute_equality(Attribute::Member, &PartialValue::Refer(UUID_SYSTEM_ADMINS))
        );
    }

    /// A database at extension level 3: level 4 installs (or restores) the sign-in
    /// policy access control profile.
    #[qs_test]
    async fn test_kubidm_extension_level_4_from_level_3(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        let granted = || PartialValue::new_iutf8(Attribute::SignInPolicySourceCidr.as_str());

        let mut write_txn = server.write(ct).await.unwrap();
        write_txn
            .internal_modify_uuid(
                UUID_IDM_ACP_SIGN_IN_POLICY_MANAGE,
                &ModifyList::new_list(vec![Modify::Removed(Attribute::AcpSearchAttr, granted())]),
            )
            .expect("failed to degrade the profile");
        write_txn
            .internal_modify_uuid(
                UUID_KUBIDM_EXTENSION_INFO,
                &ModifyList::new_purge_and_set(
                    Attribute::KubidmExtensionLevel,
                    Value::new_uint32(KUBIDM_EXTENSION_LEVEL_3),
                ),
            )
            .expect("failed to lower the marker");
        write_txn.commit().expect("Unable to commit");

        kubidm_restart(server, ct + Duration::from_secs(1))
            .await
            .expect("migration failed");

        let mut write_txn = server.write(ct + Duration::from_secs(2)).await.unwrap();
        kubidm_assert_extensions_complete(&mut write_txn);
        let acp = write_txn
            .internal_search_uuid(UUID_IDM_ACP_SIGN_IN_POLICY_MANAGE)
            .expect("sign-in policy profile missing");
        assert!(acp.attribute_equality(Attribute::AcpSearchAttr, &granted()));
        assert!(write_txn
            .get_accesscontrols()
            .get_search()
            .iter()
            .any(|acs| acs.acp.uuid() == UUID_IDM_ACP_SIGN_IN_POLICY_MANAGE));
    }

    /// Upgrade from extension level 4: level 5 installs the dynamic group administrators
    /// (in `idm_high_privilege`) and their access control profile.
    #[qs_test]
    async fn test_kubidm_extension_level_5_from_level_4(server: &QueryServer) {
        // A level 4 database has neither the group nor the profile.
        let ct = kubidm_purge_entries(
            server,
            duration_from_epoch_now(),
            &[UUID_IDM_ACP_DYNGROUP_MANAGE, UUID_IDM_DYNGROUP_ADMINS],
        )
        .await;

        let mut write_txn = server.write(ct).await.unwrap();
        let high_privilege = write_txn
            .internal_search_uuid(UUID_IDM_HIGH_PRIVILEGE)
            .expect("idm_high_privilege missing");
        assert!(!high_privilege.attribute_equality(
            Attribute::Member,
            &PartialValue::Refer(UUID_IDM_DYNGROUP_ADMINS)
        ));
        write_txn
            .internal_modify_uuid(
                UUID_KUBIDM_EXTENSION_INFO,
                &ModifyList::new_purge_and_set(
                    Attribute::KubidmExtensionLevel,
                    Value::new_uint32(KUBIDM_EXTENSION_LEVEL_4),
                ),
            )
            .expect("failed to lower the marker");
        write_txn.commit().expect("Unable to commit");

        kubidm_restart(server, ct + Duration::from_secs(1))
            .await
            .expect("migration failed");

        let mut write_txn = server.write(ct + Duration::from_secs(2)).await.unwrap();
        kubidm_assert_extensions_complete(&mut write_txn);
        let admins = write_txn
            .internal_search_uuid(UUID_IDM_DYNGROUP_ADMINS)
            .expect("dynamic group administrators missing");
        assert!(admins.attribute_equality(Attribute::Member, &PartialValue::Refer(UUID_IDM_ADMINS)));
        assert!(write_txn
            .get_accesscontrols()
            .get_create()
            .iter()
            .any(|acs| acs.acp.uuid() == UUID_IDM_ACP_DYNGROUP_MANAGE));
    }

    /// Upgrade from extension level 5: level 6 installs the access review administrators (in
    /// `idm_high_privilege`).
    #[qs_test]
    async fn test_kubidm_extension_level_6_from_level_5(server: &QueryServer) {
        let ct = kubidm_purge_entries(
            server,
            duration_from_epoch_now(),
            &[UUID_IDM_ACCESS_REVIEW_ADMINS],
        )
        .await;

        let mut write_txn = server.write(ct).await.unwrap();
        write_txn
            .internal_modify_uuid(
                UUID_KUBIDM_EXTENSION_INFO,
                &ModifyList::new_purge_and_set(
                    Attribute::KubidmExtensionLevel,
                    Value::new_uint32(KUBIDM_EXTENSION_LEVEL_5),
                ),
            )
            .expect("failed to lower the marker");
        write_txn.commit().expect("Unable to commit");

        kubidm_restart(server, ct + Duration::from_secs(1))
            .await
            .expect("migration failed");

        let mut write_txn = server.write(ct + Duration::from_secs(2)).await.unwrap();
        kubidm_assert_extensions_complete(&mut write_txn);
        let admins = write_txn
            .internal_search_uuid(UUID_IDM_ACCESS_REVIEW_ADMINS)
            .expect("access review administrators missing");
        assert!(admins.attribute_equality(Attribute::Member, &PartialValue::Refer(UUID_IDM_ADMINS)));
    }

    /// Upgrade from extension level 6: level 7 installs the access control profile for the
    /// maximum duration of just-in-time access.
    #[qs_test]
    async fn test_kubidm_extension_level_7_from_level_6(server: &QueryServer) {
        let ct = kubidm_purge_entries(
            server,
            duration_from_epoch_now(),
            &[UUID_IDM_ACP_HP_GROUP_MAX_GRANT_MANAGE],
        )
        .await;

        let mut write_txn = server.write(ct).await.unwrap();
        write_txn
            .internal_modify_uuid(
                UUID_KUBIDM_EXTENSION_INFO,
                &ModifyList::new_purge_and_set(
                    Attribute::KubidmExtensionLevel,
                    Value::new_uint32(KUBIDM_EXTENSION_LEVEL_6),
                ),
            )
            .expect("failed to lower the marker");
        write_txn.commit().expect("Unable to commit");

        kubidm_restart(server, ct + Duration::from_secs(1))
            .await
            .expect("migration failed");

        let mut write_txn = server.write(ct + Duration::from_secs(2)).await.unwrap();
        kubidm_assert_extensions_complete(&mut write_txn);
        assert!(write_txn
            .get_accesscontrols()
            .get_modify()
            .iter()
            .any(|acs| acs.acp.uuid() == UUID_IDM_ACP_HP_GROUP_MAX_GRANT_MANAGE));
    }

    /// Upgrade from extension level 7: level 8 only adds data. A credential reset link from
    /// before stays as it is, without an issuer.
    #[qs_test]
    async fn test_kubidm_extension_level_8_from_level_7(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        let person = Uuid::new_v4();
        let link = IntentTokenState::Valid {
            max_ttl: ct + Duration::from_secs(3600),
            perms: CredUpdateSessionPerms {
                ext_cred_portal_can_view: false,
                primary_can_edit: true,
                passkeys_can_edit: true,
                attested_passkeys_can_edit: true,
                unixcred_can_edit: false,
                sshpubkey_can_edit: false,
            },
            issuer: None,
        };

        let mut write_txn = server.write(ct).await.unwrap();
        write_txn
            .internal_create(vec![entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Account.to_value()),
                (Attribute::Class, EntryClass::Person.to_value()),
                (Attribute::Name, Value::new_iname("level_7_person")),
                (Attribute::Uuid, Value::Uuid(person)),
                (Attribute::DisplayName, Value::new_utf8s("Level 7 Person")),
                (
                    Attribute::CredentialUpdateIntentToken,
                    Value::IntentToken("level-7-link".to_string(), link.clone())
                )
            )])
            .expect("failed to create person");
        write_txn
            .internal_modify_uuid(
                UUID_KUBIDM_EXTENSION_INFO,
                &ModifyList::new_purge_and_set(
                    Attribute::KubidmExtensionLevel,
                    Value::new_uint32(KUBIDM_EXTENSION_LEVEL_7),
                ),
            )
            .expect("failed to lower the marker");
        write_txn.commit().expect("Unable to commit");

        kubidm_restart(server, ct + Duration::from_secs(1))
            .await
            .expect("migration failed");

        let mut write_txn = server.write(ct + Duration::from_secs(2)).await.unwrap();
        kubidm_assert_extensions_complete(&mut write_txn);
        let entry = write_txn
            .internal_search_uuid(person)
            .expect("person missing");
        assert!(!entry.attribute_pres(Attribute::UiGuideHidden));
        assert_eq!(
            entry
                .get_ava_as_intenttokens(Attribute::CredentialUpdateIntentToken)
                .and_then(|links| links.get("level-7-link")),
            Some(&link)
        );
        // The person can store the choice now.
        write_txn
            .internal_modify_uuid(
                person,
                &ModifyList::new_purge_and_set(Attribute::UiGuideHidden, Value::Bool(true)),
            )
            .expect("failed to store the choice");
    }

    /// A database at the target levels, whose index tables predate an indexed attribute of
    /// the in-memory schema (here: all of them), is reindexed at start up.
    #[qs_test]
    async fn test_kubidm_missing_indexes_created(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        let mut write_txn = server.write(ct).await.unwrap();
        write_txn
            .get_be_txn()
            .danger_purge_idxs()
            .expect("failed to purge the indexes");
        assert!(!write_txn
            .get_be_txn()
            .missing_idxs()
            .expect("failed to list the indexes")
            .is_empty());
        write_txn.commit().expect("Unable to commit");

        kubidm_restart(server, ct + Duration::from_secs(1))
            .await
            .expect("start up failed");

        let mut write_txn = server.write(ct + Duration::from_secs(2)).await.unwrap();
        assert!(write_txn
            .get_be_txn()
            .missing_idxs()
            .expect("failed to list the indexes")
            .is_empty());
    }

    /// The schema indexes an attribute that this database has no index table for. A release has no
    /// migration to run at start up, so nothing else rebuilds the indexes.
    #[qs_test]
    async fn test_kubidm_missing_index_created_by_release(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        kubidm_restart_as_release(server, ct).await;

        let mut write_txn = server.write(ct + Duration::from_secs(1)).await.unwrap();
        write_txn
            .run_without_index(DOMAIN_TGT_LEVEL, &Attribute::DisplayName)
            .expect("failed to change the schema");
        write_txn.reindex(false).expect("failed to reindex");
        write_txn.commit().expect("Unable to commit");
        let index = "idx_eq_displayname".to_string();
        let mut read_txn = server.read().await.unwrap();
        let indexes = read_txn.get_be_txn().list_indexes().unwrap();
        assert!(!indexes.contains(&index));
        drop(read_txn);

        let ct = ct + Duration::from_secs(2);
        assert_eq!(kubidm_restart_as_release(server, ct).await, 1);

        let mut read_txn = server.read().await.unwrap();
        let indexes = read_txn.get_be_txn().list_indexes().unwrap();
        assert!(indexes.contains(&index));
        drop(read_txn);
        assert_indexes_match_entries(server).await;

        // It is not repeated.
        let ct = ct + Duration::from_secs(1);
        assert_eq!(kubidm_restart_as_release(server, ct).await, 0);
    }

    /// An index table that the schema does not use is not kept up to date. Start up removes it, so
    /// that a later version that indexes the attribute again makes a new one.
    #[qs_test]
    async fn test_kubidm_unused_index_removed_by_release(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        kubidm_restart_as_release(server, ct).await;

        let mut write_txn = server.write(ct + Duration::from_secs(1)).await.unwrap();
        let be_txn = write_txn.get_be_txn();
        assert_eq!(be_txn.unused_idxs(), Ok(Vec::new()));
        be_txn
            .get_idlayer()
            .create_idx(&Attribute::from("not_indexed_now"), IndexType::Equality)
            .expect("failed to create the index");
        assert_eq!(
            be_txn.unused_idxs(),
            Ok(vec!["idx_eq_not_indexed_now".to_string()])
        );
        write_txn.commit().expect("Unable to commit");

        let ct = ct + Duration::from_secs(2);
        assert_eq!(kubidm_restart_as_release(server, ct).await, 1);
        assert_indexes_match_entries(server).await;

        // It is not repeated.
        let ct = ct + Duration::from_secs(1);
        assert_eq!(kubidm_restart_as_release(server, ct).await, 0);
    }

    /// The parser refuses a profile that still has a retired PIP condition (say, one
    /// replicated from a level 1 server), so it can never be widened to every receiver.
    #[qs_test]
    async fn test_kubidm_retired_pip_condition_refused(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        let mut write_txn = server.write(ct).await.unwrap();
        let entry = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::ExtensibleObject.to_value()),
            (
                Attribute::Class,
                EntryClass::AccessControlProfile.to_value()
            ),
            (
                Attribute::Class,
                EntryClass::AccessControlReceiverGroup.to_value()
            ),
            (
                Attribute::Class,
                EntryClass::AccessControlTargetScope.to_value()
            ),
            (Attribute::Class, EntryClass::AccessControlSearch.to_value()),
            (Attribute::Name, Value::new_iname("pip_conditioned")),
            (Attribute::Uuid, Value::Uuid(Uuid::new_v4())),
            (
                Attribute::AcpReceiverGroup,
                Value::ReferN(UUID_IDM_ALL_PERSONS)
            ),
            (
                Attribute::AcpTargetScope,
                Value::new_json_filter_s("{\"eq\":[\"class\",\"person\"]}").expect("filter")
            ),
            (
                Attribute::AcpSearchAttr,
                Value::new_iutf8n(Attribute::Name.as_str())
            ),
            (Attribute::AcpReceiverPipCondition, Value::new_iutf8n("{}"))
        );
        // Access control profiles are parsed when the change is committed.
        let res = write_txn
            .internal_create(vec![entry])
            .and_then(|()| write_txn.commit());
        assert!(
            matches!(res, Err(OperationError::InvalidAcpState(_))),
            "{res:?}"
        );
    }
}
