//! ⚠️  Operations in this set of actor handlers are INTERNAL and MAY bypass
//! access controls. Access is *IMPLIED* by the use of these via the internal
//! admin unixd socket.

use crate::{QueryServerReadV1, QueryServerWriteV1};
use crypto_glue::s256::Sha256Output;
use kubidm_proto::{
    internal::{
        DomainInfo as ProtoDomainInfo, DomainUpgradeCheckReport as ProtoDomainUpgradeCheckReport,
    },
    scim_v1::client::ScimAssertGeneric,
};
use kubidmd_lib::{
    audit::{AuditActor, AuditEvent, AuditEventType, AuditOutcome, AuditTarget, TargetKind},
    event::{
        ApprovalSweepEvent, PurgeDeleteAfterEvent, PurgeRecycledEvent, PurgeTombstoneEvent,
        RefreshTimeBoundedMembershipEvent,
    },
    idm::delayed::DelayedAction,
    prelude::*,
    server::builtin_missing::{MissingProtection, ProtectionRestore, ProtectionWatch},
    server::scim::ScimAssertEvent,
};
use tracing::{Instrument, Level};

/// Kubidm: what a check of the built-in groups that protect others did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtectingGroupsCheck {
    /// How many groups are missing now.
    pub missing: usize,
    /// How many groups it restored.
    pub restored: usize,
    /// How many built-in groups are in the recycle bin because of a conflict.
    pub in_conflict: usize,
}

impl QueryServerReadV1 {
    #[instrument(
        level = "info",
        skip_all,
        fields(uuid = ?eventid)
    )]
    pub(crate) async fn handle_domain_show(
        &self,
        eventid: Uuid,
    ) -> Result<ProtoDomainInfo, OperationError> {
        let mut idms_prox_read = self.idms.proxy_read().await?;

        idms_prox_read.qs_read.public_domain_info()
    }

    #[instrument(
        level = "info",
        skip_all,
        fields(uuid = ?eventid)
    )]
    pub(crate) async fn handle_domain_upgrade_check(
        &self,
        eventid: Uuid,
    ) -> Result<ProtoDomainUpgradeCheckReport, OperationError> {
        let mut idms_prox_read = self.idms.proxy_read().await?;

        idms_prox_read.qs_read.domain_upgrade_check()
    }
}

impl QueryServerWriteV1 {
    #[instrument(
        level = "info",
        skip_all,
        fields(uuid = ?msg.eventid)
    )]
    pub async fn handle_purgetombstoneevent(&self, msg: PurgeTombstoneEvent) {
        let Ok(mut idms_prox_write) = self.idms.proxy_write(duration_from_epoch_now()).await else {
            warn!("Unable to start purge tombstone event, will retry later");
            return;
        };

        let res = idms_prox_write
            .qs_write
            .purge_tombstones()
            .and_then(|_changed| idms_prox_write.commit());

        match res {
            Ok(()) => {
                debug!("Purge tombstone success");
            }
            Err(err) => {
                error!(?err, "Unable to purge tombstones");
            }
        }
    }

    #[instrument(
        level = "info",
        skip_all,
        fields(uuid = ?msg.eventid)
    )]
    pub async fn handle_purgerecycledevent(&self, msg: PurgeRecycledEvent) {
        let ct = duration_from_epoch_now();
        let Ok(mut idms_prox_write) = self.idms.proxy_write(ct).await else {
            warn!("Unable to start purge recycled event, will retry later");
            return;
        };
        let _ = idms_prox_write
            .qs_write
            .purge_recycled()
            .and_then(|touched| {
                // don't need to commit a txn with no changes
                if touched > 0 {
                    idms_prox_write.commit()
                } else {
                    Ok(())
                }
            })
            .inspect_err(|err| error!(?err, "Unable to purge recycle bin entries"));
    }

    #[instrument(
        level = "info",
        skip_all,
        fields(uuid = ?msg.eventid)
    )]
    pub async fn handle_purge_delete_after_event(&self, msg: PurgeDeleteAfterEvent) {
        let ct = duration_from_epoch_now();
        let Ok(mut idms_prox_write) = self.idms.proxy_write(ct).await else {
            warn!("Unable to start purge delete after event, will retry later");
            return;
        };
        let _ = idms_prox_write
            .qs_write
            .purge_delete_after()
            .and_then(|touched| {
                // don't need to commit a txn with no changes
                if touched > 0 {
                    idms_prox_write.commit()
                } else {
                    Ok(())
                }
            })
            .inspect_err(|err| error!(?err, "Unable to purge delete after entries"));
    }

    #[instrument(
        level = "info",
        skip_all,
        fields(uuid = ?msg.eventid)
    )]
    pub async fn handle_refresh_time_bounded_membership_event(
        &self,
        msg: RefreshTimeBoundedMembershipEvent,
    ) -> Result<(), OperationError> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_write = self.idms.proxy_write(ct).await.inspect_err(|err| {
            warn!(
                ?err,
                "Unable to start time bounded membership refresh, will retry later"
            )
        })?;
        idms_prox_write
            .qs_write
            .refresh_time_bounded_memberships()
            .and_then(|touched| {
                // don't need to commit a txn with no changes
                if touched > 0 {
                    idms_prox_write.commit()
                } else {
                    Ok(())
                }
            })
            .inspect_err(|err| error!(?err, "Unable to refresh time bounded memberships"))
    }

    /// Kubidm: check, in a read transaction, whether a time-bounded grant started or
    /// expired without memberof reflecting it, and only then run the write refresh. This
    /// runs every second (see `IntervalActor::start_time_bounded_refresh`), so it must stay
    /// quiet and cheap when there is nothing to do.
    ///
    /// `Ok` means memberof reflects the grants: there was nothing to do, or the refresh was
    /// committed. The errors are logged here, and returned so that the metrics only report
    /// a check that succeeded.
    pub async fn handle_time_bounded_refresh_tick(&self) -> Result<(), OperationError> {
        let ct = duration_from_epoch_now();
        let needed = match self.idms.proxy_read().await {
            Ok(mut idms_prox_read) => idms_prox_read.qs_read.time_bounded_refresh_needed(ct),
            Err(err) => Err(err),
        };
        match needed {
            Ok(true) => {
                self.handle_refresh_time_bounded_membership_event(
                    RefreshTimeBoundedMembershipEvent::new(),
                )
                .await
            }
            Ok(false) => Ok(()),
            Err(err) => {
                warn!(
                    ?err,
                    "Unable to check time bounded memberships, will retry later"
                );
                Err(err)
            }
        }
    }

    /// Kubidm: check that the built-in groups that protect others are there. Restore those in
    /// the recycle bin if `restore` allows it, and log the ones that are still missing.
    /// `watch` limits how often a group is restored and logged.
    ///
    /// This runs every minute, so it only opens a write transaction to restore a group.
    pub(crate) async fn handle_protecting_groups_check(
        &self,
        watch: &mut ProtectionWatch,
        restore: ProtectionRestore,
        ct: Duration,
    ) -> Result<ProtectingGroupsCheck, OperationError> {
        let mut missing = self.missing_protections().await?;
        let mut restored = Vec::with_capacity(0);
        let due = if restore == ProtectionRestore::Allowed {
            watch.restores_due(&missing, ct)
        } else {
            Vec::with_capacity(0)
        };
        if !due.is_empty() {
            for uuid in due {
                // One transaction each, so that a failure doesn't undo the others.
                let mut idms_prox_write = match self.idms.proxy_write(ct).await {
                    Ok(txn) => txn,
                    Err(err) => {
                        // Such as in maintenance. Nothing was tried, so the next check does.
                        debug!(?err, "Unable to restore a protecting group now");
                        break;
                    }
                };
                watch.record_attempt(uuid, ct);
                let result = idms_prox_write
                    .qs_write
                    .kubidm_restore_protection(uuid)
                    .and_then(|is_restored| {
                        if is_restored {
                            idms_prox_write.commit().map(|()| true)
                        } else {
                            Ok(false)
                        }
                    });
                match result {
                    Ok(true) => {
                        watch.record_restored(uuid, ct);
                        restored.push(uuid);
                    }
                    // Replication was faster.
                    Ok(false) => {}
                    Err(err) => error!(
                        ?err,
                        %uuid,
                        "Unable to restore a built-in group that protects others, will retry in an hour"
                    ),
                }
            }
            // What was restored counts, also if this read fails.
            match self.missing_protections().await {
                Ok(still_missing) => missing = still_missing,
                Err(err) if restored.is_empty() => return Err(err),
                Err(err) => {
                    warn!(
                        ?err,
                        "Unable to check the restored groups, will check again"
                    );
                    missing.retain(|group| !restored.contains(&group.uuid));
                }
            }
        }
        watch.report(&missing, restore, ct);
        Ok(ProtectingGroupsCheck {
            missing: missing.len(),
            restored: restored.len(),
            in_conflict: self
                .idms
                .proxy_read()
                .await?
                .qs_read
                .kubidm_builtin_groups_in_conflict()?,
        })
    }

    async fn missing_protections(&self) -> Result<Vec<MissingProtection>, OperationError> {
        let mut idms_prox_read = self.idms.proxy_read().await?;
        idms_prox_read.qs_read.kubidm_missing_protections()
    }

    #[instrument(
        level = "info",
        skip_all,
        fields(uuid = ?msg.eventid)
    )]
    pub async fn handle_approval_sweep_event(&self, msg: ApprovalSweepEvent) {
        let _ = self
            .handle_approval_sweep_event_at(msg, duration_from_epoch_now())
            .await;
    }

    /// Kubidm: the approval sweep as of `ct`. Returns the number of requests changed.
    #[instrument(
        level = "info",
        skip_all,
        fields(uuid = ?msg.eventid)
    )]
    pub(crate) async fn handle_approval_sweep_event_at(
        &self,
        msg: ApprovalSweepEvent,
        ct: Duration,
    ) -> Result<usize, OperationError> {
        let mut idms_prox_write = self.idms.proxy_write(ct).await.inspect_err(|err| {
            warn!(?err, "Unable to start approval sweep, will retry later");
        })?;
        idms_prox_write
            .qs_write
            .approval_sweep()
            .and_then(|touched| {
                // don't need to commit a txn with no changes
                if touched > 0 {
                    idms_prox_write.commit().map(|()| touched)
                } else {
                    Ok(touched)
                }
            })
            .inspect_err(|err| error!(?err, "Unable to sweep approval requests"))
    }

    pub(crate) async fn handle_delayedaction(&self, da_batch: &mut Vec<DelayedAction>) {
        let eventid = Uuid::new_v4();
        let span = span!(Level::INFO, "process_delayed_action", uuid = ?eventid);

        let mut retry = false;

        async {
            let ct = duration_from_epoch_now();
            match self.idms.proxy_write(ct).await {
                Ok(mut idms_prox_write) => {
                    for da in da_batch.iter() {
                        retry = idms_prox_write.process_delayedaction(da, ct).is_err();
                        if retry {
                            // exit the loop
                            warn!("delayed action failed, will be retried individually.");
                            break;
                        }
                    }

                    if let Err(res) = idms_prox_write.commit() {
                        retry = true;
                        error!(?res, "delayed action batch commit error");
                    }
                }
                Err(err) => {
                    error!(?err, "unable to process delayed actions");
                }
            }
        }
        .instrument(span)
        .await;

        if retry {
            // An error occurred, retry each operation one at a time.
            for da in da_batch.iter() {
                let eventid = Uuid::new_v4();
                let span = span!(Level::INFO, "process_delayed_action_retried", uuid = ?eventid);

                async {
                    let ct = duration_from_epoch_now();

                    match self.idms.proxy_write(ct).await {
                        Ok(mut idms_prox_write) => {
                            if let Err(res) = idms_prox_write
                                .process_delayedaction(da, ct)
                                .and_then(|_| idms_prox_write.commit())
                            {
                                error!(?res, "delayed action commit error");
                            }
                        }
                        Err(err) => {
                            error!(?err, "unable to process delayed actions");
                        }
                    }
                }
                .instrument(span)
                .await
            }
        }

        // We're done, clear out the buffer.
        da_batch.clear();
    }

    #[instrument(
        level = "info",
        skip(self, eventid),
        fields(uuid = ?eventid)
    )]
    pub(crate) async fn handle_admin_recover_account(
        &self,
        name: String,
        eventid: Uuid,
    ) -> Result<String, OperationError> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_write = self.idms.proxy_write(ct).await?;
        // Kubidm: the credential and validity changes are reported as made from the socket.
        idms_prox_write
            .qs_write
            .audit_act_for(AuditActor::admin_socket());
        let pw = idms_prox_write.recover_account(name.as_str(), None)?;
        let target = idms_prox_write.qs_write.name_to_uuid(name.as_str()).ok();
        idms_prox_write.qs_write.audit_on_commit(
            AuditEvent::new(
                AuditEventType::AdminRecoverAccount,
                AuditOutcome::Success,
                ct,
            )
            .with_actor(AuditActor::admin_socket())
            .with_target(AuditTarget {
                kind: TargetKind::Account,
                uuid: target,
                name: Some(name),
            }),
        );

        idms_prox_write.commit().map(|()| pw)
    }

    #[instrument(
        level = "info",
        skip(self, eventid),
        fields(uuid = ?eventid)
    )]
    pub(crate) async fn handle_admin_disable_account(
        &self,
        name: String,
        eventid: Uuid,
    ) -> Result<(), OperationError> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_write = self.idms.proxy_write(ct).await?;
        // Kubidm: the account is reported as disabled from the socket.
        idms_prox_write
            .qs_write
            .audit_act_for(AuditActor::admin_socket());
        idms_prox_write.disable_account(name.as_str())?;

        idms_prox_write.commit()
    }

    /// Kubidm: break-glass, see `approval_policy_disable_break_glass`.
    #[instrument(
        level = "info",
        skip(self, eventid),
        fields(uuid = ?eventid)
    )]
    pub(crate) async fn handle_admin_approval_policy_disable(
        &self,
        name: Option<String>,
        eventid: Uuid,
    ) -> Result<Vec<String>, OperationError> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_write = self.idms.proxy_write(ct).await?;
        idms_prox_write
            .qs_write
            .audit_act_for(AuditActor::admin_socket());
        let names = idms_prox_write
            .qs_write
            .approval_policy_disable_break_glass(name.as_deref())?;

        idms_prox_write.commit().map(|()| names)
    }

    #[instrument(
        level = "info",
        skip_all,
        fields(uuid = ?eventid)
    )]
    pub(crate) async fn handle_domain_raise(&self, eventid: Uuid) -> Result<u32, OperationError> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_write = self.idms.proxy_write(ct).await?;

        idms_prox_write.qs_write.domain_raise(DOMAIN_MAX_LEVEL)?;

        idms_prox_write.commit().map(|()| DOMAIN_MAX_LEVEL)
    }

    #[instrument(
        level = "info",
        skip(self, eventid),
        fields(uuid = ?eventid)
    )]
    pub(crate) async fn handle_domain_remigrate(
        &self,
        level: Option<u32>,
        eventid: Uuid,
    ) -> Result<(), OperationError> {
        let level = level.unwrap_or(DOMAIN_MIN_REMIGRATION_LEVEL);
        let ct = duration_from_epoch_now();
        let mut idms_prox_write = self.idms.proxy_write(ct).await?;

        idms_prox_write.qs_write.domain_remigrate(level)?;

        idms_prox_write.commit()
    }

    #[instrument(
        level = "info",
        fields(uuid = ?eventid),
        skip_all,
    )]
    pub(crate) async fn handle_scim_migration_apply(
        &self,
        eventid: Uuid,
        ScimAssertGeneric { id, assertions }: ScimAssertGeneric,
        nonce: Sha256Output,
    ) -> Result<(), OperationError> {
        let assert_event = ScimAssertEvent::new_migration(assertions, id, Some(nonce));

        let ct = duration_from_epoch_now();
        let mut idms_prox_write = self.idms.proxy_write(ct).await?;

        idms_prox_write.qs_write.scim_assert(assert_event)?;

        idms_prox_write.commit()
    }
}
