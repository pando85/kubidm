//! Kubidm: switching a target on, to a trial and off for somebody who saw its page, and telling what
//! was known before that from what is known since.
//!
//! Both use the change identifiers that every entry has. Replication keeps them, so the answer is
//! the same on every server, and nothing more has to be stored.

use super::ScimTargetConfig;
use crate::prelude::*;
use crate::repl::cid::Cid;
use crypto_glue::{s256::Sha256, traits::Digest};

/// They decide whether a target runs, and whether it is a trial.
const SWITCHES: [Attribute; 2] = [Attribute::ScimTargetEnabled, Attribute::ScimTargetDryRun];

/// They decide what is sent, to where, and what is removed there.
const SETTINGS: [Attribute; 5] = [
    Attribute::ScimTargetUrl,
    Attribute::ScimTargetScopeGroup,
    Attribute::ScimTargetGroup,
    Attribute::ScimTargetPushScopeGroups,
    Attribute::ScimTargetDeprovisionDelete,
];

fn changed_at<'a>(entry: &'a EntrySealedCommitted, attr: &Attribute) -> Option<&'a Cid> {
    entry.get_changestate().get_attr_cid(attr)
}

/// When the target was last switched on, off, or between a trial and sending.
pub(super) fn switched_at(entry: &EntrySealedCommitted) -> Option<Cid> {
    SWITCHES
        .iter()
        .filter_map(|attr| changed_at(entry, attr))
        .max()
        .copied()
}

/// The recorded result is of a run after the last switch. A trial must not show the result of the
/// time before it.
pub(super) fn has_result(entry: &EntrySealedCommitted) -> bool {
    entry.attribute_pres(Attribute::ScimTargetPending)
        && changed_at(entry, &Attribute::ScimTargetPending).copied() >= switched_at(entry)
}

/// Another value after every change of the settings. It is made of the time of the changes and not of
/// the settings, as the address can have a password in it.
pub(crate) fn settings_id(entry: &EntrySealedCommitted) -> String {
    let mut hasher = Sha256::new();
    for attr in &SETTINGS {
        hasher.update(attr.as_str().as_bytes());
        if let Some(cid) = changed_at(entry, attr) {
            hasher.update(cid.to_string().as_bytes());
        }
    }
    hex::encode(hasher.finalize())
}

/// What somebody chose on the page of a target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScimTargetSwitch {
    /// Work out the changes and send nothing.
    Trial,
    /// Send. The page had the settings with this
    /// [id](crate::server::directory::scim_targets::DirectoryScimTarget::settings_id).
    On {
        settings_id: String,
    },
    /// End a trial.
    EndTrial,
    Off,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScimTargetSwitched {
    Done,
    /// It sends changes, which the page did not say.
    IsSending,
    /// The page had other settings.
    HasOtherSettings,
}

impl QueryServerReadTransaction<'_> {
    /// Whether `target` still is on and not in a trial, and nobody switched it since it was read.
    /// Who switched it off and on again can have changed the settings between the two.
    pub fn scim_target_still_sends(
        &mut self,
        target: &ScimTargetConfig,
    ) -> Result<bool, OperationError> {
        let entry = match self.internal_search_uuid(target.uuid) {
            Ok(entry) => entry,
            Err(OperationError::NoMatchingEntries) => return Ok(false),
            Err(err) => return Err(err),
        };
        // The time alone is not enough: an older switch of another server can arrive later.
        let is_on = |attr: Attribute| entry.get_ava_single_bool(attr).unwrap_or(false);
        Ok(is_on(Attribute::ScimTargetEnabled)
            && !is_on(Attribute::ScimTargetDryRun)
            && switched_at(&entry) == target.switched_at)
    }
}

impl QueryServerWriteTransaction<'_> {
    /// Switch `target` as `ident`, if it still is as the page said. For any other answer than
    /// [`ScimTargetSwitched::Done`], the caller must not commit: only who may switch the target
    /// learns that it changed, so that is tried first.
    pub fn scim_target_switch(
        &mut self,
        ident: &Identity,
        target: Uuid,
        switch: &ScimTargetSwitch,
    ) -> Result<ScimTargetSwitched, OperationError> {
        let before = self.internal_search_uuid(target)?;
        let set = |attr: Attribute, value: bool| {
            [
                Modify::Purged(attr.clone()),
                Modify::Present(attr, Value::Bool(value)),
            ]
        };
        let mut changes = Vec::with_capacity(4);
        let enable = matches!(
            switch,
            ScimTargetSwitch::Trial | ScimTargetSwitch::On { .. }
        );
        changes.extend(set(Attribute::ScimTargetEnabled, enable));
        if enable {
            let is_trial = matches!(switch, ScimTargetSwitch::Trial);
            changes.extend(set(Attribute::ScimTargetDryRun, is_trial));
        }
        let is_target = [
            f_eq(Attribute::Uuid, PartialValue::Uuid(target)),
            f_eq(Attribute::Class, EntryClass::ScimProvisioningTarget.into()),
        ];
        self.impersonate_modify(
            &filter!(f_and(is_target.to_vec())),
            &filter_all!(f_and(is_target.to_vec())),
            &ModifyList::new_list(changes),
            ident,
        )?;

        let is_on = |attr: Attribute| before.get_ava_single_bool(attr).unwrap_or(false);
        let is_sending = is_on(Attribute::ScimTargetEnabled) && !is_on(Attribute::ScimTargetDryRun);
        Ok(match switch {
            ScimTargetSwitch::Trial | ScimTargetSwitch::EndTrial if is_sending => {
                ScimTargetSwitched::IsSending
            }
            ScimTargetSwitch::On { settings_id: seen } if *seen != settings_id(&before) => {
                ScimTargetSwitched::HasOtherSettings
            }
            _ => ScimTargetSwitched::Done,
        })
    }

    /// When `target` was last switched, see
    /// [`ScimTargetConfig::switched_at`](super::ScimTargetConfig::switched_at). `None` also if it
    /// is gone.
    pub fn scim_target_switched_at(&mut self, target: Uuid) -> Result<Option<Cid>, OperationError> {
        match self.internal_search_uuid(target) {
            Ok(entry) => Ok(switched_at(&entry)),
            Err(OperationError::NoMatchingEntries) => Ok(None),
            Err(err) => Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::scim_provisioning::ScimTargetHealth;
    use std::collections::BTreeSet;

    const TARGET: Uuid = Uuid::from_u128(0x2f32_0000_0000_4000_8000_0000_0000_0001);
    const STAFF: Uuid = Uuid::from_u128(0x2f32_0000_0000_4000_8000_0000_0000_0002);
    const SECOND: Duration = Duration::from_secs(1);

    async fn write<T>(
        server: &QueryServer,
        ct: Duration,
        change: impl FnOnce(&mut QueryServerWriteTransaction<'_>) -> Result<T, OperationError>,
    ) -> T {
        let mut txn = server.write(ct).await.expect("txn");
        let done = change(&mut txn).expect("change");
        txn.commit().expect("commit");
        done
    }

    async fn setup(server: &QueryServer, ct: Duration) {
        write(server, ct, |txn| {
            txn.internal_create(vec![
                entry_init!(
                    (Attribute::Class, EntryClass::Object.to_value()),
                    (Attribute::Class, EntryClass::Group.to_value()),
                    (Attribute::Name, Value::new_iname("staff")),
                    (Attribute::Uuid, Value::Uuid(STAFF))
                ),
                entry_init!(
                    (Attribute::Class, EntryClass::Object.to_value()),
                    (
                        Attribute::Class,
                        EntryClass::ScimProvisioningTarget.to_value()
                    ),
                    (Attribute::Name, Value::new_iname("wiki")),
                    (Attribute::Uuid, Value::Uuid(TARGET)),
                    (
                        Attribute::ScimTargetUrl,
                        Value::new_url_s("https://scim.example.com/scim/v2").expect("url")
                    )
                ),
            ])
        })
        .await
    }

    async fn switch(
        server: &QueryServer,
        ct: Duration,
        switch: ScimTargetSwitch,
    ) -> ScimTargetSwitched {
        let ident = Identity::from_internal();
        let mut txn = server.write(ct).await.expect("txn");
        let switched = txn
            .scim_target_switch(&ident, TARGET, &switch)
            .expect("switch");
        if switched == ScimTargetSwitched::Done {
            txn.commit().expect("commit");
        }
        switched
    }

    async fn health(server: &QueryServer) -> ScimTargetHealth {
        let mut txn = server.read().await.expect("txn");
        let admin = txn.internal_search_uuid(UUID_ADMIN).expect("admin");
        let ident = Identity::from_impersonate_entry_readonly(admin);
        txn.scim_target_health(&ident)
            .expect("targets")
            .pop()
            .expect("target")
    }

    async fn id_of_settings(server: &QueryServer) -> String {
        let mut txn = server.read().await.expect("txn");
        settings_id(&txn.internal_search_uuid(TARGET).expect("target"))
    }

    #[qs_test]
    async fn test_scim_target_result_is_of_the_last_switch(server: &QueryServer) {
        let mut ct = duration_from_epoch_now();
        let mut next = || {
            ct += SECOND;
            ct
        };
        setup(server, next()).await;
        // Never switched on.
        let target = health(server).await;
        assert_eq!((target.pending, target.no_result_since), (None, None));

        for pending in [0, 4] {
            let on = ScimTargetSwitch::On {
                settings_id: id_of_settings(server).await,
            };
            assert_eq!(switch(server, next(), on).await, ScimTargetSwitched::Done);
            let ran_at = next();
            write(server, ran_at, |txn| {
                txn.scim_target_record_status(TARGET, Some(ran_at), None, pending)
            })
            .await;
            let target = health(server).await;
            assert_eq!(target.pending, Some(pending));
            assert_eq!(target.no_result_since, None);

            // What was left then is not what the trial finds.
            switch(server, next(), ScimTargetSwitch::Off).await;
            assert_eq!(health(server).await.pending, None);
            switch(server, next(), ScimTargetSwitch::Trial).await;
            let target = health(server).await;
            assert!(target.dry_run);
            assert_eq!(target.pending, None);
            assert!(target.no_result_since.is_some());
            assert!(target.last_success.is_some());

            // Also if it finds the same number.
            let ran_at = next();
            write(server, ran_at, |txn| {
                txn.scim_target_record_status(TARGET, Some(ran_at), None, pending)
            })
            .await;
            let target = health(server).await;
            assert_eq!(target.pending, Some(pending));
            assert_eq!(target.no_result_since, None);
        }
    }

    async fn config(server: &QueryServer) -> ScimTargetConfig {
        let mut txn = server.read().await.expect("txn");
        let mut targets = txn.scim_provisioning_targets().expect("targets");
        targets.pop().expect("target")
    }

    async fn still_sends(server: &QueryServer, target: &ScimTargetConfig) -> bool {
        let mut txn = server.read().await.expect("txn");
        txn.scim_target_still_sends(target).expect("still sends")
    }

    /// A switch after the engine found the target due.
    #[qs_test]
    async fn test_scim_desired_states_have_the_last_switch(server: &QueryServer) {
        let mut ct = duration_from_epoch_now();
        let mut next = || {
            ct += SECOND;
            ct
        };
        setup(server, next()).await;
        switch(server, next(), ScimTargetSwitch::Trial).await;
        let seen = config(server).await;
        assert!(seen.dry_run);
        let due = BTreeSet::from([seen.uuid]);

        let on = ScimTargetSwitch::On {
            settings_id: id_of_settings(server).await,
        };
        assert_eq!(switch(server, next(), on).await, ScimTargetSwitched::Done);
        let now = next();
        let mut txn = server.read().await.expect("txn");
        let (cursor, desired) = txn
            .scim_provisioning_desired_states(&due, now)
            .expect("desired");
        assert_eq!(cursor, txn.scim_provisioning_cursor().expect("cursor"));
        assert_eq!(desired.len(), 1);
        let (target, _) = &desired[0];
        assert!(!target.dry_run);
        assert!(txn.scim_target_still_sends(target).expect("still sends"));
        // Only what is due.
        let (_, desired) = txn
            .scim_provisioning_desired_states(&BTreeSet::new(), now)
            .expect("desired");
        assert!(desired.is_empty());
        drop(txn);

        switch(server, next(), ScimTargetSwitch::Off).await;
        let mut txn = server.read().await.expect("txn");
        let (_, desired) = txn
            .scim_provisioning_desired_states(&due, next())
            .expect("desired");
        assert!(desired.is_empty());
    }

    #[qs_test]
    async fn test_scim_target_still_sends(server: &QueryServer) {
        let mut ct = duration_from_epoch_now();
        let mut next = || {
            ct += SECOND;
            ct
        };
        setup(server, next()).await;
        assert!(!still_sends(server, &config(server).await).await);

        // As the command line tool does it. The page starts no trial of a target that sends.
        for (attr, value) in [
            (Attribute::ScimTargetEnabled, false),
            (Attribute::ScimTargetDryRun, true),
        ] {
            let on = ScimTargetSwitch::On {
                settings_id: id_of_settings(server).await,
            };
            let switched = switch(server, next(), on.clone()).await;
            assert_eq!(switched, ScimTargetSwitched::Done);
            let target = config(server).await;
            assert!(still_sends(server, &target).await);
            // Its own result does not stop it.
            write(server, next(), |txn| {
                txn.scim_target_record_status(TARGET, None, Some("HTTP 503"), 3)
            })
            .await;
            assert!(still_sends(server, &target).await);

            let change = ModifyList::new_purge_and_set(attr, Value::Bool(value));
            write(server, next(), |txn| {
                txn.internal_modify_uuid(TARGET, &change)
            })
            .await;
            assert!(!still_sends(server, &target).await);
            assert!(!still_sends(server, &config(server).await).await);
            // On again, the run from before does not go on. The next one does.
            assert_eq!(switch(server, next(), on).await, ScimTargetSwitched::Done);
            assert!(!still_sends(server, &target).await);
            assert!(still_sends(server, &config(server).await).await);
        }

        let target = config(server).await;
        write(server, next(), |txn| txn.internal_delete_uuid(TARGET)).await;
        assert!(!still_sends(server, &target).await);
    }

    #[qs_test]
    async fn test_scim_target_switch_needs_the_settings_that_were_seen(server: &QueryServer) {
        let mut ct = duration_from_epoch_now();
        let mut next = || {
            ct += SECOND;
            ct
        };
        setup(server, next()).await;
        for (attr, value) in [
            (Attribute::ScimTargetScopeGroup, Value::ReferN(STAFF)),
            (Attribute::ScimTargetGroup, Value::ReferN(STAFF)),
            (Attribute::ScimTargetPushScopeGroups, Value::Bool(true)),
            (Attribute::ScimTargetDeprovisionDelete, Value::Bool(true)),
            (
                Attribute::ScimTargetUrl,
                Value::new_url_s("https://other.example.com/scim/v2").expect("url"),
            ),
        ] {
            let seen = id_of_settings(server).await;
            write(server, next(), |txn| {
                txn.internal_modify_uuid(TARGET, &ModifyList::new_purge_and_set(attr, value))
            })
            .await;
            let on = ScimTargetSwitch::On { settings_id: seen };
            assert_eq!(
                switch(server, next(), on).await,
                ScimTargetSwitched::HasOtherSettings
            );
            assert_eq!(health(server).await.enabled, None);
        }

        // A run and a trial change no settings.
        let seen = id_of_settings(server).await;
        switch(server, next(), ScimTargetSwitch::Trial).await;
        write(server, next(), |txn| {
            txn.scim_target_record_status(TARGET, None, Some("HTTP 503"), 0)
        })
        .await;
        let on = || ScimTargetSwitch::On {
            settings_id: seen.clone(),
        };
        assert_eq!(switch(server, next(), on()).await, ScimTargetSwitched::Done);
        // Now a page that shows the trial must not stop it, or start another one.
        for old in [ScimTargetSwitch::EndTrial, ScimTargetSwitch::Trial] {
            assert_eq!(
                switch(server, next(), old).await,
                ScimTargetSwitched::IsSending
            );
            let target = health(server).await;
            assert_eq!((target.enabled, target.dry_run), (Some(true), false));
        }
        switch(server, next(), ScimTargetSwitch::Off).await;
        assert_eq!(health(server).await.enabled, Some(false));
    }

    /// Who may not switch it does not learn that it changed.
    #[qs_test]
    async fn test_scim_target_switch_needs_the_right(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        setup(server, ct).await;
        let mut txn = server.write(ct + SECOND).await.expect("txn");
        let on = ScimTargetSwitch::On {
            settings_id: String::new(),
        };
        let admin = txn.internal_search_uuid(UUID_ADMIN).expect("admin");
        let locked = Identity::from_impersonate_entry_readonly(admin.clone());
        assert_eq!(
            txn.scim_target_switch(&locked, TARGET, &on),
            Err(OperationError::AccessDenied)
        );
        let unlocked = Identity::from_impersonate_entry_readwrite(admin);
        assert_eq!(
            txn.scim_target_switch(&unlocked, TARGET, &on),
            Ok(ScimTargetSwitched::HasOtherSettings)
        );
        let other = txn.internal_search_uuid(UUID_IDM_ADMIN).expect("account");
        let other = Identity::from_impersonate_entry_readwrite(other);
        assert!(txn.scim_target_switch(&other, TARGET, &on).is_err());
        // Another kind of entry is not a target.
        assert_eq!(
            txn.scim_target_switch(&unlocked, STAFF, &on),
            Err(OperationError::NoMatchingEntries)
        );
    }
}
