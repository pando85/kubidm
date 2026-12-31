//! Whether outbound SCIM provisioning works, for the people who may read the targets.

use super::switch::{has_result, switched_at};
use crate::prelude::*;
use crate::server::access::{AccessControlsTransaction, AccessEffectivePermission};
use crate::server::directory::allows;
use kubidm_proto::constants::{
    SCIM_TARGET_DEFAULT_RECONCILE_INTERVAL_SECS, SCIM_TARGET_MIN_RECONCILE_INTERVAL_SECS,
};
use std::collections::BTreeSet;
use time::OffsetDateTime;

/// What tells whether a target works. An absent value means something, for example that there was
/// no error, so it has to be known whether the reader may see it.
const STATE: [Attribute; 6] = [
    Attribute::ScimTargetEnabled,
    Attribute::ScimTargetDryRun,
    Attribute::ScimTargetLastSuccess,
    Attribute::ScimTargetLastError,
    Attribute::ScimTargetPending,
    Attribute::ScimTargetReconcileInterval,
];

/// A target as the reader may see it. The provisioning node writes the state to the entry, so it
/// is the same on every server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScimTargetHealth {
    pub uuid: Uuid,
    pub name: String,
    /// The reader has no right to see at least one of the values below, which is then absent.
    pub is_partly_hidden: bool,
    /// None if it was never switched on.
    pub enabled: Option<bool>,
    pub dry_run: bool,
    pub last_success: Option<OffsetDateTime>,
    pub last_error: Option<String>,
    /// The changes that the last run left. Absent if there was no run since the target was last
    /// switched: a trial must not show what is left from the time before it.
    pub pending: Option<u32>,
    /// When the target was last switched on, off, or between a trial and sending, if there was no
    /// run since. The last success and the last error are then of the time before.
    pub no_result_since: Option<OffsetDateTime>,
    /// Without other reasons for a run, there is one after this time.
    pub reconcile_interval: Duration,
}

impl ScimTargetHealth {
    /// `entry` has what the reader may read of `stored`, and `may` is what they may do with it.
    /// `None` if they can't read its name.
    pub(crate) fn new(
        entry: &EntryReducedCommitted,
        stored: &EntrySealedCommitted,
        may: &AccessEffectivePermission,
    ) -> Option<Self> {
        let reconcile_secs = entry
            .get_ava_single_uint32(Attribute::ScimTargetReconcileInterval)
            .unwrap_or(SCIM_TARGET_DEFAULT_RECONCILE_INTERVAL_SECS)
            .max(SCIM_TARGET_MIN_RECONCILE_INTERVAL_SECS);
        let is_partly_hidden = !STATE.iter().all(|attr| allows(&may.search, attr));
        let has_result = has_result(stored);
        Some(ScimTargetHealth {
            uuid: entry.get_uuid(),
            name: entry.get_ava_single_iname(Attribute::Name)?.to_string(),
            is_partly_hidden,
            enabled: entry.get_ava_single_bool(Attribute::ScimTargetEnabled),
            dry_run: entry
                .get_ava_single_bool(Attribute::ScimTargetDryRun)
                .unwrap_or(false),
            last_success: entry.get_ava_single_datetime(Attribute::ScimTargetLastSuccess),
            last_error: entry
                .get_ava_single_utf8(Attribute::ScimTargetLastError)
                .map(str::to_string),
            pending: entry
                .get_ava_single_uint32(Attribute::ScimTargetPending)
                .filter(|_| has_result),
            no_result_since: switched_at(stored)
                .filter(|_| !has_result && !is_partly_hidden)
                .map(|cid| OffsetDateTime::from(&cid)),
            reconcile_interval: Duration::from_secs(u64::from(reconcile_secs)),
        })
    }
}

impl QueryServerReadTransaction<'_> {
    /// The targets whose names this account may read, by name. The access controls also decide
    /// about every other value.
    #[instrument(level = "debug", skip_all)]
    pub fn scim_target_health(
        &mut self,
        ident: &Identity,
    ) -> Result<Vec<ScimTargetHealth>, OperationError> {
        let class = || f_eq(Attribute::Class, EntryClass::ScimProvisioningTarget.into());
        let entries = self.impersonate_search_ext(filter!(class()), filter_all!(class()), ident)?;
        let mut targets = Vec::with_capacity(entries.len());
        for entry in entries {
            let stored = self.internal_search_uuid(entry.get_uuid())?;
            let may = self
                .get_accesscontrols()
                .effective_permission_check(
                    ident,
                    Some(BTreeSet::from(STATE)),
                    std::slice::from_ref(&stored),
                )?
                .pop();
            targets.extend(may.and_then(|may| ScimTargetHealth::new(&entry, &stored, &may)));
        }
        targets.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(targets)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[qs_test]
    async fn test_scim_target_health_follows_the_rights(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        let mut write_txn = server.write(ct).await.expect("write");
        let target = Uuid::new_v4();
        write_txn
            .internal_create(vec![entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (
                    Attribute::Class,
                    EntryClass::ScimProvisioningTarget.to_value()
                ),
                (Attribute::Name, Value::new_iname("wiki")),
                (Attribute::Uuid, Value::Uuid(target)),
                (Attribute::ScimTargetEnabled, Value::Bool(true)),
                (
                    Attribute::ScimTargetUrl,
                    Value::new_url_s("https://scim.example.com/scim/v2").expect("url")
                )
            )])
            .expect("create");
        write_txn
            .scim_target_record_status(target, None, Some("HTTP 401"), 3)
            .expect("status");
        write_txn.commit().expect("commit");

        let mut read_txn = server.read().await.expect("read");
        for (reader, count) in [(UUID_ADMIN, 1), (UUID_IDM_ADMIN, 0), (UUID_ANONYMOUS, 0)] {
            let entry = read_txn.internal_search_uuid(reader).expect("an account");
            let ident = Identity::from_impersonate_entry_readonly(entry);
            let targets = read_txn.scim_target_health(&ident).expect("targets");
            assert_eq!(targets.len(), count, "{reader}");
            for target in targets {
                assert_eq!(target.name, "wiki");
                assert!(!target.is_partly_hidden);
                assert_eq!(target.enabled, Some(true));
                assert_eq!(target.last_success, None);
                assert_eq!(target.last_error.as_deref(), Some("HTTP 401"));
                assert_eq!(target.pending, Some(3));
            }
        }
    }

    const TEAM: Uuid = Uuid::from_u128(0x2f30_0000_0000_4000_8000_0000_0000_0001);
    const READER: Uuid = Uuid::from_u128(0x2f30_0000_0000_4000_8000_0000_0000_0002);

    fn profile(name: &str, scope: &ProtoFilter, attrs: &[Attribute]) -> EntryInitNew {
        let mut acp = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (
                Attribute::Class,
                EntryClass::AccessControlProfile.to_value()
            ),
            (
                Attribute::Class,
                EntryClass::AccessControlTargetScope.to_value()
            ),
            (
                Attribute::Class,
                EntryClass::AccessControlReceiverGroup.to_value()
            ),
            (Attribute::Class, EntryClass::AccessControlSearch.to_value()),
            (Attribute::Name, Value::new_iname(name)),
            (Attribute::AcpReceiverGroup, Value::ReferN(TEAM)),
            (Attribute::AcpTargetScope, Value::JsonFilt(scope.clone()))
        );
        for attr in attrs {
            acp.add_ava(Attribute::AcpSearchAttr, Value::new_iutf8n(attr.as_str()));
        }
        acp
    }

    /// A reader who sees that a target exists and ran, and not that it fails now.
    #[qs_test]
    async fn test_scim_target_health_says_what_is_hidden(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        let mut txn = server.write(ct).await.expect("write");
        let target = Uuid::new_v4();
        txn.internal_create(vec![
            entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (
                    Attribute::Class,
                    EntryClass::ScimProvisioningTarget.to_value()
                ),
                (Attribute::Name, Value::new_iname("wiki")),
                (Attribute::Uuid, Value::Uuid(target)),
                (Attribute::ScimTargetEnabled, Value::Bool(true)),
                (Attribute::ScimTargetDryRun, Value::Bool(true)),
                (
                    Attribute::ScimTargetUrl,
                    Value::new_url_s("https://scim.example.com/scim/v2").expect("url")
                )
            ),
            entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Account.to_value()),
                (Attribute::Class, EntryClass::Person.to_value()),
                (Attribute::Name, Value::new_iname("reader")),
                (Attribute::DisplayName, Value::new_utf8s("reader")),
                (Attribute::Uuid, Value::Uuid(READER))
            ),
            entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Group.to_value()),
                (Attribute::Name, Value::new_iname("team")),
                (Attribute::Uuid, Value::Uuid(TEAM)),
                (Attribute::Member, Value::ReferN(READER))
            ),
        ])
        .expect("create");
        txn.internal_create(vec![profile(
            "partly",
            &ProtoFilter::Eq("class".to_string(), "scim_provisioning_target".to_string()),
            &[
                Attribute::Class,
                Attribute::Name,
                Attribute::Uuid,
                Attribute::ScimTargetEnabled,
                Attribute::ScimTargetLastSuccess,
            ],
        )])
        .expect("profile");
        txn.scim_target_record_status(target, Some(ct), None, 0)
            .expect("status");
        txn.scim_target_record_status(target, None, Some("HTTP 401"), 3)
            .expect("status");
        txn.commit().expect("commit");
        let mut read = server.read().await.expect("read");
        let entry = read.internal_search_uuid(READER).expect("entry");
        let ident = Identity::from_impersonate_entry_readonly(entry);
        let targets = read.scim_target_health(&ident).expect("targets");
        assert_eq!(targets.len(), 1);
        assert!(targets[0].is_partly_hidden);
        assert_eq!(targets[0].enabled, Some(true));
        assert!(targets[0].last_success.is_some());
        assert_eq!(targets[0].last_error, None);
    }
}
