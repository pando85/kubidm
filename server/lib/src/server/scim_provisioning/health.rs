//! Whether outbound SCIM provisioning works, for the people who may read the targets.

use crate::prelude::*;
use kubidm_proto::constants::{
    SCIM_TARGET_DEFAULT_RECONCILE_INTERVAL_SECS, SCIM_TARGET_MIN_RECONCILE_INTERVAL_SECS,
};
use time::OffsetDateTime;

/// A target as the reader may see it. The provisioning node writes the state to the entry, so it
/// is the same on every server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScimTargetHealth {
    pub name: String,
    /// None if it was never switched on, or the reader may not see it.
    pub enabled: Option<bool>,
    pub dry_run: bool,
    pub last_success: Option<OffsetDateTime>,
    pub last_error: Option<String>,
    pub pending: Option<u32>,
    /// Without other reasons for a run, there is one after this time.
    pub reconcile_interval: Duration,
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
        let mut targets: Vec<_> = self
            .impersonate_search_ext(filter!(class()), filter_all!(class()), ident)?
            .iter()
            .filter_map(|entry| {
                let reconcile_secs = entry
                    .get_ava_single_uint32(Attribute::ScimTargetReconcileInterval)
                    .unwrap_or(SCIM_TARGET_DEFAULT_RECONCILE_INTERVAL_SECS)
                    .max(SCIM_TARGET_MIN_RECONCILE_INTERVAL_SECS);
                Some(ScimTargetHealth {
                    name: entry.get_ava_single_iname(Attribute::Name)?.to_string(),
                    enabled: entry.get_ava_single_bool(Attribute::ScimTargetEnabled),
                    dry_run: entry
                        .get_ava_single_bool(Attribute::ScimTargetDryRun)
                        .unwrap_or(false),
                    last_success: entry.get_ava_single_datetime(Attribute::ScimTargetLastSuccess),
                    last_error: entry
                        .get_ava_single_utf8(Attribute::ScimTargetLastError)
                        .map(str::to_string),
                    pending: entry.get_ava_single_uint32(Attribute::ScimTargetPending),
                    reconcile_interval: Duration::from_secs(u64::from(reconcile_secs)),
                })
            })
            .collect();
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
                assert_eq!(target.enabled, Some(true));
                assert_eq!(target.last_success, None);
                assert_eq!(target.last_error.as_deref(), Some("HTTP 401"));
                assert_eq!(target.pending, Some(3));
            }
        }
    }
}
