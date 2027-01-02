//! Kubidm: outbound SCIM 2.0 provisioning targets.
//!
//! A `scim_provisioning_target` entry describes a SCIM service provider that Kubidm pushes
//! users and groups to. See `book/src/developers/designs/outbound_scim.md`.
//!
//! The static bearer token presented to the target is a secret value: it is never in any
//! search grant, so it can not be read back through any interface, and secret values can
//! not be supplied through a generic modification. It is set here instead, as the caller,
//! so the access controls (`idm_acp_scim_provisioning_target_manage`) still decide who
//! may set it.

mod desired;
mod health;
mod plan;
mod switch;

pub use desired::{
    ScimBearerToken, ScimChangeCursor, ScimDesiredState, ScimDesiredStates, ScimGroupState,
    ScimTargetConfig, ScimUserState,
};
pub use health::ScimTargetHealth;
pub use plan::{
    plan, ScimOperation, ScimProvisionedGroup, ScimProvisionedUser, ScimTargetSnapshot,
};
pub(crate) use switch::settings_id;
pub use switch::{ScimTargetSwitch, ScimTargetSwitched};

use crate::prelude::*;

/// The longest bearer token accepted, in bytes.
pub const SCIM_TARGET_BEARER_TOKEN_MAX_LEN: usize = 4096;

/// Check that `token` can be sent as an HTTP bearer credential: not empty, at most
/// [SCIM_TARGET_BEARER_TOKEN_MAX_LEN] bytes, and only visible ASCII characters, so that it
/// can neither break the `Authorization` header nor carry stray whitespace from a paste.
pub fn validate_scim_target_bearer_token(token: &str) -> Result<(), OperationError> {
    if token.is_empty() {
        return Err(OperationError::InvalidAttribute(
            "The bearer token must not be empty".to_string(),
        ));
    }
    if token.len() > SCIM_TARGET_BEARER_TOKEN_MAX_LEN {
        return Err(OperationError::InvalidAttribute(format!(
            "The bearer token must be at most {SCIM_TARGET_BEARER_TOKEN_MAX_LEN} bytes"
        )));
    }
    if !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(OperationError::InvalidAttribute(
            "The bearer token must only contain visible ASCII characters".to_string(),
        ));
    }
    Ok(())
}

impl QueryServerWriteTransaction<'_> {
    /// Set (`Some`) or remove (`None`) the bearer token of the provisioning target
    /// `target`, as `ident`. Only applies to `scim_provisioning_target` entries.
    pub fn scim_target_set_bearer_token(
        &mut self,
        ident: &Identity,
        target: Uuid,
        token: Option<&str>,
    ) -> Result<(), OperationError> {
        let modlist = match token {
            Some(token) => {
                validate_scim_target_bearer_token(token)?;
                ModifyList::new_purge_and_set(
                    Attribute::ScimTargetBearerToken,
                    Value::SecretValue(token.to_string().into()),
                )
            }
            None => ModifyList::new_purge(Attribute::ScimTargetBearerToken),
        };
        let target_filter = || {
            filter!(f_and!([
                f_eq(Attribute::Uuid, PartialValue::Uuid(target)),
                f_eq(Attribute::Class, EntryClass::ScimProvisioningTarget.into())
            ]))
        };
        let target_filter_all = || {
            filter_all!(f_and!([
                f_eq(Attribute::Uuid, PartialValue::Uuid(target)),
                f_eq(Attribute::Class, EntryClass::ScimProvisioningTarget.into())
            ]))
        };
        // A modification that matches nothing succeeds, so check the target first.
        if self.internal_search(target_filter())?.is_empty() {
            return Err(OperationError::NoMatchingEntries);
        }
        self.impersonate_modify(&target_filter(), &target_filter_all(), &modlist, ident)
    }

    /// Record the provisioning status of the target `target`, as the provisioning engine:
    /// the time of the last successful pass, the last error (`None` clears it) and the
    /// number of changes not yet applied. A target that was deleted meanwhile is ignored.
    pub fn scim_target_record_status(
        &mut self,
        target: Uuid,
        last_success: Option<Duration>,
        last_error: Option<&str>,
        pending: u32,
    ) -> Result<(), OperationError> {
        let mut mods = Vec::with_capacity(3);
        if let Some(last_success) = last_success {
            mods.push(Modify::Purged(Attribute::ScimTargetLastSuccess));
            mods.push(Modify::Present(
                Attribute::ScimTargetLastSuccess,
                Value::new_datetime_epoch(last_success),
            ));
        }
        mods.push(Modify::Purged(Attribute::ScimTargetLastError));
        if let Some(last_error) = last_error {
            mods.push(Modify::Present(
                Attribute::ScimTargetLastError,
                Value::new_utf8s(last_error),
            ));
        }
        mods.push(Modify::Purged(Attribute::ScimTargetPending));
        mods.push(Modify::Present(
            Attribute::ScimTargetPending,
            Value::Uint32(pending),
        ));
        let filter = filter!(f_and!([
            f_eq(Attribute::Uuid, PartialValue::Uuid(target)),
            f_eq(Attribute::Class, EntryClass::ScimProvisioningTarget.into())
        ]));
        self.internal_modify(&filter, &ModifyList::new_list(mods))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scim_target_bearer_token_validation() {
        assert!(validate_scim_target_bearer_token("abc.DEF-123_~+/=").is_ok());
        assert!(validate_scim_target_bearer_token("").is_err());
        assert!(validate_scim_target_bearer_token("with space").is_err());
        assert!(validate_scim_target_bearer_token("trailing\n").is_err());
        assert!(validate_scim_target_bearer_token("caf\u{e9}").is_err());
        let long = "a".repeat(SCIM_TARGET_BEARER_TOKEN_MAX_LEN + 1);
        assert!(validate_scim_target_bearer_token(&long).is_err());
        let max = "a".repeat(SCIM_TARGET_BEARER_TOKEN_MAX_LEN);
        assert!(validate_scim_target_bearer_token(&max).is_ok());
    }

    fn create_target(write_txn: &mut QueryServerWriteTransaction<'_>, name: &str) -> Uuid {
        let uuid = Uuid::new_v4();
        write_txn
            .internal_create(vec![entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (
                    Attribute::Class,
                    EntryClass::ScimProvisioningTarget.to_value()
                ),
                (Attribute::Name, Value::new_iname(name)),
                (Attribute::Uuid, Value::Uuid(uuid)),
                (
                    Attribute::ScimTargetUrl,
                    Value::new_url_s("https://scim.example.com/scim/v2").expect("url")
                )
            )])
            .expect("failed to create target");
        uuid
    }

    /// The token is set and removed as the caller, and only on provisioning targets.
    #[qs_test]
    async fn test_scim_target_bearer_token_set(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        let mut write_txn = server.write(ct).await.unwrap();
        let target = create_target(&mut write_txn, "target_a");
        let ident = Identity::from_internal();

        write_txn
            .scim_target_set_bearer_token(&ident, target, Some("s3cret-token"))
            .expect("failed to set token");
        let entry = write_txn
            .internal_search_uuid(target)
            .expect("target missing");
        assert_eq!(
            entry.get_ava_single_secret(Attribute::ScimTargetBearerToken),
            Some("s3cret-token")
        );

        assert!(write_txn
            .scim_target_set_bearer_token(&ident, target, Some("bad token"))
            .is_err());

        write_txn
            .scim_target_set_bearer_token(&ident, target, None)
            .expect("failed to remove token");
        let entry = write_txn
            .internal_search_uuid(target)
            .expect("target missing");
        assert!(entry
            .get_ava_single_secret(Attribute::ScimTargetBearerToken)
            .is_none());

        // Not a provisioning target: nothing matches.
        assert!(write_txn
            .scim_target_set_bearer_token(&ident, UUID_IDM_ADMINS, Some("token"))
            .is_err());
    }

    /// The admin group manages targets but can never read the token back.
    #[qs_test]
    async fn test_scim_target_acp(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        let mut write_txn = server.write(ct).await.unwrap();
        let target = create_target(&mut write_txn, "target_b");
        let admin_uuid = Uuid::new_v4();
        let other_uuid = Uuid::new_v4();
        for (uuid, name) in [(admin_uuid, "scim_admin"), (other_uuid, "not_scim_admin")] {
            write_txn
                .internal_create(vec![entry_init!(
                    (Attribute::Class, EntryClass::Object.to_value()),
                    (Attribute::Class, EntryClass::Account.to_value()),
                    (Attribute::Class, EntryClass::Person.to_value()),
                    (Attribute::Name, Value::new_iname(name)),
                    (Attribute::Uuid, Value::Uuid(uuid)),
                    (Attribute::DisplayName, Value::new_utf8s(name))
                )])
                .expect("failed to create person");
        }
        write_txn
            .internal_modify_uuid(
                UUID_IDM_SCIM_PROVISIONING_ADMINS,
                &ModifyList::new_append(Attribute::Member, Value::ReferN(admin_uuid)),
            )
            .expect("failed to add member");
        write_txn.commit().expect("commit");

        let mut write_txn = server.write(ct).await.unwrap();
        let admin = write_txn
            .internal_search_uuid(admin_uuid)
            .map(Identity::from_impersonate_entry_readwrite)
            .expect("admin missing");
        let other = write_txn
            .internal_search_uuid(other_uuid)
            .map(Identity::from_impersonate_entry_readwrite)
            .expect("other missing");

        assert!(write_txn
            .scim_target_set_bearer_token(&other, target, Some("token"))
            .is_err());
        write_txn
            .scim_target_set_bearer_token(&admin, target, Some("token"))
            .expect("admin could not set the token");

        let found = write_txn
            .impersonate_search_ext(
                filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(target))),
                filter_all!(f_eq(Attribute::Uuid, PartialValue::Uuid(target))),
                &admin,
            )
            .expect("search failed");
        let entry = found.first().expect("admin can not see the target");
        assert!(entry.attribute_pres(Attribute::ScimTargetUrl));
        assert!(!entry.attribute_pres(Attribute::ScimTargetBearerToken));

        let found = write_txn
            .impersonate_search_ext(
                filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(target))),
                filter_all!(f_eq(Attribute::Uuid, PartialValue::Uuid(target))),
                &other,
            )
            .expect("search failed");
        assert!(found.is_empty());
    }

    #[qs_test]
    async fn test_scim_target_record_status(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        let mut write_txn = server.write(ct).await.unwrap();
        let target = create_target(&mut write_txn, "target_c");

        write_txn
            .scim_target_record_status(target, None, Some("HTTP 503"), 4)
            .expect("record");
        let entry = write_txn.internal_search_uuid(target).expect("target");
        assert_eq!(
            entry.get_ava_single_utf8(Attribute::ScimTargetLastError),
            Some("HTTP 503")
        );
        assert_eq!(
            entry.get_ava_single_uint32(Attribute::ScimTargetPending),
            Some(4)
        );
        assert!(entry
            .get_ava_single_datetime(Attribute::ScimTargetLastSuccess)
            .is_none());

        write_txn
            .scim_target_record_status(target, Some(ct), None, 0)
            .expect("record");
        let entry = write_txn.internal_search_uuid(target).expect("target");
        assert!(entry
            .get_ava_single_utf8(Attribute::ScimTargetLastError)
            .is_none());
        assert_eq!(
            entry.get_ava_single_uint32(Attribute::ScimTargetPending),
            Some(0)
        );
        assert!(entry
            .get_ava_single_datetime(Attribute::ScimTargetLastSuccess)
            .is_some());

        // A deleted target is ignored.
        write_txn
            .scim_target_record_status(Uuid::new_v4(), Some(ct), None, 0)
            .expect("record");
    }
}
