//! Kubidm: refuse an `auth_password_minimum_length` that can't be used: below
//! [PW_MIN_LENGTH_FLOOR], or above [PW_MAX_LENGTH_NIST], where no password would be accepted.
//!
//! Upstream and older versions accept any number, so this is not a schema rule: an entry that has
//! such a value must load, replicate and be modified like any other. Only a user who writes a
//! new one is refused. A migration file that has one is applied, with a warning, because the
//! rest of the file would be lost otherwise. Wherever the value is used it is brought into the
//! range, see `ResolvedAccountPolicy::pw_min_length`.

use std::sync::Arc;

use crate::plugins::Plugin;
use crate::prelude::*;
use kubidm_lib_crypto::{PW_MAX_LENGTH_NIST, PW_MIN_LENGTH_FLOOR};

pub struct PasswordMinLength {}

impl Plugin for PasswordMinLength {
    fn id() -> &'static str {
        "plugin_password_min_length"
    }

    #[instrument(
        level = "debug",
        name = "password_min_length_pre_create_transform",
        skip_all
    )]
    fn pre_create_transform(
        _qs: &mut QueryServerWriteTransaction,
        cand: &mut Vec<EntryInvalidNew>,
        ce: &CreateEvent,
    ) -> Result<(), OperationError> {
        cand.iter()
            .try_for_each(|entry| check(&ce.ident, None, entry.get_ava_single_uint32(ATTR)))
    }

    #[instrument(level = "debug", name = "password_min_length_pre_modify", skip_all)]
    fn pre_modify(
        _qs: &mut QueryServerWriteTransaction,
        pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &mut Vec<EntryInvalidCommitted>,
        me: &ModifyEvent,
    ) -> Result<(), OperationError> {
        modify(&me.ident, pre_cand, cand)
    }

    #[instrument(
        level = "debug",
        name = "password_min_length_pre_batch_modify",
        skip_all
    )]
    fn pre_batch_modify(
        _qs: &mut QueryServerWriteTransaction,
        pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &mut Vec<EntryInvalidCommitted>,
        me: &BatchModifyEvent,
    ) -> Result<(), OperationError> {
        modify(&me.ident, pre_cand, cand)
    }
}

const ATTR: Attribute = Attribute::AuthPasswordMinimumLength;

fn modify(
    ident: &Identity,
    pre_cand: &[Arc<EntrySealedCommitted>],
    cand: &[EntryInvalidCommitted],
) -> Result<(), OperationError> {
    pre_cand
        .iter()
        .zip(cand.iter())
        .try_for_each(|(pre, post)| {
            check(
                ident,
                pre.get_ava_single_uint32(ATTR),
                post.get_ava_single_uint32(ATTR),
            )
        })
}

/// Refuse `post` when it is out of range and `pre` did not already hold it.
fn check(ident: &Identity, pre: Option<u32>, post: Option<u32>) -> Result<(), OperationError> {
    let Some(length) = post.filter(|_| post != pre) else {
        return Ok(());
    };
    if (PW_MIN_LENGTH_FLOOR..=PW_MAX_LENGTH_NIST).contains(&length) {
        return Ok(());
    }
    let message = format!(
        "{ATTR} must be between {PW_MIN_LENGTH_FLOOR} and {PW_MAX_LENGTH_NIST}, not {length}"
    );
    if ident.is_internal() {
        warn!(%message, "the closest value of the range will be used");
        Ok(())
    } else {
        error!(%message, "refusing a password minimum length");
        Err(OperationError::InvalidAttribute(message))
    }
}

#[cfg(test)]
mod tests {
    use super::ATTR;
    use crate::prelude::*;
    use std::collections::BTreeMap;

    const ACCEPTED: [u32; 3] = [8, 12, 128];
    const REFUSED: [u32; 4] = [0, 7, 129, 200];

    fn set_length(length: u32) -> ModifyList<ModifyInvalid> {
        ModifyList::new_purge_and_set(ATTR, Value::Uint32(length))
    }

    fn length_of(txn: &mut QueryServerWriteTransaction, group: Uuid) -> Option<u32> {
        txn.internal_search_uuid(group)
            .expect("group")
            .get_ava_single_uint32(ATTR)
    }

    fn idm_admin(txn: &mut QueryServerWriteTransaction) -> Identity {
        let entry = txn.internal_search_uuid(UUID_IDM_ADMIN).expect("idm_admin");
        Identity::from_impersonate_entry_readwrite(entry)
    }

    fn assert_refused(result: &Result<(), OperationError>, length: u32) {
        assert!(
            matches!(result, Err(OperationError::InvalidAttribute(message))
                if message.contains("between 8 and 128")),
            "{length}: {result:?}"
        );
    }

    #[qs_test]
    async fn test_password_min_length_modify(server: &QueryServer) {
        let mut txn = server.write(duration_from_epoch_now()).await.unwrap();
        let idm_admin = idm_admin(&mut txn);
        let modify = |txn: &mut QueryServerWriteTransaction, modlist| {
            txn.modify(&ModifyEvent::new_impersonate_identity(
                idm_admin.clone(),
                filter!(f_eq(
                    Attribute::Uuid,
                    PartialValue::Uuid(UUID_IDM_ALL_PERSONS)
                )),
                modlist,
            ))
        };

        for length in ACCEPTED {
            modify(&mut txn, set_length(length)).expect("a length in the range");
            assert_eq!(length_of(&mut txn, UUID_IDM_ALL_PERSONS), Some(length));
        }
        for length in REFUSED {
            assert_refused(&modify(&mut txn, set_length(length)), length);
        }

        // A value that is already stored is no reason to refuse another change, and it can be
        // corrected or taken away.
        txn.internal_modify_uuid(UUID_IDM_ALL_PERSONS, &set_length(5))
            .expect("an internal write");
        modify(
            &mut txn,
            ModifyList::new_purge_and_set(Attribute::AuthSessionExpiry, Value::Uint32(3600)),
        )
        .expect("another change");
        assert_eq!(length_of(&mut txn, UUID_IDM_ALL_PERSONS), Some(5));
        modify(&mut txn, set_length(12)).expect("a correction");
        modify(&mut txn, ModifyList::new_purge(ATTR)).expect("a reset");
        assert_eq!(length_of(&mut txn, UUID_IDM_ALL_PERSONS), None);
    }

    /// A SCIM PUT is a batch modify.
    #[qs_test]
    async fn test_password_min_length_batch_modify(server: &QueryServer) {
        let mut txn = server.write(duration_from_epoch_now()).await.unwrap();
        let idm_admin = idm_admin(&mut txn);
        let batch_modify = |txn: &mut QueryServerWriteTransaction, length| {
            let modlist = set_length(length)
                .validate(txn.get_schema())
                .expect("a valid change");
            txn.batch_modify(&BatchModifyEvent {
                ident: idm_admin.clone(),
                modset: BTreeMap::from([(UUID_IDM_ALL_PERSONS, modlist)]),
            })
        };

        for length in ACCEPTED {
            batch_modify(&mut txn, length).expect("a length in the range");
            assert_eq!(length_of(&mut txn, UUID_IDM_ALL_PERSONS), Some(length));
        }
        for length in REFUSED {
            assert_refused(&batch_modify(&mut txn, length), length);
        }

        // Writing the stored value again is no change.
        txn.internal_modify_uuid(UUID_IDM_ALL_PERSONS, &set_length(5))
            .expect("an internal write");
        batch_modify(&mut txn, 5).expect("the stored value");
        assert_refused(&batch_modify(&mut txn, 6), 6);
    }

    /// The built-in access controls don't let anyone create a group with the value. One that an
    /// administrator adds can.
    #[qs_test]
    async fn test_password_min_length_create(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        let mut txn = server.write(ct).await.unwrap();
        let mut profile = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (
                Attribute::Class,
                EntryClass::AccessControlProfile.to_value()
            ),
            (Attribute::Class, EntryClass::AccessControlCreate.to_value()),
            (
                Attribute::Class,
                EntryClass::AccessControlTargetScope.to_value()
            ),
            (
                Attribute::Class,
                EntryClass::AccessControlReceiverGroup.to_value()
            ),
            (Attribute::Name, Value::new_iname("create_policy_groups")),
            (Attribute::AcpReceiverGroup, Value::ReferN(UUID_IDM_ADMINS)),
            (
                Attribute::AcpTargetScope,
                Value::new_json_filter_s(r#"{"eq":["class","group"]}"#).expect("filter")
            )
        );
        for class in [
            EntryClass::Object,
            EntryClass::Group,
            EntryClass::AccountPolicy,
        ] {
            profile.add_ava(Attribute::AcpCreateClass, class.to_value());
        }
        for attr in [Attribute::Class, Attribute::Name, Attribute::Uuid, ATTR] {
            profile.add_ava(Attribute::AcpCreateAttr, Value::new_iutf8n(attr.as_str()));
        }
        txn.internal_create(vec![profile]).expect("profile");
        // Access controls are loaded on commit.
        txn.commit().expect("commit");

        let mut txn = server.write(ct).await.unwrap();
        let idm_admin = idm_admin(&mut txn);
        let create = |txn: &mut QueryServerWriteTransaction, uuid: Uuid, length: u32| {
            let group = entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Group.to_value()),
                (Attribute::Class, EntryClass::AccountPolicy.to_value()),
                (
                    Attribute::Name,
                    Value::new_iname(&format!("group_{length}"))
                ),
                (Attribute::Uuid, Value::Uuid(uuid)),
                (ATTR, Value::Uint32(length))
            );
            txn.create(&CreateEvent::new_impersonate_identity(
                idm_admin.clone(),
                vec![group],
            ))
            .map(|_| ())
        };

        for length in ACCEPTED {
            let uuid = Uuid::new_v4();
            create(&mut txn, uuid, length).expect("a length in the range");
            assert_eq!(length_of(&mut txn, uuid), Some(length));
        }
        for length in REFUSED {
            assert_refused(&create(&mut txn, Uuid::new_v4(), length), length);
        }
    }
}
