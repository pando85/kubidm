//! Kubidm: safety rules for administrator-managed rule-based (dynamic) groups, see
//! `server::access::protected::is_admin_dyngroup`. These rules apply to changes made by a
//! user (or a sync account): internal operations, such as migrations, are trusted.
//!
//! - A rule may only refer to directory attributes that do not hold secrets or credentials,
//!   or to administrator-defined schema attributes. The rule is evaluated with internal
//!   rights, so an unrestricted rule would let its author probe attributes they can't read.
//! - Members come from the rule only: `member` can't be set on these groups.
//! - At most [MAX_ADMIN_DYNGROUPS] of them may exist, because every change re-evaluates
//!   every rule.
//! - They may never be members (directly or through nesting) of a built-in group, so a
//!   rule can never grant a built-in privilege.

use std::collections::BTreeSet;
use std::sync::Arc;

use crate::plugins::Plugin;
use crate::prelude::*;
use crate::schema::SchemaTransaction;
use crate::server::access::protected::is_admin_dyngroup;

/// The most administrator-managed dynamic groups a domain may hold.
pub(crate) const MAX_ADMIN_DYNGROUPS: usize = 100;

/// The directory attributes a rule may refer to, besides administrator-defined schema
/// attributes.
const RULE_ATTRIBUTES: &[Attribute] = &[
    Attribute::Class,
    Attribute::Name,
    Attribute::Spn,
    Attribute::Uuid,
    Attribute::DisplayName,
    Attribute::Description,
    Attribute::Mail,
    Attribute::MemberOf,
    Attribute::DirectMemberOf,
    Attribute::GidNumber,
    Attribute::LoginShell,
    Attribute::AccountExpire,
    Attribute::AccountValidFrom,
    Attribute::EntryManagedBy,
];

pub struct DynGroupAdmin {}

fn entry_is_admin_dyngroup<VALID, STATE>(entry: &Entry<VALID, STATE>, uuid: Option<Uuid>) -> bool {
    entry
        .get_ava_as_iutf8(Attribute::Class)
        .is_some_and(|classes| is_admin_dyngroup(classes, uuid))
}

fn rule_error(message: String) -> OperationError {
    admin_warn!(%message, "refusing a dynamic group change");
    OperationError::InvalidAttribute(message)
}

/// Check that a rule refers only to attributes a rule may use.
fn validate_rule(
    qs: &mut QueryServerWriteTransaction,
    filter: &ProtoFilter,
) -> Result<(), OperationError> {
    match filter {
        ProtoFilter::Eq(attr, _) | ProtoFilter::Cnt(attr, _) | ProtoFilter::Pres(attr) => {
            let attr = Attribute::from(attr.as_str());
            let allowed = RULE_ATTRIBUTES.contains(&attr)
                || qs
                    .get_schema()
                    .get_attributes()
                    .get(&attr)
                    .is_some_and(|schema| schema.uuid >= DYNAMIC_RANGE_MINIMUM_UUID);
            if allowed {
                Ok(())
            } else {
                Err(rule_error(format!(
                    "a dynamic group rule can't refer to the attribute {attr}"
                )))
            }
        }
        ProtoFilter::Or(filters) | ProtoFilter::And(filters) => filters
            .iter()
            .try_for_each(|filter| validate_rule(qs, filter)),
        ProtoFilter::AndNot(filter) => validate_rule(qs, filter),
        ProtoFilter::SelfUuid => Ok(()),
    }
}

/// Validate an administrator-managed dynamic group as a user leaves it. `before` is the
/// entry before a modification, `None` on create: values it already held stay valid.
fn validate_entry<VALID, STATE>(
    qs: &mut QueryServerWriteTransaction,
    entry: &Entry<VALID, STATE>,
    before: Option<&EntrySealedCommitted>,
) -> Result<(), OperationError> {
    let empty = BTreeSet::new();
    let members = entry.get_ava_refer(Attribute::Member).unwrap_or(&empty);
    let members_before = before
        .and_then(|before| before.get_ava_refer(Attribute::Member))
        .unwrap_or(&empty);
    if !members.is_subset(members_before) {
        return Err(rule_error(
            "the members of a dynamic group come from its rule: member can't be set".to_string(),
        ));
    }

    let rule = entry.get_ava_single_protofilter(Attribute::DynGroupFilter);
    let rule_before =
        before.and_then(|before| before.get_ava_single_protofilter(Attribute::DynGroupFilter));
    match rule {
        Some(rule) if Some(rule) != rule_before => validate_rule(qs, rule),
        _ => Ok(()),
    }
}

fn count_admin_dyngroups(qs: &mut QueryServerWriteTransaction) -> Result<usize, OperationError> {
    let filter = filter!(f_eq(Attribute::Class, EntryClass::DynGroup.into()));
    Ok(qs
        .internal_search(filter)?
        .iter()
        .filter(|entry| entry_is_admin_dyngroup(entry.as_ref(), Some(entry.get_uuid())))
        .count())
}

/// Refuse when an administrator-managed dynamic group is a member of a built-in group.
/// Called after the membership plugin has updated `memberof`.
fn check_memberships(qs: &mut QueryServerWriteTransaction) -> Result<(), OperationError> {
    let filter = filter!(f_eq(Attribute::Class, EntryClass::DynGroup.into()));
    for entry in qs.internal_search(filter)?.iter() {
        if !entry_is_admin_dyngroup(entry.as_ref(), Some(entry.get_uuid())) {
            continue;
        }
        let builtin = entry.get_ava_refer(Attribute::MemberOf).and_then(|groups| {
            groups
                .iter()
                .find(|group| **group < DYNAMIC_RANGE_MINIMUM_UUID)
        });
        if let Some(group) = builtin {
            return Err(rule_error(format!(
                "the dynamic group {} can't be a member of the built-in group {group}",
                entry.get_display_id()
            )));
        }
    }
    Ok(())
}

fn touches_groups<VALID, STATE>(cand: &[Entry<VALID, STATE>]) -> bool {
    cand.iter()
        .any(|entry| entry.attribute_equality(Attribute::Class, &EntryClass::Group.into()))
}

fn modify_pre(
    qs: &mut QueryServerWriteTransaction,
    ident: &Identity,
    pre_cand: &[Arc<EntrySealedCommitted>],
    cand: &[EntryInvalidCommitted],
) -> Result<(), OperationError> {
    if ident.is_internal() {
        return Ok(());
    }
    for (before, entry) in pre_cand.iter().zip(cand.iter()) {
        if entry_is_admin_dyngroup(entry, entry.get_uuid()) {
            validate_entry(qs, entry, Some(before.as_ref()))?;
        }
    }
    Ok(())
}

fn post(
    qs: &mut QueryServerWriteTransaction,
    ident: &Identity,
    cand: &[EntrySealedCommitted],
) -> Result<(), OperationError> {
    if ident.is_internal() || !touches_groups(cand) {
        return Ok(());
    }
    check_memberships(qs)
}

impl Plugin for DynGroupAdmin {
    fn id() -> &'static str {
        "plugin_dyngroup_admin"
    }

    #[instrument(
        level = "debug",
        name = "dyngroup_admin_pre_create_transform",
        skip_all
    )]
    fn pre_create_transform(
        qs: &mut QueryServerWriteTransaction,
        cand: &mut Vec<EntryInvalidNew>,
        ce: &CreateEvent,
    ) -> Result<(), OperationError> {
        if ce.ident.is_internal() {
            return Ok(());
        }
        let mut created = 0;
        for entry in cand.iter() {
            if entry_is_admin_dyngroup(entry, entry.get_uuid()) {
                validate_entry(qs, entry, None)?;
                created += 1;
            }
        }
        if created > 0 && count_admin_dyngroups(qs)? + created > MAX_ADMIN_DYNGROUPS {
            return Err(rule_error(format!(
                "a domain can hold at most {MAX_ADMIN_DYNGROUPS} dynamic groups"
            )));
        }
        Ok(())
    }

    #[instrument(level = "debug", name = "dyngroup_admin_pre_modify", skip_all)]
    fn pre_modify(
        qs: &mut QueryServerWriteTransaction,
        pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &mut Vec<EntryInvalidCommitted>,
        me: &ModifyEvent,
    ) -> Result<(), OperationError> {
        modify_pre(qs, &me.ident, pre_cand, cand)
    }

    #[instrument(level = "debug", name = "dyngroup_admin_pre_batch_modify", skip_all)]
    fn pre_batch_modify(
        qs: &mut QueryServerWriteTransaction,
        pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &mut Vec<EntryInvalidCommitted>,
        me: &BatchModifyEvent,
    ) -> Result<(), OperationError> {
        modify_pre(qs, &me.ident, pre_cand, cand)
    }

    #[instrument(level = "debug", name = "dyngroup_admin_post_create", skip_all)]
    fn post_create(
        qs: &mut QueryServerWriteTransaction,
        cand: &[EntrySealedCommitted],
        ce: &CreateEvent,
    ) -> Result<(), OperationError> {
        post(qs, &ce.ident, cand)
    }

    #[instrument(level = "debug", name = "dyngroup_admin_post_modify", skip_all)]
    fn post_modify(
        qs: &mut QueryServerWriteTransaction,
        _pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &[EntrySealedCommitted],
        me: &ModifyEvent,
    ) -> Result<(), OperationError> {
        post(qs, &me.ident, cand)
    }

    #[instrument(level = "debug", name = "dyngroup_admin_post_batch_modify", skip_all)]
    fn post_batch_modify(
        qs: &mut QueryServerWriteTransaction,
        _pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &[EntrySealedCommitted],
        me: &BatchModifyEvent,
    ) -> Result<(), OperationError> {
        post(qs, &me.ident, cand)
    }
}

#[cfg(test)]
mod tests {
    use super::MAX_ADMIN_DYNGROUPS;
    use crate::prelude::*;

    const ADMIN_UUID: Uuid = uuid!("b5f4a9a6-2d8c-4cd7-9a50-0d9e9a1f7c01");
    const PERSON_UUID: Uuid = uuid!("b5f4a9a6-2d8c-4cd7-9a50-0d9e9a1f7c02");
    const DYNGROUP_UUID: Uuid = uuid!("b5f4a9a6-2d8c-4cd7-9a50-0d9e9a1f7c03");
    const GROUP_UUID: Uuid = uuid!("b5f4a9a6-2d8c-4cd7-9a50-0d9e9a1f7c04");

    fn person(name: &str, uuid: Uuid) -> EntryInitNew {
        entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Name, Value::new_iname(name)),
            (Attribute::Uuid, Value::Uuid(uuid)),
            (Attribute::DisplayName, Value::new_utf8s(name))
        )
    }

    fn dyngroup(name: &str, uuid: Option<Uuid>, rule: &str) -> EntryInitNew {
        let mut entry = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Class, EntryClass::DynGroup.to_value()),
            (Attribute::Name, Value::new_iname(name)),
            (
                Attribute::DynGroupFilter,
                Value::new_json_filter_s(rule).expect("invalid rule")
            )
        );
        if let Some(uuid) = uuid {
            entry.add_ava(Attribute::Uuid, Value::Uuid(uuid));
        }
        entry
    }

    /// Create a person, add them to `groups`, and return their identity.
    fn setup_admin(server_txn: &mut QueryServerWriteTransaction, groups: &[Uuid]) -> Identity {
        server_txn
            .internal_create(vec![
                person("dyn_admin", ADMIN_UUID),
                person("dyn_person", PERSON_UUID),
            ])
            .expect("create failed");
        for group in groups {
            server_txn
                .internal_modify_uuid(
                    *group,
                    &ModifyList::new_append(Attribute::Member, Value::ReferN(ADMIN_UUID)),
                )
                .expect("membership failed");
        }
        identity(server_txn)
    }

    fn identity(server_txn: &mut QueryServerWriteTransaction) -> Identity {
        let entry = server_txn
            .internal_search_uuid(ADMIN_UUID)
            .expect("admin missing");
        Identity::from_impersonate_entry_readwrite(entry)
    }

    fn create(
        server_txn: &mut QueryServerWriteTransaction,
        ident: &Identity,
        entry: EntryInitNew,
    ) -> Result<(), OperationError> {
        server_txn
            .create(&CreateEvent::new_impersonate_identity(
                ident.clone(),
                vec![entry],
            ))
            .map(|_| ())
    }

    fn modify(
        server_txn: &mut QueryServerWriteTransaction,
        ident: &Identity,
        uuid: Uuid,
        modlist: ModifyList<ModifyInvalid>,
    ) -> Result<(), OperationError> {
        server_txn.modify(&ModifyEvent::new_impersonate_identity(
            ident.clone(),
            filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(uuid))),
            modlist,
        ))
    }

    fn delete(
        server_txn: &mut QueryServerWriteTransaction,
        ident: &Identity,
        uuid: Uuid,
    ) -> Result<(), OperationError> {
        server_txn.delete(&DeleteEvent::new_impersonate_identity(
            ident.clone(),
            filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(uuid))),
        ))
    }

    fn set_rule(rule: &str) -> ModifyList<ModifyInvalid> {
        ModifyList::new_purge_and_set(
            Attribute::DynGroupFilter,
            Value::new_json_filter_s(rule).expect("invalid rule"),
        )
    }

    #[qs_test]
    async fn test_dyngroup_admin_lifecycle(server: &QueryServer) {
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        let ident = setup_admin(&mut server_txn, &[UUID_IDM_DYNGROUP_ADMINS]);

        create(
            &mut server_txn,
            &ident,
            dyngroup(
                "dyn_people",
                Some(DYNGROUP_UUID),
                r#"{"eq":["name","dyn_person"]}"#,
            ),
        )
        .expect("a dynamic group administrator can create a dynamic group");
        let group = server_txn.internal_search_uuid(DYNGROUP_UUID).unwrap();
        assert!(group.attribute_equality(Attribute::DynMember, &PartialValue::Refer(PERSON_UUID)));

        // Without a UUID, the server picks one in the dynamic range.
        create(
            &mut server_txn,
            &ident,
            dyngroup("dyn_nobody", None, r#"{"eq":["name","nobody"]}"#),
        )
        .expect("create without a uuid failed");

        modify(
            &mut server_txn,
            &ident,
            DYNGROUP_UUID,
            ModifyList::new_purge_and_set(Attribute::Description, Value::new_utf8s("people")),
        )
        .expect("description change failed");
        modify(
            &mut server_txn,
            &ident,
            DYNGROUP_UUID,
            set_rule(r#"{"eq":["class","person"]}"#),
        )
        .expect("rule change failed");

        // The class of a dynamic group is fixed.
        assert!(modify(
            &mut server_txn,
            &ident,
            DYNGROUP_UUID,
            ModifyList::new_remove(Attribute::Class, EntryClass::DynGroup.into()),
        )
        .is_err());

        delete(&mut server_txn, &ident, DYNGROUP_UUID).expect("delete failed");
    }

    #[qs_test]
    async fn test_dyngroup_admin_builtin_protected(server: &QueryServer) {
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        let ident = setup_admin(
            &mut server_txn,
            &[UUID_IDM_DYNGROUP_ADMINS, UUID_IDM_GROUP_ADMINS],
        );

        // Built-in dynamic groups stay protected.
        assert_eq!(
            modify(
                &mut server_txn,
                &ident,
                UUID_IDM_ALL_PERSONS,
                set_rule(r#"{"eq":["name","dyn_person"]}"#),
            ),
            Err(OperationError::AccessDenied)
        );
        assert_eq!(
            delete(&mut server_txn, &ident, UUID_IDM_ALL_PERSONS),
            Err(OperationError::AccessDenied)
        );
        // A UUID below the dynamic range is refused.
        assert_eq!(
            create(
                &mut server_txn,
                &ident,
                dyngroup(
                    "dyn_low",
                    Some(uuid!("00000000-0000-0000-0000-0000000fffff")),
                    r#"{"eq":["name","nobody"]}"#
                ),
            ),
            Err(OperationError::AccessDenied)
        );
        // An ordinary group can't become dynamic.
        server_txn
            .internal_create(vec![entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Group.to_value()),
                (Attribute::Name, Value::new_iname("plain")),
                (Attribute::Uuid, Value::Uuid(GROUP_UUID))
            )])
            .unwrap();
        assert!(modify(
            &mut server_txn,
            &ident,
            GROUP_UUID,
            ModifyList::new_list(vec![
                Modify::Present(Attribute::Class, EntryClass::DynGroup.into()),
                Modify::Present(
                    Attribute::DynGroupFilter,
                    Value::new_json_filter_s(r#"{"eq":["name","nobody"]}"#).unwrap()
                ),
            ]),
        )
        .is_err());
    }

    #[qs_test]
    async fn test_dyngroup_admin_group_admin_cant_set_rule(server: &QueryServer) {
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        let ident = setup_admin(&mut server_txn, &[UUID_IDM_GROUP_ADMINS]);

        assert_eq!(
            create(
                &mut server_txn,
                &ident,
                dyngroup("dyn_people", None, r#"{"eq":["class","person"]}"#),
            ),
            Err(OperationError::AccessDenied)
        );

        server_txn
            .internal_create(vec![dyngroup(
                "dyn_people",
                Some(DYNGROUP_UUID),
                r#"{"eq":["name","nobody"]}"#,
            )])
            .unwrap();
        assert_eq!(
            modify(
                &mut server_txn,
                &ident,
                DYNGROUP_UUID,
                set_rule(r#"{"eq":["class","person"]}"#),
            ),
            Err(OperationError::AccessDenied)
        );
        // A group administrator may manage it like any group, but not add members.
        modify(
            &mut server_txn,
            &ident,
            DYNGROUP_UUID,
            ModifyList::new_purge_and_set(Attribute::Description, Value::new_utf8s("people")),
        )
        .expect("description change failed");
        assert!(matches!(
            modify(
                &mut server_txn,
                &ident,
                DYNGROUP_UUID,
                ModifyList::new_append(Attribute::Member, Value::ReferN(PERSON_UUID)),
            ),
            Err(OperationError::InvalidAttribute(_))
        ));
    }

    #[qs_test]
    async fn test_dyngroup_admin_rule_validation(server: &QueryServer) {
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        let ident = setup_admin(&mut server_txn, &[UUID_IDM_DYNGROUP_ADMINS]);

        for rule in [
            r#"{"pres":"primary_credential"}"#,
            r#"{"and":[{"eq":["class","person"]},{"eq":["password_import","x"]}]}"#,
            r#"{"andnot":{"pres":"oauth2_rs_basic_secret"}}"#,
        ] {
            assert!(
                matches!(
                    create(&mut server_txn, &ident, dyngroup("dyn_bad", None, rule)),
                    Err(OperationError::InvalidAttribute(_))
                ),
                "{rule} was accepted"
            );
        }

        let mut with_member = dyngroup("dyn_member", None, r#"{"eq":["name","nobody"]}"#);
        with_member.add_ava(Attribute::Member, Value::ReferN(PERSON_UUID));
        // The access control profile doesn't grant member on create either.
        assert!(create(&mut server_txn, &ident, with_member).is_err());

        create(
            &mut server_txn,
            &ident,
            dyngroup(
                "dyn_people",
                Some(DYNGROUP_UUID),
                r#"{"or":[{"eq":["memberof","idm_all_persons"]},{"pres":"mail"}]}"#,
            ),
        )
        .expect("a valid rule was refused");
        assert!(matches!(
            modify(
                &mut server_txn,
                &ident,
                DYNGROUP_UUID,
                set_rule(r#"{"pres":"primary_credential"}"#),
            ),
            Err(OperationError::InvalidAttribute(_))
        ));
    }

    #[qs_test]
    async fn test_dyngroup_admin_builtin_membership_refused(server: &QueryServer) {
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        let ident = setup_admin(&mut server_txn, &[UUID_IDM_DYNGROUP_ADMINS]);

        create(
            &mut server_txn,
            &ident,
            dyngroup(
                "dyn_people",
                Some(DYNGROUP_UUID),
                r#"{"eq":["name","dyn_person"]}"#,
            ),
        )
        .unwrap();

        // Nested into an ordinary group: allowed.
        server_txn
            .internal_create(vec![entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Group.to_value()),
                (Attribute::Name, Value::new_iname("plain")),
                (Attribute::Uuid, Value::Uuid(GROUP_UUID)),
                (Attribute::Member, Value::ReferN(DYNGROUP_UUID))
            )])
            .unwrap();
        modify(
            &mut server_txn,
            &ident,
            DYNGROUP_UUID,
            ModifyList::new_purge_and_set(Attribute::Description, Value::new_utf8s("people")),
        )
        .expect("nesting into an ordinary group was refused");

        // Nested (through the ordinary group) into a built-in group: refused on the next
        // change made by a user.
        server_txn
            .internal_modify_uuid(
                UUID_IDM_PEOPLE_SELF_NAME_WRITE,
                &ModifyList::new_append(Attribute::Member, Value::ReferN(GROUP_UUID)),
            )
            .unwrap();
        assert!(matches!(
            modify(
                &mut server_txn,
                &ident,
                DYNGROUP_UUID,
                ModifyList::new_purge_and_set(Attribute::Description, Value::new_utf8s("again")),
            ),
            Err(OperationError::InvalidAttribute(_))
        ));
    }

    #[qs_test]
    async fn test_dyngroup_admin_limit(server: &QueryServer) {
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        let ident = setup_admin(&mut server_txn, &[UUID_IDM_DYNGROUP_ADMINS]);

        let existing = (0..MAX_ADMIN_DYNGROUPS)
            .map(|i| dyngroup(&format!("dyn_{i}"), None, r#"{"eq":["name","nobody"]}"#))
            .collect();
        server_txn.internal_create(existing).unwrap();

        assert!(matches!(
            create(
                &mut server_txn,
                &ident,
                dyngroup("dyn_over", None, r#"{"eq":["name","nobody"]}"#),
            ),
            Err(OperationError::InvalidAttribute(_))
        ));
    }
}
