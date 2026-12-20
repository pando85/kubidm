//! Kubidm: safety rules for administrator-managed rule-based (dynamic) groups, see
//! `server::access::protected::is_admin_dyngroup`. These rules apply to changes made by a
//! user (or a sync account): internal operations, such as migrations, are trusted.
//!
//! - A rule may only refer to directory attributes that do not hold secrets or credentials,
//!   or to administrator-defined schema attributes. The rule is evaluated with internal
//!   rights, so an unrestricted rule would let its author probe attributes they can't read.
//! - The author of a rule must be able to read every attribute it refers to, checked with
//!   the search access controls, on every entry the rule matches and on every account and
//!   group the author can look up that holds one of those attributes. Otherwise the membership the rule produces would reveal values of attributes
//!   the author can't read. This is checked when a rule is written: stored rules keep
//!   working when the author later loses read access.
//! - Members come from the rule only: `member` can't be set on these groups.
//! - At most [MAX_ADMIN_DYNGROUPS] of them may exist, because every change re-evaluates
//!   every rule.
//! - They may never be members (directly or through nesting) of a built-in group, so a
//!   rule can never grant a built-in privilege.

use std::collections::BTreeSet;
use std::sync::Arc;

use crate::filter::FilterValid;
use crate::plugins::Plugin;
use crate::prelude::*;
use crate::schema::SchemaTransaction;
use crate::server::access::protected::is_admin_dyngroup;
use crate::server::access::AccessControlsTransaction;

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

/// Refuse a rule that refers to an attribute its author can't read.
///
/// The rule is evaluated with internal rights, and its membership is visible to its author,
/// so the author must be able to search with the rule themselves: the search access
/// controls, applied to a search with the rule as its filter, must release every entry the
/// rule matches now, and every account and group the author can look up (by `uuid`) that
/// holds a value for an attribute the rule refers to (other than `class`), since those can
/// come to match the rule later and their membership would show the result.
fn validate_rule_readable(
    qs: &mut QueryServerWriteTransaction,
    ident: &Identity,
    rule: &ProtoFilter,
) -> Result<(), OperationError> {
    let schema_error = |e: SchemaError| {
        admin_warn!(?e, "invalid dynamic group rule");
        OperationError::SchemaViolation(e)
    };
    // The same conversion the dyngroup plugin uses to evaluate the rule.
    let ident_internal = Identity::from_internal();
    let rule_valid: Filter<FilterValid> = Filter::from_rw(&ident_internal, rule, qs)?
        .validate(qs.get_schema())
        .map_err(schema_error)?;

    let uuid_valid: Filter<FilterValid> = filter!(f_pres(Attribute::Uuid))
        .validate(qs.get_schema())
        .map_err(schema_error)?;

    // The entries the rule matches now.
    let rule_f = Filter::from_rw(&ident_internal, rule, qs)?;
    let mut candidates = qs.internal_search(rule_f)?;
    let matched: BTreeSet<Uuid> = candidates.iter().map(|entry| entry.get_uuid()).collect();
    // The accounts and groups the author can look up and that hold a value the rule could
    // reveal: they can come to match it later. Every entry has a class, so it alone
    // doesn't make an entry a candidate.
    let held: Vec<_> = rule_valid
        .get_attr_set()
        .into_iter()
        .filter(|attr| *attr != Attribute::Class)
        .map(f_pres)
        .collect();
    let accounts_and_groups = if held.is_empty() {
        Vec::new()
    } else {
        qs.internal_search(filter!(f_and!([
            f_or!([
                f_eq(Attribute::Class, EntryClass::Account.into()),
                f_eq(Attribute::Class, EntryClass::Group.into()),
            ]),
            f_or(held)
        ])))?
        .into_iter()
        .filter(|entry| !matched.contains(&entry.get_uuid()))
        .collect()
    };
    candidates.extend(qs.get_accesscontrols().filter_entries(
        ident,
        &uuid_valid,
        accounts_and_groups,
    )?);
    let candidates_len = candidates.len();

    let released =
        qs.get_accesscontrols()
            .filter_entries(ident, &rule_valid, candidates.clone())?;
    if released.len() == candidates_len {
        return Ok(());
    }

    // Name the attributes, never the entries: the author may not be allowed to see them.
    let released: BTreeSet<Uuid> = released.iter().map(|entry| entry.get_uuid()).collect();
    let refused: Vec<_> = candidates
        .into_iter()
        .filter(|entry| !released.contains(&entry.get_uuid()))
        .collect();
    let mut unreadable = Vec::new();
    for attr in rule_valid.get_attr_set() {
        let attr_f = filter!(f_pres(attr.clone()))
            .validate(qs.get_schema())
            .map_err(schema_error)?;
        let readable = qs
            .get_accesscontrols()
            .filter_entries(ident, &attr_f, refused.clone())?;
        if readable.len() != refused.len() {
            unreadable.push(attr.to_string());
        }
    }
    let attributes = if unreadable.is_empty() {
        // The entries themselves are hidden from the author.
        "the attributes it refers to".to_string()
    } else {
        format!("the attribute(s) {}", unreadable.join(", "))
    };
    Err(rule_error(format!(
        "a dynamic group rule can only refer to attributes you can read on every entry it may match: you can't read {attributes} on {} entries",
        refused.len()
    )))
}

/// Validate an administrator-managed dynamic group as a user leaves it. `before` is the
/// entry before a modification, `None` on create: values it already held stay valid.
fn validate_entry<VALID, STATE>(
    qs: &mut QueryServerWriteTransaction,
    ident: &Identity,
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
        Some(rule) if Some(rule) != rule_before => {
            validate_rule(qs, rule)?;
            validate_rule_readable(qs, ident, rule)
        }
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
            validate_entry(qs, ident, entry, Some(before.as_ref()))?;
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
                validate_entry(qs, &ce.ident, entry, None)?;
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
        // The service desk reads the people a rule refers to.
        let ident = setup_admin(
            &mut server_txn,
            &[UUID_IDM_DYNGROUP_ADMINS, UUID_IDM_SERVICE_DESK],
        );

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
        // People PII read covers the memberof and mail the valid rule refers to.
        let ident = setup_admin(
            &mut server_txn,
            &[UUID_IDM_DYNGROUP_ADMINS, UUID_IDM_PEOPLE_PII_READ],
        );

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
        let ident = setup_admin(
            &mut server_txn,
            &[UUID_IDM_DYNGROUP_ADMINS, UUID_IDM_SERVICE_DESK],
        );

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

    /// Kubidm: a rule may only refer to attributes its author can read on the entries it
    /// may match, because its membership would otherwise reveal their values.
    #[qs_test]
    async fn test_dyngroup_admin_rule_needs_read_access(server: &QueryServer) {
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        let ident = setup_admin(&mut server_txn, &[UUID_IDM_DYNGROUP_ADMINS]);
        server_txn
            .internal_modify_uuid(
                PERSON_UUID,
                &ModifyList::new_append(
                    Attribute::Mail,
                    Value::new_email_address_s("dyn_person@example.com").unwrap(),
                ),
            )
            .unwrap();

        // Without read access to people, a rule that matches a person is refused.
        let refused = create(
            &mut server_txn,
            &ident,
            dyngroup(
                "dyn_people",
                Some(DYNGROUP_UUID),
                r#"{"eq":["name","dyn_person"]}"#,
            ),
        );
        assert!(
            matches!(&refused, Err(OperationError::InvalidAttribute(msg)) if msg.contains("name")),
            "{refused:?}"
        );

        // The service desk reads names but not mail.
        server_txn
            .internal_modify_uuid(
                UUID_IDM_SERVICE_DESK,
                &ModifyList::new_append(Attribute::Member, Value::ReferN(ADMIN_UUID)),
            )
            .unwrap();
        let ident = identity(&mut server_txn);
        create(
            &mut server_txn,
            &ident,
            dyngroup(
                "dyn_people",
                Some(DYNGROUP_UUID),
                r#"{"eq":["name","dyn_person"]}"#,
            ),
        )
        .expect("a rule on a readable attribute was refused");

        // A rule on mail, on create or on modify, and even when it matches no one now
        // (every person the author can look up could come to match it).
        for rule in [
            r#"{"pres":"mail"}"#,
            r#"{"eq":["mail","nobody@example.com"]}"#,
        ] {
            let refused = modify(&mut server_txn, &ident, DYNGROUP_UUID, set_rule(rule));
            assert!(
                matches!(&refused, Err(OperationError::InvalidAttribute(msg)) if msg.contains("mail")),
                "{rule}: {refused:?}"
            );
        }
        assert!(matches!(
            create(
                &mut server_txn,
                &ident,
                dyngroup("dyn_mail", None, r#"{"pres":"mail"}"#),
            ),
            Err(OperationError::InvalidAttribute(_))
        ));

        // Internal writes, such as migrations and replication, are trusted.
        server_txn
            .internal_modify_uuid(DYNGROUP_UUID, &set_rule(r#"{"pres":"mail"}"#))
            .expect("an internal rule change was refused");
        let group = server_txn.internal_search_uuid(DYNGROUP_UUID).unwrap();
        assert!(group.attribute_equality(Attribute::DynMember, &PartialValue::Refer(PERSON_UUID)));

        // A stored rule keeps working: other changes to the group are not refused.
        modify(
            &mut server_txn,
            &ident,
            DYNGROUP_UUID,
            ModifyList::new_purge_and_set(Attribute::Description, Value::new_utf8s("mail")),
        )
        .expect("a change that keeps the stored rule was refused");

        // With read access to mail, the rule is accepted.
        server_txn
            .internal_modify_uuid(
                UUID_IDM_PEOPLE_PII_READ,
                &ModifyList::new_append(Attribute::Member, Value::ReferN(ADMIN_UUID)),
            )
            .unwrap();
        let ident = identity(&mut server_txn);
        modify(
            &mut server_txn,
            &ident,
            DYNGROUP_UUID,
            set_rule(r#"{"eq":["mail","dyn_person@example.com"]}"#),
        )
        .expect("a rule on a readable attribute was refused");
    }
}
