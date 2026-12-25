use super::*;

const RULE: Uuid = Uuid::from_u128(0x2f1d_0000_0000_4000_8000_0000_0000_0101);
const STAFF: Uuid = Uuid::from_u128(0x2f1d_0000_0000_4000_8000_0000_0000_0102);
const PARENT: Uuid = Uuid::from_u128(0x2f1d_0000_0000_4000_8000_0000_0000_0103);
const PLAIN: Uuid = Uuid::from_u128(0x2f1d_0000_0000_4000_8000_0000_0000_0104);
const RULE_ADMIN: Uuid = Uuid::from_u128(0x2f1d_0000_0000_4000_8000_0000_0000_0105);
const GROUP_ADMIN: Uuid = Uuid::from_u128(0x2f1d_0000_0000_4000_8000_0000_0000_0106);
const OTHER: Uuid = Uuid::from_u128(0x2f1d_0000_0000_4000_8000_0000_0000_0107);

fn person(name: &str, uuid: Uuid) -> EntryInitNew {
    entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (Attribute::Class, EntryClass::Person.to_value()),
        (Attribute::Name, Value::new_iname(name)),
        (Attribute::DisplayName, Value::new_utf8s(name)),
        (Attribute::Uuid, Value::Uuid(uuid))
    )
}

fn group(name: &str, uuid: Uuid) -> EntryInitNew {
    entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Group.to_value()),
        (Attribute::Name, Value::new_iname(name)),
        (Attribute::Uuid, Value::Uuid(uuid))
    )
}

fn in_group(value: &str) -> ProtoFilter {
    ProtoFilter::Eq(Attribute::MemberOf.to_string(), value.to_string())
}

fn dynamic(name: &str, uuid: Uuid, rule: ProtoFilter) -> EntryInitNew {
    let mut entry = group(name, uuid);
    entry.add_ava(Attribute::Class, EntryClass::DynGroup.to_value());
    entry.add_ava(Attribute::DynGroupFilter, Value::JsonFilt(rule));
    entry
}

async fn setup(server: &QueryServer) {
    let mut txn = server.write(duration_from_epoch_now()).await.expect("txn");
    txn.internal_create(vec![
        person("plain", PLAIN),
        person("rule_admin", RULE_ADMIN),
        person("group_admin", GROUP_ADMIN),
        group("staff", STAFF),
        group("parent", PARENT),
    ])
    .expect("create");
    txn.internal_create(vec![dynamic("by_rule", RULE, in_group("staff"))])
        .expect("create");
    for (group, member) in [
        (UUID_IDM_DYNGROUP_ADMINS, RULE_ADMIN),
        (UUID_IDM_GROUP_ADMINS, GROUP_ADMIN),
    ] {
        add(&mut txn, group, member);
    }
    txn.commit().expect("commit");
}

/// Changes with internal rights are not refused, as with an earlier version.
fn add(txn: &mut QueryServerWriteTransaction, group: Uuid, member: Uuid) {
    txn.internal_modify_uuid(
        group,
        &ModifyList::new_append(Attribute::Member, Value::ReferN(member)),
    )
    .expect("modify");
}

fn set_rule(txn: &mut QueryServerWriteTransaction, group: Uuid, rule: ProtoFilter) {
    txn.internal_modify_uuid(
        group,
        &ModifyList::new_purge_and_set(Attribute::DynGroupFilter, Value::JsonFilt(rule)),
    )
    .expect("modify");
}

fn reader(txn: &mut QueryServerReadTransaction, uuid: Uuid) -> Identity {
    let entry = txn.internal_search_uuid(uuid).expect("entry");
    Identity::from_impersonate_entry_readonly(entry)
}

async fn rule_for(server: &QueryServer, who: Uuid, group: Uuid) -> DirectoryRule {
    let mut txn = server.read().await.expect("txn");
    let ident = reader(&mut txn, who);
    txn.directory_rule(&ident, group)
        .expect("rule")
        .expect("no rule")
}

#[qs_test]
async fn test_directory_rule_access(server: &QueryServer) {
    setup(server).await;
    let rule = rule_for(server, RULE_ADMIN, RULE).await;
    assert_eq!(rule.filter, Some(in_group("staff")));
    let staff = rule.names["staff"].as_ref().expect("staff");
    assert_eq!((staff.name.as_str(), staff.uuid), ("staff", STAFF));
    assert_eq!(rule.fault, None);

    // Managing groups gives no right to read a rule or the names in it.
    assert_eq!(
        rule_for(server, GROUP_ADMIN, RULE).await,
        DirectoryRule::default()
    );

    let mut txn = server.read().await.expect("txn");
    let groups = DirectoryKind::Groups;
    for (who, may) in [(RULE_ADMIN, true), (GROUP_ADMIN, false)] {
        let ident = reader(&mut txn, who);
        let record = txn.directory_record(&ident, groups, RULE).expect("record");
        assert!(record.dynamic);
        assert_eq!(record.rights.rule, may);
        assert_eq!(txn.directory_may_create_rule(&ident), may);
        // Nobody changes a built-in one.
        if let Ok(record) = txn.directory_record(&ident, groups, UUID_IDM_ALL_PERSONS) {
            assert!(!record.rights.rule);
        }
    }

    let plain = reader(&mut txn, PLAIN);
    assert_eq!(
        txn.directory_rule(&plain, RULE),
        Err(OperationError::NoMatchingEntries)
    );
    let group_admin = reader(&mut txn, GROUP_ADMIN);
    assert_eq!(txn.directory_rule(&group_admin, STAFF), Ok(None));

    let rule_admin = reader(&mut txn, RULE_ADMIN);
    for (ident, name, found) in [
        (&rule_admin, "staff", Ok(STAFF)),
        (&rule_admin, "idm_admins", Ok(UUID_IDM_ADMINS)),
        (&group_admin, "staff", Ok(STAFF)),
        // It can't see these.
        (
            &group_admin,
            "idm_admins",
            Err(OperationError::NoMatchingEntries),
        ),
        (&plain, "staff", Err(OperationError::NoMatchingEntries)),
        (&rule_admin, "plain", Err(OperationError::NoMatchingEntries)),
        (
            &rule_admin,
            "no such name",
            Err(OperationError::NoMatchingEntries),
        ),
        (
            &rule_admin,
            "11111111-1111-4111-8111-111111111111",
            Err(OperationError::NoMatchingEntries),
        ),
    ] {
        assert_eq!(txn.directory_rule_group(ident, name), found, "{name}");
    }
}

#[qs_test]
async fn test_directory_rule_faults(server: &QueryServer) {
    setup(server).await;

    // A name that nobody has.
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.expect("txn");
    let gone = "11111111-1111-4111-8111-111111111111";
    set_rule(
        &mut txn,
        RULE,
        ProtoFilter::Or(vec![in_group("no_such_group"), in_group(gone)]),
    );
    txn.commit().expect("commit");
    let rule = rule_for(server, RULE_ADMIN, RULE).await;
    assert_eq!(rule.names["no_such_group"], None);
    assert_eq!(rule.names[gone], None);
    assert_eq!(rule.fault, None);

    // The rule admin can't see people. A UUID in a rule does not tell them who it is.
    let mut txn = server.write(ct).await.expect("txn");
    let managed_by = ProtoFilter::Eq(Attribute::EntryManagedBy.to_string(), PLAIN.to_string());
    let hidden = PLAIN.to_string();
    // Only a rule from an earlier version can have a UNIX ID there.
    txn.internal_modify_uuid(
        PLAIN,
        &ModifyList::new_list(vec![
            Modify::Present(Attribute::Class, EntryClass::PosixAccount.to_value()),
            Modify::Present(Attribute::GidNumber, Value::new_uint32(70007)),
        ]),
    )
    .expect("modify");
    let managed =
        |who: &str| ProtoFilter::Eq(Attribute::EntryManagedBy.to_string(), who.to_string());
    let (number, name) = ("70007".to_string(), "Plain".to_string());
    let admins = UUID_IDM_ADMINS.to_string();
    set_rule(
        &mut txn,
        RULE,
        ProtoFilter::Or(vec![
            managed_by,
            in_group(&admins),
            managed(&number),
            managed(&name),
        ]),
    );
    txn.commit().expect("commit");
    let rule = rule_for(server, RULE_ADMIN, RULE).await;
    for (value, name) in [
        (&hidden, hidden.as_str()),
        (&admins, "idm_admins"),
        (&number, "70007"),
        // The rule says this name itself.
        (&name, "plain"),
    ] {
        let target = rule.names[value].as_ref().expect("target");
        assert_eq!((target.name.as_str(), &target.entry), (name, &None));
    }

    // Its own group, a group that it is in, any group, and another rule that leads back.
    let mut txn = server.write(ct).await.expect("txn");
    add(&mut txn, PARENT, RULE);
    txn.internal_create(vec![dynamic("other", OTHER, in_group("by_rule"))])
        .expect("create");
    txn.commit().expect("commit");
    let not_any = ProtoFilter::AndNot(Box::new(ProtoFilter::Pres(Attribute::MemberOf.to_string())));
    for rule in [
        in_group("by_rule"),
        in_group(&PARENT.to_string()),
        in_group("other"),
        ProtoFilter::And(vec![in_group("staff"), not_any]),
    ] {
        let mut txn = server.write(ct).await.expect("txn");
        set_rule(&mut txn, RULE, rule.clone());
        txn.commit().expect("commit");
        assert_eq!(
            rule_for(server, RULE_ADMIN, RULE).await.fault,
            Some(DirectoryRuleFault::SelfDependent),
            "{rule:?}"
        );
        // Who can't read the rule learns nothing about it.
        assert_eq!(rule_for(server, GROUP_ADMIN, RULE).await.fault, None);
    }

    // In a built-in group, through another one. It is not one of high privilege, which these
    // readers could not see.
    let mut txn = server.write(ct).await.expect("txn");
    set_rule(&mut txn, RULE, in_group("staff"));
    add(&mut txn, UUID_IDM_PEOPLE_SELF_NAME_WRITE, PARENT);
    txn.commit().expect("commit");
    for who in [RULE_ADMIN, GROUP_ADMIN] {
        let fault = rule_for(server, who, RULE).await.fault;
        let Some(DirectoryRuleFault::BuiltinParent { builtin, through }) = fault else {
            panic!("{fault:?}");
        };
        assert!(builtin
            .iter()
            .any(|group| group.uuid == UUID_IDM_PEOPLE_SELF_NAME_WRITE));
        // Only group admins can read the members of the group between them.
        let through: Vec<_> = through.iter().map(|group| group.uuid).collect();
        let expected = if who == GROUP_ADMIN {
            vec![PARENT]
        } else {
            vec![]
        };
        assert_eq!(through, expected);
    }
}

#[qs_test]
async fn test_directory_rule_excludes_emptied_group(server: &QueryServer) {
    setup(server).await;
    let ct = duration_from_epoch_now();
    let is_a_person = ProtoFilter::Eq(Attribute::Class.to_string(), "person".to_string());
    let not_in = |name: &str| {
        ProtoFilter::And(vec![
            is_a_person.clone(),
            ProtoFilter::AndNot(Box::new(in_group(name))),
        ])
    };
    let mut txn = server.write(ct).await.expect("txn");
    txn.internal_create(vec![dynamic("contractors", OTHER, is_a_person.clone())])
        .expect("create");
    add(&mut txn, PARENT, OTHER);
    set_rule(&mut txn, RULE, not_in("contractors"));
    txn.commit().expect("commit");
    // Everyone is a contractor. That is no fault.
    assert_eq!(rule_for(server, RULE_ADMIN, RULE).await.fault, None);

    // The server empties the group that is in a built-in one, and then this one.
    let mut txn = server.write(ct).await.expect("txn");
    add(&mut txn, UUID_IDM_PEOPLE_SELF_NAME_WRITE, OTHER);
    txn.commit().expect("commit");
    // The rule admin can see groups with a rule, and no others.
    for (name, visible) in [("contractors", Some(OTHER)), ("parent", None)] {
        let mut txn = server.write(ct).await.expect("txn");
        set_rule(&mut txn, RULE, not_in(name));
        let group = txn.internal_search_uuid(RULE).expect("group");
        assert_eq!(group.get_ava_refer(Attribute::DynMember), None);
        txn.commit().expect("commit");
        let fault = rule_for(server, RULE_ADMIN, RULE).await.fault;
        let Some(DirectoryRuleFault::Excludes { groups, hidden }) = fault else {
            panic!("{fault:?}");
        };
        let groups: Vec<_> = groups.iter().map(|group| group.uuid).collect();
        assert_eq!(groups, Vec::from_iter(visible));
        assert_eq!(hidden, visible.is_none());
        // Who can't read the rule learns nothing about it.
        assert_eq!(
            rule_for(server, GROUP_ADMIN, RULE).await,
            DirectoryRule::default()
        );
    }

    // With a high privilege the reader can't see the group that the rule excludes.
    let mut txn = server.write(ct).await.expect("txn");
    set_rule(&mut txn, RULE, not_in("contractors"));
    add(&mut txn, UUID_IDM_PEOPLE_ADMINS, OTHER);
    txn.commit().expect("commit");
    assert_eq!(
        rule_for(server, RULE_ADMIN, RULE).await.fault,
        Some(DirectoryRuleFault::Excludes {
            groups: vec![],
            hidden: true
        })
    );

    // Nothing is wrong once the other group is corrected.
    let mut txn = server.write(ct).await.expect("txn");
    for builtin in [UUID_IDM_PEOPLE_SELF_NAME_WRITE, UUID_IDM_PEOPLE_ADMINS] {
        txn.internal_modify_uuid(
            builtin,
            &ModifyList::new_remove(Attribute::Member, PartialValue::Refer(OTHER)),
        )
        .expect("modify");
    }
    txn.commit().expect("commit");
    assert_eq!(rule_for(server, RULE_ADMIN, RULE).await.fault, None);
}
