//! Kubidm: a merge can give an entry that the schema refuses, for example if one server gave a group
//! its first temporary member, and another one made it a POSIX group. Both change the class, and only
//! the later change counts. See "Changes That Don't Fit Together" in `replication_design_and_notes.md`.

use super::{
    assert_repl_entry_equal, repl_entry, repl_initialise, repl_modify, repl_pull, repl_settle,
};
use crate::entry::merge_repair::OLDER_VERSION;
use crate::prelude::*;
use crate::server::builtin_missing::tests::restore;
use crate::value::TimeBoundedMember;
use crate::valueset::ValueSetUtf8;
use std::sync::Arc;
use time::OffsetDateTime;

const SECOND: Duration = Duration::from_secs(1);
const WEEK: Duration = Duration::from_secs(RECYCLEBIN_MAX_AGE + 1);
const GROUP: Uuid = uuid::uuid!("7d3f8f4e-52a4-4f0b-9f0e-5a3c1d2b6e01");
const MEMBER: Uuid = uuid::uuid!("7d3f8f4e-52a4-4f0b-9f0e-5a3c1d2b6e02");
const PARENT: Uuid = uuid::uuid!("7d3f8f4e-52a4-4f0b-9f0e-5a3c1d2b6e03");

const RULE: Uuid = uuid::uuid!("7d3f8f4e-52a4-4f0b-9f0e-5a3c1d2b6e04");

fn has_class(entry: &EntrySealedCommitted, class: EntryClass) -> bool {
    entry.attribute_equality(Attribute::Class, &class.into())
}

async fn is_live(server: &QueryServer, uuid: Uuid) -> bool {
    repl_entry(server, uuid).await.mask_recycled_ts().is_some()
}

fn add_class(class: EntryClass) -> Modify {
    Modify::Present(Attribute::Class, class.to_value())
}

fn remove_class(class: EntryClass) -> Modify {
    Modify::Removed(Attribute::Class, class.into())
}

fn grant(now: Duration) -> Vec<Modify> {
    let until = OffsetDateTime::UNIX_EPOCH + now + Duration::from_secs(86400);
    vec![
        add_class(EntryClass::TimeBoundedGrant),
        Modify::Present(
            Attribute::TimeBoundedMemberAttr,
            Value::TimeBoundedMember(TimeBoundedMember::new(MEMBER, None, until)),
        ),
    ]
}

fn end_grants() -> Vec<Modify> {
    vec![Modify::Purged(Attribute::TimeBoundedMemberAttr)]
}

fn grants_off() -> Vec<Modify> {
    vec![
        Modify::Purged(Attribute::TimeBoundedMemberAttr),
        remove_class(EntryClass::TimeBoundedGrant),
    ]
}

fn posix() -> Vec<Modify> {
    vec![add_class(EntryClass::PosixGroup)]
}

/// This doesn't add the class. A change that does is a wish to switch it on, and the later one wins.
fn change_gid(gid: u32) -> Vec<Modify> {
    vec![
        Modify::Purged(Attribute::GidNumber),
        Modify::Present(Attribute::GidNumber, Value::Uint32(gid)),
    ]
}

fn posix_off() -> Vec<Modify> {
    vec![
        remove_class(EntryClass::PosixGroup),
        Modify::Purged(Attribute::GidNumber),
    ]
}

fn policy(expiry: u32) -> Vec<Modify> {
    vec![
        add_class(EntryClass::AccountPolicy),
        Modify::Purged(Attribute::AuthSessionExpiry),
        Modify::Present(Attribute::AuthSessionExpiry, Value::Uint32(expiry)),
    ]
}

fn change_policy(expiry: u32) -> Vec<Modify> {
    policy(expiry).split_off(1)
}

fn policy_off() -> Vec<Modify> {
    vec![
        remove_class(EntryClass::AccountPolicy),
        Modify::Purged(Attribute::AuthSessionExpiry),
    ]
}

async fn delete(server: &QueryServer, ct: Duration, uuid: Uuid) {
    let mut txn = server.write(ct).await.unwrap();
    txn.internal_delete_uuid(uuid).unwrap();
    txn.commit().unwrap();
}

async fn revive(server: &QueryServer, ct: Duration, uuid: Uuid) {
    let mut txn = server.write(ct).await.unwrap();
    txn.internal_revive_uuid(uuid).unwrap();
    txn.commit().unwrap();
}

/// A pull of a server that runs a version without the repair.
async fn older_pull(from: &QueryServer, to: &QueryServer, ct: Duration) -> bool {
    OLDER_VERSION.set(true);
    let changed = repl_pull(from, to, ct).await;
    OLDER_VERSION.set(false);
    changed
}

/// All servers have [`GROUP`] with [`MEMBER`], and it is in [`PARENT`].
async fn setup(servers: &[&QueryServer]) -> Duration {
    let ct = duration_from_epoch_now();
    let (first, others) = servers.split_first().unwrap();
    for to in others {
        let mut from = first.read().await.unwrap();
        let mut to = to.write(ct).await.unwrap();
        repl_initialise(&mut from, &mut to)
            .and_then(|()| to.commit())
            .unwrap();
    }
    let group = |uuid: Uuid, name: &str, member: Uuid| {
        entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname(name)),
            (Attribute::Uuid, Value::Uuid(uuid)),
            (Attribute::Member, Value::ReferN(member))
        )
    };
    let mut txn = first.write(ct + SECOND).await.unwrap();
    txn.internal_create(vec![
        entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("member")),
            (Attribute::Uuid, Value::Uuid(MEMBER)),
            (Attribute::DisplayName, Value::new_utf8s("member"))
        ),
        group(GROUP, "group", MEMBER),
        group(PARENT, "parent", GROUP),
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
            (Attribute::Class, EntryClass::AccessControlModify.to_value()),
            (Attribute::Name, Value::new_iname("rule")),
            (Attribute::Uuid, Value::Uuid(RULE)),
            (Attribute::AcpReceiverGroup, Value::ReferN(UUID_IDM_ADMINS)),
            (
                Attribute::AcpTargetScope,
                Value::new_json_filter_s("{\"eq\":[\"name\",\"a\"]}").unwrap()
            )
        ),
    ])
    .unwrap();
    txn.commit().unwrap();
    repl_settle(servers, ct + SECOND * 2).await;
    ct + SECOND * 10
}

/// All servers have the same, and it is what the schema accepts. Nothing is left to pull.
async fn settled(servers: &[&QueryServer], ct: Duration, uuid: Uuid) -> Arc<EntrySealedCommitted> {
    repl_settle(servers, ct).await;
    for other in &servers[1..] {
        assert_repl_entry_equal(&[servers[0], *other], uuid).await;
    }
    for server in servers {
        let wrong = server.verify().await;
        assert!(wrong.is_empty(), "{wrong:?}");
        let mut txn = server.write(ct + SECOND).await.unwrap();
        assert_eq!(txn.kubidm_report_local_conflicts(), Ok(vec![]));
    }
    repl_entry(servers[0], uuid).await
}

/// Two servers make a change each, in both orders, and then replicate in both orders. The check gets
/// what both servers have in the end, and whether `one` was later.
async fn both_orders(
    prepare: Vec<Modify>,
    one: Vec<Modify>,
    other: Vec<Modify>,
    uuid: Uuid,
    check: impl Fn(&EntrySealedCommitted, bool),
) {
    for one_is_later in [false, true] {
        for one_pulls_first in [false, true] {
            let a = &crate::testkit::setup_test(Default::default()).await;
            let b = &crate::testkit::setup_test(Default::default()).await;
            let ct = setup(&[a, b]).await;
            if !prepare.is_empty() {
                repl_modify(a, ct, uuid, prepare.clone()).await;
                repl_settle(&[a, b], ct + SECOND).await;
            }
            let later = ct + SECOND * if one_is_later { 4 } else { 2 };
            repl_modify(a, later, uuid, one.clone()).await;
            repl_modify(b, ct + SECOND * 3, uuid, other.clone()).await;
            let servers = if one_pulls_first { [a, b] } else { [b, a] };
            println!("one is later: {one_is_later}, one pulls first: {one_pulls_first}");
            check(
                settled(&servers, ct + SECOND * 5, uuid).await.as_ref(),
                one_is_later,
            );
        }
    }
}

#[tokio::test]
async fn test_repl_schema_conflict_keeps_both_classes() {
    let now = duration_from_epoch_now();
    both_orders(vec![], grant(now), posix(), GROUP, |entry, _| {
        assert!(entry.mask_recycled_ts().is_some());
        assert!(has_class(entry, EntryClass::PosixGroup));
        assert!(entry.attribute_pres(Attribute::GidNumber));
        assert!(has_class(entry, EntryClass::TimeBoundedGrant));
        assert!(entry.attribute_pres(Attribute::TimeBoundedMemberAttr));
    })
    .await;
    both_orders(vec![], policy(900), posix(), GROUP, |entry, _| {
        assert!(entry.mask_recycled_ts().is_some());
        assert!(has_class(entry, EntryClass::PosixGroup));
        assert!(entry.attribute_pres(Attribute::AuthSessionExpiry));
    })
    .await;
}

/// One server switched something off, and the other one changed it without knowing.
#[tokio::test]
async fn test_repl_schema_conflict_switched_off() {
    let now = duration_from_epoch_now();
    both_orders(
        posix(),
        posix_off(),
        change_gid(70000),
        GROUP,
        |entry, _| {
            assert!(entry.mask_recycled_ts().is_some());
            assert!(!entry.attribute_pres(Attribute::GidNumber));
            assert!(!has_class(entry, EntryClass::PosixGroup));
        },
    )
    .await;
    both_orders(
        grant(now),
        grants_off(),
        grant(now + SECOND).split_off(1),
        GROUP,
        |entry, _| {
            assert!(entry.mask_recycled_ts().is_some());
            assert!(!entry.attribute_pres(Attribute::TimeBoundedMemberAttr));
        },
    )
    .await;
    // The class is changed on both sides.
    let mut both = grant(now + SECOND).split_off(1);
    both.extend(policy(900));
    both_orders(
        grant(now),
        grants_off(),
        both,
        GROUP,
        |entry, off_is_later| {
            assert!(entry.mask_recycled_ts().is_some());
            // If it is not, the later change has the class and the grant, and nothing is broken.
            assert_eq!(
                entry.attribute_pres(Attribute::TimeBoundedMemberAttr),
                !off_is_later
            );
            assert!(entry.attribute_pres(Attribute::AuthSessionExpiry));
        },
    )
    .await;
}

/// A policy restricts people, so in doubt it stays.
#[tokio::test]
async fn test_repl_schema_conflict_keeps_policy() {
    both_orders(
        policy(900),
        policy_off(),
        change_policy(600),
        GROUP,
        |entry, _| {
            assert!(entry.mask_recycled_ts().is_some());
            assert_eq!(
                has_class(entry, EntryClass::AccountPolicy),
                entry.attribute_pres(Attribute::AuthSessionExpiry)
            );
        },
    )
    .await;
}

/// A built-in group never goes to the recycle bin because of a merge.
#[tokio::test]
async fn test_repl_schema_conflict_builtin() {
    let now = duration_from_epoch_now();
    both_orders(
        vec![],
        grant(now),
        posix(),
        UUID_IDM_HIGH_PRIVILEGE,
        |entry, _| {
            assert!(entry.mask_recycled_ts().is_some());
            assert!(entry.attribute_pres(Attribute::GidNumber));
            assert!(entry.attribute_pres(Attribute::TimeBoundedMemberAttr));
        },
    )
    .await;
}

/// The product switches a class on in one request, and adds the attribute in the next one.
#[tokio::test]
async fn test_repl_schema_conflict_class_before_attribute() {
    for grant_pulls_first in [false, true] {
        let a = &crate::testkit::setup_test(Default::default()).await;
        let b = &crate::testkit::setup_test(Default::default()).await;
        let ct = setup(&[a, b]).await;
        let mut class = grant(ct);
        let member = class.split_off(1);
        repl_modify(a, ct, GROUP, class).await;
        repl_modify(a, ct + SECOND, GROUP, member).await;
        repl_modify(b, ct + SECOND * 2, GROUP, posix()).await;
        let servers = if grant_pulls_first { [a, b] } else { [b, a] };
        let entry = settled(&servers, ct + SECOND * 3, GROUP).await;
        assert!(entry.mask_recycled_ts().is_some());
        assert!(entry.attribute_pres(Attribute::GidNumber));
        assert!(entry.attribute_pres(Attribute::TimeBoundedMemberAttr));
    }
}

/// Rights that were taken out of an access rule stay away, if the other server changed one of them.
#[tokio::test]
async fn test_repl_schema_conflict_access_rule() {
    for uuid in [UUID_IDM_ACP_GROUP_MANAGE_V1, RULE] {
        let add = |attr: Attribute| {
            vec![Modify::Present(
                Attribute::AcpModifyPresentAttr,
                Value::new_iutf8n(attr.as_str()),
            )]
        };
        let modify_attrs = [
            Attribute::AcpModifyPresentAttr,
            Attribute::AcpModifyRemovedAttr,
            Attribute::AcpModifyClass,
            Attribute::AcpModifyPresentClass,
            Attribute::AcpModifyRemoveClass,
        ];
        let mut no_modify: Vec<Modify> = modify_attrs.iter().cloned().map(Modify::Purged).collect();
        no_modify.push(remove_class(EntryClass::AccessControlModify));
        both_orders(
            add(Attribute::Description),
            no_modify,
            add(Attribute::LegalName),
            uuid,
            |entry, _| {
                assert!(entry.mask_recycled_ts().is_some());
                assert!(!has_class(entry, EntryClass::AccessControlModify));
                for attr in &modify_attrs {
                    assert!(!entry.attribute_pres(attr.clone()));
                }
            },
        )
        .await;
    }
}

async fn create(server: &QueryServer, ct: Duration, entries: Vec<EntryInitNew>) {
    let mut txn = server.write(ct).await.unwrap();
    txn.internal_create(entries).unwrap();
    txn.commit().unwrap();
}

/// People, service accounts and groups. Of each kind there is one without a group, one in a normal
/// group, and one in a group with high privilege. The last one is a group with an account policy.
async fn create_kinds(server: &QueryServer, ct: Duration) -> Vec<(Uuid, EntryClass)> {
    let mut kinds = Vec::new();
    for (i, class) in [
        EntryClass::Person,
        EntryClass::ServiceAccount,
        EntryClass::Group,
    ]
    .into_iter()
    .enumerate()
    {
        for (j, parent) in [None, Some(PARENT), Some(UUID_IDM_ADMINS)]
            .into_iter()
            .enumerate()
        {
            let uuid = Uuid::new_v4();
            let name = format!("kind_{i}_{j}");
            let mut entry = entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, class.to_value()),
                (Attribute::Name, Value::new_iname(&name)),
                (Attribute::Uuid, Value::Uuid(uuid))
            );
            let posix = if matches!(class, EntryClass::Group) {
                EntryClass::PosixGroup
            } else {
                entry.add_ava(Attribute::Class, EntryClass::Account.to_value());
                entry.add_ava(Attribute::DisplayName, Value::new_utf8s(&name));
                EntryClass::PosixAccount
            };
            create(server, ct, vec![entry]).await;
            if let Some(parent) = parent {
                let member = Modify::Present(Attribute::Member, Value::ReferN(uuid));
                repl_modify(server, ct, parent, vec![member]).await;
            }
            kinds.push((uuid, posix));
        }
    }
    let (with_policy, _) = kinds[7];
    repl_modify(server, ct, with_policy, policy(900)).await;
    kinds
}

/// If an entry is deleted on one server, and changed later on another one that didn't know, it stays
/// deleted: for each kind, in each order in which three servers can pull, with an older server, and
/// also if the clock of the server that changed it is far ahead.
#[tokio::test]
async fn test_repl_schema_conflict_deletion_wins() {
    let far = REPL_MAX_CID_ADVANCE + SECOND * 60;
    for (older, ahead) in [
        (false, Duration::ZERO),
        (true, Duration::ZERO),
        (false, far),
    ] {
        for order in [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ] {
            println!("older: {older}, ahead: {ahead:?}, order: {order:?}");
            let a = &crate::testkit::setup_test(Default::default()).await;
            let b = &crate::testkit::setup_test(Default::default()).await;
            let c = &crate::testkit::setup_test(Default::default()).await;
            let servers = [a, b, c];
            let mut ct = setup(&servers).await;
            let kinds = create_kinds(a, ct).await;
            repl_settle(&servers, ct + SECOND).await;

            ct += SECOND * 2;
            for (uuid, posix) in &kinds {
                delete(a, ct, *uuid).await;
                let ct_b = ct + ahead + SECOND;
                repl_modify(b, ct_b, *uuid, vec![add_class(*posix)]).await;
            }
            ct += SECOND * 2;
            let ahead_of = |i: usize| if i == 1 { ahead } else { Duration::ZERO };
            for round in 0.. {
                let mut changed = false;
                for to in order {
                    for from in order {
                        // C is the one that can be older.
                        let pull_ct = ct + ahead_of(to);
                        changed |= to != from
                            && if older && to == 2 {
                                older_pull(servers[from], servers[to], pull_ct).await
                            } else {
                                repl_pull(servers[from], servers[to], pull_ct).await
                            };
                    }
                }
                if !changed {
                    break;
                }
                assert!(round < 6, "doesn't settle");
            }
            for (i, (uuid, _)) in kinds.iter().enumerate() {
                for (j, server) in servers.iter().enumerate() {
                    assert!(!is_live(server, *uuid).await, "kind {i} on server {j}");
                }
                assert_repl_entry_equal(&[a, b], *uuid).await;
                assert_repl_entry_equal(&[a, c], *uuid).await;
            }
            for server in servers {
                let wrong = server.verify().await;
                assert!(wrong.is_empty(), "{wrong:?}");
            }

            // They can be revived with their memberships, and that stays.
            let ct = ct + ahead + SECOND;
            for (uuid, _) in &kinds {
                revive(a, ct, *uuid).await;
                repl_modify(
                    a,
                    ct + SECOND,
                    *uuid,
                    vec![Modify::Present(
                        Attribute::Description,
                        Value::new_utf8s("revived"),
                    )],
                )
                .await;
            }
            for (uuid, _) in &kinds {
                let entry = settled(&servers, ct + SECOND * 2, *uuid).await;
                assert!(entry.mask_recycled_ts().is_some());
            }
        }
    }
}

/// A revive counts more than a deletion that it knew, also if the class changes again later, and
/// a server that only knows the deletion pulls that.
#[qs_pair_test]
async fn test_repl_schema_conflict_revived_and_changed(a: &QueryServer, b: &QueryServer) {
    let c = &crate::testkit::setup_test(Default::default()).await;
    let ct = setup(&[a, b, c]).await;
    // Without a membership, the deletion leaves no value behind.
    for uuid in [GROUP, PARENT] {
        delete(a, ct, uuid).await;
        assert!(repl_pull(a, b, ct).await);
        revive(a, ct + SECOND, uuid).await;
        assert!(repl_pull(a, c, ct + SECOND).await);
        repl_modify(c, ct + SECOND * 2, uuid, posix()).await;
        assert!(repl_pull(c, b, ct + SECOND * 3).await);
        assert!(is_live(b, uuid).await);
        let entry = settled(&[a, b, c], ct + SECOND * 4, uuid).await;
        assert!(entry.mask_recycled_ts().is_some());
        assert!(has_class(&entry, EntryClass::PosixGroup));
    }
}

/// A merge repairs the group, and finds in the same step that another one has the same gid number. All
/// servers must see that as a conflict, not as something that only an older server did.
#[tokio::test]
async fn test_repl_schema_conflict_repaired_not_unique() {
    for posix_is_later in [false, true] {
        for a_first in [false, true] {
            let a = &crate::testkit::setup_test(Default::default()).await;
            let b = &crate::testkit::setup_test(Default::default()).await;
            let c = &crate::testkit::setup_test(Default::default()).await;
            let ct = setup(&[a, b, c]).await;
            let mut gid = posix();
            gid.extend(change_gid(70001));
            repl_modify(a, ct, PARENT, gid.clone()).await;
            repl_modify(a, ct + SECOND * 2, GROUP, grant(ct)).await;
            let later = ct + SECOND * if posix_is_later { 3 } else { 1 };
            repl_modify(b, later, GROUP, gid).await;
            let servers = if a_first { [a, b, c] } else { [c, b, a] };
            repl_settle(&servers, ct + SECOND * 4).await;
            for server in servers {
                assert!(!is_live(server, GROUP).await && !is_live(server, PARENT).await);
                assert_repl_entry_equal(&[a, server], GROUP).await;
            }
        }
    }
}

/// Two servers delete the group, and a third one changes its class later without knowing. The one
/// that deleted it last pulls that first, and only the other deletion has left a membership behind.
#[qs_pair_test]
async fn test_repl_schema_conflict_deleted_twice(a: &QueryServer, b: &QueryServer) {
    let c = &crate::testkit::setup_test(Default::default()).await;
    let ct = setup(&[a, b, c]).await;
    let out = Modify::Removed(Attribute::Member, PartialValue::Refer(GROUP));
    delete(a, ct, GROUP).await;
    repl_modify(c, ct + SECOND, PARENT, vec![out]).await;
    delete(c, ct + SECOND * 2, GROUP).await;
    repl_modify(b, ct + SECOND * 3, GROUP, posix()).await;

    assert!(repl_pull(b, c, ct + SECOND * 4).await);
    assert!(!is_live(c, GROUP).await);
    assert!(repl_pull(a, c, ct + SECOND * 5).await);
    assert!(repl_pull(a, b, ct + SECOND * 5).await);
    let entry = settled(&[a, b, c], ct + SECOND * 6, GROUP).await;
    assert!(entry.mask_recycled_ts().is_none());
}

/// Whether nobody but the full administrators can change this group, if it is live.
async fn is_protected(server: &QueryServer, uuid: Uuid) -> bool {
    repl_entry(server, uuid).await.attribute_equality(
        Attribute::MemberOf,
        &PartialValue::Refer(UUID_IDM_HIGH_PRIVILEGE),
    )
}

/// A privileged group is never live without its protection, on any of these servers.
async fn assert_protected(servers: &[&QueryServer], uuid: Uuid) {
    for (i, server) in servers.iter().enumerate() {
        assert!(
            !is_live(server, uuid).await || is_protected(server, uuid).await,
            "{uuid} on {i}"
        );
    }
}

/// As [`setup`], and [`GROUP`] is privileged.
async fn setup_privileged(servers: &[&QueryServer]) -> Duration {
    let ct = setup(servers).await;
    let add = Modify::Present(Attribute::Member, Value::ReferN(GROUP));
    repl_modify(servers[0], ct, UUID_IDM_HIGH_PRIVILEGE, vec![add]).await;
    repl_settle(servers, ct + SECOND).await;
    ct + SECOND * 10
}

const PRIVILEGED: [Uuid; 3] = [UUID_IDM_HIGH_PRIVILEGE, UUID_IDM_PEOPLE_ADMINS, GROUP];

/// A conflict also counts for a built-in group. The one that protects others is then restored.
#[tokio::test]
async fn test_repl_schema_conflict_unique_privileged() {
    for uuid in PRIVILEGED {
        for a_first in [false, true] {
            let a = &crate::testkit::setup_test(Default::default()).await;
            let b = &crate::testkit::setup_test(Default::default()).await;
            let c = &crate::testkit::setup_test(Default::default()).await;
            let servers = if a_first { [a, b, c] } else { [c, b, a] };
            let ct = setup_privileged(&[a, b, c]).await;
            let mut gid = posix();
            gid.extend(change_gid(70001));
            repl_modify(a, ct, uuid, gid.clone()).await;
            repl_modify(b, ct, PARENT, gid).await;
            assert!(repl_pull(b, a, ct + SECOND).await);
            assert!(!is_live(a, uuid).await);
            repl_modify(b, ct + SECOND * 2, uuid, policy(900)).await;
            for (from, to) in [(0, 1), (1, 2), (2, 0), (1, 0), (2, 1), (0, 2)] {
                repl_pull(servers[from], servers[to], ct + SECOND * 3).await;
                assert_protected(&servers, uuid).await;
            }
            // Not `settled`: access rules keep their reference to a built-in group in the bin.
            repl_settle(&servers, ct + SECOND * 4).await;
            for server in servers {
                assert!(!is_live(server, uuid).await);
                assert_repl_entry_equal(&[a, server], uuid).await;
            }

            if uuid == UUID_IDM_HIGH_PRIVILEGE {
                let restored = restore(b, ct + SECOND * 5, uuid).await;
                assert_eq!(restored, Ok(true));
                settled(&servers, ct + SECOND * 6, uuid).await;
                for server in servers {
                    for member in [uuid, UUID_IDM_ADMINS, UUID_SYSTEM_ADMINS] {
                        assert!(
                            is_live(server, member).await && is_protected(server, member).await
                        );
                    }
                }
            }
        }
    }
}

/// An older server takes the group out of all groups. The others get that before or after they
/// repaired it.
#[tokio::test]
async fn test_repl_schema_conflict_older_and_privileged() {
    // From and to. The last server is the older one.
    let orders: [&[(usize, usize)]; 6] = [
        &[(0, 2), (2, 0), (0, 1)],
        &[(0, 2), (2, 1), (1, 0)],
        &[(2, 1), (0, 1), (0, 2), (2, 1), (1, 0)],
        &[(2, 1), (0, 1), (1, 0), (0, 2), (2, 0), (0, 1)],
        &[(2, 1), (0, 1), (0, 2), (1, 2), (2, 1), (2, 0)],
        &[(2, 0), (0, 1), (0, 2), (2, 1)],
    ];
    for uuid in PRIVILEGED {
        for older_is_later in [false, true] {
            for order in orders {
                println!("{uuid}, older is later: {older_is_later}, {order:?}");
                let a = &crate::testkit::setup_test(Default::default()).await;
                let b = &crate::testkit::setup_test(Default::default()).await;
                let older = &crate::testkit::setup_test(Default::default()).await;
                let servers = [a, b, older];
                let ct = setup_privileged(&servers).await;
                repl_modify(a, ct + SECOND, uuid, grant(ct)).await;
                let later = ct + SECOND * if older_is_later { 2 } else { 0 };
                repl_modify(older, later, uuid, posix()).await;
                let mut now = ct + SECOND * 3;
                for (from, to) in order.iter().chain(&[
                    (0, 1),
                    (1, 0),
                    (1, 2),
                    (2, 0),
                    (2, 1),
                    (0, 2),
                    (0, 1),
                    (1, 0),
                    (1, 2),
                ]) {
                    now += SECOND;
                    if *to == 2 {
                        older_pull(servers[*from], older, now).await;
                    } else {
                        repl_pull(servers[*from], servers[*to], now).await;
                        assert_protected(&[servers[*to]], uuid).await;
                    }
                }
                for server in servers {
                    assert!(is_live(server, uuid).await && is_protected(server, uuid).await);
                }
            }
        }
    }
}

/// The older servers are upgraded after they moved the group to their recycle bins. A change of
/// another server then makes one of them repair it.
#[tokio::test]
async fn test_repl_schema_conflict_upgraded_and_privileged() {
    for uuid in PRIVILEGED {
        let a = &crate::testkit::setup_test(Default::default()).await;
        let b = &crate::testkit::setup_test(Default::default()).await;
        let c = &crate::testkit::setup_test(Default::default()).await;
        let servers = [a, b, c];
        let ct = setup_privileged(&servers).await;
        repl_modify(a, ct, uuid, grant(ct)).await;
        repl_modify(b, ct + SECOND, uuid, posix()).await;
        older_pull(a, b, ct + SECOND * 2).await;
        older_pull(b, a, ct + SECOND * 2).await;
        assert!(!is_live(a, uuid).await && !is_live(b, uuid).await);
        let text = Modify::Set(Attribute::Description, ValueSetUtf8::new("new".to_string()));
        repl_modify(c, ct + SECOND * 3, uuid, vec![text]).await;
        for (from, to) in [(c, b), (b, a), (a, c), (c, b), (b, a), (a, c)] {
            repl_pull(from, to, ct + SECOND * 4).await;
            assert_protected(&servers, uuid).await;
        }
        assert!(is_live(b, uuid).await);
        settled(&servers, ct + SECOND * 5, uuid).await;
        assert_protected(&servers, uuid).await;
    }
}

/// The older server takes the group out. Before the new one gets that, someone makes the change there
/// that the older one had, so the new one has nothing to repair.
#[tokio::test]
async fn test_repl_schema_conflict_privileged_and_repeated() {
    for uuid in PRIVILEGED {
        for older_pulls_again in [false, true] {
            let a = &crate::testkit::setup_test(Default::default()).await;
            let older = &crate::testkit::setup_test(Default::default()).await;
            let ct = setup_privileged(&[a, older]).await;
            repl_modify(older, ct, uuid, posix()).await;
            repl_modify(a, ct + SECOND, uuid, policy(900)).await;
            older_pull(a, older, ct + SECOND * 2).await;
            assert!(!is_live(older, uuid).await);
            repl_modify(a, ct + SECOND * 3, uuid, posix()).await;
            if older_pulls_again {
                older_pull(a, older, ct + SECOND * 4).await;
            }
            for round in 5..8 {
                repl_pull(older, a, ct + SECOND * round).await;
                assert!(is_live(a, uuid).await && is_protected(a, uuid).await);
                older_pull(a, older, ct + SECOND * round).await;
            }
            assert!(is_live(older, uuid).await && is_protected(older, uuid).await);
        }
    }
}

/// A group is only privileged through another one, and that one goes to the bin after a conflict.
#[tokio::test]
async fn test_repl_schema_conflict_privileged_through_other() {
    for a_first in [false, true] {
        let a = &crate::testkit::setup_test(Default::default()).await;
        let b = &crate::testkit::setup_test(Default::default()).await;
        let ct = setup(&[a, b]).await;
        let add = Modify::Present(Attribute::Member, Value::ReferN(PARENT));
        repl_modify(a, ct, UUID_IDM_HIGH_PRIVILEGE, vec![add]).await;
        repl_settle(&[a, b], ct + SECOND).await;
        assert!(is_protected(b, GROUP).await);
        let mut gid = posix();
        gid.extend(change_gid(70001));
        repl_modify(a, ct + SECOND * 10, PARENT, gid.clone()).await;
        repl_modify(b, ct + SECOND * 10, UUID_IDM_UNIX_AUTHENTICATION_READ, gid).await;
        let servers = if a_first { [a, b] } else { [b, a] };
        repl_settle(&servers, ct + SECOND * 11).await;
        for server in servers {
            assert!(!is_live(server, PARENT).await);
            assert!(is_live(server, GROUP).await && is_protected(server, GROUP).await);
        }
    }
}

/// A conflict moves the group to the bin. A revive on any server restores the protection, but only if
/// the group had it.
#[tokio::test]
async fn test_repl_schema_conflict_revived_is_protected() {
    for (uuid, privileged) in [
        (UUID_IDM_PEOPLE_ADMINS, true),
        (GROUP, true),
        (GROUP, false),
    ] {
        for on_a in [false, true] {
            let a = &crate::testkit::setup_test(Default::default()).await;
            let b = &crate::testkit::setup_test(Default::default()).await;
            let ct = if privileged {
                setup_privileged(&[a, b]).await
            } else {
                setup(&[a, b]).await
            };
            let mut gid = posix();
            gid.extend(change_gid(70001));
            repl_modify(a, ct, uuid, gid.clone()).await;
            repl_modify(b, ct, PARENT, gid).await;
            repl_settle(&[a, b], ct + SECOND * 2).await;
            assert!(!is_live(a, uuid).await && !is_live(b, uuid).await);
            revive(if on_a { a } else { b }, ct + SECOND * 10, uuid).await;
            repl_settle(&[a, b], ct + SECOND * 11).await;
            for server in [a, b] {
                assert!(is_live(server, uuid).await);
                assert_eq!(is_protected(server, uuid).await, privileged);
            }
        }
    }
}

/// Only older servers were there when a shipped group lost its protection. The first check after the
/// upgrade restores that. If someone then takes the group out on purpose, it stays out.
#[qs_test]
async fn test_repl_schema_conflict_shipped_after_upgrade(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let out = Modify::Removed(
        Attribute::Member,
        PartialValue::Refer(UUID_IDM_PEOPLE_ADMINS),
    );
    OLDER_VERSION.set(true);
    repl_modify(server, ct, UUID_IDM_HIGH_PRIVILEGE, vec![out.clone()]).await;
    OLDER_VERSION.set(false);
    assert!(!is_protected(server, UUID_IDM_PEOPLE_ADMINS).await);
    let restored = restore(server, ct + SECOND, UUID_IDM_HIGH_PRIVILEGE).await;
    assert_eq!(restored, Ok(true));
    assert!(is_protected(server, UUID_IDM_PEOPLE_ADMINS).await);

    repl_modify(server, ct + SECOND * 2, UUID_IDM_HIGH_PRIVILEGE, vec![out]).await;
    let restored = restore(server, ct + SECOND * 3, UUID_IDM_HIGH_PRIVILEGE).await;
    assert_eq!(restored, Ok(false));
}

/// Someone revives the group on an older server, and that takes it out of all groups again before the
/// new server pulls.
#[tokio::test]
async fn test_repl_schema_conflict_revived_on_older() {
    let a = &crate::testkit::setup_test(Default::default()).await;
    let older = &crate::testkit::setup_test(Default::default()).await;
    let ct = setup_privileged(&[a, older]).await;
    delete(a, ct, GROUP).await;
    older_pull(a, older, ct + SECOND).await;
    let out = Modify::Removed(Attribute::Member, PartialValue::Refer(GROUP));
    OLDER_VERSION.set(true);
    revive(older, ct + SECOND * 2, GROUP).await;
    repl_modify(older, ct + SECOND * 3, UUID_IDM_HIGH_PRIVILEGE, vec![out]).await;
    OLDER_VERSION.set(false);
    repl_pull(older, a, ct + SECOND * 4).await;
    assert!(is_live(a, GROUP).await && is_protected(a, GROUP).await);
}

/// Two servers change `idm_high_privilege` at the same time, and only the later list counts. Nobody
/// took a group out, so both stay in.
#[tokio::test]
async fn test_repl_schema_conflict_two_added() {
    for a_first in [false, true] {
        let a = &crate::testkit::setup_test(Default::default()).await;
        let b = &crate::testkit::setup_test(Default::default()).await;
        let ct = setup(&[a, b]).await;
        // Otherwise it is protected through the other one.
        let out = Modify::Removed(Attribute::Member, PartialValue::Refer(GROUP));
        repl_modify(a, ct, PARENT, vec![out]).await;
        repl_settle(&[a, b], ct + SECOND).await;
        let ct = ct + SECOND * 10;
        for (server, group, at) in [(a, GROUP, ct), (b, PARENT, ct + SECOND)] {
            let add = Modify::Present(Attribute::Member, Value::ReferN(group));
            repl_modify(server, at, UUID_IDM_HIGH_PRIVILEGE, vec![add]).await;
        }
        let servers = if a_first { [a, b] } else { [b, a] };
        // One pull is enough on that server.
        repl_pull(servers[1], servers[0], ct + SECOND * 2).await;
        assert!(is_protected(servers[0], GROUP).await && is_protected(servers[0], PARENT).await);
        settled(&servers, ct + SECOND * 3, GROUP).await;
        for server in servers {
            assert!(is_protected(server, GROUP).await && is_protected(server, PARENT).await);
        }
    }
}

fn put_in(group: Uuid) -> Vec<Modify> {
    vec![Modify::Present(Attribute::Member, Value::ReferN(group))]
}

fn take_out(group: Uuid) -> Vec<Modify> {
    vec![Modify::Removed(
        Attribute::Member,
        PartialValue::Refer(group),
    )]
}

/// Someone moves a group from one privileged group to another. Nobody wanted it to lose the
/// protection, so it stays if another server changes the list of the new one at the same time.
#[tokio::test]
async fn test_repl_schema_conflict_privileged_and_moved() {
    for (uuid, from, to) in [
        (GROUP, UUID_IDM_PEOPLE_ADMINS, UUID_IDM_HIGH_PRIVILEGE),
        (UUID_IDM_ADMIN, UUID_IDM_PEOPLE_ADMINS, UUID_IDM_ADMINS),
    ] {
        for a_first in [false, true] {
            let a = &crate::testkit::setup_test(Default::default()).await;
            let b = &crate::testkit::setup_test(Default::default()).await;
            let ct = setup(&[a, b]).await;
            repl_modify(a, ct, PARENT, take_out(GROUP)).await;
            repl_modify(a, ct, from, put_in(uuid)).await;
            repl_settle(&[a, b], ct + SECOND).await;
            let ct = ct + SECOND * 10;
            repl_modify(a, ct, to, put_in(uuid)).await;
            repl_modify(a, ct + SECOND, from, take_out(uuid)).await;
            // The later list doesn't have it.
            if uuid == UUID_IDM_ADMIN {
                OLDER_VERSION.set(true);
                repl_modify(b, ct + SECOND * 2, to, take_out(uuid)).await;
                OLDER_VERSION.set(false);
            } else {
                repl_modify(b, ct + SECOND * 2, to, put_in(PARENT)).await;
            }
            let servers = if a_first { [a, b] } else { [b, a] };
            settled(&servers, ct + SECOND * 3, uuid).await;
            for server in servers {
                let entry = repl_entry(server, uuid).await;
                assert!(
                    entry.attribute_equality(Attribute::DirectMemberOf, &PartialValue::Refer(to)),
                    "{uuid} {a_first}"
                );
            }
        }
    }
}

/// Someone took the group out of `idm_high_privilege` long ago, and later its parent became
/// privileged. The removal from back then doesn't count for that.
#[tokio::test]
async fn test_repl_schema_conflict_privileged_again_through_parent() {
    let a = &crate::testkit::setup_test(Default::default()).await;
    let older = &crate::testkit::setup_test(Default::default()).await;
    let ct = setup_privileged(&[a, older]).await;
    repl_modify(a, ct, UUID_IDM_HIGH_PRIVILEGE, take_out(GROUP)).await;
    assert!(!is_protected(a, GROUP).await);
    repl_modify(a, ct + SECOND, UUID_IDM_HIGH_PRIVILEGE, put_in(PARENT)).await;
    older_pull(a, older, ct + SECOND * 2).await;
    assert!(is_protected(a, GROUP).await && is_protected(older, GROUP).await);
    // As an older server does if a merge breaks the schema.
    OLDER_VERSION.set(true);
    repl_modify(older, ct + SECOND * 3, PARENT, take_out(GROUP)).await;
    OLDER_VERSION.set(false);
    assert!(repl_pull(older, a, ct + SECOND * 4).await);
    assert!(is_protected(a, GROUP).await);

    // It still leaves if someone wants that.
    repl_modify(a, ct + SECOND * 5, UUID_IDM_HIGH_PRIVILEGE, take_out(GROUP)).await;
    older_pull(a, older, ct + SECOND * 6).await;
    repl_pull(older, a, ct + SECOND * 7).await;
    assert!(is_live(a, GROUP).await && !is_protected(a, GROUP).await);
}

/// A removal on purpose after a repair stays, on whichever server it is made.
#[tokio::test]
async fn test_repl_schema_conflict_privilege_removed_later() {
    for on in 0..3 {
        let a = &crate::testkit::setup_test(Default::default()).await;
        let b = &crate::testkit::setup_test(Default::default()).await;
        let c = &crate::testkit::setup_test(Default::default()).await;
        let servers = [a, b, c];
        let ct = setup_privileged(&servers).await;
        repl_modify(a, ct, GROUP, grant(ct)).await;
        repl_modify(b, ct + SECOND, GROUP, posix()).await;
        settled(&servers, ct + SECOND * 2, GROUP).await;
        assert_protected(&servers, GROUP).await;
        let out = Modify::Removed(Attribute::Member, PartialValue::Refer(GROUP));
        repl_modify(
            servers[on],
            ct + SECOND * 10,
            UUID_IDM_HIGH_PRIVILEGE,
            vec![out],
        )
        .await;
        settled(&servers, ct + SECOND * 11, GROUP).await;
        for server in servers {
            assert!(is_live(server, GROUP).await && !is_protected(server, GROUP).await);
        }
    }
}

/// Someone takes the group out of `idm_high_privilege` on purpose. A repair doesn't undo that.
#[tokio::test]
async fn test_repl_schema_conflict_privilege_removed() {
    for a_first in [false, true] {
        for on_a in [false, true] {
            let a = &crate::testkit::setup_test(Default::default()).await;
            let b = &crate::testkit::setup_test(Default::default()).await;
            let ct = setup_privileged(&[a, b]).await;
            repl_modify(a, ct, GROUP, grant(ct)).await;
            repl_modify(b, ct + SECOND, GROUP, posix()).await;
            let out = Modify::Removed(Attribute::Member, PartialValue::Refer(GROUP));
            let on = if on_a { a } else { b };
            repl_modify(on, ct + SECOND * 2, UUID_IDM_HIGH_PRIVILEGE, vec![out]).await;
            let servers = if a_first { [a, b] } else { [b, a] };
            settled(&servers, ct + SECOND * 3, GROUP).await;
            for server in servers {
                assert!(is_live(server, GROUP).await);
                assert!(!is_protected(server, GROUP).await);
            }
        }
    }
}

/// `admin` and `idm_admin` stay live and keep their rights, in every order, also with an older server.
#[tokio::test]
async fn test_repl_schema_conflict_keeps_admins() {
    for (uuid, group) in [
        (UUID_ADMIN, UUID_SYSTEM_ADMINS),
        (UUID_IDM_ADMIN, UUID_IDM_ADMINS),
    ] {
        for with_older in [false, true] {
            for older_is_later in [false, true] {
                for order in [[(0, 1), (1, 0)], [(1, 0), (0, 1)]] {
                    println!("{uuid}, {with_older}, {older_is_later}, {order:?}");
                    let a = &crate::testkit::setup_test(Default::default()).await;
                    let b = &crate::testkit::setup_test(Default::default()).await;
                    let servers = [a, b];
                    let ct = setup(&servers).await;
                    let account = vec![
                        add_class(EntryClass::PosixAccount),
                        Modify::Present(Attribute::GidNumber, Value::Uint32(70002)),
                    ];
                    let other = vec![
                        remove_class(EntryClass::ServiceAccount),
                        add_class(EntryClass::Person),
                    ];
                    repl_modify(a, ct + SECOND, uuid, other).await;
                    let later = ct + SECOND * if older_is_later { 2 } else { 0 };
                    repl_modify(b, later, uuid, account).await;
                    for round in 0..3 {
                        for (from, to) in order {
                            let now = ct + SECOND * (3 + round);
                            if with_older && to == 1 {
                                older_pull(servers[from], servers[to], now).await;
                            } else {
                                repl_pull(servers[from], servers[to], now).await;
                            }
                        }
                    }
                    for server in servers {
                        let entry = repl_entry(server, uuid).await;
                        assert!(entry.mask_recycled_ts().is_some());
                        assert!(entry.attribute_equality(
                            Attribute::DirectMemberOf,
                            &PartialValue::Refer(group)
                        ));
                    }
                }
            }
        }
    }
}

/// During a rolling upgrade, the older server makes one of the changes and pulls first. It moves the
/// group to its recycle bin and sends that along. The new server brings it back on both. If the
/// older one made the earlier change, it has lost the class of that, so that change is lost.
#[tokio::test]
async fn test_repl_schema_conflict_rolling_upgrade() {
    for grant_on_older in [false, true] {
        for older_is_later in [false, true] {
            let new = &crate::testkit::setup_test(Default::default()).await;
            let older = &crate::testkit::setup_test(Default::default()).await;
            let ct = setup(&[new, older]).await;
            let (one, other) = if grant_on_older {
                (posix(), grant(ct))
            } else {
                (grant(ct), posix())
            };
            let later = ct + SECOND * if older_is_later { 2 } else { 0 };
            repl_modify(new, ct + SECOND, GROUP, one).await;
            repl_modify(older, later, GROUP, other).await;
            assert!(older_pull(new, older, ct + SECOND * 3).await);
            assert!(!is_live(older, GROUP).await);
            for _ in 0..3 {
                repl_pull(older, new, ct + SECOND * 4).await;
                assert!(is_live(new, GROUP).await);
                older_pull(new, older, ct + SECOND * 5).await;
            }
            let entry = settled(&[new, older], ct + SECOND * 6, GROUP).await;
            assert!(entry.mask_recycled_ts().is_some());
            let has_posix = entry.attribute_pres(Attribute::GidNumber);
            let has_grant = entry.attribute_pres(Attribute::TimeBoundedMemberAttr);
            assert_eq!(has_posix, older_is_later || grant_on_older);
            assert_eq!(has_grant, older_is_later || !grant_on_older);
        }
    }
}

/// An entry that is in the recycle bin since before the upgrade can be revived, without what its
/// classes don't allow.
#[qs_pair_test]
async fn test_repl_schema_conflict_revive_after_upgrade(a: &QueryServer, b: &QueryServer) {
    let ct = setup(&[a, b]).await;
    repl_modify(a, ct, GROUP, policy(900)).await;
    repl_modify(a, ct, GROUP, grant(ct)).await;
    repl_modify(b, ct + SECOND, GROUP, posix()).await;
    for _ in 0..2 {
        older_pull(a, b, ct + SECOND * 2).await;
        older_pull(b, a, ct + SECOND * 2).await;
    }
    assert!(!is_live(a, GROUP).await && !is_live(b, GROUP).await);

    revive(a, ct + SECOND * 3, GROUP).await;
    let entry = settled(&[a, b], ct + SECOND * 4, GROUP).await;
    assert!(entry.mask_recycled_ts().is_some());
    assert!(has_class(&entry, EntryClass::PosixGroup));
    assert!(entry.attribute_pres(Attribute::AuthSessionExpiry));
    assert!(!entry.attribute_pres(Attribute::TimeBoundedMemberAttr));
}

/// A clock that drifts away slowly doesn't take other servers along for more than the limit.
#[qs_pair_test]
async fn test_repl_schema_conflict_clock_drift(a: &QueryServer, b: &QueryServer) {
    let mut now = setup(&[a, b]).await;
    let minute = Duration::from_secs(60);
    let ahead = |txn: &QueryServerWriteTransaction, now: Duration| txn.get_cid().ts - now;
    for i in 1..=9 {
        now += minute;
        let description = Value::new_utf8s(&format!("{i}"));
        repl_modify(
            b,
            now + minute * i,
            GROUP,
            vec![
                Modify::Purged(Attribute::Description),
                Modify::Present(Attribute::Description, description),
            ],
        )
        .await;
        assert!(repl_pull(b, a, now).await);
        // This is not committed.
        let txn = a.write(now).await.unwrap();
        assert!(ahead(&txn, now) <= REPL_MAX_CID_ADVANCE + SECOND);
        if i <= 5 {
            // So that a repair is newer than what it repairs.
            assert!(txn.get_cid().ts >= now + minute * i);
        }
    }
    // Now B is ahead by more than the limit, and nothing is left of it after a while.
    now += minute * 5;
    assert!(ahead(&a.write(now).await.unwrap(), now) < SECOND);
}

/// A third server pulls between the grant and its end, so only that one sees an entry that the
/// schema refuses. All of them have the same changes in the end.
async fn third_server(
    a: &QueryServer,
    b: &QueryServer,
    c: &QueryServer,
    c_is_older: bool,
) -> Duration {
    let ct = setup(&[a, b, c]).await;
    repl_modify(a, ct, GROUP, grant(ct)).await;
    repl_modify(b, ct + SECOND, GROUP, posix()).await;
    if c_is_older {
        assert!(older_pull(a, c, ct + SECOND * 2).await);
        assert!(older_pull(b, c, ct + SECOND * 2).await);
        assert!(!is_live(c, GROUP).await);
    } else {
        assert!(repl_pull(a, c, ct + SECOND * 2).await);
        assert!(repl_pull(b, c, ct + SECOND * 2).await);
    }
    repl_modify(a, ct + SECOND * 3, GROUP, end_grants()).await;
    ct + SECOND * 4
}

#[qs_pair_test]
async fn test_repl_schema_conflict_same_everywhere(a: &QueryServer, b: &QueryServer) {
    let c = &crate::testkit::setup_test(Default::default()).await;
    let ct = third_server(a, b, c, false).await;
    let entry = settled(&[a, b, c], ct, GROUP).await;
    assert!(entry.mask_recycled_ts().is_some());
    assert!(!entry.attribute_pres(Attribute::TimeBoundedMemberAttr));

    // Nothing deletes it later.
    for server in [a, b, c] {
        let mut txn = server.write(ct + WEEK).await.unwrap();
        txn.purge_recycled().unwrap();
        txn.commit().unwrap();
    }
    let entry = settled(&[a, b, c], ct + WEEK + SECOND, GROUP).await;
    assert!(entry.mask_recycled_ts().is_some());
}

/// Only an older server sees the bad state. It is reported, and a revive there helps everywhere.
#[qs_pair_test]
async fn test_repl_schema_conflict_already_different(a: &QueryServer, b: &QueryServer) {
    let c = &crate::testkit::setup_test(Default::default()).await;
    let ct = third_server(a, b, c, true).await;
    for _ in 0..3 {
        repl_settle(&[a, b], ct).await;
        older_pull(a, c, ct).await;
        older_pull(b, c, ct).await;
        repl_pull(c, a, ct).await;
        repl_pull(c, b, ct).await;
    }
    assert!(is_live(a, GROUP).await && is_live(b, GROUP).await);
    assert!(!is_live(c, GROUP).await);
    for (server, reported) in [(a, vec![]), (b, vec![]), (c, vec![GROUP])] {
        let mut txn = server.write(ct + SECOND).await.unwrap();
        assert_eq!(txn.kubidm_report_local_conflicts(), Ok(reported));
    }

    revive(c, ct + SECOND * 2, GROUP).await;
    let entry = settled(&[a, b, c], ct + SECOND * 3, GROUP).await;
    assert!(entry.mask_recycled_ts().is_some());
    assert!(entry.attribute_equality(Attribute::Member, &PartialValue::Refer(MEMBER)));
}

/// An older server moves the group to its own recycle bin, and gets the repair of the others.
#[tokio::test]
async fn test_repl_schema_conflict_older_version() {
    for (one, other) in [
        (grant(Duration::ZERO), posix()),
        (posix_off(), change_gid(70000)),
    ] {
        let older = &crate::testkit::setup_test(Default::default()).await;
        let a = &crate::testkit::setup_test(Default::default()).await;
        let b = &crate::testkit::setup_test(Default::default()).await;
        let ct = setup(&[a, b, older]).await;
        repl_modify(a, ct, GROUP, posix()).await;
        repl_settle(&[a, b, older], ct + SECOND).await;
        repl_modify(a, ct + SECOND * 2, GROUP, one).await;
        repl_modify(b, ct + SECOND * 3, GROUP, other).await;
        for _ in 0..4 {
            older_pull(a, older, ct + SECOND * 4).await;
            older_pull(b, older, ct + SECOND * 4).await;
            repl_pull(older, a, ct + SECOND * 4).await;
            repl_pull(older, b, ct + SECOND * 4).await;
            repl_pull(a, b, ct + SECOND * 4).await;
            repl_pull(b, a, ct + SECOND * 4).await;
        }
        let entry = settled(&[a, b, older], ct + SECOND * 5, GROUP).await;
        assert!(entry.mask_recycled_ts().is_some());
    }
}

/// Random changes and pulls on three servers, one of which can run an older version. The servers
/// come to a rest, and those with the repair have the same.
#[tokio::test]
async fn test_repl_schema_conflict_random_changes() {
    for seed in 0..4 {
        random_changes(seed, seed % 2 == 1, Duration::ZERO).await;
        random_changes(seed, seed % 2 == 1, SECOND).await;
    }
}

/// The clock of the second server is ahead by `skew`, and that of the third one by twice as much.
async fn random_changes(seed: u32, with_older: bool, skew: Duration) {
    let a = &crate::testkit::setup_test(Default::default()).await;
    let b = &crate::testkit::setup_test(Default::default()).await;
    let c = &crate::testkit::setup_test(Default::default()).await;
    let servers = [a, b, c];
    let mut state = seed;
    let mut next = |bound: u32| {
        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
        (state >> 16) % bound
    };
    let mut now = setup(&servers).await;
    let mut log = Vec::new();
    for _ in 0..60 {
        assert_protected(&[a, b], UUID_IDM_HIGH_PRIVILEGE).await;
        now += Duration::from_millis(100);
        let on = next(3) as usize;
        let ct = now + skew * on as u32;
        let uuid = [GROUP, PARENT, UUID_IDM_HIGH_PRIVILEGE][next(3) as usize];
        let kind = next(16);
        let modify = match kind {
            0 | 1 => grant(ct),
            2 => end_grants(),
            3 => grants_off(),
            4 | 5 => posix(),
            6 => change_gid(70000 + next(5)),
            7 => posix_off(),
            8 => policy(next(1000)),
            9 => policy_off(),
            10 | 11 => {
                let mut txn = servers[on].write(ct).await.unwrap();
                let done = if kind == 10 {
                    txn.internal_delete_uuid(uuid)
                } else {
                    txn.internal_revive_uuid(uuid)
                };
                if done.is_ok() {
                    txn.commit().unwrap();
                    log.push(format!("{on}: {kind} {uuid}"));
                }
                continue;
            }
            _ => {
                let from = (on + 1 + next(2) as usize) % 3;
                log.push(format!("{on}: pull from {from}"));
                if with_older && on == 2 {
                    older_pull(servers[from], servers[on], ct).await;
                } else {
                    repl_pull(servers[from], servers[on], ct).await;
                }
                continue;
            }
        };
        let mut txn = servers[on].write(ct).await.unwrap();
        // A change of an entry in the recycle bin is refused.
        if txn
            .internal_modify_uuid(uuid, &ModifyList::new_list(modify))
            .is_ok()
        {
            txn.commit().unwrap();
            log.push(format!("{on}: {kind} {uuid}"));
        }
    }

    // The last pulls, until there is nothing left.
    now += SECOND * 3;
    let mut rounds = 0;
    loop {
        let mut changed = false;
        for (i, to) in servers.iter().enumerate() {
            let ct = now + skew * i as u32;
            for (j, from) in servers.iter().enumerate() {
                if i != j {
                    changed |= if with_older && i == 2 {
                        older_pull(from, to, ct).await
                    } else {
                        repl_pull(from, to, ct).await
                    };
                }
            }
        }
        if !changed {
            break;
        }
        rounds += 1;
        assert!(
            rounds < 8,
            "seed {seed}, skew {skew:?} doesn't settle: {log:#?}"
        );
    }
    println!("seed {seed}, {rounds} rounds: {log:#?}");
    assert_protected(&[a, b], UUID_IDM_HIGH_PRIVILEGE).await;
    for uuid in [GROUP, PARENT, UUID_IDM_HIGH_PRIVILEGE] {
        assert_repl_entry_equal(&[a, b], uuid).await;
        if !with_older {
            assert_repl_entry_equal(&[a, c], uuid).await;
        }
    }
}
