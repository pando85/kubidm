//! Kubidm: `memberof` on a server that pulls a change.
//!
//! `memberof`, `directmemberof` and `dynmember` are not replicated: each server computes them from
//! the members of the groups. These tests compare what a server has stored with what a full
//! recompute of all live entries gives, see [`wrong_memberships`]. That includes groups that are
//! members of each other, where a single server could go wrong too.

use super::{repl_entry, repl_group, repl_initialise, repl_modify, repl_pull, repl_settle};
use crate::plugins::memberof::{correct_memberships, live_entries};
use crate::prelude::*;
use crate::server::approval::jit::jit_members_by_group;
use crate::value::TimeBoundedMember;
use kubidm_proto::internal::Filter as ProtoFilter;
use std::collections::{BTreeMap, BTreeSet};
use time::OffsetDateTime;

const SECOND: Duration = Duration::from_secs(1);

const PARENT: Uuid = uuid::uuid!("3c0b7a1e-93d4-4b7e-8a35-6f0d1c9e4a01");
/// Not a built-in group: a dynamic group in one has no members.
const TOP: Uuid = uuid::uuid!("3c0b7a1e-93d4-4b7e-8a35-6f0d1c9e4a07");
const NESTED: Uuid = uuid::uuid!("3c0b7a1e-93d4-4b7e-8a35-6f0d1c9e4a02");
const INNER: Uuid = uuid::uuid!("3c0b7a1e-93d4-4b7e-8a35-6f0d1c9e4a03");
const OTHER: Uuid = uuid::uuid!("3c0b7a1e-93d4-4b7e-8a35-6f0d1c9e4a04");
const DYNAMIC: Uuid = uuid::uuid!("3c0b7a1e-93d4-4b7e-8a35-6f0d1c9e4a05");
/// Its rule refers to the membership of [`PARENT`].
const FOLLOWER: Uuid = uuid::uuid!("3c0b7a1e-93d4-4b7e-8a35-6f0d1c9e4a06");
const MEMBER: Uuid = uuid::uuid!("3c0b7a1e-93d4-4b7e-8a35-6f0d1c9e4a11");
const TEMPORARY: Uuid = uuid::uuid!("3c0b7a1e-93d4-4b7e-8a35-6f0d1c9e4a12");
const MATCHING: Uuid = uuid::uuid!("3c0b7a1e-93d4-4b7e-8a35-6f0d1c9e4a13");

/// The entries that match the rule of [`DYNAMIC`] have this description.
const MATCHES: &str = "matches";

fn account(uuid: Uuid, name: &str) -> EntryInitNew {
    entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (Attribute::Class, EntryClass::ServiceAccount.to_value()),
        (Attribute::Name, Value::new_iname(name)),
        (Attribute::DisplayName, Value::new_utf8s(name)),
        (Attribute::Uuid, Value::Uuid(uuid))
    )
}

fn group(uuid: Uuid, name: &str, members: &[Uuid]) -> EntryInitNew {
    let mut group = repl_group(uuid, name);
    for member in members {
        group.add_ava(Attribute::Member, Value::ReferN(*member));
    }
    group
}

fn dyngroup(uuid: Uuid, name: &str, rule: ProtoFilter) -> EntryInitNew {
    let mut group = repl_group(uuid, name);
    group.add_ava(Attribute::Class, EntryClass::DynGroup.to_value());
    group.add_ava(Attribute::DynGroupFilter, Value::JsonFilt(rule));
    group
}

fn add_member(member: Uuid) -> Vec<Modify> {
    vec![Modify::Present(Attribute::Member, Value::ReferN(member))]
}

fn remove_member(member: Uuid) -> Vec<Modify> {
    vec![Modify::Removed(
        Attribute::Member,
        PartialValue::Refer(member),
    )]
}

fn add_temporary(member: Uuid, now: Duration) -> Vec<Modify> {
    let until = OffsetDateTime::UNIX_EPOCH + now + Duration::from_secs(86400);
    vec![
        Modify::Present(Attribute::Class, EntryClass::TimeBoundedGrant.to_value()),
        Modify::Present(
            Attribute::TimeBoundedMemberAttr,
            Value::TimeBoundedMember(TimeBoundedMember::new(member, None, until)),
        ),
    ]
}

fn describe(text: &str) -> Vec<Modify> {
    vec![
        Modify::Purged(Attribute::Description),
        Modify::Present(Attribute::Description, Value::new_utf8s(text)),
    ]
}

fn rename(name: &str) -> Vec<Modify> {
    vec![
        Modify::Purged(Attribute::Name),
        Modify::Present(Attribute::Name, Value::new_iname(name)),
    ]
}

async fn try_write<F>(server: &QueryServer, ct: Duration, write: F) -> bool
where
    F: FnOnce(&mut QueryServerWriteTransaction<'_>) -> Result<(), OperationError>,
{
    let mut txn = server.write(ct).await.unwrap();
    write(&mut txn).and_then(|()| txn.commit()).is_ok()
}

async fn delete(server: &QueryServer, ct: Duration, uuid: Uuid) {
    assert!(try_write(server, ct, |txn| txn.internal_delete_uuid(uuid)).await);
}

async fn revive(server: &QueryServer, ct: Duration, uuid: Uuid) {
    assert!(try_write(server, ct, |txn| txn.internal_revive_uuid(uuid)).await);
}

async fn is_live(server: &QueryServer, uuid: Uuid) -> bool {
    repl_entry(server, uuid).await.mask_recycled_ts().is_some()
}

/// Whether `server` counts `uuid` as a member of `group`, directly or not.
async fn is_in(server: &QueryServer, uuid: Uuid, group: Uuid) -> bool {
    repl_entry(server, uuid)
        .await
        .attribute_equality(Attribute::MemberOf, &PartialValue::Refer(group))
}

/// Compute the memberships of all live entries from the members of the groups alone, and compare
/// them with those that are stored. Returns the differences. This doesn't use the code of the
/// plugin. Temporary members count if their grant is valid at `now`.
pub(super) async fn wrong_memberships(server: &QueryServer, now: Duration) -> Vec<String> {
    let now = OffsetDateTime::UNIX_EPOCH + now;
    let mut txn = server.read().await.unwrap();
    let entries = txn
        .internal_search(filter!(f_pres(Attribute::Class)))
        .unwrap();
    let jit = jit_members_by_group(&mut txn, now).unwrap();

    let refers = |entry: &EntrySealedCommitted, attr: Attribute| -> BTreeSet<Uuid> {
        entry.get_ava_refer(attr).cloned().unwrap_or_default()
    };

    let mut lists: BTreeMap<Uuid, BTreeSet<Uuid>> = BTreeMap::new();
    let mut temporary: BTreeMap<Uuid, BTreeSet<Uuid>> = BTreeMap::new();
    for entry in &entries {
        if !entry.attribute_equality(Attribute::Class, &EntryClass::Group.into()) {
            continue;
        }
        let list = lists.entry(entry.get_uuid()).or_default();
        list.extend(refers(entry, Attribute::Member));
        list.extend(refers(entry, Attribute::DynMember));
        list.extend(jit.get(&entry.get_uuid()).into_iter().flatten());
        if !entry.attribute_equality(Attribute::Class, &EntryClass::DynGroup.into()) {
            temporary.insert(
                entry.get_uuid(),
                entry
                    .get_ava_set(Attribute::TimeBoundedMemberAttr)
                    .and_then(|values| values.as_time_bounded_member_set())
                    .into_iter()
                    .flat_map(|grants| grants.values())
                    .filter(|grant| grant.is_valid_at(now))
                    .map(|grant| grant.uuid)
                    .collect(),
            );
        }
    }

    // All that `uuid` is in, following the groups upwards.
    let climb = |lists: &BTreeMap<Uuid, BTreeSet<Uuid>>, uuid: Uuid| -> BTreeSet<Uuid> {
        let mut found = BTreeSet::new();
        let mut next = vec![uuid];
        while let Some(member) = next.pop() {
            for (group, members) in lists {
                if members.contains(&member) && found.insert(*group) {
                    next.push(*group);
                }
            }
        }
        found
    };

    // A temporary member of a high privilege group doesn't count, so only permanent members make a
    // group high privilege.
    let effective: Vec<(Uuid, BTreeSet<Uuid>)> = temporary
        .into_iter()
        .filter(|(group, _)| {
            *group != UUID_IDM_HIGH_PRIVILEGE
                && !climb(&lists, *group).contains(&UUID_IDM_HIGH_PRIVILEGE)
        })
        .collect();
    for (group, members) in effective {
        lists.entry(group).or_default().extend(members);
    }

    let mut wrong = Vec::new();
    for entry in &entries {
        let uuid = entry.get_uuid();
        let direct: BTreeSet<Uuid> = lists
            .iter()
            .filter(|(_, members)| members.contains(&uuid))
            .map(|(group, _)| *group)
            .collect();
        for (attr, expected) in [
            (Attribute::MemberOf, climb(&lists, uuid)),
            (Attribute::DirectMemberOf, direct),
        ] {
            let stored = refers(entry, attr.clone());
            let id = entry.get_display_id();
            for group in stored.difference(&expected) {
                wrong.push(format!("{id} still has {attr} {group}"));
            }
            for group in expected.difference(&stored) {
                wrong.push(format!("{id} misses {attr} {group}"));
            }
        }
        // The dynamic groups of these tests.
        for (group, matches) in [
            (
                DYNAMIC,
                entry.attribute_equality(Attribute::Description, &PartialValue::new_utf8s(MATCHES)),
            ),
            (FOLLOWER, climb(&lists, uuid).contains(&PARENT)),
        ] {
            if let Some(members) = lists.get(&group) {
                if members.contains(&uuid) != (matches && uuid != group) {
                    wrong.push(format!(
                        "{} and the rule of {group}",
                        entry.get_display_id()
                    ));
                }
            }
        }
    }
    // One in the recycle bin would be a member again if it is revived.
    let live: BTreeSet<Uuid> = entries.iter().map(|entry| entry.get_uuid()).collect();
    for group in &entries {
        for member in refers(group, Attribute::DynMember).difference(&live) {
            wrong.push(format!(
                "{} lists {member}, which is not live",
                group.get_display_id()
            ));
        }
    }
    wrong
}

async fn assert_memberships(servers: &[&QueryServer], now: Duration) {
    for (i, server) in servers.iter().enumerate() {
        let wrong = wrong_memberships(server, now).await;
        assert!(wrong.is_empty(), "server {i}: {wrong:#?}");
    }
}

/// [`MEMBER`] is in [`INNER`], which is in [`NESTED`], which is in [`PARENT`], which is in
/// [`TOP`]. [`TEMPORARY`] is a temporary member of [`INNER`], and [`MATCHING`] is in
/// [`DYNAMIC`], which is in [`NESTED`]. All servers have this. Returns the time to go on from.
async fn setup(servers: &[&QueryServer]) -> Duration {
    let ct = duration_from_epoch_now();
    let (first, others) = servers.split_first().unwrap();
    for other in others {
        let mut from = first.read().await.unwrap();
        let mut to = other.write(ct).await.unwrap();
        repl_initialise(&mut from, &mut to)
            .and_then(|()| to.commit())
            .unwrap();
    }

    let mut matching = account(MATCHING, "matching");
    matching.add_ava(Attribute::Description, Value::new_utf8s(MATCHES));
    assert!(
        try_write(first, ct + SECOND, |txn| {
            txn.internal_create(vec![
                account(MEMBER, "member"),
                account(TEMPORARY, "temporary"),
                matching,
                group(INNER, "inner", &[MEMBER]),
                dyngroup(
                    DYNAMIC,
                    "dynamic",
                    ProtoFilter::Eq(Attribute::Description.to_string(), MATCHES.to_string()),
                ),
                group(NESTED, "nested", &[INNER, DYNAMIC]),
                group(PARENT, "parent", &[NESTED]),
                group(OTHER, "other", &[]),
            ])?;
            txn.internal_create(vec![dyngroup(
                FOLLOWER,
                "follower",
                ProtoFilter::Eq(Attribute::MemberOf.to_string(), PARENT.to_string()),
            )])?;
            txn.internal_modify_uuid(INNER, &ModifyList::new_list(add_temporary(TEMPORARY, ct)))?;
            txn.internal_create(vec![group(TOP, "top", &[PARENT])])
        })
        .await
    );
    repl_settle(servers, ct + SECOND * 2).await;
    for server in servers {
        for uuid in [MEMBER, MATCHING] {
            assert!(is_in(server, uuid, TOP).await);
        }
    }
    assert_memberships(servers, ct).await;
    ct + SECOND * 3
}

/// The ones that are only in [`TOP`] through [`NESTED`] have left it everywhere.
async fn assert_left(servers: &[&QueryServer], ct: Duration) {
    assert_memberships(servers, ct).await;
    for server in servers {
        for uuid in [NESTED, INNER, DYNAMIC, MEMBER, TEMPORARY, MATCHING] {
            // An entry in the recycle bin may keep the memberof it had. It grants nothing.
            if !is_live(server, uuid).await {
                continue;
            }
            for group in [PARENT, FOLLOWER, TOP] {
                assert!(
                    !is_in(server, uuid, group).await,
                    "{uuid} is still in {group}"
                );
            }
        }
    }
}

/// The same in a high privilege group, where temporary members don't count. The dynamic group is
/// not in it, because it would have no members.
#[qs_pair_test]
async fn test_repl_memberof_high_privilege(a: &QueryServer, b: &QueryServer) {
    let mut ct = setup(&[a, b]).await;
    repl_modify(a, ct, NESTED, remove_member(DYNAMIC)).await;
    repl_modify(a, ct, UUID_IDM_PEOPLE_ADMINS, add_member(TOP)).await;
    repl_settle(&[a, b], ct + SECOND).await;
    for in_parent in [true, false, true] {
        assert_memberships(&[a, b], ct).await;
        for server in [a, b] {
            for (who, group, expected) in [
                (MEMBER, UUID_IDM_PEOPLE_ADMINS, in_parent),
                (MEMBER, UUID_IDM_HIGH_PRIVILEGE, in_parent),
                (TEMPORARY, UUID_IDM_HIGH_PRIVILEGE, false),
                // The grant counts while its group isn't high privilege.
                (TEMPORARY, INNER, !in_parent),
                (MATCHING, DYNAMIC, true),
            ] {
                assert_eq!(is_in(server, who, group).await, expected, "{who} {group}");
            }
        }
        ct += SECOND * 2;
        let change = if in_parent {
            remove_member(NESTED)
        } else {
            add_member(NESTED)
        };
        repl_modify(a, ct, PARENT, change).await;
        repl_modify(b, ct, NESTED, describe("changed")).await;
        repl_settle(&[a, b], ct + SECOND).await;
    }
}

/// A group is taken out of its parent and also changed, before the other servers pull.
#[qs_pair_test]
async fn test_repl_memberof_nested_removed_and_changed(a: &QueryServer, b: &QueryServer) {
    let c = &crate::testkit::setup_test(Default::default()).await;
    let ct = setup(&[a, b, c]).await;
    repl_modify(a, ct, PARENT, remove_member(NESTED)).await;
    repl_modify(a, ct + SECOND, NESTED, describe("changed")).await;
    // C only gets it through B.
    assert!(repl_pull(a, b, ct + SECOND * 2).await);
    assert!(repl_pull(b, c, ct + SECOND * 2).await);
    assert_left(&[a, b, c], ct + SECOND * 2).await;
    repl_settle(&[a, b, c], ct + SECOND * 3).await;
    assert_left(&[a, b, c], ct + SECOND * 3).await;
}

/// The same if the removal and the change are from two servers.
#[qs_pair_test]
async fn test_repl_memberof_nested_changed_elsewhere(a: &QueryServer, b: &QueryServer) {
    let c = &crate::testkit::setup_test(Default::default()).await;
    let ct = setup(&[a, b, c]).await;
    repl_modify(a, ct, PARENT, remove_member(NESTED)).await;
    repl_modify(b, ct + SECOND, NESTED, describe("changed")).await;
    repl_modify(b, ct + SECOND, INNER, describe("changed")).await;
    assert!(repl_pull(b, a, ct + SECOND * 2).await);
    assert!(repl_pull(a, c, ct + SECOND * 2).await);
    assert_left(&[a, c], ct + SECOND * 2).await;
    repl_settle(&[a, b, c], ct + SECOND * 3).await;
    assert_left(&[a, b, c], ct + SECOND * 3).await;
}

/// The changed group is a dynamic one.
#[qs_pair_test]
async fn test_repl_memberof_dynamic_removed_and_changed(a: &QueryServer, b: &QueryServer) {
    let ct = setup(&[a, b]).await;
    repl_modify(a, ct, NESTED, remove_member(DYNAMIC)).await;
    repl_modify(a, ct + SECOND, DYNAMIC, describe("changed")).await;
    repl_settle(&[a, b], ct + SECOND * 2).await;
    assert_memberships(&[a, b], ct + SECOND * 2).await;
    for server in [a, b] {
        assert!(is_in(server, MATCHING, DYNAMIC).await);
        assert!(!is_in(server, MATCHING, TOP).await);
    }
}

/// The parent is deleted, and the group in it is changed.
#[qs_pair_test]
async fn test_repl_memberof_parent_deleted_and_revived(a: &QueryServer, b: &QueryServer) {
    let ct = setup(&[a, b]).await;
    // The rule of this group names the parent, which then can't be deleted.
    delete(a, ct, FOLLOWER).await;
    delete(a, ct + SECOND, PARENT).await;
    repl_modify(a, ct + SECOND * 2, NESTED, describe("changed")).await;
    repl_settle(&[a, b], ct + SECOND * 3).await;
    assert_left(&[a, b], ct + SECOND * 3).await;

    revive(a, ct + SECOND * 4, PARENT).await;
    repl_modify(a, ct + SECOND * 5, NESTED, describe("again")).await;
    repl_settle(&[a, b], ct + SECOND * 6).await;
    assert_memberships(&[a, b], ct + SECOND * 6).await;
}

/// The group itself is deleted, and comes back without its parent.
#[qs_pair_test]
async fn test_repl_memberof_nested_deleted_and_revived(a: &QueryServer, b: &QueryServer) {
    let ct = setup(&[a, b]).await;
    delete(a, ct, NESTED).await;
    repl_settle(&[a, b], ct + SECOND).await;
    assert_left(&[a, b], ct + SECOND).await;

    revive(a, ct + SECOND * 2, NESTED).await;
    repl_modify(a, ct + SECOND * 3, PARENT, remove_member(NESTED)).await;
    repl_settle(&[a, b], ct + SECOND * 4).await;
    assert_left(&[a, b], ct + SECOND * 4).await;

    // Deleted and revived before the other server pulls.
    repl_modify(a, ct + SECOND * 5, PARENT, add_member(NESTED)).await;
    repl_settle(&[a, b], ct + SECOND * 6).await;
    for server in [a, b] {
        assert!(is_in(server, MEMBER, TOP).await);
    }
    delete(a, ct + SECOND * 7, NESTED).await;
    revive(a, ct + SECOND * 8, NESTED).await;
    repl_modify(a, ct + SECOND * 9, PARENT, remove_member(NESTED)).await;
    repl_settle(&[a, b], ct + SECOND * 10).await;
    assert_left(&[a, b], ct + SECOND * 10).await;
}

/// Two groups get the same name on two servers, so both go to the recycle bin. The members of
/// `conflicts` lose what its parents grant, on the server that finds the conflict too.
async fn name_conflict(servers: &[&QueryServer], conflicts: Uuid, ct: Duration) {
    let [a, b, ..] = servers else {
        panic!("this needs two servers");
    };
    repl_modify(a, ct, conflicts, rename("same")).await;
    repl_modify(b, ct + SECOND, OTHER, rename("same")).await;
    assert!(repl_pull(b, a, ct + SECOND * 2).await);
    assert!(!is_live(a, conflicts).await);
    assert_memberships(&[*a], ct + SECOND * 2).await;
    repl_settle(servers, ct + SECOND * 3).await;
    for server in servers {
        assert!(!is_live(server, conflicts).await);
    }
    assert_memberships(servers, ct + SECOND * 3).await;
}

#[qs_pair_test]
async fn test_repl_memberof_nested_name_conflict(a: &QueryServer, b: &QueryServer) {
    let c = &crate::testkit::setup_test(Default::default()).await;
    let servers = [a, b, c];
    let ct = setup(&servers).await;
    name_conflict(&servers, NESTED, ct).await;
    assert_left(&servers, ct + SECOND * 3).await;

    // It comes back with its members, but not into its parent.
    revive(a, ct + SECOND * 4, NESTED).await;
    repl_settle(&servers, ct + SECOND * 5).await;
    assert_left(&servers, ct + SECOND * 5).await;
}

/// The conflicting group is the one with a direct and a temporary member.
#[qs_pair_test]
async fn test_repl_memberof_inner_name_conflict(a: &QueryServer, b: &QueryServer) {
    let ct = setup(&[a, b]).await;
    name_conflict(&[a, b], INNER, ct).await;
    for server in [a, b] {
        for uuid in [MEMBER, TEMPORARY] {
            assert!(!is_in(server, uuid, TOP).await);
        }
        assert!(is_in(server, MATCHING, TOP).await);
    }
}

#[qs_pair_test]
async fn test_repl_memberof_dynamic_name_conflict(a: &QueryServer, b: &QueryServer) {
    let ct = setup(&[a, b]).await;
    name_conflict(&[a, b], DYNAMIC, ct).await;
    for server in [a, b] {
        assert!(is_in(server, MEMBER, TOP).await);
        assert!(!is_in(server, MATCHING, TOP).await);
    }
}

/// Two accounts get the same name on two servers. One of them is in a dynamic group.
#[qs_pair_test]
async fn test_repl_memberof_dynamic_member_name_conflict(a: &QueryServer, b: &QueryServer) {
    let ct = setup(&[a, b]).await;
    repl_modify(a, ct, MEMBER, rename("same")).await;
    repl_modify(b, ct, MATCHING, rename("same")).await;
    // The first server that sees the conflict puts both in the recycle bin.
    assert!(repl_pull(b, a, ct + SECOND).await);
    assert!(!is_live(a, MATCHING).await);
    assert_memberships(&[a], ct + SECOND).await;
    repl_settle(&[a, b], ct + SECOND * 2).await;
    assert_memberships(&[a, b], ct + SECOND * 2).await;

    // It comes back, but doesn't match the rule any more when the first server sees that.
    revive(b, ct + SECOND * 3, MATCHING).await;
    repl_modify(b, ct + SECOND * 4, MATCHING, describe("no match")).await;
    repl_settle(&[a, b], ct + SECOND * 5).await;
    assert_memberships(&[a, b], ct + SECOND * 5).await;
    for server in [a, b] {
        assert!(is_live(server, MATCHING).await);
        assert!(!is_in(server, MATCHING, DYNAMIC).await);
        assert!(!is_in(server, MATCHING, TOP).await);
    }
}

/// Two servers create a group with the same uuid, and each puts it into a group of its own.
#[qs_pair_test]
async fn test_repl_memberof_uuid_conflict(a: &QueryServer, b: &QueryServer) {
    let ct = setup(&[a, b]).await;
    let uuid = Uuid::new_v4();
    let holder = Uuid::new_v4();
    let create = |name: &'static str, member: Uuid| group(uuid, name, &[member]);
    assert!(
        try_write(a, ct, |txn| {
            txn.internal_create(vec![create("first", TEMPORARY)])?;
            txn.internal_modify_uuid(NESTED, &ModifyList::new_list(add_member(uuid)))
        })
        .await
    );
    assert!(
        try_write(b, ct + SECOND, |txn| {
            txn.internal_create(vec![
                account(holder, "holder"),
                group(uuid, "second", &[holder, MATCHING]),
            ])?;
            txn.internal_modify_uuid(PARENT, &ModifyList::new_list(add_member(uuid)))
        })
        .await
    );
    assert!(is_in(b, holder, TOP).await);
    assert!(repl_pull(a, b, ct + SECOND * 2).await);
    assert_memberships(&[b], ct + SECOND * 2).await;
    assert!(!is_in(b, holder, TOP).await);
    repl_settle(&[a, b], ct + SECOND * 3).await;
    assert_memberships(&[a, b], ct + SECOND * 3).await;
}

/// The member of the group that wins keeps its membership, on the server that created that group too.
#[qs_pair_test]
async fn test_repl_memberof_uuid_conflict_winner(a: &QueryServer, b: &QueryServer) {
    let ct = setup(&[a, b]).await;
    let uuid = Uuid::new_v4();
    // The older one wins.
    for (server, ct, member) in [(a, ct, MATCHING), (b, ct + SECOND, TEMPORARY)] {
        assert!(
            try_write(server, ct, |txn| {
                txn.internal_create(vec![group(uuid, "twice", &[member])])
            })
            .await
        );
    }
    repl_settle(&[a, b], ct + SECOND * 2).await;
    assert_memberships(&[a, b], ct + SECOND * 2).await;
    for server in [a, b] {
        assert!(is_in(server, MATCHING, uuid).await);
        assert!(!is_in(server, TEMPORARY, uuid).await);
    }
}

/// Two groups are members of each other, and one of them leaves the group that grants access.
#[qs_pair_test]
async fn test_memberof_loop_leaves_parent(a: &QueryServer, b: &QueryServer) {
    let ct = setup(&[a, b]).await;
    repl_modify(a, ct, OTHER, add_member(NESTED)).await;
    repl_modify(a, ct + SECOND, NESTED, add_member(OTHER)).await;
    assert!(is_in(a, OTHER, TOP).await);
    repl_settle(&[a, b], ct + SECOND * 2).await;
    assert_memberships(&[a, b], ct + SECOND * 2).await;

    repl_modify(a, ct + SECOND * 3, PARENT, remove_member(NESTED)).await;
    assert_left(&[a], ct + SECOND * 3).await;
    assert!(is_in(a, NESTED, NESTED).await);
    repl_settle(&[a, b], ct + SECOND * 4).await;
    assert_left(&[a, b], ct + SECOND * 4).await;

    // The loop ends.
    repl_modify(b, ct + SECOND * 5, OTHER, remove_member(NESTED)).await;
    assert_memberships(&[b], ct + SECOND * 5).await;
    assert!(!is_in(b, NESTED, NESTED).await);
    repl_settle(&[a, b], ct + SECOND * 6).await;
    assert_memberships(&[a, b], ct + SECOND * 6).await;
}

/// The parent is deleted, or its own access is taken away.
#[qs_pair_test]
async fn test_memberof_loop_parent_changes(a: &QueryServer, b: &QueryServer) {
    let ct = setup(&[a, b]).await;
    delete(a, ct, FOLLOWER).await;
    repl_modify(a, ct, OTHER, add_member(NESTED)).await;
    repl_modify(a, ct + SECOND, NESTED, add_member(OTHER)).await;
    repl_modify(a, ct + SECOND * 2, TOP, remove_member(PARENT)).await;
    assert_memberships(&[a], ct + SECOND * 2).await;
    assert!(!is_in(a, MEMBER, TOP).await);
    // The grant still counts: nothing here is high privilege.
    assert!(is_in(a, TEMPORARY, INNER).await);
    delete(a, ct + SECOND * 3, PARENT).await;
    assert_left(&[a], ct + SECOND * 3).await;
    repl_settle(&[a, b], ct + SECOND * 4).await;
    assert_left(&[a, b], ct + SECOND * 4).await;
}

/// The migration from upstream returns and logs everyone who gains access: also more than a few, who
/// are in a group that is in a dynamic group, and in a dynamic group that follows another group.
#[tokio::test]
async fn test_correct_memberships_names_everyone() {
    let a = &crate::testkit::setup_test(Default::default()).await;
    let ct = setup(&[a]).await;
    let new_uuid = |i: u128| Uuid::from_u128(PARENT.as_u128() + 0x1000 + i);
    let joiners: BTreeSet<Uuid> = (0..60).map(new_uuid).collect();
    let (crew, sailor) = (new_uuid(100), new_uuid(101));

    let mut txn = a.write(ct).await.unwrap();
    let matching = |mut entry: EntryInitNew| {
        entry.add_ava(Attribute::Description, Value::new_utf8s(MATCHES));
        entry
    };
    let mut create: Vec<_> = joiners
        .iter()
        .enumerate()
        .map(|(i, uuid)| matching(account(*uuid, &format!("joiner{i}"))))
        .collect();
    create.push(account(sailor, "sailor"));
    create.push(matching(group(crew, "crew", &[sailor])));
    txn.internal_create(create).unwrap();

    // Take out what an upstream server can miss.
    let mut affected = joiners.clone();
    affected.extend([crew, sailor]);
    let mut damaged = affected.clone();
    damaged.extend([DYNAMIC, FOLLOWER]);
    let filt = filter!(f_or(
        damaged
            .iter()
            .map(|uuid| f_eq(Attribute::Uuid, PartialValue::Uuid(*uuid)))
            .collect()
    ));
    let mut work_set = txn.internal_search_writeable(&filt).unwrap();
    for (_, entry) in work_set.iter_mut() {
        let uuid = entry.get_uuid().unwrap();
        if affected.contains(&uuid) {
            entry.purge_ava(Attribute::MemberOf);
            entry.purge_ava(Attribute::DirectMemberOf);
        } else {
            for affected in &affected {
                entry.remove_ava(Attribute::DynMember, &PartialValue::Refer(*affected));
            }
        }
    }
    txn.internal_apply_writable(work_set).unwrap();

    let before = live_entries(&mut txn).unwrap();
    let changes = correct_memberships(&mut txn, &before).unwrap();
    let gained: BTreeSet<Uuid> = changes
        .iter()
        .filter(|change| {
            change.lost.is_empty()
                && change.gained.contains(&TOP)
                && change.gained.contains(&FOLLOWER)
        })
        .map(|change| change.uuid)
        .collect();
    assert_eq!(gained, affected);
    assert_eq!(changes.len(), affected.len());

    let before = live_entries(&mut txn).unwrap();
    assert_eq!(correct_memberships(&mut txn, &before), Ok(vec![]));
    txn.commit().unwrap();
    assert_memberships(&[a], ct).await;
}

/// A fixed pseudo random sequence, so that a failure can be reproduced.
struct Rng(u32);

impl Rng {
    fn next(&mut self, bound: usize) -> usize {
        self.0 = self.0.wrapping_mul(1664525).wrapping_add(1013904223);
        (self.0 >> 16) as usize % bound
    }

    fn pick(&mut self, uuids: &[Uuid]) -> Uuid {
        uuids[self.next(uuids.len())]
    }
}

/// Random changes and pulls on three servers. After each step, the server that changed has what a
/// full recompute gives. Without `loops`, a group only gets members that are after it in the list, so
/// that no group is in itself.
async fn random_changes(servers: &[&QueryServer], seed: u32, steps: usize, loops: bool) {
    let mut rng = Rng(seed);
    let mut ct = setup(servers).await;
    let groups = [PARENT, OTHER, NESTED, INNER, DYNAMIC];
    let accounts = [MEMBER, TEMPORARY, MATCHING];
    let names = ["parent", "other", "nested", "inner", "dynamic"];
    let mut log = Vec::new();
    let mut created: Vec<Uuid> = Vec::new();

    for _ in 0..steps {
        ct += Duration::from_millis(100);
        let on = rng.next(servers.len());
        let server = servers[on];
        let index = rng.next(groups.len());
        let changed = groups[index];
        // A dynamic group gets no static members.
        let holder = rng.next(groups.len() - 1);
        let mut candidates = groups[if loops { 0 } else { holder + 1 }..].to_vec();
        candidates.extend(created.iter().rev().take(2));
        candidates.extend(accounts);
        let member = rng.pick(&candidates);
        let holder = groups[holder];

        let modify = |uuid: Uuid, modify: Vec<Modify>| {
            try_write(server, ct, move |txn| {
                txn.internal_modify_uuid(uuid, &ModifyList::new_list(modify))
            })
        };
        // A refused change, for example of a group in the recycle bin, changes nothing.
        let (step, done) = match rng.next(18) {
            0..=1 => (
                format!("add {member} to {holder}"),
                modify(holder, add_member(member)).await,
            ),
            2..=4 => (
                format!("remove {member} from {holder}"),
                modify(holder, remove_member(member)).await,
            ),
            5..=6 => (
                format!("change {changed}"),
                modify(changed, describe(&ct.as_nanos().to_string())).await,
            ),
            7 => {
                let account = rng.pick(&accounts);
                let text = ["", MATCHES][rng.next(2)];
                let text = if text.is_empty() { "no match" } else { text };
                (
                    format!("describe {account} {text}"),
                    modify(account, describe(text)).await,
                )
            }
            8 => {
                // Accounts can be in a name conflict too.
                let changed = if rng.next(3) == 0 {
                    rng.pick(&accounts)
                } else {
                    changed
                };
                let name = if rng.next(2) == 0 {
                    "same"
                } else {
                    names[index]
                };
                (
                    format!("rename {changed} {name}"),
                    modify(changed, rename(name)).await,
                )
            }
            9 => (
                format!("temporary {member} in {holder}"),
                modify(holder, add_temporary(member, ct)).await,
            ),
            10 => (
                format!("delete {changed}"),
                try_write(server, ct, |txn| txn.internal_delete_uuid(changed)).await,
            ),
            11 => {
                let mut bin = None;
                for uuid in groups.into_iter().chain(accounts) {
                    if !is_live(server, uuid).await {
                        bin = Some(uuid);
                        break;
                    }
                }
                match bin {
                    Some(uuid) => (
                        format!("revive {uuid}"),
                        try_write(server, ct, |txn| txn.internal_revive_uuid(uuid)).await,
                    ),
                    None => continue,
                }
            }
            12..=13 => {
                // Often the uuid of a group that another server has created.
                if created.is_empty() || rng.next(3) == 0 {
                    created.push(Uuid::from_u128(
                        PARENT.as_u128() + 0x1000 + created.len() as u128,
                    ));
                }
                let uuid = created[created.len() - 1];
                let name = format!("created_{on}_{}", created.len());
                let member = rng.pick(&accounts);
                (
                    format!("create {uuid} with {member}"),
                    try_write(server, ct, |txn| {
                        txn.internal_create(vec![group(uuid, &name, &[member])])
                    })
                    .await,
                )
            }
            _ => {
                let from = (on + 1 + rng.next(servers.len() - 1)) % servers.len();
                (
                    format!("pull from {from}"),
                    repl_pull(servers[from], server, ct).await,
                )
            }
        };
        log.push(format!("{on}: {step}: {done}"));
        let wrong = wrong_memberships(server, ct).await;
        assert!(
            wrong.is_empty(),
            "seed {seed}: {log:#?}\nserver {on}: {wrong:#?}"
        );
    }

    ct += SECOND;
    repl_settle(servers, ct).await;
    for (i, server) in servers.iter().enumerate() {
        let wrong = wrong_memberships(server, ct).await;
        assert!(
            wrong.is_empty(),
            "seed {seed}: {log:#?}\nserver {i}, settled: {wrong:#?}"
        );
    }
}

#[tokio::test]
async fn test_repl_memberof_random_changes() {
    for seed in 0..4 {
        let a = crate::testkit::setup_test(Default::default()).await;
        let b = crate::testkit::setup_test(Default::default()).await;
        let c = crate::testkit::setup_test(Default::default()).await;
        random_changes(&[&a, &b, &c], seed, 60, seed % 2 == 1).await;
    }
}
