//! Kubidm: the groups that an account is in, and when it leaves them, for the account itself.
//!
//! There is no parameter for an account: the answer is always about the caller. It has the names
//! of their groups and the ends of their own memberships, and nothing else. Who else is in a
//! group, who granted a membership and why, and memberships that have not started are left out.
//!
//! # What the caller could not read before
//!
//! The names are those of the caller's own `memberof`, which `idm_acp_self_read` lets every
//! account read. If the access controls of a site don't let the caller read it, this fails too,
//! instead of being a way around them. Only the ends are new: they are stored on the groups and on
//! the approval requests, so they are read internally here. No access control profile grants them.
//!
//! # Which end
//!
//! A membership lasts as long as the last thing that gives it. So a permanent membership wins over
//! a time-bounded one, and someone who is in a group for a week, and also through another group
//! without an end, has no end. A membership through another group ends when the caller leaves that
//! group, or when that group leaves, whichever is first.
//!
//! [`MyGroup::nested`] is about the way in that this end belongs to. Someone who is in a group for
//! an hour, and for good through their team, is in it through another group: that is what stays.
//!
//! The rules are those of `plugins::memberof`: a grant on a high privilege or dynamic group gives
//! nothing, and temporary access to a high privilege group comes from an approved request. A
//! membership that is over is left out at once, even if `memberof` still has it for a second.

use crate::prelude::*;
use crate::server::access::AccessControlsTransaction;
use crate::server::approval::jit::jit_memberships;
use crate::server::directory::allows;
use crate::server::time_bounded::active_grant_end;
use std::collections::BTreeMap;
use std::sync::Arc;
use time::OffsetDateTime;

/// A group that the caller is in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MyGroup {
    /// The name, without the domain.
    pub name: String,
    /// What keeps them in it until `until` is another one of their groups. They may also be in it
    /// directly, for a shorter time.
    pub nested: bool,
    /// When they leave it. `None` if that is not planned.
    pub until: Option<OffsetDateTime>,
    /// It is built in and comes with the account, so it says nothing about this person.
    pub everyone: bool,
}

/// If the built-in `group` comes with the account of somebody who is in `groups`.
///
/// These are the two dynamic groups, and those that let people change their own names as long as they
/// have all persons in them, which is the default. Other built-in groups, such as `idm_admins`, are
/// real access, also if a site gives them to everyone.
fn is_for_everyone(
    group: &EntrySealedCommitted,
    groups: &BTreeMap<Uuid, Arc<EntrySealedCommitted>>,
    now: OffsetDateTime,
) -> bool {
    let through = |member: Uuid| {
        end_in(group, member, now) == Some(End::Never)
            && groups
                .get(&member)
                .is_some_and(|member| is_for_everyone(member, groups, now))
    };
    match group.get_uuid() {
        UUID_IDM_ALL_PERSONS | UUID_IDM_ALL_ACCOUNTS => true,
        UUID_IDM_PEOPLE_SELF_NAME_WRITE => through(UUID_IDM_ALL_PERSONS),
        // Nested in this order only, so this ends, also if a site puts them in each other.
        UUID_IDM_PEOPLE_SELF_DISPLAY_NAME_WRITE => {
            through(UUID_IDM_ALL_PERSONS) || through(UUID_IDM_PEOPLE_SELF_NAME_WRITE)
        }
        _ => false,
    }
}

/// When a membership ends. No end is later than every end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum End {
    At(OffsetDateTime),
    Never,
}

/// When the membership ends that `group` gives `member` directly. `None` if it gives none at
/// `now`. Approved requests are not on the group, so they don't count here.
fn end_in(group: &EntrySealedCommitted, member: Uuid, now: OffsetDateTime) -> Option<End> {
    let is_lasting = [Attribute::Member, Attribute::DynMember]
        .into_iter()
        .filter_map(|attr| group.get_ava_refer(attr))
        .any(|members| members.contains(&member));
    if is_lasting {
        Some(End::Never)
    } else {
        active_grant_end(group, member, now).map(End::At)
    }
}

/// See [`QueryServerReadTransaction::my_access`], as of `now`.
pub(crate) fn my_access_at<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    ident: &Identity,
    now: OffsetDateTime,
) -> Result<Vec<MyGroup>, OperationError> {
    let caller = ident.get_uuid();
    if ident.get_user_entry().is_none() || caller == UUID_ANONYMOUS {
        security_access!(%ident, "denied - only an account of its own has memberships to show");
        return Err(OperationError::AccessDenied);
    }

    let entry = qs.internal_search_uuid(caller)?;
    let may_read = qs
        .get_accesscontrols()
        .effective_permission_check(ident, None, std::slice::from_ref(&entry))?
        .into_iter()
        .any(|access| allows(&access.search, &Attribute::MemberOf));
    if !may_read {
        security_access!(%ident, "denied - may not read their own memberships");
        return Err(OperationError::AccessDenied);
    }

    let Some(memberof) = entry.get_ava_refer(Attribute::MemberOf) else {
        return Ok(Vec::with_capacity(0));
    };
    let any_of = memberof
        .iter()
        .map(|uuid| f_eq(Attribute::Uuid, PartialValue::Uuid(*uuid)))
        .collect();
    let groups: BTreeMap<Uuid, Arc<EntrySealedCommitted>> = qs
        .internal_search(filter!(f_or(any_of)))?
        .into_iter()
        .map(|group| (group.get_uuid(), group))
        .collect();

    // The groups that the caller is in directly.
    let stored = entry
        .get_ava_refer(Attribute::DirectMemberOf)
        .cloned()
        .unwrap_or_default();
    let mut direct: BTreeMap<Uuid, End> = stored
        .iter()
        .filter_map(|uuid| Some((*uuid, end_in(groups.get(uuid)?, caller, now)?)))
        .collect();
    // Reading the approved requests costs more, and most people have none.
    if stored
        .iter()
        .any(|uuid| direct.get(uuid) != Some(&End::Never))
    {
        for grant in jit_memberships(qs, now)? {
            if grant.member == caller && stored.contains(&grant.group) {
                let end = End::At(grant.until);
                let known = direct.entry(grant.group).or_insert(end);
                *known = end.max(*known);
            }
        }
    }

    // From these to the groups that they are in, and so on. A group is looked at again when a
    // longer way to it is found, so this ends, also if groups are in each other.
    let mut ends = direct.clone();
    let mut todo: Vec<Uuid> = direct.keys().copied().collect();
    while let Some(member) = todo.pop() {
        let (Some(group), Some(end)) = (groups.get(&member), ends.get(&member).copied()) else {
            continue;
        };
        for parent in group
            .get_ava_refer(Attribute::DirectMemberOf)
            .into_iter()
            .flatten()
        {
            let Some(through) = groups
                .get(parent)
                .and_then(|parent| end_in(parent, member, now))
                .map(|nested| nested.min(end))
            else {
                continue;
            };
            if ends.get(parent).is_none_or(|known| *known < through) {
                ends.insert(*parent, through);
                todo.push(*parent);
            }
        }
    }

    let mut mine: Vec<MyGroup> = groups
        .iter()
        .filter_map(|(uuid, group)| {
            let end = ends.get(uuid)?;
            Some(MyGroup {
                name: group.get_ava_single_iname(Attribute::Name)?.to_string(),
                nested: direct.get(uuid) != Some(end),
                until: match end {
                    End::At(until) => Some(*until),
                    End::Never => None,
                },
                everyone: is_for_everyone(group, &groups, now),
            })
        })
        .collect();
    mine.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    Ok(mine)
}

impl QueryServerReadTransaction<'_> {
    /// Kubidm: the groups that `ident` is in at `ct`, by name, and when they leave them.
    ///
    /// Any account gets its own, in any session: this only reads. Fails with
    /// [`OperationError::AccessDenied`] for anonymous, which nobody owns, for identities without an
    /// account, and for accounts that may not read their own `memberof`.
    #[instrument(level = "debug", skip_all)]
    pub fn my_access(
        &mut self,
        ident: &Identity,
        ct: Duration,
    ) -> Result<Vec<MyGroup>, OperationError> {
        my_access_at(self, ident, OffsetDateTime::UNIX_EPOCH + ct)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADA: Uuid = uuid::uuid!("5c0a1d3e-7f42-4b8e-9d15-2e6f8a7b0001");
    const BEN: Uuid = uuid::uuid!("5c0a1d3e-7f42-4b8e-9d15-2e6f8a7b0002");
    const ROBOT: Uuid = uuid::uuid!("5c0a1d3e-7f42-4b8e-9d15-2e6f8a7b0003");
    const TEAM: Uuid = uuid::uuid!("5c0a1d3e-7f42-4b8e-9d15-2e6f8a7b0011");
    const COMPANY: Uuid = uuid::uuid!("5c0a1d3e-7f42-4b8e-9d15-2e6f8a7b0012");
    const ON_CALL: Uuid = uuid::uuid!("5c0a1d3e-7f42-4b8e-9d15-2e6f8a7b0013");
    const PAGER: Uuid = uuid::uuid!("5c0a1d3e-7f42-4b8e-9d15-2e6f8a7b0014");

    fn secs(secs: u64) -> Duration {
        Duration::from_secs(secs)
    }

    fn odt(ct: Duration) -> OffsetDateTime {
        OffsetDateTime::UNIX_EPOCH + ct
    }

    fn account(name: &str, uuid: Uuid, class: EntryClass) -> EntryInitNew {
        entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, class.to_value()),
            (Attribute::Name, Value::new_iname(name)),
            (Attribute::DisplayName, Value::new_utf8s(name)),
            (Attribute::Uuid, Value::Uuid(uuid))
        )
    }

    fn group(name: &str, uuid: Uuid, members: &[Uuid]) -> EntryInitNew {
        let mut entry = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Class, EntryClass::TimeBoundedGrant.to_value()),
            (Attribute::Name, Value::new_iname(name)),
            (Attribute::Uuid, Value::Uuid(uuid))
        );
        for member in members {
            entry.add_ava(Attribute::Member, Value::ReferN(*member));
        }
        entry
    }

    /// Ada is in the team, which is in the company. Whoever is on call is in the pager group.
    fn setup(txn: &mut QueryServerWriteTransaction<'_>) {
        txn.internal_create(vec![
            account("ada", ADA, EntryClass::Person),
            account("ben", BEN, EntryClass::Person),
            account("robot", ROBOT, EntryClass::ServiceAccount),
        ])
        .expect("accounts");
        txn.internal_create(vec![
            group("team", TEAM, &[ADA]),
            group("company", COMPANY, &[TEAM]),
            group("on_call", ON_CALL, &[]),
            group("pager", PAGER, &[ON_CALL]),
        ])
        .expect("groups");
    }

    /// A session that can't change anything.
    fn ident(txn: &mut QueryServerWriteTransaction<'_>, uuid: Uuid) -> Identity {
        Identity::from_impersonate_entry_readonly(txn.internal_search_uuid(uuid).expect("entry"))
    }

    fn grant(
        txn: &mut QueryServerWriteTransaction<'_>,
        group: Uuid,
        member: Uuid,
        from: Option<Duration>,
        until: Duration,
    ) {
        txn.grant_time_bounded_member(
            &Identity::from_internal(),
            group,
            member,
            from.map(odt),
            odt(until),
        )
        .expect("grant");
    }

    /// The groups of an account, without those that come with it.
    fn mine(
        txn: &mut QueryServerWriteTransaction<'_>,
        uuid: Uuid,
        ct: Duration,
    ) -> Vec<(String, bool, Option<OffsetDateTime>)> {
        let ident = ident(txn, uuid);
        my_access_at(txn, &ident, odt(ct))
            .expect("my access")
            .into_iter()
            .filter(|group| !group.everyone)
            .map(|group| (group.name, group.nested, group.until))
            .collect()
    }

    fn row(
        name: &str,
        nested: bool,
        until: Option<Duration>,
    ) -> (String, bool, Option<OffsetDateTime>) {
        (name.to_string(), nested, until.map(odt))
    }

    #[qs_test]
    async fn own_ends_and_nobody_elses(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        let mut txn = server.write(ct).await.unwrap();
        setup(&mut txn);
        let (ada_end, ben_end) = (ct + secs(3600), ct + secs(7200));
        grant(&mut txn, ON_CALL, ADA, None, ada_end);
        grant(&mut txn, ON_CALL, BEN, None, ben_end);

        // Neither can read the group, and so not the ends that are stored there.
        for uuid in [ADA, BEN] {
            let ident = ident(&mut txn, uuid);
            assert_eq!(
                txn.impersonate_search_ext_uuid(ON_CALL, &ident).err(),
                Some(OperationError::NoMatchingEntries)
            );
            assert!(txn.time_bounded_member_list(&ident, ON_CALL).is_err());
        }

        assert_eq!(
            mine(&mut txn, ADA, ct),
            [
                row("company", true, None),
                row("on_call", false, Some(ada_end)),
                row("pager", true, Some(ada_end)),
                row("team", false, None),
            ]
        );
        assert_eq!(
            mine(&mut txn, BEN, ct),
            [
                row("on_call", false, Some(ben_end)),
                row("pager", true, Some(ben_end)),
            ]
        );

        // Over is over, also before `memberof` is refreshed.
        assert_eq!(
            mine(&mut txn, ADA, ada_end),
            [row("company", true, None), row("team", false, None)]
        );
    }

    #[qs_test]
    async fn the_names_are_those_that_the_account_can_read(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        let mut txn = server.write(ct).await.unwrap();
        setup(&mut txn);
        grant(&mut txn, ON_CALL, ADA, None, ct + secs(60));

        let ada = ident(&mut txn, ADA);
        let readable = txn
            .impersonate_search_ext_uuid(ADA, &ada)
            .expect("own entry")
            .get_ava_refer(Attribute::MemberOf)
            .cloned()
            .expect("memberof");
        let mut names: Vec<String> = readable
            .into_iter()
            .map(|uuid| {
                txn.internal_search_uuid(uuid)
                    .expect("group")
                    .get_ava_single_iname(Attribute::Name)
                    .expect("name")
                    .to_string()
            })
            .collect();
        names.sort_unstable();
        let shown: Vec<String> = my_access_at(&mut txn, &ada, odt(ct))
            .expect("my access")
            .into_iter()
            .map(|group| group.name)
            .collect();
        assert_eq!(shown, names);

        // A site that does not let accounts read their memberships gets no way around that.
        txn.internal_modify_uuid(
            UUID_IDM_ACP_SELF_READ,
            &ModifyList::new_remove(
                Attribute::AcpSearchAttr,
                PartialValue::new_iutf8(Attribute::MemberOf.as_str()),
            ),
        )
        .expect("modify");
        txn.commit().expect("commit");
        let mut txn = server.write(ct + secs(1)).await.unwrap();
        let ada = ident(&mut txn, ADA);
        assert_eq!(
            my_access_at(&mut txn, &ada, odt(ct)),
            Err(OperationError::AccessDenied)
        );
    }

    #[qs_test]
    async fn grants_that_give_nothing(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        let mut txn = server.write(ct).await.unwrap();
        setup(&mut txn);

        // One that starts later.
        grant(&mut txn, ON_CALL, BEN, Some(ct + secs(60)), ct + secs(3600));
        assert!(mine(&mut txn, BEN, ct).is_empty());

        // One on a group that became high privilege after it was written.
        grant(&mut txn, PAGER, BEN, None, ct + secs(3600));
        assert_eq!(
            mine(&mut txn, BEN, ct),
            [row("pager", false, Some(ct + secs(3600)))]
        );
        txn.internal_modify_uuid(
            UUID_IDM_HIGH_PRIVILEGE,
            &ModifyList::new_append(Attribute::Member, Value::ReferN(PAGER)),
        )
        .expect("modify");
        assert!(mine(&mut txn, BEN, ct).is_empty());
    }

    /// The longest membership counts.
    #[qs_test]
    async fn more_than_one_way_into_a_group(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        let mut txn = server.write(ct).await.unwrap();
        setup(&mut txn);
        let (soon, later) = (ct + secs(3600), ct + secs(7200));

        // For a time, and for good.
        grant(&mut txn, TEAM, ADA, None, soon);
        // For a time, and for good through the team.
        grant(&mut txn, COMPANY, ADA, None, soon);
        // What is shown is the way that stays, so nothing changes when the other one ends.
        for now in [ct, soon] {
            assert_eq!(
                mine(&mut txn, ADA, now),
                [row("company", true, None), row("team", false, None)]
            );
        }

        // Directly for a time, and longer through a group.
        grant(&mut txn, PAGER, BEN, None, soon);
        grant(&mut txn, ON_CALL, BEN, None, later);
        assert_eq!(
            mine(&mut txn, BEN, ct),
            [
                row("on_call", false, Some(later)),
                row("pager", true, Some(later)),
            ]
        );
        // The group itself is there for a time.
        grant(&mut txn, COMPANY, ON_CALL, None, soon);
        assert_eq!(
            mine(&mut txn, BEN, ct),
            [
                row("company", true, Some(soon)),
                row("on_call", false, Some(later)),
                row("pager", true, Some(later)),
            ]
        );
        // Directly for longer than through the group.
        let last = ct + secs(10800);
        grant(&mut txn, COMPANY, BEN, None, last);
        assert!(mine(&mut txn, BEN, ct).contains(&row("company", false, Some(last))));
    }

    #[qs_test]
    async fn groups_that_come_with_the_account(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        let mut txn = server.write(ct).await.unwrap();
        setup(&mut txn);
        let everyone = |txn: &mut QueryServerWriteTransaction<'_>, uuid| -> Vec<String> {
            let ident = ident(txn, uuid);
            my_access_at(txn, &ident, odt(ct))
                .expect("my access")
                .into_iter()
                .filter(|group| group.everyone)
                .map(|group| group.name)
                .collect()
        };
        assert_eq!(
            everyone(&mut txn, BEN),
            [
                "idm_all_accounts",
                "idm_all_persons",
                "idm_people_self_display_name_write",
                "idm_people_self_name_write",
            ]
        );
        // Somebody new has nothing else.
        assert!(mine(&mut txn, BEN, ct).is_empty());
        assert_eq!(everyone(&mut txn, ROBOT), ["idm_all_accounts"]);

        // Being an administrator is real access, although the group is built in.
        assert_eq!(everyone(&mut txn, UUID_IDM_ADMIN), ["idm_all_accounts"]);
        assert!(mine(&mut txn, UUID_IDM_ADMIN, ct).contains(&row("idm_admins", false, None)));

        // So is a group of the site with everybody in it, and what somebody was given by hand.
        for (group, member) in [
            (COMPANY, UUID_IDM_ALL_PERSONS),
            (UUID_IDM_PEOPLE_SELF_NAME_WRITE, ROBOT),
        ] {
            txn.internal_modify_uuid(
                group,
                &ModifyList::new_append(Attribute::Member, Value::ReferN(member)),
            )
            .expect("modify");
        }
        assert_eq!(mine(&mut txn, BEN, ct), [row("company", true, None)]);
        assert_eq!(
            mine(&mut txn, ROBOT, ct),
            [
                row("idm_people_self_display_name_write", true, None),
                row("idm_people_self_name_write", false, None),
            ]
        );
    }

    /// Groups that are in each other don't keep each other going.
    #[qs_test]
    async fn groups_in_a_circle(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        let mut txn = server.write(ct).await.unwrap();
        setup(&mut txn);
        txn.internal_modify_uuid(
            ON_CALL,
            &ModifyList::new_append(Attribute::Member, Value::ReferN(PAGER)),
        )
        .expect("modify");
        let end = ct + secs(3600);
        grant(&mut txn, ON_CALL, BEN, None, end);
        assert_eq!(
            mine(&mut txn, BEN, ct),
            [
                row("on_call", false, Some(end)),
                row("pager", true, Some(end)),
            ]
        );
    }

    #[qs_test]
    async fn who_has_access_to_show(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        let mut txn = server.write(ct).await.unwrap();
        setup(&mut txn);

        // A service account is an account like others. Its API tokens act as the account.
        grant(&mut txn, ON_CALL, ROBOT, None, ct + secs(60));
        assert_eq!(
            mine(&mut txn, ROBOT, ct),
            [
                row("on_call", false, Some(ct + secs(60))),
                row("pager", true, Some(ct + secs(60))),
            ]
        );

        let sync = Identity::new(
            IdentType::Synch(BEN),
            Source::Internal,
            Uuid::new_v4(),
            AccessScope::Synchronise,
            Limits::default(),
            None,
        );
        for other in [
            ident(&mut txn, UUID_ANONYMOUS),
            sync,
            Identity::from_internal(),
        ] {
            assert_eq!(
                my_access_at(&mut txn, &other, odt(ct)),
                Err(OperationError::AccessDenied)
            );
        }
    }
}
