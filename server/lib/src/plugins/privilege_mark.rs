//! Kubidm: leave a mark on a group that someone takes out of a privileged group.
//!
//! `member` is one attribute, and with replication the later change wins. So a group can also get
//! lost from `idm_high_privilege` although nobody wanted that: by a change on another server at the
//! same time, or because an older server moves it to its recycle bin after a merge. After a pull,
//! `consumer_keep_protected` puts such a group back. It must not do that if someone took the group
//! out, so this gives the group itself a change id for that.
//!
//! A group that is still privileged through another group gets no mark. The mark doesn't say which
//! group it left, so it would also count if the other one loses it later.

use crate::prelude::*;
use crate::repl::cid::Cid;
use std::collections::BTreeSet;
use std::sync::Arc;

/// The attribute that gets the change id. Neither a group nor `admin` and `idm_admin` have it, so there
/// is no value, only the change id. Every version replicates that.
const MARK: Attribute = Attribute::Refers;

/// `admin` and `idm_admin`, with the groups that they have their rights from.
pub(crate) const ADMINS: [(Uuid, Uuid); 2] = [
    (UUID_ADMIN, UUID_SYSTEM_ADMINS),
    (UUID_IDM_ADMIN, UUID_IDM_ADMINS),
];

/// Whether the members of this group count as privileged.
fn is_privileged(entry: &EntrySealedCommitted) -> bool {
    entry.get_uuid() == UUID_IDM_HIGH_PRIVILEGE
        || entry.attribute_equality(
            Attribute::MemberOf,
            &PartialValue::Refer(UUID_IDM_HIGH_PRIVILEGE),
        )
}

/// When someone last took this entry out of a privileged group.
pub(crate) fn removed_at(entry: &EntrySealedCommitted) -> Option<&Cid> {
    if entry.attribute_pres(MARK) {
        return None;
    }
    entry.get_changestate().get_attr_cid(&MARK)
}

/// Mark the groups that are no longer privileged because this change takes them out of a group.
/// `memberof` is up to date here.
pub(super) fn post_modify(
    qs: &mut QueryServerWriteTransaction,
    pre_cand: &[Arc<EntrySealedCommitted>],
    cand: &[EntrySealedCommitted],
) -> Result<(), OperationError> {
    #[cfg(test)]
    if crate::entry::merge_repair::OLDER_VERSION.get() {
        return Ok(());
    }
    let mut removed: BTreeSet<Uuid> = BTreeSet::new();
    for (pre, post) in pre_cand.iter().zip(cand) {
        if !is_privileged(pre) {
            continue;
        }
        let after = post.get_ava_refer(Attribute::Member);
        removed.extend(
            pre.get_ava_refer(Attribute::Member)
                .into_iter()
                .flatten()
                .filter(|member| after.is_none_or(|after| !after.contains(member))),
        );
    }
    if removed.is_empty() {
        return Ok(());
    }
    let removed = removed
        .into_iter()
        .map(|uuid| f_eq(Attribute::Uuid, PartialValue::Uuid(uuid)))
        .collect();
    let mut work_set = qs.internal_search_writeable(&filter!(f_or(removed)))?;
    work_set.retain(|(pre, _)| {
        let has_lost = match ADMINS.iter().find(|(admin, _)| *admin == pre.get_uuid()) {
            Some((_, group)) => {
                !pre.attribute_equality(Attribute::DirectMemberOf, &PartialValue::Refer(*group))
            }
            None => {
                pre.attribute_equality(Attribute::Class, &EntryClass::Group.into())
                    && !is_privileged(pre)
            }
        };
        has_lost && !pre.attribute_pres(MARK)
    });
    for (_, entry) in &mut work_set {
        entry.purge_ava(MARK);
    }
    qs.internal_apply_writable(work_set)
}
