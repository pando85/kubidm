//! Kubidm: refuse the writes that would let someone change the members of the receiver or
//! scope group of an existing delegation, see `server::delegation`.
//!
//! A delegation is only granted while no entry manager that is not high privilege, and no
//! dynamic group, decides who is in these groups. This keeps it so for later writes.
//! Internal writes and replication are not checked, what they change is reported as drift.
//! Two write paths that add members internally on behalf of a user are covered too:
//!
//! - time-bounded grants are only ever written internally, by
//!   `QueryServerWriteTransaction::grant_time_bounded_member`, so they are checked
//!   whatever the identity;
//! - reviving an entry restores its memberships internally: `server::recycle` applies the
//!   check itself.
//!
//! The checks run after `plugins::memberof`, as they need the nesting that results from
//! the write.

use std::collections::BTreeSet;
use std::sync::Arc;

use crate::event::ModifyEvent;
use crate::plugins::Plugin;
use crate::prelude::*;
use crate::server::delegation::{delegation_refuse_unsafe, DelegationGroupChanges};
use crate::value::TimeBoundedMember;
use time::OffsetDateTime;

pub struct DelegationGuard {}

/// The entries that `attr` of `entry` refers to.
fn refs(entry: &EntrySealedCommitted, attr: Attribute) -> BTreeSet<Uuid> {
    entry
        .get_ava_as_refuuid(attr)
        .map(Iterator::collect)
        .unwrap_or_default()
}

/// The members whose time-bounded grants `post` adds or extends, compared with `pre`: a
/// grant that starts no earlier and ends no later than the one it replaces adds nothing. A
/// start in the past is the same as `now`.
fn extended_grants(
    pre: &EntrySealedCommitted,
    post: &EntrySealedCommitted,
    now: OffsetDateTime,
) -> BTreeSet<Uuid> {
    let start = |grant: &TimeBoundedMember| grant.valid_from.map_or(now, |from| from.max(now));
    let before = pre.get_ava_as_time_bounded_member(Attribute::TimeBoundedMemberAttr);
    post.get_ava_as_time_bounded_member(Attribute::TimeBoundedMemberAttr)
        .into_iter()
        .flatten()
        .filter(|(uuid, grant)| {
            before
                .and_then(|before| before.get(uuid))
                .is_none_or(|old| start(grant) < start(old) || grant.valid_until > old.valid_until)
        })
        .map(|(uuid, _)| *uuid)
        .collect()
}

fn check(
    qs: &mut QueryServerWriteTransaction,
    ident: &Identity,
    pre_cand: &[Arc<EntrySealedCommitted>],
    cand: &[EntrySealedCommitted],
) -> Result<(), OperationError> {
    let group = EntryClass::Group.into();
    let dyngroup = EntryClass::DynGroup.into();

    let now = qs.get_curtime_odt();
    let mut changes = DelegationGroupChanges::default();
    for (pre, post) in pre_cand.iter().zip(cand.iter()) {
        if !post.attribute_equality(Attribute::Class, &group) {
            continue;
        }
        let uuid = post.get_uuid();
        let mut added = extended_grants(pre, post, now);
        if !ident.is_internal() {
            added.extend(refs(post, Attribute::Member).difference(&refs(pre, Attribute::Member)));
            if !refs(post, Attribute::EntryManagedBy)
                .is_subset(&refs(pre, Attribute::EntryManagedBy))
            {
                changes.managed.insert(uuid);
            }
            if post.attribute_equality(Attribute::Class, &dyngroup)
                && !pre.attribute_equality(Attribute::Class, &dyngroup)
            {
                changes.dynamic.insert(uuid);
            }
        }
        if !added.is_empty() {
            changes.members.insert(uuid, added);
        }
    }
    delegation_refuse_unsafe(qs, &changes)
}

impl Plugin for DelegationGuard {
    fn id() -> &'static str {
        "plugin_delegation_guard"
    }

    #[instrument(level = "debug", name = "delegation_guard_post_modify", skip_all)]
    fn post_modify(
        qs: &mut QueryServerWriteTransaction,
        pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &[EntrySealedCommitted],
        me: &ModifyEvent,
    ) -> Result<(), OperationError> {
        check(qs, &me.ident, pre_cand, cand)
    }

    #[instrument(level = "debug", name = "delegation_guard_post_batch_modify", skip_all)]
    fn post_batch_modify(
        qs: &mut QueryServerWriteTransaction,
        pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &[EntrySealedCommitted],
        me: &BatchModifyEvent,
    ) -> Result<(), OperationError> {
        check(qs, &me.ident, pre_cand, cand)
    }
}
