//! Kubidm: reject writing a `max_grant_duration` of 0, or above a ceiling:
//! [HIGH_PRIVILEGE_MAX_GRANT_DURATION_SECS] on a high privilege group and
//! [MAX_GRANT_DURATION_SECS] on any other. A group can hold a higher value anyway, stored
//! by an older version or before it became high privilege, so the ceilings also apply
//! wherever the attribute is used (`server::approval::jit`, `server::time_bounded`).
//!
//! A cap of 0 seconds allows no time-bounded grant at all, which is never what an
//! administrator means, so a create or modify that writes it is rejected. This is not a
//! schema rule on purpose: released versions accepted 0, and schema rejects a value on
//! every path, so entries holding it could not be replicated or refreshed (they would
//! become conflict entries) and could not be modified locally either. Replication does not
//! run these hooks, and an entry that already holds 0 can still be modified as long as the
//! modify leaves the value as it is. A stored 0 is read as "no grants allowed", see
//! `server::time_bounded`.

use std::sync::Arc;

use crate::plugins::approval_gate::is_high_privilege_group;
use crate::plugins::Plugin;
use crate::prelude::*;

/// The longest temporary membership of a high privilege group: 24 hours. Whoever manages
/// the group sets its maximum, so without a ceiling they could make it permanent in all
/// but name.
pub(crate) const HIGH_PRIVILEGE_MAX_GRANT_DURATION_SECS: u32 = 24 * 60 * 60;

/// The longest temporary membership of any other group: 366 days, which covers a yearly
/// contract. Anything longer is not temporary, and should be reviewed or be permanent.
pub(crate) const MAX_GRANT_DURATION_SECS: u32 = 366 * 24 * 60 * 60;

pub struct MaxGrantDuration {}

impl Plugin for MaxGrantDuration {
    fn id() -> &'static str {
        "plugin_max_grant_duration"
    }

    #[instrument(
        level = "debug",
        name = "max_grant_duration_pre_create_transform",
        skip_all
    )]
    fn pre_create_transform(
        _qs: &mut QueryServerWriteTransaction,
        cand: &mut Vec<EntryInvalidNew>,
        _ce: &CreateEvent,
    ) -> Result<(), OperationError> {
        cand.iter().try_for_each(|entry| {
            // Its memberof is not known yet.
            Self::check(
                None,
                entry.get_ava_single_uint32(Self::ATTR),
                MAX_GRANT_DURATION_SECS,
            )
        })
    }

    #[instrument(level = "debug", name = "max_grant_duration_pre_modify", skip_all)]
    fn pre_modify(
        _qs: &mut QueryServerWriteTransaction,
        pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &mut Vec<EntryInvalidCommitted>,
        _me: &ModifyEvent,
    ) -> Result<(), OperationError> {
        Self::modify(pre_cand, cand)
    }

    #[instrument(
        level = "debug",
        name = "max_grant_duration_pre_batch_modify",
        skip_all
    )]
    fn pre_batch_modify(
        _qs: &mut QueryServerWriteTransaction,
        pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &mut Vec<EntryInvalidCommitted>,
        _me: &BatchModifyEvent,
    ) -> Result<(), OperationError> {
        Self::modify(pre_cand, cand)
    }
}

impl MaxGrantDuration {
    const ATTR: Attribute = Attribute::MaxGrantDuration;

    fn modify(
        pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &[EntryInvalidCommitted],
    ) -> Result<(), OperationError> {
        pre_cand
            .iter()
            .zip(cand.iter())
            .try_for_each(|(pre, post)| {
                let ceiling = if is_high_privilege_group(pre.as_ref()) {
                    HIGH_PRIVILEGE_MAX_GRANT_DURATION_SECS
                } else {
                    MAX_GRANT_DURATION_SECS
                };
                Self::check(
                    pre.get_ava_single_uint32(Self::ATTR),
                    post.get_ava_single_uint32(Self::ATTR),
                    ceiling,
                )
            })
    }

    /// Reject `post` when it writes a cap of 0, or above `ceiling`, that `pre` did not
    /// already hold.
    fn check(pre: Option<u32>, post: Option<u32>, ceiling: u32) -> Result<(), OperationError> {
        let Some(max) = post.filter(|_| post != pre) else {
            return Ok(());
        };
        if max == 0 {
            error!(
                "{} must be a positive number of seconds, 0 would allow no grant",
                Self::ATTR
            );
        } else if max > ceiling {
            error!(
                "{} can not be above {ceiling} seconds on this group",
                Self::ATTR
            );
        } else {
            return Ok(());
        }
        Err(OperationError::SchemaViolation(
            SchemaError::InvalidAttributeSyntax(Self::ATTR.to_string()),
        ))
    }
}
