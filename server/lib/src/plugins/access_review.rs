//! Kubidm: protect access reviews, their runs and their decision records.
//!
//! What a run removes from a group is computed from its snapshot and its decision records,
//! and is applied by the server, see `server::access_review`. Those entries are therefore
//! written only by the access review operations, which run as the internal system identity
//! after their own authorisation checks. Any other create, modify or delete is refused with
//! `SystemProtectedObject`, whatever the access controls allow, as `plugins::approval` does
//! for approvals. That includes reviving one of them from the recycle bin.
//!
//! Replication does not run these hooks, so replicated reviews are applied.
//!
//! This also records the changes of the members of a group while a run is open, so that the
//! run does not remove someone who was added again (see `server::access_review`).

use std::sync::Arc;

use crate::event::{CreateEvent, DeleteEvent, ModifyEvent};
use crate::plugins::Plugin;
use crate::prelude::*;

pub struct AccessReviewProtect {}

fn is_access_review_entry<VALID, STATE>(entry: &Entry<VALID, STATE>) -> bool {
    [
        EntryClass::AccessReview,
        EntryClass::AccessReviewRun,
        EntryClass::AccessReviewDecision,
        EntryClass::AccessReviewChange,
    ]
    .into_iter()
    .any(|class| entry.attribute_equality(Attribute::Class, &class.into()))
}

impl AccessReviewProtect {
    fn check<'a, I, VALID: 'a, STATE: 'a>(
        ident: &Identity,
        op: &str,
        mut entries: I,
    ) -> Result<(), OperationError>
    where
        I: Iterator<Item = &'a Entry<VALID, STATE>>,
    {
        let is_system = ident.is_internal() && ident.get_uuid() == UUID_SYSTEM;
        if is_system || !entries.any(is_access_review_entry) {
            return Ok(());
        }
        security_access!(
            ident = %ident,
            op,
            "denied - access reviews, runs and decisions are only written by the access review operations"
        );
        Err(OperationError::SystemProtectedObject)
    }

    fn check_modify(
        ident: &Identity,
        pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &[EntryInvalidCommitted],
    ) -> Result<(), OperationError> {
        // Neither turning an entry into one of these, nor changing one, is allowed.
        Self::check(ident, "modify", pre_cand.iter().map(|e| e.as_ref()))?;
        Self::check(ident, "modify", cand.iter())
    }
}

impl Plugin for AccessReviewProtect {
    fn id() -> &'static str {
        "plugin_access_review_protect"
    }

    #[instrument(
        level = "debug",
        name = "access_review_protect_pre_create_transform",
        skip_all
    )]
    fn pre_create_transform(
        _qs: &mut QueryServerWriteTransaction,
        cand: &mut Vec<EntryInvalidNew>,
        ce: &CreateEvent,
    ) -> Result<(), OperationError> {
        Self::check(&ce.ident, "create", cand.iter())
    }

    #[instrument(level = "debug", name = "access_review_protect_pre_modify", skip_all)]
    fn pre_modify(
        _qs: &mut QueryServerWriteTransaction,
        pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &mut Vec<EntryInvalidCommitted>,
        me: &ModifyEvent,
    ) -> Result<(), OperationError> {
        Self::check_modify(&me.ident, pre_cand, cand)
    }

    #[instrument(
        level = "debug",
        name = "access_review_protect_pre_batch_modify",
        skip_all
    )]
    fn pre_batch_modify(
        _qs: &mut QueryServerWriteTransaction,
        pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &mut Vec<EntryInvalidCommitted>,
        me: &BatchModifyEvent,
    ) -> Result<(), OperationError> {
        Self::check_modify(&me.ident, pre_cand, cand)
    }

    #[instrument(level = "debug", name = "access_review_protect_pre_delete", skip_all)]
    fn pre_delete(
        _qs: &mut QueryServerWriteTransaction,
        cand: &mut Vec<EntryInvalidCommitted>,
        de: &DeleteEvent,
    ) -> Result<(), OperationError> {
        Self::check(&de.ident, "delete", cand.iter())
    }

    #[instrument(level = "debug", name = "access_review_protect_post_modify", skip_all)]
    fn post_modify(
        qs: &mut QueryServerWriteTransaction,
        pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &[EntrySealedCommitted],
        _me: &ModifyEvent,
    ) -> Result<(), OperationError> {
        qs.access_review_record_changes(pre_cand.iter().map(|e| e.as_ref()).zip(cand))
    }

    #[instrument(
        level = "debug",
        name = "access_review_protect_post_batch_modify",
        skip_all
    )]
    fn post_batch_modify(
        qs: &mut QueryServerWriteTransaction,
        pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &[EntrySealedCommitted],
        _me: &BatchModifyEvent,
    ) -> Result<(), OperationError> {
        qs.access_review_record_changes(pre_cand.iter().map(|e| e.as_ref()).zip(cand))
    }

    #[instrument(level = "debug", name = "access_review_protect_post_delete", skip_all)]
    fn post_delete(
        qs: &mut QueryServerWriteTransaction,
        cand: &[EntrySealedCommitted],
        _de: &DeleteEvent,
    ) -> Result<(), OperationError> {
        qs.access_review_record_deletes(&cand.iter().map(|e| e.get_uuid()).collect())
    }
}
