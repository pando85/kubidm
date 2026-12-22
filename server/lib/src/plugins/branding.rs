//! Kubidm: validate the branding settings of the domain entry on create and modify, see
//! `crate::branding`. Only values that change are checked, so that an entry which holds an
//! invalid value anyway (replication does not run these hooks) can still be modified. Such
//! a value is ignored when the domain information is loaded.

use std::sync::Arc;

use crate::branding::validate_change;
use crate::plugins::Plugin;
use crate::prelude::*;

pub struct Branding {}

fn validate_modified(
    pre_cand: &[Arc<EntrySealedCommitted>],
    cand: &[EntryInvalidCommitted],
) -> Result<(), OperationError> {
    pre_cand
        .iter()
        .zip(cand)
        .try_for_each(|(pre, post)| validate_change(Some(pre), post))
}

impl Plugin for Branding {
    fn id() -> &'static str {
        "plugin_branding"
    }

    #[instrument(level = "debug", name = "branding_pre_create_transform", skip_all)]
    fn pre_create_transform(
        _qs: &mut QueryServerWriteTransaction,
        cand: &mut Vec<EntryInvalidNew>,
        _ce: &CreateEvent,
    ) -> Result<(), OperationError> {
        cand.iter()
            .try_for_each(|entry| validate_change(None, entry))
    }

    #[instrument(level = "debug", name = "branding_pre_modify", skip_all)]
    fn pre_modify(
        _qs: &mut QueryServerWriteTransaction,
        pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &mut Vec<EntryInvalidCommitted>,
        _me: &ModifyEvent,
    ) -> Result<(), OperationError> {
        validate_modified(pre_cand, cand)
    }

    #[instrument(level = "debug", name = "branding_pre_batch_modify", skip_all)]
    fn pre_batch_modify(
        _qs: &mut QueryServerWriteTransaction,
        pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &mut Vec<EntryInvalidCommitted>,
        _me: &BatchModifyEvent,
    ) -> Result<(), OperationError> {
        validate_modified(pre_cand, cand)
    }
}
