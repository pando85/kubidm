//! Kubidm: validate the values of sign-in policies on create and modify, see
//! `idm::signin_policy`. Replication does not run these hooks: a policy that holds an
//! invalid value anyway denies every sign-in it applies to.

use std::sync::Arc;

use crate::idm::signin_policy::validate_entry;
use crate::plugins::Plugin;
use crate::prelude::*;

pub struct SignInPolicy {}

impl Plugin for SignInPolicy {
    fn id() -> &'static str {
        "plugin_sign_in_policy"
    }

    #[instrument(
        level = "debug",
        name = "sign_in_policy_pre_create_transform",
        skip_all
    )]
    fn pre_create_transform(
        qs: &mut QueryServerWriteTransaction,
        cand: &mut Vec<EntryInvalidNew>,
        _ce: &CreateEvent,
    ) -> Result<(), OperationError> {
        cand.iter().try_for_each(|entry| validate_entry(qs, entry))
    }

    #[instrument(level = "debug", name = "sign_in_policy_pre_modify", skip_all)]
    fn pre_modify(
        qs: &mut QueryServerWriteTransaction,
        _pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &mut Vec<EntryInvalidCommitted>,
        _me: &ModifyEvent,
    ) -> Result<(), OperationError> {
        cand.iter().try_for_each(|entry| validate_entry(qs, entry))
    }

    #[instrument(level = "debug", name = "sign_in_policy_pre_batch_modify", skip_all)]
    fn pre_batch_modify(
        qs: &mut QueryServerWriteTransaction,
        _pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &mut Vec<EntryInvalidCommitted>,
        _me: &BatchModifyEvent,
    ) -> Result<(), OperationError> {
        cand.iter().try_for_each(|entry| validate_entry(qs, entry))
    }
}
