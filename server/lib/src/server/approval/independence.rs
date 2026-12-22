//! Kubidm: is an approver of a request independent of its parties?
//!
//! The parties of a request (`approval_request_parties`) may not decide on it. Whoever
//! controls the account of a party could act as that party, so they may not either. An
//! approver controls an account when:
//!
//! - they, or a group of theirs, are its entry manager;
//! - their effective access lets them write one of its credentials, or what leads to one
//!   ([CREDENTIAL_ATTRS]);
//! - they control its entry manager in the same way. Longer chains are not looked for;
//! - it is synchronised from a sync account that they may issue a token for.
//!
//! This asks the access controls rather than for membership of particular groups, so that it
//! holds for built-in groups, delegations, entry managers and custom profiles alike. Access
//! is evaluated as it would be in a privileged session.
//!
//! It is evaluated when a request is made: whoever controls a party then can not approve it
//! later (`ApprovalSnapshot::excluded`), and enough other approvers must exist. It is
//! evaluated again when somebody decides, and for every approval when the request is used.

use super::*;
use crate::server::access::{Access, AccessEffectivePermission};

/// What lets someone sign in as an account once they can write it: its credentials, the
/// links to an external identity provider, the address that recovery links are sent to, and
/// its entry manager, who can write the others.
const CREDENTIAL_ATTRS: [Attribute; 16] = [
    Attribute::PrimaryCredential,
    Attribute::PassKeys,
    Attribute::AttestedPasskeys,
    Attribute::UnixPassword,
    Attribute::RadiusSecret,
    Attribute::SshPublicKey,
    Attribute::PasswordImport,
    Attribute::UnixPasswordImport,
    Attribute::CredentialUpdateIntentToken,
    Attribute::OAuth2AccountProvider,
    Attribute::OAuth2AccountUniqueUserId,
    Attribute::OAuth2AccountUniqueUserSub,
    Attribute::OAuth2AccountCredentialUuid,
    Attribute::ApiTokenSession,
    Attribute::Mail,
    Attribute::EntryManagedBy,
];

/// What lets someone act as a group: adding themselves, or becoming its entry manager.
const GROUP_ATTRS: [Attribute; 2] = [Attribute::Member, Attribute::EntryManagedBy];

fn writes_any(permission: &AccessEffectivePermission, attrs: &[Attribute]) -> bool {
    match &permission.modify_pres {
        Access::Grant => true,
        Access::Deny => false,
        Access::Allow(allowed) => attrs.iter().any(|attr| allowed.contains(attr)),
    }
}

/// The entry that the single valued reference `attr` of `entry` names, if it exists.
fn referenced<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    entry: &EntrySealedCommitted,
    attr: Attribute,
) -> Result<Option<Arc<EntrySealedCommitted>>, OperationError> {
    let Some(uuid) = entry.get_ava_single_refer(attr) else {
        return Ok(None);
    };
    match qs.internal_search_uuid(uuid) {
        Ok(entry) => Ok(Some(entry)),
        Err(OperationError::NoMatchingEntries) => Ok(None),
        Err(err) => Err(err),
    }
}

/// Is `ident`, or a group of theirs, the entry manager of `entry`?
fn is_entry_manager(ident: &Identity, entry: &EntrySealedCommitted) -> bool {
    entry
        .get_ava_single_refer(Attribute::EntryManagedBy)
        .is_some_and(|manager| manager == ident.get_uuid() || ident.is_memberof(manager))
}

/// Does `ident` control one of `target`: are they its entry manager, or may they write one
/// of `attrs` on it?
fn controls_entry<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    ident: &Identity,
    target: &[Arc<EntrySealedCommitted>],
    attrs: &[Attribute],
) -> Result<bool, OperationError> {
    Ok(target.iter().any(|entry| is_entry_manager(ident, entry))
        || qs
            .get_accesscontrols()
            .effective_permission_check(ident, None, target)?
            .iter()
            .any(|permission| writes_any(permission, attrs)))
}

/// Does `ident` control the account `target`, directly, through the sync account it comes
/// from or through its entry manager?
fn controls_account<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    ident: &Identity,
    target: &Arc<EntrySealedCommitted>,
) -> Result<bool, OperationError> {
    if controls_entry(qs, ident, std::slice::from_ref(target), &CREDENTIAL_ATTRS)? {
        return Ok(true);
    }
    if let Some(sync) = referenced(qs, target, Attribute::SyncParentUuid)? {
        if controls_entry(qs, ident, &[sync], &[Attribute::SyncTokenSession])? {
            return Ok(true);
        }
    }
    let Some(manager) = referenced(qs, target, Attribute::EntryManagedBy)? else {
        return Ok(false);
    };
    let attrs: &[Attribute] =
        if manager.attribute_equality(Attribute::Class, &EntryClass::Group.into()) {
            &GROUP_ATTRS
        } else {
            &CREDENTIAL_ATTRS
        };
    controls_entry(qs, ident, &[manager], attrs)
}

/// Those of `approvers` who control the account of one of `parties`. Deleted approvers and
/// parties are left out: the approvals of the former do not count anyway, and a request can
/// not be used without the latter.
pub(super) fn approvers_controlling_parties<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    approvers: &BTreeSet<Uuid>,
    parties: &BTreeSet<Uuid>,
    now: OffsetDateTime,
) -> Result<BTreeSet<Uuid>, OperationError> {
    let mut controlling = BTreeSet::new();
    if approvers.is_empty() || parties.is_empty() {
        return Ok(controlling);
    }
    let accounts = qs.internal_search(filter!(f_and!([
        f_eq(Attribute::Class, EntryClass::Account.into()),
        f_or(
            parties
                .iter()
                .map(|party| f_eq(Attribute::Uuid, PartialValue::Uuid(*party)))
                .collect()
        )
    ])))?;
    for uuid in approvers {
        let approver = match qs.internal_search_uuid(*uuid) {
            Ok(entry) => entry,
            Err(OperationError::NoMatchingEntries) => continue,
            Err(err) => return Err(err),
        };
        let ident =
            Identity::from_impersonate_entry_readwrite(approver).project_reauthenticated(now);
        for account in &accounts {
            if controls_account(qs, &ident, account)? {
                debug!(approver = %uuid, party = %account.get_uuid(), "not an independent approver");
                controlling.insert(*uuid);
                break;
            }
        }
    }
    Ok(controlling)
}
