//! Kubidm: is an approver of a request independent of its parties?
//!
//! The parties of a request (`approval_request_parties`) may not decide on it. Whoever
//! controls the account of a party could act as that party, so they may not either. An
//! approver may not decide, and an approval they gave does not count, when:
//!
//! - they, or a group of theirs, are the entry manager of a party;
//! - their effective access lets them write a credential of a party, or what leads to one
//!   ([CREDENTIAL_ATTRS]);
//! - they may read the mails that the server queues for a party ([reads_mail]): among them are
//!   credential reset links;
//! - a party is synchronised from a sync account that they may issue a token for.
//!
//! Any person may ask for just-in-time access, so there an approval only means something when
//! it comes from somebody who could not have been the one asking. These rules are on top:
//!
//! - an approver may not be able to create persons, themselves or by sending them as a sync
//!   account: the requester could be one of theirs;
//! - the requester may not control the account of the approver.
//!
//! What someone could do through a just-in-time or time-bounded membership that ended less
//! than [RECENT_GRANT_LOOKBACK] ago counts as if they still could.
//!
//! Control is followed for one step: whoever controls an account that controls the other
//! one, or may change the members of a group that does, controls it too ([Target]). Longer
//! chains are not looked for. Who may only choose the entry manager of an account that reads
//! mail is one step further away, and does not count ([Target::mail_readers]).
//!
//! This asks the access controls rather than for membership of particular groups, so that it
//! holds for built-in groups, delegations, entry managers and custom profiles alike.
//! Access is evaluated as it would be in a privileged session.
//!
//! It is evaluated when a request is made: only who is independent then can ever approve it
//! (`ApprovalSnapshot::independent`), and enough of them must exist. It is evaluated again
//! when one of them decides, and for every earlier approval when the request is used or the
//! membership starts. A permanent membership that was removed before the request was made
//! leaves no record, so it does not count.

use super::*;
use crate::schema::SchemaTransaction;
use crate::server::access::profiles::AccessControlReceiver;
use crate::server::access::{Access, AccessEffectivePermission};
use crate::server::approval::jit::{jit_live_members, jit_member_groups_since};
use crate::valueset::{ValueSetDateTime, ValueSetEmailAddress, ValueSetMessage, ValueSetUuid};
use kubidm_proto::v1::OutboundMessage;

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

/// What lets someone act as a group: adding themselves, by name or by the rule of a dynamic
/// group, or becoming its entry manager.
const GROUP_ATTRS: [Attribute; 3] = [
    Attribute::Member,
    Attribute::DynGroupFilter,
    Attribute::EntryManagedBy,
];

/// What lets someone act as a sync account, which writes what is synchronised from it.
const SYNC_ATTRS: [Attribute; 1] = [Attribute::SyncTokenSession];

/// How long a temporary membership still counts after its end. Longer than any of a high
/// privilege group lasts, so that waiting for it to end is no way around the rules.
const RECENT_GRANT_LOOKBACK: Duration = Duration::from_secs(7 * 24 * 60 * 60);

fn writes_any(permission: &AccessEffectivePermission, attrs: &[Attribute]) -> bool {
    match &permission.modify_pres {
        Access::Grant => true,
        Access::Deny => false,
        Access::Allow(allowed) => attrs.iter().any(|attr| allowed.contains(attr)),
    }
}

/// `entry` as it would be with exactly `memberof` as its groups, and with the uuid `uuid` if
/// one is given.
fn with_memberof<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &T,
    entry: &EntrySealedCommitted,
    memberof: BTreeSet<Uuid>,
    uuid: Option<Uuid>,
) -> Result<Arc<EntrySealedCommitted>, OperationError> {
    let cid = *entry.get_changestate().get_max_cid();
    let mut changed = entry.clone().invalidate(cid, &cid);
    changed.pop_ava(Attribute::MemberOf);
    if !memberof.is_empty() {
        let memberof = crate::valueset::from_value_iter(memberof.into_iter().map(Value::ReferN))?;
        changed.set_ava_set(&Attribute::MemberOf, memberof);
    }
    if let Some(uuid) = uuid {
        changed.set_ava_set(&Attribute::Uuid, ValueSetUuid::new(uuid));
        changed.pop_ava(Attribute::EntryManagedBy);
    }
    let schema = qs.get_schema();
    changed
        .validate(schema)
        .map(|valid| Arc::new(valid.seal(schema)))
        .map_err(OperationError::SchemaViolation)
}

fn memberof(entry: &EntrySealedCommitted) -> BTreeSet<Uuid> {
    entry
        .get_ava_refer(Attribute::MemberOf)
        .cloned()
        .unwrap_or_default()
}

/// How `entry` looks to those who may control it: as it is and, while they hold a
/// just-in-time membership, also without their high privilege groups. Such a membership takes
/// an account out of reach of those who administer ordinary accounts, but only while it
/// lasts: they could have taken the account over just before.
fn as_target<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    entry: &Arc<EntrySealedCommitted>,
    jit_live: &BTreeSet<Uuid>,
) -> Result<Vec<Arc<EntrySealedCommitted>>, OperationError> {
    let mut views = vec![entry.clone()];
    if jit_live.contains(&entry.get_uuid()) {
        let mut ordinary = BTreeSet::new();
        for group in memberof(entry) {
            if !is_high_privilege_group(qs.internal_search_uuid(group)?.as_ref()) {
                ordinary.insert(group);
            }
        }
        views.push(with_memberof(qs, entry, ordinary, None)?);
    }
    Ok(views)
}

/// The identity of `entry` in a privileged session, with the groups of its recent temporary
/// memberships, see [RECENT_GRANT_LOOKBACK].
fn as_controller<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    entry: &Arc<EntrySealedCommitted>,
    now: OffsetDateTime,
) -> Result<Identity, OperationError> {
    let since = now - RECENT_GRANT_LOOKBACK;
    let current = memberof(entry);
    let mut groups = current.clone();
    let mut recent = jit_member_groups_since(qs, entry.get_uuid(), since)?;
    // A grant can also be held by a group of theirs, or by a group that a recent grant
    // brought, so this goes on until it finds no other group.
    let mut holders = current.clone();
    holders.insert(entry.get_uuid());
    loop {
        recent.append(&mut time_bounded_groups_since(qs, &holders, since, now)?);
        holders.clear();
        for group in std::mem::take(&mut recent) {
            if groups.contains(&group) {
                continue;
            }
            match qs.internal_search_uuid(group) {
                Ok(entry) => {
                    holders.insert(group);
                    holders.append(&mut memberof(&entry));
                }
                Err(OperationError::NoMatchingEntries) => {}
                Err(err) => return Err(err),
            }
        }
        holders.retain(|group| groups.insert(*group));
        if holders.is_empty() {
            break;
        }
    }
    let entry = if groups == current {
        entry.clone()
    } else {
        with_memberof(qs, entry, groups, None)?
    };
    Ok(Identity::from_impersonate_entry_readwrite(entry).project_reauthenticated(now))
}

/// The groups whose time-bounded grants made one of `holders` a member at some time after
/// `since`.
fn time_bounded_groups_since<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    holders: &BTreeSet<Uuid>,
    since: OffsetDateTime,
    now: OffsetDateTime,
) -> Result<BTreeSet<Uuid>, OperationError> {
    let attributes = qs.get_schema().get_attributes();
    if !attributes.contains_key(&Attribute::TimeBoundedMemberAttr) {
        return Ok(BTreeSet::new());
    }
    let held = holders
        .iter()
        .map(|holder| {
            f_eq(
                Attribute::TimeBoundedMemberAttr,
                PartialValue::TimeBoundedMember(*holder),
            )
        })
        .collect();
    let groups = qs.internal_search(filter!(f_or(held)))?;
    Ok(groups
        .iter()
        .filter(|group| {
            group
                .get_ava_as_time_bounded_member(Attribute::TimeBoundedMemberAttr)
                .is_some_and(|grants| {
                    holders
                        .iter()
                        .filter_map(|holder| grants.get(holder))
                        .any(|grant| {
                            grant.valid_until > since
                                && grant.valid_from.is_none_or(|from| from <= now)
                        })
                })
        })
        .map(|group| group.get_uuid())
        .collect())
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

/// Does `ident` control `target`: are they its entry manager, or may they write one of
/// `attrs` on it?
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

/// The mails that the server could queue for `account`, before and after they are sent: one
/// for each of its addresses. An account without an address can be given one at any time, so
/// it has mails too, without a destination.
fn mails_for<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &T,
    account: &EntrySealedCommitted,
) -> Result<Vec<Arc<EntrySealedCommitted>>, OperationError> {
    let now = qs.get_accesscontrols().get_curtime();
    let schema = qs.get_schema();
    let cid = *account.get_changestate().get_max_cid();
    let mut destinations: Vec<Option<String>> = account
        .get_ava_iter_mail(Attribute::Mail)
        .into_iter()
        .flatten()
        .map(|address| Some(address.to_string()))
        .collect();
    if destinations.is_empty() {
        destinations.push(None);
    }
    let mut mails = Vec::new();
    for destination in destinations {
        for sent in [false, true] {
            let mut mail: EntryInitNew = entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::OutboundMessage.to_value()),
                (Attribute::Uuid, Value::Uuid(Uuid::new_v4())),
                (Attribute::SendAfter, Value::DateTime(now)),
                (
                    Attribute::DeleteAfter,
                    Value::DateTime(now + DEFAULT_MESSAGE_RETENTION)
                )
            );
            // Access never depends on the content.
            mail.set_ava_set(
                &Attribute::MessageTemplate,
                ValueSetMessage::new(OutboundMessage::TestMessageV1 {
                    display_name: String::new(),
                }),
            );
            if let Some(destination) = &destination {
                mail.set_ava_set(
                    &Attribute::MailDestination,
                    ValueSetEmailAddress::new(destination.clone()),
                );
            }
            if sent {
                mail.set_ava_set(&Attribute::SentAt, ValueSetDateTime::new(now));
            }
            let mail = mail
                .assign_cid(cid, schema)
                .validate(schema)
                .map_err(OperationError::SchemaViolation)?
                .seal(schema)
                .into_sealed_committed_id(0);
            mails.push(Arc::new(mail));
        }
    }
    Ok(mails)
}

/// May `ident` read the content of a mail to one of `accounts`?
fn reads_mail<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    ident: &Identity,
    accounts: &[Arc<EntrySealedCommitted>],
) -> Result<bool, OperationError> {
    // Hardly anybody reads mail. The others need no closer look: queued mails have no entry
    // manager, so only a group can receive access to them.
    let readers = qs
        .get_accesscontrols()
        .search_receiver_groups(&Attribute::MessageTemplate);
    if !readers.iter().any(|group| ident.is_memberof(*group)) {
        return Ok(false);
    }
    for account in accounts {
        let mails = mails_for(qs, account)?;
        let reads = qs
            .get_accesscontrols()
            .effective_permission_check(ident, None, &mails)?
            .iter()
            .any(|permission| match &permission.search {
                Access::Grant => true,
                Access::Deny => false,
                Access::Allow(allowed) => allowed.contains(&Attribute::MessageTemplate),
            });
        if reads {
            return Ok(true);
        }
    }
    Ok(false)
}

fn sync_accounts<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
) -> Result<Vec<Arc<EntrySealedCommitted>>, OperationError> {
    qs.internal_search(filter!(f_eq(
        Attribute::Class,
        EntryClass::SyncAccount.into()
    )))
}

/// Accounts that somebody may control one of, and what controls them in turn.
struct Target {
    /// The accounts, see [as_target].
    views: Vec<Arc<EntrySealedCommitted>>,
    /// The groups whose members control one of them, and the groups nested in them.
    groups: Vec<Arc<EntrySealedCommitted>>,
    /// The members of `groups`, and the entry managers that are accounts, by [as_target].
    accounts: Vec<Arc<EntrySealedCommitted>>,
    /// The groups whose members control one of the accounts only by reading its mail, and the
    /// groups nested in them.
    mail_groups: Vec<Arc<EntrySealedCommitted>>,
    /// The members of `mail_groups`, by [as_target]. Among them is the service account of the
    /// mail sender, which every installation that sends mail has. Access control admins may
    /// choose its entry manager. If that counted, they could not approve anything, and none
    /// of their own just-in-time requests could be approved.
    mail_readers: Vec<Arc<EntrySealedCommitted>>,
    /// The sync accounts that any of these entries is synchronised from and, if creating
    /// persons counts, every other one.
    syncs: Vec<Arc<EntrySealedCommitted>>,
}

impl Target {
    /// `model` is any account, to make up somebody from. `or_creates`: whoever may create
    /// persons counts as controlling the accounts.
    fn new<'a, T: QueryServerTransactionPrivate<'a>>(
        qs: &mut T,
        targets: &[Arc<EntrySealedCommitted>],
        model: &EntrySealedCommitted,
        or_creates: bool,
        now: OffsetDateTime,
    ) -> Result<Self, OperationError> {
        let jit_live = jit_live_members(qs)?;
        let mut views = Vec::new();
        for target in targets {
            views.append(&mut as_target(qs, target, &jit_live)?);
        }
        let mut groups = Vec::new();
        let mut accounts = Vec::new();
        let mut mail_groups = Vec::new();
        let mut mail_readers = Vec::new();
        let mut syncs = Vec::new();

        let mut receivers = qs
            .get_accesscontrols()
            .modify_receiver_groups(&CREDENTIAL_ATTRS);
        receivers.append(
            &mut qs
                .get_accesscontrols()
                .search_receiver_groups(&Attribute::MessageTemplate),
        );
        if or_creates {
            syncs = sync_accounts(qs)?;
            for receiver in qs.get_accesscontrols().person_create_receivers() {
                if let AccessControlReceiver::Group(creators) = receiver {
                    receivers.extend(creators);
                }
            }
        }
        for target in targets {
            syncs.extend(referenced(qs, target, Attribute::SyncParentUuid)?);
        }
        if !syncs.is_empty() {
            receivers.append(&mut qs.get_accesscontrols().modify_receiver_groups(&SYNC_ATTRS));
        }
        for group in receivers {
            let group = match qs.internal_search_uuid(group) {
                Ok(group) => group,
                Err(OperationError::NoMatchingEntries) => continue,
                Err(err) => return Err(err),
            };
            // Somebody who is in this group, and in nothing else.
            let mut member_of = memberof(&group);
            member_of.insert(group.get_uuid());
            let member = with_memberof(qs, model, member_of, Some(Uuid::new_v4()))?;
            let member =
                Identity::from_impersonate_entry_readwrite(member).project_reauthenticated(now);
            if (or_creates
                && qs
                    .get_accesscontrols()
                    .person_create_permission_check(&member))
                || controls_entry(qs, &member, &views, &CREDENTIAL_ATTRS)?
                || controls_entry(qs, &member, &syncs, &SYNC_ATTRS)?
            {
                groups.push(group);
            } else if reads_mail(qs, &member, &views)? {
                mail_groups.push(group);
            }
        }

        for target in targets.iter().chain(&syncs) {
            if let Some(manager) = referenced(qs, target, Attribute::EntryManagedBy)? {
                if manager.attribute_equality(Attribute::Class, &EntryClass::Group.into()) {
                    groups.push(manager);
                } else {
                    accounts.append(&mut as_target(qs, &manager, &jit_live)?);
                }
            }
        }

        for (groups, accounts) in [
            (&mut groups, &mut accounts),
            (&mut mail_groups, &mut mail_readers),
        ] {
            if groups.is_empty() {
                continue;
            }
            let member_of = groups
                .iter()
                .map(|group| f_eq(Attribute::MemberOf, PartialValue::Refer(group.get_uuid())))
                .collect();
            for member in qs.internal_search(filter!(f_or(member_of)))? {
                if member.attribute_equality(Attribute::Class, &EntryClass::Group.into()) {
                    groups.push(member);
                } else {
                    accounts.append(&mut as_target(qs, &member, &jit_live)?);
                }
            }
        }

        // Whoever can act as the sync account of a helper can take the helper over.
        let known: BTreeSet<Uuid> = syncs.iter().map(|sync| sync.get_uuid()).collect();
        let parents: BTreeSet<Uuid> = groups
            .iter()
            .chain(&accounts)
            .chain(&mail_groups)
            .chain(&mail_readers)
            .filter_map(|entry| entry.get_ava_single_refer(Attribute::SyncParentUuid))
            .filter(|parent| !known.contains(parent))
            .collect();
        for parent in parents {
            match qs.internal_search_uuid(parent) {
                Ok(sync) => syncs.push(sync),
                Err(OperationError::NoMatchingEntries) => {}
                Err(err) => return Err(err),
            }
        }
        Ok(Target {
            views,
            groups,
            accounts,
            mail_groups,
            mail_readers,
            syncs,
        })
    }

    /// Does `ident` control one of the accounts, directly or through one other account or group?
    fn is_controlled_by<'a, T: QueryServerTransactionPrivate<'a>>(
        &self,
        qs: &mut T,
        ident: &Identity,
    ) -> Result<bool, OperationError> {
        if controls_entry(qs, ident, &self.views, &CREDENTIAL_ATTRS)?
            || controls_entry(qs, ident, &self.groups, &GROUP_ATTRS)?
            || controls_entry(qs, ident, &self.mail_groups, &GROUP_ATTRS)?
            || controls_entry(qs, ident, &self.syncs, &SYNC_ATTRS)?
            || reads_mail(qs, ident, &self.views)?
        {
            return Ok(true);
        }
        // Everyone controls their own account.
        let others = |accounts: &[Arc<EntrySealedCommitted>]| -> Vec<_> {
            accounts
                .iter()
                .filter(|account| account.get_uuid() != ident.get_uuid())
                .cloned()
                .collect()
        };
        let accounts = others(&self.accounts);
        let mail_readers = others(&self.mail_readers);
        // See [Self::mail_readers].
        let but_manager: Vec<_> = CREDENTIAL_ATTRS
            .into_iter()
            .filter(|attr| *attr != Attribute::EntryManagedBy)
            .collect();
        Ok(controls_entry(qs, ident, &accounts, &CREDENTIAL_ATTRS)?
            || controls_entry(qs, ident, &mail_readers, &but_manager)?
            || reads_mail(qs, ident, &accounts)?
            || reads_mail(qs, ident, &mail_readers)?)
    }
}

/// Those of `approvers` who are not independent of any ordinary person: just-in-time requests
/// by made-up ones, who belong to nothing but the groups that everybody does.
pub(super) fn never_independent<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    approvers: &BTreeSet<Uuid>,
) -> Result<BTreeSet<Uuid>, OperationError> {
    let Some(model) = approvers.first() else {
        return Ok(BTreeSet::new());
    };
    let now = qs.get_accesscontrols().get_curtime();
    let model = qs.internal_search_uuid(*model)?;
    let everybody = BTreeSet::from([UUID_IDM_ALL_PERSONS, UUID_IDM_ALL_ACCOUNTS]);
    let requester = with_memberof(qs, &model, everybody, Some(Uuid::new_v4()))?;
    conflicting_with(qs, approvers, &[requester], true, now)
}

/// Those of `approvers` who are not independent of `parties`, on a request for
/// `operation_type`. Deleted approvers and parties are left out: the approvals of the former
/// do not count anyway, and a request can not be used without the latter.
pub(super) fn conflicting_approvers<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    approvers: &BTreeSet<Uuid>,
    parties: &BTreeSet<Uuid>,
    operation_type: &ApprovalOperationType,
    now: OffsetDateTime,
) -> Result<BTreeSet<Uuid>, OperationError> {
    if approvers.is_empty() || parties.is_empty() {
        return Ok(BTreeSet::new());
    }
    let parties = parties
        .iter()
        .map(|party| f_eq(Attribute::Uuid, PartialValue::Uuid(*party)))
        .collect();
    let accounts = qs.internal_search(filter!(f_and!([
        f_eq(Attribute::Class, EntryClass::Account.into()),
        f_or(parties)
    ])))?;
    let is_jit = *operation_type == ApprovalOperationType::GroupMembershipJustInTime;
    conflicting_with(qs, approvers, &accounts, is_jit, now)
}

/// See [conflicting_approvers]. `is_jit`: with the rules for just-in-time access.
fn conflicting_with<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    approvers: &BTreeSet<Uuid>,
    parties: &[Arc<EntrySealedCommitted>],
    is_jit: bool,
    now: OffsetDateTime,
) -> Result<BTreeSet<Uuid>, OperationError> {
    let mut conflicting = BTreeSet::new();
    let Some(model) = parties.first() else {
        return Ok(conflicting);
    };
    let target = Target::new(qs, parties, model, is_jit, now)?;
    let mut requesters = Vec::new();
    if is_jit {
        for party in parties {
            requesters.push(as_controller(qs, party, now)?);
        }
    }
    for uuid in approvers {
        let approver = match qs.internal_search_uuid(*uuid) {
            Ok(entry) => entry,
            Err(OperationError::NoMatchingEntries) => continue,
            Err(err) => return Err(err),
        };
        if let Some(reason) = approver_conflict(qs, &approver, &target, &requesters, is_jit, now)? {
            debug!(approver = %uuid, reason, "not an independent approver");
            conflicting.insert(*uuid);
        }
    }
    Ok(conflicting)
}

/// Why `approver` is not independent of the parties `target`, if they are not. `requesters`
/// are those who may not control the account of the approver.
fn approver_conflict<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    approver: &Arc<EntrySealedCommitted>,
    target: &Target,
    requesters: &[Identity],
    is_jit: bool,
    now: OffsetDateTime,
) -> Result<Option<&'static str>, OperationError> {
    let approver_ident = as_controller(qs, approver, now)?;
    if is_jit
        && qs
            .get_accesscontrols()
            .person_create_permission_check(&approver_ident)
    {
        return Ok(Some("the approver may create persons"));
    }
    if target.is_controlled_by(qs, &approver_ident)? {
        return Ok(Some("the approver controls the account of a party"));
    }
    if !requesters.is_empty() {
        let approver = Target::new(qs, std::slice::from_ref(approver), approver, false, now)?;
        for requester in requesters {
            if approver.is_controlled_by(qs, requester)? {
                return Ok(Some("the requester controls the account of the approver"));
            }
        }
    }
    Ok(None)
}
