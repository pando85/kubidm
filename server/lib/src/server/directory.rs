//! Kubidm: people, groups and OAuth2 clients as the pages of the web interface show them: lists one
//! page at a time, one record with what the reader may do to it, and the members of a group.
//!
//! Everything is read with the access of the reader. An entry only counts, and only has a place
//! in a list, if the reader may read its class and its name. A search looks at one attribute at a
//! time, so an entry is only found by what the reader may read of it, and an attribute that they
//! can't read does not hide an entry that matches by another one.
//!
//! The resource limits of the reader's session hold as for every search. A list or a search that
//! goes over them fails with [`OperationError::ResourceLimit`].
//!
//! The names of members and of entry managers are shown even if the reader can't open them, as
//! everywhere: they are part of an attribute that the reader may read.

use crate::plugins::approval_gate::is_high_privilege_group;
use crate::plugins::memberof::get_valid_time_bounded_members;
use crate::prelude::*;
use crate::server::access::{Access, AccessControlsTransaction, AccessEffectivePermission};
use crate::server::time_bounded::{active_grant_end, list_time_bounded_members, longest_grant};
use crypto_glue::{s256::Sha256, traits::Digest};
use kubidm_proto::v1::{JitAccessStatus, TimeBoundedMemberGrantState};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use time::OffsetDateTime;

pub mod access_rules;
pub mod delegations;
pub mod federations;
pub mod oauth2;
pub mod rules;
pub mod scim_targets;
pub mod sign_in_policies;

/// How many entries are asked for in one filter.
const LOOKUP_CHUNK: usize = 32;

/// What can be in a group or manage an entry, and has a page.
const MEMBER_KINDS: [DirectoryKind; 2] = [DirectoryKind::People, DirectoryKind::Groups];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectoryKind {
    People,
    Groups,
    /// OAuth2 clients. See [`oauth2`] for what only they have.
    Clients,
}

impl DirectoryKind {
    fn class(self) -> EntryClass {
        match self {
            DirectoryKind::People => EntryClass::Person,
            DirectoryKind::Groups => EntryClass::Group,
            DirectoryKind::Clients => EntryClass::OAuth2ResourceServer,
        }
    }

    /// What an entry must have, and the reader be able to read, to be in the list.
    fn required(self) -> &'static [Attribute] {
        match self {
            DirectoryKind::People | DirectoryKind::Clients => {
                &[Attribute::Name, Attribute::DisplayName]
            }
            DirectoryKind::Groups => &[Attribute::Name],
        }
    }

    /// Where a search looks, and whether there is an index for it.
    fn matches(self, query: &str) -> Vec<(bool, FC)> {
        let name = f_sub(Attribute::Name, PartialValue::new_iname(query));
        let text = |attr| (false, f_sub(attr, PartialValue::Utf8(query.to_string())));
        match self {
            DirectoryKind::People => vec![
                (true, name),
                (
                    true,
                    f_sub(
                        Attribute::Mail,
                        PartialValue::EmailAddress(query.to_string()),
                    ),
                ),
                text(Attribute::DisplayName),
            ],
            DirectoryKind::Groups => vec![(true, name), text(Attribute::Description)],
            DirectoryKind::Clients => vec![(true, name), text(Attribute::DisplayName)],
        }
    }
}

/// One row of a list. Whatever the reader can't read is `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryRow {
    pub uuid: Uuid,
    pub name: String,
    pub displayname: Option<String>,
    pub mail: Option<String>,
    pub description: Option<String>,
    /// The number of direct members that a group has now. In a list it leaves out those who are in
    /// it through an approved request, which the page of the group has.
    pub members: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryPage<T> {
    pub rows: Vec<T>,
    /// The page that this is, from 1. The last one if a later one was asked for.
    pub page: usize,
    pub pages: usize,
    /// The number of rows on the pages before this one.
    pub before: usize,
    /// The number of rows on all pages.
    pub total: usize,
    /// A search left out display names or descriptions: these have no index for a part of them,
    /// and there are more than the session may look at.
    pub partial: bool,
    /// An access rule only lets the reader see some entries after they confirm that it is them. It
    /// does not say that there are any. Never set for the members of a group.
    pub may_see_more_unlocked: bool,
}

impl<T> DirectoryPage<T> {
    fn cut<S>(mut all: Vec<S>, page: usize, size: usize) -> (Vec<S>, DirectoryPage<T>) {
        let size = size.max(1);
        let total = all.len();
        let pages = total.div_ceil(size).max(1);
        let page = page.clamp(1, pages);
        let before = (page - 1) * size;
        let mut cut = all.split_off(before);
        cut.truncate(size);
        (
            cut,
            DirectoryPage {
                rows: Vec::new(),
                page,
                pages,
                before,
                total,
                partial: false,
                may_see_more_unlocked: false,
            },
        )
    }
}

/// Where a record is in the list of all records of its kind, which is sorted by name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryPosition {
    /// From 1.
    pub index: usize,
    pub total: usize,
    pub previous: Option<(Uuid, String)>,
    pub next: Option<(Uuid, String)>,
}

/// Another entry that a record names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryRef {
    pub uuid: Uuid,
    /// The name, without the domain.
    pub name: String,
    /// The entry, if the reader can open it.
    pub entry: Option<(DirectoryKind, DirectoryRow)>,
}

/// How long someone is in a group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectoryTerm {
    /// Without an end: assigned, or by the rule of the group.
    Lasting,
    /// For a time, see `server::time_bounded`.
    Until(OffsetDateTime),
    /// For a time that has not started: from, until.
    Later(OffsetDateTime, OffsetDateTime),
    /// For a time, through an approved request, see `server::approval::jit`. `None` if the reader
    /// may not see the request, and so not its end.
    Approved(Option<OffsetDateTime>),
}

/// What the reader may do to a record. In a session that can only read, this is what they could
/// do after confirming that it is them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirectoryRights {
    pub name: bool,
    pub description: bool,
    pub add_members: bool,
    pub remove_members: bool,
    pub delete: bool,
    /// Make a link with which a person sets up new credentials to sign in with. The server also
    /// lets those make one who may only change the UNIX password or SSH keys. That does not help
    /// anyone to sign in here, so it does not count.
    pub reset_credentials: bool,
    /// Change the rule of a dynamic group. It is checked when it is written.
    pub rule: bool,
}

/// One person, group or OAuth2 client.
#[derive(Debug, Clone)]
pub struct DirectoryRecord {
    pub row: DirectoryRow,
    pub spn: Option<String>,
    pub mails: Vec<String>,
    /// `Some(None)` if the reader can see that there is none.
    pub managed_by: Option<Option<DirectoryRef>>,
    /// The groups that a person is a direct member of.
    pub groups: Option<Vec<DirectoryRef>>,
    /// The direct members of a group, by uuid, with those whose membership starts later. See
    /// [`QueryServerReadTransaction::directory_members`].
    pub members: Option<BTreeSet<Uuid>>,
    /// How long each of `members` is in this group, or how long this person is in each of
    /// `groups`. What the reader can't know is missing: they need the right to read the members of
    /// a group.
    pub terms: BTreeMap<Uuid, DirectoryTerm>,
    /// The longest membership with an end that this group takes. `None` if it takes none, or if the
    /// reader may not add members.
    pub longest_term: Option<time::Duration>,
    pub rights: DirectoryRights,
    /// It comes from an external sync, which owns most of it.
    pub synced: bool,
    /// It is part of every installation.
    pub builtin: bool,
    /// A rule decides who the members are.
    pub dynamic: bool,
    /// As far as the reader can see. Those who may add members always know: adding one may need
    /// approval.
    pub high_privilege: bool,
}

fn name_of(entry: &EntrySealedCommitted) -> &str {
    entry
        .get_ava_single_iname(Attribute::Name)
        .unwrap_or_default()
}

/// Everyone who is in this group without an end. Members of a dynamic group are in an attribute of
/// their own.
fn members_of<VALID, STATE>(entry: &Entry<VALID, STATE>) -> BTreeSet<Uuid> {
    [Attribute::Member, Attribute::DynMember]
        .into_iter()
        .filter_map(|attr| entry.get_ava_refer(attr))
        .flatten()
        .copied()
        .collect()
}

fn row_of(entry: &EntryReducedCommitted) -> DirectoryRow {
    DirectoryRow {
        uuid: entry.get_uuid(),
        name: entry
            .get_ava_single_iname(Attribute::Name)
            .unwrap_or_default()
            .to_string(),
        displayname: entry
            .get_ava_single_utf8(Attribute::DisplayName)
            .map(str::to_string),
        mail: entry
            .get_ava_mail_primary(Attribute::Mail)
            .map(str::to_string),
        description: entry
            .get_ava_single_utf8(Attribute::Description)
            .map(str::to_string),
        members: None,
    }
}

impl QueryServerReadTransaction<'_> {
    /// All entries of a kind that the reader can see, by name.
    fn directory_all(
        &mut self,
        ident: &Identity,
        kind: DirectoryKind,
        only: Option<FC>,
    ) -> Result<Vec<Arc<EntrySealedCommitted>>, OperationError> {
        let filter = std::iter::once(f_eq(Attribute::Class, kind.class().into()))
            .chain(kind.required().iter().cloned().map(f_pres))
            .chain(only)
            .collect();
        self.ident_search(ident, filter_all!(f_and(filter)))
    }

    /// Leaves in each entry what the reader may read of `attrs`.
    fn directory_reduce(
        &mut self,
        ident: &Identity,
        attrs: &[Attribute],
        entries: Vec<Arc<EntrySealedCommitted>>,
    ) -> Result<Vec<EntryReducedCommitted>, OperationError> {
        let filter = filter_all!(f_pres(Attribute::Class))
            .validate(self.get_schema())
            .map_err(OperationError::SchemaViolation)?;
        let mut se = SearchEvent::new_impersonate(ident, filter.clone(), filter);
        se.attrs = Some(attrs.iter().cloned().collect());
        self.get_accesscontrols()
            .search_filter_entry_attributes(&se, entries)
    }

    /// One page of the entries of a kind that the reader can see, by name. With a `query`, those
    /// that have it in one of the attributes of `DirectoryKind::matches`.
    #[instrument(level = "debug", skip_all)]
    pub fn directory_list(
        &mut self,
        ident: &Identity,
        kind: DirectoryKind,
        query: &str,
        page: usize,
        size: usize,
    ) -> Result<DirectoryPage<DirectoryRow>, OperationError> {
        let query = query.trim();
        let mut partial = false;
        let mut entries = if query.is_empty() {
            self.directory_all(ident, kind, None)?
        } else if let Ok(uuid) = Uuid::parse_str(query) {
            let uuid = f_eq(Attribute::Uuid, PartialValue::Uuid(uuid));
            self.directory_all(ident, kind, Some(uuid))?
        } else {
            let mut found = BTreeMap::new();
            for (indexed, matches) in kind.matches(query) {
                match self.directory_all(ident, kind, Some(matches)) {
                    Err(OperationError::ResourceLimit) if !indexed => partial = true,
                    entries => {
                        found.extend(entries?.into_iter().map(|entry| (entry.get_uuid(), entry)))
                    }
                }
            }
            found.into_values().collect()
        };
        entries.sort_by(|a, b| name_of(a).cmp(name_of(b)));

        let (cut, mut page) = DirectoryPage::cut(entries, page, size);
        page.partial = partial;
        page.may_see_more_unlocked = self.directory_may_see_more_unlocked(ident, kind);
        let attrs: &[Attribute] = match kind {
            DirectoryKind::People => &[Attribute::Name, Attribute::DisplayName, Attribute::Mail],
            DirectoryKind::Groups => &[Attribute::Name, Attribute::Description],
            DirectoryKind::Clients => &[Attribute::Name, Attribute::DisplayName],
        };
        // To tell a group without members from one whose members the reader can't see.
        let counts: BTreeMap<Uuid, usize> = match kind {
            DirectoryKind::People | DirectoryKind::Clients => BTreeMap::new(),
            DirectoryKind::Groups => {
                let now = self.get_accesscontrols().get_curtime();
                let countable = self.directory_readable(ident, &Attribute::Member, &cut)?;
                cut.iter()
                    .filter(|entry| countable.contains(&entry.get_uuid()))
                    .map(|entry| {
                        let mut members = members_of(entry.as_ref());
                        members.extend(get_valid_time_bounded_members(entry, now));
                        (entry.get_uuid(), members.len())
                    })
                    .collect()
            }
        };
        page.rows = self
            .directory_reduce(ident, attrs, cut)?
            .iter()
            .map(|entry| {
                let mut row = row_of(entry);
                row.members = counts.get(&row.uuid).copied();
                row
            })
            .collect();
        Ok(page)
    }

    /// The entries of which the reader may read `attr`, whether they have it or not.
    fn directory_readable(
        &mut self,
        ident: &Identity,
        attr: &Attribute,
        entries: &[Arc<EntrySealedCommitted>],
    ) -> Result<BTreeSet<Uuid>, OperationError> {
        Ok(self
            .get_accesscontrols()
            .effective_permission_check(ident, None, entries)?
            .into_iter()
            .filter(|access| allows(&access.search, attr))
            .map(|access| access.target)
            .collect())
    }

    /// Where the reader finds this entry in the list, and what is next to it.
    #[instrument(level = "debug", skip_all)]
    pub fn directory_position(
        &mut self,
        ident: &Identity,
        kind: DirectoryKind,
        uuid: Uuid,
    ) -> Result<Option<DirectoryPosition>, OperationError> {
        let mut entries = self.directory_all(ident, kind, None)?;
        entries.sort_by(|a, b| name_of(a).cmp(name_of(b)));
        let label = |entry: &Arc<EntrySealedCommitted>| {
            let name = match kind {
                DirectoryKind::People | DirectoryKind::Clients => {
                    entry.get_ava_single_utf8(Attribute::DisplayName)
                }
                DirectoryKind::Groups => None,
            };
            (
                entry.get_uuid(),
                name.unwrap_or_else(|| name_of(entry)).to_string(),
            )
        };
        Ok(entries
            .iter()
            .position(|entry| entry.get_uuid() == uuid)
            .map(|at| DirectoryPosition {
                index: at + 1,
                total: entries.len(),
                previous: at
                    .checked_sub(1)
                    .and_then(|before| entries.get(before))
                    .map(label),
                next: entries.get(at + 1).map(label),
            }))
    }

    /// One person, group or OAuth2 client. One that the reader can't see is reported like one that does not
    /// exist, with [`OperationError::NoMatchingEntries`].
    #[instrument(level = "debug", skip_all)]
    pub fn directory_record(
        &mut self,
        ident: &Identity,
        kind: DirectoryKind,
        uuid: Uuid,
    ) -> Result<DirectoryRecord, OperationError> {
        let uuid_is = f_eq(Attribute::Uuid, PartialValue::Uuid(uuid));
        let found = self.directory_all(ident, kind, Some(uuid_is))?;

        let access = self.get_accesscontrols();
        let may_read = access
            .effective_permission_check(ident, None, &found)?
            .pop()
            .ok_or(OperationError::NoMatchingEntries)?;
        let now = access.get_curtime();
        let may_write = access
            .effective_permission_check(&ident.project_reauthenticated(now), None, &found)?
            .pop()
            .ok_or(OperationError::NoMatchingEntries)?;
        let add_members = allows(&may_write.modify_pres, &Attribute::Member);
        let longest_term = found.first().and_then(|entry| longest_grant(entry));
        let is_gated = found
            .first()
            .is_some_and(|entry| is_high_privilege_group(entry.as_ref()));

        let attrs = [
            Attribute::Class,
            Attribute::Name,
            Attribute::DisplayName,
            Attribute::Spn,
            Attribute::Description,
            Attribute::Mail,
            Attribute::EntryManagedBy,
            Attribute::DirectMemberOf,
            Attribute::MemberOf,
            Attribute::Member,
            Attribute::DynMember,
        ];
        let entry = self
            .directory_reduce(ident, &attrs, found)?
            .pop()
            .ok_or(OperationError::NoMatchingEntries)?;

        let refers = |attr: Attribute| entry.get_ava_refer(attr).cloned().unwrap_or_default();
        let is = |class: EntryClass| entry.attribute_equality(Attribute::Class, &class.into());
        let readable = |attr: Attribute| allows(&may_read.search, &attr);

        let high_privilege = uuid == UUID_IDM_HIGH_PRIVILEGE
            || (add_members && is_gated)
            || refers(Attribute::MemberOf).contains(&UUID_IDM_HIGH_PRIVILEGE);

        let mut terms = BTreeMap::new();
        let members = if kind == DirectoryKind::Groups && readable(Attribute::Member) {
            let lasting = members_of(&entry);
            terms.extend(lasting.iter().map(|uuid| (*uuid, DirectoryTerm::Lasting)));
            for (member, term) in self.directory_temporary(ident, uuid, high_privilege, now)? {
                terms.entry(member).or_insert(term);
            }
            Some(terms.keys().copied().collect::<BTreeSet<_>>())
        } else {
            None
        };
        let managed_by = readable(Attribute::EntryManagedBy)
            .then(|| {
                let manager = entry.get_ava_single_refer(Attribute::EntryManagedBy);
                self.directory_refs(ident, &manager.into_iter().collect())
            })
            .transpose()?
            .map(|mut refs| refs.pop());
        let groups = (kind == DirectoryKind::People && readable(Attribute::DirectMemberOf))
            .then(|| self.directory_refs(ident, &refers(Attribute::DirectMemberOf)))
            .transpose()?;
        if let Some(groups) = &groups {
            terms = self.directory_terms(ident, uuid, groups, now)?;
        }

        let changes =
            |attr| allows(&may_write.modify_pres, &attr) && allows(&may_write.modify_rem, &attr);
        let resets = |attr: Attribute| allows(&may_write.search, &attr) && changes(attr);
        let mut row = row_of(&entry);
        row.members = members.as_ref().map(|_| {
            terms
                .values()
                .filter(|term| !matches!(term, DirectoryTerm::Later(..)))
                .count()
        });
        // The primary address first.
        let mut mails: Vec<String> = entry
            .get_ava_iter_mail(Attribute::Mail)
            .map(|mails| mails.map(str::to_string).collect())
            .unwrap_or_default();
        mails.sort_by_key(|mail| Some(mail) != row.mail.as_ref());

        Ok(DirectoryRecord {
            spn: entry.get_ava_single_proto_string(Attribute::Spn),
            mails,
            managed_by,
            groups,
            members,
            terms,
            longest_term: longest_term.filter(|_| add_members),
            rights: DirectoryRights {
                name: changes(Attribute::Name),
                description: changes(Attribute::Description),
                add_members,
                remove_members: allows(&may_write.modify_rem, &Attribute::Member),
                delete: may_write.delete,
                reset_credentials: kind == DirectoryKind::People
                    && is(EntryClass::Account)
                    && [
                        Attribute::PrimaryCredential,
                        Attribute::PassKeys,
                        Attribute::AttestedPasskeys,
                    ]
                    .into_iter()
                    .any(resets),
                rule: is(EntryClass::DynGroup) && changes(Attribute::DynGroupFilter),
            },
            synced: is(EntryClass::SyncObject),
            builtin: is(EntryClass::Builtin) || uuid <= UUID_ANONYMOUS,
            dynamic: is(EntryClass::DynGroup),
            high_privilege,
            row,
        })
    }

    /// Who is in this group for a time, now or later. Fails if the reader can't read its members.
    fn directory_temporary(
        &mut self,
        ident: &Identity,
        group: Uuid,
        high_privilege: bool,
        now: OffsetDateTime,
    ) -> Result<Vec<(Uuid, DirectoryTerm)>, OperationError> {
        let mut found: Vec<_> = list_time_bounded_members(self, ident, group, now)?
            .into_iter()
            .filter_map(|grant| {
                let term = match grant.state? {
                    TimeBoundedMemberGrantState::Active => DirectoryTerm::Until(grant.valid_until),
                    TimeBoundedMemberGrantState::Pending => {
                        DirectoryTerm::Later(grant.valid_from?, grant.valid_until)
                    }
                    // These make nobody a member.
                    TimeBoundedMemberGrantState::Expired
                    | TimeBoundedMemberGrantState::Suppressed
                    | TimeBoundedMemberGrantState::Unknown => return None,
                };
                Some((grant.member, term))
            })
            .collect();
        if high_privilege {
            found.extend(
                self.directory_approved(ident)?
                    .into_iter()
                    .filter(|(target, _, _)| *target == group)
                    .map(|(_, member, until)| (member, DirectoryTerm::Approved(Some(until)))),
            );
        }
        Ok(found)
    }

    /// The memberships of high privilege groups through approved requests that the reader may see:
    /// the group, the member and the end.
    fn directory_approved(
        &mut self,
        ident: &Identity,
    ) -> Result<Vec<(Uuid, Uuid, OffsetDateTime)>, OperationError> {
        let requests = match self.jit_access_list(ident) {
            // Only people can read requests.
            Err(OperationError::AccessDenied) => return Ok(Vec::new()),
            requests => requests?,
        };
        Ok(requests
            .into_iter()
            .filter(|request| request.status == JitAccessStatus::Active)
            .filter_map(|request| Some((request.group?, request.requester?, request.valid_until?)))
            .collect())
    }

    /// How long this person is in each of these groups, for those whose members the reader can read.
    fn directory_terms(
        &mut self,
        ident: &Identity,
        person: Uuid,
        groups: &[DirectoryRef],
        now: OffsetDateTime,
    ) -> Result<BTreeMap<Uuid, DirectoryTerm>, OperationError> {
        let open: Vec<_> = groups
            .iter()
            .filter(|group| group.entry.is_some())
            .map(|group| f_eq(Attribute::Uuid, PartialValue::Uuid(group.uuid)))
            .collect();
        let mut entries = Vec::with_capacity(open.len());
        for chunk in open.chunks(LOOKUP_CHUNK) {
            let any_of = f_or(chunk.to_vec());
            entries.extend(self.directory_all(ident, DirectoryKind::Groups, Some(any_of))?);
        }
        let readable = self.directory_readable(ident, &Attribute::Member, &entries)?;
        entries.retain(|entry| readable.contains(&entry.get_uuid()));

        let approved = if entries
            .iter()
            .any(|entry| is_high_privilege_group(entry.as_ref()))
        {
            self.directory_approved(ident)?
        } else {
            Vec::new()
        };
        Ok(entries
            .iter()
            .filter_map(|entry| {
                let group = entry.get_uuid();
                let term = if members_of(entry.as_ref()).contains(&person) {
                    DirectoryTerm::Lasting
                } else if is_high_privilege_group(entry.as_ref()) {
                    let until = approved
                        .iter()
                        .find(|(target, member, _)| *target == group && *member == person)
                        .map(|(_, _, until)| *until);
                    DirectoryTerm::Approved(until)
                } else {
                    DirectoryTerm::Until(active_grant_end(entry, person, now)?)
                };
                Some((group, term))
            })
            .collect())
    }

    /// Whether there is a group that the reader can see and may add members to, after confirming that
    /// it is them. If there are more groups than the session may look at, the answer is yes, and
    /// adding someone checks it.
    #[instrument(level = "debug", skip_all)]
    pub fn directory_may_add_to_groups(
        &mut self,
        ident: &Identity,
    ) -> Result<bool, OperationError> {
        let groups = match self.directory_all(ident, DirectoryKind::Groups, None) {
            Err(OperationError::ResourceLimit) => return Ok(true),
            groups => groups?,
        };
        let access = self.get_accesscontrols();
        let ident = ident.project_reauthenticated(access.get_curtime());
        for chunk in groups.chunks(LOOKUP_CHUNK) {
            let found = access
                .effective_permission_check(&ident, None, chunk)?
                .iter()
                .zip(chunk)
                .any(|(may, group)| {
                    allows(&may.modify_pres, &Attribute::Member)
                        && !group.attribute_equality(Attribute::Class, &EntryClass::DynGroup.into())
                });
            if found {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// One page of these entries, by name.
    #[instrument(level = "debug", skip_all)]
    pub fn directory_members(
        &mut self,
        ident: &Identity,
        members: &BTreeSet<Uuid>,
        page: usize,
        size: usize,
    ) -> Result<DirectoryPage<DirectoryRef>, OperationError> {
        let (cut, mut page) = DirectoryPage::cut(self.directory_names(members)?, page, size);
        page.rows = self.directory_open(ident, cut, &MEMBER_KINDS)?;
        Ok(page)
    }

    fn directory_refs(
        &mut self,
        ident: &Identity,
        uuids: &BTreeSet<Uuid>,
    ) -> Result<Vec<DirectoryRef>, OperationError> {
        let names = self.directory_names(uuids)?;
        self.directory_open(ident, names, &MEMBER_KINDS)
    }

    fn directory_names(
        &mut self,
        uuids: &BTreeSet<Uuid>,
    ) -> Result<Vec<(String, Uuid)>, OperationError> {
        let mut names = uuids
            .iter()
            .map(|uuid| {
                let name = self.uuid_to_spn(*uuid)?.map_or_else(
                    || uuid.to_string(),
                    |spn| {
                        let spn = spn.to_proto_string_clone();
                        spn.split('@').next().unwrap_or_default().to_string()
                    },
                );
                Ok((name, *uuid))
            })
            .collect::<Result<Vec<_>, OperationError>>()?;
        names.sort();
        Ok(names)
    }

    /// Adds the entry to each name whose page the reader can open.
    fn directory_open(
        &mut self,
        ident: &Identity,
        names: Vec<(String, Uuid)>,
        kinds: &[DirectoryKind],
    ) -> Result<Vec<DirectoryRef>, OperationError> {
        let mut open = BTreeMap::new();
        for &kind in kinds {
            for chunk in names.chunks(LOOKUP_CHUNK) {
                let uuids = chunk
                    .iter()
                    .map(|(_, uuid)| f_eq(Attribute::Uuid, PartialValue::Uuid(*uuid)))
                    .collect();
                let found = self.directory_all(ident, kind, Some(f_or(uuids)))?;
                let attrs = [
                    Attribute::Name,
                    Attribute::DisplayName,
                    Attribute::Description,
                ];
                for entry in self.directory_reduce(ident, &attrs, found)? {
                    open.insert(entry.get_uuid(), (kind, row_of(&entry)));
                }
            }
        }
        Ok(names
            .into_iter()
            .map(|(name, uuid)| DirectoryRef {
                uuid,
                name,
                entry: open.remove(&uuid),
            })
            .collect())
    }

    /// Whether some access control profile lets the reader make an entry of this kind, for some
    /// values of its attributes. Creating it checks the values too.
    pub fn directory_may_create(&self, ident: &Identity, kind: DirectoryKind) -> bool {
        self.get_accesscontrols()
            .create_class_permission_check(ident, &kind.class())
    }
}

pub(super) fn allows(access: &Access, attr: &Attribute) -> bool {
    match access {
        Access::Grant => true,
        Access::Deny => false,
        Access::Allow(attrs) => attrs.contains(attr),
    }
}

/// Replacing the value of `attr` takes both rights.
fn replaces(may: &AccessEffectivePermission, attr: &Attribute) -> bool {
    allows(&may.modify_pres, attr) && allows(&may.modify_rem, attr)
}

/// Another value after every change of `attrs`, so that nobody changes what they did not see. It is
/// made of the time of the changes and not of the values, and says nothing about these. Replication
/// keeps the times, so it is the same on every server.
pub(super) fn changes_id(entry: &EntrySealedCommitted, attrs: &[Attribute]) -> String {
    let mut hasher = Sha256::new();
    for attr in attrs {
        hasher.update(attr.as_str().as_bytes());
        if let Some(cid) = entry.get_changestate().get_attr_cid(attr) {
            hasher.update(cid.to_string().as_bytes());
        }
    }
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    const GROUP: Uuid = Uuid::from_u128(0x2f1d_0000_0000_4000_8000_0000_0000_0001);
    const ADA: Uuid = Uuid::from_u128(0x2f1d_0000_0000_4000_8000_0000_0000_0002);
    const BEN: Uuid = Uuid::from_u128(0x2f1d_0000_0000_4000_8000_0000_0000_0003);
    const PEOPLE_ADMIN: Uuid = Uuid::from_u128(0x2f1d_0000_0000_4000_8000_0000_0000_0004);
    const SYNC: Uuid = Uuid::from_u128(0x2f1d_0000_0000_4000_8000_0000_0000_0007);
    const SYNCED: Uuid = Uuid::from_u128(0x2f1d_0000_0000_4000_8000_0000_0000_0008);
    const GROUP_ADMIN: Uuid = Uuid::from_u128(0x2f1d_0000_0000_4000_8000_0000_0000_0005);
    const ACCESS_ADMIN: Uuid = Uuid::from_u128(0x2f1d_0000_0000_4000_8000_0000_0000_0009);
    const MANAGER: Uuid = Uuid::from_u128(0x2f1d_0000_0000_4000_8000_0000_0000_0006);

    fn person(name: &str, displayname: &str, uuid: Uuid) -> EntryInitNew {
        entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname(name)),
            (Attribute::DisplayName, Value::new_utf8s(displayname)),
            (Attribute::Uuid, Value::Uuid(uuid))
        )
    }

    async fn setup(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        let mut txn = server.write(ct).await.expect("txn");
        let mut ben = person("ben", "Benedikt", BEN);
        ben.add_ava(
            Attribute::Mail,
            Value::new_email_address_primary_s("office@example.com").expect("mail"),
        );
        txn.internal_create(vec![
            person("ada", "Ada Example", ADA),
            ben,
            person("people_admin", "People Admin", PEOPLE_ADMIN),
            person("group_admin", "Group Admin", GROUP_ADMIN),
            person("manager", "Manager", MANAGER),
            person("access_admin", "Access Admin", ACCESS_ADMIN),
            entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Group.to_value()),
                (Attribute::Name, Value::new_iname("wiki_editors")),
                (
                    Attribute::Description,
                    Value::new_utf8s("Can write articles")
                ),
                (Attribute::Uuid, Value::Uuid(GROUP)),
                (Attribute::EntryManagedBy, Value::Refer(MANAGER)),
                (Attribute::Member, Value::ReferN(ADA)),
                (Attribute::Member, Value::ReferN(BEN))
            ),
        ])
        .expect("create");
        txn.internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::SyncAccount.to_value()),
            (Attribute::Name, Value::new_iname("sync")),
            (Attribute::Uuid, Value::Uuid(SYNC))
        )])
        .expect("create");
        txn.internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Class, EntryClass::SyncObject.to_value()),
            (Attribute::SyncParentUuid, Value::Refer(SYNC)),
            (Attribute::Name, Value::new_iname("synced")),
            (Attribute::Uuid, Value::Uuid(SYNCED))
        )])
        .expect("create");
        for (group, member) in [
            (UUID_IDM_PEOPLE_ADMINS, PEOPLE_ADMIN),
            (UUID_IDM_GROUP_ADMINS, GROUP_ADMIN),
            (UUID_IDM_ACCESS_CONTROL_ADMINS, ACCESS_ADMIN),
        ] {
            txn.internal_modify_uuid(
                group,
                &ModifyList::new_append(Attribute::Member, Value::ReferN(member)),
            )
            .expect("modify");
        }
        txn.commit().expect("commit");
    }

    fn reader(txn: &mut QueryServerReadTransaction, uuid: Uuid) -> Identity {
        let entry = txn.internal_search_uuid(uuid).expect("entry");
        Identity::from_impersonate_entry_readonly(entry)
    }

    fn names(page: &DirectoryPage<DirectoryRow>) -> Vec<&str> {
        page.rows.iter().map(|row| row.name.as_str()).collect()
    }

    #[qs_test]
    async fn test_directory_only_what_the_reader_can_see(server: &QueryServer) {
        setup(server).await;
        let mut txn = server.read().await.expect("txn");

        // Someone without rights sees themselves, and no trace of others: not in the counts, not
        // by searching for them, not by their uuid.
        let ada = reader(&mut txn, ADA);
        let people = DirectoryKind::People;
        let all = txn.directory_list(&ada, people, "", 1, 50).expect("list");
        assert_eq!((names(&all), all.total, all.pages), (vec!["ada"], 1, 1));
        for query in ["ben", "Benedikt", "office@example.com", &BEN.to_string()] {
            let found = txn
                .directory_list(&ada, people, query, 1, 50)
                .expect("search");
            assert_eq!(found.total, 0, "{query}");
        }
        assert_eq!(txn.directory_position(&ada, people, BEN), Ok(None));
        for missing in [BEN, Uuid::new_v4()] {
            assert_eq!(
                txn.directory_record(&ada, people, missing).err(),
                Some(OperationError::NoMatchingEntries)
            );
        }

        // Managing people gives no right to read groups.
        let admin = reader(&mut txn, PEOPLE_ADMIN);
        let groups = txn
            .directory_list(&admin, DirectoryKind::Groups, "", 1, 50)
            .expect("list");
        assert_eq!(groups.total, 0);
        assert_eq!(
            txn.directory_record(&admin, DirectoryKind::Groups, GROUP)
                .err(),
            Some(OperationError::NoMatchingEntries)
        );
        // The names of the groups of a person are part of the person, but have no link.
        let record = txn.directory_record(&admin, people, ADA).expect("record");
        let groups = record.groups.expect("groups");
        assert!(groups.contains(&DirectoryRef {
            uuid: GROUP,
            name: "wiki_editors".to_string(),
            entry: None
        }));
        assert!(groups.iter().all(|group| group.entry.is_none()));
        assert!(record.rights.delete);
    }

    #[qs_test]
    async fn test_directory_search_and_pages(server: &QueryServer) {
        setup(server).await;
        let mut txn = server.read().await.expect("txn");
        let admin = reader(&mut txn, PEOPLE_ADMIN);
        let people = DirectoryKind::People;

        let all = txn.directory_list(&admin, people, "", 1, 50).expect("list");
        let mut sorted = names(&all);
        sorted.sort_unstable();
        assert_eq!(names(&all), sorted);
        assert_eq!(all.total, 6);

        let second = txn.directory_list(&admin, people, "", 2, 2).expect("list");
        assert_eq!(second.rows, all.rows[2..4]);
        assert_eq!((second.page, second.pages, second.before), (2, 3, 2));
        // There is no page 9.
        let last = txn.directory_list(&admin, people, "", 9, 2).expect("list");
        assert_eq!(last.rows, all.rows[4..]);
        assert_eq!(last.page, 3);

        // By username, name and address, in any case.
        for query in ["BEN", "nedik", "Office@", " ben ", &BEN.to_string()] {
            let found = txn
                .directory_list(&admin, people, query, 1, 50)
                .expect("search");
            assert_eq!(names(&found), ["ben"], "{query}");
            assert!(!found.partial);
        }
        let ben = txn.directory_list(&admin, people, "ben", 1, 50).expect("");
        assert_eq!(ben.rows[0].mail.as_deref(), Some("office@example.com"));

        let position = txn
            .directory_position(&admin, people, BEN)
            .expect("position")
            .expect("not in the list");
        assert_eq!((position.index, position.total), (3, 6));
        assert_eq!(position.previous, Some((ADA, "Ada Example".to_string())));
        assert!(position.next.is_some());

        let group_admin = reader(&mut txn, GROUP_ADMIN);
        let groups = DirectoryKind::Groups;
        for query in ["wiki", "ARTICLES"] {
            let found = txn
                .directory_list(&group_admin, groups, query, 1, 50)
                .expect("search");
            assert_eq!(names(&found), ["wiki_editors"], "{query}");
            assert_eq!(found.rows[0].members, Some(2));
        }

        // The limits of the session hold.
        let mut limited = reader(&mut txn, PEOPLE_ADMIN);
        limited.limits_mut().search_max_results = 3;
        assert_eq!(
            txn.directory_list(&limited, people, "", 1, 50),
            Err(OperationError::ResourceLimit)
        );
        assert_eq!(
            txn.directory_list(&limited, people, "ben", 1, 50)
                .map(|found| found.total),
            Ok(1)
        );
        // There is no index for a part of a display name. Without it, the rest is still found.
        limited.limits_mut().search_max_filter_test = 3;
        for (query, total) in [("ben", 1), ("office@", 1), ("nedikt", 0)] {
            let found = txn
                .directory_list(&limited, people, query, 1, 50)
                .expect("search");
            assert_eq!((found.total, found.partial), (total, true), "{query}");
        }
    }

    #[qs_test]
    async fn test_directory_rights(server: &QueryServer) {
        setup(server).await;
        let mut txn = server.read().await.expect("txn");
        let groups = DirectoryKind::Groups;

        // These sessions can only read. The rights are those after confirming.
        let admin = reader(&mut txn, GROUP_ADMIN);
        let record = txn.directory_record(&admin, groups, GROUP).expect("group");
        assert_eq!(
            record.rights,
            DirectoryRights {
                name: true,
                description: true,
                add_members: true,
                remove_members: true,
                delete: true,
                reset_credentials: false,
                rule: false
            }
        );
        assert!(!record.builtin && !record.synced && !record.dynamic && !record.high_privilege);

        let managed_by = record.managed_by.flatten().expect("manager");
        assert_eq!(
            (managed_by.name.as_str(), managed_by.uuid),
            ("manager", MANAGER)
        );

        let members = record.members.expect("members");
        let page = txn
            .directory_members(&admin, &members, 1, 1)
            .expect("members");
        assert_eq!((page.total, page.pages), (2, 2));
        // The group admin can't read people, but the group names them.
        assert_eq!(
            (page.rows[0].name.as_str(), page.rows[0].uuid),
            ("ada", ADA)
        );
        assert_eq!(page.rows[0].entry, None);

        // The entry manager can't rename or delete it.
        let manager = reader(&mut txn, MANAGER);
        let record = txn
            .directory_record(&manager, groups, GROUP)
            .expect("group");
        assert!(record.rights.add_members && record.rights.remove_members);
        assert!(!record.rights.name && !record.rights.delete);

        // Group admins don't see high privilege groups. Who sees one may not change it for that.
        assert_eq!(
            txn.directory_record(&admin, groups, UUID_IDM_ADMINS).err(),
            Some(OperationError::NoMatchingEntries)
        );
        let access_admin = reader(&mut txn, ACCESS_ADMIN);
        let record = txn
            .directory_record(&access_admin, groups, UUID_IDM_ADMINS)
            .expect("group");
        assert!(record.high_privilege && record.builtin);
        assert_eq!(record.rights, DirectoryRights::default());

        // An external sync owns this one.
        let record = txn.directory_record(&admin, groups, SYNCED).expect("group");
        assert!(record.synced);
        assert_eq!(record.rights, DirectoryRights::default());

        let record = txn
            .directory_record(&admin, groups, UUID_IDM_ALL_PERSONS)
            .expect("group");
        assert!(record.dynamic);
        assert!(record.members.expect("members").contains(&ADA));

        let mut may_create = |uuid, kind| {
            let ident = reader(&mut txn, uuid);
            txn.directory_may_create(&ident, kind)
        };
        assert!(may_create(PEOPLE_ADMIN, DirectoryKind::People));
        assert!(!may_create(PEOPLE_ADMIN, groups));
        assert!(may_create(GROUP_ADMIN, groups));
        assert!(!may_create(GROUP_ADMIN, DirectoryKind::People));
        assert!(!may_create(ADA, groups) && !may_create(ADA, DirectoryKind::People));

        let mut may_add = |uuid| {
            let ident = reader(&mut txn, uuid);
            txn.directory_may_add_to_groups(&ident)
        };
        // Managing people gives no right to read groups.
        for (uuid, expected) in [
            (GROUP_ADMIN, true),
            (MANAGER, true),
            // Their group manages some of the built-in ones.
            (ACCESS_ADMIN, true),
            (PEOPLE_ADMIN, false),
            (ADA, false),
        ] {
            assert_eq!(may_add(uuid), Ok(expected), "{uuid}");
        }

        // Someone's own page, and those of others.
        let mut may_reset = |uuid, target| {
            let ident = reader(&mut txn, uuid);
            txn.directory_record(&ident, DirectoryKind::People, target)
                .map(|record| record.rights.reset_credentials)
        };
        assert_eq!(may_reset(PEOPLE_ADMIN, ADA), Ok(true));
        assert_eq!(may_reset(ADA, ADA), Ok(true));
        assert_eq!(
            may_reset(GROUP_ADMIN, ADA),
            Err(OperationError::NoMatchingEntries)
        );
    }

    #[qs_test]
    async fn test_directory_terms(server: &QueryServer) {
        setup(server).await;
        let ct = duration_from_epoch_now();
        let now = OffsetDateTime::UNIX_EPOCH + ct;
        let hours = time::Duration::hours;
        let groups = DirectoryKind::Groups;

        let mut txn = server.write(ct).await.expect("txn");
        let admin = Identity::from_impersonate_entry_readwrite(
            txn.internal_search_uuid(GROUP_ADMIN).expect("entry"),
        );
        txn.internal_modify_uuid(
            GROUP,
            &ModifyList::new_list(vec![
                Modify::Present(Attribute::Class, EntryClass::TimeBoundedGrant.to_value()),
                Modify::Present(Attribute::MaxGrantDuration, Value::Uint32(7200)),
                Modify::Removed(Attribute::Member, PartialValue::Refer(BEN)),
            ]),
        )
        .expect("modify");
        for (member, from, until) in [
            // Also a member without an end, which counts.
            (ADA, None, now + hours(1)),
            (BEN, None, now + hours(2)),
            (MANAGER, Some(now + hours(1)), now + hours(2)),
        ] {
            txn.grant_time_bounded_member(&admin, GROUP, member, from, until)
                .expect("grant");
        }
        txn.internal_modify_uuid(
            UUID_IDM_PEOPLE_ADMINS,
            &ModifyList::new_append(Attribute::Member, Value::ReferN(GROUP_ADMIN)),
        )
        .expect("modify");
        txn.commit().expect("commit");

        let mut txn = server.read().await.expect("txn");
        let admin = reader(&mut txn, GROUP_ADMIN);
        let record = txn.directory_record(&admin, groups, GROUP).expect("group");
        assert_eq!(
            record.terms,
            BTreeMap::from([
                (ADA, DirectoryTerm::Lasting),
                (BEN, DirectoryTerm::Until(now + hours(2))),
                (
                    MANAGER,
                    DirectoryTerm::Later(now + hours(1), now + hours(2))
                ),
            ])
        );
        // Everyone is listed, but only those who are members now count, as in the list.
        assert_eq!(record.members.map(|members| members.len()), Some(3));
        assert_eq!(record.row.members, Some(2));
        let list = txn
            .directory_list(&admin, groups, "wiki_editors", 1, 50)
            .expect("list");
        assert_eq!(list.rows[0].members, Some(2));
        assert_eq!(record.longest_term, Some(hours(2)));

        // Groups that take none, or not from this reader.
        for (uuid, group) in [
            (GROUP_ADMIN, SYNCED),
            (GROUP_ADMIN, UUID_IDM_ALL_PERSONS),
            (ACCESS_ADMIN, GROUP),
            (ACCESS_ADMIN, UUID_IDM_ADMINS),
        ] {
            let ident = reader(&mut txn, uuid);
            let record = txn.directory_record(&ident, groups, group).expect("group");
            assert_eq!(record.longest_term, None, "{group}");
        }

        // On the page of a person, for the groups that the reader can read.
        let mut term_of = |person| {
            txn.directory_record(&admin, DirectoryKind::People, person)
                .expect("person")
                .terms
                .get(&GROUP)
                .copied()
        };
        assert_eq!(term_of(ADA), Some(DirectoryTerm::Lasting));
        assert_eq!(term_of(BEN), Some(DirectoryTerm::Until(now + hours(2))));
        // Not a member yet.
        assert_eq!(term_of(MANAGER), None);
        // Someone may see that a person is in a group, but not for how long.
        let people_admin = reader(&mut txn, PEOPLE_ADMIN);
        let record = txn
            .directory_record(&people_admin, DirectoryKind::People, BEN)
            .expect("person");
        let named = record.groups.unwrap_or_default();
        assert!(named.iter().any(|group| group.uuid == GROUP));
        assert_eq!(record.terms.get(&GROUP), None);
    }
}
