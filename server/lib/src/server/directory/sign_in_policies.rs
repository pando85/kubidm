//! Kubidm: what the pages of the sign-in policies show, and how they change one. See
//! [`crate::idm::signin_policy`] for what a policy does.
//!
//! A policy is only shown to who can read all of it. Otherwise the page would leave out a
//! requirement, or would change one that the reader never saw.
//!
//! A change is made with the access of the reader, in one transaction with the check that the policy
//! still is as their page said.

use super::{changes_id, replaces, DirectoryKind, DirectoryRef};
use crate::event::{CreateEvent, DeleteEvent};
use crate::idm::signin_policy::source_address;
use crate::prelude::*;
use crate::server::access::AccessControlsTransaction;
use crate::value::CredentialType;
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;

/// All that a policy is made of, and what a reader must be able to read to see it.
pub(crate) static SHOWN: [Attribute; 10] = [
    Attribute::Class,
    Attribute::Name,
    Attribute::Description,
    Attribute::SignInPolicyClient,
    Attribute::SignInPolicyGroup,
    Attribute::SignInPolicyCredentialTypeMinimum,
    Attribute::SignInPolicyMaxAuthAge,
    Attribute::SignInPolicySourceCidr,
    Attribute::SignInPolicyTimeWindow,
    Attribute::SignInPolicyReportOnly,
];

/// What the form of a policy has. Whether it only reports is switched on its own.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignInPolicySettings {
    pub name: String,
    pub description: Option<String>,
    /// Without one, the policy does nothing.
    pub clients: BTreeSet<Uuid>,
    /// Without one, the policy is for all accounts.
    pub groups: BTreeSet<Uuid>,
    pub minimum: Option<CredentialType>,
    /// In seconds.
    pub max_auth_age: Option<u32>,
    /// Without one, every network is fine.
    pub networks: BTreeSet<String>,
    /// Without one, every time is fine.
    pub windows: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectorySignInPolicy {
    pub uuid: Uuid,
    pub settings: SignInPolicySettings,
    /// The same as in the settings, by name.
    pub clients: Vec<DirectoryRef>,
    pub groups: Vec<DirectoryRef>,
    pub report_only: bool,
}

/// A policy with what the reader may do to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectorySignInPolicyDetail {
    pub shown: DirectorySignInPolicy,
    /// Another value after every change of the policy.
    pub seen: String,
    /// The reader may change every setting, now or after confirming that it is them.
    pub may_change: bool,
    /// The same, without confirming first.
    pub change_now: bool,
    pub may_delete: bool,
    pub delete_now: bool,
    /// From where the server gets the requests of the reader. This is what the networks of a policy
    /// are compared with.
    pub reader_address: Option<IpAddr>,
    /// The groups that the reader is in, to tell them that a policy is for them too.
    pub reader_groups: BTreeSet<Uuid>,
}

/// The entries behind the names of a form.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignInPolicyNames {
    pub clients: BTreeSet<Uuid>,
    pub groups: BTreeSet<Uuid>,
    /// Nothing has these names, or something else has.
    pub unknown_clients: Vec<String>,
    pub unknown_groups: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignInPolicyChange {
    Settings(Box<SignInPolicySettings>),
    /// Whether it only reports, or refuses sign-ins.
    ReportOnly(bool),
    Delete,
}

#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignInPolicyChanged {
    Done,
    /// Someone changed the policy since the caller looked at it, so nothing was done.
    Conflict,
}

impl SignInPolicySettings {
    fn of<VALID, STATE>(entry: &Entry<VALID, STATE>) -> Self {
        let uuids = |attr| entry.get_ava_refer(attr).cloned().unwrap_or_default();
        let texts = |attr| {
            entry
                .get_ava_iter_iutf8(attr)
                .into_iter()
                .flatten()
                .map(str::to_string)
                .collect()
        };
        SignInPolicySettings {
            name: entry
                .get_ava_single_iname(Attribute::Name)
                .unwrap_or_default()
                .to_string(),
            description: entry
                .get_ava_single_utf8(Attribute::Description)
                .map(str::to_string),
            clients: uuids(Attribute::SignInPolicyClient),
            groups: uuids(Attribute::SignInPolicyGroup),
            minimum: entry
                .get_ava_single_credential_type(Attribute::SignInPolicyCredentialTypeMinimum),
            max_auth_age: entry.get_ava_single_uint32(Attribute::SignInPolicyMaxAuthAge),
            networks: texts(Attribute::SignInPolicySourceCidr),
            windows: texts(Attribute::SignInPolicyTimeWindow),
        }
    }

    /// As the server stores them, so that what stays the same is not a change.
    fn normal(&self) -> Self {
        let lower = |values: &BTreeSet<String>| {
            values
                .iter()
                .map(|value| value.trim().to_lowercase())
                .collect()
        };
        SignInPolicySettings {
            name: self.name.trim().to_lowercase(),
            networks: lower(&self.networks),
            windows: lower(&self.windows),
            ..self.clone()
        }
    }

    fn changed(&self, new: &Self) -> Vec<Attribute> {
        [
            (Attribute::Name, self.name != new.name),
            (Attribute::Description, self.description != new.description),
            (Attribute::SignInPolicyClient, self.clients != new.clients),
            (Attribute::SignInPolicyGroup, self.groups != new.groups),
            (
                Attribute::SignInPolicyCredentialTypeMinimum,
                self.minimum != new.minimum,
            ),
            (
                Attribute::SignInPolicyMaxAuthAge,
                self.max_auth_age != new.max_auth_age,
            ),
            (
                Attribute::SignInPolicySourceCidr,
                self.networks != new.networks,
            ),
            (
                Attribute::SignInPolicyTimeWindow,
                self.windows != new.windows,
            ),
        ]
        .into_iter()
        .filter_map(|(attr, is_changed)| is_changed.then_some(attr))
        .collect()
    }

    /// The values of each attribute. An attribute without one is not set.
    fn values(&self) -> [(Attribute, Vec<Value>); 8] {
        let refers = |uuids: &BTreeSet<Uuid>| uuids.iter().copied().map(Value::ReferN).collect();
        let texts =
            |texts: &BTreeSet<String>| texts.iter().map(|text| Value::new_iutf8n(text)).collect();
        [
            (Attribute::Name, vec![Value::new_iname(&self.name)]),
            (
                Attribute::Description,
                self.description
                    .iter()
                    .map(|text| Value::new_utf8(text.clone()))
                    .collect(),
            ),
            (Attribute::SignInPolicyClient, refers(&self.clients)),
            (Attribute::SignInPolicyGroup, refers(&self.groups)),
            (
                Attribute::SignInPolicyCredentialTypeMinimum,
                self.minimum
                    .into_iter()
                    .map(Value::CredentialType)
                    .collect(),
            ),
            (
                Attribute::SignInPolicyMaxAuthAge,
                self.max_auth_age.into_iter().map(Value::Uint32).collect(),
            ),
            (Attribute::SignInPolicySourceCidr, texts(&self.networks)),
            (Attribute::SignInPolicyTimeWindow, texts(&self.windows)),
        ]
    }
}

/// A policy that its reader can read all of. The last term is always true, but it names every
/// attribute, so a policy with one that is hidden from them is not found.
fn whole_policy(uuid: Option<Uuid>) -> Filter<FilterInvalid> {
    let class = f_eq(Attribute::Class, EntryClass::SignInPolicy.into());
    let named = std::iter::once(class.clone())
        .chain(SHOWN.iter().cloned().map(f_pres))
        .collect();
    let mut terms = vec![class, f_pres(Attribute::Name), f_or(named)];
    terms.extend(uuid.map(|uuid| f_eq(Attribute::Uuid, PartialValue::Uuid(uuid))));
    filter!(f_and(terms))
}

impl QueryServerReadTransaction<'_> {
    /// The sign-in policies that the reader can see, by name. Only those for this client, if there is
    /// one.
    #[instrument(level = "debug", skip_all)]
    pub fn directory_sign_in_policies(
        &mut self,
        ident: &Identity,
        client: Option<Uuid>,
    ) -> Result<Vec<DirectorySignInPolicy>, OperationError> {
        let found = self.ident_search(ident, whole_policy(None))?;
        let mut policies = self.sign_in_policies_of(ident, found)?;
        if let Some(client) = client {
            policies.retain(|policy| policy.settings.clients.contains(&client));
        }
        Ok(policies)
    }

    /// One policy. One that the reader can't see is reported like one that does not exist, with
    /// [`OperationError::NoMatchingEntries`].
    #[instrument(level = "debug", skip_all)]
    pub fn directory_sign_in_policy(
        &mut self,
        ident: &Identity,
        uuid: Uuid,
    ) -> Result<DirectorySignInPolicyDetail, OperationError> {
        let found = self.ident_search(ident, whole_policy(Some(uuid)))?;
        let access = self.get_accesscontrols();
        let unlocked = ident.project_reauthenticated(access.get_curtime());
        let now = access
            .effective_permission_check(ident, None, &found)?
            .pop()
            .ok_or(OperationError::NoMatchingEntries)?;
        let may = access
            .effective_permission_check(&unlocked, None, &found)?
            .pop()
            .ok_or(OperationError::NoMatchingEntries)?;
        let seen = found
            .first()
            .map(|stored| changes_id(stored, &SHOWN))
            .ok_or(OperationError::NoMatchingEntries)?;
        let shown = self
            .sign_in_policies_of(ident, found)?
            .pop()
            .ok_or(OperationError::NoMatchingEntries)?;
        // Nobody changes the class.
        let settings = || SHOWN.iter().filter(|attr| **attr != Attribute::Class);
        Ok(DirectorySignInPolicyDetail {
            shown,
            seen,
            may_change: settings().all(|attr| replaces(&may, attr)),
            change_now: settings().all(|attr| replaces(&now, attr)),
            may_delete: may.delete,
            delete_now: now.delete,
            reader_address: source_address(ident.source()),
            reader_groups: ident.get_memberof().cloned().unwrap_or_default(),
        })
    }

    /// Whether some access control profile lets the reader make a policy, for some values of its
    /// attributes. This only looks at the right, also if the session is locked. Creating a policy takes
    /// an unlocked session, and checks the values too.
    pub fn directory_may_create_sign_in_policy(&self, ident: &Identity) -> bool {
        self.get_accesscontrols()
            .create_class_permission_check(ident, &EntryClass::SignInPolicy)
    }

    /// The clients and groups with these names, SPNs or UUIDs, for who may make policies now, or may
    /// change `policy`. They may name every client and group, also one that they can't see, and learn
    /// only that it is there.
    #[instrument(level = "debug", skip_all)]
    pub fn directory_sign_in_policy_names(
        &mut self,
        ident: &Identity,
        policy: Option<Uuid>,
        clients: &BTreeSet<String>,
        groups: &BTreeSet<String>,
    ) -> Result<SignInPolicyNames, OperationError> {
        let may_name = match policy {
            Some(uuid) => self.directory_sign_in_policy(ident, uuid)?.change_now,
            None => {
                ident.access_scope() == AccessScope::ReadWrite
                    && self.directory_may_create_sign_in_policy(ident)
            }
        };
        if !may_name {
            return Err(OperationError::AccessDenied);
        }
        let mut names = SignInPolicyNames::default();
        for name in clients {
            match self.sign_in_policy_name(name, EntryClass::OAuth2ResourceServer)? {
                Some(uuid) => {
                    names.clients.insert(uuid);
                }
                None => names.unknown_clients.push(name.clone()),
            }
        }
        for name in groups {
            match self.sign_in_policy_name(name, EntryClass::Group)? {
                Some(uuid) => {
                    names.groups.insert(uuid);
                }
                None => names.unknown_groups.push(name.clone()),
            }
        }
        Ok(names)
    }

    fn sign_in_policy_name(
        &mut self,
        name: &str,
        class: EntryClass,
    ) -> Result<Option<Uuid>, OperationError> {
        let uuid = match self.name_to_uuid(name) {
            // Nothing has it, or it can't be a name.
            Err(OperationError::NoMatchingEntries | OperationError::InvalidValueState) => {
                return Ok(None)
            }
            found => found?,
        };
        let is_of_class = self.internal_exists(&filter!(f_and!([
            f_eq(Attribute::Uuid, PartialValue::Uuid(uuid)),
            f_eq(Attribute::Class, class.into())
        ])))?;
        Ok(is_of_class.then_some(uuid))
    }

    fn sign_in_policies_of(
        &mut self,
        ident: &Identity,
        found: Vec<Arc<EntrySealedCommitted>>,
    ) -> Result<Vec<DirectorySignInPolicy>, OperationError> {
        let entries = self.directory_reduce(ident, &SHOWN, found)?;
        let settings: Vec<_> = entries
            .iter()
            .map(|entry| (entry, SignInPolicySettings::of(entry)))
            .collect();
        let clients = settings
            .iter()
            .flat_map(|(_, settings)| settings.clients.iter().copied())
            .collect();
        let clients = self.directory_names(&clients)?;
        let clients = self.directory_open(ident, clients, &[DirectoryKind::Clients])?;
        let groups = settings
            .iter()
            .flat_map(|(_, settings)| settings.groups.iter().copied())
            .collect();
        let groups = self.directory_refs(ident, &groups)?;
        // Both are by name.
        let only = |all: &[DirectoryRef], uuids: &BTreeSet<Uuid>| -> Vec<DirectoryRef> {
            all.iter()
                .filter(|entry| uuids.contains(&entry.uuid))
                .cloned()
                .collect()
        };
        let mut policies: Vec<_> = settings
            .into_iter()
            .map(|(entry, settings)| DirectorySignInPolicy {
                uuid: entry.get_uuid(),
                clients: only(&clients, &settings.clients),
                groups: only(&groups, &settings.groups),
                report_only: reports_only(entry),
                settings,
            })
            .collect();
        policies.sort_by(|a, b| a.settings.name.cmp(&b.settings.name));
        Ok(policies)
    }
}

fn reports_only<VALID, STATE>(entry: &Entry<VALID, STATE>) -> bool {
    entry
        .get_ava_single_bool(Attribute::SignInPolicyReportOnly)
        .unwrap_or(false)
}

impl QueryServerWriteTransaction<'_> {
    /// Make a policy, which only reports.
    #[instrument(level = "debug", skip_all)]
    pub fn sign_in_policy_create(
        &mut self,
        ident: &Identity,
        settings: &SignInPolicySettings,
    ) -> Result<Uuid, OperationError> {
        let mut policy = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::SignInPolicy.to_value()),
            (Attribute::SignInPolicyReportOnly, Value::Bool(true))
        );
        for (attr, values) in settings.normal().values() {
            for value in values {
                policy.add_ava(attr.clone(), value);
            }
        }
        self.create(&CreateEvent {
            ident: ident.clone(),
            entries: vec![policy],
            return_created_uuids: true,
        })?
        .and_then(|mut uuids| uuids.pop())
        .ok_or(OperationError::InvalidState)
    }

    /// Change or delete a policy as `ident`, if it still is as their page said. `seen` is the
    /// [id](DirectorySignInPolicyDetail::seen) that it had there. What stays the same is not written
    /// again, as that would undo a change that someone makes on another server.
    ///
    /// The caller must only commit after [`SignInPolicyChanged::Done`].
    #[instrument(level = "debug", skip_all)]
    pub fn sign_in_policy_change(
        &mut self,
        ident: &Identity,
        uuid: Uuid,
        seen: &str,
        change: &SignInPolicyChange,
    ) -> Result<SignInPolicyChanged, OperationError> {
        // So only who can see the policy learns that it is there, or that it changed.
        let before = self
            .ident_search(ident, whole_policy(Some(uuid)))?
            .pop()
            .ok_or(OperationError::NoMatchingEntries)?;
        if changes_id(&before, &SHOWN) != seen {
            return Ok(SignInPolicyChanged::Conflict);
        }

        let is_policy = [
            f_eq(Attribute::Uuid, PartialValue::Uuid(uuid)),
            f_eq(Attribute::Class, EntryClass::SignInPolicy.into()),
        ];
        let mut changes = Vec::new();
        match change {
            SignInPolicyChange::Delete => {
                let filter = filter!(f_and(is_policy.to_vec()));
                let event = DeleteEvent::from_parts(ident.clone(), &filter, self)?;
                self.delete(&event)?;
            }
            SignInPolicyChange::ReportOnly(report_only) => {
                if reports_only(before.as_ref()) != *report_only {
                    changes.push(Modify::Purged(Attribute::SignInPolicyReportOnly));
                    changes.push(Modify::Present(
                        Attribute::SignInPolicyReportOnly,
                        Value::Bool(*report_only),
                    ));
                }
            }
            SignInPolicyChange::Settings(settings) => {
                let new = settings.normal();
                let changed = SignInPolicySettings::of(before.as_ref()).changed(&new);
                for (attr, values) in new.values() {
                    if changed.contains(&attr) {
                        changes.push(Modify::Purged(attr.clone()));
                        changes.extend(
                            values
                                .into_iter()
                                .map(|value| Modify::Present(attr.clone(), value)),
                        );
                    }
                }
            }
        }
        if !changes.is_empty() {
            self.impersonate_modify(
                &filter!(f_and(is_policy.to_vec())),
                &filter_all!(f_and(is_policy.to_vec())),
                &ModifyList::new_list(changes),
                ident,
            )?;
        }
        Ok(SignInPolicyChanged::Done)
    }
}

#[cfg(test)]
#[path = "sign_in_policies_tests.rs"]
mod tests;
