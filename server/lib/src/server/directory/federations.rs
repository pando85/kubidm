//! Kubidm: what the pages of the outside identity providers show and change, and how a person is
//! linked to one. See [`crate::idm`] for the sign-in itself, and the page "OAuth2 Federation" of the
//! book.
//!
//! A provider is only shown to who can read all of it, except its client secret. Nobody gets that
//! secret back: it can only be replaced.
//!
//! A change is made with the access of the reader, in one transaction with the check that the
//! provider, or the link, still is as their page said.

use super::{allows, changes_id, replaces};
use crate::event::{CreateEvent, DeleteEvent};
use crate::prelude::*;
use crate::server::access::{AccessClass, AccessControlsTransaction, AccessEffectivePermission};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

pub use crate::idm::oauth2_client::{
    endpoint_problem, EndpointProblem, OAUTH2_CLIENT_AUTHORISATION_RESPONSE_PATH,
};

/// What a page shows of a provider, and what a reader must be able to read to see it. The client
/// secret is not here.
pub(crate) static SHOWN: [Attribute; 11] = [
    Attribute::Class,
    Attribute::Name,
    Attribute::Description,
    Attribute::OAuth2DisplayName,
    Attribute::OAuth2ClientId,
    Attribute::OAuth2Issuer,
    Attribute::OAuth2AuthorisationEndpoint,
    Attribute::OAuth2TokenEndpoint,
    Attribute::OAuth2TokenIntrospectEndpoint,
    Attribute::OAuth2JwksUri,
    Attribute::OAuth2RequestScopes,
];

/// The attributes that make a link, all of which are set by it. The class comes with them.
const LINK: [Attribute; 4] = [
    Attribute::OAuth2AccountProvider,
    Attribute::OAuth2AccountUniqueUserId,
    Attribute::OAuth2AccountUniqueUserSub,
    Attribute::OAuth2AccountCredentialUuid,
];

/// What the form of a provider has. The client secret is set on its own.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FederationSettings {
    pub name: String,
    /// Only a provider with one gets a button on the sign-in page.
    pub display_name: Option<String>,
    pub description: Option<String>,
    pub client_id: String,
    pub issuer: Option<Url>,
    pub authorisation_endpoint: Option<Url>,
    pub token_endpoint: Option<Url>,
    pub introspection_endpoint: Option<Url>,
    pub jwks_uri: Option<Url>,
    pub scopes: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryFederation {
    pub uuid: Uuid,
    pub settings: FederationSettings,
    /// How many people sign in through it, also those that the reader can't see.
    pub linked: usize,
}

/// A provider with what the reader may do to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryFederationDetail {
    pub shown: DirectoryFederation,
    /// Another value after every change of the provider, its client secret included. It says nothing
    /// about the values.
    pub seen: String,
    /// The reader may change every setting, now or after confirming that it is them.
    pub may_change: bool,
    /// The same, without confirming first.
    pub change_now: bool,
    pub may_replace_secret: bool,
    pub replace_secret_now: bool,
    pub may_delete: bool,
    pub delete_now: bool,
}

/// There is no `Debug`, because it can hold a secret.
#[derive(Clone, PartialEq, Eq)]
pub enum FederationChange {
    Settings(Box<FederationSettings>),
    ClientSecret(String),
    Delete,
}

#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FederationChanged {
    Done,
    /// Someone changed the provider since the caller looked at it, so nothing was done.
    Conflict,
    /// People sign in through it, as many as this. It can't be deleted before they are unlinked.
    Linked(usize),
}

/// Through which provider a person signs in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryLink {
    /// Another value for every link, also for one to the same provider.
    pub id: Uuid,
    pub provider: Uuid,
    /// The name of the provider. People see it, as they see the name of a group that they can't open.
    pub provider_name: String,
    /// The reader can open the page of the provider.
    pub opens: bool,
    pub login_name: String,
    pub subject: String,
}

/// A provider that a person can be linked to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryLinkTarget {
    pub uuid: Uuid,
    pub name: String,
}

/// The link of a person, for who can read all of it, and what the reader may do to it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirectoryPersonLink {
    /// Missing if the person only signs in here.
    pub link: Option<DirectoryLink>,
    /// The reader may link the person, now or after confirming that it is them. It is `false` if
    /// there is a link already, as that one has to go first.
    pub may_link: bool,
    /// The same, without confirming first.
    pub link_now: bool,
    pub may_unlink: bool,
    pub unlink_now: bool,
    /// By name, and only for who may link the person now.
    pub targets: Vec<DirectoryLinkTarget>,
}

/// What a link is made of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewLink {
    pub provider: Uuid,
    /// What the person types at the provider. It is only a suggestion to it.
    pub login_name: String,
    /// The `sub` of the person at the provider.
    pub subject: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkChange {
    Link(NewLink),
    /// Take away the link with this [id](DirectoryLink::id).
    Unlink(Uuid),
}

#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkChanged {
    Done,
    /// There is a link already, or it is not the one that the caller saw. Nothing was done.
    Conflict,
    /// Nothing has the uuid of the provider, or something else has.
    UnknownProvider,
    /// Somebody else is linked to the same account of the provider. With two of them, neither could
    /// use the button on the sign-in page.
    SubjectTaken,
}

fn not_empty(text: Option<&str>) -> Option<String> {
    text.map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_string)
}

impl FederationSettings {
    fn of<VALID, STATE>(entry: &Entry<VALID, STATE>) -> Self {
        let text = |attr| entry.get_ava_single_utf8(attr).map(str::to_string);
        let url = |attr| entry.get_ava_single_url(attr).cloned();
        FederationSettings {
            name: entry
                .get_ava_single_iname(Attribute::Name)
                .unwrap_or_default()
                .to_string(),
            display_name: text(Attribute::OAuth2DisplayName),
            description: text(Attribute::Description),
            client_id: text(Attribute::OAuth2ClientId).unwrap_or_default(),
            issuer: url(Attribute::OAuth2Issuer),
            authorisation_endpoint: url(Attribute::OAuth2AuthorisationEndpoint),
            token_endpoint: url(Attribute::OAuth2TokenEndpoint),
            introspection_endpoint: url(Attribute::OAuth2TokenIntrospectEndpoint),
            jwks_uri: url(Attribute::OAuth2JwksUri),
            scopes: entry
                .get_ava_as_oauthscopes(Attribute::OAuth2RequestScopes)
                .into_iter()
                .flatten()
                .map(str::to_string)
                .collect(),
        }
    }

    /// As the server stores them, so that what stays the same is not a change.
    fn normal(&self) -> Self {
        FederationSettings {
            name: self.name.trim().to_lowercase(),
            display_name: not_empty(self.display_name.as_deref()),
            description: not_empty(self.description.as_deref()),
            client_id: self.client_id.trim().to_string(),
            ..self.clone()
        }
    }

    fn changed(&self, new: &Self) -> Vec<Attribute> {
        [
            (Attribute::Name, self.name != new.name),
            (
                Attribute::OAuth2DisplayName,
                self.display_name != new.display_name,
            ),
            (Attribute::Description, self.description != new.description),
            (Attribute::OAuth2ClientId, self.client_id != new.client_id),
            (Attribute::OAuth2Issuer, self.issuer != new.issuer),
            (
                Attribute::OAuth2AuthorisationEndpoint,
                self.authorisation_endpoint != new.authorisation_endpoint,
            ),
            (
                Attribute::OAuth2TokenEndpoint,
                self.token_endpoint != new.token_endpoint,
            ),
            (
                Attribute::OAuth2TokenIntrospectEndpoint,
                self.introspection_endpoint != new.introspection_endpoint,
            ),
            (Attribute::OAuth2JwksUri, self.jwks_uri != new.jwks_uri),
            (Attribute::OAuth2RequestScopes, self.scopes != new.scopes),
        ]
        .into_iter()
        .filter_map(|(attr, is_changed)| is_changed.then_some(attr))
        .collect()
    }

    /// The values of each attribute. An attribute without one is not set.
    fn values(&self) -> Result<[(Attribute, Vec<Value>); 10], OperationError> {
        let text = |text: &Option<String>| text.iter().cloned().map(Value::new_utf8).collect();
        let url = |url: &Option<Url>| url.iter().cloned().map(Value::new_url).collect();
        let scopes = self
            .scopes
            .iter()
            .map(|scope| {
                Value::new_oauthscope(scope).ok_or_else(|| {
                    OperationError::SchemaViolation(SchemaError::InvalidAttributeSyntax(
                        Attribute::OAuth2RequestScopes.to_string(),
                    ))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok([
            (Attribute::Name, vec![Value::new_iname(&self.name)]),
            (Attribute::OAuth2DisplayName, text(&self.display_name)),
            (Attribute::Description, text(&self.description)),
            (
                Attribute::OAuth2ClientId,
                vec![Value::new_utf8(self.client_id.clone())],
            ),
            (Attribute::OAuth2Issuer, url(&self.issuer)),
            (
                Attribute::OAuth2AuthorisationEndpoint,
                url(&self.authorisation_endpoint),
            ),
            (Attribute::OAuth2TokenEndpoint, url(&self.token_endpoint)),
            (
                Attribute::OAuth2TokenIntrospectEndpoint,
                url(&self.introspection_endpoint),
            ),
            (Attribute::OAuth2JwksUri, url(&self.jwks_uri)),
            (Attribute::OAuth2RequestScopes, scopes),
        ])
    }
}

/// A provider that its reader can read all of, but for the client secret. The last term is always
/// true, but it names every attribute, so a provider with one that is hidden from them is not found.
fn whole_federation(uuid: Option<Uuid>) -> Filter<FilterInvalid> {
    let class = f_eq(Attribute::Class, EntryClass::OAuth2Federation.into());
    let named = std::iter::once(class.clone())
        .chain(SHOWN.iter().cloned().map(f_pres))
        .collect();
    let mut terms = vec![class, f_pres(Attribute::Name), f_or(named)];
    terms.extend(uuid.map(|uuid| f_eq(Attribute::Uuid, PartialValue::Uuid(uuid))));
    filter!(f_and(terms))
}

fn federation_seen(entry: &EntrySealedCommitted) -> String {
    let attrs: Vec<_> = SHOWN
        .iter()
        .cloned()
        .chain([Attribute::OAuth2ClientSecret])
        .collect();
    changes_id(entry, &attrs)
}

/// The people who are linked to some provider, or only those of this one. The class has an index and
/// the provider has not.
fn linked_people(provider: Option<Uuid>) -> Filter<FilterInvalid> {
    let mut terms = vec![f_eq(Attribute::Class, EntryClass::OAuth2Account.into())];
    terms.extend(
        provider.map(|uuid| f_eq(Attribute::OAuth2AccountProvider, PartialValue::Refer(uuid))),
    );
    filter!(f_and(terms))
}

/// The link of a person, without the name of the provider.
fn link_of<VALID, STATE>(entry: &Entry<VALID, STATE>) -> Option<DirectoryLink> {
    let text = |attr| {
        entry
            .get_ava_single_utf8(attr)
            .unwrap_or_default()
            .to_string()
    };
    Some(DirectoryLink {
        id: entry.get_ava_single_uuid(Attribute::OAuth2AccountCredentialUuid)?,
        provider: entry.get_ava_single_refer(Attribute::OAuth2AccountProvider)?,
        provider_name: String::new(),
        opens: false,
        login_name: text(Attribute::OAuth2AccountUniqueUserId),
        subject: text(Attribute::OAuth2AccountUniqueUserSub),
    })
}

/// The class and every attribute of a link, which come and go together.
fn changes_class(access: &AccessClass) -> bool {
    match access {
        AccessClass::Grant => true,
        AccessClass::Deny => false,
        AccessClass::Allow(classes) => classes.contains(EntryClass::OAuth2Account.as_str()),
    }
}

fn links(may: &AccessEffectivePermission) -> bool {
    changes_class(&may.modify_pres_class)
        && allows(&may.modify_pres, &Attribute::Class)
        && LINK.iter().all(|attr| allows(&may.modify_pres, attr))
}

fn unlinks(may: &AccessEffectivePermission) -> bool {
    changes_class(&may.modify_rem_class)
        && allows(&may.modify_rem, &Attribute::Class)
        && LINK.iter().all(|attr| allows(&may.modify_rem, attr))
}

impl QueryServerReadTransaction<'_> {
    /// The providers that the reader can see, by name.
    #[instrument(level = "debug", skip_all)]
    pub fn directory_federations(
        &mut self,
        ident: &Identity,
    ) -> Result<Vec<DirectoryFederation>, OperationError> {
        let found = self.ident_search(ident, whole_federation(None))?;
        if found.is_empty() {
            return Ok(Vec::new());
        }
        // The reader may not see these people, so they only get the number.
        let mut linked: BTreeMap<Uuid, usize> = BTreeMap::new();
        for person in self.internal_search(linked_people(None))? {
            if let Some(provider) = person.get_ava_single_refer(Attribute::OAuth2AccountProvider) {
                *linked.entry(provider).or_default() += 1;
            }
        }
        self.federations_of(ident, found, &linked)
    }

    /// One provider. One that the reader can't see is reported like one that does not exist, with
    /// [`OperationError::NoMatchingEntries`].
    #[instrument(level = "debug", skip_all)]
    pub fn directory_federation(
        &mut self,
        ident: &Identity,
        uuid: Uuid,
    ) -> Result<DirectoryFederationDetail, OperationError> {
        let found = self.ident_search(ident, whole_federation(Some(uuid)))?;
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
            .map(|stored| federation_seen(stored))
            .ok_or(OperationError::NoMatchingEntries)?;
        let people = self.internal_search(linked_people(Some(uuid)))?.len();
        let shown = self
            .federations_of(ident, found, &BTreeMap::from([(uuid, people)]))?
            .pop()
            .ok_or(OperationError::NoMatchingEntries)?;
        // Nobody changes the class.
        let settings = || SHOWN.iter().filter(|attr| **attr != Attribute::Class);
        Ok(DirectoryFederationDetail {
            shown,
            seen,
            may_change: settings().all(|attr| replaces(&may, attr)),
            change_now: settings().all(|attr| replaces(&now, attr)),
            may_replace_secret: replaces(&may, &Attribute::OAuth2ClientSecret),
            replace_secret_now: replaces(&now, &Attribute::OAuth2ClientSecret),
            may_delete: may.delete,
            delete_now: now.delete,
        })
    }

    /// Whether some access control profile lets the reader make a provider, for some values of its
    /// attributes. This only looks at the right, also if the session is locked. Creating one takes an
    /// unlocked session, and checks the values too.
    pub fn directory_may_create_federation(&self, ident: &Identity) -> bool {
        self.get_accesscontrols()
            .create_class_permission_check(ident, &EntryClass::OAuth2Federation)
    }

    fn federations_of(
        &mut self,
        ident: &Identity,
        found: Vec<Arc<EntrySealedCommitted>>,
        linked: &BTreeMap<Uuid, usize>,
    ) -> Result<Vec<DirectoryFederation>, OperationError> {
        let mut federations: Vec<_> = self
            .directory_reduce(ident, &SHOWN, found)?
            .iter()
            .map(|entry| DirectoryFederation {
                uuid: entry.get_uuid(),
                settings: FederationSettings::of(entry),
                linked: linked.get(&entry.get_uuid()).copied().unwrap_or_default(),
            })
            .collect();
        federations.sort_by(|a, b| a.settings.name.cmp(&b.settings.name));
        Ok(federations)
    }

    /// How a person signs in through a provider, and what the reader may do about it. `None` if they
    /// can't read all of a link, so that a page never says that there is none when they just can't
    /// see it.
    #[instrument(level = "debug", skip_all)]
    pub fn directory_person_link(
        &mut self,
        ident: &Identity,
        person: Uuid,
    ) -> Result<Option<DirectoryPersonLink>, OperationError> {
        let found = self.ident_search(ident, filter!(f_and(is_person(person).to_vec())))?;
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
        if !LINK.iter().all(|attr| allows(&now.search, attr)) {
            return Ok(None);
        }
        let entry = self
            .directory_reduce(ident, &LINK, found)?
            .pop()
            .ok_or(OperationError::NoMatchingEntries)?;

        let Some(mut link) = link_of(&entry) else {
            let link_now = links(&now);
            return Ok(Some(DirectoryPersonLink {
                may_link: links(&may),
                link_now,
                // Who links people must name a provider, and mostly can't open one.
                targets: if link_now {
                    self.link_targets()?
                } else {
                    Vec::new()
                },
                ..DirectoryPersonLink::default()
            }));
        };
        link.provider_name = self
            .directory_names(&BTreeSet::from([link.provider]))?
            .pop()
            .map(|(name, _)| name)
            .unwrap_or_default();
        link.opens = !self
            .ident_search(ident, whole_federation(Some(link.provider)))?
            .is_empty();
        Ok(Some(DirectoryPersonLink {
            link: Some(link),
            may_unlink: unlinks(&may),
            unlink_now: unlinks(&now),
            ..DirectoryPersonLink::default()
        }))
    }

    fn link_targets(&mut self) -> Result<Vec<DirectoryLinkTarget>, OperationError> {
        let mut targets: Vec<_> = self
            .internal_search(filter!(is_provider()))?
            .iter()
            .filter_map(|provider| {
                Some(DirectoryLinkTarget {
                    uuid: provider.get_uuid(),
                    name: provider.get_ava_single_iname(Attribute::Name)?.to_string(),
                })
            })
            .collect();
        targets.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(targets)
    }
}

fn is_person(uuid: Uuid) -> [FC; 2] {
    [
        f_eq(Attribute::Uuid, PartialValue::Uuid(uuid)),
        f_eq(Attribute::Class, EntryClass::Person.into()),
    ]
}

/// A provider of either kind: a federation, or an upstream `OAuth2Client`.
fn is_provider() -> FC {
    f_or(vec![
        f_eq(Attribute::Class, EntryClass::OAuth2Federation.into()),
        f_eq(Attribute::Class, EntryClass::OAuth2Client.into()),
    ])
}

impl QueryServerWriteTransaction<'_> {
    /// Add a provider. The caller must check the addresses with [`endpoint_problem`] first: the server
    /// refuses a provider that can't work, but only with the commit and without the reason.
    #[instrument(level = "debug", skip_all)]
    pub fn federation_create(
        &mut self,
        ident: &Identity,
        settings: &FederationSettings,
        client_secret: &str,
    ) -> Result<Uuid, OperationError> {
        let mut federation = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::OAuth2Federation.to_value()),
            (
                Attribute::OAuth2ClientSecret,
                Value::new_utf8s(client_secret)
            )
        );
        for (attr, values) in settings.normal().values()? {
            for value in values {
                federation.add_ava(attr.clone(), value);
            }
        }
        self.create(&CreateEvent {
            ident: ident.clone(),
            entries: vec![federation],
            return_created_uuids: true,
        })?
        .and_then(|mut uuids| uuids.pop())
        .ok_or(OperationError::InvalidState)
    }

    /// Change or delete a provider as `ident`, if it still is as their page said. `seen` is the
    /// [id](DirectoryFederationDetail::seen) that it had there. What stays the same is not written
    /// again, as that would undo a change that someone makes on another server.
    ///
    /// The caller must only commit after [`FederationChanged::Done`].
    #[instrument(level = "debug", skip_all)]
    pub fn federation_change(
        &mut self,
        ident: &Identity,
        uuid: Uuid,
        seen: &str,
        change: &FederationChange,
    ) -> Result<FederationChanged, OperationError> {
        // So only who can see the provider learns that it is there, or that it changed.
        let before = self
            .ident_search(ident, whole_federation(Some(uuid)))?
            .pop()
            .ok_or(OperationError::NoMatchingEntries)?;
        if federation_seen(&before) != seen {
            return Ok(FederationChanged::Conflict);
        }

        let is_federation = [
            f_eq(Attribute::Uuid, PartialValue::Uuid(uuid)),
            f_eq(Attribute::Class, EntryClass::OAuth2Federation.into()),
        ];
        let mut changes = Vec::new();
        match change {
            FederationChange::Delete => {
                let filter = filter!(f_and(is_federation.to_vec()));
                let event = DeleteEvent::from_parts(ident.clone(), &filter, self)?;
                // The server would refuse it, because a link must have a provider, but without a
                // reason that a person understands.
                let linked = self.internal_search(linked_people(Some(uuid)))?.len();
                if linked > 0 {
                    return Ok(FederationChanged::Linked(linked));
                }
                self.delete(&event)?;
            }
            FederationChange::ClientSecret(client_secret) => {
                changes.push(Modify::Purged(Attribute::OAuth2ClientSecret));
                changes.push(Modify::Present(
                    Attribute::OAuth2ClientSecret,
                    Value::new_utf8s(client_secret),
                ));
            }
            FederationChange::Settings(settings) => {
                let new = settings.normal();
                let changed = FederationSettings::of(before.as_ref()).changed(&new);
                for (attr, values) in new.values()? {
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
                &filter!(f_and(is_federation.to_vec())),
                &filter_all!(f_and(is_federation.to_vec())),
                &ModifyList::new_list(changes),
                ident,
            )?;
        }
        Ok(FederationChanged::Done)
    }

    /// Link a person to a provider, or unlink them, as `ident`. A link is never replaced: somebody
    /// has to see it and take it away first. The server refuses to link a high privilege account, see
    /// `plugins::federation_link`.
    ///
    /// The caller must only commit after [`LinkChanged::Done`].
    #[instrument(level = "debug", skip_all)]
    pub fn person_link_change(
        &mut self,
        ident: &Identity,
        person: Uuid,
        change: &LinkChange,
    ) -> Result<LinkChanged, OperationError> {
        let found = self.ident_search(ident, filter!(f_and(is_person(person).to_vec())))?;
        let now = self
            .get_accesscontrols()
            .effective_permission_check(ident, None, &found)?
            .pop()
            .ok_or(OperationError::NoMatchingEntries)?;
        let before = found
            .first()
            .ok_or(OperationError::NoMatchingEntries)?
            .clone();
        // Before anything else is said about the person, their link or the providers.
        let may_change = LINK.iter().all(|attr| allows(&now.search, attr))
            && match change {
                LinkChange::Link(_) => links(&now),
                LinkChange::Unlink(_) => unlinks(&now),
            };
        if !may_change {
            return Err(OperationError::AccessDenied);
        }

        let changes = match change {
            LinkChange::Link(new) => {
                if before.attribute_equality(Attribute::Class, &EntryClass::OAuth2Account.into()) {
                    return Ok(LinkChanged::Conflict);
                }
                let is_known = self.internal_exists(&filter!(f_and(vec![
                    f_eq(Attribute::Uuid, PartialValue::Uuid(new.provider)),
                    is_provider(),
                ])))?;
                if !is_known {
                    return Ok(LinkChanged::UnknownProvider);
                }
                let subject = new.subject.trim();
                let is_taken = self
                    .internal_search(linked_people(Some(new.provider)))?
                    .iter()
                    .any(|other| {
                        other.get_ava_single_utf8(Attribute::OAuth2AccountUniqueUserSub)
                            == Some(subject)
                    });
                if is_taken {
                    return Ok(LinkChanged::SubjectTaken);
                }
                vec![
                    Modify::Present(Attribute::Class, EntryClass::OAuth2Account.to_value()),
                    Modify::Present(Attribute::OAuth2AccountProvider, Value::Refer(new.provider)),
                    Modify::Present(
                        Attribute::OAuth2AccountUniqueUserId,
                        Value::new_utf8s(new.login_name.trim()),
                    ),
                    Modify::Present(
                        Attribute::OAuth2AccountUniqueUserSub,
                        Value::new_utf8s(subject),
                    ),
                    Modify::Present(
                        Attribute::OAuth2AccountCredentialUuid,
                        Value::Uuid(Uuid::new_v4()),
                    ),
                ]
            }
            LinkChange::Unlink(id) => {
                if link_of(before.as_ref()).map(|link| link.id) != Some(*id) {
                    return Ok(LinkChanged::Conflict);
                }
                std::iter::once(Modify::Removed(
                    Attribute::Class,
                    EntryClass::OAuth2Account.into(),
                ))
                .chain(LINK.into_iter().map(Modify::Purged))
                .collect()
            }
        };
        self.impersonate_modify(
            &filter!(f_and(is_person(person).to_vec())),
            &filter_all!(f_and(is_person(person).to_vec())),
            &ModifyList::new_list(changes),
            ident,
        )?;
        Ok(LinkChanged::Done)
    }
}

#[cfg(test)]
#[path = "federations_tests.rs"]
mod tests;
