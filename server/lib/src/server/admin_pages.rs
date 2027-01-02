//! Kubidm: which pages of the administration in the web interface lead somewhere for an account.
//!
//! The navigation asks this for every page that has one, to offer only what is of use. It is not
//! an access check: every page and every change checks the rights of the reader on its own, and
//! someone without an entry in the navigation can still open the address.
//!
//! An account gets the page of a kind of entry if it may do one of these, now or after confirming
//! that it is them:
//!
//! - create an entry of this kind
//! - see entries of this kind other than its own, and change or delete such entries
//!
//! The right to read others is not enough, as many sites let everyone do that. Neither are the
//! rights that people have for their own account.
//!
//! # How
//!
//! For rights through a group, this looks at the access control profiles and not at the entries,
//! so it does not get slower with the size of the directory. Whether a profile is about a kind of
//! entry follows from its target, see [`Filter::may_match_another`]. If the target does not tell,
//! the answer is yes. Then the page may turn out to have nothing to change.
//!
//! The rights of an entry manager depend on the entries that they manage, so these are read.
//!
//! # Lists that need an unlocked session
//!
//! A site can set that an access control profile only lets somebody read in an unlocked session.
//! Until then the lists leave out what it is about, and [`may_see_more_unlocked`] tells the pages to
//! offer to unlock. It knows nothing but the profiles and the session of the reader. So the offer
//! never says that there is an entry that the reader can't see, and is the same if there is none.
//!
//! [`may_see_more_unlocked`]: QueryServerReadTransaction::directory_may_see_more_unlocked

use crate::prelude::*;
use crate::schema::SchemaTransaction;
use crate::server::access::profiles::{AccessControlProfile, AccessControlReceiver};
use crate::server::access::{Access, AccessControlsTransaction, AccessEffectivePermission};
use crate::server::authorization::can_elevate;
use crate::server::delegation::may_administer_delegations;
use crate::server::directory::{
    access_rules, allows, federations, sign_in_policies, DirectoryKind,
};
use std::collections::BTreeSet;

/// How many managed entries to check at once. One that counts is enough, and is mostly among the
/// first.
const MANAGED_CHUNK: usize = 64;

/// The pages that an account has a use for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AdminPages {
    pub people: bool,
    pub groups: bool,
    pub oauth2: bool,
    /// Rights that groups have over the members of others, see [`crate::server::delegation`].
    pub delegations: bool,
    /// Other systems that get people and groups, see [`crate::server::scim_provisioning`].
    pub scim_targets: bool,
    /// Who may do what, and when, see [`crate::server::directory::access_rules`].
    pub access_rules: bool,
    /// What a sign-in to an app needs, see [`crate::server::directory::sign_in_policies`].
    pub sign_in_policies: bool,
    /// Where else people can sign in, see [`crate::server::directory::federations`].
    pub providers: bool,
    /// The state of the server, see [`crate::server::operate`].
    pub server: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AdminKind {
    People,
    Groups,
    OAuth2,
    ScimTargets,
    AccessRules,
    SignInPolicies,
    Providers,
}

impl From<DirectoryKind> for AdminKind {
    fn from(kind: DirectoryKind) -> Self {
        match kind {
            DirectoryKind::People => AdminKind::People,
            DirectoryKind::Groups => AdminKind::Groups,
            DirectoryKind::Clients => AdminKind::OAuth2,
        }
    }
}

/// Classes that an entry of any of these kinds can have.
const COMMON: &[EntryClass] = &[
    EntryClass::Builtin,
    EntryClass::ExtensibleObject,
    EntryClass::MemberOf,
    EntryClass::SyncObject,
];

impl AdminKind {
    fn class(self) -> EntryClass {
        match self {
            AdminKind::People => EntryClass::Person,
            AdminKind::Groups => EntryClass::Group,
            AdminKind::OAuth2 => EntryClass::OAuth2ResourceServer,
            AdminKind::ScimTargets => EntryClass::ScimProvisioningTarget,
            AdminKind::AccessRules => EntryClass::AccessControlProfile,
            AdminKind::SignInPolicies => EntryClass::SignInPolicy,
            AdminKind::Providers => EntryClass::OAuth2Federation,
        }
    }

    /// What the page needs to list an entry.
    fn listed_by(self) -> &'static [Attribute] {
        match self {
            AdminKind::People | AdminKind::OAuth2 => {
                &[Attribute::Class, Attribute::Name, Attribute::DisplayName]
            }
            AdminKind::Groups | AdminKind::ScimTargets => &[Attribute::Class, Attribute::Name],
            // These pages leave out what the reader can only see a part of.
            AdminKind::AccessRules => &access_rules::SHOWN,
            AdminKind::SignInPolicies => &sign_in_policies::SHOWN,
            AdminKind::Providers => &federations::SHOWN,
        }
    }

    /// Built-in classes that some entries of this kind have, besides [`COMMON`].
    fn sometimes(self) -> &'static [EntryClass] {
        match self {
            AdminKind::People => &[
                EntryClass::Account,
                EntryClass::OAuth2Account,
                EntryClass::OAuth2LinkedAccount,
                EntryClass::OrgPerson,
                EntryClass::PosixAccount,
            ],
            AdminKind::Groups => &[
                EntryClass::AccountPolicy,
                EntryClass::DynGroup,
                EntryClass::PosixGroup,
                // Such as idm_all_persons.
                EntryClass::System,
                EntryClass::TimeBoundedGrant,
            ],
            AdminKind::OAuth2 => &[
                EntryClass::Account,
                EntryClass::KeyObject,
                EntryClass::KeyObjectInternal,
                EntryClass::KeyObjectHkdfS256,
                EntryClass::KeyObjectJwtEs256,
                EntryClass::KeyObjectJwtHs256,
                EntryClass::KeyObjectJwtRs256,
                EntryClass::KeyObjectJweA128GCM,
                EntryClass::KeyObjectJweA256GCM,
                EntryClass::OAuth2ResourceServerBasic,
                EntryClass::OAuth2ResourceServerPublic,
            ],
            AdminKind::ScimTargets | AdminKind::SignInPolicies | AdminKind::Providers => &[],
            AdminKind::AccessRules => &[
                EntryClass::AccessControlCreate,
                EntryClass::AccessControlDelete,
                EntryClass::AccessControlModify,
                EntryClass::AccessControlReceiverDelegated,
                EntryClass::AccessControlReceiverEntryManager,
                EntryClass::AccessControlReceiverGroup,
                EntryClass::AccessControlSearch,
                EntryClass::AccessControlTargetDelegatedScope,
                EntryClass::AccessControlTargetScope,
            ],
        }
    }

    /// Does an entry of this kind have this class? `None` if some do and others don't, which also
    /// goes for every class that a site added.
    fn has_class(self, class: &str, schema: &impl SchemaTransaction) -> Option<bool> {
        let is = |other: &EntryClass| other.as_str() == class;
        if is(&self.class()) || is(&EntryClass::Object) {
            return Some(true);
        }
        let is_builtin = || {
            schema
                .get_classes()
                .get(class)
                .is_some_and(|known| known.uuid < DYNAMIC_RANGE_MINIMUM_UUID)
        };
        if !COMMON.iter().chain(self.sometimes()).any(is) && is_builtin() {
            Some(false)
        } else {
            None
        }
    }

    /// Can this profile be about an entry of this kind that is not the reader?
    fn is_target_of(self, acp: &AccessControlProfile, schema: &impl SchemaTransaction) -> bool {
        acp.may_target_another(|class| self.has_class(class, schema))
    }
}

/// The entry can be listed, and something about it changed.
fn is_managed(may: &AccessEffectivePermission, kind: AdminKind) -> bool {
    let any = |access: &Access| match access {
        Access::Grant => true,
        Access::Deny => false,
        Access::Allow(attrs) => !attrs.is_empty(),
    };
    kind.listed_by()
        .iter()
        .all(|attr| allows(&may.search, attr))
        && (may.delete || any(&may.modify_pres) || any(&may.modify_rem))
}

impl QueryServerReadTransaction<'_> {
    /// Which pages of the administration to offer to this account. See the module documentation:
    /// this is no access check.
    #[instrument(level = "debug", skip_all)]
    pub fn admin_pages(&mut self, ident: &Identity) -> Result<AdminPages, OperationError> {
        if ident.get_user_entry().is_none() {
            // Nobody who reads pages.
            return Ok(AdminPages::default());
        }
        let mut offers = |kind| {
            Ok::<_, OperationError>(
                self.admin_by_group(ident, kind) || self.admin_by_entry_manager(ident, kind)?,
            )
        };
        Ok(AdminPages {
            people: offers(AdminKind::People)?,
            groups: offers(AdminKind::Groups)?,
            oauth2: offers(AdminKind::OAuth2)?,
            delegations: may_administer_delegations(ident),
            scim_targets: offers(AdminKind::ScimTargets)?,
            access_rules: offers(AdminKind::AccessRules)?,
            sign_in_policies: offers(AdminKind::SignInPolicies)?,
            providers: offers(AdminKind::Providers)?,
            server: self.may_operate_server(ident)?,
        })
    }

    /// May a list of this kind, or the page of one entry, show more after the reader confirms that
    /// it is them? See the module documentation: this does not depend on what there is to see.
    pub fn directory_may_see_more_unlocked(&self, ident: &Identity, kind: DirectoryKind) -> bool {
        self.may_see_more_unlocked(ident, kind.into())
    }

    /// The same for the targets of SCIM provisioning.
    pub fn scim_targets_may_see_more_unlocked(&self, ident: &Identity) -> bool {
        self.may_see_more_unlocked(ident, AdminKind::ScimTargets)
    }

    /// The same for access rules.
    pub fn access_rules_may_see_more_unlocked(&self, ident: &Identity) -> bool {
        self.may_see_more_unlocked(ident, AdminKind::AccessRules)
    }

    /// The same for sign-in policies.
    pub fn sign_in_policies_may_see_more_unlocked(&self, ident: &Identity) -> bool {
        self.may_see_more_unlocked(ident, AdminKind::SignInPolicies)
    }

    /// The same for outside identity providers.
    pub fn federations_may_see_more_unlocked(&self, ident: &Identity) -> bool {
        self.may_see_more_unlocked(ident, AdminKind::Providers)
    }

    fn may_see_more_unlocked(&self, ident: &Identity, kind: AdminKind) -> bool {
        // Some sessions stay as they are: of an external identity provider, a token or a generated
        // password.
        if !can_elevate(ident) {
            return false;
        }
        let access = self.get_accesscontrols();
        let schema = self.get_schema();
        let now = access.get_curtime();
        let is_by_group = |acp: &AccessControlProfile| {
            matches!(&acp.receiver, AccessControlReceiver::Group(groups)
                if ident.get_memberof().is_some_and(|memberof| !memberof.is_disjoint(groups)))
        };
        // What the reader has now or gets by unlocking. Whether they manage an entry is not looked
        // up, as the answer would tell that there is one.
        let available: Vec<_> = access
            .get_search()
            .iter()
            .filter(|search| {
                let acp = &search.acp;
                (is_by_group(acp) || matches!(acp.receiver, AccessControlReceiver::EntryManager))
                    && acp.is_in_force(now)
                    // Nobody is fast enough for this.
                    && acp.reauth_max_age != Some(0)
                    && kind.is_target_of(acp, schema)
            })
            .collect();

        // Several profiles can add up to what the page needs.
        let is_listed = kind
            .listed_by()
            .iter()
            .all(|attr| available.iter().any(|search| search.attrs.contains(attr)));
        // A profile that is locked gives nothing new if another one gives the same already.
        let is_new = |attr: &Attribute| {
            available.iter().any(|locked| {
                locked.attrs.contains(attr)
                    && !locked.acp.is_unlocked_for(ident, now)
                    && !available.iter().any(|open| {
                        open.attrs.contains(attr)
                            && is_by_group(&open.acp)
                            && open.acp.is_unlocked_for(ident, now)
                            && open.acp.has_target_of(&locked.acp)
                    })
            })
        };
        is_listed && kind.listed_by().iter().any(is_new)
    }

    /// Rights that come from the groups of the reader.
    fn admin_by_group(&self, ident: &Identity, kind: AdminKind) -> bool {
        let access = self.get_accesscontrols();
        let schema = self.get_schema();
        let now = access.get_curtime();
        let received = |acp: &AccessControlProfile| {
            matches!(&acp.receiver, AccessControlReceiver::Group(groups)
                if ident.get_memberof().is_some_and(|memberof| !memberof.is_disjoint(groups)))
                && acp.is_in_force(now)
                && kind.is_target_of(acp, schema)
        };

        let class = kind.class();
        let creates = access.get_create().iter().any(|create| {
            received(&create.acp)
                && create
                    .classes
                    .iter()
                    .any(|allowed| allowed.as_str() == class.as_str())
        });
        if creates {
            return true;
        }

        let changes = access.get_delete().iter().any(|del| received(&del.acp))
            || access.get_modify().iter().any(|modify| {
                received(&modify.acp)
                    && !(modify.presattrs.is_empty() && modify.remattrs.is_empty())
            });
        // Several profiles can add up to what the page needs.
        changes
            && kind.listed_by().iter().all(|attr| {
                access
                    .get_search()
                    .iter()
                    .any(|search| search.attrs.contains(attr) && received(&search.acp))
            })
    }

    /// Rights over the entries that the reader manages, directly or through a group.
    fn admin_by_entry_manager(
        &mut self,
        ident: &Identity,
        kind: AdminKind,
    ) -> Result<bool, OperationError> {
        let access = self.get_accesscontrols();
        let schema = self.get_schema();
        let now = access.get_curtime();
        let is_for_managers = |acp: &AccessControlProfile| {
            matches!(acp.receiver, AccessControlReceiver::EntryManager)
                && acp.is_in_force(now)
                && kind.is_target_of(acp, schema)
        };
        if !(access.get_modify().iter().any(|m| is_for_managers(&m.acp))
            || access.get_delete().iter().any(|d| is_for_managers(&d.acp)))
        {
            return Ok(false);
        }

        let reader = ident.get_uuid();
        let managers: BTreeSet<Uuid> = ident
            .get_memberof()
            .into_iter()
            .flatten()
            .copied()
            .chain([reader])
            .collect();
        let managed_by = managers
            .into_iter()
            .map(|manager| f_eq(Attribute::EntryManagedBy, PartialValue::Refer(manager)))
            .collect();
        // What the reader may do with them is checked below.
        let mut managed = self.internal_search(filter!(f_and!([
            f_eq(Attribute::Class, kind.class().into()),
            f_or(managed_by)
        ])))?;
        managed.retain(|entry| entry.get_uuid() != reader);

        let unlocked = ident.project_reauthenticated(now);
        for entries in managed.chunks(MANAGED_CHUNK) {
            let found = self
                .get_accesscontrols()
                .effective_permission_check(&unlocked, None, entries)?
                .iter()
                .any(|may| is_managed(may, kind));
            if found {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::value::{AuthType, Session, SessionExtMetadata, SessionState};
    use kubidm_proto::internal::Filter as ProtoFilter;
    use std::sync::Arc;
    use time::OffsetDateTime;

    const NOBODY: AdminPages = AdminPages {
        people: false,
        groups: false,
        oauth2: false,
        delegations: false,
        scim_targets: false,
        access_rules: false,
        sign_in_policies: false,
        providers: false,
        server: false,
    };
    const PEOPLE: AdminPages = AdminPages {
        people: true,
        ..NOBODY
    };
    const GROUPS: AdminPages = AdminPages {
        groups: true,
        ..NOBODY
    };
    const OAUTH2: AdminPages = AdminPages {
        oauth2: true,
        ..NOBODY
    };
    /// Of the directory. Whoever has these does not operate the server.
    const ALL: AdminPages = AdminPages {
        people: true,
        groups: true,
        oauth2: true,
        delegations: false,
        scim_targets: false,
        access_rules: false,
        sign_in_policies: false,
        providers: false,
        server: false,
    };
    /// Of a rule that says nothing about the kind of entry.
    const ANY_ENTRY: AdminPages = AdminPages {
        scim_targets: true,
        ..ALL
    };
    const SCIM_TARGETS: AdminPages = AdminPages {
        scim_targets: true,
        ..NOBODY
    };
    const PROVIDERS: AdminPages = AdminPages {
        providers: true,
        ..NOBODY
    };
    const SERVER: AdminPages = AdminPages {
        server: true,
        ..NOBODY
    };

    const READER: Uuid = Uuid::from_u128(0x2f1e_0000_0000_4000_8000_0000_0000_0001);
    const OTHER: Uuid = Uuid::from_u128(0x2f1e_0000_0000_4000_8000_0000_0000_0002);
    const TEAM: Uuid = Uuid::from_u128(0x2f1e_0000_0000_4000_8000_0000_0000_0003);
    const MANAGED: Uuid = Uuid::from_u128(0x2f1e_0000_0000_4000_8000_0000_0000_0004);
    const PROFILE: Uuid = Uuid::from_u128(0x2f1e_0000_0000_4000_8000_0000_0000_0005);

    fn person(name: &str, uuid: Uuid) -> EntryInitNew {
        entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname(name)),
            (Attribute::DisplayName, Value::new_utf8s(name)),
            (Attribute::Uuid, Value::Uuid(uuid))
        )
    }

    fn group(name: &str, uuid: Uuid) -> EntryInitNew {
        entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname(name)),
            (Attribute::Uuid, Value::Uuid(uuid))
        )
    }

    /// The reader is only in TEAM.
    fn setup(txn: &mut QueryServerWriteTransaction<'_>) {
        let mut team = group("team", TEAM);
        team.add_ava(Attribute::Member, Value::ReferN(READER));
        txn.internal_create(vec![
            person("reader", READER),
            person("other", OTHER),
            team,
            group("managed", MANAGED),
        ])
        .expect("create");
    }

    fn change(txn: &mut QueryServerWriteTransaction<'_>, uuid: Uuid, modify: Modify) {
        txn.internal_modify_uuid(uuid, &ModifyList::new_list(vec![modify]))
            .expect("modify");
    }

    async fn pages(server: &QueryServer, uuid: Uuid) -> AdminPages {
        let mut txn = server.read().await.expect("txn");
        let entry = txn.internal_search_uuid(uuid).expect("entry");
        // As after signing in: nothing is unlocked.
        let ident = Identity::from_impersonate_entry_readonly(entry);
        txn.admin_pages(&ident).expect("pages")
    }

    /// A profile for the members of TEAM. `None` in `changes` lets them only read.
    fn profile(
        uuid: Uuid,
        target: ProtoFilter,
        reads: &[Attribute],
        changes: Option<Attribute>,
    ) -> EntryInitNew {
        let mut acp = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (
                Attribute::Class,
                EntryClass::AccessControlProfile.to_value()
            ),
            (
                Attribute::Class,
                EntryClass::AccessControlTargetScope.to_value()
            ),
            (
                Attribute::Class,
                EntryClass::AccessControlReceiverGroup.to_value()
            ),
            (Attribute::Class, EntryClass::AccessControlSearch.to_value()),
            (
                Attribute::Name,
                Value::new_iname(&format!("profile_{uuid}"))
            ),
            (Attribute::Uuid, Value::Uuid(uuid)),
            (Attribute::AcpReceiverGroup, Value::ReferN(TEAM))
        );
        acp.add_ava(Attribute::AcpTargetScope, Value::JsonFilt(target));
        for attr in reads {
            acp.add_ava(Attribute::AcpSearchAttr, Value::new_iutf8n(attr.as_str()));
        }
        if let Some(attr) = changes {
            acp.add_ava(Attribute::Class, EntryClass::AccessControlModify.to_value());
            acp.add_ava(
                Attribute::AcpModifyPresentAttr,
                Value::new_iutf8n(attr.as_str()),
            );
        }
        acp
    }

    fn class_is(class: EntryClass) -> ProtoFilter {
        ProtoFilter::Eq(Attribute::Class.to_string(), class.to_string())
    }

    #[qs_test]
    async fn test_admin_pages_of_builtin_groups(server: &QueryServer) {
        let mut txn = server.write(duration_from_epoch_now()).await.expect("txn");
        setup(&mut txn);
        txn.commit().expect("commit");
        assert_eq!(pages(server, READER).await, NOBODY);
        assert_eq!(pages(server, UUID_ANONYMOUS).await, NOBODY);
        assert_eq!(
            pages(server, UUID_IDM_ADMIN).await,
            AdminPages {
                sign_in_policies: true,
                ..ALL
            }
        );
        // Sets who manages a group.
        assert_eq!(
            pages(server, UUID_ADMIN).await,
            AdminPages {
                delegations: true,
                scim_targets: true,
                access_rules: true,
                providers: true,
                server: true,
                ..GROUPS
            }
        );

        for (role, expected) in [
            (UUID_IDM_PEOPLE_ADMINS, PEOPLE),
            (UUID_IDM_PEOPLE_ON_BOARDING, PEOPLE),
            // Makes reset links.
            (UUID_IDM_SERVICE_DESK, PEOPLE),
            (UUID_IDM_GROUP_ADMINS, GROUPS),
            (UUID_IDM_ACCOUNT_POLICY_ADMINS, GROUPS),
            (
                UUID_IDM_ACCESS_CONTROL_ADMINS,
                AdminPages {
                    delegations: true,
                    access_rules: true,
                    ..GROUPS
                },
            ),
            (
                UUID_IDM_OAUTH2_ADMINS,
                AdminPages {
                    sign_in_policies: true,
                    ..OAUTH2
                },
            ),
            (UUID_IDM_SCIM_PROVISIONING_ADMINS, SCIM_TARGETS),
            (UUID_IDM_OAUTH2_CLIENT_ADMINS, PROVIDERS),
            // They link people on the page of each person, and need another role to open it.
            (UUID_IDM_OAUTH2_ACCOUNT_ADMINS, NOBODY),
            // They only read others.
            (UUID_IDM_PEOPLE_PII_READ, NOBODY),
            (UUID_IDM_ACCOUNT_MAIL_READ, NOBODY),
            (UUID_IDM_UNIX_AUTHENTICATION_READ, NOBODY),
            (UUID_IDM_RADIUS_SERVERS, NOBODY),
            // They change only themselves.
            (UUID_IDM_PEOPLE_SELF_NAME_WRITE, NOBODY),
            (UUID_IDM_PEOPLE_SELF_MAIL_WRITE, NOBODY),
            // They manage something that has no page.
            (UUID_IDM_SCHEMA_ADMINS, NOBODY),
            (UUID_IDM_SERVICE_ACCOUNT_ADMINS, NOBODY),
            (UUID_IDM_RECYCLE_BIN_ADMINS, NOBODY),
            // Their rules are about the domain entry and about synchronisation.
            (UUID_DOMAIN_ADMINS, SERVER),
            // The switch that this replaces.
            (UUID_IDM_UI_ENABLE_EXPERIMENTAL_FEATURES, NOBODY),
        ] {
            let mut txn = server.write(duration_from_epoch_now()).await.expect("txn");
            change(
                &mut txn,
                role,
                Modify::Present(Attribute::Member, Value::ReferN(READER)),
            );
            txn.commit().expect("commit");
            assert_eq!(pages(server, READER).await, expected, "{role}");

            // It ends with the membership.
            let mut txn = server.write(duration_from_epoch_now()).await.expect("txn");
            change(
                &mut txn,
                role,
                Modify::Removed(Attribute::Member, PartialValue::Refer(READER)),
            );
            txn.commit().expect("commit");
            assert_eq!(pages(server, READER).await, NOBODY, "{role}");
        }
    }

    #[qs_test]
    async fn test_admin_pages_of_entry_managers(server: &QueryServer) {
        let mut txn = server.write(duration_from_epoch_now()).await.expect("txn");
        setup(&mut txn);
        txn.commit().expect("commit");

        for (entry, manager, expected) in [
            (MANAGED, READER, GROUPS),
            (MANAGED, TEAM, GROUPS),
            (MANAGED, OTHER, NOBODY),
            // No profile gives rights to the manager of a person.
            (OTHER, READER, NOBODY),
        ] {
            let mut txn = server.write(duration_from_epoch_now()).await.expect("txn");
            change(
                &mut txn,
                entry,
                Modify::Present(Attribute::EntryManagedBy, Value::Refer(manager)),
            );
            txn.commit().expect("commit");
            assert_eq!(pages(server, READER).await, expected, "{entry} {manager}");

            let mut txn = server.write(duration_from_epoch_now()).await.expect("txn");
            change(&mut txn, entry, Modify::Purged(Attribute::EntryManagedBy));
            txn.commit().expect("commit");
        }
        assert_eq!(pages(server, READER).await, NOBODY);
    }

    #[qs_test]
    async fn test_admin_pages_of_own_profiles(server: &QueryServer) {
        let mut txn = server.write(duration_from_epoch_now()).await.expect("txn");
        setup(&mut txn);
        txn.commit().expect("commit");

        let person = || class_is(EntryClass::Person);
        let in_managed = || {
            ProtoFilter::Eq(
                Attribute::MemberOf.to_string(),
                MANAGED.as_hyphenated().to_string(),
            )
        };
        let list = [Attribute::Class, Attribute::Name, Attribute::DisplayName];
        let mail = Some(Attribute::Mail);
        for (what, target, reads, changes, expected) in [
            ("read all", person(), &list[..], None, NOBODY),
            ("change all", person(), &list[..], mail.clone(), PEOPLE),
            ("not listed", person(), &list[..2], mail.clone(), NOBODY),
            (
                "some people",
                ProtoFilter::And(vec![person(), in_managed()]),
                &list[..],
                mail.clone(),
                PEOPLE,
            ),
            (
                "themselves",
                ProtoFilter::And(vec![person(), ProtoFilter::SelfUuid]),
                &list[..],
                mail.clone(),
                NOBODY,
            ),
            (
                "everyone else",
                ProtoFilter::And(vec![
                    person(),
                    ProtoFilter::AndNot(Box::new(ProtoFilter::SelfUuid)),
                ]),
                &list[..],
                mail.clone(),
                PEOPLE,
            ),
            (
                "service accounts",
                class_is(EntryClass::ServiceAccount),
                &list[..],
                mail.clone(),
                NOBODY,
            ),
            (
                "built-in groups",
                class_is(EntryClass::System),
                &list[..],
                mail.clone(),
                GROUPS,
            ),
            (
                "the domain",
                ProtoFilter::Eq(
                    Attribute::Uuid.to_string(),
                    STR_UUID_DOMAIN_INFO.to_string(),
                ),
                &list[..],
                mail.clone(),
                NOBODY,
            ),
            (
                "all but the domain",
                ProtoFilter::AndNot(Box::new(ProtoFilter::Eq(
                    Attribute::Uuid.to_string(),
                    STR_UUID_DOMAIN_INFO.to_string(),
                ))),
                &list[..],
                mail.clone(),
                ANY_ENTRY,
            ),
            (
                "one person",
                ProtoFilter::Eq(
                    Attribute::Uuid.to_string(),
                    OTHER.as_hyphenated().to_string(),
                ),
                &list[..],
                mail.clone(),
                ANY_ENTRY,
            ),
            (
                "people or clients",
                ProtoFilter::Or(vec![person(), class_is(EntryClass::OAuth2ResourceServer)]),
                &list[..],
                mail,
                AdminPages {
                    groups: false,
                    ..ALL
                },
            ),
        ] {
            let mut txn = server.write(duration_from_epoch_now()).await.expect("txn");
            let uuid = Uuid::new_v4();
            txn.internal_create(vec![profile(uuid, target, reads, changes)])
                .expect("create");
            txn.commit().expect("commit");
            assert_eq!(pages(server, READER).await, expected, "{what}");
            assert_eq!(pages(server, OTHER).await, NOBODY, "{what}");

            let mut txn = server.write(duration_from_epoch_now()).await.expect("txn");
            txn.internal_delete_uuid(uuid).expect("delete");
            txn.commit().expect("commit");
            assert_eq!(pages(server, READER).await, NOBODY, "{what}");
        }
    }

    #[qs_test]
    async fn test_admin_pages_only_while_a_profile_is_in_force(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        let now = OffsetDateTime::UNIX_EPOCH + ct;
        let hour = time::Duration::hours(1);
        let mut txn = server.write(ct).await.expect("txn");
        setup(&mut txn);
        let list = [Attribute::Class, Attribute::Name, Attribute::DisplayName];
        txn.internal_create(vec![profile(
            PROFILE,
            class_is(EntryClass::Person),
            &list,
            Some(Attribute::Mail),
        )])
        .expect("create");
        txn.commit().expect("commit");
        assert_eq!(pages(server, READER).await, PEOPLE);

        // Unlocking gives the right, so the page is of use.
        let mut txn = server.write(ct).await.expect("txn");
        change(
            &mut txn,
            PROFILE,
            Modify::Present(Attribute::AcpRequireReauth, Value::Bool(true)),
        );
        txn.commit().expect("commit");
        assert_eq!(pages(server, READER).await, PEOPLE);

        let mut txn = server.write(ct).await.expect("txn");
        change(
            &mut txn,
            PROFILE,
            Modify::Present(
                Attribute::AcpTimeRestrictionEnd,
                Value::DateTime(now - hour),
            ),
        );
        txn.commit().expect("commit");
        assert_eq!(pages(server, READER).await, NOBODY);
    }

    /// Somebody with a session of this kind, which can only read now.
    fn session(
        txn: &mut QueryServerReadTransaction<'_>,
        uuid: Uuid,
        scope: SessionScope,
    ) -> Identity {
        let stored = txn.internal_search_uuid(uuid).expect("entry");
        let mut entry = person("with_a_session", uuid);
        for group in stored
            .get_ava_refer(Attribute::MemberOf)
            .into_iter()
            .flatten()
        {
            entry.add_ava(Attribute::MemberOf, Value::ReferN(*group));
        }
        let session_id = Uuid::new_v4();
        entry.add_ava(
            Attribute::UserAuthTokenSession,
            Value::Session(
                session_id,
                Session {
                    label: "test".to_string(),
                    state: SessionState::NeverExpires,
                    issued_at: OffsetDateTime::UNIX_EPOCH,
                    issued_by: IdentityId::User(uuid),
                    cred_id: Uuid::new_v4(),
                    scope,
                    type_: AuthType::Passkey,
                    ext_metadata: SessionExtMetadata::None,
                },
            ),
        );
        Identity::new(
            IdentType::User(IdentUser {
                entry: Arc::new(entry.into_sealed_committed()),
            }),
            Source::Internal,
            session_id,
            AccessScope::ReadOnly,
            Limits::unlimited(),
            None,
        )
    }

    /// The reader after signing in, when nothing is unlocked.
    fn locked(txn: &mut QueryServerReadTransaction<'_>) -> Identity {
        session(txn, READER, SessionScope::PrivilegeCapable)
    }

    async fn offers(server: &QueryServer, kind: AdminKind) -> bool {
        let mut txn = server.read().await.expect("txn");
        let ident = locked(&mut txn);
        txn.may_see_more_unlocked(&ident, kind)
    }

    /// Of what the list of people and the page of OTHER have for this reader.
    fn sees_other(txn: &mut QueryServerReadTransaction<'_>, ident: &Identity) -> bool {
        let people = DirectoryKind::People;
        let list = txn.directory_list(ident, people, "", 1, 50).expect("list");
        let is_listed = list.rows.iter().any(|row| row.uuid == OTHER);
        let record = txn.directory_record(ident, people, OTHER);
        assert_eq!(record.is_ok(), is_listed);
        assert_eq!(list.total, if is_listed { 2 } else { 1 });
        is_listed
    }

    /// READER may see all people, with this condition.
    async fn setup_condition(server: &QueryServer, ct: Duration, attr: Attribute, value: Value) {
        let mut txn = server.write(ct).await.expect("txn");
        setup(&mut txn);
        // The list needs all but the last, which the page of one person searches for.
        let reads = [
            Attribute::Class,
            Attribute::Name,
            Attribute::DisplayName,
            Attribute::Uuid,
        ];
        let mut acp = profile(PROFILE, class_is(EntryClass::Person), &reads, None);
        acp.add_ava(attr, value);
        txn.internal_create(vec![acp]).expect("create");
        txn.commit().expect("commit");
    }

    #[qs_test]
    async fn test_unlocking_shows_more(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        let people = DirectoryKind::People;
        setup_condition(server, ct, Attribute::AcpRequireReauth, Value::Bool(true)).await;

        let mut txn = server.read().await.expect("txn");
        let ident = locked(&mut txn);
        assert!(!sees_other(&mut txn, &ident));
        assert!(txn.directory_may_see_more_unlocked(&ident, people));
        // Only for what the profile is about.
        assert!(!txn.directory_may_see_more_unlocked(&ident, DirectoryKind::Groups));
        assert!(!txn.directory_may_see_more_unlocked(&ident, DirectoryKind::Clients));
        assert!(!txn.scim_targets_may_see_more_unlocked(&ident));
        // The list says the same, whatever is searched for and found.
        for (query, total) in [("", 1), ("reader", 1), ("other", 0), ("nobody", 0)] {
            let list = txn
                .directory_list(&ident, people, query, 1, 50)
                .expect("list");
            assert_eq!(
                (list.total, list.may_see_more_unlocked),
                (total, true),
                "{query}"
            );
        }

        // Then there is nothing to offer.
        let unlocked = ident.project_reauthenticated(txn.get_accesscontrols().get_curtime());
        assert!(sees_other(&mut txn, &unlocked));
        assert!(!txn.directory_may_see_more_unlocked(&unlocked, people));

        // The profile is not for them.
        let other = session(&mut txn, OTHER, SessionScope::PrivilegeCapable);
        assert!(!txn.directory_may_see_more_unlocked(&other, people));
        // Nobody who can confirm anything.
        assert!(!txn.directory_may_see_more_unlocked(&Identity::from_internal(), people));
    }

    /// Unlocking would fail for these sessions.
    #[qs_test]
    async fn test_unlocking_is_not_possible(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        let people = DirectoryKind::People;
        setup_condition(server, ct, Attribute::AcpReauthMaxAge, Value::Uint32(300)).await;
        let mut txn = server.read().await.expect("txn");
        let now = txn.get_accesscontrols().get_curtime();
        let too_old = now - time::Duration::seconds(301);

        let ident = locked(&mut txn);
        assert!(txn.directory_may_see_more_unlocked(&ident, people));

        // A read-only API token. It is not one of the sessions, although there is one that can.
        let mut token = ident.clone();
        token.session_id = Uuid::new_v4();
        // Signed in with an external identity provider.
        let external = session(&mut txn, READER, SessionScope::ReadOnly);
        // Signed in with a generated password: always unlocked, but too old for the profile.
        let generated = session(&mut txn, READER, SessionScope::ReadWrite);
        let generated_old = generated.project_reauthenticated(too_old);
        for (what, ident) in [
            ("token", token),
            ("external", external),
            ("generated password", generated_old),
        ] {
            assert!(!sees_other(&mut txn, &ident), "{what}");
            assert!(
                !txn.directory_may_see_more_unlocked(&ident, people),
                "{what}"
            );
            let list = txn.directory_list(&ident, people, "", 1, 50).expect("list");
            assert!(!list.may_see_more_unlocked, "{what}");
        }
        // While it is new, it sees all.
        assert!(sees_other(
            &mut txn,
            &generated.project_reauthenticated(now)
        ));
    }

    /// The offer must not tell that there is somebody else.
    #[qs_test]
    async fn test_unlocking_offer_does_not_depend_on_entries(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        setup_condition(server, ct, Attribute::AcpRequireReauth, Value::Bool(true)).await;
        assert!(offers(server, AdminKind::People).await);

        let mut txn = server.write(ct).await.expect("txn");
        txn.internal_delete_uuid(OTHER).expect("delete");
        txn.commit().expect("commit");
        let mut txn = server.read().await.expect("txn");
        let ident = locked(&mut txn);
        let unlocked = ident.project_reauthenticated(txn.get_accesscontrols().get_curtime());
        assert!(!sees_other(&mut txn, &unlocked));
        assert!(txn.directory_may_see_more_unlocked(&ident, DirectoryKind::People));
        drop(txn);

        // Nor that the reader manages something: they don't.
        let mut txn = server.write(ct).await.expect("txn");
        let mut acp = profile(
            Uuid::new_v4(),
            class_is(EntryClass::Group),
            &[Attribute::Class, Attribute::Name],
            None,
        );
        acp.remove_ava(Attribute::AcpReceiverGroup);
        acp.remove_ava(Attribute::Class);
        for class in [
            EntryClass::Object,
            EntryClass::AccessControlProfile,
            EntryClass::AccessControlTargetScope,
            EntryClass::AccessControlReceiverEntryManager,
            EntryClass::AccessControlSearch,
        ] {
            acp.add_ava(Attribute::Class, class.to_value());
        }
        acp.add_ava(Attribute::AcpRequireReauth, Value::Bool(true));
        txn.internal_create(vec![acp]).expect("create");
        txn.commit().expect("commit");
        assert!(offers(server, AdminKind::Groups).await);
    }

    /// An unlocked session can be too old for a profile.
    #[qs_test]
    async fn test_unlocking_again_shows_more(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        let people = DirectoryKind::People;
        setup_condition(server, ct, Attribute::AcpReauthMaxAge, Value::Uint32(300)).await;

        let mut txn = server.read().await.expect("txn");
        let now = txn.get_accesscontrols().get_curtime();
        let ident = locked(&mut txn);
        for (session, sees, offer) in [
            (ident.clone(), false, true),
            (ident.project_reauthenticated(now), true, false),
            (
                ident.project_reauthenticated(now - time::Duration::seconds(299)),
                true,
                false,
            ),
            (
                ident.project_reauthenticated(now - time::Duration::seconds(301)),
                false,
                true,
            ),
        ] {
            assert_eq!(sees_other(&mut txn, &session), sees);
            assert_eq!(txn.directory_may_see_more_unlocked(&session, people), offer);
        }
        drop(txn);

        // No session is ever new enough.
        let mut txn = server.write(ct).await.expect("txn");
        txn.internal_modify_uuid(
            PROFILE,
            &ModifyList::new_purge_and_set(Attribute::AcpReauthMaxAge, Value::Uint32(0)),
        )
        .expect("modify");
        txn.commit().expect("commit");
        assert!(!offers(server, AdminKind::People).await);
    }

    #[qs_test]
    async fn test_unlocking_shows_nothing_more(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        let now = OffsetDateTime::UNIX_EPOCH + ct;
        let hour = time::Duration::hours(1);
        let list = [Attribute::Class, Attribute::Name, Attribute::DisplayName];
        let mut txn = server.write(ct).await.expect("txn");
        setup(&mut txn);
        txn.commit().expect("commit");
        for kind in [
            AdminKind::People,
            AdminKind::Groups,
            AdminKind::OAuth2,
            AdminKind::ScimTargets,
            AdminKind::AccessRules,
            AdminKind::SignInPolicies,
        ] {
            // No built-in profile asks for it.
            assert!(!offers(server, kind).await, "{kind:?}");
        }

        let create =
            |target: ProtoFilter, reads: &[Attribute], conditions: &[(Attribute, Value)]| {
                let mut acp = profile(Uuid::new_v4(), target, reads, None);
                for (attr, value) in conditions {
                    acp.add_ava(attr.clone(), value.clone());
                }
                acp
            };
        let person = || class_is(EntryClass::Person);
        let locked = (Attribute::AcpRequireReauth, Value::Bool(true));
        let over = (
            Attribute::AcpTimeRestrictionEnd,
            Value::DateTime(now - hour),
        );
        let later = (
            Attribute::AcpTimeRestrictionStart,
            Value::DateTime(now + hour),
        );
        for (what, profiles, expected) in [
            ("no condition", vec![create(person(), &list, &[])], false),
            (
                "locked",
                vec![create(person(), &list, std::slice::from_ref(&locked))],
                true,
            ),
            (
                "its time is over",
                vec![create(person(), &list, &[locked.clone(), over])],
                false,
            ),
            (
                "its time has not come",
                vec![create(person(), &list, &[locked.clone(), later])],
                false,
            ),
            (
                "only the reader",
                vec![create(
                    ProtoFilter::SelfUuid,
                    &list,
                    std::slice::from_ref(&locked),
                )],
                false,
            ),
            (
                "not enough for the list",
                vec![create(person(), &list[..2], std::slice::from_ref(&locked))],
                false,
            ),
            (
                "enough together",
                vec![
                    create(person(), &list[..2], &[]),
                    create(person(), &list[2..], std::slice::from_ref(&locked)),
                ],
                true,
            ),
            (
                "the same without a condition",
                vec![
                    create(person(), &list, &[]),
                    create(person(), &list, std::slice::from_ref(&locked)),
                ],
                false,
            ),
            (
                "only more about them",
                vec![
                    create(person(), &list, &[]),
                    create(person(), &[Attribute::Mail], &[locked]),
                ],
                false,
            ),
        ] {
            let uuids: Vec<_> = profiles.iter().filter_map(|acp| acp.get_uuid()).collect();
            assert_eq!(uuids.len(), profiles.len());
            let mut txn = server.write(ct).await.expect("txn");
            txn.internal_create(profiles).expect("create");
            txn.commit().expect("commit");
            assert_eq!(offers(server, AdminKind::People).await, expected, "{what}");

            let mut txn = server.write(ct).await.expect("txn");
            for uuid in uuids {
                txn.internal_delete_uuid(uuid).expect("delete");
            }
            txn.commit().expect("commit");
        }
    }

    /// Every class that an entry has must count as possible for its kind. This finds built-in
    /// classes that are missing in [`AdminKind::sometimes`].
    #[qs_test]
    async fn test_admin_pages_know_the_classes_of_builtin_entries(server: &QueryServer) {
        let mut txn = server.read().await.expect("txn");
        for kind in [
            AdminKind::People,
            AdminKind::Groups,
            AdminKind::OAuth2,
            AdminKind::ScimTargets,
            AdminKind::AccessRules,
            AdminKind::SignInPolicies,
        ] {
            for entry in txn
                .internal_search(filter!(f_eq(Attribute::Class, kind.class().into())))
                .expect("search")
            {
                for class in entry
                    .get_ava_as_iutf8(Attribute::Class)
                    .into_iter()
                    .flatten()
                {
                    assert_ne!(
                        kind.has_class(class, txn.get_schema()),
                        Some(false),
                        "{kind:?} {} {class}",
                        entry.get_display_id()
                    );
                }
            }
        }
    }

    /// For members of any two built-in groups: a page that is of use, by the access checks over
    /// the entries that exist, is never missing.
    #[qs_test]
    async fn test_admin_pages_hide_nothing_from_builtin_groups(server: &QueryServer) {
        let mut txn = server.write(duration_from_epoch_now()).await.expect("txn");
        setup(&mut txn);
        let mut client = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (
                Attribute::Class,
                EntryClass::OAuth2ResourceServer.to_value()
            ),
            (
                Attribute::Class,
                EntryClass::OAuth2ResourceServerPublic.to_value()
            ),
            (Attribute::Name, Value::new_iname("client")),
            (Attribute::DisplayName, Value::new_utf8s("client"))
        );
        client.add_ava(
            Attribute::OAuth2RsOriginLanding,
            Value::new_url_s("https://client.example.com").expect("url"),
        );
        let target = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (
                Attribute::Class,
                EntryClass::ScimProvisioningTarget.to_value()
            ),
            (Attribute::Name, Value::new_iname("target")),
            (
                Attribute::ScimTargetUrl,
                Value::new_url_s("https://target.example.com/scim/v2").expect("url")
            )
        );
        let policy = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::SignInPolicy.to_value()),
            (Attribute::Name, Value::new_iname("policy"))
        );
        txn.internal_create(vec![client, target, policy])
            .expect("create");
        let roles: Vec<Uuid> = txn
            .internal_search(filter!(f_eq(Attribute::Class, EntryClass::Group.into())))
            .expect("groups")
            .iter()
            .filter(|group| {
                group.get_uuid() < DYNAMIC_RANGE_MINIMUM_UUID
                    && !group.attribute_equality(Attribute::Class, &EntryClass::DynGroup.into())
            })
            .map(|group| group.get_uuid())
            .collect();
        txn.commit().expect("commit");
        assert!(roles.len() > 20);

        for (i, first) in roles.iter().enumerate() {
            // The first with itself is that group alone.
            for second in &roles[i..] {
                let mut txn = server.write(duration_from_epoch_now()).await.expect("txn");
                for role in BTreeSet::from([first, second]) {
                    change(
                        &mut txn,
                        *role,
                        Modify::Present(Attribute::Member, Value::ReferN(READER)),
                    );
                }
                txn.commit().expect("commit");

                let shown = pages(server, READER).await;
                let mut txn = server.read().await.expect("txn");
                let entry = txn.internal_search_uuid(READER).expect("entry");
                let ident = Identity::from_impersonate_entry_readonly(entry);
                for (kind, shown) in [
                    (AdminKind::People, shown.people),
                    (AdminKind::Groups, shown.groups),
                    (AdminKind::OAuth2, shown.oauth2),
                    (AdminKind::ScimTargets, shown.scim_targets),
                    (AdminKind::AccessRules, shown.access_rules),
                    (AdminKind::SignInPolicies, shown.sign_in_policies),
                    (AdminKind::Providers, shown.providers),
                ] {
                    let mut entries = txn
                        .internal_search(filter!(f_eq(Attribute::Class, kind.class().into())))
                        .expect("search");
                    if kind == AdminKind::AccessRules {
                        // There are many, and no built-in rule tells one from another.
                        entries.truncate(5);
                    }
                    let access = txn.get_accesscontrols();
                    let unlocked = ident.project_reauthenticated(access.get_curtime());
                    let of_use = access.create_class_permission_check(&ident, &kind.class())
                        || access
                            .effective_permission_check(&unlocked, None, &entries)
                            .expect("permissions")
                            .iter()
                            .any(|may| may.target != READER && is_managed(may, kind));
                    assert!(shown || !of_use, "{kind:?} for {first} and {second}");
                }
                drop(txn);

                let mut txn = server.write(duration_from_epoch_now()).await.expect("txn");
                for role in BTreeSet::from([first, second]) {
                    change(
                        &mut txn,
                        *role,
                        Modify::Removed(Attribute::Member, PartialValue::Refer(READER)),
                    );
                }
                txn.commit().expect("commit");
            }
        }
    }
}
