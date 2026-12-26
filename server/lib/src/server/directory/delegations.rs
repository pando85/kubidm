//! Kubidm: the delegations of [`crate::server::delegation`] as the web interface shows them.
//!
//! Only `idm_access_control_admins` see delegations, and then all of them, with the names of the
//! groups. They may not have the right to open these groups, see [`DirectoryRef::entry`].

use super::rules::DirectoryRule;
use super::*;
use crate::server::delegation::{
    delegation_list_of_group, may_administer_delegations, DelegationTemplate,
};
use kubidm_proto::v1::DelegationGrant;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryDelegation {
    pub uuid: Uuid,
    pub name: String,
    /// What it gives. `None` if this version doesn't know it, and then it gives nothing.
    pub template: Option<DelegationTemplate>,
    /// The groups whose members have the rights. There is one, unless something else than the
    /// server changed the delegation.
    pub receivers: Vec<DirectoryRef>,
    /// The group whose members the rights are about. `None` if it was deleted, and then the
    /// delegation gives nothing.
    pub scope: Option<DirectoryRef>,
    /// Which of the members, if not all.
    pub narrowed: Option<DirectoryRule>,
    /// Who added it, if they are still there.
    pub granted_by: Option<DirectoryRef>,
    pub enabled: bool,
    /// See [`DelegationGrant::drift`].
    pub drift: Vec<String>,
}

impl QueryServerReadTransaction<'_> {
    /// All delegations, by the names of the groups.
    #[instrument(level = "debug", skip_all)]
    pub fn directory_delegations(
        &mut self,
        ident: &Identity,
    ) -> Result<Vec<DirectoryDelegation>, OperationError> {
        let grants = self.delegation_list(ident)?;
        self.directory_of_grants(ident, grants)
    }

    #[instrument(level = "debug", skip_all)]
    pub fn directory_delegation(
        &mut self,
        ident: &Identity,
        uuid: Uuid,
    ) -> Result<DirectoryDelegation, OperationError> {
        let grant = self.delegation_get(ident, &uuid.to_string())?;
        self.directory_of_grant(ident, grant)
    }

    /// The delegations to the members of this group, and those over them, also through a group that
    /// it is in. Those over the members leave out people with high privilege. `None` if the reader may
    /// not see delegations.
    #[instrument(level = "debug", skip_all)]
    pub fn directory_delegations_of_group(
        &mut self,
        ident: &Identity,
        group: Uuid,
    ) -> Result<Option<Vec<DirectoryDelegation>>, OperationError> {
        if !may_administer_delegations(ident) {
            return Ok(None);
        }
        let grants = delegation_list_of_group(self, ident, group)?;
        self.directory_of_grants(ident, grants).map(Some)
    }

    /// The group with this name, SPN or UUID, for a new delegation. Who may add one can name every
    /// group, also one that they can't see, and learns only that it is there.
    ///
    /// [`OperationError::NoMatchingEntries`] if nothing has this name, or something else has.
    #[instrument(level = "debug", skip_all)]
    pub fn directory_delegation_group(
        &mut self,
        ident: &Identity,
        name: &str,
    ) -> Result<Uuid, OperationError> {
        if !may_administer_delegations(ident) {
            return Err(OperationError::AccessDenied);
        }
        let uuid = self.name_to_uuid(name).map_err(|err| match err {
            // Something that can't be a name.
            OperationError::InvalidValueState => OperationError::NoMatchingEntries,
            err => err,
        })?;
        self.directory_is_group(uuid)?
            .then_some(uuid)
            .ok_or(OperationError::NoMatchingEntries)
    }

    fn directory_of_grants(
        &mut self,
        ident: &Identity,
        grants: Vec<DelegationGrant>,
    ) -> Result<Vec<DirectoryDelegation>, OperationError> {
        let mut delegations = grants
            .into_iter()
            .map(|grant| self.directory_of_grant(ident, grant))
            .collect::<Result<Vec<_>, _>>()?;
        delegations.sort_by_cached_key(|delegation| {
            let name = |group: &DirectoryRef| group.name.clone();
            (
                delegation.receivers.first().map(name),
                delegation.scope.as_ref().map(name),
                delegation.template,
            )
        });
        Ok(delegations)
    }

    fn directory_of_grant(
        &mut self,
        ident: &Identity,
        grant: DelegationGrant,
    ) -> Result<DirectoryDelegation, OperationError> {
        let narrowed = grant
            .filter
            .map(|filter| {
                Ok::<_, OperationError>(DirectoryRule {
                    names: self.directory_rule_names(ident, &filter)?,
                    filter: Some(filter),
                    fault: None,
                })
            })
            .transpose()?;
        let receivers = grant.receivers.iter().map(|group| group.uuid).collect();
        let mut named = |uuid: Option<Uuid>| {
            Ok::<_, OperationError>(match uuid {
                Some(uuid) => self.directory_refs(ident, &BTreeSet::from([uuid]))?.pop(),
                None => None,
            })
        };
        Ok(DirectoryDelegation {
            scope: named(grant.scope.map(|group| group.uuid))?,
            granted_by: named(grant.delegated_by.map(|person| person.uuid))?,
            receivers: self.directory_refs(ident, &receivers)?,
            uuid: grant.uuid,
            name: grant.name,
            template: grant
                .template
                .as_deref()
                .and_then(DelegationTemplate::from_name),
            narrowed,
            enabled: grant.enabled,
            drift: grant.drift,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const READER: Uuid = Uuid::from_u128(0x2f21_0000_0000_4000_8000_0000_0000_0001);
    const TARGET: Uuid = Uuid::from_u128(0x2f21_0000_0000_4000_8000_0000_0000_0002);
    const HELPERS: Uuid = Uuid::from_u128(0x2f21_0000_0000_4000_8000_0000_0000_0003);
    const STAFF: Uuid = Uuid::from_u128(0x2f21_0000_0000_4000_8000_0000_0000_0004);
    const OFFICE: Uuid = Uuid::from_u128(0x2f21_0000_0000_4000_8000_0000_0000_0005);
    const TEAM: Uuid = Uuid::from_u128(0x2f21_0000_0000_4000_8000_0000_0000_0006);
    const INNER: Uuid = Uuid::from_u128(0x2f21_0000_0000_4000_8000_0000_0000_0007);

    fn group(name: &str, uuid: Uuid) -> EntryInitNew {
        entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname(name)),
            (Attribute::Uuid, Value::Uuid(uuid))
        )
    }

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

    fn ident(txn: &mut QueryServerReadTransaction<'_>, uuid: Uuid) -> Identity {
        let entry = txn.internal_search_uuid(uuid).expect("an account");
        Identity::from_impersonate_entry_readonly(entry)
    }

    async fn set_member(server: &QueryServer, group: Uuid, is_member: bool) {
        let mut txn = server.write(duration_from_epoch_now()).await.expect("txn");
        let change = if is_member {
            Modify::Present(Attribute::Member, Value::ReferN(READER))
        } else {
            Modify::Removed(Attribute::Member, PartialValue::Refer(READER))
        };
        txn.internal_modify_uuid(group, &ModifyList::new_list(vec![change]))
            .expect("modify");
        txn.commit().expect("commit");
    }

    #[qs_test]
    async fn test_directory_delegations(server: &QueryServer) {
        let mut txn = server.write(duration_from_epoch_now()).await.expect("txn");
        // INNER is in TEAM, which is in STAFF.
        let mut staff = group("staff", STAFF);
        staff.add_ava(Attribute::Member, Value::ReferN(TEAM));
        let mut team = group("team", TEAM);
        team.add_ava(Attribute::Member, Value::ReferN(INNER));
        txn.internal_create(vec![
            team,
            group("inner", INNER),
            person("reader", READER),
            person("target", TARGET),
            group("helpers", HELPERS),
            staff,
            group("office", OFFICE),
        ])
        .expect("create");
        let system = Identity::from_internal();
        let narrow = ProtoFilter::Eq(Attribute::MemberOf.to_string(), "staff".to_string());
        for (template, scope, filter) in [
            ("helpdesk", "staff", None),
            ("user_admin", "office", Some(&narrow)),
        ] {
            txn.delegation_grant(&system, template, "helpers", scope, filter)
                .expect("grant");
        }
        txn.commit().expect("commit");

        // Neither someone without rights, nor a receiver.
        for receives in [false, true] {
            if receives {
                set_member(server, HELPERS, true).await;
            }
            let mut txn = server.read().await.expect("txn");
            let reader = ident(&mut txn, READER);
            assert_eq!(
                txn.directory_delegations(&reader),
                Err(OperationError::AccessDenied),
                "{receives}"
            );
            assert_eq!(
                txn.directory_delegation(&reader, STAFF),
                Err(OperationError::AccessDenied)
            );
            assert_eq!(txn.directory_delegations_of_group(&reader, STAFF), Ok(None));
            // Not whether there is such a group either.
            for name in ["staff", "nothing"] {
                assert_eq!(
                    txn.directory_delegation_group(&reader, name),
                    Err(OperationError::AccessDenied)
                );
            }
        }
        set_member(server, HELPERS, false).await;

        set_member(server, UUID_IDM_ACCESS_CONTROL_ADMINS, true).await;
        let mut txn = server.read().await.expect("txn");
        let reader = ident(&mut txn, READER);
        let all = txn.directory_delegations(&reader).expect("list");
        let scopes: Vec<_> = all
            .iter()
            .map(|one| one.scope.as_ref().map(|scope| scope.name.as_str()))
            .collect();
        assert_eq!(scopes, [Some("office"), Some("staff")]);
        for one in &all {
            assert_eq!(one.receivers[0].name, "helpers");
            assert!(one.enabled && one.drift.is_empty() && one.granted_by.is_none());
            assert_eq!(
                txn.directory_delegation(&reader, one.uuid).as_ref(),
                Ok(one)
            );
        }
        assert_eq!(all[1].template, Some(DelegationTemplate::Helpdesk));
        assert_eq!(all[1].narrowed, None);
        // The filter has the UUID, and the page gets the name.
        let names = &all[0].narrowed.as_ref().expect("a filter").names;
        let named = names[&STAFF.to_string()].as_ref().expect("a group");
        assert_eq!(named.name, "staff");

        let mut of = |group| {
            txn.directory_delegations_of_group(&reader, group)
                .expect("list")
                .map(|list| list.len())
        };
        assert_eq!(of(HELPERS), Some(2));
        assert_eq!(of(STAFF), Some(1));
        assert_eq!((of(TEAM), of(INNER)), (Some(1), Some(1)));
        assert_eq!(of(UUID_IDM_ALL_PERSONS), Some(0));

        assert_eq!(txn.directory_delegation_group(&reader, "staff"), Ok(STAFF));
        for name in ["target", "nothing", "not a name", &READER.to_string()] {
            assert_eq!(
                txn.directory_delegation_group(&reader, name),
                Err(OperationError::NoMatchingEntries),
                "{name}"
            );
        }
        assert_eq!(
            txn.directory_delegation(&reader, STAFF),
            Err(OperationError::NoMatchingEntries)
        );
    }
}
