//! Kubidm: what the page of an outbound SCIM provisioning target shows, see
//! [`crate::server::scim_provisioning`].
//!
//! Like the rest of the directory, it is read with the access of the reader. Whatever they can't
//! read is `None`, so that the page can tell it from a setting that is not set.
//!
//! The bearer token is never part of it. [`DirectoryScimTarget::has_token`] only says whether there
//! is one, to those who may set it.

use super::{allows, DirectoryRef};
use crate::prelude::*;
use crate::server::access::{AccessControlsTransaction, AccessEffectivePermission};
use crate::server::scim_provisioning::{settings_id, ScimTargetHealth};

/// What the page shows besides the state. The bearer token is not here.
const SETTINGS: [Attribute; 5] = [
    Attribute::ScimTargetUrl,
    Attribute::ScimTargetScopeGroup,
    Attribute::ScimTargetGroup,
    Attribute::ScimTargetPushScopeGroups,
    Attribute::ScimTargetDeprovisionDelete,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryScimTarget {
    pub health: ScimTargetHealth,
    pub description: Option<String>,
    /// It can have a password in it.
    pub url: Option<Url>,
    /// The groups whose members are sent, also those in it through other groups.
    pub scope_groups: Option<Vec<DirectoryRef>>,
    /// The groups that are sent as groups.
    pub groups: Option<Vec<DirectoryRef>>,
    /// `scope_groups` are sent as groups too.
    pub sends_scope_groups: Option<bool>,
    /// Whoever leaves the scope is deleted there, and not only deactivated.
    pub deletes: Option<bool>,
    /// `None` if the reader may not set the token.
    pub has_token: Option<bool>,
    /// Another value after every change of the address, the groups or what happens to whoever leaves,
    /// so that nobody switches on what they did not see. It says nothing about the values.
    pub settings_id: String,
    /// The reader can't read something of the above, except the token.
    pub is_partial: bool,
    /// The reader may switch it on and off and to a trial, now or after confirming that it is them.
    pub may_switch: bool,
    /// The same, without confirming first. An access profile can ask for a recent confirmation, so
    /// this can be `false` in an unlocked session too.
    pub switch_now: bool,
    /// The reader may ask for a full comparison with what the target has.
    pub may_reconcile: bool,
    pub reconcile_now: bool,
}

/// Replacing the value of `attr` takes both rights.
fn replaces(may: &AccessEffectivePermission, attr: &Attribute) -> bool {
    allows(&may.modify_pres, attr) && allows(&may.modify_rem, attr)
}

fn switches(may: &AccessEffectivePermission) -> bool {
    [Attribute::ScimTargetEnabled, Attribute::ScimTargetDryRun]
        .iter()
        .all(|attr| replaces(may, attr))
}

impl QueryServerReadTransaction<'_> {
    /// One target. One that the reader can't see is reported like one that does not exist, with
    /// [`OperationError::NoMatchingEntries`].
    #[instrument(level = "debug", skip_all)]
    pub fn directory_scim_target(
        &mut self,
        ident: &Identity,
        uuid: Uuid,
    ) -> Result<DirectoryScimTarget, OperationError> {
        let found = self.ident_search(
            ident,
            filter_all!(f_and!([
                f_eq(Attribute::Class, EntryClass::ScimProvisioningTarget.into()),
                f_eq(Attribute::Uuid, PartialValue::Uuid(uuid)),
                f_pres(Attribute::Name)
            ])),
        )?;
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
        let stored = found
            .first()
            .cloned()
            .ok_or(OperationError::NoMatchingEntries)?;
        // Only this, and when something changed, is read without the access of the reader.
        let has_token = stored.attribute_pres(Attribute::ScimTargetBearerToken);

        // Never the token.
        let attrs: Vec<Attribute> = [
            Attribute::Class,
            Attribute::Name,
            Attribute::Description,
            Attribute::ScimTargetEnabled,
            Attribute::ScimTargetDryRun,
            Attribute::ScimTargetLastSuccess,
            Attribute::ScimTargetLastError,
            Attribute::ScimTargetPending,
            Attribute::ScimTargetReconcileInterval,
        ]
        .into_iter()
        .chain(SETTINGS)
        .collect();
        let entry = self
            .directory_reduce(ident, &attrs, found)?
            .pop()
            .ok_or(OperationError::NoMatchingEntries)?;
        let health = ScimTargetHealth::new(&entry, &stored, &now)
            .ok_or(OperationError::NoMatchingEntries)?;

        let readable = |attr: &Attribute| allows(&now.search, attr);
        // The value, or the default if the reader can see that there is none.
        let switch = |attr: Attribute| {
            readable(&attr).then(|| entry.get_ava_single_bool(attr).unwrap_or(false))
        };
        let mut groups_of = |attr: Attribute| {
            readable(&attr)
                .then(|| {
                    let groups = entry.get_ava_refer(attr).cloned().unwrap_or_default();
                    self.directory_refs(ident, &groups)
                })
                .transpose()
        };

        Ok(DirectoryScimTarget {
            scope_groups: groups_of(Attribute::ScimTargetScopeGroup)?,
            groups: groups_of(Attribute::ScimTargetGroup)?,
            description: entry
                .get_ava_single_utf8(Attribute::Description)
                .map(str::to_string),
            url: entry.get_ava_single_url(Attribute::ScimTargetUrl).cloned(),
            sends_scope_groups: switch(Attribute::ScimTargetPushScopeGroups),
            deletes: switch(Attribute::ScimTargetDeprovisionDelete),
            has_token: allows(&may.modify_pres, &Attribute::ScimTargetBearerToken)
                .then_some(has_token),
            settings_id: settings_id(&stored),
            is_partial: health.is_partly_hidden || !SETTINGS.iter().all(readable),
            may_switch: switches(&may),
            switch_now: switches(&now),
            may_reconcile: replaces(&may, &Attribute::ScimTargetReconcileRequest),
            reconcile_now: replaces(&now, &Attribute::ScimTargetReconcileRequest),
            health,
        })
    }

    /// Whether some access control profile lets the reader make a target.
    pub fn directory_may_create_scim_target(&self, ident: &Identity) -> bool {
        self.get_accesscontrols()
            .create_class_permission_check(ident, &EntryClass::ScimProvisioningTarget)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHAT: Uuid = Uuid::from_u128(0x2f31_0000_0000_4000_8000_0000_0000_0001);
    const MANAGER: Uuid = Uuid::from_u128(0x2f31_0000_0000_4000_8000_0000_0000_0002);
    const READER: Uuid = Uuid::from_u128(0x2f31_0000_0000_4000_8000_0000_0000_0003);
    const STAFF: Uuid = Uuid::from_u128(0x2f31_0000_0000_4000_8000_0000_0000_0004);
    const TEAM: Uuid = Uuid::from_u128(0x2f31_0000_0000_4000_8000_0000_0000_0005);
    const TOKEN: &str = "s3cret-bearer-token";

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

    fn group(name: &str, uuid: Uuid, member: Uuid) -> EntryInitNew {
        entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname(name)),
            (Attribute::Uuid, Value::Uuid(uuid)),
            (Attribute::Member, Value::ReferN(member))
        )
    }

    async fn setup(server: &QueryServer) {
        let mut txn = server.write(duration_from_epoch_now()).await.expect("txn");
        txn.internal_create(vec![
            person("manager", MANAGER),
            person("reader", READER),
            group("staff", STAFF, READER),
            group("team", TEAM, READER),
        ])
        .expect("create");
        txn.internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (
                Attribute::Class,
                EntryClass::ScimProvisioningTarget.to_value()
            ),
            (Attribute::Name, Value::new_iname("chat")),
            (Attribute::Uuid, Value::Uuid(CHAT)),
            (Attribute::ScimTargetScopeGroup, Value::ReferN(STAFF)),
            (Attribute::ScimTargetEnabled, Value::Bool(true)),
            (
                Attribute::ScimTargetUrl,
                Value::new_url_s("https://chat.example.com/scim/v2").expect("url")
            )
        )])
        .expect("create");
        txn.scim_target_set_bearer_token(&Identity::from_internal(), CHAT, Some(TOKEN))
            .expect("token");
        txn.internal_modify_uuid(
            UUID_IDM_SCIM_PROVISIONING_ADMINS,
            &ModifyList::new_append(Attribute::Member, Value::ReferN(MANAGER)),
        )
        .expect("modify");
        txn.commit().expect("commit");
    }

    fn entry_of(
        txn: &mut QueryServerReadTransaction<'_>,
        uuid: Uuid,
    ) -> std::sync::Arc<EntrySealedCommitted> {
        txn.internal_search_uuid(uuid).expect("entry")
    }

    #[qs_test]
    async fn test_directory_scim_target_for_a_manager(server: &QueryServer) {
        setup(server).await;
        let mut txn = server.read().await.expect("txn");
        let entry = entry_of(&mut txn, MANAGER);
        let locked = Identity::from_impersonate_entry_readonly(entry.clone());
        let chat = txn.directory_scim_target(&locked, CHAT).expect("target");
        assert_eq!(chat.health.uuid, CHAT);
        assert_eq!(chat.health.name, "chat");
        assert_eq!(chat.health.enabled, Some(true));
        assert_eq!(
            chat.url.as_ref().map(Url::as_str),
            Some("https://chat.example.com/scim/v2")
        );
        let groups = chat.scope_groups.as_ref().expect("groups");
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].name, "staff");
        // The right to manage targets is not one to open groups.
        assert!(groups[0].entry.is_none());
        // Nothing set, which the reader can see.
        assert_eq!(chat.groups, Some(Vec::new()));
        assert_eq!(chat.sends_scope_groups, Some(false));
        assert_eq!(chat.deletes, Some(false));
        assert!(!chat.is_partial);
        // That there is a token, and not which.
        assert_eq!(chat.has_token, Some(true));
        assert!(!format!("{chat:?}").contains(TOKEN));
        // Every change takes an unlocked session.
        assert!(chat.may_switch && chat.may_reconcile);
        assert!(!chat.switch_now && !chat.reconcile_now);
        assert!(txn.directory_may_create_scim_target(&locked));

        let unlocked = Identity::from_impersonate_entry_readwrite(entry);
        let chat = txn.directory_scim_target(&unlocked, CHAT).expect("target");
        assert!(chat.switch_now && chat.reconcile_now);
        // Another kind of entry is not a target.
        assert_eq!(
            txn.directory_scim_target(&unlocked, STAFF).err(),
            Some(OperationError::NoMatchingEntries)
        );
        drop(txn);

        let mut txn = server.write(duration_from_epoch_now()).await.expect("txn");
        txn.scim_target_set_bearer_token(&Identity::from_internal(), CHAT, None)
            .expect("token");
        txn.commit().expect("commit");
        let mut txn = server.read().await.expect("txn");
        let chat = txn.directory_scim_target(&locked, CHAT).expect("target");
        assert_eq!(chat.has_token, Some(false));
    }

    #[qs_test]
    async fn test_directory_scim_target_for_others(server: &QueryServer) {
        setup(server).await;
        let mut txn = server.read().await.expect("txn");
        let entry = entry_of(&mut txn, READER);
        let reader = Identity::from_impersonate_entry_readwrite(entry);
        for uuid in [CHAT, Uuid::new_v4()] {
            assert_eq!(
                txn.directory_scim_target(&reader, uuid).err(),
                Some(OperationError::NoMatchingEntries)
            );
        }
        assert!(!txn.directory_may_create_scim_target(&reader));
        drop(txn);

        // An own profile lets them see that it is there, and whether it is on.
        let mut txn = server.write(duration_from_epoch_now()).await.expect("txn");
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
            (Attribute::Name, Value::new_iname("see_targets")),
            (Attribute::AcpReceiverGroup, Value::ReferN(TEAM)),
            (
                Attribute::AcpTargetScope,
                Value::JsonFilt(ProtoFilter::Eq(
                    Attribute::Class.to_string(),
                    EntryClass::ScimProvisioningTarget.to_string()
                ))
            )
        );
        for attr in [
            Attribute::Class,
            Attribute::Name,
            Attribute::Uuid,
            Attribute::ScimTargetEnabled,
        ] {
            acp.add_ava(Attribute::AcpSearchAttr, Value::new_iutf8n(attr.as_str()));
        }
        txn.internal_create(vec![acp]).expect("profile");
        txn.commit().expect("commit");
        let mut txn = server.read().await.expect("txn");
        let entry = entry_of(&mut txn, READER);
        let reader = Identity::from_impersonate_entry_readwrite(entry);
        let chat = txn.directory_scim_target(&reader, CHAT).expect("target");
        assert_eq!(chat.health.enabled, Some(true));
        assert!(chat.is_partial && chat.health.is_partly_hidden);
        assert_eq!(
            (chat.url, chat.scope_groups, chat.groups, chat.deletes),
            (None, None, None, None)
        );
        assert_eq!(chat.has_token, None);
        assert!(!chat.may_switch && !chat.switch_now);
        assert!(!chat.may_reconcile && !chat.reconcile_now);
    }
}
