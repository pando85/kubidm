//! Kubidm: ship a changed built-in access control profile in a patch release.
//!
//! Release builds rewrite the built-in profiles only when the domain level changes, which a
//! patch release never does. A profile listed in [KUBIDM_CHANGED_BUILTIN_ACPS] is instead
//! compared with its shipped definition at every start up, and corrected if it differs. How
//! to use the list, and what happens in a cluster on mixed versions, is described in
//! `book/src/developers/designs/builtin_access_rule_repair.md`.

use super::migrations::kubidm_extension_access_control_profiles;
use crate::migration_data::{dl14, dl_1_13};
use crate::prelude::*;

/// The built-in access control profiles whose shipped definition changed in a patch release
/// of this series, or of the one before.
///
/// While a profile is listed, every start up resets what it grants, to whom and on what:
/// a customisation of these parts, which earlier versions allowed, is lost. Never list one
/// that did not change.
///
/// `scripts/check-builtin-acp-list.py` fails CI if a profile that differs from a stable release
/// of this series is missing here. It reads this list from the source, so write UUID constants.
pub(crate) const KUBIDM_CHANGED_BUILTIN_ACPS: &[Uuid] = &[
    // 1.13.0: also lets its receivers see and end the sessions of a person.
    UUID_IDM_ACP_PEOPLE_CREDENTIAL_RESET_V1,
    // In unit tests only: they change this one in ways that no release did.
    #[cfg(test)]
    UUID_IDM_ACP_RADIUS_SERVERS_V1,
];

/// The classes that decide what a profile grants, to whom and on what. The other classes of
/// a stored profile are not compared, as the server adds some itself.
const GRANT_CLASSES: [EntryClass; 9] = [
    EntryClass::AccessControlSearch,
    EntryClass::AccessControlCreate,
    EntryClass::AccessControlModify,
    EntryClass::AccessControlDelete,
    EntryClass::AccessControlReceiverGroup,
    EntryClass::AccessControlReceiverEntryManager,
    EntryClass::AccessControlReceiverDelegated,
    EntryClass::AccessControlTargetScope,
    EntryClass::AccessControlTargetDelegatedScope,
];

/// The attributes of [GRANT_CLASSES]. The other attributes of a profile are never touched:
/// an administrator may have disabled it, or restricted it to a recent authentication or a
/// time, and that can only narrow it.
const GRANT_ATTRS: [Attribute; 16] = [
    Attribute::AcpSearchAttr,
    Attribute::AcpCreateAttr,
    Attribute::AcpCreateClass,
    Attribute::AcpModifyPresentAttr,
    Attribute::AcpModifyRemovedAttr,
    Attribute::AcpModifyClass,
    Attribute::AcpModifyPresentClass,
    Attribute::AcpModifyRemoveClass,
    Attribute::AcpReceiver,
    Attribute::AcpReceiverGroup,
    Attribute::AcpReceiverDelegated,
    Attribute::AcpTargetScope,
    Attribute::DelegatedScopeGroup,
    Attribute::DelegatedScopeFilter,
    Attribute::DelegatedRoleTemplate,
    Attribute::DelegatedBy,
];

/// Every built-in access control profile, as this version ships it.
fn shipped_builtin_acps() -> Vec<EntryInitNew> {
    // An upstream sync that raises the target must switch this to the new level's migration
    // data.
    const { assert!(DOMAIN_TGT_LEVEL == DOMAIN_LEVEL_1_13) };
    let mut profiles = dl_1_13::phase_7_builtin_access_control_profiles();
    profiles.extend(dl14::kubidm_builtin_access_control_profiles());
    profiles.extend(kubidm_extension_access_control_profiles(
        KUBIDM_EXTENSION_TGT_LEVEL,
    ));
    profiles.iter_mut().for_each(dl14::kubidm_patch_builtin_acp);
    profiles
}

/// The attributes in which `stored` grants something else than `shipped`.
fn changed_grants(shipped: &EntryInitNew, stored: &EntrySealedCommitted) -> Vec<Attribute> {
    let class_changed = GRANT_CLASSES.into_iter().any(|class| {
        let class = PartialValue::from(class);
        shipped.attribute_equality(Attribute::Class, &class)
            != stored.attribute_equality(Attribute::Class, &class)
    });
    class_changed
        .then_some(Attribute::Class)
        .into_iter()
        .chain(
            GRANT_ATTRS
                .into_iter()
                .filter(|attr| shipped.get_ava_set(attr) != stored.get_ava_set(attr)),
        )
        .collect()
}

/// Set everything the profile grants to what `shipped` does, including what is the same
/// already. Replication keeps the last write of each attribute, so writing only the
/// differences could end up mixed with a concurrent write of an older definition, and the
/// result may not even be valid. The classes are only written `with_classes`.
fn repair_modlist(shipped: &EntryInitNew, with_classes: bool) -> ModifyList<ModifyInvalid> {
    let classes = GRANT_CLASSES
        .into_iter()
        .filter(|_| with_classes)
        .map(|class| {
            let value = PartialValue::from(class);
            if shipped.attribute_equality(Attribute::Class, &value) {
                Modify::Present(Attribute::Class, class.to_value())
            } else {
                Modify::Removed(Attribute::Class, value)
            }
        });
    let attrs = GRANT_ATTRS
        .into_iter()
        .map(|attr| match shipped.get_ava_set(&attr) {
            Some(values) => Modify::Set(attr, values.clone()),
            None => Modify::Purged(attr),
        });
    ModifyList::new_list(classes.chain(attrs).collect())
}

impl QueryServerWriteTransaction<'_> {
    /// Make the stored profiles of `changed` grant exactly what this version ships. Writes
    /// nothing for a profile that already does, and never creates one: two replicas that
    /// create the same entry are in conflict. One in the recycle bin stays there, but is
    /// corrected as well, so that an administrator can revive it. Requires the target domain
    /// and extension levels.
    pub(crate) fn kubidm_repair_builtin_acps(
        &mut self,
        changed: &[Uuid],
    ) -> Result<(), OperationError> {
        if changed.is_empty() {
            return Ok(());
        }
        for shipped in shipped_builtin_acps() {
            let Some(uuid) = shipped.get_uuid().filter(|uuid| changed.contains(uuid)) else {
                continue;
            };
            // Also finds it in the recycle bin.
            let stored = match self.internal_search_all_uuid(uuid) {
                Ok(stored)
                    if !stored
                        .attribute_equality(Attribute::Class, &EntryClass::Tombstone.into()) =>
                {
                    stored
                }
                Ok(_) | Err(OperationError::NoMatchingEntries) => {
                    warn!(%uuid, "A changed built-in access control profile does not exist, skipping it");
                    continue;
                }
                Err(err) => return Err(err),
            };
            let recycled = stored.mask_recycled().is_none();
            if recycled {
                error!(
                    %uuid,
                    name = ?stored.get_ava_single_iname(Attribute::Name),
                    "A built-in access control profile is in the recycle bin and grants nothing. To get it back, upgrade all replicas, wait until they have replicated, and run `kubidm recycle-bin revive <uuid>` as a member of idm_recycle_bin_admins"
                );
            }
            let differs = changed_grants(&shipped, &stored);
            if differs.is_empty() {
                continue;
            }
            // Referential integrity would refuse the write, and with it the start up.
            let mut missing_group = None;
            for group in shipped
                .get_ava_refer(Attribute::AcpReceiverGroup)
                .into_iter()
                .flatten()
            {
                if !self.internal_exists_uuid(*group)? {
                    missing_group = Some(*group);
                }
            }
            if let Some(group) = missing_group {
                error!(
                    %uuid,
                    %group,
                    "Unable to update a built-in access control profile that this release changed, as its receiver group does not exist"
                );
                continue;
            }
            warn!(
                %uuid,
                name = ?stored.get_ava_single_iname(Attribute::Name),
                ?differs,
                "Updating a built-in access control profile that this release changed"
            );
            // A recycled one as well: if a replication conflict put it there, it is not
            // valid and could not be revived as it is.
            let filter = filter_all!(f_eq(Attribute::Uuid, PartialValue::Uuid(uuid)));
            // The classes of a recycled one include `recycled`. Another replica may have
            // revived it already, which a newer write of the classes here would undo.
            let with_classes = !recycled || differs.contains(&Attribute::Class);
            self.internal_modify(&filter, &repair_modlist(&shipped, with_classes))
                .inspect_err(
                    |err| error!(?err, %uuid, "Unable to update a built-in access control profile"),
                )?;
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::server::builtin_missing::tests::start_up;
    use crate::server::migrations::START_AS_RELEASE;
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;

    /// The profile that is listed in unit tests.
    pub(crate) const LISTED: Uuid = UUID_IDM_ACP_RADIUS_SERVERS_V1;
    const UNLISTED: Uuid = UUID_IDM_ACP_MAIL_SERVERS;

    fn iutf8(attr: &Attribute) -> Value {
        Value::new_iutf8n(attr.as_str())
    }

    /// Turn a built-in that only grants search into what an earlier release could have
    /// shipped: it lacks one attribute, and grants another one, another operation and
    /// another group.
    pub(crate) fn older_definition() -> Vec<Modify> {
        vec![
            Modify::Removed(Attribute::AcpSearchAttr, Attribute::Spn.into()),
            Modify::Present(Attribute::AcpSearchAttr, iutf8(&Attribute::LegalName)),
            Modify::Present(Attribute::Class, EntryClass::AccessControlCreate.to_value()),
            Modify::Present(Attribute::AcpCreateAttr, iutf8(&Attribute::Name)),
            Modify::Present(Attribute::AcpCreateClass, EntryClass::Person.to_value()),
            Modify::Present(Attribute::AcpReceiverGroup, Value::ReferN(UUID_IDM_ADMINS)),
        ]
    }

    /// Whether the entry has every part of [older_definition].
    pub(crate) fn is_older_definition(entry: &Arc<EntrySealedCommitted>) -> bool {
        !entry.attribute_equality(Attribute::AcpSearchAttr, &Attribute::Spn.into())
            && entry.attribute_equality(Attribute::AcpSearchAttr, &Attribute::LegalName.into())
            && entry.attribute_equality(Attribute::Class, &EntryClass::AccessControlCreate.into())
            && entry.attribute_pres(Attribute::AcpCreateAttr)
            && entry.attribute_pres(Attribute::AcpCreateClass)
            && entry.attribute_equality(
                Attribute::AcpReceiverGroup,
                &PartialValue::Refer(UUID_IDM_ADMINS),
            )
    }

    /// Assert that the listed profile grants what this version ships.
    pub(crate) fn assert_repaired(entry: &Arc<EntrySealedCommitted>) {
        assert!(entry.attribute_equality(Attribute::AcpSearchAttr, &Attribute::Spn.into()));
        assert!(!entry.attribute_equality(Attribute::AcpSearchAttr, &Attribute::LegalName.into()));
        assert!(entry.attribute_equality(Attribute::Class, &EntryClass::AccessControlSearch.into()));
        assert!(
            !entry.attribute_equality(Attribute::Class, &EntryClass::AccessControlCreate.into())
        );
        assert!(!entry.attribute_pres(Attribute::AcpCreateAttr));
        assert!(!entry.attribute_pres(Attribute::AcpCreateClass));
        assert_eq!(
            entry.get_ava_refer(Attribute::AcpReceiverGroup),
            Some(&BTreeSet::from([UUID_IDM_RADIUS_SERVERS]))
        );
        assert!(entry.attribute_pres(Attribute::AcpTargetScope));
    }

    async fn modify(server: &QueryServer, ct: Duration, uuid: Uuid, mods: Vec<Modify>) {
        let mut txn = server.write(ct).await.unwrap();
        txn.internal_modify_uuid(uuid, &ModifyList::new_list(mods))
            .expect("modify");
        txn.commit().expect("commit");
    }

    pub(crate) async fn repair(server: &QueryServer, ct: Duration) {
        let mut txn = server.write(ct).await.unwrap();
        txn.kubidm_repair_builtin_acps(&[LISTED]).expect("repair");
        txn.commit().expect("commit");
    }

    /// Where the shipped definitions are recorded, for `scripts/check-builtin-acp-list.py`.
    const SNAPSHOT: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../scripts/kubidm-builtin-acps.json"
    );
    const UPDATE_ENV: &str = "KUBIDM_UPDATE_BUILTIN_ACP_SNAPSHOT";

    #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
    struct ShippedAcp {
        name: String,
        /// The parts of the profile that the start up repair compares.
        grants: BTreeMap<String, BTreeSet<String>>,
    }

    /// Every UUID constant, by the form of its value. The snapshot names them, as CI refuses
    /// fork UUIDs written out outside their constants (the UUID parity guard).
    fn uuid_names() -> BTreeMap<String, String> {
        include_str!("../constants/uuids.rs")
            .split(';')
            .filter_map(|statement| {
                let (_, constant) = statement.split_once("const ")?;
                let (name, value) = constant.split_once(':')?;
                let (_, value) = value.split_once("uuid!(")?;
                let value = Uuid::parse_str(value.split('"').nth(1)?).ok()?;
                Some((value.to_string(), name.to_string()))
            })
            .collect()
    }

    fn current_snapshot() -> BTreeMap<String, ShippedAcp> {
        let names = uuid_names();
        let named = |value: String| {
            names.iter().fold(value, |value, (uuid, name)| {
                value.replace(uuid.as_str(), name)
            })
        };
        shipped_builtin_acps()
            .into_iter()
            .map(|entry| {
                let classes: BTreeSet<String> = GRANT_CLASSES
                    .into_iter()
                    .filter(|class| {
                        entry.attribute_equality(Attribute::Class, &PartialValue::from(*class))
                    })
                    .map(|class| <&str>::from(class).to_string())
                    .collect();
                let mut grants = BTreeMap::from([(Attribute::Class.to_string(), classes)]);
                grants.extend(GRANT_ATTRS.into_iter().filter_map(|attr| {
                    let values = entry.get_ava_set(&attr)?.to_proto_string_clone_iter();
                    Some((attr.to_string(), values.map(named).collect()))
                }));
                let uuid = entry.get_uuid().expect("uuid").to_string();
                let constant = names.get(&uuid).expect("UUID constant").clone();
                let name = entry
                    .get_ava_set(Attribute::Name)
                    .and_then(|names| names.to_proto_string_single())
                    .expect("name");
                (constant, ShippedAcp { name, grants })
            })
            .collect()
    }

    /// Ties the snapshot to the code, so that CI can compare the built-in profiles with
    /// those of the stable releases.
    #[test]
    fn test_kubidm_builtin_acp_snapshot() {
        let code = current_snapshot();

        if std::env::var_os(UPDATE_ENV).is_some() {
            let mut json = serde_json::to_string_pretty(&code).expect("Failed to serialise");
            json.push('\n');
            std::fs::write(SNAPSHOT, json).expect("Failed to write the snapshot");
            return;
        }

        let recorded = std::fs::read_to_string(SNAPSHOT).expect("Failed to read the snapshot");
        let recorded: BTreeMap<String, ShippedAcp> =
            serde_json::from_str(&recorded).expect("Invalid snapshot");

        let changed: Vec<String> = code
            .keys()
            .chain(recorded.keys())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .filter(|constant| code.get(*constant) != recorded.get(*constant))
            .filter_map(|constant| {
                let acp = code.get(constant).or_else(|| recorded.get(constant))?;
                Some(format!("  {} ({constant})", acp.name))
            })
            .collect();

        assert!(
            changed.is_empty(),
            "built-in access control profiles differ from scripts/kubidm-builtin-acps.json:\n\
             {}\n\n\
             Update the snapshot with: {UPDATE_ENV}=1 cargo test -p kubidmd_lib --lib \
             builtin_acp_snapshot\n\
             In a stable MAJOR.MINOR series, also see \
             book/src/developers/designs/builtin_access_rule_repair.md",
            changed.join("\n")
        );
    }

    async fn stored(server: &QueryServer, uuid: Uuid) -> Arc<EntrySealedCommitted> {
        let mut txn = server.read().await.unwrap();
        txn.internal_search_uuid(uuid).expect("profile")
    }

    /// Only the listed profile is repaired, only once, and it keeps what an administrator
    /// did to narrow it.
    #[qs_test]
    async fn test_kubidm_builtin_acp_repair(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        for uuid in [LISTED, UNLISTED] {
            let mut mods = older_definition();
            mods.extend([
                Modify::Purged(Attribute::AcpEnable),
                Modify::Present(Attribute::AcpEnable, Value::Bool(false)),
                Modify::Present(Attribute::AcpReauthMaxAge, Value::Uint32(300)),
            ]);
            modify(server, ct, uuid, mods).await;
        }
        let unlisted = stored(server, UNLISTED).await;
        assert!(is_older_definition(&stored(server, LISTED).await));
        assert!(is_older_definition(&unlisted));

        repair(server, ct + Duration::from_secs(1)).await;
        let repaired = stored(server, LISTED).await;
        assert_repaired(&repaired);
        assert_eq!(
            repaired.get_ava_single_bool(Attribute::AcpEnable),
            Some(false)
        );
        assert_eq!(
            repaired.get_ava_single_uint32(Attribute::AcpReauthMaxAge),
            Some(300)
        );

        // Nothing differs any more, so nothing is written.
        repair(server, ct + Duration::from_secs(2)).await;
        assert_eq!(
            stored(server, LISTED).await.get_changestate(),
            repaired.get_changestate()
        );

        let unlisted_after = stored(server, UNLISTED).await;
        assert_eq!(unlisted_after, unlisted);
        assert_eq!(unlisted_after.get_changestate(), unlisted.get_changestate());
    }

    /// Any built-in profile can be listed, and on a fresh database none of them differs from
    /// its definition. If it did, each start up would write it again.
    #[qs_test]
    async fn test_kubidm_builtin_acp_repair_covers_all(server: &QueryServer) {
        let mut txn = server.write(duration_from_epoch_now()).await.unwrap();
        let profiles = |txn: &mut QueryServerWriteTransaction<'_>| {
            txn.internal_search(filter!(f_eq(
                Attribute::Class,
                EntryClass::AccessControlProfile.into()
            )))
            .expect("search")
            .into_iter()
            .map(|entry| (entry.get_uuid(), entry))
            .filter(|(uuid, _)| *uuid < DYNAMIC_RANGE_MINIMUM_UUID)
            .collect::<BTreeMap<_, _>>()
        };

        let shipped: Vec<Uuid> = shipped_builtin_acps()
            .iter()
            .filter_map(|entry| entry.get_uuid())
            .collect();
        let before = profiles(&mut txn);
        assert_eq!(shipped.len(), before.len());
        assert_eq!(
            shipped.iter().copied().collect::<BTreeSet<_>>(),
            before.keys().copied().collect::<BTreeSet<_>>()
        );
        for uuid in KUBIDM_CHANGED_BUILTIN_ACPS {
            assert!(shipped.contains(uuid), "{uuid} is listed but not shipped");
        }

        txn.kubidm_repair_builtin_acps(&shipped).expect("repair");
        for (uuid, entry) in profiles(&mut txn) {
            assert_eq!(
                entry.get_changestate(),
                before[&uuid].get_changestate(),
                "{}",
                entry.get_display_id()
            );
        }
    }

    /// Start up repairs what is listed in [KUBIDM_CHANGED_BUILTIN_ACPS], and only that.
    #[qs_test]
    async fn test_kubidm_builtin_acp_repair_at_start_up(server: &QueryServer) {
        assert!(KUBIDM_CHANGED_BUILTIN_ACPS.contains(&LISTED));
        assert!(!KUBIDM_CHANGED_BUILTIN_ACPS.contains(&UNLISTED));
        let ct = duration_from_epoch_now();
        for uuid in [LISTED, UNLISTED] {
            modify(server, ct, uuid, older_definition()).await;
        }

        let ct = ct + Duration::from_secs(1);
        let mut txn = server.write(ct).await.unwrap();
        txn.set_phase_bootstrap();
        txn.commit().expect("commit");
        server
            .initialise_helper(ct, DOMAIN_TGT_LEVEL)
            .await
            .expect("start up");

        assert_repaired(&stored(server, LISTED).await);
        // A pre-release build rewrites every built-in profile at start up, but keeps
        // additional search attributes.
        assert!(stored(server, UNLISTED)
            .await
            .attribute_equality(Attribute::AcpSearchAttr, &Attribute::LegalName.into()));

        // The repaired profile is also the one in use.
        let txn = server.write(ct).await.unwrap();
        assert!(!txn
            .get_accesscontrols()
            .get_create()
            .iter()
            .any(|acp| acp.acp.uuid() == LISTED));
        assert!(txn
            .get_accesscontrols()
            .get_search()
            .iter()
            .any(|acp| acp.acp.uuid() == LISTED));
    }

    /// Without the rewrite of the built-in profiles, which a pre-release does at every start.
    async fn start_up_as_release(server: &QueryServer, ct: Duration) {
        START_AS_RELEASE.set(true);
        start_up(server, ct).await;
        START_AS_RELEASE.set(false);
    }

    /// A database of a release candidate, or of upstream, has the upstream definition of the
    /// credential reset profile. The next start adds the right to end sessions, without a new
    /// level, and nothing else.
    #[qs_test]
    async fn test_kubidm_builtin_acp_repair_adds_people_sessions(server: &QueryServer) {
        const PROFILE: Uuid = UUID_IDM_ACP_PEOPLE_CREDENTIAL_RESET_V1;
        let find = |profiles: Vec<EntryInitNew>| {
            profiles
                .into_iter()
                .find(|entry| entry.get_uuid() == Some(PROFILE))
                .expect("profile")
        };
        let upstream = find(dl_1_13::phase_7_builtin_access_control_profiles());
        let shipped = find(shipped_builtin_acps());
        let sessions = || PartialValue::from(Attribute::UserAuthTokenSession);

        // The first start of a release on the database of a pre-release still repeats the
        // migration, which is not what this tests.
        let ct = duration_from_epoch_now();
        start_up_as_release(server, ct).await;

        let ct = ct + Duration::from_secs(1);
        modify(
            server,
            ct,
            PROFILE,
            vec![
                Modify::Removed(Attribute::AcpSearchAttr, sessions()),
                Modify::Removed(Attribute::AcpModifyRemovedAttr, sessions()),
            ],
        )
        .await;
        let before = stored(server, PROFILE).await;
        assert!(changed_grants(&upstream, &before).is_empty());

        start_up_as_release(server, ct + Duration::from_secs(1)).await;
        let after = stored(server, PROFILE).await;
        assert!(changed_grants(&shipped, &after).is_empty());
        assert_eq!(
            changed_grants(&upstream, &after),
            vec![Attribute::AcpSearchAttr, Attribute::AcpModifyRemovedAttr]
        );
        assert!(after.attribute_equality(Attribute::AcpSearchAttr, &sessions()));
        assert!(after.attribute_equality(Attribute::AcpModifyRemovedAttr, &sessions()));
        assert!(!after.attribute_equality(Attribute::AcpModifyPresentAttr, &sessions()));
    }

    /// A listed profile that is invalid, and has a receiver that excludes the shipped one,
    /// works again after the repair.
    #[qs_test]
    async fn test_kubidm_builtin_acp_repair_of_an_invalid_profile(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        let is_skipped = |txn: &QueryServerWriteTransaction<'_>| {
            txn.get_accesscontrols()
                .get_skipped_profiles()
                .contains_key(&LISTED)
        };

        let mut txn = server.write(ct).await.unwrap();
        // As replicated from another node, which is not checked.
        txn.replication_apply = true;
        txn.internal_modify_uuid(
            LISTED,
            &ModifyList::new_list(vec![
                Modify::Present(Attribute::Class, EntryClass::AccessControlCreate.to_value()),
                Modify::Present(Attribute::AcpCreateAttr, iutf8(&Attribute::MemberOf)),
                Modify::Removed(
                    Attribute::Class,
                    EntryClass::AccessControlReceiverGroup.into(),
                ),
                Modify::Purged(Attribute::AcpReceiverGroup),
                Modify::Present(
                    Attribute::Class,
                    EntryClass::AccessControlReceiverEntryManager.to_value(),
                ),
            ]),
        )
        .expect("modify");
        txn.commit().expect("commit");
        assert!(is_skipped(&server.write(ct).await.unwrap()));

        repair(server, ct + Duration::from_secs(1)).await;
        assert_repaired(&stored(server, LISTED).await);
        assert!(!is_skipped(&server.write(ct).await.unwrap()));
    }

    /// A listed profile that is gone is not created again.
    #[qs_test]
    async fn test_kubidm_builtin_acp_repair_creates_nothing(server: &QueryServer) {
        let mut txn = server.write(duration_from_epoch_now()).await.unwrap();
        txn.internal_delete(&filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(LISTED))))
            .expect("delete");
        txn.kubidm_repair_builtin_acps(&[LISTED]).expect("repair");
        assert_eq!(txn.internal_exists_uuid(LISTED), Ok(false));
    }

    /// If the receiver group of a listed profile is gone, the profile can't be corrected. This
    /// does not stop the start up, and writes nothing.
    #[qs_test]
    async fn test_kubidm_builtin_acp_repair_without_its_group(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        modify(server, ct, LISTED, older_definition()).await;
        let mut txn = server.write(ct).await.unwrap();
        // In one operation, as the profile needs a receiver group while it is live.
        txn.internal_delete(&filter!(f_or(vec![
            f_eq(Attribute::Uuid, PartialValue::Uuid(LISTED)),
            f_eq(Attribute::Uuid, PartialValue::Uuid(UUID_IDM_RADIUS_SERVERS)),
        ])))
        .expect("delete");
        txn.commit().expect("commit");

        let mut txn = server.write(ct + Duration::from_secs(1)).await.unwrap();
        let before = txn.internal_search_all_uuid(LISTED).expect("profile");
        assert!(before.mask_recycled().is_none());
        assert_eq!(txn.kubidm_repair_builtin_acps(&[LISTED]), Ok(()));
        let after = txn.internal_search_all_uuid(LISTED).expect("profile");
        assert_eq!(after.get_changestate(), before.get_changestate());
        txn.commit().expect("commit");
    }
}
