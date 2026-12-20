//! Kubidm: a high privilege account (a member of `idm_high_privilege`, directly or through
//! nested groups) must sign in with local credentials. A user (or a sync account) can't
//! link one to an external identity provider (an OAuth2 federation). Internal operations,
//! such as migrations and replication, are trusted.
//!
//! An account linked while it was ordinary keeps its link when it becomes high privilege,
//! but the federated login is refused at login time, see `idm::authsession`.

use std::sync::Arc;

use crate::plugins::Plugin;
use crate::prelude::*;

pub struct FederationLink {}

/// The attributes that make up an account's link to a federation.
const LINK_ATTRIBUTES: &[Attribute] = &[
    Attribute::OAuth2AccountProvider,
    Attribute::OAuth2AccountUniqueUserId,
    Attribute::OAuth2AccountUniqueUserSub,
    Attribute::OAuth2AccountCredentialUuid,
];

fn is_high_privilege<VALID, STATE>(entry: &Entry<VALID, STATE>) -> bool {
    entry.attribute_equality(
        Attribute::MemberOf,
        &PartialValue::Refer(UUID_IDM_HIGH_PRIVILEGE),
    )
}

/// The entry is linked to a federation, and the link is new or changed since `before`.
fn link_written<VALID, STATE>(
    entry: &Entry<VALID, STATE>,
    before: Option<&EntrySealedCommitted>,
) -> bool {
    entry.attribute_pres(Attribute::OAuth2AccountProvider)
        && LINK_ATTRIBUTES.iter().any(|attr| {
            entry.get_ava_set(attr.clone())
                != before.and_then(|before| before.get_ava_set(attr.clone()))
        })
}

fn refuse<VALID, STATE>(entry: &Entry<VALID, STATE>) -> OperationError {
    let message = format!(
        "{} is high privilege: high privilege accounts must use local credentials and can't be linked to a federation",
        entry.get_display_id()
    );
    admin_warn!(%message, "refusing a federation link");
    OperationError::InvalidAttribute(message)
}

fn modify_pre(
    ident: &Identity,
    pre_cand: &[Arc<EntrySealedCommitted>],
    cand: &[EntryInvalidCommitted],
) -> Result<(), OperationError> {
    if ident.is_internal() {
        return Ok(());
    }
    for (before, entry) in pre_cand.iter().zip(cand.iter()) {
        if is_high_privilege(entry) && link_written(entry, Some(before.as_ref())) {
            return Err(refuse(entry));
        }
    }
    Ok(())
}

impl Plugin for FederationLink {
    fn id() -> &'static str {
        "plugin_federation_link"
    }

    #[instrument(
        level = "debug",
        name = "federation_link_pre_create_transform",
        skip_all
    )]
    fn pre_create_transform(
        _qs: &mut QueryServerWriteTransaction,
        cand: &mut Vec<EntryInvalidNew>,
        ce: &CreateEvent,
    ) -> Result<(), OperationError> {
        if ce.ident.is_internal() {
            return Ok(());
        }
        match cand
            .iter()
            .find(|entry| is_high_privilege(*entry) && link_written(*entry, None))
        {
            Some(entry) => Err(refuse(entry)),
            None => Ok(()),
        }
    }

    #[instrument(level = "debug", name = "federation_link_pre_modify", skip_all)]
    fn pre_modify(
        _qs: &mut QueryServerWriteTransaction,
        pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &mut Vec<EntryInvalidCommitted>,
        me: &ModifyEvent,
    ) -> Result<(), OperationError> {
        modify_pre(&me.ident, pre_cand, cand)
    }

    #[instrument(level = "debug", name = "federation_link_pre_batch_modify", skip_all)]
    fn pre_batch_modify(
        _qs: &mut QueryServerWriteTransaction,
        pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &mut Vec<EntryInvalidCommitted>,
        me: &BatchModifyEvent,
    ) -> Result<(), OperationError> {
        modify_pre(&me.ident, pre_cand, cand)
    }
}

#[cfg(test)]
mod tests {
    use crate::prelude::*;
    use url::Url;

    const WRITER_UUID: Uuid = uuid!("6b3f0c1e-58a4-4b9e-9d0b-1c2f3a4b5c01");
    const ORDINARY_UUID: Uuid = uuid!("6b3f0c1e-58a4-4b9e-9d0b-1c2f3a4b5c02");
    const ELEVATED_UUID: Uuid = uuid!("6b3f0c1e-58a4-4b9e-9d0b-1c2f3a4b5c03");
    const WRITERS_UUID: Uuid = uuid!("6b3f0c1e-58a4-4b9e-9d0b-1c2f3a4b5c04");
    const FEDERATION_UUID: Uuid = uuid!("6b3f0c1e-58a4-4b9e-9d0b-1c2f3a4b5c05");

    fn person(name: &str, uuid: Uuid) -> EntryInitNew {
        entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Name, Value::new_iname(name)),
            (Attribute::Uuid, Value::Uuid(uuid)),
            (Attribute::DisplayName, Value::new_utf8s(name))
        )
    }

    fn url(url: &str) -> Value {
        Value::Url(Url::parse(url).expect("invalid url"))
    }

    /// The writers may link any person, high privilege or not: a custom access control
    /// profile without the usual high privilege exclusion, so the plugin is what refuses.
    fn setup(server_txn: &mut QueryServerWriteTransaction) {
        let mut acp = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (
                Attribute::Class,
                EntryClass::AccessControlProfile.to_value()
            ),
            (
                Attribute::Class,
                EntryClass::AccessControlReceiverGroup.to_value()
            ),
            (
                Attribute::Class,
                EntryClass::AccessControlTargetScope.to_value()
            ),
            (Attribute::Class, EntryClass::AccessControlSearch.to_value()),
            (Attribute::Class, EntryClass::AccessControlModify.to_value()),
            (Attribute::Name, Value::new_iname("test_federation_link")),
            (Attribute::Uuid, Value::Uuid(Uuid::new_v4())),
            (Attribute::AcpReceiverGroup, Value::ReferN(WRITERS_UUID)),
            (
                Attribute::AcpTargetScope,
                Value::new_json_filter_s(r#"{"eq":["class","person"]}"#).expect("filter")
            ),
            (
                Attribute::AcpModifyClass,
                EntryClass::OAuth2Account.to_value()
            )
        );
        for attr in [
            Attribute::Class,
            Attribute::OAuth2AccountProvider,
            Attribute::OAuth2AccountUniqueUserId,
            Attribute::OAuth2AccountUniqueUserSub,
            Attribute::OAuth2AccountCredentialUuid,
        ] {
            acp.add_ava(Attribute::AcpSearchAttr, Value::new_iutf8n(attr.as_str()));
            acp.add_ava(
                Attribute::AcpModifyPresentAttr,
                Value::new_iutf8n(attr.as_str()),
            );
            acp.add_ava(
                Attribute::AcpModifyRemovedAttr,
                Value::new_iutf8n(attr.as_str()),
            );
        }
        for attr in [Attribute::Name, Attribute::Uuid, Attribute::MemberOf] {
            acp.add_ava(Attribute::AcpSearchAttr, Value::new_iutf8n(attr.as_str()));
        }

        server_txn
            .internal_create(vec![
                person("fed_writer", WRITER_UUID),
                person("fed_ordinary", ORDINARY_UUID),
                person("fed_elevated", ELEVATED_UUID),
                entry_init!(
                    (Attribute::Class, EntryClass::Object.to_value()),
                    (Attribute::Class, EntryClass::Group.to_value()),
                    (Attribute::Name, Value::new_iname("fed_writers")),
                    (Attribute::Uuid, Value::Uuid(WRITERS_UUID)),
                    (Attribute::Member, Value::ReferN(WRITER_UUID))
                ),
                entry_init!(
                    (Attribute::Class, EntryClass::Object.to_value()),
                    (Attribute::Class, EntryClass::OAuth2Federation.to_value()),
                    (Attribute::Uuid, Value::Uuid(FEDERATION_UUID)),
                    (Attribute::Name, Value::new_iname("test_federation")),
                    (Attribute::OAuth2ClientId, Value::new_utf8s("client_id")),
                    (Attribute::OAuth2ClientSecret, Value::new_utf8s("secret")),
                    (Attribute::OAuth2Issuer, url("https://idp.example.com")),
                    (
                        Attribute::OAuth2AuthorisationEndpoint,
                        url("https://idp.example.com/authorise")
                    ),
                    (
                        Attribute::OAuth2TokenEndpoint,
                        url("https://idp.example.com/token")
                    ),
                    (
                        Attribute::OAuth2TokenIntrospectEndpoint,
                        url("https://idp.example.com/introspect")
                    )
                ),
                acp,
            ])
            .expect("setup failed");
        server_txn
            .internal_modify_uuid(
                UUID_IDM_HIGH_PRIVILEGE,
                &ModifyList::new_append(Attribute::Member, Value::ReferN(ELEVATED_UUID)),
            )
            .expect("elevation failed");
    }

    fn link(subject: &str) -> ModifyList<ModifyInvalid> {
        ModifyList::new_list(vec![
            Modify::Present(Attribute::Class, EntryClass::OAuth2Account.into()),
            Modify::Purged(Attribute::OAuth2AccountProvider),
            Modify::Present(
                Attribute::OAuth2AccountProvider,
                Value::Refer(FEDERATION_UUID),
            ),
            Modify::Purged(Attribute::OAuth2AccountUniqueUserId),
            Modify::Present(
                Attribute::OAuth2AccountUniqueUserId,
                Value::new_utf8s(subject),
            ),
            Modify::Purged(Attribute::OAuth2AccountUniqueUserSub),
            Modify::Present(
                Attribute::OAuth2AccountUniqueUserSub,
                Value::new_utf8s(subject),
            ),
            Modify::Purged(Attribute::OAuth2AccountCredentialUuid),
            Modify::Present(
                Attribute::OAuth2AccountCredentialUuid,
                Value::Uuid(Uuid::new_v4()),
            ),
        ])
    }

    fn modify(
        server_txn: &mut QueryServerWriteTransaction,
        target: Uuid,
        modlist: ModifyList<ModifyInvalid>,
    ) -> Result<(), OperationError> {
        let writer = server_txn
            .internal_search_uuid(WRITER_UUID)
            .expect("writer missing");
        server_txn.modify(&ModifyEvent::new_impersonate_identity(
            Identity::from_impersonate_entry_readwrite(writer),
            filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(target))),
            modlist,
        ))
    }

    /// Kubidm: a high privilege account can't be linked to a federation, an ordinary one
    /// can, and internal writes are trusted.
    #[qs_test]
    async fn test_federation_link_high_privilege_refused(server: &QueryServer) {
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        setup(&mut server_txn);
        server_txn.commit().expect("commit failed");
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();

        modify(&mut server_txn, ORDINARY_UUID, link("ordinary"))
            .expect("linking an ordinary account was refused");

        let refused = modify(&mut server_txn, ELEVATED_UUID, link("elevated"));
        assert!(
            matches!(&refused, Err(OperationError::InvalidAttribute(msg)) if msg.contains("high privilege")),
            "{refused:?}"
        );

        // Internal writes, such as migrations and replication, are trusted.
        server_txn
            .internal_modify_uuid(ELEVATED_UUID, &link("elevated"))
            .expect("an internal link was refused");

        // An existing link can't be repointed either, but it can be removed.
        let refused = modify(&mut server_txn, ELEVATED_UUID, link("another"));
        assert!(matches!(refused, Err(OperationError::InvalidAttribute(_))));
        modify(
            &mut server_txn,
            ELEVATED_UUID,
            ModifyList::new_list(vec![
                Modify::Removed(Attribute::Class, EntryClass::OAuth2Account.into()),
                Modify::Purged(Attribute::OAuth2AccountProvider),
                Modify::Purged(Attribute::OAuth2AccountUniqueUserId),
                Modify::Purged(Attribute::OAuth2AccountUniqueUserSub),
                Modify::Purged(Attribute::OAuth2AccountCredentialUuid),
            ]),
        )
        .expect("removing the link was refused");
    }
}
