//! Kubidm: a credential reset link works only while whoever made it could still make it.
//!
//! The rights to make one are checked again when the link is opened and when the new credentials
//! are saved: those that the issuer has then, over the account as it is then. So a link ends when
//! its issuer loses the rights, is deleted or expires, and when the account becomes one that they
//! may not reset, for example because it is high privilege now. The link never offers more than
//! when it was made.
//!
//! - The rights are those of the account that made the link, not of its session: they also count
//!   once a service account has replaced its API token.
//! - The groups of the issuer, and the period in which an access control profile applies, count as
//!   they are now. How long ago the issuer had authenticated (`acp_reauth_max_age`) counts as it
//!   was when they made the link.
//! - Account recovery is up to the account itself, so that is its issuer.
//! - The server makes the link of a new sign-up, with a role that may reset every account. It ends
//!   if the account becomes high privilege.
//! - A link from before extension level 8 has no issuer. It ends if the account is high privilege.
//!
//! Whoever holds the link is only told that it no longer works. The log has the reason.

use crate::idm::account::Account;
use crate::idm::server::IdmServerProxyWriteTransaction;
use crate::prelude::*;
use crate::value::{CredUpdateSessionPerms, IntentTokenIssuer};
use std::time::Duration;

impl CredUpdateSessionPerms {
    fn intersection(self, other: Self) -> Self {
        CredUpdateSessionPerms {
            ext_cred_portal_can_view: self.ext_cred_portal_can_view
                && other.ext_cred_portal_can_view,
            primary_can_edit: self.primary_can_edit && other.primary_can_edit,
            passkeys_can_edit: self.passkeys_can_edit && other.passkeys_can_edit,
            attested_passkeys_can_edit: self.attested_passkeys_can_edit
                && other.attested_passkeys_can_edit,
            unixcred_can_edit: self.unixcred_can_edit && other.unixcred_can_edit,
            sshpubkey_can_edit: self.sshpubkey_can_edit && other.sshpubkey_can_edit,
        }
    }

    fn any(self) -> bool {
        self.ext_cred_portal_can_view
            || self.primary_can_edit
            || self.passkeys_can_edit
            || self.attested_passkeys_can_edit
            || self.unixcred_can_edit
            || self.sshpubkey_can_edit
    }
}

/// Log why a link is refused. Not with the link itself: its id is the secret.
fn refuse(
    account: &Account,
    issuer: Option<IntentTokenIssuer>,
    reason: &'static str,
) -> OperationError {
    security_access!(
        account = %account.uuid,
        high_privilege = %account.is_high_privilege(),
        issuer = ?issuer.map(|issuer| issuer.uuid),
        "denied ❌ - credential reset link refused: {reason}"
    );
    OperationError::CU0011IntentTokenRefused
}

impl IdmServerProxyWriteTransaction<'_> {
    /// What to store of `ident`, who makes a link now.
    pub(super) fn credential_update_intent_issuer(&self, ident: &Identity) -> IntentTokenIssuer {
        let now = self.qs_write.get_curtime_odt();
        IntentTokenIssuer {
            uuid: ident.get_uuid(),
            // Negative, if the clock of another replica is ahead: that is just now.
            verified_ago: ident
                .last_verified_at()
                .map(|verified| Duration::try_from(now - verified).unwrap_or_default()),
        }
    }

    /// Whether the link that `issuer` made for `account` still works, and what of `perms`, that it
    /// was made for, it offers now.
    pub(super) fn credential_update_intent_recheck(
        &mut self,
        account: &Account,
        issuer: Option<IntentTokenIssuer>,
        perms: CredUpdateSessionPerms,
        ct: Duration,
    ) -> Result<CredUpdateSessionPerms, OperationError> {
        let Some(known_issuer) = issuer else {
            return if account.is_high_privilege() {
                Err(refuse(
                    account,
                    issuer,
                    "made before the upgrade, for an account that is high privilege now",
                ))
            } else {
                Ok(perms)
            };
        };

        let ident = if known_issuer.uuid == UUID_INTERNAL_ACCOUNT_REQUEST {
            if account.is_high_privilege() {
                return Err(refuse(
                    account,
                    issuer,
                    "the account that signed up is high privilege now",
                ));
            }
            Identity::account_request()
        } else {
            let entry = match self.qs_write.internal_search_uuid(known_issuer.uuid) {
                Ok(entry) => entry,
                Err(OperationError::NoMatchingEntries) => {
                    return Err(refuse(account, issuer, "its issuer no longer exists"));
                }
                Err(err) => return Err(err),
            };
            if !Account::check_within_valid_time(
                ct,
                entry
                    .get_ava_single_datetime(Attribute::AccountValidFrom)
                    .as_ref(),
                entry
                    .get_ava_single_datetime(Attribute::AccountExpire)
                    .as_ref(),
            ) {
                return Err(refuse(account, issuer, "its issuer has expired"));
            }

            let now = self.qs_write.get_curtime_odt();
            // Only a read-write session can make a link.
            Identity::from_impersonate_entry_readwrite(entry)
                .project_last_verified_at(known_issuer.verified_ago.map(|ago| now - ago))
        };

        let now_perms = match self.validate_init_credential_update(account.uuid, &ident) {
            Ok((_account, _policy, now_perms)) => perms.intersection(now_perms),
            Err(OperationError::NotAuthorised | OperationError::AccessDenied) => {
                return Err(refuse(
                    account,
                    issuer,
                    "its issuer may not reset this account now",
                ));
            }
            Err(err) => return Err(err),
        };

        if now_perms.any() {
            Ok(now_perms)
        } else {
            Err(refuse(
                account,
                issuer,
                "its issuer may not reset now what it was made for",
            ))
        }
    }

    /// As [`Self::credential_update_intent_recheck`], when the changes of a session that the link
    /// opened are saved. A session writes everything that it may edit, so it may not be able to
    /// edit anything that the link does not offer now.
    pub(super) fn credential_update_intent_recheck_commit(
        &mut self,
        account: &Account,
        issuer: Option<IntentTokenIssuer>,
        perms: CredUpdateSessionPerms,
        session_perms: CredUpdateSessionPerms,
        ct: Duration,
    ) -> Result<(), OperationError> {
        let now_perms = self.credential_update_intent_recheck(account, issuer, perms, ct)?;
        let kept = session_perms.intersection(CredUpdateSessionPerms {
            // Only shown, not saved.
            ext_cred_portal_can_view: session_perms.ext_cred_portal_can_view,
            ..now_perms
        });
        if kept == session_perms {
            Ok(())
        } else {
            Err(refuse(
                account,
                issuer,
                "its issuer lost rights since the link was opened",
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::idm::account::Account;
    use crate::idm::credupdatesession::{
        CredentialUpdateAccountRecovery, CredentialUpdateIntentToken,
        CredentialUpdateIntentTokenExchange, CredentialUpdateSessionToken,
        InitCredentialUpdateIntentEvent, InitCredentialUpdateIntentSendEvent,
    };
    use crate::idm::server::{IdmServerProxyWriteTransaction, IdmServerTransaction};
    use crate::idm::serviceaccount::GenerateApiTokenEvent;
    use crate::prelude::*;
    use crate::value::{CredUpdateSessionPerms, IntentTokenIssuer, IntentTokenState};
    use kubidm_proto::internal::{CUCredState, CUStatus};
    use kubidm_proto::v1::OutboundMessage;
    use time::OffsetDateTime;

    const CT: Duration = Duration::from_secs(6000);
    const LATER: Duration = Duration::from_secs(6120);
    const PASSWORD: &str = "ohPh1ugh7ohquoh5-reset-link";
    const MAIL: &str = "link_target@example.com";

    /// Whose credentials are reset.
    const TARGET: Uuid = uuid::uuid!("5b9a4b8e-6f0c-4a53-9d0b-0f6a4b1e2c01");
    /// A person of the help desk.
    const HELPER: Uuid = uuid::uuid!("5b9a4b8e-6f0c-4a53-9d0b-0f6a4b1e2c02");
    /// A service account that may do what `idm_people_admins` may.
    const BOT: Uuid = uuid::uuid!("5b9a4b8e-6f0c-4a53-9d0b-0f6a4b1e2c03");
    /// A person without rights, and a group of theirs without rights either.
    const OTHER: Uuid = uuid::uuid!("5b9a4b8e-6f0c-4a53-9d0b-0f6a4b1e2c04");
    const GROUP: Uuid = uuid::uuid!("5b9a4b8e-6f0c-4a53-9d0b-0f6a4b1e2c05");
    const PROFILE: Uuid = uuid::uuid!("5b9a4b8e-6f0c-4a53-9d0b-0f6a4b1e2c06");

    const ALL_PERMS: CredUpdateSessionPerms = CredUpdateSessionPerms {
        ext_cred_portal_can_view: true,
        primary_can_edit: true,
        passkeys_can_edit: true,
        attested_passkeys_can_edit: true,
        unixcred_can_edit: true,
        sshpubkey_can_edit: true,
    };
    const NO_PERMS: CredUpdateSessionPerms = CredUpdateSessionPerms {
        ext_cred_portal_can_view: false,
        primary_can_edit: false,
        passkeys_can_edit: false,
        attested_passkeys_can_edit: false,
        unixcred_can_edit: false,
        sshpubkey_can_edit: false,
    };

    fn person(name: &str, uuid: Uuid) -> EntryInitNew {
        entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname(name)),
            (Attribute::Uuid, Value::Uuid(uuid)),
            (Attribute::DisplayName, Value::new_utf8s(name))
        )
    }

    fn member(group: Uuid, member: Uuid) -> (Uuid, ModifyList<ModifyInvalid>) {
        (
            group,
            ModifyList::new_append(Attribute::Member, Value::ReferN(member)),
        )
    }

    fn not_member(group: Uuid, member: Uuid) -> (Uuid, ModifyList<ModifyInvalid>) {
        (
            group,
            ModifyList::new_remove(Attribute::Member, PartialValue::Refer(member)),
        )
    }

    /// Make `TARGET` high privilege.
    async fn promote(idms: &IdmServer, ct: Duration) {
        modify(idms, ct, member(UUID_IDM_HIGH_PRIVILEGE, TARGET)).await;
    }

    async fn modify(
        idms: &IdmServer,
        ct: Duration,
        (uuid, change): (Uuid, ModifyList<ModifyInvalid>),
    ) {
        let mut write = idms.proxy_write(ct).await.unwrap();
        write
            .qs_write
            .internal_modify_uuid(uuid, &change)
            .expect("modify");
        write.commit().expect("commit");
    }

    async fn setup(idms: &IdmServer) {
        let mut write = idms.proxy_write(CT).await.unwrap();
        // One password is enough here.
        for group in [UUID_IDM_ALL_PERSONS, UUID_IDM_HIGH_PRIVILEGE] {
            write
                .qs_write
                .internal_modify_uuid(
                    group,
                    &ModifyList::new_purge(Attribute::CredentialTypeMinimum),
                )
                .expect("policy");
        }
        let mut target = person("link_target", TARGET);
        target.add_ava(
            Attribute::Mail,
            Value::new_email_address_primary_s(MAIL).expect("mail"),
        );
        write
            .qs_write
            .internal_create(vec![
                target,
                person("link_helper", HELPER),
                person("link_other", OTHER),
                entry_init!(
                    (Attribute::Class, EntryClass::Object.to_value()),
                    (Attribute::Class, EntryClass::Account.to_value()),
                    (Attribute::Class, EntryClass::ServiceAccount.to_value()),
                    (Attribute::Name, Value::new_iname("link_bot")),
                    (Attribute::Uuid, Value::Uuid(BOT)),
                    (Attribute::DisplayName, Value::new_utf8s("link_bot"))
                ),
                entry_init!(
                    (Attribute::Class, EntryClass::Object.to_value()),
                    (Attribute::Class, EntryClass::Group.to_value()),
                    (Attribute::Class, EntryClass::TimeBoundedGrant.to_value()),
                    (Attribute::Name, Value::new_iname("link_group")),
                    (Attribute::Uuid, Value::Uuid(GROUP)),
                    (Attribute::Member, Value::ReferN(OTHER))
                ),
            ])
            .expect("create");
        for (group, change) in [
            member(UUID_IDM_SERVICE_DESK, HELPER),
            member(UUID_IDM_PEOPLE_ADMINS, BOT),
        ] {
            write
                .qs_write
                .internal_modify_uuid(group, &change)
                .expect("member");
        }
        write.commit().expect("commit");
    }

    fn ident(write: &mut IdmServerProxyWriteTransaction<'_>, uuid: Uuid) -> Identity {
        write
            .qs_write
            .impersonate_uuid_as_readwrite_identity(uuid)
            .expect("identity")
    }

    /// A link for `TARGET` that lasts a day.
    async fn issue(idms: &IdmServer, issuer: Uuid) -> CredentialUpdateIntentToken {
        let mut write = idms.proxy_write(CT).await.unwrap();
        let ident = ident(&mut write, issuer);
        let link = write
            .init_credential_update_intent(
                &InitCredentialUpdateIntentEvent::new(
                    ident,
                    TARGET,
                    Some(Duration::from_secs(86400)),
                ),
                CT,
            )
            .expect("issue");
        write.commit().expect("commit");
        link
    }

    async fn open(
        idms: &IdmServer,
        ct: Duration,
        link: &CredentialUpdateIntentToken,
    ) -> Result<(CredentialUpdateSessionToken, CUStatus), OperationError> {
        open_id(idms, ct, &link.intent_id).await
    }

    async fn open_id(
        idms: &IdmServer,
        ct: Duration,
        intent_id: &str,
    ) -> Result<(CredentialUpdateSessionToken, CUStatus), OperationError> {
        let mut write = idms.proxy_write(ct).await.unwrap();
        let (session, status) = write.exchange_intent_credential_update(
            CredentialUpdateIntentTokenExchange {
                intent_id: intent_id.to_string(),
            },
            ct,
        )?;
        write.commit()?;
        Ok((session, status.into()))
    }

    async fn save(
        idms: &IdmServer,
        ct: Duration,
        session: &CredentialUpdateSessionToken,
    ) -> Result<(), OperationError> {
        {
            let update = idms.cred_update_transaction().await.unwrap();
            update
                .credential_primary_set_password(session, ct, PASSWORD)
                .expect("password");
        }
        let mut write = idms.proxy_write(ct).await.unwrap();
        write.commit_credential_update(session, ct)?;
        write.commit()
    }

    /// Whether `TARGET` has a password, and the state of the link.
    async fn stored(idms: &IdmServer, intent_id: &str) -> (bool, Option<IntentTokenState>) {
        let mut write = idms.proxy_write(LATER).await.unwrap();
        let entry = write.qs_write.internal_search_uuid(TARGET).expect("target");
        let state = entry
            .get_ava_as_intenttokens(Attribute::CredentialUpdateIntentToken)
            .and_then(|links| links.get(intent_id))
            .cloned();
        (entry.attribute_pres(Attribute::PrimaryCredential), state)
    }

    fn assert_refused<T>(result: Result<T, OperationError>) {
        assert_eq!(
            result.map(|_| ()),
            Err(OperationError::CU0011IntentTokenRefused)
        );
    }

    /// What of `perms` a link of `issuer` offers now.
    async fn recheck(
        idms: &IdmServer,
        ct: Duration,
        issuer: Option<IntentTokenIssuer>,
        perms: CredUpdateSessionPerms,
    ) -> Result<CredUpdateSessionPerms, OperationError> {
        let mut write = idms.proxy_write(ct).await.unwrap();
        let entry = write.qs_write.internal_search_uuid(TARGET).expect("target");
        let account =
            Account::try_from_entry_rw(entry.as_ref(), &mut write.qs_write).expect("account");
        write.credential_update_intent_recheck(&account, issuer, perms, ct)
    }

    /// The help desk may not reset a high privilege account, `idm_people_admins` may.
    #[idm_test]
    async fn link_ends_when_the_account_becomes_high_privilege(
        idms: &IdmServer,
        _idms_delayed: &mut IdmServerDelayed,
    ) {
        setup(idms).await;
        let of_helper = issue(idms, HELPER).await;
        let of_admin = issue(idms, UUID_IDM_ADMIN).await;
        // Works before.
        open(idms, CT, &of_helper).await.expect("open");
        let (_, before) = stored(idms, &of_helper.intent_id).await;

        promote(idms, LATER).await;
        assert_refused(open(idms, LATER, &of_helper).await);
        // Nothing was written.
        assert_eq!(
            stored(idms, &of_helper.intent_id).await,
            (false, before.clone())
        );
        assert!(matches!(
            before,
            Some(IntentTokenState::InProgress {
                issuer: Some(issuer),
                ..
            }) if issuer.uuid == HELPER
        ));

        let (session, _) = open(idms, LATER, &of_admin).await.expect("open");
        save(idms, LATER, &session).await.expect("save");
        assert!(matches!(
            stored(idms, &of_admin.intent_id).await,
            (true, Some(IntentTokenState::Consumed { .. }))
        ));
    }

    #[idm_test]
    async fn open_session_can_not_be_saved_after_the_account_gained_rights(
        idms: &IdmServer,
        _idms_delayed: &mut IdmServerDelayed,
    ) {
        setup(idms).await;
        let link = issue(idms, HELPER).await;
        let (session, _) = open(idms, CT, &link).await.expect("open");
        promote(idms, LATER).await;
        let before = stored(idms, &link.intent_id).await;
        assert_refused(save(idms, LATER, &session).await);
        assert_eq!(stored(idms, &link.intent_id).await, before);
        assert!(!before.0);
    }

    #[idm_test]
    async fn link_ends_with_the_rights_of_its_issuer(
        idms: &IdmServer,
        _idms_delayed: &mut IdmServerDelayed,
    ) {
        setup(idms).await;
        let link = issue(idms, HELPER).await;
        let (session, _) = open(idms, CT, &link).await.expect("open");

        modify(idms, LATER, not_member(UUID_IDM_SERVICE_DESK, HELPER)).await;
        assert_refused(save(idms, LATER, &session).await);
        assert_refused(open(idms, LATER, &link).await);

        // With them again, it works again.
        modify(idms, LATER, member(UUID_IDM_SERVICE_DESK, HELPER)).await;
        open(idms, LATER, &link).await.expect("open");

        let expire = |at: Duration| {
            (
                HELPER,
                ModifyList::new_purge_and_set(
                    Attribute::AccountExpire,
                    Value::DateTime(OffsetDateTime::UNIX_EPOCH + at),
                ),
            )
        };
        modify(idms, LATER, expire(LATER + Duration::from_secs(60))).await;
        open(idms, LATER, &link).await.expect("open");
        modify(idms, LATER, expire(CT)).await;
        assert_refused(open(idms, LATER, &link).await);
        modify(
            idms,
            LATER,
            (HELPER, ModifyList::new_purge(Attribute::AccountExpire)),
        )
        .await;
        open(idms, LATER, &link).await.expect("open");

        let mut write = idms.proxy_write(LATER).await.unwrap();
        write.qs_write.internal_delete_uuid(HELPER).expect("delete");
        write.commit().expect("commit");
        assert_refused(open(idms, LATER, &link).await);
        assert!(!stored(idms, &link.intent_id).await.0);
    }

    /// Opening the link again does not save the session that opened it first.
    #[idm_test]
    async fn first_session_is_refused_after_the_link_is_opened_again(
        idms: &IdmServer,
        _idms_delayed: &mut IdmServerDelayed,
    ) {
        setup(idms).await;
        // `OTHER` may set the password through a profile, and more at the help desk.
        create_profile(idms, None).await;
        modify(idms, CT, member(UUID_IDM_SERVICE_DESK, OTHER)).await;

        // The issuer keeps some rights: the second opening takes over, with those.
        let link = issue(idms, OTHER).await;
        let (first, status) = open(idms, CT, &link).await.expect("open");
        assert_eq!(status.passkeys_state, CUCredState::Modifiable);
        modify(idms, LATER, not_member(UUID_IDM_SERVICE_DESK, OTHER)).await;
        let (_second, status) = open(idms, LATER, &link).await.expect("open");
        assert_eq!(status.primary_state, CUCredState::Modifiable);
        assert_eq!(status.passkeys_state, CUCredState::AccessDeny);
        let before = stored(idms, &link.intent_id).await;
        assert_eq!(
            save(idms, LATER, &first).await,
            Err(OperationError::CU0005IntentTokenConflict)
        );
        assert_eq!(stored(idms, &link.intent_id).await, before);

        // The issuer has none left: the second opening is refused, and so is saving the first.
        let link = issue(idms, HELPER).await;
        let (first, _) = open(idms, CT, &link).await.expect("open");
        modify(idms, LATER, not_member(UUID_IDM_SERVICE_DESK, HELPER)).await;
        let before = stored(idms, &link.intent_id).await;
        assert_refused(open(idms, LATER, &link).await);
        assert_refused(save(idms, LATER, &first).await);
        assert_eq!(stored(idms, &link.intent_id).await, before);
        assert!(!before.0);
    }

    /// As with just-in-time access, whose memberships end in the same way.
    #[idm_test]
    async fn link_ends_with_temporary_access(
        idms: &IdmServer,
        _idms_delayed: &mut IdmServerDelayed,
    ) {
        setup(idms).await;
        modify(idms, CT, not_member(GROUP, OTHER)).await;
        create_profile(idms, None).await;
        let mut write = idms.proxy_write(CT).await.unwrap();
        write
            .qs_write
            .grant_time_bounded_member(
                &Identity::from_internal(),
                GROUP,
                OTHER,
                None,
                OffsetDateTime::UNIX_EPOCH + CT + Duration::from_secs(60),
            )
            .expect("grant");
        write.commit().expect("commit");

        let link = issue(idms, OTHER).await;
        open(idms, CT, &link).await.expect("open");

        let mut write = idms.proxy_write(LATER).await.unwrap();
        write
            .qs_write
            .refresh_time_bounded_memberships()
            .expect("refresh");
        write.commit().expect("commit");
        assert_refused(open(idms, LATER, &link).await);
    }

    /// Automation makes links with the API token of a service account. The rights are those of
    /// the account, also after the token is replaced.
    #[idm_test]
    async fn link_of_a_service_account_outlives_its_token(
        idms: &IdmServer,
        _idms_delayed: &mut IdmServerDelayed,
    ) {
        setup(idms).await;
        let mut write = idms.proxy_write(CT).await.unwrap();
        let mut issue_with = |read_write: bool| {
            let mut event = GenerateApiTokenEvent::new_internal(BOT, "links", None);
            event.read_write = read_write;
            let token = write
                .service_account_generate_api_token(&event, CT)
                .expect("token");
            let ident = write
                .validate_client_auth_info_to_ident(token.into(), CT)
                .expect("identity");
            write.init_credential_update_intent(
                &InitCredentialUpdateIntentEvent::new(ident, TARGET, None),
                CT,
            )
        };
        assert_eq!(
            issue_with(false).map(|_| ()),
            Err(OperationError::AccessDenied)
        );
        let link = issue_with(true).expect("issue");
        write.commit().expect("commit");

        assert!(matches!(
            stored(idms, &link.intent_id).await.1,
            Some(IntentTokenState::Valid {
                issuer: Some(issuer),
                ..
            }) if issuer.uuid == BOT && issuer.verified_ago.is_none()
        ));

        modify(
            idms,
            LATER,
            (BOT, ModifyList::new_purge(Attribute::ApiTokenSession)),
        )
        .await;
        // They may reset high privilege accounts too.
        promote(idms, LATER).await;
        let (session, _) = open(idms, LATER, &link).await.expect("open");
        save(idms, LATER, &session).await.expect("save");
    }

    /// More rights of the issuer do not widen a link, fewer narrow it.
    #[idm_test]
    async fn link_never_offers_more_than_it_was_made_for(
        idms: &IdmServer,
        _idms_delayed: &mut IdmServerDelayed,
    ) {
        setup(idms).await;
        let admin = Some(IntentTokenIssuer {
            uuid: UUID_IDM_ADMIN,
            verified_ago: None,
        });
        let password_only = CredUpdateSessionPerms {
            primary_can_edit: true,
            ..NO_PERMS
        };
        assert_eq!(
            recheck(idms, LATER, admin, password_only).await,
            Ok(password_only)
        );
        // This account has no POSIX extension and no sync parent, so not all of them.
        assert_eq!(
            recheck(idms, LATER, admin, ALL_PERMS).await,
            Ok(CredUpdateSessionPerms {
                ext_cred_portal_can_view: false,
                unixcred_can_edit: false,
                sshpubkey_can_edit: false,
                ..ALL_PERMS
            })
        );
        // Nothing left.
        assert_refused(
            recheck(
                idms,
                LATER,
                admin,
                CredUpdateSessionPerms {
                    unixcred_can_edit: true,
                    ..NO_PERMS
                },
            )
            .await,
        );

        // A session that may edit more than the link offers now can not be saved.
        let mut write = idms.proxy_write(LATER).await.unwrap();
        let entry = write.qs_write.internal_search_uuid(TARGET).expect("target");
        let account =
            Account::try_from_entry_rw(entry.as_ref(), &mut write.qs_write).expect("account");
        for (session, expected) in [
            (password_only, Ok(())),
            (
                CredUpdateSessionPerms {
                    ext_cred_portal_can_view: true,
                    ..password_only
                },
                Ok(()),
            ),
            (ALL_PERMS, Err(OperationError::CU0011IntentTokenRefused)),
        ] {
            assert_eq!(
                write.credential_update_intent_recheck_commit(
                    &account, admin, ALL_PERMS, session, LATER
                ),
                expected
            );
        }
    }

    /// A custom profile that lets `GROUP` set the password of `TARGET`.
    async fn create_profile(idms: &IdmServer, limit: Option<(Attribute, Value)>) {
        let mut profile = entry_init!(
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
            (Attribute::Name, Value::new_iname("link_profile")),
            (Attribute::Uuid, Value::Uuid(PROFILE)),
            (Attribute::AcpReceiverGroup, Value::ReferN(GROUP)),
            (
                Attribute::AcpTargetScope,
                Value::new_json_filter_s("{\"eq\":[\"name\",\"link_target\"]}").expect("filter")
            )
        );
        for list in [
            Attribute::AcpSearchAttr,
            Attribute::AcpModifyPresentAttr,
            Attribute::AcpModifyRemovedAttr,
        ] {
            profile.add_ava(
                list,
                Value::new_iutf8n(Attribute::PrimaryCredential.as_str()),
            );
        }
        if let Some((attr, value)) = limit {
            profile.add_ava(attr, value);
        }
        let mut write = idms.proxy_write(CT).await.unwrap();
        write
            .qs_write
            .internal_create(vec![profile])
            .expect("profile");
        write.commit().expect("commit");
    }

    /// How recently the issuer had authenticated counts as it was when they made the link.
    #[idm_test]
    async fn reauth_limit_counts_as_when_the_link_was_made(
        idms: &IdmServer,
        _idms_delayed: &mut IdmServerDelayed,
    ) {
        setup(idms).await;
        create_profile(idms, Some((Attribute::AcpReauthMaxAge, Value::Uint32(300)))).await;

        let issue_after = |secs: u64| async move {
            let mut write = idms.proxy_write(CT).await.unwrap();
            let verified = OffsetDateTime::UNIX_EPOCH + CT - Duration::from_secs(secs);
            let ident = ident(&mut write, OTHER).project_last_verified_at(Some(verified));
            let link = write.init_credential_update_intent(
                &InitCredentialUpdateIntentEvent::new(ident, TARGET, None),
                CT,
            )?;
            write.commit()?;
            Ok::<_, OperationError>(link)
        };
        assert_eq!(
            issue_after(301).await.map(|_| ()),
            Err(OperationError::NotAuthorised)
        );
        let link = issue_after(200).await.expect("issue");

        // Their session is too old now, but it was not then.
        let much_later = CT + Duration::from_secs(1800);
        let (session, status) = open(idms, much_later, &link).await.expect("open");
        assert_eq!(status.primary_state, CUCredState::Modifiable);
        assert_eq!(status.passkeys_state, CUCredState::AccessDeny);
        save(idms, much_later, &session).await.expect("save");

        // A profile with a limit does not stand in for the one that the link was made with.
        for verified_ago in [None, Some(Duration::from_secs(301))] {
            assert_refused(
                recheck(
                    idms,
                    much_later,
                    Some(IntentTokenIssuer {
                        uuid: OTHER,
                        verified_ago,
                    }),
                    ALL_PERMS,
                )
                .await,
            );
        }
    }

    /// The period in which a profile applies counts as it is now.
    #[idm_test]
    async fn link_ends_with_the_period_of_the_profile(
        idms: &IdmServer,
        _idms_delayed: &mut IdmServerDelayed,
    ) {
        setup(idms).await;
        let end = CT + Duration::from_secs(60);
        create_profile(
            idms,
            Some((
                Attribute::AcpTimeRestrictionEnd,
                Value::DateTime(OffsetDateTime::UNIX_EPOCH + end),
            )),
        )
        .await;
        let link = issue(idms, OTHER).await;
        open(idms, end - Duration::from_secs(1), &link)
            .await
            .expect("open");
        assert_refused(open(idms, end, &link).await);
    }

    /// A profile with the retired `acp_receiver_pip_condition` is not loaded, so the rights that
    /// an issuer had through it are gone. A running server refuses to store one: this is a
    /// database that has one when the server starts.
    #[idm_test]
    async fn link_ends_with_a_profile_that_is_not_loaded(
        idms: &IdmServer,
        _idms_delayed: &mut IdmServerDelayed,
    ) {
        setup(idms).await;
        create_profile(idms, None).await;
        let link = issue(idms, OTHER).await;
        open(idms, CT, &link).await.expect("open");

        let mut write = idms.proxy_write(LATER).await.unwrap();
        write.qs_write.set_phase_bootstrap();
        write
            .qs_write
            .internal_modify_uuid(
                PROFILE,
                &ModifyList::new_list(vec![
                    Modify::Present(Attribute::Class, EntryClass::ExtensibleObject.to_value()),
                    Modify::Present(Attribute::AcpReceiverPipCondition, Value::new_iutf8n("{}")),
                ]),
            )
            .expect("condition");
        write.commit().expect("commit");
        assert_refused(open(idms, LATER, &link).await);
    }

    /// The code in the only mail to `TARGET`.
    fn mailed_code(write: &mut IdmServerProxyWriteTransaction<'_>) -> String {
        let mails = write
            .qs_write
            .internal_search(filter!(f_and(vec![
                f_eq(Attribute::Class, EntryClass::OutboundMessage.into()),
                f_eq(
                    Attribute::MailDestination,
                    PartialValue::EmailAddress(MAIL.to_string())
                )
            ])))
            .expect("mails");
        assert_eq!(mails.len(), 1);
        match mails[0]
            .get_ava_set(Attribute::MessageTemplate)
            .and_then(|vs| vs.as_message())
        {
            Some(OutboundMessage::CredentialResetV1 { intent_id, .. }) => intent_id.clone(),
            _ => panic!("Wrong message"),
        }
    }

    #[idm_test]
    async fn mailed_link_follows_the_same_rule(
        idms: &IdmServer,
        _idms_delayed: &mut IdmServerDelayed,
    ) {
        setup(idms).await;
        let mut write = idms.proxy_write(CT).await.unwrap();
        let event = InitCredentialUpdateIntentSendEvent {
            ident: ident(&mut write, HELPER),
            target: TARGET,
            max_ttl: None,
            email: None,
        };
        write
            .init_credential_update_intent_send(event, CT)
            .expect("send");
        let code = mailed_code(&mut write);
        write.commit().expect("commit");

        open_id(idms, CT, &code).await.expect("open");
        promote(idms, LATER).await;
        assert_refused(open_id(idms, LATER, &code).await);
    }

    /// People recover their own account, also a high privilege one, and also if it becomes one
    /// in between.
    async fn recover(idms: &IdmServer, promote_before: bool) {
        setup(idms).await;
        modify(
            idms,
            CT,
            (
                UUID_DOMAIN_INFO,
                ModifyList::new_set(
                    Attribute::DomainAllowAccountRecovery,
                    ValueSetBool::new(true),
                ),
            ),
        )
        .await;
        if promote_before {
            promote(idms, CT).await;
        }
        let mut write = idms.proxy_write(CT).await.unwrap();
        write
            .credential_update_account_recovery(
                CredentialUpdateAccountRecovery {
                    email: MAIL.to_string(),
                    max_ttl: None,
                },
                CT,
            )
            .expect("recovery");
        let code = mailed_code(&mut write);
        write.commit().expect("commit");
        if !promote_before {
            promote(idms, LATER).await;
        }
        let (session, _) = open_id(idms, LATER, &code).await.expect("open");
        save(idms, LATER, &session).await.expect("save");
        assert!(stored(idms, &code).await.0);
    }

    #[idm_test]
    async fn recovery_of_a_high_privilege_account(
        idms: &IdmServer,
        _idms_delayed: &mut IdmServerDelayed,
    ) {
        recover(idms, true).await;
    }

    #[idm_test]
    async fn recovery_of_an_account_that_becomes_high_privilege(
        idms: &IdmServer,
        _idms_delayed: &mut IdmServerDelayed,
    ) {
        recover(idms, false).await;
    }

    #[idm_test]
    async fn sign_up_link_works_unless_the_account_is_high_privilege(
        idms: &IdmServer,
        _idms_delayed: &mut IdmServerDelayed,
    ) {
        setup(idms).await;
        let mut write = idms.proxy_write(CT).await.unwrap();
        let [first, second] = [(); 2].map(|()| {
            write
                .init_credential_update_intent(
                    &InitCredentialUpdateIntentEvent::new_ident_account_request(TARGET),
                    CT,
                )
                .expect("issue")
        });
        write.commit().expect("commit");

        let (session, _) = open(idms, LATER, &first).await.expect("open");
        save(idms, LATER, &session).await.expect("save");
        promote(idms, LATER).await;
        assert_refused(open(idms, LATER, &second).await);
    }

    /// Links from before extension level 8 do not have an issuer.
    #[idm_test]
    async fn link_without_an_issuer(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
        setup(idms).await;
        let perms = CredUpdateSessionPerms {
            primary_can_edit: true,
            ..NO_PERMS
        };
        for code in ["old-first", "old-second"] {
            modify(
                idms,
                CT,
                (
                    TARGET,
                    ModifyList::new_append(
                        Attribute::CredentialUpdateIntentToken,
                        Value::IntentToken(
                            code.to_string(),
                            IntentTokenState::Valid {
                                max_ttl: CT + Duration::from_secs(3600),
                                perms,
                                issuer: None,
                            },
                        ),
                    ),
                ),
            )
            .await;
        }

        let (session, status) = open_id(idms, LATER, "old-first").await.expect("open");
        assert_eq!(status.passkeys_state, CUCredState::AccessDeny);
        // It does not get an issuer.
        assert!(matches!(
            stored(idms, "old-first").await.1,
            Some(IntentTokenState::InProgress { issuer: None, .. })
        ));
        save(idms, LATER, &session).await.expect("save");

        let (session, _) = open_id(idms, LATER, "old-second").await.expect("open");
        promote(idms, LATER).await;
        assert_refused(save(idms, LATER, &session).await);
        assert_refused(open_id(idms, LATER, "old-second").await);
    }

    /// A session that is given up leaves the link as it was made.
    #[idm_test]
    async fn link_keeps_its_issuer_when_the_session_is_cancelled(
        idms: &IdmServer,
        _idms_delayed: &mut IdmServerDelayed,
    ) {
        setup(idms).await;
        let link = issue(idms, HELPER).await;
        let made = stored(idms, &link.intent_id).await;
        let (session, _) = open(idms, CT, &link).await.expect("open");
        assert_ne!(stored(idms, &link.intent_id).await, made);
        let mut write = idms.proxy_write(LATER).await.unwrap();
        write
            .cancel_credential_update(&session, LATER)
            .expect("cancel");
        write.commit().expect("commit");
        assert_eq!(stored(idms, &link.intent_id).await, made);

        promote(idms, LATER).await;
        assert_refused(open(idms, LATER, &link).await);
    }
}
