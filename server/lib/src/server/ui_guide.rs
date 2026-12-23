//! Kubidm: whether a person wants the guide of the web interface, which explains security
//! settings in plain language. Whoever turns it off for good finds it off in every browser, so
//! the choice is stored on the account, in `ui_guide_hidden`.
//!
//! The attribute is on the upstream class `person` (`schema::kubidm_extend_upstream_classes`),
//! not on a class of its own. Replication keeps only the newest value of `class`, all of it. With
//! an own class, a click in the web interface could undo a class that an administrator adds on
//! another replica at the same time.
//!
//! An ordinary session has to do, but the access controls only let a privileged session change
//! anything. They stay as they are: no profile grants the attribute, and
//! [`QueryServerWriteTransaction::ui_guide_set_hidden`] is the only way to write it. It takes no
//! target. It writes this attribute, to the person whose session asks, and nothing else.
//!
//! Only a session that this person signed in to may write, whatever it may change otherwise. That
//! leaves out anonymous, service accounts (their API tokens and their sessions), client
//! certificates, external sync and the server itself. A credential reset has no identity, so it
//! can't get here. A session that this server has no record of yet, as right after signing in on
//! another replica, is refused too.
//!
//! Reading asks for less: who turned the guide off must not see it again, also not while their new
//! session has no record here. So a stored choice counts for every identity of the person.
//!
//! An external sync does not own the attribute, so a person that it manages can choose as well.

use crate::prelude::*;
use crate::schema::SchemaAttribute;
use crate::value::SessionState;

pub(crate) fn schema_attribute() -> SchemaAttribute {
    SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_UI_GUIDE_HIDDEN,
        name: Attribute::UiGuideHidden,
        description: "This person does not want the guide of the web interface. Absent means \
                      that it is shown"
            .to_string(),
        syntax: SyntaxType::Boolean,
        ..Default::default()
    }
}

/// Whether `ident` is a person, in a session that this server has a record of them signing in to.
/// Only that may store the choice.
fn may_store(ident: &Identity) -> bool {
    ident.get_user_entry().is_some_and(|entry| {
        entry.attribute_equality(Attribute::Class, &EntryClass::Person.into())
            && entry
                .get_ava_as_session_map(Attribute::UserAuthTokenSession)
                .and_then(|sessions| sessions.get(&ident.get_session_id()))
                .is_some_and(|session| !matches!(session.state, SessionState::RevokedAt(_)))
    })
}

/// What the person behind `ident` stored. False if there is none.
fn stored(ident: &Identity) -> bool {
    ident.get_user_entry().is_some_and(|entry| {
        entry.attribute_equality(Attribute::Class, &EntryClass::Person.into())
            && entry.get_ava_single_bool(Attribute::UiGuideHidden) == Some(true)
    })
}

impl Identity {
    /// Whether this person turned the guide of the web interface off. `None` if they did not, and
    /// it can't be stored for this session either, see [`crate::server::ui_guide`].
    ///
    /// `Some` does not mean that [`QueryServerWriteTransaction::ui_guide_set_hidden`] will accept
    /// this session: it has its own check.
    pub fn ui_guide_hidden(&self) -> Option<bool> {
        if stored(self) {
            Some(true)
        } else {
            may_store(self).then_some(false)
        }
    }
}

impl QueryServerWriteTransaction<'_> {
    /// Store whether this person wants the guide of the web interface. Returns whether that
    /// changed anything: if not, nothing was written, and there is nothing to commit.
    ///
    /// `ident` must have been validated in this transaction, which refuses expired accounts and
    /// sessions. Fails with [`OperationError::AccessDenied`] unless it is a session that a person
    /// signed in to, and that this server has a record of.
    #[instrument(level = "debug", skip_all)]
    pub fn ui_guide_set_hidden(
        &mut self,
        ident: &Identity,
        hidden: bool,
    ) -> Result<bool, OperationError> {
        if !may_store(ident) {
            security_access!(%ident, "denied ❌ - not a recorded session of a person");
            return Err(OperationError::AccessDenied);
        }
        if stored(ident) == hidden {
            return Ok(false);
        }

        // Shown is the default, so it is not stored.
        let modlist = if hidden {
            ModifyList::new_purge_and_set(Attribute::UiGuideHidden, Value::Bool(true))
        } else {
            ModifyList::new_purge(Attribute::UiGuideHidden)
        };
        self.internal_modify_uuid(ident.get_uuid(), &modlist)
            .map(|()| true)
    }
}

#[cfg(test)]
mod tests {
    use crate::credential::Credential;
    use crate::prelude::*;
    use crate::value::{AuthType, Session, SessionExtMetadata, SessionState};
    use kubidm_lib_crypto::CryptoPolicy;
    use time::OffsetDateTime;

    const PERSON: Uuid = uuid::uuid!("3f1c7a52-2f0b-4d0c-8f3e-7a6f5d9c1e01");
    const OTHER: Uuid = uuid::uuid!("3f1c7a52-2f0b-4d0c-8f3e-7a6f5d9c1e02");
    const SERVICE: Uuid = uuid::uuid!("3f1c7a52-2f0b-4d0c-8f3e-7a6f5d9c1e03");
    const SYNC: Uuid = uuid::uuid!("3f1c7a52-2f0b-4d0c-8f3e-7a6f5d9c1e04");

    // The sessions of an account, see `session_id`.
    const SESSION: u128 = 0x10;
    const REVOKED: u128 = 0x20;
    const UNRECORDED: u128 = 0x30;

    /// Every account has its own: no two entries may have a session with the same id.
    fn session_id(account: Uuid, session: u128) -> Uuid {
        Uuid::from_u128(account.as_u128() + session)
    }

    /// An account with a password, a session and a revoked session.
    fn account(name: &str, uuid: Uuid, class: EntryClass) -> EntryInitNew {
        let cred = Credential::new_password_only(
            &CryptoPolicy::minimum(),
            "aefae7ohngaiXoo",
            OffsetDateTime::UNIX_EPOCH,
        )
        .expect("credential");
        let session = |state| Session {
            label: "test".to_string(),
            state,
            issued_at: OffsetDateTime::UNIX_EPOCH,
            issued_by: IdentityId::User(uuid),
            cred_id: cred.uuid,
            scope: SessionScope::ReadOnly,
            type_: AuthType::Password,
            ext_metadata: SessionExtMetadata::None,
        };
        // Recently, or the next change of the account removes the session.
        let revoked_at = Cid::new_count(duration_from_epoch_now().as_secs());
        let sessions = [
            Value::Session(
                session_id(uuid, SESSION),
                session(SessionState::NeverExpires),
            ),
            Value::Session(
                session_id(uuid, REVOKED),
                session(SessionState::RevokedAt(revoked_at)),
            ),
        ];
        let mut entry = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, class.to_value()),
            (Attribute::Name, Value::new_iname(name)),
            (Attribute::Uuid, Value::Uuid(uuid)),
            (Attribute::DisplayName, Value::new_utf8s(name)),
            (
                Attribute::PrimaryCredential,
                Value::new_credential("primary", cred.clone())
            )
        );
        for session in sessions {
            entry.add_ava(Attribute::UserAuthTokenSession, session);
        }
        entry
    }

    async fn setup(server: &QueryServer) {
        let mut synced = account("guide_synced", OTHER, EntryClass::Person);
        synced.add_ava(Attribute::Class, EntryClass::SyncObject.to_value());
        synced.add_ava(Attribute::SyncParentUuid, Value::Refer(SYNC));
        let mut write = server.write(duration_from_epoch_now()).await.unwrap();
        write
            .internal_create(vec![entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::SyncAccount.to_value()),
                (Attribute::Name, Value::new_iname("guide_sync")),
                (Attribute::Uuid, Value::Uuid(SYNC))
            )])
            .expect("sync account");
        write
            .internal_create(vec![
                account("guide_person", PERSON, EntryClass::Person),
                account("guide_service", SERVICE, EntryClass::ServiceAccount),
                synced,
            ])
            .expect("accounts");
        write.commit().expect("commit");
    }

    /// An identity of `uuid` that may not change anything through the access controls.
    fn ident(write: &mut QueryServerWriteTransaction<'_>, uuid: Uuid, session: u128) -> Identity {
        Identity::new(
            IdentType::User(IdentUser {
                entry: write.internal_search_uuid(uuid).expect("account"),
            }),
            Source::Internal,
            session_id(uuid, session),
            AccessScope::ReadOnly,
            Limits::default(),
            None,
        )
    }

    fn attrs(
        write: &mut QueryServerWriteTransaction<'_>,
        uuid: Uuid,
    ) -> std::collections::BTreeMap<Attribute, ValueSet> {
        write
            .internal_search_uuid(uuid)
            .expect("account")
            .get_ava()
            .clone()
    }

    #[qs_test]
    async fn person_turns_the_guide_off_and_on(server: &QueryServer) {
        setup(server).await;
        let ct = duration_from_epoch_now();
        // `OTHER` is managed by an external sync.
        for uuid in [PERSON, OTHER] {
            let mut write = server.write(ct).await.unwrap();
            let before = attrs(&mut write, uuid);
            let me = ident(&mut write, uuid, SESSION);
            assert_eq!(me.ui_guide_hidden(), Some(false));

            // What they have already is not written.
            assert_eq!(write.ui_guide_set_hidden(&me, false), Ok(false));
            assert_eq!(attrs(&mut write, uuid), before);

            assert_eq!(write.ui_guide_set_hidden(&me, true), Ok(true));
            let me = ident(&mut write, uuid, SESSION);
            assert_eq!(me.ui_guide_hidden(), Some(true));
            let hidden = attrs(&mut write, uuid);
            assert_eq!(write.ui_guide_set_hidden(&me, true), Ok(false));
            assert_eq!(attrs(&mut write, uuid), hidden);

            // Nothing else changed.
            let rest = |mut attrs: std::collections::BTreeMap<Attribute, ValueSet>| {
                attrs.remove(&Attribute::UiGuideHidden);
                attrs.remove(&Attribute::LastModifiedCid);
                attrs
            };
            assert_eq!(rest(hidden), rest(before.clone()));

            assert_eq!(write.ui_guide_set_hidden(&me, false), Ok(true));
            let after = attrs(&mut write, uuid);
            assert!(!after.contains_key(&Attribute::UiGuideHidden));
            assert_eq!(rest(after), rest(before));
            write.commit().expect("commit");
        }
    }

    /// Who turned the guide off does not see it again, also not while this server does not know
    /// their new session.
    #[qs_test]
    async fn stored_choice_is_read_without_a_recorded_session(server: &QueryServer) {
        setup(server).await;
        let mut write = server.write(duration_from_epoch_now()).await.unwrap();
        for session in [UNRECORDED, REVOKED] {
            let me = ident(&mut write, PERSON, session);
            assert_eq!(me.ui_guide_hidden(), None);
            assert_eq!(
                write.ui_guide_set_hidden(&me, true),
                Err(OperationError::AccessDenied)
            );
        }
        let me = ident(&mut write, PERSON, SESSION);
        assert_eq!(write.ui_guide_set_hidden(&me, true), Ok(true));
        for session in [UNRECORDED, REVOKED] {
            let me = ident(&mut write, PERSON, session);
            assert_eq!(me.ui_guide_hidden(), Some(true));
            // Neither value, also not the one that is stored.
            for hidden in [true, false] {
                assert_eq!(
                    write.ui_guide_set_hidden(&me, hidden),
                    Err(OperationError::AccessDenied)
                );
            }
        }
        let me = ident(&mut write, PERSON, SESSION);
        assert_eq!(me.ui_guide_hidden(), Some(true));
    }

    #[qs_test]
    async fn only_people_have_a_choice(server: &QueryServer) {
        setup(server).await;
        let mut write = server.write(duration_from_epoch_now()).await.unwrap();
        let synch = Identity::new(
            IdentType::Synch(SYNC),
            Source::Internal,
            session_id(SYNC, SESSION),
            AccessScope::Synchronise,
            Limits::default(),
            None,
        );
        for other in [
            ident(&mut write, UUID_ANONYMOUS, SESSION),
            ident(&mut write, SERVICE, SESSION),
            ident(&mut write, SERVICE, UNRECORDED).project_with_scope(AccessScope::ReadWrite),
            synch,
            Identity::from_internal(),
        ] {
            assert_eq!(other.ui_guide_hidden(), None);
            for hidden in [true, false] {
                assert_eq!(
                    write.ui_guide_set_hidden(&other, hidden),
                    Err(OperationError::AccessDenied)
                );
            }
        }
    }

    /// No access control profile grants the attribute, to the person or to administrators.
    #[qs_test]
    async fn access_controls_do_not_grant_the_choice(server: &QueryServer) {
        setup(server).await;
        let mut write = server.write(duration_from_epoch_now()).await.unwrap();
        let person = filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(PERSON)));
        for uuid in [PERSON, UUID_IDM_ADMIN] {
            let ident = write
                .impersonate_uuid_as_readwrite_identity(uuid)
                .expect("identity");
            assert_eq!(
                write.impersonate_modify(
                    &person,
                    &person,
                    &ModifyList::new_append(Attribute::UiGuideHidden, Value::Bool(true)),
                    &ident,
                ),
                Err(OperationError::AccessDenied),
                "{uuid}"
            );
        }
        assert!(!attrs(&mut write, PERSON).contains_key(&Attribute::UiGuideHidden));
    }
}
