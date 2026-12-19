//! Kubidm: audit events derived from the changes a write applies to entries.
//!
//! Credential and session changes reach the database through many paths (the credential
//! update session, the API token and application password calls, logout, the session
//! plugin, SCIM, ...). Rather than emitting from each of them, the modify paths of the
//! write transaction compare each entry before and after the change and derive the events
//! from the difference. Values are compared, never copied into the event: an event only
//! carries the kind of credential, its id and its label.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use super::{
    AuditActor, AuditDetails, AuditEvent, AuditEventType, AuditOutcome, AuditTarget, AuthMethod,
    ChangeType, CredentialType,
};
use crate::credential::{Credential, CredentialType as StoredCredentialType};
use crate::prelude::*;
use crate::value::SessionState;
use time::OffsetDateTime;

/// One change of one credential of an entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CredentialChange {
    pub credential_type: CredentialType,
    pub change_type: ChangeType,
    pub credential_id: Option<Uuid>,
    pub label: Option<String>,
}

impl CredentialChange {
    fn new(credential_type: CredentialType, change_type: ChangeType) -> Self {
        CredentialChange {
            credential_type,
            change_type,
            credential_id: None,
            label: None,
        }
    }

    fn with_id(mut self, credential_id: Uuid) -> Self {
        self.credential_id = Some(credential_id);
        self
    }

    fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }
}

/// How a session ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SessionEnd {
    pub event_type: AuditEventType,
    pub session_id: Uuid,
    pub auth_method: Option<AuthMethod>,
    pub scope: Option<String>,
    /// The OAuth2 client of an OAuth2 session.
    pub client_id: Option<Uuid>,
}

impl QueryServerWriteTransaction<'_> {
    /// Kubidm: derive the audit events of a modification of `pre` into `post`, made by
    /// `ident` (`None` for an internal write). The events are emitted when the
    /// transaction commits. Changes applied from replication are not reported: every
    /// node reports its own writes.
    pub(crate) fn audit_modified(
        &mut self,
        ident: Option<&Identity>,
        pre: &[Arc<EntrySealedCommitted>],
        post: &[EntrySealedCommitted],
    ) {
        if self.is_replication_apply() {
            return;
        }
        let actor = self.audit_actor_of(ident);
        let time = self.audit_time();
        let now = OffsetDateTime::UNIX_EPOCH + time;

        let mut events = Vec::new();
        for (pre, post) in pre.iter().zip(post.iter()) {
            let pre = pre.as_ref();
            let event = |event_type, actor: &AuditActor| {
                let event = AuditEvent::new(event_type, AuditOutcome::Success, time)
                    .with_actor(actor.clone())
                    .with_target(AuditTarget::of_entry(post));
                match ident {
                    Some(ident) => event.with_fallback_source(ident.source()),
                    None => event,
                }
            };

            for change in credential_changes(pre, post) {
                events.push(
                    event(AuditEventType::CredentialChanged, &actor).with_details(AuditDetails {
                        credential_type: Some(change.credential_type),
                        change_type: Some(change.change_type),
                        credential_id: change.credential_id,
                        label: change.label,
                        ..Default::default()
                    }),
                );
            }

            for end in session_ends(pre, post, now) {
                // Expiry is the server's doing, whatever write noticed it.
                let actor = if end.event_type == AuditEventType::SessionExpired {
                    AuditActor::internal()
                } else {
                    actor.clone()
                };
                events.push(event(end.event_type, &actor).with_details(AuditDetails {
                    session_id: Some(end.session_id),
                    auth_method: end.auth_method,
                    auth_strength: end.auth_method.and_then(AuthMethod::strength),
                    session_scope: end.scope,
                    client_id: end.client_id.map(|client| client.to_string()),
                    ..Default::default()
                }));
            }
        }

        for event in events {
            self.audit_on_commit(event);
        }
    }
}

/// The credential changes between `pre` and `post`.
pub(crate) fn credential_changes<VALID, STATE>(
    pre: &Entry<VALID, STATE>,
    post: &Entry<VALID, STATE>,
) -> Vec<CredentialChange> {
    let mut changes = Vec::new();

    primary_changes(
        pre.get_ava_single_credential(Attribute::PrimaryCredential),
        post.get_ava_single_credential(Attribute::PrimaryCredential),
        &mut changes,
    );

    // The unix password is a password only credential.
    match (
        pre.get_ava_single_credential(Attribute::UnixPassword),
        post.get_ava_single_credential(Attribute::UnixPassword),
    ) {
        (None, Some(_)) => changes.push(CredentialChange::new(
            CredentialType::UnixPassword,
            ChangeType::Create,
        )),
        (Some(_), None) => changes.push(CredentialChange::new(
            CredentialType::UnixPassword,
            ChangeType::Delete,
        )),
        // An upgrade of the hash keeps the credential id.
        (Some(a), Some(b)) if a.uuid != b.uuid => changes.push(CredentialChange::new(
            CredentialType::UnixPassword,
            ChangeType::Update,
        )),
        _ => {}
    }

    keyed_changes(
        CredentialType::Passkey,
        &labels(pre.get_ava_passkeys(Attribute::PassKeys)),
        &labels(post.get_ava_passkeys(Attribute::PassKeys)),
        ChangeType::Delete,
        &mut changes,
    );
    keyed_changes(
        CredentialType::AttestedPasskey,
        &labels(pre.get_ava_attestedpasskeys(Attribute::AttestedPasskeys)),
        &labels(post.get_ava_attestedpasskeys(Attribute::AttestedPasskeys)),
        ChangeType::Delete,
        &mut changes,
    );

    let api_tokens = |entry: &Entry<VALID, STATE>| -> BTreeMap<Uuid, String> {
        entry
            .get_ava_as_apitoken_map(Attribute::ApiTokenSession)
            .map(|tokens| {
                tokens
                    .iter()
                    .map(|(id, token)| (*id, token.label.clone()))
                    .collect()
            })
            .unwrap_or_default()
    };
    keyed_changes(
        CredentialType::ApiToken,
        &api_tokens(pre),
        &api_tokens(post),
        ChangeType::Revoke,
        &mut changes,
    );

    let app_passwords = |entry: &Entry<VALID, STATE>| -> BTreeMap<Uuid, String> {
        entry
            .get_ava_application_password(Attribute::ApplicationPassword)
            .map(|apps| {
                apps.values()
                    .flatten()
                    .map(|ap| (ap.uuid, ap.label.clone()))
                    .collect()
            })
            .unwrap_or_default()
    };
    keyed_changes(
        CredentialType::ApplicationPassword,
        &app_passwords(pre),
        &app_passwords(post),
        ChangeType::Delete,
        &mut changes,
    );

    changes
}

fn labels<T>(map: Option<&BTreeMap<Uuid, (String, T)>>) -> BTreeMap<Uuid, String> {
    map.map(|map| {
        map.iter()
            .map(|(id, (label, _))| (*id, label.clone()))
            .collect()
    })
    .unwrap_or_default()
}

/// Credentials identified by id: one created for each new id, one removed for each id
/// that is gone.
fn keyed_changes(
    credential_type: CredentialType,
    pre: &BTreeMap<Uuid, String>,
    post: &BTreeMap<Uuid, String>,
    removed: ChangeType,
    changes: &mut Vec<CredentialChange>,
) {
    for (id, label) in post.iter().filter(|(id, _)| !pre.contains_key(id)) {
        changes.push(
            CredentialChange::new(credential_type, ChangeType::Create)
                .with_id(*id)
                .with_label(label.as_str()),
        );
    }
    for (id, label) in pre.iter().filter(|(id, _)| !post.contains_key(id)) {
        changes.push(
            CredentialChange::new(credential_type, removed)
                .with_id(*id)
                .with_label(label.as_str()),
        );
    }
}

/// The parts of a primary credential an event can report: never the secrets themselves.
#[derive(Default)]
struct PrimaryParts<'a> {
    password: Option<&'a crate::credential::Password>,
    totp: BTreeMap<String, &'a crate::credential::totp::Totp>,
    security_keys: BTreeSet<String>,
    backup_codes: Option<&'a crate::credential::BackupCodes>,
    // Legacy password-less webauthn primary credentials.
    passkeys: BTreeSet<String>,
}

impl<'a> PrimaryParts<'a> {
    fn of(credential: Option<&'a Credential>) -> Self {
        match credential.map(|credential| &credential.type_) {
            None => PrimaryParts::default(),
            Some(StoredCredentialType::Password(pw))
            | Some(StoredCredentialType::GeneratedPassword(pw)) => PrimaryParts {
                password: Some(pw),
                ..Default::default()
            },
            Some(StoredCredentialType::PasswordMfa(pw, totp, security_keys, backup_codes)) => {
                PrimaryParts {
                    password: Some(pw),
                    totp: totp
                        .iter()
                        .map(|(label, totp)| (label.clone(), totp))
                        .collect(),
                    security_keys: security_keys.keys().cloned().collect(),
                    backup_codes: backup_codes.as_ref(),
                    passkeys: BTreeSet::new(),
                }
            }
            Some(StoredCredentialType::Webauthn(passkeys)) => PrimaryParts {
                passkeys: passkeys.keys().cloned().collect(),
                ..Default::default()
            },
        }
    }
}

fn primary_changes(
    pre: Option<&Credential>,
    post: Option<&Credential>,
    changes: &mut Vec<CredentialChange>,
) {
    // Every change of the primary credential rotates its id, apart from the upgrade of a
    // password hash and the consumption of a backup code, which are not reported.
    if let (Some(a), Some(b)) = (pre, post) {
        if a.uuid == b.uuid {
            return;
        }
    }
    let (a, b) = (PrimaryParts::of(pre), PrimaryParts::of(post));

    match (a.password, b.password) {
        (None, Some(_)) => changes.push(CredentialChange::new(
            CredentialType::Password,
            ChangeType::Create,
        )),
        (Some(_), None) => changes.push(CredentialChange::new(
            CredentialType::Password,
            ChangeType::Delete,
        )),
        (Some(x), Some(y)) if x != y => changes.push(CredentialChange::new(
            CredentialType::Password,
            ChangeType::Update,
        )),
        _ => {}
    }

    for (label, totp) in &b.totp {
        match a.totp.get(label) {
            None => changes.push(
                CredentialChange::new(CredentialType::Totp, ChangeType::Create)
                    .with_label(label.as_str()),
            ),
            Some(old) if old != totp => changes.push(
                CredentialChange::new(CredentialType::Totp, ChangeType::Update)
                    .with_label(label.as_str()),
            ),
            Some(_) => {}
        }
    }
    for label in a.totp.keys().filter(|label| !b.totp.contains_key(*label)) {
        changes.push(
            CredentialChange::new(CredentialType::Totp, ChangeType::Delete)
                .with_label(label.as_str()),
        );
    }

    for (credential_type, before, after) in [
        (
            CredentialType::SecurityKey,
            &a.security_keys,
            &b.security_keys,
        ),
        (CredentialType::Passkey, &a.passkeys, &b.passkeys),
    ] {
        for label in after.difference(before) {
            changes.push(
                CredentialChange::new(credential_type, ChangeType::Create)
                    .with_label(label.as_str()),
            );
        }
        for label in before.difference(after) {
            changes.push(
                CredentialChange::new(credential_type, ChangeType::Delete)
                    .with_label(label.as_str()),
            );
        }
    }

    match (a.backup_codes, b.backup_codes) {
        (None, Some(_)) => changes.push(CredentialChange::new(
            CredentialType::BackupCodes,
            ChangeType::Create,
        )),
        (Some(_), None) => changes.push(CredentialChange::new(
            CredentialType::BackupCodes,
            ChangeType::Delete,
        )),
        (Some(x), Some(y)) if x != y => changes.push(CredentialChange::new(
            CredentialType::BackupCodes,
            ChangeType::Update,
        )),
        _ => {}
    }
}

/// The sessions that ended between `pre` and `post`: a session that was active and is now
/// revoked or gone. It expired if its expiry is past at `now`, else it was revoked.
pub(crate) fn session_ends<VALID, STATE>(
    pre: &Entry<VALID, STATE>,
    post: &Entry<VALID, STATE>,
    now: OffsetDateTime,
) -> Vec<SessionEnd> {
    let ended = |before: &SessionState, after: Option<&SessionState>| -> Option<AuditEventType> {
        if matches!(before, SessionState::RevokedAt(_))
            || matches!(
                after,
                Some(SessionState::ExpiresAt(_)) | Some(SessionState::NeverExpires)
            )
        {
            return None;
        }
        match before {
            SessionState::ExpiresAt(expiry) if *expiry <= now => {
                Some(AuditEventType::SessionExpired)
            }
            _ => Some(AuditEventType::SessionRevoked),
        }
    };

    let mut ends = Vec::new();

    let after = post.get_ava_as_session_map(Attribute::UserAuthTokenSession);
    for (session_id, session) in pre
        .get_ava_as_session_map(Attribute::UserAuthTokenSession)
        .into_iter()
        .flatten()
    {
        let after = after
            .and_then(|sessions| sessions.get(session_id))
            .map(|session| &session.state);
        if let Some(event_type) = ended(&session.state, after) {
            ends.push(SessionEnd {
                event_type,
                session_id: *session_id,
                auth_method: Some(AuthMethod::from(session.type_)),
                scope: Some(session.scope.to_string()),
                client_id: None,
            });
        }
    }

    let after = post.get_ava_as_oauth2session_map(Attribute::OAuth2Session);
    for (session_id, session) in pre
        .get_ava_as_oauth2session_map(Attribute::OAuth2Session)
        .into_iter()
        .flatten()
    {
        let after = after
            .and_then(|sessions| sessions.get(session_id))
            .map(|session| &session.state);
        if let Some(event_type) = ended(&session.state, after) {
            ends.push(SessionEnd {
                event_type,
                session_id: *session_id,
                auth_method: None,
                scope: None,
                client_id: Some(session.rs_uuid),
            });
        }
    }

    ends
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credential::Credential;
    use crate::value::{ApiToken, ApiTokenScope, AuthType, Session, SessionScope};
    use kubidm_lib_crypto::CryptoPolicy;

    const PERSON: Uuid = uuid::uuid!("cc8e95b4-c24f-4d68-ba54-8bed76f63930");

    fn person() -> EntryInitNew {
        entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(PERSON))
        )
    }

    fn with(mut entry: EntryInitNew, attr: Attribute, value: Value) -> EntryInitNew {
        entry.add_ava(attr, value);
        entry
    }

    fn password(cleartext: &str) -> Credential {
        Credential::new_password_only(
            &CryptoPolicy::minimum(),
            cleartext,
            OffsetDateTime::UNIX_EPOCH,
        )
        .expect("credential")
    }

    fn session(state: SessionState) -> Session {
        Session {
            label: "label".to_string(),
            state,
            issued_at: OffsetDateTime::UNIX_EPOCH,
            issued_by: IdentityId::User(PERSON),
            cred_id: Uuid::new_v4(),
            scope: SessionScope::ReadWrite,
            type_: AuthType::Passkey,
            ext_metadata: Default::default(),
        }
    }

    #[test]
    fn primary_password_changes() {
        let first = password("first password 1234");
        let second = first
            .set_password(
                &CryptoPolicy::minimum(),
                "second password 1234",
                OffsetDateTime::UNIX_EPOCH,
            )
            .expect("set password");
        let none = person();
        let with_first = with(
            person(),
            Attribute::PrimaryCredential,
            Value::Cred("primary".to_string(), first.clone()),
        );
        let with_second = with(
            person(),
            Attribute::PrimaryCredential,
            Value::Cred("primary".to_string(), second),
        );

        let created = credential_changes(&none, &with_first);
        assert_eq!(
            created,
            vec![CredentialChange::new(
                CredentialType::Password,
                ChangeType::Create
            )]
        );
        let updated = credential_changes(&with_first, &with_second);
        assert_eq!(
            updated,
            vec![CredentialChange::new(
                CredentialType::Password,
                ChangeType::Update
            )]
        );
        let deleted = credential_changes(&with_second, &none);
        assert_eq!(
            deleted,
            vec![CredentialChange::new(
                CredentialType::Password,
                ChangeType::Delete
            )]
        );
        // The same credential (a hash upgrade keeps its id): nothing to report.
        assert!(credential_changes(&with_first, &with_first.clone()).is_empty());
    }

    #[test]
    fn api_token_create_and_revoke() {
        let token_id = Uuid::new_v4();
        let token = Value::ApiToken(
            token_id,
            ApiToken {
                label: "ci".to_string(),
                expiry: None,
                issued_at: OffsetDateTime::UNIX_EPOCH,
                issued_by: IdentityId::User(PERSON),
                scope: ApiTokenScope::ReadOnly,
            },
        );
        let without = person();
        let with_token = with(person(), Attribute::ApiTokenSession, token);

        assert_eq!(
            credential_changes(&without, &with_token),
            vec![
                CredentialChange::new(CredentialType::ApiToken, ChangeType::Create)
                    .with_id(token_id)
                    .with_label("ci")
            ]
        );
        assert_eq!(
            credential_changes(&with_token, &without),
            vec![
                CredentialChange::new(CredentialType::ApiToken, ChangeType::Revoke)
                    .with_id(token_id)
                    .with_label("ci")
            ]
        );
    }

    #[test]
    fn sessions_end_revoked_or_expired() {
        let now = OffsetDateTime::UNIX_EPOCH + Duration::from_secs(1000);
        let revoked_id = Uuid::new_v4();
        let expired_id = Uuid::new_v4();
        let active = with(
            with(
                person(),
                Attribute::UserAuthTokenSession,
                Value::Session(
                    revoked_id,
                    session(SessionState::ExpiresAt(now + Duration::from_secs(60))),
                ),
            ),
            Attribute::UserAuthTokenSession,
            Value::Session(
                expired_id,
                session(SessionState::ExpiresAt(now - Duration::from_secs(60))),
            ),
        );
        let ended = with(
            with(
                person(),
                Attribute::UserAuthTokenSession,
                Value::Session(
                    revoked_id,
                    session(SessionState::RevokedAt(Cid::new_zero())),
                ),
            ),
            Attribute::UserAuthTokenSession,
            Value::Session(
                expired_id,
                session(SessionState::RevokedAt(Cid::new_zero())),
            ),
        );

        let mut ends = session_ends(&active, &ended, now);
        ends.sort_by_key(|end| end.session_id);
        let mut expected = vec![
            SessionEnd {
                event_type: AuditEventType::SessionRevoked,
                session_id: revoked_id,
                auth_method: Some(AuthMethod::Passkey),
                scope: Some("read_write".to_string()),
                client_id: None,
            },
            SessionEnd {
                event_type: AuditEventType::SessionExpired,
                session_id: expired_id,
                auth_method: Some(AuthMethod::Passkey),
                scope: Some("read_write".to_string()),
                client_id: None,
            },
        ];
        expected.sort_by_key(|end| end.session_id);
        assert_eq!(ends, expected);

        // A session that stays active, or one already revoked, is not reported.
        assert!(session_ends(&active, &active.clone(), now).is_empty());
        assert!(session_ends(&ended, &ended.clone(), now).is_empty());
    }
}
