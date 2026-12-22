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
use time::format_description::well_known::Rfc3339;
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
        let lifecycle = self.audit_reports_lifecycle(ident);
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

            if lifecycle {
                for change in lifecycle_changes(pre, post, now) {
                    events.push(event(change.event_type, &actor).with_details(change.details));
                }
            }
        }

        for event in events {
            self.audit_on_commit(event);
        }
    }

    /// Kubidm: whether the lifecycle events (`entry.*`, `group.member_*`, `account.*`) of
    /// a write of `ident` are reported: the write of a user, or an internal write done on
    /// behalf of one (see `audit_act_for`). The internal writes of the server itself
    /// (migrations, the reference and membership plugins, dynamic groups) are not.
    pub(crate) fn audit_reports_lifecycle(&self, ident: Option<&Identity>) -> bool {
        ident.is_some_and(|ident| !ident.is_internal()) || self.audit_acts_for_someone()
    }

    /// Kubidm: report the creation of `entries` by `ident`, once the transaction commits.
    pub(crate) fn audit_created(&mut self, ident: &Identity, entries: &[EntrySealedCommitted]) {
        if !self.audit_reports_lifecycle(Some(ident)) {
            return;
        }
        let actor = self.audit_actor_of(Some(ident));
        let time = self.audit_time();
        for entry in entries {
            let event = |event_type| {
                AuditEvent::new(event_type, AuditOutcome::Success, time)
                    .with_actor(actor.clone())
                    .with_target(AuditTarget::of_entry(entry))
                    .with_fallback_source(ident.source())
            };
            let attributes = reported_attributes(entry.get_ava_iter().map(|(attr, _)| attr));
            self.audit_on_commit(
                event(AuditEventType::EntryCreated).with_details(AuditDetails {
                    attributes: (!attributes.is_empty()).then_some(attributes),
                    ..Default::default()
                }),
            );
            if let Some(members) = entry
                .get_ava_refer(Attribute::Member)
                .filter(|members| !members.is_empty())
            {
                self.audit_on_commit(event(AuditEventType::GroupMemberAdded).with_details(
                    AuditDetails {
                        members_added: Some(members.clone()),
                        ..Default::default()
                    },
                ));
            }
        }
    }

    /// Kubidm: the targets a delete of `ident` reports, taken before the cascaded
    /// entries are added to the candidates. Empty when the delete is not reported.
    pub(crate) fn audit_delete_targets(
        &self,
        ident: &Identity,
        candidates: &[Arc<EntrySealedCommitted>],
    ) -> Vec<AuditTarget> {
        if !self.audit_reports_lifecycle(Some(ident)) {
            return Vec::new();
        }
        candidates
            .iter()
            .map(|entry| AuditTarget::of_entry(entry.as_ref()))
            .collect()
    }

    /// Kubidm: report the deletion of `targets` by `ident`, once the transaction commits.
    pub(crate) fn audit_deleted(&mut self, ident: &Identity, targets: Vec<AuditTarget>) {
        let actor = self.audit_actor_of(Some(ident));
        let time = self.audit_time();
        for target in targets {
            self.audit_on_commit(
                AuditEvent::new(AuditEventType::EntryDeleted, AuditOutcome::Success, time)
                    .with_actor(actor.clone())
                    .with_target(target)
                    .with_fallback_source(ident.source()),
            );
        }
    }

    /// Kubidm: report now that access control refused the `action` (`create`, `modify`
    /// or `delete`) of `ident` on `candidates`. Internal operations are not reported.
    pub(crate) fn audit_access_denied<'a, VALID: 'a, STATE: 'a>(
        &self,
        ident: &Identity,
        action: &str,
        candidates: impl ExactSizeIterator<Item = &'a Entry<VALID, STATE>>,
    ) {
        if ident.is_internal() {
            return;
        }
        let count = candidates.len();
        let mut event = AuditEvent::new(
            AuditEventType::AccessDenied,
            AuditOutcome::Denied,
            self.audit_time(),
        )
        .with_ident(ident)
        .with_reason("access control denied the operation");
        if count == 1 {
            if let Some(target) = candidates.map(AuditTarget::of_entry).next() {
                event = event.with_target(target);
            }
        }
        let details = event.details_mut();
        details.action = Some(action.to_string());
        details
            .extra
            .insert("candidates".to_string(), count.to_string());
        self.audit().emit(event);
    }
}

/// A lifecycle event derived from the change of one entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LifecycleChange {
    pub event_type: AuditEventType,
    pub details: AuditDetails,
}

impl LifecycleChange {
    fn new(event_type: AuditEventType, details: AuditDetails) -> Self {
        LifecycleChange {
            event_type,
            details,
        }
    }
}

/// Whether a change of `attr` is reported in `details.attributes` of `entry.created`
/// and `entry.modified`. Not reported: the attributes the server computes, and those
/// reported by their own events (credentials, sessions, members, validity, consent and
/// time-bounded grants).
fn reported_attribute(attr: &Attribute) -> bool {
    !matches!(
        attr,
        Attribute::MemberOf
            | Attribute::DirectMemberOf
            | Attribute::RecycledDirectMemberOf
            | Attribute::DynMember
            | Attribute::LastModifiedCid
            | Attribute::CreatedAtCid
            | Attribute::Spn
            | Attribute::KeyInternalData
            | Attribute::Member
            | Attribute::AccountExpire
            | Attribute::AccountValidFrom
            | Attribute::PrimaryCredential
            | Attribute::UnixPassword
            | Attribute::PassKeys
            | Attribute::AttestedPasskeys
            | Attribute::ApiTokenSession
            | Attribute::ApplicationPassword
            | Attribute::UserAuthTokenSession
            | Attribute::OAuth2Session
            | Attribute::OAuth2ConsentScopeMap
            | Attribute::TimeBoundedMemberAttr
    )
}

fn reported_attributes<'a>(attrs: impl Iterator<Item = &'a Attribute>) -> BTreeSet<String> {
    attrs
        .filter(|attr| reported_attribute(attr))
        .map(|attr| attr.to_string())
        .collect()
}

/// Whether an account with this validity window can authenticate at `now`. An expiry at
/// `now` counts as disabled, as `disable-account` sets it.
fn valid_at(
    valid_from: Option<OffsetDateTime>,
    expire: Option<OffsetDateTime>,
    now: OffsetDateTime,
) -> bool {
    valid_from.is_none_or(|from| from <= now) && expire.is_none_or(|expire| now < expire)
}

/// The lifecycle events of the change of `pre` into `post`: the changed attributes, the
/// members added to or removed from a group and the change of the validity of an account.
pub(crate) fn lifecycle_changes<VALID, STATE>(
    pre: &Entry<VALID, STATE>,
    post: &Entry<VALID, STATE>,
    now: OffsetDateTime,
) -> Vec<LifecycleChange> {
    let mut changes = Vec::new();

    let attributes = reported_attributes(
        pre.get_ava_iter()
            .chain(post.get_ava_iter())
            .map(|(attr, _)| attr)
            .filter(|attr| pre.get_ava_set(attr) != post.get_ava_set(attr)),
    );
    if !attributes.is_empty() {
        changes.push(LifecycleChange::new(
            AuditEventType::EntryModified,
            AuditDetails {
                attributes: Some(attributes),
                ..Default::default()
            },
        ));
    }

    let empty = BTreeSet::new();
    let before = pre.get_ava_refer(Attribute::Member).unwrap_or(&empty);
    let after = post.get_ava_refer(Attribute::Member).unwrap_or(&empty);
    let added: BTreeSet<Uuid> = after.difference(before).copied().collect();
    let removed: BTreeSet<Uuid> = before.difference(after).copied().collect();
    if !added.is_empty() {
        changes.push(LifecycleChange::new(
            AuditEventType::GroupMemberAdded,
            AuditDetails {
                members_added: Some(added),
                ..Default::default()
            },
        ));
    }
    if !removed.is_empty() {
        changes.push(LifecycleChange::new(
            AuditEventType::GroupMemberRemoved,
            AuditDetails {
                members_removed: Some(removed),
                ..Default::default()
            },
        ));
    }

    if post.attribute_equality(Attribute::Class, &EntryClass::Account.into()) {
        let window = |entry: &Entry<VALID, STATE>| {
            (
                entry.get_ava_single_datetime(Attribute::AccountValidFrom),
                entry.get_ava_single_datetime(Attribute::AccountExpire),
            )
        };
        let (pre_from, pre_expire) = window(pre);
        let (post_from, post_expire) = window(post);
        if (pre_from, pre_expire) != (post_from, post_expire) {
            let event_type = match (
                valid_at(pre_from, pre_expire, now),
                valid_at(post_from, post_expire, now),
            ) {
                (false, true) => AuditEventType::AccountEnabled,
                (true, false) => AuditEventType::AccountDisabled,
                _ => AuditEventType::AccountValidityChanged,
            };
            let mut details = AuditDetails {
                expires_at: post_expire,
                ..Default::default()
            };
            if let Some(from) = post_from.and_then(|from| from.format(&Rfc3339).ok()) {
                details.extra.insert("valid_from".to_string(), from);
            }
            changes.push(LifecycleChange::new(event_type, details));
        }
    }

    changes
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
    // password hash, the consumption of a backup code and the update of a security key
    // counter, which are not reported.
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

    fn group() -> EntryInitNew {
        entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup1")),
            (Attribute::Description, Value::new_utf8s("before"))
        )
    }

    fn change_types(changes: &[LifecycleChange]) -> Vec<AuditEventType> {
        changes.iter().map(|change| change.event_type).collect()
    }

    #[test]
    fn lifecycle_reports_attribute_names_and_members() {
        let now = OffsetDateTime::UNIX_EPOCH + Duration::from_secs(1000);
        let kept = Uuid::new_v4();
        let added = Uuid::new_v4();
        let removed = Uuid::new_v4();
        let mut pre = group();
        pre.add_ava(Attribute::Member, Value::ReferN(kept));
        pre.add_ava(Attribute::Member, Value::ReferN(removed));
        let mut post = group();
        post.set_ava(Attribute::Description, vec![Value::new_utf8s("after")]);
        post.add_ava(Attribute::Member, Value::ReferN(kept));
        post.add_ava(Attribute::Member, Value::ReferN(added));
        // A computed attribute is not reported.
        post.add_ava(Attribute::MemberOf, Value::ReferN(Uuid::new_v4()));

        let changes = lifecycle_changes(&pre, &post, now);
        assert_eq!(
            change_types(&changes),
            vec![
                AuditEventType::EntryModified,
                AuditEventType::GroupMemberAdded,
                AuditEventType::GroupMemberRemoved
            ]
        );
        assert_eq!(
            changes[0].details.attributes,
            Some(BTreeSet::from([Attribute::Description.to_string()]))
        );
        assert_eq!(
            changes[1].details.members_added,
            Some(BTreeSet::from([added]))
        );
        assert_eq!(
            changes[2].details.members_removed,
            Some(BTreeSet::from([removed]))
        );
        // The values never are part of the event.
        let json = serde_json::to_string(&changes[0].details).expect("serialise");
        assert!(!json.contains("before") && !json.contains("after"));

        assert!(lifecycle_changes(&pre, &pre.clone(), now).is_empty());
    }

    #[test]
    fn lifecycle_reports_credentials_only_as_credential_events() {
        let now = OffsetDateTime::UNIX_EPOCH + Duration::from_secs(1000);
        let post = with(
            person(),
            Attribute::PrimaryCredential,
            Value::Cred("primary".to_string(), password("a password 1234")),
        );
        assert!(lifecycle_changes(&person(), &post, now).is_empty());
    }

    #[test]
    fn lifecycle_reports_account_validity() {
        let now = OffsetDateTime::UNIX_EPOCH + Duration::from_secs(1000);
        let enabled = person();
        let expired_now = with(person(), Attribute::AccountExpire, Value::new_datetime(now));
        let later = now + Duration::from_secs(3600);
        let expires_later = with(
            person(),
            Attribute::AccountExpire,
            Value::new_datetime(later),
        );
        let starts_later = with(
            person(),
            Attribute::AccountValidFrom,
            Value::new_datetime(later),
        );

        // `disable-account` sets the expiry to now.
        let disabled = lifecycle_changes(&enabled, &expired_now, now);
        assert_eq!(
            change_types(&disabled),
            vec![AuditEventType::AccountDisabled]
        );
        assert_eq!(disabled[0].details.expires_at, Some(now));

        assert_eq!(
            change_types(&lifecycle_changes(&expired_now, &enabled, now)),
            vec![AuditEventType::AccountEnabled]
        );
        assert_eq!(
            change_types(&lifecycle_changes(&enabled, &expires_later, now)),
            vec![AuditEventType::AccountValidityChanged]
        );
        let starts = lifecycle_changes(&enabled, &starts_later, now);
        assert_eq!(change_types(&starts), vec![AuditEventType::AccountDisabled]);
        assert!(starts[0].details.extra.contains_key("valid_from"));
    }
}
