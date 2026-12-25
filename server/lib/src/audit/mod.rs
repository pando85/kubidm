//! Kubidm: the structured audit event stream.
//!
//! Every security relevant action of the server is described by one [`AuditEvent`]: who
//! did it ([`AuditActor`]), to what ([`AuditTarget`]), from where ([`AuditSource`]), in
//! which request (`opid`), on which server (`node_id`) and with what [`AuditOutcome`].
//! The JSON form of an event is a stable, versioned contract with the SIEMs that read
//! it: see `book/src/developers/designs/audit_events.md` and `book/src/audit_events.md`.
//!
//! Events are emitted through an [`AuditSender`], which never blocks: when its bounded
//! queue is full the event is dropped and counted. The sinks that deliver events (JSON
//! lines, OpenTelemetry logs, webhooks) live in `kubidmd_core::audit`.
//!
//! Events are node local. They are never written to the replicated database.
//!
//! # Secrets
//!
//! The model has no field that can carry a credential value: no password, hash, token,
//! TOTP seed, backup code or key material. Modifications are described by attribute
//! *names* only. Code that emits events must keep it that way; the
//! `audit_events_never_contain_secrets` tests check it end to end.

mod context;
mod diff;
mod events;
pub(crate) use events::MemberWithoutApproval;
mod sender;

pub use context::{current_context, with_context, AuditRequestContext};
pub use sender::{AuditMetrics, AuditReceiver, AuditSender, AUDIT_QUEUE_CAPACITY};

use crate::prelude::*;
use crate::value::AuthType;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use time::OffsetDateTime;

/// The version of the JSON schema of [`AuditEvent`]. It is raised only for a change that
/// removes or renames a field or changes its meaning; adding an optional field or a new
/// event type does not change it.
pub const AUDIT_SCHEMA_VERSION: u32 = 1;

macro_rules! audit_event_types {
    ($( $(#[$meta:meta])* $variant:ident => $name:literal, )*) => {
        /// The stable name of an audit event, its `event_type`. Names are
        /// `<category>.<action>` and are never renamed; new names may be added.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        pub enum AuditEventType {
            $( $(#[$meta])* #[serde(rename = $name)] $variant, )*
        }

        impl AuditEventType {
            /// Every event type, in catalogue order.
            pub const ALL: &'static [AuditEventType] = &[ $( AuditEventType::$variant, )* ];

            /// The stable name of the event type, as serialised in `event_type`.
            pub fn as_str(self) -> &'static str {
                match self {
                    $( AuditEventType::$variant => $name, )*
                }
            }
        }
    };
}

audit_event_types! {
    // Authentication.
    /// An authentication completed and a session or token was issued.
    AuthSucceeded => "auth.succeeded",
    /// An authentication was denied. `reason` says why.
    AuthFailed => "auth.failed",
    /// An LDAP bind. `outcome` says whether it succeeded.
    LdapBind => "ldap.bind",
    /// A RADIUS authentication (credential read by the RADIUS module).
    RadiusAuth => "radius.auth",

    // Sessions.
    /// A new session was created by an authentication.
    SessionCreated => "session.created",
    /// A session was re-authenticated to gain its privileges (step-up).
    SessionPrivilegeElevated => "session.privilege_elevated",
    /// A session was ended before its expiry (logout or revocation).
    SessionRevoked => "session.revoked",
    /// An expired session was removed.
    SessionExpired => "session.expired",

    // Credentials.
    /// A credential was created, updated, revoked or deleted.
    /// `details.credential_type` and `details.change_type` say which and how.
    CredentialChanged => "credential.changed",

    // Accounts and entries.
    /// An account was enabled: its validity window was opened.
    AccountEnabled => "account.enabled",
    /// An account was disabled: its validity window was closed.
    AccountDisabled => "account.disabled",
    /// The validity window of an account was changed to a future expiry or start.
    AccountValidityChanged => "account.validity_changed",
    /// An entry (person, group, service account, ...) was created.
    EntryCreated => "entry.created",
    /// An entry was modified. `details.attributes` names the changed attributes.
    EntryModified => "entry.modified",
    /// An entry was deleted.
    EntryDeleted => "entry.deleted",
    /// Members were added to a group.
    GroupMemberAdded => "group.member_added",
    /// Members were removed from a group.
    GroupMemberRemoved => "group.member_removed",

    // OAuth2 / OIDC.
    /// An OAuth2 access token was issued.
    OAuth2TokenIssued => "oauth2.token_issued",
    /// An OAuth2 access token was refreshed.
    OAuth2TokenRefreshed => "oauth2.token_refreshed",
    /// An OAuth2 token or authorisation request was denied.
    OAuth2TokenDenied => "oauth2.token_denied",
    /// A user granted consent to an OAuth2 client.
    OAuth2ConsentGranted => "oauth2.consent_granted",

    // Authorisation.
    /// An operation was refused by access control.
    AccessDenied => "access.denied",
    /// A policy decision (for example a sign-in policy) was evaluated.
    PolicyDecision => "policy.decision",

    // Approval and delegation.
    /// An approval workflow action. `details.action` names it.
    ApprovalAction => "approval.action",
    /// An access review was defined or deleted, or a run of one started, was decided on,
    /// closed, applied or cancelled. `details.action` names it.
    AccessReviewAction => "access_review.action",
    /// A delegation was granted.
    DelegationGranted => "delegation.granted",
    /// A delegation was revoked.
    DelegationRevoked => "delegation.revoked",

    // Time-bounded grants.
    /// A time-bounded grant was created to start later. `details.extra.valid_from` says
    /// when.
    GrantScheduled => "grant.scheduled",
    /// A time-bounded grant became effective, when it was granted or at its start.
    GrantStarted => "grant.started",
    /// A time-bounded grant reached its end.
    GrantExpired => "grant.expired",
    /// A time-bounded grant was revoked before its end.
    GrantRevoked => "grant.revoked",

    // Administration.
    /// An account was recovered through the admin socket (`recover-account`).
    AdminRecoverAccount => "admin.recover_account",
    /// A maintenance command was run through the admin socket.
    AdminMaintenance => "admin.maintenance",

    // Backups.
    /// A backup was taken, or failed.
    BackupCompleted => "backup.completed",
    /// A restore was performed, or failed.
    RestoreCompleted => "restore.completed",

    // Outbound SCIM provisioning.
    /// Kubidm: a pass of outbound SCIM provisioning changed a target, or failed.
    /// `target` is the provisioning target, `details.extra` counts the operations.
    ScimProvisioningCompleted => "scim.provisioning_completed",
}

impl std::fmt::Display for AuditEventType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How the action ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    /// The action was performed.
    Success,
    /// The action failed, for example an authentication with a wrong credential.
    Failure,
    /// The action was refused by a policy or by access control.
    Denied,
}

impl AuditOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            AuditOutcome::Success => "success",
            AuditOutcome::Failure => "failure",
            AuditOutcome::Denied => "denied",
        }
    }
}

/// The kind of principal that performed an action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorKind {
    Person,
    ServiceAccount,
    /// Another kind of account entry.
    Account,
    Anonymous,
    /// A synchronisation (sync account) identity.
    Sync,
    /// The server itself: migrations, scheduled tasks, delayed actions.
    Internal,
    /// The local administrator, through the admin socket.
    AdminSocket,
}

/// The authentication method used, or attempted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    Anonymous,
    Password,
    GeneratedPassword,
    PasswordTotp,
    PasswordBackupCode,
    PasswordSecurityKey,
    Passkey,
    AttestedPasskey,
    /// Authenticated by a trusted upstream OAuth2 / OIDC provider.
    #[serde(rename = "oauth2_trust")]
    OAuth2Trust,
    ApiToken,
    ApplicationPassword,
    UnixPassword,
}

/// The assurance of an authentication method. See the design document for the mapping
/// to NIST 800-63B AAL used by the Shared Signals assurance level events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthStrength {
    None,
    SingleFactor,
    MultiFactor,
    PhishingResistant,
    PhishingResistantHardware,
}

impl AuthMethod {
    /// The assurance of the method. `None` when it depends on another party (a trusted
    /// upstream provider).
    pub fn strength(self) -> Option<AuthStrength> {
        match self {
            AuthMethod::Anonymous => Some(AuthStrength::None),
            AuthMethod::Password
            | AuthMethod::GeneratedPassword
            | AuthMethod::ApiToken
            | AuthMethod::ApplicationPassword
            | AuthMethod::UnixPassword => Some(AuthStrength::SingleFactor),
            AuthMethod::PasswordTotp | AuthMethod::PasswordBackupCode => {
                Some(AuthStrength::MultiFactor)
            }
            AuthMethod::PasswordSecurityKey | AuthMethod::Passkey => {
                Some(AuthStrength::PhishingResistant)
            }
            AuthMethod::AttestedPasskey => Some(AuthStrength::PhishingResistantHardware),
            AuthMethod::OAuth2Trust => None,
        }
    }
}

impl From<AuthType> for AuthMethod {
    fn from(value: AuthType) -> Self {
        match value {
            AuthType::Anonymous => AuthMethod::Anonymous,
            AuthType::Password => AuthMethod::Password,
            AuthType::GeneratedPassword => AuthMethod::GeneratedPassword,
            AuthType::PasswordTotp => AuthMethod::PasswordTotp,
            AuthType::PasswordBackupCode => AuthMethod::PasswordBackupCode,
            AuthType::PasswordSecurityKey => AuthMethod::PasswordSecurityKey,
            AuthType::Passkey => AuthMethod::Passkey,
            AuthType::AttestedPasskey => AuthMethod::AttestedPasskey,
            AuthType::OAuth2Trust => AuthMethod::OAuth2Trust,
        }
    }
}

/// A kind of credential, for `credential.changed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialType {
    Password,
    Passkey,
    AttestedPasskey,
    Totp,
    BackupCodes,
    SecurityKey,
    ApplicationPassword,
    ApiToken,
    UnixPassword,
}

/// How a credential changed. The values are those of the CAEP `credential-change` event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeType {
    Create,
    Update,
    Revoke,
    Delete,
}

/// The protocol a request arrived on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceProtocol {
    /// Raised by the server itself.
    Internal,
    Https,
    Ldap,
    /// The local admin socket.
    AdminSocket,
    Replication,
}

/// The kind of the entry an action applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    Person,
    ServiceAccount,
    Account,
    Group,
    #[serde(rename = "oauth2_client")]
    OAuth2Client,
    Application,
    AccessControlProfile,
    /// Any other entry.
    Entry,
    /// The server or database as a whole (backups, maintenance).
    System,
}

impl TargetKind {
    /// The kind of `entry`, from its classes.
    pub fn of_entry<VALID, STATE>(entry: &Entry<VALID, STATE>) -> Self {
        if entry.attribute_equality(Attribute::Class, &EntryClass::Person.into()) {
            TargetKind::Person
        } else if entry.attribute_equality(Attribute::Class, &EntryClass::ServiceAccount.into()) {
            TargetKind::ServiceAccount
        } else if entry.attribute_equality(Attribute::Class, &EntryClass::Account.into()) {
            TargetKind::Account
        } else if entry.attribute_equality(Attribute::Class, &EntryClass::Group.into()) {
            TargetKind::Group
        } else if entry
            .attribute_equality(Attribute::Class, &EntryClass::OAuth2ResourceServer.into())
        {
            TargetKind::OAuth2Client
        } else if entry.attribute_equality(Attribute::Class, &EntryClass::Application.into()) {
            TargetKind::Application
        } else if entry
            .attribute_equality(Attribute::Class, &EntryClass::AccessControlProfile.into())
        {
            TargetKind::AccessControlProfile
        } else {
            TargetKind::Entry
        }
    }
}

impl ActorKind {
    /// The kind of the account `entry`.
    pub fn of_entry<VALID, STATE>(entry: &Entry<VALID, STATE>) -> Self {
        if entry.get_ava_single_uuid(Attribute::Uuid) == Some(UUID_ANONYMOUS) {
            return ActorKind::Anonymous;
        }
        match TargetKind::of_entry(entry) {
            TargetKind::Person => ActorKind::Person,
            TargetKind::ServiceAccount => ActorKind::ServiceAccount,
            _ => ActorKind::Account,
        }
    }
}

/// Who performed the action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditActor {
    pub kind: ActorKind,
    pub uuid: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_method: Option<AuthMethod>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_strength: Option<AuthStrength>,
    /// The access scope of the session: `read_only`, `read_write` or `synchronise`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

impl AuditActor {
    /// The server itself.
    pub fn internal() -> Self {
        AuditActor {
            kind: ActorKind::Internal,
            uuid: UUID_SYSTEM,
            spn: None,
            session_id: None,
            auth_method: None,
            auth_strength: None,
            scope: None,
        }
    }

    /// The local administrator using the admin socket.
    pub fn admin_socket() -> Self {
        AuditActor {
            kind: ActorKind::AdminSocket,
            ..Self::internal()
        }
    }

    /// The account `uuid` / `spn`, for example the account authenticating.
    pub fn account(kind: ActorKind, uuid: Uuid, spn: impl Into<String>) -> Self {
        AuditActor {
            kind,
            uuid,
            spn: Some(spn.into()),
            session_id: None,
            auth_method: None,
            auth_strength: None,
            scope: None,
        }
    }

    /// The account `entry`, with its kind, uuid and spn.
    pub fn of_entry<VALID, STATE>(entry: &Entry<VALID, STATE>) -> Self {
        AuditActor::account(
            ActorKind::of_entry(entry),
            entry
                .get_ava_single_uuid(Attribute::Uuid)
                .unwrap_or_default(),
            entry.get_display_id(),
        )
    }

    pub fn with_session(mut self, session_id: Uuid) -> Self {
        self.session_id = Some(session_id);
        self
    }

    pub fn with_auth_method(mut self, method: AuthMethod) -> Self {
        self.auth_method = Some(method);
        self.auth_strength = method.strength();
        self
    }

    /// The principal behind `ident`, with the authentication method of its session when
    /// the session is recorded on the account.
    pub fn from_ident(ident: &Identity) -> Self {
        let scope = Some(access_scope_name(ident.scope).to_string());
        match &ident.origin {
            IdentType::Internal(role) => AuditActor {
                kind: ActorKind::Internal,
                uuid: role.get_uuid(),
                scope,
                ..Self::internal()
            },
            IdentType::Synch(uuid) => AuditActor {
                kind: ActorKind::Sync,
                uuid: *uuid,
                scope,
                ..Self::internal()
            },
            IdentType::User(user) => {
                let entry = &user.entry;
                let uuid = entry.get_uuid();
                let kind = ActorKind::of_entry(entry.as_ref());
                let session_id = ident.session_id;
                let auth_method = entry
                    .get_ava_as_session_map(Attribute::UserAuthTokenSession)
                    .and_then(|sessions| sessions.get(&session_id))
                    .map(|session| AuthMethod::from(session.type_))
                    .or_else(|| {
                        entry
                            .get_ava_as_apitoken_map(Attribute::ApiTokenSession)
                            .filter(|tokens| tokens.contains_key(&session_id))
                            .map(|_| AuthMethod::ApiToken)
                    });
                AuditActor {
                    kind,
                    uuid,
                    spn: Some(entry.get_uuid2spn().to_proto_string_clone()),
                    session_id: (!session_id.is_nil()).then_some(session_id),
                    auth_method,
                    auth_strength: auth_method.and_then(AuthMethod::strength),
                    scope,
                }
            }
        }
    }
}

fn access_scope_name(scope: AccessScope) -> &'static str {
    match scope {
        AccessScope::ReadOnly => "read_only",
        AccessScope::ReadWrite => "read_write",
        AccessScope::Synchronise => "synchronise",
    }
}

/// What the action applied to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditTarget {
    pub kind: TargetKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uuid: Option<Uuid>,
    /// The spn or name of the target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

impl AuditTarget {
    pub fn new(kind: TargetKind, uuid: Uuid, name: impl Into<String>) -> Self {
        AuditTarget {
            kind,
            uuid: Some(uuid),
            name: Some(name.into()),
        }
    }

    /// The server or database as a whole.
    pub fn system() -> Self {
        AuditTarget {
            kind: TargetKind::System,
            uuid: None,
            name: None,
        }
    }

    /// `entry`, with its kind, uuid and spn.
    pub fn of_entry<VALID, STATE>(entry: &Entry<VALID, STATE>) -> Self {
        AuditTarget {
            kind: TargetKind::of_entry(entry),
            uuid: entry.get_ava_single_uuid(Attribute::Uuid),
            name: Some(entry.get_display_id()),
        }
    }
}

/// Where the request came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditSource {
    pub protocol: SourceProtocol,
    /// The client address, after the trusted proxy headers were applied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
}

impl AuditSource {
    pub fn internal() -> Self {
        AuditSource {
            protocol: SourceProtocol::Internal,
            ip: None,
            user_agent: None,
        }
    }
}

impl From<&Source> for AuditSource {
    fn from(value: &Source) -> Self {
        match value {
            Source::Internal => AuditSource::internal(),
            Source::Https(ip) => AuditSource {
                protocol: SourceProtocol::Https,
                ip: Some(*ip),
                user_agent: None,
            },
            Source::Ldaps(ip) => AuditSource {
                protocol: SourceProtocol::Ldap,
                ip: Some(*ip),
                user_agent: None,
            },
        }
    }
}

/// The event specific fields. Every field is optional and is only present for the event
/// types that document it. None of them may hold a secret.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditDetails {
    /// The authentication method attempted or used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_method: Option<AuthMethod>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_strength: Option<AuthStrength>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_type: Option<CredentialType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_type: Option<ChangeType>,
    /// The id of the credential, API token or application password concerned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<Uuid>,
    /// The label of the credential, API token or application password concerned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// The session concerned, for `session.*` events.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<Uuid>,
    /// The scope of the session, `read_only`, `privilege_capable`, `read_write` or
    /// `synchronise`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_scope: Option<String>,
    /// When the session, token or grant expires.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub expires_at: Option<OffsetDateTime>,
    /// The OAuth2 client (its name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// The OAuth2 grant type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_type: Option<String>,
    /// The OAuth2 scopes granted or requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scopes: Option<BTreeSet<String>>,
    /// The names, never the values, of the attributes changed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attributes: Option<BTreeSet<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub members_added: Option<BTreeSet<Uuid>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub members_removed: Option<BTreeSet<Uuid>>,
    /// The operation refused or performed: `search`, `create`, `modify`, `delete`, the
    /// name of a maintenance command, an approval action, ...
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// The policy that decided, for `policy.decision` and approvals.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    /// Further non secret, event specific values.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, String>,
}

/// One audit event. See the module documentation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    /// [`AUDIT_SCHEMA_VERSION`].
    pub schema_version: u32,
    /// Unique id of this event, to deduplicate deliveries that were retried.
    pub event_id: Uuid,
    pub event_type: AuditEventType,
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
    /// The server uuid of the node that emitted the event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<Uuid>,
    /// The operation id of the request (the `X-KUBIDM-OPID` response header).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opid: Option<Uuid>,
    pub outcome: AuditOutcome,
    /// Why the action failed or was denied. A fixed, non secret message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<AuditActor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<AuditTarget>,
    pub source: AuditSource,
    #[serde(default, skip_serializing_if = "is_default_details")]
    pub details: AuditDetails,
}

fn is_default_details(details: &AuditDetails) -> bool {
    details == &AuditDetails::default()
}

impl AuditEvent {
    /// A new event of `event_type` that happened at `time` (a duration since the epoch,
    /// as used by the transactions). The operation id and the source are taken from the
    /// request being processed, when there is one (see [`with_context`]).
    pub fn new(event_type: AuditEventType, outcome: AuditOutcome, time: Duration) -> Self {
        let context = current_context();
        let (opid, source) = match context {
            Some(context) => (context.opid, context.source),
            None => (None, AuditSource::internal()),
        };
        AuditEvent {
            schema_version: AUDIT_SCHEMA_VERSION,
            event_id: Uuid::new_v4(),
            event_type,
            time: OffsetDateTime::UNIX_EPOCH + time,
            node_id: None,
            opid,
            outcome,
            reason: None,
            actor: None,
            target: None,
            source,
            details: AuditDetails::default(),
        }
    }

    /// An authentication event of the account `uuid` / `spn`, which is both the actor and
    /// the target.
    pub fn account_auth(
        event_type: AuditEventType,
        outcome: AuditOutcome,
        time: Duration,
        uuid: Uuid,
        spn: impl Into<String>,
        source: &Source,
    ) -> Self {
        let spn = spn.into();
        let kind = if uuid == UUID_ANONYMOUS {
            ActorKind::Anonymous
        } else {
            ActorKind::Account
        };
        AuditEvent::new(event_type, outcome, time)
            .with_actor(AuditActor::account(kind, uuid, spn.clone()))
            .with_target(AuditTarget::new(TargetKind::Account, uuid, spn))
            .with_fallback_source(source)
    }

    /// A `policy.decision` event: the policy `policy` allowed (`Success`) or denied
    /// (`Denied`) a request, for `reason`. Add the actor with `with_ident` and the target
    /// with `with_target`.
    pub fn policy_decision(
        policy: impl Into<String>,
        outcome: AuditOutcome,
        reason: impl Into<String>,
        time: Duration,
    ) -> Self {
        AuditEvent::new(AuditEventType::PolicyDecision, outcome, time)
            .with_reason(reason)
            .with_details(AuditDetails {
                policy: Some(policy.into()),
                ..Default::default()
            })
    }

    pub fn with_actor(mut self, actor: AuditActor) -> Self {
        self.actor = Some(actor);
        self
    }

    /// The actor behind `ident`, and its source when the request context has none.
    pub fn with_ident(mut self, ident: &Identity) -> Self {
        self.actor = Some(AuditActor::from_ident(ident));
        self.with_fallback_source(ident.source())
    }

    pub fn with_target(mut self, target: AuditTarget) -> Self {
        self.target = Some(target);
        self
    }

    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    pub fn with_details(mut self, details: AuditDetails) -> Self {
        self.details = details;
        self
    }

    /// Change the details in place.
    pub fn details_mut(&mut self) -> &mut AuditDetails {
        &mut self.details
    }

    /// Use `source` when the request context did not provide one. The user agent of the
    /// request context is kept.
    pub fn with_fallback_source(mut self, source: &Source) -> Self {
        if self.source.protocol == SourceProtocol::Internal {
            let user_agent = self.source.user_agent.take();
            self.source = AuditSource::from(source);
            self.source.user_agent = user_agent;
        }
        self
    }

    pub fn with_source(mut self, source: AuditSource) -> Self {
        self.source = source;
        self
    }

    /// The event as one line of JSON.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}

#[cfg(test)]
mod tests;
