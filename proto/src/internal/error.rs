use super::credupdate::PasswordFeedback;
use crate::attribute::Attribute;
use serde::{Deserialize, Serialize};
use std::fmt::{Display, Formatter};
use utoipa::ToSchema;
use uuid::Uuid;

/* ===== errors ===== */
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum SchemaError {
    NotImplemented,
    NoClassFound,
    InvalidClass(Vec<String>),
    MissingMustAttribute(Vec<Attribute>),
    InvalidAttribute(String),
    InvalidAttributeSyntax(String),
    AttributeNotValidForClass(String),
    SupplementsNotSatisfied(Vec<String>),
    ExcludesNotSatisfied(Vec<String>),
    EmptyFilter,
    Corrupted,
    PhantomAttribute(String),
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum PluginError {
    Base(String),
    ReferentialIntegrity(String),
    CredImport(String),
    Oauth2Secrets,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ConsistencyError {
    Unknown,
    // Class, Attribute
    SchemaClassMissingAttribute(String, String),
    SchemaClassPhantomAttribute(String, String),
    SchemaUuidNotUnique(Uuid),
    QueryServerSearchFailure,
    EntryUuidCorrupt(u64),
    /// Kubidm: a stored entry can not be loaded. The row id changes with a restore, the uuid
    /// and name do not; they are given when they could be read from the raw entry.
    EntryCorrupt {
        entry_id: u64,
        entry_uuid: Option<Uuid>,
        entry_name: Option<String>,
        /// The attribute at fault and the kind of error, never a value.
        reason: String,
    },
    UuidIndexCorrupt(String),
    UuidNotUnique(String),
    RefintNotUpheld {
        entry_id: u64,
        entry_uuid: Option<Uuid>,
        entry_name: Option<String>,
        attribute: Option<String>,
        missing_target: Option<Uuid>,
    },
    MemberOfInvalid(u64),
    InvalidAttributeType(String),
    DuplicateUniqueAttribute,
    InvalidSpn(u64),
    SqliteIntegrityFailure,
    BackendAllIdsSync,
    BackendIndexSync,
    ChangelogDesynchronised(u64),
    ChangeStateDesynchronised(u64),
    RuvInconsistent(String),
    DeniedName(Uuid),
    KeyProviderUuidMissing {
        key_object: Uuid,
    },
    KeyProviderNoKeys {
        key_object: Uuid,
    },
    KeyProviderNotFound {
        key_object: Uuid,
        provider: Uuid,
    },
}

#[derive(Serialize, Deserialize, Debug, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum OperationError {
    // Logic errors, or "soft" errors. These are to guide the user or user-interface
    // in some way.
    SessionExpired,
    DuplicateKey,
    DuplicateLabel,
    EmptyRequest,
    Backend,
    NoMatchingEntries,
    NoMatchingAttributes,
    UniqueConstraintViolation,
    CorruptedEntry(u64),
    CorruptedIndex(String),
    ConsistencyError(Vec<ConsistencyError>),
    SchemaViolation(SchemaError),
    Plugin(PluginError),
    FilterGeneration,
    FilterParseError,
    FilterUuidResolution,
    InvalidAttributeName(String),
    InvalidAttribute(String),
    InvalidLabel,
    InvalidDbState,
    InvalidCacheState,
    InvalidValueState,
    InvalidEntryId,
    InvalidRequestState,
    InvalidSyncState,
    InvalidState,
    InvalidEntryState,
    InvalidUuid,
    InvalidReplChangeId,
    InvalidAcpState(String),
    InvalidSchemaState(String),
    InvalidAccountState(String),
    // This really oughta be EntryClass but its not in proto...
    // It should at least be &'static str but we
    // Serialize & Deserialize this enum...
    MissingClass(String),
    MissingAttribute(Attribute),
    AttributeUniqueness(Vec<Attribute>),
    MissingEntries,
    ModifyAssertionFailed,
    BackendEngine,
    SqliteError, //(RusqliteError)
    FsError,
    SerdeJsonError,
    SerdeCborError,
    AccessDenied,
    NotAuthenticated,
    NotAuthorised,
    InvalidAuthState(String),
    InvalidSessionState,
    SystemProtectedObject,
    SystemProtectedAttribute,
    PasswordQuality(Vec<PasswordFeedback>),
    CryptographyError,
    ResourceLimit,
    QueueDisconnected,
    Webauthn,
    #[serde(with = "time::serde::timestamp")]
    Wait(time::OffsetDateTime),
    ReplReplayFailure,
    ReplEntryNotChanged,
    ReplInvalidRUVState,
    /// Kubidm: the supplier has missed changes of another server for too long.
    ReplSupplierOutdated,
    /// Kubidm: the supplier no longer has all changes that this server misses. One of the two was
    /// away for too long, and this error doesn't say which.
    ReplChangesMissed,
    ReplDomainLevelUnsatisfiable,
    ReplDomainUuidMismatch,
    ReplServerUuidSplitDataState,
    TransactionAlreadyCommitted,
    CannotStartMFADuringOngoingMFASession,
    /// when you ask for a gid that overlaps a system reserved range
    /// When a name is denied by the system config
    ValueDenyName,
    /// When the DB is potentially over-loaded a timeout can occur starting
    /// your operation.
    DatabaseLockAcquisitionTimeout,
    /// Your change would introduce a reference loop
    ReferenceLoop,
    /// This session is not able to re-authenticate and has static privileges
    SessionMayNotReauth,

    // Specific internal errors.
    AU0001InvalidState,
    AU0002JwsSerialisation,
    AU0003JwsSignature,
    AU0004UserAuthTokenInvalid,
    AU0005DelayedProcessFailure,
    AU0006CredentialMayNotReauthenticate,
    AU0007UserAuthTokenInvalid,
    AU0008ClientAuthInfoPrevalidation,
    AU0009ClientAuthInfoPrevalidation,

    // Kubidm Generic Errors
    KG001TaskTimeout,
    KG002TaskCommFailure,
    KG003CacheClearFailed,
    KG004UnknownFeatureUuid,
    KG005HowDidYouEvenManageThis,
    KG006DatastructureCorruption,

    // Account Signup Errors
    AS0001FeatureDisabled,
    AS0002FeatureDisabled,
    AS0003FeatureDisabled,
    AS0004InvalidState,
    AS0005InvalidState,
    AS0006InvalidState,

    // Kubidm Approval Errors
    AP0001ApprovalQuorumUnreachable,
    AP0002ApprovalRequired,
    AP0003ApprovalNotUsable,
    AP0004ApprovalRequestOutdated,
    /// The approval request that holds the members of the group.
    AP0005GroupMembersHeld(Uuid),

    // Kubidm Access Review Errors
    AR0001AccessReviewNotOpen,
    AR0002AccessReviewOwnMembership,

    // Kubidm Delegation Errors
    DG0001DelegationUnknownTemplate,
    DG0002DelegationHighPrivilegeGroup,
    DG0003DelegationBuiltinGroup,
    DG0004DelegationNotAGroup,
    DG0005DelegationReceiverIsScope,
    DG0006DelegationAlreadyExists,
    DG0007DelegationScopeIsReceiver,
    DG0008DelegationInvalidFilter,
    DG0009DelegationEntryManaged,
    DG0010DelegationDynamicGroup,
    DG0011DelegationNotRevivable,

    // Kubidm Maintenance Errors
    // The node is drained for maintenance and refuses writes.
    MT0001NodeInMaintenance,

    // Credential Update Errors
    CU0001WebauthnAttestationNotTrusted,
    CU0002WebauthnRegistrationError,
    CU0003WebauthnUserNotVerified,

    // The session is inconsistent and can't be committed, but the errors
    // can be resolved.
    CU0004SessionInconsistent,
    // Another session used this intent token, and so it can't be committed.
    CU0005IntentTokenConflict,
    // The intent token was invalidated before we could commit.
    CU0006IntentTokenInvalidated,
    CU0007AccountEmailNotFound,
    CU0008AccountMissingEmail,
    CU0009AccountEmailNotFound,
    CU0010AccountRecoveryDisabled,
    // Kubidm: whoever made the credential reset link could not make it now. The holder of the
    // link is not told more than that it no longer works.
    CU0011IntentTokenRefused,

    // ValueSet errors
    VS0001IncomingReplSshPublicKey,
    VS0002CertificatePublicKeyDigest,
    VS0003CertificateDerDecode,
    VS0004CertificatePublicKeyDigest,
    VS0005CertificatePublicKeyDigest,
    // Value Errors
    VL0001ValueSshPublicKeyString,

    // LDAP Errors
    LD0001AnonymousNotAllowed,

    // DB low level errors.
    DB0001MismatchedRestoreVersion,
    DB0002MismatchedRestoreVersion,
    DB0003FilterResolveCacheBuild,
    DB0004DatabaseTooOld,
    DB0005BackupEntrySemanticInvalid {
        entry_id: u64,
    },

    // SCIM
    SC0001IncomingSshPublicKey,
    SC0002ReferenceSyntaxInvalid,
    SC0003MailSyntaxInvalid,
    SC0004UuidSyntaxInvalid,
    SC0005BoolSyntaxInvalid,
    SC0006Uint32SyntaxInvalid,
    SC0007UrlSyntaxInvalid,
    SC0008SyntaxTypeSyntaxInvalid,
    SC0009IndexTypeSyntaxInvalid,
    SC0010DateTimeSyntaxInvalid,
    SC0011AddressSyntaxInvalid,
    SC0012CertificateSyntaxInvalid,
    SC0013CertificateInvalidDer,
    SC0014CertificateInvalidDigest,
    SC0015CredentialTypeSyntaxInvalid,
    SC0016InameSyntaxInvalid,
    SC0017Iutf8SyntaxInvalid,
    SC0018NsUniqueIdSyntaxInvalid,
    SC0019Oauth2ScopeSyntaxInvalid,
    SC0020Oauth2ScopeMapSyntaxInvalid,
    SC0021Oauth2ScopeMapMissingGroupIdentifier,
    SC0022Oauth2ClaimMapSyntaxInvalid,
    SC0023Oauth2ClaimMapMissingGroupIdentifier,
    SC0024SshPublicKeySyntaxInvalid,
    SC0025UiHintSyntaxInvalid,
    SC0026Utf8SyntaxInvalid,
    SC0027ClassSetInvalid,
    SC0028CreatedUuidsInvalid,
    SC0029PaginationOutOfBounds,
    SC0030Sha256SyntaxInvalid,
    SC0031Int64SyntaxInvalid,
    SC0032Uint64SyntaxInvalid,
    SC0033AssertionContainsDuplicateUuids,
    SC0034UuidSyntaxInvalid,
    SC0035AsymmetricAlgSyntaxInvalid,

    // Migration
    MG0001InvalidReMigrationLevel,
    MG0002RaiseDomainLevelExceedsMaximum,
    MG0003ServerPhaseInvalidForMigration,
    MG0004DomainLevelInDevelopment,
    MG0005GidConstraintsNotMet,
    MG0006SKConstraintsNotMet,
    MG0007Oauth2StrictConstraintsNotMet,
    MG0008SkipUpgradeAttempted,
    MG0009InvalidTargetLevelForBootstrap,
    MG0010DowngradeNotAllowed,
    //
    KP0001KeyProviderNotLoaded,
    KP0002KeyProviderInvalidClass,
    KP0003KeyProviderInvalidType,
    KP0004KeyProviderMissingAttributeName,
    KP0005KeyProviderDuplicate,
    KP0006KeyObjectJwtEs256Generation,
    KP0007KeyProviderDefaultNotAvailable,
    KP0008KeyObjectMissingUuid,
    KP0009KeyObjectPrivateToDer,
    KP0010KeyObjectSignerToVerifier,
    KP0011KeyObjectMissingClass,
    KP0012KeyObjectMissingProvider,
    KP0012KeyProviderNotLoaded,
    KP0013KeyObjectJwsEs256DerInvalid,
    KP0014KeyObjectSignerToVerifier,
    KP0015KeyObjectJwsEs256DerInvalid,
    KP0016KeyObjectJwsEs256DerInvalid,
    KP0017KeyProviderNoSuchKey,
    KP0018KeyProviderNoSuchKey,
    KP0019KeyProviderUnsupportedAlgorithm,
    KP0020KeyObjectNoActiveSigningKeys,
    KP0021KeyObjectJwsEs256Signature,
    KP0022KeyObjectJwsNotAssociated,
    KP0023KeyObjectJwsKeyRevoked,
    KP0024KeyObjectJwsInvalid,
    KP0025KeyProviderNotAvailable,
    KP0026KeyObjectNoSuchKey,
    KP0027KeyObjectPublicToDer,
    KP0028KeyObjectImportJwsEs256DerInvalid,
    KP0029KeyObjectSignerToVerifier,
    KP0030KeyObjectPublicToDer,
    KP0031KeyObjectNotFound,
    KP0032KeyProviderNoSuchKey,
    KP0033KeyProviderNoSuchKey,
    KP0034KeyProviderUnsupportedAlgorithm,
    KP0035KeyObjectJweA128GCMGeneration,
    KP0036KeyObjectPrivateToBytes,
    KP0037KeyObjectImportJweA128GCMInvalid,
    KP0038KeyObjectImportJweA128GCMInvalid,
    KP0039KeyObjectJweNotAssociated,
    KP0040KeyObjectJweInvalid,
    KP0041KeyObjectJweRevoked,
    KP0042KeyObjectNoActiveEncryptionKeys,
    KP0043KeyObjectJweA128GCMEncryption,
    KP0044KeyObjectJwsPublicJwk,

    KP0045KeyObjectImportJwsRs256DerInvalid,
    KP0046KeyObjectSignerToVerifier,
    KP0047KeyObjectPublicToDer,
    KP0048KeyObjectJwtRs256Generation,
    KP0049KeyObjectSignerToVerifier,
    KP0050KeyObjectPrivateToDer,
    KP0051KeyObjectPublicToDer,
    KP0052KeyObjectJwsRs256DerInvalid,
    KP0053KeyObjectSignerToVerifier,
    KP0054KeyObjectJwsRs256DerInvalid,
    KP0055KeyObjectJwsRs256DerInvalid,
    KP0056KeyObjectJwsRs256Signature,
    KP0057KeyObjectJwsNotAssociated,
    KP0058KeyObjectJwsInvalid,
    KP0059KeyObjectJwsKeyRevoked,
    KP0060KeyObjectJwsPublicJwk,
    KP0061KeyObjectNoActiveSigningKeys,
    KP0062KeyProviderNoSuchKey,

    KP0063KeyObjectJwsHs256DerInvalid,
    KP0064KeyObjectSignerToVerifier,
    KP0065KeyObjectJwtHs256Generation,
    KP0066KeyObjectJwsHs256DerInvalid,
    KP0067KeyObjectSignerToVerifier,
    KP0068KeyObjectJwsHs256DerInvalid,
    KP0069KeyObjectNoActiveSigningKeys,
    KP0070KeyObjectJwsHs256Signature,
    KP0071KeyObjectPrivateToDer,

    KP0072KeyObjectHs256Invalid,
    KP0073KeyObjectHs256Invalid,
    KP0074KeyObjectNoActiveSigningKeys,
    KP0075KeyObjectHmacInvalidLength,
    KP0076KeyObjectHkdfOutputLengthInvalid,
    KP0077KeyProviderNoSuchKey,
    KP0078KeyObjectNotFound,
    KP0079KeyObjectNotFound,

    KP0080KeyProviderNoSuchKey,

    KP0081KeyObjectImportJweA256GCMInvalid,
    KP0082KeyObjectImportJweA256GCMInvalid,
    KP0083KeyObjectJweNotAssociated,
    KP0084KeyObjectJweInvalid,
    KP0085KeyObjectJweRevoked,
    KP0086KeyObjectNoActiveEncryptionKeys,
    KP0087KeyObjectJweA256GCMEncryption,
    KP0088KeyProviderNoSuchKey,

    // Plugins
    PL0001GidOverlapsSystemRange,

    // Web UI
    UI0001ChallengeSerialisation,
    UI0002InvalidState,
    UI0003InvalidOauth2Resume,
    UI0004MemberAlreadyExists,
    UI0005PersonAlreadyExists,
    UI0006MissingDisplayName,
    UI0007DuplicateEmail,
    UI0008InvalidUserName,
    UI0009GroupAlreadyExists,
    UI0010MissingGroupName,
    UI0011InvalidGroupName,

    // Unixd Things
    KU001InitWhileSessionActive,
    KU002ContinueWhileSessionInActive,
    KU003PamAuthFailed,
    KU004PamInitFailed,
    KU005ErrorCheckingAccount,
    KU006OnlyRootAllowed,
}

impl PartialEq for OperationError {
    fn eq(&self, other: &Self) -> bool {
        // We do this to avoid InvalidPassword being checked as it's not
        // derive PartialEq. Generally we only use the PartialEq for TESTING
        // anyway.
        std::mem::discriminant(self) == std::mem::discriminant(other)
    }
}

impl Display for OperationError {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        let mut output = format!("{self:?}")
            .split("::")
            .last()
            .unwrap_or("")
            .to_string();

        if let Some(msg) = self.message() {
            output += &format!(" - {msg}");
        };
        f.write_str(&output)
    }
}

impl OperationError {
    /// Return the message associated with the error if there is one.
    pub fn message(&self) -> Option<String> {
        match self {
            Self::SessionExpired => None,
            Self::EmptyRequest => None,
            Self::Backend => None,
            Self::NoMatchingEntries => None,
            Self::NoMatchingAttributes => None,
            Self::UniqueConstraintViolation => Some("A unique constraint was violated resulting in multiple conflicting results.".into()),
            Self::CorruptedEntry(_) => None,
            Self::CorruptedIndex(_) => None,
            Self::ConsistencyError(_) => None,
            Self::SchemaViolation(_) => None,
            Self::Plugin(_) => None,
            Self::FilterGeneration => None,
            Self::FilterParseError => None,
            Self::FilterUuidResolution => None,
            Self::InvalidAttributeName(_) => None,
            Self::InvalidAttribute(_) => None,
            Self::InvalidLabel => Some("The submitted label for this item is invalid.".into()),
            Self::DuplicateLabel => Some("The submitted label for this item is already in use.".into()),
            Self::DuplicateKey => Some("The submitted key already exists.".into()),
            Self::InvalidDbState => None,
            Self::InvalidCacheState => None,
            Self::InvalidValueState => None,
            Self::InvalidEntryId => None,
            Self::InvalidRequestState => None,
            Self::InvalidSyncState => None,
            Self::InvalidState => None,
            Self::InvalidEntryState => None,
            Self::InvalidUuid => None,
            Self::InvalidReplChangeId => None,
            Self::InvalidAcpState(_) => None,
            Self::InvalidSchemaState(_) => None,
            Self::InvalidAccountState(val) => Some(format!("Invalid account state: {val}")),
            Self::MissingClass(val) => Some(format!("Missing class: {val}")),
            Self::MissingAttribute(val) => Some(format!("Missing attribute: {val}")),
            Self::AttributeUniqueness(attrs) => Some(format!("The value of some attributes is not unique. {attrs:?}")),
            Self::MissingEntries => None,
            Self::ModifyAssertionFailed => None,
            Self::BackendEngine => None,
            Self::SqliteError => None,
            Self::FsError => None,
            Self::SerdeJsonError => None,
            Self::SerdeCborError => None,
            Self::AccessDenied => None,
            Self::NotAuthenticated => None,
            Self::NotAuthorised => None,
            Self::InvalidAuthState(_) => None,
            Self::InvalidSessionState => None,
            Self::SystemProtectedObject => None,
            Self::SystemProtectedAttribute => None,
            Self::PasswordQuality(_) => None,
            Self::CryptographyError => None,
            Self::ResourceLimit => None,
            Self::QueueDisconnected => None,
            Self::Webauthn => None,
            Self::Wait(_) => None,
            Self::CannotStartMFADuringOngoingMFASession => Some("Cannot start a new MFA authentication flow when there already is one active.".into()),
            Self::ReplReplayFailure => None,
            Self::ReplEntryNotChanged => None,
            Self::ReplInvalidRUVState => None,
            Self::ReplSupplierOutdated => Some("The replication supplier has missed changes of another server for too long.".into()),
            Self::ReplChangesMissed => Some("The replication supplier no longer has all changes that this server misses.".into()),
            Self::ReplDomainLevelUnsatisfiable => None,
            Self::ReplDomainUuidMismatch => None,
            Self::ReplServerUuidSplitDataState => None,
            Self::TransactionAlreadyCommitted => None,
            Self::ValueDenyName => None,
            Self::DatabaseLockAcquisitionTimeout => Some("Unable to acquire a database lock - the current server may be too busy. Try again later.".into()),
            Self::ReferenceLoop => Some("The change you have made would introduce an invalid reference loop. Unable to proceed.".into()),
            Self::SessionMayNotReauth => Some("The current session is not able to re-authenticate to elevate privileges to read-write.".into()),

            Self::AU0001InvalidState => Some("Invalid authentication session state for request".into()),
            Self::AU0002JwsSerialisation => Some("JWS serialisation failed".into()),
            Self::AU0003JwsSignature => Some("JWS signature failed".into()),
            Self::AU0004UserAuthTokenInvalid => Some("User auth token was unable to be generated".into()),
            Self::AU0005DelayedProcessFailure => Some("Delaying processing failure, unable to proceed".into()),
            Self::AU0006CredentialMayNotReauthenticate => Some("Credential may not reauthenticate".into()),
            Self::AU0007UserAuthTokenInvalid => Some("User auth token was unable to be generated".into()),
            Self::AU0008ClientAuthInfoPrevalidation
            | Self::AU0009ClientAuthInfoPrevalidation
            => Some("Client Authentication Info prevalidation did not occur when expected".into()),

            Self::CU0001WebauthnAttestationNotTrusted => None,
            Self::CU0002WebauthnRegistrationError => None,
            Self::CU0003WebauthnUserNotVerified => Some("User Verification bit not set while registering credential, you may need to configure a PIN on this device.".into()),

            Self::CU0004SessionInconsistent => Some("The session is unable to be committed due to unresolved warnings.".into()),
            Self::CU0005IntentTokenConflict => Some("The intent token used to create this session has been reused in another browser/tab and may not proceed.".into()),
            Self::CU0006IntentTokenInvalidated => Some("The intent token has been invalidated/revoked before the commit could be accepted. Has it been used in another browser or tab?".into()),
            Self::CU0007AccountEmailNotFound |
            Self::CU0009AccountEmailNotFound
            => Some("The target email for a credential update intent token send request is not registered to the account.".into()),
            Self::CU0008AccountMissingEmail => Some("The account has no email addresses and may not have a credential update intent token sent to it.".into()),
            Self::CU0010AccountRecoveryDisabled => Some("The account recovery feature is disabled. See `kubidm system domain set-allow-account-recovery`".into()),
            Self::CU0011IntentTokenRefused => Some("This credential reset link no longer works. Ask for a new one.".into()),

            Self::DB0001MismatchedRestoreVersion => None,
            Self::DB0002MismatchedRestoreVersion => None,
            Self::DB0003FilterResolveCacheBuild => None,
            Self::DB0004DatabaseTooOld => Some("The database is too old to be migrated.".into()),
            Self::DB0005BackupEntrySemanticInvalid { entry_id } => Some(format!("Backup aborted: entry {entry_id} failed semantic validation via Entry::from_dbentry. The database contains a syntactically valid but semantically unloadable entry.")),
            Self::KG001TaskTimeout => Some("Task timed out".into()),
            Self::KG002TaskCommFailure => Some("Inter-Task communication failure".into()),
            Self::KG003CacheClearFailed => Some("Failed to clear cache".into()),
            Self::KG004UnknownFeatureUuid => None,
            Self::KG005HowDidYouEvenManageThis => Some("You have damaged the fabric of space time and managed to perform an impossible action.".into()),
            Self::KG006DatastructureCorruption => None,
            Self::AS0001FeatureDisabled
            | Self::AS0002FeatureDisabled
            | Self::AS0003FeatureDisabled
            | Self::AS0004InvalidState
            | Self::AS0005InvalidState
            | Self::AS0006InvalidState => None,

            Self::KP0001KeyProviderNotLoaded => None,
            Self::KP0002KeyProviderInvalidClass => None,
            Self::KP0003KeyProviderInvalidType => None,
            Self::KP0004KeyProviderMissingAttributeName => None,
            Self::KP0005KeyProviderDuplicate => None,
            Self::KP0006KeyObjectJwtEs256Generation => None,
            Self::KP0007KeyProviderDefaultNotAvailable => None,
            Self::KP0008KeyObjectMissingUuid => None,
            Self::KP0009KeyObjectPrivateToDer => None,
            Self::KP0010KeyObjectSignerToVerifier => None,
            Self::KP0011KeyObjectMissingClass => None,
            Self::KP0012KeyObjectMissingProvider => None,
            Self::KP0012KeyProviderNotLoaded => None,
            Self::KP0013KeyObjectJwsEs256DerInvalid => None,
            Self::KP0014KeyObjectSignerToVerifier => None,
            Self::KP0015KeyObjectJwsEs256DerInvalid => None,
            Self::KP0016KeyObjectJwsEs256DerInvalid => None,
            Self::KP0017KeyProviderNoSuchKey => None,
            Self::KP0018KeyProviderNoSuchKey => None,
            Self::KP0019KeyProviderUnsupportedAlgorithm => None,
            Self::KP0020KeyObjectNoActiveSigningKeys => None,
            Self::KP0021KeyObjectJwsEs256Signature => None,
            Self::KP0022KeyObjectJwsNotAssociated => None,
            Self::KP0023KeyObjectJwsKeyRevoked => None,
            Self::KP0024KeyObjectJwsInvalid => None,
            Self::KP0025KeyProviderNotAvailable => None,
            Self::KP0026KeyObjectNoSuchKey => None,
            Self::KP0027KeyObjectPublicToDer => None,
            Self::KP0028KeyObjectImportJwsEs256DerInvalid => None,
            Self::KP0029KeyObjectSignerToVerifier => None,
            Self::KP0030KeyObjectPublicToDer => None,
            Self::KP0031KeyObjectNotFound => None,
            Self::KP0032KeyProviderNoSuchKey => None,
            Self::KP0033KeyProviderNoSuchKey => None,
            Self::KP0034KeyProviderUnsupportedAlgorithm => None,
            Self::KP0035KeyObjectJweA128GCMGeneration => None,
            Self::KP0036KeyObjectPrivateToBytes => None,
            Self::KP0037KeyObjectImportJweA128GCMInvalid => None,
            Self::KP0038KeyObjectImportJweA128GCMInvalid => None,
            Self::KP0039KeyObjectJweNotAssociated => None,
            Self::KP0040KeyObjectJweInvalid => None,
            Self::KP0041KeyObjectJweRevoked => None,
            Self::KP0042KeyObjectNoActiveEncryptionKeys => None,
            Self::KP0043KeyObjectJweA128GCMEncryption => None,
            Self::KP0044KeyObjectJwsPublicJwk => None,

            Self::KP0045KeyObjectImportJwsRs256DerInvalid => None,
            Self::KP0046KeyObjectSignerToVerifier => None,
            Self::KP0047KeyObjectPublicToDer => None,
            Self::KP0048KeyObjectJwtRs256Generation => None,
            Self::KP0049KeyObjectSignerToVerifier => None,
            Self::KP0050KeyObjectPrivateToDer => None,
            Self::KP0051KeyObjectPublicToDer => None,
            Self::KP0052KeyObjectJwsRs256DerInvalid => None,
            Self::KP0053KeyObjectSignerToVerifier => None,
            Self::KP0054KeyObjectJwsRs256DerInvalid => None,
            Self::KP0055KeyObjectJwsRs256DerInvalid => None,
            Self::KP0056KeyObjectJwsRs256Signature => None,
            Self::KP0057KeyObjectJwsNotAssociated => None,
            Self::KP0058KeyObjectJwsInvalid => None,
            Self::KP0059KeyObjectJwsKeyRevoked => None,
            Self::KP0060KeyObjectJwsPublicJwk => None,
            Self::KP0061KeyObjectNoActiveSigningKeys => None,
            Self::KP0062KeyProviderNoSuchKey => None,
            Self::KP0063KeyObjectJwsHs256DerInvalid => None,
            Self::KP0064KeyObjectSignerToVerifier => None,
            Self::KP0065KeyObjectJwtHs256Generation => None,
            Self::KP0066KeyObjectJwsHs256DerInvalid => None,
            Self::KP0067KeyObjectSignerToVerifier => None,
            Self::KP0068KeyObjectJwsHs256DerInvalid => None,
            Self::KP0069KeyObjectNoActiveSigningKeys => None,
            Self::KP0070KeyObjectJwsHs256Signature => None,
            Self::KP0071KeyObjectPrivateToDer => None,
            Self::KP0072KeyObjectHs256Invalid => None,
            Self::KP0073KeyObjectHs256Invalid => None,
            Self::KP0074KeyObjectNoActiveSigningKeys => None,
            Self::KP0075KeyObjectHmacInvalidLength => None,
            Self::KP0076KeyObjectHkdfOutputLengthInvalid => None,
            Self::KP0077KeyProviderNoSuchKey => None,
            Self::KP0078KeyObjectNotFound => None,
            Self::KP0079KeyObjectNotFound => None,
            Self::KP0080KeyProviderNoSuchKey => None,

            Self::KP0081KeyObjectImportJweA256GCMInvalid => None,
            Self::KP0082KeyObjectImportJweA256GCMInvalid => None,
            Self::KP0083KeyObjectJweNotAssociated => None,
            Self::KP0084KeyObjectJweInvalid => None,
            Self::KP0085KeyObjectJweRevoked => None,
            Self::KP0086KeyObjectNoActiveEncryptionKeys => None,
            Self::KP0087KeyObjectJweA256GCMEncryption => None,
            Self::KP0088KeyProviderNoSuchKey => None,

            Self::KU001InitWhileSessionActive => Some("The session was active when the init function was called.".into()),
            Self::KU002ContinueWhileSessionInActive => Some("Attempted to continue auth session while current session is inactive".into()),
            Self::KU003PamAuthFailed => Some("Failed PAM account authentication step".into()),
            Self::KU004PamInitFailed => Some("Failed to initialise PAM authentication".into()),
            Self::KU005ErrorCheckingAccount => Some("Error checking account".into()),
            Self::KU006OnlyRootAllowed => Some("Only root is allowed to perform this operation".into()),
            Self::AP0001ApprovalQuorumUnreachable => Some("The approval policy can never be satisfied for this request: too few approvers other than the requester".into()),
            Self::AP0002ApprovalRequired => Some("Adding a member to a high privilege group requires approval: create an approval request for group_membership_high_privilege and, once it is approved, execute it".into()),
            Self::AP0003ApprovalNotUsable => Some("The approval request or policy is not in a state that allows this now: the request is not approved or no longer pending, was already used or cancelled, has expired, its policy is disabled or does not cover it, or its target or member changed".into()),
            Self::AP0004ApprovalRequestOutdated => Some("The approval request was filed on a server version that did not record which approvers are independent of it, so it can not be decided or used: file it again".into()),
            Self::AP0005GroupMembersHeld(request) => Some(format!("Nobody new can be added to this group while an approval request to add it, or a group it is in, to a high privilege group is open. The request is {request}. Wait until it is executed or ends, or have whoever filed it or an approval admin cancel it with: kubidm system approval request cancel {request}")),
            Self::AR0001AccessReviewNotOpen => Some("The access review run is not open: its deadline has passed, or it was closed or cancelled".into()),
            Self::AR0002AccessReviewOwnMembership => Some("Nobody decides on their own membership in an access review, on that of a group they are in, or on that of an account they manage or are managed by, and nobody ends a review that decides on them or on who manages their account. Someone else must do it".into()),
            Self::DG0001DelegationUnknownTemplate => Some("Unknown delegation template, expected one of helpdesk, user_admin or group_admin".into()),
            Self::DG0002DelegationHighPrivilegeGroup => Some("A delegation receiver or scope can not be a high privilege group, nor nested in one".into()),
            Self::DG0003DelegationBuiltinGroup => Some("A delegation receiver or scope can not be a built-in group".into()),
            Self::DG0004DelegationNotAGroup => Some("A delegation receiver or scope must be a group".into()),
            Self::DG0005DelegationReceiverIsScope => Some("The receiver group of a delegation can not be its scope group, nor nested in it".into()),
            Self::DG0006DelegationAlreadyExists => Some("This delegation already exists, revoke it first to change it".into()),
            Self::DG0007DelegationScopeIsReceiver => Some("The scope group of a delegation can not be the receiver group of a delegation, nor nested in one".into()),
            Self::DG0008DelegationInvalidFilter => Some("The delegation scope filter is invalid: it may not use self, and every entry it refers to must exist".into()),
            Self::DG0009DelegationEntryManaged => Some("The receiver group or the scope group of a delegation, or a group nested in them, has or would get an entry manager that is not high privilege: entry managers of these groups bypass the delegation scope, remove the entry manager or revoke the delegation first".into()),
            Self::DG0011DelegationNotRevivable => Some("A revoked delegation can not be revived from the recycle bin, grant it again".into()),
            Self::DG0010DelegationDynamicGroup => Some("A delegation receiver or scope can not be a dynamic group, nor have one nested in it".into()),
            Self::MT0001NodeInMaintenance => Some("This server is in maintenance and does not accept changes. Try again later, or use another server.".into()),
            Self::LD0001AnonymousNotAllowed => Some("Anonymous is not allowed to access LDAP with this method.".into()),
            Self::MG0001InvalidReMigrationLevel => None,
            Self::MG0002RaiseDomainLevelExceedsMaximum => None,
            Self::MG0003ServerPhaseInvalidForMigration => None,
            Self::MG0004DomainLevelInDevelopment => None,
            Self::MG0005GidConstraintsNotMet => None,
            Self::MG0006SKConstraintsNotMet => Some("Migration Constraints Not Met - Security Keys should not be present.".into()),
            Self::MG0007Oauth2StrictConstraintsNotMet => Some("Migration Constraints Not Met - All OAuth2 clients must have strict-redirect-uri mode enabled.".into()),
            Self::MG0008SkipUpgradeAttempted => Some("Skip Upgrade Attempted.".into()),
            Self::MG0009InvalidTargetLevelForBootstrap => Some("The request target domain level was not valid for bootstrapping a new server instance".into()),
            Self::MG0010DowngradeNotAllowed => Some("Downgrade Attempted".into()),
            Self::PL0001GidOverlapsSystemRange => None,
            Self::SC0001IncomingSshPublicKey => None,
            Self::SC0002ReferenceSyntaxInvalid => Some("A SCIM Reference Set contained invalid syntax and can not be processed.".into()),
            Self::SC0003MailSyntaxInvalid => Some("A SCIM Mail Address contained invalid syntax".into()),
            Self::SC0004UuidSyntaxInvalid => Some("A SCIM Uuid contained invalid syntax".into()),
            Self::SC0005BoolSyntaxInvalid => Some("A SCIM boolean contained invalid syntax".into()),
            Self::SC0006Uint32SyntaxInvalid => Some("A SCIM Uint32 contained invalid syntax".into()),
            Self::SC0007UrlSyntaxInvalid => Some("A SCIM Url contained invalid syntax".into()),
            Self::SC0008SyntaxTypeSyntaxInvalid => Some("A SCIM SyntaxType contained invalid syntax".into()),
            Self::SC0009IndexTypeSyntaxInvalid => Some("A SCIM IndexType contained invalid syntax".into()),
            Self::SC0010DateTimeSyntaxInvalid => Some("A SCIM DateTime contained invalid syntax".into()),

            Self::SC0011AddressSyntaxInvalid => Some("A SCIM Address contained invalid syntax".into()),
            Self::SC0012CertificateSyntaxInvalid => Some("A SCIM Certificate contained invalid binary data".into()),
            Self::SC0013CertificateInvalidDer => Some("A SCIM Certificate did not contain valid DER".into()),
            Self::SC0014CertificateInvalidDigest => Some("A SCIM Certificate was unable to be digested".into()),
            Self::SC0015CredentialTypeSyntaxInvalid => Some("A SCIM CredentialType contained invalid syntax".into()),
            Self::SC0016InameSyntaxInvalid => Some("A SCIM Iname string contained invalid syntax".into()),
            Self::SC0017Iutf8SyntaxInvalid => Some("A SCIM Iutf8 string contained invalid syntax".into()),
            Self::SC0018NsUniqueIdSyntaxInvalid => Some("A SCIM NsUniqueID contained invalid syntax".into()),
            Self::SC0019Oauth2ScopeSyntaxInvalid => Some("A SCIM Oauth2 Scope contained invalid syntax".into()),
            Self::SC0020Oauth2ScopeMapSyntaxInvalid => Some("A SCIM Oauth2 Scope Map contained invalid syntax".into()),
            Self::SC0021Oauth2ScopeMapMissingGroupIdentifier => Some("A SCIM Oauth2 Scope Map was missing a group name or uuid".into()),
            Self::SC0022Oauth2ClaimMapSyntaxInvalid => Some("A SCIM Oauth2 Claim Map contained invalid syntax".into()),
            Self::SC0023Oauth2ClaimMapMissingGroupIdentifier => Some("A SCIM Claim Map was missing a group name or uuid".into()),
            Self::SC0024SshPublicKeySyntaxInvalid => Some("A SCIM Ssh Public Key contained invalid syntax".into()),
            Self::SC0025UiHintSyntaxInvalid => Some("A SCIM UiHint contained invalid syntax".into()),
            Self::SC0026Utf8SyntaxInvalid => Some("A SCIM Utf8 String Scope Map contained invalid syntax".into()),
            Self::SC0027ClassSetInvalid => Some("The internal set of class templates used in this create operation was invalid. THIS IS A BUG.".into()),
            Self::SC0028CreatedUuidsInvalid => Some("The internal create query did not return the set of created UUIDs. THIS IS A BUG".into()),
            Self::SC0029PaginationOutOfBounds => Some("The requested range for pagination was out of bounds of the result set".into()),
            Self::SC0030Sha256SyntaxInvalid => Some("A SCIM SHA256 hex string was invalid.".into()),
            Self::SC0031Int64SyntaxInvalid => Some("A SCIM Int64 contained invalid syntax".into()),
            Self::SC0032Uint64SyntaxInvalid => Some("A SCIM Uint64 contained invalid syntax".into()),
            Self::SC0033AssertionContainsDuplicateUuids => Some("SCIM assertion contains duplicate entry ids, unable to proceed.".into()),
            Self::SC0034UuidSyntaxInvalid => Some("A SCIM Uuid contained invalid syntax".into()),
            Self::SC0035AsymmetricAlgSyntaxInvalid => Some("A SCIM Asymmetric Algorithm Identifier contained invalid syntax.".into()),
            Self::UI0001ChallengeSerialisation => Some("The WebAuthn challenge was unable to be serialised.".into()),
            Self::UI0002InvalidState => Some("The credential update process returned an invalid state transition.".into()),
            Self::UI0003InvalidOauth2Resume => Some("The server attempted to resume OAuth2, but no OAuth2 session is in progress.".into()),
            Self::UI0004MemberAlreadyExists => Some("The target is already a member.".into()),
            Self::UI0005PersonAlreadyExists => Some("A person with this username already exists.".into()),
            Self::UI0006MissingDisplayName => Some("A display name is required for every user.".into()),
            Self::UI0007DuplicateEmail => Some("Another user with the same email address already exists.".into()),
            Self::UI0008InvalidUserName => Some("Invalid username.".into()),
            Self::UI0009GroupAlreadyExists => Some("A group with this name already exists.".into()),
            Self::UI0010MissingGroupName => Some("A name is required for every group.".into()),
            Self::UI0011InvalidGroupName => Some("Invalid group name.".into()),
            Self::VL0001ValueSshPublicKeyString => None,
            Self::VS0001IncomingReplSshPublicKey => None,
            Self::VS0002CertificatePublicKeyDigest |
            Self::VS0003CertificateDerDecode => Some("Decoding the stored certificate from DER failed.".into()),
            Self::VS0004CertificatePublicKeyDigest |
            Self::VS0005CertificatePublicKeyDigest => Some("The certificates public key is unable to be digested.".into()),

        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attribute::Attribute;

    #[test]
    fn test_operationerror_as_nice_string() {
        assert_eq!(
            OperationError::CU0001WebauthnAttestationNotTrusted.to_string(),
            "CU0001WebauthnAttestationNotTrusted".to_string()
        );
        assert_eq!(
            OperationError::CU0003WebauthnUserNotVerified.to_string(),
            "CU0003WebauthnUserNotVerified - User Verification bit not set while registering credential, you may need to configure a PIN on this device.".to_string()
        );
        assert_eq!(
            OperationError::SessionExpired.to_string(),
            "SessionExpired".to_string()
        );
        assert_eq!(
            OperationError::CorruptedEntry(12345).to_string(),
            "CorruptedEntry(12345)".to_string()
        );
    }

    #[test]
    fn test_operationerror_display_key_variants() {
        assert_eq!(
            OperationError::InvalidState.to_string(),
            "InvalidState".to_string()
        );
        assert_eq!(OperationError::Backend.to_string(), "Backend".to_string());
        assert_eq!(
            OperationError::AccessDenied.to_string(),
            "AccessDenied".to_string()
        );
        assert_eq!(
            OperationError::NotAuthenticated.to_string(),
            "NotAuthenticated".to_string()
        );
        assert_eq!(
            OperationError::NotAuthorised.to_string(),
            "NotAuthorised".to_string()
        );
        assert_eq!(
            OperationError::NoMatchingEntries.to_string(),
            "NoMatchingEntries".to_string()
        );
        assert_eq!(
            OperationError::ResourceLimit.to_string(),
            "ResourceLimit".to_string()
        );
        assert_eq!(
            OperationError::CryptographyError.to_string(),
            "CryptographyError".to_string()
        );
        assert_eq!(OperationError::Webauthn.to_string(), "Webauthn".to_string());
        assert_eq!(
            OperationError::QueueDisconnected.to_string(),
            "QueueDisconnected".to_string()
        );
        assert_eq!(
            OperationError::FilterGeneration.to_string(),
            "FilterGeneration".to_string()
        );
        assert_eq!(
            OperationError::FilterParseError.to_string(),
            "FilterParseError".to_string()
        );
    }

    #[test]
    fn test_operationerror_display_with_message() {
        assert_eq!(
            OperationError::InvalidAccountState("locked".to_string()).to_string(),
            "InvalidAccountState(\"locked\") - Invalid account state: locked".to_string()
        );
        assert_eq!(
            OperationError::MissingClass("account".to_string()).to_string(),
            "MissingClass(\"account\") - Missing class: account".to_string()
        );
        assert!(OperationError::InvalidLabel.to_string().contains("invalid"));
        assert!(OperationError::DuplicateLabel
            .to_string()
            .contains("already in use"));
        assert!(OperationError::DuplicateKey
            .to_string()
            .contains("already exists"));
        assert!(OperationError::DatabaseLockAcquisitionTimeout
            .to_string()
            .contains("database lock"));
        assert!(OperationError::ReferenceLoop
            .to_string()
            .contains("reference loop"));
    }

    #[test]
    fn test_operationerror_display_with_payload() {
        assert_eq!(
            OperationError::CorruptedIndex("idx".to_string()).to_string(),
            "CorruptedIndex(\"idx\")".to_string()
        );
        assert_eq!(
            OperationError::InvalidAttributeName("bad".to_string()).to_string(),
            "InvalidAttributeName(\"bad\")".to_string()
        );
        assert_eq!(
            OperationError::InvalidAttribute("bad".to_string()).to_string(),
            "InvalidAttribute(\"bad\")".to_string()
        );
        assert_eq!(
            OperationError::InvalidAcpState("test".to_string()).to_string(),
            "InvalidAcpState(\"test\")".to_string()
        );
        assert_eq!(
            OperationError::InvalidSchemaState("test".to_string()).to_string(),
            "InvalidSchemaState(\"test\")".to_string()
        );
    }

    #[test]
    fn test_schemaerror_debug_variants() {
        assert!(format!("{:?}", SchemaError::NotImplemented).contains("NotImplemented"));
        assert!(format!("{:?}", SchemaError::NoClassFound).contains("NoClassFound"));
        assert!(format!("{:?}", SchemaError::InvalidClass(vec!["foo".into()])).contains("foo"));
        assert!(format!(
            "{:?}",
            SchemaError::MissingMustAttribute(vec![Attribute::Account])
        )
        .contains("Account"));
        assert!(format!("{:?}", SchemaError::InvalidAttribute("bar".into())).contains("bar"));
        assert!(format!("{:?}", SchemaError::InvalidAttributeSyntax("baz".into())).contains("baz"));
        assert!(format!("{:?}", SchemaError::AttributeNotValidForClass("x".into())).contains("x"));
        assert!(format!(
            "{:?}",
            SchemaError::SupplementsNotSatisfied(vec!["a".into()])
        )
        .contains("a"));
        assert!(format!("{:?}", SchemaError::ExcludesNotSatisfied(vec!["b".into()])).contains("b"));
        assert!(format!("{:?}", SchemaError::EmptyFilter).contains("EmptyFilter"));
        assert!(format!("{:?}", SchemaError::Corrupted).contains("Corrupted"));
        assert!(format!("{:?}", SchemaError::PhantomAttribute("p".into())).contains("p"));
    }

    #[test]
    fn test_schemaerror_serde_roundtrip() {
        let original = SchemaError::MissingMustAttribute(vec![Attribute::Account, Attribute::Name]);
        let json = serde_json::to_string(&original).unwrap();
        let recovered: SchemaError = serde_json::from_str(&json).unwrap();
        assert_eq!(original, recovered);

        let original = SchemaError::InvalidClass(vec!["foo".into(), "bar".into()]);
        let json = serde_json::to_string(&original).unwrap();
        let recovered: SchemaError = serde_json::from_str(&json).unwrap();
        assert_eq!(original, recovered);

        let original = SchemaError::NotImplemented;
        let json = serde_json::to_string(&original).unwrap();
        let recovered: SchemaError = serde_json::from_str(&json).unwrap();
        assert_eq!(original, recovered);

        let original = SchemaError::Corrupted;
        let json = serde_json::to_string(&original).unwrap();
        let recovered: SchemaError = serde_json::from_str(&json).unwrap();
        assert_eq!(original, recovered);
    }

    #[test]
    fn test_pluginerror_debug_variants() {
        assert!(format!("{:?}", PluginError::Base("err".into())).contains("err"));
        assert!(format!("{:?}", PluginError::ReferentialIntegrity("ref".into())).contains("ref"));
        assert!(format!("{:?}", PluginError::CredImport("cred".into())).contains("cred"));
        assert!(format!("{:?}", PluginError::Oauth2Secrets).contains("Oauth2Secrets"));
    }

    #[test]
    fn test_pluginerror_serde_roundtrip() {
        let original = PluginError::Base("some error".into());
        let json = serde_json::to_string(&original).unwrap();
        let recovered: PluginError = serde_json::from_str(&json).unwrap();
        assert_eq!(original, recovered);

        let original = PluginError::Oauth2Secrets;
        let json = serde_json::to_string(&original).unwrap();
        let recovered: PluginError = serde_json::from_str(&json).unwrap();
        assert_eq!(original, recovered);
    }

    #[test]
    fn test_consistencyerror_debug_variants() {
        assert!(format!("{:?}", ConsistencyError::Unknown).contains("Unknown"));
        assert!(format!(
            "{:?}",
            ConsistencyError::SchemaClassMissingAttribute("class".into(), "attr".into())
        )
        .contains("class"));
        assert!(
            format!("{:?}", ConsistencyError::SchemaUuidNotUnique(Uuid::nil()))
                .contains("00000000")
        );
        assert!(format!("{:?}", ConsistencyError::QueryServerSearchFailure)
            .contains("QueryServerSearchFailure"));
        assert!(format!("{:?}", ConsistencyError::EntryUuidCorrupt(42)).contains("42"));
        assert!(format!("{:?}", ConsistencyError::UuidIndexCorrupt("idx".into())).contains("idx"));
        assert!(format!(
            "{:?}",
            ConsistencyError::RefintNotUpheld {
                entry_id: 99,
                entry_uuid: None,
                entry_name: None,
                attribute: None,
                missing_target: None,
            }
        )
        .contains("99"));
        assert!(format!("{:?}", ConsistencyError::MemberOfInvalid(7)).contains("7"));
        assert!(
            format!("{:?}", ConsistencyError::InvalidAttributeType("ty".into())).contains("ty")
        );
        assert!(format!("{:?}", ConsistencyError::DuplicateUniqueAttribute)
            .contains("DuplicateUniqueAttribute"));
        assert!(format!("{:?}", ConsistencyError::InvalidSpn(3)).contains("3"));
        assert!(format!("{:?}", ConsistencyError::SqliteIntegrityFailure)
            .contains("SqliteIntegrityFailure"));
        assert!(format!("{:?}", ConsistencyError::BackendAllIdsSync).contains("BackendAllIdsSync"));
        assert!(format!("{:?}", ConsistencyError::BackendIndexSync).contains("BackendIndexSync"));
        assert!(format!("{:?}", ConsistencyError::RuvInconsistent("ruv".into())).contains("ruv"));
    }

    #[test]
    fn test_consistencyerror_serde_roundtrip() {
        let original = ConsistencyError::Unknown;
        let json = serde_json::to_string(&original).unwrap();
        let recovered: ConsistencyError = serde_json::from_str(&json).unwrap();
        assert_eq!(original, recovered);

        let original = ConsistencyError::EntryUuidCorrupt(12345);
        let json = serde_json::to_string(&original).unwrap();
        let recovered: ConsistencyError = serde_json::from_str(&json).unwrap();
        assert_eq!(original, recovered);

        let uuid = Uuid::new_v4();
        let original = ConsistencyError::SchemaUuidNotUnique(uuid);
        let json = serde_json::to_string(&original).unwrap();
        let recovered: ConsistencyError = serde_json::from_str(&json).unwrap();
        assert_eq!(original, recovered);

        let original = ConsistencyError::KeyProviderUuidMissing { key_object: uuid };
        let json = serde_json::to_string(&original).unwrap();
        let recovered: ConsistencyError = serde_json::from_str(&json).unwrap();
        assert_eq!(original, recovered);

        let original = ConsistencyError::KeyProviderNotFound {
            key_object: uuid,
            provider: Uuid::new_v4(),
        };
        let json = serde_json::to_string(&original).unwrap();
        let recovered: ConsistencyError = serde_json::from_str(&json).unwrap();
        assert_eq!(original, recovered);
    }

    #[test]
    fn test_operationerror_serde_roundtrip() {
        let original = OperationError::SessionExpired;
        let json = serde_json::to_string(&original).unwrap();
        let recovered: OperationError = serde_json::from_str(&json).unwrap();
        assert_eq!(original, recovered);

        let original = OperationError::AccessDenied;
        let json = serde_json::to_string(&original).unwrap();
        let recovered: OperationError = serde_json::from_str(&json).unwrap();
        assert_eq!(original, recovered);

        let original = OperationError::CorruptedEntry(42);
        let json = serde_json::to_string(&original).unwrap();
        let recovered: OperationError = serde_json::from_str(&json).unwrap();
        assert_eq!(original, recovered);

        let original = OperationError::SchemaViolation(SchemaError::NotImplemented);
        let json = serde_json::to_string(&original).unwrap();
        let recovered: OperationError = serde_json::from_str(&json).unwrap();
        assert_eq!(original, recovered);

        let original = OperationError::Plugin(PluginError::Oauth2Secrets);
        let json = serde_json::to_string(&original).unwrap();
        let recovered: OperationError = serde_json::from_str(&json).unwrap();
        assert_eq!(original, recovered);

        let original = OperationError::ConsistencyError(vec![ConsistencyError::Unknown]);
        let json = serde_json::to_string(&original).unwrap();
        let recovered: OperationError = serde_json::from_str(&json).unwrap();
        assert_eq!(original, recovered);

        let original = OperationError::InvalidAttributeName("test".into());
        let json = serde_json::to_string(&original).unwrap();
        let recovered: OperationError = serde_json::from_str(&json).unwrap();
        assert_eq!(original, recovered);

        let original = OperationError::MissingAttribute(Attribute::Account);
        let json = serde_json::to_string(&original).unwrap();
        let recovered: OperationError = serde_json::from_str(&json).unwrap();
        assert_eq!(original, recovered);

        let original = OperationError::ResourceLimit;
        let json = serde_json::to_string(&original).unwrap();
        let recovered: OperationError = serde_json::from_str(&json).unwrap();
        assert_eq!(original, recovered);
    }

    #[test]
    fn test_operationerror_partialeq_same_variant() {
        assert_eq!(
            OperationError::SessionExpired,
            OperationError::SessionExpired
        );
        assert_eq!(OperationError::AccessDenied, OperationError::AccessDenied);
        assert_eq!(OperationError::InvalidState, OperationError::InvalidState);
        assert_eq!(
            OperationError::CorruptedEntry(1),
            OperationError::CorruptedEntry(2)
        );
        assert_eq!(
            OperationError::CorruptedIndex("a".into()),
            OperationError::CorruptedIndex("b".into())
        );
        assert_eq!(
            OperationError::SchemaViolation(SchemaError::NotImplemented),
            OperationError::SchemaViolation(SchemaError::Corrupted)
        );
    }

    #[test]
    fn test_operationerror_partialeq_different_variant() {
        assert_ne!(OperationError::SessionExpired, OperationError::AccessDenied);
        assert_ne!(OperationError::Backend, OperationError::InvalidState);
        assert_ne!(
            OperationError::NotAuthenticated,
            OperationError::NotAuthorised
        );
        assert_ne!(
            OperationError::ResourceLimit,
            OperationError::CryptographyError
        );
        assert_ne!(OperationError::Webauthn, OperationError::QueueDisconnected);
        assert_ne!(
            OperationError::FilterGeneration,
            OperationError::FilterParseError
        );
    }
}
