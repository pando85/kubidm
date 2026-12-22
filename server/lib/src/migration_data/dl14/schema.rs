//! Schema Entries
use crate::prelude::*;

pub static SCHEMA_ATTR_DISPLAYNAME_DL7: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_DISPLAYNAME,
        name: Attribute::DisplayName,
        description: "The publicly visible display name of this person".to_string(),
        indexed: true,
        sync_allowed: true,
        syntax: SyntaxType::Utf8String,
        ..Default::default()
    });

pub static SCHEMA_ATTR_MAIL_DL7: LazyLock<SchemaAttribute> = LazyLock::new(|| SchemaAttribute {
    uuid: UUID_SCHEMA_ATTR_MAIL,
    name: Attribute::Mail,
    description: "Mail addresses of the object".to_string(),
    indexed: true,
    unique: true,
    multivalue: true,
    sync_allowed: true,
    syntax: SyntaxType::EmailAddress,
    ..Default::default()
});

pub static SCHEMA_ATTR_SSH_PUBLICKEY: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_SSH_PUBLICKEY,
        name: Attribute::SshPublicKey,
        description: "SSH public keys of the object".to_string(),

        multivalue: true,
        sync_allowed: true,
        syntax: SyntaxType::SshKey,
        ..Default::default()
    });

pub static SCHEMA_ATTR_PRIMARY_CREDENTIAL: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_PRIMARY_CREDENTIAL,
        name: Attribute::PrimaryCredential,
        description: "Primary credential material of the account for authentication interactively"
            .to_string(),
        indexed: true,
        sync_allowed: true,
        syntax: SyntaxType::Credential,
        ..Default::default()
    });

pub static SCHEMA_ATTR_LEGALNAME_DL7: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_LEGALNAME,
        name: Attribute::LegalName,
        description: "The private and sensitive legal name of this person".to_string(),
        indexed: true,
        sync_allowed: true,
        syntax: SyntaxType::Utf8String,
        ..Default::default()
    });

pub static SCHEMA_ATTR_NAME_HISTORY: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_NAME_HISTORY,
        name: Attribute::NameHistory,
        description: "The history of names that a person has had".to_string(),
        indexed: true,
        multivalue: true,
        sync_allowed: true,
        syntax: SyntaxType::AuditLogString,
        ..Default::default()
    });

pub static SCHEMA_ATTR_RADIUS_SECRET: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_RADIUS_SECRET,
        name: Attribute::RadiusSecret,
        description: "The accounts generated radius secret for device network authentication"
            .to_string(),
        sync_allowed: true,
        syntax: SyntaxType::SecretUtf8String,
        ..Default::default()
    });

pub static SCHEMA_ATTR_DOMAIN_NAME: LazyLock<SchemaAttribute> = LazyLock::new(|| SchemaAttribute {
    uuid: UUID_SCHEMA_ATTR_DOMAIN_NAME,
    name: Attribute::DomainName,
    description: "The domain's DNS name for webauthn and SPN generation purposes".to_string(),
    indexed: true,
    unique: true,
    syntax: SyntaxType::Utf8StringIname,
    ..Default::default()
});

pub static SCHEMA_ATTR_LDAP_ALLOW_UNIX_PW_BIND: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_LDAP_ALLOW_UNIX_PW_BIND,
        name: Attribute::LdapAllowUnixPwBind,
        description: "Configuration to enable binds to LDAP objects using their UNIX password"
            .to_string(),
        unique: false,
        syntax: SyntaxType::Boolean,
        ..Default::default()
    });

pub static SCHEMA_ATTR_DOMAIN_LDAP_BASEDN: LazyLock<SchemaAttribute> = LazyLock::new(|| {
    SchemaAttribute {
    uuid: UUID_SCHEMA_ATTR_DOMAIN_LDAP_BASEDN,
    name: Attribute::DomainLdapBasedn,
    description:
        "The domain's optional ldap basedn. If unset defaults to domain components of domain name"
            .to_string(),
    unique: true,
    syntax: SyntaxType::Utf8StringInsensitive,
    ..Default::default()
}
});

pub static SCHEMA_ATTR_LDAP_MAXIMUM_QUERYABLE_ATTRIBUTES: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_LDAP_MAXIMUM_QUERYABLE_ATTRIBUTES,
        name: Attribute::LdapMaxQueryableAttrs,
        description: "The maximum number of LDAP attributes that can be queried in one operation"
            .to_string(),
        multivalue: false,
        sync_allowed: true,
        syntax: SyntaxType::Uint32,
        ..Default::default()
    });

pub static SCHEMA_ATTR_DOMAIN_DISPLAY_NAME: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_DOMAIN_DISPLAY_NAME,
        name: Attribute::DomainDisplayName,
        description: "The user-facing display name of the Kubidm domain".to_string(),
        indexed: true,
        syntax: SyntaxType::Utf8String,
        ..Default::default()
    });

pub static SCHEMA_ATTR_DOMAIN_UUID: LazyLock<SchemaAttribute> = LazyLock::new(|| SchemaAttribute {
    uuid: UUID_SCHEMA_ATTR_DOMAIN_UUID,
    name: Attribute::DomainUuid,
    description: "The domain's uuid, used in CSN and trust relationships".to_string(),
    indexed: true,
    unique: true,
    syntax: SyntaxType::Uuid,
    ..Default::default()
});

pub static SCHEMA_ATTR_DOMAIN_SSID: LazyLock<SchemaAttribute> = LazyLock::new(|| SchemaAttribute {
    uuid: UUID_SCHEMA_ATTR_DOMAIN_SSID,
    name: Attribute::DomainSsid,
    description: "The domains site-wide SSID for device autoconfiguration of wireless".to_string(),
    indexed: true,
    unique: true,
    syntax: SyntaxType::Utf8String,
    ..Default::default()
});

pub static SCHEMA_ATTR_DENIED_NAME_DL10: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_DENIED_NAME,
        name: Attribute::DeniedName,
        description: "Iname values that are not allowed to be used in 'name'.".to_string(),
        syntax: SyntaxType::Utf8StringIname,
        multivalue: true,
        ..Default::default()
    });

pub static SCHEMA_ATTR_DOMAIN_TOKEN_KEY: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_DOMAIN_TOKEN_KEY,
        name: Attribute::DomainTokenKey,
        description: "The domain token encryption private key (NOT USED)".to_string(),
        syntax: SyntaxType::SecretUtf8String,
        ..Default::default()
    });

pub static SCHEMA_ATTR_FERNET_PRIVATE_KEY_STR: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_FERNET_PRIVATE_KEY_STR,
        name: Attribute::FernetPrivateKeyStr,
        description: "The token encryption private key".to_string(),

        syntax: SyntaxType::SecretUtf8String,
        ..Default::default()
    });

pub static SCHEMA_ATTR_GIDNUMBER: LazyLock<SchemaAttribute> = LazyLock::new(|| {
    SchemaAttribute {
    uuid: UUID_SCHEMA_ATTR_GIDNUMBER,
    name: Attribute::GidNumber,
    description: "The groupid (uid) number of a group or account.to_string(). This is the same value as the UID number on posix accounts for security reasons".to_string(),
    indexed: true,
    unique: true,
    sync_allowed: true,
    syntax: SyntaxType::Uint32,
    ..Default::default()
}
});

pub static SCHEMA_ATTR_BADLIST_PASSWORD: LazyLock<SchemaAttribute> = LazyLock::new(|| {
    SchemaAttribute {
    uuid: UUID_SCHEMA_ATTR_BADLIST_PASSWORD,
    name: Attribute::BadlistPassword,
    description: "A password that is badlisted meaning that it can not be set as a valid password by any user account".to_string(),
    multivalue: true,
    syntax: SyntaxType::Utf8StringInsensitiveN,
    ..Default::default()
}
});

pub static SCHEMA_ATTR_AUTH_SESSION_EXPIRY: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_AUTH_SESSION_EXPIRY,
        name: Attribute::AuthSessionExpiry,
        description: "An expiration time for an authentication session".to_string(),
        syntax: SyntaxType::Uint32,
        ..Default::default()
    });

pub static SCHEMA_ATTR_AUTH_PRIVILEGE_EXPIRY: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_AUTH_PRIVILEGE_EXPIRY,
        name: Attribute::PrivilegeExpiry,
        description: "An expiration time for a privileged authentication session".to_string(),
        syntax: SyntaxType::Uint32,
        ..Default::default()
    });

pub static SCHEMA_ATTR_AUTH_PASSWORD_MINIMUM_LENGTH: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_AUTH_PASSWORD_MINIMUM_LENGTH,
        name: Attribute::AuthPasswordMinimumLength,
        description: "Minimum length of passwords".to_string(),
        syntax: SyntaxType::Uint32,
        ..Default::default()
    });

pub static SCHEMA_ATTR_LOGINSHELL: LazyLock<SchemaAttribute> = LazyLock::new(|| SchemaAttribute {
    uuid: UUID_SCHEMA_ATTR_LOGINSHELL,
    name: Attribute::LoginShell,
    description: "A POSIX user's UNIX login shell".to_string(),
    sync_allowed: true,
    syntax: SyntaxType::Utf8StringInsensitive,
    ..Default::default()
});

pub static SCHEMA_ATTR_UNIX_PASSWORD: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_UNIX_PASSWORD,
        name: Attribute::UnixPassword,
        description: "A POSIX user's UNIX login password".to_string(),
        indexed: true,
        syntax: SyntaxType::Credential,
        ..Default::default()
    });

pub static SCHEMA_ATTR_PASSWORD_CHANGED_TIME: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_PASSWORD_CHANGED_TIME,
        name: Attribute::PasswordChangedTime,
        description: "The time when the password was last changed.".to_string(),
        syntax: SyntaxType::DateTime,
        ..Default::default()
    });

pub static SCHEMA_ATTR_NSUNIQUEID: LazyLock<SchemaAttribute> = LazyLock::new(|| SchemaAttribute {
    uuid: UUID_SCHEMA_ATTR_NSUNIQUEID,
    name: Attribute::NsUniqueId,
    description: "A unique id compatibility for 389-ds/dsee".to_string(),
    indexed: true,
    unique: true,
    sync_allowed: true,
    syntax: SyntaxType::NsUniqueId,
    ..Default::default()
});

pub static SCHEMA_ATTR_ACCOUNT_EXPIRE: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_ACCOUNT_EXPIRE,
        name: Attribute::AccountExpire,
        description: "The datetime after which this account no longer may authenticate".to_string(),
        sync_allowed: true,
        syntax: SyntaxType::DateTime,
        ..Default::default()
    });

pub static SCHEMA_ATTR_ACCOUNT_VALID_FROM: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_ACCOUNT_VALID_FROM,
        name: Attribute::AccountValidFrom,
        description: "The datetime after which this account may commence authenticating"
            .to_string(),
        sync_allowed: true,
        syntax: SyntaxType::DateTime,
        ..Default::default()
    });

pub static SCHEMA_ATTR_ACCOUNT_SOFTLOCK_EXPIRE: LazyLock<SchemaAttribute> = LazyLock::new(|| {
    SchemaAttribute {
    uuid: UUID_SCHEMA_ATTR_ACCOUNT_SOFTLOCK_EXPIRE,
    name: Attribute::AccountSoftlockExpire,
    description: "The datetime after which softlocks no longer are valid - allows them to be reset from 'now'".to_string(),
    sync_allowed: true,
    syntax: SyntaxType::DateTime,
    ..Default::default()
}
});

pub static SCHEMA_ATTR_WEBAUTHN_ATTESTATION_CA_LIST: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_WEBAUTHN_ATTESTATION_CA_LIST,
        name: Attribute::WebauthnAttestationCaList,
        description: "A set of CA's that limit devices that can be used with webauthn".to_string(),
        syntax: SyntaxType::WebauthnAttestationCaList,
        multivalue: true,
        ..Default::default()
    });

pub static SCHEMA_ATTR_OAUTH2_RS_NAME: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_OAUTH2_RS_NAME,
        name: Attribute::OAuth2RsName,
        description: "The unique name of an external Oauth2 resource".to_string(),
        indexed: true,
        unique: true,
        syntax: SyntaxType::Utf8StringIname,
        ..Default::default()
    });

pub static SCHEMA_ATTR_OAUTH2_RS_ORIGIN_DL7: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_OAUTH2_RS_ORIGIN,
        name: Attribute::OAuth2RsOrigin,
        description: "The origin domain of an OAuth2 client".to_string(),
        syntax: SyntaxType::Url,
        multivalue: true,
        ..Default::default()
    });

pub static SCHEMA_ATTR_OAUTH2_RS_ORIGIN_LANDING: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_OAUTH2_RS_ORIGIN_LANDING,
        name: Attribute::OAuth2RsOriginLanding,
        description: "The landing page of an RS, that will automatically trigger the auth process"
            .to_string(),
        syntax: SyntaxType::Url,
        ..Default::default()
    });

// Introduced in DomainLevel4
pub static SCHEMA_ATTR_OAUTH2_ALLOW_LOCALHOST_REDIRECT_DL4: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_OAUTH2_ALLOW_LOCALHOST_REDIRECT,
        name: Attribute::OAuth2AllowLocalhostRedirect,
        description: "Allow public clients associated to this RS to redirect to localhost"
            .to_string(),
        syntax: SyntaxType::Boolean,
        ..Default::default()
    });

pub static SCHEMA_ATTR_OAUTH2_RS_CLAIM_MAP_DL4: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_OAUTH2_RS_CLAIM_MAP,
        name: Attribute::OAuth2RsClaimMap,
        description: "A set of custom claims mapped to group memberships of accounts".to_string(),
        indexed: true,
        multivalue: true,
        // CHANGE ME
        syntax: SyntaxType::OauthClaimMap,
        ..Default::default()
    });

pub static SCHEMA_ATTR_OAUTH2_RS_SCOPE_MAP: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_OAUTH2_RS_SCOPE_MAP,
        name: Attribute::OAuth2RsScopeMap,
        description:
            "A reference to a group mapped to scopes for the associated oauth2 resource server"
                .to_string(),
        indexed: true,
        multivalue: true,
        syntax: SyntaxType::OauthScopeMap,
        ..Default::default()
    });

pub static SCHEMA_ATTR_OAUTH2_RS_SUP_SCOPE_MAP: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_OAUTH2_RS_SUP_SCOPE_MAP,
        name: Attribute::OAuth2RsSupScopeMap,
        description:
            "A reference to a group mapped to scopes for the associated oauth2 resource server"
                .to_string(),
        indexed: true,
        multivalue: true,
        syntax: SyntaxType::OauthScopeMap,
        ..Default::default()
    });

pub static SCHEMA_ATTR_OAUTH2_RS_BASIC_SECRET: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_OAUTH2_RS_BASIC_SECRET,
        name: Attribute::OAuth2RsBasicSecret,
        description:
            "When using oauth2 basic authentication, the secret string of the resource server"
                .to_string(),
        syntax: SyntaxType::SecretUtf8String,
        ..Default::default()
    });

pub static SCHEMA_ATTR_OAUTH2_RS_TOKEN_KEY: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_OAUTH2_RS_TOKEN_KEY,
        name: Attribute::OAuth2RsTokenKey,
        description: "An oauth2 resource servers unique token signing key".to_string(),
        syntax: SyntaxType::SecretUtf8String,
        ..Default::default()
    });

pub static SCHEMA_ATTR_OAUTH2_RS_IMPLICIT_SCOPES: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_OAUTH2_RS_IMPLICIT_SCOPES,
        name: Attribute::OAuth2RsImplicitScopes,
        description: "An oauth2 resource servers scopes that are implicitly granted to all users"
            .to_string(),
        multivalue: true,
        syntax: SyntaxType::OauthScope,
        ..Default::default()
    });

pub static SCHEMA_ATTR_OAUTH2_CONSENT_SCOPE_MAP: LazyLock<SchemaAttribute> = LazyLock::new(|| {
    SchemaAttribute {
    uuid: UUID_SCHEMA_ATTR_OAUTH2_CONSENT_SCOPE_MAP,
    name: Attribute::OAuth2ConsentScopeMap,
    description: "A set of scopes mapped from a relying server to a user, where the user has previously consented to the following. If changed or deleted, consent will be re-sought".to_string(),
    indexed: true,
    multivalue: true,
    syntax: SyntaxType::OauthScopeMap,
    ..Default::default()
}
});

pub static SCHEMA_ATTR_OAUTH2_STRICT_REDIRECT_URI_DL7: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_OAUTH2_STRICT_REDIRECT_URI,
        name: Attribute::OAuth2StrictRedirectUri,
        description: "Represents if strict redirect uri enforcement is enabled.".to_string(),
        syntax: SyntaxType::Boolean,
        ..Default::default()
    });

pub static SCHEMA_ATTR_ES256_PRIVATE_KEY_DER: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_ES256_PRIVATE_KEY_DER,
        name: Attribute::Es256PrivateKeyDer,
        description: "An es256 private key".to_string(),
        syntax: SyntaxType::PrivateBinary,
        ..Default::default()
    });

pub static SCHEMA_ATTR_RS256_PRIVATE_KEY_DER: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_RS256_PRIVATE_KEY_DER,
        name: Attribute::Rs256PrivateKeyDer,
        description: "An rs256 private key".to_string(),
        syntax: SyntaxType::PrivateBinary,
        ..Default::default()
    });

pub static SCHEMA_ATTR_JWS_ES256_PRIVATE_KEY: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_JWS_ES256_PRIVATE_KEY,
        name: Attribute::JwsEs256PrivateKey,
        description: "An es256 private key for jws".to_string(),
        indexed: true,
        unique: true,
        syntax: SyntaxType::JwsKeyEs256,
        ..Default::default()
    });

// TO BE REMOVED IN A FUTURE RELEASE
pub static SCHEMA_ATTR_PRIVATE_COOKIE_KEY: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_PRIVATE_COOKIE_KEY,
        name: Attribute::PrivateCookieKey,
        description: "An private cookie hmac key".to_string(),
        syntax: SyntaxType::PrivateBinary,
        ..Default::default()
    });

pub static SCHEMA_ATTR_OAUTH2_ALLOW_INSECURE_CLIENT_DISABLE_PKCE: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_OAUTH2_ALLOW_INSECURE_CLIENT_DISABLE_PKCE,
        name: Attribute::OAuth2AllowInsecureClientDisablePkce,
        description: "Allows disabling of PKCE for insecure OAuth2 clients".to_string(),
        syntax: SyntaxType::Boolean,
        ..Default::default()
    });

pub static SCHEMA_ATTR_OAUTH2_JWT_LEGACY_CRYPTO_ENABLE: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_OAUTH2_JWT_LEGACY_CRYPTO_ENABLE,
        name: Attribute::OAuth2JwtLegacyCryptoEnable,
        description: "Allows enabling legacy JWT cryptograhpy for clients".to_string(),
        syntax: SyntaxType::Boolean,
        ..Default::default()
    });

pub static SCHEMA_ATTR_CREDENTIAL_UPDATE_INTENT_TOKEN: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_CREDENTIAL_UPDATE_INTENT_TOKEN,
        name: Attribute::CredentialUpdateIntentToken,
        description: "The status of a credential update intent token".to_string(),
        indexed: true,
        multivalue: true,
        syntax: SyntaxType::IntentToken,
        ..Default::default()
    });

pub static SCHEMA_ATTR_PASSKEYS: LazyLock<SchemaAttribute> = LazyLock::new(|| SchemaAttribute {
    uuid: UUID_SCHEMA_ATTR_PASSKEYS,
    name: Attribute::PassKeys,
    description: "A set of registered passkeys".to_string(),
    indexed: true,
    multivalue: true,
    sync_allowed: true,
    syntax: SyntaxType::Passkey,
    ..Default::default()
});

pub static SCHEMA_ATTR_ATTESTED_PASSKEYS: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_ATTESTED_PASSKEYS,
        name: Attribute::AttestedPasskeys,
        description: "A set of registered device keys".to_string(),
        indexed: true,
        multivalue: true,
        sync_allowed: true,
        syntax: SyntaxType::AttestedPasskey,
        ..Default::default()
    });

pub static SCHEMA_ATTR_DYNGROUP_FILTER: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_DYNGROUP_FILTER,
        name: Attribute::DynGroupFilter,
        description: "A filter describing the set of entries to add to a dynamic group".to_string(),
        syntax: SyntaxType::JsonFilter,
        ..Default::default()
    });

pub static SCHEMA_ATTR_OAUTH2_PREFER_SHORT_USERNAME: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_OAUTH2_PREFER_SHORT_USERNAME,
        name: Attribute::OAuth2PreferShortUsername,
        description: "Use 'name' instead of 'spn' in the preferred_username claim".to_string(),
        syntax: SyntaxType::Boolean,
        ..Default::default()
    });

pub static SCHEMA_ATTR_OAUTH2_REFRESH_TOKEN_EXPIRY: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_OAUTH2_REFRESH_TOKEN_EXPIRY,
        name: Attribute::OAuth2RefreshTokenExpiry,
        description: "Defines the duration in seconds that a refresh token is valid for."
            .to_string(),
        syntax: SyntaxType::Uint32,
        ..Default::default()
    });

pub static SCHEMA_ATTR_API_TOKEN_SESSION: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_API_TOKEN_SESSION,
        name: Attribute::ApiTokenSession,
        description: "A session entry related to an issued API token".to_string(),
        indexed: true,
        unique: true,
        multivalue: true,
        syntax: SyntaxType::ApiToken,
        ..Default::default()
    });

pub static SCHEMA_ATTR_USER_AUTH_TOKEN_SESSION: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_USER_AUTH_TOKEN_SESSION,
        name: Attribute::UserAuthTokenSession,
        description: "A session entry related to an issued user auth token".to_string(),
        indexed: true,
        unique: true,
        multivalue: true,
        syntax: SyntaxType::Session,
        ..Default::default()
    });

pub static SCHEMA_ATTR_OAUTH2_SESSION: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_OAUTH2_SESSION,
        name: Attribute::OAuth2Session,
        description:
            "A session entry to an active oauth2 session, bound to a parent user auth token"
                .to_string(),
        indexed: true,
        multivalue: true,
        syntax: SyntaxType::Oauth2Session,
        ..Default::default()
    });

pub static SCHEMA_ATTR_SYNC_TOKEN_SESSION: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_SYNC_TOKEN_SESSION,
        name: Attribute::SyncTokenSession,
        description: "A session entry related to an issued sync token".to_string(),
        indexed: true,
        unique: true,
        syntax: SyntaxType::ApiToken,
        ..Default::default()
    });

pub static SCHEMA_ATTR_SYNC_COOKIE: LazyLock<SchemaAttribute> = LazyLock::new(|| SchemaAttribute {
    uuid: UUID_SCHEMA_ATTR_SYNC_COOKIE,
    name: Attribute::SyncCookie,
    description: "A private sync cookie for a remote IDM source".to_string(),
    syntax: SyntaxType::PrivateBinary,
    ..Default::default()
});

pub static SCHEMA_ATTR_GRANT_UI_HINT: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_GRANT_UI_HINT,
        name: Attribute::GrantUiHint,
        description: "A UI hint that is granted via membership to a group".to_string(),
        indexed: true,
        multivalue: true,
        syntax: SyntaxType::UiHint,
        ..Default::default()
    });

pub static SCHEMA_ATTR_SYNC_CREDENTIAL_PORTAL: LazyLock<SchemaAttribute> = LazyLock::new(|| {
    SchemaAttribute {
    uuid: UUID_SCHEMA_ATTR_SYNC_CREDENTIAL_PORTAL,
    name: Attribute::SyncCredentialPortal,
    description: "The url of an external credential portal for synced accounts to visit to update their credentials".to_string(),
    syntax: SyntaxType::Url,
    ..Default::default()
}
});

pub static SCHEMA_ATTR_SYNC_YIELD_AUTHORITY: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_SYNC_YIELD_AUTHORITY,
        name: Attribute::SyncYieldAuthority,
        description:
            "A set of attributes that have their authority yielded to Kubidm in a sync agreement"
                .to_string(),
        multivalue: true,
        syntax: SyntaxType::Utf8StringInsensitive,
        ..Default::default()
    });

pub static SCHEMA_ATTR_CREDENTIAL_TYPE_MINIMUM: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_CREDENTIAL_TYPE_MINIMUM,
        name: Attribute::CredentialTypeMinimum,
        description: "The minimum level of credential type that can satisfy this policy"
            .to_string(),
        multivalue: false,
        syntax: SyntaxType::CredentialType,
        ..Default::default()
    });

pub static SCHEMA_ATTR_LIMIT_SEARCH_MAX_RESULTS_DL6: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_LIMIT_SEARCH_MAX_RESULTS,
        name: Attribute::LimitSearchMaxResults,
        description:
            "The maximum number of query results that may be returned in a single operation"
                .to_string(),
        multivalue: false,
        syntax: SyntaxType::Uint32,
        ..Default::default()
    });

pub static SCHEMA_ATTR_LIMIT_SEARCH_MAX_FILTER_TEST_DL6: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_LIMIT_SEARCH_MAX_FILTER_TEST,
        name: Attribute::LimitSearchMaxFilterTest,
        description:
            "The maximum number of entries that may be examined in a partially indexed query"
                .to_string(),
        multivalue: false,
        syntax: SyntaxType::Uint32,
        ..Default::default()
    });

pub static SCHEMA_ATTR_KEY_INTERNAL_DATA_DL6: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_KEY_INTERNAL_DATA,
        name: Attribute::KeyInternalData,
        description: "Internal Key Data".to_string(),
        multivalue: true,
        syntax: SyntaxType::KeyInternal,
        ..Default::default()
    });

pub static SCHEMA_ATTR_KEY_PROVIDER_DL6: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_KEY_PROVIDER,
        name: Attribute::KeyProvider,
        description: "Cryptographic Key Provider".to_string(),
        multivalue: false,
        indexed: true,
        syntax: SyntaxType::ReferenceUuid,
        ..Default::default()
    });

pub static SCHEMA_ATTR_KEY_ACTION_ROTATE_DL6: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_KEY_ACTION_ROTATE,
        name: Attribute::KeyActionRotate,
        description: "Marker attribute that denotes a key rotation should occur.".to_string(),
        multivalue: false,
        // Ephemeral action.
        phantom: true,
        syntax: SyntaxType::DateTime,
        ..Default::default()
    });

pub static SCHEMA_ATTR_KEY_ACTION_REVOKE_DL6: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_KEY_ACTION_REVOKE,
        name: Attribute::KeyActionRevoke,
        description: "Marker attribute that denotes a key should be revoked.".to_string(),
        multivalue: true,
        // Ephemeral action.
        phantom: true,
        syntax: SyntaxType::HexString,
        ..Default::default()
    });

pub static SCHEMA_ATTR_KEY_ACTION_IMPORT_JWS_ES256_DL6: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_KEY_ACTION_IMPORT_JWS_ES256,
        name: Attribute::KeyActionImportJwsEs256,
        description: "Marker attribute that denotes a jws es256 key to be imported.".to_string(),
        multivalue: true,
        // Ephemeral action.
        phantom: true,
        syntax: SyntaxType::PrivateBinary,
        ..Default::default()
    });

pub static SCHEMA_ATTR_KEY_ACTION_IMPORT_JWS_RS256_DL6: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_KEY_ACTION_IMPORT_JWS_RS256,
        name: Attribute::KeyActionImportJwsRs256,
        description: "Marker attribute that denotes a jws rs256 key to be imported.".to_string(),
        multivalue: true,
        // Ephemeral action.
        phantom: true,
        syntax: SyntaxType::PrivateBinary,
        ..Default::default()
    });

pub static SCHEMA_ATTR_PATCH_LEVEL_DL7: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_PATCH_LEVEL,
        name: Attribute::PatchLevel,
        description: "The domain's patch level".to_string(),
        syntax: SyntaxType::Uint32,
        ..Default::default()
    });

pub static SCHEMA_ATTR_DOMAIN_DEVELOPMENT_TAINT_DL7: LazyLock<SchemaAttribute> = LazyLock::new(
    || {
        SchemaAttribute {
    uuid: UUID_SCHEMA_ATTR_DOMAIN_DEVELOPMENT_TAINT,
    name: Attribute::DomainDevelopmentTaint,
    description: "A flag to show that the domain has been run on a development build, and will need additional work to upgrade/migrate.".to_string(),
    syntax: SyntaxType::Boolean,
    ..Default::default()
}
    },
);

pub static SCHEMA_ATTR_DOMAIN_ALLOW_EASTER_EGGS_DL9: LazyLock<SchemaAttribute> = LazyLock::new(
    || {
        SchemaAttribute {
    uuid: UUID_SCHEMA_ATTR_DOMAIN_ALLOW_EASTER_EGGS,
    name: Attribute::DomainAllowEasterEggs,
    description: "A flag to enable easter eggs in the server that may not always be wanted by all users/deployments.".to_string(),
    syntax: SyntaxType::Boolean,
    ..Default::default()
}
    },
);

pub static SCHEMA_ATTR_DOMAIN_ALLOW_ACCOUNT_RECOVERY: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_DOMAIN_ALLOW_ACCOUNT_RECOVERY,
        name: Attribute::DomainAllowAccountRecovery,
        description: "A flag to enable account recovery requests to be submitted by users."
            .to_string(),
        syntax: SyntaxType::Boolean,
        ..Default::default()
    });

pub static SCHEMA_ATTR_IMAGE: LazyLock<SchemaAttribute> = LazyLock::new(|| SchemaAttribute {
    uuid: UUID_SCHEMA_ATTR_IMAGE,
    name: Attribute::Image,
    description: "An image for display to end users.".to_string(),
    syntax: SyntaxType::Image,
    ..Default::default()
});

pub static SCHEMA_ATTR_OAUTH2_DEVICE_FLOW_ENABLE: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_OAUTH2_DEVICE_FLOW_ENABLE,
        name: Attribute::OAuth2DeviceFlowEnable,
        description: "Enable the OAuth2 Device Flow for this client.".to_string(),
        syntax: SyntaxType::Boolean,
        ..Default::default()
    });

pub static SCHEMA_ATTR_LINKED_GROUP_DL8: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_LINKED_GROUP,
        name: Attribute::LinkedGroup,
        description: "A reference linking a group to an entry".to_string(),
        multivalue: false,
        indexed: true,
        syntax: SyntaxType::ReferenceUuid,
        ..Default::default()
    });

pub static SCHEMA_ATTR_ALLOW_PRIMARY_CRED_FALLBACK_DL8: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_ALLOW_PRIMARY_CRED_FALLBACK,
        name: Attribute::AllowPrimaryCredFallback,
        description: "Allow fallback to primary password if no POSIX password exists".to_string(),
        multivalue: false,
        syntax: SyntaxType::Boolean,
        ..Default::default()
    });

pub static SCHEMA_ATTR_CERTIFICATE_DL7: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_CERTIFICATE,
        name: Attribute::Certificate,
        description: "An x509 Certificate".to_string(),
        multivalue: false,
        syntax: SyntaxType::Certificate,
        ..Default::default()
    });

pub static SCHEMA_ATTR_APPLICATION_PASSWORD_DL8: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_APPLICATION_PASSWORD,
        name: Attribute::ApplicationPassword,
        description: "A set of application passwords".to_string(),
        multivalue: true,
        indexed: true,
        syntax: SyntaxType::ApplicationPassword,
        ..Default::default()
    });

pub static SCHEMA_ATTR_APPLICATION_URL: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_APPLICATION_URL,
        name: Attribute::ApplicationUrl,
        description: "The URL of an external application".to_string(),
        syntax: SyntaxType::Url,
        ..Default::default()
    });

pub static SCHEMA_ATTR_MESSAGE_TEMPLATE: LazyLock<SchemaAttribute> = LazyLock::new(|| {
    SchemaAttribute {
    uuid: UUID_SCHEMA_ATTR_MESSAGE_TEMPLATE,
    name: Attribute::MessageTemplate,
    description: "A JSON object containing the named message template and fields related to a message that can be substituted into the template.".to_string(),
    syntax: SyntaxType::Message,
    ..Default::default()
}
});

pub static SCHEMA_ATTR_SEND_AFTER: LazyLock<SchemaAttribute> = LazyLock::new(|| SchemaAttribute {
    uuid: UUID_SCHEMA_ATTR_SEND_AFTER,
    name: Attribute::SendAfter,
    description:
        "The datetime after which this message is allowed to be released to the destination"
            .to_string(),
    syntax: SyntaxType::DateTime,
    indexed: true,
    ..Default::default()
});

pub static SCHEMA_ATTR_DELETE_AFTER: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_DELETE_AFTER,
        name: Attribute::DeleteAfter,
        description: "The datetime after which this entry will be deleted.".to_string(),
        syntax: SyntaxType::DateTime,
        indexed: true,
        ..Default::default()
    });

pub static SCHEMA_ATTR_SENT_AT: LazyLock<SchemaAttribute> = LazyLock::new(|| SchemaAttribute {
    uuid: UUID_SCHEMA_ATTR_SENT_AT,
    name: Attribute::SentAt,
    indexed: true,
    description: "The datetime when this message was sent.".to_string(),
    syntax: SyntaxType::DateTime,
    ..Default::default()
});

pub static SCHEMA_ATTR_MAIL_DESTINATION: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_MAIL_DESTINATION,
        name: Attribute::MailDestination,
        description: "The destination addresses that will recieve this message.".to_string(),
        multivalue: true,
        syntax: SyntaxType::EmailAddress,
        ..Default::default()
    });

pub static SCHEMA_ATTR_OAUTH2_ACCOUNT_PROVIDER: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_OAUTH2_ACCOUNT_PROVIDER,
        name: Attribute::OAuth2AccountProvider,
        description:
            "The reference to the OAuth2 client that provides authentication for this entry."
                .to_string(),
        sync_allowed: true,
        syntax: SyntaxType::ReferenceUuid,
        ..Default::default()
    });

pub static SCHEMA_ATTR_OAUTH2_ACCOUNT_CREDENTIAL_UUID: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_OAUTH2_ACCOUNT_CREDENTIAL_UUID,
        name: Attribute::OAuth2AccountCredentialUuid,
        description:
            "The uuid of this credential for session tracking when OAuth2 is used to authenticate."
                .to_string(),
        syntax: SyntaxType::Uuid,
        ..Default::default()
    });

pub static SCHEMA_ATTR_OAUTH2_ACCOUNT_UNIQUE_USER_ID: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_OAUTH2_ACCOUNT_UNIQUE_USER_ID,
        name: Attribute::OAuth2AccountUniqueUserId,
        description: "The unique user id of this account as known by the remote OAuth2 provider."
            .to_string(),
        sync_allowed: true,
        syntax: SyntaxType::Utf8String,
        ..Default::default()
    });

pub static SCHEMA_ATTR_OAUTH2_CLIENT_ID: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_OAUTH2_CLIENT_ID,
        name: Attribute::OAuth2ClientId,
        description: "The OAuth2 Client ID".to_string(),
        syntax: SyntaxType::Utf8String,
        ..Default::default()
    });

pub static SCHEMA_ATTR_OAUTH2_CLIENT_SECRET: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_OAUTH2_CLIENT_SECRET,
        name: Attribute::OAuth2ClientSecret,
        description: "The OAuth2 Client Secret".to_string(),
        // TODO: We may need a new secret type that CAN be imported from externally. Currently
        // our secret string type denies external modification.
        syntax: SyntaxType::Utf8String,
        ..Default::default()
    });

pub static SCHEMA_ATTR_OAUTH2_AUTHORISATION_ENDPOINT: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_OAUTH2_AUTHORISATION_ENDPOINT,
        name: Attribute::OAuth2AuthorisationEndpoint,
        description: "The authorisation url of the OAuth2 provider".to_string(),
        syntax: SyntaxType::Url,
        ..Default::default()
    });

pub static SCHEMA_ATTR_OAUTH2_TOKEN_ENDPOINT: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_OAUTH2_TOKEN_ENDPOINT,
        name: Attribute::OAuth2TokenEndpoint,
        description: "The token url of the OAuth2 provider".to_string(),
        syntax: SyntaxType::Url,
        ..Default::default()
    });

pub static SCHEMA_ATTR_OAUTH2_REQUEST_SCOPES: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_OAUTH2_REQUEST_SCOPES,
        name: Attribute::OAuth2RequestScopes,
        description: "The set of scopes to request during OAuth2 authorisation requests."
            .to_string(),
        multivalue: true,
        syntax: SyntaxType::OauthScope,
        ..Default::default()
    });

pub static SCHEMA_ATTR_HMAC_NAME_HISTORY: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_HMAC_NAME_HISTORY,
        name: Attribute::HmacNameHistory,
        description: "The set of all names used on an entry, HMACed to preserve privacy."
            .to_string(),
        multivalue: true,
        unique: true,
        indexed: true,
        syntax: SyntaxType::Sha256,
        ..Default::default()
    });

pub static SCHEMA_ATTR_IN_MEMORIAM: LazyLock<SchemaAttribute> = LazyLock::new(|| SchemaAttribute {
    uuid: UUID_SCHEMA_ATTR_IN_MEMORIAM_UUID,
    name: Attribute::InMemoriam,
    description: "The uuid of the entry that this memorial is dedicated to.".to_string(),
    indexed: true,
    syntax: SyntaxType::Uuid,
    ..Default::default()
});

pub static SCHEMA_ATTR_ENABLED: LazyLock<SchemaAttribute> = LazyLock::new(|| SchemaAttribute {
    uuid: UUID_SCHEMA_ATTR_ENABLED,
    name: Attribute::Enabled,
    description: "A flag describing if a feature is enabled or disabled.".to_string(),
    multivalue: false,
    syntax: SyntaxType::Boolean,
    ..Default::default()
});

pub static SCHEMA_ATTR_OAUTH2_CONSENT_PROMPT_ENABLE: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_OAUTH2_CONSENT_PROMPT_ENABLE,
        name: Attribute::OAuth2ConsentPromptEnable,
        description:
            "Enable the consent prompt when authorising for the first time or when scopes change."
                .to_string(),
        syntax: SyntaxType::Boolean,
        ..Default::default()
    });

pub static SCHEMA_ATTR_S256: LazyLock<SchemaAttribute> = LazyLock::new(|| SchemaAttribute {
    uuid: UUID_SCHEMA_ATTR_S256,
    name: Attribute::S256,
    description: "A Sha256 output.".to_string(),
    multivalue: false,
    unique: false,
    indexed: false,
    syntax: SyntaxType::Sha256,
    ..Default::default()
});

// === classes ===
pub static SCHEMA_CLASS_PERSON_DL14: LazyLock<SchemaClass> = LazyLock::new(|| SchemaClass {
    uuid: UUID_SCHEMA_CLASS_PERSON,
    name: EntryClass::Person.into(),
    description: "Object representation of a person".to_string(),

    sync_allowed: true,
    systemmay: vec![
        Attribute::PrimaryCredential,
        Attribute::PassKeys,
        Attribute::AttestedPasskeys,
        Attribute::CredentialUpdateIntentToken,
        Attribute::SshPublicKey,
        Attribute::RadiusSecret,
        Attribute::OAuth2ConsentScopeMap,
        Attribute::UserAuthTokenSession,
        Attribute::OAuth2Session,
        Attribute::Mail,
        Attribute::LegalName,
        Attribute::ApplicationPassword,
        Attribute::PasswordChangedTime,
    ],
    systemmust: vec![Attribute::Name],
    systemexcludes: vec![
        EntryClass::ServiceAccount.into(),
        EntryClass::Application.into(),
    ],
    ..Default::default()
});

pub static SCHEMA_CLASS_OAUTH2_ACCOUNT: LazyLock<SchemaClass> = LazyLock::new(|| SchemaClass {
    uuid: UUID_SCHEMA_CLASS_OAUTH2_ACCOUNT,
    name: EntryClass::OAuth2Account.into(),
    description: "Marker class designating that an can use OAuth2 for authentication.".to_string(),
    sync_allowed: true,
    systemmust: vec![
        Attribute::OAuth2AccountProvider,
        Attribute::OAuth2AccountUniqueUserId,
        // This is the "credential id" that allows us to link this trust to a session.
        Attribute::OAuth2AccountCredentialUuid,
    ],
    systemsupplements: vec![EntryClass::Person.into()],
    ..Default::default()
});

pub static SCHEMA_CLASS_ORGPERSON: LazyLock<SchemaClass> = LazyLock::new(|| SchemaClass {
    uuid: UUID_SCHEMA_CLASS_ORGPERSON,
    name: EntryClass::OrgPerson.into(),
    description: "Object representation of an org person".to_string(),

    systemmay: vec![Attribute::LegalName],
    systemmust: vec![Attribute::Mail, Attribute::DisplayName, Attribute::Name],
    ..Default::default()
});

pub static SCHEMA_CLASS_GROUP_DL6: LazyLock<SchemaClass> = LazyLock::new(|| SchemaClass {
    uuid: UUID_SCHEMA_CLASS_GROUP,
    name: EntryClass::Group.into(),
    description: "Object representation of a group".to_string(),

    sync_allowed: true,
    systemmay: vec![
        Attribute::Member,
        Attribute::GrantUiHint,
        Attribute::Description,
        Attribute::Mail,
        Attribute::Name,
    ],
    systemmust: vec![Attribute::Spn],
    ..Default::default()
});

pub static SCHEMA_CLASS_DYNGROUP: LazyLock<SchemaClass> = LazyLock::new(|| SchemaClass {
    uuid: UUID_SCHEMA_CLASS_DYNGROUP,
    name: EntryClass::DynGroup.into(),
    description: "Object representation of a dynamic group".to_string(),

    systemmust: vec![Attribute::DynGroupFilter],
    systemmay: vec![Attribute::DynMember],
    systemsupplements: vec![EntryClass::Group.into()],
    ..Default::default()
});

pub static SCHEMA_CLASS_ACCOUNT_POLICY_DL8: LazyLock<SchemaClass> = LazyLock::new(|| SchemaClass {
    uuid: UUID_SCHEMA_CLASS_ACCOUNT_POLICY,
    name: EntryClass::AccountPolicy.into(),
    description: "Policies applied to accounts that are members of a group".to_string(),

    systemmay: vec![
        Attribute::AuthSessionExpiry,
        Attribute::PrivilegeExpiry,
        Attribute::AuthPasswordMinimumLength,
        Attribute::CredentialTypeMinimum,
        Attribute::WebauthnAttestationCaList,
        Attribute::LimitSearchMaxResults,
        Attribute::LimitSearchMaxFilterTest,
        Attribute::AllowPrimaryCredFallback,
    ],
    systemsupplements: vec![EntryClass::Group.into()],
    ..Default::default()
});

pub static SCHEMA_CLASS_ACCOUNT_DL5: LazyLock<SchemaClass> = LazyLock::new(|| SchemaClass {
    uuid: UUID_SCHEMA_CLASS_ACCOUNT,
    name: EntryClass::Account.into(),
    description: "Object representation of an account".to_string(),

    sync_allowed: true,
    systemmay: vec![
        Attribute::AccountExpire,
        Attribute::AccountValidFrom,
        Attribute::NameHistory,
        Attribute::HmacNameHistory,
        Attribute::AccountSoftlockExpire,
    ],
    systemmust: vec![Attribute::DisplayName, Attribute::Spn],
    systemsupplements: vec![
        EntryClass::Person.into(),
        EntryClass::ServiceAccount.into(),
        EntryClass::OAuth2ResourceServer.into(),
    ],
    ..Default::default()
});

pub static SCHEMA_CLASS_SERVICE_ACCOUNT_DL7: LazyLock<SchemaClass> =
    LazyLock::new(|| SchemaClass {
        uuid: UUID_SCHEMA_CLASS_SERVICE_ACCOUNT,
        name: EntryClass::ServiceAccount.into(),
        description: "Object representation of service account".to_string(),

        sync_allowed: true,
        systemmay: vec![
            Attribute::SshPublicKey,
            Attribute::UserAuthTokenSession,
            Attribute::OAuth2Session,
            Attribute::OAuth2ConsentScopeMap,
            Attribute::Description,
            Attribute::Mail,
            Attribute::PrimaryCredential,
            Attribute::ApiTokenSession,
        ],
        systemmust: vec![Attribute::Name],
        systemexcludes: vec![EntryClass::Person.into()],
        ..Default::default()
    });

pub static SCHEMA_CLASS_SYNC_ACCOUNT_DL7: LazyLock<SchemaClass> = LazyLock::new(|| SchemaClass {
    uuid: UUID_SCHEMA_CLASS_SYNC_ACCOUNT,
    name: EntryClass::SyncAccount.into(),
    description: "Object representation of sync account".to_string(),

    systemmust: vec![Attribute::Name],
    systemmay: vec![
        Attribute::SyncTokenSession,
        Attribute::SyncCookie,
        Attribute::SyncCredentialPortal,
        Attribute::SyncYieldAuthority,
    ],
    systemexcludes: vec![EntryClass::Account.into()],
    ..Default::default()
});

pub static SCHEMA_CLASS_DOMAIN_INFO_DL10: LazyLock<SchemaClass> = LazyLock::new(|| SchemaClass {
    uuid: UUID_SCHEMA_CLASS_DOMAIN_INFO,
    name: EntryClass::DomainInfo.into(),
    description: "Local domain information and configuration".to_string(),

    systemmay: vec![
        Attribute::DomainSsid,
        Attribute::DomainLdapBasedn,
        Attribute::LdapMaxQueryableAttrs,
        Attribute::LdapAllowUnixPwBind,
        Attribute::Image,
        Attribute::PatchLevel,
        Attribute::DomainDevelopmentTaint,
        Attribute::DomainAllowEasterEggs,
        Attribute::DomainAllowAccountRecovery,
        Attribute::DomainDisplayName,
    ],
    systemmust: vec![
        Attribute::Name,
        Attribute::DomainUuid,
        Attribute::DomainName,
        Attribute::Version,
    ],
    ..Default::default()
});

pub static SCHEMA_CLASS_POSIXGROUP: LazyLock<SchemaClass> = LazyLock::new(|| SchemaClass {
    uuid: UUID_SCHEMA_CLASS_POSIXGROUP,
    name: EntryClass::PosixGroup.into(),
    description: "Object representation of a posix group, requires group".to_string(),

    sync_allowed: true,
    systemmust: vec![Attribute::GidNumber],
    systemsupplements: vec![EntryClass::Group.into()],
    ..Default::default()
});

pub static SCHEMA_CLASS_POSIXACCOUNT: LazyLock<SchemaClass> = LazyLock::new(|| SchemaClass {
    uuid: UUID_SCHEMA_CLASS_POSIXACCOUNT,
    name: EntryClass::PosixAccount.into(),
    description: "Object representation of a posix account, requires account".to_string(),

    sync_allowed: true,
    systemmay: vec![Attribute::LoginShell, Attribute::UnixPassword],
    systemmust: vec![Attribute::GidNumber],
    systemsupplements: vec![EntryClass::Account.into()],
    ..Default::default()
});

pub static SCHEMA_CLASS_SYSTEM_CONFIG: LazyLock<SchemaClass> = LazyLock::new(|| SchemaClass {
    uuid: UUID_SCHEMA_CLASS_SYSTEM_CONFIG,
    name: EntryClass::SystemConfig.into(),
    description: "The class representing a system (topologies) configuration options".to_string(),

    systemmay: vec![
        Attribute::Description,
        Attribute::BadlistPassword,
        Attribute::AuthSessionExpiry,
        Attribute::PrivilegeExpiry,
        Attribute::DeniedName,
    ],
    ..Default::default()
});

pub static SCHEMA_CLASS_OAUTH2_RS_DL9: LazyLock<SchemaClass> = LazyLock::new(|| SchemaClass {
    uuid: UUID_SCHEMA_CLASS_OAUTH2_RS,
    name: EntryClass::OAuth2ResourceServer.into(),
    description: "The class epresenting a configured OAuth2 Client".to_string(),

    systemmay: vec![
        Attribute::Description,
        Attribute::OAuth2RsScopeMap,
        Attribute::OAuth2RsSupScopeMap,
        Attribute::OAuth2JwtLegacyCryptoEnable,
        Attribute::OAuth2PreferShortUsername,
        Attribute::OAuth2RefreshTokenExpiry,
        Attribute::Image,
        Attribute::OAuth2RsClaimMap,
        Attribute::OAuth2Session,
        Attribute::OAuth2RsOrigin,
        Attribute::OAuth2StrictRedirectUri,
        Attribute::OAuth2DeviceFlowEnable,
        Attribute::OAuth2ConsentPromptEnable,
        // Deprecated
        Attribute::Rs256PrivateKeyDer,
        Attribute::OAuth2RsTokenKey,
        Attribute::Es256PrivateKeyDer,
    ],
    systemmust: vec![Attribute::OAuth2RsOriginLanding, Attribute::Name],
    ..Default::default()
});

pub static SCHEMA_CLASS_OAUTH2_RS_BASIC_DL5: LazyLock<SchemaClass> = LazyLock::new(|| {
    SchemaClass {
    uuid: UUID_SCHEMA_CLASS_OAUTH2_RS_BASIC,
    name: EntryClass::OAuth2ResourceServerBasic.into(),
    description: "The class representing a configured OAuth2 client authenticated with HTTP basic authentication".to_string(),

    systemmay: vec![
        Attribute::OAuth2AllowInsecureClientDisablePkce,
    ],
    systemmust: vec![ Attribute::OAuth2RsBasicSecret],
    systemexcludes: vec![ EntryClass::OAuth2ResourceServerPublic.into()],
    ..Default::default()
}
});

// Introduced in DomainLevel4
pub static SCHEMA_CLASS_OAUTH2_RS_PUBLIC_DL4: LazyLock<SchemaClass> =
    LazyLock::new(|| SchemaClass {
        uuid: UUID_SCHEMA_CLASS_OAUTH2_RS_PUBLIC,
        name: EntryClass::OAuth2ResourceServerPublic.into(),
        description:
            "The class representing a configured Public OAuth2 Client with PKCE verification"
                .to_string(),

        systemmay: vec![Attribute::OAuth2AllowLocalhostRedirect],
        systemexcludes: vec![EntryClass::OAuth2ResourceServerBasic.into()],
        ..Default::default()
    });

pub static SCHEMA_CLASS_OAUTH2_CLIENT: LazyLock<SchemaClass> = LazyLock::new(|| {
    SchemaClass {
    uuid: UUID_SCHEMA_CLASS_OAUTH2_CLIENT,
    name: EntryClass::OAuth2Client.into(),
    description: "The class representing a configured OAuth2 Confidential Client acting as an authentication source".to_string(),
    systemmust: vec![
        Attribute::Name,
        Attribute::OAuth2ClientId,
        Attribute::OAuth2ClientSecret,
        Attribute::OAuth2AuthorisationEndpoint,
        Attribute::OAuth2TokenEndpoint,
        Attribute::OAuth2RequestScopes,
    ],
    systemmay: vec![],
    ..Default::default()
}
});

// =========================================
// KeyProviders

pub static SCHEMA_CLASS_KEY_PROVIDER_DL6: LazyLock<SchemaClass> = LazyLock::new(|| SchemaClass {
    uuid: UUID_SCHEMA_CLASS_KEY_PROVIDER,
    name: EntryClass::KeyProvider.into(),
    description: "A provider for cryptographic key storage and operations".to_string(),
    systemmay: vec![Attribute::Description],
    systemmust: vec![Attribute::Name],
    systemsupplements: vec![EntryClass::KeyProviderInternal.into()],
    ..Default::default()
});

pub static SCHEMA_CLASS_KEY_PROVIDER_INTERNAL_DL6: LazyLock<SchemaClass> =
    LazyLock::new(|| SchemaClass {
        uuid: UUID_SCHEMA_CLASS_KEY_PROVIDER_INTERNAL,
        name: EntryClass::KeyProviderInternal.into(),
        description: "The Kubidm internal cryptographic key provider".to_string(),
        ..Default::default()
    });

// =========================================
// KeyObjects

pub static SCHEMA_CLASS_KEY_OBJECT_DL6: LazyLock<SchemaClass> = LazyLock::new(|| SchemaClass {
    uuid: UUID_SCHEMA_CLASS_KEY_OBJECT,
    name: EntryClass::KeyObject.into(),
    description: "A cryptographic key object that can be used by a provider".to_string(),
    systemmust: vec![Attribute::KeyProvider],
    ..Default::default()
});

pub static SCHEMA_CLASS_KEY_OBJECT_JWT_ES256_DL6: LazyLock<SchemaClass> =
    LazyLock::new(|| SchemaClass {
        uuid: UUID_SCHEMA_CLASS_KEY_OBJECT_JWT_ES256,
        name: EntryClass::KeyObjectJwtEs256.into(),
        description:
            "A marker class indicating that this keyobject must provide jwt es256 capability."
                .to_string(),
        systemsupplements: vec![EntryClass::KeyObject.into()],
        ..Default::default()
    });

pub static SCHEMA_CLASS_KEY_OBJECT_JWT_HS256_DL6: LazyLock<SchemaClass> =
    LazyLock::new(|| SchemaClass {
        uuid: UUID_SCHEMA_CLASS_KEY_OBJECT_JWT_HS256,
        name: EntryClass::KeyObjectJwtHs256.into(),
        description:
            "A marker class indicating that this keyobject must provide jwt hs256 capability."
                .to_string(),
        systemsupplements: vec![EntryClass::KeyObject.into()],
        ..Default::default()
    });

pub static SCHEMA_CLASS_KEY_OBJECT_JWT_RS256: LazyLock<SchemaClass> =
    LazyLock::new(|| SchemaClass {
        uuid: UUID_SCHEMA_CLASS_KEY_OBJECT_JWT_RS256,
        name: EntryClass::KeyObjectJwtRs256.into(),
        description:
            "A marker class indicating that this keyobject must provide jwt rs256 capability."
                .to_string(),
        systemsupplements: vec![EntryClass::KeyObject.into()],
        ..Default::default()
    });

pub static SCHEMA_CLASS_KEY_OBJECT_JWE_A128GCM_DL6: LazyLock<SchemaClass> =
    LazyLock::new(|| SchemaClass {
        uuid: UUID_SCHEMA_CLASS_KEY_OBJECT_JWE_A128GCM,
        name: EntryClass::KeyObjectJweA128GCM.into(),
        description:
            "A marker class indicating that this keyobject must provide jwe aes-256-gcm capability."
                .to_string(),
        systemsupplements: vec![EntryClass::KeyObject.into()],
        ..Default::default()
    });

pub static SCHEMA_CLASS_KEY_OBJECT_HKDF_S256: LazyLock<SchemaClass> =
    LazyLock::new(|| SchemaClass {
        uuid: UUID_SCHEMA_CLASS_KEY_OBJECT_HKDF_S256,
        name: EntryClass::KeyObjectHkdfS256.into(),
        description:
            "A marker class indicating that this keyobject must provide hmac kdf sha256 capability."
                .to_string(),
        systemsupplements: vec![EntryClass::KeyObject.into()],
        ..Default::default()
    });

pub static SCHEMA_CLASS_KEY_OBJECT_INTERNAL_DL6: LazyLock<SchemaClass> =
    LazyLock::new(|| SchemaClass {
        uuid: UUID_SCHEMA_CLASS_KEY_OBJECT_INTERNAL,
        name: EntryClass::KeyObjectInternal.into(),
        description: "A cryptographic key object that can be used by the internal provider"
            .to_string(),
        systemmay: vec![Attribute::KeyInternalData],
        systemsupplements: vec![EntryClass::KeyObject.into()],
        ..Default::default()
    });

// =========================================

pub static SCHEMA_CLASS_CLIENT_CERTIFICATE_DL7: LazyLock<SchemaClass> =
    LazyLock::new(|| SchemaClass {
        uuid: UUID_SCHEMA_CLASS_CLIENT_CERTIFICATE,
        name: EntryClass::ClientCertificate.into(),
        description: "A client authentication certificate".to_string(),
        systemmay: vec![],
        systemmust: vec![Attribute::Certificate, Attribute::Refers],
        ..Default::default()
    });

pub static SCHEMA_CLASS_APPLICATION: LazyLock<SchemaClass> = LazyLock::new(|| SchemaClass {
    uuid: UUID_SCHEMA_CLASS_APPLICATION,
    name: EntryClass::Application.into(),

    description: "The class representing an application".to_string(),
    systemmust: vec![Attribute::LinkedGroup],
    systemmay: vec![Attribute::ApplicationUrl],
    // I think this could change before release - I can see a world
    // when we may want an oauth2 application to have application passwords,
    // or for this to be it's own thing. But service accounts also don't
    // quite do enough, they have api tokens, but that's all we kind
    // of want from them?
    systemsupplements: vec![EntryClass::ServiceAccount.into()],
    ..Default::default()
});

// Messaging

pub static SCHEMA_CLASS_OUTBOUND_MESSAGE: LazyLock<SchemaClass> = LazyLock::new(|| {
    SchemaClass {
    uuid: UUID_SCHEMA_CLASS_OUTBOUND_MESSAGE,
    name: EntryClass::OutboundMessage.into(),

    description: "A class representing a message that is to be sent externally to a user in some way, generally via email.".to_string(),
    systemmust: vec![
        Attribute::MessageTemplate,
        Attribute::SendAfter,
        Attribute::DeleteAfter,
    ],
    systemmay: vec![
        Attribute::SentAt,
        Attribute::MailDestination,
    ],
    ..Default::default()

}
});

pub static SCHEMA_CLASS_FEATURE: LazyLock<SchemaClass> = LazyLock::new(|| SchemaClass {
    uuid: UUID_SCHEMA_CLASS_FEATURE,
    name: EntryClass::Feature.into(),
    description: "The class representing the state of a feature.".to_string(),
    systemmust: vec![Attribute::Name, Attribute::Description],
    systemmay: vec![Attribute::Enabled],
    ..Default::default()
});

pub static SCHEMA_CLASS_MEMORIAL: LazyLock<SchemaClass> = LazyLock::new(|| SchemaClass {
    uuid: UUID_SCHEMA_CLASS_MEMORIAL,
    name: EntryClass::Memorial.into(),
    description: "The class representing a memorial to an entry that has been deleted.".to_string(),
    systemmust: vec![Attribute::InMemoriam],
    systemmay: vec![Attribute::HmacNameHistory],
    ..Default::default()
});

pub static SCHEMA_CLASS_ASSERTION_NONCE: LazyLock<SchemaClass> = LazyLock::new(|| {
    SchemaClass {
    uuid: UUID_SCHEMA_CLASS_ASSERTION_NONCE,
    name: EntryClass::AssertionNonce.into(),
    description: "The class representing the nonce tied to an assertion event so that it is only applied once.".to_string(),
    systemmust: vec![
        Attribute::Uuid,
        Attribute::S256,
    ],
    ..Default::default()
}
});

// =========================================
// Time-Bounded Access

// Kubidm: `member_valid_from` and `member_valid_until` are reserved and unused. Grants keep
// their window in the `time_bounded_member` values instead (see
// `server::time_bounded`). They stay in the schema because removing an attribute is a
// migration of its own, and their names and uuids must not be reused.
pub static SCHEMA_ATTR_MEMBER_VALID_FROM: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_MEMBER_VALID_FROM,
        name: Attribute::MemberValidFrom,
        description: "The datetime after which a group membership becomes valid".to_string(),
        sync_allowed: true,
        syntax: SyntaxType::DateTime,
        ..Default::default()
    });

pub static SCHEMA_ATTR_MEMBER_VALID_UNTIL: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_MEMBER_VALID_UNTIL,
        name: Attribute::MemberValidUntil,
        description: "The datetime after which a group membership expires".to_string(),
        sync_allowed: true,
        syntax: SyntaxType::DateTime,
        ..Default::default()
    });

pub static SCHEMA_ATTR_MAX_GRANT_DURATION: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_MAX_GRANT_DURATION,
        name: Attribute::MaxGrantDuration,
        description: "The maximum duration in seconds for time-bounded access grants".to_string(),
        syntax: SyntaxType::Uint32,
        ..Default::default()
    });

pub static SCHEMA_ATTR_TIME_BOUNDED_MEMBER: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_TIME_BOUNDED_MEMBER,
        name: Attribute::TimeBoundedMemberAttr,
        description: "A time-bounded group member with validity period".to_string(),
        indexed: true,
        multivalue: true,
        syntax: SyntaxType::TimeBoundedMember,
        ..Default::default()
    });

pub static SCHEMA_CLASS_TIME_BOUNDED_GRANT: LazyLock<SchemaClass> = LazyLock::new(|| SchemaClass {
    uuid: UUID_SCHEMA_CLASS_TIME_BOUNDED_GRANT,
    name: EntryClass::TimeBoundedGrant.into(),
    description: "A time-bounded access grant that automatically expires".to_string(),
    systemmust: vec![],
    systemmay: vec![
        Attribute::TimeBoundedMemberAttr,
        Attribute::MaxGrantDuration,
    ],
    systemsupplements: vec![EntryClass::Group.into()],
    ..Default::default()
});

// =========================================
// OAuth2/OIDC Federation

pub static SCHEMA_ATTR_OAUTH2_ISSUER: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_OAUTH2_ISSUER,
        name: Attribute::OAuth2Issuer,
        description: "The issuer URL of the OAuth2/OIDC provider for discovery".to_string(),
        syntax: SyntaxType::Url,
        ..Default::default()
    });

pub static SCHEMA_ATTR_OAUTH2_JWKS_URI: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_OAUTH2_JWKS_URI,
        name: Attribute::OAuth2JwksUri,
        description: "The JWKS endpoint URL for key verification".to_string(),
        syntax: SyntaxType::Url,
        ..Default::default()
    });

pub static SCHEMA_ATTR_OAUTH2_USERINFO_ENDPOINT: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_OAUTH2_USERINFO_ENDPOINT,
        name: Attribute::OAuth2UserinfoEndpoint,
        description: "Reserved, not used: the userinfo endpoint of the provider".to_string(),
        syntax: SyntaxType::Url,
        ..Default::default()
    });

pub static SCHEMA_ATTR_OAUTH2_EMAIL_DOMAIN: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_OAUTH2_EMAIL_DOMAIN,
        name: Attribute::OAuth2EmailDomain,
        description: "Reserved, not used: an email domain for home realm discovery".to_string(),
        syntax: SyntaxType::Utf8StringInsensitiveN,
        multivalue: true,
        indexed: true,
        ..Default::default()
    });

pub static SCHEMA_ATTR_OAUTH2_DISPLAY_NAME: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_OAUTH2_DISPLAY_NAME,
        name: Attribute::OAuth2DisplayName,
        description: "Reserved, not used or shown: a display name for the IdP".to_string(),
        syntax: SyntaxType::Utf8String,
        ..Default::default()
    });

pub static SCHEMA_ATTR_OAUTH2_AUTO_DISCOVERY: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_OAUTH2_AUTO_DISCOVERY,
        name: Attribute::OAuth2AutoDiscovery,
        description: "Reserved: OIDC discovery is not implemented, must be false".to_string(),
        syntax: SyntaxType::Boolean,
        ..Default::default()
    });

pub static SCHEMA_ATTR_OAUTH2_LINK_LOCAL_ACCOUNT: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_OAUTH2_LINK_LOCAL_ACCOUNT,
        name: Attribute::OAuth2LinkLocalAccount,
        description: "Reserved, not used: a local account linked to this identity".to_string(),
        syntax: SyntaxType::ReferenceUuidN,
        multivalue: true,
        indexed: true,
        ..Default::default()
    });

pub static SCHEMA_ATTR_OAUTH2_LINK_POLICY: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_OAUTH2_LINK_POLICY,
        name: Attribute::OAuth2LinkPolicy,
        description:
            "Policy for account linking. Only 'manual' (admin linked accounts) is implemented"
                .to_string(),
        syntax: SyntaxType::Utf8StringInsensitive,
        ..Default::default()
    });

pub static SCHEMA_ATTR_OAUTH2_IDP_INITIATED_ENABLED: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_OAUTH2_IDP_INITIATED_ENABLED,
        name: Attribute::OAuth2IdpInitiatedEnabled,
        description: "Reserved: IdP initiated login is not implemented, must be false".to_string(),
        syntax: SyntaxType::Boolean,
        ..Default::default()
    });

pub static SCHEMA_ATTR_OAUTH2_FEDERATION_ID: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_OAUTH2_FEDERATION_ID,
        name: Attribute::OAuth2FederationId,
        description: "Reserved, not used: a unique federation identifier".to_string(),
        syntax: SyntaxType::Utf8StringIname,
        indexed: true,
        unique: true,
        ..Default::default()
    });

/// The OAuth2 federation class as written to the on-disk schema at DL14. The DL14 schema
/// has no `OAuth2TokenIntrospectEndpoint` attribute (upstream adds it at DL 1.11), so it
/// can not be referenced here. See [SCHEMA_CLASS_OAUTH2_FEDERATION].
pub static SCHEMA_CLASS_OAUTH2_FEDERATION_DL14: LazyLock<SchemaClass> =
    LazyLock::new(|| SchemaClass {
        uuid: UUID_SCHEMA_CLASS_OAUTH2_FEDERATION,
        name: EntryClass::OAuth2Federation.into(),
        description: "An upstream OAuth2/OIDC IdP that admin linked accounts log in with"
            .to_string(),
        systemmust: vec![
            Attribute::Name,
            Attribute::OAuth2ClientId,
            Attribute::OAuth2ClientSecret,
            Attribute::OAuth2Issuer,
        ],
        systemmay: vec![
            Attribute::Description,
            Attribute::OAuth2DisplayName,
            Attribute::OAuth2AuthorisationEndpoint,
            Attribute::OAuth2TokenEndpoint,
            Attribute::OAuth2JwksUri,
            Attribute::OAuth2UserinfoEndpoint,
            Attribute::OAuth2RequestScopes,
            Attribute::OAuth2EmailDomain,
            Attribute::OAuth2AutoDiscovery,
            Attribute::OAuth2LinkPolicy,
            Attribute::OAuth2IdpInitiatedEnabled,
            Attribute::OAuth2FederationId,
            Attribute::Image,
        ],
        ..Default::default()
    });

/// The OAuth2 federation class for DL >= 1.11, registered in memory by
/// `crate::schema::kubidm_schema_classes`. It adds the RFC 7662 introspection endpoint,
/// without which a federation login can never verify the subject.
pub static SCHEMA_CLASS_OAUTH2_FEDERATION: LazyLock<SchemaClass> = LazyLock::new(|| {
    let mut class = SCHEMA_CLASS_OAUTH2_FEDERATION_DL14.clone();
    class
        .systemmay
        .push(Attribute::OAuth2TokenIntrospectEndpoint);
    class
});

pub static SCHEMA_CLASS_OAUTH2_LINKED_ACCOUNT: LazyLock<SchemaClass> =
    LazyLock::new(|| SchemaClass {
        uuid: UUID_SCHEMA_CLASS_OAUTH2_LINKED_ACCOUNT,
        name: EntryClass::OAuth2LinkedAccount.into(),
        description: "Marker class for accounts that have linked federated identities".to_string(),
        systemmay: vec![Attribute::OAuth2LinkLocalAccount],
        systemsupplements: vec![EntryClass::OAuth2Account.into()],
        ..Default::default()
    });

// =========================================
// Approval Workflows
// Note: these are not part of the DL14 phase lists. They are registered at every domain
// level through `crate::schema::kubidm_schema_attributes` / `kubidm_schema_classes`.

pub static SCHEMA_ATTR_APPROVAL_POLICY_NAME: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_APPROVAL_POLICY_NAME,
        name: Attribute::ApprovalPolicyName,
        description: "The unique name of an approval policy".to_string(),
        indexed: true,
        unique: true,
        syntax: SyntaxType::Utf8StringIname,
        ..Default::default()
    });

pub static SCHEMA_ATTR_APPROVAL_OPERATION_TYPE: LazyLock<SchemaAttribute> = LazyLock::new(|| {
    SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_APPROVAL_OPERATION_TYPE,
        name: Attribute::ApprovalOperationType,
        description: "The operation types an approval policy covers, or the single operation type of an approval request".to_string(),
        indexed: true,
        multivalue: true,
        syntax: SyntaxType::Utf8StringInsensitiveN,
        ..Default::default()
    }
});

pub static SCHEMA_ATTR_APPROVAL_PATTERN: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_APPROVAL_PATTERN,
        name: Attribute::ApprovalPatternAttr,
        description: "The approval pattern (any_one, majority, all)".to_string(),
        syntax: SyntaxType::Utf8StringInsensitive,
        ..Default::default()
    });

pub static SCHEMA_ATTR_APPROVER: LazyLock<SchemaAttribute> = LazyLock::new(|| SchemaAttribute {
    uuid: UUID_SCHEMA_ATTR_APPROVER,
    name: Attribute::Approver,
    description: "A reference to a user who can approve requests".to_string(),
    indexed: true,
    multivalue: true,
    syntax: SyntaxType::ReferenceUuidN,
    ..Default::default()
});

pub static SCHEMA_ATTR_BACKUP_APPROVER: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_BACKUP_APPROVER,
        name: Attribute::BackupApprover,
        description: "A reference to a backup approver for escalation".to_string(),
        indexed: true,
        multivalue: true,
        syntax: SyntaxType::ReferenceUuidN,
        ..Default::default()
    });

pub static SCHEMA_ATTR_APPROVAL_TIMEOUT: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_APPROVAL_TIMEOUT,
        name: Attribute::ApprovalTimeout,
        description: "The timeout in seconds for approval requests".to_string(),
        syntax: SyntaxType::Uint32,
        ..Default::default()
    });

pub static SCHEMA_ATTR_ESCALATION_TIMEOUT: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_ESCALATION_TIMEOUT,
        name: Attribute::EscalationTimeout,
        description: "The timeout in seconds before escalating to backup approvers".to_string(),
        syntax: SyntaxType::Uint32,
        ..Default::default()
    });

pub static SCHEMA_ATTR_APPROVAL_POLICY_ENABLED: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_APPROVAL_POLICY_ENABLED,
        name: Attribute::ApprovalPolicyEnabled,
        description: "Whether the approval policy is enabled".to_string(),
        syntax: SyntaxType::Boolean,
        ..Default::default()
    });

pub static SCHEMA_CLASS_APPROVAL_POLICY: LazyLock<SchemaClass> = LazyLock::new(|| SchemaClass {
    uuid: UUID_SCHEMA_CLASS_APPROVAL_POLICY,
    name: EntryClass::ApprovalPolicy.into(),
    description: "A policy defining approval requirements for sensitive operations".to_string(),
    systemmust: vec![
        Attribute::ApprovalPolicyName,
        Attribute::ApprovalOperationType,
        Attribute::Approver,
        Attribute::ApprovalPatternAttr,
        Attribute::ApprovalTimeout,
    ],
    systemmay: vec![
        Attribute::Description,
        Attribute::BackupApprover,
        Attribute::EscalationTimeout,
        Attribute::ApprovalPolicyEnabled,
        Attribute::ApprovalPolicyTarget,
    ],
    ..Default::default()
});

pub static SCHEMA_ATTR_APPROVAL_REQUEST_POLICY: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_APPROVAL_REQUEST_POLICY,
        name: Attribute::ApprovalRequestPolicy,
        description: "Reference to the approval policy this request is based on".to_string(),
        indexed: true,
        syntax: SyntaxType::ReferenceUuid,
        ..Default::default()
    });

pub static SCHEMA_ATTR_APPROVAL_TARGET: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_APPROVAL_TARGET,
        name: Attribute::ApprovalTarget,
        description: "Reference to the entry that is the target of the approval request"
            .to_string(),
        indexed: true,
        syntax: SyntaxType::ReferenceUuid,
        ..Default::default()
    });

pub static SCHEMA_ATTR_APPROVAL_REQUESTOR: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_APPROVAL_REQUESTOR,
        name: Attribute::ApprovalRequestor,
        description: "Reference to the user who requested the approval".to_string(),
        indexed: true,
        syntax: SyntaxType::ReferenceUuid,
        ..Default::default()
    });

pub static SCHEMA_ATTR_APPROVAL_STATE: LazyLock<SchemaAttribute> = LazyLock::new(|| {
    SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_APPROVAL_STATE,
        name: Attribute::ApprovalState,
        description: "The current state of an approval request (pending, approved, rejected, expired, cancelled, escalated)".to_string(),
        indexed: true,
        syntax: SyntaxType::Utf8StringInsensitive,
        ..Default::default()
    }
});

pub static SCHEMA_ATTR_APPROVAL_DECISION: LazyLock<SchemaAttribute> = LazyLock::new(|| {
    SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_APPROVAL_DECISION,
        name: Attribute::ApprovalDecision,
        description:
            "One JSON-encoded approval decision (approver, action, time, comment and the approver slots it may fill) of an approval decision record"
                .to_string(),
        // Kubidm: each decision is its own `approval_decision_record` entry, created once
        // and never modified, see `SCHEMA_CLASS_APPROVAL_DECISION_RECORD`. The Json syntax
        // has no value set constructor, so the record is a single-line JSON string.
        syntax: SyntaxType::Utf8String,
        ..Default::default()
    }
});

pub static SCHEMA_ATTR_APPROVAL_ESCALATION_LEVEL: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_APPROVAL_ESCALATION_LEVEL,
        name: Attribute::ApprovalEscalationLevel,
        description: "The current escalation level of an approval request".to_string(),
        syntax: SyntaxType::Uint32,
        ..Default::default()
    });

pub static SCHEMA_ATTR_APPROVAL_EXPIRES: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_APPROVAL_EXPIRES,
        name: Attribute::ApprovalExpires,
        description: "The datetime when this approval request expires".to_string(),
        indexed: true,
        syntax: SyntaxType::DateTime,
        ..Default::default()
    });

pub static SCHEMA_ATTR_APPROVAL_OPERATION_DETAILS: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_APPROVAL_OPERATION_DETAILS,
        name: Attribute::ApprovalOperationDetails,
        description: "JSON-encoded details about the operation requiring approval".to_string(),
        // Kubidm: a JSON object of string keys and values, stored as a single-line string.
        syntax: SyntaxType::Utf8String,
        ..Default::default()
    });

/// Kubidm: what a request is decided against, fixed when it is created. A JSON object
/// with the requester, the approver slots and backup approvers (each a person or a group),
/// the pattern, the number of approved slots required and the escalation timeout.
///
/// The policy's `approver` and `backup_approver` are references, so referential integrity
/// removes a deleted person or group from them. Counting decisions against the live policy
/// would let deleting an approver change the outcome of a request (for example, deleting
/// the only approver who rejected). The snapshot holds plain uuids that referential
/// integrity does not touch, so the outcome is a function of the snapshot and the decision
/// records only.
pub static SCHEMA_ATTR_APPROVAL_QUORUM_SNAPSHOT: LazyLock<SchemaAttribute> = LazyLock::new(|| {
    SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_APPROVAL_QUORUM_SNAPSHOT,
        name: Attribute::ApprovalQuorumSnapshot,
        description: "The approvers, pattern and quorum an approval request is decided against, fixed at creation (JSON)".to_string(),
        syntax: SyntaxType::Utf8String,
        ..Default::default()
    }
});

/// Kubidm: on an approval decision record, the request it decides.
pub static SCHEMA_ATTR_APPROVAL_RECORD_REQUEST: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_APPROVAL_RECORD_REQUEST,
        name: Attribute::ApprovalRecordRequest,
        description: "Reference to the approval request an approval decision record decides"
            .to_string(),
        indexed: true,
        syntax: SyntaxType::ReferenceUuid,
        ..Default::default()
    });

/// Kubidm: just-in-time privileged access, see `server::approval::jit`. Written when a
/// request reaches its approval, and never extended.
pub static SCHEMA_ATTR_APPROVAL_GRANT_UNTIL: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_APPROVAL_GRANT_UNTIL,
        name: Attribute::ApprovalGrantUntil,
        description: "When the membership granted by this approved request ends".to_string(),
        indexed: true,
        syntax: SyntaxType::DateTime,
        ..Default::default()
    });

/// Kubidm: just-in-time privileged access, see `server::approval::jit`. Once present the
/// request can never grant anything (again). It is an attribute of its own, that is only
/// ever added, so that in replication an end always wins over a concurrent approval: a
/// change of `approval_state` could be overwritten by it.
pub static SCHEMA_ATTR_APPROVAL_GRANT_ENDED: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_APPROVAL_GRANT_ENDED,
        name: Attribute::ApprovalGrantEnded,
        description: "When the membership granted by this approved request was ended".to_string(),
        indexed: true,
        syntax: SyntaxType::DateTime,
        ..Default::default()
    });

/// Kubidm: the groups that a just-in-time access policy is bound to, see
/// `server::approval::jit`. Plain uuids rather than references: referential integrity
/// would empty it when the group is deleted, and a policy that is bound to nothing covers
/// every group.
pub static SCHEMA_ATTR_APPROVAL_POLICY_TARGET: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_APPROVAL_POLICY_TARGET,
        name: Attribute::ApprovalPolicyTarget,
        description: "The uuids of the only groups this just-in-time access policy covers"
            .to_string(),
        multivalue: true,
        syntax: SyntaxType::UuidN,
        ..Default::default()
    });

pub static SCHEMA_CLASS_APPROVAL_REQUEST: LazyLock<SchemaClass> = LazyLock::new(|| SchemaClass {
    uuid: UUID_SCHEMA_CLASS_APPROVAL_REQUEST,
    name: EntryClass::ApprovalRequest.into(),
    description: "A request for approval to perform a sensitive operation".to_string(),
    systemmust: vec![Attribute::ApprovalOperationType, Attribute::ApprovalState],
    // Kubidm: the policy, target and requester are optional so that deleting one of them
    // is not blocked by referential integrity. A pending request that lost one of them is
    // invalid: it can not be decided, and the approval sweep expires it.
    systemmay: vec![
        Attribute::ApprovalRequestPolicy,
        Attribute::ApprovalTarget,
        Attribute::ApprovalRequestor,
        // Written once at creation. A request without it is invalid.
        Attribute::ApprovalQuorumSnapshot,
        // Legacy, no longer written or read: decisions are approval decision records.
        Attribute::ApprovalDecision,
        Attribute::ApprovalEscalationLevel,
        Attribute::ApprovalExpires,
        Attribute::ApprovalOperationDetails,
        // Just-in-time privileged access.
        Attribute::ApprovalGrantUntil,
        Attribute::ApprovalGrantEnded,
    ],
    ..Default::default()
});

/// Kubidm: one decision on an approval request.
///
/// Decisions are separate entries rather than values of an attribute of the request. In
/// replication, concurrent changes to the same attribute of an entry on two replicas are
/// resolved by keeping the newer value set, so two approvers deciding on different replicas
/// within one replication interval would lose one of the decisions, even with one value per
/// decision. A merge that unions the values can not be propagated either, since it has no
/// change id of its own. Creating an entry per decision has neither problem: entries with
/// distinct uuids never conflict.
pub static SCHEMA_CLASS_APPROVAL_DECISION_RECORD: LazyLock<SchemaClass> =
    LazyLock::new(|| SchemaClass {
        uuid: UUID_SCHEMA_CLASS_APPROVAL_DECISION_RECORD,
        name: EntryClass::ApprovalDecisionRecord.into(),
        description: "One decision on an approval request".to_string(),
        systemmust: vec![Attribute::ApprovalDecision],
        // The request it decides. Optional so that deleting the request is not blocked
        // by referential integrity; a record without a request is ignored. Records
        // written before `ApprovalRecordRequest` existed used `ApprovalTarget`; it is
        // still allowed so that they stay valid, but no longer read.
        systemmay: vec![Attribute::ApprovalRecordRequest, Attribute::ApprovalTarget],
        ..Default::default()
    });

// =========================================
// Outbound SCIM provisioning (Kubidm extension level 3)
// Note: these are not part of the DL14 phase lists. They are registered at every domain
// level through `crate::schema::kubidm_schema_attributes` / `kubidm_schema_classes`. See
// book/src/developers/designs/outbound_scim.md.

pub static SCHEMA_ATTR_SCIM_TARGET_URL: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_SCIM_TARGET_URL,
        name: Attribute::ScimTargetUrl,
        description: "The SCIM 2.0 base URL of an outbound provisioning target".to_string(),
        syntax: SyntaxType::Url,
        ..Default::default()
    });

/// Never readable through the access controls; set through
/// `QueryServerWriteTransaction::scim_target_set_bearer_token` only.
pub static SCHEMA_ATTR_SCIM_TARGET_BEARER_TOKEN: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_SCIM_TARGET_BEARER_TOKEN,
        name: Attribute::ScimTargetBearerToken,
        description: "The static bearer token presented to an outbound provisioning target"
            .to_string(),
        syntax: SyntaxType::SecretUtf8String,
        ..Default::default()
    });

pub static SCHEMA_ATTR_SCIM_TARGET_SCOPE_GROUP: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_SCIM_TARGET_SCOPE_GROUP,
        name: Attribute::ScimTargetScopeGroup,
        description:
            "A group whose direct and nested members are provisioned to an outbound SCIM target"
                .to_string(),
        multivalue: true,
        indexed: true,
        syntax: SyntaxType::ReferenceUuidN,
        ..Default::default()
    });

pub static SCHEMA_ATTR_SCIM_TARGET_GROUP: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_SCIM_TARGET_GROUP,
        name: Attribute::ScimTargetGroup,
        description: "A group that is pushed to an outbound SCIM target".to_string(),
        multivalue: true,
        indexed: true,
        syntax: SyntaxType::ReferenceUuidN,
        ..Default::default()
    });

pub static SCHEMA_ATTR_SCIM_TARGET_PUSH_SCOPE_GROUPS: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_SCIM_TARGET_PUSH_SCOPE_GROUPS,
        name: Attribute::ScimTargetPushScopeGroups,
        description: "Whether the scope groups of an outbound SCIM target are pushed as groups"
            .to_string(),
        syntax: SyntaxType::Boolean,
        ..Default::default()
    });

pub static SCHEMA_ATTR_SCIM_TARGET_ENABLED: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_SCIM_TARGET_ENABLED,
        name: Attribute::ScimTargetEnabled,
        description: "Whether an outbound SCIM target is provisioned".to_string(),
        syntax: SyntaxType::Boolean,
        ..Default::default()
    });

pub static SCHEMA_ATTR_SCIM_TARGET_DRY_RUN: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_SCIM_TARGET_DRY_RUN,
        name: Attribute::ScimTargetDryRun,
        description: "Whether the changes for an outbound SCIM target are only computed and logged"
            .to_string(),
        syntax: SyntaxType::Boolean,
        ..Default::default()
    });

pub static SCHEMA_ATTR_SCIM_TARGET_DEPROVISION_DELETE: LazyLock<SchemaAttribute> = LazyLock::new(
    || {
        SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_SCIM_TARGET_DEPROVISION_DELETE,
        name: Attribute::ScimTargetDeprovisionDelete,
        description: "Whether users that leave the scope of an outbound SCIM target are deleted instead of deactivated".to_string(),
        syntax: SyntaxType::Boolean,
        ..Default::default()
    }
    },
);

pub static SCHEMA_ATTR_SCIM_TARGET_RECONCILE_INTERVAL: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_SCIM_TARGET_RECONCILE_INTERVAL,
        name: Attribute::ScimTargetReconcileInterval,
        description: "The seconds between full reconciles of an outbound SCIM target".to_string(),
        syntax: SyntaxType::Uint32,
        ..Default::default()
    });

pub static SCHEMA_ATTR_SCIM_TARGET_RECONCILE_REQUEST: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_SCIM_TARGET_RECONCILE_REQUEST,
        name: Attribute::ScimTargetReconcileRequest,
        description:
            "Set to a new random value to ask for a full reconcile of an outbound SCIM target"
                .to_string(),
        syntax: SyntaxType::Uuid,
        ..Default::default()
    });

pub static SCHEMA_ATTR_SCIM_TARGET_LAST_SUCCESS: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_SCIM_TARGET_LAST_SUCCESS,
        name: Attribute::ScimTargetLastSuccess,
        description: "When an outbound SCIM target last had every change applied".to_string(),
        syntax: SyntaxType::DateTime,
        ..Default::default()
    });

pub static SCHEMA_ATTR_SCIM_TARGET_LAST_ERROR: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_SCIM_TARGET_LAST_ERROR,
        name: Attribute::ScimTargetLastError,
        description: "The last error of an outbound SCIM target".to_string(),
        syntax: SyntaxType::Utf8String,
        ..Default::default()
    });

pub static SCHEMA_ATTR_SCIM_TARGET_PENDING: LazyLock<SchemaAttribute> =
    LazyLock::new(|| SchemaAttribute {
        uuid: UUID_SCHEMA_ATTR_SCIM_TARGET_PENDING,
        name: Attribute::ScimTargetPending,
        description: "The number of changes not yet applied to an outbound SCIM target".to_string(),
        syntax: SyntaxType::Uint32,
        ..Default::default()
    });

/// Kubidm: an outbound SCIM 2.0 provisioning target. The status attributes
/// (`scim_target_last_success`, `scim_target_last_error`, `scim_target_pending`) are
/// written by the provisioning node only.
pub static SCHEMA_CLASS_SCIM_PROVISIONING_TARGET: LazyLock<SchemaClass> =
    LazyLock::new(|| SchemaClass {
        uuid: UUID_SCHEMA_CLASS_SCIM_PROVISIONING_TARGET,
        name: EntryClass::ScimProvisioningTarget.into(),
        description: "An outbound SCIM 2.0 provisioning target".to_string(),
        systemmust: vec![Attribute::Name, Attribute::ScimTargetUrl],
        systemmay: vec![
            Attribute::Description,
            Attribute::ScimTargetBearerToken,
            Attribute::ScimTargetScopeGroup,
            Attribute::ScimTargetGroup,
            Attribute::ScimTargetPushScopeGroups,
            Attribute::ScimTargetEnabled,
            Attribute::ScimTargetDryRun,
            Attribute::ScimTargetDeprovisionDelete,
            Attribute::ScimTargetReconcileInterval,
            Attribute::ScimTargetReconcileRequest,
            Attribute::ScimTargetLastSuccess,
            Attribute::ScimTargetLastError,
            Attribute::ScimTargetPending,
        ],
        ..Default::default()
    });
