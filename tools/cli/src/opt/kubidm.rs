use clap::{builder::PossibleValue, Args, Subcommand, ValueEnum};
use kubidm_proto::config::PasswordMinimumStrength;
use kubidm_proto::constants::CLIENT_TOKEN_CACHE;
use kubidm_proto::internal::ImageType;
use kubidm_proto::scim_v1::{
    ScimAsymmetricAlg,
    ScimFilter
};
use std::fmt;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

fn parse_rfc3339(input: &str) -> Result<OffsetDateTime, time::error::Parse> {
    if input == "now" {
        #[allow(clippy::disallowed_methods)]
        // Allowed as this should represent the current time from the callers machine.
        Ok(OffsetDateTime::now_utc())
    } else {
        OffsetDateTime::parse(input, &Rfc3339)
    }
}

/// Kubidm: parse a duration for time-bounded membership: a number of seconds, or a number
/// followed by one of `s`, `m`, `h`, `d` or `w` (for example `90m`, `8h`, `7d`).
fn parse_grant_duration(input: &str) -> Result<u64, String> {
    let input = input.trim();
    let (number, unit) = match input.char_indices().last() {
        Some((idx, c)) if c.is_ascii_alphabetic() => (&input[..idx], c.to_ascii_lowercase()),
        _ => (input, 's'),
    };
    let multiplier: u64 = match unit {
        's' => 1,
        'm' => 60,
        'h' => 60 * 60,
        'd' => 24 * 60 * 60,
        'w' => 7 * 24 * 60 * 60,
        _ => return Err(format!("unknown duration unit '{unit}', expected s, m, h, d or w")),
    };
    let number: u64 = number
        .trim()
        .parse()
        .map_err(|err| format!("invalid duration '{input}': {err}"))?;
    number
        .checked_mul(multiplier)
        .filter(|secs| *secs > 0)
        .ok_or_else(|| format!("invalid duration '{input}': must be positive and not too large"))
}

/// Kubidm: parse a maximum grant duration, which the server stores as 32 bit seconds.
fn parse_max_grant_duration(input: &str) -> Result<u32, String> {
    let secs = parse_grant_duration(input)?;
    u32::try_from(secs).map_err(|_| format!("duration '{input}' is too large"))
}

fn parse_asymmetric_alg(input: &str) -> Result<ScimAsymmetricAlg, &'static str> {
    match input {
        "es384" | "ES384" => Ok(ScimAsymmetricAlg::ES384),
        "es256" | "ES256" => Ok(ScimAsymmetricAlg::ES256),
        "rs256" | "RS256" => Ok(ScimAsymmetricAlg::RS256),
        _ => Err("Invalid algorithm choice. Select from default, es384, es256 or rs256"),
    }
}

#[derive(Debug, Args, Clone)]
pub struct Named {
    pub name: String,
}

#[derive(Debug, Args, Clone)]
pub struct DebugOpt {
    /// Enable debugging of the kubidm tool
    #[clap(short, long, env = "KUBIDM_DEBUG")]
    pub debug: bool,
}

#[derive(Debug, Clone, Copy, Default)]
/// The CLI output mode, either text or json, falls back to text if you ask for something other than text/json
pub enum OutputMode {
    #[default]
    Text,
    Json,
}

impl From<OutputMode> for clap::builder::OsStr {
    fn from(output_mode: OutputMode) -> Self {
        match output_mode {
            OutputMode::Text => "text".into(),
            OutputMode::Json => "json".into(),
        }
    }
}

impl std::str::FromStr for OutputMode {
    type Err = String;
    fn from_str(s: &str) -> Result<OutputMode, std::string::String> {
        match s.to_lowercase().as_str() {
            "text" => Ok(OutputMode::Text),
            "json" => Ok(OutputMode::Json),
            _ => Ok(OutputMode::Text),
        }
    }
}

impl OutputMode {
    pub fn print_message<T>(self, input: T)
    where
        T: serde::Serialize + fmt::Debug + fmt::Display,
    {
        match self {
            OutputMode::Json => {
                println!(
                    "{}",
                    serde_json::to_string(&input).unwrap_or(format!("{input:?}"))
                );
            }
            OutputMode::Text => {
                println!("{input}");
            }
        }
    }

    pub fn print_struct<T>(self, input: T)
    where
        T: serde::Serialize + fmt::Debug,
    {
        match self {
            OutputMode::Json => {
                println!(
                    "{}",
                    serde_json::to_string(&input).unwrap_or(format!("{input:?}"))
                );
            }
            OutputMode::Text => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&input).unwrap_or(format!("{input:?}"))
                );
            }
        }
    }

    pub fn print_vec<T>(self, input: &[T])
    where
        T: serde::Serialize + fmt::Debug + fmt::Display,
    {
        match self {
            OutputMode::Json => {
                println!(
                    "{}",
                    serde_json::to_string(&input).unwrap_or(format!("{input:?}"))
                );
            }
            OutputMode::Text => {
                input.iter().for_each(|ent| println!("{ent}"));
            }
        }
    }
}

#[derive(Debug, Args, Clone)]
pub struct GroupNamedMembers {
    name: String,
    #[clap(required = true, num_args(1..))]
    members: Vec<String>,
}

/// Kubidm: grant a time-bounded (temporary) membership of a group.
#[derive(Debug, Args, Clone)]
#[clap(group(clap::ArgGroup::new("end").required(true).args(["until", "duration"])))]
pub struct GroupGrantTemporaryOpt {
    /// The name of the group
    pub name: String,
    /// The name, spn or uuid of the person, group or service account to grant
    pub member: String,
    /// When the membership ends, as an RFC 3339 datetime (for example 2026-12-31T18:00:00Z)
    #[clap(long = "until", value_parser = parse_rfc3339)]
    pub until: Option<OffsetDateTime>,
    /// How long the membership lasts from its start: seconds, or a number followed by
    /// s, m, h, d or w (for example 8h or 7d)
    #[clap(long = "for", value_parser = parse_grant_duration)]
    pub duration: Option<u64>,
    /// When the membership starts, as an RFC 3339 datetime. Defaults to now.
    #[clap(long = "from", value_parser = parse_rfc3339)]
    pub from: Option<OffsetDateTime>,
}

#[derive(Debug, Args, Clone)]
pub struct GroupPosixOpt {
    name: String,
    #[clap(long)]
    gidnumber: Option<u32>,
}

#[derive(Debug, Subcommand, Clone)]
pub enum GroupPosix {
    /// Show details of a specific posix group
    #[clap(name = "show")]
    Show(Named),
    /// Setup posix group properties, or alter them
    #[clap(name = "set")]
    Set(GroupPosixOpt),
    /// Reset the gidnumber of this group to the generated default
    #[clap(name = "reset-gidnumber")]
    ResetGidnumber { group_id: String },
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum AccountPolicyCredentialType {
    Any,
    Mfa,
    Passkey,
    AttestedPasskey,
}

impl AccountPolicyCredentialType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::Mfa => "mfa",
            Self::Passkey => "passkey",
            Self::AttestedPasskey => "attested_passkey",
        }
    }
}

impl ValueEnum for AccountPolicyCredentialType {
    fn value_variants<'a>() -> &'a [Self] {
        &[Self::Any, Self::Mfa, Self::Passkey, Self::AttestedPasskey]
    }

    fn to_possible_value(&self) -> Option<PossibleValue> {
        Some(self.as_str().into())
    }
}

#[derive(Debug, Subcommand, Clone)]
pub enum GroupAccountPolicyOpt {
    /// Enable account policy for this group
    #[clap(name = "enable")]
    Enable { name: String },
    /// Set the maximum time for session expiry in seconds.
    #[clap(name = "auth-expiry")]
    AuthSessionExpiry { name: String, expiry: u32 },
    /// Set the minimum credential class that members may authenticate with. Valid values
    /// in order of weakest to strongest are: "any" "mfa" "passkey" "attested_passkey".
    #[clap(name = "credential-type-minimum")]
    CredentialTypeMinimum {
        name: String,
        #[clap(value_enum)]
        value: AccountPolicyCredentialType,
    },
    /// Set the minimum character length of new passwords, from 8 to 128. It counts for account and
    /// UNIX passwords. If several groups of an account set one, the largest counts.
    #[clap(name = "password-minimum-length")]
    PasswordMinimumLength { name: String, length: u32 },

    /// Set the maximum time for privilege session expiry in seconds.
    #[clap(name = "privilege-expiry")]
    PrivilegedSessionExpiry { name: String, expiry: u32 },

    /// The WebAuthn attestation CA list that should be enforced
    /// on members of this group. Prevents use of passkeys that are
    /// not in this list. To create this list, use `fido-mds-tool`
    /// from <https://crates.io/crates/fido-mds-tool>
    #[clap(name = "webauthn-attestation-ca-list")]
    WebauthnAttestationCaList {
        name: String,
        attestation_ca_list_json_file: PathBuf,
    },

    /// Sets the maximum number of entries that may be returned in a
    /// search operation.
    #[clap(name = "limit-search-max-results")]
    LimitSearchMaxResults { name: String, maximum: u32 },
    /// Sets the maximum number of entries that are examined during
    /// a partially indexed search. This does not affect fully
    /// indexed searches. If in doubt, set this to 1.5x limit-search-max-results
    #[clap(name = "limit-search-max-filter-test")]
    LimitSearchMaxFilterTest { name: String, maximum: u32 },
    /// Sets whether during login the primary password can be used
    /// as a fallback if no posix password has been defined
    #[clap(name = "allow-primary-cred-fallback")]
    AllowPrimaryCredFallback {
        name: String,
        #[clap(name = "allow", action = clap::ArgAction::Set)]
        allow: bool,
    },

    /// Reset the maximum time for session expiry to its default value
    #[clap(name = "reset-auth-expiry")]
    ResetAuthSessionExpiry { name: String },
    /// Reset the minimum character length of passwords to its default value: 10 if the account
    /// needs a second factor, otherwise 15.
    #[clap(name = "reset-password-minimum-length")]
    ResetPasswordMinimumLength { name: String },
    /// Reset the maximum time for privilege session expiry to its default value.
    #[clap(name = "reset-privilege-expiry")]
    ResetPrivilegedSessionExpiry { name: String },
    /// Reset the WebAuthn attestation CA list to its default value
    /// allowing any passkey to be used by members of this group.
    #[clap(name = "reset-webauthn-attestation-ca-list")]
    ResetWebauthnAttestationCaList { name: String },
    /// Reset the search maximum results limit to its default value.
    #[clap(name = "reset-limit-search-max-results")]
    ResetLimitSearchMaxResults { name: String },
    /// Reset the max filter test limit to its default value.
    #[clap(name = "reset-limit-search-max-filter-test")]
    ResetLimitSearchMaxFilterTest { name: String },
}

#[derive(Debug, Subcommand, Clone)]
pub enum GroupOpt {
    /// List all groups
    #[clap(name = "list")]
    List,
    /// View a specific group
    #[clap(name = "get")]
    Get(Named),
    /// Search a group by name
    #[clap(name = "search")]
    Search {
        /// The name of the group
        name: String,
    },
    /// Create a new group
    #[clap(name = "create")]
    Create {
        /// The name of the group
        name: String,
        /// Optional name/spn of a group that have entry manager rights over this group.
        #[clap(value_parser = clap::builder::NonEmptyStringValueParser::new())]
        entry_managed_by: Option<String>,
    },
    /// Create a rule-based (dynamic) group: its members are the entries that match the rule.
    /// Members of idm_dyngroup_admins may do this.
    #[clap(name = "create-dynamic")]
    CreateDynamic {
        /// The name of the group
        name: String,
        /// The rule, a JSON filter such as '{"eq":["class","person"]}'
        rule: String,
        /// Optional name/spn of a group that have entry manager rights over this group.
        #[clap(value_parser = clap::builder::NonEmptyStringValueParser::new())]
        entry_managed_by: Option<String>,
    },
    /// Replace the rule of a rule-based (dynamic) group
    #[clap(name = "set-rule")]
    SetRule {
        /// The name of the group
        name: String,
        /// The rule, a JSON filter such as '{"eq":["class","person"]}'
        rule: String,
    },
    /// Delete a group
    #[clap(name = "delete")]
    Delete(Named),
    /// List the members of a group
    #[clap(name = "list-members")]
    ListMembers(Named),
    /// Set the exact list of members that this group should contain, removing any not listed in the
    /// set operation.
    #[clap(name = "set-members")]
    SetMembers(GroupNamedMembers),
    /// Set the exact list of mail addresses that this group is associated with. The first
    /// mail address in the list is the `primary` and the remainder are aliases. Setting
    /// an empty list will clear the mail attribute.
    #[clap(name = "set-mail")]
    SetMail { name: String, mail: Vec<String> },
    /// Set the description of this group. If no description is provided, the value is cleared
    #[clap(name = "set-description")]
    SetDescription {
        name: String,
        description: Option<String>,
    },
    /// Set a new entry-managed-by for this group.
    #[clap(name = "set-entry-manager")]
    SetEntryManagedBy {
        /// The name of the group
        name: String,
        /// Optional name/spn of a group that have entry manager rights over this group.
        entry_managed_by: String,
    },
    /// Rename an existing group
    #[clap(name = "rename")]
    Rename {
        /// The name of the group
        name: String,
        /// The new name of the group
        new_name: String,
    },
    /// Delete all members of a group.
    #[clap(name = "purge-members")]
    PurgeMembers(Named),
    /// Add new members to a group
    #[clap(name = "add-members")]
    AddMembers(GroupNamedMembers),
    /// Remove the named members from this group
    #[clap(name = "remove-members")]
    RemoveMembers(GroupNamedMembers),
    /// Manage posix extensions for this group allowing groups to be used on unix/linux systems
    #[clap(name = "posix")]
    Posix {
        #[clap(subcommand)]
        commands: GroupPosix,
    },
    /// Manage the policies that apply to members of this group.
    #[clap(name = "account-policy")]
    AccountPolicy {
        #[clap(subcommand)]
        commands: GroupAccountPolicyOpt,
    },
    /// Allow temporary (time-bounded) memberships of this group, and optionally set the
    /// longest time a single grant may cover. Without a maximum, grants are capped at 90 days.
    #[clap(name = "enable-temporary")]
    EnableTemporary {
        /// The name of the group
        name: String,
        /// The maximum duration of a grant: seconds, or a number followed by s, m, h, d or w
        #[clap(long = "max", value_parser = parse_max_grant_duration)]
        max: Option<u32>,
    },
    /// Grant a temporary (time-bounded) membership of this group, replacing any existing
    /// temporary membership of the same member.
    #[clap(name = "grant-temporary")]
    GrantTemporary(GroupGrantTemporaryOpt),
    /// Revoke the temporary membership of a member of this group.
    #[clap(name = "revoke-temporary")]
    RevokeTemporary {
        /// The name of the group
        name: String,
        /// The name, spn or uuid of the member
        member: String,
    },
    /// List the temporary memberships of this group.
    #[clap(name = "list-temporary")]
    ListTemporary(Named),
}

#[derive(Clone, Debug, ValueEnum)]
pub enum GraphType {
    Graphviz,
    Mermaid,
    MermaidElk,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, ValueEnum)]
pub enum ObjectType {
    Group,
    BuiltinGroup,
    ServiceAccount,
    Person,
}

#[derive(Debug, Args, Clone)]
pub struct GraphCommonOpt {
    #[arg(value_enum)]
    pub graph_type: GraphType,
    #[clap()]
    pub filter: Vec<ObjectType>,
}

#[derive(Debug, Args, Clone)]
pub struct AccountCommonOpt {
    #[clap()]
    account_id: String,
}

#[derive(Debug, Args, Clone)]
pub struct AccountNamedOpt {
    #[clap(flatten)]
    aopts: AccountCommonOpt,
}

#[derive(Debug, Args, Clone)]
pub struct AccountNamedExpireDateTimeOpt {
    #[clap(flatten)]
    aopts: AccountCommonOpt,
    #[clap(name = "datetime", verbatim_doc_comment)]
    /// This accepts multiple options:
    /// - An RFC3339 time of the format "YYYY-MM-DDTHH:MM:SS+TZ", "2020-09-25T11:22:02+10:00"
    /// - One of "any", "clear" or "never" to remove account expiry.
    /// - "epoch" to set the expiry to the UNIX epoch
    /// - "now" to expire immediately (this will affect authentication with Kubidm, but external systems may not be aware of the change until next time it's validated, typically ~15 minutes)
    datetime: String,
}

#[derive(Debug, Args, Clone)]
pub struct AccountNamedValidDateTimeOpt {
    #[clap(flatten)]
    aopts: AccountCommonOpt,
    #[clap(name = "datetime")]
    /// An rfc3339 time of the format "YYYY-MM-DDTHH:MM:SS+TZ", "2020-09-25T11:22:02+10:00"
    /// or the word "any", "clear" to remove valid from enforcement.
    datetime: String,
}

#[derive(Debug, Args, Clone)]
pub struct AccountNamedTagOpt {
    #[clap(flatten)]
    aopts: AccountCommonOpt,
    #[clap(name = "tag")]
    tag: String,
}

#[derive(Debug, Args, Clone)]
pub struct AccountNamedTagPkOpt {
    #[clap(flatten)]
    aopts: AccountCommonOpt,
    #[clap(name = "tag")]
    tag: String,
    #[clap(name = "pubkey")]
    pubkey: String,
}

#[derive(Debug, Args, Clone)]
/// Command-line options for account credential use-reset-token
pub struct UseResetTokenOpt {
    #[clap(name = "token")]
    token: String,
}

#[derive(Debug, Args, Clone)]
pub struct AccountCreateOpt {
    #[clap(flatten)]
    aopts: AccountCommonOpt,
    #[clap(name = "display-name")]
    display_name: String,
}

#[derive(Debug, Subcommand, Clone)]
pub enum AccountCredential {
    /// Show the status of this accounts credentials.
    #[clap(name = "status")]
    Status(AccountNamedOpt),
    /// Interactively update/change the credentials for an account
    #[clap(name = "update")]
    Update(AccountNamedOpt),
    /// Using a reset token, interactively reset credentials for a user
    #[clap(name = "use-reset-token")]
    UseResetToken(UseResetTokenOpt),
    /// Create a reset token that can be given to another person so they can
    /// recover or reset their account credentials.
    #[clap(name = "create-reset-token")]
    CreateResetToken {
        #[clap(flatten)]
        aopts: AccountCommonOpt,

        /// Optionally set how many seconds the reset token should be valid for.
        /// Default: 3600 seconds
        #[clap(long)]
        ttl: Option<u32>,
    },
    /// Send a reset token to the account's email so that the user may
    /// recover or reset their account credentials.
    #[clap(name = "send-reset-token")]
    SendResetToken {
        account_id: String,

        /// Optionally set how many seconds the reset token should be valid for.
        /// Default: 3600 seconds
        #[clap(long)]
        ttl: Option<u64>,

        /// Optionally specify the email the token should be sent to. This email address
        /// must exist on the account for the reset to be sent.
        alternate_email: Option<String>,
    },
    /// Reset the softlocks on this account. This applies to all credentials of the account.
    #[clap(name = "softlock-reset")]
    SoftlockReset {
        account_id: String,
        #[clap(name = "datetime", default_value = "now", verbatim_doc_comment)]
        /// This accepts multiple options:
        /// - An RFC3339 time of the format "YYYY-MM-DDTHH:MM:SS+TZ", "2020-09-25T11:22:02+10:00"
        /// - "now" to reset immediately
        datetime: String,
    }
}

/// RADIUS secret management
#[derive(Debug, Subcommand, Clone)]
pub enum AccountRadius {
    /// Show the RADIUS secret for a user.
    #[clap(name = "show-secret")]
    Show(AccountNamedOpt),
    /// Generate a randomized RADIUS secret for a user.
    #[clap(name = "generate-secret")]
    Generate(AccountNamedOpt),
    #[clap(name = "delete-secret")]
    /// Remove the configured RADIUS secret for the user.
    DeleteSecret(AccountNamedOpt),
}

#[derive(Debug, Args, Clone)]
pub struct AccountPosixOpt {
    #[clap(flatten)]
    aopts: AccountCommonOpt,
    #[clap(long)]
    gidnumber: Option<u32>,
    #[clap(long, value_parser = clap::builder::NonEmptyStringValueParser::new())]
    /// Set the user's login shell
    shell: Option<String>,
}

#[derive(Debug, Subcommand, Clone)]
pub enum PersonPosix {
    #[clap(name = "show")]
    Show(AccountNamedOpt),
    #[clap(name = "set")]
    Set(AccountPosixOpt),
    #[clap(name = "set-password")]
    SetPassword(AccountNamedOpt),
    /// Reset the gidnumber of this person to the generated default
    #[clap(name = "reset-gidnumber")]
    ResetGidnumber { account_id: String },
}

#[derive(Debug, Subcommand, Clone)]
pub enum PersonApplicationOpt {
    Create {
        name: String,
        application_uuid: Uuid,
        label: String,
    },
    Delete {
        name: String,
        password_id: Uuid,
    }
}

#[derive(Debug, Subcommand, Clone)]
pub enum ServiceAccountPosix {
    #[clap(name = "show")]
    Show(AccountNamedOpt),
    #[clap(name = "set")]
    Set(AccountPosixOpt),
    /// Reset the gidnumber of this service account to the generated default
    #[clap(name = "reset-gidnumber")]
    ResetGidnumber { account_id: String },
}

#[derive(Debug, Args, Clone)]
pub struct PersonUpdateOpt {
    #[clap(flatten)]
    aopts: AccountCommonOpt,
    #[clap(long, short, help = "Set the legal name for the person. Giving an empty string clears the attribute.",
    value_parser = clap::builder::StringValueParser::new())]
    legalname: Option<String>,
    #[clap(long, short, help = "Set the account name for the person.",
    value_parser = clap::builder::NonEmptyStringValueParser::new())]
    newname: Option<String>,
    #[clap(long, short = 'i', help = "Set the display name for the person.",
    value_parser = clap::builder::NonEmptyStringValueParser::new())]
    displayname: Option<String>,
    #[clap(
        long,
        short,
        help = "Set the mail address, can be set multiple times for multiple addresses. The first listed mail address is the 'primary'"
    )]
    mail: Option<Vec<String>>,
}

#[derive(Debug, Subcommand, Clone)]
pub enum AccountSsh {
    #[clap(name = "list-publickeys")]
    List(AccountNamedOpt),
    #[clap(name = "add-publickey")]
    Add(AccountNamedTagPkOpt),
    #[clap(name = "delete-publickey")]
    Delete(AccountNamedTagOpt),
}

#[derive(Debug, Subcommand, Clone)]
pub enum AccountValidity {
    /// Show an accounts validity window
    #[clap(name = "show")]
    Show(AccountNamedOpt),
    /// Set an accounts expiry time
    #[clap(name = "expire-at")]
    ExpireAt(AccountNamedExpireDateTimeOpt),
    /// Set an account valid from time
    #[clap(name = "begin-from")]
    BeginFrom(AccountNamedValidDateTimeOpt),
}

#[derive(Debug, Subcommand, Clone)]
pub enum AccountCertificate {
    #[clap(name = "status")]
    Status { account_id: String },
    #[clap(name = "create")]
    Create {
        account_id: String,
        certificate_path: PathBuf,
    },
}

#[derive(Debug, Subcommand, Clone)]
pub enum AccountUserAuthToken {
    /// Show the status of logged in sessions associated to this account.
    #[clap(name = "status")]
    Status(AccountNamedOpt),
    /// Destroy / revoke a session for this account. Access to the
    /// session (user auth token) is NOT required, only the uuid of the session.
    #[clap(name = "destroy")]
    Destroy {
        #[clap(flatten)]
        aopts: AccountCommonOpt,

        /// The UUID of the token to destroy.
        #[clap(name = "session-id")]
        session_id: Uuid,
    },
}

/// Kubidm: a value that names a person at an identity provider. It is compared exactly, so
/// stray whitespace would give a link that can't be used.
fn parse_provider_identity(input: &str) -> Result<String, &'static str> {
    if input.is_empty() {
        Err("must not be empty")
    } else if input.chars().any(char::is_control) {
        Err("must not contain control characters, such as a tab or a line break")
    } else if input.trim() != input {
        Err("must not start or end with whitespace")
    } else {
        Ok(input.to_string())
    }
}

/// Kubidm: a subject can start with `-`, so clap takes whatever follows `--subject` as its
/// value. Refuses what reads as an option, so that a forgotten subject never links one.
fn parse_provider_subject(input: &str) -> Result<String, &'static str> {
    let short_option = matches!(input.as_bytes(), [b'-', c] if c.is_ascii_alphabetic());
    let long_option = input.strip_prefix("--").is_some_and(|rest| {
        rest.chars()
            .take_while(|c| *c != '=')
            .all(|c| c.is_ascii_lowercase() || c == '-')
    });
    if short_option || long_option {
        Err("reads as an option, not as a subject")
    } else {
        parse_provider_identity(input)
    }
}

// Kubidm: the sign-in provider link of a person.
#[derive(Debug, Subcommand, Clone)]
pub enum PersonFederationOpt {
    /// Show which sign-in provider a person is linked to
    #[clap(name = "show")]
    Show(AccountNamedOpt),
    /// Link a person to their account at a sign-in provider. An existing link is never
    /// replaced, unlink first.
    #[clap(name = "link")]
    Link {
        #[clap(flatten)]
        aopts: AccountCommonOpt,
        /// The name of the federation
        federation: String,
        /// The person's subject (the `sub` claim) at the provider
        #[clap(long, allow_hyphen_values = true, value_parser = parse_provider_subject)]
        subject: String,
        /// The name the person signs in with at the provider, sent to it as `login_hint`
        #[clap(long, value_parser = parse_provider_identity)]
        login_name: String,
    },
    /// Remove the link of a person to their sign-in provider
    #[clap(name = "unlink")]
    Unlink(AccountNamedOpt),
}

#[derive(Debug, Subcommand, Clone)]
pub enum PersonOpt {
    /// Manage the credentials this person uses for authentication
    #[clap(name = "credential")]
    Credential {
        #[clap(subcommand)]
        commands: AccountCredential,
    },
    /// Manage radius access for this person
    #[clap(name = "radius")]
    Radius {
        #[clap(subcommand)]
        commands: AccountRadius,
    },
    /// Manage posix extensions for this person allowing access to unix/linux systems
    #[clap(name = "posix")]
    Posix {
        #[clap(subcommand)]
        commands: PersonPosix,
    },
    /// Manage sessions (user auth tokens) associated to this person.
    #[clap(name = "session")]
    Session {
        #[clap(subcommand)]
        commands: AccountUserAuthToken,
    },
    /// Manage ssh public key's associated to this person
    #[clap(name = "ssh")]
    Ssh {
        #[clap(subcommand)]
        commands: AccountSsh,
    },
    /// List all persons
    #[clap(name = "list")]
    List,
    /// View a specific person
    #[clap(name = "get")]
    Get(AccountNamedOpt),
    /// Search persons by name
    #[clap(name = "search")]
    Search { account_id: String },
    /// Update a specific person's attributes
    #[clap(name = "update")]
    Update(PersonUpdateOpt),
    /// Create a new person's account
    #[clap(name = "create")]
    Create(AccountCreateOpt),
    /// Delete a person's account
    #[clap(name = "delete")]
    Delete(AccountNamedOpt),
    /// Manage a person's account validity, such as expiry time (account lock/unlock)
    #[clap(name = "validity")]
    Validity {
        #[clap(subcommand)]
        commands: AccountValidity,
    },

    /// Manage the external sign-in provider this person is linked to
    #[clap(name = "federation")]
    Federation {
        #[clap(subcommand)]
        commands: PersonFederationOpt,
    },

    /// Manage applications this person can access
    #[clap(name = "applications")]
    Application {
        #[clap(subcommand)]
        commands: PersonApplicationOpt,
    },

    #[clap(name = "certificate", hide = true)]
    Certificate {
        #[clap(subcommand)]
        commands: AccountCertificate,
    },
}

#[derive(Debug, Subcommand, Clone)]
pub enum ServiceAccountCredential {
    /// Show the status of this accounts password
    #[clap(name = "status")]
    Status(AccountNamedOpt),
    /// Reset and generate a new service account password. This password can NOT
    /// be used with the LDAP interface.
    #[clap(name = "generate")]
    GeneratePw(AccountNamedOpt),
}

#[derive(Debug, Subcommand, Clone)]
pub enum ServiceAccountApiToken {
    /// Show the status of api tokens associated to this service account.
    #[clap(name = "status")]
    Status(AccountNamedOpt),
    /// Generate a new api token for this service account.
    #[clap(name = "generate", visible_aliases = &["create"])]
    Generate {
        #[clap(flatten)]
        aopts: AccountCommonOpt,

        /// A string describing the token. This is not used to identify the token, it is only
        /// for human description of the tokens purpose.
        #[clap(name = "label")]
        label: String,
        #[clap(name = "expiry")]
        /// An optional rfc3339 time of the format "YYYY-MM-DDTHH:MM:SS+TZ", "2020-09-25T11:22:02+10:00".
        /// After this time the api token will no longer be valid.
        #[clap(value_parser = clap::builder::NonEmptyStringValueParser::new())]
        expiry: Option<String>,
        /// Generate this token with read-write permissions - default is read-only
        #[clap(short = 'w', long = "readwrite")]
        read_write: bool,

        /// Generate the token in a compact form (less than 128 ascii chars) to account for
        /// systems that may have length limits on tokens/credentials. This format of token
        /// after creation *may* not be valid on all servers until replication converges. It
        /// is recommended you use non-compact tokens unless you have a system that has
        /// limits on credential lengths.
        #[clap(short = 'c', long = "compact")]
        compact: bool,
    },
    /// Destroy / revoke an api token from this service account. Access to the
    /// token is NOT required, only the tag/uuid of the token.
    #[clap(name = "destroy")]
    Destroy {
        #[clap(flatten)]
        aopts: AccountCommonOpt,

        /// The UUID of the token to destroy.
        #[clap(name = "token-id")]
        token_id: Uuid,
    },
}

#[derive(Debug, Args, Clone)]
pub struct ServiceAccountUpdateOpt {
    #[clap(flatten)]
    aopts: AccountCommonOpt,
    #[clap(long, short, help = "Set the account name for the service account.",
    value_parser = clap::builder::NonEmptyStringValueParser::new())]
    newname: Option<String>,
    #[clap(
        long,
        short = 'i',
        help = "Set the display name for the service account.",
        value_parser = clap::builder::NonEmptyStringValueParser::new()
    )]
    displayname: Option<String>,
    #[clap(
        long,
        short = 'e',
        help = "Set the entry manager for the service account.",
        value_parser = clap::builder::NonEmptyStringValueParser::new()
    )]
    entry_managed_by: Option<String>,
    #[clap(
        long,
        short,
        help = "Set the mail address, can be set multiple times for multiple addresses. The first listed mail address is the 'primary'"
    )]
    mail: Option<Vec<String>>,
}

#[derive(Debug, Subcommand, Clone)]
pub enum ServiceAccountOpt {
    /// Manage the generated password of this service account.
    #[clap(name = "credential")]
    Credential {
        #[clap(subcommand)]
        commands: ServiceAccountCredential,
    },
    /// Manage api tokens associated to this service account.
    #[clap(name = "api-token")]
    ApiToken {
        #[clap(subcommand)]
        commands: ServiceAccountApiToken,
    },
    /// Manage posix extensions for this service account allowing access to unix/linux systems
    #[clap(name = "posix")]
    Posix {
        #[clap(subcommand)]
        commands: ServiceAccountPosix,
    },
    /// Manage sessions (user auth tokens) associated to this service account.
    #[clap(name = "session")]
    Session {
        #[clap(subcommand)]
        commands: AccountUserAuthToken,
    },
    /// Manage ssh public key's associated to this person
    #[clap(name = "ssh")]
    Ssh {
        #[clap(subcommand)]
        commands: AccountSsh,
    },
    /// List all service accounts
    #[clap(name = "list")]
    List,
    /// View a specific service account
    #[clap(name = "get")]
    Get(AccountNamedOpt),
    /// Create a new service account
    #[clap(name = "create")]
    Create {
        #[clap(flatten)]
        aopts: AccountCommonOpt,
        #[clap(name = "display-name")]
        display_name: String,
        #[clap(name = "entry-managed-by")]
        entry_managed_by: String,
    },
    /// Update a specific service account's attributes
    #[clap(name = "update")]
    Update(ServiceAccountUpdateOpt),
    /// Delete a service account
    #[clap(name = "delete")]
    Delete(AccountNamedOpt),
    /// Manage a service account validity, such as expiry time (account lock/unlock)
    #[clap(name = "validity")]
    Validity {
        #[clap(subcommand)]
        commands: AccountValidity,
    },
    /// (Deprecated - due for removal in v1.1.0-15) - Convert a service account into a person. This is used during the alpha.9
    /// to alpha.10 migration to "fix up" accounts that were not previously marked
    /// as persons.
    #[clap(name = "into-person")]
    IntoPerson(AccountNamedOpt),
}

#[derive(Debug, Subcommand, Clone)]
pub enum RecycleOpt {
    #[clap(name = "list")]
    /// List objects that are in the recycle bin
    List,
    #[clap(name = "get")]
    /// Display an object from the recycle bin
    Get(Named),
    #[clap(name = "revive")]
    /// Revive a recycled object into a live (accessible) state - this is the opposite of "delete"
    Revive(Named),
}

#[derive(Debug, Args, Clone)]
pub struct LoginOpt {}

#[derive(Debug, Args, Clone)]
pub struct LogoutOpt {
    #[clap(short, long)]
    /// Do not send a logout request to the server - only remove the session token locally.
    local_only: bool,
}

#[derive(Debug, Subcommand, Clone)]
pub enum SessionOpt {
    #[clap(name = "list")]
    /// List current active sessions
    List,
    #[clap(name = "cleanup")]
    /// Remove sessions that have expired or are invalid.
    Cleanup,
}

#[derive(Debug, Subcommand, Clone)]
pub enum RawOpt {
    #[clap(name = "search")]
    Search {
        /// "class eq \"object\""
        filter: ScimFilter
    },
    #[clap(name = "create")]
    Create {
        file: PathBuf
    },
    #[clap(name = "update")]
    Update {
        file: PathBuf
    },
    #[clap(name = "delete")]
    Delete {
        id: String
    },
}

#[derive(Debug, Subcommand, Clone)]
pub enum SelfOpt {
    /// Use the identify user feature
    #[clap(name = "identify-user")]
    IdentifyUser,
    /// Show the current authenticated user's identity
    Whoami,
}

#[derive(Debug, Args, Clone)]
pub struct Oauth2SetDisplayname {
    #[clap(flatten)]
    nopt: Named,
    #[clap(name = "displayname")]
    displayname: String,
}

#[derive(Debug, Args, Clone)]
pub struct Oauth2SetImplicitScopes {
    #[clap(flatten)]
    nopt: Named,
    #[clap(name = "scopes")]
    scopes: Vec<String>,
}

#[derive(Debug, Args, Clone)]
pub struct Oauth2CreateScopeMapOpt {
    #[clap(flatten)]
    nopt: Named,
    #[clap(name = "group")]
    group: String,
    #[clap(name = "scopes", required = true, num_args=1.. )]
    scopes: Vec<String>,
}

#[derive(Debug, Args, Clone)]
pub struct Oauth2DeleteScopeMapOpt {
    #[clap(flatten)]
    nopt: Named,
    #[clap(name = "group")]
    group: String,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Oauth2ClaimMapJoin {
    Csv,
    Ssv,
    Array,
}

impl Oauth2ClaimMapJoin {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Ssv => "ssv",
            Self::Array => "array",
        }
    }
}

impl ValueEnum for Oauth2ClaimMapJoin {
    fn value_variants<'a>() -> &'a [Self] {
        &[Self::Csv, Self::Ssv, Self::Array]
    }

    fn to_possible_value(&self) -> Option<PossibleValue> {
        Some(self.as_str().into())
    }
}

#[derive(Debug, Subcommand, Clone)]
pub enum ApplicationOpt {
    #[clap(name = "list")]
    /// List all configured applications
    List,

    #[clap(name = "get")]
    /// Display a configured application
    Get {
        #[clap(name = "name")]
        name: String,
    },

    #[clap(name = "create")]
    /// Create a new application.
    Create {
        #[clap(name = "name")]
        name: String,

        #[clap(name = "displayname")]
        displayname: String,

        #[clap(name = "linked_group")]
        linked_group: String,
    },

    #[clap(name = "delete")]
    /// Delete an existing application.
    Delete {
        #[clap(name = "name")]
        name: String,
    },
}

#[derive(Debug, Subcommand, Clone)]
pub enum Oauth2Opt {
    #[clap(name = "list")]
    /// List all configured oauth2 clients
    List,
    #[clap(name = "get")]
    /// Display a selected oauth2 client
    Get(Named),
    // #[clap(name = "set")]
    // /// Set options for a selected oauth2 client
    // Set(),
    #[clap(name = "create")]
    /// Create a new oauth2 confidential client that is protected by basic auth.
    CreateBasic {
        #[clap(name = "name")]
        name: String,
        #[clap(name = "displayname")]
        displayname: String,
        #[clap(name = "origin")]
        origin: String,
    },
    #[clap(name = "create-public")]
    /// Create a new OAuth2 public client that requires PKCE. You should prefer
    /// using confidential client types if possible over public ones.
    ///
    /// Public clients have many limitations and can not access all API's of OAuth2. For
    /// example rfc7662 token introspection requires client authentication.
    CreatePublic {
        #[clap(name = "name")]
        name: String,
        #[clap(name = "displayname")]
        displayname: String,
        #[clap(name = "origin")]
        origin: String,
    },
    #[clap(name = "update-scope-map", visible_aliases=&["create-scope-map"])]
    /// Update or add a new mapping from a group to scopes that it provides to members
    UpdateScopeMap(Oauth2CreateScopeMapOpt),
    #[clap(name = "delete-scope-map")]
    /// Remove a mapping from groups to scopes
    DeleteScopeMap(Oauth2DeleteScopeMapOpt),

    #[clap(name = "update-sup-scope-map", visible_aliases=&["create-sup-scope-map"])]
    /// Update or add a new mapping from a group to scopes that it provides to members
    UpdateSupScopeMap(Oauth2CreateScopeMapOpt),
    #[clap(name = "delete-sup-scope-map")]
    /// Remove a mapping from groups to scopes
    DeleteSupScopeMap(Oauth2DeleteScopeMapOpt),

    #[clap(name = "update-claim-map", visible_aliases=&["create-claim-map"])]
    /// Update or add a new mapping from a group to custom claims that it provides to members
    UpdateClaimMap {
        name: String,
        claim_name: String,
        group: String,
        values: Vec<String>,
    },
    #[clap(name = "update-claim-map-join")]
    UpdateClaimMapJoin {
        name: String,
        claim_name: String,
        /// The join strategy. Valid values are csv (comma separated value), ssv (space
        /// separated value) and array.
        join: Oauth2ClaimMapJoin,
    },
    #[clap(name = "delete-claim-map")]
    /// Remove a mapping from groups to a custom claim
    DeleteClaimMap {
        name: String,
        claim_name: String,
        group: String,
    },
    #[clap(name = "set-tags")]
    /// Set metadata tags for this OAuth2 service that can be searched by users
    SetTags {
        name: String,
        tags: Vec<String>
    },
    #[clap(name = "reset-basic-secret")]
    /// Reset the client basic secret. You will need to update your client after
    /// executing this.
    ResetSecrets(Named),
    #[clap(name = "show-basic-secret")]
    /// Show the associated basic secret for this client
    ShowBasicSecret(Named),
    #[clap(name = "delete")]
    /// Delete a oauth2 client
    Delete(Named),
    /// Set a new display name for a client
    #[clap(name = "set-displayname")]
    SetDisplayname(Oauth2SetDisplayname),
    /// Set a new name for this client. You will need to update
    /// your integrated applications after this so that they continue to
    /// function correctly.
    #[clap(name = "set-name")]
    SetName {
        #[clap(flatten)]
        nopt: Named,
        #[clap(name = "newname")]
        name: String,
    },

    /// The landing URL is the default origin of the OAuth2 client. Additionally, this landing
    /// URL is the target when Kubidm redirects the user from the apps listing page.
    #[clap(name = "set-landing-url")]
    SetLandingUrl {
        #[clap(flatten)]
        nopt: Named,
        #[clap(name = "landing-url")]
        url: Url,
    },
    /// The image presented on the Kubidm Apps Listing page for an OAuth2 resource server.
    #[clap(name = "set-image")]
    SetImage {
        #[clap(flatten)]
        nopt: Named,
        #[clap(name = "file-path")]
        /// A local file path to an image to use as the icon for this OAuth2 client.
        path: PathBuf,
        #[clap(name = "image-type")]
        /// The type of image being uploaded.
        image_type: Option<ImageType>,
    },
    /// Removes the custom image previously set.
    #[clap(name = "remove-image")]
    RemoveImage(Named),

    /// Set the refresh token expiry in seconds. An empty value will reset the value to default.
    #[clap(name = "set-refresh-token-expiry")]
    SetRefreshTokenExpiry {
        name: String,
        expiry: Option<u32>,
    },

    /// Add a supplemental URL as a redirection target. For example a phone app
    /// may use a redirect URL such as `app://my-cool-app` to trigger a native
    /// redirection event out of a browser.
    #[clap(name = "add-redirect-url")]
    AddOrigin {
        name: String,
        #[clap(name = "url")]
        origin: Url,
    },

    /// Remove a supplemental redirect URL from the OAuth2 client configuration.
    #[clap(name = "remove-redirect-url")]
    RemoveOrigin {
        name: String,
        #[clap(name = "url")]
        origin: Url,
    },
    #[clap(name = "enable-pkce")]
    /// Enable PKCE on this oauth2 client. This defaults to being enabled.
    EnablePkce(Named),
    /// Disable PKCE on this oauth2 client to work around insecure clients that
    /// may not support it. You should request the client to enable PKCE!
    #[clap(name = "warning-insecure-client-disable-pkce")]
    DisablePkce(Named),
    /// Set the asymmetric signing algorithm used by OpenID ID Tokens and RFC 9068 JWTs
    /// (deprecated). Setting no value will restore a safe default option.
    SetAsymmetricAlgorithm {
        name: String,
        #[clap(value_parser = parse_asymmetric_alg)]
        alg: Option<ScimAsymmetricAlg>,
    },
    /// Enable strict validation of redirect URLs. Previously redirect URLs only
    /// validated the origin of the URL matched. When enabled, redirect URLs must
    /// match exactly.
    #[clap(name = "enable-strict-redirect-url")]
    EnableStrictRedirectUri { name: String },
    #[clap(name = "disable-strict-redirect-url")]
    DisableStrictRedirectUri { name: String },
    #[clap(name = "enable-localhost-redirects")]
    /// Allow public clients to redirect to localhost.
    EnablePublicLocalhost { name: String },
    /// Disable public clients redirecting to localhost.
    #[clap(name = "disable-localhost-redirects")]
    DisablePublicLocalhost { name: String },
    /// Use the 'name' attribute instead of 'spn' for the preferred_username
    #[clap(name = "prefer-short-username")]
    PreferShortUsername(Named),
    /// Use the 'spn' attribute instead of 'name' for the preferred_username
    #[clap(name = "prefer-spn-username")]
    PreferSPNUsername(Named),
    #[cfg(feature = "dev-oauth2-device-flow")]
    /// Enable OAuth2 Device Flow authentication
    DeviceFlowEnable(Named),
    #[cfg(feature = "dev-oauth2-device-flow")]
    /// Disable OAuth2 Device Flow authentication
    DeviceFlowDisable(Named),
    /// Rotate the signing and encryption keys used by this client. The rotation
    /// will occur at the specified time of the format "YYYY-MM-DDTHH:MM:SS+TZ", "2020-09-25T11:22:02+10:00"
    /// or immediately if the time is set to the value "now".
    /// Past signatures will continue to operate even after a rotation occurs. If you
    /// have concerns a key is compromised, then you should revoke it instead.
    #[clap(name = "rotate-cryptographic-keys")]
    RotateCryptographicKeys {
        name: String,
        #[clap(value_parser = parse_rfc3339)]
        rotate_at: OffsetDateTime,
    },
    /// Revoke the signing and encryption keys used by this client. This will immediately
    /// trigger a rotation of the key in question, and signtatures or tokens issued by
    /// the revoked key will not be considered valid.
    #[clap(name = "revoke-cryptographic-key")]
    RevokeCryptographicKey { name: String, key_id: String },
    /// Disable the prompt that asks for user consent when first authorizing or when scopes change.
    /// When disabled the user will be redirected to the app immediately. Defaults to being
    /// enabled.
    #[clap(name = "disable-consent-prompt")]
    DisableConsentPrompt(Named),
    /// Enable the regular user consent prompt.
    #[clap(name = "enable-consent-prompt")]
    EnableConsentPrompt(Named),

    #[clap(name = "warning-enable-rfc9068-tokens")]
    /// Enable RFC9068 tokens. This feature will be removed in 1.15.0!!!
    EnableRfc9068(Named),
    #[clap(name = "disable-rfc9068-tokens")]
    /// Disable RFC9068 tokens. This will be the default from 1.15.0.
    DisableRfc9068(Named),

    #[clap(name = "sign-in-policy")]
    /// Manage sign-in policies: requirements a sign-in to oauth2 clients must meet
    SignInPolicy {
        #[clap(subcommand)]
        commands: SignInPolicyOpt,
    },
}

/// A setting of a sign-in policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum SignInPolicyField {
    /// The oauth2 clients (names) the policy applies to.
    Client,
    /// The groups (names) whose members the policy applies to. Unset: all accounts.
    Group,
    /// The weakest credential the session may have signed in with: any, mfa, passkey or
    /// attested_passkey.
    CredentialTypeMinimum,
    /// The maximum age of the session's authentication, in seconds.
    MaxAuthAge,
    /// The networks (CIDR) the sign-in must come from.
    SourceCidr,
    /// The UTC time windows the sign-in must fall into, as "HH:MM-HH:MM" with optional
    /// leading days, for example "mon-fri 08:00-18:00".
    TimeWindow,
    /// "true" to log the policy's result without enforcing it.
    ReportOnly,
    /// A description of the policy.
    Description,
}

#[derive(Debug, Subcommand, Clone)]
pub enum SignInPolicyOpt {
    #[clap(name = "list")]
    /// List the sign-in policies
    List,
    #[clap(name = "get")]
    /// Display a sign-in policy
    Get(Named),
    #[clap(name = "create")]
    /// Create a sign-in policy for oauth2 clients. It requires nothing until other settings
    /// are set.
    Create {
        name: String,
        /// The oauth2 clients the policy applies to.
        #[clap(long = "client", required = true)]
        clients: Vec<String>,
        #[clap(long)]
        description: Option<String>,
    },
    #[clap(name = "set")]
    /// Replace the values of a setting of a sign-in policy. No values clear it.
    Set {
        name: String,
        #[clap(value_enum)]
        field: SignInPolicyField,
        values: Vec<String>,
    },
    #[clap(name = "delete")]
    /// Delete a sign-in policy
    Delete(Named),
}

#[derive(Args, Debug, Clone)]
pub struct OptSetDomainDisplayname {
    #[clap(name = "new-display-name")]
    new_display_name: String,
}

#[derive(Debug, Subcommand, Clone)]
pub enum PwBadlistOpt {
    #[clap[name = "show"]]
    /// Show information about this system's password badlist
    Show,
    #[clap[name = "upload"]]
    /// Upload an extra badlist, appending to the currently configured one.
    /// This badlist will be preprocessed to remove items that are already
    /// caught by "zxcvbn", see `--minimum-strength`.
    Upload {
        #[clap(value_parser, required = true, num_args(1..))]
        paths: Vec<PathBuf>,
        /// The password_minimum_strength of the servers: 2, 3 or 4. If they differ, the lowest.
        /// Passwords with a lower score are not uploaded, because the servers refuse them anyway.
        #[clap(long, default_value_t)]
        minimum_strength: PasswordMinimumStrength,
        /// Perform a dry run and display the list that would have been uploaded instead.
        #[clap(short = 'n', long)]
        dryrun: bool,
    },
    #[clap[name = "remove", hide = true]]
    /// Remove the content of these lists if present in the configured
    /// badlist.
    Remove {
        #[clap(value_parser, required = true, num_args(1..))]
        paths: Vec<PathBuf>,
    },
}

#[derive(Debug, Subcommand, Clone)]
pub enum DeniedNamesOpt {
    #[clap[name = "show"]]
    /// Show information about this system's denied name list
    Show,
    #[clap[name = "append"]]
    Append {
        #[clap(value_parser, required = true, num_args(1..))]
        names: Vec<String>,
    },
    #[clap[name = "remove"]]
    /// Remove a name from the denied name list.
    Remove {
        #[clap(value_parser, required = true, num_args(1..))]
        names: Vec<String>,
    },
}

#[derive(Debug, Subcommand, Clone)]
pub enum DomainOpt {
    #[clap[name = "set-displayname"]]
    /// Set the domain display name
    SetDisplayname(OptSetDomainDisplayname),
    /// Sets the maximum number of LDAP attributes that can be queried in one operation.
    #[clap[name = "set-ldap-queryable-attrs"]]
    SetLdapMaxQueryableAttrs {
        #[clap(name = "maximum-queryable-attrs")]
        new_max_queryable_attrs: usize,
    },
    #[clap[name = "set-ldap-basedn"]]
    /// Change the basedn of this server. Takes effect after a server restart.
    /// Examples are `o=organisation` or `dc=domain,dc=name`. Must be a valid ldap
    /// dn containing only alphanumerics, and dn components must be org (o), domain (dc) or
    /// orgunit (ou).
    SetLdapBasedn {
        #[clap(name = "new-basedn")]
        new_basedn: String,
    },
    /// Enable or disable unix passwords being used to bind via LDAP. Unless you have a specific
    /// requirement for this, you should disable this.
    SetLdapAllowUnixPasswordBind {
        #[clap(name = "allow", action = clap::ArgAction::Set)]
        enable: bool,
    },
    /// Enable or disable the account recovery feature. If enabled, users who have forgotten
    /// their credentials can trigger a credential reset link to be sent to them if they are able to prove
    /// knowledge of one of their own email addresses.
    SetAllowAccountRecovery {
        #[clap(name = "allow", action = clap::ArgAction::Set)]
        enable: bool,
    },
    /// Enable or disable easter eggs in the server. This includes seasonal icons, kubidm
    /// birthday surprises and other fun components. Defaults to false for production releases
    /// and true in development builds.
    SetAllowEasterEggs {
        #[clap(name = "allow", action = clap::ArgAction::Set)]
        enable: bool,
    },
    #[clap(name = "show")]
    /// Show information about this system's domain
    Show,
    #[clap(name = "revoke-key")]
    /// Revoke a key by its key id. This will cause all user sessions to be
    /// invalidated (logged out).
    RevokeKey { key_id: String },
    /// The image presented as the instance logo
    #[clap(name = "set-image")]
    SetImage {
        #[clap(name = "file-path")]
        path: PathBuf,
        #[clap(name = "image-type")]
        image_type: Option<ImageType>,
    },
    /// The remove the current instance logo, reverting to the default.
    #[clap(name = "remove-image")]
    RemoveImage,
}

#[derive(Debug, Subcommand, Clone)]
pub enum MessageOpt {
    #[clap(name = "list")]
    /// List all queued messages
    List,

    #[clap(name = "get")]
    /// Display the message identified by its message ID.
    Get {
        message_id: Uuid
    },

    #[clap(name = "mark-as-sent")]
    /// Mark the message with this message ID as sent. This will prevent it
    /// being sent by any mail sender.
    MarkAsSent {
        message_id: Uuid
    },

    #[clap(name = "resend")]
    /// Mark the message with this message ID as requiring a retransmission.
    Resend {
        message_id: Uuid
    },

    #[clap(name = "send-test-message")]
    SendTestMessage {
        /// The account name of the person who this message should be sent to.
        to: String,
    }
}

#[derive(Debug, Subcommand, Clone)]
pub enum FeatureOpt {
    #[clap(name = "list")]
    /// List all server features
    List,

    #[clap(name = "enable")]
    /// Enable this named feature
    Enable {
        feature_name: String
    },

    #[clap(name = "disable")]
    /// Disable this named feature
    Disable {
        feature_name: String
    },

}

#[derive(Debug, Subcommand, Clone)]
pub enum SynchOpt {
    #[clap(name = "list")]
    /// List all configured IDM sync accounts
    List,
    #[clap(name = "get")]
    /// Display a selected IDM sync account
    Get(Named),
    #[clap(name = "set-credential-portal")]
    /// Set the url to the external credential portal. This will be displayed to synced users
    /// so that they can be redirected to update their credentials on this portal.
    SetCredentialPortal {
        #[clap()]
        account_id: String,

        #[clap(name = "url")]
        url: Option<Url>,
    },
    /// Get the url to the external credential portal.
    GetCredentialPortal {
        #[clap()]
        account_id: String,
    },
    /// Create a new IDM sync account
    #[clap(name = "create")]
    Create {
        #[clap()]
        account_id: String,

        #[clap(name = "description",
        value_parser = clap::builder::NonEmptyStringValueParser::new())]
        description: Option<String>,
    },
    /// Generate a bearer token for an IDM sync account
    #[clap(name = "generate-token")]
    GenerateToken {
        #[clap()]
        account_id: String,
        #[clap()]
        label: String,
    },
    /// Destroy (revoke) the bearer token for an IDM sync account
    #[clap(name = "destroy-token")]
    DestroyToken {
        #[clap()]
        account_id: String,
    },
    /// Set the list of attributes that have their authority yielded from the sync account
    /// and are allowed to be modified by kubidm and users. Any attributes not listed in
    /// in this command will have their authority returned to the sync account.
    #[clap(name = "set-yield-attributes")]
    SetYieldAttributes {
        #[clap()]
        account_id: String,

        #[clap(name = "attributes")]
        attrs: Vec<String>,
    },
    /// Get the list of attributes that have their authority yielded from the sync account.
    GetYieldAttributes {
        #[clap()]
        account_id: String,
    },
    /// Reset the sync cookie of this connector, so that on the next operation of the sync tool
    /// a full refresh of the provider is requested. Kubidm attributes that have been granted
    /// authority will *not* be lost or deleted.
    #[clap(name = "force-refresh")]
    ForceRefresh {
        #[clap()]
        account_id: String,
    },
    /// Finalise and remove this sync account. This will transfer all synchronised entries into
    /// the authority of Kubidm. This signals the end of a migration from an external IDM into
    /// Kubidm. ⚠️  This action can NOT be undone. Once complete, it is most likely
    /// that attempting to recreate a sync account from the same IDM will fail due to conflicting
    /// entries that Kubidm now owns.
    #[clap(name = "finalise")]
    Finalise {
        #[clap()]
        account_id: String,
    },
    /// Terminate and remove this sync account. This will DELETE all entries that were imported
    /// from the external IDM source. ⚠️  This action can NOT be undone, and will require you to
    /// recreate the sync account if you
    /// wish to re-import data. Recreating the sync account may fail until the recycle bin and
    /// and tombstones are purged.
    #[clap(name = "terminate")]
    Terminate {
        #[clap()]
        account_id: String,
    },
}

#[derive(Debug, Subcommand, Clone)]
pub enum AuthSessionExpiryOpt {
    #[clap[name = "get"]]
    /// Show information about this system auth session expiry
    Get,
    #[clap[name = "set"]]
    /// Sets the system auth session expiry in seconds
    Set {
        #[clap(name = "expiry")]
        expiry: u32,
    },
}

#[derive(Debug, Subcommand, Clone)]
pub enum PrivilegedSessionExpiryOpt {
    #[clap[name = "get"]]
    /// Show information about this system privileged session expiry
    Get,
    #[clap[name = "set"]]
    /// Sets the system auth privilege session expiry in seconds
    Set {
        #[clap(name = "expiry")]
        expiry: u32,
    },
}

#[derive(Args, Debug, Clone)]
pub struct ApiSchemaDownloadOpt {
    /// Where to put the file, defaults to ./kubidm-openapi.json
    #[clap(name = "filename", env, default_value = "./kubidm-openapi.json")]
    filename: PathBuf,
    /// Force overwriting the file if it exists
    #[clap(short, long, env)]
    force: bool,
}

#[derive(Debug, Subcommand, Clone)]
pub enum ApiOpt {
    /// Download the OpenAPI schema file
    #[clap(name = "download-schema")]
    DownloadSchema(ApiSchemaDownloadOpt),
}

#[derive(Debug, Subcommand, Clone)]
pub enum SchemaClassOpt {
    /// List all classes
    List,
    Search {
        query: String,
    },
}

#[derive(Debug, Subcommand, Clone)]
pub enum SchemaAttrOpt {
    /// List all attributes
    List,
    Search {
        query: String,
    },
}

#[derive(Debug, Subcommand, Clone)]
pub enum SchemaOpt {
    /// Class related operations
    #[clap(name = "class")]
    Class {
        #[clap(subcommand)]
        commands: SchemaClassOpt,
    },
    /// Attribute related operations
    #[clap(name = "attribute", visible_alias = "attr")]
    Attribute {
        #[clap(subcommand)]
        commands: SchemaAttrOpt,
    },
}

/// Kubidm: a setting of a federation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum FederationField {
    /// The client id registered at the provider.
    ClientId,
    /// The issuer of the provider.
    Issuer,
    /// The authorisation endpoint of the provider.
    AuthorisationEndpoint,
    /// The token endpoint of the provider.
    TokenEndpoint,
    /// The keys of the provider, which verify the id_token.
    JwksUri,
    /// The token introspection endpoint of the provider.
    TokenIntrospectEndpoint,
    /// The scopes requested from the provider.
    Scope,
    /// The name on the "Sign in with" button of the login page. Without one there is no button.
    DisplayName,
    /// A description of the federation.
    Description,
}

#[derive(Debug, Args, Clone)]
pub struct FederationCreateOpt {
    /// The name of the federation
    pub name: String,
    /// The client id registered at the provider
    #[clap(long, value_parser = clap::builder::NonEmptyStringValueParser::new())]
    pub client_id: String,
    /// The issuer of the provider
    #[clap(long)]
    pub issuer: Url,
    /// The authorisation endpoint of the provider
    #[clap(long)]
    pub authorisation_endpoint: Url,
    /// The token endpoint of the provider
    #[clap(long)]
    pub token_endpoint: Url,
    /// The keys (JWKS) of the provider, to verify the id_token. This, the introspection
    /// endpoint, or both are required.
    #[clap(long)]
    pub jwks_uri: Option<Url>,
    /// The token introspection endpoint of the provider
    #[clap(long)]
    pub token_introspect_endpoint: Option<Url>,
    /// A scope to request from the provider. May be repeated.
    #[clap(long = "scope")]
    pub scopes: Vec<String>,
    /// The name on the "Sign in with" button of the login page. Without one there is no button.
    #[clap(long)]
    pub display_name: Option<String>,
    #[clap(long)]
    pub description: Option<String>,
    /// Read the client secret from this file instead of prompting for it
    #[clap(long, value_name = "PATH")]
    pub client_secret_file: Option<PathBuf>,
}

// Kubidm: external sign-in providers (OAuth2 / OIDC federation).
#[derive(Debug, Subcommand, Clone)]
pub enum FederationOpt {
    #[clap(name = "list")]
    /// List the federations
    List,
    #[clap(name = "get")]
    /// Display a federation. The client secret is never shown.
    Get(Named),
    #[clap(name = "create")]
    /// Create a federation. The client secret is prompted for, or read from a file.
    Create(Box<FederationCreateOpt>),
    #[clap(name = "set")]
    /// Replace the values of a setting of a federation. No values clear it.
    Set {
        name: String,
        #[clap(value_enum)]
        field: FederationField,
        values: Vec<String>,
    },
    #[clap(name = "set-client-secret")]
    /// Replace the client secret of a federation. It is prompted for, or read from a file,
    /// and can not be read back.
    SetClientSecret {
        name: String,
        /// Read the client secret from this file instead of prompting for it
        #[clap(long, value_name = "PATH")]
        client_secret_file: Option<PathBuf>,
    },
    #[clap(name = "delete")]
    /// Delete a federation. Refused while persons are linked to it.
    Delete(Named),
}

/// A condition of an access rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum AccessRuleCondition {
    /// Re-authentication is needed.
    RequireReauth,
    /// The maximum age of the last authentication.
    ReauthMaxAge,
    /// The time from which on the rule applies.
    From,
    /// The time until which the rule applies.
    Until,
    /// All conditions.
    All,
}

#[derive(Debug, Args, Clone)]
pub struct AccessRuleChangeOpt {
    /// Only show what the change does
    #[clap(short = 'n', long)]
    pub dry_run: bool,
    /// Don't ask for confirmation
    #[clap(short = 'y', long, conflicts_with = "dry_run")]
    pub yes: bool,
}

#[derive(Debug, Args, Clone)]
#[clap(group(clap::ArgGroup::new("condition").required(true).multiple(true).args(["require_reauth", "reauth_max_age", "from", "until"])))]
pub struct AccessRuleSetConditionsOpt {
    /// The name or uuid of the access rule
    pub name: String,
    /// Only apply to privileged sessions: a person has to re-authenticate first
    #[clap(long)]
    pub require_reauth: bool,
    /// Only apply to privileged sessions in which a person authenticated at most this many
    /// seconds ago. API tokens never match.
    #[clap(long, value_name = "SECONDS", value_parser = clap::value_parser!(u32).range(1..))]
    pub reauth_max_age: Option<u32>,
    /// Only apply from this time on: "now" or RFC 3339, such as 2030-01-31T08:00:00+01:00
    #[clap(long, value_name = "TIME", value_parser = parse_rfc3339)]
    pub from: Option<OffsetDateTime>,
    /// Only apply before this time, in RFC 3339, such as 2030-01-31T18:00:00+01:00
    #[clap(long, value_name = "TIME", value_parser = parse_rfc3339)]
    pub until: Option<OffsetDateTime>,
    #[clap(flatten)]
    pub change: AccessRuleChangeOpt,
}

// Kubidm: access rules (access control profiles) and their conditions.
#[derive(Debug, Subcommand, Clone)]
pub enum AccessRuleOpt {
    #[clap(name = "list")]
    /// List the access rules and their conditions. Rules that you may not read completely are
    /// left out.
    List {
        /// Only list the rules that have conditions
        #[clap(long)]
        with_conditions: bool,
    },
    #[clap(name = "show")]
    /// Show who an access rule applies to, what it allows, and on which conditions
    Show {
        /// The name or uuid of the access rule
        name: String,
    },
    #[clap(name = "set-conditions")]
    /// Add or replace conditions of an access rule, which then only applies when all of them
    /// are met. Conditions that you don't name stay as they are.
    SetConditions(AccessRuleSetConditionsOpt),
    #[clap(name = "clear-conditions")]
    /// Remove conditions of an access rule. This can give people more access.
    ClearConditions {
        /// The name or uuid of the access rule
        name: String,
        #[clap(value_enum, required = true)]
        conditions: Vec<AccessRuleCondition>,
        #[clap(flatten)]
        change: AccessRuleChangeOpt,
    },
}

#[derive(Debug, Subcommand, Clone)]
pub enum SystemOpt {
    #[clap(name = "access-rule")]
    /// Show access rules (access control profiles) and manage their conditions
    AccessRule {
        #[clap(subcommand)]
        commands: AccessRuleOpt,
    },
    #[clap(name = "pw-badlist")]
    /// Configure and manage the password badlist entry
    PwBadlist {
        #[clap(subcommand)]
        commands: PwBadlistOpt,
    },
    #[clap(name = "denied-names")]
    /// Configure and manage denied names
    DeniedNames {
        #[clap(subcommand)]
        commands: DeniedNamesOpt,
    },
    #[clap(name = "oauth2")]
    /// Configure and display oauth2/oidc client configuration
    Oauth2 {
        #[clap(subcommand)]
        commands: Oauth2Opt,
    },

    #[clap(name = "federation")]
    /// Manage external sign-in providers (OAuth2 / OIDC federation)
    Federation {
        #[clap(subcommand)]
        commands: FederationOpt,
    },

    #[clap(name = "application")]
    /// Configure and display client application configurations
    Application {
        #[clap(subcommand)]
        commands: ApplicationOpt,
    },

    #[clap(name = "domain")]
    /// Configure and display domain configuration
    Domain {
        #[clap(subcommand)]
        commands: DomainOpt,
    },
    #[clap(name = "sync")]
    /// Configure synchronisation from an external IDM system
    Synch {
        #[clap(subcommand)]
        commands: SynchOpt,
    },
    #[clap(name = "message-queue", alias = "message")]
    /// Manage the outbound message queue
    Message {
        #[clap(subcommand)]
        commands: MessageOpt,
    },

    #[clap(name = "feature")]
    /// Manage server feature configuration
    Feature {
        #[clap(subcommand)]
        commands: FeatureOpt,
    },

    #[clap(name = "api")]
    /// API related things
    Api {
        #[clap(subcommand)]
        commands: ApiOpt,
    },
    #[clap(name = "approval")]
    /// Manage approval workflows for sensitive operations
    Approval {
        #[clap(subcommand)]
        commands: ApprovalOpt,
    },
    #[clap(name = "scim-target")]
    /// Manage outbound SCIM provisioning targets
    ScimTarget {
        #[clap(subcommand)]
        commands: ScimTargetOpt,
    },
}

/// How a user that leaves the scope of an outbound SCIM target is deprovisioned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ScimTargetDeprovisionMode {
    /// Keep the user on the target and set `active` to false
    Deactivate,
    /// Delete the user from the target
    Delete,
}

#[derive(Debug, Subcommand, Clone)]
pub enum ScimTargetOpt {
    #[clap(name = "list")]
    /// List the outbound SCIM provisioning targets
    List,
    #[clap(name = "get")]
    /// Display an outbound SCIM provisioning target
    Get(Named),
    #[clap(name = "status")]
    /// Display the configuration summary and provisioning status of a target
    Status(Named),
    #[clap(name = "create")]
    /// Create an outbound SCIM provisioning target. It is created disabled.
    Create {
        name: String,
        /// The SCIM 2.0 base URL, such as <https://app.example.com/scim/v2>
        url: Url,
        #[clap(long, value_parser = clap::builder::NonEmptyStringValueParser::new())]
        description: Option<String>,
    },
    #[clap(name = "delete")]
    /// Delete an outbound SCIM provisioning target. Nothing is removed from the target system.
    Delete(Named),
    #[clap(name = "set-url")]
    /// Set the SCIM 2.0 base URL of a target
    SetUrl { name: String, url: Url },
    #[clap(name = "set-bearer-token")]
    /// Set the static bearer token sent to a target. It is prompted for (or read from
    /// stdin) and can not be read back.
    SetBearerToken {
        name: String,
        /// Read the token from the first line of standard input instead of prompting
        #[clap(long)]
        from_stdin: bool,
    },
    #[clap(name = "remove-bearer-token")]
    /// Remove the bearer token of a target
    RemoveBearerToken(Named),
    #[clap(name = "add-scope-group")]
    /// Add groups whose (direct and nested) members are provisioned to a target
    AddScopeGroup {
        name: String,
        #[clap(required = true, num_args(1..))]
        groups: Vec<String>,
    },
    #[clap(name = "remove-scope-group")]
    /// Remove scope groups of a target. Their members are deprovisioned.
    RemoveScopeGroup {
        name: String,
        #[clap(required = true, num_args(1..))]
        groups: Vec<String>,
    },
    #[clap(name = "add-group")]
    /// Add groups that are pushed to a target as groups
    AddGroup {
        name: String,
        #[clap(required = true, num_args(1..))]
        groups: Vec<String>,
    },
    #[clap(name = "remove-group")]
    /// Stop pushing groups to a target
    RemoveGroup {
        name: String,
        #[clap(required = true, num_args(1..))]
        groups: Vec<String>,
    },
    #[clap(name = "push-scope-groups")]
    /// Choose whether the scope groups of a target are also pushed as groups
    PushScopeGroups {
        name: String,
        #[clap(action = clap::ArgAction::Set)]
        enabled: bool,
    },
    #[clap(name = "enable")]
    /// Start provisioning a target
    Enable(Named),
    #[clap(name = "disable")]
    /// Stop provisioning a target. Nothing is removed from the target system.
    Disable(Named),
    #[clap(name = "dry-run")]
    /// Only compute and log the changes for a target, without sending them
    DryRun {
        name: String,
        #[clap(action = clap::ArgAction::Set)]
        enabled: bool,
    },
    #[clap(name = "deprovision-mode")]
    /// Choose what happens to users that leave the scope of a target
    DeprovisionMode {
        name: String,
        #[clap(value_enum)]
        mode: ScimTargetDeprovisionMode,
    },
    #[clap(name = "set-reconcile-interval")]
    /// Set the seconds between full reconciles of a target against its current content
    SetReconcileInterval {
        name: String,
        #[clap(value_parser = clap::value_parser!(u32).range(60..))]
        seconds: u32,
    },
    /// Ask the provisioning node to fully reconcile a target with its current content now
    Reconcile(Named),
}

#[derive(Debug, Args, Clone)]
pub struct ApprovalPolicyCreateOpt {
    #[clap(name = "name")]
    pub name: String,
    #[clap(long)]
    pub description: Option<String>,
    #[clap(long = "operation-type")]
    pub operation_types: Vec<String>,
    #[clap(long = "approver", short = 'a')]
    pub approvers: Vec<String>,
    #[clap(long = "backup-approver")]
    pub backup_approvers: Vec<String>,
    #[clap(long = "pattern", default_value = "any_one")]
    pub pattern: String,
    #[clap(long = "timeout", short = 'T', default_value = "3600")]
    pub timeout_seconds: u32,
    #[clap(long = "escalation-timeout")]
    pub escalation_timeout_seconds: Option<u32>,
    /// The uuid of a group this policy decides on. Only for a policy that covers nothing but
    /// group_membership_just_in_time. Without it the policy covers every group that no other
    /// policy names
    #[clap(long = "target-group")]
    pub target_groups: Vec<String>,
}

#[derive(Debug, Args, Clone)]
pub struct ApprovalNamedOpt {
    #[clap(name = "name")]
    pub name: String,
}

#[derive(Debug, Args, Clone)]
pub struct ApprovalRequestNamedOpt {
    #[clap(name = "uuid")]
    pub uuid: String,
}

#[derive(Debug, Args, Clone)]
pub struct ApprovalDecisionOpt {
    #[clap(name = "uuid")]
    pub uuid: String,
    #[clap(long, short)]
    pub comment: Option<String>,
}

#[derive(Debug, Args, Clone)]
pub struct ApprovalRequestCreateOpt {
    /// Name of the approval policy to file the request under
    #[clap(long = "policy")]
    pub policy: String,
    /// The operation type the request is for, e.g. privilege_grant
    #[clap(long = "operation")]
    pub operation: String,
    /// The entry the operation applies to: a uuid, name or spn. It must be readable by the logged in account
    #[clap(long = "target")]
    pub target: String,
    /// Operation details as a JSON object of string values. For
    /// group_membership_high_privilege the target is the group and the details are
    /// '{"member": "MEMBER_UUID"}'
    #[clap(long = "details")]
    pub details: Option<String>,
}

#[derive(Debug, Subcommand, Clone)]
pub enum ApprovalPolicyOpt {
    #[clap(name = "list")]
    List,
    #[clap(name = "get")]
    Get(ApprovalNamedOpt),
    #[clap(name = "create")]
    Create(ApprovalPolicyCreateOpt),
    #[clap(name = "delete")]
    Delete(ApprovalNamedOpt),
    #[clap(name = "enable")]
    Enable(ApprovalNamedOpt),
    #[clap(name = "disable")]
    Disable(ApprovalNamedOpt),
}

#[derive(Debug, Subcommand, Clone)]
pub enum ApprovalRequestOpt {
    #[clap(name = "list")]
    /// List approval requests: every request for approval admins, otherwise the requests you
    /// are an approver of
    List {
        #[clap(long, short)]
        state: Option<String>,
    },
    #[clap(name = "get")]
    Get(ApprovalRequestNamedOpt),
    #[clap(name = "create")]
    /// Create an approval request as the logged in account
    Create(ApprovalRequestCreateOpt),
    #[clap(name = "approve")]
    Approve(ApprovalDecisionOpt),
    #[clap(name = "reject")]
    Reject(ApprovalDecisionOpt),
    #[clap(name = "cancel")]
    Cancel(ApprovalRequestNamedOpt),
    #[clap(name = "execute")]
    /// Carry out the operation of your own approved request and consume the approval. Only
    /// group_membership_high_privilege requests can be executed
    Execute(ApprovalRequestNamedOpt),
}

#[derive(Debug, Subcommand, Clone)]
pub enum ApprovalOpt {
    #[clap(name = "policy")]
    Policy {
        #[clap(subcommand)]
        commands: ApprovalPolicyOpt,
    },
    #[clap(name = "request")]
    Request {
        #[clap(subcommand)]
        commands: ApprovalRequestOpt,
    },
}

/// Kubidm: parse the duration of a just-in-time access request, in seconds.
fn parse_jit_duration(input: &str) -> Result<u32, String> {
    parse_max_grant_duration(input)
}

#[derive(Debug, Args, Clone)]
pub struct JitRequestOpt {
    /// The group (name, spn or uuid) to become a member of
    #[clap(name = "group")]
    pub group: String,
    /// How long the access should last once approved, e.g. 30m, 2h. Capped to the maximum of the group
    #[clap(long, value_parser = parse_jit_duration)]
    pub duration: u32,
    /// Why the access is needed, shown to the approvers
    #[clap(long)]
    pub justification: String,
}

#[derive(Debug, Args, Clone)]
pub struct JitNamedOpt {
    /// The uuid of the request
    #[clap(name = "uuid")]
    pub uuid: uuid::Uuid,
}

#[derive(Debug, Args, Clone)]
pub struct JitDecisionOpt {
    /// The uuid of the request
    #[clap(name = "uuid")]
    pub uuid: uuid::Uuid,
    #[clap(long, short)]
    pub comment: Option<String>,
}

#[derive(Debug, Subcommand, Clone)]
pub enum JitOpt {
    /// Request temporary membership of a high privilege group for yourself
    #[clap(name = "request")]
    Request(JitRequestOpt),
    /// List the requests you may see: your own, those you are an approver of, or all for approval admins
    #[clap(name = "list")]
    List,
    /// Show a request
    #[clap(name = "get")]
    Get(JitNamedOpt),
    /// Approve a request. The access starts once enough approvers have approved it
    #[clap(name = "approve")]
    Approve(JitDecisionOpt),
    /// Reject a request
    #[clap(name = "reject", alias = "deny")]
    Reject(JitDecisionOpt),
    /// Cancel a request that was not approved yet
    #[clap(name = "cancel")]
    Cancel(JitNamedOpt),
    /// End active access before its time
    #[clap(name = "revoke")]
    Revoke(JitNamedOpt),
}

#[derive(Debug, Args, Clone)]
pub struct AccessReviewCreateOpt {
    /// The name of the review
    #[clap(name = "name")]
    pub name: String,
    /// The group (name, spn or uuid) whose members are reviewed
    #[clap(long)]
    pub group: String,
    /// A reviewer (name, spn or uuid): a person, or a group whose members review. Repeat for more
    #[clap(long = "reviewer", required = true)]
    pub reviewers: Vec<String>,
    /// How many days reviewers have to decide
    #[clap(long, default_value_t = 14, value_parser = clap::value_parser!(u32).range(1..=366))]
    pub duration_days: u32,
    /// Start a new run this many days after the previous one started. Runs once if not set
    #[clap(long, value_parser = clap::value_parser!(u32).range(2..=732))]
    pub repeat_days: Option<u32>,
    /// When the first run starts (RFC 3339, e.g. 2027-01-01T09:00:00Z). Starts now if not set
    #[clap(long)]
    pub start: Option<String>,
    /// What happens to members nobody decided on by the deadline
    #[clap(long, value_parser = ["keep", "remove"], default_value = "keep")]
    pub undecided: String,
    #[clap(long)]
    pub description: Option<String>,
}

#[derive(Debug, Args, Clone)]
pub struct AccessReviewNamedOpt {
    /// The name or uuid of the review
    #[clap(name = "name")]
    pub name: String,
}

#[derive(Debug, Args, Clone)]
pub struct AccessReviewRunNamedOpt {
    /// The uuid of the run
    #[clap(name = "run")]
    pub run: uuid::Uuid,
}

#[derive(Debug, Args, Clone)]
pub struct AccessReviewDecideOpt {
    /// The uuid of the run
    #[clap(name = "run")]
    pub run: uuid::Uuid,
    /// The members (name, spn or uuid) to decide on
    #[clap(name = "members", required = true)]
    pub members: Vec<String>,
    /// Why, recorded with the decision
    #[clap(long)]
    pub reason: Option<String>,
}

#[derive(Debug, Subcommand, Clone)]
pub enum AccessReviewRunOpt {
    /// List the runs you review. Review administrators see every run
    #[clap(name = "list")]
    List,
    /// Show the members of a run, with the decisions and the outcome
    #[clap(name = "get")]
    Get(AccessReviewRunNamedOpt),
    /// Decide that members stay in the group
    #[clap(name = "keep")]
    Keep(AccessReviewDecideOpt),
    /// Decide that members are removed from the group. They are removed after the deadline
    #[clap(name = "remove")]
    Remove(AccessReviewDecideOpt),
    /// Cancel an open run. No member is removed
    #[clap(name = "cancel")]
    Cancel(AccessReviewRunNamedOpt),
}

#[derive(Debug, Subcommand, Clone)]
pub enum AccessReviewOpt {
    /// List the reviews
    #[clap(name = "list")]
    List,
    /// Show a review and its runs
    #[clap(name = "get")]
    Get(AccessReviewNamedOpt),
    /// Define a review of the members of a group
    #[clap(name = "create")]
    Create(AccessReviewCreateOpt),
    /// Delete a review and cancel its open run. Finished runs are kept for a year
    #[clap(name = "delete")]
    Delete(AccessReviewNamedOpt),
    /// Review: list, show and decide on runs
    #[clap(name = "run")]
    Run {
        #[clap(subcommand)]
        commands: AccessReviewRunOpt,
    },
}

#[derive(Debug, Args, Clone)]
pub struct DelegationGrantOpt {
    /// The template to grant: helpdesk, user_admin or group_admin
    #[clap(long)]
    pub template: String,
    /// The group (name, spn or uuid) whose members receive the rights
    #[clap(long)]
    pub receiver: String,
    /// The group (name, spn or uuid) whose members the rights apply to
    #[clap(long)]
    pub scope: String,
    /// A JSON filter that narrows the scope, e.g. '{"pres":"mail"}'
    #[clap(long)]
    pub filter: Option<String>,
}

#[derive(Debug, Args, Clone)]
pub struct DelegationNamedOpt {
    /// The name or uuid of the delegation
    #[clap(name = "name")]
    pub name: String,
}

#[derive(Debug, Subcommand, Clone)]
pub enum DelegationOpt {
    /// List the delegations
    #[clap(name = "list")]
    List,
    /// Show a delegation
    #[clap(name = "get")]
    Get(DelegationNamedOpt),
    /// Grant the members of a group the rights of a built-in template over the members of another group
    #[clap(name = "grant")]
    Grant(DelegationGrantOpt),
    /// Revoke a delegation
    #[clap(name = "revoke")]
    Revoke(DelegationNamedOpt),
}

#[derive(Debug, Subcommand, Clone)]
#[clap(about = "Kubidm Client Utility")]
pub enum KubidmClientOpt {
    /// Login to an account to use with future cli operations
    Login(LoginOpt),
    /// Reauthenticate to access privileged functions of this account for a short period.
    Reauth,
    /// Logout of an active cli session
    Logout(LogoutOpt),
    /// Manage active cli sessions
    Session {
        #[clap(subcommand)]
        commands: SessionOpt,
    },
    #[clap(name = "self")]
    /// Actions for the current authenticated account
    CSelf {
        #[clap(subcommand)]
        commands: SelfOpt,
    },
    /// Actions to manage and view person (user) accounts
    Person {
        #[clap(subcommand)]
        commands: PersonOpt,
    },
    /// Actions to manage groups
    Group {
        #[clap(subcommand)]
        commands: GroupOpt,
    },
    /// Grant, list and revoke delegated administration
    Delegation {
        #[clap(subcommand)]
        commands: DelegationOpt,
    },
    /// Review periodically who is a member of a group
    #[clap(name = "access-review")]
    AccessReview {
        #[clap(subcommand)]
        commands: AccessReviewOpt,
    },
    /// Request, approve and revoke just-in-time privileged access
    Jit {
        #[clap(subcommand)]
        commands: JitOpt,
    },
    /// Actions to manage and view service accounts
    #[clap(name = "service-account")]
    ServiceAccount {
        #[clap(subcommand)]
        commands: ServiceAccountOpt,
    },
    /// Prints graphviz dot file of all groups
    #[clap(name = "graph")]
    Graph(GraphCommonOpt),

    /// Schema management operations
    #[clap(hide = true)]
    Schema {
        #[clap(subcommand)]
        commands: SchemaOpt,
    },

    /// System configuration operations
    System {
        #[clap(subcommand)]
        commands: SystemOpt,
    },
    #[clap(name = "recycle-bin")]
    /// Recycle Bin operations
    Recycle {
        #[clap(subcommand)]
        commands: RecycleOpt,
    },
    /// Unsafe - low level, raw database queries and operations.
    #[clap(hide = true)]
    Raw {
        #[clap(subcommand)]
        commands: RawOpt,
    },
    /// Print the program version and exit
    Version,
}

#[derive(Debug, clap::Parser, Clone)]
#[clap(about = "Kubidm Client Utility")]
pub struct KubidmClientParser {
    #[clap(subcommand)]
    pub commands: KubidmClientOpt,

    /// Enable debugging of the kubidm tool
    #[clap(short, long, env = "KUBIDM_DEBUG", global = true)]
    pub debug: bool,
    /// Select the instance name you wish to connect to
    #[clap(short = 'I', long = "instance", env = "KUBIDM_INSTANCE", global = true,
    value_parser = clap::builder::NonEmptyStringValueParser::new())]
    pub instance: Option<String>,
    /// The URL of the kubidm instance
    #[clap(short = 'H', long = "url", env = "KUBIDM_URL", global = true,
    value_parser = clap::builder::NonEmptyStringValueParser::new())]
    pub addr: Option<String>,
    /// User which will initiate requests
    #[clap(
        short = 'D',
        long = "name",
        env = "KUBIDM_NAME",
        value_parser = clap::builder::NonEmptyStringValueParser::new(), global=true
    )]
    pub username: Option<String>,
    /// Path to a CA certificate file
    #[clap(
        value_parser,
        short = 'C',
        long = "ca",
        env = "KUBIDM_CA_PATH",
        global = true
    )]
    pub ca_path: Option<PathBuf>,
    /// Log format
    #[clap(short, long = "output", env = "KUBIDM_OUTPUT", global = true, default_value=OutputMode::default())]
    output_mode: OutputMode,
    /// Skip hostname verification
    #[clap(
        long = "skip-hostname-verification",
        env = "KUBIDM_SKIP_HOSTNAME_VERIFICATION",
        default_value_t = false,
        global = true
    )]
    skip_hostname_verification: bool,
    /// Don't verify CA
    #[clap(
        long = "accept-invalid-certs",
        env = "KUBIDM_ACCEPT_INVALID_CERTS",
        default_value_t = false,
        global = true
    )]
    accept_invalid_certs: bool,
    /// Path to a file to cache tokens in, defaults to ~/.cache/kubidm_tokens
    #[clap(
        short,
        long,
        env = "KUBIDM_TOKEN_CACHE_PATH",
    hide = true,
     default_value = None,
    global=true,
    value_parser = clap::builder::NonEmptyStringValueParser::new())]
    token_cache_path: Option<String>,

    #[clap(
        short,
        long,
        env = "KUBIDM_PASSWORD",
        hide = true,
        global = true,
        value_parser = clap::builder::NonEmptyStringValueParser::new())]
    /// Supply a password to the login option
    password: Option<String>,
}

impl KubidmClientParser {
    fn get_token_cache_path(&self) -> String {
        match self.token_cache_path.clone() {
            // Shares the legacy Kanidm token cache when only that one exists.
            None => kubidm_proto::compat::resolve_with_legacy_fallback(CLIENT_TOKEN_CACHE),
            Some(val) => val.clone(),
        }
    }
}
