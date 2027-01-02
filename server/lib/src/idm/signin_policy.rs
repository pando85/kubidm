//! Kubidm: per-OAuth2-client sign-in policies.
//!
//! A `sign_in_policy` entry applies to the OAuth2 clients in `sign_in_policy_client` and,
//! when `sign_in_policy_group` is set, only to members of one of those groups (direct or
//! nested). Every applicable policy must pass, so the strictest one wins and a deny from
//! any of them wins over everything else. A policy can require:
//!
//! - `sign_in_policy_credential_type_minimum`: the credential the session signed in with must be at
//!   least this strong (`any` < `mfa` < `passkey` < `attested_passkey`, the order of the
//!   account policy setting). A weaker session is sent to sign in again, which issues a
//!   new session; re-authentication can't raise the strength because it reuses the
//!   session's credential.
//! - `sign_in_policy_max_auth_age`: the session must have been authenticated within this
//!   many seconds. An older session is asked to re-authenticate.
//! - `sign_in_policy_source_cidr`: the request must come from one of these networks.
//! - `sign_in_policy_time_window`: the request must fall into one of these UTC windows,
//!   written `[days ]HH:MM-HH:MM`, see [`TimeWindow`].
//!
//! A step-up is asked for once: if the requirement still fails when the user comes back
//! from signing in (the request is resumed), the request is denied instead of looping.
//! Source and time window failures are denied straight away.
//!
//! `sign_in_policy_report_only` evaluates a policy and logs its result without enforcing
//! it. Every evaluation of an applicable policy is logged with a stable field set
//! (`sign_in_policy`, `policy_uuid`, `client`, `client_uuid`, `account_uuid`, `request`,
//! `outcome`, `report_only`, `reasons`, `not_checked`), and the request's overall decision
//! once more with `enforced_outcome`. Every policy that denies a request is also reported
//! as a `policy.decision` audit event.
//!
//! RFC 9470 `acr_values` on the authorisation request are honoured the same way as
//! `sign_in_policy_credential_type_minimum`, through the `urn:kubidm:acr:*` values in [`ACR_VALUES`]:
//! the weakest requested value the server knows is the minimum. Unknown values are
//! ignored. The ID token tells the client the strongest value that the session meets, see
//! `SignInClaims`.
//!
//! Policies are evaluated at sign-in by
//! [`IdmServerProxyReadTransaction::kubidm_check_oauth2_authorisation`], which wraps the
//! upstream authorisation check: when that would let the request proceed (to consent or
//! straight back to the client), the policies get the last word.
//!
//! They are evaluated again at the token endpoint, when the client exchanges the
//! authorisation code and each time it uses a refresh token, see `TokenRequest`. Nobody
//! can be asked to sign in there, so an unmet requirement is a denial (`invalid_grant`). It
//! writes nothing and leaves the session and the refresh token as they are, so the same
//! refresh token works again once the policy allows it. What the request can't tell is not
//! checked, see `Fact::NotChecked`. The device flow is not evaluated yet, see
//! `book/src/developers/designs/policy_engine.md`.

use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;

use cidr::{IpCidr, Ipv4Cidr};
use time::OffsetDateTime;

use crate::audit::{
    AuditActor, AuditEvent, AuditOutcome, AuditSender, AuditTarget, AuthMethod, TargetKind,
};
use crate::idm::account::Account;
use crate::idm::oauth2::{
    AuthorisationRequest, AuthorisationRequestContext, AuthoriseResponse, Oauth2Error, Oauth2RS,
};
use crate::idm::server::{IdmServerProxyReadTransaction, IdmServerProxyWriteTransaction};
use crate::prelude::*;
use crate::value::{AuthType, CredentialType, SessionState};

mod cause;
pub use self::cause::{ExplainedAuthorisation, SignInCause};

mod id_token;
pub(crate) use self::id_token::{acr_values_supported, SignInClaims};

/// The `acr` values for each credential strength, weakest first.
pub const ACR_VALUES: [(&str, CredentialType); 4] = [
    ("urn:kubidm:acr:any", CredentialType::Any),
    ("urn:kubidm:acr:mfa", CredentialType::Mfa),
    ("urn:kubidm:acr:passkey", CredentialType::Passkey),
    (
        "urn:kubidm:acr:attested_passkey",
        CredentialType::AttestedPasskey,
    ),
];

/// The credential strengths a policy may require. Sessions are only ever issued at one
/// of these, so any other value could never be met.
const ALLOWED_MINIMUMS: [CredentialType; 4] = [
    CredentialType::Any,
    CredentialType::Mfa,
    CredentialType::Passkey,
    CredentialType::AttestedPasskey,
];

/// The fork-only schema attributes of sign-in policies.
pub(crate) fn schema_attributes() -> Vec<SchemaAttribute> {
    vec![
        SchemaAttribute {
            uuid: UUID_SCHEMA_ATTR_SIGN_IN_POLICY_CLIENT,
            name: Attribute::SignInPolicyClient,
            description: "The OAuth2 clients a sign-in policy applies to".to_string(),
            indexed: true,
            multivalue: true,
            syntax: SyntaxType::ReferenceUuidN,
            ..Default::default()
        },
        SchemaAttribute {
            uuid: UUID_SCHEMA_ATTR_SIGN_IN_POLICY_GROUP,
            name: Attribute::SignInPolicyGroup,
            description:
                "The groups whose members a sign-in policy applies to, all accounts if unset"
                    .to_string(),
            multivalue: true,
            syntax: SyntaxType::ReferenceUuidN,
            ..Default::default()
        },
        SchemaAttribute {
            uuid: UUID_SCHEMA_ATTR_SIGN_IN_POLICY_CREDENTIAL_TYPE_MINIMUM,
            name: Attribute::SignInPolicyCredentialTypeMinimum,
            description: "The weakest credential a session may have signed in with".to_string(),
            syntax: SyntaxType::CredentialType,
            ..Default::default()
        },
        SchemaAttribute {
            uuid: UUID_SCHEMA_ATTR_SIGN_IN_POLICY_MAX_AUTH_AGE,
            name: Attribute::SignInPolicyMaxAuthAge,
            description: "The maximum age in seconds of the authentication of a session"
                .to_string(),
            syntax: SyntaxType::Uint32,
            ..Default::default()
        },
        SchemaAttribute {
            uuid: UUID_SCHEMA_ATTR_SIGN_IN_POLICY_SOURCE_CIDR,
            name: Attribute::SignInPolicySourceCidr,
            description: "The networks a sign-in must come from".to_string(),
            multivalue: true,
            syntax: SyntaxType::Utf8StringInsensitiveN,
            ..Default::default()
        },
        SchemaAttribute {
            uuid: UUID_SCHEMA_ATTR_SIGN_IN_POLICY_TIME_WINDOW,
            name: Attribute::SignInPolicyTimeWindow,
            description: "The UTC time windows a sign-in must fall into".to_string(),
            multivalue: true,
            syntax: SyntaxType::Utf8StringInsensitiveN,
            ..Default::default()
        },
        SchemaAttribute {
            uuid: UUID_SCHEMA_ATTR_SIGN_IN_POLICY_REPORT_ONLY,
            name: Attribute::SignInPolicyReportOnly,
            description: "Log the result of a sign-in policy without enforcing it".to_string(),
            syntax: SyntaxType::Boolean,
            ..Default::default()
        },
    ]
}

/// The fork-only schema class of sign-in policies.
pub(crate) fn schema_class() -> SchemaClass {
    SchemaClass {
        uuid: UUID_SCHEMA_CLASS_SIGN_IN_POLICY,
        name: EntryClass::SignInPolicy.into(),
        description: "A sign-in policy for OAuth2 clients".to_string(),
        systemmust: vec![Attribute::Name],
        systemmay: vec![
            Attribute::Description,
            Attribute::SignInPolicyClient,
            Attribute::SignInPolicyGroup,
            Attribute::SignInPolicyCredentialTypeMinimum,
            Attribute::SignInPolicyMaxAuthAge,
            Attribute::SignInPolicySourceCidr,
            Attribute::SignInPolicyTimeWindow,
            Attribute::SignInPolicyReportOnly,
        ],
        ..Default::default()
    }
}

/// A UTC time window, `[days ]HH:MM-HH:MM`.
///
/// `days` is a comma separated list of days (`mon` .. `sun`) or day ranges (`mon-fri`,
/// `fri-mon`), every day if omitted. The start is inclusive and the end exclusive; `24:00`
/// ends at midnight. An end before the start crosses midnight, and belongs to the day it
/// starts on: `fri 22:00-06:00` covers Friday 22:00 to Saturday 06:00.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeWindow {
    /// Monday first.
    days: [bool; 7],
    /// Minutes since midnight.
    start: u16,
    end: u16,
}

const DAY_NAMES: [&str; 7] = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];
const MINUTES_PER_DAY: u16 = 24 * 60;

impl TimeWindow {
    fn parse_day(day: &str) -> Result<usize, String> {
        DAY_NAMES
            .iter()
            .position(|name| *name == day)
            .ok_or_else(|| format!("unknown day '{day}', expected one of {DAY_NAMES:?}"))
    }

    fn parse_time(time: &str) -> Result<u16, String> {
        let invalid = || format!("invalid time '{time}', expected HH:MM");
        let (hours, minutes) = time.split_once(':').ok_or_else(invalid)?;
        if minutes.len() != 2 || hours.is_empty() || hours.len() > 2 {
            return Err(invalid());
        }
        let hours: u16 = hours.parse().map_err(|_| invalid())?;
        let minutes: u16 = minutes.parse().map_err(|_| invalid())?;
        if minutes >= 60 || hours > 24 || (hours == 24 && minutes != 0) {
            return Err(invalid());
        }
        Ok(hours * 60 + minutes)
    }

    /// Whether `now` (UTC) falls into the window. A time that can't be shown in UTC is
    /// outside every window.
    pub fn contains(&self, now: OffsetDateTime) -> bool {
        let Some(now) = now.checked_to_offset(time::UtcOffset::UTC) else {
            return false;
        };
        let day = usize::from(now.weekday().number_days_from_monday());
        let minute = u16::from(now.hour()) * 60 + u16::from(now.minute());
        let day_before = (day + 6) % 7;
        let on = |day: usize| self.days.get(day).copied().unwrap_or(false);
        if self.start < self.end {
            on(day) && self.start <= minute && minute < self.end
        } else {
            (on(day) && minute >= self.start) || (on(day_before) && minute < self.end)
        }
    }
}

impl FromStr for TimeWindow {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let value = value.trim().to_lowercase();
        let (days_part, times) = match value.rsplit_once(char::is_whitespace) {
            Some((days, times)) => (Some(days.trim()), times),
            None => (None, value.as_str()),
        };

        let mut days = [days_part.is_none(); 7];
        let set = |days: &mut [bool; 7], day: usize| {
            if let Some(slot) = days.get_mut(day) {
                *slot = true;
            }
        };
        if let Some(days_part) = days_part {
            for item in days_part.split(',').map(str::trim) {
                match item.split_once('-') {
                    Some((from, to)) => {
                        let from = Self::parse_day(from.trim())?;
                        let to = Self::parse_day(to.trim())?;
                        let mut day = from;
                        loop {
                            set(&mut days, day);
                            if day == to {
                                break;
                            }
                            day = (day + 1) % 7;
                        }
                    }
                    None => set(&mut days, Self::parse_day(item)?),
                }
            }
        }

        let (start, end) = times
            .split_once('-')
            .ok_or_else(|| format!("invalid time range '{times}', expected HH:MM-HH:MM"))?;
        let start = Self::parse_time(start)?;
        let end = Self::parse_time(end)?;
        if start >= MINUTES_PER_DAY {
            return Err("a time window can't start at 24:00".to_string());
        }
        if start == end {
            return Err(
                "a time window can't be empty, use 00:00-24:00 for a whole day".to_string(),
            );
        }
        Ok(TimeWindow { days, start, end })
    }
}

/// The credential strength a session was authenticated with.
fn session_strength(auth_type: AuthType) -> Option<CredentialType> {
    match auth_type {
        AuthType::Anonymous => None,
        AuthType::Password | AuthType::GeneratedPassword => Some(CredentialType::Any),
        AuthType::OAuth2Trust => Some(CredentialType::External),
        AuthType::PasswordTotp | AuthType::PasswordBackupCode | AuthType::PasswordSecurityKey => {
            Some(CredentialType::Mfa)
        }
        AuthType::Passkey => Some(CredentialType::Passkey),
        AuthType::AttestedPasskey => Some(CredentialType::AttestedPasskey),
    }
}

/// The minimum credential strength requested by RFC 9470 `acr_values`: the weakest of
/// the values the server knows. `None` if none is known.
pub fn acr_values_minimum(acr_values: &str) -> Option<CredentialType> {
    acr_values
        .split_whitespace()
        .filter_map(|requested| {
            ACR_VALUES
                .iter()
                .find(|(acr, _)| *acr == requested)
                .map(|(_, strength)| *strength)
        })
        .min()
}

/// The result of a policy, ordered from the most to the least permissive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Outcome {
    Allow,
    Reauthenticate,
    Authenticate,
    Deny,
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Outcome::Allow => "allow",
            Outcome::Reauthenticate => "reauthenticate",
            Outcome::Authenticate => "authenticate",
            Outcome::Deny => "deny",
        })
    }
}

/// A requirement of a sign-in policy that a request did not meet. The names of
/// [`SignInPolicyReason::as_str`] are stable: they are in the server log and in the audit
/// events, and nowhere else.
///
/// They are never sent to the OAuth2 client: not in the parameters of a redirect, not by the
/// token endpoint, and not by the JSON authorise API. The person who signs in is told a general
/// cause on their own page of the web UI, see [`SignInCause`], and never these names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SignInPolicyReason {
    /// The policy has values that can't be read.
    InvalidPolicy,
    /// The account is outside its validity window, or the session the person signed in with
    /// has ended.
    AccountState,
    /// The credential of the session is too weak.
    CredentialTypeMinimum,
    /// The authentication is too old.
    MaxAuthAge,
    /// The person's address is not in an allowed network.
    SourceCidr,
    /// The time is outside the allowed windows.
    TimeWindow,
}

impl SignInPolicyReason {
    pub fn as_str(self) -> &'static str {
        match self {
            SignInPolicyReason::InvalidPolicy => "invalid_policy",
            SignInPolicyReason::AccountState => "account_state",
            SignInPolicyReason::CredentialTypeMinimum => "credential_type_minimum",
            SignInPolicyReason::MaxAuthAge => "max_auth_age",
            SignInPolicyReason::SourceCidr => "source_cidr",
            SignInPolicyReason::TimeWindow => "time_window",
        }
    }
}

fn reason_names(reasons: &[SignInPolicyReason]) -> Vec<&'static str> {
    reasons.iter().map(|reason| reason.as_str()).collect()
}

/// Something a policy may ask about a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fact<T> {
    /// What the server knows. `None` meets no requirement.
    Known(Option<T>),
    /// The request can't tell, by its nature: the requirement is not applied to it.
    NotChecked,
}

/// What a policy is evaluated against.
struct SignInFacts {
    account_valid: bool,
    strength: Fact<CredentialType>,
    auth_time: Fact<OffsetDateTime>,
    /// The address of the person, never that of a server acting for them.
    source: Fact<IpAddr>,
    now: OffsetDateTime,
    /// The person can still be asked to sign in or to re-authenticate.
    can_step_up: bool,
}

impl SignInFacts {
    /// A step-up is asked for once; after the user came back from it, deny.
    fn step_up(&self, outcome: Outcome) -> Outcome {
        if self.can_step_up {
            outcome
        } else {
            Outcome::Deny
        }
    }

    /// Whether a session of `strength` is as strong as `minimum`. The one rule for the policies,
    /// for the requested `acr_values` and for the `acr` claim.
    fn strength_meets(strength: CredentialType, minimum: CredentialType) -> bool {
        strength >= minimum
    }

    fn check_strength(&self, minimum: CredentialType) -> Outcome {
        match self.strength {
            Fact::NotChecked => Outcome::Allow,
            Fact::Known(Some(strength)) if Self::strength_meets(strength, minimum) => {
                Outcome::Allow
            }
            Fact::Known(_) => self.step_up(Outcome::Authenticate),
        }
    }

    fn check_auth_age(&self, max_age: u32) -> Outcome {
        // Whole seconds, as for the OIDC max_age parameter.
        let deadline = (self.now - Duration::from_secs(u64::from(max_age))).truncate_to_second();
        match self.auth_time {
            Fact::NotChecked => Outcome::Allow,
            Fact::Known(Some(at)) if at.truncate_to_second() > deadline => Outcome::Allow,
            Fact::Known(_) => self.step_up(Outcome::Reauthenticate),
        }
    }

    fn check_source(&self, cidrs: &[IpCidr]) -> Outcome {
        match self.source {
            Fact::NotChecked => Outcome::Allow,
            Fact::Known(Some(ip)) if cidrs.iter().any(|cidr| cidr.contains(&ip)) => Outcome::Allow,
            Fact::Known(_) => Outcome::Deny,
        }
    }

    fn check_time(&self, windows: &[TimeWindow]) -> Outcome {
        if windows.iter().any(|window| window.contains(self.now)) {
            Outcome::Allow
        } else {
            Outcome::Deny
        }
    }
}

/// Parse a source network. Client addresses are canonical, so an IPv4 client never has an
/// IPv4-mapped IPv6 address: a network of those, such as `::ffff:10.0.0.0/104`, is the IPv4
/// network it stands for. A wider IPv6 network such as `::/0` holds IPv6 clients only.
fn parse_source_cidr(value: &str) -> Result<IpCidr, cidr::errors::NetworkParseError> {
    let cidr = IpCidr::from_str(value)?;
    let mapped = match &cidr {
        IpCidr::V6(v6) => v6
            .network_length()
            .checked_sub(96)
            .zip(v6.first_address().to_ipv4_mapped())
            .and_then(|(length, address)| Ipv4Cidr::new(address, length).ok()),
        IpCidr::V4(_) => None,
    };
    Ok(mapped.map_or(cidr, IpCidr::V4))
}

/// A source network as an administrator writes it. What is wrong with one is said in the words with
/// which the server refuses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceNetwork(IpCidr);

impl SourceNetwork {
    pub fn contains(&self, address: &IpAddr) -> bool {
        self.0.contains(address)
    }
}

impl FromStr for SourceNetwork {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        parse_source_cidr(value)
            .map(SourceNetwork)
            .map_err(|err| format!("invalid network '{value}': {err}"))
    }
}

/// A sign-in policy, as loaded from its entry.
struct SignInPolicy {
    uuid: Uuid,
    name: String,
    groups: Option<BTreeSet<Uuid>>,
    minimum: Option<CredentialType>,
    max_auth_age: Option<u32>,
    source_cidrs: Vec<IpCidr>,
    time_windows: Vec<TimeWindow>,
    report_only: bool,
    /// Values that don't parse (written by a path that skipped validation): the policy
    /// then denies, so that a broken restriction never fails open.
    invalid: bool,
}

impl SignInPolicy {
    fn from_entry(entry: &EntrySealedCommitted) -> Self {
        let mut invalid = false;
        let source_cidrs = entry
            .get_ava_iter_iutf8(Attribute::SignInPolicySourceCidr)
            .into_iter()
            .flatten()
            .filter_map(|cidr| parse_source_cidr(cidr).map_err(|_| invalid = true).ok())
            .collect();
        let time_windows = entry
            .get_ava_iter_iutf8(Attribute::SignInPolicyTimeWindow)
            .into_iter()
            .flatten()
            .filter_map(|window| {
                TimeWindow::from_str(window)
                    .map_err(|_| invalid = true)
                    .ok()
            })
            .collect();
        let minimum =
            entry.get_ava_single_credential_type(Attribute::SignInPolicyCredentialTypeMinimum);
        if minimum.is_some_and(|minimum| !ALLOWED_MINIMUMS.contains(&minimum)) {
            invalid = true;
        }

        SignInPolicy {
            uuid: entry.get_uuid(),
            name: entry
                .get_ava_single_iname(Attribute::Name)
                .map(str::to_string)
                .unwrap_or_else(|| entry.get_uuid().to_string()),
            groups: entry
                .get_ava_refer(Attribute::SignInPolicyGroup)
                .filter(|groups| !groups.is_empty())
                .cloned(),
            minimum,
            max_auth_age: entry.get_ava_single_uint32(Attribute::SignInPolicyMaxAuthAge),
            source_cidrs,
            time_windows,
            report_only: entry
                .get_ava_single_bool(Attribute::SignInPolicyReportOnly)
                .unwrap_or(false),
            invalid,
        }
    }

    fn applies_to(&self, memberof: Option<&BTreeSet<Uuid>>) -> bool {
        match &self.groups {
            None => true,
            Some(groups) => memberof.is_some_and(|memberof| !groups.is_disjoint(memberof)),
        }
    }

    /// The policy's outcome and the requirements that were not met.
    fn evaluate(&self, facts: &SignInFacts) -> (Outcome, Vec<SignInPolicyReason>) {
        let mut outcome = Outcome::Allow;
        let mut reasons = Vec::new();
        let mut fail = |result: Outcome, reason: SignInPolicyReason| {
            if result != Outcome::Allow {
                outcome = outcome.max(result);
                reasons.push(reason);
            }
        };

        if self.invalid {
            fail(Outcome::Deny, SignInPolicyReason::InvalidPolicy);
        }
        if !facts.account_valid {
            fail(Outcome::Deny, SignInPolicyReason::AccountState);
        }
        if let Some(minimum) = self.minimum {
            fail(
                facts.check_strength(minimum),
                SignInPolicyReason::CredentialTypeMinimum,
            );
        }
        if let Some(max_age) = self.max_auth_age {
            fail(
                facts.check_auth_age(max_age),
                SignInPolicyReason::MaxAuthAge,
            );
        }
        if !self.source_cidrs.is_empty() {
            fail(
                facts.check_source(&self.source_cidrs),
                SignInPolicyReason::SourceCidr,
            );
        }
        if !self.time_windows.is_empty() {
            fail(
                facts.check_time(&self.time_windows),
                SignInPolicyReason::TimeWindow,
            );
        }
        (outcome, reasons)
    }

    /// The requirements of the policy that `facts` can't tell about, for the log.
    fn not_checked(&self, facts: &SignInFacts) -> Vec<SignInPolicyReason> {
        let mut not_checked = Vec::new();
        if self.minimum.is_some() && facts.strength == Fact::NotChecked {
            not_checked.push(SignInPolicyReason::CredentialTypeMinimum);
        }
        if self.max_auth_age.is_some() && facts.auth_time == Fact::NotChecked {
            not_checked.push(SignInPolicyReason::MaxAuthAge);
        }
        if !self.source_cidrs.is_empty() && facts.source == Fact::NotChecked {
            not_checked.push(SignInPolicyReason::SourceCidr);
        }
        not_checked
    }
}

/// What the enforced policies of a request come to.
struct Enforced {
    /// The strongest outcome.
    outcome: Outcome,
    /// What to tell the person, unless the outcome is [`Outcome::Allow`].
    cause: Option<SignInCause>,
}

impl Enforced {
    fn add(&mut self, outcome: Outcome, cause: Option<SignInCause>) {
        self.outcome = self.outcome.max(outcome);
        self.cause = self.cause.into_iter().chain(cause).reduce(SignInCause::or);
    }
}

/// The sign-in policy entries of the client `client_uuid`.
fn client_policies<'a, T: QueryServerTransaction<'a>>(
    qs: &mut T,
    client_uuid: Uuid,
) -> Result<Vec<Arc<EntrySealedCommitted>>, Oauth2Error> {
    qs.internal_search(filter!(f_and!([
        f_eq(Attribute::Class, EntryClass::SignInPolicy.into()),
        f_eq(
            Attribute::SignInPolicyClient,
            PartialValue::Refer(client_uuid)
        )
    ])))
    .map_err(Oauth2Error::ServerError)
}

/// The request that policies are evaluated for, as it is logged and audited.
struct EvaluatedRequest<'a> {
    client_name: &'a str,
    client_uuid: Uuid,
    account_uuid: Uuid,
    actor: AuditActor,
    /// The grant type of a token request, `None` for an authorisation request.
    grant_type: Option<&'static str>,
    /// The OAuth2 session that a refresh token renews.
    oauth2_session_id: Option<Uuid>,
}

impl EvaluatedRequest<'_> {
    /// Evaluate the policies in `entries` that apply to a member of `memberof`, log each
    /// result, and report the policies that deny the request to `audit`. Returns what the
    /// enforced policies come to: those that only report have no part in it.
    fn evaluate(
        &self,
        entries: &[Arc<EntrySealedCommitted>],
        memberof: Option<&BTreeSet<Uuid>>,
        facts: &SignInFacts,
        audit: &AuditSender,
        ct: Duration,
    ) -> Enforced {
        let mut enforced = Enforced {
            outcome: Outcome::Allow,
            cause: None,
        };
        for policy in entries
            .iter()
            .map(|entry| SignInPolicy::from_entry(entry.as_ref()))
            .filter(|policy| policy.applies_to(memberof))
        {
            let (outcome, reasons) = policy.evaluate(facts);
            info!(
                sign_in_policy = %policy.name,
                policy_uuid = %policy.uuid,
                client = %self.client_name,
                client_uuid = %self.client_uuid,
                account_uuid = %self.account_uuid,
                request = self.request_name(),
                %outcome,
                report_only = policy.report_only,
                reasons = ?reason_names(&reasons),
                not_checked = ?reason_names(&policy.not_checked(facts)),
                "sign-in policy decision"
            );
            if policy.report_only {
                continue;
            }
            enforced.add(outcome, SignInCause::of(&policy, &reasons));
            if outcome == Outcome::Deny {
                audit.emit(self.denial_event(&policy, &reasons, ct));
            }
        }
        enforced
    }

    fn request_name(&self) -> &'static str {
        self.grant_type.unwrap_or("authorise")
    }

    fn denial_event(
        &self,
        policy: &SignInPolicy,
        reasons: &[SignInPolicyReason],
        ct: Duration,
    ) -> AuditEvent {
        let mut event = AuditEvent::policy_decision(
            policy.name.as_str(),
            AuditOutcome::Denied,
            reason_names(reasons).join(","),
            ct,
        )
        .with_actor(self.actor.clone())
        .with_target(AuditTarget::new(
            TargetKind::OAuth2Client,
            self.client_uuid,
            self.client_name,
        ));
        let details = event.details_mut();
        details.client_id = Some(self.client_name.to_string());
        details.grant_type = self.grant_type.map(str::to_string);
        details.session_id = self.oauth2_session_id;
        details
            .extra
            .insert("client_uuid".to_string(), self.client_uuid.to_string());
        details
            .extra
            .insert("policy_uuid".to_string(), policy.uuid.to_string());
        event
    }

    fn log_result(&self, enforced: Outcome) {
        if enforced == Outcome::Deny {
            security_info!(
                client = %self.client_name,
                client_uuid = %self.client_uuid,
                account_uuid = %self.account_uuid,
                request = self.request_name(),
                enforced_outcome = %enforced,
                "sign-in denied by policy"
            );
        } else {
            info!(
                client = %self.client_name,
                client_uuid = %self.client_uuid,
                account_uuid = %self.account_uuid,
                request = self.request_name(),
                enforced_outcome = %enforced,
                "sign-in policy result"
            );
        }
    }
}

impl IdmServerProxyReadTransaction<'_> {
    /// [`IdmServerProxyReadTransaction::check_oauth2_authorisation`], then the client's
    /// sign-in policies and the requested `acr_values`: when the request would proceed
    /// (to consent, or straight to the client), they may ask the user to sign in or
    /// re-authenticate first, or deny it. The JSON authorise API goes through here, and learns
    /// nothing about the cause.
    pub fn kubidm_check_oauth2_authorisation(
        &mut self,
        maybe_ident: Option<&Identity>,
        auth_req: &AuthorisationRequest,
        auth_req_ctx: &AuthorisationRequestContext,
        ct: Duration,
    ) -> Result<AuthoriseResponse, Oauth2Error> {
        self.kubidm_explain_oauth2_authorisation(maybe_ident, auth_req, auth_req_ctx, ct)
            .answer
    }

    /// The same decision, with the cause if the policies did not let the request proceed. Only
    /// for the web UI, which tells it to the person who is signed in.
    pub fn kubidm_explain_oauth2_authorisation(
        &mut self,
        maybe_ident: Option<&Identity>,
        auth_req: &AuthorisationRequest,
        auth_req_ctx: &AuthorisationRequestContext,
        ct: Duration,
    ) -> ExplainedAuthorisation {
        let response = self.check_oauth2_authorisation(maybe_ident, auth_req, auth_req_ctx, ct);
        let proceeds = matches!(
            response,
            Ok(AuthoriseResponse::ConsentRequested { .. } | AuthoriseResponse::Permitted(_))
        );
        let Some(ident) = maybe_ident.filter(|_| proceeds) else {
            return response.into();
        };
        match check_authorise(
            &mut self.qs_read,
            ident,
            auth_req,
            auth_req_ctx.is_resumed(),
            ct,
        ) {
            Ok(None) => response.into(),
            Ok(Some(stopped)) => stopped,
            Err(err) => ExplainedAuthorisation {
                answer: Err(err),
                cause: None,
            },
        }
    }
}

/// Evaluate the sign-in policies of the client, and the requested `acr_values`, for an
/// authorisation request of `ident` that would otherwise proceed.
///
/// `Ok(None)` lets the request proceed. Otherwise the answer asks the user to sign in or
/// re-authenticate first, or is `Err(Oauth2Error::AccessDenied)`, which denies it.
fn check_authorise(
    qs: &mut QueryServerReadTransaction<'_>,
    ident: &Identity,
    auth_req: &AuthorisationRequest,
    resumed: bool,
    ct: Duration,
) -> Result<Option<ExplainedAuthorisation>, Oauth2Error> {
    let client_name = auth_req.client_id.as_str();
    let client = qs
        .internal_search(filter!(f_and!([
            f_eq(Attribute::Class, EntryClass::OAuth2ResourceServer.into()),
            f_eq(Attribute::Name, PartialValue::new_iname(client_name))
        ])))
        .map_err(Oauth2Error::ServerError)?
        .pop()
        // check_oauth2_authorisation already accepted the client.
        .ok_or(Oauth2Error::InvalidClientId)?;
    let client_uuid = client.get_uuid();

    let entries = client_policies(qs, client_uuid)?;
    let acr_values = auth_req.oidc_ext.acr_values.as_deref();
    let requested_minimum = acr_values.and_then(acr_values_minimum);
    if entries.is_empty() && requested_minimum.is_none() {
        return Ok(None);
    }

    let facts = SignInFacts {
        // The identity of an account that is not valid is refused before.
        account_valid: true,
        strength: Fact::Known(
            ident
                .get_session()
                .and_then(|session| session_strength(session.type_)),
        ),
        auth_time: Fact::Known(ident.last_verified_at()),
        source: Fact::Known(source_address(ident.source())),
        now: OffsetDateTime::UNIX_EPOCH + ct,
        can_step_up: !resumed,
    };
    let account_uuid = ident.get_uuid();
    let request = EvaluatedRequest {
        client_name,
        client_uuid,
        account_uuid,
        actor: AuditActor::from_ident(ident),
        grant_type: None,
        oauth2_session_id: None,
    };
    let mut enforced = request.evaluate(&entries, ident.get_memberof(), &facts, qs.audit(), ct);

    if let Some(minimum) = requested_minimum {
        let outcome = facts.check_strength(minimum);
        enforced.add(
            outcome,
            (outcome != Outcome::Allow).then_some(SignInCause::Credential(minimum)),
        );
        info!(
            client = %client_name,
            %client_uuid,
            %account_uuid,
            acr_values = acr_values.unwrap_or_default(),
            %outcome,
            "sign-in acr_values decision"
        );
    }

    request.log_result(enforced.outcome);

    // A session is recorded a moment after the sign-in, and until then it has no known strength.
    // Someone who just used a passkey must not be told to use one. A client certificate never has a
    // recorded session: it uses the UUID of the certificate's entry, so there is nothing to wait
    // for.
    let session_pending = matches!(enforced.cause, Some(SignInCause::Credential(_)))
        && ident.get_session().is_none()
        && ident.last_verified_at().is_some()
        && !qs
            .internal_exists_uuid(ident.get_session_id())
            .unwrap_or(true);
    let cause = if session_pending {
        Some(SignInCause::SessionPending)
    } else {
        enforced.cause
    };

    let display_name = || {
        client
            .get_ava_single_utf8(Attribute::DisplayName)
            .unwrap_or(client_name)
            .to_string()
    };
    let answer = match enforced.outcome {
        Outcome::Allow => return Ok(None),
        Outcome::Reauthenticate => Ok(AuthoriseResponse::ReauthenticationRequired {
            client_name: display_name(),
        }),
        Outcome::Authenticate => Ok(AuthoriseResponse::AuthenticationRequired {
            client_name: display_name(),
            login_hint: auth_req.oidc_ext.login_hint.clone(),
        }),
        Outcome::Deny => Err(Oauth2Error::AccessDenied),
    };
    Ok(Some(ExplainedAuthorisation { answer, cause }))
}

/// The address that the source networks of a policy are compared with.
pub(crate) fn source_address(source: &Source) -> Option<IpAddr> {
    match source {
        Source::Https(ip) | Source::Ldaps(ip) => Some(*ip),
        Source::Internal => None,
    }
}

/// A request at the token endpoint that completes or renews the sign-in of a person: the
/// client exchanges an authorisation code, or uses a refresh token.
pub(super) struct TokenRequest<'a> {
    pub(super) client: &'a Oauth2RS,
    pub(super) grant_type: &'static str,
    pub(super) account_uuid: Uuid,
    /// The session the person authorised the client with.
    pub(super) parent_session_id: Uuid,
    /// The OAuth2 session a refresh token renews, `None` for an authorisation code.
    pub(super) oauth2_session_id: Option<Uuid>,
    /// When the person proved who they are. `None` for a sign-in with an API token.
    pub(super) auth_time: Option<OffsetDateTime>,
    /// Where the request comes from.
    pub(super) source: &'a Source,
}

impl IdmServerProxyWriteTransaction<'_> {
    /// Evaluate the sign-in policies of the client for a token request that would otherwise
    /// succeed. `Err(Oauth2Error::InvalidGrant)` denies it. Nothing is written, and nothing
    /// may be written before the call: a denied client may try again with the same refresh
    /// token.
    ///
    /// Of the policies' requirements:
    ///
    /// - the scope of the policy (client and groups), the state of the account and of the
    ///   person's session, and the time window are checked as they are now;
    /// - the credential strength is that of the session the person signed in with. A session
    ///   that has not replicated to this server yet is not checked for a code, which is only
    ///   issued after the check at sign-in a moment ago, and fails for a refresh token;
    /// - the source network is only checked for a public client, which runs on the person's
    ///   device. A confidential client sends the request from its own server;
    /// - the authentication age is not checked: it is a requirement for signing in to the
    ///   client, and a renewal is not a sign-in.
    pub(super) fn check_token_request_policies(
        &mut self,
        token_request: &TokenRequest<'_>,
        ct: Duration,
    ) -> Result<(), Oauth2Error> {
        let TokenRequest {
            client,
            grant_type,
            account_uuid,
            parent_session_id,
            oauth2_session_id,
            auth_time,
            source,
        } = *token_request;

        let entries = client_policies(&mut self.qs_write, client.uuid())?;
        if entries.is_empty() {
            return Ok(());
        }

        let account = self
            .qs_write
            .internal_search_uuid(account_uuid)
            .map_err(Oauth2Error::ServerError)?;
        let session = account
            .get_ava_as_session_map(Attribute::UserAuthTokenSession)
            .and_then(|sessions| sessions.get(&parent_session_id));
        let api_token = account
            .get_ava_as_apitoken_map(Attribute::ApiTokenSession)
            .and_then(|tokens| tokens.get(&parent_session_id));

        let within_valid_time = Account::check_within_valid_time(
            ct,
            account
                .get_ava_single_datetime(Attribute::AccountValidFrom)
                .as_ref(),
            account
                .get_ava_single_datetime(Attribute::AccountExpire)
                .as_ref(),
        );
        let now = OffsetDateTime::UNIX_EPOCH + ct;
        let session_ended = match (session, api_token) {
            // An expired session is only marked as revoked at the next change of the account.
            (Some(session), _) => match &session.state {
                SessionState::RevokedAt(_) => true,
                SessionState::ExpiresAt(expiry) => *expiry <= now,
                SessionState::NeverExpires => false,
            },
            (None, Some(api_token)) => api_token.expiry.is_some_and(|expiry| expiry <= now),
            // A deleted API token leaves no trace, while a person's session that is not known
            // here has not replicated yet.
            (None, None) => auth_time.is_none(),
        };

        let facts = SignInFacts {
            account_valid: within_valid_time && !session_ended,
            strength: match session {
                Some(session) => Fact::Known(session_strength(session.type_)),
                None if oauth2_session_id.is_none() && auth_time.is_some() => Fact::NotChecked,
                None => Fact::Known(None),
            },
            auth_time: Fact::NotChecked,
            source: if client.is_basic() {
                Fact::NotChecked
            } else {
                Fact::Known(source_address(source))
            },
            now,
            can_step_up: false,
        };

        let mut actor = AuditActor::of_entry(account.as_ref()).with_session(parent_session_id);
        if let Some(session) = session {
            actor = actor.with_auth_method(AuthMethod::from(session.type_));
        }
        let request = EvaluatedRequest {
            client_name: client.name(),
            client_uuid: client.uuid(),
            account_uuid,
            actor,
            grant_type: Some(grant_type),
            oauth2_session_id,
        };
        let enforced = request.evaluate(
            &entries,
            account.get_ava_refer(Attribute::MemberOf),
            &facts,
            self.qs_write.audit(),
            ct,
        );
        // The client learns nothing about the cause.
        request.log_result(enforced.outcome);

        if enforced.outcome == Outcome::Allow {
            Ok(())
        } else {
            Err(Oauth2Error::InvalidGrant)
        }
    }
}

fn invalid_attribute(attr: &Attribute, message: &str) -> OperationError {
    error!(%attr, %message, "invalid sign-in policy");
    OperationError::InvalidAttribute(format!("{attr}: {message}"))
}

/// Validate the values of a sign-in policy being created or modified. Other entries are
/// left alone.
pub(crate) fn validate_entry<VALID, STATE>(
    qs: &mut QueryServerWriteTransaction,
    entry: &Entry<VALID, STATE>,
) -> Result<(), OperationError> {
    if !entry.attribute_equality(Attribute::Class, &EntryClass::SignInPolicy.into()) {
        return Ok(());
    }

    for cidr in entry
        .get_ava_iter_iutf8(Attribute::SignInPolicySourceCidr)
        .into_iter()
        .flatten()
    {
        SourceNetwork::from_str(cidr)
            .map_err(|err| invalid_attribute(&Attribute::SignInPolicySourceCidr, &err))?;
    }

    for window in entry
        .get_ava_iter_iutf8(Attribute::SignInPolicyTimeWindow)
        .into_iter()
        .flatten()
    {
        TimeWindow::from_str(window)
            .map_err(|err| invalid_attribute(&Attribute::SignInPolicyTimeWindow, &err))?;
    }

    if let Some(minimum) =
        entry.get_ava_single_credential_type(Attribute::SignInPolicyCredentialTypeMinimum)
    {
        if !ALLOWED_MINIMUMS.contains(&minimum) {
            return Err(invalid_attribute(
                &Attribute::SignInPolicyCredentialTypeMinimum,
                &format!("'{minimum}' is not supported, use any, mfa, passkey or attested_passkey"),
            ));
        }
    }

    if entry.get_ava_single_uint32(Attribute::SignInPolicyMaxAuthAge) == Some(0) {
        return Err(invalid_attribute(
            &Attribute::SignInPolicyMaxAuthAge,
            "must be a positive number of seconds",
        ));
    }

    let references = [
        (
            Attribute::SignInPolicyClient,
            EntryClass::OAuth2ResourceServer,
            "an OAuth2 client",
        ),
        (Attribute::SignInPolicyGroup, EntryClass::Group, "a group"),
    ];
    for (attr, class, what) in references {
        for uuid in entry.get_ava_refer(attr.clone()).into_iter().flatten() {
            let is_class = qs
                .internal_search(filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(*uuid))))?
                .first()
                .is_some_and(|target| target.attribute_equality(Attribute::Class, &class.into()));
            if !is_class {
                return Err(invalid_attribute(&attr, &format!("{uuid} is not {what}")));
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Friday 2026-12-18 00:00 UTC.
    const FRIDAY: i64 = 1_797_552_000;

    /// UTC time `days` after Friday 2026-12-18, at `hour:minute`.
    fn at(days: i64, hour: i64, minute: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(FRIDAY + days * 86_400 + hour * 3_600 + minute * 60)
            .expect("valid timestamp")
    }

    fn window(value: &str) -> TimeWindow {
        TimeWindow::from_str(value).expect("valid window")
    }

    #[test]
    fn source_cidr_parse() {
        for (value, expected) in [
            ("10.0.0.0/8", "10.0.0.0/8"),
            ("2001:db8::/32", "2001:db8::/32"),
            // Networks of IPv4-mapped addresses.
            ("::ffff:10.0.0.0/104", "10.0.0.0/8"),
            ("::ffff:192.0.2.7", "192.0.2.7/32"),
            ("::ffff:0:0/96", "0.0.0.0/0"),
            // Wider than the mapped addresses, or without them.
            ("::/0", "::/0"),
            ("::/96", "::/96"),
            ("::fffe:0:0/95", "::fffe:0:0/95"),
        ] {
            assert_eq!(
                parse_source_cidr(value).expect(value),
                IpCidr::from_str(expected).expect(expected),
                "{value}"
            );
        }
        for bad in ["", "10.0.0.1/8", "::ffff:10.0.0.1/104", "10.0.0.0/33"] {
            assert!(parse_source_cidr(bad).is_err(), "{bad} was accepted");
        }

        let office = parse_source_cidr("::ffff:10.0.0.0/104").expect("cidr");
        assert!(office.contains(&IpAddr::from([10, 1, 2, 3])));
        assert!(!office.contains(&IpAddr::from([11, 1, 2, 3])));
        let ipv6_only = parse_source_cidr("::/0").expect("cidr");
        assert!(!ipv6_only.contains(&IpAddr::from([10, 1, 2, 3])));
    }

    #[test]
    fn time_window_parse() {
        assert_eq!(
            window("08:00-18:00"),
            TimeWindow {
                days: [true; 7],
                start: 8 * 60,
                end: 18 * 60
            }
        );
        assert_eq!(
            window("Mon-Fri 8:30-24:00").days,
            [true, true, true, true, true, false, false]
        );
        assert_eq!(
            window("sat,sun,mon 00:00-01:00").days,
            [true, false, false, false, false, true, true]
        );
        assert_eq!(
            window("fri-mon 00:00-01:00").days,
            [true, false, false, false, true, true, true]
        );
        for bad in [
            "",
            "08:00",
            "8-18",
            "08:00-08:00",
            "24:00-01:00",
            "08:60-09:00",
            "25:00-26:00",
            "08:00-24:01",
            "funday 08:00-09:00",
            "mon-funday 08:00-09:00",
            "mon 08:00-09:00 extra",
        ] {
            assert!(TimeWindow::from_str(bad).is_err(), "{bad} was accepted");
        }
    }

    #[test]
    fn time_window_contains() {
        // 2026-12-18 is a Friday.
        let office = window("mon-fri 08:00-18:00");
        assert!(office.contains(at(0, 8, 0)));
        assert!(office.contains(at(0, 17, 59)));
        assert!(!office.contains(at(0, 18, 0)));
        assert!(!office.contains(at(1, 12, 0)));
        // Windows are UTC: 09:00 at UTC+2 is 07:00 UTC.
        assert!(!office.contains(
            at(0, 9, 0).replace_offset(time::UtcOffset::from_hms(2, 0, 0).expect("offset"))
        ));

        let night = window("fri 22:00-06:00");
        assert!(night.contains(at(0, 23, 0)));
        assert!(night.contains(at(1, 5, 59)));
        assert!(!night.contains(at(1, 23, 0)));
        assert!(!night.contains(at(0, 5, 0)));

        assert!(window("00:00-24:00").contains(at(2, 23, 59)));
    }

    #[test]
    fn acr_values_minimum_is_the_weakest_known() {
        assert_eq!(
            acr_values_minimum("urn:kubidm:acr:mfa"),
            Some(CredentialType::Mfa)
        );
        assert_eq!(
            acr_values_minimum("urn:kubidm:acr:passkey unknown urn:kubidm:acr:mfa"),
            Some(CredentialType::Mfa)
        );
        assert_eq!(acr_values_minimum("unknown"), None);
        assert_eq!(acr_values_minimum(""), None);
    }

    fn facts(strength: Option<CredentialType>, resumed: bool) -> SignInFacts {
        let now = at(0, 12, 0);
        SignInFacts {
            account_valid: true,
            strength: Fact::Known(strength),
            auth_time: Fact::Known(Some(now - Duration::from_secs(600))),
            source: Fact::Known(Some(IpAddr::from([10, 1, 2, 3]))),
            now,
            can_step_up: !resumed,
        }
    }

    fn policy() -> SignInPolicy {
        SignInPolicy {
            uuid: Uuid::new_v4(),
            name: "test".to_string(),
            groups: None,
            minimum: None,
            max_auth_age: None,
            source_cidrs: Vec::new(),
            time_windows: Vec::new(),
            report_only: false,
            invalid: false,
        }
    }

    #[test]
    fn policy_evaluation() {
        let any = facts(Some(CredentialType::Any), false);
        assert_eq!(policy().evaluate(&any), (Outcome::Allow, vec![]));

        let strength = SignInPolicy {
            minimum: Some(CredentialType::Mfa),
            ..policy()
        };
        assert_eq!(
            strength.evaluate(&any),
            (
                Outcome::Authenticate,
                vec![SignInPolicyReason::CredentialTypeMinimum]
            )
        );
        assert_eq!(
            strength.evaluate(&facts(Some(CredentialType::Any), true)).0,
            Outcome::Deny
        );
        assert_eq!(
            strength
                .evaluate(&facts(Some(CredentialType::Passkey), false))
                .0,
            Outcome::Allow
        );
        // External (trusted OAuth2 provider) sessions are weaker than MFA.
        assert_eq!(
            strength
                .evaluate(&facts(Some(CredentialType::External), false))
                .0,
            Outcome::Authenticate
        );
        assert_eq!(
            strength.evaluate(&facts(None, false)).0,
            Outcome::Authenticate
        );

        let age = SignInPolicy {
            max_auth_age: Some(300),
            ..policy()
        };
        assert_eq!(
            age.evaluate(&any),
            (
                Outcome::Reauthenticate,
                vec![SignInPolicyReason::MaxAuthAge]
            )
        );
        let fresh = SignInPolicy {
            max_auth_age: Some(3600),
            ..policy()
        };
        assert_eq!(fresh.evaluate(&any).0, Outcome::Allow);

        let source = SignInPolicy {
            source_cidrs: vec![IpCidr::from_str("10.1.0.0/16").expect("cidr")],
            ..policy()
        };
        assert_eq!(source.evaluate(&any).0, Outcome::Allow);
        let elsewhere = SignInPolicy {
            source_cidrs: vec![IpCidr::from_str("192.168.0.0/16").expect("cidr")],
            ..policy()
        };
        assert_eq!(
            elsewhere.evaluate(&any),
            (Outcome::Deny, vec![SignInPolicyReason::SourceCidr])
        );
        let internal = SignInFacts {
            source: Fact::Known(None),
            ..facts(Some(CredentialType::Any), false)
        };
        assert_eq!(source.evaluate(&internal).0, Outcome::Deny);

        let closed = SignInPolicy {
            time_windows: vec![window("sat,sun 00:00-24:00")],
            ..policy()
        };
        assert_eq!(
            closed.evaluate(&any),
            (Outcome::Deny, vec![SignInPolicyReason::TimeWindow])
        );

        // Deny wins over a step-up, and every failed requirement is reported.
        let all = SignInPolicy {
            minimum: Some(CredentialType::Mfa),
            max_auth_age: Some(300),
            time_windows: vec![window("sat,sun 00:00-24:00")],
            ..policy()
        };
        assert_eq!(
            all.evaluate(&any),
            (
                Outcome::Deny,
                vec![
                    SignInPolicyReason::CredentialTypeMinimum,
                    SignInPolicyReason::MaxAuthAge,
                    SignInPolicyReason::TimeWindow
                ]
            )
        );

        // What a request can't tell is not a failure, and is named for the log.
        let renewal = SignInFacts {
            strength: Fact::NotChecked,
            auth_time: Fact::NotChecked,
            source: Fact::NotChecked,
            ..facts(None, true)
        };
        let everything = SignInPolicy {
            minimum: Some(CredentialType::AttestedPasskey),
            max_auth_age: Some(1),
            source_cidrs: vec![IpCidr::from_str("192.168.0.0/16").expect("cidr")],
            ..policy()
        };
        assert_eq!(everything.evaluate(&renewal), (Outcome::Allow, vec![]));
        assert_eq!(
            everything.not_checked(&renewal),
            vec![
                SignInPolicyReason::CredentialTypeMinimum,
                SignInPolicyReason::MaxAuthAge,
                SignInPolicyReason::SourceCidr
            ]
        );
        assert_eq!(everything.not_checked(&any), vec![]);

        // Every policy needs a valid account, also one without requirements.
        let ended = SignInFacts {
            account_valid: false,
            ..facts(Some(CredentialType::Any), true)
        };
        assert_eq!(
            policy().evaluate(&ended),
            (Outcome::Deny, vec![SignInPolicyReason::AccountState])
        );

        // Stored values that don't parse deny, at sign-in and at the token endpoint.
        let broken: EntryInitNew = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::SignInPolicy.to_value()),
            (Attribute::Name, Value::new_iname("broken")),
            (
                Attribute::SignInPolicyTimeWindow,
                Value::new_iutf8n("whenever")
            )
        );
        let broken = SignInPolicy::from_entry(&broken.into_sealed_committed());
        for facts in [&any, &renewal] {
            let (outcome, reasons) = broken.evaluate(facts);
            assert_eq!(outcome, Outcome::Deny);
            assert_eq!(reasons, vec![SignInPolicyReason::InvalidPolicy]);
        }
    }

    #[test]
    fn policy_group_scope() {
        let group = Uuid::new_v4();
        let scoped = SignInPolicy {
            groups: Some(BTreeSet::from([group])),
            ..policy()
        };
        assert!(policy().applies_to(None));
        assert!(!scoped.applies_to(None));
        assert!(!scoped.applies_to(Some(&BTreeSet::from([Uuid::new_v4()]))));
        assert!(scoped.applies_to(Some(&BTreeSet::from([Uuid::new_v4(), group]))));
    }
}

#[cfg(test)]
mod cause_tests;

#[cfg(test)]
mod id_token_tests;

#[cfg(test)]
pub(crate) mod token_tests;

#[cfg(test)]
pub(crate) mod idm_tests {
    use std::time::Duration;

    use kubidm_lib_crypto::CryptoPolicy;
    use kubidm_proto::constants::OAUTH2_SCOPE_OPENID;
    use kubidm_proto::oauth2::ResponseType;

    use super::*;
    use crate::credential::Credential;
    use crate::idm::accountpolicy::ResolvedAccountPolicy;
    use crate::idm::oauth2::PkceS256Secret;
    use crate::idm::server::{IdmServer, IdmServerTransaction};

    pub(super) const TEST_CURRENT_TIME: u64 = 6000;
    pub(super) const RS_NAME: &str = "test_resource_server";
    pub(super) const PKCE_VERIFIER: &str = "a-code-verifier-that-only-these-tests-use";

    /// The confidential OAuth2 client `test_resource_server` (consent required) and
    /// testperson1.
    async fn setup_client(idms: &IdmServer, ct: Duration) -> Uuid {
        setup_client_of_class(idms, ct, EntryClass::OAuth2ResourceServerBasic).await
    }

    /// [`setup_client`], for a client of `class` (confidential or public).
    pub(super) async fn setup_client_of_class(
        idms: &IdmServer,
        ct: Duration,
        class: EntryClass,
    ) -> Uuid {
        let mut idms_prox_write = idms.proxy_write(ct).await.expect("write txn");
        let rs_uuid = Uuid::new_v4();
        let entry_rs: EntryInitNew = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (
                Attribute::Class,
                EntryClass::OAuth2ResourceServer.to_value()
            ),
            (Attribute::Class, class.to_value()),
            (Attribute::Uuid, Value::Uuid(rs_uuid)),
            (Attribute::Name, Value::new_iname(RS_NAME)),
            (Attribute::DisplayName, Value::new_utf8s("Test Client")),
            (
                Attribute::OAuth2RsOriginLanding,
                Value::new_url_s("https://demo.example.com").expect("url")
            ),
            (
                Attribute::OAuth2RsOrigin,
                Value::new_urln_s("https://demo.example.com/oauth2/result").expect("url")
            ),
            (
                Attribute::OAuth2RsScopeMap,
                Value::new_oauthscopemap(
                    UUID_IDM_ALL_ACCOUNTS,
                    BTreeSet::from([OAUTH2_SCOPE_OPENID.to_string()])
                )
                .expect("scope map")
            )
        );
        let ce = CreateEvent::new_internal(vec![entry_rs, E_TESTPERSON_1.clone()]);
        idms_prox_write.qs_write.create(&ce).expect("create");
        idms_prox_write.commit().expect("commit");
        rs_uuid
    }

    /// A testperson1 session signed in with `auth_type` at `issued_at`, seen from `source`.
    /// Its scope is that of a usual sign-in: a read-write session ends after an hour.
    pub(crate) async fn session(
        idms: &IdmServer,
        ct: Duration,
        issued_at: Duration,
        auth_type: AuthType,
        source: Source,
    ) -> Identity {
        let mut idms_prox_write = idms.proxy_write(ct).await.expect("write txn");
        let session_id = Uuid::new_v4();
        let account = idms_prox_write
            .target_to_account(UUID_TESTPERSON_1)
            .expect("account");
        let uat = account
            .to_userauthtoken(
                session_id,
                SessionScope::PrivilegeCapable,
                issued_at,
                &ResolvedAccountPolicy::test_policy(),
            )
            .expect("uat");
        // Sessions must belong to the account's credential: create it once, then reuse it.
        let existing = idms_prox_write
            .qs_write
            .internal_search_uuid(UUID_TESTPERSON_1)
            .expect("account entry")
            .get_ava_single_credential(Attribute::PrimaryCredential)
            .map(|cred| cred.uuid);
        let mut mods = Vec::new();
        let cred_id = match existing {
            Some(cred_id) => cred_id,
            None => {
                let cred = Credential::new_password_only(
                    &CryptoPolicy::minimum(),
                    "test_password",
                    OffsetDateTime::UNIX_EPOCH,
                )
                .expect("credential");
                let cred_id = cred.uuid;
                mods.push(Modify::Present(
                    Attribute::PrimaryCredential,
                    Value::Cred("primary".to_string(), cred),
                ));
                cred_id
            }
        };
        mods.push(Modify::Present(
            Attribute::UserAuthTokenSession,
            Value::Session(
                session_id,
                crate::value::Session {
                    label: "label".to_string(),
                    state: uat
                        .expiry
                        .map(SessionState::ExpiresAt)
                        .unwrap_or(SessionState::NeverExpires),
                    issued_at: OffsetDateTime::UNIX_EPOCH + issued_at,
                    issued_by: IdentityId::Internal(UUID_SYSTEM),
                    cred_id,
                    scope: SessionScope::PrivilegeCapable,
                    type_: auth_type,
                    ext_metadata: Default::default(),
                },
            ),
        ));
        idms_prox_write
            .qs_write
            .internal_modify_uuid(UUID_TESTPERSON_1, &ModifyList::new_list(mods))
            .expect("modify");
        let ident = idms_prox_write
            .process_uat_to_identity(&uat, ct, source)
            .expect("identity");
        idms_prox_write.commit().expect("commit");
        ident
    }

    pub(super) async fn create_policy(
        idms: &IdmServer,
        ct: Duration,
        attrs: Vec<(Attribute, Value)>,
    ) -> Result<(), OperationError> {
        let mut idms_prox_write = idms.proxy_write(ct).await.expect("write txn");
        let mut entry: EntryInitNew = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::SignInPolicy.to_value()),
            (Attribute::Name, Value::new_iname("test_sign_in_policy"))
        );
        for (attr, value) in attrs {
            entry.add_ava(attr, value);
        }
        idms_prox_write.qs_write.internal_create(vec![entry])?;
        idms_prox_write.commit()
    }

    pub(super) fn request(acr_values: Option<&str>) -> AuthorisationRequest {
        AuthorisationRequest {
            response_type: ResponseType::Code,
            response_mode: None,
            client_id: RS_NAME.to_string(),
            state: Some("123".to_string()),
            pkce_request: Some(PkceS256Secret::from(PKCE_VERIFIER.to_string()).to_request()),
            redirect_uri: url::Url::parse("https://demo.example.com/oauth2/result").expect("url"),
            scope: BTreeSet::from([OAUTH2_SCOPE_OPENID.to_string()]),
            nonce: None,
            oidc_ext: kubidm_proto::oauth2::AuthorisationRequestOidc {
                acr_values: acr_values.map(str::to_string),
                ..Default::default()
            },
            max_age: None,
            prompt: Default::default(),
            ui_locales: Default::default(),
            unknown_keys: Default::default(),
        }
    }

    pub(super) async fn authorise(
        idms: &IdmServer,
        ident: &Identity,
        acr_values: Option<&str>,
        resumed: bool,
        ct: Duration,
    ) -> Result<AuthoriseResponse, Oauth2Error> {
        let ctx = if resumed {
            AuthorisationRequestContext::resumed_session()
        } else {
            AuthorisationRequestContext::default()
        };
        let mut idms_prox_read = idms.proxy_read().await.expect("read txn");
        idms_prox_read.kubidm_check_oauth2_authorisation(
            Some(ident),
            &request(acr_values),
            &ctx,
            ct,
        )
    }

    #[idm_test]
    async fn test_sign_in_policy_strength_step_up(
        idms: &IdmServer,
        _idms_delayed: &mut IdmServerDelayed,
    ) {
        let ct = Duration::from_secs(TEST_CURRENT_TIME);
        let rs_uuid = setup_client(idms, ct).await;
        let password = session(idms, ct, ct, AuthType::Password, Source::Internal).await;
        let passkey = session(idms, ct, ct, AuthType::Passkey, Source::Internal).await;

        // No policy: the upstream flow is untouched.
        assert!(matches!(
            authorise(idms, &password, None, false, ct).await,
            Ok(AuthoriseResponse::ConsentRequested { .. })
        ));

        create_policy(
            idms,
            ct,
            vec![
                (Attribute::SignInPolicyClient, Value::ReferN(rs_uuid)),
                (
                    Attribute::SignInPolicyCredentialTypeMinimum,
                    CredentialType::Mfa.into(),
                ),
            ],
        )
        .await
        .expect("policy");

        // A password session must sign in again, with a stronger credential.
        assert!(matches!(
            authorise(idms, &password, None, false, ct).await,
            Ok(AuthoriseResponse::AuthenticationRequired { ref client_name, .. })
                if client_name == "Test Client"
        ));
        // Coming back from that sign-in with the same weak session denies instead of looping.
        assert!(matches!(
            authorise(idms, &password, None, true, ct).await,
            Err(Oauth2Error::AccessDenied)
        ));
        // A passkey session passes.
        assert!(matches!(
            authorise(idms, &passkey, None, false, ct).await,
            Ok(AuthoriseResponse::ConsentRequested { .. })
        ));
    }

    #[idm_test]
    async fn test_sign_in_policy_report_only_and_scope(
        idms: &IdmServer,
        _idms_delayed: &mut IdmServerDelayed,
    ) {
        let ct = Duration::from_secs(TEST_CURRENT_TIME);
        let rs_uuid = setup_client(idms, ct).await;
        let password = session(idms, ct, ct, AuthType::Password, Source::Internal).await;

        // A failing report-only policy is logged but not enforced.
        create_policy(
            idms,
            ct,
            vec![
                (Attribute::SignInPolicyClient, Value::ReferN(rs_uuid)),
                (
                    Attribute::SignInPolicyCredentialTypeMinimum,
                    CredentialType::Passkey.into(),
                ),
                (Attribute::SignInPolicyReportOnly, Value::new_bool(true)),
            ],
        )
        .await
        .expect("policy");
        assert!(matches!(
            authorise(idms, &password, None, false, ct).await,
            Ok(AuthoriseResponse::ConsentRequested { .. })
        ));

        // A policy scoped to a group the account isn't in doesn't apply.
        let mut idms_prox_write = idms.proxy_write(ct).await.expect("write txn");
        let group_uuid = Uuid::new_v4();
        idms_prox_write
            .qs_write
            .internal_create(vec![entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Group.to_value()),
                (Attribute::Name, Value::new_iname("sign_in_scoped")),
                (Attribute::Uuid, Value::Uuid(group_uuid))
            )])
            .expect("group");
        idms_prox_write
            .qs_write
            .internal_modify(
                &filter!(f_eq(Attribute::Class, EntryClass::SignInPolicy.into())),
                &ModifyList::new_list(vec![
                    Modify::Purged(Attribute::SignInPolicyReportOnly),
                    Modify::Present(Attribute::SignInPolicyGroup, Value::ReferN(group_uuid)),
                ]),
            )
            .expect("modify");
        idms_prox_write.commit().expect("commit");
        assert!(matches!(
            authorise(idms, &password, None, false, ct).await,
            Ok(AuthoriseResponse::ConsentRequested { .. })
        ));

        // Once the account is a member, it does.
        let mut idms_prox_write = idms.proxy_write(ct).await.expect("write txn");
        idms_prox_write
            .qs_write
            .internal_modify_uuid(
                group_uuid,
                &ModifyList::new_append(Attribute::Member, Value::ReferN(UUID_TESTPERSON_1)),
            )
            .expect("modify");
        idms_prox_write.commit().expect("commit");
        let password = session(idms, ct, ct, AuthType::Password, Source::Internal).await;
        assert!(matches!(
            authorise(idms, &password, None, false, ct).await,
            Ok(AuthoriseResponse::AuthenticationRequired { .. })
        ));
    }

    #[idm_test]
    async fn test_sign_in_policy_age_source_and_window(
        idms: &IdmServer,
        _idms_delayed: &mut IdmServerDelayed,
    ) {
        let ct = Duration::from_secs(TEST_CURRENT_TIME);
        let rs_uuid = setup_client(idms, ct).await;
        let inside: IpAddr = "10.1.2.3".parse().expect("ip");
        let outside: IpAddr = "192.0.2.1".parse().expect("ip");

        create_policy(
            idms,
            ct,
            vec![
                (Attribute::SignInPolicyClient, Value::ReferN(rs_uuid)),
                (Attribute::SignInPolicyMaxAuthAge, Value::Uint32(300)),
                (
                    Attribute::SignInPolicySourceCidr,
                    Value::new_iutf8n("10.0.0.0/8"),
                ),
                (
                    Attribute::SignInPolicyTimeWindow,
                    // TEST_CURRENT_TIME is Thursday 1970-01-01 01:40 UTC.
                    Value::new_iutf8n("thu 01:00-02:00"),
                ),
            ],
        )
        .await
        .expect("policy");

        let fresh = session(idms, ct, ct, AuthType::Password, Source::Https(inside)).await;
        assert!(matches!(
            authorise(idms, &fresh, None, false, ct).await,
            Ok(AuthoriseResponse::ConsentRequested { .. })
        ));

        // Too old: re-authenticate, then deny if it is still too old when resumed.
        let old = session(
            idms,
            ct,
            ct - Duration::from_secs(600),
            AuthType::Password,
            Source::Https(inside),
        )
        .await;
        assert!(matches!(
            authorise(idms, &old, None, false, ct).await,
            Ok(AuthoriseResponse::ReauthenticationRequired { .. })
        ));
        assert!(matches!(
            authorise(idms, &old, None, true, ct).await,
            Err(Oauth2Error::AccessDenied)
        ));

        // Wrong network or no network at all: deny.
        let elsewhere = session(idms, ct, ct, AuthType::Password, Source::Https(outside)).await;
        assert!(matches!(
            authorise(idms, &elsewhere, None, false, ct).await,
            Err(Oauth2Error::AccessDenied)
        ));
        let internal = session(idms, ct, ct, AuthType::Password, Source::Internal).await;
        assert!(matches!(
            authorise(idms, &internal, None, false, ct).await,
            Err(Oauth2Error::AccessDenied)
        ));

        // Outside the time window: deny.
        let later = ct + Duration::from_secs(3600);
        let fresh_later = session(
            idms,
            later,
            later,
            AuthType::Password,
            Source::Https(inside),
        )
        .await;
        assert!(matches!(
            authorise(idms, &fresh_later, None, false, later).await,
            Err(Oauth2Error::AccessDenied)
        ));
    }

    #[idm_test]
    async fn test_sign_in_acr_values(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
        let ct = Duration::from_secs(TEST_CURRENT_TIME);
        setup_client(idms, ct).await;
        let password = session(idms, ct, ct, AuthType::Password, Source::Internal).await;
        let mfa = session(idms, ct, ct, AuthType::PasswordTotp, Source::Internal).await;

        assert!(matches!(
            authorise(idms, &password, Some("urn:kubidm:acr:mfa"), false, ct).await,
            Ok(AuthoriseResponse::AuthenticationRequired { .. })
        ));
        assert!(matches!(
            authorise(idms, &mfa, Some("urn:kubidm:acr:mfa"), false, ct).await,
            Ok(AuthoriseResponse::ConsentRequested { .. })
        ));
        // The weakest known value is the minimum; unknown values are ignored.
        assert!(matches!(
            authorise(
                idms,
                &password,
                Some("urn:example:gold urn:kubidm:acr:any urn:kubidm:acr:passkey"),
                false,
                ct
            )
            .await,
            Ok(AuthoriseResponse::ConsentRequested { .. })
        ));
        assert!(matches!(
            authorise(idms, &password, Some("urn:example:gold"), false, ct).await,
            Ok(AuthoriseResponse::ConsentRequested { .. })
        ));
    }

    #[idm_test]
    async fn test_sign_in_policy_validation(
        idms: &IdmServer,
        _idms_delayed: &mut IdmServerDelayed,
    ) {
        let ct = Duration::from_secs(TEST_CURRENT_TIME);
        let rs_uuid = setup_client(idms, ct).await;
        let client = (Attribute::SignInPolicyClient, Value::ReferN(rs_uuid));

        let invalid = [
            vec![
                client.clone(),
                (
                    Attribute::SignInPolicySourceCidr,
                    Value::new_iutf8n("10.0.0.0/33"),
                ),
            ],
            vec![
                client.clone(),
                (
                    Attribute::SignInPolicyTimeWindow,
                    Value::new_iutf8n("funday 08:00-18:00"),
                ),
            ],
            vec![
                client.clone(),
                (Attribute::SignInPolicyMaxAuthAge, Value::Uint32(0)),
            ],
            vec![
                client.clone(),
                (
                    Attribute::SignInPolicyCredentialTypeMinimum,
                    CredentialType::External.into(),
                ),
            ],
            // A client reference must be an OAuth2 client, a group reference a group.
            vec![(
                Attribute::SignInPolicyClient,
                Value::ReferN(UUID_IDM_ALL_ACCOUNTS),
            )],
            vec![
                client.clone(),
                (Attribute::SignInPolicyGroup, Value::ReferN(rs_uuid)),
            ],
        ];
        for attrs in invalid {
            assert!(
                matches!(
                    create_policy(idms, ct, attrs.clone()).await,
                    Err(OperationError::InvalidAttribute(_))
                ),
                "{attrs:?} must be rejected"
            );
        }

        create_policy(
            idms,
            ct,
            vec![
                client,
                (
                    Attribute::SignInPolicyGroup,
                    Value::ReferN(UUID_IDM_ALL_ACCOUNTS),
                ),
                (
                    Attribute::SignInPolicySourceCidr,
                    Value::new_iutf8n("2001:db8::/32"),
                ),
                (
                    Attribute::SignInPolicyTimeWindow,
                    Value::new_iutf8n("Mon-Fri 08:00-18:00"),
                ),
            ],
        )
        .await
        .expect("valid policy");

        // Modifications are validated too.
        let mut idms_prox_write = idms.proxy_write(ct).await.expect("write txn");
        let result = idms_prox_write.qs_write.internal_modify(
            &filter!(f_eq(Attribute::Class, EntryClass::SignInPolicy.into())),
            &ModifyList::new_append(
                Attribute::SignInPolicySourceCidr,
                Value::new_iutf8n("not-a-network"),
            ),
        );
        assert!(matches!(result, Err(OperationError::InvalidAttribute(_))));
    }
}
