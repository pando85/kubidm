//! Kubidm: access rules (access control profiles) and the conditions that limit when they
//! apply.
//!
//! Access rules are plain directory entries (class `access_control_profile`) managed by
//! `idm_access_control_admins`, so these calls go through the raw entry API. A wrong
//! condition can lock people out, and a condition that gets lost widens access. So a change
//! is checked before it is sent, and it is only applied while the rule still has the
//! conditions that the caller has seen.

use std::cmp::Ordering;
use std::fmt;

use kubidm_proto::constants::{
    ACCESS_CONTROL_CREATE, ACCESS_CONTROL_DELETE, ACCESS_CONTROL_MODIFY, ACCESS_CONTROL_PROFILE,
    ACCESS_CONTROL_RECEIVER_ENTRY_MANAGER, ACCESS_CONTROL_SEARCH, ATTR_ACP_CREATE_ATTR,
    ATTR_ACP_CREATE_CLASS, ATTR_ACP_ENABLE, ATTR_ACP_MODIFY_CLASS, ATTR_ACP_MODIFY_PRESENTATTR,
    ATTR_ACP_MODIFY_REMOVEDATTR, ATTR_ACP_REAUTH_MAX_AGE, ATTR_ACP_RECEIVER_GROUP,
    ATTR_ACP_REQUIRE_REAUTH, ATTR_ACP_SEARCH_ATTR, ATTR_ACP_TARGET_SCOPE,
    ATTR_ACP_TIME_RESTRICTION_END, ATTR_ACP_TIME_RESTRICTION_START, ATTR_CLASS, ATTR_DESCRIPTION,
    ATTR_NAME, ATTR_UUID,
};
use kubidm_proto::internal::{Filter, Modify, ModifyList, OperationError};
use kubidm_proto::v1::Entry;
use serde::Serialize;
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};
use uuid::{uuid, Uuid};

use crate::{ClientError, KubidmClient};

/// `idm_acp_acp_manage`, the rule that lets administrators change access rules. The server
/// refuses conditions on it: they could leave no one able to remove them.
const UUID_IDM_ACP_ACP_MANAGE: Uuid = uuid!("00000000-0000-0000-0000-ffffff000019");

/// The conditions of an access rule. The rule only applies to a request that meets all of
/// them, so each one can only narrow the access that the rule gives.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct AccessRuleConditions {
    /// The session must be privileged (read-write): a person has to re-authenticate first.
    pub require_reauth: bool,
    /// The session must be privileged, and a person must have authenticated in it at most
    /// this many seconds ago. API tokens never meet this.
    pub reauth_max_age: Option<u32>,
    /// The rule applies from this time on (inclusive).
    #[serde(with = "time::serde::rfc3339::option")]
    pub from: Option<OffsetDateTime>,
    /// The rule applies before this time (exclusive).
    #[serde(with = "time::serde::rfc3339::option")]
    pub until: Option<OffsetDateTime>,
}

/// What a change of the conditions does to the access that a rule gives. Both are set when
/// one condition gets stricter and another one looser, and none when the change makes no
/// difference.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct AccessRuleEffect {
    pub narrower: bool,
    pub wider: bool,
}

/// Why conditions can't be set on an access rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessRuleConditionError {
    /// No session is ever fresh enough for a maximum age of 0.
    ZeroMaxAge,
    /// `until` is not after `from`, so the rule would never apply.
    EmptyWindow,
    /// `until` is not in the future, so the rule would never apply again.
    AlreadyEnded,
    /// The server can't store this time: in UTC, its year is not in 0 to 9999.
    TimeOutOfRange,
    /// The server refuses conditions on `idm_acp_acp_manage`.
    ProtectedRule,
}

impl fmt::Display for AccessRuleConditionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            AccessRuleConditionError::ZeroMaxAge => {
                "a maximum age of 0 seconds can never be met, so the rule would never apply"
            }
            AccessRuleConditionError::EmptyWindow => {
                "the end is not after the start, so the rule would never apply"
            }
            AccessRuleConditionError::AlreadyEnded => {
                "the end is not in the future, so the rule would never apply again"
            }
            AccessRuleConditionError::TimeOutOfRange => {
                "a time is out of range: in UTC, the year must be from 0 to 9999"
            }
            AccessRuleConditionError::ProtectedRule => {
                "idm_acp_acp_manage can't have conditions: it is the rule that lets \
                 administrators change access rules, so they could lock everyone out"
            }
        })
    }
}

#[derive(Debug)]
pub enum AccessRuleError {
    /// The conditions were refused before anything was sent.
    Refused(AccessRuleConditionError),
    /// The rule was deleted, or its conditions were changed, since it was read. Nothing was
    /// written.
    Changed,
    /// The rule `rule` has a value of `attribute` that this client does not understand.
    Unreadable {
        rule: String,
        attribute: &'static str,
    },
    Client(ClientError),
}

impl From<ClientError> for AccessRuleError {
    fn from(err: ClientError) -> Self {
        AccessRuleError::Client(err)
    }
}

impl From<AccessRuleConditionError> for AccessRuleError {
    fn from(err: AccessRuleConditionError) -> Self {
        AccessRuleError::Refused(err)
    }
}

/// `time` as the server stores it.
fn format_time(time: OffsetDateTime) -> Result<String, AccessRuleConditionError> {
    time.checked_to_offset(UtcOffset::UTC)
        .and_then(|utc| utc.format(&Rfc3339).ok())
        .ok_or(AccessRuleConditionError::TimeOutOfRange)
}

impl AccessRuleConditions {
    pub fn is_empty(&self) -> bool {
        self == &Self::default()
    }

    /// Whether only privileged sessions can use the rule. A maximum age implies it.
    pub fn needs_privileged_session(&self) -> bool {
        self.require_reauth || self.reauth_max_age.is_some()
    }

    /// Check the change from these conditions to `new`. Only what changes is checked, so a
    /// rule that can't apply any more doesn't stop another change, and removing a condition
    /// is always allowed.
    pub fn check_change(
        &self,
        new: &Self,
        now: OffsetDateTime,
    ) -> Result<(), AccessRuleConditionError> {
        if new.reauth_max_age == Some(0) && self.reauth_max_age != new.reauth_max_age {
            return Err(AccessRuleConditionError::ZeroMaxAge);
        }
        for (old, new) in [(self.from, new.from), (self.until, new.until)] {
            if let Some(time) = new.filter(|_| old != new) {
                format_time(time)?;
            }
        }
        if let (Some(from), Some(until)) = (new.from, new.until) {
            if from >= until && (self.from, self.until) != (new.from, new.until) {
                return Err(AccessRuleConditionError::EmptyWindow);
            }
        }
        if new.until.is_some_and(|until| until <= now) && self.until != new.until {
            return Err(AccessRuleConditionError::AlreadyEnded);
        }
        Ok(())
    }

    /// What the change from these conditions to `new` does to the access.
    ///
    /// Removing a start counts as wider even if it has passed by the clock of this machine:
    /// by the clock of the server, which decides, it may still be to come.
    pub fn effect_of(&self, new: &Self) -> AccessRuleEffect {
        // For each condition: is the new one stricter (Greater) or looser (Less)? No maximum
        // age is looser than any, and so are no start and no end.
        let strictness = [
            new.needs_privileged_session()
                .cmp(&self.needs_privileged_session()),
            match (self.reauth_max_age, new.reauth_max_age) {
                (Some(old), Some(new)) => old.cmp(&new),
                (old, new) => new.is_some().cmp(&old.is_some()),
            },
            new.from.cmp(&self.from),
            match (self.until, new.until) {
                (Some(old), Some(new)) => old.cmp(&new),
                (old, new) => new.is_some().cmp(&old.is_some()),
            },
        ];
        AccessRuleEffect {
            narrower: strictness.contains(&Ordering::Greater),
            wider: strictness.contains(&Ordering::Less),
        }
    }

    /// The terms of a filter that only match while a rule has exactly these conditions. Use
    /// them together with an indexed term.
    fn guard(&self) -> Result<Vec<Filter>, AccessRuleConditionError> {
        let class = Filter::Eq(ATTR_CLASS.to_string(), ACCESS_CONTROL_PROFILE.to_string());
        let mut present = Vec::new();
        let mut absent = vec![class];
        let mut term = |attr: &str, value: Option<String>| match value {
            Some(value) => present.push(Filter::Eq(attr.to_string(), value)),
            // A stored false is the same as no value.
            None if attr == ATTR_ACP_REQUIRE_REAUTH => absent.push(Filter::AndNot(Box::new(
                Filter::Eq(attr.to_string(), "true".to_string()),
            ))),
            None => absent.push(Filter::AndNot(Box::new(Filter::Pres(attr.to_string())))),
        };
        term(
            ATTR_ACP_REQUIRE_REAUTH,
            self.require_reauth.then(|| "true".to_string()),
        );
        term(
            ATTR_ACP_REAUTH_MAX_AGE,
            self.reauth_max_age.map(|age| age.to_string()),
        );
        term(
            ATTR_ACP_TIME_RESTRICTION_START,
            self.from.map(format_time).transpose()?,
        );
        term(
            ATTR_ACP_TIME_RESTRICTION_END,
            self.until.map(format_time).transpose()?,
        );
        // The conditions have no index. Servers up to v1.13.0-rc.4 refuse an `And` with a negated
        // term that has no index as fully unindexed, even next to an indexed term, but they accept
        // one that is nested. The server merges an `And` into the one around it, and drops an `Or` with
        // one term: so this is an `Or` with a second term that no entry matches.
        present.push(Filter::Or(vec![
            Filter::And(absent),
            Filter::Eq(ATTR_UUID.to_string(), Uuid::max().to_string()),
        ]));
        Ok(present)
    }

    /// The modifications that turn these conditions into `new`. They only touch what differs.
    fn changes_to(&self, new: &Self) -> Result<Vec<Modify>, AccessRuleConditionError> {
        let mut mods = Vec::new();
        let mut replace = |attr: &str, value: Option<String>| {
            mods.push(Modify::Purged(attr.to_string()));
            mods.extend(value.map(|value| Modify::Present(attr.to_string(), value)));
        };
        if self.require_reauth != new.require_reauth {
            replace(
                ATTR_ACP_REQUIRE_REAUTH,
                new.require_reauth.then(|| "true".to_string()),
            );
        }
        if self.reauth_max_age != new.reauth_max_age {
            replace(
                ATTR_ACP_REAUTH_MAX_AGE,
                new.reauth_max_age.map(|age| age.to_string()),
            );
        }
        if self.from != new.from {
            replace(
                ATTR_ACP_TIME_RESTRICTION_START,
                new.from.map(format_time).transpose()?,
            );
        }
        if self.until != new.until {
            replace(
                ATTR_ACP_TIME_RESTRICTION_END,
                new.until.map(format_time).transpose()?,
            );
        }
        Ok(mods)
    }
}

/// What an access rule allows on its targets. `None` for what it does not allow at all.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct AccessRuleGrants {
    /// The attributes it lets read.
    pub read: Option<Vec<String>>,
    pub modify: Option<AccessRuleModifyGrant>,
    pub create: Option<AccessRuleCreateGrant>,
    pub delete: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct AccessRuleModifyGrant {
    pub add_attributes: Vec<String>,
    pub remove_attributes: Vec<String>,
    /// The classes it lets add and remove. A rule can have separate lists for the two, which
    /// access control administrators can't read.
    pub classes: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct AccessRuleCreateGrant {
    pub attributes: Vec<String>,
    pub classes: Vec<String>,
}

/// Whether an access rule applies at some time, to a session that meets its conditions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessRuleState {
    Applies,
    Disabled,
    /// It applies from this time on.
    NotYet(OffsetDateTime),
    /// It stopped to apply at this time.
    Ended(OffsetDateTime),
    /// Its time window is empty.
    Never,
}

/// An access rule (access control profile).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AccessRule {
    pub uuid: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub enabled: bool,
    /// The groups whose members get the access.
    pub receiver_groups: Vec<String>,
    /// Whether the managers of an entry (`entry_managed_by`) get the access to it.
    pub receiver_entry_managers: bool,
    /// The filter (JSON) that selects the entries it applies to.
    pub target: Option<String>,
    pub grants: AccessRuleGrants,
    pub conditions: AccessRuleConditions,
}

impl AccessRule {
    pub fn state_at(&self, now: OffsetDateTime) -> AccessRuleState {
        let AccessRuleConditions { from, until, .. } = self.conditions;
        match (from, until) {
            _ if !self.enabled => AccessRuleState::Disabled,
            (Some(from), Some(until)) if from >= until => AccessRuleState::Never,
            (_, Some(until)) if until <= now => AccessRuleState::Ended(until),
            (Some(from), _) if from > now => AccessRuleState::NotYet(from),
            _ => AccessRuleState::Applies,
        }
    }

    /// Whether the server refuses any condition on this rule.
    pub fn is_protected(&self) -> bool {
        self.uuid == UUID_IDM_ACP_ACP_MANAGE
    }

    /// Check that the conditions of this rule can be changed to `new`.
    pub fn check_conditions(
        &self,
        new: &AccessRuleConditions,
        now: OffsetDateTime,
    ) -> Result<(), AccessRuleConditionError> {
        if self.is_protected() {
            return Err(AccessRuleConditionError::ProtectedRule);
        }
        self.conditions.check_change(new, now)
    }
}

/// Reads the attributes of an access rule. What can't be understood is an error, never left
/// out: a condition that is missing from the output would look like wider access.
struct RuleReader<'a> {
    entry: &'a Entry,
}

impl RuleReader<'_> {
    fn values(&self, attr: &str) -> &[String] {
        self.entry.attrs.get(attr).map_or(&[], Vec::as_slice)
    }

    fn unreadable(&self, attribute: &'static str) -> AccessRuleError {
        let rule = [ATTR_NAME, ATTR_UUID]
            .into_iter()
            .find_map(|attr| self.values(attr).first())
            .cloned()
            .unwrap_or_default();
        AccessRuleError::Unreadable { rule, attribute }
    }

    fn single<T>(
        &self,
        attr: &'static str,
        parse: impl Fn(&str) -> Option<T>,
    ) -> Result<Option<T>, AccessRuleError> {
        match self.values(attr) {
            [] => Ok(None),
            [value] => parse(value).map(Some).ok_or_else(|| self.unreadable(attr)),
            _ => Err(self.unreadable(attr)),
        }
    }

    fn required<T>(
        &self,
        attr: &'static str,
        parse: impl Fn(&str) -> Option<T>,
    ) -> Result<T, AccessRuleError> {
        self.single(attr, parse)?
            .ok_or_else(|| self.unreadable(attr))
    }

    fn has_class(&self, class: &str) -> bool {
        self.values(ATTR_CLASS)
            .iter()
            .any(|value| value.eq_ignore_ascii_case(class))
    }
}

impl TryFrom<&Entry> for AccessRule {
    type Error = AccessRuleError;

    fn try_from(entry: &Entry) -> Result<Self, Self::Error> {
        let reader = RuleReader { entry };
        let text = |value: &str| Some(value.to_string());
        let boolean = |value: &str| value.parse::<bool>().ok();
        let time = |value: &str| OffsetDateTime::parse(value, &Rfc3339).ok();
        let list = |attr: &str| reader.values(attr).to_vec();

        let grants = AccessRuleGrants {
            read: reader
                .has_class(ACCESS_CONTROL_SEARCH)
                .then(|| list(ATTR_ACP_SEARCH_ATTR)),
            modify: reader
                .has_class(ACCESS_CONTROL_MODIFY)
                .then(|| AccessRuleModifyGrant {
                    add_attributes: list(ATTR_ACP_MODIFY_PRESENTATTR),
                    remove_attributes: list(ATTR_ACP_MODIFY_REMOVEDATTR),
                    classes: list(ATTR_ACP_MODIFY_CLASS),
                }),
            create: reader
                .has_class(ACCESS_CONTROL_CREATE)
                .then(|| AccessRuleCreateGrant {
                    attributes: list(ATTR_ACP_CREATE_ATTR),
                    classes: list(ATTR_ACP_CREATE_CLASS),
                }),
            delete: reader.has_class(ACCESS_CONTROL_DELETE),
        };

        Ok(AccessRule {
            uuid: reader.required(ATTR_UUID, |value| Uuid::parse_str(value).ok())?,
            name: reader.required(ATTR_NAME, text)?,
            description: reader.single(ATTR_DESCRIPTION, text)?,
            // As the server does: only a stored false disables a rule.
            enabled: reader.single(ATTR_ACP_ENABLE, boolean)?.unwrap_or(true),
            receiver_groups: list(ATTR_ACP_RECEIVER_GROUP),
            receiver_entry_managers: reader.has_class(ACCESS_CONTROL_RECEIVER_ENTRY_MANAGER),
            target: reader.single(ATTR_ACP_TARGET_SCOPE, text)?,
            grants,
            conditions: AccessRuleConditions {
                require_reauth: reader
                    .single(ATTR_ACP_REQUIRE_REAUTH, boolean)?
                    .unwrap_or(false),
                reauth_max_age: reader
                    .single(ATTR_ACP_REAUTH_MAX_AGE, |value| value.parse().ok())?,
                from: reader.single(ATTR_ACP_TIME_RESTRICTION_START, time)?,
                until: reader.single(ATTR_ACP_TIME_RESTRICTION_END, time)?,
            },
        })
    }
}

/// The terms that match all access rules that the caller may read completely.
///
/// The server only returns an entry if the caller may read every attribute of the filter. The
/// second term is always true, but it names all attributes that are shown. So a rule with a
/// condition, receiver or right that is hidden from the caller is not returned at all, rather
/// than shown without it.
fn readable_rules() -> Vec<Filter> {
    let class = Filter::Eq(ATTR_CLASS.to_string(), ACCESS_CONTROL_PROFILE.to_string());
    let shown = [
        ATTR_ACP_ENABLE,
        ATTR_ACP_RECEIVER_GROUP,
        ATTR_ACP_TARGET_SCOPE,
        ATTR_ACP_SEARCH_ATTR,
        ATTR_ACP_MODIFY_PRESENTATTR,
        ATTR_ACP_MODIFY_REMOVEDATTR,
        ATTR_ACP_MODIFY_CLASS,
        ATTR_ACP_CREATE_ATTR,
        ATTR_ACP_CREATE_CLASS,
        ATTR_ACP_REQUIRE_REAUTH,
        ATTR_ACP_REAUTH_MAX_AGE,
        ATTR_ACP_TIME_RESTRICTION_START,
        ATTR_ACP_TIME_RESTRICTION_END,
    ]
    .map(|attr| Filter::Pres(attr.to_string()));
    vec![
        class.clone(),
        Filter::Or(std::iter::once(class).chain(shown).collect()),
    ]
}

impl KubidmClient {
    /// All access rules that you may read completely, by name. Delegations are not part of
    /// them, see `delegation_list`.
    pub async fn idm_access_rule_list(&self) -> Result<Vec<AccessRule>, AccessRuleError> {
        let mut rules = self
            .search(Filter::And(readable_rules()))
            .await?
            .iter()
            .map(AccessRule::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        rules.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(rules)
    }

    /// The access rule `id` (name or uuid), if it exists and you may read it completely.
    pub async fn idm_access_rule_get(
        &self,
        id: &str,
    ) -> Result<Option<AccessRule>, AccessRuleError> {
        let attr = if Uuid::parse_str(id).is_ok() {
            ATTR_UUID
        } else {
            ATTR_NAME
        };
        let mut terms = readable_rules();
        terms.push(Filter::Eq(attr.to_string(), id.to_string()));
        self.search(Filter::And(terms))
            .await?
            .first()
            .map(AccessRule::try_from)
            .transpose()
    }

    /// Replace the conditions of `rule`, as it was read, with `conditions`. To keep a
    /// condition, copy it from `rule`. The conditions are checked at `now` before anything is
    /// sent. Fails with [`AccessRuleError::Changed`], without a change, if the rule doesn't
    /// have the conditions of `rule` any more.
    ///
    /// The server checks this on its own copy of the rule, and nothing but the conditions.
    /// Replication merges each condition on its own: when others change the same rule on
    /// another server before the two have replicated, both changes are made, and together
    /// they can remove more than either was meant to. Read the rule again after replication.
    pub async fn idm_access_rule_set_conditions(
        &self,
        rule: &AccessRule,
        conditions: &AccessRuleConditions,
        now: OffsetDateTime,
    ) -> Result<(), AccessRuleError> {
        rule.check_conditions(conditions, now)?;
        let mods = rule.conditions.changes_to(conditions)?;
        if mods.is_empty() {
            return Ok(());
        }
        let mut terms = vec![
            Filter::Eq(ATTR_CLASS.to_string(), ACCESS_CONTROL_PROFILE.to_string()),
            Filter::Eq(ATTR_UUID.to_string(), rule.uuid.to_string()),
        ];
        terms.extend(rule.conditions.guard()?);
        self.modify(Filter::And(terms), ModifyList::new_list(mods))
            .await
            .map_err(|err| match err {
                ClientError::Http(_, Some(OperationError::NoMatchingEntries), _) => {
                    AccessRuleError::Changed
                }
                err => AccessRuleError::Client(err),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use time::Duration;

    fn now() -> OffsetDateTime {
        OffsetDateTime::UNIX_EPOCH + Duration::days(20_000)
    }

    fn hours(hours: i64) -> Option<OffsetDateTime> {
        Some(now() + Duration::hours(hours))
    }

    fn entry(extra: &[(&str, &str)]) -> Entry {
        let mut attrs = BTreeMap::from([
            (
                ATTR_CLASS.to_string(),
                vec![
                    ACCESS_CONTROL_PROFILE.to_string(),
                    ACCESS_CONTROL_SEARCH.to_string(),
                ],
            ),
            (ATTR_NAME.to_string(), vec!["rule".to_string()]),
            (
                ATTR_UUID.to_string(),
                vec!["11111111-2222-4333-8444-555555555555".to_string()],
            ),
        ]);
        for (attr, value) in extra {
            attrs
                .entry(attr.to_string())
                .or_insert_with(Vec::new)
                .push(value.to_string());
        }
        Entry { attrs }
    }

    #[test]
    fn test_access_rule_from_entry() {
        let plain = AccessRule::try_from(&entry(&[])).expect("rule");
        assert!(plain.enabled);
        assert!(plain.conditions.is_empty());
        assert_eq!(plain.grants.read, Some(Vec::new()));
        assert_eq!(plain.grants.modify, None);

        let rule = AccessRule::try_from(&entry(&[
            (ATTR_ACP_ENABLE, "false"),
            (ATTR_ACP_REQUIRE_REAUTH, "true"),
            (ATTR_ACP_REAUTH_MAX_AGE, "300"),
            (ATTR_ACP_TIME_RESTRICTION_START, "2024-10-04T00:00:00Z"),
            (ATTR_ACP_TIME_RESTRICTION_END, "2024-10-04T03:00:00+02:00"),
        ]))
        .expect("rule");
        assert!(!rule.enabled);
        assert_eq!(
            rule.conditions,
            AccessRuleConditions {
                require_reauth: true,
                reauth_max_age: Some(300),
                from: hours(0),
                until: hours(1),
            }
        );
    }

    /// A condition that can't be read must not look like no condition.
    #[test]
    fn test_access_rule_unreadable_condition_is_an_error() {
        for attr in [
            ATTR_ACP_REQUIRE_REAUTH,
            ATTR_ACP_REAUTH_MAX_AGE,
            ATTR_ACP_TIME_RESTRICTION_START,
            ATTR_ACP_TIME_RESTRICTION_END,
        ] {
            assert!(
                matches!(
                    AccessRule::try_from(&entry(&[(attr, "soon")])),
                    Err(AccessRuleError::Unreadable { attribute, .. }) if attribute == attr
                ),
                "{attr}"
            );
        }
        assert!(AccessRule::try_from(&entry(&[
            (ATTR_ACP_REAUTH_MAX_AGE, "1"),
            (ATTR_ACP_REAUTH_MAX_AGE, "2"),
        ]))
        .is_err());
    }

    #[test]
    fn test_access_rule_check_change() {
        let none = AccessRuleConditions::default();
        let window = |from, until| AccessRuleConditions {
            from,
            until,
            ..Default::default()
        };
        let max_age = |age| AccessRuleConditions {
            reauth_max_age: Some(age),
            ..Default::default()
        };
        let check = |old: &AccessRuleConditions, new: &AccessRuleConditions| {
            old.check_change(new, now()).err()
        };

        assert_eq!(check(&none, &max_age(1)), None);
        assert_eq!(
            check(&none, &max_age(0)),
            Some(AccessRuleConditionError::ZeroMaxAge)
        );
        assert_eq!(check(&none, &window(hours(-1), hours(1))), None);
        assert_eq!(
            check(&none, &window(hours(2), hours(2))),
            Some(AccessRuleConditionError::EmptyWindow)
        );
        // Also when only one end changes.
        assert_eq!(
            check(&window(None, hours(2)), &window(hours(3), hours(2))),
            Some(AccessRuleConditionError::EmptyWindow)
        );
        for end in [-1, 0] {
            assert_eq!(
                check(&none, &window(None, hours(end))),
                Some(AccessRuleConditionError::AlreadyEnded)
            );
        }
        let last_day = OffsetDateTime::parse("9999-12-31T23:00:00-05:00", &Rfc3339).ok();
        assert!(last_day.is_some());
        assert_eq!(
            check(&none, &window(None, last_day)),
            Some(AccessRuleConditionError::TimeOutOfRange)
        );

        // What a rule already has never stops another change, or its removal.
        let broken = AccessRuleConditions {
            reauth_max_age: Some(0),
            ..window(hours(-1), hours(-2))
        };
        assert_eq!(
            check(
                &broken,
                &AccessRuleConditions {
                    require_reauth: true,
                    ..broken.clone()
                }
            ),
            None
        );
        assert_eq!(check(&broken, &none), None);
    }

    #[test]
    fn test_access_rule_effect() {
        let conditions = |require_reauth, reauth_max_age, from, until| AccessRuleConditions {
            require_reauth,
            reauth_max_age,
            from,
            until,
        };
        let none = AccessRuleConditions::default();
        // The first is looser than the second.
        for (loose, strict) in [
            (none.clone(), conditions(true, None, None, None)),
            (none.clone(), conditions(false, Some(60), None, None)),
            (
                conditions(true, None, None, None),
                conditions(true, Some(60), None, None),
            ),
            (
                conditions(false, Some(60), None, None),
                conditions(false, Some(59), None, None),
            ),
            (none.clone(), conditions(false, None, hours(1), None)),
            (
                conditions(false, None, hours(1), None),
                conditions(false, None, hours(2), None),
            ),
            // Also a start that has passed: the clock of the server may be behind.
            (none.clone(), conditions(false, None, hours(-1), None)),
            (none.clone(), conditions(false, None, None, hours(1))),
            (
                conditions(false, None, None, hours(2)),
                conditions(false, None, None, hours(1)),
            ),
        ] {
            assert_eq!(
                loose.effect_of(&strict),
                AccessRuleEffect {
                    narrower: true,
                    wider: false
                },
                "{loose:?} {strict:?}"
            );
            assert_eq!(
                strict.effect_of(&loose),
                AccessRuleEffect {
                    narrower: false,
                    wider: true
                },
                "{strict:?} {loose:?}"
            );
        }
        // No difference: a maximum age implies re-authentication.
        assert_eq!(
            conditions(true, Some(60), None, None).effect_of(&conditions(
                false,
                Some(60),
                None,
                None
            )),
            AccessRuleEffect::default()
        );
        // Stricter in one way and looser in another.
        assert_eq!(
            conditions(true, None, None, None).effect_of(&conditions(false, None, None, hours(1))),
            AccessRuleEffect {
                narrower: true,
                wider: true
            }
        );
    }

    #[test]
    fn test_access_rule_changes_only_touch_what_differs() {
        let old = AccessRuleConditions {
            require_reauth: true,
            reauth_max_age: Some(60),
            from: hours(1),
            until: hours(2),
        };
        assert!(old.changes_to(&old).expect("changes").is_empty());
        let new = AccessRuleConditions {
            reauth_max_age: Some(30),
            from: None,
            ..old.clone()
        };
        let mods = old.changes_to(&new).expect("changes");
        assert!(
            matches!(
                mods.as_slice(),
                [
                    Modify::Purged(purged_age),
                    Modify::Present(age, value),
                    Modify::Purged(from),
                ] if purged_age == ATTR_ACP_REAUTH_MAX_AGE
                    && age == ATTR_ACP_REAUTH_MAX_AGE
                    && value == "30"
                    && from == ATTR_ACP_TIME_RESTRICTION_START
            ),
            "{mods:?}"
        );
    }

    #[test]
    fn test_access_rule_state() {
        let mut rule = AccessRule::try_from(&entry(&[])).expect("rule");
        let mut state = |from, until| {
            rule.conditions.from = from;
            rule.conditions.until = until;
            rule.state_at(now())
        };
        assert_eq!(state(None, None), AccessRuleState::Applies);
        assert_eq!(state(hours(0), hours(1)), AccessRuleState::Applies);
        assert_eq!(
            state(hours(1), None),
            AccessRuleState::NotYet(now() + Duration::hours(1))
        );
        assert_eq!(state(None, hours(0)), AccessRuleState::Ended(now()));
        assert_eq!(state(hours(2), hours(1)), AccessRuleState::Never);
        rule.enabled = false;
        assert_eq!(rule.state_at(now()), AccessRuleState::Disabled);
    }
}
