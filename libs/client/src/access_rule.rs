//! Kubidm: access rules (access control profiles) and the conditions that limit when they
//! apply.
//!
//! What a rule is, and how a change of its conditions is checked, is in
//! [`kubidm_proto::access_rule`], which the web UI uses too. These calls go through the raw entry
//! API.

use kubidm_proto::access_rule::{
    AccessRule, AccessRuleConditionError, AccessRuleConditions, AccessRuleUnreadable,
};
use kubidm_proto::constants::{ATTR_NAME, ATTR_UUID};
use kubidm_proto::internal::{Filter, OperationError};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{ClientError, KubidmClient};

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

impl From<AccessRuleUnreadable> for AccessRuleError {
    fn from(err: AccessRuleUnreadable) -> Self {
        let AccessRuleUnreadable { rule, attribute } = err;
        AccessRuleError::Unreadable { rule, attribute }
    }
}

impl From<AccessRuleConditionError> for AccessRuleError {
    fn from(err: AccessRuleConditionError) -> Self {
        AccessRuleError::Refused(err)
    }
}

impl KubidmClient {
    /// All access rules that you may read completely, by name. Delegations are not part of
    /// them, see `delegation_list`.
    pub async fn idm_access_rule_list(&self) -> Result<Vec<AccessRule>, AccessRuleError> {
        let mut rules = self
            .search(Filter::And(AccessRule::readable()))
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
        let mut terms = AccessRule::readable();
        terms.push(Filter::Eq(attr.to_string(), id.to_string()));
        self.search(Filter::And(terms))
            .await?
            .first()
            .map(AccessRule::try_from)
            .transpose()
            .map_err(AccessRuleError::from)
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
        let Some((filter, mods)) = rule.set_conditions(conditions, now)? else {
            return Ok(());
        };
        self.modify(filter, mods).await.map_err(|err| match err {
            ClientError::Http(_, Some(OperationError::NoMatchingEntries), _) => {
                AccessRuleError::Changed
            }
            err => AccessRuleError::Client(err),
        })
    }
}
