//! Kubidm: per-OAuth2-client sign-in policies.
//!
//! Sign-in policies are plain directory entries (class `sign_in_policy`) managed by
//! `idm_oauth2_admins`, so these calls go through the raw entry API; references (clients,
//! groups) may be given by name.

use std::collections::BTreeMap;

use kubidm_proto::constants::{
    ATTR_CLASS, ATTR_DESCRIPTION, ATTR_NAME, ATTR_SIGN_IN_POLICY_CLIENT, ENTRYCLASS_OBJECT,
    ENTRYCLASS_SIGN_IN_POLICY,
};
use kubidm_proto::internal::{Filter, Modify, ModifyList};
use kubidm_proto::v1::Entry;

use crate::{ClientError, KubidmClient};

fn sign_in_policy_filter(name: &str) -> Filter {
    Filter::And(vec![
        Filter::Eq(
            ATTR_CLASS.to_string(),
            ENTRYCLASS_SIGN_IN_POLICY.to_string(),
        ),
        Filter::Eq(ATTR_NAME.to_string(), name.to_string()),
    ])
}

impl KubidmClient {
    /// All sign-in policies.
    pub async fn idm_sign_in_policy_list(&self) -> Result<Vec<Entry>, ClientError> {
        self.search(Filter::Eq(
            ATTR_CLASS.to_string(),
            ENTRYCLASS_SIGN_IN_POLICY.to_string(),
        ))
        .await
    }

    /// The sign-in policy `name`, if it exists.
    pub async fn idm_sign_in_policy_get(&self, name: &str) -> Result<Option<Entry>, ClientError> {
        self.search(sign_in_policy_filter(name))
            .await
            .map(|mut entries| entries.pop())
    }

    /// Create the sign-in policy `name` for the OAuth2 `clients`. It requires nothing until
    /// its other attributes are set.
    pub async fn idm_sign_in_policy_create(
        &self,
        name: &str,
        description: Option<&str>,
        clients: &[&str],
    ) -> Result<(), ClientError> {
        let mut attrs = BTreeMap::from([
            (
                ATTR_CLASS.to_string(),
                vec![
                    ENTRYCLASS_OBJECT.to_string(),
                    ENTRYCLASS_SIGN_IN_POLICY.to_string(),
                ],
            ),
            (ATTR_NAME.to_string(), vec![name.to_string()]),
            (
                ATTR_SIGN_IN_POLICY_CLIENT.to_string(),
                clients.iter().map(|client| client.to_string()).collect(),
            ),
        ]);
        if let Some(description) = description {
            attrs.insert(ATTR_DESCRIPTION.to_string(), vec![description.to_string()]);
        }
        self.create(vec![Entry { attrs }]).await
    }

    /// Replace the values of `attr` of the sign-in policy `name` with `values`; no values
    /// clear it.
    pub async fn idm_sign_in_policy_set_attr(
        &self,
        name: &str,
        attr: &str,
        values: &[&str],
    ) -> Result<(), ClientError> {
        let mods = std::iter::once(Modify::Purged(attr.to_string()))
            .chain(
                values
                    .iter()
                    .map(|value| Modify::Present(attr.to_string(), value.to_string())),
            )
            .collect();
        self.modify(sign_in_policy_filter(name), ModifyList::new_list(mods))
            .await
    }

    /// Add `values` to `attr` of the sign-in policy `name`.
    pub async fn idm_sign_in_policy_add_attr(
        &self,
        name: &str,
        attr: &str,
        values: &[&str],
    ) -> Result<(), ClientError> {
        let mods = values
            .iter()
            .map(|value| Modify::Present(attr.to_string(), value.to_string()))
            .collect();
        self.modify(sign_in_policy_filter(name), ModifyList::new_list(mods))
            .await
    }

    /// Remove `values` from `attr` of the sign-in policy `name`.
    pub async fn idm_sign_in_policy_remove_attr(
        &self,
        name: &str,
        attr: &str,
        values: &[&str],
    ) -> Result<(), ClientError> {
        let mods = values
            .iter()
            .map(|value| Modify::Removed(attr.to_string(), value.to_string()))
            .collect();
        self.modify(sign_in_policy_filter(name), ModifyList::new_list(mods))
            .await
    }

    /// Delete the sign-in policy `name`.
    pub async fn idm_sign_in_policy_delete(&self, name: &str) -> Result<(), ClientError> {
        self.delete(sign_in_policy_filter(name)).await
    }
}
