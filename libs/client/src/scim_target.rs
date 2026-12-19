//! Kubidm: outbound SCIM provisioning targets.

use crate::{ClientError, KubidmClient};
use kubidm_proto::{
    constants::{ATTR_DESCRIPTION, ATTR_NAME, ATTR_SCIM_TARGET_URL},
    v1::Entry,
};
use std::collections::BTreeMap;
use url::Url;

impl KubidmClient {
    /// List the outbound SCIM provisioning targets.
    pub async fn idm_scim_target_list(&self) -> Result<Vec<Entry>, ClientError> {
        self.perform_get_request("/v1/scim_target").await
    }

    /// Get an outbound SCIM provisioning target, with its status. The bearer token is
    /// never returned.
    pub async fn idm_scim_target_get(&self, id: &str) -> Result<Option<Entry>, ClientError> {
        self.perform_get_request(format!("/v1/scim_target/{id}").as_str())
            .await
    }

    /// Create an outbound SCIM provisioning target. It is created disabled.
    pub async fn idm_scim_target_create(
        &self,
        name: &str,
        url: &Url,
        description: Option<&str>,
    ) -> Result<(), ClientError> {
        let mut new_target = Entry {
            attrs: BTreeMap::new(),
        };
        new_target
            .attrs
            .insert(ATTR_NAME.to_string(), vec![name.to_string()]);
        new_target
            .attrs
            .insert(ATTR_SCIM_TARGET_URL.to_string(), vec![url.to_string()]);
        if let Some(description) = description {
            new_target
                .attrs
                .insert(ATTR_DESCRIPTION.to_string(), vec![description.to_string()]);
        }
        self.perform_post_request("/v1/scim_target", new_target)
            .await
    }

    /// Delete an outbound SCIM provisioning target. Nothing is removed from the target.
    pub async fn idm_scim_target_delete(&self, id: &str) -> Result<(), ClientError> {
        self.perform_delete_request(format!("/v1/scim_target/{id}").as_str())
            .await
    }

    /// Get the values of an attribute of an outbound SCIM provisioning target.
    pub async fn idm_scim_target_get_attr(
        &self,
        id: &str,
        attr: &str,
    ) -> Result<Option<Vec<String>>, ClientError> {
        self.perform_get_request(format!("/v1/scim_target/{id}/_attr/{attr}").as_str())
            .await
    }

    /// Replace the values of an attribute of an outbound SCIM provisioning target.
    pub async fn idm_scim_target_set_attr(
        &self,
        id: &str,
        attr: &str,
        values: &[&str],
    ) -> Result<(), ClientError> {
        self.perform_put_request(
            format!("/v1/scim_target/{id}/_attr/{attr}").as_str(),
            values,
        )
        .await
    }

    /// Add values to an attribute of an outbound SCIM provisioning target.
    pub async fn idm_scim_target_add_attr(
        &self,
        id: &str,
        attr: &str,
        values: &[&str],
    ) -> Result<(), ClientError> {
        self.perform_post_request(
            format!("/v1/scim_target/{id}/_attr/{attr}").as_str(),
            values,
        )
        .await
    }

    /// Remove values from an attribute of an outbound SCIM provisioning target.
    pub async fn idm_scim_target_remove_attr(
        &self,
        id: &str,
        attr: &str,
        values: &[&str],
    ) -> Result<(), ClientError> {
        self.perform_delete_request_with_body(
            format!("/v1/scim_target/{id}/_attr/{attr}").as_str(),
            values,
        )
        .await
    }

    /// Remove every value of an attribute of an outbound SCIM provisioning target.
    pub async fn idm_scim_target_purge_attr(
        &self,
        id: &str,
        attr: &str,
    ) -> Result<(), ClientError> {
        self.perform_delete_request(format!("/v1/scim_target/{id}/_attr/{attr}").as_str())
            .await
    }

    /// Set the static bearer token presented to an outbound SCIM provisioning target. It
    /// can not be read back.
    pub async fn idm_scim_target_set_bearer_token(
        &self,
        id: &str,
        token: &str,
    ) -> Result<(), ClientError> {
        self.perform_put_request(
            format!("/v1/scim_target/{id}/_bearer_token").as_str(),
            token,
        )
        .await
    }

    /// Remove the bearer token of an outbound SCIM provisioning target.
    pub async fn idm_scim_target_remove_bearer_token(&self, id: &str) -> Result<(), ClientError> {
        self.perform_delete_request(format!("/v1/scim_target/{id}/_bearer_token").as_str())
            .await
    }
}
