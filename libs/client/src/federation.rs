//! Kubidm: OAuth2 / OIDC federations (external sign-in providers) and the links of persons to
//! them.
//!
//! Federations are listed, read, created and deleted through `/v1/federation/oauth2`. Changes
//! go through the raw entry API, which replaces every value of an attribute in one write (the
//! `PATCH` route appends to multivalued attributes, such as the request scopes).
//!
//! A link is a set of attributes of the person entry, so it goes through the raw entry API
//! too.

use std::collections::BTreeMap;
use std::fmt;

use kubidm_proto::constants::{
    ATTR_CLASS, ATTR_DESCRIPTION, ATTR_NAME, ATTR_OAUTH2_ACCOUNT_CREDENTIAL_UUID,
    ATTR_OAUTH2_ACCOUNT_PROVIDER, ATTR_OAUTH2_ACCOUNT_UNIQUE_USER_ID,
    ATTR_OAUTH2_ACCOUNT_UNIQUE_USER_SUB, ATTR_OAUTH2_AUTHORISATION_ENDPOINT, ATTR_OAUTH2_CLIENT_ID,
    ATTR_OAUTH2_CLIENT_SECRET, ATTR_OAUTH2_DISPLAY_NAME, ATTR_OAUTH2_ISSUER, ATTR_OAUTH2_JWKS_URI,
    ATTR_OAUTH2_REQUEST_SCOPES, ATTR_OAUTH2_TOKEN_ENDPOINT, ATTR_OAUTH2_TOKEN_INTROSPECT_ENDPOINT,
    ATTR_SPN, ATTR_UUID, ENTRYCLASS_OAUTH2_ACCOUNT, ENTRYCLASS_OAUTH2_FEDERATION,
    ENTRYCLASS_PERSON,
};
use kubidm_proto::internal::{Filter, Modify, ModifyList};
use kubidm_proto::v1::Entry;
use url::Url;
use uuid::Uuid;

use crate::{ClientError, KubidmClient, StatusCode};

const FEDERATION_PATH: &str = "/v1/federation/oauth2";

/// A federation to create. Its `Debug` output does not contain the client secret.
#[derive(Clone)]
pub struct Oauth2Federation {
    pub name: String,
    /// The client id registered at the identity provider.
    pub client_id: String,
    /// The client secret registered at the identity provider.
    pub client_secret: String,
    pub issuer: Url,
    pub authorisation_endpoint: Url,
    pub token_endpoint: Url,
    /// The keys that verify the `id_token`.
    pub jwks_uri: Option<Url>,
    pub token_introspect_endpoint: Option<Url>,
    pub request_scopes: Vec<String>,
    /// The name on the "Sign in with" button of the login page. Without one there is no button.
    pub display_name: Option<String>,
    pub description: Option<String>,
}

impl fmt::Debug for Oauth2Federation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Oauth2Federation")
            .field("name", &self.name)
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .field("issuer", &self.issuer.as_str())
            .field(
                "authorisation_endpoint",
                &self.authorisation_endpoint.as_str(),
            )
            .field("token_endpoint", &self.token_endpoint.as_str())
            .field("jwks_uri", &self.jwks_uri.as_ref().map(Url::as_str))
            .field(
                "token_introspect_endpoint",
                &self.token_introspect_endpoint.as_ref().map(Url::as_str),
            )
            .field("request_scopes", &self.request_scopes)
            .field("display_name", &self.display_name)
            .field("description", &self.description)
            .finish()
    }
}

impl Oauth2Federation {
    fn to_entry(&self) -> Entry {
        let one = |attr: &str, value: &str| (attr.to_string(), vec![value.to_string()]);
        let mut attrs = BTreeMap::from([
            one(ATTR_NAME, &self.name),
            one(ATTR_OAUTH2_CLIENT_ID, &self.client_id),
            one(ATTR_OAUTH2_CLIENT_SECRET, &self.client_secret),
            one(ATTR_OAUTH2_ISSUER, self.issuer.as_str()),
            one(
                ATTR_OAUTH2_AUTHORISATION_ENDPOINT,
                self.authorisation_endpoint.as_str(),
            ),
            one(ATTR_OAUTH2_TOKEN_ENDPOINT, self.token_endpoint.as_str()),
        ]);
        let optional = [
            (
                ATTR_OAUTH2_JWKS_URI,
                self.jwks_uri.as_ref().map(Url::as_str),
            ),
            (
                ATTR_OAUTH2_TOKEN_INTROSPECT_ENDPOINT,
                self.token_introspect_endpoint.as_ref().map(Url::as_str),
            ),
            (ATTR_OAUTH2_DISPLAY_NAME, self.display_name.as_deref()),
            (ATTR_DESCRIPTION, self.description.as_deref()),
        ];
        attrs.extend(
            optional
                .into_iter()
                .filter_map(|(attr, value)| value.map(|value| one(attr, value))),
        );
        if !self.request_scopes.is_empty() {
            attrs.insert(
                ATTR_OAUTH2_REQUEST_SCOPES.to_string(),
                self.request_scopes.clone(),
            );
        }
        Entry { attrs }
    }
}

fn federation_filter(name: &str) -> Filter {
    Filter::And(vec![
        Filter::Eq(
            ATTR_CLASS.to_string(),
            ENTRYCLASS_OAUTH2_FEDERATION.to_string(),
        ),
        Filter::Eq(ATTR_NAME.to_string(), name.to_string()),
    ])
}

/// The terms that select the person with the name, spn or uuid `id`.
fn person_terms(id: &str) -> Vec<Filter> {
    let attr = if Uuid::parse_str(id).is_ok() {
        ATTR_UUID
    } else if id.contains('@') {
        ATTR_SPN
    } else {
        ATTR_NAME
    };
    vec![
        Filter::Eq(ATTR_CLASS.to_string(), ENTRYCLASS_PERSON.to_string()),
        Filter::Eq(attr.to_string(), id.to_string()),
    ]
}

/// The person `id`, only while they are linked, and if `credential_uuid` is given only while
/// the link is still that one.
fn linked_person_filter(id: &str, credential_uuid: Option<&str>) -> Filter {
    let mut terms = person_terms(id);
    terms.push(Filter::Eq(
        ATTR_CLASS.to_string(),
        ENTRYCLASS_OAUTH2_ACCOUNT.to_string(),
    ));
    if let Some(credential_uuid) = credential_uuid {
        terms.push(Filter::Eq(
            ATTR_OAUTH2_ACCOUNT_CREDENTIAL_UUID.to_string(),
            credential_uuid.to_string(),
        ));
    }
    Filter::And(terms)
}

/// The changes that link a person. They only add values: a person that already has a link
/// would get two values of a single valued attribute, which the server refuses, so a link is
/// never replaced.
fn link_modlist(provider: &str, login_name: &str, subject: &str) -> ModifyList {
    let present = |attr: &str, value: &str| Modify::Present(attr.to_string(), value.to_string());
    ModifyList::new_list(vec![
        present(ATTR_CLASS, ENTRYCLASS_OAUTH2_ACCOUNT),
        present(ATTR_OAUTH2_ACCOUNT_PROVIDER, provider),
        present(ATTR_OAUTH2_ACCOUNT_UNIQUE_USER_ID, login_name),
        present(ATTR_OAUTH2_ACCOUNT_UNIQUE_USER_SUB, subject),
        present(
            ATTR_OAUTH2_ACCOUNT_CREDENTIAL_UUID,
            &Uuid::new_v4().to_string(),
        ),
    ])
}

fn unlink_modlist() -> ModifyList {
    ModifyList::new_list(vec![
        Modify::Removed(
            ATTR_CLASS.to_string(),
            ENTRYCLASS_OAUTH2_ACCOUNT.to_string(),
        ),
        Modify::Purged(ATTR_OAUTH2_ACCOUNT_PROVIDER.to_string()),
        Modify::Purged(ATTR_OAUTH2_ACCOUNT_UNIQUE_USER_ID.to_string()),
        Modify::Purged(ATTR_OAUTH2_ACCOUNT_UNIQUE_USER_SUB.to_string()),
        Modify::Purged(ATTR_OAUTH2_ACCOUNT_CREDENTIAL_UUID.to_string()),
    ])
}

impl KubidmClient {
    /// All federations. The client secret is never returned.
    pub async fn idm_oauth2_federation_list(&self) -> Result<Vec<Entry>, ClientError> {
        self.perform_get_request(FEDERATION_PATH).await
    }

    /// The federation `name`, if it exists and you may read it.
    pub async fn idm_oauth2_federation_get(
        &self,
        name: &str,
    ) -> Result<Option<Entry>, ClientError> {
        match self
            .perform_get_request(&format!("{FEDERATION_PATH}/{name}"))
            .await
        {
            Ok(entry) => Ok(Some(entry)),
            Err(ClientError::Http(StatusCode::NOT_FOUND, _, _)) => Ok(None),
            Err(err) => Err(err),
        }
    }

    pub async fn idm_oauth2_federation_create(
        &self,
        federation: &Oauth2Federation,
    ) -> Result<(), ClientError> {
        self.perform_post_request(FEDERATION_PATH, federation.to_entry())
            .await
    }

    /// Replace the values of `attr` of the federation `name` with `values`; no values clear
    /// it.
    pub async fn idm_oauth2_federation_set_attr(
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
        self.modify(federation_filter(name), ModifyList::new_list(mods))
            .await
    }

    /// Replace the client secret of the federation `name`.
    pub async fn idm_oauth2_federation_set_client_secret(
        &self,
        name: &str,
        client_secret: &str,
    ) -> Result<(), ClientError> {
        self.idm_oauth2_federation_set_attr(name, ATTR_OAUTH2_CLIENT_SECRET, &[client_secret])
            .await
    }

    /// Delete the federation `name`. The server refuses while persons are linked to it.
    pub async fn idm_oauth2_federation_delete(&self, name: &str) -> Result<(), ClientError> {
        self.perform_delete_request(&format!("{FEDERATION_PATH}/{name}"))
            .await
    }

    /// Link the person `id` (name, spn or uuid) to the federation `provider` (name or
    /// uuid). `subject` is the person's `sub` at the identity provider and `login_name` the
    /// name they sign in with there. Fails if the person already has a link.
    pub async fn idm_person_account_federation_link(
        &self,
        id: &str,
        provider: &str,
        login_name: &str,
        subject: &str,
    ) -> Result<(), ClientError> {
        self.modify(
            Filter::And(person_terms(id)),
            link_modlist(provider, login_name, subject),
        )
        .await
    }

    /// Remove the link of the person `id` (name, spn or uuid) to their federation. Give the
    /// `oauth2_account_credential_uuid` of the link to remove only that one. Fails with
    /// `NoMatchingEntries` if there is no such link.
    pub async fn idm_person_account_federation_unlink(
        &self,
        id: &str,
        credential_uuid: Option<&str>,
    ) -> Result<(), ClientError> {
        self.modify(linked_person_filter(id, credential_uuid), unlink_modlist())
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::{link_modlist, Oauth2Federation};
    use kubidm_proto::internal::Modify;
    use url::Url;

    #[test]
    fn test_federation_debug_has_no_client_secret() {
        let url = Url::parse("https://idp.example.com").expect("url");
        let federation = Oauth2Federation {
            name: "idp".to_string(),
            client_id: "kubidm".to_string(),
            client_secret: "hunter2".to_string(),
            issuer: url.clone(),
            authorisation_endpoint: url.clone(),
            token_endpoint: url,
            jwks_uri: None,
            token_introspect_endpoint: None,
            request_scopes: Vec::new(),
            display_name: None,
            description: None,
        };
        for debug in [format!("{federation:?}"), format!("{federation:#?}")] {
            assert!(!debug.contains("hunter2"), "{debug}");
            assert!(debug.contains("<redacted>"), "{debug}");
        }
    }

    #[test]
    fn test_federation_link_only_adds_values() {
        assert!(link_modlist("idp", "alice", "1234")
            .mods
            .iter()
            .all(|modify| matches!(modify, Modify::Present(_, _))));
    }
}
