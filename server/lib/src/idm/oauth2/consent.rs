//! Kubidm: what the consent page tells the user before they allow an application.
//!
//! The list comes from the functions that fill the ID token and the userinfo response, so the page
//! can't promise less than an application receives. Nothing here decides anything: the consent
//! token alone says what is granted.

use super::{check_is_loopback, extra_claims_for_account, s_claims_for_account, Oauth2Error};
use crate::{
    idm::{account::Account, server::IdmServerProxyReadTransaction},
    prelude::*,
};
use compact_jwt::OidcClaims;
use kubidm_proto::constants::*;
use std::collections::{BTreeMap, BTreeSet};
use url::Url;

/// The scopes whose effect the page explains. It shows any other one by name.
const EXPLAINED_SCOPES: [&str; 8] = [
    OAUTH2_SCOPE_OPENID,
    OAUTH2_SCOPE_PROFILE,
    OAUTH2_SCOPE_EMAIL,
    OAUTH2_SCOPE_GROUPS,
    OAUTH2_SCOPE_GROUPS_UUID,
    OAUTH2_SCOPE_GROUPS_NAME,
    OAUTH2_SCOPE_GROUPS_SPN,
    OAUTH2_SCOPE_SSH_PUBLICKEYS,
];

/// Where the browser goes after the answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsentDestination {
    /// A web site, with its port if it is not the usual one.
    Site(String),
    /// A program that listens on this device.
    Loopback(String),
    /// An app that opens links with this scheme.
    App(String),
}

impl ConsentDestination {
    fn new(redirect_uri: &Url) -> Self {
        let host = match (redirect_uri.host_str(), redirect_uri.port()) {
            (Some(host), Some(port)) => format!("{host}:{port}"),
            (Some(host), None) => host.to_string(),
            (None, _) => String::new(),
        };
        if check_is_loopback(redirect_uri) {
            ConsentDestination::Loopback(host)
        } else if matches!(redirect_uri.scheme(), "https" | "http") {
            ConsentDestination::Site(host)
        } else {
            ConsentDestination::App(redirect_uri.scheme().to_string())
        }
    }
}

/// Why the user is asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsentReason {
    FirstTime,
    /// The user allowed this application before, with other scopes.
    ScopesChanged,
    /// Consent to a program on the user's device does not last: any program there could use it.
    EveryTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleasedGroups {
    pub names: Vec<String>,
    /// How many of them, at the start of the list, are not groups that every installation has.
    pub own: usize,
    /// The application receives the IDs of the groups too.
    pub with_ids: bool,
}

/// What an application receives about an account. Values that a scope covers and that the account
/// does not have yet are there, but empty: they are released as soon as they exist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleasedData {
    pub account_id: Uuid,
    pub name: Option<String>,
    pub username: Option<String>,
    pub email: Option<Option<String>>,
    pub groups: Option<ReleasedGroups>,
    /// The labels of the keys. The application receives the keys.
    pub ssh_keys: Option<Vec<String>>,
    pub updated_at: bool,
    /// The application gets an ID token, which says how the user signed in (`acr` and `amr`).
    pub sign_in_method: bool,
    /// Every other claim, by name.
    pub claims: BTreeMap<String, Vec<String>>,
    /// Every scope that is not explained by the rest.
    pub scopes: BTreeSet<String>,
}

impl ReleasedData {
    fn new(
        account: &Account,
        standard: &OidcClaims,
        mut extra: BTreeMap<String, serde_json::Value>,
        granted: &BTreeSet<String>,
    ) -> Result<Self, OperationError> {
        let has = |scope: &str| granted.contains(scope);

        let with_ids = has(OAUTH2_SCOPE_GROUPS) || has(OAUTH2_SCOPE_GROUPS_UUID);
        let groups = (with_ids || has(OAUTH2_SCOPE_GROUPS_NAME) || has(OAUTH2_SCOPE_GROUPS_SPN))
            .then(|| {
                extra.remove(OAUTH2_SCOPE_GROUPS);
                let mut groups: Vec<_> = account
                    .groups
                    .iter()
                    .map(|group| {
                        let name = group.name().unwrap_or_else(|| group.spn());
                        (*group.uuid() < DYNAMIC_RANGE_MINIMUM_UUID, name.clone())
                    })
                    .collect();
                groups.sort_unstable();
                ReleasedGroups {
                    own: groups.iter().filter(|(builtin, _)| !builtin).count(),
                    names: groups.into_iter().map(|(_, name)| name).collect(),
                    with_ids,
                }
            });

        let ssh_keys = has(OAUTH2_SCOPE_SSH_PUBLICKEYS).then(|| {
            extra.remove(OAUTH2_SCOPE_SSH_PUBLICKEYS);
            account.sshkeys().keys().cloned().collect()
        });

        // Claims that a later version releases are shown by name until the page explains them.
        let serde_json::Value::Object(mut others) =
            serde_json::to_value(standard).map_err(|err| {
                error!(?err, "Unable to list the claims of an account");
                OperationError::SerdeJsonError
            })?
        else {
            return Err(OperationError::SerdeJsonError);
        };
        for explained in [
            "scopes",
            "name",
            "preferred_username",
            "email",
            "email_verified",
            "updated_at",
        ] {
            others.remove(explained);
        }

        Ok(ReleasedData {
            account_id: account.uuid,
            name: standard.name.clone(),
            username: standard.preferred_username.clone(),
            email: (has(OAUTH2_SCOPE_EMAIL) || standard.email.is_some())
                .then(|| standard.email.clone()),
            groups,
            ssh_keys,
            updated_at: standard.updated_at.is_some(),
            sign_in_method: has(OAUTH2_SCOPE_OPENID),
            claims: others
                .into_iter()
                .chain(extra)
                .map(|(name, value)| (name, claim_values(value)))
                .collect(),
            scopes: granted
                .iter()
                .filter(|scope| !EXPLAINED_SCOPES.contains(&scope.as_str()))
                .cloned()
                .collect(),
        })
    }
}

fn claim_values(value: serde_json::Value) -> Vec<String> {
    match value {
        serde_json::Value::Array(values) => values.into_iter().flat_map(claim_values).collect(),
        serde_json::Value::String(value) => vec![value],
        value => vec![value.to_string()],
    }
}

#[derive(Debug, Clone)]
pub struct ConsentDetails {
    pub client_id: String,
    pub client_name: String,
    pub client_has_image: bool,
    /// The account that is signed in.
    pub username: String,
    pub destination: ConsentDestination,
    pub reason: ConsentReason,
    pub released: ReleasedData,
}

impl IdmServerProxyReadTransaction<'_> {
    /// Describe a request that `check_oauth2_authorisation` accepted and wants consent for, with
    /// the scopes that it would grant.
    pub fn kubidm_oauth2_consent_details(
        &mut self,
        ident: &Identity,
        client_id: &str,
        redirect_uri: &Url,
        granted: &BTreeSet<String>,
    ) -> Result<ConsentDetails, Oauth2Error> {
        let entry = self
            .qs_read
            .internal_search_uuid(ident.get_uuid())
            .map_err(Oauth2Error::ServerError)?;
        let account = Account::try_from_entry_ro(&entry, &mut self.qs_read)
            .map_err(Oauth2Error::ServerError)?;

        let o2rs = self
            .oauth2rs
            .inner
            .rs_set_get(client_id)
            .ok_or(Oauth2Error::InvalidClientId)?;

        let released = ReleasedData::new(
            &account,
            &s_claims_for_account(o2rs, &account, granted),
            extra_claims_for_account(&account, &o2rs.claim_map, granted),
            granted,
        )
        .map_err(Oauth2Error::ServerError)?;

        // The same conditions as in `check_oauth2_authorisation`.
        let reason = if !o2rs.is_basic()
            && check_is_loopback(redirect_uri)
            && o2rs.type_.allow_localhost_redirect()
        {
            ConsentReason::EveryTime
        } else if ident.get_oauth2_consent_scopes(o2rs.uuid).is_some() {
            ConsentReason::ScopesChanged
        } else {
            ConsentReason::FirstTime
        };

        Ok(ConsentDetails {
            client_id: o2rs.name.clone(),
            client_name: o2rs.displayname.clone(),
            client_has_image: o2rs.has_custom_image,
            username: account.name().to_string(),
            destination: ConsentDestination::new(redirect_uri),
            reason,
            released,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::{AuthoriseReject, SupportedResponseMode};
    use super::*;

    fn cancelled(redirect_uri: &str, state: Option<&str>, mode: SupportedResponseMode) -> String {
        AuthoriseReject {
            redirect_uri: Url::parse(redirect_uri).expect("Invalid url"),
            state: state.map(str::to_string),
            error: Oauth2Error::AccessDenied,
            response_mode: mode,
        }
        .build_redirect_uri()
        .to_string()
    }

    #[test]
    fn a_rejection_returns_the_state() {
        for (redirect_uri, state, mode, expected) in [
            (
                "https://wiki.example.com/cb",
                Some("a&error=none#ü"),
                SupportedResponseMode::Query,
                "https://wiki.example.com/cb?error=access_denied&state=a%26error%3Dnone%23%C3%BC",
            ),
            // RFC 6749 3.1.2: the query of the redirect URI must be retained.
            (
                "https://wiki.example.com/cb?tenant=1#old",
                None,
                SupportedResponseMode::Query,
                "https://wiki.example.com/cb?tenant=1&error=access_denied",
            ),
            (
                "https://wiki.example.com/cb",
                Some("s1"),
                SupportedResponseMode::Fragment,
                "https://wiki.example.com/cb#error=access_denied&state=s1",
            ),
            (
                "com.example.app:/cb",
                Some("s1"),
                SupportedResponseMode::Query,
                "com.example.app:/cb?error=access_denied&state=s1",
            ),
            (
                "http://127.0.0.1:8080/cb",
                Some("s1"),
                SupportedResponseMode::Query,
                "http://127.0.0.1:8080/cb?error=access_denied&state=s1",
            ),
        ] {
            assert_eq!(cancelled(redirect_uri, state, mode), expected);
        }
    }

    #[test]
    fn destinations() {
        for (redirect_uri, expected) in [
            (
                "https://wiki.example.com/cb",
                ConsentDestination::Site("wiki.example.com".to_string()),
            ),
            // Not a look-alike of another name, and not the part before the "@".
            (
                "https://wiki.example.com@wïki.example.org:8443/cb",
                ConsentDestination::Site("xn--wki-zma.example.org:8443".to_string()),
            ),
            (
                "http://localhost:8080/cb",
                ConsentDestination::Loopback("localhost:8080".to_string()),
            ),
            (
                "http://[::1]:8080/cb",
                ConsentDestination::Loopback("[::1]:8080".to_string()),
            ),
            ("app://cheese", ConsentDestination::App("app".to_string())),
        ] {
            let redirect_uri = Url::parse(redirect_uri).expect("Invalid url");
            assert_eq!(ConsentDestination::new(&redirect_uri), expected);
        }
    }

    #[test]
    fn unknown_claims_and_scopes_are_listed_by_name() {
        let standard = OidcClaims {
            name: Some("Ines Varga".to_string()),
            nickname: Some("Ini".to_string()),
            ..Default::default()
        };
        let extra = BTreeMap::from([
            (
                "groups".to_string(),
                serde_json::json!(["from a claim map"]),
            ),
            ("level".to_string(), serde_json::json!(3)),
        ]);
        let granted = BTreeSet::from(["openid", "email", "read:pages"].map(str::to_string));
        let released = ReleasedData::new(&Account::default(), &standard, extra, &granted)
            .expect("Failed to list");

        assert_eq!(released.name.as_deref(), Some("Ines Varga"));
        // Granted, but there is no address yet.
        assert_eq!(released.email, Some(None));
        assert_eq!(released.groups, None);
        assert!(released.sign_in_method);
        assert_eq!(released.ssh_keys, None);
        assert_eq!(
            released.claims,
            BTreeMap::from([
                ("groups".to_string(), vec!["from a claim map".to_string()]),
                ("level".to_string(), vec!["3".to_string()]),
                ("nickname".to_string(), vec!["Ini".to_string()]),
            ])
        );
        assert_eq!(released.scopes, BTreeSet::from(["read:pages".to_string()]));
    }
}
