//! Kubidm: what the page of an OAuth2 client shows besides its [`super::DirectoryRecord`].
//!
//! Like the rest of the directory, it is read with the access of the reader. Whatever they can't
//! read is `None`, so that the page can tell it from a setting that is not set.
//!
//! The client secret is not part of it. [`OAuth2ClientDetail::read_secret`] only says whether there
//! is one that the reader may ask for with
//! [`QueryServerReadTransaction::directory_oauth2_client_secret`].

use super::{allows, DirectoryKind, DirectoryRef};
use crate::prelude::*;
use crate::server::access::AccessControlsTransaction;
use crate::value::OauthClaimMapJoin;
use crate::valueset::AsymmetricAlg;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OAuth2ClientType {
    /// It has a secret.
    Confidential,
    /// It runs where a secret can't be kept, such as in a browser.
    Public,
}

/// What an app gets about the members of a group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuth2GroupScopes {
    pub group: DirectoryRef,
    pub scopes: BTreeSet<String>,
}

/// The values of a custom claim for the members of a group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuth2GroupClaim {
    pub claim: String,
    pub group: DirectoryRef,
    pub values: BTreeSet<String>,
    pub join: OauthClaimMapJoin,
}

/// The settings with the values that are in effect: a setting that is not set has its default, as in
/// `Oauth2ResourceServersWriteTransaction::reload`. Those that this type of client does not have are
/// `None` too.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OAuth2ClientSettings {
    pub requires_pkce: Option<bool>,
    pub asks_for_consent: Option<bool>,
    pub allows_localhost: Option<bool>,
    pub short_username: Option<bool>,
    pub signature: Option<AsymmetricAlg>,
    /// In sign-ins without OpenID Connect, access tokens are signed tokens that the app can read.
    pub readable_access_tokens: Option<bool>,
    /// In seconds.
    pub refresh_token_expiry: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuth2ClientDetail {
    pub client_type: Option<OAuth2ClientType>,
    pub has_image: bool,
    /// Where the apps page leads to. The app can send people back to it too.
    pub landing: Option<Url>,
    /// The other addresses that the app can send people back to.
    pub redirects: Option<BTreeSet<Url>>,
    /// The groups whose members can use the client, with the scopes that it can ask for. Nobody else
    /// can sign in to it.
    pub scopes: Option<Vec<OAuth2GroupScopes>>,
    /// Scopes that members of these groups get in addition, whether the client asks for them or not.
    pub extra_scopes: Option<Vec<OAuth2GroupScopes>>,
    pub claims: Option<Vec<OAuth2GroupClaim>>,
    pub settings: OAuth2ClientSettings,
    /// The reader can't read something of the above that this type of client has.
    pub is_partial: bool,
    /// There is a secret, and the reader may read it, now or after confirming that it is them.
    pub read_secret: bool,
    /// The same, without confirming first. An access profile can ask for a recent confirmation, so
    /// this can be `false` in an unlocked session too.
    pub read_secret_now: bool,
    /// The reader may delete it without confirming first. See `DirectoryRights::delete` for whether
    /// they may at all.
    pub delete_now: bool,
}

impl QueryServerReadTransaction<'_> {
    /// One OAuth2 client. One that the reader can't see is reported like one that does not exist,
    /// with [`OperationError::NoMatchingEntries`].
    #[instrument(level = "debug", skip_all)]
    pub fn directory_oauth2_client(
        &mut self,
        ident: &Identity,
        uuid: Uuid,
    ) -> Result<OAuth2ClientDetail, OperationError> {
        let uuid_is = f_eq(Attribute::Uuid, PartialValue::Uuid(uuid));
        let found = self.directory_all(ident, DirectoryKind::Clients, Some(uuid_is))?;
        let access = self.get_accesscontrols();
        let unlocked = ident.project_reauthenticated(access.get_curtime());
        let now = access
            .effective_permission_check(ident, None, &found)?
            .pop()
            .ok_or(OperationError::NoMatchingEntries)?;
        let may_read_unlocked = access
            .effective_permission_check(&unlocked, None, &found)?
            .pop()
            .ok_or(OperationError::NoMatchingEntries)?
            .search;

        // Never the secret.
        let attrs = [
            Attribute::Class,
            Attribute::Image,
            Attribute::OAuth2RsOriginLanding,
            Attribute::OAuth2RsOrigin,
            Attribute::OAuth2RsScopeMap,
            Attribute::OAuth2RsSupScopeMap,
            Attribute::OAuth2RsClaimMap,
            Attribute::OAuth2AllowInsecureClientDisablePkce,
            Attribute::OAuth2ConsentPromptEnable,
            Attribute::OAuth2AllowLocalhostRedirect,
            Attribute::OAuth2PreferShortUsername,
            Attribute::OAuth2IdTokenAlgorithm,
            Attribute::OAuth2JwtLegacyCryptoEnable,
            Attribute::OAuth2RFC9068Tokens,
            Attribute::OAuth2RefreshTokenExpiry,
        ];
        let entry = self
            .directory_reduce(ident, &attrs, found)?
            .pop()
            .ok_or(OperationError::NoMatchingEntries)?;

        let readable = |attr: Attribute| allows(&now.search, &attr);
        let is = |class: EntryClass| entry.attribute_equality(Attribute::Class, &class.into());
        let client_type = if is(EntryClass::OAuth2ResourceServerBasic) {
            Some(OAuth2ClientType::Confidential)
        } else if is(EntryClass::OAuth2ResourceServerPublic) {
            Some(OAuth2ClientType::Public)
        } else {
            None
        };
        let is_confidential = client_type == Some(OAuth2ClientType::Confidential);
        let is_public = client_type == Some(OAuth2ClientType::Public);
        // The value, or the default if the reader can see that there is none.
        let switch = |attr: Attribute, default: bool| {
            readable(attr.clone()).then(|| entry.get_ava_single_bool(attr).unwrap_or(default))
        };

        let domain_level = self.get_domain_version();
        let signature_attr = if domain_level >= DOMAIN_LEVEL_1_13 {
            Attribute::OAuth2IdTokenAlgorithm
        } else {
            Attribute::OAuth2JwtLegacyCryptoEnable
        };
        // What every client has, and then what depends on its type or on the domain level.
        let is_partial = [
            Attribute::Class,
            Attribute::OAuth2RsOriginLanding,
            Attribute::OAuth2RsOrigin,
            Attribute::OAuth2RsScopeMap,
            Attribute::OAuth2RsSupScopeMap,
            Attribute::OAuth2RsClaimMap,
            Attribute::OAuth2PreferShortUsername,
            Attribute::OAuth2RefreshTokenExpiry,
            signature_attr.clone(),
        ]
        .into_iter()
        .chain(is_confidential.then_some(Attribute::OAuth2AllowInsecureClientDisablePkce))
        .chain(is_confidential.then_some(Attribute::OAuth2ConsentPromptEnable))
        .chain(is_public.then_some(Attribute::OAuth2AllowLocalhostRedirect))
        .chain((domain_level >= DOMAIN_LEVEL_1_13).then_some(Attribute::OAuth2RFC9068Tokens))
        .any(|attr| !readable(attr));

        let signature = if signature_attr == Attribute::OAuth2IdTokenAlgorithm {
            readable(Attribute::OAuth2IdTokenAlgorithm).then(|| {
                entry
                    .get_ava_single_asymmetric_alg(Attribute::OAuth2IdTokenAlgorithm)
                    .unwrap_or_default()
            })
        } else {
            switch(Attribute::OAuth2JwtLegacyCryptoEnable, false).map(|legacy| {
                if legacy {
                    AsymmetricAlg::RS256
                } else {
                    AsymmetricAlg::ES256
                }
            })
        };
        let settings = OAuth2ClientSettings {
            requires_pkce: match client_type {
                Some(OAuth2ClientType::Confidential) => {
                    switch(Attribute::OAuth2AllowInsecureClientDisablePkce, false)
                        .map(|disabled| !disabled)
                }
                // There is no way to turn it off.
                Some(OAuth2ClientType::Public) => Some(true),
                None => None,
            },
            asks_for_consent: switch(Attribute::OAuth2ConsentPromptEnable, true)
                .filter(|_| is_confidential),
            allows_localhost: switch(Attribute::OAuth2AllowLocalhostRedirect, false)
                .filter(|_| is_public),
            short_username: switch(Attribute::OAuth2PreferShortUsername, false),
            signature,
            readable_access_tokens: switch(
                Attribute::OAuth2RFC9068Tokens,
                domain_level <= DOMAIN_LEVEL_1_13,
            )
            .filter(|_| domain_level >= DOMAIN_LEVEL_1_13),
            refresh_token_expiry: readable(Attribute::OAuth2RefreshTokenExpiry).then(|| {
                entry
                    .get_ava_single_uint32(Attribute::OAuth2RefreshTokenExpiry)
                    .unwrap_or(OAUTH_REFRESH_TOKEN_EXPIRY)
            }),
        };

        let claims = entry
            .get_ava_set(Attribute::OAuth2RsClaimMap)
            .and_then(|set| set.as_oauthclaim_map());
        let mut group_claims = Vec::new();
        for (claim, mapping) in claims.into_iter().flatten() {
            for (group, values) in self.directory_by_group(ident, mapping.values())? {
                group_claims.push(OAuth2GroupClaim {
                    claim: claim.clone(),
                    group,
                    values,
                    join: mapping.join(),
                });
            }
        }

        let mut scopes_of = |attr: Attribute| {
            readable(attr.clone())
                .then(|| {
                    let map = entry.get_ava_as_oauthscopemaps(attr);
                    let map = map.cloned().unwrap_or_default();
                    Ok::<_, OperationError>(
                        self.directory_by_group(ident, &map)?
                            .into_iter()
                            .map(|(group, scopes)| OAuth2GroupScopes { group, scopes })
                            .collect(),
                    )
                })
                .transpose()
        };

        Ok(OAuth2ClientDetail {
            client_type,
            has_image: entry.get_ava_single_image(Attribute::Image).is_some(),
            landing: entry
                .get_ava_single_url(Attribute::OAuth2RsOriginLanding)
                .cloned(),
            redirects: readable(Attribute::OAuth2RsOrigin).then(|| {
                entry
                    .get_ava_set(Attribute::OAuth2RsOrigin)
                    .and_then(|set| set.as_url_set())
                    .cloned()
                    .unwrap_or_default()
            }),
            scopes: scopes_of(Attribute::OAuth2RsScopeMap)?,
            extra_scopes: scopes_of(Attribute::OAuth2RsSupScopeMap)?,
            claims: readable(Attribute::OAuth2RsClaimMap).then_some(group_claims),
            settings,
            is_partial,
            read_secret: is_confidential
                && allows(&may_read_unlocked, &Attribute::OAuth2RsBasicSecret),
            read_secret_now: is_confidential
                && allows(&now.search, &Attribute::OAuth2RsBasicSecret),
            delete_now: now.delete,
        })
    }

    /// The group with this name, SPN or UUID, for someone who may create clients. They may name every
    /// group in the scopes of a client, also one that they can't see, and learn only that it is
    /// there.
    ///
    /// [`OperationError::NoMatchingEntries`] if nothing has this name, or something else has.
    #[instrument(level = "debug", skip_all)]
    pub fn directory_client_group(
        &mut self,
        ident: &Identity,
        name: &str,
    ) -> Result<Uuid, OperationError> {
        if !self.directory_may_create(ident, DirectoryKind::Clients) {
            return Err(OperationError::AccessDenied);
        }
        let uuid = self.name_to_uuid(name).map_err(|err| match err {
            // Something that can't be a name.
            OperationError::InvalidValueState => OperationError::NoMatchingEntries,
            err => err,
        })?;
        let is_group = self.internal_exists(&filter!(f_and!([
            f_eq(Attribute::Uuid, PartialValue::Uuid(uuid)),
            f_eq(Attribute::Class, EntryClass::Group.into())
        ])))?;
        is_group
            .then_some(uuid)
            .ok_or(OperationError::NoMatchingEntries)
    }

    /// The groups of a map, by name, each with its values.
    fn directory_by_group(
        &mut self,
        ident: &Identity,
        map: &BTreeMap<Uuid, BTreeSet<String>>,
    ) -> Result<Vec<(DirectoryRef, BTreeSet<String>)>, OperationError> {
        let groups = self.directory_refs(ident, &map.keys().copied().collect())?;
        Ok(groups
            .into_iter()
            .map(|group| {
                let values = map.get(&group.uuid).cloned().unwrap_or_default();
                (group, values)
            })
            .collect())
    }

    /// The secret of a confidential client, with the access of the reader. Don't log it.
    ///
    /// [`OperationError::NoMatchingEntries`] if the reader can't see the client, and
    /// [`OperationError::AccessDenied`] if they can, but not its secret. A public client has none and
    /// gets the second answer too.
    #[instrument(level = "debug", skip_all)]
    pub fn directory_oauth2_client_secret(
        &mut self,
        ident: &Identity,
        uuid: Uuid,
    ) -> Result<String, OperationError> {
        let uuid_is = f_eq(Attribute::Uuid, PartialValue::Uuid(uuid));
        let found = self.directory_all(ident, DirectoryKind::Clients, Some(uuid_is))?;
        let attrs = [Attribute::Class, Attribute::OAuth2RsBasicSecret];
        let secret = self
            .directory_reduce(ident, &attrs, found)?
            .pop()
            .ok_or(OperationError::NoMatchingEntries)?
            .get_ava_single_secret(Attribute::OAuth2RsBasicSecret)
            .map(str::to_string)
            .ok_or(OperationError::AccessDenied)?;
        security_info!(%ident, client = %uuid, "the secret of an OAuth2 client was shown");
        Ok(secret)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WIKI: Uuid = Uuid::from_u128(0x2f1d_0000_0000_4000_8000_0000_0000_0101);
    const PHONE: Uuid = Uuid::from_u128(0x2f1d_0000_0000_4000_8000_0000_0000_0102);
    const EDITORS: Uuid = Uuid::from_u128(0x2f1d_0000_0000_4000_8000_0000_0000_0103);
    const ADMIN: Uuid = Uuid::from_u128(0x2f1d_0000_0000_4000_8000_0000_0000_0104);
    const EDITOR: Uuid = Uuid::from_u128(0x2f1d_0000_0000_4000_8000_0000_0000_0105);
    const NOBODY: Uuid = Uuid::from_u128(0x2f1d_0000_0000_4000_8000_0000_0000_0106);
    const KIND: DirectoryKind = DirectoryKind::Clients;

    fn person(name: &str, uuid: Uuid) -> EntryInitNew {
        entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname(name)),
            (Attribute::DisplayName, Value::new_utf8s(name)),
            (Attribute::Uuid, Value::Uuid(uuid))
        )
    }

    fn client(name: &str, display: &str, uuid: Uuid, class: EntryClass) -> EntryInitNew {
        entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (
                Attribute::Class,
                EntryClass::OAuth2ResourceServer.to_value()
            ),
            (Attribute::Class, class.to_value()),
            (Attribute::Uuid, Value::Uuid(uuid)),
            (Attribute::Name, Value::new_iname(name)),
            (Attribute::DisplayName, Value::new_utf8s(display)),
            (
                Attribute::OAuth2RsOriginLanding,
                Value::new_url_s("https://wiki.example.com/").expect("url")
            )
        )
    }

    fn scopes(group: Uuid, scopes: &[&str]) -> Value {
        let scopes = scopes.iter().map(|scope| scope.to_string()).collect();
        Value::new_oauthscopemap(group, scopes).expect("scopes")
    }

    async fn setup(server: &QueryServer) {
        let mut txn = server.write(duration_from_epoch_now()).await.expect("txn");
        let mut wiki = client(
            "wiki",
            "Team Wiki",
            WIKI,
            EntryClass::OAuth2ResourceServerBasic,
        );
        for (attr, value) in [
            (
                Attribute::OAuth2RsOrigin,
                Value::new_urln_s("app://wiki").expect("url"),
            ),
            (
                Attribute::OAuth2RsScopeMap,
                scopes(EDITORS, &["openid", "email"]),
            ),
            (Attribute::OAuth2RsSupScopeMap, scopes(EDITORS, &["admin"])),
            (
                Attribute::OAuth2RsClaimMap,
                Value::OauthClaimValue(
                    "role".to_string(),
                    EDITORS,
                    btreeset!["writer".to_string()],
                ),
            ),
            (
                Attribute::OAuth2AllowInsecureClientDisablePkce,
                Value::new_bool(true),
            ),
            (Attribute::OAuth2ConsentPromptEnable, Value::new_bool(false)),
            (Attribute::OAuth2RefreshTokenExpiry, Value::Uint32(600)),
        ] {
            wiki.add_ava(attr, value);
        }
        txn.internal_create(vec![
            person("admin_person", ADMIN),
            person("editor", EDITOR),
            person("nobody", NOBODY),
            entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Group.to_value()),
                (Attribute::Name, Value::new_iname("editors")),
                (Attribute::Uuid, Value::Uuid(EDITORS)),
                (Attribute::Member, Value::ReferN(EDITOR))
            ),
            wiki,
            client(
                "phone",
                "Phone App",
                PHONE,
                EntryClass::OAuth2ResourceServerPublic,
            ),
        ])
        .expect("create");
        txn.internal_modify_uuid(
            UUID_IDM_OAUTH2_ADMINS,
            &ModifyList::new_append(Attribute::Member, Value::ReferN(ADMIN)),
        )
        .expect("modify");
        txn.commit().expect("commit");
    }

    fn reader(txn: &mut QueryServerReadTransaction, uuid: Uuid) -> Identity {
        let entry = txn.internal_search_uuid(uuid).expect("entry");
        Identity::from_impersonate_entry_readonly(entry)
    }

    #[qs_test]
    async fn test_directory_oauth2_client_for_an_admin(server: &QueryServer) {
        setup(server).await;
        let mut txn = server.read().await.expect("txn");
        let admin = reader(&mut txn, ADMIN);

        let list = txn.directory_list(&admin, KIND, "", 1, 50).expect("list");
        let names: Vec<_> = list.rows.iter().map(|row| row.name.as_str()).collect();
        assert_eq!(names, ["phone", "wiki"]);
        for query in ["wik", "team"] {
            let found = txn
                .directory_list(&admin, KIND, query, 1, 50)
                .expect("search");
            assert_eq!(found.total, 1, "{query}");
        }
        let record = txn.directory_record(&admin, KIND, WIKI).expect("record");
        assert!(record.rights.delete && record.rights.name);
        assert_eq!(record.row.displayname.as_deref(), Some("Team Wiki"));

        let wiki = txn.directory_oauth2_client(&admin, WIKI).expect("client");
        assert_eq!(wiki.client_type, Some(OAuth2ClientType::Confidential));
        assert_eq!(wiki.redirects.map(|urls| urls.len()), Some(1));
        let groups = wiki.scopes.expect("scopes");
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].group.name, "editors");
        // The right to manage clients is not one to open groups.
        assert!(groups[0].group.entry.is_none());
        assert_eq!(
            groups[0].scopes,
            btreeset!["openid".to_string(), "email".to_string()]
        );
        assert_eq!(wiki.extra_scopes.map(|groups| groups.len()), Some(1));
        let claims = wiki.claims.expect("claims");
        assert_eq!(
            (claims[0].claim.as_str(), claims[0].group.uuid),
            ("role", EDITORS)
        );
        assert_eq!(
            wiki.settings,
            OAuth2ClientSettings {
                requires_pkce: Some(false),
                asks_for_consent: Some(false),
                allows_localhost: None,
                short_username: Some(false),
                signature: Some(AsymmetricAlg::ES256),
                readable_access_tokens: Some(true),
                refresh_token_expiry: Some(600),
            }
        );
        assert!(!wiki.is_partial);
        // Deleting takes an unlocked session. For the secret, the page asks for one.
        assert!(wiki.read_secret && wiki.read_secret_now && !wiki.delete_now);

        // The defaults, and what only a public client has.
        let phone = txn.directory_oauth2_client(&admin, PHONE).expect("client");
        assert_eq!(phone.scopes, Some(Vec::new()));
        assert_eq!(phone.claims, Some(Vec::new()));
        assert_eq!(
            phone.settings,
            OAuth2ClientSettings {
                requires_pkce: Some(true),
                asks_for_consent: None,
                allows_localhost: Some(false),
                short_username: Some(false),
                signature: Some(AsymmetricAlg::ES256),
                readable_access_tokens: Some(true),
                refresh_token_expiry: Some(OAUTH_REFRESH_TOKEN_EXPIRY),
            }
        );
        assert!(!phone.is_partial && !phone.read_secret && !phone.read_secret_now);

        let stored = txn
            .internal_search_uuid(WIKI)
            .expect("entry")
            .get_ava_single_secret(Attribute::OAuth2RsBasicSecret)
            .map(str::to_string);
        assert!(stored.is_some());
        assert_eq!(
            txn.directory_oauth2_client_secret(&admin, WIKI).ok(),
            stored
        );
        assert_eq!(
            txn.directory_oauth2_client_secret(&admin, PHONE),
            Err(OperationError::AccessDenied)
        );
        // The scopes of a new client can name a group that they can't see, and nothing else.
        assert!(txn.directory_may_create(&admin, KIND));
        for name in ["editors", EDITORS.to_string().as_str()] {
            assert_eq!(txn.directory_client_group(&admin, name), Ok(EDITORS));
        }
        for name in ["editor", "wiki", "nothing", "", "no name"] {
            assert_eq!(
                txn.directory_client_group(&admin, name),
                Err(OperationError::NoMatchingEntries),
                "{name}"
            );
        }
        // Another kind of entry is not a client.
        assert_eq!(
            txn.directory_oauth2_client(&admin, ADMIN).err(),
            Some(OperationError::NoMatchingEntries)
        );
    }

    /// The page says so before someone deletes a client.
    #[qs_test]
    async fn test_restored_client_has_no_sign_in_policy(server: &QueryServer) {
        const POLICY: Uuid = Uuid::from_u128(0x2f1d_0000_0000_4000_8000_0000_0000_0107);
        setup(server).await;
        let mut txn = server.write(duration_from_epoch_now()).await.expect("txn");
        txn.internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::SignInPolicy.to_value()),
            (Attribute::Name, Value::new_iname("strict")),
            (Attribute::Uuid, Value::Uuid(POLICY)),
            (Attribute::SignInPolicyClient, Value::ReferN(WIKI))
        )])
        .expect("create");
        let clients = |txn: &mut QueryServerWriteTransaction<'_>| {
            txn.internal_search_uuid(POLICY)
                .expect("policy")
                .get_ava_refer(Attribute::SignInPolicyClient)
                .cloned()
        };
        assert_eq!(clients(&mut txn), Some(btreeset![WIKI]));
        txn.internal_delete_uuid(WIKI).expect("delete");
        let wiki = filter_all!(f_eq(Attribute::Uuid, PartialValue::Uuid(WIKI)));
        txn.internal_revive_uuid(WIKI).expect("revive");
        assert_eq!(txn.internal_search(wiki).expect("search").len(), 1);
        assert_eq!(clients(&mut txn), None);
    }

    #[qs_test]
    async fn test_directory_oauth2_client_for_others(server: &QueryServer) {
        setup(server).await;
        let mut txn = server.read().await.expect("txn");

        // Someone who can use a client sees what the apps page needs, and nothing else.
        let editor = reader(&mut txn, EDITOR);
        let list = txn.directory_list(&editor, KIND, "", 1, 50).expect("list");
        assert_eq!(list.total, 1);
        let record = txn.directory_record(&editor, KIND, WIKI).expect("record");
        assert_eq!(record.rights, Default::default());
        assert_eq!(
            txn.directory_oauth2_client(&editor, WIKI).expect("client"),
            OAuth2ClientDetail {
                client_type: Some(OAuth2ClientType::Confidential),
                has_image: false,
                landing: Url::parse("https://wiki.example.com/").ok(),
                redirects: None,
                scopes: None,
                extra_scopes: None,
                claims: None,
                settings: OAuth2ClientSettings::default(),
                is_partial: true,
                read_secret: false,
                read_secret_now: false,
                delete_now: false,
            }
        );
        assert_eq!(
            txn.directory_oauth2_client_secret(&editor, WIKI),
            Err(OperationError::AccessDenied)
        );

        // They can't ask which groups there are.
        assert!(!txn.directory_may_create(&editor, KIND));
        for name in ["editors", "nothing"] {
            assert_eq!(
                txn.directory_client_group(&editor, name),
                Err(OperationError::AccessDenied)
            );
        }

        // For anyone else there is no such client, as if it did not exist.
        let nobody = reader(&mut txn, NOBODY);
        let list = txn.directory_list(&nobody, KIND, "", 1, 50).expect("list");
        assert_eq!(list.total, 0);
        for uuid in [WIKI, PHONE, Uuid::new_v4()] {
            assert_eq!(
                txn.directory_record(&nobody, KIND, uuid).err(),
                Some(OperationError::NoMatchingEntries)
            );
            assert_eq!(
                txn.directory_oauth2_client(&nobody, uuid).err(),
                Some(OperationError::NoMatchingEntries)
            );
            assert_eq!(
                txn.directory_oauth2_client_secret(&nobody, uuid).err(),
                Some(OperationError::NoMatchingEntries)
            );
        }
    }
}

#[cfg(test)]
#[path = "oauth2_rights_tests.rs"]
mod rights_tests;
