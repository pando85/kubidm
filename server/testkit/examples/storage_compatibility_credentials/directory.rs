//! A directory as a long-running site has it: every kind of account, group, client and
//! policy that an administrator can create through the API of the source server.
//!
//! `create` makes the data on the source server, `check` uses every part of it. The same
//! `check` runs on the source server first, so a failure after the migration is a change of
//! behaviour, and not a wrong assumption about the source.

use std::{
    collections::{BTreeMap, BTreeSet},
    str::FromStr,
    time::SystemTime,
};

use base64::{engine::general_purpose, Engine as _};
use compact_jwt::{
    crypto::JwsRs256Verifier, JwkKeySet, JwsEs256Verifier, JwsVerifier, OidcUnverified,
};
use kubidm_client::{ClientError, KubidmClient, StatusCode};
use kubidm_proto::{
    internal::{
        CURegState, CUSessionToken, CUStatus, Filter, Oauth2ClaimMapJoin, OperationError,
        PasswordFeedback, TotpSecret,
    },
    scim_v1::{
        client::{ScimEntryApplicationPost, ScimReference},
        ScimApplicationPasswordCreate, ScimAsymmetricAlg, ScimSshPubKey, ScimSyncGroup,
        ScimSyncPerson, ScimSyncRequest, ScimSyncRetentionMode, ScimSyncState, ScimTotp,
    },
};
use kubidmd_lib::credential::totp::Totp;
use ldap3_client::{proto::LdapFilter, LdapClient, LdapClientBuilder};
use serde_json::{json, Value};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use url::Url;
use uuid::{uuid, Uuid};
use webauthn_authenticator_rs::softpasskey::SoftPasskey;

use crate::{client, code_flow, passkey_login, passkey_reauth, register_passkey, OAuthClient};

const LDAP_URL: &str = "ldaps://localhost:3636";
/// Everything created here has this prefix, to tell it from the built-in entries.
const PREFIX: &str = "mig-";

// People.
const TOTP_USER: &str = "mig-totp";
const DEVELOPER: &str = "mig-developer";
const STRICT_USER: &str = "mig-strict";
const EXPIRED_USER: &str = "mig-expired";
const DELETED_USER: &str = "mig-deleted";
const GONE_USER: &str = "mig-gone";
const SYNCED_USER: &str = "mig-synced";
const PASSWORD: &str = "eleven tiny umbrellas over the harbour";
const UNIX_PASSWORD: &str = "seven quiet lanterns under the bridge";
const BADLISTED: &str = "thirteen copper kettles on the hillside";
const SSH_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAeGW1P6Pc2rPq0XqbRaDKBcXZUPRklo0L1EyR30CwoP";

// Service accounts.
const READER: &str = "mig-reader";
const PROVISIONER: &str = "mig-provisioner";
const RADIUS_SERVER: &str = "mig-radius-server";

// OAuth2 clients.
const WEB: &str = "mig-web";
const SPA: &str = "mig-spa";
const LEGACY: &str = "mig-legacy";

const APPLICATION: &str = "mig-mail";
const OTHER_APPLICATION: &str = "mig-calendar";

// The external directory of the sync agreement.
const SYNC_ACCOUNT: &str = "mig-sync";
const SYNC_USER_UUID: Uuid = uuid!("5a1b6f0e-6c0d-4a53-8c1e-0d0f2f5b9a01");
const SYNC_GROUP_UUID: Uuid = uuid!("5a1b6f0e-6c0d-4a53-8c1e-0d0f2f5b9a02");
const SYNC_COOKIE: &[u8] = b"migration-sync-cookie";
const SYNC_TOTP_SECRET: &[u8] = b"a secret of the external directory";
const SYNC_NAME: &str = "Synced Person";

pub struct Passwords {
    pub idm_admin: String,
    pub admin: String,
}

pub struct Directory {
    ca: String,
    http: reqwest::Client,
    passwords: Passwords,
    authenticator: SoftPasskey,
    totp: Totp,
    backup_codes: Vec<String>,
    /// Backup codes that are spent in the source database.
    spent_in_source: usize,
    /// Backup codes that are spent in the database under test.
    spent: usize,
    service_password: String,
    reader_token: String,
    provisioner_token: String,
    radius_token: String,
    radius_secret: String,
    application_password: String,
    sync_token: String,
    oauth_clients: Vec<OAuthClient>,
    expected: Option<Value>,
}

fn code(totp: &Totp) -> u32 {
    totp.do_totp(&SystemTime::now()).expect("compute TOTP")
}

/// The names of our own entries in a list of names or SPNs, without the domain.
fn ours<'a>(names: impl IntoIterator<Item = &'a String>) -> BTreeSet<String> {
    names
        .into_iter()
        .filter(|name| name.starts_with(PREFIX))
        .map(|name| name.split('@').next().unwrap_or(name).to_string())
        .collect()
}

fn names(expected: &[&str]) -> BTreeSet<String> {
    expected.iter().map(ToString::to_string).collect()
}

fn differences(path: &str, source: &Value, target: &Value, found: &mut Vec<String>) {
    if let (Value::Object(old), Value::Object(new)) = (source, target) {
        let keys: BTreeSet<_> = old.keys().chain(new.keys()).collect();
        for key in keys {
            let path = format!("{path}/{key}");
            differences(&path, &source[key], &target[key], found);
        }
    } else if source != target {
        found.push(format!("{path}: {source} became {target}"));
    }
}

/// The server has two answers for a write without the right to it: access denied, and no
/// entry found.
fn denied<T: std::fmt::Debug>(result: Result<T, ClientError>, what: &str) {
    match result {
        Err(ClientError::Http(StatusCode::FORBIDDEN, ..))
        | Err(ClientError::Http(_, Some(OperationError::NoMatchingEntries), _)) => {}
        other => panic!("{what}: expected access denied, got {other:?}"),
    }
}

async fn with_token(ca: &str, token: &str) -> KubidmClient {
    let client = client(ca);
    client.set_token(token.to_string()).await;
    client
}

async fn begin_credential_update(
    admin: &KubidmClient,
    user: &KubidmClient,
    id: &str,
) -> (CUSessionToken, CUStatus) {
    let intent = admin
        .idm_person_account_credential_update_intent(id, Some(0))
        .await
        .expect("credential update intent");
    user.idm_account_credential_update_exchange(intent.token)
        .await
        .expect("exchange intent")
}

/// Set a password with TOTP and backup codes, as a person does in the web UI.
async fn register_password_totp(admin: &KubidmClient, ca: &str) -> (Totp, Vec<String>) {
    let user = client(ca);
    let (session, _) = begin_credential_update(admin, &user, TOTP_USER).await;
    user.idm_account_credential_update_set_password(&session, PASSWORD)
        .await
        .expect("set password");
    let status = user
        .idm_account_credential_update_init_totp(&session)
        .await
        .expect("begin TOTP");
    let CURegState::TotpCheck(secret) = status.mfaregstate else {
        panic!("expected a TOTP secret");
    };
    let totp = to_totp(secret);
    user.idm_account_credential_update_check_totp(&session, code(&totp), "phone")
        .await
        .expect("finish TOTP");
    let status = user
        .idm_account_credential_update_backup_codes_generate(&session)
        .await
        .expect("generate backup codes");
    let CURegState::BackupCodes(codes) = status.mfaregstate else {
        panic!("expected backup codes");
    };
    user.idm_account_credential_update_commit(&session)
        .await
        .expect("commit credential");
    (totp, codes)
}

fn to_totp(secret: TotpSecret) -> Totp {
    Totp::try_from(secret).expect("valid TOTP secret")
}

fn person_filter(name: &str) -> Filter {
    Filter::And(vec![
        Filter::Eq("class".to_string(), "person".to_string()),
        Filter::Eq("name".to_string(), name.to_string()),
    ])
}

/// What the sync tool sends. `from_state` is what it read from the server.
fn sync_request(from_state: ScimSyncState, displayname: &str) -> ScimSyncRequest {
    let person = ScimSyncPerson::builder(
        SYNC_USER_UUID,
        format!("uid={SYNCED_USER},cn=users"),
        SYNCED_USER.to_string(),
        displayname.to_string(),
    )
    // The NT hash of "password", as FreeIPA exports it.
    .set_password_import(Some("ipaNTHash: iEb36u6PsRetBr3YMLdYbA".to_string()))
    .set_totp_import(vec![ScimTotp {
        external_id: "token".to_string(),
        secret: general_purpose::STANDARD.encode(SYNC_TOTP_SECRET),
        algo: "sha256".to_string(),
        step: 60,
        digits: 8,
    }])
    .set_ssh_publickey(vec![ScimSshPubKey {
        label: "laptop".to_string(),
        value: SSH_KEY.to_string(),
    }])
    .set_gidnumber(Some(70_100))
    .build();
    let group = ScimSyncGroup::builder(
        SYNC_GROUP_UUID,
        "cn=synced,cn=groups".to_string(),
        "mig-synced-group".to_string(),
    )
    .set_members([format!("uid={SYNCED_USER},cn=users")].into_iter())
    .build();
    ScimSyncRequest {
        from_state,
        to_state: ScimSyncState::Active {
            cookie: SYNC_COOKIE.to_vec(),
        },
        entries: vec![
            person.try_into().expect("encode person"),
            group.try_into().expect("encode group"),
        ],
        retain: ScimSyncRetentionMode::Ignore,
    }
}

async fn ldap() -> LdapClient {
    let url = Url::parse(LDAP_URL).expect("LDAP URL");
    LdapClientBuilder::new(&url)
        .danger_accept_invalid_certs()
        .build()
        .await
        .expect("connect to LDAP")
}

/// The part of a user token that the account policies decide.
fn session_policy(token: &str) -> Value {
    let payload = token.split('.').nth(1).expect("token payload");
    let payload = general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .expect("decode token");
    let token: Value = serde_json::from_slice(&payload).expect("parse token");
    let seconds = |name: &str| token[name].as_i64().expect("token time");
    json!({
        "lifetime": seconds("expiry") - seconds("issued_at"),
        "max_results": token["limit_search_max_results"],
        "max_filter_test": token["limit_search_max_filter_test"],
    })
}

impl Directory {
    pub async fn create(ca: &str, http: &reqwest::Client, passwords: Passwords) -> Self {
        let idm_admin = client(ca);
        idm_admin
            .auth_simple_password("idm_admin", &passwords.idm_admin)
            .await
            .expect("authenticate idm_admin");
        let admin = client(ca);
        admin
            .auth_simple_password("admin", &passwords.admin)
            .await
            .expect("authenticate admin");

        let mut authenticator = SoftPasskey::new(true);
        create_people(&idm_admin, &mut authenticator, ca).await;
        let (totp, backup_codes) = register_password_totp(&idm_admin, ca).await;
        idm_admin
            .idm_person_account_unix_cred_put(TOTP_USER, UNIX_PASSWORD)
            .await
            .expect("set unix password");
        let radius_secret = idm_admin
            .idm_account_radius_credential_regenerate(TOTP_USER)
            .await
            .expect("set RADIUS secret");

        let tokens = create_service_accounts(&idm_admin).await;
        create_groups(&idm_admin).await;
        create_policies(&idm_admin).await;
        let oauth_clients = create_oauth_clients(&idm_admin).await;
        let application_password = create_applications(&idm_admin, &mut authenticator, ca).await;
        let sync_token = create_sync_agreement(&admin, ca).await;
        change_builtins(&idm_admin, &admin).await;

        // Last, so that the deleted people had their groups.
        for id in [DELETED_USER, GONE_USER] {
            idm_admin
                .idm_person_account_delete(id)
                .await
                .expect("delete person");
        }

        let mut directory = Directory {
            ca: ca.to_string(),
            http: http.clone(),
            passwords,
            authenticator,
            totp,
            backup_codes,
            spent_in_source: 0,
            spent: 0,
            service_password: tokens.password,
            reader_token: tokens.reader,
            provisioner_token: tokens.provisioner,
            radius_token: tokens.radius,
            radius_secret,
            application_password,
            sync_token,
            oauth_clients,
            expected: None,
        };
        directory.check(false).await;
        directory.spent_in_source = directory.spent;
        directory
    }

    /// Use every part of the directory. `from_source` is true if the database comes
    /// straight from the source server, and false if it went through an earlier check.
    pub async fn check(&mut self, from_source: bool) {
        if from_source {
            self.spent = self.spent_in_source;
        }
        let observed = self.observe().await;
        match &self.expected {
            None => self.expected = Some(observed),
            Some(expected) => {
                let mut found = Vec::new();
                differences("", expected, &observed, &mut found);
                assert!(
                    found.is_empty(),
                    "differs from the source server:\n{}",
                    found.join("\n")
                );
            }
        }
        self.sign_in().await;
        self.service_accounts().await;
        self.membership_changes().await;
        self.private_attributes().await;
        self.builtin_changes().await;
        self.sync_agreement().await;
        self.recycle_bin().await;
    }

    async fn idm_admin(&self) -> KubidmClient {
        let admin = client(&self.ca);
        admin
            .auth_simple_password("idm_admin", &self.passwords.idm_admin)
            .await
            .expect("authenticate idm_admin");
        admin
    }

    async fn admin(&self) -> KubidmClient {
        let admin = client(&self.ca);
        admin
            .auth_simple_password("admin", &self.passwords.admin)
            .await
            .expect("authenticate admin");
        admin
    }

    /// Read what the server answers to its clients. It must be the same after a migration.
    async fn observe(&mut self) -> Value {
        let idm_admin = self.idm_admin().await;
        let mut memberships = BTreeMap::new();
        for id in [TOTP_USER, DEVELOPER, STRICT_USER, EXPIRED_USER, SYNCED_USER] {
            memberships.insert(id, memberships_of(&idm_admin, id).await);
        }
        let expected = names(&[
            "mig-backend",
            "mig-engineering",
            "mig-company",
            "mig-loop-a",
            "mig-loop-b",
            "mig-loop-c",
        ]);
        assert_eq!(memberships[DEVELOPER], expected);

        let developer = client(&self.ca);
        passkey_login(&developer, DEVELOPER, &mut self.authenticator).await;
        let strict = client(&self.ca);
        passkey_login(&strict, STRICT_USER, &mut self.authenticator).await;
        let totp_user = client(&self.ca);
        totp_user
            .auth_password_totp(TOTP_USER, PASSWORD, code(&self.totp))
            .await
            .expect("sign in with password and TOTP");
        let developer_token = developer.get_token().await.expect("token");
        let strict_token = strict.get_token().await.expect("token");
        let totp_token = totp_user.get_token().await.expect("token");

        let policies = json!({
            "sessions": {
                DEVELOPER: session_policy(&developer_token),
                STRICT_USER: session_policy(&strict_token),
            },
            "credentials": credential_policy(&idm_admin, &self.ca).await,
        });
        assert_eq!(policies["sessions"][DEVELOPER]["lifetime"], 7200);
        assert_eq!(policies["sessions"][STRICT_USER]["lifetime"], 1800);

        let mut tokens = BTreeMap::new();
        for oauth in &self.oauth_clients {
            let user_token = if oauth.id == LEGACY {
                &totp_token
            } else {
                &developer_token
            };
            tokens.insert(
                oauth.id.clone(),
                self.oauth_claims(oauth, user_token, self.expected.is_none())
                    .await,
            );
            // Nobody else gets in.
            assert!(
                code_flow(&self.http, &developer, &strict_token, oauth)
                    .await
                    .is_err(),
                "{} lets a person without a scope sign in",
                oauth.id
            );
        }

        json!({
            "memberships": memberships,
            "policies": policies,
            "unix": self.unix_and_radius().await,
            "ldap": self.ldap_entry().await,
            "oauth2": tokens,
        })
    }

    async fn unix_and_radius(&self) -> Value {
        let reader = with_token(&self.ca, &self.reader_token).await;
        let user = reader
            .idm_account_unix_token_get(TOTP_USER)
            .await
            .expect("read unix account");
        assert!(user.valid);
        assert_eq!(user.gidnumber, 70_001);
        assert_eq!(user.sshkeys.len(), 1);
        assert!(user.groups.iter().any(|group| group.name == "mig-posix"));
        let group = reader
            .idm_group_unix_token_get("mig-posix")
            .await
            .expect("read unix group");
        let expired = reader
            .idm_account_unix_token_get(EXPIRED_USER)
            .await
            .expect("read expired unix account");
        assert!(!expired.valid);
        reader
            .idm_account_unix_cred_verify(TOTP_USER, UNIX_PASSWORD)
            .await
            .expect("verify unix password")
            .expect("unix password accepted");
        let radius = with_token(&self.ca, &self.radius_token)
            .await
            .idm_account_radius_token_get(TOTP_USER)
            .await
            .expect("read RADIUS token");
        assert!(radius.secret == self.radius_secret, "RADIUS secret changed");
        let ssh = reader
            .idm_account_get_ssh_pubkeys(TOTP_USER)
            .await
            .expect("read SSH keys");
        json!({ "user": user, "group": group, "expired": expired, "ssh": ssh })
    }

    async fn ldap_entry(&self) -> Value {
        // A service account searches with its API token.
        let mut reader = ldap().await;
        reader
            .bind("dn=token".to_string(), self.reader_token.clone())
            .await
            .expect("bind with an API token");
        // The server reads a changed base DN when it starts.
        let base = if self.expected.is_none() {
            "dc=localhost"
        } else {
            "o=migration"
        };
        let result = reader
            .search(
                base,
                LdapFilter::Equality("name".to_string(), TOTP_USER.to_string()),
            )
            .attrs([
                "name",
                "displayname",
                "gidnumber",
                "sshpublickey",
                "memberof",
            ])
            .send()
            .await
            .expect("search over LDAP");
        assert_eq!(result.entries.len(), 1);
        let attrs = &result.entries[0].attrs;
        let groups: BTreeSet<&str> = attrs["memberof"]
            .iter()
            .filter(|dn| dn.contains(PREFIX))
            .filter_map(|dn| dn.split(',').next())
            .collect();
        assert!(!groups.is_empty());

        let mut user = ldap().await;
        user.bind(TOTP_USER.to_string(), UNIX_PASSWORD.to_string())
            .await
            .expect("bind with the unix password");
        // An application password works for its own application only.
        let mut mail = ldap().await;
        mail.bind(
            format!("name={DEVELOPER},app={APPLICATION}"),
            self.application_password.clone(),
        )
        .await
        .expect("bind with an application password");
        let mut calendar = ldap().await;
        calendar
            .bind(
                format!("name={DEVELOPER},app={OTHER_APPLICATION}"),
                self.application_password.clone(),
            )
            .await
            .expect_err("password of another application accepted");
        json!({
            "name": attrs["name"],
            "displayname": attrs["displayname"],
            "gidnumber": attrs["gidnumber"],
            "sshpublickey": attrs["sshpublickey"],
            "memberof": groups,
            "whoami": user.whoami().await.expect("whoami"),
        })
    }

    /// Sign in to an OAuth2 client, and return the verified claims and the public keys.
    async fn oauth_claims(&self, oauth: &OAuthClient, user_token: &str, first: bool) -> Value {
        let server = client(&self.ca);
        let (asked, tokens) = code_flow(&self.http, &server, user_token, oauth)
            .await
            .expect("sign in to the client");
        // The server always asks for a public client that returns to localhost.
        assert_eq!(
            asked,
            first || oauth.id == SPA,
            "{}: the recorded consent is not used",
            oauth.id
        );
        let keys: JwkKeySet = self
            .http
            .get(server.make_url(&format!("/oauth2/openid/{}/public_key.jwk", oauth.id)))
            .send()
            .await
            .expect("read public keys")
            .json()
            .await
            .expect("decode public keys");
        let id_token = tokens.id_token.expect("ID token");
        let unverified = OidcUnverified::from_str(&id_token).expect("parse ID token");
        let verified = keys
            .keys
            .iter()
            .find_map(|key| {
                if let Ok(verifier) = JwsEs256Verifier::try_from(key) {
                    verifier.verify(&unverified).ok()
                } else {
                    let verifier = JwsRs256Verifier::try_from(key).ok()?;
                    verifier.verify(&unverified).ok()
                }
            })
            .expect("ID token is signed with a published key")
            .verify_exp(OffsetDateTime::now_utc().unix_timestamp())
            .expect("ID token is valid now");
        let mut userinfo: Value = self
            .http
            .get(server.make_url(&format!("/oauth2/openid/{}/userinfo", oauth.id)))
            .bearer_auth(&tokens.access_token)
            .send()
            .await
            .expect("read userinfo")
            .error_for_status()
            .expect("userinfo response")
            .json()
            .await
            .expect("decode userinfo");
        let mut claims = serde_json::to_value(verified).expect("encode claims");
        // Releases differ in the zero bytes that they put before the RSA exponent.
        let mut keys = serde_json::to_value(&keys).expect("encode public keys");
        let algorithm = if oauth.id == LEGACY { "RS256" } else { "ES256" };
        for key in keys["keys"].as_array_mut().expect("public keys") {
            assert_eq!(key["alg"], algorithm);
            if let Some(exponent) = key["e"].as_str() {
                let exponent = general_purpose::URL_SAFE_NO_PAD
                    .decode(exponent)
                    .expect("RSA exponent");
                key["e"] = json!(exponent
                    .into_iter()
                    .skip_while(|byte| *byte == 0)
                    .collect::<Vec<_>>());
            }
        }
        for claims in [&mut claims, &mut userinfo] {
            let claims = claims.as_object_mut().expect("claims");
            for volatile in [
                "iat",
                "exp",
                "nbf",
                "auth_time",
                "jti",
                "at_hash",
                "updated_at",
            ] {
                claims.remove(volatile);
            }
            // Claims that only this server sends.
            for new in ["acr", "amr"] {
                claims.remove(new);
            }
            if let Some(Value::Array(groups)) = claims.get_mut("groups") {
                groups.retain(|group| group.as_str().is_some_and(|g| g.starts_with(PREFIX)));
            }
        }
        json!({
            "scope": tokens.scope,
            "claims": claims,
            "userinfo": userinfo,
            "keys": keys,
        })
    }

    /// The sign-ins that `observe` does not do.
    async fn sign_in(&mut self) {
        let backup_code = self.backup_codes[self.spent].clone();
        client(&self.ca)
            .auth_password_backup_code(TOTP_USER, PASSWORD, &backup_code)
            .await
            .expect("sign in with a backup code");
        self.spent += 1;

        let expired = client(&self.ca);
        assert!(
            expired.auth_passkey_begin(EXPIRED_USER).await.is_err(),
            "an expired person can sign in"
        );

        let synced = client(&self.ca);
        let totp = to_totp(TotpSecret {
            accountname: SYNCED_USER.to_string(),
            issuer: "external".to_string(),
            secret: SYNC_TOTP_SECRET.to_vec(),
            algo: kubidm_proto::internal::TotpAlgo::Sha256,
            step: 60,
            digits: 8,
        });
        synced
            .auth_password_totp(SYNCED_USER, "password", code(&totp))
            .await
            .expect("sign in with the synced password and TOTP");
    }

    async fn service_accounts(&self) {
        client(&self.ca)
            .auth_simple_password(READER, &self.service_password)
            .await
            .expect("sign in with a service account password");
        // The server accepts a token for five minutes after its creation, revoked or not, so
        // this looks at the list.
        let tokens = self
            .idm_admin()
            .await
            .idm_service_account_list_api_token(READER)
            .await
            .expect("list API tokens");
        let labels: Vec<_> = tokens.iter().map(|token| token.label.as_str()).collect();
        assert_eq!(labels, ["current"], "a revoked API token is back");

        // The provisioner manages people through a group inside a built-in group, and one
        // group as its manager. The read-only token has the same rights, but can't write.
        let provisioner = with_token(&self.ca, &self.provisioner_token).await;
        provisioner
            .idm_person_account_set_attr(STRICT_USER, "displayname", &["Strict Person"])
            .await
            .expect("change a person with an API token");
        provisioner
            .idm_group_add_members("mig-managed", &[STRICT_USER])
            .await
            .expect("add a member as the manager of the group");
        provisioner
            .idm_group_remove_members("mig-managed", &[STRICT_USER])
            .await
            .expect("remove a member as the manager of the group");
        denied(
            provisioner
                .idm_group_add_members("mig-company", &[STRICT_USER])
                .await,
            "change a group of another manager",
        );
        let reader = with_token(&self.ca, &self.reader_token).await;
        reader.auth_valid().await.expect("read-only token valid");
        denied(
            reader
                .idm_person_account_set_attr(STRICT_USER, "displayname", &["Changed"])
                .await,
            "write with a read-only token",
        );
    }

    /// Take somebody out of the nested groups and out of the loop, and put them back.
    async fn membership_changes(&self) {
        let admin = self.idm_admin().await;
        let before = memberships_of(&admin, DEVELOPER).await;
        admin
            .idm_group_remove_members("mig-loop-b", &[DEVELOPER])
            .await
            .expect("leave the loop");
        assert_eq!(
            memberships_of(&admin, DEVELOPER).await,
            names(&["mig-backend", "mig-engineering", "mig-company"]),
            "memberships after leaving the loop"
        );
        admin
            .idm_group_remove_members("mig-engineering", &["mig-backend"])
            .await
            .expect("take a group out");
        assert_eq!(
            memberships_of(&admin, DEVELOPER).await,
            names(&["mig-backend"]),
            "memberships after the inner group moved out"
        );
        admin
            .idm_group_add_members("mig-engineering", &["mig-backend"])
            .await
            .expect("put a group back");
        admin
            .idm_group_add_members("mig-loop-b", &[DEVELOPER])
            .await
            .expect("join the loop");
        assert_eq!(memberships_of(&admin, DEVELOPER).await, before);
    }

    /// Only people administrators read legal names. The data has no custom access rules,
    /// because the source server refuses them: nobody may create a rule that has a receiver,
    /// or change a built-in one. A site delegates with groups and with entry managers.
    async fn private_attributes(&self) {
        for (token, expected) in [
            (&self.provisioner_token, Some("Legal Totp")),
            (&self.radius_token, None),
            (&self.reader_token, None),
        ] {
            let mut found = with_token(&self.ca, token)
                .await
                .search(person_filter(TOTP_USER))
                .await
                .expect("search")
                .pop()
                .expect("person is visible");
            let expected = expected.map(|name| vec![name.to_string()]);
            assert_eq!(found.attrs.remove("legalname"), expected);
        }
    }

    /// Settings of built-in entries that an administrator changed.
    async fn builtin_changes(&mut self) {
        // People may not change their own name: the default member is gone.
        let developer = client(&self.ca);
        passkey_login(&developer, DEVELOPER, &mut self.authenticator).await;
        passkey_reauth(&developer, &mut self.authenticator).await;
        denied(
            developer
                .idm_person_account_set_attr(DEVELOPER, "name", &["mig-renamed"])
                .await,
            "rename oneself",
        );
    }

    async fn sync_agreement(&self) {
        let sync = with_token(&self.ca, &self.sync_token).await;
        let active = ScimSyncState::Active {
            cookie: SYNC_COOKIE.to_vec(),
        };
        let admin = self.idm_admin().await;
        for name in ["Renamed Outside", SYNC_NAME] {
            assert_eq!(sync.scim_v1_sync_status().await.expect("status"), active);
            sync.scim_v1_sync_update(&sync_request(active.clone(), name))
                .await
                .expect("continue the synchronisation");
            let displayname = admin
                .idm_person_account_get_attr(SYNCED_USER, "displayname")
                .await
                .expect("read synced person");
            assert_eq!(displayname, Some(vec![name.to_string()]));
        }
        // The external directory owns the entry, except for the yielded attribute.
        denied(
            admin
                .idm_person_account_set_attr(SYNCED_USER, "displayname", &["Local"])
                .await,
            "change a synced attribute",
        );
        admin
            .idm_person_account_set_attr(SYNCED_USER, "legalname", &["Local Name"])
            .await
            .expect("change a yielded attribute");
    }

    /// Revive a deleted person, who gets the groups and the passkey back, and delete again.
    async fn recycle_bin(&mut self) {
        let admin = self.admin().await;
        let deleted = admin.recycle_bin_list().await.expect("list recycle bin");
        let deleted: BTreeSet<_> = ours(deleted.iter().filter_map(|e| e.attrs["name"].first()));
        assert_eq!(deleted, names(&[DELETED_USER, GONE_USER]));
        assert!(
            client(&self.ca)
                .auth_passkey_begin(DELETED_USER)
                .await
                .is_err(),
            "a deleted person can sign in"
        );
        let uuid = admin
            .recycle_bin_get(DELETED_USER)
            .await
            .expect("read recycle bin")
            .and_then(|mut entry| entry.attrs.remove("uuid"))
            .and_then(|mut uuid| uuid.pop())
            .expect("deleted person");
        admin
            .recycle_bin_revive(&uuid)
            .await
            .expect("revive person");
        let idm_admin = self.idm_admin().await;
        assert_eq!(
            memberships_of(&idm_admin, DELETED_USER).await,
            names(&["mig-engineering", "mig-company"])
        );
        passkey_login(&client(&self.ca), DELETED_USER, &mut self.authenticator).await;
        idm_admin
            .idm_person_account_delete(DELETED_USER)
            .await
            .expect("delete person again");
    }
}

async fn memberships_of(admin: &KubidmClient, id: &str) -> BTreeSet<String> {
    let groups = admin
        .idm_person_account_get_attr(id, "memberof")
        .await
        .expect("read memberships");
    ours(groups.iter().flatten())
}

/// What the account policies allow in a credential update.
async fn credential_policy(admin: &KubidmClient, ca: &str) -> Value {
    let user = client(ca);
    let (_, status) = begin_credential_update(admin, &user, STRICT_USER).await;
    // This person may only have passkeys.
    let strict = json!({ "primary": status.primary_state, "passkeys": status.passkeys_state });
    assert_eq!(strict["primary"], "PolicyDeny");

    let user = client(ca);
    let (session, _) = begin_credential_update(admin, &user, TOTP_USER).await;
    let mut feedback = BTreeMap::new();
    for (name, password) in [("short", "nine wet brown owls"), ("badlisted", BADLISTED)] {
        match user
            .idm_account_credential_update_set_password(&session, password)
            .await
        {
            Err(ClientError::Http(_, Some(OperationError::PasswordQuality(reasons)), _)) => {
                feedback.insert(name, reasons);
            }
            other => panic!("{name} password: expected a refusal, got {other:?}"),
        }
    }
    assert_eq!(feedback["short"], [PasswordFeedback::TooShort(24)]);
    assert_eq!(feedback["badlisted"], [PasswordFeedback::BadListed]);
    json!({ "strict": strict })
}

async fn create_people(admin: &KubidmClient, authenticator: &mut SoftPasskey, ca: &str) {
    for id in [
        TOTP_USER,
        DEVELOPER,
        STRICT_USER,
        EXPIRED_USER,
        DELETED_USER,
        GONE_USER,
    ] {
        admin
            .idm_person_account_create(id, &format!("Person {id}"))
            .await
            .expect("create person");
        admin
            .idm_person_account_update(id, None, None, None, Some(&[format!("{id}@example.com")]))
            .await
            .expect("set mail");
    }
    for id in [DEVELOPER, STRICT_USER, EXPIRED_USER, DELETED_USER] {
        register_passkey(admin, &client(ca), id, authenticator).await;
    }
    for (id, name) in [(TOTP_USER, "Legal Totp"), (DEVELOPER, "Legal Developer")] {
        admin
            .idm_person_account_set_attr(id, "legalname", &[name])
            .await
            .expect("set legal name");
    }
    for (id, gid) in [(TOTP_USER, 70_001), (EXPIRED_USER, 70_002)] {
        admin
            .idm_person_account_unix_extend(id, Some(gid), Some("/bin/zsh"))
            .await
            .expect("extend with unix attributes");
    }
    admin
        .idm_person_account_post_ssh_pubkey(TOTP_USER, "laptop", SSH_KEY)
        .await
        .expect("add SSH key");
    let yesterday = (OffsetDateTime::now_utc() - time::Duration::days(1))
        .replace_nanosecond(0)
        .expect("whole seconds")
        .format(&Rfc3339)
        .expect("format date");
    admin
        .idm_person_account_set_attr(EXPIRED_USER, "account_expire", &[&yesterday])
        .await
        .expect("expire person");
}

struct ServiceTokens {
    password: String,
    reader: String,
    provisioner: String,
    radius: String,
}

async fn create_service_accounts(admin: &KubidmClient) -> ServiceTokens {
    for id in [READER, PROVISIONER, RADIUS_SERVER] {
        admin
            .idm_service_account_create(id, &format!("Service {id}"), "idm_admins")
            .await
            .expect("create service account");
    }
    admin
        .idm_service_account_post_ssh_pubkey(READER, "backup", SSH_KEY)
        .await
        .expect("add SSH key to service account");
    let token = |id: &'static str, label: &'static str, write: bool| async move {
        admin
            .idm_service_account_generate_api_token(id, label, None, write, false)
            .await
            .expect("generate API token")
    };
    token(READER, "old", false).await;
    let old = admin
        .idm_service_account_list_api_token(READER)
        .await
        .expect("list API tokens")
        .pop()
        .expect("one API token");
    admin
        .idm_service_account_destroy_api_token(READER, old.token_id)
        .await
        .expect("revoke API token");
    ServiceTokens {
        password: admin
            .idm_service_account_generate_password(READER)
            .await
            .expect("generate password"),
        reader: token(READER, "current", false).await,
        provisioner: token(PROVISIONER, "current", true).await,
        radius: token(RADIUS_SERVER, "current", false).await,
    }
}

async fn create_groups(admin: &KubidmClient) {
    for (id, manager) in [
        ("mig-company", None),
        ("mig-engineering", None),
        ("mig-backend", None),
        ("mig-posix", None),
        ("mig-loop-a", None),
        ("mig-loop-b", None),
        ("mig-loop-c", None),
        ("mig-operators", None),
        ("mig-managed", Some("mig-operators")),
        ("mig-strict-policy", None),
    ] {
        admin
            .idm_group_create(id, manager)
            .await
            .expect("create group");
    }
    for (id, members) in [
        ("mig-company", &["mig-engineering", TOTP_USER][..]),
        (
            "mig-engineering",
            &["mig-backend", DELETED_USER, GONE_USER][..],
        ),
        ("mig-backend", &[DEVELOPER][..]),
        ("mig-posix", &[TOTP_USER][..]),
        ("mig-loop-a", &["mig-loop-b"][..]),
        ("mig-loop-b", &["mig-loop-c", DEVELOPER][..]),
        ("mig-loop-c", &["mig-loop-a"][..]),
        ("mig-operators", &[PROVISIONER][..]),
        ("mig-strict-policy", &[STRICT_USER][..]),
    ] {
        admin
            .idm_group_add_members(id, members)
            .await
            .expect("add members");
    }
    admin
        .idm_group_unix_extend("mig-posix", Some(70_010))
        .await
        .expect("extend group with unix attributes");
}

async fn create_policies(admin: &KubidmClient) {
    let id = "mig-strict-policy";
    admin
        .group_account_policy_enable(id)
        .await
        .expect("enable account policy");
    admin
        .group_account_policy_authsession_expiry_set(id, 1800)
        .await
        .expect("set session expiry");
    admin
        .group_account_policy_credential_type_minimum_set(id, "passkey")
        .await
        .expect("set credential type");
    admin
        .group_account_policy_limit_search_max_results(id, 2048)
        .await
        .expect("set result limit");
    admin
        .group_account_policy_limit_search_max_filter_test(id, 4096)
        .await
        .expect("set filter limit");
}

async fn create_oauth_clients(admin: &KubidmClient) -> Vec<OAuthClient> {
    let expect = "configure OAuth2 client";
    let web = "https://web.example.com/callback";
    let spa = "http://localhost:4200/callback";
    let legacy = "https://legacy.example.com/callback";
    admin
        .idm_oauth2_rs_basic_create(WEB, "Web", "https://web.example.com")
        .await
        .expect(expect);
    admin
        .idm_oauth2_rs_public_create(SPA, "Single Page", "https://spa.example.com")
        .await
        .expect(expect);
    admin
        .idm_oauth2_rs_basic_create(LEGACY, "Legacy", "https://legacy.example.com")
        .await
        .expect(expect);
    for (id, redirect) in [(WEB, web), (LEGACY, legacy)] {
        admin
            .idm_oauth2_client_add_origin(id, &Url::parse(redirect).expect("redirect"))
            .await
            .expect(expect);
    }
    admin
        .idm_oauth2_rs_enable_public_localhost_redirect(SPA)
        .await
        .expect(expect);
    admin
        .idm_oauth2_rs_prefer_short_username(SPA)
        .await
        .expect(expect);
    admin
        .idm_oauth2_rs_disable_pkce(LEGACY)
        .await
        .expect(expect);
    // Release 1.13 selects the algorithm. Older ones do not know it, and have a flag.
    let algorithm = Some(ScimAsymmetricAlg::RS256);
    if admin
        .oauth2_set_asymmetric_alg(LEGACY, algorithm)
        .await
        .is_err()
    {
        admin
            .idm_oauth2_rs_enable_legacy_crypto(LEGACY)
            .await
            .expect(expect);
    }

    let scopes = ["openid", "profile", "email", "groups"];
    for (id, group) in [
        (WEB, "mig-company"),
        (SPA, "mig-company"),
        (LEGACY, "mig-posix"),
    ] {
        admin
            .idm_oauth2_rs_update_scope_map(id, group, scopes.to_vec())
            .await
            .expect(expect);
    }
    admin
        .idm_oauth2_rs_update_sup_scope_map(WEB, "mig-engineering", vec!["deploy"])
        .await
        .expect(expect);
    for (id, join) in [
        (WEB, Oauth2ClaimMapJoin::Array),
        (SPA, Oauth2ClaimMapJoin::Csv),
        (LEGACY, Oauth2ClaimMapJoin::Ssv),
    ] {
        for (group, role) in [
            ("mig-company", "staff"),
            ("mig-backend", "developer"),
            ("mig-posix", "operator"),
            ("mig-strict-policy", "restricted"),
        ] {
            admin
                .idm_oauth2_rs_update_claim_map(id, "roles", group, &[role.to_string()])
                .await
                .expect(expect);
        }
        admin
            .idm_oauth2_rs_update_claim_map_join(id, "roles", join)
            .await
            .expect(expect);
    }

    let mut clients = Vec::new();
    for (id, redirect, pkce) in [(WEB, web, true), (SPA, spa, true), (LEGACY, legacy, false)] {
        let secret = if id == SPA {
            None
        } else {
            let secret = admin.idm_oauth2_rs_get_basic_secret(id).await;
            Some(secret.expect("read secret").expect("configured secret"))
        };
        clients.push(OAuthClient {
            id: id.to_string(),
            secret,
            redirect: redirect.to_string(),
            scope: scopes.join(" "),
            pkce,
        });
    }
    clients
}

async fn create_applications(
    admin: &KubidmClient,
    authenticator: &mut SoftPasskey,
    ca: &str,
) -> String {
    for name in [APPLICATION, OTHER_APPLICATION] {
        let application = ScimEntryApplicationPost {
            name: name.to_string(),
            displayname: name.to_string(),
            linked_group: ScimReference::from("mig-company"),
        };
        match admin.idm_application_create(&application).await {
            // Kanidm 1.11 creates it, and answers in another format.
            Ok(_) | Err(ClientError::JsonDecode(..)) => {}
            Err(error) => panic!("create application: {error:?}"),
        }
    }
    let developer = client(ca);
    passkey_login(&developer, DEVELOPER, authenticator).await;
    passkey_reauth(&developer, authenticator).await;
    let application = developer
        .scim_v1_entry_get(APPLICATION, None)
        .await
        .expect("read application");
    developer
        .idm_person_application_password_create(
            DEVELOPER,
            &ScimApplicationPasswordCreate {
                application_uuid: application.header.id,
                label: "phone".to_string(),
            },
        )
        .await
        .expect("create application password")
        .secret
}

async fn create_sync_agreement(admin: &KubidmClient, ca: &str) -> String {
    admin
        .idm_sync_account_create(SYNC_ACCOUNT, Some("The directory of the old office"))
        .await
        .expect("create sync account");
    admin
        .idm_sync_account_set_yield_attributes(SYNC_ACCOUNT, &vec!["legalname".to_string()])
        .await
        .expect("set yielded attributes");
    let token = admin
        .idm_sync_account_generate_token(SYNC_ACCOUNT, "sync")
        .await
        .expect("generate sync token");
    let sync = with_token(ca, &token).await;
    let state = sync.scim_v1_sync_status().await.expect("sync status");
    assert_eq!(state, ScimSyncState::Refresh);
    sync.scim_v1_sync_update(&sync_request(state, SYNC_NAME))
        .await
        .expect("first synchronisation");
    token
}

async fn change_builtins(idm_admin: &KubidmClient, admin: &KubidmClient) {
    idm_admin
        .group_account_policy_authsession_expiry_set("idm_all_persons", 7200)
        .await
        .expect("set session expiry of everybody");
    idm_admin
        .group_account_policy_password_minimum_length_set("idm_all_persons", 24)
        .await
        .expect("set password length of everybody");
    idm_admin
        .idm_group_purge_members("idm_people_self_name_write")
        .await
        .expect("remove the default member");
    for (group, member) in [
        ("idm_people_admins", "mig-operators"),
        ("idm_unix_authentication_read", READER),
        ("idm_radius_servers", RADIUS_SERVER),
    ] {
        idm_admin
            .idm_group_add_members(group, &[member])
            .await
            .expect("add a member to a built-in group");
    }
    admin
        .idm_domain_set_display_name("Migrated Site")
        .await
        .expect("set domain name");
    admin
        .idm_domain_set_ldap_basedn("o=migration")
        .await
        .expect("set LDAP base DN");
    admin
        .idm_set_ldap_allow_unix_password_bind(true)
        .await
        .expect("allow LDAP bind");
    idm_admin
        .system_password_badlist_append(vec![BADLISTED.to_string()])
        .await
        .expect("extend password list");
}
