#![deny(warnings)]
use kubidm_client::{ClientError, KubidmClient, Oauth2Federation, StatusCode};
use kubidm_proto::{
    constants::uri::{
        OAUTH2_AUTHORISE, OAUTH2_AUTHORISE_PERMIT, OAUTH2_TOKEN_ENDPOINT,
        OAUTH2_TOKEN_INTROSPECT_ENDPOINT,
    },
    internal::{
        Filter, Modify, ModifyList, OperationError, PluginError, SchemaError, COOKIE_OAUTH2_REQ,
    },
    oauth2::AuthorisationResponse,
    v1::Entry,
};
use kubidmd_core::config::ServerRole;
use kubidmd_testkit::{
    ADMIN_TEST_PASSWORD, ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD, IDM_ADMIN_TEST_USER,
    NOT_ADMIN_TEST_PASSWORD,
};
use std::collections::BTreeMap;
use url::Url;

/// The federation (upstream identity provider) management routes.
const FEDERATION_PATH: &str = "/v1/federation/oauth2";

fn get_federation_test_idp_name() -> String {
    "test_federation_idp".to_string()
}

fn get_federation_test_client_id() -> String {
    "test_federation_client_id".to_string()
}

fn get_federation_test_issuer() -> Url {
    Url::parse("https://idp.example.com").expect("Invalid issuer URL")
}

/// A valid federation entry: the required attributes plus the explicit authorisation,
/// token and introspection endpoints.
fn federation_entry(idp_name: &str, client_id: &str, client_secret: &str, issuer: &Url) -> Entry {
    let endpoint = |path: &str| issuer.join(path).expect("Invalid endpoint URL").to_string();
    Entry {
        attrs: BTreeMap::from([
            (
                "class".to_string(),
                vec!["oauth2_federation".to_string(), "object".to_string()],
            ),
            ("name".to_string(), vec![idp_name.to_string()]),
            ("oauth2_client_id".to_string(), vec![client_id.to_string()]),
            (
                "oauth2_client_secret".to_string(),
                vec![client_secret.to_string()],
            ),
            ("oauth2_issuer".to_string(), vec![issuer.to_string()]),
            (
                "oauth2_authorisation_endpoint".to_string(),
                vec![endpoint("/oauth2/authorise")],
            ),
            (
                "oauth2_token_endpoint".to_string(),
                vec![endpoint("/oauth2/token")],
            ),
            (
                "oauth2_token_introspect_endpoint".to_string(),
                vec![endpoint("/oauth2/token/introspect")],
            ),
        ]),
    }
}

/// [federation_entry] with the default test client and issuer.
fn default_federation_entry(idp_name: &str) -> Entry {
    federation_entry(
        idp_name,
        &get_federation_test_client_id(),
        "test_secret",
        &get_federation_test_issuer(),
    )
}

fn with_attr(mut entry: Entry, attr: &str, values: &[&str]) -> Entry {
    entry.attrs.insert(
        attr.to_string(),
        values.iter().map(|v| v.to_string()).collect(),
    );
    entry
}

fn without_attr(mut entry: Entry, attr: &str) -> Entry {
    entry.attrs.remove(attr);
    entry
}

async fn post_federation(rsclient: &KubidmClient, entry: Entry) -> Result<(), ClientError> {
    rsclient
        .perform_post_request::<_, ()>(FEDERATION_PATH, entry)
        .await
}

async fn create_federation_idp(
    rsclient: &KubidmClient,
    idp_name: &str,
    client_id: &str,
    client_secret: &str,
    issuer: &Url,
) -> Result<(), ClientError> {
    post_federation(
        rsclient,
        federation_entry(idp_name, client_id, client_secret, issuer),
    )
    .await
}

async fn get_federation_idp(rsclient: &KubidmClient, idp_name: &str) -> Result<Entry, ClientError> {
    rsclient
        .perform_get_request(&format!("{FEDERATION_PATH}/{idp_name}"))
        .await
}

async fn patch_federation_idp(
    rsclient: &KubidmClient,
    idp_name: &str,
    attrs: &[(&str, &[&str])],
) -> Result<(), ClientError> {
    let entry = Entry {
        attrs: attrs
            .iter()
            .map(|(attr, values)| {
                (
                    attr.to_string(),
                    values.iter().map(|v| v.to_string()).collect(),
                )
            })
            .collect(),
    };
    rsclient
        .perform_patch_request::<_, ()>(&format!("{FEDERATION_PATH}/{idp_name}"), entry)
        .await
}

/// DELETE a federation through the management route, returning the HTTP status.
async fn delete_federation_idp(rsclient: &KubidmClient, idp_name: &str) -> StatusCode {
    let token = rsclient.get_token().await.unwrap_or_default();
    api_client()
        .delete(rsclient.make_url(&format!("{FEDERATION_PATH}/{idp_name}")))
        .bearer_auth(token)
        .send()
        .await
        .expect("Failed to send delete request")
        .status()
}

/// A client for direct HTTP requests, never following redirects.
fn api_client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .expect("Failed to create client.")
}

async fn login_admin(rsclient: &KubidmClient) {
    let res = rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await;
    assert!(res.is_ok());
}

/// Assert that creating `entry` is rejected.
async fn assert_create_rejected(rsclient: &KubidmClient, entry: Entry, reason: &str) {
    let name = entry
        .attrs
        .get("name")
        .and_then(|n| n.first())
        .cloned()
        .unwrap_or_default();
    let result = post_federation(rsclient, entry).await;
    assert!(result.is_err(), "{reason} should fail");
    if !name.is_empty() {
        assert!(
            matches!(
                get_federation_idp(rsclient, &name).await,
                Err(ClientError::Http(StatusCode::NOT_FOUND, _, _))
            ),
            "{reason}: nothing must be stored"
        );
    }
}

#[kubidmd_testkit::test]
async fn test_oauth2_federation_create(rsclient: &KubidmClient) {
    login_admin(rsclient).await;

    let idp_name = get_federation_test_idp_name();
    let client_id = get_federation_test_client_id();
    let issuer = get_federation_test_issuer();

    let result =
        create_federation_idp(rsclient, &idp_name, &client_id, "test_secret", &issuer).await;

    assert!(result.is_ok(), "Federation IdP creation should succeed");
}

#[kubidmd_testkit::test]
async fn test_oauth2_federation_create_with_all_attributes(rsclient: &KubidmClient) {
    login_admin(rsclient).await;

    let idp_name = format!("{}_full", get_federation_test_idp_name());

    let entry = default_federation_entry(&idp_name);
    let entry = with_attr(entry, "oauth2_display_name", &["Full Federation IdP"]);
    let entry = with_attr(
        entry,
        "oauth2_jwks_uri",
        &["https://idp.example.com/oauth2/jwks"],
    );
    let entry = with_attr(
        entry,
        "oauth2_userinfo_endpoint",
        &["https://idp.example.com/oauth2/userinfo"],
    );
    let entry = with_attr(entry, "oauth2_email_domain", &["example.com", "test.com"]);
    let entry = with_attr(entry, "oauth2_link_policy", &["manual"]);
    let entry = with_attr(entry, "oauth2_idp_initiated_enabled", &["false"]);
    let entry = with_attr(entry, "oauth2_auto_discovery", &["false"]);
    let entry = with_attr(entry, "oauth2_federation_id", &["full_federation"]);
    let entry = with_attr(
        entry,
        "oauth2_request_scopes",
        &["openid", "email", "profile"],
    );

    let result = post_federation(rsclient, entry).await;
    assert!(
        result.is_ok(),
        "Federation IdP with all attributes should succeed: {result:?}"
    );

    let entry = get_federation_idp(rsclient, &idp_name)
        .await
        .expect("Failed to get federation");
    assert_eq!(
        entry.attrs.get("oauth2_token_introspect_endpoint"),
        Some(&vec![
            "https://idp.example.com/oauth2/token/introspect".to_string()
        ])
    );
}

#[kubidmd_testkit::test]
async fn test_oauth2_federation_get_list(rsclient: &KubidmClient) {
    login_admin(rsclient).await;

    let idp_name = get_federation_test_idp_name();
    let client_id = get_federation_test_client_id();
    let issuer = get_federation_test_issuer();

    let result =
        create_federation_idp(rsclient, &idp_name, &client_id, "test_secret", &issuer).await;
    assert!(result.is_ok());

    let entries: Vec<Entry> = rsclient
        .perform_get_request(FEDERATION_PATH)
        .await
        .expect("Failed to list federations");

    let found = entries.iter().any(|e| {
        e.attrs
            .get("name")
            .map(|names| names.contains(&idp_name))
            .unwrap_or(false)
    });
    assert!(found, "Created IdP should be in list");
}

#[kubidmd_testkit::test]
async fn test_oauth2_federation_get_by_name(rsclient: &KubidmClient) {
    login_admin(rsclient).await;

    let idp_name = get_federation_test_idp_name();
    let client_id = get_federation_test_client_id();
    let issuer = get_federation_test_issuer();

    let result =
        create_federation_idp(rsclient, &idp_name, &client_id, "test_secret", &issuer).await;
    assert!(result.is_ok());

    let entry = get_federation_idp(rsclient, &idp_name)
        .await
        .expect("Failed to get federation");
    let name = entry.attrs.get("name").and_then(|n| n.first());
    assert_eq!(name, Some(&idp_name), "IdP name should match");
}

/// Kubidm: create, read, update and delete over `/v1/federation/oauth2`.
#[kubidmd_testkit::test]
async fn test_oauth2_federation_crud(rsclient: &KubidmClient) {
    login_admin(rsclient).await;

    let idp_name = format!("{}_crud", get_federation_test_idp_name());

    // Create
    post_federation(rsclient, default_federation_entry(&idp_name))
        .await
        .expect("Failed to create federation");

    // Read
    let entry = get_federation_idp(rsclient, &idp_name)
        .await
        .expect("Failed to get federation");
    assert!(entry.attrs.contains_key("oauth2_client_id"));
    assert!(
        !entry.attrs.contains_key("oauth2_client_secret"),
        "the client secret is never released, not even to federation admins"
    );

    // Update: rotate the secret and set a display name.
    patch_federation_idp(
        rsclient,
        &idp_name,
        &[
            ("oauth2_client_secret", &["rotated_secret"]),
            ("oauth2_display_name", &["Patched IdP"]),
        ],
    )
    .await
    .expect("Failed to patch federation");

    let entry = get_federation_idp(rsclient, &idp_name)
        .await
        .expect("Failed to get federation");
    assert!(!entry.attrs.contains_key("oauth2_client_secret"));
    assert_eq!(
        entry.attrs.get("oauth2_display_name"),
        Some(&vec!["Patched IdP".to_string()])
    );

    // An update that makes the provider invalid is rejected, and nothing changes.
    let result =
        patch_federation_idp(rsclient, &idp_name, &[("oauth2_link_policy", &["auto"])]).await;
    assert!(result.is_err(), "An invalid patch should fail");
    let entry = get_federation_idp(rsclient, &idp_name)
        .await
        .expect("Failed to get federation");
    assert!(!entry.attrs.contains_key("oauth2_link_policy"));

    // Patching a federation that does not exist fails.
    let result = patch_federation_idp(
        rsclient,
        "nonexistent_idp",
        &[("oauth2_display_name", &["Nope"])],
    )
    .await;
    assert!(result.is_err(), "Patching a missing federation should fail");

    // Delete
    assert_eq!(
        delete_federation_idp(rsclient, &idp_name).await,
        StatusCode::OK
    );
    assert!(
        matches!(
            get_federation_idp(rsclient, &idp_name).await,
            Err(ClientError::Http(StatusCode::NOT_FOUND, _, _))
        ),
        "Deleted IdP should not be found"
    );
    assert_ne!(
        delete_federation_idp(rsclient, &idp_name).await,
        StatusCode::OK,
        "Deleting a missing federation should fail"
    );
}

/// Kubidm: the delete route only deletes federation entries.
#[kubidmd_testkit::test]
async fn test_oauth2_federation_delete_only_federations(rsclient: &KubidmClient) {
    login_admin(rsclient).await;

    rsclient
        .idm_oauth2_rs_basic_create(
            "not_a_federation",
            "Not A Federation",
            "https://demo.example.com",
        )
        .await
        .expect("Failed to create oauth2 resource server");

    assert_ne!(
        delete_federation_idp(rsclient, "not_a_federation").await,
        StatusCode::OK
    );
    assert!(rsclient
        .idm_oauth2_rs_get("not_a_federation")
        .await
        .expect("Failed to get oauth2 resource server")
        .is_some());
}

/// Kubidm: an OAuth2 resource server named "federation" is still reachable at
/// `/v1/oauth2/federation` (the federation routes do not shadow it).
#[kubidmd_testkit::test]
async fn test_oauth2_rs_named_federation(rsclient: &KubidmClient) {
    login_admin(rsclient).await;

    // A federation exists too, so a shadowing route would have something to return.
    post_federation(rsclient, default_federation_entry("some_federation"))
        .await
        .expect("Failed to create federation");

    rsclient
        .idm_oauth2_rs_basic_create("federation", "Federation RS", "https://demo.example.com")
        .await
        .expect("Failed to create oauth2 resource server named federation");

    // GET
    let entry: Entry = rsclient
        .perform_get_request("/v1/oauth2/federation")
        .await
        .expect("Failed to get the oauth2 resource server named federation");
    assert_eq!(
        entry.attrs.get("name").and_then(|n| n.first()),
        Some(&"federation".to_string())
    );
    assert!(entry
        .attrs
        .get("class")
        .is_some_and(|c| c.contains(&"oauth2_resource_server".to_string())));

    // PATCH
    rsclient
        .idm_oauth2_rs_update(
            "federation",
            None,
            Some("Renamed Federation RS"),
            None,
            false,
        )
        .await
        .expect("Failed to patch the oauth2 resource server named federation");
    let entry = rsclient
        .idm_oauth2_rs_get("federation")
        .await
        .expect("Failed to get the oauth2 resource server named federation")
        .expect("oauth2 resource server named federation missing");
    assert_eq!(
        entry.attrs.get("displayname"),
        Some(&vec!["Renamed Federation RS".to_string()])
    );

    // DELETE
    rsclient
        .idm_oauth2_rs_delete("federation")
        .await
        .expect("Failed to delete the oauth2 resource server named federation");
    let result: Result<Entry, ClientError> =
        rsclient.perform_get_request("/v1/oauth2/federation").await;
    assert!(
        result.is_err(),
        "The deleted oauth2 resource server must be gone"
    );

    // The federation is untouched.
    get_federation_idp(rsclient, "some_federation")
        .await
        .expect("The federation must not be affected");
}

#[kubidmd_testkit::test]
async fn test_oauth2_federation_missing_required_fields(rsclient: &KubidmClient) {
    login_admin(rsclient).await;

    for (attr, reason) in [
        ("oauth2_client_id", "Missing client_id"),
        ("oauth2_client_secret", "Missing client_secret"),
        ("oauth2_issuer", "Missing issuer"),
        // Kubidm: the endpoints are never derived from the issuer.
        (
            "oauth2_authorisation_endpoint",
            "Missing authorisation endpoint",
        ),
        ("oauth2_token_endpoint", "Missing token endpoint"),
        // Kubidm: without introspection (or a jwks uri) every login would be denied.
        (
            "oauth2_token_introspect_endpoint",
            "Missing introspection endpoint",
        ),
    ] {
        let entry = without_attr(default_federation_entry(&format!("missing_{attr}")), attr);
        assert_create_rejected(rsclient, entry, reason).await;
    }

    // Kubidm: a jwks uri (with the required issuer) verifies the id_token instead.
    let entry = without_attr(
        default_federation_entry("id_token_only"),
        "oauth2_token_introspect_endpoint",
    );
    let entry = with_attr(
        entry,
        "oauth2_jwks_uri",
        &["https://idp.example.com/oauth2/jwks"],
    );
    post_federation(rsclient, entry)
        .await
        .expect("A jwks uri without introspection should be valid");

    let entry = default_federation_entry("issuer_only");
    let entry = without_attr(entry, "oauth2_authorisation_endpoint");
    let entry = without_attr(entry, "oauth2_token_endpoint");
    assert_create_rejected(rsclient, entry, "Only an issuer").await;
}

#[kubidmd_testkit::test]
async fn test_oauth2_federation_empty_client_id(rsclient: &KubidmClient) {
    login_admin(rsclient).await;

    let entry = with_attr(
        default_federation_entry("empty_client_id"),
        "oauth2_client_id",
        &[""],
    );
    assert_create_rejected(rsclient, entry, "Empty client_id").await;
}

#[kubidmd_testkit::test]
async fn test_oauth2_federation_empty_client_secret(rsclient: &KubidmClient) {
    login_admin(rsclient).await;

    let entry = with_attr(
        default_federation_entry("empty_secret"),
        "oauth2_client_secret",
        &[""],
    );
    assert_create_rejected(rsclient, entry, "Empty client_secret").await;
}

#[kubidmd_testkit::test]
async fn test_oauth2_federation_invalid_issuer_url(rsclient: &KubidmClient) {
    login_admin(rsclient).await;

    let entry = with_attr(
        default_federation_entry("invalid_issuer"),
        "oauth2_issuer",
        &["not-a-valid-url"],
    );
    assert_create_rejected(rsclient, entry, "Invalid issuer URL").await;
}

/// Kubidm: the authorisation, token, introspection and jwks endpoints must use https,
/// except on loopback, and must not carry credentials.
#[kubidmd_testkit::test]
async fn test_oauth2_federation_backchannel_requires_https(rsclient: &KubidmClient) {
    login_admin(rsclient).await;

    for attr in [
        "oauth2_authorisation_endpoint",
        "oauth2_token_endpoint",
        "oauth2_token_introspect_endpoint",
        "oauth2_jwks_uri",
    ] {
        let entry = with_attr(
            default_federation_entry(&format!("http_{attr}")),
            attr,
            &["http://idp.example.com/endpoint"],
        );
        assert_create_rejected(rsclient, entry, &format!("Non loopback http {attr}")).await;

        let entry = with_attr(
            default_federation_entry(&format!("userinfo_{attr}")),
            attr,
            &["https://user:password@idp.example.com/endpoint"],
        );
        assert_create_rejected(rsclient, entry, &format!("Credentials in {attr}")).await;
    }

    let entry = default_federation_entry("loopback_http");
    let entry = with_attr(
        entry,
        "oauth2_authorisation_endpoint",
        &["http://[::1]:8443/oauth2/authorise"],
    );
    let entry = with_attr(
        entry,
        "oauth2_token_endpoint",
        &["http://localhost:8443/oauth2/token"],
    );
    let entry = with_attr(
        entry,
        "oauth2_token_introspect_endpoint",
        &["http://127.0.0.1:8443/oauth2/token/introspect"],
    );
    let entry = with_attr(entry, "oauth2_jwks_uri", &["http://127.0.0.1:8443/jwks"]);
    post_federation(rsclient, entry)
        .await
        .expect("Loopback http endpoints should be valid");
}

/// Kubidm: only the `manual` link policy is implemented.
#[kubidmd_testkit::test]
async fn test_oauth2_federation_link_policy_values(rsclient: &KubidmClient) {
    login_admin(rsclient).await;

    let idp_name = format!("{}_manual", get_federation_test_idp_name());
    let entry = with_attr(
        default_federation_entry(&idp_name),
        "oauth2_link_policy",
        &["manual"],
    );
    post_federation(rsclient, entry)
        .await
        .expect("Link policy 'manual' should be valid");

    for policy in ["auto", "admin_approval"] {
        let entry = with_attr(
            default_federation_entry(&format!("{}_{}", get_federation_test_idp_name(), policy)),
            "oauth2_link_policy",
            &[policy],
        );
        assert_create_rejected(
            rsclient,
            entry,
            &format!("Unimplemented link policy '{policy}'"),
        )
        .await;
    }
}

#[kubidmd_testkit::test]
async fn test_oauth2_federation_invalid_link_policy(rsclient: &KubidmClient) {
    login_admin(rsclient).await;

    let entry = with_attr(
        default_federation_entry("invalid_policy_idp"),
        "oauth2_link_policy",
        &["invalid_policy_value"],
    );
    assert_create_rejected(rsclient, entry, "Invalid link policy").await;
}

#[kubidmd_testkit::test]
async fn test_oauth2_federation_multiple_email_domains(rsclient: &KubidmClient) {
    login_admin(rsclient).await;

    let idp_name = format!("{}_multidomain", get_federation_test_idp_name());
    let entry = with_attr(
        default_federation_entry(&idp_name),
        "oauth2_email_domain",
        &["example.com", "test.org", "company.net"],
    );

    let result = post_federation(rsclient, entry).await;
    assert!(result.is_ok(), "Multiple email domains should be valid");
}

#[kubidmd_testkit::test]
async fn test_oauth2_federation_multiple_request_scopes(rsclient: &KubidmClient) {
    login_admin(rsclient).await;

    let idp_name = format!("{}_scopes", get_federation_test_idp_name());
    let entry = with_attr(
        default_federation_entry(&idp_name),
        "oauth2_request_scopes",
        &["openid", "email", "profile", "groups"],
    );

    let result = post_federation(rsclient, entry).await;
    assert!(result.is_ok(), "Multiple request scopes should be valid");
}

#[kubidmd_testkit::test]
async fn test_oauth2_federation_duplicate_name(rsclient: &KubidmClient) {
    login_admin(rsclient).await;

    let idp_name = format!("{}_duplicate", get_federation_test_idp_name());
    let client_id = get_federation_test_client_id();
    let issuer = get_federation_test_issuer();

    let result =
        create_federation_idp(rsclient, &idp_name, &client_id, "test_secret", &issuer).await;
    assert!(result.is_ok());

    let result = create_federation_idp(
        rsclient,
        &idp_name,
        &format!("{client_id}_2"),
        "test_secret_2",
        &Url::parse("https://idp2.example.com").expect("Invalid URL"),
    )
    .await;

    assert!(result.is_err(), "Duplicate name should fail");
}

/// Kubidm: IdP initiated login is not implemented, enabling it is rejected.
#[kubidmd_testkit::test]
async fn test_oauth2_federation_idp_initiated_enabled(rsclient: &KubidmClient) {
    login_admin(rsclient).await;

    let entry = with_attr(
        default_federation_entry("idp_init_false"),
        "oauth2_idp_initiated_enabled",
        &["false"],
    );
    post_federation(rsclient, entry)
        .await
        .expect("IdP initiated disabled should be valid");

    let entry = with_attr(
        default_federation_entry("idp_init_true"),
        "oauth2_idp_initiated_enabled",
        &["true"],
    );
    assert_create_rejected(rsclient, entry, "IdP initiated enabled").await;
}

/// Kubidm: OIDC auto discovery is not implemented, enabling it is rejected.
#[kubidmd_testkit::test]
async fn test_oauth2_federation_auto_discovery(rsclient: &KubidmClient) {
    login_admin(rsclient).await;

    let entry = with_attr(
        default_federation_entry("auto_disc_false"),
        "oauth2_auto_discovery",
        &["false"],
    );
    post_federation(rsclient, entry)
        .await
        .expect("Auto discovery disabled should be valid");

    let entry = with_attr(
        default_federation_entry("auto_disc_true"),
        "oauth2_auto_discovery",
        &["true"],
    );
    assert_create_rejected(rsclient, entry, "Auto discovery enabled").await;
}

#[kubidmd_testkit::test]
async fn test_oauth2_federation_unauthorized_access(rsclient: &KubidmClient) {
    login_admin(rsclient).await;

    post_federation(rsclient, default_federation_entry("existing_idp"))
        .await
        .expect("Failed to create federation");

    rsclient
        .idm_person_account_create("test_federation_user", "test_federation_user")
        .await
        .expect("Failed to create account");

    rsclient
        .idm_person_account_primary_credential_set_password(
            "test_federation_user",
            NOT_ADMIN_TEST_PASSWORD,
        )
        .await
        .expect("Failed to set password");

    let res = rsclient
        .auth_simple_password("test_federation_user", NOT_ADMIN_TEST_PASSWORD)
        .await;
    assert!(res.is_ok());

    let result = post_federation(rsclient, default_federation_entry("unauthorized_idp")).await;
    assert!(
        matches!(result, Err(ClientError::Http(StatusCode::FORBIDDEN, _, _))),
        "Non-admin user should not be able to create federation IdP"
    );

    let result = patch_federation_idp(
        rsclient,
        "existing_idp",
        &[
            ("oauth2_client_secret", &["stolen"]),
            (
                "oauth2_token_endpoint",
                &["https://other.example.com/oauth2/token"],
            ),
        ],
    )
    .await;
    assert!(
        result.is_err(),
        "Non-admin user should not be able to modify a federation IdP"
    );

    assert_ne!(
        delete_federation_idp(rsclient, "existing_idp").await,
        StatusCode::OK,
        "Non-admin user should not be able to delete a federation IdP"
    );

    login_admin(rsclient).await;

    let entry = get_federation_idp(rsclient, "existing_idp")
        .await
        .expect("The federation must still exist");
    // The secret can't be read back, but both were in the same, refused, change.
    assert_eq!(
        entry.attrs.get("oauth2_token_endpoint"),
        Some(&vec!["https://idp.example.com/oauth2/token".to_string()])
    );
}

#[kubidmd_testkit::test]
async fn test_oauth2_federation_federation_id_unique(rsclient: &KubidmClient) {
    login_admin(rsclient).await;

    let federation_id = "unique_federation_id_12345";

    let entry1 = with_attr(
        default_federation_entry(&format!("{}_fed1", get_federation_test_idp_name())),
        "oauth2_federation_id",
        &[federation_id],
    );
    let result = post_federation(rsclient, entry1).await;
    assert!(
        result.is_ok(),
        "First federation IdP with federation_id should succeed"
    );

    let entry2 = federation_entry(
        &format!("{}_fed2", get_federation_test_idp_name()),
        &format!("{}_2", get_federation_test_client_id()),
        "test_secret_2",
        &Url::parse("https://idp2.example.com").expect("Invalid URL"),
    );
    let entry2 = with_attr(entry2, "oauth2_federation_id", &[federation_id]);
    let result = post_federation(rsclient, entry2).await;
    assert!(result.is_err(), "Duplicate federation_id should fail");
}

/// Kubidm: explicit endpoints are stored as given, including an issuer path.
#[kubidmd_testkit::test]
async fn test_oauth2_federation_custom_endpoints(rsclient: &KubidmClient) {
    login_admin(rsclient).await;

    let idp_name = format!("{}_custom_ep", get_federation_test_idp_name());

    let entry = default_federation_entry(&idp_name);
    let entry = with_attr(
        entry,
        "oauth2_issuer",
        &["https://custom.idp.example.com/realms/main"],
    );
    let entry = with_attr(
        entry,
        "oauth2_authorisation_endpoint",
        &["https://custom.idp.example.com/realms/main/protocol/openid-connect/auth"],
    );
    let entry = with_attr(
        entry,
        "oauth2_token_endpoint",
        &["https://custom.idp.example.com/realms/main/protocol/openid-connect/token"],
    );
    let entry = with_attr(
        entry,
        "oauth2_token_introspect_endpoint",
        &["https://custom.idp.example.com/realms/main/protocol/openid-connect/token/introspect"],
    );
    let entry = with_attr(
        entry,
        "oauth2_jwks_uri",
        &["https://custom.idp.example.com/realms/main/protocol/openid-connect/certs"],
    );

    let result = post_federation(rsclient, entry).await;
    assert!(result.is_ok(), "Custom endpoints should be valid");

    let entry = get_federation_idp(rsclient, &idp_name)
        .await
        .expect("Failed to get federation");
    assert_eq!(
        entry.attrs.get("oauth2_token_endpoint"),
        Some(&vec![
            "https://custom.idp.example.com/realms/main/protocol/openid-connect/token".to_string()
        ])
    );
}

#[kubidmd_testkit::test]
async fn test_oauth2_federation_concurrent_idps(rsclient: &KubidmClient) {
    login_admin(rsclient).await;

    let idp_count = 5;

    for i in 0..idp_count {
        let idp_name = format!("{}_concurrent_{}", get_federation_test_idp_name(), i);

        let result = create_federation_idp(
            rsclient,
            &idp_name,
            &format!("{}_{}", get_federation_test_client_id(), i),
            &format!("secret_{i}"),
            &Url::parse(&format!("https://idp{i}.example.com")).expect("Invalid URL"),
        )
        .await;

        assert!(
            result.is_ok(),
            "Concurrent IdP {i} should be created successfully"
        );
    }

    let entries: Vec<Entry> = rsclient
        .perform_get_request(FEDERATION_PATH)
        .await
        .expect("Failed to list federations");
    assert!(
        entries.len() >= idp_count,
        "Should have at least {idp_count} IdPs"
    );
}

#[kubidmd_testkit::test]
async fn test_oauth2_federation_get_nonexistent(rsclient: &KubidmClient) {
    login_admin(rsclient).await;

    let result = get_federation_idp(rsclient, "nonexistent_idp").await;

    assert!(
        matches!(result, Err(ClientError::Http(StatusCode::NOT_FOUND, _, _))),
        "Nonexistent IdP should return NOT_FOUND"
    );
}

#[kubidmd_testkit::test]
async fn test_oauth2_federation_with_display_name(rsclient: &KubidmClient) {
    login_admin(rsclient).await;

    let idp_name = format!("{}_display", get_federation_test_idp_name());
    let entry = with_attr(
        default_federation_entry(&idp_name),
        "oauth2_display_name",
        &["My Custom IdP Display Name"],
    );

    let result = post_federation(rsclient, entry).await;
    assert!(result.is_ok(), "Display name should be valid");
}

#[kubidmd_testkit::test]
async fn test_oauth2_federation_with_description(rsclient: &KubidmClient) {
    login_admin(rsclient).await;

    let idp_name = format!("{}_desc", get_federation_test_idp_name());
    let entry = with_attr(
        default_federation_entry(&idp_name),
        "description",
        &["This is a test federation IdP description"],
    );

    let result = post_federation(rsclient, entry).await;
    assert!(result.is_ok(), "Description should be valid");
}

#[kubidmd_testkit::test]
async fn test_oauth2_federation_invalid_auth_method(rsclient: &KubidmClient) {
    let _ = rsclient.logout().await;

    let result = post_federation(rsclient, default_federation_entry("unauthorized")).await;

    assert!(result.is_err(), "Unauthenticated request should fail");
}

// =========================================
// Kubidm: a full federation login, with this kubidm instance acting as the upstream
// identity provider for itself.

const SELF_IDP_RS_NAME: &str = "self_idp_rs";
const SELF_IDP_FEDERATION_NAME: &str = "self_federation";
const SELF_IDP_USER: &str = "self_idp_user";

/// How the self federation verifies a login.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SelfIdpVerifier {
    /// RFC 7662 introspection of the access token.
    Introspection,
    /// The OIDC id_token, with the IdP's JWKS (`oauth2_jwks_uri`) and no introspection.
    IdToken,
    /// Both: the id_token, then introspection.
    IdTokenAndIntrospection,
}

/// The IdP side of the self federation: an OAuth2 resource server for the federation and an
/// IdP side user. Returns the client secret and the user's uuid, and leaves the client logged
/// in as admin.
async fn setup_self_idp(rsclient: &KubidmClient) -> (String, String) {
    login_admin(rsclient).await;

    let landing_url = rsclient.make_url("/ui/login/oauth2_landing");

    rsclient
        .idm_oauth2_rs_basic_create(
            SELF_IDP_RS_NAME,
            "Self IdP",
            rsclient.make_url("/").as_str(),
        )
        .await
        .expect("Failed to create oauth2 resource server");
    rsclient
        .idm_oauth2_client_add_origin(SELF_IDP_RS_NAME, &landing_url)
        .await
        .expect("Failed to add the landing redirect url");
    rsclient
        .idm_oauth2_rs_update_scope_map(SELF_IDP_RS_NAME, "idm_all_accounts", vec!["openid"])
        .await
        .expect("Failed to update the scope map");
    let client_secret = rsclient
        .idm_oauth2_rs_get_basic_secret(SELF_IDP_RS_NAME)
        .await
        .ok()
        .flatten()
        .expect("Failed to retrieve the basic secret");

    rsclient
        .idm_person_account_create(SELF_IDP_USER, "Self IdP User")
        .await
        .expect("Failed to create the IdP user");
    rsclient
        .idm_person_account_primary_credential_set_password(SELF_IDP_USER, NOT_ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to set the IdP user password");
    let idp_user_uuid = rsclient
        .idm_person_account_get(SELF_IDP_USER)
        .await
        .expect("Failed to get the IdP user")
        .and_then(|e| e.attrs.get("uuid").and_then(|u| u.first()).cloned())
        .expect("IdP user has no uuid");

    (client_secret, idp_user_uuid)
}

/// Configure this instance as its own upstream IdP: [setup_self_idp], and a federation that
/// points at this instance over (loopback) http. Returns the IdP side user's uuid, which
/// introspection and the id_token report as the subject.
async fn setup_self_federation(rsclient: &KubidmClient, verifier: SelfIdpVerifier) -> String {
    let (client_secret, idp_user_uuid) = setup_self_idp(rsclient).await;

    let entry = federation_entry(
        SELF_IDP_FEDERATION_NAME,
        SELF_IDP_RS_NAME,
        &client_secret,
        &rsclient.make_url(&format!("/oauth2/openid/{SELF_IDP_RS_NAME}")),
    );
    let entry = with_attr(
        entry,
        "oauth2_authorisation_endpoint",
        &[rsclient.make_url("/ui/oauth2").as_str()],
    );
    let entry = with_attr(
        entry,
        "oauth2_token_endpoint",
        &[rsclient.make_url(OAUTH2_TOKEN_ENDPOINT).as_str()],
    );
    let entry = with_attr(
        entry,
        "oauth2_token_introspect_endpoint",
        &[rsclient.make_url(OAUTH2_TOKEN_INTROSPECT_ENDPOINT).as_str()],
    );
    let jwks_uri = rsclient.make_url(&format!("/oauth2/openid/{SELF_IDP_RS_NAME}/public_key.jwk"));
    let entry = match verifier {
        SelfIdpVerifier::Introspection => with_attr(entry, "oauth2_request_scopes", &["openid"]),
        // No configured scopes: `openid` is requested anyway for the id_token.
        SelfIdpVerifier::IdToken => with_attr(
            without_attr(entry, "oauth2_token_introspect_endpoint"),
            "oauth2_jwks_uri",
            &[jwks_uri.as_str()],
        ),
        SelfIdpVerifier::IdTokenAndIntrospection => {
            with_attr(entry, "oauth2_jwks_uri", &[jwks_uri.as_str()])
        }
    };
    post_federation(rsclient, entry)
        .await
        .expect("Failed to create the self federation");

    idp_user_uuid
}

/// The uuid of the self federation, read as admin.
async fn self_federation_uuid(rsclient: &KubidmClient) -> String {
    get_federation_idp(rsclient, SELF_IDP_FEDERATION_NAME)
        .await
        .expect("Failed to get the self federation")
        .attrs
        .get("uuid")
        .and_then(|u| u.first())
        .cloned()
        .expect("federation has no uuid")
}

/// Create a local account, linked by an admin to the IdP side user with `user_sub`.
async fn create_linked_account(rsclient: &KubidmClient, name: &str, user_sub: &str) {
    login_admin(rsclient).await;
    let federation_uuid = self_federation_uuid(rsclient).await;

    rsclient
        .idm_person_account_create(name, name)
        .await
        .expect("Failed to create the local account");

    // Enrolling an account to an OAuth2 provider is an oauth2 account admin right.
    let res = rsclient
        .auth_simple_password(IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD)
        .await;
    assert!(res.is_ok());

    let modlist = ModifyList::new_list(vec![
        Modify::Present("class".to_string(), "oauth2_account".to_string()),
        Modify::Present("oauth2_account_provider".to_string(), federation_uuid),
        Modify::Present(
            "oauth2_account_unique_user_id".to_string(),
            SELF_IDP_USER.to_string(),
        ),
        Modify::Present(
            "oauth2_account_unique_user_sub".to_string(),
            user_sub.to_string(),
        ),
        Modify::Present(
            "oauth2_account_credential_uuid".to_string(),
            uuid::Uuid::new_v4().to_string(),
        ),
    ]);
    rsclient
        .modify(Filter::Eq("name".to_string(), name.to_string()), modlist)
        .await
        .expect("Failed to link the local account to the federation");
}

fn location(response: &reqwest::Response) -> String {
    response
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|hv| hv.to_str().ok())
        .map(str::to_string)
        .expect("response has no location")
}

/// Run a federation login for `local_user` in a browser like client, with the IdP side
/// login and consent done by `SELF_IDP_USER` through the API. Returns the browser client
/// and the response of the landing page, where the server exchanges the code and
/// verifies the login.
async fn self_federation_login(
    rsclient: &KubidmClient,
    local_user: &str,
    verifier: SelfIdpVerifier,
) -> (reqwest::Client, reqwest::Response) {
    let (browser, landing_url) = self_federation_authorise(rsclient, local_user, verifier).await;
    let response = browse(&browser, landing_url).await;
    (browser, response)
}

/// A client that keeps cookies as a browser does, and never follows redirects.
fn new_browser() -> reqwest::Client {
    reqwest::Client::builder()
        .cookie_store(true)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .expect("Failed to create client.")
}

async fn browse(browser: &reqwest::Client, url: Url) -> reqwest::Response {
    browser
        .get(url)
        .send()
        .await
        .expect("Failed to open the page")
}

/// The first half of [self_federation_login]: begin the login and authorise it at the
/// IdP. Returns the browser client and the landing url the IdP redirects it to, which
/// the browser has not followed yet. `rsclient` is left authenticated as `SELF_IDP_USER`.
async fn self_federation_authorise(
    rsclient: &KubidmClient,
    local_user: &str,
    verifier: SelfIdpVerifier,
) -> (reqwest::Client, Url) {
    let browser = new_browser();

    // The only credential of the local account is the federation, so it is selected
    // and the browser is sent to the upstream authorisation endpoint.
    let response = browser
        .post(rsclient.make_url("/ui/login/begin"))
        .form(&[("username", local_user)])
        .send()
        .await
        .expect("Failed to begin the login");
    assert!(
        response.status().is_redirection(),
        "expected a redirect to the IdP, got {}",
        response.status()
    );
    let authorise_url = Url::parse(&location(&response)).expect("Invalid authorise url");
    let landing_url = self_idp_authorise(rsclient, &authorise_url, verifier).await;
    (browser, landing_url)
}

/// What the IdP does when the browser opens `authorise_url`: `SELF_IDP_USER` signs in and
/// consents. Returns the landing url it redirects to. `rsclient` is left authenticated as
/// `SELF_IDP_USER`.
async fn self_idp_authorise(
    rsclient: &KubidmClient,
    authorise_url: &Url,
    verifier: SelfIdpVerifier,
) -> Url {
    assert_eq!(authorise_url.path(), "/ui/oauth2");
    let authorise_query: Vec<(String, String)> = authorise_url
        .query_pairs()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    assert!(authorise_query
        .iter()
        .any(|(k, v)| k == "code_challenge_method" && v == "S256"));
    // Kubidm: the id_token verifier requests `openid` and binds the token with a nonce.
    let nonce = authorise_query.iter().find(|(k, _)| k == "nonce");
    let scope = authorise_query.iter().find(|(k, _)| k == "scope");
    assert!(scope.is_some_and(|(_, v)| v.split(' ').any(|s| s == "openid")));
    if verifier == SelfIdpVerifier::Introspection {
        assert!(nonce.is_none());
    } else {
        assert!(nonce.is_some_and(|(_, v)| v.len() >= 32), "{nonce:?}");
    }

    // The IdP side user authorises the request and consents.
    let res = rsclient
        .auth_simple_password(SELF_IDP_USER, NOT_ADMIN_TEST_PASSWORD)
        .await;
    assert!(res.is_ok());
    let idp_token = rsclient.get_token().await.expect("No IdP user token");

    let api = api_client();
    let response = api
        .get(rsclient.make_url(OAUTH2_AUTHORISE))
        .bearer_auth(&idp_token)
        .query(&authorise_query)
        .send()
        .await
        .expect("Failed to send the authorisation request");

    let response = if response.status() == StatusCode::OK {
        let consent: AuthorisationResponse = response
            .json()
            .await
            .expect("Invalid authorisation response");
        let AuthorisationResponse::ConsentRequested { consent_token, .. } = consent else {
            panic!("expected a consent request");
        };
        api.get(rsclient.make_url(OAUTH2_AUTHORISE_PERMIT))
            .bearer_auth(&idp_token)
            .query(&[("token", consent_token.as_str())])
            .send()
            .await
            .expect("Failed to send the consent")
    } else {
        response
    };
    assert_eq!(response.status(), StatusCode::FOUND);

    // The IdP redirects the browser back to the landing page with the code and state.
    let landing_url = Url::parse(&location(&response)).expect("Invalid landing url");
    assert_eq!(landing_url.path(), "/ui/login/oauth2_landing");

    landing_url
}

/// The landing `response` is the login denied page, which says `reason`, and the browser has
/// no session.
async fn assert_login_denied(
    rsclient: &KubidmClient,
    browser: &reqwest::Client,
    response: reqwest::Response,
    reason: &str,
) {
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "expected the login denied page"
    );
    let body = response
        .text()
        .await
        .expect("Failed to read the landing page");
    assert!(
        body.contains(reason),
        "expected the denied reason {reason:?}, got: {body}"
    );
    let response = browser
        .get(rsclient.make_url("/ui/apps"))
        .send()
        .await
        .expect("Failed to get apps");
    assert!(
        response.status().is_redirection(),
        "a denied login must not create a session"
    );
}

/// Kubidm: a full federation login against this instance as the upstream IdP. The token
/// exchange and introspection run through the shared outbound client, and the account
/// is only logged in when the introspected subject matches the admin linked one.
#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_oauth2_federation_login_self_idp(rsclient: &KubidmClient) {
    assert_self_federation_logins(rsclient, SelfIdpVerifier::Introspection).await;
}

/// Kubidm: as [test_oauth2_federation_login_self_idp], with the id_token verified against
/// the IdP's JWKS (fetched through the shared outbound client) instead of introspection.
#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_oauth2_federation_login_self_idp_id_token(rsclient: &KubidmClient) {
    assert_self_federation_logins(rsclient, SelfIdpVerifier::IdToken).await;
}

/// Kubidm: with both a jwks uri and an introspection endpoint, both verifiers run.
#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_oauth2_federation_login_self_idp_id_token_and_introspection(rsclient: &KubidmClient) {
    assert_self_federation_logins(rsclient, SelfIdpVerifier::IdTokenAndIntrospection).await;
}

/// A correctly linked account logs in, one linked to another subject is denied.
async fn assert_self_federation_logins(rsclient: &KubidmClient, verifier: SelfIdpVerifier) {
    let idp_user_uuid = setup_self_federation(rsclient, verifier).await;

    // Correctly linked: the login succeeds.
    create_linked_account(rsclient, "fed_linked_user", &idp_user_uuid).await;
    let (browser, response) = self_federation_login(rsclient, "fed_linked_user", verifier).await;
    assert!(
        response.status().is_redirection(),
        "expected a successful login redirect, got {}: {}",
        response.status(),
        response.text().await.unwrap_or_default()
    );
    assert_eq!(location(&response), "/ui/apps");

    // The browser now holds a session.
    let response = browser
        .get(rsclient.make_url("/ui/apps"))
        .send()
        .await
        .expect("Failed to get apps");
    assert_eq!(response.status(), StatusCode::OK);

    // Linked to a different subject: the introspected subject does not match, denied.
    create_linked_account(
        rsclient,
        "fed_wrong_user",
        &uuid::Uuid::new_v4().to_string(),
    )
    .await;
    let (browser, response) = self_federation_login(rsclient, "fed_wrong_user", verifier).await;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "expected the login denied page"
    );
    let response = browser
        .get(rsclient.make_url("/ui/apps"))
        .send()
        .await
        .expect("Failed to get apps");
    assert!(
        response.status().is_redirection(),
        "a denied login must not create a session"
    );
}

/// Kubidm: the `state` the IdP returns must be the one the login sent. A tampered one is
/// denied at the landing page, before the code is exchanged.
#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_oauth2_federation_login_tampered_state(rsclient: &KubidmClient) {
    let verifier = SelfIdpVerifier::IdToken;
    let idp_user_uuid = setup_self_federation(rsclient, verifier).await;
    create_linked_account(rsclient, "fed_state_user", &idp_user_uuid).await;

    let (browser, landing_url) =
        self_federation_authorise(rsclient, "fed_state_user", verifier).await;
    let mut tampered_url = landing_url.clone();
    let query: Vec<(String, String)> = landing_url
        .query_pairs()
        .map(|(k, v)| {
            if k == "state" {
                (k.to_string(), format!("{v}tampered"))
            } else {
                (k.to_string(), v.to_string())
            }
        })
        .collect();
    assert!(query.iter().any(|(k, _)| k == "state"), "{landing_url}");
    tampered_url.query_pairs_mut().clear().extend_pairs(&query);

    let response = browser
        .get(tampered_url)
        .send()
        .await
        .expect("Failed to send the landing request");
    assert_login_denied(
        rsclient,
        &browser,
        response,
        "Reason: invalid oauth2 csrf state",
    )
    .await;
}

/// Kubidm: a federation deleted while the user is at the IdP can no longer complete a
/// login, although the login began while it existed.
#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_oauth2_federation_login_provider_deleted(rsclient: &KubidmClient) {
    let verifier = SelfIdpVerifier::IdToken;
    let idp_user_uuid = setup_self_federation(rsclient, verifier).await;
    create_linked_account(rsclient, "fed_deleted_user", &idp_user_uuid).await;

    let (browser, landing_url) =
        self_federation_authorise(rsclient, "fed_deleted_user", verifier).await;

    // A federation with linked accounts can not be deleted: offboard the IdP by
    // unlinking its accounts, then deleting it.
    let res = rsclient
        .auth_simple_password(IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD)
        .await;
    assert!(res.is_ok());
    let modlist = ModifyList::new_list(vec![
        Modify::Removed("class".to_string(), "oauth2_account".to_string()),
        Modify::Purged("oauth2_account_provider".to_string()),
        Modify::Purged("oauth2_account_unique_user_id".to_string()),
        Modify::Purged("oauth2_account_unique_user_sub".to_string()),
        Modify::Purged("oauth2_account_credential_uuid".to_string()),
    ]);
    rsclient
        .modify(
            Filter::Eq("name".to_string(), "fed_deleted_user".to_string()),
            modlist,
        )
        .await
        .expect("Failed to unlink the account");

    login_admin(rsclient).await;
    assert_eq!(
        delete_federation_idp(rsclient, SELF_IDP_FEDERATION_NAME).await,
        StatusCode::OK
    );

    let response = browser
        .get(landing_url)
        .send()
        .await
        .expect("Failed to send the landing request");
    assert_login_denied(
        rsclient,
        &browser,
        response,
        "oauth2 provider is no longer available",
    )
    .await;
}

/// Kubidm: an account that expires while the user is at the IdP can not complete the
/// login.
#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_oauth2_federation_login_account_expired(rsclient: &KubidmClient) {
    let verifier = SelfIdpVerifier::Introspection;
    let idp_user_uuid = setup_self_federation(rsclient, verifier).await;
    create_linked_account(rsclient, "fed_expired_user", &idp_user_uuid).await;

    let (browser, landing_url) =
        self_federation_authorise(rsclient, "fed_expired_user", verifier).await;

    let res = rsclient
        .auth_simple_password(IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD)
        .await;
    assert!(res.is_ok());
    rsclient
        .idm_person_account_set_attr(
            "fed_expired_user",
            "account_expire",
            &["2000-01-01T00:00:00Z"],
        )
        .await
        .expect("Failed to expire the account");

    let response = browser
        .get(landing_url)
        .send()
        .await
        .expect("Failed to send the landing request");
    assert_login_denied(rsclient, &browser, response, "This account has expired").await;
}

/// Kubidm: an account relinked to another IdP subject while the user is at the IdP can
/// not complete the login as the subject it was linked to when the login began.
#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_oauth2_federation_login_account_relinked(rsclient: &KubidmClient) {
    let verifier = SelfIdpVerifier::IdTokenAndIntrospection;
    let idp_user_uuid = setup_self_federation(rsclient, verifier).await;
    create_linked_account(rsclient, "fed_relinked_user", &idp_user_uuid).await;

    let (browser, landing_url) =
        self_federation_authorise(rsclient, "fed_relinked_user", verifier).await;

    let res = rsclient
        .auth_simple_password(IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD)
        .await;
    assert!(res.is_ok());
    let modlist = ModifyList::new_list(vec![
        Modify::Purged("oauth2_account_unique_user_sub".to_string()),
        Modify::Present(
            "oauth2_account_unique_user_sub".to_string(),
            uuid::Uuid::new_v4().to_string(),
        ),
    ]);
    rsclient
        .modify(
            Filter::Eq("name".to_string(), "fed_relinked_user".to_string()),
            modlist,
        )
        .await
        .expect("Failed to relink the account");

    let response = browser
        .get(landing_url)
        .send()
        .await
        .expect("Failed to send the landing request");
    assert_login_denied(
        rsclient,
        &browser,
        response,
        "Reason: oauth2 account link changed",
    )
    .await;
}

// =========================================
// Kubidm: the "Sign in with ..." buttons of the login page, where nobody types a username.

/// What the page says to everybody whom the provider knows and who is not let in.
const BUTTON_REFUSED: &str = "sign in with that service here.";
/// What the login page says if this browser has no such sign-in (any more).
const SIGN_IN_GONE: &str = "We could not continue this sign-in.";

/// Give the self federation a button. Returns its uuid.
async fn add_button(rsclient: &KubidmClient) -> String {
    login_admin(rsclient).await;
    rsclient
        .idm_oauth2_federation_set_attr(
            SELF_IDP_FEDERATION_NAME,
            "oauth2_display_name",
            &["Example Corp"],
        )
        .await
        .expect("Failed to set the display name");
    self_federation_uuid(rsclient).await
}

async fn press_button(
    rsclient: &KubidmClient,
    browser: &reqwest::Client,
    provider: &str,
) -> reqwest::Response {
    browser
        .post(rsclient.make_url("/ui/login/provider"))
        .form(&[("provider", provider)])
        .send()
        .await
        .expect("Failed to press the button")
}

/// Press the button and sign in at the IdP. Returns the landing url, which the browser has not
/// opened yet.
async fn button_authorise(
    rsclient: &KubidmClient,
    browser: &reqwest::Client,
    provider: &str,
    verifier: SelfIdpVerifier,
) -> Url {
    let response = press_button(rsclient, browser, provider).await;
    assert!(
        response.status().is_redirection(),
        "expected a redirect to the IdP, got {}",
        response.status()
    );
    let authorise_url = Url::parse(&location(&response)).expect("Invalid authorise url");
    assert!(
        authorise_url.query_pairs().all(|(k, _)| k != "login_hint"),
        "nobody is known yet"
    );
    self_idp_authorise(rsclient, &authorise_url, verifier).await
}

/// A whole sign-in with the button, in a new browser.
async fn button_sign_in(
    rsclient: &KubidmClient,
    provider: &str,
    verifier: SelfIdpVerifier,
) -> (reqwest::Client, reqwest::Response) {
    let browser = new_browser();
    let landing_url = button_authorise(rsclient, &browser, provider, verifier).await;
    let response = browse(&browser, landing_url).await;
    (browser, response)
}

async fn assert_signed_in(
    rsclient: &KubidmClient,
    browser: &reqwest::Client,
    response: reqwest::Response,
) {
    assert!(
        response.status().is_redirection(),
        "expected a successful login redirect, got {}: {}",
        response.status(),
        response.text().await.unwrap_or_default()
    );
    assert_eq!(location(&response), "/ui/apps");
    let response = browse(browser, rsclient.make_url("/ui/apps")).await;
    assert_eq!(response.status(), StatusCode::OK);
}

/// Kubidm: a provider has a button only if it has a display name, and with it the one person who
/// is linked signs in.
#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_oauth2_federation_button_sign_in(rsclient: &KubidmClient) {
    let verifier = SelfIdpVerifier::IdTokenAndIntrospection;
    let idp_user_uuid = setup_self_federation(rsclient, verifier).await;
    create_linked_account(rsclient, "fed_button_user", &idp_user_uuid).await;

    let login_page = || async {
        browse(&new_browser(), rsclient.make_url("/ui/login"))
            .await
            .text()
            .await
            .expect("Failed to read the login page")
    };
    assert!(!login_page().await.contains("/ui/login/provider"));
    login_admin(rsclient).await;
    let provider = self_federation_uuid(rsclient).await;
    let browser = new_browser();
    let response = press_button(rsclient, &browser, &provider).await;
    assert_login_denied(
        rsclient,
        &browser,
        response,
        "oauth2 provider is no longer available",
    )
    .await;

    assert_eq!(add_button(rsclient).await, provider);
    let page = login_page().await;
    assert!(page.contains("Sign in with Example Corp"), "{page}");
    assert!(page.contains(&format!(r#"value="{provider}""#)), "{page}");

    let (browser, response) = button_sign_in(rsclient, &provider, verifier).await;
    assert_signed_in(rsclient, &browser, response).await;

    // Without the button, a sign-in that began with it ends as well.
    let browser = new_browser();
    let landing_url = button_authorise(rsclient, &browser, &provider, verifier).await;
    login_admin(rsclient).await;
    rsclient
        .idm_oauth2_federation_set_attr(SELF_IDP_FEDERATION_NAME, "oauth2_display_name", &[])
        .await
        .expect("Failed to clear the display name");
    let response = browse(&browser, landing_url).await;
    assert_login_denied(
        rsclient,
        &browser,
        response,
        "oauth2 provider is no longer available",
    )
    .await;
}

/// Kubidm: a page of another site can't begin a sign-in, neither with a button nor with a username.
#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_oauth2_federation_begun_by_another_site(rsclient: &KubidmClient) {
    let verifier = SelfIdpVerifier::IdToken;
    let idp_user_uuid = setup_self_federation(rsclient, verifier).await;
    create_linked_account(rsclient, "fed_site_user", &idp_user_uuid).await;
    let provider = add_button(rsclient).await;

    for (path, field, value) in [
        ("/ui/login/provider", "provider", provider.as_str()),
        ("/ui/login/begin", "username", "fed_site_user"),
    ] {
        let post = async |site: Option<&str>| {
            let mut request = new_browser()
                .post(rsclient.make_url(path))
                .form(&[(field, value)]);
            if let Some(site) = site {
                request = request.header("sec-fetch-site", site);
            }
            request.send().await.expect("Failed to send the form")
        };
        for site in ["cross-site", "same-site"] {
            let response = post(Some(site)).await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{path} {site}");
            assert!(response.headers().get("set-cookie").is_none(), "{path}");
        }
        // Old browsers don't send the header. Both lead to the provider.
        for site in [Some("same-origin"), Some("none"), None] {
            let response = post(site).await;
            assert!(response.status().is_redirection(), "{path} {site:?}");
            let to = Url::parse(&location(&response)).expect("Invalid authorise url");
            assert!(to.query_pairs().any(|(k, _)| k == "state"), "{path}");
        }

        // Whoever follows a link to the address, or reloads it, still gets to the login page.
        let response = new_browser()
            .get(rsclient.make_url(path))
            .header("sec-fetch-site", "cross-site")
            .send()
            .await
            .expect("Failed to open the address");
        assert!(response.status().is_redirection(), "{path}");
    }
}

/// Kubidm: everybody who is not let in sees the same page, whatever the reason is.
#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_oauth2_federation_button_refusals(rsclient: &KubidmClient) {
    let verifier = SelfIdpVerifier::IdToken;
    let idp_user_uuid = setup_self_federation(rsclient, verifier).await;
    let provider = add_button(rsclient).await;
    let assert_refused = || async {
        let (browser, response) = button_sign_in(rsclient, &provider, verifier).await;
        assert_login_denied(rsclient, &browser, response, BUTTON_REFUSED).await;
    };

    // Nobody is linked, or somebody with another subject. No account is created.
    create_linked_account(
        rsclient,
        "fed_other_user",
        &uuid::Uuid::new_v4().to_string(),
    )
    .await;
    assert_refused().await;

    create_linked_account(rsclient, "fed_first_user", &idp_user_uuid).await;
    let (browser, response) = button_sign_in(rsclient, &provider, verifier).await;
    assert_signed_in(rsclient, &browser, response).await;

    login_idm_admin(rsclient).await;
    rsclient
        .idm_person_account_set_attr(
            "fed_first_user",
            "account_expire",
            &["2000-01-01T00:00:00Z"],
        )
        .await
        .expect("Failed to expire the account");
    assert_refused().await;

    // Two accounts with this link: neither is chosen, although only one of them is valid.
    create_linked_account(rsclient, "fed_second_user", &idp_user_uuid).await;
    assert_refused().await;

    // One account again, but a high privilege one.
    login_idm_admin(rsclient).await;
    rsclient
        .idm_person_account_federation_unlink("fed_first_user", None)
        .await
        .expect("Failed to unlink the account");
    let (browser, response) = button_sign_in(rsclient, &provider, verifier).await;
    assert_signed_in(rsclient, &browser, response).await;
    login_admin(rsclient).await;
    rsclient
        .idm_group_add_members("idm_high_privilege", &["fed_second_user"])
        .await
        .expect("Failed to make the account high privilege");
    assert_refused().await;
}

/// Kubidm: the `state` of a sign-in works once, and only in the browser that began it.
#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_oauth2_federation_button_state(rsclient: &KubidmClient) {
    let verifier = SelfIdpVerifier::Introspection;
    let idp_user_uuid = setup_self_federation(rsclient, verifier).await;
    let provider = add_button(rsclient).await;

    // Refused, because nobody is linked yet. The same answer doesn't work later.
    let browser = new_browser();
    let landing_url = button_authorise(rsclient, &browser, &provider, verifier).await;
    let response = browse(&browser, landing_url.clone()).await;
    assert_login_denied(rsclient, &browser, response, BUTTON_REFUSED).await;
    create_linked_account(rsclient, "fed_state_user", &idp_user_uuid).await;
    let response = browse(&browser, landing_url).await;
    assert_login_denied(rsclient, &browser, response, SIGN_IN_GONE).await;

    let browser = new_browser();
    let landing_url = button_authorise(rsclient, &browser, &provider, verifier).await;

    // Another browser, which began no sign-in.
    let stranger = new_browser();
    let response = browse(&stranger, landing_url.clone()).await;
    assert_login_denied(rsclient, &stranger, response, SIGN_IN_GONE).await;

    // And one that has its own.
    let response = press_button(rsclient, &stranger, &provider).await;
    assert!(response.status().is_redirection());
    let response = browse(&stranger, landing_url.clone()).await;
    assert_login_denied(
        rsclient,
        &stranger,
        response,
        "Reason: invalid oauth2 csrf state",
    )
    .await;

    // None of that ended the sign-in of the first browser.
    let response = browse(&browser, landing_url).await;
    assert_signed_in(rsclient, &browser, response).await;
}

/// Kubidm: the provider says no, with an `error` and no code.
#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_oauth2_federation_button_provider_error(rsclient: &KubidmClient) {
    let verifier = SelfIdpVerifier::IdToken;
    let idp_user_uuid = setup_self_federation(rsclient, verifier).await;
    create_linked_account(rsclient, "fed_error_user", &idp_user_uuid).await;
    let provider = add_button(rsclient).await;

    let browser = new_browser();
    let response = press_button(rsclient, &browser, &provider).await;
    let authorise_url = Url::parse(&location(&response)).expect("Invalid authorise url");
    let state = authorise_url
        .query_pairs()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.to_string())
        .expect("no state");
    let mut landing_url = rsclient.make_url("/ui/login/oauth2_landing");
    landing_url
        .query_pairs_mut()
        .append_pair("error", "access_denied")
        .append_pair("error_description", "<b>no</b>")
        .append_pair("state", &state);
    let response = browse(&browser, landing_url).await;
    assert_login_denied(
        rsclient,
        &browser,
        response,
        "The other service did not sign you in.",
    )
    .await;
}

/// Kubidm: the application that sent the person to the login page is opened after the sign-in. A
/// browser only sends its request along when it comes back from the provider if the cookie is lax.
#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_oauth2_federation_button_application_waits(rsclient: &KubidmClient) {
    let verifier = SelfIdpVerifier::Introspection;
    let idp_user_uuid = setup_self_federation(rsclient, verifier).await;
    create_linked_account(rsclient, "fed_app_user", &idp_user_uuid).await;
    let provider = add_button(rsclient).await;

    // The request to the IdP is also a good request of an application of this server.
    let browser = new_browser();
    let response = press_button(rsclient, &browser, &provider).await;
    let app_url = Url::parse(&location(&response)).expect("Invalid authorise url");
    let page = browse(&browser, app_url)
        .await
        .text()
        .await
        .expect("Failed to read the login page");
    assert!(page.contains("Sign in with Example Corp"), "{page}");

    let response = press_button(rsclient, &browser, &provider).await;
    let kept = response
        .headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|cookie| cookie.to_str().ok())
        .find(|cookie| cookie.starts_with(&format!("{COOKIE_OAUTH2_REQ}=")))
        .expect("the request of the application is not kept");
    assert!(kept.contains("SameSite=Lax"), "{kept}");

    let authorise_url = Url::parse(&location(&response)).expect("Invalid authorise url");
    let landing_url = self_idp_authorise(rsclient, &authorise_url, verifier).await;
    let response = browse(&browser, landing_url).await;
    assert!(response.status().is_redirection());
    assert_eq!(location(&response), "/ui/oauth2/resume");
}

// =========================================
// Kubidm: the client SDK that `kubidm system federation` and `kubidm person federation` use.

/// The self federation as an SDK request, verified by introspection.
fn sdk_self_federation(rsclient: &KubidmClient, client_secret: &str) -> Oauth2Federation {
    Oauth2Federation {
        name: SELF_IDP_FEDERATION_NAME.to_string(),
        client_id: SELF_IDP_RS_NAME.to_string(),
        client_secret: client_secret.to_string(),
        issuer: rsclient.make_url(&format!("/oauth2/openid/{SELF_IDP_RS_NAME}")),
        authorisation_endpoint: rsclient.make_url("/ui/oauth2"),
        token_endpoint: rsclient.make_url(OAUTH2_TOKEN_ENDPOINT),
        jwks_uri: None,
        token_introspect_endpoint: Some(rsclient.make_url(OAUTH2_TOKEN_INTROSPECT_ENDPOINT)),
        request_scopes: vec!["openid".to_string(), "email".to_string()],
        display_name: None,
        description: Some("Self".to_string()),
    }
}

async fn login_idm_admin(rsclient: &KubidmClient) {
    let res = rsclient
        .auth_simple_password(IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD)
        .await;
    assert!(res.is_ok());
}

async fn person_attr(rsclient: &KubidmClient, name: &str, attr: &str) -> Vec<String> {
    rsclient
        .idm_person_account_get(name)
        .await
        .expect("Failed to get the person")
        .expect("The person does not exist")
        .attrs
        .remove(attr)
        .unwrap_or_default()
}

/// Kubidm: create and change a federation, link a person to it, sign in through it, and
/// unlink the person again.
#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_oauth2_federation_sdk_create_link_login_unlink(rsclient: &KubidmClient) {
    let (client_secret, idp_user_uuid) = setup_self_idp(rsclient).await;

    // A wrong secret first: the sign in below only works once it has been replaced.
    rsclient
        .idm_oauth2_federation_create(&sdk_self_federation(rsclient, "wrong_secret"))
        .await
        .expect("Failed to create the federation");
    rsclient
        .idm_oauth2_federation_set_client_secret(SELF_IDP_FEDERATION_NAME, &client_secret)
        .await
        .expect("Failed to set the client secret");
    // The values are replaced, not appended to.
    rsclient
        .idm_oauth2_federation_set_attr(
            SELF_IDP_FEDERATION_NAME,
            "oauth2_request_scopes",
            &["openid"],
        )
        .await
        .expect("Failed to set the scopes");
    rsclient
        .idm_oauth2_federation_set_attr(SELF_IDP_FEDERATION_NAME, "description", &[])
        .await
        .expect("Failed to clear the description");

    let entry = rsclient
        .idm_oauth2_federation_get(SELF_IDP_FEDERATION_NAME)
        .await
        .expect("Failed to get the federation")
        .expect("The federation does not exist");
    assert_eq!(
        entry.attrs.get("oauth2_request_scopes"),
        Some(&vec!["openid".to_string()])
    );
    assert!(!entry.attrs.contains_key("description"));
    assert!(!entry.attrs.contains_key("oauth2_client_secret"));
    let federations = rsclient
        .idm_oauth2_federation_list()
        .await
        .expect("Failed to list the federations");
    assert_eq!(federations.len(), 1);
    assert!(rsclient
        .idm_oauth2_federation_get("no_such_federation")
        .await
        .expect("A missing federation is not an error")
        .is_none());

    rsclient
        .idm_person_account_create("fed_sdk_user", "fed_sdk_user")
        .await
        .expect("Failed to create the local account");

    // Account admins link, but can't read federations: the server resolves the name.
    login_idm_admin(rsclient).await;
    assert!(rsclient
        .idm_oauth2_federation_get(SELF_IDP_FEDERATION_NAME)
        .await
        .expect("A federation that may not be read is not an error")
        .is_none());
    assert!(rsclient
        .idm_oauth2_federation_list()
        .await
        .expect("Failed to list the federations")
        .is_empty());

    // There is no link to remove yet.
    let unlinked = rsclient
        .idm_person_account_federation_unlink("fed_sdk_user", None)
        .await;
    assert!(
        matches!(
            unlinked,
            Err(ClientError::Http(
                StatusCode::NOT_FOUND,
                Some(OperationError::NoMatchingEntries),
                _
            ))
        ),
        "{unlinked:?}"
    );

    let missing = rsclient
        .idm_person_account_federation_link(
            "fed_sdk_user",
            "no_such_federation",
            SELF_IDP_USER,
            &idp_user_uuid,
        )
        .await;
    assert!(
        matches!(
            missing,
            Err(ClientError::Http(
                _,
                Some(OperationError::Plugin(PluginError::ReferentialIntegrity(_))),
                _
            ))
        ),
        "{missing:?}"
    );

    rsclient
        .idm_person_account_federation_link(
            "fed_sdk_user",
            SELF_IDP_FEDERATION_NAME,
            SELF_IDP_USER,
            &idp_user_uuid,
        )
        .await
        .expect("Failed to link the account");
    assert_eq!(
        person_attr(rsclient, "fed_sdk_user", "oauth2_account_provider").await,
        vec![SELF_IDP_FEDERATION_NAME.to_string()]
    );

    // A second link never replaces the first.
    let relink = rsclient
        .idm_person_account_federation_link(
            "fed_sdk_user",
            SELF_IDP_FEDERATION_NAME,
            "someone_else",
            "another_subject",
        )
        .await;
    assert!(
        matches!(
            relink,
            Err(ClientError::Http(
                StatusCode::BAD_REQUEST,
                Some(OperationError::SchemaViolation(
                    SchemaError::InvalidAttributeSyntax(_)
                )),
                _
            ))
        ),
        "{relink:?}"
    );
    assert_eq!(
        person_attr(rsclient, "fed_sdk_user", "oauth2_account_unique_user_sub").await,
        vec![idp_user_uuid.clone()]
    );

    let (_browser, response) =
        self_federation_login(rsclient, "fed_sdk_user", SelfIdpVerifier::Introspection).await;
    assert!(
        response.status().is_redirection(),
        "expected a successful login redirect, got {}: {}",
        response.status(),
        response.text().await.unwrap_or_default()
    );
    assert_eq!(location(&response), "/ui/apps");

    // The federation can't be deleted while the person is linked to it.
    login_admin(rsclient).await;
    let delete = rsclient
        .idm_oauth2_federation_delete(SELF_IDP_FEDERATION_NAME)
        .await;
    assert!(
        matches!(
            delete,
            Err(ClientError::Http(
                StatusCode::BAD_REQUEST,
                Some(OperationError::SchemaViolation(
                    SchemaError::MissingMustAttribute(_)
                )),
                _
            ))
        ),
        "{delete:?}"
    );

    login_idm_admin(rsclient).await;
    let read_link = person_attr(rsclient, "fed_sdk_user", "oauth2_account_credential_uuid").await;
    assert_eq!(read_link.len(), 1);
    // The person is linked again after the link was read, so that one is no longer there.
    rsclient
        .idm_person_account_federation_unlink("fed_sdk_user", None)
        .await
        .expect("Failed to unlink the account");
    rsclient
        .idm_person_account_federation_link(
            "fed_sdk_user",
            SELF_IDP_FEDERATION_NAME,
            SELF_IDP_USER,
            &idp_user_uuid,
        )
        .await
        .expect("Failed to link the account again");
    let stale = rsclient
        .idm_person_account_federation_unlink("fed_sdk_user", read_link.first().map(String::as_str))
        .await;
    assert!(
        matches!(
            stale,
            Err(ClientError::Http(
                StatusCode::NOT_FOUND,
                Some(OperationError::NoMatchingEntries),
                _
            ))
        ),
        "{stale:?}"
    );

    let link = person_attr(rsclient, "fed_sdk_user", "oauth2_account_credential_uuid").await;
    assert_eq!(link.len(), 1, "the new link must be kept");
    assert_ne!(link, read_link);
    rsclient
        .idm_person_account_federation_unlink("fed_sdk_user", link.first().map(String::as_str))
        .await
        .expect("Failed to unlink the account");
    assert!(
        person_attr(rsclient, "fed_sdk_user", "oauth2_account_provider")
            .await
            .is_empty()
    );
    assert!(!person_attr(rsclient, "fed_sdk_user", "class")
        .await
        .contains(&"oauth2_account".to_string()));

    login_admin(rsclient).await;
    rsclient
        .idm_oauth2_federation_delete(SELF_IDP_FEDERATION_NAME)
        .await
        .expect("Failed to delete the federation");
}

/// Kubidm: settings the server refuses are reported as such, and the server refuses to link
/// a high privilege account.
#[kubidmd_testkit::test]
async fn test_oauth2_federation_sdk_refusals(rsclient: &KubidmClient) {
    login_admin(rsclient).await;

    let federation = Oauth2Federation {
        token_introspect_endpoint: None,
        ..sdk_self_federation(rsclient, "test_secret")
    };
    let refused = rsclient.idm_oauth2_federation_create(&federation).await;
    assert!(
        matches!(
            refused,
            Err(ClientError::Http(
                _,
                Some(OperationError::InvalidValueState),
                _
            ))
        ),
        "{refused:?}"
    );

    rsclient
        .idm_oauth2_federation_create(&sdk_self_federation(rsclient, "test_secret"))
        .await
        .expect("Failed to create the federation");
    rsclient
        .idm_person_account_create("fed_hp_user", "fed_hp_user")
        .await
        .expect("Failed to create the account");
    rsclient
        .idm_group_add_members("idm_high_privilege", &["fed_hp_user"])
        .await
        .expect("Failed to make the account high privilege");

    login_idm_admin(rsclient).await;
    let refused = rsclient
        .idm_person_account_federation_link(
            "fed_hp_user",
            SELF_IDP_FEDERATION_NAME,
            "fed_hp_user",
            "subject",
        )
        .await;
    assert!(
        matches!(
            refused,
            Err(ClientError::Http(
                StatusCode::FORBIDDEN,
                Some(OperationError::AccessDenied),
                _
            ))
        ),
        "{refused:?}"
    );
    assert!(!person_attr(rsclient, "fed_hp_user", "class")
        .await
        .contains(&"oauth2_account".to_string()));
}
