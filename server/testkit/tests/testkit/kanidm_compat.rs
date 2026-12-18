//! Drop-in compatibility with upstream Kanidm clients at the wire level.
//!
//! Upstream Kanidm clients (kanidm CLI 1.12.x, kanidm-ipa-sync, kanidm-ldap-sync,
//! pykanidm) use the `X-KANIDM-*` HTTP headers and the `kanidm` SCIM sync URN.
//! These tests drive the server with raw HTTP requests using only those legacy
//! identifiers, the way an upstream client does.
use kubidm_client::KubidmClient;
use kubidm_proto::{
    constants::{KOPID, KOPID_LEGACY, KSESSIONID, KSESSIONID_LEGACY, KVERSION, KVERSION_LEGACY},
    v1::{
        AuthCredential, AuthIssueSession, AuthMech, AuthRequest, AuthResponse, AuthState, AuthStep,
    },
};
use kubidmd_lib::constants::NAME_IDM_ADMINS;
use kubidmd_testkit::{ADMIN_TEST_PASSWORD, ADMIN_TEST_USER};
use reqwest::{header::HeaderMap, Response};

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|hv| hv.to_str().ok())
}

/// Every response must carry both the Kubidm and the legacy Kanidm headers,
/// with the same values.
fn assert_dual_headers(response: &Response) {
    let headers = response.headers();

    let version = header_str(headers, KVERSION).expect("missing X-KUBIDM-VERSION");
    assert_eq!(header_str(headers, KVERSION_LEGACY), Some(version));

    let opid = header_str(headers, KOPID).expect("missing X-KUBIDM-OPID");
    assert_eq!(header_str(headers, KOPID_LEGACY), Some(opid));
}

/// A client without a cookie store, so the auth session can only be tracked
/// through the session id header.
fn cookieless_client() -> reqwest::Client {
    reqwest::Client::builder()
        .build()
        .expect("Failed to build reqwest client")
}

async fn post_auth(
    rsclient: &KubidmClient,
    client: &reqwest::Client,
    session_id: Option<&str>,
    step: AuthStep,
) -> Response {
    let mut request = client
        .post(rsclient.make_url("/v1/auth"))
        .json(&AuthRequest { step });
    if let Some(session_id) = session_id {
        // Only the legacy header name, as sent by upstream Kanidm clients.
        request = request.header(KSESSIONID_LEGACY, session_id);
    }
    let response = request.send().await.expect("Failed to post auth request");
    assert_eq!(response.status(), 200);
    assert_dual_headers(&response);
    response
}

#[kubidmd_testkit::test]
async fn test_kanidm_legacy_auth_session_header(rsclient: &KubidmClient) {
    let client = cookieless_client();

    let response = post_auth(
        rsclient,
        &client,
        None,
        AuthStep::Init2 {
            username: ADMIN_TEST_USER.to_string(),
            issue: AuthIssueSession::Token,
            privileged: false,
        },
    )
    .await;

    let session_id = header_str(response.headers(), KSESSIONID_LEGACY)
        .expect("missing X-KANIDM-AUTH-SESSION-ID")
        .to_string();
    assert_eq!(
        header_str(response.headers(), KSESSIONID),
        Some(session_id.as_str())
    );

    post_auth(
        rsclient,
        &client,
        Some(&session_id),
        AuthStep::Begin(AuthMech::Password),
    )
    .await;

    let response = post_auth(
        rsclient,
        &client,
        Some(&session_id),
        AuthStep::Cred(AuthCredential::Password(ADMIN_TEST_PASSWORD.to_string())),
    )
    .await;

    let response: AuthResponse = response.json().await.expect("Invalid auth response");
    assert!(
        matches!(response.state, AuthState::Success(_)),
        "authentication with the legacy session header failed: {:?}",
        response.state
    );
}

#[kubidmd_testkit::test]
async fn test_kanidm_legacy_headers_on_errors(rsclient: &KubidmClient) {
    // Upstream clients read the op id from error responses for reporting.
    let response = cookieless_client()
        .get(rsclient.make_url("/v1/self"))
        .send()
        .await
        .expect("Failed to query /v1/self");
    assert_eq!(response.status(), 401);
    assert_dual_headers(&response);
}

/// Upstream kanidm-ipa-sync / kanidm-ldap-sync send the `kanidm` SCIM sync URN.
#[kubidmd_testkit::test]
async fn test_kanidm_legacy_scim_sync_urn(rsclient: &KubidmClient) {
    rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to authenticate as admin");
    rsclient
        .idm_group_add_members(NAME_IDM_ADMINS, &[ADMIN_TEST_USER])
        .await
        .expect("Failed to add admin to idm_admins");
    rsclient
        .idm_sync_account_create("legacy_sync_account", Some("Upstream sync tool"))
        .await
        .expect("Failed to create sync account");
    let token = rsclient
        .idm_sync_account_generate_token("legacy_sync_account", "legacy")
        .await
        .expect("Failed to generate sync token");

    // Byte for byte what an upstream 1.12 sync tool posts.
    let body = serde_json::json!({
        "from_state": "Refresh",
        "to_state": { "Active": { "cookie": "bGVnYWN5LWNvb2tpZQ" } },
        "entries": [
            {
                "schemas": [
                    "urn:ietf:params:scim:schemas:kanidm:sync:1:person",
                    "urn:ietf:params:scim:schemas:kanidm:sync:1:account",
                    "urn:ietf:params:scim:schemas:kanidm:sync:1:posixaccount"
                ],
                "id": "babb8302-43a1-11ed-a50d-919b4b1a5ec0",
                "externalId": "uid=legacyuser,cn=users,cn=accounts,dc=example,dc=com",
                "displayname": "Legacy User",
                "gidnumber": 12345,
                "name": "legacyuser"
            },
            {
                "schemas": [
                    "urn:ietf:params:scim:schemas:kanidm:sync:1:group",
                    "urn:ietf:params:scim:schemas:kanidm:sync:1:posixgroup"
                ],
                "id": "d547c581-5f26-11ed-a50d-919b4b1a5ec0",
                "externalId": "cn=legacygroup,cn=groups,cn=accounts,dc=example,dc=com",
                "gidnumber": 12346,
                "member": [
                    {
                        "external_id": "uid=legacyuser,cn=users,cn=accounts,dc=example,dc=com"
                    }
                ],
                "name": "legacygroup"
            }
        ],
        "retain": "Ignore"
    });

    let response = cookieless_client()
        .post(rsclient.make_url("/scim/v1/Sync"))
        .bearer_auth(&token)
        .json(&body)
        .send()
        .await
        .expect("Failed to post scim sync");
    assert_dual_headers(&response);
    let status = response.status();
    assert_eq!(
        status,
        200,
        "scim sync with the legacy urn failed: {:?}",
        response.text().await
    );

    let group = rsclient
        .idm_group_get("legacygroup")
        .await
        .expect("Failed to get group")
        .expect("Synced group is missing");
    let classes = group.attrs.get("class").expect("group has no classes");
    assert!(classes.iter().any(|c| c == "posixgroup"));
    let members = group.attrs.get("member").expect("group has no members");
    assert!(members.iter().any(|m| m.starts_with("legacyuser@")));

    let person = rsclient
        .idm_person_account_get("legacyuser")
        .await
        .expect("Failed to get person")
        .expect("Synced person is missing");
    let classes = person.attrs.get("class").expect("person has no classes");
    assert!(classes.iter().any(|c| c == "posixaccount"));
}
