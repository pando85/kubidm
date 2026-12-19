//! Kubidm: outbound SCIM provisioning target management over HTTP. Who may manage
//! targets, the configuration attributes, and that the bearer token is write-only.
#![deny(warnings)]
use kubidm_client::{ClientError, KubidmClient};
use kubidm_proto::constants::{
    ATTR_SCIM_TARGET_BEARER_TOKEN, ATTR_SCIM_TARGET_DRY_RUN, ATTR_SCIM_TARGET_ENABLED,
    ATTR_SCIM_TARGET_GROUP, ATTR_SCIM_TARGET_RECONCILE_INTERVAL,
    ATTR_SCIM_TARGET_RECONCILE_REQUEST, ATTR_SCIM_TARGET_SCOPE_GROUP, ATTR_SCIM_TARGET_URL,
};
use kubidmd_testkit::{
    ADMIN_TEST_PASSWORD, ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD, IDM_ADMIN_TEST_USER,
};
use reqwest::StatusCode;
use url::Url;

const TARGET: &str = "scim_test_target";
const SCOPE_GROUP: &str = "scim_test_scope";
const PUSHED_GROUP: &str = "scim_test_pushed";

async fn login(rsclient: &KubidmClient, user: &str, password: &str) {
    let _ = rsclient.logout().await;
    rsclient
        .auth_simple_password(user, password)
        .await
        .expect("Failed to login");
}

fn target_url() -> Url {
    Url::parse("https://scim.example.com/scim/v2").expect("Invalid url")
}

fn is_access_denied(err: &ClientError) -> bool {
    matches!(
        err,
        ClientError::Http(StatusCode::FORBIDDEN, _, _)
            | ClientError::Http(StatusCode::UNAUTHORIZED, _, _)
    )
}

#[kubidmd_testkit::test]
async fn test_scim_target_management(rsclient: &KubidmClient) {
    login(rsclient, IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD).await;
    for group in [SCOPE_GROUP, PUSHED_GROUP] {
        rsclient
            .idm_group_create(group, None)
            .await
            .expect("Failed to create group");
    }

    // idm_admin manages people and groups, not provisioning targets.
    let err = rsclient
        .idm_scim_target_create(TARGET, &target_url(), None)
        .await
        .expect_err("idm_admin must not create targets");
    assert!(is_access_denied(&err), "{err:?}");

    // admin (system_admins) is a member of idm_scim_provisioning_admins.
    login(rsclient, ADMIN_TEST_USER, ADMIN_TEST_PASSWORD).await;
    rsclient
        .idm_scim_target_create(TARGET, &target_url(), Some("test target"))
        .await
        .expect("Failed to create target");
    rsclient
        .idm_scim_target_add_attr(TARGET, ATTR_SCIM_TARGET_SCOPE_GROUP, &[SCOPE_GROUP])
        .await
        .expect("Failed to add scope group");
    rsclient
        .idm_scim_target_add_attr(TARGET, ATTR_SCIM_TARGET_GROUP, &[PUSHED_GROUP])
        .await
        .expect("Failed to add group");
    rsclient
        .idm_scim_target_set_attr(TARGET, ATTR_SCIM_TARGET_ENABLED, &["true"])
        .await
        .expect("Failed to enable target");
    rsclient
        .idm_scim_target_set_attr(TARGET, ATTR_SCIM_TARGET_DRY_RUN, &["true"])
        .await
        .expect("Failed to set dry run");
    rsclient
        .idm_scim_target_set_attr(TARGET, ATTR_SCIM_TARGET_RECONCILE_INTERVAL, &["600"])
        .await
        .expect("Failed to set reconcile interval");
    rsclient
        .idm_scim_target_set_attr(
            TARGET,
            ATTR_SCIM_TARGET_RECONCILE_REQUEST,
            &["7c1f6a1e-0d63-4c3f-9b1e-3f5b8f0e2a11"],
        )
        .await
        .expect("Failed to request a reconcile");

    // The bearer token is set through its own route, and not through the generic one.
    assert!(rsclient
        .idm_scim_target_set_attr(TARGET, ATTR_SCIM_TARGET_BEARER_TOKEN, &["generic"])
        .await
        .is_err());
    assert!(rsclient
        .idm_scim_target_set_bearer_token(TARGET, "not a valid token")
        .await
        .is_err());
    rsclient
        .idm_scim_target_set_bearer_token(TARGET, "s3cret-bearer-token")
        .await
        .expect("Failed to set bearer token");

    // Never readable back.
    let entry = rsclient
        .idm_scim_target_get(TARGET)
        .await
        .expect("Failed to get target")
        .expect("Target not found");
    assert!(!entry.attrs.contains_key(ATTR_SCIM_TARGET_BEARER_TOKEN));
    assert!(!format!("{entry:?}").contains("s3cret-bearer-token"));
    assert_eq!(
        entry.attrs.get(ATTR_SCIM_TARGET_URL),
        Some(&vec![target_url().to_string()])
    );
    assert_eq!(
        entry.attrs.get(ATTR_SCIM_TARGET_ENABLED),
        Some(&vec!["true".to_string()])
    );
    assert!(entry
        .attrs
        .get(ATTR_SCIM_TARGET_SCOPE_GROUP)
        .is_some_and(|groups| groups.iter().any(|g| g.starts_with(SCOPE_GROUP))));
    assert_eq!(
        rsclient
            .idm_scim_target_get_attr(TARGET, ATTR_SCIM_TARGET_BEARER_TOKEN)
            .await
            .expect("Failed to get attribute"),
        None
    );
    let listed = rsclient
        .idm_scim_target_list()
        .await
        .expect("Failed to list targets");
    assert_eq!(listed.len(), 1);
    assert!(!format!("{listed:?}").contains("s3cret-bearer-token"));

    // A second set replaces the token; removing it works too.
    rsclient
        .idm_scim_target_set_bearer_token(TARGET, "rotated-token")
        .await
        .expect("Failed to rotate bearer token");
    rsclient
        .idm_scim_target_remove_bearer_token(TARGET)
        .await
        .expect("Failed to remove bearer token");

    rsclient
        .idm_scim_target_remove_attr(TARGET, ATTR_SCIM_TARGET_SCOPE_GROUP, &[SCOPE_GROUP])
        .await
        .expect("Failed to remove scope group");
    let entry = rsclient
        .idm_scim_target_get(TARGET)
        .await
        .expect("Failed to get target")
        .expect("Target not found");
    assert!(!entry.attrs.contains_key(ATTR_SCIM_TARGET_SCOPE_GROUP));

    // idm_admin can neither see nor change it.
    login(rsclient, IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD).await;
    let listed = rsclient
        .idm_scim_target_list()
        .await
        .expect("Failed to list targets");
    assert!(listed.is_empty());
    assert!(rsclient
        .idm_scim_target_set_bearer_token(TARGET, "token")
        .await
        .is_err());
    assert!(rsclient.idm_scim_target_delete(TARGET).await.is_err());

    login(rsclient, ADMIN_TEST_USER, ADMIN_TEST_PASSWORD).await;
    rsclient
        .idm_scim_target_delete(TARGET)
        .await
        .expect("Failed to delete target");
    assert!(rsclient
        .idm_scim_target_get(TARGET)
        .await
        .expect("Failed to get target")
        .is_none());
}
