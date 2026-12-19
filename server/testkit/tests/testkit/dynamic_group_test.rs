#![deny(warnings)]
//! Kubidm: administrator-managed rule-based (dynamic) groups through the client API.

use kubidm_client::KubidmClient;
use kubidm_proto::constants::ATTR_DYNMEMBER;
use kubidmd_testkit::{
    IDM_ADMIN_TEST_PASSWORD, IDM_ADMIN_TEST_USER, NOT_ADMIN_TEST_PASSWORD, NOT_ADMIN_TEST_USERNAME,
};

const GROUP: &str = "test_dynamic_group";

async fn dynamic_members(rsclient: &KubidmClient) -> usize {
    rsclient
        .idm_group_get(GROUP)
        .await
        .expect("Failed to read the group")
        .expect("The group is missing")
        .attrs
        .get(ATTR_DYNMEMBER)
        .map(Vec::len)
        .unwrap_or_default()
}

#[kubidmd_testkit::test]
async fn test_dynamic_group_lifecycle(rsclient: &KubidmClient) {
    // idm_admin is in idm_admins, a member of idm_dyngroup_admins.
    rsclient
        .auth_simple_password(IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to authenticate as idm_admin");
    for name in ["dyn_person_a", "dyn_person_b"] {
        rsclient
            .idm_person_account_create(name, name)
            .await
            .expect("Failed to create a person");
    }

    rsclient
        .idm_group_create_dynamic(GROUP, r#"{"eq":["name","dyn_person_a"]}"#, None)
        .await
        .expect("Failed to create the dynamic group");
    assert_eq!(dynamic_members(rsclient).await, 1);

    rsclient
        .idm_group_set_rule(
            GROUP,
            r#"{"or":[{"eq":["name","dyn_person_a"]},{"eq":["name","dyn_person_b"]}]}"#,
        )
        .await
        .expect("Failed to change the rule");
    assert_eq!(dynamic_members(rsclient).await, 2);

    // A rule can't refer to credentials, and members come from the rule only.
    assert!(rsclient
        .idm_group_set_rule(GROUP, r#"{"pres":"primary_credential"}"#)
        .await
        .is_err());
    assert!(rsclient
        .idm_group_add_members(GROUP, &["dyn_person_a"])
        .await
        .is_err());
    assert_eq!(dynamic_members(rsclient).await, 2);

    // A user outside idm_dyngroup_admins can't create one.
    rsclient
        .idm_person_account_create(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_USERNAME)
        .await
        .expect("Failed to create the test user");
    rsclient
        .idm_person_account_primary_credential_set_password(
            NOT_ADMIN_TEST_USERNAME,
            NOT_ADMIN_TEST_PASSWORD,
        )
        .await
        .expect("Failed to set the test user's password");
    rsclient
        .auth_simple_password(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to authenticate as the test user");
    assert!(rsclient
        .idm_group_create_dynamic("not_allowed", r#"{"eq":["class","person"]}"#, None)
        .await
        .is_err());

    rsclient
        .auth_simple_password(IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to authenticate as idm_admin");
    rsclient
        .idm_group_delete(GROUP)
        .await
        .expect("Failed to delete the dynamic group");
}
