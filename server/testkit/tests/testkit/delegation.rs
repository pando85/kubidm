//! End to end tests for template driven delegated administration over HTTP: grant a
//! template, use it as a member of the receiver group, and revoke it.
#![deny(warnings)]

use kubidm_client::{ClientError, KubidmClient};
use kubidm_proto::internal::{Filter as ProtoFilter, OperationError};
use kubidmd_testkit::{
    ADMIN_TEST_PASSWORD, ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD, IDM_ADMIN_TEST_USER,
    NOT_ADMIN_TEST_PASSWORD,
};
use reqwest::StatusCode;

const HELPER: &str = "dlg_helper";
const TARGET: &str = "dlg_target";
const OUTSIDER: &str = "dlg_outsider";
const RECEIVERS: &str = "dlg_receivers";
const SCOPE: &str = "dlg_scope";

async fn login(rsclient: &KubidmClient, id: &str, password: &str) {
    let _ = rsclient.logout().await;
    rsclient
        .auth_simple_password(id, password)
        .await
        .expect("Failed to login");
}

/// Log in as a person with a privileged (read-write) session.
async fn login_person(rsclient: &KubidmClient, id: &str) {
    login(rsclient, id, NOT_ADMIN_TEST_PASSWORD).await;
    rsclient
        .reauth_simple_password(NOT_ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to reauth as person");
}

/// Can the logged in account start a credential reset of `id`?
async fn can_reset(rsclient: &KubidmClient, id: &str) -> bool {
    rsclient
        .idm_person_account_credential_update_intent(id, None)
        .await
        .is_ok()
}

#[kubidmd_testkit::test]
async fn test_delegation_grant_use_revoke(rsclient: &KubidmClient) {
    // idm_admin sets up the people and the groups.
    login(rsclient, IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD).await;
    for name in [HELPER, TARGET, OUTSIDER] {
        rsclient
            .idm_person_account_create(name, name)
            .await
            .expect("Failed to create person");
        rsclient
            .idm_person_account_primary_credential_set_password(name, NOT_ADMIN_TEST_PASSWORD)
            .await
            .expect("Failed to set password");
    }
    for (group, member) in [(RECEIVERS, HELPER), (SCOPE, TARGET)] {
        rsclient
            .idm_group_create(group, None)
            .await
            .expect("Failed to create group");
        rsclient
            .idm_group_add_members(group, &[member])
            .await
            .expect("Failed to add member");
    }

    // idm_admin is not an access control admin, so it can not grant.
    assert!(matches!(
        rsclient
            .delegation_grant("helpdesk", RECEIVERS, SCOPE, None)
            .await,
        Err(ClientError::Http(StatusCode::FORBIDDEN, _, _))
    ));

    // Before the delegation, the helper can not reset the target.
    login_person(rsclient, HELPER).await;
    assert!(!can_reset(rsclient, TARGET).await);

    // admin (an access control admin) grants the help desk template.
    login(rsclient, ADMIN_TEST_USER, ADMIN_TEST_PASSWORD).await;
    let grant = rsclient
        .delegation_grant("helpdesk", RECEIVERS, SCOPE, None)
        .await
        .expect("Failed to grant");
    assert!(grant.name.starts_with("delegation_helpdesk_"));
    assert_eq!(grant.template.as_deref(), Some("helpdesk"));
    assert!(grant.drift.is_empty());
    assert!(grant
        .scope
        .as_ref()
        .and_then(|scope| scope.spn.as_deref())
        .is_some_and(|spn| spn.starts_with(SCOPE)));
    assert_eq!(grant.receivers.len(), 1);
    assert!(grant.receivers[0]
        .spn
        .as_deref()
        .is_some_and(|spn| spn.starts_with(RECEIVERS)));

    // A high privilege scope is refused, and so is the same delegation again.
    match rsclient
        .delegation_grant("helpdesk", RECEIVERS, "idm_admins", None)
        .await
    {
        Err(ClientError::Http(status, error, _)) => {
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(
                error,
                Some(OperationError::DG0002DelegationHighPrivilegeGroup)
            );
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(matches!(
        rsclient
            .delegation_grant("helpdesk", RECEIVERS, SCOPE, None)
            .await,
        Err(ClientError::Http(StatusCode::CONFLICT, _, _))
    ));

    let listed = rsclient.delegation_list().await.expect("Failed to list");
    assert_eq!(listed, vec![grant.clone()]);
    assert_eq!(
        rsclient
            .delegation_get(&grant.name)
            .await
            .expect("Failed to get"),
        grant
    );

    // The helper resets the credentials of the person in scope only, and can not see the
    // delegations.
    login_person(rsclient, HELPER).await;
    assert!(can_reset(rsclient, TARGET).await);
    assert!(!can_reset(rsclient, OUTSIDER).await);
    assert!(matches!(
        rsclient.delegation_list().await,
        Err(ClientError::Http(StatusCode::FORBIDDEN, _, _))
    ));
    assert!(rsclient.delegation_revoke(&grant.name).await.is_err());

    // admin revokes the delegation, which removes the access.
    login(rsclient, ADMIN_TEST_USER, ADMIN_TEST_PASSWORD).await;
    rsclient
        .delegation_revoke(&grant.name)
        .await
        .expect("Failed to revoke");
    assert_eq!(
        rsclient.delegation_list().await.expect("Failed to list"),
        Vec::new()
    );
    assert!(matches!(
        rsclient.delegation_get(&grant.name).await,
        Err(ClientError::Http(StatusCode::NOT_FOUND, _, _))
    ));

    login_person(rsclient, HELPER).await;
    assert!(!can_reset(rsclient, TARGET).await);
}

const HELPER2: &str = "dlg_helper2";
const NESTED_PRIV: &str = "dlg_nested_priv";
const PRIV_NEST: &str = "dlg_priv_nest";
const GROUP_IN_SCOPE: &str = "dlg_group_in_scope";
const GROUP_OUTSIDE: &str = "dlg_group_outside";
const TARGET_NO_MAIL: &str = "dlg_target_no_mail";

/// The request was refused for lack of access: a 403 when the entry is visible to the
/// caller, or a 404 when the caller can not even see it (which hides its existence).
fn assert_denied<T: std::fmt::Debug>(result: Result<T, ClientError>, what: &str) {
    match result {
        Err(ClientError::Http(StatusCode::FORBIDDEN, Some(OperationError::AccessDenied), _)) => {}
        other => panic!("{what}: expected 403 AccessDenied, got {other:?}"),
    }
}

/// The request found nothing the caller may act on: the entry is outside of what the
/// caller can see.
fn assert_not_visible<T: std::fmt::Debug>(result: Result<T, ClientError>, what: &str) {
    match result {
        Err(ClientError::Http(StatusCode::FORBIDDEN, Some(OperationError::AccessDenied), _))
        | Err(ClientError::Http(StatusCode::NOT_FOUND, _, _)) => {}
        other => panic!("{what}: expected 403 or 404, got {other:?}"),
    }
}

/// As idm_admin, create the persons with a password and the groups with their members.
async fn create_directory(rsclient: &KubidmClient, persons: &[&str], groups: &[(&str, &[&str])]) {
    login(rsclient, IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD).await;
    for name in persons {
        rsclient
            .idm_person_account_create(name, name)
            .await
            .expect("Failed to create person");
        rsclient
            .idm_person_account_primary_credential_set_password(name, NOT_ADMIN_TEST_PASSWORD)
            .await
            .expect("Failed to set password");
    }
    for (group, members) in groups {
        rsclient
            .idm_group_create(group, None)
            .await
            .expect("Failed to create group");
        if !members.is_empty() {
            rsclient
                .idm_group_add_members(group, members)
                .await
                .expect("Failed to add members");
        }
    }
}

/// As admin, grant each template to the receivers over the scope.
async fn grant(rsclient: &KubidmClient, templates: &[&str], filter: Option<ProtoFilter>) {
    login(rsclient, ADMIN_TEST_USER, ADMIN_TEST_PASSWORD).await;
    for template in templates {
        rsclient
            .delegation_grant(template, RECEIVERS, SCOPE, filter.clone())
            .await
            .expect("Failed to grant");
    }
}

async fn display_name(rsclient: &KubidmClient, id: &str) -> Option<String> {
    rsclient
        .idm_person_account_get_attr(id, "displayname")
        .await
        .expect("Failed to read the display name")
        .and_then(|values| values.into_iter().next())
}

/// A delegate can not escalate over HTTP: not into a privileged group, not through its own
/// receiver group or the scope group, not over a member of the scope that is (indirectly)
/// a member of a privileged group, and not outside of its scope.
#[kubidmd_testkit::test]
async fn test_delegation_escalation_refused(rsclient: &KubidmClient) {
    create_directory(
        rsclient,
        &[HELPER, HELPER2, TARGET, OUTSIDER, NESTED_PRIV],
        &[
            (RECEIVERS, &[HELPER, HELPER2]),
            (SCOPE, &[TARGET, NESTED_PRIV, HELPER2]),
            (PRIV_NEST, &[NESTED_PRIV]),
            (GROUP_OUTSIDE, &[OUTSIDER]),
        ],
    )
    .await;
    // NESTED_PRIV is a member of the scope, and an indirect member of a privileged group:
    // PRIV_NEST is nested in idm_people_admins.
    rsclient
        .idm_group_add_members("idm_people_admins", &[PRIV_NEST])
        .await
        .expect("Failed to nest the group into a privileged group");

    grant(rsclient, &["helpdesk", "user_admin", "group_admin"], None).await;

    login_person(rsclient, HELPER).await;

    // Positive control: the delegation works on an ordinary member of the scope.
    assert!(can_reset(rsclient, TARGET).await);
    rsclient
        .idm_person_account_set_attr(TARGET, "displayname", &["Target Renamed"])
        .await
        .expect("user_admin sets the display name of a person in scope");

    // Into a privileged group, directly or through the group nested in one.
    for group in [
        "idm_admins",
        "idm_people_admins",
        "idm_access_control_admins",
        PRIV_NEST,
    ] {
        assert_not_visible(
            rsclient.idm_group_add_members(group, &[HELPER]).await,
            &format!("add self to {group}"),
        );
    }
    // Its own receiver group, and the scope group, in either direction: neither is a
    // target of the delegation, so the delegate does not even see them.
    assert_not_visible(
        rsclient.idm_group_add_members(RECEIVERS, &[OUTSIDER]).await,
        "add a member to the receivers",
    );
    assert_not_visible(
        rsclient
            .idm_group_remove_members(RECEIVERS, &[HELPER])
            .await,
        "remove a member from the receivers",
    );
    assert_not_visible(
        rsclient.idm_group_add_members(SCOPE, &[OUTSIDER]).await,
        "add a member to the scope",
    );
    assert_not_visible(
        rsclient.idm_group_add_members(SCOPE, &[RECEIVERS]).await,
        "nest the receivers into the scope",
    );
    // The delegations themselves.
    assert_denied(
        rsclient
            .delegation_grant("helpdesk", RECEIVERS, GROUP_OUTSIDE, None)
            .await,
        "grant a delegation",
    );

    // A member of the scope nested in a privileged group is not a target.
    assert!(!can_reset(rsclient, NESTED_PRIV).await);
    assert_not_visible(
        rsclient
            .idm_person_account_set_attr(NESTED_PRIV, "displayname", &["Escalated"])
            .await,
        "set the display name of a privileged member of the scope",
    );
    assert_not_visible(
        rsclient.idm_person_account_delete(NESTED_PRIV).await,
        "delete a privileged member of the scope",
    );

    // Outside of the scope.
    assert!(!can_reset(rsclient, OUTSIDER).await);
    assert_not_visible(
        rsclient
            .idm_person_account_set_attr(OUTSIDER, "displayname", &["Escalated"])
            .await,
        "set the display name of a person outside of the scope",
    );
    assert_not_visible(
        rsclient.idm_person_account_delete(OUTSIDER).await,
        "delete a person outside of the scope",
    );
    assert_eq!(
        rsclient
            .idm_group_get(GROUP_OUTSIDE)
            .await
            .expect("Failed to search"),
        None
    );
    // Another receiver, although a member of the scope: receivers are never targets.
    assert!(!can_reset(rsclient, HELPER2).await);
    assert_not_visible(
        rsclient
            .idm_person_account_set_attr(HELPER2, "displayname", &["Escalated"])
            .await,
        "set the display name of another receiver",
    );

    // Nothing changed.
    login(rsclient, IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD).await;
    for group in ["idm_admins", "idm_people_admins", PRIV_NEST, SCOPE] {
        let members = rsclient
            .idm_group_get_members(group)
            .await
            .expect("Failed to get members")
            .unwrap_or_default();
        assert!(
            !members.contains(&format!("{HELPER}@localhost")),
            "{group}: {members:?}"
        );
    }
    let receivers = rsclient
        .idm_group_get_members(RECEIVERS)
        .await
        .expect("Failed to get members")
        .unwrap_or_default();
    assert_eq!(receivers.len(), 2, "{receivers:?}");
    assert_eq!(
        display_name(rsclient, NESTED_PRIV).await.as_deref(),
        Some(NESTED_PRIV)
    );
    for person in [OUTSIDER, HELPER2] {
        assert_eq!(
            display_name(rsclient, person).await.as_deref(),
            Some(person)
        );
    }
    assert_eq!(
        display_name(rsclient, TARGET).await.as_deref(),
        Some("Target Renamed")
    );
}

/// The user and group administration templates, end to end over HTTP.
#[kubidmd_testkit::test]
async fn test_delegation_user_admin_and_group_admin(rsclient: &KubidmClient) {
    create_directory(
        rsclient,
        &[HELPER, TARGET, OUTSIDER],
        &[
            (RECEIVERS, &[HELPER]),
            (GROUP_IN_SCOPE, &[OUTSIDER]),
            (SCOPE, &[TARGET, GROUP_IN_SCOPE]),
            (GROUP_OUTSIDE, &[]),
        ],
    )
    .await;
    grant(rsclient, &["user_admin", "group_admin"], None).await;
    let listed = rsclient.delegation_list().await.expect("Failed to list");
    let mut templates: Vec<_> = listed
        .iter()
        .filter_map(|grant| grant.template.clone())
        .collect();
    templates.sort();
    assert_eq!(templates, vec!["group_admin", "user_admin"]);
    assert!(listed.iter().all(|grant| grant.drift.is_empty()));

    login_person(rsclient, HELPER).await;

    // user_admin: the profile of the persons in scope.
    rsclient
        .idm_person_account_set_attr(TARGET, "displayname", &["Delegated Name"])
        .await
        .expect("Failed to set the display name");
    rsclient
        .idm_person_account_set_attr(TARGET, "legalname", &["Delegated Legal Name"])
        .await
        .expect("Failed to set the legal name");
    assert_eq!(
        display_name(rsclient, TARGET).await.as_deref(),
        Some("Delegated Name")
    );
    // Never the mail (a credential, through account recovery) or the name.
    assert_denied(
        rsclient
            .idm_person_account_set_attr(TARGET, "mail", &["dlg@example.com"])
            .await,
        "set the mail",
    );
    assert_denied(
        rsclient
            .idm_person_account_set_attr(TARGET, "name", &["dlg_renamed"])
            .await,
        "rename",
    );
    // No credentials without helpdesk.
    assert!(!can_reset(rsclient, TARGET).await);

    // group_admin: the groups in scope are read only.
    let group = rsclient
        .idm_group_get(GROUP_IN_SCOPE)
        .await
        .expect("Failed to search")
        .expect("A group in scope is visible");
    assert!(group
        .attrs
        .get("member")
        .is_some_and(|members| members.iter().any(|m| m.starts_with(OUTSIDER))));
    assert_denied(
        rsclient
            .idm_group_add_members(GROUP_IN_SCOPE, &[HELPER])
            .await,
        "add a member to a group in scope",
    );
    assert_denied(
        rsclient
            .idm_group_remove_members(GROUP_IN_SCOPE, &[OUTSIDER])
            .await,
        "remove a member from a group in scope",
    );
    assert_denied(
        rsclient.idm_group_delete(GROUP_IN_SCOPE).await,
        "delete a group in scope",
    );
    assert_eq!(
        rsclient
            .idm_group_get(GROUP_OUTSIDE)
            .await
            .expect("Failed to search"),
        None
    );
    // A member of a group in scope is a nested member of the scope: user_admin reaches it.
    rsclient
        .idm_person_account_set_attr(OUTSIDER, "displayname", &["Nested Member"])
        .await
        .expect("Failed to set the display name of a nested member");

    // user_admin deletes a person in scope.
    rsclient
        .idm_person_account_delete(TARGET)
        .await
        .expect("Failed to delete a person in scope");

    login(rsclient, IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD).await;
    assert!(rsclient
        .idm_person_account_get(TARGET)
        .await
        .expect("Failed to search")
        .is_none());
    assert!(rsclient
        .idm_person_account_get_attr(OUTSIDER, "mail")
        .await
        .expect("Failed to read the mail")
        .is_none());
    let members = rsclient
        .idm_group_get_members(GROUP_IN_SCOPE)
        .await
        .expect("Failed to get members")
        .unwrap_or_default();
    assert_eq!(members.len(), 1, "{members:?}");
}

/// The filter given when granting narrows the scope, and can not widen it.
#[kubidmd_testkit::test]
async fn test_delegation_scope_filter_narrows(rsclient: &KubidmClient) {
    create_directory(
        rsclient,
        &[HELPER, TARGET, TARGET_NO_MAIL, OUTSIDER],
        &[(RECEIVERS, &[HELPER]), (SCOPE, &[TARGET, TARGET_NO_MAIL])],
    )
    .await;
    for person in [TARGET, OUTSIDER] {
        rsclient
            .idm_person_account_set_attr(person, "mail", &[&format!("{person}@example.com")])
            .await
            .expect("Failed to set the mail");
    }

    // Persons with a mail, or the outsider by name: the outsider is not in the scope, so
    // the filter can not bring it in.
    let filter = ProtoFilter::Or(vec![
        ProtoFilter::Pres("mail".to_string()),
        ProtoFilter::Eq("name".to_string(), OUTSIDER.to_string()),
    ]);
    // A malformed filter is refused.
    login(rsclient, ADMIN_TEST_USER, ADMIN_TEST_PASSWORD).await;
    assert!(matches!(
        rsclient
            .delegation_grant(
                "helpdesk",
                RECEIVERS,
                SCOPE,
                Some(ProtoFilter::Pres("dlg_no_such_attribute".to_string()))
            )
            .await,
        Err(ClientError::Http(StatusCode::BAD_REQUEST, _, _))
    ));
    grant(rsclient, &["helpdesk"], Some(filter.clone())).await;
    let listed = rsclient.delegation_list().await.expect("Failed to list");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].filter.as_ref(), Some(&filter));
    assert!(listed[0].drift.is_empty());

    login_person(rsclient, HELPER).await;
    assert!(can_reset(rsclient, TARGET).await);
    assert!(!can_reset(rsclient, TARGET_NO_MAIL).await);
    assert!(!can_reset(rsclient, OUTSIDER).await);

    // The scope follows the filter: once the mail is removed, the person is out of it.
    login(rsclient, IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD).await;
    rsclient
        .idm_person_account_purge_attr(TARGET, "mail")
        .await
        .expect("Failed to remove the mail");
    rsclient
        .idm_person_account_set_attr(TARGET_NO_MAIL, "mail", &["dlg_late@example.com"])
        .await
        .expect("Failed to set the mail");
    login_person(rsclient, HELPER).await;
    assert!(!can_reset(rsclient, TARGET).await);
    assert!(can_reset(rsclient, TARGET_NO_MAIL).await);
}
