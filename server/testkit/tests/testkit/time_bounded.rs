//! Kubidm: time-bounded (temporary) group membership over HTTP.

use std::time::Duration as StdDuration;

use kubidm_client::{ClientError, KubidmClient, StatusCode};
use kubidm_proto::internal::{AuthorizationAction, AuthorizationDecision, AuthorizationRequest};
use kubidm_proto::v1::TimeBoundedMemberGrantState;
use kubidmd_testkit::{
    create_user, login_put_admin_idm_admins, ADMIN_TEST_PASSWORD, ADMIN_TEST_USER,
    NOT_ADMIN_TEST_PASSWORD,
};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

/// The current time. Allowed as the server under test runs on the wall clock.
#[allow(clippy::disallowed_methods)]
fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

fn is_member(memberof: &Option<Vec<String>>, group: &str) -> bool {
    memberof
        .as_ref()
        .is_some_and(|groups| groups.iter().any(|g| g.starts_with(&format!("{group}@"))))
}

async fn memberof(rsclient: &KubidmClient, id: &str) -> Option<Vec<String>> {
    rsclient
        .idm_person_account_get_attr(id, "memberof")
        .await
        .expect("Failed to get memberof")
}

/// The names of the posix groups in the unix token of an account.
async fn unix_groups(rsclient: &KubidmClient, id: &str) -> Vec<String> {
    rsclient
        .idm_account_unix_token_get(id)
        .await
        .expect("Failed to get the unix token")
        .groups
        .into_iter()
        .map(|group| group.name)
        .collect()
}

async fn group_uuid(rsclient: &KubidmClient, id: &str) -> Uuid {
    rsclient
        .idm_group_get(id)
        .await
        .expect("Failed to get group")
        .and_then(|entry| entry.attrs.get("uuid").and_then(|v| v.first().cloned()))
        .and_then(|uuid| Uuid::parse_str(&uuid).ok())
        .expect("Group has no uuid")
}

/// A new, privileged session of the person `id`, beside the session of `rsclient`.
async fn person_session(rsclient: &KubidmClient, id: &str) -> KubidmClient {
    rsclient
        .idm_person_account_primary_credential_set_password(id, NOT_ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to set password");
    let session = rsclient.new_session().expect("Failed to create a session");
    session
        .auth_simple_password(id, NOT_ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to authenticate");
    session
        .reauth_simple_password(NOT_ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to re-authenticate");
    session
}

/// The decision on changing the members of `resource`. A resource that the session can
/// not even read is answered with 404.
async fn authorize_modify_member(
    session: &KubidmClient,
    resource: Uuid,
) -> Result<AuthorizationDecision, ClientError> {
    let request = AuthorizationRequest::new(None, resource, AuthorizationAction::Modify)
        .with_attributes(["member".to_string()].into_iter().collect());
    session
        .perform_post_request("/v1/authorize", request)
        .await
        .map(|response: kubidm_proto::internal::AuthorizationResponse| response.decision)
}

fn assert_status<T: std::fmt::Debug>(res: Result<T, ClientError>, expected: StatusCode) {
    assert!(
        matches!(&res, Err(ClientError::Http(status, _, _)) if *status == expected),
        "expected {expected}, got {res:?}"
    );
}

/// A grant that has not started yet grants nothing, and is listed as pending. Replacing it
/// with a grant that starts now applies at once, including through nesting.
#[kubidmd_testkit::test]
async fn test_time_bounded_pending_grant(rsclient: &KubidmClient) {
    login_put_admin_idm_admins(rsclient).await;

    create_user(rsclient, "tb_pending_user", "tb_pending_other").await;
    rsclient
        .idm_group_create("tb_pending_group", None)
        .await
        .expect("Failed to create group");
    rsclient
        .idm_group_create("tb_pending_parent", None)
        .await
        .expect("Failed to create group");
    rsclient
        .idm_group_add_members("tb_pending_parent", &["tb_pending_group"])
        .await
        .expect("Failed to nest group");
    rsclient
        .idm_group_time_bounded_enable("tb_pending_group", None)
        .await
        .expect("Failed to enable time bounded grants");

    let from = now() + Duration::hours(1);
    let until = now() + Duration::hours(2);
    rsclient
        .idm_group_time_bounded_member_grant(
            "tb_pending_group",
            "tb_pending_user",
            Some(from),
            until,
        )
        .await
        .expect("Failed to grant");

    let groups = memberof(rsclient, "tb_pending_user").await;
    assert!(!is_member(&groups, "tb_pending_group"), "{groups:?}");
    assert!(!is_member(&groups, "tb_pending_parent"), "{groups:?}");
    let grants = rsclient
        .idm_group_time_bounded_member_list("tb_pending_group")
        .await
        .expect("Failed to list grants");
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].state, Some(TimeBoundedMemberGrantState::Pending));
    assert_eq!(
        grants[0].valid_from.map(|t| t.unix_timestamp()),
        Some(from.unix_timestamp())
    );

    // A grant that starts now replaces it and applies immediately.
    rsclient
        .idm_group_time_bounded_member_grant("tb_pending_group", "tb_pending_user", None, until)
        .await
        .expect("Failed to replace the grant");
    let groups = memberof(rsclient, "tb_pending_user").await;
    assert!(is_member(&groups, "tb_pending_group"), "{groups:?}");
    assert!(is_member(&groups, "tb_pending_parent"), "{groups:?}");
    let grants = rsclient
        .idm_group_time_bounded_member_list("tb_pending_group")
        .await
        .expect("Failed to list grants");
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].state, Some(TimeBoundedMemberGrantState::Active));
}

/// An active grant confers the membership in `memberof`, in the unix token and in access
/// decisions (as the entry manager of another group), and all of them end shortly after
/// the grant's end without any write to the group (well before the 10 minute purge).
#[kubidmd_testkit::test]
async fn test_time_bounded_grant_expires_without_writes(rsclient: &KubidmClient) {
    login_put_admin_idm_admins(rsclient).await;

    create_user(rsclient, "tb_expiry_user", "tb_expiry_base").await;
    create_user(rsclient, "tb_expiry_other", "tb_expiry_base").await;
    rsclient
        .idm_group_create("tb_expiry_group", None)
        .await
        .expect("Failed to create group");
    // The members of tb_expiry_group manage tb_expiry_managed.
    rsclient
        .idm_group_create("tb_expiry_managed", Some("tb_expiry_group"))
        .await
        .expect("Failed to create managed group");
    rsclient
        .idm_person_account_unix_extend("tb_expiry_user", None, None)
        .await
        .expect("Failed to extend the person with posix attributes");
    rsclient
        .idm_group_unix_extend("tb_expiry_group", None)
        .await
        .expect("Failed to extend the group with posix attributes");
    rsclient
        .idm_group_time_bounded_enable("tb_expiry_group", Some(3_600))
        .await
        .expect("Failed to enable time bounded grants");
    let managed = group_uuid(rsclient, "tb_expiry_managed").await;
    let user = person_session(rsclient, "tb_expiry_user").await;

    // Without the membership the person can neither see nor manage the group.
    assert_status(
        authorize_modify_member(&user, managed).await,
        StatusCode::NOT_FOUND,
    );
    assert_status(
        user.idm_group_add_members("tb_expiry_managed", &["tb_expiry_other"])
            .await,
        StatusCode::NOT_FOUND,
    );
    assert!(!unix_groups(rsclient, "tb_expiry_user")
        .await
        .contains(&"tb_expiry_group".to_string()));

    let until = now() + Duration::seconds(10);
    rsclient
        .idm_group_time_bounded_member_grant("tb_expiry_group", "tb_expiry_user", None, until)
        .await
        .expect("Failed to grant");

    // While the grant is active the membership is everywhere.
    let groups = memberof(rsclient, "tb_expiry_user").await;
    assert!(is_member(&groups, "tb_expiry_group"), "{groups:?}");
    assert!(unix_groups(rsclient, "tb_expiry_user")
        .await
        .contains(&"tb_expiry_group".to_string()));
    assert_eq!(
        authorize_modify_member(&user, managed).await.ok(),
        Some(AuthorizationDecision::Allow)
    );
    user.idm_group_add_members("tb_expiry_managed", &["tb_expiry_other"])
        .await
        .expect("The entry manager could not add a member");
    user.idm_group_remove_members("tb_expiry_managed", &["tb_expiry_other"])
        .await
        .expect("The entry manager could not remove a member");

    // Nothing writes to the group or the person from here on.
    let deadline = until + Duration::seconds(30);
    let gone_at = loop {
        let groups = memberof(rsclient, "tb_expiry_user").await;
        let observed = now();
        if !is_member(&groups, "tb_expiry_group") {
            break observed;
        }
        assert!(
            observed < deadline,
            "membership still present {} s after the grant ended",
            (observed - until).whole_seconds()
        );
        tokio::time::sleep(StdDuration::from_millis(250)).await;
    };
    // valid_until is exclusive: the membership never ends early.
    assert!(gone_at >= until, "ended early: {gone_at} < {until}");

    assert!(!unix_groups(rsclient, "tb_expiry_user")
        .await
        .contains(&"tb_expiry_group".to_string()));
    assert_status(
        authorize_modify_member(&user, managed).await,
        StatusCode::NOT_FOUND,
    );
    assert_status(
        user.idm_group_add_members("tb_expiry_managed", &["tb_expiry_other"])
            .await,
        StatusCode::NOT_FOUND,
    );
    let grants = rsclient
        .idm_group_time_bounded_member_list("tb_expiry_group")
        .await
        .expect("Failed to list grants");
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].state, Some(TimeBoundedMemberGrantState::Expired));
}

/// Only those who may change the members of a group can grant and revoke temporary
/// memberships of it, and only group admins can enable them or change the maximum.
#[kubidmd_testkit::test]
async fn test_time_bounded_grant_requires_manager(rsclient: &KubidmClient) {
    login_put_admin_idm_admins(rsclient).await;

    create_user(rsclient, "tb_rights_manager", "tb_rights_managers").await;
    create_user(rsclient, "tb_rights_outsider", "tb_rights_outsiders").await;
    create_user(rsclient, "tb_rights_member", "tb_rights_outsiders").await;
    create_user(rsclient, "tb_rights_reader", "tb_rights_outsiders").await;
    rsclient
        .idm_group_create("tb_rights_group", Some("tb_rights_managers"))
        .await
        .expect("Failed to create group");
    rsclient
        .idm_group_time_bounded_enable("tb_rights_group", Some(86_400))
        .await
        .expect("Failed to enable time bounded grants");
    let until = now() + Duration::hours(1);

    rsclient
        .idm_group_time_bounded_member_grant("tb_rights_group", "tb_rights_member", None, until)
        .await
        .expect("Failed to grant");

    // Someone who can not even read the group finds nothing to grant or revoke on.
    let outsider = person_session(rsclient, "tb_rights_outsider").await;
    assert_status(
        outsider
            .idm_group_time_bounded_member_grant(
                "tb_rights_group",
                "tb_rights_outsider",
                None,
                until,
            )
            .await,
        StatusCode::NOT_FOUND,
    );
    assert_status(
        outsider
            .idm_group_time_bounded_member_revoke("tb_rights_group", "tb_rights_member")
            .await,
        StatusCode::NOT_FOUND,
    );

    // Someone who can read the group, but not change its members, is refused.
    rsclient
        .idm_group_add_members("idm_access_control_admins", &["tb_rights_reader"])
        .await
        .expect("Failed to add the reader to idm_access_control_admins");
    let reader = person_session(rsclient, "tb_rights_reader").await;
    assert_eq!(
        reader
            .idm_group_time_bounded_member_list("tb_rights_group")
            .await
            .expect("The reader could not list grants")
            .len(),
        1
    );
    assert_status(
        reader
            .idm_group_time_bounded_member_grant("tb_rights_group", "tb_rights_reader", None, until)
            .await,
        StatusCode::FORBIDDEN,
    );
    assert_status(
        reader
            .idm_group_time_bounded_member_revoke("tb_rights_group", "tb_rights_member")
            .await,
        StatusCode::FORBIDDEN,
    );
    assert_status(
        reader
            .idm_group_time_bounded_enable("tb_rights_group", Some(60))
            .await,
        StatusCode::FORBIDDEN,
    );
    let groups = memberof(rsclient, "tb_rights_reader").await;
    assert!(!is_member(&groups, "tb_rights_group"), "{groups:?}");
    let groups = memberof(rsclient, "tb_rights_member").await;
    assert!(is_member(&groups, "tb_rights_group"), "{groups:?}");

    // The entry manager can revoke and grant, but not change the maximum.
    let manager = person_session(rsclient, "tb_rights_manager").await;
    manager
        .idm_group_time_bounded_member_revoke("tb_rights_group", "tb_rights_member")
        .await
        .expect("The entry manager could not revoke");
    let groups = memberof(rsclient, "tb_rights_member").await;
    assert!(!is_member(&groups, "tb_rights_group"), "{groups:?}");
    manager
        .idm_group_time_bounded_member_grant("tb_rights_group", "tb_rights_member", None, until)
        .await
        .expect("The entry manager could not grant");
    let groups = memberof(rsclient, "tb_rights_member").await;
    assert!(is_member(&groups, "tb_rights_group"), "{groups:?}");
    assert_status(
        manager
            .idm_group_time_bounded_enable("tb_rights_group", Some(60))
            .await,
        StatusCode::FORBIDDEN,
    );
    let max = rsclient
        .idm_group_get("tb_rights_group")
        .await
        .expect("Failed to get group")
        .and_then(|e| e.attrs.get("max_grant_duration").cloned());
    assert_eq!(max, Some(vec!["86400".to_string()]));
}

/// Kubidm: grant, list and revoke a time-bounded membership over HTTP.
#[kubidmd_testkit::test]
async fn test_time_bounded_grant_list_revoke_http(rsclient: &KubidmClient) {
    rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to authenticate");

    rsclient
        .idm_group_create("tb_http_group", None)
        .await
        .expect("Failed to create group");
    create_user(rsclient, "tb_http_user", "tb_http_other").await;

    let now = now();
    let until = now + Duration::hours(2);

    // The group does not allow time-bounded grants yet.
    let res = rsclient
        .idm_group_time_bounded_member_grant("tb_http_group", "tb_http_user", None, until)
        .await;
    assert!(
        matches!(res, Err(ClientError::Http(status, _, _)) if status == 400),
        "{res:?}"
    );

    // Enable it, with a cap of one day.
    rsclient
        .idm_group_time_bounded_enable("tb_http_group", Some(86_400))
        .await
        .expect("Failed to enable time bounded grants");
    let max = rsclient
        .idm_group_get("tb_http_group")
        .await
        .expect("Failed to get group")
        .and_then(|e| e.attrs.get("max_grant_duration").cloned());
    assert_eq!(max, Some(vec!["86400".to_string()]));

    // Exceeding the cap is rejected.
    let res = rsclient
        .idm_group_time_bounded_member_grant(
            "tb_http_group",
            "tb_http_user",
            None,
            now + Duration::days(2),
        )
        .await;
    assert!(
        matches!(res, Err(ClientError::Http(status, _, _)) if status == 400),
        "{res:?}"
    );

    // A time that is out of range in UTC is rejected rather than crashing the request.
    let date = time::Date::from_calendar_date(9999, time::Month::December, 31).expect("date");
    let offset = time::UtcOffset::from_hms(-23, -59, 0).expect("offset");
    let out_of_range =
        time::PrimitiveDateTime::new(date, time::Time::from_hms(23, 59, 59).expect("time"))
            .assume_offset(offset);
    let res = rsclient
        .idm_group_time_bounded_member_grant("tb_http_group", "tb_http_user", None, out_of_range)
        .await;
    assert!(
        matches!(res, Err(ClientError::Http(status, _, _)) if status == 400),
        "{res:?}"
    );

    // Grant, and the membership is reflected immediately.
    rsclient
        .idm_group_time_bounded_member_grant("tb_http_group", "tb_http_user", None, until)
        .await
        .expect("Failed to grant");

    let memberof = rsclient
        .idm_person_account_get_attr("tb_http_user", "memberof")
        .await
        .expect("Failed to get memberof");
    assert!(is_member(&memberof, "tb_http_group"), "{memberof:?}");

    let grants = rsclient
        .idm_group_time_bounded_member_list("tb_http_group")
        .await
        .expect("Failed to list grants");
    assert_eq!(grants.len(), 1);
    assert!(grants[0]
        .member_spn
        .as_deref()
        .is_some_and(|spn| spn.starts_with("tb_http_user@")));
    assert_eq!(grants[0].valid_from, None);
    assert_eq!(
        grants[0].valid_until.unix_timestamp(),
        until.unix_timestamp()
    );
    assert_eq!(
        grants[0].state,
        Some(kubidm_proto::v1::TimeBoundedMemberGrantState::Active)
    );

    // Revoke, and the membership is gone.
    rsclient
        .idm_group_time_bounded_member_revoke("tb_http_group", "tb_http_user")
        .await
        .expect("Failed to revoke");

    let memberof = rsclient
        .idm_person_account_get_attr("tb_http_user", "memberof")
        .await
        .expect("Failed to get memberof");
    assert!(!is_member(&memberof, "tb_http_group"), "{memberof:?}");
    assert!(rsclient
        .idm_group_time_bounded_member_list("tb_http_group")
        .await
        .expect("Failed to list grants")
        .is_empty());

    // Revoking again finds nothing.
    let res = rsclient
        .idm_group_time_bounded_member_revoke("tb_http_group", "tb_http_user")
        .await;
    assert!(
        matches!(res, Err(ClientError::Http(status, _, _)) if status == 404),
        "{res:?}"
    );
}
