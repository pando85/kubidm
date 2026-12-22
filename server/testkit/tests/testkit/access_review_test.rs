//! End to end test for access reviews over HTTP: define, decide, close, and what everyone
//! else gets.
#![deny(warnings)]
use std::time::Duration;

use kubidm_client::{ClientError, KubidmClient};
use kubidm_proto::internal::OperationError;
use kubidm_proto::v1::{
    AccessReviewAction, AccessReviewCreateRequest, AccessReviewMemberDecision, AccessReviewOutcome,
    AccessReviewRunState,
};
use kubidmd_testkit::{
    AsyncTestEnvironment, IDM_ADMIN_TEST_PASSWORD, IDM_ADMIN_TEST_USER, NOT_ADMIN_TEST_PASSWORD,
};
use reqwest::StatusCode;
use uuid::Uuid;

const REVIEWER: &str = "review_reviewer";
const MEMBER: &str = "review_member";
const GROUP: &str = "review_group";

async fn person_session(rsclient: &KubidmClient, id: &str) -> KubidmClient {
    let session = rsclient.new_session().expect("Failed to create a session");
    session
        .auth_simple_password(id, NOT_ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to login as person");
    session
        .reauth_simple_password(NOT_ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to reauth as person");
    session
}

fn is_error(error: &ClientError, status: StatusCode, operation: OperationError) -> bool {
    matches!(error, ClientError::Http(s, Some(op), _) if *s == status && *op == operation)
}

#[kubidmd_testkit::test(with_test_env = true)]
async fn test_access_review_over_http(test_env: &AsyncTestEnvironment) {
    let rsclient = &test_env.rsclient;
    rsclient
        .auth_simple_password(IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to login as idm_admin");
    for id in [REVIEWER, MEMBER] {
        rsclient
            .idm_person_account_create(id, id)
            .await
            .expect("Failed to create person");
        rsclient
            .idm_person_account_primary_credential_set_password(id, NOT_ADMIN_TEST_PASSWORD)
            .await
            .expect("Failed to set password");
    }
    rsclient
        .idm_group_create(GROUP, None)
        .await
        .expect("Failed to create group");
    rsclient
        .idm_group_add_members(GROUP, &[MEMBER, REVIEWER])
        .await
        .expect("Failed to add members");

    let request = AccessReviewCreateRequest {
        name: "review_over_http".to_string(),
        description: Some("quarterly".to_string()),
        group: GROUP.to_string(),
        reviewers: vec![REVIEWER.to_string()],
        start: None,
        duration_secs: 3600,
        repeat_secs: Some(90 * 86400),
        undecided: AccessReviewAction::Keep,
    };
    let uuid = rsclient
        .access_review_create(&request)
        .await
        .expect("Failed to create review");
    let review = rsclient
        .access_review_get("review_over_http")
        .await
        .expect("Failed to get review");
    assert_eq!(review.uuid, uuid);
    assert_eq!(review.runs.len(), 1);
    assert!(review.next_start.is_some());
    assert_eq!(
        rsclient.access_review_list().await.expect("list"),
        std::slice::from_ref(&review)
    );
    let run = review.runs[0].uuid;

    let decide = |member: &str| {
        vec![AccessReviewMemberDecision {
            member: member.to_string(),
            action: AccessReviewAction::Remove,
            reason: Some("left the team".to_string()),
        }]
    };

    // Someone who does not review finds nothing.
    let outsider = person_session(rsclient, MEMBER).await;
    assert!(outsider
        .access_review_run_list()
        .await
        .expect("list")
        .is_empty());
    let denied = |error: ClientError| {
        assert!(
            is_error(&error, StatusCode::FORBIDDEN, OperationError::AccessDenied),
            "{error:?}"
        )
    };
    denied(outsider.access_review_list().await.expect_err("denied"));
    denied(
        outsider
            .access_review_create(&request)
            .await
            .expect_err("denied"),
    );
    denied(
        outsider
            .access_review_run_get(run)
            .await
            .expect_err("denied"),
    );
    denied(
        outsider
            .access_review_run_decide(run, decide(REVIEWER))
            .await
            .expect_err("denied"),
    );

    let reviewer = person_session(rsclient, REVIEWER).await;
    assert_eq!(
        reviewer.access_review_run_list().await.expect("list").len(),
        1
    );
    let error = reviewer
        .access_review_run_decide(run, decide(REVIEWER))
        .await
        .expect_err("own membership");
    assert!(
        is_error(
            &error,
            StatusCode::FORBIDDEN,
            OperationError::AR0002AccessReviewOwnMembership
        ),
        "{error:?}"
    );
    reviewer
        .access_review_run_decide(run, decide(MEMBER))
        .await
        .expect("Failed to decide");

    // Close it as the scheduled task does.
    let deadline = review.runs[0].deadline.unix_timestamp() as u64;
    let sweep_at = |secs| {
        test_env
            .core_handle
            .access_review_sweep_at(Duration::from_secs(secs))
    };
    assert_eq!(sweep_at(deadline).await, Ok(0));
    assert_eq!(sweep_at(deadline + 300).await, Ok(1));
    assert_eq!(sweep_at(deadline + 300).await, Ok(0));
    let closed = reviewer.access_review_run_get(run).await.expect("run");
    assert_eq!(closed.summary.state, AccessReviewRunState::Closed);
    let outcome = |name: &str| {
        closed
            .members
            .iter()
            .find(|m| m.spn.as_deref().is_some_and(|spn| spn.starts_with(name)))
            .and_then(|member| member.outcome)
    };
    assert_eq!(outcome(MEMBER), Some(AccessReviewOutcome::Removed));
    assert_eq!(outcome(REVIEWER), Some(AccessReviewOutcome::Kept));
    let members = rsclient
        .idm_group_get_members(GROUP)
        .await
        .expect("members")
        .expect("members");
    assert_eq!(members.len(), 1);
    assert!(members[0].starts_with(REVIEWER));

    let not_open = |error: ClientError| {
        assert!(
            is_error(
                &error,
                StatusCode::CONFLICT,
                OperationError::AR0001AccessReviewNotOpen
            ),
            "{error:?}"
        )
    };
    not_open(
        reviewer
            .access_review_run_decide(run, decide(MEMBER))
            .await
            .expect_err("closed"),
    );
    not_open(
        rsclient
            .access_review_run_cancel(run)
            .await
            .expect_err("closed"),
    );

    rsclient
        .access_review_delete("review_over_http")
        .await
        .expect("Failed to delete review");
    assert!(rsclient
        .access_review_list()
        .await
        .expect("list")
        .is_empty());
    // The finished run stays.
    assert!(rsclient.access_review_run_get(run).await.is_ok());
    let error = rsclient
        .access_review_run_get(Uuid::new_v4())
        .await
        .expect_err("missing");
    assert!(
        is_error(
            &error,
            StatusCode::NOT_FOUND,
            OperationError::NoMatchingEntries
        ),
        "{error:?}"
    );
}
