//! Kubidm: access reviews, the periodic recertification of group members.

use crate::{ClientError, KubidmClient};
use kubidm_proto::v1::{
    AccessReview, AccessReviewCreateRequest, AccessReviewDecisionRequest,
    AccessReviewMemberDecision, AccessReviewRun, AccessReviewRunSummary,
};
use uuid::Uuid;

impl KubidmClient {
    /// List the access reviews with their runs.
    pub async fn access_review_list(&self) -> Result<Vec<AccessReview>, ClientError> {
        self.perform_get_request("/v1/access_review/definition")
            .await
    }

    /// Get an access review, by name or uuid.
    pub async fn access_review_get(&self, id: &str) -> Result<AccessReview, ClientError> {
        self.perform_get_request(format!("/v1/access_review/definition/{id}").as_str())
            .await
    }

    /// Define an access review. Returns its uuid.
    pub async fn access_review_create(
        &self,
        request: &AccessReviewCreateRequest,
    ) -> Result<Uuid, ClientError> {
        self.perform_post_request("/v1/access_review/definition", request)
            .await
    }

    /// Delete an access review, by name or uuid, and cancel its open run.
    pub async fn access_review_delete(&self, id: &str) -> Result<(), ClientError> {
        self.perform_delete_request(format!("/v1/access_review/definition/{id}").as_str())
            .await
    }

    /// List the runs the caller reviews, or every run for a review administrator.
    pub async fn access_review_run_list(&self) -> Result<Vec<AccessReviewRunSummary>, ClientError> {
        self.perform_get_request("/v1/access_review/run").await
    }

    /// Get a run with its members and the decisions on them.
    pub async fn access_review_run_get(&self, run: Uuid) -> Result<AccessReviewRun, ClientError> {
        self.perform_get_request(format!("/v1/access_review/run/{run}").as_str())
            .await
    }

    /// Decide on members of an open run, as one of its reviewers. All of the decisions are
    /// recorded, or none.
    pub async fn access_review_run_decide(
        &self,
        run: Uuid,
        decisions: Vec<AccessReviewMemberDecision>,
    ) -> Result<(), ClientError> {
        self.perform_post_request(
            format!("/v1/access_review/run/{run}/_decision").as_str(),
            AccessReviewDecisionRequest { decisions },
        )
        .await
    }

    /// Cancel an open run. No member is removed.
    pub async fn access_review_run_cancel(&self, run: Uuid) -> Result<(), ClientError> {
        self.perform_post_request(
            format!("/v1/access_review/run/{run}/_cancel").as_str(),
            serde_json::json!({}),
        )
        .await
    }
}
