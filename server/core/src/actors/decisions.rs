//! Kubidm: what waits for a decision of the signed in person, and the access requests that they may
//! see. Decisions are made with `handle_approval_request_decision`, as in the API. The same goes for
//! access reviews: `access_review_save` decides with the function of the API.

use super::{QueryServerReadV1, QueryServerWriteV1};
use kubidm_proto::{internal::OperationError, v1::AccessReviewRunSummary};
use kubidmd_lib::{
    idm::server::IdmServerTransaction,
    prelude::*,
    server::{
        access_review::{
            AccessReviewChoice, AccessReviewRunRow, AccessReviewRunView, AccessReviewSaved,
        },
        admin_pages::AdminPages,
        approval::{ApprovalRequestSummary, ApprovalRequestView, OwnApprovalRequests},
        my_access::MyGroup,
    },
};
use std::time::Duration;
use time::OffsetDateTime;

/// How many requests of a kind, or reviews that are over, a list goes back.
pub(crate) const HISTORY: usize = 20;

/// The open access requests and access reviews that somebody can decide on.
pub(crate) struct OpenDecisions {
    pub(crate) requests: Vec<ApprovalRequestSummary>,
    pub(crate) reviews: Vec<AccessReviewRunSummary>,
    /// The pages of the administration to offer to this person. The navigation of the same pages
    /// needs it, so it is read together.
    pub(crate) admin: AdminPages,
    /// When this was read, to tell how much time is left.
    pub(crate) now: OffsetDateTime,
}

/// What the signed in account has access to, and has asked for.
pub(crate) struct MyAccess {
    pub(crate) groups: Vec<MyGroup>,
    pub(crate) requests: OwnApprovalRequests,
}

impl OpenDecisions {
    pub(crate) fn count(&self) -> usize {
        self.requests.len() + self.reviews.len()
    }

    /// Both searches leave out what was decided before anything costly, as every page with the
    /// navigation asks for this.
    fn read(
        qs: &mut QueryServerReadTransaction<'_>,
        ident: &Identity,
        ct: Duration,
    ) -> Result<Self, OperationError> {
        Ok(OpenDecisions {
            requests: qs.approval_request_to_decide(ident, ct)?,
            reviews: qs.access_review_run_to_decide(ident, ct)?,
            // Without it, the navigation only has fewer entries.
            admin: qs
                .admin_pages(ident)
                .inspect_err(|err| {
                    warn!(?err, "Unable to tell which administration pages to offer")
                })
                .unwrap_or_default(),
            now: OffsetDateTime::UNIX_EPOCH + ct,
        })
    }
}

impl QueryServerReadV1 {
    async fn read_decisions<T>(
        &self,
        client_auth_info: ClientAuthInfo,
        read: impl FnOnce(
            &mut QueryServerReadTransaction<'_>,
            &Identity,
            Duration,
        ) -> Result<T, OperationError>,
    ) -> Result<(OpenDecisions, T), OperationError> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_read = self.idms.proxy_read().await?;
        let ident = idms_prox_read
            .validate_client_auth_info_to_ident(client_auth_info, ct)
            .inspect_err(|err| error!(?err, "Invalid identity"))?;
        let qs = &mut idms_prox_read.qs_read;
        Ok((OpenDecisions::read(qs, &ident, ct)?, read(qs, &ident, ct)?))
    }

    #[instrument(level = "debug", skip_all, fields(uuid = ?eventid))]
    pub(crate) async fn handle_open_decisions(
        &self,
        client_auth_info: ClientAuthInfo,
        eventid: Uuid,
    ) -> Result<OpenDecisions, OperationError> {
        self.read_decisions(client_auth_info, |_, _, _| Ok(()))
            .await
            .map(|(open, ())| open)
    }

    /// What waits, and the newest other requests that this person may see.
    #[instrument(level = "debug", skip_all, fields(uuid = ?eventid))]
    pub(crate) async fn handle_all_decisions(
        &self,
        client_auth_info: ClientAuthInfo,
        eventid: Uuid,
    ) -> Result<(OpenDecisions, Vec<ApprovalRequestSummary>), OperationError> {
        self.read_decisions(client_auth_info, |qs, ident, ct| {
            qs.approval_request_history(ident, HISTORY, ct)
        })
        .await
    }

    /// What waits, and the groups and the requests of the signed in account itself.
    #[instrument(level = "debug", skip_all, fields(uuid = ?eventid))]
    pub(crate) async fn handle_my_access(
        &self,
        client_auth_info: ClientAuthInfo,
        eventid: Uuid,
    ) -> Result<(OpenDecisions, MyAccess), OperationError> {
        self.read_decisions(client_auth_info, |qs, ident, ct| {
            Ok(MyAccess {
                groups: qs.my_access(ident, ct)?,
                requests: qs.approval_request_own(ident, ct)?,
            })
        })
        .await
    }

    /// What waits, and one request.
    #[instrument(level = "debug", skip_all, fields(uuid = ?eventid))]
    pub(crate) async fn handle_access_request(
        &self,
        client_auth_info: ClientAuthInfo,
        request: Uuid,
        eventid: Uuid,
    ) -> Result<(OpenDecisions, ApprovalRequestView), OperationError> {
        self.read_decisions(client_auth_info, |qs, ident, ct| {
            qs.approval_request_view(ident, request, ct)
        })
        .await
    }

    /// What waits, the reviews that are not over, and the newest others.
    #[instrument(level = "debug", skip_all, fields(uuid = ?eventid))]
    pub(crate) async fn handle_all_reviews(
        &self,
        client_auth_info: ClientAuthInfo,
        eventid: Uuid,
    ) -> Result<(OpenDecisions, Vec<AccessReviewRunRow>), OperationError> {
        self.read_decisions(client_auth_info, |qs, ident, ct| {
            qs.access_review_run_history(ident, HISTORY, ct)
        })
        .await
    }

    /// What waits, and one review.
    #[instrument(level = "debug", skip_all, fields(uuid = ?eventid))]
    pub(crate) async fn handle_access_review(
        &self,
        client_auth_info: ClientAuthInfo,
        run: Uuid,
        eventid: Uuid,
    ) -> Result<(OpenDecisions, AccessReviewRunView), OperationError> {
        self.read_decisions(client_auth_info, |qs, ident, ct| {
            qs.access_review_run_view(ident, run, ct)
        })
        .await
    }
}

impl QueryServerWriteV1 {
    /// Record what a reviewer chose on the page of a review. All of it, or nothing.
    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub(crate) async fn handle_access_review_save(
        &self,
        client_auth_info: ClientAuthInfo,
        run: Uuid,
        choices: &[AccessReviewChoice],
        eventid: Uuid,
    ) -> Result<AccessReviewSaved, OperationError> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_write = self.idms.proxy_write(ct).await?;
        let ident = idms_prox_write
            .validate_client_auth_info_to_ident(client_auth_info, ct)
            .inspect_err(|err| error!(?err, "Invalid identity"))?;
        let saved = idms_prox_write
            .qs_write
            .access_review_save(&ident, run, choices)?;
        idms_prox_write.commit().map(|()| saved)
    }
}
