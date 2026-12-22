//! Kubidm: what waits for a decision of the signed in person.

use super::QueryServerReadV1;
use kubidm_proto::{
    internal::OperationError,
    v1::{AccessReviewRunSummary, ApprovalRequest},
};
use kubidmd_lib::{idm::server::IdmServerTransaction, prelude::*};
use time::OffsetDateTime;

/// The open access requests and access reviews that somebody can decide on.
pub(crate) struct OpenDecisions {
    pub(crate) requests: Vec<ApprovalRequest>,
    pub(crate) reviews: Vec<AccessReviewRunSummary>,
    /// When this was read, to tell how much time is left.
    pub(crate) now: OffsetDateTime,
}

impl OpenDecisions {
    pub(crate) fn count(&self) -> usize {
        self.requests.len() + self.reviews.len()
    }
}

impl QueryServerReadV1 {
    /// Both searches leave out what was decided before anything costly, as every page with the
    /// navigation asks for this.
    #[instrument(level = "debug", skip_all, fields(uuid = ?eventid))]
    pub(crate) async fn handle_open_decisions(
        &self,
        client_auth_info: ClientAuthInfo,
        eventid: Uuid,
    ) -> Result<OpenDecisions, OperationError> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_read = self.idms.proxy_read().await?;
        let ident = idms_prox_read
            .validate_client_auth_info_to_ident(client_auth_info, ct)
            .inspect_err(|err| error!(?err, "Invalid identity"))?;
        let qs = &mut idms_prox_read.qs_read;
        Ok(OpenDecisions {
            requests: qs.approval_request_to_decide(&ident, ct)?,
            reviews: qs.access_review_run_to_decide(&ident, ct)?,
            now: OffsetDateTime::UNIX_EPOCH + ct,
        })
    }
}
