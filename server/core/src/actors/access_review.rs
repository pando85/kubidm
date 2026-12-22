//! Kubidm: access reviews, see `kubidmd_lib::server::access_review`.

use std::time::Duration;

use super::{QueryServerReadV1, QueryServerWriteV1};
use kubidm_proto::internal::OperationError;
use kubidm_proto::v1::{
    AccessReview, AccessReviewCreateRequest, AccessReviewDecisionRequest, AccessReviewRun,
    AccessReviewRunSummary,
};
use kubidmd_lib::idm::server::IdmServerTransaction;
use kubidmd_lib::prelude::*;
use kubidmd_lib::server::access_review::AccessReviewTask;

impl QueryServerReadV1 {
    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub async fn handle_access_review_list(
        &self,
        client_auth_info: ClientAuthInfo,
        eventid: Uuid,
    ) -> Result<Vec<AccessReview>, OperationError> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_read = self.idms.proxy_read().await?;
        let ident = idms_prox_read
            .validate_client_auth_info_to_ident(client_auth_info, ct)
            .inspect_err(|err| error!(?err, "Invalid identity"))?;
        idms_prox_read.qs_read.access_review_list(&ident, ct)
    }

    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub async fn handle_access_review_get(
        &self,
        client_auth_info: ClientAuthInfo,
        id: String,
        eventid: Uuid,
    ) -> Result<AccessReview, OperationError> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_read = self.idms.proxy_read().await?;
        let ident = idms_prox_read
            .validate_client_auth_info_to_ident(client_auth_info, ct)
            .inspect_err(|err| error!(?err, "Invalid identity"))?;
        idms_prox_read.qs_read.access_review_get(&ident, &id, ct)
    }

    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub async fn handle_access_review_run_list(
        &self,
        client_auth_info: ClientAuthInfo,
        eventid: Uuid,
    ) -> Result<Vec<AccessReviewRunSummary>, OperationError> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_read = self.idms.proxy_read().await?;
        let ident = idms_prox_read
            .validate_client_auth_info_to_ident(client_auth_info, ct)
            .inspect_err(|err| error!(?err, "Invalid identity"))?;
        idms_prox_read.qs_read.access_review_run_list(&ident, ct)
    }

    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub async fn handle_access_review_run_get(
        &self,
        client_auth_info: ClientAuthInfo,
        run: Uuid,
        eventid: Uuid,
    ) -> Result<AccessReviewRun, OperationError> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_read = self.idms.proxy_read().await?;
        let ident = idms_prox_read
            .validate_client_auth_info_to_ident(client_auth_info, ct)
            .inspect_err(|err| error!(?err, "Invalid identity"))?;
        idms_prox_read
            .qs_read
            .access_review_run_get(&ident, run, ct)
    }
}

impl QueryServerWriteV1 {
    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub async fn handle_access_review_create(
        &self,
        client_auth_info: ClientAuthInfo,
        request: AccessReviewCreateRequest,
        eventid: Uuid,
    ) -> Result<Uuid, OperationError> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_write = self.idms.proxy_write(ct).await?;
        let ident = idms_prox_write
            .validate_client_auth_info_to_ident(client_auth_info, ct)
            .inspect_err(|err| error!(?err, "Invalid identity"))?;
        let result = idms_prox_write
            .qs_write
            .access_review_create(&ident, &request)?;
        idms_prox_write.commit().map(|()| result)
    }

    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub async fn handle_access_review_delete(
        &self,
        client_auth_info: ClientAuthInfo,
        id: String,
        eventid: Uuid,
    ) -> Result<(), OperationError> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_write = self.idms.proxy_write(ct).await?;
        let ident = idms_prox_write
            .validate_client_auth_info_to_ident(client_auth_info, ct)
            .inspect_err(|err| error!(?err, "Invalid identity"))?;
        idms_prox_write.qs_write.access_review_delete(&ident, &id)?;
        idms_prox_write.commit()
    }

    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub async fn handle_access_review_decide(
        &self,
        client_auth_info: ClientAuthInfo,
        run: Uuid,
        request: AccessReviewDecisionRequest,
        eventid: Uuid,
    ) -> Result<(), OperationError> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_write = self.idms.proxy_write(ct).await?;
        let ident = idms_prox_write
            .validate_client_auth_info_to_ident(client_auth_info, ct)
            .inspect_err(|err| error!(?err, "Invalid identity"))?;
        idms_prox_write
            .qs_write
            .access_review_decide(&ident, run, &request)?;
        idms_prox_write.commit()
    }

    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub async fn handle_access_review_run_cancel(
        &self,
        client_auth_info: ClientAuthInfo,
        run: Uuid,
        eventid: Uuid,
    ) -> Result<(), OperationError> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_write = self.idms.proxy_write(ct).await?;
        let ident = idms_prox_write
            .validate_client_auth_info_to_ident(client_auth_info, ct)
            .inspect_err(|err| error!(?err, "Invalid identity"))?;
        idms_prox_write
            .qs_write
            .access_review_run_cancel(&ident, run)?;
        idms_prox_write.commit()
    }

    /// Kubidm: close the access review runs and start the ones that are due at `ct`. Returns
    /// how many were. Each is done in its own transaction: one that fails is logged and tried
    /// again at the next interval, without holding back the others.
    #[instrument(level = "info", skip_all)]
    pub(crate) async fn handle_access_review_sweep_at(
        &self,
        ct: Duration,
    ) -> Result<usize, OperationError> {
        let mut done = 0;
        // Closing a run can make the next one of the same review due, so close first.
        for closing in [true, false] {
            let tasks = self
                .idms
                .proxy_read()
                .await?
                .qs_read
                .access_review_due(ct)?;
            for task in tasks {
                if matches!(task, AccessReviewTask::Close(_)) != closing {
                    continue;
                }
                let mut idms_prox_write = self.idms.proxy_write(ct).await?;
                match idms_prox_write.qs_write.access_review_process(task) {
                    Ok(true) => match idms_prox_write.commit() {
                        Ok(()) => done += 1,
                        Err(err) => error!(?err, ?task, "Unable to commit access review task"),
                    },
                    Ok(false) => {}
                    Err(err) => error!(?err, ?task, "Unable to process access review task"),
                }
            }
        }
        Ok(done)
    }
}
