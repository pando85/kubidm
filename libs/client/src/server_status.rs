//! Kubidm: the state of the server that answers, for the people who operate it.

use crate::{ClientError, KubidmClient};
use kubidm_proto::v1::{ServerAuditStatus, ServerBackupStatus, ServerReplicationStatus};

impl KubidmClient {
    /// The scheduled backups of the server that answers.
    pub async fn server_status_backup(&self) -> Result<ServerBackupStatus, ClientError> {
        self.perform_get_request("/v1/server_status/backup").await
    }

    /// The audit sinks of the server that answers.
    pub async fn server_status_audit(&self) -> Result<ServerAuditStatus, ClientError> {
        self.perform_get_request("/v1/server_status/audit").await
    }

    /// Replication as the server that answers sees it.
    pub async fn server_status_replication(&self) -> Result<ServerReplicationStatus, ClientError> {
        self.perform_get_request("/v1/server_status/replication")
            .await
    }
}
