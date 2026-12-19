//! The request context of audit events: the operation id and the client of the request
//! being processed. The HTTPS and LDAP front ends set it around each request, so code
//! deep in the server can emit an event without threading these values through every
//! call.

use super::AuditSource;
use std::future::Future;
use uuid::Uuid;

/// The request values copied into every event emitted while the request is processed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRequestContext {
    /// The operation id of the request.
    pub opid: Option<Uuid>,
    /// The client of the request.
    pub source: AuditSource,
}

tokio::task_local! {
    static AUDIT_CONTEXT: AuditRequestContext;
}

/// Run `future` with `context` as the audit request context of every event emitted while
/// it runs on this task. Work it spawns on other tasks does not inherit it.
pub async fn with_context<F: Future>(context: AuditRequestContext, future: F) -> F::Output {
    AUDIT_CONTEXT.scope(context, future).await
}

/// The audit request context of the request being processed, if any.
pub fn current_context() -> Option<AuditRequestContext> {
    AUDIT_CONTEXT.try_with(Clone::clone).ok()
}
