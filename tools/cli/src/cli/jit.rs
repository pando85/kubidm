//! Kubidm: just-in-time privileged access.

use crate::approval::fail;
use crate::common::OpType;
use crate::{JitOpt, JitRequestOpt, KubidmClientParser, OutputMode};
use kubidm_proto::v1::{ApprovalDecisionAction, JitAccess, JitAccessRequestCreate};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

impl JitRequestOpt {
    pub(crate) fn to_request(&self) -> JitAccessRequestCreate {
        JitAccessRequestCreate {
            group: self.group.clone(),
            duration_seconds: self.duration,
            justification: self.justification.clone(),
        }
    }
}

fn format_time(time: OffsetDateTime) -> String {
    time.format(&Rfc3339).unwrap_or_else(|_| time.to_string())
}

/// The lines describing `access`.
fn format_access(access: &JitAccess) -> Vec<String> {
    let name = |spn: &Option<String>, uuid: Option<uuid::Uuid>| {
        spn.clone()
            .or_else(|| uuid.map(|uuid| uuid.to_string()))
            .unwrap_or_else(|| "<deleted>".to_string())
    };
    let approvals = access
        .decisions
        .iter()
        .filter(|decision| decision.action == ApprovalDecisionAction::Approve)
        .count();
    let mut lines = vec![
        format!("Request: {} ({})", access.uuid, access.status),
        format!("  Group: {}", name(&access.group_spn, access.group)),
        format!(
            "  Requester: {}",
            name(&access.requester_spn, access.requester)
        ),
        format!("  Duration: {}s", access.duration_seconds),
        format!("  Justification: {}", access.justification),
        format!("  Created: {}", format_time(access.created_at)),
    ];
    if let Some(at) = access.request_expires_at {
        lines.push(format!("  Approve before: {}", format_time(at)));
    }
    lines.push(format!(
        "  Approvals: {approvals} of {}",
        access.required_decisions
    ));
    for decision in &access.decisions {
        lines.push(format!(
            "    {} by {} at {}{}",
            decision.action,
            decision.approver_spn,
            format_time(decision.decision_time),
            decision
                .comment
                .as_ref()
                .map(|comment| format!(": {comment}"))
                .unwrap_or_default()
        ));
    }
    if let Some(at) = access.valid_until {
        lines.push(format!("  Access until: {}", format_time(at)));
    }
    if let Some(at) = access.ended_at {
        lines.push(format!("  Ended: {}", format_time(at)));
    }
    lines
}

fn print_access(opt: &KubidmClientParser, requests: &[JitAccess]) {
    match opt.output_mode {
        OutputMode::Json => println!("{}", serde_json::json!(requests)),
        OutputMode::Text => {
            for access in requests {
                println!("{}", format_access(access).join("\n"));
            }
        }
    }
}

impl JitOpt {
    fn op_type(&self) -> OpType {
        match self {
            JitOpt::List | JitOpt::Get(_) => OpType::Read,
            _ => OpType::Write,
        }
    }

    pub async fn exec(&self, opt: KubidmClientParser) {
        let client = opt.to_client(self.op_type()).await;
        let done = |message: String| opt.output_mode.print_message(message);
        match self {
            JitOpt::Request(request) => {
                match client.jit_access_request(&request.to_request()).await {
                    Ok(access) => {
                        if access.duration_seconds < request.duration {
                            warn!(
                                "The duration was reduced to the maximum of the group, {}s",
                                access.duration_seconds
                            );
                        }
                        print_access(&opt, &[access]);
                    }
                    Err(err) => fail(&opt, "Failed to request just-in-time access", err),
                }
            }
            JitOpt::List => match client.jit_access_list().await {
                Ok(requests) => print_access(&opt, &requests),
                Err(err) => fail(&opt, "Failed to list just-in-time access", err),
            },
            JitOpt::Get(named) => match client.jit_access_get(named.uuid).await {
                Ok(access) => print_access(&opt, &[access]),
                Err(err) => fail(&opt, "Failed to get the request", err),
            },
            JitOpt::Approve(decision) => {
                match client
                    .approval_request_approve(
                        &decision.uuid.to_string(),
                        decision.comment.as_deref(),
                    )
                    .await
                {
                    Ok(()) => done(format!("Request {} approved", decision.uuid)),
                    Err(err) => fail(&opt, "Failed to approve the request", err),
                }
            }
            JitOpt::Reject(decision) => {
                match client
                    .approval_request_reject(
                        &decision.uuid.to_string(),
                        decision.comment.as_deref(),
                    )
                    .await
                {
                    Ok(()) => done(format!("Request {} rejected", decision.uuid)),
                    Err(err) => fail(&opt, "Failed to reject the request", err),
                }
            }
            JitOpt::Cancel(named) => {
                match client
                    .approval_request_cancel(&named.uuid.to_string())
                    .await
                {
                    Ok(()) => done(format!("Request {} cancelled", named.uuid)),
                    Err(err) => fail(&opt, "Failed to cancel the request", err),
                }
            }
            JitOpt::Revoke(named) => match client.jit_access_revoke(named.uuid).await {
                Ok(()) => done(format!("Access {} revoked", named.uuid)),
                Err(err) => fail(&opt, "Failed to revoke the access", err),
            },
        }
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use crate::{JitOpt, KubidmClientOpt, KubidmClientParser};
    use clap::Parser;
    use uuid::Uuid;

    fn parse(args: &[&str]) -> Result<JitOpt, clap::Error> {
        let argv = ["kubidm", "jit"].iter().chain(args.iter());
        KubidmClientParser::try_parse_from(argv).map(|parser| match parser.commands {
            KubidmClientOpt::Jit { commands } => commands,
            other => panic!("parsed as {other:?}"),
        })
    }

    #[test]
    fn jit_request() {
        let Ok(JitOpt::Request(opts)) = parse(&[
            "request",
            "system_admins",
            "--duration",
            "2h",
            "--justification",
            "incident 42",
        ]) else {
            panic!("not a request");
        };
        let request = opts.to_request();
        assert_eq!(request.group, "system_admins");
        assert_eq!(request.duration_seconds, 7200);
        assert_eq!(request.justification, "incident 42");

        // The duration and the justification are required, and the duration is positive.
        assert!(parse(&["request", "system_admins", "--duration", "2h"]).is_err());
        assert!(parse(&["request", "system_admins", "--justification", "why"]).is_err());
        assert!(parse(&[
            "request",
            "system_admins",
            "--duration",
            "0",
            "--justification",
            "why"
        ])
        .is_err());
    }

    #[test]
    fn jit_named_commands() {
        let uuid = Uuid::new_v4();
        for command in ["get", "cancel", "revoke", "approve", "reject", "deny"] {
            let parsed = parse(&[command, &uuid.to_string()]);
            let parsed_uuid = match &parsed {
                Ok(JitOpt::Get(named) | JitOpt::Cancel(named) | JitOpt::Revoke(named)) => {
                    named.uuid
                }
                Ok(JitOpt::Approve(decision) | JitOpt::Reject(decision)) => decision.uuid,
                other => panic!("{command}: {other:?}"),
            };
            assert_eq!(parsed_uuid, uuid);
            assert!(parse(&[command, "not-a-uuid"]).is_err(), "{command}");
        }
        assert!(matches!(parse(&["list"]), Ok(JitOpt::List)));
    }
}
