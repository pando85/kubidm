use crate::common::OpType;
use crate::{
    handle_client_error, ApprovalOpt, ApprovalPolicyCreateOpt, ApprovalPolicyOpt,
    ApprovalRequestCreateOpt, ApprovalRequestOpt, KubidmClientParser,
};
use kubidm_client::{ClientError, KubidmClient};
use kubidm_proto::v1::{
    ApprovalOperationType, ApprovalPattern, ApprovalPolicyCreateRequest, ApprovalRequest,
    ApprovalRequestCreateRequest, ApprovalRequestState,
};
use std::collections::BTreeMap;

impl ApprovalOpt {
    /// Listing and reading only need a read-only session, everything else changes state.
    fn op_type(&self) -> OpType {
        match self {
            ApprovalOpt::Policy {
                commands: ApprovalPolicyOpt::List | ApprovalPolicyOpt::Get(_),
            }
            | ApprovalOpt::Request {
                commands: ApprovalRequestOpt::List { .. } | ApprovalRequestOpt::Get(_),
            } => OpType::Read,
            _ => OpType::Write,
        }
    }

    pub async fn exec(&self, opt: KubidmClientParser) {
        let client = opt.to_client(self.op_type()).await;
        match self {
            ApprovalOpt::Policy { commands } => commands.exec(&opt, &client).await,
            ApprovalOpt::Request { commands } => commands.exec(&opt, &client).await,
        }
    }
}

/// Report a failed request and exit non zero, so that scripts see the failure.
pub(crate) fn fail(opt: &KubidmClientParser, context: &str, err: ClientError) -> ! {
    error!("{context}");
    handle_client_error(err, opt.output_mode);
    std::process::exit(1)
}

/// Report invalid arguments and exit non zero.
fn invalid(message: &str) -> ! {
    error!("{message}");
    std::process::exit(1)
}

/// Parse every value, refusing the whole list if one of them is invalid: silently dropping
/// an approver would change the quorum of the policy.
fn parse_all<T: std::str::FromStr>(values: &[String], what: &str) -> Result<Vec<T>, String> {
    values
        .iter()
        .map(|value| {
            value
                .parse::<T>()
                .map_err(|_| format!("Invalid {what}: {value}"))
        })
        .collect()
}

impl ApprovalPolicyCreateOpt {
    /// The request to send, or why the arguments are invalid.
    pub(crate) fn to_request(&self) -> Result<ApprovalPolicyCreateRequest, String> {
        let operation_types: Vec<ApprovalOperationType> =
            parse_all(&self.operation_types, "operation type")?;
        if operation_types.is_empty() {
            return Err("At least one --operation-type is required".to_string());
        }
        let approvers: Vec<uuid::Uuid> = parse_all(&self.approvers, "approver uuid")?;
        if approvers.is_empty() {
            return Err("At least one --approver uuid is required".to_string());
        }
        let backup_approvers: Vec<uuid::Uuid> =
            parse_all(&self.backup_approvers, "backup approver uuid")?;
        let pattern = self.pattern.parse::<ApprovalPattern>().map_err(|_| {
            format!(
                "Invalid pattern: {}. Must be 'any_one', 'majority', or 'all'",
                self.pattern
            )
        })?;

        Ok(ApprovalPolicyCreateRequest {
            name: self.name.clone(),
            description: self.description.clone(),
            operation_types,
            approvers,
            backup_approvers,
            pattern,
            timeout_seconds: self.timeout_seconds,
            escalation_timeout_seconds: self.escalation_timeout_seconds,
            target_groups: parse_all(&self.target_groups, "target group uuid")?,
        })
    }
}

impl ApprovalRequestCreateOpt {
    /// The request to send, or why the arguments are invalid.
    pub(crate) fn to_request(&self) -> Result<ApprovalRequestCreateRequest, String> {
        let operation_type = self
            .operation
            .parse::<ApprovalOperationType>()
            .map_err(|_| format!("Invalid operation type: {}", self.operation))?;
        let operation_details = match self.details.as_deref() {
            Some(details) => {
                serde_json::from_str::<BTreeMap<String, String>>(details).map_err(|e| {
                    format!("Invalid --details, expected a JSON object of string values: {e}")
                })?
            }
            None => BTreeMap::new(),
        };
        Ok(ApprovalRequestCreateRequest {
            policy_name: self.policy.clone(),
            operation_type,
            target: self.target.clone(),
            operation_details,
        })
    }
}

/// The state filter of `request list`. An unknown state is an error, rather than a filter
/// that is silently dropped (which would list every request).
pub(crate) fn parse_state_filter(
    state: Option<&str>,
) -> Result<Option<ApprovalRequestState>, String> {
    state
        .map(|state| {
            state
                .parse::<ApprovalRequestState>()
                .map_err(|_| format!("Unknown state: {state}"))
        })
        .transpose()
}

impl ApprovalPolicyOpt {
    pub async fn exec(&self, opt: &KubidmClientParser, client: &KubidmClient) {
        match self {
            ApprovalPolicyOpt::List => {
                let policies = match client.approval_policy_list().await {
                    Ok(p) => p,
                    Err(e) => fail(opt, "Failed to list approval policies", e),
                };

                if policies.is_empty() {
                    println!("No approval policies configured");
                    return;
                }

                for policy in policies {
                    println!("Policy: {} ({})", policy.name, policy.uuid);
                    if let Some(desc) = &policy.description {
                        println!("  Description: {}", desc);
                    }
                    println!("  Enabled: {}", policy.enabled);
                    println!("  Pattern: {}", policy.pattern);
                    println!("  Timeout: {}s", policy.timeout_seconds);
                    println!("  Operations: {:?}", policy.operation_types);
                    println!("  Approvers: {:?}", policy.approvers);
                    if !policy.backup_approvers.is_empty() {
                        println!("  Backup Approvers: {:?}", policy.backup_approvers);
                    }
                    if !policy.target_groups.is_empty() {
                        println!("  Target Groups: {:?}", policy.target_groups);
                    }
                    for warning in &policy.warnings {
                        println!("  Warning: {warning}");
                    }
                    println!();
                }
            }
            ApprovalPolicyOpt::Get(named) => {
                let policy = match client.approval_policy_get(&named.name).await {
                    Ok(p) => p,
                    Err(e) => fail(
                        opt,
                        &format!("Failed to get approval policy '{}'", named.name),
                        e,
                    ),
                };

                println!("Policy: {} ({})", policy.name, policy.uuid);
                if let Some(desc) = &policy.description {
                    println!("Description: {}", desc);
                }
                println!("Enabled: {}", policy.enabled);
                println!("Pattern: {}", policy.pattern);
                println!("Timeout: {}s", policy.timeout_seconds);
                if let Some(esc_timeout) = policy.escalation_timeout_seconds {
                    println!("Escalation Timeout: {}s", esc_timeout);
                }
                println!("Operations: {:?}", policy.operation_types);
                println!("Approvers: {:?}", policy.approvers);
                println!("Backup Approvers: {:?}", policy.backup_approvers);
                println!("Target Groups: {:?}", policy.target_groups);
                for warning in &policy.warnings {
                    println!("Warning: {warning}");
                }
            }
            ApprovalPolicyOpt::Create(opts) => {
                let request = opts.to_request().unwrap_or_else(|e| invalid(&e));

                match client.approval_policy_create(&request).await {
                    Ok(_) => {
                        println!("Approval policy '{}' created successfully", opts.name);
                        warn_policy(client, &opts.name).await;
                    }
                    Err(e) => fail(
                        opt,
                        &format!("Failed to create approval policy '{}'", opts.name),
                        e,
                    ),
                }
            }
            ApprovalPolicyOpt::Delete(named) => {
                match client.approval_policy_delete(&named.name).await {
                    Ok(_) => println!("Approval policy '{}' deleted successfully", named.name),
                    Err(e) => fail(
                        opt,
                        &format!("Failed to delete approval policy '{}'", named.name),
                        e,
                    ),
                }
            }
            ApprovalPolicyOpt::Enable(named) => {
                match client.approval_policy_enable(&named.name).await {
                    Ok(_) => {
                        println!("Approval policy '{}' enabled successfully", named.name);
                        warn_policy(client, &named.name).await;
                    }
                    Err(e) => fail(
                        opt,
                        &format!("Failed to enable approval policy '{}'", named.name),
                        e,
                    ),
                }
            }
            ApprovalPolicyOpt::Disable(named) => {
                match client.approval_policy_disable(&named.name).await {
                    Ok(_) => println!("Approval policy '{}' disabled successfully", named.name),
                    Err(e) => fail(
                        opt,
                        &format!("Failed to disable approval policy '{}'", named.name),
                        e,
                    ),
                }
            }
        }
    }
}

/// Kubidm: print what the server warns about in the enabled policy `name`, and warn when it
/// covers an operation type that another enabled policy covers too: a request under either
/// is then accepted.
async fn warn_policy(client: &KubidmClient, name: &str) {
    let Ok(policies) = client.approval_policy_list().await else {
        return;
    };
    let enabled: Vec<_> = policies.iter().filter(|p| p.enabled).collect();
    let Some(policy) = enabled.iter().find(|p| p.name == name) else {
        return;
    };
    for warning in &policy.warnings {
        warn!("Warning: {warning}");
    }
    for operation_type in &policy.operation_types {
        // The server never leaves a choice of policy for just-in-time access.
        if *operation_type == ApprovalOperationType::GroupMembershipJustInTime {
            continue;
        }
        let others: Vec<&str> = enabled
            .iter()
            .filter(|p| p.name != name && p.operation_types.contains(operation_type))
            .map(|p| p.name.as_str())
            .collect();
        if !others.is_empty() {
            warn!(
                "Warning: {} is also covered by the enabled policies {:?}; a request under any of them is accepted",
                operation_type, others
            );
        }
    }
}

fn print_operation_member(req: &ApprovalRequest, indent: &str) {
    if let Some(member) = &req.operation_member {
        println!(
            "{indent}Member: {} ({}) classes: {}{}",
            member.name.as_deref().unwrap_or("<no name>"),
            member.uuid,
            member.classes.join(", "),
            member
                .member_count
                .map(|count| format!(", {count} direct members"))
                .unwrap_or_default()
        );
        if let Some(approved) = &member.approved_members {
            println!(
                "{indent}Nested members when requested ({}): {}",
                approved.len(),
                approved
                    .iter()
                    .map(|uuid| uuid.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        if member.members_changed == Some(true) {
            println!(
                "{indent}Warning: the member's nested members changed since the request was created, it can not be executed"
            );
        }
    }
}

/// Shown in place of the policy, target or requester of a request once it is deleted.
const DELETED: &str = "<deleted>";

fn display_uuid(uuid: Option<uuid::Uuid>) -> String {
    uuid.map(|u| u.to_string())
        .unwrap_or_else(|| DELETED.to_string())
}

impl ApprovalRequestOpt {
    pub async fn exec(&self, opt: &KubidmClientParser, client: &KubidmClient) {
        match self {
            ApprovalRequestOpt::List { state } => {
                let filter_state =
                    parse_state_filter(state.as_deref()).unwrap_or_else(|e| invalid(&e));

                let requests = match client.approval_request_list(filter_state).await {
                    Ok(r) => r,
                    Err(e) => fail(opt, "Failed to list approval requests", e),
                };

                if requests.is_empty() {
                    println!("No approval requests found");
                    return;
                }

                for req in requests {
                    println!("Request: {} ({})", req.uuid, req.state);
                    println!(
                        "  Policy: {} ({})",
                        req.policy_name.as_deref().unwrap_or(DELETED),
                        display_uuid(req.policy_uuid)
                    );
                    println!("  Operation: {}", req.operation_type);
                    println!(
                        "  Target: {} ({})",
                        req.target_spn,
                        display_uuid(req.target_uuid)
                    );
                    println!(
                        "  Requestor: {} ({})",
                        req.requestor_spn,
                        display_uuid(req.requestor_uuid)
                    );
                    println!("  Created: {:?}", req.created_at);
                    if let Some(exp) = req.expires_at {
                        println!("  Expires: {:?}", exp);
                    }
                    print_operation_member(&req, "  ");
                    println!("  Escalation Level: {}", req.escalation_level);
                    let approve_count = req
                        .decisions
                        .iter()
                        .filter(|d| d.action == kubidm_proto::v1::ApprovalDecisionAction::Approve)
                        .count();
                    let reject_count = req
                        .decisions
                        .iter()
                        .filter(|d| d.action == kubidm_proto::v1::ApprovalDecisionAction::Reject)
                        .count();
                    println!(
                        "  Decisions: {} approve, {} reject",
                        approve_count, reject_count
                    );
                    println!();
                }
            }
            ApprovalRequestOpt::Get(named) => {
                let req = match client.approval_request_get(&named.uuid).await {
                    Ok(r) => r,
                    Err(e) => fail(
                        opt,
                        &format!("Failed to get approval request '{}'", named.uuid),
                        e,
                    ),
                };

                println!("Request: {} ({})", req.uuid, req.state);
                println!(
                    "Policy: {} ({})",
                    req.policy_name.as_deref().unwrap_or(DELETED),
                    display_uuid(req.policy_uuid)
                );
                println!("Operation: {}", req.operation_type);
                println!(
                    "Target: {} ({})",
                    req.target_spn,
                    display_uuid(req.target_uuid)
                );
                println!(
                    "Requestor: {} ({})",
                    req.requestor_spn,
                    display_uuid(req.requestor_uuid)
                );
                println!("Created: {:?}", req.created_at);
                if let Some(exp) = req.expires_at {
                    println!("Expires: {:?}", exp);
                }
                println!("Escalation Level: {}", req.escalation_level);
                println!("Required Decisions: {}", req.required_decisions);
                println!("Operation Details: {:?}", req.operation_details);
                print_operation_member(&req, "");
                println!("Decisions:");
                for dec in &req.decisions {
                    println!(
                        "  - {} ({}): {:?} at {:?}",
                        dec.approver_spn, dec.approver_uuid, dec.action, dec.decision_time
                    );
                    if let Some(c) = &dec.comment {
                        println!("    Comment: {}", c);
                    }
                }
            }
            ApprovalRequestOpt::Create(opts) => {
                let request = opts.to_request().unwrap_or_else(|e| invalid(&e));

                match client.approval_request_create(&request).await {
                    Ok(uuid) => println!("Approval request {} created successfully", uuid),
                    Err(e) => fail(opt, "Failed to create approval request", e),
                }
            }
            ApprovalRequestOpt::Approve(opts) => {
                match client
                    .approval_request_approve(&opts.uuid, opts.comment.as_deref())
                    .await
                {
                    Ok(_) => println!("Approval request '{}' approved successfully", opts.uuid),
                    Err(e) => fail(
                        opt,
                        &format!("Failed to approve request '{}'", opts.uuid),
                        e,
                    ),
                }
            }
            ApprovalRequestOpt::Reject(opts) => {
                match client
                    .approval_request_reject(&opts.uuid, opts.comment.as_deref())
                    .await
                {
                    Ok(_) => println!("Approval request '{}' rejected successfully", opts.uuid),
                    Err(e) => fail(opt, &format!("Failed to reject request '{}'", opts.uuid), e),
                }
            }
            ApprovalRequestOpt::Cancel(named) => {
                match client.approval_request_cancel(&named.uuid).await {
                    Ok(_) => println!("Approval request '{}' cancelled successfully", named.uuid),
                    Err(e) => fail(
                        opt,
                        &format!("Failed to cancel request '{}'", named.uuid),
                        e,
                    ),
                }
            }
            ApprovalRequestOpt::Execute(named) => {
                match client.approval_request_execute(&named.uuid).await {
                    Ok(_) => println!("Approval request '{}' executed successfully", named.uuid),
                    Err(e) => fail(
                        opt,
                        &format!("Failed to execute request '{}'", named.uuid),
                        e,
                    ),
                }
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::parse_state_filter;
    use crate::common::OpType;
    use crate::{
        ApprovalOpt, ApprovalPolicyOpt, ApprovalRequestOpt, KubidmClientOpt, KubidmClientParser,
        SystemOpt,
    };
    use clap::Parser;
    use kubidm_proto::v1::{ApprovalOperationType, ApprovalPattern, ApprovalRequestState};
    use std::collections::BTreeMap;
    use uuid::Uuid;

    const APPROVER: &str = "00000000-0000-0000-0000-00000000000a";
    const BACKUP: &str = "00000000-0000-0000-0000-00000000000b";

    fn parse(args: &[&str]) -> Result<ApprovalOpt, clap::Error> {
        let argv = ["kubidm", "system", "approval"].iter().chain(args.iter());
        KubidmClientParser::try_parse_from(argv).map(|parser| match parser.commands {
            KubidmClientOpt::System {
                commands: SystemOpt::Approval { commands },
            } => commands,
            other => panic!("parsed as {other:?}"),
        })
    }

    fn policy(args: &[&str]) -> ApprovalPolicyOpt {
        match parse(args) {
            Ok(ApprovalOpt::Policy { commands }) => commands,
            other => panic!("{other:?}"),
        }
    }

    fn request(args: &[&str]) -> ApprovalRequestOpt {
        match parse(args) {
            Ok(ApprovalOpt::Request { commands }) => commands,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn approval_policy_create() {
        let ApprovalPolicyOpt::Create(opts) = policy(&[
            "policy",
            "create",
            "admins_gate",
            "--description",
            "Gate the admins",
            "--operation-type",
            "group_membership_high_privilege",
            "--operation-type",
            "privilege-grant",
            "-a",
            APPROVER,
            "--approver",
            BACKUP,
            "--backup-approver",
            BACKUP,
            "--pattern",
            "majority",
            "-T",
            "600",
            "--escalation-timeout",
            "60",
        ]) else {
            panic!("not a create");
        };
        let request = opts.to_request().expect("valid arguments");
        assert_eq!(request.name, "admins_gate");
        assert_eq!(request.description.as_deref(), Some("Gate the admins"));
        assert_eq!(
            request.operation_types,
            vec![
                ApprovalOperationType::GroupMembershipHighPrivilege,
                ApprovalOperationType::PrivilegeGrant
            ]
        );
        let approver = Uuid::parse_str(APPROVER).expect("uuid");
        let backup = Uuid::parse_str(BACKUP).expect("uuid");
        assert_eq!(request.approvers, vec![approver, backup]);
        assert_eq!(request.backup_approvers, vec![backup]);
        assert_eq!(request.pattern, ApprovalPattern::Majority);
        assert_eq!(request.timeout_seconds, 600);
        assert_eq!(request.escalation_timeout_seconds, Some(60));
        assert!(request.target_groups.is_empty());

        // The groups it decides on.
        let ApprovalPolicyOpt::Create(opts) = policy(&[
            "policy",
            "create",
            "p",
            "--operation-type",
            "group_membership_just_in_time",
            "-a",
            APPROVER,
            "--target-group",
            BACKUP,
        ]) else {
            panic!("not a create");
        };
        let request = opts.to_request().expect("valid arguments");
        assert_eq!(request.target_groups, vec![backup]);

        // The defaults.
        let ApprovalPolicyOpt::Create(opts) = policy(&[
            "policy",
            "create",
            "p",
            "--operation-type",
            "privilege_grant",
            "-a",
            APPROVER,
        ]) else {
            panic!("not a create");
        };
        let request = opts.to_request().expect("valid arguments");
        assert_eq!(request.pattern, ApprovalPattern::AnyOne);
        assert_eq!(request.timeout_seconds, 3600);
        assert_eq!(request.escalation_timeout_seconds, None);
        assert!(request.backup_approvers.is_empty());

        // The timeouts are numbers, and the name is required.
        assert!(parse(&["policy", "create", "p", "-T", "an hour"]).is_err());
        assert!(parse(&["policy", "create", "p", "--escalation-timeout", "-1"]).is_err());
        assert!(parse(&["policy", "create"]).is_err());
    }

    /// An invalid value is refused rather than dropped: dropping an approver would change
    /// the quorum of the policy, and dropping an operation type what it gates.
    #[test]
    fn approval_policy_create_refuses_invalid_values() {
        let base = ["policy", "create", "p"];
        let invalid: [&[&str]; 8] = [
            // No operation type, or no approver.
            &["-a", APPROVER],
            &["--operation-type", "privilege_grant"],
            &[
                "--operation-type",
                "privilege_grant",
                "-a",
                APPROVER,
                "--operation-type",
                "no_such_operation",
            ],
            // An approver given by name, next to a valid one.
            &[
                "--operation-type",
                "privilege_grant",
                "-a",
                APPROVER,
                "-a",
                "alice",
            ],
            &[
                "--operation-type",
                "privilege_grant",
                "-a",
                APPROVER,
                "--backup-approver",
                "bob",
            ],
            &[
                "--operation-type",
                "privilege_grant",
                "-a",
                APPROVER,
                "--pattern",
                "most",
            ],
            &["--operation-type", "privilege_grant", "-a", "not-a-uuid"],
            &[
                "--operation-type",
                "group_membership_just_in_time",
                "-a",
                APPROVER,
                "--target-group",
                "system_admins",
            ],
        ];
        for extra in invalid {
            let args: Vec<&str> = base.iter().chain(extra.iter()).copied().collect();
            let ApprovalPolicyOpt::Create(opts) = policy(&args) else {
                panic!("not a create");
            };
            assert!(opts.to_request().is_err(), "{args:?}");
        }
    }

    #[test]
    fn approval_policy_named_commands() {
        assert!(matches!(
            policy(&["policy", "list"]),
            ApprovalPolicyOpt::List
        ));
        for command in ["get", "delete", "enable", "disable"] {
            let parsed = policy(&["policy", command, "admins_gate"]);
            let name = match &parsed {
                ApprovalPolicyOpt::Get(named)
                | ApprovalPolicyOpt::Delete(named)
                | ApprovalPolicyOpt::Enable(named)
                | ApprovalPolicyOpt::Disable(named) => &named.name,
                other => panic!("{command}: {other:?}"),
            };
            assert_eq!(name, "admins_gate");
            assert!(parse(&["policy", command]).is_err(), "{command}");
        }
    }

    #[test]
    fn approval_request_create() {
        let member = Uuid::new_v4().to_string();
        let details = format!(r#"{{"member": "{member}"}}"#);
        let ApprovalRequestOpt::Create(opts) = request(&[
            "request",
            "create",
            "--policy",
            "admins_gate",
            "--operation",
            "group_membership_high_privilege",
            "--target",
            "idm_admins",
            "--details",
            &details,
        ]) else {
            panic!("not a create");
        };
        let create = opts.to_request().expect("valid arguments");
        assert_eq!(create.policy_name, "admins_gate");
        assert_eq!(
            create.operation_type,
            ApprovalOperationType::GroupMembershipHighPrivilege
        );
        assert_eq!(create.target, "idm_admins");
        assert_eq!(
            create.operation_details,
            BTreeMap::from([("member".to_string(), member)])
        );

        // Without details.
        let ApprovalRequestOpt::Create(opts) = request(&[
            "request",
            "create",
            "--policy",
            "p",
            "--operation",
            "privilege_grant",
            "--target",
            "alice",
        ]) else {
            panic!("not a create");
        };
        assert!(opts
            .to_request()
            .expect("valid arguments")
            .operation_details
            .is_empty());

        // Invalid operation types and details are refused.
        for (operation, details) in [
            ("no_such_operation", r#"{"member": "x"}"#),
            ("privilege_grant", "member=x"),
            ("privilege_grant", r#"{"member": 1}"#),
            ("privilege_grant", r#"["member"]"#),
        ] {
            let ApprovalRequestOpt::Create(opts) = request(&[
                "request",
                "create",
                "--policy",
                "p",
                "--operation",
                operation,
                "--target",
                "alice",
                "--details",
                details,
            ]) else {
                panic!("not a create");
            };
            assert!(opts.to_request().is_err(), "{operation} {details}");
        }
        // Policy, operation and target are required.
        assert!(parse(&["request", "create", "--policy", "p", "--operation", "x"]).is_err());
        assert!(parse(&["request", "create", "--target", "t", "--operation", "x"]).is_err());
        assert!(parse(&["request", "create", "--policy", "p", "--target", "t"]).is_err());
    }

    #[test]
    fn approval_request_decisions() {
        let uuid = Uuid::new_v4().to_string();
        match request(&["request", "approve", &uuid, "--comment", "fine"]) {
            ApprovalRequestOpt::Approve(decision) => {
                assert_eq!(decision.uuid, uuid);
                assert_eq!(decision.comment.as_deref(), Some("fine"));
            }
            other => panic!("{other:?}"),
        }
        match request(&["request", "reject", &uuid, "-c", "no"]) {
            ApprovalRequestOpt::Reject(decision) => {
                assert_eq!(decision.uuid, uuid);
                assert_eq!(decision.comment.as_deref(), Some("no"));
            }
            other => panic!("{other:?}"),
        }
        match request(&["request", "approve", &uuid]) {
            ApprovalRequestOpt::Approve(decision) => assert_eq!(decision.comment, None),
            other => panic!("{other:?}"),
        }
        for command in ["get", "cancel", "execute"] {
            let parsed = request(&["request", command, &uuid]);
            let named = match &parsed {
                ApprovalRequestOpt::Get(named)
                | ApprovalRequestOpt::Cancel(named)
                | ApprovalRequestOpt::Execute(named) => named,
                other => panic!("{command}: {other:?}"),
            };
            assert_eq!(named.uuid, uuid);
        }
        for command in ["get", "approve", "reject", "cancel", "execute"] {
            assert!(parse(&["request", command]).is_err(), "{command}");
        }
    }

    #[test]
    fn approval_request_list_state() {
        match request(&["request", "list"]) {
            ApprovalRequestOpt::List { state } => assert_eq!(state, None),
            other => panic!("{other:?}"),
        }
        match request(&["request", "list", "--state", "pending"]) {
            ApprovalRequestOpt::List { state } => assert_eq!(
                parse_state_filter(state.as_deref()),
                Ok(Some(ApprovalRequestState::Pending))
            ),
            other => panic!("{other:?}"),
        }
        assert_eq!(parse_state_filter(None), Ok(None));
        assert_eq!(
            parse_state_filter(Some("Consumed")),
            Ok(Some(ApprovalRequestState::Consumed))
        );
        // An unknown state is an error, not a filter that is silently dropped.
        assert!(parse_state_filter(Some("pnding")).is_err());
    }

    /// Reading needs no privileged session, deciding does.
    #[test]
    fn approval_op_type() {
        let uuid = Uuid::new_v4().to_string();
        for args in [
            vec!["policy", "list"],
            vec!["policy", "get", "p"],
            vec!["request", "list"],
            vec!["request", "get", &uuid],
        ] {
            let opt = parse(&args).expect("valid arguments");
            assert!(matches!(opt.op_type(), OpType::Read), "{args:?}");
        }
        for args in [
            vec!["policy", "delete", "p"],
            vec!["policy", "disable", "p"],
            vec!["request", "approve", &uuid],
            vec!["request", "cancel", &uuid],
            vec!["request", "execute", &uuid],
        ] {
            let opt = parse(&args).expect("valid arguments");
            assert!(matches!(opt.op_type(), OpType::Write), "{args:?}");
        }
    }
}
