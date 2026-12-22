//! Kubidm: access reviews, the periodic recertification of group members.

use crate::{
    handle_client_error, AccessReviewCreateOpt, AccessReviewDecideOpt, AccessReviewOpt,
    AccessReviewRunOpt, KubidmClientParser, OpType, OutputMode,
};
use kubidm_proto::v1::{
    AccessReview, AccessReviewAction, AccessReviewCreateRequest, AccessReviewDecision,
    AccessReviewMember, AccessReviewMemberDecision, AccessReviewPrincipal, AccessReviewRun,
    AccessReviewRunSummary,
};
use serde::Serialize;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

const DAY_SECS: u32 = 86400;

fn show_time(time: OffsetDateTime) -> String {
    time.format(&Rfc3339).unwrap_or_else(|_| time.to_string())
}

fn show(principal: &AccessReviewPrincipal) -> String {
    principal
        .spn
        .clone()
        .unwrap_or_else(|| principal.uuid.to_string())
}

fn show_all(principals: &[AccessReviewPrincipal]) -> String {
    principals.iter().map(show).collect::<Vec<_>>().join(", ")
}

/// Print `value` as JSON, or as text with `text`.
fn print<T: Serialize>(output_mode: OutputMode, value: &T, text: impl FnOnce(&T)) {
    match output_mode {
        OutputMode::Json => match serde_json::to_string(value) {
            Ok(json) => println!("{json}"),
            Err(err) => {
                error!(?err, "Unable to serialise the response");
                std::process::exit(1);
            }
        },
        OutputMode::Text => text(value),
    }
}

fn print_summary(run: &AccessReviewRunSummary) {
    println!("run: {}", run.uuid);
    println!("review: {}", run.review_name);
    println!("group: {}", show(&run.group));
    println!("state: {}", run.state);
    if let Some(reason) = &run.cancel_reason {
        println!("cancelled because: {reason}");
    }
    println!("start: {}", show_time(run.start));
    println!("deadline: {}", show_time(run.deadline));
    if let Some(finished) = run.finished {
        println!("finished: {}", show_time(finished));
    }
    println!("undecided members: {}", run.undecided);
    println!("decided: {} of {}", run.decided_count, run.member_count);
}

/// How a member is a member, in words.
pub(crate) fn describe_membership(member: &AccessReviewMember) -> String {
    let mut parts = vec![member.kind.to_string()];
    if let Some(count) = member.nested_members {
        parts.push(format!("{count} direct members"));
    }
    if member.by_rule {
        parts.push("by rule".to_string());
    }
    if let Some(from) = member.valid_from {
        parts.push(format!("from {}", show_time(from)));
    }
    if let Some(until) = member.valid_until {
        parts.push(format!("time-bounded until {}", show_time(until)));
    }
    if member.assigned && (member.by_rule || member.valid_until.is_some()) {
        parts.push("also assigned permanently".to_string());
    }
    if !member.also_through.is_empty() {
        parts.push(format!("also through {}", show_all(&member.also_through)));
    }
    parts.join(", ")
}

fn describe_decision(decision: &AccessReviewDecision) -> String {
    format!(
        "{} by {} at {}{}",
        decision.action,
        show(&decision.reviewer),
        show_time(decision.time),
        decision
            .reason
            .as_ref()
            .map(|reason| format!(": {reason}"))
            .unwrap_or_default()
    )
}

fn print_member(member: &AccessReviewMember) {
    println!(
        "- {} ({})",
        member.spn.as_deref().unwrap_or("<deleted>"),
        member.uuid
    );
    println!("    {}", describe_membership(member));
    match &member.decision {
        Some(decision) => println!("    decision: {}", describe_decision(decision)),
        None => println!("    decision: none"),
    }
    if let Some(decision) = &member.void_decision {
        println!(
            "    did not count, as the reviewer could not decide any more: {}",
            describe_decision(decision)
        );
    }
    if let Some(outcome) = member.outcome {
        println!("    outcome: {outcome}");
    }
    match (member.blocker, member.outcome) {
        (Some(blocker), Some(_)) => println!("    because: {blocker}"),
        (Some(blocker), None) => println!("    a removal can not take effect: {blocker}"),
        (None, _) => {}
    }
}

fn print_run(run: &AccessReviewRun) {
    print_summary(&run.summary);
    println!("reviewers: {}", show_all(&run.reviewers));
    if let Some(added) = run.added_since_start.filter(|added| *added > 0) {
        println!("members added since the start, not reviewed: {added}");
    }
    if run.late_decisions > 0 {
        println!(
            "WARNING: {} submissions arrived after the run was closed and were not applied",
            run.late_decisions
        );
    }
    println!("members:");
    for member in &run.members {
        print_member(member);
    }
}

fn print_review(review: &AccessReview) {
    println!("name: {}", review.name);
    println!("uuid: {}", review.uuid);
    if let Some(description) = &review.description {
        println!("description: {description}");
    }
    println!("group: {}", show(&review.group));
    println!("reviewers: {}", show_all(&review.reviewers));
    println!("duration: {}s", review.duration_secs);
    if let Some(repeat) = review.repeat_secs {
        println!("repeats every: {repeat}s");
    }
    println!("undecided members: {}", review.undecided);
    println!("created by: {}", show(&review.created_by));
    match review.next_start {
        Some(next) => println!("next start: {}", show_time(next)),
        None => println!("next start: none"),
    }
    for run in &review.runs {
        println!(
            "run: {} {} from {} to {}, {} of {} decided",
            run.uuid,
            run.state,
            show_time(run.start),
            show_time(run.deadline),
            run.decided_count,
            run.member_count
        );
    }
}

impl AccessReviewCreateOpt {
    /// The request to send, or why the arguments are invalid.
    pub(crate) fn to_request(&self) -> Result<AccessReviewCreateRequest, String> {
        let start = self
            .start
            .as_deref()
            .map(|start| {
                OffsetDateTime::parse(start, &Rfc3339)
                    .map_err(|err| format!("Invalid --start, expected an RFC 3339 time: {err}"))
            })
            .transpose()?;
        Ok(AccessReviewCreateRequest {
            name: self.name.clone(),
            description: self.description.clone(),
            group: self.group.clone(),
            reviewers: self.reviewers.clone(),
            start,
            duration_secs: self.duration_days.saturating_mul(DAY_SECS),
            repeat_secs: self.repeat_days.map(|days| days.saturating_mul(DAY_SECS)),
            // Clap only accepts these two.
            undecided: if self.undecided == "remove" {
                AccessReviewAction::Remove
            } else {
                AccessReviewAction::Keep
            },
        })
    }
}

async fn decide(
    opt: KubidmClientParser,
    decide_opt: &AccessReviewDecideOpt,
    action: AccessReviewAction,
) {
    let decisions = decide_opt
        .members
        .iter()
        .map(|member| AccessReviewMemberDecision {
            member: member.clone(),
            action,
            reason: decide_opt.reason.clone(),
        })
        .collect();
    let client = opt.to_client(OpType::Write).await;
    match client
        .access_review_run_decide(decide_opt.run, decisions)
        .await
    {
        Ok(()) => opt.output_mode.print_message(format!(
            "Recorded {action} for {}",
            decide_opt.members.join(", ")
        )),
        Err(e) => handle_client_error(e, opt.output_mode),
    }
}

impl AccessReviewOpt {
    pub async fn exec(&self, opt: KubidmClientParser) {
        match self {
            AccessReviewOpt::List => {
                let client = opt.to_client(OpType::Read).await;
                match client.access_review_list().await {
                    Ok(reviews) => print(opt.output_mode, &reviews, |reviews| {
                        if reviews.is_empty() {
                            println!("No access reviews");
                        }
                        for review in reviews {
                            print_review(review);
                            println!();
                        }
                    }),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            AccessReviewOpt::Get(named) => {
                let client = opt.to_client(OpType::Read).await;
                match client.access_review_get(&named.name).await {
                    Ok(review) => print(opt.output_mode, &review, print_review),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            AccessReviewOpt::Create(create) => {
                let request = create.to_request().unwrap_or_else(|message| {
                    error!("{message}");
                    std::process::exit(1)
                });
                let client = opt.to_client(OpType::Write).await;
                match client.access_review_create(&request).await {
                    Ok(uuid) => opt
                        .output_mode
                        .print_message(format!("Created access review {} ({uuid})", create.name)),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            AccessReviewOpt::Delete(named) => {
                let client = opt.to_client(OpType::Write).await;
                match client.access_review_delete(&named.name).await {
                    Ok(()) => opt
                        .output_mode
                        .print_message(format!("Deleted access review {}", named.name)),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            AccessReviewOpt::Run { commands } => match commands {
                AccessReviewRunOpt::List => {
                    let client = opt.to_client(OpType::Read).await;
                    match client.access_review_run_list().await {
                        Ok(runs) => print(opt.output_mode, &runs, |runs| {
                            if runs.is_empty() {
                                println!("No access review runs");
                            }
                            for run in runs {
                                print_summary(run);
                                println!();
                            }
                        }),
                        Err(e) => handle_client_error(e, opt.output_mode),
                    }
                }
                AccessReviewRunOpt::Get(named) => {
                    let client = opt.to_client(OpType::Read).await;
                    match client.access_review_run_get(named.run).await {
                        Ok(run) => print(opt.output_mode, &run, print_run),
                        Err(e) => handle_client_error(e, opt.output_mode),
                    }
                }
                AccessReviewRunOpt::Keep(decide_opt) => {
                    decide(opt, decide_opt, AccessReviewAction::Keep).await
                }
                AccessReviewRunOpt::Remove(decide_opt) => {
                    decide(opt, decide_opt, AccessReviewAction::Remove).await
                }
                AccessReviewRunOpt::Cancel(named) => {
                    let client = opt.to_client(OpType::Write).await;
                    match client.access_review_run_cancel(named.run).await {
                        Ok(()) => opt
                            .output_mode
                            .print_message(format!("Cancelled run {}", named.run)),
                        Err(e) => handle_client_error(e, opt.output_mode),
                    }
                }
            },
        }
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use crate::{AccessReviewOpt, AccessReviewRunOpt, KubidmClientOpt, KubidmClientParser};
    use clap::Parser;
    use kubidm_proto::v1::AccessReviewAction;

    fn parse(args: &[&str]) -> Result<AccessReviewOpt, clap::Error> {
        let argv = ["kubidm", "access-review"].iter().chain(args.iter());
        KubidmClientParser::try_parse_from(argv).map(|parser| match parser.commands {
            KubidmClientOpt::AccessReview { commands } => commands,
            other => panic!("parsed as {other:?}"),
        })
    }

    fn create(args: &[&str]) -> Result<crate::AccessReviewCreateOpt, clap::Error> {
        let base = [
            "create",
            "vpn",
            "--group",
            "vpn_users",
            "--reviewer",
            "alice",
        ];
        let argv: Vec<&str> = base.iter().chain(args.iter()).copied().collect();
        parse(&argv).map(|opt| match opt {
            AccessReviewOpt::Create(create) => create,
            other => panic!("parsed as {other:?}"),
        })
    }

    #[test]
    fn test_access_review_create_parse() {
        let request = create(&[])
            .expect("defaults")
            .to_request()
            .expect("request");
        assert_eq!(request.undecided, AccessReviewAction::Keep);
        assert_eq!(request.duration_secs, 14 * 86400);
        assert_eq!((request.start, request.repeat_secs), (None, None));

        let request = create(&[
            "--reviewer",
            "bob",
            "--undecided",
            "remove",
            "--repeat-days",
            "90",
            "--start",
            "2027-01-01T09:00:00Z",
        ])
        .expect("options")
        .to_request()
        .expect("request");
        assert_eq!(request.reviewers, ["alice", "bob"]);
        assert_eq!(request.undecided, AccessReviewAction::Remove);
        assert_eq!(request.repeat_secs, Some(90 * 86400));
        assert!(request.start.is_some());

        assert!(create(&["--undecided", "maybe"]).is_err());
        assert!(create(&["--duration-days", "0"]).is_err());
        assert!(create(&["--start", "tomorrow"])
            .expect("parsed")
            .to_request()
            .is_err());
        assert!(parse(&["create", "vpn", "--group", "vpn_users"]).is_err());
    }

    #[test]
    fn test_access_review_run_parse() {
        let run = "11111111-1111-4111-8111-111111111111";
        match parse(&["run", "remove", run, "carol", "dave", "--reason", "left"]) {
            Ok(AccessReviewOpt::Run {
                commands: AccessReviewRunOpt::Remove(decide),
            }) => {
                assert_eq!(decide.members, ["carol", "dave"]);
                assert_eq!(decide.reason.as_deref(), Some("left"));
            }
            other => panic!("parsed as {other:?}"),
        }
        assert!(parse(&["run", "keep", run]).is_err());
        assert!(parse(&["run", "get", "not-a-uuid"]).is_err());
    }
}
