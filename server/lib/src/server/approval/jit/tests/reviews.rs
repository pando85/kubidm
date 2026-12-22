//! Just-in-time access and `server::access_review`. A run reviews the direct members of a
//! group as the group records them. A just-in-time membership is never written to the group,
//! so it is not reviewed, and neither its start nor its end changes what a run does.
use super::*;
use crate::credential::Credential;
use crate::server::access_review::{AccessReviewTask, SETTLE};
use kubidm_proto::v1::{
    AccessReviewAction, AccessReviewBlocker, AccessReviewCreateRequest,
    AccessReviewDecisionRequest, AccessReviewMemberDecision, AccessReviewOutcome, AccessReviewRun,
};

use std::collections::BTreeSet;

const HOUR: Duration = Duration::from_secs(3600);

/// Give `account` a password, so that a review counts it as an administrator who can sign in.
fn set_password(txn: &mut Txn<'_>, account: Uuid) {
    let credential = Credential::new_password_only(
        &kubidm_lib_crypto::CryptoPolicy::minimum(),
        "a password for the review tests",
        OffsetDateTime::UNIX_EPOCH,
    )
    .expect("credential");
    txn.internal_modify_uuid(
        account,
        &ModifyList::new_purge_and_set(
            Attribute::PrimaryCredential,
            Value::new_credential("primary", credential),
        ),
    )
    .expect("set password");
}

/// Start a review of `target` by `reviewer` that lasts an hour, defined by the entry manager
/// of the group. Returns its run.
fn start_review(txn: &mut Txn<'_>, f: &Fixture, target: Uuid, reviewer: Uuid) -> Uuid {
    add_member(txn, UUID_IDM_ACCESS_REVIEW_ADMINS, f.manager);
    let manager = ident(txn, f.manager);
    txn.access_review_create(
        &manager,
        &AccessReviewCreateRequest {
            name: "jit_review".to_string(),
            description: None,
            group: target.to_string(),
            reviewers: vec![reviewer.to_string()],
            start: None,
            duration_secs: 3600,
            repeat_secs: None,
            undecided: AccessReviewAction::Keep,
        },
    )
    .expect("failed to define the review");
    let runs = txn
        .internal_search(filter!(f_eq(
            Attribute::Class,
            EntryClass::AccessReviewRun.into()
        )))
        .unwrap();
    assert_eq!(runs.len(), 1);
    runs[0].get_uuid()
}

fn decide_removal(txn: &mut Txn<'_>, reviewer: Uuid, run: Uuid, member: Uuid) {
    let reviewer = ident(txn, reviewer);
    txn.access_review_decide(
        &reviewer,
        run,
        &AccessReviewDecisionRequest {
            decisions: vec![AccessReviewMemberDecision {
                member: member.to_string(),
                action: AccessReviewAction::Remove,
                reason: None,
            }],
        },
    )
    .expect("failed to decide");
}

fn close(txn: &mut Txn<'_>, run: Uuid) {
    assert_eq!(
        txn.access_review_process(AccessReviewTask::Close(run)),
        Ok(true)
    );
}

async fn read_run(server: &QueryServer, run: Uuid, ct: Duration) -> AccessReviewRun {
    let mut txn = server.read().await.unwrap();
    txn.access_review_run_get(&Identity::from_internal(), run, ct)
        .expect("failed to read the run")
}

fn outcomes(
    run: &AccessReviewRun,
) -> BTreeMap<Uuid, (Option<AccessReviewOutcome>, Option<AccessReviewBlocker>)> {
    run.members
        .iter()
        .map(|member| (member.uuid, (member.outcome, member.blocker)))
        .collect()
}

/// One membership is active when the run starts and ends during it, another one starts during
/// the run and is active when it closes.
#[qs_test]
async fn test_jit_access_review_of_group(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::AnyOne);
    let member = person(&mut txn, "jit_permanent");
    add_member(&mut txn, f.group, member);
    add_member(&mut txn, f.group, UUID_ADMIN);
    activate(&mut txn, &f, 1800, ct);
    let run = start_review(&mut txn, &f, f.group, f.approver_b);
    decide_removal(&mut txn, f.approver_b, run, member);
    txn.commit().expect("commit");
    // Not a member that is up for review.
    let open = read_run(server, run, ct).await;
    assert_eq!(
        outcomes(&open).into_keys().collect::<BTreeSet<_>>(),
        BTreeSet::from([member, UUID_ADMIN])
    );

    let during = ct + secs(3000);
    let mut txn = server.write(during).await.unwrap();
    txn.refresh_time_bounded_memberships().unwrap();
    assert!(!is_memberof(&mut txn, f.requester, f.group));
    let request = request_as(&mut txn, f.outsider, &ask(GROUP_NAME, MAX), during)
        .unwrap()
        .uuid;
    approve(&mut txn, f.approver_a, request, during).expect("approve");
    txn.commit().expect("commit");

    let end = ct + HOUR + SETTLE;
    let mut txn = server.write(end).await.unwrap();
    close(&mut txn, run);
    assert!(!is_memberof(&mut txn, member, f.group));
    assert!(is_memberof(&mut txn, f.outsider, f.group));
    assert!(!is_memberof(&mut txn, f.requester, f.group));
    assert_eq!(status(&mut txn, request), JitAccessStatus::Active);
    txn.commit().expect("commit");
    let closed = read_run(server, run, end).await;
    assert_eq!(
        outcomes(&closed),
        BTreeMap::from([
            (member, (Some(AccessReviewOutcome::Removed), None)),
            (UUID_ADMIN, (Some(AccessReviewOutcome::Kept), None)),
        ])
    );
    // Nor one that was added meanwhile.
    assert_eq!(closed.added_since_start, Some(0));
}

/// Someone who holds the group just in time leaves on their own, so they are not the
/// administrator who has to remain.
#[qs_test]
async fn test_jit_access_review_last_administrator(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::AnyOne);
    let member = person(&mut txn, "jit_permanent");
    add_member(&mut txn, f.group, member);
    set_password(&mut txn, member);
    set_password(&mut txn, f.requester);
    let run = start_review(&mut txn, &f, f.group, f.approver_b);
    decide_removal(&mut txn, f.approver_b, run, member);
    txn.commit().expect("commit");

    let end = ct + HOUR + SETTLE;
    let mut txn = server.write(end).await.unwrap();
    activate(&mut txn, &f, MAX, end);
    close(&mut txn, run);
    assert!(is_memberof(&mut txn, member, f.group));
    txn.commit().expect("commit");
    assert_eq!(
        outcomes(&read_run(server, run, end).await)[&member],
        (
            Some(AccessReviewOutcome::NotRemoved),
            Some(AccessReviewBlocker::LastAdministrator)
        )
    );
}

/// Whoever reviews because of a group they hold just in time decides nothing once that ended:
/// as for any other reviewer, only those who still are one at the close count.
#[qs_test]
async fn test_jit_access_review_by_holder(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::AnyOne);
    let member = person(&mut txn, "jit_permanent");
    let reviewed = group(&mut txn, "jit_reviewed", f.manager, None);
    add_member(&mut txn, reviewed, member);
    add_member(&mut txn, f.group, f.approver_b);
    let run = start_review(&mut txn, &f, reviewed, f.group);
    activate(&mut txn, &f, 600, ct);
    decide_removal(&mut txn, f.requester, run, member);
    txn.commit().expect("commit");

    let end = ct + HOUR + SETTLE;
    let mut txn = server.write(end).await.unwrap();
    txn.refresh_time_bounded_memberships().unwrap();
    close(&mut txn, run);
    assert!(is_memberof(&mut txn, member, reviewed));
    txn.commit().expect("commit");
    assert_eq!(
        outcomes(&read_run(server, run, end).await)[&member],
        (
            Some(AccessReviewOutcome::NotRemoved),
            Some(AccessReviewBlocker::VoidDecision)
        )
    );
}
