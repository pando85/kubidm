//! What the web interface shows, and to whom. `can_decide` must agree with what
//! `approval_request_decision` accepts.

use super::super::view::{
    approval_request_history_at, approval_request_own_at, approval_request_view_at,
    ApprovalRequestView,
};
use super::*;

struct People {
    a: Uuid,
    b: Uuid,
    backup: Uuid,
    requester: Uuid,
    outsider: Uuid,
}

fn odt(ct: Duration) -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH + ct
}

/// Two approvers must agree, and a backup may stand in after 30 seconds.
fn setup(txn: &mut QueryServerWriteTransaction<'_>, pattern: ApprovalPattern) -> People {
    let people = People {
        a: create_person(txn, "approver_a"),
        b: create_person(txn, "approver_b"),
        backup: create_person(txn, "backup_x"),
        requester: create_person(txn, "requester_r"),
        outsider: create_person(txn, "outsider_o"),
    };
    let mut policy = policy_request("both", pattern, vec![people.a, people.b]);
    policy.backup_approvers = vec![people.backup];
    policy.escalation_timeout_seconds = Some(30);
    let idm_admin = identity(txn, UUID_IDM_ADMIN);
    txn.approval_policy_create_hp(&idm_admin, &policy)
        .expect("failed to create approval policy");
    people
}

fn view(
    txn: &mut QueryServerWriteTransaction<'_>,
    who: Uuid,
    request: Uuid,
    ct: Duration,
) -> Result<ApprovalRequestView, OperationError> {
    let ident = identity(txn, who);
    approval_request_view_at(txn, &ident, request, odt(ct))
}

/// Nobody but `deciders` can decide on `request`, by the page and by the server.
#[track_caller]
fn only(
    txn: &mut QueryServerWriteTransaction<'_>,
    people: &People,
    request: Uuid,
    ct: Duration,
    deciders: &[Uuid],
) {
    for who in [
        people.a,
        people.b,
        people.backup,
        people.requester,
        people.outsider,
        UUID_IDM_ADMIN,
    ] {
        let can_decide = view(txn, who, request, ct).is_ok_and(|view| view.summary.can_decide);
        assert_eq!(can_decide, deciders.contains(&who), "{who}");
        if !can_decide {
            assert!(
                decide_as(txn, who, request, approve(), ct).is_err(),
                "{who}"
            );
        }
    }
}

#[qs_test]
async fn test_approval_view_by_role(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let later = ct + Duration::from_secs(31);
    let mut txn = server.write(ct).await.unwrap();
    let people = setup(&mut txn, ApprovalPattern::All);
    let request =
        create_request(&mut txn, people.requester, "both", ct).expect("failed to create request");

    // Someone who may not see it gets the same answer as for no request at all.
    for who in [people.outsider, people.backup] {
        for uuid in [request, Uuid::new_v4()] {
            assert_eq!(
                view(&mut txn, who, uuid, ct).err(),
                Some(OperationError::AccessDenied)
            );
        }
    }
    let own = view(&mut txn, people.requester, request, ct).expect("own request");
    assert!(own.summary.is_own && !own.summary.can_decide);
    let seen = view(&mut txn, people.a, request, ct).expect("an approver");
    assert!(!seen.summary.is_own);
    assert!(seen
        .summary
        .request
        .requestor_spn
        .starts_with("requester_r@"));
    assert!(seen.summary.request.target_spn.starts_with("idm_admins@"));
    assert!(seen.target_is_high_privilege);
    // What the approver has no access to is not shown. The administrator has it.
    assert_eq!(seen.target_description, None);
    assert!(seen.target_memberof.is_empty());
    let seen = view(&mut txn, UUID_IDM_ADMIN, request, ct).expect("an approval admin");
    assert!(seen.target_description.is_some());
    assert!(!seen.target_memberof.is_empty());

    only(&mut txn, &people, request, ct, &[people.a, people.b]);
    // After the escalation, in time.
    only(
        &mut txn,
        &people,
        request,
        later,
        &[people.a, people.b, people.backup],
    );

    // One decision: it counts once, and leaves the others.
    decide_as(&mut txn, people.a, request, approve(), ct).expect("failed to approve");
    only(
        &mut txn,
        &people,
        request,
        later,
        &[people.b, people.backup],
    );
    let seen = view(&mut txn, people.a, request, later).expect("still readable");
    assert_eq!(seen.summary.approvals, 1);
    assert_eq!(seen.summary.counted, BTreeSet::from([people.a]));
    assert_eq!(seen.summary.request.state, ApprovalRequestState::Pending);

    // The second one completes it.
    decide_as(&mut txn, people.b, request, approve(), later).expect("failed to approve");
    only(&mut txn, &people, request, later, &[]);
    let seen = view(&mut txn, people.a, request, later).expect("still readable");
    assert_eq!(seen.summary.request.state, ApprovalRequestState::Approved);
    assert_eq!(seen.summary.approvals, 2);
    assert!(!seen.lapsed);
}

/// Nobody can decide on what is over, whatever ended it.
#[qs_test]
async fn test_approval_view_when_over(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let people = setup(&mut txn, ApprovalPattern::All);
    let idm_admin = identity(&mut txn, UUID_IDM_ADMIN);
    let requester = identity(&mut txn, people.requester);
    let [expired, rejected, cancelled, disabled] = [(); 4].map(|()| {
        create_request(&mut txn, people.requester, "both", ct).expect("failed to create request")
    });

    // Shown as expired before the sweep writes it down.
    let after = ct + Duration::from_secs(3600);
    only(&mut txn, &people, expired, after, &[]);
    let seen = view(&mut txn, people.a, expired, after).expect("readable");
    assert_eq!(seen.summary.request.state, ApprovalRequestState::Expired);

    decide_as(&mut txn, people.a, rejected, reject(), ct).expect("failed to reject");
    txn.approval_request_cancel(&requester, cancelled)
        .expect("failed to cancel");
    txn.approval_policy_enable(&idm_admin, "both", false)
        .expect("failed to disable");
    for (request, state) in [
        (rejected, ApprovalRequestState::Rejected),
        (cancelled, ApprovalRequestState::Cancelled),
        (disabled, ApprovalRequestState::Cancelled),
    ] {
        only(&mut txn, &people, request, ct, &[]);
        let seen = view(&mut txn, people.b, request, ct).expect("readable");
        assert_eq!(seen.summary.request.state, state);
    }
}

#[qs_test]
async fn test_approval_view_history(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let people = setup(&mut txn, ApprovalPattern::AnyOne);
    let [first, second] = [(); 2].map(|()| {
        create_request(&mut txn, people.requester, "both", ct).expect("failed to create request")
    });
    let history = |txn: &mut QueryServerWriteTransaction<'_>, who, limit| {
        let ident = identity(txn, who);
        approval_request_history_at(txn, &ident, limit, odt(ct))
            .expect("failed to list")
            .iter()
            .map(|summary| summary.request.uuid)
            .collect::<BTreeSet<_>>()
    };

    // What waits for the reader is not in it.
    assert!(history(&mut txn, people.a, 9).is_empty());
    assert!(history(&mut txn, people.outsider, 9).is_empty());
    let both = BTreeSet::from([first, second]);
    assert_eq!(history(&mut txn, people.requester, 9), both);
    assert_eq!(history(&mut txn, UUID_IDM_ADMIN, 9), both);
    assert_eq!(history(&mut txn, people.requester, 1).len(), 1);

    decide_as(&mut txn, people.b, first, approve(), ct).expect("failed to approve");
    for approver in [people.a, people.b] {
        assert_eq!(history(&mut txn, approver, 9), BTreeSet::from([first]));
    }
    assert!(history(&mut txn, people.outsider, 9).is_empty());
}

#[qs_test]
async fn test_approval_view_own(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let people = setup(&mut txn, ApprovalPattern::AnyOne);
    let own = |txn: &mut QueryServerWriteTransaction<'_>, who, ct| {
        let ident = identity(txn, who);
        let own = approval_request_own_at(txn, &ident, odt(ct)).expect("failed to list");
        assert!(own.open.iter().all(|summary| summary.is_own));
        let open: BTreeSet<_> = own
            .open
            .iter()
            .map(|summary| summary.request.uuid)
            .collect();
        (open, own.has_closed)
    };
    let nothing = (BTreeSet::new(), false);
    assert_eq!(own(&mut txn, people.requester, ct), nothing);

    let [first, second] = [(); 2].map(|()| {
        create_request(&mut txn, people.requester, "both", ct).expect("failed to create request")
    });
    assert_eq!(
        own(&mut txn, people.requester, ct),
        (BTreeSet::from([first, second]), false)
    );
    // Only their own, also for who decides on them or administers them all.
    for other in [people.a, people.outsider, UUID_IDM_ADMIN] {
        assert_eq!(own(&mut txn, other, ct), nothing);
    }

    decide_as(&mut txn, people.b, first, approve(), ct).expect("failed to approve");
    assert_eq!(
        own(&mut txn, people.requester, ct),
        (BTreeSet::from([second]), true)
    );
    // Its time is over, although nothing has recorded that yet.
    assert_eq!(
        own(&mut txn, people.requester, ct + Duration::from_secs(3601)),
        (BTreeSet::new(), true)
    );
}
