//! Which policy decides, and the ceiling on the duration.
use super::*;
use crate::plugins::max_grant_duration::{
    HIGH_PRIVILEGE_MAX_GRANT_DURATION_SECS, MAX_GRANT_DURATION_SECS,
};
use std::collections::BTreeSet;

fn bound(name: &str, approver: Uuid, targets: Vec<Uuid>) -> ApprovalPolicyCreateRequest {
    ApprovalPolicyCreateRequest {
        target_groups: targets,
        ..policy(name, ApprovalPattern::AnyOne, vec![approver])
    }
}

/// The groups that the stored policy `name` names.
fn targets(txn: &mut Txn<'_>, name: &str) -> BTreeSet<Uuid> {
    let filter = filter!(f_eq(
        Attribute::ApprovalPolicyName,
        PartialValue::new_iname(name)
    ));
    let policies = txn.internal_search(filter).unwrap();
    assert_eq!(policies.len(), 1);
    super::super::jit_policy_targets(&policies[0])
        .cloned()
        .unwrap_or_default()
}

/// The policy that names the group decides, whatever the requester would like.
#[qs_test]
async fn test_jit_policy_binding(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::All);
    let admin = ident(&mut txn, UUID_IDM_ADMIN);
    let requester = ident(&mut txn, f.requester);
    let jit = ApprovalOperationType::GroupMembershipJustInTime;
    let details = BTreeMap::from([
        ("duration_seconds".to_string(), "60".to_string()),
        ("justification".to_string(), "why".to_string()),
    ]);

    // Only high privilege groups, on a policy for nothing else.
    let mixed = ApprovalPolicyCreateRequest {
        operation_types: vec![
            jit.clone(),
            ApprovalOperationType::GroupMembershipHighPrivilege,
        ],
        ..bound("jit_mixed", f.approver_a, vec![f.group])
    };
    for invalid in [
        mixed,
        bound("jit_person", f.approver_a, vec![f.outsider]),
        bound("jit_missing", f.approver_a, vec![Uuid::new_v4()]),
    ] {
        assert!(matches!(
            txn.approval_policy_create(&admin, &invalid),
            Err(OperationError::InvalidAttribute(_))
        ));
    }

    // Weaker than the policy without groups, and for another group: not usable here.
    txn.approval_policy_create(&admin, &bound("jit_weak", f.approver_a, vec![f.closed]))
        .unwrap();
    assert_eq!(
        txn.approval_request_create(&requester, "jit_weak", &jit, f.group, &details, ct),
        Err(OperationError::AP0003ApprovalNotUsable)
    );
    let access = request_as(&mut txn, f.requester, &ask(GROUP_NAME, 60), ct).unwrap();
    assert_eq!(access.policy_name.as_deref(), Some(POLICY));
    assert_eq!(access.required_decisions, 2);

    // Several groups can be named.
    txn.approval_policy_create(
        &admin,
        &bound("jit_two", f.approver_a, vec![f.closed, UUID_IDM_ADMINS]),
    )
    .unwrap();
    assert_eq!(
        targets(&mut txn, "jit_two"),
        BTreeSet::from([f.closed, UUID_IDM_ADMINS])
    );

    // A policy that names the group takes over, also from the pending request.
    txn.approval_policy_create(&admin, &bound("jit_strict", f.approver_b, vec![f.group]))
        .unwrap();
    approve(&mut txn, f.approver_a, access.uuid, ct).unwrap();
    txn.commit().expect("commit");
    let mut txn = server.write(ct).await.unwrap();
    assert_eq!(
        approve(&mut txn, f.approver_b, access.uuid, ct),
        Err(OperationError::AP0003ApprovalNotUsable)
    );
    drop(txn);
    let mut txn = server.write(ct).await.unwrap();
    assert!(!is_memberof(&mut txn, f.requester, f.group));
    let outsider = ident(&mut txn, f.outsider);
    assert_eq!(
        txn.approval_request_create(&outsider, POLICY, &jit, f.group, &details, ct),
        Err(OperationError::AP0003ApprovalNotUsable)
    );
    let access = request_as(&mut txn, f.outsider, &ask(GROUP_NAME, 60), ct).unwrap();
    assert_eq!(access.policy_name.as_deref(), Some("jit_strict"));

    // The managers of the group have no say in it.
    let manager = ident(&mut txn, f.manager);
    assert_eq!(
        txn.approval_policy_create(&manager, &bound("jit_mine", f.approver_a, vec![f.group])),
        Err(OperationError::AccessDenied)
    );

    // Two that name it: nobody guesses.
    txn.approval_policy_create(&admin, &bound("jit_again", f.approver_a, vec![f.group]))
        .unwrap();
    for policy in ["jit_strict", "jit_again", POLICY] {
        let who = ident(&mut txn, f.manager);
        assert_eq!(
            txn.approval_request_create(&who, policy, &jit, f.group, &details, ct),
            Err(OperationError::AP0003ApprovalNotUsable)
        );
    }
    assert_eq!(
        request_as(&mut txn, f.manager, &ask(GROUP_NAME, 60), ct).err(),
        Some(OperationError::AP0003ApprovalNotUsable)
    );
}

/// Deleting the only group of a policy does not turn it into one for every group.
#[qs_test]
async fn test_jit_policy_binding_outlives_group(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::All);
    let admin = ident(&mut txn, UUID_IDM_ADMIN);
    txn.approval_policy_create(&admin, &bound("jit_weak", f.approver_a, vec![f.closed]))
        .unwrap();
    txn.approval_policy_enable(&admin, POLICY, false).unwrap();
    txn.internal_delete_uuid(f.closed).unwrap();
    assert_eq!(
        request_as(&mut txn, f.requester, &ask(GROUP_NAME, 60), ct).err(),
        Some(OperationError::AP0003ApprovalNotUsable)
    );
    assert_eq!(targets(&mut txn, "jit_weak"), BTreeSet::from([f.closed]));
}

#[qs_test]
async fn test_jit_duration_ceiling(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::AnyOne);
    let ceiling = HIGH_PRIVILEGE_MAX_GRANT_DURATION_SECS;
    assert_eq!(ceiling, 86_400);
    let set = |txn: &mut Txn<'_>, group: Uuid, max: u32| {
        txn.internal_modify_uuid(
            group,
            &ModifyList::new_purge_and_set(Attribute::MaxGrantDuration, Value::Uint32(max)),
        )
    };

    // It can not be written, on either kind of group.
    let plain = group(
        &mut txn,
        "jit_plain",
        f.manager,
        Some(MAX_GRANT_DURATION_SECS),
    );
    for (group, max) in [(f.group, ceiling), (plain, MAX_GRANT_DURATION_SECS)] {
        set(&mut txn, group, max).expect("the ceiling itself");
        for above in [max + 1, u32::MAX] {
            assert!(matches!(
                set(&mut txn, group, above),
                Err(OperationError::SchemaViolation(_))
            ));
        }
    }

    // A group that got its maximum before it became high privilege is capped when used.
    add_member(&mut txn, UUID_IDM_HIGH_PRIVILEGE, plain);
    let access = request_as(&mut txn, f.requester, &ask("jit_plain", u32::MAX), ct).unwrap();
    assert_eq!(access.duration_seconds, ceiling);

    // So is a request that was stored with more, when it is approved.
    let details = serde_json::to_string(&super::super::jit_details(u32::MAX, "why")).unwrap();
    txn.internal_modify_uuid(
        access.uuid,
        &ModifyList::new_purge_and_set(
            Attribute::ApprovalOperationDetails,
            Value::new_utf8(details),
        ),
    )
    .unwrap();
    approve(&mut txn, f.approver_a, access.uuid, ct).unwrap();
    let end = odt(ct + secs(u64::from(ceiling)));
    let now = odt(ct);
    assert_eq!(jit_memberships(&mut txn, now).unwrap()[0].until, end);
    // And one that was stored as already started with more.
    txn.internal_modify_uuid(
        access.uuid,
        &ModifyList::new_purge_and_set(
            Attribute::ApprovalGrantUntil,
            Value::DateTime(end + secs(86_400)),
        ),
    )
    .unwrap();
    assert_eq!(jit_memberships(&mut txn, now).unwrap()[0].until, end);
}

fn set_max(txn: &mut Txn<'_>, group: Uuid, max: u32) {
    txn.internal_modify_uuid(
        group,
        &ModifyList::new_purge_and_set(Attribute::MaxGrantDuration, Value::Uint32(max)),
    )
    .expect("maximum");
}

/// A group brings the groups it is nested in, so it is held to their maximum and policy, when
/// the request is made and when it is approved.
#[qs_test]
async fn test_jit_nested_groups(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::AnyOne);
    let admin = ident(&mut txn, UUID_IDM_ADMIN);
    let child = group(&mut txn, "jit_child", f.manager, Some(MAX));
    let middle = group(&mut txn, "jit_middle", f.manager, Some(MAX));
    add_member(&mut txn, middle, child);
    add_member(&mut txn, UUID_IDM_HIGH_PRIVILEGE, child);
    txn.commit().expect("commit");
    let ask_child = |txn: &mut Txn<'_>| request_as(txn, f.requester, &ask("jit_child", MAX), ct);
    let not_usable = Some(OperationError::AP0003ApprovalNotUsable);

    // Nested, not directly, in a group without a maximum: not open to requests, which is not
    // told to who can not read the group.
    let mut txn = server.write(ct).await.unwrap();
    add_member(&mut txn, f.closed, middle);
    assert_eq!(
        ask_child(&mut txn).err(),
        Some(OperationError::NoMatchingEntries)
    );
    let requester = ident(&mut txn, f.requester);
    let details = super::super::jit_details(60, "why");
    let jit = ApprovalOperationType::GroupMembershipJustInTime;
    assert!(matches!(
        txn.approval_request_create(&requester, POLICY, &jit, child, &details, ct),
        Err(OperationError::InvalidAttribute(_))
    ));
    drop(txn);

    // In one with a shorter maximum.
    let mut txn = server.write(ct).await.unwrap();
    add_member(&mut txn, f.group, middle);
    set_max(&mut txn, f.group, 60);
    assert_eq!(ask_child(&mut txn).unwrap().duration_seconds, 60);
    drop(txn);

    // In one that another policy decides on, whichever of the two is named.
    for named in [f.group, child] {
        let mut txn = server.write(ct).await.unwrap();
        add_member(&mut txn, f.group, middle);
        txn.approval_policy_create(&admin, &bound("jit_named", f.approver_a, vec![named]))
            .unwrap();
        assert_eq!(ask_child(&mut txn).err(), not_usable);
    }
    // In one that the same policy decides on.
    let mut txn = server.write(ct).await.unwrap();
    add_member(&mut txn, f.group, middle);
    txn.approval_policy_create(
        &admin,
        &bound("jit_named", f.approver_a, vec![f.group, child, middle]),
    )
    .unwrap();
    let access = ask_child(&mut txn).unwrap();
    assert_eq!(access.policy_name.as_deref(), Some("jit_named"));
    drop(txn);

    // The same, when the nesting comes after the request.
    let mut txn = server.write(ct).await.unwrap();
    let request = ask_child(&mut txn).unwrap().uuid;
    txn.commit().expect("commit");
    let mut txn = server.write(ct).await.unwrap();
    add_member(&mut txn, f.closed, middle);
    assert_eq!(
        approve(&mut txn, f.approver_a, request, ct).err(),
        not_usable
    );
    drop(txn);
    let mut txn = server.write(ct).await.unwrap();
    add_member(&mut txn, f.group, middle);
    txn.approval_policy_create(&admin, &bound("jit_named", f.approver_b, vec![f.group]))
        .unwrap();
    assert_eq!(
        approve(&mut txn, f.approver_a, request, ct).err(),
        not_usable
    );
    drop(txn);
    let mut txn = server.write(ct).await.unwrap();
    add_member(&mut txn, f.group, middle);
    set_max(&mut txn, f.group, 60);
    approve(&mut txn, f.approver_a, request, ct).unwrap();
    assert_eq!(
        jit_memberships(&mut txn, odt(ct)).unwrap()[0].until,
        odt(ct + secs(60))
    );
}

/// A group that a policy names never falls back to the policy that names none.
#[qs_test]
async fn test_jit_named_group_stays_named(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::AnyOne);
    let admin = ident(&mut txn, UUID_IDM_ADMIN);
    let spare = group(&mut txn, "jit_spare", f.manager, Some(MAX));
    add_member(&mut txn, UUID_IDM_HIGH_PRIVILEGE, spare);
    txn.approval_policy_create(
        &admin,
        &bound("jit_old", f.approver_b, vec![f.group, spare]),
    )
    .unwrap();
    let not_usable = Some(OperationError::AP0003ApprovalNotUsable);
    let ask_group = |txn: &mut Txn<'_>| request_as(txn, f.requester, &ask(GROUP_NAME, 60), ct);
    let refused = |result: Result<(), OperationError>| {
        assert!(matches!(result, Err(OperationError::InvalidAttribute(_))));
    };

    txn.approval_policy_enable(&admin, "jit_old", false)
        .unwrap();
    assert_eq!(ask_group(&mut txn).err(), not_usable);
    refused(txn.approval_policy_delete(&admin, "jit_old"));

    // A replacement must name all of them. Until the old one is gone nobody guesses.
    txn.approval_policy_create(&admin, &bound("jit_new", f.approver_b, vec![f.group]))
        .unwrap();
    assert_eq!(ask_group(&mut txn).err(), not_usable);
    refused(txn.approval_policy_delete(&admin, "jit_old"));
    // A group in the recycle bin can come back.
    txn.internal_delete_uuid(spare).unwrap();
    refused(txn.approval_policy_delete(&admin, "jit_old"));
    txn.internal_revive_uuid(spare).unwrap();
    txn.approval_policy_create(&admin, &bound("jit_spare", f.approver_b, vec![spare]))
        .unwrap();
    txn.approval_policy_delete(&admin, "jit_old").unwrap();
    let access = ask_group(&mut txn).unwrap();
    assert_eq!(access.policy_name.as_deref(), Some("jit_new"));

    // One that names no group can go at any time.
    txn.approval_policy_delete(&admin, POLICY).unwrap();
}
