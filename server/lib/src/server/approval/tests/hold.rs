//! While a request to add a group is open, nobody joins the group or the groups in it.

use super::*;

/// `team` holds `inner`, which holds a person. The manager manages both, and `foreign`, which is in
/// `team` too, is managed by nobody.
struct Held {
    fx: GateFixture,
    team: Uuid,
    inner: Uuid,
    foreign: Uuid,
}

fn setup(txn: &mut QueryServerWriteTransaction<'_>) -> Held {
    let fx = gate_setup(txn);
    create_gate_policy(txn, GATE_POLICY, fx.approver);
    let managers = txn.name_to_uuid("gate_managers").expect("managers");
    let team = create_managed_group(txn, "hold_team", managers);
    let inner = create_managed_group(txn, "hold_inner", managers);
    let foreign = create_group(txn, "hold_foreign", &[]);
    internal_add_member(txn, inner, fx.target);
    internal_add_member(txn, team, inner);
    internal_add_member(txn, team, foreign);
    Held {
        fx,
        team,
        inner,
        foreign,
    }
}

fn filed(txn: &mut QueryServerWriteTransaction<'_>, held: &Held, ct: Duration) -> Uuid {
    create_gate_request(
        txn,
        held.fx.manager,
        GATE_POLICY,
        held.fx.direct,
        &member_details(&held.team.to_string()),
        ct,
    )
    .expect("request")
}

/// Adds the outsider to `group` as `actor` and takes them out again.
fn try_add(
    txn: &mut QueryServerWriteTransaction<'_>,
    actor: Uuid,
    group: Uuid,
    who: Uuid,
) -> Result<(), OperationError> {
    let added = add_member_as(txn, actor, group, who);
    assert_eq!(batch_add_member_as(txn, actor, group, who), added);
    if added.is_ok() {
        modify_member_as(
            txn,
            actor,
            group,
            &ModifyList::new_remove(Attribute::Member, PartialValue::Refer(who)),
        )
        .expect("remove");
    }
    added
}

#[qs_test]
async fn test_approval_hold_until_it_ends(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let held = setup(&mut txn);
    let (manager, outsider) = (held.fx.manager, held.fx.outsider);
    let idm_admin = identity(&mut txn, UUID_IDM_ADMIN);
    let requester = identity(&mut txn, manager);

    assert_eq!(try_add(&mut txn, manager, held.team, outsider), Ok(()));
    let ends: [fn(&mut QueryServerWriteTransaction<'_>, &Held, &Identity, Uuid, Duration); 5] = [
        |txn, _, admin, request, _| txn.approval_request_cancel(admin, request).expect("cancel"),
        |txn, held, _, request, ct| {
            decide_as(txn, held.fx.approver, request, reject(), ct).expect("reject")
        },
        // Approved, and cancelled by the requester.
        |txn, held, _, request, ct| {
            decide_as(txn, held.fx.approver, request, approve(), ct).expect("approve");
            let outsider = held.fx.outsider;
            assert_eq!(
                try_add(txn, held.fx.manager, held.team, outsider),
                Err(OperationError::AP0005GroupMembersHeld(request))
            );
            let requester = identity(txn, held.fx.manager);
            txn.approval_request_cancel(&requester, request)
                .expect("cancel an approval");
            assert_eq!(
                execute_as(txn, held.fx.manager, request),
                Err(OperationError::AP0003ApprovalNotUsable)
            );
        },
        |txn, _, _, _, _| {
            txn.approval_policy_disable_break_glass(None)
                .expect("disable");
        },
        |txn, _, _, _, _| set_policy_enabled(txn, GATE_POLICY, true),
    ];
    for (step, end) in ends.iter().enumerate() {
        if step == 4 {
            end(&mut txn, &held, &idm_admin, Uuid::nil(), ct);
            break;
        }
        let request = filed(&mut txn, &held, ct);
        for group in [held.team, held.inner] {
            for actor in [manager, UUID_IDM_ADMIN] {
                assert_eq!(
                    try_add(&mut txn, actor, group, outsider),
                    Err(OperationError::AP0005GroupMembersHeld(request)),
                    "{step}"
                );
            }
        }
        // Another group, and what is high privilege already, are as before.
        assert_eq!(try_add(&mut txn, manager, held.fx.plain, outsider), Ok(()));
        assert_eq!(
            try_add(&mut txn, manager, held.fx.nested, outsider),
            Err(OperationError::AP0002ApprovalRequired)
        );
        end(&mut txn, &held, &idm_admin, request, ct);
        for group in [held.team, held.inner] {
            assert_eq!(
                try_add(&mut txn, manager, group, outsider),
                Ok(()),
                "{step}"
            );
        }
    }

    // Executed: the group is high privilege now.
    let request = filed(&mut txn, &held, ct);
    decide_as(&mut txn, held.fx.approver, request, approve(), ct).expect("approve");
    txn.approval_request_execute(&requester, request)
        .expect("execute");
    assert_eq!(
        try_add(&mut txn, manager, held.team, outsider),
        Err(OperationError::AP0002ApprovalRequired)
    );
    txn.commit().expect("commit");
}

/// Its time is up, also when it was approved and before the sweep.
#[qs_test]
async fn test_approval_hold_expires(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let held = setup(&mut txn);
    let request = filed(&mut txn, &held, ct);
    decide_as(&mut txn, held.fx.approver, request, approve(), ct).expect("approve");
    let expires = read_request(&mut txn, request)
        .expires_at
        .expect("an expiry");
    txn.commit().expect("commit");
    let at = |time: OffsetDateTime| Duration::from_secs(time.unix_timestamp() as u64);

    let mut txn = server
        .write(at(expires) - Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(
        try_add(&mut txn, held.fx.manager, held.team, held.fx.outsider),
        Err(OperationError::AP0005GroupMembersHeld(request))
    );
    drop(txn);
    let mut txn = server
        .write(at(expires) + Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(
        try_add(&mut txn, held.fx.manager, held.team, held.fx.outsider),
        Ok(())
    );
}

/// Removing members works, and others can be changed in the same way as before.
#[qs_test]
async fn test_approval_hold_allows_removal(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let held = setup(&mut txn);
    let request = filed(&mut txn, &held, ct);
    let manager = held.fx.manager;
    // The members set to what they are, and to fewer.
    for members in [vec![held.inner, held.foreign], vec![held.inner], vec![]] {
        let mut change = vec![Modify::Purged(Attribute::Member)];
        change.extend(
            members
                .iter()
                .map(|member| Modify::Present(Attribute::Member, Value::ReferN(*member))),
        );
        modify_member_as(&mut txn, manager, held.team, &ModifyList::new_list(change))
            .expect("nobody new");
    }
    // One in, one out.
    let swap = ModifyList::new_list(vec![
        Modify::Removed(Attribute::Member, PartialValue::Refer(held.fx.target)),
        Modify::Present(Attribute::Member, Value::ReferN(held.fx.outsider)),
    ]);
    assert_eq!(
        modify_member_as(&mut txn, manager, held.inner, &swap),
        Err(OperationError::AP0005GroupMembersHeld(request))
    );
    txn.commit().expect("commit");
}

/// Whoever files a request holds only groups that they manage. The others are held once
/// someone approved it.
#[qs_test]
async fn test_approval_hold_not_by_anyone(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let held = setup(&mut txn);
    let outsider = held.fx.outsider;
    let everyone = create_group(&mut txn, "hold_everyone", &[held.fx.target]);

    // A group that has nothing to do with the requester.
    let direct = create_gate_request(
        &mut txn,
        held.fx.manager,
        GATE_POLICY,
        held.fx.direct,
        &member_details(&everyone.to_string()),
        ct,
    )
    .expect("request");
    // And one that is in a group of theirs.
    let nested = filed(&mut txn, &held, ct);
    for group in [everyone, held.foreign] {
        assert_eq!(try_add(&mut txn, UUID_IDM_ADMIN, group, outsider), Ok(()));
    }
    for (request, group) in [(direct, everyone), (nested, held.foreign)] {
        decide_as(&mut txn, held.fx.approver, request, approve(), ct).expect("approve");
        assert_eq!(
            try_add(&mut txn, UUID_IDM_ADMIN, group, outsider),
            Err(OperationError::AP0005GroupMembersHeld(request))
        );
    }
    txn.commit().expect("commit");
}

/// More than one request: the one that ends last is named, and each has to end.
#[qs_test]
async fn test_approval_hold_two_requests(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let held = setup(&mut txn);
    let first = filed(&mut txn, &held, ct);
    let last = filed(&mut txn, &held, ct + Duration::from_secs(5));
    let requester = identity(&mut txn, held.fx.manager);
    for request in [last, first] {
        assert_eq!(
            try_add(&mut txn, held.fx.manager, held.team, held.fx.outsider),
            Err(OperationError::AP0005GroupMembersHeld(request))
        );
        txn.approval_request_cancel(&requester, request)
            .expect("cancel");
    }
    assert_eq!(
        try_add(&mut txn, held.fx.manager, held.team, held.fx.outsider),
        Ok(())
    );
}

/// A rule can't add the members instead: neither by turning the group into a dynamic one, nor
/// with a dynamic group in it.
#[qs_test]
async fn test_approval_hold_dynamic_group(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let held = setup(&mut txn);
    let dynamic = Uuid::new_v4();
    let rule = Value::new_json_filter_s(r#"{"eq":["name","gate_outsider"]}"#).expect("rule");
    txn.internal_create(vec![entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Group.to_value()),
        (Attribute::Class, EntryClass::DynGroup.to_value()),
        (Attribute::Name, Value::new_iname("hold_dynamic")),
        (Attribute::Uuid, Value::Uuid(dynamic)),
        (Attribute::DynGroupFilter, rule.clone())
    )])
    .expect("dynamic group");
    let request = filed(&mut txn, &held, ct);
    let refused = Err(OperationError::AP0005GroupMembersHeld(request));
    assert_eq!(
        try_add(&mut txn, held.fx.manager, held.team, dynamic),
        refused
    );

    // The built-in access rules don't allow this change at all, so ask the plugin.
    let pre = txn.internal_search_uuid(held.inner).expect("inner");
    let mut post = pre
        .as_ref()
        .clone()
        .invalidate(*txn.get_cid(), &Cid::new_zero());
    post.add_ava(Attribute::Class, EntryClass::DynGroup.to_value());
    post.add_ava(Attribute::DynGroupFilter, rule);
    let manager = identity(&mut txn, held.fx.manager);
    assert_eq!(
        crate::plugins::approval_gate::ApprovalGate::check_modify(
            &mut txn,
            &manager,
            &[pre],
            &[post]
        ),
        refused
    );
}

/// Reviving a person puts them back in their groups.
#[qs_test]
async fn test_approval_hold_revive(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let held = setup(&mut txn);
    txn.internal_delete_uuid(held.fx.target).expect("delete");
    let request = filed(&mut txn, &held, ct);
    let admin = txn.internal_search_uuid(UUID_ADMIN).expect("admin");
    let revive = crate::event::ReviveRecycledEvent::new_impersonate_entry(
        admin,
        filter_all!(f_eq(Attribute::Uuid, PartialValue::Uuid(held.fx.target))),
    );
    assert_eq!(
        txn.revive_recycled(&revive),
        Err(OperationError::AP0005GroupMembersHeld(request))
    );
    let requester = identity(&mut txn, held.fx.manager);
    txn.approval_request_cancel(&requester, request)
        .expect("cancel");
    txn.revive_recycled(&revive).expect("revive");
    assert!(is_member(&mut txn, held.inner, held.fx.target));
}

/// Who is recorded in the request can come back, with a write, a revive, or in another held group.
#[qs_test]
async fn test_approval_hold_recorded_members(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let held = setup(&mut txn);
    let (manager, person) = (held.fx.manager, held.fx.target);
    let request = filed(&mut txn, &held, ct);
    decide_as(&mut txn, held.fx.approver, request, approve(), ct).expect("approve");

    for (group, member) in [(held.inner, person), (held.team, held.inner)] {
        let out = ModifyList::new_remove(Attribute::Member, PartialValue::Refer(member));
        modify_member_as(&mut txn, manager, group, &out).expect("remove");
        // Not together with someone else, and removing opens the group for nobody else.
        let mut more = ModifyList::new_append(Attribute::Member, Value::ReferN(member));
        more.push_mod(Modify::Present(
            Attribute::Member,
            Value::ReferN(held.fx.outsider),
        ));
        let refused = Err(OperationError::AP0005GroupMembersHeld(request));
        assert_eq!(modify_member_as(&mut txn, manager, group, &more), refused);
        assert_eq!(try_add(&mut txn, manager, group, held.fx.outsider), refused);
        assert_eq!(
            execute_as(&mut txn, manager, request),
            Err(OperationError::AP0003ApprovalNotUsable)
        );
        add_member_as(&mut txn, manager, group, member).expect("back");
    }

    let admin = txn.internal_search_uuid(UUID_ADMIN).expect("admin");
    let revive = crate::event::ReviveRecycledEvent::new_impersonate_entry(
        admin,
        filter_all!(f_eq(Attribute::Uuid, PartialValue::Uuid(person))),
    );
    txn.internal_delete_uuid(person).expect("delete");
    txn.revive_recycled(&revive).expect("revive");
    assert!(is_member(&mut txn, held.inner, person));
    execute_as(&mut txn, manager, request).expect("execute");
}

/// A request that can't be executed any more, because its requester or target is gone.
#[qs_test]
async fn test_approval_hold_deleted_party(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    for approved in [false, true] {
        for requester in [false, true] {
            // Dropped, so each case starts anew.
            let mut txn = server.write(ct).await.unwrap();
            let held = setup(&mut txn);
            let request = filed(&mut txn, &held, ct);
            if approved {
                decide_as(&mut txn, held.fx.approver, request, approve(), ct).expect("approve");
            }
            let outsider = held.fx.outsider;
            assert_eq!(
                try_add(&mut txn, UUID_IDM_ADMIN, held.team, outsider),
                Err(OperationError::AP0005GroupMembersHeld(request))
            );
            let gone = if requester {
                held.fx.manager
            } else {
                held.fx.direct
            };
            txn.internal_delete_uuid(gone).expect("delete");
            assert_eq!(
                try_add(&mut txn, UUID_IDM_ADMIN, held.team, outsider),
                Ok(())
            );
        }
    }
}

/// Whether `who` counts as a member of `group`, in any way.
fn is_in(txn: &mut QueryServerWriteTransaction<'_>, who: Uuid, group: Uuid) -> bool {
    txn.internal_search_uuid(who)
        .expect("person")
        .attribute_equality(Attribute::MemberOf, &PartialValue::Refer(group))
}

/// A temporary member is not on the list of the request: they can't be made a permanent member
/// while the group is held, and the start or end of their membership doesn't matter.
#[qs_test]
async fn test_approval_hold_temporary_member(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let held = setup(&mut txn);
    let (manager, outsider) = (held.fx.manager, held.fx.outsider);
    let requester = identity(&mut txn, manager);
    txn.internal_modify_uuid(
        held.inner,
        &ModifyList::new_append(Attribute::Class, EntryClass::TimeBoundedGrant.to_value()),
    )
    .expect("class");
    let until = OffsetDateTime::UNIX_EPOCH + ct + Duration::from_secs(60);
    txn.grant_time_bounded_member(&requester, held.inner, outsider, None, until)
        .expect("grant");
    assert!(is_in(&mut txn, outsider, held.inner));

    let request = filed(&mut txn, &held, ct);
    let details = read_request(&mut txn, request).operation_details;
    assert!(!details["member_contents"].contains(&outsider.to_string()));
    assert!(details["member_contents"].contains(&held.fx.target.to_string()));
    decide_as(&mut txn, held.fx.approver, request, approve(), ct).expect("approve");
    for group in [held.inner, held.team] {
        assert_eq!(
            try_add(&mut txn, manager, group, outsider),
            Err(OperationError::AP0005GroupMembersHeld(request))
        );
    }

    // Written by the server itself, which nothing holds: the approval can't be used.
    internal_add_member(&mut txn, held.team, outsider);
    assert_eq!(
        execute_as(&mut txn, manager, request),
        Err(OperationError::AP0003ApprovalNotUsable)
    );
    modify_member_as(
        &mut txn,
        manager,
        held.team,
        &ModifyList::new_remove(Attribute::Member, PartialValue::Refer(outsider)),
    )
    .expect("remove");
    txn.commit().expect("commit");

    // The temporary membership ends before the execution, or is still there.
    let mut txn = server.write(ct + Duration::from_secs(120)).await.unwrap();
    txn.refresh_time_bounded_memberships().expect("refresh");
    assert!(!is_in(&mut txn, outsider, held.inner));
    execute_as(&mut txn, manager, request).expect("execute after the end");
    drop(txn);
    let mut txn = server.write(ct + Duration::from_secs(1)).await.unwrap();
    execute_as(&mut txn, manager, request).expect("execute before the end");
    assert!(is_in(&mut txn, held.fx.target, UUID_IDM_HIGH_PRIVILEGE));
    assert!(!is_in(&mut txn, outsider, UUID_IDM_HIGH_PRIVILEGE));
}
