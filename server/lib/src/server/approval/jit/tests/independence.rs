//! Approvers must be independent of the requester, see `approval::independence`.
use super::super::super::independence::conflicting_approvers;
use super::super::super::{approval_request_resolve, StoredApprovalDecision};
use super::*;
use crate::server::access::Access;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

const OTHER_NAME: &str = "jit_other_group";

/// Another person asks, [Fixture::approver_a] may neither read the request nor decide on it,
/// and [Fixture::approver_b] may.
fn assert_only_b_decides(txn: &mut Txn<'_>, f: &Fixture, ct: Duration, route: &str) {
    let request = request_as(txn, f.requester, &ask(GROUP_NAME, 60), ct)
        .expect(route)
        .uuid;
    let approver = ident(txn, f.approver_a);
    let now = txn.get_curtime_odt();
    assert_eq!(
        super::super::jit_access_get_at(txn, &approver, request, now).err(),
        Some(OperationError::AccessDenied),
        "{route}"
    );
    for action in [
        ApprovalDecisionAction::Approve,
        ApprovalDecisionAction::Reject,
    ] {
        assert_eq!(
            decide(txn, f.approver_a, request, action, ct),
            Err(OperationError::AccessDenied),
            "{route}"
        );
    }
    assert!(!is_memberof(txn, f.requester, f.group), "{route}");
    approve(txn, f.approver_b, request, ct).expect(route);
    assert!(is_memberof(txn, f.requester, f.group), "{route}");
}

#[qs_test]
async fn test_jit_approver_builtin_roles(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    setup(&mut txn, ApprovalPattern::AnyOne);
    txn.commit().expect("commit");

    for (role, route) in [
        (UUID_IDM_SERVICE_DESK, "service desk"),
        (UUID_IDM_PEOPLE_ADMINS, "people admins"),
        (UUID_IDM_PEOPLE_ON_BOARDING, "people on boarding"),
    ] {
        let mut txn = server.write(ct).await.unwrap();
        let f = fixture(&mut txn);
        add_member(&mut txn, role, f.approver_a);
        assert_only_b_decides(&mut txn, &f, ct, route);
    }
}

#[qs_test]
async fn test_jit_approver_entry_manager(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::AnyOne);
    let team = group(&mut txn, "jit_team", f.manager, None);
    add_member(&mut txn, team, f.approver_a);
    txn.commit().expect("commit");

    for (manager, route) in [
        (f.approver_a, "entry manager"),
        (team, "group entry manager"),
    ] {
        let mut txn = server.write(ct).await.unwrap();
        txn.internal_modify_uuid(
            f.requester,
            &ModifyList::new_purge_and_set(Attribute::EntryManagedBy, Value::Refer(manager)),
        )
        .expect("set the entry manager");
        assert_only_b_decides(&mut txn, &f, ct, route);
    }
}

#[qs_test]
async fn test_jit_approver_delegated_admin(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::AnyOne);
    let access_admin = person(&mut txn, "jit_access_admin");
    add_member(&mut txn, UUID_IDM_ACCESS_CONTROL_ADMINS, access_admin);
    for (name, member) in [("jit_receivers", f.approver_a), ("jit_scope", f.requester)] {
        let uuid = Uuid::new_v4();
        txn.internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname(name)),
            (Attribute::Uuid, Value::Uuid(uuid)),
            (Attribute::Member, Value::ReferN(member))
        )])
        .expect("failed to create group");
    }
    let access_admin = ident(&mut txn, access_admin);
    txn.delegation_grant(
        &access_admin,
        "helpdesk",
        "jit_receivers",
        "jit_scope",
        None,
    )
    .expect("delegate");
    txn.commit().expect("commit");

    let mut txn = server.write(ct).await.unwrap();
    assert_only_b_decides(&mut txn, &f, ct, "delegated help desk");

    // Someone out of the scope of the delegation is not affected.
    let request = request_as(&mut txn, f.outsider, &ask(GROUP_NAME, 60), ct)
        .unwrap()
        .uuid;
    approve(&mut txn, f.approver_a, request, ct).expect("independent");
}

/// Custom profiles, which no list of groups would know.
#[qs_test]
async fn test_jit_approver_custom_profiles(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::AnyOne);
    let writers = group(&mut txn, "jit_mail_writers", f.manager, None);
    let creators = group(&mut txn, "jit_creators", f.manager, None);
    let profile = |name: &str, receiver: Uuid, class: EntryClass| -> EntryInitNew {
        entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (
                Attribute::Class,
                EntryClass::AccessControlProfile.to_value()
            ),
            (Attribute::Class, class.to_value()),
            (
                Attribute::Class,
                EntryClass::AccessControlTargetScope.to_value()
            ),
            (
                Attribute::Class,
                EntryClass::AccessControlReceiverGroup.to_value()
            ),
            (Attribute::Name, Value::new_iname(name)),
            (Attribute::AcpReceiverGroup, Value::ReferN(receiver)),
            (
                Attribute::AcpTargetScope,
                Value::new_json_filter_s("{\"eq\":[\"class\",\"person\"]}").expect("filter")
            )
        )
    };
    // Recovery links are sent to the mail address.
    let mut mail = profile("jit_acp_mail", writers, EntryClass::AccessControlModify);
    mail.add_ava(
        Attribute::AcpModifyPresentAttr,
        Value::new_iutf8n(Attribute::Mail.as_str()),
    );
    let mut create = profile("jit_acp_create", creators, EntryClass::AccessControlCreate);
    for class in [EntryClass::Object, EntryClass::Account, EntryClass::Person] {
        create.add_ava(Attribute::AcpCreateClass, Value::new_iutf8n(class.into()));
    }
    for attr in [Attribute::Class, Attribute::Name, Attribute::DisplayName] {
        create.add_ava(Attribute::AcpCreateAttr, Value::new_iutf8n(attr.as_str()));
    }
    txn.internal_create(vec![mail, create]).expect("profiles");
    txn.commit().expect("commit");

    for (role, route) in [(writers, "mail writer"), (creators, "creator")] {
        let mut txn = server.write(ct).await.unwrap();
        add_member(&mut txn, role, f.approver_a);
        assert_only_b_decides(&mut txn, &f, ct, route);
    }
}

/// The other direction: a requester who can take over an approver.
#[qs_test]
async fn test_jit_requester_controls_approver(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::AnyOne);
    // People admins reset the credentials of high privilege persons too: of both approvers.
    add_member(&mut txn, UUID_IDM_PEOPLE_ADMINS, f.requester);
    assert_eq!(
        request_as(&mut txn, f.requester, &ask(GROUP_NAME, 60), ct).err(),
        Some(OperationError::AP0001ApprovalQuorumUnreachable)
    );
}

/// A request that no independent approver could decide on is refused at once.
#[qs_test]
async fn test_jit_no_independent_approver(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::All);
    add_member(&mut txn, UUID_IDM_SERVICE_DESK, f.approver_a);
    assert_eq!(
        request_as(&mut txn, f.requester, &ask(GROUP_NAME, 60), ct).err(),
        Some(OperationError::AP0001ApprovalQuorumUnreachable)
    );
}

/// Every approval that counts is checked again when the last one is given.
#[qs_test]
async fn test_jit_earlier_approval_rechecked(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::All);
    let request = request_as(&mut txn, f.requester, &ask(GROUP_NAME, 60), ct)
        .unwrap()
        .uuid;
    approve(&mut txn, f.approver_a, request, ct).unwrap();
    add_member(&mut txn, UUID_IDM_SERVICE_DESK, f.approver_a);
    approve(&mut txn, f.approver_b, request, ct).unwrap();
    assert_eq!(status(&mut txn, request), JitAccessStatus::Pending);
    assert!(!is_memberof(&mut txn, f.requester, f.group));
    txn.approval_sweep().unwrap();
    assert_eq!(status(&mut txn, request), JitAccessStatus::Pending);
    assert!(!is_memberof(&mut txn, f.requester, f.group));

    // Access gained after the start does not end the membership.
    let mut txn2 = txn;
    let second = request_as(&mut txn2, f.outsider, &ask(GROUP_NAME, 60), ct);
    assert_eq!(
        second.err(),
        Some(OperationError::AP0001ApprovalQuorumUnreachable)
    );
}

/// A just-in-time membership hides its holder from those who administer ordinary accounts.
/// They could have taken the account over before, so they still do not count.
#[qs_test]
async fn test_jit_active_requester_stays_dependent(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::AnyOne);
    let other = group(&mut txn, OTHER_NAME, f.manager, Some(MAX));
    add_member(&mut txn, UUID_IDM_HIGH_PRIVILEGE, other);
    add_member(&mut txn, UUID_IDM_SERVICE_DESK, f.approver_a);

    let first = request_as(&mut txn, f.requester, &ask(OTHER_NAME, 600), ct)
        .unwrap()
        .uuid;
    approve(&mut txn, f.approver_b, first, ct).unwrap();
    assert!(is_memberof(&mut txn, f.requester, other));
    assert_only_b_decides(&mut txn, &f, ct, "service desk, requester active elsewhere");

    // Someone who holds high privilege for good is out of their reach.
    add_member(&mut txn, UUID_IDM_HIGH_PRIVILEGE, f.outsider);
    let request = request_as(&mut txn, f.outsider, &ask(GROUP_NAME, 60), ct)
        .unwrap()
        .uuid;
    approve(&mut txn, f.approver_a, request, ct).expect("independent");
}

/// [Fixture::approver_a] may not read or decide on `request`.
fn assert_ruled_out(txn: &mut Txn<'_>, f: &Fixture, request: Uuid, ct: Duration) {
    let approver = ident(txn, f.approver_a);
    assert_eq!(
        super::super::jit_access_get_at(txn, &approver, request, odt(ct)).err(),
        Some(OperationError::AccessDenied)
    );
    assert_eq!(
        approve(txn, f.approver_a, request, ct),
        Err(OperationError::AccessDenied)
    );
    assert!(!is_memberof(txn, f.requester, f.group));
}

fn remove_member(txn: &mut Txn<'_>, group: Uuid, member: Uuid) {
    txn.internal_modify_uuid(
        group,
        &ModifyList::new_remove(Attribute::Member, PartialValue::Refer(member)),
    )
    .expect("remove member");
}

/// Who may approve is settled when the request is made: not whoever gives up their access
/// afterwards, nor whoever becomes an approver afterwards.
#[qs_test]
async fn test_jit_approvers_fixed_by_request(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::AnyOne);
    let team = group(&mut txn, "jit_team", f.manager, None);
    add_member(&mut txn, UUID_IDM_HIGH_PRIVILEGE, team);
    add_member(&mut txn, team, f.approver_b);
    let admin = ident(&mut txn, UUID_IDM_ADMIN);
    txn.approval_policy_enable(&admin, POLICY, false).unwrap();
    txn.approval_policy_create(
        &admin,
        &policy(
            "jit_team_policy",
            ApprovalPattern::AnyOne,
            vec![f.approver_a, team],
        ),
    )
    .unwrap();

    add_member(&mut txn, UUID_IDM_SERVICE_DESK, f.approver_a);
    let request = request_as(&mut txn, f.requester, &ask(GROUP_NAME, 60), ct)
        .unwrap()
        .uuid;
    remove_member(&mut txn, UUID_IDM_SERVICE_DESK, f.approver_a);
    assert_ruled_out(&mut txn, &f, request, ct);

    add_member(&mut txn, team, f.manager);
    assert_eq!(
        approve(&mut txn, f.manager, request, ct),
        Err(OperationError::AccessDenied)
    );
    // Nor does a record of such a decision count.
    let stored = txn.internal_search_uuid(request).unwrap();
    let resolved = approval_request_resolve(&mut txn, &stored, odt(ct)).unwrap();
    let mut decision = StoredApprovalDecision {
        approver_uuid: f.approver_a,
        approver_spn: String::new(),
        decision_time: odt(ct),
        decision_time_nanos: 0,
        action: ApprovalDecisionAction::Approve,
        comment: None,
        slots: BTreeSet::from([f.approver_a]),
        record_uuid: Uuid::new_v4(),
    };
    let snapshot = resolved.snapshot.as_ref().unwrap();
    let approved_at = |decision: &StoredApprovalDecision| {
        super::super::jit_approved_at(
            snapshot,
            odt(ct),
            &resolved.parties,
            std::slice::from_ref(decision),
        )
    };
    assert_eq!(approved_at(&decision), None);
    decision.approver_uuid = f.approver_b;
    decision.slots = BTreeSet::from([team]);
    assert!(approved_at(&decision).is_some());

    approve(&mut txn, f.approver_b, request, ct).expect("independent from the start");
    assert!(is_memberof(&mut txn, f.requester, f.group));
}

/// A just-in-time membership that ended recently still counts.
#[qs_test]
async fn test_jit_approver_recent_just_in_time(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::AnyOne);
    txn.internal_modify_uuid(
        UUID_IDM_SERVICE_DESK,
        &ModifyList::new_list(vec![
            Modify::Present(Attribute::Class, EntryClass::TimeBoundedGrant.to_value()),
            Modify::Present(Attribute::MaxGrantDuration, Value::Uint32(MAX)),
        ]),
    )
    .unwrap();
    let desk = request_as(&mut txn, f.approver_a, &ask("idm_service_desk", 600), ct)
        .unwrap()
        .uuid;
    approve(&mut txn, f.approver_b, desk, ct).unwrap();
    assert!(is_memberof(&mut txn, f.approver_a, UUID_IDM_SERVICE_DESK));
    let approver = ident(&mut txn, f.approver_a);
    txn.jit_access_revoke(&approver, desk).unwrap();
    assert!(!is_memberof(&mut txn, f.approver_a, UUID_IDM_SERVICE_DESK));
    txn.commit().expect("commit");

    let day = secs(24 * 60 * 60);
    for (after, counts) in [(secs(1), true), (day * 6, true), (day * 8, false)] {
        let ct = ct + after;
        let mut txn = server.write(ct).await.unwrap();
        let request = request_as(&mut txn, f.requester, &ask(GROUP_NAME, 60), ct)
            .unwrap()
            .uuid;
        if counts {
            assert_ruled_out(&mut txn, &f, request, ct);
        } else {
            approve(&mut txn, f.approver_a, request, ct).expect("long ago");
        }
    }
}

/// So does a time-bounded one.
#[qs_test]
async fn test_jit_approver_recent_time_bounded(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::AnyOne);
    let team = group(&mut txn, "jit_team", f.manager, Some(MAX));
    txn.internal_modify_uuid(
        f.requester,
        &ModifyList::new_purge_and_set(Attribute::EntryManagedBy, Value::Refer(team)),
    )
    .unwrap();
    let system = Identity::from_internal();
    txn.grant_time_bounded_member(&system, team, f.approver_a, None, odt(ct + secs(60)))
        .unwrap();
    txn.commit().expect("commit");

    let day = secs(24 * 60 * 60);
    for (after, counts) in [(secs(61), true), (day * 6, true), (day * 8, false)] {
        let ct = ct + after;
        let mut txn = server.write(ct).await.unwrap();
        txn.refresh_time_bounded_memberships().unwrap();
        assert!(!is_memberof(&mut txn, f.approver_a, team));
        let request = request_as(&mut txn, f.requester, &ask(GROUP_NAME, 60), ct)
            .unwrap()
            .uuid;
        if counts {
            assert_ruled_out(&mut txn, &f, request, ct);
        } else {
            approve(&mut txn, f.approver_a, request, ct).expect("long ago");
        }
    }
}

/// Controlling the entry manager of the requester counts as controlling the requester.
#[qs_test]
async fn test_jit_approver_controls_entry_manager(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::AnyOne);
    let team = group(&mut txn, "jit_team", f.approver_a, None);
    let service = service_account(&mut txn, "jit_service", f.approver_a);
    txn.commit().expect("commit");

    for (manager, route) in [(service, "service account"), (team, "group")] {
        let mut txn = server.write(ct).await.unwrap();
        txn.internal_modify_uuid(
            f.requester,
            &ModifyList::new_purge_and_set(Attribute::EntryManagedBy, Value::Refer(manager)),
        )
        .unwrap();
        assert_only_b_decides(&mut txn, &f, ct, route);
    }
}

fn service_account(txn: &mut Txn<'_>, name: &str, manager: Uuid) -> Uuid {
    let uuid = Uuid::new_v4();
    txn.internal_create(vec![entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (Attribute::Class, EntryClass::ServiceAccount.to_value()),
        (Attribute::Name, Value::new_iname(name)),
        (Attribute::DisplayName, Value::new_utf8s(name)),
        (Attribute::EntryManagedBy, Value::Refer(manager)),
        (Attribute::Uuid, Value::Uuid(uuid))
    )])
    .expect("service account");
    uuid
}

/// Controlling an account that controls the requester counts, whatever gives it that.
#[qs_test]
async fn test_jit_approver_controls_helper_account(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::AnyOne);
    let team = group(&mut txn, "jit_team", f.manager, None);
    add_member(&mut txn, team, f.approver_a);
    let owned = service_account(&mut txn, "jit_owned", f.approver_a);
    let team_owned = service_account(&mut txn, "jit_team_owned", team);
    let nested = group(&mut txn, "jit_nested", f.manager, None);
    add_member(&mut txn, nested, owned);
    let entry_managers = group(&mut txn, "jit_entry_managers", f.manager, None);
    txn.commit().expect("commit");

    // A service account in no such group is nothing to worry about.
    let mut txn = server.write(ct).await.unwrap();
    activate(&mut txn, &f, 60, ct);
    drop(txn);

    for (role, member, route) in [
        (UUID_IDM_SERVICE_DESK, owned, "help desk"),
        (UUID_IDM_SERVICE_DESK, team_owned, "help desk, by group"),
        (UUID_IDM_SERVICE_DESK, nested, "nested in the help desk"),
        (UUID_IDM_PEOPLE_ON_BOARDING, owned, "creates persons"),
        (entry_managers, owned, "in the entry manager"),
    ] {
        let mut txn = server.write(ct).await.unwrap();
        add_member(&mut txn, role, member);
        if role == entry_managers {
            txn.internal_modify_uuid(
                f.requester,
                &ModifyList::new_purge_and_set(Attribute::EntryManagedBy, Value::Refer(role)),
            )
            .unwrap();
        }
        assert_only_b_decides(&mut txn, &f, ct, route);
    }

    // The entry manager of a high privilege service account is for these to set, so they
    // control it, but not the built-in `idm_admin`.
    let mut txn = server.write(ct).await.unwrap();
    add_member(&mut txn, UUID_IDM_ACCESS_CONTROL_ADMINS, f.approver_a);
    activate(&mut txn, &f, 60, ct);
    drop(txn);
    let mut txn = server.write(ct).await.unwrap();
    add_member(&mut txn, UUID_IDM_ACCESS_CONTROL_ADMINS, f.approver_a);
    let own = service_account(&mut txn, "jit_own_admin", f.manager);
    add_member(&mut txn, UUID_IDM_PEOPLE_ADMINS, own);
    assert_only_b_decides(&mut txn, &f, ct, "sets the entry manager");
    drop(txn);

    // The same holds for what the requester controls.
    let mut txn = server.write(ct).await.unwrap();
    let requested = service_account(&mut txn, "jit_requested", f.requester);
    add_member(&mut txn, UUID_IDM_PEOPLE_ADMINS, requested);
    assert_eq!(
        request_as(&mut txn, f.requester, &ask(GROUP_NAME, 60), ct).err(),
        Some(OperationError::AP0001ApprovalQuorumUnreachable)
    );
}

/// Being able to join a group that controls the requester counts as being in it.
#[qs_test]
async fn test_jit_approver_controls_helper_group(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::AnyOne);
    let access_admin = person(&mut txn, "jit_access_admin");
    add_member(&mut txn, UUID_IDM_ACCESS_CONTROL_ADMINS, access_admin);
    // The entry managers of the receivers must be high privilege, as approvers are.
    let receivers = group(&mut txn, "jit_receivers", f.approver_a, None);
    let scope = group(&mut txn, "jit_scope", f.approver_b, None);
    add_member(&mut txn, scope, f.requester);
    let access_admin = ident(&mut txn, access_admin);
    txn.delegation_grant(
        &access_admin,
        "helpdesk",
        "jit_receivers",
        "jit_scope",
        None,
    )
    .expect("delegate");
    txn.commit().expect("commit");

    let mut txn = server.write(ct).await.unwrap();
    assert_only_b_decides(&mut txn, &f, ct, "entry manager of the receivers");
    // Someone out of the scope is not affected.
    let request = request_as(&mut txn, f.outsider, &ask(GROUP_NAME, 60), ct)
        .unwrap()
        .uuid;
    approve(&mut txn, f.approver_a, request, ct).expect("independent");
    drop(txn);

    // The same through a role that manages ordinary groups.
    let mut txn = server.write(ct).await.unwrap();
    txn.internal_modify_uuid(
        receivers,
        &ModifyList::new_purge_and_set(Attribute::EntryManagedBy, Value::Refer(f.approver_b)),
    )
    .unwrap();
    add_member(&mut txn, UUID_IDM_GROUP_ADMINS, f.approver_a);
    let request = request_as(&mut txn, f.requester, &ask(GROUP_NAME, 60), ct);
    assert_eq!(
        request.err(),
        Some(OperationError::AP0001ApprovalQuorumUnreachable)
    );
}

/// A recent time-bounded grant that a group of the approver held counts like their own,
/// also when it brought the next one.
#[qs_test]
async fn test_jit_approver_recent_time_bounded_by_group(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::AnyOne);
    let own = group(&mut txn, "jit_own", f.manager, None);
    let middle = group(&mut txn, "jit_middle", f.manager, Some(MAX));
    let team = group(&mut txn, "jit_team", f.manager, Some(MAX));
    add_member(&mut txn, own, f.approver_a);
    txn.internal_modify_uuid(
        f.requester,
        &ModifyList::new_purge_and_set(Attribute::EntryManagedBy, Value::Refer(team)),
    )
    .unwrap();
    let system = Identity::from_internal();
    for (target, member) in [(middle, own), (team, middle)] {
        txn.grant_time_bounded_member(&system, target, member, None, odt(ct + secs(60)))
            .unwrap();
    }
    txn.commit().expect("commit");

    let day = secs(24 * 60 * 60);
    for (after, counts) in [(secs(61), true), (day * 6, true), (day * 8, false)] {
        let ct = ct + after;
        let mut txn = server.write(ct).await.unwrap();
        txn.refresh_time_bounded_memberships().unwrap();
        assert!(!is_memberof(&mut txn, f.approver_a, team));
        let request = request_as(&mut txn, f.requester, &ask(GROUP_NAME, 60), ct)
            .unwrap()
            .uuid;
        if counts {
            assert_ruled_out(&mut txn, &f, request, ct);
        } else {
            approve(&mut txn, f.approver_a, request, ct).expect("long ago");
        }
    }
}

fn sync_account(txn: &mut Txn<'_>, name: &str) -> Uuid {
    let uuid = Uuid::new_v4();
    txn.internal_create(vec![entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::SyncAccount.to_value()),
        (Attribute::Name, Value::new_iname(name)),
        (Attribute::Uuid, Value::Uuid(uuid))
    )])
    .expect("sync account");
    uuid
}

/// A sync account sends persons, so whoever can create one, or act as one, creates persons.
#[qs_test]
async fn test_jit_approver_creates_persons_by_sync(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::AnyOne);
    let owned = service_account(&mut txn, "jit_owned", f.approver_a);
    let writers = group(&mut txn, "jit_token_writers", f.manager, None);
    txn.internal_create(vec![entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (
            Attribute::Class,
            EntryClass::AccessControlProfile.to_value()
        ),
        (Attribute::Class, EntryClass::AccessControlModify.to_value()),
        (
            Attribute::Class,
            EntryClass::AccessControlReceiverGroup.to_value()
        ),
        (
            Attribute::Class,
            EntryClass::AccessControlTargetScope.to_value()
        ),
        (Attribute::Name, Value::new_iname("jit_acp_sync_token")),
        (Attribute::AcpReceiverGroup, Value::ReferN(writers)),
        (
            Attribute::AcpTargetScope,
            Value::new_json_filter_s("{\"eq\":[\"class\",\"sync_account\"]}").expect("filter")
        ),
        (
            Attribute::AcpModifyPresentAttr,
            Value::new_iutf8n(Attribute::SyncTokenSession.as_str())
        )
    )])
    .expect("profile");
    txn.commit().expect("commit");

    for (member, route) in [(f.approver_a, "creates"), (owned, "creates, one step")] {
        let mut txn = server.write(ct).await.unwrap();
        add_member(&mut txn, UUID_DOMAIN_ADMINS, member);
        assert_only_b_decides(&mut txn, &f, ct, route);
    }
    for (member, route) in [(f.approver_a, "token"), (owned, "token, one step")] {
        // There is nothing to write a token of yet.
        let mut txn = server.write(ct).await.unwrap();
        add_member(&mut txn, writers, member);
        activate(&mut txn, &f, 60, ct);
        drop(txn);

        let mut txn = server.write(ct).await.unwrap();
        add_member(&mut txn, writers, member);
        sync_account(&mut txn, "jit_sync");
        assert_only_b_decides(&mut txn, &f, ct, route);
    }
}

/// A custom profile that lets `receiver` read the mails in `scope`.
fn mail_read_profile(txn: &mut Txn<'_>, name: &str, receiver: Uuid, scope: &str) {
    txn.internal_create(vec![entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (
            Attribute::Class,
            EntryClass::AccessControlProfile.to_value()
        ),
        (Attribute::Class, EntryClass::AccessControlSearch.to_value()),
        (
            Attribute::Class,
            EntryClass::AccessControlReceiverGroup.to_value()
        ),
        (
            Attribute::Class,
            EntryClass::AccessControlTargetScope.to_value()
        ),
        (Attribute::Name, Value::new_iname(name)),
        (Attribute::AcpReceiverGroup, Value::ReferN(receiver)),
        (
            Attribute::AcpTargetScope,
            Value::new_json_filter_s(scope).expect("filter")
        ),
        (
            Attribute::AcpSearchAttr,
            Value::new_iutf8n(Attribute::MessageTemplate.as_str())
        )
    )])
    .expect("profile");
}

fn set_mail(txn: &mut Txn<'_>, account: Uuid, address: &str) {
    txn.internal_modify_uuid(
        account,
        &ModifyList::new_purge_and_set(
            Attribute::Mail,
            Value::new_email_address_primary_s(address).expect("address"),
        ),
    )
    .expect("set the address");
}

/// The server mails credential reset links, so reading its mails counts, through the default
/// groups as well as through custom profiles.
#[qs_test]
async fn test_jit_approver_reads_mail(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::AnyOne);
    let all = group(&mut txn, "jit_mail_all", f.manager, None);
    let sent = group(&mut txn, "jit_mail_sent", f.manager, None);
    let some = group(&mut txn, "jit_mail_some", f.manager, None);
    for (name, receiver, scope) in [
        ("jit_acp_all", all, r#"{"eq":["class","outbound_message"]}"#),
        ("jit_acp_sent", sent, r#"{"pres":"sent_at"}"#),
        (
            "jit_acp_some",
            some,
            r#"{"eq":["mail_destination","requester@example.com"]}"#,
        ),
    ] {
        mail_read_profile(&mut txn, name, receiver, scope);
    }
    set_mail(&mut txn, f.outsider, "outsider@example.com");
    txn.commit().expect("commit");

    for (role, route) in [
        (UUID_IDM_MESSAGE_ADMINS, "message admins"),
        (UUID_IDM_MESSAGE_SENDERS, "message senders"),
        (all, "custom profile"),
        (sent, "custom profile, sent mails"),
    ] {
        let mut txn = server.write(ct).await.unwrap();
        add_member(&mut txn, role, f.approver_a);
        assert_only_b_decides(&mut txn, &f, ct, route);
    }

    // The mails of others tell nothing about the requester, their own do.
    let mut txn = server.write(ct).await.unwrap();
    add_member(&mut txn, some, f.approver_a);
    let request = request_as(&mut txn, f.outsider, &ask(GROUP_NAME, 60), ct)
        .unwrap()
        .uuid;
    approve(&mut txn, f.approver_a, request, ct).expect("independent");
    set_mail(&mut txn, f.requester, "requester@example.com");
    assert_only_b_decides(&mut txn, &f, ct, "custom profile, one address");
    drop(txn);

    // So do those of an account that controls the requester.
    let mut txn = server.write(ct).await.unwrap();
    add_member(&mut txn, some, f.approver_a);
    set_mail(&mut txn, f.manager, "requester@example.com");
    add_member(&mut txn, UUID_IDM_SERVICE_DESK, f.manager);
    assert_only_b_decides(&mut txn, &f, ct, "custom profile, mail of a helper");
    drop(txn);

    // Or those of one who reads the mails of the requester.
    let mut txn = server.write(ct).await.unwrap();
    let own = group(&mut txn, "jit_mail_own", f.manager, None);
    mail_read_profile(
        &mut txn,
        "jit_acp_own",
        own,
        r#"{"eq":["mail_destination","own@example.com"]}"#,
    );
    add_member(&mut txn, own, f.manager);
    add_member(&mut txn, some, f.approver_a);
    set_mail(&mut txn, f.requester, "own@example.com");
    set_mail(&mut txn, f.manager, "requester@example.com");
    // Profiles apply from the next transaction on.
    txn.reload().expect("reload");
    assert_only_b_decides(&mut txn, &f, ct, "custom profile, mail of a reader");
    drop(txn);

    // A requester who reads the mails of the approvers has nobody to decide.
    let mut txn = server.write(ct).await.unwrap();
    add_member(&mut txn, UUID_IDM_MESSAGE_SENDERS, f.requester);
    assert_eq!(
        request_as(&mut txn, f.requester, &ask(GROUP_NAME, 60), ct).err(),
        Some(OperationError::AP0001ApprovalQuorumUnreachable)
    );
}

/// Controlling an account or a group that reads the mails counts as well.
#[qs_test]
async fn test_jit_approver_controls_mail_reader(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::AnyOne);
    let owned = service_account(&mut txn, "jit_owned", f.approver_a);
    let team = group(&mut txn, "jit_team", f.approver_a, None);
    let sync = sync_account(&mut txn, "jit_sync");
    let synced = person(&mut txn, "jit_synced");
    txn.internal_modify_uuid(
        synced,
        &ModifyList::new_list(vec![
            Modify::Present(Attribute::Class, EntryClass::SyncObject.to_value()),
            Modify::Present(Attribute::SyncParentUuid, Value::Refer(sync)),
        ]),
    )
    .expect("synced");
    txn.commit().expect("commit");

    for (member, route) in [(owned, "owned reader"), (team, "owned group of readers")] {
        let mut txn = server.write(ct).await.unwrap();
        add_member(&mut txn, UUID_IDM_MESSAGE_SENDERS, member);
        assert_only_b_decides(&mut txn, &f, ct, route);
    }

    // Domain admins issue the token of the sync account that a reader comes from. For a
    // permanent membership no other sync account matters.
    let mut txn = server.write(ct).await.unwrap();
    add_member(&mut txn, UUID_DOMAIN_ADMINS, f.approver_a);
    let permanent = ApprovalOperationType::GroupMembershipHighPrivilege;
    let approvers = BTreeSet::from([f.approver_a, f.approver_b]);
    let parties = BTreeSet::from([f.requester]);
    assert_eq!(
        conflicting_approvers(&mut txn, &approvers, &parties, &permanent, odt(ct)),
        Ok(BTreeSet::new())
    );
    add_member(&mut txn, UUID_IDM_MESSAGE_SENDERS, synced);
    assert_eq!(
        conflicting_approvers(&mut txn, &approvers, &parties, &permanent, odt(ct)),
        Ok(BTreeSet::from([f.approver_a]))
    );
}

/// The mail sender, set up as in the guide, rules out nobody who was independent without it.
/// Access control admins, and so system admins, may choose its entry manager.
#[qs_test]
async fn test_jit_mail_sender_leaves_approvers(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::AnyOne);
    let mut members = BTreeMap::new();
    for group in default_high_privilege_groups(&mut txn) {
        let name = group.get_ava_single_iname(Attribute::Name).unwrap();
        let member = person(&mut txn, &format!("jit_in_{name}"));
        add_member(&mut txn, group.get_uuid(), member);
        members.insert(member, name.to_string());
    }
    let approvers = members.keys().copied().collect();
    let parties = BTreeSet::from([f.requester]);
    let conflicts = |txn: &mut Txn<'_>| {
        [
            ApprovalOperationType::GroupMembershipHighPrivilege,
            ApprovalOperationType::GroupMembershipJustInTime,
        ]
        .map(|operation| {
            conflicting_approvers(txn, &approvers, &parties, &operation, odt(ct))
                .unwrap()
                .iter()
                .map(|member| members[member].clone())
                .collect::<BTreeSet<_>>()
        })
    };
    let before = conflicts(&mut txn);
    let sender = service_account(&mut txn, "mail_sender", UUID_IDM_ADMINS);
    add_member(&mut txn, UUID_IDM_MESSAGE_SENDERS, sender);
    assert_eq!(conflicts(&mut txn), before);

    // Nor do the requests of these administrators lose every approver.
    let admin = txn.name_to_uuid("jit_in_system_admins").unwrap();
    let request = request_as(&mut txn, admin, &ask(GROUP_NAME, 60), ct)
        .expect("approvers")
        .uuid;
    approve(&mut txn, f.approver_a, request, ct).expect("independent");

    // Once the account does more than read mail they are not independent.
    add_member(&mut txn, UUID_IDM_ACCESS_CONTROL_ADMINS, f.approver_a);
    let request = request_as(&mut txn, f.outsider, &ask(GROUP_NAME, 60), ct)
        .unwrap()
        .uuid;
    approve(&mut txn, f.approver_a, request, ct).expect("independent");
    add_member(&mut txn, UUID_IDM_SERVICE_DESK, sender);
    assert_only_b_decides(&mut txn, &f, ct, "mail sender in the help desk");
}

fn default_high_privilege_groups(txn: &mut Txn<'_>) -> Vec<Arc<EntrySealedCommitted>> {
    txn.internal_search(filter!(f_and!([
        f_eq(Attribute::Class, EntryClass::Builtin.into()),
        f_eq(Attribute::Class, EntryClass::Group.into()),
        f_eq(
            Attribute::MemberOf,
            PartialValue::Refer(UUID_IDM_HIGH_PRIVILEGE)
        )
    ])))
    .unwrap()
}

/// Which default groups leave their members able to approve requests of ordinary persons.
/// The guide lists them.
#[qs_test]
async fn test_jit_default_groups_that_can_approve(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let mut can_not = Vec::new();
    for group in default_high_privilege_groups(&mut txn) {
        let name = group.get_ava_single_iname(Attribute::Name).unwrap();
        let member = person(&mut txn, &format!("jit_in_{name}"));
        add_member(&mut txn, group.get_uuid(), member);
        let dependent = super::super::super::independence::never_independent(
            &mut txn,
            &BTreeSet::from([member]),
        )
        .unwrap();
        if !dependent.is_empty() {
            can_not.push(name.to_string());
        }
    }
    can_not.sort();
    assert_eq!(
        can_not,
        [
            "domain_admins",
            "idm_admins",
            "idm_message_admins",
            "idm_message_senders",
            "idm_oauth2_account_admins",
            "idm_people_admins",
            "idm_people_on_boarding",
            "idm_radius_service_admins",
            "idm_service_desk",
            "idm_unix_admins",
            "system_admins",
        ]
    );
}

/// A policy that nobody can decide under says so, and says nothing otherwise.
#[qs_test]
async fn test_jit_policy_warns_without_approvers(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::AnyOne);
    let admin = ident(&mut txn, UUID_IDM_ADMIN);
    let member = person(&mut txn, "jit_admin");
    add_member(&mut txn, UUID_IDM_ADMINS, member);
    for (name, pattern, approvers) in [
        ("jit_admins", ApprovalPattern::AnyOne, vec![UUID_IDM_ADMINS]),
        (
            "jit_both",
            ApprovalPattern::All,
            vec![UUID_IDM_ADMINS, f.approver_a],
        ),
    ] {
        txn.approval_policy_create(&admin, &policy(name, pattern, approvers))
            .unwrap();
    }
    txn.commit().expect("commit");

    let mut txn = server.read().await.unwrap();
    for (name, warns) in [("jit_admins", true), ("jit_both", true), (POLICY, false)] {
        let policy = txn.approval_policy_get(&admin, name).unwrap();
        assert_eq!(!policy.warnings.is_empty(), warns, "{name}");
    }
    assert_eq!(
        txn.approval_policy_list(&admin)
            .unwrap()
            .iter()
            .filter(|policy| !policy.warnings.is_empty())
            .count(),
        2
    );
}

/// A delegated group can become high privilege later. `plugins::delegation_guard` checks what
/// is added to such a group, but a just-in-time membership is one of a person, and never
/// writes the group: it starts and ends there too, and the group stays guarded.
#[qs_test]
async fn test_jit_group_of_delegation(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::AnyOne);
    let access_admin = person(&mut txn, "jit_access_admin");
    add_member(&mut txn, UUID_IDM_ACCESS_CONTROL_ADMINS, access_admin);
    // The entry managers of these groups must be high privilege.
    add_member(&mut txn, UUID_IDM_HIGH_PRIVILEGE, f.manager);
    let receivers = group(&mut txn, "jit_receivers", f.manager, Some(MAX));
    let scope = group(&mut txn, "jit_scope", f.manager, None);
    let ordinary = person(&mut txn, "jit_ordinary");
    let nested = group(&mut txn, "jit_nested", ordinary, None);
    let access_admin = ident(&mut txn, access_admin);
    txn.delegation_grant(
        &access_admin,
        "helpdesk",
        "jit_receivers",
        "jit_scope",
        None,
    )
    .expect("delegate");
    add_member(&mut txn, UUID_IDM_HIGH_PRIVILEGE, receivers);
    add_member(&mut txn, scope, f.outsider);
    txn.commit().expect("commit");

    let mut txn = server.write(ct).await.unwrap();
    let request = request_as(&mut txn, f.requester, &ask("jit_receivers", 60), ct)
        .unwrap()
        .uuid;
    approve(&mut txn, f.approver_a, request, ct).expect("approve");
    assert!(is_memberof(&mut txn, f.requester, receivers));
    txn.commit().expect("commit");

    let mut txn = server.write(ct).await.unwrap();
    let manager = ident(&mut txn, f.manager);
    let filter = filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(receivers)));
    let nest = ModifyList::new_append(Attribute::Member, Value::ReferN(nested));
    assert_eq!(
        txn.impersonate_modify(&filter, &filter, &nest, &manager),
        Err(OperationError::DG0009DelegationEntryManaged)
    );
    drop(txn);

    let mut txn = server.write(ct).await.unwrap();
    let requester = ident(&mut txn, f.requester);
    txn.jit_access_revoke(&requester, request).expect("revoke");
    assert!(!is_memberof(&mut txn, f.requester, receivers));
}

/// Members of `idm_access_control_admins` can approve because the built-in `idm_admin`, who
/// administers people, is out of their reach. If they could write its credentials or entry
/// manager, they would control everybody.
#[qs_test]
async fn test_jit_idm_admin_out_of_reach(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let member = person(&mut txn, "jit_system_admin");
    let own = service_account(&mut txn, "jit_service", member);
    add_member(&mut txn, UUID_IDM_HIGH_PRIVILEGE, own);
    for role in [UUID_IDM_ACCESS_CONTROL_ADMINS, UUID_SYSTEM_ADMINS] {
        add_member(&mut txn, role, member);
        let admin = ident(&mut txn, member).project_reauthenticated(odt(ct));
        let targets = [UUID_IDM_ADMIN, own].map(|uuid| txn.internal_search_uuid(uuid).unwrap());
        let writes = txn
            .get_accesscontrols()
            .effective_permission_check(&admin, None, &targets)
            .unwrap();
        assert_eq!(writes[0].modify_pres, Access::Allow(BTreeSet::new()));
        assert_eq!(writes[0].modify_rem, Access::Allow(BTreeSet::new()));
        // It is not that they may not do this to any account.
        assert!(matches!(&writes[1].modify_pres,
            Access::Allow(attrs) if attrs.contains(&Attribute::EntryManagedBy)));
    }
}
