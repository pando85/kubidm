//! What the web interface asks for, and how it saves.

use super::*;

fn view(
    txn: &mut QueryServerReadTransaction<'_>,
    reader: Uuid,
    run: Uuid,
    ct: Duration,
) -> Result<AccessReviewRunView, OperationError> {
    let ident = ident_of(txn, reader);
    txn.access_review_run_view(&ident, run, ct)
}

fn choose(
    member: Uuid,
    seen: Option<Uuid>,
    action: AccessReviewAction,
    reason: Option<&str>,
) -> AccessReviewChoice {
    AccessReviewChoice {
        member,
        seen,
        action,
        reason: reason.map(str::to_string),
    }
}

#[qs_test]
async fn test_access_review_view_who_may(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.expect("write");
    let f = setup(&mut txn);
    add(&mut txn, f.group, f.rita);
    let run = start(&mut txn, f.boss, &request(f.group, &[f.rita, f.rob]));
    decide(&mut txn, f.rob, run, AccessReviewAction::Remove, &[f.bob]).expect("remove");
    txn.commit().expect("commit");

    let mut txn = server.read().await.expect("read");
    // A reviewer decides on everybody but themselves.
    let rita = view(&mut txn, f.rita, run, ct).expect("rita");
    assert!(rita.can_decide);
    assert_eq!(rita.conflicts, BTreeSet::from([f.rita]));
    assert_eq!(rita.latest.keys().collect::<Vec<_>>(), [&f.bob]);
    assert_eq!(rita.run.members.len(), 4);
    let rob = view(&mut txn, f.rob, run, ct).expect("rob");
    assert!(rob.can_decide && rob.conflicts.is_empty());

    // A review administrator who does not review only reads. Anyone else learns nothing.
    let boss = view(&mut txn, f.boss, run, ct).expect("boss");
    assert!(!boss.can_decide && boss.conflicts.is_empty());
    for run in [run, Uuid::new_v4()] {
        assert_eq!(
            view(&mut txn, f.alice, run, ct).err(),
            Some(OperationError::AccessDenied)
        );
    }
    let alice = ident_of(&mut txn, f.alice);
    let rows = txn.access_review_run_history(&alice, 5, ct).expect("rows");
    assert!(rows.is_empty());

    // Nobody decides after the deadline.
    let late = view(&mut txn, f.rita, run, ct + WEEK).expect("late");
    assert!(!late.can_decide);
    assert_eq!(late.run.summary.state, AccessReviewRunState::Closing);
}

#[qs_test]
async fn test_access_review_history(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.expect("write");
    let f = setup(&mut txn);
    let run = start(&mut txn, f.boss, &request(f.group, &[f.rita]));
    decide(&mut txn, f.rita, run, AccessReviewAction::Remove, &[f.bob]).expect("remove");
    txn.commit().expect("commit");
    assert_eq!(sweep(server, ct + WEEK + SETTLE).await, 1);

    let later = ct + WEEK + WEEK;
    let mut txn = server.write(later).await.expect("write");
    let ident = ident_of(&mut txn, f.boss);
    let mut second = request(f.group, &[f.rita]);
    second.name = "second".to_string();
    txn.access_review_create(&ident, &second).expect("create");
    txn.commit().expect("commit");

    let mut txn = server.read().await.expect("read");
    let rita = ident_of(&mut txn, f.rita);
    let rows = txn
        .access_review_run_history(&rita, 1, later)
        .expect("rows");
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].summary.state, AccessReviewRunState::Open);
    assert_eq!((rows[0].kept, rows[0].removed), (0, 0));
    assert_eq!(rows[1].summary.state, AccessReviewRunState::Closed);
    assert_eq!((rows[1].kept, rows[1].removed), (2, 1));
    // The limit is for those that are over.
    let rows = txn
        .access_review_run_history(&rita, 0, later)
        .expect("rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].summary.review_name, "second");
}

#[qs_test]
async fn test_access_review_save(server: &QueryServer) {
    const KEEP: AccessReviewAction = AccessReviewAction::Keep;
    const REMOVE: AccessReviewAction = AccessReviewAction::Remove;

    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.expect("write");
    let f = setup(&mut txn);
    let run = start(&mut txn, f.boss, &request(f.group, &[f.rita, f.rob]));
    let rita = ident_of(&mut txn, f.rita);
    let count =
        |txn: &mut QueryServerWriteTransaction<'_>| load_records(txn, run).expect("records").len();

    // Several at once are one record. The same again is none.
    let choices = [
        choose(f.alice, None, KEEP, None),
        choose(f.bob, None, REMOVE, Some(" left ")),
    ];
    assert_eq!(
        txn.access_review_save(&rita, run, &choices),
        Ok(AccessReviewSaved::Recorded(2))
    );
    assert_eq!(
        txn.access_review_save(&rita, run, &choices),
        Ok(AccessReviewSaved::Recorded(0))
    );
    assert_eq!(count(&mut txn), 1);
    let first = load_records(&mut txn, run).expect("records")[0].uuid;
    txn.commit().expect("commit");

    // Someone else decides differently. Whoever did not see it can't overrule it unawares, and then
    // nothing else is recorded either.
    let mut txn = server
        .write(ct + Duration::from_secs(60))
        .await
        .expect("write");
    decide(&mut txn, f.rob, run, KEEP, &[f.bob]).expect("keep");
    assert_eq!(
        txn.access_review_save(
            &rita,
            run,
            &[
                choose(f.bob, Some(first), REMOVE, Some("another reason")),
                choose(f.carol, None, REMOVE, None),
            ]
        ),
        Ok(AccessReviewSaved::Changed(BTreeSet::from([f.bob])))
    );
    assert_eq!(count(&mut txn), 2);
    // What the reviewer left as it was stays as it is now.
    assert_eq!(
        txn.access_review_save(
            &rita,
            run,
            &[
                choose(f.bob, Some(first), REMOVE, None),
                choose(f.carol, None, REMOVE, None),
            ]
        ),
        Ok(AccessReviewSaved::Recorded(1))
    );
    assert_eq!(count(&mut txn), 3);
    let second = load_records(&mut txn, run)
        .expect("records")
        .iter()
        .find(|record| record.reviewer.uuid == f.rob)
        .expect("the record of rob")
        .uuid;
    // Knowing of it, they can.
    assert_eq!(
        txn.access_review_save(&rita, run, &[choose(f.bob, Some(second), REMOVE, None)]),
        Ok(AccessReviewSaved::Recorded(1))
    );
    txn.commit().expect("commit");

    // The rules are those of `access_review_decide`.
    let mut txn = server
        .write(ct + Duration::from_secs(120))
        .await
        .expect("write");
    let nothing = |who: &Identity, txn: &mut QueryServerWriteTransaction<'_>| {
        txn.access_review_save(who, run, &[]).err()
    };
    let read_only =
        Identity::from_impersonate_entry_readonly(txn.internal_search_uuid(f.rita).expect("rita"));
    let boss = ident_of(&mut txn, f.boss);
    let alice = ident_of(&mut txn, f.alice);
    for who in [&read_only, &boss, &alice] {
        assert_eq!(nothing(who, &mut txn), Some(OperationError::AccessDenied));
    }
    txn.internal_modify_uuid(
        f.alice,
        &ModifyList::new_purge_and_set(Attribute::EntryManagedBy, Value::Refer(f.rita)),
    )
    .expect("manage");
    let rita = ident_of(&mut txn, f.rita);
    assert_eq!(
        txn.access_review_save(&rita, run, &[choose(f.alice, None, REMOVE, None)]),
        Ok(AccessReviewSaved::Changed(BTreeSet::from([f.alice])))
    );
    let seen = load_records(&mut txn, run)
        .expect("records")
        .iter()
        .find(|record| record.decisions.contains_key(&f.alice))
        .map(|record| record.uuid);
    assert_eq!(
        txn.access_review_save(&rita, run, &[choose(f.alice, seen, REMOVE, None)]),
        Err(OperationError::AR0002AccessReviewOwnMembership)
    );
    drop(txn);
    let mut txn = server.write(ct + WEEK).await.expect("write");
    assert_eq!(
        nothing(&rita, &mut txn),
        Some(OperationError::AR0001AccessReviewNotOpen)
    );
}
