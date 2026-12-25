//! Kubidm: a merge can give an entry that the schema refuses, for example if one server gave a group
//! its first temporary member, and another one made it a POSIX group. Both change the class, and only
//! the later change counts. Such an entry goes to the recycle bin, on each server for itself, so all
//! servers must come to the same result once they have the same changes.

use super::{repl_entry, repl_initialise, repl_modify, repl_pull, repl_settle};
use crate::prelude::*;
use crate::value::TimeBoundedMember;
use time::OffsetDateTime;

const SECOND: Duration = Duration::from_secs(1);
const GROUP: Uuid = uuid::uuid!("7d3f8f4e-52a4-4f0b-9f0e-5a3c1d2b6e01");
const MEMBER: Uuid = uuid::uuid!("7d3f8f4e-52a4-4f0b-9f0e-5a3c1d2b6e02");

async fn is_live(server: &QueryServer, uuid: Uuid) -> bool {
    repl_entry(server, uuid).await.mask_recycled_ts().is_some()
}

fn grant(now: Duration) -> Vec<Modify> {
    let until = OffsetDateTime::UNIX_EPOCH + now + Duration::from_secs(86400);
    vec![
        Modify::Present(Attribute::Class, EntryClass::TimeBoundedGrant.to_value()),
        Modify::Present(
            Attribute::TimeBoundedMemberAttr,
            Value::TimeBoundedMember(TimeBoundedMember::new(MEMBER, None, until)),
        ),
    ]
}

/// A third server pulls between the grant and its end, so only that one sees an entry that the
/// schema refuses. All of them have the same changes in the end.
async fn split(a: &QueryServer, b: &QueryServer, c: &QueryServer) -> Duration {
    let ct = duration_from_epoch_now();
    for to in [b, c] {
        let mut from = a.read().await.unwrap();
        let mut to = to.write(ct).await.unwrap();
        repl_initialise(&mut from, &mut to)
            .and_then(|()| to.commit())
            .unwrap();
    }
    let mut txn = a.write(ct + SECOND).await.unwrap();
    txn.internal_create(vec![
        entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("member")),
            (Attribute::Uuid, Value::Uuid(MEMBER)),
            (Attribute::DisplayName, Value::new_utf8s("member"))
        ),
        entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("group")),
            (Attribute::Uuid, Value::Uuid(GROUP))
        ),
    ])
    .unwrap();
    txn.commit().unwrap();
    repl_settle(&[a, b, c], ct + SECOND * 2).await;

    repl_modify(a, ct + SECOND * 3, GROUP, grant(ct)).await;
    let posix = Modify::Present(Attribute::Class, EntryClass::PosixGroup.to_value());
    repl_modify(b, ct + SECOND * 4, GROUP, vec![posix]).await;
    assert!(repl_pull(a, c, ct + SECOND * 5).await);
    assert!(repl_pull(b, c, ct + SECOND * 5).await);
    assert!(!is_live(c, GROUP).await);

    let end = Modify::Purged(Attribute::TimeBoundedMemberAttr);
    repl_modify(a, ct + SECOND * 6, GROUP, vec![end]).await;
    repl_settle(&[a, b, c], ct + SECOND * 7).await;
    ct + SECOND * 8
}

#[qs_pair_test]
async fn test_repl_schema_conflict_same_everywhere(a: &QueryServer, b: &QueryServer) {
    let c = &crate::testkit::setup_test(Default::default()).await;
    split(a, b, c).await;
    let live = [
        is_live(a, GROUP).await,
        is_live(b, GROUP).await,
        is_live(c, GROUP).await,
    ];
    assert_eq!(live, [true, true, true]);
}

/// The server that has the group in the recycle bin removes it for good after a week, and that
/// reaches the others.
#[qs_pair_test]
async fn test_repl_schema_conflict_purge(a: &QueryServer, b: &QueryServer) {
    let c = &crate::testkit::setup_test(Default::default()).await;
    let ct = split(a, b, c).await + Duration::from_secs(RECYCLEBIN_MAX_AGE + 1);
    let mut txn = c.write(ct).await.unwrap();
    txn.purge_recycled().unwrap();
    txn.commit().unwrap();
    repl_settle(&[a, b, c], ct + SECOND).await;
    for server in [a, b, c] {
        assert!(is_live(server, GROUP).await);
    }
}
