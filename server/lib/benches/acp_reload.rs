//! Kubidm: what a write costs when it reloads the access controls, compared with the same
//! kind of write that does not (see `server::delegation`). Run it with:
//!
//! `cargo test --release -p kubidmd_lib --bench acp_reload -- --nocapture`

use kubidmd_lib::entry::{Entry, EntryInit, EntryNew};
use kubidmd_lib::entry_init;
use kubidmd_lib::prelude::*;
use kubidmd_lib::testkit::{setup_test, TestConfiguration};
use std::time::Instant;

const DELEGATIONS: usize = 20;
const MANAGED_ENTRIES: usize = 500;
const ITERATIONS: u32 = 50;

type NewEntry = Entry<EntryInit, EntryNew>;

fn group(name: &str, uuid: Uuid) -> NewEntry {
    entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Group.to_value()),
        (Attribute::Name, Value::new_iname(name)),
        (Attribute::Uuid, Value::Uuid(uuid))
    )
}

/// The mean time to apply `modlist(i)` to `target` in its own transaction, commit
/// included.
async fn bench(
    server: &QueryServer,
    name: &str,
    target: Uuid,
    modlist: impl Fn(u32) -> ModifyList<ModifyInvalid>,
) {
    let start = Instant::now();
    for i in 0..ITERATIONS {
        let mut txn = server
            .write(duration_from_epoch_now())
            .await
            .expect("write transaction");
        txn.internal_modify_uuid(target, &modlist(i))
            .expect("modify");
        txn.commit().expect("commit");
    }
    println!("{name}: {:?}/iteration", start.elapsed() / ITERATIONS);
}

#[tokio::test]
async fn bench_acp_reload() {
    let server = setup_test(TestConfiguration::default()).await;
    let [manager_a, manager_b, managed] = std::array::from_fn(|_| Uuid::new_v4());
    let mut txn = server
        .write(duration_from_epoch_now())
        .await
        .expect("write transaction");
    let mut entries = vec![
        group("manager_a", manager_a),
        group("manager_b", manager_b),
        group("managed", managed),
    ];
    for i in 0..MANAGED_ENTRIES {
        let mut entry = group(&format!("managed_{i}"), Uuid::new_v4());
        entry.add_ava(Attribute::EntryManagedBy, Value::Refer(manager_a));
        entries.push(entry);
    }
    for i in 0..DELEGATIONS {
        entries.push(group(&format!("receivers_{i}"), Uuid::new_v4()));
        entries.push(group(&format!("scope_{i}"), Uuid::new_v4()));
    }
    txn.internal_create(entries).expect("create");
    let internal = CreateEvent::new_internal(Vec::new()).ident;
    for i in 0..DELEGATIONS {
        txn.delegation_grant(
            &internal,
            "helpdesk",
            &format!("receivers_{i}"),
            &format!("scope_{i}"),
            None,
        )
        .expect("grant");
    }
    txn.commit().expect("commit");

    println!("{DELEGATIONS} delegations, {MANAGED_ENTRIES} entries with an entry manager");
    bench(&server, "no reload (description)", managed, |i| {
        ModifyList::new_purge_and_set(
            Attribute::Description,
            Value::new_utf8(format!("description {i}")),
        )
    })
    .await;
    bench(&server, "reload (entry manager)", managed, |i| {
        let manager = if i % 2 == 0 { manager_a } else { manager_b };
        ModifyList::new_purge_and_set(Attribute::EntryManagedBy, Value::Refer(manager))
    })
    .await;
}
