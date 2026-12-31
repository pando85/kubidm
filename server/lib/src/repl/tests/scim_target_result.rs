//! Kubidm: whether the result of a provisioning target is of the time after it was switched, on a
//! server that got the changes by replication.

use super::{repl_entry, repl_initialise, repl_modify, repl_pull, repl_qs_write, repl_settle};
use crate::prelude::*;
use crate::server::scim_provisioning::{settings_id, ScimTargetHealth};

const TARGET: Uuid = uuid::uuid!("9d4e8a16-1c4b-4c53-b7a5-3e2f6f0c8b01");
const SECOND: Duration = Duration::from_secs(1);

async fn health(server: &QueryServer) -> ScimTargetHealth {
    let mut txn = server.read().await.unwrap();
    let admin = txn.internal_search_uuid(UUID_ADMIN).expect("admin");
    let ident = Identity::from_impersonate_entry_readonly(admin);
    txn.scim_target_health(&ident)
        .expect("targets")
        .pop()
        .expect("target")
}

async fn id_of_settings(server: &QueryServer) -> String {
    let target = repl_entry(server, TARGET).await;
    settings_id(&target)
}

fn set(attr: Attribute, value: bool) -> Vec<Modify> {
    vec![
        Modify::Purged(attr.clone()),
        Modify::Present(attr, Value::Bool(value)),
    ]
}

/// `server_a` runs the engine, and somebody switches the target on `server_b`.
#[qs_pair_test]
async fn test_repl_scim_target_result(server_a: &QueryServer, server_b: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut a_txn = server_a.write(ct).await.unwrap();
    let mut b_txn = server_b.read().await.unwrap();
    repl_initialise(&mut b_txn, &mut a_txn)
        .and_then(|_| a_txn.commit())
        .expect("initialise");
    drop(b_txn);

    let ct = ct + SECOND;
    repl_qs_write(server_a, ct, |txn| {
        txn.internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (
                Attribute::Class,
                EntryClass::ScimProvisioningTarget.to_value()
            ),
            (Attribute::Name, Value::new_iname("wiki")),
            (Attribute::Uuid, Value::Uuid(TARGET)),
            (Attribute::ScimTargetEnabled, Value::Bool(true)),
            (
                Attribute::ScimTargetUrl,
                Value::new_url_s("https://scim.example.com/scim/v2").expect("url")
            )
        )])
        .expect("target");
    })
    .await;
    let ct = ct + SECOND;
    repl_qs_write(server_a, ct, |txn| {
        txn.scim_target_record_status(TARGET, Some(ct), None, 4)
            .expect("status");
    })
    .await;
    repl_settle(&[server_a, server_b], ct).await;
    assert_eq!(health(server_b).await.pending, Some(4));
    let settings = id_of_settings(server_b).await;
    assert_eq!(settings, id_of_settings(server_a).await);

    // A trial on B, and a run on A that did not know about it yet, and that is older.
    let run_at = ct + SECOND;
    let ct = run_at + SECOND;
    repl_modify(server_b, ct, TARGET, set(Attribute::ScimTargetDryRun, true)).await;
    repl_qs_write(server_a, run_at, |txn| {
        txn.scim_target_record_status(TARGET, Some(run_at), None, 2)
            .expect("status");
    })
    .await;
    repl_settle(&[server_a, server_b], ct).await;
    for server in [server_a, server_b] {
        let target = health(server).await;
        assert!(target.dry_run);
        assert_eq!(target.pending, None);
        assert!(target.no_result_since.is_some());
    }

    // The trial has a result, with the same number.
    let ct = ct + SECOND;
    repl_qs_write(server_a, ct, |txn| {
        txn.scim_target_record_status(TARGET, Some(ct), None, 2)
            .expect("status");
    })
    .await;
    assert!(repl_pull(server_a, server_b, ct).await);
    let target = health(server_b).await;
    assert_eq!((target.pending, target.no_result_since), (Some(2), None));

    // No setting changed until now. One that changes on A is another one on B too.
    assert_eq!(settings, id_of_settings(server_b).await);
    let ct = ct + SECOND;
    repl_modify(
        server_a,
        ct,
        TARGET,
        set(Attribute::ScimTargetDeprovisionDelete, true),
    )
    .await;
    assert!(repl_pull(server_a, server_b, ct).await);
    assert_ne!(settings, id_of_settings(server_b).await);
}
