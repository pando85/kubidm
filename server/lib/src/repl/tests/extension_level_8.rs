//! Kubidm: the data that extension level 8 adds, across replicas.

use super::{repl_incremental_idm, repl_initialise, repl_push, repl_qs_write};
use crate::idm::credupdatesession::{
    CredentialUpdateIntentTokenExchange, InitCredentialUpdateIntentEvent,
};
use crate::prelude::*;
use crate::value::{CredUpdateSessionPerms, IntentTokenIssuer, IntentTokenState};
use std::collections::BTreeMap;

const PERSON: Uuid = uuid::uuid!("9d4e8a16-1c4b-4c53-b7a5-3e2f6f0c8a01");
const HELPER: Uuid = uuid::uuid!("9d4e8a16-1c4b-4c53-b7a5-3e2f6f0c8a02");

/// Both servers with `PERSON`, and `HELPER` who is at the help desk.
async fn setup(a: &QueryServer, b: &QueryServer, ct: Duration) {
    let mut a_txn = a.write(ct).await.unwrap();
    let mut b_txn = b.read().await.unwrap();
    repl_initialise(&mut b_txn, &mut a_txn)
        .and_then(|_| a_txn.commit())
        .expect("initialise");
    drop(b_txn);
    repl_qs_write(a, ct, |txn| {
        for (uuid, name) in [(PERSON, "level8_person"), (HELPER, "level8_helper")] {
            txn.internal_create(vec![entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Account.to_value()),
                (Attribute::Class, EntryClass::Person.to_value()),
                (Attribute::Name, Value::new_iname(name)),
                (Attribute::DisplayName, Value::new_utf8s(name)),
                (Attribute::Uuid, Value::Uuid(uuid))
            )])
            .expect("person");
        }
        txn.internal_modify_uuid(
            UUID_IDM_SERVICE_DESK,
            &ModifyList::new_append(Attribute::Member, Value::ReferN(HELPER)),
        )
        .expect("member");
    })
    .await;
    repl_push(a, b, ct).await;
}

async fn person(server: &QueryServer) -> std::sync::Arc<EntrySealedCommitted> {
    let mut txn = server.read().await.unwrap();
    txn.internal_search_uuid(PERSON).expect("person")
}

async fn links(server: &QueryServer) -> BTreeMap<String, IntentTokenState> {
    person(server)
        .await
        .get_ava_as_intenttokens(Attribute::CredentialUpdateIntentToken)
        .cloned()
        .unwrap_or_default()
}

/// The choice about the guide reaches the other replica, and does not undo what an
/// administrator changes there at the same time.
#[qs_pair_test]
async fn test_repl_ui_guide_hidden(server_a: &QueryServer, server_b: &QueryServer) {
    let ct = duration_from_epoch_now();
    setup(server_a, server_b, ct).await;

    let ct = ct + Duration::from_secs(1);
    repl_qs_write(server_b, ct, |txn| {
        txn.internal_modify_uuid(
            PERSON,
            &ModifyList::new_list(vec![
                Modify::Present(Attribute::Class, EntryClass::PosixAccount.to_value()),
                Modify::Present(Attribute::GidNumber, Value::new_uint32(12345)),
            ]),
        )
        .expect("posix");
    })
    .await;
    let ct = ct + Duration::from_secs(1);
    repl_qs_write(server_a, ct, |txn| {
        txn.internal_modify_uuid(
            PERSON,
            &ModifyList::new_purge_and_set(Attribute::UiGuideHidden, Value::Bool(true)),
        )
        .expect("hide");
    })
    .await;
    repl_push(server_a, server_b, ct).await;
    repl_push(server_b, server_a, ct).await;
    for server in [server_a, server_b] {
        let entry = person(server).await;
        assert_eq!(
            entry.get_ava_single_bool(Attribute::UiGuideHidden),
            Some(true)
        );
        assert!(entry.attribute_equality(Attribute::Class, &EntryClass::PosixAccount.into()));
    }

    let ct = ct + Duration::from_secs(1);
    repl_qs_write(server_b, ct, |txn| {
        txn.internal_modify_uuid(PERSON, &ModifyList::new_purge(Attribute::UiGuideHidden))
            .expect("show");
    })
    .await;
    repl_push(server_b, server_a, ct).await;
    for server in [server_a, server_b] {
        assert!(!person(server)
            .await
            .attribute_pres(Attribute::UiGuideHidden));
    }
}

/// Who made a link reaches the other replica in every state of the link, also if nobody is
/// known.
#[qs_pair_test]
async fn test_repl_reset_link_issuer(server_a: &QueryServer, server_b: &QueryServer) {
    let ct = duration_from_epoch_now();
    setup(server_a, server_b, ct).await;

    let perms = CredUpdateSessionPerms {
        ext_cred_portal_can_view: false,
        primary_can_edit: true,
        passkeys_can_edit: true,
        attested_passkeys_can_edit: false,
        unixcred_can_edit: false,
        sshpubkey_can_edit: false,
    };
    let max_ttl = ct + Duration::from_secs(3600);
    let issuers = [
        None,
        Some(IntentTokenIssuer {
            uuid: HELPER,
            verified_ago: None,
        }),
        Some(IntentTokenIssuer {
            uuid: HELPER,
            verified_ago: Some(Duration::from_secs(90)),
        }),
    ];
    let states: BTreeMap<String, IntentTokenState> = issuers
        .into_iter()
        .enumerate()
        .flat_map(|(i, issuer)| {
            [
                (
                    format!("valid-{i}"),
                    IntentTokenState::Valid {
                        max_ttl,
                        perms,
                        issuer,
                    },
                ),
                (
                    format!("open-{i}"),
                    IntentTokenState::InProgress {
                        max_ttl,
                        perms,
                        issuer,
                        session_id: Uuid::new_v4(),
                        session_ttl: max_ttl,
                    },
                ),
            ]
        })
        .collect();
    repl_qs_write(server_a, ct, |txn| {
        txn.internal_modify_uuid(
            PERSON,
            &ModifyList::new_list(
                states
                    .iter()
                    .map(|(code, state)| {
                        Modify::Present(
                            Attribute::CredentialUpdateIntentToken,
                            Value::IntentToken(code.clone(), state.clone()),
                        )
                    })
                    .collect(),
            ),
        )
        .expect("links");
    })
    .await;
    repl_push(server_a, server_b, ct).await;
    assert_eq!(links(server_a).await, states);
    assert_eq!(links(server_b).await, states);
}

/// A link that is made on one server and opened on the other follows the same rule.
#[qs_pair_test]
async fn test_repl_reset_link_ends(server_a: &QueryServer, server_b: &QueryServer) {
    let ct = duration_from_epoch_now();
    setup(server_a, server_b, ct).await;
    let origin = Url::parse("https://idm.example.com").unwrap();
    let (idms_a, _a_delayed, _a_audit) = IdmServer::new(server_a.clone(), &origin, true, ct)
        .await
        .expect("idm server");
    let (idms_b, _b_delayed, _b_audit) = IdmServer::new(server_b.clone(), &origin, true, ct)
        .await
        .expect("idm server");

    let ct = ct + Duration::from_secs(1);
    let mut write = idms_a.proxy_write(ct).await.unwrap();
    let ident = write
        .qs_write
        .impersonate_uuid_as_readwrite_identity(HELPER)
        .expect("identity");
    let link = write
        .init_credential_update_intent(
            &InitCredentialUpdateIntentEvent::new(ident, PERSON, None),
            ct,
        )
        .expect("issue");
    write.commit().expect("commit");
    repl_incremental_idm(server_a, &idms_b, ct).await;

    let open = |ct: Duration| {
        let exchange = CredentialUpdateIntentTokenExchange {
            intent_id: link.intent_id.clone(),
        };
        let idms_b = &idms_b;
        async move {
            let mut write = idms_b.proxy_write(ct).await.unwrap();
            write
                .exchange_intent_credential_update(exchange, ct)
                .map(|_| ())
        }
    };
    assert_eq!(open(ct).await, Ok(()));

    let ct = ct + Duration::from_secs(1);
    repl_qs_write(server_a, ct, |txn| {
        txn.internal_modify_uuid(
            UUID_IDM_HIGH_PRIVILEGE,
            &ModifyList::new_append(Attribute::Member, Value::ReferN(PERSON)),
        )
        .expect("promote");
    })
    .await;
    // Not known here yet.
    assert_eq!(open(ct).await, Ok(()));
    repl_incremental_idm(server_a, &idms_b, ct).await;
    assert_eq!(
        open(ct).await,
        Err(OperationError::CU0011IntentTokenRefused)
    );
}
