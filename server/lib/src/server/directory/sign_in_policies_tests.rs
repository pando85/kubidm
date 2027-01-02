use super::*;
use time::OffsetDateTime;

const ADMIN: Uuid = Uuid::from_u128(0x2f35_0000_0000_4000_8000_0000_0000_0001);
const READER: Uuid = Uuid::from_u128(0x2f35_0000_0000_4000_8000_0000_0000_0002);
const TEAM: Uuid = Uuid::from_u128(0x2f35_0000_0000_4000_8000_0000_0000_0003);
const WIKI: Uuid = Uuid::from_u128(0x2f35_0000_0000_4000_8000_0000_0000_0004);
const CHAT: Uuid = Uuid::from_u128(0x2f35_0000_0000_4000_8000_0000_0000_0005);
const SEES_POLICIES: Uuid = Uuid::from_u128(0x2f35_0000_0000_4000_8000_0000_0000_0006);

fn person(name: &str, uuid: Uuid) -> EntryInitNew {
    entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (Attribute::Class, EntryClass::Person.to_value()),
        (Attribute::Name, Value::new_iname(name)),
        (Attribute::DisplayName, Value::new_utf8s(name)),
        (Attribute::Uuid, Value::Uuid(uuid))
    )
}

fn client(name: &str, uuid: Uuid) -> EntryInitNew {
    entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (
            Attribute::Class,
            EntryClass::OAuth2ResourceServer.to_value()
        ),
        (
            Attribute::Class,
            EntryClass::OAuth2ResourceServerPublic.to_value()
        ),
        (Attribute::Uuid, Value::Uuid(uuid)),
        (Attribute::Name, Value::new_iname(name)),
        (Attribute::DisplayName, Value::new_utf8s(name)),
        (
            Attribute::OAuth2RsOriginLanding,
            Value::new_url_s("https://app.example.com/").expect("url")
        ),
        (
            Attribute::OAuth2RsOrigin,
            Value::new_urln_s("https://app.example.com/cb").expect("url")
        )
    )
}

async fn write<T>(
    server: &QueryServer,
    change: impl FnOnce(&mut QueryServerWriteTransaction<'_>) -> Result<T, OperationError>,
) -> Result<T, OperationError> {
    let mut txn = server.write(duration_from_epoch_now()).await.expect("txn");
    let done = change(&mut txn)?;
    txn.commit().expect("commit");
    Ok(done)
}

async fn setup(server: &QueryServer) {
    write(server, |txn| {
        txn.internal_create(vec![
            person("admin_of_apps", ADMIN),
            person("reader", READER),
            client("wiki", WIKI),
            client("chat", CHAT),
            entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Group.to_value()),
                (Attribute::Name, Value::new_iname("team")),
                (Attribute::Uuid, Value::Uuid(TEAM)),
                (Attribute::Member, Value::ReferN(READER))
            ),
        ])?;
        txn.internal_modify_uuid(
            UUID_IDM_OAUTH2_ADMINS,
            &ModifyList::new_append(Attribute::Member, Value::ReferN(ADMIN)),
        )
    })
    .await
    .expect("setup")
}

async fn session(server: &QueryServer, uuid: Uuid, unlocked: bool) -> Identity {
    let mut txn = server.read().await.expect("txn");
    let entry = txn.internal_search_uuid(uuid).expect("entry");
    if unlocked {
        Identity::from_impersonate_entry_readwrite(entry)
    } else {
        Identity::from_impersonate_entry_readonly(entry)
    }
}

async fn detail(
    server: &QueryServer,
    ident: &Identity,
    uuid: Uuid,
) -> Result<DirectorySignInPolicyDetail, OperationError> {
    let mut txn = server.read().await.expect("txn");
    txn.directory_sign_in_policy(ident, uuid)
}

async fn change(
    server: &QueryServer,
    ident: &Identity,
    uuid: Uuid,
    seen: &str,
    change: SignInPolicyChange,
) -> Result<SignInPolicyChanged, OperationError> {
    write(server, |txn| {
        txn.sign_in_policy_change(ident, uuid, seen, &change)
    })
    .await
}

fn texts(values: &[&str]) -> BTreeSet<String> {
    values.iter().map(|value| value.to_string()).collect()
}

fn settings() -> SignInPolicySettings {
    SignInPolicySettings {
        name: "wiki_from_the_office".to_string(),
        description: Some("Only from the office".to_string()),
        clients: BTreeSet::from([WIKI]),
        groups: BTreeSet::from([TEAM]),
        minimum: Some(CredentialType::Passkey),
        max_auth_age: Some(3600),
        networks: texts(&["10.0.0.0/8", "2001:db8::/32"]),
        windows: texts(&["mon-fri 08:00-18:00"]),
    }
}

#[qs_test]
async fn test_sign_in_policy_create_change_and_delete(server: &QueryServer) {
    setup(server).await;
    let admin = session(server, ADMIN, true).await;
    let uuid = write(server, |txn| txn.sign_in_policy_create(&admin, &settings()))
        .await
        .expect("create");

    let found = detail(server, &admin, uuid).await.expect("policy");
    assert_eq!(found.shown.settings, settings());
    // A new one refuses nobody.
    assert!(found.shown.report_only);
    let names = |refs: &[DirectoryRef]| -> Vec<String> {
        refs.iter().map(|entry| entry.name.clone()).collect()
    };
    assert_eq!(names(&found.shown.clients), ["wiki"]);
    assert_eq!(names(&found.shown.groups), ["team"]);
    // They can open the client.
    assert!(matches!(
        found
            .shown
            .clients
            .first()
            .and_then(|entry| entry.entry.as_ref()),
        Some((DirectoryKind::Clients, _))
    ));
    assert!(found.may_change && found.change_now);
    assert!(found.may_delete && found.delete_now);
    let locked = session(server, ADMIN, false).await;
    let looked = detail(server, &locked, uuid).await.expect("policy");
    assert!(looked.may_change && !looked.change_now);
    assert!(looked.may_delete && !looked.delete_now);

    // Written in another way, this is the same. So nothing is written, and the id stays.
    let same = SignInPolicySettings {
        name: " Wiki_from_the_office".to_string(),
        windows: texts(&["Mon-Fri 08:00-18:00"]),
        ..settings()
    };
    assert_eq!(
        change(
            server,
            &admin,
            uuid,
            &found.seen,
            SignInPolicyChange::Settings(Box::new(same))
        )
        .await,
        Ok(SignInPolicyChanged::Done)
    );
    assert_eq!(
        detail(server, &admin, uuid).await.expect("policy").seen,
        found.seen
    );

    // Everything can be changed and taken away.
    let other = SignInPolicySettings {
        name: "chat_all".to_string(),
        clients: BTreeSet::from([CHAT]),
        ..SignInPolicySettings::default()
    };
    assert_eq!(
        change(
            server,
            &admin,
            uuid,
            &found.seen,
            SignInPolicyChange::Settings(Box::new(other.clone()))
        )
        .await,
        Ok(SignInPolicyChanged::Done)
    );
    let after = detail(server, &admin, uuid).await.expect("policy");
    assert_eq!(after.shown.settings, other);
    assert!(after.shown.report_only);
    assert_ne!(after.seen, found.seen);

    // Who still has the old page changes nothing.
    for late in [
        SignInPolicyChange::Settings(Box::new(settings())),
        SignInPolicyChange::ReportOnly(false),
        SignInPolicyChange::Delete,
    ] {
        assert_eq!(
            change(server, &admin, uuid, &found.seen, late).await,
            Ok(SignInPolicyChanged::Conflict)
        );
    }
    assert_eq!(detail(server, &admin, uuid).await, Ok(after.clone()));

    assert_eq!(
        change(
            server,
            &admin,
            uuid,
            &after.seen,
            SignInPolicyChange::ReportOnly(false)
        )
        .await,
        Ok(SignInPolicyChanged::Done)
    );
    let enforced = detail(server, &admin, uuid).await.expect("policy");
    assert!(!enforced.shown.report_only);
    assert_ne!(enforced.seen, after.seen);

    // A locked session can look at it, and no more.
    for refused in [
        SignInPolicyChange::Settings(Box::new(settings())),
        SignInPolicyChange::ReportOnly(true),
        SignInPolicyChange::Delete,
    ] {
        assert_eq!(
            change(server, &locked, uuid, &enforced.seen, refused).await,
            Err(OperationError::AccessDenied)
        );
    }

    assert_eq!(
        change(
            server,
            &admin,
            uuid,
            &enforced.seen,
            SignInPolicyChange::Delete
        )
        .await,
        Ok(SignInPolicyChanged::Done)
    );
    assert_eq!(
        detail(server, &admin, uuid).await.err(),
        Some(OperationError::NoMatchingEntries)
    );
}

#[qs_test]
async fn test_directory_sign_in_policies_of_a_client(server: &QueryServer) {
    setup(server).await;
    let admin = session(server, ADMIN, true).await;
    for (name, clients) in [
        ("zoo", vec![WIKI]),
        ("both", vec![WIKI, CHAT]),
        ("none", vec![]),
    ] {
        let settings = SignInPolicySettings {
            name: name.to_string(),
            clients: clients.into_iter().collect(),
            ..SignInPolicySettings::default()
        };
        write(server, |txn| txn.sign_in_policy_create(&admin, &settings))
            .await
            .expect("create");
    }
    let mut txn = server.read().await.expect("txn");
    for (client, expected) in [
        (None, vec!["both", "none", "zoo"]),
        (Some(WIKI), vec!["both", "zoo"]),
        (Some(CHAT), vec!["both"]),
        (Some(TEAM), vec![]),
    ] {
        let found: Vec<String> = txn
            .directory_sign_in_policies(&admin, client)
            .expect("policies")
            .into_iter()
            .map(|policy| policy.settings.name)
            .collect();
        assert_eq!(found, expected, "{client:?}");
    }
}

#[qs_test]
async fn test_sign_in_policies_for_others(server: &QueryServer) {
    setup(server).await;
    let admin = session(server, ADMIN, true).await;
    let uuid = write(server, |txn| txn.sign_in_policy_create(&admin, &settings()))
        .await
        .expect("create");
    let seen = detail(server, &admin, uuid).await.expect("policy").seen;

    let hidden = |ident: Identity, seen: String| async move {
        let mut txn = server.read().await.expect("txn");
        assert_eq!(txn.directory_sign_in_policies(&ident, None), Ok(Vec::new()));
        assert!(!txn.directory_may_create_sign_in_policy(&ident));
        drop(txn);
        assert_eq!(
            detail(server, &ident, uuid).await.err(),
            Some(OperationError::NoMatchingEntries)
        );
        // Not that it is there, nor that it changed.
        for seen in [seen.as_str(), ""] {
            assert_eq!(
                change(server, &ident, uuid, seen, SignInPolicyChange::Delete).await,
                Err(OperationError::NoMatchingEntries)
            );
        }
        assert_eq!(
            write(server, |txn| txn.sign_in_policy_create(&ident, &settings())).await,
            Err(OperationError::AccessDenied)
        );
    };
    hidden(session(server, READER, true).await, seen.clone()).await;

    // They can read all but the networks. So there is none, and not one for every network.
    let sees = |attrs: Vec<Attribute>| {
        let mut acp = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (
                Attribute::Class,
                EntryClass::AccessControlProfile.to_value()
            ),
            (
                Attribute::Class,
                EntryClass::AccessControlTargetScope.to_value()
            ),
            (
                Attribute::Class,
                EntryClass::AccessControlReceiverGroup.to_value()
            ),
            (Attribute::Class, EntryClass::AccessControlSearch.to_value()),
            (Attribute::Name, Value::new_iname("team_sees_policies")),
            (Attribute::Uuid, Value::Uuid(SEES_POLICIES)),
            (Attribute::AcpReceiverGroup, Value::ReferN(TEAM)),
            (
                Attribute::AcpTargetScope,
                Value::JsonFilt(ProtoFilter::Eq(
                    Attribute::Class.to_string(),
                    EntryClass::SignInPolicy.to_string()
                ))
            )
        );
        for attr in attrs {
            acp.add_ava(Attribute::AcpSearchAttr, Value::new_iutf8n(attr.as_str()));
        }
        acp
    };
    let but_the_networks = SHOWN
        .iter()
        .filter(|attr| **attr != Attribute::SignInPolicySourceCidr)
        .cloned()
        .chain([Attribute::Uuid])
        .collect();
    write(server, |txn| {
        txn.internal_create(vec![sees(but_the_networks)])
    })
    .await
    .expect("create");
    hidden(session(server, READER, true).await, seen.clone()).await;

    write(server, |txn| {
        txn.internal_modify_uuid(
            SEES_POLICIES,
            &ModifyList::new_append(
                Attribute::AcpSearchAttr,
                Value::new_iutf8n(Attribute::SignInPolicySourceCidr.as_str()),
            ),
        )
    })
    .await
    .expect("modify");
    let reader = session(server, READER, true).await;
    let found = detail(server, &reader, uuid).await.expect("policy");
    assert!(!found.may_change && !found.change_now);
    assert!(!found.may_delete && !found.delete_now);
    // The policy is for them too.
    assert!(!found
        .reader_groups
        .is_disjoint(&found.shown.settings.groups));
    for refused in [
        SignInPolicyChange::Settings(Box::new(SignInPolicySettings {
            max_auth_age: None,
            ..settings()
        })),
        SignInPolicyChange::ReportOnly(false),
        SignInPolicyChange::Delete,
    ] {
        assert_eq!(
            change(server, &reader, uuid, &found.seen, refused).await,
            Err(OperationError::AccessDenied)
        );
    }
}

#[qs_test]
async fn test_directory_sign_in_policy_names(server: &QueryServer) {
    setup(server).await;
    let admin = session(server, ADMIN, true).await;
    let uuid = write(server, |txn| txn.sign_in_policy_create(&admin, &settings()))
        .await
        .expect("create");

    let mut txn = server.read().await.expect("txn");
    // A group is not a client, a client is not a group, and nobody is neither.
    let clients = texts(&["wiki", "team", "nobody_has_this", "not a name"]);
    let groups = texts(&["team", "chat", &TEAM.to_string()]);
    for policy in [None, Some(uuid)] {
        assert_eq!(
            txn.directory_sign_in_policy_names(&admin, policy, &clients, &groups),
            Ok(SignInPolicyNames {
                clients: BTreeSet::from([WIKI]),
                groups: BTreeSet::from([TEAM]),
                unknown_clients: vec![
                    "nobody_has_this".to_string(),
                    "not a name".to_string(),
                    "team".to_string()
                ],
                unknown_groups: vec!["chat".to_string()],
            })
        );
    }
    drop(txn);

    // They can see the policy, but can't change it or make one before they unlock.
    let locked = session(server, ADMIN, false).await;
    let mut txn = server.read().await.expect("txn");
    assert!(txn.directory_may_create_sign_in_policy(&locked));
    for policy in [None, Some(uuid)] {
        assert_eq!(
            txn.directory_sign_in_policy_names(&locked, policy, &clients, &groups),
            Err(OperationError::AccessDenied)
        );
    }
    drop(txn);

    let reader = session(server, READER, true).await;
    let mut txn = server.read().await.expect("txn");
    for (policy, refused) in [
        (None, OperationError::AccessDenied),
        (Some(uuid), OperationError::NoMatchingEntries),
    ] {
        assert_eq!(
            txn.directory_sign_in_policy_names(&reader, policy, &clients, &groups),
            Err(refused)
        );
    }
}

/// The administrators of clients may change and delete clients too. Here, only policies.
#[qs_test]
async fn test_sign_in_policy_change_is_only_for_policies(server: &QueryServer) {
    async fn ids(server: &QueryServer) -> [String; 2] {
        let mut txn = server.read().await.expect("txn");
        [TEAM, WIKI].map(|uuid| {
            let entry = txn.internal_search_uuid(uuid).expect("entry");
            let attrs: Vec<_> = SHOWN
                .iter()
                .cloned()
                .chain([Attribute::DisplayName, Attribute::Member])
                .collect();
            changes_id(&entry, &attrs)
        })
    }

    setup(server).await;
    let admin = session(server, ADMIN, true).await;
    let policy = write(server, |txn| txn.sign_in_policy_create(&admin, &settings()))
        .await
        .expect("create");
    let of_policy = detail(server, &admin, policy).await.expect("policy").seen;

    let before = ids(server).await;
    for (uuid, seen) in [(TEAM, &before[0]), (WIKI, &before[1])] {
        for seen in [seen, &of_policy] {
            for refused in [
                SignInPolicyChange::Settings(Box::new(settings())),
                SignInPolicyChange::ReportOnly(false),
                SignInPolicyChange::Delete,
            ] {
                assert_eq!(
                    change(server, &admin, uuid, seen, refused).await,
                    Err(OperationError::NoMatchingEntries)
                );
            }
        }
    }
    assert_eq!(ids(server).await, before);
}

/// What the form says about a network or a time is what the server says when it refuses it.
#[qs_test]
async fn test_sign_in_policy_refuses_what_the_form_refuses(server: &QueryServer) {
    use crate::idm::signin_policy::{SourceNetwork, TimeWindow};
    use std::str::FromStr;

    setup(server).await;
    let admin = session(server, ADMIN, true).await;
    for (networks, windows, attr, said) in [
        (
            texts(&["10.0.0.0/33"]),
            texts(&[]),
            Attribute::SignInPolicySourceCidr,
            SourceNetwork::from_str("10.0.0.0/33").expect_err("a network"),
        ),
        (
            texts(&[]),
            texts(&["funday 08:00-18:00"]),
            Attribute::SignInPolicyTimeWindow,
            TimeWindow::from_str("funday 08:00-18:00").expect_err("a time"),
        ),
    ] {
        let wrong = SignInPolicySettings {
            networks,
            windows,
            ..settings()
        };
        assert_eq!(
            write(server, |txn| txn.sign_in_policy_create(&admin, &wrong)).await,
            Err(OperationError::InvalidAttribute(format!("{attr}: {said}")))
        );
    }
    let now = OffsetDateTime::UNIX_EPOCH + duration_from_epoch_now();
    assert!(TimeWindow::from_str("00:00-24:00").is_ok_and(|window| window.contains(now)));
}
