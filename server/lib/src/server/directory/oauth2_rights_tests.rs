//! Kubidm: rights to OAuth2 clients that are neither all nor nothing.

use super::*;
use crate::server::scim::{ScimCreateEvent, ScimDeleteEvent};
use kubidm_proto::internal::Filter as ProtoFilter;
use kubidm_proto::scim_v1::client::ScimEntryPostGeneric;

const CLIENT: Uuid = Uuid::from_u128(0x2f1d_0000_0000_4000_8000_0000_0000_0201);
const PUBLIC: Uuid = Uuid::from_u128(0x2f1d_0000_0000_4000_8000_0000_0000_0202);
const TEAM: Uuid = Uuid::from_u128(0x2f1d_0000_0000_4000_8000_0000_0000_0203);
const READER: Uuid = Uuid::from_u128(0x2f1d_0000_0000_4000_8000_0000_0000_0204);
const PROFILE: Uuid = Uuid::from_u128(0x2f1d_0000_0000_4000_8000_0000_0000_0205);
const KIND: DirectoryKind = DirectoryKind::Clients;

fn scopes(group: Uuid, scope: &str) -> Value {
    Value::new_oauthscopemap(group, btreeset![scope.to_string()]).expect("scopes")
}

fn client(name: &str, uuid: Uuid, class: EntryClass) -> EntryInitNew {
    entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (
            Attribute::Class,
            EntryClass::OAuth2ResourceServer.to_value()
        ),
        (Attribute::Class, class.to_value()),
        (Attribute::Uuid, Value::Uuid(uuid)),
        (Attribute::Name, Value::new_iname(name)),
        (Attribute::DisplayName, Value::new_utf8s(name)),
        (
            Attribute::OAuth2RsOriginLanding,
            Value::new_url_s("https://wiki.example.com/").expect("url")
        )
    )
}

/// `TEAM`, with `READER` in it, may read `reads` of all clients, may delete them with `delete`, and
/// `more` goes into the profile.
async fn setup(
    server: &QueryServer,
    reads: &[Attribute],
    delete: bool,
    more: &[(Attribute, Value)],
) {
    let mut txn = server.write(duration_from_epoch_now()).await.expect("txn");
    let mut wiki = client("wiki", CLIENT, EntryClass::OAuth2ResourceServerBasic);
    wiki.add_ava(
        Attribute::OAuth2RsScopeMap,
        scopes(UUID_IDM_ADMINS, "openid"),
    );
    wiki.add_ava(Attribute::OAuth2RsSupScopeMap, scopes(TEAM, "secret_extra"));
    wiki.add_ava(
        Attribute::OAuth2AllowInsecureClientDisablePkce,
        Value::new_bool(true),
    );
    wiki.add_ava(
        Attribute::OAuth2RsClaimMap,
        Value::OauthClaimValue("role".into(), TEAM, btreeset!["writer".to_string()]),
    );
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
        (Attribute::Name, Value::new_iname("some_rights")),
        (Attribute::Uuid, Value::Uuid(PROFILE)),
        (Attribute::AcpReceiverGroup, Value::ReferN(TEAM)),
        (
            Attribute::AcpTargetScope,
            Value::JsonFilt(ProtoFilter::Eq(
                Attribute::Class.to_string(),
                EntryClass::OAuth2ResourceServer.to_string()
            ))
        )
    );
    for attr in reads {
        acp.add_ava(Attribute::AcpSearchAttr, Value::new_iutf8n(attr.as_str()));
    }
    if delete {
        acp.add_ava(Attribute::Class, EntryClass::AccessControlDelete.to_value());
    }
    for (attr, value) in more {
        acp.add_ava(attr.clone(), value.clone());
    }
    txn.internal_create(vec![
        entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("reader")),
            (Attribute::DisplayName, Value::new_utf8s("reader")),
            (Attribute::Uuid, Value::Uuid(READER))
        ),
        entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("team")),
            (Attribute::Uuid, Value::Uuid(TEAM)),
            (Attribute::Member, Value::ReferN(READER))
        ),
        wiki,
        client("phone", PUBLIC, EntryClass::OAuth2ResourceServerPublic),
    ])
    .expect("create");
    txn.internal_create(vec![acp]).expect("profile");
    txn.commit().expect("commit");
}

const LIST: [Attribute; 4] = [
    Attribute::Class,
    Attribute::Name,
    Attribute::DisplayName,
    Attribute::Uuid,
];

fn reader(txn: &mut QueryServerReadTransaction, unlocked: bool) -> Identity {
    let entry = txn.internal_search_uuid(READER).expect("entry");
    if unlocked {
        Identity::from_impersonate_entry_readwrite(entry)
    } else {
        Identity::from_impersonate_entry_readonly(entry)
    }
}

/// What the profile does not allow to read is `None`, and not empty or a default.
#[qs_test]
async fn test_directory_oauth2_client_partial_rights(server: &QueryServer) {
    let mut reads = LIST.to_vec();
    reads.push(Attribute::OAuth2RsScopeMap);
    setup(server, &reads, false, &[]).await;
    let mut txn = server.read().await.expect("txn");
    let reader = reader(&mut txn, true);
    let wiki = txn
        .directory_oauth2_client(&reader, CLIENT)
        .expect("client");
    assert_eq!(wiki.scopes.as_ref().map(Vec::len), Some(1));
    assert_eq!((wiki.extra_scopes, wiki.claims), (None, None));
    assert_eq!((wiki.redirects, wiki.landing), (None, None));
    assert_eq!(wiki.settings, OAuth2ClientSettings::default());
    assert!(wiki.is_partial && !wiki.read_secret && !wiki.read_secret_now && !wiki.delete_now);
    assert_eq!(
        txn.directory_oauth2_client_secret(&reader, CLIENT),
        Err(OperationError::AccessDenied)
    );
    let record = txn.directory_record(&reader, KIND, CLIENT).expect("record");
    assert_eq!(record.rights, Default::default());
    assert_eq!(record.managed_by, None);
}

/// One setting that can't be read is enough to say so, and only if this type of client has it.
#[qs_test]
async fn test_directory_oauth2_client_one_missing_setting(server: &QueryServer) {
    let mut reads = LIST.to_vec();
    reads.extend([
        Attribute::OAuth2RsOriginLanding,
        Attribute::OAuth2RsOrigin,
        Attribute::OAuth2RsScopeMap,
        Attribute::OAuth2RsSupScopeMap,
        Attribute::OAuth2RsClaimMap,
        Attribute::OAuth2ConsentPromptEnable,
        Attribute::OAuth2AllowLocalhostRedirect,
        Attribute::OAuth2PreferShortUsername,
        Attribute::OAuth2IdTokenAlgorithm,
        Attribute::OAuth2RFC9068Tokens,
        Attribute::OAuth2RefreshTokenExpiry,
    ]);
    setup(server, &reads, false, &[]).await;
    let mut txn = server.read().await.expect("txn");
    let reader = reader(&mut txn, true);
    let mut client = |uuid| txn.directory_oauth2_client(&reader, uuid).expect("client");
    let wiki = client(CLIENT);
    assert_eq!(wiki.settings.requires_pkce, None);
    assert!(wiki.is_partial);
    // A public client can't turn PKCE off.
    let phone = client(PUBLIC);
    assert_eq!(phone.settings.requires_pkce, Some(true));
    assert!(!phone.is_partial);
}

/// Someone who may read the secret but not the name of a client can't see that there is one.
#[qs_test]
async fn test_directory_oauth2_client_secret_without_the_name(server: &QueryServer) {
    let reads = [
        Attribute::Class,
        Attribute::Uuid,
        Attribute::OAuth2RsBasicSecret,
    ];
    setup(server, &reads, false, &[]).await;
    let mut txn = server.read().await.expect("txn");
    let reader = reader(&mut txn, true);
    assert_eq!(
        txn.directory_oauth2_client_secret(&reader, CLIENT),
        Err(OperationError::NoMatchingEntries)
    );
    let list = txn.directory_list(&reader, KIND, "", 1, 50).expect("list");
    assert_eq!(list.total, 0);
}

/// A profile that takes a confirmation of the last minute, for the secret and for deleting. The
/// session can still be unlocked when that is over.
#[qs_test]
async fn test_directory_oauth2_client_needs_recent_reauth(server: &QueryServer) {
    let mut reads = LIST.to_vec();
    reads.push(Attribute::OAuth2RsBasicSecret);
    let more = [
        (Attribute::AcpRequireReauth, Value::Bool(true)),
        (Attribute::AcpReauthMaxAge, Value::Uint32(60)),
    ];
    setup(server, &reads, true, &more).await;
    // Or they would not see the client at all without the profile.
    let mut txn = server.write(duration_from_epoch_now()).await.expect("txn");
    txn.internal_modify_uuid(
        CLIENT,
        &ModifyList::new_append(Attribute::OAuth2RsScopeMap, scopes(TEAM, "openid")),
    )
    .expect("modify");
    txn.commit().expect("commit");

    let mut txn = server.read().await.expect("txn");
    let now = txn.get_accesscontrols().get_curtime();
    let fresh = reader(&mut txn, true).project_last_verified_at(Some(now));
    let old = fresh.project_last_verified_at(Some(now - time::Duration::seconds(61)));
    let locked = reader(&mut txn, false);
    for (ident, allowed) in [(&fresh, true), (&old, false), (&locked, false)] {
        let wiki = txn.directory_oauth2_client(ident, CLIENT).expect("client");
        assert!(wiki.read_secret);
        assert_eq!((wiki.read_secret_now, wiki.delete_now), (allowed, allowed));
        let record = txn.directory_record(ident, KIND, CLIENT).expect("record");
        assert!(record.rights.delete);
        let secret = txn.directory_oauth2_client_secret(ident, CLIENT);
        assert_eq!(secret.is_ok(), allowed);
        assert!(allowed || secret == Err(OperationError::AccessDenied));
    }
}

/// Over the limits of the session, the list says so, and the page of one client still opens.
#[qs_test]
async fn test_directory_oauth2_client_limits(server: &QueryServer) {
    setup(server, &LIST, false, &[]).await;
    let mut txn = server.write(duration_from_epoch_now()).await.expect("txn");
    let app = |n| {
        client(
            &format!("app_{n:02}"),
            Uuid::new_v4(),
            EntryClass::OAuth2ResourceServerPublic,
        )
    };
    txn.internal_create((0..60).map(app).collect())
        .expect("create");
    txn.commit().expect("commit");

    let mut txn = server.read().await.expect("txn");
    let mut reader = reader(&mut txn, false);
    let all = txn.directory_list(&reader, KIND, "", 2, 50).expect("list");
    assert_eq!((all.total, all.pages, all.rows.len()), (62, 2, 12));

    reader.limits_mut().search_max_results = 10;
    for query in ["", "app"] {
        assert_eq!(
            txn.directory_list(&reader, KIND, query, 1, 50).err(),
            Some(OperationError::ResourceLimit),
            "{query}"
        );
    }
    let one = txn.directory_list(&reader, KIND, "app_07", 1, 50);
    assert_eq!(one.expect("list").total, 1);
    assert_eq!(
        txn.directory_position(&reader, KIND, CLIENT),
        Err(OperationError::ResourceLimit)
    );
    assert!(txn.directory_oauth2_client(&reader, CLIENT).is_ok());
    assert!(txn.directory_record(&reader, KIND, CLIENT).is_ok());
}

/// Delete a client that does not exist, and then the one of `setup`.
async fn delete_as(
    server: &QueryServer,
    reads: &[Attribute],
    delete: bool,
    unlocked: bool,
) -> [Result<(), OperationError>; 2] {
    setup(server, reads, delete, &[]).await;
    let mut txn = server.read().await.expect("txn");
    let ident = reader(&mut txn, unlocked);
    drop(txn);
    let mut txn = server.write(duration_from_epoch_now()).await.expect("txn");
    [Uuid::new_v4(), CLIENT].map(|uuid| {
        let class = EntryClass::OAuth2ResourceServer;
        txn.scim_delete(ScimDeleteEvent::new(ident.clone(), uuid, class))
    })
}

#[qs_test]
async fn test_delete_oauth2_client_without_the_right(server: &QueryServer) {
    let [_, there] = delete_as(server, &LIST, false, true).await;
    assert_eq!(there, Err(OperationError::AccessDenied));
}

#[qs_test]
async fn test_delete_oauth2_client_in_a_locked_session(server: &QueryServer) {
    let [_, there] = delete_as(server, &LIST, true, false).await;
    assert_eq!(there, Err(OperationError::AccessDenied));
}

/// It can't be told from one that does not exist.
#[qs_test]
async fn test_delete_oauth2_client_that_is_hidden(server: &QueryServer) {
    let [missing, there] = delete_as(server, &LIST[1..3], true, true).await;
    assert!(there.is_err());
    assert_eq!(missing, there);
}

#[qs_test]
async fn test_delete_oauth2_client_with_the_right(server: &QueryServer) {
    let [_, there] = delete_as(server, &LIST, true, true).await;
    assert_eq!(there, Ok(()));
}

/// Create a public client as the form does, without a group and with one, for someone who may read
/// `reads` and set `sets`.
async fn create_as(
    server: &QueryServer,
    reads: &[Attribute],
    sets: &[Attribute],
) -> [Result<(), OperationError>; 2] {
    let classes = [
        EntryClass::Object,
        EntryClass::Account,
        EntryClass::OAuth2ResourceServer,
        EntryClass::OAuth2ResourceServerPublic,
    ];
    let mut more = vec![(Attribute::Class, EntryClass::AccessControlCreate.to_value())];
    more.extend(classes.map(|class| (Attribute::AcpCreateClass, class.to_value())));
    more.extend(sets.iter().map(|attr| {
        let attr = Value::new_iutf8n(attr.as_str());
        (Attribute::AcpCreateAttr, attr)
    }));
    setup(server, reads, false, &more).await;
    let mut txn = server.read().await.expect("txn");
    let ident = reader(&mut txn, true);
    assert!(txn.directory_may_create(&ident, KIND));
    drop(txn);

    let mut answers = [Ok(()), Ok(())];
    for (with_group, answer) in [false, true].into_iter().zip(&mut answers) {
        let mut attrs = serde_json::json!({
            "name": "made",
            "displayname": "Made",
            "oauth2_rs_origin_landing": "https://made.example.com/",
            "oauth2_strict_redirect_uri": true,
        });
        if with_group {
            attrs["oauth2_rs_scope_map"] =
                serde_json::json!([{ "groupUuid": TEAM, "scopes": ["openid"] }]);
        }
        let entry: ScimEntryPostGeneric = serde_json::from_value(attrs).expect("entry");
        let classes = [
            EntryClass::Account,
            EntryClass::OAuth2ResourceServer,
            EntryClass::OAuth2ResourceServerPublic,
        ];
        // Not committed.
        let mut txn = server.write(duration_from_epoch_now()).await.expect("txn");
        *answer = ScimCreateEvent::try_from(ident.clone(), &classes, entry, &mut txn)
            .and_then(|event| txn.scim_create(event))
            .map(|_| ());
    }
    answers
}

const SETS: [Attribute; 6] = [
    Attribute::Class,
    Attribute::Name,
    Attribute::DisplayName,
    Attribute::OAuth2RsOriginLanding,
    Attribute::OAuth2StrictRedirectUri,
    Attribute::OAuth2RsScopeMap,
];

#[qs_test]
async fn test_create_oauth2_client_without_the_right_to_set_scopes(server: &QueryServer) {
    let answers = create_as(server, &LIST, &SETS[..5]).await;
    assert_eq!(answers, [Ok(()), Err(OperationError::AccessDenied)]);
}

/// The form has words of its own for this answer.
#[qs_test]
async fn test_create_oauth2_client_without_the_right_to_see_it(server: &QueryServer) {
    let [without_group, _] = create_as(server, &[Attribute::Description], &SETS).await;
    assert_eq!(without_group, Err(OperationError::NoMatchingEntries));
}
