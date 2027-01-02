use super::*;

const PROVIDER_ADMIN: Uuid = Uuid::from_u128(0x2f36_0000_0000_4000_8000_0000_0000_0001);
const LINK_ADMIN: Uuid = Uuid::from_u128(0x2f36_0000_0000_4000_8000_0000_0000_0002);
const ADA: Uuid = Uuid::from_u128(0x2f36_0000_0000_4000_8000_0000_0000_0003);
const BEN: Uuid = Uuid::from_u128(0x2f36_0000_0000_4000_8000_0000_0000_0004);
const CHIEF: Uuid = Uuid::from_u128(0x2f36_0000_0000_4000_8000_0000_0000_0005);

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

async fn write<T>(
    server: &QueryServer,
    change: impl FnOnce(&mut QueryServerWriteTransaction<'_>) -> Result<T, OperationError>,
) -> Result<T, OperationError> {
    let mut txn = server.write(duration_from_epoch_now()).await.expect("txn");
    let done = change(&mut txn)?;
    txn.commit()?;
    Ok(done)
}

async fn setup(server: &QueryServer) {
    write(server, |txn| {
        txn.internal_create(vec![
            person("provider_admin", PROVIDER_ADMIN),
            person("link_admin", LINK_ADMIN),
            person("ada", ADA),
            person("ben", BEN),
            person("chief", CHIEF),
        ])?;
        for (group, member) in [
            (UUID_IDM_OAUTH2_CLIENT_ADMINS, PROVIDER_ADMIN),
            (UUID_IDM_OAUTH2_ACCOUNT_ADMINS, LINK_ADMIN),
            (UUID_IDM_HIGH_PRIVILEGE, CHIEF),
        ] {
            txn.internal_modify_uuid(
                group,
                &ModifyList::new_append(Attribute::Member, Value::ReferN(member)),
            )?;
        }
        Ok(())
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

fn url(address: &str) -> Option<Url> {
    Some(Url::parse(address).expect("url"))
}

fn settings(name: &str) -> FederationSettings {
    FederationSettings {
        name: name.to_string(),
        display_name: Some("Example Cloud".to_string()),
        description: Some("For the people of the other office".to_string()),
        client_id: "kubidm".to_string(),
        issuer: url("https://idp.example.com/"),
        authorisation_endpoint: url("https://idp.example.com/authorise"),
        token_endpoint: url("https://idp.example.com/token"),
        introspection_endpoint: url("https://idp.example.com/introspect"),
        jwks_uri: url("https://idp.example.com/keys"),
        scopes: BTreeSet::from(["openid".to_string(), "email".to_string()]),
    }
}

async fn create(server: &QueryServer, ident: &Identity, name: &str) -> Uuid {
    write(server, |txn| {
        txn.federation_create(ident, &settings(name), "first secret")
    })
    .await
    .expect("create")
}

async fn detail(
    server: &QueryServer,
    ident: &Identity,
    uuid: Uuid,
) -> Result<DirectoryFederationDetail, OperationError> {
    let mut txn = server.read().await.expect("txn");
    txn.directory_federation(ident, uuid)
}

async fn change(
    server: &QueryServer,
    ident: &Identity,
    uuid: Uuid,
    seen: &str,
    change: FederationChange,
) -> Result<FederationChanged, OperationError> {
    write(server, |txn| {
        txn.federation_change(ident, uuid, seen, &change)
    })
    .await
}

async fn link(server: &QueryServer, ident: &Identity, person: Uuid) -> Option<DirectoryPersonLink> {
    let mut txn = server.read().await.expect("txn");
    txn.directory_person_link(ident, person).expect("link")
}

async fn change_link(
    server: &QueryServer,
    ident: &Identity,
    person: Uuid,
    change: LinkChange,
) -> Result<LinkChanged, OperationError> {
    write(server, |txn| txn.person_link_change(ident, person, &change)).await
}

fn new_link(provider: Uuid, subject: &str) -> LinkChange {
    LinkChange::Link(NewLink {
        provider,
        login_name: "someone@example.com".to_string(),
        subject: subject.to_string(),
    })
}

async fn stored_secret(server: &QueryServer, uuid: Uuid) -> String {
    let mut txn = server.read().await.expect("txn");
    txn.internal_search_uuid(uuid)
        .expect("entry")
        .get_ava_single_utf8(Attribute::OAuth2ClientSecret)
        .expect("secret")
        .to_string()
}

#[qs_test]
async fn test_federation_create_change_and_delete(server: &QueryServer) {
    setup(server).await;
    let admin = session(server, PROVIDER_ADMIN, true).await;
    let uuid = create(server, &admin, "example").await;

    let found = detail(server, &admin, uuid).await.expect("provider");
    assert_eq!(found.shown.settings, settings("example"));
    assert_eq!(found.shown.linked, 0);
    assert!(found.may_change && found.change_now);
    assert!(found.may_replace_secret && found.replace_secret_now);
    assert!(found.may_delete && found.delete_now);
    let locked = session(server, PROVIDER_ADMIN, false).await;
    let looked = detail(server, &locked, uuid).await.expect("provider");
    assert!(looked.may_change && !looked.change_now);
    assert!(looked.may_replace_secret && !looked.replace_secret_now);
    assert!(looked.may_delete && !looked.delete_now);

    // Written in another way, this is the same. So nothing is written, and the id stays.
    let same = FederationSettings {
        name: " Example".to_string(),
        display_name: Some(" Example Cloud ".to_string()),
        ..settings("example")
    };
    assert_eq!(
        change(
            server,
            &admin,
            uuid,
            &found.seen,
            FederationChange::Settings(Box::new(same))
        )
        .await,
        Ok(FederationChanged::Done)
    );
    let unchanged = detail(server, &admin, uuid).await.expect("provider");
    assert_eq!(unchanged.seen, found.seen);

    // What is not needed can be taken away.
    let other = FederationSettings {
        name: "other".to_string(),
        display_name: None,
        description: None,
        introspection_endpoint: None,
        scopes: BTreeSet::new(),
        ..settings("example")
    };
    assert_eq!(
        change(
            server,
            &admin,
            uuid,
            &found.seen,
            FederationChange::Settings(Box::new(other.clone()))
        )
        .await,
        Ok(FederationChanged::Done)
    );
    let changed = detail(server, &admin, uuid).await.expect("provider");
    assert_eq!(changed.shown.settings, other);

    // The page from before the change can't do anything any more.
    for late in [
        FederationChange::Settings(Box::new(settings("late"))),
        FederationChange::ClientSecret("late".to_string()),
        FederationChange::Delete,
    ] {
        assert_eq!(
            change(server, &admin, uuid, &found.seen, late).await,
            Ok(FederationChanged::Conflict)
        );
    }
    assert_eq!(stored_secret(server, uuid).await, "first secret");

    // A new secret changes the id too, so that nobody replaces it twice without knowing.
    assert_eq!(
        change(
            server,
            &admin,
            uuid,
            &changed.seen,
            FederationChange::ClientSecret("second secret".to_string())
        )
        .await,
        Ok(FederationChanged::Done)
    );
    assert_eq!(stored_secret(server, uuid).await, "second secret");
    let replaced = detail(server, &admin, uuid).await.expect("provider");
    assert_ne!(replaced.seen, changed.seen);
    assert_eq!(replaced.shown, changed.shown);

    assert_eq!(
        change(
            server,
            &admin,
            uuid,
            &replaced.seen,
            FederationChange::Delete
        )
        .await,
        Ok(FederationChanged::Done)
    );
    assert_eq!(
        detail(server, &admin, uuid).await,
        Err(OperationError::NoMatchingEntries)
    );
}

#[qs_test]
async fn test_federation_refusals(server: &QueryServer) {
    setup(server).await;
    let admin = session(server, PROVIDER_ADMIN, true).await;
    let uuid = create(server, &admin, "example").await;
    let seen = detail(server, &admin, uuid).await.expect("provider").seen;

    // A locked session sees it, and changes nothing.
    let locked = session(server, PROVIDER_ADMIN, false).await;
    for refused in [
        FederationChange::Settings(Box::new(settings("other"))),
        FederationChange::ClientSecret("other".to_string()),
        FederationChange::Delete,
    ] {
        assert_eq!(
            change(server, &locked, uuid, &seen, refused).await,
            Err(OperationError::AccessDenied)
        );
    }
    assert!(write(server, |txn| {
        txn.federation_create(&locked, &settings("second"), "secret")
    })
    .await
    .is_err());

    // Who has no role for it does not even learn that it is there, also if they link people.
    for nobody in [ADA, LINK_ADMIN] {
        let nobody = session(server, nobody, true).await;
        assert_eq!(
            detail(server, &nobody, uuid).await,
            Err(OperationError::NoMatchingEntries)
        );
        assert_eq!(
            change(server, &nobody, uuid, &seen, FederationChange::Delete).await,
            Err(OperationError::NoMatchingEntries)
        );
        let mut txn = server.read().await.expect("txn");
        assert_eq!(txn.directory_federations(&nobody), Ok(Vec::new()));
        assert!(!txn.directory_may_create_federation(&nobody));
    }

    // Names are unique, and a scope has its own characters.
    assert!(matches!(
        write(server, |txn| txn.federation_create(
            &admin,
            &settings("example"),
            "secret"
        ))
        .await,
        Err(OperationError::AttributeUniqueness(attrs)) if attrs.contains(&Attribute::Name)
    ));
    let odd = FederationSettings {
        scopes: BTreeSet::from(["open id".to_string()]),
        ..settings("odd")
    };
    assert_eq!(
        write(server, |txn| txn.federation_create(&admin, &odd, "secret")).await,
        Err(OperationError::SchemaViolation(
            SchemaError::InvalidAttributeSyntax(Attribute::OAuth2RequestScopes.to_string())
        ))
    );
}

#[qs_test]
async fn test_federation_link_and_unlink(server: &QueryServer) {
    setup(server).await;
    let provider_admin = session(server, PROVIDER_ADMIN, true).await;
    let uuid = create(server, &provider_admin, "example").await;
    let admin = session(server, LINK_ADMIN, true).await;

    let before = link(server, &admin, ADA).await.expect("link");
    assert_eq!(before.link, None);
    assert!(before.may_link && before.link_now);
    assert!(!before.may_unlink && !before.unlink_now);
    assert_eq!(
        before.targets,
        [DirectoryLinkTarget {
            uuid,
            name: "example".to_string()
        }]
    );
    // Before unlocking the page offers it, and names no provider.
    let locked = session(server, LINK_ADMIN, false).await;
    let looked = link(server, &locked, ADA).await.expect("link");
    assert!(looked.may_link && !looked.link_now);
    assert!(looked.targets.is_empty());
    assert_eq!(
        change_link(server, &locked, ADA, new_link(uuid, "sub-ada")).await,
        Err(OperationError::AccessDenied)
    );

    assert_eq!(
        change_link(server, &admin, ADA, new_link(ADA, "sub-ada")).await,
        Ok(LinkChanged::UnknownProvider)
    );
    assert_eq!(
        change_link(server, &admin, ADA, new_link(uuid, " sub-ada ")).await,
        Ok(LinkChanged::Done)
    );
    let linked = link(server, &admin, ADA).await.expect("link");
    assert!(!linked.may_link && !linked.link_now);
    assert!(linked.may_unlink && linked.unlink_now);
    assert!(linked.targets.is_empty());
    let found = linked.link.expect("link");
    assert_eq!(found.provider, uuid);
    assert_eq!(found.provider_name, "example");
    // They link people, and can't open the provider.
    assert!(!found.opens);
    assert_eq!(found.login_name, "someone@example.com");
    assert_eq!(found.subject, "sub-ada");

    // A link is never replaced, and no two people get the same one.
    assert_eq!(
        change_link(server, &admin, ADA, new_link(uuid, "sub-other")).await,
        Ok(LinkChanged::Conflict)
    );
    assert_eq!(
        change_link(server, &admin, BEN, new_link(uuid, "sub-ada")).await,
        Ok(LinkChanged::SubjectTaken)
    );

    // The provider can't go while somebody signs in through it.
    let detail_now = detail(server, &provider_admin, uuid)
        .await
        .expect("provider");
    assert_eq!(detail_now.shown.linked, 1);
    assert_eq!(
        change(
            server,
            &provider_admin,
            uuid,
            &detail_now.seen,
            FederationChange::Delete
        )
        .await,
        Ok(FederationChanged::Linked(1))
    );
    {
        let mut txn = server.read().await.expect("txn");
        let all = txn
            .directory_federations(&provider_admin)
            .expect("providers");
        assert_eq!(all.len(), 1);
        assert_eq!(all.first(), Some(&detail_now.shown));
    }

    // Only the link that the page showed is taken away.
    assert_eq!(
        change_link(server, &admin, ADA, LinkChange::Unlink(ADA)).await,
        Ok(LinkChanged::Conflict)
    );
    assert_eq!(
        change_link(server, &locked, ADA, LinkChange::Unlink(found.id)).await,
        Err(OperationError::AccessDenied)
    );
    assert_eq!(
        change_link(server, &admin, ADA, LinkChange::Unlink(found.id)).await,
        Ok(LinkChanged::Done)
    );
    assert_eq!(
        change_link(server, &admin, ADA, LinkChange::Unlink(found.id)).await,
        Ok(LinkChanged::Conflict)
    );
    assert_eq!(link(server, &admin, ADA).await.expect("link").link, None);
    assert_eq!(
        change(
            server,
            &provider_admin,
            uuid,
            &detail_now.seen,
            FederationChange::Delete
        )
        .await,
        Ok(FederationChanged::Done)
    );
}

#[qs_test]
async fn test_federation_link_is_hidden_or_refused(server: &QueryServer) {
    setup(server).await;
    let provider_admin = session(server, PROVIDER_ADMIN, true).await;
    let uuid = create(server, &provider_admin, "example").await;

    // Who can't read links learns nothing about them, and can't make one.
    let on_boarding = ADA;
    write(server, |txn| {
        txn.internal_modify_uuid(
            UUID_IDM_PEOPLE_ADMINS,
            &ModifyList::new_append(Attribute::Member, Value::ReferN(on_boarding)),
        )
    })
    .await
    .expect("role");
    let people_admin = session(server, on_boarding, true).await;
    assert_eq!(link(server, &people_admin, BEN).await, None);
    assert_eq!(
        change_link(server, &people_admin, BEN, new_link(uuid, "sub-ben")).await,
        Err(OperationError::AccessDenied)
    );

    // The role does not reach high privilege accounts.
    let admin = session(server, LINK_ADMIN, true).await;
    let mut txn = server.read().await.expect("txn");
    let found = txn.directory_person_link(&admin, CHIEF);
    drop(txn);
    assert!(
        !matches!(&found, Ok(Some(link)) if link.may_link),
        "{found:?}"
    );
    assert!(
        change_link(server, &admin, CHIEF, new_link(uuid, "sub-chief"))
            .await
            .is_err()
    );
}

#[test]
fn test_federation_endpoint_problem() {
    let problem = |address: &str| endpoint_problem(&Url::parse(address).expect("url"));
    assert_eq!(problem("https://idp.example.com/token"), None);
    assert_eq!(problem("http://localhost:8443/token"), None);
    assert_eq!(problem("http://127.0.0.1/token"), None);
    assert_eq!(
        problem("http://idp.example.com/token"),
        Some(EndpointProblem::NotHttps)
    );
    assert_eq!(
        problem("ftp://localhost/token"),
        Some(EndpointProblem::NotHttps)
    );
    assert_eq!(
        problem("https://someone:secret@idp.example.com/token"),
        Some(EndpointProblem::Credentials)
    );
}
