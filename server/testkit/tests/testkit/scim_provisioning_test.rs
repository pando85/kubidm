//! Kubidm: outbound SCIM provisioning end to end, against an in-test SCIM service provider.
//!
//! Covers creates, updates, membership changes, nested groups, dynamic groups,
//! time-bounded membership expiry, account expiry, deprovisioning by deactivation and by
//! deletion, and a requested full reconcile that repairs changes made on the target.
#![deny(warnings)]
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use kubidm_client::KubidmClient;
use kubidm_proto::constants::{
    ATTR_ACCOUNT_EXPIRE, ATTR_MAIL, ATTR_SCIM_TARGET_DEPROVISION_DELETE, ATTR_SCIM_TARGET_ENABLED,
    ATTR_SCIM_TARGET_GROUP, ATTR_SCIM_TARGET_LAST_ERROR, ATTR_SCIM_TARGET_LAST_SUCCESS,
    ATTR_SCIM_TARGET_PENDING, ATTR_SCIM_TARGET_RECONCILE_REQUEST, ATTR_SCIM_TARGET_SCOPE_GROUP,
    ATTR_UUID,
};
use kubidm_proto::scim_v1::provisioning::{
    ScimErrorResponse, ScimGroupResource, ScimListResponse, ScimMemberRef, ScimPatchOpKind,
    ScimPatchRequest, ScimUserResource,
};
use kubidmd_testkit::{
    ADMIN_TEST_PASSWORD, ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD, IDM_ADMIN_TEST_USER,
};
use time::OffsetDateTime;
use url::Url;

const TOKEN: &str = "scim-test-bearer-token";
const TARGET: &str = "scim_e2e_target";
const SCOPE: &str = "scim_e2e_scope";
const PUSHED: &str = "scim_e2e_pushed";
const NESTED: &str = "scim_e2e_nested";
const TIMED: &str = "scim_e2e_timed";
/// Wait this long at most for the engine to apply a change.
const WAIT: Duration = Duration::from_secs(45);

/// What the mock service provider holds, and the requests it received.
#[derive(Debug, Default)]
struct Provider {
    next_id: u64,
    users: BTreeMap<String, ScimUserResource>,
    groups: BTreeMap<String, ScimGroupResource>,
    requests: Vec<String>,
}

type Shared = Arc<Mutex<Provider>>;

fn lock(provider: &Shared) -> std::sync::MutexGuard<'_, Provider> {
    provider.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Provider {
    fn user_by_external_id(&self, uuid: &str) -> Option<&ScimUserResource> {
        self.users
            .values()
            .find(|user| user.external_id.as_deref() == Some(uuid))
    }

    fn group_by_external_id(&self, uuid: &str) -> Option<&ScimGroupResource> {
        self.groups
            .values()
            .find(|group| group.external_id.as_deref() == Some(uuid))
    }

    /// The external ids of the members of the group with external id `uuid`.
    fn members_of(&self, uuid: &str) -> Option<BTreeSet<String>> {
        let group = self.group_by_external_id(uuid)?;
        Some(
            group
                .members
                .iter()
                .filter_map(|member| {
                    self.users
                        .get(&member.value)
                        .and_then(|user| user.external_id.clone())
                        .or_else(|| {
                            self.groups
                                .get(&member.value)
                                .and_then(|group| group.external_id.clone())
                        })
                })
                .collect(),
        )
    }
}

fn error(status: StatusCode, detail: &str) -> Response {
    (
        status,
        Json(ScimErrorResponse::new(status.as_u16(), None, detail)),
    )
        .into_response()
}

fn authorized(headers: &HeaderMap) -> bool {
    headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        == Some(&format!("Bearer {TOKEN}"))
}

/// One page of `items`, two at a time whatever was asked, to exercise paging.
fn page<T: Clone + serde::Serialize>(items: Vec<T>, query: &BTreeMap<String, String>) -> Response {
    let start = query
        .get("startIndex")
        .and_then(|start| start.parse::<usize>().ok())
        .unwrap_or(1)
        .max(1);
    let total = items.len();
    let resources: Vec<T> = items.into_iter().skip(start - 1).take(2).collect();
    Json(ScimListResponse::new(resources, total as u64, start as u64)).into_response()
}

/// The external id of a `externalId eq "<uuid>"` filter.
fn external_id_filter(query: &BTreeMap<String, String>) -> Option<String> {
    let filter = query.get("filter")?;
    let value = filter.strip_prefix("externalId eq \"")?.strip_suffix('"')?;
    Some(value.to_string())
}

async fn list_users(
    State(provider): State<Shared>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    if !authorized(&headers) {
        return error(StatusCode::UNAUTHORIZED, "bad token");
    }
    let provider = lock(&provider);
    let users = provider
        .users
        .values()
        .filter(|user| {
            external_id_filter(&query).is_none_or(|uuid| user.external_id.as_ref() == Some(&uuid))
        })
        .cloned()
        .collect();
    page(users, &query)
}

async fn create_user(
    State(provider): State<Shared>,
    headers: HeaderMap,
    Json(mut user): Json<ScimUserResource>,
) -> Response {
    if !authorized(&headers) {
        return error(StatusCode::UNAUTHORIZED, "bad token");
    }
    let mut provider = lock(&provider);
    if provider
        .users
        .values()
        .any(|held| held.user_name == user.user_name || held.external_id == user.external_id)
    {
        return error(StatusCode::CONFLICT, "userName is taken");
    }
    provider.next_id += 1;
    let id = format!("u{}", provider.next_id);
    user.id = Some(id.clone());
    provider
        .requests
        .push(format!("POST Users {}", user.user_name));
    provider.users.insert(id, user.clone());
    (StatusCode::CREATED, Json(user)).into_response()
}

async fn user(
    State(provider): State<Shared>,
    headers: HeaderMap,
    Path(id): Path<String>,
    method: axum::http::Method,
    body: String,
) -> Response {
    if !authorized(&headers) {
        return error(StatusCode::UNAUTHORIZED, "bad token");
    }
    let mut provider = lock(&provider);
    if !provider.users.contains_key(&id) {
        return error(StatusCode::NOT_FOUND, "no such user");
    }
    let request = format!("{method} Users {id}");
    provider.requests.push(request);
    match method.as_str() {
        "GET" => Json(provider.users[&id].clone()).into_response(),
        "PUT" => {
            let Ok(mut user) = serde_json::from_str::<ScimUserResource>(&body) else {
                return error(StatusCode::BAD_REQUEST, "invalid user");
            };
            user.id = Some(id.clone());
            provider.users.insert(id, user.clone());
            Json(user).into_response()
        }
        "PATCH" => {
            let Ok(patch) = serde_json::from_str::<ScimPatchRequest>(&body) else {
                return error(StatusCode::BAD_REQUEST, "invalid patch");
            };
            let Some(user) = provider.users.get_mut(&id) else {
                return error(StatusCode::NOT_FOUND, "no such user");
            };
            for op in patch.operations {
                match (op.op, op.path.as_deref(), op.value) {
                    (
                        ScimPatchOpKind::Replace,
                        Some("active"),
                        Some(serde_json::Value::Bool(b)),
                    ) => user.active = b,
                    _ => return error(StatusCode::BAD_REQUEST, "unsupported patch"),
                }
            }
            Json(user.clone()).into_response()
        }
        "DELETE" => {
            provider.users.remove(&id);
            StatusCode::NO_CONTENT.into_response()
        }
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}

async fn list_groups(
    State(provider): State<Shared>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    if !authorized(&headers) {
        return error(StatusCode::UNAUTHORIZED, "bad token");
    }
    let provider = lock(&provider);
    let groups = provider
        .groups
        .values()
        .filter(|group| {
            external_id_filter(&query).is_none_or(|uuid| group.external_id.as_ref() == Some(&uuid))
        })
        .cloned()
        .collect();
    page(groups, &query)
}

async fn create_group(
    State(provider): State<Shared>,
    headers: HeaderMap,
    Json(mut group): Json<ScimGroupResource>,
) -> Response {
    if !authorized(&headers) {
        return error(StatusCode::UNAUTHORIZED, "bad token");
    }
    let mut provider = lock(&provider);
    if provider
        .groups
        .values()
        .any(|held| held.external_id == group.external_id)
    {
        return error(StatusCode::CONFLICT, "exists");
    }
    provider.next_id += 1;
    let id = format!("g{}", provider.next_id);
    group.id = Some(id.clone());
    provider
        .requests
        .push(format!("POST Groups {}", group.display_name));
    provider.groups.insert(id, group.clone());
    (StatusCode::CREATED, Json(group)).into_response()
}

async fn group(
    State(provider): State<Shared>,
    headers: HeaderMap,
    Path(id): Path<String>,
    method: axum::http::Method,
    body: String,
) -> Response {
    if !authorized(&headers) {
        return error(StatusCode::UNAUTHORIZED, "bad token");
    }
    let mut provider = lock(&provider);
    if !provider.groups.contains_key(&id) {
        return error(StatusCode::NOT_FOUND, "no such group");
    }
    let request = format!("{method} Groups {id}");
    provider.requests.push(request);
    match method.as_str() {
        "GET" => Json(provider.groups[&id].clone()).into_response(),
        "PATCH" => {
            let Ok(patch) = serde_json::from_str::<ScimPatchRequest>(&body) else {
                return error(StatusCode::BAD_REQUEST, "invalid patch");
            };
            let Some(group) = provider.groups.get_mut(&id) else {
                return error(StatusCode::NOT_FOUND, "no such group");
            };
            for op in patch.operations {
                match (op.op, op.path.as_deref(), op.value) {
                    (ScimPatchOpKind::Add, Some("members"), Some(value)) => {
                        let Ok(members) = serde_json::from_value::<Vec<ScimMemberRef>>(value)
                        else {
                            return error(StatusCode::BAD_REQUEST, "invalid members");
                        };
                        for member in members {
                            if !group.members.iter().any(|held| held.value == member.value) {
                                group.members.push(member);
                            }
                        }
                    }
                    (ScimPatchOpKind::Remove, Some(path), None) => {
                        let Some(value) = path
                            .strip_prefix("members[value eq \"")
                            .and_then(|rest| rest.strip_suffix("\"]"))
                        else {
                            return error(StatusCode::BAD_REQUEST, "unsupported path");
                        };
                        group.members.retain(|member| member.value != value);
                    }
                    (
                        ScimPatchOpKind::Replace,
                        Some("displayName"),
                        Some(serde_json::Value::String(name)),
                    ) => group.display_name = name,
                    _ => return error(StatusCode::BAD_REQUEST, "unsupported patch"),
                }
            }
            Json(group.clone()).into_response()
        }
        "DELETE" => {
            provider.groups.remove(&id);
            StatusCode::NO_CONTENT.into_response()
        }
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}

/// Start the mock service provider, returning its base URL.
async fn start_provider(provider: Shared) -> Url {
    let app = Router::new()
        .route("/scim/v2/Users", get(list_users).post(create_user))
        .route(
            "/scim/v2/Users/{id}",
            get(user).put(user).patch(user).delete(user),
        )
        .route("/scim/v2/Groups", get(list_groups).post(create_group))
        .route(
            "/scim/v2/Groups/{id}",
            get(group).patch(group).delete(group),
        )
        .with_state(provider);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("Failed to bind the mock provider");
    let addr = listener.local_addr().expect("No local address");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Url::parse(&format!("http://{addr}/scim/v2")).expect("Invalid url")
}

/// Wait until `check` holds for the provider.
async fn eventually(provider: &Shared, what: &str, check: impl Fn(&Provider) -> bool) {
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        if check(&lock(provider)) {
            return;
        }
        if tokio::time::Instant::now() > deadline {
            panic!("Timed out waiting until {what}: {:#?}", lock(provider));
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

async fn login(rsclient: &KubidmClient, user: &str, password: &str) {
    let _ = rsclient.logout().await;
    rsclient
        .auth_simple_password(user, password)
        .await
        .expect("Failed to login");
}

async fn person(rsclient: &KubidmClient, name: &str) -> String {
    rsclient
        .idm_person_account_create(name, &format!("{name} display"))
        .await
        .expect("Failed to create person");
    uuid_of_person(rsclient, name).await
}

async fn uuid_of_person(rsclient: &KubidmClient, name: &str) -> String {
    rsclient
        .idm_person_account_get(name)
        .await
        .expect("Failed to get person")
        .and_then(|entry| entry.attrs.get(ATTR_UUID).and_then(|v| v.first().cloned()))
        .expect("Person has no uuid")
}

async fn uuid_of_group(rsclient: &KubidmClient, name: &str) -> String {
    rsclient
        .idm_group_get(name)
        .await
        .expect("Failed to get group")
        .and_then(|entry| entry.attrs.get(ATTR_UUID).and_then(|v| v.first().cloned()))
        .expect("Group has no uuid")
}

fn set(values: &[&str]) -> BTreeSet<String> {
    values.iter().map(|value| value.to_string()).collect()
}

#[kubidmd_testkit::test(scim_provisioning_node = true)]
async fn test_scim_provisioning_end_to_end(rsclient: &KubidmClient) {
    let provider: Shared = Arc::default();
    let url = start_provider(provider.clone()).await;

    // People and groups, as idm_admin.
    login(rsclient, IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD).await;
    let alice = person(rsclient, "scim_alice").await;
    let bob = person(rsclient, "scim_bob").await;
    let carol = person(rsclient, "scim_carol").await;
    let dave = person(rsclient, "scim_dave").await;
    let erin = person(rsclient, "scim_erin").await;
    rsclient
        .idm_person_account_set_attr("scim_alice", ATTR_MAIL, &["alice@example.com"])
        .await
        .expect("Failed to set mail");
    for group in [SCOPE, PUSHED, NESTED, TIMED] {
        rsclient
            .idm_group_create(group, None)
            .await
            .expect("Failed to create group");
    }
    let pushed = uuid_of_group(rsclient, PUSHED).await;
    let nested = uuid_of_group(rsclient, NESTED).await;
    // In scope: alice and bob directly, carol through the nested group, dave through a
    // time-bounded grant. erin is not in scope.
    rsclient
        .idm_group_add_members(SCOPE, &["scim_alice", "scim_bob", NESTED, TIMED])
        .await
        .expect("Failed to add members");
    rsclient
        .idm_group_add_members(NESTED, &["scim_carol"])
        .await
        .expect("Failed to add members");
    // The pushed group holds alice and the nested group.
    rsclient
        .idm_group_add_members(PUSHED, &["scim_alice", NESTED])
        .await
        .expect("Failed to add members");
    rsclient
        .idm_group_time_bounded_enable(TIMED, None)
        .await
        .expect("Failed to enable time-bounded grants");
    let grant_until = OffsetDateTime::from(SystemTime::now()) + Duration::from_secs(15);
    rsclient
        .idm_group_time_bounded_member_grant(TIMED, "scim_dave", None, grant_until)
        .await
        .expect("Failed to grant");

    // The target, as admin.
    login(rsclient, ADMIN_TEST_USER, ADMIN_TEST_PASSWORD).await;
    rsclient
        .idm_scim_target_create(TARGET, &url, None)
        .await
        .expect("Failed to create target");
    rsclient
        .idm_scim_target_set_bearer_token(TARGET, TOKEN)
        .await
        .expect("Failed to set token");
    rsclient
        .idm_scim_target_add_attr(TARGET, ATTR_SCIM_TARGET_SCOPE_GROUP, &[SCOPE])
        .await
        .expect("Failed to add scope group");
    rsclient
        .idm_scim_target_add_attr(TARGET, ATTR_SCIM_TARGET_GROUP, &[PUSHED])
        .await
        .expect("Failed to add group");
    rsclient
        .idm_scim_target_set_attr(TARGET, ATTR_SCIM_TARGET_ENABLED, &["true"])
        .await
        .expect("Failed to enable target");

    // Creates: the users in scope, the pushed group and the group nested in it.
    eventually(&provider, "the users and groups are created", |p| {
        [&alice, &bob, &carol, &dave]
            .iter()
            .all(|uuid| p.user_by_external_id(uuid).is_some_and(|user| user.active))
            && p.user_by_external_id(&erin).is_none()
            && p.members_of(&pushed) == Some(set(&[&alice, &nested]))
            && p.members_of(&nested) == Some(set(&[&carol]))
    })
    .await;
    {
        let p = lock(&provider);
        let user = p.user_by_external_id(&alice).expect("alice");
        assert_eq!(user.user_name, "scim_alice");
        assert_eq!(user.display_name.as_deref(), Some("scim_alice display"));
        assert_eq!(user.emails[0].value, "alice@example.com");
        assert_eq!(user.emails[0].primary, Some(true));
        // The scope group is not pushed.
        assert_eq!(p.groups.len(), 2);
    }

    // The status is recorded on the target.
    let mut status_seen = false;
    for _ in 0..40 {
        let entry = rsclient
            .idm_scim_target_get(TARGET)
            .await
            .expect("Failed to get target")
            .expect("No target");
        if entry.attrs.contains_key(ATTR_SCIM_TARGET_LAST_SUCCESS)
            && entry.attrs.get(ATTR_SCIM_TARGET_PENDING) == Some(&vec!["0".to_string()])
        {
            assert!(!entry.attrs.contains_key(ATTR_SCIM_TARGET_LAST_ERROR));
            status_seen = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert!(status_seen, "the status was not recorded");

    // Time-bounded expiry: dave's grant ends without any write, he is deactivated.
    eventually(&provider, "dave is deactivated when his grant ends", |p| {
        p.user_by_external_id(&dave)
            .is_some_and(|user| !user.active)
    })
    .await;

    // Updates and membership changes, as idm_admin.
    login(rsclient, IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD).await;
    rsclient
        .idm_person_account_set_attr("scim_bob", "displayname", &["Bob Renamed"])
        .await
        .expect("Failed to rename");
    rsclient
        .idm_group_add_members(PUSHED, &["scim_bob"])
        .await
        .expect("Failed to add member");
    rsclient
        .idm_group_remove_members(NESTED, &["scim_carol"])
        .await
        .expect("Failed to remove member");
    eventually(&provider, "the update and membership changes apply", |p| {
        p.user_by_external_id(&bob)
            .is_some_and(|user| user.display_name.as_deref() == Some("Bob Renamed"))
            && p.members_of(&pushed) == Some(set(&[&alice, &bob, &nested]))
            && p.members_of(&nested) == Some(set(&[]))
            // carol left the scope with the nested group: deactivated, not deleted.
            && p.user_by_external_id(&carol).is_some_and(|user| !user.active)
    })
    .await;
    assert!(lock(&provider)
        .requests
        .iter()
        .any(|request| request.starts_with("PATCH Users")));

    // Dynamic groups: idm_all_persons in the scope brings every person, erin included,
    // and a person created later.
    rsclient
        .idm_group_add_members(SCOPE, &["idm_all_persons"])
        .await
        .expect("Failed to add the dynamic group");
    let frank = person(rsclient, "scim_frank").await;
    eventually(&provider, "the dynamic group members are created", |p| {
        [&erin, &frank, &carol]
            .iter()
            .all(|uuid| p.user_by_external_id(uuid).is_some_and(|user| user.active))
    })
    .await;
    rsclient
        .idm_group_remove_members(SCOPE, &["idm_all_persons"])
        .await
        .expect("Failed to remove the dynamic group");
    eventually(
        &provider,
        "the dynamic group members are deactivated",
        |p| {
            [&erin, &frank, &carol]
                .iter()
                .all(|uuid| p.user_by_external_id(uuid).is_some_and(|user| !user.active))
        },
    )
    .await;

    // Account expiry: alice's account expired, so she is deactivated and leaves the group.
    rsclient
        .idm_person_account_set_attr("scim_alice", ATTR_ACCOUNT_EXPIRE, &["1970-01-02T00:00:00Z"])
        .await
        .expect("Failed to expire");
    eventually(&provider, "alice is deactivated", |p| {
        p.user_by_external_id(&alice)
            .is_some_and(|user| !user.active)
            && p.members_of(&pushed) == Some(set(&[&bob, &nested]))
    })
    .await;

    // A change made on the target is repaired by a requested full reconcile: bob is
    // deleted there and the nested group loses its place in the pushed group.
    {
        let mut p = lock(&provider);
        let bob_id = p
            .user_by_external_id(&bob)
            .and_then(|user| user.id.clone())
            .expect("bob");
        p.users.remove(&bob_id);
        let nested_id = p
            .group_by_external_id(&nested)
            .and_then(|group| group.id.clone())
            .expect("nested");
        for group in p.groups.values_mut() {
            group
                .members
                .retain(|member| member.value != bob_id && member.value != nested_id);
        }
    }
    login(rsclient, ADMIN_TEST_USER, ADMIN_TEST_PASSWORD).await;
    rsclient
        .idm_scim_target_set_attr(
            TARGET,
            ATTR_SCIM_TARGET_RECONCILE_REQUEST,
            &["e2e-reconcile-1"],
        )
        .await
        .expect("Failed to request a reconcile");
    eventually(&provider, "the reconcile repairs the target", |p| {
        p.user_by_external_id(&bob).is_some_and(|user| user.active)
            && p.members_of(&pushed) == Some(set(&[&bob, &nested]))
    })
    .await;

    // Deprovisioning by deletion: the deactivated users are deleted, and so is a user who
    // leaves the scope.
    rsclient
        .idm_scim_target_set_attr(TARGET, ATTR_SCIM_TARGET_DEPROVISION_DELETE, &["true"])
        .await
        .expect("Failed to set the deprovision mode");
    eventually(&provider, "the inactive users are deleted", |p| {
        [&alice, &carol, &dave, &erin, &frank]
            .iter()
            .all(|uuid| p.user_by_external_id(uuid).is_none())
            && p.user_by_external_id(&bob).is_some()
    })
    .await;
    login(rsclient, IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD).await;
    rsclient
        .idm_group_remove_members(SCOPE, &["scim_bob"])
        .await
        .expect("Failed to remove member");
    eventually(&provider, "bob is deleted", |p| {
        p.user_by_external_id(&bob).is_none() && p.members_of(&pushed) == Some(set(&[&nested]))
    })
    .await;

    // A group that is no longer pushed is deleted.
    login(rsclient, ADMIN_TEST_USER, ADMIN_TEST_PASSWORD).await;
    rsclient
        .idm_scim_target_remove_attr(TARGET, ATTR_SCIM_TARGET_GROUP, &[PUSHED])
        .await
        .expect("Failed to remove group");
    eventually(&provider, "the groups are deleted", |p| p.groups.is_empty()).await;
}
