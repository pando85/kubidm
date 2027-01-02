//! Kubidm: outbound SCIM provisioning end to end, against an in-test SCIM service provider.
//!
//! Covers creates, updates, membership changes, nested groups, dynamic groups,
//! time-bounded membership expiry, account expiry, deprovisioning by deactivation and by
//! deletion, and a requested full reconcile that repairs changes made on the target.
//!
//! Also dry run, and targets that fail: they are down, ask to be retried later, lose the
//! answer to a request they applied, or reject the bearer token. And targets that are switched off,
//! or to a trial, in the middle of a run.
#![deny(warnings)]
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use axum::extract::{Path, Query, Request, State};
use axum::http::header::RETRY_AFTER;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{from_fn_with_state, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use kubidm_client::KubidmClient;
use kubidm_proto::constants::{
    ATTR_ACCOUNT_EXPIRE, ATTR_MAIL, ATTR_SCIM_TARGET_DEPROVISION_DELETE, ATTR_SCIM_TARGET_DRY_RUN,
    ATTR_SCIM_TARGET_ENABLED, ATTR_SCIM_TARGET_GROUP, ATTR_SCIM_TARGET_LAST_ERROR,
    ATTR_SCIM_TARGET_LAST_SUCCESS, ATTR_SCIM_TARGET_PENDING, ATTR_SCIM_TARGET_PUSH_SCOPE_GROUPS,
    ATTR_SCIM_TARGET_RECONCILE_REQUEST, ATTR_SCIM_TARGET_SCOPE_GROUP, ATTR_UUID,
};
use kubidm_proto::scim_v1::provisioning::{
    ScimErrorResponse, ScimGroupResource, ScimListResponse, ScimMemberRef, ScimPatchOpKind,
    ScimPatchRequest, ScimUserResource,
};
use kubidm_proto::v1::Entry;
use kubidmd_core::config::{AuditConfig, AuditJsonConfig, Configuration};
use kubidmd_testkit::{
    allocate_port, setup_async_test, ADMIN_TEST_PASSWORD, ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD,
    IDM_ADMIN_TEST_USER,
};
use time::OffsetDateTime;
use tokio::net::TcpListener;
use tokio::time::Instant;
use url::Url;

const TOKEN: &str = "scim-test-bearer-token";
const TARGET: &str = "scim_e2e_target";
const SCOPE: &str = "scim_e2e_scope";
const PUSHED: &str = "scim_e2e_pushed";
const NESTED: &str = "scim_e2e_nested";
const TIMED: &str = "scim_e2e_timed";
/// A token the mock service provider rejects.
const REJECTED_TOKEN: &str = "scim-rejected-bearer-token";
/// The `Retry-After` of the mock: far longer than the first backoff of the engine.
const RETRY_AFTER_SECS: u64 = 10;
/// Wait this long at most for the engine to apply a change.
const WAIT: Duration = Duration::from_secs(45);

/// What the mock service provider holds, and the requests it received.
#[derive(Debug, Default)]
struct Provider {
    next_id: u64,
    users: BTreeMap<String, ScimUserResource>,
    groups: BTreeMap<String, ScimGroupResource>,
    requests: Vec<String>,
    /// Every request received, whatever the answer.
    received: Vec<Received>,
    /// The `userName` of every user creation that reached the provider, refused ones too.
    posted_users: Vec<String>,
    /// The failure to answer a coming write with.
    fault: Option<Fault>,
    /// The writes to answer before the next ones have to wait until this is `None`.
    hold_after: Option<usize>,
}

#[derive(Debug)]
struct Received {
    method: Method,
    at: Instant,
    /// Answered with the injected failure.
    faulted: bool,
}

/// One `503 Service Unavailable` to a write.
#[derive(Debug)]
struct Fault {
    /// The writes answered normally before it.
    skip: usize,
    /// Whether the write is applied all the same: the answer is lost, not the request.
    applied: bool,
    retry_after: Option<u64>,
}

type Shared = Arc<Mutex<Provider>>;

fn lock(provider: &Shared) -> std::sync::MutexGuard<'_, Provider> {
    provider.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Provider {
    fn reads(&self) -> usize {
        self.received
            .iter()
            .filter(|request| request.method == Method::GET)
            .count()
    }

    fn writes(&self) -> usize {
        self.received.len() - self.reads()
    }

    /// The fault to answer this write with, if it is due.
    fn take_fault(&mut self) -> Option<Fault> {
        let fault = self.fault.as_mut()?;
        if fault.skip > 0 {
            fault.skip -= 1;
            return None;
        }
        self.fault.take()
    }

    /// Whether this write has to wait.
    fn must_wait(&mut self) -> bool {
        match self.hold_after.as_mut() {
            Some(0) => true,
            Some(left) => {
                *left -= 1;
                false
            }
            None => false,
        }
    }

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

/// Repeat the credential that was sent, as a careless service provider would.
fn unauthorized(headers: &HeaderMap) -> Response {
    let sent = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    error(StatusCode::UNAUTHORIZED, &format!("bad token: {sent}"))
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
        return unauthorized(&headers);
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
        return unauthorized(&headers);
    }
    let mut provider = lock(&provider);
    provider.posted_users.push(user.user_name.clone());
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
        return unauthorized(&headers);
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
        return unauthorized(&headers);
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
        return unauthorized(&headers);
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
        return unauthorized(&headers);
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

fn is_holding(provider: &Shared) -> bool {
    lock(provider).hold_after.is_some()
}

/// Record every request, and answer with the injected failure when one is due.
async fn intercept(State(provider): State<Shared>, request: Request, next: Next) -> Response {
    let (fault, waits) = {
        let mut provider = lock(&provider);
        let method = request.method().clone();
        let fault = if method == Method::GET {
            None
        } else {
            provider.take_fault()
        };
        let waits = method != Method::GET && provider.must_wait();
        provider.received.push(Received {
            method,
            at: Instant::now(),
            faulted: fault.is_some(),
        });
        (fault, waits)
    };
    while waits && is_holding(&provider) {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let Some(fault) = fault else {
        return next.run(request).await;
    };
    if fault.applied {
        let _ = next.run(request).await;
    }
    let mut response = error(StatusCode::SERVICE_UNAVAILABLE, "try again later");
    if let Some(seconds) = fault.retry_after {
        response
            .headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from(seconds));
    }
    response
}

/// Start the mock service provider, returning its base URL.
async fn start_provider(provider: Shared) -> Url {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("Failed to bind the mock provider");
    serve_provider(provider, listener)
}

/// Serve the mock service provider on `listener`, returning its base URL.
fn serve_provider(provider: Shared, listener: TcpListener) -> Url {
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
        .layer(from_fn_with_state(provider.clone(), intercept))
        .with_state(provider);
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

/// Wait until `check` holds for the status that the target entry shows, returning the entry.
async fn status_eventually(
    admin: &KubidmClient,
    what: &str,
    check: impl Fn(&Entry) -> bool,
) -> Entry {
    let deadline = Instant::now() + WAIT;
    loop {
        let entry = admin
            .idm_scim_target_get(TARGET)
            .await
            .expect("Failed to get target")
            .expect("No target");
        if check(&entry) {
            return entry;
        }
        if Instant::now() > deadline {
            panic!("Timed out waiting until {what}: {entry:#?}");
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

fn status_value<'a>(entry: &'a Entry, attr: &str) -> Option<&'a str> {
    entry
        .attrs
        .get(attr)
        .and_then(|values| values.first())
        .map(String::as_str)
}

/// Whether the last pass succeeded and left nothing to apply.
fn up_to_date(entry: &Entry) -> bool {
    status_value(entry, ATTR_SCIM_TARGET_PENDING) == Some("0")
        && status_value(entry, ATTR_SCIM_TARGET_LAST_SUCCESS).is_some()
        && status_value(entry, ATTR_SCIM_TARGET_LAST_ERROR).is_none()
}

/// A second session, logged in as `admin`: it manages the targets while `rsclient` manages
/// the people and groups.
async fn admin_session(rsclient: &KubidmClient) -> KubidmClient {
    let admin = rsclient.new_session().expect("Failed to create a session");
    login(&admin, ADMIN_TEST_USER, ADMIN_TEST_PASSWORD).await;
    admin
}

/// Create the target for the members of `SCOPE`, still disabled.
async fn create_target(admin: &KubidmClient, url: &Url, token: &str) {
    admin
        .idm_scim_target_create(TARGET, url, None)
        .await
        .expect("Failed to create target");
    admin
        .idm_scim_target_set_bearer_token(TARGET, token)
        .await
        .expect("Failed to set token");
    admin
        .idm_scim_target_add_attr(TARGET, ATTR_SCIM_TARGET_SCOPE_GROUP, &[SCOPE])
        .await
        .expect("Failed to add scope group");
}

async fn set_target(admin: &KubidmClient, attr: &str, value: &str) {
    admin
        .idm_scim_target_set_attr(TARGET, attr, &[value])
        .await
        .expect("Failed to set the target attribute");
}

async fn new_group(rsclient: &KubidmClient, name: &str) -> String {
    rsclient
        .idm_group_create(name, None)
        .await
        .expect("Failed to create group");
    uuid_of_group(rsclient, name).await
}

async fn add_members(rsclient: &KubidmClient, group: &str, members: &[&str]) {
    rsclient
        .idm_group_add_members(group, members)
        .await
        .expect("Failed to add members");
}

/// Wait until the audit file has a line that holds `text`, returning the whole file.
async fn audit_eventually(path: &std::path::Path, text: &str) -> String {
    let deadline = Instant::now() + WAIT;
    loop {
        let raw = std::fs::read_to_string(path).unwrap_or_default();
        if raw.lines().any(|line| line.contains(text)) {
            return raw;
        }
        if Instant::now() > deadline {
            panic!("Timed out waiting for {text} in the audit file: {raw}");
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

#[kubidmd_testkit::test(scim_provisioning_node = true)]
async fn test_scim_provisioning_dry_run(rsclient: &KubidmClient) {
    let provider: Shared = Arc::default();
    let url = start_provider(provider.clone()).await;
    let admin = admin_session(rsclient).await;
    login(rsclient, IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD).await;

    let alice = person(rsclient, "dry_alice").await;
    let bob = person(rsclient, "dry_bob").await;
    let carol = person(rsclient, "dry_carol").await;
    let erin = person(rsclient, "dry_erin").await;
    new_group(rsclient, SCOPE).await;
    let pushed = new_group(rsclient, PUSHED).await;
    add_members(rsclient, SCOPE, &["dry_alice", "dry_bob", "dry_carol"]).await;
    add_members(rsclient, PUSHED, &["dry_alice"]).await;

    create_target(&admin, &url, TOKEN).await;
    admin
        .idm_scim_target_add_attr(TARGET, ATTR_SCIM_TARGET_GROUP, &[PUSHED])
        .await
        .expect("Failed to add group");
    set_target(&admin, ATTR_SCIM_TARGET_DRY_RUN, "true").await;
    set_target(&admin, ATTR_SCIM_TARGET_ENABLED, "true").await;

    // Three users, the group and its membership are pending. The target was only read.
    let entry = status_eventually(&admin, "the first changes are pending", |entry| {
        status_value(entry, ATTR_SCIM_TARGET_PENDING) == Some("5")
    })
    .await;
    assert_eq!(status_value(&entry, ATTR_SCIM_TARGET_LAST_ERROR), None);
    {
        let p = lock(&provider);
        assert!(p.reads() > 0);
        assert_eq!(p.writes(), 0, "{:#?}", p.received);
    }

    set_target(&admin, ATTR_SCIM_TARGET_DRY_RUN, "false").await;
    eventually(&provider, "the first changes are applied", |p| {
        [&alice, &bob, &carol]
            .iter()
            .all(|uuid| p.user_by_external_id(uuid).is_some_and(|user| user.active))
            && p.members_of(&pushed) == Some(set(&[&alice]))
    })
    .await;
    status_eventually(&admin, "nothing is pending", up_to_date).await;

    // Dry run again, on a target that now holds resources: one change of each kind of write.
    set_target(&admin, ATTR_SCIM_TARGET_DRY_RUN, "true").await;
    set_target(&admin, ATTR_SCIM_TARGET_DEPROVISION_DELETE, "true").await;
    // A full reconcile lists the target: once it does, the engine has seen the dry run.
    let reads = lock(&provider).reads();
    set_target(
        &admin,
        ATTR_SCIM_TARGET_RECONCILE_REQUEST,
        "5c1a0000-0000-4000-8000-000000000001",
    )
    .await;
    eventually(&provider, "the dry run reconciles", |p| p.reads() > reads).await;
    let (writes, received) = {
        let p = lock(&provider);
        (p.writes(), p.received.len())
    };

    rsclient
        .idm_person_account_set_attr("dry_bob", "displayname", &["Bob Renamed"])
        .await
        .expect("Failed to rename");
    add_members(rsclient, PUSHED, &["dry_bob"]).await;
    rsclient
        .idm_group_remove_members(SCOPE, &["dry_carol"])
        .await
        .expect("Failed to remove member");
    add_members(rsclient, SCOPE, &["dry_erin"]).await;

    status_eventually(&admin, "the later changes are pending", |entry| {
        status_value(entry, ATTR_SCIM_TARGET_PENDING) == Some("4")
    })
    .await;
    {
        let p = lock(&provider);
        assert_eq!(p.writes(), writes, "{:#?}", p.received);
        assert!(p.user_by_external_id(&erin).is_none());
        assert!(p
            .user_by_external_id(&carol)
            .is_some_and(|user| user.active));
        assert_eq!(p.members_of(&pushed), Some(set(&[&alice])));
    }

    set_target(&admin, ATTR_SCIM_TARGET_DRY_RUN, "false").await;
    eventually(&provider, "the later changes are applied", |p| {
        p.user_by_external_id(&erin).is_some_and(|user| user.active)
            && p.user_by_external_id(&carol).is_none()
            && p.user_by_external_id(&bob)
                .is_some_and(|user| user.display_name.as_deref() == Some("Bob Renamed"))
            && p.members_of(&pushed) == Some(set(&[&alice, &bob]))
    })
    .await;
    status_eventually(&admin, "nothing is pending", up_to_date).await;
    let p = lock(&provider);
    for method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
        assert!(
            p.received[received..]
                .iter()
                .any(|request| request.method == method),
            "no {method}: {:#?}",
            p.received
        );
    }
}

#[kubidmd_testkit::test(scim_provisioning_node = true)]
async fn test_scim_provisioning_retries_a_failing_target(rsclient: &KubidmClient) {
    let provider: Shared = Arc::default();
    let url = start_provider(provider.clone()).await;
    let admin = admin_session(rsclient).await;
    login(rsclient, IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD).await;

    let names = ["flaky_alice", "flaky_bob", "flaky_carol", "flaky_dave"];
    let mut uuids = Vec::new();
    for name in names {
        uuids.push(person(rsclient, name).await);
    }
    let erin = person(rsclient, "flaky_erin").await;
    let scope = new_group(rsclient, SCOPE).await;

    create_target(&admin, &url, TOKEN).await;
    set_target(&admin, ATTR_SCIM_TARGET_PUSH_SCOPE_GROUPS, "true").await;
    set_target(&admin, ATTR_SCIM_TARGET_ENABLED, "true").await;
    // The first pass creates the empty group. The ones after it do not list the target.
    status_eventually(&admin, "the group is created", up_to_date).await;

    // The third creation is refused.
    lock(&provider).fault = Some(Fault {
        skip: 2,
        applied: false,
        retry_after: Some(RETRY_AFTER_SECS),
    });
    add_members(rsclient, SCOPE, &names).await;
    // Two creations are left, and the membership change.
    status_eventually(&admin, "the failure is recorded", |entry| {
        status_value(entry, ATTR_SCIM_TARGET_LAST_ERROR) == Some("HTTP 503: try again later")
            && status_value(entry, ATTR_SCIM_TARGET_PENDING) == Some("3")
    })
    .await;
    eventually(&provider, "the target recovers", |p| {
        uuids
            .iter()
            .all(|uuid| p.user_by_external_id(uuid).is_some_and(|user| user.active))
            && p.members_of(&scope)
                .is_some_and(|members| members.len() == 4)
    })
    .await;
    status_eventually(&admin, "the error is cleared", up_to_date).await;
    {
        let p = lock(&provider);
        let failed = p
            .received
            .iter()
            .position(|request| request.faulted)
            .expect("no failed request");
        let retried = p.received.get(failed + 1).expect("no retry");
        // The wait counts from the start of the pass, a moment before the failed request.
        let waited = retried.at.duration_since(p.received[failed].at);
        assert!(
            waited >= Duration::from_secs(RETRY_AFTER_SECS - 2),
            "retried after {waited:?}"
        );
        // What was created before the failure was not sent again.
        let mut posted = p.posted_users.clone();
        posted.sort();
        assert_eq!(posted, names);
    }

    // The target applies a creation, and the answer is lost: the retry finds the user there.
    lock(&provider).fault = Some(Fault {
        skip: 0,
        applied: true,
        retry_after: None,
    });
    add_members(rsclient, SCOPE, &["flaky_erin"]).await;
    eventually(&provider, "the lost creation is adopted", |p| {
        p.fault.is_none()
            && p.user_by_external_id(&erin).is_some_and(|user| user.active)
            && p.members_of(&scope)
                .is_some_and(|members| members.len() == 5)
    })
    .await;
    status_eventually(&admin, "the error is cleared", up_to_date).await;
    let p = lock(&provider);
    assert_eq!(p.users.len(), 5);
    assert_eq!(p.groups.len(), 1);
    for name in names {
        assert_eq!(
            p.posted_users
                .iter()
                .filter(|posted| *posted == name)
                .count(),
            1,
            "{name} was created again"
        );
    }
}

/// Only the change that is being sent at that moment still arrives. Later, the rest does, once.
#[kubidmd_testkit::test(scim_provisioning_node = true)]
async fn test_scim_provisioning_switched_during_a_run(rsclient: &KubidmClient) {
    let provider: Shared = Arc::default();
    let url = start_provider(provider.clone()).await;
    let admin = admin_session(rsclient).await;
    login(rsclient, IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD).await;

    let first = ["stop_a", "stop_b", "stop_c", "stop_d"];
    let second = ["stop_e", "stop_f", "stop_g", "stop_h"];
    for name in first.iter().chain(&second) {
        person(rsclient, name).await;
    }
    new_group(rsclient, SCOPE).await;
    add_members(rsclient, SCOPE, &first).await;
    create_target(&admin, &url, TOKEN).await;

    // Switched off while the second user is being sent.
    lock(&provider).hold_after = Some(1);
    set_target(&admin, ATTR_SCIM_TARGET_ENABLED, "true").await;
    eventually(&provider, "the second user is sent", |p| p.writes() == 2).await;
    set_target(&admin, ATTR_SCIM_TARGET_ENABLED, "false").await;
    lock(&provider).hold_after = None;
    eventually(&provider, "the second user arrives", |p| p.users.len() == 2).await;
    // The target answers at once, so the others would be there by now.
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(lock(&provider).writes(), 2);
    let entry = status_eventually(&admin, "the target is there", |_| true).await;
    assert_eq!(status_value(&entry, ATTR_SCIM_TARGET_LAST_ERROR), None);
    assert_eq!(status_value(&entry, ATTR_SCIM_TARGET_LAST_SUCCESS), None);

    set_target(&admin, ATTR_SCIM_TARGET_ENABLED, "true").await;
    status_eventually(&admin, "the rest is sent", up_to_date).await;
    assert_eq!(lock(&provider).users.len(), 4);

    // Switched to a trial while the second of the new users is being sent.
    lock(&provider).hold_after = Some(1);
    add_members(rsclient, SCOPE, &second).await;
    eventually(&provider, "the sixth user is sent", |p| p.writes() == 6).await;
    set_target(&admin, ATTR_SCIM_TARGET_DRY_RUN, "true").await;
    lock(&provider).hold_after = None;
    // The trial knows what the run before it sent.
    status_eventually(&admin, "the trial finds the rest", |entry| {
        status_value(entry, ATTR_SCIM_TARGET_PENDING) == Some("2")
    })
    .await;
    assert_eq!(lock(&provider).writes(), 6);

    set_target(&admin, ATTR_SCIM_TARGET_DRY_RUN, "false").await;
    status_eventually(&admin, "the rest is sent", up_to_date).await;
    let p = lock(&provider);
    let mut posted = p.posted_users.clone();
    posted.sort();
    let all: Vec<&str> = first.iter().chain(&second).copied().collect();
    assert_eq!(posted, all, "each user is sent once");
}

#[tokio::test]
async fn test_scim_provisioning_rejected_token() {
    // The test macro has no audit settings: the server is started here.
    let workdir = tempfile::tempdir().expect("Failed to create a directory");
    let audit_path = workdir.path().join("audit.jsonl");
    let config = Configuration {
        scim_provisioning_node: true,
        audit: AuditConfig {
            json: Some(AuditJsonConfig {
                path: Some(audit_path.clone()),
                ..AuditJsonConfig::default()
            }),
            ..AuditConfig::default()
        },
        ..Configuration::new_for_test()
    };
    let mut test_env = setup_async_test(config).await;
    let rsclient = &test_env.rsclient;

    let provider: Shared = Arc::default();
    let url = start_provider(provider.clone()).await;
    let admin = admin_session(rsclient).await;
    login(rsclient, IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD).await;

    let alice = person(rsclient, "denied_alice").await;
    new_group(rsclient, SCOPE).await;
    add_members(rsclient, SCOPE, &["denied_alice"]).await;
    create_target(&admin, &url, REJECTED_TOKEN).await;
    set_target(&admin, ATTR_SCIM_TARGET_ENABLED, "true").await;

    let entry = status_eventually(&admin, "the rejection is recorded", |entry| {
        status_value(entry, ATTR_SCIM_TARGET_LAST_ERROR) == Some("HTTP 401: Unauthorized")
    })
    .await;
    assert_eq!(status_value(&entry, ATTR_SCIM_TARGET_LAST_SUCCESS), None);
    assert!(
        !format!("{entry:?}").contains(REJECTED_TOKEN),
        "the token is in the status: {entry:#?}"
    );
    assert_eq!(lock(&provider).writes(), 0);

    // The right token: the target is provisioned and the error is cleared.
    admin
        .idm_scim_target_set_bearer_token(TARGET, TOKEN)
        .await
        .expect("Failed to set token");
    eventually(&provider, "alice is created", |p| {
        p.user_by_external_id(&alice)
            .is_some_and(|user| user.active)
    })
    .await;
    status_eventually(&admin, "the error is cleared", up_to_date).await;

    // The audit log records the failed pass with its error, and no token.
    let audit = audit_eventually(&audit_path, r#""reason":"HTTP 401: Unauthorized""#).await;
    for token in [REJECTED_TOKEN, TOKEN] {
        let line = audit.lines().find(|line| line.contains(token));
        assert_eq!(line, None, "a bearer token is in the audit log");
    }

    test_env.core_handle.shutdown().await;
}

#[kubidmd_testkit::test(scim_provisioning_node = true)]
async fn test_scim_provisioning_unreachable_target(rsclient: &KubidmClient) {
    // Nothing listens on the port yet, and no other test is given it.
    let port = allocate_port();
    let url = Url::parse(&format!("http://127.0.0.1:{port}/scim/v2")).expect("Invalid url");
    let admin = admin_session(rsclient).await;
    login(rsclient, IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD).await;

    let alice = person(rsclient, "down_alice").await;
    new_group(rsclient, SCOPE).await;
    add_members(rsclient, SCOPE, &["down_alice"]).await;
    create_target(&admin, &url, TOKEN).await;
    set_target(&admin, ATTR_SCIM_TARGET_ENABLED, "true").await;

    let entry = status_eventually(&admin, "the failure is recorded", |entry| {
        status_value(entry, ATTR_SCIM_TARGET_LAST_ERROR) == Some("unable to connect")
    })
    .await;
    assert_eq!(status_value(&entry, ATTR_SCIM_TARGET_LAST_SUCCESS), None);

    // The target comes up, and nothing else changes: the retry finds it.
    let provider: Shared = Arc::default();
    let listener = TcpListener::bind(("127.0.0.1", port))
        .await
        .expect("Failed to bind the mock provider");
    serve_provider(provider.clone(), listener);
    eventually(&provider, "alice is created", |p| {
        p.user_by_external_id(&alice)
            .is_some_and(|user| user.active)
    })
    .await;
    status_eventually(&admin, "the error is cleared", up_to_date).await;
}
