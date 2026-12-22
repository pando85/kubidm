//! The SCIM 2.0 endpoints: `/scim/v2/Users`, `/scim/v2/Groups`, their resources, and
//! `/full-sync`.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, Query, Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use scim_proto::constants::{SCIM_CONTENT_TYPE, SCIM_SCHEMA_GROUP, SCIM_SCHEMA_USER};
use scim_proto::provisioning::{
    ScimErrorResponse, ScimGroupResource, ScimListResponse, ScimMemberRef, ScimPatchOpKind,
    ScimPatchOperation, ScimPatchRequest, ScimUserResource, SCIM_MEMBER_TYPE_GROUP,
    SCIM_MEMBER_TYPE_USER,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tracing::warn;
use uuid::Uuid;

use crate::store::Store;
use crate::{AppState, Change};

const DEFAULT_COUNT: usize = 100;
const MAX_COUNT: usize = 1000;
const SERVICE_PROVIDER_CONFIG: &str = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig";

pub(crate) struct ApiError {
    status: StatusCode,
    scim_type: Option<&'static str>,
    detail: String,
}

impl ApiError {
    fn new(status: StatusCode, scim_type: Option<&'static str>, detail: impl Into<String>) -> Self {
        Self {
            status,
            scim_type,
            detail: detail.into(),
        }
    }

    fn invalid_value(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, Some("invalidValue"), detail)
    }

    fn not_found(kind: &str, id: &str) -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            None,
            format!("{kind} {id} not found"),
        )
    }

    fn upstream(detail: String) -> Self {
        warn!(%detail, "OpenFGA update failed");
        Self::new(StatusCode::SERVICE_UNAVAILABLE, None, detail)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        scim_response(
            self.status,
            &ScimErrorResponse::new(self.status.as_u16(), self.scim_type, self.detail),
        )
    }
}

fn scim_response<T: Serialize>(status: StatusCode, body: &T) -> Response {
    match serde_json::to_vec(body) {
        Ok(body) => (
            status,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static(SCIM_CONTENT_TYPE),
            )],
            body,
        )
            .into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

fn parse<T: DeserializeOwned>(body: &[u8]) -> Result<T, ApiError> {
    serde_json::from_slice(body).map_err(|err| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            Some("invalidSyntax"),
            err.to_string(),
        )
    })
}

async fn require_token(
    State(state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Response {
    let header = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok());
    if !state.authorized(header) {
        return ApiError::new(StatusCode::UNAUTHORIZED, None, "invalid bearer token")
            .into_response();
    }
    next.run(request).await
}

pub(crate) fn router(state: Arc<AppState>) -> Router {
    let protected = Router::new()
        .route("/scim/v2/Users", get(list_users).post(create_user))
        .route(
            "/scim/v2/Users/{id}",
            get(get_user)
                .put(replace_user)
                .patch(patch_user)
                .delete(delete_user),
        )
        .route("/scim/v2/Groups", get(list_groups).post(create_group))
        .route(
            "/scim/v2/Groups/{id}",
            get(get_group)
                .put(replace_group)
                .patch(patch_group)
                .delete(delete_group),
        )
        .route(
            "/scim/v2/ServiceProviderConfig",
            get(service_provider_config),
        )
        .route("/full-sync", post(full_sync))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_token));
    Router::new()
        .merge(protected)
        .route("/healthz", get(|| async { "ok" }))
        .with_state(state)
}

async fn service_provider_config() -> Response {
    let unsupported = serde_json::json!({ "supported": false });
    scim_response(
        StatusCode::OK,
        &serde_json::json!({
            "schemas": [SERVICE_PROVIDER_CONFIG],
            "patch": { "supported": true },
            "bulk": { "supported": false, "maxOperations": 0, "maxPayloadSize": 0 },
            "filter": { "supported": true, "maxResults": MAX_COUNT },
            "changePassword": unsupported,
            "sort": unsupported,
            "etag": unsupported,
            "authenticationSchemes": [{
                "type": "oauthbearertoken",
                "name": "Bearer token",
                "description": "A static bearer token",
            }],
        }),
    )
}

// ---- listing and filters ----

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListQuery {
    filter: Option<String>,
    start_index: Option<usize>,
    count: Option<usize>,
}

/// A filter `<attribute> eq "<value>"`, the only form the adapter supports.
fn parse_filter(filter: &str) -> Result<(String, String), ApiError> {
    let invalid = || {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            Some("invalidFilter"),
            "only `<attribute> eq \"<value>\"` filters are supported",
        )
    };
    let mut parts = filter.trim().splitn(3, ' ');
    let (Some(attribute), Some(op), Some(value)) = (parts.next(), parts.next(), parts.next())
    else {
        return Err(invalid());
    };
    if !op.eq_ignore_ascii_case("eq") {
        return Err(invalid());
    }
    let value: String = serde_json::from_str(value.trim()).map_err(|_| invalid())?;
    Ok((attribute.to_ascii_lowercase(), value))
}

fn page<T: Serialize + Clone>(items: Vec<T>, query: &ListQuery) -> Response {
    let start = query.start_index.unwrap_or(1).max(1);
    let count = query.count.unwrap_or(DEFAULT_COUNT).min(MAX_COUNT);
    let total = items.len() as u64;
    let resources: Vec<T> = items.into_iter().skip(start - 1).take(count).collect();
    scim_response(
        StatusCode::OK,
        &ScimListResponse::new(resources, total, start as u64),
    )
}

fn user_matches(user: &ScimUserResource, filter: Option<&(String, String)>) -> bool {
    match filter {
        None => true,
        Some((attribute, value)) => match attribute.as_str() {
            "externalid" => user.external_id.as_deref() == Some(value.as_str()),
            "username" => user.user_name.eq_ignore_ascii_case(value),
            "id" => user.id.as_deref() == Some(value.as_str()),
            _ => false,
        },
    }
}

fn group_matches(group: &ScimGroupResource, filter: Option<&(String, String)>) -> bool {
    match filter {
        None => true,
        Some((attribute, value)) => match attribute.as_str() {
            "externalid" => group.external_id.as_deref() == Some(value.as_str()),
            "displayname" => group.display_name == *value,
            "id" => group.id.as_deref() == Some(value.as_str()),
            _ => false,
        },
    }
}

fn check_filter_attribute(
    filter: Option<&(String, String)>,
    allowed: &[&str],
) -> Result<(), ApiError> {
    match filter {
        Some((attribute, _)) if !allowed.contains(&attribute.as_str()) => Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            Some("invalidFilter"),
            format!("filtering on {attribute} is not supported"),
        )),
        _ => Ok(()),
    }
}

async fn list_users(
    State(state): State<Arc<AppState>>,
    Query(query): Query<ListQuery>,
) -> Result<Response, ApiError> {
    let filter = query.filter.as_deref().map(parse_filter).transpose()?;
    check_filter_attribute(filter.as_ref(), &["externalid", "username", "id"])?;
    let store = state.store.lock().await;
    let users = store
        .users
        .values()
        .filter(|user| user_matches(user, filter.as_ref()))
        .cloned()
        .collect();
    Ok(page(users, &query))
}

async fn list_groups(
    State(state): State<Arc<AppState>>,
    Query(query): Query<ListQuery>,
) -> Result<Response, ApiError> {
    let filter = query.filter.as_deref().map(parse_filter).transpose()?;
    check_filter_attribute(filter.as_ref(), &["externalid", "displayname", "id"])?;
    let store = state.store.lock().await;
    let groups = store
        .groups
        .values()
        .filter(|group| group_matches(group, filter.as_ref()))
        .cloned()
        .collect();
    Ok(page(groups, &query))
}

// ---- users ----

/// The id of a new resource: its `externalId` when that is a UUID (the Kubidm entry UUID),
/// so that it is also the OpenFGA object id, or a new UUID.
fn new_id(store: &Store, external_id: Option<&str>) -> Result<String, ApiError> {
    match external_id.map(Uuid::parse_str) {
        Some(Ok(uuid)) => {
            let id = uuid.to_string();
            if store.contains(&id) {
                Err(ApiError::new(
                    StatusCode::CONFLICT,
                    Some("uniqueness"),
                    "externalId is already used",
                ))
            } else {
                Ok(id)
            }
        }
        _ => Ok(Uuid::new_v4().to_string()),
    }
}

fn check_user_unique(store: &Store, user: &ScimUserResource, id: &str) -> Result<(), ApiError> {
    let taken = store.users.iter().any(|(other_id, other)| {
        other_id != id
            && (other.user_name.eq_ignore_ascii_case(&user.user_name)
                || (user.external_id.is_some() && other.external_id == user.external_id))
    });
    if taken {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            Some("uniqueness"),
            "userName or externalId is already used",
        ));
    }
    Ok(())
}

fn normalise_user(mut user: ScimUserResource, id: &str) -> ScimUserResource {
    user.id = Some(id.to_string());
    if user.schemas.is_empty() {
        user.schemas = vec![SCIM_SCHEMA_USER.to_string()];
    }
    user
}

/// The change for a user that is replaced: its groups' tuples, and all its managed tuples
/// when it is inactive.
fn user_change(store: &Store, id: &str, user: Option<&ScimUserResource>) -> Change {
    let mut change = Change {
        affected: store.parents_of(id),
        ..Default::default()
    };
    if user.is_none_or(|user| !user.active) {
        change.wipe_users.insert(id.to_string());
    }
    change
}

async fn create_user(
    State(state): State<Arc<AppState>>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let user: ScimUserResource = parse(&body)?;
    let mut store = state.store.lock().await;
    let id = new_id(&store, user.external_id.as_deref())?;
    check_user_unique(&store, &user, &id)?;
    let user = normalise_user(user, &id);
    let mut next = store.clone();
    next.users.insert(id.clone(), user.clone());
    let change = user_change(&next, &id, Some(&user));
    state
        .commit(&mut store, next, &change)
        .await
        .map_err(ApiError::upstream)?;
    Ok(scim_response(StatusCode::CREATED, &user))
}

async fn get_user(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let store = state.store.lock().await;
    let user = store
        .users
        .get(&id)
        .ok_or_else(|| ApiError::not_found("User", &id))?;
    Ok(scim_response(StatusCode::OK, user))
}

async fn store_user(
    state: &AppState,
    id: &str,
    update: impl FnOnce(ScimUserResource) -> Result<ScimUserResource, ApiError>,
) -> Result<Response, ApiError> {
    let mut store = state.store.lock().await;
    let current = store
        .users
        .get(id)
        .cloned()
        .ok_or_else(|| ApiError::not_found("User", id))?;
    let user = normalise_user(update(current)?, id);
    check_user_unique(&store, &user, id)?;
    let mut next = store.clone();
    next.users.insert(id.to_string(), user.clone());
    let change = user_change(&next, id, Some(&user));
    state
        .commit(&mut store, next, &change)
        .await
        .map_err(ApiError::upstream)?;
    Ok(scim_response(StatusCode::OK, &user))
}

async fn replace_user(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let user: ScimUserResource = parse(&body)?;
    store_user(&state, &id, |_| Ok(user)).await
}

async fn patch_user(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let patch: ScimPatchRequest = parse(&body)?;
    store_user(&state, &id, |user| {
        apply_user_patch(&user, &patch.operations)
    })
    .await
}

async fn delete_user(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let mut store = state.store.lock().await;
    if !store.users.contains_key(&id) {
        return Err(ApiError::not_found("User", &id));
    }
    let change = user_change(&store, &id, None);
    let mut next = store.clone();
    next.users.remove(&id);
    next.forget_member(&id);
    state
        .commit(&mut store, next, &change)
        .await
        .map_err(ApiError::upstream)?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// The attribute named by a PATCH path, without the schema URN, in lower case.
fn path_attribute(path: &str, schema: &str) -> String {
    let path = path
        .strip_prefix(schema)
        .and_then(|rest| rest.strip_prefix(':'))
        .unwrap_or(path);
    path.to_ascii_lowercase()
}

/// Some clients send booleans as strings ("False").
fn boolean(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(value) => Some(*value),
        Value::String(value) => {
            value
                .parse::<bool>()
                .ok()
                .or_else(|| match value.to_ascii_lowercase().as_str() {
                    "true" => Some(true),
                    "false" => Some(false),
                    _ => None,
                })
        }
        _ => None,
    }
}

const USER_ATTRIBUTES: [(&str, &str); 5] = [
    ("active", "active"),
    ("username", "userName"),
    ("displayname", "displayName"),
    ("externalid", "externalId"),
    ("emails", "emails"),
];

fn set_user_attribute(
    user: &mut Map<String, Value>,
    attribute: &str,
    value: Option<Value>,
) -> Result<(), ApiError> {
    let Some((_, key)) = USER_ATTRIBUTES.iter().find(|(name, _)| *name == attribute) else {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            Some("invalidPath"),
            format!("{attribute} can not be changed"),
        ));
    };
    match value {
        None => {
            if matches!(*key, "active" | "userName") {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    Some("mutability"),
                    format!("{key} can not be removed"),
                ));
            }
            user.remove(*key);
        }
        Some(value) if *key == "active" => {
            let active = boolean(&value)
                .ok_or_else(|| ApiError::invalid_value("active must be a boolean"))?;
            user.insert((*key).to_string(), Value::Bool(active));
        }
        Some(value) => {
            user.insert((*key).to_string(), value);
        }
    }
    Ok(())
}

fn apply_user_patch(
    user: &ScimUserResource,
    operations: &[ScimPatchOperation],
) -> Result<ScimUserResource, ApiError> {
    let Value::Object(mut fields) =
        serde_json::to_value(user).map_err(|err| ApiError::invalid_value(err.to_string()))?
    else {
        return Err(ApiError::invalid_value("invalid user"));
    };
    for operation in operations {
        match (&operation.op, &operation.path, &operation.value) {
            (ScimPatchOpKind::Remove, Some(path), _) => {
                set_user_attribute(&mut fields, &path_attribute(path, SCIM_SCHEMA_USER), None)?
            }
            (ScimPatchOpKind::Remove, None, _) => {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    Some("noTarget"),
                    "remove needs a path",
                ))
            }
            (_, Some(path), Some(value)) => set_user_attribute(
                &mut fields,
                &path_attribute(path, SCIM_SCHEMA_USER),
                Some(value.clone()),
            )?,
            (_, None, Some(Value::Object(values))) => {
                for (name, value) in values {
                    set_user_attribute(
                        &mut fields,
                        &path_attribute(name, SCIM_SCHEMA_USER),
                        Some(value.clone()),
                    )?;
                }
            }
            _ => return Err(ApiError::invalid_value("add and replace need a value")),
        }
    }
    serde_json::from_value(Value::Object(fields))
        .map_err(|err| ApiError::invalid_value(err.to_string()))
}

// ---- groups ----

fn normalise_group(
    mut group: ScimGroupResource,
    id: &str,
    store: &Store,
) -> Result<ScimGroupResource, ApiError> {
    group.id = Some(id.to_string());
    if group.schemas.is_empty() {
        group.schemas = vec![SCIM_SCHEMA_GROUP.to_string()];
    }
    let mut seen = std::collections::BTreeSet::new();
    group
        .members
        .retain(|member| seen.insert(member.value.clone()));
    for member in &mut group.members {
        if member.value == id {
            return Err(ApiError::invalid_value(
                "a group can not be a member of itself",
            ));
        }
        member.type_ = if store.users.contains_key(&member.value) {
            Some(SCIM_MEMBER_TYPE_USER.to_string())
        } else if store.groups.contains_key(&member.value) {
            Some(SCIM_MEMBER_TYPE_GROUP.to_string())
        } else {
            return Err(ApiError::invalid_value(format!(
                "member {} does not exist",
                member.value
            )));
        };
    }
    Ok(group)
}

fn check_group_unique(store: &Store, group: &ScimGroupResource, id: &str) -> Result<(), ApiError> {
    let taken = group.external_id.is_some()
        && store
            .groups
            .iter()
            .any(|(other_id, other)| other_id != id && other.external_id == group.external_id);
    if taken {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            Some("uniqueness"),
            "externalId is already used",
        ));
    }
    Ok(())
}

async fn create_group(
    State(state): State<Arc<AppState>>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let group: ScimGroupResource = parse(&body)?;
    let mut store = state.store.lock().await;
    let id = new_id(&store, group.external_id.as_deref())?;
    check_group_unique(&store, &group, &id)?;
    let group = normalise_group(group, &id, &store)?;
    let mut next = store.clone();
    next.groups.insert(id.clone(), group.clone());
    let change = Change {
        affected: [id].into(),
        ..Default::default()
    };
    state
        .commit(&mut store, next, &change)
        .await
        .map_err(ApiError::upstream)?;
    Ok(scim_response(StatusCode::CREATED, &group))
}

async fn get_group(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let store = state.store.lock().await;
    let group = store
        .groups
        .get(&id)
        .ok_or_else(|| ApiError::not_found("Group", &id))?;
    Ok(scim_response(StatusCode::OK, group))
}

async fn store_group(
    state: &AppState,
    id: &str,
    update: impl FnOnce(ScimGroupResource) -> Result<ScimGroupResource, ApiError>,
) -> Result<Response, ApiError> {
    let mut store = state.store.lock().await;
    let current = store
        .groups
        .get(id)
        .cloned()
        .ok_or_else(|| ApiError::not_found("Group", id))?;
    let group = normalise_group(update(current)?, id, &store)?;
    check_group_unique(&store, &group, id)?;
    let mut next = store.clone();
    next.groups.insert(id.to_string(), group.clone());
    let change = Change {
        affected: [id.to_string()].into(),
        ..Default::default()
    };
    state
        .commit(&mut store, next, &change)
        .await
        .map_err(ApiError::upstream)?;
    Ok(scim_response(StatusCode::OK, &group))
}

async fn replace_group(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let group: ScimGroupResource = parse(&body)?;
    store_group(&state, &id, |_| Ok(group)).await
}

async fn patch_group(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let patch: ScimPatchRequest = parse(&body)?;
    store_group(&state, &id, |group| {
        apply_group_patch(group, &patch.operations)
    })
    .await
}

async fn delete_group(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let mut store = state.store.lock().await;
    if !store.groups.contains_key(&id) {
        return Err(ApiError::not_found("Group", &id));
    }
    let mut affected = store.parents_of(&id);
    affected.insert(id.clone());
    let change = Change {
        affected,
        wipe_groups: [id.clone()].into(),
        ..Default::default()
    };
    let mut next = store.clone();
    next.groups.remove(&id);
    next.forget_member(&id);
    state
        .commit(&mut store, next, &change)
        .await
        .map_err(ApiError::upstream)?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

fn members(value: &Value) -> Result<Vec<ScimMemberRef>, ApiError> {
    let value = match value {
        Value::Array(_) => value.clone(),
        Value::Object(_) => Value::Array(vec![value.clone()]),
        _ => return Err(ApiError::invalid_value("members must be a list")),
    };
    serde_json::from_value(value).map_err(|err| ApiError::invalid_value(err.to_string()))
}

/// The member of a `members[value eq "<id>"]` path.
fn member_filter(path: &str) -> Option<String> {
    let rest = path.strip_prefix("members[")?.strip_suffix(']')?;
    let (attribute, value) = parse_filter(rest).ok()?;
    (attribute == "value").then_some(value)
}

fn apply_group_patch(
    mut group: ScimGroupResource,
    operations: &[ScimPatchOperation],
) -> Result<ScimGroupResource, ApiError> {
    for operation in operations {
        let path = operation
            .path
            .as_deref()
            .map(|path| path_attribute(path, SCIM_SCHEMA_GROUP));
        match (&operation.op, path.as_deref(), &operation.value) {
            (ScimPatchOpKind::Add, Some("members"), Some(value)) => {
                group.members.extend(members(value)?);
            }
            (ScimPatchOpKind::Replace, Some("members"), Some(value)) => {
                group.members = members(value)?;
            }
            (ScimPatchOpKind::Remove, Some("members"), None) => group.members.clear(),
            (ScimPatchOpKind::Remove, Some("members"), Some(value)) => {
                let removed: Vec<String> = members(value)?
                    .into_iter()
                    .map(|member| member.value)
                    .collect();
                group
                    .members
                    .retain(|member| !removed.contains(&member.value));
            }
            (ScimPatchOpKind::Remove, Some(path), _) if path.starts_with("members[") => {
                let removed = member_filter(path).ok_or_else(|| {
                    ApiError::new(
                        StatusCode::BAD_REQUEST,
                        Some("invalidPath"),
                        "only members[value eq \"<id>\"] is supported",
                    )
                })?;
                group.members.retain(|member| member.value != removed);
            }
            (ScimPatchOpKind::Add | ScimPatchOpKind::Replace, Some("displayname"), Some(value)) => {
                group.display_name = value
                    .as_str()
                    .ok_or_else(|| ApiError::invalid_value("displayName must be a string"))?
                    .to_string();
            }
            (ScimPatchOpKind::Add | ScimPatchOpKind::Replace, Some("externalid"), Some(value)) => {
                group.external_id = Some(
                    value
                        .as_str()
                        .ok_or_else(|| ApiError::invalid_value("externalId must be a string"))?
                        .to_string(),
                );
            }
            (
                ScimPatchOpKind::Add | ScimPatchOpKind::Replace,
                None,
                Some(Value::Object(values)),
            ) => {
                for (name, value) in values {
                    let nested = ScimPatchOperation {
                        op: operation.op,
                        path: Some(name.clone()),
                        value: Some(value.clone()),
                    };
                    group = apply_group_patch(group, std::slice::from_ref(&nested))?;
                }
            }
            _ => {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    Some("invalidPath"),
                    "unsupported PATCH operation on a group",
                ))
            }
        }
    }
    Ok(group)
}

// ---- full sync ----

#[derive(Deserialize)]
struct FullSyncRequest {
    #[serde(rename = "Users", alias = "users", default)]
    users: Vec<ScimUserResource>,
    #[serde(rename = "Groups", alias = "groups", default)]
    groups: Vec<ScimGroupResource>,
}

/// The id of a resource in a full sync: its externalId (the Kubidm UUID), as for resources
/// created one by one, or else its id. The id becomes part of the OpenFGA user and object
/// names, where characters such as `:`, `#` and `*` have a meaning, so nothing but a UUID is
/// accepted. A resource with neither gets a new one.
fn full_sync_id(external_id: Option<&str>, id: Option<&str>) -> Result<String, ApiError> {
    let given = [external_id, id];
    if let Some(uuid) = given
        .iter()
        .flatten()
        .find_map(|id| Uuid::parse_str(id).ok())
    {
        return Ok(uuid.to_string());
    }
    if given.iter().any(Option::is_some) {
        return Err(ApiError::invalid_value(
            "the externalId or the id of every resource must be a UUID",
        ));
    }
    Ok(Uuid::new_v4().to_string())
}

/// Build a store from a complete list of users and groups.
fn store_from(request: FullSyncRequest) -> Result<Store, ApiError> {
    let mut store = Store::default();
    for user in request.users {
        let id = full_sync_id(user.external_id.as_deref(), user.id.as_deref())?;
        check_user_unique(&store, &user, &id)?;
        if store.contains(&id) {
            return Err(ApiError::invalid_value(format!("{id} is listed twice")));
        }
        store.users.insert(id.clone(), normalise_user(user, &id));
    }
    let mut groups = Vec::new();
    for group in request.groups {
        let id = full_sync_id(group.external_id.as_deref(), group.id.as_deref())?;
        if store.contains(&id) {
            return Err(ApiError::invalid_value(format!("{id} is listed twice")));
        }
        // Insert every group before checking members, which may be groups listed later.
        store
            .groups
            .insert(id.clone(), ScimGroupResource::new(String::new()));
        groups.push((id, group));
    }
    let mut normalised = Vec::new();
    for (id, group) in groups {
        normalised.push((id.clone(), normalise_group(group, &id, &store)?));
    }
    store.groups = normalised.into_iter().collect();
    Ok(store)
}

async fn full_sync(State(state): State<Arc<AppState>>, body: Bytes) -> Result<Response, ApiError> {
    let next = if body.iter().all(u8::is_ascii_whitespace) {
        None
    } else {
        Some(store_from(parse(&body)?)?)
    };
    let summary = state.full_sync(next).await.map_err(ApiError::upstream)?;
    Ok(axum::Json(summary).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn op(op: ScimPatchOpKind, path: Option<&str>, value: Option<Value>) -> ScimPatchOperation {
        ScimPatchOperation {
            op,
            path: path.map(str::to_string),
            value,
        }
    }

    #[test]
    fn filters() {
        assert_eq!(
            parse_filter(r#"externalId eq "a-b""#).ok(),
            Some(("externalid".to_string(), "a-b".to_string()))
        );
        assert_eq!(
            parse_filter(r#"userName EQ "a b""#).ok(),
            Some(("username".to_string(), "a b".to_string()))
        );
        assert!(parse_filter(r#"userName co "a""#).is_err());
        assert!(parse_filter("userName eq a").is_err());
        assert_eq!(
            member_filter(r#"members[value eq "x\"y"]"#),
            Some("x\"y".to_string())
        );
    }

    #[test]
    fn user_patches() {
        let user = ScimUserResource::new("alice".to_string());
        let user = apply_user_patch(
            &user,
            &[op(
                ScimPatchOpKind::Replace,
                Some("active"),
                Some(Value::Bool(false)),
            )],
        )
        .ok()
        .expect("patch");
        assert!(!user.active);
        // Azure style: no path, string booleans, schema-qualified names.
        let user = apply_user_patch(
            &user,
            &[op(
                ScimPatchOpKind::Replace,
                None,
                Some(serde_json::json!({
                    "active": "True",
                    "urn:ietf:params:scim:schemas:core:2.0:User:displayName": "Alice",
                })),
            )],
        )
        .ok()
        .expect("patch");
        assert!(user.active);
        assert_eq!(user.display_name.as_deref(), Some("Alice"));
        let user = apply_user_patch(
            &user,
            &[op(ScimPatchOpKind::Remove, Some("displayName"), None)],
        )
        .ok()
        .expect("patch");
        assert_eq!(user.display_name, None);
        assert!(apply_user_patch(
            &user,
            &[op(ScimPatchOpKind::Remove, Some("userName"), None)]
        )
        .is_err());
        assert!(apply_user_patch(
            &user,
            &[op(
                ScimPatchOpKind::Replace,
                Some("password"),
                Some(Value::from("x"))
            )]
        )
        .is_err());
    }

    #[test]
    fn group_patches() {
        let group = ScimGroupResource::new("g".to_string());
        let group = apply_group_patch(
            group,
            &[
                op(
                    ScimPatchOpKind::Add,
                    Some("members"),
                    Some(serde_json::json!([{"value": "a"}, {"value": "b"}, {"value": "c"}])),
                ),
                op(
                    ScimPatchOpKind::Remove,
                    Some(r#"members[value eq "a"]"#),
                    None,
                ),
                op(
                    ScimPatchOpKind::Remove,
                    Some("members"),
                    Some(serde_json::json!([{"value": "b"}])),
                ),
                op(
                    ScimPatchOpKind::Replace,
                    None,
                    Some(serde_json::json!({"displayName": "renamed"})),
                ),
            ],
        )
        .ok()
        .expect("patch");
        assert_eq!(group.display_name, "renamed");
        assert_eq!(
            group
                .members
                .iter()
                .map(|m| m.value.as_str())
                .collect::<Vec<_>>(),
            ["c"]
        );
    }

    #[test]
    fn groups_need_existing_members() {
        let mut store = Store::default();
        store
            .users
            .insert("u".to_string(), ScimUserResource::new("u".to_string()));
        let mut group = ScimGroupResource::new("g".to_string());
        group.members = vec![
            ScimMemberRef {
                value: "u".to_string(),
                ref_: None,
                display: None,
                type_: None,
            },
            ScimMemberRef {
                value: "u".to_string(),
                ref_: None,
                display: None,
                type_: None,
            },
        ];
        let group = normalise_group(group, "g", &store).ok().expect("valid");
        assert_eq!(group.members.len(), 1);
        assert_eq!(
            group.members[0].type_.as_deref(),
            Some(SCIM_MEMBER_TYPE_USER)
        );
        let mut bad = ScimGroupResource::new("g".to_string());
        bad.members = vec![ScimMemberRef {
            value: "missing".to_string(),
            ref_: None,
            display: None,
            type_: None,
        }];
        assert!(normalise_group(bad, "g", &store).is_err());
    }

    #[test]
    fn full_sync_request_builds_a_store() {
        let child = Uuid::new_v4();
        let parent = Uuid::new_v4();
        let user = Uuid::new_v4();
        let request: FullSyncRequest = serde_json::from_value(serde_json::json!({
            "Users": [{"userName": "alice", "externalId": user.to_string()}],
            "Groups": [
                {"displayName": "parent", "externalId": parent.to_string(),
                 "members": [{"value": child.to_string()}]},
                {"displayName": "child", "externalId": child.to_string(),
                 "members": [{"value": user.to_string()}]},
            ],
        }))
        .expect("request");
        let store = store_from(request).ok().expect("store");
        assert_eq!(store.all_tuples().len(), 2);
    }

    #[test]
    fn full_sync_ids_must_be_uuids() {
        fn id(external_id: Option<&str>, id: Option<&str>) -> Option<String> {
            full_sync_id(external_id, id).ok()
        }

        let uuid = Uuid::new_v4();
        let text = uuid.to_string();
        // Any notation of the UUID gives the same id, and the externalId comes first.
        let upper = text.to_uppercase();
        let other = Uuid::new_v4().to_string();
        assert_eq!(id(Some(&upper), None), Some(text.clone()));
        assert_eq!(id(None, Some(&text)), Some(text.clone()));
        assert_eq!(id(Some("employee-7"), Some(&text)), Some(text.clone()));
        assert_eq!(id(Some(&text), Some(&other)), Some(text.clone()));
        assert!(id(None, None).is_some_and(|id| Uuid::parse_str(&id).is_ok()));

        for refused in ["alice", "*", "group:admins#member", ""] {
            assert_eq!(id(Some(refused), None), None, "{refused}");
            assert_eq!(id(None, Some(refused)), None, "{refused}");
            for list in ["Users", "Groups"] {
                let request: FullSyncRequest = serde_json::from_value(serde_json::json!({
                    list: [{"userName": "a", "displayName": "a", "externalId": refused}],
                }))
                .expect("request");
                assert!(store_from(request).is_err(), "{list}: {refused}");
            }
        }
    }
}
