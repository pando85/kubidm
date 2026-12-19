//! A small client for the parts of the OpenFGA HTTP API the adapter needs: reading,
//! writing and deleting relationship tuples, the types of the authorization model, and
//! checks (for tests and examples).

use std::collections::BTreeSet;
use std::fmt;
use std::time::Duration;

use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use url::Url;

/// OpenFGA accepts at most this many tuples in one write request by default.
const WRITE_BATCH: usize = 100;
const READ_PAGE_SIZE: u32 = 100;

/// A relationship tuple without condition: `user` has `relation` on `object`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TupleKey {
    pub user: String,
    pub relation: String,
    pub object: String,
}

impl TupleKey {
    pub fn new(user: impl Into<String>, relation: &str, object: impl Into<String>) -> Self {
        Self {
            user: user.into(),
            relation: relation.to_string(),
            object: object.into(),
        }
    }
}

impl fmt::Display for TupleKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} {}", self.user, self.relation, self.object)
    }
}

#[derive(Debug)]
pub struct OpenFgaError {
    pub status: Option<StatusCode>,
    pub message: String,
}

impl fmt::Display for OpenFgaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.status {
            Some(status) => write!(f, "OpenFGA answered {status}: {}", self.message),
            None => write!(f, "OpenFGA request failed: {}", self.message),
        }
    }
}

impl std::error::Error for OpenFgaError {}

impl OpenFgaError {
    fn transport(err: reqwest::Error) -> Self {
        Self {
            status: None,
            message: err.without_url().to_string(),
        }
    }

    /// A write that failed only because the tuple already exists, or a delete because it
    /// does not: the store is already in the wanted state.
    fn is_already_applied(&self) -> bool {
        self.status == Some(StatusCode::BAD_REQUEST)
            && (self
                .message
                .contains("cannot write a tuple which already exists")
                || self
                    .message
                    .contains("cannot delete a tuple which does not exist"))
    }
}

#[derive(Serialize)]
struct TupleKeys<'a> {
    tuple_keys: &'a [TupleKey],
}

#[derive(Serialize)]
struct WriteRequest<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    writes: Option<TupleKeys<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    deletes: Option<TupleKeys<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    authorization_model_id: Option<&'a str>,
}

/// A read filter. OpenFGA requires `object` (a full object or, with `user`, a type such as
/// `document:`) when a filter is given; without one it returns every tuple.
#[derive(Serialize, Debug, Clone, Default)]
pub struct ReadFilter {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object: Option<String>,
}

#[derive(Serialize)]
struct ReadRequest<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    tuple_key: Option<&'a ReadFilter>,
    page_size: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    continuation_token: Option<String>,
}

#[derive(Deserialize)]
struct ReadTuple {
    key: TupleKey,
}

#[derive(Deserialize)]
struct ReadResponse {
    #[serde(default)]
    tuples: Vec<ReadTuple>,
    #[serde(default)]
    continuation_token: String,
}

#[derive(Deserialize)]
struct TypeDefinition {
    #[serde(rename = "type")]
    type_: String,
}

#[derive(Deserialize)]
struct AuthorizationModel {
    #[serde(default)]
    type_definitions: Vec<TypeDefinition>,
}

#[derive(Deserialize)]
struct ModelResponse {
    authorization_model: AuthorizationModel,
}

#[derive(Deserialize)]
struct ModelsResponse {
    #[serde(default)]
    authorization_models: Vec<AuthorizationModel>,
}

#[derive(Serialize)]
struct CheckRequest<'a> {
    tuple_key: &'a TupleKey,
    #[serde(skip_serializing_if = "Option::is_none")]
    authorization_model_id: Option<&'a str>,
}

#[derive(Deserialize)]
struct CheckResponse {
    allowed: bool,
}

#[derive(Clone)]
pub struct OpenFgaClient {
    http: Client,
    store: Url,
    model_id: Option<String>,
    token: Option<String>,
}

impl fmt::Debug for OpenFgaClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenFgaClient")
            .field("store", &self.store.as_str())
            .field("model_id", &self.model_id)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl OpenFgaClient {
    pub fn new(
        api_url: &Url,
        store_id: &str,
        model_id: Option<String>,
        token: Option<String>,
    ) -> Result<Self, OpenFgaError> {
        let mut store = api_url.clone();
        store
            .path_segments_mut()
            .map_err(|()| OpenFgaError {
                status: None,
                message: "the OpenFGA URL can not be a base".to_string(),
            })?
            .pop_if_empty()
            .extend(["stores", store_id, ""]);
        let http = Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(OpenFgaError::transport)?;
        Ok(Self {
            http,
            store,
            model_id,
            token,
        })
    }

    fn url(&self, path: &str) -> Result<Url, OpenFgaError> {
        self.store.join(path).map_err(|err| OpenFgaError {
            status: None,
            message: err.to_string(),
        })
    }

    async fn send<B: Serialize, T: for<'de> Deserialize<'de>>(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&B>,
    ) -> Result<T, OpenFgaError> {
        let mut request = self.http.request(method, self.url(path)?);
        if let Some(token) = &self.token {
            request = request.bearer_auth(token);
        }
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request.send().await.map_err(OpenFgaError::transport)?;
        let status = response.status();
        if !status.is_success() {
            let mut message = response.text().await.unwrap_or_default();
            message.truncate(512);
            return Err(OpenFgaError {
                status: Some(status),
                message,
            });
        }
        response.json().await.map_err(OpenFgaError::transport)
    }

    async fn write_once(
        &self,
        writes: &[TupleKey],
        deletes: &[TupleKey],
    ) -> Result<(), OpenFgaError> {
        let request = WriteRequest {
            writes: (!writes.is_empty()).then_some(TupleKeys { tuple_keys: writes }),
            deletes: (!deletes.is_empty()).then_some(TupleKeys {
                tuple_keys: deletes,
            }),
            authorization_model_id: self.model_id.as_deref(),
        };
        self.send::<_, serde_json::Value>(reqwest::Method::POST, "write", Some(&request))
            .await
            .map(|_| ())
    }

    /// Write and delete tuples. Writing a tuple that exists and deleting one that does
    /// not are not errors, so that the same change can be applied twice.
    pub async fn write(
        &self,
        writes: &[TupleKey],
        deletes: &[TupleKey],
    ) -> Result<(), OpenFgaError> {
        let operations: Vec<(bool, &TupleKey)> = deletes
            .iter()
            .map(|tuple| (false, tuple))
            .chain(writes.iter().map(|tuple| (true, tuple)))
            .collect();
        for chunk in operations.chunks(WRITE_BATCH) {
            let (chunk_writes, chunk_deletes): (Vec<_>, Vec<_>) =
                chunk.iter().partition(|(write, _)| *write);
            let chunk_writes: Vec<TupleKey> =
                chunk_writes.into_iter().map(|(_, t)| t.clone()).collect();
            let chunk_deletes: Vec<TupleKey> =
                chunk_deletes.into_iter().map(|(_, t)| t.clone()).collect();
            match self.write_once(&chunk_writes, &chunk_deletes).await {
                Ok(()) => {}
                // One of them is already applied: OpenFGA rejects the whole request, so
                // apply them one by one.
                Err(err) if err.is_already_applied() => {
                    for tuple in &chunk_deletes {
                        match self.write_once(&[], std::slice::from_ref(tuple)).await {
                            Err(err) if !err.is_already_applied() => return Err(err),
                            _ => {}
                        }
                    }
                    for tuple in &chunk_writes {
                        match self.write_once(std::slice::from_ref(tuple), &[]).await {
                            Err(err) if !err.is_already_applied() => return Err(err),
                            _ => {}
                        }
                    }
                }
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }

    /// Every tuple that matches `filter`, or every tuple of the store without one.
    pub async fn read(&self, filter: Option<&ReadFilter>) -> Result<Vec<TupleKey>, OpenFgaError> {
        let mut tuples = Vec::new();
        let mut continuation_token = None;
        loop {
            let request = ReadRequest {
                tuple_key: filter,
                page_size: READ_PAGE_SIZE,
                continuation_token: continuation_token.take(),
            };
            let response: ReadResponse = self
                .send(reqwest::Method::POST, "read", Some(&request))
                .await?;
            tuples.extend(response.tuples.into_iter().map(|tuple| tuple.key));
            if response.continuation_token.is_empty() {
                return Ok(tuples);
            }
            continuation_token = Some(response.continuation_token);
        }
    }

    /// The types of the configured authorization model, or of the latest one.
    pub async fn types(&self) -> Result<BTreeSet<String>, OpenFgaError> {
        let model = match &self.model_id {
            Some(id) => {
                let response: ModelResponse = self
                    .send::<(), _>(
                        reqwest::Method::GET,
                        &format!("authorization-models/{id}"),
                        None,
                    )
                    .await?;
                response.authorization_model
            }
            None => {
                let response: ModelsResponse = self
                    .send::<(), _>(
                        reqwest::Method::GET,
                        "authorization-models?page_size=1",
                        None,
                    )
                    .await?;
                response
                    .authorization_models
                    .into_iter()
                    .next()
                    .ok_or_else(|| OpenFgaError {
                        status: None,
                        message: "the store has no authorization model".to_string(),
                    })?
            }
        };
        Ok(model
            .type_definitions
            .into_iter()
            .map(|definition| definition.type_)
            .collect())
    }

    /// Every tuple whose user is `user` (for example `user:<uuid>` or
    /// `group:<uuid>#member`), whatever its object type.
    pub async fn read_by_user(&self, user: &str) -> Result<Vec<TupleKey>, OpenFgaError> {
        let mut tuples = Vec::new();
        for type_ in self.types().await? {
            let filter = ReadFilter {
                user: Some(user.to_string()),
                relation: None,
                object: Some(format!("{type_}:")),
            };
            tuples.extend(self.read(Some(&filter)).await?);
        }
        Ok(tuples)
    }

    pub async fn check(&self, tuple: &TupleKey) -> Result<bool, OpenFgaError> {
        let request = CheckRequest {
            tuple_key: tuple,
            authorization_model_id: self.model_id.as_deref(),
        };
        let response: CheckResponse = self
            .send(reqwest::Method::POST, "check", Some(&request))
            .await?;
        Ok(response.allowed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_urls() {
        for base in ["http://openfga:8080", "http://openfga:8080/"] {
            let client = OpenFgaClient::new(&Url::parse(base).expect("url"), "01STORE", None, None)
                .expect("client");
            assert_eq!(
                client.url("write").expect("url").as_str(),
                "http://openfga:8080/stores/01STORE/write"
            );
        }
        let client = OpenFgaClient::new(
            &Url::parse("https://fga.example.com/prefix").expect("url"),
            "01STORE",
            None,
            Some("secret".to_string()),
        )
        .expect("client");
        assert_eq!(
            client
                .url("authorization-models?page_size=1")
                .expect("url")
                .as_str(),
            "https://fga.example.com/prefix/stores/01STORE/authorization-models?page_size=1"
        );
        assert!(!format!("{client:?}").contains("secret"));
    }

    #[test]
    fn already_applied_errors() {
        let duplicate = OpenFgaError {
            status: Some(StatusCode::BAD_REQUEST),
            message: r#"{"code":"write_failed_due_to_invalid_input","message":"cannot write a tuple which already exists: user: 'user:a', relation: 'member', object: 'group:b': tuple to be written already existed or the tuple to be deleted did not exist"}"#.to_string(),
        };
        assert!(duplicate.is_already_applied());
        let other = OpenFgaError {
            status: Some(StatusCode::BAD_REQUEST),
            message: r#"{"code":"validation_error","message":"type 'team' not found"}"#.to_string(),
        };
        assert!(!other.is_already_applied());
    }
}
