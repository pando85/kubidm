//! A SCIM 2.0 client for one provisioning target.

use std::fmt;
use std::time::Duration;

use reqwest::header::{HeaderValue, ACCEPT, CONTENT_TYPE, RETRY_AFTER};
use reqwest::{Method, StatusCode};
use serde::de::DeserializeOwned;
use serde::Serialize;
use url::Url;
use uuid::Uuid;

use crate::utils::{read_capped_body, ReadCappedBodyError};
use kubidm_proto::scim_v1::provisioning::{
    ScimErrorResponse, ScimGroupResource, ScimListResponse, ScimPatchRequest, ScimUserResource,
};
use kubidm_proto::scim_v1::SCIM_CONTENT_TYPE;
use kubidmd_lib::server::scim_provisioning::ScimBearerToken;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// The longest a request may take, its response included.
pub(crate) const TOTAL_TIMEOUT: Duration = Duration::from_secs(30);
/// The largest response accepted, after decompression: a page of large groups fits.
const MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
/// The largest error response parsed for its detail.
const MAX_ERROR_RESPONSE_BYTES: usize = 64 * 1024;
/// Resources asked for per page when listing.
const PAGE_SIZE: u64 = 100;
/// The most resources listed of one type, to bound the memory a target can take.
const MAX_LISTED: usize = 1_000_000;
/// The most pages read of one listing. A target may return pages smaller than asked for.
const MAX_PAGES: usize = 10_000;
/// The most of an error response kept in a status message.
const MAX_ERROR_DETAIL: usize = 256;

/// Whether `url` names this host: plain http is only accepted to it.
fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// A failed request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ScimClientError {
    /// The HTTP status, when the target answered.
    pub status: Option<u16>,
    /// The delay the target asked for with `Retry-After`.
    pub retry_after: Option<Duration>,
    pub message: String,
}

impl ScimClientError {
    fn local(message: impl Into<String>) -> Self {
        Self {
            status: None,
            retry_after: None,
            message: message.into(),
        }
    }

    pub fn is_conflict(&self) -> bool {
        self.status == Some(StatusCode::CONFLICT.as_u16())
    }

    pub fn is_not_found(&self) -> bool {
        self.status == Some(StatusCode::NOT_FOUND.as_u16())
    }
}

impl fmt::Display for ScimClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.status {
            Some(status) => write!(f, "HTTP {status}: {}", self.message),
            None => f.write_str(&self.message),
        }
    }
}

/// The resource types of a SCIM service provider used here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScimResourceType {
    Users,
    Groups,
}

impl ScimResourceType {
    fn segment(self) -> &'static str {
        match self {
            Self::Users => "Users",
            Self::Groups => "Groups",
        }
    }
}

pub(crate) struct ScimClient {
    http: reqwest::Client,
    base: Url,
    authorization: HeaderValue,
    max_response_bytes: usize,
}

impl ScimClient {
    /// A client for the service provider at `base`. The URL must use https, or http to a
    /// loopback address: the bearer token must not cross a network in the clear.
    pub fn new(base: &Url, token: &ScimBearerToken) -> Result<Self, ScimClientError> {
        let loopback = is_loopback_host(base);
        match base.scheme() {
            "https" => {}
            "http" if loopback => {}
            _ => {
                return Err(ScimClientError::local(
                    "the URL must use https (http is only accepted for a loopback address)",
                ))
            }
        }
        if base.cannot_be_a_base() || base.query().is_some() || base.fragment().is_some() {
            return Err(ScimClientError::local(
                "the URL must be a base URL without query or fragment",
            ));
        }
        let mut authorization = HeaderValue::from_str(&format!("Bearer {}", token.expose()))
            .map_err(|_| ScimClientError::local("the bearer token is not a valid header value"))?;
        authorization.set_sensitive(true);

        let mut builder = reqwest::Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(TOTAL_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!(
                "kubidm-scim-provisioning/",
                env!("CARGO_PKG_VERSION")
            ));
        if loopback {
            builder = builder.no_proxy();
        }
        let http = builder
            .build()
            .map_err(|err| ScimClientError::local(format!("unable to build the client: {err}")))?;

        let mut base = base.clone();
        if !base.path().ends_with('/') {
            let path = format!("{}/", base.path());
            base.set_path(&path);
        }
        Ok(Self {
            http,
            base,
            authorization,
            max_response_bytes: MAX_RESPONSE_BYTES,
        })
    }

    fn url(&self, kind: ScimResourceType, id: Option<&str>) -> Result<Url, ScimClientError> {
        let mut url = self
            .base
            .join(kind.segment())
            .map_err(|err| ScimClientError::local(format!("invalid URL: {err}")))?;
        if let Some(id) = id {
            url.path_segments_mut()
                .map_err(|_| ScimClientError::local("invalid URL"))?
                .push(id);
        }
        Ok(url)
    }

    async fn send<B: Serialize, R: DeserializeOwned>(
        &self,
        method: Method,
        url: Url,
        body: Option<&B>,
    ) -> Result<Option<R>, ScimClientError> {
        let mut request = self
            .http
            .request(method, url)
            .header(reqwest::header::AUTHORIZATION, self.authorization.clone())
            .header(ACCEPT, SCIM_CONTENT_TYPE);
        if let Some(body) = body {
            let body = serde_json::to_vec(body)
                .map_err(|err| ScimClientError::local(format!("unable to encode: {err}")))?;
            request = request.header(CONTENT_TYPE, SCIM_CONTENT_TYPE).body(body);
        }
        let response = request.send().await.map_err(|err| {
            ScimClientError::local(if err.is_timeout() {
                "the request timed out".to_string()
            } else if err.is_connect() {
                "unable to connect".to_string()
            } else {
                format!("request failed: {err}")
            })
        })?;

        let status = response.status();
        if !status.is_success() {
            let retry_after = response
                .headers()
                .get(RETRY_AFTER)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.trim().parse::<u64>().ok())
                .map(Duration::from_secs);
            // Without a readable detail, the status says enough.
            let body = read_capped_body(response, MAX_ERROR_RESPONSE_BYTES)
                .await
                .unwrap_or_default();
            let message = serde_json::from_slice::<ScimErrorResponse>(&body)
                .ok()
                .and_then(|error| error.detail)
                .unwrap_or_else(|| {
                    status
                        .canonical_reason()
                        .unwrap_or("request failed")
                        .to_string()
                });
            let message: String = message.chars().take(MAX_ERROR_DETAIL).collect();
            return Err(ScimClientError {
                status: Some(status.as_u16()),
                retry_after,
                message,
            });
        }
        if status == StatusCode::NO_CONTENT {
            return Ok(None);
        }
        let body = read_capped_body(response, self.max_response_bytes)
            .await
            .map_err(|err| match err {
                ReadCappedBodyError::TooLarge => ScimClientError::local(format!(
                    "the response is larger than {} bytes",
                    self.max_response_bytes
                )),
                ReadCappedBodyError::Transport(err) => {
                    ScimClientError::local(format!("unable to read the response: {err}"))
                }
            })?;
        if body.is_empty() {
            return Ok(None);
        }
        serde_json::from_slice(&body)
            .map(Some)
            .map_err(|err| ScimClientError::local(format!("invalid response: {err}")))
    }

    /// Every resource of `kind`, page by page.
    pub async fn list<R: DeserializeOwned>(
        &self,
        kind: ScimResourceType,
    ) -> Result<Vec<R>, ScimClientError> {
        let mut resources = Vec::new();
        let mut start_index: u64 = 1;
        for _ in 0..MAX_PAGES {
            let mut url = self.url(kind, None)?;
            url.query_pairs_mut()
                .append_pair("startIndex", &start_index.to_string())
                .append_pair("count", &PAGE_SIZE.to_string());
            let page: ScimListResponse<R> = self
                .send::<(), _>(Method::GET, url, None)
                .await?
                .ok_or_else(|| ScimClientError::local("empty list response"))?;
            let received = page.resources.len() as u64;
            resources.extend(page.resources);
            start_index += received;
            if received == 0 || start_index > page.total_results {
                return Ok(resources);
            }
            if resources.len() >= MAX_LISTED {
                return Err(ScimClientError::local("too many resources"));
            }
        }
        Err(ScimClientError::local(format!(
            "the listing has more than {MAX_PAGES} pages"
        )))
    }

    /// The `id` of the resource of `kind` whose `externalId` is `uuid`, if any.
    pub async fn find_by_external_id(
        &self,
        kind: ScimResourceType,
        uuid: Uuid,
    ) -> Result<Option<String>, ScimClientError> {
        let mut url = self.url(kind, None)?;
        url.query_pairs_mut()
            .append_pair("filter", &format!("externalId eq \"{uuid}\""));
        let found: Option<ScimListResponse<serde_json::Value>> =
            self.send::<(), _>(Method::GET, url, None).await?;
        Ok(found
            .into_iter()
            .flat_map(|list| list.resources)
            .find(|resource| {
                resource.get("externalId").and_then(|v| v.as_str())
                    == Some(uuid.to_string().as_str())
            })
            .and_then(|resource| {
                resource
                    .get("id")
                    .and_then(|id| id.as_str())
                    .map(str::to_string)
            }))
    }

    /// Create a resource, returning its `id`.
    pub async fn create<B: Serialize>(
        &self,
        kind: ScimResourceType,
        resource: &B,
    ) -> Result<String, ScimClientError> {
        let created: Option<serde_json::Value> = self
            .send(Method::POST, self.url(kind, None)?, Some(resource))
            .await?;
        created
            .as_ref()
            .and_then(|created| created.get("id"))
            .and_then(|id| id.as_str())
            .filter(|id| !id.is_empty())
            .map(str::to_string)
            .ok_or_else(|| ScimClientError::local("the created resource has no id"))
    }

    pub async fn replace_user(
        &self,
        id: &str,
        user: &ScimUserResource,
    ) -> Result<(), ScimClientError> {
        self.send::<_, serde_json::Value>(
            Method::PUT,
            self.url(ScimResourceType::Users, Some(id))?,
            Some(user),
        )
        .await
        .map(|_| ())
    }

    pub async fn patch(
        &self,
        kind: ScimResourceType,
        id: &str,
        patch: &ScimPatchRequest,
    ) -> Result<(), ScimClientError> {
        self.send::<_, serde_json::Value>(Method::PATCH, self.url(kind, Some(id))?, Some(patch))
            .await
            .map(|_| ())
    }

    /// Delete a resource. One that is already gone is not an error.
    pub async fn delete(&self, kind: ScimResourceType, id: &str) -> Result<(), ScimClientError> {
        match self
            .send::<(), serde_json::Value>(Method::DELETE, self.url(kind, Some(id))?, None)
            .await
        {
            Err(err) if err.is_not_found() => Ok(()),
            other => other.map(|_| ()),
        }
    }

    pub async fn list_users(&self) -> Result<Vec<ScimUserResource>, ScimClientError> {
        self.list(ScimResourceType::Users).await
    }

    pub async fn list_groups(&self) -> Result<Vec<ScimGroupResource>, ScimClientError> {
        self.list(ScimResourceType::Groups).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token() -> ScimBearerToken {
        ScimBearerToken::new("tok".to_string())
    }

    /// A target that answers every request with `status` and `body`.
    async fn target(status: u16, body: String) -> Url {
        let status = axum::http::StatusCode::from_u16(status).expect("status");
        let app = axum::Router::new().fallback(move || async move { (status, body) });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Url::parse(&format!("http://{addr}/scim/v2")).expect("url")
    }

    #[tokio::test]
    async fn oversized_responses_are_refused() {
        let page = r#"{"totalResults":0,"Resources":[]}"#;
        let url = target(200, page.to_string()).await;
        let mut client = ScimClient::new(&url, &token()).expect("client");
        client.max_response_bytes = page.len();
        assert_eq!(client.list_users().await.expect("list").len(), 0);

        client.max_response_bytes = page.len() - 1;
        let err = client.list_users().await.expect_err("too large");
        assert_eq!(err.status, None);
        assert!(err.message.contains("larger than"), "{err}");
    }

    /// A target whose listing never ends is given up.
    #[tokio::test]
    async fn endless_listings_are_refused() {
        let page = r#"{"totalResults":9999999,"Resources":[{}]}"#;
        let url = target(200, page.to_string()).await;
        let client = ScimClient::new(&url, &token()).expect("client");
        let err = client
            .list::<serde_json::Value>(ScimResourceType::Users)
            .await
            .expect_err("endless");
        assert!(err.message.contains("pages"), "{err}");
    }

    #[tokio::test]
    async fn oversized_error_details_are_ignored() {
        let detail = "x".repeat(MAX_ERROR_RESPONSE_BYTES);
        let url = target(400, format!(r#"{{"detail":"{detail}"}}"#)).await;
        let client = ScimClient::new(&url, &token()).expect("client");
        let err = client.list_users().await.expect_err("refused");
        assert_eq!(err.status, Some(400));
        assert_eq!(err.message, "Bad Request");
    }

    #[test]
    fn urls() {
        let client = ScimClient::new(
            &Url::parse("https://app.example.com/scim/v2").expect("url"),
            &token(),
        )
        .expect("client");
        assert_eq!(
            client
                .url(ScimResourceType::Users, Some("a/b c"))
                .expect("url")
                .as_str(),
            "https://app.example.com/scim/v2/Users/a%2Fb%20c"
        );
        assert_eq!(
            client
                .url(ScimResourceType::Groups, None)
                .expect("url")
                .as_str(),
            "https://app.example.com/scim/v2/Groups"
        );
    }

    #[test]
    fn plain_http_only_to_loopback() {
        for url in [
            "http://127.0.0.1:8080/scim/v2",
            "http://localhost/scim",
            "http://[::1]/",
        ] {
            assert!(
                ScimClient::new(&Url::parse(url).expect("url"), &token()).is_ok(),
                "{url}"
            );
        }
        for url in [
            "http://scim.example.com/v2",
            "ftp://127.0.0.1/",
            "https://scim.example.com/v2?x=1",
        ] {
            assert!(
                ScimClient::new(&Url::parse(url).expect("url"), &token()).is_err(),
                "{url}"
            );
        }
    }
}
