//! Kubidm: the error and denied pages, asked for like a browser and like htmx.

use kubidm_client::{http::header, KubidmClient, StatusCode};
use kubidmd_core::config::ServerRole;
use kubidmd_testkit::{ADMIN_TEST_PASSWORD, ADMIN_TEST_USER};

const PAGE: &str = "text/html,application/xhtml+xml,*/*;q=0.8";
const MISSING_PERSON: &str = "/ui/admin/person/11111111-1111-4111-8111-111111111111/view";
const BAD_OAUTH2_REQUEST: &str =
    "/ui/oauth2?client_id=missing&response_type=code&redirect_uri=https%3A%2F%2Fapp.example.com%2F&scope=openid&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256";

fn browser() -> reqwest::Client {
    reqwest::Client::builder()
        .cookie_store(true)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .expect("Failed to create client.")
}

/// Status, content type and body of a path, opened as a page or asked for by htmx.
async fn get(rsclient: &KubidmClient, path: &str, htmx: bool) -> (StatusCode, String, String) {
    let mut request = browser()
        .get(rsclient.make_url(path))
        .header(header::ACCEPT, PAGE);
    if let Some(token) = rsclient.get_token().await {
        request = request.bearer_auth(token);
    }
    if htmx {
        request = request.header("HX-Request", "true");
    }
    let response = request.send().await.expect("Failed to query the page");
    let status = response.status();
    assert!(response
        .headers()
        .contains_key(header::CONTENT_SECURITY_POLICY));
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let body = response.text().await.expect("Failed to read the page");
    (status, content_type, body)
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_missing_and_error_pages(rsclient: &KubidmClient) {
    // A name with markup, set by an administrator, is only ever text.
    rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to log in");
    rsclient
        .idm_domain_set_display_name("<b>Quill</b> & Moor")
        .await
        .expect("Failed to set the display name");

    for (path, sentence) in [
        ("/ui/no/such/page", "There is no page at this address</h1>"),
        (
            MISSING_PERSON,
            "There is no person here that <b>you can see</b></h1>",
        ),
    ] {
        let (status, content_type, page) = get(rsclient, path, false).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        assert!(content_type.starts_with("text/html"), "{path}");
        assert!(page.contains(sentence), "{path}");
        assert!(page.contains("&#60;b&#62;Quill&#60;/b&#62; &#38; Moor"));
        assert!(!page.contains("<b>Quill"));

        // htmx still gets the short answer.
        let (status, _, body) = get(rsclient, path, true).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        assert!(!body.contains("<h1"), "{path}");
    }

    // Scripts that don't ask for a page also get the short answer.
    let response = browser()
        .get(rsclient.make_url("/ui/no/such/page"))
        .send()
        .await
        .expect("Failed to query the page");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        response.text().await.expect("Failed to read the page"),
        "Route not found"
    );

    // Refused, here because sign-up is off.
    let (status, _, page) = get(rsclient, "/ui/signup/verify?token=x", false).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(page.contains("open this page</h1>"));
    let (status, _, body) = get(rsclient, "/ui/signup/verify?token=x", true).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.is_empty());

    // An error page keeps its status, shows the operation id and not the error code.
    for htmx in [false, true] {
        let (status, _, page) = get(rsclient, BAD_OAUTH2_REQUEST, htmx).await;
        assert_eq!(status, StatusCode::OK);
        assert!(page.contains("Something went wrong on our side</h1>"));
        assert!(page.contains("give support this ID"));
        assert!(!page.to_lowercase().contains("invalidstate"));
    }
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_login_denied_page(rsclient: &KubidmClient) {
    let browser = browser();
    let mut page = String::new();
    for (path, form) in [
        ("/ui/login/begin", ("username", ADMIN_TEST_USER)),
        ("/ui/login/pw", ("password", "not the password")),
    ] {
        let response = browser
            .post(rsclient.make_url(path))
            .form(&[form])
            .send()
            .await
            .expect("Failed to send the form");
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        page = response.text().await.expect("Failed to read the page");
    }

    assert!(page.contains("<title>Not signed in</title>"));
    assert!(page.contains("You are not signed in</h1>"));
    assert!(page.contains("The password or the code was wrong."));
    assert!(page.contains("give support this ID"));
    // Nothing says which of the two was wrong, and account recovery is off by default.
    assert!(!page.contains("incorrect password"));
    assert!(!page.contains("/ui/recover"));
}
