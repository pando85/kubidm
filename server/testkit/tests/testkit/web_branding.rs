//! Kubidm: the `[branding]` settings on the pages, and the headers of the files they add.

use kubidm_client::{http::header, KubidmClient, StatusCode};
use kubidm_proto::{
    branding::BrandingConfig,
    internal::{ImageType, ImageValue},
};
use kubidmd_core::config::ServerRole;
use kubidmd_testkit::{ADMIN_TEST_PASSWORD, ADMIN_TEST_USER};

const IMAGE_POLICY: &str = "default-src 'none'; style-src 'unsafe-inline'; sandbox";
const PAGE: &str = "text/html,*/*;q=0.8";
const NAME: &str = "Quill & <b>Moor</b>";
const ESCAPED_NAME: &str = "Quill &#38; &#60;b&#62;Moor&#60;/b&#62;";
/// Scripts in it must never run, also when somebody opens the image as a page.
const SVG: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 30 10"><script>alert(1)</script></svg>"#;

fn image(name: &str) -> Option<std::path::PathBuf> {
    Some(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../core/static/img")
            .join(name),
    )
}

fn quillmoor() -> BrandingConfig {
    BrandingConfig {
        display_name: Some(NAME.to_string()),
        logo: image("logo-square.svg"),
        logo_dark: image("logo-192.png"),
        favicon: image("favicon.png"),
        primary_color: Some("#5a2380".to_string()),
        color_mode: Some("dark".to_string()),
        login_heading: Some("<script>alert(1)</script>".to_string()),
        login_notice: Some("Staff only".to_string()),
        support_url: Some("https://help.example.com/?a=1&b=2".to_string()),
        terms_url: Some("https://example.com/terms".to_string()),
        ..Default::default()
    }
}

struct Answer {
    status: StatusCode,
    headers: header::HeaderMap,
    body: Vec<u8>,
}

impl Answer {
    fn header(&self, name: header::HeaderName) -> &str {
        self.headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

async fn get(rsclient: &KubidmClient, path: &str) -> Answer {
    let mut request = rsclient
        .client()
        .get(rsclient.make_url(path))
        .header(header::ACCEPT, PAGE);
    if let Some(token) = rsclient.get_token().await {
        request = request.bearer_auth(token);
    }
    let response = request.send().await.expect("Failed to query the server");
    Answer {
        status: response.status(),
        headers: response.headers().clone(),
        body: response.bytes().await.expect("Failed to read").to_vec(),
    }
}

/// The value of the first attribute that starts with `prefix`.
fn url_in(page: &str, prefix: &str) -> String {
    let start = page
        .find(prefix)
        .unwrap_or_else(|| panic!("{prefix} is missing in {page}"));
    page[start..]
        .split('"')
        .next()
        .expect("a quote")
        .to_string()
}

async fn login(rsclient: &KubidmClient) {
    rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to log in");
}

fn svg() -> ImageValue {
    ImageValue::new(
        "logo.svg".to_string(),
        ImageType::Svg,
        SVG.as_bytes().to_vec(),
    )
}

async fn store_image(rsclient: &KubidmClient) {
    rsclient
        .idm_domain_update_image(svg())
        .await
        .expect("Failed to store the image");
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica, branding = quillmoor())]
async fn test_web_branding_on_every_kind_of_page(rsclient: &KubidmClient) {
    let page = get(rsclient, "/ui/login").await.text();
    assert!(page.contains("<h1>&#60;script&#62;alert(1)&#60;/script&#62;</h1>"));
    assert!(!page.contains("<script>alert(1)"));
    assert!(!page.contains("Sign in to continue"));
    // The notice is no error, and only an alert interrupts a screen reader.
    assert_eq!(page.matches("Staff only").count(), 1);
    assert!(page.contains(r#"<div class="k-note">"#));
    assert!(!page.contains(r#"role="alert""#));

    login(rsclient).await;
    // A stored name and image are hidden by the configuration.
    rsclient
        .idm_domain_set_display_name("Stored name")
        .await
        .expect("Failed to store the name");
    store_image(rsclient).await;

    // Both base templates, both kinds of page, with and without a session, and a refused one.
    for path in [
        "/ui/login",
        "/ui/reset",
        "/ui/apps",
        "/ui/profile",
        "/ui/recover",
        "/ui/missing",
    ] {
        let page = get(rsclient, path).await.text();
        assert!(page.contains(ESCAPED_NAME), "{path}: {page}");
        assert!(!page.contains(NAME), "{path}");
        assert!(!page.contains("Stored name"), "{path}");
        assert!(!page.contains("/ui/images/domain"), "{path}");
        assert!(page.contains(r#"src="/ui/branding/logo-"#), "{path}");
        assert!(page.contains(r#"src="/ui/branding/logo-dark-"#), "{path}");
        assert!(!page.contains("/pkg/img/favicon"), "{path}");
        assert!(page.contains(r#"<html lang="en" data-bs-theme="dark" data-k-color-mode="dark">"#));
        assert!(page.contains(r#"<a href="https://help.example.com/?a=1&#38;b=2">Support</a>"#));
        assert!(page.contains(r#"<a href="https://example.com/terms">Terms</a>"#));
        assert!(!page.contains(">Privacy</a>"), "{path}");
        assert!(
            !page.contains("(#") && !page.contains("/*"),
            "{path}: a template comment"
        );

        let order: Vec<_> = ["/pkg/theme.css", "/ui/branding/theme-", "/pkg/override.css"]
            .iter()
            .map(|sheet| page.find(sheet).expect("a stylesheet"))
            .collect();
        assert!(order.is_sorted(), "{path}");
    }

    let manifest = get(rsclient, "/manifest.webmanifest").await.text();
    assert!(manifest.contains(r##""theme_color": "#5a2380""##));
    assert!(manifest.contains("/ui/branding/favicon-"));
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica, branding = quillmoor())]
async fn test_web_branding_files(rsclient: &KubidmClient) {
    let login = get(rsclient, "/ui/login").await;
    let page = login.text();

    // The policy of the pages is the one without branding.
    let policy = login.header(header::CONTENT_SECURITY_POLICY);
    assert!(policy.contains("style-src 'self' 'unsafe-inline';"));
    assert!(policy.contains("img-src 'self' data:;"));
    assert!(policy.contains("default-src 'self';"));

    for (prefix, content_type) in [
        ("/ui/branding/theme-", "text/css"),
        ("/ui/branding/logo-dark-", "image/png"),
        ("/ui/branding/favicon-", "image/png"),
        ("/ui/branding/logo-", "image/svg+xml"),
    ] {
        let url = url_in(&page, prefix);
        let file = get(rsclient, &url).await;
        assert_eq!(file.status, StatusCode::OK, "{url}");
        assert_eq!(file.header(header::CONTENT_TYPE), content_type, "{url}");
        assert_eq!(file.header(header::CONTENT_SECURITY_POLICY), IMAGE_POLICY);
        assert_eq!(file.header(header::X_CONTENT_TYPE_OPTIONS), "nosniff");
        assert!(file.header(header::CACHE_CONTROL).contains("immutable"));
        assert!(!file.body.is_empty());
        if content_type == "text/css" {
            assert!(file
                .text()
                .contains("--k-primary:#5a2380;--k-on-primary:#ffffff;"));
        }
    }

    for missing in [
        "/ui/branding/theme.css",
        "/ui/branding/logo-0000000000000000.svg",
        "/ui/branding/..%2f..%2fetc%2fpasswd",
        "/ui/branding/%2fetc%2fpasswd",
    ] {
        let status = get(rsclient, missing).await.status;
        assert_eq!(status, StatusCode::NOT_FOUND, "{missing}");
    }
}

/// Someone who comes from an application has to see where they are going.
#[kubidmd_testkit::test(role = ServerRole::WriteReplica, branding = quillmoor())]
async fn test_web_branding_heading_leaves_room_for_the_application(rsclient: &KubidmClient) {
    login(rsclient).await;
    rsclient
        .idm_oauth2_rs_public_create("wiki", "Team Wiki", "https://wiki.example.com")
        .await
        .expect("Failed to create the application");
    rsclient.logout().await.expect("Failed to log out");

    let page = get(rsclient, "/ui/oauth2?client_id=wiki&response_type=code&redirect_uri=https%3A%2F%2Fwiki.example.com%2F&scope=openid&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256")
        .await
        .text();
    assert!(page.contains("<h1>Sign in to continue to "), "{page}");
    assert!(page.contains("Team Wiki</span></h1>"));
    assert!(!page.contains("alert(1)"));
    assert!(page.contains("Staff only"));
}

/// Uploaded images can be SVG files with scripts in them.
#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_uploaded_images_are_sandboxed(rsclient: &KubidmClient) {
    login(rsclient).await;
    store_image(rsclient).await;
    rsclient
        .idm_oauth2_rs_public_create("wiki", "Team Wiki", "https://wiki.example.com")
        .await
        .expect("Failed to create the application");
    rsclient
        .idm_oauth2_rs_update_image("wiki", svg())
        .await
        .expect("Failed to store the image");

    for path in ["/ui/images/domain", "/ui/images/oauth2/wiki"] {
        let image = get(rsclient, path).await;
        assert_eq!(image.status, StatusCode::OK, "{path}");
        assert_eq!(image.header(header::CONTENT_TYPE), "image/svg+xml");
        assert_eq!(image.body, SVG.as_bytes(), "{path}");
        assert_eq!(image.header(header::CONTENT_SECURITY_POLICY), IMAGE_POLICY);
        assert_eq!(image.header(header::X_CONTENT_TYPE_OPTIONS), "nosniff");
    }
}

/// Without the section, the stored name and image work as before.
#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_branding_stored_values_without_configuration(rsclient: &KubidmClient) {
    login(rsclient).await;
    let page = get(rsclient, "/ui/login").await.text();
    assert!(page.contains("/pkg/img/logo-square.svg"));
    assert!(page.contains("/pkg/img/favicon.svg"));
    assert!(page.contains(r#"<html lang="en">"#));
    assert!(!page.contains("/ui/branding/") && !page.contains("k-foot-links"));

    rsclient
        .idm_domain_set_display_name("Stored name")
        .await
        .expect("Failed to store the name");
    store_image(rsclient).await;
    for path in ["/ui/login", "/ui/apps", "/ui/missing"] {
        let page = get(rsclient, path).await.text();
        assert!(page.contains("Stored name"), "{path}");
        assert!(page.contains(r#"src="/ui/images/domain""#), "{path}");
        assert!(page.contains("is-wide"), "{path}");
        assert!(!page.contains("/pkg/img/logo-square.svg"), "{path}");
    }
}
