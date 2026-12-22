use kubidm_client::{http::header, KubidmClient};
use kubidmd_core::config::ServerRole;

/// The theme and its fonts are served by the server itself, with content types that the
/// browser accepts under `X-Content-Type-Options: nosniff`.
#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_theme_assets(rsclient: &KubidmClient) {
    let client = rsclient.client();

    for (path, content_type) in [
        ("/pkg/theme.css", "text/css"),
        ("/pkg/theme.js", "text/javascript"),
        ("/pkg/fonts/atkinson-next.woff2", "font/woff2"),
        ("/pkg/fonts/atkinson-mono.woff2", "font/woff2"),
        ("/pkg/fonts/OFL.txt", "text/plain"),
    ] {
        let response = client
            .get(rsclient.make_url(path))
            .send()
            .await
            .expect("Failed to query the static file");
        assert_eq!(response.status(), 200, "{path}");
        let served_as = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok());
        assert_eq!(served_as, Some(content_type), "{path}");
    }
}

/// The colour mode is set before the first stylesheet, and operators' own styles stay last.
#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_theme_load_order(rsclient: &KubidmClient) {
    // One page of each base template.
    for path in ["/ui/login", "/ui/reset"] {
        let page = rsclient
            .client()
            .get(rsclient.make_url(path))
            .send()
            .await
            .expect("Failed to query the page")
            .text()
            .await
            .expect("Failed to read the page");

        let positions: Vec<Option<usize>> = [
            "/pkg/theme.js",
            "/pkg/external/bootstrap.min.css",
            "/pkg/style.css",
            "/pkg/theme.css",
            "/pkg/override.css",
        ]
        .iter()
        .map(|asset| page.find(asset))
        .collect();

        assert!(positions.iter().all(Option::is_some), "{path}");
        assert!(positions.is_sorted(), "{path}: {positions:?}");
    }
}
