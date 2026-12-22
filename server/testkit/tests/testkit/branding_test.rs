//! Kubidm: the branding settings over the API.

use std::collections::{BTreeMap, BTreeSet};

use kubidm_client::{ClientError, KubidmClient, StatusCode};
use kubidm_proto::branding::{BrandingImage, BrandingInfo, BrandingSetting, BrandingUpdate};
use kubidm_proto::config::ServerRole;
use kubidm_proto::constants::ATTR_BRANDING_PRIMARY_COLOR;
use kubidm_proto::internal::{ImageType, ImageValue};
use kubidmd_core::branding::BrandingConfig;
use kubidmd_core::config::{Configuration, IntegrationTestConfig};
use kubidmd_core::create_server_core;
use kubidmd_testkit::{
    ADMIN_TEST_PASSWORD, ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD, IDM_ADMIN_TEST_USER,
};

const SVG: &str = r#"<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>"#;

fn update(settings: &[(BrandingSetting, Option<&str>)]) -> BrandingUpdate {
    BrandingUpdate {
        settings: settings
            .iter()
            .map(|(setting, value)| (*setting, value.map(str::to_string)))
            .collect(),
    }
}

fn svg() -> ImageValue {
    ImageValue::new(
        "image.svg".to_string(),
        ImageType::Svg,
        SVG.as_bytes().to_vec(),
    )
}

async fn branding(rsclient: &KubidmClient) -> BrandingInfo {
    rsclient
        .idm_domain_get_branding()
        .await
        .expect("the branding must be readable")
}

fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client")
}

async fn login_admin(rsclient: &KubidmClient) {
    rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await
        .expect("failed to log in as admin");
}

fn defaults() -> BrandingConfig {
    BrandingConfig {
        settings: BTreeMap::from([
            (BrandingSetting::DisplayName, "Default ID".to_string()),
            (BrandingSetting::PrimaryColor, "#111111".to_string()),
            (BrandingSetting::ColorMode, "dark".to_string()),
        ]),
        ..Default::default()
    }
}

/// The stored value wins over the server's default, which wins over the built-in one, and a
/// reset goes back.
#[kubidmd_testkit::test(branding = defaults())]
async fn test_branding_precedence(rsclient: &KubidmClient) {
    let initial = branding(rsclient).await;
    assert_eq!(
        initial.settings,
        BTreeMap::from([
            (BrandingSetting::DisplayName, "Default ID".to_string()),
            (BrandingSetting::PrimaryColor, "#111111".to_string()),
            (BrandingSetting::ColorMode, "dark".to_string()),
        ])
    );
    assert_eq!(initial.images, BTreeSet::new());

    login_admin(rsclient).await;
    rsclient
        .idm_domain_update_branding(&update(&[
            (BrandingSetting::DisplayName, Some("Stored ID")),
            (BrandingSetting::PrimaryColor, Some("#ABCDEF")),
            (BrandingSetting::ColorMode, Some("auto")),
            (
                BrandingSetting::SupportUrl,
                Some("https://help.example.com/a"),
            ),
        ]))
        .await
        .expect("failed to set");
    let stored = branding(rsclient).await.settings;
    for (setting, value) in [
        (BrandingSetting::DisplayName, "Stored ID"),
        (BrandingSetting::PrimaryColor, "#abcdef"),
        (BrandingSetting::ColorMode, "auto"),
        (BrandingSetting::SupportUrl, "https://help.example.com/a"),
    ] {
        assert_eq!(stored.get(&setting).map(String::as_str), Some(value));
    }

    // A setting that the update does not name keeps its value.
    rsclient
        .idm_domain_update_branding(&update(&[(BrandingSetting::PrimaryColor, None)]))
        .await
        .expect("failed to reset one");
    let settings = branding(rsclient).await.settings;
    assert_eq!(
        settings
            .get(&BrandingSetting::PrimaryColor)
            .map(String::as_str),
        Some("#111111")
    );
    assert_eq!(
        settings
            .get(&BrandingSetting::DisplayName)
            .map(String::as_str),
        Some("Stored ID")
    );

    rsclient
        .idm_domain_update_branding(&update(
            &BrandingSetting::ALL.map(|setting| (setting, None)),
        ))
        .await
        .expect("failed to reset");
    assert_eq!(branding(rsclient).await, initial);
}

/// Without any configuration only the built-in defaults are reported.
#[kubidmd_testkit::test]
async fn test_branding_built_in(rsclient: &KubidmClient) {
    let info = branding(rsclient).await;
    assert_eq!(
        info.settings.keys().copied().collect::<Vec<_>>(),
        [BrandingSetting::DisplayName, BrandingSetting::ColorMode]
    );
    assert_eq!(
        info.settings
            .get(&BrandingSetting::ColorMode)
            .map(String::as_str),
        Some("auto")
    );
}

#[kubidmd_testkit::test]
async fn test_branding_refuses_injection_and_other_users(rsclient: &KubidmClient) {
    let before = branding(rsclient).await;
    let good = update(&[(BrandingSetting::LoginHeading, Some("Welcome"))]);

    // Not signed in, and signed in without the right.
    assert!(rsclient.idm_domain_update_branding(&good).await.is_err());
    rsclient
        .auth_simple_password(IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD)
        .await
        .expect("failed to log in as idm_admin");
    assert!(rsclient.idm_domain_update_branding(&good).await.is_err());
    assert!(rsclient
        .idm_domain_set_branding_image(BrandingImage::Favicon, svg())
        .await
        .is_err());
    rsclient.logout().await.expect("failed to log out");

    login_admin(rsclient).await;
    for (setting, value) in [
        (
            BrandingSetting::PrimaryColor,
            "#fff;}</style><script>alert(1)</script>",
        ),
        (BrandingSetting::ColorMode, "dark\" onload=\"alert(1)"),
        (BrandingSetting::LoginNotice, "<img src=x onerror=alert(1)>"),
        (BrandingSetting::SupportUrl, "javascript:alert(1)"),
        (BrandingSetting::TermsUrl, "http://example.com"),
    ] {
        // One invalid setting refuses the whole update.
        let mut bad = good.clone();
        bad.settings.insert(setting, Some(value.to_string()));
        assert!(
            matches!(
                rsclient.idm_domain_update_branding(&bad).await,
                Err(ClientError::Http(StatusCode::BAD_REQUEST, _, _))
            ),
            "{setting}"
        );
    }
    // Nor does the generic attribute route let it through.
    let response = http_client()
        .put(rsclient.make_url(&format!("/v1/domain/_attr/{ATTR_BRANDING_PRIMARY_COLOR}")))
        .bearer_auth(rsclient.get_token().await.expect("no token"))
        .json(&["red;}"])
        .send()
        .await
        .expect("request failed");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(branding(rsclient).await, before);
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_branding_images(rsclient: &KubidmClient) {
    let http = http_client();
    let get = |image: &str| {
        http.get(rsclient.make_url(&format!("/ui/images/branding/{image}")))
            .send()
    };

    login_admin(rsclient).await;
    for image in BrandingImage::ALL {
        let response = get(image.as_str()).await.expect("request failed");
        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        rsclient
            .idm_domain_set_branding_image(image, svg())
            .await
            .expect("failed to set the image");
        assert_eq!(branding(rsclient).await.images, BTreeSet::from([image]));

        // Public, and a script in it can not run.
        let response = get(image.as_str()).await.expect("request failed");
        assert_eq!(response.status(), StatusCode::OK);
        let header = |name: &str| {
            response
                .headers()
                .get(name)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
                .to_string()
        };
        assert_eq!(header("content-type"), "image/svg+xml");
        assert!(header("content-security-policy").starts_with("default-src 'none'"));
        assert!(header("content-security-policy").ends_with("sandbox"));
        assert_eq!(header("x-content-type-options"), "nosniff");
        assert_eq!(response.bytes().await.expect("body"), SVG.as_bytes());

        rsclient
            .idm_domain_reset_branding_image(image)
            .await
            .expect("failed to reset the image");
        assert_eq!(branding(rsclient).await.images, BTreeSet::new());
    }

    // The logo is the upstream domain image.
    rsclient
        .idm_domain_update_image(svg())
        .await
        .expect("failed to set the domain image");
    assert_eq!(
        branding(rsclient).await.images,
        BTreeSet::from([BrandingImage::Logo])
    );
    let response = http
        .get(rsclient.make_url("/ui/images/domain"))
        .send()
        .await
        .expect("request failed");
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response
        .headers()
        .get("content-security-policy")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.ends_with("sandbox")));

    let mut not_png = svg();
    not_png.filetype = ImageType::Png;
    assert!(rsclient
        .idm_domain_set_branding_image(BrandingImage::Favicon, not_png)
        .await
        .is_err());
    let mut large = svg();
    large.contents.resize(256 * 1024 + 1, b' ');
    assert!(rsclient
        .idm_domain_set_branding_image(BrandingImage::Favicon, large)
        .await
        .is_err());
    assert_eq!(
        get("custom").await.expect("request failed").status(),
        StatusCode::NOT_FOUND
    );
}

/// `kubidmd configtest` checks the default images, and the server doesn't start without them.
#[tokio::test]
async fn test_branding_configtest() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("logo.svg");
    let mut config = Configuration::new_for_test();
    config.domain = "idm.example.com".to_string();
    config.integration_test_config = Some(Box::new(IntegrationTestConfig {
        admin_user: ADMIN_TEST_USER.to_string(),
        admin_password: ADMIN_TEST_PASSWORD.to_string(),
        idm_admin_user: IDM_ADMIN_TEST_USER.to_string(),
        idm_admin_password: IDM_ADMIN_TEST_PASSWORD.to_string(),
        admin_socket: false,
        replication: false,
    }));
    // The configuration is valid without the image.
    assert!(create_server_core(config.clone(), true).await.is_ok());
    config.branding.logo = Some(path.clone());

    assert!(create_server_core(config.clone(), true).await.is_err());
    std::fs::write(&path, "x".repeat(256 * 1024 + 1)).expect("write");
    assert!(create_server_core(config.clone(), true).await.is_err());
    std::fs::write(&path, SVG).expect("write");
    assert!(create_server_core(config, true).await.is_ok());
}
