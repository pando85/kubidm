#![allow(clippy::result_large_err)]

use super::{
    band::Band,
    constants::Urls,
    navbar::{NavbarCtx, Page},
};
use crate::https::{
    extractors::{DomainInfo, VerifiedClientInformation},
    middleware::KOpId,
    views::errors::HtmxError,
    ServerState,
};
use askama::Template;
use askama_web::WebTemplate;
use axum::{
    extract::{Query, State},
    response::{IntoResponse, Response},
    Extension,
};
use axum_htmx::{HxPushUrl, HxTarget};
use kubidm_proto::internal::AppLink;
use serde::Deserialize;
use std::collections::BTreeMap;
use url::Url;

#[derive(Template, WebTemplate)]
#[template(path = "apps.html")]
struct AppsView {
    navbar_ctx: NavbarCtx,
    apps_partial: AppsPartialView,
    /// What the search field holds. `None` without any app to search for.
    query: Option<String>,
}

#[derive(Template, WebTemplate)]
#[template(path = "apps_partial.html")]
struct AppsPartialView {
    groups: Vec<AppGroup>,
    has_linked_apps: bool,
    username: String,
}

/// Kubidm: the apps with one tag.
struct AppGroup {
    /// `None` if no app has a tag, so that there is nothing to tell apart.
    name: Option<String>,
    apps: Vec<App>,
}

#[derive(Clone)]
struct App {
    name: String,
    display_name: String,
    url: Url,
    has_image: bool,
    /// Shown in place of a missing image.
    letter: Option<String>,
}

impl AppsPartialView {
    fn filtered(mut apps: Vec<AppLink>, query: &str, username: String) -> Self {
        let has_linked_apps = !apps.is_empty();
        let query = query.trim().to_lowercase();
        if !query.is_empty() {
            apps.retain(|AppLink::Oauth2 { display_name, .. }| {
                display_name.to_lowercase().contains(&query)
            });
        }
        Self {
            groups: grouped(apps),
            has_linked_apps,
            username,
        }
    }
}

/// An app with several tags is in each of their groups. Apps without a tag come last.
fn grouped(apps: Vec<AppLink>) -> Vec<AppGroup> {
    let mut tagged: BTreeMap<String, Vec<App>> = BTreeMap::new();
    let mut others = Vec::new();
    for AppLink::Oauth2 {
        name,
        display_name,
        redirect_url,
        has_image,
        tags,
    } in apps
    {
        let app = App {
            letter: display_name
                .chars()
                .next()
                .filter(|first| first.is_alphanumeric())
                .map(|first| first.to_uppercase().collect()),
            name,
            display_name,
            url: redirect_url,
            has_image,
        };
        if tags.is_empty() {
            others.push(app);
        } else {
            for tag in tags {
                tagged.entry(tag).or_default().push(app.clone());
            }
        }
    }
    let others_name = (!tagged.is_empty()).then(|| "Other apps".to_string());
    let mut groups: Vec<AppGroup> = tagged
        .into_iter()
        .map(|(tag, apps)| AppGroup {
            name: Some(tag_title(&tag)),
            apps,
        })
        .collect();
    if !others.is_empty() {
        groups.push(AppGroup {
            name: others_name,
            apps: others,
        });
    }
    groups
}

/// Tags are stored in lower case.
fn tag_title(tag: &str) -> String {
    let mut chars = tag.chars();
    chars
        .next()
        .map(|first| first.to_uppercase().chain(chars).collect())
        .unwrap_or_default()
}

fn sentence(band: Band, apps: usize) -> Band {
    match apps {
        0 => band
            .text("You have ")
            .strong("no apps")
            .text(" yet")
            .note("They appear here when one of your groups gets access to them."),
        1 => band.text("You can open ").strong("1 app"),
        apps => band.text("You can open ").strong(format!("{apps} apps")),
    }
}

#[derive(Deserialize)]
pub(crate) struct AppsQuery {
    #[serde(default)]
    q: String,
}

pub(crate) async fn view_apps_get(
    State(state): State<ServerState>,
    Query(query): Query<AppsQuery>,
    HxTarget(target): HxTarget,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    DomainInfo(domain_info): DomainInfo,
) -> axum::response::Result<Response> {
    // Because this is the route where the login page can land, we need to actually alter
    // our response as a result. If the user comes here directly we need to render the full
    // page, otherwise we need to render the partial.
    let app_links = state
        .qe_r_ref
        .handle_list_applinks(client_auth_info.clone(), kopid.eventid)
        .await
        .map_err(|old| HtmxError::new(&kopid, old, domain_info.clone()))?;
    let count = app_links.len();
    let username = client_auth_info
        .pre_validated_session_metadata()
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?
        .spn
        .split('@')
        .next()
        .unwrap_or_default()
        .to_string();

    let apps_partial = AppsPartialView::filtered(app_links, &query.q, username);
    if target.as_deref() == Some("app-results") {
        return Ok(apps_partial.into_response());
    }

    let navbar_ctx = NavbarCtx::new(&state, &kopid, &client_auth_info, domain_info, Page::Apps)
        .await
        .say(|band| sentence(band, count));
    let apps_view = AppsView {
        navbar_ctx,
        query: apps_partial.has_linked_apps.then_some(query.q),
        apps_partial,
    };
    Ok((HxPushUrl(Urls::Apps.to_string()), apps_view).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    const EVIL: &str = r#""><script>alert(1)</script>"#;

    fn app(display_name: &str, tags: &[&str], has_image: bool) -> AppLink {
        AppLink::Oauth2 {
            name: display_name.to_lowercase().replace(' ', "_"),
            display_name: display_name.to_string(),
            redirect_url: Url::parse("https://app.example.com:8443/start?a=1&b=\"2")
                .expect("Invalid url"),
            has_image,
            tags: tags.iter().map(|tag| tag.to_string()).collect(),
        }
    }

    fn view(apps: Vec<AppLink>, query: &str, decisions: usize) -> String {
        let count = apps.len();
        let apps_partial = AppsPartialView::filtered(apps, query, "ines.varga".to_string());
        AppsView {
            navbar_ctx: NavbarCtx::from_parts(
                &kubidmd_lib::server::DomainInfo::new_test().read(),
                &BTreeSet::new(),
                "ines.varga@idm.example.com",
                Page::Apps,
                decisions,
            )
            .say(|band| sentence(band, count)),
            query: apps_partial.has_linked_apps.then(|| query.to_string()),
            apps_partial,
        }
        .render()
        .expect("Failed to render")
    }

    fn headings(html: &str) -> Vec<&str> {
        html.split("<h2>")
            .skip(1)
            .filter_map(|rest| rest.split_once("</h2>").map(|(name, _)| name))
            .collect()
    }

    #[test]
    fn groups_by_tag() {
        let apps = vec![
            app("Build", &["engineering", "office"], false),
            app("Helpdesk", &[], false),
            app("Wiki", &["office"], true),
        ];
        let html = view(apps.clone(), "", 0);
        assert!(html.contains("You can open <b>3 apps</b>"));
        assert_eq!(headings(&html), ["Engineering", "Office", "Other apps"]);
        // Build has two tags, and Office has two apps.
        assert_eq!(html.matches(">Build</a>").count(), 2);
        assert!(html.contains(r#"src="/ui/images/oauth2/wiki""#));
        assert_eq!(html.matches("/ui/images/oauth2/").count(), 1);
        assert!(html.contains("<small>app.example.com</small>"));

        // The search leaves out empty groups, and does not change how many there are.
        let html = view(apps, " WIK", 0);
        assert_eq!(headings(&html), ["Office"]);
        assert!(html.contains("You can open <b>3 apps</b>"));

        // Without tags there is one list without a name.
        let html = view(vec![app("Wiki", &[], false)], "", 0);
        assert!(headings(&html).is_empty());
        assert!(html.contains("You can open <b>1 app</b>"));
    }

    #[test]
    fn no_app_and_no_match() {
        let html = view(Vec::new(), "", 0);
        assert!(html.contains("You have <b>no apps</b> yet"));
        assert!(html.contains("your username: ines.varga."));
        assert!(!html.contains("app-search"));

        let html = view(vec![app("Wiki", &[], false)], "x", 0);
        assert!(html.contains("No app has that name"));
        assert!(html.contains(r#"name="q""#));
    }

    #[test]
    fn everything_an_app_brings_is_escaped() {
        for has_image in [true, false] {
            let html = view(vec![app(EVIL, &[EVIL], has_image)], EVIL, 0);
            assert!(html.contains("&#60;script&#62;alert(1)"));
            assert!(!html.contains("<script>alert"));
            assert!(html.contains(r#"href="https://app.example.com:8443/start?a=1&#38;b=%222""#));
        }
    }

    #[test]
    fn decisions_are_announced() {
        let apps = || vec![app("Wiki", &[], false)];
        assert!(!view(apps(), "", 0).contains("decision"));
        assert!(view(apps(), "", 1).contains("1 decision is waiting for you"));
        assert!(view(apps(), "", 3).contains("3 decisions are waiting for you"));
    }
}
