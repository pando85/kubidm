//! Kubidm: the band of the signed in pages, with the navigation and the section menu.

use super::band::Band;
use crate::{
    actors::decisions::OpenDecisions,
    https::{extractors::DomainInfoRead, middleware::KOpId, ServerState},
};
use kubidm_proto::internal::UiHint;
use kubidmd_lib::idm::authentication::ClientAuthInfo;
use std::collections::BTreeSet;

/// The signed in pages. Each has its place in the navigation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Page {
    Apps,
    Decisions,
    /// One access request.
    Request,
    Reviews,
    /// One access review.
    Review,
    Credentials,
    Profile,
    Access,
    EnrolDevice,
    Radius,
    People,
    /// One person, by name.
    Person(String),
    Groups,
    /// One group, by name.
    Group(String),
    OAuth2,
}

/// The entries of the navigation.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Section {
    Apps,
    Decisions,
    Account,
    Admin,
}

impl Section {
    /// Does it have a section menu? See `templates/kit/section_menu.html`.
    pub(crate) fn has_menu(&self) -> bool {
        matches!(self, Section::Decisions | Section::Account | Section::Admin)
    }
}

impl Page {
    pub(crate) fn section(&self) -> Section {
        match self {
            Page::Apps => Section::Apps,
            Page::Decisions | Page::Request | Page::Reviews | Page::Review => Section::Decisions,
            Page::Credentials | Page::Profile | Page::Access | Page::EnrolDevice | Page::Radius => {
                Section::Account
            }
            Page::People | Page::Person(_) | Page::Groups | Page::Group(_) | Page::OAuth2 => {
                Section::Admin
            }
        }
    }

    /// The title of the browser tab.
    pub(crate) fn title(&self) -> &str {
        match self {
            Page::Apps => "Apps",
            Page::Decisions => "Decisions",
            Page::Request => "Access request",
            Page::Reviews => "Access reviews",
            Page::Review => "Access review",
            Page::Credentials => "Credentials",
            Page::Profile => "Profile",
            Page::Access => "My access",
            Page::EnrolDevice => "Add a device",
            Page::Radius => "Wi-Fi",
            Page::People => "People",
            Page::Groups => "Groups",
            Page::OAuth2 => "OAuth2",
            Page::Person(name) | Page::Group(name) => name,
        }
    }

    /// The value of `aria-current` for the entry of `list` in the section menu: `page` on that
    /// page, `true` on the page of one of its records.
    fn current_in(&self, list: &Page) -> Option<&'static str> {
        match (self, list) {
            (Page::Person(_), Page::People)
            | (Page::Group(_), Page::Groups)
            | (Page::Request, Page::Decisions)
            | (Page::Review, Page::Reviews) => Some("true"),
            _ => (self == list).then_some("page"),
        }
    }

    /// What the band says until the page has a sentence of its own.
    fn band(&self, band: Band) -> Band {
        match self {
            Page::Person(name) => band.person(name),
            Page::Group(name) => band.group(name),
            Page::Credentials => band.text("Your ").strong("credentials"),
            Page::Profile => band.text("Your ").strong("profile"),
            Page::Access => band.text("Your ").strong("access"),
            Page::EnrolDevice => band.text("Add ").strong("another device"),
            Page::Radius => band.text("Your ").strong("Wi-Fi password"),
            Page::Apps
            | Page::Decisions
            | Page::Request
            | Page::Reviews
            | Page::Review
            | Page::People
            | Page::Groups
            | Page::OAuth2 => band.strong(self.title().to_string()),
        }
    }
}

pub(crate) struct NavbarCtx {
    pub(crate) band: Band,
    pub(crate) page: Page,
    /// Who is signed in, without the domain.
    pub(crate) username: String,
    pub(crate) is_admin: bool,
    /// How many decisions wait for this person.
    pub(crate) decisions: usize,
    /// How many of them are access reviews.
    pub(crate) reviews: usize,
}

impl NavbarCtx {
    /// Asks how many decisions wait. If that fails, the page is shown without the number.
    pub(crate) async fn new(
        state: &ServerState,
        kopid: &KOpId,
        client_auth_info: &ClientAuthInfo,
        domain_info: DomainInfoRead,
        page: Page,
    ) -> NavbarCtx {
        let open = state
            .qe_r_ref
            .handle_open_decisions(client_auth_info.clone(), kopid.eventid)
            .await
            .inspect_err(|err| warn!(?err, "Unable to count the open decisions"))
            .ok();
        Self::with_decisions(client_auth_info, &domain_info, page, open.as_ref())
    }

    pub(crate) fn with_decisions(
        client_auth_info: &ClientAuthInfo,
        domain_info: &DomainInfoRead,
        page: Page,
        open: Option<&OpenDecisions>,
    ) -> NavbarCtx {
        // Every page with a navigation has a valid session. Without one, show the least.
        let (ui_hints, spn) = match client_auth_info.pre_validated_session_metadata() {
            Ok(session) => (session.ui_hints.clone(), session.spn.clone()),
            Err(_) => Default::default(),
        };
        let decisions = open.map_or(0, OpenDecisions::count);
        NavbarCtx {
            reviews: open.map_or(0, |open| open.reviews.len()),
            ..Self::from_parts(domain_info, &ui_hints, &spn, page, decisions)
        }
    }

    pub(super) fn from_parts(
        domain_info: &DomainInfoRead,
        ui_hints: &BTreeSet<UiHint>,
        spn: &str,
        page: Page,
        decisions: usize,
    ) -> NavbarCtx {
        NavbarCtx {
            band: page.band(Band::new(domain_info)),
            page,
            username: spn.split('@').next().unwrap_or_default().to_string(),
            is_admin: ui_hints.contains(&UiHint::ExperimentalFeatures),
            decisions,
            reviews: 0,
        }
    }

    /// The sentence of the page.
    pub(crate) fn say(mut self, sentence: impl FnOnce(Band) -> Band) -> Self {
        self.band.statement.clear();
        self.band = sentence(self.band);
        self
    }

    /// `aria-current` for an entry of the navigation: `page` if the entry leads to this page,
    /// `true` if this page is one of its section.
    pub(crate) fn current(&self, section: &Section) -> Option<&'static str> {
        (self.page.section() == *section).then_some(match self.page {
            Page::Apps | Page::Decisions | Page::Profile | Page::People => "page",
            _ => "true",
        })
    }

    /// For the link on the apps page.
    pub(crate) fn waiting_words(&self) -> String {
        match self.decisions {
            1 => "1 decision is waiting for you".to_string(),
            count => format!("{count} decisions are waiting for you"),
        }
    }

    pub(crate) fn current_page(&self, page: &Page) -> Option<&'static str> {
        self.page.current_in(page)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::https::views::Urls;
    use askama::Template;

    const EVIL: &str = "<script>alert(1)</script>";

    #[derive(Template)]
    #[template(
        ext = "html",
        source = "(% extends \"base_htmx_with_nav.html\" %)(% block main %)<main id=\"main\"></main>(% endblock %)"
    )]
    struct Example {
        navbar_ctx: NavbarCtx,
        title: &'static str,
    }

    fn page(page: Page, admin: bool, decisions: usize) -> String {
        let hints = if admin {
            BTreeSet::from([UiHint::ExperimentalFeatures])
        } else {
            BTreeSet::new()
        };
        Example {
            navbar_ctx: NavbarCtx::from_parts(
                &kubidmd_lib::server::DomainInfo::new_test().read(),
                &hints,
                "ines.varga@idm.example.com",
                page,
                decisions,
            ),
            title: "Example",
        }
        .render()
        .expect("Failed to render")
    }

    /// The links with `aria-current` between two marks, as (value, address).
    fn current(html: &str, from: &str) -> Vec<(String, String)> {
        let (_, html) = html.split_once(from).expect("Missing navigation");
        let (html, _) = html.split_once("</nav>").expect("Broken navigation");
        html.split("<a ")
            .filter_map(|link| {
                let value = |name: &str| {
                    let (_, rest) = link.split_once(&format!("{name}=\""))?;
                    Some(rest.split_once('"')?.0.to_string())
                };
                Some((value("aria-current")?, value("href")?))
            })
            .collect()
    }

    #[test]
    fn entries_by_role() {
        let user = page(Page::Apps, false, 0);
        for entry in [">Apps<", ">My account<", ">Sign out<"] {
            assert!(user.contains(entry), "{entry}");
        }
        for hidden in ["Decisions", ">Admin<", "/ui/admin", "k-count"] {
            assert!(!user.contains(hidden), "{hidden}");
        }
        assert!(page(Page::Apps, true, 0).contains(">Admin<"));

        let approver = page(Page::Apps, false, 3);
        assert!(approver.contains(r#"<span class="k-count">3</span>"#));
        assert!(!approver.contains(">Admin<"));

        // Still there on its own pages, but without a number.
        for own in [Page::Decisions, Page::Request, Page::Reviews, Page::Review] {
            let done = page(own, false, 0);
            assert!(done.contains(r#"href="/ui/decisions""#));
            assert!(!done.contains("k-count"));
        }
    }

    #[test]
    fn current_page_is_marked_once() {
        let mark = |value: &str, href: &str| vec![(value.to_string(), href.to_string())];
        for (at, main, section) in [
            (Page::Apps, ("page", "/ui/apps"), None),
            (
                Page::Decisions,
                ("page", "/ui/decisions"),
                Some(("page", "/ui/decisions")),
            ),
            (
                Page::Request,
                ("true", "/ui/decisions"),
                Some(("true", "/ui/decisions")),
            ),
            (
                Page::Reviews,
                ("true", "/ui/decisions"),
                Some(("page", "/ui/decisions/reviews")),
            ),
            (
                Page::Review,
                ("true", "/ui/decisions"),
                Some(("true", "/ui/decisions/reviews")),
            ),
            (
                Page::Credentials,
                ("true", "/ui/profile"),
                Some(("page", "/ui/update_credentials")),
            ),
            (
                Page::Profile,
                ("page", "/ui/profile"),
                Some(("page", "/ui/profile")),
            ),
            (
                Page::Access,
                ("true", "/ui/profile"),
                Some(("page", "/ui/access")),
            ),
            (
                Page::EnrolDevice,
                ("true", "/ui/profile"),
                Some(("page", "/ui/enrol")),
            ),
            (
                Page::Radius,
                ("true", "/ui/profile"),
                Some(("page", "/ui/radius")),
            ),
            (
                Page::People,
                ("page", "/ui/admin/persons"),
                Some(("page", "/ui/admin/persons")),
            ),
            (
                Page::Person("ines".to_string()),
                ("true", "/ui/admin/persons"),
                Some(("true", "/ui/admin/persons")),
            ),
            (
                Page::Group("vpn".to_string()),
                ("true", "/ui/admin/persons"),
                Some(("true", "/ui/admin/groups")),
            ),
            (
                Page::OAuth2,
                ("true", "/ui/admin/persons"),
                Some(("page", "/ui/admin/oauth2")),
            ),
        ] {
            let html = page(at.clone(), true, 1);
            assert_eq!(current(&html, "aria-label=\"Main\""), mark(main.0, main.1));
            match section {
                Some(section) => assert_eq!(
                    current(&html, "aria-label=\"Section\""),
                    mark(section.0, section.1),
                    "{at:?}"
                ),
                None => assert!(!html.contains("aria-label=\"Section\""), "{at:?}"),
            }
        }
    }

    #[test]
    fn the_menu_counts_requests_and_reviews() {
        let html = Example {
            navbar_ctx: NavbarCtx {
                reviews: 1,
                ..NavbarCtx::from_parts(
                    &kubidmd_lib::server::DomainInfo::new_test().read(),
                    &BTreeSet::new(),
                    "ines.varga@idm.example.com",
                    Page::Decisions,
                    3,
                )
            },
            title: "Example",
        }
        .render()
        .expect("Failed to render");
        for text in [
            r#"Decisions <span class="k-count">3</span>"#,
            r#"Requests <span class="k-count">2</span>"#,
            r#"Reviews <span class="k-count">1</span>"#,
        ] {
            assert!(html.contains(text), "{text}");
        }
    }

    #[test]
    fn one_frame_that_works_without_scripts() {
        let html = page(Page::Profile, true, 2);
        for once in [
            "<h1",
            "<header",
            "<main",
            "<footer",
            "aria-label=\"Main\"",
            "class=\"k-skip\" href=\"#main\"",
            "id=\"main\"",
            "id=\"toast-container\"",
            "id=\"signoutModal\"",
            "Signed in as ines.varga.",
        ] {
            assert_eq!(html.matches(once).count(), 1, "{once}");
        }
        // Without scripts, both links to sign out do it at once.
        assert_eq!(
            html.matches(r#"href="/ui/logout" data-bs-toggle"#).count(),
            2
        );
    }

    #[test]
    fn names_are_escaped() {
        for at in [
            Page::Person(EVIL.to_string()),
            Page::Group(EVIL.to_string()),
        ] {
            let html = page(at, true, 0);
            assert!(!html.contains(EVIL));
            assert!(html.contains("&#60;script&#62;"));
        }
    }
}
