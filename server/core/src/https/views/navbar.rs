//! Kubidm: the band of the signed in pages, with the navigation and the section menu.

use super::band::Band;
use crate::{
    actors::decisions::OpenDecisions,
    https::{extractors::DomainInfoRead, middleware::KOpId, ServerState},
};
use kubidmd_lib::{idm::authentication::ClientAuthInfo, server::admin_pages::AdminPages};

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
    /// One OAuth2 client, by its display name.
    Client(String),
    Providers,
    /// One outside identity provider, by name.
    Provider(String),
    SignInPolicies,
    /// What a sign-in to some apps needs, by the name of the policy.
    SignInPolicy(String),
    Delegations,
    /// One delegation, by the group that has the rights.
    Delegation(String),
    AccessRules,
    /// Who may do what, and when, by the name of the rule.
    AccessRule(String),
    ScimTargets,
    /// One system that gets people and groups from here, by name.
    ScimTarget(String),
    /// The state of the server that answers.
    Server,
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
            Page::People
            | Page::Person(_)
            | Page::Groups
            | Page::Group(_)
            | Page::OAuth2
            | Page::Client(_)
            | Page::Providers
            | Page::Provider(_)
            | Page::SignInPolicies
            | Page::SignInPolicy(_)
            | Page::Delegations
            | Page::Delegation(_)
            | Page::AccessRules
            | Page::AccessRule(_)
            | Page::ScimTargets
            | Page::ScimTarget(_)
            | Page::Server => Section::Admin,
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
            Page::Providers => "Identity providers",
            Page::SignInPolicies => "Sign-in policies",
            Page::Delegations => "Delegations",
            Page::AccessRules => "Access rules",
            Page::ScimTargets => "SCIM targets",
            Page::Server => "This server",
            Page::Person(name)
            | Page::Group(name)
            | Page::Client(name)
            | Page::Provider(name)
            | Page::SignInPolicy(name)
            | Page::Delegation(name)
            | Page::AccessRule(name)
            | Page::ScimTarget(name) => name,
        }
    }

    /// The value of `aria-current` for the entry of `list` in the section menu: `page` on that
    /// page, `true` on the page of one of its records.
    fn current_in(&self, list: &Page) -> Option<&'static str> {
        match (self, list) {
            (Page::Person(_), Page::People)
            | (Page::Group(_), Page::Groups)
            | (Page::Client(_), Page::OAuth2)
            | (Page::Provider(_), Page::Providers)
            | (Page::SignInPolicy(_), Page::SignInPolicies)
            | (Page::Delegation(_), Page::Delegations)
            | (Page::AccessRule(_), Page::AccessRules)
            | (Page::ScimTarget(_), Page::ScimTargets)
            | (Page::Request, Page::Decisions)
            | (Page::Review, Page::Reviews) => Some("true"),
            _ => (self == list).then_some("page"),
        }
    }

    /// What the band says until the page has a sentence of its own.
    fn band(&self, band: Band) -> Band {
        match self {
            Page::Person(name) => band.person(name),
            Page::Group(name) | Page::Delegation(name) => band.group(name),
            Page::Client(name) | Page::ScimTarget(name) => band.app(name, None),
            Page::Credentials => band.text("Your ").strong("credentials"),
            Page::Profile => band.text("Your ").strong("profile"),
            Page::Access => band.text("Your ").strong("access"),
            Page::EnrolDevice => band.text("Add ").strong("another device"),
            Page::Radius => band.text("Your ").strong("Wi-Fi password"),
            Page::Provider(name) | Page::SignInPolicy(name) | Page::AccessRule(name) => {
                band.strong(name.clone())
            }
            Page::Apps
            | Page::Decisions
            | Page::Request
            | Page::Reviews
            | Page::Review
            | Page::People
            | Page::Groups
            | Page::OAuth2
            | Page::Providers
            | Page::SignInPolicies
            | Page::Delegations
            | Page::AccessRules
            | Page::ScimTargets
            | Page::Server => band.strong(self.title().to_string()),
        }
    }
}

/// The lists of the administration, and the page of the server, in the order of the section menu.
const ADMIN_PAGES: [(Page, &str); 9] = [
    (Page::People, "/ui/admin/persons"),
    (Page::Groups, "/ui/admin/groups"),
    (Page::OAuth2, "/ui/admin/oauth2"),
    (Page::Providers, "/ui/admin/providers"),
    (Page::SignInPolicies, "/ui/admin/sign_in_policies"),
    (Page::Delegations, "/ui/admin/delegations"),
    (Page::AccessRules, "/ui/admin/access_rules"),
    (Page::ScimTargets, "/ui/admin/scim_targets"),
    (Page::Server, "/ui/admin/server"),
];

pub(crate) struct NavbarCtx {
    pub(crate) band: Band,
    pub(crate) page: Page,
    /// Who is signed in, without the domain.
    pub(crate) username: String,
    /// The pages of the administration that are of use to them.
    pub(crate) admin: AdminPages,
    /// How many decisions wait for this person.
    pub(crate) decisions: usize,
    /// How many of them are access reviews.
    pub(crate) reviews: usize,
    /// The session can change something, perhaps after confirming that it is them. If not, it stays
    /// one that can only read, and a page must not offer to unlock it.
    pub(crate) can_unlock: bool,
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
        let (spn, can_unlock) = client_auth_info
            .pre_validated_session_metadata()
            .map(|session| (session.spn.clone(), session.privileges_possible()))
            .unwrap_or_default();
        let admin = open.map(|open| open.admin).unwrap_or_default();
        let decisions = open.map_or(0, OpenDecisions::count);
        NavbarCtx {
            reviews: open.map_or(0, |open| open.reviews.len()),
            can_unlock,
            ..Self::from_parts(domain_info, admin, &spn, page, decisions)
        }
    }

    pub(super) fn from_parts(
        domain_info: &DomainInfoRead,
        admin: AdminPages,
        spn: &str,
        page: Page,
        decisions: usize,
    ) -> NavbarCtx {
        NavbarCtx {
            band: page.band(Band::new(domain_info)),
            page,
            username: spn.split('@').next().unwrap_or_default().to_string(),
            admin,
            decisions,
            reviews: 0,
            can_unlock: true,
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
            Page::Apps | Page::Decisions | Page::Profile => "page",
            _ if self
                .admin_start()
                .is_some_and(|(page, _)| page == self.page) =>
            {
                "page"
            }
            _ => "true",
        })
    }

    /// The page that "Admin" leads to, with its address: the first one that is of use. `None` if
    /// there is none, and then there is no such entry.
    pub(crate) fn admin_start(&self) -> Option<(Page, &'static str)> {
        ADMIN_PAGES
            .into_iter()
            .find(|(page, _)| self.is_admin_of(page))
    }

    fn is_admin_of(&self, page: &Page) -> bool {
        match page {
            Page::People => self.admin.people,
            Page::Groups => self.admin.groups,
            Page::OAuth2 => self.admin.oauth2,
            Page::Providers => self.admin.providers,
            Page::SignInPolicies => self.admin.sign_in_policies,
            Page::Delegations => self.admin.delegations,
            Page::AccessRules => self.admin.access_rules,
            Page::ScimTargets => self.admin.scim_targets,
            Page::Server => self.admin.server,
            _ => false,
        }
    }

    /// Is this list of the administration in the section menu? The one that is open always is, also
    /// for someone who only knows its address.
    pub(crate) fn has_admin_page(&self, page: &Page) -> bool {
        self.is_admin_of(page) || self.current_page(page).is_some()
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

    const NONE: AdminPages = AdminPages {
        people: false,
        groups: false,
        oauth2: false,
        providers: false,
        delegations: false,
        scim_targets: false,
        access_rules: false,
        sign_in_policies: false,
        server: false,
    };
    const ALL: AdminPages = AdminPages {
        people: true,
        groups: true,
        oauth2: true,
        providers: true,
        delegations: true,
        scim_targets: true,
        access_rules: true,
        sign_in_policies: true,
        server: true,
    };

    fn page(page: Page, admin: AdminPages, decisions: usize) -> String {
        Example {
            navbar_ctx: NavbarCtx::from_parts(
                &kubidmd_lib::server::DomainInfo::new_test().read(),
                admin,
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
        let user = page(Page::Apps, NONE, 0);
        for entry in [">Apps<", ">My account<", ">Sign out<"] {
            assert!(user.contains(entry), "{entry}");
        }
        for hidden in ["Decisions", ">Admin<", "/ui/admin", "k-count"] {
            assert!(!user.contains(hidden), "{hidden}");
        }
        assert!(page(Page::Apps, ALL, 0).contains(">Admin<"));

        let approver = page(Page::Apps, NONE, 3);
        assert!(approver.contains(r#"<span class="k-count">3</span>"#));
        assert!(!approver.contains(">Admin<"));

        // Still there on its own pages, but without a number.
        for own in [Page::Decisions, Page::Request, Page::Reviews, Page::Review] {
            let done = page(own, NONE, 0);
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
            (
                Page::Client("Wiki".to_string()),
                ("true", "/ui/admin/persons"),
                Some(("true", "/ui/admin/oauth2")),
            ),
            (
                Page::Providers,
                ("true", "/ui/admin/persons"),
                Some(("page", "/ui/admin/providers")),
            ),
            (
                Page::Provider("partner".to_string()),
                ("true", "/ui/admin/persons"),
                Some(("true", "/ui/admin/providers")),
            ),
            (
                Page::SignInPolicies,
                ("true", "/ui/admin/persons"),
                Some(("page", "/ui/admin/sign_in_policies")),
            ),
            (
                Page::SignInPolicy("office".to_string()),
                ("true", "/ui/admin/persons"),
                Some(("true", "/ui/admin/sign_in_policies")),
            ),
            (
                Page::AccessRules,
                ("true", "/ui/admin/persons"),
                Some(("page", "/ui/admin/access_rules")),
            ),
            (
                Page::AccessRule("helpdesk".to_string()),
                ("true", "/ui/admin/persons"),
                Some(("true", "/ui/admin/access_rules")),
            ),
            (
                Page::Delegations,
                ("true", "/ui/admin/persons"),
                Some(("page", "/ui/admin/delegations")),
            ),
            (
                Page::Delegation("helpdesk".to_string()),
                ("true", "/ui/admin/persons"),
                Some(("true", "/ui/admin/delegations")),
            ),
            (
                Page::ScimTargets,
                ("true", "/ui/admin/persons"),
                Some(("page", "/ui/admin/scim_targets")),
            ),
            (
                Page::ScimTarget("wiki".to_string()),
                ("true", "/ui/admin/persons"),
                Some(("true", "/ui/admin/scim_targets")),
            ),
            (
                Page::Server,
                ("true", "/ui/admin/persons"),
                Some(("page", "/ui/admin/server")),
            ),
        ] {
            let html = page(at.clone(), ALL, 1);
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
    fn administration_has_only_what_is_of_use() {
        let groups = AdminPages {
            groups: true,
            ..NONE
        };
        let oauth2 = AdminPages {
            oauth2: true,
            ..NONE
        };
        let providers = AdminPages {
            providers: true,
            ..NONE
        };
        let delegations = AdminPages {
            delegations: true,
            ..NONE
        };
        let scim_targets = AdminPages {
            scim_targets: true,
            ..NONE
        };
        let access_rules = AdminPages {
            access_rules: true,
            ..NONE
        };
        let sign_in_policies = AdminPages {
            sign_in_policies: true,
            ..NONE
        };
        let server = AdminPages {
            server: true,
            ..NONE
        };
        // "Admin" leads to the first page, not to one that is empty.
        for (admin, start) in [
            (ALL, "/ui/admin/persons"),
            (groups, "/ui/admin/groups"),
            (oauth2, "/ui/admin/oauth2"),
            (providers, "/ui/admin/providers"),
            (delegations, "/ui/admin/delegations"),
            (scim_targets, "/ui/admin/scim_targets"),
            (access_rules, "/ui/admin/access_rules"),
            (sign_in_policies, "/ui/admin/sign_in_policies"),
            (server, "/ui/admin/server"),
        ] {
            let html = page(Page::Apps, admin, 0);
            assert!(html.contains(&format!("<a href=\"{start}\">Admin</a>")));
        }

        let lists = |html: &str| -> Vec<&str> {
            [
                ">People<",
                ">Groups<",
                ">OAuth2<",
                ">Identity providers<",
                ">Sign-in policies<",
                ">Delegations<",
                ">Access rules<",
                ">SCIM targets<",
                ">This server<",
            ]
            .into_iter()
            .filter(|list| html.contains(list))
            .collect()
        };
        let html = page(Page::Groups, groups, 0);
        assert_eq!(lists(&html), [">Groups<"]);
        let here = [("page".to_string(), "/ui/admin/groups".to_string())];
        assert_eq!(current(&html, "aria-label=\"Main\""), here);
        assert_eq!(current(&html, "aria-label=\"Section\""), here);

        // Someone who only knows the address sees where they are, and nothing else.
        for (at, list) in [
            (Page::People, ">People<"),
            (Page::Person("ines".to_string()), ">People<"),
            (Page::OAuth2, ">OAuth2<"),
            (
                Page::Provider("partner".to_string()),
                ">Identity providers<",
            ),
            (Page::Delegations, ">Delegations<"),
            (Page::ScimTarget("wiki".to_string()), ">SCIM targets<"),
            (Page::AccessRules, ">Access rules<"),
            (
                Page::SignInPolicy("office".to_string()),
                ">Sign-in policies<",
            ),
        ] {
            let html = page(at.clone(), NONE, 0);
            assert_eq!(lists(&html), [list], "{at:?}");
            assert!(!html.contains(">Admin<"));
        }
    }

    #[test]
    fn the_menu_counts_requests_and_reviews() {
        let html = Example {
            navbar_ctx: NavbarCtx {
                reviews: 1,
                ..NavbarCtx::from_parts(
                    &kubidmd_lib::server::DomainInfo::new_test().read(),
                    NONE,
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
        let html = page(Page::Profile, ALL, 2);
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
            Page::ScimTarget(EVIL.to_string()),
            Page::AccessRule(EVIL.to_string()),
            Page::SignInPolicy(EVIL.to_string()),
            Page::Provider(EVIL.to_string()),
        ] {
            let html = page(at, ALL, 0);
            assert!(!html.contains(EVIL));
            assert!(html.contains("&#60;script&#62;"));
        }
    }
}
