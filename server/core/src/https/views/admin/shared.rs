//! Kubidm: what the pages for people, groups and OAuth2 clients have in common: who reads them, lists with
//! search and pages, and the words for a refusal.

use crate::https::{
    extractors::{DomainInfo, DomainInfoRead, VerifiedClientInformation},
    middleware::KOpId,
    views::{
        errors::HtmxError,
        failure::Explained,
        navbar::{NavbarCtx, Page},
        Urls,
    },
    ServerState,
};
use askama::Template;
use askama_web::WebTemplate;
use axum::{
    extract::FromRequestParts,
    http::{request::Parts, StatusCode},
    response::{IntoResponse, Response},
    Extension,
};
use axum_htmx::{HxRedirect, HxReswap, HxRetarget, SwapOption, HX_REQUEST};
use kubidm_proto::internal::{OperationError, PluginError};
use kubidmd_lib::{
    idm::authentication::ClientAuthInfo,
    prelude::Uuid,
    server::directory::{
        DirectoryKind, DirectoryPage, DirectoryPosition, DirectoryRef, DirectoryRow,
    },
};
use serde::Deserialize;
use url::{form_urlencoded, Url};

/// Rows on one page of a list.
pub(super) const PAGE_SIZE: usize = 50;

/// How long the path and the query of an address can be to come back to it after unlocking, in bytes.
const RETURN_MAX: usize = 512;

/// Where the results of a search go.
pub(super) const RESULTS: &str = "directory-results";

/// A request of a signed in person.
pub(crate) struct Visit {
    pub(super) state: ServerState,
    pub(super) kopid: KOpId,
    pub(super) auth: ClientAuthInfo,
    pub(super) domain_info: DomainInfoRead,
    /// The session may change something now. If not, the person confirms that it is them first.
    pub(super) privileged: bool,
    /// They can confirm it. Another system signed them in if not, and the session can only read.
    can_unlock: bool,
    /// The answer is for a script and not for a browser that opens a page.
    pub(super) is_htmx: bool,
}

impl FromRequestParts<ServerState> for Visit {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &ServerState,
    ) -> Result<Self, Self::Rejection> {
        let Extension(kopid) = Extension::<KOpId>::from_request_parts(parts, state)
            .await
            .map_err(IntoResponse::into_response)?;
        let DomainInfo(domain_info) = DomainInfo::from_request_parts(parts, state)
            .await
            .map_err(IntoResponse::into_response)?;
        let VerifiedClientInformation(auth) =
            VerifiedClientInformation::from_request_parts(parts, state)
                .await
                .map_err(IntoResponse::into_response)?;
        let (privileged, can_unlock) = auth
            .pre_validated_session_metadata()
            .map(|session| (session.privileges_active(), session.privileges_possible()))
            .map_err(|err| HtmxError::new(&kopid, err, domain_info.clone()).into_response())?;
        Ok(Visit {
            state: state.clone(),
            kopid,
            auth,
            domain_info,
            privileged,
            can_unlock,
            is_htmx: parts.headers.contains_key(HX_REQUEST),
        })
    }
}

impl Visit {
    pub(super) fn error(&self, err: OperationError) -> Response {
        HtmxError::new(&self.kopid, err, self.domain_info.clone()).into_response()
    }

    pub(super) async fn navbar(&self, page: Page) -> NavbarCtx {
        NavbarCtx::new(
            &self.state,
            &self.kopid,
            &self.auth,
            self.domain_info.clone(),
            page,
        )
        .await
    }

    pub(super) async fn may_create_rule(&self) -> Result<bool, Response> {
        self.state
            .qe_r_ref
            .handle_directory_may_create_rule(self.auth.clone(), self.kopid.eventid)
            .await
            .map_err(|err| self.error(err))
    }

    pub(super) async fn may_create(&self, kind: DirectoryKind) -> Result<bool, Response> {
        self.state
            .qe_r_ref
            .handle_directory_may_create(self.auth.clone(), self.kopid.eventid, kind)
            .await
            .map_err(|err| self.error(err))
    }

    /// A page that is not there may be there after unlocking. `None` is for SCIM targets.
    pub(super) async fn may_see_more_unlocked(
        &self,
        kind: Option<DirectoryKind>,
    ) -> Result<bool, Response> {
        self.state
            .qe_r_ref
            .handle_directory_may_see_more_unlocked(self.auth.clone(), self.kopid.eventid, kind)
            .await
            .map_err(|err| self.error(err))
    }

    /// The entry with this name or UUID, for a change.
    pub(super) async fn uuid_of(&self, name: &str) -> Result<Uuid, OperationError> {
        self.state
            .qe_r_ref
            .handle_directory_uuid(self.auth.clone(), self.kopid.eventid, name)
            .await
    }

    /// A person, group or OAuth2 client that is not there, or that the reader has no right to see. It is the
    /// same answer for both, so that it does not tell which.
    pub(super) async fn missing(&self, kind: DirectoryKind) -> Response {
        if self.is_htmx {
            return self.error(OperationError::NoMatchingEntries);
        }
        let may_see_more_unlocked = match self.may_see_more_unlocked(Some(kind)).await {
            Ok(may) => may,
            Err(response) => return response,
        };
        let list = match kind {
            DirectoryKind::People => Page::People,
            DirectoryKind::Groups => Page::Groups,
            DirectoryKind::Clients => Page::OAuth2,
        };
        let navbar_ctx = self.navbar(list).await.say(|band| {
            band.text(match kind {
                DirectoryKind::People => "There is no person here that ",
                DirectoryKind::Groups => "There is no group here that ",
                DirectoryKind::Clients => "There is no OAuth2 client here that ",
            })
            .strong("you can see")
        });
        let view = MissingView {
            navbar_ctx,
            kind,
            may_see_more_unlocked,
        };
        (StatusCode::NOT_FOUND, Extension(Explained), view).into_response()
    }

    /// The page was open for longer than the session was unlocked, or was never unlocked.
    pub(super) fn refuse_locked(&self, place: &str) -> Response {
        let refusal = Refusal::new(StatusCode::FORBIDDEN, "First confirm that it's you.")
            .next("Open this page again and unlock it.");
        self.refuse(place, refusal)
    }

    /// The same for a form with a lot in it, which opening the page again would lose.
    pub(super) fn refuse_locked_form(&self, place: &str) -> Response {
        let mut refusal = Refusal::new(StatusCode::FORBIDDEN, "First confirm that it's you.")
            .next("Unlock in a new tab, then come back to this one. What you entered stays here.");
        refusal.unlock = true;
        self.refuse(place, refusal)
    }

    /// Why a change was refused, for the place with this id on the page.
    pub(super) fn refuse(&self, place: &str, refusal: Refusal) -> Response {
        let refusal = refusal.for_session(self.can_unlock);
        (
            refusal.status,
            HxRetarget(format!("#{place}")),
            HxReswap(SwapOption::InnerHtml),
            RefusalView {
                refusal,
                operation_id: self.kopid.eventid,
            },
        )
            .into_response()
    }
}

/// The browser opens this page next.
pub(super) fn go_to(path: String) -> Response {
    (HxRedirect(path), ()).into_response()
}

pub(super) fn path_of(kind: DirectoryKind, uuid: &Uuid) -> String {
    match kind {
        DirectoryKind::People => format!("/ui/admin/person/{uuid}/view"),
        DirectoryKind::Groups => format!("/ui/admin/group/{uuid}/view"),
        DirectoryKind::Clients => format!("/ui/admin/oauth2/{uuid}/view"),
    }
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/missing.html")]
struct MissingView {
    navbar_ctx: NavbarCtx,
    kind: DirectoryKind,
    may_see_more_unlocked: bool,
}

/// What was done on the page before this one, in the query of the address.
#[derive(Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Done {
    Added,
    Saved,
    Deleted,
    /// Someone changed the address.
    #[serde(other)]
    Unknown,
}

/// A field of a form that takes one line of text, for `admin/text_field.html`.
pub(super) struct TextField<'a> {
    pub(super) id: &'static str,
    pub(super) label: &'static str,
    pub(super) help: &'static str,
    pub(super) value: &'a str,
    pub(super) required: bool,
    /// Not words, so nothing should correct or capitalize it.
    pub(super) literal: bool,
    pub(super) error: Option<&'a str>,
    pub(super) focus: bool,
}

/// A change that was not made.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Refusal {
    status: StatusCode,
    pub(super) what: String,
    /// What to do instead.
    pub(super) next: Option<String>,
    /// Commands that do it.
    pub(super) commands: Vec<String>,
    /// Offer to unlock in a new tab, so that what was entered here stays.
    pub(super) unlock: bool,
    /// The page is out of date. This one has what is so now.
    pub(super) reopen: Option<String>,
    /// The reason is ours. The person needs the id to ask about it.
    pub(super) show_id: bool,
}

impl Refusal {
    pub(super) fn new(status: StatusCode, what: impl Into<String>) -> Self {
        Refusal {
            status,
            what: what.into(),
            next: None,
            commands: Vec::new(),
            unlock: false,
            reopen: None,
            show_id: false,
        }
    }

    pub(super) fn next(mut self, next: impl Into<String>) -> Self {
        self.next = Some(next.into());
        self
    }

    pub(super) fn reopen(mut self, path: String) -> Self {
        self.reopen = Some(path);
        self
    }

    /// A session that can only read has no right to change anything, whatever the account may do.
    /// Advice to unlock it would end on an error.
    fn for_session(self, can_unlock: bool) -> Self {
        if can_unlock || self.status != StatusCode::FORBIDDEN {
            return self;
        }
        Refusal::new(
            StatusCode::FORBIDDEN,
            "You can't make changes in this session.",
        )
        .next("If you need one, ask your administrator.")
    }

    /// The right may only be missing because the last confirmation is too old.
    pub(super) fn unlock_or_ask(self) -> Self {
        self.next(
            "If you confirmed that it was you a while ago, open this page again and unlock it. Otherwise ask an administrator.",
        )
    }

    pub(super) fn command(mut self, command: impl Into<String>) -> Self {
        self.commands.push(command.into());
        self
    }

    /// For the errors that can come from every change. Nothing was changed in any of them.
    pub(super) fn from_error(err: &OperationError) -> Self {
        match err {
            OperationError::AccessDenied
            | OperationError::NotAuthorised
            | OperationError::SystemProtectedObject => Refusal::new(
                StatusCode::FORBIDDEN,
                "Your account doesn't have the right to do this.",
            )
            .unlock_or_ask(),
            OperationError::NoMatchingEntries => {
                Refusal::new(StatusCode::NOT_FOUND, "This is not there any more.")
                    .next("Open the list again.")
            }
            OperationError::NotAuthenticated
            | OperationError::SessionExpired
            | OperationError::InvalidSessionState => {
                Refusal::new(StatusCode::UNAUTHORIZED, "Your session has ended.")
                    .next("Open this page again to sign in.")
            }
            OperationError::InvalidAttribute(message) if rule_words(message).is_some() => {
                let (what, next) = rule_words(message).unwrap_or_default();
                Refusal::new(StatusCode::BAD_REQUEST, what).next(next)
            }
            OperationError::DG0009DelegationEntryManaged
            | OperationError::DG0010DelegationDynamicGroup => Refusal::new(
                StatusCode::BAD_REQUEST,
                "This would break a delegation of rights.",
            )
            .next(err.message().unwrap_or_default()),
            OperationError::MT0001NodeInMaintenance
            | OperationError::DatabaseLockAcquisitionTimeout => Refusal::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "This server can't make changes right now.",
            )
            .next("Try again in a few minutes."),
            _ => {
                let mut refusal = Refusal::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Something went wrong on our side. Nothing was changed.",
                );
                refusal.show_id = true;
                refusal
            }
        }
    }
}

/// What was refused about a dynamic group, and what to do instead. `None` if it is something else.
/// The library has one error for all of these, with a message for the log and the command line. If
/// a message changes there, a test in `web_directory_rules.rs` of the testkit fails.
fn rule_words(message: &str) -> Option<(String, String)> {
    let after = |mark: &str| message.split_once(mark).map(|(_, rest)| rest);
    let words = |what: &str, next: &str| Some((what.to_string(), next.to_string()));
    if message.contains("a dynamic group rule can only refer to attributes you can read") {
        let what = after(": you can't read ").unwrap_or("something in it");
        let what = what.strip_prefix("the attribute(s) ").unwrap_or(what);
        Some((
            "This rule asks for something that your account can't read.".to_string(),
            format!("You can't read {what}. The members of the group would tell you, so a rule can only ask for what you can read of everyone it could match."),
        ))
    } else if let Some(attribute) = after("rule can't refer to the attribute ") {
        Some((
            format!("A rule can't ask for {attribute}."),
            "It can ask for names, email addresses, groups and other public details, but not for passwords, sessions or secrets.".to_string(),
        ))
    } else if message.contains("a dynamic group rule can't test whether") {
        words(
            "A rule can't ask whether someone is in any group at all.",
            "That includes its own group. Name the groups that count.",
        )
    } else if message.contains("a dynamic group rule can have at most") {
        words(
            "This rule is too long.",
            "It can have at most 128 parts. Put the people in a group, and ask for that group instead.",
        )
    } else if message.contains("can't be a member of the built-in group") {
        words(
            "A group with a rule can't be in a built-in group.",
            "The rule would then give the rights of the built-in group. This also counts through other groups. Add people to the built-in group, or a group whose members someone chooses.",
        )
    } else if let Some(way) = after("would depend on its own membership: ") {
        let way = way.split_once(". ").map_or(way, |(way, _)| way);
        Some((
            "A rule would then ask for the members that it decides itself.".to_string(),
            format!("With this change, {way}. Change one of these first."),
        ))
    } else if message.contains("would depend on its own membership. Ask an administrator") {
        words(
            "A rule would then ask for the members that it decides itself.",
            "This is about groups or rules that you can't see. Ask an administrator.",
        )
    } else if message.contains("can't depend on its own membership") {
        words(
            "A rule would then ask for the members that it decides itself.",
            "A rule can't ask who is in its own group, in a group that contains it, or in a group whose rule asks for this one.",
        )
    } else if message.contains("which is not an existing group") {
        words(
            "The rule names a group that is not there.",
            "Add that group first. To name something that is not a group, use its UUID.",
        )
    } else if let Some(rules) =
        after("a dynamic group rule refers to it: first change the rule of ")
    {
        let rules = rules
            .strip_prefix("the dynamic group(s) ")
            .unwrap_or("a group that you can't see. Ask an administrator");
        Some((
            "The rule of another group asks for this group, so it can't be renamed or deleted."
                .to_string(),
            format!("First change the rule of {rules}."),
        ))
    } else if message.contains("a domain can hold at most") {
        words(
            "There are already 100 groups with a rule, and there can't be more.",
            "Delete one that nobody needs.",
        )
    } else {
        None
    }
}

/// Something about dynamic groups that [`Refusal::from_error`] has words for.
pub(super) fn is_rule_error(err: &OperationError) -> bool {
    matches!(err, OperationError::InvalidAttribute(message) if rule_words(message).is_some())
}

/// A name in a change that nobody has. The server resolves names, then checks what they refer to.
pub(super) fn is_unknown_name(err: &OperationError) -> bool {
    if is_rule_error(err) {
        return false;
    }
    matches!(
        err,
        OperationError::NoMatchingEntries
            | OperationError::InvalidAttribute(_)
            | OperationError::Plugin(PluginError::ReferentialIntegrity(_))
    )
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/refusal.html")]
struct RefusalView {
    refusal: Refusal,
    operation_id: Uuid,
}

#[derive(Deserialize)]
pub(crate) struct ListQuery {
    #[serde(default)]
    pub(super) q: String,
    #[serde(default)]
    page: Option<String>,
    pub(super) done: Option<Done>,
}

impl ListQuery {
    /// An address with something else in it shows the first page.
    pub(super) fn page(&self) -> usize {
        self.page
            .as_deref()
            .and_then(|page| page.parse().ok())
            .unwrap_or(1)
    }
}

/// Where to go after unlocking, for the address of the page that had the link: that page, if it is
/// one of those with such a link. Otherwise `None`. The address can come from another site, so
/// nothing of it is used as it is but the path of one of these pages. A list keeps what was searched
/// for and the page.
pub(in crate::https::views) fn unlock_return_path(from: &Url) -> Option<String> {
    let profile: &str = Urls::Profile.as_ref();
    let path = match from.path() {
        // The changes that somebody is about to save are not in the address.
        "/ui/profile/diff" => profile,
        path => path,
    };
    // None of these pages changes anything when it is opened.
    if (path != profile && !path.starts_with("/ui/admin/")) || path.len() > RETURN_MAX {
        return None;
    }
    let is_list = [
        DirectoryKind::People,
        DirectoryKind::Groups,
        DirectoryKind::Clients,
    ]
    .into_iter()
    .any(|kind| path_of_list(kind) == path);
    let value = |name: &str| {
        from.query_pairs()
            .find(|(key, _)| is_list && key == name)
            .map(|(_, value)| value)
    };
    let query = value("q").filter(|query| !query.is_empty());
    let page = value("page").and_then(|page| page.parse::<usize>().ok());
    if query.is_none() && page.is_none() {
        return Some(path.to_string());
    }
    let mut kept = form_urlencoded::Serializer::new(String::new());
    kept.extend_pairs(query.map(|query| ("q", query)));
    kept.extend_pairs(page.map(|page| ("page", page.to_string())));
    let kept = kept.finish();
    // It goes into a cookie, and a browser drops a large one.
    Some(if kept.len() <= RETURN_MAX {
        format!("{path}?{kept}")
    } else {
        path.to_string()
    })
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Rows {
    Some(Vec<DirectoryRow>),
    /// Nothing matches the search.
    NoMatch,
    /// The reader can't see any.
    Nothing,
    /// More than the limits of the session allow to look at.
    TooMany,
}

/// The pages of a list, below it.
#[derive(Debug, PartialEq, Eq)]
pub(in crate::https::views) struct Pager {
    pub(in crate::https::views) first: usize,
    pub(in crate::https::views) last: usize,
    pub(in crate::https::views) total: usize,
    pub(in crate::https::views) page: usize,
    pub(in crate::https::views) pages: usize,
    pub(in crate::https::views) previous: Option<String>,
    pub(in crate::https::views) next: Option<String>,
}

impl Pager {
    /// `None` if everything is on one page.
    pub(super) fn of<T>(list: &DirectoryPage<T>, path: &str, query: &str) -> Option<Self> {
        let link = |page: usize| {
            let mut link = form_urlencoded::Serializer::new(String::new());
            link.extend_pairs((!query.is_empty()).then_some(("q", query)));
            link.append_pair("page", &page.to_string());
            format!("{path}?{}", link.finish())
        };
        (list.pages > 1).then(|| Pager {
            first: list.before + 1,
            last: list.before + list.rows.len(),
            total: list.total,
            page: list.page,
            pages: list.pages,
            previous: (list.page > 1).then(|| link(list.page - 1)),
            next: (list.page < list.pages).then(|| link(list.page + 1)),
        })
    }
}

/// What a search found, or one page of all.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Results {
    pub(super) kind: DirectoryKind,
    pub(super) query: String,
    pub(super) rows: Rows,
    pub(super) total: usize,
    pub(super) pager: Option<Pager>,
    /// See [`DirectoryPage::partial`].
    pub(super) partial: bool,
    /// See [`DirectoryPage::may_see_more_unlocked`].
    pub(super) may_see_more_unlocked: bool,
}

impl Results {
    pub(super) async fn load(
        visit: &Visit,
        kind: DirectoryKind,
        query: &str,
        page: usize,
    ) -> Result<Self, Response> {
        let query = query.trim().to_string();
        let found = visit
            .state
            .qe_r_ref
            .handle_directory_list(
                visit.auth.clone(),
                visit.kopid.eventid,
                kind,
                &query,
                page,
                PAGE_SIZE,
            )
            .await;
        match found {
            Ok(list) => Ok(Self::of(kind, query, list)),
            Err(OperationError::ResourceLimit) => Ok(Results {
                kind,
                query,
                rows: Rows::TooMany,
                total: 0,
                pager: None,
                partial: false,
                // They see more than enough.
                may_see_more_unlocked: false,
            }),
            Err(err) => Err(visit.error(err)),
        }
    }

    fn of(kind: DirectoryKind, query: String, list: DirectoryPage<DirectoryRow>) -> Self {
        Results {
            kind,
            pager: Pager::of(&list, path_of_list(kind), &query),
            total: list.total,
            partial: list.partial,
            may_see_more_unlocked: list.may_see_more_unlocked,
            rows: match (list.rows.is_empty(), query.is_empty()) {
                (false, _) => Rows::Some(list.rows),
                (true, false) => Rows::NoMatch,
                (true, true) => Rows::Nothing,
            },
            query,
        }
    }

    /// How many the reader can see without a search, for the sentence of the page.
    pub(super) async fn count_all(&self, visit: &Visit) -> Result<Option<usize>, Response> {
        let all = if self.query.is_empty() {
            None
        } else {
            Some(Self::load(visit, self.kind, "", 1).await?)
        };
        let all = all.as_ref().unwrap_or(self);
        Ok((all.rows != Rows::TooMany).then_some(all.total))
    }

    pub(super) fn path(&self) -> &'static str {
        path_of_list(self.kind)
    }

    pub(super) fn is_groups(&self) -> bool {
        self.kind == DirectoryKind::Groups
    }

    pub(super) fn is_clients(&self) -> bool {
        self.kind == DirectoryKind::Clients
    }

    pub(super) fn deleted_words(&self) -> &'static str {
        match self.kind {
            DirectoryKind::People => "The person was deleted.",
            DirectoryKind::Groups => "The group was deleted.",
            DirectoryKind::Clients => "The OAuth2 client was deleted.",
        }
    }

    /// What a screen reader says after a search.
    pub(super) fn spoken(&self) -> String {
        let what = match (self.kind, self.total) {
            (DirectoryKind::People, 1) => "1 person",
            (DirectoryKind::Groups, 1) => "1 group",
            (DirectoryKind::Clients, 1) => "1 OAuth2 client",
            (DirectoryKind::People, _) => "people",
            (DirectoryKind::Groups, _) => "groups",
            (DirectoryKind::Clients, _) => "OAuth2 clients",
        };
        match (&self.rows, self.total) {
            (Rows::TooMany, _) => format!("Too many {what} to show"),
            (Rows::NoMatch | Rows::Nothing, _) => format!("No {what} found"),
            (Rows::Some(_), 1) => format!("{what} found"),
            (Rows::Some(_), total) => format!("{total} {what} found"),
        }
    }
}

fn path_of_list(kind: DirectoryKind) -> &'static str {
    match kind {
        DirectoryKind::People => "/ui/admin/persons",
        DirectoryKind::Groups => "/ui/admin/groups",
        DirectoryKind::Clients => "/ui/admin/oauth2",
    }
}

/// The results alone, for a search while typing.
#[derive(Template, WebTemplate)]
#[template(
    ext = "html",
    source = "(% include \"admin/directory_results.html\" %)<div id=\"directory-status\" hx-swap-oob=\"innerHTML\">(( results.spoken() ))</div>"
)]
pub(super) struct ResultsView {
    pub(super) results: Results,
}

/// All lists.
#[derive(Template, WebTemplate)]
#[template(path = "admin/directory.html")]
pub(super) struct ListView {
    pub(super) navbar_ctx: NavbarCtx,
    pub(super) results: Results,
    pub(super) may_create: bool,
    pub(super) done: Option<Done>,
}

/// The links to the records before and after this one.
pub(super) struct Neighbours {
    pub(super) position: DirectoryPosition,
    kind: DirectoryKind,
}

impl Neighbours {
    pub(super) fn new(kind: DirectoryKind, position: DirectoryPosition) -> Self {
        Neighbours { position, kind }
    }

    pub(super) fn path(&self, uuid: &Uuid) -> String {
        path_of(self.kind, uuid)
    }
}

/// The page of an entry that a record names, if the reader can open it.
pub(super) fn link_of(entry: &DirectoryRef) -> Option<String> {
    entry
        .entry
        .as_ref()
        .map(|(kind, _)| path_of(*kind, &entry.uuid))
}

/// The words at the start of a line.
pub(super) fn capitalized(words: &str) -> String {
    let mut letters = words.chars();
    letters
        .next()
        .map(|first| first.to_uppercase().chain(letters).collect())
        .unwrap_or_default()
}

/// "3 groups", "1 group" or "no groups".
pub(super) fn count(number: usize, one: &str, many: &str) -> String {
    match number {
        0 => format!("no {many}"),
        1 => format!("1 {one}"),
        number => format!("{number} {many}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EVIL: &str = r#""><script>alert(1)</script>"#;

    fn row(name: &str) -> DirectoryRow {
        DirectoryRow {
            uuid: Uuid::from_u128(7),
            name: name.to_string(),
            displayname: Some(name.to_string()),
            mail: Some(name.to_string()),
            description: Some(name.to_string()),
            members: Some(3),
        }
    }

    fn page(rows: Vec<DirectoryRow>, page: usize, pages: usize) -> DirectoryPage<DirectoryRow> {
        DirectoryPage {
            before: (page - 1) * PAGE_SIZE,
            total: rows.len() + (pages - 1) * PAGE_SIZE,
            rows,
            page,
            pages,
            partial: false,
            may_see_more_unlocked: false,
        }
    }

    #[test]
    fn names_and_queries_are_escaped() {
        for kind in KINDS {
            for results in [
                Results::of(kind, EVIL.to_string(), page(vec![row(EVIL)], 2, 3)),
                Results::of(kind, EVIL.to_string(), page(vec![], 1, 1)),
            ] {
                let html = ListView {
                    navbar_ctx: navbar(),
                    results,
                    may_create: true,
                    done: None,
                }
                .render()
                .expect("Failed to render");
                assert!(!html.contains("<script>alert"), "{html}");
                assert!(!html.contains(r#"value="">"#), "{html}");
                assert!(html.contains("&#34;&#62;&#60;script&#62;"), "{html}");
            }
        }
    }

    fn navbar() -> NavbarCtx {
        NavbarCtx::from_parts(
            &kubidmd_lib::server::DomainInfo::new_test().read(),
            Default::default(),
            "admin",
            Page::People,
            0,
        )
    }

    const KINDS: [DirectoryKind; 3] = [
        DirectoryKind::People,
        DirectoryKind::Groups,
        DirectoryKind::Clients,
    ];
    const OFFER: &str = "You may see more here after you confirm that it's you.";
    const UNLOCK: &str = "href=\"/ui/unlock\" referrerpolicy=\"same-origin\"";

    #[test]
    fn a_list_offers_to_unlock_only_if_that_may_show_more() {
        for kind in KINDS {
            for (rows, query) in [
                (vec![row("ines")], ""),
                (vec![row("ines")], "ines"),
                (vec![], "ines"),
                (vec![], ""),
            ] {
                let html = |may_see_more_unlocked| {
                    let list = DirectoryPage {
                        may_see_more_unlocked,
                        ..page(rows.clone(), 1, 1)
                    };
                    ListView {
                        navbar_ctx: navbar(),
                        results: Results::of(kind, query.to_string(), list),
                        may_create: false,
                        done: None,
                    }
                    .render()
                    .expect("Failed to render")
                };
                let offered = html(true);
                assert_eq!(offered.matches(OFFER).count(), 1, "{kind:?} {query}");
                assert_eq!(offered.matches(UNLOCK).count(), 1, "{kind:?} {query}");
                // Without an entry, it may be the right or only the confirmation that is missing.
                let is_empty = rows.is_empty() && query.is_empty();
                assert_eq!(
                    offered.contains(
                        "your account has no right to see them, or an access rule hides them"
                    ),
                    is_empty,
                    "{kind:?} {query}"
                );
                assert_eq!(offered.contains("/view\""), !rows.is_empty());

                let plain = html(false);
                assert!(!plain.contains(OFFER) && !plain.contains(UNLOCK));
            }
        }
    }

    #[test]
    fn a_missing_page_offers_to_unlock_only_if_that_may_show_more() {
        for kind in KINDS {
            let html = |may_see_more_unlocked| {
                MissingView {
                    navbar_ctx: navbar(),
                    kind,
                    may_see_more_unlocked,
                }
                .render()
                .expect("Failed to render")
            };
            let offered = html(true);
            assert!(offered.contains(OFFER) && offered.contains(UNLOCK));
            // It does not say that the page exists.
            assert!(offered.contains("may have been deleted</h2>"));
            assert!(offered.contains("Or your account has no right to see "));
            let plain = html(false);
            assert!(!plain.contains(OFFER) && !plain.contains(UNLOCK));
        }
    }

    #[test]
    fn links_keep_the_search() {
        let list = page(vec![row("ines")], 2, 3);
        let pager = Pager::of(&list, "/ui/admin/persons", "a&page=9 ü").expect("No pager");
        assert_eq!(
            pager.previous.as_deref(),
            Some("/ui/admin/persons?q=a%26page%3D9+%C3%BC&page=1")
        );
        assert_eq!(
            pager.next.as_deref(),
            Some("/ui/admin/persons?q=a%26page%3D9+%C3%BC&page=3")
        );
        assert_eq!((pager.first, pager.last, pager.total), (51, 51, 101));

        let last = page(vec![row("ines")], 3, 3);
        let pager = Pager::of(&last, "/ui/admin/groups", "").expect("No pager");
        assert_eq!(pager.next, None);
        assert_eq!(pager.previous.as_deref(), Some("/ui/admin/groups?page=2"));
        assert_eq!(Pager::of(&page(vec![], 1, 1), "/", ""), None);
    }

    #[test]
    fn words() {
        let of = |rows: Vec<DirectoryRow>, query: &str| {
            Results::of(DirectoryKind::People, query.to_string(), page(rows, 1, 1))
        };
        assert_eq!(of(vec![], "x").rows, Rows::NoMatch);
        assert_eq!(of(vec![], "").rows, Rows::Nothing);
        assert_eq!(of(vec![], "x").spoken(), "No people found");
        assert_eq!(of(vec![row("a")], "x").spoken(), "1 person found");
        assert_eq!(of(vec![row("a"), row("b")], "").spoken(), "2 people found");
        assert_eq!(count(0, "group", "groups"), "no groups");
        assert_eq!(count(1, "group", "groups"), "1 group");
        assert_eq!(count(2, "group", "groups"), "2 groups");
    }

    #[test]
    fn a_session_that_can_only_read_gets_no_advice_to_unlock() {
        let refused = || Refusal::from_error(&OperationError::AccessDenied);
        assert_eq!(refused().for_session(true), refused());
        let read_only = refused().for_session(false);
        assert_eq!(read_only.status, StatusCode::FORBIDDEN);
        assert_eq!(read_only.what, "You can't make changes in this session.");
        assert!(!read_only.next.unwrap_or_default().contains("unlock"));
        // What has another reason keeps its words.
        let missing = || Refusal::from_error(&OperationError::NoMatchingEntries);
        assert_eq!(missing().for_session(false), missing());
    }

    #[test]
    fn unknown_errors_show_the_id() {
        let known = Refusal::from_error(&OperationError::AccessDenied);
        assert_eq!(known.status, StatusCode::FORBIDDEN);
        assert!(!known.show_id);
        let ours = Refusal::from_error(&OperationError::InvalidState);
        assert_eq!(ours.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(ours.show_id);
    }
}
