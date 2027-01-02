//! Kubidm: the pages for people and groups: who sees and changes what, and what a refusal says.

use kubidm_client::{http::header, AccessRuleConditions, ClientError, KubidmClient, StatusCode};
use kubidm_proto::v1::{
    ApprovalOperationType, ApprovalPattern, ApprovalPolicyCreateRequest,
    ApprovalRequestCreateRequest,
};
use kubidmd_core::config::ServerRole;
use kubidmd_testkit::{
    login_put_admin_idm_admins, ADMIN_TEST_PASSWORD, ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD,
    IDM_ADMIN_TEST_USER, NOT_ADMIN_TEST_PASSWORD,
};
use std::collections::BTreeMap;
use time::{Duration, OffsetDateTime};

const PLAIN: &str = "dir_plain";
const PEOPLE_ADMIN: &str = "dir_people_admin";
const GROUP_ADMIN: &str = "dir_group_admin";
const MANAGER: &str = "dir_manager";
const SERVICE_DESK: &str = "dir_service_desk";
const SYSTEM_ADMIN: &str = "dir_system_admin";
const GROUP: &str = "dir_group";
const HP_GROUP: &str = "dir_hp_group";
const ENDLESS_GROUP: &str = "dir_endless_group";

const EVIL: &str = r#""><script>alert(1)</script>"#;

pub(crate) struct Answer {
    pub(crate) status: StatusCode,
    pub(crate) retarget: String,
    pub(crate) redirect: String,
    caching: String,
    pub(crate) html: String,
}

pub(crate) struct Visitor {
    session: KubidmClient,
    browser: reqwest::Client,
}

impl Visitor {
    async fn send(&self, request: reqwest::RequestBuilder) -> Answer {
        let token = self.session.get_token().await.expect("No session");
        let response = request
            .bearer_auth(token)
            .send()
            .await
            .expect("Failed to send the request");
        let header = |name: &str| {
            response
                .headers()
                .get(name)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
                .to_string()
        };
        Answer {
            status: response.status(),
            retarget: header("HX-Retarget"),
            redirect: header("HX-Redirect"),
            caching: header("Cache-Control"),
            html: response.text().await.expect("Failed to read"),
        }
    }

    pub(crate) async fn open(&self, path: &str) -> Answer {
        let url = self.session.make_url(path);
        let request = self.browser.get(url).header(header::ACCEPT, "text/html");
        self.send(request).await
    }

    pub(crate) async fn page(&self, path: &str) -> String {
        let answer = self.open(path).await;
        assert_eq!(answer.status, StatusCode::OK, "{path}");
        answer.html
    }

    /// The way another site can send a form: without the header that only our own scripts can set.
    pub(crate) async fn forge(&self, path: &str, form: &[(&str, &str)]) -> Answer {
        let url = self.session.make_url(&format!("/ui/api/admin{path}"));
        self.send(self.browser.post(url).form(form)).await
    }

    pub(crate) async fn post(&self, path: &str, form: &[(&str, &str)]) -> Answer {
        let url = self.session.make_url(&format!("/ui/api/admin{path}"));
        let request = self.browser.post(url).header("HX-Request", "true");
        self.send(request.form(form)).await
    }

    /// Confirm that it is them. Until then, a session can only read.
    pub(crate) async fn unlock(&self) {
        self.session
            .reauth_simple_password(NOT_ADMIN_TEST_PASSWORD)
            .await
            .expect("Failed to reauth");
    }
}

pub(crate) async fn login(rsclient: &KubidmClient, id: &str, password: &str) -> Visitor {
    let session = rsclient.new_session().expect("Failed to create a session");
    session
        .auth_simple_password(id, password)
        .await
        .expect("Failed to login");
    let browser = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .expect("Failed to create client.");
    Visitor { session, browser }
}

/// Create a person who is in these groups, and sign in as them.
pub(crate) async fn visitor(rsclient: &KubidmClient, id: &str, groups: &[&str]) -> Visitor {
    rsclient
        .idm_person_account_create(id, id)
        .await
        .expect("Failed to create person");
    rsclient
        .idm_person_account_primary_credential_set_password(id, NOT_ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to set password");
    for group in groups {
        rsclient
            .idm_group_add_members(group, &[id])
            .await
            .expect("Failed to add to the group");
    }
    login(rsclient, id, NOT_ADMIN_TEST_PASSWORD).await
}

pub(crate) async fn person_uuid(rsclient: &KubidmClient, id: &str) -> String {
    rsclient
        .idm_person_account_get(id)
        .await
        .expect("Failed to get the person")
        .expect("No such person")
        .attrs["uuid"][0]
        .clone()
}

pub(crate) async fn group_uuid(rsclient: &KubidmClient, id: &str) -> String {
    rsclient
        .idm_group_get(id)
        .await
        .expect("Failed to get the group")
        .expect("No such group")
        .attrs["uuid"][0]
        .clone()
}

pub(crate) async fn login_idm_admin(rsclient: &KubidmClient) {
    rsclient
        .auth_simple_password(IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to login as idm_admin");
}

/// The current time. Allowed as the server under test runs on the wall clock.
#[allow(clippy::disallowed_methods)]
fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

/// The value of a date field, this many days from now.
fn day(days: i64) -> String {
    (now() + Duration::days(days)).date().to_string()
}

/// The ends of the memberships of a group that have one, as days.
async fn ends(rsclient: &KubidmClient, group: &str) -> Vec<String> {
    rsclient
        .idm_group_time_bounded_member_list(group)
        .await
        .expect("Failed to list the grants")
        .iter()
        .map(|grant| grant.valid_until.date().to_string())
        .collect()
}

async fn is_member(rsclient: &KubidmClient, group: &str, member: &str) -> bool {
    rsclient
        .idm_group_get_members(group)
        .await
        .expect("Failed to get members")
        .unwrap_or_default()
        .iter()
        .any(|name| name.starts_with(&format!("{member}@")))
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_directory_by_role(rsclient: &KubidmClient) {
    login_idm_admin(rsclient).await;
    let plain = visitor(rsclient, PLAIN, &[]).await;
    let people_admin = visitor(rsclient, PEOPLE_ADMIN, &["idm_people_admins"]).await;
    let group_admin = visitor(rsclient, GROUP_ADMIN, &["idm_group_admins"]).await;
    let service_desk = visitor(rsclient, SERVICE_DESK, &["idm_service_desk"]).await;
    let system_admin = visitor(
        rsclient,
        SYSTEM_ADMIN,
        &["idm_admins", "idm_people_admins", "idm_group_admins"],
    )
    .await;
    let manager = visitor(rsclient, MANAGER, &[]).await;
    rsclient
        .idm_group_create(GROUP, Some(MANAGER))
        .await
        .expect("Failed to create the group");
    rsclient
        .idm_group_add_members(GROUP, &[PLAIN])
        .await
        .expect("Failed to add the member");
    let plain_uuid = person_uuid(rsclient, PLAIN).await;
    let person = format!("/ui/admin/person/{plain_uuid}/view");
    let group = group_uuid(rsclient, GROUP).await;
    let group_edit = format!("/ui/admin/group/{group}/edit");
    let group = format!("/ui/admin/group/{group}/view");

    // The counts are those of the reader. Someone without rights sees themselves.
    let html = plain.page("/ui/admin/persons").await;
    assert!(html.contains("You can see <b>1 person</b>"));
    assert!(html.contains(PLAIN) && !html.contains(PEOPLE_ADMIN));
    assert!(!html.contains("/ui/admin/person/new"));
    for query in [PEOPLE_ADMIN, "admin"] {
        let html = plain.page(&format!("/ui/admin/persons?q={query}")).await;
        assert!(html.contains("Nobody matches"), "{query}");
        assert!(html.contains("You can see <b>1 person</b>"));
    }
    let html = plain.page("/ui/admin/person/new").await;
    assert!(html.contains("no right to add people") && !html.contains("hx-post"));

    // Managing people does not include reading groups. That is said, not "not found".
    let html = people_admin.page("/ui/admin/persons").await;
    assert!(html.contains("people</b> have an account") && html.contains(MANAGER));
    assert!(html.contains("/ui/admin/person/new"));
    let html = people_admin.page("/ui/admin/groups").await;
    assert!(html.contains("no right to read groups"));
    let html = people_admin.page(&person).await;
    assert!(html.contains("belongs to <b>3 groups</b>") && html.contains(GROUP));
    assert!(!html.contains("/ui/admin/group/"));
    let hidden = people_admin.open(&group).await;
    assert_eq!(hidden.status, StatusCode::NOT_FOUND);
    assert!(hidden.html.contains("your account has no right to see it"));
    assert!(!hidden.html.contains(GROUP));
    let missing = people_admin
        .open("/ui/admin/group/11111111-1111-4111-8111-111111111111/view")
        .await;
    // The same answer, or it would tell that the group exists.
    assert_eq!(missing.status, hidden.status);
    let words = |html: &str| html.split_once("<main").map(|(_, main)| main.to_string());
    assert_eq!(words(&missing.html), words(&hidden.html));

    // A session that can only read has a way to unlock and no controls.
    for (visitor, path) in [(&people_admin, &person), (&group_admin, &group)] {
        let html = visitor.page(path).await;
        assert!(
            html.contains("href=\"/ui/unlock\" referrerpolicy=\"same-origin\""),
            "{path}"
        );
        assert!(!html.contains("hx-post"), "{path}");
        visitor.unlock().await;
        let html = visitor.page(path).await;
        assert!(!html.contains("href=\"/ui/unlock\""), "{path}");
        assert!(html.contains("deleteModal"), "{path}");
    }

    // The group admin can do everything with this group, but can't read people.
    let html = group_admin.page(&group).await;
    for control in ["/add_member", "/remove_member", &group_edit] {
        assert!(html.contains(control), "{control}");
    }
    assert!(html.contains(PLAIN) && !html.contains(&person));
    let html = group_admin.page("/ui/admin/persons").await;
    assert!(html.contains("You can see <b>1 person</b>"));

    // The manager can change members and the description, no more.
    manager.unlock().await;
    let html = manager.page(&group).await;
    assert!(html.contains("/add_member") && html.contains("/remove_member"));
    assert!(!html.contains("deleteModal"));
    let html = manager.page(&group_edit).await;
    assert!(html.contains("name=\"description\"") && !html.contains("name=\"name\""));

    // The service desk helps people sign in. It can't change or delete them here.
    let html = service_desk.page(&person).await;
    assert!(html.contains("href=\"/ui/unlock\"") && !html.contains("/reset_link"));
    service_desk.unlock().await;
    let html = service_desk.page(&person).await;
    assert!(html.contains("/reset_link") && !html.contains("/add_group"));
    assert!(html.contains(PLAIN));
    assert!(!html.contains("deleteModal") && !html.contains("href=\"/ui/unlock\""));

    system_admin.unlock().await;
    let html = system_admin.page(&person).await;
    assert!(html.contains("deleteModal") && html.contains(&group));
    assert!(html.contains("/reset_link") && html.contains("/add_group"));
    let html = system_admin.page(&group).await;
    assert!(html.contains("deleteModal") && html.contains(&person));
    let manager_page = format!(
        "/ui/admin/person/{}/view",
        person_uuid(rsclient, MANAGER).await
    );
    assert!(html.contains(&format!("<a href=\"{manager_page}\">{MANAGER}</a>")));
    assert!(html.contains("has <b>1 member</b>"));

    // A built-in group stays, and a rule fills the dynamic ones.
    let builtin = group_uuid(rsclient, "idm_all_persons").await;
    let html = group_admin
        .page(&format!("/ui/admin/group/{builtin}/view"))
        .await;
    assert!(html.contains("This group stays") && html.contains("A rule decides who is in"));
    for control in ["/add_member", "removeModal", "deleteModal"] {
        assert!(!html.contains(control), "{control}");
    }

    // A hidden control is not the check.
    for (visitor, path, form) in [
        (&plain, format!("/person/{plain_uuid}/remove"), vec![]),
        (
            &service_desk,
            format!("/person/{plain_uuid}/remove"),
            vec![],
        ),
        (
            &manager,
            format!("/group/{}/remove", group_uuid(rsclient, GROUP).await),
            vec![],
        ),
        (&manager, "/group/create".to_string(), vec![("name", "x")]),
        (
            &group_admin,
            "/person/create".to_string(),
            vec![("name", "x"), ("display_name", "x")],
        ),
    ] {
        let answer = visitor.post(&path, &form).await;
        assert!(
            [StatusCode::FORBIDDEN, StatusCode::NOT_FOUND].contains(&answer.status),
            "{path} {}",
            answer.status
        );
        assert!(answer.retarget.ends_with("-refusal"), "{path}");
        assert!(answer.html.contains("k-note bad"), "{path}");
    }
    assert!(is_member(rsclient, GROUP, PLAIN).await);
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_directory_changes(rsclient: &KubidmClient) {
    login_idm_admin(rsclient).await;
    let admin = visitor(
        rsclient,
        SYSTEM_ADMIN,
        &["idm_people_admins", "idm_group_admins"],
    )
    .await;
    admin.unlock().await;

    // Without the header that only our own scripts can set, nothing happens.
    let forged = admin
        .forge("/group/create", &[("name", "dir_forged")])
        .await;
    assert_eq!(forged.status, StatusCode::FORBIDDEN);
    let html = admin.page("/ui/admin/groups?q=dir_forged").await;
    assert!(html.contains("No group matches"));

    // Add a person. Errors keep what was entered.
    let form = [("name", "dir_ada"), ("display_name", EVIL)];
    let added = admin.post("/person/create", &form).await;
    let (path, _) = added.redirect.split_once('?').expect("No redirect");
    assert_eq!(added.redirect, format!("{path}?done=added"));
    let html = admin.page(&added.redirect).await;
    assert!(html.contains("Create it on this page") && html.contains("/reset_link"));
    assert!(!html.contains("<script>alert"));
    let again = admin.post("/person/create", &form).await;
    assert_eq!(again.status, StatusCode::OK);
    assert!(again.html.contains("Someone already uses dir_ada."));
    assert!(again.html.contains("value=\"&#34;&#62;&#60;script&#62;"));
    for (form, words) in [
        ([("name", " "), ("display_name", "x")], "Enter a username."),
        (
            [("name", "not a name"), ("display_name", "x")],
            "This can&#39;t be a username.",
        ),
    ] {
        let answer = admin.post("/person/create", &form).await;
        assert!(answer.html.contains(words), "{words}");
    }

    // Add a group, describe it.
    let added = admin.post("/group/create", &[("name", GROUP)]).await;
    let group = group_uuid(rsclient, GROUP).await;
    let page = format!("/ui/admin/group/{group}/view");
    assert_eq!(added.redirect, format!("{page}?done=added"));
    let again = admin.post("/group/create", &[("name", GROUP)]).await;
    assert!(again.html.contains("already uses dir_group"));
    let form = [("name", GROUP), ("description", EVIL)];
    let saved = admin.post(&format!("/group/{group}"), &form).await;
    assert_eq!(saved.redirect, format!("{page}?done=saved"));
    for path in ["/ui/admin/groups?q=script", &page] {
        let html = admin.page(path).await;
        assert!(html.contains("&#60;script&#62;alert(1)"), "{path}");
        assert!(!html.contains("<script>alert"), "{path}");
    }
    let empty = admin
        .post(&format!("/group/{group}"), &[("description", "")])
        .await;
    assert_eq!(empty.status, StatusCode::OK);
    assert!(admin.page(&page).await.contains("No description"));

    // Members, by name.
    let add = format!("/group/{group}/add_member");
    let answer = admin.post(&add, &[("member", "dir_ada")]).await;
    assert_eq!(answer.status, StatusCode::OK);
    assert!(answer.html.contains("has <b>1 member</b>"));
    assert!(!answer.html.contains("<script>alert"));
    assert!(is_member(rsclient, GROUP, "dir_ada").await);
    for (member, status, words) in [
        ("dir_ada", StatusCode::CONFLICT, "is already a member"),
        ("nobody_here", StatusCode::NOT_FOUND, "No person or group"),
        ("", StatusCode::BAD_REQUEST, "Enter a name."),
    ] {
        let answer = admin.post(&add, &[("member", member)]).await;
        assert_eq!(answer.status, status, "{member}");
        assert_eq!(answer.retarget, "#add-member-refusal");
        assert!(answer.html.contains(words), "{member}");
    }
    let ada = person_uuid(rsclient, "dir_ada").await;
    let answer = admin
        .post(
            &format!("/group/{group}/remove_member"),
            &[("member", &ada)],
        )
        .await;
    assert!(answer.html.contains("Nobody is in this group"));
    assert!(!answer.html.contains("<script>alert"));
    assert!(!is_member(rsclient, GROUP, "dir_ada").await);

    // Delete both. Deleting a group never worked before.
    let answer = admin.post(&format!("/person/{ada}/remove"), &[]).await;
    assert_eq!(answer.redirect, "/ui/admin/persons?done=deleted");
    assert_eq!(admin.open(path).await.status, StatusCode::NOT_FOUND);
    let answer = admin.post(&format!("/group/{group}/remove"), &[]).await;
    assert_eq!(answer.redirect, "/ui/admin/groups?done=deleted");
    assert_eq!(admin.open(&page).await.status, StatusCode::NOT_FOUND);
    let answer = admin.post(&format!("/group/{group}/remove"), &[]).await;
    assert_eq!(answer.status, StatusCode::NOT_FOUND);
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_directory_membership_ends(rsclient: &KubidmClient) {
    login_idm_admin(rsclient).await;
    let admin = visitor(
        rsclient,
        SYSTEM_ADMIN,
        &["idm_people_admins", "idm_group_admins"],
    )
    .await;
    rsclient
        .idm_person_account_create(PLAIN, EVIL)
        .await
        .expect("Failed to create person");
    for group in [GROUP, ENDLESS_GROUP] {
        rsclient
            .idm_group_create(group, None)
            .await
            .expect("Failed to create the group");
    }
    rsclient
        .idm_group_time_bounded_enable(GROUP, Some(14 * 86_400))
        .await
        .expect("Failed to allow end dates");
    let person = person_uuid(rsclient, PLAIN).await;
    let group = group_uuid(rsclient, GROUP).await;
    let person_page = format!("/ui/admin/person/{person}/view");
    let group_page = format!("/ui/admin/group/{group}/view");
    let join = format!("/person/{person}/add_group");
    let add = format!("/group/{group}/add_member");
    let remove = format!("/group/{group}/remove_member");

    // Not before confirming that it is them, and not from another site.
    let soon = day(3);
    for form in [
        vec![("group", GROUP)],
        vec![("group", GROUP), ("until", soon.as_str())],
    ] {
        let answer = admin.post(&join, &form).await;
        assert_eq!(answer.status, StatusCode::FORBIDDEN);
        assert_eq!(answer.retarget, "#add-group-refusal");
    }
    admin.unlock().await;
    let forged = admin.forge(&join, &[("group", GROUP)]).await;
    assert_eq!(forged.status, StatusCode::FORBIDDEN);
    assert!(!is_member(rsclient, GROUP, PLAIN).await);
    assert!(ends(rsclient, GROUP).await.is_empty());

    // The page offers the date where the group takes one.
    let html = admin.page(&group_page).await;
    assert!(html.contains("id=\"add-member-until\""));
    let endless = group_uuid(rsclient, ENDLESS_GROUP).await;
    let html = admin.page(&format!("/ui/admin/group/{endless}/view")).await;
    assert!(html.contains("/add_member") && !html.contains("add-member-until"));

    // From the page of the person, with an end.
    let answer = admin
        .post(&join, &[("group", GROUP), ("until", &soon)])
        .await;
    assert_eq!(answer.status, StatusCode::OK);
    assert!(answer.html.contains("One membership ends on "));
    assert!(answer
        .html
        .contains(&format!("was added to {GROUP} until ")));
    assert!(!answer.html.contains("<script>alert"));
    assert_eq!(ends(rsclient, GROUP).await, [soon.as_str()]);
    let html = admin.page(&person_page).await;
    assert!(html.contains("One membership ends on ") && html.contains(&group_page));

    // From the page of the group. The new end replaces the old one.
    let later = day(5);
    let answer = admin
        .post(&add, &[("member", PLAIN), ("until", &later)])
        .await;
    assert_eq!(answer.status, StatusCode::OK);
    assert!(answer.html.contains("has <b>1 member</b>"));
    assert!(answer.html.contains("1 membership has an end date."));
    assert_eq!(ends(rsclient, GROUP).await, [later.as_str()]);

    // What the group or the server does not take.
    let (past, too_late) = (day(-2), day(16));
    for (wanted, until, status, words) in [
        (GROUP, past.as_str(), StatusCode::BAD_REQUEST, "in the past"),
        (
            GROUP,
            too_late.as_str(),
            StatusCode::BAD_REQUEST,
            " at most.",
        ),
        (GROUP, "soon", StatusCode::BAD_REQUEST, "not a day"),
        (
            ENDLESS_GROUP,
            soon.as_str(),
            StatusCode::BAD_REQUEST,
            "kubidm group enable-temporary",
        ),
        (
            "idm_all_persons",
            "",
            StatusCode::BAD_REQUEST,
            "A rule decides who is in",
        ),
        ("no_such_group", "", StatusCode::NOT_FOUND, "No group has"),
        // Group admins can't see high privilege groups. The same answer, or it would tell that the
        // group exists.
        ("idm_admins", "", StatusCode::NOT_FOUND, "No group has"),
        // This is a person.
        (PLAIN, "", StatusCode::NOT_FOUND, "No group has"),
        (" ", "", StatusCode::BAD_REQUEST, "Enter the name"),
    ] {
        let answer = admin
            .post(&join, &[("group", wanted), ("until", until)])
            .await;
        assert_eq!(answer.status, status, "{wanted} {until}");
        assert_eq!(answer.retarget, "#add-group-refusal", "{wanted} {until}");
        assert!(answer.html.contains(words), "{wanted} {until}");
    }
    assert_eq!(ends(rsclient, GROUP).await, [later.as_str()]);

    // Removing takes away both kinds.
    let answer = admin.post(&remove, &[("member", &person)]).await;
    assert!(answer.html.contains("Nobody is in this group"));
    assert!(ends(rsclient, GROUP).await.is_empty());
    let answer = admin.post(&join, &[("group", GROUP), ("until", "")]).await;
    assert_eq!(answer.status, StatusCode::OK);
    assert!(answer.html.contains("No end date"));
    assert!(is_member(rsclient, GROUP, PLAIN).await);
    let answer = admin.post(&join, &[("group", GROUP)]).await;
    assert_eq!(answer.status, StatusCode::CONFLICT);
    assert!(answer.html.contains("is already a member of"));
    rsclient
        .idm_group_time_bounded_member_grant(GROUP, PLAIN, None, now() + Duration::hours(1))
        .await
        .expect("Failed to grant");
    let answer = admin.post(&remove, &[("member", &person)]).await;
    assert!(answer.html.contains("Nobody is in this group"));
    assert!(!is_member(rsclient, GROUP, PLAIN).await);
    assert!(ends(rsclient, GROUP).await.is_empty());
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_directory_reset_link(rsclient: &KubidmClient) {
    login_idm_admin(rsclient).await;
    let plain = visitor(rsclient, PLAIN, &[]).await;
    let service_desk = visitor(rsclient, SERVICE_DESK, &["idm_service_desk"]).await;
    let person = person_uuid(rsclient, PLAIN).await;
    let person_page = format!("/ui/admin/person/{person}/view");
    let path = format!("/person/{person}/reset_link");

    // Not before confirming that it is them, not from another site, and not for everyone.
    let locked = service_desk.post(&path, &[]).await;
    service_desk.unlock().await;
    let forged = service_desk.forge(&path, &[]).await;
    plain.unlock().await;
    let desk = person_uuid(rsclient, SERVICE_DESK).await;
    let other = plain.post(&format!("/person/{desk}/reset_link"), &[]).await;
    for (answer, status) in [
        (&locked, StatusCode::FORBIDDEN),
        (&forged, StatusCode::FORBIDDEN),
        (&other, StatusCode::NOT_FOUND),
    ] {
        assert_eq!(answer.status, status);
        assert!(!answer.html.contains("token="));
    }
    assert_eq!(locked.retarget, "#reset-refusal");

    let answer = service_desk.post(&path, &[]).await;
    assert_eq!(answer.status, StatusCode::OK);
    assert!(answer.caching.contains("no-store"), "{}", answer.caching);
    assert!(answer.html.contains("can take over the account"));
    let (_, token) = answer
        .html
        .split_once("/ui/reset?token=")
        .expect("No link in the answer");
    let (token, _) = token.split_once('<').expect("No end of the link");

    // It is shown once, and it works.
    let again = service_desk.open(&person_page).await;
    assert!(!again.html.contains(token));
    assert!(again.caching.contains("no-store"));
    let (_, status) = rsclient
        .idm_account_credential_update_exchange(token.to_string())
        .await
        .expect("The link does not work");
    assert!(status.spn.starts_with(&format!("{PLAIN}@")));
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_directory_high_privilege(rsclient: &KubidmClient) {
    login_idm_admin(rsclient).await;
    let manager = visitor(rsclient, MANAGER, &[]).await;
    let _plain = visitor(rsclient, PLAIN, &[]).await;
    rsclient
        .idm_group_create(HP_GROUP, Some(MANAGER))
        .await
        .expect("Failed to create the group");
    let system = login(rsclient, ADMIN_TEST_USER, ADMIN_TEST_PASSWORD).await;
    system
        .session
        .idm_group_add_members("idm_high_privilege", &[HP_GROUP, MANAGER])
        .await
        .expect("Failed to make it high privilege");
    let manager_uuid = person_uuid(rsclient, MANAGER).await;
    rsclient
        .approval_policy_create(&ApprovalPolicyCreateRequest {
            name: "dir_policy".to_string(),
            description: None,
            operation_types: vec![ApprovalOperationType::GroupMembershipHighPrivilege],
            approvers: vec![manager_uuid.parse().expect("Invalid uuid")],
            backup_approvers: vec![],
            pattern: ApprovalPattern::AnyOne,
            timeout_seconds: 3600,
            escalation_timeout_seconds: None,
            target_groups: vec![],
        })
        .await
        .expect("Failed to create the policy");

    manager.unlock().await;
    let group = group_uuid(rsclient, HP_GROUP).await;
    let answer = manager
        .post(&format!("/group/{group}/add_member"), &[("member", PLAIN)])
        .await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    assert_eq!(answer.retarget, "#add-member-refusal");
    for words in [
        "Someone else has to approve this first.",
        "dir_hp_group is a high privilege group",
        "--operation group_membership_high_privilege",
        "kubidm jit request",
        &group,
    ] {
        assert!(answer.html.contains(words), "{words}");
    }
    assert!(!answer.html.contains("AP0002"));
    // With an end date it is the other kind of request.
    let answer = manager
        .post(
            &format!("/group/{group}/add_member"),
            &[("member", PLAIN), ("until", &day(1))],
        )
        .await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    assert!(answer
        .html
        .contains("This group needs an approved request."));
    assert!(answer.html.contains("kubidm jit request"));
    assert!(!is_member(rsclient, HP_GROUP, PLAIN).await);

    // While a request to add a group is open, nobody joins it.
    let team = "dir_held_team";
    rsclient
        .idm_group_create(team, Some(MANAGER))
        .await
        .expect("Failed to create the group");
    let team_uuid = group_uuid(rsclient, team).await;
    let request = rsclient
        .approval_request_create(&ApprovalRequestCreateRequest {
            policy_name: "dir_policy".to_string(),
            operation_type: ApprovalOperationType::GroupMembershipHighPrivilege,
            target: "idm_people_admins".to_string(),
            operation_details: BTreeMap::from([("member".to_string(), team_uuid.clone())]),
        })
        .await
        .expect("Failed to create the request")
        .to_string();
    let answer = manager
        .post(
            &format!("/group/{team_uuid}/add_member"),
            &[("member", PLAIN)],
        )
        .await;
    assert_eq!(answer.status, StatusCode::CONFLICT);
    for words in [
        "Nobody can be added to this group for now.",
        "kubidm system approval request cancel",
        &request,
    ] {
        assert!(answer.html.contains(words), "{words}");
    }
    let err = rsclient
        .idm_group_add_members(team, &[PLAIN])
        .await
        .expect_err("The members are held");
    let ClientError::Http(StatusCode::CONFLICT, Some(err), _) = err else {
        panic!("{err:?}");
    };
    assert!(err.message().is_some_and(|text| text.contains(&request)));
    rsclient
        .approval_request_cancel(&request)
        .await
        .expect("Failed to cancel");
    let answer = manager
        .post(
            &format!("/group/{team_uuid}/add_member"),
            &[("member", PLAIN)],
        )
        .await;
    assert_eq!(answer.status, StatusCode::OK);
    assert!(is_member(rsclient, team, PLAIN).await);
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_directory_search_and_pages(rsclient: &KubidmClient) {
    login_idm_admin(rsclient).await;
    let admin = visitor(rsclient, PEOPLE_ADMIN, &["idm_people_admins"]).await;
    for number in 0..60 {
        rsclient
            .idm_person_account_create(&format!("dir_many_{number:02}"), &format!("Many {number}"))
            .await
            .expect("Failed to create person");
    }

    let html = admin.page("/ui/admin/persons?q=dir_many").await;
    assert!(html.contains("1 to 50 of 60") && html.contains("Page 1 of 2"));
    assert!(html.contains("href=\"/ui/admin/persons?q=dir_many&#38;page=2\""));
    assert!(html.contains("dir_many_49") && !html.contains("dir_many_50"));
    // One that does not exist shows the last, and nonsense shows the first.
    for page in ["2", "99"] {
        let html = admin
            .page(&format!("/ui/admin/persons?q=dir_many&page={page}"))
            .await;
        assert!(html.contains("51 to 60 of 60"), "{page}");
    }
    let html = admin.page("/ui/admin/persons?page=x").await;
    assert!(html.contains("Page 1 of 2"));

    // While typing, only the results are sent. The rest of the page stays.
    let url = admin.session.make_url("/ui/admin/persons?q=many+7");
    let request = admin
        .browser
        .get(url)
        .header("HX-Request", "true")
        .header("HX-Target", "directory-results");
    let found = admin.send(request).await;
    assert_eq!(found.status, StatusCode::OK);
    assert!(found.html.contains("dir_many_07") && !found.html.contains("<main"));
    assert!(found.html.contains("1 person found</div>"));
}

/// The page of an OAuth2 client: who sees what, and the secret only for those who ask, may read it
/// and confirmed that it is them.
#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_directory_oauth2_client(rsclient: &KubidmClient) {
    const CLIENT: &str = "dir_client";
    login_idm_admin(rsclient).await;
    rsclient
        .idm_oauth2_rs_basic_create(CLIENT, "Team Wiki", "https://wiki.example.com")
        .await
        .expect("Failed to create the client");
    rsclient
        .idm_group_create(GROUP, None)
        .await
        .expect("Failed to create the group");
    rsclient
        .idm_oauth2_rs_update_scope_map(CLIENT, GROUP, vec!["openid", "email"])
        .await
        .expect("Failed to set the scopes");
    let secret = rsclient
        .idm_oauth2_rs_get_basic_secret(CLIENT)
        .await
        .expect("Failed to get the secret")
        .expect("No secret");
    let uuid = rsclient
        .idm_oauth2_rs_get(CLIENT)
        .await
        .expect("Failed to get the client")
        .expect("No such client")
        .attrs["uuid"][0]
        .clone();
    let view = format!("/ui/admin/oauth2/{uuid}/view");
    let show = format!("/oauth2/{uuid}/secret");
    let remove = format!("/oauth2/{uuid}/remove");

    let plain = visitor(rsclient, PLAIN, &[]).await;
    let member = visitor(rsclient, MANAGER, &[GROUP]).await;
    let admin = visitor(rsclient, "dir_oauth2_admin", &["idm_oauth2_admins"]).await;

    // Someone without rights gets the same answer as for a client that does not exist.
    let hidden = plain.open(&view).await;
    let missing = plain
        .open("/ui/admin/oauth2/11111111-1111-4111-8111-111111111111/view")
        .await;
    assert_eq!(hidden.status, StatusCode::NOT_FOUND);
    assert_eq!(missing.status, hidden.status);
    let words = |html: &str| html.split_once("<main").map(|(_, main)| main.to_string());
    assert_eq!(words(&missing.html), words(&hidden.html));
    assert!(!hidden.html.contains("Team Wiki"));

    // Someone who can use the app sees what the apps page tells them, and no secret.
    member.unlock().await;
    let html = member.page(&view).await;
    assert!(html.contains("Team Wiki") && html.contains("You can't see who can use it"));
    for hidden in [GROUP, "hx-post", "Sign-in settings", secret.as_str()] {
        assert!(!html.contains(hidden), "{hidden}");
    }
    for visitor in [&plain, &member] {
        visitor.unlock().await;
        for path in [&show, &remove] {
            let refused = visitor.post(path, &[]).await;
            assert!(
                [StatusCode::FORBIDDEN, StatusCode::NOT_FOUND].contains(&refused.status),
                "{path}"
            );
            assert!(!refused.html.contains(&secret));
        }
    }
    // Neither does an action tell a client that is hidden from one that does not exist.
    let words = |html: &str| html.split("Operation").next().map(str::to_string);
    for what in ["secret", "remove"] {
        let hidden = plain.post(&format!("/oauth2/{uuid}/{what}"), &[]).await;
        let missing = format!("/oauth2/11111111-1111-4111-8111-111111111111/{what}");
        let missing = plain.post(&missing, &[]).await;
        assert_eq!(hidden.status, missing.status, "{what}");
        assert_eq!(words(&hidden.html), words(&missing.html), "{what}");
        let refused = member.post(&format!("/oauth2/{uuid}/{what}"), &[]).await;
        assert!(refused.html.contains("have the right to"), "{what}");
        assert!(refused.html.contains("ask an administrator"), "{what}");
    }

    // The administrator, before and after confirming that it is them.
    let html = admin.page("/ui/admin/oauth2").await;
    assert!(html.contains(&view) && html.contains("<b>1 OAuth2 client</b> signs people in here"));
    let html = admin.page(&view).await;
    assert!(html.contains("is open to <b>1 group</b>") && html.contains(GROUP));
    assert!(html.contains("email, openid"));
    assert!(html.contains("href=\"/ui/unlock\"") && !html.contains("hx-post"));
    assert!(!html.contains(&secret));
    for path in [&show, &remove] {
        let refused = admin.post(path, &[]).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{path}");
        assert!(!refused.html.contains(&secret));
        // They have the right, so it doesn't say that they don't.
        assert!(refused.html.contains("First confirm that it"));
        assert!(!refused.html.contains("the right"), "{path}");
    }

    admin.unlock().await;
    let page = admin.open(&view).await;
    assert!(page.html.contains("Show secret") && page.html.contains("deleteModal"));
    assert!(!page.html.contains(&secret));
    // Another site can't ask for it or delete the client, and opening the addresses does neither.
    for path in [&show, &remove] {
        let forged = admin.forge(path, &[]).await;
        assert_ne!(forged.status, StatusCode::OK, "{path}");
        assert!(!forged.html.contains(&secret));
        let opened = admin.open(&format!("/ui/api/admin{path}")).await;
        assert_ne!(opened.status, StatusCode::OK, "{path}");
    }
    let shown = admin.post(&show, &[]).await;
    assert_eq!(shown.status, StatusCode::OK);
    assert!(shown.html.contains(&secret));
    assert!(shown.caching.contains("no-store"), "{}", shown.caching);

    // A public client has no secret to show.
    rsclient
        .idm_oauth2_rs_public_create("dir_public", "Phone App", "https://phone.example.com")
        .await
        .expect("Failed to create the client");
    let public = rsclient
        .idm_oauth2_rs_get("dir_public")
        .await
        .expect("Failed to get the client")
        .expect("No such client")
        .attrs["uuid"][0]
        .clone();
    let html = admin.page(&format!("/ui/admin/oauth2/{public}/view")).await;
    assert!(html.contains("is open to <b>nobody yet</b>") && !html.contains("Show secret"));

    // Deleting takes only a client, whatever the address says.
    let group = group_uuid(rsclient, GROUP).await;
    let refused = admin.post(&format!("/oauth2/{group}/remove"), &[]).await;
    assert_ne!(refused.status, StatusCode::OK);
    group_uuid(rsclient, GROUP).await;
    let deleted = admin.post(&remove, &[]).await;
    assert_eq!(deleted.redirect, "/ui/admin/oauth2?done=deleted");
    assert!(admin
        .page(&deleted.redirect)
        .await
        .contains("The OAuth2 client was deleted."));
    assert_eq!(admin.open(&view).await.status, StatusCode::NOT_FOUND);
    let gone = admin.post(&show, &[]).await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
    assert!(!gone.html.contains(&secret));
}

/// Adding an OAuth2 client: who can, what is wrong with a form, and that the client works.
#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_directory_oauth2_client_new(rsclient: &KubidmClient) {
    const CREATE: &str = "/oauth2/create";
    const WIKI: [(&str, &str); 7] = [
        ("display_name", "Team Wiki"),
        ("name", "dir_wiki"),
        ("type", "confidential"),
        ("landing", "https://wiki.example.com"),
        (
            "redirects",
            "https://wiki.example.com/callback\r\napp://wiki",
        ),
        ("group", GROUP),
        ("scopes", "openid email"),
    ];
    let with = |changes: &[(&'static str, &'static str)]| {
        WIKI.map(|(name, value)| {
            let change = changes.iter().find(|(changed, _)| *changed == name);
            (name, change.map_or(value, |(_, value)| *value))
        })
    };
    let get = async |name: &str| {
        rsclient
            .idm_oauth2_rs_get(name)
            .await
            .expect("Failed to get the client")
    };
    login_idm_admin(rsclient).await;
    rsclient
        .idm_group_create(GROUP, None)
        .await
        .expect("Failed to create the group");
    let plain = visitor(rsclient, PLAIN, &[]).await;
    let admin = visitor(rsclient, "dir_oauth2_admin", &["idm_oauth2_admins"]).await;

    // Without the right there is no form, and the answers tell nothing about groups.
    plain.unlock().await;
    let html = plain.page("/ui/admin/oauth2/new").await;
    assert!(html.contains("no right to add OAuth2 clients") && !html.contains("hx-post"));
    assert!(!plain
        .page("/ui/admin/oauth2")
        .await
        .contains("/ui/admin/oauth2/new"));
    let mut answers = Vec::new();
    let usual = ("scopes", "openid profile email");
    for group in [GROUP, "dir_no_such_group", PLAIN, ""] {
        let refused = plain.post(CREATE, &with(&[("group", group), usual])).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
        let words = refused.html.split("Operation").next().map(str::to_string);
        answers.push(words);
    }
    assert!(answers.iter().all(|words| *words == answers[0]));

    // With the right, but before confirming that it is them.
    let html = admin.page("/ui/admin/oauth2/new").await;
    assert!(html.contains("href=\"/ui/unlock\"") && !html.contains("hx-post"));
    let refused = admin.post(CREATE, &WIKI).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert!(refused.html.contains("First confirm that it"));
    assert!(refused.html.contains("Unlock in a new tab"));
    assert!(get("dir_wiki").await.is_none());

    admin.unlock().await;
    assert!(admin
        .page("/ui/admin/oauth2")
        .await
        .contains("/ui/admin/oauth2/new"));
    assert_eq!(
        admin.forge(CREATE, &WIKI).await.status,
        StatusCode::FORBIDDEN
    );
    // Something that has the name, but is not a group, gets the same answer.
    for (changes, words) in [
        ([("name", "dir wiki!")], "This can&#39;t be a client ID."),
        ([("name", GROUP)], "Another entry already uses dir_group."),
        ([("landing", "wiki")], "Enter a full address"),
        ([("redirects", "/callback")], "is not a full address"),
        ([("group", "dir_no_such_group")], "No group has this name."),
        ([("group", PLAIN)], "No group has this name."),
        ([("scopes", "openid e/mail")], "Separate the scopes"),
        (
            [("redirects", "localhost:3000/cb")],
            "is not a full address",
        ),
        ([("group", "")], "Enter the group that gets the scopes"),
    ] {
        let again = admin.post(CREATE, &with(&changes)).await;
        assert_eq!(again.status, StatusCode::OK, "{changes:?}");
        assert!(again.redirect.is_empty(), "{changes:?}");
        assert!(again.html.contains(words), "{changes:?} {}", again.html);
        assert!(again.html.contains("Team Wiki"), "{changes:?}");
        assert!(get("dir_wiki").await.is_none(), "{changes:?}");
    }

    let created = admin.post(CREATE, &WIKI).await;
    assert!(
        created.redirect.ends_with("/view?done=added"),
        "{}",
        created.html
    );
    let html = admin.page(&created.redirect).await;
    assert!(html.contains("The client was added.") && html.contains("Show secret"));
    assert!(html.contains("is open to <b>1 group</b>") && html.contains("email, openid"));
    assert!(html.contains("https://wiki.example.com/callback") && html.contains("app://wiki"));
    let client = get("dir_wiki").await.expect("No client");
    assert_eq!(client.attrs["oauth2_strict_redirect_uri"], ["true"]);
    // The server made the secret, and the answer does not have it.
    let secret = rsclient
        .idm_oauth2_rs_get_basic_secret("dir_wiki")
        .await
        .expect("Failed to get the secret")
        .expect("No secret");
    assert!(!created.html.contains(&secret) && !html.contains(&secret));

    // The least that a client needs.
    let phone = [
        ("display_name", "Phone App"),
        ("name", "dir_phone"),
        ("type", "public"),
        ("landing", "https://phone.example.com"),
    ];
    let created = admin.post(CREATE, &phone).await;
    let html = admin.page(&created.redirect).await;
    assert!(html.contains("is open to <b>nobody yet</b>") && !html.contains("Show secret"));
    assert!(html.contains("Can&#39;t receive the sign-in") && html.contains("Required"));
}

/// Access rules of the site that need an unlocked session to read people.
#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_directory_offers_to_unlock(rsclient: &KubidmClient) {
    const OFFER: &str = "You may see more here after you confirm that it's you.";
    const UNLOCK: &str = "href=\"/ui/unlock\" referrerpolicy=\"same-origin\"";
    const PEOPLE: &str = "/ui/admin/persons";
    const READER: &str = "dir_reader";

    login_idm_admin(rsclient).await;
    let plain = visitor(rsclient, PLAIN, &[]).await;
    let reader = visitor(rsclient, READER, &["idm_people_pii_read"]).await;
    visitor(rsclient, MANAGER, &[]).await;
    let person = |uuid: &str| format!("/ui/admin/person/{uuid}/view");
    let hidden = person(&person_uuid(rsclient, MANAGER).await);
    let missing = person("11111111-1111-4111-8111-111111111111");

    // No built-in rule is like this, so nobody gets an offer.
    for visitor in [&plain, &reader] {
        let html = visitor.page(PEOPLE).await;
        assert!(!html.contains(OFFER) && !html.contains(UNLOCK));
        assert!(!visitor.open(&missing).await.html.contains(UNLOCK));
    }
    assert!(reader.page(PEOPLE).await.contains(MANAGER));

    login_put_admin_idm_admins(rsclient).await;
    rsclient
        .idm_group_add_members("idm_access_control_admins", &[ADMIN_TEST_USER])
        .await
        .expect("Failed to add to the group");
    for rule in ["idm_acp_people_read", "idm_acp_people_pii_read"] {
        let rule = rsclient
            .idm_access_rule_get(rule)
            .await
            .expect("Failed to get the rule")
            .expect("No such rule");
        let conditions = AccessRuleConditions {
            require_reauth: true,
            ..rule.conditions.clone()
        };
        rsclient
            .idm_access_rule_set_conditions(&rule, &conditions, now())
            .await
            .expect("Failed to set the condition");
    }

    // The server records a session a moment after signing in. Until then it can't be unlocked, so
    // there is no offer.
    let mut html = reader.page(PEOPLE).await;
    for _ in 0..100 {
        if html.contains(OFFER) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        html = reader.page(PEOPLE).await;
    }

    // The list has nobody else, and offers to unlock. It does not say that there is somebody.
    assert!(html.contains(OFFER) && html.contains(UNLOCK));
    assert!(html.contains("You can see <b>1 person</b>"));
    assert!(html.contains(READER) && !html.contains(MANAGER) && !html.contains(PLAIN));

    // Searching for someone hidden is the same as for someone who does not exist.
    let main = |html: &str| html.split_once("<main").map(|(_, main)| main.to_string());
    let other = "dir_nobody_has_this";
    let found = reader.page(&format!("{PEOPLE}?q={MANAGER}")).await;
    let not_found = reader.page(&format!("{PEOPLE}?q={other}")).await;
    assert!(found.contains("Nobody matches") && found.contains(OFFER));
    assert_eq!(main(&found), main(&not_found.replace(other, MANAGER)));

    // So is the page of someone.
    let found = reader.open(&hidden).await;
    let not_found = reader.open(&missing).await;
    assert_eq!(found.status, StatusCode::NOT_FOUND);
    assert_eq!(not_found.status, StatusCode::NOT_FOUND);
    assert!(found.html.contains(OFFER) && !found.html.contains(MANAGER));
    assert!(main(&found.html).is_some());
    assert_eq!(main(&found.html), main(&not_found.html));

    // No offer where the rule is not about it, or not for them.
    assert!(!reader.page("/ui/admin/groups").await.contains(UNLOCK));
    for path in [PEOPLE, missing.as_str()] {
        assert!(!plain.open(path).await.html.contains(UNLOCK), "{path}");
    }

    // The offer does what it says.
    reader.unlock().await;
    let html = reader.page(PEOPLE).await;
    assert!(html.contains(MANAGER) && html.contains(PLAIN));
    assert!(!html.contains(OFFER) && !html.contains(UNLOCK));
    assert_eq!(reader.open(&hidden).await.status, StatusCode::OK);
    let html = reader.open(&missing).await.html;
    assert!(!html.contains(UNLOCK));
}
