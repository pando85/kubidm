//! Kubidm: the pages for people and groups: who sees and changes what, and what a refusal says.

use kubidm_client::{http::header, KubidmClient, StatusCode};
use kubidm_proto::v1::{ApprovalOperationType, ApprovalPattern, ApprovalPolicyCreateRequest};
use kubidmd_core::config::ServerRole;
use kubidmd_testkit::{
    ADMIN_TEST_PASSWORD, ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD, IDM_ADMIN_TEST_USER,
    NOT_ADMIN_TEST_PASSWORD,
};

const PLAIN: &str = "dir_plain";
const PEOPLE_ADMIN: &str = "dir_people_admin";
const GROUP_ADMIN: &str = "dir_group_admin";
const MANAGER: &str = "dir_manager";
const SERVICE_DESK: &str = "dir_service_desk";
const SYSTEM_ADMIN: &str = "dir_system_admin";
const GROUP: &str = "dir_group";
const HP_GROUP: &str = "dir_hp_group";

const EVIL: &str = r#""><script>alert(1)</script>"#;

struct Answer {
    status: StatusCode,
    retarget: String,
    redirect: String,
    html: String,
}

struct Visitor {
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
            html: response.text().await.expect("Failed to read"),
        }
    }

    async fn open(&self, path: &str) -> Answer {
        let url = self.session.make_url(path);
        let request = self.browser.get(url).header(header::ACCEPT, "text/html");
        self.send(request).await
    }

    async fn page(&self, path: &str) -> String {
        let answer = self.open(path).await;
        assert_eq!(answer.status, StatusCode::OK, "{path}");
        answer.html
    }

    async fn post(&self, path: &str, form: &[(&str, &str)]) -> Answer {
        let url = self.session.make_url(&format!("/ui/api/admin{path}"));
        let request = self.browser.post(url).header("HX-Request", "true");
        self.send(request.form(form)).await
    }

    /// Confirm that it is them. Until then, a session can only read.
    async fn unlock(&self) {
        self.session
            .reauth_simple_password(NOT_ADMIN_TEST_PASSWORD)
            .await
            .expect("Failed to reauth");
    }
}

async fn login(rsclient: &KubidmClient, id: &str, password: &str) -> Visitor {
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
async fn visitor(rsclient: &KubidmClient, id: &str, groups: &[&str]) -> Visitor {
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

async fn person_uuid(rsclient: &KubidmClient, id: &str) -> String {
    rsclient
        .idm_person_account_get(id)
        .await
        .expect("Failed to get the person")
        .expect("No such person")
        .attrs["uuid"][0]
        .clone()
}

async fn group_uuid(rsclient: &KubidmClient, id: &str) -> String {
    rsclient
        .idm_group_get(id)
        .await
        .expect("Failed to get the group")
        .expect("No such group")
        .attrs["uuid"][0]
        .clone()
}

async fn login_idm_admin(rsclient: &KubidmClient) {
    rsclient
        .auth_simple_password(IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to login as idm_admin");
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
    service_desk.unlock().await;
    let html = service_desk.page(&person).await;
    assert!(html.contains(PLAIN));
    assert!(!html.contains("deleteModal") && !html.contains("href=\"/ui/unlock\""));

    system_admin.unlock().await;
    let html = system_admin.page(&person).await;
    assert!(html.contains("deleteModal") && html.contains(&group));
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
        .browser
        .post(admin.session.make_url("/ui/api/admin/group/create"))
        .form(&[("name", "dir_forged")]);
    let forged = admin.send(forged).await;
    assert_eq!(forged.status, StatusCode::FORBIDDEN);
    let html = admin.page("/ui/admin/groups?q=dir_forged").await;
    assert!(html.contains("No group matches"));

    // Add a person. Errors keep what was entered.
    let form = [("name", "dir_ada"), ("display_name", EVIL)];
    let added = admin.post("/person/create", &form).await;
    let (path, _) = added.redirect.split_once('?').expect("No redirect");
    assert_eq!(added.redirect, format!("{path}?done=added"));
    let html = admin.page(&added.redirect).await;
    assert!(html.contains("create-reset-token dir_ada"));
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
    assert!(!is_member(rsclient, HP_GROUP, PLAIN).await);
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
