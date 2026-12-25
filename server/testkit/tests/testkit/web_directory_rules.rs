//! Kubidm: the pages for the rules of dynamic groups: who reads and changes them, and what every
//! refusal of the server says there.

use super::web_directory::{group_uuid, login_idm_admin, person_uuid, visitor, Answer, Visitor};
use kubidm_client::{KubidmClient, StatusCode};
use kubidm_proto::constants::ATTR_DYNMEMBER;
use kubidmd_core::config::ServerRole;

const PLAIN: &str = "rule_plain";
const GROUP_ADMIN: &str = "rule_group_admin";
const RULE_ADMIN: &str = "rule_admin";
const STAFF: &str = "rule_staff";
const GROUP: &str = "rule_group";

/// A condition as the form sends it.
fn condition<'a>(test: &'a str, value: &'a str) -> [(&'a str, &'a str); 2] {
    [("test", test), ("value", value)]
}

/// A list with one condition.
fn list<'a>(test: &'a str, value: &'a str) -> [(&'a str, &'a str); 3] {
    [("who", "people"), ("test", test), ("value", value)]
}

fn json(rule: &str) -> [(&str, &str); 1] {
    [("json", rule)]
}

/// The members, without the domain.
async fn members(rsclient: &KubidmClient, group: &str) -> Vec<String> {
    let mut members: Vec<_> = rsclient
        .idm_group_get(group)
        .await
        .expect("Failed to get the group")
        .expect("No such group")
        .attrs
        .get(ATTR_DYNMEMBER)
        .into_iter()
        .flatten()
        .filter_map(|spn| spn.split('@').next().map(str::to_string))
        .collect();
    members.sort();
    members
}

async fn setup(rsclient: &KubidmClient) -> (Visitor, Visitor, Visitor) {
    login_idm_admin(rsclient).await;
    rsclient
        .idm_group_create(STAFF, None)
        .await
        .expect("Failed to create the group");
    let plain = visitor(rsclient, PLAIN, &[STAFF]).await;
    let group_admin = visitor(rsclient, GROUP_ADMIN, &["idm_group_admins"]).await;
    // Reading people is a right of its own.
    let rule_admin = visitor(
        rsclient,
        RULE_ADMIN,
        &[
            "idm_dyngroup_admins",
            "idm_group_admins",
            "idm_people_admins",
        ],
    )
    .await;
    (plain, group_admin, rule_admin)
}

fn refused(answer: &Answer, words: &[&str]) {
    assert_eq!(answer.retarget, "#form-refusal", "{}", answer.html);
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    for words in words {
        assert!(answer.html.contains(words), "{words}: {}", answer.html);
    }
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_directory_rule_by_role(rsclient: &KubidmClient) {
    let (plain, group_admin, rule_admin) = setup(rsclient).await;
    let form = [
        &[
            ("name", GROUP),
            ("description", "The staff"),
            ("who", "people"),
            ("join", "all"),
        ][..],
        &condition("in_group", STAFF),
    ]
    .concat();

    // Without the unlocked session nothing is written, and what was entered stays.
    let locked = rule_admin.page("/ui/admin/group/new/rule").await;
    assert!(locked.contains("first confirm that it's you"));
    let answer = rule_admin.post("/group/create_by_rule", &form).await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    assert!(answer.html.contains("Unlock in a new tab"));
    for visitor in [&plain, &group_admin, &rule_admin] {
        visitor.unlock().await;
    }

    // Managing groups is not enough: a rule decides who is in a group.
    for visitor in [&plain, &group_admin] {
        let html = visitor.page("/ui/admin/group/new/rule").await;
        assert!(html.contains("no right to add groups with a rule"));
        assert!(!html.contains("create_by_rule"));
        let html = visitor.page("/ui/admin/group/new").await;
        assert!(!html.contains("/ui/admin/group/new/rule"));
    }
    let answer = group_admin.post("/group/create_by_rule", &form).await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    assert!(answer.html.contains("have the right to decide the members"));
    // They learn nothing about groups that they can't see.
    let answer = plain.post("/group/create_by_rule", &form).await;
    assert!(answer.html.contains("No group has this name."));
    // Another site can't send it.
    let answer = rule_admin.forge("/group/create_by_rule", &form).await;
    assert_ne!(answer.status, StatusCode::OK);
    assert_eq!(rsclient.idm_group_get(GROUP).await.expect("get"), None);

    let html = rule_admin.page("/ui/admin/group/new").await;
    assert!(html.contains("/ui/admin/group/new/rule"));
    let answer = rule_admin.post("/group/create_by_rule", &form).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.html);
    let uuid = group_uuid(rsclient, GROUP).await;
    let view = format!("/ui/admin/group/{uuid}/view");
    assert_eq!(answer.redirect, format!("{view}?done=added"));
    assert_eq!(members(rsclient, GROUP).await, [PLAIN]);

    let html = rule_admin.page(&format!("{view}?done=added")).await;
    for words in [
        "Its rule decides who is in it.",
        "The staff",
        "Is a person",
        "directly or through another group",
        // The rule has the UUID, and the page the name.
        &format!(">{STAFF}</a>"),
        &format!("/ui/admin/group/{uuid}/rule"),
    ] {
        assert!(html.contains(words), "{words}");
    }
    let edit = format!("/ui/admin/group/{uuid}/rule");
    let html = rule_admin.page(&edit).await;
    assert!(html.contains(&format!("value=\"{STAFF}\"")));

    // A group admin sees that there is a rule, and not what it says.
    let html = group_admin.page(&view).await;
    assert!(html.contains("no right to read the rule"));
    assert!(!html.contains(&edit));
    let html = group_admin.page(&edit).await;
    assert!(!html.contains(STAFF) && !html.contains("Save rule"));
    let path = format!("/group/{uuid}/rule");
    let change = list("not_in_group", STAFF);
    let answer = group_admin.post(&path, &change).await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    assert_eq!(members(rsclient, GROUP).await, [PLAIN]);
    let missing = plain.open(&edit).await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);

    // The buttons in the form write nothing.
    let answer = rule_admin
        .post(&path, &[&change[..], &[("action", "add")]].concat())
        .await;
    assert_eq!(answer.html.matches("name=\"test\"").count(), 2);
    let answer = rule_admin
        .post(&path, &[&change[..], &[("action", "switch")]].concat())
        .await;
    assert!(answer.html.contains("andnot"), "{}", answer.html);
    let staff = group_uuid(rsclient, STAFF).await;
    assert!(answer.html.contains(&staff));
    assert_eq!(members(rsclient, GROUP).await, [PLAIN]);

    let answer = rule_admin
        .post(
            &path,
            &[&change[..], &condition("name_contains", "rule_")].concat(),
        )
        .await;
    assert_eq!(answer.redirect, format!("{view}?done=saved"));
    assert_eq!(members(rsclient, GROUP).await, [RULE_ADMIN, GROUP_ADMIN]);

    // Nobody matches. Only who can read the rule is told so.
    let answer = rule_admin
        .post(&path, &list("name_contains", "nobody_has_this"))
        .await;
    assert_eq!(answer.redirect, format!("{view}?done=saved"));
    let nobody = "Nobody matches the rule now.";
    assert!(rule_admin.page(&view).await.contains(nobody));
    let html = group_admin.page(&view).await;
    assert!(html.contains("so this page can't say why nobody is in it."));
    assert!(!html.contains(nobody));

    // By default idm_admin can't read who is in which group for every account.
    let staff_only = format!("{{\"eq\":[\"memberof\",\"{STAFF}\"]}}");
    let refusal = rsclient.idm_group_set_rule(GROUP, &staff_only).await;
    let refusal = format!("{:?}", refusal.expect_err("idm_admin wrote the rule"));
    assert!(refusal.contains("memberof"), "{refusal}");

    // Nobody changes the rule of a built-in group.
    let builtin = group_uuid(rsclient, "idm_all_persons").await;
    let html = rule_admin
        .page(&format!("/ui/admin/group/{builtin}/view"))
        .await;
    assert!(!html.contains(&format!("/ui/admin/group/{builtin}/rule")));
    let answer = rule_admin
        .post(&format!("/group/{builtin}/rule"), &change)
        .await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN);
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_directory_rule_refusals(rsclient: &KubidmClient) {
    let (_, _, admin) = setup(rsclient).await;
    admin.unlock().await;
    let create = "/group/create_by_rule";
    let named =
        |name, rule: &[(&'static str, &'static str)]| [&[("name", name)][..], rule].concat();

    // Problems of one field, with the form.
    for (form, words) in [
        (named(" ", &list("in_group", STAFF)), "Enter a name."),
        (
            named(STAFF, &list("in_group", STAFF)),
            "Another entry already uses",
        ),
        (
            named("Not a name!", &list("in_group", STAFF)),
            "be the name of a group",
        ),
        (
            named(GROUP, &list("in_group", "")),
            "or remove this condition.",
        ),
        (
            named(GROUP, &list("mail_contains", " ")),
            "or remove this condition.",
        ),
        (
            named(GROUP, &list("in_group", PLAIN)),
            "No group has this name.",
        ),
        (named(GROUP, &json("{")), "be read as a rule"),
    ] {
        let answer = admin.post(create, &form).await;
        assert_eq!(answer.status, StatusCode::OK);
        assert!(answer.html.contains(words), "{words}: {}", answer.html);
        assert!(answer.redirect.is_empty());
    }

    let long = format!(
        "{{\"or\":[{}]}}",
        vec!["{\"eq\":[\"name\",\"a\"]}"; 200].join(",")
    );
    for (rule, words) in [
        (
            "{\"eq\":[\"primary_credential\",\"a\"]}",
            &["ask for primary_credential."][..],
        ),
        (
            "{\"pres\":\"memberof\"}",
            &["in any group at all.", "Name the groups that count."],
        ),
        (&long, &["This rule is too long.", "at most 128 parts"]),
        (
            "{\"eq\":[\"memberof\",\"rule_nobody\"]}",
            &["names a group that is not there."],
        ),
        (
            "{\"pres\":\"no_such_attribute\"}",
            &["ask for no_such_attribute."],
        ),
    ] {
        let form = [&[("name", GROUP)][..], &json(rule)].concat();
        refused(&admin.post(create, &form).await, words);
    }
    assert_eq!(rsclient.idm_group_get(GROUP).await.expect("get"), None);

    // Someone who can't read people can't find out about them with a rule.
    let blind = visitor(rsclient, "rule_blind", &["idm_dyngroup_admins"]).await;
    blind.unlock().await;
    let form = named(GROUP, &list("mail_contains", "@"));
    let html = [&form[..], &json("{\"eq\":[\"name\",\"rule_plain\"]}")].concat();
    refused(
        &blind.post(create, &html).await,
        &["asks for something that your account", "read name on"],
    );

    // Through relations with other groups.
    let answer = admin
        .post(create, &named(GROUP, &list("in_group", STAFF)))
        .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.html);
    let uuid = group_uuid(rsclient, GROUP).await;
    let itself = list("in_group", GROUP);
    refused(
        &admin.post(&format!("/group/{uuid}/rule"), &itself).await,
        &["ask for the members that it decides itself."],
    );
    let builtin = group_uuid(rsclient, "idm_people_self_name_write").await;
    let staff = group_uuid(rsclient, STAFF).await;
    for (group, words) in [
        (&builtin, "with a rule can&#39;t be in a built-in group."),
        (&staff, "ask for the members that it decides itself."),
    ] {
        let answer = admin
            .post(&format!("/group/{group}/add_member"), &[("member", GROUP)])
            .await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST);
        assert!(answer.html.contains(words), "{words}: {}", answer.html);
    }
    // A group that a rule asks for stays.
    let answer = admin.post(&format!("/group/{staff}/remove"), &[]).await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert!(answer
        .html
        .contains("The rule of another group asks for this group"));
    assert!(answer.html.contains(GROUP));
    // The rule has the UUID, so the group can get another name.
    let answer = admin
        .post(&format!("/group/{staff}"), &[("name", "rule_crew")])
        .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.html);
    let html = admin.page(&format!("/ui/admin/group/{uuid}/view")).await;
    assert!(html.contains(">rule_crew</a>"));
    assert_eq!(members(rsclient, GROUP).await, [PLAIN]);
}

/// Nothing that was left empty, or that the form can't show, becomes a rule for everyone.
#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_directory_rule_never_for_everyone(rsclient: &KubidmClient) {
    let (_, _, admin) = setup(rsclient).await;
    admin.unlock().await;
    let create = "/group/create_by_rule";
    let empty_or = json("{\"and\":[{\"eq\":[\"class\",\"person\"]},{\"or\":[]}]}");
    let switch = ("action", "switch");
    let name = ("name", GROUP);

    let answer = admin.post(create, &[name, empty_or[0], switch]).await;
    assert!(answer.html.contains("show all of this rule"));
    assert!(answer.html.contains("name=\"json\""));
    let answer = admin.post(create, &[name, empty_or[0]]).await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);

    // The untouched form gives an empty field, which can't be saved.
    let answer = admin
        .post(
            create,
            &[&[name, switch][..], &list("in_group", "")].concat(),
        )
        .await;
    assert!(answer.html.contains("name=\"json\"") && !answer.html.contains("person"));
    let answer = admin.post(create, &[name, ("json", "")]).await;
    assert!(answer.html.contains("Enter a rule."));
    // More than that is not dropped.
    for conditions in [
        &list("not_in_group", "")[..],
        &[&list("in_group", "")[..], &condition("in_group", "")].concat(),
    ] {
        let answer = admin
            .post(create, &[&[name, switch][..], conditions].concat())
            .await;
        assert!(answer.html.contains("or remove this condition."));
        assert!(!answer.html.contains("name=\"json\""));
    }
    // A form with something missing.
    for form in [
        &[name][..],
        &[name, ("who", "people"), ("test", "in_group")],
    ] {
        let answer = admin.post(create, form).await;
        assert_eq!(answer.status, StatusCode::INTERNAL_SERVER_ERROR);
    }
    assert_eq!(rsclient.idm_group_get(GROUP).await.expect("get"), None);
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_directory_rule_without_someone(rsclient: &KubidmClient) {
    let (_, _, admin) = setup(rsclient).await;
    admin.unlock().await;
    let gone = person_uuid(rsclient, PLAIN).await;
    let rule = format!("{{\"and\":[{{\"cnt\":[\"name\",\"rule_\"]}},{{\"eq\":[\"class\",\"person\"]}},{{\"andnot\":{{\"eq\":[\"uuid\",\"{gone}\"]}}}}]}}");
    let answer = admin
        .post("/group/create_by_rule", &[("name", GROUP), ("json", &rule)])
        .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.html);
    let others = [RULE_ADMIN, GROUP_ADMIN];
    assert_eq!(members(rsclient, GROUP).await, others);
    rsclient
        .idm_person_account_delete(PLAIN)
        .await
        .expect("Failed to delete");
    assert_eq!(members(rsclient, GROUP).await, others);
    let uuid = group_uuid(rsclient, GROUP).await;
    let html = admin.page(&format!("/ui/admin/group/{uuid}/view")).await;
    assert!(html.contains("so this part excludes nobody."));
    assert!(!html.contains("matches nobody"));
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_directory_rule_limit(rsclient: &KubidmClient) {
    let (_, _, admin) = setup(rsclient).await;
    admin.unlock().await;
    let rule = "{\"eq\":[\"name\",\"nobody_has_this\"]}";
    for at in 0..=100 {
        let name = format!("rule_limit_{at}");
        let answer = admin
            .post("/group/create_by_rule", &[("name", &name), ("json", rule)])
            .await;
        if at < 100 {
            assert_eq!(answer.status, StatusCode::OK, "{at}: {}", answer.html);
        } else {
            refused(&answer, &["already 100 groups with a rule"]);
        }
    }
}
