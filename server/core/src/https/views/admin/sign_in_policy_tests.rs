use super::*;
use crate::https::views::admin::example::{
    assert_read_only, navbar, now, read_only_navbar, reference, sign_in_policy, texts, EVIL,
};
use kubidmd_lib::server::directory::DirectoryKind;

fn view(detail: DirectorySignInPolicyDetail, privileged: bool, done: Option<Done>) -> PolicyView {
    let page = PolicyPage {
        detail,
        privileged,
        done,
        now: now(),
    };
    PolicyView {
        navbar_ctx: navbar(Page::SignInPolicy(page.name().to_string()))
            .say(|band| page.sentence(band)),
        page,
    }
}

fn html(detail: DirectorySignInPolicyDetail) -> String {
    view(detail, true, None).render().expect("render")
}

fn list_html(policies: &[DirectorySignInPolicy], may_create: bool, query: &str) -> String {
    PoliciesView {
        navbar_ctx: navbar(Page::SignInPolicies).say(|band| list_sentence(band, policies)),
        rows: policies
            .iter()
            .filter(|policy| matches(policy, query))
            .map(Row::new)
            .collect(),
        query: query.to_string(),
        may_create,
        may_see_more_unlocked: false,
        done: None,
    }
    .render()
    .expect("render")
}

#[test]
fn a_policy_is_in_one_sentence() {
    let page = html(sign_in_policy(true));
    assert!(
        page.contains(
            "To sign in to wiki, members of team need a passkey, a sign-in at most 1 hour ago, a connection from 10.0.0.0/8 or 2001:db8::/32 and the right time (mon-fri 08:00-18:00 UTC)."
        ),
        "{page}"
    );
    // The app and the group lead to their pages.
    assert!(page.contains(r#">wiki</a>"#) && page.contains(r#">team</a>"#));

    let mut for_all = sign_in_policy(false);
    for_all.shown.groups.clear();
    for_all.shown.settings = SignInPolicySettings {
        groups: BTreeSet::new(),
        max_auth_age: None,
        networks: BTreeSet::new(),
        windows: BTreeSet::new(),
        ..for_all.shown.settings
    };
    let page = html(for_all.clone());
    assert!(page.contains("To sign in to wiki, everyone needs a passkey."));
    assert!(page.contains("Any network") && page.contains("Any time"));

    for_all.shown.settings.minimum = None;
    assert!(html(for_all.clone()).contains("everyone needs nothing more than without this policy."));

    for_all.shown.clients.clear();
    for_all.shown.settings.clients.clear();
    let page = html(for_all);
    assert!(page.contains("No app uses this policy."));
    assert!(page.contains("is for no app, so it does nothing") && page.contains("For no app"));
}

#[test]
fn a_policy_that_reports_says_where_to_look_first() {
    let page = html(sign_in_policy(true));
    assert!(page.contains("only reports, and refuses nobody"));
    assert!(page.contains(r#"id="policy-trial""#) && page.contains("sign-in policy decision"));
    assert!(page.contains(r##"data-bs-target="#enforceModal""##));
    assert!(!page.contains(r##"data-bs-target="#reportModal""##));
    assert!(page.contains(
        r#"hx-post="/ui/api/admin/sign_in_policy/00000000-0000-0000-0000-000000000051/enforce""#
    ));
    // `admin.js` takes `removeModal` for the question on the page of a group.
    assert!(page.contains(r#"id="deleteModal""#) && !page.contains("removeModal"));
    // Each of the two forms has what the reader saw.
    assert_eq!(page.matches(r#"name="seen" value="5ee4""#).count(), 2);

    let page = html(sign_in_policy(false));
    assert!(page.contains("refuses sign-ins that don&#39;t meet it"));
    assert!(!page.contains(r#"id="policy-trial""#));
    assert!(!page.contains(r##"data-bs-target="#enforceModal""##));
    assert!(page.contains(r##"data-bs-target="#reportModal""##));
    assert!(page.contains("Sign-ins to wiki that it refuses now get through"));
}

#[test]
fn the_question_before_enforcing_says_what_follows() {
    const DELETED: &str = "If all these groups are deleted, the policy is for everyone.";
    let question = |detail: DirectorySignInPolicyDetail| {
        let page = view(detail, true, None).page;
        let enforce = page.actions().into_iter().next().expect("an action");
        assert_eq!(enforce.id, "enforce");
        enforce.words.join("\n")
    };
    let words = question(sign_in_policy(true));
    assert!(words.contains("can't sign in to wiki any more."), "{words}");
    assert!(words.contains("signed in to these apps already"), "{words}");
    assert!(words.contains(&format!("It is for members of team. {DELETED}")));

    let mut detail = sign_in_policy(true);
    detail.shown.groups.clear();
    detail.shown.settings = SignInPolicySettings {
        groups: BTreeSet::new(),
        minimum: None,
        networks: BTreeSet::new(),
        windows: BTreeSet::new(),
        ..detail.shown.settings
    };
    // Only how long ago they signed in.
    let words = question(detail.clone());
    assert!(words.contains("can't sign in to wiki any more."), "{words}");
    assert!(!words.contains("signed in"), "{words}");
    assert!(!words.contains(DELETED), "{words}");

    detail.shown.settings.max_auth_age = None;
    let words = question(detail);
    assert!(words.contains("It asks for nothing yet"), "{words}");
    assert!(!words.contains("any more"), "{words}");
}

#[test]
fn who_could_not_sign_in_is_said_before() {
    let warnings = |detail: &DirectorySignInPolicyDetail| {
        warnings_of(&detail.shown.settings, detail, now()).join("\n")
    };
    let has = |detail: &DirectorySignInPolicyDetail, words: &str| warnings(detail).contains(words);

    let mut detail = sign_in_policy(true);
    assert!(has(&detail, "Whoever has no passkey"));
    for absent in ["for you too", "This server sees you", "It is 22 December"] {
        assert!(!has(&detail, absent), "{absent}");
    }

    // The reader is in the group, comes from another network, and it is the wrong time.
    detail
        .reader_groups
        .clone_from(&detail.shown.settings.groups);
    detail.reader_address = Some([192, 0, 2, 7].into());
    detail.shown.settings.windows = texts(&["sat 08:00-18:00"]);
    assert!(has(&detail, "You are in one of these groups"));
    assert!(has(&detail, "This server sees you at 192.0.2.7"));
    assert!(has(&detail, "http_client_address_info"));
    assert!(has(&detail, "It is 22 December 2026, 15:04 UTC now"));
    let page = html(detail.clone());
    assert!(page.contains(r#"id="enforce-warnings""#));
    // Each one has a bullet.
    assert!(page.contains(r#"<ul class="k-warnings"><li>You are in one of these groups"#));

    detail.shown.settings.groups.clear();
    assert!(has(&detail, "This is for everyone, and for you too."));

    // It asks for nothing, or is for no app: nobody is refused.
    let nothing = SignInPolicySettings {
        clients: detail.shown.settings.clients.clone(),
        ..SignInPolicySettings::default()
    };
    assert!(warnings_of(&nothing, &detail, now()).is_empty());
    detail.shown.settings.clients.clear();
    assert!(warnings(&detail).is_empty());
}

#[test]
fn a_value_that_the_server_cannot_read_refuses_everyone() {
    for break_it in [
        |settings: &mut SignInPolicySettings| settings.networks = texts(&["the office"]),
        |settings: &mut SignInPolicySettings| settings.windows = texts(&["in the morning"]),
        |settings: &mut SignInPolicySettings| settings.max_auth_age = Some(0),
        |settings: &mut SignInPolicySettings| settings.minimum = Some(CredentialType::External),
    ] {
        let mut detail = sign_in_policy(false);
        break_it(&mut detail.shown.settings);
        let page = html(detail.clone());
        assert!(page.contains(r#"id="policy-broken""#));
        assert!(page.contains("refuses every sign-in") && page.contains("Refuses everyone"));

        detail.shown.report_only = true;
        let page = html(detail);
        assert!(page.contains("only reports") && page.contains("so nobody that it is for"));
    }
    assert!(!html(sign_in_policy(false)).contains(r#"id="policy-broken""#));
}

#[test]
fn only_who_may_change_it_gets_the_buttons() {
    let page = view(sign_in_policy(true), false, None)
        .render()
        .expect("render");
    assert!(page.contains("/ui/unlock") && !page.contains("hx-post"));
    assert!(!page.contains(r#"id="policy-change""#));

    let mut stranger = sign_in_policy(true);
    stranger.may_change = false;
    stranger.change_now = false;
    stranger.may_delete = false;
    stranger.delete_now = false;
    let page = html(stranger);
    assert!(page.contains("Your account has no right to change this policy."));
    assert!(!page.contains("/ui/unlock") && !page.contains("hx-post"));

    let locked = PolicyView {
        navbar_ctx: read_only_navbar(Page::SignInPolicy("wiki_from_the_office".to_string())),
        ..view(sign_in_policy(true), false, None)
    };
    assert_read_only(&locked.render().expect("render"));
}

#[test]
fn what_was_done_is_said_on_the_page() {
    for (report_only, done, words) in [
        (true, Done::Added, "It only reports for now."),
        (true, Done::Saved, "Saved. The policy only reports."),
        (false, Done::Saved, "Saved. The policy refuses sign-ins"),
    ] {
        let page = view(sign_in_policy(report_only), true, Some(done));
        assert!(page.render().expect("render").contains(words), "{words}");
    }
}

#[test]
fn the_list_has_what_each_policy_needs() {
    let first = sign_in_policy(true).shown;
    let second = DirectorySignInPolicy {
        uuid: Uuid::from_u128(0x52),
        settings: SignInPolicySettings {
            name: "chat_all".to_string(),
            clients: BTreeSet::from([Uuid::from_u128(0xa2)]),
            minimum: Some(CredentialType::Mfa),
            ..SignInPolicySettings::default()
        },
        clients: vec![reference(DirectoryKind::Clients, 0xa2, "chat")],
        groups: Vec::new(),
        report_only: false,
    };
    let all = [second, first];
    let page = list_html(&all, true, "");
    assert!(page.contains("<b>2 sign-in policies</b>"));
    assert!(page.contains("One of them only reports, and refuses nobody."));
    assert!(
        page.contains("Everyone") && page.contains("Enforced") && page.contains("Only reports")
    );
    assert!(page.contains("A password with a second factor, or something stronger"));
    assert!(page.contains("/ui/admin/sign_in_policy/new"));

    // The app, the group and the description count too.
    for (query, found) in [
        ("WIKI", 1),
        ("team", 1),
        ("office", 1),
        ("a", 2),
        ("mail", 0),
    ] {
        let page = list_html(&all, false, query);
        assert_eq!(page.matches(r#"class="k-cover""#).count(), found, "{query}");
        assert!(!page.contains("/ui/admin/sign_in_policy/new"));
    }
    assert!(list_html(&all, false, "mail").contains("No sign-in policy matches"));
    assert!(list_html(&[], false, "").contains("has no right to read them"));
    assert!(list_html(&[], true, "").contains("with any credential"));
}

#[test]
fn names_are_text_and_not_markup() {
    let mut detail = sign_in_policy(true);
    detail.shown.settings.name = EVIL.to_string();
    detail.shown.settings.description = Some(EVIL.to_string());
    detail.shown.settings.networks = texts(&[EVIL]);
    detail.shown.settings.windows = texts(&[EVIL]);
    for entry in detail
        .shown
        .clients
        .iter_mut()
        .chain(&mut detail.shown.groups)
    {
        entry.name = EVIL.to_string();
    }
    assert!(!html(detail.clone()).contains("<script>alert"));
    assert!(!list_html(&[detail.shown], true, EVIL).contains("<script>alert"));
    assert_eq!(
        path_of_new_for("a/../b?c"),
        "/ui/admin/sign_in_policy/for/a%2F..%2Fb%3Fc"
    );
}

#[test]
fn a_missing_policy_does_not_say_whether_it_is_there() {
    let page = MissingView {
        navbar_ctx: navbar(Page::SignInPolicies),
        may_see_more_unlocked: false,
    };
    let page = page.render().expect("render");
    assert!(page.contains("It may have been deleted") && page.contains("no right to see it"));
}
