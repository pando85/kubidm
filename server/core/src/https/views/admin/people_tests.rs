use super::*;
use crate::https::views::admin::example::{
    assert_read_only, day_at, navbar, now, read_only_navbar, record, reference, EVIL,
};
use kubidmd_lib::server::directory::{DirectoryRights, DirectoryTerm};
use time::Month;

fn person(rights: DirectoryRights) -> DirectoryRecord {
    let groups = DirectoryKind::Groups;
    DirectoryRecord {
        groups: Some(vec![
            reference(groups, 2, "all_staff"),
            reference(groups, 3, "vpn_users"),
        ]),
        terms: BTreeMap::from([
            (Uuid::from_u128(2), DirectoryTerm::Lasting),
            (
                Uuid::from_u128(3),
                DirectoryTerm::Until(day_at(2027, Month::January, 5, (23, 59, 59))),
            ),
        ]),
        rights,
        ..record(1, "jonas")
    }
}

fn page(person: DirectoryRecord, privileged: bool, may_add_to_groups: bool) -> PersonPage {
    PersonPage {
        name: shown_name(&person),
        person,
        privileged,
        may_add_to_groups,
        sign_in: None,
        now: now(),
    }
}

fn html(page: PersonPage, done: Option<Done>) -> String {
    PersonView {
        navbar_ctx: navbar(Page::Person(page.name.clone())).say(|band| page.sentence(band)),
        page,
        neighbours: None,
        done,
    }
    .render()
    .expect("render")
}

fn all_rights() -> DirectoryRights {
    DirectoryRights {
        delete: true,
        reset_credentials: true,
        ..DirectoryRights::default()
    }
}

const ACTIONS: [&str; 3] = ["/reset_link", "/add_group", "deleteModal"];

#[test]
fn actions_by_rights() {
    // Nothing without the rights, and nothing to unlock for.
    for privileged in [false, true] {
        let html = html(
            page(person(DirectoryRights::default()), privileged, false),
            None,
        );
        assert!(!html.contains("/ui/unlock"), "{html}");
        assert!(!html.contains("hx-post"), "{html}");
    }

    // Before confirming that it is them, the way to do so and no action.
    for (rights, may_add) in [
        (all_rights(), true),
        (DirectoryRights::default(), true),
        (
            DirectoryRights {
                reset_credentials: true,
                ..DirectoryRights::default()
            },
            false,
        ),
    ] {
        let html = html(page(person(rights), false, may_add), None);
        assert!(html.contains("href=\"/ui/unlock\""), "{html}");
        assert!(!html.contains("hx-post"), "{html}");
    }

    let html_all = html(page(person(all_rights()), true, true), None);
    for action in ACTIONS {
        assert!(html_all.contains(action), "{action}");
    }
    assert!(
        html_all.contains("It can be opened for 1 hour, or until somebody saves a change with it.")
    );
    assert!(html_all.contains("min=\"2026-12-22\""));

    // Each on its own.
    let only_reset = DirectoryRights {
        reset_credentials: true,
        ..DirectoryRights::default()
    };
    let html_reset = html(page(person(only_reset), true, false), None);
    assert!(html_reset.contains("/reset_link"));
    assert!(!html_reset.contains("/add_group") && !html_reset.contains("deleteModal"));
    let html_groups = html(page(person(DirectoryRights::default()), true, true), None);
    assert!(html_groups.contains("/add_group"));
    assert!(!html_groups.contains("/reset_link") && !html_groups.contains("<aside"));

    // Without the list of groups there is no place for the answer.
    let hidden = DirectoryRecord {
        groups: None,
        ..person(DirectoryRights::default())
    };
    let html_hidden = html(page(hidden, true, true), None);
    assert!(!html_hidden.contains("groupModal"));
}

#[test]
fn groups_and_their_ends() {
    let html_some = html(page(person(DirectoryRights::default()), true, false), None);
    assert!(html_some.contains("belongs to <b>2 groups</b>"));
    assert!(html_some.contains("<p>One membership ends on 5 January 2027.</p>"));
    assert!(html_some.contains("No end date"));
    assert!(html_some.contains("Until 5 January 2027</span>"));

    // Nothing is said about a membership that the reader can't look up.
    let unknown = DirectoryRecord {
        terms: BTreeMap::new(),
        ..person(DirectoryRights::default())
    };
    let html_unknown = html(page(unknown, true, false), None);
    assert!(!html_unknown.contains("No end date") && !html_unknown.contains("Until "));

    let alone = DirectoryRecord {
        groups: Some(Vec::new()),
        terms: BTreeMap::new(),
        ..person(DirectoryRights::default())
    };
    let html_alone = html(page(alone, true, true), None);
    assert!(html_alone.contains("jonas is in no group"));
    assert!(html_alone.contains("data-bs-target=\"#groupModal\""));
}

#[test]
fn a_new_person_needs_a_link() {
    let words = "Create it on this page and send it to them.";
    let html_all = html(page(person(all_rights()), true, true), Some(Done::Added));
    assert!(html_all.contains(words));
    let html_none = html(
        page(person(DirectoryRights::default()), true, true),
        Some(Done::Added),
    );
    assert!(html_none.contains("has an account now") && !html_none.contains(words));
}

#[test]
fn reset_link_is_shown_with_its_risk() {
    let link = "https://idm.example.com/ui/reset?token=abcde-fghij";
    let html = ResetLinkView {
        name: "Jonas Okafor".to_string(),
        link: link.to_string(),
        until: at(now()),
    }
    .render()
    .expect("render");
    // As text only. An address would end up in the history of the browser.
    assert_eq!(html.matches("abcde-fghij").count(), 1, "{html}");
    assert!(!html.contains("href=") && !html.contains("hx-"), "{html}");
    assert!(html
        .contains("It can be opened until 22 December 2026, 15:04 UTC, or until somebody saves"));
    assert!(html.contains("It ends sooner if you may no longer reset this account."));
    assert!(html.contains("Send it only to Jonas Okafor."));
    assert!(html.contains("Anyone who has this link can take over the account."));
    assert!(html.contains("data-copy=\"reset-link\"") && html.contains("id=\"reset-link\""));
    assert!(html.contains("tabindex=\"-1\" autofocus"));
}

#[test]
fn names_are_escaped() {
    let mut evil = person(all_rights());
    evil.row.displayname = Some(EVIL.to_string());
    evil.groups = Some(vec![reference(DirectoryKind::Groups, 3, EVIL)]);
    let evil = page(evil, true, true);
    let band = evil.sentence(Band::new(
        &kubidmd_lib::server::DomainInfo::new_test().read(),
    ));
    let link = ResetLinkView {
        name: EVIL.to_string(),
        link: EVIL.to_string(),
        until: EVIL.to_string(),
    }
    .render()
    .expect("render");
    let whole = html(evil, Some(Done::Added));
    let mut again = person(all_rights());
    again.groups = Some(vec![reference(DirectoryKind::Groups, 3, EVIL)]);
    let changed = GroupsChangedView {
        band,
        page: page(again, true, true),
        changed: EVIL.to_string(),
    }
    .render()
    .expect("render");
    // The words about deleting the person count the groups too.
    let loses = "<span data-loses>1 group and every app</span>";
    assert_eq!(whole.matches(loses).count(), 2);
    assert!(changed.contains("innerHTML:[data-loses]\">1 group and every app</div>"));
    for html in [whole, changed, link] {
        assert!(!html.contains("<script>alert"), "{html}");
        assert!(html.contains("&#60;script&#62;alert(1)"), "{html}");
    }
}

/// Another system signed them in, and the session can't be unlocked.
#[test]
fn a_session_that_can_only_read_has_no_way_to_unlock() {
    let page = page(person(all_rights()), false, true);
    let view = PersonView {
        navbar_ctx: read_only_navbar(Page::Person(page.name.clone())),
        page,
        neighbours: None,
        done: None,
    };
    assert_read_only(&view.render().expect("render"));
}

fn with_link(link: Option<DirectoryLink>, rights: bool) -> DirectoryPersonLink {
    let is_linked = link.is_some();
    DirectoryPersonLink {
        link,
        may_link: rights && !is_linked,
        link_now: rights && !is_linked,
        may_unlink: rights && is_linked,
        unlink_now: rights && is_linked,
        targets: if rights && !is_linked {
            vec![DirectoryLinkTarget {
                uuid: Uuid::from_u128(0x3a61),
                name: "example_idp".to_string(),
            }]
        } else {
            Vec::new()
        },
    }
}

fn a_link() -> DirectoryLink {
    DirectoryLink {
        id: Uuid::from_u128(0x71),
        provider: Uuid::from_u128(0x3a61),
        provider_name: "example_idp".to_string(),
        opens: false,
        login_name: "jonas@example.com".to_string(),
        subject: "248289761001".to_string(),
    }
}

/// The page of somebody who can read links, without any other right.
fn link_page(sign_in: DirectoryPersonLink, privileged: bool) -> PersonPage {
    PersonPage {
        sign_in: Some(sign_in),
        ..page(person(DirectoryRights::default()), privileged, false)
    }
}

#[test]
fn a_person_without_a_link_can_be_linked() {
    let shown = html(link_page(with_link(None, true), true), None);
    assert!(shown.contains("No identity provider. jonas signs in with credentials of this server."));
    assert!(shown
        .contains(r#"hx-post="/ui/api/admin/person/00000000-0000-0000-0000-000000000001/link""#));
    assert!(shown
        .contains(r#"<option value="00000000-0000-0000-0000-000000003a61">example_idp</option>"#));
    assert!(!shown.contains("Choose one") && !shown.contains("unlinkModal"));

    // With more than one, nothing is chosen for them.
    let mut two = with_link(None, true);
    two.targets.push(DirectoryLinkTarget {
        uuid: Uuid::from_u128(0x62),
        name: "other_idp".to_string(),
    });
    assert!(html(link_page(two, true), None).contains(r#"<option value="">Choose one</option>"#));

    // Without a provider there is nothing to choose.
    let mut none = with_link(None, true);
    none.targets.clear();
    let shown = html(link_page(none, true), None);
    assert!(shown.contains("someone has to add an identity provider first"));
    assert!(!shown.contains("linkModal"));
}

#[test]
fn a_link_is_shown_and_can_be_taken_away() {
    let shown = html(
        link_page(with_link(Some(a_link()), true), true),
        Some(Done::Saved),
    );
    for words in ["example_idp", "jonas@example.com", "248289761001", "Saved."] {
        assert!(shown.contains(words), "{words}");
    }
    assert!(shown
        .contains(r#"hx-post="/ui/api/admin/person/00000000-0000-0000-0000-000000000001/unlink""#));
    assert!(shown.contains(r#"name="link" value="00000000-0000-0000-0000-000000000071""#));
    // A link is never replaced.
    assert!(!shown.contains(r#"id="linkModal""#));
    // Only who can open the provider gets its address.
    assert!(!shown.contains("/ui/admin/provider/"));
    let opens = DirectoryLink {
        opens: true,
        ..a_link()
    };
    let shown = html(link_page(with_link(Some(opens), true), true), None);
    assert!(shown.contains("/ui/admin/provider/00000000-0000-0000-0000-000000003a61/view"));
}

#[test]
fn a_link_by_rights() {
    for link in [None, Some(a_link())] {
        // Who can only read.
        let shown = html(link_page(with_link(link.clone(), false), true), None);
        assert!(shown.contains(r#"id="person-sign-in""#));
        assert!(!shown.contains("hx-post") && !shown.contains("/ui/unlock"));
        // Only the confirmation is missing.
        let shown = html(link_page(with_link(link, true), false), None);
        assert!(!shown.contains("hx-post") && shown.contains("/ui/unlock"));
    }
    // Who can't read links is not told that there is none.
    let shown = html(page(person(all_rights()), true, true), None);
    assert!(!shown.contains("person-sign-in") && !shown.contains("No identity provider"));
}

#[test]
fn a_high_privilege_account_has_no_link() {
    let high = |link, privileged| {
        let mut page = link_page(with_link(link, true), privileged);
        page.person.high_privilege = true;
        html(page, None)
    };
    let shown = high(None, true);
    assert!(shown.contains("An account with high privilege can't be linked to one."));
    assert!(!shown.contains("hx-post"));
    // There is nothing to unlock for.
    assert!(!high(None, false).contains("/ui/unlock"));

    // It was linked before. The link can still go.
    let shown = high(Some(a_link()), true);
    assert!(shown.contains("the server refuses this way to sign in"));
    assert!(shown.contains("/unlink"));
}

#[test]
fn the_link_form_needs_all_of_it() {
    let form = || LinkForm {
        provider: Uuid::from_u128(0x3a61).to_string(),
        login_name: " jonas@example.com ".to_string(),
        subject: " 248289761001 ".to_string(),
    };
    let new = form().entered().expect("valid");
    assert_eq!(new.login_name, "jonas@example.com");
    assert_eq!(new.subject, "248289761001");
    for (form, words) in [
        (
            LinkForm {
                provider: String::new(),
                ..form()
            },
            "Choose an identity provider.",
        ),
        (
            LinkForm {
                login_name: " ".to_string(),
                ..form()
            },
            "Enter the username at the provider.",
        ),
        (
            LinkForm {
                subject: " ".to_string(),
                ..form()
            },
            "Enter the ID at the provider.",
        ),
    ] {
        assert_eq!(form.entered().err(), Some(words));
    }
}

#[test]
fn a_link_is_text_and_not_markup() {
    let link = DirectoryLink {
        provider_name: EVIL.to_string(),
        login_name: EVIL.to_string(),
        subject: EVIL.to_string(),
        ..a_link()
    };
    let shown = html(link_page(with_link(Some(link), true), true), None);
    assert!(!shown.contains("<script>alert"));
    let mut to_choose = with_link(None, true);
    to_choose.targets[0].name = EVIL.to_string();
    assert!(!html(link_page(to_choose, true), None).contains("<script>alert"));
}
