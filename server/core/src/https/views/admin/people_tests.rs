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
