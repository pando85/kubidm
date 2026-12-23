use super::*;
use crate::https::views::admin::example::{day_at, navbar, now, record, reference, EVIL};
use kubidmd_lib::server::directory::DirectoryRights;
use time::Month;

const LASTING: u128 = 2;
const ENDING: u128 = 3;
const APPROVED: u128 = 4;

fn group(longest_term: Option<time::Duration>) -> DirectoryRecord {
    let end = day_at(2027, Month::January, 5, (23, 59, 59));
    let mut group = DirectoryRecord {
        terms: BTreeMap::from([
            (Uuid::from_u128(LASTING), DirectoryTerm::Lasting),
            (Uuid::from_u128(ENDING), DirectoryTerm::Until(end)),
            (
                Uuid::from_u128(APPROVED),
                DirectoryTerm::Approved(Some(end)),
            ),
        ]),
        longest_term,
        rights: DirectoryRights {
            add_members: true,
            remove_members: true,
            ..DirectoryRights::default()
        },
        ..record(1, "vpn_users")
    };
    group.row.members = Some(3);
    group
}

fn page(group: DirectoryRecord, privileged: bool) -> GroupPage {
    let people = DirectoryKind::People;
    GroupPage {
        group,
        members: Some(Members {
            rows: vec![
                reference(people, LASTING, "aoife"),
                reference(people, ENDING, "jonas"),
                reference(people, APPROVED, EVIL),
            ],
            pager: None,
            page: 1,
        }),
        privileged,
        now: now(),
    }
}

fn html(page: GroupPage) -> String {
    GroupView {
        navbar_ctx: navbar(Page::Group(page.group.row.name.clone()))
            .say(|band| page.sentence(band)),
        page,
        neighbours: None,
        editing: false,
        done: None,
    }
    .render()
    .expect("render")
}

#[test]
fn members_and_their_ends() {
    let html = html(page(group(None), true));
    assert!(html.contains("has <b>3 members</b>"));
    assert!(html.contains("<p>2 memberships have an end date.</p>"));
    assert_eq!(html.matches("No end date").count(), 1);
    assert_eq!(html.matches("Until 5 January 2027</span>").count(), 2);
    // A membership from an approved request is not removed here.
    let remove = |uuid: u128| format!("data-member=\"{}\"", Uuid::from_u128(uuid));
    assert!(html.contains(&remove(LASTING)) && html.contains(&remove(ENDING)));
    assert!(!html.contains(&remove(APPROVED)));
    assert!(!html.contains("<script>alert"));
}

#[test]
fn end_date_only_where_the_group_takes_one() {
    let field = "id=\"add-member-until\"";
    let two_weeks = Some(time::Duration::days(14));
    let with = html(page(group(two_weeks), true));
    assert!(with.contains(field));
    assert!(with.contains("min=\"2026-12-22\" max=\"2027-01-05\""));
    assert!(with.contains("The last possible day is 5 January 2027"));
    assert!(!html(page(group(None), true)).contains(field));
    assert!(!html(page(group(two_weeks), false)).contains(field));
}

#[test]
fn change_is_escaped() {
    let page = page(group(None), true);
    let html = MembersChangedView {
        band: page.sentence(Band::new(
            &kubidmd_lib::server::DomainInfo::new_test().read(),
        )),
        page,
        changed: format!("{EVIL} was added."),
    }
    .render()
    .expect("render");
    assert!(!html.contains("<script>alert"), "{html}");
    assert!(html.contains("2 memberships have an end date."), "{html}");
}
