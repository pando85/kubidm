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
        rule: None,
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
        delegations: None,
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

#[test]
fn a_group_without_members_says_why() {
    use kubidmd_lib::server::directory::rules::DirectoryRuleFault;

    let shown_with = |filter, fault, privileged| {
        let mut group = DirectoryRecord {
            dynamic: true,
            ..record(1, "by_rule")
        };
        group.row.members = Some(0);
        group.rights.rule = true;
        let mut page = page(group, privileged);
        page.members.as_mut().expect("members").rows.clear();
        page.rule = Some(DirectoryRule {
            filter,
            fault,
            ..DirectoryRule::default()
        });
        html(page)
    };
    let rule = Some(kubidm_proto::internal::Filter::Pres("mail".to_string()));
    let shown = |fault, privileged| shown_with(rule.clone(), fault, privileged);
    let nobody = "Nobody matches the rule now.";
    let html = shown(None, true);
    assert!(html.contains(nobody) && !html.contains("no right to read the rule"));
    assert!(html.contains("/rule\""));

    // The page can't say that it is in order, nor that it is not.
    let html = shown_with(None, None, true);
    assert!(html.contains("so this page can't say why nobody is in it."));
    assert!(!html.contains(nobody) && !html.contains("The note about the rule"));

    let html = shown(
        Some(DirectoryRuleFault::Excludes {
            groups: vec![reference(KIND, 7, EVIL)],
            hidden: false,
        }),
        true,
    );
    assert!(html.contains("while its rule excludes a group that lacks members."));
    assert!(html.contains("The note about the rule says why."));
    assert!(!html.contains(nobody) && !html.contains("<script>alert"));

    let html = shown(
        Some(DirectoryRuleFault::BuiltinParent {
            builtin: vec![reference(KIND, 5, EVIL)],
            through: vec![reference(KIND, 6, EVIL)],
        }),
        false,
    );
    assert!(html.contains("This group has no members while it is in a built-in group."));
    assert!(html.contains("The note about the rule says why."));
    assert!(!html.contains(nobody) && !html.contains("<script>alert"));
    // Not before confirming that it is them.
    assert!(!html.contains("/rule\"") && html.contains("first confirm that it's you"));
}
