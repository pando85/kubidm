//! What the pages for access reviews say, in every state.

use super::*;
use kubidm_proto::v1::{AccessReviewRun, AccessReviewRunSummary};
use time::Duration;

const EVIL: &str = "<script>alert(1)</script>";
const NOW: OffsetDateTime = OffsetDateTime::UNIX_EPOCH;
const READER: Uuid = Uuid::from_u128(1);
const OTHER: Uuid = Uuid::from_u128(2);
const CHIDI: Uuid = Uuid::from_u128(3);
const EMEKA: Uuid = Uuid::from_u128(4);
const NETWORK: Uuid = Uuid::from_u128(5);
const RECORD: Uuid = Uuid::from_u128(6);

fn principal(uuid: Uuid, name: &str) -> AccessReviewPrincipal {
    AccessReviewPrincipal {
        uuid,
        spn: Some(format!("{name}@example.com")),
    }
}

fn summary(state: AccessReviewRunState) -> AccessReviewRunSummary {
    AccessReviewRunSummary {
        uuid: Uuid::nil(),
        review: Uuid::nil(),
        review_name: "vpn_quarterly".to_string(),
        group: principal(Uuid::nil(), "vpn_users"),
        state,
        start: NOW,
        deadline: NOW + Duration::days(6),
        undecided: AccessReviewAction::Keep,
        finished: None,
        cancel_reason: None,
        member_count: 4,
        decided_count: 1,
    }
}

fn member(uuid: Uuid, name: &str) -> AccessReviewMember {
    AccessReviewMember {
        uuid,
        spn: Some(format!("{name}@example.com")),
        kind: AccessReviewMemberKind::Person,
        assigned: true,
        by_rule: false,
        valid_from: None,
        valid_until: None,
        nested_members: None,
        also_through: Vec::new(),
        blocker: None,
        decision: None,
        void_decision: None,
        outcome: None,
    }
}

fn decision(who: Uuid, action: AccessReviewAction, reason: Option<&str>) -> AccessReviewDecision {
    AccessReviewDecision {
        action,
        reason: reason.map(str::to_string),
        reviewer: principal(who, "marta"),
        time: NOW,
    }
}

/// Emeka is to be removed. Nobody decided on Chidi, the nested group, and the reader.
fn view() -> AccessReviewRunView {
    let mut emeka = member(EMEKA, "emeka");
    emeka.decision = Some(decision(
        OTHER,
        AccessReviewAction::Remove,
        Some("Moved to Graz"),
    ));
    let mut network = member(NETWORK, "network_ops");
    network.kind = AccessReviewMemberKind::Group;
    network.nested_members = Some(29);
    AccessReviewRunView {
        run: AccessReviewRun {
            summary: summary(AccessReviewRunState::Open),
            reviewers: Vec::new(),
            members: vec![
                network,
                emeka,
                member(CHIDI, "chidi"),
                member(READER, "ines"),
            ],
            added_since_start: None,
            late_decisions: 0,
        },
        can_decide: true,
        conflicts: BTreeSet::from([READER]),
        latest: BTreeMap::from([(EMEKA, RECORD)]),
    }
}

fn find(view: &mut AccessReviewRunView, uuid: Uuid) -> &mut AccessReviewMember {
    view.run
        .members
        .iter_mut()
        .find(|member| member.uuid == uuid)
        .expect("no such member")
}

fn navbar(page: Page) -> NavbarCtx {
    NavbarCtx::from_parts(
        &kubidmd_lib::server::DomainInfo::new_test().read(),
        Default::default(),
        "ines@example.com",
        page,
        0,
    )
}

fn page_with(
    view: &AccessReviewRunView,
    privilege: PrivilegeDecision,
    look: &Look,
    refused: Option<&Refused>,
) -> String {
    ReviewPage::new(
        navbar(Page::Review),
        view,
        READER,
        NOW,
        privilege,
        look,
        refused,
    )
    .render()
    .expect("Failed to render")
}

fn show(show: Show) -> Look {
    Look {
        show: Some(show),
        ..Look::default()
    }
}

fn all(view: &AccessReviewRunView) -> String {
    page_with(view, PrivilegeDecision::Proceed, &show(Show::All), None)
}

#[track_caller]
fn has(html: &str, texts: &[&str]) {
    for text in texts {
        assert!(html.contains(text), "{text} in {html}");
    }
}

#[track_caller]
fn has_not(html: &str, texts: &[&str]) {
    for text in texts {
        assert!(!html.contains(text), "{text} in {html}");
    }
}

fn radio(what: &str, member: Uuid, checked: bool) -> String {
    let checked = if checked { " checked" } else { "" };
    format!(
        r#"<input type="radio" name="do.{member}" id="{what}-{member}" value="{what}"{checked}>"#
    )
}

#[test]
fn starts_with_the_undecided() {
    let html = page_with(&view(), PrivilegeDecision::Proceed, &Look::default(), None);
    has(
        &html,
        &[
            "Decide who stays in ",
            "1 of 4 are decided. It closes on 7 January 1970, 00:00 UTC. 6 days left.",
            "Whoever is still undecided at the end is kept.",
            r#"aria-current="true">Undecided <span class="k-num">3</span>"#,
            "Group, 29 direct members",
            "Remove takes out everyone",
            "This is you. Another reviewer decides.",
            r#"<span class="k-state own"><svg"#,
            "Not yours",
            &radio("keep", CHIDI, false),
            &radio("remove", CHIDI, false),
            &format!(r#"name="seen.{CHIDI}" value="""#),
            "Save decisions",
        ],
    );
    has_not(
        &html,
        &["emeka", "autofocus", &format!("do.{READER}"), "/confirm"],
    );
    // By name, and one form that posts.
    let at = |text: &str| html.find(text).unwrap_or_else(|| panic!("{text}"));
    assert!(at("<b>chidi</b>") < at("<b>ines</b>"));
    assert!(at("<b>ines</b>") < at("<b>network_ops</b>"));
    assert_eq!(html.matches("<form").count(), 1);
}

#[test]
fn shows_who_decided_and_why() {
    let mut view = view();
    let html = all(&view);
    has(
        &html,
        &[
            "Removed by marta, 1 January 1970, 00:00 UTC",
            "Moved to Graz",
            &radio("remove", EMEKA, true),
            &format!(r#"name="seen.{EMEKA}" value="{RECORD}""#),
        ],
    );
    let by_me = decision(READER, AccessReviewAction::Keep, None);
    find(&mut view, EMEKA).decision = Some(by_me);
    has(&all(&view), &["Kept by you, ", &radio("keep", EMEKA, true)]);
}

#[test]
fn says_what_a_removal_does() {
    let mut view = view();
    view.run.summary.undecided = AccessReviewAction::Remove;
    let chidi = find(&mut view, CHIDI);
    chidi.valid_until = Some(NOW + Duration::days(5));
    chidi.also_through = vec![principal(NETWORK, "network_ops")];
    chidi.blocker = Some(AccessReviewBlocker::DynamicRule);
    has(
        &all(&view),
        &[
            "undecided at the end is removed.",
            "Ends 6 January 1970 anyway",
            "Also a member through network_ops, and stays one after Remove.",
            "Remove has no effect: a rule makes them a member.",
        ],
    );
}

#[test]
fn everyone_is_decided() {
    let mut view = view();
    for uuid in [CHIDI, NETWORK] {
        find(&mut view, uuid).decision = Some(decision(OTHER, AccessReviewAction::Keep, None));
    }
    let look = Look {
        saved: Some(true),
        ..Look::default()
    };
    let html = page_with(&view, PrivilegeDecision::Proceed, &look, None);
    has(
        &html,
        &[
            "Everyone you can decide on in ",
            "1 member is to be removed.",
            "Your decisions are saved.",
            r#"aria-current="true">All <span class="k-num">4</span>"#,
            // Until it closes, all of it can be changed.
            "Save decisions",
        ],
    );
}

#[test]
fn who_can_only_look() {
    // A review administrator who does not review.
    let mut admin = view();
    admin.can_decide = false;
    admin.conflicts.clear();
    let html = page_with(&admin, PrivilegeDecision::Proceed, &Look::default(), None);
    has(
        &html,
        &["Others decide who stays in ", "Undecided", "emeka"],
    );
    has_not(&html, &["Save decisions", "type=\"radio\"", "/confirm"]);

    // A session that is not confirmed, or never can be.
    let html = page_with(
        &view(),
        PrivilegeDecision::ReauthRequired,
        &Look::default(),
        None,
    );
    has(
        &html,
        &[r#"href="/ui/decisions/review/00000000-0000-0000-0000-000000000000/confirm""#],
    );
    has_not(&html, &["Save decisions", "type=\"radio\""]);
    let html = page_with(&view(), PrivilegeDecision::ReadOnly, &Look::default(), None);
    has(&html, &["You can only read in this session."]);
    has_not(&html, &["Save decisions", "type=\"radio\"", "/confirm"]);
}

#[test]
fn reviews_that_are_over() {
    let mut over = view();
    over.can_decide = false;
    over.conflicts.clear();
    over.run.summary.state = AccessReviewRunState::Closing;
    let html = page_with(&over, PrivilegeDecision::Proceed, &Look::default(), None);
    has(&html, &[" is closing", "within a few minutes", "Undecided"]);
    has_not(&html, &["Save decisions", "Not carried out"]);

    over.run.summary.state = AccessReviewRunState::Closed;
    over.run.summary.finished = Some(NOW + Duration::days(7));
    over.run.added_since_start = Some(2);
    over.run.late_decisions = 1;
    for (uuid, outcome) in [
        (CHIDI, AccessReviewOutcome::Kept),
        (EMEKA, AccessReviewOutcome::Removed),
        (READER, AccessReviewOutcome::StillMember),
        (NETWORK, AccessReviewOutcome::NotRemoved),
    ] {
        find(&mut over, uuid).outcome = Some(outcome);
    }
    let network = find(&mut over, NETWORK);
    network.blocker = Some(AccessReviewBlocker::VoidDecision);
    network.void_decision = Some(decision(OTHER, AccessReviewAction::Remove, None));
    has(
        &all(&over),
        &[
            " is closed",
            "It ended on 8 January 1970, 00:00 UTC.",
            "Added later and not reviewed: 2 members.",
            "Some decisions reached this server only after",
            "Kept</span>",
            "Removed</span>",
            "Still a member another way",
            "Not removed: whoever decided could not decide any more at the close.",
            "Does not count, as this reviewer could no longer decide",
        ],
    );

    let mut cancelled = view();
    cancelled.can_decide = false;
    cancelled.run.summary.state = AccessReviewRunState::Cancelled;
    cancelled.run.summary.cancel_reason = Some(EVIL.to_string());
    let html = all(&cancelled);
    has(
        &html,
        &[
            " was cancelled",
            "The reason: &#60;script&#62;",
            "Not carried out",
        ],
    );
    has_not(&html, &[EVIL]);
    cancelled.run.summary.cancel_reason = Some("cancelled by an administrator".to_string());
    has(
        &all(&cancelled),
        &["00:00 UTC. An administrator cancelled it."],
    );
}

#[test]
fn text_of_people_is_only_text() {
    let mut view = view();
    let reason = format!("{EVIL} \u{202e}https://example.com/");
    find(&mut view, EMEKA).decision =
        Some(decision(OTHER, AccessReviewAction::Remove, Some(&reason)));
    find(&mut view, CHIDI).spn = Some(EVIL.to_string());
    view.run.summary.group.spn = Some(EVIL.to_string());
    let refused = Refused {
        why: Refusal::Server(Some(EVIL.to_string())),
        rows: BTreeSet::from([CHIDI, EMEKA]),
        choices: BTreeMap::from([(
            CHIDI,
            AccessReviewChoice {
                member: CHIDI,
                seen: None,
                action: AccessReviewAction::Remove,
                reason: Some(r#"" autofocus onfocus="alert(1)"#.to_string()),
            },
        )]),
    };
    let html = page_with(
        &view,
        PrivilegeDecision::Proceed,
        &show(Show::All),
        Some(&refused),
    );
    has(
        &html,
        &["&#60;script&#62;alert(1)&#60;/script&#62; \u{fffd}https://example.com/"],
    );
    has_not(
        &html,
        &[EVIL, "\u{202e}", "href=\"https://example.com", "onfocus=\""],
    );

    // An entry that was gone at the start has no name.
    find(&mut view, CHIDI).spn = None;
    has(&all(&view), &[&format!("<b>{CHIDI}</b>")]);
}

#[test]
fn what_was_chosen_is_not_lost() {
    let choice = |member, action| {
        let choice = AccessReviewChoice {
            member,
            seen: None,
            action,
            reason: None,
        };
        (member, choice)
    };
    let mut refused = Refused {
        why: Refusal::Changed(BTreeSet::from([EMEKA])),
        rows: BTreeSet::from([CHIDI, EMEKA]),
        choices: BTreeMap::from([
            choice(CHIDI, AccessReviewAction::Remove),
            choice(EMEKA, AccessReviewAction::Keep),
        ]),
    };
    let undecided = show(Show::Undecided);
    let html = page_with(
        &view(),
        PrivilegeDecision::Proceed,
        &undecided,
        Some(&refused),
    );
    has(
        &html,
        &[
            "Your decisions were not saved.",
            "there is another decision on emeka.",
            "your choice was not saved",
            &radio("remove", CHIDI, true),
            // As somebody else decided, and not as chosen here. It is still in the list.
            &radio("remove", EMEKA, true),
            &format!(r#"name="seen.{EMEKA}" value="{RECORD}""#),
            r#"role="alert""#,
        ],
    );
    has_not(&html, &["network_ops</b>"]);

    // The session ran out: the form stays, and confirming does not replace it.
    refused.why = Refusal::Unconfirmed;
    let html = page_with(
        &view(),
        PrivilegeDecision::ReauthRequired,
        &undecided,
        Some(&refused),
    );
    has(
        &html,
        &[
            "Your session is not confirmed any more.",
            r#"/confirm" target="_blank""#,
            &radio("remove", CHIDI, true),
            &radio("keep", EMEKA, true),
            "Save decisions",
        ],
    );

    // It ended in the meantime.
    refused.why = Refusal::Server(None);
    let mut over = view();
    over.can_decide = false;
    for (state, words) in [
        (AccessReviewRunState::Closing, "The review has closed"),
        (
            AccessReviewRunState::Cancelled,
            "The review was cancelled in the meantime.",
        ),
    ] {
        over.run.summary.state = state;
        let html = page_with(
            &over,
            PrivilegeDecision::Proceed,
            &undecided,
            Some(&refused),
        );
        has(&html, &["Your decisions were not saved.", words]);
        has_not(&html, &["Save decisions"]);
    }
}

#[test]
fn many_members_have_pages() {
    let mut view = view();
    view.run.members = (0..120)
        .map(|number| {
            member(
                Uuid::from_u128(1000 + number),
                &format!("person{number:03}"),
            )
        })
        .collect();
    let look = Look {
        show: Some(Show::Undecided),
        page: 2,
        saved: None,
    };
    let html = page_with(&view, PrivilegeDecision::Proceed, &look, None);
    has(
        &html,
        &[
            "51 to 100 of 120",
            "Page 2 of 3",
            "?show=undecided&#38;page=1",
            "?show=undecided&#38;page=3",
            "<b>person050</b>",
        ],
    );
    has_not(&html, &["<b>person049</b>", "<b>person100</b>"]);
    let far = Look { page: 99, ..look };
    has(
        &page_with(&view, PrivilegeDecision::Proceed, &far, None),
        &["101 to 120 of 120"],
    );
}

#[test]
fn reads_only_its_own_form() {
    let field = |name: String, value: &str| (name, value.to_string());
    let sent = parse(vec![
        field("show".to_string(), "all"),
        field("page".to_string(), "2"),
        field(format!("seen.{CHIDI}"), ""),
        field(format!("do.{CHIDI}"), "keep"),
        field(format!("why.{CHIDI}"), "left over"),
        field(format!("seen.{EMEKA}"), &RECORD.to_string()),
        field(format!("do.{EMEKA}"), "remove"),
        field(format!("why.{EMEKA}"), " Moved "),
        field(format!("seen.{NETWORK}"), ""),
        field(format!("why.{NETWORK}"), ""),
    ])
    .expect("not read");
    assert_eq!(sent.look.show, Some(Show::All));
    assert_eq!(sent.look.page, 2);
    assert_eq!(sent.rows, BTreeSet::from([CHIDI, EMEKA, NETWORK]));
    let choices: Vec<_> = sent
        .choices
        .values()
        .map(|c| (c.member, c.seen, c.action, c.reason.as_deref()))
        .collect();
    assert_eq!(
        choices,
        [
            (CHIDI, None, AccessReviewAction::Keep, None),
            (
                EMEKA,
                Some(RECORD),
                AccessReviewAction::Remove,
                Some("Moved")
            ),
        ]
    );

    for (name, value) in [
        ("other".to_string(), ""),
        ("do.nobody".to_string(), "keep"),
        (format!("do.{CHIDI}"), "perhaps"),
        (format!("seen.{CHIDI}"), "nothing"),
        // A choice has to say what was seen.
        (format!("do.{CHIDI}"), "keep"),
    ] {
        assert!(
            parse(vec![(name.clone(), value.to_string())]).is_none(),
            "{name}"
        );
    }
}

#[test]
fn the_list() {
    let row = |state, uuid| {
        let mut summary = summary(state);
        summary.uuid = Uuid::from_u128(uuid);
        AccessReviewRunRow {
            summary,
            kept: 0,
            removed: 0,
            still_member: 0,
            already_gone: 0,
            not_removed: 0,
        }
    };
    let mut closed = row(AccessReviewRunState::Closed, 12);
    (closed.kept, closed.removed, closed.not_removed) = (14, 3, 1);
    let mut cancelled = row(AccessReviewRunState::Cancelled, 13);
    cancelled.summary.cancel_reason = Some("the group was deleted".to_string());
    cancelled.summary.group.spn = Some(EVIL.to_string());
    let rows = [
        row(AccessReviewRunState::Open, 10),
        row(AccessReviewRunState::Open, 11),
        closed,
        cancelled,
    ];
    let page = |reviews, rows: &[AccessReviewRunRow]| {
        let waiting = OpenDecisions {
            requests: Vec::new(),
            reviews,
            admin: Default::default(),
            now: NOW,
        };
        ReviewsPage::new(navbar(Page::Reviews), &waiting, rows)
            .render()
            .expect("Failed to render")
    };
    let html = page(vec![rows[1].summary.clone()], &rows);
    has(
        &html,
        &[
            "<b>1 access review</b> needs your decisions",
            "It closes on 7 January 1970. 6 days left.",
            "vpn_quarterly. 1 of 4 members decided.",
            "There is nothing left for you to decide.",
            "Closes 7 January 1970",
            "14 kept, 3 removed, 1 could not be removed.",
            "vpn_quarterly. The reason: the group was deleted.",
            r#"<span class="k-state off"><svg"#,
            "&#60;script&#62;",
            &format!("href=\"{}\"", path(Uuid::from_u128(12))),
        ],
    );
    has_not(&html, &[EVIL]);
    assert_eq!(html.matches("nothing left for you").count(), 1);

    let html = page(Vec::new(), &[]);
    has(&html, &["No access review", "There is no review for you"]);
}
