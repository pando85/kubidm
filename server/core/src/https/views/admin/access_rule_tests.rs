use super::*;
use crate::https::views::admin::example::{
    assert_read_only, day_at, navbar, now, read_only_navbar, reference, EVIL,
};
use kubidm_proto::access_rule::{AccessRuleCreateGrant, AccessRuleGrants, AccessRuleModifyGrant};
use kubidmd_lib::{constants::UUID_IDM_ACP_ACP_MANAGE_V1, server::directory::DirectoryKind};
use time::{Duration, Month};

fn eq(attr: &Attribute, value: &str) -> Filter {
    Filter::Eq(attr.to_string(), value.to_string())
}

fn class(name: &str) -> Filter {
    eq(&Attribute::Class, name)
}

fn high_privilege() -> Filter {
    eq(&Attribute::MemberOf, &UUID_IDM_HIGH_PRIVILEGE.to_string())
}

fn without(terms: Vec<Filter>) -> Filter {
    Filter::AndNot(Box::new(Filter::Or(terms)))
}

fn live() -> Filter {
    without(vec![class("recycled"), class("tombstone")])
}

fn words(filter: &Filter) -> Option<String> {
    target_words(&serde_json::to_string(filter).expect("filter"))
}

fn names(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| name.to_string()).collect()
}

fn shown() -> DirectoryAccessRule {
    let target = Filter::And(vec![class("person"), class("account"), live()]);
    DirectoryAccessRule {
        rule: AccessRule {
            uuid: Uuid::from_u128(0x3a01),
            name: "helpdesk_names".to_string(),
            description: Some("The helpdesk corrects names".to_string()),
            enabled: true,
            receiver_groups: names(&["helpdesk@example.com"]),
            receiver_entry_managers: false,
            target: serde_json::to_string(&target).ok(),
            grants: AccessRuleGrants {
                read: Some(names(&["name", "displayname"])),
                modify: Some(AccessRuleModifyGrant {
                    add_attributes: names(&["displayname"]),
                    remove_attributes: names(&["displayname"]),
                    classes: Vec::new(),
                }),
                create: None,
                delete: false,
            },
            conditions: AccessRuleConditions::default(),
        },
        receivers: vec![reference(DirectoryKind::Groups, 7, "helpdesk")],
    }
}

/// For somebody who may change it, in an unlocked session.
fn detail(conditions: AccessRuleConditions) -> DirectoryAccessRuleDetail {
    let mut shown = shown();
    shown.rule.conditions = conditions;
    DirectoryAccessRuleDetail {
        shown,
        seen: "5ee4".to_string(),
        is_for_reader: false,
        may_change: true,
        change_now: true,
    }
}

fn plain() -> DirectoryAccessRuleDetail {
    detail(AccessRuleConditions::default())
}

/// Lasts from a week ago until in a week, and needs a confirmation in the last 5 minutes.
fn limited() -> AccessRuleConditions {
    AccessRuleConditions {
        require_reauth: false,
        reauth_max_age: Some(300),
        from: Some(now() - Duration::days(7)),
        until: Some(now() + Duration::days(7)),
    }
}

fn view(detail: DirectoryAccessRuleDetail, privileged: bool, done: Option<Done>) -> RuleView {
    let page = RulePage::new(detail, privileged, done, now());
    RuleView {
        navbar_ctx: navbar(Page::AccessRule(page.rule().name.clone()))
            .say(|band| page.sentence(band)),
        page,
    }
}

fn html(detail: DirectoryAccessRuleDetail) -> String {
    view(detail, true, None).render().expect("render")
}

fn form() -> ConditionsForm {
    ConditionsForm::of(&AccessRuleConditions::default(), "5ee4".to_string())
}

#[test]
fn what_a_rule_is_about_is_in_words() {
    for (filter, expected) in [
        (Filter::SelfUuid, "their own account"),
        (
            Filter::And(vec![class("person"), class("account"), live()]),
            "people",
        ),
        (
            Filter::And(vec![
                class("service_account"),
                without(vec![
                    high_privilege(),
                    class("recycled"),
                    class("tombstone"),
                ]),
            ]),
            "service accounts, but not those with high privileges",
        ),
        (
            Filter::And(vec![class("account"), high_privilege(), live()]),
            "accounts with high privileges",
        ),
        (
            Filter::And(vec![
                Filter::Or(vec![class("group"), class("account")]),
                live(),
            ]),
            "accounts and groups",
        ),
        (
            Filter::And(vec![Filter::Pres("class".to_string()), live()]),
            "all entries",
        ),
        (
            eq(&Attribute::Uuid, &UUID_DOMAIN_INFO.to_string()),
            "the settings of this site",
        ),
        (class("recycled"), "deleted entries"),
    ] {
        assert_eq!(words(&filter).as_deref(), Some(expected), "{filter:?}");
    }
}

#[test]
fn a_filter_that_says_more_has_no_words() {
    for filter in [
        // A part that would be lost in a sentence.
        Filter::And(vec![class("person"), eq(&Attribute::Name, "ines")]),
        Filter::And(vec![class("person"), without(vec![class("sync_object")])]),
        Filter::And(vec![class("group"), eq(&Attribute::MemberOf, EVIL)]),
        Filter::Or(vec![class("person"), eq(&Attribute::Name, "ines")]),
        Filter::Or(vec![class("person"), class("something_new")]),
        Filter::And(vec![
            Filter::Or(vec![class("person"), class("group")]),
            Filter::Or(vec![class("group"), class("oauth2_resource_server")]),
        ]),
        Filter::And(vec![class("person"), class("group")]),
        Filter::And(vec![Filter::SelfUuid, high_privilege()]),
        eq(&Attribute::Uuid, &Uuid::from_u128(1).to_string()),
        Filter::Pres("name".to_string()),
        live(),
        Filter::And(Vec::new()),
        high_privilege(),
    ] {
        assert_eq!(words(&filter), None, "{filter:?}");
    }
    assert_eq!(target_words("{"), None);
}

#[test]
fn every_right_has_a_line() {
    let mut rule = shown().rule;
    rule.grants = AccessRuleGrants {
        read: Some(names(&["name", "class"])),
        modify: Some(AccessRuleModifyGrant {
            add_attributes: names(&["class"]),
            remove_attributes: Vec::new(),
            classes: names(&["posixaccount"]),
        }),
        create: Some(AccessRuleCreateGrant {
            attributes: names(&["name"]),
            classes: names(&["person"]),
        }),
        delete: true,
    };
    let lines = |rule: &AccessRule| -> Vec<_> {
        rights_of(rule)
            .iter()
            .map(|right| (right.label, right.listed()))
            .collect()
    };
    let line = |label, names: &str| (label, names.to_string());
    assert_eq!(
        lines(&rule),
        [
            line("Read", "class, name"),
            line("Add values", "class"),
            line("Add or remove classes", "posixaccount"),
            line("Create entries of", "person"),
            line("Create them with", "name"),
            line("Delete", ""),
        ]
    );

    // The server has separate lists for adding and removing, and doesn't show them.
    if let Some(modify) = rule.grants.modify.as_mut() {
        modify.classes.clear();
    }
    let hidden = rights_of(&rule)
        .into_iter()
        .find(|right| right.label == "Add or remove classes")
        .expect("a line");
    assert!(hidden.note.is_some());

    rule.grants = AccessRuleGrants::default();
    assert!(rights_of(&rule).is_empty());
}

#[test]
fn many_names_are_behind_a_click() {
    let mut detail = plain();
    detail.shown.rule.grants.read = Some((1..=9).map(|n| format!("attribute_{n}")).collect());
    let page = html(detail);
    assert!(page.contains("<summary>9 attributes</summary>"), "{page}");
    assert!(page.contains("<li>attribute_9</li>"), "{page}");
}

#[test]
fn the_list_has_rules_with_conditions_first() {
    let limited = DirectoryAccessRule {
        rule: AccessRule {
            name: "zoo_keepers".to_string(),
            conditions: limited(),
            ..shown().rule
        },
        ..shown()
    };
    let rules = DirectoryAccessRuleList {
        rules: vec![shown(), limited],
        unreadable: Vec::new(),
    };
    let found = |query: &str| -> Vec<_> {
        rows_of(&rules, query, now())
            .into_iter()
            .map(|row| row.name)
            .collect()
    };
    assert_eq!(found(""), ["zoo_keepers", "helpdesk_names"]);
    assert_eq!(found("ZOO"), ["zoo_keepers"]);
    assert_eq!(found("corrects"), ["zoo_keepers", "helpdesk_names"]);
    assert_eq!(found("helpdesk").len(), 2);
    assert!(found("wiki").is_empty());

    let rows = rows_of(&rules, "", now());
    assert_eq!(
        rows[0].conditions,
        [
            "Confirm: at most 5 minutes ago",
            "From 15 December 2026, 15:04 UTC",
            "Until 29 December 2026, 15:04 UTC",
        ]
    );
    assert!(rows[1].conditions.is_empty());

    let page = RulesView {
        navbar_ctx: navbar(Page::AccessRules).say(|band| list_sentence(band, &rules)),
        rows,
        query: String::new(),
        may_see_more_unlocked: false,
    }
    .render()
    .expect("render");
    for expected in [
        "<b>2 access rules</b> say who may do what",
        "One of them has conditions.",
        // A long name can break after an underscore.
        ">helpdesk_<wbr>names</a>",
        "/ui/admin/access_rule/00000000-0000-0000-0000-000000003a01/view",
        "helpdesk",
    ] {
        assert!(page.contains(expected), "{expected} {page}");
    }
}

#[test]
fn a_rule_that_the_server_cannot_read_does_not_hide_the_others() {
    let list = DirectoryAccessRuleList {
        rules: vec![shown()],
        unreadable: vec![format!("broken_{EVIL}")],
    };
    let page = |query: &str| {
        RulesView {
            navbar_ctx: navbar(Page::AccessRules).say(|band| list_sentence(band, &list)),
            rows: rows_of(&list, query, now()),
            query: query.to_string(),
            may_see_more_unlocked: false,
        }
        .render()
        .expect("render")
    };
    let all = page("");
    for expected in [
        "<b>2 access rules</b> say who may do what",
        "The server can&#39;t read one of them.",
        "helpdesk_<wbr>names",
        "broken_",
        "Not readable",
        "Its log says which one.",
    ] {
        assert!(all.contains(expected), "{expected} {all}");
    }
    assert!(!all.contains("<script>alert"), "{all}");
    // There is no page to open for it.
    assert_eq!(all.matches(r#"class="k-cover""#).count(), 1);

    assert!(page("BROKEN").contains("Not readable"));
    assert!(!page("helpdesk").contains("Not readable"));
}

#[test]
fn a_list_without_rules_says_why() {
    let list = |query: &str, may_see_more_unlocked| {
        RulesView {
            navbar_ctx: navbar(Page::AccessRules)
                .say(|band| list_sentence(band, &DirectoryAccessRuleList::default())),
            rows: Vec::new(),
            query: query.to_string(),
            may_see_more_unlocked,
        }
        .render()
        .expect("render")
    };
    let none = list("", false);
    assert!(none.contains("There are no access rules that you can see"));
    assert!(none.contains("Ask an administrator"));
    assert!(list("", true).contains("until you unlock"));
    let evil = list(EVIL, false);
    assert!(evil.contains("No access rule matches"));
    assert!(!evil.contains("<script>alert"), "{evil}");
}

#[test]
fn every_state_has_its_words() {
    let week = Duration::days(7);
    let time = |from, until| AccessRuleConditions {
        from,
        until,
        ..AccessRuleConditions::default()
    };
    for (conditions, sentence, state) in [
        (
            AccessRuleConditions::default(),
            "applies, without conditions",
            "Applies",
        ),
        (limited(), "applies, with conditions", "Applies"),
        (
            time(Some(now() + week), None),
            "apply yet",
            "Starts 29 December 2026",
        ),
        (
            time(None, Some(now() - week)),
            "apply any more",
            "Ended 15 December 2026",
        ),
        (
            time(Some(now() + week), Some(now() - week)),
            "never applies",
            "Never applies",
        ),
    ] {
        let page = html(detail(conditions));
        assert!(page.contains(sentence), "{sentence} {page}");
        assert!(page.contains(state), "{state} {page}");
    }
    let mut off = plain();
    off.shown.rule.enabled = false;
    let page = html(off);
    assert!(page.contains("is switched off"), "{page}");
    assert!(page.contains("Switched off"), "{page}");
}

#[test]
fn only_who_may_change_it_now_gets_the_form() {
    const FORM: &str = "/conditions\"";
    assert!(html(plain()).contains(FORM));

    let locked = view(plain(), false, None).render().expect("render");
    assert!(!locked.contains(FORM), "{locked}");
    assert!(locked.contains("/ui/unlock"), "{locked}");

    // Unlocked, but a condition on the right to change rules asks for a newer confirmation.
    let too_old = html(DirectoryAccessRuleDetail {
        change_now: false,
        ..plain()
    });
    assert!(!too_old.contains(FORM), "{too_old}");

    let reader = html(DirectoryAccessRuleDetail {
        may_change: false,
        change_now: false,
        ..plain()
    });
    assert!(!reader.contains(FORM), "{reader}");
    assert!(!reader.contains("/ui/unlock"), "{reader}");
    assert!(reader.contains("has no right to change when this rule applies"));
}

#[test]
fn a_session_that_can_only_read_has_no_way_to_unlock() {
    let page = RulePage::new(plain(), false, None, now());
    let html = RuleView {
        navbar_ctx: read_only_navbar(Page::AccessRule(page.rule().name.clone())),
        page,
    }
    .render()
    .expect("render");
    assert_read_only(&html);
}

#[test]
fn the_rule_that_changes_rules_is_read_only() {
    let mut protected = plain();
    protected.shown.rule.uuid = UUID_IDM_ACP_ACP_MANAGE_V1;
    for privileged in [true, false] {
        let page = view(protected.clone(), privileged, None)
            .render()
            .expect("render");
        assert!(page.contains("id=\"rule-protected\""), "{page}");
        assert!(!page.contains("hx-post"), "{page}");
        assert!(!page.contains("/ui/unlock"), "{page}");
    }
}

#[test]
fn a_page_after_saving_says_so() {
    let page = view(detail(limited()), true, Some(Done::Saved))
        .render()
        .expect("render");
    assert!(page.contains("The conditions were saved."), "{page}");
    assert!(!html(plain()).contains("The conditions were saved."));
}

#[test]
fn nothing_from_the_directory_is_html() {
    let mut evil = plain();
    let rule = &mut evil.shown.rule;
    rule.name = EVIL.to_string();
    rule.description = Some(EVIL.to_string());
    rule.target = Some(EVIL.to_string());
    rule.grants.read = Some(names(&[EVIL]));
    evil.shown.receivers = vec![reference(DirectoryKind::Groups, 7, EVIL)];
    evil.seen = EVIL.to_string();
    let page = html(evil);
    assert!(!page.contains("<script>alert"), "{page}");

    let form = ConditionsForm {
        max_age: EVIL.to_string(),
        from: EVIL.to_string(),
        until: EVIL.to_string(),
        seen: EVIL.to_string(),
        ..form()
    };
    let check = Check::new(&plain(), &limited(), form.clone(), now());
    let check = CheckView { check }.render().expect("render");
    assert!(!check.contains("<script>alert"), "{check}");
    let draft = Draft {
        uuid: Uuid::from_u128(1),
        form,
        problem: None,
    };
    let form = FormView { draft }.render().expect("render");
    assert!(!form.contains("<script>alert"), "{form}");
}

#[test]
fn conditions_survive_the_form() {
    let odd = now() + Duration::seconds(7) + Duration::milliseconds(250);
    for conditions in [
        AccessRuleConditions::default(),
        limited(),
        AccessRuleConditions {
            require_reauth: true,
            ..AccessRuleConditions::default()
        },
        // The page shows only one of the two, and must not lose the other.
        AccessRuleConditions {
            require_reauth: true,
            ..limited()
        },
        // The field has no part of a second.
        AccessRuleConditions {
            from: Some(odd),
            until: Some(odd + Duration::hours(1)),
            ..AccessRuleConditions::default()
        },
    ] {
        let form = ConditionsForm::of(&conditions, String::new());
        assert_eq!(form.conditions(&conditions), Ok(conditions.clone()));
    }
}

#[test]
fn what_is_entered_becomes_conditions() {
    let entered = ConditionsForm {
        confirm: Confirm::Recent,
        max_age: " 2 ".to_string(),
        max_age_unit: Unit::Hours,
        from: "2027-01-31T09:00".to_string(),
        // From a browser without a field for times.
        until: "2027-02-01 09:00:30".to_string(),
        ..form()
    };
    assert_eq!(
        entered.conditions(&AccessRuleConditions::default()),
        Ok(AccessRuleConditions {
            require_reauth: false,
            reauth_max_age: Some(7200),
            from: Some(day_at(2027, Month::January, 31, (9, 0, 0))),
            until: Some(day_at(2027, Month::February, 1, (9, 0, 30))),
        })
    );

    // A number that is not asked for doesn't count.
    let session = ConditionsForm {
        confirm: Confirm::Session,
        max_age: "x".to_string(),
        ..form()
    };
    assert_eq!(
        session.conditions(&limited()),
        Ok(AccessRuleConditions {
            require_reauth: true,
            ..AccessRuleConditions::default()
        })
    );
}

#[test]
fn what_is_wrong_is_next_to_its_field() {
    for (form, field) in [
        (
            ConditionsForm {
                confirm: Confirm::Recent,
                max_age: "soon".to_string(),
                ..form()
            },
            Field::MaxAge,
        ),
        (
            ConditionsForm {
                from: "tomorrow".to_string(),
                ..form()
            },
            Field::From,
        ),
        (
            ConditionsForm {
                until: "2027-02-30T09:00".to_string(),
                ..form()
            },
            Field::Until,
        ),
    ] {
        let problem = form
            .conditions(&AccessRuleConditions::default())
            .expect_err("a problem");
        assert_eq!(problem.field, field, "{form:?}");
        let entered = [&form.max_age, &form.from, &form.until]
            .into_iter()
            .find(|text| !text.is_empty())
            .expect("a value")
            .clone();
        let html = FormView {
            draft: Draft {
                uuid: Uuid::from_u128(1),
                form,
                problem: Some(problem.clone()),
            },
        }
        .render()
        .expect("render");
        assert!(html.contains(&problem.words), "{html}");
        assert!(html.contains(&format!("value=\"{entered}\"")), "{html}");
        assert_eq!(html.matches("aria-invalid").count(), 1, "{html}");
    }
}

#[test]
fn what_the_server_would_refuse_is_next_to_its_field_too() {
    let rule = plain().shown.rule;
    let time = |from, until| AccessRuleConditions {
        from,
        until,
        ..AccessRuleConditions::default()
    };
    let (hour, later) = (now() + Duration::hours(1), now() + Duration::hours(2));
    for (conditions, words) in [
        (time(Some(later), Some(hour)), "after the start"),
        (time(None, Some(now())), "has passed"),
    ] {
        let err = rule
            .set_conditions(&conditions, now())
            .expect_err("refused");
        let problem = Problem::of(err).expect("about a field");
        assert_eq!(problem.field, Field::Until);
        assert!(problem.words.contains(words), "{problem:?}");
    }
    assert_eq!(Problem::of(AccessRuleConditionError::ProtectedRule), None);
}

/// What the page says before it saves the change from `before` to `after`.
fn check(mut detail: DirectoryAccessRuleDetail, after: &AccessRuleConditions) -> String {
    detail.seen = "5ee4".to_string();
    let form = ConditionsForm::of(after, detail.seen.clone());
    CheckView {
        check: Check::new(&detail, after, form, now()),
    }
    .render()
    .expect("render")
}

#[test]
fn a_change_says_what_it_does_before_it_is_saved() {
    let narrower = check(plain(), &limited());
    for expected in [
        "gives less access than now",
        "API tokens, LDAP and people who signed in through another identity provider never meet this",
        "At most 5 minutes ago",
        "Now: Not needed",
        "Now: No end",
        "The start has already passed",
        "You can take this back here",
        // What the button sends is what the page says.
        "name=\"seen\" value=\"5ee4\"",
        "name=\"confirm\" value=\"recent\"",
        "name=\"max_age\" value=\"5\"",
        "name=\"max_age_unit\" value=\"minutes\"",
        "name=\"until\" value=\"2026-12-29T15:04\"",
        "value=\"save\"",
        "value=\"back\"",
    ] {
        assert!(narrower.contains(expected), "{expected} {narrower}");
    }

    let wider = check(detail(limited()), &AccessRuleConditions::default());
    assert!(wider.contains("gives more access than now"), "{wider}");
    assert!(!wider.contains("check-warnings"), "{wider}");

    let both = AccessRuleConditions {
        reauth_max_age: Some(60),
        until: None,
        ..limited()
    };
    let both = check(detail(limited()), &both);
    assert!(both.contains("more access in one way, and less in another"));
    let started = AccessRuleConditions {
        from: limited().from,
        ..AccessRuleConditions::default()
    };
    let same = check(plain(), &started);
    assert!(same.contains("This makes no difference"), "{same}");
    assert!(same.contains("The start has already passed"), "{same}");

    // It had one before.
    assert!(!both.contains("API tokens"), "{both}");
    assert!(both.contains("Stays as it is"), "{both}");
}

#[test]
fn a_change_that_can_lock_people_out_has_a_check() {
    let session = AccessRuleConditions {
        require_reauth: true,
        ..AccessRuleConditions::default()
    };
    let page = check(plain(), &session);
    assert!(page.contains("Sessions that can only read never meet this"));
    assert!(page.contains("people who signed in through another identity provider"));
    assert!(!page.contains("for everyone"), "{page}");
    assert!(!page.contains("for you too"), "{page}");
    // Only several have bullets.
    assert!(!page.contains(r#"class="k-warnings""#), "{page}");

    let mine = DirectoryAccessRuleDetail {
        is_for_reader: true,
        ..plain()
    };
    let page = check(mine, &session);
    assert!(
        page.contains(r#"<ul class="k-warnings"><li>This rule is for you too."#),
        "{page}"
    );
    assert!(page.contains("</li><li>Sessions that can only read never meet this"));

    for group in [UUID_IDM_ALL_ACCOUNTS, UUID_IDM_ALL_PERSONS] {
        let mut everyone = plain();
        everyone.shown.receivers.push(DirectoryRef {
            uuid: group,
            ..reference(DirectoryKind::Groups, 1, "everyone")
        });
        assert!(check(everyone.clone(), &session).contains("for everyone"));
        everyone.shown.rule.conditions = session.clone();
        let wider = check(everyone, &AccessRuleConditions::default());
        assert!(!wider.contains("for everyone"), "{wider}");
    }

    let later = AccessRuleConditions {
        from: Some(now() + Duration::days(1)),
        ..AccessRuleConditions::default()
    };
    let page = check(plain(), &later);
    assert!(page.contains("until 23 December 2026, 15:04 UTC"), "{page}");

    let mut off = plain();
    off.shown.rule.enabled = false;
    assert!(check(off, &session).contains("The rule is switched off"));
}

#[test]
fn an_unknown_rule_has_a_way_back() {
    let page = MissingView {
        navbar_ctx: navbar(Page::AccessRules),
        may_see_more_unlocked: false,
    }
    .render()
    .expect("render");
    assert!(page.contains("It may have been deleted"), "{page}");
    assert!(page.contains("href=\"/ui/admin/access_rules\""), "{page}");
}

#[test]
fn a_time_with_seconds_shows_them() {
    let time = day_at(2027, Month::January, 2, (9, 5, 0));
    assert_eq!(moment(time), "2 January 2027, 09:05 UTC");
    assert_eq!(field_time(time), "2027-01-02T09:05");
    let time = time + Duration::seconds(7);
    assert_eq!(moment(time), "2 January 2027, 09:05:07 UTC");
    assert_eq!(field_time(time), "2027-01-02T09:05:07");
}
