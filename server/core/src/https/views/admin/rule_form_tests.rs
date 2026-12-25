use super::*;
use crate::https::views::admin::example::{navbar, record, reference, EVIL};

fn condition(test: Test, value: &str) -> Condition {
    Condition {
        test,
        value: value.to_string(),
    }
}

fn eq(attr: &str, value: &str) -> Rule {
    Rule::Eq(attr.to_string(), value.to_string())
}

fn html(draft: Draft) -> String {
    RuleFormView { draft }.render().expect("render")
}

#[test]
fn every_list_of_conditions_comes_back() {
    let conditions: Vec<_> = Test::ALL
        .into_iter()
        .map(|test| condition(test, "x"))
        .collect();
    for who in Who::ALL {
        for any in [false, true] {
            // With at most one condition, "at least one" and "all" are the same.
            for conditions in [&conditions[..], &conditions[1..3], &conditions[..1], &[]] {
                let simple = Simple {
                    who,
                    any: any && conditions.len() > 1,
                    conditions: conditions.to_vec(),
                };
                let rule = Simple {
                    any,
                    ..simple.clone()
                }
                .rule();
                assert_eq!(Simple::of(&rule).as_ref(), Some(&simple), "{rule:?}");
            }
        }
    }
}

#[test]
fn not_has_something_to_take_away_from() {
    let person = eq("class", "person");
    let not = Rule::AndNot(Box::new(eq("memberof", "b")));
    let mut simple = Simple {
        who: Who::People,
        any: true,
        conditions: vec![
            condition(Test::InGroup, "a"),
            condition(Test::NotInGroup, "b"),
        ],
    };
    assert_eq!(
        simple.rule(),
        Rule::And(vec![
            person.clone(),
            Rule::Or(vec![
                eq("memberof", "a"),
                Rule::And(vec![person.clone(), not.clone()])
            ])
        ])
    );
    simple.any = false;
    assert_eq!(
        simple.rule(),
        Rule::And(vec![person, eq("memberof", "a"), not])
    );
}

#[test]
fn a_list_never_hides_a_part_of_a_rule() {
    let person = || eq("class", "person");
    for rule in [
        // Also groups match this one.
        eq("memberof", "a"),
        Rule::And(vec![]),
        Rule::And(vec![eq("memberof", "a"), person()]),
        Rule::And(vec![person(), eq("gidnumber", "7")]),
        Rule::And(vec![person(), Rule::Pres("mail".to_string())]),
        Rule::And(vec![person(), Rule::Or(vec![]), eq("memberof", "a")]),
        // It matches nobody. A list without conditions would match everyone.
        Rule::And(vec![person(), Rule::Or(vec![])]),
        // The form takes away the spaces.
        Rule::And(vec![
            person(),
            Rule::Cnt("displayname".to_string(), " li".to_string()),
        ]),
        Rule::And(vec![person(), Rule::Cnt("name".to_string(), String::new())]),
        Rule::And(vec![person(), eq("class", "account")]),
        Rule::And(vec![
            person(),
            Rule::AndNot(Box::new(Rule::Cnt("memberof".to_string(), "a".to_string()))),
        ]),
        Rule::And(vec![
            person(),
            Rule::Or(vec![Rule::AndNot(Box::new(eq("memberof", "a")))]),
        ]),
        Rule::And(vec![
            person(),
            Rule::Or(vec![Rule::And(vec![
                eq("class", "account"),
                Rule::AndNot(Box::new(eq("memberof", "a"))),
            ])]),
        ]),
        Rule::SelfUuid,
    ] {
        assert_eq!(Simple::of(&rule), None, "{rule:?}");
    }
}

#[test]
fn form_is_read_in_order() {
    let form = [
        ("name", "vienna"),
        ("who", "accounts"),
        ("join", "any"),
        ("test", "in_group"),
        ("test", "mail_contains"),
        ("value", "staff"),
        ("value", "@example.com"),
    ];
    let pairs = |extra: Option<(&str, &str)>| {
        form.into_iter()
            .chain(extra)
            .map(|(field, value)| (field.to_string(), value.to_string()))
            .collect::<Vec<_>>()
    };
    let (draft, action) = Draft::read(None, pairs(None));
    assert_eq!(action, None);
    assert_eq!(draft.name, "vienna");
    assert_eq!(
        draft.simple,
        Simple {
            who: Who::Accounts,
            any: true,
            conditions: vec![
                condition(Test::InGroup, "staff"),
                condition(Test::MailContains, "@example.com"),
            ],
        }
    );
    assert!(!draft.is_broken);
    // Nothing is guessed: what is left could match more people.
    for extra in [
        ("test", "in_group"),
        ("value", "x"),
        ("action", "x"),
        ("remove", "x"),
    ] {
        assert!(Draft::read(None, pairs(Some(extra))).0.is_broken);
    }
    let read = |form: &[(&str, &str)]| {
        let form = form.iter().map(|(a, b)| (a.to_string(), b.to_string()));
        Draft::read(None, form.collect()).0
    };
    for form in [
        &[("name", "a")][..],
        &[("who", "everything")],
        &[("who", "people"), ("test", "x"), ("value", "x")],
    ] {
        assert!(read(form).is_broken, "{form:?}");
    }
    // Someone removed all conditions, and the form said what that means.
    assert!(!read(&[("who", "people"), ("join", "all")]).is_broken);
    for (extra, expected) in [
        (("action", "add"), Some(Action::Add)),
        (("action", "switch"), Some(Action::Switch)),
        (("remove", "1"), Some(Action::Remove(1))),
        (("remove", "x"), None),
    ] {
        assert_eq!(Draft::read(None, pairs(Some(extra))).1, expected);
    }
}

#[test]
fn form_for_the_rule_of_a_group() {
    let id = Uuid::from_u128(7).to_string();
    let mut rule = DirectoryRule {
        filter: Some(Rule::And(vec![eq("class", "person"), eq("memberof", &id)])),
        names: BTreeMap::from([(id, Some(reference(KIND, 7, "staff")))]),
        fault: None,
    };
    let group = record(1, "vienna");
    let unseen = "no right to read. What you save here replaces it.";
    let draft = Draft::of(&group, Some(&rule));
    assert_eq!(
        draft.simple.conditions,
        vec![condition(Test::InGroup, "staff")]
    );
    assert_eq!(draft.json, None);

    // The list can't show this one.
    rule.filter = Some(eq("memberof", "staff"));
    let html = html(Draft::of(&group, Some(&rule)));
    assert!(html.contains("Rule as JSON"));
    assert!(!html.contains("name=\"test\"") && !html.contains(unseen));

    // Not readable: nothing pretends to be the rule, also after a button in the form.
    rule.filter = None;
    let draft = Draft::of(&group, Some(&rule));
    assert_eq!((&draft.simple, &draft.json), (&Simple::default(), &None));
    let html = super::tests::html(draft);
    assert!(html.contains(unseen) && html.contains("name=\"unseen\""));
    let form = vec![("unseen".to_string(), "1".to_string())];
    assert!(Draft::read(Some(group.row.uuid), form).0.replaces_unseen);
}

#[test]
fn problems_are_at_their_field() {
    let draft = |field| Draft {
        name: EVIL.to_string(),
        description: EVIL.to_string(),
        simple: Simple {
            conditions: vec![
                condition(Test::InGroup, "staff"),
                condition(Test::MailIs, EVIL),
            ],
            ..Simple::default()
        },
        problem: Some(Problem::new(field, format!("Wrong {EVIL}"))),
        ..Draft::default()
    };
    let json = Draft {
        json: Some(format!("</textarea>{EVIL}")),
        ..draft(Field::Json)
    };
    for (draft, id) in [
        (draft(Field::Name), "name-err"),
        (draft(Field::Condition(1)), "condition-err"),
        (json, "json-err"),
    ] {
        let html = html(draft);
        assert!(!html.contains("<script>alert"), "{html}");
        assert_eq!(html.matches("aria-invalid=\"true\"").count(), 1, "{id}");
        assert_eq!(html.matches(" autofocus").count(), 1, "{id}");
        assert_eq!(html.matches(&format!("id=\"{id}\"")).count(), 1);
        // Only one button writes something, and the Enter key presses that one.
        assert_eq!(html.matches("type=\"submit\"").count(), 1);
        assert_eq!(
            html.matches("</textarea>").count(),
            usize::from(id == "json-err")
        );
    }
}

#[test]
fn form_only_for_who_may_write_and_unlocked() {
    for (may_write, privileged, words) in [
        (
            false,
            true,
            "Your account has no right to add groups with a rule.",
        ),
        (true, false, "first confirm that it's you"),
        (true, true, "Add a condition"),
    ] {
        let html = RuleView {
            navbar_ctx: navbar(Page::Groups),
            may_write,
            privileged,
            draft: Draft::default(),
        }
        .render()
        .expect("render");
        assert!(html.contains(words), "{words}");
        assert_eq!(html.contains("create_by_rule"), may_write && privileged);
    }
}

#[test]
fn json_that_is_no_rule() {
    for json in ["", "  ", "{", "[]", "{\"near\":[\"name\",\"a\"]}"] {
        assert_eq!(
            read_json(json).map_err(|problem| problem.field),
            Err(Field::Json)
        );
    }
    assert_eq!(read_json("{\"eq\":[\"name\",\"a\"]}"), Ok(eq("name", "a")));
}
