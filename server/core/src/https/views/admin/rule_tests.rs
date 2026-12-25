use super::*;
use crate::https::views::admin::example::{reference, EVIL};
use kubidmd_lib::server::directory::DirectoryKind;
use std::collections::BTreeMap;

fn eq(attr: &str, value: &str) -> Rule {
    Rule::Eq(attr.to_string(), value.to_string())
}

fn not(rule: Rule) -> Rule {
    Rule::AndNot(Box::new(rule))
}

const GONE: &str = "11111111-1111-4111-8111-111111111111";

/// A rule on one line, with `(` and `)` around the parts of a title.
fn said(filter: Rule) -> String {
    let rule = DirectoryRule {
        filter: Some(filter),
        names: BTreeMap::from([
            (
                "staff".to_string(),
                Some(reference(DirectoryKind::Groups, 7, "staff")),
            ),
            ("gone".to_string(), None),
            (GONE.to_string(), None),
        ]),
        fault: None,
    };
    Words::of(&rule)
        .expect("words")
        .parts
        .iter()
        .map(|part| match part {
            Part::Open(title) => format!("{title} ("),
            Part::Close => ")".to_string(),
            Part::Term(term) => {
                let value = term.value.as_deref().unwrap_or_default();
                let missing = term.missing.unwrap_or_default();
                format!("[{} {value}{}]{missing}", term.before, term.after)
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn rules_in_words() {
    let pres = |attr: &str| Rule::Pres(attr.to_string());
    let contains = Rule::Cnt("mail".to_string(), "@example.com".to_string());
    for (rule, words) in [
        (eq("class", "person"), "[Is a person ]"),
        (not(eq("class", "person")), "[Is not a person ]"),
        (
            eq("memberof", "staff"),
            "[Is in staff, directly or through another group]",
        ),
        (
            not(eq("memberof", "gone")),
            "[Is not in gone, neither directly nor through another group]There is nothing with this name or UUID, so the rule matches nobody.",
        ),
        (contains.clone(), "[An email address contains @example.com]"),
        (not(contains), "[No email address contains @example.com]"),
        (not(pres("mail")), "[No email address is set ]"),
        (pres("cost_center"), "[The attribute cost_center is set ]"),
        (
            not(eq("cost_center", "7")),
            "[The attribute cost_center is not 7]",
        ),
        (
            Rule::And(vec![
                eq("class", "person"),
                Rule::Or(vec![eq("name", "a"), not(eq("displayname", "b"))]),
            ]),
            "All of these: ( [Is a person ] At least one of these: ( [The username or group name is a] [The display name is not b] ) )",
        ),
        (
            not(Rule::Or(vec![eq("name", "a")])),
            "None of these: ( [The username or group name is a] )",
        ),
        (
            not(Rule::And(vec![eq("name", "a")])),
            "Not all of these together: ( [The username or group name is a] )",
        ),
        (
            not(not(eq("name", "a"))),
            "None of these: ( [The username or group name is not a] )",
        ),
        (
            eq("uuid", GONE),
            &format!("[Is exactly {GONE}]There is nothing with this UUID, so nobody matches this part."),
        ),
        (
            not(eq("uuid", GONE)),
            &format!("[Is not exactly {GONE}]There is nothing with this UUID, so this part excludes nobody."),
        ),
        (
            eq("name", EVIL),
            &format!("[The username or group name is {EVIL}]"),
        ),
    ] {
        assert_eq!(said(rule), words);
    }
}

#[test]
fn faults_say_what_to_do() {
    let group = |id, name| reference(DirectoryKind::Groups, id, name);
    let mut rule = DirectoryRule {
        fault: Some(DirectoryRuleFault::BuiltinParent {
            builtin: vec![group(1, "idm_admins")],
            through: vec![group(2, "team")],
        }),
        ..DirectoryRule::default()
    };
    let fault = Fault::of(&rule, true).expect("fault");
    assert!(fault.what.contains("has no members while"));
    assert!(fault.why.contains("idm_admins"));
    assert_eq!(fault.groups, vec![group(2, "team")]);
    // It is not said to be empty if it is not.
    let fault = Fault::of(&rule, false).expect("fault");
    assert!(!fault.what.contains("no members"));

    rule.fault = Some(DirectoryRuleFault::SelfDependent);
    let fault = Fault::of(&rule, true).expect("fault");
    assert!(fault.what.contains("has no members while"));
    assert!(fault.next.starts_with("Change the rule"));

    rule.fault = Some(DirectoryRuleFault::Excludes {
        groups: vec![group(3, "contractors")],
        hidden: true,
    });
    let fault = Fault::of(&rule, true).expect("fault");
    assert!(fault.what.contains("has no members while"));
    assert!(fault
        .why
        .contains("is in contractors or a group that you can't open."));
    assert!(fault.next.starts_with("Correct the dynamic group"));
    let fault = Fault::of(&rule, false).expect("fault");
    assert!(!fault.what.contains("has no members"));

    rule.fault = Some(DirectoryRuleFault::Unseen);
    let fault = Fault::of(&rule, true).expect("fault");
    assert!(fault.what.contains("keeps this group empty"));
    assert!(!fault.why.contains("built-in"));

    rule.fault = None;
    assert_eq!(Fault::of(&rule, true), None);
}
