//! Kubidm: `kubidm system access-rule`, the access rules (access control profiles) and the
//! conditions that limit when they apply.
//!
//! A change is always shown before it is made, with the conditions that stay.

use crate::{
    handle_client_error, AccessRuleChangeOpt, AccessRuleCondition, AccessRuleOpt,
    AccessRuleSetConditionsOpt, KubidmClientParser, OpType, OutputMode,
};
use dialoguer::Confirm;
use kubidm_client::{
    AccessRule, AccessRuleConditions, AccessRuleEffect, AccessRuleError, AccessRuleState,
    ClientError, KubidmClient, StatusCode,
};
use kubidm_proto::constants::ATTR_CLASS;
use serde::Serialize;
use std::fmt::Write;
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};

/// Who manages access rules, for the refusals that may come from missing rights.
const RULE_ADMINS: &str = "Access rules are managed by members of idm_access_control_admins.";

impl AccessRuleSetConditionsOpt {
    /// The conditions of a rule that has `current` after this change.
    fn apply(&self, current: &AccessRuleConditions) -> AccessRuleConditions {
        AccessRuleConditions {
            require_reauth: self.require_reauth || current.require_reauth,
            reauth_max_age: self.reauth_max_age.or(current.reauth_max_age),
            from: self.from.or(current.from),
            until: self.until.or(current.until),
        }
    }
}

/// The conditions of a rule that has `current` without the ones in `cleared`.
fn clear(current: &AccessRuleConditions, cleared: &[AccessRuleCondition]) -> AccessRuleConditions {
    let mut conditions = current.clone();
    for condition in cleared {
        match condition {
            AccessRuleCondition::RequireReauth => conditions.require_reauth = false,
            AccessRuleCondition::ReauthMaxAge => conditions.reauth_max_age = None,
            AccessRuleCondition::From => conditions.from = None,
            AccessRuleCondition::Until => conditions.until = None,
            AccessRuleCondition::All => conditions = AccessRuleConditions::default(),
        }
    }
    conditions
}

/// In UTC, as the server stores it: the same time always looks the same.
fn format_time(time: OffsetDateTime) -> String {
    let time = time.checked_to_offset(UtcOffset::UTC).unwrap_or(time);
    time.format(&Rfc3339).unwrap_or_else(|_| time.to_string())
}

/// The conditions, each with the name that the commands use and what it means.
fn describe_conditions(conditions: &AccessRuleConditions) -> Vec<(&'static str, String)> {
    let mut lines = Vec::new();
    if conditions.require_reauth {
        lines.push((
            "require-reauth",
            "only for privileged sessions: a person has to re-authenticate first".to_string(),
        ));
    }
    if let Some(age) = conditions.reauth_max_age {
        lines.push((
            "reauth-max-age",
            format!(
                "only for privileged sessions in which a person authenticated at most {age} \
                 seconds ago, never for API tokens"
            ),
        ));
    }
    if let Some(from) = conditions.from {
        lines.push(("from", format!("only from {} on", format_time(from))));
    }
    if let Some(until) = conditions.until {
        lines.push(("until", format!("only before {}", format_time(until))));
    }
    lines
}

fn describe_state(state: AccessRuleState) -> String {
    match state {
        AccessRuleState::Applies => "enabled".to_string(),
        AccessRuleState::Disabled => "disabled, it gives no access".to_string(),
        AccessRuleState::NotYet(from) => {
            format!("gives no access before {}", format_time(from))
        }
        AccessRuleState::Ended(until) => {
            format!("gives no access any more since {}", format_time(until))
        }
        AccessRuleState::Never => "never gives access, its time window is empty".to_string(),
    }
}

fn join(values: &[String]) -> String {
    if values.is_empty() {
        "none".to_string()
    } else {
        values.join(", ")
    }
}

/// Who the rule applies to, what it allows and its state, without its conditions.
fn describe_rule(rule: &AccessRule, now: OffsetDateTime) -> String {
    let mut receivers = Vec::new();
    if !rule.receiver_groups.is_empty() {
        receivers.push(format!(
            "the members of {}",
            rule.receiver_groups.join(", ")
        ));
    }
    if rule.receiver_entry_managers {
        receivers.push("the managers of each entry (entry_managed_by)".to_string());
    }
    let receivers = if receivers.is_empty() {
        "nobody".to_string()
    } else {
        receivers.join(", and ")
    };

    let mut lines = vec![("rule", format!("{} ({})", rule.name, rule.uuid))];
    if let Some(description) = &rule.description {
        lines.push(("description", description.clone()));
    }
    lines.push(("state", describe_state(rule.state_at(now))));
    lines.push(("applies to", receivers));
    lines.push((
        "on entries",
        rule.target.clone().unwrap_or_else(|| "none".to_string()),
    ));
    let grants = &rule.grants;
    if let Some(attributes) = &grants.read {
        lines.push(("may read", join(attributes)));
    }
    if let Some(modify) = &grants.modify {
        lines.push(("may add", join(&modify.add_attributes)));
        lines.push(("may remove", join(&modify.remove_attributes)));
        if !modify.classes.is_empty() {
            lines.push(("may change", format!("classes {}", join(&modify.classes))));
        } else if modify
            .add_attributes
            .iter()
            .chain(&modify.remove_attributes)
            .any(|attr| attr == ATTR_CLASS)
        {
            // Separate lists of the classes to add and to remove.
            lines.push((
                "may change",
                "classes, but the server doesn't show which ones".to_string(),
            ));
        }
    }
    if let Some(create) = &grants.create {
        lines.push((
            "may create",
            format!(
                "entries with the classes {} and the attributes {}",
                join(&create.classes),
                join(&create.attributes)
            ),
        ));
    }
    if grants.delete {
        lines.push(("may delete", "entries".to_string()));
    }

    let mut text = String::new();
    for (label, value) in lines {
        // Writing to a string can't fail.
        let _ = writeln!(text, "{:<13}{value}", format!("{label}:"));
    }
    text
}

fn show_text(rule: &AccessRule, now: OffsetDateTime) -> String {
    let mut text = describe_rule(rule, now);
    let conditions = describe_conditions(&rule.conditions);
    if conditions.is_empty() {
        text.push_str("conditions:  none");
    } else {
        text.push_str("conditions:");
        for (name, meaning) in conditions {
            let _ = write!(text, "\n  {name}: {meaning}");
        }
    }
    text
}

fn list_line(rule: &AccessRule, now: OffsetDateTime) -> String {
    let mut line = format!("{}: {}", rule.name, describe_state(rule.state_at(now)));
    for (name, meaning) in describe_conditions(&rule.conditions) {
        let _ = write!(line, "\n  {name}: {meaning}");
    }
    line
}

fn describe_effect(effect: AccessRuleEffect) -> &'static str {
    match (effect.narrower, effect.wider) {
        (true, false) => {
            "This rule gives LESS access than before. Other rules can still give the same access."
        }
        (false, true) => "This rule gives MORE access than before.",
        (true, true) => {
            "This rule gives MORE access than before in one way, and LESS in another. Look at \
             each condition."
        }
        (false, false) => "This makes no difference to the access that the rule gives.",
    }
}

/// What the change of the conditions of `rule` to `after` does.
fn describe_change(rule: &AccessRule, after: &AccessRule, now: OffsetDateTime) -> String {
    let old = describe_conditions(&rule.conditions);
    let new = describe_conditions(&after.conditions);
    let mut text = describe_rule(rule, now);
    text.push_str("conditions after the change (+ new, - removed, = kept):");
    if old.is_empty() && new.is_empty() {
        text.push_str(" none");
    }
    for name in ["require-reauth", "reauth-max-age", "from", "until"] {
        let of = |conditions: &[(&str, String)]| {
            conditions
                .iter()
                .find(|(condition, _)| *condition == name)
                .map(|(_, meaning)| meaning.clone())
        };
        let (old, new) = (of(&old), of(&new));
        let kept = old == new;
        for (sign, meaning) in [
            ("-", old.filter(|_| !kept)),
            (if kept { "=" } else { "+" }, new),
        ] {
            if let Some(meaning) = meaning {
                let _ = write!(text, "\n  {sign} {name}: {meaning}");
            }
        }
    }
    let _ = write!(
        text,
        "\nstate after the change: {}\n\n{}",
        describe_state(after.state_at(now)),
        describe_effect(rule.conditions.effect_of(&after.conditions))
    );
    let (old, new) = (rule.conditions.from, after.conditions.from);
    let has_passed = |from: Option<OffsetDateTime>| from.is_none_or(|from| from <= now);
    if old != new && has_passed(old) && has_passed(new) {
        let _ = write!(
            text,
            "\nBy the clock of this machine ({}), the start has already passed, so changing it \
             would make no difference. The server decides by its own clock.",
            format_time(now)
        );
    }
    text
}

/// A change of the conditions of a rule, for the JSON output.
#[derive(Debug, Serialize)]
struct ConditionsChange<'a> {
    rule: &'a str,
    before: &'a AccessRuleConditions,
    after: &'a AccessRuleConditions,
    effect: AccessRuleEffect,
    changed: bool,
}

fn handle_rule_error(err: AccessRuleError, output_mode: OutputMode) {
    match err {
        AccessRuleError::Refused(reason) => {
            error!("Refused: {reason}. Nothing was changed.");
        }
        AccessRuleError::Changed => error!(
            "The rule was deleted or its conditions were changed since they were read. Nothing \
             was changed. Look at it again."
        ),
        AccessRuleError::Unreadable { rule, attribute } => error!(
            "The rule {rule} has a value of {attribute} that this version of the client can't \
             read. Nothing was changed."
        ),
        AccessRuleError::Client(ClientError::Http(StatusCode::FORBIDDEN, _, opid)) => {
            error!("OperationId: {opid:?}");
            error!("The server refused: access denied. {RULE_ADMINS}");
        }
        AccessRuleError::Client(err) => handle_client_error(err, output_mode),
    }
}

async fn get_rule(
    client: &KubidmClient,
    name: &str,
    output_mode: OutputMode,
) -> Option<AccessRule> {
    match client.idm_access_rule_get(name).await {
        Ok(Some(rule)) => Some(rule),
        Ok(None) => {
            crate::print_not_found(
                output_mode,
                format!(
                    "There is no access rule {name} that you can read. {RULE_ADMINS} For \
                     delegations, use `kubidm delegation`."
                ),
            );
            None
        }
        Err(err) => {
            handle_rule_error(err, output_mode);
            None
        }
    }
}

/// The time on this machine. The server decides with its own.
#[allow(clippy::disallowed_methods)]
fn local_now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

/// Show what the change that `new_conditions` makes to the rule `name` does, and make it once
/// it is confirmed.
async fn change_conditions(
    opt: &KubidmClientParser,
    name: &str,
    change: &AccessRuleChangeOpt,
    new_conditions: impl Fn(&AccessRuleConditions) -> AccessRuleConditions,
) {
    let output_mode = opt.output_mode;
    let client = opt
        .to_client(if change.dry_run {
            OpType::Read
        } else {
            OpType::Write
        })
        .await;
    let Some(rule) = get_rule(&client, name, output_mode).await else {
        return;
    };
    let mut after = rule.clone();
    after.conditions = new_conditions(&rule.conditions);

    let now = local_now();
    if let Err(reason) = rule.check_conditions(&after.conditions, now) {
        return handle_rule_error(AccessRuleError::Refused(reason), output_mode);
    }

    let is_change = rule.conditions != after.conditions;
    let report = |changed: bool, text: &str| match output_mode {
        OutputMode::Json => output_mode.print_struct(&ConditionsChange {
            rule: &rule.name,
            before: &rule.conditions,
            after: &after.conditions,
            effect: rule.conditions.effect_of(&after.conditions),
            changed,
        }),
        OutputMode::Text => println!("{text}"),
    };

    let preview = describe_change(&rule, &after, now);
    match output_mode {
        OutputMode::Text => println!("{preview}\n"),
        // On stderr: the output stays parseable.
        OutputMode::Json => eprintln!("{preview}\n"),
    }
    if !is_change {
        return report(
            false,
            "The rule already has these conditions: nothing to change.",
        );
    }
    if change.dry_run {
        return report(false, "Dry run: no changes were made.");
    }
    if !change.yes {
        let answer = Confirm::new()
            .default(false)
            .with_prompt(format!("Change the conditions of {}?", rule.name))
            .interact();
        match answer {
            Ok(true) => {}
            Ok(false) => return report(false, "No changes were made"),
            Err(err) => {
                error!(
                    ?err,
                    "Could not ask for confirmation, so no changes were made. Run this in a \
                     terminal, or confirm with --yes."
                );
                return;
            }
        }
    }
    // Checked again: the question can have been open for a while.
    match client
        .idm_access_rule_set_conditions(&rule, &after.conditions, local_now())
        .await
    {
        Ok(()) => {
            report(true, "Success");
            // On stderr: the output stays parseable.
            info!(
                "With several servers, look at the rule again with `kubidm system access-rule \
                 show {}` once they have replicated: a change that somebody else made on \
                 another server at the same time is merged with this one.",
                rule.name
            );
        }
        Err(err) => handle_rule_error(err, output_mode),
    }
}

impl AccessRuleOpt {
    pub async fn exec(&self, opt: KubidmClientParser) {
        match self {
            AccessRuleOpt::List { with_conditions } => {
                let client = opt.to_client(OpType::Read).await;
                let mut rules = match client.idm_access_rule_list().await {
                    Ok(rules) => rules,
                    Err(err) => return handle_rule_error(err, opt.output_mode),
                };
                if rules.is_empty() {
                    // On stderr: the output stays parseable.
                    warn!("No access rules to show. {RULE_ADMINS}");
                }
                if *with_conditions {
                    rules.retain(|rule| !rule.conditions.is_empty());
                }
                match opt.output_mode {
                    OutputMode::Json => opt.output_mode.print_struct(&rules),
                    OutputMode::Text => {
                        let now = local_now();
                        rules
                            .iter()
                            .for_each(|rule| println!("{}", list_line(rule, now)));
                    }
                }
            }
            AccessRuleOpt::Show { name } => {
                let client = opt.to_client(OpType::Read).await;
                let Some(rule) = get_rule(&client, name, opt.output_mode).await else {
                    return;
                };
                match opt.output_mode {
                    OutputMode::Json => opt.output_mode.print_struct(&rule),
                    OutputMode::Text => println!("{}", show_text(&rule, local_now())),
                }
            }
            AccessRuleOpt::SetConditions(set) => {
                change_conditions(&opt, &set.name, &set.change, |current| set.apply(current)).await
            }
            AccessRuleOpt::ClearConditions {
                name,
                conditions,
                change,
            } => change_conditions(&opt, name, change, |current| clear(current, conditions)).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{clear, describe_change, list_line, show_text};
    use crate::{AccessRuleOpt, KubidmClientOpt, KubidmClientParser, SystemOpt};
    use clap::Parser;
    use kubidm_client::{AccessRule, AccessRuleConditions, AccessRuleGrants};
    use time::{Duration, OffsetDateTime};
    use uuid::uuid;

    fn now() -> OffsetDateTime {
        OffsetDateTime::UNIX_EPOCH + Duration::days(20_000)
    }

    fn rule(conditions: AccessRuleConditions) -> AccessRule {
        AccessRule {
            uuid: uuid!("11111111-2222-4333-8444-555555555555"),
            name: "read_groups".to_string(),
            description: None,
            enabled: true,
            receiver_groups: vec!["helpers@example.com".to_string()],
            receiver_entry_managers: false,
            target: Some("{\"eq\":[\"class\",\"group\"]}".to_string()),
            grants: AccessRuleGrants {
                read: Some(vec!["name".to_string()]),
                ..Default::default()
            },
            conditions,
        }
    }

    fn all() -> AccessRuleConditions {
        AccessRuleConditions {
            require_reauth: true,
            reauth_max_age: Some(300),
            from: Some(now() - Duration::hours(1)),
            until: Some(now() + Duration::hours(1)),
        }
    }

    fn parse(args: &[&str]) -> Result<AccessRuleOpt, clap::error::ErrorKind> {
        let args = ["kubidm", "system", "access-rule"].iter().chain(args);
        match KubidmClientParser::try_parse_from(args) {
            Ok(KubidmClientParser {
                commands:
                    KubidmClientOpt::System {
                        commands: SystemOpt::AccessRule { commands },
                    },
                ..
            }) => Ok(commands),
            Ok(other) => panic!("Unexpected command: {other:?}"),
            Err(err) => Err(err.kind()),
        }
    }

    /// The conditions that `set-conditions rule` with `args` leaves on a rule.
    fn set(current: &AccessRuleConditions, args: &[&str]) -> AccessRuleConditions {
        let args: Vec<_> = ["set-conditions", "rule"]
            .iter()
            .chain(args)
            .copied()
            .collect();
        match parse(&args) {
            Ok(AccessRuleOpt::SetConditions(set)) => set.apply(current),
            other => panic!("Unexpected result: {other:?}"),
        }
    }

    #[test]
    fn test_set_conditions_keeps_the_others() {
        assert_eq!(
            set(&all(), &["--reauth-max-age", "60"]),
            AccessRuleConditions {
                reauth_max_age: Some(60),
                ..all()
            }
        );
        assert_eq!(
            set(&all(), &["--until", "2030-01-01T02:00:00+02:00"]),
            AccessRuleConditions {
                until: OffsetDateTime::from_unix_timestamp(1_893_456_000).ok(),
                ..all()
            }
        );
        assert_eq!(set(&all(), &["--require-reauth"]), all());
    }

    #[test]
    fn test_clear_conditions_keeps_the_others() {
        let cleared = |args: &[&str]| {
            let args: Vec<_> = ["clear-conditions", "rule"]
                .iter()
                .chain(args)
                .copied()
                .collect();
            match parse(&args) {
                Ok(AccessRuleOpt::ClearConditions { conditions, .. }) => clear(&all(), &conditions),
                other => panic!("Unexpected result: {other:?}"),
            }
        };
        assert_eq!(
            cleared(&["from", "require-reauth"]),
            AccessRuleConditions {
                require_reauth: false,
                from: None,
                ..all()
            }
        );
        assert_eq!(
            cleared(&["reauth-max-age", "until"]),
            AccessRuleConditions {
                reauth_max_age: None,
                until: None,
                ..all()
            }
        );
        assert!(cleared(&["all"]).is_empty());
    }

    #[test]
    fn test_condition_arguments_are_checked() {
        for args in [
            // Nothing to set or to clear.
            &["set-conditions", "rule"][..],
            &["clear-conditions", "rule"],
            &["set-conditions", "rule", "--dry-run"],
            &["set-conditions", "rule", "--reauth-max-age", "0"],
            &["set-conditions", "rule", "--reauth-max-age", "4294967296"],
            // No offset, no time, not a time.
            &["set-conditions", "rule", "--from", "2030-01-01T00:00:00"],
            &["set-conditions", "rule", "--until", "2030-01-01"],
            &["set-conditions", "rule", "--until", "tomorrow"],
            &["clear-conditions", "rule", "target"],
            &["clear-conditions", "rule", "all", "--dry-run", "--yes"],
        ] {
            assert!(parse(args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn test_change_is_described() {
        let before = rule(all());
        let mut after = before.clone();
        after.conditions.reauth_max_age = Some(60);
        after.conditions.until = None;
        let text = describe_change(&before, &after, now());
        for expected in [
            "applies to:  the members of helpers@example.com",
            "may read:    name",
            "\n  = require-reauth: ",
            "\n  - reauth-max-age: only for privileged sessions in which a person authenticated \
             at most 300 seconds",
            "\n  + reauth-max-age: only for privileged sessions in which a person authenticated \
             at most 60 seconds",
            "\n  = from: only from 2024-10-03T23:00:00Z on",
            "\n  - until: only before 2024-10-04T01:00:00Z",
            "gives MORE access than before in one way, and LESS in another",
        ] {
            assert!(text.contains(expected), "{expected}\n---\n{text}");
        }

        after.conditions = AccessRuleConditions::default();
        assert!(describe_change(&before, &after, now()).contains("gives MORE access than before."));
        assert!(describe_change(&after, &before, now()).contains("gives LESS access than before."));
        assert!(describe_change(&before, &before, now()).contains("makes no difference"));
    }

    /// The clock of this machine can be ahead of the one of the server, so removing a start
    /// that seems to have passed is never said to make no difference.
    #[test]
    fn test_removing_a_passed_start_is_not_called_harmless() {
        let before = rule(AccessRuleConditions {
            from: Some(now() - Duration::minutes(5)),
            ..Default::default()
        });
        let after = rule(AccessRuleConditions::default());
        let text = describe_change(&before, &after, now());
        for expected in [
            "gives MORE access than before.",
            "By the clock of this machine (2024-10-04T00:00:00Z), the start has already passed",
            "The server decides by its own clock.",
        ] {
            assert!(text.contains(expected), "{expected}\n---\n{text}");
        }
        // One that is still to come needs no such note.
        let text = describe_change(&before, &after, now() - Duration::hours(1));
        assert!(!text.contains("By the clock"), "{text}");
    }

    /// The same time with another offset is the same condition.
    #[test]
    fn test_same_time_with_another_offset_is_kept() {
        let before = rule(all());
        let mut after = before.clone();
        after.conditions.until = all()
            .until
            .map(|until| until.to_offset(time::macros::offset!(+01:00)));
        let text = describe_change(&before, &after, now());
        assert!(text.contains("\n  = until: "), "{text}");
        assert!(
            !text.contains("\n  + ") && !text.contains("\n  - "),
            "{text}"
        );
    }

    #[test]
    fn test_rule_that_gives_no_access_says_so() {
        let mut ended = rule(all());
        ended.conditions.until = Some(now());
        for text in [list_line(&ended, now()), show_text(&ended, now())] {
            assert!(
                text.contains("gives no access any more since 2024-10-04T00:00:00Z"),
                "{text}"
            );
        }
        ended.enabled = false;
        assert!(list_line(&ended, now()).contains("disabled, it gives no access"));
        assert!(
            show_text(&rule(AccessRuleConditions::default()), now()).contains("conditions:  none")
        );
    }
}
