use crate::{
    handle_client_error, GroupGrantTemporaryOpt, GroupOpt, GroupPosix, KubidmClientParser, OpType,
    OutputMode,
};
use kubidm_proto::constants::ATTR_GIDNUMBER;
use kubidm_proto::v1::TimeBoundedMemberGrant;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

mod account_policy;

impl GroupOpt {
    pub async fn exec(&self, opt: KubidmClientParser) {
        match self {
            GroupOpt::List => {
                let client = opt.to_client(OpType::Read).await;
                match client.idm_group_list().await {
                    Ok(r) => match opt.output_mode {
                        OutputMode::Json => {
                            let r_attrs: Vec<_> = r.iter().map(|entry| &entry.attrs).collect();
                            println!(
                                "{}",
                                serde_json::to_string(&r_attrs).expect("Failed to serialise json")
                            );
                        }
                        OutputMode::Text => r.iter().for_each(|ent| println!("{ent}")),
                    },
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            GroupOpt::Search { name } => {
                let client = opt.to_client(OpType::Read).await;
                match client.idm_group_search(name).await {
                    Ok(r) => match opt.output_mode {
                        OutputMode::Json => {
                            let r_attrs: Vec<_> = r.iter().map(|entry| &entry.attrs).collect();
                            println!(
                                "{}",
                                serde_json::to_string(&r_attrs).expect("Failed to serialise json")
                            );
                        }
                        OutputMode::Text => r.iter().for_each(|ent| println!("{ent}")),
                    },
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            GroupOpt::Get(gcopt) => {
                let client = opt.to_client(OpType::Read).await;
                // idm_group_get
                match client.idm_group_get(gcopt.name.as_str()).await {
                    Ok(Some(e)) => opt.output_mode.print_message(e),
                    Ok(None) => crate::print_not_found(
                        opt.output_mode,
                        format!("No matching group '{}'", gcopt.name.as_str()),
                    ),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            GroupOpt::Create {
                name,
                entry_managed_by,
            } => {
                let client = opt.to_client(OpType::Write).await;
                match client
                    .idm_group_create(name.as_str(), entry_managed_by.as_deref())
                    .await
                {
                    Err(err) => {
                        error!("Error -> {:?}", err)
                    }
                    Ok(_) => opt
                        .output_mode
                        .print_message(format!("Successfully created group '{}'", name.as_str())),
                }
            }
            GroupOpt::CreateDynamic {
                name,
                rule,
                entry_managed_by,
            } => {
                let client = opt.to_client(OpType::Write).await;
                match client
                    .idm_group_create_dynamic(
                        name.as_str(),
                        rule.as_str(),
                        entry_managed_by.as_deref(),
                    )
                    .await
                {
                    Err(e) => handle_client_error(e, opt.output_mode),
                    Ok(_) => opt.output_mode.print_message(format!(
                        "Successfully created dynamic group '{}'",
                        name.as_str()
                    )),
                }
            }
            GroupOpt::SetRule { name, rule } => {
                let client = opt.to_client(OpType::Write).await;
                match client
                    .idm_group_set_rule(name.as_str(), rule.as_str())
                    .await
                {
                    Err(e) => handle_client_error(e, opt.output_mode),
                    Ok(_) => opt.output_mode.print_message(format!(
                        "Successfully set the rule of group {}",
                        name.as_str()
                    )),
                }
            }
            GroupOpt::Delete(gcopt) => {
                let client = opt.to_client(OpType::Write).await;
                match client.idm_group_delete(gcopt.name.as_str()).await {
                    Err(e) => handle_client_error(e, opt.output_mode),
                    Ok(_) => opt.output_mode.print_message(format!(
                        "Successfully deleted group {}",
                        gcopt.name.as_str()
                    )),
                }
            }
            GroupOpt::PurgeMembers(gcopt) => {
                let client = opt.to_client(OpType::Write).await;
                match client.idm_group_purge_members(gcopt.name.as_str()).await {
                    Err(e) => handle_client_error(e, opt.output_mode),
                    Ok(_) => opt.output_mode.print_message(format!(
                        "Successfully purged members of group {}",
                        gcopt.name.as_str()
                    )),
                }
            }
            GroupOpt::ListMembers(gcopt) => {
                let client = opt.to_client(OpType::Read).await;
                match client.idm_group_get_members(gcopt.name.as_str()).await {
                    Ok(Some(groups)) => match opt.output_mode {
                        OutputMode::Json => {
                            println!(
                                "{}",
                                serde_json::to_string(&groups)
                                    .expect("Failed to serialise groups to JSON")
                            );
                        }
                        OutputMode::Text => groups.iter().for_each(|m| println!("{m:?}")),
                    },
                    Ok(None) => warn!("No members in group {}", gcopt.name.as_str()),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            GroupOpt::AddMembers(gcopt) => {
                let client = opt.to_client(OpType::Write).await;
                let new_members: Vec<&str> = gcopt.members.iter().map(String::as_str).collect();

                match client
                    .idm_group_add_members(gcopt.name.as_str(), &new_members)
                    .await
                {
                    Ok(_) => opt.output_mode.print_message(format!(
                        "Successfully added {:?} to group \"{}\"",
                        new_members,
                        gcopt.name.as_str()
                    )),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }

            GroupOpt::RemoveMembers(gcopt) => {
                let client = opt.to_client(OpType::Write).await;
                let remove_members: Vec<&str> = gcopt.members.iter().map(String::as_str).collect();

                match client
                    .idm_group_remove_members(gcopt.name.as_str(), &remove_members)
                    .await
                {
                    Err(e) => {
                        error!("Failed to remove members!");
                        handle_client_error(e, opt.output_mode)
                    }
                    Ok(_) => opt.output_mode.print_message(format!(
                        "Successfully removed members from group {}",
                        gcopt.name
                    )),
                }
            }
            GroupOpt::SetMembers(gcopt) => {
                let client = opt.to_client(OpType::Write).await;
                let new_members: Vec<&str> = gcopt.members.iter().map(String::as_str).collect();

                match client
                    .idm_group_set_members(gcopt.name.as_str(), &new_members)
                    .await
                {
                    Err(e) => handle_client_error(e, opt.output_mode),
                    Ok(_) => opt.output_mode.print_message(format!(
                        "Successfully set members for group {}",
                        gcopt.name
                    )),
                }
            }
            GroupOpt::SetMail { name, mail } => {
                let client = opt.to_client(OpType::Write).await;

                let result = if mail.is_empty() {
                    client.idm_group_purge_mail(name.as_str()).await
                } else {
                    client
                        .idm_group_set_mail(name.as_str(), mail.as_slice())
                        .await
                };

                match result {
                    Err(e) => handle_client_error(e, opt.output_mode),
                    Ok(_) => opt.output_mode.print_message(format!(
                        "Successfully set mail for group {}",
                        name.as_str()
                    )),
                }
            }
            GroupOpt::SetDescription { name, description } => {
                let client = opt.to_client(OpType::Write).await;

                let result = if let Some(description) = description {
                    client
                        .idm_group_set_description(name.as_str(), description.as_str())
                        .await
                } else {
                    client.idm_group_purge_description(name.as_str()).await
                };

                match result {
                    Err(e) => handle_client_error(e, opt.output_mode),
                    Ok(_) => opt.output_mode.print_message(format!(
                        "Successfully set description for group {}",
                        name.as_str()
                    )),
                }
            }
            GroupOpt::Rename { name, new_name } => {
                let client = opt.to_client(OpType::Write).await;

                let result = client.group_rename(name.as_str(), new_name.as_str()).await;

                match result {
                    Err(e) => handle_client_error(e, opt.output_mode),
                    Ok(_) => opt
                        .output_mode
                        .print_message(format!("Successfully renamed group {name} to {new_name}")),
                }
            }
            GroupOpt::SetEntryManagedBy {
                name,
                entry_managed_by,
            } => {
                let client = opt.to_client(OpType::Write).await;

                match client
                    .idm_group_set_entry_managed_by(name, entry_managed_by)
                    .await
                {
                    Err(e) => handle_client_error(e, opt.output_mode),
                    Ok(_) => opt.output_mode.print_message(format!(
                        "Successfully set entry manager to '{entry_managed_by}' for group '{name}'"
                    )),
                }
            }
            GroupOpt::Posix { commands } => match commands {
                GroupPosix::Show(gcopt) => {
                    let client = opt.to_client(OpType::Read).await;
                    match client.idm_group_unix_token_get(gcopt.name.as_str()).await {
                        Ok(token) => opt.output_mode.print_message(token),
                        Err(e) => handle_client_error(e, opt.output_mode),
                    }
                }
                GroupPosix::Set(gcopt) => {
                    let client = opt.to_client(OpType::Write).await;
                    match client
                        .idm_group_unix_extend(gcopt.name.as_str(), gcopt.gidnumber)
                        .await
                    {
                        Err(e) => handle_client_error(e, opt.output_mode),
                        Ok(_) => opt.output_mode.print_message(format!(
                            "Success adding POSIX configuration for group {}",
                            gcopt.name
                        )),
                    }
                }
                GroupPosix::ResetGidnumber { group_id } => {
                    let client = opt.to_client(OpType::Write).await;
                    if let Err(e) = client
                        .idm_group_purge_attr(group_id.as_str(), ATTR_GIDNUMBER)
                        .await
                    {
                        handle_client_error(e, opt.output_mode)
                    }
                }
            },
            GroupOpt::AccountPolicy { commands } => commands.exec(opt).await,
            GroupOpt::EnableTemporary { name, max } => {
                let client = opt.to_client(OpType::Write).await;
                match client.idm_group_time_bounded_enable(name, *max).await {
                    Err(e) => handle_client_error(e, opt.output_mode),
                    Ok(_) => opt.output_mode.print_message(format!(
                        "Successfully enabled temporary memberships for group {name}"
                    )),
                }
            }
            GroupOpt::GrantTemporary(gopt) => {
                let Some(valid_until) = grant_valid_until(gopt) else {
                    error!("Unable to determine when the membership ends");
                    return;
                };
                let client = opt.to_client(OpType::Write).await;
                match client
                    .idm_group_time_bounded_member_grant(
                        gopt.name.as_str(),
                        gopt.member.as_str(),
                        gopt.from,
                        valid_until,
                    )
                    .await
                {
                    Err(e) => handle_client_error(e, opt.output_mode),
                    Ok(_) => opt.output_mode.print_message(format!(
                        "Successfully granted {} membership of group {} until {}",
                        gopt.member,
                        gopt.name,
                        format_datetime(&valid_until)
                    )),
                }
            }
            GroupOpt::RevokeTemporary { name, member } => {
                let client = opt.to_client(OpType::Write).await;
                match client
                    .idm_group_time_bounded_member_revoke(name, member)
                    .await
                {
                    Err(e) => handle_client_error(e, opt.output_mode),
                    Ok(_) => opt.output_mode.print_message(format!(
                        "Successfully revoked the temporary membership of {member} in group {name}"
                    )),
                }
            }
            GroupOpt::ListTemporary(gcopt) => {
                let client = opt.to_client(OpType::Read).await;
                match client
                    .idm_group_time_bounded_member_list(gcopt.name.as_str())
                    .await
                {
                    Ok(grants) => match opt.output_mode {
                        OutputMode::Json => println!(
                            "{}",
                            serde_json::to_string(&grants)
                                .expect("Failed to serialise grants to JSON")
                        ),
                        OutputMode::Text => grants
                            .iter()
                            .for_each(|grant| println!("{}", format_grant(grant))),
                    },
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
        } // end match
    }
}

/// Kubidm: the end of a temporary membership, from `--until`, or `--for` after `--from` (or
/// now).
fn grant_valid_until(gopt: &GroupGrantTemporaryOpt) -> Option<OffsetDateTime> {
    if let Some(until) = gopt.until {
        return Some(until);
    }

    let secs = i64::try_from(gopt.duration?).ok()?;
    #[allow(clippy::disallowed_methods)]
    // Allowed as the grant is relative to the current time on the caller's machine.
    let start = gopt.from.unwrap_or_else(OffsetDateTime::now_utc);
    start.checked_add(time::Duration::seconds(secs))
}

fn format_datetime(odt: &OffsetDateTime) -> String {
    odt.format(&Rfc3339).unwrap_or_else(|_| odt.to_string())
}

fn format_grant(grant: &TimeBoundedMemberGrant) -> String {
    let member = grant
        .member_spn
        .clone()
        .unwrap_or_else(|| grant.member.to_string());
    let from = grant
        .valid_from
        .as_ref()
        .map(format_datetime)
        .unwrap_or_else(|| "-".to_string());
    // A server that predates the state does not send it: show nothing then.
    let state = grant
        .state
        .map(|state| format!(" ({state})"))
        .unwrap_or_default();
    format!(
        "{member}: from {from} until {}{state}",
        format_datetime(&grant.valid_until)
    )
}

#[cfg(test)]
mod tests {
    use super::{format_grant, grant_valid_until};
    use crate::{GroupGrantTemporaryOpt, GroupOpt, KubidmClientOpt, KubidmClientParser};
    use clap::Parser;
    use kubidm_proto::v1::{TimeBoundedMemberGrant, TimeBoundedMemberGrantState};
    use time::format_description::well_known::Rfc3339;
    use time::OffsetDateTime;
    use uuid::Uuid;

    fn parse_group(args: &[&str]) -> Result<GroupOpt, clap::Error> {
        let argv = ["kubidm", "group"].iter().chain(args.iter());
        match KubidmClientParser::try_parse_from(argv)?.commands {
            KubidmClientOpt::Group { commands } => Ok(commands),
            other => panic!("not a group command: {other:?}"),
        }
    }

    fn parse_grant(args: &[&str]) -> Result<GroupGrantTemporaryOpt, clap::Error> {
        let mut argv = vec!["grant-temporary", "demo_group", "alice"];
        argv.extend_from_slice(args);
        match parse_group(&argv)? {
            GroupOpt::GrantTemporary(gopt) => Ok(gopt),
            other => panic!("not grant-temporary: {other:?}"),
        }
    }

    fn rfc3339(input: &str) -> OffsetDateTime {
        OffsetDateTime::parse(input, &Rfc3339).expect("valid datetime")
    }

    #[test]
    fn cli_definition_is_valid() {
        use clap::CommandFactory;
        KubidmClientParser::command().debug_assert();
    }

    #[test]
    fn grant_temporary_until() {
        let gopt = parse_grant(&["--until", "2026-12-31T18:00:00Z"]).expect("parse");
        assert_eq!(gopt.name, "demo_group");
        assert_eq!(gopt.member, "alice");
        assert_eq!(gopt.from, None);
        assert_eq!(gopt.duration, None);
        let until = rfc3339("2026-12-31T18:00:00Z");
        assert_eq!(gopt.until, Some(until));
        assert_eq!(grant_valid_until(&gopt), Some(until));

        // An offset other than UTC is kept as the same instant.
        let gopt = parse_grant(&["--until", "2026-12-31T19:00:00+01:00"]).expect("parse");
        assert_eq!(grant_valid_until(&gopt), Some(until));
    }

    #[test]
    fn grant_temporary_for_counts_from_the_start() {
        let gopt = parse_grant(&["--from", "2026-12-01T09:00:00Z", "--for", "8h"]).expect("parse");
        assert_eq!(gopt.from, Some(rfc3339("2026-12-01T09:00:00Z")));
        assert_eq!(gopt.duration, Some(8 * 60 * 60));
        assert_eq!(
            grant_valid_until(&gopt),
            Some(rfc3339("2026-12-01T17:00:00Z"))
        );

        // With --until as well as --from, --until is the end.
        let gopt = parse_grant(&[
            "--from",
            "2026-12-01T09:00:00Z",
            "--until",
            "2026-12-02T09:00:00Z",
        ])
        .expect("parse");
        assert_eq!(
            grant_valid_until(&gopt),
            Some(rfc3339("2026-12-02T09:00:00Z"))
        );
    }

    #[test]
    fn grant_temporary_for_without_from_counts_from_now() {
        #[allow(clippy::disallowed_methods)]
        let before = OffsetDateTime::now_utc();
        let gopt = parse_grant(&["--for", "90m"]).expect("parse");
        let until = grant_valid_until(&gopt).expect("valid until");
        #[allow(clippy::disallowed_methods)]
        let after = OffsetDateTime::now_utc();
        assert!(until >= before + time::Duration::minutes(90));
        assert!(until <= after + time::Duration::minutes(90));
    }

    #[test]
    fn grant_temporary_duration_units() {
        for (input, secs) in [
            ("45", 45),
            ("45s", 45),
            ("2m", 120),
            ("3H", 3 * 3600),
            ("7d", 7 * 86_400),
            ("2w", 14 * 86_400),
        ] {
            let gopt = parse_grant(&["--for", input]).expect("parse");
            assert_eq!(gopt.duration, Some(secs), "--for {input}");
        }
    }

    #[test]
    fn grant_temporary_rejects_bad_arguments() {
        for args in [
            // An end is required.
            &[][..],
            &["--from", "2026-12-01T09:00:00Z"][..],
            // --until and --for are exclusive.
            &["--until", "2026-12-31T18:00:00Z", "--for", "1h"][..],
            // Durations must be positive, whole and in a known unit.
            &["--for", "0"][..],
            &["--for", "0h"][..],
            &["--for", "-1h"][..],
            &["--for", "1.5h"][..],
            &["--for", "5y"][..],
            &["--for", "h"][..],
            &["--for", "99999999999999999999"][..],
            &["--for", "18446744073709551615w"][..],
            // Datetimes must be RFC 3339.
            &["--until", "2026-12-31"][..],
            &["--until", "tomorrow"][..],
            &["--from", "2026-12-01 09:00:00", "--for", "1h"][..],
        ] {
            assert!(parse_grant(args).is_err(), "accepted {args:?}");
        }
        // The member is required.
        assert!(parse_group(&["grant-temporary", "demo_group", "--for", "1h"]).is_err());
    }

    #[test]
    fn grant_temporary_end_out_of_range_is_none() {
        // A duration that fits in seconds but not in a datetime has no end, which the
        // command reports instead of sending a grant.
        let gopt = parse_grant(&["--for", "18446744073709551615"]).expect("parse");
        assert_eq!(grant_valid_until(&gopt), None);
        let gopt = parse_grant(&["--from", "2026-12-01T09:00:00Z", "--for", "1000000000w"])
            .expect("parse");
        assert_eq!(grant_valid_until(&gopt), None);
    }

    #[test]
    fn enable_temporary_max() {
        match parse_group(&["enable-temporary", "demo_group", "--max", "7d"]).expect("parse") {
            GroupOpt::EnableTemporary { name, max } => {
                assert_eq!(name, "demo_group");
                assert_eq!(max, Some(7 * 86_400));
            }
            other => panic!("not enable-temporary: {other:?}"),
        }
        match parse_group(&["enable-temporary", "demo_group"]).expect("parse") {
            GroupOpt::EnableTemporary { max, .. } => assert_eq!(max, None),
            other => panic!("not enable-temporary: {other:?}"),
        }
        // The server stores the maximum as 32 bit seconds.
        assert!(parse_group(&["enable-temporary", "demo_group", "--max", "4294967295"]).is_ok());
        for max in ["4294967296", "10000w", "0", "1x"] {
            assert!(
                parse_group(&["enable-temporary", "demo_group", "--max", max]).is_err(),
                "accepted --max {max}"
            );
        }
    }

    #[test]
    fn revoke_and_list_temporary() {
        match parse_group(&["revoke-temporary", "demo_group", "alice"]).expect("parse") {
            GroupOpt::RevokeTemporary { name, member } => {
                assert_eq!(name, "demo_group");
                assert_eq!(member, "alice");
            }
            other => panic!("not revoke-temporary: {other:?}"),
        }
        assert!(parse_group(&["revoke-temporary", "demo_group"]).is_err());
        match parse_group(&["list-temporary", "demo_group"]).expect("parse") {
            GroupOpt::ListTemporary(named) => assert_eq!(named.name, "demo_group"),
            other => panic!("not list-temporary: {other:?}"),
        }
        assert!(parse_group(&["list-temporary"]).is_err());
    }

    #[test]
    fn format_grant_shows_the_state_when_known() {
        let mut grant = TimeBoundedMemberGrant {
            member: Uuid::nil(),
            member_spn: Some("alice@example.com".to_string()),
            valid_from: None,
            valid_until: OffsetDateTime::UNIX_EPOCH,
            state: Some(TimeBoundedMemberGrantState::Suppressed),
        };
        assert_eq!(
            format_grant(&grant),
            "alice@example.com: from - until 1970-01-01T00:00:00Z (suppressed)"
        );

        // A state from a newer server.
        grant.state = Some(TimeBoundedMemberGrantState::Unknown);
        assert_eq!(
            format_grant(&grant),
            "alice@example.com: from - until 1970-01-01T00:00:00Z (unknown)"
        );

        // A server that predates the state.
        grant.state = None;
        assert_eq!(
            format_grant(&grant),
            "alice@example.com: from - until 1970-01-01T00:00:00Z"
        );
    }
}
