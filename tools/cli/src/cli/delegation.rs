//! Kubidm: template driven delegated administration.

use crate::{
    handle_client_error, DelegationGrantOpt, DelegationOpt, KubidmClientParser, OpType, OutputMode,
};
use kubidm_proto::internal::Filter as ProtoFilter;
use kubidm_proto::v1::{DelegationGrant, DelegationGroup};

fn print_grant(output_mode: OutputMode, grant: &DelegationGrant) {
    match output_mode {
        OutputMode::Json => println!(
            "{}",
            serde_json::to_string(grant).unwrap_or_else(|_| format!("{grant:?}"))
        ),
        OutputMode::Text => {
            let group = |group: &DelegationGroup| {
                group.spn.clone().unwrap_or_else(|| group.uuid.to_string())
            };
            println!("name: {}", grant.name);
            println!("uuid: {}", grant.uuid);
            println!(
                "template: {}",
                grant.template.as_deref().unwrap_or("(unknown)")
            );
            for receiver in grant.receivers.iter() {
                println!("receiver: {}", group(receiver));
            }
            println!(
                "scope: {}",
                grant
                    .scope
                    .as_ref()
                    .map(group)
                    .unwrap_or_else(|| "(deleted)".to_string())
            );
            if let Some(filter) = &grant.filter {
                println!(
                    "filter: {}",
                    serde_json::to_string(filter).unwrap_or_else(|_| format!("{filter:?}"))
                );
            }
            println!(
                "delegated by: {}",
                grant
                    .delegated_by
                    .as_ref()
                    .map(group)
                    .unwrap_or_else(|| "(deleted)".to_string())
            );
            for drift in grant.drift.iter() {
                println!("drift: {drift}");
            }
            println!("enabled: {}", grant.enabled);
        }
    }
}

impl DelegationGrantOpt {
    /// The `--filter` argument, a JSON filter, if given.
    pub(crate) fn parse_filter(&self) -> Result<Option<ProtoFilter>, serde_json::Error> {
        self.filter
            .as_deref()
            .map(serde_json::from_str::<ProtoFilter>)
            .transpose()
    }
}

impl DelegationOpt {
    pub async fn exec(&self, opt: KubidmClientParser) {
        match self {
            DelegationOpt::List => {
                let client = opt.to_client(OpType::Read).await;
                match client.delegation_list().await {
                    Ok(grants) => match opt.output_mode {
                        OutputMode::Json => println!(
                            "{}",
                            serde_json::to_string(&grants)
                                .unwrap_or_else(|_| format!("{grants:?}"))
                        ),
                        OutputMode::Text => {
                            if grants.is_empty() {
                                println!("No delegations");
                            }
                            for grant in grants.iter() {
                                print_grant(opt.output_mode, grant);
                                println!();
                            }
                        }
                    },
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            DelegationOpt::Get(named) => {
                let client = opt.to_client(OpType::Read).await;
                match client.delegation_get(&named.name).await {
                    Ok(grant) => print_grant(opt.output_mode, &grant),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            DelegationOpt::Grant(grant_opt) => {
                let filter = match grant_opt.parse_filter() {
                    Ok(filter) => filter,
                    Err(e) => {
                        error!("Invalid --filter, expected a JSON filter: {:?}", e);
                        std::process::exit(1);
                    }
                };
                let client = opt.to_client(OpType::Write).await;
                match client
                    .delegation_grant(
                        &grant_opt.template,
                        &grant_opt.receiver,
                        &grant_opt.scope,
                        filter,
                    )
                    .await
                {
                    Ok(grant) => print_grant(opt.output_mode, &grant),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            DelegationOpt::Revoke(named) => {
                let client = opt.to_client(OpType::Write).await;
                match client.delegation_revoke(&named.name).await {
                    Ok(()) => opt
                        .output_mode
                        .print_message(format!("Revoked delegation {}", named.name)),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use crate::{DelegationOpt, KubidmClientOpt, KubidmClientParser};
    use clap::Parser;
    use kubidm_proto::internal::Filter as ProtoFilter;

    fn parse(args: &[&str]) -> Result<DelegationOpt, clap::Error> {
        let argv = ["kubidm", "delegation"].iter().chain(args.iter());
        KubidmClientParser::try_parse_from(argv).map(|parser| match parser.commands {
            KubidmClientOpt::Delegation { commands } => commands,
            other => panic!("parsed as {other:?}"),
        })
    }

    #[test]
    fn delegation_list_get_revoke() {
        assert!(matches!(parse(&["list"]), Ok(DelegationOpt::List)));
        match parse(&[
            "get",
            "delegation_helpdesk_0011223344556677_8899aabbccddeeff",
        ]) {
            Ok(DelegationOpt::Get(named)) => assert_eq!(
                named.name,
                "delegation_helpdesk_0011223344556677_8899aabbccddeeff"
            ),
            other => panic!("{other:?}"),
        }
        match parse(&["revoke", "00000000-0000-0000-0000-000000000001"]) {
            Ok(DelegationOpt::Revoke(named)) => {
                assert_eq!(named.name, "00000000-0000-0000-0000-000000000001")
            }
            other => panic!("{other:?}"),
        }
        // The name is required.
        assert!(parse(&["get"]).is_err());
        assert!(parse(&["revoke"]).is_err());
        assert!(parse(&["no_such_command"]).is_err());
    }

    #[test]
    fn delegation_grant() {
        let args = [
            "grant",
            "--template",
            "helpdesk",
            "--receiver",
            "helpers",
            "--scope",
            "staff@example.com",
        ];
        match parse(&args) {
            Ok(DelegationOpt::Grant(grant)) => {
                assert_eq!(grant.template, "helpdesk");
                assert_eq!(grant.receiver, "helpers");
                assert_eq!(grant.scope, "staff@example.com");
                assert_eq!(grant.filter, None);
                assert_eq!(grant.parse_filter().ok(), Some(None));
            }
            other => panic!("{other:?}"),
        }

        // Template, receiver and scope are all required.
        for missing in [1, 3, 5] {
            let mut partial = args.to_vec();
            partial.drain(missing..missing + 2);
            assert!(parse(&partial).is_err(), "{partial:?}");
        }

        // The filter is JSON, as documented in the help.
        let mut with_filter = args.to_vec();
        with_filter.extend(["--filter", r#"{"pres":"mail"}"#]);
        match parse(&with_filter) {
            Ok(DelegationOpt::Grant(grant)) => assert_eq!(
                grant.parse_filter().ok(),
                Some(Some(ProtoFilter::Pres("mail".to_string())))
            ),
            other => panic!("{other:?}"),
        }
        let mut nested = args.to_vec();
        nested.extend([
            "--filter",
            r#"{"and":[{"eq":["class","person"]},{"andnot":{"pres":"mail"}}]}"#,
        ]);
        match parse(&nested) {
            Ok(DelegationOpt::Grant(grant)) => assert_eq!(
                grant.parse_filter().ok(),
                Some(Some(ProtoFilter::And(vec![
                    ProtoFilter::Eq("class".to_string(), "person".to_string()),
                    ProtoFilter::AndNot(Box::new(ProtoFilter::Pres("mail".to_string()))),
                ])))
            ),
            other => panic!("{other:?}"),
        }
        // A filter that is not JSON is parsed by clap, and refused before any request.
        let mut invalid = args.to_vec();
        invalid.extend(["--filter", "mail=*"]);
        match parse(&invalid) {
            Ok(DelegationOpt::Grant(grant)) => assert!(grant.parse_filter().is_err()),
            other => panic!("{other:?}"),
        }
    }
}
