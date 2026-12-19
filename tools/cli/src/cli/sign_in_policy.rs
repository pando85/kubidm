use kubidm_proto::constants::{
    ATTR_DESCRIPTION, ATTR_SIGN_IN_POLICY_CLIENT, ATTR_SIGN_IN_POLICY_CREDENTIAL_TYPE_MINIMUM,
    ATTR_SIGN_IN_POLICY_GROUP, ATTR_SIGN_IN_POLICY_MAX_AUTH_AGE, ATTR_SIGN_IN_POLICY_REPORT_ONLY,
    ATTR_SIGN_IN_POLICY_SOURCE_CIDR, ATTR_SIGN_IN_POLICY_TIME_WINDOW,
};

use crate::{
    handle_client_error, KubidmClientParser, OpType, OutputMode, SignInPolicyField, SignInPolicyOpt,
};

impl SignInPolicyField {
    fn attribute(self) -> &'static str {
        match self {
            SignInPolicyField::Client => ATTR_SIGN_IN_POLICY_CLIENT,
            SignInPolicyField::Group => ATTR_SIGN_IN_POLICY_GROUP,
            SignInPolicyField::CredentialTypeMinimum => ATTR_SIGN_IN_POLICY_CREDENTIAL_TYPE_MINIMUM,
            SignInPolicyField::MaxAuthAge => ATTR_SIGN_IN_POLICY_MAX_AUTH_AGE,
            SignInPolicyField::SourceCidr => ATTR_SIGN_IN_POLICY_SOURCE_CIDR,
            SignInPolicyField::TimeWindow => ATTR_SIGN_IN_POLICY_TIME_WINDOW,
            SignInPolicyField::ReportOnly => ATTR_SIGN_IN_POLICY_REPORT_ONLY,
            SignInPolicyField::Description => ATTR_DESCRIPTION,
        }
    }
}

impl SignInPolicyOpt {
    pub async fn exec(&self, opt: KubidmClientParser) {
        match self {
            SignInPolicyOpt::List => {
                let client = opt.to_client(OpType::Read).await;
                match client.idm_sign_in_policy_list().await {
                    Ok(entries) => match opt.output_mode {
                        OutputMode::Json => {
                            let attrs: Vec<_> = entries.iter().map(|entry| &entry.attrs).collect();
                            println!(
                                "{}",
                                serde_json::to_string(&attrs).expect("Failed to serialise json")
                            );
                        }
                        OutputMode::Text => entries.iter().for_each(|entry| println!("{entry}")),
                    },
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            SignInPolicyOpt::Get(nopt) => {
                let client = opt.to_client(OpType::Read).await;
                match client.idm_sign_in_policy_get(&nopt.name).await {
                    Ok(Some(entry)) => opt.output_mode.print_message(entry),
                    Ok(None) => crate::print_not_found(opt.output_mode, "No matching entries"),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            SignInPolicyOpt::Create {
                name,
                clients,
                description,
            } => {
                let client = opt.to_client(OpType::Write).await;
                let clients: Vec<&str> = clients.iter().map(String::as_str).collect();
                match client
                    .idm_sign_in_policy_create(name, description.as_deref(), &clients)
                    .await
                {
                    Ok(_) => opt.output_mode.print_message("Success"),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            SignInPolicyOpt::Set {
                name,
                field,
                values,
            } => {
                let client = opt.to_client(OpType::Write).await;
                let values: Vec<&str> = values.iter().map(String::as_str).collect();
                match client
                    .idm_sign_in_policy_set_attr(name, field.attribute(), &values)
                    .await
                {
                    Ok(_) => opt.output_mode.print_message("Success"),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            SignInPolicyOpt::Delete(nopt) => {
                let client = opt.to_client(OpType::Write).await;
                match client.idm_sign_in_policy_delete(&nopt.name).await {
                    Ok(_) => opt.output_mode.print_message("Success"),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
        }
    }
}
