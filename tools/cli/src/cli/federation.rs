//! Kubidm: `kubidm system federation` (external sign-in providers) and
//! `kubidm person federation` (the link of a person to one).
//!
//! The client secret of a federation is only read from a hidden prompt or a file, and never
//! printed.

use crate::{
    handle_client_error, FederationCreateOpt, FederationField, FederationOpt, KubidmClientParser,
    OpType, OutputMode, PersonFederationOpt,
};
use dialoguer::{Confirm, Password};
use kubidm_client::{ClientError, KubidmClient, Oauth2Federation};
use kubidm_proto::constants::{
    ATTR_CLASS, ATTR_DESCRIPTION, ATTR_NAME, ATTR_OAUTH2_ACCOUNT_PROVIDER,
    ATTR_OAUTH2_ACCOUNT_UNIQUE_USER_ID, ATTR_OAUTH2_ACCOUNT_UNIQUE_USER_SUB,
    ATTR_OAUTH2_AUTHORISATION_ENDPOINT, ATTR_OAUTH2_CLIENT_ID, ATTR_OAUTH2_CLIENT_SECRET,
    ATTR_OAUTH2_ISSUER, ATTR_OAUTH2_JWKS_URI, ATTR_OAUTH2_REQUEST_SCOPES,
    ATTR_OAUTH2_TOKEN_ENDPOINT, ATTR_OAUTH2_TOKEN_INTROSPECT_ENDPOINT, ATTR_SPN, ATTR_UUID,
    ENTRYCLASS_OAUTH2_ACCOUNT,
};
use kubidm_proto::internal::{OperationError, PluginError, SchemaError};
use kubidm_proto::v1::Entry;
use serde::Serialize;
use std::fmt;
use std::path::Path;

impl FederationField {
    fn attribute(self) -> &'static str {
        match self {
            FederationField::ClientId => ATTR_OAUTH2_CLIENT_ID,
            FederationField::Issuer => ATTR_OAUTH2_ISSUER,
            FederationField::AuthorisationEndpoint => ATTR_OAUTH2_AUTHORISATION_ENDPOINT,
            FederationField::TokenEndpoint => ATTR_OAUTH2_TOKEN_ENDPOINT,
            FederationField::JwksUri => ATTR_OAUTH2_JWKS_URI,
            FederationField::TokenIntrospectEndpoint => ATTR_OAUTH2_TOKEN_INTROSPECT_ENDPOINT,
            FederationField::Scope => ATTR_OAUTH2_REQUEST_SCOPES,
            FederationField::Description => ATTR_DESCRIPTION,
        }
    }
}

impl FederationCreateOpt {
    fn federation(&self, client_secret: String) -> Oauth2Federation {
        Oauth2Federation {
            name: self.name.clone(),
            client_id: self.client_id.clone(),
            client_secret,
            issuer: self.issuer.clone(),
            authorisation_endpoint: self.authorisation_endpoint.clone(),
            token_endpoint: self.token_endpoint.clone(),
            jwks_uri: self.jwks_uri.clone(),
            token_introspect_endpoint: self.token_introspect_endpoint.clone(),
            request_scopes: self.scopes.clone(),
            description: self.description.clone(),
        }
    }
}

fn single(entry: &Entry, attr: &str) -> Option<String> {
    entry
        .attrs
        .get(attr)
        .and_then(|values| values.first())
        .cloned()
}

/// The server never returns the client secret. This makes sure it is never printed.
fn without_secret(mut entry: Entry) -> Entry {
    entry.attrs.remove(ATTR_OAUTH2_CLIENT_SECRET);
    entry
}

/// The link of a person to a federation, as far as the caller may read it.
#[derive(Debug, Serialize, PartialEq, Eq)]
struct FederationLinkStatus {
    person: String,
    linked: bool,
    federation: Option<String>,
    login_name: Option<String>,
    subject: Option<String>,
}

impl From<&Entry> for FederationLinkStatus {
    fn from(entry: &Entry) -> Self {
        let federation = single(entry, ATTR_OAUTH2_ACCOUNT_PROVIDER);
        // The class may be readable where the link itself is not.
        let has_class = entry.attrs.get(ATTR_CLASS).is_some_and(|classes| {
            classes
                .iter()
                .any(|class| class.eq_ignore_ascii_case(ENTRYCLASS_OAUTH2_ACCOUNT))
        });
        FederationLinkStatus {
            person: single(entry, ATTR_SPN)
                .or_else(|| single(entry, ATTR_NAME))
                .unwrap_or_default(),
            linked: has_class || federation.is_some(),
            federation,
            login_name: single(entry, ATTR_OAUTH2_ACCOUNT_UNIQUE_USER_ID),
            subject: single(entry, ATTR_OAUTH2_ACCOUNT_UNIQUE_USER_SUB),
        }
    }
}

impl fmt::Display for FederationLinkStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let federation = match (&self.federation, self.linked) {
            (Some(federation), _) => federation.as_str(),
            (None, true) => "linked, but you may not read the link",
            (None, false) => "not linked",
        };
        writeln!(f, "person:     {}", self.person)?;
        write!(f, "federation: {federation}")?;
        if let Some(login_name) = &self.login_name {
            write!(f, "\nlogin name: {login_name}")?;
        }
        if let Some(subject) = &self.subject {
            write!(f, "\nsubject:    {subject}")?;
        }
        Ok(())
    }
}

/// The client secret in what was typed or read from a file.
fn client_secret_from(content: &str) -> Result<&str, &'static str> {
    let secret = content.trim();
    if secret.is_empty() {
        Err("The client secret must not be empty")
    } else if secret.contains(['\r', '\n']) {
        Err("The client secret must be a single line")
    } else {
        Ok(secret)
    }
}

/// Read the client secret from `file`, or from a hidden prompt.
fn read_client_secret(file: Option<&Path>) -> Option<String> {
    let content = match file {
        // The path is not in the message: it could be a secret given in its place.
        Some(path) => match std::fs::read_to_string(path) {
            Ok(content) => content,
            Err(err) => {
                error!(?err, "Failed to read the client secret file");
                return None;
            }
        },
        None => match Password::new().with_prompt("Client secret").interact() {
            Ok(content) => content,
            Err(err) => {
                error!(?err, "Failed to read the client secret");
                return None;
            }
        },
    };
    match client_secret_from(&content) {
        Ok(secret) => Some(secret.to_string()),
        Err(reason) => {
            error!("{reason}");
            None
        }
    }
}

fn confirmed(prompt: String) -> bool {
    matches!(
        Confirm::new().default(false).with_prompt(prompt).interact(),
        Ok(true)
    )
}

/// Report a refusal of the server in the words of `explain`, where it has some.
fn handle_refusal(
    err: ClientError,
    output_mode: OutputMode,
    explain: impl Fn(&OperationError) -> Option<String>,
) {
    if let ClientError::Http(_, Some(reason), opid) = &err {
        if let Some(words) = explain(reason) {
            error!("OperationId: {opid:?}");
            error!("{words}");
            return;
        }
    }
    handle_client_error(err, output_mode);
}

/// Why the server refused to create or change a federation.
fn settings_refusal(reason: &OperationError) -> Option<String> {
    match reason {
        OperationError::InvalidValueState => Some(
            "The server refused these settings. Endpoints must use https (plain http only on a \
             loopback address) without credentials in the URL, and a federation needs a token \
             introspection endpoint or a JWKS URI. The server log has the exact reason."
                .to_string(),
        ),
        _ => None,
    }
}

/// Why the server refused to delete the federation `name`.
fn delete_refusal(name: &str, reason: &OperationError) -> Option<String> {
    match reason {
        OperationError::SchemaViolation(SchemaError::MissingMustAttribute(_)) => Some(format!(
            "The server refused to delete {name}: accounts are still linked to it. Unlink each \
             of them first with `kubidm person federation unlink <account_id>`."
        )),
        _ => None,
    }
}

/// Why the server refused to link `account_id` to `federation`.
fn link_refusal(account_id: &str, federation: &str, reason: &OperationError) -> Option<String> {
    match reason {
        OperationError::InvalidAttribute(message) => {
            Some(format!("The server refused the link: {message}"))
        }
        OperationError::AccessDenied => Some(
            "The server refused the link: access denied. Linking needs membership of \
             idm_oauth2_account_admins, and high privilege accounts (members of \
             idm_high_privilege) can't be linked."
                .to_string(),
        ),
        OperationError::Plugin(PluginError::ReferentialIntegrity(_)) => Some(format!(
            "There is no federation named {federation}. Nothing was changed."
        )),
        // A second value of a single valued attribute: linked since it was read.
        OperationError::SchemaViolation(SchemaError::InvalidAttributeSyntax(_)) => Some(format!(
            "{account_id} already has a link. Unlink them first with \
             `kubidm person federation unlink {account_id}`."
        )),
        _ => None,
    }
}

/// Why the server refused to remove a link.
fn unlink_refusal(reason: &OperationError) -> Option<String> {
    match reason {
        OperationError::AccessDenied => Some(
            "The server refused to remove the link: access denied. It needs membership of \
             idm_oauth2_account_admins, which can't change high privilege accounts."
                .to_string(),
        ),
        _ => None,
    }
}

impl FederationOpt {
    pub async fn exec(&self, opt: KubidmClientParser) {
        match self {
            FederationOpt::List => {
                let client = opt.to_client(OpType::Read).await;
                match client.idm_oauth2_federation_list().await {
                    Ok(entries) => {
                        let entries: Vec<Entry> = entries.into_iter().map(without_secret).collect();
                        match opt.output_mode {
                            OutputMode::Json => {
                                let attrs: Vec<_> =
                                    entries.iter().map(|entry| &entry.attrs).collect();
                                println!(
                                    "{}",
                                    serde_json::to_string(&attrs)
                                        .expect("Failed to serialise json")
                                );
                            }
                            OutputMode::Text => {
                                entries.iter().for_each(|entry| println!("{entry}"))
                            }
                        }
                    }
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            FederationOpt::Get(nopt) => {
                let client = opt.to_client(OpType::Read).await;
                match client.idm_oauth2_federation_get(&nopt.name).await {
                    Ok(Some(entry)) => opt.output_mode.print_message(without_secret(entry)),
                    Ok(None) => crate::print_not_found(opt.output_mode, "No matching entries"),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            FederationOpt::Create(create) => {
                let Some(secret) = read_client_secret(create.client_secret_file.as_deref()) else {
                    return;
                };
                let client = opt.to_client(OpType::Write).await;
                match client
                    .idm_oauth2_federation_create(&create.federation(secret))
                    .await
                {
                    Ok(()) => opt.output_mode.print_message("Success"),
                    Err(e) => handle_refusal(e, opt.output_mode, settings_refusal),
                }
            }
            FederationOpt::Set {
                name,
                field,
                values,
            } => {
                let client = opt.to_client(OpType::Write).await;
                let values: Vec<&str> = values.iter().map(String::as_str).collect();
                match client
                    .idm_oauth2_federation_set_attr(name, field.attribute(), &values)
                    .await
                {
                    Ok(()) => opt.output_mode.print_message("Success"),
                    Err(e) => handle_refusal(e, opt.output_mode, settings_refusal),
                }
            }
            FederationOpt::SetClientSecret {
                name,
                client_secret_file,
            } => {
                let Some(secret) = read_client_secret(client_secret_file.as_deref()) else {
                    return;
                };
                let client = opt.to_client(OpType::Write).await;
                match client
                    .idm_oauth2_federation_set_client_secret(name, &secret)
                    .await
                {
                    Ok(()) => opt.output_mode.print_message("Success"),
                    Err(e) => handle_refusal(e, opt.output_mode, settings_refusal),
                }
            }
            FederationOpt::Delete(nopt) => {
                let name = nopt.name.as_str();
                if !confirmed(format!(
                    "Delete the federation {name}? This operation can NOT be undone."
                )) {
                    opt.output_mode.print_message("No changes were made");
                    return;
                }
                let client = opt.to_client(OpType::Write).await;
                match client.idm_oauth2_federation_delete(name).await {
                    Ok(()) => opt.output_mode.print_message("Success"),
                    Err(e) => {
                        handle_refusal(e, opt.output_mode, |reason| delete_refusal(name, reason))
                    }
                }
            }
        }
    }
}

/// The entry of the person `account_id`. Reports why there is none.
async fn person_entry(
    client: &KubidmClient,
    account_id: &str,
    output_mode: OutputMode,
) -> Option<Entry> {
    match client.idm_person_account_get(account_id).await {
        Ok(Some(entry)) => Some(entry),
        Ok(None) => {
            crate::print_not_found(output_mode, "No matching entries");
            None
        }
        Err(e) => {
            handle_client_error(e, output_mode);
            None
        }
    }
}

impl PersonFederationOpt {
    pub async fn exec(&self, opt: KubidmClientParser) {
        match self {
            PersonFederationOpt::Show(aopt) => {
                let client = opt.to_client(OpType::Read).await;
                let account_id = aopt.aopts.account_id.as_str();
                if let Some(entry) = person_entry(&client, account_id, opt.output_mode).await {
                    opt.output_mode
                        .print_message(FederationLinkStatus::from(&entry));
                }
            }
            PersonFederationOpt::Link {
                aopts,
                federation,
                subject,
                login_name,
            } => {
                let client = opt.to_client(OpType::Write).await;
                let account_id = aopts.account_id.as_str();
                let Some(entry) = person_entry(&client, account_id, opt.output_mode).await else {
                    return;
                };
                let status = FederationLinkStatus::from(&entry);
                if status.linked {
                    error!(
                        "{} is already linked to a sign-in provider ({}). A link is never \
                         replaced: unlink them first with \
                         `kubidm person federation unlink {account_id}`.",
                        status.person,
                        status.federation.as_deref().unwrap_or("not readable")
                    );
                    return;
                }
                let provider = match client.idm_oauth2_federation_get(federation).await {
                    Ok(Some(entry)) => {
                        single(&entry, ATTR_UUID).unwrap_or_else(|| federation.clone())
                    }
                    Ok(None) => {
                        warn!(
                            "Could not check that {federation} is a federation: only \
                             idm_oauth2_client_admins can read them. The server resolves the name."
                        );
                        federation.clone()
                    }
                    Err(e) => return handle_client_error(e, opt.output_mode),
                };
                match client
                    .idm_person_account_federation_link(account_id, &provider, login_name, subject)
                    .await
                {
                    Ok(()) => opt.output_mode.print_message("Success"),
                    Err(e) => handle_refusal(e, opt.output_mode, |reason| {
                        link_refusal(account_id, federation, reason)
                    }),
                }
            }
            PersonFederationOpt::Unlink(aopt) => {
                let client = opt.to_client(OpType::Write).await;
                let account_id = aopt.aopts.account_id.as_str();
                let Some(entry) = person_entry(&client, account_id, opt.output_mode).await else {
                    return;
                };
                let status = FederationLinkStatus::from(&entry);
                if !status.linked {
                    error!(
                        "{} has no link to a sign-in provider that you can see. Nothing was \
                         changed.",
                        status.person
                    );
                    return;
                }
                if !confirmed(format!(
                    "Unlink {} from {}? They can no longer sign in through it.",
                    status.person,
                    status
                        .federation
                        .as_deref()
                        .unwrap_or("their sign-in provider")
                )) {
                    opt.output_mode.print_message("No changes were made");
                    return;
                }
                match client
                    .idm_person_account_federation_unlink(account_id)
                    .await
                {
                    Ok(()) => opt.output_mode.print_message("Success"),
                    Err(e) => handle_refusal(e, opt.output_mode, unlink_refusal),
                }
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::{client_secret_from, link_refusal, FederationLinkStatus};
    use crate::{
        FederationField, FederationOpt, KubidmClientOpt, KubidmClientParser, PersonFederationOpt,
        PersonOpt, SystemOpt,
    };
    use clap::Parser;
    use kubidm_proto::internal::OperationError;
    use kubidm_proto::v1::Entry;
    use std::collections::BTreeMap;

    const CREATE: &[&str] = &[
        "create",
        "idp",
        "--client-id",
        "kubidm",
        "--issuer",
        "https://idp.example.com",
        "--authorisation-endpoint",
        "https://idp.example.com/authorise",
        "--token-endpoint",
        "https://idp.example.com/token",
        "--jwks-uri",
        "https://idp.example.com/keys",
    ];

    fn parse_system(args: &[&str]) -> Result<FederationOpt, clap::Error> {
        let argv = ["kubidm", "system", "federation"].iter().chain(args.iter());
        KubidmClientParser::try_parse_from(argv).map(|parser| match parser.commands {
            KubidmClientOpt::System {
                commands: SystemOpt::Federation { commands },
            } => commands,
            other => panic!("parsed as {other:?}"),
        })
    }

    fn parse_person(args: &[&str]) -> Result<PersonFederationOpt, clap::Error> {
        let argv = ["kubidm", "person", "federation"].iter().chain(args.iter());
        KubidmClientParser::try_parse_from(argv).map(|parser| match parser.commands {
            KubidmClientOpt::Person {
                commands: PersonOpt::Federation { commands },
            } => commands,
            other => panic!("parsed as {other:?}"),
        })
    }

    #[test]
    fn test_federation_create_parse() {
        let mut args = CREATE.to_vec();
        args.extend(["--scope", "openid", "--scope", "email"]);
        match parse_system(&args).expect("parse") {
            FederationOpt::Create(create) => {
                let federation = create.federation("secret".to_string());
                assert_eq!(federation.name, "idp");
                assert_eq!(federation.client_id, "kubidm");
                assert_eq!(federation.request_scopes, ["openid", "email"]);
                assert!(federation.jwks_uri.is_some());
                assert!(federation.token_introspect_endpoint.is_none());
                assert!(create.client_secret_file.is_none());
            }
            other => panic!("parsed as {other:?}"),
        }
    }

    fn create_with(extra: &[&'static str]) -> Vec<&'static str> {
        [CREATE, extra].concat()
    }

    #[test]
    fn test_federation_client_secret_is_no_argument() {
        for args in [
            create_with(&["--client-secret", "hunter2"]),
            create_with(&["--client-secret=hunter2"]),
            vec!["set-client-secret", "idp", "--client-secret=hunter2"],
            vec!["set", "idp", "client-secret", "hunter2"],
        ] {
            match parse_system(&args) {
                Ok(parsed) => panic!("parsed as {parsed:?}"),
                Err(err) => assert!(!err.to_string().contains("hunter2"), "{err}"),
            }
        }
    }

    #[test]
    fn test_federation_set_parse() {
        match parse_system(&["set", "idp", "token-introspect-endpoint"]).expect("parse") {
            FederationOpt::Set { field, values, .. } => {
                assert_eq!(field, FederationField::TokenIntrospectEndpoint);
                assert!(values.is_empty());
            }
            other => panic!("parsed as {other:?}"),
        }
        match parse_system(&["set", "idp", "scope", "openid", "email"]).expect("parse") {
            FederationOpt::Set { field, values, .. } => {
                assert_eq!(field, FederationField::Scope);
                assert_eq!(values, ["openid", "email"]);
            }
            other => panic!("parsed as {other:?}"),
        }
    }

    #[test]
    fn test_person_federation_parse() {
        let link = ["link", "alice", "idp", "--subject", "1234"];
        assert!(parse_person(&link).is_err());
        let link = [&link[..], &["--login-name", "alice@example.com"]].concat();
        match parse_person(&link).expect("parse") {
            PersonFederationOpt::Link {
                aopts,
                federation,
                subject,
                login_name,
            } => {
                assert_eq!(aopts.account_id, "alice");
                assert_eq!(federation, "idp");
                assert_eq!(subject, "1234");
                assert_eq!(login_name, "alice@example.com");
            }
            other => panic!("parsed as {other:?}"),
        }
        assert!(matches!(
            parse_person(&["show", "alice"]),
            Ok(PersonFederationOpt::Show(_))
        ));
        assert!(matches!(
            parse_person(&["unlink", "alice"]),
            Ok(PersonFederationOpt::Unlink(_))
        ));
    }

    #[test]
    fn test_client_secret_from() {
        assert_eq!(client_secret_from("hunter2\n"), Ok("hunter2"));
        assert!(client_secret_from(" \n").is_err());
        assert!(client_secret_from("hunter2\nhunter3\n").is_err());
    }

    fn entry(attrs: &[(&str, &str)]) -> Entry {
        let mut entry = Entry {
            attrs: BTreeMap::new(),
        };
        for (attr, value) in attrs {
            entry
                .attrs
                .entry(attr.to_string())
                .or_default()
                .push(value.to_string());
        }
        entry
    }

    #[test]
    fn test_federation_link_status() {
        let status = FederationLinkStatus::from(&entry(&[("spn", "alice@example.com")]));
        assert!(!status.linked);
        assert!(status.to_string().ends_with("federation: not linked"));

        // Only the class is readable.
        let status =
            FederationLinkStatus::from(&entry(&[("class", "person"), ("class", "oauth2_account")]));
        assert!(status.linked);
        assert!(status.to_string().contains("may not read"));

        let status = FederationLinkStatus::from(&entry(&[
            ("class", "oauth2_account"),
            ("oauth2_account_provider", "idp"),
            ("oauth2_account_unique_user_sub", "1234"),
        ]));
        assert!(status.linked);
        assert_eq!(status.federation.as_deref(), Some("idp"));
        assert_eq!(status.subject.as_deref(), Some("1234"));
    }

    #[test]
    fn test_link_refusal_shows_the_server_reason() {
        let reason = OperationError::InvalidAttribute("alice is high privilege".to_string());
        assert!(link_refusal("alice", "idp", &reason)
            .is_some_and(|words| words.ends_with("alice is high privilege")));
    }
}
