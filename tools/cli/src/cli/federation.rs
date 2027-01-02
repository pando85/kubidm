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
    ATTR_CLASS, ATTR_DESCRIPTION, ATTR_NAME, ATTR_OAUTH2_ACCOUNT_CREDENTIAL_UUID,
    ATTR_OAUTH2_ACCOUNT_PROVIDER, ATTR_OAUTH2_ACCOUNT_UNIQUE_USER_ID,
    ATTR_OAUTH2_ACCOUNT_UNIQUE_USER_SUB, ATTR_OAUTH2_AUTHORISATION_ENDPOINT, ATTR_OAUTH2_CLIENT_ID,
    ATTR_OAUTH2_CLIENT_SECRET, ATTR_OAUTH2_DISPLAY_NAME, ATTR_OAUTH2_ISSUER, ATTR_OAUTH2_JWKS_URI,
    ATTR_OAUTH2_REQUEST_SCOPES, ATTR_OAUTH2_TOKEN_ENDPOINT, ATTR_OAUTH2_TOKEN_INTROSPECT_ENDPOINT,
    ATTR_SPN, ATTR_UUID, ENTRYCLASS_OAUTH2_ACCOUNT,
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
            FederationField::DisplayName => ATTR_OAUTH2_DISPLAY_NAME,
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
            display_name: self.display_name.clone(),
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

fn ask(prompt: String) -> Result<bool, dialoguer::Error> {
    Confirm::new().default(false).with_prompt(prompt).interact()
}

/// Whether the answer to a confirmation is yes. A no changes nothing. A question that could
/// not be asked (there is no terminal) fails the command, so that a script does not take it
/// for done.
fn confirmed(answer: Result<bool, dialoguer::Error>, output_mode: OutputMode) -> bool {
    match answer {
        Ok(true) => true,
        Ok(false) => {
            output_mode.print_message("No changes were made");
            false
        }
        Err(err) => {
            error!(
                ?err,
                "Could not ask for confirmation, so no changes were made. Run this in a terminal."
            );
            false
        }
    }
}

/// Which federation a name stands for.
#[derive(Debug, PartialEq, Eq)]
enum Provider {
    /// The uuid of the federation.
    Found(String),
    /// Federations can be read, and none of them is it.
    Missing,
    /// No federation can be read: there is none, or the caller may not read them.
    Unchecked,
}

/// Find the federation with the name or uuid `wanted`.
fn find_provider(federations: &[Entry], wanted: &str) -> Provider {
    let mut readable = false;
    for entry in federations {
        let (Some(name), Some(uuid)) = (single(entry, ATTR_NAME), single(entry, ATTR_UUID)) else {
            continue;
        };
        if name.eq_ignore_ascii_case(wanted) || uuid.eq_ignore_ascii_case(wanted) {
            return Provider::Found(uuid);
        }
        readable = true;
    }
    if readable {
        Provider::Missing
    } else {
        Provider::Unchecked
    }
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

/// Who manages federations, for the refusals that may come from missing rights.
const FEDERATION_ADMINS: &str = "Federations are managed by members of idm_oauth2_client_admins.";

/// Why the server refused to find or change the federation `name`.
fn access_refusal(name: &str, reason: &OperationError) -> Option<String> {
    match reason {
        OperationError::NoMatchingEntries => Some(format!(
            "There is no federation named {name} that you can change. {FEDERATION_ADMINS}"
        )),
        OperationError::AccessDenied => Some(format!(
            "The server refused: access denied. {FEDERATION_ADMINS}"
        )),
        _ => None,
    }
}

/// Why the server refused to create or change the federation `name`.
fn settings_refusal(name: &str, reason: &OperationError) -> Option<String> {
    match reason {
        OperationError::InvalidValueState => Some(
            "The server refused these settings. Endpoints must use https (plain http only on a \
             loopback address) without credentials in the URL, and a federation needs a token \
             introspection endpoint or a JWKS URI. The server log has the exact reason."
                .to_string(),
        ),
        _ => access_refusal(name, reason),
    }
}

/// Why the server refused to delete the federation `name`.
fn delete_refusal(name: &str, reason: &OperationError) -> Option<String> {
    match reason {
        OperationError::SchemaViolation(SchemaError::MissingMustAttribute(_)) => Some(format!(
            "The server refused to delete {name}: accounts are still linked to it. Unlink each \
             of them first with `kubidm person federation unlink <account_id>`."
        )),
        _ => access_refusal(name, reason),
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

/// Why the server refused to remove the link of `account_id`.
fn unlink_refusal(account_id: &str, reason: &OperationError) -> Option<String> {
    match reason {
        // The link that was shown is not there any more.
        OperationError::NoMatchingEntries => Some(format!(
            "The link of {account_id} was changed or removed since it was read, or you may not \
             change it. Nothing was changed. Look again with \
             `kubidm person federation show {account_id}`."
        )),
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
                        if entries.is_empty() {
                            // On stderr: the output stays parseable.
                            warn!("No federations to show. {FEDERATION_ADMINS}");
                        }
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
                    Ok(None) => crate::print_not_found(
                        opt.output_mode,
                        format!("No matching entries. {FEDERATION_ADMINS}"),
                    ),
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
                    Err(e) => handle_refusal(e, opt.output_mode, |reason| {
                        settings_refusal(&create.name, reason)
                    }),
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
                    Err(e) => {
                        handle_refusal(e, opt.output_mode, |reason| settings_refusal(name, reason))
                    }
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
                    Err(e) => {
                        handle_refusal(e, opt.output_mode, |reason| settings_refusal(name, reason))
                    }
                }
            }
            FederationOpt::Delete(nopt) => {
                let name = nopt.name.as_str();
                let answer = ask(format!(
                    "Delete the federation {name}? This operation can NOT be undone."
                ));
                if !confirmed(answer, opt.output_mode) {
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
                // The server takes the name of any entry, so check it here.
                let federations = match client.idm_oauth2_federation_list().await {
                    Ok(federations) => federations,
                    Err(e) => return handle_client_error(e, opt.output_mode),
                };
                let provider = match find_provider(&federations, federation) {
                    Provider::Found(uuid) => uuid,
                    Provider::Missing => {
                        error!("There is no federation named {federation}. Nothing was changed.");
                        return;
                    }
                    Provider::Unchecked => {
                        warn!(
                            "Could not check that {federation} is a federation: reading them needs \
                             idm_oauth2_client_admins. The server resolves the name."
                        );
                        federation.clone()
                    }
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
                // Names the credential of the shown link, so that a newer link is never removed.
                let Some(credential_uuid) = single(&entry, ATTR_OAUTH2_ACCOUNT_CREDENTIAL_UUID)
                else {
                    error!(
                        "You may not read the link of {}, so it can't be removed. Nothing was \
                         changed.",
                        status.person
                    );
                    return;
                };
                let answer = ask(format!(
                    "Unlink {} from {}? They can no longer sign in through it.",
                    status.person,
                    status
                        .federation
                        .as_deref()
                        .unwrap_or("their sign-in provider")
                ));
                if !confirmed(answer, opt.output_mode) {
                    return;
                }
                match client
                    .idm_person_account_federation_unlink(account_id, Some(&credential_uuid))
                    .await
                {
                    Ok(()) => opt.output_mode.print_message("Success"),
                    Err(e) => handle_refusal(e, opt.output_mode, |reason| {
                        unlink_refusal(account_id, reason)
                    }),
                }
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::{
        client_secret_from, confirmed, find_provider, link_refusal, settings_refusal,
        unlink_refusal, FederationLinkStatus, Provider,
    };
    use crate::{
        FailOnErrorLayer, FederationField, FederationOpt, KubidmClientOpt, KubidmClientParser,
        OutputMode, PersonFederationOpt, PersonOpt, SystemOpt,
    };
    use clap::Parser;
    use kubidm_proto::internal::OperationError;
    use kubidm_proto::v1::Entry;
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tracing_subscriber::layer::SubscriberExt;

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
                assert!(federation.display_name.is_none());
            }
            other => panic!("parsed as {other:?}"),
        }
        match parse_system(&create_with(&["--display-name", "Example Corp"])).expect("parse") {
            FederationOpt::Create(create) => {
                let federation = create.federation("secret".to_string());
                assert_eq!(federation.display_name.as_deref(), Some("Example Corp"));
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
        match parse_system(&["set", "idp", "display-name", "Example Corp"]).expect("parse") {
            FederationOpt::Set { field, values, .. } => {
                assert_eq!(field.attribute(), "oauth2_display_name");
                assert_eq!(values, ["Example Corp"]);
            }
            other => panic!("parsed as {other:?}"),
        }
    }

    #[test]
    fn test_federation_set_client_secret_parse() {
        match parse_system(&["set-client-secret", "idp"]).expect("parse") {
            FederationOpt::SetClientSecret {
                name,
                client_secret_file,
            } => {
                assert_eq!(name, "idp");
                assert!(client_secret_file.is_none());
            }
            other => panic!("parsed as {other:?}"),
        }
        let args = [
            "set-client-secret",
            "idp",
            "--client-secret-file",
            "/run/secrets/idp",
        ];
        match parse_system(&args).expect("parse") {
            FederationOpt::SetClientSecret {
                client_secret_file, ..
            } => assert_eq!(
                client_secret_file.as_deref(),
                Some(Path::new("/run/secrets/idp"))
            ),
            other => panic!("parsed as {other:?}"),
        }
        assert!(parse_system(&["set-client-secret"]).is_err());
    }

    #[test]
    fn test_confirmation_that_can_not_be_asked_fails() {
        static DECLINED: AtomicBool = AtomicBool::new(false);
        static NOT_ASKED: AtomicBool = AtomicBool::new(false);
        let failed_after = |failed: &'static AtomicBool, answer: Result<bool, dialoguer::Error>| {
            let subscriber = tracing_subscriber::registry().with(FailOnErrorLayer { failed });
            tracing::subscriber::with_default(subscriber, || {
                assert!(!confirmed(answer, OutputMode::Text));
            });
            failed.load(Ordering::Relaxed)
        };
        assert!(!failed_after(&DECLINED, Ok(false)));
        let no_terminal = std::io::Error::from(std::io::ErrorKind::NotConnected);
        assert!(failed_after(&NOT_ASKED, Err(no_terminal.into())));
        assert!(confirmed(Ok(true), OutputMode::Text));
    }

    #[test]
    fn test_person_federation_link_values() {
        let parse = |subject: &str| {
            parse_person(&[
                "link",
                "alice",
                "idp",
                "--login-name",
                "Alice",
                "--subject",
                subject,
            ])
        };
        for subject in ["", " 1234", "1234 ", "12\t34", "1234\n"] {
            assert!(parse(subject).is_err(), "{subject:?}");
        }
        match parse("AbC 12").expect("parse") {
            PersonFederationOpt::Link {
                subject,
                login_name,
                ..
            } => {
                assert_eq!(subject, "AbC 12");
                assert_eq!(login_name, "Alice");
            }
            other => panic!("parsed as {other:?}"),
        }
    }

    #[test]
    fn test_find_provider() {
        let federations = [entry(&[("name", "idp"), ("uuid", "1234-ab")])];
        let found = Provider::Found("1234-ab".to_string());
        assert_eq!(find_provider(&federations, "IdP"), found);
        assert_eq!(find_provider(&federations, "1234-AB"), found);
        assert_eq!(find_provider(&federations, "alice"), Provider::Missing);
        assert_eq!(find_provider(&[], "idp"), Provider::Unchecked);
    }

    #[test]
    fn test_refusals_name_the_group() {
        for reason in [
            OperationError::NoMatchingEntries,
            OperationError::AccessDenied,
        ] {
            assert!(settings_refusal("idp", &reason)
                .is_some_and(|words| words.contains("idm_oauth2_client_admins")));
        }
        assert!(unlink_refusal("alice", &OperationError::NoMatchingEntries)
            .is_some_and(|words| words.contains("changed or removed")));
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
    fn test_person_federation_subject_with_hyphen() {
        for wanted in ["-abc", "--Ab_1"] {
            let link = [
                "link",
                "alice",
                "idp",
                "--subject",
                wanted,
                "--login-name",
                "a",
            ];
            match parse_person(&link).expect("parse") {
                PersonFederationOpt::Link { subject, .. } => assert_eq!(subject, wanted),
                other => panic!("parsed as {other:?}"),
            }
        }
        // A forgotten subject must not link the option that follows it.
        for option in ["--debug", "--name=idm_admin", "-d", "--"] {
            let link = [
                "link",
                "alice",
                "idp",
                "--login-name",
                "a",
                "--subject",
                option,
            ];
            assert!(parse_person(&link).is_err(), "{option}");
        }
        assert!(parse_person(&["link", "alice", "idp", "--subject", "--login-name", "a"]).is_err());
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
