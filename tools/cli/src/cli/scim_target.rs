//! Kubidm: `kubidm system scim-target`, outbound SCIM provisioning targets.

use crate::{
    handle_client_error, KubidmClientParser, OpType, ScimTargetDeprovisionMode, ScimTargetOpt,
};
use kubidm_proto::constants::{
    ATTR_DESCRIPTION, ATTR_NAME, ATTR_SCIM_TARGET_DEPROVISION_DELETE, ATTR_SCIM_TARGET_DRY_RUN,
    ATTR_SCIM_TARGET_ENABLED, ATTR_SCIM_TARGET_GROUP, ATTR_SCIM_TARGET_LAST_ERROR,
    ATTR_SCIM_TARGET_LAST_SUCCESS, ATTR_SCIM_TARGET_PENDING, ATTR_SCIM_TARGET_PUSH_SCOPE_GROUPS,
    ATTR_SCIM_TARGET_RECONCILE_INTERVAL, ATTR_SCIM_TARGET_RECONCILE_REQUEST,
    ATTR_SCIM_TARGET_SCOPE_GROUP, ATTR_SCIM_TARGET_URL,
    SCIM_TARGET_DEFAULT_RECONCILE_INTERVAL_SECS,
};
use kubidm_proto::v1::Entry;
use serde::Serialize;
use std::fmt;
use std::io::{self, BufRead};
use uuid::Uuid;

/// The configuration and provisioning status of a target, with the defaults applied.
#[derive(Debug, Serialize)]
struct ScimTargetStatus {
    name: String,
    description: Option<String>,
    url: Option<String>,
    enabled: bool,
    dry_run: bool,
    deprovision: &'static str,
    push_scope_groups: bool,
    scope_groups: Vec<String>,
    groups: Vec<String>,
    reconcile_interval_secs: u32,
    last_success: Option<String>,
    last_error: Option<String>,
    pending: Option<u32>,
}

fn single(entry: &Entry, attr: &str) -> Option<String> {
    entry
        .attrs
        .get(attr)
        .and_then(|values| values.first())
        .cloned()
}

fn flag(entry: &Entry, attr: &str) -> bool {
    single(entry, attr).is_some_and(|value| value.eq_ignore_ascii_case("true"))
}

impl From<&Entry> for ScimTargetStatus {
    fn from(entry: &Entry) -> Self {
        let multi = |attr: &str| entry.attrs.get(attr).cloned().unwrap_or_default();
        ScimTargetStatus {
            name: single(entry, ATTR_NAME).unwrap_or_default(),
            description: single(entry, ATTR_DESCRIPTION),
            url: single(entry, ATTR_SCIM_TARGET_URL),
            enabled: flag(entry, ATTR_SCIM_TARGET_ENABLED),
            dry_run: flag(entry, ATTR_SCIM_TARGET_DRY_RUN),
            deprovision: if flag(entry, ATTR_SCIM_TARGET_DEPROVISION_DELETE) {
                "delete"
            } else {
                "deactivate"
            },
            push_scope_groups: flag(entry, ATTR_SCIM_TARGET_PUSH_SCOPE_GROUPS),
            scope_groups: multi(ATTR_SCIM_TARGET_SCOPE_GROUP),
            groups: multi(ATTR_SCIM_TARGET_GROUP),
            reconcile_interval_secs: single(entry, ATTR_SCIM_TARGET_RECONCILE_INTERVAL)
                .and_then(|value| value.parse().ok())
                .unwrap_or(SCIM_TARGET_DEFAULT_RECONCILE_INTERVAL_SECS),
            last_success: single(entry, ATTR_SCIM_TARGET_LAST_SUCCESS),
            last_error: single(entry, ATTR_SCIM_TARGET_LAST_ERROR),
            pending: single(entry, ATTR_SCIM_TARGET_PENDING).and_then(|value| value.parse().ok()),
        }
    }
}

impl fmt::Display for ScimTargetStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let or_none = |value: &Option<String>| value.clone().unwrap_or_else(|| "-".to_string());
        let list = |values: &[String]| {
            if values.is_empty() {
                "-".to_string()
            } else {
                values.join(", ")
            }
        };
        writeln!(f, "name:              {}", self.name)?;
        if let Some(description) = &self.description {
            writeln!(f, "description:       {description}")?;
        }
        writeln!(f, "url:               {}", or_none(&self.url))?;
        writeln!(f, "enabled:           {}", self.enabled)?;
        writeln!(f, "dry run:           {}", self.dry_run)?;
        writeln!(f, "deprovision:       {}", self.deprovision)?;
        writeln!(f, "scope groups:      {}", list(&self.scope_groups))?;
        writeln!(f, "push scope groups: {}", self.push_scope_groups)?;
        writeln!(f, "groups:            {}", list(&self.groups))?;
        writeln!(f, "reconcile every:   {}s", self.reconcile_interval_secs)?;
        writeln!(f, "last success:      {}", or_none(&self.last_success))?;
        writeln!(f, "last error:        {}", or_none(&self.last_error))?;
        write!(
            f,
            "pending changes:   {}",
            self.pending
                .map(|pending| pending.to_string())
                .unwrap_or_else(|| "-".to_string())
        )
    }
}

/// Read the bearer token: from the first line of stdin, or from a hidden prompt.
fn read_bearer_token(from_stdin: bool) -> Option<String> {
    let token = if from_stdin {
        let mut line = String::new();
        if let Err(err) = io::stdin().lock().read_line(&mut line) {
            error!(?err, "Failed to read the bearer token from stdin");
            return None;
        }
        line
    } else {
        match dialoguer::Password::new()
            .with_prompt("Bearer token")
            .interact()
        {
            Ok(token) => token,
            Err(err) => {
                error!(?err, "Failed to read the bearer token");
                return None;
            }
        }
    };
    let token = token.trim().to_string();
    if token.is_empty() {
        error!("The bearer token must not be empty");
        return None;
    }
    Some(token)
}

impl ScimTargetOpt {
    pub async fn exec(&self, opt: KubidmClientParser) {
        match self {
            ScimTargetOpt::List => {
                let client = opt.to_client(OpType::Read).await;
                match client.idm_scim_target_list().await {
                    Ok(targets) if targets.is_empty() => {
                        opt.output_mode.print_message("No SCIM targets found")
                    }
                    Ok(targets) => opt.output_mode.print_vec(&targets),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            ScimTargetOpt::Get(nopt) => {
                let client = opt.to_client(OpType::Read).await;
                match client.idm_scim_target_get(nopt.name.as_str()).await {
                    Ok(Some(e)) => opt.output_mode.print_message(e),
                    Ok(None) => crate::print_not_found(opt.output_mode, "No matching entries"),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            ScimTargetOpt::Status(nopt) => {
                let client = opt.to_client(OpType::Read).await;
                match client.idm_scim_target_get(nopt.name.as_str()).await {
                    Ok(Some(e)) => opt.output_mode.print_message(ScimTargetStatus::from(&e)),
                    Ok(None) => crate::print_not_found(opt.output_mode, "No matching entries"),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            ScimTargetOpt::Create {
                name,
                url,
                description,
            } => {
                let client = opt.to_client(OpType::Write).await;
                match client
                    .idm_scim_target_create(name, url, description.as_deref())
                    .await
                {
                    Ok(()) => opt.output_mode.print_message("Success"),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            ScimTargetOpt::Delete(nopt) => {
                let client = opt.to_client(OpType::Write).await;
                match client.idm_scim_target_delete(nopt.name.as_str()).await {
                    Ok(()) => opt.output_mode.print_message("Success"),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            ScimTargetOpt::SetUrl { name, url } => {
                set_attr(&opt, name, ATTR_SCIM_TARGET_URL, &[url.as_str()]).await
            }
            ScimTargetOpt::SetBearerToken { name, from_stdin } => {
                let Some(token) = read_bearer_token(*from_stdin) else {
                    return;
                };
                let client = opt.to_client(OpType::Write).await;
                match client.idm_scim_target_set_bearer_token(name, &token).await {
                    Ok(()) => opt.output_mode.print_message("Success"),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            ScimTargetOpt::RemoveBearerToken(nopt) => {
                let client = opt.to_client(OpType::Write).await;
                match client
                    .idm_scim_target_remove_bearer_token(nopt.name.as_str())
                    .await
                {
                    Ok(()) => opt.output_mode.print_message("Success"),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            ScimTargetOpt::AddScopeGroup { name, groups } => {
                add_attr(&opt, name, ATTR_SCIM_TARGET_SCOPE_GROUP, groups).await
            }
            ScimTargetOpt::RemoveScopeGroup { name, groups } => {
                remove_attr(&opt, name, ATTR_SCIM_TARGET_SCOPE_GROUP, groups).await
            }
            ScimTargetOpt::AddGroup { name, groups } => {
                add_attr(&opt, name, ATTR_SCIM_TARGET_GROUP, groups).await
            }
            ScimTargetOpt::RemoveGroup { name, groups } => {
                remove_attr(&opt, name, ATTR_SCIM_TARGET_GROUP, groups).await
            }
            ScimTargetOpt::PushScopeGroups { name, enabled } => {
                set_flag(&opt, name, ATTR_SCIM_TARGET_PUSH_SCOPE_GROUPS, *enabled).await
            }
            ScimTargetOpt::Enable(nopt) => {
                set_flag(&opt, &nopt.name, ATTR_SCIM_TARGET_ENABLED, true).await
            }
            ScimTargetOpt::Disable(nopt) => {
                set_flag(&opt, &nopt.name, ATTR_SCIM_TARGET_ENABLED, false).await
            }
            ScimTargetOpt::DryRun { name, enabled } => {
                set_flag(&opt, name, ATTR_SCIM_TARGET_DRY_RUN, *enabled).await
            }
            ScimTargetOpt::DeprovisionMode { name, mode } => {
                set_flag(
                    &opt,
                    name,
                    ATTR_SCIM_TARGET_DEPROVISION_DELETE,
                    *mode == ScimTargetDeprovisionMode::Delete,
                )
                .await
            }
            ScimTargetOpt::SetReconcileInterval { name, seconds } => {
                set_attr(
                    &opt,
                    name,
                    ATTR_SCIM_TARGET_RECONCILE_INTERVAL,
                    &[seconds.to_string().as_str()],
                )
                .await
            }
            ScimTargetOpt::Reconcile(named) => {
                // Any new value asks for a reconcile; the engine remembers the last one it ran.
                let request = Uuid::new_v4().to_string();
                set_attr(
                    &opt,
                    &named.name,
                    ATTR_SCIM_TARGET_RECONCILE_REQUEST,
                    &[request.as_str()],
                )
                .await
            }
        }
    }
}

async fn set_attr(opt: &KubidmClientParser, name: &str, attr: &str, values: &[&str]) {
    let client = opt.to_client(OpType::Write).await;
    match client.idm_scim_target_set_attr(name, attr, values).await {
        Ok(()) => opt.output_mode.print_message("Success"),
        Err(e) => handle_client_error(e, opt.output_mode),
    }
}

async fn set_flag(opt: &KubidmClientParser, name: &str, attr: &str, value: bool) {
    set_attr(opt, name, attr, &[if value { "true" } else { "false" }]).await
}

async fn add_attr(opt: &KubidmClientParser, name: &str, attr: &str, values: &[String]) {
    let values: Vec<&str> = values.iter().map(String::as_str).collect();
    let client = opt.to_client(OpType::Write).await;
    match client.idm_scim_target_add_attr(name, attr, &values).await {
        Ok(()) => opt.output_mode.print_message("Success"),
        Err(e) => handle_client_error(e, opt.output_mode),
    }
}

async fn remove_attr(opt: &KubidmClientParser, name: &str, attr: &str, values: &[String]) {
    let values: Vec<&str> = values.iter().map(String::as_str).collect();
    let client = opt.to_client(OpType::Write).await;
    match client
        .idm_scim_target_remove_attr(name, attr, &values)
        .await
    {
        Ok(()) => opt.output_mode.print_message("Success"),
        Err(e) => handle_client_error(e, opt.output_mode),
    }
}
