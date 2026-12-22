//! Kubidm guard for the release rule on [KUBIDM_EXTENSION_TGT_LEVEL] (see AGENTS.md):
//! the fork's stored data is recorded per extension level in
//! `scripts/kubidm-extension-level.json`, and the code must match it.
//!
//! The snapshot has two lists, so that an upstream sync never forces a fork level:
//!
//! - `fork`: what the fork adds to the upstream schema and stored values. A change needs a
//!   new level, which `scripts/check-extension-level.py` enforces.
//! - `upstream`: the stored value variants shared with upstream, which may change without a
//!   level. `scripts/check-storage-contract.py` checks them against the upstream source.

use crate::migration_data::{dl_1_13 as upstream_dl, system};
use crate::prelude::*;
use crate::schema::{SchemaAttribute, SchemaClass, SchemaTransaction};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const SNAPSHOT: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../scripts/kubidm-extension-level.json"
);
const UPDATE_ENV: &str = "KUBIDM_UPDATE_EXTENSION_SNAPSHOT";
/// The UUID namespace of fork schema attributes and classes.
const FORK_SCHEMA_PREFIX: &str = "00000000-0000-0000-0000-ffff4b55";

/// Sources of the stored enums shared with upstream. A variant tagged `KUBIDM_` is the
/// fork's. `None` takes every enum of the file.
const SHARED_ENUMS: &[(&str, Option<&[&str]>)] = &[
    (include_str!("../be/dbvalue.rs"), None),
    (include_str!("../be/dbentry.rs"), None),
    (include_str!("../be/dbrepl.rs"), None),
    (include_str!("../be/keystorage.rs"), None),
    (
        include_str!("../../../../proto/src/v1/message.rs"),
        Some(&["OutboundMessage"]),
    ),
    (
        include_str!("../../../../proto/src/internal/mod.rs"),
        Some(&["UiHint"]),
    ),
];

/// Fork-only enums stored inside attribute values (as JSON or strings). Add every new one.
const FORK_ENUMS: &[(&str, &[&str])] = &[
    (
        include_str!("../../../../proto/src/v1/access_review.rs"),
        &[
            "AccessReviewAction",
            "AccessReviewBlocker",
            "AccessReviewMemberKind",
            "AccessReviewOutcome",
        ],
    ),
    (
        include_str!("../idm/approval.rs"),
        &[
            "ApprovalDecisionAction",
            "ApprovalOperationType",
            "ApprovalPattern",
            "ApprovalRequestState",
        ],
    ),
    (include_str!("approval.rs"), &["ApprovalMemberKind"]),
];

#[derive(Serialize, Deserialize)]
struct Snapshot {
    level: u32,
    fork: BTreeSet<String>,
    upstream: BTreeSet<String>,
}

/// The variants of the enums declared at the top level of a rustfmt formatted source, as
/// `Enum::Variant` followed by the serde rename of the variant, if any.
fn enum_variants(source: &str, only: Option<&[&str]>) -> Vec<String> {
    let mut found = BTreeSet::new();
    let mut variants = Vec::new();
    let mut current: Option<&str> = None;
    let mut rename = None;

    for line in source.lines() {
        if let Some(name) = current {
            if line == "}" {
                current = None;
            } else if let Some(attr) = line.strip_prefix("    #[serde(rename = \"") {
                rename = attr.split('"').next();
            } else if let Some(rest) = line.strip_prefix("    ") {
                if rest.starts_with(|c: char| c.is_ascii_uppercase()) {
                    let variant: String =
                        rest.chars().take_while(|c| c.is_alphanumeric()).collect();
                    let tag = rename.take().map(|t| format!(" {t}")).unwrap_or_default();
                    variants.push(format!("value {name}::{variant}{tag}"));
                }
            }
            continue;
        }

        let declaration = line
            .strip_prefix("pub(crate) ")
            .or_else(|| line.strip_prefix("pub "))
            .unwrap_or(line);
        if let Some(rest) = declaration.strip_prefix("enum ") {
            let name = rest
                .split(|c: char| !c.is_alphanumeric())
                .next()
                .unwrap_or_default();
            if only.is_none_or(|only| only.contains(&name)) {
                found.insert(name);
                current = Some(name);
                rename = None;
            }
        }
    }

    for name in only.unwrap_or_default() {
        assert!(found.contains(name), "stored enum {name} not found");
    }
    variants
}

fn attribute_line(attr: &SchemaAttribute) -> String {
    let count = if attr.multivalue { "multi" } else { "single" };
    format!("attribute {} {:?} {count}", attr.name, attr.syntax)
}

/// The members of a class that decide whether an entry is valid.
fn class_members(class: &SchemaClass) -> BTreeSet<String> {
    let may = class.systemmay.iter().chain(&class.may);
    let must = class.systemmust.iter().chain(&class.must);
    may.map(|a| format!("may {a}"))
        .chain(must.map(|a| format!("must {a}")))
        .chain(
            class
                .systemsupplements
                .iter()
                .chain(&class.supplements)
                .map(|c| format!("supplements {c}")),
        )
        .chain(
            class
                .systemexcludes
                .iter()
                .chain(&class.excludes)
                .map(|c| format!("excludes {c}")),
        )
        .collect()
}

/// What the loaded schema adds to (or removes from) the upstream definitions.
fn fork_schema(schema: &impl SchemaTransaction) -> BTreeSet<String> {
    // An upstream sync that raises the target level must change `upstream_dl`.
    const { assert!(DOMAIN_TGT_LEVEL == DOMAIN_LEVEL_1_13) };

    let is_fork = |uuid: Uuid| uuid.to_string().starts_with(FORK_SCHEMA_PREFIX);

    // Later definitions replace earlier ones, as when the server loads them.
    let upstream_attrs: BTreeMap<_, _> = system::attributes()
        .into_iter()
        .chain(upstream_dl::phase_1_schema_attrs())
        .map(|attr| (attr.name.clone(), attr))
        .collect();
    let upstream_classes: BTreeMap<_, _> = system::classes()
        .into_iter()
        .chain(upstream_dl::phase_2_schema_classes())
        .map(|class| (class.name.clone(), class))
        .collect();

    // Fork names, to find them in an upstream class even if its definition was edited.
    let fork_names: BTreeSet<String> = schema
        .get_attributes()
        .values()
        .filter(|a| is_fork(a.uuid))
        .map(|a| a.name.to_string())
        .chain(
            schema
                .get_classes()
                .values()
                .filter(|c| is_fork(c.uuid))
                .map(|c| c.name.to_string()),
        )
        .collect();

    let mut lines = BTreeSet::new();

    for attr in schema.get_attributes().values() {
        let line = attribute_line(attr);
        let upstream = upstream_attrs.get(&attr.name).map(attribute_line);
        if is_fork(attr.uuid) || upstream.as_ref() != Some(&line) {
            lines.insert(line);
        }
    }

    for class in schema.get_classes().values() {
        let name = &class.name;
        let members = class_members(class);
        match upstream_classes.get(name) {
            Some(upstream) if !is_fork(class.uuid) => {
                let upstream = class_members(upstream);
                for member in &members {
                    let fork_name = member
                        .split_once(' ')
                        .is_some_and(|(_, target)| fork_names.contains(target));
                    if fork_name || !upstream.contains(member) {
                        lines.insert(format!("upstream class {name} {member}"));
                    }
                }
                for member in upstream.difference(&members) {
                    lines.insert(format!("upstream class {name} without {member}"));
                }
            }
            _ => {
                lines.insert(format!("class {name}"));
                lines.extend(members.iter().map(|m| format!("class {name} {m}")));
            }
        }
    }

    lines
}

fn current(schema: &impl SchemaTransaction) -> Snapshot {
    let mut fork = fork_schema(schema);
    let mut upstream = BTreeSet::new();

    for (source, only) in SHARED_ENUMS {
        for variant in enum_variants(source, *only) {
            if variant.contains(" KUBIDM_") {
                fork.insert(variant);
            } else {
                upstream.insert(variant);
            }
        }
    }
    for (source, only) in FORK_ENUMS {
        fork.extend(enum_variants(source, Some(only)));
    }

    Snapshot {
        level: KUBIDM_EXTENSION_TGT_LEVEL,
        fork,
        upstream,
    }
}

fn differences(list: &str, recorded: &BTreeSet<String>, code: &BTreeSet<String>) -> Vec<String> {
    let added = code
        .difference(recorded)
        .map(|line| format!("  {list}: + {line}"));
    let removed = recorded
        .difference(code)
        .map(|line| format!("  {list}: - {line}"));
    added.chain(removed).collect()
}

#[qs_test]
async fn test_kubidm_extension_level_snapshot(server: &QueryServer) {
    let read_txn = server
        .read()
        .await
        .expect("Failed to start read transaction");
    let code = current(read_txn.get_schema());

    if std::env::var_os(UPDATE_ENV).is_some() {
        let mut json = serde_json::to_string_pretty(&code).expect("Failed to serialise");
        json.push('\n');
        std::fs::write(SNAPSHOT, json).expect("Failed to write the snapshot");
        return;
    }

    let recorded = std::fs::read_to_string(SNAPSHOT).expect("Failed to read the snapshot");
    let recorded: Snapshot = serde_json::from_str(&recorded).expect("Invalid snapshot");

    let mut changes = differences("fork", &recorded.fork, &code.fork);
    changes.extend(differences("upstream", &recorded.upstream, &code.upstream));
    if recorded.level != code.level {
        changes.push(format!(
            "  level: the snapshot has {}, the code {}",
            recorded.level, code.level
        ));
    }

    assert!(
        changes.is_empty(),
        "stored data differs from scripts/kubidm-extension-level.json (+ only in the code, \
         - only in the snapshot):\n{}\n\n\
         What to do:\n\
         - `fork` lines, on master: raise KUBIDM_EXTENSION_TGT_LEVEL \
         (server/lib/src/constants/mod.rs), then update the snapshot.\n\
         - `fork` lines, in a stable MAJOR.MINOR series: don't. A patch release must not \
         change the stored data; wait for the next MAJOR.MINOR.\n\
         - `upstream` lines from an upstream sync: update the snapshot, no level needed. A \
         fork variant is not upstream: tag it KUBIDM_ and give it a level.\n\
         - `upstream class ... without` after a sync: add the new upstream member to the \
         fork's override of that class (server/lib/src/schema.rs).\n\n\
         Update the snapshot with: {UPDATE_ENV}=1 cargo test -p kubidmd_lib --lib \
         extension_level_snapshot",
        changes.join("\n")
    );
}
