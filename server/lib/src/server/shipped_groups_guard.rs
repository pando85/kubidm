//! Kubidm guard: the members and classes that the built-in groups ship with must not change once
//! their domain level is released.
//!
//! An upgrade to a new domain level adds them on each replica on its own, and keeps the change id
//! of the attribute (see `kubidm_migrate_modify`). So replicas that are upgraded with different
//! versions of the same level must add the same ones. Otherwise they hold different values under
//! one change id, which replication does not repair. A later start with the newer version does
//! (see `kubidm_complete_member_lists`), but only for the members that upstream does not ship, and
//! only if nobody changed the list since the first start of Kubidm.
//!
//! Until the level is released they can change, but a new member does not reach a database that a
//! pre-release of the level has used: the first release leaves the members of existing groups
//! alone (see `ADMIN_CHANGES`). That needs a new extension level.

use crate::prelude::*;
use std::collections::{BTreeMap, BTreeSet};

const SNAPSHOT: &str = include_str!("shipped_groups_1_13.txt");

#[test]
fn test_shipped_groups_only_change_with_the_domain_level() {
    // A new level needs a new snapshot: change `kubidm_shipped_entries` and `SNAPSHOT` then.
    const { assert!(DOMAIN_TGT_LEVEL == DOMAIN_LEVEL_1_13) };
    // Replicas that are upgraded together start from the same level.
    const { assert!(DOMAIN_PREVIOUS_TGT_LEVEL == DOMAIN_LEVEL_1_12) };

    let entries = super::migrations::kubidm_shipped_entries().expect("built-in entries");
    // The snapshot has names: UUIDs of built-in entries are only written in `constants/uuids.rs`.
    let names: BTreeMap<Uuid, &str> = entries
        .iter()
        .filter_map(|entry| {
            Some((
                entry.get_uuid()?,
                entry.get_ava_single_iname(Attribute::Name)?,
            ))
        })
        .collect();
    let name = |uuid: Uuid| {
        names
            .get(&uuid)
            .map_or_else(|| uuid.to_string(), |name| name.to_string())
    };

    let mut shipped = BTreeSet::new();
    for entry in &entries {
        let group = name(entry.get_uuid().expect("uuid"));
        for member in entry
            .get_ava_as_refuuid(Attribute::Member)
            .into_iter()
            .flatten()
        {
            shipped.insert(format!("{group} member {}", name(member)));
        }
        if entry.attribute_equality(Attribute::Class, &EntryClass::Group.into()) {
            for class in entry.get_ava_as_iutf8(Attribute::Class).expect("class") {
                shipped.insert(format!("{group} class {class}"));
            }
        }
    }
    let snapshot: BTreeSet<String> = SNAPSHOT.lines().map(str::to_string).collect();

    let added: Vec<_> = shipped.difference(&snapshot).collect();
    let removed: Vec<_> = snapshot.difference(&shipped).collect();
    assert!(
        added.is_empty() && removed.is_empty(),
        "The shipped members or classes of the built-in groups changed.\n\
         Added: {added:#?}\nRemoved: {removed:#?}\n\
         After v1.13.0 is released, ship this with the next domain level instead. Before that, \
         or for a group that is new in this level, update shipped_groups_1_13.txt."
    );
}
