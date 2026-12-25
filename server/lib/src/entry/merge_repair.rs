//! Kubidm: repair an entry that is not valid any more after replication merged it.
//!
//! Each attribute is merged for itself, and `class` is one attribute: the later change wins. If one
//! server gives a group its first temporary member and another one makes it a POSIX group, the result
//! has the class of one change and the attributes of both. See "Schema Conflicts" in
//! `replication_design_and_notes.md`.

use super::{Entry, EntryCommitted, EntryIncremental, EntryIncrementalNew, EntrySealedCommitted};
use crate::prelude::*;
use crate::repl::cid::Cid;
use crate::repl::entry::{EntryChangeState, State};
use crate::schema::{SchemaClass, SchemaTransaction};
use crate::valueset::{ValueSetIutf8N, ValueSetUuidN};
use std::collections::BTreeSet;

/// Classes that only say that an entry is in the recycle bin, and why.
const BIN_CLASSES: [EntryClass; 3] = [
    EntryClass::Recycled,
    EntryClass::Conflict,
    EntryClass::Tombstone,
];

/// Attributes that only an entry in the recycle bin has. If a live one has them, a server deleted it
/// or found a conflict, and a later change of the class on another server hid that.
const BIN_ATTRIBUTES: [Attribute; 3] = [
    Attribute::RecycledDirectMemberOf,
    Attribute::CascadeDeleted,
    Attribute::SourceUuid,
];

/// Classes that are switched on and off, and that only give access. Without them there is less.
const REMOVABLE: [EntryClass; 3] = [
    EntryClass::TimeBoundedGrant,
    EntryClass::PosixGroup,
    EntryClass::PosixAccount,
];

/// Classes that restrict others. Without them there is more access.
const RESTRICTING: [EntryClass; 1] = [EntryClass::AccountPolicy];

type Classes = BTreeSet<String>;

#[cfg(test)]
thread_local! {
    /// Tests set this for a pull of a server that doesn't have this repair.
    pub(crate) static OLDER_VERSION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn is_any(class: &str, of: &[EntryClass]) -> bool {
    of.iter().any(|other| class == other.as_str())
}

fn may_have(class: &SchemaClass) -> impl Iterator<Item = &Attribute> {
    must_have(class)
        .chain(class.systemmay.iter())
        .chain(class.may.iter())
}

fn must_have(class: &SchemaClass) -> impl Iterator<Item = &Attribute> {
    class.systemmust.iter().chain(class.must.iter())
}

fn allows(schema: &dyn SchemaTransaction, class: &str, attr: &Attribute) -> bool {
    schema
        .get_classes()
        .get(class)
        .is_some_and(|class| may_have(class).any(|other| other == attr))
}

fn requires(schema: &dyn SchemaTransaction, class: &str, attr: &Attribute) -> bool {
    schema
        .get_classes()
        .get(class)
        .is_some_and(|class| must_have(class).any(|other| other == attr))
}

/// The class that lost the merge, and what the two sides know.
struct Loser<'a> {
    classes: &'a Classes,
    class_cid: &'a Cid,
    changes: &'a EntryChangeState,
    winner_changes: &'a EntryChangeState,
    /// The winner is the stored entry, so all its changes are there. Otherwise there are only those
    /// that this server didn't have yet.
    winner_complete: bool,
}

impl Loser<'_> {
    /// Whether the server that wrote the class that won can't have known `class`. Then it didn't
    /// remove it on purpose. `needs` are the attributes that need `class`.
    fn was_unknown(&self, class: &SchemaClass, needs: &[Attribute], kept: &[Attribute]) -> bool {
        // Removing a class also removes its attributes, and that is a change too.
        let known = may_have(class)
            .filter(|attr| !kept.contains(attr))
            .any(|attr| self.winner_changes.get_attr_cid(attr).is_some());
        !known
            && (self.winner_complete
                // The class was added together with one of its attributes.
                || needs
                    .iter()
                    .any(|attr| self.changes.get_attr_cid(attr) == Some(self.class_cid)))
    }
}

#[derive(Default)]
struct Repair {
    classes_added: BTreeSet<String>,
    classes_removed: BTreeSet<String>,
    attributes_restored: BTreeSet<String>,
    attributes_removed: BTreeSet<String>,
}

impl Entry<EntryIncremental, EntryCommitted> {
    fn repair_set(&mut self, attr: &Attribute, values: Option<ValueSet>, cid: &Cid) {
        match values {
            Some(values) => {
                self.attrs.insert(attr.clone(), values);
            }
            None => {
                self.attrs.remove(attr);
            }
        }
        // An older change id would hide this change from others for good. It can only be older if a
        // clock is far off, see `consumer_apply_changes_v1`. Then the server with that clock sees
        // the same problem, and what it does counts.
        if self
            .valid
            .ecstate
            .get_attr_cid(attr)
            .is_none_or(|current| current < cid)
        {
            self.valid.ecstate.change_ava(cid, attr);
        }
    }

    /// The attributes that no class in `classes` allows.
    fn repair_not_allowed(
        &self,
        schema: &dyn SchemaTransaction,
        classes: &Classes,
    ) -> Vec<Attribute> {
        let allowed: BTreeSet<&Attribute> = classes
            .iter()
            .filter_map(|class| schema.get_classes().get(class.as_str()))
            .flat_map(may_have)
            .collect();
        self.attrs
            .keys()
            .filter(|attr| !allowed.contains(attr))
            .cloned()
            .collect()
    }

    /// Kubidm: make this merge of `incoming` and `stored` valid again, if the merge itself broke it.
    ///
    /// What this changes gets the change id of this transaction, so that all servers come to the
    /// same result. That includes the class, also if it stays the same: an older server that moved
    /// the entry to its recycle bin only takes a class with a newer change id. If two servers do
    /// this at the same time, the later one wins for each attribute. A value that one of them
    /// removed stays removed, because nothing here writes a value again that is still there.
    ///
    /// An entry that this server can't judge, because its schema doesn't have a class or attribute
    /// of it, is returned as it is. `validate_repl` then moves it to the recycle bin of this server
    /// only.
    pub(crate) fn repair_merge(
        self,
        incoming: &EntryIncrementalNew,
        stored: &EntrySealedCommitted,
        schema: &dyn SchemaTransaction,
        cid: &Cid,
    ) -> Self {
        #[cfg(test)]
        if OLDER_VERSION.get() {
            return self;
        }
        if !matches!(self.valid.ecstate.current(), State::Live { .. }) {
            return self;
        }
        let Some(mut classes) = self.get_ava_as_iutf8(Attribute::Class).cloned() else {
            return self;
        };
        let has = |classes: &Classes, class: EntryClass| classes.contains(class.as_str());
        if has(&classes, EntryClass::Conflict)
            || has(&classes, EntryClass::Tombstone)
            || has(&classes, EntryClass::ExtensibleObject)
            || classes
                .iter()
                .any(|class| !schema.get_classes().contains_key(class.as_str()))
        {
            return self;
        }

        let recycled = has(&classes, EntryClass::Recycled);
        let missing: BTreeSet<Attribute> = if recycled {
            // The schema doesn't insist on them in the recycle bin.
            BTreeSet::new()
        } else {
            classes
                .iter()
                .filter_map(|class| schema.get_classes().get(class.as_str()))
                .flat_map(must_have)
                .filter(|attr| !self.attrs.contains_key(attr))
                .cloned()
                .collect()
        };
        let not_allowed = self.repair_not_allowed(schema, &classes);
        if missing.is_empty() && not_allowed.is_empty() {
            return self;
        }
        if not_allowed
            .iter()
            .any(|attr| !schema.get_attributes().contains_key(attr))
        {
            return self;
        }

        let uuid = self.valid.uuid;
        let incoming_changes = &incoming.valid.ecstate;
        let stored_changes = stored.get_changestate();
        let stored_classes = stored.get_ava_as_iutf8(Attribute::Class);
        let loser =
            match (
                incoming_changes.get_attr_cid(&Attribute::Class),
                stored_changes.get_attr_cid(&Attribute::Class),
            ) {
                (Some(new), Some(old)) if new > old => stored_classes.map(|classes| Loser {
                    classes,
                    class_cid: old,
                    changes: stored_changes,
                    winner_changes: incoming_changes,
                    winner_complete: false,
                }),
                (Some(new), Some(old)) if new < old => incoming
                    .get_ava_as_iutf8(Attribute::Class)
                    .map(|classes| Loser {
                        classes,
                        class_cid: new,
                        changes: incoming_changes,
                        winner_changes: stored_changes,
                        winner_complete: true,
                    }),
                _ => None,
            };

        // Without one of these, others have more access than before, or the server doesn't work.
        let restricts = |attr: &Attribute| {
            RESTRICTING
                .iter()
                .any(|class| allows(schema, class.as_ref(), attr))
        };
        let protected = uuid < DYNAMIC_RANGE_MINIMUM_UUID
            || has(&classes, EntryClass::AccountPolicy)
            || not_allowed.iter().any(restricts)
            || stored.attribute_equality(
                Attribute::MemberOf,
                &PartialValue::Refer(UUID_IDM_HIGH_PRIVILEGE),
            );

        let mut entry = self.clone();
        let mut repair = Repair::default();
        let mut to_bin = false;

        // 1. A class lacks an attribute that it requires, because the other side removed that.
        for attr in missing {
            let value = stored
                .attrs
                .get(&attr)
                .or_else(|| incoming.attrs.get(&attr));
            let requiring: Vec<String> = classes
                .iter()
                .filter(|class| requires(schema, class, &attr))
                .cloned()
                .collect();
            for class in requiring {
                if is_any(&class, &REMOVABLE) {
                    classes.remove(&class);
                    repair.classes_removed.insert(class);
                } else if let Some(value) = value {
                    entry.repair_set(&attr, Some(value.clone()), cid);
                    repair.attributes_restored.insert(attr.to_string());
                    to_bin |= !protected;
                } else if protected {
                    // The stored entry was valid, so it doesn't have this class.
                    classes.remove(&class);
                    repair.classes_removed.insert(class);
                } else {
                    to_bin = true;
                }
            }
        }

        // 2. The merge dropped a class that attributes need.
        if let Some(loser) = &loser {
            for class in loser.classes {
                if classes.contains(class)
                    || repair.classes_removed.contains(class)
                    || is_any(class, &BIN_CLASSES)
                {
                    continue;
                }
                let Some(definition) = schema.get_classes().get(class.as_str()) else {
                    continue;
                };
                let not_allowed = entry.repair_not_allowed(schema, &classes);
                let needs: Vec<Attribute> = not_allowed
                    .iter()
                    .filter(|attr| allows(schema, class, attr))
                    .cloned()
                    .collect();
                if needs.is_empty() {
                    continue;
                }
                let kept: Vec<Attribute> = may_have(definition)
                    .filter(|attr| classes.iter().any(|other| allows(schema, other, attr)))
                    .cloned()
                    .collect();
                if loser.was_unknown(definition, &needs, &kept)
                    || (protected && !is_any(class, &REMOVABLE))
                {
                    classes.insert(class.clone());
                    repair.classes_added.insert(class.clone());
                }
            }
        }
        for class in &RESTRICTING {
            if entry
                .repair_not_allowed(schema, &classes)
                .iter()
                .any(|attr| allows(schema, class.as_ref(), attr))
            {
                classes.insert(class.to_string());
                repair.classes_added.insert(class.to_string());
            }
        }

        // 3. The other attributes go. If that is not known to give less access, the entry goes too.
        for attr in entry.repair_not_allowed(schema, &classes) {
            if BIN_ATTRIBUTES.contains(&attr) && !protected && !recycled {
                // The deletion or the conflict counts. A revive needs and removes the attribute.
                to_bin = true;
                continue;
            }
            to_bin |= !protected
                && !REMOVABLE
                    .iter()
                    .any(|class| allows(schema, class.as_ref(), &attr));
            let mut removed = attr.to_string();
            if attr == Attribute::TimeBoundedMemberAttr {
                // Who loses access. Other attributes can hold secrets, so their values stay out.
                let values: Vec<String> = entry
                    .get_ava_set(&attr)
                    .into_iter()
                    .flat_map(|values| values.to_proto_string_clone_iter())
                    .collect();
                removed = format!("{removed} {values:?}");
            }
            entry.repair_set(&attr, None, cid);
            repair.attributes_removed.insert(removed);
        }

        let to_bin = to_bin && !recycled;
        if to_bin {
            for class in [EntryClass::Recycled, EntryClass::Conflict] {
                classes.insert(class.to_string());
            }
            entry.repair_set(
                &Attribute::SourceUuid,
                Some(ValueSetUuidN::new(uuid) as ValueSet),
                cid,
            );
        }
        let Some(class_set) = ValueSetIutf8N::from_iter(classes.iter().map(String::as_str)) else {
            return self;
        };
        entry.repair_set(&Attribute::Class, Some(class_set), cid);

        if let Err(err) = entry.clone().repair_check(schema) {
            error!(
                entry = %self.get_display_id(),
                %uuid,
                ?err,
                "Changes from two servers don't fit together, and the entry can't be repaired. Only this server moves it to its recycle bin. See https://pando85.github.io/kubidm/master/runbooks/replication.html#changes-that-dont-fit-together"
            );
            return self;
        }

        let Repair {
            classes_added,
            classes_removed,
            attributes_restored,
            attributes_removed,
        } = repair;
        if to_bin {
            error!(
                entry = %self.get_display_id(),
                %uuid,
                ?classes_added,
                ?classes_removed,
                ?attributes_restored,
                ?attributes_removed,
                "Changes from two servers don't fit together, so the entry goes to the recycle bin on all servers. It is deleted for good after a week. To keep it, revive it before that, and repeat the changes that are missing. See https://pando85.github.io/kubidm/master/runbooks/replication.html#changes-that-dont-fit-together"
            );
        } else {
            warn!(
                entry = %self.get_display_id(),
                %uuid,
                ?classes_added,
                ?classes_removed,
                ?attributes_restored,
                ?attributes_removed,
                "Changes from two servers didn't fit together, and the entry was repaired. Repeat a change that is missing, if it is still wanted."
            );
        }
        entry
    }

    /// Whether the schema accepts the entry.
    fn repair_check(self, schema: &dyn SchemaTransaction) -> Result<(), SchemaError> {
        Entry {
            valid: super::EntryValid {
                uuid: self.valid.uuid,
                ecstate: self.valid.ecstate,
            },
            state: self.state,
            attrs: self.attrs,
        }
        .validate(schema)
    }
}

impl EntrySealedCommitted {
    /// Kubidm: whether only this server moved the entry to the recycle bin, because its schema didn't
    /// accept a merge. That has no change id, so no other server gets it.
    pub(crate) fn is_local_schema_conflict(&self) -> bool {
        self.attribute_equality(Attribute::Class, &EntryClass::Conflict.into())
            && self
                .get_changestate()
                .get_attr_cid(&Attribute::SourceUuid)
                .is_none()
    }
}
