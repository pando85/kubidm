//! Kubidm: repair an entry that is not valid any more after replication merged it.
//!
//! Each attribute is merged for itself, and `class` is one attribute: the later change wins. If one
//! server gives a group its first temporary member and another one makes it a POSIX group, the result
//! has the class of one change and the attributes of both. See "Changes That Don't Fit Together" in
//! `replication_design_and_notes.md`.

use super::{
    Eattrs, Entry, EntryCommitted, EntryIncremental, EntryIncrementalNew, EntryInvalid,
    EntrySealedCommitted,
};
use crate::plugins::privilege_mark::removed_at;
use crate::prelude::*;
use crate::repl::cid::Cid;
use crate::repl::entry::{EntryChangeState, State};
use crate::schema::{SchemaClass, SchemaTransaction};
use crate::server::builtin_missing::is_shipped_privileged;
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

/// A repair that keeps the entry live also changes these, without a value. An older server that moves
/// an entry to its own recycle bin gives it a `SourceUuid` without a change id. It has to remove that,
/// or it would refuse the entry again. `CascadeDeleted` tells this from a conflict, see
/// [`conflict_kind`].
const REPAIR_TRACE: [Attribute; 2] = [Attribute::SourceUuid, Attribute::CascadeDeleted];

/// Classes that are switched on and off, and that only give access. Without them there is less.
const REMOVABLE: [EntryClass; 7] = [
    EntryClass::TimeBoundedGrant,
    EntryClass::PosixGroup,
    EntryClass::PosixAccount,
    EntryClass::AccessControlSearch,
    EntryClass::AccessControlModify,
    EntryClass::AccessControlCreate,
    EntryClass::AccessControlDelete,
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

/// The attributes that no class in `classes` allows.
fn not_allowed_by(
    schema: &dyn SchemaTransaction,
    attrs: &Eattrs,
    classes: &Classes,
) -> Vec<Attribute> {
    let allowed: BTreeSet<&Attribute> = classes
        .iter()
        .filter_map(|class| schema.get_classes().get(class.as_str()))
        .flat_map(may_have)
        .collect();
    attrs
        .keys()
        .filter(|attr| !allowed.contains(attr))
        .cloned()
        .collect()
}

/// Why an entry with the class `Conflict` is in the recycle bin. The value of the class doesn't show
/// it, because an older server can add `Recycled` and `Conflict` for itself, without a change id, and
/// then sends that along with the change id that the class had before.
#[derive(PartialEq, Eq)]
enum ConflictKind {
    /// Someone found a conflict. That changes the class and `SourceUuid` together.
    Conflict,
    /// It was deleted. That changes the class and `RecycledDirectMemberOf` together, also if the
    /// latter stays empty. An older server added the conflict.
    Deleted,
    /// Only an older server moved it there. Before that, a revive changed all three together, or a
    /// repair changed the class, `SourceUuid` and `CascadeDeleted`.
    LocalMark,
}

fn conflict_kind(classes: &Classes, changes: &EntryChangeState) -> Option<ConflictKind> {
    if !classes.contains(EntryClass::Conflict.as_str()) {
        return None;
    }
    let class_cid = changes.get_attr_cid(&Attribute::Class)?;
    let with_class = |attr: Attribute| changes.get_attr_cid(&attr) == Some(class_cid);
    if with_class(Attribute::CascadeDeleted) && !with_class(Attribute::RecycledDirectMemberOf) {
        return Some(ConflictKind::LocalMark);
    }
    Some(
        match (
            with_class(Attribute::SourceUuid),
            with_class(Attribute::RecycledDirectMemberOf),
        ) {
            (true, false) => ConflictKind::Conflict,
            (false, true) => ConflictKind::Deleted,
            _ => ConflictKind::LocalMark,
        },
    )
}

/// Removed attributes that are logged with their values, so that they can be set again. Others can
/// hold secrets or personal data, so only their names are logged.
const LOGGED_VALUES: [Attribute; 11] = [
    Attribute::TimeBoundedMemberAttr,
    Attribute::GidNumber,
    Attribute::LoginShell,
    Attribute::AcpSearchAttr,
    Attribute::AcpCreateAttr,
    Attribute::AcpCreateClass,
    Attribute::AcpModifyPresentAttr,
    Attribute::AcpModifyRemovedAttr,
    Attribute::AcpModifyClass,
    Attribute::AcpModifyPresentClass,
    Attribute::AcpModifyRemoveClass,
];

/// What to say about removed attributes.
fn describe_removed(attrs: &Eattrs, attr: &Attribute) -> String {
    match attrs.get(attr) {
        Some(values) if LOGGED_VALUES.contains(attr) => {
            let values: Vec<String> = values.to_proto_string_clone_iter().collect();
            format!("{attr} {values:?}")
        }
        _ => attr.to_string(),
    }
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
                // One of its attributes was added together with the class, or after it.
                || needs.iter().any(|attr| {
                    self.changes
                        .get_attr_cid(attr)
                        .is_some_and(|cid| cid >= self.class_cid)
                }))
    }
}

#[derive(Default)]
struct Repair {
    classes_added: BTreeSet<String>,
    classes_removed: BTreeSet<String>,
    attributes_restored: BTreeSet<String>,
    attributes_removed: BTreeSet<String>,
}

impl<STATE> Entry<EntryInvalid, STATE> {
    /// Kubidm: a conflict takes the entry out of all groups. If it was privileged, add
    /// `idm_high_privilege` to what it conflicts with, so that a revive on any server knows it, see
    /// [`EntrySealedCommitted::conflict_protected_by`].
    pub(crate) fn conflict_sources(&self, sources: impl IntoIterator<Item = Uuid>) -> Vec<Uuid> {
        let mut sources: Vec<Uuid> = sources.into_iter().collect();
        if self.is_privileged() {
            sources.push(UUID_IDM_HIGH_PRIVILEGE);
        }
        sources
    }
}

impl<VALID, STATE> Entry<VALID, STATE> {
    fn is_privileged(&self) -> bool {
        self.attribute_equality(
            Attribute::MemberOf,
            &PartialValue::Refer(UUID_IDM_HIGH_PRIVILEGE),
        )
    }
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
        // clock is far off, see `consumer_apply_changes_v1`. Servers can then keep different values
        // with the same change id, until this attribute is changed again.
        if self
            .valid
            .ecstate
            .get_attr_cid(attr)
            .is_none_or(|current| current < cid)
        {
            self.valid.ecstate.change_ava(cid, attr);
        }
    }

    /// Move the entry to the recycle bin for all servers, see [`ConflictKind::Conflict`]. This is also
    /// right if the clock of another server is far ahead. The class then has an older change id than
    /// there, but that server finds the same and gives it a newer one.
    fn repair_to_bin(&mut self, mut classes: Classes, cid: &Cid) {
        for class in [EntryClass::Recycled, EntryClass::Conflict] {
            classes.insert(class.to_string());
        }
        if let Some(classes) = ValueSetIutf8N::from_iter(classes.iter().map(String::as_str)) {
            self.attrs.insert(Attribute::Class, classes);
        }
        let mut sources = vec![self.valid.uuid];
        let privileged = PartialValue::Uuid(UUID_IDM_HIGH_PRIVILEGE);
        if self.is_privileged() || self.attribute_equality(Attribute::SourceUuid, &privileged) {
            sources.push(UUID_IDM_HIGH_PRIVILEGE);
        }
        if let Some(sources) = ValueSetUuidN::from_iter(sources) {
            self.attrs
                .insert(Attribute::SourceUuid, sources as ValueSet);
        }
        for attr in [Attribute::Class, Attribute::SourceUuid] {
            self.valid.ecstate.change_ava(cid, &attr);
        }
    }

    /// If one side deleted the entry, and the other one changed its class later without knowing, the
    /// deletion counts. The same goes for a side that found a conflict. Returns whether it was
    /// moved back to the recycle bin.
    ///
    /// A revive always changes `RecycledDirectMemberOf`, so the later side knew of the deletion if
    /// the change id of that is newer than the deletion. This also goes for built-in groups: while
    /// one is in the recycle bin, others lose their references to it, so it must not come back as a
    /// group that nothing protects. Other built-in entries stay live, such as `admin` and
    /// `idm_admin`, so that someone can still sign in to repair the rest.
    fn repair_deletion(&mut self, loser: &Loser, cid: &Cid) -> bool {
        let changes = &self.valid.ecstate;
        let in_bin = |classes: &Classes, changes: &EntryChangeState| {
            classes.contains(EntryClass::Recycled.as_str())
                && conflict_kind(classes, changes) != Some(ConflictKind::LocalMark)
        };
        let revived = !self.attrs.contains_key(&Attribute::RecycledDirectMemberOf)
            && changes
                .get_attr_cid(&Attribute::RecycledDirectMemberOf)
                .is_some_and(|revived| revived > loser.class_cid);
        let Some(classes) = self.get_ava_as_iutf8(Attribute::Class) else {
            return false;
        };
        if (self.valid.uuid < DYNAMIC_RANGE_MINIMUM_UUID
            && !classes.contains(EntryClass::Group.as_str()))
            || !in_bin(loser.classes, loser.changes)
            || revived
            || in_bin(classes, changes)
        {
            return false;
        }
        let classes = classes.clone();
        self.repair_to_bin(classes, cid);
        true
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
        mut self,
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
        let deleted = loser
            .as_ref()
            .is_some_and(|loser| self.repair_deletion(loser, cid));
        if deleted {
            warn!(
                entry = %self.get_display_id(),
                %uuid,
                member_of = ?stored.get_ava_refer(Attribute::DirectMemberOf),
                "An entry was deleted on one server, and changed later on another one that didn't know. The deletion counts. To keep the entry, revive it within a week."
            );
        }

        let Some(mut classes) = self.get_ava_as_iutf8(Attribute::Class).cloned() else {
            return self;
        };
        let local_mark = match conflict_kind(&classes, &self.valid.ecstate) {
            Some(ConflictKind::Conflict) => return self,
            Some(ConflictKind::Deleted) => {
                // So that all servers have the same.
                self.repair_to_bin(classes, cid);
                return self;
            }
            Some(ConflictKind::LocalMark) => true,
            None => false,
        };
        let marked = self.clone();
        if local_mark {
            // This server can do better than the older one.
            classes.remove(EntryClass::Conflict.as_str());
            classes.remove(EntryClass::Recycled.as_str());
            if self.attrs.contains_key(&Attribute::SourceUuid) {
                self.repair_set(&Attribute::SourceUuid, None, cid);
            }
        }
        let has = |classes: &Classes, class: EntryClass| classes.contains(class.as_str());
        if has(&classes, EntryClass::Tombstone)
            || has(&classes, EntryClass::ExtensibleObject)
            || classes
                .iter()
                .any(|class| !schema.get_classes().contains_key(class.as_str()))
        {
            return marked;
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
        let not_allowed = not_allowed_by(schema, &self.attrs, &classes);
        if missing.is_empty() && not_allowed.is_empty() && !local_mark {
            return marked;
        }
        if not_allowed
            .iter()
            .any(|attr| !schema.get_attributes().contains_key(attr))
        {
            return marked;
        }

        // Without one of these, others have more access than before, or the server doesn't work.
        let restricts = |attr: &Attribute| {
            RESTRICTING
                .iter()
                .any(|class| allows(schema, class.as_ref(), attr))
        };
        // An older server can have undone a deletion.
        let was_deleted = not_allowed.iter().any(|attr| BIN_ATTRIBUTES.contains(attr));
        let is_builtin = uuid < DYNAMIC_RANGE_MINIMUM_UUID;
        let protected = (is_builtin && !has(&classes, EntryClass::Group))
            || (!was_deleted
                && (is_builtin
                    || has(&classes, EntryClass::AccountPolicy)
                    || not_allowed.iter().any(restricts)
                    || stored.attribute_equality(
                        Attribute::MemberOf,
                        &PartialValue::Refer(UUID_IDM_HIGH_PRIVILEGE),
                    )));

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
                let not_allowed = not_allowed_by(schema, &entry.attrs, &classes);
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
            if not_allowed_by(schema, &entry.attrs, &classes)
                .iter()
                .any(|attr| allows(schema, class.as_ref(), attr))
            {
                classes.insert(class.to_string());
                repair.classes_added.insert(class.to_string());
            }
        }

        // 3. The other attributes go. If that is not known to give less access, the entry goes too.
        for attr in not_allowed_by(schema, &entry.attrs, &classes) {
            if BIN_ATTRIBUTES.contains(&attr) && !protected && !recycled {
                // The deletion or the conflict counts. A revive needs and removes the attribute.
                to_bin = true;
                continue;
            }
            to_bin |= !protected
                && !REMOVABLE
                    .iter()
                    .any(|class| allows(schema, class.as_ref(), &attr));
            repair
                .attributes_removed
                .insert(describe_removed(&entry.attrs, &attr));
            entry.repair_set(&attr, None, cid);
        }

        let to_bin = to_bin && !recycled;
        if to_bin {
            entry.repair_to_bin(classes, cid);
        } else {
            let classes = ValueSetIutf8N::from_iter(classes.iter().map(String::as_str));
            entry.repair_set(
                &Attribute::Class,
                classes.map(|classes| classes as ValueSet),
                cid,
            );
            if !recycled {
                for attr in REPAIR_TRACE {
                    entry.repair_set(&attr, None, cid);
                }
            }
        }

        if let Err(err) = entry.clone().repair_check(schema) {
            error!(
                entry = %self.get_display_id(),
                %uuid,
                ?err,
                "Changes from two servers don't fit together, and the entry can't be repaired. Only this server moves it to its recycle bin. See https://pando85.github.io/kubidm/master/runbooks/replication.html#changes-that-dont-fit-together"
            );
            return marked;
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

impl Entry<EntryInvalid, EntryCommitted> {
    /// Kubidm: change nothing, but give the class a new change id as a repair does. An older server
    /// then takes the entry out of its own recycle bin.
    pub(crate) fn renew_repair(&mut self) {
        let classes = self.get_ava_set(Attribute::Class).cloned();
        if let Some(classes) = classes {
            self.set_ava_set(&Attribute::Class, classes);
        }
        for attr in REPAIR_TRACE {
            self.purge_ava(attr);
        }
    }

    /// Kubidm: remove what the classes of a revived entry don't allow, as the revive would fail. An
    /// older server moved such entries to the recycle bin. Without these attributes there is less
    /// access, except for an account policy, so that gets its class back.
    pub(crate) fn repair_revived(mut self, schema: &dyn SchemaTransaction) -> Self {
        let Some(mut classes) = self.get_ava_as_iutf8(Attribute::Class).cloned() else {
            return self;
        };
        if classes.contains(EntryClass::ExtensibleObject.as_str())
            || classes
                .iter()
                .any(|class| !schema.get_classes().contains_key(class.as_str()))
        {
            return self;
        }
        for class in &RESTRICTING {
            if not_allowed_by(schema, &self.attrs, &classes)
                .iter()
                .any(|attr| allows(schema, class.as_ref(), attr))
            {
                classes.insert(class.to_string());
                self.add_ava(Attribute::Class, (*class).into());
            }
        }
        let not_allowed = not_allowed_by(schema, &self.attrs, &classes);
        if not_allowed.is_empty() {
            return self;
        }
        let mut attributes_removed = Vec::new();
        for attr in &not_allowed {
            attributes_removed.push(describe_removed(&self.attrs, attr));
            self.attrs.remove(attr);
            self.valid.ecstate.change_ava(&self.valid.cid, attr);
        }
        warn!(
            uuid = ?self.get_uuid(),
            ?attributes_removed,
            "A revived entry had attributes that its classes don't allow, because changes from two servers didn't fit together. They were removed. Set them again if they are still wanted."
        );
        self
    }
}

impl EntryIncrementalNew {
    /// Kubidm: when this attribute was changed, if the other server sent it.
    pub(crate) fn changed_at(&self, attr: &Attribute) -> Option<&Cid> {
        self.valid.ecstate.get_attr_cid(attr)
    }

    /// Whether an older server moved the entry to its own recycle bin, see
    /// [`EntrySealedCommitted::is_local_schema_conflict`].
    pub(crate) fn is_marked_by_older(&self) -> bool {
        self.get_ava_as_iutf8(Attribute::Class)
            .and_then(|classes| conflict_kind(classes, &self.valid.ecstate))
            == Some(ConflictKind::LocalMark)
    }
}

impl EntrySealedCommitted {
    /// Kubidm: the built-in group that a revive must put this entry into, because a conflict moved it
    /// to the recycle bin, and that doesn't record its groups. A deletion does.
    pub(crate) fn conflict_protected_by(&self) -> Option<Uuid> {
        if !self.attribute_equality(Attribute::Class, &EntryClass::Conflict.into())
            || self.attribute_pres(Attribute::RecycledDirectMemberOf)
        {
            return None;
        }
        let uuid = self.get_uuid();
        if uuid == UUID_ADMIN {
            return Some(UUID_SYSTEM_ADMINS);
        }
        if uuid == UUID_IDM_ADMIN {
            return Some(UUID_IDM_ADMINS);
        }
        let high_privilege = PartialValue::Refer(UUID_IDM_HIGH_PRIVILEGE);
        let is_privileged = self.attribute_equality(Attribute::Class, &EntryClass::Group.into())
            && (self.attribute_equality(
                Attribute::SourceUuid,
                &PartialValue::Uuid(UUID_IDM_HIGH_PRIVILEGE),
            ) || self.attribute_equality(Attribute::MemberOf, &high_privilege)
                || (is_shipped_privileged(uuid) && removed_at(self).is_none())
                // An older server moved it there, and nobody knows its groups any more.
                || self.is_local_schema_conflict());
        is_privileged.then_some(UUID_IDM_HIGH_PRIVILEGE)
    }

    /// Kubidm: whether only this server moved the entry to the recycle bin, because its schema didn't
    /// accept a merge. That has no change id, so no other server gets it.
    pub(crate) fn is_local_schema_conflict(&self) -> bool {
        self.get_ava_as_iutf8(Attribute::Class)
            .and_then(|classes| conflict_kind(classes, self.get_changestate()))
            == Some(ConflictKind::LocalMark)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::valueset::{ValueSetUint32, ValueSetUtf8};

    #[test]
    fn test_describe_removed() {
        let mut attrs = Eattrs::default();
        attrs.insert(Attribute::GidNumber, ValueSetUint32::new(70_000));
        attrs.insert(
            Attribute::Description,
            ValueSetUtf8::new("private".to_string()),
        );
        let gid = describe_removed(&attrs, &Attribute::GidNumber);
        assert_eq!(gid, "gidnumber [\"70000\"]");
        let other = describe_removed(&attrs, &Attribute::Description);
        assert_eq!(other, "description");
    }
}
