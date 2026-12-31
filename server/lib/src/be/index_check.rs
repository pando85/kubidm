//! Kubidm: compare the indexes with the entries, for the tests.
//!
//! A server does not rebuild its indexes after a pull, so an index that was not updated with an entry
//! stays wrong, and searches give wrong results without an error.

use super::{
    BackendReadTransaction, BackendTransaction, Entry, IDLBitRange, IdList,
    IdlArcSqliteTransaction, IdxKey, NAME_INDEX_TABLES,
};
use crate::prelude::*;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

type Ids = BTreeSet<u64>;

fn ids(idl: &IDLBitRange) -> Ids {
    idl.into_iter().collect()
}

impl BackendReadTransaction<'_> {
    /// How the indexes differ from those that a rebuild would make, in the database and in the
    /// caches. This repairs nothing.
    pub(crate) fn index_differences(&mut self) -> Result<Vec<String>, OperationError> {
        let entries = self.get_idlayer().get_identry(&IdList::AllIds)?;
        let mut differences = self.attribute_index_differences(&entries)?;
        differences.extend(self.name_index_differences(&entries)?);
        Ok(differences)
    }

    fn attribute_index_differences(
        &mut self,
        entries: &[Arc<EntrySealedCommitted>],
    ) -> Result<Vec<String>, OperationError> {
        let idxkeys: Vec<IdxKey> = self.get_idxmeta_ref().idxkeys.keys().cloned().collect();

        // By table and key.
        let mut expected: BTreeMap<String, BTreeMap<String, Ids>> = BTreeMap::new();
        for entry in entries {
            let keys = Entry::idx_diff(&self.get_idxmeta_ref().idxkeys, None, Some(entry.as_ref()));
            for (attr, itype, key) in keys.into_iter().flatten() {
                expected
                    .entry(IdxKey::new(attr.clone(), itype).table_name())
                    .or_default()
                    .entry(key)
                    .or_default()
                    .insert(entry.get_id());
            }
        }

        let mut differences = Vec::new();
        let mut tables: BTreeSet<String> = self.list_indexes()?.into_iter().collect();
        for table in NAME_INDEX_TABLES {
            if !tables.remove(table) {
                differences.push(format!("{table} is missing"));
            }
        }

        for idxkey in &idxkeys {
            let table = idxkey.table_name();
            if !tables.remove(&table) {
                differences.push(format!("{table} is missing"));
                continue;
            }
            let expected = expected.remove(&table).unwrap_or_default();
            let stored: BTreeMap<String, Ids> = self
                .list_index_content(&table)?
                .into_iter()
                .map(|(key, idl)| (key, ids(&idl)))
                .collect();
            let keys: BTreeSet<&String> = expected.keys().chain(stored.keys()).collect();
            for key in keys {
                let expected = expected.get(key).cloned().unwrap_or_default();
                let stored = stored.get(key).cloned().unwrap_or_default();
                let cached = self
                    .get_idlayer()
                    .get_idl(&idxkey.attr, idxkey.itype, key)?
                    .map(|idl| ids(&idl))
                    .unwrap_or_default();
                if stored != expected || cached != expected {
                    differences.push(format!(
                        "{table}, key {key}: expected {expected:?}, stored {stored:?}, cached {cached:?}"
                    ));
                }
            }
        }

        differences.extend(
            tables
                .into_iter()
                .map(|table| format!("{table} is not an index of the schema")),
        );
        Ok(differences)
    }

    fn name_index_differences(
        &mut self,
        entries: &[Arc<EntrySealedCommitted>],
    ) -> Result<Vec<String>, OperationError> {
        // More than one entry can have the same key, for example if the name of one is the gid
        // number of another. Then a rebuild can give it to any of them.
        let mut names: BTreeMap<String, BTreeSet<Uuid>> = BTreeMap::new();
        let mut external_ids: BTreeMap<String, BTreeSet<Uuid>> = BTreeMap::new();
        let mut uuids: BTreeSet<String> = BTreeSet::new();
        let mut differences = Vec::new();

        for entry in entries.iter().filter_map(|entry| entry.mask_recycled_ts()) {
            let uuid = entry.get_uuid();
            for name in Entry::idx_name2uuid_diff(None, Some(entry))
                .0
                .unwrap_or_default()
            {
                names.entry(name).or_default().insert(uuid);
            }
            if let Some(external_id) = Entry::idx_externalid2uuid_diff(None, Some(entry)).0 {
                external_ids.entry(external_id).or_default().insert(uuid);
            }
            uuids.insert(uuid.as_hyphenated().to_string());

            let spn = self.uuid2spn(uuid)?;
            if spn != Some(entry.get_uuid2spn()) {
                differences.push(format!("idx_uuid2spn, key {uuid}: found {spn:?}"));
            }
            let rdn = self.uuid2rdn(uuid)?;
            if rdn != Some(entry.get_uuid2rdn()) {
                differences.push(format!("idx_uuid2rdn, key {uuid}: found {rdn:?}"));
            }
        }

        for (name, owners) in &names {
            let found = self.name2uuid(name)?;
            if !found.is_some_and(|uuid| owners.contains(&uuid)) {
                differences.push(format!(
                    "idx_name2uuid, key {name}: expected {owners:?}, found {found:?}"
                ));
            }
        }
        for (external_id, owners) in &external_ids {
            let found = self.externalid2uuid(external_id)?;
            if !found.is_some_and(|uuid| owners.contains(&uuid)) {
                differences.push(format!(
                    "idx_externalid2uuid, key {external_id}: expected {owners:?}, found {found:?}"
                ));
            }
        }

        // Keys that should not be there, or that only the cache has.
        for (table, expected) in [
            ("idx_name2uuid", names.into_keys().collect()),
            ("idx_externalid2uuid", external_ids.into_keys().collect()),
            ("idx_uuid2spn", uuids.clone()),
            ("idx_uuid2rdn", uuids),
        ] {
            let stored = self.get_idlayer().list_name_index_keys(table)?;
            differences.extend(
                stored
                    .symmetric_difference(&expected)
                    .map(|key| format!("{table}, key {key}: only stored or only expected")),
            );
        }
        Ok(differences)
    }
}
