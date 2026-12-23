//! The SCIM resources the adapter holds, and the OpenFGA tuples they stand for.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use scim_proto::provisioning::{ScimGroupResource, ScimUserResource};
use serde::{Deserialize, Serialize};
use tracing::warn;
use uuid::Uuid;

use crate::openfga::{ReadFilter, TupleKey};

pub const USER_TYPE: &str = "user";
pub const GROUP_TYPE: &str = "group";
pub const MEMBER: &str = "member";

pub fn user_subject(id: &str) -> String {
    format!("{USER_TYPE}:{id}")
}

pub fn group_object(id: &str) -> String {
    format!("{GROUP_TYPE}:{id}")
}

pub fn group_userset(id: &str) -> String {
    format!("{GROUP_TYPE}:{id}#{MEMBER}")
}

/// The users and groups pushed to the adapter, by SCIM id. The ids are the `externalId`
/// of the resources when that is a UUID (the Kubidm entry UUID), so they are also the
/// OpenFGA object ids.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq)]
pub struct Store {
    #[serde(default)]
    pub users: BTreeMap<String, ScimUserResource>,
    #[serde(default)]
    pub groups: BTreeMap<String, ScimGroupResource>,
}

impl Store {
    pub fn load(path: &Path) -> std::io::Result<Option<Self>> {
        match std::fs::read(path) {
            Ok(content) => serde_json::from_slice(&content)
                .map(|mut store: Self| {
                    store.drop_invalid_ids();
                    Some(store)
                })
                .map_err(std::io::Error::other),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Drop the resources whose id is not a UUID. Earlier versions accepted them in a full
    /// sync; a state file that holds some must not stop the adapter.
    fn drop_invalid_ids(&mut self) {
        let valid = |kind: &str, id: &str| {
            let valid = Uuid::parse_str(id).is_ok();
            if !valid {
                warn!("dropping the {kind} {id:?} from the state file: its id is not a UUID");
            }
            valid
        };
        self.users.retain(|id, _| valid(USER_TYPE, id));
        self.groups.retain(|id, _| valid(GROUP_TYPE, id));
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        let content = serde_json::to_vec(self).map_err(std::io::Error::other)?;
        let dir = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut file = tempfile::NamedTempFile::new_in(dir)?;
        std::io::Write::write_all(&mut file, &content)?;
        file.as_file().sync_all()?;
        file.persist(path).map_err(|err| err.error)?;
        Ok(())
    }

    pub fn contains(&self, id: &str) -> bool {
        self.users.contains_key(id) || self.groups.contains_key(id)
    }

    /// The groups that have `id` as a direct member.
    pub fn parents_of(&self, id: &str) -> BTreeSet<String> {
        self.groups
            .iter()
            .filter(|(_, group)| group.members.iter().any(|member| member.value == id))
            .map(|(group_id, _)| group_id.clone())
            .collect()
    }

    /// The `member` tuples of a group: its active users and its member groups' members.
    pub fn group_tuples(&self, group_id: &str) -> BTreeSet<TupleKey> {
        let Some(group) = self.groups.get(group_id) else {
            return BTreeSet::new();
        };
        let object = group_object(group_id);
        group
            .members
            .iter()
            .filter_map(|member| {
                if let Some(user) = self.users.get(&member.value) {
                    user.active
                        .then(|| TupleKey::new(user_subject(&member.value), MEMBER, object.clone()))
                } else if self.groups.contains_key(&member.value) {
                    Some(TupleKey::new(
                        group_userset(&member.value),
                        MEMBER,
                        object.clone(),
                    ))
                } else {
                    None
                }
            })
            .collect()
    }

    pub fn tuples_of<'a>(
        &self,
        groups: impl IntoIterator<Item = &'a String>,
    ) -> BTreeSet<TupleKey> {
        groups
            .into_iter()
            .flat_map(|group_id| self.group_tuples(group_id))
            .collect()
    }

    pub fn all_tuples(&self) -> BTreeSet<TupleKey> {
        self.tuples_of(self.groups.keys())
    }

    /// Remove `id` from the members of every group.
    pub fn forget_member(&mut self, id: &str) {
        for group in self.groups.values_mut() {
            group.members.retain(|member| member.value != id);
        }
    }

    /// Whether a tuple is one the adapter manages: a `member` of a group, held by a user
    /// or by the members of a group. The adapter never writes nor deletes any other tuple.
    pub fn is_managed(tuple: &TupleKey) -> bool {
        tuple.relation == MEMBER
            && tuple.object.starts_with(&format!("{GROUP_TYPE}:"))
            && (tuple.user.starts_with(&format!("{USER_TYPE}:"))
                || (tuple.user.starts_with(&format!("{GROUP_TYPE}:"))
                    && tuple.user.ends_with(&format!("#{MEMBER}"))))
    }

    /// The read filter for the managed tuples held by `subject` (`user:<id>` or
    /// `group:<id>#member`): its `member` tuples on any group.
    pub fn managed_held_by(subject: &str) -> ReadFilter {
        ReadFilter {
            user: Some(subject.to_string()),
            relation: Some(MEMBER.to_string()),
            object: Some(format!("{GROUP_TYPE}:")),
        }
    }

    /// The read filter for the managed tuples on the group `id`: its `member` tuples.
    pub fn managed_on(id: &str) -> ReadFilter {
        ReadFilter {
            user: None,
            relation: Some(MEMBER.to_string()),
            object: Some(group_object(id)),
        }
    }

    /// What a full sync changes, from the tuples in OpenFGA and the wanted managed tuples:
    /// the missing tuples to write, and the managed tuples that are not wanted to delete.
    /// Tuples the adapter does not manage are left alone.
    pub fn reconcile(
        existing: &BTreeSet<TupleKey>,
        desired: &BTreeSet<TupleKey>,
    ) -> (Vec<TupleKey>, Vec<TupleKey>) {
        let writes = desired.difference(existing).cloned().collect();
        let deletes = existing
            .iter()
            .filter(|tuple| Self::is_managed(tuple) && !desired.contains(*tuple))
            .cloned()
            .collect();
        (writes, deletes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use scim_proto::provisioning::ScimMemberRef;

    fn member(value: &str) -> ScimMemberRef {
        ScimMemberRef {
            value: value.to_string(),
            ref_: None,
            display: None,
            type_: None,
        }
    }

    fn store() -> Store {
        let mut store = Store::default();
        let mut alice = ScimUserResource::new("alice".to_string());
        alice.id = Some("a".to_string());
        let mut bob = ScimUserResource::new("bob".to_string());
        bob.id = Some("b".to_string());
        bob.active = false;
        store.users.insert("a".to_string(), alice);
        store.users.insert("b".to_string(), bob);
        let mut child = ScimGroupResource::new("child".to_string());
        child.members = vec![member("a"), member("b")];
        let mut parent = ScimGroupResource::new("parent".to_string());
        parent.members = vec![member("c"), member("unknown")];
        store.groups.insert("c".to_string(), child);
        store.groups.insert("p".to_string(), parent);
        store
    }

    #[test]
    fn tuples_follow_nesting_and_skip_inactive_users() {
        let store = store();
        assert_eq!(
            store.all_tuples(),
            BTreeSet::from([
                TupleKey::new("user:a", MEMBER, "group:c"),
                TupleKey::new("group:c#member", MEMBER, "group:p"),
            ])
        );
        assert_eq!(store.parents_of("c"), BTreeSet::from(["p".to_string()]));
        assert_eq!(store.parents_of("a"), BTreeSet::from(["c".to_string()]));
    }

    #[test]
    fn forget_member_removes_it_everywhere() {
        let mut store = store();
        store.forget_member("c");
        assert!(store.parents_of("c").is_empty());
        assert_eq!(store.tuples_of(["p".to_string()].iter()), BTreeSet::new());
    }

    #[test]
    fn managed_tuples() {
        assert!(Store::is_managed(&TupleKey::new(
            "user:a", MEMBER, "group:c"
        )));
        assert!(Store::is_managed(&TupleKey::new(
            "group:c#member",
            MEMBER,
            "group:p"
        )));
        assert!(!Store::is_managed(&TupleKey::new(
            "user:a",
            "viewer",
            "document:d"
        )));
        assert!(!Store::is_managed(&TupleKey::new(
            "user:a", MEMBER, "team:t"
        )));
        assert!(!Store::is_managed(&TupleKey::new(
            "group:c#owner",
            MEMBER,
            "group:p"
        )));
    }

    #[test]
    fn managed_read_filters() {
        let held = Store::managed_held_by("user:a");
        assert_eq!(held.user.as_deref(), Some("user:a"));
        assert_eq!(held.relation.as_deref(), Some(MEMBER));
        assert_eq!(held.object.as_deref(), Some("group:"));
        let on = Store::managed_on("g");
        assert_eq!(on.user, None);
        assert_eq!(on.relation.as_deref(), Some(MEMBER));
        assert_eq!(on.object.as_deref(), Some("group:g"));
    }

    #[test]
    fn reconcile_only_touches_managed_tuples() {
        // bob is inactive and the group `gone` was deleted: only their `member` tuples go.
        let store = store();
        let app_tuples = [
            TupleKey::new("user:b", "viewer", "document:d"),
            TupleKey::new("user:gone", "owner", "document:d"),
            TupleKey::new("group:gone#member", "editor", "document:d"),
            TupleKey::new("group:gone", "parent", "folder:f"),
            TupleKey::new("user:a", MEMBER, "team:t"),
        ];
        let existing: BTreeSet<TupleKey> = app_tuples
            .iter()
            .cloned()
            .chain([
                TupleKey::new("user:b", MEMBER, "group:c"),
                TupleKey::new("user:gone", MEMBER, "group:c"),
                TupleKey::new("group:gone#member", MEMBER, "group:p"),
                TupleKey::new("group:c#member", MEMBER, "group:p"),
            ])
            .collect();
        let (writes, deletes) = Store::reconcile(&existing, &store.all_tuples());
        assert_eq!(writes, vec![TupleKey::new("user:a", MEMBER, "group:c")]);
        assert_eq!(
            deletes.into_iter().collect::<BTreeSet<_>>(),
            BTreeSet::from([
                TupleKey::new("user:b", MEMBER, "group:c"),
                TupleKey::new("user:gone", MEMBER, "group:c"),
                TupleKey::new("group:gone#member", MEMBER, "group:p"),
            ])
        );
        // Once applied, nothing changes.
        let synced: BTreeSet<TupleKey> = app_tuples.into_iter().chain(store.all_tuples()).collect();
        assert_eq!(
            Store::reconcile(&synced, &store.all_tuples()),
            (vec![], vec![])
        );
    }

    #[test]
    fn save_and_load() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("state.json");
        assert_eq!(Store::load(&path).expect("load"), None);
        let mut store = Store::default();
        let id = Uuid::new_v4().to_string();
        store
            .users
            .insert(id.clone(), ScimUserResource::new("alice".to_string()));
        let mut group = ScimGroupResource::new("group".to_string());
        group.members = vec![member(&id)];
        store.groups.insert(Uuid::new_v4().to_string(), group);
        store.save(&path).expect("save");
        assert_eq!(Store::load(&path).expect("load"), Some(store));
    }

    /// Earlier versions accepted other ids in a full sync.
    #[test]
    fn load_drops_ids_that_are_not_uuids() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("state.json");
        let mut store = store();
        store.save(&path).expect("save");
        assert_eq!(Store::load(&path).expect("load"), Some(Store::default()));

        let id = Uuid::new_v4().to_string();
        let alice = ScimUserResource::new("alice".to_string());
        store.users.insert(id.clone(), alice.clone());
        store.save(&path).expect("save");
        let loaded = Store::load(&path).expect("load").expect("store");
        assert_eq!(loaded.users, BTreeMap::from([(id, alice)]));
        assert!(loaded.groups.is_empty());
    }
}
