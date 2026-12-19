//! The difference between what a provisioning target holds and what it should hold, as an
//! ordered list of SCIM operations. Pure: no I/O, no time.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::desired::{ScimDesiredState, ScimGroupState, ScimUserState};

/// A user that the target holds, under the target's `id`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ScimProvisionedUser {
    pub id: String,
    pub state: ScimUserState,
}

/// A group that the target holds, under the target's `id`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ScimProvisionedGroup {
    pub id: String,
    pub state: ScimGroupState,
}

/// What a target holds of the resources Kubidm provisioned, by entry UUID.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct ScimTargetSnapshot {
    #[serde(default)]
    pub users: BTreeMap<Uuid, ScimProvisionedUser>,
    #[serde(default)]
    pub groups: BTreeMap<Uuid, ScimProvisionedGroup>,
}

/// One change to a target. Group operations name the group by entry UUID because a group
/// created in the same pass has no target `id` yet when the plan is made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScimOperation {
    CreateUser {
        uuid: Uuid,
        state: ScimUserState,
    },
    /// Replace (`PUT`) the user, which also reactivates it.
    ReplaceUser {
        uuid: Uuid,
        id: String,
        state: ScimUserState,
    },
    /// `PATCH` `active` to false.
    DeactivateUser {
        uuid: Uuid,
        id: String,
    },
    DeleteUser {
        uuid: Uuid,
        id: String,
    },
    /// Create the group without members: they are added by [ScimOperation::PatchGroupMembers].
    CreateGroup {
        uuid: Uuid,
        display_name: String,
    },
    RenameGroup {
        uuid: Uuid,
        display_name: String,
    },
    PatchGroupMembers {
        uuid: Uuid,
        add: BTreeSet<Uuid>,
        remove: BTreeSet<Uuid>,
    },
    DeleteGroup {
        uuid: Uuid,
        id: String,
    },
}

impl ScimOperation {
    /// The operation's name, for logs and metrics.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::CreateUser { .. } => "create_user",
            Self::ReplaceUser { .. } => "replace_user",
            Self::DeactivateUser { .. } => "deactivate_user",
            Self::DeleteUser { .. } => "delete_user",
            Self::CreateGroup { .. } => "create_group",
            Self::RenameGroup { .. } => "rename_group",
            Self::PatchGroupMembers { .. } => "patch_group_members",
            Self::DeleteGroup { .. } => "delete_group",
        }
    }

    /// The entry UUID of the resource the operation changes.
    pub fn uuid(&self) -> Uuid {
        match self {
            Self::CreateUser { uuid, .. }
            | Self::ReplaceUser { uuid, .. }
            | Self::DeactivateUser { uuid, .. }
            | Self::DeleteUser { uuid, .. }
            | Self::CreateGroup { uuid, .. }
            | Self::RenameGroup { uuid, .. }
            | Self::PatchGroupMembers { uuid, .. }
            | Self::DeleteGroup { uuid, .. } => *uuid,
        }
    }
}

impl ScimTargetSnapshot {
    /// The target `id` of a provisioned user or group.
    pub fn resource_id(&self, uuid: &Uuid) -> Option<&str> {
        self.users
            .get(uuid)
            .map(|user| user.id.as_str())
            .or_else(|| self.groups.get(uuid).map(|group| group.id.as_str()))
    }

    /// Record that `op` succeeded. `created_id` is the target `id` of a created resource.
    /// For a membership change, `applied_add` and `applied_remove` are the members that
    /// were sent; the others had no target `id` and are left for the next pass.
    pub fn record(
        &mut self,
        op: &ScimOperation,
        created_id: Option<String>,
        applied_add: &BTreeSet<Uuid>,
        applied_remove: &BTreeSet<Uuid>,
    ) {
        match op {
            ScimOperation::CreateUser { uuid, state } => {
                if let Some(id) = created_id {
                    self.users.insert(
                        *uuid,
                        ScimProvisionedUser {
                            id,
                            state: state.clone(),
                        },
                    );
                }
            }
            ScimOperation::ReplaceUser { uuid, id, state } => {
                self.users.insert(
                    *uuid,
                    ScimProvisionedUser {
                        id: id.clone(),
                        state: state.clone(),
                    },
                );
            }
            ScimOperation::DeactivateUser { uuid, .. } => {
                if let Some(user) = self.users.get_mut(uuid) {
                    user.state.active = false;
                }
            }
            ScimOperation::DeleteUser { uuid, .. } => {
                self.users.remove(uuid);
            }
            ScimOperation::CreateGroup { uuid, display_name } => {
                if let Some(id) = created_id {
                    self.groups.insert(
                        *uuid,
                        ScimProvisionedGroup {
                            id,
                            state: ScimGroupState {
                                display_name: display_name.clone(),
                                members: BTreeSet::new(),
                            },
                        },
                    );
                }
            }
            ScimOperation::RenameGroup { uuid, display_name } => {
                if let Some(group) = self.groups.get_mut(uuid) {
                    group.state.display_name.clone_from(display_name);
                }
            }
            ScimOperation::PatchGroupMembers { uuid, .. } => {
                if let Some(group) = self.groups.get_mut(uuid) {
                    group.state.members.extend(applied_add.iter().copied());
                    group
                        .state
                        .members
                        .retain(|member| !applied_remove.contains(member));
                }
            }
            ScimOperation::DeleteGroup { uuid, .. } => {
                self.groups.remove(uuid);
            }
        }
    }
}

/// The operations that bring a target holding `snapshot` to `desired`.
///
/// Users that are in scope but not active (expired or not yet valid) are deprovisioned like
/// users out of scope: deactivated when they are held, or deleted when `deprovision_delete`
/// is set. Groups that should no longer be pushed are deleted.
///
/// The order lets every operation refer to resources that exist: users are created or
/// updated, then groups are created and renamed, then memberships change, then groups are
/// deleted, and finally users are deprovisioned.
pub fn plan(
    desired: &ScimDesiredState,
    snapshot: &ScimTargetSnapshot,
    deprovision_delete: bool,
) -> Vec<ScimOperation> {
    let active_users: BTreeMap<&Uuid, &ScimUserState> = desired
        .users
        .iter()
        .filter(|(_, user)| user.active)
        .collect();

    let mut users = Vec::new();
    for (uuid, state) in &active_users {
        match snapshot.users.get(uuid) {
            None => users.push(ScimOperation::CreateUser {
                uuid: **uuid,
                state: (*state).clone(),
            }),
            Some(held) if held.state != **state => users.push(ScimOperation::ReplaceUser {
                uuid: **uuid,
                id: held.id.clone(),
                state: (*state).clone(),
            }),
            Some(_) => {}
        }
    }

    let mut groups = Vec::new();
    let mut members = Vec::new();
    for (uuid, state) in &desired.groups {
        let held = snapshot.groups.get(uuid);
        match held {
            None => groups.push(ScimOperation::CreateGroup {
                uuid: *uuid,
                display_name: state.display_name.clone(),
            }),
            Some(held) if held.state.display_name != state.display_name => {
                groups.push(ScimOperation::RenameGroup {
                    uuid: *uuid,
                    display_name: state.display_name.clone(),
                })
            }
            Some(_) => {}
        }
        let empty = BTreeSet::new();
        let held_members = held.map_or(&empty, |held| &held.state.members);
        let add: BTreeSet<Uuid> = state.members.difference(held_members).copied().collect();
        let remove: BTreeSet<Uuid> = held_members.difference(&state.members).copied().collect();
        if !add.is_empty() || !remove.is_empty() {
            members.push(ScimOperation::PatchGroupMembers {
                uuid: *uuid,
                add,
                remove,
            });
        }
    }

    let group_deletes = snapshot
        .groups
        .iter()
        .filter(|(uuid, _)| !desired.groups.contains_key(uuid))
        .map(|(uuid, held)| ScimOperation::DeleteGroup {
            uuid: *uuid,
            id: held.id.clone(),
        });

    let user_deprovisions = snapshot
        .users
        .iter()
        .filter(|(uuid, _)| !active_users.contains_key(uuid))
        .filter_map(|(uuid, held)| {
            if deprovision_delete {
                Some(ScimOperation::DeleteUser {
                    uuid: *uuid,
                    id: held.id.clone(),
                })
            } else if held.state.active {
                Some(ScimOperation::DeactivateUser {
                    uuid: *uuid,
                    id: held.id.clone(),
                })
            } else {
                None
            }
        });

    users
        .into_iter()
        .chain(groups)
        .chain(members)
        .chain(group_deletes)
        .chain(user_deprovisions)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const U1: Uuid = uuid::uuid!("00000000-0000-4000-8000-000000000001");
    const U2: Uuid = uuid::uuid!("00000000-0000-4000-8000-000000000002");
    const U3: Uuid = uuid::uuid!("00000000-0000-4000-8000-000000000003");
    const G1: Uuid = uuid::uuid!("00000000-0000-4000-8000-0000000000a1");
    const G2: Uuid = uuid::uuid!("00000000-0000-4000-8000-0000000000a2");
    const G3: Uuid = uuid::uuid!("00000000-0000-4000-8000-0000000000a3");

    fn user(name: &str, active: bool) -> ScimUserState {
        ScimUserState {
            user_name: name.to_string(),
            display_name: Some(name.to_uppercase()),
            emails: vec![format!("{name}@example.com")],
            active,
        }
    }

    fn group(name: &str, members: &[Uuid]) -> ScimGroupState {
        ScimGroupState {
            display_name: name.to_string(),
            members: members.iter().copied().collect(),
        }
    }

    /// Apply `ops` to `snapshot` as a target that accepts everything would.
    fn apply(snapshot: &mut ScimTargetSnapshot, ops: &[ScimOperation]) {
        for op in ops {
            let created = match op {
                ScimOperation::CreateUser { uuid, .. }
                | ScimOperation::CreateGroup { uuid, .. } => Some(format!("id-{uuid}")),
                _ => None,
            };
            let (add, remove) = match op {
                ScimOperation::PatchGroupMembers { add, remove, .. } => {
                    (add.clone(), remove.clone())
                }
                _ => (BTreeSet::new(), BTreeSet::new()),
            };
            snapshot.record(op, created, &add, &remove);
        }
    }

    #[test]
    fn plan_from_empty_creates_everything_in_order() {
        let desired = ScimDesiredState {
            users: BTreeMap::from([(U1, user("alice", true)), (U2, user("bob", false))]),
            groups: BTreeMap::from([(G1, group("parent", &[U1, G2])), (G2, group("child", &[]))]),
            next_boundary: None,
        };
        let snapshot = ScimTargetSnapshot::default();
        let ops = plan(&desired, &snapshot, false);
        assert_eq!(
            ops.iter().map(ScimOperation::kind).collect::<Vec<_>>(),
            vec![
                "create_user",
                "create_group",
                "create_group",
                "patch_group_members"
            ]
        );
        // The inactive user is not created.
        assert!(ops.iter().all(|op| op.uuid() != U2));
        assert_eq!(
            ops[3],
            ScimOperation::PatchGroupMembers {
                uuid: G1,
                add: BTreeSet::from([U1, G2]),
                remove: BTreeSet::new(),
            }
        );

        // Once applied, there is nothing left to do.
        let mut snapshot = snapshot;
        apply(&mut snapshot, &ops);
        assert!(plan(&desired, &snapshot, false).is_empty());
        assert_eq!(snapshot.resource_id(&U1), Some(format!("id-{U1}").as_str()));
    }

    #[test]
    fn plan_updates_renames_and_memberships() {
        let mut snapshot = ScimTargetSnapshot::default();
        let initial = ScimDesiredState {
            users: BTreeMap::from([(U1, user("alice", true)), (U2, user("bob", true))]),
            groups: BTreeMap::from([(G1, group("g", &[U1]))]),
            next_boundary: None,
        };
        let ops = plan(&initial, &snapshot, false);
        apply(&mut snapshot, &ops);

        let mut alice = user("alice", true);
        alice.display_name = Some("Alice Smith".to_string());
        let desired = ScimDesiredState {
            users: BTreeMap::from([(U1, alice.clone()), (U2, user("bob", true))]),
            groups: BTreeMap::from([(G1, group("g-renamed", &[U2]))]),
            next_boundary: None,
        };
        let ops = plan(&desired, &snapshot, false);
        assert_eq!(
            ops,
            vec![
                ScimOperation::ReplaceUser {
                    uuid: U1,
                    id: format!("id-{U1}"),
                    state: alice,
                },
                ScimOperation::RenameGroup {
                    uuid: G1,
                    display_name: "g-renamed".to_string(),
                },
                ScimOperation::PatchGroupMembers {
                    uuid: G1,
                    add: BTreeSet::from([U2]),
                    remove: BTreeSet::from([U1]),
                },
            ]
        );
        apply(&mut snapshot, &ops);
        assert!(plan(&desired, &snapshot, false).is_empty());
    }

    #[test]
    fn plan_deprovisions() {
        let mut snapshot = ScimTargetSnapshot::default();
        let initial = ScimDesiredState {
            users: BTreeMap::from([
                (U1, user("alice", true)),
                (U2, user("bob", true)),
                (U3, user("carol", true)),
            ]),
            groups: BTreeMap::from([(G1, group("g1", &[U1, U2, G3])), (G3, group("g3", &[U3]))]),
            next_boundary: None,
        };
        let ops = plan(&initial, &snapshot, false);
        apply(&mut snapshot, &ops);

        // Bob left the scope, carol expired, g3 is no longer pushed.
        let desired = ScimDesiredState {
            users: BTreeMap::from([(U1, user("alice", true)), (U3, user("carol", false))]),
            groups: BTreeMap::from([(G1, group("g1", &[U1]))]),
            next_boundary: None,
        };
        let ops = plan(&desired, &snapshot, false);
        assert_eq!(
            ops,
            vec![
                ScimOperation::PatchGroupMembers {
                    uuid: G1,
                    add: BTreeSet::new(),
                    remove: BTreeSet::from([U2, G3]),
                },
                ScimOperation::DeleteGroup {
                    uuid: G3,
                    id: format!("id-{G3}"),
                },
                ScimOperation::DeactivateUser {
                    uuid: U2,
                    id: format!("id-{U2}"),
                },
                ScimOperation::DeactivateUser {
                    uuid: U3,
                    id: format!("id-{U3}"),
                },
            ]
        );
        let mut deactivated = snapshot.clone();
        apply(&mut deactivated, &ops);
        // Deactivated users stay held, and are not deactivated again.
        assert!(plan(&desired, &deactivated, false).is_empty());
        assert!(!deactivated.users[&U2].state.active);

        // Back in scope: replaced, which reactivates.
        let back = ScimDesiredState {
            users: BTreeMap::from([(U1, user("alice", true)), (U2, user("bob", true))]),
            ..desired.clone()
        };
        assert_eq!(
            plan(&back, &deactivated, false),
            vec![ScimOperation::ReplaceUser {
                uuid: U2,
                id: format!("id-{U2}"),
                state: user("bob", true),
            }]
        );

        // With deletion, deactivated users held from before are deleted too.
        assert_eq!(
            plan(&desired, &deactivated, true)
                .iter()
                .map(|op| (op.kind(), op.uuid()))
                .collect::<Vec<_>>(),
            vec![("delete_user", U2), ("delete_user", U3)]
        );
        let ops = plan(&desired, &snapshot, true);
        assert_eq!(
            ops.iter().map(ScimOperation::kind).collect::<Vec<_>>(),
            vec![
                "patch_group_members",
                "delete_group",
                "delete_user",
                "delete_user"
            ]
        );
        apply(&mut snapshot, &ops);
        assert_eq!(snapshot.users.keys().copied().collect::<Vec<_>>(), vec![U1]);
        assert!(plan(&desired, &snapshot, true).is_empty());
    }

    #[test]
    fn record_keeps_unsent_members_for_later() {
        let mut snapshot = ScimTargetSnapshot::default();
        snapshot.groups.insert(
            G1,
            ScimProvisionedGroup {
                id: "g".to_string(),
                state: group("g", &[U3]),
            },
        );
        let op = ScimOperation::PatchGroupMembers {
            uuid: G1,
            add: BTreeSet::from([U1, U2]),
            remove: BTreeSet::from([U3]),
        };
        snapshot.record(&op, None, &BTreeSet::from([U1]), &BTreeSet::new());
        assert_eq!(snapshot.groups[&G1].state.members, BTreeSet::from([U1, U3]));
    }

    #[test]
    fn snapshot_serialisation_round_trip() {
        let mut snapshot = ScimTargetSnapshot::default();
        let desired = ScimDesiredState {
            users: BTreeMap::from([(U1, user("alice", true))]),
            groups: BTreeMap::from([(G1, group("g", &[U1]))]),
            next_boundary: None,
        };
        let ops = plan(&desired, &snapshot, false);
        apply(&mut snapshot, &ops);
        let json = serde_json::to_string(&snapshot).expect("serialise");
        let back: ScimTargetSnapshot = serde_json::from_str(&json).expect("parse");
        assert_eq!(back, snapshot);
    }
}
