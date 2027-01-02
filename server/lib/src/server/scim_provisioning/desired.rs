//! What a provisioning target should hold: the targets' configuration, and the users and
//! groups each one should have, computed from a read transaction at a given time.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use super::switch::{has_result, switched_at};
use crate::be::BackendTransaction;
use crate::idm::account::Account;
use crate::plugins::dyngroup::rule_refers_to_membership;
use crate::plugins::memberof::time_bounded_grants_suppressed;
use crate::prelude::*;
use crate::repl::cid::Cid;
use crate::repl::ruv::ReplicationUpdateVectorTransaction;
use crate::server::approval::jit::jit_memberships;
use kubidm_proto::constants::{
    SCIM_TARGET_DEFAULT_RECONCILE_INTERVAL_SECS, SCIM_TARGET_MIN_RECONCILE_INTERVAL_SECS,
};

/// The most entries fetched with one search.
const FETCH_CHUNK: usize = 256;

/// A bearer token that is never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct ScimBearerToken(String);

impl ScimBearerToken {
    pub fn new(token: String) -> Self {
        Self(token)
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ScimBearerToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ScimBearerToken(<redacted>)")
    }
}

/// The configuration of a provisioning target, with the defaults applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScimTargetConfig {
    pub uuid: Uuid,
    pub name: String,
    pub url: Url,
    pub bearer_token: Option<ScimBearerToken>,
    pub scope_groups: BTreeSet<Uuid>,
    pub groups: BTreeSet<Uuid>,
    pub push_scope_groups: bool,
    pub enabled: bool,
    pub dry_run: bool,
    pub deprovision_delete: bool,
    pub reconcile_interval: Duration,
    pub reconcile_request: Option<Uuid>,
    pub last_success: Option<OffsetDateTime>,
    pub last_error: Option<String>,
    pub pending: Option<u32>,
    /// The last time it was switched on, off, or between a trial and sending.
    pub switched_at: Option<Cid>,
    /// The three values above are of a run after that.
    pub has_result: bool,
}

impl ScimTargetConfig {
    fn from_entry(entry: &EntrySealedCommitted) -> Option<Self> {
        let name = entry.get_ava_single_iname(Attribute::Name)?.to_string();
        let url = entry.get_ava_single_url(Attribute::ScimTargetUrl)?.clone();
        let refs = |attr: Attribute| entry.get_ava_refer(attr).cloned().unwrap_or_default();
        let flag = |attr: Attribute| entry.get_ava_single_bool(attr).unwrap_or(false);
        let reconcile_secs = entry
            .get_ava_single_uint32(Attribute::ScimTargetReconcileInterval)
            .unwrap_or(SCIM_TARGET_DEFAULT_RECONCILE_INTERVAL_SECS)
            .max(SCIM_TARGET_MIN_RECONCILE_INTERVAL_SECS);
        Some(Self {
            uuid: entry.get_uuid(),
            name,
            url,
            bearer_token: entry
                .get_ava_single_secret(Attribute::ScimTargetBearerToken)
                .map(|token| ScimBearerToken::new(token.to_string())),
            scope_groups: refs(Attribute::ScimTargetScopeGroup),
            groups: refs(Attribute::ScimTargetGroup),
            push_scope_groups: flag(Attribute::ScimTargetPushScopeGroups),
            enabled: flag(Attribute::ScimTargetEnabled),
            dry_run: flag(Attribute::ScimTargetDryRun),
            deprovision_delete: flag(Attribute::ScimTargetDeprovisionDelete),
            reconcile_interval: Duration::from_secs(u64::from(reconcile_secs)),
            reconcile_request: entry.get_ava_single_uuid(Attribute::ScimTargetReconcileRequest),
            last_success: entry.get_ava_single_datetime(Attribute::ScimTargetLastSuccess),
            last_error: entry
                .get_ava_single_utf8(Attribute::ScimTargetLastError)
                .map(str::to_string),
            pending: entry.get_ava_single_uint32(Attribute::ScimTargetPending),
            switched_at: switched_at(entry),
            has_result: has_result(entry),
        })
    }
}

/// A user as it is provisioned.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ScimUserState {
    pub user_name: String,
    pub display_name: Option<String>,
    /// The primary address first.
    pub emails: Vec<String>,
    pub active: bool,
}

/// A group as it is provisioned.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ScimGroupState {
    pub display_name: String,
    /// The entry UUIDs of the members that are provisioned: active users in scope and
    /// pushed groups.
    pub members: BTreeSet<Uuid>,
}

/// What a target should hold.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScimDesiredState {
    pub users: BTreeMap<Uuid, ScimUserState>,
    pub groups: BTreeMap<Uuid, ScimGroupState>,
    /// The earliest future time (since the epoch) at which the result can change without
    /// a write: a time-bounded membership starting or ending, or an account becoming valid
    /// or expiring.
    pub next_boundary: Option<Duration>,
}

/// A replication cursor: the newest change of each server in the replication update vector.
/// It moves on every replicated change on any node.
pub type ScimChangeCursor = BTreeMap<Uuid, Duration>;

/// Targets with what each should hold, and the cursor that all of it reflects.
pub type ScimDesiredStates = (ScimChangeCursor, Vec<(ScimTargetConfig, ScimDesiredState)>);

fn odt_to_duration(odt: OffsetDateTime) -> Option<Duration> {
    let secs = (odt - OffsetDateTime::UNIX_EPOCH).whole_seconds();
    let nanos = (odt - OffsetDateTime::UNIX_EPOCH).subsec_nanoseconds();
    u64::try_from(secs)
        .ok()
        .map(|secs| Duration::new(secs, u32::try_from(nanos).unwrap_or(0)))
}

struct Boundary {
    now: OffsetDateTime,
    next: Option<OffsetDateTime>,
}

impl Boundary {
    fn note(&mut self, at: Option<OffsetDateTime>) {
        if let Some(at) = at.filter(|at| *at > self.now) {
            self.next = Some(self.next.map_or(at, |next| next.min(at)));
        }
    }
}

/// The members of `group` at `now`: `member`, `dynmember`, and the time-bounded grants that
/// are valid and not suppressed. Records when a grant starts or ends.
fn direct_members(group: &EntrySealedCommitted, boundary: &mut Boundary) -> BTreeSet<Uuid> {
    let mut members: BTreeSet<Uuid> = BTreeSet::new();
    for attr in [Attribute::Member, Attribute::DynMember] {
        if let Some(refs) = group.get_ava_refer(attr) {
            members.extend(refs.iter().copied());
        }
    }
    if !time_bounded_grants_suppressed(group) {
        if let Some(grants) = group
            .get_ava_set(Attribute::TimeBoundedMemberAttr)
            .and_then(|vs| vs.as_time_bounded_member_set())
        {
            for grant in grants.values() {
                boundary.note(grant.valid_from);
                boundary.note(Some(grant.valid_until));
                if grant.is_valid_at(boundary.now) {
                    members.insert(grant.uuid);
                }
            }
        }
    }
    members
}

fn is_group(entry: &EntrySealedCommitted) -> bool {
    entry.attribute_equality(Attribute::Class, &EntryClass::Group.into())
}

fn is_person(entry: &EntrySealedCommitted) -> bool {
    entry.attribute_equality(Attribute::Class, &EntryClass::Person.into())
}

fn user_state(
    entry: &EntrySealedCommitted,
    now: Duration,
    boundary: &mut Boundary,
) -> Option<ScimUserState> {
    let user_name = entry.get_ava_single_iname(Attribute::Name)?.to_string();
    let valid_from = entry.get_ava_single_datetime(Attribute::AccountValidFrom);
    let expire = entry.get_ava_single_datetime(Attribute::AccountExpire);
    boundary.note(valid_from);
    // `check_within_valid_time` treats the expiry instant itself as still valid.
    boundary.note(expire.map(|expire| expire + time::Duration::nanoseconds(1)));
    let active = Account::check_within_valid_time(now, valid_from.as_ref(), expire.as_ref());

    let primary = entry
        .get_ava_mail_primary(Attribute::Mail)
        .map(str::to_string);
    let mut emails: Vec<String> = primary.iter().cloned().collect();
    if let Some(all) = entry.get_ava_iter_mail(Attribute::Mail) {
        emails.extend(
            all.filter(|mail| Some(*mail) != primary.as_deref())
                .map(str::to_string),
        );
    }

    Some(ScimUserState {
        user_name,
        display_name: entry
            .get_ava_single_utf8(Attribute::DisplayName)
            .map(str::to_string),
        emails,
        active,
    })
}

impl QueryServerReadTransaction<'_> {
    /// All provisioning targets, with their bearer tokens. For the provisioning engine only.
    pub fn scim_provisioning_targets(&mut self) -> Result<Vec<ScimTargetConfig>, OperationError> {
        let entries = self.internal_search(filter!(f_eq(
            Attribute::Class,
            EntryClass::ScimProvisioningTarget.into()
        )))?;
        Ok(entries
            .iter()
            .filter_map(|entry| {
                let config = ScimTargetConfig::from_entry(entry);
                if config.is_none() {
                    warn!(target = %entry.get_uuid(), "Ignoring an invalid SCIM provisioning target");
                }
                config
            })
            .collect())
    }

    /// The replication cursor: it moves whenever any replicated change is committed.
    pub fn scim_provisioning_cursor(&mut self) -> Result<ScimChangeCursor, OperationError> {
        let ranges = self.get_be_txn().get_ruv().current_ruv_range()?;
        Ok(ranges
            .into_iter()
            .map(|(server, range)| (server, range.ts_max))
            .collect())
    }

    fn scim_fetch(
        &mut self,
        uuids: &BTreeSet<Uuid>,
        cache: &mut BTreeMap<Uuid, Option<Arc<EntrySealedCommitted>>>,
    ) -> Result<(), OperationError> {
        let missing: Vec<Uuid> = uuids
            .iter()
            .filter(|uuid| !cache.contains_key(uuid))
            .copied()
            .collect();
        for chunk in missing.chunks(FETCH_CHUNK) {
            for uuid in chunk {
                cache.insert(*uuid, None);
            }
            let filter = filter!(f_or(
                chunk
                    .iter()
                    .map(|uuid| f_eq(Attribute::Uuid, PartialValue::Uuid(*uuid)))
                    .collect()
            ));
            for entry in self.internal_search(filter)? {
                cache.insert(entry.get_uuid(), Some(entry));
            }
        }
        Ok(())
    }

    /// What each of the `due` targets should hold at `now` (since the epoch). Their configuration
    /// is read here too: with an older one, a switch that the cursor already has would go unnoticed
    /// until the next change. A target that is off or deleted by now is left out.
    pub fn scim_provisioning_desired_states(
        &mut self,
        due: &BTreeSet<Uuid>,
        now: Duration,
    ) -> Result<ScimDesiredStates, OperationError> {
        let cursor = self.scim_provisioning_cursor()?;
        let mut desired = Vec::with_capacity(due.len());
        for target in self.scim_provisioning_targets()? {
            if target.enabled && due.contains(&target.uuid) {
                let state = self.scim_provisioning_desired_state(&target, now)?;
                desired.push((target, state));
            }
        }
        Ok((cursor, desired))
    }

    /// What `target` should hold at `now` (since the epoch).
    ///
    /// - Users: persons that are members of a scope group at `now`, directly, through
    ///   nested groups, dynamic groups, valid time-bounded grants or just-in-time access.
    /// - Groups: the configured groups (and the scope groups when they are pushed), and
    ///   every group nested in them, so that their effective membership is preserved.
    /// - Group members: the active users in scope and the pushed groups among the direct
    ///   members.
    pub fn scim_provisioning_desired_state(
        &mut self,
        target: &ScimTargetConfig,
        now: Duration,
    ) -> Result<ScimDesiredState, OperationError> {
        let mut boundary = Boundary {
            now: OffsetDateTime::UNIX_EPOCH + now,
            next: None,
        };
        // Kubidm: just-in-time memberships are on their approval requests.
        let mut jit_members: BTreeMap<Uuid, BTreeSet<Uuid>> = BTreeMap::new();
        for grant in jit_memberships(self, boundary.now)? {
            boundary.note(Some(grant.until));
            jit_members
                .entry(grant.group)
                .or_default()
                .insert(grant.member);
        }
        let mut cache: BTreeMap<Uuid, Option<Arc<EntrySealedCommitted>>> = BTreeMap::new();
        let mut group_members: BTreeMap<Uuid, BTreeSet<Uuid>> = BTreeMap::new();

        // Walk down from `roots` through nested groups, returning the groups reached and
        // recording their members.
        let mut walk = |qs: &mut Self,
                        roots: &BTreeSet<Uuid>,
                        users: &mut BTreeSet<Uuid>|
         -> Result<BTreeSet<Uuid>, OperationError> {
            let mut groups = BTreeSet::new();
            let mut next: BTreeSet<Uuid> = roots.clone();
            while !next.is_empty() {
                qs.scim_fetch(&next, &mut cache)?;
                let mut queue = BTreeSet::new();
                for uuid in &next {
                    let Some(Some(entry)) = cache.get(uuid) else {
                        continue;
                    };
                    if is_group(entry) {
                        if !groups.insert(*uuid) {
                            continue;
                        }
                        let members = group_members.entry(*uuid).or_insert_with(|| {
                            let mut members = direct_members(entry, &mut boundary);
                            members.extend(jit_members.get(uuid).into_iter().flatten());
                            members
                        });
                        queue.extend(members.iter().filter(|m| !groups.contains(m)).copied());
                    } else if is_person(entry) {
                        users.insert(*uuid);
                    }
                }
                next = queue;
            }
            Ok(groups)
        };

        let mut users_in_scope = BTreeSet::new();
        walk(self, &target.scope_groups, &mut users_in_scope)?;

        let mut roots = target.groups.clone();
        if target.push_scope_groups {
            roots.extend(target.scope_groups.iter().copied());
        }
        // Users reached only through the pushed groups are not in scope.
        let mut ignored = BTreeSet::new();
        let pushed_groups = walk(self, &roots, &mut ignored)?;

        let mut desired = ScimDesiredState::default();
        for uuid in &users_in_scope {
            if let Some(Some(entry)) = cache.get(uuid) {
                if let Some(state) = user_state(entry, now, &mut boundary) {
                    desired.users.insert(*uuid, state);
                }
            }
        }
        for uuid in &pushed_groups {
            let Some(Some(entry)) = cache.get(uuid) else {
                continue;
            };
            let Some(display_name) = entry.get_ava_single_iname(Attribute::Name) else {
                continue;
            };
            let members = group_members
                .get(uuid)
                .map(|members| {
                    members
                        .iter()
                        .filter(|member| {
                            pushed_groups.contains(member)
                                || desired.users.get(member).is_some_and(|user| user.active)
                        })
                        .copied()
                        .collect()
                })
                .unwrap_or_default();
            desired.groups.insert(
                *uuid,
                ScimGroupState {
                    display_name: display_name.to_string(),
                    members,
                },
            );
        }

        // Kubidm: a rule on membership follows the grants of any group, not only of those in
        // scope. The refresh that applies the end of a grant writes no replicated change, so
        // the cursor does not show it: look again shortly while it is still due.
        let by_membership = cache.values().flatten().any(|entry| {
            entry
                .get_ava_single_protofilter(Attribute::DynGroupFilter)
                .is_some_and(rule_refers_to_membership)
        });
        if by_membership {
            for group in self.internal_search(filter!(f_and!([
                f_eq(Attribute::Class, EntryClass::Group.into()),
                f_pres(Attribute::TimeBoundedMemberAttr)
            ])))? {
                direct_members(&group, &mut boundary);
            }
            if self.time_bounded_refresh_needed(now)? {
                boundary.note(Some(boundary.now + time::Duration::seconds(1)));
            }
        }

        desired.next_boundary = boundary.next.and_then(odt_to_duration);
        Ok(desired)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::value::TimeBoundedMember;
    use kubidm_proto::internal::Filter as ProtoFilter;

    const T_SCOPE: Uuid = uuid::uuid!("5c0be000-0000-4000-8000-000000000001");
    const T_NESTED: Uuid = uuid::uuid!("5c0be000-0000-4000-8000-000000000002");
    const T_PUSHED: Uuid = uuid::uuid!("5c0be000-0000-4000-8000-000000000003");
    const T_DYN: Uuid = uuid::uuid!("5c0be000-0000-4000-8000-000000000004");
    const T_TB: Uuid = uuid::uuid!("5c0be000-0000-4000-8000-000000000005");
    const T_ALICE: Uuid = uuid::uuid!("5c0be000-0000-4000-8000-0000000000a1");
    const T_BOB: Uuid = uuid::uuid!("5c0be000-0000-4000-8000-0000000000b0");
    const T_CAROL: Uuid = uuid::uuid!("5c0be000-0000-4000-8000-0000000000c0");
    const T_DAVE: Uuid = uuid::uuid!("5c0be000-0000-4000-8000-0000000000d0");
    const T_SVC: Uuid = uuid::uuid!("5c0be000-0000-4000-8000-0000000000e0");
    const T_TARGET: Uuid = uuid::uuid!("5c0be000-0000-4000-8000-0000000000f0");

    fn person(uuid: Uuid, name: &str) -> EntryInitNew {
        entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname(name)),
            (Attribute::Uuid, Value::Uuid(uuid)),
            (
                Attribute::DisplayName,
                Value::new_utf8s(&format!("{name} display"))
            )
        )
    }

    fn group(uuid: Uuid, name: &str, members: &[Uuid]) -> EntryInitNew {
        let mut e = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname(name)),
            (Attribute::Uuid, Value::Uuid(uuid))
        );
        for member in members {
            e.add_ava(Attribute::Member, Value::ReferN(*member));
        }
        e
    }

    fn at(secs: u64) -> OffsetDateTime {
        OffsetDateTime::UNIX_EPOCH + Duration::from_secs(secs)
    }

    #[qs_test]
    async fn test_scim_desired_state(server: &QueryServer) {
        let base = Duration::from_secs(1_800_000_000);
        let mut write = server.write(base).await.expect("txn");

        let mut alice = person(T_ALICE, "alice");
        alice.add_ava(
            Attribute::Mail,
            Value::new_email_address_primary_s("alice@example.com").expect("mail"),
        );
        alice.add_ava(
            Attribute::Mail,
            Value::new_email_address_s("alice.other@example.com").expect("mail"),
        );
        // Bob expires 100 seconds after base.
        let mut bob = person(T_BOB, "bob");
        bob.add_ava(
            Attribute::AccountExpire,
            Value::new_datetime_epoch(base + Duration::from_secs(100)),
        );
        let carol = person(T_CAROL, "carol");
        let dave = person(T_DAVE, "dave");
        let svc = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::ServiceAccount.to_value()),
            (Attribute::Name, Value::new_iname("svc")),
            (Attribute::Uuid, Value::Uuid(T_SVC)),
            (Attribute::DisplayName, Value::new_utf8s("svc"))
        );

        // Carol joins through a dynamic group whose filter matches her name.
        let dyn_group = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Class, EntryClass::DynGroup.to_value()),
            (Attribute::Name, Value::new_iname("scim_dyn")),
            (Attribute::Uuid, Value::Uuid(T_DYN)),
            (
                Attribute::DynGroupFilter,
                Value::JsonFilt(ProtoFilter::Eq(
                    Attribute::Name.to_string(),
                    "carol".to_string()
                ))
            )
        );
        // Dave has a time-bounded grant from base + 50 until base + 200.
        let mut tb_group = group(T_TB, "scim_tb", &[]);
        tb_group.add_ava(Attribute::Class, EntryClass::TimeBoundedGrant.to_value());
        tb_group.add_ava(
            Attribute::TimeBoundedMemberAttr,
            Value::TimeBoundedMember(TimeBoundedMember::new(
                T_DAVE,
                Some(at(base.as_secs() + 50)),
                at(base.as_secs() + 200),
            )),
        );

        let nested = group(T_NESTED, "scim_nested", &[T_BOB]);
        let scope = group(
            T_SCOPE,
            "scim_scope",
            &[T_ALICE, T_NESTED, T_DYN, T_TB, T_SVC],
        );
        // The pushed group has alice, the nested group, and a person out of scope.
        let pushed = group(T_PUSHED, "scim_pushed", &[T_ALICE, T_NESTED]);
        let outsider = person(
            uuid::uuid!("5c0be000-0000-4000-8000-0000000000ff"),
            "outsider",
        );

        write
            .internal_create(vec![
                alice, bob, carol, dave, svc, outsider, dyn_group, tb_group, nested, scope, pushed,
            ])
            .expect("create");
        write.commit().expect("commit");

        let target = ScimTargetConfig {
            uuid: T_TARGET,
            name: "t".to_string(),
            url: Url::parse("https://scim.example.com/v2").expect("url"),
            bearer_token: None,
            scope_groups: BTreeSet::from([T_SCOPE]),
            groups: BTreeSet::from([T_PUSHED]),
            push_scope_groups: false,
            enabled: true,
            dry_run: false,
            deprovision_delete: false,
            reconcile_interval: Duration::from_secs(3600),
            reconcile_request: None,
            last_success: None,
            last_error: None,
            pending: None,
            switched_at: None,
            has_result: false,
        };

        let mut read = server.read().await.expect("read");

        // At base: alice, bob (active), carol (dynamic). Dave's grant has not started.
        let desired = read
            .scim_provisioning_desired_state(&target, base)
            .expect("desired");
        assert_eq!(
            desired.users.keys().copied().collect::<BTreeSet<_>>(),
            BTreeSet::from([T_ALICE, T_BOB, T_CAROL])
        );
        let alice = &desired.users[&T_ALICE];
        assert_eq!(alice.user_name, "alice");
        assert_eq!(alice.display_name.as_deref(), Some("alice display"));
        assert_eq!(
            alice.emails,
            vec![
                "alice@example.com".to_string(),
                "alice.other@example.com".to_string()
            ]
        );
        assert!(desired.users[&T_BOB].active);
        // The pushed group and the group nested in it; not the scope group.
        assert_eq!(
            desired.groups.keys().copied().collect::<BTreeSet<_>>(),
            BTreeSet::from([T_PUSHED, T_NESTED])
        );
        assert_eq!(
            desired.groups[&T_PUSHED].members,
            BTreeSet::from([T_ALICE, T_NESTED])
        );
        assert_eq!(desired.groups[&T_NESTED].members, BTreeSet::from([T_BOB]));
        // The next change is dave's grant starting.
        assert_eq!(desired.next_boundary, Some(base + Duration::from_secs(50)));

        // Dave is in scope during the grant.
        let desired = read
            .scim_provisioning_desired_state(&target, base + Duration::from_secs(60))
            .expect("desired");
        assert!(desired.users.contains_key(&T_DAVE));
        assert_eq!(
            desired.next_boundary,
            Some(base + Duration::from_secs(100) + Duration::from_nanos(1))
        );

        // After bob expired: still provisioned but inactive, and no longer a group member.
        let desired = read
            .scim_provisioning_desired_state(&target, base + Duration::from_secs(150))
            .expect("desired");
        assert!(!desired.users[&T_BOB].active);
        assert!(desired.groups[&T_NESTED].members.is_empty());
        assert_eq!(desired.next_boundary, Some(base + Duration::from_secs(200)));

        // After the grant ended, dave is out of scope again.
        let desired = read
            .scim_provisioning_desired_state(&target, base + Duration::from_secs(250))
            .expect("desired");
        assert!(!desired.users.contains_key(&T_DAVE));
        assert_eq!(desired.next_boundary, None);

        // Pushing the scope groups pushes them and every group nested in them.
        let target = ScimTargetConfig {
            push_scope_groups: true,
            groups: BTreeSet::new(),
            ..target
        };
        let desired = read
            .scim_provisioning_desired_state(&target, base + Duration::from_secs(60))
            .expect("desired");
        assert_eq!(
            desired.groups.keys().copied().collect::<BTreeSet<_>>(),
            BTreeSet::from([T_SCOPE, T_NESTED, T_DYN, T_TB])
        );
        // The service account is not provisioned.
        assert_eq!(
            desired.groups[&T_SCOPE].members,
            BTreeSet::from([T_ALICE, T_NESTED, T_DYN, T_TB])
        );
        assert_eq!(desired.groups[&T_DYN].members, BTreeSet::from([T_CAROL]));
        assert_eq!(desired.groups[&T_TB].members, BTreeSet::from([T_DAVE]));
    }

    /// The scope is a dynamic group whose rule refers to a group with a temporary member. The
    /// end of the grant does not move the cursor, and the grant is on a group out of scope.
    #[qs_test]
    async fn test_scim_dynamic_group_follows_grant(server: &QueryServer) {
        // In the past, because the check after the test uses the wall clock.
        let base = duration_from_epoch_now() - Duration::from_secs(86_400);
        let end = base + Duration::from_secs(100);
        let mut tb_group = group(T_TB, "scim_tb", &[]);
        tb_group.add_ava(Attribute::Class, EntryClass::TimeBoundedGrant.to_value());
        tb_group.add_ava(
            Attribute::TimeBoundedMemberAttr,
            Value::TimeBoundedMember(TimeBoundedMember::new(
                T_DAVE,
                None,
                OffsetDateTime::UNIX_EPOCH + end,
            )),
        );
        let mut dyn_group = group(T_DYN, "scim_dyn", &[]);
        dyn_group.add_ava(Attribute::Class, EntryClass::DynGroup.to_value());
        dyn_group.add_ava(
            Attribute::DynGroupFilter,
            Value::new_json_filter_s(r#"{"eq":["memberof","scim_tb"]}"#).expect("rule"),
        );
        let mut write = server.write(base).await.expect("txn");
        write
            .internal_create(vec![person(T_DAVE, "dave"), tb_group])
            .expect("create");
        write.internal_create(vec![dyn_group]).expect("create");
        write.commit().expect("commit");

        let target = ScimTargetConfig {
            uuid: T_TARGET,
            name: "t".to_string(),
            url: Url::parse("https://scim.example.com/v2").expect("url"),
            bearer_token: None,
            scope_groups: BTreeSet::from([T_DYN]),
            groups: BTreeSet::new(),
            push_scope_groups: true,
            enabled: true,
            dry_run: false,
            deprovision_delete: false,
            reconcile_interval: Duration::from_secs(3600),
            reconcile_request: None,
            last_success: None,
            last_error: None,
            pending: None,
            switched_at: None,
            has_result: false,
        };

        let mut read = server.read().await.expect("read");
        let desired = read
            .scim_provisioning_desired_state(&target, base)
            .expect("desired");
        assert!(desired.users.contains_key(&T_DAVE));
        assert_eq!(desired.groups[&T_DYN].members, BTreeSet::from([T_DAVE]));
        assert_eq!(desired.next_boundary, Some(end));

        // Until the refresh has run, look again a second later.
        let desired = read
            .scim_provisioning_desired_state(&target, end)
            .expect("desired");
        assert_eq!(desired.next_boundary, Some(end + Duration::from_secs(1)));
        let cursor = read.scim_provisioning_cursor().expect("cursor");
        drop(read);

        let mut write = server.write(end).await.expect("txn");
        assert_eq!(write.refresh_time_bounded_memberships(), Ok(1));
        write.commit().expect("commit");

        let mut read = server.read().await.expect("read");
        assert_eq!(read.scim_provisioning_cursor().expect("cursor"), cursor);
        let desired = read
            .scim_provisioning_desired_state(&target, end + Duration::from_secs(1))
            .expect("desired");
        assert!(desired.users.is_empty());
        assert!(desired.groups[&T_DYN].members.is_empty());
        assert_eq!(desired.next_boundary, None);
    }

    #[qs_test]
    async fn test_scim_targets_and_cursor(server: &QueryServer) {
        let ct = Duration::from_secs(1_800_000_000);
        let mut write = server.write(ct).await.expect("txn");
        write
            .internal_create(vec![
                group(T_SCOPE, "scim_scope", &[]),
                entry_init!(
                    (Attribute::Class, EntryClass::Object.to_value()),
                    (
                        Attribute::Class,
                        EntryClass::ScimProvisioningTarget.to_value()
                    ),
                    (Attribute::Name, Value::new_iname("app")),
                    (Attribute::Uuid, Value::Uuid(T_TARGET)),
                    (
                        Attribute::ScimTargetUrl,
                        Value::Url(Url::parse("https://scim.example.com/v2").expect("url"))
                    ),
                    (Attribute::ScimTargetScopeGroup, Value::ReferN(T_SCOPE)),
                    (Attribute::ScimTargetEnabled, Value::Bool(true)),
                    (Attribute::ScimTargetReconcileInterval, Value::Uint32(1))
                ),
            ])
            .expect("create");
        write.commit().expect("commit");

        let mut read = server.read().await.expect("read");
        let cursor = read.scim_provisioning_cursor().expect("cursor");
        let targets = read.scim_provisioning_targets().expect("targets");
        drop(read);
        assert_eq!(targets.len(), 1);
        let target = &targets[0];
        assert_eq!(target.name, "app");
        assert!(target.enabled);
        assert!(!target.dry_run);
        assert!(target.bearer_token.is_none());
        assert_eq!(target.scope_groups, BTreeSet::from([T_SCOPE]));
        // The interval is raised to the minimum.
        assert_eq!(
            target.reconcile_interval,
            Duration::from_secs(u64::from(SCIM_TARGET_MIN_RECONCILE_INTERVAL_SECS))
        );

        // A write moves the cursor; the token is never printed.
        let mut write = server
            .write(ct + Duration::from_secs(1))
            .await
            .expect("txn");
        write
            .internal_modify_uuid(
                T_TARGET,
                &ModifyList::new_purge_and_set(
                    Attribute::ScimTargetBearerToken,
                    Value::SecretValue("tok-123".to_string().into()),
                ),
            )
            .expect("modify");
        write.commit().expect("commit");
        let mut read = server.read().await.expect("read");
        assert_ne!(read.scim_provisioning_cursor().expect("cursor"), cursor);
        let targets = read.scim_provisioning_targets().expect("targets");
        let token = targets[0].bearer_token.as_ref().expect("token");
        assert_eq!(token.expose(), "tok-123");
        assert!(!format!("{:?}", targets[0]).contains("tok-123"));
    }
}
