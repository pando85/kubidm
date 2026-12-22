//! Kubidm: access reviews, the periodic recertification of who is a member of a group.
//!
//! # Data model
//!
//! - A **definition** (`access_review`) says which group is reviewed, by whom, when, for
//!   how long, how often, and what happens to members nobody decided on. It is created and
//!   deleted, never edited.
//! - A **run** (`access_review_run`) is one occurrence. Its snapshot, written once when it
//!   starts, holds everything the run is decided against: the direct members, the
//!   reviewers and the deadline. Its result, written once when it finishes, holds what was
//!   done about each member. A run without a result is open.
//! - A **decision record** (`access_review_decision`) is one submission of a reviewer, for
//!   one or more members. It is created once and never modified.
//!
//! **Replication.** Concurrent changes of one attribute on two replicas keep only the newer
//! value, so decisions are not stored on the run: two reviewers deciding on different
//! replicas would lose one of them. Entries with different uuids never conflict. The last
//! decision on a member counts, ordered by time, then reviewer, then record, so every
//! replica picks the same one. Links between these entries are plain uuids and not
//! references: referential integrity would clear a reference to a run that was started on
//! two replicas at once, and with it the decisions.
//!
//! **Size.** The snapshot and the result are one value each, of about 150 bytes a member, on
//! an entry that is written twice. Decisions grow in their own entries. A group with more
//! than [MAX_MEMBERS] direct members is not reviewed: its run is cancelled with the reason.
//!
//! **Retention.** Runs and decision records are deleted [RETENTION] after the deadline,
//! through `delete_after`. Deleting a definition keeps its finished runs until then.
//!
//! # Exactly once
//!
//! A run is started, and its outcome applied, in one write transaction that also records
//! that this was done, so one server does it once. Between servers, one of them leads a
//! review: the server the definition was created on. Any other server acts only once the
//! work is overdue by [TAKEOVER], and then leads. The outcome is applied [SETTLE] after the
//! deadline, so that decisions made on other replicas just before it have arrived. A run's
//! uuid is derived from its definition and its scheduled start, so that a run started by two
//! servers that could not reach each other converges to one.
//!
//! # Who is still the member that was reviewed
//!
//! A member who left and was added again since the start is a member by a newer decision, so
//! the run must not remove them. The group does not say: `member` is a set. So every write to
//! the members of a group is recorded for its open runs, in the same transaction, as an
//! `access_review_change` entry: who was added, and the change id of the attribute before and
//! after. At the close, the change ids are followed back from the current one to the one in the
//! snapshot. In replication the newest write of an attribute wins as a whole, so that path is
//! exactly how the current members came to be, whichever servers wrote them. If it has a gap (a
//! server that did not know the run yet, or a repair by referential integrity during
//! replication), nobody can tell who is new, and every removal is withheld and reported.
//!
//! Applying an outcome only ever removes: a member that is already gone causes no write, a
//! member added since the start is not touched, and one that was added again, or whose grant
//! was replaced, is left alone and reported.
//!
//! # Safety rules
//!
//! The outcome is applied with internal rights, which skip the access controls, so:
//!
//! - defining a review needs `idm_access_review_admins` and the right to remove members of
//!   that group. The members of a group that is dynamic or synchronised can not be removed by
//!   anyone, so there the right to read them is enough, and a run only reports;
//! - a review of a high privilege group is decided by high privilege reviewers only, as
//!   approvals are. Otherwise a service desk administrator could reset a reviewer's
//!   credentials and remove administrators. A run of a group that became high privilege
//!   after the review was defined is cancelled, and so is one of a group that was dynamic or
//!   synchronised then and is not any more;
//! - `idm_high_privilege` itself can not be reviewed. Being in it protects an account, so
//!   removing a member would widen who can take the account over;
//! - a built-in account or group is never removed from a built-in or high privilege group.
//!   `admin` and `idm_admin`, which `recover-account` can always restore, and the built-in
//!   groups that give them their rights, stay connected;
//! - a decision counts only if its reviewer could still make it at the close. Otherwise the last
//!   earlier one that does counts. If there is none, the member is not removed, whatever happens
//!   to undecided members, and that is reported;
//! - a member no reviewer may decide on is not removed for being undecided;
//! - a member of the group, or of an open run, can not cancel or delete that review, nor can an
//!   account they control;
//! - a high privilege group is never left without a usable account, see
//!   `access_review_admin_remains`.
//!
//! The approval gate concerns adding members only (see `plugins::approval_gate`). A review
//! never adds one, so it never needs an approval and never avoids one.

use crate::audit::AuditActor;
use crate::idm::account::Account;
use crate::idm::group::load_account_policy;
use crate::plugins::approval_gate::is_high_privilege_group;
use crate::prelude::*;
use crate::repl::cid::Cid;
use crate::schema::{SchemaAttribute, SchemaClass};
use crate::server::time_bounded::group_member_rights;
use crate::value::ApiTokenScope;
use kubidm_proto::v1::{
    AccessReview, AccessReviewAction, AccessReviewBlocker, AccessReviewCreateRequest,
    AccessReviewDecision, AccessReviewDecisionRequest, AccessReviewMember, AccessReviewMemberKind,
    AccessReviewOutcome, AccessReviewPrincipal, AccessReviewRun, AccessReviewRunState,
    AccessReviewRunSummary,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{btree_map, BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use time::{OffsetDateTime, UtcOffset};

mod view;

pub use view::{AccessReviewChoice, AccessReviewRunRow, AccessReviewRunView, AccessReviewSaved};

const HOUR: Duration = Duration::from_secs(3600);

/// The most direct members a reviewed group may have.
#[cfg(not(test))]
pub const MAX_MEMBERS: usize = 10_000;
/// In tests, small enough to reach.
#[cfg(test)]
pub const MAX_MEMBERS: usize = 20;
/// The most reviewers (persons or groups) a review may name.
const MAX_REVIEWERS: usize = 64;
/// The most members one submission may decide on.
const MAX_DECISIONS: usize = 500;
/// How often one reviewer may decide on every member of a run. Together the reviewers may do
/// this as often as all of them could, so they only reach that limit if many are replaced
/// during a run. This keeps them from filling the database.
const MAX_ROUNDS: usize = 4;
/// The longest reason, in bytes.
const MAX_REASON: usize = 1024;
/// How long reviewers may be given.
const MIN_DURATION: Duration = HOUR;
const MAX_DURATION: Duration = Duration::from_secs(366 * 86400);
/// How far ahead the first run may start, and the longest time between two runs.
const MAX_AHEAD: Duration = Duration::from_secs(2 * 366 * 86400);
/// How long after the deadline the outcome is applied.
pub const SETTLE: Duration = Duration::from_secs(300);
/// How long work must be overdue before a server that does not lead the review does it.
#[cfg(not(test))]
pub const TAKEOVER: Duration = HOUR;
/// In tests, less than `CHANGELOG_MAX_AGE`, which is also shorter there.
#[cfg(test)]
pub const TAKEOVER: Duration = Duration::from_secs(300);
/// How long after its deadline a run is kept.
pub const RETENTION: Duration = Duration::from_secs(365 * 86400);

/// The fork-only schema attributes of access reviews, loaded in memory at every level.
pub(crate) fn schema_attributes() -> Vec<SchemaAttribute> {
    let attr = |uuid, name, description: &str, syntax| SchemaAttribute {
        uuid,
        name,
        description: description.to_string(),
        syntax,
        ..Default::default()
    };
    vec![
        attr(
            UUID_SCHEMA_ATTR_ACCESS_REVIEW_CONFIG,
            Attribute::AccessReviewConfig,
            "What an access review or a run of it reviews, and by whom (JSON)",
            SyntaxType::Utf8String,
        ),
        attr(
            UUID_SCHEMA_ATTR_ACCESS_REVIEW_NEXT,
            Attribute::AccessReviewNext,
            "When the next run of an access review starts",
            SyntaxType::DateTime,
        ),
        attr(
            UUID_SCHEMA_ATTR_ACCESS_REVIEW_LEAD,
            Attribute::AccessReviewLead,
            "The server that starts and closes the runs of an access review",
            SyntaxType::Uuid,
        ),
        SchemaAttribute {
            indexed: true,
            ..attr(
                UUID_SCHEMA_ATTR_ACCESS_REVIEW_PARENT,
                Attribute::AccessReviewParent,
                "The access review of a run, or the run of a decision record",
                SyntaxType::Uuid,
            )
        },
        attr(
            UUID_SCHEMA_ATTR_ACCESS_REVIEW_SNAPSHOT,
            Attribute::AccessReviewSnapshot,
            "What a run of an access review is decided against, fixed when it starts (JSON)",
            SyntaxType::Utf8String,
        ),
        attr(
            UUID_SCHEMA_ATTR_ACCESS_REVIEW_RESULT,
            Attribute::AccessReviewResult,
            "How a run of an access review ended. An open run has none (JSON)",
            SyntaxType::Utf8String,
        ),
        attr(
            UUID_SCHEMA_ATTR_ACCESS_REVIEW_RECORD,
            Attribute::AccessReviewRecord,
            "Decisions a reviewer submitted in a run of an access review (JSON)",
            SyntaxType::Utf8String,
        ),
    ]
}

#[cfg(test)]
thread_local! {
    /// While set, schemas are loaded as by a server that does not know access reviews.
    pub(crate) static CLASSES_UNKNOWN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The fork-only schema classes of access reviews.
pub(crate) fn schema_classes() -> Vec<SchemaClass> {
    #[cfg(test)]
    if CLASSES_UNKNOWN.get() {
        return Vec::new();
    }
    vec![
        SchemaClass {
            uuid: UUID_SCHEMA_CLASS_ACCESS_REVIEW,
            name: EntryClass::AccessReview.into(),
            description: "The definition of an access review of a group".to_string(),
            systemmust: vec![Attribute::Name, Attribute::AccessReviewConfig],
            systemmay: vec![
                Attribute::Description,
                Attribute::AccessReviewNext,
                Attribute::AccessReviewLead,
            ],
            ..Default::default()
        },
        SchemaClass {
            uuid: UUID_SCHEMA_CLASS_ACCESS_REVIEW_RUN,
            name: EntryClass::AccessReviewRun.into(),
            description: "One run of an access review".to_string(),
            systemmust: vec![
                Attribute::AccessReviewParent,
                Attribute::AccessReviewConfig,
                Attribute::AccessReviewSnapshot,
            ],
            systemmay: vec![
                Attribute::AccessReviewLead,
                Attribute::AccessReviewResult,
                Attribute::DeleteAfter,
            ],
            ..Default::default()
        },
        SchemaClass {
            uuid: UUID_SCHEMA_CLASS_ACCESS_REVIEW_DECISION,
            name: EntryClass::AccessReviewDecision.into(),
            description: "Decisions submitted by one reviewer in a run of an access review"
                .to_string(),
            systemmust: vec![Attribute::AccessReviewParent, Attribute::AccessReviewRecord],
            systemmay: vec![Attribute::DeleteAfter],
            ..Default::default()
        },
        SchemaClass {
            uuid: UUID_SCHEMA_CLASS_ACCESS_REVIEW_CHANGE,
            name: EntryClass::AccessReviewChange.into(),
            description:
                "A change of the members of a group while a run of its access review is open"
                    .to_string(),
            systemmust: vec![Attribute::AccessReviewParent, Attribute::AccessReviewRecord],
            systemmay: vec![Attribute::DeleteAfter],
            ..Default::default()
        },
    ]
}

/// Stored in `access_review_config`.
#[derive(Serialize, Deserialize, Debug, Clone)]
struct Config {
    group: Uuid,
    /// Whether the group was high privilege when the review was defined.
    high_privilege: bool,
    /// Whether nobody could remove members of the group when the review was defined, because it
    /// was dynamic or synchronised. Its author did not need the right to remove them.
    report_only: bool,
    reviewers: BTreeSet<Uuid>,
    duration_secs: u32,
    repeat_secs: Option<u32>,
    undecided: AccessReviewAction,
    created_by: AccessReviewPrincipal,
}

/// Stored in `access_review_config` of a run, and written once with its snapshot. It is small
/// for any group, so that callers are authorised before the snapshot is read.
#[derive(Serialize, Deserialize, Debug, Clone)]
struct RunHead {
    group: Uuid,
    high_privilege: bool,
    report_only: bool,
    reviewers: BTreeSet<Uuid>,
}

/// A time-bounded membership, as seen when the run started.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
struct Grant {
    #[serde(default, with = "time::serde::rfc3339::option")]
    from: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    until: OffsetDateTime,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
struct SnapshotMember {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    spn: Option<String>,
    kind: AccessReviewMemberKind,
    /// In `member` of the group.
    #[serde(default)]
    assigned: bool,
    /// In `dynmember` of the group.
    #[serde(default)]
    by_rule: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    grant: Option<Grant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    nested_members: Option<u32>,
    /// The nested groups that also make it a member.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    also_through: BTreeSet<Uuid>,
}

/// Stored in `access_review_snapshot`. Self contained, so that a run stays readable once its
/// definition, group or members are deleted.
#[derive(Serialize, Deserialize, Debug, Clone)]
struct Snapshot {
    review_name: String,
    group: AccessReviewPrincipal,
    reviewers: BTreeMap<Uuid, Option<String>>,
    undecided: AccessReviewAction,
    #[serde(with = "time::serde::rfc3339")]
    start: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    deadline: OffsetDateTime,
    members: BTreeMap<Uuid, SnapshotMember>,
    /// When `member` and `time_bounded_member` of the group had last changed, see [Change].
    #[serde(default)]
    member_cid: Option<Cid>,
    #[serde(default)]
    grant_cid: Option<Cid>,
    /// How many persons could review.
    #[serde(default)]
    reviewer_count: usize,
    /// If undecided members are removed: those no reviewer could decide on.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    undecidable: BTreeSet<Uuid>,
}

/// Stored in `access_review_record` of a change record: one write to the members of a group
/// while a run is open. See the module documentation.
#[derive(Serialize, Deserialize, Debug, Clone)]
struct Change {
    /// Whether this is a write to `time_bounded_member`, and not to `member`.
    grants: bool,
    /// The change id of the attribute before and after the write.
    before: Option<Cid>,
    after: Option<Cid>,
    /// The members added, or whose grant is new or different.
    added: BTreeSet<Uuid>,
}

/// What is known about the members of a group since a run started.
struct Changes {
    member: MemberChanges,
    grant: MemberChanges,
}

enum MemberChanges {
    /// Every write is accounted for. These members were added.
    Known(BTreeSet<Uuid>),
    /// The attribute was written in a way that was not recorded: anyone may be new.
    Unknown,
}

impl MemberChanges {
    /// Follow the writes back from the `current` change id of the attribute to that of the
    /// `snapshot`. A write that lost to another one in replication is not on that path, but
    /// the members it added are counted too: a review keeps a member rather than guess.
    fn new(
        changes: &[Change],
        grants: bool,
        snapshot: Option<Cid>,
        current: Option<Cid>,
    ) -> MemberChanges {
        let changes: Vec<&Change> = changes.iter().filter(|c| c.grants == grants).collect();
        let mut at = current;
        while at != snapshot {
            let before = changes
                .iter()
                .find(|c| c.after == at && c.before < at)
                .map(|c| c.before);
            let Some(before) = before else {
                return MemberChanges::Unknown;
            };
            at = before;
        }
        MemberChanges::Known(changes.iter().flat_map(|c| &c.added).copied().collect())
    }

    fn may_have_added(&self, member: Uuid) -> bool {
        match self {
            MemberChanges::Known(added) => added.contains(&member),
            MemberChanges::Unknown => true,
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
struct Outcome {
    outcome: AccessReviewOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    blocker: Option<AccessReviewBlocker>,
}

impl Outcome {
    fn new(outcome: AccessReviewOutcome) -> Self {
        Outcome {
            outcome,
            blocker: None,
        }
    }

    fn blocked(blocker: AccessReviewBlocker) -> Self {
        Outcome {
            outcome: AccessReviewOutcome::NotRemoved,
            blocker: Some(blocker),
        }
    }
}

/// Stored in `access_review_result`. One value, so that whichever way a run ends, replicas
/// agree on all of it.
#[derive(Serialize, Deserialize, Debug, Clone)]
struct RunResult {
    #[serde(with = "time::serde::rfc3339")]
    finished: OffsetDateTime,
    /// Set if the run was cancelled: nothing was applied.
    #[serde(default)]
    cancelled: Option<String>,
    /// The number of decision records the outcome was computed from.
    #[serde(default)]
    records: u32,
    #[serde(default)]
    outcomes: BTreeMap<Uuid, Outcome>,
    #[serde(default)]
    added_since_start: u32,
    /// The members whose last decision did not count, as its reviewer could not decide any
    /// more, and the record of the earlier decision that counted instead, if any.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    void: BTreeMap<Uuid, Option<Uuid>>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
struct RecordDecision {
    action: AccessReviewAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

/// Stored in `access_review_record`.
#[derive(Serialize, Deserialize, Debug, Clone)]
struct Record {
    reviewer: AccessReviewPrincipal,
    #[serde(with = "time::serde::rfc3339")]
    time: OffsetDateTime,
    decisions: BTreeMap<Uuid, RecordDecision>,
    #[serde(skip)]
    uuid: Uuid,
}

/// Scheduled work, see [QueryServerReadTransaction::access_review_due].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessReviewTask {
    /// Start the next run of this definition.
    Start(Uuid),
    /// Close this run and apply its outcome.
    Close(Uuid),
}

fn to_json<S: Serialize>(value: &S) -> Result<Value, OperationError> {
    serde_json::to_string(value)
        .map(|json| Value::new_utf8s(&json))
        .map_err(|err| {
            error!(?err, "unable to serialise access review data");
            OperationError::SerdeJsonError
        })
}

fn from_json<D: DeserializeOwned>(
    entry: &EntrySealedCommitted,
    attr: &Attribute,
) -> Result<Option<D>, OperationError> {
    entry
        .get_ava_single_utf8(attr)
        .map(|json| {
            serde_json::from_str(json).map_err(|err| {
                error!(?err, uuid = %entry.get_uuid(), %attr, "invalid access review data");
                OperationError::SerdeJsonError
            })
        })
        .transpose()
}

fn required<D: DeserializeOwned>(
    entry: &EntrySealedCommitted,
    attr: &Attribute,
) -> Result<D, OperationError> {
    from_json(entry, attr)?.ok_or(OperationError::InvalidEntryState)
}

fn invalid(message: impl Into<String>) -> OperationError {
    OperationError::InvalidAttribute(message.into())
}

fn is_system(ident: &Identity) -> bool {
    ident.is_internal() && ident.get_uuid() == UUID_SYSTEM
}

fn has_class(entry: &EntrySealedCommitted, class: EntryClass) -> bool {
    entry.attribute_equality(Attribute::Class, &class.into())
}

/// Reviews are read and written internally, so the caller is authorised here.
fn is_admin(ident: &Identity) -> bool {
    is_system(ident) || ident.is_memberof(UUID_IDM_ACCESS_REVIEW_ADMINS)
}

fn check_admin_write(ident: &Identity) -> Result<(), OperationError> {
    if is_system(ident) {
        return Ok(());
    }
    if ident.is_internal() || ident.access_scope() != AccessScope::ReadWrite || !is_admin(ident) {
        security_access!(%ident, "denied - access reviews are managed by idm_access_review_admins with a privileged session");
        return Err(OperationError::AccessDenied);
    }
    Ok(())
}

/// The person behind `ident`. Only persons review.
fn reviewer_person(ident: &Identity) -> Option<Arc<EntrySealedCommitted>> {
    ident.get_user_entry().filter(|entry| is_person(entry))
}

fn is_person(entry: &EntrySealedCommitted) -> bool {
    entry.get_uuid() != UUID_ANONYMOUS
        && has_class(entry, EntryClass::Person)
        && !has_class(entry, EntryClass::ServiceAccount)
}

/// May `person` review the run `head`, by its reviewers and the current memberships?
fn may_review(person: &EntrySealedCommitted, head: &RunHead) -> bool {
    is_person(person)
        && head.reviewers.iter().any(|reviewer| {
            *reviewer == person.get_uuid() || refers(person, Attribute::MemberOf, *reviewer)
        })
        && (!head.high_privilege || refers(person, Attribute::MemberOf, UUID_IDM_HIGH_PRIVILEGE))
}

fn is_reviewer(ident: &Identity, head: &RunHead) -> bool {
    reviewer_person(ident).is_some_and(|person| may_review(&person, head))
}

/// May `ident` read the run `entry`?
fn may_read_run(ident: &Identity, entry: &EntrySealedCommitted) -> bool {
    is_admin(ident)
        || required::<RunHead>(entry, &Attribute::AccessReviewConfig)
            .is_ok_and(|head| is_reviewer(ident, &head))
}

fn account_active(entry: &EntrySealedCommitted, now: OffsetDateTime) -> bool {
    let ct = Duration::try_from(now - OffsetDateTime::UNIX_EPOCH).unwrap_or(Duration::ZERO);
    Account::check_within_valid_time(
        ct,
        entry
            .get_ava_single_datetime(Attribute::AccountValidFrom)
            .as_ref(),
        entry
            .get_ava_single_datetime(Attribute::AccountExpire)
            .as_ref(),
    )
}

/// Add `entry` and the groups it is in, also nested, to `uuids`.
fn add_with_groups(uuids: &mut BTreeSet<Uuid>, entry: &EntrySealedCommitted) {
    uuids.insert(entry.get_uuid());
    uuids.extend(
        entry
            .get_ava_refer(Attribute::MemberOf)
            .into_iter()
            .flatten(),
    );
}

fn is_builtin(uuid: Uuid) -> bool {
    uuid < DYNAMIC_RANGE_MINIMUM_UUID
}

fn refers(entry: &EntrySealedCommitted, attr: Attribute, uuid: Uuid) -> bool {
    entry
        .get_ava_refer(attr)
        .is_some_and(|set| set.contains(&uuid))
}

/// When `attr` of `entry` last changed.
fn attr_cid(entry: &EntrySealedCommitted, attr: &Attribute) -> Option<Cid> {
    entry.get_changestate().get_attr_cid(attr).copied()
}

/// The grant of `member` on `group` that has not ended at `now`.
fn current_grant(group: &EntrySealedCommitted, member: Uuid, now: OffsetDateTime) -> Option<Grant> {
    group
        .get_ava_as_time_bounded_member(Attribute::TimeBoundedMemberAttr)
        .and_then(|grants| grants.get(&member))
        .filter(|grant| grant.valid_until > now)
        .map(|grant| Grant {
            from: grant.valid_from,
            until: grant.valid_until,
        })
}

/// Every direct member of `group` at `now`: assigned, by rule, or time-bounded.
fn direct_members(group: &EntrySealedCommitted, now: OffsetDateTime) -> BTreeSet<Uuid> {
    let mut members: BTreeSet<Uuid> = [Attribute::Member, Attribute::DynMember]
        .into_iter()
        .filter_map(|attr| group.get_ava_refer(attr))
        .flatten()
        .copied()
        .collect();
    if let Some(grants) = group.get_ava_as_time_bounded_member(Attribute::TimeBoundedMemberAttr) {
        members.extend(
            grants
                .values()
                .filter(|grant| grant.valid_until > now)
                .map(|grant| grant.uuid),
        );
    }
    members
}

/// Why removing `member` from `group` can never take effect, whoever else is a member.
fn removal_blocker(group: &EntrySealedCommitted, member: Uuid) -> Option<AccessReviewBlocker> {
    if has_class(group, EntryClass::SyncObject) {
        Some(AccessReviewBlocker::Synchronised)
    } else if has_class(group, EntryClass::DynGroup) {
        Some(AccessReviewBlocker::DynamicRule)
    } else if is_builtin(member) && (is_builtin(group.get_uuid()) || is_high_privilege_group(group))
    {
        Some(AccessReviewBlocker::BuiltIn)
    } else {
        None
    }
}

/// The uuid of the run of `review` scheduled for `scheduled`: the same on every server.
fn run_uuid(review: Uuid, scheduled: OffsetDateTime) -> Uuid {
    let mut hasher = Sha256::new();
    hasher.update(b"kubidm access review run");
    hasher.update(review.as_bytes());
    hasher.update(scheduled.unix_timestamp().to_be_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes
        .iter_mut()
        .zip(digest.iter())
        .for_each(|(byte, hash)| *byte = *hash);
    uuid::Builder::from_random_bytes(bytes).into_uuid()
}

/// The first scheduled start after `now`, from the start `scheduled` that is due now. Starts
/// that were missed are skipped.
fn next_start(
    scheduled: OffsetDateTime,
    repeat_secs: Option<u32>,
    now: OffsetDateTime,
) -> Option<OffsetDateTime> {
    let repeat = i64::from(repeat_secs.filter(|secs| *secs > 0)?);
    let missed = (now - scheduled).whole_seconds().max(0) / repeat;
    scheduled.checked_add(time::Duration::seconds(
        repeat.checked_mul(missed.checked_add(1)?)?,
    ))
}

/// A decision, with the record that holds it.
type Decided<'a> = (&'a Record, &'a RecordDecision);

/// The decisions on each member, the last one first. Members without one are left out.
fn tally<'a>(records: &'a [Record], snapshot: &Snapshot) -> BTreeMap<Uuid, Vec<Decided<'a>>> {
    let mut ordered: Vec<&Record> = records
        .iter()
        .filter(|record| record.time < snapshot.deadline)
        .collect();
    ordered
        .sort_by_key(|record| std::cmp::Reverse((record.time, record.reviewer.uuid, record.uuid)));

    let mut decisions: BTreeMap<Uuid, Vec<Decided<'a>>> = BTreeMap::new();
    for record in ordered {
        for (member, decision) in &record.decisions {
            // Refused when they are submitted. Never count them, however they got here.
            if *member != record.reviewer.uuid && snapshot.members.contains_key(member) {
                decisions
                    .entry(*member)
                    .or_default()
                    .push((record, decision));
            }
        }
    }
    decisions
}

fn load_records<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    run: Uuid,
) -> Result<Vec<Record>, OperationError> {
    let entries = qs.internal_search(filter!(f_and!([
        f_eq(Attribute::Class, EntryClass::AccessReviewDecision.into()),
        f_eq(Attribute::AccessReviewParent, PartialValue::Uuid(run))
    ])))?;
    entries
        .iter()
        .map(|entry| {
            required::<Record>(entry, &Attribute::AccessReviewRecord).map(|mut record| {
                record.uuid = entry.get_uuid();
                record
            })
        })
        .collect()
}

fn spn_of<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    uuid: Uuid,
) -> Result<Option<String>, OperationError> {
    Ok(qs.uuid_to_spn(uuid)?.map(|spn| spn.to_proto_string_clone()))
}

fn principal<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    uuid: Uuid,
) -> Result<AccessReviewPrincipal, OperationError> {
    spn_of(qs, uuid).map(|spn| AccessReviewPrincipal { uuid, spn })
}

fn search_optional<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    uuid: Uuid,
) -> Result<Option<Arc<EntrySealedCommitted>>, OperationError> {
    match qs.internal_search_uuid(uuid) {
        Ok(entry) => Ok(Some(entry)),
        Err(OperationError::NoMatchingEntries) => Ok(None),
        Err(err) => Err(err),
    }
}

/// The entry `uuid`, if it has `class`.
fn search_class<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    uuid: Uuid,
    class: EntryClass,
) -> Result<Option<Arc<EntrySealedCommitted>>, OperationError> {
    Ok(search_optional(qs, uuid)?.filter(|entry| has_class(entry, class)))
}

fn run_summary(
    entry: &EntrySealedCommitted,
    snapshot: &Snapshot,
    result: Option<&RunResult>,
    decided: usize,
    now: OffsetDateTime,
) -> AccessReviewRunSummary {
    let state = match result {
        Some(result) if result.cancelled.is_some() => AccessReviewRunState::Cancelled,
        Some(_) => AccessReviewRunState::Closed,
        None if now < snapshot.deadline => AccessReviewRunState::Open,
        None => AccessReviewRunState::Closing,
    };
    AccessReviewRunSummary {
        uuid: entry.get_uuid(),
        review: entry
            .get_ava_single_uuid(Attribute::AccessReviewParent)
            .unwrap_or_default(),
        review_name: snapshot.review_name.clone(),
        group: snapshot.group.clone(),
        state,
        start: snapshot.start,
        deadline: snapshot.deadline,
        undecided: snapshot.undecided,
        finished: result.map(|result| result.finished),
        cancel_reason: result.and_then(|result| result.cancelled.clone()),
        member_count: u32::try_from(snapshot.members.len()).unwrap_or(u32::MAX),
        decided_count: u32::try_from(decided).unwrap_or(u32::MAX),
    }
}

/// The summaries of the runs in `filter` that `ident` may read, newest first. An entry that
/// can not be read is logged and skipped, so that it does not hide the others.
fn list_runs<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    ident: &Identity,
    filter: Filter<FilterInvalid>,
    now: OffsetDateTime,
) -> Result<Vec<AccessReviewRunSummary>, OperationError> {
    let mut runs = Vec::new();
    for entry in qs.internal_search(filter)? {
        if !may_read_run(ident, &entry) {
            continue;
        }
        let Ok(snapshot) = required::<Snapshot>(&entry, &Attribute::AccessReviewSnapshot) else {
            continue;
        };
        let Ok(result) = from_json::<RunResult>(&entry, &Attribute::AccessReviewResult) else {
            continue;
        };
        let Ok(records) = load_records(qs, entry.get_uuid()) else {
            continue;
        };
        let decided = tally(&records, &snapshot).len();
        runs.push(run_summary(
            &entry,
            &snapshot,
            result.as_ref(),
            decided,
            now,
        ));
    }
    runs.sort_by_key(|run| (std::cmp::Reverse(run.start), run.uuid));
    Ok(runs)
}

/// See [QueryServerReadTransaction::access_review_run_to_decide]. The checks are those of
/// [QueryServerWriteTransaction::access_review_decide].
fn runs_to_decide<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    ident: &Identity,
    now: OffsetDateTime,
) -> Result<Vec<AccessReviewRunSummary>, OperationError> {
    let Some(person) = reviewer_person(ident).filter(|person| account_active(person, now)) else {
        return Ok(Vec::with_capacity(0));
    };
    let mut conflicts = None;
    let mut runs = Vec::new();
    for entry in open_runs(qs)? {
        // A malformed run was logged. It does not hide the others.
        if !required::<RunHead>(&entry, &Attribute::AccessReviewConfig)
            .is_ok_and(|head| may_review(&person, &head))
        {
            continue;
        }
        let Ok(snapshot) = required::<Snapshot>(&entry, &Attribute::AccessReviewSnapshot) else {
            continue;
        };
        if now >= snapshot.deadline {
            continue;
        }
        let Ok(records) = load_records(qs, entry.get_uuid()) else {
            continue;
        };
        let decisions = tally(&records, &snapshot);
        let conflicts = match &mut conflicts {
            Some(conflicts) => conflicts,
            none => none.insert(access_review_conflicts(qs, &person)?),
        };
        if snapshot
            .members
            .keys()
            .any(|member| !decisions.contains_key(member) && !conflicts.contains(member))
        {
            runs.push(run_summary(&entry, &snapshot, None, decisions.len(), now));
        }
    }
    runs.sort_by_key(|run| (run.deadline, run.uuid));
    Ok(runs)
}

fn definition<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    ident: &Identity,
    entry: &EntrySealedCommitted,
    now: OffsetDateTime,
) -> Result<AccessReview, OperationError> {
    let config: Config = required(entry, &Attribute::AccessReviewConfig)?;
    let uuid = entry.get_uuid();
    let runs = list_runs(
        qs,
        ident,
        filter!(f_and!([
            f_eq(Attribute::Class, EntryClass::AccessReviewRun.into()),
            f_eq(Attribute::AccessReviewParent, PartialValue::Uuid(uuid))
        ])),
        now,
    )?;
    Ok(AccessReview {
        uuid,
        name: review_name(entry),
        description: entry.get_ava_single_proto_string(Attribute::Description),
        group: principal(qs, config.group)?,
        reviewers: config
            .reviewers
            .iter()
            .map(|reviewer| principal(qs, *reviewer))
            .collect::<Result<_, _>>()?,
        duration_secs: config.duration_secs,
        repeat_secs: config.repeat_secs,
        undecided: config.undecided,
        created_by: config.created_by,
        next_start: entry.get_ava_single_datetime(Attribute::AccessReviewNext),
        runs,
    })
}

fn review_name(entry: &EntrySealedCommitted) -> String {
    entry
        .get_ava_single_iname(Attribute::Name)
        .unwrap_or_default()
        .to_string()
}

fn check_admin_read(ident: &Identity) -> Result<(), OperationError> {
    if is_admin(ident) {
        Ok(())
    } else {
        security_access!(%ident, "denied - not a member of idm_access_review_admins");
        Err(OperationError::AccessDenied)
    }
}

fn find_definition<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    id: &str,
) -> Result<Arc<EntrySealedCommitted>, OperationError> {
    let uuid = qs.name_to_uuid(id)?;
    search_class(qs, uuid, EntryClass::AccessReview)?.ok_or(OperationError::NoMatchingEntries)
}

impl QueryServerReadTransaction<'_> {
    /// Kubidm: every review definition with its runs. For review administrators.
    #[instrument(level = "debug", skip_all)]
    pub fn access_review_list(
        &mut self,
        ident: &Identity,
        ct: Duration,
    ) -> Result<Vec<AccessReview>, OperationError> {
        check_admin_read(ident)?;
        let now = OffsetDateTime::UNIX_EPOCH + ct;
        let entries = self.internal_search(filter!(f_eq(
            Attribute::Class,
            EntryClass::AccessReview.into()
        )))?;
        let mut reviews = Vec::with_capacity(entries.len());
        for entry in entries {
            match definition(self, ident, &entry, now) {
                Ok(review) => reviews.push(review),
                Err(err) => warn!(?err, uuid = %entry.get_uuid(), "skipping access review"),
            }
        }
        reviews.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(reviews)
    }

    /// Kubidm: the review definition `id` (a name or uuid) with its runs. For review
    /// administrators.
    #[instrument(level = "debug", skip_all)]
    pub fn access_review_get(
        &mut self,
        ident: &Identity,
        id: &str,
        ct: Duration,
    ) -> Result<AccessReview, OperationError> {
        check_admin_read(ident)?;
        let entry = find_definition(self, id)?;
        definition(self, ident, &entry, OffsetDateTime::UNIX_EPOCH + ct)
    }

    /// Kubidm: the runs `ident` may read: all of them for a review administrator, those they
    /// review for anyone else.
    #[instrument(level = "debug", skip_all)]
    pub fn access_review_run_list(
        &mut self,
        ident: &Identity,
        ct: Duration,
    ) -> Result<Vec<AccessReviewRunSummary>, OperationError> {
        list_runs(
            self,
            ident,
            filter!(f_eq(Attribute::Class, EntryClass::AccessReviewRun.into())),
            OffsetDateTime::UNIX_EPOCH + ct,
        )
    }

    /// Kubidm: the open runs in which `ident` can decide on a member nobody decided on yet,
    /// the first to close first. Review administrators get no more than anyone else.
    #[instrument(level = "debug", skip_all)]
    pub fn access_review_run_to_decide(
        &mut self,
        ident: &Identity,
        ct: Duration,
    ) -> Result<Vec<AccessReviewRunSummary>, OperationError> {
        runs_to_decide(self, ident, OffsetDateTime::UNIX_EPOCH + ct)
    }

    /// Kubidm: the run `run` with its members and the decisions on them. For review
    /// administrators and its reviewers. For anyone else, a run that exists and one that does
    /// not are both [OperationError::AccessDenied].
    #[instrument(level = "debug", skip_all)]
    pub fn access_review_run_get(
        &mut self,
        ident: &Identity,
        run: Uuid,
        ct: Duration,
    ) -> Result<AccessReviewRun, OperationError> {
        let Some(entry) = search_class(self, run, EntryClass::AccessReviewRun)? else {
            check_admin_read(ident)?;
            return Err(OperationError::NoMatchingEntries);
        };
        if !is_reviewer(ident, &required(&entry, &Attribute::AccessReviewConfig)?) {
            check_admin_read(ident)?;
        }
        let snapshot: Snapshot = required(&entry, &Attribute::AccessReviewSnapshot)?;
        let result: Option<RunResult> = from_json(&entry, &Attribute::AccessReviewResult)?;
        let records = load_records(self, run)?;
        let decisions = tally(&records, &snapshot);
        // What would block a removal, while nothing was applied yet.
        let group = search_optional(self, snapshot.group.uuid)?;

        let mut members = Vec::with_capacity(snapshot.members.len());
        for (uuid, member) in &snapshot.members {
            let outcome = result.as_ref().and_then(|r| r.outcomes.get(uuid));
            let blocker = match (outcome, &result) {
                (Some(outcome), _) => outcome.blocker,
                (None, Some(_)) => None,
                (None, None) => group
                    .as_ref()
                    .and_then(|g| removal_blocker(g, *uuid))
                    .or_else(|| {
                        (snapshot.undecidable.contains(uuid) && !decisions.contains_key(uuid))
                            .then_some(AccessReviewBlocker::NoReviewer)
                    }),
            };
            let show = |(record, decision): &Decided<'_>| AccessReviewDecision {
                action: decision.action,
                reason: decision.reason.clone(),
                reviewer: record.reviewer.clone(),
                time: record.time,
            };
            let made = decisions.get(uuid).map(Vec::as_slice).unwrap_or_default();
            let (decision, void_decision) = match result.as_ref().and_then(|r| r.void.get(uuid)) {
                None => (made.first(), None),
                Some(counted) => (
                    counted.and_then(|counted| made.iter().find(|(r, _)| r.uuid == counted)),
                    made.first(),
                ),
            };
            let also_through = member
                .also_through
                .iter()
                .map(|through| AccessReviewPrincipal {
                    uuid: *through,
                    spn: snapshot
                        .members
                        .get(through)
                        .and_then(|group| group.spn.clone()),
                })
                .collect();
            members.push(AccessReviewMember {
                uuid: *uuid,
                spn: member.spn.clone(),
                kind: member.kind,
                assigned: member.assigned,
                by_rule: member.by_rule,
                valid_from: member.grant.as_ref().and_then(|grant| grant.from),
                valid_until: member.grant.as_ref().map(|grant| grant.until),
                nested_members: member.nested_members,
                also_through,
                blocker,
                decision: decision.map(show),
                void_decision: void_decision.map(show),
                outcome: outcome.map(|outcome| outcome.outcome),
            });
        }

        let closed = result.as_ref().filter(|r| r.cancelled.is_none());
        Ok(AccessReviewRun {
            summary: run_summary(
                &entry,
                &snapshot,
                result.as_ref(),
                decisions.len(),
                OffsetDateTime::UNIX_EPOCH + ct,
            ),
            reviewers: snapshot
                .reviewers
                .iter()
                .map(|(uuid, spn)| AccessReviewPrincipal {
                    uuid: *uuid,
                    spn: spn.clone(),
                })
                .collect(),
            members,
            added_since_start: closed.map(|r| r.added_since_start),
            late_decisions: closed
                .map(|r| {
                    u32::try_from(records.len())
                        .unwrap_or(u32::MAX)
                        .saturating_sub(r.records)
                })
                .unwrap_or_default(),
        })
    }

    /// Kubidm: the runs to close, then the definitions to start a run of, at `ct`. This only
    /// reads, so that a write transaction is opened only when there is work.
    /// [QueryServerWriteTransaction::access_review_process] checks each one again.
    #[instrument(level = "debug", skip_all)]
    pub fn access_review_due(
        &mut self,
        ct: Duration,
    ) -> Result<Vec<AccessReviewTask>, OperationError> {
        let now = OffsetDateTime::UNIX_EPOCH + ct;
        let mut tasks = Vec::new();
        let mut open = BTreeSet::new();
        for entry in open_runs(self)? {
            open.extend(entry.get_ava_single_uuid(Attribute::AccessReviewParent));
            // A malformed run was logged. It does not hold back the others.
            if required::<Snapshot>(&entry, &Attribute::AccessReviewSnapshot)
                .is_ok_and(|snapshot| snapshot.deadline + SETTLE <= now)
            {
                tasks.push(AccessReviewTask::Close(entry.get_uuid()));
            }
        }
        let definitions = self.internal_search(filter!(f_and!([
            f_eq(Attribute::Class, EntryClass::AccessReview.into()),
            f_pres(Attribute::AccessReviewNext)
        ])))?;
        tasks.extend(
            definitions
                .iter()
                .filter(|entry| {
                    !open.contains(&entry.get_uuid())
                        && entry
                            .get_ava_single_datetime(Attribute::AccessReviewNext)
                            .is_some_and(|next| next <= now)
                })
                .map(|entry| AccessReviewTask::Start(entry.get_uuid())),
        );
        Ok(tasks)
    }
}

fn open_runs<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
) -> Result<Vec<Arc<EntrySealedCommitted>>, OperationError> {
    qs.internal_search(filter!(f_and!([
        f_eq(Attribute::Class, EntryClass::AccessReviewRun.into()),
        f_andnot(f_pres(Attribute::AccessReviewResult))
    ])))
}

/// `person` and whoever controls their account (`entry_managed_by`): that account, or
/// everyone in that group. With each of them comes every group they are in, as a decision
/// on a group is about them too.
fn access_review_controllers<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    person: &EntrySealedCommitted,
) -> Result<BTreeSet<Uuid>, OperationError> {
    let mut controllers = BTreeSet::new();
    add_with_groups(&mut controllers, person);
    if let Some(manager) = person.get_ava_single_refer(Attribute::EntryManagedBy) {
        controllers.insert(manager);
        for entry in qs.internal_search(filter!(f_or!([
            f_eq(Attribute::Uuid, PartialValue::Uuid(manager)),
            f_eq(Attribute::MemberOf, PartialValue::Refer(manager))
        ])))? {
            add_with_groups(&mut controllers, &entry);
        }
    }
    Ok(controllers)
}

/// The members `person` may not decide on: themselves, whoever controls their account, and
/// the accounts they control, directly or through a group. As above, with their groups.
fn access_review_conflicts<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    person: &EntrySealedCommitted,
) -> Result<BTreeSet<Uuid>, OperationError> {
    let mut conflicts = access_review_controllers(qs, person)?;
    let managed = person
        .get_ava_refer(Attribute::MemberOf)
        .into_iter()
        .flatten()
        .copied()
        .chain([person.get_uuid()])
        .map(|party| f_eq(Attribute::EntryManagedBy, PartialValue::Refer(party)))
        .collect();
    for entry in qs.internal_search(filter!(f_and!([
        f_eq(Attribute::Class, EntryClass::Account.into()),
        f_or(managed)
    ])))? {
        add_with_groups(&mut conflicts, &entry);
    }
    Ok(conflicts)
}

impl QueryServerWriteTransaction<'_> {
    /// Kubidm: define a review, and start its first run if it is due. Returns the uuid of the
    /// definition. The caller must be a review administrator who may remove members of the
    /// group, see the module documentation.
    #[instrument(level = "debug", skip_all)]
    pub fn access_review_create(
        &mut self,
        ident: &Identity,
        request: &AccessReviewCreateRequest,
    ) -> Result<Uuid, OperationError> {
        check_admin_write(ident)?;
        let now = self.access_review_now();

        let duration = Duration::from_secs(u64::from(request.duration_secs));
        if !(MIN_DURATION..=MAX_DURATION).contains(&duration) {
            return Err(invalid("a review must last between 1 hour and 366 days"));
        }
        if let Some(repeat) = request.repeat_secs {
            let repeat = Duration::from_secs(u64::from(repeat));
            if repeat < duration + HOUR || repeat > MAX_AHEAD {
                return Err(invalid(
                    "a review must repeat at least 1 hour after its duration, and at most every 732 days",
                ));
            }
        }
        let start = match request.start {
            Some(start) if start > now + MAX_AHEAD => {
                return Err(invalid("a review must start within 732 days"));
            }
            Some(start) if start > now => {
                let start = start.checked_to_offset(UtcOffset::UTC).unwrap_or(start);
                start.replace_nanosecond(0).unwrap_or(start)
            }
            _ => now,
        };

        // As the caller, so that a group they can not see is reported as missing.
        let group = self.name_to_uuid(&request.group)?;
        let (group, rights) = group_member_rights(self, ident, group)?;
        if !has_class(&group, EntryClass::Group) {
            return Err(OperationError::NoMatchingEntries);
        }
        if group.get_uuid() == UUID_IDM_HIGH_PRIVILEGE {
            return Err(invalid(
                "idm_high_privilege can not be reviewed: being a member protects an account, so removing one does not reduce access",
            ));
        }
        let report_only = is_report_only(&group);
        if !rights.read || !(rights.remove || report_only) {
            security_access!(%ident, group = %group.get_uuid(), "denied - may not remove members from this group");
            return Err(OperationError::AccessDenied);
        }
        let high_privilege = is_high_privilege_group(group.as_ref());
        let members = direct_members(&group, now);
        if members.len() > MAX_MEMBERS {
            return Err(invalid(format!(
                "the group has more than {MAX_MEMBERS} direct members"
            )));
        }

        let mut reviewers = BTreeSet::new();
        for id in &request.reviewers {
            let reviewer = self.name_to_uuid(id)?;
            let entry = self.internal_search_uuid(reviewer)?;
            if !has_class(&entry, EntryClass::Person) && !has_class(&entry, EntryClass::Group) {
                return Err(invalid(format!("reviewer {id} is not a person or a group")));
            }
            reviewers.insert(reviewer);
        }
        if reviewers.is_empty() || reviewers.len() > MAX_REVIEWERS {
            return Err(invalid(format!(
                "a review needs between 1 and {MAX_REVIEWERS} reviewers"
            )));
        }
        self.access_review_check_candidates(
            &reviewers,
            &members,
            high_privilege,
            request.undecided,
            now,
        )?
        .map_err(invalid)?;

        let uuid = Uuid::new_v4();
        let config = Config {
            group: group.get_uuid(),
            high_privilege,
            report_only,
            reviewers,
            duration_secs: request.duration_secs,
            repeat_secs: request.repeat_secs,
            undecided: request.undecided,
            created_by: principal(self, ident.get_uuid())?,
        };
        let mut entry = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::AccessReview.to_value()),
            (Attribute::Uuid, Value::Uuid(uuid)),
            (Attribute::Name, Value::new_iname(&request.name)),
            (Attribute::AccessReviewConfig, to_json(&config)?),
            (Attribute::AccessReviewNext, Value::DateTime(start)),
            (
                Attribute::AccessReviewLead,
                Value::Uuid(self.get_server_uuid())
            )
        );
        if let Some(description) = &request.description {
            entry.set_ava(Attribute::Description, vec![Value::new_utf8s(description)]);
        }
        self.internal_create(vec![entry])?;
        security_info!(%ident, review = %request.name, %uuid, group = %config.group, "access review defined");
        self.audit_access_review(
            Some(ident),
            "created",
            &request.name,
            uuid,
            BTreeMap::from([
                ("group".to_string(), config.group.to_string()),
                ("undecided".to_string(), config.undecided.to_string()),
            ]),
        );

        if start <= now {
            self.access_review_start(uuid, now)?;
        }
        Ok(uuid)
    }

    /// Kubidm: delete the definition `id`, and cancel its open run. Finished runs are kept
    /// until their retention ends. Refused for the members of the group, and of its open run.
    #[instrument(level = "debug", skip_all)]
    pub fn access_review_delete(
        &mut self,
        ident: &Identity,
        id: &str,
    ) -> Result<(), OperationError> {
        check_admin_write(ident)?;
        let entry = find_definition(self, id)?;
        let uuid = entry.get_uuid();
        // A review of the caller's own membership is ended by someone else. That includes one
        // between two runs, which has no snapshot to check.
        let config: Config = required(&entry, &Attribute::AccessReviewConfig)?;
        if let Some(group) = search_optional(self, config.group)? {
            let members = direct_members(&group, self.get_curtime_odt());
            self.access_review_check_not_reviewed(ident, uuid, |uuid| members.contains(uuid))?;
        }
        for run in open_runs(self)? {
            if run.get_ava_single_uuid(Attribute::AccessReviewParent) == Some(uuid) {
                let snapshot: Snapshot = required(&run, &Attribute::AccessReviewSnapshot)?;
                self.access_review_check_not_reviewed(ident, uuid, |member| {
                    snapshot.members.contains_key(member)
                })?;
                self.access_review_cancel(Some(ident), &run, REVIEW_DELETED)?;
            }
        }
        self.internal_delete_uuid(uuid)?;
        let name = review_name(&entry);
        security_info!(%ident, review = %name, %uuid, "access review deleted");
        self.audit_access_review(Some(ident), "deleted", &name, uuid, BTreeMap::new());
        Ok(())
    }

    /// Kubidm: cancel the open run `run`. Nothing is applied. Refused for its members.
    #[instrument(level = "debug", skip_all)]
    pub fn access_review_run_cancel(
        &mut self,
        ident: &Identity,
        run: Uuid,
    ) -> Result<(), OperationError> {
        check_admin_write(ident)?;
        let entry = search_class(self, run, EntryClass::AccessReviewRun)?
            .ok_or(OperationError::NoMatchingEntries)?;
        if entry.get_ava_set(Attribute::AccessReviewResult).is_some() {
            return Err(OperationError::AR0001AccessReviewNotOpen);
        }
        let snapshot: Snapshot = required(&entry, &Attribute::AccessReviewSnapshot)?;
        self.access_review_check_not_reviewed(ident, run, |member| {
            snapshot.members.contains_key(member)
        })?;
        self.access_review_cancel(Some(ident), &entry, "cancelled by an administrator")
    }

    /// The open run `run`, for the reviewer `ident` to decide in. Refuses everybody else.
    fn access_review_open_run(
        &mut self,
        ident: &Identity,
        run: Uuid,
    ) -> Result<(Arc<EntrySealedCommitted>, RunHead, Snapshot), OperationError> {
        let now = self.get_curtime_odt();

        // Someone who is not a reviewer learns nothing, not even whether the run exists.
        let entry = search_class(self, run, EntryClass::AccessReviewRun)?;
        let (Some(entry), Some(person)) = (entry, reviewer_person(ident)) else {
            security_access!(%ident, %run, "denied - no such access review run, or not a person");
            return Err(OperationError::AccessDenied);
        };
        let head: RunHead = required(&entry, &Attribute::AccessReviewConfig)?;
        let with_api_token = person
            .get_ava_as_apitoken_map(Attribute::ApiTokenSession)
            .is_some_and(|tokens| tokens.contains_key(&ident.get_session_id()));
        if !may_review(&person, &head)
            || ident.access_scope() != AccessScope::ReadWrite
            || with_api_token
            || !account_active(&person, now)
        {
            security_access!(%ident, %run, "denied - not a reviewer of this run with an interactive privileged session");
            return Err(OperationError::AccessDenied);
        }
        let snapshot: Snapshot = required(&entry, &Attribute::AccessReviewSnapshot)?;
        if entry.get_ava_set(Attribute::AccessReviewResult).is_some() || now >= snapshot.deadline {
            return Err(OperationError::AR0001AccessReviewNotOpen);
        }
        Ok((person, head, snapshot))
    }

    /// Kubidm: record the decisions of the reviewer `ident` in the open run `run`. All of them
    /// are recorded, or none.
    #[instrument(level = "debug", skip_all)]
    pub fn access_review_decide(
        &mut self,
        ident: &Identity,
        run: Uuid,
        request: &AccessReviewDecisionRequest,
    ) -> Result<(), OperationError> {
        let now = self.get_curtime_odt();
        let (person, head, snapshot) = self.access_review_open_run(ident, run)?;

        if request.decisions.is_empty() || request.decisions.len() > MAX_DECISIONS {
            return Err(invalid(format!(
                "submit between 1 and {MAX_DECISIONS} decisions at a time"
            )));
        }
        let conflicts = access_review_conflicts(self, &person)?;
        let mut decisions = BTreeMap::new();
        for decision in &request.decisions {
            let reason = decision
                .reason
                .as_deref()
                .map(str::trim)
                .filter(|reason| !reason.is_empty());
            if reason.is_some_and(|reason| reason.len() > MAX_REASON) {
                return Err(invalid(format!(
                    "a reason is limited to {MAX_REASON} bytes"
                )));
            }
            let member = find_member(&snapshot, &decision.member)?;
            if conflicts.contains(&member) {
                security_access!(%ident, %run, %member, "denied - reviewers can not decide on their own membership");
                return Err(OperationError::AR0002AccessReviewOwnMembership);
            }
            let decision = RecordDecision {
                action: decision.action,
                reason: reason.map(str::to_string),
            };
            if decisions.insert(member, decision).is_some() {
                return Err(invalid(format!("more than one decision on {member}")));
            }
        }

        // A reviewer may change their mind, but not fill the database.
        let reviewer = person.get_uuid();
        let (mut by_reviewer, mut total) = (decisions.len(), decisions.len());
        for record in load_records(self, run)? {
            total += record.decisions.len();
            if record.reviewer.uuid == reviewer {
                by_reviewer += record.decisions.len();
            }
        }
        let limit = MAX_ROUNDS * snapshot.members.len();
        if by_reviewer > limit {
            return Err(invalid("too many decisions by this reviewer in this run"));
        }
        // Count the reviewers of today only if those at the start do not explain the total.
        if total > limit * snapshot.reviewer_count.max(1)
            && total
                > limit
                    * self
                        .access_review_candidates(&head.reviewers, head.high_privilege, now)?
                        .len()
        {
            return Err(invalid("too many decisions in this run"));
        }

        let list = |action| {
            decisions
                .iter()
                .filter(|(_, decision)| decision.action == action)
                .map(|(member, _)| member.to_string())
                .collect::<Vec<_>>()
                .join(",")
        };
        let extra = BTreeMap::from([
            ("keep".to_string(), list(AccessReviewAction::Keep)),
            ("remove".to_string(), list(AccessReviewAction::Remove)),
        ]);
        let record = Record {
            reviewer: principal(self, reviewer)?,
            time: now,
            decisions,
            uuid: Uuid::new_v4(),
        };
        self.internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (
                Attribute::Class,
                EntryClass::AccessReviewDecision.to_value()
            ),
            (Attribute::Uuid, Value::Uuid(record.uuid)),
            (Attribute::AccessReviewParent, Value::Uuid(run)),
            (Attribute::AccessReviewRecord, to_json(&record)?),
            (
                Attribute::DeleteAfter,
                Value::DateTime(snapshot.deadline + RETENTION)
            )
        )])?;
        info!(%ident, %run, review = %snapshot.review_name, "access review decisions recorded");
        self.audit_access_review(Some(ident), "decided", &snapshot.review_name, run, extra);
        Ok(())
    }

    /// Kubidm: do the scheduled `task`, if it is still due and this server should do it.
    /// Returns whether anything changed. Process each task in its own transaction, so that one
    /// that fails does not hold back the others.
    #[instrument(level = "debug", skip_all)]
    pub fn access_review_process(
        &mut self,
        task: AccessReviewTask,
    ) -> Result<bool, OperationError> {
        let now = self.access_review_now();
        match task {
            AccessReviewTask::Start(uuid) => {
                let Some(entry) = search_class(self, uuid, EntryClass::AccessReview)? else {
                    return Ok(false);
                };
                let due = entry.get_ava_single_datetime(Attribute::AccessReviewNext);
                if !due.is_some_and(|due| self.access_review_may_act(&entry, due, now)) {
                    return Ok(false);
                }
                let has_open_run = open_runs(self)?.iter().any(|run| {
                    run.get_ava_single_uuid(Attribute::AccessReviewParent) == Some(uuid)
                });
                if has_open_run {
                    return Ok(false);
                }
                self.access_review_start(uuid, now).map(|()| true)
            }
            AccessReviewTask::Close(uuid) => {
                let Some(entry) = search_class(self, uuid, EntryClass::AccessReviewRun)? else {
                    return Ok(false);
                };
                if entry.get_ava_set(Attribute::AccessReviewResult).is_some() {
                    return Ok(false);
                }
                let snapshot: Snapshot = required(&entry, &Attribute::AccessReviewSnapshot)?;
                if !self.access_review_may_act(&entry, snapshot.deadline + SETTLE, now) {
                    return Ok(false);
                }
                self.access_review_close(&entry, &snapshot, now)
                    .map(|()| true)
            }
        }
    }

    /// The time of this transaction in whole seconds.
    fn access_review_now(&self) -> OffsetDateTime {
        let now = self.get_curtime_odt();
        now.replace_nanosecond(0).unwrap_or(now)
    }

    /// Is the work on `entry` due, and is it for this server to do? See the module
    /// documentation.
    fn access_review_may_act(
        &self,
        entry: &EntrySealedCommitted,
        due: OffsetDateTime,
        now: OffsetDateTime,
    ) -> bool {
        let leads =
            entry.get_ava_single_uuid(Attribute::AccessReviewLead) == Some(self.get_server_uuid());
        if leads {
            due <= now
        } else {
            due + TAKEOVER <= now
        }
    }

    /// The enabled persons among `reviewers` and their members who can review.
    fn access_review_candidates(
        &mut self,
        reviewers: &BTreeSet<Uuid>,
        high_privilege: bool,
        now: OffsetDateTime,
    ) -> Result<Vec<Arc<EntrySealedCommitted>>, OperationError> {
        let any_reviewer = reviewers
            .iter()
            .flat_map(|reviewer| {
                [
                    f_eq(Attribute::Uuid, PartialValue::Uuid(*reviewer)),
                    f_eq(Attribute::MemberOf, PartialValue::Refer(*reviewer)),
                ]
            })
            .collect();
        Ok(self
            .internal_search(filter!(f_and!([
                f_eq(Attribute::Class, EntryClass::Person.into()),
                f_or(any_reviewer),
                f_andnot(f_eq(Attribute::Class, EntryClass::ServiceAccount.into()))
            ])))?
            .into_iter()
            .filter(|person| {
                account_active(person, now)
                    && (!high_privilege
                        || refers(person, Attribute::MemberOf, UUID_IDM_HIGH_PRIVILEGE))
            })
            .collect())
    }

    /// Check that somebody can review: at least one enabled person among `reviewers`, high
    /// privilege if the group is. When undecided members are removed, a reviewer who is the
    /// only one and a member themselves would lose their membership without anyone being able
    /// to keep it. The inner error says what is wrong.
    fn access_review_check_candidates(
        &mut self,
        reviewers: &BTreeSet<Uuid>,
        members: &BTreeSet<Uuid>,
        high_privilege: bool,
        undecided: AccessReviewAction,
        now: OffsetDateTime,
    ) -> Result<Result<(), &'static str>, OperationError> {
        let candidates = self.access_review_candidates(reviewers, high_privilege, now)?;
        Ok(match candidates.as_slice() {
            [] if high_privilege => Err(
                "no enabled person can review: reviewers of a high privilege group must be members of idm_high_privilege",
            ),
            [] => Err("no enabled person can review"),
            [only]
                if undecided == AccessReviewAction::Remove
                    && members.contains(&only.get_uuid()) =>
            {
                Err("the only reviewer is a member and can not decide on themselves, so they would be removed: add another reviewer or keep undecided members")
            }
            _ => Ok(()),
        })
    }

    /// Of `members`, those that none of the reviewers `candidates` may decide on.
    fn access_review_undecidable(
        &mut self,
        candidates: &[Arc<EntrySealedCommitted>],
        mut members: BTreeSet<Uuid>,
    ) -> Result<BTreeSet<Uuid>, OperationError> {
        for candidate in candidates {
            if members.is_empty() {
                break;
            }
            let conflicts = access_review_conflicts(self, candidate)?;
            members.retain(|member| conflicts.contains(member));
        }
        Ok(members)
    }

    /// The members `reviewer` may not decide on, or nothing if they can not review at all. A
    /// decision is applied days after it was made, so this is asked again at the close.
    fn access_review_reviewer_conflicts(
        &mut self,
        head: &RunHead,
        reviewer: Uuid,
        now: OffsetDateTime,
    ) -> Result<Option<BTreeSet<Uuid>>, OperationError> {
        match search_optional(self, reviewer)? {
            Some(person) if may_review(&person, head) && account_active(&person, now) => {
                access_review_conflicts(self, &person).map(Some)
            }
            _ => Ok(None),
        }
    }

    /// Refuse to let someone end the review or run `target` that decides on them, or on an
    /// account that controls theirs. An account they control does not count: every review with
    /// a service account managed by a group of administrators would be theirs, and nobody
    /// could end it.
    fn access_review_check_not_reviewed(
        &mut self,
        ident: &Identity,
        target: Uuid,
        reviewed: impl Fn(&Uuid) -> bool,
    ) -> Result<(), OperationError> {
        if is_system(ident) {
            return Ok(());
        }
        let entry = ident.get_user_entry().ok_or(OperationError::AccessDenied)?;
        if access_review_controllers(self, &entry)?
            .iter()
            .any(reviewed)
        {
            security_access!(%ident, %target, "denied - this access review decides on the caller, or on who controls their account");
            return Err(OperationError::AR0002AccessReviewOwnMembership);
        }
        Ok(())
    }

    /// Kubidm: record the write of the members of `groups` (each before and after it) for the
    /// open runs that review them. Called by `plugins::access_review`.
    pub(crate) fn access_review_record_changes<'a>(
        &mut self,
        groups: impl Iterator<Item = (&'a EntrySealedCommitted, &'a EntrySealedCommitted)>,
    ) -> Result<(), OperationError> {
        let changes: Vec<(Uuid, Change)> = groups
            .flat_map(|(before, after)| {
                let member = Change {
                    grants: false,
                    before: attr_cid(before, &Attribute::Member),
                    after: attr_cid(after, &Attribute::Member),
                    added: match (
                        before.get_ava_refer(Attribute::Member),
                        after.get_ava_refer(Attribute::Member),
                    ) {
                        (Some(before), Some(after)) => after.difference(before).copied().collect(),
                        (None, Some(after)) => after.clone(),
                        (_, None) => BTreeSet::new(),
                    },
                };
                let old = before.get_ava_as_time_bounded_member(Attribute::TimeBoundedMemberAttr);
                let grant = Change {
                    grants: true,
                    before: attr_cid(before, &Attribute::TimeBoundedMemberAttr),
                    after: attr_cid(after, &Attribute::TimeBoundedMemberAttr),
                    added: after
                        .get_ava_as_time_bounded_member(Attribute::TimeBoundedMemberAttr)
                        .into_iter()
                        .flatten()
                        .filter(|(uuid, grant)| old.and_then(|old| old.get(uuid)) != Some(*grant))
                        .map(|(uuid, _)| *uuid)
                        .collect(),
                };
                [(after.get_uuid(), member), (after.get_uuid(), grant)]
            })
            .filter(|(_, change)| change.before != change.after || !change.added.is_empty())
            .collect();
        if changes.is_empty() {
            return Ok(());
        }
        self.access_review_store_changes(&changes)
    }

    /// Kubidm: as [Self::access_review_record_changes], for the entries `deleted` in this
    /// transaction. Referential integrity takes them out of their groups without a modify
    /// event. Call this before it does.
    pub(crate) fn access_review_record_deletes(
        &mut self,
        deleted: &BTreeSet<Uuid>,
    ) -> Result<(), OperationError> {
        let mut changes = Vec::new();
        let after = Some(*self.get_cid());
        for run in open_runs(self)? {
            let Ok(head) = required::<RunHead>(&run, &Attribute::AccessReviewConfig) else {
                continue;
            };
            if head.report_only {
                // It removes nobody.
                continue;
            }
            if changes.iter().any(|(group, _)| *group == head.group) {
                continue;
            }
            let Some(group) = search_optional(self, head.group)? else {
                continue;
            };
            let grants = group.get_ava_as_time_bounded_member(Attribute::TimeBoundedMemberAttr);
            if group
                .get_ava_refer(Attribute::Member)
                .is_some_and(|members| !members.is_disjoint(deleted))
            {
                changes.push((
                    head.group,
                    Change {
                        grants: false,
                        before: attr_cid(&group, &Attribute::Member),
                        after,
                        added: BTreeSet::new(),
                    },
                ));
            }
            if grants.is_some_and(|grants| grants.keys().any(|uuid| deleted.contains(uuid))) {
                changes.push((
                    head.group,
                    Change {
                        grants: true,
                        before: attr_cid(&group, &Attribute::TimeBoundedMemberAttr),
                        after,
                        added: BTreeSet::new(),
                    },
                ));
            }
        }
        if changes.is_empty() {
            return Ok(());
        }
        self.access_review_store_changes(&changes)
    }

    fn access_review_store_changes(
        &mut self,
        changes: &[(Uuid, Change)],
    ) -> Result<(), OperationError> {
        let mut entries = Vec::new();
        for run in open_runs(self)? {
            // A malformed run was logged. It must not stop groups from being changed.
            let Ok(head) = required::<RunHead>(&run, &Attribute::AccessReviewConfig) else {
                continue;
            };
            if head.report_only {
                // It removes nobody.
                continue;
            }
            for (_, change) in changes.iter().filter(|(group, _)| *group == head.group) {
                let mut entry = entry_init!(
                    (Attribute::Class, EntryClass::Object.to_value()),
                    (Attribute::Class, EntryClass::AccessReviewChange.to_value()),
                    (Attribute::Uuid, Value::Uuid(Uuid::new_v4())),
                    (Attribute::AccessReviewParent, Value::Uuid(run.get_uuid())),
                    (Attribute::AccessReviewRecord, to_json(change)?)
                );
                if let Some(delete_after) = run.get_ava_single_datetime(Attribute::DeleteAfter) {
                    entry.add_ava(Attribute::DeleteAfter, Value::DateTime(delete_after));
                }
                entries.push(entry);
            }
        }
        if entries.is_empty() {
            return Ok(());
        }
        self.internal_create(entries)
    }

    /// What happened to the members of `group` since `run` started.
    fn access_review_changes(
        &mut self,
        run: Uuid,
        snapshot: &Snapshot,
        group: &EntrySealedCommitted,
    ) -> Result<Changes, OperationError> {
        let changes = self
            .internal_search(filter!(f_and!([
                f_eq(Attribute::Class, EntryClass::AccessReviewChange.into()),
                f_eq(Attribute::AccessReviewParent, PartialValue::Uuid(run))
            ])))?
            .iter()
            .map(|entry| required(entry, &Attribute::AccessReviewRecord))
            .collect::<Result<Vec<Change>, _>>()?;
        Ok(Changes {
            member: MemberChanges::new(
                &changes,
                false,
                snapshot.member_cid,
                attr_cid(group, &Attribute::Member),
            ),
            grant: MemberChanges::new(
                &changes,
                true,
                snapshot.grant_cid,
                attr_cid(group, &Attribute::TimeBoundedMemberAttr),
            ),
        })
    }

    /// Start the run of the definition `review` that is due, and schedule the next one. A run
    /// that can not be reviewed is recorded as cancelled, with the reason.
    fn access_review_start(
        &mut self,
        review: Uuid,
        now: OffsetDateTime,
    ) -> Result<(), OperationError> {
        let entry = self.internal_search_uuid(review)?;
        let config: Config = required(&entry, &Attribute::AccessReviewConfig)?;
        let scheduled = entry
            .get_ava_single_datetime(Attribute::AccessReviewNext)
            .ok_or(OperationError::InvalidEntryState)?;
        let lead = self.get_server_uuid();

        let mut mods = vec![
            Modify::Purged(Attribute::AccessReviewNext),
            Modify::Purged(Attribute::AccessReviewLead),
            Modify::Present(Attribute::AccessReviewLead, Value::Uuid(lead)),
        ];
        if let Some(next) = next_start(scheduled, config.repeat_secs, now) {
            mods.push(Modify::Present(
                Attribute::AccessReviewNext,
                Value::DateTime(next),
            ));
        }
        self.internal_modify_uuid(review, &ModifyList::new_list(mods))?;

        let uuid = run_uuid(review, scheduled);
        if self.internal_exists_uuid(uuid)? {
            warn!(%review, run = %uuid, "access review run already exists");
            return Ok(());
        }

        let (members, problem) = self.access_review_snapshot_members(&config, now)?;
        let group = search_optional(self, config.group)?;
        let cid = |attr| group.as_ref().and_then(|group| attr_cid(group, attr));
        let mut reviewers = BTreeMap::new();
        for reviewer in &config.reviewers {
            reviewers.insert(*reviewer, spn_of(self, *reviewer)?);
        }
        let (mut reviewer_count, mut undecidable) = (0, BTreeSet::new());
        if problem.is_none() {
            let candidates =
                self.access_review_candidates(&config.reviewers, config.high_privilege, now)?;
            reviewer_count = candidates.len();
            if config.undecided == AccessReviewAction::Remove && !config.report_only {
                undecidable =
                    self.access_review_undecidable(&candidates, members.keys().copied().collect())?;
            }
        }
        if !undecidable.is_empty() {
            warn!(%review, run = %uuid, members = ?undecidable, "no reviewer may decide on these members, they will not be removed");
        }
        let snapshot = Snapshot {
            review_name: review_name(&entry),
            group: principal(self, config.group)?,
            reviewers,
            undecided: config.undecided,
            start: now,
            deadline: now + Duration::from_secs(u64::from(config.duration_secs)),
            members,
            member_cid: cid(&Attribute::Member),
            grant_cid: cid(&Attribute::TimeBoundedMemberAttr),
            reviewer_count,
            undecidable,
        };
        let head = RunHead {
            group: config.group,
            high_privilege: config.high_privilege,
            report_only: config.report_only,
            reviewers: config.reviewers.clone(),
        };
        self.internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::AccessReviewRun.to_value()),
            (Attribute::Uuid, Value::Uuid(uuid)),
            (Attribute::AccessReviewParent, Value::Uuid(review)),
            (Attribute::AccessReviewLead, Value::Uuid(lead)),
            (Attribute::AccessReviewConfig, to_json(&head)?),
            (Attribute::AccessReviewSnapshot, to_json(&snapshot)?),
            (
                Attribute::DeleteAfter,
                Value::DateTime(snapshot.deadline + RETENTION)
            )
        )])?;
        info!(review = %snapshot.review_name, run = %uuid, members = snapshot.members.len(), "access review run started");
        self.audit_access_review(
            None,
            "run_started",
            &snapshot.review_name,
            uuid,
            BTreeMap::from([
                ("group".to_string(), config.group.to_string()),
                ("members".to_string(), snapshot.members.len().to_string()),
                (
                    "undecidable".to_string(),
                    snapshot.undecidable.len().to_string(),
                ),
            ]),
        );

        if let Some(problem) = problem {
            let run = self.internal_search_uuid(uuid)?;
            self.access_review_cancel(None, &run, problem)?;
        }
        Ok(())
    }

    /// The direct members of the group of `config`, or why it can not be reviewed.
    #[allow(clippy::type_complexity)]
    fn access_review_snapshot_members(
        &mut self,
        config: &Config,
        now: OffsetDateTime,
    ) -> Result<(BTreeMap<Uuid, SnapshotMember>, Option<&'static str>), OperationError> {
        let none = |problem| Ok((BTreeMap::new(), Some(problem)));
        let Some(group) = search_class(self, config.group, EntryClass::Group)? else {
            return none("the group was deleted");
        };
        if let Some(problem) = group_problem(&group, config.high_privilege, config.report_only) {
            return none(problem);
        }
        let uuids = direct_members(&group, now);
        if uuids.len() > MAX_MEMBERS {
            return none("the group has too many direct members");
        }
        if let Err(problem) = self.access_review_check_candidates(
            &config.reviewers,
            &uuids,
            config.high_privilege,
            config.undecided,
            now,
        )? {
            return none(problem);
        }

        let mut entries = BTreeMap::new();
        for uuid in &uuids {
            entries.insert(*uuid, search_optional(self, *uuid)?);
        }
        let nested: BTreeSet<Uuid> = entries
            .iter()
            .filter(|(_, entry)| {
                entry
                    .as_ref()
                    .is_some_and(|entry| has_class(entry, EntryClass::Group))
            })
            .map(|(uuid, _)| *uuid)
            .collect();

        let members = entries
            .into_iter()
            .map(|(uuid, entry)| {
                let is = |class| entry.as_ref().is_some_and(|entry| has_class(entry, class));
                let kind = if is(EntryClass::DynGroup) {
                    AccessReviewMemberKind::DynamicGroup
                } else if is(EntryClass::Group) {
                    AccessReviewMemberKind::Group
                } else if is(EntryClass::ServiceAccount) {
                    AccessReviewMemberKind::ServiceAccount
                } else if is(EntryClass::Person) {
                    AccessReviewMemberKind::Person
                } else {
                    AccessReviewMemberKind::Other
                };
                let member = SnapshotMember {
                    spn: entry
                        .as_ref()
                        .map(|entry| entry.get_uuid2spn().to_proto_string_clone()),
                    kind,
                    assigned: refers(&group, Attribute::Member, uuid),
                    by_rule: refers(&group, Attribute::DynMember, uuid),
                    grant: current_grant(&group, uuid, now),
                    nested_members: entry.as_ref().filter(|_| nested.contains(&uuid)).map(
                        |entry| u32::try_from(direct_members(entry, now).len()).unwrap_or(u32::MAX),
                    ),
                    also_through: entry
                        .as_ref()
                        .and_then(|entry| entry.get_ava_refer(Attribute::MemberOf))
                        .map(|memberof| {
                            memberof
                                .intersection(&nested)
                                .copied()
                                .filter(|through| *through != uuid)
                                .collect()
                        })
                        .unwrap_or_default(),
                };
                (uuid, member)
            })
            .collect();
        Ok((members, None))
    }

    fn access_review_finish(
        &mut self,
        run: Uuid,
        result: &RunResult,
    ) -> Result<(), OperationError> {
        self.internal_modify_uuid(
            run,
            &ModifyList::new_purge_and_set(Attribute::AccessReviewResult, to_json(result)?),
        )
    }

    /// End `run` without applying anything.
    fn access_review_cancel(
        &mut self,
        ident: Option<&Identity>,
        run: &EntrySealedCommitted,
        reason: &str,
    ) -> Result<(), OperationError> {
        let snapshot: Snapshot = required(run, &Attribute::AccessReviewSnapshot)?;
        let uuid = run.get_uuid();
        self.access_review_finish(
            uuid,
            &RunResult {
                finished: self.access_review_now(),
                cancelled: Some(reason.to_string()),
                records: 0,
                outcomes: BTreeMap::new(),
                added_since_start: 0,
                void: BTreeMap::new(),
            },
        )?;
        warn!(review = %snapshot.review_name, run = %uuid, reason, "access review run cancelled");
        self.audit_access_review(
            ident,
            "run_cancelled",
            &snapshot.review_name,
            uuid,
            BTreeMap::from([("reason".to_string(), reason.to_string())]),
        );
        Ok(())
    }

    /// Close `run`: work out the outcome of every member, remove those to remove, and record
    /// what happened, all in this transaction.
    fn access_review_close(
        &mut self,
        run: &EntrySealedCommitted,
        snapshot: &Snapshot,
        now: OffsetDateTime,
    ) -> Result<(), OperationError> {
        let head: RunHead = required(run, &Attribute::AccessReviewConfig)?;
        // Deleting the review cancels its run, but the run may have been started by a server
        // that did not know yet, or have reached the deleting one later.
        let review = run
            .get_ava_single_uuid(Attribute::AccessReviewParent)
            .ok_or(OperationError::InvalidEntryState)?;
        if search_class(self, review, EntryClass::AccessReview)?.is_none() {
            return self.access_review_cancel(None, run, REVIEW_DELETED);
        }
        let Some(group) = search_class(self, head.group, EntryClass::Group)? else {
            return self.access_review_cancel(None, run, "the group was deleted");
        };
        if let Some(problem) = group_problem(&group, head.high_privilege, head.report_only) {
            return self.access_review_cancel(None, run, problem);
        }
        let group_uuid = group.get_uuid();
        let run_uuid = run.get_uuid();
        let records = load_records(self, run_uuid)?;
        let decisions = tally(&records, snapshot);
        let current = direct_members(&group, now);
        let changes = self.access_review_changes(run_uuid, snapshot, &group)?;

        // The decision that counts for each member: the last one whose reviewer could still
        // make it. Someone who was disabled or is not a reviewer any more removes nobody, and
        // does not overrule anyone either.
        let mut reviewers = BTreeMap::new();
        let mut counted: BTreeMap<Uuid, Decided<'_>> = BTreeMap::new();
        let mut void = BTreeMap::new();
        for (member, made) in &decisions {
            for (index, (record, decision)) in made.iter().enumerate() {
                let reviewer = record.reviewer.uuid;
                let conflicts = match reviewers.entry(reviewer) {
                    btree_map::Entry::Occupied(known) => known.into_mut(),
                    btree_map::Entry::Vacant(unknown) => {
                        unknown.insert(self.access_review_reviewer_conflicts(&head, reviewer, now)?)
                    }
                };
                let stands = conflicts
                    .as_ref()
                    .is_some_and(|conflicts| !conflicts.contains(member));
                if stands {
                    if index > 0 {
                        void.insert(*member, Some(record.uuid));
                    }
                    counted.insert(*member, (record, decision));
                    break;
                }
            }
            if !counted.contains_key(member) {
                void.insert(*member, None);
            }
        }
        // Members nobody may decide on are not removed for being undecided.
        let mut undecidable = BTreeSet::new();
        if snapshot.undecided == AccessReviewAction::Remove && !head.report_only {
            let candidates =
                self.access_review_candidates(&head.reviewers, head.high_privilege, now)?;
            let undecided = snapshot
                .members
                .keys()
                .filter(|member| !decisions.contains_key(member))
                .copied()
                .collect();
            undecidable = self.access_review_undecidable(&candidates, undecided)?;
        }

        let mut outcomes = BTreeMap::new();
        // The removals that can take effect, and which membership each one removes.
        let mut removals: BTreeMap<Uuid, Removal> = BTreeMap::new();
        for (uuid, member) in &snapshot.members {
            let decision = counted.get(uuid).map(|(_, decision)| decision.action);
            // Only void decisions: whoever made them can not have a member removed, neither by
            // the decision nor by leaving the member undecided.
            let only_void = decision.is_none() && void.contains_key(uuid);
            let voided_removal = only_void
                && decisions
                    .get(uuid)
                    .and_then(|made| made.first())
                    .is_some_and(|(_, decision)| decision.action == AccessReviewAction::Remove);
            let outcome = if !current.contains(uuid) {
                Outcome::new(AccessReviewOutcome::AlreadyGone)
            } else if decision.unwrap_or(snapshot.undecided) == AccessReviewAction::Keep
                && !voided_removal
            {
                Outcome::new(AccessReviewOutcome::Kept)
            } else if let Some(blocker) = removal_blocker(&group, *uuid) {
                Outcome::blocked(blocker)
            } else if only_void {
                Outcome::blocked(AccessReviewBlocker::VoidDecision)
            } else if undecidable.contains(uuid) {
                Outcome::blocked(AccessReviewBlocker::NoReviewer)
            } else {
                let grant = current_grant(&group, *uuid, now);
                let removal = Removal {
                    decided: decision.is_some(),
                    assigned: member.assigned && refers(&group, Attribute::Member, *uuid),
                    grant: member.grant.is_some() && grant.is_some(),
                };
                // Someone who was added again, or given another grant, since the start is a
                // member by a decision this run did not review.
                let changed = (removal.assigned && changes.member.may_have_added(*uuid))
                    || (removal.grant
                        && (member.grant != grant || changes.grant.may_have_added(*uuid)));
                if changed {
                    outcomes.insert(*uuid, Outcome::blocked(AccessReviewBlocker::Changed));
                    continue;
                }
                if removal.assigned || removal.grant {
                    removals.insert(*uuid, removal);
                    continue;
                }
                Outcome::blocked(AccessReviewBlocker::Changed)
            };
            outcomes.insert(*uuid, outcome);
        }

        // Keep an administrator. First give up the removals nobody decided on, then all.
        // If there was none to begin with, that gives up all of them: whoever is still a member
        // may be the way back in.
        if is_high_privilege_group(group.as_ref()) && !removals.is_empty() {
            for only_undecided in [true, false] {
                if self.access_review_admin_remains(&group, &removals, now)? {
                    break;
                }
                removals.retain(|uuid, removal| {
                    let retain = only_undecided && removal.decided;
                    if !retain {
                        outcomes.insert(
                            *uuid,
                            Outcome::blocked(AccessReviewBlocker::LastAdministrator),
                        );
                    }
                    retain
                });
            }
        }

        if !removals.is_empty() {
            let mut mods = Vec::with_capacity(removals.len());
            for (uuid, removal) in &removals {
                if removal.assigned {
                    mods.push(Modify::Removed(
                        Attribute::Member,
                        PartialValue::Refer(*uuid),
                    ));
                }
                if removal.grant {
                    mods.push(Modify::Removed(
                        Attribute::TimeBoundedMemberAttr,
                        PartialValue::TimeBoundedMember(*uuid),
                    ));
                    self.audit_grant_revoked(&Identity::from_internal(), group_uuid, *uuid);
                }
            }
            // Report the members removed by this internal write as removed by the server.
            let acting_for = self.audit_actor.replace(AuditActor::internal());
            let modified = self.internal_modify_uuid(group_uuid, &ModifyList::new_list(mods));
            self.audit_actor = acting_for;
            modified?;

            for uuid in removals.keys() {
                // memberof is up to date now, so this covers every other way to be a member.
                let still_member = search_optional(self, *uuid)?
                    .is_some_and(|entry| refers(&entry, Attribute::MemberOf, group_uuid));
                outcomes.insert(
                    *uuid,
                    Outcome::new(if still_member {
                        AccessReviewOutcome::StillMember
                    } else {
                        AccessReviewOutcome::Removed
                    }),
                );
            }
        }

        let count = |outcome| {
            outcomes
                .values()
                .filter(|o: &&Outcome| o.outcome == outcome)
                .count()
                .to_string()
        };
        let extra = BTreeMap::from([
            ("group".to_string(), group_uuid.to_string()),
            ("decided".to_string(), decisions.len().to_string()),
            ("void".to_string(), void.len().to_string()),
            ("kept".to_string(), count(AccessReviewOutcome::Kept)),
            ("removed".to_string(), count(AccessReviewOutcome::Removed)),
            (
                "still_member".to_string(),
                count(AccessReviewOutcome::StillMember),
            ),
            (
                "not_removed".to_string(),
                count(AccessReviewOutcome::NotRemoved),
            ),
            (
                "already_gone".to_string(),
                count(AccessReviewOutcome::AlreadyGone),
            ),
        ]);
        let added_since_start = current
            .iter()
            .filter(|uuid| !snapshot.members.contains_key(uuid))
            .count();
        self.access_review_finish(
            run_uuid,
            &RunResult {
                finished: now,
                cancelled: None,
                records: u32::try_from(records.len()).unwrap_or(u32::MAX),
                outcomes,
                void,
                added_since_start: u32::try_from(added_since_start).unwrap_or(u32::MAX),
            },
        )?;
        security_info!(review = %snapshot.review_name, run = %run_uuid, outcome = ?extra, "access review run closed");
        let name = &snapshot.review_name;
        if !removals.is_empty() {
            let removed = BTreeMap::from([
                ("group".to_string(), group_uuid.to_string()),
                (
                    "members".to_string(),
                    removals
                        .keys()
                        .map(|uuid| uuid.to_string())
                        .collect::<Vec<_>>()
                        .join(","),
                ),
            ]);
            self.audit_access_review(None, "applied", name, run_uuid, removed);
        }
        self.audit_access_review(None, "run_closed", name, run_uuid, extra);
        Ok(())
    }

    /// Can someone sign in to the high privilege account `entry` at `now`, or get back in with
    /// `recover-account`? This counts what `AuthSession::new` offers such an account, and API
    /// tokens that can write. A link to an OAuth2 provider does not count: high privilege accounts are refused
    /// there (see `plugins::federation_link`).
    fn access_review_account_usable(
        &mut self,
        entry: &EntrySealedCommitted,
        now: OffsetDateTime,
    ) -> Result<bool, OperationError> {
        if [UUID_ADMIN, UUID_IDM_ADMIN].contains(&entry.get_uuid()) {
            return Ok(true);
        }
        if !has_class(entry, EntryClass::Account) || !account_active(entry, now) {
            return Ok(false);
        }
        let has = |attr| entry.get_ava_set(attr).is_some();
        let has_token = entry
            .get_ava_as_apitoken_map(Attribute::ApiTokenSession)
            .is_some_and(|tokens| {
                tokens.values().any(|token| {
                    token.scope == ApiTokenScope::ReadWrite
                        && token.expiry.is_none_or(|expiry| expiry > now)
                })
            });
        if has(Attribute::PrimaryCredential) || has_token {
            return Ok(true);
        }
        // Once a policy asks for attested passkeys, only those that satisfy it are accepted.
        let policy = load_account_policy(entry, self)?;
        Ok(match policy.webauthn_attestation_ca_list() {
            Some(accepted) => entry
                .get_ava_attestedpasskeys(Attribute::AttestedPasskeys)
                .is_some_and(|passkeys| {
                    passkeys
                        .values()
                        .any(|(_, passkey)| passkey.verify_attestation(accepted).is_ok())
                }),
            None => has(Attribute::PassKeys) || has(Attribute::AttestedPasskeys),
        })
    }

    /// Would someone who can use the rights of the high privilege group `group` remain after
    /// `removals`? That is a usable account (enabled, and with a credential or one that
    /// `recover-account` restores) that is a member directly or through nested groups.
    /// Time-bounded members do not count: they leave on their own.
    fn access_review_admin_remains(
        &mut self,
        group: &EntrySealedCommitted,
        removals: &BTreeMap<Uuid, Removal>,
        now: OffsetDateTime,
    ) -> Result<bool, OperationError> {
        let permanent = |entry: &EntrySealedCommitted| -> BTreeSet<Uuid> {
            [Attribute::Member, Attribute::DynMember]
                .into_iter()
                .filter_map(|attr| entry.get_ava_refer(attr))
                .flatten()
                .copied()
                .collect()
        };
        let mut seen = BTreeSet::from([group.get_uuid()]);
        let mut queue: VecDeque<Uuid> = permanent(group)
            .into_iter()
            .filter(|uuid| !removals.contains_key(uuid))
            .collect();
        while let Some(uuid) = queue.pop_front() {
            if !seen.insert(uuid) {
                continue;
            }
            let Some(entry) = search_optional(self, uuid)? else {
                continue;
            };
            if has_class(&entry, EntryClass::Group) {
                queue.extend(permanent(&entry));
            } else if self.access_review_account_usable(&entry, now)? {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

const REVIEW_DELETED: &str = "the review was deleted";
const BECAME_HIGH_PRIVILEGE: &str =
    "the group became high privilege after the review was defined: define the review again";
const NO_LONGER_REPORT_ONLY: &str =
    "the group was dynamic or synchronised when the review was defined, and is not any more: define the review again";

/// Can nobody remove members of `group`, because a rule or another directory decides?
fn is_report_only(group: &EntrySealedCommitted) -> bool {
    has_class(group, EntryClass::DynGroup) || has_class(group, EntryClass::SyncObject)
}

/// Why `group` is no longer one the review was authorised for when it was defined, with these
/// flags.
fn group_problem(
    group: &EntrySealedCommitted,
    high_privilege: bool,
    report_only: bool,
) -> Option<&'static str> {
    if !high_privilege && is_high_privilege_group(group) {
        Some(BECAME_HIGH_PRIVILEGE)
    } else if report_only && !is_report_only(group) {
        Some(NO_LONGER_REPORT_ONLY)
    } else {
        None
    }
}

/// A removal that can take effect.
#[derive(Debug, Clone, Copy)]
struct Removal {
    /// A reviewer decided it, rather than nobody deciding.
    decided: bool,
    assigned: bool,
    grant: bool,
}

/// The member of the run that `id` names: a uuid, an spn, or the name part of one.
fn find_member(snapshot: &Snapshot, id: &str) -> Result<Uuid, OperationError> {
    let unknown = || invalid(format!("{id} is not a member in this run"));
    if let Ok(uuid) = Uuid::parse_str(id) {
        return snapshot
            .members
            .contains_key(&uuid)
            .then_some(uuid)
            .ok_or_else(unknown);
    }
    let id_lower = id.to_lowercase();
    let mut matches = snapshot.members.iter().filter(|(_, member)| {
        member.spn.as_deref().is_some_and(|spn| {
            spn == id_lower
                || spn
                    .split_once('@')
                    .is_some_and(|(name, _)| name == id_lower)
        })
    });
    match (matches.next(), matches.next()) {
        (Some((uuid, _)), None) => Ok(*uuid),
        (Some(_), Some(_)) => Err(invalid(format!("{id} is ambiguous, use the uuid"))),
        (None, _) => Err(unknown()),
    }
}

#[cfg(test)]
mod tests;
