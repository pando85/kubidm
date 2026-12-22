//! Kubidm: access reviews as the web interface shows them to one reader, and what it saves.
//!
//! Nothing here decides who may read or decide: that is asked of the functions in [super] that the
//! API uses.

use super::*;
use kubidm_proto::v1::AccessReviewMemberDecision;

/// A run in a list, with what became of its members once it is closed.
#[derive(Debug, Clone)]
pub struct AccessReviewRunRow {
    pub summary: AccessReviewRunSummary,
    pub kept: usize,
    pub removed: usize,
    /// Removed, but still a member in another way.
    pub still_member: usize,
    pub already_gone: usize,
    pub not_removed: usize,
}

/// A run, with what its reader can do about it.
#[derive(Debug, Clone)]
pub struct AccessReviewRunView {
    pub run: AccessReviewRun,
    /// Is the run open, and would the server accept decisions of the reader now?
    pub can_decide: bool,
    /// The members that the reader may not decide on, although they can decide on others.
    pub conflicts: BTreeSet<Uuid>,
    /// The record with the last decision on each member that has one. Whoever saves a choice says
    /// with it what they saw.
    pub latest: BTreeMap<Uuid, Uuid>,
}

/// What a reviewer chose for a member, and what they saw when they did.
#[derive(Debug, Clone)]
pub struct AccessReviewChoice {
    pub member: Uuid,
    /// The record with the last decision at that time, from [AccessReviewRunView::latest].
    pub seen: Option<Uuid>,
    pub action: AccessReviewAction,
    pub reason: Option<String>,
}

/// What became of the choices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccessReviewSaved {
    /// This many decisions were recorded. The other choices were what is recorded already.
    Recorded(usize),
    /// Nothing was recorded, since someone decided on these members after the reviewer looked.
    Changed(BTreeSet<Uuid>),
}

impl AccessReviewRunRow {
    fn new(summary: AccessReviewRunSummary, result: Option<&RunResult>) -> Self {
        let count = |outcome| {
            result.map_or(0, |result| {
                result
                    .outcomes
                    .values()
                    .filter(|found| found.outcome == outcome)
                    .count()
            })
        };
        AccessReviewRunRow {
            kept: count(AccessReviewOutcome::Kept),
            removed: count(AccessReviewOutcome::Removed),
            still_member: count(AccessReviewOutcome::StillMember),
            already_gone: count(AccessReviewOutcome::AlreadyGone),
            not_removed: count(AccessReviewOutcome::NotRemoved),
            summary,
        }
    }
}

impl QueryServerReadTransaction<'_> {
    /// Kubidm: every run that is not over and the newest `limit` others, as far as `ident` may read
    /// them. The last deadline comes first.
    #[instrument(level = "debug", skip_all)]
    pub fn access_review_run_history(
        &mut self,
        ident: &Identity,
        limit: usize,
        ct: Duration,
    ) -> Result<Vec<AccessReviewRunRow>, OperationError> {
        let now = OffsetDateTime::UNIX_EPOCH + ct;
        let mut found = Vec::new();
        for entry in self.internal_search(filter!(f_eq(
            Attribute::Class,
            EntryClass::AccessReviewRun.into()
        )))? {
            if !may_read_run(ident, &entry) {
                continue;
            }
            // A malformed run was logged. It does not hide the others.
            let (Ok(snapshot), Ok(result)) = (
                required::<Snapshot>(&entry, &Attribute::AccessReviewSnapshot),
                from_json::<RunResult>(&entry, &Attribute::AccessReviewResult),
            ) else {
                continue;
            };
            found.push((entry, snapshot, result));
        }
        found.sort_by_key(|(entry, snapshot, _)| {
            (std::cmp::Reverse(snapshot.deadline), entry.get_uuid())
        });
        let mut over = 0;
        found.retain(|(_, _, result)| {
            over += usize::from(result.is_some());
            result.is_none() || over <= limit
        });

        let mut rows = Vec::with_capacity(found.len());
        for (entry, snapshot, result) in found {
            let Ok(records) = load_records(self, entry.get_uuid()) else {
                continue;
            };
            let decided = tally(&records, &snapshot).len();
            let summary = run_summary(&entry, &snapshot, result.as_ref(), decided, now);
            rows.push(AccessReviewRunRow::new(summary, result.as_ref()));
        }
        Ok(rows)
    }

    /// Kubidm: the same as [Self::access_review_run_get], for the same readers, with what `ident`
    /// can do about it.
    #[instrument(level = "debug", skip_all)]
    pub fn access_review_run_view(
        &mut self,
        ident: &Identity,
        run: Uuid,
        ct: Duration,
    ) -> Result<AccessReviewRunView, OperationError> {
        let mut view = AccessReviewRunView {
            run: self.access_review_run_get(ident, run, ct)?,
            can_decide: false,
            conflicts: BTreeSet::new(),
            latest: BTreeMap::new(),
        };
        let now = OffsetDateTime::UNIX_EPOCH + ct;
        let entry = search_class(self, run, EntryClass::AccessReviewRun)?
            .ok_or(OperationError::NoMatchingEntries)?;
        let head: RunHead = required(&entry, &Attribute::AccessReviewConfig)?;
        // As in `access_review_open_run`, except for the session, which can still be confirmed.
        let Some(person) = reviewer_person(ident).filter(|person| {
            view.run.summary.state == AccessReviewRunState::Open
                && may_review(person, &head)
                && account_active(person, now)
        }) else {
            return Ok(view);
        };
        let snapshot: Snapshot = required(&entry, &Attribute::AccessReviewSnapshot)?;
        let records = load_records(self, run)?;
        view.can_decide = true;
        view.conflicts = access_review_conflicts(self, &person)?;
        view.conflicts
            .retain(|member| snapshot.members.contains_key(member));
        view.latest = tally(&records, &snapshot)
            .into_iter()
            .filter_map(|(member, made)| made.first().map(|(record, _)| (member, record.uuid)))
            .collect();
        Ok(view)
    }
}

impl QueryServerWriteTransaction<'_> {
    /// Kubidm: record `choices` with [Self::access_review_decide], which has the rules, unless
    /// someone else decided on one of these members after the reviewer looked: then nothing is
    /// recorded. A choice that is recorded already is left out, so sending the same twice counts
    /// once.
    #[instrument(level = "debug", skip_all)]
    pub fn access_review_save(
        &mut self,
        ident: &Identity,
        run: Uuid,
        choices: &[AccessReviewChoice],
    ) -> Result<AccessReviewSaved, OperationError> {
        let (person, _, snapshot) = self.access_review_open_run(ident, run)?;
        let records = load_records(self, run)?;
        let decided = tally(&records, &snapshot);

        let mut changed = BTreeSet::new();
        let mut decisions = Vec::new();
        for choice in choices {
            let reason = choice
                .reason
                .as_deref()
                .map(str::trim)
                .filter(|reason| !reason.is_empty());
            let says_it = |(_, decision): &Decided<'_>| {
                decision.action == choice.action
                    && reason.is_none_or(|reason| decision.reason.as_deref() == Some(reason))
            };
            let made = decided
                .get(&choice.member)
                .map(Vec::as_slice)
                .unwrap_or_default();
            let last = made.first();
            // The reviewer left it as it was, even if it is different by now.
            let untouched = made
                .iter()
                .find(|(record, _)| Some(record.uuid) == choice.seen)
                .is_some_and(says_it);
            // The same choice was sent before.
            let repeated =
                last.is_some_and(|made| made.0.reviewer.uuid == person.get_uuid() && says_it(made));
            if untouched || repeated {
                continue;
            }
            if last.map(|(record, _)| record.uuid) == choice.seen {
                decisions.push(AccessReviewMemberDecision {
                    member: choice.member.to_string(),
                    action: choice.action,
                    reason: reason.map(str::to_string),
                });
            } else {
                changed.insert(choice.member);
            }
        }

        if !changed.is_empty() {
            return Ok(AccessReviewSaved::Changed(changed));
        }
        let recorded = decisions.len();
        if recorded > 0 {
            self.access_review_decide(ident, run, &AccessReviewDecisionRequest { decisions })?;
        }
        Ok(AccessReviewSaved::Recorded(recorded))
    }
}
