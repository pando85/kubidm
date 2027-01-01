//! Kubidm: when a supplier task asks for the repair of a server that was off for too long. Which
//! refresh is safe is decided in `kubidmd_lib::repl::long_stop`.

use super::{RefreshCoord, ReplConsumerCtrl};
use kubidmd_lib::prelude::OperationError;
use kubidmd_lib::repl::long_stop::LongStopRefresh;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{broadcast, mpsc, Mutex};
use tokio::time::Instant;

/// The time between two tries with the same supplier. Each one transfers the whole content, and
/// this server reports not ready while it runs.
const REPAIR_SPACING: Duration = Duration::from_secs(5 * 60);

/// After this many refreshes from the same supplier that did not pass the check, it is not asked
/// again until the next start.
const MAX_TRIES: u8 = 4;

/// What a supplier task does when its supplier says that this server needs a refresh, or refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RepairStep {
    /// The same as for a server that was not off for too long.
    AsUsual,
    /// Ask for a refresh, that is only applied if the supplier passes the check.
    Try,
    /// Do nothing, until the next try or for good.
    Wait,
}

/// The tries of one supplier task.
#[derive(Debug, Default)]
pub(super) struct LongStopRepair {
    last_try: Option<Instant>,
    /// What became of the last try, if the supplier sent a refresh.
    last_result: Option<LongStopRefresh>,
    /// How many refreshes did not pass the check.
    refused: u8,
}

impl LongStopRepair {
    /// What to do now. `was_off` says if this server was off for too long before its start, and
    /// was not refreshed since. `refresh_required` is false if the supplier refuses.
    pub(super) fn next(
        &mut self,
        automatic_refresh: bool,
        refresh_required: bool,
        was_off: bool,
        now: Instant,
    ) -> RepairStep {
        if !automatic_refresh || !was_off {
            return RepairStep::AsUsual;
        }
        if self.refused >= MAX_TRIES {
            // As usual would be a refresh without a check. After the first purge of this server
            // the supplier refuses instead.
            return if refresh_required {
                RepairStep::Wait
            } else {
                RepairStep::AsUsual
            };
        }

        let tried_recently = self
            .last_try
            .is_some_and(|last| now.saturating_duration_since(last) < REPAIR_SPACING);
        let said_no = self.last_result == Some(LongStopRefresh::Refused);
        // This server is not ready while a refresh is required, so if the supplier could not be
        // asked, it is asked again at once, as without a long stop.
        if tried_recently && (said_no || !refresh_required) {
            return RepairStep::Wait;
        }
        self.last_try = Some(now);
        self.last_result = None;
        RepairStep::Try
    }

    /// Record what became of a refresh that the supplier sent. Returns whether it was applied. If
    /// not, the database is as before.
    pub(super) fn is_applied(&mut self, result: &Result<LongStopRefresh, OperationError>) -> bool {
        let result = match result {
            Ok(result) => *result,
            Err(err) => {
                error!(
                    ?err,
                    "This server could not apply the refresh after its long stop. The database was not changed."
                );
                // This can be temporary, so it is not one of the tries. The next one waits as after
                // a refusal.
                self.last_result = Some(LongStopRefresh::Refused);
                return false;
            }
        };
        self.last_result = Some(result);
        if result == LongStopRefresh::Refused {
            self.refused = self.refused.saturating_add(1);
            if self.refused == MAX_TRIES {
                error!("This server was off for more than 7 days, and could not refresh itself from this supplier in {MAX_TRIES} tries. It does not ask this supplier again. If no other supplier works, the repair is by hand. See https://pando85.github.io/kubidm/master/runbooks/replication.html#the-server-does-not-repair-itself");
            }
        }
        result == LongStopRefresh::Applied
    }

    /// What became of the last try. `None` if the supplier did not send a refresh.
    pub(super) fn last_result(&self) -> Option<LongStopRefresh> {
        self.last_result
    }
}

/// Do what `step` says. Returns false if the task has to go on as usual.
pub(super) fn run_step(
    step: RepairStep,
    task_tx: &broadcast::Sender<ReplConsumerCtrl>,
    peer_url: &str,
) -> bool {
    match step {
        RepairStep::AsUsual => return false,
        RepairStep::Wait => {}
        RepairStep::Try => {
            warn!("This server was off for more than 7 days, so it probably missed changes. It asks {peer_url} for a refresh now, and applies it only if that is safe.");
            let (tx, mut rx) = mpsc::channel(1);
            let refresh_coord = Arc::new(Mutex::new((false, tx)));
            if task_tx.send(request(refresh_coord, peer_url)).is_err() {
                error!("Unable to begin replication consumer refresh, tasks are unable to be notified.");
            } else {
                // The refresh is only run while somebody waits for it. The task logs the outcome.
                tokio::spawn(async move { while rx.recv().await.is_some() {} });
            }
        }
    }
    true
}

/// The request for a refresh from this supplier only, as in `automatic_refresh_request`.
fn request(refresh_coord: Arc<RefreshCoord>, peer_url: &str) -> ReplConsumerCtrl {
    ReplConsumerCtrl::Refresh {
        refresh_coord,
        from: Some(peer_url.to_string()),
        start_deadline: None,
        after_long_stop: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEER: &str = "repl://pod-0.example.com:8444";

    /// Pulls every 15 seconds in the first hour, and returns when there was a try. `answer` is what
    /// becomes of each.
    fn tries(
        repair: &mut LongStopRepair,
        refresh_required: bool,
        answer: Option<LongStopRefresh>,
    ) -> Vec<u64> {
        let start = Instant::now();
        (0..=3600)
            .step_by(15)
            .filter(|secs| {
                let now = start + Duration::from_secs(*secs);
                let step = repair.next(true, refresh_required, true, now);
                if step != RepairStep::Try {
                    return false;
                }
                assert_eq!(repair.last_result(), None);
                if let Some(answer) = answer {
                    repair.is_applied(&Ok(answer));
                }
                true
            })
            .collect()
    }

    /// Without `automatic_refresh`, without a long stop, and after a refresh, nothing is different.
    #[test]
    fn long_stop_repair_only_if_allowed_and_needed() {
        let mut repair = LongStopRepair::default();
        let now = Instant::now();
        for refresh_required in [true, false] {
            for (automatic_refresh, was_off) in [(false, true), (true, false), (false, false)] {
                assert_eq!(
                    repair.next(automatic_refresh, refresh_required, was_off, now),
                    RepairStep::AsUsual
                );
            }
        }
        // That did not use up a try.
        assert_eq!(repair.next(true, false, true, now), RepairStep::Try);
    }

    /// The supplier sends its whole database each time, so this has an end.
    #[test]
    fn long_stop_repair_ends_after_some_refusals() {
        for refresh_required in [true, false] {
            let mut repair = LongStopRepair::default();
            assert_eq!(
                tries(
                    &mut repair,
                    refresh_required,
                    Some(LongStopRefresh::Refused)
                ),
                vec![0, 300, 600, 900]
            );

            // Never the refresh without a check.
            let later = Instant::now() + Duration::from_secs(86400);
            assert_eq!(repair.next(true, true, true, later), RepairStep::Wait);
            assert_eq!(repair.next(true, false, true, later), RepairStep::AsUsual);
        }
    }

    /// If the supplier can't be reached, that is not one of the tries.
    #[test]
    fn long_stop_repair_when_the_supplier_does_not_answer() {
        let mut repair = LongStopRepair::default();
        let every_5_minutes: Vec<u64> = (0..=3600).step_by(300).collect();
        assert_eq!(tries(&mut repair, false, None), every_5_minutes);

        // This server is out of service, so it asks with each pull, as usual.
        let mut repair = LongStopRepair::default();
        let each_pull: Vec<u64> = (0..=3600).step_by(15).collect();
        assert_eq!(tries(&mut repair, true, None), each_pull);

        // Nor is it one if another supplier was faster.
        let answer = Some(LongStopRefresh::NotNeeded);
        assert_eq!(tries(&mut repair, true, answer), each_pull);
        assert_eq!(repair.refused, 0);
    }

    /// An error, such as a timeout, can be temporary. It does not use up a try, but the supplier is
    /// not asked again at once.
    #[test]
    fn long_stop_repair_after_an_error() {
        let start = Instant::now();
        for refresh_required in [true, false] {
            let mut repair = LongStopRepair::default();
            for minutes in (0..=60).step_by(5) {
                let now = start + Duration::from_secs(minutes * 60);
                assert_eq!(
                    repair.next(true, refresh_required, true, now),
                    RepairStep::Try
                );
                assert!(!repair.is_applied(&Err(OperationError::InvalidState)));
                assert_eq!(repair.refused, 0);
                assert_eq!(
                    repair.next(
                        true,
                        refresh_required,
                        true,
                        now + REPAIR_SPACING - Duration::from_secs(1)
                    ),
                    RepairStep::Wait
                );
            }
        }
    }

    #[test]
    fn long_stop_repair_result() {
        let mut repair = LongStopRepair::default();
        for (result, last_result, refused) in [
            (Ok(LongStopRefresh::Applied), LongStopRefresh::Applied, 0),
            (
                Ok(LongStopRefresh::NotNeeded),
                LongStopRefresh::NotNeeded,
                0,
            ),
            (Ok(LongStopRefresh::Refused), LongStopRefresh::Refused, 1),
            (
                Err(OperationError::InvalidState),
                LongStopRefresh::Refused,
                1,
            ),
        ] {
            assert_eq!(
                repair.is_applied(&result),
                last_result == LongStopRefresh::Applied
            );
            assert_eq!(repair.last_result(), Some(last_result));
            assert_eq!(repair.refused, refused);
        }
    }

    #[tokio::test]
    async fn long_stop_repair_request() {
        let (task_tx, mut task_rx) = broadcast::channel(2);

        assert!(!run_step(RepairStep::AsUsual, &task_tx, PEER));
        assert!(run_step(RepairStep::Wait, &task_tx, PEER));
        assert!(task_rx.try_recv().is_err());

        assert!(run_step(RepairStep::Try, &task_tx, PEER));
        let ReplConsumerCtrl::Refresh {
            refresh_coord,
            from,
            start_deadline,
            after_long_stop,
        } = task_rx.recv().await.expect("request")
        else {
            panic!("expected a refresh request");
        };
        // It is checked, and only for this supplier.
        assert!(after_long_stop);
        assert_eq!(from.as_deref(), Some(PEER));
        // Somebody waits for it, so it can run.
        assert!(
            super::super::claim_refresh(&refresh_coord, start_deadline, PEER)
                .await
                .is_some()
        );
    }
}
