//! Kubidm: when a supplier task asks for the repair of a server that was off for too long. Which
//! refresh is safe is decided in `kubidmd_lib::repl::long_stop`.

use super::{RefreshCoord, ReplConsumerCtrl};
use kubidmd_lib::prelude::OperationError;
use kubidmd_lib::repl::long_stop::LongStopRefresh;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{broadcast, mpsc, Mutex};

/// How long after the start a server that is refused still tries to repair itself. A refresh
/// deletes the changes that were made on this server since then.
const REPAIR_LIMIT: Duration = Duration::from_secs(15 * 60);

/// Seconds between two tries with the same supplier. Each one transfers the whole content, and
/// this server reports not ready while it runs.
const REPAIR_SPACING: u64 = 5 * 60;

/// What a supplier task does when its supplier says that this server needs a refresh, or refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RepairStep {
    /// The same as for a server that was not off for too long.
    AsUsual,
    /// Ask for a refresh, that is only applied if the supplier passes the check.
    Try,
    /// Do nothing until the next try.
    Wait,
    /// Say that nothing is tried any more, and then as usual.
    TimeOver,
}

/// The tries of one supplier task.
#[derive(Debug, Default)]
pub(super) struct LongStopRepair {
    /// By the clock of the health tracker.
    last_try: Option<u64>,
    /// The last try got an answer, and nothing was changed.
    said_no: bool,
    time_over: bool,
}

impl LongStopRepair {
    /// What to do now. `ran_for` is how long this server has been running, if it was off for too
    /// long before that and was not refreshed since. `refresh_required` is false if the supplier
    /// refuses.
    pub(super) fn next(
        &mut self,
        automatic_refresh: bool,
        refresh_required: bool,
        ran_for: Option<Duration>,
        now: u64,
    ) -> RepairStep {
        let Some(ran_for) = ran_for.filter(|_| automatic_refresh) else {
            return RepairStep::AsUsual;
        };
        if !refresh_required && ran_for > REPAIR_LIMIT {
            return if std::mem::replace(&mut self.time_over, true) {
                RepairStep::AsUsual
            } else {
                RepairStep::TimeOver
            };
        }

        let tried_recently = self
            .last_try
            .is_some_and(|last| now.saturating_sub(last) < REPAIR_SPACING);
        // This server is not ready while a refresh is required, so if the supplier could not be
        // asked, it is asked again at once, as without a long stop.
        if tried_recently && (self.said_no || !refresh_required) {
            return RepairStep::Wait;
        }
        self.last_try = Some(now);
        self.said_no = false;
        RepairStep::Try
    }

    /// Whether a refresh was applied. If not, nothing was changed.
    pub(super) fn is_applied(&mut self, result: &Result<LongStopRefresh, OperationError>) -> bool {
        match result {
            Ok(LongStopRefresh::Applied) => return true,
            Ok(LongStopRefresh::NotNeeded) => {}
            Ok(LongStopRefresh::Refused) => self.said_no = true,
            Err(err) => {
                error!(
                    ?err,
                    "This server could not apply the refresh after its long stop. Nothing was changed."
                );
                self.said_no = true;
            }
        }
        false
    }

    /// Whether the last try got a no.
    pub(super) fn said_no(&self) -> bool {
        self.said_no
    }
}

/// Do what `step` says, and log it. Returns false if the task has to go on as usual.
pub(super) fn run_step(
    step: RepairStep,
    task_tx: &broadcast::Sender<ReplConsumerCtrl>,
    peer_url: &str,
) -> bool {
    match step {
        RepairStep::AsUsual => false,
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
            true
        }
        RepairStep::Wait => {
            warn!("This server was off for more than 7 days and still needs a refresh. It asks {peer_url} again within 5 minutes.");
            true
        }
        RepairStep::TimeOver => {
            error!("This server was off for more than 7 days, and could not refresh itself from {peer_url} in the first 15 minutes after its start. It does not try that again: a refresh would delete the changes that were made here since then. From now on the repair is by hand. See https://pando85.github.io/kubidm/master/runbooks/replication.html#the-server-does-not-repair-itself");
            false
        }
    }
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
    const STARTED: u64 = 1000;

    /// The step `secs` seconds after the start.
    fn refused(repair: &mut LongStopRepair, secs: u64) -> RepairStep {
        repair.next(true, false, Some(Duration::from_secs(secs)), STARTED + secs)
    }

    fn required(repair: &mut LongStopRepair, secs: u64) -> RepairStep {
        repair.next(true, true, Some(Duration::from_secs(secs)), STARTED + secs)
    }

    /// Without `automatic_refresh`, without a long stop, and after a refresh, nothing is different.
    #[test]
    fn long_stop_repair_only_if_allowed_and_needed() {
        let mut repair = LongStopRepair::default();
        for refresh_required in [true, false] {
            for secs in [0, 10, 3600] {
                let ran_for = Some(Duration::from_secs(secs));
                assert_eq!(
                    repair.next(false, refresh_required, ran_for, STARTED + secs),
                    RepairStep::AsUsual
                );
                assert_eq!(
                    repair.next(true, refresh_required, None, STARTED + secs),
                    RepairStep::AsUsual
                );
            }
        }
        // That did not use up a try, or the message at the end.
        assert_eq!(refused(&mut repair, 10), RepairStep::Try);
        assert_eq!(refused(&mut repair, 3600), RepairStep::TimeOver);
    }

    #[test]
    fn long_stop_repair_when_the_supplier_refuses() {
        let mut repair = LongStopRepair::default();
        let mut tries = Vec::new();
        let mut over = Vec::new();
        for secs in (0..=3600).step_by(15) {
            match refused(&mut repair, secs) {
                RepairStep::Try => tries.push(secs),
                RepairStep::TimeOver => over.push(secs),
                RepairStep::Wait => assert!(secs < 900),
                RepairStep::AsUsual => assert!(secs > 900),
            }
        }
        // Also at the limit, and never after it. The end is logged once.
        assert_eq!(tries, vec![0, 300, 600, 900]);
        assert_eq!(over, vec![915]);
    }

    #[test]
    fn long_stop_repair_when_a_refresh_is_required() {
        // The supplier can't be asked: again with each pull, and without a limit, as usual.
        let mut repair = LongStopRepair::default();
        for secs in [0, 15, 30, 3600, 3615] {
            assert_eq!(required(&mut repair, secs), RepairStep::Try);
            assert!(!repair.said_no());
        }

        // It was asked, and nothing was changed.
        assert!(!repair.is_applied(&Ok(LongStopRefresh::Refused)));
        assert!(repair.said_no());
        assert_eq!(required(&mut repair, 3630), RepairStep::Wait);
        assert_eq!(required(&mut repair, 3914), RepairStep::Wait);
        assert_eq!(required(&mut repair, 3915), RepairStep::Try);
        assert!(!repair.said_no());

        // After the first purge the supplier refuses instead. The tries are counted together.
        let mut repair = LongStopRepair::default();
        assert_eq!(required(&mut repair, 500), RepairStep::Try);
        assert_eq!(refused(&mut repair, 515), RepairStep::Wait);
        assert_eq!(refused(&mut repair, 800), RepairStep::Try);
        assert_eq!(refused(&mut repair, 901), RepairStep::TimeOver);
        assert_eq!(refused(&mut repair, 916), RepairStep::AsUsual);
    }

    #[test]
    fn long_stop_repair_result() {
        let mut repair = LongStopRepair::default();
        assert!(repair.is_applied(&Ok(LongStopRefresh::Applied)));
        assert!(!repair.said_no());
        // Another supplier was faster.
        assert!(!repair.is_applied(&Ok(LongStopRefresh::NotNeeded)));
        assert!(!repair.said_no());
        assert!(!repair.is_applied(&Err(OperationError::InvalidState)));
        assert!(repair.said_no());
    }

    #[tokio::test]
    async fn long_stop_repair_request() {
        let (task_tx, mut task_rx) = broadcast::channel(2);

        for step in [RepairStep::AsUsual, RepairStep::TimeOver] {
            assert!(!run_step(step, &task_tx, PEER));
        }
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
