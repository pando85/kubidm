use super::*;
use crate::https::views::admin::example::{navbar, now, EVIL};
use kubidmd_lib::prelude::Uuid;

fn source() -> ServerStatusSource {
    ServerStatusSource {
        server_uuid: Uuid::from_u128(0x2f21),
        as_of: now(),
    }
}

fn place(state: BackupState) -> BackupDestinationStatus {
    BackupDestinationStatus {
        kind: BackupDestinationKind::Local,
        region: None,
        state,
        maybe_of_another_server: false,
        last_success: Some(now() - Duration::hours(3)),
        last_failure: None,
        verification: Some(BackupVerificationStatus {
            state: BackupVerificationState::Passed,
            last_success: Some(now() - Duration::days(3)),
            last_failure: None,
            last_error: None,
        }),
    }
}

fn sink(kind: AuditSinkKind, state: AuditSinkState) -> AuditSinkStatus {
    AuditSinkStatus {
        kind,
        state,
        delivered: 12,
        dropped: 0,
        failed: 0,
        last_delivered: Some(now() - Duration::minutes(5)),
        last_lost: None,
    }
}

fn partner(number: u32, state: ReplicationPartnerState) -> ReplicationPartnerStatus {
    ReplicationPartnerStatus {
        number,
        state,
        last_in_sync: Some(now() - Duration::seconds(10)),
    }
}

fn target(name: &str) -> ScimTargetHealth {
    ScimTargetHealth {
        uuid: Uuid::from_u128(0x2f32),
        name: name.to_string(),
        is_partly_hidden: false,
        enabled: Some(true),
        dry_run: false,
        last_success: Some(now() - Duration::minutes(1)),
        last_error: None,
        pending: Some(0),
        no_result_since: None,
        reconcile_interval: std::time::Duration::from_secs(3600),
    }
}

/// Everything is set up, works, and is known.
fn good() -> Reports {
    Reports {
        maintenance: MaintenanceState::Serving,
        database: DatabaseHealth::Healthy,
        replication: ServerReplicationStatus {
            source: source(),
            state: ServerReplicationState::Healthy,
            partners: Some(vec![partner(1, ReplicationPartnerState::InSync)]),
        },
        backup: ServerBackupStatus {
            source: source(),
            scheduled: true,
            next_run: Some(now() + Duration::hours(1)),
            next_verification: Some(now() + Duration::hours(2)),
            destinations: vec![place(BackupState::Ok)],
            wal_archive: Some(WalArchiveStatus {
                state: BackupState::Ok,
                last_success: Some(now() - Duration::minutes(5)),
                last_failure: None,
            }),
        },
        audit: ServerAuditStatus {
            source: source(),
            since: now() - Duration::days(1),
            queue_dropped: 0,
            queue_last_dropped: None,
            sinks: vec![sink(AuditSinkKind::Webhook, AuditSinkState::Delivering)],
        },
        scim: vec![target("wiki")],
    }
}

fn html(reports: &Reports) -> String {
    let page = ServerPage::new(reports);
    ServerView {
        navbar_ctx: navbar(Page::Server).say(|band| page.sentence(band)),
        page,
    }
    .render()
    .expect("render")
}

/// What to look at, with how bad it is.
fn todos(reports: &Reports) -> Vec<(Level, String)> {
    ServerPage::new(reports)
        .todos
        .into_iter()
        .map(|todo| (todo.level, todo.what))
        .collect()
}

/// The only thing to look at after `change`.
fn todo_after(change: impl FnOnce(&mut Reports)) -> (Level, String) {
    let mut reports = good();
    change(&mut reports);
    let mut todos = todos(&reports);
    assert_eq!(todos.len(), 1, "{todos:?}");
    todos.remove(0)
}

#[test]
fn a_server_that_works() {
    let page = html(&good());
    assert!(page.contains("This server knows of <b>no problem</b>"));
    for absent in [
        "not known.",
        "What to look at",
        "k-state bad",
        "k-state wait",
    ] {
        assert!(!page.contains(absent), "{absent}");
    }
    assert!(page.contains("00000000-0000-0000-0000-000000002f21"));
    assert!(page.contains("open this page on each"));
    assert!(page.contains("Last good one 3 hours ago (22 December 2026, 12:04 UTC)"));
    assert!(!page.contains("hx-post") && !page.contains("<form"));
}

#[test]
fn times_in_words() {
    let words = |passed| ago(now() - passed, now());
    assert!(words(Duration::seconds(59)).starts_with("less than a minute ago ("));
    assert!(words(Duration::seconds(60)).starts_with("1 minute ago"));
    assert!(words(Duration::minutes(119)).starts_with("1 hour ago"));
    assert!(words(Duration::hours(47)).starts_with("47 hours ago"));
    assert!(words(Duration::hours(48)).starts_with("2 days ago"));
    // Another server can have a clock that is a little ahead.
    assert!(words(Duration::minutes(-5)).starts_with("less than a minute ago"));
    assert_eq!(
        words(Duration::hours(-1)),
        "at a time in the future (22 December 2026, 16:04 UTC)"
    );
}

/// Nothing that is unknown is shown as good, and it is counted.
#[test]
fn what_is_not_known_is_said() {
    let mut reports = good();
    reports.replication.partners = Some(vec![partner(1, ReplicationPartnerState::Waiting)]);
    reports.backup.destinations = vec![BackupDestinationStatus {
        last_success: None,
        verification: None,
        ..place(BackupState::NoneKnown)
    }];
    reports.backup.next_verification = None;
    reports.backup.wal_archive = None;
    reports.audit.sinks = vec![
        sink(AuditSinkKind::Log, AuditSinkState::HandedOver),
        sink(AuditSinkKind::Otlp, AuditSinkState::HandedOver),
    ];
    reports.scim = vec![ScimTargetHealth {
        enabled: None,
        ..target("wiki")
    }];
    // Replication as a whole, the partner, the backup, the checks, and the two sinks.
    let page = ServerPage::new(&reports);
    assert_eq!(page.unknown, 6);
    assert!(page.todos.is_empty());
    let page = html(&reports);
    assert!(page.contains("no problem") && page.contains("6 things are not known."));
    assert!(page.contains("whether the log is kept"));
    // Only what is known to be good: the maintenance and the database.
    assert_eq!(page.matches("k-state ok").count(), 2);

    reports.replication.partners = Some(Vec::new());
    assert!(html(&reports).contains("Open this page on them."));
}

/// A state that a newer server could send is not good either.
#[test]
fn unknown_states_are_unknown() {
    let mut reports = good();
    reports.replication.state = ServerReplicationState::Unknown;
    reports.replication.partners = Some(vec![partner(1, ReplicationPartnerState::Unknown)]);
    let mut backup = place(BackupState::Unknown);
    if let Some(check) = backup.verification.as_mut() {
        check.state = BackupVerificationState::Unknown;
    }
    reports.backup.destinations = vec![backup];
    if let Some(archive) = reports.backup.wal_archive.as_mut() {
        archive.state = BackupState::Unknown;
    }
    reports.audit.sinks = vec![sink(AuditSinkKind::Unknown, AuditSinkState::Unknown)];
    assert_eq!(ServerPage::new(&reports).unknown, 6);
}

#[test]
fn a_single_server_without_anything_set_up() {
    let mut reports = good();
    reports.replication.state = ServerReplicationState::NotConfigured;
    reports.replication.partners = None;
    reports.backup.scheduled = false;
    reports.audit.sinks.clear();
    reports.scim.clear();
    assert_eq!(
        todos(&reports),
        [
            (Level::Warning, "Audit events are not kept".to_string()),
            (
                Level::Unknown,
                "This server makes no backups on its own".to_string()
            ),
        ]
    );
    let page = html(&reports);
    assert!(page.contains("<b>1 problem</b> on this server"));
    assert!(page.contains("One thing is not known."));
    assert!(page.contains("your account has no right to see them"));
}

#[test]
fn what_is_wrong_and_what_to_do() {
    use Level::{Bad, Warning};
    let backup = |state| {
        todo_after(|reports| {
            reports.backup.destinations = vec![BackupDestinationStatus {
                kind: BackupDestinationKind::S3Region,
                region: Some("west".to_string()),
                ..place(state)
            }];
        })
    };
    assert_eq!(
        backup(BackupState::Failed),
        (Bad, "The last backup in the S3 region west failed".into())
    );
    assert_eq!(
        backup(BackupState::Overdue),
        (Warning, "A backup in the S3 region west is missing".into())
    );

    let check = |state| {
        todo_after(|reports| {
            if let Some(check) = reports.backup.destinations[0].verification.as_mut() {
                check.state = state;
            }
        })
    };
    assert_eq!(
        check(BackupVerificationState::Failed),
        (
            Bad,
            "The newest backup in the backup directory can't be restored".into()
        )
    );
    assert_eq!(check(BackupVerificationState::CouldNotRun).0, Warning);
    assert_eq!(check(BackupVerificationState::Overdue).0, Warning);

    let archive = |state| {
        todo_after(|reports| {
            if let Some(archive) = reports.backup.wal_archive.as_mut() {
                archive.state = state;
            }
        })
    };
    assert_eq!(archive(BackupState::Failed).0, Bad);
    assert_eq!(archive(BackupState::Overdue).0, Warning);

    let maintenance = |state| todo_after(|reports| reports.maintenance = state);
    assert_eq!(maintenance(MaintenanceState::Failed).0, Bad);
    assert_eq!(maintenance(MaintenanceState::Fenced).0, Warning);
    let database = todo_after(|reports| reports.database = DatabaseHealth::Unhealthy);
    assert_eq!(database.0, Bad);
}

/// The partner tells what to do, so the line about all of them doesn't repeat it.
#[test]
fn a_partner_that_fails() {
    for (partner_state, state, what) in [
        (
            ReplicationPartnerState::Unreachable,
            ServerReplicationState::Degraded,
            "Partner 2 can't be reached",
        ),
        (
            ReplicationPartnerState::Failing,
            ServerReplicationState::Degraded,
            "Partner 2 answers, but every exchange with it fails",
        ),
        (
            ReplicationPartnerState::NotApplied,
            ServerReplicationState::Failed,
            "Partner 2 sends changes that this server can't apply",
        ),
        (
            ReplicationPartnerState::Behind,
            ServerReplicationState::Degraded,
            "Partner 2 doesn't hand over its changes",
        ),
        (
            ReplicationPartnerState::OtherDomain,
            ServerReplicationState::Degraded,
            "Partner 2 belongs to another domain",
        ),
        (
            ReplicationPartnerState::RefreshRequired,
            ServerReplicationState::RefreshRequired,
            "Partner 2 asks for this server to be refreshed",
        ),
    ] {
        let todo = todo_after(|reports| {
            reports.replication.state = state;
            reports.replication.partners = Some(vec![
                partner(1, ReplicationPartnerState::InSync),
                partner(2, partner_state),
            ]);
        });
        assert_eq!(todo, (Level::Bad, what.to_string()));
    }
    for (state, level) in [
        (ServerReplicationState::CatchingUp, Level::Warning),
        (ServerReplicationState::Refreshing, Level::Warning),
        (ServerReplicationState::Unknown, Level::Unknown),
    ] {
        assert_eq!(
            todo_after(|reports| reports.replication.state = state).0,
            level
        );
    }
}

#[test]
fn lost_audit_events_are_news_for_a_day() {
    let lost = |hours, state| {
        let mut reports = good();
        reports.audit.sinks = vec![AuditSinkStatus {
            dropped: 1,
            failed: 2,
            last_lost: Some(now() - Duration::hours(hours)),
            ..sink(AuditSinkKind::Webhook, state)
        }];
        assert!(html(&reports).contains("3 lost, the last"));
        todos(&reports)
    };
    let what = "Audit events to the webhook got lost".to_string();
    assert_eq!(
        lost(1, AuditSinkState::Delivering),
        [(Level::Warning, what.clone())]
    );
    assert!(lost(25, AuditSinkState::Delivering).is_empty());
    // Not over: it doesn't matter when the last event was.
    assert_eq!(lost(25, AuditSinkState::Losing), [(Level::Bad, what)]);

    let queue = todo_after(|reports| {
        reports.audit.queue_dropped = 5;
        reports.audit.queue_last_dropped = Some(now());
    });
    assert_eq!(queue.0, Level::Warning);
}

#[test]
fn scim_targets() {
    let state = |target: ScimTargetHealth| {
        todos(&Reports {
            scim: vec![target],
            ..good()
        })
    };
    let failed = ScimTargetHealth {
        last_error: Some("HTTP 401".to_string()),
        pending: Some(2),
        ..target("wiki")
    };
    assert_eq!(state(failed.clone())[0].0, Level::Bad);
    let page = html(&Reports {
        scim: vec![failed.clone()],
        ..good()
    });
    assert!(page.contains("The error: HTTP 401") && page.contains("2 changes not sent yet"));
    assert!(page.contains("kubidm system scim-target status wiki"));
    assert!(
        page.contains("href=\"/ui/admin/scim_target/00000000-0000-0000-0000-000000002f32/view\"")
    );

    // Nobody waits for a target that is off.
    let off = ScimTargetHealth {
        enabled: Some(false),
        ..failed
    };
    assert!(state(off).is_empty());
    let never = ScimTargetHealth {
        last_success: None,
        pending: None,
        ..target("wiki")
    };
    assert_eq!(state(never)[0].0, Level::Unknown);
    let last_success = |minutes| {
        state(ScimTargetHealth {
            last_success: Some(now() - Duration::minutes(minutes)),
            ..target("wiki")
        })
    };
    // Just switched on: the error is of the time before, and it is not up to date either.
    let switched = |minutes| ScimTargetHealth {
        pending: None,
        no_result_since: Some(now() - Duration::minutes(minutes)),
        ..target("wiki")
    };
    let line_of = |target: ScimTargetHealth| {
        let line = scim_line(&target, now());
        (line.label.class, line.label.words)
    };
    for last_error in [None, Some("HTTP 401".to_string())] {
        let starting = ScimTargetHealth {
            last_error,
            ..switched(1)
        };
        assert_eq!(line_of(starting.clone()), ("", "No result yet".to_string()));
        assert!(state(starting).is_empty());
    }
    // That takes too long.
    assert_eq!(state(switched(6))[0].0, Level::Warning);
    let failing = ScimTargetHealth {
        last_error: Some("HTTP 401".to_string()),
        ..switched(6)
    };
    assert_eq!(state(failing)[0].0, Level::Bad);
    // One that sends and never had a run may lack the configuration.
    let first = ScimTargetHealth {
        last_success: None,
        ..switched(1)
    };
    assert_eq!(state(first.clone())[0].0, Level::Unknown);
    let trial = ScimTargetHealth {
        dry_run: true,
        ..first
    };
    assert!(state(trial).is_empty());

    assert!(last_success(125).is_empty());
    assert_eq!(last_success(126)[0].0, Level::Warning);
}

#[test]
fn the_worst_comes_first_and_names_are_text() {
    let mut reports = good();
    reports.maintenance = MaintenanceState::Fenced;
    reports.scim = vec![ScimTargetHealth {
        last_error: Some(EVIL.to_string()),
        ..target(EVIL)
    }];
    reports.backup.destinations = vec![BackupDestinationStatus {
        kind: BackupDestinationKind::S3Region,
        region: Some(EVIL.to_string()),
        ..place(BackupState::Failed)
    }];
    let levels: Vec<Level> = todos(&reports)
        .into_iter()
        .map(|(level, _)| level)
        .collect();
    assert_eq!(levels, [Level::Bad, Level::Bad, Level::Warning]);
    let page = html(&reports);
    assert!(page.contains("<b>3 problems</b> on this server"));
    assert!(!page.contains("<script>alert(1)"));
}

/// What the reader may not see is not taken for "there is none".
#[test]
fn a_target_that_is_partly_hidden() {
    let show = |target: ScimTargetHealth| {
        let line = scim_line(&target, now());
        (line.label.class, line.label.words)
    };
    let hidden = ScimTargetHealth {
        is_partly_hidden: true,
        ..target("wiki")
    };
    let unknown = ("unknown", "Can't be shown to you".to_string());
    assert_eq!(show(hidden.clone()), unknown);
    assert_eq!(
        show(ScimTargetHealth {
            enabled: None,
            ..hidden.clone()
        }),
        unknown
    );
    // An error that they may see is one.
    let failed = ScimTargetHealth {
        last_error: Some("HTTP 401".to_string()),
        ..hidden
    };
    assert_eq!(show(failed).0, "bad");
}

#[test]
fn times_in_the_future_are_not_good() {
    let later = Some(now() + Duration::days(30));
    let todo = todo_after(|reports| {
        reports.backup.destinations = vec![BackupDestinationStatus {
            last_success: later,
            ..place(BackupState::Unknown)
        }];
    });
    assert_eq!(
        todo,
        (
            Level::Unknown,
            "The last backup in the backup directory has a time in the future".to_string()
        )
    );
    let line = backup_line(
        &BackupDestinationStatus {
            last_success: later,
            last_failure: Some(now() - Duration::hours(1)),
            ..place(BackupState::Unknown)
        },
        now(),
    );
    assert!(line.details[1].starts_with("Failed 1 hour ago"));
    let line = scim_line(
        &ScimTargetHealth {
            last_success: later,
            ..target("wiki")
        },
        now(),
    );
    assert!(line.is_unknown());
}

#[test]
fn a_backup_of_another_server_is_not_taken_for_a_good_one() {
    let line = backup_line(
        &BackupDestinationStatus {
            maybe_of_another_server: true,
            ..place(BackupState::Unknown)
        },
        now(),
    );
    assert!(line.is_unknown());
    assert_eq!(line.label.words, "There is one, maybe of another server");
}

/// The log can be set to leave out the line with the numbers.
#[test]
fn partner_numbers_can_be_found_without_the_log() {
    let page = html(&good());
    assert!(page.contains("alphabetical order of their addresses"));
    assert!(page.contains("level info"));
}
