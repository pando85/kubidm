//! Kubidm: "This server", the state of the server that answers, for the people who operate it. What is
//! wrong comes first, with what to do about it. What the server can't tell is said, and never
//! passes for good. The page changes nothing.

use super::shared::{count, Visit};
use crate::{
    actors::server_status::OperatedServer,
    https::views::{
        band::Band,
        navbar::{NavbarCtx, Page},
        requests::{at, Label},
        Urls,
    },
};
use askama::Template;
use askama_web::WebTemplate;
use axum::response::Response;
use kubidm_proto::v1::{
    AuditSinkKind, AuditSinkState, AuditSinkStatus, BackupDestinationKind, BackupDestinationStatus,
    BackupState, BackupVerificationState, BackupVerificationStatus, ReplicationPartnerState,
    ReplicationPartnerStatus, ServerAuditStatus, ServerBackupStatus, ServerReplicationState,
    ServerReplicationStatus, ServerStatusSource, WalArchiveStatus,
};
use kubidmd_lib::{
    maintenance::{maintenance_state, MaintenanceState},
    prelude::duration_from_epoch_now,
    server::scim_provisioning::ScimTargetHealth,
    status::{tracker_now, DatabaseHealth},
};
use time::{Duration, OffsetDateTime};

/// Lost audit events are something to look at for this long.
const LOSS_IS_NEWS: Duration = Duration::DAY;
/// How late a run of a SCIM target may be, besides two intervals.
const SCIM_GRACE: Duration = Duration::minutes(5);
/// A time that is this much ahead shows that a clock was wrong.
const CLOCK_TOLERANCE: Duration = Duration::minutes(5);

fn is_in_the_future(time: OffsetDateTime, now: OffsetDateTime) -> bool {
    time - now > CLOCK_TOLERANCE
}

/// "3 hours ago (22 December 2026, 12:04 UTC)"
pub(super) fn ago(time: OffsetDateTime, now: OffsetDateTime) -> String {
    if is_in_the_future(time, now) {
        return format!("at a time in the future ({})", at(time));
    }
    let passed = usize::try_from((now - time).whole_seconds()).unwrap_or(0);
    let words = match passed {
        0..60 => "less than a minute".to_string(),
        60..3600 => count(passed / 60, "minute", "minutes"),
        3600..172_800 => count(passed / 3600, "hour", "hours"),
        _ => count(passed / 86_400, "day", "days"),
    };
    format!("{words} ago ({})", at(time))
}

/// A guide in the book.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Guide {
    Audit,
    Backup,
    Health,
    Maintenance,
    Replication,
    Scim,
}

impl Guide {
    pub(super) fn title(self) -> &'static str {
        match self {
            Guide::Audit => "Guide: audit events get lost",
            Guide::Backup => "Guide: backups fail",
            Guide::Health => "Guide: health of a server",
            Guide::Maintenance => "Guide: maintenance",
            Guide::Replication => "Guide: replication",
            Guide::Scim => "Guide: a SCIM target fails",
        }
    }

    pub(super) fn address(self) -> String {
        let page = match self {
            Guide::Audit => "audit_sink_down",
            Guide::Backup => "backup_failing",
            Guide::Health => "health_and_metrics",
            Guide::Maintenance => "maintenance",
            Guide::Replication => "replication",
            Guide::Scim => "scim_target_failing",
        };
        format!("https://pando85.github.io/kubidm/master/runbooks/{page}.html")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Level {
    /// Something is lost, or will be in an accident.
    Bad,
    /// Not as it should be, but it may end on its own.
    Warning,
    /// The server can't tell, and somebody should find out.
    Unknown,
}

impl Level {
    /// The class of the box and of the state, see `kit/state.html`.
    pub(super) fn class(self) -> &'static str {
        match self {
            Level::Bad => "bad",
            Level::Warning => "wait",
            Level::Unknown => "unknown",
        }
    }
}

/// Something to look at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Todo {
    pub(super) level: Level,
    pub(super) what: String,
    /// What to do.
    pub(super) next: String,
    /// To run on the server.
    pub(super) command: Option<String>,
    /// The page of the SCIM target that this is about.
    pub(super) target: Option<String>,
    pub(super) guide: Guide,
}

impl Todo {
    fn new(level: Level, guide: Guide, what: impl Into<String>, next: impl Into<String>) -> Self {
        Todo {
            level,
            what: what.into(),
            next: next.into(),
            command: None,
            target: None,
            guide,
        }
    }

    fn command(mut self, command: impl Into<String>) -> Self {
        self.command = Some(command.into());
        self
    }
}

/// The state of one thing.
pub(super) struct Line {
    title: String,
    pub(super) label: Label,
    details: Vec<String>,
    pub(super) todo: Option<Todo>,
}

impl Line {
    fn new(title: impl Into<String>, class: &'static str, words: impl Into<String>) -> Self {
        Line {
            title: title.into(),
            label: Label::new(class, words),
            details: Vec::new(),
            todo: None,
        }
    }

    fn ok(title: impl Into<String>, words: impl Into<String>) -> Self {
        Self::new(title, "ok", words)
    }

    fn unknown(title: impl Into<String>, words: impl Into<String>) -> Self {
        Self::new(title, Level::Unknown.class(), words)
    }

    /// Something to look at, in the colour of it.
    fn todo(title: impl Into<String>, words: impl Into<String>, todo: Todo) -> Self {
        Line {
            todo: Some(todo),
            ..Self::new(title, "", words)
        }
        .coloured()
    }

    fn coloured(mut self) -> Self {
        if let Some(todo) = &self.todo {
            self.label.class = todo.level.class();
        }
        self
    }

    fn detail(mut self, detail: impl Into<String>) -> Self {
        self.details.push(detail.into());
        self
    }

    pub(super) fn is_unknown(&self) -> bool {
        self.label.class == Level::Unknown.class()
    }
}

struct Section {
    title: &'static str,
    /// What this server can't see about it, or where to find more.
    about: &'static str,
    lines: Vec<Line>,
}

fn maintenance_line(state: MaintenanceState) -> Line {
    const TITLE: &str = "Maintenance";
    let words = match state {
        MaintenanceState::Serving => return Line::ok(TITLE, "None, the server is in service"),
        MaintenanceState::Draining => "Waits for changes to end",
        MaintenanceState::Fenced => "Takes no changes",
        MaintenanceState::Maintenance => "Maintenance is running",
        MaintenanceState::Recovering => "Gets the changes of a partner",
        MaintenanceState::Failed => "A step failed",
    };
    let (level, what) = if state == MaintenanceState::Failed {
        (Level::Bad, "Maintenance of this server failed")
    } else {
        (
            Level::Warning,
            "This server is out of service for maintenance",
        )
    };
    let todo = Todo::new(
        level,
        Guide::Maintenance,
        what,
        "Until it ends, nobody can sign in here or change anything. If nobody works on it, ask the server what it waits for, and end it.",
    )
    .command("kubidmd maintenance status");
    Line::todo(TITLE, words, todo)
}

fn database_line(health: DatabaseHealth) -> Line {
    const TITLE: &str = "Database";
    match health {
        DatabaseHealth::Healthy => Line::ok(TITLE, "No failed write or check is known"),
        DatabaseHealth::Unhealthy => Line::todo(
            TITLE,
            "A write or a check failed",
            Todo::new(
                Level::Bad,
                Guide::Health,
                "The database of this server failed a write or a check",
                "The log of the server says what failed. Look at the disk first: it may be full or broken. Don't delete older backups until this is solved.",
            ),
        ),
    }
}

fn replication_line(status: &ServerReplicationStatus) -> Line {
    const TITLE: &str = "All partners";
    let partners = status.partners.as_deref().unwrap_or_default();
    let is_waiting = partners
        .iter()
        .any(|partner| partner.state == ReplicationPartnerState::Waiting);
    match status.state {
        ServerReplicationState::NotConfigured => Line::new("Replication", "", "Not set up")
            .detail("That is fine if this is the only server."),
        ServerReplicationState::Healthy if partners.is_empty() => {
            Line::unknown(TITLE, "Not known").detail(
                "This server gets no changes from others, so it can't tell whether others have its changes. Open this page on them.",
            )
        }
        ServerReplicationState::Healthy if is_waiting => Line::unknown(TITLE, "Not known yet")
            .detail("This server started a short time ago. Open the page again in a minute."),
        ServerReplicationState::Healthy => {
            Line::ok(TITLE, "This server has their recent changes")
        }
        ServerReplicationState::Degraded => {
            Line::new(TITLE, Level::Warning.class(), "Changes are missing here")
        }
        ServerReplicationState::RefreshRequired => {
            Line::new(TITLE, Level::Bad.class(), "This server must be refreshed")
        }
        ServerReplicationState::CatchingUp => Line::todo(
            TITLE,
            "Waits for its first copy",
            Todo::new(
                Level::Warning,
                Guide::Replication,
                "This server waits for its first copy of the directory",
                "Check that the partner that it gets the copy from is running and can be reached from here.",
            ),
        ),
        ServerReplicationState::Refreshing => Line::todo(
            TITLE,
            "The content is being replaced",
            Todo::new(
                Level::Warning,
                Guide::Replication,
                "The content of this server is being replaced with that of a partner",
                "Wait until it ends. Until then, this server may be out of service.",
            ),
        ),
        // The partner says what to do.
        ServerReplicationState::Failed => {
            Line::new(TITLE, Level::Bad.class(), "Changes can't be applied")
        }
        ServerReplicationState::Unknown => Line::todo(
            TITLE,
            "Not known",
            Todo::new(
                Level::Unknown,
                Guide::Replication,
                "This server can't tell whether replication works",
                "Look for errors in the log of the server.",
            ),
        ),
    }
}

fn partner_line(partner: &ReplicationPartnerStatus, now: OffsetDateTime) -> Line {
    let title = format!("Partner {}", partner.number);
    let bad = |what: &str, next: &str| {
        Todo::new(
            Level::Bad,
            Guide::Replication,
            format!("{title} {what}"),
            next,
        )
    };
    let line = match partner.state {
        ReplicationPartnerState::InSync => Line::ok(&title, "Its recent changes are here"),
        ReplicationPartnerState::Waiting => Line::unknown(&title, "Not heard from it yet"),
        ReplicationPartnerState::Unreachable => Line::todo(
            &title,
            "Can't be reached",
            bad(
                "can't be reached",
                "What was changed there is missing here, also access that was taken away. Check that it is running, its name, and the network between the two servers.",
            ),
        ),
        ReplicationPartnerState::Failing => Line::todo(
            &title,
            "Answers, but every exchange fails",
            bad(
                "answers, but every exchange with it fails",
                "What was changed there is missing here, also access that was taken away. The log of this server says why. Often a replication certificate has expired.",
            )
            .command("kubidmd show-replication-certificate-metadata"),
        ),
        ReplicationPartnerState::NotApplied => Line::todo(
            &title,
            "Its changes can't be applied",
            bad(
                "sends changes that this server can't apply",
                "What was changed there is missing here, also access that was taken away. The log of this server says why. Before you replace the content of one of the two servers, find out which of them has the right content.",
            ),
        ),
        ReplicationPartnerState::Behind => Line::todo(
            &title,
            "Doesn't hand over its changes",
            bad(
                "doesn't hand over its changes",
                "One of the two servers is outdated: it was off or cut off for more than 7 days, or was restored from an old backup. First find out which one: look when each of them was off or cut off, and which one lacks a recent change, such as a person who was added or deleted. Then refresh the outdated one from the other. This deletes everything on the server that is refreshed, and the wrong way round it brings deleted accounts back.",
            ),
        ),
        ReplicationPartnerState::RefreshRequired => Line::todo(
            &title,
            "Asks for this server to be refreshed",
            bad(
                "asks for this server to be refreshed",
                "This server was away for too long. Its content has to be replaced with that of a partner. Changes that were only made here get lost, so first find out which server has the right content.",
            ),
        ),
        ReplicationPartnerState::OtherDomain => Line::todo(
            &title,
            "Belongs to another domain",
            bad(
                "belongs to another domain",
                "This doesn't end on its own. One of the two servers was probably set up anew. Find out which of them has the right content before you replace anything.",
            ),
        ),
        ReplicationPartnerState::Unknown => Line::unknown(&title, "Not known"),
    };
    line.detail(partner.last_in_sync.map_or_else(
        || "Never had all its changes since this server started".to_string(),
        |time| format!("Had all its changes {}", ago(time, now)),
    ))
}

/// "in S3", and the title of the line.
fn backup_place(place: &BackupDestinationStatus) -> (String, String) {
    match (place.kind, place.region.as_deref()) {
        (BackupDestinationKind::Local, _) => {
            ("Backup directory".into(), "in the backup directory".into())
        }
        (BackupDestinationKind::S3Region, Some(region)) => (
            format!("S3 region {region}"),
            format!("in the S3 region {region}"),
        ),
        (BackupDestinationKind::S3 | BackupDestinationKind::S3Region, _) => {
            ("S3".into(), "in S3".into())
        }
        (BackupDestinationKind::Unknown, _) => ("Another place".into(), "in another place".into()),
    }
}

fn last_good(time: Option<OffsetDateTime>, now: OffsetDateTime) -> String {
    time.map_or_else(
        || "No good one is known".to_string(),
        |time| format!("Last good one {}", ago(time, now)),
    )
}

fn backup_line(place: &BackupDestinationStatus, now: OffsetDateTime) -> Line {
    let (title, place_words) = backup_place(place);
    let line = match place.state {
        BackupState::Ok => Line::ok(title, "The last backup worked"),
        BackupState::NoneKnown => Line::unknown(title, "No backup is known yet"),
        BackupState::Unknown
            if place
                .last_success
                .is_some_and(|time| is_in_the_future(time, now)) =>
        {
            Line::todo(
                title,
                "Not known",
                Todo::new(
                    Level::Unknown,
                    Guide::Backup,
                    format!("The last backup {place_words} has a time in the future"),
                    "A clock was wrong, or is wrong now. Until the next backup, this server can't tell whether one is missing. Check the clock of the server, and that there are recent backups.",
                ),
            )
        }
        BackupState::Unknown if place.maybe_of_another_server => {
            Line::unknown(title, "There is one, maybe of another server").detail(
                "This server found it when it started, and knows of none that it made itself. It can tell after its next backup.",
            )
        }
        BackupState::Unknown => Line::unknown(title, "Not known"),
        BackupState::Failed => Line::todo(
            title,
            "The last backup failed",
            Todo::new(
                Level::Bad,
                Guide::Backup,
                format!("The last backup {place_words} failed"),
                "After an accident you would lose everything since the last good backup. The log of the server says why it failed: often the disk is full, or an access key has expired.",
            ),
        ),
        BackupState::Overdue => Line::todo(
            title,
            "A backup is missing",
            Todo::new(
                Level::Warning,
                Guide::Backup,
                format!("A backup {place_words} is missing"),
                "By the schedule, there should be a newer one. The server may have been off at that time, or the backup takes very long. The log of the server tells.",
            ),
        ),
    };
    let line = if place.state == BackupState::NoneKnown {
        line
    } else {
        line.detail(last_good(place.last_success, now))
    };
    match place.last_failure {
        // While the time of the last good one can't be trusted, a failure may be newer.
        Some(time) if matches!(place.state, BackupState::Failed | BackupState::Unknown) => {
            line.detail(format!("Failed {}", ago(time, now)))
        }
        _ => line,
    }
}

fn verification_line(
    place: &BackupDestinationStatus,
    check: &BackupVerificationStatus,
    now: OffsetDateTime,
) -> Line {
    let (title, place_words) = backup_place(place);
    let title = format!("{title}, check");
    let line = match check.state {
        BackupVerificationState::Passed => Line::ok(title, "The checked backup can be restored"),
        BackupVerificationState::NoneKnown => Line::unknown(title, "No check is known yet"),
        BackupVerificationState::Unknown => Line::unknown(title, "Not known"),
        BackupVerificationState::Failed => Line::todo(
            title,
            "The checked backup can't be restored",
            Todo::new(
                Level::Bad,
                Guide::Backup,
                format!("The newest backup {place_words} can't be restored"),
                "Don't rely on it, and keep the older ones. The log of the server says what is wrong with it. Then make a new backup and check that one.",
            ),
        ),
        BackupVerificationState::CouldNotRun => Line::todo(
            title,
            "The check could not run",
            Todo::new(
                Level::Warning,
                Guide::Backup,
                format!("The backups {place_words} could not be checked"),
                "It is not known whether the newest one can be restored. The check needs free space of twice the size of the database. The log of the server says what was missing.",
            ),
        ),
        BackupVerificationState::Overdue => Line::todo(
            title,
            "A check is missing",
            Todo::new(
                Level::Warning,
                Guide::Backup,
                format!("The backups {place_words} were not checked on time"),
                "It is not known whether the newest one can be restored. The log of the server tells whether the check is still running.",
            ),
        ),
    };
    let last = [check.last_failure, check.last_error]
        .into_iter()
        .max()
        .flatten();
    if check.state == BackupVerificationState::NoneKnown {
        return line;
    }
    let line = line.detail(check.last_success.map_or_else(
        || "No good check is known".to_string(),
        |time| format!("Last good check {}", ago(time, now)),
    ));
    match last {
        Some(time) if line.todo.is_some() && Some(time) > check.last_success => {
            line.detail(format!("Failed {}", ago(time, now)))
        }
        _ => line,
    }
}

fn archive_line(archive: &WalArchiveStatus, now: OffsetDateTime) -> Line {
    const TITLE: &str = "Archive of changes";
    let todo = |level| {
        Todo::new(
            level,
            Guide::Backup,
            "Changes are not archived",
            "After an accident you would lose the changes since the last time that it worked. The log of the server says why.",
        )
    };
    match archive.state {
        BackupState::Ok => Line::ok(TITLE, "Up to date"),
        BackupState::NoneKnown => Line::unknown(TITLE, "Not known yet"),
        BackupState::Unknown => Line::unknown(TITLE, "Not known"),
        BackupState::Failed => Line::todo(TITLE, "The last time failed", todo(Level::Bad)),
        BackupState::Overdue => Line::todo(TITLE, "Late", todo(Level::Warning)),
    }
    .detail(archive.last_success.map_or_else(
        || "It is not known to have worked".to_string(),
        |time| format!("Last worked {}", ago(time, now)),
    ))
}

fn backup_section(status: &ServerBackupStatus, now: OffsetDateTime) -> Section {
    let mut lines = Vec::new();
    if status.scheduled {
        lines.push(match status.next_run {
            Some(next) => Line::new("Next backup", "", at(next)),
            None => Line::unknown("Next backup", "None is planned"),
        });
        for place in &status.destinations {
            lines.push(backup_line(place, now));
            if let Some(check) = &place.verification {
                lines.push(verification_line(place, check, now));
            }
        }
        if status.next_verification.is_none() {
            lines.push(Line::unknown("Checks", "Not set up").detail(
                "It is not known whether the backups can be restored. With verify_schedule in the configuration, the server restores the newest one as a test.",
            ));
        }
        lines.extend(
            status
                .wal_archive
                .iter()
                .map(|archive| archive_line(archive, now)),
        );
    } else {
        lines.push(Line::todo(
            "Backups",
            "None by this server",
            Todo::new(
                Level::Unknown,
                Guide::Backup,
                "This server makes no backups on its own",
                "If another server or another tool makes them, check them there, as this page can't see them. If nothing does, set up online_backup in the configuration.",
            ),
        ));
    }
    Section {
        title: "Backups",
        about: "Only the scheduled backups of this server. It can't see those that other servers, other tools or people make.",
        lines,
    }
}

fn sink_line(sink: &AuditSinkStatus, now: OffsetDateTime) -> Line {
    let (title, sink_words) = match sink.kind {
        AuditSinkKind::Log => ("Log of the server", "the log of the server"),
        AuditSinkKind::Json => ("JSON lines", "the JSON lines"),
        AuditSinkKind::Otlp => ("OpenTelemetry", "OpenTelemetry"),
        AuditSinkKind::Webhook => ("Webhook", "the webhook"),
        AuditSinkKind::Unknown => ("Another place", "another place"),
    };
    let lost = usize::try_from(sink.dropped.saturating_add(sink.failed)).unwrap_or(usize::MAX);
    let lost_words = |level| {
        Todo::new(
            level,
            Guide::Audit,
            format!("Audit events to {sink_words} got lost"),
            "They are not sent again. The log of the server says why, and has the events too unless that was switched off.",
        )
    };
    let is_news = sink.last_lost.is_some_and(|lost| now - lost < LOSS_IS_NEWS);
    let line = match sink.state {
        AuditSinkState::Losing => Line::todo(title, "Events get lost", lost_words(Level::Bad)),
        _ if is_news => Line::todo(title, "Works again", lost_words(Level::Warning)),
        AuditSinkState::Delivering => Line::ok(title, "The last events arrived"),
        AuditSinkState::HandedOver => {
            Line::unknown(title, "Handed over").detail(if sink.kind == AuditSinkKind::Log {
                "This server can't tell whether the log is kept."
            } else {
                "This server is not told whether the events arrive. Check there."
            })
        }
        AuditSinkState::NoEventsYet => Line::unknown(title, "No events yet"),
        AuditSinkState::Unknown => Line::unknown(title, "Not known"),
    };
    let delivered = usize::try_from(sink.delivered).unwrap_or(usize::MAX);
    let line = match sink.last_delivered {
        Some(time) => line.detail(format!(
            "{}, the last {}",
            count(delivered, "event", "events"),
            ago(time, now)
        )),
        None => line,
    };
    match sink.last_lost {
        Some(time) if lost > 0 => line.detail(format!("{lost} lost, the last {}", ago(time, now))),
        Some(time) => line.detail(format!("Some may be lost since {}", ago(time, now))),
        None => line,
    }
}

fn audit_section(status: &ServerAuditStatus, now: OffsetDateTime) -> Section {
    let mut lines: Vec<Line> = status
        .sinks
        .iter()
        .map(|sink| sink_line(sink, now))
        .collect();
    if lines.is_empty() {
        lines.push(Line::todo(
            "Audit events",
            "Not kept",
            Todo::new(
                Level::Warning,
                Guide::Audit,
                "Audit events are not kept",
                "Nobody can find out later who signed in or changed something. Set up a place for them under audit in the configuration.",
            ),
        ));
    }
    if let Some(last) = status.queue_last_dropped {
        let words = format!(
            "{} lost",
            count(
                usize::try_from(status.queue_dropped).unwrap_or(usize::MAX),
                "event",
                "events"
            )
        );
        let line = if now - last < LOSS_IS_NEWS {
            let todo = Todo::new(
                Level::Warning,
                Guide::Audit,
                "There were too many audit events at once",
                "Some are not recorded anywhere. Look for a client that signs in again and again, or for a server that has too much to do.",
            );
            Line::todo("Too many at once", words, todo)
        } else {
            Line::new("Too many at once", "", words)
        };
        lines.push(line.detail(format!("The last {}", ago(last, now))));
    }
    Section {
        title: "Audit events",
        about: "Where this server sends them. The numbers count from its last start.",
        lines,
    }
}

/// The page of the target uses the state and what to do about it too.
pub(super) fn scim_line(target: &ScimTargetHealth, now: OffsetDateTime) -> Line {
    let name = &target.name;
    let guide = |level, what: String, next: &str| Todo {
        target: Some(super::scim_target::path_of(&target.uuid)),
        ..Todo::new(level, Guide::Scim, what, next)
            .command(format!("kubidm system scim-target status {name}"))
    };
    let allowed = Duration::try_from(target.reconcile_interval)
        .unwrap_or(Duration::MAX)
        .saturating_mul(2)
        .saturating_add(SCIM_GRACE);
    let pending = target.pending.map_or(0, |pending| pending as usize);
    // What is known is of the time before it was switched. One that sends and never had a run gets the
    // hint about the configuration at once.
    let is_starting = target
        .no_result_since
        .is_some_and(|since| now - since <= SCIM_GRACE)
        && (target.dry_run || target.last_success.is_some() || target.last_error.is_some());
    let line = match (target.enabled, &target.last_error, target.last_success) {
        (Some(false), _, _) => Line::new(name, "off", "Switched off"),
        (Some(true), None, _) | (None, _, _) if target.is_partly_hidden => {
            Line::unknown(name, "Can't be shown to you").detail(
                "Your account may see this target, but not whether it works. Ask somebody who manages the SCIM targets.",
            )
        }
        (None, _, _) => Line::new(name, "off", "Not switched on"),
        (Some(true), _, _) if is_starting => Line::new(name, "", "No result yet"),
        (Some(true), Some(error), _) => Line::todo(
            name,
            "The last run failed",
            guide(
                Level::Bad,
                format!("The SCIM target {name} doesn't get changes"),
                "People who left may still have access there. The server tries again on its own, but a wrong address or token has to be corrected.",
            ),
        )
        .detail(format!("The error: {error}")),
        (Some(true), None, None) => Line::todo(
            name,
            "No run is known",
            guide(
                Level::Unknown,
                format!("It is not known whether the SCIM target {name} gets changes"),
                "It never had a run. One server, and only one, needs scim_provisioning_node in its configuration.",
            ),
        ),
        (Some(true), None, Some(last)) if is_in_the_future(last, now) => {
            Line::unknown(name, "Not known").detail(
                "A clock was wrong, or is wrong now, so it can't be told whether a run is missing.",
            )
        }
        (Some(true), None, Some(last))
            if now - last > allowed || target.no_result_since.is_some() =>
        {
            Line::todo(
                name,
                "No recent run",
                guide(
                    Level::Warning,
                    format!("The SCIM target {name} had no run for a while"),
                    "People who left may still have access there. Check that the server with scim_provisioning_node in its configuration is running, and that this server has its changes.",
                ),
            )
        }
        (Some(true), None, Some(_)) if target.dry_run => {
            Line::new(name, "", "Trial, sends nothing")
        }
        (Some(true), None, Some(_)) if pending > 0 => {
            Line::new(name, Level::Warning.class(), "Changes are on their way")
        }
        (Some(true), None, Some(_)) => Line::ok(name, "Up to date"),
    };
    let line = match target.last_success {
        Some(time) => line.detail(format!("Last good run {}", ago(time, now))),
        None => line,
    };
    if pending > 0 {
        line.detail(format!(
            "{} not sent yet",
            count(pending, "change", "changes")
        ))
    } else {
        line
    }
}

fn scim_section(targets: &[ScimTargetHealth], now: OffsetDateTime) -> Section {
    let mut lines: Vec<Line> = targets
        .iter()
        .map(|target| scim_line(target, now))
        .collect();
    if lines.is_empty() {
        lines.push(
            Line::new("SCIM targets", "", "None that you can see")
                .detail("There are none, or your account has no right to see them."),
        );
    }
    Section {
        title: "SCIM targets",
        about: "Other systems that get people and groups from here. One of your servers does that, and writes the result into the directory.",
        lines,
    }
}

/// What the page is made of.
struct Reports {
    maintenance: MaintenanceState,
    database: DatabaseHealth,
    replication: ServerReplicationStatus,
    backup: ServerBackupStatus,
    audit: ServerAuditStatus,
    scim: Vec<ScimTargetHealth>,
}

struct ServerPage {
    source: ServerStatusSource,
    /// The worst first.
    todos: Vec<Todo>,
    sections: Vec<Section>,
    /// How many lines say that something is not known.
    unknown: usize,
}

impl ServerPage {
    fn new(reports: &Reports) -> Self {
        let source = reports.replication.source.clone();
        let now = source.as_of;
        let partners = reports.replication.partners.iter().flatten();
        let sections = vec![
            Section {
                title: "Service",
                about: "",
                lines: vec![
                    maintenance_line(reports.maintenance),
                    database_line(reports.database),
                ],
            },
            Section {
                title: "Replication",
                about: "The servers that this one gets changes from. Their numbers follow the alphabetical order of their addresses in the configuration of this server. Its log also says which is which when it starts, unless it leaves out lines of the level info: look for “Replication partner”.",
                lines: [replication_line(&reports.replication)]
                    .into_iter()
                    .chain(partners.map(|partner| partner_line(partner, now)))
                    .collect(),
            },
            backup_section(&reports.backup, now),
            audit_section(&reports.audit, now),
            scim_section(&reports.scim, now),
        ];
        let lines = || sections.iter().flat_map(|section| &section.lines);
        let mut todos: Vec<Todo> = lines().filter_map(|line| line.todo.clone()).collect();
        todos.sort_by_key(|todo| todo.level);
        ServerPage {
            source,
            todos,
            unknown: lines().filter(|line| line.is_unknown()).count(),
            sections,
        }
    }

    fn sentence(&self, band: Band) -> Band {
        let wrong = self
            .todos
            .iter()
            .filter(|todo| todo.level != Level::Unknown)
            .count();
        let band = match wrong {
            0 => band.text("This server knows of ").strong("no problem"),
            1 => band.strong("1 problem").text(" on this server"),
            wrong => band
                .strong(format!("{wrong} problems"))
                .text(" on this server"),
        };
        match self.unknown {
            0 => band,
            1 => band.note("One thing is not known."),
            unknown => band.note(format!("{unknown} things are not known.")),
        }
    }

    fn as_of(&self) -> String {
        at(self.source.as_of)
    }
}

pub(crate) async fn view(visit: Visit) -> Result<Response, Response> {
    use axum::response::IntoResponse;

    let OperatedServer { uuid, scim } = visit
        .state
        .qe_r_ref
        .handle_server_page(visit.auth.clone(), visit.kopid.eventid)
        .await
        .map_err(|err| visit.error(err))?;
    let now = duration_from_epoch_now();
    let status = &visit.state.server_status;
    let page = ServerPage::new(&Reports {
        maintenance: maintenance_state(),
        database: visit.state.status_ref.get_tracker().get_database_health(),
        replication: status.replication(uuid, now, tracker_now()),
        backup: status.backup(uuid, now),
        audit: status.audit(uuid, now),
        scim,
    });
    let navbar_ctx = visit
        .navbar(Page::Server)
        .await
        .say(|band| page.sentence(band));
    Ok(ServerView { navbar_ctx, page }.into_response())
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/server.html")]
struct ServerView {
    navbar_ctx: NavbarCtx,
    page: ServerPage,
}

#[cfg(test)]
#[path = "server_tests.rs"]
mod tests;
