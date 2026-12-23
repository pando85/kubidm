//! Kubidm: people and groups for the tests of these pages.

use crate::https::views::navbar::{NavbarCtx, Page};
use kubidmd_lib::{
    prelude::Uuid,
    server::{
        directory::{DirectoryKind, DirectoryRecord, DirectoryRef, DirectoryRights, DirectoryRow},
        DomainInfo,
    },
};
use std::collections::BTreeMap;
use time::{Date, Month, OffsetDateTime, Time};

pub(super) const EVIL: &str = r#""><script>alert(1)</script>"#;

pub(super) fn day_at(year: i32, month: Month, day: u8, time: (u8, u8, u8)) -> OffsetDateTime {
    let (hour, minute, second) = time;
    let time = Time::from_hms(hour, minute, second).expect("time");
    Date::from_calendar_date(year, month, day)
        .expect("date")
        .with_time(time)
        .assume_utc()
}

/// 22 December 2026, 15:04 UTC
pub(super) fn now() -> OffsetDateTime {
    day_at(2026, Month::December, 22, (15, 4, 0))
}

pub(super) fn row(uuid: u128, name: &str) -> DirectoryRow {
    DirectoryRow {
        uuid: Uuid::from_u128(uuid),
        name: name.to_string(),
        displayname: None,
        mail: None,
        description: None,
        members: None,
    }
}

pub(super) fn reference(kind: DirectoryKind, uuid: u128, name: &str) -> DirectoryRef {
    DirectoryRef {
        uuid: Uuid::from_u128(uuid),
        name: name.to_string(),
        entry: Some((kind, row(uuid, name))),
    }
}

/// A record that the reader can see and not change.
pub(super) fn record(uuid: u128, name: &str) -> DirectoryRecord {
    DirectoryRecord {
        row: row(uuid, name),
        spn: None,
        mails: Vec::new(),
        managed_by: None,
        groups: None,
        members: None,
        terms: BTreeMap::new(),
        longest_term: None,
        rights: DirectoryRights::default(),
        synced: false,
        builtin: false,
        dynamic: false,
        high_privilege: false,
    }
}

pub(super) fn navbar(page: Page) -> NavbarCtx {
    let domain_info = DomainInfo::new_test().read();
    NavbarCtx::from_parts(&domain_info, &Default::default(), "ines.varga", page, 0)
}
