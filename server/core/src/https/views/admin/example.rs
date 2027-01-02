//! Kubidm: people and groups for the tests of these pages.

use crate::https::views::navbar::{NavbarCtx, Page};
use kubidmd_lib::{
    prelude::Uuid,
    server::{
        directory::{
            federations::{DirectoryFederation, DirectoryFederationDetail, FederationSettings},
            sign_in_policies::{
                DirectorySignInPolicy, DirectorySignInPolicyDetail, SignInPolicySettings,
            },
            DirectoryKind, DirectoryRecord, DirectoryRef, DirectoryRights, DirectoryRow,
        },
        DomainInfo,
    },
    value::CredentialType,
};
use std::collections::{BTreeMap, BTreeSet};
use time::{Date, Month, OffsetDateTime, Time};
use url::Url;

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

pub(super) fn texts(values: &[&str]) -> BTreeSet<String> {
    values.iter().map(|value| value.to_string()).collect()
}

/// A policy for the app `wiki` and the group `team`, for somebody who may change it, in an unlocked
/// session from 10.1.2.3. It asks for everything there is, and [`now`] is in its times.
pub(super) fn sign_in_policy(report_only: bool) -> DirectorySignInPolicyDetail {
    let clients = vec![reference(DirectoryKind::Clients, 0xa1, "wiki")];
    let groups = vec![reference(DirectoryKind::Groups, 0xb1, "team")];
    DirectorySignInPolicyDetail {
        shown: DirectorySignInPolicy {
            uuid: Uuid::from_u128(0x51),
            settings: SignInPolicySettings {
                name: "wiki_from_the_office".to_string(),
                description: Some("Only from the office".to_string()),
                clients: clients.iter().map(|client| client.uuid).collect(),
                groups: groups.iter().map(|group| group.uuid).collect(),
                minimum: Some(CredentialType::Passkey),
                max_auth_age: Some(3600),
                networks: texts(&["10.0.0.0/8", "2001:db8::/32"]),
                windows: texts(&["mon-fri 08:00-18:00"]),
            },
            clients,
            groups,
            report_only,
        },
        seen: "5ee4".to_string(),
        may_change: true,
        change_now: true,
        may_delete: true,
        delete_now: true,
        reader_address: Some([10, 1, 2, 3].into()),
        reader_groups: BTreeSet::new(),
    }
}

/// A provider for somebody who may change it, in an unlocked session.
pub(super) fn identity_provider(linked: usize) -> DirectoryFederationDetail {
    let url = |path: &str| Url::parse(&format!("https://idp.example.com{path}")).ok();
    DirectoryFederationDetail {
        shown: DirectoryFederation {
            uuid: Uuid::from_u128(0x3a61),
            settings: FederationSettings {
                name: "example_idp".to_string(),
                display_name: Some("Example".to_string()),
                description: Some("For the people of Example".to_string()),
                client_id: "kubidm-at-example".to_string(),
                issuer: url(""),
                authorisation_endpoint: url("/authorize"),
                token_endpoint: url("/token"),
                introspection_endpoint: None,
                jwks_uri: url("/keys"),
                scopes: texts(&["email", "openid"]),
            },
            linked,
        },
        seen: "5ee6".to_string(),
        may_change: true,
        change_now: true,
        may_replace_secret: true,
        replace_secret_now: true,
        may_delete: true,
        delete_now: true,
    }
}

pub(super) fn navbar(page: Page) -> NavbarCtx {
    let domain_info = DomainInfo::new_test().read();
    NavbarCtx::from_parts(&domain_info, Default::default(), "ines.varga", page, 0)
}

/// The navigation of a session that can only read, whatever its account may do.
pub(super) fn read_only_navbar(page: Page) -> NavbarCtx {
    NavbarCtx {
        can_unlock: false,
        ..navbar(page)
    }
}

/// The page says that the session can only read, and has neither a way to unlock nor actions.
pub(super) fn assert_read_only(html: &str) {
    assert!(html.contains("<b>Read only.</b>"), "{html}");
    for absent in ["/ui/unlock", "first confirm that", "hx-post"] {
        assert!(!html.contains(absent), "{absent} {html}");
    }
}
