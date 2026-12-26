use super::*;
use crate::https::views::admin::example::{day_at, now, record};
use kubidmd_lib::server::directory::DirectoryRights;

const MEMBER: Uuid = Uuid::from_u128(7);

fn end_of_day(year: i32, month: Month, day: u8) -> OffsetDateTime {
    day_at(year, month, day, (23, 59, 59))
}

/// A group whose members the reader may change, and that takes memberships of up to 14 days.
fn group() -> DirectoryRecord {
    DirectoryRecord {
        rights: DirectoryRights {
            add_members: true,
            remove_members: true,
            ..DirectoryRights::default()
        },
        longest_term: Some(time::Duration::days(14)),
        ..record(1, "vpn_users")
    }
}

fn check(group: &DirectoryRecord, until: &str) -> Result<Option<OffsetDateTime>, Refusal> {
    NewMember {
        uuid: MEMBER,
        name: "salma",
        until,
    }
    .check(group, now())
}

/// The refusal as it is printed, to look for words in it.
fn refused(group: &DirectoryRecord, until: &str) -> String {
    format!("{:?}", check(group, until).expect_err("Not refused"))
}

#[test]
fn words_for_the_end() {
    let words = |term| end_label(&term).map(|label| label.words);
    let last_day = end_of_day(2027, Month::January, 5);
    let sharp = day_at(2027, Month::January, 5, (9, 30, 0));

    assert_eq!(words(DirectoryTerm::Lasting), None);
    for (term, expected) in [
        (DirectoryTerm::Until(last_day), "Until 5 January 2027"),
        (
            DirectoryTerm::Until(sharp),
            "Until 5 January 2027, 09:30 UTC",
        ),
        (
            DirectoryTerm::Approved(Some(sharp)),
            "Until 5 January 2027, 09:30 UTC",
        ),
        (DirectoryTerm::Approved(None), "For a limited time"),
        (
            DirectoryTerm::Later(now(), last_day),
            "From 22 December 2026 until 5 January 2027",
        ),
    ] {
        assert_eq!(words(term).as_deref(), Some(expected));
    }
}

#[test]
fn note_about_the_ends() {
    let first = end_of_day(2027, Month::January, 5);
    let second = end_of_day(2027, Month::March, 1);
    let mut terms = BTreeMap::from([
        (Uuid::from_u128(1), DirectoryTerm::Lasting),
        (Uuid::from_u128(2), DirectoryTerm::Approved(None)),
    ]);
    assert_eq!(ends_note(&terms), None);
    terms.insert(Uuid::from_u128(3), DirectoryTerm::Until(second));
    assert_eq!(
        ends_note(&terms).as_deref(),
        Some("One membership ends on 1 March 2027.")
    );
    terms.insert(Uuid::from_u128(4), DirectoryTerm::Until(first));
    assert_eq!(
        ends_note(&terms).as_deref(),
        Some("2 memberships have an end date, the first on 5 January 2027.")
    );
}

#[test]
fn days_that_a_group_takes() {
    let days = EndDate::of(&group(), now()).expect("Takes end dates");
    assert_eq!(days.first, "2026-12-22");
    assert_eq!(days.last, "2027-01-05");
    assert_eq!(days.last_day, "5 January 2027");
    assert!(EndDate::of(&record(1, "plain"), now()).is_none());
}

#[test]
fn end_date_of_a_new_member() {
    let group = group();
    assert_eq!(check(&group, "").ok(), Some(None));
    // The whole day, today too.
    for (until, day, month, year) in [
        ("2026-12-22", 22, Month::December, 2026),
        ("2027-01-04", 4, Month::January, 2027),
    ] {
        assert_eq!(
            check(&group, until).ok(),
            Some(Some(end_of_day(year, month, day)))
        );
    }
    // The last day only as far as the group allows.
    assert_eq!(
        check(&group, "2027-01-05").ok(),
        Some(Some(day_at(2027, Month::January, 5, (15, 4, 0))))
    );

    assert!(refused(&group, "2026-12-21").contains("in the past"));
    assert!(refused(&group, "2027-01-06").contains("until 5 January 2027 at most"));
    for nonsense in ["tomorrow", "2027-02-30", "2027-13-01", "2027-01", "--"] {
        assert!(
            refused(&group, nonsense).contains("not a day"),
            "{nonsense}"
        );
    }
}

#[test]
fn groups_that_refuse_a_member() {
    let day = "2026-12-24";

    let dynamic = DirectoryRecord {
        dynamic: true,
        ..group()
    };
    for until in ["", day] {
        assert!(refused(&dynamic, until).contains("A rule decides who is in vpn_users"));
    }

    let closed = DirectoryRecord {
        rights: DirectoryRights::default(),
        ..group()
    };
    assert!(refused(&closed, "").contains("doesn't have the right to change the members"));

    // The server decides about a membership without an end.
    let high_privilege = DirectoryRecord {
        high_privilege: true,
        longest_term: None,
        ..group()
    };
    assert_eq!(check(&high_privilege, "").ok(), Some(None));
    let words = refused(&high_privilege, day);
    assert!(words.contains("needs an approved request") && words.contains("kubidm jit request"));

    let endless = DirectoryRecord {
        longest_term: None,
        ..group()
    };
    assert_eq!(check(&endless, "").ok(), Some(None));
    let words = refused(&endless, day);
    assert!(words.contains("takes no memberships with an end date"));
    assert!(words.contains("kubidm group enable-temporary"));

    let member = |term| DirectoryRecord {
        terms: BTreeMap::from([(MEMBER, term)]),
        ..group()
    };
    let lasting = member(DirectoryTerm::Lasting);
    assert!(refused(&lasting, "").contains("salma is already a member of vpn_users."));
    assert!(refused(&lasting, day).contains("remove them from the group"));
    // A new end date replaces the old one.
    let ending = member(DirectoryTerm::Until(now()));
    assert!(check(&ending, day).is_ok_and(|until| until.is_some()));
    assert_eq!(check(&ending, "").ok(), Some(None));
}

/// The library refuses more than this page can check. Its reason is shown, and is not mistaken for a
/// name that nobody has.
#[test]
fn reasons_of_the_library() {
    let reason = "some new rule about members";
    let words = format!(
        "{:?}",
        not_added(
            OperationError::InvalidAttribute(reason.to_string()),
            &group()
        )
    );
    assert!(words.contains("The server refused this membership."));
    assert!(words.contains(reason));

    // The page has better words for this one.
    let reason = "the rule of a dynamic group can't depend on its own membership";
    let words = format!(
        "{:?}",
        not_added(
            OperationError::InvalidAttribute(reason.to_string()),
            &group()
        )
    );
    assert!(words.contains("A rule would then ask for the members that it decides itself."));

    // Someone who edits a description needs to know which groups are the reason.
    let way = "the rule of a@example.com names b@example.com, c@example.com matches the rule of b@example.com";
    let reason = format!("after this change, the rule of a dynamic group would depend on its own membership: {way}. Change one of these first");
    let words = format!(
        "{:?}",
        not_added(OperationError::InvalidAttribute(reason), &group())
    );
    assert!(words.contains("A rule would then ask for the members that it decides itself."));
    assert!(words.contains(&format!(
        "With this change, {way}. Change one of these first."
    )));

    // Someone who can't read all of them only gets to know who can help.
    let reason = "after this change, the rule of a dynamic group would depend on its own membership. Ask an administrator: the log of the server says why";
    let words = format!(
        "{:?}",
        not_added(
            OperationError::InvalidAttribute(reason.to_string()),
            &group()
        )
    );
    assert!(words.contains("A rule would then ask for the members that it decides itself."));
    assert!(words.contains("that you can't see. Ask an administrator."));

    let words = format!(
        "{:?}",
        not_added(OperationError::NoMatchingEntries, &group())
    );
    assert!(words.contains("No person or group has this name."));

    let words = format!(
        "{:?}",
        not_added(OperationError::MT0001NodeInMaintenance, &group())
    );
    assert!(words.contains("can't make changes right now"));
}
