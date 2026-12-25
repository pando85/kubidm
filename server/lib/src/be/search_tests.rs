//! A search must find exactly the entries that match its filter, whatever the indexes and the
//! limits are. The filter test on a single entry says what a match is.

use super::{BackendTransaction, IdList, Limits};
use crate::filter::{f_gt, f_invalid, f_lt, f_sub, Filter, FilterInvalid, FC};
use crate::prelude::*;
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use std::sync::Arc;

const PEOPLE: usize = 70;
const GROUPS: usize = 5;
const FILTERS: usize = 1_500;
const SEED: u64 = 20_261_225;

fn letters(rng: &mut StdRng, min: usize, max: usize) -> String {
    let len = rng.random_range(min..=max);
    (0..len)
        .map(|_| char::from(b"abc"[rng.random_range(0..3)]))
        .collect()
}

fn group_uuid(n: usize) -> Uuid {
    Uuid::from_u128(0xd1f0_0000_0000_4000_8000_0000_0000_0000 + n as u128)
}

fn create_entries(txn: &mut QueryServerWriteTransaction<'_>, rng: &mut StdRng) {
    let mut entries = Vec::with_capacity(PEOPLE + GROUPS);
    let mut members = vec![Vec::new(); GROUPS];
    for n in 0..PEOPLE {
        let uuid = Uuid::from_u128(0xd1f0_0000_0000_4000_8000_0001_0000_0000 + n as u128);
        let mut person = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (
                Attribute::Name,
                Value::new_iname(&format!("{}{n}", letters(rng, 1, 5)))
            ),
            (Attribute::Uuid, Value::Uuid(uuid)),
            (
                Attribute::DisplayName,
                Value::new_utf8(letters(rng, 1, 3).to_uppercase())
            )
        );
        if rng.random_bool(0.5) {
            person.add_ava(Attribute::Description, Value::new_utf8(letters(rng, 1, 2)));
        }
        if rng.random_bool(0.5) {
            person.add_ava(Attribute::Class, EntryClass::PosixAccount.to_value());
            person.add_ava(Attribute::GidNumber, Value::new_uint32(5_000 + n as u32));
        }
        for members in members.iter_mut() {
            if rng.random_bool(0.3) {
                members.push(uuid);
            }
        }
        entries.push(person);
    }
    for (n, members) in members.into_iter().enumerate() {
        let mut group = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname(&format!("group{n}"))),
            (Attribute::Uuid, Value::Uuid(group_uuid(n)))
        );
        for member in members {
            group.add_ava(Attribute::Member, Value::ReferN(member));
        }
        entries.push(group);
    }
    txn.internal_create(entries).expect("create");
}

fn random_term(rng: &mut StdRng) -> FC {
    let gid = PartialValue::new_uint32(5_000 + rng.random_range(0..PEOPLE as u32));
    match rng.random_range(0..14) {
        0 => f_eq(Attribute::Class, EntryClass::Person.into()),
        1 => f_eq(Attribute::Class, EntryClass::Group.into()),
        2 => f_eq(Attribute::Class, EntryClass::PosixAccount.into()),
        3 | 4 => f_eq(
            Attribute::MemberOf,
            PartialValue::Refer(group_uuid(rng.random_range(0..GROUPS))),
        ),
        5 => f_eq(
            Attribute::DisplayName,
            PartialValue::new_utf8(letters(rng, 1, 1).to_uppercase()),
        ),
        // No index.
        6 => f_eq(
            Attribute::Description,
            PartialValue::new_utf8(letters(rng, 1, 1)),
        ),
        7 => f_pres(Attribute::Description),
        8 => f_pres(Attribute::GidNumber),
        // An index that finds more entries than match. An empty string is in every name.
        9 => f_sub(
            Attribute::Name,
            PartialValue::new_iname(&letters(rng, 0, 4)),
        ),
        10 => f_sub(
            Attribute::Description,
            PartialValue::new_utf8(letters(rng, 1, 2)),
        ),
        11 => f_lt(Attribute::GidNumber, gid),
        12 => f_gt(Attribute::GidNumber, gid),
        _ => f_invalid(Attribute::Name),
    }
}

fn random_filter(rng: &mut StdRng, depth: usize) -> FC {
    if depth == 0 {
        return random_term(rng);
    }
    let mut terms = || {
        let len = rng.random_range(1..=3);
        (0..len)
            .map(|_| random_filter(rng, depth - 1))
            .collect::<Vec<_>>()
    };
    match terms() {
        terms if rng.random_bool(0.35) => f_and(terms),
        terms if rng.random_bool(0.4) => f_or(terms),
        mut terms if rng.random_bool(0.75) => f_andnot(terms.remove(0)),
        _ => random_term(rng),
    }
}

fn ids(entries: &[Arc<EntrySealedCommitted>]) -> Vec<u64> {
    let mut ids: Vec<_> = entries.iter().map(|entry| entry.get_id()).collect();
    ids.sort_unstable();
    ids
}

#[qs_test]
async fn search_finds_what_matches(server: &QueryServer) {
    let mut txn = server.write(duration_from_epoch_now()).await.unwrap();
    let mut rng = StdRng::seed_from_u64(SEED);
    create_entries(&mut txn, &mut rng);

    let ident = Identity::from_internal();
    let unlimited = Limits::unlimited();
    let small = Limits {
        unindexed_allow: false,
        search_max_results: 40,
        search_max_filter_test: 60,
        filter_max_elements: usize::MAX,
    };
    let everything = txn
        .internal_search(filter_all!(f_pres(Attribute::Class)))
        .expect("all entries");

    // The answers that the small limits allow, and the ones that they refuse.
    let mut answered = 0;
    let mut refused = 0;

    for n in 0..FILTERS {
        let depth = rng.random_range(1..=4);
        let filter: Filter<FilterInvalid> = filter_all!(random_filter(&mut rng, depth));
        let filter = filter.validate(txn.get_schema()).expect("valid filter");
        let be_txn = txn.get_be_txn();
        let indexed = filter
            .resolve(&ident, Some(be_txn.get_idxmeta_ref()), None)
            .expect("resolve");
        let not_indexed = filter.resolve(&ident, None, None).expect("resolve");

        let matching = |filter| -> Vec<Arc<EntrySealedCommitted>> {
            everything
                .iter()
                .filter(|entry| entry.entry_match_no_index(filter))
                .cloned()
                .collect()
        };
        let expected = ids(&matching(&not_indexed));
        // The order of the terms makes no difference.
        assert_eq!(ids(&matching(&indexed)), expected, "{n}: {indexed:?}");

        for filter in [&indexed, &not_indexed] {
            let found = be_txn.search(&unlimited, filter).expect("search");
            assert_eq!(ids(&found), expected, "{n}: {filter:?}");
            let exists = be_txn.exists(&unlimited, filter).expect("exists");
            assert_eq!(exists, !expected.is_empty(), "{n}: {filter:?}");

            // A limit can refuse a search. It never makes the answer wrong.
            match be_txn.search(&small, filter) {
                Ok(found) => {
                    answered += 1;
                    assert_eq!(ids(&found), expected, "{n}: {filter:?}");
                }
                Err(err) => {
                    refused += 1;
                    assert_eq!(err, OperationError::ResourceLimit);
                }
            }
            if let Ok(exists) = be_txn.exists(&small, filter) {
                assert_eq!(exists, !expected.is_empty(), "{n}: {filter:?}");
            }

            // An exact set has nothing else and misses nothing, any other set only misses
            // nothing. That holds wherever the search stops to look at more indexes.
            for threshold in [0, 1, 4, 20, 1_000] {
                let (idl, plan) = be_txn
                    .filter2idl(filter.to_inner(), threshold)
                    .expect("filter2idl");
                match idl {
                    IdList::AllIds => {}
                    IdList::Indexed(idl) => assert_eq!(
                        idl.into_iter().collect::<Vec<_>>(),
                        expected,
                        "{n}, {threshold}: {filter:?} {plan}"
                    ),
                    IdList::Partial(idl) | IdList::PartialThreshold(idl) => assert!(
                        expected.iter().all(|id| idl.contains(*id)),
                        "{n}, {threshold}: {filter:?} {plan}"
                    ),
                }
            }
        }
    }
    assert!(
        answered > FILTERS / 4 && refused > FILTERS / 4,
        "{answered} {refused}"
    );
}

/// A search for more than a number is a "not" for the server.
#[qs_test]
async fn search_for_more_than_a_number(server: &QueryServer) {
    let mut txn = server.write(duration_from_epoch_now()).await.unwrap();
    create_entries(&mut txn, &mut StdRng::seed_from_u64(SEED));
    let all = txn
        .internal_search(filter!(f_pres(Attribute::GidNumber)))
        .expect("search");
    let middle = 5_000 + PEOPLE as u32 / 2;
    let gid = |entry: &EntrySealedCommitted| entry.get_ava_single_uint32(Attribute::GidNumber);
    let expected: Vec<_> = all
        .iter()
        .filter(|entry| gid(entry) > Some(middle))
        .cloned()
        .collect();
    assert!(!expected.is_empty());
    let found = txn
        .internal_search(filter!(f_gt(
            Attribute::GidNumber,
            PartialValue::new_uint32(middle)
        )))
        .expect("search");
    assert_eq!(ids(&found), ids(&expected));
}
