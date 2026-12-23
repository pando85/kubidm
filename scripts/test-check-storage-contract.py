"""Negative tests for the storage declaration guard."""
import importlib.util
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "storage_guard", Path(__file__).with_name("check-storage-contract.py")
)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)


class StorageTests(unittest.TestCase):
    def test_dbentry(self):
        upstream = {"DbEntry": "pubstructDbEntry{pubent:DbEntryVers,}"}
        self.assertEqual(guard.compare(upstream, upstream, "dbentry.rs"), [])
        self.assertTrue(guard.compare(upstream, {}, "dbentry.rs"))
        self.assertTrue(guard.compare(upstream, {"DbEntry": "changed"}, "dbentry.rs"))

    def test_formatting(self):
        source = "pub struct DbEntry {\n    // comment\n    pub ent: DbEntryVers,\n}\n"
        self.assertEqual(
            guard.declarations(source),
            {"DbEntry": "pubstructDbEntry{pubent:DbEntryVers,}"},
        )

    def test_wire_tag_whitespace_is_not_ignored(self):
        old = 'pub enum DbEntryVers {\n    #[serde(rename = "AB")]\n    A,\n}\n'
        new = old.replace('"AB"', '"A B"')
        self.assertTrue(
            guard.compare(guard.declarations(old), guard.declarations(new), "dbentry.rs")
        )

    def test_outer_serde_attribute(self):
        old = '#[serde(untagged)]\npub enum DbBackup {\n    V1(Vec<u8>),\n}\n'
        new = 'pub enum DbBackup {\n    V1(Vec<u8>),\n}\n'
        self.assertTrue(
            guard.compare(guard.declarations(old), guard.declarations(new), "dbentry.rs")
        )

    def test_fork_variant(self):
        body = 'pubenumDbValueSetV2{#[serde(rename="UU")]Uuid(Vec<Uuid>),}'
        fork = {
            "DbValueSetV2": body[:-1] + guard.FORK_VARIANTS["DbValueSetV2"] + "}",
            guard.FORK_TYPE: "pubstructDbValueTimeBoundedMemberV1{}",
        }
        upstream = {"DbValueSetV2": body}
        self.assertEqual(guard.compare(upstream, fork, "dbvalue.rs"), [])
        changed = dict(fork)
        changed["DbValueSetV2"] = changed["DbValueSetV2"].replace("KUBIDM_TB", "TB")
        self.assertTrue(guard.compare(upstream, changed, "dbvalue.rs"))
        changed = dict(fork)
        changed["DbValueSetV2"] = changed["DbValueSetV2"].replace('rename="UU"', 'rename="XX"')
        self.assertTrue(guard.compare(upstream, changed, "dbvalue.rs"))


    def test_fork_variant_of_reset_links(self):
        name = "DbValueIntentTokenStateV1"
        body = 'pubenumDbValueIntentTokenStateV1{#[serde(rename="c")]Consumed{max_ttl:Duration},}'
        registered = {
            name: body[:-1] + guard.FORK_VARIANTS[name] + "}",
            guard.FORK_TYPE: "pubstructDbValueTimeBoundedMemberV1{}",
        }
        upstream = {name: body}
        self.assertEqual(guard.compare(upstream, registered, "dbvalue.rs"), [])
        for old, new in (
            ("KUBIDM_ISSUED", "i"),
            ("by:Uuid,", "by:Uuid,at:Duration,"),
            (guard.FORK_VARIANTS[name], ""),
            ('rename="c"', 'rename="x"'),
        ):
            with self.subTest(new=new):
                changed = {**registered, name: registered[name].replace(old, new)}
                self.assertTrue(guard.compare(upstream, changed, "dbvalue.rs"))
        # Upstream took a fork tag.
        self.assertTrue(guard.compare(registered, registered, "dbvalue.rs"))

    def test_fork_variants_match_the_source(self):
        source = Path(__file__).parent.parent / "server/lib/src/be/dbvalue.rs"
        fork = guard.declarations(source.read_text())
        for name, variant in guard.FORK_VARIANTS.items():
            self.assertEqual(fork[name].count(variant), 1, name)


CONSTANTS = """
pub const SYSTEM_INDEX_VERSION: i64 = 32;
pub const PATCH_LEVEL_3: u32 = 3;
pub const DOMAIN_LEVEL_1_13: DomainVersion = 17;
pub const DOMAIN_TGT_LEVEL: DomainVersion = DOMAIN_LEVEL_1_13;
pub const DOMAIN_TGT_PATCH_LEVEL: u32 = PATCH_LEVEL_3;
#[cfg(test)]
pub const DOMAIN_MIGRATION_FROM_MIN: DomainVersion = DOMAIN_MIN_CREATION_LEVEL + 1;
#[cfg(not(test))]
pub const DOMAIN_MIGRATION_FROM_MIN: DomainVersion = DOMAIN_PREVIOUS_TGT_LEVEL;
"""

SQLITE = """
const DBV_ID2ENTRY: &str = "id2entry";
fn migrate() {
    "CREATE TABLE IF NOT EXISTS {}.id2entry (
        id INTEGER PRIMARY KEY ASC,
        data BLOB NOT NULL
    )";
    if dbv_id2entry != 0 && dbv_id2entry < 9 {}
    dbv_id2entry = 9;
    dbv_id2entry = 10;
}
"""


class VersionTests(unittest.TestCase):
    def versions(self, source):
        return guard.version_constants(source)

    def test_identical_and_formatting(self):
        reformatted = CONSTANTS.replace(
            "DOMAIN_TGT_LEVEL: DomainVersion = DOMAIN_LEVEL_1_13",
            "DOMAIN_TGT_LEVEL:\n    DomainVersion =\n    DOMAIN_LEVEL_1_13",
        )
        self.assertEqual(
            guard.compare_versions(self.versions(CONSTANTS), self.versions(reformatted)), []
        )

    def test_fork_extension_levels_ignored(self):
        fork = CONSTANTS + "pub const KUBIDM_EXTENSION_TGT_LEVEL: u32 = 1;\n"
        self.assertEqual(
            guard.compare_versions(self.versions(CONSTANTS), self.versions(fork)), []
        )

    def test_changed_values_rejected(self):
        upstream = self.versions(CONSTANTS)
        for old, new in (
            ("i64 = 32", "i64 = 33"),
            ("PATCH_LEVEL_3: u32 = 3", "PATCH_LEVEL_3: u32 = 4"),
            ("= 17;", "= 117;"),
            ("DOMAIN_TGT_PATCH_LEVEL: u32 = PATCH_LEVEL_3", "DOMAIN_TGT_PATCH_LEVEL: u32 = 3"),
            ("DOMAIN_MIN_CREATION_LEVEL + 1", "DOMAIN_MIN_CREATION_LEVEL"),
        ):
            with self.subTest(new=new):
                self.assertTrue(
                    guard.compare_versions(upstream, self.versions(CONSTANTS.replace(old, new)))
                )

    def test_added_or_removed_rejected(self):
        upstream = self.versions(CONSTANTS)
        added = CONSTANTS + "pub const DOMAIN_LEVEL_1_14: DomainVersion = 18;\n"
        self.assertTrue(guard.compare_versions(upstream, self.versions(added)))
        self.assertTrue(guard.compare_versions(self.versions(added), upstream))
        # A cfg attribute is part of the constant's identity.
        dropped_cfg = CONSTANTS.replace("#[cfg(test)]\n", "", 1)
        self.assertTrue(guard.compare_versions(upstream, self.versions(dropped_cfg)))

    def test_unrecognized_constants_fail(self):
        with self.assertRaises(ValueError):
            guard.version_constants("pub const OTHER: u32 = 1;\n")


class SqliteLayoutTests(unittest.TestCase):
    def test_identical(self):
        layout = guard.sqlite_layout(SQLITE)
        self.assertEqual(guard.compare_layout(layout, guard.sqlite_layout(SQLITE)), [])

    def test_changes_rejected(self):
        upstream = guard.sqlite_layout(SQLITE)
        for old, new in (
            ('"id2entry";', '"kubidm_id2entry";'),
            ("data BLOB NOT NULL", "data TEXT NOT NULL"),
            ("dbv_id2entry < 9", "dbv_id2entry < 8"),
            ("dbv_id2entry = 10;", "dbv_id2entry = 10;\n    dbv_id2entry = 11;"),
        ):
            with self.subTest(new=new):
                self.assertTrue(
                    guard.compare_layout(upstream, guard.sqlite_layout(SQLITE.replace(old, new)))
                )

    def test_unrecognized_layout_fails(self):
        with self.assertRaises(ValueError):
            guard.sqlite_layout("fn nothing() {}")

    def test_index_names(self):
        source = """impl IndexType {
    pub fn as_idx_str(&self) -> &str {
        match self {
            IndexType::Equality => "eq",
        }
    }
}
"""
        self.assertEqual(guard.index_names(source), 'matchself{IndexType::Equality=>"eq",}')
        self.assertNotEqual(
            guard.index_names(source), guard.index_names(source.replace('"eq"', '"equality"'))
        )


if __name__ == "__main__":
    unittest.main()
