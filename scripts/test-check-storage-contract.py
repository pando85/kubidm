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
            "DbValueSetV2": body[:-1] + guard.FORK_VARIANT + "}",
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


if __name__ == "__main__":
    unittest.main()
