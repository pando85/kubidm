#!/usr/bin/env python3
"""Failure modes of check-builtin-acp-list.py."""
import importlib.util
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "guard", Path(__file__).with_name("check-builtin-acp-list.py"))
guard = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(guard)

A = "00000000-0000-0000-0000-ffffff000001"
B = "00000000-0000-0000-0000-ffffff000002"
UUIDS = f'''
pub const UUID_A: Uuid = uuid!("{A}");
pub const UUID_B: Uuid =
    uuid!("{B}");
'''


def source(body):
    return f"pub(crate) const KUBIDM_CHANGED_BUILTIN_ACPS: &[Uuid] = &[{body}];"


def snapshot(**rules):
    return {uuid: {"name": name, "grants": {"acp_search_attr": grants}}
            for name, (uuid, grants) in rules.items()}


class BuiltinAcpListTest(unittest.TestCase):
    def test_list(self):
        self.assertEqual(guard.listed_uuids(source(""), UUIDS), set())
        self.assertEqual(guard.listed_uuids(
            source("\n    // 1.13.1 [x];\n    UUID_A,\n    UUID_B,\n"), UUIDS), {A, B})
        self.assertEqual(guard.listed_uuids(
            source("\n    #[cfg(test)]\n    UUID_A,\n    UUID_B,\n"), UUIDS), {B})
        with self.assertRaises(ValueError):
            guard.listed_uuids(source("UUID_C"), UUIDS)
        with self.assertRaises(ValueError):
            guard.listed_uuids("", UUIDS)

    def test_changes(self):
        released = snapshot(a=(A, ["name"]))
        changed = snapshot(a=(A, ["name", "spn"]))
        self.assertEqual(guard.unlisted_changes(released, released, set()), [])
        self.assertEqual(guard.unlisted_changes(released, changed, {A}), [])
        self.assertTrue(guard.unlisted_changes(released, changed, set()))
        self.assertTrue(guard.unlisted_changes(released, changed, {B}))
        added = snapshot(a=(A, ["name"]), b=(B, ["name"]))
        self.assertEqual(guard.unlisted_changes(released, added, set()), [])
        self.assertEqual(guard.unlisted_changes(added, released, set()), [])


if __name__ == "__main__":
    unittest.main()
