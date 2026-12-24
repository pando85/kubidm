#!/usr/bin/env python3
"""Failure modes of check-builtin-acp-list.py."""
import importlib.util
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "guard", Path(__file__).with_name("check-builtin-acp-list.py"))
guard = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(guard)

A = "UUID_A"
B = "UUID_B"


def source(body):
    return f"pub(crate) const KUBIDM_CHANGED_BUILTIN_ACPS: &[Uuid] = &[{body}];"


def snapshot(**rules):
    return {constant: {"name": name, "grants": {"acp_search_attr": grants}}
            for name, (constant, grants) in rules.items()}


class BuiltinAcpListTest(unittest.TestCase):
    def test_list(self):
        self.assertEqual(guard.listed_constants(source("")), set())
        self.assertEqual(guard.listed_constants(
            source("\n    // 1.13.1 [x];\n    UUID_A,\n    UUID_B,\n")), {A, B})
        self.assertEqual(guard.listed_constants(
            source("\n    #[cfg(test)]\n    UUID_A,\n    UUID_B,\n")), {B})
        with self.assertRaises(ValueError):
            guard.listed_constants(source('uuid!("x")'))
        with self.assertRaises(ValueError):
            guard.listed_constants("")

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
