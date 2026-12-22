#!/usr/bin/env python3
"""Failure modes of check-extension-level.py."""
import importlib.util
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "guard", Path(__file__).with_name("check-extension-level.py"))
guard = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(guard)


def snapshot(level, *fork):
    return {"level": level, "fork": list(fork), "upstream": []}


class ExtensionLevelTest(unittest.TestCase):
    def test_base(self):
        base = snapshot(7, "a")
        self.assertEqual(guard.check_base(base, snapshot(7, "a")), [])
        self.assertEqual(guard.check_base(base, snapshot(8, "a", "b")), [])
        self.assertTrue(guard.check_base(base, snapshot(7, "a", "b")))
        self.assertTrue(guard.check_base(base, snapshot(7)))
        self.assertTrue(guard.check_base(base, snapshot(6, "a")))

    def test_stable(self):
        released = snapshot(7, "a")
        self.assertEqual(guard.check_stable("v1.13.0", released, snapshot(7, "a")), [])
        self.assertTrue(guard.check_stable("v1.13.0", released, snapshot(8, "a")))
        self.assertTrue(guard.check_stable("v1.13.0", released, snapshot(7, "a", "b")))

    def test_stable_tags(self):
        tags = ["v1.13.0-rc.1", "v1.13.0-dev", "v1.12.4", "v1.13.2", "v1.13.10", "v1.14.0"]
        self.assertEqual(guard.stable_tags("1.13.0-dev", tags), ["v1.13.10", "v1.13.2"])
        self.assertEqual(guard.stable_tags("1.13.0", ["v1.13.0-rc.1"]), [])


if __name__ == "__main__":
    unittest.main()
