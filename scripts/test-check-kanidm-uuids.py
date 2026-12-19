"""Regression tests for the compatibility guard."""
import importlib.util
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from collections import Counter
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("guard", Path(__file__).with_name("check-kanidm-uuids.py"))
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)

class GuardTests(unittest.TestCase):
    def setUp(self):
        self.up = {"UUID_UP": "00000000-0000-0000-0000-000000000001"}
        self.extra = {"UUID_SCHEMA_EXTRA": "00000000-0000-0000-0000-ffff4b55fffe"}
        self.fork = self.up | self.extra

    def test_valid(self):
        self.assertEqual(guard.check(self.up, self.fork, self.extra), [])

    def test_changed_upstream(self):
        self.assertTrue(guard.check(self.up, self.extra, self.extra))

    def test_unregistered(self):
        self.assertTrue(guard.check(self.up, self.fork, {}))

    def test_namespace(self):
        extra = {"UUID_SCHEMA_EXTRA": "00000000-0000-0000-0000-ffff0000dead"}
        self.assertTrue(guard.check(self.up, self.up | extra, extra))

    def test_changed_fork(self):
        self.assertTrue(guard.check(self.up, self.up | {"UUID_SCHEMA_EXTRA": "00000000-0000-0000-0000-ffff4b55fffd"}, self.extra))

    def test_syntax(self):
        upstream = {"UuidN": 47}
        fork = {"UuidN": 47, "TimeBoundedMember": 32768}
        self.assertEqual(guard.check_syntax(upstream, fork), [])
        self.assertTrue(guard.check_syntax(upstream, {"UuidN": 48, "TimeBoundedMember": 47}))
        self.assertTrue(guard.check_syntax(upstream, {"UuidN": 47, "TimeBoundedMember": 32769}))

    def test_literal_audit(self):
        old = {"UUID_OLD": "old"}
        inherited = Counter({("source.rs", "legitimate upstream old"): 1})
        actual = inherited + Counter({("fixture.json", "old"): 1})
        with patch.object(guard, "literal_occurrences", side_effect=[inherited, actual]):
            errors = guard.check_literals("upstream", old, {})
        self.assertEqual(len(errors), 1)
        self.assertIn("fixture.json", errors[0])

    def test_retired_entry(self):
        retired = {"UUID_SCHEMA_EXTRA": {"uuid": "00000000-0000-0000-0000-ffff4b55fffe",
                                         "retired": "feature removed"}}
        # A retired UUID keeps its constant, so it can not be reused.
        self.assertEqual(guard.check(self.up, self.fork, retired), [])
        self.assertTrue(guard.check(self.up, self.up, retired))
        with self.assertRaises(ValueError):
            guard.registry_uuid({"uuid": "00000000-0000-0000-0000-ffff4b55fffe"})
        with self.assertRaises(ValueError):
            guard.registry_uuid({"uuid": "00000000-0000-0000-0000-ffff4b55fffe", "retired": " "})

    def test_history(self):
        retired = {"UUID_SCHEMA_EXTRA": {"uuid": "00000000-0000-0000-0000-ffff4b55fffe",
                                         "retired": "feature removed"}}
        self.assertEqual(guard.check_history(self.extra, retired), [])
        self.assertEqual(guard.check_history(retired, retired), [])
        # Reactivated, renumbered or removed.
        self.assertTrue(guard.check_history(retired, self.extra))
        self.assertTrue(guard.check_history(
            self.extra, {"UUID_SCHEMA_EXTRA": {"uuid": "00000000-0000-0000-0000-ffff4b55fffd",
                                               "retired": "x"}}))
        self.assertTrue(guard.check_history(self.extra, {}))

    def test_duplicate(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "uuids.rs"
            path.write_text('const A: Uuid = uuid!("00000000-0000-0000-0000-000000000001");\n'
                            'const B: Uuid = uuid!("00000000-0000-0000-0000-000000000001");\n')
            with self.assertRaises(ValueError):
                guard.parse(path)

if __name__ == "__main__":
    unittest.main()
