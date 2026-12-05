"""Regression tests for the compatibility guard."""
import importlib.util
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

spec = importlib.util.spec_from_file_location("guard", Path(__file__).with_name("check-kanidm-uuids.py"))
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)

class GuardTests(unittest.TestCase):
    def setUp(self):
        self.up = {"UUID_UP": "00000000-0000-0000-0000-000000000001"}
        self.extra = {"UUID_SCHEMA_EXTRA": "00000000-0000-0000-0000-ffff4b550001"}
        self.fork = self.up | self.extra

    def test_valid(self):
        self.assertEqual(guard.check(self.up, self.fork, self.extra), [])

    def test_changed_upstream(self):
        self.assertTrue(guard.check(self.up, self.extra, self.extra))

    def test_unregistered(self):
        self.assertTrue(guard.check(self.up, self.fork, {}))

    def test_namespace(self):
        extra = {"UUID_SCHEMA_EXTRA": "00000000-0000-0000-0000-ffff00000300"}
        self.assertTrue(guard.check(self.up, self.up | extra, extra))

    def test_changed_fork(self):
        self.assertTrue(guard.check(self.up, self.up | {"UUID_SCHEMA_EXTRA": "00000000-0000-0000-0000-ffff4b550002"}, self.extra))

    def test_syntax(self):
        upstream = {"UuidN": 47}
        fork = {"UuidN": 47, "TimeBoundedMember": 32768}
        self.assertEqual(guard.check_syntax(upstream, fork), [])
        self.assertTrue(guard.check_syntax(upstream, {"UuidN": 48, "TimeBoundedMember": 47}))
        self.assertTrue(guard.check_syntax(upstream, {"UuidN": 47, "TimeBoundedMember": 32769}))

    def test_duplicate(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "uuids.rs"
            path.write_text('const A: Uuid = uuid!("00000000-0000-0000-0000-000000000001");\n'
                            'const B: Uuid = uuid!("00000000-0000-0000-0000-000000000001");\n')
            with self.assertRaises(ValueError):
                guard.parse(path)

if __name__ == "__main__":
    unittest.main()
