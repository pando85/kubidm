#!/usr/bin/env python3
"""Cases of latest-stable-version.py."""
import importlib.util
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "latest", Path(__file__).with_name("latest-stable-version.py"))
latest = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(latest)


class LatestStableTest(unittest.TestCase):
    def test_no_stable_release(self):
        self.assertEqual(latest.latest_stable([]), "")
        self.assertEqual(latest.latest_stable(
            ["v-test-0.0.1", "v0.1.4", "v1.0.0rc9", "v1.10.0-dev", "v1.13.0-rc.4"]), "")

    def test_newest(self):
        tags = ["v0.1.4", "v1.13.0-rc.4", "v1.13.0"]
        self.assertEqual(latest.latest_stable(tags), "1.13.0")
        self.assertEqual(latest.latest_stable(tags + ["v1.14.0-rc.1"]), "1.13.0")
        self.assertEqual(latest.latest_stable(tags + ["v1.13.9", "v1.13.10"]), "1.13.10")
        self.assertEqual(latest.latest_stable(["v1.14.0", "v1.13.10"]), "1.14.0")


if __name__ == "__main__":
    unittest.main()
