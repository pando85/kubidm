#!/usr/bin/env python3
"""Cases of select-apt-releases.py."""
import importlib.util
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "releases", Path(__file__).with_name("select-apt-releases.py"))
releases = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(releases)


def release(tag, draft=False, asset="kubidm_amd64.deb"):
    return {"tag_name": tag, "draft": draft, "assets": [{"name": asset}]}


class SelectTest(unittest.TestCase):
    def check(self, tags, expected):
        self.assertEqual(releases.select([release(tag) for tag in tags]), expected)

    def test_candidates(self):
        self.check([], [])
        self.check(["v1.13.0-rc.9", "v1.13.0-rc.11", "v1.13.0-rc.10"], ["v1.13.0-rc.11", "v1.13.0-rc.10"])

    def test_stable_is_newer_than_its_candidates(self):
        self.check(["v1.13.0-rc.5", "v1.13.0", "v1.13.0-rc.4"], ["v1.13.0", "v1.13.0-rc.5"])

    def test_candidates_do_not_push_out_stable(self):
        self.check(
            ["v1.14.0-rc.3", "v1.14.0-rc.2", "v1.13.2", "v1.13.1", "v1.13.0"],
            ["v1.14.0-rc.3", "v1.14.0-rc.2", "v1.13.2", "v1.13.1"])

    def test_ignored(self):
        self.assertEqual(releases.select([
            release("v1.13.0", draft=True),
            release("v1.12.0", asset="kubidm-1.12.0-x86_64-unknown-linux-gnu.tar.gz"),
            release("chart-1.0.0"),
        ]), [])


if __name__ == "__main__":
    unittest.main()
