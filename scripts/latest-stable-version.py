#!/usr/bin/env python3
"""Print the version of the newest stable release, or nothing before the first one.

The book workflow publishes that release as "stable". A stable release is a `vX.Y.Z` tag without a
suffix. The tags up to v0.1.4 are older than Kubidm's current versions, so they don't count.
"""
import re
import subprocess

FIRST_STABLE = (1, 13, 0)
TAG = re.compile(r"v(\d+)\.(\d+)\.(\d+)")


def latest_stable(tags):
    versions = [tuple(map(int, m.groups())) for tag in tags if (m := TAG.fullmatch(tag))]
    latest = max((v for v in versions if v >= FIRST_STABLE), default=None)
    return ".".join(map(str, latest)) if latest else ""


if __name__ == "__main__":
    print(latest_stable(subprocess.run(
        ["git", "tag", "--list"], check=True, capture_output=True, text=True).stdout.split()))
