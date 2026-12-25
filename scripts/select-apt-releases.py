#!/usr/bin/env python3
"""Print the tags of the releases whose packages go into the apt repository.

Reads the GitHub releases as JSON from stdin. The repository keeps the two newest releases and the
two newest stable ones, so that a host can go back to the version it had.
"""
import json
import re
import sys

KEEP = 2
TAG = re.compile(r"v(\d+)\.(\d+)\.(\d+)(?:-(?:alpha|beta|rc)\.(\d+))?")


def select(releases):
    found = {}
    for release in releases:
        match = TAG.fullmatch(release["tag_name"])
        if match and not release["draft"] and any(a["name"].endswith(".deb") for a in release["assets"]):
            *version, candidate = match.groups()
            # A release candidate is older than its release.
            found[release["tag_name"]] = (*map(int, version), candidate is None, int(candidate or 0))
    newest = sorted(found, key=found.get, reverse=True)
    stable = [tag for tag in newest if "-" not in tag]
    keep = set(newest[:KEEP] + stable[:KEEP])
    return [tag for tag in newest if tag in keep]


if __name__ == "__main__":
    print("\n".join(select(json.load(sys.stdin))))
