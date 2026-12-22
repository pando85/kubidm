#!/usr/bin/env python3
"""Compare the extension level snapshot with earlier revisions.

The unit test `test_kubidm_extension_level_snapshot` ties the snapshot to the code. This
guard rejects a snapshot that changed although the release rule forbids it:

- against a base revision, a change of the fork's stored data needs a higher level;
- against the last stable release of the same MAJOR.MINOR series, neither may change.

Stable releases are `vX.Y.Z` tags that hold the snapshot: pre-releases are not stable, and
upstream Kanidm tags don't have the file. It needs the tags (`git fetch --tags`).
"""
import argparse
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

SNAPSHOT = "scripts/kubidm-extension-level.json"


def git(*args):
    return subprocess.run(["git", *args], text=True, capture_output=True, check=True).stdout


def snapshot_at(revision):
    """The snapshot of a revision, None if it has none."""
    if not git("ls-tree", "--name-only", revision, "--", SNAPSHOT).strip():
        return None
    return json.loads(git("show", f"{revision}:{SNAPSHOT}"))


def fork_changes(old, new):
    old_fork, new_fork = set(old["fork"]), set(new["fork"])
    return ([f"  + {line}" for line in sorted(new_fork - old_fork)]
            + [f"  - {line}" for line in sorted(old_fork - new_fork)])


def check_base(base, current):
    changes = fork_changes(base, current)
    if current["level"] < base["level"]:
        return [f"the extension level went down from {base['level']} to {current['level']}"]
    if changes and current["level"] == base["level"]:
        return [f"the fork's stored data changed without a new extension level "
                f"(still {current['level']}):", *changes,
                "Raise KUBIDM_EXTENSION_TGT_LEVEL and update the snapshot."]
    return []


def check_stable(tag, released, current):
    changes = fork_changes(released, current)
    if current["level"] != released["level"]:
        changes.insert(0, f"  level {released['level']} -> {current['level']}")
    if not changes:
        return []
    return [f"changed since the stable release {tag} of this series:", *changes,
            "A patch release must not change the stored data: take the change out, or move "
            "the workspace version to the next MAJOR.MINOR."]


def stable_tags(version, tags):
    """The stable tags of the series of `version`, the latest first."""
    major, minor = version.split(".")[:2]
    pattern = re.compile(rf"v{major}\.{minor}\.(\d+)")
    matches = [(int(m.group(1)), tag) for tag in tags if (m := pattern.fullmatch(tag))]
    return [tag for _, tag in sorted(matches, reverse=True)]


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base", help="revision the change is based on, e.g. origin/master")
    args = parser.parse_args()

    current = json.loads(Path(SNAPSHOT).read_text())
    errors = []
    if args.base:
        base = snapshot_at(args.base)
        if base is not None:
            errors.extend(check_base(base, current))

    version = tomllib.loads(Path("Cargo.toml").read_text())["workspace"]["package"]["version"]
    compared = "no stable release of this series yet"
    for tag in stable_tags(version, git("tag", "--list").split()):
        released = snapshot_at(f"refs/tags/{tag}")
        if released is not None:
            errors.extend(check_stable(tag, released, current))
            compared = f"compared with {tag}"
            break

    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print(f"Kubidm extension level {current['level']}: OK ({compared})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
