#!/usr/bin/env python3
"""Require a changed built-in access rule to be on the start up repair list.

A patch release never changes the domain level, so servers only get a changed built-in access
control profile if it is in KUBIDM_CHANGED_BUILTIN_ACPS. Every profile that differs from the
one of any stable release of this MAJOR.MINOR series must be listed there, as a server can be
upgraded from each of them.

The unit test `test_kubidm_builtin_acp_snapshot` ties the snapshot of the shipped definitions
to the code. Stable releases are `vX.Y.Z` tags that hold the snapshot: it needs the tags
(`git fetch --tags`). Before the first one of a series there is nothing to compare with.
"""
import importlib.util
import json
import re
import sys
import tomllib
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "extension_level", Path(__file__).with_name("check-extension-level.py"))
extension_level = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(extension_level)
git = extension_level.git

SNAPSHOT = "scripts/kubidm-builtin-acps.json"
LIST_SOURCE = "server/lib/src/server/builtin_acp_repair.rs"
UUIDS_SOURCE = "server/lib/src/constants/uuids.rs"
LIST = "KUBIDM_CHANGED_BUILTIN_ACPS"


def listed_uuids(source, uuids_source):
    """The UUIDs on the list in the Rust source, without the entries of unit test builds."""
    code = re.sub(r"//[^\n]*", "", source)
    match = re.search(rf"const {LIST}: &\[Uuid\] = &\[(.*?)\];", code, re.DOTALL)
    if match is None:
        raise ValueError(f"{LIST} not found in {LIST_SOURCE}")
    body = re.sub(r"#\[cfg\(test\)\]\s*\w+\s*,?", "", match.group(1))
    constants = dict(re.findall(
        r'const (UUID_\w+): Uuid =\s*uuid!\(\s*"([0-9a-fA-F-]+)"\s*\)', uuids_source))
    uuids = set()
    for name in filter(None, (item.strip() for item in body.split(","))):
        if name not in constants:
            raise ValueError(f"{LIST} has `{name}`, which is not a UUID constant of {UUIDS_SOURCE}")
        uuids.add(constants[name].lower())
    return uuids


def unlisted_changes(released, current, listed):
    """The profiles of both snapshots that differ and are not listed.

    Added and removed profiles don't count: the repair neither creates nor deletes one.
    """
    return [f"  {current[uuid]['name']} {uuid}"
            for uuid in sorted(released.keys() & current.keys())
            if released[uuid]["grants"] != current[uuid]["grants"] and uuid not in listed]


def snapshot_at(revision):
    """The snapshot of a revision, None if it has none."""
    if not git("ls-tree", "--name-only", revision, "--", SNAPSHOT).strip():
        return None
    return json.loads(git("show", f"{revision}:{SNAPSHOT}"))


def main():
    current = json.loads(Path(SNAPSHOT).read_text())
    listed = listed_uuids(Path(LIST_SOURCE).read_text(), Path(UUIDS_SOURCE).read_text())
    version = tomllib.loads(Path("Cargo.toml").read_text())["workspace"]["package"]["version"]

    compared = []
    failed = False
    for tag in extension_level.stable_tags(version, git("tag", "--list").split()):
        released = snapshot_at(f"refs/tags/{tag}")
        if released is None:
            continue
        compared.append(tag)
        changes = unlisted_changes(released, current, listed)
        if changes:
            failed = True
            print(f"built-in access rules changed since the stable release {tag}, "
                  f"but not on {LIST}:", *changes, sep="\n", file=sys.stderr)

    if failed:
        print(f"Add them to the list in {LIST_SOURCE}, see "
              "book/src/developers/designs/builtin_access_rule_repair.md", file=sys.stderr)
        return 1
    against = ", ".join(compared) or "no stable release of this series yet"
    print(f"Built-in access rules: OK (compared with {against})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
